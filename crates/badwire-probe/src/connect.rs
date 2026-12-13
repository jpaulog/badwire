// SPDX-License-Identifier: MIT OR Apache-2.0
//! `connect` mode: N TCP connection attempts at a given rate, each reported
//! with its outcome and how long it took.

use std::io::{self, Read};
use std::net::{SocketAddr, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::clock::wait_until;
use crate::error::{Error, Result, is_reset, is_timeout};
use crate::stats::Summary;

/// Settings of the connect mode.
#[derive(Debug, Clone)]
pub(crate) struct ConnectArgs {
    /// The server to connect to.
    pub(crate) target: SocketAddr,
    /// Number of attempts.
    pub(crate) count: u64,
    /// Attempts started per second, 0 to start each as soon as a worker is free.
    pub(crate) rate: f64,
    /// How long one attempt waits for the connection.
    pub(crate) timeout: Duration,
    /// How long an established connection is watched for a reset, 0 to close
    /// it at once.
    pub(crate) settle: Duration,
    /// Attempts that may be in progress at the same time.
    pub(crate) concurrency: usize,
}

/// What became of one attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    /// The connection was established, and was not reset during the settle time.
    Success,
    /// The peer answered with a refusal.
    Refused,
    /// No answer within `--timeout`.
    TimedOut,
    /// The connection was reset, while connecting or during the settle time.
    Reset,
    /// Any other failure, such as an unreachable network; see `error`.
    Error,
}

/// One connection attempt.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct Attempt {
    /// Index of the attempt, from 0.
    pub(crate) index: u64,
    /// When the attempt was due, in milliseconds from the start of the run.
    pub(crate) scheduled_ms: f64,
    /// When it actually started, in milliseconds from the start of the run.
    /// Later than `scheduled_ms` if all workers were busy.
    pub(crate) started_ms: f64,
    /// What happened.
    pub(crate) outcome: Outcome,
    /// Time from the start of the attempt to the outcome, in milliseconds: the
    /// handshake for `success`, the wait for `refused` and `timed_out`, and the
    /// time to the reset for `reset`.
    pub(crate) duration_ms: f64,
    /// The operating system's error text, or `null` for `success`.
    pub(crate) error: Option<String>,
}

/// Number of attempts per outcome.
#[derive(Debug, Default, Serialize)]
pub(crate) struct Counts {
    /// Attempts with outcome `success`.
    pub(crate) success: u64,
    /// Attempts with outcome `refused`.
    pub(crate) refused: u64,
    /// Attempts with outcome `timed_out`.
    pub(crate) timed_out: u64,
    /// Attempts with outcome `reset`.
    pub(crate) reset: u64,
    /// Attempts with outcome `error`.
    pub(crate) error: u64,
}

/// What the connect mode measured.
#[derive(Debug, Serialize)]
pub(crate) struct ConnectReport {
    /// The server connected to.
    pub(crate) target: String,
    /// `--count`.
    pub(crate) requested_count: u64,
    /// `--rate`.
    pub(crate) requested_rate_per_s: f64,
    /// `--timeout` in milliseconds.
    pub(crate) timeout_ms: f64,
    /// `--settle` in milliseconds.
    pub(crate) settle_ms: f64,
    /// Attempts per outcome.
    pub(crate) counts: Counts,
    /// `duration_ms` of every attempt.
    pub(crate) duration_ms: Option<Summary>,
    /// `duration_ms` of the attempts that succeeded.
    pub(crate) success_duration_ms: Option<Summary>,
    /// Every attempt, in order of index.
    pub(crate) attempts: Vec<Attempt>,
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1e3
}

/// Makes one attempt and classifies it.
fn attempt_once(args: &ConnectArgs) -> (Outcome, Duration, Option<String>) {
    let begun = Instant::now();
    let mut stream = match TcpStream::connect_timeout(&args.target, args.timeout) {
        Ok(stream) => stream,
        Err(e) => {
            let outcome = if e.kind() == io::ErrorKind::ConnectionRefused {
                Outcome::Refused
            } else if is_reset(&e) {
                Outcome::Reset
            } else if is_timeout(&e) {
                Outcome::TimedOut
            } else {
                Outcome::Error
            };
            return (outcome, begun.elapsed(), Some(e.to_string()));
        }
    };
    let connected = begun.elapsed();
    if args.settle.is_zero() {
        return (Outcome::Success, connected, None);
    }
    // Watch the new connection for a reset, such as one injected after the
    // handshake. Silence, data or an orderly close until the end of the settle
    // time is a success.
    let deadline = begun + connected + args.settle;
    let mut byte = [0u8; 256];
    while let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())
    {
        if stream.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if is_reset(&e) => {
                return (Outcome::Reset, begun.elapsed(), Some(e.to_string()));
            }
            Err(_) => break,
        }
    }
    (Outcome::Success, connected, None)
}

/// Runs the connect mode.
pub(crate) fn run(args: &ConnectArgs) -> Result<ConnectReport> {
    if args.timeout.is_zero() {
        return Err(Error::Usage("--timeout must be greater than zero".into()));
    }
    if args.concurrency == 0 || args.concurrency > 1024 {
        return Err(Error::Usage("--concurrency must be between 1 and 1024".into()));
    }
    let next = AtomicU64::new(0);
    let attempts = Mutex::new(Vec::with_capacity(args.count.min(1 << 20) as usize));
    let start = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..args.concurrency.min(args.count.max(1) as usize) {
            scope.spawn(|| {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    if index >= args.count {
                        break;
                    }
                    let scheduled = if args.rate > 0.0 {
                        Duration::from_secs_f64(index as f64 / args.rate)
                    } else {
                        Duration::ZERO
                    };
                    wait_until(start + scheduled);
                    let started = start.elapsed();
                    let (outcome, duration, error) = attempt_once(args);
                    let attempt = Attempt {
                        index,
                        scheduled_ms: ms(scheduled),
                        started_ms: ms(started),
                        outcome,
                        duration_ms: ms(duration),
                        error,
                    };
                    if let Ok(mut all) = attempts.lock() {
                        all.push(attempt);
                    }
                }
            });
        }
    });
    let mut attempts = attempts.into_inner().unwrap_or_default();
    attempts.sort_by_key(|a| a.index);

    let mut counts = Counts::default();
    for attempt in &attempts {
        match attempt.outcome {
            Outcome::Success => counts.success += 1,
            Outcome::Refused => counts.refused += 1,
            Outcome::TimedOut => counts.timed_out += 1,
            Outcome::Reset => counts.reset += 1,
            Outcome::Error => counts.error += 1,
        }
    }
    let to_ns = |a: &Attempt| (a.duration_ms * 1e6).round() as i64;
    let all: Vec<i64> = attempts.iter().map(to_ns).collect();
    let successes: Vec<i64> =
        attempts.iter().filter(|a| a.outcome == Outcome::Success).map(to_ns).collect();
    Ok(ConnectReport {
        target: args.target.to_string(),
        requested_count: args.count,
        requested_rate_per_s: args.rate,
        timeout_ms: ms(args.timeout),
        settle_ms: ms(args.settle),
        counts,
        duration_ms: Summary::from_ns(&all),
        success_duration_ms: Summary::from_ns(&successes),
        attempts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn args(target: SocketAddr, count: u64) -> ConnectArgs {
        ConnectArgs {
            target,
            count,
            rate: 0.0,
            timeout: Duration::from_secs(10),
            settle: Duration::ZERO,
            concurrency: 4,
        }
    }

    #[test]
    fn connecting_to_a_listener_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let report = run(&args(listener.local_addr().unwrap(), 5)).unwrap();
        assert_eq!(report.counts.success, 5);
        assert_eq!(report.attempts.len(), 5);
        assert!(report.attempts.iter().enumerate().all(|(i, a)| a.index == i as u64));
        assert!(report.attempts.iter().all(|a| a.error.is_none() && a.duration_ms >= 0.0));
        assert_eq!(report.success_duration_ms.unwrap().count, 5);
    }

    #[test]
    fn connecting_to_a_closed_port_is_refused() {
        // Bind to learn a free port, then close it.
        let addr = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let report = run(&args(addr, 2)).unwrap();
        assert_eq!(report.counts.refused, 2);
        assert_eq!(report.counts.success, 0);
        assert!(report.attempts.iter().all(|a| a.outcome == Outcome::Refused && a.error.is_some()));
        assert!(report.success_duration_ms.is_none());
    }

    #[test]
    fn rate_spaces_the_attempts() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut a = args(listener.local_addr().unwrap(), 4);
        a.rate = 20.0; // one every 50 ms
        let report = run(&a).unwrap();
        let scheduled: Vec<i64> =
            report.attempts.iter().map(|a| a.scheduled_ms.round() as i64).collect();
        assert_eq!(scheduled, vec![0, 50, 100, 150]);
        // Never started early; lateness is not asserted, a busy runner varies.
        assert!(report.attempts.iter().all(|a| a.started_ms + 0.5 >= a.scheduled_ms));
    }

    #[test]
    fn a_reset_during_the_settle_time_is_reported() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            // Closing with unread data pending makes the stack send a reset.
            socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO)).unwrap();
            drop(stream);
        });
        let mut a = args(addr, 1);
        a.settle = Duration::from_secs(5);
        let report = run(&a).unwrap();
        server.join().unwrap();
        assert_eq!(report.counts.reset, 1, "{:?}", report.attempts);
    }

    #[test]
    fn a_reset_after_data_during_the_settle_time_is_still_seen() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            use std::io::Write;
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"banner").unwrap();
            std::thread::sleep(Duration::from_millis(200));
            socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO)).unwrap();
            drop(stream);
        });
        let mut a = args(addr, 1);
        a.settle = Duration::from_secs(10);
        let report = run(&a).unwrap();
        server.join().unwrap();
        assert_eq!(report.counts.reset, 1, "{:?}", report.attempts);
    }

    #[test]
    fn concurrency_is_bounded() {
        let mut a = args("127.0.0.1:9".parse().unwrap(), 1);
        a.concurrency = 100_000;
        assert!(matches!(run(&a), Err(Error::Usage(_))));
    }

    #[test]
    fn zero_timeout_is_a_usage_error() {
        let mut a = args("127.0.0.1:9".parse().unwrap(), 1);
        a.timeout = Duration::ZERO;
        assert!(matches!(run(&a), Err(Error::Usage(_))));
    }
}
