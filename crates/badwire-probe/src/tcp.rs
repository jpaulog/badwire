// SPDX-License-Identifier: MIT OR Apache-2.0
//! `tcp` mode: a client that sends frames to an echo server and measures
//! throughput per second, application-level round-trip time, and resets.
//!
//! The round-trip time of a frame is the time from just before the client
//! writes it to the arrival of its last byte back from the echo server. Both
//! stamps are taken by this one process on its own [`Clock`].

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::clock::{Clock, wait_until_unless};
use crate::error::{Error, Result, is_reset, is_timeout};
use crate::stats::{Summary, diff_ns};
use crate::wire::{TCP_HEADER_LEN, TcpHeader};

/// Largest frame the client accepts back; anything bigger means the peer is
/// not echoing what was sent.
const MAX_FRAME: usize = 16 << 20;
/// How long a blocked read waits before the loop checks its stop conditions.
const POLL: Duration = Duration::from_millis(50);
/// How long the reader waits, after an end of stream that leaves frames
/// missing, for the writer to report a reset.
const EOF_GRACE: Duration = Duration::from_millis(500);
/// How long the run waits for the writer to finish after the run is over.
const WRITER_GRACE: Duration = Duration::from_millis(500);

/// Settings of the TCP client.
#[derive(Debug, Clone)]
pub(crate) struct TcpArgs {
    /// The echo server.
    pub(crate) target: SocketAddr,
    /// How long to send for.
    pub(crate) duration: Duration,
    /// Frame size in bytes, header included.
    pub(crate) size: usize,
    /// Frames per second, 0 for as fast as the window allows.
    pub(crate) rate: f64,
    /// Most bytes sent and not yet echoed back.
    pub(crate) window: u64,
    /// Longest wait for the connection to be established.
    pub(crate) connect_timeout: Duration,
    /// Longest wait after sending stops for the last frames to come back.
    pub(crate) drain_timeout: Duration,
}

/// How a TCP run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum End {
    /// Every frame sent came back.
    Completed,
    /// The connection was reset; see `reset`.
    Reset,
    /// The server closed the connection in an orderly way before every frame
    /// came back.
    ClosedByPeer,
    /// The drain timeout passed with frames still not echoed.
    Stalled,
    /// The connection was refused.
    ConnectRefused,
    /// The connection was not established within the connect timeout.
    ConnectTimedOut,
    /// Any other failure; see `error`.
    Error,
}

/// Where in the run a reset happened.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ResetInfo {
    /// `connect`, `send` or `receive`: the operation that saw the reset.
    pub(crate) phase: &'static str,
    /// Seconds from the start of the run (connection established).
    pub(crate) at_s: f64,
    /// Index of the one-second bucket of `per_second` it fell in.
    pub(crate) second: u64,
    /// Bytes written before the reset.
    pub(crate) bytes_sent: u64,
    /// Bytes read back before the reset.
    pub(crate) bytes_received: u64,
    /// The operating system's error text.
    pub(crate) error: String,
}

/// One second of the run.
#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct SecondReport {
    /// Index of the second, from 0.
    pub(crate) second: u64,
    /// Bytes the client wrote during the second.
    pub(crate) bytes_sent: u64,
    /// Bytes the client read back during the second.
    pub(crate) bytes_received: u64,
    /// Frames fully echoed back during the second.
    pub(crate) frames_received: u64,
    /// Round-trip times of those frames in milliseconds.
    pub(crate) rtt_ms: Option<Summary>,
}

/// What the TCP client measured.
#[derive(Debug, Serialize)]
pub(crate) struct TcpReport {
    /// The echo server's address.
    pub(crate) target: String,
    /// The client's local address, or `null` if it never connected.
    pub(crate) local: Option<String>,
    /// `--size`.
    pub(crate) size: usize,
    /// `--duration` in seconds.
    pub(crate) requested_duration_s: f64,
    /// `--rate`.
    pub(crate) requested_rate_fps: f64,
    /// `--window`.
    pub(crate) window_bytes: u64,
    /// Time to establish the connection in milliseconds, or `null`.
    pub(crate) connect_ms: Option<f64>,
    /// How the run ended.
    pub(crate) end: End,
    /// Where a reset happened, or `null` if none did.
    pub(crate) reset: Option<ResetInfo>,
    /// Text of a failure that is not a reset, or `null`.
    pub(crate) error: Option<String>,
    /// Frames written.
    pub(crate) frames_sent: u64,
    /// Frames read back whole.
    pub(crate) frames_received: u64,
    /// Bytes written.
    pub(crate) bytes_sent: u64,
    /// Bytes read back.
    pub(crate) bytes_received: u64,
    /// Seconds from the connection to the end of the run.
    pub(crate) elapsed_s: f64,
    /// `bytes_sent` over `elapsed_s`, in bits per second.
    pub(crate) send_rate_bps: f64,
    /// `bytes_received` over `elapsed_s`, in bits per second.
    pub(crate) receive_rate_bps: f64,
    /// Round-trip time of every echoed frame in milliseconds.
    pub(crate) rtt_ms: Option<Summary>,
    /// The same figures for each second of the run.
    pub(crate) per_second: Vec<SecondReport>,
}

/// The end of the run as the first thread to notice it recorded it.
#[derive(Debug)]
struct Outcome {
    end: End,
    reset: Option<ResetInfo>,
    error: Option<String>,
}

/// What the writer thread did.
#[derive(Debug, Default)]
struct WriterResult {
    frames: u64,
    bytes: u64,
    /// Bytes written in each second.
    per_second: Vec<u64>,
}

/// What the reader did.
#[derive(Debug, Default)]
struct ReaderResult {
    frames: u64,
    bytes: u64,
    /// Per-second bytes, frames and round-trip samples in nanoseconds.
    per_second: Vec<(u64, u64, Vec<i64>)>,
    all_rtt_ns: Vec<i64>,
}

/// State the two threads share.
struct Shared {
    start: Instant,
    stop: AtomicBool,
    /// Bytes written minus bytes read back.
    in_flight: AtomicU64,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    outcome: Mutex<Option<Outcome>>,
    /// Set by the writer just before it half-closes, or when it gives up.
    writer_done: AtomicBool,
    /// What the writer has done so far. It is updated as it goes, so that the
    /// report can be made even if the writer is stuck in a write that the
    /// operating system will not abandon.
    sent: Mutex<WriterResult>,
}

impl Shared {
    fn record(&self, end: End, phase: &'static str, error: &io::Error) {
        let at = self.start.elapsed();
        let reset = (end == End::Reset).then(|| ResetInfo {
            phase,
            at_s: at.as_secs_f64(),
            second: at.as_secs(),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
            error: error.to_string(),
        });
        let outcome = Outcome { end, error: (end != End::Reset).then(|| error.to_string()), reset };
        if let Ok(mut slot) = self.outcome.lock() {
            slot.get_or_insert(outcome);
        }
        self.stop.store(true, Ordering::Relaxed);
    }

    fn has_outcome(&self) -> bool {
        self.outcome.lock().is_ok_and(|slot| slot.is_some())
    }

    fn record_end(&self, end: End) {
        if let Ok(mut slot) = self.outcome.lock() {
            slot.get_or_insert(Outcome { end, reset: None, error: None });
        }
    }
}

fn bump(buckets: &mut Vec<u64>, second: usize, by: u64) {
    if buckets.len() <= second {
        buckets.resize(second + 1, 0);
    }
    buckets[second] += by;
}

/// The writer thread. It owns its half of the connection and shares only
/// [`Shared`], so the run can end without it: a write blocked on a peer that
/// has stopped reading cannot be woken on every operating system (Windows does
/// not wake it on `shutdown`), and the report must not wait for it.
fn writer(mut stream: TcpStream, args: TcpArgs, clock: Clock, shared: Arc<Shared>) {
    let mut frame = vec![0u8; args.size];
    let mut seq = 0u64;
    let end = shared.start + args.duration;
    let over = || shared.stop.load(Ordering::Relaxed) || Instant::now() >= end;
    loop {
        if over() {
            break;
        }
        if args.rate > 0.0 {
            let due = shared.start + Duration::from_secs_f64(seq as f64 / args.rate);
            if due >= end || !wait_until_unless(due, over) {
                break;
            }
        }
        // Do not run ahead of the echo by more than the window.
        while shared.in_flight.load(Ordering::Relaxed) >= args.window && !over() {
            std::thread::sleep(Duration::from_micros(100));
        }
        if over() {
            break;
        }
        let header = TcpHeader { len: args.size as u32, seq, send_ns: clock.now_ns() };
        header.encode(&mut frame);
        shared.in_flight.fetch_add(args.size as u64, Ordering::Relaxed);
        match stream.write_all(&frame) {
            Ok(()) => {
                seq += 1;
                shared.bytes_sent.fetch_add(args.size as u64, Ordering::Relaxed);
                if let Ok(mut sent) = shared.sent.lock() {
                    sent.frames += 1;
                    sent.bytes += args.size as u64;
                    bump(
                        &mut sent.per_second,
                        shared.start.elapsed().as_secs() as usize,
                        args.size as u64,
                    );
                }
            }
            Err(e) => {
                let end = if is_reset(&e) { End::Reset } else { End::Error };
                shared.record(end, "send", &e);
                break;
            }
        }
    }
    // Say so before half-closing: the server's close, which follows, must not
    // be mistaken for an early one.
    shared.writer_done.store(true, Ordering::Release);
    // Half-close so the echo server sees the end of the stream and closes too.
    let _ = stream.shutdown(Shutdown::Write);
}

fn reader(stream: &mut TcpStream, args: &TcpArgs, clock: &Clock, shared: &Shared) -> ReaderResult {
    let mut result = ReaderResult::default();
    let mut buf = vec![0u8; 64 * 1024];
    let mut pending: Vec<u8> = Vec::new();
    let deadline = args.duration + args.drain_timeout;
    loop {
        if shared.stop.load(Ordering::Relaxed) {
            break;
        }
        let elapsed = shared.start.elapsed();
        if shared.writer_done.load(Ordering::Acquire)
            && shared.in_flight.load(Ordering::Relaxed) == 0
        {
            shared.record_end(End::Completed);
            break;
        }
        if elapsed >= deadline {
            shared.record_end(End::Stalled);
            break;
        }
        match stream.read(&mut buf) {
            Ok(0) => {
                let all_back = shared.writer_done.load(Ordering::Acquire)
                    && shared.in_flight.load(Ordering::Relaxed) == 0;
                if !all_back {
                    // A reset can be seen by the writer first and leave the
                    // reader an end of stream; give the writer a moment to say
                    // so before calling this an orderly close.
                    let grace = Instant::now();
                    while !shared.has_outcome()
                        && !shared.writer_done.load(Ordering::Acquire)
                        && grace.elapsed() < EOF_GRACE
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                shared.record_end(if all_back { End::Completed } else { End::ClosedByPeer });
                break;
            }
            Ok(n) => {
                let now_ns = clock.now_ns();
                let second = shared.start.elapsed().as_secs() as usize;
                shared.bytes_received.fetch_add(n as u64, Ordering::Relaxed);
                let _ = shared.in_flight.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some(v.saturating_sub(n as u64))
                });
                result.bytes += n as u64;
                pending.extend_from_slice(&buf[..n]);
                if result.per_second.len() <= second {
                    result.per_second.resize(second + 1, (0, 0, Vec::new()));
                }
                result.per_second[second].0 += n as u64;
                let mut head = 0usize;
                while pending.len() - head >= TCP_HEADER_LEN {
                    let mut raw = [0u8; TCP_HEADER_LEN];
                    raw.copy_from_slice(&pending[head..head + TCP_HEADER_LEN]);
                    let header = TcpHeader::decode(&raw);
                    let len = header.len as usize;
                    if len != args.size {
                        let e = io::Error::new(
                            io::ErrorKind::InvalidData,
                            "the echo is not what was sent",
                        );
                        shared.record(End::Error, "receive", &e);
                        return result;
                    }
                    if pending.len() - head < len {
                        break;
                    }
                    head += len;
                    let rtt = diff_ns(now_ns, header.send_ns);
                    result.frames += 1;
                    result.per_second[second].1 += 1;
                    result.per_second[second].2.push(rtt);
                    result.all_rtt_ns.push(rtt);
                }
                pending.drain(..head);
            }
            Err(e) if is_timeout(&e) || e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                let end = if is_reset(&e) { End::Reset } else { End::Error };
                shared.record(end, "receive", &e);
                break;
            }
        }
    }
    result
}

/// Runs the TCP client.
pub(crate) fn run(args: &TcpArgs, clock: &Clock) -> Result<TcpReport> {
    if args.size < TCP_HEADER_LEN || args.size > MAX_FRAME {
        return Err(Error::Usage(format!(
            "--size must be between {TCP_HEADER_LEN} and {MAX_FRAME} bytes"
        )));
    }
    if args.window < args.size as u64 {
        return Err(Error::Usage("--window must be at least --size".into()));
    }
    let mut report = TcpReport {
        target: args.target.to_string(),
        local: None,
        size: args.size,
        requested_duration_s: args.duration.as_secs_f64(),
        requested_rate_fps: args.rate,
        window_bytes: args.window,
        connect_ms: None,
        end: End::Completed,
        reset: None,
        error: None,
        frames_sent: 0,
        frames_received: 0,
        bytes_sent: 0,
        bytes_received: 0,
        elapsed_s: 0.0,
        send_rate_bps: 0.0,
        receive_rate_bps: 0.0,
        rtt_ms: None,
        per_second: Vec::new(),
    };

    let connect_started = Instant::now();
    let mut stream = match TcpStream::connect_timeout(&args.target, args.connect_timeout) {
        Ok(stream) => stream,
        Err(e) => {
            report.connect_ms = None;
            if is_reset(&e) {
                report.end = End::Reset;
                report.reset = Some(ResetInfo {
                    phase: "connect",
                    at_s: 0.0,
                    second: 0,
                    bytes_sent: 0,
                    bytes_received: 0,
                    error: e.to_string(),
                });
            } else {
                report.end = match e.kind() {
                    io::ErrorKind::ConnectionRefused => End::ConnectRefused,
                    _ if is_timeout(&e) => End::ConnectTimedOut,
                    _ => End::Error,
                };
                report.error = Some(e.to_string());
            }
            return Ok(report);
        }
    };
    report.connect_ms = Some(connect_started.elapsed().as_secs_f64() * 1e3);
    report.local = stream.local_addr().ok().map(|a| a.to_string());
    let setup =
        |e: io::Error| Error::Io { context: "configuring the connection".into(), source: e };
    stream.set_nodelay(true).map_err(setup)?;
    stream.set_read_timeout(Some(POLL)).map_err(setup)?;
    let write_half = stream.try_clone().map_err(setup)?;

    let shared = Arc::new(Shared {
        start: Instant::now(),
        stop: AtomicBool::new(false),
        in_flight: AtomicU64::new(0),
        bytes_sent: AtomicU64::new(0),
        bytes_received: AtomicU64::new(0),
        outcome: Mutex::new(None),
        writer_done: AtomicBool::new(false),
        sent: Mutex::new(WriterResult::default()),
    });
    let writer_thread = {
        let (args, clock, shared) = (args.clone(), *clock, Arc::clone(&shared));
        std::thread::spawn(move || writer(write_half, args, clock, shared))
    };
    let received = reader(&mut stream, args, clock, &shared);
    // The run is over. Closing the socket releases a writer that can be
    // released; one that cannot is left behind after a short wait, and ends
    // with the process.
    shared.stop.store(true, Ordering::Relaxed);
    let _ = stream.shutdown(Shutdown::Both);
    let waited = Instant::now();
    while !shared.writer_done.load(Ordering::Acquire) && waited.elapsed() < WRITER_GRACE {
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(writer_thread);
    let elapsed = shared.start.elapsed().as_secs_f64();
    let sent = shared.sent.lock().map(|mut sent| std::mem::take(&mut *sent)).unwrap_or_default();

    let outcome = shared.outcome.lock().ok().and_then(|mut slot| slot.take());
    if let Some(outcome) = outcome {
        report.end = outcome.end;
        report.reset = outcome.reset;
        report.error = outcome.error;
    }
    report.frames_sent = sent.frames;
    report.bytes_sent = sent.bytes;
    report.frames_received = received.frames;
    report.bytes_received = received.bytes;
    report.elapsed_s = elapsed;
    if elapsed > 0.0 {
        report.send_rate_bps = sent.bytes as f64 * 8.0 / elapsed;
        report.receive_rate_bps = received.bytes as f64 * 8.0 / elapsed;
    }
    report.rtt_ms = Summary::from_ns(&received.all_rtt_ns);
    // One entry for every second of the run, quiet ones included.
    let seconds = sent.per_second.len().max(received.per_second.len()).max(elapsed.ceil() as usize);
    report.per_second = (0..seconds)
        .map(|second| {
            let (bytes_received, frames_received, rtts) =
                received.per_second.get(second).cloned().unwrap_or_default();
            SecondReport {
                second: second as u64,
                bytes_sent: sent.per_second.get(second).copied().unwrap_or(0),
                bytes_received,
                frames_received,
                rtt_ms: Summary::from_ns(&rtts),
            }
        })
        .collect();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::echo::{EchoArgs, Listeners, serve};
    use std::net::TcpListener;

    fn args(target: SocketAddr) -> TcpArgs {
        TcpArgs {
            target,
            duration: Duration::from_millis(600),
            size: 1024,
            rate: 0.0,
            window: 262_144,
            connect_timeout: Duration::from_secs(10),
            drain_timeout: Duration::from_millis(500),
        }
    }

    #[test]
    fn a_peer_that_never_reads_ends_the_run_as_stalled_and_does_not_hang() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            // Hold the connection open without reading until told to let go.
            let _ = held.recv();
            drop(stream);
        });
        // A window far above what the socket buffers hold, so the writer ends
        // up blocked in a write the peer will never drain.
        let mut a = args(addr);
        a.size = 65_536;
        a.window = 1 << 30;
        let began = Instant::now();
        let report = run(&a, &Clock::new()).unwrap();
        assert!(began.elapsed() < Duration::from_secs(30), "the run hung");
        assert_eq!(report.end, End::Stalled, "{report:?}");
        assert_eq!(report.frames_received, 0);
        assert!(report.frames_sent > 0);
        assert!(!report.per_second.is_empty());
        release.send(()).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn a_rate_slower_than_the_duration_still_completes() {
        let listeners = Listeners::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listeners.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let server = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                serve(listeners, &EchoArgs { duration: None }, &stop).unwrap();
            })
        };
        let mut a = args(addr);
        a.duration = Duration::from_secs(1);
        a.rate = 0.1; // one frame every ten seconds
        let began = Instant::now();
        let report = run(&a, &Clock::new()).unwrap();
        assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
        assert_eq!(
            (report.end, report.frames_sent, report.frames_received),
            (End::Completed, 1, 1)
        );
        stop.store(true, Ordering::Relaxed);
        server.join().unwrap();
    }

    #[test]
    fn a_frame_of_the_wrong_length_is_an_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            // Answer with a frame that claims another length.
            let mut reply = [0u8; TCP_HEADER_LEN];
            TcpHeader { len: 77, seq: 0, send_ns: 0 }.encode(&mut reply);
            let _ = stream.write_all(&reply);
            std::thread::sleep(Duration::from_millis(300));
        });
        let report = run(&args(addr), &Clock::new()).unwrap();
        server.join().unwrap();
        assert_eq!(report.end, End::Error);
        assert!(report.error.is_some());
    }
}
