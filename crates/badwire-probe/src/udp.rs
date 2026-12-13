// SPDX-License-Identifier: MIT OR Apache-2.0
//! `udp` mode: a paced sender and a receiver that measures what arrives.
//!
//! One-way delay is only valid when the sender and the receiver run on the same
//! machine, where their [`Clock`]s agree (see `crate::clock`).

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use serde::Serialize;
use socket2::{Domain, Protocol, Socket, Type};

use crate::clock::{Clock, wait_until};
use crate::error::{Context, Error, Result, is_timeout};
use crate::stats::{LossBursts, MAX_SEQ, Reordering, Summary, UdpAnalyzer};
use crate::wire::{UDP_HEADER_LEN, UdpHeader, UdpKind};

/// How many times the end-of-run datagram is sent, so that loss of a few does
/// not hide the sent count from the receiver.
const FIN_COPIES: u32 = 8;
/// Pause between copies of the end-of-run datagram.
const FIN_SPACING: Duration = Duration::from_millis(25);
/// The receiver polls its stop conditions at least this often.
const POLL: Duration = Duration::from_millis(50);
/// Largest datagram the receiver accepts.
const MAX_DATAGRAM: usize = 65_535;

/// Settings of the sender.
#[derive(Debug, Clone)]
pub(crate) struct SendArgs {
    /// Where the receiver listens.
    pub(crate) target: SocketAddr,
    /// Local address to send from, or `None` for any address and port.
    pub(crate) bind: Option<SocketAddr>,
    /// Packets to send.
    pub(crate) count: u64,
    /// Packets per second, 0 for as fast as possible.
    pub(crate) rate: f64,
    /// Datagram payload size in bytes.
    pub(crate) size: usize,
}

/// What the sender did.
#[derive(Debug, Serialize)]
pub(crate) struct SendReport {
    /// The receiver's address.
    pub(crate) target: String,
    /// The sender's local address.
    pub(crate) local: String,
    /// Identifier of this run, carried in every datagram.
    pub(crate) session: u32,
    /// Payload size in bytes.
    pub(crate) size: usize,
    /// `--count`.
    pub(crate) requested_count: u64,
    /// `--rate`.
    pub(crate) requested_rate_pps: f64,
    /// Datagrams handed to the operating system.
    pub(crate) packets_sent: u64,
    /// Sequence numbers whose send call failed. They count as sent to the
    /// receiver, which sees them as lost.
    pub(crate) send_errors: u64,
    /// The first send error, or `null`.
    pub(crate) first_send_error: Option<String>,
    /// Payload bytes handed to the operating system.
    pub(crate) bytes_sent: u64,
    /// `packets_sent` over the time from the first to the last send.
    pub(crate) achieved_rate_pps: Option<f64>,
}

/// Binds a UDP socket for `addr` with a receive buffer of `recv_buffer` bytes
/// (0 keeps the system default).
pub(crate) fn bind_socket(addr: SocketAddr, recv_buffer: usize) -> Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))
        .context(|| "creating a UDP socket".to_string())?;
    if recv_buffer > 0 {
        // A small default buffer would drop packets in the receiver and the
        // probe would report them as network loss. The system may cap the size.
        socket
            .set_recv_buffer_size(recv_buffer)
            .context(|| "setting the receive buffer".to_string())?;
    }
    socket.bind(&addr.into()).context(|| format!("binding UDP {addr}"))?;
    Ok(socket.into())
}

/// Runs the sender.
pub(crate) fn send(args: &SendArgs, clock: &Clock) -> Result<SendReport> {
    if args.size < UDP_HEADER_LEN || args.size > MAX_DATAGRAM - 28 {
        return Err(Error::Usage(format!(
            "--size must be between {UDP_HEADER_LEN} and {} bytes",
            MAX_DATAGRAM - 28
        )));
    }
    let any = if args.target.is_ipv4() {
        SocketAddr::from(([0u8; 4], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let bind = args.bind.unwrap_or(any);
    let socket = bind_socket(bind, 0)?;
    let local = socket.local_addr().context(|| "reading the local address".to_string())?;
    let session = (clock.now_ns() as u32) ^ std::process::id();

    let mut buf = vec![0u8; args.size];
    let mut report = SendReport {
        target: args.target.to_string(),
        local: local.to_string(),
        session,
        size: args.size,
        requested_count: args.count,
        requested_rate_pps: args.rate,
        packets_sent: 0,
        send_errors: 0,
        first_send_error: None,
        bytes_sent: 0,
        achieved_rate_pps: None,
    };
    let start = Instant::now();
    let mut first_send: Option<Instant> = None;
    let mut last_send = start;
    for seq in 0..args.count {
        if args.rate > 0.0 {
            wait_until(start + Duration::from_secs_f64(seq as f64 / args.rate));
        }
        let header = UdpHeader { kind: UdpKind::Data, session, seq, send_ns: clock.now_ns() };
        header.encode(&mut buf);
        match socket.send_to(&buf, args.target) {
            Ok(_) => {
                report.packets_sent += 1;
                report.bytes_sent += buf.len() as u64;
            }
            Err(e) => {
                report.send_errors += 1;
                report.first_send_error.get_or_insert_with(|| e.to_string());
            }
        }
        let now = Instant::now();
        first_send.get_or_insert(now);
        last_send = now;
    }
    if let Some(first) = first_send {
        let span = last_send.duration_since(first).as_secs_f64();
        if span > 0.0 && report.packets_sent > 1 {
            report.achieved_rate_pps = Some((report.packets_sent - 1) as f64 / span);
        }
    }

    // Tell the receiver how many sequence numbers were used, so that packets
    // lost at the end of the run are counted. The datagram is repeated because
    // it can be lost like any other.
    let fin = UdpHeader { kind: UdpKind::Fin, session, seq: args.count, send_ns: 0 };
    for copy in 0..FIN_COPIES {
        let fin = UdpHeader { send_ns: clock.now_ns(), ..fin };
        fin.encode(&mut buf);
        // A failure here only means the receiver may not learn the count.
        let _ = socket.send_to(&buf[..UDP_HEADER_LEN], args.target);
        if copy + 1 < FIN_COPIES {
            std::thread::sleep(FIN_SPACING);
        }
    }
    Ok(report)
}

/// Settings of the receiver.
#[derive(Debug, Clone)]
pub(crate) struct RecvArgs {
    /// Packets the sender will send, if the sender's own count may be lost.
    pub(crate) expect: Option<u64>,
    /// Stop this long after the last arrival.
    pub(crate) idle_timeout: Duration,
    /// Stop this long after the last arrival once every packet has arrived;
    /// the wait catches late duplicates.
    pub(crate) settle: Duration,
    /// Give up if nothing arrives for this long at the start.
    pub(crate) start_timeout: Duration,
    /// Stop after this long in total, if set.
    pub(crate) max_duration: Option<Duration>,
}

/// Where the sent count came from.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SentSource {
    /// The end-of-run datagram from the sender.
    Fin,
    /// The `--expect` option.
    Expect,
    /// Neither arrived: the highest sequence number received plus one, which
    /// misses any loss at the end of the run.
    MaxSeq,
}

/// Why the receiver stopped.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EndReason {
    /// Every packet arrived and the settle time passed.
    AllReceived,
    /// Nothing arrived for `--idle-timeout`.
    IdleTimeout,
    /// Nothing arrived at all within `--start-timeout`.
    StartTimeout,
    /// `--max-duration` passed.
    MaxDuration,
}

/// What the receiver measured.
#[derive(Debug, Serialize)]
pub(crate) struct RecvReport {
    /// The address the receiver listened on.
    pub(crate) bind: String,
    /// The first sender's address, or `null` if nothing arrived.
    pub(crate) peer: Option<String>,
    /// The sender's session identifier, or `null`.
    pub(crate) session: Option<u32>,
    /// Packets the sender sent.
    pub(crate) sent: u64,
    /// Where `sent` came from.
    pub(crate) sent_source: SentSource,
    /// Distinct packets received.
    pub(crate) received: u64,
    /// `sent - received`.
    pub(crate) lost: u64,
    /// `lost / sent`, or `None` when `sent` is 0, which is also what a receiver
    /// that heard nothing and was not told a count reports.
    pub(crate) loss_rate: Option<f64>,
    /// Loss bursts.
    pub(crate) loss_bursts: LossBursts,
    /// Extra copies of packets already received.
    pub(crate) duplicates: u64,
    /// Reordering.
    pub(crate) reordering: Reordering,
    /// One-way delay in milliseconds.
    pub(crate) one_way_delay_ms: Option<Summary>,
    /// Time between consecutive arrivals in milliseconds.
    pub(crate) inter_arrival_ms: Option<Summary>,
    /// RFC 3550 interarrival jitter in milliseconds.
    pub(crate) jitter_ms: f64,
    /// Payload bytes of all probe datagrams received, duplicates included.
    pub(crate) bytes_received: u64,
    /// Seconds from the first to the last arrival.
    pub(crate) arrival_span_s: Option<f64>,
    /// Bits per second received between the first and the last arrival.
    pub(crate) receive_rate_bps: Option<f64>,
    /// Datagrams that were not valid probe datagrams of this run.
    pub(crate) ignored_datagrams: u64,
    /// Why the receiver stopped.
    pub(crate) end_reason: EndReason,
}

/// Runs the receiver on a bound socket.
///
/// `clock` must be the clock used by the sender, which holds when both run on
/// one machine; the delays are meaningless otherwise.
pub(crate) fn receive(socket: &UdpSocket, args: &RecvArgs, clock: &Clock) -> Result<RecvReport> {
    socket.set_read_timeout(Some(POLL)).context(|| "setting the read timeout".to_string())?;
    let bind = socket.local_addr().context(|| "reading the local address".to_string())?;
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let mut analyzer = UdpAnalyzer::new();
    let started = Instant::now();
    let mut last_arrival: Option<Instant> = None;
    let mut session: Option<u32> = None;
    let mut peer: Option<SocketAddr> = None;
    let mut fin_count: Option<u64> = None;
    let mut ignored = 0u64;
    let mut bytes = 0u64;
    let mut first_ns: Option<u64> = None;
    let mut first_bytes = 0u64;
    let mut last_ns = 0u64;

    let end_reason = loop {
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                // Stamp the arrival before anything else is done with it.
                let recv_ns = clock.now_ns();
                let valid = UdpHeader::decode(&buf[..n])
                    .ok()
                    .filter(|h| session.is_none_or(|s| s == h.session));
                match valid {
                    Some(header) => {
                        session = Some(header.session);
                        peer.get_or_insert(from);
                        last_arrival = Some(Instant::now());
                        match header.kind {
                            UdpKind::Fin => {
                                // The first count wins, and a count past the
                                // limit is corrupt; neither may replace a good one.
                                if fin_count.is_none() && header.seq <= MAX_SEQ {
                                    fin_count = Some(header.seq);
                                } else if header.seq > MAX_SEQ {
                                    ignored += 1;
                                }
                            }
                            UdpKind::Data => {
                                if analyzer.record(header.seq, header.send_ns, recv_ns) {
                                    bytes += n as u64;
                                    if first_ns.is_none() {
                                        first_ns = Some(recv_ns);
                                        first_bytes = n as u64;
                                    }
                                    last_ns = recv_ns;
                                } else {
                                    ignored += 1;
                                }
                            }
                        }
                    }
                    None => ignored += 1,
                }
            }
            Err(e) if is_timeout(&e) => {}
            // Windows reports an ICMP error for an earlier send on this socket
            // as a failed receive; the receiver never sends, so ignore it.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
            Err(e) => return Err(Error::Io { context: "receiving".into(), source: e }),
        }

        let now = Instant::now();
        if args.max_duration.is_some_and(|max| now.duration_since(started) >= max) {
            break EndReason::MaxDuration;
        }
        match last_arrival {
            None => {
                if now.duration_since(started) >= args.start_timeout {
                    break EndReason::StartTimeout;
                }
            }
            Some(last) => {
                let quiet = now.duration_since(last);
                let expected = fin_count.or(args.expect);
                if expected.is_some_and(|sent| analyzer.unique() >= sent) && quiet >= args.settle {
                    break EndReason::AllReceived;
                }
                if quiet >= args.idle_timeout {
                    break EndReason::IdleTimeout;
                }
            }
        }
    };

    let (announced, sent_source) = match (fin_count, args.expect) {
        (Some(n), _) => (n, SentSource::Fin),
        (None, Some(n)) => (n, SentSource::Expect),
        (None, None) => (0, SentSource::MaxSeq),
    };
    let analysis = analyzer.finish(announced);
    let span_ns = first_ns.map(|first| last_ns - first).filter(|&s| s > 0);
    Ok(RecvReport {
        bind: bind.to_string(),
        peer: peer.map(|p| p.to_string()),
        session,
        sent: analysis.sent,
        sent_source,
        received: analysis.received,
        lost: analysis.lost,
        loss_rate: analysis.loss_rate,
        loss_bursts: analysis.loss_bursts,
        duplicates: analysis.duplicates,
        reordering: analysis.reordering,
        one_way_delay_ms: analysis.delay,
        inter_arrival_ms: analysis.inter_arrival,
        jitter_ms: analysis.jitter_ms,
        bytes_received: bytes,
        arrival_span_s: span_ns.map(|s| s as f64 / 1e9),
        // The first datagram arrived at the start of the span, so only the
        // bytes after it were received during it.
        receive_rate_bps: span_ns
            .map(|s| bytes.saturating_sub(first_bytes) as f64 * 8.0 / (s as f64 / 1e9)),
        ignored_datagrams: ignored,
        end_reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recv_args() -> RecvArgs {
        RecvArgs {
            expect: None,
            idle_timeout: Duration::from_secs(5),
            settle: Duration::from_millis(100),
            start_timeout: Duration::from_secs(20),
            max_duration: Some(Duration::from_secs(60)),
        }
    }

    /// Sender and receiver in one process, over loopback. Each builds its own
    /// clock, as two processes would.
    #[test]
    fn loopback_run_has_no_loss_and_plausible_delays() {
        let socket = bind_socket("127.0.0.1:0".parse().unwrap(), 4 << 20).unwrap();
        let target = socket.local_addr().unwrap();
        let receiver = std::thread::spawn(move || {
            let clock = Clock::new();
            receive(&socket, &recv_args(), &clock).unwrap()
        });
        let clock = Clock::new();
        let sent = send(
            &SendArgs {
                target,
                bind: Some("127.0.0.1:0".parse().unwrap()),
                count: 300,
                rate: 1000.0,
                size: 200,
            },
            &clock,
        )
        .unwrap();
        let report = receiver.join().unwrap();

        assert_eq!(sent.packets_sent, 300);
        assert_eq!(sent.send_errors, 0);
        assert_eq!(report.sent, 300);
        assert!(matches!(report.sent_source, SentSource::Fin));
        assert!(matches!(report.end_reason, EndReason::AllReceived));
        assert_eq!((report.received, report.lost, report.duplicates), (300, 0, 0));
        assert_eq!(report.loss_rate, Some(0.0));
        assert_eq!(report.reordering.reordered, 0);
        assert!(report.loss_bursts.histogram.is_empty());
        assert_eq!(report.bytes_received, 300 * 200);

        // Loopback delay is microseconds. The bounds are far wider than that
        // so a loaded CI runner passes; they still catch an unsynchronised
        // clock, which would show a delay of seconds or a negative one.
        let delay = report.one_way_delay_ms.unwrap();
        assert_eq!(delay.count, 300);
        assert!(delay.min > -1.0, "min {}", delay.min);
        assert!(delay.p50 < 100.0, "p50 {}", delay.p50);
        assert!(delay.max < 5_000.0, "max {}", delay.max);
        assert!(delay.min <= delay.p50 && delay.p50 <= delay.p99 && delay.p99 <= delay.max);
        assert!(delay.min <= delay.mean && delay.mean <= delay.max);
        assert!(report.inter_arrival_ms.unwrap().count == 299);
        assert!(report.jitter_ms >= 0.0);
    }

    #[test]
    fn start_timeout_reports_total_loss_when_the_count_is_known() {
        let socket = bind_socket("127.0.0.1:0".parse().unwrap(), 0).unwrap();
        let args =
            RecvArgs { expect: Some(10), start_timeout: Duration::from_millis(150), ..recv_args() };
        let report = receive(&socket, &args, &Clock::new()).unwrap();
        assert!(matches!(report.end_reason, EndReason::StartTimeout));
        assert_eq!((report.sent, report.received, report.lost), (10, 0, 10));
        assert_eq!(report.loss_rate, Some(1.0));
        assert_eq!(report.loss_bursts.histogram.len(), 1);
        assert!(report.one_way_delay_ms.is_none());
        assert!(report.peer.is_none());
    }

    #[test]
    fn hearing_nothing_without_a_count_is_not_reported_as_zero_loss() {
        let socket = bind_socket("127.0.0.1:0".parse().unwrap(), 0).unwrap();
        let args = RecvArgs { start_timeout: Duration::from_millis(100), ..recv_args() };
        let report = receive(&socket, &args, &Clock::new()).unwrap();
        assert!(matches!(report.end_reason, EndReason::StartTimeout));
        assert!(matches!(report.sent_source, SentSource::MaxSeq));
        assert_eq!((report.sent, report.loss_rate), (0, None));
    }

    #[test]
    fn foreign_datagrams_are_ignored() {
        let socket = bind_socket("127.0.0.1:0".parse().unwrap(), 0).unwrap();
        let target = socket.local_addr().unwrap();
        let args =
            RecvArgs { expect: Some(0), start_timeout: Duration::from_millis(300), ..recv_args() };
        // The socket is bound, so these wait in its buffer until `receive` runs.
        let noise = UdpSocket::bind("127.0.0.1:0").unwrap();
        noise.send_to(b"hello", target).unwrap();
        noise.send_to(&[0u8; 40], target).unwrap();
        let report = receive(&socket, &args, &Clock::new()).unwrap();
        assert_eq!(report.ignored_datagrams, 2);
        assert_eq!(report.received, 0);
    }

    #[test]
    fn a_corrupt_end_of_run_count_is_ignored_and_the_first_good_one_wins() {
        let socket = bind_socket("127.0.0.1:0".parse().unwrap(), 0).unwrap();
        let target = socket.local_addr().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut buf = [0u8; UDP_HEADER_LEN];
        for seq in [3, u64::MAX, 1_000] {
            UdpHeader { kind: UdpKind::Fin, session: 7, seq, send_ns: 0 }.encode(&mut buf);
            sender.send_to(&buf, target).unwrap();
        }
        let args = RecvArgs { idle_timeout: Duration::from_millis(300), ..recv_args() };
        let report = receive(&socket, &args, &Clock::new()).unwrap();
        assert_eq!((report.sent, report.lost), (3, 3));
        assert!(matches!(report.sent_source, SentSource::Fin));
        assert_eq!(report.ignored_datagrams, 1);
        // Reaching here at all shows the run did not walk 2^64 sequence numbers.
    }

    #[test]
    fn size_below_the_header_is_a_usage_error() {
        let args = SendArgs {
            target: "127.0.0.1:9".parse().unwrap(),
            bind: None,
            count: 1,
            rate: 0.0,
            size: UDP_HEADER_LEN - 1,
        };
        assert!(matches!(send(&args, &Clock::new()), Err(Error::Usage(_))));
    }
}
