// SPDX-License-Identifier: MIT OR Apache-2.0
//! The command line.

use std::net::SocketAddr;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Documentation of the envelope, shown by every mode's `--help`. A macro so
/// that `concat!` can join it to each mode's own text.
macro_rules! common_fields {
    () => {
        "\
OUTPUT
  One JSON document on stdout. Its envelope, common to every mode, with the
  mode's measurements in `result`:
    schema_version     Integer, 1 now. Raised when a field is removed, renamed or
                       changes meaning; adding fields does not raise it.
    tool               \"badwire-probe\".
    tool_version       Version of the tool that wrote the document.
    mode               udp, tcp, connect, echo, dns or mtu.
    role               send or recv for udp; null for the other modes.
    tag                The --tag value, or null.
    status             \"completed\", or \"not_implemented\" for dns and mtu.
    started_unix_ns    Wall-clock start of the run, nanoseconds since the Unix epoch.
    duration_s         Length of the run in seconds, from the monotonic clock.
    clock_drift_ms     This process's clock minus the wall clock, read once more at
                       the end of the run, in milliseconds (see CLOCK in `udp --help`).
                       Close to 0 normally. Negative if the system time was stepped
                       forward during the run, positive if it was stepped back; the
                       magnitude is how far. One-way delays may carry that bias.
    result             The mode's measurements; see `badwire-probe <mode> --help`.
  Durations in `result` are milliseconds, named *_ms. Summaries have count, min,
  mean, p50, p99 and max; a percentile is the nearest-rank one. A summary is null
  when there were no samples.
"
    };
}

/// The measurement and traffic tool of the badwire tests.
#[derive(Debug, Parser)]
#[command(
    name = "badwire-probe",
    version,
    about = "Traffic generator and measurement tool for badwire tests",
    long_about = "Traffic generator and measurement tool for badwire tests.\n\n\
        Every run writes one JSON document to stdout and exits 0 when the run \
        completed, whatever loss, resets or refusals it measured. Exit code 1 \
        means the run could not be carried out (an address in use, say) and the \
        reason is on stderr. Exit code 2 means a usage error or a mode that is \
        not implemented. Progress and the address a server listens on go to \
        stderr, never to stdout.",
    after_long_help = concat!("\n", common_fields!())
)]
pub(crate) struct Cli {
    /// A marker that is only carried on the command line, so that two
    /// instances can be told apart by process rules (name, command line).
    /// It is also copied to the `tag` field of the output.
    #[arg(long, global = true, value_name = "TEXT")]
    pub(crate) tag: Option<String>,

    /// Print the JSON document indented instead of on one line.
    #[arg(long, global = true)]
    pub(crate) pretty: bool,

    /// What to run.
    #[command(subcommand)]
    pub(crate) command: Command,
}

/// The modes of the tool.
#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Send or receive numbered, timestamped UDP packets and measure loss, bursts,
    /// duplicates, reordering, one-way delay and jitter.
    #[command(after_long_help = UDP_FIELDS)]
    Udp(UdpOptions),
    /// Send frames to an echo server over TCP and measure throughput per second,
    /// round-trip time and resets.
    #[command(after_long_help = TCP_FIELDS)]
    Tcp(TcpOptions),
    /// Make connection attempts at a given rate and report each outcome.
    #[command(after_long_help = CONNECT_FIELDS)]
    Connect(ConnectOptions),
    /// Run the server side for the other modes: it echoes TCP and UDP.
    #[command(after_long_help = ECHO_FIELDS)]
    Echo(EchoOptions),
    /// Not implemented yet.
    Dns(Stub),
    /// Not implemented yet.
    Mtu(Stub),
}

/// The mode a document describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// `udp`
    Udp,
    /// `tcp`
    Tcp,
    /// `connect`
    Connect,
    /// `echo`
    Echo,
    /// `dns`
    Dns,
    /// `mtu`
    Mtu,
}

impl Mode {
    /// The name used on the command line and in the output.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Connect => "connect",
            Self::Echo => "echo",
            Self::Dns => "dns",
            Self::Mtu => "mtu",
        }
    }
}

/// Arguments of a mode that is not implemented; they are accepted and ignored.
#[derive(Debug, Args)]
#[command(disable_help_flag = true)]
pub(crate) struct Stub {
    /// Ignored.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
    pub(crate) ignored: Vec<String>,
}

/// Whether the UDP run sends or receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Role {
    /// Send numbered packets.
    Send,
    /// Receive them and report.
    Recv,
}

/// Options of `udp`.
#[derive(Debug, Args)]
pub(crate) struct UdpOptions {
    /// Send packets or receive them. The receiver is the one that reports
    /// loss and delay; start it first.
    #[arg(long, value_enum)]
    pub(crate) role: Role,

    /// send: the receiver, as IP:port.
    #[arg(long, value_name = "IP:PORT", required_if_eq("role", "send"))]
    pub(crate) target: Option<SocketAddr>,

    /// send: the local address to send from. recv: the address to listen on
    /// (default 127.0.0.1:0); port 0 picks a free port, which is announced on stderr.
    #[arg(long, value_name = "IP:PORT")]
    pub(crate) bind: Option<SocketAddr>,

    /// send: number of packets to send.
    #[arg(long, default_value_t = 1000, value_name = "N")]
    pub(crate) count: u64,

    /// send: packets per second; 0 sends as fast as possible.
    #[arg(long, default_value_t = 100.0, value_name = "PPS", value_parser = parse_rate)]
    pub(crate) rate: f64,

    /// send: payload size in bytes, at least 28.
    #[arg(long, default_value_t = 64, value_name = "BYTES")]
    pub(crate) size: usize,

    /// recv: the number of packets the sender sends, for when the sender's own
    /// count is lost on the way. The sender's count wins when it arrives.
    #[arg(long, value_name = "N")]
    pub(crate) expect: Option<u64>,

    /// recv: stop this many seconds after the last arrival. It must exceed the
    /// longest delay the network under test adds.
    #[arg(long, default_value = "2", value_name = "SECONDS", value_parser = parse_secs)]
    pub(crate) idle_timeout: Duration,

    /// recv: once every packet has arrived, keep listening this many seconds
    /// for late duplicates.
    #[arg(long, default_value = "0.3", value_name = "SECONDS", value_parser = parse_secs)]
    pub(crate) settle: Duration,

    /// recv: give up if no packet arrives within this many seconds.
    #[arg(long, default_value = "30", value_name = "SECONDS", value_parser = parse_secs)]
    pub(crate) start_timeout: Duration,

    /// recv: stop after this many seconds in total; 0 for no limit.
    #[arg(long, default_value = "0", value_name = "SECONDS", value_parser = parse_secs)]
    pub(crate) max_duration: Duration,

    /// recv: socket receive buffer in bytes, so that the receiver does not drop
    /// packets the network delivered. The system may cap it. 0 keeps the default.
    #[arg(long, default_value_t = 4 << 20, value_name = "BYTES")]
    pub(crate) recv_buffer: usize,
}

/// Options of `tcp`.
#[derive(Debug, Args)]
pub(crate) struct TcpOptions {
    /// The echo server, as IP:port.
    #[arg(long, value_name = "IP:PORT")]
    pub(crate) target: SocketAddr,

    /// How many seconds to send for.
    #[arg(long, default_value = "10", value_name = "SECONDS", value_parser = parse_secs)]
    pub(crate) duration: Duration,

    /// Frame size in bytes, at least 20.
    #[arg(long, default_value_t = 1024, value_name = "BYTES")]
    pub(crate) size: usize,

    /// Frames per second; 0 sends as fast as the window allows.
    #[arg(long, default_value_t = 0.0, value_name = "FPS", value_parser = parse_rate)]
    pub(crate) rate: f64,

    /// Most bytes that may be sent and not yet echoed back. A small window
    /// measures round-trip time without queueing; a large one measures
    /// throughput.
    #[arg(long, default_value_t = 262_144, value_name = "BYTES")]
    pub(crate) window: u64,

    /// Seconds to wait for the connection.
    #[arg(long, default_value = "5", value_name = "SECONDS", value_parser = parse_secs)]
    pub(crate) connect_timeout: Duration,

    /// Seconds to wait, after sending stops, for the last frames to come back.
    #[arg(long, default_value = "5", value_name = "SECONDS", value_parser = parse_secs)]
    pub(crate) drain_timeout: Duration,
}

/// Options of `connect`.
#[derive(Debug, Args)]
pub(crate) struct ConnectOptions {
    /// The server to connect to, as IP:port. Any listener will do; `echo` is one.
    #[arg(long, value_name = "IP:PORT")]
    pub(crate) target: SocketAddr,

    /// Number of attempts (N).
    #[arg(long, default_value_t = 10, value_name = "N")]
    pub(crate) count: u64,

    /// Attempts started per second; 0 starts each as soon as a worker is free.
    #[arg(long, default_value_t = 10.0, value_name = "PER_SECOND", value_parser = parse_rate)]
    pub(crate) rate: f64,

    /// Seconds one attempt waits for the connection before it counts as timed out.
    #[arg(long, default_value = "5", value_name = "SECONDS", value_parser = parse_secs)]
    pub(crate) timeout: Duration,

    /// Seconds to watch each established connection for a reset; 0 closes it at once.
    #[arg(long, default_value = "0", value_name = "SECONDS", value_parser = parse_secs)]
    pub(crate) settle: Duration,

    /// Attempts that may be in progress at once. A slow outcome such as a
    /// timeout delays the later attempts when all workers are busy.
    #[arg(long, default_value_t = 64, value_name = "N")]
    pub(crate) concurrency: usize,
}

/// Options of `echo`.
#[derive(Debug, Args)]
pub(crate) struct EchoOptions {
    /// The address to listen on for TCP and UDP, as IP:port. Port 0 picks a
    /// free port, which is announced on stderr.
    #[arg(long, default_value = "127.0.0.1:0", value_name = "IP:PORT")]
    pub(crate) bind: SocketAddr,

    /// Stop after this many seconds and write the report; 0 serves until the
    /// process is killed, and then no report is written.
    #[arg(long, default_value = "0", value_name = "SECONDS", value_parser = parse_secs)]
    pub(crate) duration: Duration,
}

/// Parses a non-negative, finite number of seconds.
fn parse_secs(text: &str) -> Result<Duration, String> {
    let seconds: f64 = text.parse().map_err(|_| format!("`{text}` is not a number of seconds"))?;
    if !seconds.is_finite() || !(0.0..=86_400.0 * 365.0).contains(&seconds) {
        return Err(format!("`{text}` is out of range"));
    }
    Ok(Duration::from_secs_f64(seconds))
}

/// Parses a non-negative, finite rate.
fn parse_rate(text: &str) -> Result<f64, String> {
    let rate: f64 = text.parse().map_err(|_| format!("`{text}` is not a number"))?;
    // A rate of 0 means "unpaced". Anything else must keep the gap between
    // two packets within what a `Duration` holds (a rate of 1e-6 is 11 days).
    if !rate.is_finite() || rate < 0.0 || (rate > 0.0 && rate < 1e-6) {
        return Err(format!("`{text}` is out of range (0, or at least 0.000001)"));
    }
    Ok(rate)
}

/// Documentation of the `udp` JSON fields. A test checks that every field the
/// tool writes is listed here.
const UDP_FIELDS: &str = concat!(
    "\
ROLES
  The receiver (--role recv) measures and reports. The sender (--role send) reports
  only what it sent. Start the receiver first; with --bind 127.0.0.1:0 it announces
  its port on stderr as \"listening on IP:PORT\".

  Every payload starts with a 28-byte header: a magic number, a session id, a
  sequence number and the sender's send timestamp. After the last packet the
  sender sends an end-of-run datagram eight times; it carries the number of
  packets sent, so loss at the end of the run is counted.

CLOCK
  Timestamps come from a monotonic clock. Each process anchors it to the wall
  clock once, at start-up, and never reads the wall clock again, so processes on
  one machine agree to within a few microseconds provided the system time was not
  stepped or slewed between their start-ups. If it was, every delay carries that
  adjustment as a constant bias; `clock_drift_ms` in the output shows how far the
  wall clock moved during the run (check it in both documents). One-way delay is
  valid only with the sender and the receiver on the same machine. Across
  machines use the round-trip time of `tcp`. A delay includes the time the sender and the
  receiver spend in user mode before and after the network stack, which a loaded
  machine makes larger.

OUTPUT (the envelope is at the end of this text)
  --role send, the fields of `result`:
    result.target                 Receiver address, IP:port.
    result.local                  Local address the packets were sent from.
    result.session                Session id carried in every datagram.
    result.size                   Payload size in bytes.
    result.requested_count        The --count option.
    result.requested_rate_pps     The --rate option.
    result.packets_sent           Datagrams handed to the operating system.
    result.send_errors            Sequence numbers whose send call failed. The
                                  receiver counts them as lost.
    result.first_send_error       Text of the first send error, or null.
    result.bytes_sent             Payload bytes handed to the operating system.
    result.achieved_rate_pps      Packets per second between the first and the last
                                  send, or null for fewer than two packets.

  --role recv, the fields of `result`:
    result.bind                   Address the receiver listened on.
    result.peer                   Address of the first sender heard, or null.
    result.session                Session id of the run being measured, or null.
    result.sent                   Packets the sender sent. At least the highest
                                  sequence number received plus one.
    result.sent_source            Where `sent` came from: \"fin\" (the sender's
                                  end-of-run datagram), \"expect\" (the --expect
                                  option) or \"max_seq\" (the highest sequence number
                                  seen plus one, which misses a lost tail).
    result.received               Distinct packets received.
    result.lost                   sent minus received. A packet that arrives late
                                  is received, not lost.
    result.loss_rate              lost divided by sent; null when sent is 0, as when
                                  nothing arrived and no count was known.
    result.loss_bursts.count      Number of bursts: runs of consecutive lost
                                  sequence numbers, including one at the start or
                                  the end of the run.
    result.loss_bursts.max_length Length of the longest burst; 0 if none.
    result.loss_bursts.mean_length  Lost packets per burst, or null if none.
    result.loss_bursts.histogram  Array, ascending by length, of bursts by length:
    result.loss_bursts.histogram[].length   Burst length in packets.
    result.loss_bursts.histogram[].count    Number of bursts of that length.
    result.duplicates             Extra copies of a packet already received.
                                  Duplicates are not counted again as received, as
                                  reordered, or in the delay figures.
    result.reordering.reordered   Packets that arrived after a packet with a higher
                                  sequence number. A jump forward is loss, not
                                  reordering.
    result.reordering.reordered_ratio  reordered divided by received, or null.
    result.reordering.max_extent  Largest extent. The extent of a reordered packet
                                  is the highest sequence number received before
                                  it, minus its own: arrival order 0 5 1 gives the
                                  late packet 1 an extent of 4.
    result.reordering.mean_extent Mean extent over the reordered packets, or null.
    result.one_way_delay_ms       One-way delay of the first copy of each packet: its
                                  arrival time minus the send time in its payload.
                                  May be negative if the clocks disagree, which is
                                  shown rather than hidden. A summary, null if
                                  nothing arrived, with the fields:
    result.one_way_delay_ms.count   Number of samples.
    result.one_way_delay_ms.min     Smallest.
    result.one_way_delay_ms.mean    Arithmetic mean.
    result.one_way_delay_ms.p50     Median (nearest rank).
    result.one_way_delay_ms.p99     99th percentile (nearest rank).
    result.one_way_delay_ms.max     Largest.
    result.inter_arrival_ms       Time between the arrivals of consecutive distinct
                                  packets, in arrival order: a summary, null for
                                  fewer than two arrivals, with the fields:
    result.inter_arrival_ms.count
    result.inter_arrival_ms.min
    result.inter_arrival_ms.mean
    result.inter_arrival_ms.p50
    result.inter_arrival_ms.p99
    result.inter_arrival_ms.max
    result.jitter_ms              Interarrival jitter as RFC 3550 section 6.4.1
                                  defines it, J += (|D| - J) / 16, with D the
                                  difference of the one-way delays of consecutive
                                  packets, at the end of the run.
    result.bytes_received         Payload bytes of all probe datagrams received,
                                  duplicates included.
    result.arrival_span_s         Seconds from the first to the last arrival, or
                                  null for fewer than two arrivals.
    result.receive_rate_bps       Bits per second over that span, counting the bytes
                                  that arrived after the first packet; or null.
    result.ignored_datagrams      Datagrams that were not probe datagrams of this
                                  run, or whose sequence number is out of range.
    result.end_reason             Why the receiver stopped: \"all_received\" (every
                                  packet arrived and --settle passed),
                                  \"idle_timeout\", \"start_timeout\" or \"max_duration\".
",
    common_fields!()
);

/// Documentation of the `tcp` JSON fields.
const TCP_FIELDS: &str = concat!(
    "\
HOW IT WORKS
  The client sends length-prefixed frames, each stamped with its send time, and the
  echo server returns them byte for byte. The round-trip time of a frame is the
  time from just before it is written to the arrival of its last byte back, both
  read on this process's clock. Throughput is counted per second of the run, which
  starts when the connection is established. The server is `badwire-probe echo`.

OUTPUT (the envelope is at the end of this text), the fields of `result`:
    result.target               Echo server address.
    result.local                Local address, or null if never connected.
    result.size                 Frame size in bytes.
    result.requested_duration_s The --duration option.
    result.requested_rate_fps   The --rate option.
    result.window_bytes         The --window option.
    result.connect_ms           Time to establish the connection, or null.
    result.end                  How the run ended: \"completed\" (every frame came
                                back), \"reset\", \"closed_by_peer\" (orderly close
                                before every frame came back), \"stalled\" (frames
                                still missing after --drain-timeout),
                                \"connect_refused\", \"connect_timed_out\" or \"error\".
    result.reset                Null unless the connection was reset:
    result.reset.phase          \"connect\", \"send\" or \"receive\": what saw it.
    result.reset.at_s           Seconds after the connection was established.
    result.reset.second         Index of the entry of per_second it falls in.
    result.reset.bytes_sent     Bytes written before the reset.
    result.reset.bytes_received Bytes read back before the reset.
    result.reset.error          The operating system's error text.
    result.error                Error text when end is \"error\", \"connect_refused\" or
                                \"connect_timed_out\"; otherwise null.
    result.frames_sent          Frames written.
    result.frames_received      Frames read back whole.
    result.bytes_sent           Bytes written.
    result.bytes_received       Bytes read back.
    result.elapsed_s            Seconds from the connection to the end of the run.
    result.send_rate_bps        bytes_sent in bits per second over elapsed_s.
    result.receive_rate_bps     bytes_received in bits per second over elapsed_s.
    result.rtt_ms               Round-trip time of every frame that came back: a
                                summary, or null if none did, with the fields:
    result.rtt_ms.count         Number of frames.
    result.rtt_ms.min
    result.rtt_ms.mean
    result.rtt_ms.p50
    result.rtt_ms.p99
    result.rtt_ms.max
    result.per_second           Array with one entry per second of the run:
    result.per_second[].second          Index of the second, from 0.
    result.per_second[].bytes_sent      Bytes written in that second.
    result.per_second[].bytes_received  Bytes read back in that second.
    result.per_second[].frames_received Frames that came back whole in that second.
    result.per_second[].rtt_ms          Round-trip times of those frames: a summary, or
                                        null if no frame came back that second.
    result.per_second[].rtt_ms.count
    result.per_second[].rtt_ms.min
    result.per_second[].rtt_ms.mean
    result.per_second[].rtt_ms.p50
    result.per_second[].rtt_ms.p99
    result.per_second[].rtt_ms.max
",
    common_fields!()
);

/// Documentation of the `connect` JSON fields.
const CONNECT_FIELDS: &str = concat!(
    "\
OUTPUT (the envelope is at the end of this text), the fields of `result`:
    result.target               Server address.
    result.requested_count      The --count option.
    result.requested_rate_per_s The --rate option.
    result.timeout_ms           The --timeout option in milliseconds.
    result.settle_ms            The --settle option in milliseconds.
    result.counts.success       Attempts that connected and, with --settle, were
                                not reset.
    result.counts.refused       Attempts the peer refused.
    result.counts.timed_out     Attempts with no answer within --timeout.
    result.counts.reset         Attempts reset while connecting or during --settle.
    result.counts.error         Other failures, such as an unreachable network.
    result.duration_ms          Duration of every attempt: a summary, or null if
                                there were no attempts, with the fields:
    result.duration_ms.count
    result.duration_ms.min
    result.duration_ms.mean
    result.duration_ms.p50
    result.duration_ms.p99
    result.duration_ms.max
    result.success_duration_ms  The same, for the successful attempts only.
    result.success_duration_ms.count
    result.success_duration_ms.min
    result.success_duration_ms.mean
    result.success_duration_ms.p50
    result.success_duration_ms.p99
    result.success_duration_ms.max
    result.attempts             Array, one entry per attempt, by index:
    result.attempts[].index         Index of the attempt, from 0.
    result.attempts[].scheduled_ms  When it was due, from the start of the run.
    result.attempts[].started_ms    When it started; later than scheduled_ms if
                                    all --concurrency workers were busy.
    result.attempts[].outcome       \"success\", \"refused\", \"timed_out\", \"reset\" or
                                    \"error\".
    result.attempts[].duration_ms   Time from the start of the attempt to its
                                    outcome: the handshake for success, the wait
                                    for the others.
    result.attempts[].error         Operating system error text, or null for success.
",
    common_fields!()
);

/// Documentation of the `echo` JSON fields.
const ECHO_FIELDS: &str = concat!(
    "\
The server prints \"listening on IP:PORT\" on stderr once it accepts traffic. TCP and
UDP use the same port number. The report is written when --duration ends; a server
that is killed writes none.

OUTPUT (the envelope is at the end of this text), the fields of `result`:
    result.bind                  Address both protocols listened on.
    result.tcp_connections       TCP connections accepted.
    result.tcp_bytes_echoed      TCP bytes returned.
    result.udp_datagrams_echoed  UDP datagrams returned.
    result.udp_bytes_echoed      UDP payload bytes returned.
",
    common_fields!()
);

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_command_line_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn tag_is_accepted_before_and_after_the_mode() {
        let a = Cli::try_parse_from(["badwire-probe", "--tag", "a", "echo"]).unwrap();
        let b = Cli::try_parse_from(["badwire-probe", "echo", "--tag", "b"]).unwrap();
        assert_eq!((a.tag.as_deref(), b.tag.as_deref()), (Some("a"), Some("b")));
    }

    #[test]
    fn udp_send_needs_a_target_and_recv_does_not() {
        assert!(Cli::try_parse_from(["badwire-probe", "udp", "--role", "send"]).is_err());
        assert!(Cli::try_parse_from(["badwire-probe", "udp", "--role", "recv"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "badwire-probe",
                "udp",
                "--role",
                "send",
                "--target",
                "127.0.0.1:9"
            ])
            .is_ok()
        );
    }

    #[test]
    fn stubs_accept_any_arguments() {
        assert!(
            Cli::try_parse_from(["badwire-probe", "dns", "--server", "1.1.1.1", "x.test"]).is_ok()
        );
        assert!(Cli::try_parse_from(["badwire-probe", "mtu"]).is_ok());
    }

    #[test]
    fn durations_reject_nonsense() {
        assert!(parse_secs("1.5").is_ok());
        assert!(parse_secs("-1").is_err());
        assert!(parse_secs("nan").is_err());
        assert!(parse_secs("abc").is_err());
        assert!(parse_rate("inf").is_err());
        assert!(parse_rate("1e-300").is_err());
        assert!(parse_rate("0").is_ok());
        assert!(parse_rate("0.5").is_ok());
    }

    #[test]
    fn udp_help_is_the_long_help_with_the_fields() {
        let mut command = Cli::command();
        let udp = command.find_subcommand_mut("udp").unwrap();
        let help = udp.render_long_help().to_string();
        assert!(help.contains("result.loss_bursts.histogram[].length"), "{help}");
    }
}
