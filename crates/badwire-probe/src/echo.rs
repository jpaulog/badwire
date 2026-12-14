// SPDX-License-Identifier: MIT OR Apache-2.0
//! `echo` mode: the server side for the other modes. It returns every TCP byte
//! and every UDP datagram to its sender, and accepts the connections that
//! `connect` makes.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::error::{Context, Error, Result, is_reset, is_timeout};
use crate::udp::bind_socket;

/// How long a blocked call waits before it checks whether to stop.
const POLL: Duration = Duration::from_millis(50);

/// How many ports [`bind_pair`] tries for TCP and UDP together.
const PORT_ATTEMPTS: u8 = 64;

/// The first port of the dynamic range, from which [`candidate_port`] picks:
/// the IANA range 49152-65535, which is also the Windows default.
const DYNAMIC_FIRST: u16 = 49_152;

/// The number of ports in the dynamic range.
const DYNAMIC_LEN: u32 = 16_384;

/// The step between candidate ports. It is odd, so the candidates visit every
/// port of the range before one repeats, and close to the range length divided
/// by the golden ratio, so successive candidates land far apart.
const CANDIDATE_STEP: u32 = 10_127;

/// The port to try at `attempt` (1 and up) after the system's choice `first`
/// failed for the other protocol.
fn candidate_port(first: u16, attempt: u16) -> u16 {
    let offset = (u32::from(first) + u32::from(attempt) * CANDIDATE_STEP) % DYNAMIC_LEN;
    u16::try_from(offset).map_or(DYNAMIC_FIRST, |offset| DYNAMIC_FIRST + offset)
}

/// Binds UDP and TCP to one port of `addr`'s IP address.
///
/// The system chooses the first port, for UDP. Windows hands out ports in
/// sequence, separately for each protocol, and excludes ranges of ports for
/// one protocol only (Hyper-V and WSL reserve such ranges for TCP or for UDP).
/// When the port it chose for UDP cannot take TCP, the ports after it often
/// cannot either, so asking it again can fail every time. The later candidates
/// are therefore spread over the dynamic range by [`candidate_port`] and bound
/// explicitly for both protocols.
fn bind_pair<U, T>(
    addr: SocketAddr,
    mut bind_udp: impl FnMut(SocketAddr) -> Result<U>,
    udp_port: impl Fn(&U) -> Result<u16>,
    mut bind_tcp: impl FnMut(SocketAddr) -> io::Result<T>,
) -> Result<(T, U)> {
    let mut port_addr = addr;
    port_addr.set_port(0);
    // A failure here is not about the port, so no other port would help.
    let udp = bind_udp(port_addr)?;
    let first = udp_port(&udp)?;
    port_addr.set_port(first);
    let mut last_error = match bind_tcp(port_addr) {
        Ok(tcp) => return Ok((tcp, udp)),
        Err(source) => Error::Io { context: format!("binding TCP {port_addr}"), source },
    };
    drop(udp);
    for attempt in 1..u16::from(PORT_ATTEMPTS) {
        port_addr.set_port(candidate_port(first, attempt));
        let udp = match bind_udp(port_addr) {
            Ok(udp) => udp,
            Err(error) => {
                last_error = error;
                continue;
            }
        };
        match bind_tcp(port_addr) {
            Ok(tcp) => return Ok((tcp, udp)),
            Err(source) => {
                last_error = Error::Io { context: format!("binding TCP {port_addr}"), source };
            }
        }
    }
    Err(match last_error {
        Error::Io { context, source } => Error::Io {
            context: format!(
                "no port of the {PORT_ATTEMPTS} tried is free for both TCP and UDP; last, {context}"
            ),
            source,
        },
        other @ Error::Usage(_) => other,
    })
}

/// The sockets of an echo server.
#[derive(Debug)]
pub(crate) struct Listeners {
    tcp: TcpListener,
    udp: UdpSocket,
}

impl Listeners {
    /// Binds TCP and UDP to `addr`. With port 0 both get the same, free port.
    pub(crate) fn bind(addr: SocketAddr) -> Result<Self> {
        if addr.port() != 0 {
            let tcp = TcpListener::bind(addr).context(|| format!("binding TCP {addr}"))?;
            return Ok(Self { tcp, udp: bind_socket(addr, 0)? });
        }
        let (tcp, udp) = bind_pair(
            addr,
            |addr| bind_socket(addr, 0),
            |udp| Ok(udp.local_addr().context(|| "reading the UDP address".to_string())?.port()),
            TcpListener::bind,
        )?;
        Ok(Self { tcp, udp })
    }

    /// The address both sockets listen on.
    pub(crate) fn local_addr(&self) -> Result<SocketAddr> {
        self.tcp.local_addr().context(|| "reading the address".to_string())
    }
}

/// Settings of the echo server.
#[derive(Debug, Clone)]
pub(crate) struct EchoArgs {
    /// Stop after this long, or run until the process is killed if `None`.
    pub(crate) duration: Option<Duration>,
}

/// What the echo server did.
#[derive(Debug, Serialize)]
pub(crate) struct EchoReport {
    /// The address both protocols listened on.
    pub(crate) bind: String,
    /// TCP connections accepted.
    pub(crate) tcp_connections: u64,
    /// TCP bytes returned.
    pub(crate) tcp_bytes_echoed: u64,
    /// UDP datagrams returned.
    pub(crate) udp_datagrams_echoed: u64,
    /// UDP payload bytes returned.
    pub(crate) udp_bytes_echoed: u64,
}

#[derive(Default)]
struct Counters {
    connections: AtomicU64,
    tcp_bytes: AtomicU64,
    datagrams: AtomicU64,
    udp_bytes: AtomicU64,
}

fn serve_connection(mut stream: TcpStream, stop: &AtomicBool, counters: &Counters) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_nonblocking(false);
    if stream.set_read_timeout(Some(POLL)).is_err() {
        return;
    }
    let mut buf = vec![0u8; 64 * 1024];
    while !stop.load(Ordering::Relaxed) {
        match stream.read(&mut buf) {
            Ok(0) => {
                // The client finished sending: let it see the end too.
                let _ = stream.shutdown(Shutdown::Write);
                return;
            }
            Ok(n) => {
                if stream.write_all(&buf[..n]).is_err() {
                    return;
                }
                counters.tcp_bytes.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(e) if is_timeout(&e) || e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// Echoes datagrams until `stop`. Returns the error that ended it early.
fn serve_udp(socket: &UdpSocket, stop: &AtomicBool, counters: &Counters) -> Option<io::Error> {
    if let Err(e) = socket.set_read_timeout(Some(POLL)) {
        return Some(e);
    }
    let mut buf = vec![0u8; 65_535];
    while !stop.load(Ordering::Relaxed) {
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                if socket.send_to(&buf[..n], from).is_ok() {
                    counters.datagrams.fetch_add(1, Ordering::Relaxed);
                    counters.udp_bytes.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
            Err(e) if is_timeout(&e) || e.kind() == io::ErrorKind::ConnectionReset => {}
            Err(e) => return Some(e),
        }
    }
    None
}

/// Serves until `args.duration` passes or `stop` is set.
///
/// A connection whose client has stopped reading can leave its thread blocked
/// in a write that the operating system will not abandon. Such threads are not
/// waited for: the report is made without them and they end with the process.
pub(crate) fn serve(
    listeners: Listeners,
    args: &EchoArgs,
    stop: &AtomicBool,
) -> Result<EchoReport> {
    let bind = listeners.local_addr()?;
    let counters = Arc::new(Counters::default());
    let local_stop = Arc::new(AtomicBool::new(false));
    listeners
        .tcp
        .set_nonblocking(true)
        .context(|| "making the listener non-blocking".to_string())?;
    let udp_thread = {
        let udp = listeners.udp.try_clone().context(|| "cloning the UDP socket".to_string())?;
        let (local_stop, counters) = (Arc::clone(&local_stop), Arc::clone(&counters));
        std::thread::spawn(move || serve_udp(&udp, &local_stop, &counters))
    };
    let started = Instant::now();
    let mut failure: Option<Error> = None;
    loop {
        if stop.load(Ordering::Relaxed) || args.duration.is_some_and(|d| started.elapsed() >= d) {
            break;
        }
        if udp_thread.is_finished() {
            break;
        }
        match listeners.tcp.accept() {
            Ok((stream, _)) => {
                counters.connections.fetch_add(1, Ordering::Relaxed);
                let (local_stop, counters) = (Arc::clone(&local_stop), Arc::clone(&counters));
                std::thread::spawn(move || serve_connection(stream, &local_stop, &counters));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            // A connection that was reset before it was accepted is not a
            // reason to stop serving.
            Err(e) if is_reset(&e) => {}
            Err(source) => {
                failure = Some(Error::Io { context: "accepting a connection".into(), source });
                break;
            }
        }
    }
    local_stop.store(true, Ordering::Relaxed);
    if let Ok(Some(source)) = udp_thread.join() {
        failure.get_or_insert(Error::Io { context: "serving UDP".into(), source });
    }
    if let Some(failure) = failure {
        return Err(failure);
    }
    Ok(EchoReport {
        bind: bind.to_string(),
        tcp_connections: counters.connections.load(Ordering::Relaxed),
        tcp_bytes_echoed: counters.tcp_bytes.load(Ordering::Relaxed),
        udp_datagrams_echoed: counters.datagrams.load(Ordering::Relaxed),
        udp_bytes_echoed: counters.udp_bytes.load(Ordering::Relaxed),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echoes_tcp_and_udp_on_one_port() {
        let listeners = Listeners::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listeners.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let server = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                serve(listeners, &EchoArgs { duration: None }, &stop).unwrap()
            })
        };

        let mut tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        tcp.write_all(b"hello tcp").unwrap();
        let mut back = [0u8; 9];
        tcp.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"hello tcp");
        tcp.shutdown(Shutdown::Write).unwrap();
        let mut rest = Vec::new();
        tcp.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty());

        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        udp.send_to(b"hello udp", addr).unwrap();
        let mut buf = [0u8; 32];
        let (n, from) = udp.recv_from(&mut buf).unwrap();
        assert_eq!((&buf[..n], from), (&b"hello udp"[..], addr));

        stop.store(true, Ordering::Relaxed);
        let report = server.join().unwrap();
        assert_eq!(report.tcp_connections, 1);
        assert_eq!(report.tcp_bytes_echoed, 9);
        assert_eq!((report.udp_datagrams_echoed, report.udp_bytes_echoed), (1, 9));
    }

    #[test]
    fn binding_port_zero_is_reliable() {
        for _ in 0..40 {
            let listeners = Listeners::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            assert_ne!(listeners.local_addr().unwrap().port(), 0);
        }
    }

    /// Windows hands out UDP ports with port 0 in sequence. When the ports
    /// after the cursor cannot take TCP, as in a range Windows excludes for
    /// TCP only, every next port from the allocator fails too. Ports held by
    /// TCP listeners stand in for such a range here; on a system that hands
    /// out ports at random the test passes without reaching that case.
    #[test]
    fn binding_port_zero_skips_a_run_of_ports_unusable_for_tcp() {
        let cursor = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        // More ports than the 32 that the allocator was asked for before.
        let held: Vec<TcpListener> = (1..=40u16)
            .filter_map(|offset| cursor.checked_add(offset))
            .filter_map(|port| TcpListener::bind(("127.0.0.1", port)).ok())
            .collect();
        let listeners = Listeners::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = listeners.local_addr().unwrap().port();
        assert_ne!(port, 0);
        assert!(held.iter().all(|l| l.local_addr().unwrap().port() != port));
    }

    /// A system that hands out UDP ports with port 0 in sequence, as Windows
    /// does, and refuses some ports for each protocol.
    struct FakeNet {
        cursor: std::cell::Cell<u16>,
        udp_refused: fn(u16) -> bool,
        tcp_refused: fn(u16) -> bool,
        tcp_tries: std::cell::Cell<u32>,
    }

    impl FakeNet {
        fn new(cursor: u16, udp_refused: fn(u16) -> bool, tcp_refused: fn(u16) -> bool) -> Self {
            let (cursor, tcp_tries) = (std::cell::Cell::new(cursor), std::cell::Cell::new(0));
            Self { cursor, udp_refused, tcp_refused, tcp_tries }
        }

        fn bind(&self) -> Result<(u16, u16)> {
            let refused = || io::Error::from(io::ErrorKind::PermissionDenied);
            bind_pair(
                "127.0.0.1:0".parse().unwrap(),
                |addr| {
                    let port = match addr.port() {
                        0 => loop {
                            let next = self.cursor.get().checked_add(1).unwrap_or(49152);
                            self.cursor.set(next);
                            if !(self.udp_refused)(next) {
                                break next;
                            }
                        },
                        port if (self.udp_refused)(port) => {
                            return Err::<u16, _>(refused()).context(|| "binding UDP".into());
                        }
                        port => port,
                    };
                    Ok(port)
                },
                |port| Ok(*port),
                |addr| {
                    self.tcp_tries.set(self.tcp_tries.get() + 1);
                    if (self.tcp_refused)(addr.port()) { Err(refused()) } else { Ok(addr.port()) }
                },
            )
        }
    }

    #[test]
    fn a_block_refused_for_tcp_after_the_udp_cursor_is_skipped() {
        // Wider than any number of attempts: asking the allocator again
        // would stay inside it.
        let net = FakeNet::new(49_999, |_| false, |p| (50_000..51_000).contains(&p));
        let (tcp, udp) = net.bind().unwrap();
        assert_eq!(tcp, udp);
        assert!(!(50_000..51_000).contains(&tcp), "port {tcp}");
    }

    #[test]
    fn blocks_refused_for_either_protocol_are_skipped() {
        let net = FakeNet::new(
            53_999,
            |p| (54_000..56_000).contains(&p),
            |p| (56_000..58_000).contains(&p) || p % 3 == 0,
        );
        let (tcp, udp) = net.bind().unwrap();
        assert_eq!(tcp, udp);
        assert!(!(54_000..58_000).contains(&tcp) && tcp % 3 != 0, "port {tcp}");
    }

    #[test]
    fn a_candidate_refused_for_udp_is_skipped() {
        // The system offers 56000, which TCP refuses; the first candidate
        // after it is refused for UDP.
        assert_eq!(candidate_port(56_000, 1), 49_743);
        let net = FakeNet::new(55_999, |p| p == 49_743, |p| p == 56_000);
        let (tcp, udp) = net.bind().unwrap();
        assert_eq!((tcp, udp), (candidate_port(56_000, 2), candidate_port(56_000, 2)));
        assert_eq!(net.tcp_tries.get(), 2);
    }

    fn assert_no_port_error(error: &Error, last: &str) {
        assert!(matches!(error, Error::Io { .. }), "{error:?}");
        let text = error.to_string();
        assert!(text.starts_with("no port of the 64 tried is free for both TCP and UDP"), "{text}");
        assert!(text.contains(last), "{text}");
    }

    #[test]
    fn no_port_free_for_tcp_is_an_error_after_bounded_attempts() {
        let net = FakeNet::new(50_000, |_| false, |_| true);
        assert_no_port_error(&net.bind().unwrap_err(), "binding TCP");
        assert_eq!(net.tcp_tries.get(), u32::from(PORT_ATTEMPTS));
    }

    #[test]
    fn no_candidate_free_for_udp_is_an_error_after_bounded_attempts() {
        // The system's own UDP port (40001) is refused for TCP, and every
        // candidate in the dynamic range is refused for UDP.
        let net = FakeNet::new(40_000, |p| p >= DYNAMIC_FIRST, |_| true);
        assert_no_port_error(&net.bind().unwrap_err(), "binding UDP");
        assert_eq!(net.tcp_tries.get(), 1);
    }

    #[test]
    fn candidates_cover_the_dynamic_range_and_jump_far() {
        for first in [0u16, 1024, 40_000, 49_152, 60_000, 65_535] {
            let ports: std::collections::BTreeSet<u16> =
                (0..16_384).map(|attempt| candidate_port(first, attempt)).collect();
            assert_eq!(ports.len(), 16_384, "first {first}");
            assert_eq!(ports.first(), Some(&49_152));
            assert_eq!(ports.last(), Some(&65_535));
            for attempt in 1..u16::from(PORT_ATTEMPTS) {
                let (a, b) = (candidate_port(first, attempt), candidate_port(first, attempt + 1));
                assert!(a.abs_diff(b) >= 1_000, "{a} then {b}");
            }
        }
    }

    #[test]
    fn stops_after_the_duration() {
        let listeners = Listeners::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let stop = AtomicBool::new(false);
        let args = EchoArgs { duration: Some(Duration::from_millis(100)) };
        let report = serve(listeners, &args, &stop).unwrap();
        assert_eq!(report.tcp_connections, 0);
    }
}
