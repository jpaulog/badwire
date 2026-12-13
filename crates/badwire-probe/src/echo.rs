// SPDX-License-Identifier: MIT OR Apache-2.0
//! `echo` mode: the server side for the other modes. It returns every TCP byte
//! and every UDP datagram to its sender, and accepts the connections that
//! `connect` makes.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::error::{Context, Error, Result, is_timeout};
use crate::udp::bind_socket;

/// How long a blocked call waits before it checks whether to stop.
const POLL: Duration = Duration::from_millis(50);

/// The sockets of an echo server.
#[derive(Debug)]
pub(crate) struct Listeners {
    tcp: TcpListener,
    udp: UdpSocket,
}

impl Listeners {
    /// Binds TCP and UDP to `addr`. With port 0 both get the same, free port.
    pub(crate) fn bind(addr: SocketAddr) -> Result<Self> {
        let mut last_error = None;
        for _ in 0..16 {
            let tcp = TcpListener::bind(addr).context(|| format!("binding TCP {addr}"))?;
            let port = tcp.local_addr().context(|| "reading the TCP address".to_string())?.port();
            let mut udp_addr = addr;
            udp_addr.set_port(port);
            match bind_socket(udp_addr, 0) {
                Ok(udp) => return Ok(Self { tcp, udp }),
                // With port 0 the UDP port can be taken by another program:
                // try a new TCP port.
                Err(e) if addr.port() == 0 => last_error = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last_error.unwrap_or_else(|| Error::Usage("no free port for TCP and UDP".into())))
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

fn serve_udp(socket: &UdpSocket, stop: &AtomicBool, counters: &Counters) {
    if socket.set_read_timeout(Some(POLL)).is_err() {
        return;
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
            Err(_) => return,
        }
    }
}

/// Serves until `args.duration` passes or `stop` is set.
pub(crate) fn serve(
    listeners: Listeners,
    args: &EchoArgs,
    stop: &AtomicBool,
) -> Result<EchoReport> {
    let bind = listeners.local_addr()?;
    let counters = Counters::default();
    listeners
        .tcp
        .set_nonblocking(true)
        .context(|| "making the listener non-blocking".to_string())?;
    let started = Instant::now();
    let local_stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| serve_udp(&listeners.udp, &local_stop, &counters));
        loop {
            if stop.load(Ordering::Relaxed) || args.duration.is_some_and(|d| started.elapsed() >= d)
            {
                break;
            }
            match listeners.tcp.accept() {
                Ok((stream, _)) => {
                    counters.connections.fetch_add(1, Ordering::Relaxed);
                    scope.spawn(|| serve_connection(stream, &local_stop, &counters));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // A connection that was reset before it was accepted is not a
                // reason to stop serving.
                Err(e) if crate::error::is_reset(&e) => {}
                Err(_) => break,
            }
        }
        local_stop.store(true, Ordering::Relaxed);
    });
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
    use std::sync::Arc;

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
    fn stops_after_the_duration() {
        let listeners = Listeners::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let stop = AtomicBool::new(false);
        let args = EchoArgs { duration: Some(Duration::from_millis(100)) };
        let report = serve(listeners, &args, &stop).unwrap();
        assert_eq!(report.tcp_connections, 0);
    }
}
