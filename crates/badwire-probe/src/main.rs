// SPDX-License-Identifier: MIT OR Apache-2.0
//! `badwire-probe`: the traffic generator and measurement tool used by the
//! tests. See section 12 of the specification.
//!
//! Every run writes one JSON document to stdout. The exit code is 0 when the
//! run completed, whatever loss it measured; 1 when it could not be carried
//! out; 2 for a usage error or a mode that is not implemented.

#![forbid(unsafe_code)]

mod cli;
mod clock;
mod connect;
mod echo;
mod error;
mod report;
mod stats;
mod tcp;
mod udp;
mod wire;

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use clap::Parser;
use serde::Serialize;
use serde_json::Value;

use cli::{Cli, Command, Mode, Role};
use clock::Clock;
use error::{Error, Result};
use report::{Envelope, NotImplemented};

/// What a run produced.
struct Outcome {
    /// The JSON document.
    document: Value,
    /// The process exit code.
    exit: u8,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let stop = AtomicBool::new(false);
    match execute(&cli, &stop, &mut |line| eprintln!("badwire-probe: {line}")) {
        Ok(outcome) => {
            let text = if cli.pretty {
                serde_json::to_string_pretty(&outcome.document)
            } else {
                serde_json::to_string(&outcome.document)
            };
            match text {
                Ok(text) => {
                    println!("{text}");
                    ExitCode::from(outcome.exit)
                }
                Err(e) => {
                    eprintln!("badwire-probe: writing the report: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(e @ Error::Usage(_)) => {
            eprintln!("badwire-probe: {e}");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("badwire-probe: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Wraps a result in the envelope and converts it to a JSON value.
fn document<R: Serialize>(
    cli: &Cli,
    mode: Mode,
    role: Option<&'static str>,
    started_unix_ns: u64,
    began: Instant,
    result: R,
) -> Result<Value> {
    let envelope = Envelope::new(
        mode,
        role,
        cli.tag.as_deref(),
        started_unix_ns,
        began.elapsed().as_secs_f64(),
        result,
    );
    serde_json::to_value(envelope).map_err(|e| Error::Io {
        context: "building the report".into(),
        source: std::io::Error::other(e),
    })
}

/// Runs the mode the command line selects. `announce` receives progress lines
/// such as the address a server listens on. A server also stops when `stop`
/// is set.
fn execute(cli: &Cli, stop: &AtomicBool, announce: &mut dyn FnMut(&str)) -> Result<Outcome> {
    // One clock for the whole run, created before anything is timed. Sender and
    // receiver processes each create their own and agree to within microseconds
    // (see the clock module).
    let clock = Clock::new();
    let started_unix_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    let began = Instant::now();
    let ok = |document| Ok(Outcome { document, exit: 0 });

    match &cli.command {
        Command::Udp(o) => match o.role {
            Role::Send => {
                let target = o
                    .target
                    .ok_or_else(|| Error::Usage("--target is required for --role send".into()))?;
                let args = udp::SendArgs {
                    target,
                    bind: o.bind,
                    count: o.count,
                    rate: o.rate,
                    size: o.size,
                };
                let result = udp::send(&args, &clock)?;
                ok(document(cli, Mode::Udp, Some("send"), started_unix_ns, began, result)?)
            }
            Role::Recv => {
                let bind = o.bind.unwrap_or(SocketAddr::from(([127, 0, 0, 1], 0)));
                let socket = udp::bind_socket(bind, o.recv_buffer)?;
                if let Ok(local) = socket.local_addr() {
                    announce(&format!("listening on {local}"));
                }
                let args = udp::RecvArgs {
                    expect: o.expect,
                    idle_timeout: o.idle_timeout,
                    settle: o.settle,
                    start_timeout: o.start_timeout,
                    max_duration: (!o.max_duration.is_zero()).then_some(o.max_duration),
                };
                let result = udp::receive(&socket, &args, &clock)?;
                ok(document(cli, Mode::Udp, Some("recv"), started_unix_ns, began, result)?)
            }
        },
        Command::Tcp(o) => {
            let args = tcp::TcpArgs {
                target: o.target,
                duration: o.duration,
                size: o.size,
                rate: o.rate,
                window: o.window,
                connect_timeout: o.connect_timeout,
                drain_timeout: o.drain_timeout,
            };
            let result = tcp::run(&args, &clock)?;
            ok(document(cli, Mode::Tcp, None, started_unix_ns, began, result)?)
        }
        Command::Connect(o) => {
            let args = connect::ConnectArgs {
                target: o.target,
                count: o.count,
                rate: o.rate,
                timeout: o.timeout,
                settle: o.settle,
                concurrency: o.concurrency,
            };
            let result = connect::run(&args)?;
            ok(document(cli, Mode::Connect, None, started_unix_ns, began, result)?)
        }
        Command::Echo(o) => {
            let listeners = echo::Listeners::bind(o.bind)?;
            announce(&format!("listening on {}", listeners.local_addr()?));
            let args = echo::EchoArgs { duration: (!o.duration.is_zero()).then_some(o.duration) };
            let result = echo::serve(listeners, &args, stop)?;
            ok(document(cli, Mode::Echo, None, started_unix_ns, began, result)?)
        }
        Command::Dns(_) | Command::Mtu(_) => {
            let mode = if matches!(cli.command, Command::Dns(_)) { Mode::Dns } else { Mode::Mtu };
            announce(&format!("{} mode: not implemented", mode.name()));
            let mut value = document(
                cli,
                mode,
                None,
                started_unix_ns,
                began,
                NotImplemented { message: "not implemented" },
            )?;
            value["status"] = Value::from("not_implemented");
            Ok(Outcome { document: value, exit: 2 })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use std::collections::BTreeSet;
    use std::time::Duration;

    fn parse(args: &[&str]) -> Cli {
        let mut full = vec!["badwire-probe"];
        full.extend_from_slice(args);
        Cli::try_parse_from(full).unwrap()
    }

    /// Every path of keys in a JSON document, with `[]` for array elements.
    fn paths(value: &Value, prefix: &str, out: &mut BTreeSet<String>) {
        match value {
            Value::Object(map) if !map.is_empty() => {
                for (key, child) in map {
                    let path =
                        if prefix.is_empty() { key.clone() } else { format!("{prefix}.{key}") };
                    paths(child, &path, out);
                }
            }
            Value::Array(items) => {
                for item in items {
                    paths(item, &format!("{prefix}[]"), out);
                }
                if items.is_empty() {
                    out.insert(format!("{prefix}[]"));
                }
            }
            _ => {
                out.insert(prefix.to_string());
            }
        }
    }

    fn help_of(mode: &str) -> String {
        let mut command = Cli::command();
        let sub = command.find_subcommand_mut(mode).unwrap();
        sub.render_long_help().to_string()
    }

    /// Asserts that the help of `mode` names every path of `document`,
    /// envelope included.
    fn assert_documented(mode: &str, document: &Value) {
        let mut all = BTreeSet::new();
        paths(document, "", &mut all);
        let help = help_of(mode);
        let mut missing = Vec::new();
        for path in &all {
            let documented = if path.starts_with("result") {
                help.contains(path.as_str())
            } else {
                // An envelope field is a line of its own: a name, then spaces.
                help.contains(&format!("    {path} "))
            };
            // An empty array has no elements, so only the array itself is named.
            let array = path.strip_suffix("[]").is_some_and(|p| help.contains(p));
            if !documented && !array {
                missing.push(path.clone());
            }
        }
        assert!(missing.is_empty(), "`{mode} --help` does not document: {missing:#?}");
    }

    /// A loopback echo server that stops when the returned flag is set.
    fn start_echo() -> (SocketAddr, std::sync::Arc<AtomicBool>, std::thread::JoinHandle<()>) {
        let listeners = echo::Listeners::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listeners.local_addr().unwrap();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let handle = {
            let stop = std::sync::Arc::clone(&stop);
            std::thread::spawn(move || {
                echo::serve(listeners, &echo::EchoArgs { duration: None }, &stop).unwrap();
            })
        };
        (addr, stop, handle)
    }

    #[test]
    fn udp_help_documents_every_json_field() {
        // A run with data so that no summary is null and every path appears.
        let socket = udp::bind_socket("127.0.0.1:0".parse().unwrap(), 0).unwrap();
        let target = socket.local_addr().unwrap();
        let receiver = std::thread::spawn(move || {
            let cli = parse(&["--tag", "t", "udp", "--role", "recv"]);
            let clock = Clock::new();
            let args = udp::RecvArgs {
                expect: None,
                idle_timeout: Duration::from_secs(5),
                settle: Duration::from_millis(50),
                start_timeout: Duration::from_secs(20),
                max_duration: None,
            };
            let result = udp::receive(&socket, &args, &clock).unwrap();
            document(&cli, Mode::Udp, Some("recv"), 0, Instant::now(), result).unwrap()
        });
        let cli = parse(&[
            "udp",
            "--role",
            "send",
            "--target",
            &target.to_string(),
            "--count",
            "20",
            "--rate",
            "0",
        ]);
        let stop = AtomicBool::new(false);
        let sent = execute(&cli, &stop, &mut |_| {}).unwrap();
        assert_eq!(sent.exit, 0);
        assert_documented("udp", &sent.document);
        assert_documented("udp", &receiver.join().unwrap());
    }

    #[test]
    fn tcp_connect_and_echo_help_document_every_json_field() {
        let (addr, stop, server) = start_echo();
        let tcp_cli = parse(&[
            "tcp",
            "--target",
            &addr.to_string(),
            "--duration",
            "1.2",
            "--size",
            "100",
            "--rate",
            "50",
        ]);
        let flag = AtomicBool::new(false);
        let tcp = execute(&tcp_cli, &flag, &mut |_| {}).unwrap();
        assert_documented("tcp", &tcp.document);

        let connect_cli =
            parse(&["connect", "--target", &addr.to_string(), "--count", "3", "--rate", "0"]);
        let connect = execute(&connect_cli, &flag, &mut |_| {}).unwrap();
        assert_documented("connect", &connect.document);

        let echo_cli = parse(&["echo", "--duration", "0.1"]);
        let echo = execute(&echo_cli, &flag, &mut |_| {}).unwrap();
        assert_documented("echo", &echo.document);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        server.join().unwrap();
    }

    #[test]
    fn tcp_reset_fields_are_documented() {
        // A server that resets the connection: the reset object appears.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO)).unwrap();
            drop(stream);
        });
        let cli = parse(&[
            "tcp",
            "--target",
            &addr.to_string(),
            "--duration",
            "2",
            "--rate",
            "100",
            "--size",
            "100",
        ]);
        let outcome = execute(&cli, &AtomicBool::new(false), &mut |_| {}).unwrap();
        server.join().unwrap();
        assert_eq!(outcome.exit, 0, "a reset is a measurement, not a failure");
        assert_eq!(outcome.document["result"]["end"], "reset", "{}", outcome.document);
        assert!(outcome.document["result"]["reset"]["at_s"].is_number());
        assert_documented("tcp", &outcome.document);
    }

    #[test]
    fn stubs_report_not_implemented() {
        for mode in ["dns", "mtu"] {
            let outcome = execute(&parse(&[mode]), &AtomicBool::new(false), &mut |_| {}).unwrap();
            assert_eq!(outcome.exit, 2);
            assert_eq!(outcome.document["status"], "not_implemented");
            assert_eq!(outcome.document["mode"], mode);
            assert_eq!(outcome.document["schema_version"], 1);
        }
    }

    #[test]
    fn tag_is_copied_to_the_document() {
        let outcome =
            execute(&parse(&["--tag", "left", "dns"]), &AtomicBool::new(false), &mut |_| {})
                .unwrap();
        assert_eq!(outcome.document["tag"], "left");
        let outcome = execute(&parse(&["dns"]), &AtomicBool::new(false), &mut |_| {}).unwrap();
        assert!(outcome.document["tag"].is_null());
    }
}
