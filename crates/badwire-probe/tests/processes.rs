// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs the real binary as separate processes over loopback, as the VM tests do.
//! Ports are ephemeral and announced by the servers, every wait is bounded, and
//! delay assertions are loose enough for a loaded CI runner.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Output, Stdio};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_badwire-probe");

/// A child process that is killed when it goes out of scope, so a failed
/// assertion does not leave a server running.
struct Server(Option<Child>);

impl Server {
    fn finish(mut self) -> Output {
        self.0.take().expect("not finished twice").wait_with_output().expect("the server finishes")
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Starts a server that announces `listening on ADDR` on stderr; returns the
/// child and the address.
fn spawn_server(args: &[&str]) -> (Server, String) {
    let child = Command::new(BIN)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the probe starts");
    let mut server = Server(Some(child));
    let stderr = server.0.as_mut().and_then(|c| c.stderr.take()).expect("stderr is piped");
    let mut lines = BufReader::new(stderr).lines();
    let addr = loop {
        let line = lines.next().expect("the server announces its address").expect("stderr reads");
        if let Some(addr) = line.split("listening on ").nth(1) {
            break addr.trim().to_string();
        }
    };
    // Keep draining stderr so the server never blocks on a full pipe.
    std::thread::spawn(move || lines.for_each(drop));
    (server, addr)
}

fn json(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "exit {:?}, stderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout.clone()).expect("stdout is text");
    assert_eq!(text.lines().count(), 1, "one JSON document on one line: {text}");
    serde_json::from_str(&text).expect("stdout is JSON")
}

#[test]
fn udp_sender_and_receiver_processes_see_no_loss_and_plausible_delay() {
    let (receiver, addr) = spawn_server(&[
        "--tag",
        "receiver",
        "udp",
        "--role",
        "recv",
        "--bind",
        "127.0.0.1:0",
        "--max-duration",
        "120",
        "--start-timeout",
        "60",
    ]);
    let sender = Command::new(BIN)
        .args(["--tag", "sender", "udp", "--role", "send", "--target", &addr])
        .args(["--count", "1000", "--rate", "2000", "--size", "128"])
        .output()
        .expect("the sender runs");
    let sent = json(&sender);
    let received = json(&receiver.finish());

    assert_eq!(sent["schema_version"], 1);
    assert_eq!((sent["mode"].as_str(), sent["role"].as_str()), (Some("udp"), Some("send")));
    assert_eq!(sent["tag"], "sender");
    assert_eq!(sent["result"]["packets_sent"], 1000);
    assert_eq!(sent["result"]["send_errors"], 0);

    assert_eq!(received["schema_version"], 1);
    assert_eq!(received["tag"], "receiver");
    assert_eq!(received["status"], "completed");
    let result = &received["result"];
    assert_eq!(result["sent"], 1000);
    assert_eq!(result["sent_source"], "fin");
    assert_eq!(result["received"], 1000);
    assert_eq!(result["lost"], 0);
    assert_eq!(result["loss_rate"], 0.0);
    assert_eq!(result["duplicates"], 0);
    assert_eq!(result["reordering"]["reordered"], 0);
    assert_eq!(result["end_reason"], "all_received");

    // Two processes, each with its own clock anchor: the delay is real loopback
    // delay (microseconds) plus anchor error plus scheduling noise. The bound
    // only has to rule out unsynchronised clocks, which are off by far more.
    let delay = &result["one_way_delay_ms"];
    let (min, p50, max) = (
        delay["min"].as_f64().unwrap(),
        delay["p50"].as_f64().unwrap(),
        delay["max"].as_f64().unwrap(),
    );
    assert_eq!(delay["count"], 1000);
    assert!(min > -5.0, "min delay {min} ms");
    assert!(p50 < 250.0, "median delay {p50} ms");
    assert!(max < 10_000.0, "max delay {max} ms");
}

#[test]
fn tcp_and_connect_against_an_echo_process() {
    let (_echo, addr) = spawn_server(&["echo", "--bind", "127.0.0.1:0"]);

    let tcp = Command::new(BIN)
        .args(["tcp", "--target", &addr, "--duration", "1.5", "--size", "512", "--rate", "200"])
        .output()
        .expect("tcp runs");
    let tcp = json(&tcp);
    let result = &tcp["result"];
    assert_eq!(result["end"], "completed", "{tcp}");
    assert!(result["reset"].is_null());
    let frames = result["frames_sent"].as_u64().unwrap();
    assert!(frames >= 100, "frames {frames}");
    assert_eq!(result["frames_received"].as_u64().unwrap(), frames);
    assert_eq!(result["bytes_sent"], result["bytes_received"]);
    assert!(result["rtt_ms"]["p50"].as_f64().unwrap() < 1_000.0);
    assert!(result["per_second"].as_array().unwrap().len() >= 2);

    let connect = Command::new(BIN)
        .args(["connect", "--target", &addr, "--count", "20", "--rate", "100"])
        .output()
        .expect("connect runs");
    let connect = json(&connect);
    assert_eq!(connect["result"]["counts"]["success"], 20, "{connect}");
    assert_eq!(connect["result"]["attempts"].as_array().unwrap().len(), 20);
}

#[test]
fn connect_to_a_closed_port_exits_zero_and_reports_refusals() {
    // Learn a free port, then close it so nothing listens there.
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let output = Command::new(BIN)
        .args(["connect", "--target", &port.to_string(), "--count", "2", "--rate", "0"])
        .output()
        .expect("connect runs");
    let document = json(&output);
    assert_eq!(document["result"]["counts"]["refused"], 2);
}

#[test]
fn udp_help_names_the_json_fields() {
    let output = Command::new(BIN).args(["udp", "--help"]).output().expect("help runs");
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    for field in [
        "result.loss_rate",
        "result.loss_bursts.histogram[].length",
        "result.reordering.max_extent",
        "result.one_way_delay_ms.p99",
        "result.jitter_ms",
        "schema_version",
    ] {
        assert!(help.contains(field), "`udp --help` lacks {field}");
    }
}

#[test]
fn stub_modes_exit_two_with_a_json_document() {
    let output = Command::new(BIN).args(["dns", "--server", "127.0.0.1"]).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["status"], "not_implemented");
    assert!(String::from_utf8_lossy(&output.stderr).contains("not implemented"));
}

#[test]
fn an_unusable_run_exits_one_and_writes_no_json() {
    // Bind to an address this machine does not have.
    let output = Command::new(BIN)
        .args(["udp", "--role", "recv", "--bind", "203.0.113.1:9"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
}
