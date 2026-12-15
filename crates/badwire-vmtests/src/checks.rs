// SPDX-License-Identifier: MIT OR Apache-2.0
//! How the JSON documents of `badwire-probe` are judged. The VM tests and the harness's part of
//! a test across the internal switch use the same checks.
//!
//! Each check returns a one-line summary of what was measured, or why the document fails. A
//! document that is not what `badwire-probe` writes is an error, never a panic.

use std::net::SocketAddr;

use serde_json::Value;

/// The `schema_version` of `badwire-probe` that these checks read.
pub const PROBE_SCHEMA_VERSION: u64 = 1;

/// Why a probe document did not pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckError {
    /// The document is not a completed `badwire-probe` run of the expected mode: the tool or
    /// the harness is at fault, not the network.
    Malformed(String),
    /// The run completed and measured something the test does not accept.
    Failed(String),
}

impl CheckError {
    /// The message.
    pub fn message(&self) -> &str {
        match self {
            Self::Malformed(message) | Self::Failed(message) => message,
        }
    }
}

/// The address in a `listening on IP:PORT` line that `badwire-probe` servers print on stderr.
pub fn listening_address(stderr: &str) -> Option<SocketAddr> {
    stderr.lines().find_map(|line| line.split("listening on ").nth(1)?.trim().parse().ok())
}

/// Parses `text` as one probe document of `mode` and returns its `result` object.
pub fn parse(text: &str, mode: &str) -> Result<Value, CheckError> {
    let malformed = |why: String| CheckError::Malformed(format!("{mode}: {why}"));
    let document: Value = serde_json::from_str(text.trim())
        .map_err(|error| malformed(format!("the output is not one JSON document: {error}")))?;
    if document.get("tool").and_then(Value::as_str) != Some("badwire-probe") {
        return Err(malformed(String::from("the output is not from badwire-probe")));
    }
    let version = document.get("schema_version").and_then(Value::as_u64);
    if version != Some(PROBE_SCHEMA_VERSION) {
        return Err(malformed(format!(
            "schema_version {version:?}, expected {PROBE_SCHEMA_VERSION}"
        )));
    }
    if document.get("mode").and_then(Value::as_str) != Some(mode) {
        return Err(malformed(String::from("the document is of another mode")));
    }
    if document.get("status").and_then(Value::as_str) != Some("completed") {
        return Err(malformed(String::from("the run did not complete")));
    }
    match document.get("result") {
        Some(result @ Value::Object(_)) => Ok(result.clone()),
        _ => Err(malformed(String::from("no result object"))),
    }
}

/// The unsigned integer at `path` in `value`.
fn number(value: &Value, path: &[&str], mode: &str) -> Result<u64, CheckError> {
    path.iter()
        .try_fold(value, |value, key| value.get(key))
        .and_then(Value::as_u64)
        .ok_or_else(|| CheckError::Malformed(format!("{mode}: no number at {}", path.join("."))))
}

/// The number at `path`, which may be fractional.
fn float(value: &Value, path: &[&str], mode: &str) -> Result<f64, CheckError> {
    path.iter()
        .try_fold(value, |value, key| value.get(key))
        .and_then(Value::as_f64)
        .ok_or_else(|| CheckError::Malformed(format!("{mode}: no number at {}", path.join("."))))
}

/// A `tcp` run to an echo server: it completed without a reset and frames came back.
pub fn tcp(text: &str) -> Result<String, CheckError> {
    let result = parse(text, "tcp")?;
    let end = result.get("end").and_then(Value::as_str).unwrap_or("missing");
    if end != "completed" {
        let error = result.get("error").and_then(Value::as_str).unwrap_or("");
        return Err(CheckError::Failed(format!("tcp: the run ended as {end} {error}")));
    }
    if !result.get("reset").is_some_and(Value::is_null) {
        return Err(CheckError::Failed(String::from("tcp: the connection was reset")));
    }
    let frames = number(&result, &["frames_received"], "tcp")?;
    let sent = number(&result, &["frames_sent"], "tcp")?;
    if frames == 0 || frames != sent {
        return Err(CheckError::Failed(format!("tcp: {frames} of {sent} frames came back")));
    }
    let p50 = float(&result, &["rtt_ms", "p50"], "tcp")?;
    let p99 = float(&result, &["rtt_ms", "p99"], "tcp")?;
    Ok(format!("tcp: {frames} frames echoed, round trip p50 {p50:.3} ms, p99 {p99:.3} ms"))
}

/// A `connect` run: every one of `expected` attempts succeeded.
pub fn connect(text: &str, expected: u64) -> Result<String, CheckError> {
    let result = parse(text, "connect")?;
    let success = number(&result, &["counts", "success"], "connect")?;
    if success != expected {
        let others: Vec<String> = ["refused", "timed_out", "reset", "error"]
            .iter()
            .filter_map(|key| {
                let count = number(&result, &["counts", key], "connect").ok()?;
                (count > 0).then(|| format!("{count} {key}"))
            })
            .collect();
        return Err(CheckError::Failed(format!(
            "connect: {success} of {expected} attempts succeeded ({})",
            if others.is_empty() { String::from("no other outcome") } else { others.join(", ") }
        )));
    }
    let p50 = float(&result, &["success_duration_ms", "p50"], "connect")?;
    Ok(format!("connect: {success} of {expected} succeeded, p50 {p50:.3} ms"))
}

/// A `udp --role recv` run on one machine: all `expected` packets arrived, once, and the
/// one-way delay stayed below `max_delay_ms` at the 99th percentile.
pub fn udp_receiver(text: &str, expected: u64, max_delay_ms: f64) -> Result<String, CheckError> {
    let result = parse(text, "udp")?;
    let sent = number(&result, &["sent"], "udp")?;
    let received = number(&result, &["received"], "udp")?;
    let duplicates = number(&result, &["duplicates"], "udp")?;
    if sent != expected || received != expected {
        return Err(CheckError::Failed(format!(
            "udp: {received} of {sent} packets received, {expected} sent"
        )));
    }
    if duplicates != 0 {
        return Err(CheckError::Failed(format!("udp: {duplicates} duplicates")));
    }
    let reordered = number(&result, &["reordering", "reordered"], "udp")?;
    let p99 = float(&result, &["one_way_delay_ms", "p99"], "udp")?;
    if p99 > max_delay_ms {
        return Err(CheckError::Failed(format!(
            "udp: one-way delay p99 {p99:.3} ms is above {max_delay_ms} ms"
        )));
    }
    Ok(format!(
        "udp: {received} of {sent} received, no loss or duplicate, {reordered} reordered, \
         one-way delay p99 {p99:.3} ms"
    ))
}

/// A `udp --role send` run: it completed and handed all `expected` packets to the system.
pub fn udp_sender(text: &str, expected: u64) -> Result<String, CheckError> {
    let result = parse(text, "udp")?;
    let sent = number(&result, &["packets_sent"], "udp sender")?;
    if sent != expected {
        return Err(CheckError::Failed(format!("udp sender: {sent} of {expected} packets sent")));
    }
    Ok(format!("udp sender: {sent} packets sent"))
}

/// An `echo` server's report: it accepted at least `connections` TCP connections.
pub fn echo(text: &str, connections: u64) -> Result<String, CheckError> {
    let result = parse(text, "echo")?;
    let accepted = number(&result, &["tcp_connections"], "echo")?;
    let bytes = number(&result, &["tcp_bytes_echoed"], "echo")?;
    if accepted < connections {
        return Err(CheckError::Failed(format!(
            "echo: accepted {accepted} TCP connections, expected at least {connections}"
        )));
    }
    Ok(format!("echo: {accepted} TCP connections, {bytes} bytes echoed"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn document(mode: &str, result: Value) -> String {
        json!({
            "schema_version": 1,
            "tool": "badwire-probe",
            "tool_version": "0.0.0",
            "mode": mode,
            "role": null,
            "tag": null,
            "status": "completed",
            "started_unix_ns": 1,
            "duration_s": 1.0,
            "clock_drift_ms": 0.0,
            "result": result,
        })
        .to_string()
    }

    fn summary(p50: f64, p99: f64) -> Value {
        json!({ "count": 10, "min": 0.1, "mean": p50, "p50": p50, "p99": p99, "max": p99 })
    }

    fn tcp_result() -> Value {
        json!({
            "end": "completed", "reset": null, "error": null,
            "frames_sent": 20, "frames_received": 20, "rtt_ms": summary(0.2, 0.9),
        })
    }

    #[test]
    fn the_listening_line_gives_the_address() {
        let stderr = "starting\nlistening on 127.0.0.1:50123\n";
        assert_eq!(listening_address(stderr), Some("127.0.0.1:50123".parse().unwrap()));
        assert_eq!(listening_address("listening on nowhere"), None);
        assert_eq!(listening_address(""), None);
    }

    #[test]
    fn a_completed_tcp_run_passes_and_a_reset_fails() {
        let summary = tcp(&document("tcp", tcp_result())).unwrap();
        assert_eq!(summary, "tcp: 20 frames echoed, round trip p50 0.200 ms, p99 0.900 ms");
        let mut reset = tcp_result();
        reset["end"] = json!("reset");
        assert!(matches!(tcp(&document("tcp", reset)), Err(CheckError::Failed(_))));
        let mut short = tcp_result();
        short["frames_received"] = json!(19);
        let error = tcp(&document("tcp", short)).unwrap_err();
        assert_eq!(error.message(), "tcp: 19 of 20 frames came back");
    }

    #[test]
    fn malformed_documents_are_errors_not_panics() {
        for text in ["", "not json", "[1]", "{}", &document("udp", tcp_result())] {
            assert!(matches!(tcp(text), Err(CheckError::Malformed(_))), "{text}");
        }
        let mut other = serde_json::from_str::<Value>(&document("tcp", tcp_result())).unwrap();
        other["schema_version"] = json!(2);
        assert!(matches!(tcp(&other.to_string()), Err(CheckError::Malformed(_))));
        let no_rtt = document(
            "tcp",
            json!({ "end": "completed", "reset": null,
            "frames_sent": 1, "frames_received": 1, "rtt_ms": null }),
        );
        assert!(matches!(tcp(&no_rtt), Err(CheckError::Malformed(_))));
    }

    #[test]
    fn connect_needs_every_attempt_to_succeed() {
        let result = |success: u64, refused: u64| {
            json!({
                "counts": { "success": success, "refused": refused, "timed_out": 0, "reset": 0, "error": 0 },
                "success_duration_ms": summary(0.3, 1.0),
            })
        };
        assert!(connect(&document("connect", result(10, 0)), 10).is_ok());
        let error = connect(&document("connect", result(7, 3)), 10).unwrap_err();
        assert_eq!(error.message(), "connect: 7 of 10 attempts succeeded (3 refused)");
    }

    #[test]
    fn udp_needs_every_packet_once_and_a_plausible_delay() {
        let result = |received: u64, duplicates: u64, p99: f64| {
            json!({
                "sent": 1000, "received": received, "duplicates": duplicates,
                "reordering": { "reordered": 0 }, "one_way_delay_ms": summary(0.1, p99),
            })
        };
        let text = udp_receiver(&document("udp", result(1000, 0, 0.5)), 1000, 100.0).unwrap();
        assert!(text.starts_with("udp: 1000 of 1000 received"), "{text}");
        assert!(udp_receiver(&document("udp", result(999, 0, 0.5)), 1000, 100.0).is_err());
        assert!(udp_receiver(&document("udp", result(1000, 1, 0.5)), 1000, 100.0).is_err());
        assert!(udp_receiver(&document("udp", result(1000, 0, 150.0)), 1000, 100.0).is_err());
    }

    #[test]
    fn the_udp_sender_must_complete_and_send_every_packet() {
        let result = |sent: u64| {
            json!({
                "target": "127.0.0.1:5", "local": "127.0.0.1:6", "session": 7, "size": 64,
                "requested_count": 1000, "requested_rate_pps": 1000.0, "packets_sent": sent,
                "send_errors": 0, "first_send_error": null, "bytes_sent": sent * 64,
                "achieved_rate_pps": 999.0,
            })
        };
        assert_eq!(
            udp_sender(&document("udp", result(1000)), 1000),
            Ok(String::from("udp sender: 1000 packets sent"))
        );
        let error = udp_sender(&document("udp", result(990)), 1000).unwrap_err();
        assert_eq!(error, CheckError::Failed(String::from("udp sender: 990 of 1000 packets sent")));
        // Exit code 0 alone is not enough: the document must be a completed run of schema 1.
        let mut stopped = serde_json::from_str::<Value>(&document("udp", result(1000))).unwrap();
        stopped["status"] = json!("interrupted");
        assert!(matches!(udp_sender(&stopped.to_string(), 1000), Err(CheckError::Malformed(_))));
        let mut newer = serde_json::from_str::<Value>(&document("udp", result(1000))).unwrap();
        newer["schema_version"] = json!(2);
        assert!(matches!(udp_sender(&newer.to_string(), 1000), Err(CheckError::Malformed(_))));
        for text in ["", "not json", &document("tcp", result(1000))] {
            assert!(matches!(udp_sender(text, 1000), Err(CheckError::Malformed(_))), "{text}");
        }
    }

    #[test]
    fn echo_counts_the_connections_it_accepted() {
        let result = json!({ "bind": "127.0.0.1:1", "tcp_connections": 11, "tcp_bytes_echoed": 5,
            "udp_datagrams_echoed": 0, "udp_bytes_echoed": 0 });
        assert!(echo(&document("echo", result.clone()), 11).is_ok());
        assert!(matches!(echo(&document("echo", result), 12), Err(CheckError::Failed(_))));
    }
}
