// SPDX-License-Identifier: MIT OR Apache-2.0
//! The JSON document every run writes to stdout.

use serde::Serialize;

use crate::cli::Mode;

/// Version of the JSON schema. Raised when a field is removed, renamed or
/// changes meaning; adding a field does not raise it.
pub(crate) const SCHEMA_VERSION: u32 = 1;

/// The envelope around a mode's result.
#[derive(Debug, Serialize)]
pub(crate) struct Envelope<'a, R: Serialize> {
    /// See [`SCHEMA_VERSION`].
    pub(crate) schema_version: u32,
    /// Always `badwire-probe`.
    pub(crate) tool: &'static str,
    /// Version of the tool that wrote the document.
    pub(crate) tool_version: &'static str,
    /// The mode: `udp`, `tcp`, `connect`, `echo`, `dns` or `mtu`.
    pub(crate) mode: &'static str,
    /// `send` or `recv` for `udp`, `null` for the other modes.
    pub(crate) role: Option<&'static str>,
    /// The `--tag` value, or `null`.
    pub(crate) tag: Option<&'a str>,
    /// `completed`, or `not_implemented` for `dns` and `mtu`.
    pub(crate) status: &'static str,
    /// Wall-clock start of the run in nanoseconds since the Unix epoch.
    pub(crate) started_unix_ns: u64,
    /// Length of the run in seconds, on the monotonic clock.
    pub(crate) duration_s: f64,
    /// How far the wall clock moved against the monotonic clock during the
    /// run, in milliseconds; see `Clock::drift_ns`.
    pub(crate) clock_drift_ms: f64,
    /// The mode's measurements.
    pub(crate) result: R,
}

impl<'a, R: Serialize> Envelope<'a, R> {
    /// Wraps a result for `mode`.
    pub(crate) fn new(
        mode: Mode,
        role: Option<&'static str>,
        tag: Option<&'a str>,
        started_unix_ns: u64,
        duration_s: f64,
        clock_drift_ms: f64,
        result: R,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            tool: "badwire-probe",
            tool_version: env!("CARGO_PKG_VERSION"),
            mode: mode.name(),
            role,
            tag,
            status: "completed",
            started_unix_ns,
            duration_s,
            clock_drift_ms,
            result,
        }
    }
}

/// The result of a stub mode.
#[derive(Debug, Serialize)]
pub(crate) struct NotImplemented {
    /// Why there is nothing to report.
    pub(crate) message: &'static str,
}
