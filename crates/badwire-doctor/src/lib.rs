// SPDX-License-Identifier: MIT OR Apache-2.0
//! The environment checks of `badwire doctor` (specification, section 7), and the read-only
//! queries of the Windows host that they share with the VM tests.
//!
//! - [`report`]: the document `badwire doctor --json` prints.
//! - [`checks`]: the checks, as functions over a [`checks::Host`], which the tests replace
//!   with a fake.
//! - [`host`]: the queries: a program run by absolute path with a time limit, the registry,
//!   elevation, a service's state, the native architecture, an event log, a folder's real
//!   path.
//! - [`error`]: why a query failed or its answer could not be read, as typed errors.
//! - [`run`]: the checks on this machine. Windows only.
//!
//! # What doctor does to the machine
//!
//! It changes no setting and writes no file of its own. It reads: the registry, its own token
//! (`whoami.exe`), the two WinDivert files beside the program, the state of the `WinDivert`
//! service (`sc.exe query`), the list of App Control policies (`CiTool.exe -lp -json`) and an
//! event log (`Get-WinEvent` through `powershell.exe`). The programs it starts may leave
//! their own traces, such as an event that logs the script PowerShell was given. It loads
//! `WinDivert.dll` and opens a handle only when a WinDivert driver already runs, and then with
//! `WINDIVERT_FLAG_NO_INSTALL`, so it never installs or starts a driver (see [`checks`]).
//!
//! This crate has no `unsafe` code; the WinDivert calls are `badwire-divert`'s.

#![forbid(unsafe_code)]

pub mod checks;
pub mod error;
pub mod host;
pub mod report;

// Not part of the crate's tests: they would read this machine through every query at once,
// `CiTool.exe` included, and a test run may be elevated.
#[cfg(all(windows, not(test)))]
mod real;

pub use report::{Check, Report, Status, Verdict};

/// Runs every check on this machine and returns the document.
///
/// It changes no setting and writes no file of its own: see the crate's documentation. Only
/// on Windows.
#[cfg(all(windows, not(test)))]
pub fn run() -> Report {
    checks::run(&mut real::Windows)
}
