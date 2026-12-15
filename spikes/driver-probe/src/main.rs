// SPDX-License-Identifier: MIT OR Apache-2.0
//! `driver-probe`: does an official WinDivert driver load on this machine? (Task M0-01, tests
//! T-DRV-1 and T-DRV-2.)
//!
//! It hashes `WinDivert.dll` and `WinDivert64.sys` in a folder, reads their Authenticode
//! signatures, loads the DLL, opens one sniffing handle that matches no packet, reads the
//! driver version, closes the handle and prints one JSON document. Opening the handle loads a
//! kernel driver: the probe runs only inside the test VM. See `docs/findings/driver-policy.md`.
//!
//! All `unsafe` code is in the `sys` module, the only one that allows it; the crate denies it
//! everywhere else.
#![deny(unsafe_code)]
// Off Windows only the command line and a stub are built; the report modules then go unused.
#![cfg_attr(not(windows), allow(dead_code))]

// The test VM has no Visual C++ runtime, so the binary must not import one.
#[cfg(all(windows, target_env = "msvc", not(target_feature = "crt-static")))]
compile_error!(
    "build driver-probe with the static C runtime: run cargo from spikes/driver-probe, whose \
     .cargo/config.toml sets -C target-feature=+crt-static, and do not override RUSTFLAGS"
);

mod args;
mod cert;
mod encode;
mod hash;
mod report;
mod winerr;

#[cfg(windows)]
mod authenticode;
#[cfg(windows)]
mod paths;
#[cfg(windows)]
mod probe;
#[cfg(windows)]
mod sys;

use std::process::ExitCode;

use args::{Command, USAGE};

fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    match args::parse(&arguments) {
        Ok(Command::Help) => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Command::Version) => {
            println!("driver-probe {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Command::Probe { folder, pretty }) => probe(&folder, pretty),
        Err(problem) => {
            eprintln!("driver-probe: {problem}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[cfg(windows)]
fn probe(folder: &std::path::Path, pretty: bool) -> ExitCode {
    let report = probe::run(folder);
    println!("{}", report.to_json(pretty));
    ExitCode::from(report.outcome.exit_code())
}

#[cfg(not(windows))]
fn probe(_folder: &std::path::Path, _pretty: bool) -> ExitCode {
    eprintln!("driver-probe: WinDivert exists only on Windows");
    ExitCode::from(1)
}
