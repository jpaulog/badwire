// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `badwired` Windows service: it owns the WinDivert handles, runs the
//! engine and serves the control API. See sections 2, 7 and 10 of the
//! specification.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    if cfg!(windows) {
        eprintln!("badwired: not implemented yet (pre-alpha scaffold).");
    } else {
        eprintln!("badwired runs on Windows only.");
    }
    ExitCode::FAILURE
}
