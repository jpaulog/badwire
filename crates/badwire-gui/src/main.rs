// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `badwire-gui` graphical client. It talks to the service only through
//! `badwire-client`. See section 9 of the specification.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    if cfg!(windows) {
        eprintln!("badwire-gui: not implemented yet (pre-alpha scaffold).");
    } else {
        eprintln!("badwire-gui runs on Windows only.");
    }
    ExitCode::FAILURE
}
