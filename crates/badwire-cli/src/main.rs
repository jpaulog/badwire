// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `badwire` command-line client. See section 7 of the specification.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    if cfg!(windows) {
        eprintln!("badwire: not implemented yet (pre-alpha scaffold).");
    } else {
        eprintln!("badwire runs on Windows only.");
    }
    ExitCode::FAILURE
}
