// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `badwire` command-line client. See section 7 of the specification.
//!
//! Of the commands of section 7 only `doctor` exists so far. It runs its checks in this
//! process and talks to no service (`badwire-doctor`).

#![forbid(unsafe_code)]

use std::process::ExitCode;

/// Exit code 2 of section 7: invalid arguments.
const EXIT_USAGE: u8 = 2;

/// Exit code 3 of section 7: environment error.
const EXIT_ENVIRONMENT: u8 = 3;

/// What `badwire --help` prints.
const USAGE: &str = "\
usage: badwire doctor [--json]

  doctor    Environment checks: elevation, architecture, the WinDivert files and their
            signature, the loaded driver's version, the Windows Driver Policy mode, and
            Code Integrity events that name WinDivert. It changes nothing on the machine.
  --json    Print the result as one JSON document.

Exit codes: 0 no check failed; 2 invalid arguments; 3 a check failed or could not run.
The other commands of the specification are not implemented yet.";

/// What the command line asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    /// `doctor`, with or without `--json`.
    Doctor {
        /// Print the JSON document instead of text.
        json: bool,
    },
    /// `--help`.
    Help,
}

/// Reads the arguments after the program's name. `--json` is a global flag and may stand
/// before or after the command.
fn parse(args: &[String]) -> Result<Command, String> {
    let mut json = false;
    let mut command = None;
    for arg in args {
        match arg.as_str() {
            "--help" | "-h" => return Ok(Command::Help),
            "--json" => json = true,
            flag if flag.starts_with('-') => {
                return Err(format!("the flag {flag} is not implemented yet"));
            }
            word if command.is_none() => command = Some(word),
            word => return Err(format!("unexpected argument {word:?}")),
        }
    }
    match command {
        Some("doctor") => Ok(Command::Doctor { json }),
        Some(other) => Err(format!("the command {other:?} is not implemented yet")),
        None => Err(String::from("no command was given")),
    }
}

/// Runs the checks, prints them and returns the exit code of the verdict.
#[cfg(windows)]
#[expect(
    clippy::disallowed_methods,
    reason = "this is `badwire doctor` itself, the one caller of the checks on the real machine; \
              they read, and reach WinDivert only when its driver already runs (clippy.toml)"
)]
fn doctor(json: bool) -> ExitCode {
    let report = badwire_doctor::run();
    if json {
        match report.json() {
            Ok(text) => println!("{text}"),
            Err(problem) => {
                eprintln!("badwire: the report could not be written as JSON: {problem}");
                return ExitCode::from(EXIT_ENVIRONMENT);
            }
        }
    } else {
        print!("{}", report.text());
    }
    ExitCode::from(report.verdict.exit_code())
}

/// Outside Windows there is nothing to check.
#[cfg(not(windows))]
fn doctor(_json: bool) -> ExitCode {
    eprintln!("badwire runs on Windows only.");
    ExitCode::from(EXIT_ENVIRONMENT)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse(&args) {
        Ok(Command::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Command::Doctor { json }) => doctor(json),
        Err(problem) => {
            eprintln!("badwire: {problem}\n{USAGE}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(args: &[&str]) -> Result<Command, String> {
        parse(&args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn doctor_is_read_with_the_global_json_flag_on_either_side() {
        assert_eq!(parsed(&["doctor"]), Ok(Command::Doctor { json: false }));
        assert_eq!(parsed(&["doctor", "--json"]), Ok(Command::Doctor { json: true }));
        assert_eq!(parsed(&["--json", "doctor"]), Ok(Command::Doctor { json: true }));
        assert_eq!(parsed(&["--help"]), Ok(Command::Help));
        assert_eq!(parsed(&["doctor", "-h"]), Ok(Command::Help));
    }

    #[test]
    fn anything_else_is_a_usage_error() {
        for bad in [
            &[][..],
            &["--json"],
            &["status"],
            &["doctor", "now"],
            &["doctor", "--standalone"],
            &["doctor", "--windivert", "C:\\x"],
            &["--connect", "tcp://host:1", "doctor"],
        ] {
            assert!(parsed(bad).is_err(), "{bad:?}");
        }
        let error = parsed(&["status"]).unwrap_err();
        assert!(error.contains("not implemented yet"), "{error}");
    }

    #[test]
    fn the_exit_codes_are_those_of_section_7() {
        assert_eq!(EXIT_USAGE, 2);
        assert_eq!(EXIT_ENVIRONMENT, 3);
    }
}
