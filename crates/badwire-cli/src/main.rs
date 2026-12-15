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
            Code Integrity events that name WinDivert. It changes no setting and writes
            no file of its own.
  --json    Print the result as one JSON document.

Exit codes: 0 no check failed or ended in an error (a warning and a skipped check are
neither); 2 invalid arguments; 3 a check failed or ended in an error. Without Administrator
rights the elevation check fails: doctor reports what it can read and exits with 3.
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
/// before or after the command. `--help` is answered only for a command line that is valid
/// without it, or for `--help` alone: it does not excuse a command or a flag that does not
/// exist.
fn parse(args: &[String]) -> Result<Command, String> {
    let mut json = false;
    let mut help = false;
    let mut command = None;
    for arg in args {
        match arg.as_str() {
            "--help" | "-h" => help = true,
            "--json" => json = true,
            flag if flag.starts_with('-') => {
                return Err(format!("the flag {flag} is not implemented yet"));
            }
            word if command.is_none() => command = Some(word),
            word => return Err(format!("unexpected argument {word:?}")),
        }
    }
    match command {
        Some("doctor") | None if help => Ok(Command::Help),
        Some("doctor") => Ok(Command::Doctor { json }),
        Some(other) => Err(format!("the command {other:?} is not implemented yet")),
        None => Err(String::from("no command was given")),
    }
}

/// What `doctor` prints for `report`, and the exit code of its verdict.
#[cfg(windows)]
fn printed(report: &badwire_doctor::report::Report, json: bool) -> Result<(String, u8), String> {
    let text = if json {
        format!("{}\n", report.json().map_err(|error| error.to_string())?)
    } else {
        report.text()
    };
    Ok((text, report.verdict.exit_code()))
}

/// Runs the checks, prints them and returns the exit code of the verdict.
#[cfg(windows)]
fn doctor(json: bool) -> ExitCode {
    // The expectation is on this statement alone, so that nothing else added to this function
    // is excused with it.
    #[expect(
        clippy::disallowed_methods,
        reason = "this is `badwire doctor` itself, the one caller of the checks on the real \
                  machine; they read, and reach WinDivert only when its driver already runs \
                  (clippy.toml)"
    )]
    let report = badwire_doctor::run();
    match printed(&report, json) {
        Ok((text, code)) => {
            print!("{text}");
            ExitCode::from(code)
        }
        Err(problem) => {
            eprintln!("badwire: the report could not be written as JSON: {problem}");
            ExitCode::from(EXIT_ENVIRONMENT)
        }
    }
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
    fn help_does_not_excuse_a_command_or_a_flag_that_does_not_exist() {
        assert_eq!(parsed(&["--help", "doctor"]), Ok(Command::Help));
        assert_eq!(parsed(&["doctor", "--json", "--help"]), Ok(Command::Help));
        for bad in [
            &["status", "--help"][..],
            &["--help", "status"],
            &["doctor", "--help", "--standalone"],
            &["doctor", "--help", "now"],
        ] {
            assert!(parsed(bad).is_err(), "{bad:?}");
        }
        let error = parsed(&["status", "--help"]).unwrap_err();
        assert!(error.contains("the command \"status\" is not implemented yet"), "{error}");
        let error = parsed(&["--help", "--standalone"]).unwrap_err();
        assert!(error.contains("the flag --standalone is not implemented yet"), "{error}");
    }

    #[cfg(windows)]
    #[test]
    fn doctor_prints_one_document_and_exits_with_the_verdicts_code() {
        use badwire_doctor::report::{Check, Report, Status};

        let report = |status| Report::new(vec![Check::new("elevation", status, "m", "d".into())]);
        // `--json`: the JSON document and nothing else, ending with one line end.
        let (text, code) = printed(&report(Status::Ok), true).unwrap();
        assert!(text.starts_with("{\n") && text.ends_with("}\n"), "{text:?}");
        assert!(text.contains("\"schema_version\": 1"), "{text}");
        assert!(text.contains("\"verdict\": \"ok\""), "{text}");
        assert_eq!(code, 0);
        // Text: one line per check, then the verdict.
        let (text, code) = printed(&report(Status::Warning), false).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
        assert!(text.ends_with("verdict: warning\n"), "{text:?}");
        assert_eq!(code, 0);
        // A failed check and a check that could not run are both exit code 3; a skipped check
        // alone is not.
        assert_eq!(printed(&report(Status::Fail), true).unwrap().1, EXIT_ENVIRONMENT);
        assert_eq!(printed(&report(Status::Error), false).unwrap().1, EXIT_ENVIRONMENT);
        assert_eq!(printed(&report(Status::Skipped), true).unwrap().1, 0);
    }

    #[test]
    fn the_exit_codes_are_those_of_section_7() {
        assert_eq!(EXIT_USAGE, 2);
        assert_eq!(EXIT_ENVIRONMENT, 3);
    }
}
