// SPDX-License-Identifier: MIT OR Apache-2.0
//! Build, packaging and test orchestration for the badwire workspace.
//!
//! Run it as `cargo xtask <command>`. The alias lives in `.cargo/config.toml`.

#![forbid(unsafe_code)]

mod config;
mod powershell;
mod vm_scripts;
mod vm_setup;

use std::process::{Command, ExitCode};

const HELP: &str = "\
badwire workspace automation

Usage: cargo xtask <command>

Commands:
  check-deps   Fail if badwire-gui depends on badwire-core or badwire-divert
  vm-setup --check
               Report whether the Hyper-V test VM in xtask.toml is ready; changes nothing
               (vm-setup without --check is not implemented yet: task M0-08)
  vm-test      Run the driver test suites in the VM (not implemented yet: task M0-08)
  help         Show this message";

/// Crates the GUI must never link: it talks to the service only through the
/// control API (specification, section 9).
const FORBIDDEN_FOR_GUI: [&str; 2] = ["badwire-core", "badwire-divert"];

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
enum Request {
    /// Print the help text.
    Help,
    /// `check-deps`.
    CheckDeps,
    /// `vm-setup --check`.
    VmSetupCheck,
    /// A command that is not built yet (task M0-08): exit 2.
    NotImplemented(&'static str),
    /// A usage error, with its message: exit 2.
    Usage(String),
}

/// Reads the arguments after `cargo xtask`.
fn parse_args(args: &[String]) -> Request {
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] | ["help" | "--help" | "-h"] => Request::Help,
        ["check-deps"] => Request::CheckDeps,
        ["vm-setup", "--check"] => Request::VmSetupCheck,
        ["vm-setup"] => Request::NotImplemented("vm-setup"),
        ["vm-setup", ..] => Request::Usage(String::from("usage: cargo xtask vm-setup --check")),
        ["vm-test", ..] => Request::NotImplemented("vm-test"),
        [command, ..] => Request::Usage(format!("unknown command or arguments `{command}`")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&args) {
        Request::Help => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        Request::CheckDeps => check_deps(),
        Request::VmSetupCheck => vm_setup_check(),
        Request::NotImplemented(command) => {
            eprintln!("cargo xtask {command}: not implemented yet (task M0-08).");
            ExitCode::from(2)
        }
        Request::Usage(message) => {
            eprintln!("{message}\n\n{HELP}");
            ExitCode::from(2)
        }
    }
}

/// `cargo xtask vm-setup --check`: exit code 0 when every check is ok or a warning, 1
/// otherwise, including when `xtask.toml` cannot be used.
fn vm_setup_check() -> ExitCode {
    let config = match config::load(&config::default_path()) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("vm-setup --check: {error}");
            return ExitCode::FAILURE;
        }
    };
    let report = vm_setup::check(&powershell::WindowsPowerShell::new(), &config);
    println!("{}", report.render(&config));
    if report.passed() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

/// Runs `cargo tree` for `badwire-gui` and fails if a forbidden crate appears
/// among its normal dependencies.
fn check_deps() -> ExitCode {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| String::from("cargo"));
    let output = Command::new(cargo)
        .args([
            "tree",
            "--package",
            "badwire-gui",
            "--edges",
            "normal",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .output();

    let output = match output {
        Ok(output) => output,
        Err(error) => {
            eprintln!("check-deps: could not run cargo tree: {error}");
            return ExitCode::FAILURE;
        }
    };
    if !output.status.success() {
        eprintln!("check-deps: cargo tree failed:\n{}", String::from_utf8_lossy(&output.stderr));
        return ExitCode::FAILURE;
    }

    let tree = String::from_utf8_lossy(&output.stdout);
    let found = forbidden_in(&tree);
    if found.is_empty() {
        println!("check-deps: badwire-gui does not depend on {}.", FORBIDDEN_FOR_GUI.join(" or "));
        ExitCode::SUCCESS
    } else {
        eprintln!(
            "check-deps: badwire-gui must not depend on {}. It may use badwire-client and \
             badwire-proto only (specification, section 9).",
            found.join(" or ")
        );
        ExitCode::FAILURE
    }
}

/// Returns the forbidden crates named in `cargo tree --prefix none` output.
///
/// Each line of that output starts with a package name followed by a space and
/// its version.
fn forbidden_in(tree: &str) -> Vec<&'static str> {
    FORBIDDEN_FOR_GUI
        .into_iter()
        .filter(|forbidden| {
            tree.lines().any(|line| line.split_whitespace().next() == Some(forbidden))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Request, forbidden_in, parse_args};

    fn parse(args: &[&str]) -> Request {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        parse_args(&args)
    }

    #[test]
    fn only_vm_setup_check_is_built_of_the_vm_commands() {
        assert_eq!(parse(&["vm-setup", "--check"]), Request::VmSetupCheck);
        assert_eq!(parse(&["vm-setup"]), Request::NotImplemented("vm-setup"));
        assert_eq!(parse(&["vm-test", "--suite", "smoke"]), Request::NotImplemented("vm-test"));
        assert_eq!(parse(&["vm-test"]), Request::NotImplemented("vm-test"));
        assert!(matches!(parse(&["vm-setup", "--bogus"]), Request::Usage(_)));
        assert!(matches!(parse(&["vm-setup", "--check", "x"]), Request::Usage(_)));
    }

    #[test]
    fn other_commands_parse() {
        assert_eq!(parse(&[]), Request::Help);
        assert_eq!(parse(&["--help"]), Request::Help);
        assert_eq!(parse(&["check-deps"]), Request::CheckDeps);
        assert!(matches!(parse(&["nope"]), Request::Usage(_)));
    }

    #[test]
    fn clean_tree_has_no_forbidden_crates() {
        let tree = "badwire-gui v0.0.0 (/repo/crates/badwire-gui)\n\
                    badwire-client v0.0.0 (/repo/crates/badwire-client)\n\
                    badwire-proto v0.0.0 (/repo/crates/badwire-proto)\n";
        assert!(forbidden_in(tree).is_empty());
    }

    #[test]
    fn direct_and_transitive_dependencies_are_reported() {
        let tree = "badwire-gui v0.0.0 (/repo/crates/badwire-gui)\n\
                    badwire-client v0.0.0 (/repo/crates/badwire-client)\n\
                    badwire-core v0.0.0 (/repo/crates/badwire-core)\n\
                    badwire-divert v0.0.0 (/repo/crates/badwire-divert)\n";
        assert_eq!(forbidden_in(tree), ["badwire-core", "badwire-divert"]);
    }

    #[test]
    fn similar_names_do_not_match() {
        let tree = "badwire-gui v0.0.0 (/repo/crates/badwire-gui)\n\
                    badwire-core-extras v0.1.0\n\
                    not-badwire-divert v0.1.0\n";
        assert!(forbidden_in(tree).is_empty());
    }
}
