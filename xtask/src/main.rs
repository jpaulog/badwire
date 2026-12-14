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

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        None | Some("help" | "--help" | "-h") => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        Some("check-deps") => check_deps(),
        Some("vm-setup") => {
            let rest: Vec<String> = args.collect();
            match rest.as_slice() {
                [flag] if flag == "--check" => vm_setup_check(),
                [] => not_implemented("vm-setup"),
                _ => {
                    eprintln!("usage: cargo xtask vm-setup --check\n\n{HELP}");
                    ExitCode::from(2)
                }
            }
        }
        Some("vm-test") => not_implemented("vm-test"),
        Some(other) => {
            eprintln!("unknown command `{other}`\n\n{HELP}");
            ExitCode::from(2)
        }
    }
}

/// Reports that `command` is not built yet.
fn not_implemented(command: &str) -> ExitCode {
    eprintln!("cargo xtask {command}: not implemented yet (task M0-08).");
    ExitCode::from(2)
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
    use super::forbidden_in;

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
