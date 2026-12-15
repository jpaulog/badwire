// SPDX-License-Identifier: MIT OR Apache-2.0
//! Build, packaging and test orchestration for the badwire workspace.
//!
//! Run it as `cargo xtask <command>`. The alias lives in `.cargo/config.toml`.

#![forbid(unsafe_code)]

mod config;
mod pe;
mod powershell;
mod process;
mod vm_actions;
mod vm_build;
mod vm_scripts;
mod vm_setup;
mod vm_test;

use std::path::PathBuf;
use std::process::{Command, ExitCode};

use badwire_vmtests::catalog::Suite;

const HELP: &str = "\
badwire workspace automation

Usage: cargo xtask <command>

Commands:
  check-deps   Fail if badwire-gui depends on badwire-core or badwire-divert
  vm-setup --check
               Report whether the Hyper-V test VM in xtask.toml is ready; changes nothing
  vm-build     Build the binaries for the VM with a static C runtime and check their imports
  vm-test [--suite smoke|full|soak] [--filter <id>] [--config <path>]
               Restore the VM's checkpoint and run the VM tests in it (section 12). Results go
               to target/vm-results/<timestamp>/ and target/vm-results/latest/
  vm-test --filter T-DRV-1 --variant <name> [--config <path>]
               A variant run: T-DRV-1 with another official WinDivert release, the one that
               [windivert.variants.\"<name>\"] of xtask.toml names. Not a result of T-DRV-1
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
    /// `vm-build`.
    VmBuild,
    /// `vm-test`.
    VmTest(VmTestArgs),
    /// A usage error, with its message: exit 2.
    Usage(String),
}

/// The arguments of `vm-test`.
#[derive(Debug, Default, PartialEq, Eq)]
struct VmTestArgs {
    /// `--suite`.
    suite: Option<Suite>,
    /// `--filter`.
    filter: Option<String>,
    /// `--config`: another `xtask.toml`.
    config: Option<PathBuf>,
    /// `--variant`: the name of a `[windivert.variants]` table, for a variant run of T-DRV-1.
    variant: Option<String>,
}

/// Reads the arguments after `vm-test`.
fn parse_vm_test(args: &[&str]) -> Result<VmTestArgs, String> {
    let mut parsed = VmTestArgs::default();
    let mut rest = args.iter();
    while let Some(&arg) = rest.next() {
        let mut value = || rest.next().copied().ok_or_else(|| format!("{arg} needs a value"));
        match arg {
            "--suite" => {
                let name = value()?;
                let suite = Suite::parse(name)
                    .ok_or_else(|| format!("unknown suite `{name}`: use smoke, full or soak"))?;
                parsed.suite = Some(suite);
            }
            "--filter" => parsed.filter = Some(value()?.to_owned()),
            "--config" => parsed.config = Some(PathBuf::from(value()?)),
            "--variant" => {
                let name = value()?;
                // The name goes into messages and into summary.json, and names a table of
                // xtask.toml, whose names hold these characters only.
                let plain = !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
                if !plain {
                    return Err(String::from(
                        "--variant needs the name of a [windivert.variants] table of xtask.toml, \
                         such as WinDivert-2.2.1-A: ASCII letters, digits, `.`, `_` and `-`",
                    ));
                }
                parsed.variant = Some(name.to_owned());
            }
            other => return Err(format!("unknown argument `{other}` for vm-test")),
        }
    }
    if parsed.suite.is_none() && parsed.filter.is_none() {
        return Err(String::from("vm-test needs --suite smoke|full|soak, --filter <id>, or both"));
    }
    // With a suite there is a filter or none; without one, the check above asked for a filter.
    // Whether the filter selects T-DRV-1 alone is the catalog's to say: `vm_test::main` asks it.
    if parsed.variant.is_some() && parsed.suite.is_some() {
        return Err(String::from(
            "--variant is for a run of T-DRV-1 alone: use it with --filter T-DRV-1 and without \
             --suite",
        ));
    }
    Ok(parsed)
}

/// Reads the arguments after `cargo xtask`.
fn parse_args(args: &[String]) -> Request {
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] | ["help" | "--help" | "-h"] => Request::Help,
        ["check-deps"] => Request::CheckDeps,
        ["vm-setup", "--check"] => Request::VmSetupCheck,
        // The setup itself is the user's: the harness never changes host settings.
        ["vm-setup", ..] => Request::Usage(String::from(
            "usage: cargo xtask vm-setup --check (the setup itself is done by hand, following \
             the instructions --check prints)",
        )),
        ["vm-build"] => Request::VmBuild,
        ["vm-test", rest @ ..] => match parse_vm_test(rest) {
            Ok(args) => Request::VmTest(args),
            Err(message) => Request::Usage(message),
        },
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
        Request::VmBuild => vm_build_only(),
        Request::VmTest(args) => vm_test::main(
            args.suite,
            args.filter.as_deref(),
            args.variant.as_deref(),
            &args.config.unwrap_or_else(config::default_path),
        ),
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

/// `cargo xtask vm-build`: builds the VM binaries as `vm-test` does and checks their imports.
fn vm_build_only() -> ExitCode {
    let log = vm_build::workspace_root().join("target").join("vm-build").join("build.log");
    if let Some(dir) = log.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    match vm_build::build(&log) {
        Ok(built) => {
            for (name, dlls) in &built.imports {
                println!("{name}: imports {}", dlls.join(", "));
            }
            for file in &built.files {
                println!("built {}", file.display());
            }
            println!("No binary imports a C runtime DLL. Build log: {}", log.display());
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("vm-build: {message}. Build log: {}", log.display());
            ExitCode::FAILURE
        }
    }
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
    use super::*;

    fn parse(args: &[&str]) -> Request {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        parse_args(&args)
    }

    #[test]
    fn the_vm_commands_parse() {
        assert_eq!(parse(&["vm-setup", "--check"]), Request::VmSetupCheck);
        assert!(matches!(parse(&["vm-setup"]), Request::Usage(_)));
        assert!(matches!(parse(&["vm-setup", "--bogus"]), Request::Usage(_)));
        assert!(matches!(parse(&["vm-setup", "--check", "x"]), Request::Usage(_)));
        assert_eq!(parse(&["vm-build"]), Request::VmBuild);
        assert_eq!(
            parse(&["vm-test", "--suite", "smoke"]),
            Request::VmTest(VmTestArgs { suite: Some(Suite::Smoke), ..VmTestArgs::default() })
        );
        assert_eq!(
            parse(&["vm-test", "--filter", "T-SMOKE-1", "--config", "x.toml"]),
            Request::VmTest(VmTestArgs {
                suite: None,
                filter: Some(String::from("T-SMOKE-1")),
                config: Some(PathBuf::from("x.toml")),
                variant: None,
            })
        );
        assert!(matches!(parse(&["vm-test"]), Request::Usage(_)));
        assert!(matches!(parse(&["vm-test", "--suite"]), Request::Usage(_)));
        assert!(matches!(parse(&["vm-test", "--suite", "nightly"]), Request::Usage(_)));
        assert!(matches!(parse(&["vm-test", "--suite", "smoke", "--bogus"]), Request::Usage(_)));
    }

    #[test]
    fn a_variant_run_is_asked_for_by_name_with_the_filter_and_without_a_suite() {
        assert_eq!(
            parse(&["vm-test", "--filter", "T-DRV-1", "--variant", "WinDivert-2.2.1-A"]),
            Request::VmTest(VmTestArgs {
                suite: None,
                filter: Some(String::from("T-DRV-1")),
                config: None,
                variant: Some(String::from("WinDivert-2.2.1-A")),
            })
        );
        // In any order, and with another configuration file.
        assert_eq!(
            parse(&["vm-test", "--variant", "V_1.0", "--config", "x.toml", "--filter", "t-drv-1"]),
            Request::VmTest(VmTestArgs {
                suite: None,
                filter: Some(String::from("t-drv-1")),
                config: Some(PathBuf::from("x.toml")),
                variant: Some(String::from("V_1.0")),
            })
        );
        let usage = |args: &[&str]| match parse(args) {
            Request::Usage(message) => message,
            other => panic!("{args:?} parsed as {other:?}"),
        };
        let alone = "--variant is for a run of T-DRV-1 alone: use it with --filter T-DRV-1 and \
             without --suite";
        // Not with a suite, with or without the filter, and not without the filter.
        for args in [
            &["vm-test", "--suite", "full", "--variant", "WinDivert-2.2.1-A"][..],
            &[
                "vm-test",
                "--suite",
                "full",
                "--filter",
                "T-DRV-1",
                "--variant",
                "WinDivert-2.2.1-A",
            ],
            &["vm-test", "--variant", "WinDivert-2.2.1-A", "--suite", "smoke"],
        ] {
            assert_eq!(usage(args), alone, "{args:?}");
        }
        assert_eq!(
            usage(&["vm-test", "--variant", "WinDivert-2.2.1-A"]),
            "vm-test needs --suite smoke|full|soak, --filter <id>, or both"
        );
        assert_eq!(
            usage(&["vm-test", "--filter", "T-DRV-1", "--variant"]),
            "--variant needs a value"
        );
        // The name is a table's name: nothing that a message or a path could trip on.
        for bad in ["", "a b", "it's", "..\\x", "a/b", "\u{1b}[2J", "caf\u{e9}"] {
            let message = usage(&["vm-test", "--filter", "T-DRV-1", "--variant", bad]);
            assert!(message.starts_with("--variant needs the name of a"), "{bad:?}: {message}");
        }
        // Without the option nothing changes.
        assert_eq!(
            parse(&["vm-test", "--filter", "T-DRV-1"]),
            Request::VmTest(VmTestArgs {
                filter: Some(String::from("T-DRV-1")),
                ..VmTestArgs::default()
            })
        );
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
