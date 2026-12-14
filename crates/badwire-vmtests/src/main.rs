// SPDX-License-Identifier: MIT OR Apache-2.0
//! `badwire-vmtests`: runs VM tests by catalog ID inside the Windows test VM (section 12).
//!
//! ```text
//! badwire-vmtests [--suite smoke|full|soak] [--filter <id>] --out <dir> [--probe <path>]
//! badwire-vmtests --list [--suite smoke|full|soak] [--filter <id>]
//! ```
//!
//! It writes `results.json` and `junit.xml` to `--out`, and each test's files to a folder named
//! after its ID. `results.json` also says whether it ran elevated. Before any test it reads
//! whether it runs inside a Hyper-V guest and says so on stderr; a test that loads a driver is
//! an error, and does not run, unless it does ([`badwire_vmtests::guest`]). Exit code 0 when no selected
//! test failed, 1 when one failed or ended in an error, 2 for a usage error. It runs only on
//! Windows; elsewhere it builds and exits 1.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use badwire_vmtests::catalog::{self, Entry, Suite};
use badwire_vmtests::report::{
    self, GuestReport, JUNIT_FILE, RESULTS_FILE, RESULTS_SCHEMA_VERSION, TestReport, TestResult,
};
use badwire_vmtests::smoke;
use badwire_vmtests::{elevation, guest};

const USAGE: &str = "\
usage: badwire-vmtests [--suite smoke|full|soak] [--filter <id>] --out <dir> [--probe <path>]
       badwire-vmtests --list [--suite smoke|full|soak] [--filter <id>]";

/// The parsed command line.
#[derive(Debug, Default, PartialEq, Eq)]
struct Args {
    suite: Option<Suite>,
    filter: Option<String>,
    out: Option<PathBuf>,
    probe: Option<PathBuf>,
    list: bool,
}

/// Reads the command line, without the program name.
fn parse(args: &[String]) -> Result<Args, String> {
    let mut parsed = Args::default();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        let mut value =
            |name: &str| rest.next().cloned().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            "--suite" => {
                let name = value("--suite")?;
                parsed.suite =
                    Some(Suite::parse(&name).ok_or_else(|| format!("unknown suite {name:?}"))?);
            }
            "--filter" => parsed.filter = Some(value("--filter")?),
            "--out" => parsed.out = Some(PathBuf::from(value("--out")?)),
            "--probe" => parsed.probe = Some(PathBuf::from(value("--probe")?)),
            "--list" => parsed.list = true,
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    if !parsed.list && parsed.out.is_none() {
        return Err(String::from("--out is required"));
    }
    Ok(parsed)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse(&args) {
        Ok(args) => args,
        Err(message) => {
            eprintln!("badwire-vmtests: {message}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let selection = match catalog::select(args.suite, args.filter.as_deref()) {
        Ok(selection) => selection,
        Err(error) => {
            eprintln!("badwire-vmtests: {error}");
            return ExitCode::from(2);
        }
    };
    if args.list {
        for entry in &selection.run {
            println!("{}  {}", entry.id, entry.title);
        }
        for entry in &selection.not_implemented {
            println!("{}  {} (not implemented yet)", entry.id, entry.title);
        }
        return ExitCode::SUCCESS;
    }
    if !cfg!(windows) {
        eprintln!(
            "badwire-vmtests runs inside the Windows test VM only (specification, section 12)."
        );
        return ExitCode::FAILURE;
    }
    let Some(out) = args.out else {
        return ExitCode::from(2);
    };
    if let Err(error) = std::fs::create_dir_all(&out) {
        eprintln!("badwire-vmtests: could not create {}: {error}", out.display());
        return ExitCode::FAILURE;
    }
    let probe = args.probe.unwrap_or_else(sibling_probe);
    // The harness fails the run unless this is true; why it is unknown goes to stderr, which
    // the harness keeps as vm/vmtests.stderr.txt.
    let elevated = match elevation::elevated() {
        Ok(elevated) => Some(elevated),
        Err(error) => {
            eprintln!("badwire-vmtests: could not tell whether it runs elevated: {error}");
            None
        }
    };

    // Read once, before any test, on every run, so stderr always shows it; it decides only
    // whether the tests that load a driver may run.
    let guest = guest::hyperv_guest();
    match &guest {
        Ok(name) => eprintln!("badwire-vmtests: inside the Hyper-V guest {name:?}"),
        Err(why) => eprintln!(
            "badwire-vmtests: {why}; tests that load a driver are reported as errors and not run"
        ),
    }

    let mut tests = Vec::new();
    for entry in selection.run.iter().chain(&selection.not_implemented) {
        let report = report_for(entry, Some(&guest), &probe, &out);
        println!(
            "{:<8} {:<10} {:>7.1} s  {}",
            report.result.name(),
            report.id,
            report.duration_s,
            report.message.as_deref().unwrap_or("")
        );
        tests.push(report);
    }
    // Catalog order, as the harness and the summary list them.
    tests.sort_by_key(|test| catalog::CATALOG.iter().position(|entry| entry.id == test.id));

    let suite_name = args.suite.map_or("filter", Suite::name);
    let results = GuestReport {
        schema_version: RESULTS_SCHEMA_VERSION,
        suite: args.suite.map(|suite| suite.name().to_owned()),
        filter: args.filter,
        elevated,
        tests,
    };
    let written = serde_json::to_string_pretty(&results)
        .map_err(|error| error.to_string())
        .and_then(|json| {
            std::fs::write(out.join(RESULTS_FILE), json).map_err(|error| error.to_string())
        })
        .and_then(|()| {
            std::fs::write(out.join(JUNIT_FILE), report::junit(suite_name, &results.tests))
                .map_err(|error| error.to_string())
        });
    if let Err(error) = written {
        eprintln!("badwire-vmtests: could not write the results: {error}");
        return ExitCode::FAILURE;
    }
    if results.passed() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

/// The report of one test: an error, without running it, if it loads a driver and `guest` does
/// not show a Hyper-V guest ([`guest::refusal`]); otherwise what [`run`] reports.
fn report_for(
    entry: &Entry,
    guest: Option<&Result<String, String>>,
    probe: &std::path::Path,
    out: &std::path::Path,
) -> TestReport {
    guest::refusal(entry, guest).unwrap_or_else(|| run(entry, probe, out))
}

/// Runs one test, or reports it skipped if it is not built yet. Call it only through
/// [`report_for`], which refuses a driver test outside a Hyper-V guest; and never call either
/// with a catalog entry that loads a driver and a faked guest, in a test or elsewhere, since
/// once that test is built it would load the driver wherever this runs.
fn run(entry: &Entry, probe: &std::path::Path, out: &std::path::Path) -> TestReport {
    match entry.id {
        smoke::ID => smoke::loopback(probe, out),
        id => TestReport {
            id: id.to_owned(),
            result: TestResult::Skipped,
            duration_s: 0.0,
            message: Some(String::from("not implemented yet")),
            artefacts: Vec::new(),
        },
    }
}

/// `badwire-probe.exe` next to this program.
fn sibling_probe() -> PathBuf {
    let name = if cfg!(windows) { "badwire-probe.exe" } else { "badwire-probe" };
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(name)))
        .unwrap_or_else(|| PathBuf::from(name))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn args(list: &[&str]) -> Result<Args, String> {
        parse(&list.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn the_command_line_parses() {
        let parsed = args(&["--suite", "smoke", "--filter", "T-SMOKE-1", "--out", "r"]).unwrap();
        assert_eq!(parsed.suite, Some(Suite::Smoke));
        assert_eq!(parsed.filter.as_deref(), Some("T-SMOKE-1"));
        assert_eq!(parsed.out, Some(PathBuf::from("r")));
        assert!(args(&["--list"]).unwrap().list);
    }

    #[test]
    fn usage_errors_are_reported() {
        assert_eq!(args(&["--suite", "smoke"]), Err(String::from("--out is required")));
        assert_eq!(args(&["--suite"]), Err(String::from("--suite needs a value")));
        assert!(args(&["--suite", "nightly", "--out", "r"]).is_err());
        assert!(args(&["--bogus"]).is_err());
    }

    /// A driver test that no arm of [`run`] can match, unlike the catalog's: these tests must
    /// never send a real driver test to [`run`], which would load the driver once it is built.
    const NO_SUCH_TEST: Entry = Entry {
        id: "T-NONE-0",
        title: "not in the catalog",
        suites: &[Suite::Full],
        implemented: false,
        parts: catalog::Parts::Guest,
        loads_driver: true,
    };

    #[test]
    fn a_test_that_is_not_built_is_skipped() {
        assert!(catalog::find(NO_SUCH_TEST.id).is_none());
        // Inside a guest, a driver test goes through the check to `run`.
        let guest = Ok(String::from("Win11"));
        let report = report_for(&NO_SUCH_TEST, Some(&guest), Path::new("x"), Path::new("y"));
        assert_eq!(report.result, TestResult::Skipped);
        assert_eq!(report.message.as_deref(), Some("not implemented yet"));
    }

    #[test]
    fn a_driver_test_outside_a_guest_is_an_error_and_does_not_run() {
        let entry = catalog::find("T-DRV-1").unwrap();
        let host = Err(String::from("it was not shown to run inside a Hyper-V guest"));
        for guest in [Some(&host), None] {
            let report = report_for(entry, guest, Path::new("x"), Path::new("y"));
            assert_eq!(report.result, TestResult::Error);
            assert!(report.message.unwrap_or_default().contains("loads a driver"));
        }
    }
}
