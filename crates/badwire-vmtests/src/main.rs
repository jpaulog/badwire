// SPDX-License-Identifier: MIT OR Apache-2.0
//! `badwire-vmtests`: runs VM tests by catalog ID inside the Windows test VM (section 12).
//!
//! ```text
//! badwire-vmtests [--suite smoke|full|soak] [--filter <id>] --out <dir> [--probe <path>]
//!                 [--vm-id <guid>] [--windivert <dir>] [--badwire <path>]
//! badwire-vmtests --list [--suite smoke|full|soak] [--filter <id>]
//! ```
//!
//! `--windivert` names the folder with the unpacked x64 `WinDivert.dll` and `WinDivert64.sys`,
//! which the harness unpacks in the VM; T-DRV-1 loads the driver from it and reports an error
//! without it. `--badwire` names `badwire.exe`: T-DRV-1 runs its `doctor --json` while its
//! handle is open, and reports an error, loading nothing, without it.
//!
//! It writes `results.json` and `junit.xml` to `--out`, and each test's files to a folder named
//! after its ID. `results.json` also says whether it ran elevated. Before any test it reads
//! whether it runs inside the test VM, the Hyper-V guest whose Data Exchange ID equals
//! `--vm-id`, and says on stderr which key answered and whether the ID matched; a test that
//! loads a driver is an error, and does not run, unless it does
//! ([`badwire_vmtests::guest`]). Exit code 0 when no selected test failed, 1 when one failed or
//! ended in an error, 2 for a usage error. It runs only on Windows; elsewhere it builds and
//! exits 1.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use badwire_doctor::host::elevation;
use badwire_vmtests::catalog::{self, Suite};
use badwire_vmtests::dispatch;
use badwire_vmtests::guest::{self, VmId};
use badwire_vmtests::report::{
    self, GuestReport, JUNIT_FILE, RESULTS_FILE, RESULTS_SCHEMA_VERSION,
};

const USAGE: &str = "\
usage: badwire-vmtests [--suite smoke|full|soak] [--filter <id>] --out <dir> [--probe <path>]
                       [--vm-id <guid>] [--windivert <dir>] [--badwire <path>]
       badwire-vmtests --list [--suite smoke|full|soak] [--filter <id>]";

/// The parsed command line.
#[derive(Debug, Default, PartialEq, Eq)]
struct Args {
    suite: Option<Suite>,
    filter: Option<String>,
    out: Option<PathBuf>,
    probe: Option<PathBuf>,
    vm_id: Option<VmId>,
    windivert: Option<PathBuf>,
    badwire: Option<PathBuf>,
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
            "--vm-id" => {
                let id = value("--vm-id")?;
                parsed.vm_id =
                    Some(VmId::parse(&id).ok_or_else(|| format!("--vm-id {id:?} is not a GUID"))?);
            }
            "--windivert" => parsed.windivert = Some(PathBuf::from(value("--windivert")?)),
            "--badwire" => parsed.badwire = Some(PathBuf::from(value("--badwire")?)),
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

    // Read once, before any test, on every run, so stderr always shows which key answered and
    // whether the ID matched (never the IDs); it decides only whether the tests that load a
    // driver may run.
    let guest = guest::test_vm(args.vm_id);
    match &guest {
        Ok(proof) => eprintln!(
            "badwire-vmtests: inside the test VM: HKLM\\{} answered and its {} matched --vm-id",
            proof.key(),
            guest::VM_ID_VALUE
        ),
        Err(why) => eprintln!(
            "badwire-vmtests: {why}; tests that load a driver are reported as errors and not run"
        ),
    }

    let context = dispatch::Context {
        probe: &probe,
        out: &out,
        windivert: args.windivert.as_deref(),
        badwire: args.badwire.as_deref(),
    };
    let mut tests = Vec::new();
    for entry in selection.run.iter().chain(&selection.not_implemented) {
        let report = dispatch::report_for(entry, &guest, &context);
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
    use super::*;

    const ID: &str = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";

    fn args(list: &[&str]) -> Result<Args, String> {
        parse(&list.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn the_command_line_parses() {
        let parsed = args(&["--suite", "smoke", "--filter", "T-SMOKE-1", "--out", "r"]).unwrap();
        assert_eq!(parsed.suite, Some(Suite::Smoke));
        assert_eq!(parsed.filter.as_deref(), Some("T-SMOKE-1"));
        assert_eq!(parsed.out, Some(PathBuf::from("r")));
        assert_eq!(parsed.vm_id, None);
        assert!(args(&["--list"]).unwrap().list);
        let parsed = args(&["--out", "r", "--vm-id", &format!("{{{}}}", ID.to_uppercase())]);
        assert_eq!(parsed.unwrap().vm_id, VmId::parse(ID));
        let parsed = args(&["--out", "r", "--windivert", "C:\\wd\\x64"]).unwrap();
        assert_eq!(parsed.windivert, Some(PathBuf::from("C:\\wd\\x64")));
        assert_eq!(args(&["--out", "r"]).unwrap().windivert, None);
        let parsed = args(&["--out", "r", "--badwire", "C:\\bin\\badwire.exe"]).unwrap();
        assert_eq!(parsed.badwire, Some(PathBuf::from("C:\\bin\\badwire.exe")));
        assert_eq!(args(&["--out", "r"]).unwrap().badwire, None);
    }

    #[test]
    fn usage_errors_are_reported() {
        assert_eq!(args(&["--suite", "smoke"]), Err(String::from("--out is required")));
        assert_eq!(args(&["--suite"]), Err(String::from("--suite needs a value")));
        assert!(args(&["--suite", "nightly", "--out", "r"]).is_err());
        assert!(args(&["--bogus"]).is_err());
        assert_eq!(args(&["--out", "r", "--vm-id"]), Err(String::from("--vm-id needs a value")));
        assert_eq!(
            args(&["--out", "r", "--windivert"]),
            Err(String::from("--windivert needs a value"))
        );
        assert_eq!(
            args(&["--out", "r", "--badwire"]),
            Err(String::from("--badwire needs a value"))
        );
        assert_eq!(
            args(&["--out", "r", "--vm-id", "win11"]),
            Err(String::from("--vm-id \"win11\" is not a GUID"))
        );
    }
}
