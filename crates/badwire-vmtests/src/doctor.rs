// SPDX-License-Identifier: MIT OR Apache-2.0
//! Whether a report of `badwire doctor --json` is clean, as the criterion of T-DRV-1 asks
//! (specification, section 12).
//!
//! The harness runs doctor in the guest before and after `badwire-vmtests`, and T-DRV-1 runs it
//! once more while its handle is open. Each report is judged here, from its JSON document and
//! never from the exit code of the process. A report is **clean** when all of this holds:
//!
//! - it is the document of `schema_version` 1 of `badwire doctor`, with each of the six checks
//!   exactly once and no other check, and its verdict is the one its checks give;
//! - no check is `fail`, `error` or `skipped`: a check that could not run, or did not, has not
//!   shown that the machine is clean;
//! - only `code_integrity_events` is a `warning`, which it is for an audited load (event 3076)
//!   that names WinDivert, and for a read that stopped at its limit of events without finding
//!   one that names WinDivert: the driver loaded, or nothing was found in what was read, so
//!   the test does not fail for it, and the warning is passed on. The warning is accepted
//!   only when the check's details hold `blocked` as the number 0; with a count above zero,
//!   or none that can be read, the report is not clean. A blocked load (event 3077) is
//!   `fail`, and so not clean;
//! - the loaded driver is what the moment asks. Before and after: no service named
//!   `WinDivert` exists (`state` is `not_installed`) and nothing was opened. During: the
//!   service runs, a handle was opened and closed, and the driver reports version 2.2.
//!
//! The mode of the Windows Driver Policy never decides: `enforcement`, `evaluation` and `none`
//! are all `ok` in doctor. A mode that could not be read is `error` or `skipped`, and so not
//! clean; and a `driver_policy` check that names any other mode, or none, is not clean either,
//! whatever its status.

use std::fmt;

use badwire_doctor::checks::EXPECTED_VERSION;
use badwire_doctor::report::{
    CHECK_IDS, CODE_INTEGRITY_EVENTS, COMMAND, DRIVER_POLICY, LOADED_DRIVER, Report,
    SCHEMA_VERSION, Status, TOOL, Verdict,
};

/// When doctor ran, relative to the handle of T-DRV-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Moment {
    /// Before `badwire-vmtests` started: no WinDivert service may exist.
    Before,
    /// While T-DRV-1 holds its handle open: the driver runs and reports its version.
    During,
    /// After `badwire-vmtests` ended: no WinDivert service may be left.
    After,
}

impl Moment {
    /// `before`, `during` or `after`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Before => "before",
            Self::During => "during",
            Self::After => "after",
        }
    }

    /// The file the report is saved as: `doctor-before.json`, `doctor-during.json` or
    /// `doctor-after.json`.
    pub fn file(self) -> &'static str {
        match self {
            Self::Before => "doctor-before.json",
            Self::During => "doctor-during.json",
            Self::After => "doctor-after.json",
        }
    }
}

/// The modes of the Windows Driver Policy that a clean report may name (`details.mode` of
/// `driver_policy`).
pub const POLICY_MODES: [&str; 3] = ["enforcement", "evaluation", "none"];

/// [`POLICY_MODES`] as a message lists them.
const POLICY_MODES_SHOWN: &str = "enforcement, evaluation and none";

/// What a clean report said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clean {
    /// One line: the policy mode and the state of the driver.
    pub summary: String,
    /// The message of each check that is a warning in a clean report.
    pub warnings: Vec<String>,
}

/// Why a report of `badwire doctor` is not clean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotClean {
    /// Every reason, in the order of the checks. At least one.
    pub problems: Vec<String>,
}

impl NotClean {
    /// A report that is not clean for one reason.
    fn because(problem: String) -> Self {
        Self { problems: vec![problem] }
    }
}

impl fmt::Display for NotClean {
    /// The reasons, joined with `; `.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.problems.join("; "))
    }
}

impl std::error::Error for NotClean {}

/// Judges `text`, what `badwire doctor --json` printed at `moment`. A report that is not clean
/// gives every reason why, in the order of the checks.
pub fn judge(text: &str, moment: Moment) -> Result<Clean, NotClean> {
    let text = text.trim_start_matches('\u{feff}').trim();
    let report: Report = serde_json::from_str(text).map_err(|error| {
        NotClean::because(format!(
            "what `badwire doctor --json` printed is not its JSON document: {error}"
        ))
    })?;
    let mut problems = Vec::new();
    if report.schema_version != SCHEMA_VERSION {
        return Err(NotClean::because(format!(
            "the doctor report has schema_version {}, and this harness reads {SCHEMA_VERSION}",
            report.schema_version
        )));
    }
    if report.tool != TOOL || report.command != COMMAND {
        problems.push(format!(
            "the report is of {:?} {:?}, not of {TOOL} {COMMAND}",
            report.tool, report.command
        ));
    }
    for id in CHECK_IDS {
        match report.checks.iter().filter(|check| check.id == id).count() {
            1 => {}
            0 => problems.push(format!("the check {id} is missing")),
            count => problems.push(format!("the check {id} is listed {count} times")),
        }
    }
    // A check this rule does not know has not been judged by it, whatever its status.
    for check in &report.checks {
        if !CHECK_IDS.contains(&check.id.as_str()) {
            problems
                .push(format!("the check {} is none of the checks this harness knows", check.id));
        }
    }
    if Verdict::of(&report.checks) != report.verdict {
        problems.push(format!(
            "the verdict {} is not the one the checks give, {}",
            report.verdict.name(),
            Verdict::of(&report.checks).name()
        ));
    }
    let mut warnings = Vec::new();
    for check in &report.checks {
        match check.status {
            Status::Ok => {}
            // The one warning that is accepted, and only for what its details show: no load
            // that was read was blocked. The status alone is not taken for that.
            Status::Warning if check.id == CODE_INTEGRITY_EVENTS => {
                let blocked = &check.details["blocked"];
                if blocked.as_u64() == Some(0) {
                    warnings.push(format!("doctor {}: {}", moment.name(), check.message));
                } else {
                    problems.push(format!(
                        "{} is warning, and its details do not show that no load was blocked \
                         (blocked: {blocked}): {}",
                        check.id, check.message
                    ));
                }
            }
            status => {
                problems.push(format!("{} is {}: {}", check.id, status.name(), check.message));
            }
        }
    }
    let mut driver = String::new();
    if let Some(loaded) = report.check(LOADED_DRIVER) {
        let state = loaded.details["state"].as_str().unwrap_or("not reported");
        let opened = loaded.details["opened"].as_bool();
        match moment {
            Moment::Before | Moment::After => {
                if state != "not_installed" || opened != Some(false) {
                    problems.push(format!(
                        "{} the test no WinDivert service may exist, and {LOADED_DRIVER} reports \
                         the state {state} (opened: {})",
                        moment.name(),
                        opened.map_or_else(|| String::from("not reported"), |o| o.to_string())
                    ));
                }
                driver = String::from("no WinDivert service exists");
            }
            Moment::During => {
                let major = loaded.details["version"]["major"].as_u64();
                let minor = loaded.details["version"]["minor"].as_u64();
                let version = match (major, minor) {
                    (Some(major), Some(minor)) => format!("{major}.{minor}"),
                    _ => String::from("not reported"),
                };
                let closed = loaded.details["closed"].as_bool();
                let expected = (Some(EXPECTED_VERSION.0), Some(EXPECTED_VERSION.1));
                if state != "running"
                    || opened != Some(true)
                    || closed != Some(true)
                    || (major, minor) != expected
                {
                    problems.push(format!(
                        "while the test holds its handle the driver must run and report version \
                         {}.{}, and {LOADED_DRIVER} reports the state {state}, the version \
                         {version} (opened: {}, closed: {})",
                        EXPECTED_VERSION.0,
                        EXPECTED_VERSION.1,
                        opened.map_or_else(|| String::from("not reported"), |o| o.to_string()),
                        closed.map_or_else(|| String::from("not reported"), |c| c.to_string()),
                    ));
                }
                driver = format!("the loaded driver reports version {version}");
            }
        }
    }
    // The mode never decides, but it must be one the rule knows: `unknown`, a mode of a later
    // doctor, or no mode at all is not a report this rule can call clean.
    let mut mode = "not reported";
    if let Some(policy) = report.check(DRIVER_POLICY) {
        let reported = &policy.details["mode"];
        match reported.as_str().filter(|mode| POLICY_MODES.contains(mode)) {
            Some(known) => mode = known,
            None => problems.push(format!(
                "{DRIVER_POLICY} reports the mode {reported}, which is none of {}",
                POLICY_MODES_SHOWN
            )),
        }
    }
    if !problems.is_empty() {
        return Err(NotClean { problems });
    }
    Ok(Clean {
        summary: format!(
            "doctor is clean {} (Windows Driver Policy mode: {mode}; {driver}{})",
            moment.name(),
            if warnings.is_empty() { "" } else { "; with a warning" }
        ),
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use badwire_divert::windivert::{FileDigest, VerifyError, WINDIVERT_2_2_2_A, Win32Error};
    use badwire_doctor::checks::{self, CiTool, Host, VersionRead};
    use badwire_doctor::error::{
        ArchitectureError, CommandError, ElevationError, EventLogError, FileError,
    };
    use badwire_doctor::host::service::Tool;
    use badwire_doctor::report::{
        ARCHITECTURE, Check, DRIVER_FILES, ELEVATION, Report, SCHEMA_VERSION,
    };
    use serde_json::{Value, json};

    use super::*;

    /// The details of `loaded_driver` when no service exists.
    fn not_installed() -> Value {
        json!({ "state": "not_installed", "opened": false, "version": null })
    }

    /// The details of `loaded_driver` when the driver runs and reports `major.minor`.
    fn running(major: u64, minor: u64) -> Value {
        json!({
            "state": "running",
            "opened": true,
            "closed": true,
            "version": { "major": major, "minor": minor },
        })
    }

    /// A report whose checks are all `ok`, in evaluation mode, with `loaded` as the details of
    /// the loaded driver.
    fn report(loaded: Value) -> Report {
        Report::new(vec![
            Check::new(ELEVATION, Status::Ok, "elevated", json!({ "elevated": true })),
            Check::new(ARCHITECTURE, Status::Ok, "x64", json!({ "native": "AMD64" })),
            Check::new(DRIVER_FILES, Status::Ok, "pinned", json!({ "verified": true })),
            Check::new(LOADED_DRIVER, Status::Ok, "driver", loaded),
            Check::new(DRIVER_POLICY, Status::Ok, "mode", json!({ "mode": "evaluation" })),
            Check::new(
                CODE_INTEGRITY_EVENTS,
                Status::Ok,
                "none",
                json!({ "audited": 0, "blocked": 0, "events": [] }),
            ),
        ])
    }

    fn text(report: &Report) -> String {
        report.json().unwrap()
    }

    /// `report` with the check `id` set to `status`.
    fn with(mut report: Report, id: &str, status: Status, message: &str) -> Report {
        let check = report.checks.iter_mut().find(|check| check.id == id).unwrap();
        check.status = status;
        check.message = message.to_owned();
        report.verdict = Verdict::of(&report.checks);
        report
    }

    #[test]
    fn a_report_with_every_check_ok_and_no_service_is_clean_before_and_after() {
        let clean = text(&report(not_installed()));
        for moment in [Moment::Before, Moment::After] {
            let judged = judge(&clean, moment).unwrap();
            assert!(judged.warnings.is_empty());
            assert!(judged.summary.contains(moment.name()), "{}", judged.summary);
            assert!(judged.summary.contains("mode: evaluation"), "{}", judged.summary);
            assert!(judged.summary.contains("no WinDivert service exists"), "{}", judged.summary);
        }
        // A byte order mark and white space around the document do not matter.
        assert!(judge(&format!("\u{feff}\r\n{clean}\r\n"), Moment::Before).is_ok());
    }

    #[test]
    fn no_policy_mode_fails_a_report_and_one_that_was_not_read_does() {
        for mode in ["enforcement", "evaluation", "none"] {
            let mut report = report(not_installed());
            report.checks[4].details = json!({ "mode": mode });
            let judged = judge(&text(&report), Moment::Before).unwrap();
            assert!(judged.summary.contains(&format!("mode: {mode}")), "{}", judged.summary);
        }
        for status in [Status::Skipped, Status::Error] {
            let unread = with(report(not_installed()), DRIVER_POLICY, status, "not read");
            let problems = judge(&text(&unread), Moment::Before).unwrap_err().problems;
            assert_eq!(problems, [format!("driver_policy is {}: not read", status.name())]);
        }
    }

    #[test]
    fn a_failed_an_errored_or_a_skipped_check_is_not_clean_whichever_it_is() {
        for id in CHECK_IDS {
            for status in [Status::Fail, Status::Error, Status::Skipped] {
                let report = with(report(not_installed()), id, status, "why");
                let problems = judge(&text(&report), Moment::After).unwrap_err().problems;
                assert!(
                    problems.contains(&format!("{id} is {}: why", status.name())),
                    "{problems:?}"
                );
            }
        }
    }

    #[test]
    fn only_the_code_integrity_check_may_warn() {
        // An audited load: the driver loaded. Clean, and the warning is passed on.
        let audited = with(report(not_installed()), CODE_INTEGRITY_EVENTS, Status::Warning, "3076");
        let judged = judge(&text(&audited), Moment::After).unwrap();
        assert_eq!(judged.warnings, ["doctor after: 3076"]);
        assert!(judged.summary.contains("with a warning"), "{}", judged.summary);
        // A blocked load is `fail` in doctor.
        let blocked = with(report(not_installed()), CODE_INTEGRITY_EVENTS, Status::Fail, "3077");
        assert!(judge(&text(&blocked), Moment::After).is_err());
        // Any other warning, such as a driver of another version or a stopped service.
        for id in [ELEVATION, ARCHITECTURE, DRIVER_FILES, LOADED_DRIVER, DRIVER_POLICY] {
            let report = with(report(not_installed()), id, Status::Warning, "w");
            let problems = judge(&text(&report), Moment::Before).unwrap_err().problems;
            assert!(problems.contains(&format!("{id} is warning: w")), "{problems:?}");
        }
    }

    /// The warning is accepted for what its details show, not for its status alone: a report
    /// whose warning does not show that no load was blocked has not shown the machine clean.
    #[test]
    fn a_warning_of_the_events_check_is_clean_only_when_its_details_show_no_blocked_load() {
        let warning = |details: Value| {
            let mut report =
                with(report(not_installed()), CODE_INTEGRITY_EVENTS, Status::Warning, "3076");
            let check =
                report.checks.iter_mut().find(|check| check.id == CODE_INTEGRITY_EVENTS).unwrap();
            check.details = details;
            text(&report)
        };
        // Zero blocked loads, whatever else the details hold.
        for clean in [json!({ "blocked": 0 }), json!({ "audited": 2, "blocked": 0, "events": [] })]
        {
            let judged = judge(&warning(clean), Moment::After).unwrap();
            assert_eq!(judged.warnings, ["doctor after: 3076"]);
        }
        // A blocked load, and a count that cannot be read as one.
        for (details, shown) in [
            (json!({ "audited": 1, "blocked": 1 }), "1"),
            (json!({ "blocked": 3 }), "3"),
            (json!({ "audited": 1, "events": [] }), "null"),
            (json!({ "blocked": null }), "null"),
            (json!({ "blocked": "0" }), "\"0\""),
            (json!({ "blocked": -1 }), "-1"),
            (json!({ "blocked": 0.5 }), "0.5"),
            (json!({ "blocked": false }), "false"),
            (json!({ "blocked": [] }), "[]"),
            (json!([]), "null"),
            (json!("blocked"), "null"),
            (Value::Null, "null"),
        ] {
            for moment in [Moment::Before, Moment::During, Moment::After] {
                let not_clean = judge(&warning(details.clone()), moment).unwrap_err();
                let expected = format!(
                    "code_integrity_events is warning, and its details do not show that no \
                     load was blocked (blocked: {shown}): 3076"
                );
                assert!(not_clean.problems.contains(&expected), "{:?}", not_clean.problems);
            }
        }
    }

    #[test]
    fn before_and_after_no_service_may_exist() {
        for state in ["running", "not_running", "unknown"] {
            let mut left = report(not_installed());
            left.checks[3].details = json!({ "state": state, "opened": false });
            for moment in [Moment::Before, Moment::After] {
                let problems = judge(&text(&left), moment).unwrap_err().problems;
                assert_eq!(problems.len(), 1, "{problems:?}");
                assert!(problems[0].contains(&format!("reports the state {state}")));
                assert!(problems[0].starts_with(moment.name()), "{problems:?}");
            }
        }
        // A driver that runs and answers is not clean before or after either.
        let problems = judge(&text(&report(running(2, 2))), Moment::After).unwrap_err().problems;
        assert!(problems[0].contains("reports the state running (opened: true)"), "{problems:?}");
        // Details without a state say nothing.
        let mut silent = report(not_installed());
        silent.checks[3].details = json!({});
        assert!(judge(&text(&silent), Moment::Before).is_err());
    }

    #[test]
    fn during_the_driver_must_run_and_report_version_2_2() {
        let judged = judge(&text(&report(running(2, 2))), Moment::During).unwrap();
        assert!(judged.summary.contains("the loaded driver reports version 2.2"));
        assert!(judged.summary.contains("clean during"), "{}", judged.summary);
        // Not loaded, another version, a version that was not read, a handle left open.
        let mut unread = running(2, 2);
        unread["version"] = json!({ "major": 2, "minor": null });
        let mut open = running(2, 2);
        open["closed"] = json!(false);
        for details in [not_installed(), running(2, 0), running(1, 2), unread, open] {
            let problems =
                judge(&text(&report(details.clone())), Moment::During).unwrap_err().problems;
            assert_eq!(problems.len(), 1, "{details}: {problems:?}");
            assert!(problems[0].contains("must run and report version 2.2"), "{problems:?}");
        }
    }

    #[test]
    fn a_document_that_is_not_the_report_is_not_clean() {
        for bad in ["", "not json", "{}", "[]", "{\"schema_version\":1}"] {
            let problems = judge(bad, Moment::Before).unwrap_err().problems;
            assert!(problems[0].contains("is not its JSON document"), "{bad:?}: {problems:?}");
        }
        let mut newer = report(not_installed());
        newer.schema_version = SCHEMA_VERSION + 1;
        let problems = judge(&text(&newer), Moment::Before).unwrap_err().problems;
        assert!(problems[0].contains("schema_version 2"), "{problems:?}");
        let mut other = report(not_installed());
        other.command = String::from("status");
        assert!(judge(&text(&other), Moment::Before).is_err());
    }

    #[test]
    fn a_check_that_is_none_of_the_six_is_not_clean() {
        // A seventh check, `ok`: this rule does not know what it checked, so it does not take
        // the report as clean.
        let mut more = report(not_installed());
        more.checks.push(Check::new("service", Status::Ok, "fine", json!({})));
        assert_eq!(more.verdict, Verdict::Ok);
        let problems = judge(&text(&more), Moment::Before).unwrap_err().problems;
        assert_eq!(problems, ["the check service is none of the checks this harness knows"]);
        // In the place of a known one: that one is missing, and the other is unknown.
        let mut renamed = report(not_installed());
        renamed.checks[1].id = String::from("Architecture");
        let problems = judge(&text(&renamed), Moment::After).unwrap_err().problems;
        assert_eq!(
            problems,
            [
                "the check architecture is missing",
                "the check Architecture is none of the checks this harness knows",
            ]
        );
    }

    #[test]
    fn a_policy_mode_that_is_none_of_the_three_is_not_clean() {
        for mode in [json!("enforcement"), json!("evaluation"), json!("none")] {
            let mut known = report(not_installed());
            known.checks[4].details = json!({ "mode": mode });
            let clean = judge(&text(&known), Moment::Before).unwrap();
            assert!(
                clean.summary.contains(&format!("mode: {}", mode.as_str().unwrap())),
                "{}",
                clean.summary
            );
        }
        // `ok` with another mode, or with none: the report does not say what the rule reads.
        for (details, shown) in [
            (json!({ "mode": "unknown" }), "\"unknown\""),
            (json!({ "mode": "audit" }), "\"audit\""),
            (json!({ "mode": "Evaluation" }), "\"Evaluation\""),
            (json!({ "mode": null }), "null"),
            (json!({ "mode": 1 }), "1"),
            (json!({}), "null"),
        ] {
            let mut odd = report(not_installed());
            odd.checks[4].details = details.clone();
            for moment in [Moment::Before, Moment::After] {
                let problems = judge(&text(&odd), moment).unwrap_err().problems;
                assert_eq!(
                    problems,
                    [format!(
                        "driver_policy reports the mode {shown}, which is none of enforcement, \
                         evaluation and none"
                    )],
                    "{details}"
                );
            }
        }
        // The same while the handle is open.
        let mut odd = report(running(2, 2));
        odd.checks[4].details = json!({ "mode": "unknown" });
        assert!(judge(&text(&odd), Moment::During).is_err());
    }

    #[test]
    fn a_missing_or_repeated_check_and_a_verdict_that_disagrees_are_not_clean() {
        let mut missing = report(not_installed());
        missing.checks.remove(4);
        let problems = judge(&text(&missing), Moment::Before).unwrap_err().problems;
        assert_eq!(problems, ["the check driver_policy is missing"]);
        let mut twice = report(not_installed());
        twice.checks.push(twice.checks[0].clone());
        let problems = judge(&text(&twice), Moment::Before).unwrap_err().problems;
        assert_eq!(problems, ["the check elevation is listed 2 times"]);
        // No checks at all: every one is missing, and nothing is taken as clean.
        let empty = Report::new(Vec::new());
        assert_eq!(
            judge(&text(&empty), Moment::Before).unwrap_err().problems.len(),
            CHECK_IDS.len()
        );
        let mut lying = with(report(not_installed()), DRIVER_FILES, Status::Fail, "f");
        lying.verdict = Verdict::Ok;
        let problems = judge(&text(&lying), Moment::Before).unwrap_err().problems;
        assert!(problems[0].contains("the verdict ok is not the one the checks give, fail"));
    }

    /// A machine for doctor's own checks: elevated, x64, the pinned files, evaluation mode, no
    /// event, and a WinDivert service that runs or does not exist.
    struct Machine {
        running: bool,
        /// The driver stops after the service was queried: the open is refused.
        stops: bool,
        version: (u64, u64),
        events: Value,
    }

    impl Host for Machine {
        type Verified = ();

        fn elevated(&mut self) -> Result<bool, ElevationError> {
            Ok(true)
        }

        fn native_architecture(&mut self) -> Result<String, ArchitectureError> {
            Ok(String::from("AMD64"))
        }

        fn program_folder(&mut self) -> Result<PathBuf, FileError> {
            Ok(PathBuf::from("C:\\badwire-test\\bin"))
        }

        fn resolved_folder(&mut self, folder: &Path) -> Result<PathBuf, FileError> {
            Ok(folder.to_path_buf())
        }

        fn digest(&mut self, path: &Path) -> Result<FileDigest, FileError> {
            let sha256 = if path.ends_with("WinDivert.dll") {
                WINDIVERT_2_2_2_A.dll
            } else {
                WINDIVERT_2_2_2_A.sys
            };
            Ok(FileDigest { len: 1, sha256 })
        }

        fn authenticode(&mut self, path: &Path) -> Result<(), Win32Error> {
            if path.ends_with("WinDivert.dll") { Err(Win32Error::NO_SIGNATURE) } else { Ok(()) }
        }

        fn verify(&mut self, _folder: &Path) -> Result<(), VerifyError> {
            Ok(())
        }

        fn release(&self, _verified: &()) -> Option<&'static str> {
            Some(WINDIVERT_2_2_2_A.name)
        }

        fn service(&mut self) -> Result<Tool, CommandError> {
            Ok(if self.running {
                Tool { exit_code: Some(0), output: String::from("STATE : 4  RUNNING") }
            } else {
                Tool { exit_code: Some(1060), output: String::from("FAILED 1060") }
            })
        }

        fn loaded_version(&mut self, _verified: &()) -> VersionRead {
            if self.stops {
                return VersionRead::OpenFailed(Win32Error::SERVICE_DOES_NOT_EXIST);
            }
            VersionRead::Opened {
                major: Ok(self.version.0),
                minor: Ok(self.version.1),
                close: Ok(()),
            }
        }

        fn citool(&mut self) -> CiTool {
            let policies = json!({ "Policies": [{
                "PolicyID": "{784C4414-79F4-4C32-A6A5-F0FB42A51D0D}",
                "IsEnforced": true,
                "IsAuthorized": true,
            }] });
            CiTool::Ran { exit_code: Some(0), stdout: policies.to_string() }
        }

        fn code_integrity_events(&mut self) -> Result<String, EventLogError> {
            Ok(json!({ "status": "ok", "detail": null, "events": self.events }).to_string())
        }
    }

    /// What doctor's own checks print is what the rule reads: the IDs, the statuses and the
    /// keys of the loaded driver's details are the ones doctor writes.
    #[test]
    fn the_reports_of_doctors_own_checks_are_judged_as_the_machine_is() {
        let run = |running, version, events| {
            text(&checks::run(&mut Machine { running, stops: false, version, events }))
        };
        let quiet = run(false, (2, 2), json!([]));
        let before = judge(&quiet, Moment::Before).unwrap();
        assert!(before.summary.contains("mode: evaluation"), "{}", before.summary);
        assert!(judge(&quiet, Moment::After).is_ok());
        assert!(judge(&quiet, Moment::During).is_err());

        let loaded = run(true, (2, 2), json!([]));
        let during = judge(&loaded, Moment::During).unwrap();
        assert!(during.summary.contains("reports version 2.2"), "{}", during.summary);
        assert!(judge(&loaded, Moment::Before).is_err());
        assert!(judge(&loaded, Moment::After).is_err());
        // A driver that ran at the query and was gone at the open may have left its service
        // registered: that report is clean at no moment.
        let stopping = text(&checks::run(&mut Machine {
            running: true,
            stops: true,
            version: (2, 2),
            events: json!([]),
        }));
        for moment in [Moment::Before, Moment::During, Moment::After] {
            let problems = judge(&stopping, moment).unwrap_err().problems;
            assert!(problems.iter().any(|p| p.contains("stopped_before_open")), "{problems:?}");
        }
        // A driver of another version is a warning of doctor, and not clean.
        assert!(judge(&run(true, (2, 0), json!([])), Moment::During).is_err());

        // An audited load is a warning that is passed on; a blocked one is not clean.
        let event = |id: u64| json!([{ "id": id, "time": "t", "data": { "File Name": "x\\WinDivert64.sys" } }]);
        let audited = judge(&run(false, (2, 2), event(3076)), Moment::After).unwrap();
        assert_eq!(audited.warnings.len(), 1);
        assert!(audited.warnings[0].starts_with("doctor after: Code Integrity audited"));
        assert!(judge(&run(false, (2, 2), event(3077)), Moment::After).is_err());
    }

    #[test]
    fn each_moment_names_its_file() {
        assert_eq!(Moment::Before.file(), "doctor-before.json");
        assert_eq!(Moment::During.file(), "doctor-during.json");
        assert_eq!(Moment::After.file(), "doctor-after.json");
    }
}
