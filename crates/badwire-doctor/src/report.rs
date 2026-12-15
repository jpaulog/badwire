// SPDX-License-Identifier: MIT OR Apache-2.0
//! The document `badwire doctor --json` prints (specification, section 7).
//!
//! Adding a key does not raise [`SCHEMA_VERSION`]; removing or renaming one, or changing its
//! meaning, does.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::JsonError;

/// Version of the document.
pub const SCHEMA_VERSION: u32 = 1;

/// The `tool` of the document.
pub const TOOL: &str = "badwire";

/// The `command` of the document.
pub const COMMAND: &str = "doctor";

/// The ID of the check that says whether the process is elevated.
pub const ELEVATION: &str = "elevation";
/// The ID of the check of the machine's native architecture.
pub const ARCHITECTURE: &str = "architecture";
/// The ID of the check of the two WinDivert files beside the program.
pub const DRIVER_FILES: &str = "driver_files";
/// The ID of the check of the WinDivert driver that is loaded, if one is.
pub const LOADED_DRIVER: &str = "loaded_driver";
/// The ID of the check of the Windows Driver Policy mode.
pub const DRIVER_POLICY: &str = "driver_policy";
/// The ID of the check of the Code Integrity events that name WinDivert.
pub const CODE_INTEGRITY_EVENTS: &str = "code_integrity_events";

/// Every check, in the order of the document.
pub const CHECK_IDS: [&str; 6] =
    [ELEVATION, ARCHITECTURE, DRIVER_FILES, LOADED_DRIVER, DRIVER_POLICY, CODE_INTEGRITY_EVENTS];

/// What one check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Nothing to report.
    Ok,
    /// Something the user should know that does not keep badwire from working now.
    Warning,
    /// A problem of the environment: badwire cannot work as it is.
    Fail,
    /// The check did not run; its message says why.
    Skipped,
    /// The check ran and could not tell: what it needed could not be read.
    Error,
}

impl Status {
    /// The status as the document spells it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warning => "warning",
            Self::Fail => "fail",
            Self::Skipped => "skipped",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The verdict over all checks: the worst of them, where `fail` is worse than `error`, `error`
/// worse than `warning`, and a skipped check counts as nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Every check that ran is `ok`.
    Ok,
    /// At least one warning, and no `fail` or `error`.
    Warning,
    /// At least one check could not tell, and none failed.
    Error,
    /// At least one check failed.
    Fail,
}

impl Verdict {
    /// The verdict as the document spells it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Fail => "fail",
        }
    }

    /// The verdict over `checks`.
    pub fn of(checks: &[Check]) -> Self {
        let has = |status| checks.iter().any(|check| check.status == status);
        if has(Status::Fail) {
            Self::Fail
        } else if has(Status::Error) {
            Self::Error
        } else if has(Status::Warning) {
            Self::Warning
        } else {
            Self::Ok
        }
    }

    /// The exit code of `badwire doctor` for this verdict (specification, section 7): 0 for
    /// `ok` and `warning`, 3 (environment error) for `fail` and `error`.
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Ok | Self::Warning => 0,
            Self::Error | Self::Fail => 3,
        }
    }
}

/// One check of the document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Check {
    /// One of [`CHECK_IDS`].
    pub id: String,
    /// What the check found.
    pub status: Status,
    /// One sentence for a person. For a skipped check, why it did not run.
    pub message: String,
    /// What was read, as an object whose keys depend on the check.
    pub details: Value,
}

impl Check {
    /// A check with the ID `id`.
    pub fn new(id: &str, status: Status, message: impl Into<String>, details: Value) -> Self {
        Self { id: id.to_owned(), status, message: message.into(), details }
    }
}

/// The document of `badwire doctor --json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    /// [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// [`TOOL`].
    pub tool: String,
    /// [`COMMAND`].
    pub command: String,
    /// The version of the program.
    pub version: String,
    /// The verdict over all checks.
    pub verdict: Verdict,
    /// Every check, in the order of [`CHECK_IDS`].
    pub checks: Vec<Check>,
}

impl Report {
    /// The report of `checks`, with the verdict over them.
    pub fn new(checks: Vec<Check>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            tool: TOOL.to_owned(),
            command: COMMAND.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            verdict: Verdict::of(&checks),
            checks,
        }
    }

    /// The check with the ID `id`.
    pub fn check(&self, id: &str) -> Option<&Check> {
        self.checks.iter().find(|check| check.id == id)
    }

    /// The document as indented JSON, as `badwire doctor --json` prints it.
    pub fn json(&self) -> Result<String, JsonError> {
        serde_json::to_string_pretty(self).map_err(|error| JsonError { reason: error.to_string() })
    }

    /// The document as text for a person: one line per check, then the verdict.
    pub fn text(&self) -> String {
        let mut text = String::new();
        for check in &self.checks {
            text.push_str(&format!(
                "{:<8} {:<22} {}\n",
                check.status.name(),
                check.id,
                check.message
            ));
        }
        text.push_str(&format!("verdict: {}\n", self.verdict.name()));
        text
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn check(status: Status) -> Check {
        Check::new(ELEVATION, status, "m", json!({}))
    }

    #[test]
    fn the_verdict_is_the_worst_check_and_a_skipped_one_counts_as_nothing() {
        use Status::{Error, Fail, Ok, Skipped, Warning};
        let verdict = |statuses: &[Status]| {
            Verdict::of(&statuses.iter().map(|status| check(*status)).collect::<Vec<_>>())
        };
        assert_eq!(verdict(&[]), Verdict::Ok);
        assert_eq!(verdict(&[Ok, Skipped]), Verdict::Ok);
        assert_eq!(verdict(&[Ok, Warning, Skipped]), Verdict::Warning);
        assert_eq!(verdict(&[Warning, Error]), Verdict::Error);
        assert_eq!(verdict(&[Error, Fail, Warning]), Verdict::Fail);
    }

    #[test]
    fn the_exit_code_is_0_or_the_environment_error_of_section_7() {
        assert_eq!(Verdict::Ok.exit_code(), 0);
        assert_eq!(Verdict::Warning.exit_code(), 0);
        assert_eq!(Verdict::Error.exit_code(), 3);
        assert_eq!(Verdict::Fail.exit_code(), 3);
    }

    #[test]
    fn the_document_has_the_documented_keys_and_reads_back() {
        let report = Report::new(vec![
            check(Status::Ok),
            Check::new(DRIVER_POLICY, Status::Skipped, "not elevated", json!({ "mode": null })),
        ]);
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["tool"], "badwire");
        assert_eq!(value["command"], "doctor");
        assert_eq!(value["verdict"], "ok");
        assert_eq!(value["checks"][1]["id"], "driver_policy");
        assert_eq!(value["checks"][1]["status"], "skipped");
        assert_eq!(value["checks"][1]["message"], "not elevated");
        assert_eq!(value["checks"][1]["details"]["mode"], Value::Null);
        let keys: Vec<&String> = value.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["checks", "command", "schema_version", "tool", "verdict", "version"]);
        let back: Report = serde_json::from_value(value).unwrap();
        assert_eq!(back, report);
        let printed: Report = serde_json::from_str(&report.json().unwrap()).unwrap();
        assert_eq!(printed, report);
        assert_eq!(back.check(DRIVER_POLICY).unwrap().status, Status::Skipped);
        assert!(back.check("nothing").is_none());
    }

    #[test]
    fn the_text_form_has_one_line_per_check_and_the_verdict() {
        let report = Report::new(vec![check(Status::Warning)]);
        assert_eq!(report.text(), "warning  elevation              m\nverdict: warning\n");
    }

    #[test]
    fn every_status_and_verdict_is_spelled_as_it_serialises() {
        for status in [Status::Ok, Status::Warning, Status::Fail, Status::Skipped, Status::Error] {
            assert_eq!(serde_json::to_value(status).unwrap(), status.name());
            assert_eq!(status.to_string(), status.name());
        }
        for verdict in [Verdict::Ok, Verdict::Warning, Verdict::Error, Verdict::Fail] {
            assert_eq!(serde_json::to_value(verdict).unwrap(), verdict.name());
        }
    }
}
