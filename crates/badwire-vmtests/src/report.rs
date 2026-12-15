// SPDX-License-Identifier: MIT OR Apache-2.0
//! The result files: `results.json`, which `badwire-vmtests` writes in the VM and the harness
//! reads, and JUnit XML, which both write.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

/// Version of the `results.json` document. Raised when a field is removed, renamed or changes
/// meaning; adding a field does not raise it.
pub const RESULTS_SCHEMA_VERSION: u32 = 1;

/// Name of the results file `badwire-vmtests` writes in its output folder.
pub const RESULTS_FILE: &str = "results.json";

/// Name of the JUnit XML file `badwire-vmtests` writes in its output folder.
pub const JUNIT_FILE: &str = "junit.xml";

/// How a test ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestResult {
    /// Every check passed.
    Passed,
    /// A check failed: the system under test misbehaved.
    Failed,
    /// The test could not be carried out: a tool did not start, an output was missing, a time
    /// limit passed. The harness or the environment needs attention.
    Error,
    /// The test was not run, for example because it is not built yet.
    Skipped,
}

impl TestResult {
    /// The name used in the results and on screen.
    pub fn name(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Error => "error",
            Self::Skipped => "skipped",
        }
    }

    /// True for a result that makes the run fail.
    pub fn is_failure(self) -> bool {
        matches!(self, Self::Failed | Self::Error)
    }

    /// The worse of two results, for a test whose parts ran separately: an error outweighs a
    /// failure, which outweighs a pass, which outweighs a skip.
    pub fn worst(self, other: Self) -> Self {
        let rank = |result: Self| match result {
            Self::Skipped => 0,
            Self::Passed => 1,
            Self::Failed => 2,
            Self::Error => 3,
        };
        if rank(other) > rank(self) { other } else { self }
    }
}

/// One test's result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TestReport {
    /// The catalog ID.
    pub id: String,
    /// How it ended.
    pub result: TestResult,
    /// How long it took, in seconds.
    pub duration_s: f64,
    /// Why it did not pass, or a one-line summary of what it measured.
    pub message: Option<String>,
    /// Files it wrote, as paths relative to the folder the report is in, with `/` separators.
    pub artefacts: Vec<String>,
}

/// `results.json`: what `badwire-vmtests` ran in the VM.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GuestReport {
    /// [`RESULTS_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// The suite, if one was given.
    pub suite: Option<String>,
    /// The filter, if one was given.
    pub filter: Option<String>,
    /// Whether `badwire-vmtests` ran elevated: its token's integrity level was High or above
    /// ([`badwire_doctor::host::elevation`]). `null`, or absent in a document from before the field, when it
    /// could not be read; the harness fails the run unless it is `true`.
    #[serde(default)]
    pub elevated: Option<bool>,
    /// Every selected test, in catalog order, including the skipped ones.
    pub tests: Vec<TestReport>,
}

impl GuestReport {
    /// True if no test failed or ended in an error.
    pub fn passed(&self) -> bool {
        self.tests.iter().all(|test| !test.result.is_failure())
    }
}

/// `tests` as the test cases of a variant run's `junit.xml`: each keeps everything but its
/// name, which becomes the ID followed by `what` in parentheses, such as
/// `T-DRV-1 (variant WinDivert-2.2.1-A)`.
///
/// [`junit`] writes a test's message only for a failure, an error or a skip, so a variant run
/// that passed would otherwise be a plain `T-DRV-1` in that file, which a reader of the file
/// alone takes for the result of the release badwire ships. A name of its own also keeps a CI
/// system from adding the case to the history of `T-DRV-1`. `results.json` and `summary.json`
/// keep the catalog ID.
pub fn variant_cases(tests: &[TestReport], what: &str) -> Vec<TestReport> {
    tests
        .iter()
        .map(|test| TestReport { id: format!("{} ({what})", test.id), ..test.clone() })
        .collect()
}

/// JUnit XML for `tests`, as one `testsuite` named `suite`.
pub fn junit(suite: &str, tests: &[TestReport]) -> String {
    let count = |result: TestResult| tests.iter().filter(|test| test.result == result).count();
    let time: f64 = tests.iter().map(|test| test.duration_s).sum();
    let (failures, errors, skipped) =
        (count(TestResult::Failed), count(TestResult::Error), count(TestResult::Skipped));
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        xml,
        "<testsuites name=\"badwire-vm\" tests=\"{}\" failures=\"{failures}\" errors=\"{errors}\" \
         skipped=\"{skipped}\" time=\"{time:.3}\">",
        tests.len()
    );
    let _ = writeln!(
        xml,
        "  <testsuite name=\"{}\" tests=\"{}\" failures=\"{failures}\" errors=\"{errors}\" \
         skipped=\"{skipped}\" time=\"{time:.3}\">",
        escape(suite),
        tests.len()
    );
    for test in tests {
        let _ = write!(
            xml,
            "    <testcase classname=\"badwire.vm\" name=\"{}\" time=\"{:.3}\"",
            escape(&test.id),
            test.duration_s
        );
        let message = escape(test.message.as_deref().unwrap_or(""));
        let element = match test.result {
            TestResult::Passed => None,
            TestResult::Failed => Some("failure"),
            TestResult::Error => Some("error"),
            TestResult::Skipped => Some("skipped"),
        };
        let artefacts = if test.artefacts.is_empty() {
            String::new()
        } else {
            format!("      <system-out>{}</system-out>\n", escape(&test.artefacts.join("\n")))
        };
        if element.is_none() && artefacts.is_empty() {
            xml.push_str("/>\n");
            continue;
        }
        xml.push_str(">\n");
        if let Some(element) = element {
            let _ = writeln!(xml, "      <{element} message=\"{message}\"/>");
        }
        xml.push_str(&artefacts);
        xml.push_str("    </testcase>\n");
    }
    xml.push_str("  </testsuite>\n</testsuites>\n");
    xml
}

/// `text` escaped for XML text and attribute values. A character XML 1.0 does not allow is
/// replaced with U+FFFD.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\n' => out.push_str("&#10;"),
            '\t' | '\r' => {
                let _ = write!(out, "&#{};", u32::from(c));
            }
            c if allowed_in_xml(c) => out.push(c),
            _ => out.push('\u{fffd}'),
        }
    }
    out
}

/// True for a character XML 1.0 allows, other than the whitespace [`escape`] encodes.
fn allowed_in_xml(c: char) -> bool {
    matches!(c, '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test(id: &str, result: TestResult, message: Option<&str>) -> TestReport {
        TestReport {
            id: id.into(),
            result,
            duration_s: 1.5,
            message: message.map(Into::into),
            artefacts: vec![],
        }
    }

    #[test]
    fn the_cases_of_a_variant_run_are_named_as_such_also_when_they_pass() {
        let tests = [
            TestReport {
                id: String::from("T-DRV-1"),
                result: TestResult::Passed,
                duration_s: 2.5,
                message: Some(String::from("variant run of WinDivert 2.2.1-A x64: loaded")),
                artefacts: vec![String::from("T-DRV-1/evidence.json")],
            },
            TestReport {
                id: String::from("T-DRV-1"),
                result: TestResult::Passed,
                duration_s: 1.0,
                message: None,
                artefacts: Vec::new(),
            },
        ];
        // As it is, the file does not say that a passing test was a variant run.
        let plain = junit("filter", &tests);
        assert!(plain.contains("name=\"T-DRV-1\" time=\"2.500\">"), "{plain}");
        assert!(plain.contains("name=\"T-DRV-1\" time=\"1.000\"/>"), "{plain}");
        assert!(!plain.contains("variant"), "{plain}");

        let cases = variant_cases(&tests, "variant WinDivert-2.2.1-A");
        assert_eq!(cases[0].id, "T-DRV-1 (variant WinDivert-2.2.1-A)");
        // Nothing else of a case changes.
        assert_eq!(cases[0], TestReport { id: cases[0].id.clone(), ..tests[0].clone() });
        let xml = junit("filter", &cases);
        assert!(
            xml.contains(
                "<testcase classname=\"badwire.vm\" name=\"T-DRV-1 (variant WinDivert-2.2.1-A)\" \
                 time=\"2.500\">\n      <system-out>T-DRV-1/evidence.json</system-out>"
            ),
            "{xml}"
        );
        assert!(xml.contains("name=\"T-DRV-1 (variant WinDivert-2.2.1-A)\" time=\"1.000\"/>"));
        assert!(!xml.contains("name=\"T-DRV-1\""), "{xml}");
        // The two files differ in the names only.
        assert_eq!(xml.replace(" (variant WinDivert-2.2.1-A)", ""), plain);
        // The form `badwire-vmtests` uses in the guest, where the archive's name is not known.
        assert_eq!(variant_cases(&tests, "variant run")[1].id, "T-DRV-1 (variant run)");
        assert!(variant_cases(&[], "variant run").is_empty());
    }

    #[test]
    fn junit_counts_and_marks_each_result() {
        let mut passed = test("T-SMOKE-1", TestResult::Passed, None);
        passed.artefacts = vec!["T-SMOKE-1/loopback-tcp.json".into()];
        let tests = [
            passed,
            test("T-DRV-1", TestResult::Failed, Some("driver <not> \"loaded\"")),
            test("T-DRV-2", TestResult::Error, Some("probe did not start")),
            test("T-SOAK-1", TestResult::Skipped, Some("not implemented yet")),
            test("T-X", TestResult::Passed, None),
        ];
        let xml = junit("smoke", &tests);
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites"));
        assert!(
            xml.contains("tests=\"5\" failures=\"1\" errors=\"1\" skipped=\"1\" time=\"7.500\"")
        );
        assert!(xml.contains(
            "<testcase classname=\"badwire.vm\" name=\"T-SMOKE-1\" time=\"1.500\">\n      \
             <system-out>T-SMOKE-1/loopback-tcp.json</system-out>\n    </testcase>"
        ));
        assert!(xml.contains("<failure message=\"driver &lt;not&gt; &quot;loaded&quot;\"/>"));
        assert!(xml.contains("<error message=\"probe did not start\"/>"));
        assert!(xml.contains("<skipped message=\"not implemented yet\"/>"));
        assert!(xml.contains("name=\"T-X\" time=\"1.500\"/>"));
        assert_eq!(xml.matches("<testcase").count(), 5);
        assert!(xml.ends_with("</testsuite>\n</testsuites>\n"));
    }

    #[test]
    fn escape_handles_markup_and_characters_xml_forbids() {
        assert_eq!(escape("a&b<c>d\"e'f"), "a&amp;b&lt;c&gt;d&quot;e&apos;f");
        assert_eq!(escape("x\u{1}y\u{1b}[2J"), "x\u{fffd}y\u{fffd}[2J");
        assert_eq!(escape("l1\nl2\tx\r"), "l1&#10;l2&#9;x&#13;");
        assert_eq!(escape("\u{fffe}\u{1f600}"), "\u{fffd}\u{1f600}");
    }

    #[test]
    fn the_worst_result_wins() {
        use TestResult::*;
        assert_eq!(Passed.worst(Failed), Failed);
        assert_eq!(Error.worst(Failed), Error);
        assert_eq!(Skipped.worst(Passed), Passed);
        assert_eq!(Passed.worst(Skipped), Passed);
        assert!(Error.is_failure() && Failed.is_failure());
        assert!(!Passed.is_failure() && !Skipped.is_failure());
    }

    #[test]
    fn results_json_round_trips_with_snake_case_results() {
        let report = GuestReport {
            schema_version: RESULTS_SCHEMA_VERSION,
            suite: Some("smoke".into()),
            filter: None,
            elevated: Some(true),
            tests: vec![test("T-SMOKE-1", TestResult::Passed, Some("ok"))],
        };
        let text = serde_json::to_string(&report).unwrap();
        assert!(text.contains("\"result\":\"passed\""), "{text}");
        assert!(text.contains("\"elevated\":true"), "{text}");
        let back: GuestReport = serde_json::from_str(&text).unwrap();
        assert_eq!(back, report);
        assert!(back.passed());
    }

    #[test]
    fn results_without_the_elevation_field_read_as_unknown() {
        let text = r#"{"schema_version":1,"suite":"smoke","filter":null,"tests":[]}"#;
        let report: GuestReport = serde_json::from_str(text).unwrap();
        assert_eq!(report.elevated, None);
        let text = r#"{"schema_version":1,"suite":null,"filter":null,"elevated":null,"tests":[]}"#;
        assert_eq!(serde_json::from_str::<GuestReport>(text).unwrap().elevated, None);
    }
}
