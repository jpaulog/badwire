// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs one selected test by its catalog ID, after [`guest::admit`] let it through.
//!
//! The rule for every test that loads a driver (task M0-09 adds the first, T-DRV-1): its
//! function takes the proof, `&`[`InTestVm`], as a parameter, and its arm in [`run`] takes the
//! proof from [`Admitted::in_test_vm`], the only place it comes from. [`InTestVm`] has no public
//! constructor and [`Admitted`] is made only by [`guest::admit`], which wants the proof for a
//! test that loads a driver; so a driver test can be reached only inside the test VM.
//!
//! [`InTestVm`]: crate::guest::InTestVm

use std::path::Path;

use crate::catalog::Entry;
use crate::guest::{self, Admitted, InTestVm};
use crate::report::{TestReport, TestResult};
use crate::smoke;

/// The report of one test: an error, without running it, if it loads a driver and `guest`, the
/// result of [`guest::test_vm`], is not the proof; otherwise what [`run`] reports.
pub fn report_for(
    entry: &Entry,
    guest: &Result<InTestVm, String>,
    probe: &Path,
    out: &Path,
) -> TestReport {
    match guest::admit(entry, guest) {
        Ok(test) => run(&test, probe, out),
        Err(refused) => refused,
    }
}

/// Runs one admitted test, or reports it skipped if it is not built yet.
///
/// An arm for a test that loads a driver must look like this, the test's function taking the
/// proof:
///
/// ```text
/// drv::ID => match test.in_test_vm() {
///     Some(vm) => drv::t_drv_1(vm, probe, out),
///     None => /* an error report: admit() never lets this happen */,
/// },
/// ```
fn run(test: &Admitted<'_>, probe: &Path, out: &Path) -> TestReport {
    let entry = test.entry();
    // In this crate's tests, a proof comes only from `guest::test_proof`, and it must never
    // reach a real driver test, which would load the driver wherever the tests run.
    #[cfg(test)]
    if test.in_test_vm().is_some() {
        assert!(
            crate::catalog::find(entry.id).is_none(),
            "a test sent the catalog driver test {} to run with a proof",
            entry.id
        );
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{self, Parts, Suite};

    /// A driver test that no arm of [`run`] can match, unlike the catalog's: a regression of the
    /// refusal shows as a wrong verdict ("not implemented yet") instead of a real dispatch.
    const NO_SUCH_TEST: Entry = Entry {
        id: "T-NONE-0",
        title: "not in the catalog",
        suites: &[Suite::Full],
        implemented: false,
        parts: Parts::Guest,
        loads_driver: true,
    };

    #[test]
    fn a_driver_test_outside_the_test_vm_is_an_error_and_does_not_run() {
        assert!(catalog::find(NO_SUCH_TEST.id).is_none());
        let host = Err(String::from("it was not shown to run inside the test VM: x"));
        let report = report_for(&NO_SUCH_TEST, &host, Path::new("x"), Path::new("y"));
        assert_eq!(report.result, TestResult::Error);
        let message = report.message.unwrap_or_default();
        assert!(message.contains("loads a driver"), "{message}");
        assert!(message.ends_with("inside the test VM: x"), "{message}");
    }

    #[test]
    fn an_admitted_test_that_is_not_built_is_skipped() {
        // Inside the test VM, a driver test goes through the check to `run`.
        let proof = Ok(guest::test_proof());
        let report = report_for(&NO_SUCH_TEST, &proof, Path::new("x"), Path::new("y"));
        assert_eq!(report.result, TestResult::Skipped);
        assert_eq!(report.message.as_deref(), Some("not implemented yet"));
        // A test that loads no driver goes through without the proof.
        let host = Err(String::from("not the test VM"));
        let entry = Entry { loads_driver: false, ..NO_SUCH_TEST };
        let report = report_for(&entry, &host, Path::new("x"), Path::new("y"));
        assert_eq!(report.result, TestResult::Skipped);
    }
}
