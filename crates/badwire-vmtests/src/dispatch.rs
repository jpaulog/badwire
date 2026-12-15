// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs one selected test by its catalog ID, after [`guest::admit`] let it through.
//!
//! The rule for every test that loads a driver (T-DRV-1 is the first): its function takes the
//! proof, `&`[`InTestVm`], as a parameter, and its arm in [`run`] takes the proof from
//! [`Admitted::in_test_vm`], the only place it comes from. [`InTestVm`] has no public
//! constructor and [`Admitted`] is made only by [`guest::admit`], which wants the proof for a
//! test that loads a driver; so a driver test can be reached only inside the test VM.
//!
//! [`InTestVm`]: crate::guest::InTestVm

use std::path::Path;

use crate::catalog::Entry;
use crate::guest::{self, Admitted, InTestVm};
use crate::report::{TestReport, TestResult};
use crate::{drv, smoke};

/// What the command line gives the tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Context<'a> {
    /// `badwire-probe` (`--probe`).
    pub probe: &'a Path,
    /// The output folder (`--out`); each test writes into a folder named after its ID.
    pub out: &'a Path,
    /// The folder with the unpacked x64 `WinDivert.dll` and `WinDivert64.sys` (`--windivert`),
    /// if one was given. A test that needs it reports an error without it.
    pub windivert: Option<&'a Path>,
    /// `badwire.exe` (`--badwire`), if one was given: T-DRV-1 runs its `doctor` while its
    /// handle is open, and reports an error without it, unless the run is a variant run.
    pub badwire: Option<&'a Path>,
    /// `--variant`: T-DRV-1 runs as a variant run, which verifies the files against the five
    /// official releases the binding knows and takes no doctor report ([`crate::drv`]).
    pub variant: bool,
}

/// The report of one test: an error, without running it, if it loads a driver and `guest`, the
/// result of [`guest::test_vm`], is not the proof; otherwise what [`run`] reports.
pub fn report_for(
    entry: &Entry,
    guest: &Result<InTestVm, String>,
    context: &Context<'_>,
) -> TestReport {
    match guest::admit(entry, guest) {
        Ok(test) => run(&test, context),
        Err(refused) => refused,
    }
}

/// Runs one admitted test, or reports it skipped if it is not built yet.
///
/// An arm for a test that loads a driver must look like the one of T-DRV-1: the proof comes
/// from [`Admitted::in_test_vm`], the test's function takes it, and without it the arm reports
/// an error, which [`guest::admit`] never lets happen.
fn run(test: &Admitted<'_>, context: &Context<'_>) -> TestReport {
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
        smoke::ID => smoke::loopback(context.probe, context.out),
        drv::ID => match test.in_test_vm() {
            Some(vm) => {
                drv::t_drv_1(vm, context.windivert, context.badwire, context.variant, context.out)
            }
            None => TestReport {
                id: entry.id.to_owned(),
                result: TestResult::Error,
                duration_s: 0.0,
                message: Some(format!(
                    "not run: {} loads a driver and came without the proof that this is the \
                     test VM",
                    entry.id
                )),
                artefacts: Vec::new(),
            },
        },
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
        time_limit: catalog::PLANNED_TIME_LIMIT,
    };

    /// A command line whose paths lead nowhere.
    fn context() -> Context<'static> {
        Context {
            probe: Path::new("x"),
            out: Path::new("y"),
            windivert: None,
            badwire: None,
            variant: false,
        }
    }

    #[test]
    fn a_driver_test_outside_the_test_vm_is_an_error_and_does_not_run() {
        assert!(catalog::find(NO_SUCH_TEST.id).is_none());
        let host = Err(String::from("it was not shown to run inside the test VM: x"));
        let report = report_for(&NO_SUCH_TEST, &host, &context());
        assert_eq!(report.result, TestResult::Error);
        let message = report.message.unwrap_or_default();
        assert!(message.contains("loads a driver"), "{message}");
        assert!(message.ends_with("inside the test VM: x"), "{message}");
    }

    #[test]
    fn an_admitted_test_that_is_not_built_is_skipped() {
        // Inside the test VM, a driver test goes through the check to `run`.
        let proof = Ok(guest::test_proof());
        let report = report_for(&NO_SUCH_TEST, &proof, &context());
        assert_eq!(report.result, TestResult::Skipped);
        assert_eq!(report.message.as_deref(), Some("not implemented yet"));
        // A test that loads no driver goes through without the proof.
        let host = Err(String::from("not the test VM"));
        let entry = Entry { loads_driver: false, ..NO_SUCH_TEST };
        let report = report_for(&entry, &host, &context());
        assert_eq!(report.result, TestResult::Skipped);
    }

    #[test]
    fn the_first_driver_test_is_refused_outside_the_test_vm_and_never_reached_without_the_proof() {
        let entry = catalog::find(drv::ID).unwrap();
        assert!(entry.loads_driver && entry.implemented);
        // Not the test VM: refused by `admit`, before `run`.
        let host = Err(String::from("no Data Exchange key"));
        let report = report_for(entry, &host, &context());
        assert_eq!(report.result, TestResult::Error);
        let message = report.message.unwrap_or_default();
        assert!(message.starts_with("not run: T-DRV-1 loads a driver"), "{message}");
        // Even marked as loading no driver, which admits it without the proof, its arm has
        // nothing to hand the test's function and reports an error.
        let unmarked = Entry { loads_driver: false, ..*entry };
        let report = report_for(&unmarked, &host, &context());
        assert_eq!(report.result, TestResult::Error);
        let message = report.message.unwrap_or_default();
        assert!(message.contains("came without the proof"), "{message}");
    }

    #[test]
    #[should_panic(expected = "a test sent the catalog driver test T-DRV-1 to run with a proof")]
    fn a_test_that_hands_a_proof_to_a_catalog_driver_test_panics_before_it_runs() {
        let entry = catalog::find(drv::ID).unwrap();
        let proof = Ok(guest::test_proof());
        let _ = report_for(entry, &proof, &context());
    }
}
