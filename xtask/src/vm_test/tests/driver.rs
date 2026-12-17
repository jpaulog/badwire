// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs whose selected tests include one that loads a driver: the WinDivert archive, the doctor
//! and policy reports and the restore at the end. Like the rest of these tests, they use the
//! fake runner and the fake host: no archive is read, nothing is unpacked, no `badwire doctor`
//! runs and no VM is touched.

use badwire_doctor::report::{
    ARCHITECTURE, CODE_INTEGRITY_EVENTS, Check, DRIVER_FILES, DRIVER_POLICY, ELEVATION,
    LOADED_DRIVER, Report, Status,
};
use badwire_vmtests::catalog::Selection;

use super::*;
use crate::config::{VariantConfig, WindivertConfig};

mod t_drv_2;

const PIN: &str = "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15";
const X64: &str = "C:\\badwire-test\\windivert\\unpacked\\WinDivert-2.2.2-A\\x64";
const BADWIRE: &str = "C:\\badwire-test\\bin\\badwire.exe";
const DOCTOR: &str = "C:\\badwire-test\\results\\doctor";

/// A test that loads a driver and is built, which the catalog does not need to hold for the
/// harness to be tested.
static DRIVER_TEST: Entry = Entry {
    id: "T-FAKE-DRV",
    title: "a stand-in for a test that loads a driver",
    suites: &[Suite::Full],
    implemented: true,
    parts: Parts::Guest,
    loads_driver: true,
    time_limit: Duration::from_secs(5 * 60),
};

fn driver_plan() -> Plan {
    Plan {
        suite: None,
        filter: Some(String::from(DRIVER_TEST.id)),
        variant: None,
        selection: Selection { run: vec![&DRIVER_TEST], not_implemented: Vec::new() },
    }
}

fn driver_config() -> Config {
    let mut config = config();
    config.windivert = Some(WindivertConfig {
        archive: PathBuf::from("spikes/driver-probe/variants/WinDivert-2.2.2-A.zip"),
        sha256: String::from(PIN),
        variants: Vec::new(),
    });
    config
}

fn payload() -> Value {
    json!({ "host_sha256": PIN.to_uppercase(), "guest_sha256": PIN.to_uppercase(),
        "unpacked": true, "x64": [X64], "placed": ["WinDivert.dll", "WinDivert64.sys"] })
}

/// What `badwire doctor --json` prints: every check `ok` but the events, which are `events`,
/// with `loaded` as the details of the loaded driver.
fn doctor_report(loaded: Value, events: Status) -> String {
    let report = Report::new(vec![
        Check::new(ELEVATION, Status::Ok, "elevated", json!({ "elevated": true })),
        Check::new(ARCHITECTURE, Status::Ok, "x64", json!({ "native": "AMD64" })),
        Check::new(DRIVER_FILES, Status::Ok, "pinned", json!({ "verified": true })),
        Check::new(LOADED_DRIVER, Status::Ok, "the driver", loaded),
        Check::new(DRIVER_POLICY, Status::Ok, "mode", json!({ "mode": "evaluation" })),
        Check::new(
            CODE_INTEGRITY_EVENTS,
            events,
            "1 audited load names WinDivert",
            json!({ "audited": 1, "blocked": 0, "events": [] }),
        ),
    ]);
    report.json().unwrap()
}

/// The report of a VM in evaluation mode that holds no WinDivert service: clean.
fn clean_doctor() -> String {
    doctor_report(json!({ "state": "not_installed", "opened": false, "version": null }), Status::Ok)
}

/// A report that says the driver runs, as a test that left it behind would have it.
fn doctor_with_a_driver() -> String {
    doctor_report(
        json!({ "state": "running", "opened": true, "closed": true,
            "version": { "major": 2, "minor": 2 } }),
        Status::Ok,
    )
}

fn doctor_file(text: &str) -> Answer {
    Answer::Json(json!({ "exists": true, "text": text }))
}

/// Makes the fake guest's doctor print `before` in the first run and `after` in the second.
fn doctor_prints(bench: &Bench, before: &str, after: &str) {
    bench.runner.set("doctor-read", vec![doctor_file(before), doctor_file(after)]);
}

fn policy_text(mode: &str) -> String {
    json!({ "schema_version": 1, "script": "policy-report.ps1", "incomplete_sections": [],
        "driver_policy": { "status": "ok", "mode": mode } })
    .to_string()
}

/// A bench whose VM also does everything a driver run asks of it.
fn driver_bench() -> Bench {
    let bench = Bench::healthy();
    bench.runner.json(
        "archive",
        json!({ "exists": true, "sha256": PIN.to_uppercase(), "length": 405_137 }),
    );
    bench.runner.json("payload", payload());
    bench.runner.set(
        "policy",
        vec![
            Answer::Json(json!(policy_text("enforcement"))),
            Answer::Json(json!(policy_text("evaluation"))),
        ],
    );
    // `badwire doctor` has queues of its own: it is started, polled and read like the tests,
    // and here it ends at once with a clean report, before and after.
    bench.runner.route("launch", " doctor --json ", "doctor-launch");
    bench.runner.route("poll", "\\results\\doctor\\", "doctor-poll");
    bench.runner.route("read", "\\results\\doctor\\", "doctor-read");
    bench
        .runner
        .json("doctor-launch", json!({ "pid": 50, "created": "2026-12-14T15:04:00.0000000Z" }));
    bench.runner.json("doctor-poll", json!({ "alive": false, "exit_code": "0 \r\n" }));
    doctor_prints(&bench, &clean_doctor(), &clean_doctor());
    collects(&bench, guest_document(json!(true), &[(DRIVER_TEST.id, "passed")]));
    bench
}

fn run_driver(bench: &Bench) -> Summary {
    run(&bench.runner, &bench.host, &driver_config(), &driver_plan(), &bench.dir, false, None)
}

fn names(summary: &Summary) -> Vec<&'static str> {
    summary.steps.iter().map(|step| step.name).collect()
}

fn driver_test(summary: &Summary) -> &TestReport {
    summary.tests.iter().find(|test| test.id == DRIVER_TEST.id).unwrap()
}

fn body_of(bench: &Bench, name: &str) -> String {
    bench.runner.calls.borrow().iter().find(|s| s.name == name).unwrap().body.clone()
}

/// The script that started `badwire-vmtests`.
fn tests_launch(bench: &Bench) -> String {
    let calls = bench.runner.calls.borrow();
    let found = calls.iter().find(|s| s.name == "launch" && s.body.contains("badwire-vmtests.exe"));
    found.unwrap().body.clone()
}

/// The scripts that started `badwire doctor`, in order.
fn doctor_launches(bench: &Bench) -> Vec<String> {
    let calls = bench.runner.calls.borrow();
    calls
        .iter()
        .filter(|s| s.name == "launch" && s.body.contains(" doctor --json "))
        .map(|s| s.body.clone())
        .collect()
}

/// A run of T-DRV-1 alone, by its ID: the test whose verdict takes the doctor reports.
fn run_t_drv_1(bench: &Bench) -> Summary {
    let plan = Plan {
        suite: None,
        filter: Some(String::from("T-DRV-1")),
        variant: None,
        selection: catalog::select(None, Some("T-DRV-1")).unwrap(),
    };
    collects(bench, guest_document(json!(true), &[("T-DRV-1", "passed")]));
    run(&bench.runner, &bench.host, &driver_config(), &plan, &bench.dir, false, None)
}

fn t_drv_1(summary: &Summary) -> &TestReport {
    summary.tests.iter().find(|test| test.id == "T-DRV-1").unwrap()
}

#[test]
fn a_driver_run_checks_the_archive_reports_the_policy_and_restores_at_the_end() {
    let bench = driver_bench();
    let mut summary = run_driver(&bench);
    assert!(summary.passed(), "{summary:#?}");
    assert_eq!(
        names(&summary),
        [
            "check",
            "archive",
            "build",
            "restore",
            "start",
            "wait",
            "clock",
            "copy",
            "payload",
            "firewall",
            "service",
            "doctor-before",
            "policy-before",
            "run",
            "policy-after",
            "doctor-after",
            "collect",
            "final-restore",
            "final-start",
        ]
    );
    assert!(summary.steps.iter().all(|step| step.result != StepResult::Failed));
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    assert_eq!(driver_test(&summary).result, TestResult::Passed);

    // The archive is hashed where xtask.toml says it is, under the repository root.
    let archive = body_of(&bench, "archive");
    let expected = vm_build::workspace_root()
        .join("spikes/driver-probe/variants/WinDivert-2.2.2-A.zip")
        .display()
        .to_string();
    assert!(archive.contains(&quote(&expected)), "{archive}");
    assert!(step(&summary, "archive").detail.contains("405137 bytes"));
    // The payload script takes the same file and the pin.
    let payload = body_of(&bench, "payload");
    assert!(payload.contains(&quote(&expected)), "{payload}");
    assert!(payload.contains(&format!("$pin = '{PIN}'")), "{payload}");
    // The tests get the unpacked folder the guest reported, and the doctor to run.
    let launch = tests_launch(&bench);
    assert!(
        launch.contains(&format!("--vm-id {VM_ID} --windivert {X64} --badwire {BADWIRE} 1>")),
        "{launch}"
    );

    // Both policy reports are saved in the run folder and say what they found.
    let before = fs::read_to_string(bench.dir.join("policy-before.json")).unwrap();
    let after = fs::read_to_string(bench.dir.join("policy-after.json")).unwrap();
    assert_eq!(before, policy_text("enforcement"));
    assert_eq!(after, policy_text("evaluation"));
    assert!(
        step(&summary, "policy-before")
            .detail
            .contains("saved as policy-before.json; Windows Driver Policy mode: enforcement"),
        "{}",
        step(&summary, "policy-before").detail
    );
    let policy = body_of(&bench, "policy");
    let script =
        vm_build::workspace_root().join("spikes").join("driver-probe").join("policy-report.ps1");
    assert!(policy.contains(&quote(&script.display().to_string())), "{policy}");
    // The second report waits for Code Integrity to log.
    assert!(step(&summary, "policy-after").duration_s >= POLICY_SETTLE.as_secs_f64());
    assert!(step(&summary, "policy-before").duration_s < POLICY_SETTLE.as_secs_f64());

    // The VM ends as it began: restored again, and started.
    assert_eq!(bench.runner.count("restore"), 2);
    assert_eq!(bench.runner.count("start"), 2);
    assert_eq!(step(&summary, "final-restore").result, StepResult::Ok);
    assert_eq!(step(&summary, "final-start").result, StepResult::Ok);
    assert_eq!(bench.runner.names().last(), Some(&"start"));
    // The final restore takes the checkpoint that was checked, like the first.
    let restores: Vec<String> = bench
        .runner
        .calls
        .borrow()
        .iter()
        .filter(|script| script.name == "restore")
        .map(|script| script.body.clone())
        .collect();
    assert_eq!(restores[0], restores[1]);

    let _ = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    for name in [
        "doctor-before.json",
        "doctor-after.json",
        "policy-before.json",
        "policy-after.json",
        "vm/results.json",
    ] {
        assert!(summary.artefacts.contains(&String::from(name)), "{name}: {:?}", summary.artefacts);
    }
    let written: Value =
        serde_json::from_str(&fs::read_to_string(bench.dir.join("summary.json")).unwrap()).unwrap();
    let last = written["steps"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["name"], "final-start");
    assert_eq!(last["result"], "ok");
}

/// The full suite as the catalog holds it: T-SMOKE-1, T-DRV-1, T-DRV-2 and the tests not built
/// yet.
fn full_plan() -> Plan {
    Plan {
        suite: Some(Suite::Full),
        filter: None,
        variant: None,
        selection: catalog::select(Some(Suite::Full), None).unwrap(),
    }
}

#[test]
fn the_full_suite_is_a_driver_run_and_reports_the_tests_not_built_as_skipped() {
    // The catalog's own driver tests, as far as the harness goes: the fake guest answers for
    // them, and nothing is loaded anywhere.
    let plan = full_plan();
    assert!(plan.loads_driver());
    assert_eq!(
        plan.selection.run.iter().map(|entry| entry.id).collect::<Vec<_>>(),
        ["T-SMOKE-1", "T-DRV-1", "T-DRV-2"]
    );
    let bench = driver_bench();
    collects(
        &bench,
        guest_document(
            json!(true),
            &[("T-SMOKE-1", "passed"), ("T-DRV-1", "passed"), ("T-DRV-2", "error")],
        ),
    );
    let summary = run(&bench.runner, &bench.host, &driver_config(), &plan, &bench.dir, false, None);
    // T-DRV-2 runs only in a run of its own, so the full suite cannot pass with it: it is an
    // error that says so (`t_drv_2`), and the run's own reason stays empty.
    assert!(!summary.passed());
    assert_eq!(summary.reason, None);
    assert_eq!(summary.tests.len(), catalog::CATALOG.len() - 1);
    assert_eq!(
        (summary.tests[0].id.as_str(), summary.tests[0].result),
        ("T-SMOKE-1", TestResult::Passed)
    );
    assert_eq!(
        (summary.tests[1].id.as_str(), summary.tests[1].result),
        ("T-DRV-1", TestResult::Passed)
    );
    assert_eq!(
        (summary.tests[2].id.as_str(), summary.tests[2].result),
        ("T-DRV-2", TestResult::Error)
    );
    assert!(summary.tests[3..].iter().all(|test| test.result == TestResult::Skipped));
    let launch = tests_launch(&bench);
    assert!(launch.contains("--suite full --out C:\\badwire-test\\results"), "{launch}");
    assert!(
        launch.contains(&format!("--vm-id {VM_ID} --windivert {X64} --badwire {BADWIRE} 1>")),
        "{launch}"
    );
    for name in [
        "archive",
        "payload",
        "doctor-before",
        "policy-before",
        "policy-after",
        "doctor-after",
        "switch",
        "final-restore",
        "final-start",
    ] {
        assert_eq!(step(&summary, name).result, StepResult::Ok, "{name}");
    }

    // The same test alone, by its ID.
    let plan = Plan {
        suite: None,
        filter: Some(String::from("T-DRV-1")),
        variant: None,
        selection: catalog::select(None, Some("T-DRV-1")).unwrap(),
    };
    assert!(plan.loads_driver());
    let bench = driver_bench();
    collects(&bench, guest_document(json!(true), &[("T-DRV-1", "passed")]));
    let summary = run(&bench.runner, &bench.host, &driver_config(), &plan, &bench.dir, false, None);
    assert!(summary.passed(), "{:?}", summary.reason);
    assert_eq!(summary.tests.len(), 1);
    let launch = tests_launch(&bench);
    assert!(launch.contains("--filter T-DRV-1 --out"), "{launch}");
    assert!(launch.contains(&format!("--windivert {X64} --badwire {BADWIRE} 1>")), "{launch}");
    assert_eq!(bench.runner.count("restore"), 2);
}

#[test]
fn a_failure_reported_for_a_test_that_is_not_built_fails_the_run() {
    // The guest reports a failure for T-FILT-1, which the host reports as skipped: it is no
    // verdict, and it must still fail the run.
    let bench = driver_bench();
    collects(
        &bench,
        guest_document(
            json!(true),
            &[
                ("T-SMOKE-1", "passed"),
                ("T-DRV-1", "passed"),
                ("T-DRV-2", "error"),
                ("T-FILT-1", "failed"),
            ],
        ),
    );
    let summary =
        run(&bench.runner, &bench.host, &driver_config(), &full_plan(), &bench.dir, false, None);
    assert!(!summary.passed());
    assert_eq!(summary.tests[0].result, TestResult::Passed, "the verdict is the first");
    let reason = summary.reason.as_deref().unwrap_or_default();
    assert!(
        reason
            .starts_with("vm/results.json holds failed or errored entries that no verdict used: "),
        "{reason}"
    );
    assert!(
        reason.contains("T-FILT-1 failed (not implemented yet, so reported skipped)"),
        "{reason}"
    );
    // The VM is restored at the end all the same.
    assert_eq!(step(&summary, "final-restore").result, StepResult::Ok);
}

#[test]
fn the_tests_may_run_for_the_sum_of_their_limits_and_no_longer_than_their_suite() {
    let plan = |suite: Option<Suite>, filter: Option<&str>| Plan {
        suite,
        filter: filter.map(str::to_owned),
        variant: None,
        selection: catalog::select(suite, filter).unwrap(),
    };
    let minutes = |minutes: u64| Duration::from_secs(minutes * 60);
    // The smoke suite keeps its 15 minutes: its one test has 15, and the suite caps the sum.
    assert_eq!(tests_timeout(&plan(Some(Suite::Smoke), None)), minutes(15));
    // T-DRV-1 alone: its 10 minutes and the minute for badwire-vmtests itself, not the 4 hours
    // a run with only --filter had.
    assert_eq!(tests_timeout(&plan(None, Some("T-DRV-1"))), minutes(10 + 1));
    assert_eq!(tests_timeout(&plan(None, Some("T-SMOKE-1"))), minutes(15 + 1));
    // The full suite: T-SMOKE-1 and T-DRV-1, not the 4 hours of the suite. Tests that are not
    // built do not run and add nothing, and nor does T-DRV-2, which runs only in a run of its
    // own and is answered at once in any other.
    assert_eq!(tests_timeout(&plan(Some(Suite::Full), None)), minutes(15 + 10 + 1));
    assert_eq!(tests_timeout(&plan(None, Some("T-DRV"))), minutes(10 + 1));
    // T-DRV-2 alone: the limit of its one round in each run of badwire-vmtests.
    assert_eq!(tests_timeout(&plan(None, Some("T-DRV-2"))), minutes(10 + 1));
    assert_eq!(tests_timeout(&driver_plan()), minutes(5 + 1));
    // A suite's limit still caps a sum that is longer.
    let mut long = driver_plan();
    long.suite = Some(Suite::Smoke);
    long.selection.run = vec![&DRIVER_TEST; 4];
    assert_eq!(tests_timeout(&long), suite_timeout(Some(Suite::Smoke)));
    // Limits that add up to more than a `Duration` holds do not panic: the sum stops at the
    // longest there is, and the suite's limit caps it.
    static ENDLESS: Entry = Entry { time_limit: Duration::MAX, ..DRIVER_TEST };
    let mut endless = driver_plan();
    endless.selection.run = vec![&ENDLESS, &DRIVER_TEST, &ENDLESS];
    assert_eq!(tests_timeout(&endless), suite_timeout(None));
}

#[test]
fn a_driver_test_that_hangs_is_stopped_at_its_limit_and_the_vm_is_restored() {
    // The test never ends, as a WinDivertOpen that does not return would have it, and so
    // `badwire-vmtests` writes no results.
    let bench = driver_bench();
    bench.runner.files.borrow_mut().clear();
    bench.runner.set("poll", vec![Answer::Json(json!({ "alive": true, "exit_code": null }))]);
    let summary = run_driver(&bench);
    assert!(!summary.passed());
    let reason = summary.reason.as_deref().unwrap();
    assert!(
        reason.starts_with(
            "the process did not finish within 360 s; 1 of its processes in the VM was stopped"
        ),
        "{reason}"
    );
    assert_eq!(step(&summary, "run").result, StepResult::Failed);
    assert!(step(&summary, "run").duration_s >= 360.0);
    assert!(step(&summary, "run").duration_s < 400.0, "{}", step(&summary, "run").duration_s);
    // The guest still answers: its processes are stopped, the second policy report and the
    // second doctor report are taken and the evidence is collected, and then the VM is restored
    // as after every driver run.
    assert_eq!(bench.runner.count("stop"), 1);
    assert_eq!(step(&summary, "policy-after").result, StepResult::Ok);
    assert_eq!(step(&summary, "doctor-after").result, StepResult::Ok);
    assert_eq!(bench.runner.count_from("doctor-launch"), 2);
    assert_eq!(bench.runner.count("collect"), 1);
    assert_eq!(step(&summary, "final-restore").result, StepResult::Ok);
    assert_eq!(bench.runner.count("restore"), 2);
    let test = driver_test(&summary);
    assert_eq!(test.result, TestResult::Error, "{:?}", test.message);
}

#[test]
fn doctor_runs_before_and_after_the_tests_and_both_reports_are_saved() {
    let bench = driver_bench();
    let before = clean_doctor();
    // An audited load that names WinDivert is a warning of doctor, and of the run: the VM is
    // in evaluation mode, and that does not fail anything.
    let after = doctor_report(
        json!({ "state": "not_installed", "opened": false, "version": null }),
        Status::Warning,
    );
    doctor_prints(&bench, &before, &after);
    let summary = run_driver(&bench);
    assert!(summary.passed(), "{summary:#?}");

    // Doctor is the product's own program, started like the tests, from the folder that holds
    // the two WinDivert files, with its output in files that the collection brings back.
    let launches = doctor_launches(&bench);
    assert_eq!(launches.len(), 2);
    for (launch, name) in launches.iter().zip(["doctor-before", "doctor-after"]) {
        let expected = format!(
            "\"\"{BADWIRE}\" doctor --json 1> \"{DOCTOR}\\{name}.json\" 2> \
             \"{DOCTOR}\\{name}.stderr.txt\" & echo !errorlevel! > \"{DOCTOR}\\{name}.exit.txt\"\""
        );
        assert!(launch.contains(&expected), "{launch}");
    }
    // The first report comes before the tests start and the second after they ended.
    let order = bench.runner.calls.borrow();
    let at = |wanted: &str| {
        order.iter().position(|s| s.name == "launch" && s.body.contains(wanted)).unwrap()
    };
    let last_doctor = order
        .iter()
        .rposition(|s| s.name == "launch" && s.body.contains(" doctor --json "))
        .unwrap();
    assert!(at(" doctor --json ") < at("badwire-vmtests.exe"));
    assert!(at("badwire-vmtests.exe") < last_doctor);
    drop(order);

    // Both are saved in the run folder as they were printed, and judged.
    assert_eq!(fs::read_to_string(bench.dir.join("doctor-before.json")).unwrap(), before);
    assert_eq!(fs::read_to_string(bench.dir.join("doctor-after.json")).unwrap(), after);
    let detail = &step(&summary, "doctor-before").detail;
    assert_eq!(
        detail,
        "saved as doctor-before.json; badwire doctor exited with 0; doctor is clean before \
         (Windows Driver Policy mode: evaluation; no WinDivert service exists)"
    );
    let detail = &step(&summary, "doctor-after").detail;
    assert!(detail.starts_with("saved as doctor-after.json; "), "{detail}");
    assert!(detail.contains("doctor is clean after"), "{detail}");
    assert!(detail.ends_with("; with a warning)"), "{detail}");
    assert_eq!(step(&summary, "doctor-after").result, StepResult::Ok);
    assert_eq!(summary.warnings, ["doctor after: 1 audited load names WinDivert"]);
    // The second report waits, as the second policy report does, for Code Integrity to log.
    assert_eq!(bench.runner.names().iter().filter(|name| **name == "policy").count(), 2);
}

#[test]
fn a_doctor_before_that_is_not_clean_fails_the_run_there_and_no_test_runs() {
    // A driver is already loaded in the VM: an environment problem, and the run ends here.
    let bench = driver_bench();
    doctor_prints(&bench, &doctor_with_a_driver(), &clean_doctor());
    let mut summary = run_t_drv_1(&bench);
    assert!(!summary.passed());
    let before = step(&summary, "doctor-before");
    assert_eq!(before.result, StepResult::Failed);
    let problem = "badwire doctor is not clean (saved as doctor-before.json; it exited with 0): \
                   before the test no WinDivert service may exist, and loaded_driver reports the \
                   state running";
    assert!(before.detail.starts_with(problem), "{}", before.detail);
    // No test starts, so nothing loads the driver, and nothing else is asked of the VM but the
    // collection. The VM is restored and started as after every driver run.
    assert_eq!(bench.runner.count_from("launch"), 0, "the tests step never starts");
    assert_eq!(bench.runner.count_from("doctor-launch"), 1, "doctor ran once");
    assert_eq!(bench.runner.count("policy"), 0);
    assert_eq!(names(&summary)[11..], ["doctor-before", "collect", "final-restore", "final-start"]);
    assert_eq!(step(&summary, "collect").result, StepResult::Ok);
    assert_eq!(step(&summary, "final-restore").result, StepResult::Ok);
    assert_eq!(step(&summary, "final-start").result, StepResult::Ok);
    assert_eq!(bench.runner.count("restore"), 2);
    // What doctor wrote in the VM is of this run, and the collection says so.
    let collect = &step(&summary, "collect").detail;
    assert!(collect.contains("the tests did not start"), "{collect}");
    assert!(collect.contains("and what badwire doctor wrote to vm/doctor/"), "{collect}");
    let reason = summary.reason.as_deref().unwrap();
    assert!(reason.starts_with(&format!("doctor-before: {problem}")), "{reason}");
    // T-DRV-1 did not run. It says why, and lists the report that says so.
    let test = t_drv_1(&summary);
    assert_eq!(test.result, TestResult::Error);
    let message = test.message.as_deref().unwrap();
    assert!(message.starts_with(&format!("not run: doctor-before: {problem}")), "{message}");
    assert!(!message.contains("doctor-after"), "{message}");
    assert_eq!(test.artefacts, ["doctor-before.json"]);
    assert_eq!(
        fs::read_to_string(bench.dir.join("doctor-before.json")).unwrap(),
        doctor_with_a_driver()
    );
    let _ = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    assert!(summary.artefacts.contains(&String::from("doctor-before.json")));
    let junit = fs::read_to_string(bench.dir.join("junit.xml")).unwrap();
    assert!(junit.contains("doctor-before.json"), "{junit}");

    // Another driver test of the same run does not start either, and lists no report: the
    // criterion is T-DRV-1's.
    let bench = driver_bench();
    doctor_prints(&bench, &doctor_with_a_driver(), &clean_doctor());
    let summary = run_driver(&bench);
    assert_eq!(bench.runner.count_from("launch"), 0);
    let test = driver_test(&summary);
    assert_eq!(test.result, TestResult::Error);
    assert!(test.message.as_deref().unwrap().starts_with("not run: doctor-before: "));
    assert!(test.artefacts.is_empty(), "{:?}", test.artefacts);
}

#[test]
fn a_doctor_before_that_could_not_be_taken_fails_the_run_there_and_no_test_runs() {
    // Nothing showed a clean VM, so no test may load a driver in it.
    let bench = driver_bench();
    bench.runner.set("doctor-launch", vec![Answer::Throw("Win32_Process.Create returned 9.")]);
    let summary = run_t_drv_1(&bench);
    assert!(!summary.passed());
    let problem =
        "doctor-before: starting a process in the VM failed: Win32_Process.Create returned 9.";
    assert_eq!(step(&summary, "doctor-before").result, StepResult::Failed);
    assert_eq!(bench.runner.count_from("launch"), 0, "the tests step never starts");
    assert_eq!(bench.runner.count_from("doctor-launch"), 1, "doctor-after is not tried");
    assert_eq!(bench.runner.count("policy"), 0);
    assert_eq!(names(&summary)[11..], ["doctor-before", "collect", "final-restore", "final-start"]);
    assert_eq!(step(&summary, "final-restore").result, StepResult::Ok);
    assert_eq!(step(&summary, "final-start").result, StepResult::Ok);
    assert_eq!(bench.runner.count("restore"), 2);
    assert_eq!(summary.reason.as_deref(), Some(problem));
    let test = t_drv_1(&summary);
    assert_eq!(test.result, TestResult::Error);
    assert_eq!(test.message.as_deref(), Some(format!("not run: {problem}").as_str()));
    assert!(test.artefacts.is_empty(), "no report was saved: {:?}", test.artefacts);
    assert!(!bench.dir.join("doctor-before.json").exists());
}

#[test]
fn a_doctor_after_that_is_not_clean_fails_the_run_and_the_vm_is_restored() {
    // After the tests: the driver was left behind. A blocked load is not clean either.
    for after in [
        doctor_with_a_driver(),
        doctor_report(
            json!({ "state": "not_installed", "opened": false, "version": null }),
            Status::Fail,
        ),
    ] {
        let bench = driver_bench();
        doctor_prints(&bench, &clean_doctor(), &after);
        let summary = run_driver(&bench);
        assert!(!summary.passed());
        assert_eq!(step(&summary, "doctor-before").result, StepResult::Ok);
        assert_eq!(step(&summary, "doctor-after").result, StepResult::Failed);
        // The tests ran, and the run goes on to collect their evidence.
        assert_eq!(bench.runner.count_from("launch"), 1);
        assert_eq!(bench.runner.count("policy"), 2);
        assert_eq!(step(&summary, "collect").result, StepResult::Ok);
        assert_eq!(step(&summary, "final-restore").result, StepResult::Ok);
        assert_eq!(summary.reason, None, "the failed step says why");
    }
}

#[test]
fn the_verdict_of_t_drv_1_takes_both_doctor_reports() {
    // Clean before and after: the criterion of the catalog is met, and the test says so.
    let bench = driver_bench();
    let mut summary = run_t_drv_1(&bench);
    assert!(summary.passed(), "{summary:#?}");
    let test = t_drv_1(&summary);
    assert_eq!(test.result, TestResult::Passed);
    let message = test.message.as_deref().unwrap();
    assert!(
        message.contains("; doctor is clean before (Windows Driver Policy mode: "),
        "{message}"
    );
    assert!(message.contains("; doctor is clean after (Windows Driver Policy mode: "), "{message}");
    for name in ["doctor-before.json", "doctor-after.json"] {
        assert!(test.artefacts.contains(&String::from(name)), "{:?}", test.artefacts);
    }
    // junit.xml lists them with the test's other files.
    let _ = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    let junit = fs::read_to_string(bench.dir.join("junit.xml")).unwrap();
    assert!(junit.contains("doctor-before.json&#10;doctor-after.json"), "{junit}");

    // Not clean after: the test fails although its own part passed.
    let bench = driver_bench();
    doctor_prints(&bench, &clean_doctor(), &doctor_with_a_driver());
    let summary = run_t_drv_1(&bench);
    assert!(!summary.passed());
    let test = t_drv_1(&summary);
    assert_eq!(test.result, TestResult::Failed);
    let message = test.message.as_deref().unwrap();
    assert!(message.contains("; doctor is clean before"), "{message}");
    assert!(
        message.contains("; doctor-after: badwire doctor is not clean (saved as doctor-after.json"),
        "{message}"
    );

    // A second report that could not be taken is an error of the test: nothing showed a clean
    // VM after it.
    let bench = driver_bench();
    bench.runner.set(
        "doctor-launch",
        vec![
            Answer::Json(json!({ "pid": 50, "created": "2026-12-14T15:04:00.0000000Z" })),
            Answer::Throw("Win32_Process.Create returned 9."),
        ],
    );
    let summary = run_t_drv_1(&bench);
    assert!(!summary.passed());
    let test = t_drv_1(&summary);
    assert_eq!(test.result, TestResult::Error);
    let message = test.message.as_deref().unwrap();
    assert!(message.contains("; doctor is clean before"), "{message}");
    assert!(
        message.contains(
            "; doctor-after: starting a process in the VM failed: Win32_Process.Create returned 9."
        ),
        "{message}"
    );
    assert_eq!(step(&summary, "doctor-after").result, StepResult::Failed);
    // The test itself ran, and its files are listed with the first report.
    assert_eq!(bench.runner.count_from("launch"), 1);
    assert!(test.artefacts.contains(&String::from("doctor-before.json")), "{:?}", test.artefacts);

    // A run that stopped before doctor ran has no report to show either.
    let bench = driver_bench();
    bench.runner.set("payload", vec![Answer::Throw("There is not enough space.")]);
    let summary = run_t_drv_1(&bench);
    let test = t_drv_1(&summary);
    assert_eq!(test.result, TestResult::Error);
    assert!(test.message.as_deref().unwrap().starts_with("not run: "), "{:?}", test.message);

    // Another driver test does not take them: the criterion is T-DRV-1's.
    let bench = driver_bench();
    let summary = run_driver(&bench);
    assert!(!driver_test(&summary).message.as_deref().unwrap_or_default().contains("doctor"));
}

#[test]
fn a_doctor_that_does_not_finish_is_stopped() {
    let alive = || Answer::Json(json!({ "alive": true, "exit_code": null }));
    let stopped = format!(
        "the process did not finish within {} s; 1 of its processes in the VM was stopped: \
         badwire-vmtests.exe (100)",
        DOCTOR_LIMIT.as_secs()
    );
    // Before the tests: the run ends there, with doctor stopped and no test started.
    let bench = driver_bench();
    bench.runner.set("doctor-poll", vec![alive(), alive()]);
    let summary = run_driver(&bench);
    assert!(!summary.passed());
    let before = step(&summary, "doctor-before");
    assert_eq!(before.result, StepResult::Failed);
    assert_eq!(before.detail, stopped);
    assert!(before.duration_s >= DOCTOR_LIMIT.as_secs_f64());
    assert!(before.duration_s < DOCTOR_LIMIT.as_secs_f64() + 60.0, "{}", before.duration_s);
    assert_eq!(bench.runner.count("stop"), 1);
    assert_eq!(bench.runner.count_from("launch"), 0, "the tests step never starts");
    assert_eq!(bench.runner.count_from("doctor-launch"), 1);
    assert_eq!(driver_test(&summary).result, TestResult::Error);
    assert_eq!(names(&summary)[11..], ["doctor-before", "collect", "final-restore", "final-start"]);
    assert_eq!(step(&summary, "final-restore").result, StepResult::Ok);

    // After the tests: the step fails, and the run goes on to collect what the tests left.
    let bench = driver_bench();
    bench.runner.set(
        "doctor-poll",
        vec![Answer::Json(json!({ "alive": false, "exit_code": "0" })), alive(), alive()],
    );
    let summary = run_driver(&bench);
    assert!(!summary.passed());
    assert_eq!(step(&summary, "doctor-before").result, StepResult::Ok);
    let after = step(&summary, "doctor-after");
    assert_eq!(after.result, StepResult::Failed);
    assert_eq!(after.detail, stopped);
    assert_eq!(bench.runner.count_from("launch"), 1);
    assert_eq!(driver_test(&summary).result, TestResult::Passed);
    assert_eq!(bench.runner.count("stop"), 1);
    assert_eq!(step(&summary, "collect").result, StepResult::Ok);
    assert_eq!(step(&summary, "final-restore").result, StepResult::Ok);
}

#[test]
fn a_doctor_that_prints_no_report_fails_its_step_and_what_it_printed_is_kept() {
    // Text that is not the document: kept as it came, as a .txt file.
    let bench = driver_bench();
    bench
        .runner
        .set("doctor-poll", vec![Answer::Json(json!({ "alive": false, "exit_code": "101" }))]);
    doctor_prints(&bench, "thread 'main' panicked", &clean_doctor());
    let mut summary = run_driver(&bench);
    assert!(!summary.passed());
    let before = step(&summary, "doctor-before");
    assert_eq!(before.result, StepResult::Failed);
    assert!(
        before.detail.starts_with(
            "badwire doctor is not clean (saved as doctor-before.txt; it exited with 101): what \
             `badwire doctor --json` printed is not its JSON document"
        ),
        "{}",
        before.detail
    );
    assert!(
        before.detail.ends_with("; its stderr is collected as vm/doctor/doctor-before.stderr.txt")
    );
    assert_eq!(
        fs::read_to_string(bench.dir.join("doctor-before.txt")).unwrap(),
        "thread 'main' panicked"
    );
    assert!(!bench.dir.join("doctor-before.json").exists());
    let _ = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    assert!(summary.artefacts.contains(&String::from("doctor-before.txt")));

    // No output file at all, a read that fails, and a doctor that was killed.
    let cases: [(Answer, &str); 2] = [
        (
            Answer::Json(json!({ "exists": false, "text": null })),
            "badwire doctor (it exited with 0) wrote no report",
        ),
        (Answer::Throw("Access is denied."), "reading the doctor report failed: Access is denied."),
    ];
    for (answer, expected) in cases {
        let bench = driver_bench();
        bench.runner.set("doctor-read", vec![answer]);
        let summary = run_driver(&bench);
        assert!(!summary.passed(), "{expected}");
        let before = step(&summary, "doctor-before");
        assert_eq!(before.result, StepResult::Failed, "{expected}");
        assert!(before.detail.starts_with(expected), "{expected}: {}", before.detail);
        assert_eq!(bench.runner.count_from("launch"), 0, "{expected}: no test started");
        assert_eq!(step(&summary, "final-restore").result, StepResult::Ok, "{expected}");
    }
    let bench = driver_bench();
    bench
        .runner
        .set("doctor-poll", vec![Answer::Json(json!({ "alive": false, "exit_code": null }))]);
    let summary = run_driver(&bench);
    // The report is judged from what it says, never from the exit code: a clean document of a
    // doctor whose exit code was lost is still clean.
    assert!(summary.passed(), "{summary:#?}");
    assert!(
        step(&summary, "doctor-before")
            .detail
            .contains("badwire doctor ended without an exit code"),
        "{}",
        step(&summary, "doctor-before").detail
    );
}

#[test]
fn a_vm_that_stops_answering_during_doctor_is_restored_by_the_watchdog() {
    // No answer while the first report is read: nothing else is asked of the VM.
    let bench = driver_bench();
    bench.runner.set(
        "doctor-read",
        vec![Answer::Error(RunError::TimedOut { after: Duration::from_secs(60) })],
    );
    let summary = run_driver(&bench);
    assert!(!summary.passed());
    let reason = summary.reason.as_deref().unwrap();
    assert!(
        reason.starts_with(
            "the VM stopped answering (reading the doctor report gave no answer within 60 s)"
        ),
        "{reason}"
    );
    assert_eq!(
        names(&summary)[11..],
        ["doctor-before", "watchdog", "final-restore", "final-start"]
    );
    assert_eq!(bench.runner.count_from("launch"), 0, "the tests never started");
    assert_eq!(bench.runner.count("restore"), 3);

    // No answer in the second run, after a test that failed to start: both reasons are kept.
    let bench = driver_bench();
    bench.runner.files.borrow_mut().clear();
    bench.runner.set("launch", vec![Answer::Throw("Win32_Process.Create returned 9.")]);
    bench.runner.set(
        "doctor-read",
        vec![
            doctor_file(&clean_doctor()),
            Answer::Error(RunError::TimedOut { after: Duration::from_secs(60) }),
        ],
    );
    let summary = run_driver(&bench);
    let reason = summary.reason.as_deref().unwrap();
    assert!(
        reason.starts_with(
            "starting a process in the VM failed: Win32_Process.Create returned 9.; then the VM \
             stopped answering (reading the doctor report gave no answer within 60 s)"
        ),
        "{reason}"
    );
    assert_eq!(bench.runner.count("collect"), 0);
    assert_eq!(bench.runner.count("restore"), 3);

    // No answer when doctor is started, and none when it is polled: the same.
    for (queue, what) in
        [("doctor-launch", "starting a process in the VM"), ("doctor-poll", "polling the VM")]
    {
        let bench = driver_bench();
        bench
            .runner
            .set(queue, vec![Answer::Error(RunError::TimedOut { after: Duration::from_secs(60) })]);
        let summary = run_driver(&bench);
        let reason = summary.reason.as_deref().unwrap();
        assert!(
            reason.starts_with(&format!(
                "the VM stopped answering ({what} gave no answer within 60 s)"
            )),
            "{queue}: {reason}"
        );
        assert_eq!(
            names(&summary)[11..],
            ["doctor-before", "watchdog", "final-restore", "final-start"],
            "{queue}"
        );
        assert_eq!(bench.runner.count_from("launch"), 0, "{queue}: the tests never started");
    }
}

#[test]
fn the_harness_gives_doctor_more_time_than_its_programs_can_take() {
    assert!(DOCTOR_LIMIT >= badwire_doctor::checks::TOOLS_WORST_CASE + Duration::from_secs(30));
}

#[test]
fn a_doctor_report_that_cannot_be_saved_fails_its_step() {
    // The first report: it was not taken, so the run ends there.
    let bench = driver_bench();
    // A folder stands where the report belongs, so writing the file fails.
    fs::create_dir_all(bench.dir.join("doctor-before.json")).unwrap();
    let summary = run_t_drv_1(&bench);
    assert!(!summary.passed());
    let before = step(&summary, "doctor-before");
    assert_eq!(before.result, StepResult::Failed);
    assert!(
        before.detail.starts_with("doctor-before.json could not be written: "),
        "{}",
        before.detail
    );
    assert_eq!(bench.runner.count_from("launch"), 0, "no test started");
    let test = t_drv_1(&summary);
    assert_eq!(test.result, TestResult::Error);
    let message = test.message.as_deref().unwrap();
    assert!(message.starts_with("not run: doctor-before: doctor-before.json could not"));
    assert!(test.artefacts.is_empty(), "{:?}", test.artefacts);

    // The second report: the tests ran, the first report was saved, T-DRV-1 carries the error.
    let bench = driver_bench();
    fs::create_dir_all(bench.dir.join("doctor-after.json")).unwrap();
    let summary = run_t_drv_1(&bench);
    assert!(!summary.passed());
    assert_eq!(step(&summary, "doctor-before").result, StepResult::Ok);
    assert_eq!(step(&summary, "doctor-after").result, StepResult::Failed);
    assert_eq!(bench.runner.count_from("launch"), 1);
    assert_eq!(step(&summary, "collect").result, StepResult::Ok);
    let test = t_drv_1(&summary);
    assert_eq!(test.result, TestResult::Error);
    assert!(test.message.as_deref().unwrap().contains("doctor-after.json could not be written"));
}

#[test]
fn a_run_without_a_driver_test_is_as_before() {
    // Even with a [windivert] table, a run that loads no driver asks for nothing more.
    let bench = driver_bench();
    collects(&bench, guest_results("passed"));
    let plan = Plan {
        suite: Some(Suite::Smoke),
        filter: None,
        variant: None,
        selection: catalog::select(Some(Suite::Smoke), None).unwrap(),
    };
    assert!(!plan.loads_driver());
    let summary = run(&bench.runner, &bench.host, &driver_config(), &plan, &bench.dir, false, None);
    assert!(summary.passed(), "{:?}", summary.reason);
    assert_eq!(
        names(&summary),
        [
            "check", "build", "restore", "start", "wait", "clock", "copy", "firewall", "service",
            "run", "switch", "collect",
        ]
    );
    for script in ["archive", "payload", "policy"] {
        assert_eq!(bench.runner.count(script), 0, "{script}");
    }
    assert_eq!(bench.runner.count_from("doctor-launch"), 0);
    assert_eq!(bench.runner.count("restore"), 1);
    assert!(!tests_launch(&bench).contains("--windivert"));
    assert!(!tests_launch(&bench).contains("--badwire"));
    assert!(!bench.dir.join("policy-before.json").exists());
    assert!(!bench.dir.join("doctor-before.json").exists());
}

/// Only the setup checks and the archive's hash ran, and the run says nothing was changed.
fn assert_refused_at_the_archive(bench: &Bench, summary: &Summary) {
    assert!(!summary.passed());
    let reason = summary.reason.as_deref().unwrap();
    assert!(reason.ends_with("nothing was changed"), "{reason}");
    for name in bench.runner.names() {
        assert!(CHECK_SCRIPTS.contains(&name) || name == "archive", "{name} ran");
    }
    assert!(!bench.host.built.get(), "nothing is built without the archive");
    assert_eq!(names(summary), ["check", "archive"]);
    assert_eq!(step(summary, "archive").result, StepResult::Failed);
    assert_eq!(driver_test(summary).result, TestResult::Error);
    assert!(driver_test(summary).message.as_deref().unwrap().starts_with("not run: "));
}

#[test]
fn a_missing_archive_is_refused_before_the_vm_is_touched_and_says_what_to_download() {
    let bench = driver_bench();
    bench.runner.json("archive", json!({ "exists": false, "sha256": "", "length": 0 }));
    let summary = run_driver(&bench);
    assert_refused_at_the_archive(&bench, &summary);
    let reason = summary.reason.as_deref().unwrap();
    assert!(
        reason.starts_with("the WinDivert archive is missing: download WinDivert-2.2.2-A.zip"),
        "{reason}"
    );
    assert!(
        reason.contains(
            "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip"
        ),
        "{reason}"
    );
    let place = vm_build::workspace_root()
        .join("spikes/driver-probe/variants/WinDivert-2.2.2-A.zip")
        .display()
        .to_string();
    assert!(reason.contains(&format!("put it at {place} without unpacking it")), "{reason}");
    assert!(reason.contains(PIN), "{reason}");
}

#[test]
fn an_archive_with_another_hash_is_refused_before_the_vm_is_touched() {
    let bench = driver_bench();
    let other = "A".repeat(64);
    bench.runner.json("archive", json!({ "exists": true, "sha256": other, "length": 7 }));
    let summary = run_driver(&bench);
    assert_refused_at_the_archive(&bench, &summary);
    let reason = summary.reason.as_deref().unwrap();
    assert!(reason.contains(&format!("(7 bytes) has the SHA-256 {}", "a".repeat(64))), "{reason}");
    assert!(reason.contains("not the pinned one: download WinDivert-2.2.2-A.zip"), "{reason}");

    // A hash that cannot be read is no better.
    let bench = driver_bench();
    bench.runner.set("archive", vec![Answer::Throw("Access is denied.")]);
    let summary = run_driver(&bench);
    assert_refused_at_the_archive(&bench, &summary);
    assert!(summary.reason.as_deref().unwrap().contains("could not be read: Access is denied."));
}

#[test]
fn a_driver_run_without_a_windivert_table_is_refused() {
    let bench = driver_bench();
    let summary =
        run(&bench.runner, &bench.host, &config(), &driver_plan(), &bench.dir, false, None);
    assert!(!summary.passed());
    let reason = summary.reason.as_deref().unwrap();
    assert!(reason.contains("xtask.toml has no [windivert] table"), "{reason}");
    assert!(reason.ends_with("nothing was changed"), "{reason}");
    assert_eq!(bench.runner.count("archive"), 0);
    assert_eq!(bench.runner.count("restore"), 0);
    assert!(!bench.host.built.get());
}

#[test]
fn a_driver_run_that_is_refused_at_the_check_restores_nothing() {
    let bench = driver_bench();
    bench.runner.json("vm", vm("Off"));
    let summary = run_driver(&bench);
    assert!(summary.reason.as_deref().unwrap().ends_with("nothing was changed"));
    for name in bench.runner.names() {
        assert!(CHECK_SCRIPTS.contains(&name), "{name} ran before the check passed");
    }
    assert_eq!(names(&summary), ["check"]);
}

#[test]
fn an_absolute_archive_path_is_used_as_it_is() {
    let bench = driver_bench();
    let mut config = driver_config();
    let absolute =
        if cfg!(windows) { "D:\\payload\\WinDivert.zip" } else { "/payload/WinDivert.zip" };
    config.windivert.as_mut().unwrap().archive = PathBuf::from(absolute);
    let summary = run(&bench.runner, &bench.host, &config, &driver_plan(), &bench.dir, false, None);
    assert!(summary.passed(), "{:?}", summary.reason);
    assert!(body_of(&bench, "archive").contains(&quote(absolute)));
    assert!(body_of(&bench, "payload").contains(&quote(absolute)));
}

#[test]
fn a_payload_that_differs_or_does_not_unpack_stops_the_run_and_the_vm_is_still_restored() {
    type Change = fn(&mut Value);
    let cases: [(Change, &str); 10] = [
        (
            |report| report["guest_sha256"] = json!("B".repeat(64)),
            "the WinDivert archive differs in the VM after the copy",
        ),
        (
            |report| report["host_sha256"] = json!("B".repeat(64)),
            "the WinDivert archive on the host has the SHA-256",
        ),
        (|report| report["unpacked"] = json!(false), "the VM did not unpack the WinDivert archive"),
        (|report| report["x64"] = json!([]), "holds 0 folders named x64"),
        (
            |report| report["x64"] = json!([X64, "C:\\badwire-test\\windivert\\unpacked\\b\\x64"]),
            "holds 2 folders named x64",
        ),
        (
            |report| report["x64"] = json!(["C:\\Windows\\System32\\x64"]),
            "which is not a plain path under C:\\badwire-test\\windivert\\unpacked",
        ),
        (
            |report| {
                report["x64"] = json!(["C:\\badwire-test\\windivert\\unpacked\\..\\..\\bin\\x64"]);
            },
            "which is not a plain path under",
        ),
        (
            |report| {
                report["x64"] = json!(["C:\\badwire-test\\windivert\\unpacked\\a & calc\\x64"]);
            },
            "which is not a plain path under",
        ),
        (
            |report| report["placed"] = json!(["WinDivert.dll"]),
            "the VM did not put WinDivert64.sys next to badwire.exe",
        ),
        (
            |report| report["placed"] = json!([]),
            "the VM did not put WinDivert.dll, WinDivert64.sys next to badwire.exe",
        ),
    ];
    for (change, expected) in cases {
        let bench = driver_bench();
        bench.runner.files.borrow_mut().clear();
        let mut report = payload();
        change(&mut report);
        bench.runner.json("payload", report);
        let summary = run_driver(&bench);
        assert!(!summary.passed(), "{expected}");
        let reason = summary.reason.as_deref().unwrap_or_default();
        assert!(reason.contains(expected), "{expected}: {reason}");
        assert_eq!(step(&summary, "payload").result, StepResult::Failed, "{expected}");
        // The tests never started, the evidence was collected, and the VM was restored again.
        assert_eq!(bench.runner.count("launch"), 0, "{expected}");
        assert_eq!(bench.runner.count("policy"), 0, "{expected}");
        assert_eq!(bench.runner.count("collect"), 1, "{expected}");
        assert_eq!(bench.runner.count("restore"), 2, "{expected}");
        assert_eq!(summary.steps.last().map(|step| step.name), Some("final-start"), "{expected}");
        assert_eq!(driver_test(&summary).result, TestResult::Error, "{expected}");
    }

    // A script that throws (the host's file changed since the check) is a quick error too.
    let bench = driver_bench();
    bench.runner.set("payload", vec![Answer::Throw("The archive changed; nothing was copied.")]);
    let summary = run_driver(&bench);
    assert_eq!(
        summary.reason.as_deref(),
        Some("copying the WinDivert archive failed: The archive changed; nothing was copied.")
    );
    assert_eq!(bench.runner.count("restore"), 2);
}

#[test]
fn the_unpacked_folder_must_be_a_plain_path_under_the_payload_folder() {
    let report = |folder: &str| PayloadReport {
        host_sha256: String::from(PIN),
        guest_sha256: PIN.to_uppercase(),
        unpacked: true,
        x64: vec![folder.to_owned()],
        placed: vec![String::from("windivert.dll"), String::from("WinDivert64.sys")],
    };
    assert_eq!(payload_folder(&report(X64), PIN, true).as_deref(), Ok(X64));
    let lower = X64.to_lowercase();
    assert_eq!(payload_folder(&report(&lower), PIN, true).as_deref(), Ok(lower.as_str()));
    let long = format!("C:\\badwire-test\\windivert\\unpacked\\{}\\x64", "a".repeat(200));
    for bad in [
        "",
        "x64",
        "C:\\badwire-test\\windivert\\unpacked",
        "C:\\badwire-test\\windivert\\unpacked\\x86",
        "C:\\badwire-test\\windivert\\unpackedx\\x64",
        "C:\\badwire-test\\windivert\\unpacked\\\\x64",
        "C:\\badwire-test\\windivert\\unpacked\\.\\x64",
        "C:\\badwire-test\\windivert\\unpacked\\a b\\x64",
        "C:\\badwire-test\\windivert\\unpacked\\a\"b\\x64",
        "C:\\badwire-test\\windivert\\unpacked\\a%b\\x64",
        "C:\\badwire-test\\windivert\\unpacked\\\u{e9}\\x64",
        "D:\\badwire-test\\windivert\\unpacked\\a\\x64",
        "\\\\?\\C:\\badwire-test\\windivert\\unpacked\\a\\x64",
        long.as_str(),
    ] {
        assert!(payload_folder(&report(bad), PIN, true).is_err(), "{bad:?}");
        let nothing_placed = PayloadReport { placed: Vec::new(), ..report(bad) };
        assert!(payload_folder(&nothing_placed, PIN, false).is_err(), "{bad:?}");
    }
    // What the guest sends never reaches the terminal with control characters in it.
    let error = payload_folder(&report("C:\\x\u{1b}[2J\\x64"), PIN, true).unwrap_err();
    assert!(!error.contains('\u{1b}'), "{error:?}");
}

#[test]
fn a_policy_report_that_fails_is_a_warning_and_the_test_still_runs() {
    let cases: [(Answer, &str); 4] = [
        (Answer::Throw("CiTool is missing."), "the policy report failed: CiTool is missing."),
        (
            Answer::Error(RunError::TimedOut { after: Duration::from_secs(180) }),
            "the policy report gave no answer within 180 s",
        ),
        (
            Answer::Json(json!("Windows PowerShell\r\nnot json")),
            "what the script printed is not a JSON document; it is kept as policy-before.txt",
        ),
        (Answer::Json(json!({ "an": "object" })), "the policy report failed: unexpected output"),
    ];
    for (answer, expected) in cases {
        let bench = driver_bench();
        bench.runner.set("policy", vec![answer]);
        let summary = run_driver(&bench);
        assert!(summary.passed(), "{expected}: {:?}", summary.reason);
        assert_eq!(driver_test(&summary).result, TestResult::Passed, "{expected}");
        assert_eq!(bench.runner.count_from("launch"), 1, "{expected}: the test ran");
        assert_eq!(bench.runner.count("policy"), 2, "{expected}: both reports were tried");
        for name in ["policy-before", "policy-after"] {
            let step = step(&summary, name);
            assert_eq!(step.result, StepResult::Skipped, "{expected}");
            assert!(step.detail.contains("it is evidence only"), "{}", step.detail);
        }
        assert_eq!(summary.warnings.len(), 2, "{expected}: {:?}", summary.warnings);
        assert!(summary.warnings[0].starts_with("policy-before: the policy report was not"));
        assert!(summary.warnings[0].contains(expected), "{expected}: {:?}", summary.warnings);
        assert!(summary.warnings[1].starts_with("policy-after: "), "{:?}", summary.warnings);
        assert!(!bench.dir.join("policy-before.json").exists(), "{expected}");
        assert_eq!(bench.runner.count("restore"), 2, "{expected}");
    }

    // Text that is not JSON is kept as it came, and listed with the run's files.
    let bench = driver_bench();
    bench.runner.set("policy", vec![Answer::Json(json!("not json"))]);
    let mut summary = run_driver(&bench);
    assert_eq!(fs::read_to_string(bench.dir.join("policy-after.txt")).unwrap(), "not json");
    let _ = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    assert!(summary.artefacts.contains(&String::from("policy-before.txt")));
    assert!(summary.passed());
}

#[test]
fn the_vm_is_restored_at_the_end_when_the_test_fails() {
    let bench = driver_bench();
    collects(&bench, guest_document(json!(true), &[(DRIVER_TEST.id, "failed")]));
    bench.runner.set("poll", vec![Answer::Json(json!({ "alive": false, "exit_code": "1" }))]);
    let summary = run_driver(&bench);
    assert!(!summary.passed());
    assert_eq!(summary.reason, None, "the test's own failure needs no reason");
    assert_eq!(driver_test(&summary).result, TestResult::Failed);
    assert_eq!(bench.runner.count("policy"), 2);
    assert_eq!(bench.runner.count("restore"), 2);
    assert_eq!(step(&summary, "final-start").result, StepResult::Ok);
}

#[test]
fn the_vm_is_restored_at_the_end_after_a_quick_error() {
    // The launch fails: the second policy report, the collection and the final restore follow.
    let bench = driver_bench();
    bench.runner.files.borrow_mut().clear();
    bench.runner.set("launch", vec![Answer::Throw("Win32_Process.Create returned 9.")]);
    let summary = run_driver(&bench);
    assert_eq!(
        summary.reason.as_deref(),
        Some("starting a process in the VM failed: Win32_Process.Create returned 9.")
    );
    assert_eq!(
        names(&summary)[11..],
        [
            "doctor-before",
            "policy-before",
            "run",
            "policy-after",
            "doctor-after",
            "collect",
            "final-restore",
            "final-start"
        ]
    );
    assert_eq!(bench.runner.count("restore"), 2);

    // The copy of the binaries fails: nothing of WinDivert was copied, and the VM is restored.
    let bench = driver_bench();
    bench.runner.files.borrow_mut().clear();
    bench.runner.set("prepare", vec![Answer::Throw("There is not enough space.")]);
    let summary = run_driver(&bench);
    assert_eq!(bench.runner.count("payload"), 0);
    assert_eq!(bench.runner.count("policy"), 0);
    assert_eq!(names(&summary)[7..], ["copy", "collect", "final-restore", "final-start"]);

    // A guest that never answers is restored too: the run cannot know what it holds.
    let bench = driver_bench();
    bench
        .runner
        .set("ping", vec![Answer::Error(RunError::TimedOut { after: Duration::from_secs(60) })]);
    let summary = run_driver(&bench);
    assert_eq!(bench.runner.count("collect"), 0);
    assert_eq!(bench.runner.count("restore"), 2);
    assert_eq!(summary.steps.last().map(|step| step.name), Some("final-start"));
}

#[test]
fn after_the_watchdog_the_final_restore_leaves_the_vm_running() {
    let bench = driver_bench();
    bench.runner.set(
        "poll",
        vec![
            Answer::Json(json!({ "alive": true, "exit_code": null })),
            Answer::Error(RunError::TimedOut { after: Duration::from_secs(60) }),
        ],
    );
    let summary = run_driver(&bench);
    assert!(!summary.passed());
    let reason = summary.reason.as_deref().unwrap();
    assert!(reason.starts_with("the VM stopped answering (polling the VM gave no answer"));
    // The watchdog's restore left the VM saved; the final restore starts it, so the reason
    // does not ask for a start by hand.
    assert!(reason.ends_with("the checkpoint 'clean' was restored"), "{reason}");
    assert_eq!(bench.runner.count("restore"), 3);
    assert_eq!(bench.runner.count("start"), 2);
    assert_eq!(
        names(&summary)[11..],
        ["doctor-before", "policy-before", "run", "watchdog", "final-restore", "final-start"]
    );
    assert_eq!(step(&summary, "final-start").detail, "started from Saved; the VM is Running");
    // Nothing is asked of a VM that stopped answering.
    assert_eq!(bench.runner.count("policy"), 1);
    assert_eq!(bench.runner.count_from("doctor-launch"), 1);
    assert_eq!(bench.runner.count("collect"), 0);
}

#[test]
fn a_final_restore_that_fails_fails_the_run_and_says_the_driver_may_remain() {
    let ok = json!({ "state_before": "Running", "turned_off": true, "state": "Saved",
        "automatic_checkpoints": false });
    let bench = driver_bench();
    bench
        .runner
        .set("restore", vec![Answer::Json(ok.clone()), Answer::Throw("The operation failed.")]);
    let summary = run_driver(&bench);
    assert!(!summary.passed());
    assert_eq!(driver_test(&summary).result, TestResult::Passed, "the test itself passed");
    assert_eq!(
        summary.reason.as_deref(),
        Some(
            "the final restore failed (restoring 'clean' failed: The operation failed.): the VM \
             may still hold the WinDivert driver; restore the checkpoint 'clean' and start the VM \
             before anything else uses it"
        )
    );
    assert_eq!(step(&summary, "final-restore").result, StepResult::Failed);
    assert_eq!(step(&summary, "restore").result, StepResult::Ok);
    assert_eq!(bench.runner.count("start"), 1, "nothing is started after a failed restore");

    // The restore works and the start does not: the VM is clean but not running.
    let bench = driver_bench();
    bench.runner.set(
        "start",
        vec![Answer::Json(json!({ "state": "Running" })), Answer::Throw("Not enough memory.")],
    );
    let summary = run_driver(&bench);
    let reason = summary.reason.as_deref().unwrap();
    assert!(reason.starts_with("the final restore failed (starting the VM failed: Not enough"));
    assert_eq!(step(&summary, "final-restore").result, StepResult::Ok);
    assert_eq!(step(&summary, "final-start").result, StepResult::Failed);

    // It comes after an earlier reason, and does not replace it.
    let bench = driver_bench();
    bench.runner.files.borrow_mut().clear();
    bench.runner.set("launch", vec![Answer::Throw("Win32_Process.Create returned 9.")]);
    bench.runner.set("restore", vec![Answer::Json(ok), Answer::Throw("The operation failed.")]);
    let summary = run_driver(&bench);
    let reason = summary.reason.as_deref().unwrap();
    assert!(reason.starts_with("starting a process in the VM failed"), "{reason}");
    assert!(reason.contains("; the final restore failed ("), "{reason}");
}

#[test]
fn a_first_restore_that_fails_is_not_followed_by_a_final_restore() {
    let bench = driver_bench();
    bench.runner.set("restore", vec![Answer::Throw("The operation failed.")]);
    let summary = run_driver(&bench);
    assert_eq!(summary.reason.as_deref(), Some("restoring 'clean' failed: The operation failed."));
    assert_eq!(bench.runner.count("restore"), 1);
    assert_eq!(names(&summary), ["check", "archive", "build", "restore"]);

    let bench = driver_bench();
    bench.runner.set("start", vec![Answer::Throw("The virtual machine could not be started.")]);
    let summary = run_driver(&bench);
    assert_eq!(bench.runner.count("restore"), 1);
    assert_eq!(summary.steps.last().map(|step| step.name), Some("start"));
}

#[test]
fn every_call_of_a_driver_run_has_a_time_limit_and_only_guest_scripts_read_the_password() {
    let bench = driver_bench();
    let _ = run_driver(&bench);
    let guest =
        ["direct", "ping", "prepare", "payload", "policy", "launch", "poll", "read", "collect"];
    let mut seen = Vec::new();
    for script in bench.runner.calls.borrow().iter() {
        assert!(script.timeout > Duration::ZERO, "{}", script.name);
        let reads = script.body.contains("[BadwireCredential]::Password(");
        assert_eq!(reads, guest.contains(&script.name), "{}", script.name);
        seen.push(script.name);
    }
    for name in ["archive", "payload", "policy"] {
        assert!(seen.contains(&name), "{name} did not run");
    }
}

// Variant runs: `vm-test --filter T-DRV-1 --variant <name>` (section 12, Variant runs).

const VARIANT: &str = "WinDivert-2.2.1-A";
const VARIANT_PIN: &str = "cf78031e9de3948e65a7d1ef197dbc3c9d4d67c5ac6a220f3b8a1c540b5e5dfd";
const VARIANT_ARCHIVE: &str = "spikes/driver-probe/variants/WinDivert-2.2.1-A.zip";
const VARIANT_X64: &str = "C:\\badwire-test\\windivert\\unpacked\\WinDivert-2.2.1-A\\x64";
const VARIANT_WARNING: &str = "variant run with WinDivert-2.2.1-A: not the WinDivert release \
    badwire ships; this is not a result of T-DRV-1's criterion";
const DOCTOR_SKIPPED: &str = "not run: this is a variant run, and badwire doctor checks the \
    WinDivert release badwire ships only";
/// What `badwire-vmtests --variant` says of a release that loaded.
const VARIANT_PASSED: &str = "variant run of WinDivert 2.2.1-A x64: loaded and unloaded";
const OTHER_PIN: &str = "9314cc87a362476e71f0818399fea57d05fd75ab33019962ed909cc5919a234c";

/// `xtask.toml` with the shipped archive and two variants.
fn variant_config() -> Config {
    let mut config = driver_config();
    config.windivert.as_mut().unwrap().variants = vec![
        VariantConfig {
            name: String::from("WinDivert-2.2.0-B"),
            archive: PathBuf::from("spikes/driver-probe/variants/WinDivert-2.2.0-B.zip"),
            sha256: String::from(OTHER_PIN),
        },
        VariantConfig {
            name: String::from(VARIANT),
            archive: PathBuf::from(VARIANT_ARCHIVE),
            sha256: String::from(VARIANT_PIN),
        },
    ];
    config
}

fn variant_plan(name: &str) -> Plan {
    Plan {
        suite: None,
        filter: Some(String::from("T-DRV-1")),
        variant: Some(name.to_owned()),
        selection: catalog::select(None, Some("T-DRV-1")).unwrap(),
    }
}

fn variant_payload() -> Value {
    json!({ "host_sha256": VARIANT_PIN.to_uppercase(), "guest_sha256": VARIANT_PIN,
        "unpacked": true, "x64": [VARIANT_X64], "placed": [] })
}

/// `results.json` as `badwire-vmtests --filter T-DRV-1 --variant` writes it.
fn variant_results(result: &str, message: &str) -> String {
    json!({ "schema_version": 1, "suite": null, "filter": "T-DRV-1", "elevated": true,
        "tests": [{ "id": "T-DRV-1", "result": result, "duration_s": 2.5, "message": message,
            "artefacts": ["T-DRV-1/evidence.json"] }] })
    .to_string()
}

/// The release `badwire-divert` knows the variant's files as.
const VARIANT_RELEASE: &str = "WinDivert 2.2.1-A x64";

/// `vm/T-DRV-1/evidence.json` as `badwire-vmtests --variant` writes it, as far as the harness
/// reads it: a variant run whose verification named `release`.
fn variant_evidence_file(release: Value) -> String {
    json!({ "schema_version": 2, "test": "T-DRV-1", "variant": true, "complete": true,
        "verification": { "passed": !release.is_null(), "release": release } })
    .to_string()
}

/// Makes the fake `collect` copy `results` as `vm/results.json` and, if there is one,
/// `evidence` as `vm/T-DRV-1/evidence.json`, and nothing else.
fn variant_collects(bench: &Bench, results: String, evidence: Option<String>) {
    collects(bench, results);
    if let Some(text) = evidence {
        let path = bench.dir.join("vm").join("T-DRV-1").join("evidence.json");
        bench.runner.writes("collect", path, text);
    }
}

/// A bench whose host holds the variant's archive and whose VM unpacks it and loads it. Its
/// `badwire doctor` would answer, as in every driver bench: a variant run must not ask.
fn variant_bench() -> Bench {
    let bench = driver_bench();
    bench.runner.json(
        "archive",
        json!({ "exists": true, "sha256": VARIANT_PIN.to_uppercase(), "length": 405_023 }),
    );
    bench.runner.json("payload", variant_payload());
    variant_collects(
        &bench,
        variant_results("passed", VARIANT_PASSED),
        Some(variant_evidence_file(json!(VARIANT_RELEASE))),
    );
    bench
}

fn run_variant(bench: &Bench) -> Summary {
    let plan = variant_plan(VARIANT);
    run(&bench.runner, &bench.host, &variant_config(), &plan, &bench.dir, false, None)
}

#[test]
fn a_variant_run_loads_the_variants_archive_and_takes_no_doctor_report() {
    let bench = variant_bench();
    let mut summary = run_variant(&bench);
    assert!(summary.passed(), "{summary:#?}");
    // The steps of a driver run, in the same order: nothing is left out of the list.
    assert_eq!(
        names(&summary),
        [
            "check",
            "archive",
            "build",
            "restore",
            "start",
            "wait",
            "clock",
            "copy",
            "payload",
            "firewall",
            "service",
            "doctor-before",
            "policy-before",
            "run",
            "policy-after",
            "doctor-after",
            "collect",
            "final-restore",
            "final-start",
        ]
    );
    // Both doctor steps are skipped and say why; doctor was never started.
    for name in ["doctor-before", "doctor-after"] {
        assert_eq!(step(&summary, name).result, StepResult::Skipped, "{name}");
        assert_eq!(step(&summary, name).detail, DOCTOR_SKIPPED, "{name}");
    }
    assert_eq!(bench.runner.count_from("doctor-launch"), 0);
    assert!(doctor_launches(&bench).is_empty());
    // No step says that doctor runs.
    let service = &step(&summary, "service").detail;
    assert!(
        service.ends_with("badwire doctor --json is not run in a variant run (the doctor steps)")
    );
    assert!(summary.steps.iter().all(|step| !step.detail.contains("doctor --json runs")));
    assert_eq!(bench.runner.count_from("doctor-read"), 0);
    assert!(!bench.dir.join("doctor-before.json").exists());
    assert!(!bench.dir.join("doctor-after.json").exists());
    // Every other step ran, the policy reports among them.
    for step in &summary.steps {
        let skipped = ["doctor-before", "doctor-after", "firewall", "service"];
        let expected =
            if skipped.contains(&step.name) { StepResult::Skipped } else { StepResult::Ok };
        assert_eq!(step.result, expected, "{}: {}", step.name, step.detail);
    }
    assert_eq!(bench.runner.count("policy"), 2);
    assert_eq!(
        fs::read_to_string(bench.dir.join("policy-before.json")).unwrap(),
        policy_text("enforcement")
    );
    assert_eq!(
        fs::read_to_string(bench.dir.join("policy-after.json")).unwrap(),
        policy_text("evaluation")
    );
    assert!(step(&summary, "policy-after").duration_s >= POLICY_SETTLE.as_secs_f64());

    // The archive that is hashed, copied and unpacked is the variant's, against its own pin.
    let archive = body_of(&bench, "archive");
    let expected = vm_build::workspace_root().join(VARIANT_ARCHIVE).display().to_string();
    assert!(archive.contains(&quote(&expected)), "{archive}");
    assert!(!archive.contains("WinDivert-2.2.2-A"), "{archive}");
    let detail = &step(&summary, "archive").detail;
    assert!(detail.contains("405023 bytes"), "{detail}");
    assert!(
        detail.contains(&format!(
            "SHA-256 {VARIANT_PIN} as windivert.variants.\"{VARIANT}\".sha256 pins it"
        )),
        "{detail}"
    );
    let payload = body_of(&bench, "payload");
    assert!(payload.contains(&quote(&expected)), "{payload}");
    assert!(payload.contains(&format!("$pin = '{VARIANT_PIN}'")), "{payload}");
    assert!(!payload.contains(PIN), "{payload}");
    // Nothing goes next to badwire.exe: the script has no such copy, and the step says so.
    assert!(!payload.contains("Join-Path $bin"), "{payload}");
    assert_eq!(payload.matches("Copy-Item").count(), 1, "{payload}");
    let detail = &step(&summary, "payload").detail;
    assert!(detail.contains(VARIANT_X64), "{detail}");
    assert!(detail.contains("nothing was copied next to badwire.exe"), "{detail}");

    // `badwire-vmtests` is told that this is a variant run, and gets no doctor to run.
    let launch = tests_launch(&bench);
    assert!(
        launch.contains(&format!(
            "--filter T-DRV-1 --out C:\\badwire-test\\results --probe \
             C:\\badwire-test\\bin\\badwire-probe.exe --vm-id {VM_ID} --windivert {VARIANT_X64} \
             --variant 1>"
        )),
        "{launch}"
    );
    assert!(!launch.contains("--badwire"), "{launch}");
    assert!(!launch.contains("--suite"), "{launch}");

    // The verdict is what the test reported, with nothing of doctor folded into it.
    let test = t_drv_1(&summary);
    assert_eq!(test.result, TestResult::Passed);
    assert_eq!(test.message.as_deref(), Some(VARIANT_PASSED));
    assert_eq!(test.artefacts, ["vm/T-DRV-1/evidence.json"]);
    assert_eq!(test.duration_s, 2.5);

    // The run says what it is: in the warnings, and under a key of its own.
    assert_eq!(summary.warnings, [VARIANT_WARNING]);
    assert_eq!(summary.variant.as_deref(), Some(VARIANT));
    assert_eq!(summary.filter.as_deref(), Some("T-DRV-1"));
    assert_eq!(summary.suite, None);

    // Everything else of a driver run: the VM ends restored and started.
    assert_eq!(bench.runner.count("restore"), 2);
    assert_eq!(bench.runner.count("start"), 2);
    assert_eq!(bench.runner.names().last(), Some(&"start"));

    let latest = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    let text = fs::read_to_string(bench.dir.join("summary.json")).unwrap();
    let written: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(written["schema_version"], 1);
    assert_eq!(written["variant"], VARIANT);
    assert_eq!(written["warnings"], json!([VARIANT_WARNING]));
    assert_eq!(written["result"], "passed");
    assert!(
        text.starts_with(
            "{\n  \"schema_version\": 1,\n  \"suite\": null,\n  \"filter\": \"T-DRV-1\",\n  \
             \"variant\": \"WinDivert-2.2.1-A\",\n  \"started_at\""
        ),
        "{text}"
    );
    for name in ["policy-before.json", "policy-after.json", "vm/results.json"] {
        assert!(summary.artefacts.contains(&String::from(name)), "{name}: {:?}", summary.artefacts);
    }
    assert!(!summary.artefacts.iter().any(|file| file.starts_with("doctor")));
    // junit.xml holds no message for a test that passed, so the case's name says what it is.
    let junit = fs::read_to_string(bench.dir.join("junit.xml")).unwrap();
    assert!(
        junit.contains(
            "<testcase classname=\"badwire.vm\" name=\"T-DRV-1 (variant WinDivert-2.2.1-A)\" \
             time=\"2.500\">\n      <system-out>vm/T-DRV-1/evidence.json</system-out>"
        ),
        "{junit}"
    );
    assert!(!junit.contains("name=\"T-DRV-1\""), "{junit}");
    assert_eq!(junit.matches("<testcase ").count(), 1, "{junit}");
    assert!(junit.contains("<testsuite name=\"filter\" tests=\"1\" failures=\"0\" errors=\"0\""));
    // summary.json keeps the catalog ID.
    assert_eq!(written["tests"][0]["id"], "T-DRV-1");
    // The screen names the variant in its first line and prints the warning.
    let screen = render(&summary, &bench.dir, &latest);
    assert!(
        screen.starts_with("vm-test: suite none, filter T-DRV-1, variant WinDivert-2.2.1-A, VM "),
        "{screen}"
    );
    assert!(screen.contains(&format!("  warning: {VARIANT_WARNING}\n")), "{screen}");
    assert!(screen.contains("  skipped  doctor-before not run: this is a variant run"), "{screen}");
}

#[test]
fn a_normal_run_of_t_drv_1_has_no_variant_and_runs_doctor() {
    let bench = driver_bench();
    let mut summary = run_t_drv_1(&bench);
    assert!(summary.passed(), "{summary:#?}");
    assert_eq!(summary.variant, None);
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    for name in ["doctor-before", "doctor-after"] {
        assert_eq!(step(&summary, name).result, StepResult::Ok, "{name}");
    }
    assert!(
        step(&summary, "service").detail.ends_with(
            "which is not built yet; badwire doctor --json runs in the doctor steps of a run with \
             a driver test"
        ),
        "{}",
        step(&summary, "service").detail
    );
    assert_eq!(doctor_launches(&bench).len(), 2);
    let launch = tests_launch(&bench);
    assert!(
        launch.contains(&format!("--vm-id {VM_ID} --windivert {X64} --badwire {BADWIRE} 1>")),
        "{launch}"
    );
    assert!(!launch.contains("--variant"), "{launch}");
    // The shipped archive, and the copy next to badwire.exe that doctor needs.
    assert!(body_of(&bench, "archive").contains("WinDivert-2.2.2-A.zip"));
    let payload = body_of(&bench, "payload");
    assert!(payload.contains(&format!("$pin = '{PIN}'")), "{payload}");
    assert!(payload.contains("-Destination (Join-Path $bin $file)"), "{payload}");
    // A table of variants in xtask.toml changes nothing of a run without --variant.
    let with_table = driver_bench();
    let plan = Plan { variant: None, ..variant_plan(VARIANT) };
    collects(&with_table, guest_document(json!(true), &[("T-DRV-1", "passed")]));
    let other = run(
        &with_table.runner,
        &with_table.host,
        &variant_config(),
        &plan,
        &with_table.dir,
        false,
        None,
    );
    assert_eq!(other.steps, summary.steps);
    assert_eq!(other.tests, summary.tests);
    assert_eq!(with_table.runner.names(), bench.runner.names());
    assert_eq!(body_of(&with_table, "payload"), payload);

    let latest = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    let text = fs::read_to_string(bench.dir.join("summary.json")).unwrap();
    let written: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(written["variant"], Value::Null);
    assert!(written.as_object().unwrap().contains_key("variant"));
    // junit.xml of a run without --variant is, to the byte, what it was: the tests as they
    // are, under the catalog ID.
    let junit = fs::read_to_string(bench.dir.join("junit.xml")).unwrap();
    assert_eq!(junit, report::junit("filter", &summary.tests));
    assert!(junit.contains("<testcase classname=\"badwire.vm\" name=\"T-DRV-1\" time="), "{junit}");
    assert!(!junit.contains("variant"), "{junit}");
    assert_eq!(crate::vm_test::junit_cases(&summary), summary.tests);
    // And no evidence was asked for: this bench's guest wrote none.
    assert!(!bench.dir.join("vm").join("T-DRV-1").join("evidence.json").exists());
    let screen = render(&summary, &bench.dir, &latest);
    assert!(screen.starts_with("vm-test: suite none, filter T-DRV-1, VM "), "{screen}");
    assert!(!screen.contains(", variant "), "{screen}");
    assert!(!screen.contains("variant run"), "{screen}");
}

#[test]
fn a_variant_that_windows_refuses_fails_the_test_and_the_run_and_the_vm_is_restored() {
    let message = "variant run of WinDivert 2.2.1-A x64: WinDivertOpen failed with the Windows \
        error 1275";
    let bench = variant_bench();
    variant_collects(
        &bench,
        variant_results("failed", message),
        Some(variant_evidence_file(json!(VARIANT_RELEASE))),
    );
    bench.runner.json("poll", json!({ "alive": false, "exit_code": "1 \r\n" }));
    let summary = run_variant(&bench);
    assert!(!summary.passed());
    // The run failed through its test alone: no step did, and no reason besides.
    assert_eq!(summary.reason, None);
    assert!(summary.steps.iter().all(|step| step.result != StepResult::Failed), "{summary:#?}");
    let test = t_drv_1(&summary);
    assert_eq!(test.result, TestResult::Failed);
    // The message is the test's own: nothing says a doctor report was missing.
    assert_eq!(test.message.as_deref(), Some(message));
    assert_eq!(step(&summary, "doctor-after").result, StepResult::Skipped);
    assert_eq!(step(&summary, "policy-after").result, StepResult::Ok);
    assert_eq!(bench.runner.count_from("doctor-launch"), 0);
    assert_eq!(bench.runner.count("restore"), 2);
    assert_eq!(summary.steps.last().map(|step| step.name), Some("final-start"));
    assert_eq!(summary.warnings, [VARIANT_WARNING]);
    assert_eq!(summary.variant.as_deref(), Some(VARIANT));
}

#[test]
fn a_variant_run_that_stops_early_says_so_and_not_that_doctor_did_not_run() {
    // The payload could not be copied: no test ran.
    let bench = variant_bench();
    bench.runner.set("payload", vec![Answer::Throw("There is not enough space.")]);
    let summary = run_variant(&bench);
    assert!(!summary.passed());
    let test = t_drv_1(&summary);
    assert_eq!(test.result, TestResult::Error);
    assert_eq!(
        test.message.as_deref(),
        Some(
            "variant run of WinDivert-2.2.1-A: not run: copying the WinDivert archive failed: \
             There is not enough space."
        )
    );
    assert!(test.artefacts.is_empty(), "{:?}", test.artefacts);
    assert_eq!(bench.runner.count("launch"), 0);
    assert_eq!(bench.runner.count("restore"), 2);
    assert_eq!(summary.warnings, [VARIANT_WARNING]);

    // The tests ran and left no results: an error of the test, with nothing of doctor in it.
    let bench = variant_bench();
    bench.runner.files.borrow_mut().clear();
    let summary = run_variant(&bench);
    let test = t_drv_1(&summary);
    assert_eq!(test.result, TestResult::Error);
    let message = test.message.as_deref().unwrap();
    assert!(
        message.starts_with("variant run of WinDivert-2.2.1-A: no vm/results.json"),
        "{message}"
    );
    assert!(!message.contains("doctor"), "{message}");

    // The guest placed files next to badwire.exe although nothing asked it to: not the payload
    // of a variant run.
    let bench = variant_bench();
    let mut report = variant_payload();
    report["placed"] = json!(["WinDivert.dll", "WinDivert64.sys"]);
    bench.runner.json("payload", report);
    let summary = run_variant(&bench);
    assert_eq!(step(&summary, "payload").result, StepResult::Failed);
    let reason = summary.reason.as_deref().unwrap();
    assert!(
        reason.contains("the VM put WinDivert.dll, WinDivert64.sys next to badwire.exe"),
        "{reason}"
    );
    assert_eq!(bench.runner.count("launch"), 0);
    assert_eq!(bench.runner.count("restore"), 2);
}

#[test]
fn a_variant_payload_places_nothing_and_a_normal_one_places_both_files() {
    let report = |placed: &[&str]| PayloadReport {
        host_sha256: String::from(VARIANT_PIN),
        guest_sha256: VARIANT_PIN.to_uppercase(),
        unpacked: true,
        x64: vec![String::from(VARIANT_X64)],
        placed: placed.iter().map(|file| (*file).to_owned()).collect(),
    };
    assert_eq!(payload_folder(&report(&[]), VARIANT_PIN, false).as_deref(), Ok(VARIANT_X64));
    let error = payload_folder(&report(&["WinDivert64.sys"]), VARIANT_PIN, false).unwrap_err();
    assert!(error.starts_with("the VM put WinDivert64.sys next to badwire.exe"), "{error}");
    assert!(
        !payload_folder(&report(&["x\u{1b}[2J"]), VARIANT_PIN, false)
            .unwrap_err()
            .contains('\u{1b}')
    );
    // A normal run is as before: both files, or the step fails.
    assert!(payload_folder(&report(&[]), VARIANT_PIN, true).is_err());
    let both = report(&["WinDivert.dll", "WinDivert64.sys"]);
    assert_eq!(payload_folder(&both, VARIANT_PIN, true).as_deref(), Ok(VARIANT_X64));
    // The pin is the variant's own: the shipped archive's hash does not pass for it.
    assert!(payload_folder(&report(&[]), PIN, false).is_err());
    // The folder of each of the five archives is a plain path under the payload folder.
    for name in [
        "WinDivert-2.2.2-A",
        "WinDivert-2.2.1-A",
        "WinDivert-2.2.0-A",
        "WinDivert-2.2.0-B",
        "WinDivert-2.2.0-C",
    ] {
        let folder = format!("C:\\badwire-test\\windivert\\unpacked\\{name}\\x64");
        let report = PayloadReport { x64: vec![folder.clone()], ..report(&[]) };
        assert_eq!(payload_folder(&report, VARIANT_PIN, false), Ok(folder));
    }
}

#[test]
fn a_variant_that_xtask_toml_does_not_name_is_refused_before_the_vm_is_touched() {
    let config = variant_config();
    assert_eq!(
        variant_of(&config, VARIANT).map(|variant| variant.sha256.as_str()),
        Ok(VARIANT_PIN)
    );
    let known = "xtask.toml names these: WinDivert-2.2.0-B, WinDivert-2.2.1-A";
    for unknown in ["WinDivert-9.9.9-Z", "windivert-2.2.1-a", "WinDivert-2.2.1-A.zip", ""] {
        let error = variant_of(&config, unknown).unwrap_err();
        assert!(
            error.starts_with(&format!(
                "--variant {unknown}: xtask.toml has no [windivert.variants.\"{unknown}\"] table"
            )),
            "{error}"
        );
        assert!(error.contains(known), "{error}");
    }
    // The release badwire ships is no variant, and the message says how it is run.
    let error = variant_of(&config, "WinDivert-2.2.2-A").unwrap_err();
    assert!(error.contains(known), "{error}");
    assert!(
        error.ends_with(
            "WinDivert-2.2.2-A is the archive of [windivert], the release badwire ships: run \
             T-DRV-1 with it without --variant"
        ),
        "{error}"
    );
    // A file without variants, and one without a [windivert] table.
    let error = variant_of(&driver_config(), VARIANT).unwrap_err();
    assert!(error.contains("xtask.toml names no variant"), "{error}");
    let error = variant_of(&super::config(), VARIANT).unwrap_err();
    assert!(error.contains("xtask.toml has no [windivert] table"), "{error}");

    // A run with such a plan stops at the archive step, as for an archive that is missing:
    // nothing is hashed, built or restored.
    for (config, expected) in [
        (variant_config(), "xtask.toml has no [windivert.variants.\"WinDivert-9.9.9-Z\"] table"),
        (driver_config(), "xtask.toml names no variant"),
        (super::config(), "xtask.toml has no [windivert] table"),
    ] {
        let bench = variant_bench();
        let plan = variant_plan("WinDivert-9.9.9-Z");
        let summary = run(&bench.runner, &bench.host, &config, &plan, &bench.dir, false, None);
        assert!(!summary.passed());
        let reason = summary.reason.as_deref().unwrap();
        assert!(reason.contains(expected), "{reason}");
        assert!(reason.ends_with("nothing was changed"), "{reason}");
        assert_eq!(names(&summary), ["check", "archive"]);
        for name in bench.runner.names() {
            assert!(CHECK_SCRIPTS.contains(&name), "{name} ran");
        }
        assert!(!bench.host.built.get());
        assert_eq!(t_drv_1(&summary).result, TestResult::Error);
        assert_eq!(summary.variant.as_deref(), Some("WinDivert-9.9.9-Z"));
    }
}

#[test]
fn a_variant_archive_that_is_missing_or_changed_is_refused_before_the_vm_is_touched() {
    let refused = |bench: &Bench, summary: &Summary| {
        assert!(!summary.passed());
        let reason = summary.reason.clone().unwrap();
        assert!(reason.ends_with("nothing was changed"), "{reason}");
        for name in bench.runner.names() {
            assert!(CHECK_SCRIPTS.contains(&name) || name == "archive", "{name} ran");
        }
        assert!(!bench.host.built.get(), "nothing is built without the archive");
        assert_eq!(names(summary), ["check", "archive"]);
        assert_eq!(step(summary, "archive").result, StepResult::Failed);
        assert_eq!(t_drv_1(summary).result, TestResult::Error);
        let message = t_drv_1(summary).message.as_deref().unwrap();
        assert!(message.starts_with("variant run of WinDivert-2.2.1-A: not run: "), "{message}");
        reason
    };
    let place = vm_build::workspace_root().join(VARIANT_ARCHIVE).display().to_string();

    let bench = variant_bench();
    bench.runner.json("archive", json!({ "exists": false, "sha256": "", "length": 0 }));
    let summary = run_variant(&bench);
    let reason = refused(&bench, &summary);
    assert!(
        reason.starts_with(
            "the WinDivert archive is missing: download WinDivert-2.2.1-A.zip (the official \
             release archive of that name, from https://github.com/basil00/WinDivert/releases)"
        ),
        "{reason}"
    );
    assert!(reason.contains(&format!("put it at {place} without unpacking it")), "{reason}");
    assert!(
        reason.contains(&format!(
            "its SHA-256 must be {VARIANT_PIN}, the value of \
             windivert.variants.\"WinDivert-2.2.1-A\".sha256 in xtask.toml"
        )),
        "{reason}"
    );
    // Nothing points at the shipped release.
    assert!(!reason.contains("2.2.2"), "{reason}");
    assert!(!reason.contains(PIN), "{reason}");

    // The shipped archive under the variant's name is another file: its hash is not the pin.
    let bench = variant_bench();
    bench.runner.json("archive", json!({ "exists": true, "sha256": PIN, "length": 405_137 }));
    let summary = run_variant(&bench);
    let reason = refused(&bench, &summary);
    assert!(reason.contains(&format!("(405137 bytes) has the SHA-256 {PIN}, not the pinned one")));
    assert!(reason.contains(VARIANT_PIN), "{reason}");

    let bench = variant_bench();
    bench.runner.set("archive", vec![Answer::Throw("Access is denied.")]);
    let summary = run_variant(&bench);
    let reason = refused(&bench, &summary);
    assert!(reason.contains("could not be read: Access is denied."), "{reason}");
}

#[test]
fn a_variant_run_is_a_run_of_t_drv_1_alone() {
    let select = |suite, filter| catalog::select(suite, filter).unwrap();
    assert_eq!(variant_problem(None, &select(None, Some("T-DRV-1"))), None);
    assert_eq!(variant_problem(None, &select(None, Some("t-drv-1"))), None);
    let cases: [(Option<Suite>, Option<&str>); 5] = [
        (Some(Suite::Full), Some("T-DRV-1")),
        (Some(Suite::Full), None),
        (Some(Suite::Smoke), None),
        (None, Some("T-SMOKE-1")),
        (None, Some("T-DRV")),
    ];
    for (suite, filter) in cases {
        let problem = variant_problem(suite, &select(suite, filter)).unwrap();
        assert!(
            problem.starts_with(
                "--variant is for a run of T-DRV-1 alone (--filter T-DRV-1, without --suite); "
            ),
            "{suite:?} {filter:?}: {problem}"
        );
    }
    // With a suite the run is refused even when the selection is the one test.
    let problem = variant_problem(Some(Suite::Full), &select(Some(Suite::Full), Some("T-DRV-1")));
    assert_eq!(
        problem.as_deref(),
        Some(
            "--variant is for a run of T-DRV-1 alone (--filter T-DRV-1, without --suite); this \
             run has --suite full"
        )
    );
    let problem = variant_problem(None, &select(None, Some("T-SMOKE-1"))).unwrap();
    assert!(problem.ends_with("this run selects T-SMOKE-1"), "{problem}");
}

#[test]
fn a_stale_latest_is_still_the_first_warning_of_a_variant_run() {
    let bench = variant_bench();
    let plan = variant_plan(VARIANT);
    let stale = "latest is STALE: it could not be removed";
    let summary =
        run(&bench.runner, &bench.host, &variant_config(), &plan, &bench.dir, false, Some(stale));
    assert_eq!(summary.warnings, [stale, VARIANT_WARNING]);
}

#[test]
fn a_variant_name_stands_for_one_release_name() {
    assert_eq!(variant_release(VARIANT), VARIANT_RELEASE);
    assert_eq!(variant_release("WinDivert-2.2.0-A"), "WinDivert 2.2.0-A x64");
    assert_eq!(variant_release("WinDivert-2.2.0-B"), "WinDivert 2.2.0-B x64");
    assert_eq!(variant_release("WinDivert-2.2.0-C"), "WinDivert 2.2.0-C x64");
    // Only the first hyphen is a space.
    assert_eq!(variant_release("a-b-c"), "a b-c x64");
    assert_eq!(variant_release("plain"), "plain x64");
}

#[test]
fn the_evidence_of_a_variant_run_is_read_for_the_release_and_the_mode() {
    let read = |text: &str| variant_evidence(text);
    assert_eq!(
        read(&variant_evidence_file(json!(VARIANT_RELEASE))),
        Ok(VariantEvidence { variant: true, release: Some(String::from(VARIANT_RELEASE)) })
    );
    assert_eq!(
        read(&variant_evidence_file(Value::Null)),
        Ok(VariantEvidence { variant: true, release: None })
    );
    // A byte order mark is skipped, as for the results.
    let with_mark = format!("\u{feff}{}", variant_evidence_file(json!(VARIANT_RELEASE)));
    assert_eq!(read(&with_mark).map(|evidence| evidence.variant), Ok(true));
    // `variant` must be the boolean true; anything else is not a variant run.
    for other in [json!(false), json!("true"), json!(1), Value::Null] {
        let text = json!({ "variant": other, "verification": { "release": VARIANT_RELEASE } });
        assert_eq!(read(&text.to_string()).map(|evidence| evidence.variant), Ok(false));
    }
    assert_eq!(read("{}"), Ok(VariantEvidence { variant: false, release: None }));
    // A release that is not a string names none.
    let text = json!({ "variant": true, "verification": { "release": 7 } }).to_string();
    assert_eq!(read(&text), Ok(VariantEvidence { variant: true, release: None }));
    assert!(read("").unwrap_err().starts_with("it is malformed: "));
    assert!(read("{ \"variant\": true").unwrap_err().starts_with("it is malformed: "));
    assert_eq!(read("[true]"), Err(String::from("it is not a JSON object")));
}

#[test]
fn a_variant_run_passes_only_when_the_test_verified_the_release_that_was_asked_for() {
    // The release the name stands for: the verdict is the test's own, untouched.
    let bench = variant_bench();
    let summary = run_variant(&bench);
    assert!(summary.passed(), "{summary:#?}");
    assert_eq!(t_drv_1(&summary).message.as_deref(), Some(VARIANT_PASSED));

    // Another release, as an archive under another's name or a swapped pin would give: an
    // error that names both, although the test itself passed.
    let said = "variant run of WinDivert 2.2.0-A x64: loaded and unloaded";
    let bench = variant_bench();
    variant_collects(
        &bench,
        variant_results("passed", said),
        Some(variant_evidence_file(json!("WinDivert 2.2.0-A x64"))),
    );
    let mut summary = run_variant(&bench);
    assert!(!summary.passed());
    let test = t_drv_1(&summary);
    assert_eq!(test.result, TestResult::Error);
    assert_eq!(
        test.message.as_deref(),
        Some(
            "variant run of WinDivert-2.2.1-A: the test verified the files as WinDivert 2.2.0-A \
             x64, not as WinDivert 2.2.1-A x64, the release of the variant WinDivert-2.2.1-A \
             that was asked for (vm/T-DRV-1/evidence.json); badwire-vmtests reported passed: \
             variant run of WinDivert 2.2.0-A x64: loaded and unloaded"
        )
    );
    // Its files and its time stay, the VM is restored, and the summary still names the variant
    // that was asked for.
    assert_eq!(test.artefacts, ["vm/T-DRV-1/evidence.json"]);
    assert_eq!(test.duration_s, 2.5);
    assert_eq!(bench.runner.count("restore"), 2);
    assert_eq!(summary.variant.as_deref(), Some(VARIANT));
    assert_eq!(summary.reason, None);
    // junit.xml shows the error under the variant's name.
    let _ = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    let junit = fs::read_to_string(bench.dir.join("junit.xml")).unwrap();
    assert!(junit.contains("name=\"T-DRV-1 (variant WinDivert-2.2.1-A)\""), "{junit}");
    assert!(junit.contains("<error message=\"variant run of WinDivert-2.2.1-A: the test verified"));
    assert!(!junit.contains("name=\"harness\""), "{junit}");

    // Another release is an error also when the test failed: the failure is not this
    // variant's.
    let bench = variant_bench();
    variant_collects(
        &bench,
        variant_results("failed", "variant run of WinDivert 2.2.0-A x64: the open failed"),
        Some(variant_evidence_file(json!("WinDivert 2.2.0-A x64"))),
    );
    bench.runner.json("poll", json!({ "alive": false, "exit_code": "1 \r\n" }));
    let summary = run_variant(&bench);
    let test = t_drv_1(&summary);
    assert_eq!(test.result, TestResult::Error);
    let message = test.message.as_deref().unwrap();
    assert!(message.contains("not as WinDivert 2.2.1-A x64"), "{message}");
    assert!(message.ends_with(
        "badwire-vmtests reported failed: variant run of WinDivert 2.2.0-A x64: the open failed"
    ));

    // The shipped release under a variant's name is another release too.
    let bench = variant_bench();
    variant_collects(
        &bench,
        variant_results("passed", "variant run of WinDivert 2.2.2-A x64: loaded"),
        Some(variant_evidence_file(json!("WinDivert 2.2.2-A x64"))),
    );
    let summary = run_variant(&bench);
    assert_eq!(t_drv_1(&summary).result, TestResult::Error);
    assert!(!summary.passed());

    // What the guest names never reaches the terminal with control characters in it.
    let bench = variant_bench();
    variant_collects(
        &bench,
        variant_results("passed", VARIANT_PASSED),
        Some(variant_evidence_file(json!("x\u{1b}[2J"))),
    );
    let summary = run_variant(&bench);
    let message = t_drv_1(&summary).message.clone().unwrap();
    assert!(message.contains("verified the files as x [2J, not as"), "{message}");

    // Nor at any length: the evidence may be large, and the message goes into summary.json.
    let bench = variant_bench();
    variant_collects(
        &bench,
        variant_results("passed", VARIANT_PASSED),
        Some(variant_evidence_file(json!("y".repeat(5000)))),
    );
    let summary = run_variant(&bench);
    let message = t_drv_1(&summary).message.clone().unwrap();
    let shown = format!("verified the files as {}..., not as", "y".repeat(77));
    assert!(message.contains(&shown), "{message}");
}

#[test]
fn evidence_of_a_variant_run_that_is_too_large_or_no_text_is_an_error() {
    let limit = 16 * 1024 * 1024;
    let cases: [(Vec<u8>, String); 2] = [
        (vec![b' '; limit + 1], format!("(it is {} bytes, more than {limit})", limit + 1)),
        (vec![b'{', 0xff, b'}'], String::from("UTF-8")),
    ];
    for (evidence, expected) in cases {
        let bench = variant_bench();
        variant_collects(&bench, variant_results("passed", VARIANT_PASSED), None);
        let path = bench.dir.join("vm").join("T-DRV-1").join("evidence.json");
        bench.runner.writes_bytes("collect", path, evidence);
        let summary = run_variant(&bench);
        assert!(!summary.passed(), "{expected}");
        let test = t_drv_1(&summary);
        assert_eq!(test.result, TestResult::Error, "{expected}");
        let message = test.message.as_deref().unwrap();
        assert!(
            message.contains("vm/T-DRV-1/evidence.json could not be read ("),
            "{expected}: {message}"
        );
        assert!(message.contains(&expected), "{expected}: {message}");
    }
}

#[test]
fn a_variant_run_that_passed_without_evidence_of_its_release_is_an_error() {
    type Case = (Option<String>, &'static str);
    let cases: [Case; 6] = [
        (None, "vm/T-DRV-1/evidence.json could not be read (there is no such file)"),
        (
            Some(String::from("{ \"variant\": true,")),
            "vm/T-DRV-1/evidence.json could not be read (it is malformed: ",
        ),
        (
            Some(String::from("\"WinDivert 2.2.1-A x64\"")),
            "vm/T-DRV-1/evidence.json could not be read (it is not a JSON object)",
        ),
        (
            Some(variant_evidence_file(Value::Null)),
            "the test reports passed, but vm/T-DRV-1/evidence.json names no verified release",
        ),
        (
            Some(json!({ "variant": true }).to_string()),
            "the test reports passed, but vm/T-DRV-1/evidence.json names no verified release",
        ),
        (
            // The evidence of a run that was not a variant run, whatever release it names.
            Some(
                json!({ "variant": false, "verification": { "release": VARIANT_RELEASE } })
                    .to_string(),
            ),
            "vm/T-DRV-1/evidence.json does not say that the test ran as a variant run",
        ),
    ];
    for (evidence, expected) in cases {
        let bench = variant_bench();
        variant_collects(&bench, variant_results("passed", VARIANT_PASSED), evidence);
        let summary = run_variant(&bench);
        assert!(!summary.passed(), "{expected}");
        let test = t_drv_1(&summary);
        assert_eq!(test.result, TestResult::Error, "{expected}");
        let message = test.message.as_deref().unwrap();
        assert!(message.starts_with("variant run of WinDivert-2.2.1-A: "), "{message}");
        assert!(message.contains(expected), "{expected}: {message}");
        // Both names are in it: the variant that was asked for and the release it stands for.
        assert!(
            message.contains("WinDivert 2.2.1-A x64, the release of the variant WinDivert-2.2.1-A"),
            "{message}"
        );
        assert!(
            message.ends_with(&format!("; badwire-vmtests reported passed: {VARIANT_PASSED}")),
            "{message}"
        );
        assert_eq!(bench.runner.count("restore"), 2, "{expected}");
    }
}

#[test]
fn a_variant_run_that_did_not_pass_keeps_its_result_when_it_verified_nothing() {
    // The files verified as no known release: the test failed, and its evidence names none.
    let failed = "variant run of no verified release: the files are not those of a pinned release";
    type Case = (&'static str, Option<String>);
    let cases: [Case; 4] = [
        ("failed", Some(variant_evidence_file(Value::Null))),
        // The test died before it wrote its evidence, or the evidence did not come back.
        ("failed", None),
        ("error", None),
        ("error", Some(String::from("{ cut off"))),
    ];
    for (result, evidence) in cases {
        let bench = variant_bench();
        variant_collects(&bench, variant_results(result, failed), evidence.clone());
        bench.runner.json("poll", json!({ "alive": false, "exit_code": "1 \r\n" }));
        let summary = run_variant(&bench);
        assert!(!summary.passed());
        let test = t_drv_1(&summary);
        assert_eq!(test.result.name(), result, "{evidence:?}");
        assert_eq!(test.message.as_deref(), Some(failed), "{evidence:?}");
    }
    // Evidence that says the run was no variant run is an error whatever the test reported.
    let bench = variant_bench();
    variant_collects(
        &bench,
        variant_results("failed", "the pinned WinDivert files did not verify"),
        Some(json!({ "variant": false, "verification": { "release": null } }).to_string()),
    );
    bench.runner.json("poll", json!({ "alive": false, "exit_code": "1 \r\n" }));
    let summary = run_variant(&bench);
    let test = t_drv_1(&summary);
    assert_eq!(test.result, TestResult::Error);
    let message = test.message.as_deref().unwrap();
    assert!(
        message.starts_with(
            "variant run of WinDivert-2.2.1-A: vm/T-DRV-1/evidence.json does not say that the \
             test ran as a variant run"
        ),
        "{message}"
    );
}

#[test]
fn every_message_the_harness_writes_for_a_variant_run_says_that_it_is_one() {
    let prefix = "variant run of WinDivert-2.2.1-A: ";
    let message_of = |bench: &Bench| {
        let summary = run_variant(bench);
        let test = t_drv_1(&summary).clone();
        assert_eq!(test.result, TestResult::Error, "{:?}", test.message);
        test.message.unwrap()
    };

    // The run stopped before the tests: at the archive, and at a guest step.
    let bench = variant_bench();
    bench.runner.json("archive", json!({ "exists": false, "sha256": "", "length": 0 }));
    let message = message_of(&bench);
    assert!(message.starts_with(&format!("{prefix}not run: the WinDivert archive is missing")));
    let bench = variant_bench();
    bench.runner.set("payload", vec![Answer::Throw("There is not enough space.")]);
    assert!(message_of(&bench).starts_with(&format!("{prefix}not run: copying the WinDivert")));

    // The tests ran past their time limit and were stopped.
    let bench = variant_bench();
    bench.runner.files.borrow_mut().clear();
    bench.runner.json("poll", json!({ "alive": true, "exit_code": null }));
    let message = message_of(&bench);
    assert!(message.starts_with(prefix), "{message}");
    assert_eq!(message, format!("{prefix}no vm/results.json (badwire-vmtests did not finish)"));

    // No results came back; results that are malformed; results without the test; a test
    // reported as skipped; files outside the results folder.
    let bench = variant_bench();
    bench.runner.files.borrow_mut().clear();
    assert!(message_of(&bench).starts_with(&format!("{prefix}no vm/results.json")));
    let bench = variant_bench();
    variant_collects(&bench, String::from("{ not json"), None);
    assert!(message_of(&bench).starts_with(&format!("{prefix}vm/results.json is malformed")));
    let bench = variant_bench();
    variant_collects(&bench, guest_document(json!(true), &[]), None);
    assert_eq!(message_of(&bench), format!("{prefix}vm/results.json has no result for it"));
    let bench = variant_bench();
    variant_collects(&bench, variant_results("skipped", "not today"), None);
    assert_eq!(
        message_of(&bench),
        format!("{prefix}badwire-vmtests skipped it although it is implemented: not today")
    );
    let bench = variant_bench();
    let outside = json!({ "schema_version": 1, "suite": null, "filter": "T-DRV-1",
        "elevated": true, "tests": [{ "id": "T-DRV-1", "result": "passed", "duration_s": 1.0,
            "message": VARIANT_PASSED, "artefacts": ["..\\..\\x"] }] });
    variant_collects(&bench, outside.to_string(), None);
    assert!(message_of(&bench).starts_with(prefix));

    // A message that says it already is left as it is, and one that is missing gets the words.
    let report = |message: Option<&str>| TestReport {
        id: String::from("T-DRV-1"),
        result: TestResult::Failed,
        duration_s: 1.0,
        message: message.map(str::to_owned),
        artefacts: Vec::new(),
    };
    let mut test = report(Some("variant run of no verified release: no"));
    mark_variant(VARIANT, &mut test);
    assert_eq!(test.message.as_deref(), Some("variant run of no verified release: no"));
    let mut test = report(None);
    mark_variant(VARIANT, &mut test);
    assert_eq!(test.message.as_deref(), Some("variant run of WinDivert-2.2.1-A"));
    let mut test = report(Some("no"));
    mark_variant(VARIANT, &mut test);
    assert_eq!(test.message.as_deref(), Some("variant run of WinDivert-2.2.1-A: no"));

    // A run without --variant gets no such words: its messages are as they were.
    let bench = driver_bench();
    bench.runner.set("payload", vec![Answer::Throw("There is not enough space.")]);
    let summary = run_t_drv_1(&bench);
    assert_eq!(
        t_drv_1(&summary).message.as_deref(),
        Some("not run: copying the WinDivert archive failed: There is not enough space.")
    );
}
