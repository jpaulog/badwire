// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs whose selected tests include one that loads a driver: the WinDivert archive, the policy
//! reports and the restore at the end. Like the rest of these tests, they use the fake runner
//! and the fake host: no archive is read, nothing is unpacked and no VM is touched.

use badwire_vmtests::catalog::Selection;

use super::*;
use crate::config::WindivertConfig;

const PIN: &str = "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15";
const X64: &str = "C:\\badwire-test\\windivert\\unpacked\\WinDivert-2.2.2-A\\x64";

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
        selection: Selection { run: vec![&DRIVER_TEST], not_implemented: Vec::new() },
    }
}

fn driver_config() -> Config {
    let mut config = config();
    config.windivert = Some(WindivertConfig {
        archive: PathBuf::from("spikes/driver-probe/variants/WinDivert-2.2.2-A.zip"),
        sha256: String::from(PIN),
    });
    config
}

fn payload() -> Value {
    json!({ "host_sha256": PIN.to_uppercase(), "guest_sha256": PIN.to_uppercase(),
        "unpacked": true, "x64": [X64] })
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
            "policy-before",
            "run",
            "policy-after",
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
    // The tests get the unpacked folder the guest reported.
    let launch = body_of(&bench, "launch");
    assert!(launch.contains(&format!("--vm-id {VM_ID} --windivert {X64} 1>")), "{launch}");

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
    for name in ["policy-before.json", "policy-after.json", "vm/results.json"] {
        assert!(summary.artefacts.contains(&String::from(name)), "{name}: {:?}", summary.artefacts);
    }
    let written: Value =
        serde_json::from_str(&fs::read_to_string(bench.dir.join("summary.json")).unwrap()).unwrap();
    let last = written["steps"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["name"], "final-start");
    assert_eq!(last["result"], "ok");
}

/// The full suite as the catalog holds it: T-SMOKE-1, T-DRV-1 and the tests not built yet.
fn full_plan() -> Plan {
    Plan {
        suite: Some(Suite::Full),
        filter: None,
        selection: catalog::select(Some(Suite::Full), None).unwrap(),
    }
}

#[test]
fn the_full_suite_is_a_driver_run_and_reports_the_tests_not_built_as_skipped() {
    // The catalog's own first driver test, as far as the harness goes: the fake guest answers
    // for it, and nothing is loaded anywhere.
    let plan = full_plan();
    assert!(plan.loads_driver());
    assert_eq!(
        plan.selection.run.iter().map(|entry| entry.id).collect::<Vec<_>>(),
        ["T-SMOKE-1", "T-DRV-1"]
    );
    let bench = driver_bench();
    collects(
        &bench,
        guest_document(json!(true), &[("T-SMOKE-1", "passed"), ("T-DRV-1", "passed")]),
    );
    let summary = run(&bench.runner, &bench.host, &driver_config(), &plan, &bench.dir, false, None);
    assert!(summary.passed(), "{:?}", summary.reason);
    assert_eq!(summary.tests.len(), catalog::CATALOG.len() - 1);
    assert_eq!(
        (summary.tests[0].id.as_str(), summary.tests[0].result),
        ("T-SMOKE-1", TestResult::Passed)
    );
    assert_eq!(
        (summary.tests[1].id.as_str(), summary.tests[1].result),
        ("T-DRV-1", TestResult::Passed)
    );
    assert!(summary.tests[2..].iter().all(|test| test.result == TestResult::Skipped));
    let launch = body_of(&bench, "launch");
    assert!(launch.contains("--suite full --out C:\\badwire-test\\results"), "{launch}");
    assert!(launch.contains(&format!("--vm-id {VM_ID} --windivert {X64} 1>")), "{launch}");
    for name in
        ["archive", "payload", "policy-before", "policy-after", "final-restore", "final-start"]
    {
        assert_eq!(step(&summary, name).result, StepResult::Ok, "{name}");
    }

    // The same test alone, by its ID.
    let plan = Plan {
        suite: None,
        filter: Some(String::from("T-DRV-1")),
        selection: catalog::select(None, Some("T-DRV-1")).unwrap(),
    };
    assert!(plan.loads_driver());
    let bench = driver_bench();
    collects(&bench, guest_document(json!(true), &[("T-DRV-1", "passed")]));
    let summary = run(&bench.runner, &bench.host, &driver_config(), &plan, &bench.dir, false, None);
    assert!(summary.passed(), "{:?}", summary.reason);
    assert_eq!(summary.tests.len(), 1);
    let launch = body_of(&bench, "launch");
    assert!(launch.contains("--filter T-DRV-1 --out"), "{launch}");
    assert!(launch.contains(&format!("--windivert {X64} 1>")), "{launch}");
    assert_eq!(bench.runner.count("restore"), 2);
}

#[test]
fn a_failure_reported_for_a_test_that_is_not_built_fails_the_run() {
    // The guest reports a failure for T-DRV-2, which the host reports as skipped: it is no
    // verdict, and it must still fail the run.
    let bench = driver_bench();
    collects(
        &bench,
        guest_document(
            json!(true),
            &[("T-SMOKE-1", "passed"), ("T-DRV-1", "passed"), ("T-DRV-2", "failed")],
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
        reason.contains("T-DRV-2 failed (not implemented yet, so reported skipped)"),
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
        selection: catalog::select(suite, filter).unwrap(),
    };
    let minutes = |minutes: u64| Duration::from_secs(minutes * 60);
    // The smoke suite keeps its 15 minutes: its one test has 15, and the suite caps the sum.
    assert_eq!(tests_timeout(&plan(Some(Suite::Smoke), None)), minutes(15));
    // T-DRV-1 alone: its 6 minutes and the minute for badwire-vmtests itself, not the 4 hours
    // a run with only --filter had.
    assert_eq!(tests_timeout(&plan(None, Some("T-DRV-1"))), minutes(6 + 1));
    assert_eq!(tests_timeout(&plan(None, Some("T-SMOKE-1"))), minutes(15 + 1));
    // The full suite: the two built tests, not the 4 hours of the suite. Tests that are not
    // built do not run and add nothing.
    assert_eq!(tests_timeout(&plan(Some(Suite::Full), None)), minutes(15 + 6 + 1));
    assert_eq!(tests_timeout(&driver_plan()), minutes(5 + 1));
    // A suite's limit still caps a sum that is longer.
    let mut long = driver_plan();
    long.suite = Some(Suite::Smoke);
    long.selection.run = vec![&DRIVER_TEST; 4];
    assert_eq!(tests_timeout(&long), suite_timeout(Some(Suite::Smoke)));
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
            "the process did not finish within 360 s; 1 of its processes in the VM were stopped"
        ),
        "{reason}"
    );
    assert_eq!(step(&summary, "run").result, StepResult::Failed);
    assert!(step(&summary, "run").duration_s >= 360.0);
    assert!(step(&summary, "run").duration_s < 400.0, "{}", step(&summary, "run").duration_s);
    // The guest still answers: its processes are stopped, the second policy report is taken
    // and the evidence is collected, and then the VM is restored as after every driver run.
    assert_eq!(bench.runner.count("stop"), 1);
    assert_eq!(step(&summary, "policy-after").result, StepResult::Ok);
    assert_eq!(bench.runner.count("collect"), 1);
    assert_eq!(step(&summary, "final-restore").result, StepResult::Ok);
    assert_eq!(bench.runner.count("restore"), 2);
    let test = driver_test(&summary);
    assert_eq!(test.result, TestResult::Error, "{:?}", test.message);
}

#[test]
fn a_run_without_a_driver_test_is_as_before() {
    // Even with a [windivert] table, a run that loads no driver asks for nothing more.
    let bench = driver_bench();
    collects(&bench, guest_results("passed"));
    let plan = Plan {
        suite: Some(Suite::Smoke),
        filter: None,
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
    assert_eq!(bench.runner.count("restore"), 1);
    assert!(!body_of(&bench, "launch").contains("--windivert"));
    assert!(!bench.dir.join("policy-before.json").exists());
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
    let cases: [(Change, &str); 8] = [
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
    };
    assert_eq!(payload_folder(&report(X64), PIN).as_deref(), Ok(X64));
    let lower = X64.to_lowercase();
    assert_eq!(payload_folder(&report(&lower), PIN).as_deref(), Ok(lower.as_str()));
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
        assert!(payload_folder(&report(bad), PIN).is_err(), "{bad:?}");
    }
    // What the guest sends never reaches the terminal with control characters in it.
    let error = payload_folder(&report("C:\\x\u{1b}[2J\\x64"), PIN).unwrap_err();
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
        assert_eq!(bench.runner.count("launch"), 1, "{expected}: the test ran");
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
        ["policy-before", "run", "policy-after", "collect", "final-restore", "final-start"]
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
        ["policy-before", "run", "watchdog", "final-restore", "final-start"]
    );
    assert_eq!(step(&summary, "final-start").detail, "started from Saved; the VM is Running");
    // Nothing is asked of a VM that stopped answering.
    assert_eq!(bench.runner.count("policy"), 1);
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
    let guest = ["direct", "ping", "prepare", "payload", "policy", "launch", "poll", "collect"];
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
