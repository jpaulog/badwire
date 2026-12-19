// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs of T-DRV-2 (`vm-test --filter T-DRV-2`): one round per official WinDivert release, each
//! from its own restore, gated on the Windows Driver Policy being in enforcement mode. As in the
//! rest of these tests, the runner and the host are fakes: no archive is read or unpacked, no
//! policy is read, and no VM is touched.

use badwire_vmtests::drv2::Outcome;

use super::*;

/// The archives of the five official releases, in the order of `KNOWN_RELEASES`.
const NAMES: [&str; 5] = [
    "WinDivert-2.2.2-A",
    "WinDivert-2.2.1-A",
    "WinDivert-2.2.0-A",
    "WinDivert-2.2.0-B",
    "WinDivert-2.2.0-C",
];

/// The release names `badwire-divert` gives them.
const RELEASES: [&str; 5] = [
    "WinDivert 2.2.2-A x64",
    "WinDivert 2.2.1-A x64",
    "WinDivert 2.2.0-A x64",
    "WinDivert 2.2.0-B x64",
    "WinDivert 2.2.0-C x64",
];

/// Their SHA-256 pins, as `xtask.toml` holds them.
const PINS: [&str; 5] = [
    PIN,
    "cf78031e9de3948e65a7d1ef197dbc3c9d4d67c5ac6a220f3b8a1c540b5e5dfd",
    "2a7630aac0914746fbc565ac862fa096e3e54233883ac52d17c83107496b7a7f",
    "9314cc87a362476e71f0818399fea57d05fd75ab33019962ed909cc5919a234c",
    "bb66d1a8fa068c91fd9ec0710288da882464552e211fa8f903c8f0185880f915",
];

/// The fake runner's queues of each round, by the archive's name in the script.
const ARCHIVE_QUEUES: [&str; 5] = ["archive-0", "archive-1", "archive-2", "archive-3", "archive-4"];
const PAYLOAD_QUEUES: [&str; 5] = ["payload-0", "payload-1", "payload-2", "payload-3", "payload-4"];
const COLLECT_QUEUES: [&str; 5] = ["collect-0", "collect-1", "collect-2", "collect-3", "collect-4"];

/// The steps of a round that ran under enforcement, and of one the gate stopped.
const ENFORCING_ROUND: [&str; 10] = [
    "restore",
    "start",
    "wait",
    "clock",
    "policy-before",
    "copy",
    "payload",
    "run",
    "policy-after",
    "collect",
];
const GATED_ROUND: [&str; 5] = ["restore", "start", "wait", "clock", "policy-before"];

/// `xtask.toml` with the shipped archive and the four others.
fn rounds_config() -> Config {
    let mut config = driver_config();
    config.windivert.as_mut().unwrap().variants = NAMES[1..]
        .iter()
        .zip(&PINS[1..])
        .map(|(name, pin)| VariantConfig {
            name: (*name).to_owned(),
            archive: PathBuf::from(format!("spikes/driver-probe/variants/{name}.zip")),
            sha256: (*pin).to_owned(),
        })
        .collect();
    config
}

fn rounds_plan() -> Plan {
    Plan {
        suite: None,
        filter: Some(String::from("T-DRV-2")),
        variant: None,
        selection: catalog::select(None, Some("T-DRV-2")).unwrap(),
    }
}

fn x64(name: &str) -> String {
    format!("C:\\badwire-test\\windivert\\unpacked\\{name}\\x64")
}

/// The folder of the round of `name` in the run folder.
fn round_dir(bench: &Bench, name: &str) -> PathBuf {
    bench.dir.join("T-DRV-2").join(name)
}

/// A policy report in `mode` that lists `events`, the Code Integrity events that name
/// WinDivert.
fn policy_with(mode: &str, events: Value) -> Answer {
    policy_mode(json!(mode), events)
}

/// A policy report whose `driver_policy.mode` is `mode`, whatever its type.
fn policy_mode(mode: Value, events: Value) -> Answer {
    policy_sections(mode, json!({ "status": "ok", "events": events }))
}

/// A policy report whose `driver_policy.mode` is `mode` and whose Code Integrity section is
/// `section`.
fn policy_sections(mode: Value, section: Value) -> Answer {
    Answer::Json(json!(
        json!({ "schema_version": 1, "script": "policy-report.ps1", "incomplete_sections": [],
            "driver_policy": { "status": "ok", "mode": mode },
            "code_integrity_events": section })
        .to_string()
    ))
}

/// A 3077 event that names WinDivert, with the record ID `record`.
fn blocked_event(record: u64) -> Value {
    json!({ "id": 3077, "meaning": "blocked (enforced policy)", "time": "2026-12-14T15:10:00.000Z",
        "record_id": record, "data": { "File Name": "\\Device\\HarddiskVolume3\\x64\\WinDivert64.sys" } })
}

/// `T-DRV-2/evidence.json` of a round for `release` whose open did `open`.
fn evidence(release: &str, mode: &str, open: Value, version: Value, result: &str) -> String {
    json!({ "schema_version": 2, "test": "T-DRV-2", "release_asked": release,
        "enforcement": { "mode": mode }, "variant": false, "complete": true,
        "verification": { "passed": true, "release": release },
        "open": open, "version": version, "result": result })
    .to_string()
}

/// The evidence of a round whose driver loaded and reported 2.2.
fn loaded(release: &str) -> String {
    evidence(
        release,
        "enforcement",
        json!({ "ok": true, "error": null }),
        json!({ "major": 2, "minor": 2 }),
        "passed",
    )
}

/// The evidence of a round whose open Windows refused with `code`.
fn refused(release: &str, code: u32) -> String {
    evidence(
        release,
        "enforcement",
        json!({ "ok": false, "error": { "code": code } }),
        Value::Null,
        "failed",
    )
}

/// `results.json` as `badwire-vmtests --filter T-DRV-2 --release <name>` writes it.
fn round_results(result: &str, message: &str) -> String {
    json!({ "schema_version": 1, "suite": null, "filter": "T-DRV-2", "elevated": true,
        "tests": [{ "id": "T-DRV-2", "result": result, "duration_s": 2.5, "message": message,
            "artefacts": ["T-DRV-2/evidence.json"] }] })
    .to_string()
}

/// What the guest of each round holds for the collection: `results.json` and the evidence.
type Guest = (String, String);

fn loaded_guest(index: usize) -> Guest {
    let message = format!("{}: loaded: the driver loaded", RELEASES[index]);
    (round_results("passed", &message), loaded(RELEASES[index]))
}

fn blocked_guest(index: usize, code: u32) -> Guest {
    let message = format!("{}: blocked: WinDivertOpen failed: {code}", RELEASES[index]);
    (round_results("failed", &message), refused(RELEASES[index], code))
}

/// A bench whose host holds the five archives, whose VM reads the policy as `policies` says,
/// one answer per report in order, and whose guest holds `guests[i]` after round `i`.
fn rounds_bench(policies: Vec<Answer>, guests: [Guest; 5]) -> Bench {
    let bench = driver_bench();
    bench.runner.files.borrow_mut().clear();
    for index in 0..5 {
        let name = NAMES[index];
        bench.runner.route("archive", name, ARCHIVE_QUEUES[index]);
        bench.runner.route("payload", name, PAYLOAD_QUEUES[index]);
        bench.runner.route("collect", name, COLLECT_QUEUES[index]);
        bench.runner.json(
            ARCHIVE_QUEUES[index],
            json!({ "exists": true, "sha256": PINS[index].to_uppercase(), "length": 405_000 + index }),
        );
        bench.runner.json(
            PAYLOAD_QUEUES[index],
            json!({ "host_sha256": PINS[index], "guest_sha256": PINS[index].to_uppercase(),
                "unpacked": true, "x64": [x64(name)], "placed": [] }),
        );
        bench.runner.json(
            COLLECT_QUEUES[index],
            json!({ "events": 3, "files": ["results.json", "T-DRV-2\\evidence.json"] }),
        );
        let (results, evidence) = &guests[index];
        let vm = round_dir(&bench, name).join("vm");
        bench.runner.writes(COLLECT_QUEUES[index], vm.join("results.json"), results.clone());
        bench.runner.writes(
            COLLECT_QUEUES[index],
            vm.join("T-DRV-2").join("evidence.json"),
            evidence.clone(),
        );
    }
    bench.runner.set("policy", policies);
    bench
}

/// Five rounds under enforcement, each with no event before and `after[i]` after.
fn enforcing(after: [Value; 5]) -> Vec<Answer> {
    after
        .into_iter()
        .flat_map(|events| {
            [policy_with("enforcement", json!([])), policy_with("enforcement", events)]
        })
        .collect()
}

fn run_rounds(bench: &Bench) -> Summary {
    run(&bench.runner, &bench.host, &rounds_config(), &rounds_plan(), &bench.dir, false, None)
}

fn t_drv_2(summary: &Summary) -> &TestReport {
    summary.tests.iter().find(|test| test.id == "T-DRV-2").unwrap()
}

fn rounds(summary: &Summary) -> &DriverPolicyRun {
    summary.t_drv_2.as_ref().expect("a T-DRV-2 run has t_drv_2")
}

/// The steps of the round of `name`, by name.
fn round_steps<'a>(summary: &'a Summary, name: &str) -> Vec<&'a str> {
    summary
        .steps
        .iter()
        .filter(|step| step.variant.as_deref() == Some(name))
        .map(|step| step.name)
        .collect()
}

/// The `launch` scripts that started `badwire-vmtests`, in order.
fn tests_launches(bench: &Bench) -> Vec<String> {
    let calls = bench.runner.calls.borrow();
    calls
        .iter()
        .filter(|s| s.name == "launch" && s.body.contains("badwire-vmtests.exe"))
        .map(|s| s.body.clone())
        .collect()
}

#[test]
fn t_drv_2_restores_before_each_release_and_once_more_at_the_end() {
    let guests = [0, 1, 2, 3, 4].map(loaded_guest);
    let bench = rounds_bench(enforcing([0, 1, 2, 3, 4].map(|_| json!([]))), guests);
    let mut summary = run_rounds(&bench);
    assert!(summary.passed(), "{summary:#?}");

    // The run's own steps, then each round from its own restore, then the final restore.
    let run_level: Vec<&str> =
        summary.steps.iter().filter(|step| step.variant.is_none()).map(|step| step.name).collect();
    assert_eq!(run_level, ["check", "archive", "build", "final-restore", "final-start"]);
    for name in NAMES {
        assert_eq!(round_steps(&summary, name), ENFORCING_ROUND, "{name}");
    }
    // The rounds come in the order of the known releases, one after the other.
    let order: Vec<&str> =
        summary.steps.iter().filter_map(|step| step.variant.as_deref()).collect();
    let mut seen: Vec<&str> = order.clone();
    seen.dedup();
    assert_eq!(seen, NAMES);
    assert_eq!(bench.runner.count("restore"), 6);
    assert_eq!(bench.runner.count("start"), 6);
    assert_eq!(bench.runner.names().last(), Some(&"start"));

    // Every archive is hashed before the build, which comes before the first restore.
    let names = bench.runner.names();
    let first_restore = names.iter().position(|name| *name == "restore").unwrap();
    for queue in ARCHIVE_QUEUES {
        assert_eq!(bench.runner.count_from(queue), 1, "{queue}");
    }
    assert!(names[..first_restore].iter().filter(|name| **name == "archive").count() == 5);
    assert!(bench.host.built.get());

    // Each round copies its own archive with its own pin, places nothing next to badwire.exe,
    // and starts badwire-vmtests for T-DRV-2 alone with that release and no doctor.
    for (index, name) in NAMES.iter().enumerate() {
        assert_eq!(bench.runner.count_from(PAYLOAD_QUEUES[index]), 1, "{name}");
        assert_eq!(bench.runner.count_from(COLLECT_QUEUES[index]), 1, "{name}");
    }
    let launches = tests_launches(&bench);
    assert_eq!(launches.len(), 5);
    for (launch, name) in launches.iter().zip(NAMES) {
        assert!(launch.contains("--filter T-DRV-2 --out"), "{launch}");
        assert!(
            launch.contains(&format!(
                "--vm-id {VM_ID} --windivert {} --release {name} 1>",
                x64(name)
            )),
            "{launch}"
        );
        assert!(!launch.contains("--badwire"), "{launch}");
        assert!(!launch.contains("--variant"), "{launch}");
    }
    assert!(doctor_launches(&bench).is_empty());
    assert_eq!(bench.runner.count_from("doctor-read"), 0);

    // The verdict, and each round's evidence.
    let test = t_drv_2(&summary);
    assert_eq!(test.result, TestResult::Passed);
    let message = test.message.as_deref().unwrap();
    assert!(message.starts_with("loaded under enforcement: 5 of 5 "), "{message}");
    let run = rounds(&summary);
    assert_eq!(run.verdict, RoundsVerdict::Passed);
    assert_eq!(run.rounds.len(), 5);
    for (index, round) in run.rounds.iter().enumerate() {
        assert_eq!(round.variant, NAMES[index]);
        assert_eq!(round.release, RELEASES[index]);
        assert_eq!(round.outcome, Outcome::Loaded);
        assert_eq!(round.policy_mode.as_deref(), Some("enforcement"));
        assert_eq!(round.policy_mode_after.as_deref(), Some("enforcement"));
        assert_eq!(round.driver_version.as_deref(), Some("2.2"));
        assert_eq!(round.error_code, None);
        let folder = format!("T-DRV-2/{}", NAMES[index]);
        for file in ["policy-before.json", "policy-after.json", "vm/T-DRV-2/evidence.json"] {
            let path = format!("{folder}/{file}");
            assert!(round.artefacts.contains(&path), "{path}: {:?}", round.artefacts);
            assert!(test.artefacts.contains(&path), "{path}");
            assert!(bench.dir.join(&path).is_file(), "{path}");
        }
    }
    // Nothing is written where a run of another test keeps its files.
    assert!(!bench.dir.join("vm").exists());
    assert!(!bench.dir.join("policy-before.json").exists());

    // summary.json holds the rounds after the tests, and each round's steps name the round.
    let _ = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    let text = fs::read_to_string(bench.dir.join("summary.json")).unwrap();
    let written: Value = serde_json::from_str(&text).unwrap();
    // The keys at the top level, in the order of the file: `t_drv_2` comes right after `tests`.
    let at = |key: &str| text.find(&format!("\n  \"{key}\": ")).unwrap();
    assert!(at("tests") < at("t_drv_2") && at("t_drv_2") < at("artefacts"));
    assert_eq!(written["t_drv_2"]["verdict"], "passed");
    assert_eq!(written["t_drv_2"]["rounds"][1]["variant"], NAMES[1]);
    assert_eq!(written["t_drv_2"]["rounds"][1]["outcome"], "loaded");
    assert_eq!(written["t_drv_2"]["rounds"][1]["driver_version"], "2.2");
    let steps = written["steps"].as_array().unwrap();
    assert!(steps[0].get("variant").is_none(), "a run's own step has no variant key");
    assert!(steps.iter().any(|step| step["variant"] == NAMES[4] && step["name"] == "run"));
}

#[test]
fn outside_enforcement_no_round_loads_and_the_run_says_why() {
    for (case, policy) in [
        ("evaluation", policy_with("evaluation", json!([]))),
        ("not_available", policy_with("not_available", json!([]))),
        ("unknown", policy_with("unknown", json!([]))),
        // Only the exact spelling is enforcement.
        ("Enforcement", policy_with("Enforcement", json!([]))),
        (" enforcement ", policy_with(" enforcement ", json!([]))),
        ("enforcement\n", policy_with("enforcement\n", json!([]))),
        ("a number", policy_mode(json!(5), json!([]))),
        ("not JSON", Answer::Json(json!("CiTool failed"))),
        ("no answer", Answer::Throw("The policy report could not run.")),
    ] {
        let guests = [0, 1, 2, 3, 4].map(loaded_guest);
        let bench = rounds_bench(vec![policy], guests);
        let summary = run_rounds(&bench);
        assert!(!summary.passed(), "{case}");

        // Each round is read from its own restore, and the gate stops it: nothing is copied,
        // nothing is started, and nothing is collected.
        for name in NAMES {
            assert_eq!(round_steps(&summary, name), GATED_ROUND, "{case} {name}");
        }
        assert_eq!(bench.runner.count("restore"), 6, "{case}");
        assert_eq!(bench.runner.count("prepare"), 0, "{case}");
        assert_eq!(bench.runner.count("payload"), 0, "{case}");
        assert_eq!(bench.runner.count("launch"), 0, "{case}");
        assert_eq!(bench.runner.count("collect"), 0, "{case}");
        assert_eq!(bench.runner.count("archive"), 5, "the archives are still checked first");

        // Not a pass, not a block, not "not implemented": its own words, in the test, in the
        // verdict and in every round.
        let test = t_drv_2(&summary);
        assert_eq!(test.result, TestResult::Error, "{case}");
        let message = test.message.as_deref().unwrap();
        assert!(
            message.starts_with(
                "not run under enforcement: in no round did both policy-before and the test \
                 read the Windows Driver Policy in enforcement mode, so no driver was loaded"
            ),
            "{case}: {message}"
        );
        assert!(!message.contains("not implemented"), "{message}");
        let run = rounds(&summary);
        assert_eq!(run.verdict, RoundsVerdict::NotRunUnderEnforcement, "{case}");
        for round in &run.rounds {
            assert_eq!(round.outcome, Outcome::NotEnforcing, "{case}");
            assert!(round.message.starts_with("not run under enforcement: "), "{}", round.message);
            assert_eq!(round.driver_version, None);
            assert_eq!(round.error_code, None);
            assert_eq!(round.policy_mode_after, None);
        }
        let mode = run.rounds[0].policy_mode.as_deref();
        assert_ne!(mode, Some("enforcement"), "{case}");
        match case {
            "evaluation" | "not_available" | "unknown" | "Enforcement" => {
                assert_eq!(mode, Some(case));
            }
            "not JSON" | "no answer" | "a number" => {
                assert_eq!(mode, None, "{case}: an unreadable mode is no mode");
            }
            _ => assert!(mode.is_some(), "{case}"),
        }
        // A policy-before that failed stopped the round: it is not reported as evidence only.
        for warning in &summary.warnings {
            assert!(!warning.contains("the run went on"), "{case}: {warning}");
        }
        if case == "no answer" {
            let gate = summary.steps.iter().find(|step| step.name == "policy-before").unwrap();
            assert!(gate.detail.contains("the round stopped there"), "{}", gate.detail);
        }
        // The VM ends as it began.
        assert_eq!(step(&summary, "final-restore").result, StepResult::Ok);
        let written = serde_json::to_value(&summary).unwrap();
        assert_eq!(written["t_drv_2"]["verdict"], "not_run_under_enforcement");
        assert_eq!(written["t_drv_2"]["rounds"][0]["outcome"], "not_enforcing");
    }
}

#[test]
fn each_round_is_gated_on_its_own_restore() {
    // The first round finds the policy in evaluation mode, the others in enforcement.
    let mut policies = vec![policy_with("evaluation", json!([]))];
    for _ in 1..5 {
        policies.push(policy_with("enforcement", json!([])));
        policies.push(policy_with("enforcement", json!([])));
    }
    let bench = rounds_bench(policies, [0, 1, 2, 3, 4].map(loaded_guest));
    let summary = run_rounds(&bench);
    assert_eq!(round_steps(&summary, NAMES[0]), GATED_ROUND);
    for name in &NAMES[1..] {
        assert_eq!(round_steps(&summary, name), ENFORCING_ROUND, "{name}");
    }
    assert_eq!(bench.runner.count_from(PAYLOAD_QUEUES[0]), 0);
    assert_eq!(tests_launches(&bench).len(), 4);
    let run = rounds(&summary);
    assert_eq!(run.rounds[0].outcome, Outcome::NotEnforcing);
    assert!(run.rounds[1..].iter().all(|round| round.outcome == Outcome::Loaded));
    // A release that loaded under enforcement passes the test; the round that did not run is
    // named in a warning, so the pass is not read as covering all five.
    assert_eq!(run.verdict, RoundsVerdict::Passed);
    assert!(summary.passed(), "{:?}", summary.reason);
    let message = t_drv_2(&summary).message.as_deref().unwrap();
    assert!(message.starts_with("loaded under enforcement: 4 of 5 "), "{message}");
    assert!(message.contains("WinDivert 2.2.2-A x64: not_enforcing"), "{message}");
    assert!(
        summary.warnings.iter().any(|warning| warning.starts_with(
            "T-DRV-2: WinDivert 2.2.2-A x64 did not run under enforcement (not_enforcing)"
        )),
        "{:?}",
        summary.warnings
    );
}

#[test]
fn every_release_blocked_under_enforcement_fails_the_test_with_each_block_recorded() {
    let codes = [1275, 577, 4551, 4552, 4553];
    let guests = [0, 1, 2, 3, 4].map(|index| blocked_guest(index, codes[index]));
    // Each policy-after lists one new 3077 event, and repeats an older one that policy-before
    // listed too, which is not the round's.
    let old = blocked_event(7);
    // An older event with no record ID is matched by its time.
    let unnumbered = json!({ "id": 3077, "time": "2026-12-14T14:00:00.000Z", "data": {} });
    let mut policies = Vec::new();
    for index in 0..5 {
        policies.push(policy_with("enforcement", json!([old, unnumbered])));
        policies
            .push(policy_with("enforcement", json!([old, unnumbered, blocked_event(100 + index)])));
    }
    let bench = rounds_bench(policies, guests);
    let summary = run_rounds(&bench);
    assert!(!summary.passed());
    let run = rounds(&summary);
    assert_eq!(run.verdict, RoundsVerdict::AllBlocked);
    for (index, round) in run.rounds.iter().enumerate() {
        assert_eq!(round.outcome, Outcome::Blocked, "{}", round.variant);
        assert_eq!(round.error_code, Some(codes[index]));
        assert_eq!(round.driver_version, None);
        let events = round.events_3077.as_ref().unwrap();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].record_id, Some(100 + index as u64));
        assert!(round.message.starts_with(&format!("{}: blocked: ", RELEASES[index])));
    }
    let test = t_drv_2(&summary);
    assert_eq!(test.result, TestResult::Failed);
    let message = test.message.as_deref().unwrap();
    assert!(
        message.starts_with(
            "blocked under enforcement: Windows refused all 5 official WinDivert releases under \
             the enforcing Windows Driver Policy: "
        ),
        "{message}"
    );
    assert!(
        message.contains("WinDivert 2.2.1-A x64: blocked (error 577, 1 event 3077)"),
        "{message}"
    );
    // Which fallback follows is not the harness's to say.
    assert!(
        message.ends_with("the fallback decision of section 14 is for a person, not the harness"),
        "{message}"
    );
    // A refusal is a result: no round is tried twice.
    assert_eq!(tests_launches(&bench).len(), 5);
    assert_eq!(bench.runner.count("restore"), 6);
}

#[test]
fn rounds_that_neither_loaded_nor_all_ran_under_enforcement_are_incomplete() {
    let mut guests = [0, 1, 2, 3, 4].map(|index| blocked_guest(index, 1275));
    // The fifth round's guest left a document of another test.
    guests[4].1 = loaded("WinDivert 2.2.2-A x64");
    let bench = rounds_bench(enforcing([0, 1, 2, 3, 4].map(|_| json!([]))), guests);
    let summary = run_rounds(&bench);
    let run = rounds(&summary);
    assert_eq!(run.rounds[4].outcome, Outcome::Error);
    assert!(run.rounds[4].message.contains("WinDivert 2.2.2-A x64"), "{}", run.rounds[4].message);
    assert_eq!(run.verdict, RoundsVerdict::Incomplete);
    let test = t_drv_2(&summary);
    assert_eq!(test.result, TestResult::Error);
    assert!(test.message.as_deref().unwrap().starts_with("incomplete: "), "{:?}", test.message);
}

#[test]
fn blocks_mixed_with_failures_are_incomplete_and_say_nothing_of_a_fallback() {
    let mut guests = [0, 1, 2, 3, 4].map(|index| blocked_guest(index, 1275));
    // The round of 2.2.0-A fails its open with an error that is not a block.
    guests[2] = (
        round_results("failed", &format!("{}: failed: WinDivertOpen failed: 2", RELEASES[2])),
        refused(RELEASES[2], 2),
    );
    let bench = rounds_bench(enforcing([0, 1, 2, 3, 4].map(|_| json!([]))), guests);
    let summary = run_rounds(&bench);
    assert!(!summary.passed());
    let run = rounds(&summary);
    assert_eq!(run.rounds[2].outcome, Outcome::Failed);
    assert_eq!(run.rounds[2].error_code, Some(2));
    assert_eq!(run.verdict, RoundsVerdict::Incomplete);
    let test = t_drv_2(&summary);
    assert_eq!(test.result, TestResult::Error);
    let message = test.message.as_deref().unwrap();
    assert!(message.starts_with("incomplete: "), "{message}");
    assert!(!message.contains("fallback"), "{message}");
    for release in RELEASES {
        assert!(message.contains(&format!("{release}: ")), "{release}: {message}");
    }
}

#[test]
fn a_load_or_block_counts_only_when_policy_after_still_reads_enforcement() {
    // Every release loads, but policy-after reads evaluation.
    let mut policies = Vec::new();
    for _ in 0..5 {
        policies.push(policy_with("enforcement", json!([])));
        policies.push(policy_with("evaluation", json!([])));
    }
    let bench = rounds_bench(policies, [0, 1, 2, 3, 4].map(loaded_guest));
    let summary = run_rounds(&bench);
    assert!(!summary.passed());
    let run = rounds(&summary);
    for round in &run.rounds {
        assert_eq!(round.outcome, Outcome::Error, "{}", round.variant);
        assert!(round.message.contains("policy-after"), "{}", round.message);
        assert_eq!(round.policy_mode_after.as_deref(), Some("evaluation"));
    }
    assert_eq!(run.verdict, RoundsVerdict::Incomplete);
    assert_eq!(t_drv_2(&summary).result, TestResult::Error);

    // Every release is blocked, but policy-after could not be taken.
    let mut policies = Vec::new();
    for _ in 0..5 {
        policies.push(policy_with("enforcement", json!([])));
        policies.push(Answer::Throw("The policy report could not run."));
    }
    let bench = rounds_bench(policies, [0, 1, 2, 3, 4].map(|index| blocked_guest(index, 1275)));
    let summary = run_rounds(&bench);
    assert!(!summary.passed());
    let run = rounds(&summary);
    for round in &run.rounds {
        assert_eq!(round.outcome, Outcome::Error, "{}", round.variant);
        assert!(round.message.contains("policy-after"), "{}", round.message);
        assert_eq!(round.policy_mode_after, None);
        assert_eq!(round.error_code, Some(1275), "the refusal is still recorded");
    }
    assert_eq!(run.verdict, RoundsVerdict::Incomplete);
    let message = t_drv_2(&summary).message.as_deref().unwrap();
    assert!(!message.contains("fallback"), "{message}");
}

#[test]
fn events_3077_are_unknown_when_a_report_cannot_list_them() {
    let guests = [0, 1, 2, 3, 4].map(|index| blocked_guest(index, 1275));
    let mode = json!("enforcement");
    let no_events = json!({ "status": "error", "detail": "the log could not be read" });
    let not_a_list = json!({ "status": "ok", "events": "none" });
    let nameless = json!({ "id": 3077, "data": {} });
    let policies = vec![
        // Round 1: policy-before could not read the log.
        policy_sections(mode.clone(), no_events),
        policy_with("enforcement", json!([blocked_event(1)])),
        // Round 2: policy-after's events are not a list.
        policy_with("enforcement", json!([])),
        policy_sections(mode, not_a_list),
        // Round 3: an event with neither a record ID nor a time is not counted as new.
        policy_with("enforcement", json!([])),
        policy_with("enforcement", json!([nameless])),
        policy_with("enforcement", json!([])),
        policy_with("enforcement", json!([blocked_event(5)])),
        policy_with("enforcement", json!([])),
        policy_with("enforcement", json!([])),
    ];
    let bench = rounds_bench(policies, guests);
    let summary = run_rounds(&bench);
    let run = rounds(&summary);
    assert_eq!(run.rounds[0].events_3077, None);
    assert_eq!(run.rounds[1].events_3077, None);
    assert_eq!(run.rounds[2].events_3077.as_deref(), Some(&[][..]));
    assert_eq!(run.rounds[3].events_3077.as_ref().map(Vec::len), Some(1));
    assert_eq!(run.rounds[4].events_3077.as_deref(), Some(&[][..]));
    let written = serde_json::to_value(&summary).unwrap();
    assert_eq!(written["t_drv_2"]["rounds"][0]["events_3077"], Value::Null);
    assert_eq!(written["t_drv_2"]["rounds"][2]["events_3077"], json!([]));
    // The blocks stand: what is unknown is only which events belong to the round.
    assert!(run.rounds.iter().all(|round| round.outcome == Outcome::Blocked));
}

#[test]
fn a_round_whose_folder_cannot_be_made_fails_the_run() {
    let bench = rounds_bench(
        enforcing([0, 1, 2, 3, 4].map(|_| json!([]))),
        [0, 1, 2, 3, 4].map(loaded_guest),
    );
    // A file where the folder of the round of 2.2.1-A goes.
    fs::create_dir_all(bench.dir.join("T-DRV-2")).unwrap();
    fs::write(round_dir(&bench, NAMES[1]), "in the way").unwrap();
    let summary = run_rounds(&bench);
    let run = rounds(&summary);
    assert_eq!(run.rounds[1].outcome, Outcome::Error);
    assert!(run.rounds[1].message.contains("could not be created"), "{}", run.rounds[1].message);
    assert_eq!(run.verdict, RoundsVerdict::Passed);
    assert!(!summary.passed());
    let reason = summary.reason.as_deref().unwrap();
    assert!(reason.contains(&format!("{}: ", NAMES[1])), "{reason}");

    // No round's folder can be made: nothing halted the run, and the test says why it did not
    // run rather than that the run stopped.
    let bench = rounds_bench(
        enforcing([0, 1, 2, 3, 4].map(|_| json!([]))),
        [0, 1, 2, 3, 4].map(loaded_guest),
    );
    fs::create_dir_all(bench.dir.join("T-DRV-2")).unwrap();
    for name in NAMES {
        fs::write(round_dir(&bench, name), "in the way").unwrap();
    }
    let summary = run_rounds(&bench);
    assert!(!summary.passed());
    assert_eq!(bench.runner.count("restore"), 0);
    let message = t_drv_2(&summary).message.as_deref().unwrap();
    assert!(
        message.starts_with("not run: no round's folder could be made on the host"),
        "{message}"
    );
    assert!(!message.contains("the run stopped"), "{message}");
}

#[test]
fn a_first_round_without_a_folder_and_a_second_without_a_restore_say_not_run() {
    let bench = rounds_bench(
        enforcing([0, 1, 2, 3, 4].map(|_| json!([]))),
        [0, 1, 2, 3, 4].map(loaded_guest),
    );
    fs::create_dir_all(bench.dir.join("T-DRV-2")).unwrap();
    fs::write(round_dir(&bench, NAMES[0]), "in the way").unwrap();
    bench.runner.set("restore", vec![Answer::Throw("The checkpoint is gone.")]);
    let summary = run_rounds(&bench);
    assert!(!summary.passed());
    let run = rounds(&summary);
    assert_eq!(run.rounds[0].outcome, Outcome::Error);
    assert!(run.rounds[0].message.contains("could not be created"), "{}", run.rounds[0].message);
    assert!(run.rounds[1..].iter().all(|round| round.outcome == Outcome::NotRun));
    // The first round has no steps: it was never restored.
    assert!(round_steps(&summary, NAMES[0]).is_empty());
    assert_eq!(bench.runner.count("policy"), 0);
    // No round got past its restore, so the test was not run.
    let message = t_drv_2(&summary).message.as_deref().unwrap();
    assert!(message.starts_with("not run: "), "{message}");
    let reason = summary.reason.as_deref().unwrap();
    assert!(reason.contains(&format!("{}: ", NAMES[0])), "{reason}");
    assert!(reason.contains("The checkpoint is gone."), "{reason}");
}

#[test]
fn a_last_round_whose_vm_stops_answering_is_still_followed_by_the_final_restore() {
    let bench = rounds_bench(
        enforcing([0, 1, 2, 3, 4].map(|_| json!([]))),
        [0, 1, 2, 3, 4].map(loaded_guest),
    );
    let timeout = Answer::Error(RunError::TimedOut { after: Duration::from_secs(120) });
    let done = Answer::Json(json!({ "alive": false, "exit_code": "0 \r\n" }));
    bench.runner.set("poll", vec![done.clone(), done.clone(), done.clone(), done, timeout]);
    let summary = run_rounds(&bench);
    let run = rounds(&summary);
    assert_eq!(run.rounds[4].outcome, Outcome::Error);
    assert!(run.rounds[4].message.contains("stopped answering"), "{}", run.rounds[4].message);
    assert_eq!(step(&summary, "final-restore").result, StepResult::Ok);
    assert_eq!(step(&summary, "final-start").result, StepResult::Ok);
    assert_eq!(bench.runner.count("restore"), 6);
    assert_eq!(bench.runner.names().last(), Some(&"start"));
}

#[test]
fn rounds_that_ended_in_error_after_the_gate_are_incomplete_and_never_said_unloaded() {
    let bench = rounds_bench(
        enforcing([0, 1, 2, 3, 4].map(|_| json!([]))),
        [0, 1, 2, 3, 4].map(loaded_guest),
    );
    // Every round's badwire-vmtests starts, then the VM gives no answer: the driver may have
    // loaded in any of them.
    let timeout = Answer::Error(RunError::TimedOut { after: Duration::from_secs(120) });
    bench.runner.set("poll", vec![timeout]);
    let summary = run_rounds(&bench);
    assert!(!summary.passed());
    let run = rounds(&summary);
    for round in &run.rounds {
        assert_eq!(round.outcome, Outcome::Error, "{}", round.variant);
        assert_eq!(round.policy_mode.as_deref(), Some("enforcement"));
    }
    assert_eq!(tests_launches(&bench).len(), 5);
    assert_eq!(run.verdict, RoundsVerdict::Incomplete);
    let test = t_drv_2(&summary);
    assert_eq!(test.result, TestResult::Error);
    let message = test.message.as_deref().unwrap();
    assert!(message.starts_with("incomplete: "), "{message}");
    assert!(!message.contains("no driver was loaded"), "{message}");
}

#[test]
fn a_round_whose_test_reads_no_enforcement_after_policy_before_did_loads_nothing() {
    // policy-before reads enforcement in every round; the test's own reading does not.
    let guests = [0, 1, 2, 3, 4].map(|index| {
        let message = format!(
            "{}: not_enforcing: not run under enforcement: the Windows Driver Policy is in \
             evaluation mode",
            RELEASES[index]
        );
        let evidence = json!({ "schema_version": 2, "test": "T-DRV-2",
            "release_asked": RELEASES[index], "enforcement": { "mode": "evaluation" },
            "variant": false, "complete": true, "verification": null, "open": null,
            "version": null, "result": "error" })
        .to_string();
        (round_results("error", &message), evidence)
    });
    let bench = rounds_bench(enforcing([0, 1, 2, 3, 4].map(|_| json!([]))), guests);
    let summary = run_rounds(&bench);
    assert!(!summary.passed());
    let run = rounds(&summary);
    for round in &run.rounds {
        assert_eq!(round.outcome, Outcome::NotEnforcing, "{}", round.message);
        assert_eq!(round.policy_mode.as_deref(), Some("enforcement"));
    }
    assert_eq!(run.verdict, RoundsVerdict::NotRunUnderEnforcement);
    let message = t_drv_2(&summary).message.as_deref().unwrap();
    assert!(message.starts_with("not run under enforcement: "), "{message}");
    assert!(
        message.contains(
            "WinDivert 2.2.2-A x64: not_enforcing (policy-before read enforcement; the test's \
             own reading of the policy stopped it)"
        ),
        "{message}"
    );
    assert!(!message.contains("(policy mode enforcement)"), "{message}");
    assert_eq!(t_drv_2(&summary).result, TestResult::Error);
}

#[test]
fn the_verdict_over_the_rounds() {
    use Outcome::{Blocked, Error, Failed, Loaded, NotEnforcing, NotRun};
    // Each outcome with the gate it implies: only a round that came to a load, a block or a
    // failure got past policy-before for certain.
    let gated = |outcomes: Vec<Outcome>| -> Vec<(Outcome, bool)> {
        outcomes.into_iter().map(|outcome| (outcome, outcome.under_enforcement())).collect()
    };
    for (outcomes, verdict) in [
        (vec![Loaded, Blocked, Blocked, Blocked, Blocked], RoundsVerdict::Passed),
        (vec![NotEnforcing, NotRun, Error, Failed, Loaded], RoundsVerdict::Passed),
        (vec![Blocked, Blocked, Blocked, Blocked, Blocked], RoundsVerdict::AllBlocked),
        // Only refusals by Windows make the no-go verdict; any other end makes it incomplete.
        (vec![Blocked, Failed, Blocked, Failed, Blocked], RoundsVerdict::Incomplete),
        (vec![Failed; 5], RoundsVerdict::Incomplete),
        (vec![NotEnforcing; 5], RoundsVerdict::NotRunUnderEnforcement),
        (
            vec![NotEnforcing, Error, NotRun, NotEnforcing, Error],
            RoundsVerdict::NotRunUnderEnforcement,
        ),
        (vec![Blocked, Blocked, Blocked, Blocked, NotEnforcing], RoundsVerdict::Incomplete),
        (vec![Blocked, Error, Blocked, Blocked, Blocked], RoundsVerdict::Incomplete),
        // Fewer rounds than releases never make a full set.
        (vec![Blocked, Blocked, Blocked, Blocked], RoundsVerdict::Incomplete),
        (vec![], RoundsVerdict::NotRunUnderEnforcement),
    ] {
        assert_eq!(rounds_verdict(&gated(outcomes.clone())), verdict, "{outcomes:?}");
    }
    // A round whose policy-before read enforcement and that then ended in an error may have
    // loaded the driver: the rounds are incomplete, never "not run under enforcement".
    for (rounds, verdict) in [
        (vec![(Error, true); 5], RoundsVerdict::Incomplete),
        (vec![(Error, false); 5], RoundsVerdict::NotRunUnderEnforcement),
        (
            vec![(Error, true), (NotEnforcing, false), (NotRun, false), (NotRun, false)],
            RoundsVerdict::Incomplete,
        ),
        // The test's own reading, after policy-before read enforcement, stops the round
        // before the load as surely as policy-before does.
        (vec![(NotEnforcing, true); 5], RoundsVerdict::NotRunUnderEnforcement),
    ] {
        assert_eq!(rounds_verdict(&rounds), verdict, "{rounds:?}");
    }
    assert_eq!(RoundsVerdict::Passed.result(), TestResult::Passed);
    assert_eq!(RoundsVerdict::AllBlocked.result(), TestResult::Failed);
    assert_eq!(RoundsVerdict::NotRunUnderEnforcement.result(), TestResult::Error);
    assert_eq!(RoundsVerdict::Incomplete.result(), TestResult::Error);
}

#[test]
fn a_round_that_loaded_but_did_not_clean_up_stays_loaded_with_a_warning() {
    let mut guests = [0, 1, 2, 3, 4].map(|index| blocked_guest(index, 1275));
    let release = RELEASES[2];
    let message = format!("{release}: loaded: the service WinDivert was not removed");
    let evidence = evidence(
        release,
        "enforcement",
        json!({ "ok": true, "error": null }),
        json!({ "major": 2, "minor": 2 }),
        "failed",
    );
    guests[2] = (round_results("failed", &message), evidence);
    let bench = rounds_bench(enforcing([0, 1, 2, 3, 4].map(|_| json!([]))), guests);
    let summary = run_rounds(&bench);
    let run = rounds(&summary);
    assert_eq!(run.rounds[2].outcome, Outcome::Loaded);
    assert_eq!(run.verdict, RoundsVerdict::Passed);
    assert_eq!(t_drv_2(&summary).result, TestResult::Passed);
    assert!(
        summary.warnings.iter().any(|warning| warning.starts_with(&format!(
            "T-DRV-2: {release} loaded under enforcement, but its round reported failed: "
        ))),
        "{:?}",
        summary.warnings
    );
}

#[test]
fn evidence_that_does_not_match_the_round_is_an_error() {
    let mut guests = [0, 1, 2, 3, 4].map(loaded_guest);
    // The round of 2.2.1-A holds the evidence of another release, and the round of 2.2.0-A
    // a result that contradicts its evidence.
    guests[1].1 = loaded(RELEASES[3]);
    guests[2].1 = refused(RELEASES[2], 1275);
    // The round of 2.2.0-B wrote no evidence at all.
    guests[3].1 = String::from("not JSON");
    // The round of 2.2.0-C opened the driver with no verification that passed on record.
    guests[4].1 = guests[4].1.replace(
        &format!("\"verification\":{{\"passed\":true,\"release\":\"{}\"}}", RELEASES[4]),
        "\"verification\":{\"passed\":false,\"release\":null}",
    );
    assert!(guests[4].1.contains("\"passed\":false"), "{}", guests[4].1);
    let bench = rounds_bench(enforcing([0, 1, 2, 3, 4].map(|_| json!([]))), guests);
    let summary = run_rounds(&bench);
    let run = rounds(&summary);
    assert_eq!(run.rounds[0].outcome, Outcome::Loaded);
    for round in &run.rounds[1..] {
        assert_eq!(round.outcome, Outcome::Error, "{}", round.message);
    }
    assert!(run.rounds[1].message.contains(RELEASES[3]), "{}", run.rounds[1].message);
    assert!(run.rounds[2].message.contains("reported passed"), "{}", run.rounds[2].message);
    assert!(run.rounds[3].message.contains("evidence.json"), "{}", run.rounds[3].message);
    assert!(
        run.rounds[4].message.contains("verification that passed"),
        "{}",
        run.rounds[4].message
    );
    // Evidence that is not the round's is a fault of the run, even beside a release that
    // loaded: the run fails and names each round.
    assert_eq!(run.verdict, RoundsVerdict::Passed);
    assert!(!summary.passed());
    let reason = summary.reason.as_deref().unwrap();
    for name in &NAMES[1..] {
        assert!(reason.contains(&format!("{name}: ")), "{name}: {reason}");
    }
}

#[test]
fn evidence_past_a_stopped_gate_or_an_unversioned_handle_fails_the_run_beside_a_load() {
    let past_the_gate = evidence(
        RELEASES[1],
        "evaluation",
        json!({ "ok": true, "error": null }),
        json!({ "major": 2, "minor": 2 }),
        "error",
    );
    let other_version = evidence(
        RELEASES[1],
        "enforcement",
        json!({ "ok": true, "error": null }),
        json!({ "major": 2, "minor": 1 }),
        "failed",
    );
    let no_version = evidence(
        RELEASES[1],
        "enforcement",
        json!({ "ok": true, "error": null }),
        Value::Null,
        "failed",
    );
    let base = |mode: Value| {
        json!({ "schema_version": 2, "test": "T-DRV-2", "release_asked": RELEASES[1],
            "enforcement": { "mode": mode }, "variant": false, "complete": true,
            "verification": null, "load": null, "no_install": null, "open": null,
            "version": null, "result": "error" })
    };
    // A verification alone, past a gate that stopped the round.
    let mut verified_past_the_gate = base(json!("evaluation"));
    verified_past_the_gate["verification"] = json!({ "passed": true, "release": RELEASES[1] });
    // No gate reading at all, and still an open.
    let mut no_reading = base(Value::Null);
    no_reading["enforcement"] = Value::Null;
    no_reading["open"] = json!({ "ok": true, "error": null });
    let mut no_key = no_reading.clone();
    no_key.as_object_mut().unwrap().remove("enforcement");
    // Under enforcement, an open refused with another code but no verification that passed.
    let mut unverified_open = base(json!("enforcement"));
    unverified_open["open"] = json!({ "ok": false, "error": { "code": 2 } });
    unverified_open["result"] = json!("failed");
    for (case, contradicting, said) in [
        ("an open past the gate", past_the_gate, "past a gate"),
        ("a verification past the gate", verified_past_the_gate.to_string(), "past a gate"),
        ("enforcement null", no_reading.to_string(), "no reading"),
        ("enforcement missing", no_key.to_string(), "no reading"),
        ("an open without a verification", unverified_open.to_string(), "verification"),
        ("version 2.1", other_version, "version"),
        ("no version", no_version, "version"),
    ] {
        let mut guests = [0, 1, 2, 3, 4].map(loaded_guest);
        guests[1] = (round_results("failed", "WinDivert 2.2.1-A x64: error: ..."), contradicting);
        let bench = rounds_bench(enforcing([0, 1, 2, 3, 4].map(|_| json!([]))), guests);
        let summary = run_rounds(&bench);
        let run = rounds(&summary);
        assert_eq!(run.rounds[1].outcome, Outcome::Error, "{case}");
        assert!(run.rounds[1].message.contains(said), "{case}: {}", run.rounds[1].message);
        assert!(run.rounds[0].outcome == Outcome::Loaded, "{case}");
        assert_eq!(run.verdict, RoundsVerdict::Passed, "{case}");
        // A loaded release beside it does not make the run pass.
        assert!(!summary.passed(), "{case}");
        let reason = summary.reason.as_deref().unwrap();
        assert!(reason.contains(&format!("{}: ", NAMES[1])), "{case}: {reason}");
        // What the round recorded stays in summary.json.
        if case == "version 2.1" {
            assert_eq!(run.rounds[1].driver_version.as_deref(), Some("2.1"));
        }
        if case == "an open without a verification" {
            assert_eq!(run.rounds[1].error_code, Some(2));
        }
    }
}

#[test]
fn a_failed_round_whose_policy_after_is_not_enforcement_stays_failed_with_a_warning() {
    let mut guests = [0, 1, 2, 3, 4].map(|index| blocked_guest(index, 1275));
    guests[2] = (
        round_results("failed", &format!("{}: failed: WinDivertOpen failed: 2", RELEASES[2])),
        refused(RELEASES[2], 2),
    );
    let mut policies = Vec::new();
    for index in 0..5 {
        policies.push(policy_with("enforcement", json!([])));
        let after = if index == 2 { "evaluation" } else { "enforcement" };
        policies.push(policy_with(after, json!([])));
    }
    let bench = rounds_bench(policies, guests);
    let summary = run_rounds(&bench);
    let run = rounds(&summary);
    assert_eq!(run.rounds[2].outcome, Outcome::Failed);
    assert_eq!(run.rounds[2].error_code, Some(2));
    assert!(
        summary.warnings.iter().any(|warning| warning.starts_with(
            "T-DRV-2: WinDivert 2.2.0-A x64: policy-after read the Windows Driver Policy in mode \
             evaluation, not enforcement"
        )),
        "{:?}",
        summary.warnings
    );
    // The other rounds' policy-after read enforcement: no warning for them.
    assert_eq!(
        summary.warnings.iter().filter(|warning| warning.contains("policy-after read")).count(),
        1
    );

    // The same round with a policy-after that could not be taken.
    let mut guests = [0, 1, 2, 3, 4].map(|index| blocked_guest(index, 1275));
    guests[2] = (
        round_results("failed", &format!("{}: failed: WinDivertOpen failed: 2", RELEASES[2])),
        refused(RELEASES[2], 2),
    );
    let mut policies = Vec::new();
    for index in 0..5 {
        policies.push(policy_with("enforcement", json!([])));
        policies.push(if index == 2 {
            Answer::Throw("The policy report could not run.")
        } else {
            policy_with("enforcement", json!([]))
        });
    }
    let bench = rounds_bench(policies, guests);
    let summary = run_rounds(&bench);
    let run = rounds(&summary);
    assert_eq!(run.rounds[2].outcome, Outcome::Failed);
    assert_eq!(run.rounds[2].policy_mode_after, None);
    assert!(
        summary.warnings.iter().any(|warning| warning.starts_with(
            "T-DRV-2: WinDivert 2.2.0-A x64: policy-after could not read the mode of the Windows \
             Driver Policy, not enforcement"
        )),
        "{:?}",
        summary.warnings
    );
}

#[test]
fn a_blocked_round_whose_test_reported_an_error_stays_blocked_with_a_warning() {
    let mut guests = [0, 1, 2, 3, 4].map(|index| blocked_guest(index, 1275));
    guests[3].0 = round_results("error", "WinDivert 2.2.0-B x64: blocked: the cleanup broke");
    let bench = rounds_bench(enforcing([0, 1, 2, 3, 4].map(|_| json!([]))), guests);
    let summary = run_rounds(&bench);
    let run = rounds(&summary);
    assert_eq!(run.rounds[3].outcome, Outcome::Blocked);
    assert_eq!(run.verdict, RoundsVerdict::AllBlocked);
    assert!(
        summary.warnings.iter().any(|warning| warning.starts_with(
            "T-DRV-2: WinDivert 2.2.0-B x64 was blocked under enforcement, but its round \
             reported error: "
        )),
        "{:?}",
        summary.warnings
    );
    // A blocked round that reported failed, as a refusal does, has no such warning.
    assert_eq!(
        summary.warnings.iter().filter(|warning| warning.contains("was blocked under")).count(),
        1
    );
}

#[test]
fn a_round_whose_results_cannot_be_taken_is_an_error_and_fails_the_run() {
    let mut guests = [0, 1, 2, 3, 4].map(|index| blocked_guest(index, 1275));
    // The guest of the second round says it did not run elevated: its block says nothing.
    guests[1].0 = guests[1].0.replace("\"elevated\":true", "\"elevated\":false");
    let bench = rounds_bench(enforcing([0, 1, 2, 3, 4].map(|_| json!([]))), guests);
    let summary = run_rounds(&bench);
    let run = rounds(&summary);
    assert_eq!(run.rounds[1].outcome, Outcome::Error);
    assert!(run.rounds[1].message.contains("without elevation"), "{}", run.rounds[1].message);
    assert_eq!(run.verdict, RoundsVerdict::Incomplete);
    let reason = summary.reason.as_deref().unwrap();
    assert!(
        reason.starts_with("WinDivert-2.2.1-A: badwire-vmtests ran without elevation"),
        "{reason}"
    );
}

#[test]
fn a_round_whose_vm_stops_answering_does_not_stop_the_next() {
    let bench = rounds_bench(
        enforcing([0, 1, 2, 3, 4].map(|_| json!([]))),
        [0, 1, 2, 3, 4].map(loaded_guest),
    );
    // The second round's badwire-vmtests: started, then the VM gives no answer.
    let timeout = Answer::Error(RunError::TimedOut { after: Duration::from_secs(120) });
    let done = Answer::Json(json!({ "alive": false, "exit_code": "0 \r\n" }));
    bench.runner.set("poll", vec![done.clone(), timeout, done]);
    let summary = run_rounds(&bench);
    let run = rounds(&summary);
    assert_eq!(run.rounds[0].outcome, Outcome::Loaded);
    assert_eq!(run.rounds[1].outcome, Outcome::Error);
    assert!(run.rounds[1].message.contains("stopped answering"), "{}", run.rounds[1].message);
    // Nothing is read from a VM that does not answer; the next round restores it.
    assert_eq!(bench.runner.count_from(COLLECT_QUEUES[1]), 0);
    assert!(!round_steps(&summary, NAMES[1]).contains(&"policy-after"));
    assert!(run.rounds[2..].iter().all(|round| round.outcome == Outcome::Loaded));
    assert_eq!(bench.runner.count("restore"), 6);
    assert_eq!(run.verdict, RoundsVerdict::Passed);
    // The pass names the round that got past the gate and broke: it may have loaded.
    let warning = summary
        .warnings
        .iter()
        .find(|warning| warning.starts_with("T-DRV-2: WinDivert 2.2.1-A x64 "))
        .unwrap();
    assert!(
        warning.starts_with(
            "T-DRV-2: WinDivert 2.2.1-A x64 got past policy-before in enforcement mode and then \
             ended in an error; it may have loaded the driver: "
        ),
        "{warning}"
    );
    assert!(!warning.contains("did not run under enforcement"), "{warning}");
}

#[test]
fn a_restore_that_fails_ends_the_rounds_and_the_rest_are_not_run() {
    let bench = rounds_bench(
        enforcing([0, 1, 2, 3, 4].map(|_| json!([]))),
        [0, 1, 2, 3, 4].map(loaded_guest),
    );
    let restored = Answer::Json(json!({ "state_before": "Running", "turned_off": true,
        "state": "Saved", "automatic_checkpoints": false }));
    bench.runner.set(
        "restore",
        vec![
            restored.clone(),
            restored.clone(),
            Answer::Throw("The checkpoint is gone."),
            restored,
        ],
    );
    let summary = run_rounds(&bench);
    assert!(!summary.passed());
    let run = rounds(&summary);
    assert_eq!(run.rounds[0].outcome, Outcome::Loaded);
    assert_eq!(run.rounds[1].outcome, Outcome::Loaded);
    for round in &run.rounds[2..] {
        assert_eq!(round.outcome, Outcome::NotRun, "{}", round.variant);
        assert!(round.message.contains("The checkpoint is gone."), "{}", round.message);
    }
    assert_eq!(tests_launches(&bench).len(), 2);
    // The run says why, and the VM is still restored once more.
    let reason = summary.reason.as_deref().unwrap();
    assert!(reason.contains("The checkpoint is gone."), "{reason}");
    assert_eq!(step(&summary, "final-restore").result, StepResult::Ok);
    assert_eq!(bench.runner.count("restore"), 4);
}

#[test]
fn a_first_restore_that_fails_says_the_rounds_were_not_run_and_reads_no_policy() {
    let bench = rounds_bench(
        enforcing([0, 1, 2, 3, 4].map(|_| json!([]))),
        [0, 1, 2, 3, 4].map(loaded_guest),
    );
    bench.runner.set("restore", vec![Answer::Throw("The checkpoint is gone.")]);
    let summary = run_rounds(&bench);
    assert!(!summary.passed());
    let run = rounds(&summary);
    assert!(run.rounds.iter().all(|round| round.outcome == Outcome::NotRun));
    assert_eq!(bench.runner.count("policy"), 0);
    let message = t_drv_2(&summary).message.as_deref().unwrap();
    assert!(
        message.starts_with("not run: the round of WinDivert-2.2.2-A could not restore"),
        "{message}"
    );
    assert!(!message.contains("no round"), "{message}");
}

/// Only the setup checks and the archives' hashes ran, and the run says nothing was changed.
fn assert_rounds_refused(bench: &Bench, summary: &Summary) {
    assert!(!summary.passed());
    let reason = summary.reason.as_deref().unwrap();
    assert!(reason.ends_with("nothing was changed"), "{reason}");
    for name in bench.runner.names() {
        assert!(CHECK_SCRIPTS.contains(&name) || name == "archive", "{name} ran");
    }
    assert!(!bench.host.built.get(), "nothing is built without the archives");
    assert_eq!(names(summary), ["check", "archive"]);
    assert_eq!(step(summary, "archive").result, StepResult::Failed);
    let test = t_drv_2(summary);
    assert_eq!(test.result, TestResult::Error);
    assert!(test.message.as_deref().unwrap().starts_with("not run: "), "{:?}", test.message);
}

#[test]
fn a_t_drv_2_run_without_every_archive_is_refused_before_the_vm_is_touched() {
    // An archive that xtask.toml does not name.
    let bench = rounds_bench(
        enforcing([0, 1, 2, 3, 4].map(|_| json!([]))),
        [0, 1, 2, 3, 4].map(loaded_guest),
    );
    let mut short = rounds_config();
    short.windivert.as_mut().unwrap().variants.retain(|variant| variant.name != NAMES[3]);
    let summary = run(&bench.runner, &bench.host, &short, &rounds_plan(), &bench.dir, false, None);
    assert_rounds_refused(&bench, &summary);
    let reason = summary.reason.as_deref().unwrap();
    assert!(
        reason.contains("T-DRV-2 loads each of the five official WinDivert releases"),
        "{reason}"
    );
    assert!(reason.contains("[windivert.variants.\"WinDivert-2.2.0-B\"]"), "{reason}");
    assert!(reason.ends_with("; nothing was changed"), "{reason}");
    assert!(rounds(&summary).rounds.iter().all(|round| round.outcome == Outcome::NotRun));

    // An archive with another hash.
    let bench = rounds_bench(
        enforcing([0, 1, 2, 3, 4].map(|_| json!([]))),
        [0, 1, 2, 3, 4].map(loaded_guest),
    );
    bench.runner.json(ARCHIVE_QUEUES[2], json!({ "exists": true, "sha256": "AB", "length": 9 }));
    let summary = run_rounds(&bench);
    assert_rounds_refused(&bench, &summary);
    let reason = summary.reason.as_deref().unwrap();
    assert!(reason.contains("WinDivert-2.2.0-A.zip"), "{reason}");
    assert!(reason.contains("has the SHA-256 ab, not the pinned one"), "{reason}");

    // An archive that is missing.
    let bench = rounds_bench(
        enforcing([0, 1, 2, 3, 4].map(|_| json!([]))),
        [0, 1, 2, 3, 4].map(loaded_guest),
    );
    bench.runner.json(ARCHIVE_QUEUES[4], json!({ "exists": false, "sha256": "", "length": 0 }));
    let summary = run_rounds(&bench);
    assert_rounds_refused(&bench, &summary);
    assert!(summary.reason.as_deref().unwrap().contains("WinDivert-2.2.0-C.zip"));

    // No [windivert] table at all.
    let bench = rounds_bench(
        enforcing([0, 1, 2, 3, 4].map(|_| json!([]))),
        [0, 1, 2, 3, 4].map(loaded_guest),
    );
    let summary =
        run(&bench.runner, &bench.host, &config(), &rounds_plan(), &bench.dir, false, None);
    assert_rounds_refused(&bench, &summary);
}

#[test]
fn t_drv_2_runs_only_in_a_run_of_its_own() {
    // The plan of a run of T-DRV-2 alone, with or without the full suite.
    assert!(rounds_plan().t_drv_2_alone());
    let mut with_suite = rounds_plan();
    with_suite.suite = Some(Suite::Full);
    assert!(with_suite.t_drv_2_alone());
    let mut prefix = rounds_plan();
    prefix.filter = Some(String::from("T-DRV"));
    prefix.selection = catalog::select(None, Some("T-DRV")).unwrap();
    assert!(!prefix.t_drv_2_alone());
    assert!(!full_plan().t_drv_2_alone());

    // In the full suite, T-DRV-2 is an error that says how to run it, and nothing loads for
    // it: the guest gets no release, and the harness reads no round.
    let bench = driver_bench();
    collects(
        &bench,
        guest_document(
            json!(true),
            &[("T-SMOKE-1", "passed"), ("T-DRV-1", "passed"), ("T-DRV-2", "error")],
        ),
    );
    let summary =
        run(&bench.runner, &bench.host, &driver_config(), &full_plan(), &bench.dir, false, None);
    assert!(!summary.passed());
    assert_eq!(summary.reason, None, "only the test fails");
    let test = t_drv_2(&summary);
    assert_eq!(test.result, TestResult::Error);
    let message = test.message.as_deref().unwrap();
    assert!(
        message.starts_with(
            "not run: T-DRV-2 runs only in a run of its own (cargo xtask vm-test --filter \
             T-DRV-2)"
        ),
        "{message}"
    );
    assert_eq!(summary.t_drv_2, None);
    assert!(summary.steps.iter().all(|step| step.variant.is_none()));
    assert!(!tests_launch(&bench).contains("--release"));
    assert_eq!(bench.runner.count("restore"), 2);
}

#[test]
fn a_run_of_another_test_has_no_rounds() {
    let bench = driver_bench();
    let summary = run_t_drv_1(&bench);
    assert_eq!(summary.t_drv_2, None);
    let written = serde_json::to_value(&summary).unwrap();
    assert!(written.as_object().unwrap().contains_key("t_drv_2"));
    assert_eq!(written["t_drv_2"], Value::Null);
    assert!(written["steps"].as_array().unwrap().iter().all(|step| step.get("variant").is_none()));
}

#[test]
fn the_archives_of_t_drv_2_are_named_after_the_known_releases() {
    let config = rounds_config();
    let archives = round_archives(&config).unwrap();
    let names: Vec<&str> = archives.iter().map(|archive| archive.name.as_str()).collect();
    assert_eq!(names, NAMES);
    let releases: Vec<&str> = archives.iter().map(|archive| archive.release.as_str()).collect();
    assert_eq!(releases, RELEASES);
    // The release badwire ships comes from [windivert], the others from their variants.
    assert_eq!(archives[0].sha256, PIN);
    assert!(archives[0].archive.ends_with("WinDivert-2.2.2-A.zip"));
    assert_eq!(archives[3].sha256, PINS[3]);
    // A variant whose name is no known release is not one of the rounds.
    let mut config = rounds_config();
    config.windivert.as_mut().unwrap().variants[0].name = String::from("WinDivert-2.2.1-Z");
    let problem = round_archives(&config).unwrap_err();
    assert!(problem.contains("[windivert.variants.\"WinDivert-2.2.1-A\"]"), "{problem}");
    // The release badwire ships comes from [windivert] only: a [windivert] whose archive is
    // named after another release is refused, with no variant table of the shipped name.
    let mut config = rounds_config();
    let windivert = config.windivert.as_mut().unwrap();
    windivert.archive = PathBuf::from("spikes/driver-probe/variants/WinDivert-2.2.1-A.zip");
    let problem = round_archives(&config).unwrap_err();
    assert!(
        problem
            .contains("the release badwire ships, WinDivert-2.2.2-A, comes from [windivert] only"),
        "{problem}"
    );
    assert!(problem.contains("WinDivert-2.2.1-A.zip"), "{problem}");
    assert!(!problem.contains("remove that table"), "{problem}");
    // Nor may one sit beside a correct [windivert]: such a table is refused, not skipped.
    let mut config = rounds_config();
    config.windivert.as_mut().unwrap().variants.push(VariantConfig {
        name: String::from(NAMES[0]),
        archive: PathBuf::from("spikes/driver-probe/variants/WinDivert-2.2.2-A.zip"),
        sha256: PIN.to_owned(),
    });
    let problem = round_archives(&config).unwrap_err();
    assert!(problem.contains("[windivert.variants.\"WinDivert-2.2.2-A\"]"), "{problem}");
    assert!(problem.contains("remove that table"), "{problem}");
    // And a run with it is refused before the VM is touched.
    let bench = rounds_bench(
        enforcing([0, 1, 2, 3, 4].map(|_| json!([]))),
        [0, 1, 2, 3, 4].map(loaded_guest),
    );
    let summary = run(&bench.runner, &bench.host, &config, &rounds_plan(), &bench.dir, false, None);
    assert_rounds_refused(&bench, &summary);
}

#[test]
fn every_call_of_a_t_drv_2_run_has_a_time_limit_and_the_run_step_has_one_rounds_limit() {
    let bench = rounds_bench(
        enforcing([0, 1, 2, 3, 4].map(|_| json!([]))),
        [0, 1, 2, 3, 4].map(loaded_guest),
    );
    let _ = run_rounds(&bench);
    assert!(bench.runner.calls.borrow().iter().all(|script| !script.timeout.is_zero()));
    // badwire-vmtests runs one round at a time: T-DRV-2's limit and the minute for itself.
    assert_eq!(tests_timeout(&rounds_plan()), Duration::from_secs((10 + 1) * 60));
}

#[test]
fn a_block_whose_evidence_is_not_complete_is_a_fault_and_counts_toward_no_verdict() {
    // The open of 2.2.0-A was refused and saved; the saves after it failed, so the file the
    // harness reads is the snapshot from before the cleanup, which never says complete.
    let mut guests = [0, 1, 2, 3, 4].map(|index| blocked_guest(index, 1275));
    let snapshot = refused(RELEASES[2], 1275).replace("\"complete\":true", "\"complete\":false");
    assert!(snapshot.contains("\"complete\":false"));
    guests[2] = (
        round_results("error", "WinDivert 2.2.0-A x64: blocked: the evidence could not be saved"),
        snapshot,
    );
    let bench = rounds_bench(enforcing([0, 1, 2, 3, 4].map(|_| json!([]))), guests);
    let summary = run_rounds(&bench);
    let run = rounds(&summary);
    assert_eq!(run.rounds[2].outcome, Outcome::Error);
    // What the snapshot records stays in the round's entry.
    assert_eq!(run.rounds[2].error_code, Some(1275));
    assert_eq!(run.verdict, RoundsVerdict::Incomplete);
    let reason = summary.reason.as_deref().unwrap();
    assert!(
        reason.starts_with(
            "WinDivert-2.2.0-A: T-DRV-2/WinDivert-2.2.0-A/vm/T-DRV-2/evidence.json is not \
             complete"
        ),
        "{reason}"
    );
    // Evidence without the key is no more complete than evidence that says false.
    let mut guests = [0, 1, 2, 3, 4].map(|index| blocked_guest(index, 1275));
    guests[4].1 = refused(RELEASES[4], 1275).replace("\"complete\":true,", "");
    let bench = rounds_bench(enforcing([0, 1, 2, 3, 4].map(|_| json!([]))), guests);
    let summary = run_rounds(&bench);
    assert_eq!(rounds(&summary).rounds[4].outcome, Outcome::Error);
    assert_eq!(rounds(&summary).verdict, RoundsVerdict::Incomplete);
}

#[test]
fn a_round_lists_the_files_it_collected_from_the_guest() {
    let bench = rounds_bench(
        enforcing([0, 1, 2, 3, 4].map(|_| json!([]))),
        [0, 1, 2, 3, 4].map(loaded_guest),
    );
    let vm = round_dir(&bench, NAMES[1]).join("vm");
    for file in ["eventlog.json", "vmtests.stdout.txt", "vmtests.stderr.txt", "junit.xml"] {
        bench.runner.writes(COLLECT_QUEUES[1], vm.join(file), String::from("{}"));
    }
    let summary = run_rounds(&bench);
    let round = &rounds(&summary).rounds[1];
    let shown = |file: &str| format!("T-DRV-2/WinDivert-2.2.1-A/vm/{file}");
    for file in
        ["eventlog.json", "vmtests.stdout.txt", "vmtests.stderr.txt", "junit.xml", "results.json"]
    {
        assert!(round.artefacts.contains(&shown(file)), "{file}: {:?}", round.artefacts);
        assert!(t_drv_2(&summary).artefacts.contains(&shown(file)), "{file}");
    }
    // A round lists only what it collected: the first wrote no Event Log.
    let first = &rounds(&summary).rounds[0];
    assert!(first.artefacts.contains(&String::from("T-DRV-2/WinDivert-2.2.2-A/vm/results.json")));
    assert!(!first.artefacts.iter().any(|path| path.ends_with("eventlog.json")), "{first:?}");
    // No file is listed twice.
    let mut all = t_drv_2(&summary).artefacts.clone();
    let count = all.len();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), count);
}

#[test]
fn a_round_names_its_own_results_file_when_it_cannot_take_them() {
    let round_file = "T-DRV-2/WinDivert-2.2.1-A/vm/results.json";
    let reason_of = |results: String| {
        let mut guests = [0, 1, 2, 3, 4].map(loaded_guest);
        guests[1].0 = results;
        let bench = rounds_bench(enforcing([0, 1, 2, 3, 4].map(|_| json!([]))), guests);
        let summary = run_rounds(&bench);
        assert_eq!(rounds(&summary).rounds[1].outcome, Outcome::Error);
        summary.reason.unwrap()
    };
    let cases = [
        (String::from("not json"), format!("WinDivert-2.2.1-A: {round_file} is malformed")),
        (
            loaded_guest(1).0.replace("\"id\":\"T-DRV-2\"", "\"id\":\"T-DRV-1\""),
            format!("WinDivert-2.2.1-A: {round_file} has no result for T-DRV-2"),
        ),
        (
            loaded_guest(1).0.replace("\"elevated\":true", "\"elevated\":false"),
            format!("WinDivert-2.2.1-A: badwire-vmtests ran without elevation ({round_file} reads"),
        ),
        (
            loaded_guest(1).0.replace("T-DRV-2/evidence.json", "../evidence.json"),
            format!("WinDivert-2.2.1-A: {round_file} names the artefact \"../evidence.json\""),
        ),
        (
            loaded_guest(1).0.replace("\"elevated\":true,", ""),
            format!(
                "WinDivert-2.2.1-A: {round_file} does not say whether badwire-vmtests ran \
                 elevated (see T-DRV-2/WinDivert-2.2.1-A/vm/vmtests.stderr.txt)"
            ),
        ),
        (
            loaded_guest(1).0.replace("\"schema_version\":1", "\"schema_version\":2"),
            format!("WinDivert-2.2.1-A: {round_file} has schema_version 2"),
        ),
    ];
    for (results, expected) in cases {
        let reason = reason_of(results);
        assert!(reason.starts_with(&expected), "{reason}");
    }
}

#[test]
fn a_round_whose_tests_did_not_start_lists_only_its_event_log() {
    let bench = rounds_bench(
        enforcing([0, 1, 2, 3, 4].map(|_| json!([]))),
        [0, 1, 2, 3, 4].map(loaded_guest),
    );
    // The archive of the second round cannot be unpacked, so its tests never start; its
    // guest still holds files, from the checkpoint, beside the Event Log export.
    bench.runner.set(PAYLOAD_QUEUES[1], vec![Answer::Throw("the archive could not be unpacked")]);
    let vm = round_dir(&bench, NAMES[1]).join("vm");
    for file in ["eventlog.json", "vmtests.stdout.txt", "vmtests.stderr.txt", "junit.xml"] {
        bench.runner.writes(COLLECT_QUEUES[1], vm.join(file), String::from("{}"));
    }
    let summary = run_rounds(&bench);
    let round = &rounds(&summary).rounds[1];
    assert_eq!(round.outcome, Outcome::Error);
    assert!(vm.join("results.json").is_file() && vm.join("junit.xml").is_file());
    let collected: Vec<&String> =
        round.artefacts.iter().filter(|path| path.contains("/vm/")).collect();
    assert_eq!(collected, ["T-DRV-2/WinDivert-2.2.1-A/vm/eventlog.json"], "{:?}", round.artefacts);
    // The collection's detail names the round's folder.
    let collect = summary
        .steps
        .iter()
        .find(|step| step.name == "collect" && step.variant.as_deref() == Some(NAMES[1]))
        .unwrap();
    assert!(
        collect.detail.contains("files copied to T-DRV-2/WinDivert-2.2.1-A/vm/,"),
        "{}",
        collect.detail
    );
    assert!(
        collect.detail.contains(
            "any file in T-DRV-2/WinDivert-2.2.1-A/vm/ other than eventlog.json predates them"
        ),
        "{}",
        collect.detail
    );
}

#[test]
fn a_round_whose_tests_crashed_points_to_its_own_stderr() {
    let bench = rounds_bench(
        enforcing([0, 1, 2, 3, 4].map(|_| json!([]))),
        [0, 1, 2, 3, 4].map(loaded_guest),
    );
    let done = Answer::Json(json!({ "alive": false, "exit_code": "0 \r\n" }));
    let crashed = Answer::Json(json!({ "alive": false, "exit_code": "3" }));
    bench.runner.set("poll", vec![done.clone(), crashed, done]);
    let summary = run_rounds(&bench);
    let run = summary
        .steps
        .iter()
        .find(|step| step.name == "run" && step.variant.as_deref() == Some(NAMES[1]))
        .unwrap();
    assert_eq!(run.result, StepResult::Failed);
    assert_eq!(
        run.detail,
        "badwire-vmtests exited with 3: it crashed or was misused \
         (T-DRV-2/WinDivert-2.2.1-A/vm/vmtests.stderr.txt)"
    );
}
