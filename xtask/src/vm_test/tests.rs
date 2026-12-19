// SPDX-License-Identifier: MIT OR Apache-2.0
//! Tier 1 tests of `vm-test`, through a fake PowerShell runner and a fake host on a virtual
//! clock. Nothing here touches Hyper-V, the network or a real VM.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{Value, json};

use super::*;
use crate::config;

mod driver;

const VM_ID: &str = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
const BASE_MS: i64 = 1_797_260_645_678;

/// One canned answer.
#[derive(Clone)]
enum Answer {
    /// `{"ok": true, "result": ...}`.
    Json(Value),
    /// A caught exception in the envelope.
    Throw(&'static str),
    /// The call could not complete.
    Error(RunError),
    /// A ping whose guest clock is the host's virtual clock plus `offset_ms`.
    Ping { offset_ms: i64, elevated: bool },
}

/// A file the fake runner writes when a script runs: its path and its bytes.
type PlacedFile = (PathBuf, Vec<u8>);

/// Answers each script by name from a queue; the last answer of a queue repeats. Each call
/// advances the shared virtual clock by 1 s, or by the script's time limit when it times out.
/// A route sends the scripts of one name whose text holds a marker to a queue of their own.
struct FakeRunner {
    clock: Rc<Cell<Duration>>,
    answers: RefCell<HashMap<&'static str, VecDeque<Answer>>>,
    /// `(name, marker, queue)`: a script named `name` whose body contains `marker` is answered
    /// from `queue`.
    routes: RefCell<Vec<(&'static str, &'static str, &'static str)>>,
    files: RefCell<HashMap<&'static str, Vec<PlacedFile>>>,
    calls: RefCell<Vec<Script>>,
}

impl FakeRunner {
    fn set(&self, name: &'static str, answers: Vec<Answer>) {
        self.answers.borrow_mut().insert(name, answers.into());
    }

    fn json(&self, name: &'static str, value: Value) {
        self.set(name, vec![Answer::Json(value)]);
    }

    /// Answers the scripts named `name` whose body contains `marker` from the queue `queue`.
    fn route(&self, name: &'static str, marker: &'static str, queue: &'static str) {
        self.routes.borrow_mut().push((name, marker, queue));
    }

    /// The queue that answers `script`.
    fn queue_of(&self, script: &Script) -> &'static str {
        self.routes
            .borrow()
            .iter()
            .find(|(name, marker, _)| *name == script.name && script.body.contains(marker))
            .map_or(script.name, |(_, _, queue)| queue)
    }

    /// How many scripts were answered from the queue `queue`.
    fn count_from(&self, queue: &str) -> usize {
        self.calls.borrow().iter().filter(|script| self.queue_of(script) == queue).count()
    }

    /// Writes `text` to `path` when the script `name` runs, as the copy of `collect` would. A
    /// `name` that is a route's queue writes when a script that route sends there runs.
    fn writes(&self, name: &'static str, path: PathBuf, text: String) {
        self.writes_bytes(name, path, text.into_bytes());
    }

    /// Writes `bytes` to `path` when the script `name` runs: a file that need not be text.
    fn writes_bytes(&self, name: &'static str, path: PathBuf, bytes: Vec<u8>) {
        self.files.borrow_mut().entry(name).or_default().push((path, bytes));
    }

    fn count(&self, name: &str) -> usize {
        self.calls.borrow().iter().filter(|script| script.name == name).count()
    }

    fn names(&self) -> Vec<&'static str> {
        self.calls.borrow().iter().map(|script| script.name).collect()
    }
}

impl Runner for FakeRunner {
    fn run(&self, script: &Script) -> Result<String, RunError> {
        self.calls.borrow_mut().push(script.clone());
        // A routed script writes the files of its route's queue.
        if let Some(files) = self.files.borrow().get(self.queue_of(script)) {
            for (path, text) in files {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent).unwrap();
                }
                fs::write(path, text).unwrap();
            }
        }
        let answer = {
            let mut answers = self.answers.borrow_mut();
            let queue = answers.get_mut(self.queue_of(script));
            match queue {
                Some(queue) if queue.len() > 1 => queue.pop_front(),
                Some(queue) => queue.front().cloned(),
                None => None,
            }
        };
        let advance = |by: Duration| self.clock.set(self.clock.get() + by);
        match answer {
            Some(Answer::Json(value)) => {
                advance(Duration::from_secs(1));
                Ok(json!({ "ok": true, "result": value, "error": null }).to_string())
            }
            Some(Answer::Ping { offset_ms, elevated }) => {
                advance(Duration::from_secs(1));
                let host_ms = BASE_MS + i64::try_from(self.clock.get().as_millis()).unwrap();
                let mut value = ping(host_ms + offset_ms, elevated);
                value["host_before_ms"] = json!(host_ms - 20);
                value["host_after_ms"] = json!(host_ms + 20);
                Ok(json!({ "ok": true, "result": value, "error": null }).to_string())
            }
            Some(Answer::Throw(message)) => {
                advance(Duration::from_secs(1));
                Ok(json!({ "ok": false, "result": null, "error": {
                    "message": message, "type": "T", "id": "I", "access_denied": false } })
                .to_string())
            }
            Some(Answer::Error(error)) => {
                advance(match error {
                    RunError::TimedOut { after } => after,
                    _ => Duration::from_secs(1),
                });
                Err(error)
            }
            None => Err(RunError::Io { message: format!("no canned answer for {}", script.name) }),
        }
    }
}

/// A host on the shared virtual clock.
struct FakeHost {
    clock: Rc<Cell<Duration>>,
    build: RefCell<Result<Built, String>>,
    probes: RefCell<VecDeque<ProbeRun>>,
    probe_calls: RefCell<Vec<Vec<String>>>,
    built: Cell<bool>,
    /// `latest` cannot be made.
    link_fails: Cell<bool>,
    /// `latest` cannot be removed.
    remove_fails: Cell<bool>,
}

impl Host for FakeHost {
    fn now(&self) -> Duration {
        self.clock.get()
    }

    fn utc_ms(&self) -> i64 {
        BASE_MS + i64::try_from(self.clock.get().as_millis()).unwrap()
    }

    fn sleep(&self, duration: Duration) {
        self.clock.set(self.clock.get() + duration);
    }

    fn build(&self, log: &Path) -> Result<Built, String> {
        self.built.set(true);
        fs::write(log, "fake build\n").unwrap();
        self.build.borrow().clone()
    }

    fn probe(&self, _program: &Path, args: &[String], stdout: &Path, stderr: &Path) -> ProbeRun {
        self.probe_calls.borrow_mut().push(args.to_vec());
        let run = self.probes.borrow_mut().pop_front().unwrap_or(ProbeRun {
            code: None,
            stdout: String::new(),
            error: Some(String::from("no canned probe run")),
        });
        fs::write(stdout, &run.stdout).unwrap();
        fs::write(stderr, "").unwrap();
        run
    }

    fn link_latest(&self, root: &Path, run: &Path) -> Result<&'static str, String> {
        self.remove_latest(root)?;
        if self.link_fails.get() {
            // As a copy that stops part-way would: something of this run is left behind.
            fs::create_dir_all(root.join("latest")).unwrap();
            fs::write(root.join("latest").join("harness.log"), "part of this run").unwrap();
            return Err(String::from("could not copy summary.json: the disk is full"));
        }
        copy_dir(run, &root.join("latest")).map(|()| "copy")
    }

    fn remove_latest(&self, root: &Path) -> Result<(), String> {
        if self.remove_fails.get() {
            return Err(format!(
                "could not remove {}: Access is denied.",
                root.join("latest").display()
            ));
        }
        remove_latest(&root.join("latest"))
    }
}

/// A fresh, empty folder under the system's temporary folder.
fn temp_dir(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "badwire-xtask-vmtest-{}-{name}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn config() -> Config {
    config::parse(
        r#"
        [vm]
        name = "win11"
        checkpoint = "clean"
        credential = "badwire-vm"
        [network]
        switch = "badwire-test"
        host_address = "192.168.77.1/24"
        vm_address = "192.168.77.2/24"
        "#,
    )
    .unwrap()
}

fn vm(state: &str) -> Value {
    json!({ "vms": [{
        "id": VM_ID, "name": "win11", "state": state, "generation": 2, "processor_count": 4,
        "memory_startup": 8_589_934_592_u64, "dynamic_memory": false, "checkpoint_type": "Standard",
        "automatic_checkpoints": false, "secure_boot": "On", "secure_boot_template": "MicrosoftWindows",
        "checkpoints": [{ "name": "clean", "id": "11111111-2222-3333-4444-555555555555",
            "snapshot_type": "Standard", "state": "Saved" }],
        "saved_states": [{ "instance_id": "Microsoft:11111111-2222-3333-4444-555555555555",
            "name": "clean", "is_saved": true }],
        "saved_state_error": null,
        "adapters": [
            { "name": "Network Adapter", "switch_name": "Default Switch",
              "switch_id": "c08cb7b8-9b3c-408e-8e30-5e16a3aeb444", "mac": "00155D0000AA" },
            { "name": "Test", "switch_name": "badwire-test", "switch_id": "x", "mac": "00155D010203" },
        ],
    }]})
}

fn probe_document(mode: &str, result: Value) -> String {
    json!({
        "schema_version": 1, "tool": "badwire-probe", "tool_version": "0.0.0", "mode": mode,
        "role": null, "tag": null, "status": "completed", "started_unix_ns": 1, "duration_s": 1.0,
        "clock_drift_ms": 0.0, "result": result,
    })
    .to_string()
}

fn summary_of(p50: f64) -> Value {
    json!({ "count": 10, "min": p50, "mean": p50, "p50": p50, "p99": p50, "max": p50 })
}

fn connect_ok() -> ProbeRun {
    let result = json!({
        "counts": { "success": 10, "refused": 0, "timed_out": 0, "reset": 0, "error": 0 },
        "success_duration_ms": summary_of(0.4),
    });
    ProbeRun { code: Some(0), stdout: probe_document("connect", result), error: None }
}

fn tcp_ok() -> ProbeRun {
    let result = json!({ "end": "completed", "reset": null, "error": null, "frames_sent": 50,
        "frames_received": 50, "rtt_ms": summary_of(0.6) });
    ProbeRun { code: Some(0), stdout: probe_document("tcp", result), error: None }
}

fn guest_results(result: &str) -> String {
    guest_document(json!(true), &[("T-SMOKE-1", result)])
}

/// `results.json` with `elevated` (left out when it is `"absent"`) and one entry per pair.
fn guest_document(elevated: Value, entries: &[(&str, &str)]) -> String {
    let tests: Vec<Value> = entries
        .iter()
        .map(|(id, result)| {
            json!({ "id": id, "result": result, "duration_s": 15.5,
                "message": "loopback: all good", "artefacts": [format!("{id}/loopback-tcp.json")] })
        })
        .collect();
    let mut document = json!({
        "schema_version": 1, "suite": "smoke", "filter": null, "elevated": elevated,
        "tests": tests,
    });
    if elevated == json!("absent") {
        document.as_object_mut().unwrap().remove("elevated");
    }
    document.to_string()
}

/// Makes the fake `collect` copy `text` as `vm/results.json`, and nothing else.
fn collects(bench: &Bench, text: String) {
    bench.runner.files.borrow_mut().clear();
    bench.runner.writes("collect", bench.dir.join("vm").join("results.json"), text);
}

fn ping(utc_ms: i64, elevated: bool) -> Value {
    json!({ "computer": "WIN11", "build": "26100", "user": "WIN11\\tester",
        "elevated": elevated, "utc_ms": utc_ms, "host_before_ms": utc_ms, "host_after_ms": utc_ms })
}

fn hashes() -> Value {
    json!({
        "host": [{ "name": "badwire-probe.exe", "sha256": "AA" }, { "name": "badwire-vmtests.exe", "sha256": "BB" },
            { "name": "badwire.exe", "sha256": "CC" }],
        "guest": [{ "name": "badwire-probe.exe", "sha256": "aa" }, { "name": "badwire-vmtests.exe", "sha256": "BB" },
            { "name": "badwire.exe", "sha256": "cc" }],
    })
}

/// A harness test bench: a VM that does everything right, and a run folder.
struct Bench {
    runner: FakeRunner,
    host: FakeHost,
    root: PathBuf,
    dir: PathBuf,
}

impl Bench {
    fn healthy() -> Self {
        let clock = Rc::new(Cell::new(Duration::ZERO));
        let root = temp_dir("root");
        let dir = root.join("run");
        fs::create_dir_all(&dir).unwrap();
        let runner = FakeRunner {
            clock: Rc::clone(&clock),
            answers: RefCell::new(HashMap::new()),
            routes: RefCell::new(Vec::new()),
            files: RefCell::new(HashMap::new()),
            calls: RefCell::new(Vec::new()),
        };
        runner.json(
            "access",
            json!({ "module_present": true, "token_has_group": true,
            "elevated": false, "listed_member": true, "user": "HOST\\dev", "vmms": "Running",
            "probe": "ok", "probe_error": null }),
        );
        runner.json("vm", vm("Running"));
        runner.json("network", json!({
            "switches": [{ "name": "badwire-test", "switch_type": "Internal" }],
            "host_adapters": [{ "name": "badwire-test", "interfaces": ["vEthernet (badwire-test)"],
                "addresses": [{ "address": "192.168.77.1", "prefix_length": 24, "origin": "Manual",
                    "interface": "vEthernet (badwire-test)", "mac": "00155D0A0B0C" }] }],
        }));
        runner.json(
            "credential",
            json!({ "error_code": 0, "user_name": "tester", "has_password": true }),
        );
        runner.json(
            "direct",
            json!({
                "computer": "WIN11", "build": "26100", "user": "WIN11\\tester", "elevated": true,
                "sshd": { "status": "Running", "start_type": "Automatic" },
                "addresses": [{ "address": "192.168.77.2", "prefix_length": 24, "origin": "Manual",
                    "interface": "Ethernet 2", "mac": "00-15-5D-01-02-03" }],
            }),
        );
        runner.json(
            "restore",
            json!({ "state_before": "Running", "turned_off": true,
            "state": "Saved", "automatic_checkpoints": false }),
        );
        runner.json("start", json!({ "state": "Running" }));
        // The guest clock follows the host's virtual clock: in sync.
        runner.set("ping", vec![Answer::Ping { offset_ms: 0, elevated: true }]);
        runner.json("prepare", hashes());
        runner.json(
            "firewall",
            json!({ "name": "badwire-test-probe-from-host", "enabled": "True",
            "profiles": [{ "alias": "Ethernet 2", "category": "Public" }] }),
        );
        runner.set(
            "launch",
            vec![
                Answer::Json(json!({ "pid": 100, "created": "2026-12-14T15:05:00.0000000Z" })),
                Answer::Json(json!({ "pid": 200, "created": "2026-12-14T15:06:00.0000000Z" })),
            ],
        );
        runner.set(
            "poll",
            vec![
                Answer::Json(json!({ "alive": true, "exit_code": null })),
                Answer::Json(json!({ "alive": false, "exit_code": "0 \r\n" })),
                Answer::Json(json!({ "alive": true, "exit_code": null })),
                Answer::Json(json!({ "alive": false, "exit_code": "0 \r\n" })),
            ],
        );
        let echo = probe_document(
            "echo",
            json!({ "bind": "192.168.77.2:50001",
            "tcp_connections": 11, "tcp_bytes_echoed": 51200, "udp_datagrams_echoed": 0,
            "udp_bytes_echoed": 0 }),
        );
        runner.set(
            "read",
            vec![
                Answer::Json(
                    json!({ "exists": true, "text": "listening on 192.168.77.2:50001\n" }),
                ),
                Answer::Json(json!({ "exists": true, "text": echo })),
            ],
        );
        runner.json(
            "stop",
            json!({ "stopped": ["badwire-vmtests.exe (100)"], "alive": [], "skipped": [] }),
        );
        runner.json("collect", json!({ "events": 12, "files": ["results.json"] }));
        runner.writes("collect", dir.join("vm").join("results.json"), guest_results("passed"));
        let host = FakeHost {
            clock,
            build: RefCell::new(Ok(Built {
                files: vec![
                    PathBuf::from("C:\\b\\badwire-probe.exe"),
                    PathBuf::from("C:\\b\\badwire-vmtests.exe"),
                    PathBuf::from("C:\\b\\badwire.exe"),
                ],
                imports: Vec::new(),
            })),
            probes: RefCell::new(vec![connect_ok(), tcp_ok()].into()),
            probe_calls: RefCell::new(Vec::new()),
            built: Cell::new(false),
            link_fails: Cell::new(false),
            remove_fails: Cell::new(false),
        };
        Self { runner, host, root, dir }
    }

    fn run(&self, suite: Option<Suite>, filter: Option<&str>) -> Summary {
        self.run_with(suite, filter, None)
    }

    /// A run that opened with `stale`, what `open_run` says of a `latest` it could not remove.
    fn run_with(&self, suite: Option<Suite>, filter: Option<&str>, stale: Option<&str>) -> Summary {
        let selection = catalog::select(suite, filter).unwrap();
        let plan = Plan { suite, filter: filter.map(str::to_owned), variant: None, selection };
        run(&self.runner, &self.host, &config(), &plan, &self.dir, false, stale)
    }

    fn smoke(&self) -> Summary {
        self.run(Some(Suite::Smoke), None)
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn step<'a>(summary: &'a Summary, name: &str) -> &'a Step {
    summary
        .steps
        .iter()
        .find(|step| step.name == name)
        .unwrap_or_else(|| panic!("no step {name}: {:?}", summary.steps))
}

fn smoke_test(summary: &Summary) -> &TestReport {
    summary.tests.iter().find(|test| test.id == "T-SMOKE-1").unwrap()
}

#[test]
fn a_healthy_run_passes_every_step_in_order() {
    let bench = Bench::healthy();
    let summary = bench.smoke();
    assert!(summary.passed(), "{summary:#?}");
    assert_eq!(summary.reason, None);
    let names: Vec<&str> = summary.steps.iter().map(|step| step.name).collect();
    assert_eq!(
        names,
        [
            "check", "build", "restore", "start", "wait", "clock", "copy", "firewall", "service",
            "run", "switch", "collect",
        ]
    );
    assert_eq!(step(&summary, "service").result, StepResult::Skipped);
    assert_eq!(summary.windows_build.as_deref(), Some("26100"));
    assert_eq!(summary.started_at, "2026-12-14T15:04:05.678Z");
    let test = smoke_test(&summary);
    assert_eq!(test.result, TestResult::Passed);
    let message = test.message.as_deref().unwrap();
    assert!(message.starts_with("loopback: all good; switch: connect: 10 of 10"), "{message}");
    assert!(message.contains("echo: 11 TCP connections"), "{message}");
    assert!(test.artefacts.contains(&String::from("vm/T-SMOKE-1/loopback-tcp.json")));
    assert!(test.artefacts.contains(&String::from("host/T-SMOKE-1/switch-tcp.json")));
    assert!(test.artefacts.contains(&String::from("vm/T-SMOKE-1/switch-echo.json")));
    // The restore turned the VM off first and started it from Saved.
    assert!(
        step(&summary, "restore")
            .detail
            .contains("the VM was Running, turned off first and is Saved")
    );
    assert_eq!(bench.runner.count("restore"), 1);
    assert_eq!(bench.runner.count("start"), 1);
}

#[test]
fn the_host_only_connects_out_and_targets_the_announced_port() {
    let bench = Bench::healthy();
    let _ = bench.smoke();
    let calls = bench.host.probe_calls.borrow();
    assert_eq!(calls.len(), 2);
    for args in calls.iter() {
        let mode = &args[2];
        assert!(mode == "connect" || mode == "tcp", "{args:?}");
        assert!(
            args.windows(2).any(|pair| pair[0] == "--target" && pair[1] == "192.168.77.2:50001")
        );
        assert!(!args.iter().any(|arg| arg == "echo" || arg == "--bind"), "{args:?}");
    }
    // The listener is in the guest, bound to the VM's address with a port the system picks,
    // and the rule admits only the host's address to it.
    let calls = bench.runner.calls.borrow();
    let launches: Vec<&Script> = calls.iter().filter(|script| script.name == "launch").collect();
    assert!(launches[1].body.contains("echo --bind 192.168.77.2:0 --duration 30"));
    let rule = calls.iter().find(|script| script.name == "firewall").unwrap();
    assert!(rule.body.contains("'192.168.77.2', '192.168.77.1'"));
}

#[test]
fn the_summary_has_the_documented_keys_and_latest_points_at_the_run() {
    let bench = Bench::healthy();
    let mut summary = bench.smoke();
    let latest = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    assert!(latest.ends_with("(copy)"), "{latest}");
    let text = fs::read_to_string(bench.dir.join("summary.json")).unwrap();
    let value: Value = serde_json::from_str(&text).unwrap();
    let sorted = |value: &Value| {
        let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    let mut expected = [
        "schema_version",
        "suite",
        "filter",
        "variant",
        "started_at",
        "ended_at",
        "duration_s",
        "result",
        "reason",
        "windows_build",
        "vm",
        "warnings",
        "steps",
        "tests",
        "t_drv_2",
        "artefacts",
    ];
    expected.sort_unstable();
    assert_eq!(sorted(&value), expected);
    let mut expected = ["id", "result", "duration_s", "message", "artefacts"];
    expected.sort_unstable();
    assert_eq!(sorted(&value["tests"][0]), expected);
    let mut expected = ["name", "result", "duration_s", "detail"];
    expected.sort_unstable();
    assert_eq!(sorted(&value["steps"][0]), expected);
    let mut expected = ["name", "checkpoint"];
    expected.sort_unstable();
    assert_eq!(sorted(&value["vm"]), expected);
    // The file itself lists the keys in the documented order.
    assert!(
        text.starts_with(
            "{\n  \"schema_version\": 1,\n  \"suite\": \"smoke\",\n  \"filter\": null,\n  \
             \"variant\": null,\n  \"started_at\""
        ),
        "{text}"
    );
    // A run without --variant has the key, and it is null.
    assert_eq!(value["variant"], Value::Null);
    assert_eq!(value["result"], "passed");
    assert_eq!(value["suite"], "smoke");
    let copied = fs::read_to_string(bench.root.join("latest").join("summary.json")).unwrap();
    assert_eq!(copied, text);
    assert!(bench.dir.join("junit.xml").is_file());
    let artefacts = value["artefacts"].as_array().unwrap();
    assert!(artefacts.contains(&json!("harness.log")));
    assert!(artefacts.contains(&json!("setup-check.txt")));
    assert!(artefacts.contains(&json!("vm/results.json")));
    let screen = render(&summary, &bench.dir, &latest);
    assert!(screen.contains("PASSED: 1 passed, 0 failed, 0 errors, 0 skipped"), "{screen}");
    assert!(screen.lines().count() < 25, "{screen}");
}

/// The scripts `--check` runs; nothing else may run before it passes.
const CHECK_SCRIPTS: [&str; 5] = ["access", "vm", "network", "credential", "direct"];

fn assert_nothing_changed(bench: &Bench, summary: &Summary) {
    assert!(!summary.passed());
    let reason = summary.reason.as_deref().unwrap();
    assert!(reason.ends_with("nothing was changed"), "{reason}");
    for name in bench.runner.names() {
        assert!(CHECK_SCRIPTS.contains(&name), "{name} ran before the check passed");
    }
    assert!(smoke_test(summary).message.as_deref().unwrap().starts_with("not run: "));
    assert_eq!(smoke_test(summary).result, TestResult::Error);
}

#[test]
fn a_vm_that_is_off_is_refused_without_a_restore() {
    let bench = Bench::healthy();
    bench.runner.json("vm", vm("Off"));
    let summary = bench.smoke();
    assert_nothing_changed(&bench, &summary);
    assert!(summary.reason.as_deref().unwrap().contains("PowerShell Direct: the VM is Off"));
    assert!(!bench.host.built.get(), "nothing is built for a VM that is not ready");
    assert!(fs::read_to_string(bench.dir.join("setup-check.txt")).unwrap().contains("Start-VM"));
}

#[test]
fn a_missing_vm_or_checkpoint_is_refused() {
    let bench = Bench::healthy();
    bench.runner.json("vm", json!({ "vms": [] }));
    let summary = bench.smoke();
    assert_nothing_changed(&bench, &summary);
    assert!(summary.reason.as_deref().unwrap().contains("VM: no VM is named 'win11'"));

    let bench = Bench::healthy();
    let mut no_checkpoint = vm("Running");
    no_checkpoint["vms"][0]["checkpoints"] = json!([]);
    bench.runner.json("vm", no_checkpoint);
    let summary = bench.smoke();
    assert_nothing_changed(&bench, &summary);
    assert!(summary.reason.as_deref().unwrap().contains("Checkpoint: 'win11' has no checkpoint"));
}

#[test]
fn warnings_do_not_stop_the_run_and_are_listed() {
    let bench = Bench::healthy();
    let mut big = vm("Running");
    big["vms"][0]["processor_count"] = json!(16);
    bench.runner.json("vm", big);
    let summary = bench.smoke();
    assert!(summary.passed(), "{:?}", summary.reason);
    assert_eq!(summary.warnings, ["Processors: 16 virtual processors; the reference VM has 4"]);
}

#[test]
fn a_failed_build_is_refused_before_the_restore() {
    let bench = Bench::healthy();
    *bench.host.build.borrow_mut() = Err(String::from("the build failed: error[E0308]"));
    let summary = bench.smoke();
    assert_nothing_changed(&bench, &summary);
    assert_eq!(step(&summary, "build").result, StepResult::Failed);
}

#[test]
fn a_failed_restore_stops_the_run_and_starts_nothing() {
    let bench = Bench::healthy();
    bench.runner.set("restore", vec![Answer::Throw("The operation failed.")]);
    let summary = bench.smoke();
    assert!(!summary.passed());
    assert_eq!(summary.reason.as_deref(), Some("restoring 'clean' failed: The operation failed."));
    assert_eq!(bench.runner.count("start"), 0);
    assert_eq!(bench.runner.count("ping"), 0);
}

#[test]
fn automatic_checkpoints_after_the_restore_keep_the_vm_from_being_started() {
    let bench = Bench::healthy();
    bench.runner.json(
        "restore",
        json!({ "state_before": "Off", "turned_off": false,
        "state": "Saved", "automatic_checkpoints": true }),
    );
    let summary = bench.smoke();
    assert!(summary.reason.as_deref().unwrap().contains("automatic checkpoints are on"));
    assert!(summary.reason.as_deref().unwrap().contains("-AutomaticCheckpointsEnabled $false"));
    assert_eq!(bench.runner.count("start"), 0);
}

#[test]
fn a_vm_running_after_the_restore_is_not_started_again() {
    let bench = Bench::healthy();
    bench.runner.json(
        "restore",
        json!({ "state_before": "Running", "turned_off": true,
        "state": "Running", "automatic_checkpoints": false }),
    );
    let summary = bench.smoke();
    assert!(summary.passed(), "{:?}", summary.reason);
    assert_eq!(step(&summary, "start").result, StepResult::Skipped);
    assert_eq!(bench.runner.count("start"), 0);
}

#[test]
fn a_vm_off_after_the_restore_is_started() {
    let bench = Bench::healthy();
    bench.runner.json(
        "restore",
        json!({ "state_before": "Off", "turned_off": false,
        "state": "Off", "automatic_checkpoints": false }),
    );
    let summary = bench.smoke();
    assert!(summary.passed(), "{:?}", summary.reason);
    assert!(step(&summary, "start").detail.starts_with("started from Off"));
}

#[test]
fn powershell_direct_that_never_answers_fails_after_the_boot_deadline() {
    let bench = Bench::healthy();
    bench
        .runner
        .set("ping", vec![Answer::Error(RunError::TimedOut { after: Duration::from_secs(60) })]);
    let summary = bench.smoke();
    let reason = summary.reason.as_deref().unwrap();
    assert!(
        reason.starts_with("PowerShell Direct did not answer within 300 s after the restore"),
        "{reason}"
    );
    // It never answered, so there is nothing for the watchdog to restore.
    assert_eq!(bench.runner.count("restore"), 1);
    assert!(bench.host.now() >= BOOT_DEADLINE);
    assert!(bench.host.now() < BOOT_DEADLINE + Duration::from_secs(120));
}

#[test]
fn powershell_direct_answering_late_is_waited_for() {
    let bench = Bench::healthy();
    bench.runner.set(
        "ping",
        vec![
            Answer::Throw("The virtual machine is not in a valid state to perform the operation."),
            Answer::Throw("The credential is invalid."),
            Answer::Ping { offset_ms: -300, elevated: true },
        ],
    );
    let summary = bench.smoke();
    assert!(summary.passed(), "{:?}", summary.reason);
}

#[test]
fn a_session_that_is_not_elevated_fails() {
    let bench = Bench::healthy();
    bench.runner.set("ping", vec![Answer::Ping { offset_ms: 0, elevated: false }]);
    let summary = bench.smoke();
    assert!(summary.reason.as_deref().unwrap().contains("is not elevated"));
    assert_eq!(bench.runner.count("prepare"), 0);
}

#[test]
fn a_guest_clock_that_stays_behind_fails_after_the_clock_deadline() {
    let bench = Bench::healthy();
    // The restored guest wakes an hour behind and never catches up.
    bench.runner.set("ping", vec![Answer::Ping { offset_ms: -3_600_000, elevated: true }]);
    let summary = bench.smoke();
    let reason = summary.reason.as_deref().unwrap();
    assert!(reason.starts_with("the guest's clock is 3600.0 s behind the host's"), "{reason}");
    assert!(reason.contains("(at most 3600.0 s off counting the call's round trip)"), "{reason}");
    assert!(reason.contains("after 120 s of waiting"), "{reason}");
    assert!(reason.contains("The harness never sets a clock"), "{reason}");
    assert_eq!(bench.runner.count("prepare"), 0);
    for script in bench.runner.calls.borrow().iter() {
        for word in ["Set-Date", "w32tm", "SetSystemTime"] {
            assert!(!script.body.contains(word), "{} contains {word}", script.name);
        }
    }
}

#[test]
fn a_guest_clock_that_catches_up_passes() {
    let bench = Bench::healthy();
    bench.runner.set(
        "ping",
        vec![
            Answer::Ping { offset_ms: -3_600_000, elevated: true },
            Answer::Ping { offset_ms: -3_600_000, elevated: true },
            Answer::Ping { offset_ms: 1_500, elevated: true },
        ],
    );
    let summary = bench.smoke();
    assert!(summary.passed(), "{:?}", summary.reason);
    let detail = &step(&summary, "clock").detail;
    assert!(detail.starts_with("the guest's clock is 1500 ms from the host's, at most 1520 ms"));
}

#[test]
fn a_slow_round_trip_cannot_pass_the_clock_check() {
    let bench = Bench::healthy();
    // The guest's reading falls between the host's, but the call took 5 s, so the guest's
    // clock may be up to 2.5 s off: more than the tolerance.
    bench.runner.json(
        "ping",
        json!({ "computer": "WIN11", "build": "26100", "user": "WIN11\\tester",
            "elevated": true, "utc_ms": BASE_MS + 2_500, "host_before_ms": BASE_MS,
            "host_after_ms": BASE_MS + 5_000 }),
    );
    let summary = bench.smoke();
    let reason = summary.reason.as_deref().unwrap();
    assert!(reason.starts_with("the guest's clock is 0.0 s ahead of the host's (at most 2.5 s"));
}

#[test]
fn clock_readings_bound_the_offset_by_the_round_trip() {
    let reading = |before, after, guest| {
        let r = clock_reading(before, after, guest);
        (r.estimate_ms, r.worst_ms)
    };
    assert_eq!(reading(1000, 3000, 2000), (0, 1000));
    assert_eq!(reading(1000, 1000, 1000), (0, 0));
    assert_eq!(reading(1000, 3000, 400), (-1600, 2600));
    assert_eq!(reading(1000, 3000, 3500), (1500, 2500));
    assert_eq!(reading(3000, 1000, 3500), (1500, 2500), "readings out of order");
    // Extreme values from a broken guest saturate instead of overflowing or panicking.
    assert_eq!(reading(0, 0, i64::MIN), (i64::MIN, 9_223_372_036_854_775_808));
    assert_eq!(reading(i64::MIN, i64::MAX, 0).1, 9_223_372_036_854_775_808);
}

#[test]
fn a_copy_that_differs_or_fails_stops_the_run() {
    let bench = Bench::healthy();
    let mut bad = hashes();
    bad["guest"][1]["sha256"] = json!("CC");
    bench.runner.json("prepare", bad);
    let summary = bench.smoke();
    assert_eq!(
        summary.reason.as_deref(),
        Some("badwire-vmtests.exe differs in the VM after the copy (SHA-256)")
    );
    assert_eq!(bench.runner.count("launch"), 0);

    let bench = Bench::healthy();
    bench.runner.set("prepare", vec![Answer::Throw("There is not enough space on the disk.")]);
    let summary = bench.smoke();
    assert_eq!(
        summary.reason.as_deref(),
        Some("copying the binaries failed: There is not enough space on the disk.")
    );
}

#[test]
fn a_vm_that_stops_answering_during_the_tests_is_restored_by_the_watchdog() {
    let bench = Bench::healthy();
    bench.runner.set(
        "poll",
        vec![
            Answer::Json(json!({ "alive": true, "exit_code": null })),
            Answer::Error(RunError::TimedOut { after: Duration::from_secs(60) }),
        ],
    );
    let summary = bench.smoke();
    let reason = summary.reason.as_deref().unwrap();
    assert!(
        reason.starts_with("the VM stopped answering (polling the VM gave no answer within 60 s)"),
        "{reason}"
    );
    assert!(
        reason.ends_with(
            "the checkpoint 'clean' was restored and the VM left Saved: start it (Start-VM) \
             before the next run"
        ),
        "{reason}"
    );
    assert_eq!(bench.runner.count("restore"), 2);
    assert_eq!(bench.runner.count("collect"), 0);
    assert_eq!(step(&summary, "watchdog").result, StepResult::Ok);
    assert_eq!(smoke_test(&summary).result, TestResult::Error);
}

#[test]
fn poll_errors_for_longer_than_the_watchdog_also_restore() {
    let bench = Bench::healthy();
    bench.runner.set(
        "poll",
        vec![
            Answer::Json(json!({ "alive": true, "exit_code": null })),
            Answer::Throw("The pipe has been ended."),
        ],
    );
    let summary = bench.smoke();
    assert!(summary.reason.as_deref().unwrap().starts_with("the VM stopped answering"));
    assert_eq!(bench.runner.count("restore"), 2);
    // Errors were retried every 10 s until 60 s had passed since the last answer.
    assert!(bench.runner.count("poll") >= 5, "{}", bench.runner.count("poll"));
}

#[test]
fn a_test_binary_that_crashes_leaves_its_tests_in_error() {
    let bench = Bench::healthy();
    bench.runner.set(
        "poll",
        vec![
            Answer::Json(json!({ "alive": false, "exit_code": "-1073741819\r\n" })),
            Answer::Json(json!({ "alive": false, "exit_code": "0" })),
        ],
    );
    bench.runner.files.borrow_mut().clear();
    let summary = bench.smoke();
    assert_eq!(step(&summary, "run").result, StepResult::Failed);
    assert!(step(&summary, "run").detail.contains("exited with -1073741819"));
    let test = smoke_test(&summary);
    assert_eq!(test.result, TestResult::Error);
    assert!(
        test.message
            .as_deref()
            .unwrap()
            .starts_with("no vm/results.json (badwire-vmtests exited with -1073741819)")
    );
    assert!(!summary.passed());
    assert_eq!(bench.runner.count("collect"), 1, "results are still collected");
}

#[test]
fn a_test_binary_killed_without_an_exit_code_is_reported() {
    let bench = Bench::healthy();
    bench.runner.set(
        "poll",
        vec![
            Answer::Json(json!({ "alive": false, "exit_code": null })),
            Answer::Json(json!({ "alive": false, "exit_code": "0" })),
        ],
    );
    let summary = bench.smoke();
    assert!(step(&summary, "run").detail.starts_with("badwire-vmtests ended without an exit code"));
}

#[test]
fn a_test_binary_that_hangs_is_stopped_at_the_suite_limit() {
    let bench = Bench::healthy();
    bench.runner.set("poll", vec![Answer::Json(json!({ "alive": true, "exit_code": null }))]);
    let summary = bench.smoke();
    let reason = summary.reason.as_deref().unwrap();
    assert_eq!(
        reason,
        "the process did not finish within 900 s; 1 of its processes in the VM was stopped: \
         badwire-vmtests.exe (100)"
    );
    assert_eq!(bench.runner.count("stop"), 1);
    assert_eq!(bench.runner.count("collect"), 1);
    assert_eq!(bench.runner.count("restore"), 1, "a VM that answers is not restored");
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
}

#[test]
fn a_process_that_survives_the_stop_is_named_and_the_evidence_called_partial() {
    // The test binary hangs, and one of the two processes is still there after the stop.
    let bench = Bench::healthy();
    bench.runner.set("poll", vec![Answer::Json(json!({ "alive": true, "exit_code": null }))]);
    bench.runner.json(
        "stop",
        json!({
            "stopped": ["badwire-vmtests.exe (100)"],
            "alive": ["badwire-probe.exe (104)"],
            "skipped": [],
        }),
    );
    let summary = bench.smoke();
    assert_eq!(
        summary.reason.as_deref().unwrap(),
        "the process did not finish within 900 s; 1 of its processes in the VM still runs \
         after it was told to stop: badwire-probe.exe (104); 1 is gone: badwire-vmtests.exe \
         (100); what is collected from the VM may be partial"
    );
    // The evidence is collected all the same, and the summary warns of it.
    assert_eq!(bench.runner.count("collect"), 1);
    assert_eq!(
        summary.warnings,
        ["badwire-probe.exe (104) still runs in the VM after it was told to stop: what is \
          collected from the VM may be partial"]
    );
}

#[test]
fn the_stop_says_what_it_found() {
    let process = |id: u32, name: &str| format!("{name} ({id})");
    let nothing = Stopped { stopped: vec![], alive: vec![], skipped: vec![] };
    assert_eq!(nothing.message(), "none of its processes ran in the VM any more");
    assert_eq!(nothing.survivors(), None);
    let both = Stopped {
        stopped: vec![process(1, "a.exe"), process(2, "b.exe")],
        alive: vec![],
        skipped: vec![],
    };
    assert_eq!(both.message(), "2 of its processes in the VM were stopped: a.exe (1), b.exe (2)");
    assert_eq!(both.survivors(), None);
    let neither = Stopped {
        stopped: vec![],
        alive: vec![process(1, "a.exe"), String::from("process 2")],
        skipped: vec![],
    };
    assert_eq!(
        neither.message(),
        "2 of its processes in the VM still run after they were told to stop: a.exe (1), \
         process 2; none is gone; what is collected from the VM may be partial"
    );
    assert_eq!(neither.survivors().as_deref(), Some("a.exe (1), process 2"));
}

/// A process that was not told to stop, because its ID named another process by then, is not
/// said to be stopped, and is no survivor: nothing says the listed process still runs.
#[test]
fn the_stop_says_which_processes_it_left_alone() {
    let process = |id: u32, name: &str| format!("{name} ({id})");
    let why = "just before the stop the process with that ID did not have the creation time \
               and program path listed";
    let only = Stopped { stopped: vec![], alive: vec![], skipped: vec![process(7, "c.exe")] };
    assert_eq!(
        only.message(),
        format!(
            "none of its processes in the VM was stopped; 1 was not told to stop, because \
             {why}: c.exe (7)"
        )
    );
    assert_eq!(only.survivors(), None);
    let gone = Stopped {
        stopped: vec![process(1, "a.exe")],
        alive: vec![],
        skipped: vec![process(7, "c.exe"), process(8, "d.exe")],
    };
    assert_eq!(
        gone.message(),
        format!(
            "1 of its processes in the VM was stopped: a.exe (1); 2 were not told to stop, \
             because {why}: c.exe (7), d.exe (8)"
        )
    );
    assert_eq!(gone.survivors(), None);
    let all = Stopped {
        stopped: vec![process(1, "a.exe")],
        alive: vec![process(2, "b.exe")],
        skipped: vec![process(7, "c.exe")],
    };
    assert_eq!(
        all.message(),
        format!(
            "1 of its processes in the VM still runs after it was told to stop: b.exe (2); 1 \
             is gone: a.exe (1); 1 was not told to stop, because {why}: c.exe (7); what is \
             collected from the VM may be partial"
        )
    );
    assert_eq!(all.survivors().as_deref(), Some("b.exe (2)"));
}

#[test]
fn missing_or_malformed_results_are_errors() {
    let bench = Bench::healthy();
    bench.runner.files.borrow_mut().clear();
    bench.runner.writes(
        "collect",
        bench.dir.join("vm").join("results.json"),
        String::from("{ not json"),
    );
    let summary = bench.smoke();
    let test = smoke_test(&summary);
    assert_eq!(test.result, TestResult::Error);
    assert!(test.message.as_deref().unwrap().starts_with("vm/results.json is malformed"));

    let bench = Bench::healthy();
    bench.runner.files.borrow_mut().clear();
    bench.runner.writes(
        "collect",
        bench.dir.join("vm").join("results.json"),
        guest_document(json!(true), &[]),
    );
    let summary = bench.smoke();
    assert_eq!(
        smoke_test(&summary).message.as_deref().unwrap().split(';').next(),
        Some("vm/results.json has no result for it")
    );
}

#[test]
fn a_failed_collection_is_recorded_and_the_results_become_errors() {
    let bench = Bench::healthy();
    bench.runner.files.borrow_mut().clear();
    bench.runner.set("collect", vec![Answer::Throw("Access is denied.")]);
    let summary = bench.smoke();
    assert_eq!(step(&summary, "collect").result, StepResult::Failed);
    assert_eq!(smoke_test(&summary).result, TestResult::Error);
}

#[test]
fn a_failing_loopback_part_fails_the_test() {
    let bench = Bench::healthy();
    bench.runner.files.borrow_mut().clear();
    bench.runner.writes(
        "collect",
        bench.dir.join("vm").join("results.json"),
        guest_results("failed"),
    );
    let summary = bench.smoke();
    assert_eq!(smoke_test(&summary).result, TestResult::Failed);
    assert_eq!(summary.reason, None);
    assert!(!summary.passed());
}

#[test]
fn a_failing_switch_part_fails_the_test() {
    let bench = Bench::healthy();
    let refused = json!({
        "counts": { "success": 0, "refused": 0, "timed_out": 10, "reset": 0, "error": 0 },
        "success_duration_ms": null,
    });
    *bench.host.probes.borrow_mut() =
        vec![ProbeRun { code: Some(0), stdout: probe_document("connect", refused), error: None }]
            .into();
    let summary = bench.smoke();
    let test = smoke_test(&summary);
    assert_eq!(test.result, TestResult::Failed);
    assert!(
        test.message
            .as_deref()
            .unwrap()
            .contains("switch: connect: 0 of 10 attempts succeeded (10 timed_out)")
    );
    assert_eq!(bench.runner.count("stop"), 1, "the echo server is stopped");
    assert_eq!(step(&summary, "switch").result, StepResult::Failed);
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    // What the stop found is part of the step's detail, after what the part found.
    let detail = &step(&summary, "switch").detail;
    assert!(detail.starts_with("switch: connect: 0 of 10 attempts succeeded"), "{detail}");
    assert!(
        detail.ends_with("; 1 of its processes in the VM was stopped: badwire-vmtests.exe (100)"),
        "{detail}"
    );

    // An echo server that survives the stop holds its files open: the summary warns.
    let bench = Bench::healthy();
    let refused = json!({
        "attempts": 10, "succeeded": 0,
        "failed_by_kind": { "refused": 0, "reset": 0, "timed_out": 10, "other": 0 },
        "success_duration_ms": null,
    });
    *bench.host.probes.borrow_mut() =
        vec![ProbeRun { code: Some(0), stdout: probe_document("connect", refused), error: None }]
            .into();
    bench.runner.json(
        "stop",
        json!({ "stopped": [], "alive": ["badwire-probe.exe (104)"], "skipped": [] }),
    );
    let summary = bench.smoke();
    assert_eq!(step(&summary, "switch").result, StepResult::Failed);
    assert_eq!(
        summary.warnings,
        ["badwire-probe.exe (104) still runs in the VM after it was told to stop: what is \
          collected from the VM may be partial"]
    );
    let detail = &step(&summary, "switch").detail;
    assert!(detail.contains("; 1 of its processes in the VM still runs after it was"), "{detail}");
}

/// The stop after a switch part that did not pass says what it found in the step's detail: a
/// process it left alone, and a stop whose answer was an error, are named nowhere else.
#[test]
fn the_stop_after_a_failing_switch_part_says_what_it_found() {
    let failing = || {
        let bench = Bench::healthy();
        let refused = json!({
            "counts": { "success": 0, "refused": 0, "timed_out": 10, "reset": 0, "error": 0 },
            "success_duration_ms": null,
        });
        *bench.host.probes.borrow_mut() = vec![ProbeRun {
            code: Some(0),
            stdout: probe_document("connect", refused),
            error: None,
        }]
        .into();
        bench
    };

    // A process the stop left alone, because its ID named another process by then.
    let bench = failing();
    bench.runner.json(
        "stop",
        json!({ "stopped": [], "alive": [], "skipped": ["badwire-probe.exe (104)"] }),
    );
    let summary = bench.smoke();
    let switch = step(&summary, "switch");
    assert_eq!(switch.result, StepResult::Failed);
    assert!(switch.detail.starts_with("switch: connect: 0 of 10 attempts"), "{}", switch.detail);
    assert!(
        switch.detail.ends_with(
            "; none of its processes in the VM was stopped; 1 was not told to stop, because \
             just before the stop the process with that ID did not have the creation time and \
             program path listed: badwire-probe.exe (104)"
        ),
        "{}",
        switch.detail
    );
    // The test's own message is the part's, without the stop.
    let message = smoke_test(&summary).message.as_deref().unwrap();
    assert!(!message.contains("told to stop"), "{message}");

    // A stop whose answer is an error: the run goes on, and the step says so.
    let bench = failing();
    bench.runner.set("stop", vec![Answer::Throw("Access is denied.")]);
    let summary = bench.smoke();
    let switch = step(&summary, "switch");
    assert_eq!(switch.result, StepResult::Failed);
    assert!(
        switch.detail.contains("; stopping the processes in the VM failed: "),
        "{}",
        switch.detail
    );
    assert!(switch.detail.contains("Access is denied."), "{}", switch.detail);
    assert!(step(&summary, "collect").result == StepResult::Ok, "the run went on");
}

#[test]
fn an_echo_server_that_never_announces_is_an_error() {
    let bench = Bench::healthy();
    bench.runner.set("read", vec![Answer::Json(json!({ "exists": true, "text": "" }))]);
    let summary = bench.smoke();
    let test = smoke_test(&summary);
    assert_eq!(test.result, TestResult::Error);
    assert!(test.message.as_deref().unwrap().contains("did not announce its address within 30 s"));
    assert!(bench.host.probe_calls.borrow().is_empty());
    assert_eq!(bench.runner.count("stop"), 1, "the echo server is stopped before collect");
}

#[test]
fn a_suite_or_a_filter_goes_to_the_guest_as_it_was_given() {
    // The full suite, which holds a driver test, is in `driver.rs`.
    let bench = Bench::healthy();
    let summary = bench.smoke();
    assert!(summary.passed(), "{:?}", summary.reason);
    assert_eq!(summary.tests.len(), 1);
    let launch =
        bench.runner.calls.borrow().iter().find(|s| s.name == "launch").unwrap().body.clone();
    assert!(launch.contains("--suite smoke --out C:\\badwire-test\\results"), "{launch}");
    // The guest's driver guard compares the VM's ID, from the setup check, with its own.
    assert!(launch.contains(&format!("badwire-probe.exe --vm-id {VM_ID}")), "{launch}");
    // No driver test: no WinDivert folder.
    assert!(!launch.contains("--windivert"), "{launch}");

    let bench = Bench::healthy();
    let summary = bench.run(None, Some("T-SMOKE-1"));
    assert_eq!(summary.suite, None);
    assert_eq!(summary.filter.as_deref(), Some("T-SMOKE-1"));
    let launch =
        bench.runner.calls.borrow().iter().find(|s| s.name == "launch").unwrap().body.clone();
    assert!(launch.contains("--filter T-SMOKE-1 --out"), "{launch}");
}

#[test]
fn every_call_has_a_time_limit_and_only_guest_scripts_read_the_password() {
    let bench = Bench::healthy();
    let _ = bench.smoke();
    let guest =
        ["direct", "ping", "prepare", "firewall", "launch", "poll", "read", "stop", "collect"];
    for script in bench.runner.calls.borrow().iter() {
        assert!(script.timeout > Duration::ZERO, "{}", script.name);
        let reads = script.body.contains("[BadwireCredential]::Password(");
        assert_eq!(reads, guest.contains(&script.name), "{}", script.name);
    }
}

#[test]
fn dates_are_formatted_in_utc() {
    assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(rfc3339(BASE_MS), "2026-12-14T15:04:05.678Z");
    assert_eq!(rfc3339(951_868_799_000), "2000-02-29T23:59:59.000Z");
    assert_eq!(folder_name(BASE_MS), "2026-12-14T15-04-05Z");
}

#[test]
fn run_folders_never_collide() {
    let root = temp_dir("folders");
    let first = create_run_dir(&root, BASE_MS).unwrap();
    let second = create_run_dir(&root, BASE_MS).unwrap();
    assert!(first.ends_with("2026-12-14T15-04-05Z"));
    assert!(second.ends_with("2026-12-14T15-04-05Z-2"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_copied_latest_is_replaced_and_its_source_kept() {
    let root = temp_dir("latest-copy");
    let first = root.join("one");
    fs::create_dir_all(first.join("vm")).unwrap();
    fs::write(first.join("vm").join("a.txt"), "1").unwrap();
    copy_dir(&first, &root.join("latest")).unwrap();
    let second = root.join("two");
    fs::create_dir_all(&second).unwrap();
    fs::write(second.join("summary.json"), "2").unwrap();
    remove_latest(&root.join("latest")).unwrap();
    copy_dir(&second, &root.join("latest")).unwrap();
    assert_eq!(fs::read_to_string(root.join("latest").join("summary.json")).unwrap(), "2");
    assert!(!root.join("latest").join("vm").exists());
    assert_eq!(fs::read_to_string(first.join("vm").join("a.txt")).unwrap(), "1");
    let _ = fs::remove_dir_all(&root);
}

/// Creates real junctions with the real `powershell.exe`, under the temporary folder. No
/// administrator rights or developer mode are needed.
#[cfg(windows)]
#[test]
fn latest_is_a_junction_that_is_replaced_without_touching_its_target() {
    let root = temp_dir("latest-junction");
    let first = root.join("run-1");
    fs::create_dir_all(&first).unwrap();
    fs::write(first.join("summary.json"), "first").unwrap();
    let second = root.join("run-2");
    fs::create_dir_all(&second).unwrap();
    fs::write(second.join("summary.json"), "second").unwrap();
    let powershell = WindowsPowerShell::new();
    assert_eq!(link_latest(&powershell, &root, &first), Ok("junction"));
    let latest = root.join("latest");
    assert!(fs::symlink_metadata(&latest).unwrap().file_type().is_symlink());
    assert_eq!(fs::read_to_string(latest.join("summary.json")).unwrap(), "first");
    assert_eq!(link_latest(&powershell, &root, &second), Ok("junction"));
    assert_eq!(fs::read_to_string(latest.join("summary.json")).unwrap(), "second");
    assert_eq!(
        fs::read_to_string(first.join("summary.json")).unwrap(),
        "first",
        "the old run is intact"
    );
    let _ = fs::remove_dir(&latest);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_failed_step_fails_the_run_even_when_the_results_say_passed() {
    // The binary crashed on its way out, after writing results that say passed.
    let bench = Bench::healthy();
    bench.runner.set(
        "poll",
        vec![
            Answer::Json(json!({ "alive": false, "exit_code": "-1073741819" })),
            Answer::Json(json!({ "alive": false, "exit_code": "0" })),
        ],
    );
    let summary = bench.smoke();
    assert_eq!(smoke_test(&summary).result, TestResult::Passed);
    assert_eq!(step(&summary, "run").result, StepResult::Failed);
    assert!(!summary.passed());

    // The collection copied passing results, then failed.
    let bench = Bench::healthy();
    bench.runner.set("collect", vec![Answer::Throw("Access is denied.")]);
    let summary = bench.smoke();
    assert_eq!(smoke_test(&summary).result, TestResult::Passed);
    assert_eq!(step(&summary, "collect").result, StepResult::Failed);
    assert!(!summary.passed());
}

#[test]
fn an_implemented_test_the_guest_skipped_is_an_error() {
    let bench = Bench::healthy();
    bench.runner.files.borrow_mut().clear();
    bench.runner.writes(
        "collect",
        bench.dir.join("vm").join("results.json"),
        guest_results("skipped"),
    );
    let summary = bench.smoke();
    let test = smoke_test(&summary);
    assert_eq!(test.result, TestResult::Error);
    assert!(test.message.as_deref().unwrap().starts_with("badwire-vmtests skipped it"));
    assert!(!summary.passed());
}

#[test]
fn guest_artefacts_must_stay_in_the_results_folder() {
    assert_eq!(
        guest_artefacts(
            &[String::from("T-SMOKE-1/a.json"), String::from("T-SMOKE-1\\b.txt")],
            "vm/results.json"
        ),
        Ok(vec![String::from("vm/T-SMOKE-1/a.json"), String::from("vm/T-SMOKE-1/b.txt")])
    );
    for bad in ["../x", "a/../../x", "/etc/x", "C:\\x", "\\\\server\\share", "a//b", "./a", ""] {
        let refused = guest_artefacts(&[String::from(bad)], "vm/results.json").unwrap_err();
        assert!(refused.starts_with("vm/results.json names the artefact "), "{refused}");
    }
    let bench = Bench::healthy();
    bench.runner.files.borrow_mut().clear();
    bench.runner.writes(
        "collect",
        bench.dir.join("vm").join("results.json"),
        guest_results("passed").replace("T-SMOKE-1/loopback-tcp.json", "../../secret"),
    );
    let summary = bench.smoke();
    assert_eq!(smoke_test(&summary).result, TestResult::Error);
}

#[test]
fn results_of_another_schema_are_errors() {
    let bench = Bench::healthy();
    bench.runner.files.borrow_mut().clear();
    bench.runner.writes(
        "collect",
        bench.dir.join("vm").join("results.json"),
        guest_results("passed").replace("\"schema_version\":1", "\"schema_version\":2"),
    );
    let summary = bench.smoke();
    let message = smoke_test(&summary).message.clone().unwrap();
    assert!(message.starts_with("vm/results.json has schema_version 2, expected 1"), "{message}");
}

#[test]
fn a_vm_that_stops_answering_after_another_failure_is_still_restored() {
    // The tests hang past the suite limit, then the VM stops answering during the collection.
    let bench = Bench::healthy();
    bench.runner.set("poll", vec![Answer::Json(json!({ "alive": true, "exit_code": null }))]);
    bench.runner.set(
        "collect",
        vec![Answer::Error(RunError::TimedOut { after: Duration::from_secs(300) })],
    );
    let summary = bench.smoke();
    assert_eq!(bench.runner.count("restore"), 2, "the watchdog restored the VM");
    // The first reason comes first; the collection's own failure does not hide it.
    let reason = summary.reason.as_deref().unwrap();
    assert!(reason.starts_with("the process did not finish within 900 s; "), "{reason}");
    assert!(
        reason.contains("; then the VM stopped answering (collecting the results gave no answer"),
        "{reason}"
    );

    // The VM stops answering when the harness stops the hung tests.
    let bench = Bench::healthy();
    bench.runner.set("poll", vec![Answer::Json(json!({ "alive": true, "exit_code": null }))]);
    bench
        .runner
        .set("stop", vec![Answer::Error(RunError::TimedOut { after: Duration::from_secs(60) })]);
    let summary = bench.smoke();
    assert_eq!(bench.runner.count("restore"), 2, "the watchdog restored the VM");
    let reason = summary.reason.as_deref().unwrap();
    assert!(reason.contains("stopping it got no answer"), "{reason}");
}

#[test]
fn a_copy_that_gets_no_answer_starts_the_watchdog() {
    let bench = Bench::healthy();
    bench.runner.set(
        "prepare",
        vec![Answer::Error(RunError::TimedOut { after: Duration::from_secs(300) })],
    );
    let summary = bench.smoke();
    assert_eq!(bench.runner.count("restore"), 2);
    let reason = summary.reason.as_deref().unwrap();
    assert!(
        reason.starts_with(
            "the VM stopped answering (copying the binaries gave no answer within 300 s)"
        ),
        "{reason}"
    );
}

#[test]
fn a_watchdog_restore_that_fails_is_reported() {
    let bench = Bench::healthy();
    bench.runner.set(
        "restore",
        vec![
            Answer::Json(json!({ "state_before": "Running", "turned_off": true,
                "state": "Saved", "automatic_checkpoints": false })),
            Answer::Throw("The operation failed."),
        ],
    );
    bench
        .runner
        .set("poll", vec![Answer::Error(RunError::TimedOut { after: Duration::from_secs(60) })]);
    let summary = bench.smoke();
    assert_eq!(step(&summary, "watchdog").result, StepResult::Failed);
    let reason = summary.reason.as_deref().unwrap();
    assert!(
        reason.ends_with("and restoring the checkpoint 'clean' failed too: The operation failed."),
        "{reason}"
    );
}

#[test]
fn a_restore_that_times_out_or_a_start_that_fails_stops_the_run() {
    let bench = Bench::healthy();
    bench.runner.set(
        "restore",
        vec![Answer::Error(RunError::TimedOut { after: Duration::from_secs(300) })],
    );
    let summary = bench.smoke();
    // A timeout says that the VM's state is unknown: Hyper-V may still be restoring it.
    let reason = summary.reason.as_deref().unwrap_or_default();
    assert!(reason.starts_with("restoring 'clean' failed: no answer within 300 s; "), "{reason}");
    assert!(reason.contains("may be off or part-way restored"), "{reason}");
    assert_eq!(bench.runner.count("restore"), 1);
    assert_eq!(bench.runner.count("start"), 0);

    let bench = Bench::healthy();
    bench.runner.set("start", vec![Answer::Throw("The virtual machine could not be started.")]);
    let summary = bench.smoke();
    let reason = summary.reason.as_deref().unwrap_or_default();
    let start = "starting the VM failed: The virtual machine could not be started.; the restore";
    assert!(reason.starts_with(start), "{reason}");
    assert!(reason.ends_with("so it may not be running"), "{reason}");
    assert_eq!(bench.runner.count("ping"), 0);

    let bench = Bench::healthy();
    bench.runner.json("start", json!({ "state": "Paused" }));
    let summary = bench.smoke();
    assert_eq!(summary.reason.as_deref(), Some("Start-VM left the VM Paused"));
}

#[test]
fn a_firewall_rule_that_cannot_be_added_stops_the_run() {
    let bench = Bench::healthy();
    bench.runner.set("firewall", vec![Answer::Throw("Access is denied.")]);
    let summary = bench.smoke();
    assert_eq!(
        summary.reason.as_deref(),
        Some("adding the firewall rule failed: Access is denied.")
    );
    assert_eq!(bench.runner.count("launch"), 0);

    let bench = Bench::healthy();
    bench.runner.json(
        "firewall",
        json!({ "name": "badwire-test-probe-from-host", "enabled": "False", "profiles": [] }),
    );
    let summary = bench.smoke();
    assert_eq!(
        summary.reason.as_deref(),
        Some("the rule badwire-test-probe-from-host reads Enabled False")
    );
}

#[test]
fn a_run_whose_files_cannot_be_written_fails_and_clears_latest() {
    let bench = Bench::healthy();
    let mut summary = bench.smoke();
    assert!(summary.passed());
    fs::create_dir_all(bench.root.join("latest")).unwrap();
    let missing = bench.root.join("no-such-run");
    let latest = finish(&bench.host, &bench.root, &missing, &mut summary);
    assert!(!summary.passed());
    assert!(summary.reason.as_deref().unwrap().starts_with("junit.xml could not be written"));
    assert!(latest.starts_with("latest was removed"), "{latest}");
    assert!(!bench.root.join("latest").exists());
}

#[test]
fn exit_code_1_with_results_that_hold_no_failure_fails_the_run() {
    // badwire-vmtests wrote results.json, then failed (junit.xml could not be written, say)
    // and exited with 1: the results say passed, the exit code says otherwise.
    let bench = Bench::healthy();
    bench.runner.set(
        "poll",
        vec![
            Answer::Json(json!({ "alive": false, "exit_code": "1\r\n" })),
            Answer::Json(json!({ "alive": false, "exit_code": "0" })),
        ],
    );
    let summary = bench.smoke();
    assert!(!summary.passed(), "{summary:#?}");
    let reason = summary.reason.as_deref().unwrap_or_default();
    assert!(
        reason.starts_with(
            "badwire-vmtests exited with 1, but no result the verdicts used is failed or errored: \
             the exit code and vm/results.json disagree"
        ),
        "{reason}"
    );
    assert!(reason.contains("vm/vmtests.stderr.txt"), "{reason}");

    // Exit code 1 with a failed test in the results is the normal way to fail: no reason.
    let bench = Bench::healthy();
    bench.runner.set(
        "poll",
        vec![
            Answer::Json(json!({ "alive": false, "exit_code": "1\r\n" })),
            Answer::Json(json!({ "alive": false, "exit_code": "0" })),
        ],
    );
    bench.runner.files.borrow_mut().clear();
    bench.runner.writes(
        "collect",
        bench.dir.join("vm").join("results.json"),
        guest_results("failed"),
    );
    let summary = bench.smoke();
    assert!(!summary.passed());
    assert_eq!(summary.reason, None);
    assert_eq!(smoke_test(&summary).result, TestResult::Failed);

    // The mismatch is judged on the guest's results alone: a failed part on the host does not
    // explain an exit code of 1 in the guest.
    let bench = Bench::healthy();
    bench.runner.set(
        "poll",
        vec![
            Answer::Json(json!({ "alive": false, "exit_code": "1" })),
            Answer::Json(json!({ "alive": false, "exit_code": "0" })),
        ],
    );
    *bench.host.probes.borrow_mut() = VecDeque::new();
    let summary = bench.smoke();
    assert_eq!(smoke_test(&summary).result, TestResult::Error);
    let reason = summary.reason.as_deref().unwrap_or_default();
    assert!(reason.starts_with("badwire-vmtests exited with 1, but"), "{reason}");

    // Exit code 0 with results that hold a failure is not trusted either way: the test fails.
    let bench = Bench::healthy();
    bench.runner.files.borrow_mut().clear();
    bench.runner.writes(
        "collect",
        bench.dir.join("vm").join("results.json"),
        guest_results("failed"),
    );
    assert!(!bench.smoke().passed());
}

/// The `$since` value of the `collect` script, in milliseconds since the Unix epoch.
fn collected_since(bench: &Bench) -> i64 {
    let calls = bench.runner.calls.borrow();
    let collect = calls.iter().find(|script| script.name == "collect").unwrap();
    let line = collect.body.lines().find(|line| line.starts_with("$since = [long]")).unwrap();
    line.trim_start_matches("$since = [long]").parse().unwrap()
}

#[test]
fn the_event_log_excerpt_starts_five_minutes_before_the_earlier_clock() {
    // The restored guest wakes an hour behind the host: the excerpt starts 5 minutes before
    // the guest's first clock reading, or its events since the restore would be left out.
    let bench = Bench::healthy();
    let guest_ms = BASE_MS - 3_600_000;
    bench.runner.set(
        "ping",
        vec![
            Answer::Json(ping(guest_ms, true)),
            // Later readings do not move the start.
            Answer::Json(ping(guest_ms - 86_400_000, true)),
        ],
    );
    let summary = bench.smoke();
    assert!(summary.passed(), "{:?}", summary.reason);
    assert_eq!(collected_since(&bench), guest_ms - 5 * 60 * 1000);

    // A guest that is ahead of the host: 5 minutes before the restore, by the host's clock.
    let bench = Bench::healthy();
    bench.runner.set("ping", vec![Answer::Json(ping(BASE_MS + 86_400_000, true))]);
    let summary = bench.smoke();
    assert!(summary.passed(), "{:?}", summary.reason);
    // Every fake call takes 1 s of the virtual clock, and nothing else does before the restore.
    let before_restore = bench.runner.names().iter().position(|name| *name == "restore").unwrap();
    let restored_ms = BASE_MS + 1000 * i64::try_from(before_restore).unwrap();
    assert_eq!(collected_since(&bench), restored_ms - 5 * 60 * 1000);
}

/// The ID of the checkpoint `clean` in [`vm`].
const CHECKPOINT_ID: &str = "11111111-2222-3333-4444-555555555555";

#[test]
fn every_restore_takes_only_the_checkpoint_that_was_checked() {
    // The first restore and the watchdog's both name the ID the setup check read.
    let bench = Bench::healthy();
    bench
        .runner
        .set("poll", vec![Answer::Error(RunError::TimedOut { after: Duration::from_secs(60) })]);
    let summary = bench.smoke();
    assert!(step(&summary, "check").detail.ends_with(&format!("has the ID {CHECKPOINT_ID}")));
    let calls = bench.runner.calls.borrow();
    let restores: Vec<&Script> = calls.iter().filter(|script| script.name == "restore").collect();
    assert_eq!(restores.len(), 2);
    for restore in restores {
        let check = format!("if ([guid][string]$matching[0].Id -ne [guid]'{CHECKPOINT_ID}')");
        assert!(restore.body.contains(&check), "{}", restore.body);
    }
}

#[test]
fn a_checkpoint_that_changed_since_the_check_stops_the_run() {
    let bench = Bench::healthy();
    bench.runner.set(
        "restore",
        vec![Answer::Throw(
            "The checkpoint named clean now has the ID 9, not 1: the checkpoint changed since \
             the check; the VM was left as it was.",
        )],
    );
    let summary = bench.smoke();
    let reason = summary.reason.as_deref().unwrap_or_default();
    assert!(reason.starts_with("restoring 'clean' failed: The checkpoint named clean"), "{reason}");
    assert!(reason.ends_with("the VM was left as it was."), "{reason}");
    assert_eq!(bench.runner.count("start"), 0);
}

#[test]
fn a_checkpoint_without_a_usable_id_is_refused_before_the_build() {
    for id in ["", "not-a-guid"] {
        let bench = Bench::healthy();
        let mut odd = vm("Running");
        odd["vms"][0]["checkpoints"][0]["id"] = json!(id);
        bench.runner.json("vm", odd);
        let summary = bench.smoke();
        assert_nothing_changed(&bench, &summary);
        let reason = summary.reason.as_deref().unwrap_or_default();
        assert!(
            reason.starts_with("the ID of the checkpoint 'clean' could not be read"),
            "{reason}"
        );
        assert!(!bench.host.built.get());
    }
}

/// An older run and a `latest` that shows it, under `root`.
fn older_latest(root: &Path) {
    let old = root.join("older-run");
    fs::create_dir_all(&old).unwrap();
    fs::write(old.join("summary.json"), "older, passed").unwrap();
    copy_dir(&old, &root.join("latest")).unwrap();
}

#[test]
fn latest_is_removed_as_soon_as_the_run_has_its_folder() {
    let bench = Bench::healthy();
    let root = temp_dir("open-run");
    older_latest(&root);
    let (dir, stale) = open_run(&bench.host, &root, BASE_MS).unwrap();
    assert_eq!(stale, None);
    assert!(dir.is_dir());
    assert!(dir.ends_with("2026-12-14T15-04-05Z"));
    // Nothing of the run exists yet, and `latest` is gone: a run that is interrupted from here
    // on leaves no `latest`, not the older run's.
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    assert!(fs::symlink_metadata(root.join("latest")).is_err());
    assert_eq!(
        fs::read_to_string(root.join("older-run").join("summary.json")).unwrap(),
        "older, passed",
        "the older run itself is kept"
    );
    // With no `latest` there is nothing to remove, and that is not an error.
    let (_, stale) = open_run(&bench.host, &root, BASE_MS).unwrap();
    assert_eq!(stale, None);
    let _ = fs::remove_dir_all(&root);
}

/// A junction to an older run goes too, and only the junction.
#[cfg(windows)]
#[test]
fn a_latest_that_is_a_junction_is_removed_when_a_run_opens() {
    let root = temp_dir("open-run-junction");
    let old = root.join("older-run");
    fs::create_dir_all(&old).unwrap();
    fs::write(old.join("summary.json"), "older, passed").unwrap();
    assert_eq!(link_latest(&WindowsPowerShell::new(), &root, &old), Ok("junction"));
    let bench = Bench::healthy();
    let (_, stale) = open_run(&bench.host, &root, BASE_MS).unwrap();
    assert_eq!(stale, None);
    assert!(fs::symlink_metadata(root.join("latest")).is_err());
    assert_eq!(fs::read_to_string(old.join("summary.json")).unwrap(), "older, passed");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_latest_that_cannot_be_made_is_removed_and_reported_as_absent() {
    let bench = Bench::healthy();
    let mut summary = bench.smoke();
    bench.host.link_fails.set(true);
    let latest = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    assert_eq!(
        latest,
        "there is no latest: it could not be made (could not copy summary.json: the disk is full)"
    );
    assert!(!bench.root.join("latest").exists(), "the part of a copy is removed");
    assert!(bench.dir.join("summary.json").is_file(), "the run's own files are complete");
}

#[test]
fn a_latest_that_can_be_neither_made_nor_removed_is_reported_as_stale() {
    // An older run's `latest` that cannot be removed: the run cannot replace it.
    let bench = Bench::healthy();
    older_latest(&bench.root);
    let mut summary = bench.smoke();
    bench.host.remove_fails.set(true);
    let latest = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    assert!(latest.starts_with("latest is STALE: "), "{latest}");
    assert!(latest.contains("do not read it as this run's result"), "{latest}");
    assert!(latest.contains("it could not be made (could not remove"), "{latest}");
    assert!(latest.contains("Access is denied."), "{latest}");
    assert_eq!(
        fs::read_to_string(bench.root.join("latest").join("summary.json")).unwrap(),
        "older, passed"
    );
    // The one-screen summary ends with it, in full.
    let screen = render(&summary, &bench.dir, &latest);
    assert!(screen.ends_with(&latest), "{screen}");

    // The run's files could not be written and `latest` could not be removed: stale too, and
    // nothing claims that it was removed.
    let bench = Bench::healthy();
    older_latest(&bench.root);
    let mut summary = bench.smoke();
    bench.host.remove_fails.set(true);
    let missing = bench.root.join("no-such-run");
    let latest = finish(&bench.host, &bench.root, &missing, &mut summary);
    assert!(!summary.passed());
    assert!(latest.starts_with("latest is STALE: "), "{latest}");
    assert!(latest.contains("this run's files are incomplete, and could not remove"), "{latest}");
    assert!(!latest.contains("was removed"), "{latest}");
}

#[test]
fn control_characters_never_reach_the_terminal() {
    assert_eq!(scrub("plain text, 'quoted' \u{e9}\u{4e16}"), "plain text, 'quoted' \u{e9}\u{4e16}");
    // ESC, BEL, CR, LF, TAB, NUL, DEL and the C1 controls, of which U+009B starts an escape
    // sequence by itself.
    assert_eq!(
        scrub("a\u{1b}[2J\u{7}b\rc\nd\te\u{0}f\u{7f}g\u{9b}31mh\u{85}i"),
        "a [2J b c d e f g 31mh i"
    );
    assert!(!scrub("\u{1b}]0;title\u{7}\u{9c}").chars().any(char::is_control));
    // Several lines keep their line breaks and nothing else.
    assert_eq!(
        scrub_lines("ok  VM\r\n\u{1b}[1mmissing\u{1b}[0m\tx\rmore\n"),
        "ok  VM\n [1mmissing [0m x more"
    );
    assert_eq!(scrub_lines(""), "");

    // The guest's build number is printed on the one-screen summary.
    let bench = Bench::healthy();
    let mut hostile = ping(BASE_MS, true);
    hostile["build"] = json!("26100\u{1b}[2J\u{1b}[H\u{9b}31mPASSED\r\n");
    bench.runner.json("ping", hostile);
    let summary = bench.smoke();
    assert!(summary.windows_build.as_deref().unwrap().contains('\u{1b}'), "kept as it came");
    let screen = render(&summary, &bench.dir, "latest: x (copy)");
    assert!(screen.lines().next().unwrap().ends_with("Windows build 26100 [2J [H 31mPASSED  "));
    assert!(!screen.chars().any(|c| c.is_control() && c != '\n'), "{screen:?}");
    // Every line the run printed went through the same filter.
    let log = fs::read_to_string(bench.dir.join("harness.log")).unwrap();
    assert!(!log.chars().any(|c| c.is_control() && c != '\n'), "{log:?}");
    // So does the line about `latest`, which can quote an error from Windows.
    let screen = render(&summary, &bench.dir, "latest is STALE: x (\u{1b}[2Jdenied\r\n)");
    assert!(screen.ends_with("latest is STALE: x ( [2Jdenied  )"), "{screen:?}");
    assert!(!screen.chars().any(|c| c.is_control() && c != '\n'), "{screen:?}");
}

#[test]
fn results_that_do_not_show_an_elevated_run_fail_it() {
    let cases = [
        (
            json!(false),
            "badwire-vmtests ran without elevation (vm/results.json reads elevated false)",
        ),
        (Value::Null, "vm/results.json does not say whether badwire-vmtests ran elevated"),
        (json!("absent"), "vm/results.json does not say whether badwire-vmtests ran elevated"),
    ];
    for (elevated, expected) in cases {
        let bench = Bench::healthy();
        collects(&bench, guest_document(elevated.clone(), &[("T-SMOKE-1", "passed")]));
        let summary = bench.smoke();
        assert!(!summary.passed(), "{elevated}");
        let reason = summary.reason.as_deref().unwrap_or_default();
        assert!(reason.starts_with(expected), "{elevated}: {reason}");
        // The test's own result is what the guest measured; the run fails on the reason.
        assert_eq!(smoke_test(&summary).result, TestResult::Passed);
    }
    // An elevated run passes, as in every healthy run.
    let bench = Bench::healthy();
    collects(&bench, guest_document(json!(true), &[("T-SMOKE-1", "passed")]));
    assert!(bench.smoke().passed());
}

#[test]
fn failures_in_results_that_no_verdict_used_fail_the_run() {
    // A second entry for a test, an ID that was not selected: neither is a verdict, and each
    // failure must still fail the run. A selected ID that is not implemented is in `driver.rs`,
    // since only the full suite, which holds a driver test, selects one beside a built test.
    type Case<'a> = (Option<Suite>, &'a [(&'a str, &'a str)], &'a str);
    let cases: [Case<'_>; 2] = [
        (
            Some(Suite::Smoke),
            &[("T-SMOKE-1", "passed"), ("T-SMOKE-1", "failed")],
            "T-SMOKE-1 failed (a later entry for an ID that already has one)",
        ),
        (
            Some(Suite::Smoke),
            &[("T-SMOKE-1", "passed"), ("T-DRV-1", "error")],
            "T-DRV-1 error (not selected)",
        ),
    ];
    for (suite, entries, expected) in cases {
        let bench = Bench::healthy();
        collects(&bench, guest_document(json!(true), entries));
        let summary = bench.run(suite, None);
        assert!(!summary.passed(), "{entries:?}");
        assert_eq!(smoke_test(&summary).result, TestResult::Passed, "the verdict is the first");
        let reason = summary.reason.as_deref().unwrap_or_default();
        assert!(
            reason.starts_with(
                "vm/results.json holds failed or errored entries that no verdict used: "
            ),
            "{reason}"
        );
        assert!(reason.contains(expected), "{reason}");
    }
    // Passed and skipped entries that no verdict used change nothing.
    let bench = Bench::healthy();
    collects(
        &bench,
        guest_document(json!(true), &[("T-SMOKE-1", "passed"), ("T-DRV-1", "skipped")]),
    );
    assert!(bench.smoke().passed());
}

#[test]
fn exit_code_1_is_judged_on_the_verdicts_the_host_used() {
    // The only failure is in an entry no verdict used: exit code 1 is still a contradiction.
    let bench = Bench::healthy();
    bench.runner.set(
        "poll",
        vec![
            Answer::Json(json!({ "alive": false, "exit_code": "1" })),
            Answer::Json(json!({ "alive": false, "exit_code": "0" })),
        ],
    );
    collects(
        &bench,
        guest_document(json!(true), &[("T-SMOKE-1", "passed"), ("T-DRV-1", "failed")]),
    );
    let summary = bench.smoke();
    let reason = summary.reason.as_deref().unwrap_or_default();
    assert!(reason.contains("T-DRV-1 failed (not selected)"), "{reason}");
    assert!(
        reason.contains(
            "badwire-vmtests exited with 1, but no result the verdicts used is failed or errored"
        ),
        "{reason}"
    );
}

/// Sets a bench up for one failure.
type SetUp = Box<dyn Fn(&Bench)>;

/// Quick guest errors after PowerShell Direct first answered: the step that fails, how, and
/// the start of the run's reason.
fn quick_errors() -> Vec<(&'static str, SetUp, &'static str)> {
    vec![
        (
            "copy",
            Box::new(|bench: &Bench| {
                bench.runner.set("prepare", vec![Answer::Throw("There is not enough space.")]);
            }),
            "copying the binaries failed: There is not enough space.",
        ),
        (
            "copy",
            Box::new(|bench: &Bench| {
                let mut bad = hashes();
                bad["guest"][1]["sha256"] = json!("CC");
                bench.runner.json("prepare", bad);
            }),
            "badwire-vmtests.exe differs in the VM after the copy (SHA-256)",
        ),
        (
            "firewall",
            Box::new(|bench: &Bench| {
                bench.runner.set("firewall", vec![Answer::Throw("Access is denied.")]);
            }),
            "adding the firewall rule failed: Access is denied.",
        ),
        (
            "run",
            Box::new(|bench: &Bench| {
                bench.runner.set("launch", vec![Answer::Throw("Win32_Process.Create returned 9.")]);
            }),
            "starting a process in the VM failed: Win32_Process.Create returned 9.",
        ),
        (
            "clock",
            Box::new(|bench: &Bench| {
                bench
                    .runner
                    .set("ping", vec![Answer::Ping { offset_ms: -3_600_000, elevated: true }]);
            }),
            "the guest's clock is 3600.0 s behind",
        ),
        (
            "wait",
            Box::new(|bench: &Bench| {
                bench.runner.set("ping", vec![Answer::Ping { offset_ms: 0, elevated: false }]);
            }),
            "the PowerShell Direct session of 'WIN11\\tester' is not elevated",
        ),
    ]
}

#[test]
fn a_quick_guest_error_after_the_first_answer_still_collects_the_evidence() {
    for (failed, set_up, expected) in quick_errors() {
        let bench = Bench::healthy();
        // No results: the tests never ran, so nothing may be read as their verdict.
        bench.runner.files.borrow_mut().clear();
        set_up(&bench);
        let summary = bench.smoke();
        assert!(!summary.passed());
        let reason = summary.reason.as_deref().unwrap_or_default();
        assert!(reason.starts_with(expected), "{failed}: {reason}");
        assert_eq!(step(&summary, failed).result, StepResult::Failed, "{failed}");
        assert_eq!(bench.runner.count("collect"), 1, "{failed}: the evidence is collected");
        assert_eq!(step(&summary, "collect").result, StepResult::Ok, "{failed}");
        assert_eq!(bench.runner.count("restore"), 1, "{failed}: a quick error restores nothing");
        assert_eq!(summary.steps.last().map(|step| step.name), Some("collect"), "{failed}");
    }
}

#[test]
fn a_collection_that_fails_after_a_quick_error_never_hides_the_first_reason() {
    // It fails quickly: recorded as a step, the reason is the first one.
    let bench = Bench::healthy();
    bench.runner.set("prepare", vec![Answer::Throw("There is not enough space.")]);
    bench.runner.set("collect", vec![Answer::Throw("Access is denied.")]);
    let summary = bench.smoke();
    assert_eq!(
        summary.reason.as_deref(),
        Some("copying the binaries failed: There is not enough space.")
    );
    assert_eq!(step(&summary, "collect").result, StepResult::Failed);
    assert_eq!(
        step(&summary, "collect").detail,
        "collecting the results failed: Access is denied."
    );

    // It gets no answer: the watchdog restores, and the first reason still comes first.
    let bench = Bench::healthy();
    bench.runner.set("firewall", vec![Answer::Throw("Access is denied.")]);
    bench.runner.set(
        "collect",
        vec![Answer::Error(RunError::TimedOut { after: Duration::from_secs(300) })],
    );
    let summary = bench.smoke();
    assert_eq!(bench.runner.count("restore"), 2, "the watchdog restored the VM");
    let reason = summary.reason.as_deref().unwrap_or_default();
    assert!(
        reason.starts_with(
            "adding the firewall rule failed: Access is denied.; then the VM stopped answering \
             (collecting the results gave no answer within 300 s)"
        ),
        "{reason}"
    );
}

#[test]
fn nothing_is_collected_from_a_guest_that_never_answered() {
    let bench = Bench::healthy();
    bench
        .runner
        .set("ping", vec![Answer::Error(RunError::TimedOut { after: Duration::from_secs(60) })]);
    let _ = bench.smoke();
    assert_eq!(bench.runner.count("collect"), 0);

    let bench = Bench::healthy();
    bench.runner.set("start", vec![Answer::Throw("The virtual machine could not be started.")]);
    let _ = bench.smoke();
    assert_eq!(bench.runner.count("collect"), 0);
}

#[test]
fn a_latest_that_cannot_be_removed_when_the_run_opens_is_logged_and_listed() {
    let bench = Bench::healthy();
    older_latest(&bench.root);
    bench.host.remove_fails.set(true);
    let (dir, stale) = open_run(&bench.host, &bench.root, BASE_MS).unwrap();
    assert!(dir.is_dir());
    let stale = stale.unwrap();
    assert!(stale.starts_with("latest is STALE: "), "{stale}");
    assert!(stale.contains("Access is denied."), "{stale}");
    assert_eq!(
        fs::read_to_string(bench.root.join("latest").join("summary.json")).unwrap(),
        "older, passed"
    );
    // The run records it in its harness log and in the summary's warnings.
    let summary = bench.run_with(Some(Suite::Smoke), None, Some(&stale));
    assert!(summary.warnings.contains(&stale), "{:?}", summary.warnings);
    assert!(summary.passed(), "a warning does not fail the run");
    let log = fs::read_to_string(bench.dir.join("harness.log")).unwrap();
    assert!(log.contains(&stale), "{log}");
}

/// The warnings in a `summary.json` on disk.
fn warnings_in(path: &Path) -> Vec<String> {
    let value: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    value["warnings"].as_array().unwrap().iter().map(|w| w.as_str().unwrap().to_owned()).collect()
}

#[test]
fn a_stale_latest_replaced_at_the_end_drops_its_warning() {
    // `latest` cannot be removed as the run opens, but can be when the run finishes: the
    // `latest` that now shows this run must not call itself stale.
    let bench = Bench::healthy();
    older_latest(&bench.root);
    bench.host.remove_fails.set(true);
    let (_, stale) = open_run(&bench.host, &bench.root, BASE_MS).unwrap();
    let stale = stale.unwrap();
    let mut summary = bench.run_with(Some(Suite::Smoke), None, Some(&stale));
    bench.host.remove_fails.set(false);
    let latest = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    assert!(latest.ends_with("(copy)"), "{latest}");
    for path in [bench.root.join("latest").join("summary.json"), bench.dir.join("summary.json")] {
        let warnings = warnings_in(&path);
        assert!(!warnings.iter().any(|w| w.contains("STALE")), "{}: {warnings:?}", path.display());
        assert!(
            warnings.iter().any(|w| w.starts_with(
                "latest could not be removed when the run opened (see harness.log); it was \
                 replaced when the run finished and shows this run"
            )),
            "{}: {warnings:?}",
            path.display()
        );
    }
    assert!(!summary.warnings.iter().any(|w| w.contains("STALE")), "{:?}", summary.warnings);

    // When the end cannot replace it either, the warning stays, in the run's own summary.json.
    let bench = Bench::healthy();
    older_latest(&bench.root);
    bench.host.remove_fails.set(true);
    let (_, stale) = open_run(&bench.host, &bench.root, BASE_MS).unwrap();
    let stale = stale.unwrap();
    let mut summary = bench.run_with(Some(Suite::Smoke), None, Some(&stale));
    let latest = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    assert!(latest.starts_with("latest is STALE: "), "{latest}");
    assert!(warnings_in(&bench.dir.join("summary.json")).contains(&stale));
    assert!(summary.warnings.contains(&stale));

    // A `latest` that is made at the end but removed again because it could not be finished:
    // there is no `latest`, and the run's own summary.json keeps the warning as it was.
    let bench = Bench::healthy();
    older_latest(&bench.root);
    bench.host.remove_fails.set(true);
    let (_, stale) = open_run(&bench.host, &bench.root, BASE_MS).unwrap();
    let stale = stale.unwrap();
    let mut summary = bench.run_with(Some(Suite::Smoke), None, Some(&stale));
    bench.host.remove_fails.set(false);
    bench.host.link_fails.set(true);
    let latest = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    assert!(latest.starts_with("there is no latest"), "{latest}");
    assert!(warnings_in(&bench.dir.join("summary.json")).contains(&stale));
}

/// The test cases of a `junit.xml`, as (name, the element inside it if any, its message).
fn junit_cases(dir: &Path) -> (String, Vec<String>) {
    let xml = fs::read_to_string(dir.join("junit.xml")).unwrap();
    let names = xml
        .split("<testcase ")
        .skip(1)
        .map(|case| case.split(" name=\"").nth(1).unwrap().split('"').next().unwrap().to_owned())
        .collect();
    (xml, names)
}

#[test]
fn a_run_that_fails_outside_its_verdicts_fails_in_junit_too() {
    // Only `result_problems` fail it: the one test passed.
    let bench = Bench::healthy();
    collects(&bench, guest_document(json!(false), &[("T-SMOKE-1", "passed")]));
    let mut summary = bench.smoke();
    assert_eq!(smoke_test(&summary).result, TestResult::Passed);
    let _ = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    let (xml, names) = junit_cases(&bench.dir);
    assert_eq!(names, ["T-SMOKE-1", "harness"], "{xml}");
    assert!(xml.contains("tests=\"2\" failures=\"0\" errors=\"1\""), "{xml}");
    assert!(
        xml.contains("<error message=\"badwire-vmtests ran without elevation (vm/results.json"),
        "{xml}"
    );
    // summary.json lists the tests alone; the extra case is junit.xml's.
    assert_eq!(summary.tests.len(), 1);

    // A step failed with no reason (badwire-vmtests crashed after writing results in which the
    // test passed): junit.xml names the step.
    let bench = Bench::healthy();
    bench.runner.set(
        "poll",
        vec![
            Answer::Json(json!({ "alive": false, "exit_code": "-1073741819" })),
            Answer::Json(json!({ "alive": false, "exit_code": "0" })),
        ],
    );
    let mut summary = bench.smoke();
    assert!(!summary.passed());
    assert_eq!(summary.reason, None);
    assert_eq!(smoke_test(&summary).result, TestResult::Passed);
    let _ = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    let (xml, names) = junit_cases(&bench.dir);
    assert_eq!(names, ["T-SMOKE-1", "harness"], "{xml}");
    assert!(
        xml.contains(
            "<error message=\"the step run failed: badwire-vmtests exited with -1073741819"
        ),
        "{xml}"
    );

    // A failed test already fails junit.xml: no extra case, even with a reason.
    let bench = Bench::healthy();
    collects(&bench, guest_document(json!(false), &[("T-SMOKE-1", "failed")]));
    let mut summary = bench.smoke();
    assert!(summary.reason.is_some());
    let _ = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    assert_eq!(junit_cases(&bench.dir).1, ["T-SMOKE-1"]);

    // junit.xml is written before summary.json: if summary.json then cannot be written, the
    // run fails, and junit.xml is written again to say so.
    let bench = Bench::healthy();
    let mut summary = bench.smoke();
    assert!(summary.passed());
    fs::create_dir_all(bench.dir.join("summary.json")).unwrap();
    let latest = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    assert!(!summary.passed());
    let (xml, names) = junit_cases(&bench.dir);
    assert_eq!(names, ["T-SMOKE-1", "harness"], "{xml}");
    assert!(xml.contains("<error message=\"summary.json could not be written"), "{xml}");
    assert_eq!(latest, "latest was removed: this run's files are incomplete");

    // A run that passed has none either.
    let bench = Bench::healthy();
    let mut summary = bench.smoke();
    let _ = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    let (xml, names) = junit_cases(&bench.dir);
    assert_eq!(names, ["T-SMOKE-1"]);
    assert!(xml.contains("failures=\"0\" errors=\"0\""), "{xml}");
}

/// The rewrite of a passing `junit.xml` after the run failed, with the write made to fail: the
/// file goes, and the run's last line says so.
#[test]
fn a_junit_xml_that_cannot_be_rewritten_is_removed() {
    let bench = Bench::healthy();
    let path = bench.dir.join("junit.xml");
    let failing = |_: &Path, _: &str| Err(std::io::Error::other("the disk is full"));

    fs::write(&path, "<passed/>").unwrap();
    let said = rewrite_junit(&path, "<failed/>", failing).unwrap();
    assert!(!path.exists());
    assert_eq!(said, "junit.xml could not be written again (the disk is full) and was removed");

    // There was none: there is none.
    let said = rewrite_junit(&path, "<failed/>", failing).unwrap();
    assert_eq!(said, "junit.xml could not be written (the disk is full); there is none");

    // It cannot be removed either (a folder stands in for a file that cannot be): said too.
    fs::create_dir_all(path.join("inside")).unwrap();
    let said = rewrite_junit(&path, "<failed/>", failing).unwrap();
    assert!(said.contains("nor removed"), "{said}");
    assert!(said.ends_with("it may not show this failure"), "{said}");
    fs::remove_dir_all(&path).unwrap();

    // Written: nothing to say.
    fs::write(&path, "<passed/>").unwrap();
    assert_eq!(rewrite_junit(&path, "<failed/>", |path, xml| fs::write(path, xml)), None);
    assert_eq!(fs::read_to_string(&path).unwrap(), "<failed/>");

    // Through `finish`: summary.json and the rewrite fail (a folder in the way of both), and
    // the last line says what became of junit.xml after what became of `latest`.
    let bench = Bench::healthy();
    let mut summary = bench.smoke();
    let missing = bench.dir.join("gone");
    let latest = finish(&bench.host, &bench.root, &missing, &mut summary);
    assert!(latest.starts_with("latest was removed"), "{latest}");
    assert!(latest.contains("; junit.xml could not be written ("), "{latest}");
    assert!(latest.ends_with("there is none"), "{latest}");
}

#[test]
fn files_from_before_the_tests_are_copied_but_not_listed_as_artefacts() {
    // The session is not elevated: the run stops before the copy, which empties the guest's
    // folders, so what the collection finds there comes from the checkpoint.
    let bench = Bench::healthy();
    bench.runner.set("ping", vec![Answer::Ping { offset_ms: 0, elevated: false }]);
    let vm = bench.dir.join("vm");
    bench.runner.files.borrow_mut().clear();
    bench.runner.writes("collect", vm.join("results.json"), guest_results("passed"));
    bench.runner.writes("collect", vm.join("vmtests.stdout.txt"), String::from("old"));
    bench.runner.writes("collect", vm.join("junit.xml"), String::from("<old/>"));
    bench.runner.writes("collect", vm.join("eventlog.json"), String::from("[]"));
    bench
        .runner
        .json("collect", json!({ "events": 0, "files": ["results.json", "eventlog.json"] }));
    let mut summary = bench.smoke();
    assert!(!summary.passed());
    let collect = step(&summary, "collect");
    assert_eq!(collect.result, StepResult::Ok);
    assert!(
        collect.detail.contains(
            "the tests did not start, so any file in vm/ other than eventlog.json predates them"
        ),
        "{}",
        collect.detail
    );
    // The old results are no verdict.
    assert_eq!(smoke_test(&summary).result, TestResult::Error);
    let _ = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    assert!(
        summary.artefacts.contains(&String::from("vm/eventlog.json")),
        "{:?}",
        summary.artefacts
    );
    for name in ["vm/results.json", "vm/vmtests.stdout.txt", "vm/junit.xml"] {
        assert!(vm.join(name.trim_start_matches("vm/")).is_file(), "{name} is kept as evidence");
        assert!(
            !summary.artefacts.contains(&String::from(name)),
            "{name}: {:?}",
            summary.artefacts
        );
    }

    // Once the tests started, the guest's files are the run's own.
    let bench = Bench::healthy();
    bench.runner.writes("collect", bench.dir.join("vm").join("eventlog.json"), String::from("[]"));
    let mut summary = bench.smoke();
    assert!(!step(&summary, "collect").detail.contains("predates"));
    let _ = finish(&bench.host, &bench.root, &bench.dir, &mut summary);
    for name in ["vm/results.json", "vm/eventlog.json"] {
        assert!(summary.artefacts.contains(&String::from(name)), "{name}: {:?}", summary.artefacts);
    }
}
