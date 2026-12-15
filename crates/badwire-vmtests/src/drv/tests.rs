// SPDX-License-Identifier: MIT OR Apache-2.0
//! Tests of T-DRV-1's steps on a fake machine, and of its helpers.
//!
//! Nothing here loads a driver: the real machine (`real.rs`) is not compiled into the
//! library's tests, so they have no path to `WinDivert.dll`, to `WinDivertOpen` or to `sc.exe`
//! with the name `WinDivert`. The test that runs `sc.exe` names other services, and only
//! queries them.

use std::cell::RefCell;
use std::io;
use std::path::PathBuf;

use badwire_divert::windivert::{FolderError, Sha256Digest};
use serde_json::{Value, json};

use super::*;

/// The folder the fake files are in.
const FOLDER: &str = "C:\\badwire-test\\windivert\\unpacked\\WinDivert-2.2.2-A\\x64";

/// What the fake machine is, and what it did.
struct State {
    /// Every call, in order.
    log: Vec<String>,
    clock_ms: u64,
    /// The service's state code; `None` while there is no service.
    service: Option<u32>,
    /// The service is marked for deletion.
    marked: bool,
    /// Something holds a handle on the service, so it stays listed once stopped and deleted.
    held: bool,
    /// How many queries after a stop still say STOP_PENDING.
    stop_polls: u32,
    pending: u32,
    /// `sc.exe stop` is refused and the service keeps running.
    stop_refused: bool,
    /// The driver unloads and its service goes when the handle is closed.
    unloads_on_close: bool,
    /// How long each `sc.exe` call takes, on the fake's clock.
    sc_takes_ms: u64,
    /// How many looks at the registry after the load still find the key of a service that is
    /// gone.
    key_lingers: u32,
    /// `sc.exe` cannot be run, before the load and after it.
    sc_problem_before: Option<String>,
    sc_problem_after: Option<String>,
    /// `sc.exe query` exits with this code and names no state.
    query_exit: Option<i32>,
    /// What the registry says instead of what the model holds, before the load and after it.
    key_before: Option<KeyState>,
    key_after: Option<KeyState>,
    loaded: bool,
    digests_match: bool,
    digest_problem: Option<String>,
    /// What `WinVerifyTrust` says of the library and of the driver file.
    trust_dll: Result<(), Win32Error>,
    trust_sys: Result<(), Win32Error>,
    verify_error: Option<VerifyError>,
    signers: Result<Value, String>,
    load_error: Option<LoadError>,
    open_error: Option<Win32Error>,
    major: Result<u64, Win32Error>,
    minor: Result<u64, Win32Error>,
    close: Result<(), Win32Error>,
    /// The saves that fail, by their number, counted from 0.
    save_fails: Box<dyn Fn(usize) -> bool>,
    save_calls: usize,
    saves: Vec<Value>,
}

impl State {
    /// A clean machine on which everything works: no service, the pinned files, a driver that
    /// loads and reports 2.2, and a service that stops when told and then goes.
    fn clean() -> Self {
        Self {
            log: Vec::new(),
            clock_ms: 0,
            service: None,
            marked: false,
            held: false,
            stop_polls: 1,
            pending: 0,
            stop_refused: false,
            unloads_on_close: false,
            sc_takes_ms: 0,
            key_lingers: 0,
            sc_problem_before: None,
            sc_problem_after: None,
            query_exit: None,
            key_before: None,
            key_after: None,
            loaded: false,
            digests_match: true,
            digest_problem: None,
            // As the official files are: the library carries no signature, the driver does.
            trust_dll: Err(Win32Error::NO_SIGNATURE),
            trust_sys: Ok(()),
            verify_error: None,
            signers: Ok(json!([{ "status": "Valid" }, { "status": "Valid" }])),
            load_error: None,
            open_error: None,
            major: Ok(2),
            minor: Ok(2),
            close: Ok(()),
            save_fails: Box::new(|_| false),
            save_calls: 0,
            saves: Vec::new(),
        }
    }

    /// What `sc.exe` prints for a service in state `code`, as an English Windows does.
    fn status(code: u32) -> Tool {
        let name = STATES.iter().find(|(known, _)| *known == code).map_or("?", |(_, name)| name);
        Tool {
            exit_code: Some(0),
            output: format!(
                "\r\nSERVICE_NAME: WinDivert \r\n        TYPE               : 1  KERNEL_DRIVER  \
                 \r\n        STATE              : {code}  {name} \r\n                                \
                 (STOPPABLE, NOT_PAUSABLE, IGNORES_SHUTDOWN)\r\n        WIN32_EXIT_CODE    : 0  \
                 (0x0)\r\n        SERVICE_EXIT_CODE  : 0  (0x0)\r\n        CHECKPOINT         : \
                 0x0\r\n        WAIT_HINT          : 0x0\r\n"
            ),
        }
    }

    /// What `sc.exe` prints when the call it made failed with `code`.
    fn failed(call: &str, code: i32) -> Tool {
        Tool {
            exit_code: Some(code),
            output: format!("[SC] {call} FAILED {code}:\r\n\r\n(text)\r\n"),
        }
    }

    fn sc(&mut self, verb: &str) -> Tool {
        match verb {
            "query" => {
                if let Some(exit) = self.query_exit {
                    return Self::failed("OpenService", exit);
                }
                // A stopping service stops, and a stopped service that is marked for deletion
                // goes once nothing holds it.
                if self.service == Some(3) {
                    if self.pending > 0 {
                        self.pending -= 1;
                    } else {
                        self.service = Some(1);
                    }
                }
                if self.service == Some(1) && self.marked && !self.held {
                    self.service = None;
                }
                match self.service {
                    Some(code) => Self::status(code),
                    None => Self::failed("EnumQueryServicesStatus:OpenService", 1060),
                }
            }
            "qc" => Tool {
                exit_code: Some(0),
                output: String::from(
                    "[SC] QueryServiceConfig SUCCESS\r\n\r\nSERVICE_NAME: WinDivert\r\n        \
                     TYPE               : 1  KERNEL_DRIVER \r\n        START_TYPE         : 3   \
                     DEMAND_START\r\n        BINARY_PATH_NAME   : \\??\\C:\\other\\WinDivert64.sys\r\n",
                ),
            },
            "stop" => match self.service {
                None => Self::failed("OpenService", 1060),
                Some(1) => Self::failed("ControlService", 1062),
                Some(_) if self.stop_refused => Self::failed("ControlService", 1052),
                Some(_) => {
                    self.service = Some(3);
                    self.pending = self.stop_polls;
                    Self::status(3)
                }
            },
            "delete" => match self.service {
                None => Self::failed("OpenService", 1060),
                Some(_) if self.marked => Self::failed("DeleteService", 1072),
                Some(_) => {
                    self.marked = true;
                    Tool {
                        exit_code: Some(0),
                        output: String::from("[SC] DeleteService SUCCESS\r\n"),
                    }
                }
            },
            other => panic!("the test ran sc.exe {other}"),
        }
    }
}

/// The fake machine. The library and the handle it gives share its state.
struct Fake(RefCell<State>);

impl Fake {
    fn new(state: State) -> Self {
        Self(RefCell::new(state))
    }

    fn clean() -> Self {
        Self::new(State::clean())
    }

    /// A machine that differs from the clean one as `change` says.
    fn with(change: impl FnOnce(&mut State)) -> Self {
        let mut state = State::clean();
        change(&mut state);
        Self::new(state)
    }

    fn run(&self) -> Evidence {
        self.run_in(Some(Path::new(FOLDER)))
    }

    fn run_in(&self, folder: Option<&Path>) -> Evidence {
        let mut machine = self;
        run_steps(&mut machine, folder)
    }

    fn log(&self) -> Vec<String> {
        self.0.borrow().log.clone()
    }

    /// How many calls in the log start with `prefix`.
    fn count(&self, prefix: &str) -> usize {
        self.0.borrow().log.iter().filter(|call| call.starts_with(prefix)).count()
    }

    /// True if nothing that reads, loads or opens the driver's files was called.
    fn touched_no_file(&self) -> bool {
        ["digest", "authenticode", "verify", "signers", "load", "open"]
            .iter()
            .all(|call| self.count(call) == 0)
    }

    /// True if neither the library was loaded nor a handle opened.
    fn loaded_nothing(&self) -> bool {
        self.count("load") == 0 && self.count("open") == 0
    }

    /// True if the service was neither stopped nor deleted.
    fn removed_nothing(&self) -> bool {
        self.count("sc stop") == 0 && self.count("sc delete") == 0
    }
}

/// The fake's proof that the files were verified.
struct Proof;

/// The fake's loaded library.
struct FakeLibrary<'m>(&'m RefCell<State>);

/// The fake's open handle.
struct FakeHandle<'a>(&'a RefCell<State>);

impl<'m> Machine for &'m Fake {
    type Verified = Proof;
    type Library = FakeLibrary<'m>;

    fn elapsed_ms(&self) -> u64 {
        self.0.borrow().clock_ms
    }

    fn sleep(&mut self, duration: Duration) {
        let mut state = self.0.borrow_mut();
        let ms = u64::try_from(duration.as_millis()).unwrap();
        state.log.push(format!("sleep {ms}"));
        state.clock_ms += ms;
    }

    fn sc(&mut self, args: &[&str]) -> Result<Tool, String> {
        let mut state = self.0.borrow_mut();
        state.log.push(format!("sc {}", args.join(" ")));
        state.clock_ms += state.sc_takes_ms;
        assert_eq!(args.len(), 2, "{args:?}");
        assert_eq!(args[1], SERVICE);
        let problem = if state.loaded { &state.sc_problem_after } else { &state.sc_problem_before };
        if let Some(problem) = problem {
            return Err(problem.clone());
        }
        Ok(state.sc(args[0]))
    }

    fn service_key(&mut self) -> KeyState {
        let mut state = self.0.borrow_mut();
        state.log.push(String::from("key"));
        let told = if state.loaded { &state.key_after } else { &state.key_before };
        if let Some(told) = told {
            return told.clone();
        }
        match state.service {
            None if state.loaded && state.key_lingers > 0 => {
                state.key_lingers -= 1;
                KeyState { exists: Some(true), delete_flag: Some(true), problem: None }
            }
            None => KeyState { exists: Some(false), delete_flag: None, problem: None },
            Some(_) => {
                KeyState { exists: Some(true), delete_flag: Some(state.marked), problem: None }
            }
        }
    }

    fn digest(&mut self, path: &Path) -> Result<FileDigest, String> {
        let mut state = self.0.borrow_mut();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        assert_eq!(path.parent(), Some(Path::new(FOLDER)));
        state.log.push(format!("digest {name}"));
        if let Some(problem) = &state.digest_problem {
            return Err(problem.clone());
        }
        Ok(if !state.digests_match {
            FileDigest { len: 5, sha256: Sha256Digest::new([7; 32]) }
        } else if name == "WinDivert.dll" {
            FileDigest { len: 47616, sha256: WINDIVERT_2_2_2_A.dll }
        } else {
            FileDigest { len: 94144, sha256: WINDIVERT_2_2_2_A.sys }
        })
    }

    fn authenticode(&mut self, path: &Path) -> Result<(), Win32Error> {
        let mut state = self.0.borrow_mut();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        state.log.push(format!("authenticode {name}"));
        if name == "WinDivert.dll" { state.trust_dll } else { state.trust_sys }
    }

    fn signers(&mut self, folder: &Path) -> Result<Value, String> {
        let mut state = self.0.borrow_mut();
        assert_eq!(folder, Path::new(FOLDER));
        state.log.push(String::from("signers"));
        state.signers.clone()
    }

    fn verify(&mut self, folder: &Path) -> Result<Proof, VerifyError> {
        let mut state = self.0.borrow_mut();
        assert_eq!(folder, Path::new(FOLDER));
        state.log.push(String::from("verify"));
        state.verify_error.take().map_or(Ok(Proof), Err)
    }

    fn release(&self, _verified: &Proof) -> Option<&'static str> {
        Some(WINDIVERT_2_2_2_A.name)
    }

    fn dll_signature(&self, _verified: &Proof) -> Result<(), Win32Error> {
        self.0.borrow().trust_dll
    }

    fn load(&mut self, _verified: &Proof) -> Result<FakeLibrary<'m>, LoadError> {
        let mut state = self.0.borrow_mut();
        state.log.push(String::from("load"));
        state.loaded = true;
        match state.load_error.take() {
            Some(error) => Err(error),
            None => Ok(FakeLibrary(&self.0)),
        }
    }

    fn save(&mut self, evidence: &Evidence) -> Result<(), String> {
        let mut state = self.0.borrow_mut();
        state.log.push(String::from("save"));
        let call = state.save_calls;
        state.save_calls += 1;
        if (state.save_fails)(call) {
            return Err(String::from("the disk is full"));
        }
        state.saves.push(serde_json::to_value(evidence).unwrap());
        Ok(())
    }
}

impl Library for FakeLibrary<'_> {
    type Handle<'a>
        = FakeHandle<'a>
    where
        Self: 'a;

    fn open(&self) -> Result<FakeHandle<'_>, Win32Error> {
        let mut state = self.0.borrow_mut();
        state.log.push(String::from("open"));
        match state.open_error {
            // A start that failed leaves the service registered and stopped.
            Some(error) => {
                state.service = Some(1);
                state.marked = false;
                Err(error)
            }
            // WinDivert deletes its service as soon as it has started it.
            None => {
                state.service = Some(4);
                state.marked = true;
                Ok(FakeHandle(self.0))
            }
        }
    }
}

impl Opened for FakeHandle<'_> {
    fn version_major(&self) -> Result<u64, Win32Error> {
        let mut state = self.0.borrow_mut();
        state.log.push(String::from("major"));
        state.major
    }

    fn version_minor(&self) -> Result<u64, Win32Error> {
        let mut state = self.0.borrow_mut();
        state.log.push(String::from("minor"));
        state.minor
    }

    fn close(self) -> Result<(), Win32Error> {
        let mut state = self.0.borrow_mut();
        state.log.push(String::from("close"));
        if state.unloads_on_close {
            state.service = None;
        }
        state.close
    }
}

/// The states `sc.exe` reported during the cleanup, with the exit code where it named none.
fn seen(cleanup: &Cleanup) -> Vec<String> {
    cleanup
        .commands
        .iter()
        .map(|call| {
            let verb = call.command.split(' ').nth(1).unwrap();
            let answer = call.state.map_or_else(|| exit_text(call.exit_code), str::to_owned);
            if call.repeated == 0 {
                format!("{verb}: {answer}")
            } else {
                format!("{verb}: {answer} x{}", call.repeated + 1)
            }
        })
        .collect()
}

#[test]
fn a_clean_run_passes_and_every_step_is_saved_before_the_next() {
    let fake = Fake::clean();
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Passed), "{:?}", evidence.reasons);
    assert!(evidence.reasons.is_empty() && evidence.warnings.is_empty() && evidence.complete);
    assert_eq!(
        fake.log(),
        [
            "save",
            // 1. Before.
            "sc query WinDivert",
            "key",
            "save",
            // 2. The files, the verification, the signers.
            "digest WinDivert.dll",
            "authenticode WinDivert.dll",
            "digest WinDivert64.sys",
            "authenticode WinDivert64.sys",
            "save",
            // The signers come before the verification: PowerShell takes seconds, and
            // nothing slow may sit between the verification and the load.
            "signers",
            "save",
            "verify",
            "save",
            // 3. Load and open.
            "load",
            "save",
            "open",
            "save",
            // 4. Version and close.
            "major",
            "minor",
            "close",
            "save",
            // 5. Afterwards: running, so stop it; stopping; gone.
            "sc query WinDivert",
            "sc stop WinDivert",
            "sleep 500",
            "sc query WinDivert",
            "sleep 500",
            "sc query WinDivert",
            "key",
            "save",
        ]
    );

    let before = evidence.before.as_ref().unwrap();
    assert!(before.absent && before.configuration.is_none());
    assert_eq!(before.query.exit_code, Some(1060));
    assert_eq!(evidence.files.len(), 2);
    assert_eq!(evidence.files[0].file, "WinDivert.dll");
    let dll = Path::new(FOLDER).join("WinDivert.dll");
    assert_eq!(evidence.files[0].path, dll.display().to_string());
    assert_eq!(evidence.files[0].length, Some(47616));
    assert_eq!(
        evidence.files[0].sha256.as_deref(),
        Some("c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2")
    );
    assert_eq!(evidence.files[1].file, "WinDivert64.sys");
    assert_eq!(
        evidence.files[1].pinned_sha256,
        "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"
    );
    assert!(evidence.files.iter().all(|file| file.pin_matches == Some(true)));
    // The official library carries no signature, and that is recorded, not refused; the
    // driver file's signature is valid.
    assert!(!evidence.files[0].authenticode_valid);
    assert_eq!(
        evidence.files[0].authenticode_error.as_ref().unwrap().name,
        Some("TRUST_E_NOSIGNATURE")
    );
    assert!(evidence.files[1].authenticode_valid && evidence.files[1].authenticode_error.is_none());
    let verification = evidence.verification.as_ref().unwrap();
    assert!(verification.passed);
    assert_eq!(verification.release, Some("WinDivert 2.2.2-A x64"));
    // The library passed on its pin, without a signature.
    assert_eq!(verification.library_signed, Some(false));
    assert_eq!(verification.library_signature_error.as_ref().unwrap().hex, "0x800B0100");
    assert!(evidence.signers.as_ref().unwrap().collected);
    assert!(evidence.load.as_ref().unwrap().ok);
    let open = evidence.open.as_ref().unwrap();
    assert!(open.call.ok);
    assert_eq!(
        (open.layer, open.filter, open.priority, open.flags),
        ("NETWORK", "false", 0, "SNIFF")
    );
    let version = evidence.version.as_ref().unwrap();
    assert_eq!((version.major, version.minor), (Some(2), Some(2)));
    assert!(evidence.close.as_ref().unwrap().ok);
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::Gone);
    assert!(cleanup.stop_sent && !cleanup.delete_sent);
    assert_eq!(
        seen(cleanup),
        ["query: RUNNING", "stop: STOP_PENDING", "query: STOP_PENDING", "query: 1060"]
    );
    assert_eq!(cleanup.waited_ms, 1000);
    assert_eq!(cleanup.registry_key_after.as_ref().unwrap().exists, Some(false));
    assert_eq!(cleanup.registry_key_looks, 1);

    // What was saved last is what was returned, and the first save already says what the test
    // is and that it has not finished.
    let state = fake.0.borrow();
    assert_eq!(state.saves.last(), Some(&serde_json::to_value(&evidence).unwrap()));
    let first = &state.saves[0];
    assert_eq!(first["test"], "T-DRV-1");
    assert_eq!(first["schema_version"], 1);
    assert_eq!(first["complete"], false);
    assert_eq!(first["result"], Value::Null);
    assert_eq!(first["windivert_folder"], FOLDER);
    let last = state.saves.last().unwrap();
    assert_eq!(last["complete"], true);
    assert_eq!(last["result"], "passed");
    assert_eq!(last["open"]["ok"], true);
    assert_eq!(last["open"]["layer"], "NETWORK");
    assert_eq!(last["cleanup"]["outcome"], "gone");
    // The save before the open already holds the verification, so a machine that dies in the
    // open leaves it behind.
    let before_open = &state.saves[5];
    assert_eq!(before_open["verification"]["passed"], true);
    assert_eq!(before_open["load"]["ok"], true);
    assert_eq!(before_open["open"], Value::Null);
}

#[test]
fn the_doctor_check_is_said_to_be_missing_wherever_the_test_reports() {
    let passed = Fake::clean().run();
    assert!(passed.doctor.contains("doctor is not built yet"), "{}", passed.doctor);
    let told = report(&passed, 1.5, vec![String::from("T-DRV-1/evidence.json")]);
    assert_eq!((told.id.as_str(), told.result), ("T-DRV-1", TestResult::Passed));
    let message = told.message.unwrap();
    assert!(message.contains("reports version 2.2"), "{message}");
    assert!(message.contains("doctor is not built yet, so that part was not checked"), "{message}");
    assert_eq!(told.artefacts, ["T-DRV-1/evidence.json"]);

    let failed = Fake::with(|state| state.open_error = Some(Win32Error::DRIVER_BLOCKED)).run();
    assert!(failed.doctor.contains("doctor is not built yet"));
    let told = report(&failed, 1.5, Vec::new());
    assert_eq!(told.result, TestResult::Failed);
    let message = told.message.unwrap();
    assert!(message.starts_with("WinDivertOpen failed: "), "{message}");
    assert!(message.contains("doctor is not built yet"), "{message}");
}

#[test]
fn a_driver_that_unloads_when_its_handle_closes_needs_no_removal() {
    let fake = Fake::with(|state| state.unloads_on_close = true);
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Passed), "{:?}", evidence.reasons);
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::Gone);
    assert!(!cleanup.stop_sent && !cleanup.delete_sent);
    assert_eq!(seen(cleanup), ["query: 1060"]);
    assert!(fake.removed_nothing());
    assert_eq!(fake.count("sleep"), 0);
}

#[test]
fn a_service_that_is_already_there_is_neither_loaded_over_nor_removed() {
    for (state_code, marked) in [(4, false), (1, false), (1, true)] {
        let fake = Fake::with(|state| {
            state.service = Some(state_code);
            state.marked = marked;
            state.held = true;
        });
        let evidence = fake.run();
        assert_eq!(evidence.result, Some(TestResult::Error));
        assert_eq!(evidence.reasons.len(), 1);
        let reason = &evidence.reasons[0];
        assert!(reason.starts_with("a service named WinDivert already exists"), "{reason}");
        assert!(reason.contains("the driver was not loaded"), "{reason}");
        assert!(reason.contains("nothing was removed"), "{reason}");
        assert!(fake.touched_no_file() && fake.removed_nothing());
        assert_eq!(
            fake.log(),
            ["save", "sc query WinDivert", "key", "sc qc WinDivert", "save", "save"]
        );
        let before = evidence.before.as_ref().unwrap();
        assert!(!before.absent);
        assert_eq!(before.query.state_code, Some(state_code));
        assert_eq!(before.registry_key.delete_flag, Some(marked));
        assert!(before.configuration.as_ref().unwrap().output.contains("BINARY_PATH_NAME"));
        assert!(evidence.cleanup.is_none() && evidence.files.is_empty() && evidence.complete);
        assert_eq!(fake.0.borrow().saves.last().unwrap()["cleanup"], Value::Null);
    }
}

#[test]
fn a_registry_key_without_a_listed_service_also_counts_as_a_service() {
    let fake = Fake::with(|state| {
        state.key_before =
            Some(KeyState { exists: Some(true), delete_flag: Some(true), problem: None });
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Error));
    let reason = &evidence.reasons[0];
    assert!(reason.contains("already exists (sc.exe query exited with 1060"), "{reason}");
    assert!(reason.contains("its registry key exists"), "{reason}");
    assert!(fake.touched_no_file() && fake.removed_nothing());
    assert!(evidence.cleanup.is_none());
}

#[test]
fn nothing_is_loaded_when_the_service_cannot_be_looked_at() {
    // sc.exe does not run.
    let fake = Fake::with(|state| state.sc_problem_before = Some(String::from("no sc.exe")));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Error));
    let reason = &evidence.reasons[0];
    assert!(reason.contains("could not be told (no sc.exe; registry key: absent)"), "{reason}");
    assert!(fake.touched_no_file() && fake.removed_nothing() && evidence.cleanup.is_none());

    // sc.exe answers with something else than "no such service".
    let fake = Fake::with(|state| state.query_exit = Some(5));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Error));
    let reason = &evidence.reasons[0];
    assert!(reason.contains("could not be told (sc.exe query exited with 5;"), "{reason}");
    assert!(fake.touched_no_file() && fake.removed_nothing() && evidence.cleanup.is_none());

    // sc.exe finds no service, and the registry cannot be read.
    let fake = Fake::with(|state| {
        state.key_before = Some(KeyState {
            exists: None,
            delete_flag: None,
            problem: Some(String::from("access denied")),
        });
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Error));
    let reason = &evidence.reasons[0];
    assert!(reason.contains("registry key: access denied"), "{reason}");
    assert!(fake.touched_no_file() && fake.removed_nothing() && evidence.cleanup.is_none());
}

#[test]
fn without_a_folder_nothing_is_loaded() {
    let fake = Fake::clean();
    let evidence = fake.run_in(None);
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert_eq!(evidence.reasons.len(), 1);
    assert!(evidence.reasons[0].contains("needs --windivert"), "{}", evidence.reasons[0]);
    assert!(fake.touched_no_file() && fake.removed_nothing());
    assert_eq!(evidence.windivert_folder, None);
    // The service is still looked for afterwards, and is not there.
    assert_eq!(evidence.cleanup.as_ref().unwrap().outcome, Outcome::Gone);
}

/// The errors the verification can give, with the result each must lead to.
fn verification_errors() -> Vec<(VerifyError, TestResult, &'static str, Option<&'static str>)> {
    let dll = PathBuf::from(FOLDER).join("WinDivert.dll");
    let sys = PathBuf::from(FOLDER).join("WinDivert64.sys");
    vec![
        (
            VerifyError::Folder {
                folder: PathBuf::from(FOLDER),
                problem: FolderError::NotAbsolute,
            },
            TestResult::Error,
            "folder",
            None,
        ),
        (
            VerifyError::Read {
                file: DriverFile::Sys,
                path: sys.clone(),
                source: io::Error::from(io::ErrorKind::NotFound),
            },
            TestResult::Error,
            "read",
            Some("WinDivert64.sys"),
        ),
        (
            VerifyError::PinMismatch {
                file: DriverFile::Dll,
                path: dll,
                found: FileDigest { len: 5, sha256: Sha256Digest::new([7; 32]) },
            },
            TestResult::Failed,
            "SHA-256 pin",
            Some("WinDivert.dll"),
        ),
        (
            VerifyError::Untrusted {
                file: DriverFile::Sys,
                path: sys,
                status: Win32Error::NO_SIGNATURE,
            },
            TestResult::Failed,
            "Authenticode",
            Some("WinDivert64.sys"),
        ),
    ]
}

#[test]
fn files_that_fail_the_verification_are_never_loaded() {
    for (error, result, check, file) in verification_errors() {
        let text = error.to_string();
        let fake = Fake::with(|state| {
            state.verify_error = Some(error);
            state.digests_match = false;
            state.trust_sys = Err(Win32Error::NO_SIGNATURE);
        });
        let evidence = fake.run();
        assert_eq!(evidence.result, Some(result), "{check}");
        assert_eq!(evidence.reasons, [format!("the driver was not loaded: {text}")]);
        assert!(fake.loaded_nothing(), "{check}");
        assert_eq!(fake.count("verify"), 1);
        let verification = evidence.verification.as_ref().unwrap();
        assert!(!verification.passed && verification.release.is_none());
        assert!(verification.library_signed.is_none());
        assert_eq!(verification.failed_check.as_deref(), Some(check));
        assert_eq!(verification.failed_file, file);
        assert_eq!(verification.detail.as_deref(), Some(text.as_str()));
        // What the files are is recorded all the same.
        assert_eq!(evidence.files.len(), 2);
        assert!(evidence.files.iter().all(|file| file.pin_matches == Some(false)));
        assert!(evidence.files.iter().all(|file| !file.authenticode_valid));
        assert_eq!(evidence.files[0].authenticode_error.as_ref().unwrap().hex, "0x800B0100");
        assert_eq!(evidence.files[0].sha256.as_deref(), Some("07".repeat(32).as_str()));
        // Nothing was loaded, so no service is there to remove; it is looked for all the same.
        assert!(evidence.load.is_none() && evidence.open.is_none() && evidence.version.is_none());
        assert_eq!(evidence.cleanup.as_ref().unwrap().outcome, Outcome::Gone);
        assert!(fake.removed_nothing());
    }
}

#[test]
fn a_file_that_cannot_be_read_is_recorded_as_such() {
    let fake = Fake::with(|state| {
        state.digest_problem = Some(String::from("not found"));
        state.verify_error = Some(VerifyError::Read {
            file: DriverFile::Dll,
            path: PathBuf::from(FOLDER).join("WinDivert.dll"),
            source: io::Error::from(io::ErrorKind::NotFound),
        });
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Error));
    let file = &evidence.files[0];
    assert_eq!((file.length, file.sha256.as_deref(), file.pin_matches), (None, None, None));
    assert_eq!(file.read_problem.as_deref(), Some("not found"));
    assert!(fake.loaded_nothing());
}

#[test]
fn a_blocked_driver_fails_the_test_and_the_service_its_start_left_is_deleted() {
    let fake = Fake::with(|state| state.open_error = Some(Win32Error::DRIVER_BLOCKED));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(evidence.reasons.len(), 1, "{:?}", evidence.reasons);
    let reason = &evidence.reasons[0];
    assert!(reason.starts_with("WinDivertOpen failed: "), "{reason}");
    assert!(reason.contains("1275"), "{reason}");
    assert!(reason.contains("ERROR_DRIVER_BLOCKED"), "{reason}");
    assert!(reason.ends_with("(the driver was blocked from loading, as Code Integrity does)"));
    let open = evidence.open.as_ref().unwrap();
    assert!(!open.call.ok);
    let error = open.call.error.as_ref().unwrap();
    assert_eq!((error.code, error.name), (1275, Some("ERROR_DRIVER_BLOCKED")));
    // No handle: no version, no close.
    assert!(evidence.version.is_none() && evidence.close.is_none());
    assert_eq!(fake.count("major") + fake.count("minor") + fake.count("close"), 0);
    // The start that failed left the service registered and stopped: it is deleted, never
    // stopped, and WinDivert is not opened a second time.
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::Gone);
    assert!(cleanup.delete_sent && !cleanup.stop_sent);
    assert_eq!(seen(cleanup), ["query: STOPPED", "delete: 0", "query: 1060"]);
    assert_eq!((fake.count("open"), fake.count("load")), (1, 1));
    let state = fake.0.borrow();
    assert_eq!(state.saves.last().unwrap()["open"]["error"]["code"], 1275);
    assert_eq!(state.saves.last().unwrap()["result"], "failed");
}

#[test]
fn another_open_error_is_reported_without_the_note_on_code_integrity() {
    let fake = Fake::with(|state| state.open_error = Some(Win32Error::new(5)));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert!(!evidence.reasons[0].contains("Code Integrity"), "{}", evidence.reasons[0]);
    assert_eq!(evidence.cleanup.as_ref().unwrap().outcome, Outcome::Gone);
}

#[test]
fn a_library_that_does_not_load_fails_the_test() {
    let error = LoadError::Library {
        path: PathBuf::from(FOLDER).join("WinDivert.dll"),
        error: Win32Error::new(126),
    };
    let text = error.to_string();
    let fake = Fake::with(|state| state.load_error = Some(error));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(evidence.reasons, [format!("WinDivert.dll was not loaded: {text}")]);
    let load = evidence.load.as_ref().unwrap();
    assert!(!load.ok);
    assert_eq!(load.error.as_ref().unwrap().code, 126);
    assert_eq!(evidence.load_detail.as_deref(), Some(text.as_str()));
    assert_eq!(fake.count("open"), 0);
    assert!(evidence.open.is_none());
    assert_eq!(evidence.cleanup.as_ref().unwrap().outcome, Outcome::Gone);
}

#[test]
fn a_library_that_is_signed_is_recorded_as_signed() {
    let fake = Fake::with(|state| state.trust_dll = Ok(()));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Passed));
    let verification = evidence.verification.as_ref().unwrap();
    assert_eq!(verification.library_signed, Some(true));
    assert!(verification.library_signature_error.is_none());
    assert!(evidence.files[0].authenticode_valid);
}

#[test]
fn a_library_the_binding_does_not_know_is_not_loaded_and_fails_the_test() {
    let error = LoadError::UnknownLibrary {
        path: PathBuf::from(FOLDER).join("WinDivert.dll"),
        found: FileDigest { len: 5, sha256: Sha256Digest::new([7; 32]) },
    };
    let text = error.to_string();
    let fake = Fake::with(|state| state.load_error = Some(error));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(evidence.reasons, [format!("WinDivert.dll was not loaded: {text}")]);
    // No call was made, so there is no Win32 error to record.
    let load = evidence.load.as_ref().unwrap();
    assert!(!load.ok && load.error.is_none());
    assert_eq!(fake.count("open"), 0);
}

#[test]
fn a_version_that_cannot_be_read_and_a_close_that_fails_each_fail_the_test() {
    let fake = Fake::with(|state| {
        state.major = Err(Win32Error::new(87));
        state.close = Err(Win32Error::new(6));
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(evidence.reasons.len(), 2, "{:?}", evidence.reasons);
    assert!(evidence.reasons[0].starts_with("the major version could not be read: "));
    assert!(evidence.reasons[1].starts_with("WinDivertClose failed: "));
    let version = evidence.version.as_ref().unwrap();
    assert_eq!((version.major, version.minor), (None, Some(2)));
    assert_eq!(version.major_error.as_ref().unwrap().code, 87);
    let close = evidence.close.as_ref().unwrap();
    assert!(!close.ok);
    assert_eq!(close.error.as_ref().unwrap().code, 6);
    // The handle is closed although the version was not read, and the service is removed.
    assert_eq!(fake.count("close"), 1);
    assert_eq!(evidence.cleanup.as_ref().unwrap().outcome, Outcome::Gone);

    let fake = Fake::with(|state| state.minor = Err(Win32Error::new(87)));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert!(evidence.reasons[0].starts_with("the minor version could not be read: "));
}

#[test]
fn another_version_than_the_pinned_one_is_a_warning() {
    let fake = Fake::with(|state| state.minor = Ok(3));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Passed));
    assert_eq!(
        evidence.warnings,
        ["the driver reports version 2.3, and the pinned files are WinDivert 2.2"]
    );
}

#[test]
fn a_service_that_stays_marked_for_deletion_fails_when_the_wait_ends() {
    let fake = Fake::with(|state| {
        state.held = true;
        state.stop_polls = 0;
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(
        evidence.reasons,
        ["the service WinDivert is stopped and marked for deletion, but was still listed after \
          30 s: something holds a handle on it"]
    );
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::StoppedAndMarkedForDeletion);
    assert!(cleanup.stop_sent && cleanup.delete_sent);
    // Running: stop. Stopped: delete, which says it already is marked. Then 59 identical looks,
    // listed once.
    assert_eq!(
        seen(cleanup),
        [
            "query: RUNNING",
            "stop: STOP_PENDING",
            "query: STOPPED",
            "delete: 1072",
            "query: STOPPED x59"
        ]
    );
    // The wait has a bound: 61 looks, 60 pauses, 30 s.
    assert_eq!(fake.count("sc query"), 1 + 61);
    assert_eq!(fake.count("sleep"), 60);
    assert_eq!(cleanup.waited_ms, 30_000);
    assert_eq!((fake.count("sc stop"), fake.count("sc delete")), (1, 1));
    assert_eq!(cleanup.registry_key_after.as_ref().unwrap().delete_flag, Some(true));
    assert_eq!(fake.count("open"), 1);
}

#[test]
fn a_service_that_does_not_stop_fails_and_is_told_to_stop_only_once() {
    let fake = Fake::with(|state| state.stop_refused = true);
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    let reason = &evidence.reasons[0];
    assert!(
        reason.starts_with("the service WinDivert was not removed: after 30 s it is still RUNNING"),
        "{reason}"
    );
    assert!(reason.ends_with("(stop sent: true, delete sent: false)"), "{reason}");
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::StillPresent);
    assert_eq!(seen(cleanup), ["query: RUNNING", "stop: 1052", "query: RUNNING x60"]);
    assert_eq!((fake.count("sc stop"), fake.count("sc delete")), (1, 0));
}

#[test]
fn a_stopped_service_that_stays_listed_after_its_delete_fails() {
    // A start that failed left the service, and something else holds a handle on it: the
    // delete marks it, and it stays listed.
    let fake = Fake::with(|state| {
        state.open_error = Some(Win32Error::DRIVER_BLOCKED);
        state.held = true;
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(evidence.reasons.len(), 2, "{:?}", evidence.reasons);
    assert!(evidence.reasons[0].starts_with("WinDivertOpen failed: "));
    assert!(evidence.reasons[1].contains("stopped and marked for deletion"));
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::StoppedAndMarkedForDeletion);
    assert_eq!(seen(cleanup), ["query: STOPPED", "delete: 0", "query: STOPPED x60"]);
    assert_eq!((fake.count("sc stop"), fake.count("sc delete"), fake.count("open")), (0, 1, 1));
}

#[test]
fn a_registry_key_that_outlives_the_service_fails() {
    let fake = Fake::with(|state| {
        state.key_after =
            Some(KeyState { exists: Some(true), delete_flag: Some(true), problem: None });
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(
        evidence.reasons,
        ["sc.exe no longer lists the service WinDivert, but its registry key is still there \
          after 30 s"]
    );
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::GoneButKeyRemains);
    // The service was gone after 1 s; the key was looked at every 500 ms until the 30 s were
    // over.
    assert_eq!(cleanup.waited_ms, 30_000);
    assert_eq!(cleanup.registry_key_looks, 1 + 58);
    assert_eq!(fake.count("sleep"), 2 + 58);

    let fake = Fake::with(|state| {
        state.key_after = Some(KeyState {
            exists: None,
            delete_flag: None,
            problem: Some(String::from("access denied")),
        });
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert!(
        evidence.reasons[0]
            .ends_with("its registry key could not be read after 30 s: access denied"),
        "{}",
        evidence.reasons[0]
    );
    assert_eq!(evidence.cleanup.as_ref().unwrap().outcome, Outcome::GoneButKeyRemains);
}

#[test]
fn a_registry_key_that_goes_a_little_after_the_service_is_waited_for() {
    let fake = Fake::with(|state| state.key_lingers = 3);
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Passed), "{:?}", evidence.reasons);
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::Gone);
    // Three looks found the key, the fourth did not; each wait is 500 ms, after the 1 s the
    // service took.
    assert_eq!(cleanup.registry_key_looks, 4);
    assert_eq!(cleanup.waited_ms, 1000 + 3 * 500);
    assert_eq!(cleanup.registry_key_after.as_ref().unwrap().exists, Some(false));
}

#[test]
fn the_wait_is_bounded_by_time_and_slow_sc_calls_do_not_stretch_it() {
    // Every sc.exe call takes its whole 10 s, and the service never goes. Counting 60 looks
    // would take more than ten minutes; the bound is 30 s on the clock, plus the look and
    // the command that were under way when it passed.
    let fake = Fake::with(|state| {
        state.held = true;
        state.stop_polls = 0;
        state.sc_takes_ms = 10_000;
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::StoppedAndMarkedForDeletion);
    assert_eq!(
        seen(cleanup),
        ["query: RUNNING", "stop: STOP_PENDING", "query: STOPPED", "delete: 1072"]
    );
    assert!(cleanup.waited_ms >= 30_000, "{}", cleanup.waited_ms);
    assert!(cleanup.waited_ms <= 30_000 + 2 * 10_000 + 500, "{}", cleanup.waited_ms);
    assert_eq!(fake.count("sc query"), 1 + 2);
    assert_eq!(evidence.reasons.len(), 1);
    assert!(evidence.reasons[0].contains("still listed after 40 s"), "{}", evidence.reasons[0]);
}

#[test]
fn the_worst_case_outside_the_driver_adds_up_from_the_limits() {
    // What bounds the test outside WinDivert.dll, with the 5 s that the command runner gives
    // a program's output after its own limit: two sc.exe calls before, the signers, the wait
    // for the service with the look and the command under way when it ends, and half a
    // minute for reading and hashing two small files and writing the evidence.
    let grace = Duration::from_secs(5);
    assert_eq!(crate::command::OUTPUT_GRACE, grace);
    let sc = SC_TIMEOUT + grace;
    let expected = 2 * sc + (SIGNERS_TIMEOUT + grace) + GONE_WAIT + 2 * sc + LOCAL_WORK;
    assert_eq!(WORST_CASE_OUTSIDE_THE_DRIVER, expected);
    assert_eq!(
        (SC_TIMEOUT, GONE_WAIT, POLL),
        (Duration::from_secs(10), Duration::from_secs(30), Duration::from_millis(500))
    );
    // The catalog's limit leaves at least two minutes for the load, the open and the close.
    let limit = crate::catalog::find(ID).unwrap().time_limit;
    assert!(limit >= WORST_CASE_OUTSIDE_THE_DRIVER + Duration::from_secs(120), "{limit:?}");
}

#[test]
fn a_state_that_cannot_be_read_after_the_load_is_an_error() {
    let fake =
        Fake::with(|state| state.sc_problem_after = Some(String::from("sc.exe gave no answer")));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert_eq!(
        evidence.reasons,
        ["whether the service WinDivert is gone could not be told: sc.exe gave no answer"]
    );
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::Unknown);
    assert_eq!(cleanup.commands.len(), 1);
    assert_eq!(cleanup.commands[0].problem.as_deref(), Some("sc.exe gave no answer"));
    // One look, no wait: nothing can be decided from no answer.
    assert_eq!(fake.count("sleep"), 0);
    assert!(fake.removed_nothing());
}

#[test]
fn signers_that_cannot_be_collected_are_only_a_warning() {
    let fake =
        Fake::with(|state| state.signers = Err(String::from("powershell.exe exited with 1")));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Passed));
    assert!(evidence.reasons.is_empty());
    assert_eq!(evidence.warnings, ["the signers were not collected: powershell.exe exited with 1"]);
    let signers = evidence.signers.as_ref().unwrap();
    assert!(!signers.collected && signers.files.is_none());
    assert_eq!(signers.problem.as_deref(), Some("powershell.exe exited with 1"));
    assert_eq!(fake.count("open"), 1);
}

#[test]
fn the_signers_are_collected_even_for_files_that_fail_the_verification() {
    let (error, ..) = verification_errors().remove(3);
    let fake = Fake::with(|state| state.verify_error = Some(error));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert!(evidence.signers.as_ref().unwrap().collected);
    assert!(fake.loaded_nothing());
}

#[test]
fn without_a_place_for_the_evidence_nothing_is_loaded() {
    let fake = Fake::with(|state| state.save_fails = Box::new(|_| true));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert_eq!(
        evidence.reasons,
        ["the evidence could not be saved (the disk is full): the driver was not loaded"]
    );
    assert!(evidence.complete);
    assert_eq!(fake.log(), ["save"]);
}

#[test]
fn a_verdict_that_cannot_be_saved_is_an_error() {
    // Every save works but the last one.
    let saves = Fake::clean();
    saves.run();
    let last = saves.count("save") - 1;
    let fake = Fake::with(|state| state.save_fails = Box::new(move |call| call == last));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert_eq!(evidence.reasons, ["the evidence could not be saved: the disk is full"]);
    assert_eq!(evidence.warnings, ["the evidence could not be saved: the disk is full"]);
    // The service was removed all the same.
    assert_eq!(evidence.cleanup.as_ref().unwrap().outcome, Outcome::Gone);

    // A save in between that fails is a warning: the later ones hold everything.
    let fake = Fake::with(|state| state.save_fails = Box::new(|call| call == 2 || call == 3));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Passed));
    assert_eq!(evidence.warnings, ["the evidence could not be saved: the disk is full"]);
    assert_eq!(fake.0.borrow().saves.last().unwrap()["warnings"][0], evidence.warnings[0]);
}

#[test]
fn the_state_is_read_from_the_line_with_a_matching_code_and_name() {
    let running = State::status(4).output;
    assert_eq!(service_state(&running), Some((4, "RUNNING")));
    assert_eq!(service_state(&State::status(1).output), Some((1, "STOPPED")));
    assert_eq!(service_state(&State::status(3).output), Some((3, "STOP_PENDING")));
    // The TYPE line, `1  KERNEL_DRIVER`, comes first and is not a state.
    assert!(running.find("KERNEL_DRIVER").unwrap() < running.find("RUNNING").unwrap());
    // A German Windows translates the labels, not the values.
    let german = "\r\nSERVICE_NAME: WinDivert \r\n        TYP                : 1  KERNEL_DRIVER  \
                  \r\n        STATUS             : 4  RUNNING \r\n        WIN32_BEENDIGUNGSCODE : 0  \
                  (0x0)\r\n";
    assert_eq!(service_state(german), Some((4, "RUNNING")));
    // No state: an error text, a code with another name, a name with another code, nothing.
    assert_eq!(
        service_state("[SC] OpenService FAILED 1060:\r\n\r\nThe specified service ..."),
        None
    );
    assert_eq!(service_state("        STATE              : 4  STOPPED \r\n"), None);
    assert_eq!(service_state("        STATE              : 9  RUNNING \r\n"), None);
    assert_eq!(service_state("        WIN32_EXIT_CODE    : 0  (0x0)\r\n"), None);
    assert_eq!(service_state("RUNNING"), None);
    assert_eq!(service_state(""), None);
}

#[test]
fn long_output_is_shortened_and_line_ends_made_plain() {
    assert_eq!(shortened("  a\r\nb\r\n"), "a\nb");
    let long = "é".repeat(OUTPUT_LIMIT + 10);
    let cut = shortened(&long);
    assert_eq!(cut.chars().count(), OUTPUT_LIMIT + " [...]".len());
    assert!(cut.ends_with("é [...]"));
    assert_eq!(shortened(&"x".repeat(OUTPUT_LIMIT)), "x".repeat(OUTPUT_LIMIT));
}

#[test]
fn the_registry_answer_becomes_the_state_of_the_key() {
    let absent = key_state(Presence::NoKey);
    assert_eq!((absent.exists, absent.delete_flag, absent.problem), (Some(false), None, None));
    let there = key_state(Presence::NoValue);
    assert_eq!((there.exists, there.delete_flag), (Some(true), Some(false)));
    let marked = key_state(Presence::Value);
    assert_eq!((marked.exists, marked.delete_flag), (Some(true), Some(true)));
    let unknown = key_state(Presence::Failed(String::from("access denied")));
    assert_eq!((unknown.exists, unknown.delete_flag), (None, None));
    assert_eq!(unknown.problem.as_deref(), Some("access denied"));
}

#[test]
fn the_signers_command_holds_no_double_quote_and_takes_only_plain_folders() {
    let script = signers_script(Path::new(FOLDER)).unwrap();
    assert!(!script.contains('"'), "{script}");
    assert!(!script.contains('\n'), "{script}");
    assert!(script.contains(&format!("@('{FOLDER}\\WinDivert.dll', '{FOLDER}\\WinDivert64.sys')")));
    assert!(script.contains("Get-AuthenticodeSignature -LiteralPath $path"), "{script}");
    // A trailing separator does not double.
    let script = signers_script(Path::new("C:\\wd\\x64\\")).unwrap();
    assert!(script.contains("'C:\\wd\\x64\\WinDivert.dll'"), "{script}");
    // It reads: no command in it changes anything.
    for word in ["Set-", "Remove-", "New-Item", "Start-", "Invoke-", "ExecutionPolicy", "iex"] {
        assert!(!script.contains(word), "{word}");
    }
    for folder in
        ["", "C:\\it's\\x64", "C:\\a`b", "C:\\$x", "C:\\a;b", "C:\\a\"b", "C:\\ü", "C:\\a\nb"]
    {
        let refused = signers_script(Path::new(folder));
        assert!(refused.is_err(), "{folder:?}");
    }
}

#[test]
fn the_evidence_is_written_as_json_and_written_over() {
    let dir = std::env::temp_dir().join(format!("badwire-vmtests-drv-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(EVIDENCE_FILE);
    let passed = Fake::clean().run();
    write_evidence(&path, &passed).unwrap();
    let long = std::fs::read_to_string(&path).unwrap();
    // A shorter document replaces a longer one whole.
    let short = Evidence::new(None);
    write_evidence(&path, &short).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.len() < long.len());
    let read: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(read, serde_json::to_value(&short).unwrap());
    assert_eq!(read["complete"], false);
    assert_eq!(read["doctor"], DOCTOR_NOTE);
    // Every field is there, `null` where nothing was found yet.
    for key in [
        "schema_version",
        "test",
        "windivert_folder",
        "doctor",
        "before",
        "files",
        "verification",
        "signers",
        "load",
        "load_detail",
        "open",
        "version",
        "close",
        "cleanup",
        "warnings",
        "complete",
        "result",
        "reasons",
    ] {
        assert!(read.get(key).is_some(), "{key}");
    }
    let missing = dir.join("no-such-folder").join(EVIDENCE_FILE);
    let problem = write_evidence(&missing, &short).unwrap_err();
    assert!(problem.contains("no-such-folder"), "{problem}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn in_a_test_binary_the_test_reports_an_error_and_loads_nothing() {
    let vm = crate::guest::test_proof();
    let out = std::env::temp_dir().join(format!("badwire-vmtests-drv-none-{}", std::process::id()));
    let report = t_drv_1(&vm, Some(Path::new(FOLDER)), &out);
    assert_eq!((report.id.as_str(), report.result), ("T-DRV-1", TestResult::Error));
    assert!(report.message.unwrap().contains("never into the library's own tests"));
    // It wrote nothing, not even its folder.
    assert!(!out.exists());
}

/// A service name no machine has.
#[cfg(windows)]
const NO_SUCH_SERVICE: &str = "badwire-test-no-such-service-41c7";

#[cfg(windows)]
#[test]
fn sc_exe_reports_a_running_service_and_a_missing_one() {
    // Only queries, and never of WinDivert: the RPC service, which every Windows runs, and a
    // name that does not exist.
    let running = sc_exe(&["query", "RpcSs"]).unwrap();
    assert_eq!(running.exit_code, Some(0), "{}", running.output);
    assert_eq!(service_state(&running.output), Some((4, "RUNNING")), "{}", running.output);
    let missing = sc_exe(&["query", NO_SUCH_SERVICE]).unwrap();
    assert_eq!(missing.exit_code, Some(SERVICE_DOES_NOT_EXIST), "{}", missing.output);
    assert_eq!(service_state(&missing.output), None);
}

#[test]
fn the_registry_key_is_the_one_of_the_service() {
    assert_eq!(SERVICE_KEY, format!("SYSTEM\\CurrentControlSet\\Services\\{SERVICE}"));
}

#[test]
fn the_exit_codes_are_the_ones_windows_documents() {
    // winerror.h: these are what the cleanup compares sc.exe's exit code with.
    assert_eq!((SERVICE_DOES_NOT_EXIST, SERVICE_MARKED_FOR_DELETE), (1060, 1072));
    assert_eq!(Win32Error::new(1060).name(), Some("ERROR_SERVICE_DOES_NOT_EXIST"));
    assert_eq!(Win32Error::new(1072).name(), Some("ERROR_SERVICE_MARKED_FOR_DELETE"));
}

#[cfg(windows)]
#[test]
fn the_signers_of_two_files_are_collected_with_powershell() {
    // Two files that are not WinDivert, in a folder of their own: the command only reads them.
    let dir = std::env::temp_dir().join(format!("badwire-vmtests-signers-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for file in DriverFile::ALL {
        std::fs::write(dir.join(file.file_name()), b"not a driver").unwrap();
    }
    let collected = collect_signers(&dir);
    std::fs::remove_dir_all(&dir).unwrap();
    let files = collected.unwrap();
    let files = files.as_array().unwrap();
    assert_eq!(files.len(), 2);
    assert!(files[0]["path"].as_str().unwrap().ends_with("\\WinDivert.dll"));
    assert!(files[1]["path"].as_str().unwrap().ends_with("\\WinDivert64.sys"));
    for file in files {
        // Windows says `NotSigned` or `UnknownError` of a file that is no program.
        assert_ne!(file["status"], "Valid");
        assert!(file["status"].as_str().is_some_and(|status| !status.is_empty()));
        assert_eq!(file["signer_subject"], Value::Null);
        assert_eq!(file["timestamp_signer_thumbprint"], Value::Null);
    }
    // A folder that is not there is a problem, not a panic and not an empty answer.
    assert!(collect_signers(&dir.join("gone")).is_err());
}

#[cfg(windows)]
#[test]
fn the_signer_of_a_signed_file_is_reported_with_its_certificate() {
    // Copies of a Windows file that carries its signature in itself, under the two names. They
    // are read, never loaded.
    let system32 = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
    let signed = ["winload.exe", "winload.efi", "ntoskrnl.exe"]
        .iter()
        .map(|name| system32.join(name))
        .find(|path| path.is_file())
        .unwrap();
    let dir = std::env::temp_dir().join(format!("badwire-vmtests-signed-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for file in DriverFile::ALL {
        std::fs::copy(&signed, dir.join(file.file_name())).unwrap();
    }
    let collected = collect_signers(&dir);
    std::fs::remove_dir_all(&dir).unwrap();
    let files = collected.unwrap();
    for file in files.as_array().unwrap() {
        assert_eq!(file["status"], "Valid", "{file}");
        assert!(file["signer_subject"].as_str().unwrap().contains("Microsoft"), "{file}");
        assert!(file["signer_issuer"].as_str().unwrap().contains("Microsoft"), "{file}");
        let thumbprint = file["signer_thumbprint"].as_str().unwrap();
        assert!(thumbprint.len() == 40 && thumbprint.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(file["signer_not_after"].as_str().unwrap().ends_with('Z'), "{file}");
        assert!(file["timestamp_signer_subject"].is_string(), "{file}");
        assert!(file["timestamp_signer_thumbprint"].is_string(), "{file}");
    }
}
