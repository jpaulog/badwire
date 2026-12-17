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

use badwire_divert::windivert::{
    FolderError, Sha256Digest, WINDIVERT_2_2_0_A, WINDIVERT_2_2_0_B, WINDIVERT_2_2_0_C,
    WINDIVERT_2_2_1_A,
};
use badwire_doctor::error::RegistryError;
use badwire_doctor::host::service::STATES;
use badwire_doctor::report::{self as doctor_report, Check as DoctorCheck, Report, Status};
use serde_json::{Value, json};

use super::*;

/// The folder the fake files are in.
const FOLDER: &str = "C:\\badwire-test\\windivert\\unpacked\\WinDivert-2.2.2-A\\x64";

/// The `badwire.exe` the fake machine is told to run.
const BADWIRE: &str = "C:\\badwire-test\\bin\\badwire.exe";

/// What `badwire doctor --json` prints on a healthy machine in evaluation mode: `driver` is the
/// version the loaded driver reports, or `None` when no WinDivert service exists, and `events`
/// the status of the Code Integrity check.
fn doctor_output(driver: Option<(Option<u64>, Option<u64>)>, events: Status) -> String {
    let (status, loaded) = match driver {
        None => (Status::Ok, json!({ "state": "not_installed", "opened": false, "version": null })),
        Some((major, minor)) => (
            if (major, minor) == (Some(2), Some(2)) { Status::Ok } else { Status::Warning },
            json!({
                "state": "running",
                "opened": true,
                "closed": true,
                "version": { "major": major, "minor": minor },
            }),
        ),
    };
    let ok = |id: &str, details: Value| DoctorCheck::new(id, Status::Ok, "fine", details);
    Report::new(vec![
        ok(doctor_report::ELEVATION, json!({ "elevated": true })),
        ok(doctor_report::ARCHITECTURE, json!({ "native": "AMD64" })),
        ok(doctor_report::DRIVER_FILES, json!({ "verified": true })),
        DoctorCheck::new(doctor_report::LOADED_DRIVER, status, "the loaded driver", loaded),
        ok(doctor_report::DRIVER_POLICY, json!({ "mode": "evaluation" })),
        DoctorCheck::new(
            doctor_report::CODE_INTEGRITY_EVENTS,
            events,
            "Code Integrity events",
            json!({ "audited": 0, "blocked": 0, "events": [] }),
        ),
    ])
    .json()
    .unwrap()
}

/// What `CiTool.exe -lp -json` prints: the vulnerable driver blocklist, the audit policy of the
/// Windows Driver Policy enforced and authorized as `audit` says, and its enforce policy as
/// `enforce` says; `None` leaves that policy out of the list.
fn citool_lists(enforce: Option<bool>, audit: Option<bool>) -> Tool {
    let mut policies = vec![json!({ "PolicyID": "{d2bda982-ccf6-4344-ac5b-0b44427b6816}",
        "FriendlyName": "Microsoft Windows Driver Policy", "IsEnforced": true,
        "IsAuthorized": true })];
    if let Some(on) = audit {
        policies.push(json!({ "PolicyID": "{784C4414-79F4-4C32-A6A5-F0FB42A51D0D}",
            "IsEnforced": on, "IsAuthorized": on }));
    }
    if let Some(on) = enforce {
        policies.push(json!({ "PolicyID": "{8F9CB695-5D48-48D6-A329-7202B44607E3}",
            "IsEnforced": on, "IsAuthorized": on }));
    }
    Tool { exit_code: Some(0), output: json!({ "Policies": policies }).to_string() }
}

/// What the fake's open with NO_INSTALL does while no driver is loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoInstall {
    /// It fails with 1060 and leaves nothing, as it must.
    Refuses,
    /// It installs and starts the driver all the same, and gives a handle.
    Opens,
    /// It fails with another error and leaves nothing.
    Fails(Win32Error),
    /// It fails with 1060, and a stopped service is registered afterwards.
    RefusesAndLeaves,
}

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
    /// How many looks at the registry after the open still find the key of a service that is
    /// gone.
    key_lingers: u32,
    /// `sc.exe` cannot be run: before the load, at the look that follows the open that must be
    /// refused, and after that look.
    sc_problem_before: Option<String>,
    sc_problem_at_refusal: Option<String>,
    sc_problem_after: Option<String>,
    /// `sc.exe query` exits with this code and names no state.
    query_exit: Option<i32>,
    /// `sc.exe query` names no state once a `stop` or a `delete` has been sent.
    query_fails_after_a_command: bool,
    /// A `stop` or a `delete` has been sent.
    commanded: bool,
    /// What the registry says instead of what the model holds: before the load, at the look
    /// that follows the open that must be refused, and after that look.
    key_before: Option<KeyState>,
    key_at_refusal: Option<KeyState>,
    key_after: Option<KeyState>,
    /// The time before the load is over: the library was loaded, or could not be.
    after: bool,
    /// The look at the service that follows the open that must be refused is still to come:
    /// its `sc.exe query`, and its look at the registry.
    refusal_sc: bool,
    refusal_key: bool,
    /// What the open with NO_INSTALL does while no driver is loaded.
    no_install: NoInstall,
    digests_match: bool,
    /// The release the two files in the folder are, when their digests match one.
    files: DriverPins,
    /// The pin policy of each verification, in order.
    policies: Vec<PinPolicy<'static>>,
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
    /// What running doctor gives instead of a report of the machine as the model holds it.
    doctor: Option<Result<Tool, String>>,
    /// The status of the Code Integrity check in the report doctor makes from the model.
    doctor_events: Status,
    /// The report of doctor cannot be written.
    doctor_save_fails: bool,
    /// What was written as the report of doctor.
    doctor_saved: Option<String>,
    /// What `CiTool.exe -lp -json` gives: by default a list in which the enforce policy of the
    /// Windows Driver Policy is in force.
    citool: Result<Tool, String>,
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
            sc_problem_at_refusal: None,
            sc_problem_after: None,
            query_exit: None,
            query_fails_after_a_command: false,
            commanded: false,
            key_before: None,
            key_at_refusal: None,
            key_after: None,
            after: false,
            refusal_sc: false,
            refusal_key: false,
            no_install: NoInstall::Refuses,
            digests_match: true,
            files: WINDIVERT_2_2_2_A,
            policies: Vec::new(),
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
            doctor: None,
            doctor_events: Status::Ok,
            doctor_save_fails: false,
            doctor_saved: None,
            citool: Ok(citool_lists(Some(true), Some(true))),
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
        self.commanded |= matches!(verb, "stop" | "delete");
        match verb {
            "query" => {
                if let Some(exit) = self.query_exit {
                    return Self::failed("OpenService", exit);
                }
                if self.commanded && self.query_fails_after_a_command {
                    return Self::failed("OpenService", 5);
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
        self.run_with(folder, Some(Path::new(BADWIRE)))
    }

    fn run_with(&self, folder: Option<&Path>, badwire: Option<&Path>) -> Evidence {
        let mut machine = self;
        run_steps(&mut machine, folder, badwire, Mode::Normal)
    }

    /// A variant run, as `--variant` asks for it: no `badwire.exe` is given.
    fn run_variant(&self) -> Evidence {
        self.run_variant_with(Some(Path::new(FOLDER)), None)
    }

    fn run_variant_with(&self, folder: Option<&Path>, badwire: Option<&Path>) -> Evidence {
        let mut machine = self;
        run_steps(&mut machine, folder, badwire, Mode::Variant)
    }

    /// A round of T-DRV-2 that asks for `release`, as `--release` gives it: no `badwire.exe`.
    fn run_enforcing(&self, release: &'static DriverPins) -> Evidence {
        let mut machine = self;
        run_steps(&mut machine, Some(Path::new(FOLDER)), None, Mode::Enforcement(release))
    }

    /// A machine whose two files are those of `release`.
    fn holding(release: DriverPins) -> Self {
        Self::with(|state| state.files = release)
    }

    /// The pin policy the one verification of the run was made with.
    fn policy(&self) -> PinPolicy<'static> {
        let state = self.0.borrow();
        assert_eq!(state.policies.len(), 1, "{:?}", state.policies);
        state.policies[0]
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
        ["digest", "authenticode", "verify", "signers", "load", "no-install", "open", "doctor"]
            .iter()
            .all(|call| self.count(call) == 0)
    }

    /// True if neither the library was loaded nor a handle opened.
    fn loaded_nothing(&self) -> bool {
        self.count("load") == 0 && self.count("no-install") == 0 && self.count("open") == 0
    }

    /// True if the service was neither stopped nor deleted.
    fn removed_nothing(&self) -> bool {
        self.count("sc stop") == 0 && self.count("sc delete") == 0
    }
}

/// The fake's proof that the files were verified: the pinned release the policy said they are.
struct Proof(Option<&'static str>);

impl State {
    /// What the two files hash to.
    fn digests(&self) -> (FileDigest, FileDigest) {
        if self.digests_match {
            (
                FileDigest { len: 47616, sha256: self.files.dll },
                FileDigest { len: 94144, sha256: self.files.sys },
            )
        } else {
            let other = FileDigest { len: 5, sha256: Sha256Digest::new([7; 32]) };
            (other, other)
        }
    }
}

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
        let at_refusal = std::mem::take(&mut state.refusal_sc);
        let problem = if at_refusal {
            &state.sc_problem_at_refusal
        } else if state.after {
            &state.sc_problem_after
        } else {
            &state.sc_problem_before
        };
        if let Some(problem) = problem {
            return Err(problem.clone());
        }
        Ok(state.sc(args[0]))
    }

    fn service_key(&mut self) -> KeyState {
        let mut state = self.0.borrow_mut();
        state.log.push(String::from("key"));
        let at_refusal = std::mem::take(&mut state.refusal_key);
        let told = if at_refusal {
            &state.key_at_refusal
        } else if state.after {
            &state.key_after
        } else {
            &state.key_before
        };
        if let Some(told) = told {
            return told.clone();
        }
        match state.service {
            None if state.after && !at_refusal && state.key_lingers > 0 => {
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
        let (dll, sys) = state.digests();
        Ok(if name == "WinDivert.dll" { dll } else { sys })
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

    fn verify(&mut self, folder: &Path, policy: &PinPolicy<'static>) -> Result<Proof, VerifyError> {
        let mut state = self.0.borrow_mut();
        assert_eq!(folder, Path::new(FOLDER));
        state.log.push(String::from("verify"));
        state.policies.push(*policy);
        if let Some(error) = state.verify_error.take() {
            return Err(error);
        }
        // The pin check of `badwire-divert`, with the policy the steps passed.
        let (dll, sys) = state.digests();
        match policy.check(&dll.sha256, &sys.sha256) {
            Ok(release) => Ok(Proof(release.map(|pins| pins.name))),
            Err(file) => Err(VerifyError::PinMismatch {
                file,
                path: folder.join(file.file_name()),
                found: if file == DriverFile::Dll { dll } else { sys },
            }),
        }
    }

    fn release(&self, verified: &Proof) -> Option<&'static str> {
        verified.0
    }

    fn dll_signature(&self, _verified: &Proof) -> Result<(), Win32Error> {
        self.0.borrow().trust_dll
    }

    fn load(&mut self, _verified: &Proof) -> Result<FakeLibrary<'m>, LoadError> {
        let mut state = self.0.borrow_mut();
        state.log.push(String::from("load"));
        match state.load_error.take() {
            Some(error) => {
                state.after = true;
                Err(error)
            }
            None => Ok(FakeLibrary(&self.0)),
        }
    }

    fn doctor(&mut self, program: &Path) -> Result<Tool, String> {
        let mut state = self.0.borrow_mut();
        assert_eq!(program, Path::new(BADWIRE));
        state.log.push(String::from("doctor"));
        if let Some(told) = &state.doctor {
            return told.clone();
        }
        // The report of the machine as it is: the driver runs while the handle is open.
        let driver = (state.service == Some(4))
            .then(|| (state.major.as_ref().ok().copied(), state.minor.as_ref().ok().copied()));
        Ok(Tool { exit_code: Some(0), output: doctor_output(driver, state.doctor_events) })
    }

    fn save_doctor(&mut self, text: &str) -> Result<(), String> {
        let mut state = self.0.borrow_mut();
        state.log.push(String::from("write-doctor"));
        if state.doctor_save_fails {
            return Err(String::from("the disk is full"));
        }
        state.doctor_saved = Some(text.to_owned());
        Ok(())
    }

    fn citool(&mut self) -> Result<Tool, String> {
        let mut state = self.0.borrow_mut();
        state.log.push(String::from("citool"));
        state.citool.clone()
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

    fn open_existing(&self) -> Result<FakeHandle<'_>, Win32Error> {
        let mut state = self.0.borrow_mut();
        state.log.push(String::from("no-install"));
        // The look that follows is the one at the refusal; every look after it is "after".
        state.after = true;
        state.refusal_sc = true;
        state.refusal_key = true;
        match state.no_install {
            NoInstall::Refuses => Err(Win32Error::SERVICE_DOES_NOT_EXIST),
            NoInstall::Fails(error) => Err(error),
            NoInstall::RefusesAndLeaves => {
                state.service = Some(1);
                state.marked = false;
                Err(Win32Error::SERVICE_DOES_NOT_EXIST)
            }
            NoInstall::Opens => {
                state.service = Some(4);
                state.marked = true;
                Ok(FakeHandle(self.0))
            }
        }
    }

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
            // 3. Load, the open that must be refused with the look that follows it, and the
            // open.
            "load",
            "save",
            "no-install",
            "sc query WinDivert",
            "key",
            "save",
            "open",
            "save",
            // 4. The version, doctor while the handle is open, and the close.
            "major",
            "minor",
            "save",
            "doctor",
            "write-doctor",
            "save",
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
    assert_eq!(verification.library_signature_valid, Some(false));
    assert_eq!(verification.library_signature_error.as_ref().unwrap().hex, "0x800B0100");
    assert!(evidence.signers.as_ref().unwrap().collected);
    assert!(evidence.load.as_ref().unwrap().ok);
    // The open with NO_INSTALL was refused with 1060, and left no service.
    let refusal = serde_json::to_value(evidence.no_install.as_ref().unwrap()).unwrap();
    assert_eq!(refusal["flags"], "SNIFF | NO_INSTALL");
    assert_eq!(refusal["expected_error"], 1060);
    assert_eq!(refusal["ok"], false);
    assert_eq!(refusal["error"]["code"], 1060);
    assert_eq!(refusal["error"]["name"], "ERROR_SERVICE_DOES_NOT_EXIST");
    assert_eq!(refusal["refused"], true);
    assert_eq!(refusal["close"], Value::Null);
    assert_eq!(refusal["query"]["exit_code"], 1060);
    assert_eq!(refusal["registry_key"]["exists"], false);
    assert_eq!(refusal["service_absent"], true);
    let open = evidence.open.as_ref().unwrap();
    assert!(open.call.ok);
    assert_eq!(
        (open.layer, open.filter, open.priority, open.flags),
        ("NETWORK", "false", 0, "SNIFF")
    );
    let version = evidence.version.as_ref().unwrap();
    assert_eq!((version.major, version.minor), (Some(2), Some(2)));
    let doctor = evidence.doctor.as_ref().unwrap();
    assert!(doctor.clean && doctor.problems.is_empty() && doctor.problem.is_none());
    assert_eq!(doctor.saved_as, Some("doctor-during.json"));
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
    assert_eq!(first["schema_version"], 2);
    assert_eq!(first["variant"], false);
    assert_eq!(first["badwire"], BADWIRE);
    assert_eq!(first["doctor"], Value::Null);
    assert_eq!(first["complete"], false);
    assert_eq!(first["result"], Value::Null);
    assert_eq!(first["windivert_folder"], FOLDER);
    let last = state.saves.last().unwrap();
    assert_eq!(last["complete"], true);
    assert_eq!(last["result"], "passed");
    assert_eq!(last["variant"], false);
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
fn doctor_runs_while_the_handle_is_open_and_its_report_is_saved_and_judged() {
    let fake = Fake::clean();
    let passed = fake.run();
    assert_eq!(passed.result, Some(TestResult::Passed), "{:?}", passed.reasons);
    let doctor = passed.doctor.as_ref().unwrap();
    assert_eq!(doctor.moment, "during");
    assert_eq!(doctor.command, format!("{BADWIRE} doctor --json"));
    assert_eq!(doctor.exit_code, Some(0));
    assert!(doctor.clean);
    let summary = doctor.summary.as_deref().unwrap();
    assert!(summary.contains("the loaded driver reports version 2.2"), "{summary}");
    // What doctor printed is saved as it is.
    let state = fake.0.borrow();
    assert_eq!(
        state.doctor_saved.as_deref(),
        Some(doctor_output(Some((Some(2), Some(2))), Status::Ok).as_str())
    );
    // Doctor ran after the open and before the close: the driver was running.
    let at = |call: &str| state.log.iter().position(|entry| entry == call).unwrap();
    assert!(at("open") < at("doctor") && at("doctor") < at("close"), "{:?}", state.log);
    assert_eq!(passed.badwire.as_deref(), Some(BADWIRE));
    assert!(passed.doctor_note.contains("doctor-before.json"), "{}", passed.doctor_note);

    let told = report(&passed, 1.5, vec![String::from("T-DRV-1/evidence.json")]);
    assert_eq!((told.id.as_str(), told.result), ("T-DRV-1", TestResult::Passed));
    let message = told.message.unwrap();
    assert!(message.contains("reports version 2.2"), "{message}");
    assert!(
        message.contains("`badwire doctor`, run while the handle was open, is clean"),
        "{message}"
    );
    assert!(!message.contains("not built yet") && !message.contains("not checked"), "{message}");
    assert!(message.starts_with("the pinned WinDivert files verified, "), "{message}");
    assert!(!message.contains("variant"), "{message}");
    assert_eq!(told.artefacts, ["T-DRV-1/evidence.json"]);
    // The files were verified with the default pins, which hold the one release badwire ships.
    drop(state);
    assert_eq!(fake.policy(), PinPolicy::default());
    assert!(!passed.variant);
}

#[test]
fn a_doctor_report_that_is_not_clean_fails_the_test_and_the_driver_is_still_removed() {
    // Doctor sees no driver although the handle is open.
    let blind = Tool { exit_code: Some(0), output: doctor_output(None, Status::Ok) };
    let fake = Fake::with(|state| state.doctor = Some(Ok(blind)));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(evidence.reasons.len(), 1, "{:?}", evidence.reasons);
    assert!(
        evidence.reasons[0]
            .starts_with("`badwire doctor`, run while the handle was open, is not clean: "),
        "{}",
        evidence.reasons[0]
    );
    assert!(evidence.reasons[0].contains("must run and report version 2.2"));
    let doctor = evidence.doctor.as_ref().unwrap();
    assert!(!doctor.clean && doctor.summary.is_none());
    assert_eq!(doctor.problems.len(), 1);
    // The report is kept, the handle is closed and the service removed all the same.
    assert_eq!(doctor.saved_as, Some("doctor-during.json"));
    assert_eq!(fake.count("close"), 1);
    assert_eq!(evidence.cleanup.as_ref().unwrap().outcome, Outcome::Gone);
    let message = report(&evidence, 1.0, Vec::new()).message.unwrap();
    assert!(message.contains("is not clean"), "{message}");

    // A blocked load in the Code Integrity log, and output that is no report.
    let fake = Fake::with(|state| state.doctor_events = Status::Fail);
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert!(evidence.reasons[0].contains("code_integrity_events is fail"));
    let garbage = Tool { exit_code: Some(3), output: String::from("panicked") };
    let fake = Fake::with(|state| state.doctor = Some(Ok(garbage)));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(evidence.doctor.as_ref().unwrap().exit_code, Some(3));
    assert!(evidence.reasons[0].contains("is not its JSON document"));
}

#[test]
fn an_audited_load_that_doctor_reports_is_a_warning_of_the_test() {
    let fake = Fake::with(|state| state.doctor_events = Status::Warning);
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Passed), "{:?}", evidence.reasons);
    assert_eq!(evidence.warnings, ["doctor during: Code Integrity events"]);
    assert!(evidence.doctor.as_ref().unwrap().clean);
}

#[test]
fn a_doctor_that_cannot_be_run_or_saved_is_an_error_and_the_driver_is_still_removed() {
    let fake = Fake::with(|state| {
        state.doctor = Some(Err(String::from("badwire.exe gave no answer within 200 s")));
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert!(
        evidence.reasons[0].starts_with(
            "`badwire doctor --json` could not be run while the handle was open: badwire.exe gave"
        ),
        "{}",
        evidence.reasons[0]
    );
    let doctor = evidence.doctor.as_ref().unwrap();
    assert!(!doctor.clean && doctor.saved_as.is_none() && doctor.problem.is_some());
    assert_eq!(fake.count("write-doctor"), 0);
    assert_eq!(fake.count("close"), 1);
    assert_eq!(evidence.cleanup.as_ref().unwrap().outcome, Outcome::Gone);

    // The report is part of the result: one that cannot be written is an error.
    let fake = Fake::with(|state| state.doctor_save_fails = true);
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert!(evidence.reasons[0].contains("could not be saved"), "{}", evidence.reasons[0]);
    let doctor = evidence.doctor.as_ref().unwrap();
    assert!(doctor.clean && doctor.saved_as.is_none());
    assert_eq!(fake.count("close"), 1);
}

#[test]
fn doctor_is_not_run_when_no_handle_opened() {
    for change in [
        (|state: &mut State| state.open_error = Some(Win32Error::DRIVER_BLOCKED)) as fn(&mut State),
        |state| state.verify_error = Some(verification_errors().remove(0).0),
        |state| state.service = Some(4),
    ] {
        let fake = Fake::with(change);
        let evidence = fake.run();
        assert_ne!(evidence.result, Some(TestResult::Passed));
        assert_eq!(fake.count("doctor"), 0, "{:?}", fake.log());
        assert!(evidence.doctor.is_none());
        let message = report(&evidence, 1.0, Vec::new()).message.unwrap();
        assert!(!message.contains("not built yet"), "{message}");
    }
}

#[test]
fn without_the_badwire_program_or_with_a_relative_one_nothing_is_loaded() {
    let fake = Fake::clean();
    let evidence = fake.run_with(Some(Path::new(FOLDER)), None);
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert_eq!(evidence.reasons.len(), 1);
    assert!(evidence.reasons[0].contains("needs --badwire"), "{}", evidence.reasons[0]);
    assert!(fake.touched_no_file() && fake.removed_nothing());
    assert_eq!(evidence.badwire, None);
    // The program is asked for first: the service is not even looked for (section 12, step 1).
    assert_eq!(fake.log(), ["save", "save"]);
    assert!(evidence.before.is_none() && evidence.cleanup.is_none() && evidence.complete);

    // A relative path would be looked for in the current directory or on PATH.
    let fake = Fake::clean();
    let evidence = fake.run_with(Some(Path::new(FOLDER)), Some(Path::new("badwire.exe")));
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert!(evidence.reasons[0].contains("not an absolute path"), "{}", evidence.reasons[0]);
    assert!(fake.touched_no_file() && fake.removed_nothing());
    assert_eq!(fake.log(), ["save", "save"]);
    assert!(evidence.before.is_none() && evidence.cleanup.is_none());

    // Without the program and without the folder, the program is what the test names: it is
    // asked for first.
    let fake = Fake::clean();
    let evidence = fake.run_with(None, None);
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert_eq!(evidence.reasons.len(), 1);
    assert!(evidence.reasons[0].contains("needs --badwire"), "{}", evidence.reasons[0]);
    assert_eq!(fake.log(), ["save", "save"]);
}

/// The paths are those of the Windows guest, so the rule goes by their text and is the same
/// on every system the tests run on.
#[test]
fn the_path_of_the_badwire_program_is_judged_as_a_windows_path_on_every_system() {
    for good in [BADWIRE, "c:\\bin\\badwire.exe", "Z:\\badwire.exe", "C:\\a b\\ü\\badwire.exe"] {
        assert!(is_drive_path(Path::new(good)), "{good}");
        // Without a folder the test ends after step 1, which is the step that judges the path:
        // the service was looked at, so the path was accepted.
        let fake = Fake::clean();
        let evidence = fake.run_with(None, Some(Path::new(good)));
        assert_eq!(evidence.badwire.as_deref(), Some(good));
        assert!(evidence.before.is_some(), "{good}: {:?}", evidence.reasons);
        assert_eq!(evidence.reasons.len(), 1, "{good}: {:?}", evidence.reasons);
        assert!(evidence.reasons[0].starts_with("no WinDivert folder was given"), "{good}");
    }
    for bad in [
        "",
        "badwire.exe",
        "bin\\badwire.exe",
        ".\\badwire.exe",
        // Relative to the current directory of a drive, and to the current drive.
        "C:badwire.exe",
        "C:",
        "\\bin\\badwire.exe",
        // Written with a slash, as no Windows program reports a path.
        "C:/bin/badwire.exe",
        // Absolute where the tests may run, and no path of the guest.
        "/usr/bin/badwire",
        "/c/bin/badwire.exe",
        // Not on a drive letter.
        "\\\\server\\share\\badwire.exe",
        "\\\\?\\C:\\bin\\badwire.exe",
        "1:\\badwire.exe",
        "é:\\badwire.exe",
        " C:\\bin\\badwire.exe",
    ] {
        assert!(!is_drive_path(Path::new(bad)), "{bad}");
        let fake = Fake::clean();
        let evidence = fake.run_with(Some(Path::new(FOLDER)), Some(Path::new(bad)));
        assert_eq!(evidence.result, Some(TestResult::Error), "{bad}");
        assert_eq!(
            evidence.reasons,
            [format!(
                "--badwire {bad} is not an absolute path on a drive (a drive letter, a colon and \
                 a backslash, as in C:\\badwire-test\\bin\\badwire.exe); the driver was not loaded"
            )],
            "{bad}"
        );
        // Nothing was looked at, loaded or removed.
        assert_eq!(fake.log(), ["save", "save"], "{bad}");
        assert!(evidence.before.is_none() && evidence.cleanup.is_none(), "{bad}");
    }
}

#[test]
fn without_the_badwire_program_a_service_that_exists_is_not_looked_at() {
    // The service of someone else is neither queried nor removed when the test cannot run.
    let fake = Fake::with(|state| state.service = Some(4));
    let evidence = fake.run_with(Some(Path::new(FOLDER)), None);
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert_eq!(evidence.reasons.len(), 1);
    assert!(evidence.reasons[0].contains("needs --badwire"), "{}", evidence.reasons[0]);
    assert_eq!(fake.count("sc"), 0);
    assert_eq!(fake.count("key"), 0);
    assert!(evidence.before.is_none() && evidence.cleanup.is_none());
}

#[test]
fn an_open_with_no_install_that_opens_a_handle_fails_and_the_driver_is_removed() {
    let fake = Fake::with(|state| state.no_install = NoInstall::Opens);
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(evidence.reasons.len(), 2, "{:?}", evidence.reasons);
    assert!(
        evidence.reasons[0].starts_with(
            "WinDivertOpen with WINDIVERT_FLAG_NO_INSTALL opened a handle although no WinDivert \
             driver was loaded"
        ),
        "{}",
        evidence.reasons[0]
    );
    assert!(
        evidence.reasons[1].contains(
            "a service named WinDivert exists (sc.exe query exited with 0, state RUNNING"
        ),
        "{}",
        evidence.reasons[1]
    );
    // The handle that should not exist is closed, the normal open is not made, and the
    // cleanup removes the driver.
    assert_eq!((fake.count("no-install"), fake.count("close"), fake.count("open")), (1, 1, 0));
    assert_eq!(fake.count("major") + fake.count("doctor"), 0);
    let refusal = serde_json::to_value(evidence.no_install.as_ref().unwrap()).unwrap();
    assert_eq!(refusal["ok"], true);
    assert_eq!(refusal["error"], Value::Null);
    assert_eq!(refusal["refused"], false);
    assert_eq!(refusal["close"]["ok"], true);
    assert_eq!(refusal["query"]["state"], "RUNNING");
    assert_eq!(refusal["service_absent"], false);
    assert!(evidence.open.is_none() && evidence.version.is_none() && evidence.doctor.is_none());
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::Gone);
    assert!(cleanup.stop_sent);
}

#[test]
fn a_handle_from_the_open_with_no_install_that_cannot_be_closed_is_a_reason_of_its_own() {
    let fake = Fake::with(|state| {
        state.no_install = NoInstall::Opens;
        state.close = Err(Win32Error::new(6));
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(evidence.reasons.len(), 3, "{:?}", evidence.reasons);
    // The first reason does not say the handle was closed: it was not.
    assert!(
        evidence.reasons[0].starts_with(
            "WinDivertOpen with WINDIVERT_FLAG_NO_INSTALL opened a handle although no WinDivert \
             driver was loaded"
        ),
        "{}",
        evidence.reasons[0]
    );
    assert!(!evidence.reasons[0].contains("was closed"), "{}", evidence.reasons[0]);
    assert!(
        evidence.reasons[0].ends_with("the test's own open was not made"),
        "{}",
        evidence.reasons[0]
    );
    assert!(
        evidence.reasons[1].starts_with(
            "WinDivertClose failed on the handle that WinDivertOpen with \
             WINDIVERT_FLAG_NO_INSTALL returned: 6 "
        ),
        "{}",
        evidence.reasons[1]
    );
    assert!(evidence.reasons[2].contains("a service named WinDivert exists"));
    assert_eq!((fake.count("no-install"), fake.count("close"), fake.count("open")), (1, 1, 0));
    let refusal = serde_json::to_value(evidence.no_install.as_ref().unwrap()).unwrap();
    assert_eq!(refusal["close"]["ok"], false);
    assert_eq!(refusal["close"]["error"]["code"], 6);
    // The cleanup still removes the driver.
    assert_eq!(evidence.cleanup.as_ref().unwrap().outcome, Outcome::Gone);
}

#[test]
fn a_state_that_cannot_be_read_after_a_handle_was_returned_does_not_say_no_driver_was_loaded() {
    let fake = Fake::with(|state| {
        state.no_install = NoInstall::Opens;
        state.sc_problem_at_refusal = Some(String::from("sc.exe timed out"));
        state.key_at_refusal = Some(KeyState {
            exists: None,
            delete_flag: None,
            problem: Some(String::from("access denied")),
        });
    });
    let evidence = fake.run();
    // The handle fails the test, and the state that could not be read is an error.
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert_eq!(evidence.reasons.len(), 2, "{:?}", evidence.reasons);
    assert!(evidence.reasons[0].contains("opened a handle"), "{}", evidence.reasons[0]);
    let reason = &evidence.reasons[1];
    assert!(
        reason.starts_with(
            "whether WinDivertOpen with WINDIVERT_FLAG_NO_INSTALL left a service named WinDivert \
             could not be told (sc.exe timed out; registry key: access denied)"
        ),
        "{reason}"
    );
    assert!(
        reason.ends_with(
            ": the call returned a handle, so a WinDivert driver was running then; the test's \
             own open was not made"
        ),
        "{reason}"
    );
    assert!(!reason.contains("was not loaded"), "{reason}");
    assert_eq!((fake.count("no-install"), fake.count("close"), fake.count("open")), (1, 1, 0));
    // The cleanup looks again, and removes what the call started.
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::Gone);
    assert!(cleanup.stop_sent);
}

#[test]
fn an_open_with_no_install_that_fails_with_another_error_fails() {
    let fake = Fake::with(|state| state.no_install = NoInstall::Fails(Win32Error::DRIVER_BLOCKED));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(evidence.reasons.len(), 1, "{:?}", evidence.reasons);
    let reason = &evidence.reasons[0];
    assert!(
        reason.starts_with("WinDivertOpen with WINDIVERT_FLAG_NO_INSTALL failed with 1275 "),
        "{reason}"
    );
    assert!(reason.contains("not with 1060"), "{reason}");
    assert_eq!((fake.count("no-install"), fake.count("open")), (1, 0));
    let refusal = serde_json::to_value(evidence.no_install.as_ref().unwrap()).unwrap();
    assert_eq!(refusal["error"]["code"], 1275);
    assert_eq!(refusal["refused"], false);
    assert_eq!(refusal["service_absent"], true);
    // Nothing was installed, and the service is looked for all the same.
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::Gone);
    assert!(fake.removed_nothing());
}

#[test]
fn a_refusal_that_leaves_a_service_fails_and_the_service_is_removed() {
    let fake = Fake::with(|state| state.no_install = NoInstall::RefusesAndLeaves);
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(evidence.reasons.len(), 1, "{:?}", evidence.reasons);
    let reason = &evidence.reasons[0];
    assert!(
        reason.starts_with(
            "after WinDivertOpen with WINDIVERT_FLAG_NO_INSTALL a service named WinDivert exists \
             (sc.exe query exited with 0, state STOPPED; its registry key exists)"
        ),
        "{reason}"
    );
    assert_eq!((fake.count("no-install"), fake.count("open")), (1, 0));
    let refusal = serde_json::to_value(evidence.no_install.as_ref().unwrap()).unwrap();
    assert_eq!(refusal["refused"], true);
    assert_eq!(refusal["service_absent"], false);
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::Gone);
    assert!(cleanup.delete_sent && !cleanup.stop_sent);
}

#[test]
fn a_refusal_that_leaves_only_a_registry_key_fails() {
    let fake = Fake::with(|state| {
        state.key_at_refusal =
            Some(KeyState { exists: Some(true), delete_flag: Some(false), problem: None });
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    let reason = &evidence.reasons[0];
    assert!(
        reason.contains("(sc.exe query exited with 1060, state unknown; its registry key exists)"),
        "{reason}"
    );
    assert_eq!(fake.count("open"), 0);
}

#[test]
fn a_state_that_cannot_be_read_after_the_refusal_is_an_error_and_nothing_is_opened() {
    // sc.exe does not run.
    let fake =
        Fake::with(|state| state.sc_problem_at_refusal = Some(String::from("sc.exe timed out")));
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert_eq!(evidence.reasons.len(), 1, "{:?}", evidence.reasons);
    let reason = &evidence.reasons[0];
    assert!(
        reason.starts_with(
            "whether WinDivertOpen with WINDIVERT_FLAG_NO_INSTALL left a service named WinDivert \
             could not be told (sc.exe timed out; registry key: absent)"
        ),
        "{reason}"
    );
    // Only what is known is said: whether a driver was loaded is what could not be told.
    assert!(
        reason.ends_with(": the call returned no handle; the test's own open was not made"),
        "{reason}"
    );
    assert!(!reason.contains("was not loaded"), "{reason}");
    assert_eq!((fake.count("no-install"), fake.count("open")), (1, 0));
    assert_eq!(evidence.cleanup.as_ref().unwrap().outcome, Outcome::Gone);

    // The registry cannot be read.
    let fake = Fake::with(|state| {
        state.key_at_refusal = Some(KeyState {
            exists: None,
            delete_flag: None,
            problem: Some(String::from("access denied")),
        });
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert!(evidence.reasons[0].contains("registry key: access denied"), "{}", evidence.reasons[0]);
    assert_eq!(fake.count("open"), 0);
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
        // A folder reached through a link is the harness's problem, like a folder it cannot
        // read: the files themselves were not judged.
        (
            VerifyError::Redirected {
                file: DriverFile::Dll,
                path: dll.clone(),
                resolved: PathBuf::from("C:\\elsewhere\\x64\\WinDivert.dll"),
            },
            TestResult::Error,
            "folder",
            Some("WinDivert.dll"),
        ),
        (
            VerifyError::LinkOnPath {
                file: DriverFile::Sys,
                path: sys.clone(),
                folder: PathBuf::from(FOLDER),
            },
            TestResult::Error,
            "folder",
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
        assert!(verification.library_signature_valid.is_none());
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
    assert_eq!(verification.library_signature_valid, Some(true));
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
    // Doctor opens a handle of its own, and reads the version on it.
    let doctor =
        || Tool { exit_code: Some(0), output: doctor_output(Some((Some(2), Some(2))), Status::Ok) };
    let fake = Fake::with(|state| {
        state.major = Err(Win32Error::new(87));
        state.close = Err(Win32Error::new(6));
        state.doctor = Some(Ok(doctor()));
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

    let fake = Fake::with(|state| {
        state.minor = Err(Win32Error::new(87));
        state.doctor = Some(Ok(doctor()));
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert!(evidence.reasons[0].starts_with("the minor version could not be read: "));
    // Doctor still ran, on the open handle.
    assert_eq!(fake.count("doctor"), 1);
}

#[test]
fn another_version_than_the_pinned_one_is_a_warning_and_fails_through_doctor() {
    let fake = Fake::with(|state| state.minor = Ok(3));
    let evidence = fake.run();
    assert_eq!(
        evidence.warnings,
        ["the driver reports version 2.3, and the pinned files are WinDivert 2.2"]
    );
    // Doctor reads the same driver, and a report that does not say 2.2 is not clean.
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(evidence.reasons.len(), 1, "{:?}", evidence.reasons);
    assert!(evidence.reasons[0].contains("the version 2.3"), "{}", evidence.reasons[0]);
}

/// The log of a clean variant run: the clean run's, without doctor and the save after it.
const CLEAN_VARIANT_LOG: [&str; 28] = [
    "save",
    // 1. Before: the service, and no look for `badwire.exe`.
    "sc query WinDivert",
    "key",
    "save",
    // 2. The files, the signers, the verification.
    "digest WinDivert.dll",
    "authenticode WinDivert.dll",
    "digest WinDivert64.sys",
    "authenticode WinDivert64.sys",
    "save",
    "signers",
    "save",
    "verify",
    "save",
    // 3. Load, the open that must be refused with the look that follows it, and the open.
    "load",
    "save",
    "no-install",
    "sc query WinDivert",
    "key",
    "save",
    "open",
    "save",
    // 4. The version and the close: no doctor.
    "major",
    "minor",
    "save",
    "close",
    "save",
    // 5. Afterwards (shortened here: the removal is the clean run's).
    "sc query WinDivert",
    "sc stop WinDivert",
];

#[test]
fn a_clean_variant_run_passes_without_the_badwire_program_and_without_doctor() {
    let fake = Fake::holding(WINDIVERT_2_2_1_A);
    let evidence = fake.run_variant();
    assert_eq!(evidence.result, Some(TestResult::Passed), "{:?}", evidence.reasons);
    assert!(evidence.reasons.is_empty() && evidence.warnings.is_empty() && evidence.complete);
    assert!(evidence.variant);
    let log = fake.log();
    assert_eq!(log[..CLEAN_VARIANT_LOG.len()], CLEAN_VARIANT_LOG);
    // Doctor was never run, and nothing was written as its report.
    assert_eq!(fake.count("doctor"), 0, "{log:?}");
    assert_eq!(fake.count("write-doctor"), 0, "{log:?}");
    assert!(fake.0.borrow().doctor_saved.is_none());
    assert!(evidence.doctor.is_none());
    assert_eq!(evidence.badwire, None);
    assert!(evidence.doctor_note.starts_with("doctor was not run: "), "{}", evidence.doctor_note);
    assert!(evidence.doctor_note.contains("variant run"), "{}", evidence.doctor_note);
    assert!(!evidence.doctor_note.contains("doctor-before.json"), "{}", evidence.doctor_note);

    // The files were verified with the known releases as pins, and are named as what they are.
    assert_eq!(fake.policy(), PinPolicy::Pinned(KNOWN_RELEASES));
    let verification = evidence.verification.as_ref().unwrap();
    assert!(verification.passed);
    assert_eq!(verification.release, Some("WinDivert 2.2.1-A x64"));
    assert_eq!(evidence.files[0].sha256, Some(WINDIVERT_2_2_1_A.dll.to_string()));
    assert_eq!(evidence.files[0].pinned_sha256, WINDIVERT_2_2_1_A.dll.to_string());
    assert_eq!(evidence.files[1].pinned_sha256, WINDIVERT_2_2_1_A.sys.to_string());
    assert!(evidence.files.iter().all(|file| file.pin_matches == Some(true)));

    // Everything else is the normal run's: the refusal was proven, the driver loaded, reported
    // its version, closed and was removed.
    let refusal = evidence.no_install.as_ref().unwrap();
    assert!(refusal.refused && refusal.service_absent);
    assert!(evidence.load.as_ref().unwrap().ok && evidence.open.as_ref().unwrap().call.ok);
    let version = evidence.version.as_ref().unwrap();
    assert_eq!((version.major, version.minor), (Some(2), Some(2)));
    assert!(evidence.close.as_ref().unwrap().ok);
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::Gone);
    assert!(cleanup.stop_sent && !cleanup.delete_sent);

    let state = fake.0.borrow();
    assert_eq!(state.saves[0]["variant"], true);
    assert_eq!(state.saves[0]["schema_version"], 2);
    assert_eq!(state.saves[0]["badwire"], Value::Null);
    let last = state.saves.last().unwrap();
    assert_eq!(last["variant"], true);
    assert_eq!(last["doctor"], Value::Null);
    assert_eq!(last["result"], "passed");
    assert_eq!(last["verification"]["release"], "WinDivert 2.2.1-A x64");
    drop(state);

    let told = report(&evidence, 1.5, vec![String::from("T-DRV-1/evidence.json")]);
    assert_eq!((told.id.as_str(), told.result), ("T-DRV-1", TestResult::Passed));
    let message = told.message.unwrap();
    assert!(message.starts_with("variant run of WinDivert 2.2.1-A x64: "), "{message}");
    assert!(message.contains("reports version 2.2"), "{message}");
    assert!(message.contains("`badwire doctor` was not run"), "{message}");
    assert!(!message.contains("is clean"), "{message}");
    assert!(!message.contains("the pinned WinDivert files"), "{message}");
}

#[test]
fn a_release_that_is_only_known_verifies_in_a_variant_run_and_is_refused_in_a_normal_one() {
    let others: Vec<&DriverPins> =
        KNOWN_RELEASES.iter().filter(|pins| **pins != WINDIVERT_2_2_2_A).collect();
    assert_eq!(others.len(), 4);
    for release in others {
        // A variant run takes it for what it is.
        let fake = Fake::holding(*release);
        let evidence = fake.run_variant();
        assert_eq!(evidence.result, Some(TestResult::Passed), "{}", release.name);
        assert_eq!(evidence.verification.as_ref().unwrap().release, Some(release.name));
        assert_eq!(fake.policy(), PinPolicy::Pinned(KNOWN_RELEASES));

        // A normal run verifies with the default pins, which hold only the release badwire
        // ships: these files fail it, and nothing is loaded.
        let fake = Fake::holding(*release);
        let evidence = fake.run();
        assert_eq!(evidence.result, Some(TestResult::Failed), "{}", release.name);
        assert_eq!(fake.policy(), PinPolicy::default());
        assert!(!evidence.variant);
        assert_eq!(evidence.reasons.len(), 1, "{:?}", evidence.reasons);
        let reason = &evidence.reasons[0];
        assert!(reason.starts_with("the driver was not loaded: "), "{reason}");
        assert!(reason.contains(&release.dll.to_string()), "{reason}");
        let verification = evidence.verification.as_ref().unwrap();
        assert!(!verification.passed && verification.release.is_none());
        assert_eq!(verification.failed_check.as_deref(), Some("SHA-256 pin"));
        assert_eq!(verification.failed_file, Some("WinDivert.dll"));
        assert!(fake.loaded_nothing() && fake.removed_nothing());
        assert_eq!(fake.count("doctor"), 0);
        // The files are compared with the pins of the release badwire ships.
        assert_eq!(evidence.files[0].pinned_sha256, WINDIVERT_2_2_2_A.dll.to_string());
        assert!(evidence.files.iter().all(|file| file.pin_matches == Some(false)));
        let message = report(&evidence, 1.0, Vec::new()).message.unwrap();
        assert!(message.starts_with("the driver was not loaded: "), "{message}");
    }
}

#[test]
fn the_release_badwire_ships_runs_as_a_variant_like_any_other() {
    let fake = Fake::clean();
    let evidence = fake.run_variant();
    assert_eq!(evidence.result, Some(TestResult::Passed), "{:?}", evidence.reasons);
    assert!(evidence.variant && evidence.doctor.is_none());
    assert_eq!(fake.count("doctor"), 0);
    assert_eq!(fake.policy(), PinPolicy::Pinned(KNOWN_RELEASES));
    assert_eq!(evidence.verification.as_ref().unwrap().release, Some("WinDivert 2.2.2-A x64"));
    let message = report(&evidence, 1.0, Vec::new()).message.unwrap();
    assert!(message.starts_with("variant run of WinDivert 2.2.2-A x64: "), "{message}");
}

#[test]
fn the_driver_file_tells_the_three_2_2_0_releases_apart() {
    assert_eq!(WINDIVERT_2_2_0_A.dll, WINDIVERT_2_2_0_B.dll);
    let fake = Fake::holding(WINDIVERT_2_2_0_B);
    let evidence = fake.run_variant();
    assert_eq!(evidence.result, Some(TestResult::Passed), "{:?}", evidence.reasons);
    assert_eq!(evidence.verification.as_ref().unwrap().release, Some("WinDivert 2.2.0-B x64"));
    assert_eq!(evidence.files[1].pinned_sha256, WINDIVERT_2_2_0_B.sys.to_string());
    let message = report(&evidence, 1.0, Vec::new()).message.unwrap();
    assert!(message.starts_with("variant run of WinDivert 2.2.0-B x64: "), "{message}");
}

#[test]
fn a_blocked_open_in_a_variant_run_fails_with_its_code_and_the_service_is_deleted() {
    let fake = Fake::with(|state| {
        state.files = WINDIVERT_2_2_0_A;
        state.open_error = Some(Win32Error::DRIVER_BLOCKED);
    });
    let evidence = fake.run_variant();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(evidence.reasons.len(), 1, "{:?}", evidence.reasons);
    let reason = &evidence.reasons[0];
    assert!(reason.starts_with("WinDivertOpen failed: "), "{reason}");
    assert!(reason.contains("1275") && reason.contains("ERROR_DRIVER_BLOCKED"), "{reason}");
    assert!(reason.ends_with("(the driver was blocked from loading, as Code Integrity does)"));
    let error = evidence.open.as_ref().unwrap().call.error.as_ref().unwrap();
    assert_eq!((error.code, error.name), (1275, Some("ERROR_DRIVER_BLOCKED")));
    assert!(evidence.version.is_none() && evidence.close.is_none() && evidence.doctor.is_none());
    // The start that failed left the service registered and stopped: it is deleted.
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::Gone);
    assert!(cleanup.delete_sent && !cleanup.stop_sent);
    assert_eq!(seen(cleanup), ["query: STOPPED", "delete: 0", "query: 1060"]);
    assert_eq!((fake.count("open"), fake.count("load"), fake.count("doctor")), (1, 1, 0));
    let state = fake.0.borrow();
    assert_eq!(state.saves.last().unwrap()["open"]["error"]["code"], 1275);
    assert_eq!(state.saves.last().unwrap()["variant"], true);
    drop(state);
    // The message names the release, so the failure is not read as the shipped release's.
    let told = report(&evidence, 1.0, Vec::new());
    assert_eq!(told.result, TestResult::Failed);
    let message = told.message.unwrap();
    assert!(
        message.starts_with("variant run of WinDivert 2.2.0-A x64: WinDivertOpen failed: "),
        "{message}"
    );
    assert!(message.contains("1275"), "{message}");
}

#[test]
fn in_a_variant_run_another_version_than_2_2_fails_the_test_itself() {
    // No doctor report is taken that could fail the test for it.
    let fake = Fake::with(|state| {
        state.files = WINDIVERT_2_2_1_A;
        state.minor = Ok(1);
    });
    let evidence = fake.run_variant();
    assert_eq!(
        evidence.warnings,
        ["the driver reports version 2.1, and the pinned files are WinDivert 2.2"]
    );
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(evidence.reasons.len(), 1, "{:?}", evidence.reasons);
    assert!(
        evidence.reasons[0].starts_with("the driver reports version 2.1, not 2.2"),
        "{}",
        evidence.reasons[0]
    );
    let version = evidence.version.as_ref().unwrap();
    assert_eq!((version.major, version.minor), (Some(2), Some(1)));
    // The handle is closed and the service removed all the same, and doctor is still not run.
    assert_eq!((fake.count("close"), fake.count("doctor")), (1, 0));
    assert_eq!(evidence.cleanup.as_ref().unwrap().outcome, Outcome::Gone);

    // A version that cannot be read fails as it does in a normal run.
    let fake = Fake::with(|state| state.major = Err(Win32Error::new(87)));
    let evidence = fake.run_variant();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(evidence.reasons.len(), 1, "{:?}", evidence.reasons);
    assert!(evidence.reasons[0].starts_with("the major version could not be read: "));
}

#[test]
fn a_variant_run_keeps_the_rules_of_the_service_and_of_the_refusal() {
    // A service that is already there is neither loaded over nor removed.
    let fake = Fake::with(|state| state.service = Some(4));
    let evidence = fake.run_variant();
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert!(evidence.reasons[0].contains("already exists"), "{}", evidence.reasons[0]);
    assert!(fake.touched_no_file() && fake.removed_nothing());
    assert!(evidence.cleanup.is_none());
    let message = report(&evidence, 1.0, Vec::new()).message.unwrap();
    assert!(message.starts_with("variant run of no verified release: a service"), "{message}");

    // The open with NO_INSTALL must be refused: one that opens fails, and the open is not made.
    let fake = Fake::with(|state| {
        state.files = WINDIVERT_2_2_0_B;
        state.no_install = NoInstall::Opens;
    });
    let evidence = fake.run_variant();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(fake.count("open"), 0);
    assert!(evidence.reasons[0].contains("WINDIVERT_FLAG_NO_INSTALL opened a handle"));
    assert_eq!(evidence.cleanup.as_ref().unwrap().outcome, Outcome::Gone);

    // Without the folder nothing is loaded, with or without `--badwire`.
    let fake = Fake::clean();
    let evidence = fake.run_variant_with(None, None);
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert!(evidence.reasons[0].contains("needs --windivert"), "{}", evidence.reasons[0]);
    assert!(fake.touched_no_file());
}

#[test]
fn files_of_no_known_release_and_files_of_two_releases_fail_a_variant_run() {
    // Neither file is that of a known release.
    let fake = Fake::with(|state| state.digests_match = false);
    let evidence = fake.run_variant();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert!(fake.loaded_nothing());
    let verification = evidence.verification.as_ref().unwrap();
    assert_eq!(verification.failed_check.as_deref(), Some("SHA-256 pin"));
    assert_eq!(verification.failed_file, Some("WinDivert.dll"));
    assert!(evidence.files.iter().all(|file| file.pin_matches == Some(false)));
    let message = report(&evidence, 1.0, Vec::new()).message.unwrap();
    assert!(
        message.starts_with("variant run of no verified release: the driver was not loaded: "),
        "{message}"
    );

    // The library of 2.2.0 beside the driver file of 2.2.2: the driver file is refused.
    let mixed =
        DriverPins { name: "mixed", dll: WINDIVERT_2_2_0_A.dll, sys: WINDIVERT_2_2_2_A.sys };
    let fake = Fake::holding(mixed);
    let evidence = fake.run_variant();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert!(fake.loaded_nothing());
    let verification = evidence.verification.as_ref().unwrap();
    assert_eq!(verification.failed_file, Some("WinDivert64.sys"));
    assert!(verification.release.is_none());
}

#[test]
fn a_variant_run_does_not_use_a_badwire_program_it_is_given() {
    // Given all the same, it is recorded and neither judged nor run.
    for given in [BADWIRE, "badwire.exe"] {
        let fake = Fake::holding(WINDIVERT_2_2_1_A);
        let evidence = fake.run_variant_with(Some(Path::new(FOLDER)), Some(Path::new(given)));
        assert_eq!(evidence.result, Some(TestResult::Passed), "{given}: {:?}", evidence.reasons);
        assert_eq!(evidence.badwire.as_deref(), Some(given));
        assert_eq!(fake.count("doctor"), 0);
        assert!(evidence.doctor.is_none());
    }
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
    assert_eq!(fake.count("sc query"), 2 + 61);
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
    // the command that were under way when it passed, and the one look that follows a command.
    let fake = Fake::with(|state| {
        state.held = true;
        state.stop_polls = 0;
        state.sc_takes_ms = 10_000;
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::StoppedAndMarkedForDeletion);
    // The 30 s passed while the delete ran: its effect is still looked at, once.
    assert_eq!(
        seen(cleanup),
        [
            "query: RUNNING",
            "stop: STOP_PENDING",
            "query: STOPPED",
            "delete: 1072",
            "query: STOPPED"
        ]
    );
    assert_eq!(cleanup.waited_ms, 5 * 10_000 + 2 * 500);
    assert!(cleanup.waited_ms <= 30_000 + 3 * 10_000 + 2 * 500, "{}", cleanup.waited_ms);
    assert_eq!(fake.count("sc query"), 2 + 3);
    assert_eq!((fake.count("sc stop"), fake.count("sc delete")), (1, 1));
    assert_eq!(cleanup.registry_key_looks, 1);
    assert_eq!(evidence.reasons.len(), 1);
    assert!(evidence.reasons[0].contains("still listed after 51 s"), "{}", evidence.reasons[0]);
}

#[test]
fn a_command_sent_as_the_wait_ends_is_judged_by_a_look_made_after_it() {
    // The first look takes the whole 30 s, so the wait is over when the stop has been sent.
    // The stop works at once: the look before it, which found the service running, is not the
    // verdict.
    let fake = Fake::with(|state| {
        state.stop_polls = 0;
        state.sc_takes_ms = 30_000;
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Passed), "{:?}", evidence.reasons);
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::Gone);
    assert_eq!(seen(cleanup), ["query: RUNNING", "stop: STOP_PENDING", "query: 1060"]);
    assert_eq!(cleanup.waited_ms, 3 * 30_000 + 500);
    // One pause comes before that look: a command needs a moment to show. The registry key
    // gets its look although the 30 s are over.
    let log = fake.log();
    let stop = log.iter().position(|call| call == "sc stop WinDivert").unwrap();
    assert_eq!(log[stop + 1..stop + 4], ["sleep 500", "sc query WinDivert", "key"]);
    assert_eq!(cleanup.registry_key_looks, 1);
    assert_eq!(cleanup.registry_key_after.as_ref().unwrap().exists, Some(false));

    // The same for a delete: a start that failed left the service stopped.
    let fake = Fake::with(|state| {
        state.open_error = Some(Win32Error::DRIVER_BLOCKED);
        state.sc_takes_ms = 30_000;
    });
    let evidence = fake.run();
    assert_eq!(evidence.reasons.len(), 1, "{:?}", evidence.reasons);
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::Gone);
    assert_eq!(seen(cleanup), ["query: STOPPED", "delete: 0", "query: 1060"]);
}

#[test]
fn a_last_look_that_names_no_state_is_an_error() {
    let fake = Fake::with(|state| {
        state.sc_takes_ms = 30_000;
        state.query_fails_after_a_command = true;
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert_eq!(
        evidence.reasons,
        ["whether the service WinDivert is gone could not be told: sc.exe query exited with 5 \
          and named no state"]
    );
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::Unknown);
    assert_eq!(seen(cleanup), ["query: RUNNING", "stop: STOP_PENDING", "query: 5"]);
}

#[test]
fn a_service_still_stopping_at_the_last_look_fails() {
    // One look follows a command sent as the wait ends, not a second wait: a service that is
    // still on its way out then was not removed in time.
    let fake = Fake::with(|state| state.sc_takes_ms = 30_000);
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(
        evidence.reasons,
        ["the service WinDivert was not removed: after 90 s it is still STOP_PENDING (stop sent: \
          true, delete sent: false)"]
    );
    assert_eq!(fake.count("sc query"), 2 + 2);
}

#[test]
fn nothing_more_is_sent_once_the_wait_is_over() {
    // The stop is sent as the wait ends, and the look after it finds the service stopped and
    // still listed, because something holds it. That look is the last: no delete follows.
    let fake = Fake::with(|state| {
        state.held = true;
        state.stop_polls = 0;
        state.sc_takes_ms = 30_000;
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(seen(cleanup), ["query: RUNNING", "stop: STOP_PENDING", "query: STOPPED"]);
    assert_eq!((fake.count("sc query"), fake.count("sc stop"), fake.count("sc delete")), (4, 1, 0));
    assert_eq!(cleanup.outcome, Outcome::StoppedAndMarkedForDeletion);
    assert!(evidence.reasons[0].contains("still listed after 90 s"), "{}", evidence.reasons[0]);
}

#[test]
fn a_registry_key_found_after_the_wait_ended_is_not_waited_for() {
    // The service goes with the look after the 30 s; its key gets one look and no more.
    let fake = Fake::with(|state| {
        state.stop_polls = 0;
        state.sc_takes_ms = 30_000;
        state.key_lingers = 1;
    });
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Failed));
    let cleanup = evidence.cleanup.as_ref().unwrap();
    assert_eq!(cleanup.outcome, Outcome::GoneButKeyRemains);
    assert_eq!(cleanup.registry_key_looks, 1);
}

#[test]
fn the_worst_case_outside_the_driver_adds_up_from_the_limits() {
    // What bounds the test outside WinDivert.dll, with the 5 s that the command runner gives
    // a program's output after its own limit: two sc.exe calls before, the signers, the
    // sc.exe call after the open that must be refused, the wait for the service with the look
    // and the command under way when it ends and the look that follows that command, and half
    // a minute for reading and hashing two small files and writing the evidence; and doctor,
    // run while the handle is open.
    let grace = Duration::from_secs(5);
    assert_eq!(OUTPUT_GRACE, grace);
    let sc = SC_TIMEOUT + grace;
    // After the 30 s: the look and the command under way, then one pause and one more look.
    let expected = 2 * sc
        + (SIGNERS_TIMEOUT + grace)
        + sc
        + (DOCTOR_TIMEOUT + grace)
        + GONE_WAIT
        + 2 * sc
        + (POLL + sc)
        + LOCAL_WORK;
    assert_eq!(WORST_CASE_OUTSIDE_THE_DRIVER, expected);
    assert_eq!(expected, Duration::from_millis(420_500));
    // Doctor's limit is just under half of it.
    assert!(2 * (DOCTOR_TIMEOUT + grace) < expected);
    // Doctor's own limits add up to less than the limit it is given here: whoami, sc.exe,
    // CiTool.exe and the event log query, each with the grace for its output.
    assert!(DOCTOR_TIMEOUT >= badwire_doctor::checks::TOOLS_WORST_CASE);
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
    // The last of them: a driver file without a valid signature.
    let (error, ..) = verification_errors().pop().unwrap();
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
    let denied = RegistryError::Open {
        key: SERVICE_KEY.to_owned(),
        error: String::from("Access is denied."),
    };
    let unknown = key_state(Presence::Failed(denied));
    assert_eq!((unknown.exists, unknown.delete_flag), (None, None));
    assert_eq!(
        unknown.problem.as_deref(),
        Some(
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDivert could not be opened: Access is \
             denied."
        )
    );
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
    let short = Evidence::new(None, None, Mode::Normal);
    write_evidence(&path, &short).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.len() < long.len());
    let read: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(read, serde_json::to_value(&short).unwrap());
    assert_eq!(read["complete"], false);
    assert_eq!(read["doctor"], Value::Null);
    assert_eq!(read["schema_version"], 2);
    assert!(read["doctor_note"].as_str().unwrap().contains("doctor-after.json"));
    // Every field is there, `null` where nothing was found yet.
    for key in [
        "schema_version",
        "test",
        "windivert_folder",
        "badwire",
        "doctor",
        "doctor_note",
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
    let report = t_drv_1(&vm, Some(Path::new(FOLDER)), Some(Path::new(BADWIRE)), false, &out);
    assert_eq!((report.id.as_str(), report.result), ("T-DRV-1", TestResult::Error));
    assert!(report.message.unwrap().contains("never into the library's own tests"));
    // It wrote nothing, not even its folder.
    assert!(!out.exists());
    // Nor does a variant run.
    let report = t_drv_1(&vm, Some(Path::new(FOLDER)), None, true, &out);
    assert_eq!((report.id.as_str(), report.result), ("T-DRV-1", TestResult::Error));
    assert!(report.message.unwrap().contains("never into the library's own tests"));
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

#[test]
fn every_message_of_a_variant_run_starts_with_what_it_is() {
    // The steps' own messages go through `report`; the one message the real machine writes
    // before any step, when the evidence has no folder, is built with the same words.
    assert_eq!(
        variant_message(Some("WinDivert 2.2.0-B x64"), "the driver was not loaded"),
        "variant run of WinDivert 2.2.0-B x64: the driver was not loaded"
    );
    assert_eq!(
        variant_message(None, "could not create C:\\r\\T-DRV-1: denied; the driver was not loaded"),
        "variant run of no verified release: could not create C:\\r\\T-DRV-1: denied; the driver \
         was not loaded"
    );
}

// T-DRV-2: one round, for the one release `--release` asks for, under the enforcing policy.

/// The log of a clean round of T-DRV-2: the variant run's, with the read of the policy just
/// before the verification.
const CLEAN_ENFORCING_LOG: [&str; 30] = [
    "save",
    // 1. Before: the service, and no look for `badwire.exe`.
    "sc query WinDivert",
    "key",
    "save",
    // 2. The files and the signers, then the gate, then the verification.
    "digest WinDivert.dll",
    "authenticode WinDivert.dll",
    "digest WinDivert64.sys",
    "authenticode WinDivert64.sys",
    "save",
    "signers",
    "save",
    "citool",
    "save",
    "verify",
    "save",
    // 3. Load, the open that must be refused with the look that follows it, and the open.
    "load",
    "save",
    "no-install",
    "sc query WinDivert",
    "key",
    "save",
    "open",
    "save",
    // 4. The version and the close: no doctor.
    "major",
    "minor",
    "save",
    "close",
    "save",
    // 5. Afterwards (shortened here: the removal is the clean run's).
    "sc query WinDivert",
    "sc stop WinDivert",
];

#[test]
fn a_round_of_t_drv_2_loads_only_after_the_policy_reads_enforcement() {
    let fake = Fake::holding(WINDIVERT_2_2_1_A);
    let evidence = fake.run_enforcing(&WINDIVERT_2_2_1_A);
    assert_eq!(evidence.result, Some(TestResult::Passed), "{:?}", evidence.reasons);
    assert!(evidence.reasons.is_empty() && evidence.warnings.is_empty() && evidence.complete);
    let log = fake.log();
    assert_eq!(log[..CLEAN_ENFORCING_LOG.len()], CLEAN_ENFORCING_LOG, "{log:?}");
    // The policy was read once, and before anything that loads.
    assert_eq!(fake.count("citool"), 1);
    // The files must be those of the release asked for, and of no other.
    assert_eq!(fake.policy(), PinPolicy::Pinned(std::slice::from_ref(&WINDIVERT_2_2_1_A)));
    assert_eq!(evidence.verification.as_ref().unwrap().release, Some("WinDivert 2.2.1-A x64"));
    assert_eq!(evidence.files[1].pinned_sha256, WINDIVERT_2_2_1_A.sys.to_string());
    // No doctor, and not a variant run of T-DRV-1.
    assert_eq!((fake.count("doctor"), fake.count("write-doctor")), (0, 0));
    assert!(evidence.doctor.is_none() && evidence.badwire.is_none() && !evidence.variant);
    assert!(evidence.doctor_note.contains("T-DRV-2"), "{}", evidence.doctor_note);
    assert_eq!(evidence.cleanup.as_ref().unwrap().outcome, Outcome::Gone);

    let state = fake.0.borrow();
    let last = state.saves.last().unwrap();
    assert_eq!(last["test"], "T-DRV-2");
    assert_eq!(last["release_asked"], "WinDivert 2.2.1-A x64");
    assert_eq!(last["enforcement"]["mode"], "enforcement");
    assert_eq!(last["enforcement"]["command"], "CiTool.exe -lp -json");
    assert_eq!(last["enforcement"]["exit_code"], 0);
    assert_eq!(last["enforcement"]["problem"], Value::Null);
    assert_eq!(last["outcome"], "loaded");
    assert_eq!(crate::drv2::outcome(last), crate::drv2::Outcome::Loaded);
    // The evidence the guest writes never reads as contradicting itself to the harness.
    assert_eq!(crate::drv2::contradiction(last), None);
    // What the harness asks of a loaded round's evidence before it takes the load.
    assert_eq!(last["verification"]["passed"], true);
    assert_eq!(last["verification"]["release"], crate::drv2::release_name("WinDivert-2.2.1-A"));
    // The first save already names the test, so a round that dies early is not read as T-DRV-1.
    assert_eq!(state.saves[0]["test"], "T-DRV-2");
    assert_eq!(state.saves[0]["outcome"], Value::Null);
    drop(state);

    let told = report(&evidence, 2.0, vec![String::from("T-DRV-2/evidence.json")]);
    assert_eq!((told.id.as_str(), told.result), ("T-DRV-2", TestResult::Passed));
    let message = told.message.unwrap();
    assert!(message.starts_with("WinDivert 2.2.1-A x64: loaded: "), "{message}");
    assert!(message.contains("in enforcement mode"), "{message}");
    assert!(message.contains("reports version 2.2"), "{message}");
}

#[test]
fn outside_enforcement_a_round_of_t_drv_2_verifies_loads_and_opens_nothing() {
    let not_json = Tool { exit_code: Some(0), output: String::from("CiTool: access denied") };
    let failed = Tool { exit_code: Some(1), output: String::new() };
    let unknown = Tool {
        exit_code: Some(0),
        output: json!({ "Policies": [{ "PolicyID": "{8F9CB695-5D48-48D6-A329-7202B44607E3}",
            "IsEnforced": "maybe", "IsAuthorized": true }] })
        .to_string(),
    };
    let cases: [(Result<Tool, String>, Option<&str>, &str); 6] = [
        // Evaluation: the audit policy is in force, the enforce policy is not listed.
        (Ok(citool_lists(None, Some(true))), Some("evaluation"), "in evaluation mode"),
        // Listed and not in force: neither policy applies.
        (Ok(citool_lists(Some(false), Some(false))), Some("none"), "in mode none"),
        (Ok(unknown), Some("unknown"), "in mode unknown"),
        // A mode that cannot be read is not enforcement.
        (Ok(not_json), None, "could not be read: the output of CiTool.exe is not JSON"),
        (Ok(failed), None, "could not be read: CiTool.exe exited with 1"),
        (
            Err(String::from("CiTool.exe was not found")),
            None,
            "could not be read: CiTool.exe was not found",
        ),
    ];
    for (citool, mode, said) in cases {
        let fake = Fake::with(|state| {
            state.files = WINDIVERT_2_2_0_C;
            state.citool = citool;
        });
        let evidence = fake.run_enforcing(&WINDIVERT_2_2_0_C);
        assert_eq!(evidence.result, Some(TestResult::Error), "{said}");
        assert_eq!(evidence.reasons.len(), 1, "{:?}", evidence.reasons);
        let reason = &evidence.reasons[0];
        assert!(reason.starts_with("not run under enforcement: "), "{reason}");
        assert!(reason.contains(said), "{said}: {reason}");
        assert!(reason.ends_with("the driver was not verified, loaded or opened"), "{reason}");
        // Nothing past the gate: no verification, no load, no open, no doctor.
        assert_eq!(fake.count("citool"), 1);
        assert_eq!((fake.count("verify"), fake.count("doctor")), (0, 0));
        assert!(fake.loaded_nothing(), "{:?}", fake.log());
        // The look afterwards still runs; it finds no service and removes nothing.
        assert!(fake.removed_nothing());
        assert_eq!(evidence.cleanup.as_ref().unwrap().outcome, Outcome::Gone);
        assert!(evidence.verification.is_none() && evidence.open.is_none());

        let state = fake.0.borrow();
        let last = state.saves.last().unwrap();
        assert_eq!(last["enforcement"]["mode"], json!(mode), "{said}");
        assert_eq!(last["outcome"], "not_enforcing", "{said}");
        assert_eq!(crate::drv2::outcome(last), crate::drv2::Outcome::NotEnforcing);
        assert_eq!(crate::drv2::contradiction(last), None, "{said}");
        drop(state);
        let message = report(&evidence, 1.0, Vec::new()).message.unwrap();
        assert!(
            message
                .starts_with("WinDivert 2.2.0-C x64: not_enforcing: not run under enforcement: "),
            "{message}"
        );
    }
}

#[test]
fn a_blocked_open_under_enforcement_is_blocked_with_its_code_and_the_service_is_deleted() {
    for code in crate::drv2::BLOCK_CODES {
        let fake = Fake::with(|state| {
            state.files = WINDIVERT_2_2_0_A;
            state.open_error = Some(Win32Error::new(code));
        });
        let evidence = fake.run_enforcing(&WINDIVERT_2_2_0_A);
        assert_eq!(evidence.result, Some(TestResult::Failed), "{code}");
        assert!(
            evidence.reasons[0].starts_with("WinDivertOpen failed: "),
            "{:?}",
            evidence.reasons
        );
        // A refusal is recorded once, and not tried again.
        assert_eq!((fake.count("open"), fake.count("load")), (1, 1));
        let cleanup = evidence.cleanup.as_ref().unwrap();
        assert_eq!(cleanup.outcome, Outcome::Gone);
        assert!(cleanup.delete_sent);
        let state = fake.0.borrow();
        let last = state.saves.last().unwrap();
        assert_eq!(last["open"]["error"]["code"], code);
        assert_eq!(last["outcome"], "blocked");
        assert_eq!(crate::drv2::contradiction(last), None, "{code}");
        // What the harness asks of a blocked round's evidence before it takes the block.
        assert_eq!(last["verification"]["passed"], true);
        assert_eq!(last["verification"]["release"], crate::drv2::release_name("WinDivert-2.2.0-A"));
        drop(state);
        let message = report(&evidence, 1.0, Vec::new()).message.unwrap();
        assert!(
            message.starts_with("WinDivert 2.2.0-A x64: blocked: WinDivertOpen failed: "),
            "{message}"
        );
        assert!(message.contains(&code.to_string()), "{message}");
    }
}

#[test]
fn other_ends_under_enforcement_are_failed_or_error_and_never_loaded() {
    // Another error of the open: failed, not blocked.
    let fake = Fake::with(|state| state.open_error = Some(Win32Error::new(2)));
    let evidence = fake.run_enforcing(&WINDIVERT_2_2_2_A);
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(fake.0.borrow().saves.last().unwrap()["outcome"], "failed");
    assert_eq!(crate::drv2::contradiction(fake.0.borrow().saves.last().unwrap()), None);
    // Access denied says that the process was not elevated: no result about the driver.
    let fake = Fake::with(|state| state.open_error = Some(Win32Error::new(5)));
    let evidence = fake.run_enforcing(&WINDIVERT_2_2_2_A);
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(fake.0.borrow().saves.last().unwrap()["outcome"], "error");
    // A driver that reports another version than 2.2 fails the round itself, as in a variant
    // run, since no doctor report is taken. A handle opened, so the outcome is a fault of the
    // round, never a driver that did not load.
    let fake = Fake::with(|state| state.minor = Ok(1));
    let evidence = fake.run_enforcing(&WINDIVERT_2_2_2_A);
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert!(evidence.reasons[0].starts_with("the driver reports version 2.1, not 2.2"));
    assert_eq!(fake.0.borrow().saves.last().unwrap()["outcome"], "error");
    assert!(crate::drv2::contradiction(fake.0.borrow().saves.last().unwrap()).is_some());
    // A driver that loaded and whose service could not be removed was still loaded: the
    // round fails, and says so.
    let fake = Fake::with(|state| state.stop_refused = true);
    let evidence = fake.run_enforcing(&WINDIVERT_2_2_2_A);
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert_eq!(fake.0.borrow().saves.last().unwrap()["outcome"], "loaded");
    let message = report(&evidence, 1.0, Vec::new()).message.unwrap();
    assert!(message.starts_with("WinDivert 2.2.2-A x64: loaded: the service"), "{message}");
}

#[test]
fn files_of_another_release_than_the_one_asked_for_are_not_loaded() {
    // The archive of 2.2.0-B under the name of 2.2.1-A: the round verifies against 2.2.1-A's
    // pins only, so the files are refused, although they are those of a known release.
    let fake = Fake::holding(WINDIVERT_2_2_0_B);
    let evidence = fake.run_enforcing(&WINDIVERT_2_2_1_A);
    assert_eq!(evidence.result, Some(TestResult::Failed));
    assert!(fake.loaded_nothing());
    let verification = evidence.verification.as_ref().unwrap();
    assert!(!verification.passed && verification.release.is_none());
    assert_eq!(verification.failed_check.as_deref(), Some("SHA-256 pin"));
    // The files are shown against the pins of the release that was asked for.
    assert_eq!(evidence.files[0].pinned_sha256, WINDIVERT_2_2_1_A.dll.to_string());
    assert_eq!(fake.0.borrow().saves.last().unwrap()["outcome"], "failed");
    assert_eq!(crate::drv2::contradiction(fake.0.borrow().saves.last().unwrap()), None);
    let message = report(&evidence, 1.0, Vec::new()).message.unwrap();
    assert!(
        message.starts_with("WinDivert 2.2.1-A x64: failed: the driver was not loaded: "),
        "{message}"
    );
}

#[test]
fn a_round_of_t_drv_2_keeps_the_rules_of_the_service() {
    // A service that is already there: nothing is read, loaded or removed, the policy
    // included, and the round says nothing of the driver.
    let fake = Fake::with(|state| state.service = Some(1));
    let evidence = fake.run_enforcing(&WINDIVERT_2_2_2_A);
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert!(fake.touched_no_file() && fake.removed_nothing());
    assert_eq!(fake.count("citool"), 0);
    assert_eq!(fake.0.borrow().saves.last().unwrap()["outcome"], "error");
    let message = report(&evidence, 1.0, Vec::new()).message.unwrap();
    assert!(message.starts_with("WinDivert 2.2.2-A x64: error: a service"), "{message}");
}

#[test]
fn the_evidence_of_a_round_contradicts_itself_only_where_a_handle_lacks_its_version() {
    let library = || LoadError::Library {
        path: PathBuf::from(FOLDER).join("WinDivert.dll"),
        error: Win32Error::new(126),
    };
    type Setup = Box<dyn Fn(&mut State)>;
    let cases: Vec<(&str, Setup, bool)> = vec![
        (
            "a library that does not load",
            Box::new(move |state| state.load_error = Some(library())),
            false,
        ),
        (
            "a no-install open that opens",
            Box::new(|state| state.no_install = NoInstall::Opens),
            false,
        ),
        (
            "a no-install open with another code",
            Box::new(|state| state.no_install = NoInstall::Fails(Win32Error::DRIVER_BLOCKED)),
            false,
        ),
        (
            "a no-install open that leaves a service",
            Box::new(|state| state.no_install = NoInstall::RefusesAndLeaves),
            false,
        ),
        (
            "a look after the no-install open that cannot be told",
            Box::new(|state| {
                state.no_install = NoInstall::Opens;
                state.sc_problem_at_refusal = Some(String::from("sc.exe timed out"));
                state.key_at_refusal = Some(KeyState {
                    exists: None,
                    delete_flag: None,
                    problem: Some(String::from("access denied")),
                });
            }),
            false,
        ),
        ("error 5", Box::new(|state| state.open_error = Some(Win32Error::new(5))), false),
        ("a stop that is refused", Box::new(|state| state.stop_refused = true), false),
        ("a service already there", Box::new(|state| state.service = Some(1)), false),
        // By design: a handle that opened without its version contradicts itself.
        ("an unread version", Box::new(|state| state.minor = Err(Win32Error::new(87))), true),
        ("version 2.1", Box::new(|state| state.minor = Ok(1)), true),
    ];
    for (case, setup, contradicts) in cases {
        let fake = Fake::with(|state| setup(state));
        let _ = fake.run_enforcing(&WINDIVERT_2_2_2_A);
        let state = fake.0.borrow();
        let last = state.saves.last().unwrap();
        assert_eq!(crate::drv2::contradiction(last).is_some(), contradicts, "{case}: {last}");
    }
}

#[test]
fn t_drv_1_never_reads_the_policy() {
    let fake = Fake::clean();
    let evidence = fake.run();
    assert_eq!(evidence.result, Some(TestResult::Passed), "{:?}", evidence.reasons);
    assert_eq!(fake.count("citool"), 0);
    assert!(evidence.enforcement.is_none() && evidence.outcome.is_none());
    assert_eq!(fake.0.borrow().saves.last().unwrap()["test"], "T-DRV-1");
    let fake = Fake::holding(WINDIVERT_2_2_0_C);
    let evidence = fake.run_variant();
    assert_eq!(evidence.result, Some(TestResult::Passed), "{:?}", evidence.reasons);
    assert_eq!(fake.count("citool"), 0);
    assert_eq!(fake.0.borrow().saves.last().unwrap()["release_asked"], Value::Null);
}

#[test]
fn a_round_of_t_drv_2_fits_its_time_limit() {
    // The round runs CiTool.exe in place of doctor, whose limit is longer, so the worst case
    // of T-DRV-1 bounds it too, and the catalog gives T-DRV-2 the same room.
    assert!(badwire_doctor::checks::CITOOL_TIMEOUT <= DOCTOR_TIMEOUT);
    let limit = crate::catalog::find(crate::drv2::ID).unwrap().time_limit;
    assert!(limit >= WORST_CASE_OUTSIDE_THE_DRIVER + Duration::from_secs(120), "{limit:?}");
}

#[test]
fn a_round_whose_last_save_fails_names_the_error_it_ends_in() {
    // Files of another release fail the round; then its last save fails too, which makes the
    // round an error. Its message names that, not the failure it had before the save.
    let saves = Fake::holding(WINDIVERT_2_2_0_B);
    saves.run_enforcing(&WINDIVERT_2_2_1_A);
    let last = saves.count("save") - 1;
    let fake = Fake::with(|state| {
        state.files = WINDIVERT_2_2_0_B;
        state.save_fails = Box::new(move |call| call == last);
    });
    let evidence = fake.run_enforcing(&WINDIVERT_2_2_1_A);
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert_eq!(evidence.outcome, Some("error"));
    let message = report(&evidence, 1.0, Vec::new()).message.unwrap();
    assert!(message.starts_with("WinDivert 2.2.1-A x64: error: "), "{message}");
    assert!(message.ends_with("the evidence could not be saved: the disk is full"), "{message}");

    // A block keeps its outcome: the open's refusal is what the round found, saved or not.
    let saves = Fake::with(|state| {
        state.files = WINDIVERT_2_2_0_A;
        state.open_error = Some(Win32Error::new(1275));
    });
    saves.run_enforcing(&WINDIVERT_2_2_0_A);
    let last = saves.count("save") - 1;
    let fake = Fake::with(|state| {
        state.files = WINDIVERT_2_2_0_A;
        state.open_error = Some(Win32Error::new(1275));
        state.save_fails = Box::new(move |call| call == last);
    });
    let evidence = fake.run_enforcing(&WINDIVERT_2_2_0_A);
    assert_eq!(evidence.result, Some(TestResult::Error));
    assert_eq!(evidence.outcome, Some("blocked"));
}
