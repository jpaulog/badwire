// SPDX-License-Identifier: MIT OR Apache-2.0
//! Tests of the checks on a fake host with injected facts. Nothing here starts a program,
//! reads the registry or an event log, loads a library or opens a handle.

use std::io;

use badwire_divert::windivert::{FolderError, Sha256Digest};

use super::*;
use crate::error::RegistryError;
use crate::report::{CHECK_IDS, Verdict};

/// A program that gave no answer within `seconds` and was killed.
fn no_answer(program: &str, seconds: u64) -> CommandError {
    CommandError::TimedOut {
        program: program.to_owned(),
        limit: Duration::from_secs(seconds),
        kill: None,
    }
}

/// The folder of the fake program.
const FOLDER: &str = "C:\\Program Files\\badwire";

/// What the fake verification says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Files {
    Pinned,
    Missing,
    WrongHash,
    DriverUnsigned,
    BadFolder,
    /// The system resolves the folder to another path, also after doctor resolved it.
    Redirected,
    /// A folder on the path is a reparse point, also after doctor resolved it.
    LinkOnPath,
}

/// A host whose every fact is set by the test, and that records what was asked of it.
struct Fake {
    elevated: Result<bool, ElevationError>,
    architecture: Result<String, ArchitectureError>,
    folder: Result<PathBuf, FileError>,
    /// What the system resolves the program's folder to; `None` for that same folder.
    resolved: Option<Result<PathBuf, FileError>>,
    /// The folders that were verified.
    verified: Vec<PathBuf>,
    /// The paths that were hashed.
    hashed: Vec<PathBuf>,
    files: Files,
    service: Result<Tool, CommandError>,
    version: VersionRead,
    citool: CiTool,
    events: Result<String, EventLogError>,
    /// Every call, in order.
    log: Vec<&'static str>,
}

/// The output of `sc.exe query` for a service in the state `code`.
fn sc_state(code: u32, name: &str) -> Result<Tool, CommandError> {
    Ok(Tool {
        exit_code: Some(0),
        output: format!(
            "\r\nSERVICE_NAME: WinDivert \r\n        TYPE               : 1  KERNEL_DRIVER  \r\n        \
             STATE              : {code}  {name} \r\n"
        ),
    })
}

/// The output of `sc.exe query` for a service that does not exist.
fn sc_missing() -> Result<Tool, CommandError> {
    Ok(Tool {
        exit_code: Some(1060),
        output: String::from("[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\r\n"),
    })
}

/// What `CiTool.exe -lp -json` prints on a machine in evaluation mode, shortened: the audit
/// policy, and the vulnerable driver blocklist under the name the spec uses for another policy.
const EVALUATION: &str = r#"{"Policies":[
  {"PolicyID":"{784C4414-79F4-4C32-A6A5-F0FB42A51D0D}","FriendlyName":"Some audit name","IsEnforced":true,"IsAuthorized":true,"IsSystemPolicy":true},
  {"PolicyID":"{d2bda982-ccf6-4344-ac5b-0b44427b6816}","FriendlyName":"Microsoft Windows Driver Policy","IsEnforced":true,"IsAuthorized":true}
]}"#;

/// The events document with `entries` as its events.
fn events_json(entries: &[Value]) -> Result<String, EventLogError> {
    Ok(json!({ "status": "ok", "detail": null, "events": entries }).to_string())
}

fn event(id: u64, file: &str) -> Value {
    json!({
        "id": id,
        "time": "2026-12-15T10:00:00.0000000Z",
        "record_id": 7,
        "data": { "File Name": file, "Process Name": "\\Device\\HarddiskVolume3\\Windows\\System32\\x.exe" },
    })
}

impl Fake {
    /// An elevated x64 machine with the pinned files, no driver, evaluation mode, no events.
    fn healthy() -> Self {
        Self {
            elevated: Ok(true),
            architecture: Ok(String::from("AMD64")),
            folder: Ok(PathBuf::from(FOLDER)),
            resolved: None,
            verified: Vec::new(),
            hashed: Vec::new(),
            files: Files::Pinned,
            service: sc_missing(),
            version: VersionRead::Opened { major: Ok(2), minor: Ok(2), close: Ok(()) },
            citool: CiTool::Ran { exit_code: Some(0), stdout: EVALUATION.to_owned() },
            events: events_json(&[]),
            log: Vec::new(),
        }
    }

    fn called(&self, what: &str) -> bool {
        self.log.contains(&what)
    }
}

impl Host for Fake {
    type Verified = &'static str;

    fn elevated(&mut self) -> Result<bool, ElevationError> {
        self.log.push("elevated");
        self.elevated.clone()
    }

    fn native_architecture(&mut self) -> Result<String, ArchitectureError> {
        self.log.push("architecture");
        self.architecture.clone()
    }

    fn program_folder(&mut self) -> Result<PathBuf, FileError> {
        self.log.push("folder");
        self.folder.clone()
    }

    fn resolved_folder(&mut self, folder: &Path) -> Result<PathBuf, FileError> {
        self.log.push("resolve");
        assert_eq!(Ok(folder), self.folder.as_deref(), "the folder that was resolved");
        self.resolved.clone().unwrap_or_else(|| Ok(folder.to_path_buf()))
    }

    fn digest(&mut self, path: &Path) -> Result<FileDigest, FileError> {
        self.log.push("digest");
        self.hashed.push(path.to_path_buf());
        let library = path.ends_with("WinDivert.dll");
        match self.files {
            Files::Missing => {
                Err(FileError::Read(String::from("The system cannot find the file specified.")))
            }
            Files::WrongHash if library => {
                Ok(FileDigest { len: 9, sha256: Sha256Digest::of(b"a library") })
            }
            _ if library => Ok(FileDigest { len: 47104, sha256: WINDIVERT_2_2_2_A.dll }),
            _ => Ok(FileDigest { len: 94160, sha256: WINDIVERT_2_2_2_A.sys }),
        }
    }

    fn authenticode(&mut self, path: &Path) -> Result<(), Win32Error> {
        self.log.push("authenticode");
        let library = path.ends_with("WinDivert.dll");
        if library || self.files == Files::DriverUnsigned {
            Err(Win32Error::NO_SIGNATURE)
        } else {
            Ok(())
        }
    }

    fn verify(&mut self, folder: &Path) -> Result<&'static str, VerifyError> {
        self.log.push("verify");
        self.verified.push(folder.to_path_buf());
        let path = |file: DriverFile| folder.join(file.file_name());
        match self.files {
            Files::Pinned => Ok("verified"),
            Files::Missing => Err(VerifyError::Read {
                file: DriverFile::Dll,
                path: path(DriverFile::Dll),
                source: io::Error::from(io::ErrorKind::NotFound),
            }),
            Files::WrongHash => Err(VerifyError::PinMismatch {
                file: DriverFile::Dll,
                path: path(DriverFile::Dll),
                found: FileDigest { len: 9, sha256: Sha256Digest::of(b"a library") },
            }),
            Files::DriverUnsigned => Err(VerifyError::Untrusted {
                file: DriverFile::Sys,
                path: path(DriverFile::Sys),
                status: Win32Error::NO_SIGNATURE,
            }),
            Files::BadFolder => Err(VerifyError::Folder {
                folder: folder.to_path_buf(),
                problem: FolderError::NotOnDrive,
            }),
            Files::Redirected => Err(VerifyError::Redirected {
                file: DriverFile::Dll,
                path: path(DriverFile::Dll),
                resolved: PathBuf::from("D:\\elsewhere\\WinDivert.dll"),
            }),
            Files::LinkOnPath => Err(VerifyError::LinkOnPath {
                file: DriverFile::Dll,
                path: path(DriverFile::Dll),
                folder: PathBuf::from("C:\\Program Files"),
            }),
        }
    }

    fn release(&self, _verified: &&'static str) -> Option<&'static str> {
        Some(WINDIVERT_2_2_2_A.name)
    }

    fn service(&mut self) -> Result<Tool, CommandError> {
        self.log.push("service");
        self.service.clone()
    }

    fn loaded_version(&mut self, _verified: &&'static str) -> VersionRead {
        self.log.push("open");
        self.version.clone()
    }

    fn citool(&mut self) -> CiTool {
        self.log.push("citool");
        self.citool.clone()
    }

    fn code_integrity_events(&mut self) -> Result<String, EventLogError> {
        self.log.push("events");
        self.events.clone()
    }
}

fn status_of(report: &Report, id: &str) -> Status {
    report.check(id).unwrap_or_else(|| panic!("no check {id}")).status
}

fn details<'a>(report: &'a Report, id: &str) -> &'a Value {
    &report.check(id).unwrap_or_else(|| panic!("no check {id}")).details
}

#[test]
fn a_healthy_machine_without_a_driver_is_ok_and_nothing_is_opened() {
    let mut host = Fake::healthy();
    let report = run(&mut host);
    let ids: Vec<&str> = report.checks.iter().map(|check| check.id.as_str()).collect();
    assert_eq!(ids, CHECK_IDS);
    for check in &report.checks {
        assert_eq!(check.status, Status::Ok, "{}: {}", check.id, check.message);
        assert!(check.details.is_object(), "{}", check.id);
    }
    assert_eq!(report.verdict, Verdict::Ok);
    assert_eq!(report.verdict.exit_code(), 0);
    assert!(!host.called("open"), "{:?}", host.log);
    let loaded = details(&report, LOADED_DRIVER);
    assert_eq!(loaded["state"], "not_installed");
    assert_eq!(loaded["opened"], false);
    assert_eq!(loaded["version"], Value::Null);
    assert_eq!(loaded["service"]["exit_code"], 1060);
    assert_eq!(details(&report, DRIVER_POLICY)["mode"], "evaluation");
}

#[test]
fn the_driver_files_check_reports_hashes_pins_and_both_signature_results() {
    let report = run(&mut Fake::healthy());
    let files = details(&report, DRIVER_FILES);
    assert_eq!(files["folder"], FOLDER);
    // The program was started through its folder's real path.
    assert_eq!(files["launch_folder"], Value::Null);
    assert_eq!(files["verified"], true);
    assert_eq!(files["release"], WINDIVERT_2_2_2_A.name);
    let library = &files["files"][0];
    assert_eq!(library["file"], "WinDivert.dll");
    assert_eq!(library["sha256"], WINDIVERT_2_2_2_A.dll.to_string());
    assert_eq!(library["pinned_sha256"], WINDIVERT_2_2_2_A.dll.to_string());
    assert_eq!(library["pin_matches"], true);
    // The official library passes on its pin; what WinVerifyTrust said of it is recorded.
    assert_eq!(library["signature_valid"], false);
    assert_eq!(library["signature_status"]["name"], "TRUST_E_NOSIGNATURE");
    let driver = &files["files"][1];
    assert_eq!(driver["file"], "WinDivert64.sys");
    assert_eq!(driver["pin_matches"], true);
    assert_eq!(driver["signature_valid"], true);
    assert_eq!(driver["signature_status"], Value::Null);
    let message = &report.check(DRIVER_FILES).unwrap().message;
    assert!(message.contains("passes on its SHA-256 pin"), "{message}");
}

#[test]
fn files_that_do_not_verify_fail_and_keep_the_library_from_being_loaded() {
    for (files, check, file) in [
        (Files::Missing, "read", Some("WinDivert.dll")),
        (Files::WrongHash, "SHA-256 pin", Some("WinDivert.dll")),
        (Files::DriverUnsigned, "Authenticode", Some("WinDivert64.sys")),
        (Files::BadFolder, "folder", None),
    ] {
        // A driver runs, so only the failed verification keeps the handle closed.
        let mut host = Fake { files, service: sc_state(4, "RUNNING"), ..Fake::healthy() };
        let report = run(&mut host);
        assert_eq!(status_of(&report, DRIVER_FILES), Status::Fail, "{files:?}");
        let found = details(&report, DRIVER_FILES);
        assert_eq!(found["verified"], false, "{files:?}");
        assert_eq!(found["failed_check"], check, "{files:?}");
        assert_eq!(found["failed_file"], json!(file), "{files:?}");
        assert!(!host.called("open"), "{files:?}: {:?}", host.log);
        assert_eq!(status_of(&report, LOADED_DRIVER), Status::Skipped, "{files:?}");
        assert_eq!(details(&report, LOADED_DRIVER)["state"], "running");
        assert_eq!(report.verdict, Verdict::Fail);
        assert_eq!(report.verdict.exit_code(), 3);
    }
    // A missing file has no hash and no signature status.
    let report = run(&mut Fake { files: Files::Missing, ..Fake::healthy() });
    let library = &details(&report, DRIVER_FILES)["files"][0];
    assert_eq!(library["sha256"], Value::Null);
    assert_eq!(library["pin_matches"], Value::Null);
    assert_eq!(library["signature_valid"], Value::Null);
    assert_eq!(library["read_problem"], "The system cannot find the file specified.");
}

#[test]
fn a_program_started_through_another_path_is_verified_in_its_real_folder() {
    // Through a short name, a junction or a substituted drive: `verify` would refuse the path
    // as it was started, and the user could do nothing about it.
    for launched in ["C:\\PROGRA~1\\badwire", "C:\\tools\\badwire", "X:\\"] {
        let mut host = Fake {
            folder: Ok(PathBuf::from(launched)),
            resolved: Some(Ok(PathBuf::from(FOLDER))),
            ..Fake::healthy()
        };
        let report = run(&mut host);
        let check = report.check(DRIVER_FILES).unwrap();
        assert_eq!(check.status, Status::Ok, "{launched}: {}", check.message);
        assert_eq!(check.details["folder"], FOLDER);
        assert_eq!(check.details["launch_folder"], launched);
        assert_eq!(check.details["verified"], true);
        // What is verified, hashed and reported is the real folder, and nothing else.
        assert_eq!(host.verified, [PathBuf::from(FOLDER)]);
        assert_eq!(host.hashed.len(), 2);
        assert!(host.hashed.iter().all(|path| path.parent() == Some(Path::new(FOLDER))));
        let library = check.details["files"][0]["path"].as_str().unwrap();
        assert_eq!(Path::new(library), Path::new(FOLDER).join("WinDivert.dll"));
        assert!(check.message.contains(FOLDER), "{}", check.message);
        assert!(
            check.message.contains(&format!("the program was started through {launched}")),
            "{}",
            check.message
        );
        assert_eq!(report.verdict, Verdict::Ok);
    }

    // Started through the real path, the message names one folder and says no more.
    let report = run(&mut Fake::healthy());
    let message = &report.check(DRIVER_FILES).unwrap().message;
    assert!(!message.contains("started through"), "{message}");
}

#[test]
fn a_program_folder_that_cannot_be_resolved_is_an_error_and_nothing_is_verified() {
    let gone = FileError::Resolve { folder: PathBuf::from(FOLDER), error: String::from("gone") };
    let mut host = Fake { resolved: Some(Err(gone)), ..Fake::healthy() };
    let report = run(&mut host);
    let files = report.check(DRIVER_FILES).unwrap();
    assert_eq!(files.status, Status::Error);
    assert_eq!(
        files.message,
        format!(
            "the real path of the program's folder could not be found: the system could not \
             resolve {FOLDER}: gone"
        )
    );
    assert_eq!(files.details["folder"], Value::Null);
    assert_eq!(files.details["launch_folder"], FOLDER);
    assert_eq!(files.details["verified"], false);
    assert!(!host.called("verify") && !host.called("digest"), "{:?}", host.log);
    assert_eq!(report.verdict, Verdict::Error);
}

#[test]
fn a_folder_that_is_still_reached_through_a_link_is_worded_for_whoever_runs_doctor() {
    // Doctor takes no flag that names a folder, so "give the folder by another path" is no
    // remedy here: the program has to be installed elsewhere.
    // The file's path is the folder joined with the file's name, as the checks build it: the
    // separator between the two is the one of the system the test runs on.
    let library = Path::new(FOLDER).join("WinDivert.dll");
    let redirected =
        format!("the system resolves {} to D:\\elsewhere\\WinDivert.dll", library.display());
    for (files, detail) in [
        (Files::Redirected, redirected.as_str()),
        (Files::LinkOnPath, "the folder C:\\Program Files on its path is a junction"),
    ] {
        let mut host = Fake { files, service: sc_state(4, "RUNNING"), ..Fake::healthy() };
        let report = run(&mut host);
        let check = report.check(DRIVER_FILES).unwrap();
        assert_eq!(check.status, Status::Fail, "{files:?}");
        assert_eq!(check.details["failed_check"], "folder", "{files:?}");
        assert_eq!(check.details["failed_file"], "WinDivert.dll", "{files:?}");
        assert_eq!(check.details["folder"], FOLDER);
        let message = &check.message;
        assert!(message.contains(detail), "{message}");
        assert!(message.contains("WinDivert.dll is not loaded"), "{message}");
        assert!(message.contains("install badwire in a folder"), "{message}");
        assert!(!message.contains("give the folder"), "{message}");
        assert!(!host.called("open"), "{files:?}: {:?}", host.log);
        assert_eq!(report.verdict, Verdict::Fail);
    }
}

#[test]
fn a_program_folder_that_cannot_be_found_is_an_error_and_nothing_is_verified() {
    let folder = Err(FileError::NoFolder(PathBuf::from("badwire.exe")));
    let mut host = Fake { folder, ..Fake::healthy() };
    let report = run(&mut host);
    let files = report.check(DRIVER_FILES).unwrap();
    assert_eq!(files.status, Status::Error);
    assert_eq!(
        files.message,
        "the folder of the program could not be found: badwire.exe has no folder"
    );
    assert_eq!(files.details["problem"], "badwire.exe has no folder");
    assert!(!host.called("verify") && !host.called("digest"), "{:?}", host.log);
    assert_eq!(report.verdict, Verdict::Error);
    assert_eq!(report.verdict.exit_code(), 3);
}

#[test]
fn arm64_windows_stops_doctor_with_the_message_of_section_3() {
    let mut host = Fake { architecture: Ok(String::from("ARM64")), ..Fake::healthy() };
    let report = run(&mut host);
    let check = report.check(ARCHITECTURE).unwrap();
    assert_eq!(check.status, Status::Fail);
    assert!(check.message.contains("ARM64 Windows"), "{}", check.message);
    assert!(check.message.contains("x64 kernel drivers cannot load"), "{}", check.message);
    assert_eq!(check.details["native"], "ARM64");
    // Doctor stopped: nothing after the architecture was read.
    assert_eq!(host.log, ["elevated", "architecture"]);
    for id in [DRIVER_FILES, LOADED_DRIVER, DRIVER_POLICY, CODE_INTEGRITY_EVENTS] {
        let check = report.check(id).unwrap();
        assert_eq!(check.status, Status::Skipped, "{id}");
        assert!(check.message.contains("stopped at the architecture check"), "{id}");
    }
    assert_eq!(report.checks.len(), CHECK_IDS.len());
    assert_eq!(report.verdict, Verdict::Fail);
    assert_eq!(report.verdict.exit_code(), 3);
}

#[test]
fn another_architecture_fails_too_and_one_that_cannot_be_read_does_not_stop_doctor() {
    let mut host = Fake { architecture: Ok(String::from("x86")), ..Fake::healthy() };
    let report = run(&mut host);
    assert_eq!(status_of(&report, ARCHITECTURE), Status::Fail);
    assert_eq!(status_of(&report, DRIVER_FILES), Status::Skipped);
    // Lower case is the same architecture.
    let report = run(&mut Fake { architecture: Ok(String::from("amd64")), ..Fake::healthy() });
    assert_eq!(status_of(&report, ARCHITECTURE), Status::Ok);
    let denied = RegistryError::Open { key: String::from("K"), error: String::from("denied") };
    let architecture = Err(ArchitectureError::Registry(denied));
    let mut host = Fake { architecture, ..Fake::healthy() };
    let report = run(&mut host);
    let check = report.check(ARCHITECTURE).unwrap();
    assert_eq!(check.status, Status::Error);
    assert_eq!(
        check.message,
        "the machine's native architecture could not be read: HKLM\\K could not be opened: \
         denied"
    );
    assert_eq!(check.details["problem"], "HKLM\\K could not be opened: denied");
    assert_eq!(status_of(&report, DRIVER_FILES), Status::Ok);
    assert_eq!(report.verdict, Verdict::Error);
}

#[test]
fn without_elevation_doctor_fails_and_still_reports_what_it_can_read() {
    let mut host = Fake { elevated: Ok(false), service: sc_state(4, "RUNNING"), ..Fake::healthy() };
    let report = run(&mut host);
    // "Not elevated" is an environment error of section 7's exit code 3.
    assert_eq!(status_of(&report, ELEVATION), Status::Fail);
    assert_eq!(details(&report, ELEVATION)["elevated"], false);
    // Doctor does not stop there: what needs no elevation is read and reported.
    assert_eq!(report.checks.len(), 6);
    assert_eq!(status_of(&report, ARCHITECTURE), Status::Ok);
    assert_eq!(status_of(&report, DRIVER_FILES), Status::Ok);
    assert_eq!(status_of(&report, CODE_INTEGRITY_EVENTS), Status::Ok);
    assert!(host.called("architecture") && host.called("verify"), "{:?}", host.log);
    // CiTool is not even started, and no handle is opened.
    assert!(!host.called("citool") && !host.called("open"), "{:?}", host.log);
    let policy = report.check(DRIVER_POLICY).unwrap();
    assert_eq!(policy.status, Status::Skipped);
    assert!(policy.message.contains("elevated"), "{}", policy.message);
    assert_eq!(policy.details["mode"], Value::Null);
    let loaded = report.check(LOADED_DRIVER).unwrap();
    assert_eq!(loaded.status, Status::Skipped);
    assert!(loaded.message.contains("Administrator rights"), "{}", loaded.message);
    assert_eq!(loaded.details["state"], "running");
    assert_eq!(loaded.details["opened"], false);
    assert_eq!(report.verdict, Verdict::Fail);
    assert_eq!(report.verdict.exit_code(), 3);

    // The same on a machine with nothing else to report.
    let report = run(&mut Fake { elevated: Ok(false), ..Fake::healthy() });
    assert_eq!(status_of(&report, ELEVATION), Status::Fail);
    assert_eq!(status_of(&report, LOADED_DRIVER), Status::Ok);
    assert_eq!(report.verdict.exit_code(), 3);
}

#[test]
fn elevation_that_cannot_be_read_is_an_error_and_counts_as_not_elevated() {
    let mut host = Fake {
        elevated: Err(ElevationError::Command(no_answer("whoami.exe", 30))),
        service: sc_state(4, "RUNNING"),
        ..Fake::healthy()
    };
    let report = run(&mut host);
    let elevation = report.check(ELEVATION).unwrap();
    assert_eq!(elevation.status, Status::Error);
    assert_eq!(
        elevation.message,
        "whether the process runs elevated could not be read: whoami.exe gave no answer within \
         30 s"
    );
    assert_eq!(elevation.details["problem"], "whoami.exe gave no answer within 30 s");
    assert!(!host.called("citool") && !host.called("open"), "{:?}", host.log);
    assert_eq!(status_of(&report, DRIVER_POLICY), Status::Skipped);
    assert_eq!(status_of(&report, LOADED_DRIVER), Status::Skipped);
    assert_eq!(report.verdict, Verdict::Error);
}

#[test]
fn a_running_driver_is_opened_once_and_its_version_reported() {
    let mut host = Fake { service: sc_state(4, "RUNNING"), ..Fake::healthy() };
    let report = run(&mut host);
    let loaded = report.check(LOADED_DRIVER).unwrap();
    assert_eq!(loaded.status, Status::Ok, "{}", loaded.message);
    assert!(loaded.message.contains("version 2.2"), "{}", loaded.message);
    assert_eq!(loaded.details["state"], "running");
    assert_eq!(loaded.details["opened"], true);
    assert_eq!(loaded.details["closed"], true);
    assert_eq!(loaded.details["version"]["major"], 2);
    assert_eq!(loaded.details["version"]["minor"], 2);
    assert_eq!(loaded.details["open_flags"], "SNIFF | NO_INSTALL");
    assert_eq!(loaded.details["service"]["state"], "RUNNING");
    assert_eq!(host.log.iter().filter(|call| **call == "open").count(), 1);
    // The service is looked at before the verified library is used.
    let at = |what: &str| host.log.iter().position(|call| *call == what).unwrap();
    assert!(at("verify") < at("service") && at("service") < at("open"), "{:?}", host.log);
    assert_eq!(report.verdict, Verdict::Ok);
}

#[test]
fn a_driver_of_another_version_is_a_warning() {
    let version = VersionRead::Opened { major: Ok(2), minor: Ok(0), close: Ok(()) };
    let mut host = Fake { service: sc_state(4, "RUNNING"), version, ..Fake::healthy() };
    let report = run(&mut host);
    let loaded = report.check(LOADED_DRIVER).unwrap();
    assert_eq!(loaded.status, Status::Warning);
    assert!(loaded.message.contains("version 2.0"), "{}", loaded.message);
    assert!(loaded.message.contains("another tool loaded a different driver"));
    assert_eq!(loaded.details["version"]["minor"], 0);
    assert_eq!(report.verdict, Verdict::Warning);
}

#[test]
fn only_a_running_service_is_ever_opened() {
    // No service, a registered one in every state but RUNNING, and answers that name no state.
    let mut cases = vec![sc_missing()];
    for (code, name) in [
        (1, "STOPPED"),
        (2, "START_PENDING"),
        (3, "STOP_PENDING"),
        (5, "CONTINUE_PENDING"),
        (6, "PAUSE_PENDING"),
        (7, "PAUSED"),
    ] {
        cases.push(sc_state(code, name));
    }
    cases.push(Err(no_answer("sc.exe", 10)));
    cases.push(Ok(Tool { exit_code: Some(5), output: String::from("Access is denied.") }));
    cases.push(Ok(Tool { exit_code: Some(0), output: String::from("no state here") }));
    cases.push(Ok(Tool { exit_code: None, output: String::new() }));
    // A state line with exit code 1060, or RUNNING with a failed exit code, opens nothing.
    cases.push(Ok(Tool { exit_code: Some(1060), ..sc_state(4, "RUNNING").unwrap() }));
    cases.push(Ok(Tool { exit_code: Some(1), ..sc_state(4, "RUNNING").unwrap() }));
    for service in cases {
        let mut host = Fake { service: service.clone(), ..Fake::healthy() };
        let report = run(&mut host);
        assert!(!host.called("open"), "{service:?}: {:?}", host.log);
        assert_eq!(details(&report, LOADED_DRIVER)["opened"], false, "{service:?}");
    }
}

#[test]
fn a_registered_service_that_does_not_run_is_a_warning() {
    let mut host = Fake { service: sc_state(1, "STOPPED"), ..Fake::healthy() };
    let report = run(&mut host);
    let loaded = report.check(LOADED_DRIVER).unwrap();
    assert_eq!(loaded.status, Status::Warning);
    assert!(loaded.message.contains("is STOPPED"), "{}", loaded.message);
    assert_eq!(loaded.details["state"], "not_running");
    assert_eq!(loaded.details["service"]["state_code"], 1);
}

#[test]
fn a_service_state_that_cannot_be_read_is_an_error_never_not_loaded() {
    for service in [
        Err(no_answer("sc.exe", 10)),
        Ok(Tool { exit_code: Some(5), output: String::from("Access is denied.") }),
        Ok(Tool { exit_code: Some(0), output: String::from("no state here") }),
    ] {
        let mut host = Fake { service, ..Fake::healthy() };
        let report = run(&mut host);
        let loaded = report.check(LOADED_DRIVER).unwrap();
        assert_eq!(loaded.status, Status::Error, "{}", loaded.message);
        assert_eq!(loaded.details["state"], "unknown");
    }
    // The typed error is worded into the message and kept as text in the details.
    let mut host = Fake { service: Err(no_answer("sc.exe", 10)), ..Fake::healthy() };
    let report = run(&mut host);
    let loaded = report.check(LOADED_DRIVER).unwrap();
    assert_eq!(
        loaded.message,
        "whether a WinDivert driver is loaded could not be read (sc.exe gave no answer within \
         10 s); nothing was opened"
    );
    assert_eq!(loaded.details["service"]["problem"], "sc.exe gave no answer within 10 s");
}

#[test]
fn the_programs_doctor_runs_are_bounded_at_three_minutes_together() {
    // whoami 30 s, sc.exe 10 s, CiTool 60 s, the Event Log query 60 s, and 5 s for the output
    // of each. The limits that others give a doctor run (T-DRV-1, the harness) rest on this.
    assert_eq!(TOOLS_WORST_CASE, Duration::from_secs(30 + 10 + 60 + 60 + 4 * 5));
}

#[test]
fn a_driver_that_stops_between_the_look_and_the_open_is_a_warning_and_nothing_is_installed() {
    let version = VersionRead::OpenFailed(Win32Error::SERVICE_DOES_NOT_EXIST);
    let mut host = Fake { service: sc_state(4, "RUNNING"), version, ..Fake::healthy() };
    let report = run(&mut host);
    let loaded = report.check(LOADED_DRIVER).unwrap();
    // The refused open says that no driver is loaded. It does not say that the service is no
    // longer registered, so this is not the state "not_installed", and not `ok`.
    assert_eq!(loaded.status, Status::Warning, "{}", loaded.message);
    assert!(loaded.message.contains("nothing was installed"), "{}", loaded.message);
    assert!(loaded.message.contains("may still be registered"), "{}", loaded.message);
    assert_eq!(loaded.details["state"], "stopped_before_open");
    assert_eq!(loaded.details["opened"], false);
    assert_eq!(loaded.details["open_error"]["code"], 1060);
    assert_eq!(report.verdict, Verdict::Warning);
}

#[test]
fn a_loaded_driver_that_the_library_cannot_use_is_the_warning_for_another_version() {
    // WinDivertOpen of 2.2 refuses a driver whose version it cannot use (older than 2.0, or
    // not WinDivert's) with error 654, so its version is never read.
    let version = VersionRead::OpenFailed(Win32Error::DRIVER_FAILED_PRIOR_UNLOAD);
    let mut host = Fake { service: sc_state(4, "RUNNING"), version, ..Fake::healthy() };
    let report = run(&mut host);
    let loaded = report.check(LOADED_DRIVER).unwrap();
    assert_eq!(loaded.status, Status::Warning, "{}", loaded.message);
    assert!(
        loaded.message.contains("another tool loaded a different driver"),
        "{}",
        loaded.message
    );
    assert!(loaded.message.contains("ERROR_DRIVER_FAILED_PRIOR_UNLOAD"), "{}", loaded.message);
    assert_eq!(loaded.details["state"], "running");
    assert_eq!(loaded.details["opened"], false);
    assert_eq!(loaded.details["incompatible"], true);
    assert_eq!(loaded.details["open_error"]["code"], 654);
    assert_eq!(loaded.details["version"], Value::Null);
    assert_eq!(report.verdict, Verdict::Warning);
}

#[test]
fn a_failed_load_open_read_or_close_is_an_error_with_its_code() {
    let cases = [
        (
            VersionRead::NotLoaded(LoadError::Symbol {
                name: "WinDivertOpen",
                error: Win32Error::new(127),
            }),
            "could not be loaded: GetProcAddress(WinDivertOpen) failed: ",
            false,
        ),
        (VersionRead::OpenFailed(Win32Error::new(87)), "could not be opened", false),
        (
            VersionRead::Opened { major: Err(Win32Error::new(6)), minor: Ok(2), close: Ok(()) },
            "version could not be read",
            true,
        ),
        (
            VersionRead::Opened { major: Ok(2), minor: Ok(2), close: Err(Win32Error::new(6)) },
            "could not be closed",
            true,
        ),
    ];
    for (version, said, opened) in cases {
        let mut host =
            Fake { service: sc_state(4, "RUNNING"), version: version.clone(), ..Fake::healthy() };
        let report = run(&mut host);
        let loaded = report.check(LOADED_DRIVER).unwrap();
        assert_eq!(loaded.status, Status::Error, "{version:?}");
        assert!(loaded.message.contains(said), "{}", loaded.message);
        assert_eq!(loaded.details["opened"], opened, "{version:?}");
        assert_eq!(loaded.details["state"], "running", "{version:?}");
    }
    let version = VersionRead::OpenFailed(Win32Error::new(87));
    let report = run(&mut Fake { service: sc_state(4, "RUNNING"), version, ..Fake::healthy() });
    assert_eq!(details(&report, LOADED_DRIVER)["open_error"]["name"], "ERROR_INVALID_PARAMETER");
}

/// A policy entry as `CiTool.exe` prints it.
fn policy(id: &str, enforced: Value, authorized: Value) -> Value {
    json!({ "PolicyID": id, "FriendlyName": "n", "IsEnforced": enforced, "IsAuthorized": authorized })
}

fn listing(policies: &[Value]) -> String {
    json!({ "Policies": policies }).to_string()
}

const AUDIT: &str = "{784C4414-79F4-4C32-A6A5-F0FB42A51D0D}";
const ENFORCE: &str = "{8F9CB695-5D48-48D6-A329-7202B44607E3}";
const BLOCKLIST: &str = "{d2bda982-ccf6-4344-ac5b-0b44427b6816}";

#[test]
fn the_policy_mode_is_read_by_the_two_ids() {
    let t = || json!(true);
    let f = || json!(false);
    let mode = |policies: &[Value]| policy_mode(&listing(policies)).unwrap().mode;
    // The audit policy in force: evaluation.
    assert_eq!(mode(&[policy(AUDIT, t(), t())]), PolicyMode::Evaluation);
    // The enforce policy in force wins, whatever the audit policy says.
    assert_eq!(
        mode(&[policy(AUDIT, t(), t()), policy(ENFORCE, t(), t())]),
        PolicyMode::Enforcement
    );
    assert_eq!(mode(&[policy(ENFORCE, t(), t())]), PolicyMode::Enforcement);
    // Listed, and not both enforced and authorized: not in force.
    assert_eq!(mode(&[policy(AUDIT, t(), t()), policy(ENFORCE, t(), f())]), PolicyMode::Evaluation);
    assert_eq!(mode(&[policy(AUDIT, f(), t()), policy(ENFORCE, f(), f())]), PolicyMode::None);
    // Neither listed.
    assert_eq!(mode(&[policy(BLOCKLIST, t(), t())]), PolicyMode::None);
    // IDs without braces and in lower case, and flags as text, are the same.
    let plain = policy("8f9cb695-5d48-48d6-a329-7202b44607e3", json!("True"), json!("true"));
    assert_eq!(mode(&[plain]), PolicyMode::Enforcement);
    // A value that is neither true nor false leaves the mode unknown.
    assert_eq!(mode(&[policy(ENFORCE, json!(1), t())]), PolicyMode::Unknown);
    assert_eq!(
        mode(&[policy(ENFORCE, f(), f()), policy(AUDIT, json!("yes"), t())]),
        PolicyMode::Unknown
    );
    let no_flags = json!({ "PolicyID": AUDIT });
    assert_eq!(mode(&[no_flags]), PolicyMode::Unknown);
}

#[test]
fn the_policy_named_windows_driver_policy_is_not_the_one_that_is_read() {
    // CiTool calls the vulnerable driver blocklist "Microsoft Windows Driver Policy".
    let blocklist = json!({
        "PolicyID": BLOCKLIST,
        "FriendlyName": "Microsoft Windows Driver Policy",
        "IsEnforced": true,
        "IsAuthorized": true,
    });
    let read = policy_mode(&listing(&[blocklist])).unwrap();
    assert_eq!(read.mode, PolicyMode::None);
    assert!(!read.audit.listed && !read.enforce.listed);
    assert_eq!(read.listed, 1);
    // And the two policies are found whatever they are called.
    let renamed = json!({
        "PolicyID": ENFORCE,
        "FriendlyName": "Anything",
        "IsEnforced": true,
        "IsAuthorized": true,
    });
    let read = policy_mode(&listing(&[renamed])).unwrap();
    assert_eq!(read.mode, PolicyMode::Enforcement);
    assert_eq!(read.enforce.id, ENFORCE);
    assert_eq!(read.enforce.friendly_name.as_deref(), Some("Anything"));
    assert_eq!(read.audit.id, AUDIT);
}

#[test]
fn output_of_another_shape_is_an_error_never_no_policy() {
    for bad in [
        "",
        "not json",
        "[]",
        "{}",
        r#"{"Policies":null}"#,
        r#"{"Policies":{}}"#,
        r#"{"Policies":[]}"#,
        r#"{"Policies":[{"FriendlyName":"x"}]}"#,
        r#"{"policies":[{"PolicyID":"{784C4414-79F4-4C32-A6A5-F0FB42A51D0D}"}]}"#,
    ] {
        assert!(policy_mode(bad).is_err(), "{bad:?}");
    }
    // A byte order mark and white space around the document are tolerated.
    let with_mark = format!("\u{feff}\r\n{EVALUATION}\r\n");
    assert_eq!(policy_mode(&with_mark).unwrap().mode, PolicyMode::Evaluation);
}

#[test]
fn each_policy_mode_is_reported_and_none_of_them_is_a_problem() {
    let t = || json!(true);
    for (policies, mode) in [
        (vec![policy(AUDIT, t(), t())], "evaluation"),
        (vec![policy(ENFORCE, t(), t())], "enforcement"),
        (vec![policy(BLOCKLIST, t(), t())], "none"),
    ] {
        let citool = CiTool::Ran { exit_code: Some(0), stdout: listing(&policies) };
        let report = run(&mut Fake { citool, ..Fake::healthy() });
        let check = report.check(DRIVER_POLICY).unwrap();
        assert_eq!(check.status, Status::Ok, "{mode}");
        assert_eq!(check.details["mode"], mode);
        assert_eq!(check.details["audit_policy"]["id"], AUDIT);
        assert_eq!(check.details["enforce_policy"]["id"], ENFORCE);
        assert_eq!(check.details["policies_listed"], 1);
        assert_eq!(report.verdict, Verdict::Ok, "{mode}");
    }
    let report = run(&mut Fake::healthy());
    let check = report.check(DRIVER_POLICY).unwrap();
    assert_eq!(check.details["audit_policy"]["listed"], true);
    assert_eq!(check.details["audit_policy"]["enforced"], true);
    assert_eq!(check.details["enforce_policy"]["listed"], false);
    assert_eq!(check.details["enforce_policy"]["enforced"], Value::Null);
}

#[test]
fn a_citool_that_fails_or_is_missing_never_gives_a_mode() {
    let unknown = listing(&[policy(ENFORCE, json!(1), json!(true))]);
    let cases = [
        (CiTool::Missing(String::from("C:\\Windows\\System32\\CiTool.exe")), Status::Skipped),
        (CiTool::Failed(no_answer("CiTool.exe", 60)), Status::Error),
        (CiTool::Ran { exit_code: Some(5), stdout: String::new() }, Status::Error),
        (CiTool::Ran { exit_code: None, stdout: EVALUATION.to_owned() }, Status::Error),
        (CiTool::Ran { exit_code: Some(0), stdout: String::from("Access denied") }, Status::Error),
        (CiTool::Ran { exit_code: Some(0), stdout: String::from("{}") }, Status::Error),
    ];
    for (citool, status) in cases {
        let report = run(&mut Fake { citool: citool.clone(), ..Fake::healthy() });
        let check = report.check(DRIVER_POLICY).unwrap();
        assert_eq!(check.status, status, "{citool:?}");
        assert_eq!(check.details["mode"], Value::Null, "{citool:?}");
    }
    let citool = CiTool::Ran { exit_code: Some(0), stdout: unknown };
    let report = run(&mut Fake { citool, ..Fake::healthy() });
    let check = report.check(DRIVER_POLICY).unwrap();
    assert_eq!(check.status, Status::Error);
    assert_eq!(check.details["mode"], "unknown");
}

#[test]
fn events_that_name_windivert_are_listed_with_time_and_id() {
    let entries = [
        event(3076, "\\Device\\HarddiskVolume3\\badwire\\WINDIVERT64.SYS"),
        event(3076, "\\Device\\HarddiskVolume3\\Windows\\System32\\drivers\\other.sys"),
        event(3077, "\\Device\\HarddiskVolume3\\Windows\\System32\\drivers\\blocked.sys"),
    ];
    let report = run(&mut Fake { events: events_json(&entries), ..Fake::healthy() });
    let check = report.check(CODE_INTEGRITY_EVENTS).unwrap();
    // Only audited: the driver loaded. A warning, and the verdict with it.
    assert_eq!(check.status, Status::Warning, "{}", check.message);
    assert_eq!(check.details["events_read"], 3);
    assert_eq!(check.details["audited"], 1);
    assert_eq!(check.details["blocked"], 0);
    assert_eq!(check.details["truncated"], false);
    let listed = check.details["events"].as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["id"], 3076);
    assert_eq!(listed[0]["time"], "2026-12-15T10:00:00.0000000Z");
    assert_eq!(listed[0]["record_id"], 7);
    assert!(listed[0]["data"]["File Name"].as_str().unwrap().ends_with("WINDIVERT64.SYS"));
    assert!(check.details["window"].as_str().unwrap().contains("whenever"));
    assert_eq!(check.details["log"], CODE_INTEGRITY_LOG);
    assert_eq!(report.verdict, Verdict::Warning);
    assert_eq!(report.verdict.exit_code(), 0);
}

/// `count` events 3076 of a file that is not WinDivert's.
fn other_events(count: u32) -> Vec<Value> {
    (0..count).map(|_| event(3076, "C:\\x\\other.sys")).collect()
}

#[test]
fn a_read_that_hit_its_limit_and_found_nothing_is_a_warning() {
    // As many events as the limit, none of WinDivert: older events were not read, and one of
    // them may be a blocked WinDivert load. That is not "nothing found".
    let events = events_json(&other_events(EVENT_LIMIT));
    let report = run(&mut Fake { events, ..Fake::healthy() });
    let check = report.check(CODE_INTEGRITY_EVENTS).unwrap();
    assert_eq!(check.status, Status::Warning, "{}", check.message);
    assert_eq!(
        check.message,
        format!(
            "no Code Integrity event 3076 or 3077 among the newest {EVENT_LIMIT} in \
             {CODE_INTEGRITY_LOG} names WinDivert, but the read stopped at its limit of \
             {EVENT_LIMIT} events: older events were not read, and one of them may name \
             WinDivert"
        )
    );
    assert_eq!(check.details["truncated"], true);
    assert_eq!(check.details["events_read"], EVENT_LIMIT);
    assert_eq!(check.details["limit"], EVENT_LIMIT);
    assert_eq!(check.details["events"], json!([]));
    // The count a reader of the warning goes by: nothing that was read is a blocked load.
    assert_eq!((&check.details["audited"], &check.details["blocked"]), (&json!(0), &json!(0)));
    assert_eq!(report.verdict, Verdict::Warning);
    assert_eq!(report.verdict.exit_code(), 0);

    // One event fewer: the log was read to its end, and nothing names WinDivert.
    let events = events_json(&other_events(EVENT_LIMIT - 1));
    let report = run(&mut Fake { events, ..Fake::healthy() });
    let check = report.check(CODE_INTEGRITY_EVENTS).unwrap();
    assert_eq!(check.status, Status::Ok, "{}", check.message);
    assert_eq!(check.details["truncated"], false);
    assert!(!check.message.contains("older"), "{}", check.message);
    assert_eq!(report.verdict, Verdict::Ok);
}

#[test]
fn a_read_that_hit_its_limit_says_so_whatever_it_found() {
    // An audited load among them stays a warning, a blocked one a failure; both say that
    // older events were not read.
    for (id, status) in [(EVENT_AUDITED, Status::Warning), (EVENT_BLOCKED, Status::Fail)] {
        let mut entries = other_events(EVENT_LIMIT - 1);
        entries.push(event(id, "C:\\x\\WinDivert64.sys"));
        let report = run(&mut Fake { events: events_json(&entries), ..Fake::healthy() });
        let check = report.check(CODE_INTEGRITY_EVENTS).unwrap();
        assert_eq!(check.status, status, "{}", check.message);
        assert_eq!(check.details["truncated"], true);
        // A warning of this check always holds a blocked count of zero, a failure one above.
        assert_eq!(check.details["blocked"], u64::from(id == EVENT_BLOCKED));
        assert_eq!(check.details["audited"], u64::from(id == EVENT_AUDITED));
        assert!(
            check.message.ends_with(&format!(
                "; the read stopped at its limit of {EVENT_LIMIT} events, and older events \
                 were not read"
            )),
            "{}",
            check.message
        );
    }
}

#[test]
fn a_blocked_windivert_file_fails() {
    let entries = [event(3077, "C:\\x\\WinDivert64.sys"), event(3076, "C:\\x\\windivert.dll")];
    let report = run(&mut Fake { events: events_json(&entries), ..Fake::healthy() });
    let check = report.check(CODE_INTEGRITY_EVENTS).unwrap();
    assert_eq!(check.status, Status::Fail);
    assert_eq!(check.details["blocked"], 1);
    assert_eq!(check.details["audited"], 1);
    assert_eq!(check.details["events"].as_array().unwrap().len(), 2);
    assert!(check.message.contains("blocked"), "{}", check.message);
    assert_eq!(report.verdict, Verdict::Fail);
    assert_eq!(report.verdict.exit_code(), 3);
}

#[test]
fn events_of_other_files_and_other_ids_are_not_windivert_events() {
    let entries = [
        event(3076, "C:\\x\\other.sys"),
        // An ID the query does not ask for is not counted even if it names the file.
        event(3089, "C:\\x\\WinDivert64.sys"),
    ];
    let report = run(&mut Fake { events: events_json(&entries), ..Fake::healthy() });
    let check = report.check(CODE_INTEGRITY_EVENTS).unwrap();
    assert_eq!(check.status, Status::Ok, "{}", check.message);
    assert_eq!(check.details["events"], json!([]));
    assert_eq!(check.details["events_read"], 2);
    // The name is looked for in every data field, not in one of a certain name.
    let odd = json!({ "id": 3077, "time": "t", "data": { "Data3": "x\\windivert64.SYS" } });
    assert!(
        matches!(events(&events_json(&[odd]).unwrap()), Ok(EventsRead::Events(found)) if found[0].names_windivert())
    );
}

#[test]
fn a_log_that_could_not_be_read_never_looks_like_no_events() {
    let no_rights = json!({ "status": "no_rights", "detail": "denied", "events": [] }).to_string();
    let failed = json!({ "status": "error", "detail": "the log is corrupt", "events": [] });
    let cases = [
        (Err(EventLogError::Command(no_answer("powershell.exe", 60))), Status::Error),
        (Ok(String::from("not json")), Status::Error),
        (Ok(String::from("{}")), Status::Error),
        (Ok(json!({ "status": "ok" }).to_string()), Status::Error),
        (Ok(json!({ "status": "ok", "events": [{ "time": "t" }] }).to_string()), Status::Error),
        (Ok(json!({ "status": "ok", "events": [{ "id": 3076 }] }).to_string()), Status::Error),
        (Ok(failed.to_string()), Status::Error),
        // Elevated and still refused: that is not expected.
        (Ok(no_rights.clone()), Status::Error),
    ];
    for (events, status) in cases {
        let report = run(&mut Fake { events: events.clone(), ..Fake::healthy() });
        let check = report.check(CODE_INTEGRITY_EVENTS).unwrap();
        assert_eq!(check.status, status, "{events:?}");
        assert_eq!(check.details["events"], Value::Null, "{events:?}");
        assert_ne!(report.verdict, Verdict::Ok, "{events:?}");
    }
    // Without elevation, a log the process may not read is skipped, with the reason.
    let report = run(&mut Fake { elevated: Ok(false), events: Ok(no_rights), ..Fake::healthy() });
    let check = report.check(CODE_INTEGRITY_EVENTS).unwrap();
    assert_eq!(check.status, Status::Skipped);
    assert!(check.message.contains("Administrator rights"), "{}", check.message);
}

#[test]
fn the_text_and_the_json_form_hold_every_check() {
    let report = run(&mut Fake::healthy());
    let text = report.text();
    for id in CHECK_IDS {
        assert!(text.contains(id), "{text}");
    }
    assert!(text.ends_with("verdict: ok\n"), "{text}");
    let json = serde_json::to_string_pretty(&report).unwrap();
    let back: Report = serde_json::from_str(&json).unwrap();
    assert_eq!(back, report);
}
