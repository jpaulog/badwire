// SPDX-License-Identifier: MIT OR Apache-2.0
//! The checks of `badwire doctor`, as functions over what a [`Host`] reads.
//!
//! Nothing here touches the machine: the real host is in `real.rs`, and the tests of this
//! module use a fake. The order of the checks, and what each status means, is in section 7 of
//! the specification.
//!
//! # The loaded driver is never installed by looking at it
//!
//! `WinDivertOpen` installs and starts the driver when none is loaded. So the check of the
//! loaded driver first reads the state of the service named `WinDivert`, which changes
//! nothing, and opens a handle only when that service runs; without a running service nothing
//! is opened and `WinDivert.dll` is not even loaded. The handle is then opened with
//! `WINDIVERT_FLAG_NO_INSTALL` ([`Host::loaded_version`]), with which `WinDivertOpen` fails
//! instead of installing, so a driver that stops between the look and the open is reported as
//! stopped, with a warning, and nothing is installed.

use std::path::{Path, PathBuf};
use std::time::Duration;

use badwire_divert::windivert::{
    DriverFile, FileDigest, LoadError, VerifyError, WINDIVERT_2_2_2_A, Win32Error,
};
use serde_json::{Map, Value, json};

use crate::error::{
    ArchitectureError, CommandError, ElevationError, EventLogError, FileError, PolicyError,
};
use crate::host::command::OUTPUT_GRACE;
use crate::host::elevation::WHOAMI_TIMEOUT;
use crate::host::event_log::QUERY_TIMEOUT;
use crate::host::service::{
    RUNNING, SC_TIMEOUT, SERVICE_DOES_NOT_EXIST, Tool, WINDIVERT_SERVICE, service_state,
};
use crate::report::{
    ARCHITECTURE, CODE_INTEGRITY_EVENTS, Check, DRIVER_FILES, DRIVER_POLICY, ELEVATION,
    LOADED_DRIVER, Report, Status,
};

/// The version the driver of the pinned release reports: WinDivert 2.2.
pub const EXPECTED_VERSION: (u64, u64) = (2, 2);

/// How long `CiTool.exe -lp -json` may take. It answers in about a second.
pub const CITOOL_TIMEOUT: Duration = Duration::from_secs(60);

/// The longest the programs doctor runs can take together: `whoami.exe`, `sc.exe query`,
/// `CiTool.exe` and the Event Log query, each with the time its output is given after its
/// own limit. Whoever runs doctor with a time limit gives it more than this.
pub const TOOLS_WORST_CASE: Duration = Duration::from_secs(
    WHOAMI_TIMEOUT.as_secs()
        + SC_TIMEOUT.as_secs()
        + CITOOL_TIMEOUT.as_secs()
        + QUERY_TIMEOUT.as_secs()
        + 4 * OUTPUT_GRACE.as_secs(),
);

/// The native architecture badwire runs on, as Windows names it.
pub const SUPPORTED_ARCHITECTURE: &str = "AMD64";

/// The ID of the audit policy of the Windows Driver Policy: listed, enforced and authorized
/// while the device is in evaluation mode.
pub const AUDIT_POLICY_ID: &str = "784c4414-79f4-4c32-a6a5-f0fb42a51d0d";

/// The ID of the enforce policy of the Windows Driver Policy.
pub const ENFORCE_POLICY_ID: &str = "8f9cb695-5d48-48d6-a329-7202b44607e3";

/// The log the Code Integrity events are read from.
pub const CODE_INTEGRITY_LOG: &str = "Microsoft-Windows-CodeIntegrity/Operational";

/// The event that says a file was audited: it would be blocked if the policy enforced.
pub const EVENT_AUDITED: u64 = 3076;

/// The event that says a file was blocked.
pub const EVENT_BLOCKED: u64 = 3077;

/// The most events of the two IDs that are read, the newest first.
pub const EVENT_LIMIT: u32 = 512;

/// What reading the loaded driver's version gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionRead {
    /// `WinDivert.dll` was not loaded: why.
    NotLoaded(LoadError),
    /// The handle did not open. [`Win32Error::SERVICE_DOES_NOT_EXIST`] means that no driver
    /// was loaded any more, and that the open installed none; the service may still be
    /// registered.
    OpenFailed(Win32Error),
    /// The handle opened and was closed again.
    Opened {
        /// `WINDIVERT_PARAM_VERSION_MAJOR`.
        major: Result<u64, Win32Error>,
        /// `WINDIVERT_PARAM_VERSION_MINOR`.
        minor: Result<u64, Win32Error>,
        /// What closing the handle returned.
        close: Result<(), Win32Error>,
    },
}

/// What running `CiTool.exe -lp -json` gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CiTool {
    /// This Windows has no `CiTool.exe` at the path given.
    Missing(String),
    /// It ran.
    Ran {
        /// Its exit code; `None` if something else ended it.
        exit_code: Option<i32>,
        /// What it printed.
        stdout: String,
    },
    /// It could not be run, or did not end in time: why.
    Failed(CommandError),
}

/// Everything doctor reads from the machine. The real one is in `real.rs`.
pub trait Host {
    /// The proof that both WinDivert files passed the verification of `badwire-divert`.
    type Verified;

    /// Whether the process is elevated.
    fn elevated(&mut self) -> Result<bool, ElevationError>;
    /// The machine's native architecture as Windows names it: `AMD64`, `ARM64` or `x86`.
    fn native_architecture(&mut self) -> Result<String, ArchitectureError>;
    /// The folder of the running program, where the product ships the WinDivert files, by
    /// the path the program was started through.
    fn program_folder(&mut self) -> Result<PathBuf, FileError>;
    /// The path the system reports for `folder`: every link, substituted drive and short name
    /// on it replaced by what it leads to. It only reads.
    fn resolved_folder(&mut self, folder: &Path) -> Result<PathBuf, FileError>;
    /// The length and SHA-256 of the file at `path`.
    fn digest(&mut self, path: &Path) -> Result<FileDigest, FileError>;
    /// What `WinVerifyTrust` says of the file at `path`.
    fn authenticode(&mut self, path: &Path) -> Result<(), Win32Error>;
    /// The verification of `badwire-divert` with its default pins. It only reads the files.
    fn verify(&mut self, folder: &Path) -> Result<Self::Verified, VerifyError>;
    /// The pinned release the verified files are.
    fn release(&self, verified: &Self::Verified) -> Option<&'static str>;
    /// `sc.exe query WinDivert`, which only reads.
    fn service(&mut self) -> Result<Tool, CommandError>;
    /// Loads the verified `WinDivert.dll`, opens a handle on the NETWORK layer with the filter
    /// `false` and the flags SNIFF and NO_INSTALL, reads both version parameters and closes
    /// the handle. With NO_INSTALL the open fails when no driver is loaded; it never installs
    /// one. [`run`] calls this only after [`Host::service`] said that the service runs.
    fn loaded_version(&mut self, verified: &Self::Verified) -> VersionRead;
    /// Runs `CiTool.exe -lp -json` from `System32`, which lists the policies and needs
    /// elevation. [`run`] calls it only when the process is elevated.
    fn citool(&mut self) -> CiTool;
    /// The newest [`EVENT_LIMIT`] events 3076 and 3077 of [`CODE_INTEGRITY_LOG`], as the JSON
    /// document [`events`] reads.
    fn code_integrity_events(&mut self) -> Result<String, EventLogError>;
}

/// Runs every check on `host` and returns the document.
///
/// When the architecture check fails, doctor stops there: the checks after it are reported
/// as skipped and read nothing.
pub fn run<H: Host>(host: &mut H) -> Report {
    let (elevation, elevated) = elevation(host);
    let architecture = architecture(host);
    let mut checks = vec![elevation, architecture];
    if checks[1].status == Status::Fail {
        let why = "not run: doctor stopped at the architecture check";
        for id in [DRIVER_FILES, LOADED_DRIVER, DRIVER_POLICY, CODE_INTEGRITY_EVENTS] {
            checks.push(Check::new(id, Status::Skipped, why, json!({})));
        }
        return Report::new(checks);
    }
    let (files, verified) = driver_files(host);
    checks.push(files);
    checks.push(loaded_driver(host, elevated, verified.as_ref()));
    checks.push(driver_policy(host, elevated));
    checks.push(code_integrity_events(host, elevated));
    Report::new(checks)
}

/// A Win32 error as the details hold it.
fn error_info(error: Win32Error) -> Value {
    json!({
        "code": error.code(),
        "hex": error.hex(),
        "name": error.name(),
        "text": error.system_message(),
    })
}

/// Whether the process is elevated, and the fact for the checks that depend on it.
fn elevation<H: Host>(host: &mut H) -> (Check, Option<bool>) {
    match host.elevated() {
        Ok(true) => (
            Check::new(
                ELEVATION,
                Status::Ok,
                "the process runs elevated",
                json!({ "elevated": true }),
            ),
            Some(true),
        ),
        // Section 7: "not elevated" is an environment error, exit code 3. Doctor goes on and
        // reports what it can read without elevation.
        Ok(false) => (
            Check::new(
                ELEVATION,
                Status::Fail,
                "the process does not run elevated: the checks that need Administrator rights \
                 are skipped, and badwire needs them to install its service or to run with \
                 --standalone",
                json!({ "elevated": false }),
            ),
            Some(false),
        ),
        Err(problem) => (
            Check::new(
                ELEVATION,
                Status::Error,
                format!("whether the process runs elevated could not be read: {problem}"),
                json!({ "elevated": null, "problem": problem.to_string() }),
            ),
            None,
        ),
    }
}

/// The machine's native architecture. Anything but x64 fails, and doctor stops.
fn architecture<H: Host>(host: &mut H) -> Check {
    let native = match host.native_architecture() {
        Ok(native) => native,
        Err(problem) => {
            return Check::new(
                ARCHITECTURE,
                Status::Error,
                format!("the machine's native architecture could not be read: {problem}"),
                json!({
                    "native": null,
                    "supported": SUPPORTED_ARCHITECTURE,
                    "problem": problem.to_string(),
                }),
            );
        }
    };
    let details = json!({ "native": native, "supported": SUPPORTED_ARCHITECTURE });
    if native.eq_ignore_ascii_case(SUPPORTED_ARCHITECTURE) {
        return Check::new(ARCHITECTURE, Status::Ok, "this is x64 Windows", details);
    }
    let message = if native.eq_ignore_ascii_case("ARM64") {
        String::from(
            "this is ARM64 Windows: x64 kernel drivers cannot load here, so the WinDivert \
             driver cannot load and badwire cannot run on this machine",
        )
    } else {
        format!(
            "this machine's native architecture is {native}: badwire and its WinDivert driver \
             need x64 Windows"
        )
    };
    Check::new(ARCHITECTURE, Status::Fail, message, details)
}

/// The two WinDivert files beside the program: what they are, and whether they pass the
/// verification that comes before any load.
fn driver_files<H: Host>(host: &mut H) -> (Check, Option<H::Verified>) {
    let launched = match host.program_folder() {
        Ok(folder) => folder,
        Err(problem) => {
            let check = Check::new(
                DRIVER_FILES,
                Status::Error,
                format!("the folder of the program could not be found: {problem}"),
                json!({ "folder": null, "verified": false, "problem": problem.to_string() }),
            );
            return (check, None);
        }
    };
    // The program may have been started through a link, a substituted drive or a short name.
    // The verification refuses such a path, and doctor has no flag to name another: so the
    // folder that is read, verified and loaded from is the one the system resolves it to.
    let folder = match host.resolved_folder(&launched) {
        Ok(folder) => folder,
        Err(problem) => {
            let check = Check::new(
                DRIVER_FILES,
                Status::Error,
                format!("the real path of the program's folder could not be found: {problem}"),
                json!({
                    "folder": null,
                    "launch_folder": launched.display().to_string(),
                    "verified": false,
                    "problem": problem.to_string(),
                }),
            );
            return (check, None);
        }
    };
    // The path the program was started through, when it is not the folder's real one.
    let launch_folder =
        (folder.as_os_str() != launched.as_os_str()).then(|| launched.display().to_string());
    let mut files = Vec::new();
    for file in DriverFile::ALL {
        let path = folder.join(file.file_name());
        let pinned = match file {
            DriverFile::Dll => WINDIVERT_2_2_2_A.dll,
            DriverFile::Sys => WINDIVERT_2_2_2_A.sys,
        };
        let digest = host.digest(&path);
        // A file that cannot be read has no signature status worth recording.
        let trust = digest.as_ref().ok().map(|_| host.authenticode(&path));
        files.push(json!({
            "file": file.file_name(),
            "path": path.display().to_string(),
            "length": digest.as_ref().ok().map(|digest| digest.len),
            "sha256": digest.as_ref().ok().map(|digest| digest.sha256.to_string()),
            "pinned_sha256": pinned.to_string(),
            "pin_matches": digest.as_ref().ok().map(|digest| digest.sha256 == pinned),
            "read_problem": digest.as_ref().err().map(ToString::to_string),
            "signature_valid": trust.map(|trust| trust.is_ok()),
            "signature_status": trust.and_then(Result::err).map(error_info),
        }));
    }
    let verified = host.verify(&folder);
    let shown = folder.display().to_string();
    match verified {
        Ok(verified) => {
            let release = host.release(&verified);
            let library_on_its_pin = files[0]["signature_valid"] == json!(false);
            let library = if library_on_its_pin {
                "; WinDivert.dll passes on its SHA-256 pin, and WinVerifyTrust did not find a \
                 valid signature in it, as for the official library"
            } else {
                ""
            };
            let started = launch_folder.as_ref().map_or_else(String::new, |launched| {
                format!("; the program was started through {launched}, which leads to that folder")
            });
            let message = format!(
                "WinDivert.dll and WinDivert64.sys in {shown} are the pinned files of {}, and \
                 the driver file's Authenticode signature is valid{library}{started}",
                release.unwrap_or("a release")
            );
            let details = json!({
                "folder": shown,
                "launch_folder": launch_folder,
                "verified": true,
                "release": release,
                "failed_check": null,
                "failed_file": null,
                "files": files,
            });
            (Check::new(DRIVER_FILES, Status::Ok, message, details), Some(verified))
        }
        Err(error) => {
            let details = json!({
                "folder": shown,
                "launch_folder": launch_folder,
                "verified": false,
                "release": null,
                "failed_check": error.check().to_string(),
                "failed_file": error.file().map(DriverFile::file_name),
                "files": files,
            });
            // The folder is already the one the system resolved, and doctor takes no flag
            // that names another: a path that is still refused as redirected has no other
            // spelling to give, so the remedy is where the program is installed.
            let remedy = "badwire does not load WinDivert through such a path: install badwire \
                          in a folder that no link, mounted volume or substituted drive leads to";
            let why = match &error {
                VerifyError::Redirected { path, resolved, .. } => format!(
                    "the system resolves {} to {}, although {shown} is the path it reported \
                     for the program's folder a moment before; {remedy}",
                    path.display(),
                    resolved.display()
                ),
                VerifyError::LinkOnPath { folder: link, .. } => format!(
                    "the program's folder is {shown} by its real path, and the folder {} on \
                     its path is a junction, a symbolic link, a mounted volume or another \
                     reparse point; {remedy}",
                    link.display()
                ),
                other => other.to_string(),
            };
            let message = format!(
                "the WinDivert files beside the program did not pass the verification, so \
                 WinDivert.dll is not loaded: {why}"
            );
            (Check::new(DRIVER_FILES, Status::Fail, message, details), None)
        }
    }
}

/// The WinDivert driver that is loaded, if one is. See the module's documentation for why
/// this cannot install one.
fn loaded_driver<H: Host>(
    host: &mut H,
    elevated: Option<bool>,
    verified: Option<&H::Verified>,
) -> Check {
    let expected = format!("{}.{}", EXPECTED_VERSION.0, EXPECTED_VERSION.1);
    let queried = host.service();
    let state = queried.as_ref().ok().and_then(|tool| service_state(&tool.output));
    let service = json!({
        "name": WINDIVERT_SERVICE,
        "query": format!("sc.exe query {WINDIVERT_SERVICE}"),
        "exit_code": queried.as_ref().ok().and_then(|tool| tool.exit_code),
        "state_code": state.map(|(code, _)| code),
        "state": state.map(|(_, name)| name),
        "problem": queried.as_ref().err().map(ToString::to_string),
    });
    let details = |state: &str, opened: bool, more: Value| {
        let mut details = json!({
            "service": service,
            "state": state,
            "opened": opened,
            "open_flags": "SNIFF | NO_INSTALL",
            "expected_version": expected,
            "version": null,
        });
        if let (Some(details), Value::Object(more)) = (details.as_object_mut(), more) {
            details.extend(more);
        }
        details
    };
    let exit_code = queried.as_ref().ok().and_then(|tool| tool.exit_code);
    let running = match (exit_code, state) {
        (Some(SERVICE_DOES_NOT_EXIST), _) => {
            return Check::new(
                LOADED_DRIVER,
                Status::Ok,
                format!(
                    "no WinDivert driver is loaded: no service named {WINDIVERT_SERVICE} \
                     exists; nothing was opened"
                ),
                details("not_installed", false, json!({})),
            );
        }
        (Some(0), Some((RUNNING, _))) => true,
        (Some(0), Some((_, name))) => {
            return Check::new(
                LOADED_DRIVER,
                Status::Warning,
                format!(
                    "a service named {WINDIVERT_SERVICE} is registered and is {name}, not \
                     running: it is left over from a failed start or belongs to another tool, \
                     and WinDivertOpen would start it whatever file it points at; nothing was \
                     opened"
                ),
                details("not_running", false, json!({})),
            );
        }
        _ => false,
    };
    if !running {
        let why = match &queried {
            Err(problem) => problem.to_string(),
            Ok(tool) => format!(
                "sc.exe query exited with {} and named no state",
                tool.exit_code
                    .map_or_else(|| String::from("no exit code"), |code| code.to_string())
            ),
        };
        return Check::new(
            LOADED_DRIVER,
            Status::Error,
            format!(
                "whether a WinDivert driver is loaded could not be read ({why}); nothing was \
                 opened"
            ),
            details("unknown", false, json!({})),
        );
    }
    // The service runs. Its version is read only by an elevated process, through a verified
    // library, and with a flag that keeps WinDivertOpen from installing anything.
    if elevated != Some(true) {
        return Check::new(
            LOADED_DRIVER,
            Status::Skipped,
            "a WinDivert driver is loaded; its version was not read, which needs Administrator \
             rights",
            details("running", false, json!({})),
        );
    }
    let Some(verified) = verified else {
        return Check::new(
            LOADED_DRIVER,
            Status::Skipped,
            "a WinDivert driver is loaded; its version was not read, because WinDivert.dll is \
             loaded only when the driver files check passes",
            details("running", false, json!({})),
        );
    };
    match host.loaded_version(verified) {
        VersionRead::NotLoaded(problem) => Check::new(
            LOADED_DRIVER,
            Status::Error,
            format!(
                "a WinDivert driver is loaded; its version was not read, because WinDivert.dll \
                 could not be loaded: {problem}"
            ),
            details("running", false, json!({ "load_problem": problem.to_string() })),
        ),
        // The refused open says that no driver is loaded now. It does not say that the
        // service is gone too: a driver that stopped can leave it registered. So this is
        // neither the state "not_installed" nor `ok`.
        VersionRead::OpenFailed(error) if error == Win32Error::SERVICE_DOES_NOT_EXIST => {
            Check::new(
                LOADED_DRIVER,
                Status::Warning,
                format!(
                    "the service {WINDIVERT_SERVICE} ran when it was queried, and no driver was \
                     loaded any more when the handle was opened; the open was refused \
                     (NO_INSTALL) and nothing was installed. The service may still be \
                     registered: run doctor again"
                ),
                details("stopped_before_open", false, json!({ "open_error": error_info(error) })),
            )
        }
        VersionRead::OpenFailed(error) if error == Win32Error::DRIVER_FAILED_PRIOR_UNLOAD => {
            Check::new(
                LOADED_DRIVER,
                Status::Warning,
                format!(
                    "a WinDivert driver is loaded that WinDivert {expected} cannot use, so its \
                     version could not be read (WinDivertOpen: {error}): another tool loaded a \
                     different driver, older than 2.0 or not WinDivert's"
                ),
                details(
                    "running",
                    false,
                    json!({ "incompatible": true, "open_error": error_info(error) }),
                ),
            )
        }
        VersionRead::OpenFailed(error) => Check::new(
            LOADED_DRIVER,
            Status::Error,
            format!(
                "a WinDivert driver is loaded, and a handle on it could not be opened to read \
                 its version: {}",
                error.describe()
            ),
            details("running", false, json!({ "open_error": error_info(error) })),
        ),
        VersionRead::Opened { major, minor, close } => {
            let version = json!({
                "major": major.as_ref().ok(),
                "minor": minor.as_ref().ok(),
                "major_error": major.err().map(error_info),
                "minor_error": minor.err().map(error_info),
            });
            let more = json!({
                "version": version,
                "closed": close.is_ok(),
                "close_error": close.err().map(error_info),
            });
            let details = details("running", true, more);
            match (major, minor, close) {
                (_, _, Err(error)) => Check::new(
                    LOADED_DRIVER,
                    Status::Error,
                    format!(
                        "the handle that read the loaded driver's version could not be closed: \
                         {}",
                        error.describe()
                    ),
                    details,
                ),
                (Ok(major), Ok(minor), Ok(())) if (major, minor) == EXPECTED_VERSION => Check::new(
                    LOADED_DRIVER,
                    Status::Ok,
                    format!("the loaded WinDivert driver reports version {major}.{minor}"),
                    details,
                ),
                (Ok(major), Ok(minor), Ok(())) => Check::new(
                    LOADED_DRIVER,
                    Status::Warning,
                    format!(
                        "the loaded WinDivert driver reports version {major}.{minor}, and the \
                         files beside the program are WinDivert {expected}: another tool loaded \
                         a different driver"
                    ),
                    details,
                ),
                (major, minor, Ok(())) => {
                    let error = major.err().or(minor.err());
                    Check::new(
                        LOADED_DRIVER,
                        Status::Error,
                        format!(
                            "a WinDivert driver is loaded, and its version could not be read: {}",
                            error.map_or_else(|| String::from("unknown"), Win32Error::describe)
                        ),
                        details,
                    )
                }
            }
        }
    }
}

/// The mode of the Windows Driver Policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyMode {
    /// The enforce policy is in force: only drivers the policy allows load.
    Enforcement,
    /// The audit policy is in force: affected drivers load and are logged.
    Evaluation,
    /// Neither policy is in force: not listed, or listed and not both enforced and authorized.
    None,
    /// A policy is listed with a value that is neither true nor false.
    Unknown,
}

impl PolicyMode {
    /// The mode as the document spells it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Enforcement => "enforcement",
            Self::Evaluation => "evaluation",
            Self::None => "none",
            Self::Unknown => "unknown",
        }
    }
}

/// One of the two policies as `CiTool.exe` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyState {
    /// The policy's ID, in braces and upper case, as Microsoft writes it.
    pub id: String,
    /// The policy is in the list.
    pub listed: bool,
    /// Its `IsEnforced`; `None` if it is not listed or the value is neither true nor false.
    pub enforced: Option<bool>,
    /// Its `IsAuthorized`, likewise.
    pub authorized: Option<bool>,
    /// The name `CiTool.exe` gives it. The mode never depends on it.
    pub friendly_name: Option<String>,
}

impl PolicyState {
    /// Whether the policy is in force: `Some(false)` when it is not listed, `None` when a
    /// value could not be read.
    fn in_force(&self) -> Option<bool> {
        if !self.listed {
            return Some(false);
        }
        Some(self.enforced? && self.authorized?)
    }

    fn details(&self) -> Value {
        json!({
            "id": self.id,
            "listed": self.listed,
            "enforced": self.enforced,
            "authorized": self.authorized,
            "friendly_name": self.friendly_name,
        })
    }
}

/// What the list of policies says of the Windows Driver Policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRead {
    /// The mode.
    pub mode: PolicyMode,
    /// The audit policy, [`AUDIT_POLICY_ID`].
    pub audit: PolicyState,
    /// The enforce policy, [`ENFORCE_POLICY_ID`].
    pub enforce: PolicyState,
    /// How many policies the list holds.
    pub listed: usize,
}

/// A policy ID without braces, in lower case.
fn plain_id(id: &str) -> String {
    id.trim().trim_matches(|c| c == '{' || c == '}').to_ascii_lowercase()
}

/// A flag that `CiTool.exe` prints as a JSON boolean, or as the text `true` or `false`.
fn flag(value: Option<&Value>) -> Option<bool> {
    match value? {
        Value::Bool(flag) => Some(*flag),
        Value::String(text) if text.eq_ignore_ascii_case("true") => Some(true),
        Value::String(text) if text.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

/// Reads the output of `CiTool.exe -lp -json`: `{"Policies": [{"PolicyID": ..., "IsEnforced":
/// ..., "IsAuthorized": ...}, ...]}`.
///
/// The two policies are found by their IDs, compared without braces and case, never by their
/// names: `CiTool.exe` calls another policy, the vulnerable driver blocklist, "Microsoft
/// Windows Driver Policy". The mode follows Microsoft's own check: the enforce policy enforced
/// and authorized is enforcement; otherwise the audit policy enforced and authorized is
/// evaluation; otherwise neither is in force. Output of another shape is an error, never
/// "neither".
pub fn policy_mode(stdout: &str) -> Result<PolicyRead, PolicyError> {
    let text = stdout.trim_start_matches('\u{feff}').trim();
    let document: Value =
        serde_json::from_str(text).map_err(|error| PolicyError::NotJson(error.to_string()))?;
    let policies =
        document.get("Policies").and_then(Value::as_array).ok_or(PolicyError::NoPolicies)?;
    let id_of = |policy: &Value| policy.get("PolicyID").and_then(Value::as_str).map(plain_id);
    if !policies.iter().any(|policy| id_of(policy).is_some()) {
        return Err(PolicyError::NoPolicyId);
    }
    let state = |id: &str| {
        let found = policies.iter().find(|policy| id_of(policy).as_deref() == Some(id));
        PolicyState {
            id: format!("{{{}}}", id.to_ascii_uppercase()),
            listed: found.is_some(),
            enforced: found.and_then(|policy| flag(policy.get("IsEnforced"))),
            authorized: found.and_then(|policy| flag(policy.get("IsAuthorized"))),
            friendly_name: found
                .and_then(|policy| policy.get("FriendlyName"))
                .and_then(Value::as_str)
                .map(str::to_owned),
        }
    };
    let audit = state(AUDIT_POLICY_ID);
    let enforce = state(ENFORCE_POLICY_ID);
    let mode = match (enforce.in_force(), audit.in_force()) {
        (Some(true), _) => PolicyMode::Enforcement,
        (None, _) => PolicyMode::Unknown,
        (Some(false), Some(true)) => PolicyMode::Evaluation,
        (Some(false), None) => PolicyMode::Unknown,
        (Some(false), Some(false)) => PolicyMode::None,
    };
    Ok(PolicyRead { mode, audit, enforce, listed: policies.len() })
}

/// The mode of the Windows Driver Policy, from `CiTool.exe -lp -json`.
fn driver_policy<H: Host>(host: &mut H, elevated: Option<bool>) -> Check {
    let command = "CiTool.exe -lp -json";
    let unread = |more: Value| {
        let mut details = json!({ "mode": null, "command": command });
        if let (Some(details), Value::Object(more)) = (details.as_object_mut(), more) {
            details.extend(more);
        }
        details
    };
    match elevated {
        Some(true) => {}
        Some(false) => {
            return Check::new(
                DRIVER_POLICY,
                Status::Skipped,
                "the Windows Driver Policy mode was not read: CiTool.exe lists the policies \
                 only for an elevated process",
                unread(json!({})),
            );
        }
        None => {
            return Check::new(
                DRIVER_POLICY,
                Status::Skipped,
                "the Windows Driver Policy mode was not read: CiTool.exe needs an elevated \
                 process, and whether this one is elevated could not be read",
                unread(json!({})),
            );
        }
    }
    let (exit_code, stdout) = match host.citool() {
        CiTool::Missing(path) => {
            return Check::new(
                DRIVER_POLICY,
                Status::Skipped,
                format!(
                    "the Windows Driver Policy mode was not read: this Windows has no {path}, \
                     which Microsoft ships from Windows 11 22H2 and Windows Server 2025"
                ),
                unread(json!({ "citool": path, "citool_present": false })),
            );
        }
        CiTool::Failed(problem) => {
            return Check::new(
                DRIVER_POLICY,
                Status::Error,
                format!("the Windows Driver Policy mode could not be read: {problem}"),
                unread(json!({ "problem": problem.to_string() })),
            );
        }
        CiTool::Ran { exit_code, stdout } => (exit_code, stdout),
    };
    if exit_code != Some(0) {
        let code = exit_code.map_or_else(|| String::from("no exit code"), |code| code.to_string());
        return Check::new(
            DRIVER_POLICY,
            Status::Error,
            format!(
                "the Windows Driver Policy mode could not be read: {command} exited with {code}"
            ),
            unread(json!({ "exit_code": exit_code })),
        );
    }
    let read = match policy_mode(&stdout) {
        Ok(read) => read,
        Err(problem) => {
            return Check::new(
                DRIVER_POLICY,
                Status::Error,
                format!("the Windows Driver Policy mode could not be read: {problem}"),
                unread(json!({ "exit_code": exit_code, "problem": problem.to_string() })),
            );
        }
    };
    let details = json!({
        "mode": read.mode.name(),
        "command": command,
        "exit_code": exit_code,
        "policies_listed": read.listed,
        "audit_policy": read.audit.details(),
        "enforce_policy": read.enforce.details(),
    });
    let (status, message) = match read.mode {
        PolicyMode::Enforcement => (
            Status::Ok,
            "the Windows Driver Policy is in enforcement mode: only drivers signed through the \
             Windows Hardware Compatibility Program, or on Microsoft's allow list, load",
        ),
        PolicyMode::Evaluation => (
            Status::Ok,
            "the Windows Driver Policy is in evaluation mode: affected drivers still load and \
             are logged, and the device switches to enforcement later",
        ),
        PolicyMode::None => (
            Status::Ok,
            "the Windows Driver Policy is not in force: neither its audit policy nor its \
             enforce policy is listed as enforced and authorized",
        ),
        PolicyMode::Unknown => (
            Status::Error,
            "the Windows Driver Policy mode could not be read: a policy is listed with an \
             IsEnforced or IsAuthorized value that is neither true nor false",
        ),
    };
    Check::new(DRIVER_POLICY, status, message, details)
}

/// One event 3076 or 3077 as it was read from the log.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// The event ID.
    pub id: u64,
    /// When it was logged, ISO 8601, UTC.
    pub time: String,
    /// Its record number in the log.
    pub record_id: Option<u64>,
    /// Its data fields by name, such as `File Name`.
    pub data: Map<String, Value>,
}

impl Event {
    /// Whether one of the event's data fields names WinDivert, in any letter case. The
    /// localised message is not looked at.
    pub fn names_windivert(&self) -> bool {
        self.data.values().any(|value| {
            let text = value.as_str().map_or_else(|| value.to_string(), str::to_owned);
            text.to_ascii_lowercase().contains("windivert")
        })
    }
}

/// What the read of the log gave.
#[derive(Debug, Clone, PartialEq)]
pub enum EventsRead {
    /// The events 3076 and 3077 that were read, the newest first.
    Events(Vec<Event>),
    /// The process may not read the log: why.
    NoRights(String),
    /// The log could not be read: why.
    Failed(String),
}

/// Reads the document of [`Host::code_integrity_events`]: `{"status": "ok" | "no_rights" |
/// "error", "detail": ..., "events": [{"id": ..., "time": ..., "record_id": ..., "data":
/// {...}}]}`. A document of another shape is an error, never an empty list.
pub fn events(text: &str) -> Result<EventsRead, EventLogError> {
    let text = text.trim_start_matches('\u{feff}').trim();
    let document: Value =
        serde_json::from_str(text).map_err(|error| EventLogError::NotJson(error.to_string()))?;
    let detail =
        || document.get("detail").and_then(Value::as_str).unwrap_or("no reason given").to_owned();
    match document.get("status").and_then(Value::as_str) {
        Some("ok") => {}
        Some("no_rights") => return Ok(EventsRead::NoRights(detail())),
        Some(_) => return Ok(EventsRead::Failed(detail())),
        None => return Err(EventLogError::NoStatus),
    }
    let listed = document.get("events").and_then(Value::as_array).ok_or(EventLogError::NoEvents)?;
    let mut found = Vec::new();
    for entry in listed {
        let id = entry.get("id").and_then(Value::as_u64).ok_or(EventLogError::EventId)?;
        let time =
            entry.get("time").and_then(Value::as_str).ok_or(EventLogError::EventTime)?.to_owned();
        let data = match entry.get("data") {
            Some(Value::Object(data)) => data.clone(),
            Some(Value::Null) | None => Map::new(),
            Some(_) => return Err(EventLogError::EventData),
        };
        let record_id = entry.get("record_id").and_then(Value::as_u64);
        found.push(Event { id, time, record_id, data });
    }
    Ok(EventsRead::Events(found))
}

/// The Code Integrity events 3076 (audited) and 3077 (blocked) whose data names WinDivert.
fn code_integrity_events<H: Host>(host: &mut H, elevated: Option<bool>) -> Check {
    let window = format!(
        "the newest {EVENT_LIMIT} events with these IDs that the log still holds, whenever \
         they were logged"
    );
    let unread = |more: Value| {
        let mut details = json!({
            "log": CODE_INTEGRITY_LOG,
            "event_ids": [EVENT_AUDITED, EVENT_BLOCKED],
            "window": window,
            "events": null,
        });
        if let (Some(details), Value::Object(more)) = (details.as_object_mut(), more) {
            details.extend(more);
        }
        details
    };
    // A query that could not be run, and an answer that is not its document, are a log that
    // could not be read.
    let read = match host.code_integrity_events().and_then(|text| events(&text)) {
        Ok(read) => read,
        Err(why) => EventsRead::Failed(why.to_string()),
    };
    let found = match read {
        EventsRead::Events(found) => found,
        // Without elevation a log that may not be read is what is expected; with it, it is not.
        EventsRead::NoRights(why) if elevated != Some(true) => {
            return Check::new(
                CODE_INTEGRITY_EVENTS,
                Status::Skipped,
                format!(
                    "the Code Integrity events were not read: the process may not read \
                     {CODE_INTEGRITY_LOG} without Administrator rights ({why})"
                ),
                unread(json!({ "problem": why })),
            );
        }
        EventsRead::NoRights(why) | EventsRead::Failed(why) => {
            return Check::new(
                CODE_INTEGRITY_EVENTS,
                Status::Error,
                format!(
                    "the Code Integrity events could not be read from {CODE_INTEGRITY_LOG}: {why}"
                ),
                unread(json!({ "problem": why })),
            );
        }
    };
    let read_count = found.len();
    let truncated = u32::try_from(read_count).is_ok_and(|count| count >= EVENT_LIMIT);
    let naming: Vec<&Event> = found
        .iter()
        .filter(|event| [EVENT_AUDITED, EVENT_BLOCKED].contains(&event.id))
        .filter(|event| event.names_windivert())
        .collect();
    let audited = naming.iter().filter(|event| event.id == EVENT_AUDITED).count();
    let blocked = naming.iter().filter(|event| event.id == EVENT_BLOCKED).count();
    let listed: Vec<Value> = naming
        .iter()
        .map(|event| {
            json!({
                "id": event.id,
                "meaning": if event.id == EVENT_BLOCKED {
                    "blocked"
                } else {
                    "audited: it would be blocked if the policy enforced"
                },
                "time": event.time,
                "record_id": event.record_id,
                "data": event.data,
            })
        })
        .collect();
    let details = json!({
        "log": CODE_INTEGRITY_LOG,
        "event_ids": [EVENT_AUDITED, EVENT_BLOCKED],
        "window": window,
        "events_read": read_count,
        "limit": EVENT_LIMIT,
        "truncated": truncated,
        "oldest_read": found.last().map(|event| event.time.clone()),
        "audited": audited,
        "blocked": blocked,
        "events": listed,
    });
    // The query selects the two IDs before the limit applies, so the limit counts only such
    // events. A read that reached it did not see the older ones.
    let older = if truncated {
        format!(
            "; the read stopped at its limit of {EVENT_LIMIT} events, and older events were not \
             read"
        )
    } else {
        String::new()
    };
    let (status, message) = if blocked > 0 {
        (
            Status::Fail,
            format!(
                "Code Integrity blocked a file that names WinDivert: {blocked} event(s) \
                 {EVENT_BLOCKED} and {audited} event(s) {EVENT_AUDITED} in {CODE_INTEGRITY_LOG}, \
                 the newest at {}{older}",
                naming.first().map_or("?", |event| event.time.as_str())
            ),
        )
    } else if audited > 0 {
        (
            Status::Warning,
            format!(
                "Code Integrity audited a file that names WinDivert: {audited} event(s) \
                 {EVENT_AUDITED} in {CODE_INTEGRITY_LOG}, the newest at {}; the file loaded, \
                 and would be blocked once the policy that logged it enforces{older}",
                naming.first().map_or("?", |event| event.time.as_str())
            ),
        )
    } else if truncated {
        // Nothing found is not shown for the part of the log that was not read: an older
        // event, a blocked load included, may name WinDivert.
        (
            Status::Warning,
            format!(
                "no Code Integrity event {EVENT_AUDITED} or {EVENT_BLOCKED} among the newest \
                 {EVENT_LIMIT} in {CODE_INTEGRITY_LOG} names WinDivert, but the read stopped at \
                 its limit of {EVENT_LIMIT} events: older events were not read, and one of them \
                 may name WinDivert"
            ),
        )
    } else {
        (
            Status::Ok,
            format!(
                "no Code Integrity event {EVENT_AUDITED} or {EVENT_BLOCKED} names WinDivert \
                 ({read_count} such event(s) read from {CODE_INTEGRITY_LOG})"
            ),
        )
    };
    Check::new(CODE_INTEGRITY_EVENTS, status, message, details)
}

#[cfg(test)]
mod tests;
