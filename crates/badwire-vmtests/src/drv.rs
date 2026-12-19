// SPDX-License-Identifier: MIT OR Apache-2.0
//! T-DRV-1: the WinDivert driver loads, reports its version, and is removed again.
//!
//! The test loads a kernel driver, so its function takes the proof that it runs inside the test
//! VM ([`InTestVm`]); see [`crate::dispatch`]. Its steps, each written to
//! `T-DRV-1/evidence.json` as soon as it is done:
//!
//! 1. **Before.** The test must have been given the path of `badwire.exe` as an absolute path
//!    on a drive, which is judged from its text on every system; without
//!    it the test ends there, and the service is not looked at. Then the state of a service
//!    named `WinDivert`, from `sc.exe query` and from its registry key. It must not exist. If
//!    it does, or if that cannot be told, nothing is loaded and nothing is removed: the
//!    service is not the test's.
//! 2. **Verification.** The length, SHA-256 and `WinVerifyTrust` result of `WinDivert.dll` and
//!    `WinDivert64.sys`, then the verification of `badwire-divert` (folder, pins,
//!    Authenticode). Unless it passes, nothing is loaded. The driver file needs a valid
//!    signature; the official library carries none and passes on its pin, and the evidence
//!    records what `WinVerifyTrust` said of it. The signer of both files is recorded from
//!    `Get-AuthenticodeSignature`, as evidence only, before the verification: nothing slow
//!    sits between the verification and the load.
//! 3. **Open.** The library is loaded. First the open that must be refused: the same call as
//!    the one below with `WINDIVERT_FLAG_NO_INSTALL` added, which is how `badwire doctor`
//!    opens. No driver is loaded, so it must fail with 1060 (`ERROR_SERVICE_DOES_NOT_EXIST`),
//!    and right after it `sc.exe query` must still exit with 1060 and the registry key must
//!    still be absent. Anything else ends the steps there, and step 5 removes what was left.
//!    Then a handle is opened on the NETWORK layer with the filter `false`, priority 0 and the
//!    SNIFF flag, which diverts nothing. A failure is recorded with its Win32 code and text;
//!    1275 (`ERROR_DRIVER_BLOCKED`) is what Code Integrity gives.
//! 4. **Version, doctor and close.** `WINDIVERT_PARAM_VERSION_MAJOR` and `MINOR`; then
//!    `badwire doctor --json` runs while the handle is still open, its output is saved as
//!    `T-DRV-1/doctor-during.json` and judged ([`crate::doctor`]): it must be clean and report
//!    the running driver as version 2.2; then the handle is closed.
//! 5. **Afterwards.** The driver service is stopped and removed with `sc.exe` (`query`, `stop`,
//!    `delete`), never by opening WinDivert again, which would install it again. A start that
//!    failed leaves the service registered, so it is removed then too. Every state seen is
//!    recorded. The service, and after it its registry key, are looked at every 500 ms until
//!    they are gone or 30 s have passed on the clock.
//!
//! The test passes only if the files are the pinned ones and the driver file's signature is
//! valid, the open with `WINDIVERT_FLAG_NO_INSTALL` was refused with 1060 and left no service,
//! the handle opened, both version numbers were read, doctor was clean while the handle
//! was open, the handle closed, and the service is gone afterwards. The catalog's criterion
//! also asks that `badwire doctor` is clean before and after: the harness runs doctor before
//! and after `badwire-vmtests` and adds what it finds to this test's verdict, since a test
//! that hangs or dies could not report on itself.
//!
//! The steps are a function over the [`Machine`] trait, which the tests of this module drive
//! with a fake. The implementation that touches Windows is compiled only into the Windows
//! library outside `cfg(test)`, so the library's own tests, the only code that can make an
//! [`InTestVm`] without being in the test VM, hold no path to the driver. Whatever else links
//! the library (the `badwire-vmtests` binary and its tests, `xtask` and its tests) can reach
//! that code only through [`t_drv_1`], with an [`InTestVm`] that only
//! [`crate::guest::test_vm`] gives it.
//!
//! # Variant runs
//!
//! With `--variant` the same steps load one of the official WinDivert releases that badwire
//! does not ship, so that each can be tried once in the test VM (specification, section 12,
//! Variant runs). Three things differ, and nothing else:
//!
//! - The verification of step 2 runs with [`KNOWN_RELEASES`] as its pins, not with the default
//!   pins: the two files must be the files of one of the five official 2.2.x x64 releases, and
//!   the evidence names which (`verification.release`).
//! - No `badwire doctor` report is taken, and `--badwire` is not asked for: doctor checks the
//!   files of the release badwire ships, and would fail on any other. The evidence says so in
//!   `doctor_note`, and `doctor` stays `null`. So the test judges the driver's version itself:
//!   one that is not 2.2 fails it.
//! - The evidence holds `variant: true`, and the test's message starts with `variant run of`
//!   and the release's name, so that nobody reads the result as that of the release badwire
//!   ships. A variant run is not a result of the catalog's criterion for T-DRV-1.
//!
//! # T-DRV-2
//!
//! A round of T-DRV-2 ([`crate::drv2`]) runs the same steps for the one release that
//! `--release` names, under the ID `T-DRV-2` and into `T-DRV-2/evidence.json`
//! ([`Mode::Enforcement`]). As in a variant run, no doctor report is taken, `--badwire` is not
//! asked for, and a version other than 2.2 fails the round itself. Two things more:
//!
//! - **The gate.** Right after the signers and before the verification, the mode of the
//!   Windows Driver Policy is read from `CiTool.exe -lp -json` (`enforcement` in the evidence).
//!   Unless it is `enforcement`, the round is an error that says it was not run under
//!   enforcement, and nothing is verified, loaded or opened; step 5 still looks at the service
//!   and finds none. A mode that cannot be read is not `enforcement`.
//! - **The pins.** The files must be those of the release asked for, not of any known one.
//!
//! The evidence names the round's outcome ([`crate::drv2::outcome`]) under `outcome`, and its
//! message starts with the release's name and that outcome.

// Outside Windows the steps are compiled and tested, and nothing calls them.
#![cfg_attr(not(windows), allow(dead_code))]

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;
use std::time::Duration;

use badwire_divert::windivert::{
    Check, DriverFile, DriverPins, FileDigest, KNOWN_RELEASES, LoadError, PinPolicy, VerifyError,
    WINDIVERT_2_2_2_A, Win32Error,
};
use serde::Serialize;

use badwire_doctor::checks::policy_mode;
use badwire_doctor::host::command::{OUTPUT_GRACE, run_system32};
use badwire_doctor::host::registry::Presence;
use badwire_doctor::host::service::{
    SC_TIMEOUT, SERVICE_DOES_NOT_EXIST, Tool, WINDIVERT_SERVICE as SERVICE, service_state,
};

use crate::doctor::{self, Moment};
use crate::drv2;
use crate::guest::InTestVm;
use crate::report::{TestReport, TestResult};

#[cfg(all(windows, not(test)))]
mod real;

/// The catalog ID of the test.
pub const ID: &str = "T-DRV-1";

/// The evidence file of the test, in its folder `T-DRV-1` under the output folder.
pub const EVIDENCE_FILE: &str = "evidence.json";

/// How every message of a variant run starts. The name of the release the files verified as
/// follows, then a colon. The harness starts the messages it writes itself for a variant run
/// with the same words, followed by the variant's name.
pub const VARIANT_PREFIX: &str = "variant run of ";

/// Version of the evidence document. 2: `doctor` is what doctor found while the handle was
/// open, no longer a note that it was not checked; `badwire` and `doctor_note` are new.
const EVIDENCE_SCHEMA_VERSION: u32 = 2;

/// The registry key of that service, under `HKEY_LOCAL_MACHINE`.
pub(crate) const SERVICE_KEY: &str = "SYSTEM\\CurrentControlSet\\Services\\WinDivert";

/// `ERROR_SERVICE_MARKED_FOR_DELETE`: what `sc.exe delete` exits with when it already is.
const SERVICE_MARKED_FOR_DELETE: i32 = 1072;

/// The pause between two looks at the service, or at its registry key, while it goes.
const POLL: Duration = Duration::from_millis(500);

/// How long the service and its registry key are waited for, on the clock, before the test
/// gives up. The look that is under way when it passes still finishes, and so does the
/// command its answer calls for; such a command is followed by one pause and one last look:
/// the look before a command says nothing of what the command did.
const GONE_WAIT: Duration = Duration::from_secs(30);

/// How long `Get-AuthenticodeSignature` may take for the two files. It may build a certificate
/// chain over the network.
const SIGNERS_TIMEOUT: Duration = Duration::from_secs(60);

/// How long `badwire doctor --json` may take while the handle is open. It answers in a few
/// seconds; its own limits (`whoami.exe`, `sc.exe`, `CiTool.exe` and the event log query, each
/// with the grace for its output) add up to 180 s.
const DOCTOR_TIMEOUT: Duration = Duration::from_secs(200);

/// An allowance for what has no limit of its own and is quick: reading and hashing two small
/// files, `WinVerifyTrust` without the network, the registry, writing the evidence.
const LOCAL_WORK: Duration = Duration::from_secs(30);

/// The longest the test can take outside `WinDivert.dll`: two `sc.exe` calls before, the
/// signers, the `sc.exe` call after the open that must be refused, doctor, the wait for the
/// service with the look and the command under way when it ends and the pause and the look
/// that follow that command, and [`LOCAL_WORK`]. Each program gets [`OUTPUT_GRACE`] after its
/// own limit. The load, the two opens and the close have no limit of their own: the harness
/// stops the test when the time limit in the catalog passes, which is this and some minutes
/// more.
pub const WORST_CASE_OUTSIDE_THE_DRIVER: Duration = Duration::from_secs(
    2 * (SC_TIMEOUT.as_secs() + OUTPUT_GRACE.as_secs())
        + SIGNERS_TIMEOUT.as_secs()
        + OUTPUT_GRACE.as_secs()
        + SC_TIMEOUT.as_secs()
        + OUTPUT_GRACE.as_secs()
        + DOCTOR_TIMEOUT.as_secs()
        + OUTPUT_GRACE.as_secs()
        + GONE_WAIT.as_secs()
        + 3 * (SC_TIMEOUT.as_secs() + OUTPUT_GRACE.as_secs())
        + LOCAL_WORK.as_secs(),
)
.saturating_add(POLL);

/// Windows PowerShell, under `System32`.
const POWERSHELL: &str = "WindowsPowerShell\\v1.0\\powershell.exe";

/// The most characters of a tool's output kept in the evidence.
const OUTPUT_LIMIT: usize = 4000;

/// Where the other two doctor reports of the catalog's criterion are, for whoever reads the
/// evidence alone.
const DOCTOR_NOTE: &str = "this is doctor while the handle was open; the harness runs `badwire \
     doctor --json` before and after badwire-vmtests, saves the reports as doctor-before.json \
     and doctor-after.json in the run folder, and adds its findings to this test's verdict in \
     summary.json";

/// Why a variant run holds no doctor report, for whoever reads the evidence alone.
const VARIANT_DOCTOR_NOTE: &str = "doctor was not run: this is a variant run (--variant), which \
     loads an official WinDivert release that need not be the one badwire ships, and `badwire \
     doctor` checks the files of the shipped release only; for the same reason the harness \
     takes no doctor report before or after badwire-vmtests in such a run, and records both \
     steps as skipped in summary.json";

/// Why a round of T-DRV-2 holds no doctor report, for whoever reads the evidence alone.
const ENFORCEMENT_DOCTOR_NOTE: &str = "doctor was not run: this is a round of T-DRV-2, which \
     loads one of the official WinDivert releases under the enforcing Windows Driver Policy, \
     and `badwire doctor` checks the files of the shipped release only; the harness takes no \
     doctor report in a T-DRV-2 run";

/// What stands for the release in the message of a variant run in which none was verified.
const NO_RELEASE: &str = "no verified release";

/// The command a round of T-DRV-2 reads the mode of the Windows Driver Policy with.
const CITOOL_COMMAND: &str = "CiTool.exe -lp -json";

/// Which test the steps run as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// T-DRV-1 as the catalog describes it: the default pins and a doctor report.
    Normal,
    /// A variant run of T-DRV-1: the files of any known release, no doctor report.
    Variant,
    /// A round of T-DRV-2 for the release given: its files only, no doctor report, and nothing
    /// verified or loaded unless the Windows Driver Policy is in enforcement mode.
    Enforcement(&'static DriverPins),
}

impl Mode {
    /// The catalog ID the steps run as, which names their folder and their evidence.
    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::Normal | Self::Variant => ID,
            Self::Enforcement(_) => drv2::ID,
        }
    }

    /// The pins of the verification.
    fn policy(self) -> PinPolicy<'static> {
        match self {
            Self::Normal => PinPolicy::default(),
            Self::Variant => PinPolicy::Pinned(KNOWN_RELEASES),
            Self::Enforcement(release) => PinPolicy::Pinned(std::slice::from_ref(release)),
        }
    }

    /// The release the files are shown against when they are those of none the policy holds.
    fn fallback(self) -> &'static DriverPins {
        match self {
            Self::Normal | Self::Variant => &WINDIVERT_2_2_2_A,
            Self::Enforcement(release) => release,
        }
    }
}

/// What the registry says of the service's key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct KeyState {
    /// Whether the key exists; `None` if that could not be read.
    pub(crate) exists: Option<bool>,
    /// Whether it holds a `DeleteFlag` value, which marks a service for deletion.
    pub(crate) delete_flag: Option<bool>,
    /// Why something could not be read.
    pub(crate) problem: Option<String>,
}

/// Everything the test does to the machine it runs on. The real one is `real::Windows`; the
/// tests use a fake that records the calls.
pub(crate) trait Machine {
    /// The proof that both files passed the verification; the library loads from nothing else.
    type Verified;
    /// The loaded library.
    type Library: Library;

    /// Milliseconds since the test started.
    fn elapsed_ms(&self) -> u64;
    /// Waits.
    fn sleep(&mut self, duration: Duration);
    /// Runs `sc.exe` from `System32` with `args`.
    fn sc(&mut self, args: &[&str]) -> Result<Tool, String>;
    /// Reads whether the service's registry key exists.
    fn service_key(&mut self) -> KeyState;
    /// The length and SHA-256 of the file at `path`.
    fn digest(&mut self, path: &Path) -> Result<FileDigest, String>;
    /// What `WinVerifyTrust` says of the file at `path`.
    fn authenticode(&mut self, path: &Path) -> Result<(), Win32Error>;
    /// The signers of the two files in `folder`, as `Get-AuthenticodeSignature` reports them.
    fn signers(&mut self, folder: &Path) -> Result<serde_json::Value, String>;
    /// The verification of `badwire-divert` with the pins of `policy`: the default pins, or
    /// in a variant run [`KNOWN_RELEASES`].
    fn verify(
        &mut self,
        folder: &Path,
        policy: &PinPolicy<'static>,
    ) -> Result<Self::Verified, VerifyError>;
    /// The pinned release the verified files are.
    fn release(&self, verified: &Self::Verified) -> Option<&'static str>;
    /// What `WinVerifyTrust` said of the verified library, which passes on its pin when the
    /// answer is `TRUST_E_NOSIGNATURE`.
    fn dll_signature(&self, verified: &Self::Verified) -> Result<(), Win32Error>;
    /// Loads `WinDivert.dll`. This and [`Library::open`] are what loads the driver.
    fn load(&mut self, verified: &Self::Verified) -> Result<Self::Library, LoadError>;
    /// Runs `<program> doctor --json` with a time limit of [`DOCTOR_TIMEOUT`] and returns what
    /// it printed. Doctor only reads, and opens WinDivert only when it already runs, without
    /// installing it (`badwire-doctor`).
    fn doctor(&mut self, program: &Path) -> Result<Tool, String>;
    /// Writes what doctor printed to `doctor-during.json`, beside the evidence.
    fn save_doctor(&mut self, text: &str) -> Result<(), String>;
    /// Runs `CiTool.exe -lp -json` from `System32`, which only lists the Code Integrity
    /// policies, and returns what it printed. Only a round of T-DRV-2 calls it.
    fn citool(&mut self) -> Result<Tool, String>;
    /// Writes the evidence gathered so far.
    fn save(&mut self, evidence: &Evidence) -> Result<(), String>;
}

/// A loaded `WinDivert.dll`.
pub(crate) trait Library {
    /// An open handle of it.
    type Handle<'a>: Opened
    where
        Self: 'a;

    /// Opens a handle as [`Library::open`] does, with `WINDIVERT_FLAG_NO_INSTALL` added: while
    /// no WinDivert driver is loaded this must fail with 1060 and install nothing.
    fn open_existing(&self) -> Result<Self::Handle<'_>, Win32Error>;

    /// Opens a handle on the NETWORK layer with the filter `false`, priority 0 and the SNIFF
    /// flag. This installs and starts the driver.
    fn open(&self) -> Result<Self::Handle<'_>, Win32Error>;
}

/// An open WinDivert handle.
pub(crate) trait Opened {
    /// `WINDIVERT_PARAM_VERSION_MAJOR`.
    fn version_major(&self) -> Result<u64, Win32Error>;
    /// `WINDIVERT_PARAM_VERSION_MINOR`.
    fn version_minor(&self) -> Result<u64, Win32Error>;
    /// Closes the handle.
    fn close(self) -> Result<(), Win32Error>;
}

/// A Win32 error as the evidence holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ErrorInfo {
    code: u32,
    hex: String,
    name: Option<&'static str>,
    /// The system's message, in the machine's language.
    text: Option<String>,
}

impl From<Win32Error> for ErrorInfo {
    fn from(error: Win32Error) -> Self {
        Self {
            code: error.code(),
            hex: error.hex(),
            name: error.name(),
            text: error.system_message(),
        }
    }
}

/// One call that worked or gave a Win32 error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Call {
    ok: bool,
    error: Option<ErrorInfo>,
    elapsed_ms: u64,
}

impl Call {
    fn of(result: Result<(), Win32Error>, elapsed_ms: u64) -> Self {
        Self { ok: result.is_ok(), error: result.err().map(ErrorInfo::from), elapsed_ms }
    }
}

/// One run of `sc.exe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ScCall {
    elapsed_ms: u64,
    /// The command, such as `sc.exe query WinDivert`.
    command: String,
    /// The exit code, which is the Win32 error of the call `sc.exe` made; `null` if it left
    /// none.
    exit_code: Option<i32>,
    /// The service's state code, from the output: 1 is STOPPED, 4 is RUNNING.
    state_code: Option<u32>,
    /// The state's name, which `sc.exe` does not translate.
    state: Option<&'static str>,
    /// What it printed, shortened.
    output: String,
    /// Why it could not be run.
    problem: Option<String>,
    /// How many later, identical answers to the same command were left out after this one.
    repeated: u32,
}

/// The service as it was before the test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Before {
    query: ScCall,
    registry_key: KeyState,
    /// The service does not exist: `sc.exe query` exited with 1060 and the key is absent.
    absent: bool,
    /// The service's configuration (`sc.exe qc`), when it exists.
    configuration: Option<ScCall>,
}

/// One of the two files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct FileEvidence {
    file: &'static str,
    path: String,
    length: Option<u64>,
    sha256: Option<String>,
    /// The SHA-256 the file is compared with here: that of this file in the release badwire
    /// ships. In a variant run it is that of this file in the known release the two files
    /// are, and the shipped release's only when they are the files of none.
    pinned_sha256: String,
    pin_matches: Option<bool>,
    read_problem: Option<String>,
    /// `WinVerifyTrust` accepted the file's signature.
    authenticode_valid: bool,
    /// What it returned otherwise.
    authenticode_error: Option<ErrorInfo>,
}

/// The verification of `badwire-divert`, which decides whether anything is loaded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Verification {
    passed: bool,
    /// The pinned release the files are. In a variant run, the one of the five known
    /// releases they are, which need not be the release badwire ships.
    release: Option<&'static str>,
    /// Whether `WinVerifyTrust` accepted a signature of the library that passed. `false` is
    /// its answer `TRUST_E_NOSIGNATURE`, on which a pinned library passes, as the official
    /// `WinDivert.dll` does; that answer says that no signature was found that could be
    /// checked, not that the file is proven to carry none. The driver file always needs a
    /// valid signature.
    library_signature_valid: Option<bool>,
    /// What `WinVerifyTrust` returned for the library that passed without a valid signature.
    library_signature_error: Option<ErrorInfo>,
    /// The check that refused them: `folder`, `read`, `SHA-256 pin` or `Authenticode`.
    failed_check: Option<String>,
    /// The file it refused; with `folder`, the file whose path leads through a link, and
    /// `null` when the text of the folder's path was refused.
    failed_file: Option<&'static str>,
    detail: Option<String>,
    elapsed_ms: u64,
}

/// The signers of the files, collected with `Get-AuthenticodeSignature`. Evidence only.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct Signers {
    collected: bool,
    files: Option<serde_json::Value>,
    problem: Option<String>,
}

/// The `WinDivertOpen` call with `WINDIVERT_FLAG_NO_INSTALL`, made while no driver is loaded,
/// and the look at the service right after it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct NoInstallEvidence {
    layer: &'static str,
    filter: &'static str,
    priority: i16,
    flags: &'static str,
    /// The Win32 error the call must fail with: 1060, `ERROR_SERVICE_DOES_NOT_EXIST`.
    expected_error: u32,
    /// What the call did: `ok` is true when it gave a handle, which it must not.
    #[serde(flatten)]
    call: Call,
    /// The call failed with the expected error.
    refused: bool,
    /// The close of a handle that the call gave although it must not.
    close: Option<Call>,
    /// The service right after the call.
    query: ScCall,
    registry_key: KeyState,
    /// The service does not exist: `sc.exe query` exited with 1060 and the key is absent.
    service_absent: bool,
}

/// The `WinDivertOpen` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct OpenEvidence {
    layer: &'static str,
    filter: &'static str,
    priority: i16,
    flags: &'static str,
    #[serde(flatten)]
    call: Call,
}

/// The version the loaded driver reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct VersionEvidence {
    major: Option<u64>,
    minor: Option<u64>,
    major_error: Option<ErrorInfo>,
    minor_error: Option<ErrorInfo>,
}

/// `badwire doctor --json`, run while the handle was open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct DoctorEvidence {
    /// When it ran: `during`, while the handle was open.
    moment: &'static str,
    /// The command.
    command: String,
    /// Its exit code. The report is judged from its document, not from this.
    exit_code: Option<i32>,
    /// The file beside the evidence that holds what it printed.
    saved_as: Option<&'static str>,
    /// Whether the report is clean, as [`crate::doctor`] defines it for this moment.
    clean: bool,
    /// What a clean report said.
    summary: Option<String>,
    /// Why the report is not clean.
    problems: Vec<String>,
    /// Why doctor could not be run, or its output not saved.
    problem: Option<String>,
    elapsed_ms: u64,
}

/// The gate of a round of T-DRV-2: the mode of the Windows Driver Policy, read just before the
/// verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct EnforcementEvidence {
    /// The mode `badwire-doctor` reads from the list: `enforcement`, `evaluation`, `none` or
    /// `unknown`; `null` when it could not be read. Only `enforcement` lets the round go on.
    mode: Option<&'static str>,
    /// The command.
    command: &'static str,
    /// Its exit code.
    exit_code: Option<i32>,
    /// Why the mode could not be read.
    problem: Option<String>,
    elapsed_ms: u64,
}

/// How the removal of the service ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    /// `sc.exe query` exits with 1060 and the registry key is absent.
    Gone,
    /// `sc.exe query` exits with 1060, but the registry key is still there or unreadable.
    GoneButKeyRemains,
    /// The service is stopped and marked for deletion, and was still listed when the wait
    /// ended.
    StoppedAndMarkedForDeletion,
    /// The service is still there in another state.
    StillPresent,
    /// The state could not be read.
    Unknown,
}

/// The removal of the service after the test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Cleanup {
    /// Every command, in order; repeated identical answers to `query` are counted, not listed.
    commands: Vec<ScCall>,
    stop_sent: bool,
    delete_sent: bool,
    registry_key_after: Option<KeyState>,
    /// How many times the registry key was looked at: more than once when it outlived the
    /// service.
    registry_key_looks: u32,
    outcome: Outcome,
    /// How long the service and its registry key were waited for, in milliseconds.
    waited_ms: u64,
}

/// `T-DRV-1/evidence.json`, and in a round of T-DRV-2 `T-DRV-2/evidence.json`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct Evidence {
    schema_version: u32,
    /// `T-DRV-1`, or `T-DRV-2` in a round of T-DRV-2.
    test: &'static str,
    /// In a round of T-DRV-2, the release `--release` asked for; otherwise `null`. A key added
    /// after version 2 of this document, without raising the version.
    release_asked: Option<&'static str>,
    /// In a round of T-DRV-2, the mode of the Windows Driver Policy read just before the
    /// verification; `null` otherwise, and in a round that ended before it. Added likewise.
    enforcement: Option<EnforcementEvidence>,
    /// In a round of T-DRV-2, what came of it once it is complete ([`drv2::outcome`]):
    /// `loaded`, `blocked`, `failed`, `not_enforcing` or `error`; `null` otherwise, and while
    /// the round runs. Added likewise.
    outcome: Option<&'static str>,
    /// Whether this is a variant run (`--variant`): the files were verified against the five
    /// known releases and not against the default pins, and no doctor report was taken. Such
    /// a run is not a result of the catalog's criterion for T-DRV-1. A key added after
    /// version 2 of this document, without raising the version.
    variant: bool,
    /// The folder given as `--windivert`.
    windivert_folder: Option<String>,
    /// The program given as `--badwire`. A variant run does not use it.
    badwire: Option<String>,
    /// What `badwire doctor --json` found while the handle was open; `null` when no handle
    /// opened, and in a variant run.
    doctor: Option<DoctorEvidence>,
    /// Where the reports of doctor before and after the test are; in a variant run, why
    /// there is no doctor report at all.
    doctor_note: &'static str,
    before: Option<Before>,
    files: Vec<FileEvidence>,
    verification: Option<Verification>,
    signers: Option<Signers>,
    /// `LoadLibraryExW` of `WinDivert.dll`.
    load: Option<Call>,
    load_detail: Option<String>,
    /// The open that must be refused, made after the load and before the open; `null` when the
    /// library was not loaded.
    no_install: Option<NoInstallEvidence>,
    open: Option<OpenEvidence>,
    version: Option<VersionEvidence>,
    close: Option<Call>,
    /// `null` when the test ended before it looked at the service, or when the service was
    /// there before the test, which then removes nothing.
    cleanup: Option<Cleanup>,
    warnings: Vec<String>,
    /// False while the test runs: a file that says so was left by a test that did not finish.
    complete: bool,
    result: Option<TestResult>,
    reasons: Vec<String>,
}

impl Evidence {
    fn new(folder: Option<&Path>, badwire: Option<&Path>, mode: Mode) -> Self {
        Self {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            test: mode.id(),
            release_asked: match mode {
                Mode::Enforcement(release) => Some(release.name),
                Mode::Normal | Mode::Variant => None,
            },
            enforcement: None,
            outcome: None,
            variant: mode == Mode::Variant,
            windivert_folder: folder.map(|folder| folder.display().to_string()),
            badwire: badwire.map(|program| program.display().to_string()),
            doctor: None,
            doctor_note: match mode {
                Mode::Normal => DOCTOR_NOTE,
                Mode::Variant => VARIANT_DOCTOR_NOTE,
                Mode::Enforcement(_) => ENFORCEMENT_DOCTOR_NOTE,
            },
            before: None,
            files: Vec::new(),
            verification: None,
            signers: None,
            load: None,
            load_detail: None,
            no_install: None,
            open: None,
            version: None,
            close: None,
            cleanup: None,
            warnings: Vec::new(),
            complete: false,
            result: None,
            reasons: Vec::new(),
        }
    }
}

/// `text` shortened to [`OUTPUT_LIMIT`] characters, with its line ends made plain.
fn shortened(text: &str) -> String {
    let text = text.replace("\r\n", "\n");
    let text = text.trim();
    if text.chars().count() <= OUTPUT_LIMIT {
        return text.to_owned();
    }
    let mut cut: String = text.chars().take(OUTPUT_LIMIT).collect();
    cut.push_str(" [...]");
    cut
}

/// Runs `sc.exe <verb> WinDivert` and records it.
fn sc<M: Machine>(machine: &mut M, verb: &str) -> ScCall {
    let ran = machine.sc(&[verb, SERVICE]);
    let elapsed_ms = machine.elapsed_ms();
    let command = format!("sc.exe {verb} {SERVICE}");
    match ran {
        Ok(tool) => {
            let state = service_state(&tool.output);
            ScCall {
                elapsed_ms,
                command,
                exit_code: tool.exit_code,
                state_code: state.map(|(code, _)| code),
                state: state.map(|(_, name)| name),
                output: shortened(&tool.output),
                problem: None,
                repeated: 0,
            }
        }
        Err(problem) => ScCall {
            elapsed_ms,
            command,
            exit_code: None,
            state_code: None,
            state: None,
            output: String::new(),
            problem: Some(problem),
            repeated: 0,
        },
    }
}

/// The worst result so far, with every reason for it.
struct Verdict {
    result: TestResult,
    reasons: Vec<String>,
}

impl Verdict {
    fn add(&mut self, result: TestResult, reason: String) {
        self.result = self.result.worst(result);
        self.reasons.push(reason);
    }
}

/// Saves the evidence, and notes in it when that did not work. Returns the problem, if any.
fn save<M: Machine>(machine: &mut M, evidence: &mut Evidence) -> Option<String> {
    let problem = machine.save(evidence).err()?;
    let warning = format!("the evidence could not be saved: {problem}");
    if !evidence.warnings.contains(&warning) {
        evidence.warnings.push(warning);
    }
    Some(problem)
}

/// Carries out the test on `machine` with the WinDivert files in `folder` and the program
/// `badwire`, whose `doctor` it runs while the handle is open, and returns the evidence, which
/// holds the verdict.
///
/// `mode` says which test that is (module documentation). In a variant run the files are
/// verified against [`KNOWN_RELEASES`]; in a round of T-DRV-2 against the one release asked for,
/// and only once the Windows Driver Policy was read to be in enforcement mode. In both,
/// `badwire` is neither needed nor used, and no doctor report is taken.
pub(crate) fn run_steps<M: Machine>(
    machine: &mut M,
    folder: Option<&Path>,
    badwire: Option<&Path>,
    mode: Mode,
) -> Evidence {
    let mut evidence = Evidence::new(folder, badwire, mode);
    let mut verdict = Verdict { result: TestResult::Passed, reasons: Vec::new() };
    // Without a place for the evidence, nothing is loaded.
    if let Some(problem) = save(machine, &mut evidence) {
        verdict.add(
            TestResult::Error,
            format!("the evidence could not be saved ({problem}): the driver was not loaded"),
        );
        evidence.complete = true;
        evidence.result = Some(verdict.result);
        evidence.reasons = verdict.reasons;
        evidence.outcome = round_outcome(mode, &evidence);
        return evidence;
    }

    // 1. Before: the program whose doctor the test runs, then the service, which must not
    // exist. Without the program the test ends here: the service is not looked at, and since
    // nothing was loaded, nothing is removed. A variant run and a round of T-DRV-2 run no
    // doctor, so they ask for no program and judge none: `Some(None)` is "go on, without
    // doctor".
    let doctor_program = match badwire {
        _ if mode != Mode::Normal => Some(None),
        None => {
            verdict.add(
                TestResult::Error,
                String::from(
                    "no badwire program was given: badwire-vmtests needs --badwire with the \
                     path of badwire.exe, whose doctor the test runs while its handle is open; \
                     the driver was not loaded",
                ),
            );
            None
        }
        // Nothing is looked for in the current directory or on PATH.
        Some(badwire) if !is_drive_path(badwire) => {
            verdict.add(
                TestResult::Error,
                format!(
                    "--badwire {} is not an absolute path on a drive (a drive letter, a colon \
                     and a backslash, as in C:\\badwire-test\\bin\\badwire.exe); the driver \
                     was not loaded",
                    badwire.display()
                ),
            );
            None
        }
        Some(badwire) => Some(Some(badwire)),
    };

    let ours = match doctor_program {
        Some(doctor_program) => {
            let absent = before(machine, &mut evidence, &mut verdict);
            save(machine, &mut evidence);
            absent.then_some(doctor_program)
        }
        None => None,
    };

    if let Some(doctor_program) = ours {
        match folder {
            None => verdict.add(
                TestResult::Error,
                String::from(
                    "no WinDivert folder was given: badwire-vmtests needs --windivert with the \
                     folder that holds the unpacked x64 WinDivert.dll and WinDivert64.sys",
                ),
            ),
            Some(folder) => {
                let run = Steps { folder, doctor_program, mode };
                load_and_open(machine, &run, &mut evidence, &mut verdict);
            }
        }
        // 5. Afterwards: whatever happened above, no service may stay.
        save(machine, &mut evidence);
        remove_service(machine, &mut evidence, &mut verdict);
    }

    evidence.complete = true;
    evidence.result = Some(verdict.result);
    evidence.reasons = verdict.reasons;
    evidence.outcome = round_outcome(mode, &evidence);
    // The evidence is part of the result: a verdict that could not be written is an error.
    if let Some(problem) = save(machine, &mut evidence) {
        evidence.result = Some(verdict.result.worst(TestResult::Error));
        evidence.reasons.push(format!("the evidence could not be saved: {problem}"));
        // The outcome follows the result it is read from, so that the round's message names
        // the error it ends in. The file keeps the snapshot of the last save that worked.
        evidence.outcome = round_outcome(mode, &evidence);
    }
    evidence
}

/// In a round of T-DRV-2, what came of it, read from `evidence` as the harness reads it
/// ([`drv2::outcome`]); `None` for T-DRV-1.
fn round_outcome(mode: Mode, evidence: &Evidence) -> Option<&'static str> {
    if !matches!(mode, Mode::Enforcement(_)) {
        return None;
    }
    // The evidence serializes to an object; anything else reads as an error.
    let value = serde_json::to_value(evidence).unwrap_or(serde_json::Value::Null);
    Some(drv2::outcome(&value).name())
}

/// Whether `path` is an absolute path on a drive as Windows writes one: a drive letter, a
/// colon and a backslash, then anything. The text is judged, by this one rule, on every
/// system: the paths are those of the Windows guest whatever system the code is built and
/// tested on, and `Path::is_absolute` goes by the rules of the system it runs on, which on
/// Linux calls `C:\dir\badwire.exe` relative. A UNC path, a path with a `\\?\` prefix, a
/// drive path written with a slash and a path that is not Unicode are refused.
fn is_drive_path(path: &Path) -> bool {
    let Some(text) = path.to_str() else { return false };
    matches!(text.as_bytes(), [letter, b':', b'\\', ..] if letter.is_ascii_alphabetic())
}

/// One look at the service: what `sc.exe query` says of it, and its registry key.
struct Look {
    query: ScCall,
    registry_key: KeyState,
}

impl Look {
    fn take<M: Machine>(machine: &mut M) -> Self {
        let query = sc(machine, "query");
        let registry_key = machine.service_key();
        Self { query, registry_key }
    }

    /// The service does not exist: `sc.exe query` exited with 1060 and the key is absent.
    fn absent(&self) -> bool {
        self.query.exit_code == Some(SERVICE_DOES_NOT_EXIST)
            && self.registry_key.exists == Some(false)
    }

    /// The service exists: `sc.exe` lists it, or its key is there. A look can say neither
    /// this nor [`Look::absent`]; then the state could not be told.
    fn exists(&self) -> bool {
        self.query.exit_code == Some(0) || self.registry_key.exists == Some(true)
    }

    /// What a service that exists looked like.
    fn found(&self) -> String {
        format!(
            "sc.exe query exited with {}, state {}; its registry key {}",
            exit_text(self.query.exit_code),
            self.query.state.unwrap_or("unknown"),
            match self.registry_key.exists {
                Some(true) => "exists",
                Some(false) => "is absent",
                None => "could not be read",
            }
        )
    }

    /// Why the look could not tell whether the service exists.
    fn untold(&self) -> String {
        format!(
            "{}; registry key: {}",
            self.query.problem.clone().unwrap_or_else(|| format!(
                "sc.exe query exited with {}",
                exit_text(self.query.exit_code)
            )),
            self.registry_key.problem.clone().unwrap_or_else(|| String::from("absent"))
        )
    }
}

/// Step 1. Returns whether the test may go on: the service does not exist, so whatever exists
/// afterwards is the test's own.
fn before<M: Machine>(machine: &mut M, evidence: &mut Evidence, verdict: &mut Verdict) -> bool {
    let look = Look::take(machine);
    let absent = look.absent();
    let exists = look.exists();
    let configuration = if exists { Some(sc(machine, "qc")) } else { None };
    if !absent {
        let reason = if exists {
            format!(
                "a service named {SERVICE} already exists ({}): the driver was not loaded, \
                 because WinDivertOpen would start that service whatever file it points at, \
                 and nothing was removed",
                look.found()
            )
        } else {
            format!(
                "whether a service named {SERVICE} exists could not be told ({}): the driver \
                 was not loaded",
                look.untold()
            )
        };
        verdict.add(TestResult::Error, reason);
    }
    let Look { query, registry_key } = look;
    evidence.before = Some(Before { query, registry_key, absent, configuration });
    absent
}

/// The open that must be refused, in step 3: `WinDivertOpen` with `WINDIVERT_FLAG_NO_INSTALL`
/// while no driver is loaded, which is how `badwire doctor` opens. It must fail with 1060, and
/// the look at the service right after it must find none. Returns whether that is what
/// happened, so that the test may go on to the open that installs.
///
/// A handle, a close of that handle that fails, another error and a service that exists
/// afterwards each fail the test; a state that could not be read is an error, as in steps 1
/// and 5, and its reason says only whether the call returned a handle. In each of these cases
/// the steps end here, and step 5 removes whatever was left.
fn refused_without_install<M: Machine>(
    machine: &mut M,
    library: &M::Library,
    evidence: &mut Evidence,
    verdict: &mut Verdict,
) -> bool {
    let expected = Win32Error::SERVICE_DOES_NOT_EXIST;
    let opened = library.open_existing();
    let elapsed_ms = machine.elapsed_ms();
    let (call, close) = match opened {
        Ok(handle) => {
            // Closed before anything is said of it: the reason says what happened.
            let closed = handle.close();
            verdict.add(
                TestResult::Failed,
                format!(
                    "WinDivertOpen with WINDIVERT_FLAG_NO_INSTALL opened a handle although no \
                     WinDivert driver was loaded: it must fail with {}; {}the test's own open \
                     was not made",
                    expected.describe(),
                    if closed.is_ok() { "the handle was closed and " } else { "" }
                ),
            );
            if let Err(error) = closed {
                verdict.add(
                    TestResult::Failed,
                    format!(
                        "WinDivertClose failed on the handle that WinDivertOpen with \
                         WINDIVERT_FLAG_NO_INSTALL returned: {}",
                        error.describe()
                    ),
                );
            }
            (Call::of(Ok(()), elapsed_ms), Some(Call::of(closed, machine.elapsed_ms())))
        }
        Err(error) => {
            if error != expected {
                verdict.add(
                    TestResult::Failed,
                    format!(
                        "WinDivertOpen with WINDIVERT_FLAG_NO_INSTALL failed with {}, not with \
                         {} as it must while no WinDivert driver is loaded; the test's own \
                         open was not made",
                        error.describe(),
                        expected.describe()
                    ),
                );
            }
            (Call::of(Err(error), elapsed_ms), None)
        }
    };
    let refused = call.error.as_ref().map(|error| error.code) == Some(expected.code());
    // Right after it: the call must have installed nothing.
    let look = Look::take(machine);
    let service_absent = look.absent();
    if look.exists() {
        verdict.add(
            TestResult::Failed,
            format!(
                "after WinDivertOpen with WINDIVERT_FLAG_NO_INSTALL a service named {SERVICE} \
                 exists ({}), and none existed before it: the flag did not keep the call from \
                 installing the driver; the test's own open was not made",
                look.found()
            ),
        );
    } else if !service_absent {
        // Only what the call's own answer shows is said: the look that would show the rest
        // is the one that failed.
        let known = if call.ok {
            "the call returned a handle, so a WinDivert driver was running then"
        } else {
            "the call returned no handle"
        };
        verdict.add(
            TestResult::Error,
            format!(
                "whether WinDivertOpen with WINDIVERT_FLAG_NO_INSTALL left a service named \
                 {SERVICE} could not be told ({}): {known}; the test's own open was not made",
                look.untold()
            ),
        );
    }
    let Look { query, registry_key } = look;
    evidence.no_install = Some(NoInstallEvidence {
        layer: "NETWORK",
        filter: "false",
        priority: 0,
        flags: "SNIFF | NO_INSTALL",
        expected_error: expected.code(),
        call,
        refused,
        close,
        query,
        registry_key,
        service_absent,
    });
    refused && service_absent
}

fn exit_text(code: Option<i32>) -> String {
    code.map_or_else(|| String::from("no exit code"), |code| code.to_string())
}

/// What steps 2 to 4 are run with.
struct Steps<'a> {
    /// The folder with the two WinDivert files.
    folder: &'a Path,
    /// The program whose `doctor` runs while the handle is open; none in a variant run and in
    /// a round of T-DRV-2.
    doctor_program: Option<&'a Path>,
    /// Which test this is.
    mode: Mode,
}

/// The release whose pins the evidence shows beside the two files, of which `dll` and `sys`
/// are the digests where they could be read: the release `policy` says they are the files of,
/// and otherwise `fallback`, the release badwire ships or in a round of T-DRV-2 the one asked
/// for. With the default policy that is always the shipped release; in a variant run it is the
/// known release the files are, so that the files of a variant that verifies are not shown as
/// mismatches.
fn compared_release(
    policy: &PinPolicy<'static>,
    fallback: &'static DriverPins,
    dll: Option<&FileDigest>,
    sys: Option<&FileDigest>,
) -> &'static DriverPins {
    let named = match (dll, sys) {
        (Some(dll), Some(sys)) => policy.check(&dll.sha256, &sys.sha256).ok().flatten(),
        _ => None,
    };
    named.unwrap_or(fallback)
}

/// Reads the mode of the Windows Driver Policy for the gate of a round of T-DRV-2, as
/// `badwire doctor` reads it: the list of `CiTool.exe -lp -json`, the policies found by their
/// IDs. Whatever keeps the mode from being read leaves it `None`, which the gate takes as not
/// `enforcement`.
fn read_enforcement<M: Machine>(machine: &mut M) -> EnforcementEvidence {
    let ran = machine.citool();
    let mut gate = EnforcementEvidence {
        mode: None,
        command: CITOOL_COMMAND,
        exit_code: None,
        problem: None,
        elapsed_ms: machine.elapsed_ms(),
    };
    match ran {
        Err(problem) => gate.problem = Some(problem),
        Ok(tool) => {
            gate.exit_code = tool.exit_code;
            if tool.exit_code == Some(0) {
                match policy_mode(&tool.output) {
                    Ok(read) => gate.mode = Some(read.mode.name()),
                    Err(problem) => gate.problem = Some(problem.to_string()),
                }
            } else {
                gate.problem =
                    Some(format!("CiTool.exe exited with {}", exit_text(tool.exit_code)));
            }
        }
    }
    gate
}

/// Why the gate of a round of T-DRV-2 stops it, or `None` when the policy is in enforcement
/// mode and the round may go on.
fn not_enforcing(gate: &EnforcementEvidence) -> Option<String> {
    let found = match (gate.mode, &gate.problem) {
        (Some(drv2::ENFORCEMENT), _) => return None,
        (Some("evaluation"), _) => String::from("is in evaluation mode"),
        (Some(mode), _) => format!("is in mode {mode}"),
        (None, Some(problem)) => format!("mode could not be read: {problem}"),
        (None, None) => String::from("mode could not be read"),
    };
    Some(format!(
        "not run under enforcement: the Windows Driver Policy {found} ({CITOOL_COMMAND}), not \
         in enforcement mode; T-DRV-2 loads a driver only under enforcement, so the driver was \
         not verified, loaded or opened"
    ))
}

/// Steps 2 to 4: the files, the verification, and only after it the load, the open that must
/// be refused, the open, the version, doctor and the close.
fn load_and_open<M: Machine>(
    machine: &mut M,
    run: &Steps<'_>,
    evidence: &mut Evidence,
    verdict: &mut Verdict,
) {
    let folder = run.folder;
    // The pins of the verification: the one release badwire ships, in a variant run the five
    // official releases the binding knows, and in a round of T-DRV-2 the release asked for.
    let policy = run.mode.policy();

    // 2. What the files are, recorded whatever the verification then says.
    let mut read = Vec::new();
    for file in DriverFile::ALL {
        let path = folder.join(file.file_name());
        let digest = machine.digest(&path);
        let trust = machine.authenticode(&path);
        read.push((file, path, digest, trust));
    }
    let digest_of = |wanted: DriverFile| {
        read.iter()
            .find(|(file, ..)| *file == wanted)
            .and_then(|(_, _, digest, _)| digest.as_ref().ok())
    };
    let compared = compared_release(
        &policy,
        run.mode.fallback(),
        digest_of(DriverFile::Dll),
        digest_of(DriverFile::Sys),
    );
    for (file, path, digest, trust) in read {
        let pinned = match file {
            DriverFile::Dll => compared.dll,
            DriverFile::Sys => compared.sys,
        };
        evidence.files.push(FileEvidence {
            file: file.file_name(),
            path: path.display().to_string(),
            length: digest.as_ref().ok().map(|digest| digest.len),
            sha256: digest.as_ref().ok().map(|digest| digest.sha256.to_string()),
            pinned_sha256: pinned.to_string(),
            pin_matches: digest.as_ref().ok().map(|digest| digest.sha256 == pinned),
            read_problem: digest.err(),
            authenticode_valid: trust.is_ok(),
            authenticode_error: trust.err().map(ErrorInfo::from),
        });
    }
    save(machine, evidence);

    // The signers, as evidence: nothing below depends on them. They come before the
    // verification, because PowerShell takes seconds and nothing slow may sit between the
    // verification and the load.
    evidence.signers = Some(match machine.signers(folder) {
        Ok(files) => Signers { collected: true, files: Some(files), problem: None },
        Err(problem) => {
            evidence.warnings.push(format!("the signers were not collected: {problem}"));
            Signers { collected: false, files: None, problem: Some(problem) }
        }
    });
    save(machine, evidence);

    // The gate of a round of T-DRV-2: nothing is verified, loaded or opened unless the Windows
    // Driver Policy is in enforcement mode now. It comes after the signers, which take
    // seconds, and right before the verification, which takes none.
    if matches!(run.mode, Mode::Enforcement(_)) {
        let gate = read_enforcement(machine);
        let stop = not_enforcing(&gate);
        evidence.enforcement = Some(gate);
        save(machine, evidence);
        if let Some(reason) = stop {
            verdict.add(TestResult::Error, reason);
            return;
        }
    }

    let verified = machine.verify(folder, &policy);
    let elapsed_ms = machine.elapsed_ms();
    evidence.verification = Some(match &verified {
        Ok(verified) => Verification {
            passed: true,
            release: machine.release(verified),
            library_signature_valid: Some(machine.dll_signature(verified).is_ok()),
            library_signature_error: machine.dll_signature(verified).err().map(ErrorInfo::from),
            failed_check: None,
            failed_file: None,
            detail: None,
            elapsed_ms,
        },
        Err(error) => Verification {
            passed: false,
            release: None,
            library_signature_valid: None,
            library_signature_error: None,
            failed_check: Some(error.check().to_string()),
            failed_file: error.file().map(DriverFile::file_name),
            detail: Some(error.to_string()),
            elapsed_ms,
        },
    });
    save(machine, evidence);

    let verified = match verified {
        Ok(verified) => verified,
        Err(error) => {
            // A folder that is no folder to load from, or is reached through a link, and a
            // file that cannot be read are the harness's problem; files that are not the
            // pinned ones, or not signed, are a finding.
            let result = match error.check() {
                Check::Folder | Check::Read => TestResult::Error,
                Check::Pin | Check::Authenticode => TestResult::Failed,
            };
            verdict.add(result, format!("the driver was not loaded: {error}"));
            return;
        }
    };

    // 3. Load and open. From here on a driver service may exist.
    let loaded = machine.load(&verified);
    let elapsed_ms = machine.elapsed_ms();
    let library = match loaded {
        Ok(library) => {
            evidence.load = Some(Call::of(Ok(()), elapsed_ms));
            library
        }
        Err(error) => {
            // A library that was refused before any call has no Win32 error.
            evidence.load =
                Some(Call { ok: false, error: error.error().map(ErrorInfo::from), elapsed_ms });
            evidence.load_detail = Some(error.to_string());
            verdict.add(TestResult::Failed, format!("WinDivert.dll was not loaded: {error}"));
            return;
        }
    };
    save(machine, evidence);

    // The open that installs nothing must be refused while no driver is loaded, and leave no
    // service. Unless it does, the steps end here; the caller removes what was left.
    let refused = refused_without_install(machine, &library, evidence, verdict);
    save(machine, evidence);
    if !refused {
        return;
    }

    let opened = library.open();
    let elapsed_ms = machine.elapsed_ms();
    let open = |call| OpenEvidence {
        layer: "NETWORK",
        filter: "false",
        priority: 0,
        flags: "SNIFF",
        call,
    };
    let handle = match opened {
        Ok(handle) => {
            evidence.open = Some(open(Call::of(Ok(()), elapsed_ms)));
            handle
        }
        Err(error) => {
            evidence.open = Some(open(Call::of(Err(error), elapsed_ms)));
            let blocked = if error == Win32Error::DRIVER_BLOCKED {
                " (the driver was blocked from loading, as Code Integrity does)"
            } else {
                ""
            };
            verdict.add(
                TestResult::Failed,
                format!("WinDivertOpen failed: {}{blocked}", error.describe()),
            );
            return;
        }
    };
    save(machine, evidence);

    // 4. The version, doctor while the handle is open, and the close.
    let major = handle.version_major();
    let minor = handle.version_minor();
    for (name, read) in [("major", &major), ("minor", &minor)] {
        if let Err(error) = read {
            verdict.add(
                TestResult::Failed,
                format!("the {name} version could not be read: {}", error.describe()),
            );
        }
    }
    if let (Ok(major), Ok(minor)) = (&major, &minor)
        && (*major, *minor) != (2, 2)
    {
        evidence.warnings.push(format!(
            "the driver reports version {major}.{minor}, and the pinned files are WinDivert 2.2"
        ));
        // A normal run fails for this through the doctor report that follows. A variant run
        // and a round of T-DRV-2 take none, so the test says it itself.
        if run.mode != Mode::Normal {
            verdict.add(
                TestResult::Failed,
                format!(
                    "the driver reports version {major}.{minor}, not 2.2, which every known \
                     WinDivert release must report"
                ),
            );
        }
    }
    evidence.version = Some(VersionEvidence {
        major: major.as_ref().ok().copied(),
        minor: minor.as_ref().ok().copied(),
        major_error: major.err().map(ErrorInfo::from),
        minor_error: minor.err().map(ErrorInfo::from),
    });
    // What was read so far is on the disk before another program runs, and what that program
    // found before the close, which has no time limit of its own.
    save(machine, evidence);
    if let Some(program) = run.doctor_program {
        doctor_during(machine, program, evidence, verdict);
        save(machine, evidence);
    }
    let closed = handle.close();
    if let Err(error) = closed {
        verdict.add(TestResult::Failed, format!("WinDivertClose failed: {}", error.describe()));
    }
    evidence.close = Some(Call::of(closed, machine.elapsed_ms()));
}

/// Runs `badwire doctor --json` while the handle is open, saves what it printed and judges it:
/// the report must be clean, and say that the driver runs and reports version 2.2
/// ([`crate::doctor`]). A report that is not clean fails the test; a doctor that could not be
/// run, or whose output could not be saved, is an error.
fn doctor_during<M: Machine>(
    machine: &mut M,
    program: &Path,
    evidence: &mut Evidence,
    verdict: &mut Verdict,
) {
    let ran = machine.doctor(program);
    let mut found = DoctorEvidence {
        moment: Moment::During.name(),
        command: format!("{} doctor --json", program.display()),
        exit_code: None,
        saved_as: None,
        clean: false,
        summary: None,
        problems: Vec::new(),
        problem: None,
        elapsed_ms: machine.elapsed_ms(),
    };
    match ran {
        Err(problem) => {
            verdict.add(
                TestResult::Error,
                format!(
                    "`badwire doctor --json` could not be run while the handle was open: {problem}"
                ),
            );
            found.problem = Some(problem);
        }
        Ok(tool) => {
            found.exit_code = tool.exit_code;
            match machine.save_doctor(&tool.output) {
                Ok(()) => found.saved_as = Some(Moment::During.file()),
                Err(problem) => {
                    verdict.add(
                        TestResult::Error,
                        format!(
                            "what `badwire doctor --json` printed while the handle was open \
                             could not be saved as {}: {problem}",
                            Moment::During.file()
                        ),
                    );
                    found.problem = Some(problem);
                }
            }
            match doctor::judge(&tool.output, Moment::During) {
                Ok(clean) => {
                    found.clean = true;
                    found.summary = Some(clean.summary);
                    evidence.warnings.extend(clean.warnings);
                }
                Err(not_clean) => {
                    verdict.add(
                        TestResult::Failed,
                        format!(
                            "`badwire doctor`, run while the handle was open, is not clean: \
                             {not_clean}"
                        ),
                    );
                    found.problems = not_clean.problems;
                }
            }
        }
    }
    evidence.doctor = Some(found);
}

/// Lists what `sc.exe` answered. The same answer to the same command as the entry before is
/// counted there, not listed again.
fn note(commands: &mut Vec<ScCall>, call: &ScCall) {
    match commands.last_mut() {
        Some(previous)
            if previous.command == call.command
                && (previous.exit_code, previous.state_code, &previous.problem)
                    == (call.exit_code, call.state_code, &call.problem) =>
        {
            previous.repeated += 1;
        }
        _ => commands.push(call.clone()),
    }
}

/// Why nothing can be decided from an answer of `sc.exe query` that names no state.
fn no_state(query: &ScCall) -> String {
    query.problem.clone().unwrap_or_else(|| {
        format!("sc.exe query exited with {} and named no state", exit_text(query.exit_code))
    })
}

/// Step 5: stops and deletes the service with `sc.exe` and waits until it is gone, and its
/// registry key with it, for at most [`GONE_WAIT`] on the clock. A command sent as that time
/// passes is still followed by one look, and the registry key always gets one. WinDivert is
/// never opened here: that would install the service again.
fn remove_service<M: Machine>(machine: &mut M, evidence: &mut Evidence, verdict: &mut Verdict) {
    let started_ms = machine.elapsed_ms();
    let deadline_ms =
        started_ms.saturating_add(u64::try_from(GONE_WAIT.as_millis()).unwrap_or(u64::MAX));
    let mut cleanup = Cleanup {
        commands: Vec::new(),
        stop_sent: false,
        delete_sent: false,
        registry_key_after: None,
        registry_key_looks: 0,
        outcome: Outcome::Unknown,
        waited_ms: 0,
    };
    let mut marked = false;
    let mut unreadable: Option<String> = None;
    let last = loop {
        let query = sc(machine, "query");
        note(&mut cleanup.commands, &query);
        let mut sent = false;
        match (query.exit_code, query.state_code) {
            (Some(SERVICE_DOES_NOT_EXIST), _) => break query,
            // Stopped: delete it, once. A start that failed leaves it like this.
            (Some(0), Some(1)) if !cleanup.delete_sent => {
                cleanup.delete_sent = true;
                sent = true;
                let delete = sc(machine, "delete");
                marked = matches!(delete.exit_code, Some(0 | SERVICE_MARKED_FOR_DELETE));
                cleanup.commands.push(delete);
            }
            // Stopped and deleted, or stopping: it goes when the last handle on it closes.
            (Some(0), Some(1 | 3)) => {}
            // Running, or in a state on the way there: stop it, once.
            (Some(0), Some(_)) if !cleanup.stop_sent => {
                cleanup.stop_sent = true;
                sent = true;
                let stop = sc(machine, "stop");
                cleanup.commands.push(stop);
            }
            (Some(0), Some(_)) => {}
            // No answer that names a state: nothing can be decided from it.
            _ => {
                unreadable = Some(no_state(&query));
                break query;
            }
        }
        // The bound is time on the clock, whatever the calls above took.
        if machine.elapsed_ms() >= deadline_ms {
            if !sent {
                break query;
            }
            // A command went out in this pass, and the look above was made before it: the
            // verdict comes from one more look, after the pause a command needs to show.
            // Nothing more is sent after it.
            machine.sleep(POLL);
            let after = sc(machine, "query");
            note(&mut cleanup.commands, &after);
            if !matches!(
                (after.exit_code, after.state_code),
                (Some(SERVICE_DOES_NOT_EXIST), _) | (Some(0), Some(_))
            ) {
                unreadable = Some(no_state(&after));
            }
            break after;
        }
        machine.sleep(POLL);
    };
    let gone = last.exit_code == Some(SERVICE_DOES_NOT_EXIST);
    // The registry key of a service that is gone may take a moment longer: it is waited for
    // within the same bound, and looked at once even when that bound has passed.
    let mut key = machine.service_key();
    cleanup.registry_key_looks = 1;
    while gone && key.exists != Some(false) && machine.elapsed_ms() < deadline_ms {
        machine.sleep(POLL);
        key = machine.service_key();
        cleanup.registry_key_looks += 1;
    }
    cleanup.waited_ms = machine.elapsed_ms().saturating_sub(started_ms);
    cleanup.outcome = match (&unreadable, gone, key.exists) {
        (Some(_), _, _) => Outcome::Unknown,
        (None, true, Some(false)) => Outcome::Gone,
        (None, true, _) => Outcome::GoneButKeyRemains,
        (None, false, _)
            if last.state_code == Some(1) && (marked || key.delete_flag == Some(true)) =>
        {
            Outcome::StoppedAndMarkedForDeletion
        }
        (None, false, _) => Outcome::StillPresent,
    };
    let waited = cleanup.waited_ms / 1000;
    match cleanup.outcome {
        Outcome::Gone => {}
        Outcome::Unknown => verdict.add(
            TestResult::Error,
            format!(
                "whether the service {SERVICE} is gone could not be told: {}",
                unreadable.unwrap_or_default()
            ),
        ),
        Outcome::GoneButKeyRemains => verdict.add(
            TestResult::Failed,
            format!(
                "sc.exe no longer lists the service {SERVICE}, but its registry key {}",
                match &key.problem {
                    Some(problem) => format!("could not be read after {waited} s: {problem}"),
                    None => format!("is still there after {waited} s"),
                }
            ),
        ),
        Outcome::StoppedAndMarkedForDeletion => verdict.add(
            TestResult::Failed,
            format!(
                "the service {SERVICE} is stopped and marked for deletion, but was still listed \
                 after {waited} s: something holds a handle on it"
            ),
        ),
        Outcome::StillPresent => verdict.add(
            TestResult::Failed,
            format!(
                "the service {SERVICE} was not removed: after {waited} s it is still {} (stop \
                 sent: {}, delete sent: {})",
                last.state.unwrap_or("in an unknown state"),
                cleanup.stop_sent,
                cleanup.delete_sent
            ),
        ),
    }
    cleanup.registry_key_after = Some(key);
    evidence.cleanup = Some(cleanup);
}

/// What the presence of the `DeleteFlag` value under the service's key says of the key.
pub(crate) fn key_state(delete_flag: Presence) -> KeyState {
    match delete_flag {
        Presence::NoKey => KeyState { exists: Some(false), delete_flag: None, problem: None },
        Presence::NoValue => {
            KeyState { exists: Some(true), delete_flag: Some(false), problem: None }
        }
        Presence::Value => KeyState { exists: Some(true), delete_flag: Some(true), problem: None },
        Presence::Failed(why) => {
            KeyState { exists: None, delete_flag: None, problem: Some(why.to_string()) }
        }
    }
}

/// The PowerShell command that prints, as JSON, what `Get-AuthenticodeSignature` says of the
/// two files in `folder`. It holds no double quote, so it passes through the command line as
/// one argument. The folder goes into single-quoted strings, so a path with a character that
/// PowerShell could read as a quote is refused.
pub(crate) fn signers_script(folder: &Path) -> Result<String, String> {
    let folder = folder.to_str().ok_or("the folder's path is not Unicode")?;
    let plain = !folder.is_empty()
        && folder.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '\\' | ':' | '.' | '_' | '-' | '~' | ' ')
        });
    if !plain {
        return Err(format!(
            "the folder {folder:?} holds a character that is not passed to PowerShell"
        ));
    }
    let paths: Vec<String> = DriverFile::ALL
        .iter()
        .map(|file| format!("'{}\\{}'", folder.trim_end_matches('\\'), file.file_name()))
        .collect();
    Ok(format!(
        "$ErrorActionPreference = 'Stop'; \
         [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; \
         $found = @(foreach ($path in @({paths})) {{ \
         $s = Get-AuthenticodeSignature -LiteralPath $path; \
         $c = $s.SignerCertificate; $t = $s.TimeStamperCertificate; \
         [pscustomobject]@{{ \
         path = [string]$path; status = [string]$s.Status; \
         status_message = [string]$s.StatusMessage; \
         signature_type = [string]$s.SignatureType; \
         signer_subject = $(if ($c) {{ [string]$c.Subject }} else {{ $null }}); \
         signer_issuer = $(if ($c) {{ [string]$c.Issuer }} else {{ $null }}); \
         signer_thumbprint = $(if ($c) {{ [string]$c.Thumbprint }} else {{ $null }}); \
         signer_not_after = $(if ($c) {{ $c.NotAfter.ToUniversalTime().ToString('o') }} else {{ $null }}); \
         timestamp_signer_subject = $(if ($t) {{ [string]$t.Subject }} else {{ $null }}); \
         timestamp_signer_issuer = $(if ($t) {{ [string]$t.Issuer }} else {{ $null }}); \
         timestamp_signer_thumbprint = $(if ($t) {{ [string]$t.Thumbprint }} else {{ $null }}) }} }}); \
         ConvertTo-Json -InputObject $found -Depth 3 -Compress",
        paths = paths.join(", ")
    ))
}

/// Runs `sc.exe` from `System32` with `args`, with a time limit of [`SC_TIMEOUT`].
///
/// The caller decides what it runs: `query` and `qc` read, `stop` and `delete` change a
/// service. T-DRV-1 removes its driver service with it; `badwire doctor`, whose library offers
/// only the query, cannot.
pub(crate) fn sc_exe(args: &[&str]) -> Result<Tool, String> {
    let (status, bytes) =
        run_system32("sc.exe", args, SC_TIMEOUT).map_err(|error| error.to_string())?;
    // The output is in the console's code page; the state names and numbers are ASCII.
    Ok(Tool { exit_code: status.code(), output: String::from_utf8_lossy(&bytes).into_owned() })
}

/// The signers of the two files in `folder`: `Get-AuthenticodeSignature` through
/// `powershell.exe` from `System32`, with no profile and a time limit. It only reads the files.
pub(crate) fn collect_signers(folder: &Path) -> Result<serde_json::Value, String> {
    let script = signers_script(folder)?;
    let arguments = ["-NoProfile", "-NonInteractive", "-Command", script.as_str()];
    let (status, bytes) =
        run_system32(POWERSHELL, &arguments, SIGNERS_TIMEOUT).map_err(|error| error.to_string())?;
    if !status.success() {
        return Err(format!("powershell.exe exited with {status}"));
    }
    let text = String::from_utf8_lossy(&bytes);
    serde_json::from_str(text.trim_start_matches('\u{feff}').trim())
        .map_err(|error| format!("Get-AuthenticodeSignature's answer is not JSON: {error}"))
}

/// Writes `evidence` to `path` and has the system put it on the disk, so that what was found
/// so far survives whatever the next step does to the machine.
pub(crate) fn write_evidence(path: &Path, evidence: &Evidence) -> Result<(), String> {
    let text = serde_json::to_string_pretty(evidence).map_err(|error| error.to_string())?;
    write_synced(path, &text)
}

/// Writes `text` to `path`, over what is there, and has the system put it on the disk.
pub(crate) fn write_synced(path: &Path, text: &str) -> Result<(), String> {
    let written = OpenOptions::new().write(true).create(true).truncate(true).open(path).and_then(
        |mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        },
    );
    written.map_err(|error| format!("{}: {error}", path.display()))
}

/// The test's report, from its evidence.
fn report(evidence: &Evidence, duration_s: f64, artefacts: Vec<String>) -> TestReport {
    let result = evidence.result.unwrap_or(TestResult::Error);
    let version = evidence.version.as_ref();
    let number = |number: Option<u64>| number.map_or_else(|| String::from("?"), |v| v.to_string());
    let major = number(version.and_then(|v| v.major));
    let minor = number(version.and_then(|v| v.minor));
    let message = if result != TestResult::Passed {
        evidence.reasons.join("; ")
    } else if evidence.release_asked.is_some() {
        format!(
            "the Windows Driver Policy was in enforcement mode, the files verified as those of \
             that release, the open with NO_INSTALL was refused with 1060 and installed \
             nothing, the driver loaded and reports version {major}.{minor}, the handle closed, \
             and the service was stopped and is gone; `badwire doctor` was not run"
        )
    } else if evidence.variant {
        format!(
            "the files verified as those of that release, the open with NO_INSTALL was refused \
             with 1060 and installed nothing, the driver loaded and reports version \
             {major}.{minor}, the handle closed, and the service was stopped and is gone; \
             `badwire doctor` was not run, since it checks the release badwire ships only"
        )
    } else {
        format!(
            "the pinned WinDivert files verified, the open with NO_INSTALL was refused with \
             1060 and installed nothing, the driver loaded and reports version {major}.{minor}, \
             `badwire doctor`, run while the handle was open, is clean and reports the same \
             version, the handle closed, and the service was stopped and is gone"
        )
    };
    // Whatever a variant run found, its message starts with what it is and which release it
    // loaded, so that it is not read as the result of the release badwire ships.
    // A round of T-DRV-2 starts with the release it asked for and what came of it.
    let message = if let Some(release) = evidence.release_asked {
        enforcement_message(release, evidence.outcome.unwrap_or("error"), &message)
    } else if evidence.variant {
        let release = evidence.verification.as_ref().and_then(|verification| verification.release);
        variant_message(release, &message)
    } else {
        message
    };
    TestReport {
        id: evidence.test.to_owned(),
        result,
        duration_s,
        message: Some(message),
        artefacts,
    }
}

/// The message of a round of T-DRV-2: `message` after the release that was asked for and the
/// round's outcome, as in `WinDivert 2.2.1-A x64: blocked: ...`.
fn enforcement_message(release: &str, outcome: &str, message: &str) -> String {
    format!("{release}: {outcome}: {message}")
}

/// The message of a variant run: `message` after `variant run of`, the name of the release
/// the files verified as, and a colon. Without a verified release, `release` is `None` and
/// the message says so in the name's place.
fn variant_message(release: Option<&str>, message: &str) -> String {
    format!("{VARIANT_PREFIX}{}: {message}", release.unwrap_or(NO_RELEASE))
}

/// Runs T-DRV-1 with the unpacked x64 WinDivert files in `windivert` and the program
/// `badwire`, whose `doctor` it runs while its handle is open, writing its evidence to
/// `out/T-DRV-1/evidence.json` and doctor's report to `out/T-DRV-1/doctor-during.json`.
///
/// With `variant` it is a variant run (`--variant`; the module's documentation): the files
/// may be those of any of the five official releases in [`KNOWN_RELEASES`], `badwire` is
/// neither needed nor used, no doctor report is written, and the report's message starts
/// with `variant run of` ([`VARIANT_PREFIX`]) and the release's name.
///
/// `vm` is the proof that this process runs inside the test VM, which only
/// [`crate::guest::test_vm`] makes: the test loads a kernel driver, and without the proof
/// there is no way to call it. A missing `windivert`, or a missing `badwire` in a run that is
/// no variant run, is an error, and nothing is loaded; no default is tried.
///
/// Outside Windows, and in the tests of this library, where a proof can be made without the
/// test VM, the part that loads the driver does not exist and the report is an error.
pub fn t_drv_1(
    vm: &InTestVm,
    windivert: Option<&Path>,
    badwire: Option<&Path>,
    variant: bool,
    out: &Path,
) -> TestReport {
    // The proof is the point of the parameter; the key it names goes into nothing.
    let _: &InTestVm = vm;
    #[cfg(all(windows, not(test)))]
    {
        let mode = if variant { Mode::Variant } else { Mode::Normal };
        real::run(mode, windivert, badwire, out)
    }
    #[cfg(not(all(windows, not(test))))]
    {
        let _ = (windivert, badwire, variant, out);
        TestReport {
            id: ID.to_owned(),
            result: TestResult::Error,
            duration_s: 0.0,
            message: Some(String::from(
                "T-DRV-1 loads the WinDivert driver: that part is built only into the library \
                 for Windows, and never into the library's own tests",
            )),
            artefacts: Vec::new(),
        }
    }
}

/// Runs one round of T-DRV-2 ([`crate::drv2`]) for `release`, with its unpacked x64 WinDivert
/// files in `windivert`, writing its evidence to `out/T-DRV-2/evidence.json`.
///
/// The round reads the mode of the Windows Driver Policy just before the verification, and
/// verifies, loads and opens nothing unless it is `enforcement`; the files must be those of
/// `release`. No doctor report is taken. The report's message starts with the release's name
/// and the round's outcome, and its ID is `T-DRV-2`.
///
/// `vm` is the proof that this process runs inside the test VM, as for [`t_drv_1`]. A missing
/// `windivert` is an error, and nothing is loaded.
///
/// Outside Windows, and in the tests of this library, the part that loads the driver does not
/// exist and the report is an error.
pub fn t_drv_2(
    vm: &InTestVm,
    windivert: Option<&Path>,
    release: &'static DriverPins,
    out: &Path,
) -> TestReport {
    // The proof is the point of the parameter; the key it names goes into nothing.
    let _: &InTestVm = vm;
    #[cfg(all(windows, not(test)))]
    {
        real::run(Mode::Enforcement(release), windivert, None, out)
    }
    #[cfg(not(all(windows, not(test))))]
    {
        let _ = (windivert, out);
        TestReport {
            id: drv2::ID.to_owned(),
            result: TestResult::Error,
            duration_s: 0.0,
            message: Some(enforcement_message(
                release.name,
                drv2::Outcome::Error.name(),
                "T-DRV-2 loads the WinDivert driver: that part is built only into the library \
                 for Windows, and never into the library's own tests",
            )),
            artefacts: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests;
