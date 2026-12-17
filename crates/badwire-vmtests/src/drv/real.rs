// SPDX-License-Identifier: MIT OR Apache-2.0
//! T-DRV-1 on the real machine: `badwire-divert` for the files and the driver, and the helpers
//! of the parent module for `sc.exe`, the signers, the registry and the evidence file.
//!
//! This module is compiled only into the Windows library outside `cfg(test)`. Its entry,
//! [`run`], is reached only from [`super::t_drv_1`] and [`super::t_drv_2`], which take the proof
//! of the test VM.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use badwire_divert::windivert::{
    self, FileDigest, Handle, Layer, LoadError, OpenFlags, Param, PinPolicy, Verified, VerifyError,
    Win32Error, WinDivert,
};

use badwire_doctor::checks::CITOOL_TIMEOUT;
use badwire_doctor::host::{command, registry};

use super::{
    DOCTOR_TIMEOUT, EVIDENCE_FILE, Evidence, KeyState, Library, Machine, Mode, Opened, SERVICE_KEY,
    Tool, collect_signers, enforcement_message, key_state, report, run_steps, sc_exe,
    variant_message, write_evidence, write_synced,
};
use crate::doctor::Moment;
use crate::report::{TestReport, TestResult};

/// The real machine.
struct Windows {
    started: Instant,
    /// Where the evidence goes.
    evidence: PathBuf,
    /// Where the report of doctor goes.
    doctor: PathBuf,
}

impl Machine for Windows {
    type Verified = Verified;
    type Library = WinDivert;

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn sleep(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }

    fn sc(&mut self, args: &[&str]) -> Result<Tool, String> {
        sc_exe(args)
    }

    fn service_key(&mut self) -> KeyState {
        key_state(registry::hklm_presence(SERVICE_KEY, "DeleteFlag"))
    }

    fn digest(&mut self, path: &Path) -> Result<FileDigest, String> {
        windivert::sha256_file(path).map_err(|error| error.to_string())
    }

    fn authenticode(&mut self, path: &Path) -> Result<(), Win32Error> {
        windivert::authenticode(path)
    }

    fn signers(&mut self, folder: &Path) -> Result<serde_json::Value, String> {
        collect_signers(folder)
    }

    fn verify(
        &mut self,
        folder: &Path,
        policy: &PinPolicy<'static>,
    ) -> Result<Verified, VerifyError> {
        // The steps choose the pins; nothing is decided here.
        windivert::verify(folder, policy)
    }

    fn release(&self, verified: &Verified) -> Option<&'static str> {
        verified.release()
    }

    fn dll_signature(&self, verified: &Verified) -> Result<(), Win32Error> {
        verified.dll_signature()
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "T-DRV-1 is the test that loads the driver: this is reached only from \
                  `t_drv_1`, with the proof that the process runs inside the test VM \
                  (clippy.toml)"
    )]
    fn load(&mut self, verified: &Verified) -> Result<WinDivert, LoadError> {
        WinDivert::load(verified)
    }

    fn doctor(&mut self, program: &Path) -> Result<Tool, String> {
        let (status, bytes) = command::run(program, &["doctor", "--json"], DOCTOR_TIMEOUT)
            .map_err(|error| error.to_string())?;
        Ok(Tool { exit_code: status.code(), output: command::text(&bytes) })
    }

    fn save_doctor(&mut self, text: &str) -> Result<(), String> {
        write_synced(&self.doctor, text)
    }

    fn citool(&mut self) -> Result<Tool, String> {
        // Only reads: `-lp` lists the policies, as `badwire doctor` does.
        let path = command::system32("CiTool.exe").map_err(|error| error.to_string())?;
        if !path.is_file() {
            return Err(format!("{} was not found", path.display()));
        }
        let (status, bytes) = command::run(&path, &["-lp", "-json"], CITOOL_TIMEOUT)
            .map_err(|error| error.to_string())?;
        Ok(Tool { exit_code: status.code(), output: command::text(&bytes) })
    }

    fn save(&mut self, evidence: &Evidence) -> Result<(), String> {
        write_evidence(&self.evidence, evidence)
    }
}

impl Library for WinDivert {
    type Handle<'a> = Handle<'a>;

    fn open_existing(&self) -> Result<Handle<'_>, Win32Error> {
        // The same call as `open` below with NO_INSTALL added, which `open_existing` does.
        WinDivert::open_existing(self, c"false", Layer::Network, 0, OpenFlags::SNIFF)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "T-DRV-1 is the test that installs and starts the driver: a library exists \
                  only after `load`, which is reached only inside the test VM (clippy.toml)"
    )]
    fn open(&self) -> Result<Handle<'_>, Win32Error> {
        // SNIFF with a filter that matches nothing: the handle gets no packet and diverts none.
        WinDivert::open(self, c"false", Layer::Network, 0, OpenFlags::SNIFF)
    }
}

impl Opened for Handle<'_> {
    fn version_major(&self) -> Result<u64, Win32Error> {
        self.param(Param::VersionMajor)
    }

    fn version_minor(&self) -> Result<u64, Win32Error> {
        self.param(Param::VersionMinor)
    }

    fn close(self) -> Result<(), Win32Error> {
        Handle::close(self)
    }
}

/// Runs the steps as `mode` says and writes the evidence to `out/<ID>/evidence.json`, `<ID>`
/// being `T-DRV-1` or `T-DRV-2`, and in a normal run of T-DRV-1 what doctor printed while the
/// handle was open to `out/T-DRV-1/doctor-during.json`. A variant run and a round of T-DRV-2 run
/// no doctor and write no such report.
pub(super) fn run(
    mode: Mode,
    windivert: Option<&Path>,
    badwire: Option<&Path>,
    out: &Path,
) -> TestReport {
    let started = Instant::now();
    let id = mode.id();
    let dir = out.join(id);
    if let Err(error) = fs::create_dir_all(&dir) {
        // Without a place for the evidence, nothing is loaded.
        let message =
            format!("could not create {}: {error}; the driver was not loaded", dir.display());
        // Nothing was verified yet; a variant run's message still says that it is one, and a
        // round's names its release.
        let message = match mode {
            Mode::Normal => message,
            Mode::Variant => variant_message(None, &message),
            Mode::Enforcement(release) => enforcement_message(release.name, "error", &message),
        };
        return TestReport {
            id: id.to_owned(),
            result: TestResult::Error,
            duration_s: started.elapsed().as_secs_f64(),
            message: Some(message),
            artefacts: Vec::new(),
        };
    }
    let during = Moment::During.file();
    let mut machine =
        Windows { started, evidence: dir.join(EVIDENCE_FILE), doctor: dir.join(during) };
    let evidence = run_steps(&mut machine, windivert, badwire, mode);
    let mut artefacts = Vec::new();
    if machine.evidence.is_file() {
        artefacts.push(format!("{id}/{EVIDENCE_FILE}"));
    }
    if machine.doctor.is_file() {
        artefacts.push(format!("{id}/{during}"));
    }
    report(&evidence, started.elapsed().as_secs_f64(), artefacts)
}
