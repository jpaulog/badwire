// SPDX-License-Identifier: MIT OR Apache-2.0
//! The real machine of `badwire doctor`: `badwire-divert` for the files and the loaded driver,
//! and the queries of [`crate::host`] for the rest.
//!
//! This module is compiled only into the Windows library outside `cfg(test)`. Every method
//! reads; the one that can reach the driver, [`Host::loaded_version`], is called by
//! [`crate::checks::run`] only when the `WinDivert` service already runs, and opens its handle
//! with `WINDIVERT_FLAG_NO_INSTALL`.

use std::path::{Path, PathBuf};

use badwire_divert::windivert::{
    self, FileDigest, Layer, OpenFlags, Param, PinPolicy, Verified, VerifyError, Win32Error,
    WinDivert,
};

use crate::checks::CITOOL_TIMEOUT;
use crate::checks::{
    CODE_INTEGRITY_LOG, CiTool, EVENT_AUDITED, EVENT_BLOCKED, EVENT_LIMIT, Host, VersionRead,
};
use crate::host::service::{self, Tool, WINDIVERT_SERVICE};
use crate::host::{architecture, command, elevation, event_log};

/// The program that lists the App Control policies, under `System32`.
const CITOOL: &str = "CiTool.exe";

/// The real machine.
pub(crate) struct Windows;

impl Host for Windows {
    type Verified = Verified;

    fn elevated(&mut self) -> Result<bool, String> {
        elevation::elevated()
    }

    fn native_architecture(&mut self) -> Result<String, String> {
        architecture::native()
    }

    fn program_folder(&mut self) -> Result<PathBuf, String> {
        let program = std::env::current_exe().map_err(|error| error.to_string())?;
        program
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| format!("{} has no folder", program.display()))
    }

    fn digest(&mut self, path: &Path) -> Result<FileDigest, String> {
        windivert::sha256_file(path).map_err(|error| error.to_string())
    }

    fn authenticode(&mut self, path: &Path) -> Result<(), Win32Error> {
        windivert::authenticode(path)
    }

    fn verify(&mut self, folder: &Path) -> Result<Verified, VerifyError> {
        windivert::verify(folder, &PinPolicy::default())
    }

    fn release(&self, verified: &Verified) -> Option<&'static str> {
        verified.release()
    }

    fn service(&mut self) -> Result<Tool, String> {
        service::query(WINDIVERT_SERVICE)
    }

    fn loaded_version(&mut self, verified: &Verified) -> VersionRead {
        // The expectation is on this statement alone: an `open` without NO_INSTALL anywhere
        // in this function stays a lint error.
        #[expect(
            clippy::disallowed_methods,
            reason = "doctor loads the verified library only to read the version of a driver \
                      that already runs: `checks::run` calls this only after `sc.exe query` \
                      reported the WinDivert service as RUNNING, and the handle is opened with \
                      NO_INSTALL, so nothing is installed or started (clippy.toml)"
        )]
        let loaded = WinDivert::load(verified);
        let library = match loaded {
            Ok(library) => library,
            Err(error) => return VersionRead::NotLoaded(error.to_string()),
        };
        // SNIFF with a filter that matches nothing: the handle gets no packet and diverts
        // none. `open_existing` adds NO_INSTALL: without a loaded driver the open fails.
        let handle = match library.open_existing(c"false", Layer::Network, 0, OpenFlags::SNIFF) {
            Ok(handle) => handle,
            Err(error) => return VersionRead::OpenFailed(error),
        };
        let major = handle.param(Param::VersionMajor);
        let minor = handle.param(Param::VersionMinor);
        let close = handle.close();
        VersionRead::Opened { major, minor, close }
    }

    fn citool(&mut self) -> CiTool {
        let path = match command::system32(CITOOL) {
            Ok(path) => path,
            Err(problem) => return CiTool::Failed(problem),
        };
        if !path.is_file() {
            return CiTool::Missing(path.display().to_string());
        }
        match command::run(&path, &["-lp", "-json"], CITOOL_TIMEOUT) {
            Ok((status, bytes)) => {
                CiTool::Ran { exit_code: status.code(), stdout: command::text(&bytes) }
            }
            Err(problem) => CiTool::Failed(problem),
        }
    }

    fn code_integrity_events(&mut self) -> Result<String, String> {
        event_log::query(CODE_INTEGRITY_LOG, &[EVENT_AUDITED, EVENT_BLOCKED], EVENT_LIMIT)
    }
}
