// SPDX-License-Identifier: MIT OR Apache-2.0
//! The probe's steps, in order: check the folder, hash and inspect both files, check that no
//! WinDivert service is registered, load the DLL, open, read the version, close. Each step that
//! fails ends the run with what was learnt so far.

use std::path::Path;

use crate::authenticode;
use crate::hash::sha256_file;
use crate::paths::{self, Targets};
use crate::report::{
    CloseReport, DriverVersionReport, FileReport, LoadReport, Outcome, Report, SCHEMA_VERSION,
    ServiceReport, open_report,
};
use crate::sys::{self, Param, ServiceKey, WinDivert};
use crate::winerr;

/// The service name WinDivert 2.x installs its driver under (`WINDIVERT_DEVICE_NAME`).
const SERVICE_NAME: &str = "WinDivert";

/// Runs the probe on `folder`. Only [`open_and_close`] touches the driver.
pub(crate) fn run(folder: &Path) -> Report {
    let mut report = Report {
        schema_version: SCHEMA_VERSION,
        probe_version: env!("CARGO_PKG_VERSION"),
        outcome: Outcome::NotAttempted,
        folder: folder.display().to_string(),
        files: Vec::new(),
        problems: Vec::new(),
        windivert_service: None,
        load: None,
        open: None,
        driver_version: None,
        close: None,
    };
    let targets = match paths::resolve(folder) {
        Ok(targets) => targets,
        Err(problem) => {
            report.problems.push(problem);
            return report;
        }
    };
    report.folder = targets.folder.display().to_string();
    // Hash and inspect before loading, so the report is complete whatever the load does.
    report.files = vec![inspect_file("dll", &targets.dll), inspect_file("sys", &targets.sys)];
    report.problems = problems(&report.files);
    if !report.problems.is_empty() {
        return report;
    }
    let (service, problem) = service_check(sys::service_key(SERVICE_NAME));
    report.windivert_service = Some(service);
    if let Some(problem) = problem {
        report.problems.push(problem);
        return report;
    }
    open_and_close(&targets, &mut report);
    report
}

/// The `WinDivert` service as found, and why it stops the probe, if it does. A registered
/// service, or one that cannot be read, stops it: `WinDivertOpen` would start or use that
/// service's driver, not the one in the folder, and the result would describe the wrong file.
pub(crate) fn service_check(
    found: Result<Option<ServiceKey>, u32>,
) -> (ServiceReport, Option<String>) {
    match found {
        Ok(None) => (ServiceReport { registered: false, image_path: None, error: None }, None),
        Ok(Some(key)) => {
            let shown = key.image_path.as_deref().unwrap_or("(no ImagePath)");
            let problem = format!(
                "a {SERVICE_NAME} service is already registered (ImagePath {shown}); WinDivertOpen \
                 would use its driver instead of the files in the folder. Restore a clean machine \
                 first."
            );
            (
                ServiceReport { registered: true, image_path: key.image_path, error: None },
                Some(problem),
            )
        }
        Err(code) => {
            let error = winerr::describe(code);
            let problem = format!(
                "cannot tell whether a {SERVICE_NAME} service is registered: {} ({})",
                error.message, error.hex
            );
            (
                ServiceReport { registered: false, image_path: None, error: Some(error) },
                Some(problem),
            )
        }
    }
}

/// Hashes one file and reads its signatures.
pub(crate) fn inspect_file(role: &'static str, path: &Path) -> FileReport {
    let mut file = FileReport {
        role,
        path: path.display().to_string(),
        size: None,
        sha256: None,
        read_error: None,
        authenticode: None,
    };
    match sha256_file(path) {
        Ok(digest) => {
            file.size = Some(digest.size);
            file.sha256 = Some(digest.sha256);
            file.authenticode = Some(authenticode::inspect(path));
        }
        Err(error) => file.read_error = Some(error.to_string()),
    }
    file
}

/// Why the files do not allow an open. A missing driver file is a reason not to open: WinDivert
/// would register its driver service, fail to start it and leave the service behind, pointing
/// at a file that does not exist.
pub(crate) fn problems(files: &[FileReport]) -> Vec<String> {
    files
        .iter()
        .filter_map(|file| {
            file.read_error.as_ref().map(|error| format!("cannot read {}: {error}", file.path))
        })
        .collect()
}

/// Loads `WinDivert.dll`, opens one handle, reads the version and closes the handle.
fn open_and_close(targets: &Targets, report: &mut Report) {
    let library = match WinDivert::load(&targets.dll) {
        Ok(library) => library,
        Err(error) => {
            report.outcome = Outcome::LoadFailed;
            report.load = Some(LoadReport {
                ok: false,
                failed_step: Some(error.step),
                error: Some(winerr::describe(error.code)),
            });
            return;
        }
    };
    report.load = Some(LoadReport { ok: true, failed_step: None, error: None });
    let handle = match library.open_network_sniff_false() {
        Ok(handle) => handle,
        Err(code) => {
            report.outcome = Outcome::OpenFailed;
            report.open = Some(open_report(Some(winerr::describe_open(code))));
            return;
        }
    };
    report.outcome = Outcome::Opened;
    report.open = Some(open_report(None));
    let major = handle.get_param(Param::VersionMajor);
    let minor = handle.get_param(Param::VersionMinor);
    report.driver_version = Some(DriverVersionReport {
        major: major.ok(),
        minor: minor.ok(),
        major_error: major.err().map(winerr::describe),
        minor_error: minor.err().map(winerr::describe),
    });
    let closed = handle.close();
    report.close =
        Some(CloseReport { ok: closed.is_ok(), error: closed.err().map(winerr::describe) });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every test here stops before the load: none of them loads WinDivert.dll.
    fn empty_folder(name: &str) -> std::path::PathBuf {
        let folder =
            std::env::temp_dir().join(format!("driver-probe-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn a_folder_without_the_files_is_not_attempted() {
        let folder = empty_folder("empty");
        let report = run(&folder);
        std::fs::remove_dir_all(&folder).unwrap();
        assert_eq!(report.outcome, Outcome::NotAttempted);
        assert_eq!(report.files.len(), 2);
        assert_eq!(report.files[0].role, "dll");
        assert_eq!(report.files[1].role, "sys");
        assert!(report.files.iter().all(|file| file.read_error.is_some()));
        assert!(report.files.iter().all(|file| file.authenticode.is_none()));
        assert_eq!(report.problems.len(), 2);
        assert_eq!(report.load, None);
        assert_eq!(report.open, None);
    }

    #[test]
    fn a_missing_driver_file_alone_stops_the_probe() {
        let folder = empty_folder("nosys");
        // A stand-in that is never loaded: the probe stops because WinDivert64.sys is missing.
        std::fs::write(folder.join("WinDivert.dll"), b"not a dll").unwrap();
        let report = run(&folder);
        std::fs::remove_dir_all(&folder).unwrap();
        assert_eq!(report.outcome, Outcome::NotAttempted);
        assert_eq!(report.files[0].size, Some(9));
        assert!(report.files[0].authenticode.is_some());
        assert!(report.files[1].read_error.is_some());
        assert_eq!(report.problems.len(), 1);
        assert!(report.problems[0].contains("WinDivert64.sys"), "{:?}", report.problems);
        assert_eq!(report.load, None);
    }

    #[test]
    fn an_unusable_folder_is_not_attempted() {
        let report = run(Path::new(r"\\?\C:\spike"));
        assert_eq!(report.outcome, Outcome::NotAttempted);
        assert!(report.files.is_empty());
        assert_eq!(report.problems.len(), 1);
        let value: serde_json::Value = serde_json::from_str(&report.to_json(false)).unwrap();
        assert_eq!(value["outcome"], "not_attempted");
        assert_eq!(value["schema_version"], 1);
    }

    #[test]
    fn no_registered_service_lets_the_probe_go_on() {
        let (service, problem) = service_check(Ok(None));
        assert_eq!(service, ServiceReport { registered: false, image_path: None, error: None });
        assert_eq!(problem, None);
    }

    #[test]
    fn a_registered_service_stops_the_probe() {
        let path = r"\??\C:\work\WinDivert-2.2.2-A\x64\WinDivert64.sys".to_owned();
        let (service, problem) =
            service_check(Ok(Some(ServiceKey { image_path: Some(path.clone()) })));
        assert!(service.registered);
        assert_eq!(service.image_path, Some(path.clone()));
        let problem = problem.unwrap();
        assert!(problem.contains(&path), "{problem}");
        let (service, problem) = service_check(Ok(Some(ServiceKey { image_path: None })));
        assert!(service.registered);
        assert!(problem.unwrap().contains("no ImagePath"));
    }

    #[test]
    fn an_unreadable_service_key_stops_the_probe() {
        let (service, problem) = service_check(Err(5));
        assert!(!service.registered);
        assert_eq!(service.error.map(|error| error.code), Some(5));
        assert!(problem.unwrap().contains("0x00000005"));
    }

    #[test]
    fn problems_name_each_unreadable_file() {
        let files = vec![
            inspect_file("dll", Path::new(r"C:\driver-probe-no-such-folder-7f3a\WinDivert.dll")),
            inspect_file("sys", Path::new(r"C:\driver-probe-no-such-folder-7f3a\WinDivert64.sys")),
        ];
        let problems = problems(&files);
        assert_eq!(problems.len(), 2);
        assert!(problems[0].contains("WinDivert.dll"));
        assert!(problems[1].contains("WinDivert64.sys"));
    }
}
