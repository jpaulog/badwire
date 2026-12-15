// SPDX-License-Identifier: MIT OR Apache-2.0
//! The release build of the binaries that run in the VM, with a static C runtime (section 12:
//! the VM has no build tools, and so no Visual C++ runtime either).
//!
//! The build has a target folder of its own, `target/vm-build`, and an explicit `--target`, so
//! it never invalidates the developer's or CI's own build, and the static runtime flag reaches
//! only the target binaries, not build scripts or procedural macros. The flag is passed in
//! `CARGO_ENCODED_RUSTFLAGS`, which takes precedence over a `RUSTFLAGS` the developer may have
//! set; the workspace's default build is unchanged.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::pe;
use crate::process::{self, Ended};

/// The VM's target: Windows on x86-64. The specification refuses ARM64.
pub(crate) const VM_TARGET: &str = "x86_64-pc-windows-msvc";

/// The packages built for the VM.
pub(crate) const PACKAGES: [&str; 3] = ["badwire-probe", "badwire-vmtests", "badwire-cli"];

/// The executables copied into the VM. The probe stays first: the harness runs the host's part
/// of a test with the first of them. `badwire.exe` is there for `badwire doctor`.
pub(crate) const BINARIES: [&str; 3] = ["badwire-probe.exe", "badwire-vmtests.exe", "badwire.exe"];

/// The flag that links the C runtime statically.
pub(crate) const STATIC_CRT: &str = "-Ctarget-feature=+crt-static";

/// Time limit of the build.
pub(crate) const BUILD_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// The most bytes of the build's output kept per stream.
const BUILD_OUTPUT_LIMIT: usize = 16 * 1024 * 1024;

/// The root of the workspace that contains this xtask.
pub(crate) fn workspace_root() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir.parent().unwrap_or(manifest_dir).to_path_buf()
}

/// The folder the build writes the executables to.
pub(crate) fn output_dir(workspace: &Path) -> PathBuf {
    workspace.join("target").join("vm-build").join(VM_TARGET).join("release")
}

/// The `cargo build` command for the VM binaries.
pub(crate) fn command(cargo: &OsString, workspace: &Path) -> Command {
    let mut command = Command::new(cargo);
    command
        .current_dir(workspace)
        .args(["build", "--release", "--locked", "--target", VM_TARGET, "--target-dir"])
        .arg(workspace.join("target").join("vm-build"));
    for package in PACKAGES {
        command.args(["--package", package]);
    }
    command.env("CARGO_ENCODED_RUSTFLAGS", STATIC_CRT);
    command
}

/// The executables a finished build produced, each checked to import no C runtime DLL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Built {
    /// Absolute paths of [`BINARIES`], in that order.
    pub(crate) files: Vec<PathBuf>,
    /// The DLLs each imports, for the build log.
    pub(crate) imports: Vec<(String, Vec<String>)>,
}

/// Checks that none of `files` imports a C runtime DLL.
pub(crate) fn verify_static(files: &[PathBuf]) -> Result<Vec<(String, Vec<String>)>, String> {
    let mut all = Vec::new();
    for file in files {
        let name = file.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let bytes = std::fs::read(file)
            .map_err(|error| format!("could not read {}: {error}", file.display()))?;
        let dlls = pe::imported_dlls(&bytes).map_err(|error| format!("{name}: {error}"))?;
        let runtime: Vec<&String> = dlls.iter().filter(|dll| pe::is_c_runtime(dll)).collect();
        if !runtime.is_empty() {
            let runtime: Vec<&str> = runtime.iter().map(|dll| dll.as_str()).collect();
            return Err(format!(
                "{name} imports the C runtime ({}), which the VM does not have; the static \
                 runtime flag {STATIC_CRT} did not take effect",
                runtime.join(", ")
            ));
        }
        all.push((name, dlls));
    }
    Ok(all)
}

/// Runs the build, writes its output to `log`, and checks the executables.
pub(crate) fn build(log: &Path) -> Result<Built, String> {
    if !cfg!(windows) {
        return Err(String::from("the VM binaries are built on the Windows host"));
    }
    let workspace = workspace_root();
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
    let mut command = command(&cargo, &workspace);
    let ran = process::run_bounded(&mut command, BUILD_TIMEOUT, BUILD_OUTPUT_LIMIT)?;
    // After a timeout, the report of the script that ended cargo's process tree goes here too.
    let kill = ran
        .kill
        .as_deref()
        .map(|kill| format!("\n--- the build's process tree was ended: {kill}\n"))
        .unwrap_or_default();
    let text = format!(
        "$ cargo build --release --locked --target {VM_TARGET} --target-dir target/vm-build \
         --package {} (CARGO_ENCODED_RUSTFLAGS={STATIC_CRT})\n{}{}{kill}",
        PACKAGES.join(" --package "),
        ran.stdout.text(),
        ran.stderr.text()
    );
    let _ = std::fs::write(log, &text);
    match ran.ended {
        Ended::TimedOut => {
            return Err(format!(
                "the build did not finish within {} min",
                BUILD_TIMEOUT.as_secs() / 60
            ));
        }
        Ended::Exited { code: Some(0) } => {}
        Ended::Exited { code } => {
            let last = ran
                .stderr
                .text()
                .lines()
                .rev()
                .find(|line| line.trim_start().starts_with("error"))
                .map(str::to_owned)
                .unwrap_or_else(|| format!("exit code {code:?}"));
            return Err(format!("the build failed: {last}"));
        }
    }
    let dir = output_dir(&workspace);
    let files: Vec<PathBuf> = BINARIES.iter().map(|name| dir.join(name)).collect();
    let imports = verify_static(&files)?;
    let mut summary = String::from("\nImports of the VM binaries (no C runtime DLL may appear):\n");
    for (name, dlls) in &imports {
        summary.push_str(&format!("  {name}: {}\n", dlls.join(", ")));
    }
    if let Ok(mut file) = std::fs::OpenOptions::new().append(true).open(log) {
        use std::io::Write as _;
        let _ = file.write_all(summary.as_bytes());
    }
    Ok(Built { files, imports })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_build_uses_its_own_target_folder_and_the_static_runtime_flag() {
        let workspace = Path::new("/repo");
        let command = command(&OsString::from("cargo"), workspace);
        let args: Vec<String> =
            command.get_args().map(|arg| arg.to_string_lossy().into_owned()).collect();
        let joined = args.join(" ");
        assert!(joined.starts_with("build --release --locked --target x86_64-pc-windows-msvc"));
        assert!(joined.contains("--target-dir"));
        assert!(args.iter().any(|arg| arg.ends_with("vm-build")));
        assert!(
            joined.ends_with(
                "--package badwire-probe --package badwire-vmtests --package badwire-cli"
            )
        );
        // One executable for each package, the probe first.
        assert_eq!(BINARIES, ["badwire-probe.exe", "badwire-vmtests.exe", "badwire.exe"]);
        let env: Vec<(String, String)> = command
            .get_envs()
            .filter_map(|(key, value)| {
                Some((key.to_string_lossy().into_owned(), value?.to_string_lossy().into_owned()))
            })
            .collect();
        assert_eq!(env, [(String::from("CARGO_ENCODED_RUSTFLAGS"), String::from(STATIC_CRT))]);
        assert!(output_dir(workspace).ends_with("target/vm-build/x86_64-pc-windows-msvc/release"));
    }

    #[test]
    fn a_missing_binary_is_an_error() {
        let error = verify_static(&[PathBuf::from("does-not-exist.exe")]).unwrap_err();
        assert!(error.starts_with("could not read does-not-exist.exe"), "{error}");
    }

    /// The test binary links the C runtime dynamically, so the check refuses it.
    #[cfg(windows)]
    #[test]
    fn a_binary_with_the_dynamic_runtime_is_refused() {
        let error = verify_static(&[std::env::current_exe().unwrap()]).unwrap_err();
        assert!(error.contains("imports the C runtime"), "{error}");
    }
}
