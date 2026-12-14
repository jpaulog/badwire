// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs a Windows tool from `System32`, by absolute path, with a time limit.

use std::io::Read as _;
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Runs `%SystemRoot%\System32\<program>` with `args`, stdin closed and stderr discarded, and
/// waits at most `timeout`. Returns its exit status and standard output; a program that does
/// not exit in time is killed and reported as an error.
pub(crate) fn run_system32(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<(ExitStatus, Vec<u8>), String> {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let path = PathBuf::from(root).join("System32").join(program);
    let mut child = Command::new(&path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("could not start {}: {error}", path.display()))?;
    // The output is read on a thread, so a full pipe cannot stall the wait below.
    let reader = child.stdout.take().map(|mut stdout| {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = stdout.read_to_end(&mut bytes);
            bytes
        })
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program} gave no answer within {} s", timeout.as_secs()));
            }
            Err(error) => {
                let _ = child.kill();
                return Err(format!("waiting for {program}: {error}"));
            }
        }
    };
    let bytes = reader.and_then(|reader| reader.join().ok()).unwrap_or_default();
    Ok((status, bytes))
}
