// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs a Windows tool from `System32`, by absolute path, with a time limit.
//!
//! The Windows folder is read from the registry
//! (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, value `SystemRoot`), never from the
//! environment, where whoever starts the process could point `SystemRoot` at a folder of their
//! own. It must be an absolute drive path whose last folder is `Windows`, and it is read once.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use crate::registry::{self, Read};

/// The key that holds the Windows folder as `SystemRoot`.
const CURRENT_VERSION: &str = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";

/// `text` as the Windows folder, if it is an absolute drive path (`X:\...`) whose last folder is
/// `Windows`, in any case, with no empty, `.` or `..` part and none of `/ : * ? " < > |` or a
/// control character after the drive; otherwise why not.
pub(crate) fn checked_windows_folder(text: &str) -> Result<PathBuf, String> {
    let refused = || Err(format!("the Windows folder {text:?} is not an absolute path to Windows"));
    let mut chars = text.chars();
    let drive = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.next() == Some(':')
        && chars.next() == Some('\\');
    let Some(rest) = text.get(3..).filter(|_| drive) else {
        return refused();
    };
    let rest = rest.strip_suffix('\\').unwrap_or(rest);
    let bad_char = |c: char| c.is_control() || "/:*?\"<>|".contains(c);
    let parts: Vec<&str> = rest.split('\\').collect();
    let well_formed = parts.iter().all(|part| {
        !part.is_empty() && *part != "." && *part != ".." && !part.chars().any(bad_char)
    });
    match parts.last() {
        Some(last) if well_formed && last.eq_ignore_ascii_case("Windows") => {
            Ok(PathBuf::from(text))
        }
        _ => refused(),
    }
}

/// The Windows folder, read from the registry the first time and kept.
fn windows_folder() -> Result<&'static Path, String> {
    static FOLDER: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    let folder = FOLDER.get_or_init(|| match registry::hklm_sz(CURRENT_VERSION, "SystemRoot") {
        Read::Text(text) => checked_windows_folder(&text),
        Read::NoKey | Read::NoValue => Err(format!(
            "HKLM\\{CURRENT_VERSION} holds no SystemRoot: the Windows folder is unknown"
        )),
        Read::Failed(why) => Err(format!("the Windows folder is unknown: {why}")),
    });
    folder.as_deref().map_err(Clone::clone)
}

/// Runs `<Windows folder>\System32\<program>` with `args`, stdin closed and stderr discarded,
/// and waits at most `timeout` for it to exit and for its output to end. Returns its exit status
/// and standard output; a program that does not exit in time is killed and reported as an
/// error, and so is output that a process it started holds open past the time limit.
pub(crate) fn run_system32(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<(ExitStatus, Vec<u8>), String> {
    let path = windows_folder()?.join("System32").join(program);
    let mut child = Command::new(&path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("could not start {}: {error}", path.display()))?;
    let deadline = Instant::now() + timeout;
    // The output is read on a thread, so a full pipe cannot stall the wait below, and comes back
    // over a channel, so that waiting for it has a time limit too.
    let (sender, output) = mpsc::channel();
    if let Some(mut stdout) = child.stdout.take() {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = stdout.read_to_end(&mut bytes);
            let _ = sender.send(bytes);
        });
    }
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
    let bytes = output_by(&output, deadline, program, timeout)?;
    Ok((status, bytes))
}

/// The output that the reader thread sends on `output`, waited for until `deadline`. If it has
/// not come by then (a process that `program` started may still hold the pipe open), or the
/// thread ended without sending it, that is an error. The thread is left behind in the first
/// case; it ends when the pipe closes.
fn output_by(
    output: &Receiver<Vec<u8>>,
    deadline: Instant,
    program: &str,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    match output.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(bytes) => Ok(bytes),
        Err(RecvTimeoutError::Timeout) => Err(format!(
            "{program} exited, but its output did not end within {} s",
            timeout.as_secs()
        )),
        Err(RecvTimeoutError::Disconnected) => {
            Err(format!("the output of {program} could not be read"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_absolute_path_to_a_windows_folder_is_taken() {
        for good in ["C:\\Windows", "C:\\WINDOWS", "d:\\windows\\", "E:\\OS\\Windows"] {
            assert_eq!(checked_windows_folder(good), Ok(PathBuf::from(good)), "{good}");
        }
        for bad in [
            "",
            "C:",
            "C:\\",
            "Windows",
            "\\Windows",
            "\\\\server\\share\\Windows",
            "C:Windows",
            "C:/Windows",
            "C:\\Temp",
            "C:\\Windows\\System32",
            "C:\\Windows\\..\\Windows\\..\\Temp\\Windows\\..",
            "C:\\x\\..\\Windows",
            "C:\\.\\Windows",
            "C:\\\\Windows",
            "C:\\x:y\\Windows",
            "C:\\Windows\n",
            "1:\\Windows",
            "%SystemRoot%",
        ] {
            assert!(checked_windows_folder(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn output_that_does_not_end_by_the_deadline_is_an_error() {
        let limit = Duration::from_millis(50);
        // The sender is held and sends nothing, as a pipe that a grandchild keeps open.
        let (sender, output) = mpsc::channel::<Vec<u8>>();
        let started = Instant::now();
        let error = output_by(&output, started + limit, "x.exe", limit).unwrap_err();
        assert!(error.starts_with("x.exe exited, but its output did not end"), "{error}");
        assert!(started.elapsed() >= limit);
        // Sent in time: taken.
        sender.send(b"out".to_vec()).unwrap();
        assert_eq!(output_by(&output, Instant::now() + limit, "x.exe", limit), Ok(b"out".to_vec()));
        // A reader that ended without sending: an error, not empty output.
        drop(sender);
        assert!(output_by(&output, Instant::now() + limit, "x.exe", limit).is_err());
    }

    /// The Windows folder of this machine, from the registry. It only reads.
    #[cfg(windows)]
    #[test]
    fn the_real_windows_folder_is_read_from_the_registry() {
        let folder = windows_folder().unwrap();
        assert!(folder.join("System32").join("whoami.exe").is_file(), "{}", folder.display());
    }
}
