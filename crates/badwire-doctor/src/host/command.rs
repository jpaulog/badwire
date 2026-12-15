// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs a program by absolute path with a time limit; a Windows tool is run from `System32`.
//!
//! The Windows folder is read from the registry
//! (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, value `SystemRoot`), never from the
//! environment, where whoever starts the process could point `SystemRoot` at a folder of their
//! own. It must be an absolute drive path whose last folder is `Windows`, and it is read once.

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use super::registry::{self, Read};
use crate::error::CommandError;

/// The key that holds the Windows folder as `SystemRoot`.
pub(crate) const CURRENT_VERSION: &str = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";

/// `text` as the Windows folder, if it is an absolute drive path (`X:\...`) whose last folder is
/// `Windows`, in any case, with no empty, `.` or `..` part and none of `/ : * ? " < > |` or a
/// control character after the drive; otherwise why not.
pub fn checked_windows_folder(text: &str) -> Result<PathBuf, CommandError> {
    let refused = || Err(CommandError::WindowsFolder(text.to_owned()));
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
fn windows_folder() -> Result<&'static Path, CommandError> {
    static FOLDER: OnceLock<Result<PathBuf, CommandError>> = OnceLock::new();
    let folder = FOLDER.get_or_init(|| match registry::hklm_sz(CURRENT_VERSION, "SystemRoot") {
        Read::Text(text) => checked_windows_folder(&text),
        Read::NoKey | Read::NoValue => Err(CommandError::NoSystemRoot),
        Read::Failed(why) => Err(CommandError::Registry(why)),
    });
    folder.as_deref().map_err(Clone::clone)
}

/// The absolute path of `program` under `System32` of the Windows folder that the registry
/// names. Whether the file exists is not looked at.
pub fn system32(program: &str) -> Result<PathBuf, CommandError> {
    Ok(windows_folder()?.join("System32").join(program))
}

/// Runs `<Windows folder>\System32\<program>` with `args`, as [`run`] does.
pub fn run_system32(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<(ExitStatus, Vec<u8>), CommandError> {
    run(&system32(program)?, args, timeout)
}

/// Runs the program at `path` with `args`, stdin closed and stderr discarded, and waits at
/// most `timeout` for it to exit, and then up to [`OUTPUT_GRACE`] longer for its output to end.
/// Returns its exit status and standard output; a program that does not exit in time is killed
/// and reported as an error, and so is output that a process it started holds open past that,
/// or output that could not be read.
///
/// `path` is given to the system as it is: pass an absolute path, so that nothing is looked for
/// in the current directory or on `PATH`.
pub fn run(
    path: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<(ExitStatus, Vec<u8>), CommandError> {
    let program = path
        .file_name()
        .map_or_else(|| path.display().to_string(), |name| name.to_string_lossy().into_owned());
    let program = program.as_str();
    let mut child = Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| CommandError::Start {
            path: path.to_path_buf(),
            error: error.to_string(),
        })?;
    let deadline = Instant::now() + timeout;
    // The output is read on a thread, so a full pipe cannot stall the wait below, and comes back
    // over a channel, so that waiting for it has a time limit too.
    let (sender, output) = mpsc::channel();
    if let Some(stdout) = child.stdout.take() {
        let reader = thread::Builder::new().spawn(move || {
            let _ = sender.send(read_all(stdout));
        });
        if let Err(error) = reader {
            return Err(CommandError::Reader {
                program: program.to_owned(),
                error: error.to_string(),
                kill: stopped(&mut child),
            });
        }
    }
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                return Err(CommandError::TimedOut {
                    program: program.to_owned(),
                    limit: timeout,
                    kill: stopped(&mut child),
                });
            }
            Err(error) => {
                return Err(CommandError::Wait {
                    program: program.to_owned(),
                    error: error.to_string(),
                    kill: stopped(&mut child),
                });
            }
        }
    };
    let waited = timeout.saturating_add(OUTPUT_GRACE);
    let bytes = output_by(&output, output_deadline(deadline), program, waited)?;
    Ok((status, bytes))
}

/// The output of a program as text. Output that starts with the UTF-16 byte order mark (FF FE)
/// is read as UTF-16, and so is output whose second byte is zero while its first is not, which
/// is UTF-16 without the mark that starts with a character below U+0100. Anything else is read
/// as UTF-8, where a byte that is not UTF-8 becomes U+FFFD. A byte order mark is left out.
pub fn text(bytes: &[u8]) -> String {
    let unmarked = matches!(bytes, [first, 0, ..] if *first != 0);
    let utf16 = bytes.strip_prefix(&[0xFF, 0xFE]).or(if unmarked { Some(bytes) } else { None });
    if let Some(rest) = utf16 {
        let units: Vec<u16> =
            rest.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
        return String::from_utf16_lossy(&units);
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(bytes).into_owned()
}

/// How long the output may still take to end after the program exited, beyond its time limit.
/// Without it, a program that exits just before the limit could be reported as giving no output.
pub const OUTPUT_GRACE: Duration = Duration::from_secs(5);

/// Until when the output is waited for, once the program exited by `deadline`.
fn output_deadline(deadline: Instant) -> Instant {
    deadline.checked_add(OUTPUT_GRACE).unwrap_or(deadline)
}

/// Everything `source` gives until it ends; a read error is an error, never partial output.
fn read_all(mut source: impl io::Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    source.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// A process that can be killed and waited for: a [`Child`], or a fake in tests.
trait Killable {
    /// Ends the process.
    fn kill(&mut self) -> io::Result<()>;
    /// Waits for the process to end.
    fn wait(&mut self) -> io::Result<()>;
}

impl Killable for Child {
    fn kill(&mut self) -> io::Result<()> {
        Child::kill(self)
    }

    fn wait(&mut self) -> io::Result<()> {
        Child::wait(self).map(drop)
    }
}

/// Kills `child` and, only once the kill succeeded, waits for it to end. After a failed kill
/// the process may still run and a wait could last forever, so the error is returned and the
/// handle is left to drop.
fn stop(child: &mut impl Killable) -> io::Result<()> {
    child.kill()?;
    let _ = child.wait();
    Ok(())
}

/// [`stop`], for the error that reports the program: `None` when it worked, otherwise why
/// not.
fn stopped(child: &mut impl Killable) -> Option<String> {
    stop(child).err().map(|error| error.to_string())
}

/// The output that the reader thread sends on `output`, waited for until `until`; `limit` is
/// how long that was, for the message. If it has not come by then (a process that `program`
/// started may still hold the pipe open), the thread ended without sending it, or it could not
/// be read, that is an error. The thread is left behind in the first case; it ends when the
/// pipe closes.
fn output_by(
    output: &Receiver<io::Result<Vec<u8>>>,
    until: Instant,
    program: &str,
    limit: Duration,
) -> Result<Vec<u8>, CommandError> {
    let program = program.to_owned();
    match output.recv_timeout(until.saturating_duration_since(Instant::now())) {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(why)) => Err(CommandError::Output { program, error: Some(why.to_string()) }),
        Err(RecvTimeoutError::Timeout) => Err(CommandError::OutputTimedOut { program, limit }),
        Err(RecvTimeoutError::Disconnected) => Err(CommandError::Output { program, error: None }),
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
            assert_eq!(
                checked_windows_folder(bad),
                Err(CommandError::WindowsFolder(bad.to_owned())),
                "{bad:?}"
            );
        }
        assert_eq!(
            checked_windows_folder("C:\\Temp").unwrap_err().to_string(),
            "the Windows folder \"C:\\\\Temp\" is not an absolute path to Windows"
        );
    }

    #[test]
    fn output_is_read_as_utf8_or_by_its_utf16_mark() {
        assert_eq!(text(b"{\"a\":1}"), "{\"a\":1}");
        assert_eq!(text(b"\xEF\xBB\xBF{}"), "{}");
        assert_eq!(text(b"\xFF\xFE{\x00}\x00"), "{}");
        // UTF-16 without its mark is told by the zero byte after a first character below
        // U+0100, which UTF-8 text of a program never has there.
        assert_eq!(text(b"{\x00\"\x00a\x00\"\x00}\x00"), "{\"a\"}");
        assert_eq!(text(b"\x00{"), "\u{0}{", "a zero byte first is not that");
        // An odd last byte of UTF-16 is dropped, and a byte that is not UTF-8 is replaced.
        assert_eq!(text(b"\xFF\xFEa\x00b"), "a");
        assert_eq!(text(b"a\xFFb"), "a\u{fffd}b");
        assert_eq!(text(b""), "");
    }

    #[test]
    fn output_that_does_not_end_by_the_deadline_is_an_error() {
        let limit = Duration::from_millis(50);
        // The sender is held and sends nothing, as a pipe that a grandchild keeps open.
        let (sender, output) = mpsc::channel::<io::Result<Vec<u8>>>();
        let started = Instant::now();
        let error = output_by(&output, started + limit, "x.exe", limit).unwrap_err();
        assert_eq!(error, CommandError::OutputTimedOut { program: String::from("x.exe"), limit });
        assert_eq!(error.to_string(), "x.exe exited, but its output did not end within 0 s");
        assert!(started.elapsed() >= limit);
        // Sent in time: taken.
        sender.send(Ok(b"out".to_vec())).unwrap();
        assert_eq!(output_by(&output, Instant::now() + limit, "x.exe", limit), Ok(b"out".to_vec()));
        // A read that failed: an error, not the part read before it.
        sender.send(Err(io::Error::other("the pipe broke"))).unwrap();
        let error = output_by(&output, Instant::now() + limit, "x.exe", limit).unwrap_err();
        assert_eq!(error.to_string(), "the output of x.exe could not be read: the pipe broke");
        // A reader that ended without sending: an error, not empty output.
        drop(sender);
        let error = output_by(&output, Instant::now() + limit, "x.exe", limit).unwrap_err();
        assert_eq!(error, CommandError::Output { program: String::from("x.exe"), error: None });
        assert_eq!(error.to_string(), "the output of x.exe could not be read");
    }

    /// A program that exits just before its time limit still has its output taken when the
    /// output ends a little after the limit.
    #[test]
    fn the_output_may_end_shortly_after_the_time_limit() {
        let deadline = Instant::now();
        assert!(output_deadline(deadline) >= deadline + OUTPUT_GRACE);
        let (sender, output) = mpsc::channel::<io::Result<Vec<u8>>>();
        let late = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            sender.send(Ok(b"late".to_vec())).unwrap();
        });
        let limit = Duration::from_secs(1) + OUTPUT_GRACE;
        assert_eq!(
            output_by(&output, output_deadline(deadline), "x.exe", limit),
            Ok(b"late".to_vec())
        );
        late.join().unwrap();
    }

    /// Gives `good` bytes, then fails.
    struct Broken {
        good: &'static [u8],
    }

    impl std::io::Read for Broken {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.good.is_empty() {
                return Err(std::io::Error::other("the pipe broke"));
            }
            let n = self.good.len().min(buffer.len());
            buffer[..n].copy_from_slice(&self.good[..n]);
            self.good = &self.good[n..];
            Ok(n)
        }
    }

    #[test]
    fn a_read_error_is_an_error_not_partial_output() {
        let error = read_all(Broken { good: b"part" }).unwrap_err();
        assert!(error.to_string().contains("the pipe broke"), "{error}");
        assert_eq!(read_all(&b"whole"[..]).unwrap(), b"whole".to_vec());
    }

    /// A process whose kill succeeds or fails, which records whether it was waited for.
    struct Fake {
        kill_fails: bool,
        waited: bool,
    }

    impl Killable for Fake {
        fn kill(&mut self) -> std::io::Result<()> {
            if self.kill_fails { Err(std::io::Error::other("access is denied")) } else { Ok(()) }
        }

        fn wait(&mut self) -> std::io::Result<()> {
            self.waited = true;
            Ok(())
        }
    }

    #[test]
    fn a_process_is_waited_for_only_after_it_was_killed() {
        let mut killed = Fake { kill_fails: false, waited: false };
        assert_eq!(stopped(&mut killed), None);
        assert!(killed.waited);
        // After a failed kill the process may still run: a wait could last forever. The error
        // that reports the program says so.
        let mut alive = Fake { kill_fails: true, waited: false };
        let kill = stopped(&mut alive);
        assert_eq!(kill.as_deref(), Some("access is denied"));
        assert!(!alive.waited);
        let error = CommandError::TimedOut {
            program: String::from("x.exe"),
            limit: Duration::from_secs(60),
            kill,
        };
        assert_eq!(
            error.to_string(),
            "x.exe gave no answer within 60 s; it could not be stopped: access is denied"
        );
    }

    /// The Windows folder of this machine, from the registry. It only reads.
    #[cfg(windows)]
    #[test]
    fn the_real_windows_folder_is_read_from_the_registry() {
        let folder = windows_folder().unwrap();
        assert!(folder.join("System32").join("whoami.exe").is_file(), "{}", folder.display());
    }
}
