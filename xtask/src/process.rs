// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs a host process with a time limit and bounded output, and ends its whole process tree
//! when the limit passes.
//!
//! The full fix for ending a tree is a Windows Job Object with kill-on-close, assigned before the
//! child runs. The standard library has no Job Object API and xtask forbids `unsafe` code. A
//! crate that wraps the API could only assign the job after `spawn` returns, so a grandchild
//! started in that moment would escape it, and it would add a large dependency. So [`kill_tree`] ends the child first and then every process whose parent chain leads back to
//! it and that was created after it, found with `Get-CimInstance Win32_Process`. The open handle
//! that [`Child`] holds keeps the child's process ID from being reused meanwhile, and the
//! creation-time check keeps an older, unrelated process that once had a parent with the same ID
//! out of the tree. A descendant whose own parent already ended cannot be traced to the child;
//! that gap is recorded in `docs/findings/vm-harness.md`.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// `CREATE_NO_WINDOW`: the child gets a console of its own, without a window, so a script that
/// sets its console's code page cannot change the caller's.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// How long to wait for a process's output pipes to close after it ended.
const PIPE_GRACE: Duration = Duration::from_secs(5);

/// Time limit of the script that ends a process tree.
const KILL_TIMEOUT: Duration = Duration::from_secs(30);

/// What [`drain`] read from one stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Drained {
    /// Everything, within the limit.
    Complete(Vec<u8>),
    /// More than the limit; the rest was read and dropped so the child never blocks on it.
    TooLarge,
    /// The pipe was still open when reading stopped: a process the child started holds it.
    Held,
}

impl Drained {
    /// The bytes as text, lossily; empty for [`Drained::TooLarge`] and [`Drained::Held`].
    pub(crate) fn text(&self) -> String {
        match self {
            Self::Complete(bytes) => String::from_utf8_lossy(bytes).into_owned(),
            Self::TooLarge | Self::Held => String::new(),
        }
    }
}

/// How a bounded run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ended {
    /// The process exited by itself.
    Exited {
        /// Its exit code, if it had one.
        code: Option<i32>,
    },
    /// The time limit passed and the process tree was ended.
    TimedOut,
}

/// The result of [`run_bounded`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Bounded {
    /// How the process ended.
    pub(crate) ended: Ended,
    /// Its standard output.
    pub(crate) stdout: Drained,
    /// Its error output.
    pub(crate) stderr: Drained,
    /// How long it ran.
    pub(crate) elapsed: Duration,
}

/// Starts `command` with stdin closed and both output streams piped, waits at most `timeout`,
/// and keeps at most `limit` bytes of each stream. On timeout it ends the process tree with
/// [`kill_tree`] and returns what the streams held by then.
pub(crate) fn run_bounded(
    command: &mut Command,
    timeout: Duration,
    limit: usize,
) -> Result<Bounded, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let started_at = SystemTime::now();
    let started = Instant::now();
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("could not start {}: {error}", program_name(command)))?;
    let stdout = drain(child.stdout.take(), limit);
    let stderr = drain(child.stderr.take(), limit);

    let deadline = started + timeout;
    let ended = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ended::Exited { code: status.code() },
            Ok(None) if Instant::now() >= deadline => {
                kill_tree(&mut child, started_at);
                break Ended::TimedOut;
            }
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(error) => {
                kill_tree(&mut child, started_at);
                return Err(format!("waiting for {}: {error}", program_name(command)));
            }
        }
    };
    // A process the child started could keep the pipes open after the child ends, so reading is
    // bounded too.
    let stdout = stdout.recv_timeout(PIPE_GRACE).unwrap_or(Drained::Held);
    let stderr = stderr.recv_timeout(PIPE_GRACE).unwrap_or(Drained::Held);
    Ok(Bounded { ended, stdout, stderr, elapsed: started.elapsed() })
}

/// The program `command` runs, for messages.
fn program_name(command: &Command) -> String {
    PathBuf::from(command.get_program()).display().to_string()
}

/// Ends `child`, then every process it started, directly or through others, that still runs.
///
/// `started` is when `child` was started; a process created before it is never ended. Errors
/// are ignored: this runs only after something already failed, and the caller reports that.
pub(crate) fn kill_tree(child: &mut Child, started: SystemTime) {
    let root = child.id();
    // Ending the child first stops it from starting more. Its process ID stays reserved while
    // `child` holds its handle, so its children still name it as their parent.
    let _ = child.kill();
    if cfg!(windows) {
        let since_ms = started
            .checked_sub(Duration::from_secs(1))
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |since| since.as_millis());
        let script = kill_tree_script(root, since_ms);
        let mut command = Command::new(windows_powershell());
        command.args(powershell_args()).arg(crate::powershell::encode_command(&script));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        if let Ok(mut killer) =
            command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()
        {
            let deadline = Instant::now() + KILL_TIMEOUT;
            while matches!(killer.try_wait(), Ok(None)) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(50));
            }
            let _ = killer.kill();
            let _ = killer.wait();
        }
    }
    let _ = child.wait();
}

/// The script that ends the descendants of process `root`, created at or after `since_ms`
/// (milliseconds since the Unix epoch). A process counts as a descendant only if it was created
/// no earlier than its parent, so a reused process ID cannot pull in an unrelated process.
pub(crate) fn kill_tree_script(root: u32, since_ms: u128) -> String {
    format!(
        r#"$ErrorActionPreference = 'SilentlyContinue'
$root = [int]{root}
$since = [DateTimeOffset]::FromUnixTimeMilliseconds([long]{since_ms}).UtcDateTime
$all = @(Get-CimInstance -ClassName Win32_Process)
$created = @{{}}
$created[$root] = $since
$queue = New-Object System.Collections.Generic.Queue[int]
$queue.Enqueue($root)
$found = New-Object System.Collections.Generic.List[int]
while ($queue.Count -gt 0) {{
    $parent = $queue.Dequeue()
    foreach ($process in $all) {{
        $id = [int]$process.ProcessId
        if ([int]$process.ParentProcessId -ne $parent -or $id -eq $root -or $created.ContainsKey($id)) {{ continue }}
        if ($null -eq $process.CreationDate) {{ continue }}
        $when = $process.CreationDate.ToUniversalTime()
        if ($when -lt $created[$parent]) {{ continue }}
        $created[$id] = $when
        $found.Add($id)
        $queue.Enqueue($id)
    }}
}}
foreach ($id in $found) {{ Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }}
"#
    )
}

/// Windows PowerShell 5.1 from `System32`, by absolute path so that no other `powershell.exe`
/// on `PATH` is run.
pub(crate) fn windows_powershell() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(root)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

/// The arguments before `-EncodedCommand`'s value.
pub(crate) fn powershell_args() -> [&'static str; 6] {
    ["-NoLogo", "-NoProfile", "-NonInteractive", "-OutputFormat", "Text", "-EncodedCommand"]
}

/// Reads `pipe` to its end on a thread, keeping at most `limit` bytes, and sends the result.
pub(crate) fn drain<R: Read + Send + 'static>(
    pipe: Option<R>,
    limit: usize,
) -> mpsc::Receiver<Drained> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let mut too_large = false;
        if let Some(mut pipe) = pipe {
            let mut chunk = [0_u8; 64 * 1024];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        let read = &chunk[..read.min(chunk.len())];
                        if too_large || bytes.len() + read.len() > limit {
                            too_large = true;
                            bytes = Vec::new();
                        } else {
                            bytes.extend_from_slice(read);
                        }
                    }
                }
            }
        }
        let _ = sender.send(if too_large { Drained::TooLarge } else { Drained::Complete(bytes) });
    });
    receiver
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_keeps_output_within_the_limit_and_refuses_more() {
        let small = drain(Some(std::io::Cursor::new(vec![7_u8; 10])), 10);
        assert_eq!(small.recv().unwrap(), Drained::Complete(vec![7; 10]));
        let large = drain(Some(std::io::Cursor::new(vec![7_u8; 11])), 10);
        assert_eq!(large.recv().unwrap(), Drained::TooLarge);
        let none = drain(None::<std::io::Cursor<Vec<u8>>>, 10);
        assert_eq!(none.recv().unwrap(), Drained::Complete(Vec::new()));
        assert_eq!(Drained::TooLarge.text(), "");
        assert_eq!(Drained::Complete(b"a\xffb".to_vec()).text(), "a\u{fffd}b");
    }

    #[test]
    fn the_kill_script_checks_creation_times_and_never_names_the_root_to_stop() {
        let script = kill_tree_script(4242, 1_700_000_000_000);
        assert!(script.contains("$root = [int]4242"));
        assert!(script.contains("FromUnixTimeMilliseconds([long]1700000000000)"));
        assert!(script.contains("$when -lt $created[$parent]"));
        assert!(script.contains("$id -eq $root"));
        assert_eq!(script.matches("Stop-Process").count(), 1);
    }

    /// These start real processes on the host. They need no Hyper-V and change nothing.
    #[cfg(windows)]
    mod windows {
        use super::*;

        /// Starts PowerShell, which starts `ping.exe` and writes its process ID to a file, then
        /// sleeps; the run times out and the grandchild must be gone afterwards.
        #[test]
        fn a_timeout_ends_the_grandchildren_too() {
            let pid_file =
                std::env::temp_dir().join(format!("badwire-xtask-tree-{}.txt", std::process::id()));
            let script = format!(
                "$info = New-Object System.Diagnostics.ProcessStartInfo 'ping.exe', '-n 120 127.0.0.1'\n\
                 $info.UseShellExecute = $false\n\
                 $child = [System.Diagnostics.Process]::Start($info)\n\
                 [System.IO.File]::WriteAllText({}, [string]$child.Id)\n\
                 Start-Sleep -Seconds 120",
                crate::powershell::quote(&pid_file.display().to_string())
            );
            let mut command = Command::new(windows_powershell());
            command.args(powershell_args()).arg(crate::powershell::encode_command(&script));
            let started = Instant::now();
            let ran = run_bounded(&mut command, Duration::from_secs(15), 1024).unwrap();
            assert_eq!(ran.ended, Ended::TimedOut);
            assert!(started.elapsed() < Duration::from_secs(60));
            let pid: u32 = std::fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
            let _ = std::fs::remove_file(&pid_file);
            let query = format!(
                "if (Get-Process -Id {pid} -ErrorAction SilentlyContinue) {{ 'alive' }} else {{ 'gone' }}"
            );
            let mut check = Command::new(windows_powershell());
            check.args(powershell_args()).arg(crate::powershell::encode_command(&query));
            let answer = run_bounded(&mut check, Duration::from_secs(60), 1024).unwrap();
            if answer.stdout.text().trim() != "gone" {
                let _ =
                    Command::new("taskkill.exe").args(["/F", "/PID", &pid.to_string()]).output();
            }
            assert_eq!(answer.stdout.text().trim(), "gone", "the grandchild ping.exe still runs");
        }

        #[test]
        fn output_and_exit_code_of_a_quick_process_are_kept() {
            let mut command = Command::new("cmd.exe");
            command.args(["/d", "/c", "echo out& echo err 1>&2& exit /b 3"]);
            let ran = run_bounded(&mut command, Duration::from_secs(30), 1024).unwrap();
            assert_eq!(ran.ended, Ended::Exited { code: Some(3) });
            assert_eq!(ran.stdout.text().trim(), "out");
            assert_eq!(ran.stderr.text().trim(), "err");
        }
    }
}
