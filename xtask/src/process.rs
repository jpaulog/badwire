// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs a host process with a time limit and bounded output, and ends its whole process tree
//! when the limit passes.
//!
//! The full fix for ending a tree is a Windows Job Object with kill-on-close, assigned before the
//! child runs. The standard library has no Job Object API and xtask forbids `unsafe` code. A
//! crate that wraps the API could only assign the job after `spawn` returns, so a grandchild
//! started in that moment would escape it, and it would add a large dependency. So [`kill_tree`]
//! ends the child first and then the processes that a listing of `Win32_Process` shows as its
//! descendants. A process ID alone never decides anything, because Windows reuses the ID of a
//! process that ended: [`kill_tree_script`] says what is checked instead, what that guarantees
//! and what it does not. The gaps are also recorded in `docs/findings/vm-harness.md`.

use std::io::Read;
use std::path::{Path, PathBuf};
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
    /// After a timeout, what [`kill_tree`] reported, for the caller's log; `None` otherwise. (A
    /// failed wait returns an error instead, which carries that report.)
    pub(crate) kill: Option<String>,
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
    let mut kill = None;
    let ended = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ended::Exited { code: status.code() },
            Ok(None) if Instant::now() >= deadline => {
                kill = Some(kill_tree(&mut child, started_at));
                break Ended::TimedOut;
            }
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(error) => {
                let killed = kill_tree(&mut child, started_at);
                return Err(format!(
                    "waiting for {}: {error}; its process tree was ended: {}",
                    program_name(command),
                    killed.replace('\n', " ")
                ));
            }
        }
    };
    // A process the child started could keep the pipes open after the child ends, so reading is
    // bounded too.
    let stdout = stdout.recv_timeout(PIPE_GRACE).unwrap_or(Drained::Held);
    let stderr = stderr.recv_timeout(PIPE_GRACE).unwrap_or(Drained::Held);
    Ok(Bounded { ended, stdout, stderr, elapsed: started.elapsed(), kill })
}

/// The program `command` runs, for messages.
fn program_name(command: &Command) -> String {
    PathBuf::from(command.get_program()).display().to_string()
}

/// Ends `child`, then the processes it started, directly or through others, that still run and
/// that [`kill_tree_script`] can trace to it; that function's documentation says which those
/// are and what is not guaranteed.
///
/// `started` is when `child` was started; [`kill_tree_script`] takes the root's creation time
/// as one second before it. Errors do not stop it: this runs only after something already
/// failed, and the caller reports that. It returns what the kill script reported, how it ended
/// and its error output ([`kill_report`]), which the caller keeps in its log.
pub(crate) fn kill_tree(child: &mut Child, started: SystemTime) -> String {
    let root = child.id();
    // Ending the child first stops it from starting more. Its process ID stays reserved while
    // `child` holds its handle, so its children still name it as their parent.
    let _ = child.kill();
    let report = if cfg!(windows) {
        let since_ms = started
            .checked_sub(Duration::from_secs(1))
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |since| since.as_millis());
        run_kill_script(&kill_tree_script(root, since_ms))
    } else {
        String::from("only the process itself was ended: the tree is traced on Windows only")
    };
    let _ = child.wait();
    report
}

/// Runs the kill script `script` with [`KILL_TIMEOUT`], keeping at most 64 KiB of its error
/// output, and returns [`kill_report`].
fn run_kill_script(script: &str) -> String {
    let mut command = powershell_command(&windows_powershell(), script);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut killer =
        match command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn() {
            Ok(killer) => killer,
            Err(error) => return format!("the kill script could not start: {error}"),
        };
    let stderr = drain(killer.stderr.take(), 64 * 1024);
    let deadline = Instant::now() + KILL_TIMEOUT;
    let outcome = loop {
        match killer.try_wait() {
            Ok(Some(status)) => {
                let code = status.code().map_or_else(|| String::from("none"), |c| c.to_string());
                break format!("the kill script exited with {code}");
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Ok(None) => {
                let _ = killer.kill();
                let _ = killer.wait();
                break format!(
                    "the kill script did not finish within {} s and was ended",
                    KILL_TIMEOUT.as_secs()
                );
            }
            Err(error) => {
                let _ = killer.kill();
                let _ = killer.wait();
                break format!("waiting for the kill script failed: {error}");
            }
        }
    };
    let text = match stderr.recv_timeout(PIPE_GRACE) {
        Ok(Drained::Complete(bytes)) => String::from_utf8_lossy(&bytes).into_owned(),
        Ok(Drained::TooLarge) => String::from("(more than 64 KiB of error output, not kept)"),
        Ok(Drained::Held) | Err(_) => String::from("(its error output was still open)"),
    };
    kill_report(&outcome, &text)
}

/// How the kill script ended, `outcome`, and below it its error output `stderr`, decoded from
/// CLIXML, or `(no error output)`.
pub(crate) fn kill_report(outcome: &str, stderr: &str) -> String {
    let text = crate::powershell::decode_stderr(stderr);
    format!("{outcome}\n{}", if text.is_empty() { "(no error output)" } else { text.as_str() })
}

/// How far the creation time `Win32_Process` lists may be from the one read through a handle
/// on the same process: the listing rounds to microseconds. In 100 ns ticks, so 1 ms.
const CREATION_TOLERANCE_TICKS: u32 = 10_000;

/// PowerShell: `Select-BadwireTree` walks a process listing down from `$root` and writes the
/// process ID of each descendant it accepts. `$all` is the listing: objects with `ProcessId`,
/// `ParentProcessId` and `CreationDate`. `$since` is the creation time to assume for `$root`.
/// `$holds` is asked, for each candidate, whether the process that holds the candidate's
/// process ID now is the listed one; a candidate it refuses is neither written nor followed.
const SELECT_TREE: &str = r#"function Select-BadwireTree {
    param($all, [int]$root, [datetime]$since, [scriptblock]$holds)
    $created = @{}
    $created[$root] = $since
    $queue = New-Object System.Collections.Generic.Queue[int]
    $queue.Enqueue($root)
    while ($queue.Count -gt 0) {
        $parent = $queue.Dequeue()
        foreach ($process in $all) {
            $id = [int]$process.ProcessId
            if ([int]$process.ParentProcessId -ne $parent -or $id -eq $root -or $created.ContainsKey($id)) { continue }
            if ($null -eq $process.CreationDate) { continue }
            $when = $process.CreationDate.ToUniversalTime()
            if ($when -lt $created[$parent]) { continue }
            if (-not (& $holds $id $when)) { continue }
            $created[$id] = $when
            $id
            $queue.Enqueue($id)
        }
    }
}
"#;

/// PowerShell: `$holds`, the check [`SELECT_TREE`] asks, against the live system. It opens a
/// handle on the process that has the ID now and reads the creation time through that handle.
/// If the time is the listed one, the handle is kept in `$held` and the answer is true. Reading
/// `Handle` makes the `Process` object open the process and keep the handle (checked on Windows
/// PowerShell 5.1 by a test), and Windows does not give a process ID to another process while a
/// handle on its process is open.
fn holds_script() -> String {
    format!(
        r#"$held = New-Object 'System.Collections.Generic.List[System.Diagnostics.Process]'
$holds = {{
    param($id, $when)
    $process = $null
    try {{
        $process = [System.Diagnostics.Process]::GetProcessById([int]$id)
        $null = $process.Handle
        $started = $process.StartTime.ToUniversalTime()
        if ([Math]::Abs(($started - $when).Ticks) -le {CREATION_TOLERANCE_TICKS}) {{
            $held.Add($process)
            return $true
        }}
    }} catch {{ }}
    if ($null -ne $process) {{ $process.Dispose() }}
    return $false
}}
"#
    )
}

/// The script that ends the descendants of process `root`, taking `since_ms` (milliseconds
/// since the Unix epoch) as the creation time of `root`.
///
/// It lists `Win32_Process` once and walks down from `root`. A listed process is taken as a
/// descendant, and its own children are looked at, only if all of this holds:
///
/// - its parent ID is that of `root` or of a process already taken;
/// - its creation time is not earlier than that parent's (the comparison is `-lt`, so a process
///   created in the same tick as its parent is kept: `-le` would drop real children created in
///   the same tick, such as a `conhost.exe`);
/// - after the listing, a handle opened on the process that holds its ID shows the listed
///   creation time, so it is the listed process and not a later holder of its ID.
///
/// The handle stays open until the script ends, which keeps the ID from being reused. A process
/// taken this way therefore held its ID from its creation until after the listing, so a listed
/// process that names it as parent and was created later is its child, and a child that an
/// earlier holder of the ID left behind is dropped because it is older. A process that reused
/// the ID of a tree member that ended is refused by the handle check, with everything below it.
/// Each process is ended through its held handle, never by process ID, so a process that took
/// over an ID between the listing and the kill cannot be hit either.
///
/// What this does not guarantee:
///
/// - Creation times are wall-clock times, and only a child created strictly earlier than its
///   parent is dropped. A backward step of the wall clock, or two creation times in the same
///   tick, can therefore still add an unrelated process: a child of an earlier holder of a tree
///   member's ID that reads as no older than the member. A backward step can also hide a real
///   descendant, which then reads as older than its parent.
/// - `root` itself has ended when the script runs, so its creation time is not read but taken
///   as `since_ms`, which [`kill_tree`] sets one second before it started the child (process
///   creation times come from a coarser clock than `SystemTime`). The caller's open [`Child`]
///   handle reserves `root`'s ID from then on, but a still-running child of an earlier holder
///   of that ID, created within that second, is taken for a child of `root` and ended.
/// - Not every descendant is found. One whose parent has ended is not traced (its parent's ID
///   proves nothing any more), nor is one created after the listing, nor one whose process the
///   caller may not open with full access.
pub(crate) fn kill_tree_script(root: u32, since_ms: u128) -> String {
    format!(
        r#"$ErrorActionPreference = 'SilentlyContinue'
{SELECT_TREE}{holds}$root = [int]{root}
$since = [DateTimeOffset]::FromUnixTimeMilliseconds([long]{since_ms}).UtcDateTime
$all = @(Get-CimInstance -ClassName Win32_Process)
$null = @(Select-BadwireTree $all $root $since $holds)
foreach ($process in $held) {{ try {{ $process.Kill() }} catch {{ }} }}
foreach ($process in $held) {{ $process.Dispose() }}
"#,
        holds = holds_script()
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

/// The variable that tells a PowerShell where its modules are.
pub(crate) const PS_MODULE_PATH: &str = "PSModulePath";

/// The command that runs `script` in the PowerShell at `program`, which is
/// [`windows_powershell`] everywhere but in a test: [`powershell_args`] and the script, encoded.
/// Every place of the harness that starts PowerShell builds its command here.
///
/// The command's environment is this process's without [`PS_MODULE_PATH`]. `cargo xtask`
/// started from PowerShell 7 inherits a module path that lists PowerShell 7's modules first;
/// Windows PowerShell 5.1 started with it cannot load some of its own modules
/// (`Microsoft.PowerShell.Security`, for one). Without the variable it builds its default.
pub(crate) fn powershell_command(program: &Path, script: &str) -> Command {
    let mut command = Command::new(program);
    command
        .args(powershell_args())
        .arg(crate::powershell::encode_command(script))
        .env_remove(PS_MODULE_PATH);
    command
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
    fn the_kill_report_keeps_the_scripts_error_output() {
        assert_eq!(
            kill_report(
                "the kill script exited with 1",
                "#< CLIXML\r\n<Objs><S S=\"Error\">boom_x000D__x000A_</S></Objs>"
            ),
            "the kill script exited with 1\nboom"
        );
        assert_eq!(
            kill_report("the kill script exited with 0", " \r\n"),
            "the kill script exited with 0\n(no error output)"
        );
    }

    #[test]
    fn the_kill_script_checks_creation_times_and_ends_processes_only_through_held_handles() {
        let script = kill_tree_script(4242, 1_700_000_000_000);
        assert!(script.contains("$root = [int]4242"));
        assert!(script.contains("FromUnixTimeMilliseconds([long]1700000000000)"));
        assert!(script.contains("$when -lt $created[$parent]"));
        assert!(script.contains("$id -eq $root"));
        // A candidate is refused before it is recorded, written or followed.
        let asked = script.find("if (-not (& $holds $id $when)) { continue }").unwrap();
        let recorded = script.find("$created[$id] = $when").unwrap();
        let followed = script.find("$queue.Enqueue($id)").unwrap();
        assert!(asked < recorded && recorded < followed);
        // The handle is opened before the creation time is read through it, and nothing is
        // ended by process ID.
        let opened = script.find("$null = $process.Handle").unwrap();
        let read = script.find("$process.StartTime").unwrap();
        assert!(opened < read);
        assert!(
            script.contains("foreach ($process in $held) { try { $process.Kill() } catch { } }")
        );
        assert_eq!(script.matches(".Kill()").count(), 1);
        for word in ["Stop-Process", "taskkill", "Terminate"] {
            assert!(!script.contains(word), "{word}");
        }
    }

    #[test]
    fn powershell_is_started_without_the_module_path_of_whoever_started_the_harness() {
        let command = powershell_command(Path::new("powershell.exe"), "'x'");
        assert_eq!(command.get_program(), "powershell.exe");
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args[..6], powershell_args());
        assert_eq!(args[6], crate::powershell::encode_command("'x'").as_str());
        assert_eq!(args.len(), 7);
        // Removed, which is `None` here; nothing else of the environment is changed.
        let changed: Vec<_> = command.get_envs().collect();
        assert_eq!(changed, [(std::ffi::OsStr::new(PS_MODULE_PATH), None)]);
    }

    /// These start real processes on the host. They need no Hyper-V and change nothing.
    #[cfg(windows)]
    mod windows {
        use super::*;

        /// Runs `script` in the real Windows PowerShell and returns its trimmed output.
        fn powershell(script: &str) -> String {
            let mut command = powershell_command(&windows_powershell(), script);
            let ran = run_bounded(&mut command, Duration::from_secs(60), 64 * 1024).unwrap();
            assert_eq!(ran.ended, Ended::Exited { code: Some(0) }, "{}", ran.stderr.text());
            ran.stdout.text().trim().to_owned()
        }

        /// The walk, run by the real PowerShell over a made-up listing. `$current` says which
        /// creation time the process that holds each ID has now.
        fn selected(listing: &[(u32, u32, i64)], current: &[(u32, i64)]) -> String {
            let base = 1_700_000_000_000_i64;
            let rows: Vec<String> = listing
                .iter()
                .map(|(id, parent, at)| {
                    format!(
                        "[pscustomobject]@{{ ProcessId = [uint32]{id}; ParentProcessId = \
                         [uint32]{parent}; CreationDate = \
                         [DateTimeOffset]::FromUnixTimeMilliseconds({}).LocalDateTime }}",
                        base + at
                    )
                })
                .collect();
            let holders: Vec<String> = current
                .iter()
                .map(|(id, at)| format!("$current[{id}] = [long]{}", base + at))
                .collect();
            let script = format!(
                "{SELECT_TREE}\n$all = @({})\n$current = @{{}}\n{}\n$holds = {{ param($id, $when)\n\
                 $current.ContainsKey($id) -and \
                 [DateTimeOffset]::FromUnixTimeMilliseconds($current[$id]).UtcDateTime -eq $when }}\n\
                 $since = [DateTimeOffset]::FromUnixTimeMilliseconds({base}).UtcDateTime\n\
                 @(Select-BadwireTree $all 100 $since $holds) -join ','",
                rows.join(", "),
                holders.join("\n"),
            );
            powershell(&script)
        }

        #[test]
        fn the_walk_follows_children_and_grandchildren_but_not_older_processes() {
            let listing = [
                (100, 1, 0),      // the root, if it is still listed
                (10, 100, 10),    // a child
                (11, 10, 20),     // a grandchild
                (12, 100, -5000), // left by an earlier holder of the root's ID
                (40, 10, 5),      // left by an earlier holder of the child's ID
                (50, 999, 30),    // unrelated
            ];
            let current = [(10, 10), (11, 20), (12, -5000), (40, 5), (50, 30)];
            assert_eq!(selected(&listing, &current), "10,11");
        }

        /// Tree member 20 ended and an unrelated process took its ID and started 21: 21 names
        /// 20 as its parent and is younger than the member was, and must still not be followed.
        #[test]
        fn the_walk_does_not_follow_a_parent_id_that_another_process_holds_now() {
            let listing = [(10, 100, 10), (20, 100, 30), (21, 20, 600), (22, 21, 700)];
            let reused = [(10, 10), (20, 500), (21, 600), (22, 700)];
            assert_eq!(selected(&listing, &reused), "10");
            // With the listed process still holding the ID, the same listing is one tree.
            let same = [(10, 10), (20, 30), (21, 600), (22, 700)];
            assert_eq!(selected(&listing, &same), "10,20,21,22");
            // A member that ended and whose ID nobody holds: its children are not traced.
            let gone = [(10, 10), (21, 600), (22, 700)];
            assert_eq!(selected(&listing, &gone), "10");
        }

        /// The real `$holds`: it accepts a running process only with its own creation time, and
        /// then keeps a handle on it, through which the process is ended.
        #[test]
        fn a_process_is_held_only_when_its_creation_time_matches() {
            let script = format!(
                "{}{}",
                holds_script(),
                r"$info = New-Object System.Diagnostics.ProcessStartInfo 'ping.exe', '-n 120 127.0.0.1'
$info.UseShellExecute = $false
$info.RedirectStandardOutput = $true
$owner = [System.Diagnostics.Process]::Start($info)
try {
    $listed = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = ' + $owner.Id)
    $when = $listed.CreationDate.ToUniversalTime()
    $other = [bool](& $holds $owner.Id $when.AddSeconds(2))
    $none = $held.Count
    $same = [bool](& $holds $owner.Id $when)
    $flag = [System.Diagnostics.Process].GetField('haveProcessHandle', 'NonPublic,Instance')
    $kept = if ($null -eq $flag) { 'unknown' } else { [string]$flag.GetValue($held[0]) }
    foreach ($process in $held) { $process.Kill() }
    $ended = $owner.WaitForExit(30000)
    ($other, $none, $same, $held.Count, $kept, $ended) -join ','
} finally {
    if (-not $owner.HasExited) { $owner.Kill() }
}"
            );
            assert_eq!(powershell(&script), "False,0,True,1,True,True");
        }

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
            let mut command = powershell_command(&windows_powershell(), &script);
            let started = Instant::now();
            let ran = run_bounded(&mut command, Duration::from_secs(15), 1024).unwrap();
            assert_eq!(ran.ended, Ended::TimedOut);
            assert!(started.elapsed() < Duration::from_secs(60));
            // What the kill script reported is kept for the caller's log.
            let kill = ran.kill.clone().unwrap_or_default();
            assert!(kill.starts_with("the kill script exited with 0"), "{kill}");
            assert!(kill.ends_with("(no error output)"), "{kill}");
            let pid: u32 = std::fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
            let _ = std::fs::remove_file(&pid_file);
            let query = format!(
                "if (Get-Process -Id {pid} -ErrorAction SilentlyContinue) {{ 'alive' }} else {{ 'gone' }}"
            );
            let mut check = powershell_command(&windows_powershell(), &query);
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
            assert_eq!(ran.kill, None, "nothing was ended");
            assert_eq!(ran.stdout.text().trim(), "out");
            assert_eq!(ran.stderr.text().trim(), "err");
        }
    }
}
