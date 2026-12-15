// SPDX-License-Identifier: MIT OR Apache-2.0
//! The PowerShell scripts of `cargo xtask vm-test` that act: restore and start the VM, copy the
//! binaries in, add the firewall rule in the guest, start and watch processes in the guest,
//! collect the results, and link `latest` on the host. The read-only scripts of `--check` are in
//! `vm_scripts`, and only they run before the setup checks pass.
//!
//! For a run with a test that loads a driver there are three more: `archive` hashes the zipped
//! WinDivert archive on the host, `payload` copies it into the guest and unpacks it there, and
//! `policy` runs the read-only `policy-report.ps1` in the guest. The archive is never unpacked
//! on the host.
//!
//! On the host the scripts change only the VM (restore, turn off, start) and files under
//! `target/`; none changes a host network setting. Values enter a script only through [`quote`].
//! Every script that talks to the guest builds its credential with
//! [`vm_scripts::guest_credential`]; none prints, logs or stores the password.

use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;

use crate::powershell::{Script, quote};
use crate::vm_scripts::{DIRECT_TIMEOUT, guest_credential};

/// The folder in the guest that holds everything a run puts there.
pub(crate) const GUEST_ROOT: &str = "C:\\badwire-test";

/// The guest folder of the binaries.
pub(crate) const GUEST_BIN: &str = "C:\\badwire-test\\bin";

/// The guest folder of the results, copied back at the end of a run.
pub(crate) const GUEST_RESULTS: &str = "C:\\badwire-test\\results";

/// The guest folder of the WinDivert payload: the archive, and what the guest unpacked from it.
/// It is outside [`GUEST_RESULTS`], so nothing of WinDivert is ever copied back to the host.
pub(crate) const GUEST_WINDIVERT: &str = "C:\\badwire-test\\windivert";

/// The folder under [`GUEST_WINDIVERT`] that the archive is unpacked into.
pub(crate) const GUEST_UNPACKED: &str = "C:\\badwire-test\\windivert\\unpacked";

/// Where `badwire doctor` writes what it prints, in the guest: inside the results folder, so
/// that the collection brings its stderr and exit code back too.
pub(crate) const GUEST_DOCTOR: &str = "C:\\badwire-test\\results\\doctor";

/// The name of the firewall rule the harness adds in the guest after each restore.
pub(crate) const FIREWALL_RULE: &str = "badwire-test-probe-from-host";

/// Time limit of a restore, which turns the VM off first if it runs.
pub(crate) const RESTORE_TIMEOUT: Duration = Duration::from_secs(300);

/// Time limit of a start.
pub(crate) const START_TIMEOUT: Duration = Duration::from_secs(120);

/// Time limit of copying the binaries in, or the results out.
pub(crate) const COPY_TIMEOUT: Duration = Duration::from_secs(300);

/// Time limit of the policy report in the guest. The report itself gives `CiTool.exe` 60 s.
pub(crate) const POLICY_TIMEOUT: Duration = Duration::from_secs(180);

/// What the restore did.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct RestoreReport {
    /// The VM's state before.
    pub(crate) state_before: String,
    /// The VM was running or paused and was turned off first.
    pub(crate) turned_off: bool,
    /// The VM's state after the restore.
    pub(crate) state: String,
    /// Automatic checkpoints are on after the restore.
    pub(crate) automatic_checkpoints: bool,
}

/// The VM's state after `Start-VM`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct StartReport {
    /// Such as `Running`.
    pub(crate) state: String,
}

/// The guest's answer to a ping over PowerShell Direct.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct PingReport {
    /// The guest's computer name.
    pub(crate) computer: String,
    /// Its Windows build.
    pub(crate) build: String,
    /// The account the session runs as.
    pub(crate) user: String,
    /// The session runs elevated.
    pub(crate) elevated: bool,
    /// The guest's clock, in milliseconds since the Unix epoch, UTC.
    pub(crate) utc_ms: i64,
    /// The host's clock just before the call into the open session, likewise.
    pub(crate) host_before_ms: i64,
    /// The host's clock just after it.
    pub(crate) host_after_ms: i64,
}

/// A file's name and SHA-256 hash.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct FileHash {
    /// The file name.
    pub(crate) name: String,
    /// Upper-case hex.
    pub(crate) sha256: String,
}

/// The binaries on the host and as copied into the guest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct PrepareReport {
    /// The host's files.
    pub(crate) host: Vec<FileHash>,
    /// The files in the guest's bin folder.
    pub(crate) guest: Vec<FileHash>,
}

/// The WinDivert archive as the host holds it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct ArchiveReport {
    /// The file exists.
    pub(crate) exists: bool,
    /// Its SHA-256 in hex; empty if it does not exist.
    pub(crate) sha256: String,
    /// Its length in bytes.
    pub(crate) length: u64,
}

/// The WinDivert archive as copied into the guest and unpacked there.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct PayloadReport {
    /// The archive's SHA-256 on the host, read again just before the copy.
    pub(crate) host_sha256: String,
    /// The SHA-256 of the copy in the guest.
    pub(crate) guest_sha256: String,
    /// The guest unpacked the copy, which it does only when its hash is the pinned one.
    pub(crate) unpacked: bool,
    /// Every unpacked folder named `x64` that holds both `WinDivert.dll` and `WinDivert64.sys`.
    pub(crate) x64: Vec<String>,
    /// The names of the files the guest copied from that folder into [`GUEST_BIN`], next to
    /// `badwire.exe`, which it does only when there is exactly one such folder, and never in a
    /// variant run.
    pub(crate) placed: Vec<String>,
}

/// One network connection profile in the guest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct ProfileInfo {
    /// The interface.
    pub(crate) alias: String,
    /// `Public`, `Private` or `DomainAuthenticated`.
    pub(crate) category: String,
}

/// The firewall rule as the guest reports it after adding it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct FirewallReport {
    /// The rule's name.
    pub(crate) name: String,
    /// `True` when enabled.
    pub(crate) enabled: String,
    /// The guest's network profiles, which decide which rules apply.
    pub(crate) profiles: Vec<ProfileInfo>,
}

/// A process started in the guest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct Launched {
    /// Its process ID.
    pub(crate) pid: u32,
    /// Its creation time, ISO 8601 UTC; empty if it had already ended when asked.
    pub(crate) created: String,
}

/// Whether a started process still runs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct PollReport {
    /// The process with that ID and creation time runs.
    pub(crate) alive: bool,
    /// The text of its exit-code file, once it has ended and written one.
    pub(crate) exit_code: Option<String>,
}

/// The start of a file in the guest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct FileText {
    /// The file exists.
    pub(crate) exists: bool,
    /// Its first bytes as UTF-8, if it exists.
    pub(crate) text: Option<String>,
}

/// What became of the guest processes the harness told to stop. `Stop-Process` returns before
/// a process is gone and is silent when it fails, so the guest looks afterwards.
///
/// Each process is one string, the name of its program and its ID as the guest writes them,
/// such as `badwire-probe.exe (104)`: an answer crosses PowerShell Direct, which keeps strings
/// in a list as they are, as it does for the answers of `collect` and `payload`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct Stopped {
    /// The processes that are gone: told to stop and gone afterwards, or no longer there
    /// when the guest was about to stop them.
    pub(crate) stopped: Vec<String>,
    /// The processes that still ran [`STOP_WAIT_S`] seconds after they were told to stop.
    pub(crate) alive: Vec<String>,
    /// The processes that were not told to stop: just before the stop, the process that had
    /// the listed ID did not have the listed creation time and program path. Nothing was done
    /// to that process, and the guest did not look for it again.
    pub(crate) skipped: Vec<String>,
}

impl Stopped {
    /// What happened, for a step's detail or a run's reason.
    pub(crate) fn message(&self) -> String {
        let gone = self.stopped.len();
        // Said last of what the guest did: a process it left alone is not one it stopped.
        let why = "just before the stop the process with that ID did not have the creation time \
                   and program path listed";
        let skipped = match self.skipped.len() {
            0 => String::new(),
            1 => format!("; 1 was not told to stop, because {why}: {}", self.skipped[0]),
            count => format!(
                "; {count} were not told to stop, because {why}: {}",
                self.skipped.join(", ")
            ),
        };
        if self.alive.is_empty() {
            let stopped = match gone {
                0 if self.skipped.is_empty() => {
                    String::from("none of its processes ran in the VM any more")
                }
                0 => String::from("none of its processes in the VM was stopped"),
                1 => format!("1 of its processes in the VM was stopped: {}", self.stopped[0]),
                _ => format!(
                    "{gone} of its processes in the VM were stopped: {}",
                    self.stopped.join(", ")
                ),
            };
            return format!("{stopped}{skipped}");
        }
        let still = match self.alive.len() {
            1 => String::from("1 of its processes in the VM still runs after it was told to stop"),
            count => {
                format!("{count} of its processes in the VM still run after they were told to stop")
            }
        };
        let rest = match gone {
            0 => String::from("none is gone"),
            1 => format!("1 is gone: {}", self.stopped[0]),
            _ => format!("{gone} are gone: {}", self.stopped.join(", ")),
        };
        format!("{still}: {}; {rest}{skipped}; {PARTIAL}", self.alive.join(", "))
    }

    /// The processes that survived, listed; `None` when none did. A process that was not told
    /// to stop is none of them: the process with its ID was another one by then, so nothing
    /// says that the listed one still runs. [`Stopped::message`] names it.
    pub(crate) fn survivors(&self) -> Option<String> {
        (!self.alive.is_empty()).then(|| self.alive.join(", "))
    }
}

/// What a process that survives the stop means for the run: it may hold its output files
/// open, or still write them, while they are collected.
pub(crate) const PARTIAL: &str = "what is collected from the VM may be partial";

/// What the collection copied.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct Collected {
    /// Event Log entries written to `eventlog.json`.
    pub(crate) events: u32,
    /// The files copied, relative to the host folder.
    pub(crate) files: Vec<String>,
}

/// The `latest` link.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct Linked {
    /// The link's path.
    pub(crate) link: String,
}

/// Restores the checkpoint named `checkpoint` of the VM with ID `vm_id`. The one checkpoint of
/// that name is found first, by listing and comparing names, never by a wildcard pattern, and
/// its ID must be `checkpoint_id`, the ID of the checkpoint whose type and saved state the setup
/// check read: a checkpoint removed and taken again under the same name since then is another
/// checkpoint, which nothing has checked. Only then is the VM turned off if it runs or is
/// paused (the restore discards its state anyway), so a missing or changed checkpoint leaves the
/// VM as it was.
pub(crate) fn restore(vm_id: &str, checkpoint: &str, checkpoint_id: &str) -> Script {
    let body = format!(
        r#"Import-Module -Name 'Hyper-V'
$vm = Get-VM -Id ([guid]{id})
$before = [string]$vm.State
if (@('Running', 'Paused', 'Off', 'Saved') -notcontains $before) {{
    throw ('The VM is ' + $before + '; run vm-test again when it is Running, Off or Saved.')
}}
$name = {checkpoint}
$matching = @(foreach ($snapshot in @(Get-VMSnapshot -VM $vm)) {{ if ($snapshot.Name -eq $name) {{ $snapshot }} }})
if ($matching.Count -ne 1) {{ throw ('Expected one checkpoint named ' + $name + ', found ' + $matching.Count + '; the VM was left as it was.') }}
if ([guid][string]$matching[0].Id -ne [guid]{checkpoint_id}) {{
    throw ('The checkpoint named ' + $name + ' now has the ID ' + [string]$matching[0].Id + ', not ' + {checkpoint_id} + ': the checkpoint changed since the check; the VM was left as it was.')
}}
$turnedOff = $false
try {{
    if ($before -eq 'Running' -or $before -eq 'Paused') {{
        Stop-VM -VM $vm -TurnOff -Force -Confirm:$false
        $turnedOff = $true
    }}
    Restore-VMCheckpoint -VMSnapshot $matching[0] -Confirm:$false
}} catch {{
    $now = 'unknown'
    try {{ $now = [string](Get-VM -Id ([guid]{id})).State }} catch {{ $now = 'unknown' }}
    $off = if ($turnedOff) {{ 'was turned off by the harness' }} else {{ 'was not turned off' }}
    throw ($_.Exception.Message + ' The VM was ' + $before + ', ' + $off + ', and is now ' + $now + '.')
}}
$vm = Get-VM -Id ([guid]{id})
[pscustomobject]@{{
    state_before = $before
    turned_off = $turnedOff
    state = [string]$vm.State
    automatic_checkpoints = [bool]$vm.AutomaticCheckpointsEnabled
}}"#,
        id = quote(vm_id),
        checkpoint = quote(checkpoint),
        checkpoint_id = quote(checkpoint_id)
    );
    Script { name: "restore", body, timeout: RESTORE_TIMEOUT }
}

/// Starts or resumes the VM with ID `vm_id`. Refuses when automatic checkpoints are on, because
/// the start would take a checkpoint.
pub(crate) fn start(vm_id: &str) -> Script {
    let body = format!(
        r#"Import-Module -Name 'Hyper-V'
$vm = Get-VM -Id ([guid]{id})
if ($vm.AutomaticCheckpointsEnabled) {{
    throw 'Automatic checkpoints are on: starting the VM would take a checkpoint, so the harness does not start it.'
}}
Start-VM -VM $vm
$vm = Get-VM -Id ([guid]{id})
[pscustomobject]@{{ state = [string]$vm.State }}"#,
        id = quote(vm_id)
    );
    Script { name: "start", body, timeout: START_TIMEOUT }
}

/// A script that runs `inner` in the guest over PowerShell Direct, with `arguments` bound to the
/// `param(...)` block `inner` starts with, and returns its one output object.
fn guest(
    name: &'static str,
    vm_id: &str,
    target: &str,
    arguments: &[String],
    inner: &str,
    timeout: Duration,
) -> Script {
    let argument_list = if arguments.is_empty() {
        String::new()
    } else {
        format!(" -ArgumentList {}", arguments.join(", "))
    };
    // A param block must come first in the script block, so the preference follows it.
    let (params, inner) = match inner.split_once('\n') {
        Some((first, rest)) if first.starts_with("param(") => (format!("{first}\n"), rest),
        _ => (String::new(), inner),
    };
    let body = format!(
        r#"{credential}$answer = Invoke-Command -VMId ([guid]{id}) -Credential $credential -ErrorAction Stop{argument_list} -ScriptBlock {{
{params}$ErrorActionPreference = 'Stop'
{inner}
}}
$credential = $null
$answer"#,
        credential = guest_credential(target),
        id = quote(vm_id),
    );
    Script { name, body, timeout }
}

/// Asks the guest for its name, build, account, elevation and clock. The clock is read in a
/// second call into the already open session that does nothing else, and the host reads its own
/// clock just before and after that call, so neither the session's setup nor the other queries
/// widen the interval the guest's reading falls in.
pub(crate) fn ping(vm_id: &str, target: &str) -> Script {
    let body = format!(
        r#"{credential}$session = New-PSSession -VMId ([guid]{id}) -Credential $credential -ErrorAction Stop
$credential = $null
try {{
    $answer = Invoke-Command -Session $session -ErrorAction Stop -ScriptBlock {{
        $ErrorActionPreference = 'Stop'
        $os = Get-CimInstance -ClassName Win32_OperatingSystem
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object System.Security.Principal.WindowsPrincipal $identity
        [pscustomobject]@{{
            computer = [string]$env:COMPUTERNAME
            build = [string]$os.BuildNumber
            user = [string]$identity.Name
            elevated = [bool]$principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        }}
    }}
    # The clock is read alone in a second, minimal call, so the interval holds nothing else.
    $before = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $guestMs = Invoke-Command -Session $session -ErrorAction Stop -ScriptBlock {{ [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }}
    $after = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
}} finally {{
    Remove-PSSession -Session $session -ErrorAction SilentlyContinue
}}
[pscustomobject]@{{
    computer = [string]$answer.computer
    build = [string]$answer.build
    user = [string]$answer.user
    elevated = [bool]$answer.elevated
    utc_ms = [long]$guestMs
    host_before_ms = [long]$before
    host_after_ms = [long]$after
}}"#,
        credential = guest_credential(target),
        id = quote(vm_id),
    );
    Script { name: "ping", body, timeout: DIRECT_TIMEOUT }
}

/// Empties the guest's harness folder, copies `files` from the host into its bin folder, and
/// returns the SHA-256 hashes on both sides.
pub(crate) fn prepare(vm_id: &str, target: &str, files: &[&Path]) -> Script {
    let list: Vec<String> = files.iter().map(|file| quote(&file.display().to_string())).collect();
    let body = format!(
        r#"{credential}$files = @({list})
$root = {root}
$session = New-PSSession -VMId ([guid]{id}) -Credential $credential -ErrorAction Stop
$credential = $null
try {{
    Invoke-Command -Session $session -ErrorAction Stop -ArgumentList $root -ScriptBlock {{
        param($root)
        $ErrorActionPreference = 'Stop'
        if (Test-Path -LiteralPath $root) {{ Remove-Item -LiteralPath $root -Recurse -Force }}
        $null = New-Item -ItemType Directory -Path (Join-Path $root 'bin')
        $null = New-Item -ItemType Directory -Path (Join-Path $root 'results')
    }}
    foreach ($file in $files) {{
        Copy-Item -LiteralPath $file -Destination (Join-Path $root 'bin') -ToSession $session -ErrorAction Stop
    }}
    $hostFiles = @(foreach ($file in $files) {{
        [pscustomobject]@{{ name = [System.IO.Path]::GetFileName($file); sha256 = [string](Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash }}
    }})
    $guestFiles = @(Invoke-Command -Session $session -ErrorAction Stop -ArgumentList $root -ScriptBlock {{
        param($root)
        $ErrorActionPreference = 'Stop'
        foreach ($file in @(Get-ChildItem -LiteralPath (Join-Path $root 'bin') -File)) {{
            [pscustomobject]@{{ name = [string]$file.Name; sha256 = [string](Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash }}
        }}
    }})
    [pscustomobject]@{{
        host = $hostFiles
        guest = @(foreach ($file in $guestFiles) {{ [pscustomobject]@{{ name = [string]$file.name; sha256 = [string]$file.sha256 }} }})
    }}
}} finally {{
    Remove-PSSession -Session $session -ErrorAction SilentlyContinue
}}"#,
        credential = guest_credential(target),
        list = list.join(", "),
        root = quote(GUEST_ROOT),
        id = quote(vm_id),
    );
    Script { name: "prepare", body, timeout: COPY_TIMEOUT }
}

/// Reads, on the host, whether the WinDivert archive at `path` exists, and its SHA-256 and
/// length. It changes nothing and does not open the archive as an archive.
pub(crate) fn archive(path: &Path) -> Script {
    let body = format!(
        r#"$path = {path}
if (Test-Path -LiteralPath $path -PathType Leaf) {{
    [pscustomobject]@{{
        exists = $true
        sha256 = [string](Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        length = [long](Get-Item -LiteralPath $path).Length
    }}
}} else {{
    [pscustomobject]@{{ exists = $false; sha256 = ''; length = [long]0 }}
}}"#,
        path = quote(&path.display().to_string())
    );
    Script { name: "archive", body, timeout: DIRECT_TIMEOUT }
}

/// The part of the [`payload`] script, inside the guest, that copies the two WinDivert files
/// from the one unpacked `x64` folder next to `badwire.exe`. A variant run leaves it out.
const PLACE_NEXT_TO_BADWIRE: &str = r"
            if ($x64.Count -eq 1) {
                $placed = @(foreach ($file in @('WinDivert.dll', 'WinDivert64.sys')) {
                    Copy-Item -LiteralPath (Join-Path $x64[0] $file) -Destination (Join-Path $bin $file)
                    [string]$file
                })
            }";

/// Copies the zipped WinDivert archive at `archive` into [`GUEST_WINDIVERT`] and unpacks it
/// there, inside the guest. `sha256` is the pinned hash: the host's file must still have it, or
/// nothing is copied, and the guest unpacks its copy only if the copy has it too. Returns both
/// hashes and every unpacked `x64` folder that holds the two WinDivert files.
///
/// With `place`, if there is exactly one such folder, the guest also copies its `WinDivert.dll`
/// and `WinDivert64.sys` into [`GUEST_BIN`], where `badwire doctor` looks for them: next to
/// `badwire.exe` (section 3). That copy is made by the guest from the guest's own files.
/// Without `place`, for a variant run (section 12), the script has no such copy: the files of
/// a release badwire does not ship stay in the unpacked folder, and nothing of them is next to
/// `badwire.exe`.
pub(crate) fn payload(
    vm_id: &str,
    target: &str,
    archive: &Path,
    sha256: &str,
    place: bool,
) -> Script {
    let place = if place { PLACE_NEXT_TO_BADWIRE } else { "" };
    let body = format!(
        r#"{credential}$archive = {archive}
$pin = {pin}
$folder = {folder}
$into = {into}
$bin = {bin}
$session = New-PSSession -VMId ([guid]{id}) -Credential $credential -ErrorAction Stop
$credential = $null
try {{
    $hostHash = [string](Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
    if ($hostHash -ne $pin) {{
        throw ('The archive ' + $archive + ' has the SHA-256 ' + $hostHash + ', not the pinned ' + $pin + ': it changed since the check; nothing was copied.')
    }}
    Invoke-Command -Session $session -ErrorAction Stop -ArgumentList $folder -ScriptBlock {{
        param($folder)
        $ErrorActionPreference = 'Stop'
        if (Test-Path -LiteralPath $folder) {{ Remove-Item -LiteralPath $folder -Recurse -Force }}
        $null = New-Item -ItemType Directory -Path $folder
    }}
    Copy-Item -LiteralPath $archive -Destination $folder -ToSession $session -ErrorAction Stop
    $name = [System.IO.Path]::GetFileName($archive)
    $guest = Invoke-Command -Session $session -ErrorAction Stop -ArgumentList $folder, $into, $name, $pin, $bin -ScriptBlock {{
        param($folder, $into, $name, $pin, $bin)
        $ErrorActionPreference = 'Stop'
        $zip = Join-Path $folder $name
        $hash = [string](Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
        $unpacked = $false
        $x64 = @()
        $placed = @()
        if ($hash -eq $pin) {{
            Expand-Archive -LiteralPath $zip -DestinationPath $into
            $unpacked = $true
            $x64 = @(foreach ($directory in @(Get-ChildItem -LiteralPath $into -Recurse -Directory)) {{
                if ($directory.Name -eq 'x64' -and
                    (Test-Path -LiteralPath (Join-Path $directory.FullName 'WinDivert.dll') -PathType Leaf) -and
                    (Test-Path -LiteralPath (Join-Path $directory.FullName 'WinDivert64.sys') -PathType Leaf)) {{
                    [string]$directory.FullName
                }}
            }}){place}
        }}
        [pscustomobject]@{{ sha256 = $hash; unpacked = $unpacked; x64 = $x64; placed = $placed }}
    }}
    [pscustomobject]@{{
        host_sha256 = $hostHash
        guest_sha256 = [string]$guest.sha256
        unpacked = [bool]$guest.unpacked
        x64 = @(foreach ($directory in @($guest.x64)) {{ [string]$directory }})
        placed = @(foreach ($file in @($guest.placed)) {{ [string]$file }})
    }}
}} finally {{
    Remove-PSSession -Session $session -ErrorAction SilentlyContinue
}}"#,
        credential = guest_credential(target),
        archive = quote(&archive.display().to_string()),
        pin = quote(sha256),
        folder = quote(GUEST_WINDIVERT),
        into = quote(GUEST_UNPACKED),
        bin = quote(GUEST_BIN),
        id = quote(vm_id),
    );
    Script { name: "payload", body, timeout: COPY_TIMEOUT }
}

/// Runs the read-only policy report at `script` (`spikes/driver-probe/policy-report.ps1`)
/// inside the guest and returns what it printed: one JSON document, as text.
///
/// The host reads the file and hands its text to the guest as the script block of the call, so
/// no script file runs in the guest and no execution policy is read or changed there. The
/// result is a string, not an object: the envelope's `ConvertTo-Json -Depth 10` would cut an
/// object as deep as the report.
pub(crate) fn policy(vm_id: &str, target: &str, script: &Path) -> Script {
    let body = format!(
        r#"{credential}$text = [string](Get-Content -LiteralPath {script} -Raw -Encoding UTF8)
$answer = @(Invoke-Command -VMId ([guid]{id}) -Credential $credential -ErrorAction Stop -ScriptBlock ([scriptblock]::Create($text)))
$credential = $null
[string]($answer -join [string][char]10)"#,
        credential = guest_credential(target),
        script = quote(&script.display().to_string()),
        id = quote(vm_id),
    );
    Script { name: "policy", body, timeout: POLICY_TIMEOUT }
}

/// Adds, in the guest, the inbound rule that lets the host reach `program` on `local`: TCP only,
/// from `remote` only, for every profile, because a test adapter without a gateway is put in
/// the Public profile. The guest's network profiles are returned as evidence.
pub(crate) fn firewall(
    vm_id: &str,
    target: &str,
    program: &str,
    local: Ipv4Addr,
    remote: Ipv4Addr,
) -> Script {
    let inner = r#"param($name, $program, $local, $remote)
foreach ($old in @(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)) { Remove-NetFirewallRule -Name $old.Name }
$null = New-NetFirewallRule -Name $name -DisplayName 'badwire test harness: badwire-probe from the host' -Direction Inbound -Action Allow -Protocol TCP -Program $program -LocalAddress $local -RemoteAddress $remote -Profile Any
$rule = Get-NetFirewallRule -Name $name
$profiles = @(foreach ($profile in @(Get-NetConnectionProfile)) {
    [pscustomobject]@{ alias = [string]$profile.InterfaceAlias; category = [string]$profile.NetworkCategory }
})
[pscustomobject]@{ name = [string]$rule.Name; enabled = [string]$rule.Enabled; profiles = $profiles }"#;
    let arguments = [
        quote(FIREWALL_RULE),
        quote(program),
        quote(&local.to_string()),
        quote(&remote.to_string()),
    ];
    guest("firewall", vm_id, target, &arguments, inner, DIRECT_TIMEOUT)
}

/// A program to start in the guest, detached from the PowerShell Direct session, through
/// `cmd.exe`, which sends its output to files and writes its exit code to another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Launch {
    /// The program, a guest path.
    pub(crate) program: String,
    /// Its arguments.
    pub(crate) arguments: Vec<String>,
    /// The guest file for its stdout.
    pub(crate) stdout: String,
    /// The guest file for its stderr.
    pub(crate) stderr: String,
    /// The guest file `cmd.exe` writes the exit code to.
    pub(crate) exit: String,
    /// The guest folder the output files are in; created if missing.
    pub(crate) folder: String,
}

impl Launch {
    /// The arguments of `cmd.exe`. Every value must be free of the characters `cmd.exe` treats
    /// specially, so nothing in it can be read as a command; the harness builds every value
    /// from constants, the catalog and validated addresses.
    pub(crate) fn cmd_arguments(&self) -> Result<String, String> {
        let values = [&self.program, &self.stdout, &self.stderr, &self.exit]
            .into_iter()
            .chain(self.arguments.iter());
        for value in values {
            if value.is_empty()
                || value.chars().any(|c| c.is_control() || "\"%!^&|<>()".contains(c))
            {
                return Err(format!("{value:?} cannot be passed safely to cmd.exe"));
            }
        }
        // Arguments are joined unquoted, so a space would split one into two.
        if let Some(value) = self.arguments.iter().find(|value| value.contains(char::is_whitespace))
        {
            return Err(format!("the argument {value:?} contains white space"));
        }
        // /s: strip only the outer quotes. /v:on: !errorlevel! is read when echo runs.
        Ok(format!(
            "/d /s /v:on /c \"\"{}\" {} 1> \"{}\" 2> \"{}\" & echo !errorlevel! > \"{}\"\"",
            self.program,
            self.arguments.join(" "),
            self.stdout,
            self.stderr,
            self.exit
        ))
    }
}

/// Starts `launch` in the guest through `Win32_Process.Create`, so that it outlives the
/// PowerShell Direct session that started it.
pub(crate) fn launch(vm_id: &str, target: &str, launch: &Launch) -> Result<Script, String> {
    let inner = r#"param($arguments, $directory, $folder)
$null = New-Item -ItemType Directory -Force -Path $folder
$commandLine = (Join-Path $env:SystemRoot 'System32\cmd.exe') + ' ' + $arguments
$created = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $commandLine; CurrentDirectory = $directory }
if ([int]$created.ReturnValue -ne 0) { throw ('Win32_Process.Create returned ' + [string]$created.ReturnValue + '.') }
$id = [int]$created.ProcessId
$process = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = ' + $id)
$when = ''
if ($null -ne $process) { $when = [string]$process.CreationDate.ToUniversalTime().ToString('o') }
[pscustomobject]@{ pid = $id; created = $when }"#;
    let arguments = [quote(&launch.cmd_arguments()?), quote(GUEST_RESULTS), quote(&launch.folder)];
    Ok(guest("launch", vm_id, target, &arguments, inner, DIRECT_TIMEOUT))
}

/// Whether the process `launched` still runs, and its exit code from `exit_file` once it ended.
pub(crate) fn poll(vm_id: &str, target: &str, launched: &Launched, exit_file: &str) -> Script {
    let inner = r#"param($id, $created, $exitFile)
$alive = $false
$process = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = ' + [int]$id)
if ($null -ne $process -and $created -ne '' -and [string]$process.CreationDate.ToUniversalTime().ToString('o') -eq $created) { $alive = $true }
$exitCode = $null
if (-not $alive -and (Test-Path -LiteralPath $exitFile)) { $exitCode = [string](Get-Content -LiteralPath $exitFile -Raw) }
[pscustomobject]@{ alive = $alive; exit_code = $exitCode }"#;
    let arguments = [launched.pid.to_string(), quote(&launched.created), quote(exit_file)];
    guest("poll", vm_id, target, &arguments, inner, DIRECT_TIMEOUT)
}

/// The first `limit` bytes of the guest file `path`, which another process may still write.
pub(crate) fn read(vm_id: &str, target: &str, path: &str, limit: u32) -> Script {
    let inner = r#"param($path, $limit)
if (-not (Test-Path -LiteralPath $path)) {
    [pscustomobject]@{ exists = $false; text = $null }
} else {
    $stream = [System.IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
    try {
        $buffer = New-Object byte[] ([Math]::Min([long]$limit, $stream.Length))
        $count = $stream.Read($buffer, 0, $buffer.Length)
        $text = [System.Text.Encoding]::UTF8.GetString($buffer, 0, $count)
    } finally { $stream.Dispose() }
    [pscustomobject]@{ exists = $true; text = $text }
}"#;
    guest("read", vm_id, target, &[quote(path), limit.to_string()], inner, DIRECT_TIMEOUT)
}

/// How long the guest waits, in seconds, for the processes it told to stop to be gone.
pub(crate) const STOP_WAIT_S: u32 = 5;

/// The guest's part of [`stop`]. `Stop-Process -Force` returns before the process is gone and,
/// with its errors silenced, says nothing when it could not end one. So each process is looked
/// for again, by its ID, its creation time and its program's path, for at most `$wait`
/// seconds, and the answer says which are gone, which still run and which were left alone,
/// each as the string `name (id)`.
///
/// Between the listing and the stop a listed process can end and its ID go to another one. So
/// each process is read again by its ID just before `Stop-Process -Id`, and stopped only if
/// its creation time and its program's path are the ones listed. When that read finds no
/// process with the ID, the listed one is gone, and the answer says so. When it finds one
/// with another creation time or program path, nothing is stopped and the answer lists the
/// process as `skipped`, in neither of the other lists: it was not stopped, and it is not
/// looked for again. The time between that read and the stop is not closed: PowerShell stops
/// by ID, not through a handle.
///
/// Processes are selected by the start of their program's path, so the first statement
/// refuses a `$bin` that is not a drive path with at least one folder and a backslash at its
/// end: an empty one would select every process of the machine, a drive root every one of
/// that drive. Nothing is listed or stopped before that check.
const STOP_INNER: &str = r#"param($bin, $wait)
if (-not ($bin -is [string]) -or $bin -notmatch '^[A-Za-z]:\\[^\\].*\\$') { throw 'the folder whose processes are to be stopped is not a folder below a drive root, written with a backslash at its end: nothing was listed or stopped' }
$found = @(foreach ($process in @(Get-CimInstance -ClassName Win32_Process)) {
    $path = [string]$process.ExecutablePath
    if ($path.StartsWith($bin, [System.StringComparison]::OrdinalIgnoreCase)) {
        $id = [int]$process.ProcessId
        $label = 'process ' + $id
        if ([string]$process.Name -ne '') { $label = [string]$process.Name + ' (' + $id + ')' }
        [pscustomobject]@{ id = $id; label = $label; created = $process.CreationDate; path = $path }
    }
})
$skippedIds = @(foreach ($one in $found) {
    $now = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = ' + $one.id)
    if ($null -ne $now) {
        if ($now.CreationDate -eq $one.created -and [string]$now.ExecutablePath -ceq $one.path) {
            $null = Stop-Process -Id $one.id -Force -ErrorAction SilentlyContinue
        } else { $one.id }
    }
})
$told = @(foreach ($one in $found) { if ($skippedIds -notcontains $one.id) { $one } })
$deadline = [DateTime]::UtcNow.AddSeconds([int]$wait)
while ($true) {
    $alive = @(foreach ($one in $told) {
        $now = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = ' + $one.id)
        if ($null -ne $now -and $now.CreationDate -eq $one.created -and [string]$now.ExecutablePath -ceq $one.path) { $one }
    })
    if ($alive.Count -eq 0 -or [DateTime]::UtcNow -ge $deadline) { break }
    Start-Sleep -Milliseconds 200
}
$aliveIds = @(foreach ($one in $alive) { $one.id })
[pscustomobject]@{
    stopped = @(foreach ($one in $told) { if ($aliveIds -notcontains $one.id) { [string]$one.label } })
    alive = @(foreach ($one in $alive) { [string]$one.label })
    skipped = @(foreach ($one in $found) { if ($skippedIds -contains $one.id) { [string]$one.label } })
}"#;

/// Stops every guest process that runs a program from the harness's bin folder, and reports
/// which of them are gone, which still run and which it left alone ([`Stopped`]).
pub(crate) fn stop(vm_id: &str, target: &str) -> Script {
    let bin = format!("{GUEST_BIN}\\");
    let arguments = [quote(&bin), STOP_WAIT_S.to_string()];
    guest("stop", vm_id, target, &arguments, STOP_INNER, DIRECT_TIMEOUT)
}

/// Writes the guest's System and Application Event Log entries since `since_ms` to
/// `eventlog.json` in the results folder, then copies that folder to `destination` on the host,
/// which must not exist yet.
pub(crate) fn collect(vm_id: &str, target: &str, destination: &Path, since_ms: i64) -> Script {
    let body = format!(
        r#"{credential}$results = {results}
$destination = {destination}
$since = [long]{since_ms}
$session = New-PSSession -VMId ([guid]{id}) -Credential $credential -ErrorAction Stop
$credential = $null
try {{
    $events = Invoke-Command -Session $session -ErrorAction Stop -ArgumentList $results, $since -ScriptBlock {{
        param($results, $since)
        $ErrorActionPreference = 'Stop'
        $start = [DateTimeOffset]::FromUnixTimeMilliseconds([long]$since).LocalDateTime
        $found = @(Get-WinEvent -FilterHashtable @{{ LogName = @('System', 'Application'); StartTime = $start }} -MaxEvents 5000 -ErrorAction SilentlyContinue)
        $entries = @(foreach ($entry in $found) {{
            [pscustomobject]@{{
                time = [string]$entry.TimeCreated.ToUniversalTime().ToString('o')
                log = [string]$entry.LogName
                provider = [string]$entry.ProviderName
                id = [int]$entry.Id
                level = [string]$entry.LevelDisplayName
                message = [string]$entry.Message
            }}
        }})
        $null = New-Item -ItemType Directory -Force -Path $results
        ConvertTo-Json -InputObject $entries -Depth 3 | Set-Content -LiteralPath (Join-Path $results 'eventlog.json') -Encoding UTF8
        $entries.Count
    }}
    Copy-Item -FromSession $session -LiteralPath $results -Destination $destination -Recurse -ErrorAction Stop
    $files = @(foreach ($file in @(Get-ChildItem -LiteralPath $destination -Recurse -File)) {{
        [string]$file.FullName.Substring($destination.Length).TrimStart('\')
    }})
    [pscustomobject]@{{ events = [int]$events; files = $files }}
}} finally {{
    Remove-PSSession -Session $session -ErrorAction SilentlyContinue
}}"#,
        credential = guest_credential(target),
        results = quote(GUEST_RESULTS),
        destination = quote(&destination.display().to_string()),
        id = quote(vm_id),
    );
    Script { name: "collect", body, timeout: COPY_TIMEOUT }
}

/// Makes `link` a directory junction to `target`, on the host. A junction needs neither
/// administrator rights nor developer mode, unlike a symbolic link.
pub(crate) fn junction(link: &Path, target: &Path) -> Script {
    let body = format!(
        r#"$link = {link}
$null = New-Item -ItemType Junction -Path $link -Target {target}
[pscustomobject]@{{ link = $link }}"#,
        link = quote(&link.display().to_string()),
        target = quote(&target.display().to_string())
    );
    Script { name: "junction", body, timeout: DIRECT_TIMEOUT }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VM_ID: &str = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
    const CHECKPOINT_ID: &str = "8c659387-1111-2222-3333-444455556666";
    const PIN: &str = "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15";

    fn sample_launch() -> Launch {
        Launch {
            program: format!("{GUEST_BIN}\\badwire-vmtests.exe"),
            arguments: vec!["--suite".into(), "smoke".into(), "--out".into(), GUEST_RESULTS.into()],
            stdout: format!("{GUEST_RESULTS}\\vmtests.stdout.txt"),
            stderr: format!("{GUEST_RESULTS}\\vmtests.stderr.txt"),
            exit: format!("{GUEST_RESULTS}\\vmtests.exit.txt"),
            folder: GUEST_RESULTS.into(),
        }
    }

    #[test]
    fn the_command_line_redirects_output_and_records_the_exit_code() {
        assert_eq!(
            sample_launch().cmd_arguments().unwrap(),
            "/d /s /v:on /c \"\"C:\\badwire-test\\bin\\badwire-vmtests.exe\" --suite smoke --out \
             C:\\badwire-test\\results 1> \"C:\\badwire-test\\results\\vmtests.stdout.txt\" 2> \
             \"C:\\badwire-test\\results\\vmtests.stderr.txt\" & echo !errorlevel! > \
             \"C:\\badwire-test\\results\\vmtests.exit.txt\"\""
        );
    }

    #[test]
    fn a_value_cmd_would_interpret_is_refused() {
        for bad in [
            "a&calc", "a|b", "%PATH%", "!x!", "a\"b", "a^b", "a>b", "(x)", "", "a\nb", "a b",
            "a\tb",
        ] {
            let mut launch = sample_launch();
            launch.arguments.push(bad.into());
            assert!(launch.cmd_arguments().is_err(), "{bad:?}");
        }
        let mut launch = sample_launch();
        launch.program = "C:\\x&y.exe".into();
        assert!(launch.cmd_arguments().is_err());
    }

    #[test]
    fn every_guest_script_builds_the_credential_and_drops_it() {
        let launched = Launched { pid: 7, created: "2026-12-14T10:00:00.0000000Z".into() };
        let scripts = [
            ping(VM_ID, "badwire-vm"),
            prepare(VM_ID, "badwire-vm", &[Path::new("C:\\x\\a.exe")]),
            firewall(
                VM_ID,
                "badwire-vm",
                "C:\\p.exe",
                Ipv4Addr::new(192, 168, 77, 2),
                Ipv4Addr::new(192, 168, 77, 1),
            ),
            launch(VM_ID, "badwire-vm", &sample_launch()).unwrap(),
            poll(VM_ID, "badwire-vm", &launched, "C:\\e.txt"),
            read(VM_ID, "badwire-vm", "C:\\f.txt", 4096),
            stop(VM_ID, "badwire-vm"),
            collect(VM_ID, "badwire-vm", Path::new("C:\\host\\vm"), 1),
            payload(VM_ID, "badwire-vm", Path::new("C:\\x\\WinDivert.zip"), PIN, true),
            payload(VM_ID, "badwire-vm", Path::new("C:\\x\\WinDivert.zip"), PIN, false),
            policy(VM_ID, "badwire-vm", Path::new("C:\\x\\policy-report.ps1")),
        ];
        for script in scripts {
            assert!(script.body.starts_with(&guest_credential("badwire-vm")), "{}", script.name);
            assert!(script.body.contains("$credential = $null"), "{}", script.name);
            assert_eq!(script.body.matches("[BadwireCredential]::Password(").count(), 1);
            assert!(script.body.contains(&format!("([guid]'{VM_ID}')")), "{}", script.name);
            assert!(script.timeout > Duration::ZERO);
        }
    }

    #[test]
    fn host_scripts_find_the_vm_by_id_and_the_checkpoint_by_comparing_names() {
        let script = restore(VM_ID, "it's", CHECKPOINT_ID);
        assert!(script.body.contains(&format!("Get-VM -Id ([guid]'{VM_ID}')")));
        assert!(script.body.contains("$name = 'it''s'"));
        assert!(script.body.contains("if ($snapshot.Name -eq $name)"));
        assert!(!script.body.contains("-Name $name"));
        let ping = ping(VM_ID, "badwire-vm");
        let before = ping.body.find("$before = ").unwrap();
        let clock = ping.body.find("$guestMs = Invoke-Command").unwrap();
        let after = ping.body.find("$after = ").unwrap();
        assert!(before < clock && clock < after, "only the clock call is bracketed");
        assert!(ping.body.find("Get-CimInstance").unwrap() < before);
        // The checkpoint is confirmed, by name and then by ID, before the VM is turned off.
        let found = script.body.find("$matching.Count -ne 1").unwrap();
        let same = script
            .body
            .find(&format!("if ([guid][string]$matching[0].Id -ne [guid]'{CHECKPOINT_ID}') {{"))
            .unwrap();
        let refused = script
            .body
            .find("the checkpoint changed since the check; the VM was left as it was.")
            .unwrap();
        let turned_off = script.body.find("Stop-VM").unwrap();
        let restored = script.body.find("Restore-VMCheckpoint").unwrap();
        assert!(found < same && same < refused && refused < turned_off && turned_off < restored);
        assert_eq!(script.body.matches("Stop-VM").count(), 1);
        assert_eq!(script.body.matches("Restore-VMCheckpoint").count(), 1);
        let start = start(VM_ID);
        assert!(start.body.contains("if ($vm.AutomaticCheckpointsEnabled)"));
        for script in [restore(VM_ID, "clean", CHECKPOINT_ID), start] {
            assert!(!script.body.contains("Credential"), "{}", script.name);
            for word in [
                "Set-Net",
                "New-Net",
                "Remove-Net",
                "Set-VM ",
                "Checkpoint-VM",
                "Remove-VMSnapshot",
            ] {
                assert!(!script.body.contains(word), "{} contains {word}", script.name);
            }
        }
    }

    #[test]
    fn the_firewall_rule_is_scoped_to_the_program_and_both_addresses() {
        let script = firewall(
            VM_ID,
            "c",
            "C:\\badwire-test\\bin\\badwire-probe.exe",
            Ipv4Addr::new(192, 168, 77, 2),
            Ipv4Addr::new(192, 168, 77, 1),
        );
        assert!(script.body.contains(
            "-ArgumentList 'badwire-test-probe-from-host', 'C:\\badwire-test\\bin\\badwire-probe.exe', '192.168.77.2', '192.168.77.1'"
        ));
        assert!(script.body.contains("-Direction Inbound -Action Allow -Protocol TCP -Program $program -LocalAddress $local -RemoteAddress $remote"));
    }

    #[test]
    fn the_archive_is_hashed_on_the_host_and_unpacked_only_in_the_guest() {
        let host = archive(Path::new("C:\\repo\\it's.zip"));
        assert!(host.body.starts_with("$path = 'C:\\repo\\it''s.zip'\n"), "{}", host.body);
        for word in ["Credential", "Invoke-Command", "PSSession", "Expand-Archive", "Copy-Item"] {
            assert!(!host.body.contains(word), "archive contains {word}");
        }

        let script =
            payload(VM_ID, "badwire-vm", Path::new("C:\\repo\\WinDivert-2.2.2-A.zip"), PIN, true);
        let body = &script.body;
        assert!(body.contains(&format!("$pin = '{PIN}'")), "{body}");
        assert!(body.contains("$folder = 'C:\\badwire-test\\windivert'"), "{body}");
        assert!(body.contains("$into = 'C:\\badwire-test\\windivert\\unpacked'"), "{body}");
        // The host's file is hashed again and compared with the pin before anything is copied.
        let host_check = body.find("if ($hostHash -ne $pin) {").unwrap();
        let copy = body.find("Copy-Item -LiteralPath $archive").unwrap();
        // The guest unpacks its copy only if the copy has the pinned hash.
        let guest_hash = body.find("$hash = [string](Get-FileHash -LiteralPath $zip").unwrap();
        let guest_check = body.find("if ($hash -eq $pin) {").unwrap();
        let unpack = body.find("Expand-Archive -LiteralPath $zip -DestinationPath $into").unwrap();
        assert!(host_check < copy && copy < guest_hash && guest_hash < guest_check);
        assert!(guest_check < unpack);
        assert_eq!(body.matches("Expand-Archive").count(), 1);
        // Nothing of the archive comes back to the host.
        assert!(!body.contains("-FromSession"), "{body}");

        // The two files `badwire doctor` reads go next to `badwire.exe`, by a copy that the
        // guest makes of its own unpacked files: only the zipped archive crosses from the host.
        assert!(body.contains("$bin = 'C:\\badwire-test\\bin'"), "{body}");
        let one_folder = body.find("if ($x64.Count -eq 1) {").unwrap();
        let place = body
            .find("Copy-Item -LiteralPath (Join-Path $x64[0] $file) -Destination (Join-Path $bin $file)")
            .unwrap();
        assert!(unpack < one_folder && one_folder < place);
        assert!(body.contains("foreach ($file in @('WinDivert.dll', 'WinDivert64.sys')) {"));
        assert_eq!(body.matches("Copy-Item").count(), 2);
        assert_eq!(body.matches("-ToSession").count(), 1);
        assert!(copy < place, "the copy from the host is the first of the two");
        assert!(body.contains("placed = @(foreach ($file in @($guest.placed)) { [string]$file })"));
    }

    #[test]
    fn the_payload_of_a_variant_run_puts_nothing_next_to_badwire() {
        let archive = Path::new("C:\\repo\\WinDivert-2.2.0-B.zip");
        let placing = payload(VM_ID, "badwire-vm", archive, PIN, true);
        let variant = payload(VM_ID, "badwire-vm", archive, PIN, false);
        assert_eq!(variant.name, "payload");
        assert_eq!(variant.timeout, placing.timeout);
        // The two scripts differ in the copy next to `badwire.exe` and in nothing else.
        assert!(placing.body.contains(PLACE_NEXT_TO_BADWIRE));
        assert_eq!(placing.body.replace(PLACE_NEXT_TO_BADWIRE, ""), variant.body);
        let body = &variant.body;
        // Only the zipped archive is copied, from the host; the guest copies no file.
        assert_eq!(body.matches("Copy-Item").count(), 1, "{body}");
        assert_eq!(body.matches("-ToSession").count(), 1, "{body}");
        assert!(!body.contains("Join-Path $bin"), "{body}");
        assert!(!body.contains("$x64.Count"), "{body}");
        // Everything else stays: both hashes against the pin, the unpacking in the guest only,
        // the search for the one x64 folder, whatever the archive's own folder is called.
        for kept in [
            "if ($hostHash -ne $pin) {",
            "if ($hash -eq $pin) {",
            "Expand-Archive -LiteralPath $zip -DestinationPath $into",
            "if ($directory.Name -eq 'x64' -and",
            "$placed = @()",
            "placed = @(foreach ($file in @($guest.placed)) { [string]$file })",
        ] {
            assert!(body.contains(kept), "{kept}: {body}");
        }
        assert!(!body.contains("2.2.2"), "the script names no release: {body}");
        assert!(!placing.body.replace("WinDivert-2.2.0-B.zip", "").contains("2.2."));
    }

    #[test]
    fn the_policy_report_runs_as_a_script_block_and_touches_no_execution_policy() {
        let script = policy(VM_ID, "badwire-vm", Path::new("C:\\repo\\policy-report.ps1"));
        let body = &script.body;
        assert!(body.contains("Get-Content -LiteralPath 'C:\\repo\\policy-report.ps1' -Raw"));
        assert!(body.contains(&format!(
            "Invoke-Command -VMId ([guid]'{VM_ID}') -Credential $credential -ErrorAction Stop \
             -ScriptBlock ([scriptblock]::Create($text))"
        )));
        assert_eq!(body.matches("[scriptblock]::Create(").count(), 1);
        for word in ["ExecutionPolicy", "Set-", "-File", "Invoke-Expression", "Copy-Item"] {
            assert!(!body.contains(word), "policy contains {word}");
        }
        assert_eq!(script.timeout, POLICY_TIMEOUT);
    }

    /// These parse each script with the real Windows PowerShell parser, without running it,
    /// and check every command against the list of what this module may run.
    #[cfg(windows)]
    mod windows {
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU32, Ordering};

        use serde::Deserialize;

        use super::*;
        use crate::powershell::{WindowsPowerShell, call};

        #[derive(Deserialize)]
        struct Parsed {
            errors: Vec<String>,
            commands: Vec<String>,
        }

        fn allowed(command: &str) -> bool {
            command.starts_with("Get-")
                || [
                    "Import-Module",
                    "New-Object",
                    "Where-Object",
                    "ForEach-Object",
                    "Add-Type",
                    "Invoke-Command",
                    "ConvertTo-Json",
                    "Test-BadwireAccessDenied",
                    "<ScriptBlockExpressionAst>",
                    "Stop-VM",
                    "Restore-VMCheckpoint",
                    "Start-VM",
                    "New-PSSession",
                    "Remove-PSSession",
                    "Copy-Item",
                    "Test-Path",
                    "Remove-Item",
                    "New-Item",
                    "Join-Path",
                    "Remove-NetFirewallRule",
                    "New-NetFirewallRule",
                    "Invoke-CimMethod",
                    "Stop-Process",
                    "Start-Sleep",
                    "Set-Content",
                    "Expand-Archive",
                ]
                .contains(&command)
        }

        /// Runs the restore script's ID comparison alone, on a stand-in for the checkpoint
        /// that has the ID `found`, and returns what it threw. No Hyper-V cmdlet runs.
        fn id_comparison(found: &str) -> Result<String, String> {
            let script = restore(VM_ID, "clean", CHECKPOINT_ID);
            let from = script.body.find("if ([guid][string]$matching[0].Id").unwrap();
            let to = script.body.find("$turnedOff = $false").unwrap();
            let comparison = &script.body[from..to];
            assert!(!comparison.contains("-VM"), "{comparison}");
            let body = format!(
                "$name = 'clean'\n$matching = @([pscustomobject]@{{ Id = [guid]{} }})\n\
                 {comparison}'the same checkpoint'",
                quote(found)
            );
            let script = Script { name: "compare", body, timeout: Duration::from_secs(60) };
            call::<String>(&WindowsPowerShell::new(), &script).map_err(|error| error.to_string())
        }

        #[test]
        fn the_restore_accepts_only_the_checkpoint_id_that_was_checked() {
            assert_eq!(id_comparison(CHECKPOINT_ID).as_deref(), Ok("the same checkpoint"));
            assert_eq!(
                id_comparison(&CHECKPOINT_ID.to_uppercase()).as_deref(),
                Ok("the same checkpoint")
            );
            let other = "8c659387-1111-2222-3333-444455556667";
            assert_eq!(
                id_comparison(other),
                Err(format!(
                    "The checkpoint named clean now has the ID {other}, not {CHECKPOINT_ID}: the \
                     checkpoint changed since the check; the VM was left as it was."
                ))
            );
        }

        /// The commands that change a network setting, processes or files, which the allow-list
        /// admits only for the guest.
        ///
        /// `Copy-Item` is one of them only in its local form, without `-ToSession` or
        /// `-FromSession`: [`placed`] reports that form under the name [`LOCAL_COPY`].
        const GUEST_ONLY: [&str; 7] = [
            "New-NetFirewallRule",
            "Remove-NetFirewallRule",
            "Stop-Process",
            "Remove-Item",
            "Invoke-CimMethod",
            "Set-Content",
            "Expand-Archive",
        ];

        /// How [`placed`] names a `Copy-Item` that copies inside one machine: it names neither
        /// `-ToSession` nor `-FromSession`, so it writes a file where it runs.
        const LOCAL_COPY: &str = "Copy-Item";

        #[derive(Debug, Deserialize)]
        struct Placed {
            errors: Vec<String>,
            /// Uses of a [`GUEST_ONLY`] command, or of a local `Copy-Item`, inside a guest script
            /// block.
            inside: Vec<String>,
            /// Uses anywhere else, which would run on the host.
            outside: Vec<String>,
            /// Each `New-PSSession` that names the VM by `-VMId` and nothing else.
            sessions: u32,
            /// The text of each other `New-PSSession`.
            bad_sessions: Vec<String>,
            /// Redirections to a file inside a guest script block.
            redirections_inside: u32,
            /// The text of each redirection to a file anywhere else, which would write on the
            /// host.
            redirections_outside: Vec<String>,
            /// Each definition that could change what a checked command name runs: a function
            /// named like one, or any alias definition. Any of them fails the whole script.
            shadows: Vec<String>,
        }

        /// Parses `text` with the real PowerShell parser, without running it, and checks four
        /// things by the syntax tree alone.
        ///
        /// Every `New-PSSession` must name the VM with `-VMId` and take no parameter but
        /// `-VMId`, `-Credential` and `-ErrorAction`, each with its value; anything else
        /// (`-ComputerName`, a positional or splatted argument, no `-VMId`) is a bad session.
        ///
        /// Each use of a [`GUEST_ONLY`] command is sorted by where it is, and so is each
        /// `Copy-Item` with neither a `-ToSession` nor a `-FromSession` parameter written out in
        /// full ([`LOCAL_COPY`]): it copies inside the machine it runs on, so on the host it
        /// would write a host file. A splatted or abbreviated session parameter is not seen and
        /// makes the copy count as local. It counts as inside the
        /// guest only if one of the script blocks around it is the argument of `-ScriptBlock` of
        /// an `Invoke-Command` that either names the VM (`-VMId`) or names a session with
        /// `-Session $variable`, the variable unqualified (not `$global:s`), that is a VM
        /// session. A variable is a VM session only if every binding of it anywhere in the
        /// script, guest script blocks included, is exactly `$v = <New-PSSession>`, with `$v`
        /// unqualified, `=` and a `New-PSSession` that passes the rule above, and there is at
        /// least one. Any other binding of the name, with or without a scope qualifier, makes
        /// it no VM session: a variable anywhere in the left side of another assignment (typed,
        /// array, scoped, `+=`, an index or member), `++` or `--`, a `param` or function
        /// parameter, a `foreach` variable, `[ref]$v`, a `data` section, or the value of
        /// `-OutVariable`, `-PipelineVariable`, `-ErrorVariable`, `-WarningVariable` or
        /// `-InformationVariable` (any prefix, their aliases, a leading `+`), or of `-Variable`
        /// of `Tee-Object` (`tee`, any prefix). A name that is not a constant there, any
        /// `Set-Variable` or `New-Variable` (`sv`, `nv`, `set`), or any string in the script
        /// that contains `Variable:` (a path on the Variable: drive, plain or
        /// provider-qualified, which `New-Item`, `Set-Item`, `Copy-Item` or `Set-Location`
        /// could use to set any variable) makes no
        /// variable a VM session. The automatic variables `$_`, `$PSItem` and `$input` are
        /// never VM sessions. Anything else, such as `Invoke-Command` with no target or a
        /// session from `Get-PSSession`, runs on the host.
        ///
        /// Each redirection to a file (`>`, `>>`, `2>`, `*>`) is sorted the same way, since it
        /// writes a file wherever it runs; `2>&1` writes none and is not counted.
        ///
        /// Anything that could change what a checked name runs is a shadow, and any shadow
        /// fails the whole script: a function or filter, anywhere, named `Invoke-Command`,
        /// `New-PSSession`, `Copy-Item` or one of [`GUEST_ONLY`] (with or without a scope
        /// qualifier), and any
        /// alias definition at all (`New-Alias`, `Set-Alias`, `Import-Alias`, `nal`, `sal`,
        /// `ipal`), since the alias's name is not resolved.
        ///
        /// What it does not check: commands other than those named, so .NET method calls such
        /// as `[IO.File]::Delete(...)` or `$process.Kill()` pass unseen; a variable set by other
        /// means, such as `$ExecutionContext.SessionState.PSVariable.Set(...)`,
        /// `Invoke-Expression`, a splatted `-OutVariable` or `-Variable`, or a `Variable:` path
        /// built at run time; a function or alias made through the `Function:` or `Alias:`
        /// drive, a module or a dot-sourced file; and abbreviated parameter names of
        /// `Invoke-Command` and `New-PSSession`, which simply fail the check. Host-level
        /// `New-Item`, and `Copy-Item` through a session, are by design and not in
        /// [`GUEST_ONLY`]: `prepare` and `payload` copy into the guest through their session,
        /// `collect` copies into the run folder on the host, and the junction `latest` is made
        /// under the results folder. Whether the session of such a copy is the VM's is the
        /// session rule above: every `New-PSSession` must name the VM.
        fn placed(text: &str) -> Placed {
            // The text goes through a file: inside the command line it would make it too long.
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let file = std::env::temp_dir().join(format!(
                "badwire-xtask-placed-{}-{}.ps1",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::write(&file, text).unwrap();
            let guarded: Vec<String> = GUEST_ONLY.iter().map(|name| quote(name)).collect();
            let body = format!(
                r#"$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile({file}, [ref]$null, [ref]$errors)
$guarded = @({guarded})
$parameterType = [System.Management.Automation.Language.CommandParameterAst]
$sessionParameters = @('VMId', 'Credential', 'ErrorAction')
$isVmSession = {{
    param($command)
    $elements = @($command.CommandElements)
    $names = New-Object 'System.Collections.Generic.List[string]'
    $i = 1
    while ($i -lt $elements.Count) {{
        $e = $elements[$i]
        if ($e -isnot $parameterType -or $sessionParameters -notcontains $e.ParameterName) {{ return $false }}
        $names.Add($e.ParameterName)
        if ($null -ne $e.Argument) {{ $i += 1 }} elseif ($i + 1 -lt $elements.Count -and $elements[$i + 1] -isnot $parameterType) {{ $i += 2 }} else {{ return $false }}
    }}
    return ($names -contains 'VMId')
}}
$sessions = 0
$badSessions = New-Object 'System.Collections.Generic.List[string]'
$commands = @($ast.FindAll({{ param($node) $node -is [System.Management.Automation.Language.CommandAst] }}, $true))
foreach ($command in $commands) {{
    if ($command.GetCommandName() -ne 'New-PSSession') {{ continue }}
    if (& $isVmSession $command) {{ $sessions += 1 }} else {{ $badSessions.Add($command.Extent.Text) }}
}}
# A variable is a VM session if every binding of it is `$v = <good New-PSSession>`, and one is.
# The map is keyed by the name without its scope qualifier; `$state.unknown` means that some
# binding could have named any variable.
$variableType = [System.Management.Automation.Language.VariableExpressionAst]
# The automatic variables `$_`, `$PSItem` and `$input` are set by PowerShell itself: never a VM
# session.
$vmSession = @{{ '_' = $false; 'PSItem' = $false; 'input' = $false }}
$state = @{{ unknown = $false }}
$bare = {{ param($path) $path.Substring($path.LastIndexOf(':') + 1) }}
# A function named like a checked command, or any alias definition, could change what that name
# runs: the whole script fails.
$shadowable = @('Invoke-Command', 'New-PSSession', 'Copy-Item') + $guarded
$shadows = New-Object 'System.Collections.Generic.List[string]'
foreach ($node in @($ast.FindAll({{ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }}, $true))) {{
    if ($shadowable -contains (& $bare $node.Name)) {{ $shadows.Add('function ' + $node.Name) }}
}}
foreach ($command in $commands) {{
    if (@('New-Alias', 'Set-Alias', 'Import-Alias', 'nal', 'sal', 'ipal') -contains $command.GetCommandName()) {{ $shadows.Add($command.Extent.Text) }}
}}
# A path on the Variable: drive, given to any cmdlet, can set any variable; so can a
# provider-qualified one (`Microsoft.PowerShell.Core\Variable::s`).
$stringTypes = @([System.Management.Automation.Language.StringConstantExpressionAst], [System.Management.Automation.Language.ExpandableStringExpressionAst])
foreach ($node in @($ast.FindAll({{ param($n) $n -is $stringTypes[0] -or $n -is $stringTypes[1] }}, $true))) {{
    if ($node.Value.IndexOf('variable:', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {{ $state.unknown = $true }}
}}
$bind = {{
    param($name, $good)
    if ($vmSession.ContainsKey($name)) {{ $vmSession[$name] = $vmSession[$name] -and $good }} else {{ $vmSession[$name] = $good }}
}}
$bindAllIn = {{
    param($node)
    foreach ($v in @($node.FindAll({{ param($n) $n -is $variableType }}, $true))) {{ & $bind (& $bare $v.VariablePath.UserPath) $false }}
}}
foreach ($assignment in @($ast.FindAll({{ param($node) $node -is [System.Management.Automation.Language.AssignmentStatementAst] }}, $true))) {{
    $left = $assignment.Left
    $good = $false
    $right = $assignment.Right
    if ($left -is $variableType -and $left.VariablePath.IsUnqualified -and $assignment.Operator -eq 'Equals' -and
        $right -is [System.Management.Automation.Language.PipelineAst] -and $right.PipelineElements.Count -eq 1) {{
        $first = $right.PipelineElements[0]
        $good = $first -is [System.Management.Automation.Language.CommandAst] -and $first.GetCommandName() -eq 'New-PSSession' -and (& $isVmSession $first)
    }}
    if ($good) {{ & $bind $left.VariablePath.UserPath $true }} else {{ & $bindAllIn $left }}
}}
foreach ($node in @($ast.FindAll({{ param($n) $n -is [System.Management.Automation.Language.UnaryExpressionAst] }}, $true))) {{
    if (@('PlusPlus', 'MinusMinus', 'PostfixPlusPlus', 'PostfixMinusMinus') -contains [string]$node.TokenKind) {{ & $bindAllIn $node.Child }}
}}
foreach ($node in @($ast.FindAll({{ param($n) $n -is [System.Management.Automation.Language.ParameterAst] }}, $true))) {{ & $bindAllIn $node.Name }}
foreach ($node in @($ast.FindAll({{ param($n) $n -is [System.Management.Automation.Language.ForEachStatementAst] }}, $true))) {{ & $bindAllIn $node.Variable }}
foreach ($node in @($ast.FindAll({{ param($n) $n -is [System.Management.Automation.Language.DataStatementAst] }}, $true))) {{
    if ($null -ne $node.Variable) {{ & $bind (& $bare $node.Variable) $false }}
}}
foreach ($node in @($ast.FindAll({{ param($n) $n -is [System.Management.Automation.Language.ConvertExpressionAst] }}, $true))) {{
    if ($node.Type.TypeName.Name -eq 'ref') {{ & $bindAllIn $node.Child }}
}}
$setters = @('OutVariable', 'PipelineVariable', 'ErrorVariable', 'WarningVariable', 'InformationVariable')
$setterAliases = @('ov', 'pv', 'ev', 'wv', 'iv')
foreach ($command in $commands) {{
    if (@('Set-Variable', 'New-Variable', 'sv', 'nv', 'set') -contains $command.GetCommandName()) {{ $state.unknown = $true }}
    $tee = @('Tee-Object', 'tee') -contains $command.GetCommandName()
    $elements = @($command.CommandElements)
    for ($i = 1; $i -lt $elements.Count; $i++) {{
        $e = $elements[$i]
        if ($e -isnot $parameterType) {{ continue }}
        $p = $e.ParameterName
        $sets = ($setterAliases -contains $p) -or @($setters | Where-Object {{ $_.StartsWith($p, [System.StringComparison]::OrdinalIgnoreCase) }}).Count -gt 0 -or
            ($tee -and 'Variable'.StartsWith($p, [System.StringComparison]::OrdinalIgnoreCase))
        if (-not $sets) {{ continue }}
        $value = if ($null -ne $e.Argument) {{ $e.Argument }} elseif ($i + 1 -lt $elements.Count -and $elements[$i + 1] -isnot $parameterType) {{ $elements[$i + 1] }} else {{ $null }}
        if ($value -is [System.Management.Automation.Language.StringConstantExpressionAst]) {{
            & $bind (& $bare $value.Value.TrimStart('+')) $false
        }} elseif ($null -ne $value) {{ $state.unknown = $true }}
    }}
}}
# Whether `$start` is inside a script block that runs in the guest.
$inGuest = {{
    param($start)
    for ($node = $start.Parent; $null -ne $node; $node = $node.Parent) {{
        $call = $node.Parent
        if (-not ($node -is [System.Management.Automation.Language.ScriptBlockExpressionAst] -and
            $call -is [System.Management.Automation.Language.CommandAst] -and
            $call.GetCommandName() -eq 'Invoke-Command')) {{ continue }}
        $elements = @($call.CommandElements)
        $at = [array]::IndexOf($elements, $node)
        $before = if ($at -gt 0) {{ $elements[$at - 1] }} else {{ $null }}
        if (-not ($before -is $parameterType -and $before.ParameterName -eq 'ScriptBlock')) {{ continue }}
        for ($i = 1; $i -lt $elements.Count; $i++) {{
            $e = $elements[$i]
            if ($e -isnot $parameterType) {{ continue }}
            if ($e.ParameterName -eq 'VMId') {{ return $true }}
            if ($e.ParameterName -eq 'Session') {{
                $value = if ($null -ne $e.Argument) {{ $e.Argument }} elseif ($i + 1 -lt $elements.Count) {{ $elements[$i + 1] }} else {{ $null }}
                if ($value -is $variableType -and $value.VariablePath.IsUnqualified -and -not $state.unknown -and
                    $vmSession[$value.VariablePath.UserPath] -eq $true) {{ return $true }}
            }}
        }}
    }}
    return $false
}}
$inside = New-Object 'System.Collections.Generic.List[string]'
$outside = New-Object 'System.Collections.Generic.List[string]'
# A Copy-Item that names neither -ToSession nor -FromSession copies inside the machine it runs on.
$localCopy = {{
    param($command)
    if ($command.GetCommandName() -ne 'Copy-Item') {{ return $false }}
    foreach ($e in @($command.CommandElements)) {{
        if ($e -is $parameterType -and @('ToSession', 'FromSession') -contains $e.ParameterName) {{ return $false }}
    }}
    return $true
}}
foreach ($command in $commands) {{
    $name = $command.GetCommandName()
    if ($null -eq $name) {{ continue }}
    if ($guarded -notcontains $name -and -not (& $localCopy $command)) {{ continue }}
    if (& $inGuest $command) {{ $inside.Add($name) }} else {{ $outside.Add($name) }}
}}
$redirectionsInside = 0
$redirectionsOutside = New-Object 'System.Collections.Generic.List[string]'
foreach ($node in @($ast.FindAll({{ param($n) $n -is [System.Management.Automation.Language.FileRedirectionAst] }}, $true))) {{
    if (& $inGuest $node) {{ $redirectionsInside += 1 }} else {{ $redirectionsOutside.Add($node.Extent.Text) }}
}}
[pscustomobject]@{{
    errors = @(foreach ($e in @($errors)) {{ [string]$e.Message }})
    inside = @($inside)
    outside = @($outside)
    sessions = [int]$sessions
    bad_sessions = @($badSessions)
    redirections_inside = [int]$redirectionsInside
    redirections_outside = @($redirectionsOutside)
    shadows = @($shadows)
}}"#,
                file = quote(&file.display().to_string()),
                guarded = guarded.join(", ")
            );
            let parser = Script { name: "parse", body, timeout: Duration::from_secs(60) };
            let found = call(&WindowsPowerShell::new(), &parser);
            let _ = std::fs::remove_file(&file);
            found.unwrap()
        }

        /// The check itself: it must catch a host-level use, an `Invoke-Command` that runs on
        /// the host and a session that is not the VM's, and accept the guest's forms. These are
        /// only parsed, never run.
        #[test]
        fn the_guest_only_check_tells_the_host_from_the_guest() {
            let vm_session =
                "$s = New-PSSession -VMId ([guid]'x') -Credential $c -ErrorAction Stop";
            let replaced = format!(
                "{vm_session}\n$s = Get-PSSession\nInvoke-Command -Session $s -ScriptBlock {{ Remove-Item x }}"
            );
            let host = [
                "Remove-Item -LiteralPath 'C:\\x' -Recurse -Force",
                "Invoke-Command -ScriptBlock { New-NetFirewallRule -Name x }",
                "& { Stop-Process -Id 1 }",
                "Invoke-Command -VMId ([guid]'x') -ArgumentList 1 { Remove-NetFirewallRule -Name x }",
                "Invoke-Command -VMId ([guid]'x') -ScriptBlock { 1 }; Remove-Item x",
                "Invoke-CimMethod -ClassName Win32_Process -MethodName Create",
                "'x' | Set-Content -LiteralPath 'C:\\x'",
                "Expand-Archive -LiteralPath 'C:\\x.zip' -DestinationPath 'C:\\x'",
                // A copy inside the host, in any form that names no session in full.
                "Copy-Item -LiteralPath 'C:\\a' -Destination 'C:\\b'",
                "Copy-Item 'C:\\a' 'C:\\b' -Recurse",
                "Copy-Item @arguments",
                "Copy-Item 'C:\\a' 'C:\\b' -ToS $s",
                "& { Copy-Item 'C:\\a' 'C:\\b' }",
                // A session that is not the VM's, or not known to be: its script block runs on
                // the host, or on another computer.
                "$s = Get-PSSession; Invoke-Command -Session $s -ScriptBlock { Stop-Process -Id 1 }",
                "Invoke-Command -Session $t -ScriptBlock { Stop-Process -Id 1 }",
                replaced.as_str(),
            ];
            for text in host {
                let found = placed(text);
                assert!(found.errors.is_empty(), "{text}: {:?}", found.errors);
                assert_eq!(found.outside.len(), 1, "{text}: {found:?}");
                assert!(found.inside.is_empty(), "{text}: {found:?}");
            }
            // A good session in `$s`, then another binding of `$s` in any form: the session is
            // no longer known to be the VM's, so its script block counts as the host's.
            let rebinds = [
                "[System.Management.Automation.Runspaces.PSSession]$s = Get-PSSession",
                "$s, $t = (Get-PSSession), 1",
                "$global:s = Get-PSSession",
                "$script:s = Get-PSSession",
                "$s += Get-PSSession",
                "$s++",
                "function f { param($s) $s }; f (Get-PSSession)",
                "function f($s) { $s }; f (Get-PSSession)",
                "foreach ($s in Get-PSSession) { }",
                "Get-PSSession -OutVariable s",
                "Get-PSSession -ov s",
                "Get-PSSession -OutVar +s",
                "Get-PSSession -OutVariable:global:s",
                "Get-PSSession -PipelineVariable s | ForEach-Object { 1 }",
                "Get-PSSession -pv s | ForEach-Object { 1 }",
                // A name that is not a constant could be any variable's.
                "Get-PSSession -OutVariable $name",
                // The Variable: drive, with any cmdlet that takes a path.
                "New-Item -Path Variable:\\s -Value (Get-PSSession) -Force",
                "New-Item -Path:variable:s -Value (Get-PSSession)",
                "$t = Get-PSSession; Copy-Item Variable:\\t Variable:\\s",
                "Set-Item 'Variable:/s' (Get-PSSession)",
                "Set-Location Variable:; Set-Item s (Get-PSSession)",
                "Set-Item Microsoft.PowerShell.Core\\Variable::s (Get-PSSession)",
                // `set` is an alias of Set-Variable.
                "set s (Get-PSSession)",
                // Tee-Object sets the variable its -Variable names.
                "Get-PSSession | Tee-Object -Variable s",
                "Get-PSSession | Tee-Object -Var s",
                "Get-PSSession | tee -Variable:s",
                "Get-PSSession | Tee-Object -Variable $name",
            ];
            for rebind in rebinds {
                let text = format!(
                    "{vm_session}\n{rebind}\nInvoke-Command -Session $s -ScriptBlock {{ Remove-Item x }}"
                );
                let found = placed(&text);
                assert!(found.errors.is_empty(), "{text}: {:?}", found.errors);
                // The one rebind that uses a local Copy-Item is itself a host-level use.
                let expected: &[&str] = if rebind.contains("Copy-Item") {
                    &[LOCAL_COPY, "Remove-Item"]
                } else {
                    &["Remove-Item"]
                };
                assert_eq!(found.outside, expected, "{text}: {found:?}");
                assert!(found.inside.is_empty(), "{text}: {found:?}");
            }
            // An automatic variable is never a VM session: PowerShell sets it itself.
            for auto in ["$_", "$PSItem", "$psitem", "$input"] {
                let text = format!(
                    "{auto} = New-PSSession -VMId ([guid]'x') -Credential $c -ErrorAction Stop\n\
                     Invoke-Command -Session {auto} -ScriptBlock {{ Remove-Item x }}"
                );
                let found = placed(&text);
                assert!(found.errors.is_empty(), "{text}: {:?}", found.errors);
                assert_eq!(found.outside, ["Remove-Item"], "{text}: {found:?}");
                assert!(found.inside.is_empty(), "{text}: {found:?}");
            }
            // A function or alias that could stand for Invoke-Command, New-PSSession or a
            // guest-only command fails the whole script, wherever it is.
            let shadowing = [
                "function Invoke-Command { param($Session, $ScriptBlock) & $ScriptBlock }",
                "function global:Invoke-Command { }",
                "function New-PSSession { Get-PSSession }",
                "function script:Stop-Process { }",
                "filter Remove-Item { }",
                "function Copy-Item { }",
                "Invoke-Command -VMId ([guid]'x') -ScriptBlock { function Set-Content { } }",
                "New-Alias Invoke-Command ForEach-Object",
                "Set-Alias -Name New-PSSession -Value Get-PSSession",
                "nal -Name:Remove-Item -Value:Write-Output",
                "sal Set-Content Out-Null",
                "Set-Alias $name Write-Output",
            ];
            for shadow in shadowing {
                let text = format!(
                    "{shadow}\n{vm_session}\nInvoke-Command -Session $s -ScriptBlock {{ Remove-Item x }}"
                );
                let found = placed(&text);
                assert!(found.errors.is_empty(), "{text}: {:?}", found.errors);
                assert_eq!(found.shadows.len(), 1, "{text}: {found:?}");
            }
            assert!(placed("function f { }").shadows.is_empty());
            // A good session used under a scope qualifier may be another variable.
            let text = format!(
                "{vm_session}\nInvoke-Command -Session $global:s -ScriptBlock {{ Remove-Item x }}"
            );
            assert_eq!(placed(&text).outside, ["Remove-Item"], "{text}");
            // A redirection to a file writes it wherever it runs: on the host outside a guest
            // script block.
            for text in ["'x' > 'C:\\x'", "'x' >> C:\\x", "Get-Item x 2> C:\\x", "& { 1 *> C:\\x }"]
            {
                let found = placed(text);
                assert!(found.errors.is_empty(), "{text}: {:?}", found.errors);
                assert_eq!(found.redirections_outside.len(), 1, "{text}: {found:?}");
                assert!(found.outside.is_empty(), "{text}: {found:?}");
            }
            let found = placed("Invoke-Command -VMId ([guid]'x') -ScriptBlock { 'x' > 'C:\\x' }");
            assert!(found.redirections_outside.is_empty(), "{found:?}");
            assert_eq!(found.redirections_inside, 1, "{found:?}");
            // Every New-PSSession must name the VM, and nothing else; a session from one that
            // does not is not the VM's either.
            let sessions = [
                "$s = New-PSSession; Invoke-Command -Session $s -ScriptBlock { Stop-Process -Id 1 }",
                "$s = New-PSSession -ComputerName h\nInvoke-Command -Session $s -ScriptBlock { Remove-Item x }",
                "$s = New-PSSession -VMId ([guid]'x') -ComputerName h; Invoke-Command -Session $s -ScriptBlock { Remove-Item x }",
                "$s = New-PSSession 'h' -VMId ([guid]'x'); Invoke-Command -Session $s -ScriptBlock { Remove-Item x }",
                "$s = New-PSSession @p; Invoke-Command -Session $s -ScriptBlock { Remove-Item x }",
            ];
            for text in sessions {
                let found = placed(text);
                assert!(found.errors.is_empty(), "{text}: {:?}", found.errors);
                assert_eq!(found.bad_sessions.len(), 1, "{text}: {found:?}");
                assert_eq!(found.sessions, 0, "{text}: {found:?}");
                assert_eq!(found.outside.len(), 1, "{text}: {found:?}");
            }
            let found = placed("New-PSSession -ComputerName h");
            assert_eq!(found.bad_sessions, ["New-PSSession -ComputerName h"]);
            let guest = [
                String::from(
                    "Invoke-Command -VMId ([guid]'x') -ArgumentList 1 -ScriptBlock { param($a) Remove-Item $a }",
                ),
                format!(
                    "{vm_session}\nInvoke-Command -Session $s -ErrorAction Stop -ScriptBlock {{ & {{ Stop-Process -Id 1 }} }}"
                ),
                // A copy inside the guest.
                String::from(
                    "Invoke-Command -VMId ([guid]'x') -ScriptBlock { Copy-Item -LiteralPath 'C:\\a' -Destination 'C:\\b' }",
                ),
            ];
            for text in guest {
                let found = placed(&text);
                assert!(found.errors.is_empty(), "{text}: {:?}", found.errors);
                assert_eq!(found.inside.len(), 1, "{text}: {found:?}");
                assert!(found.outside.is_empty(), "{text}: {found:?}");
                assert!(found.bad_sessions.is_empty(), "{text}: {found:?}");
                assert!(found.shadows.is_empty(), "{text}: {found:?}");
            }
            // A copy through a session is neither: it crosses between the host and the guest,
            // and the session rule says whose session it is.
            for text in [
                format!(
                    "{vm_session}\nCopy-Item -LiteralPath 'C:\\a' -Destination 'C:\\b' -ToSession $s"
                ),
                format!(
                    "{vm_session}\nCopy-Item -FromSession $s -LiteralPath 'C:\\a' -Destination 'C:\\b'"
                ),
            ] {
                let found = placed(&text);
                assert!(found.errors.is_empty(), "{text}: {:?}", found.errors);
                assert!(found.inside.is_empty() && found.outside.is_empty(), "{text}: {found:?}");
                assert_eq!(found.sessions, 1, "{text}: {found:?}");
            }
        }

        /// The allow-list below admits commands that change network settings, processes and
        /// files. Each of [`GUEST_ONLY`] may run only in the guest, and every session must be
        /// the VM's: a host-level use, another session, a redirection to a file on the host or
        /// a function or alias that could stand for a checked command fails this test.
        /// [`placed`] says what this does not check.
        #[test]
        fn network_process_and_file_changes_run_only_in_the_guest() {
            let launched = Launched { pid: 7, created: String::new() };
            let local = Ipv4Addr::new(192, 168, 77, 2);
            let remote = Ipv4Addr::new(192, 168, 77, 1);
            let scripts = [
                restore(VM_ID, "clean", CHECKPOINT_ID),
                start(VM_ID),
                ping(VM_ID, "badwire-vm"),
                prepare(VM_ID, "badwire-vm", &[Path::new("C:\\x\\a.exe")]),
                firewall(VM_ID, "badwire-vm", "C:\\p.exe", local, remote),
                launch(VM_ID, "badwire-vm", &sample_launch()).unwrap(),
                poll(VM_ID, "badwire-vm", &launched, "C:\\e.txt"),
                read(VM_ID, "badwire-vm", "C:\\f.txt", 4096),
                stop(VM_ID, "badwire-vm"),
                collect(VM_ID, "badwire-vm", Path::new("C:\\host\\vm"), 1),
                junction(Path::new("C:\\r\\latest"), Path::new("C:\\r\\run")),
                archive(Path::new("C:\\x\\WinDivert.zip")),
                payload(VM_ID, "badwire-vm", Path::new("C:\\x\\WinDivert.zip"), PIN, true),
                payload(VM_ID, "badwire-vm", Path::new("C:\\x\\WinDivert.zip"), PIN, false),
                policy(VM_ID, "badwire-vm", Path::new("C:\\x\\policy-report.ps1")),
            ];
            let mut seen = Vec::new();
            let mut with_sessions = Vec::new();
            for script in scripts {
                let found = placed(&script.full_text());
                assert!(found.errors.is_empty(), "{}: {:?}", script.name, found.errors);
                assert!(
                    found.outside.is_empty(),
                    "{} runs {:?} on the host",
                    script.name,
                    found.outside
                );
                assert!(
                    found.bad_sessions.is_empty(),
                    "{} opens a session that is not the VM's: {:?}",
                    script.name,
                    found.bad_sessions
                );
                assert!(
                    found.redirections_outside.is_empty(),
                    "{} redirects to a file on the host: {:?}",
                    script.name,
                    found.redirections_outside
                );
                assert!(
                    found.shadows.is_empty(),
                    "{} defines a function or alias that could stand for a checked command: {:?}",
                    script.name,
                    found.shadows
                );
                if found.sessions > 0 {
                    with_sessions.push(script.name);
                }
                seen.extend(found.inside);
            }
            // The session rule saw the sessions the scripts open.
            assert_eq!(with_sessions, ["ping", "prepare", "collect", "payload", "payload"]);
            // The check saw every one of them where the scripts use it.
            for name in GUEST_ONLY {
                assert!(seen.iter().any(|found| found == name), "{name} was not found: {seen:?}");
            }
            // The one local copy, which puts the WinDivert files next to `badwire.exe`, is
            // inside the guest too. The payload script of a variant run has none.
            assert_eq!(seen.iter().filter(|found| *found == LOCAL_COPY).count(), 1, "{seen:?}");
        }

        /// `policy` hands `spikes/driver-probe/policy-report.ps1` to the guest, so what that
        /// file runs matters as much as a script of this module. It is parsed here, never run:
        /// it must parse, run only commands that read, start no program but
        /// `CiTool.exe -lp -json` (list policies), and write no file.
        #[test]
        fn the_policy_report_parses_and_runs_only_commands_that_read() {
            let file = crate::vm_build::workspace_root()
                .join("spikes")
                .join("driver-probe")
                .join("policy-report.ps1");
            let text = std::fs::read_to_string(&file).unwrap();
            let body = format!(
                r#"$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile({}, [ref]$null, [ref]$errors)
$functions = @(foreach ($f in @($ast.FindAll({{ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }}, $true))) {{ [string]$f.Name }})
$found = $ast.FindAll({{ param($node) $node -is [System.Management.Automation.Language.CommandAst] }}, $true)
$commands = @(foreach ($command in @($found)) {{
    $name = $command.GetCommandName()
    if ($null -eq $name) {{ $name = '<' + $command.CommandElements[0].GetType().Name + '>' }}
    if ($functions -notcontains $name) {{ [string]$name }}
}})
$redirections = @($ast.FindAll({{ param($node) $node -is [System.Management.Automation.Language.FileRedirectionAst] }}, $true)).Count
[pscustomobject]@{{ errors = @(foreach ($e in @($errors)) {{ [string]$e.Message }}); commands = $commands; functions = $functions; redirections = [int]$redirections }}"#,
                quote(&file.display().to_string())
            );
            #[derive(Deserialize)]
            struct Report {
                errors: Vec<String>,
                commands: Vec<String>,
                functions: Vec<String>,
                redirections: u32,
            }
            let parser = Script { name: "parse", body, timeout: Duration::from_secs(60) };
            let report: Report = call(&WindowsPowerShell::new(), &parser).unwrap();
            assert!(report.errors.is_empty(), "{:?}", report.errors);
            assert_eq!(report.redirections, 0);
            // Everything else the file calls is one of its own functions, defined in it.
            let reading = [
                "Confirm-SecureBootUEFI",
                "ConvertFrom-Json",
                "ConvertTo-Json",
                "ForEach-Object",
                "Join-Path",
                "New-Object",
                "Select-Object",
                "Set-StrictMode",
                "Sort-Object",
                "Test-Path",
                "Where-Object",
                "Write-Output",
            ];
            for command in &report.commands {
                assert!(
                    command.starts_with("Get-") || reading.contains(&command.as_str()),
                    "policy-report.ps1 runs {command}"
                );
            }
            // None of its functions stands for a command that changes something.
            for function in &report.functions {
                assert!(!GUEST_ONLY.contains(&function.as_str()), "{function}");
                for verb in ["Set-", "Remove-", "Stop-", "Start-", "Restart-", "Clear-", "Disable-"]
                {
                    assert!(!function.starts_with(verb), "{function}");
                }
            }
            // The one program it starts is CiTool, to list policies.
            assert_eq!(text.matches("[Diagnostics.Process]::Start(").count(), 1);
            assert_eq!(text.matches("Invoke-Program $").count(), 1);
            assert!(text.contains("Invoke-Program $citool '-lp -json' $CiToolTimeoutMs"));
            for word in ["Set-ExecutionPolicy", "Invoke-Expression", "Add-Type", "::WriteAll"] {
                assert!(!text.contains(word), "policy-report.ps1 contains {word}");
            }
        }

        /// A copy of `ping.exe` in a folder of its own, pinging this machine for two minutes:
        /// a process for the stop script to find by its folder. It is ended, and the folder
        /// removed, when this goes.
        struct Sleeper {
            folder: PathBuf,
            child: std::process::Child,
        }

        impl Sleeper {
            fn start() -> Self {
                static NEXT: AtomicU32 = AtomicU32::new(0);
                let folder = std::env::temp_dir().join(format!(
                    "badwire-xtask-stop-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                let _ = std::fs::remove_dir_all(&folder);
                std::fs::create_dir_all(&folder).unwrap();
                // The long form of the path, which is the one Windows reports for the process.
                let folder = std::fs::canonicalize(&folder).unwrap();
                let folder = PathBuf::from(
                    folder.display().to_string().trim_start_matches(r"\\?\").to_owned(),
                );
                let system = std::env::var("SystemRoot").unwrap();
                let program = folder.join("sleeper.exe");
                std::fs::copy(Path::new(&system).join("System32").join("PING.EXE"), &program)
                    .unwrap();
                let child = std::process::Command::new(&program)
                    .args(["-n", "120", "127.0.0.1"])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .unwrap();
                Self { folder, child }
            }

            /// The folder with a backslash at its end, as the stop script takes it.
            fn bin(&self) -> String {
                format!("{}\\", self.folder.display())
            }
        }

        impl Drop for Sleeper {
            fn drop(&mut self) {
                let _ = self.child.kill();
                let _ = self.child.wait();
                let _ = std::fs::remove_dir_all(&self.folder);
            }
        }

        /// An answer of the stop script with these processes in its three lists.
        fn stopped(gone: &[&str], alive: &[&str], skipped: &[&str]) -> Stopped {
            let list = |names: &[&str]| names.iter().map(|name| String::from(*name)).collect();
            Stopped { stopped: list(gone), alive: list(alive), skipped: list(skipped) }
        }

        /// Runs the guest's part of the stop script on this machine, for the programs under
        /// `bin`, after the PowerShell text `before`. The answer goes through PowerShell's
        /// serializer and back, as an answer from the guest does, before it is read.
        fn stop_here(bin: &str, before: &str, wait: u32) -> Stopped {
            try_stop_here(&quote(bin), before, wait).unwrap()
        }

        /// [`stop_here`] with the folder as a PowerShell expression, and with what failed.
        fn try_stop_here(bin: &str, before: &str, wait: u32) -> Result<Stopped, String> {
            let (params, rest) = STOP_INNER.split_once('\n').unwrap();
            let body = format!(
                "{before}\n$answer = & {{\n{params}\n$ErrorActionPreference = 'Stop'\n{rest}\n}} \
                 {bin} {wait}\n[System.Management.Automation.PSSerializer]::Deserialize(\
                 [System.Management.Automation.PSSerializer]::Serialize($answer, 1))"
            );
            let script = Script { name: "stop-here", body, timeout: Duration::from_secs(60) };
            call(&WindowsPowerShell::new(), &script).map_err(|error| error.to_string())
        }

        /// The script selects processes by the start of their program's path. A folder that is
        /// empty, or a drive root, would select every process, or every one of a drive.
        #[test]
        fn the_stop_refuses_a_folder_that_is_none_before_it_lists_or_stops_anything() {
            let mut sleeper = Sleeper::start();
            // On this machine neither command may run for such a folder, whatever the script
            // does: both are replaced. The listing fails with a word of its own, so a script
            // that lists before it checks is told from one that refuses.
            let harmless =
                "function Stop-Process { }\nfunction Get-CimInstance { throw 'the listing ran' }";
            for bad in [
                r"''",
                r"'C:\'",
                r"'C:'",
                r"'\'",
                r"'C:\\'",
                r"'bin\'",
                r"'C:\bin'",
                r"$null",
                r"42",
            ] {
                let error = try_stop_here(bad, harmless, 1).unwrap_err();
                assert!(error.contains("is not a folder below a drive root"), "{bad}: {error}");
                assert!(!error.contains("the listing ran"), "{bad}: {error}");
            }
            assert!(sleeper.child.try_wait().unwrap().is_none(), "the process still runs");
            // A real folder passes the check and comes to the listing.
            let error = try_stop_here(&quote(&sleeper.bin()), harmless, 1).unwrap_err();
            assert!(error.contains("the listing ran"), "{error}");
        }

        #[test]
        fn the_stop_reports_the_processes_that_are_gone_and_those_that_still_run() {
            // Only the process this test starts, from a folder this test makes, is stopped.
            let mut sleeper = Sleeper::start();
            let bin = sleeper.bin();
            let it = format!("sleeper.exe ({})", sleeper.child.id());

            // A stop that does nothing, as when Stop-Process fails and its error is silenced:
            // the process is looked for again and reported as still running.
            let answer = stop_here(&bin, "function Stop-Process { }", 1);
            assert_eq!(answer, stopped(&[], &[&it], &[]));
            assert!(sleeper.child.try_wait().unwrap().is_none(), "the process was not stopped");

            // The real stop: the process is gone, and reported as gone.
            let answer = stop_here(&bin, "", STOP_WAIT_S);
            assert_eq!(answer, stopped(&[&it], &[], &[]));
            assert!(!sleeper.child.wait().unwrap().success());

            // Nothing is left to stop.
            let answer = stop_here(&bin, "", STOP_WAIT_S);
            assert_eq!(answer, stopped(&[], &[], &[]));
        }

        /// Between the listing and the stop a listed process can end and its ID go to another
        /// process. So each one is read again by its ID just before it is stopped, and stopped
        /// only if it is still the process that was listed. One that is not is reported as
        /// skipped, not as stopped: nothing was stopped.
        #[test]
        fn the_stop_leaves_a_process_that_is_no_longer_the_one_listed() {
            // The listing is the real one. Each later look by ID is changed as `change` says,
            // as if another process held the ID by then. `Stop-Process` is the real cmdlet: a
            // script that stops by ID alone ends the process this test started, and fails here.
            let reused = |change: &str| {
                format!(
                    "$real = Get-Command -Name Get-CimInstance -CommandType Cmdlet\n\
                     function Get-CimInstance {{\n    param($ClassName, $Filter)\n    \
                     if (-not $Filter) {{ return (& $real -ClassName $ClassName) }}\n    \
                     $now = & $real -ClassName $ClassName -Filter $Filter\n    \
                     if ($null -eq $now) {{ return $null }}\n    \
                     $seen = [pscustomobject]@{{ ProcessId = $now.ProcessId; Name = $now.Name; \
                     CreationDate = $now.CreationDate; ExecutablePath = $now.ExecutablePath }}\n    \
                     {change}\n    $seen\n}}"
                )
            };
            for (what, change) in [
                ("another creation date", "$seen.CreationDate = $seen.CreationDate.AddSeconds(-1)"),
                ("another program", "$seen.ExecutablePath = 'C:\\other\\sleeper.exe'"),
                ("no program path", "$seen.ExecutablePath = $null"),
            ] {
                let mut sleeper = Sleeper::start();
                let it = format!("sleeper.exe ({})", sleeper.child.id());
                let answer = stop_here(&sleeper.bin(), &reused(change), 1);
                assert!(
                    sleeper.child.try_wait().unwrap().is_none(),
                    "{what}: the process was stopped although it was no longer the one listed"
                );
                // It is neither stopped nor still running after a stop: it was left alone.
                assert_eq!(answer, stopped(&[], &[], &[&it]), "{what}");
            }

            // A listed process that is no longer there at that read is gone, not skipped. Here
            // every look by ID finds nothing, so the process itself is not told to stop either.
            let mut sleeper = Sleeper::start();
            let it = format!("sleeper.exe ({})", sleeper.child.id());
            let answer = stop_here(&sleeper.bin(), &reused("return $null"), 1);
            assert!(sleeper.child.try_wait().unwrap().is_none(), "nothing was stopped");
            assert_eq!(answer, stopped(&[&it], &[], &[]));

            // Unchanged, the same looks let the process be stopped: the test's functions work.
            let mut sleeper = Sleeper::start();
            let it = format!("sleeper.exe ({})", sleeper.child.id());
            let answer = stop_here(&sleeper.bin(), &reused(""), STOP_WAIT_S);
            assert_eq!(answer, stopped(&[&it], &[], &[]));
            assert!(!sleeper.child.wait().unwrap().success());
        }

        #[test]
        fn every_action_script_parses_and_runs_only_allowed_commands() {
            let launched = Launched { pid: 7, created: String::new() };
            let local = Ipv4Addr::new(192, 168, 77, 2);
            let remote = Ipv4Addr::new(192, 168, 77, 1);
            let scripts = [
                restore(VM_ID, "clean", CHECKPOINT_ID),
                start(VM_ID),
                ping(VM_ID, "badwire-vm"),
                prepare(
                    VM_ID,
                    "badwire-vm",
                    &[Path::new("C:\\x\\a.exe"), Path::new("C:\\x\\b.exe")],
                ),
                firewall(VM_ID, "badwire-vm", "C:\\p.exe", local, remote),
                launch(VM_ID, "badwire-vm", &sample_launch()).unwrap(),
                poll(VM_ID, "badwire-vm", &launched, "C:\\e.txt"),
                read(VM_ID, "badwire-vm", "C:\\f.txt", 4096),
                stop(VM_ID, "badwire-vm"),
                collect(VM_ID, "badwire-vm", Path::new("C:\\host\\vm"), 1),
                junction(Path::new("C:\\r\\latest"), Path::new("C:\\r\\run")),
                archive(Path::new("C:\\x\\WinDivert.zip")),
                payload(VM_ID, "badwire-vm", Path::new("C:\\x\\WinDivert.zip"), PIN, true),
                payload(VM_ID, "badwire-vm", Path::new("C:\\x\\WinDivert.zip"), PIN, false),
                policy(VM_ID, "badwire-vm", Path::new("C:\\x\\policy-report.ps1")),
            ];
            for script in scripts {
                let body = format!(
                    r#"$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput({}, [ref]$null, [ref]$errors)
$found = $ast.FindAll({{ param($node) $node -is [System.Management.Automation.Language.CommandAst] }}, $true)
$commands = @(foreach ($command in @($found)) {{
    $name = $command.GetCommandName()
    if ($null -eq $name) {{ $name = '<' + $command.CommandElements[0].GetType().Name + '>' }}
    [string]$name
}})
[pscustomobject]@{{ errors = @(foreach ($e in @($errors)) {{ [string]$e.Message }}); commands = $commands }}"#,
                    quote(&script.full_text())
                );
                let parser = Script { name: "parse", body, timeout: Duration::from_secs(60) };
                let result: Parsed = call(&WindowsPowerShell::new(), &parser).unwrap();
                assert!(result.errors.is_empty(), "{}: {:?}", script.name, result.errors);
                for command in &result.commands {
                    assert!(allowed(command), "{} runs {command}", script.name);
                }
            }
        }
    }
}
