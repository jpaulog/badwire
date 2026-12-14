# SPDX-License-Identifier: MIT OR Apache-2.0
<#
.SYNOPSIS
Runs driver-probe.exe and policy-report.ps1 for each official WinDivert 2.2.x archive in
variants\ and writes results\<variant>.json. Task M0-01 (T-DRV-1, T-DRV-2). Runs only inside the
test VM.

.DESCRIPTION
For each archive named WinDivert-2.2.<n>-<letter>.zip in -VariantsDir, in name order:

 1. checks its SHA-256 against variants\SHA256SUMS, written on the host when the archives were
    downloaded ("<sha256>  <file name>" per line, as sha256sum writes it);
 2. checks that no WinDivert driver service exists. WinDivert.dll uses an existing service or
    a loaded driver instead of installing its own file (dll\windivert.c, 2.2.2), and the probe
    leaves one behind both when the driver loads and when it fails to start. So a variant runs
    only on a machine where no earlier variant ran: in practice one variant per restore of the
    clean checkpoint. A variant that cannot run is recorded as "not_run" with the reason;
 3. runs policy-report.ps1 (events since the last boot);
 4. unpacks the archive into -WorkDir and finds the 64-bit WinDivert.dll beside WinDivert64.sys;
 5. runs driver-probe.exe on that folder, with a time limit;
 6. records the WinDivert driver service afterwards (state and image path, which shows which
    .sys file was started), the System log events that come from WinDivert or name it, and
    policy-report.ps1 again for the events since the probe started.

Each result file has a "status": "ran" (the probe ran and printed its report), "probe_failed"
(the probe ran but timed out, crashed, printed no report, or stopped before the open; the driver
may still have been started) or "not_run" (the probe was not started; "reason" says why). "probe_started" says
whether the probe was started at all, and "after_probe_errors" lists what could not be recorded
after it ran.

The script refuses to start outside the test VM. It recognises the VM by the Hyper-V data
exchange (KVP) values that the host pushes into every guest: the registry key
HKLM\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters must exist and its VirtualMachineName
must equal -VmName (the Hyper-V name of the VM, "win11" in xtask.toml; compared without regard to
case). The host has no such key. If the key or the value is missing, the script refuses: it never
guesses. To run anywhere else, pass -ApproveRunOutsideTestVm with this computer's name exactly
as $env:COMPUTERNAME spells it, letter case included; that loads a kernel driver on this machine,
and the project allows it only with the user's explicit approval. PowerShell accepts abbreviated
parameter names, so the deliberate part is the value, which must be typed. -VmName is the other
input to this check; see its description.

It needs an elevated PowerShell. It changes this machine in three ways: it unpacks archives into
-WorkDir, writes -ResultsDir, and runs the probe, which installs and starts the WinDivert driver.
It never stops or deletes a service and never touches a Code Integrity policy. Nothing changes
before every check above has passed.

Exit codes: 0 every selected variant has status "ran"; 1 at least one did not, or its result
file could not be written (the record is then printed on the console); 2 usage error; 3 refused
to start (not the test VM, not elevated, a file missing, a result file already present, or an
error before the first variant).

Written for Windows PowerShell 5.1, which Windows 11 includes.

.PARAMETER VmName
The Hyper-V name of the test VM, as in xtask.toml (vm.name). The check accepts the Hyper-V guest
that carries this name, whichever machine that is. So passing any name other than the test VM's
is the same deliberate act as -ApproveRunOutsideTestVm, and needs the same approval.

.PARAMETER Variant
Only these variants, by archive name without .zip, such as WinDivert-2.2.2-A. Several names may
be given separated by commas, but only the first is run: one variant per clean machine. The
others are named in a warning and get no result file, and the exit code is then 1. Without
-Variant the first archive in name order is the one that runs.

.PARAMETER ApproveRunOutsideTestVm
This computer's name, to run outside the test VM. Only with the user's explicit approval.

.PARAMETER SettleSeconds
Seconds to wait after the probe before reading the service and the event logs again.

.EXAMPLE
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\run-matrix.ps1 -Variant WinDivert-2.2.2-A
#>
[CmdletBinding()]
param(
    [string] $VmName = 'win11',
    [string[]] $Variant = @(),
    [string] $ApproveRunOutsideTestVm = '',
    [string] $ProbeExe = '',
    [string] $VariantsDir = '',
    [string] $ResultsDir = '',
    [string] $WorkDir = '',
    [int] $ProbeTimeoutSeconds = 120,
    [ValidateRange(0, 600)] [int] $SettleSeconds = 15
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Invariant = [Globalization.CultureInfo]::InvariantCulture
$VariantPattern = '^WinDivert-2\.2\.\d+-[A-Z]$'
$GuestParameterKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters',
    # Microsoft's KVP article spells the key "Guest\Parameter"; accept either.
    'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameter'
)
$ServiceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\WinDivert'
$KillWaitMs = 10000
$StreamWaitMs = 5000

function Format-Utc([datetime] $Time) {
    return $Time.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', $Invariant)
}

function Get-Prop($Object, [string] $Name) {
    if ($null -eq $Object) { return $null }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Stop-Refused([string] $Message) {
    Write-Host "run-matrix: refused: $Message"
    exit 3
}

# A full path from one relative to the PowerShell location, so that .NET calls, which resolve
# relative paths against the process directory instead, see the same file.
function Resolve-FullPath([string] $Path) {
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

function Test-Elevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# The Hyper-V KVP name the host pushes into its guest, or $null when this is not a guest.
function Get-GuestIdentity {
    foreach ($key in $GuestParameterKeys) {
        if (Test-Path -LiteralPath $key) {
            $values = Get-ItemProperty -LiteralPath $key
            return [ordered]@{ key = $key; virtual_machine_name = Get-Prop $values 'VirtualMachineName' }
        }
    }
    return $null
}

function Get-FileSha256([string] $Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

# Lines of "<64 hex digits> <space> <space or *> <file name>".
function Read-Sha256Sums([string] $Path) {
    $sums = @{}
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        if ($line -match '^\s*$' -or $line -match '^\s*#') { continue }
        if ($line -notmatch '^([0-9A-Fa-f]{64}) [ *](.+)$') {
            Stop-Refused "cannot read this line of ${Path}: $line"
        }
        $sums[$Matches[2].Trim()] = $Matches[1].ToLowerInvariant()
    }
    return $sums
}

# The WinDivert driver service, read from the service database and the registry.
function Get-WinDivertService {
    $state = [ordered]@{ present = $false; state = $null; start_mode = $null; path_name = $null; registry_image_path = $null; errors = @() }
    try {
        $driver = Get-CimInstance -ClassName 'Win32_SystemDriver' -Filter "Name='WinDivert'"
        if ($null -ne $driver) {
            $state.present = $true
            $state.state = Get-Prop $driver 'State'
            $state.start_mode = Get-Prop $driver 'StartMode'
            $state.path_name = Get-Prop $driver 'PathName'
        }
    } catch {
        $state.errors += "Win32_SystemDriver: $($_.Exception.Message)"
    }
    try {
        if (Test-Path -LiteralPath $ServiceKey) {
            $state.present = $true
            $state.registry_image_path = Get-Prop (Get-ItemProperty -LiteralPath $ServiceKey) 'ImagePath'
        }
    } catch {
        $state.errors += "${ServiceKey}: $($_.Exception.Message)"
    }
    return $state
}

# System log events since $From that come from WinDivert (the driver logs loading and unloading
# from 2.2.0) or whose data names it (Service Control Manager: service installed, failed to start).
# Filtered here rather than by ProviderName, which throws when no such provider is registered.
function Get-WinDivertSystemEvents([datetime] $From) {
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $From })
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $events = @() }
        else { return [ordered]@{ status = 'error'; detail = $_.Exception.Message; events = @() } }
    }
    $matching = @($events | Where-Object {
        $entry = $_
        ($entry.ProviderName -eq 'WinDivert') -or
            (@($entry.Properties | Where-Object { [string]$_.Value -match 'windivert' }).Count -gt 0)
    })
    return [ordered]@{
        status = 'ok'
        detail = 'System log since the probe started: provider WinDivert, or event data naming WinDivert'
        events = @($matching | Sort-Object -Property RecordId | ForEach-Object {
            $entry = $_
            $message = $null
            try { $message = $entry.Message } catch { $message = $null }
            [ordered]@{
                id = $entry.Id
                provider = $entry.ProviderName
                time = Format-Utc $entry.TimeCreated
                level = $entry.LevelDisplayName
                data = @($entry.Properties | ForEach-Object { [string]$_.Value })
                message = $message
            }
        })
    }
}

# The machine type in a PE file's header: 0x8664 for x64, 0x14C for x86.
function Get-PeMachine([string] $Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 64) { return $null }
    $offset = [BitConverter]::ToInt32($bytes, 60)
    if ($offset -lt 0 -or $offset + 6 -gt $bytes.Length) { return $null }
    if ($bytes[$offset] -ne 0x50 -or $bytes[$offset + 1] -ne 0x45) { return $null }
    return [BitConverter]::ToUInt16($bytes, $offset + 4)
}

# The one folder of an unpacked archive with a 64-bit WinDivert.dll beside WinDivert64.sys.
# The x86 folder also has WinDivert64.sys, for 32-bit programs on 64-bit Windows.
function Find-X64Folder([string] $Root) {
    $candidates = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Filter 'WinDivert64.sys' | ForEach-Object {
        $folder = $_.DirectoryName
        $dll = Join-Path $folder 'WinDivert.dll'
        if ((Test-Path -LiteralPath $dll -PathType Leaf) -and (Get-PeMachine $dll) -eq 0x8664) { $folder }
    })
    if ($candidates.Count -ne 1) {
        throw "expected one folder with a 64-bit WinDivert.dll beside WinDivert64.sys under $Root, found $($candidates.Count): $($candidates -join ', ')"
    }
    return $candidates[0]
}

# Runs a program with its output captured and a time limit; never through the console, so
# Windows PowerShell does not turn its stderr into errors. Every wait is bounded: a process that
# cannot be ended (for example one stuck in a kernel call) is reported, not waited for.
function Invoke-Program([string] $Path, [string] $Arguments, [int] $TimeoutMs) {
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $Path
    $info.Arguments = $Arguments
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.CreateNoWindow = $true
    $process = [Diagnostics.Process]::Start($info)
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    $timedOut = -not $process.WaitForExit($TimeoutMs)
    if ($timedOut) {
        try { $process.Kill() } catch { $null = $_ }
        $null = $process.WaitForExit($KillWaitMs)
    }
    $exited = $process.HasExited
    return [ordered]@{
        exit_code = if ($exited) { $process.ExitCode } else { $null }
        timed_out = $timedOut
        still_running = -not $exited
        stdout = if ($stdout.Wait($StreamWaitMs)) { $stdout.Result } else { $null }
        stderr = if ($stderr.Wait($StreamWaitMs)) { $stderr.Result } else { $null }
    }
}

# policy-report.ps1's JSON, checked to parse, or $null and an error.
function Get-PolicyReport([Nullable[datetime]] $From) {
    try {
        if ($null -eq $From) { $text = (& $PolicyScript) -join "`n" }
        else { $text = (& $PolicyScript -Since ([datetime]$From)) -join "`n" }
        $null = $text | ConvertFrom-Json
        return [ordered]@{ json = $text; error = $null }
    } catch {
        return [ordered]@{ json = $null; error = "policy-report.ps1 failed: $($_.Exception.Message)" }
    }
}

# --- Checks before anything changes -----------------------------------------------------------

try {
    $guest = Get-GuestIdentity
} catch {
    Stop-Refused "cannot read the Hyper-V guest values: $($_.Exception.Message)"
}
$vmCheck = $null
$guestName = if ($null -ne $guest) { [string]$guest.virtual_machine_name } else { '' }
if ($null -ne $guest -and -not [string]::IsNullOrEmpty($guestName) -and $guestName -eq $VmName) {
    $vmCheck = "test VM: Hyper-V guest named '$guestName' ($($guest.key))"
} elseif (-not [string]::IsNullOrEmpty($ApproveRunOutsideTestVm)) {
    if ($ApproveRunOutsideTestVm -cne $env:COMPUTERNAME) {
        Stop-Refused "the value given to -ApproveRunOutsideTestVm is not this computer's name, spelled exactly."
    }
    $vmCheck = "outside the test VM, approved with -ApproveRunOutsideTestVm $($env:COMPUTERNAME)"
    Write-Warning "Running outside the test VM on $($env:COMPUTERNAME): the probe will load a kernel driver here."
} else {
    if ($null -eq $guest) {
        $why = "this is not a Hyper-V guest: none of $($GuestParameterKeys -join ', ') exists"
    } elseif ([string]::IsNullOrEmpty($guestName)) {
        $why = "$($guest.key) has no VirtualMachineName (is the Data Exchange integration service off?)"
    } else {
        $why = "this Hyper-V guest's name is not '$VmName'"
    }
    # The refusal names neither the override, nor its value, nor this guest's name (which -VmName
    # would accept): a caller that hits it by mistake must not be one paste away from loading a
    # driver here. The help block documents both parameters.
    Stop-Refused "$why. driver-probe runs only inside the test VM. Anywhere else it loads a kernel driver, which needs the user's explicit approval."
}
Write-Host "run-matrix: $vmCheck"

if (-not (Test-Elevated)) { Stop-Refused 'run it from an elevated PowerShell (Run as administrator).' }

try {
    if ([string]::IsNullOrEmpty($ProbeExe)) { $ProbeExe = Join-Path $PSScriptRoot 'driver-probe.exe' }
    if ([string]::IsNullOrEmpty($VariantsDir)) { $VariantsDir = Join-Path $PSScriptRoot 'variants' }
    if ([string]::IsNullOrEmpty($ResultsDir)) { $ResultsDir = Join-Path $PSScriptRoot 'results' }
    if ([string]::IsNullOrEmpty($WorkDir)) { $WorkDir = Join-Path $PSScriptRoot 'work' }
    $ProbeExe = Resolve-FullPath $ProbeExe
    $VariantsDir = Resolve-FullPath $VariantsDir
    $ResultsDir = Resolve-FullPath $ResultsDir
    $WorkDir = Resolve-FullPath $WorkDir
    $PolicyScript = Resolve-FullPath (Join-Path $PSScriptRoot 'policy-report.ps1')

    foreach ($required in @($ProbeExe, $PolicyScript)) {
        if (-not (Test-Path -LiteralPath $required -PathType Leaf)) { Stop-Refused "missing $required" }
    }
    $sumsPath = Join-Path $VariantsDir 'SHA256SUMS'
    if (-not (Test-Path -LiteralPath $sumsPath -PathType Leaf)) {
        Stop-Refused "missing $sumsPath; write it on the host from the downloaded archives (see docs/findings/driver-policy.md)."
    }
    $sums = Read-Sha256Sums $sumsPath

    # "-Variant A,B" through powershell.exe -File arrives as one string.
    $names = @($Variant | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
    $archives = @(Get-ChildItem -LiteralPath $VariantsDir -File -Filter '*.zip' | Sort-Object -Property Name)
    $known = @($archives | Where-Object { $_.BaseName -match $VariantPattern })
    foreach ($other in @($archives | Where-Object { $_.BaseName -notmatch $VariantPattern })) {
        Write-Warning "ignoring $($other.Name): not named like an official WinDivert 2.2.x archive"
    }
    if ($names.Count -gt 0) {
        foreach ($name in $names) {
            if (@($known | Where-Object { $_.BaseName -eq $name }).Count -eq 0) {
                Write-Host "run-matrix: no archive $name.zip in $VariantsDir"
                exit 2
            }
        }
        $known = @($known | Where-Object { $names -contains $_.BaseName })
    }
    if ($known.Count -eq 0) { Stop-Refused "no WinDivert-2.2.x-<letter>.zip archive in $VariantsDir" }
    foreach ($archive in $known) {
        $target = Join-Path $ResultsDir "$($archive.BaseName).json"
        if (Test-Path -LiteralPath $target) { Stop-Refused "$target exists; move it away first, results are never overwritten." }
    }
    # Only one variant can run on a clean machine (step 2 in the help). The others get no result
    # file: a "not_run" file written for them would stand in the way of their real run, which
    # refuses to overwrite a result, and would collide with it when results are copied to the host.
    $skipped = @()
    if ($known.Count -gt 1) {
        $skipped = @($known[1..($known.Count - 1)])
        $known = @($known[0])
        foreach ($other in $skipped) {
            Write-Warning "$($other.BaseName) is not run and gets no result file: one variant per clean machine. Restore the clean checkpoint, then run -Variant $($other.BaseName)."
        }
    }
    $probeSha256 = Get-FileSha256 $ProbeExe

    # The first change to this machine.
    $null = New-Item -ItemType Directory -Force -Path $ResultsDir
    $null = New-Item -ItemType Directory -Force -Path $WorkDir
} catch {
    Stop-Refused "error before the first variant: $($_.Exception.Message)"
}

# --- One variant at a time --------------------------------------------------------------------

$allRan = $true
if ($skipped.Count -gt 0) { $allRan = $false }
foreach ($archive in $known) {
    $name = $archive.BaseName
    Write-Host "run-matrix: $name"
    $record = [ordered]@{
        schema_version = 1
        variant = $name
        status = 'not_run'
        reason = $null
        probe_started = $false
        after_probe_errors = @()
        started_at = Format-Utc (Get-Date)
        finished_at = $null
        machine = [ordered]@{ computer_name = $env:COMPUTERNAME; vm_check = $vmCheck; guest = $guest }
        archive = [ordered]@{ file = $archive.Name; sha256 = $null; expected_sha256 = $null; verified = $false }
        probe_exe = [ordered]@{ path = $ProbeExe; sha256 = $probeSha256 }
        service_before = $null
        policy_before = '@@policy_before@@'
        folder = $null
        probe = $null
        probe_report = '@@probe_report@@'
        service_after = $null
        windivert_system_events = $null
        policy_after = '@@policy_after@@'
    }
    $policyBefore = $null
    $probeJson = $null
    $policyAfter = $null
    $probeStart = $null

    # Up to the probe: any error means the probe was not started.
    try {
        $record.archive.sha256 = Get-FileSha256 $archive.FullName
        if ($sums.ContainsKey($archive.Name)) { $record.archive.expected_sha256 = $sums[$archive.Name] }
        $record.archive.verified = ($record.archive.sha256 -eq $record.archive.expected_sha256)
        if (-not $record.archive.verified) {
            throw "the archive's SHA-256 is not the one in SHA256SUMS ($($record.archive.expected_sha256))"
        }
        $record.service_before = Get-WinDivertService
        if ($record.service_before.present) {
            throw "a WinDivert driver service already exists (state $($record.service_before.state); image $($record.service_before.path_name); registry $($record.service_before.registry_image_path)). WinDivertOpen would use it instead of this variant's files. Restore the clean checkpoint and run -Variant $name alone."
        }
        if (@($record.service_before.errors).Count -gt 0) {
            throw "cannot tell whether a WinDivert service exists: $($record.service_before.errors -join '; ')"
        }
        $policyBefore = Get-PolicyReport $null
        $destination = Join-Path $WorkDir $name
        Expand-Archive -LiteralPath $archive.FullName -DestinationPath $destination -Force
        $record.folder = Find-X64Folder $destination
        $probeStart = Get-Date
        $record.probe_started = $true
        $run = Invoke-Program $ProbeExe ('"' + $record.folder + '"') ($ProbeTimeoutSeconds * 1000)
        $record.probe = [ordered]@{
            started_at = Format-Utc $probeStart
            exit_code = $run.exit_code
            timed_out = $run.timed_out
            still_running = $run.still_running
            outcome = $null
            stderr = $run.stderr
            stdout_if_not_json = $null
        }
        $parsed = $null
        if (-not [string]::IsNullOrEmpty($run.stdout)) {
            try { $parsed = $run.stdout | ConvertFrom-Json } catch { $parsed = $null }
        }
        if ($null -ne $parsed) {
            $probeJson = $run.stdout.Trim()
            $record.probe.outcome = Get-Prop $parsed 'outcome'
        } else {
            $record.probe.stdout_if_not_json = $run.stdout
        }
        $exitKnown = ($run.exit_code -eq 0 -or $run.exit_code -eq 1)
        if ($run.timed_out -or $null -eq $parsed -or -not $exitKnown) {
            $record.status = 'probe_failed'
            $record.reason = "timed out: $($run.timed_out); still running: $($run.still_running); exit code: $($run.exit_code); report printed: $($null -ne $parsed)"
        } elseif ($record.probe.outcome -eq 'not_attempted') {
            # The probe stopped before loading anything: no result for this variant.
            $record.status = 'probe_failed'
            $record.reason = "the probe did not attempt the open: $(@(Get-Prop $parsed 'problems') -join '; ')"
        } else {
            $record.status = 'ran'
        }
    } catch {
        if ($record.probe_started) {
            $record.status = 'probe_failed'
            $record.reason = "the probe was started, then: $($_.Exception.Message)"
        } else {
            $record.reason = $_.Exception.Message
        }
    }

    # After the probe: every step is recorded on its own, so one failure loses nothing else.
    # The pause gives Code Integrity and the event log time to record what happened; it is a
    # guess, so the run steps also read policy-report.ps1 again before the checkpoint is restored.
    if ($record.probe_started) {
        Start-Sleep -Seconds $SettleSeconds
        try { $record.service_after = Get-WinDivertService }
        catch { $record.after_probe_errors += "service: $($_.Exception.Message)" }
        try { $record.windivert_system_events = Get-WinDivertSystemEvents $probeStart }
        catch { $record.after_probe_errors += "System log: $($_.Exception.Message)" }
        $policyAfter = Get-PolicyReport $probeStart
    }
    foreach ($report in @($policyBefore, $policyAfter)) {
        if ($null -ne $report -and $null -ne $report.error) { $record.after_probe_errors += $report.error }
    }
    $record.finished_at = Format-Utc (Get-Date)
    if ($record.status -ne 'ran') { $allRan = $false }

    # The probe's and the policy reports' JSON go in verbatim, in place of the placeholders.
    $json = $record | ConvertTo-Json -Depth 8
    foreach ($slot in @(
            @('"@@probe_report@@"', $probeJson),
            @('"@@policy_before@@"', $(if ($null -ne $policyBefore) { $policyBefore.json } else { $null })),
            @('"@@policy_after@@"', $(if ($null -ne $policyAfter) { $policyAfter.json } else { $null }))
        )) {
        $value = if ([string]::IsNullOrEmpty($slot[1])) { 'null' } else { $slot[1] }
        $json = $json.Replace($slot[0], $value)
    }
    $target = Join-Path $ResultsDir "$name.json"
    try {
        [IO.File]::WriteAllText($target, $json, (New-Object Text.UTF8Encoding($false)))
    } catch {
        $allRan = $false
        Write-Host "run-matrix: cannot write ${target}: $($_.Exception.Message). The record follows."
        Write-Host $json
    }
    $summary = switch ($record.status) {
        'ran' { "ran, outcome $($record.probe.outcome)" }
        'probe_failed' { "probe failed: $($record.reason)" }
        default { "not run: $($record.reason)" }
    }
    Write-Host "run-matrix: $name $summary -> $target"
}

if ($allRan) { exit 0 }
exit 1
