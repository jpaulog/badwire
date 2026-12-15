# SPDX-License-Identifier: MIT OR Apache-2.0
<#
.SYNOPSIS
Reports, read-only, the Windows build, the Windows Driver Policy mode and the Code Integrity
events that name WinDivert. Task M0-01 (T-DRV-1, T-DRV-2).

.DESCRIPTION
Prints one JSON document on stdout. The script changes nothing: it reads the registry, runs
"CiTool.exe -lp -json" (list policies), and reads the CodeIntegrity/Operational event log, WMI
and the Secure Boot state.

Every section carries a "status": "ok", "no_rights" (the script lacks the rights to read it),
"not_available" (this Windows has no such thing) or "error", with a "detail" that says why.
"incomplete_sections" lists every section that is not "ok". CiTool and Confirm-SecureBootUEFI
need an elevated PowerShell; without one their sections say "no_rights".

The Windows Driver Policy mode follows Microsoft's own check in "The Windows Driver Policy"
(https://support.microsoft.com/topic/ecd2a78c-750c-415d-93f2-e37302ce0443): the enforce policy
{8F9CB695-5D48-48D6-A329-7202B44607E3} enforced and authorized means "enforcement"; otherwise the
audit policy {784C4414-79F4-4C32-A6A5-F0FB42A51D0D} enforced and authorized means "evaluation";
otherwise "not_available". The raw fields of both policies are printed beside the mode.

Events 3076 (audited) and 3077 (blocked) are kept when one of their data fields, such as the file
name, contains "WinDivert"; the localised message is not searched. The 3089 events that carry the
same correlation ID (signature details) are attached to each.

Written for Windows PowerShell 5.1, which Windows 11 includes.

.PARAMETER Since
Only events at or after this time. The default is the last boot.

.EXAMPLE
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\policy-report.ps1
#>
[CmdletBinding()]
param(
    [Nullable[datetime]] $Since = $null
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$AuditPolicyId = '784c4414-79f4-4c32-a6a5-f0fb42a51d0d'
$EnforcePolicyId = '8f9cb695-5d48-48d6-a329-7202b44607e3'
# The vulnerable driver blocklist ("Microsoft Windows Driver Policy" in CiTool), listed in
# Microsoft's "Inbox App Control policies"; it is a different policy that can also block drivers.
$BlocklistPolicyId = 'd2bda982-ccf6-4344-ac5b-0b44427b6816'
$CodeIntegrityLog = 'Microsoft-Windows-CodeIntegrity/Operational'
$CiToolTimeoutMs = 60000
$Invariant = [Globalization.CultureInfo]::InvariantCulture

function Format-Utc([Nullable[datetime]] $Time) {
    if ($null -eq $Time) { return $null }
    return ([datetime]$Time).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', $Invariant)
}

function Get-Prop($Object, [string] $Name) {
    if ($null -eq $Object) { return $null }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function New-Section([string] $Status, [string] $Detail) {
    return [ordered]@{ status = $Status; detail = $Detail }
}

function Test-AccessDenied($ErrorRecord) {
    $exception = $ErrorRecord.Exception
    while ($null -ne $exception) {
        if ($exception -is [UnauthorizedAccessException]) { return $true }
        if ($exception.HResult -eq -2147024891) { return $true } # 0x80070005 E_ACCESSDENIED
        $exception = $exception.InnerException
    }
    return ($ErrorRecord.CategoryInfo.Category -eq 'PermissionDenied')
}

function Test-Elevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Runs a program with its output captured and a time limit; never through the console, so
# Windows PowerShell does not turn its stderr into errors. Every wait is bounded.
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
        $null = $process.WaitForExit(10000)
    }
    $exited = $process.HasExited
    return [ordered]@{
        exit_code = if ($exited) { $process.ExitCode } else { $null }
        timed_out = $timedOut
        stdout = if ($stdout.Wait(5000)) { $stdout.Result } else { $null }
        stderr = if ($stderr.Wait(5000)) { $stderr.Result } else { $null }
    }
}

function ConvertTo-Flag($Value) {
    if ($Value -is [bool]) { return $Value }
    if ($Value -is [string]) {
        if ($Value -eq 'true') { return $true }
        if ($Value -eq 'false') { return $false }
    }
    return $null
}

function Get-PolicyId($Policy) {
    $id = Get-Prop $Policy 'PolicyID'
    if ($null -eq $id) { return $null }
    return ([string]$id).Trim().Trim('{', '}').ToLowerInvariant()
}

function Get-WindowsBuild {
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    try {
        $values = Get-ItemProperty -LiteralPath $key
    } catch {
        if (Test-AccessDenied $_) { return New-Section 'no_rights' "cannot read ${key}: $($_.Exception.Message)" }
        return New-Section 'error' "cannot read ${key}: $($_.Exception.Message)"
    }
    $section = New-Section 'ok' 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion. ProductName still says Windows 10 on Windows 11; a CurrentBuild of 22000 or more is Windows 11.'
    $build = Get-Prop $values 'CurrentBuild'
    $ubr = Get-Prop $values 'UBR'
    $section.product_name = Get-Prop $values 'ProductName'
    $section.display_version = Get-Prop $values 'DisplayVersion'
    $section.edition_id = Get-Prop $values 'EditionID'
    $section.installation_type = Get-Prop $values 'InstallationType'
    $section.current_build = $build
    $section.ubr = $ubr
    $section.build = if ($null -ne $ubr) { "$build.$ubr" } else { $build }
    $section.os_version = [Environment]::OSVersion.Version.ToString()
    return $section
}

function Get-SecureBoot([bool] $Elevated) {
    if (-not $Elevated) {
        return New-Section 'no_rights' 'Confirm-SecureBootUEFI needs an elevated PowerShell; not attempted.'
    }
    try {
        $on = Confirm-SecureBootUEFI
        $section = New-Section 'ok' 'Confirm-SecureBootUEFI'
        $section.enabled = [bool]$on
        return $section
    } catch [PlatformNotSupportedException] {
        return New-Section 'not_available' "not a UEFI system: $($_.Exception.Message)"
    } catch {
        if (Test-AccessDenied $_) { return New-Section 'no_rights' $_.Exception.Message }
        return New-Section 'error' $_.Exception.Message
    }
}

function Get-DeviceGuard {
    try {
        $guard = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName 'Win32_DeviceGuard'
    } catch {
        if (Test-AccessDenied $_) { return New-Section 'no_rights' $_.Exception.Message }
        return New-Section 'error' $_.Exception.Message
    }
    if ($null -eq $guard) { return New-Section 'not_available' 'no Win32_DeviceGuard instance' }
    $section = New-Section 'ok' 'Win32_DeviceGuard. SecurityServicesRunning 2 is memory integrity (HVCI), which applies its own driver rules.'
    $section.virtualization_based_security_status = Get-Prop $guard 'VirtualizationBasedSecurityStatus'
    $section.security_services_configured = @(Get-Prop $guard 'SecurityServicesConfigured')
    $section.security_services_running = @(Get-Prop $guard 'SecurityServicesRunning')
    $section.code_integrity_policy_enforcement_status = Get-Prop $guard 'CodeIntegrityPolicyEnforcementStatus'
    $section.usermode_code_integrity_policy_enforcement_status = Get-Prop $guard 'UsermodeCodeIntegrityPolicyEnforcementStatus'
    return $section
}

function Get-PolicyFields($Policy) {
    if ($null -eq $Policy) { return $null }
    $fields = [ordered]@{}
    foreach ($property in $Policy.PSObject.Properties) {
        $fields[$property.Name] = $property.Value
    }
    return $fields
}

function Get-DriverPolicy([bool] $Elevated) {
    $citool = Join-Path $env:SystemRoot 'System32\CiTool.exe'
    if (-not (Test-Path -LiteralPath $citool -PathType Leaf)) {
        return New-Section 'not_available' "no $citool (Microsoft ships CiTool from Windows 11 22H2 and Windows Server 2025)"
    }
    if (-not $Elevated) {
        return New-Section 'no_rights' 'CiTool -lp needs an elevated PowerShell (Microsoft runs it as admin); not attempted.'
    }
    # --list-policies only lists; it is the read-only CiTool command.
    try {
        $run = Invoke-Program $citool '-lp -json' $CiToolTimeoutMs
    } catch {
        if (Test-AccessDenied $_) { return New-Section 'no_rights' "cannot start ${citool}: $($_.Exception.Message)" }
        return New-Section 'error' "cannot start ${citool}: $($_.Exception.Message)"
    }
    $section = New-Section 'ok' 'CiTool.exe -lp -json'
    $section.citool_exit_code = $run.exit_code
    if ($run.timed_out) {
        $section.status = 'error'
        $section.detail = "CiTool did not finish within $($CiToolTimeoutMs / 1000) s and was stopped"
        return $section
    }
    if ($run.exit_code -ne 0) {
        $section.status = if ($run.exit_code -eq -2147024891 -or $run.exit_code -eq 5) { 'no_rights' } else { 'error' }
        $section.detail = "CiTool -lp -json exited with $($run.exit_code)"
        $section.citool_stdout = $run.stdout
        $section.citool_stderr = $run.stderr
        return $section
    }
    try {
        $inventory = $run.stdout | ConvertFrom-Json
    } catch {
        $section.status = 'error'
        $section.detail = "CiTool output is not JSON: $($_.Exception.Message)"
        $section.citool_stdout = $run.stdout
        return $section
    }
    # A shape other than Microsoft's ({"Policies": [{"PolicyID": ...}, ...]}) is an error, never a
    # quiet "not_available".
    $listed = Get-Prop $inventory 'Policies'
    $policies = @($listed | Where-Object { $null -ne $_ })
    if ($null -eq $listed -or $policies.Count -eq 0 -or @($policies | Where-Object { $null -ne (Get-PolicyId $_) }).Count -eq 0) {
        $section.status = 'error'
        $section.detail = 'CiTool output has no Policies list with PolicyID values; the mode cannot be read'
        $section.citool_stdout = $run.stdout
        return $section
    }
    $audit =@($policies | Where-Object { (Get-PolicyId $_) -eq $AuditPolicyId }) | Select-Object -First 1
    $enforce = @($policies | Where-Object { (Get-PolicyId $_) -eq $EnforcePolicyId }) | Select-Object -First 1
    $blocklist = @($policies | Where-Object { (Get-PolicyId $_) -eq $BlocklistPolicyId }) | Select-Object -First 1

    $enforceOn = $null
    $auditOn = $null
    if ($null -ne $enforce) {
        $enforced = ConvertTo-Flag (Get-Prop $enforce 'IsEnforced')
        $authorized = ConvertTo-Flag (Get-Prop $enforce 'IsAuthorized')
        if ($null -ne $enforced -and $null -ne $authorized) { $enforceOn = $enforced -and $authorized }
    } else {
        $enforceOn = $false
    }
    if ($null -ne $audit) {
        $enforced = ConvertTo-Flag (Get-Prop $audit 'IsEnforced')
        $authorized = ConvertTo-Flag (Get-Prop $audit 'IsAuthorized')
        if ($null -ne $enforced -and $null -ne $authorized) { $auditOn = $enforced -and $authorized }
    } else {
        $auditOn = $false
    }
    if ($enforceOn -eq $true) {
        $section.mode = 'enforcement'
    } elseif ($null -eq $enforceOn) {
        # A mode that cannot be read is an error, so that incomplete_sections lists this section.
        $section.mode = 'unknown'
        $section.status = 'error'
        $section.detail = 'the enforce policy has an IsEnforced or IsAuthorized value that is neither true nor false'
    } elseif ($auditOn -eq $true) {
        $section.mode = 'evaluation'
    } elseif ($null -eq $auditOn) {
        $section.mode = 'unknown'
        $section.status = 'error'
        $section.detail = 'the audit policy has an IsEnforced or IsAuthorized value that is neither true nor false'
    } else {
        $section.mode = 'not_available'
    }
    $section.audit_policy_id = '{784C4414-79F4-4C32-A6A5-F0FB42A51D0D}'
    $section.enforce_policy_id = '{8F9CB695-5D48-48D6-A329-7202B44607E3}'
    $section.audit_policy = Get-PolicyFields $audit
    $section.enforce_policy = Get-PolicyFields $enforce
    $section.vulnerable_driver_blocklist_policy = Get-PolicyFields $blocklist
    $section.policies = @($policies | ForEach-Object {
        [ordered]@{
            PolicyID = Get-Prop $_ 'PolicyID'
            FriendlyName = Get-Prop $_ 'FriendlyName'
            IsEnforced = Get-Prop $_ 'IsEnforced'
            IsAuthorized = Get-Prop $_ 'IsAuthorized'
            IsSystemPolicy = Get-Prop $_ 'IsSystemPolicy'
        }
    })
    return $section
}

function Get-EventData($Entry) {
    $xml = [xml]$Entry.ToXml()
    $data = [ordered]@{}
    $index = 0
    foreach ($node in @($xml.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']"))) {
        $name = $node.GetAttribute('Name')
        if ([string]::IsNullOrEmpty($name)) { $name = "Data$index" }
        $data[$name] = $node.InnerText
        $index++
    }
    return $data
}

function Get-PolicyMatch($Data, [string] $Message) {
    $values = @($Data.Values | ForEach-Object { [string]$_ })
    foreach ($candidate in @(@('audit', $AuditPolicyId), @('enforce', $EnforcePolicyId))) {
        $pattern = [regex]::Escape($candidate[1])
        if (@($values | Where-Object { $_ -match $pattern }).Count -gt 0) {
            return [ordered]@{ policy = $candidate[0]; found_in = 'event data' }
        }
        if ($null -ne $Message -and $Message -match $pattern) {
            return [ordered]@{ policy = $candidate[0]; found_in = 'message' }
        }
    }
    return [ordered]@{ policy = 'other'; found_in = $null }
}

function Read-CodeIntegrityEvents([int[]] $Ids, [Nullable[datetime]] $From) {
    $filter = @{ LogName = $CodeIntegrityLog; Id = $Ids }
    if ($null -ne $From) { $filter.StartTime = [datetime]$From }
    try {
        return [ordered]@{ status = 'ok'; events = @(Get-WinEvent -FilterHashtable $filter) }
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
            return [ordered]@{ status = 'ok'; events = @() }
        }
        if (Test-AccessDenied $_) {
            return [ordered]@{ status = 'no_rights'; detail = "cannot read ${CodeIntegrityLog}: $($_.Exception.Message)" }
        }
        if ($_.FullyQualifiedErrorId -like 'NoMatchingLogsFound*' -or $_.Exception -is [Diagnostics.Eventing.Reader.EventLogNotFoundException]) {
            return [ordered]@{ status = 'not_available'; detail = "no log $CodeIntegrityLog" }
        }
        return [ordered]@{ status = 'error'; detail = "cannot read ${CodeIntegrityLog}: $($_.Exception.Message)" }
    }
}

function Get-CodeIntegrityEvents([Nullable[datetime]] $From) {
    $read = Read-CodeIntegrityEvents @(3076, 3077) $From
    if ($read.status -ne 'ok') { return New-Section $read.status $read.detail }
    $section = New-Section 'ok' "Events 3076 and 3077 in $CodeIntegrityLog whose data names WinDivert"
    $section.since = Format-Utc $From
    $section.events_3076_3077_in_window = @($read.events).Count
    $matching = @($read.events | Where-Object {
        $data = Get-EventData $_
        @($data.Values | Where-Object { [string]$_ -match 'windivert' }).Count -gt 0
    })
    $signatures = @()
    if ($matching.Count -gt 0) {
        $details = Read-CodeIntegrityEvents @(3089) $From
        if ($details.status -eq 'ok') { $signatures = @($details.events) }
    }
    $section.events = @($matching | Sort-Object -Property RecordId | ForEach-Object {
        $entry = $_
        $data = Get-EventData $entry
        $message = $null
        try { $message = $entry.Message } catch { $message = $null }
        $activity = if ($null -ne $entry.ActivityId) { $entry.ActivityId.ToString() } else { $null }
        $related = @($signatures | Where-Object { $null -ne $activity -and $null -ne $_.ActivityId -and $_.ActivityId.ToString() -eq $activity } |
            Sort-Object -Property RecordId | ForEach-Object {
                [ordered]@{ id = $_.Id; time = Format-Utc $_.TimeCreated; record_id = $_.RecordId; data = Get-EventData $_ }
            })
        [ordered]@{
            id = $entry.Id
            meaning = if ($entry.Id -eq 3077) { 'blocked (enforced policy)' } else { 'audited (would be blocked if enforced)' }
            time = Format-Utc $entry.TimeCreated
            record_id = $entry.RecordId
            activity_id = $activity
            policy = Get-PolicyMatch $data $message
            data = $data
            message = $message
            signature_events_3089 = $related
        }
    })
    return $section
}

$elevated = Test-Elevated
$from = $Since
$sinceSource = 'parameter'
if ($null -eq $from) {
    $sinceSource = 'last boot'
    try {
        $from = (Get-CimInstance -ClassName 'Win32_OperatingSystem').LastBootUpTime
    } catch {
        $from = $null
        $sinceSource = "unknown, all events read: $($_.Exception.Message)"
    }
}

$report = [ordered]@{
    schema_version = 1
    script = 'policy-report.ps1'
    computer_name = $env:COMPUTERNAME
    generated_at = Format-Utc (Get-Date)
    elevated = $elevated
    since = Format-Utc $from
    since_source = $sinceSource
    incomplete_sections = @()
    windows = Get-WindowsBuild
    secure_boot = Get-SecureBoot $elevated
    device_guard = Get-DeviceGuard
    driver_policy = Get-DriverPolicy $elevated
    code_integrity_events = Get-CodeIntegrityEvents $from
}
$report.incomplete_sections = @(
    foreach ($name in 'windows', 'secure_boot', 'device_guard', 'driver_policy', 'code_integrity_events') {
        if ($report[$name].status -ne 'ok') { $name }
    }
)
Write-Output ($report | ConvertTo-Json -Depth 12)
