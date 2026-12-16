# SPDX-License-Identifier: MIT OR Apache-2.0
# Tests hosted-verdict.ps1 against JSON documents written here, each as a push and as a run
# started by hand. Run it with PowerShell 7: `pwsh -NoProfile -File
# .github/scripts/hosted-verdict.tests.ps1`. It exits with 1 when a case fails.
#
# It writes files under the temporary folder and starts hosted-verdict.ps1 only. It runs no
# probe and no policy script and loads nothing, so it is safe on a development machine. The
# documents are made up from the shape of driver-probe's output; none is a result of a run.
$ErrorActionPreference = 'Stop'

$verdictScript = Join-Path $PSScriptRoot 'hosted-verdict.ps1'
$root = Join-Path ([IO.Path]::GetTempPath()) ("hosted-verdict-tests-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null

function New-Probe([string] $Outcome, $ErrorCode, [string] $ErrorName) {
  $opened = $Outcome -eq 'opened'
  $attempted = $opened -or $Outcome -eq 'open_failed'
  $openError = $null
  if ($null -ne $ErrorCode) { $openError = [ordered]@{ code = $ErrorCode; name = $ErrorName } }
  [ordered]@{
    schema_version = 1
    outcome        = $Outcome
    problems       = @()
    open           = if ($attempted) { [ordered]@{ layer = 'NETWORK'; ok = $opened; error = $openError } } else { $null }
    driver_version = if ($opened) { [ordered]@{ major = 2; minor = 2 } } else { $null }
    close          = if ($opened) { [ordered]@{ ok = $true; error = $null } } else { $null }
  }
}
function Write-Json([string] $Dir, [string] $Name, $Value) {
  $Value | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $Dir $Name) -Encoding utf8
}
function Write-Text([string] $Dir, [string] $Name, [string] $Text) {
  Set-Content -LiteralPath (Join-Path $Dir $Name) -Value $Text -Encoding ascii
}
# The files of a run in which everything worked and the probe printed $Probe with $ProbeExit.
function Write-Run([string] $Dir, $Probe, [int] $ProbeExit) {
  $policy = [ordered]@{ driver_policy = [ordered]@{ mode = 'evaluation' }; windows = [ordered]@{ build = '26100.1' } }
  Write-Json $Dir 'runner.json' ([ordered]@{ image_os = 'test-image'; image_version = '0' })
  Write-Json $Dir 'policy-before.json' $policy
  Write-Json $Dir 'policy-after.json' $policy
  Write-Text $Dir 'policy-before.exit' '0'
  Write-Text $Dir 'policy-after.exit' '0'
  Write-Json $Dir 'probe.json' $Probe
  Write-Text $Dir 'probe.exit' "$ProbeExit"
}

# Each case: what to write, the verdict expected, and the exit code by hand and on a push.
$cases = @(
  @{ name = 'opened'; verdict = 'driver_loaded'; hand = 0; push = 0; notes = 0
     write = { param($d) Write-Run $d (New-Probe 'opened') 0 } }
  @{ name = 'opened, version unread and close failed'; verdict = 'driver_loaded'; hand = 0; push = 0; notes = 2
     write = { param($d) $p = New-Probe 'opened'; $p.driver_version = $null; $p.close.ok = $false; Write-Run $d $p 0 } }
  @{ name = 'refused with 1275'; verdict = 'driver_blocked'; hand = 0; push = 1
     write = { param($d) Write-Run $d (New-Probe 'open_failed' 1275 'ERROR_DRIVER_BLOCKED') 0 } }
  @{ name = 'refused with 577'; verdict = 'driver_blocked'; hand = 0; push = 1
     write = { param($d) Write-Run $d (New-Probe 'open_failed' 577 'ERROR_INVALID_IMAGE_HASH') 0 } }
  @{ name = 'refused with 4551'; verdict = 'driver_blocked'; hand = 0; push = 1
     write = { param($d) Write-Run $d (New-Probe 'open_failed' 4551 'ERROR_SYSTEM_INTEGRITY_POLICY_VIOLATION') 0 } }
  @{ name = 'refused with 4552'; verdict = 'driver_blocked'; hand = 0; push = 1
     write = { param($d) Write-Run $d (New-Probe 'open_failed' 4552 'ERROR_SYSTEM_INTEGRITY_INVALID_POLICY') 0 } }
  @{ name = 'refused with 4553'; verdict = 'driver_blocked'; hand = 0; push = 1
     write = { param($d) Write-Run $d (New-Probe 'open_failed' 4553 'ERROR_SYSTEM_INTEGRITY_POLICY_NOT_SIGNED') 0 } }
  @{ name = 'refused with another code'; verdict = 'driver_not_loaded_other'; hand = 0; push = 1
     write = { param($d) Write-Run $d (New-Probe 'open_failed' 2 'ERROR_FILE_NOT_FOUND') 0 } }
  @{ name = 'refused with no code recorded'; verdict = 'driver_not_loaded_other'; hand = 0; push = 1; notes = 1
     write = { param($d) Write-Run $d (New-Probe 'open_failed') 0 } }
  @{ name = 'refused with 5, not elevated'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) Write-Run $d (New-Probe 'open_failed' 5 'ERROR_ACCESS_DENIED') 0 } }
  @{ name = 'library did not load, exit 1'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) Write-Run $d (New-Probe 'load_failed') 1 } }
  @{ name = 'open not attempted, exit 1'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) Write-Run $d (New-Probe 'not_attempted') 1 } }
  @{ name = 'open not attempted but exit 0'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) Write-Run $d (New-Probe 'not_attempted') 0 } }
  @{ name = 'usage error, exit 2, with a document'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) Write-Run $d (New-Probe 'not_attempted') 2 } }
  @{ name = 'crash: another exit code and an empty document'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) Write-Run $d (New-Probe 'opened') -1073741819; [IO.File]::WriteAllBytes((Join-Path $d 'probe.json'), [byte[]]@()) } }
  @{ name = 'usage error, exit 2, no document'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) Write-Run $d (New-Probe 'opened') 2; Remove-Item -LiteralPath (Join-Path $d 'probe.json') } }
  @{ name = 'opened but exit 1'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) Write-Run $d (New-Probe 'opened') 1 } }
  @{ name = 'no probe exit code'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) Write-Run $d (New-Probe 'opened') 0; Remove-Item -LiteralPath (Join-Path $d 'probe.exit') } }
  @{ name = 'empty probe exit code'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) Write-Run $d (New-Probe 'opened') 0; [IO.File]::WriteAllBytes((Join-Path $d 'probe.exit'), [byte[]]@()) } }
  @{ name = 'probe exit code is not a number'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) Write-Run $d (New-Probe 'opened') 0; Write-Text $d 'probe.exit' 'zero' } }
  @{ name = 'probe document is not JSON'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) Write-Run $d (New-Probe 'opened') 0; Write-Text $d 'probe.json' 'not json' } }
  @{ name = 'probe document of another schema'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) $p = New-Probe 'opened'; $p.schema_version = 2; Write-Run $d $p 0 } }
  @{ name = 'opened, no second policy report'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) Write-Run $d (New-Probe 'opened') 0; Remove-Item -LiteralPath (Join-Path $d 'policy-after.json') } }
  @{ name = 'opened, no first policy report'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) Write-Run $d (New-Probe 'opened') 0; Remove-Item -LiteralPath (Join-Path $d 'policy-before.json') } }
  @{ name = 'refused with 1275, no second policy report'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) Write-Run $d (New-Probe 'open_failed' 1275 'ERROR_DRIVER_BLOCKED') 0; Remove-Item -LiteralPath (Join-Path $d 'policy-after.json') } }
  @{ name = 'opened, first policy report is not JSON'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) Write-Run $d (New-Probe 'opened') 0; Write-Text $d 'policy-before.json' '{' } }
  @{ name = 'opened, policy script exited with 1'; verdict = 'driver_loaded'; hand = 0; push = 0; notes = 1
     write = { param($d) Write-Run $d (New-Probe 'opened') 0; Write-Text $d 'policy-after.exit' '1' } }
  @{ name = 'no output folder'; verdict = 'experiment_broke'; hand = 1; push = 1
     write = { param($d) Remove-Item -LiteralPath $d -Recurse -Force } }
)

$saved = @{}
foreach ($name in 'RUNNER_TEMP', 'GITHUB_EVENT_NAME', 'GITHUB_STEP_SUMMARY') {
  $saved[$name] = [Environment]::GetEnvironmentVariable($name)
}
$failures = @()
$count = 0
try {
  foreach ($case in $cases) {
    foreach ($eventName in 'workflow_dispatch', 'push') {
      $count += 1
      $temp = Join-Path $root "case$count"
      $out = Join-Path $temp 'hosted-driver-out'
      New-Item -ItemType Directory -Path $out | Out-Null
      & $case.write $out
      $env:RUNNER_TEMP = $temp
      $env:GITHUB_EVENT_NAME = $eventName
      $env:GITHUB_STEP_SUMMARY = Join-Path $temp 'summary.md'
      $output = & pwsh -NoProfile -NonInteractive -File $verdictScript 2>&1
      $code = $LASTEXITCODE

      $label = "$($case.name) [$eventName]"
      $isPush = $eventName -eq 'push'
      $wantCode = if ($isPush) { $case.push } else { $case.hand }
      $wantTest = if (-not $isPush) { $null } elseif ($case.verdict -eq 'driver_loaded') { 'passed' } else { 'failed' }
      $problems = @()
      $got = $null
      $verdictPath = Join-Path $out 'verdict.json'
      if (-not (Test-Path -LiteralPath $verdictPath)) {
        $problems += 'no verdict.json was written'
      } else {
        $v = Get-Content -LiteralPath $verdictPath -Raw | ConvertFrom-Json
        if ($v.schema_version -ne 1) { $problems += "schema_version is $($v.schema_version)" }
        $got = $v.verdict
        if ($v.verdict -ne $case.verdict) { $problems += "verdict is $($v.verdict), expected $($case.verdict)" }
        if ($v.event -ne $eventName) { $problems += "event is $($v.event)" }
        if ($v.t_host_1 -ne $wantTest) { $problems += "t_host_1 is '$($v.t_host_1)', expected '$wantTest'" }
        if ($case.ContainsKey('notes') -and @($v.notes).Count -ne $case.notes) {
          $problems += "$(@($v.notes).Count) notes, expected $($case.notes)"
        }
      }
      if ($code -ne $wantCode) { $problems += "exit code is $code, expected $wantCode" }
      $summary = if (Test-Path -LiteralPath $env:GITHUB_STEP_SUMMARY) { Get-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Raw } else { '' }
      if ($summary -notmatch [regex]::Escape("``$($case.verdict)``")) { $problems += 'the job summary does not name the verdict' }
      # The rule the job stands on, by the verdict the script wrote: a push passes only when
      # the driver loaded, and a broken run never passes.
      if ($isPush -and $code -eq 0 -and $got -ne 'driver_loaded') { $problems += 'a push passed without driver_loaded' }
      if ($code -eq 0 -and $got -eq 'experiment_broke') { $problems += 'a broken run passed' }

      if ($problems.Count -eq 0) {
        Write-Host "ok    $label"
      } else {
        Write-Host "FAIL  ${label}: $($problems -join '; ')"
        $output | ForEach-Object { Write-Host "      | $_" }
        $failures += $label
      }
    }
  }
} finally {
  foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
  Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "$count cases, $($failures.Count) failed"
if ($failures.Count -gt 0) { exit 1 }
exit 0
