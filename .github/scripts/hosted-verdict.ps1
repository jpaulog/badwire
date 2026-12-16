# SPDX-License-Identifier: MIT OR Apache-2.0
# The verdict of the hosted driver workflow (.github/workflows/hosted-driver-experiment.yml;
# specification, section 12, Hosted CI). It reads the JSON documents and the saved exit codes in
# $RUNNER_TEMP/hosted-driver-out, writes verdict.json there and the job summary, and exits with 1
# when the job has to fail. It only reads and writes files: it starts no program and loads
# nothing, so it is safe to run anywhere. hosted-verdict.tests.ps1 tests it.
#
# On a push the job is test T-HOST-1 and passes only with the verdict driver_loaded. For any
# other event it is the experiment of task M0-10, and fails only with experiment_broke.
$ErrorActionPreference = 'Stop'

$out = Join-Path $env:RUNNER_TEMP 'hosted-driver-out'
if (-not (Test-Path -LiteralPath $out)) { New-Item -ItemType Directory -Path $out | Out-Null }

function Read-Json([string] $Name) {
  $path = Join-Path $out $Name
  if (-not (Test-Path -LiteralPath $path)) { return $null }
  try { return (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json) } catch { return $null }
}
function Read-Exit([string] $Name) {
  $path = Join-Path $out $Name
  if (-not (Test-Path -LiteralPath $path)) { return $null }
  # An empty file reads as null; a path that cannot be read counts as no exit code.
  try { $text = Get-Content -LiteralPath $path -Raw } catch { return $null }
  if ($null -eq $text) { return $null }
  $number = 0
  if ([int]::TryParse($text.Trim(), [ref] $number)) { return $number } else { return $null }
}

$probe = Read-Json 'probe.json'
$probeExit = Read-Exit 'probe.exit'
$before = Read-Json 'policy-before.json'
$after = Read-Json 'policy-after.json'
$runner = Read-Json 'runner.json'

$verdict = 'experiment_broke'
$why = @()
$errorCode = $null
$errorName = $null
$outcome = $null
if ($null -ne $probe) { $outcome = $probe.outcome }

if ($null -eq $probeExit) {
  $why += 'driver-probe did not finish or never ran (no exit code was saved)'
} elseif ($null -eq $probe -or $probe.schema_version -ne 1) {
  $why += "driver-probe exited with $probeExit and printed no JSON document with schema_version 1"
} elseif ($probeExit -eq 0 -and $outcome -eq 'opened') {
  $verdict = 'driver_loaded'
  # Neither of these changes the verdict: the driver loaded.
  if ($null -eq $probe.driver_version -or $null -eq $probe.driver_version.major) {
    $why += 'the handle opened, but the driver version could not be read'
  }
  if ($null -eq $probe.close -or $probe.close.ok -ne $true) {
    $why += 'the handle opened, but it did not close without error'
  }
} elseif ($probeExit -eq 0 -and $outcome -eq 'open_failed') {
  $errorCode = $probe.open.error.code
  $errorName = $probe.open.error.name
  if ($errorCode -eq 5) {
    # The runner should be elevated; access denied says the probe lacked the rights.
    $why += 'WinDivertOpen failed with ERROR_ACCESS_DENIED (5): the probe was not elevated, so this says nothing about the policy'
  } elseif (@(577, 1275, 4551, 4552, 4553) -contains $errorCode) {
    $verdict = 'driver_blocked'
  } else {
    $verdict = 'driver_not_loaded_other'
    if ($null -eq $errorCode) { $why += 'the open failed and the probe recorded no error code' }
  }
} else {
  # Exit 1 (load_failed, not_attempted), 2 (usage error), or an outcome that does not match the
  # exit code.
  $why += "driver-probe exited with $probeExit, outcome '$outcome': it could not attempt the open"
  if ($null -ne $probe -and $probe.problems) { $why += @($probe.problems) }
}
foreach ($name in 'policy-before', 'policy-after') {
  $code = Read-Exit "$name.exit"
  if ($null -ne $code -and $code -ne 0) { $why += "policy-report.ps1 ($name) exited with $code" }
}
# A missing policy report overrides every other verdict, driver_loaded included: without both
# reports the run does not say in which policy mode the driver loaded or was refused.
if ($null -eq $before -or $null -eq $after) {
  $why += 'a policy-report.ps1 output is missing or is not valid JSON'
  $verdict = 'experiment_broke'
}

# A push runs test T-HOST-1, which passes only when the driver loaded. Any other event is the
# experiment, for which a driver that Windows refuses is a result.
$isTest = $env:GITHUB_EVENT_NAME -eq 'push'
$test = $null
if ($isTest) { $test = if ($verdict -eq 'driver_loaded') { 'passed' } else { 'failed' } }

$mode = if ($null -ne $before) { $before.driver_policy.mode } else { $null }
$build = if ($null -ne $before) { $before.windows.build } else { $null }
[ordered]@{
  schema_version = 1
  event          = $env:GITHUB_EVENT_NAME
  t_host_1       = $test
  verdict        = $verdict
  probe_exit     = $probeExit
  probe_outcome  = $outcome
  error_code     = $errorCode
  error_name     = $errorName
  policy_mode_before = $mode
  windows_build  = $build
  notes          = $why
} | ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $out 'verdict.json')

$rule = if ($isTest) {
  "- **T-HOST-1:** $test (a push to main: the job passes only when the driver loaded)"
} else {
  '- Started by hand: this is the experiment, not T-HOST-1. The job fails only when the experiment broke.'
}
$lines = @(
  '## Hosted driver load',
  '',
  $rule,
  "- **Verdict:** ``$verdict``",
  "- Runner image: ``$($runner.image_os) $($runner.image_version)``",
  "- Windows build: ``$build``",
  "- Windows Driver Policy mode (before the probe): ``$mode``",
  "- driver-probe exit code: ``$probeExit``, outcome: ``$outcome``",
  "- WinDivertOpen error: ``$errorCode $errorName``"
)
foreach ($line in $why) { $lines += "- Note: $line" }
switch ($verdict) {
  'driver_loaded'           { $lines += '- The official driver loaded on this runner.' }
  'driver_blocked'          { $lines += '- Windows refused the driver. Record it in docs/findings/hosted-ci-driver.md: this is a finding about the runner image, not a fault in the commit.' }
  'driver_not_loaded_other' { $lines += '- The driver did not load, for a reason that is not one of the known policy codes. Read probe.json and record it in docs/findings/hosted-ci-driver.md.' }
  default                   { $lines += '- The job itself broke, so there is no result about the driver. Read the step logs and the artefact.' }
}
if ($verdict -eq 'driver_loaded') {
  $lines += '- A loaded driver here is neither T-DRV-1 nor T-DRV-2: it is one open by the probe on a hosted server image, and it says nothing about a machine where the policy enforces.'
}
if ($env:GITHUB_STEP_SUMMARY) { $lines | Out-File -Append -Encoding utf8 $env:GITHUB_STEP_SUMMARY }
$lines | ForEach-Object { Write-Host $_ }

if ($verdict -eq 'experiment_broke') { exit 1 }
if ($isTest -and $test -ne 'passed') { exit 1 }
exit 0
