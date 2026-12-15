// SPDX-License-Identifier: MIT OR Apache-2.0
//! Checks `policy-report.ps1` and `run-matrix.ps1` with the Windows PowerShell 5.1 parser,
//! which is what the test VM runs. Nothing here runs either script, and nothing starts
//! `driver-probe.exe`: `tests/ps-ast.ps1` only parses the file it is given.

#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Parsed {
    powershell: String,
    errors: Vec<String>,
    commands: Vec<String>,
    dynamic_calls: Vec<String>,
    program_calls: Vec<String>,
    methods: Vec<String>,
    functions: Vec<String>,
}

fn spike() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn windows_powershell() -> PathBuf {
    let root = std::env::var_os("SystemRoot").expect("SystemRoot is set on Windows");
    Path::new(&root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe")
}

fn parse(script: &str) -> (Parsed, String) {
    let path = spike().join(script);
    let text = std::fs::read_to_string(&path).expect("the script is readable");
    let output = Command::new(windows_powershell())
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(spike().join(r"tests\ps-ast.ps1"))
        .arg("-Path")
        .arg(&path)
        .output()
        .expect("Windows PowerShell starts");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let parsed: Parsed = serde_json::from_slice(&output.stdout).expect("ps-ast.ps1 prints JSON");
    assert!(parsed.powershell.starts_with("5.1."), "{}", parsed.powershell);
    assert!(parsed.errors.is_empty(), "{script}: {:?}", parsed.errors);
    (parsed, text)
}

/// Every command is a query, one of the script's own functions or one of `extra`.
fn assert_commands(script: &str, parsed: &Parsed, extra: &[&str]) {
    let common = [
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
    ];
    for command in &parsed.commands {
        let own = parsed.functions.contains(command);
        let query = command.starts_with("Get-");
        assert!(
            own || query || common.contains(&command.as_str()) || extra.contains(&command.as_str()),
            "{script} runs {command}"
        );
    }
}

fn assert_methods(script: &str, parsed: &Parsed, extra: &[&str]) {
    let common = [
        ".IsInRole",
        ".Kill",
        ".ReadToEndAsync",
        ".ToLowerInvariant",
        ".ToString",
        ".ToUniversalTime",
        ".Trim",
        ".Wait",
        ".WaitForExit",
        "[Diagnostics.Process]::Start",
        "[Security.Principal.WindowsIdentity]::GetCurrent",
        "[string]::IsNullOrEmpty",
    ];
    for method in &parsed.methods {
        assert!(
            common.contains(&method.as_str()) || extra.contains(&method.as_str()),
            "{script} calls {method}"
        );
    }
    let starts = parsed.methods.iter().filter(|m| *m == "[Diagnostics.Process]::Start").count();
    assert_eq!(starts, 1, "{script} starts programs only through Invoke-Program");
}

fn position(script: &str, text: &str, needle: &str) -> usize {
    text.find(needle).unwrap_or_else(|| panic!("{script} has no {needle:?}"))
}

#[test]
fn policy_report_only_reads() {
    let script = "policy-report.ps1";
    let (parsed, text) = parse(script);
    assert_commands(script, &parsed, &["Confirm-SecureBootUEFI", "Write-Output"]);
    assert_methods(
        script,
        &parsed,
        &[".GetAttribute", ".SelectNodes", ".ToXml", "[regex]::Escape"],
    );
    assert!(parsed.dynamic_calls.is_empty(), "{:?}", parsed.dynamic_calls);
    // The one program it runs is CiTool from System32, and only to list policies.
    assert_eq!(parsed.program_calls, ["Invoke-Program $citool '-lp -json' $CiToolTimeoutMs"]);
    assert!(text.contains(r"$citool = Join-Path $env:SystemRoot 'System32\CiTool.exe'"));
    assert_eq!(text.matches("$citool =").count(), 1);
    for word in ["--remove-policy", "--update-policy", "-rp", "-up ", "bcdedit", "WriteAll"] {
        assert!(!text.contains(word), "{script} contains {word}");
    }
    // The two Windows Driver Policy IDs from Microsoft's "The Windows Driver Policy".
    assert!(text.contains("784c4414-79f4-4c32-a6a5-f0fb42a51d0d"));
    assert!(text.contains("8f9cb695-5d48-48d6-a329-7202b44607e3"));
    assert!(text.contains("@(3076, 3077)"));
    // A mode that could not be read never leaves the section's status at "ok".
    let unknown = "$section.mode = 'unknown'\n        $section.status = 'error'";
    assert_eq!(text.matches("$section.mode = 'unknown'").count(), 2);
    assert_eq!(text.replace("\r\n", "\n").matches(unknown).count(), 2);
}

#[test]
fn run_matrix_checks_the_vm_before_it_changes_anything() {
    let script = "run-matrix.ps1";
    let (parsed, text) = parse(script);
    assert_commands(
        script,
        &parsed,
        &[
            "<VariableExpressionAst>",
            "Expand-Archive",
            "New-Item",
            "Start-Sleep",
            "Write-Host",
            "Write-Warning",
        ],
    );
    assert_methods(
        script,
        &parsed,
        &[
            ".ContainsKey",
            ".GetUnresolvedProviderPathFromPSPath",
            ".Replace",
            "[BitConverter]::ToInt32",
            "[BitConverter]::ToUInt16",
            "[IO.File]::ReadAllBytes",
            "[IO.File]::ReadAllLines",
            "[IO.File]::WriteAllText",
        ],
    );
    for call in &parsed.dynamic_calls {
        assert!(call.starts_with("& $PolicyScript"), "{script} runs {call}");
    }
    assert_eq!(
        parsed.program_calls,
        [r#"Invoke-Program $ProbeExe ('"' + $record.folder + '"') ($ProbeTimeoutSeconds * 1000)"#]
    );
    // Fail closed: the guest check, the deliberate override, the refusal and the elevation check
    // come before the first change. These compare positions in the text, which matches the
    // order of execution here because all of them are top-level statements, not functions; the
    // refusal itself is checked to end the script.
    let stop_refused = position(script, &text, "function Stop-Refused");
    assert!(text[stop_refused..].split("\n}").next().is_some_and(|body| body.contains("exit 3")));
    let guest = position(script, &text, "$guest = Get-GuestIdentity");
    let override_check = position(script, &text, "$ApproveRunOutsideTestVm -cne $env:COMPUTERNAME");
    let refusal = position(script, &text, "Stop-Refused \"$why.");
    let elevated = position(script, &text, "if (-not (Test-Elevated))");
    let first_change = [
        "New-Item -ItemType",
        "Expand-Archive -LiteralPath",
        "Invoke-Program $ProbeExe",
        "[IO.File]::WriteAllText",
    ]
    .iter()
    .map(|needle| position(script, &text, needle))
    .min()
    .unwrap_or(0);
    assert!(guest < override_check && override_check < refusal && refusal < elevated);
    // No refusal prints the override or this computer's name, so a caller that is refused by
    // mistake is not handed the command that loads a driver outside the test VM.
    for line in text.lines().filter(|line| line.trim_start().starts_with("Stop-Refused ")) {
        assert!(!line.contains("$env:COMPUTERNAME"), "{script} refusal names the computer: {line}");
        assert!(
            !line.contains("pass -Approve"),
            "{script} refusal hands over the override: {line}"
        );
    }
    assert!(!text.contains("'$guestName', not"), "{script} refusal names the guest");
    // Only the first selected variant runs; the others are dropped before the first change, so
    // no "not_run" file is written for them.
    let only_first = position(script, &text, "$known = @($known[0])");
    assert!(only_first < first_change);
    assert!(text.contains("if ($skipped.Count -gt 0) { $allRan = $false }"));
    assert!(elevated < first_change);
    // Results are never overwritten: the check comes before the first change too.
    assert!(position(script, &text, "results are never overwritten") < first_change);
    assert!(text.contains(r"HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters"));
    assert!(text.contains("'VirtualMachineName'"));
    // A WinDivert service left by an earlier run is checked before the probe runs.
    let service_check = position(script, &text, "if ($record.service_before.present)");
    assert!(service_check < position(script, &text, "Invoke-Program $ProbeExe"));
}

#[test]
fn scripts_are_ascii_and_carry_the_license_header() {
    for script in ["policy-report.ps1", "run-matrix.ps1", r"tests\ps-ast.ps1"] {
        let bytes = std::fs::read(spike().join(script)).expect("the script is readable");
        assert!(bytes.is_ascii(), "{script} is not ASCII, which Windows PowerShell 5.1 misreads");
        assert!(bytes.starts_with(b"# SPDX-License-Identifier: MIT OR Apache-2.0"), "{script}");
    }
}
