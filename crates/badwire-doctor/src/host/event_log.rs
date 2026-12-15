// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reads events from a Windows event log, through Windows PowerShell from `System32`.
//!
//! The script uses the event log reader of .NET directly (`EventLogReader`), not
//! `Get-WinEvent`: the reader says "access denied" and "no such log" as exceptions and "no
//! more events" as a null, so a log that could not be read never looks like a log without
//! events, in any display language. It only reads.

use std::time::Duration;

use super::command::{run_system32, text};
use crate::error::EventLogError;

/// Windows PowerShell 5.1, which every supported Windows includes, under `System32`.
pub const POWERSHELL: &str = "WindowsPowerShell\\v1.0\\powershell.exe";

/// How long the query may take. It answers in a few seconds.
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(60);

/// Whether `log` is a name this module puts into a script: letters, digits, `-`, `/`, `_`,
/// `.` and spaces, so that it cannot end the quoted string it is written into.
fn plain_log_name(log: &str) -> bool {
    !log.is_empty()
        && log
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '/' | '_' | '.' | ' '))
}

/// The script that prints the newest `limit` events of `log` with one of the event IDs `ids`
/// as one JSON document: `{"status": "ok" | "no_rights" | "error", "detail": ..., "events":
/// [{"id": ..., "time": ..., "record_id": ..., "data": {...}}]}`, the newest event first, the
/// time in ISO 8601 and UTC, and `data` the event's data fields by name.
///
/// It holds no double quote, so it is passed to `powershell.exe -Command` as one argument
/// without further escaping.
pub fn script(log: &str, ids: &[u64], limit: u32) -> Result<String, EventLogError> {
    if !plain_log_name(log) {
        return Err(EventLogError::LogName(log.to_owned()));
    }
    if ids.is_empty() {
        return Err(EventLogError::NoEventId);
    }
    let ids: Vec<String> = ids.iter().map(|id| format!("EventID={id}")).collect();
    Ok(format!(
        "$ErrorActionPreference = 'Stop'; \
         [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; \
         $out = [ordered]@{{ status = 'ok'; detail = $null; events = @() }}; \
         try {{ \
         $query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery('{log}', \
         [System.Diagnostics.Eventing.Reader.PathType]::LogName, '*[System[({ids})]]'); \
         $query.ReverseDirection = $true; \
         $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query); \
         $list = New-Object System.Collections.ArrayList; \
         while ($list.Count -lt {limit}) {{ \
         $e = $reader.ReadEvent(); if ($null -eq $e) {{ break }}; \
         $data = [ordered]@{{}}; $n = 0; \
         foreach ($d in ([xml]$e.ToXml()).GetElementsByTagName('Data')) {{ \
         $name = [string]$d.GetAttribute('Name'); if (-not $name) {{ $name = 'Data' + $n }}; \
         $data[$name] = [string]$d.InnerText; $n++ }}; \
         $time = $(if ($null -ne $e.TimeCreated) \
         {{ ([datetime]$e.TimeCreated).ToUniversalTime().ToString('o') }} else {{ $null }}); \
         $null = $list.Add([ordered]@{{ id = [int]$e.Id; time = $time; \
         record_id = $e.RecordId; data = $data }}); \
         $e.Dispose() }}; \
         $reader.Dispose(); $out.events = $list.ToArray() \
         }} catch {{ \
         $x = $_.Exception; $denied = $false; \
         while ($null -ne $x) {{ \
         if ($x -is [UnauthorizedAccessException] -or $x.HResult -eq -2147024891) \
         {{ $denied = $true }}; $x = $x.InnerException }}; \
         $out.status = $(if ($denied) {{ 'no_rights' }} else {{ 'error' }}); \
         $out.detail = [string]$_.Exception.Message }}; \
         ConvertTo-Json -InputObject $out -Depth 5 -Compress",
        ids = ids.join(" or "),
    ))
}

/// Runs [`script`] and returns what it printed. It only reads the log.
pub fn query(log: &str, ids: &[u64], limit: u32) -> Result<String, EventLogError> {
    let script = script(log, ids, limit)?;
    let arguments = ["-NoProfile", "-NonInteractive", "-Command", script.as_str()];
    let (status, bytes) = run_system32(POWERSHELL, &arguments, QUERY_TIMEOUT)?;
    if !status.success() {
        return Err(EventLogError::Exit(status.to_string()));
    }
    Ok(text(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "Microsoft-Windows-CodeIntegrity/Operational";

    #[test]
    fn the_script_names_the_log_the_ids_and_the_limit_and_holds_no_double_quote() {
        let script = script(LOG, &[3076, 3077], 512).unwrap();
        assert!(!script.contains('"'), "{script}");
        assert!(!script.contains('\n'), "{script}");
        assert!(script.contains("EventLogQuery('Microsoft-Windows-CodeIntegrity/Operational',"));
        assert!(script.contains("'*[System[(EventID=3076 or EventID=3077)]]'"), "{script}");
        assert!(script.contains("$list.Count -lt 512"), "{script}");
        // The newest first, and nothing that writes.
        assert!(script.contains("ReverseDirection = $true"));
        for writes in ["Clear-", "Remove-", "Set-", "wevtutil", "Limit-EventLog", "Out-File"] {
            assert!(!script.contains(writes), "{writes}");
        }
        assert!(super::script(LOG, &[3076], 1).unwrap().contains("'*[System[(EventID=3076)]]'"));
    }

    #[test]
    fn a_log_name_that_could_leave_its_quotes_is_refused() {
        for bad in ["", "x'; Remove-Item y; '", "a\"b", "a$b", "a`b", "a;b", "a\nb", "a(b)"] {
            assert_eq!(script(bad, &[1], 1), Err(EventLogError::LogName(bad.to_owned())));
        }
        assert_eq!(
            script("a;b", &[1], 1).unwrap_err().to_string(),
            "the log name \"a;b\" holds a character that is not passed to PowerShell"
        );
        assert_eq!(script(LOG, &[], 1), Err(EventLogError::NoEventId));
        assert!(script("Application", &[1], 1).is_ok());
    }

    /// Runs the real query, which only reads the log, and checks that the answer has the
    /// documented shape whatever the log holds and whatever rights the process has.
    #[cfg(windows)]
    #[test]
    fn the_real_query_gives_a_document_of_the_documented_shape() {
        let answer = query(LOG, &[3076, 3077], 4).unwrap();
        let document: serde_json::Value = serde_json::from_str(answer.trim()).unwrap();
        let status = document["status"].as_str().unwrap();
        assert!(["ok", "no_rights", "error"].contains(&status), "{answer}");
        let events = document["events"].as_array().unwrap();
        assert!(events.len() <= 4, "{answer}");
        for event in events {
            assert!(event["id"] == 3076 || event["id"] == 3077, "{event}");
            assert!(event["time"].as_str().is_some_and(|time| time.ends_with('Z')), "{event}");
            assert!(event["data"].is_object(), "{event}");
        }
        // A log that does not exist is an error with its reason, never an empty list of events.
        let missing = query("No-Such-Log-Of-Badwire/Operational", &[1], 1).unwrap();
        let document: serde_json::Value = serde_json::from_str(missing.trim()).unwrap();
        assert_eq!(document["status"], "error", "{missing}");
        assert!(document["detail"].is_string(), "{missing}");
    }
}
