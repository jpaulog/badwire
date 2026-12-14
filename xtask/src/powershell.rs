// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs PowerShell scripts for the Hyper-V harness and reads their results as JSON.
//!
//! Every call runs Windows PowerShell 5.1 (`powershell.exe` from `System32`, present on every
//! Windows 11 host) with no profile, no interaction and a time limit. The script travels as
//! `-EncodedCommand`, so the command line needs no quoting. Values from `xtask.toml` go into
//! the script only through [`quote`].
//!
//! Each script runs inside an envelope that catches every error and prints one JSON document
//! on stdout: `{"ok": true, "result": ...}` or `{"ok": false, "error": {...}}`. The error
//! stream is kept only as a diagnostic, because Windows PowerShell writes it as CLIXML when
//! its output is redirected. Results are never read by scraping formatted tables.
//!
//! [`Runner`] is the seam for tests: tier 1 tests drive every check through a fake runner, on
//! every OS.

use std::fmt;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::process::{self, Drained, Ended};

/// The most bytes kept from one output stream of a call.
pub(crate) const OUTPUT_LIMIT: usize = 16 * 1024 * 1024;

/// A PowerShell script with a name for reports and a time limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Script {
    /// A short name for the script, used in messages and by fake runners.
    pub(crate) name: &'static str,
    /// The script's body. Its last output is the result, which must convert to JSON.
    pub(crate) body: String,
    /// How long the call may take before it is ended.
    pub(crate) timeout: Duration,
}

impl Script {
    /// The full text that runs: the envelope around [`Script::body`].
    pub(crate) fn full_text(&self) -> String {
        format!("{PRELUDE}try {{\n$badwireResult = & {{\n{}\n}}\n{EPILOGUE}", self.body)
    }
}

/// Settings and helpers every script starts with.
///
/// `Test-BadwireAccessDenied` recognises a refusal by exception type and error code, not by
/// its message, which Windows translates.
const PRELUDE: &str = r#"$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
function Test-BadwireAccessDenied([System.Exception] $Exception) {
    for ($e = $Exception; $null -ne $e; $e = $e.InnerException) {
        if ($e -is [System.UnauthorizedAccessException]) { return $true }
        if ($e.HResult -eq -2147024891) { return $true }
        if ($e.GetType().FullName -eq 'Microsoft.Management.Infrastructure.CimException' -and
            [string]$e.NativeErrorCode -eq 'AccessDenied') { return $true }
    }
    return $false
}
"#;

/// Closes the envelope that [`PRELUDE`] and [`Script::full_text`] open.
const EPILOGUE: &str = r#"    $badwireOut = [pscustomobject]@{ ok = $true; result = $badwireResult; error = $null }
} catch {
    $badwireOut = [pscustomobject]@{
        ok = $false
        result = $null
        error = [pscustomobject]@{
            message = [string]$_.Exception.Message
            type = [string]$_.Exception.GetType().FullName
            id = [string]$_.FullyQualifiedErrorId
            access_denied = [bool]((Test-BadwireAccessDenied $_.Exception) -or
                ([string]$_.CategoryInfo.Category -eq 'PermissionDenied'))
        }
    }
}
ConvertTo-Json -InputObject $badwireOut -Depth 10 -Compress
exit 0
"#;

/// Runs scripts. The real one is [`WindowsPowerShell`]; tests use a fake.
pub(crate) trait Runner {
    /// Runs `script` and returns its standard output.
    fn run(&self, script: &Script) -> Result<String, RunError>;

    /// Runs `script` and returns its result with its error output, which is kept whatever the
    /// result, including after a timeout. A fake runner has none.
    fn run_keeping_stderr(&self, script: &Script) -> Ran {
        Ran { result: self.run(script), stderr: String::new(), elapsed: Duration::ZERO, kill: None }
    }
}

/// One call's result with its error output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ran {
    /// The standard output, or why there is none.
    pub(crate) result: Result<String, RunError>,
    /// The error output, decoded from CLIXML where needed; empty if there was none.
    pub(crate) stderr: String,
    /// How long the call took.
    pub(crate) elapsed: Duration,
    /// After a timeout, what the script that ended the call's process tree reported: how it
    /// ended and its error output ([`process::kill_tree`]).
    pub(crate) kill: Option<String>,
}

/// Why a script could not be run to completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RunError {
    /// PowerShell and Hyper-V are only on Windows.
    NotWindows,
    /// `powershell.exe` could not be started.
    Start {
        /// The program that was tried.
        program: String,
        /// The error from the OS.
        message: String,
    },
    /// The call did not end within its time limit and was ended.
    TimedOut {
        /// The time limit.
        after: Duration,
    },
    /// PowerShell ended with an error before the envelope could report it, for example
    /// because the script did not parse.
    Failed {
        /// The exit code, if there was one.
        code: Option<i32>,
        /// The error output, decoded from CLIXML where needed.
        stderr: String,
    },
    /// The call printed more than [`OUTPUT_LIMIT`] bytes on one stream. The `direct` script's
    /// output comes from the guest, so it is not trusted to be small.
    OutputTooLarge {
        /// `stdout` or `stderr`.
        stream: &'static str,
    },
    /// Waiting for or reading from the process failed.
    Io {
        /// What failed.
        message: String,
    },
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotWindows => f.write_str("Hyper-V and PowerShell Direct need a Windows host"),
            Self::Start { program, message } => {
                write!(f, "could not start {program}: {message}")
            }
            Self::TimedOut { after } => write!(f, "no answer within {} s", after.as_secs()),
            Self::Failed { code, stderr } => {
                let code = code.map_or_else(|| String::from("none"), |code| code.to_string());
                write!(f, "PowerShell failed (exit code {code}): {}", first_line(stderr))
            }
            Self::OutputTooLarge { stream } => write!(
                f,
                "PowerShell printed more than {} MiB on {stream}",
                OUTPUT_LIMIT / (1024 * 1024)
            ),
            Self::Io { message } => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for RunError {}

/// An error the script itself caught and reported in its envelope.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct ScriptError {
    /// The exception's message, in the language of the host.
    pub(crate) message: String,
    /// The exception's .NET type.
    #[serde(rename = "type")]
    pub(crate) kind: String,
    /// PowerShell's fully qualified error ID.
    pub(crate) id: String,
    /// True when the exception, or one it wraps, is an access-denied refusal.
    pub(crate) access_denied: bool,
}

/// Why a call produced no result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CallError {
    /// The script could not be run to completion.
    Run(RunError),
    /// The script ran and reported an error.
    Script(ScriptError),
    /// The output was not the JSON the caller expects.
    Malformed {
        /// What was wrong with it.
        detail: String,
    },
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Run(error) => error.fmt(f),
            Self::Script(error) => f.write_str(first_line(&error.message)),
            Self::Malformed { detail } => write!(f, "unexpected output from PowerShell: {detail}"),
        }
    }
}

impl std::error::Error for CallError {}

/// The JSON document every script prints.
#[derive(Debug, Deserialize)]
struct Envelope {
    ok: bool,
    result: Option<serde_json::Value>,
    error: Option<ScriptError>,
}

/// Runs `script` and reads its result as `T`.
pub(crate) fn call<T: DeserializeOwned>(
    runner: &dyn Runner,
    script: &Script,
) -> Result<T, CallError> {
    let stdout = runner.run(script).map_err(CallError::Run)?;
    let text = stdout.trim_start_matches('\u{feff}').trim();
    let envelope: Envelope = serde_json::from_str(text).map_err(|error| CallError::Malformed {
        detail: format!("{error} in {:?}", shorten(text)),
    })?;
    if !envelope.ok {
        return Err(match envelope.error {
            Some(error) => CallError::Script(error),
            None => CallError::Malformed { detail: String::from("an error without details") },
        });
    }
    let result = envelope.result.unwrap_or(serde_json::Value::Null);
    serde_json::from_value(result)
        .map_err(|error| CallError::Malformed { detail: error.to_string() })
}

/// Quotes `value` as a PowerShell single-quoted string literal.
///
/// Inside such a literal nothing is expanded, and PowerShell treats the four typographic
/// single quotes (U+2018 to U+201B) as quotes too, so each of the five is doubled.
pub(crate) fn quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for character in value.chars() {
        if matches!(character, '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}') {
            quoted.push(character);
        }
        quoted.push(character);
    }
    quoted.push('\'');
    quoted
}

/// Encodes `script` for `-EncodedCommand`: Base64 of its UTF-16LE bytes.
pub(crate) fn encode_command(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64(&bytes)
}

/// Standard Base64 with padding.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        let sextet = |shift: u32| char::from(ALPHABET[((n >> shift) & 0x3f) as usize]);
        out.push(sextet(18));
        out.push(sextet(12));
        out.push(if chunk.len() > 1 { sextet(6) } else { '=' });
        out.push(if chunk.len() > 2 { sextet(0) } else { '=' });
    }
    out
}

/// Turns PowerShell's error output into plain text.
///
/// Windows PowerShell writes its error stream as CLIXML (`#< CLIXML` followed by XML) when the
/// stream is redirected. This keeps the text of its error records and drops the markup.
pub(crate) fn decode_stderr(raw: &str) -> String {
    let Some(xml) = raw.trim_start().strip_prefix("#< CLIXML") else {
        return raw.trim().to_owned();
    };
    let mut text = String::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<S S=\"Error\">") {
        let after = &rest[start + "<S S=\"Error\">".len()..];
        let Some(end) = after.find("</S>") else { break };
        text.push_str(&unescape_clixml(&after[..end]));
        rest = &after[end + "</S>".len()..];
    }
    text.trim().to_owned()
}

/// Decodes the XML entities and `_xHHHH_` escapes of a CLIXML string.
fn unescape_clixml(text: &str) -> String {
    let text = text
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&");
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(start) = rest.find("_x") {
        out.push_str(&rest[..start]);
        let candidate = &rest[start..];
        let decoded = candidate
            .get(2..6)
            .filter(|hex| {
                candidate.get(6..7) == Some("_") && hex.bytes().all(|b| b.is_ascii_hexdigit())
            })
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            .and_then(char::from_u32);
        match decoded {
            Some(character) => {
                if character != '\r' {
                    out.push(character);
                }
                rest = &candidate[7..];
            }
            None => {
                out.push_str("_x");
                rest = &candidate[2..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The first non-empty line of `text`, trimmed.
pub(crate) fn first_line(text: &str) -> &str {
    text.lines().map(str::trim).find(|line| !line.is_empty()).unwrap_or("")
}

/// `text` cut to 200 characters for an error message.
fn shorten(text: &str) -> String {
    let mut short: String = text.chars().take(200).collect();
    if short.len() < text.len() {
        short.push_str("...");
    }
    short
}

/// Runs scripts with Windows PowerShell 5.1 from `System32`.
#[derive(Debug, Clone)]
pub(crate) struct WindowsPowerShell {
    program: PathBuf,
}

impl WindowsPowerShell {
    /// Uses `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`, by absolute path so
    /// that no other `powershell.exe` on `PATH` is run.
    pub(crate) fn new() -> Self {
        Self { program: process::windows_powershell() }
    }
}

impl Runner for WindowsPowerShell {
    fn run(&self, script: &Script) -> Result<String, RunError> {
        self.run_keeping_stderr(script).result
    }

    fn run_keeping_stderr(&self, script: &Script) -> Ran {
        let started = Instant::now();
        let fail = |error| Ran {
            result: Err(error),
            stderr: String::new(),
            elapsed: started.elapsed(),
            kill: None,
        };
        if !cfg!(windows) {
            return fail(RunError::NotWindows);
        }
        let mut command = Command::new(&self.program);
        command.args(process::powershell_args()).arg(encode_command(&script.full_text()));
        // On a timeout this ends PowerShell and every process it started (process::kill_tree).
        let bounded = match process::run_bounded(&mut command, script.timeout, OUTPUT_LIMIT) {
            Ok(bounded) => bounded,
            Err(message) if message.starts_with("could not start") => {
                return fail(RunError::Start {
                    program: self.program.display().to_string(),
                    message,
                });
            }
            Err(message) => return fail(RunError::Io { message }),
        };
        let stderr = decode_stderr(&bounded.stderr.text());
        let result = match (&bounded.ended, &bounded.stdout, &bounded.stderr) {
            (Ended::TimedOut, _, _) => Err(RunError::TimedOut { after: script.timeout }),
            (_, Drained::Held, _) => Err(RunError::Io {
                message: String::from(
                    "PowerShell ended, but a process it started still holds its output open",
                ),
            }),
            (_, Drained::TooLarge, _) => Err(RunError::OutputTooLarge { stream: "stdout" }),
            (_, _, Drained::TooLarge) => Err(RunError::OutputTooLarge { stream: "stderr" }),
            (Ended::Exited { code: Some(0) }, Drained::Complete(_), _) => Ok(bounded.stdout.text()),
            (Ended::Exited { code }, _, _) => {
                Err(RunError::Failed { code: *code, stderr: stderr.clone() })
            }
        };
        Ran { result, stderr, elapsed: bounded.elapsed, kill: bounded.kill }
    }
}

/// A runner that writes every call, with its error output and how it ended, to a log file, and
/// otherwise passes it to the runner it wraps. After a timeout the entry also holds what the
/// script that ended the call's process tree reported, with that script's error output.
/// `vm-test` keeps this log in its results folder.
pub(crate) struct Recorder<'a> {
    inner: &'a dyn Runner,
    log: PathBuf,
    count: Mutex<u32>,
}

impl<'a> Recorder<'a> {
    /// Records the calls of `inner` in the file `log`, appending to it.
    pub(crate) fn new(inner: &'a dyn Runner, log: PathBuf) -> Self {
        Self { inner, log, count: Mutex::new(0) }
    }
}

impl Runner for Recorder<'_> {
    fn run(&self, script: &Script) -> Result<String, RunError> {
        self.run_keeping_stderr(script).result
    }

    fn run_keeping_stderr(&self, script: &Script) -> Ran {
        let ran = self.inner.run_keeping_stderr(script);
        let number = match self.count.lock() {
            Ok(mut count) => {
                *count = count.saturating_add(1);
                *count
            }
            Err(_) => 0,
        };
        let outcome = match &ran.result {
            Ok(stdout) => match script_error(stdout) {
                Some(message) => format!("script error: {message}"),
                None => String::from("ok"),
            },
            Err(error) => format!("error: {error}"),
        };
        // After a timeout, the script that ended the call's process tree is a call too.
        let kill = ran
            .kill
            .as_deref()
            .map(|kill| format!("\n--- its process tree was ended: {kill}"))
            .unwrap_or_default();
        let entry = format!(
            "=== call {number}: {} (limit {} s, took {:.1} s): {outcome}\n{}{kill}\n\n",
            script.name,
            script.timeout.as_secs(),
            ran.elapsed.as_secs_f64(),
            if ran.stderr.is_empty() { "(no error output)" } else { ran.stderr.as_str() },
        );
        // The log is a diagnostic: failing to write it must not fail the call.
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&self.log) {
            let _ = file.write_all(entry.as_bytes());
        }
        ran
    }
}

/// The message of an envelope that reports a caught error, for the log.
fn script_error(stdout: &str) -> Option<String> {
    let text = stdout.trim_start_matches('\u{feff}').trim();
    let envelope: serde_json::Value = serde_json::from_str(text).ok()?;
    if envelope.get("ok").and_then(serde_json::Value::as_bool) != Some(false) {
        return None;
    }
    let message = envelope.pointer("/error/message").and_then(serde_json::Value::as_str);
    Some(message.unwrap_or("(no message)").to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Canned(Result<String, RunError>);

    impl Runner for Canned {
        fn run(&self, _script: &Script) -> Result<String, RunError> {
            self.0.clone()
        }
    }

    fn script(body: &str) -> Script {
        Script { name: "test", body: body.to_owned(), timeout: Duration::from_secs(30) }
    }

    #[derive(Debug, Deserialize, PartialEq)]
    struct Answer {
        value: u32,
    }

    #[test]
    fn quote_doubles_every_kind_of_single_quote() {
        assert_eq!(quote("win11"), "'win11'");
        assert_eq!(quote("it's"), "'it''s'");
        assert_eq!(
            quote("a\u{2018}b\u{2019}c\u{201a}d\u{201b}"),
            "'a\u{2018}\u{2018}b\u{2019}\u{2019}c\u{201a}\u{201a}d\u{201b}\u{201b}'"
        );
        assert_eq!(quote("$(Stop-VM) `n \"x\""), "'$(Stop-VM) `n \"x\"'");
    }

    #[test]
    fn base64_matches_the_rfc_4648_vectors() {
        let cases = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (input, expected) in cases {
            assert_eq!(base64(input.as_bytes()), expected);
        }
    }

    #[test]
    fn encoded_command_is_utf16_little_endian() {
        // "A" is 0x41 0x00 in UTF-16LE.
        assert_eq!(encode_command("A"), "QQA=");
    }

    #[test]
    fn the_envelope_closes_what_the_prelude_opens() {
        let text = script("[pscustomobject]@{ value = 1 }").full_text();
        assert!(text.starts_with("$ErrorActionPreference = 'Stop'"));
        assert!(text.contains("[pscustomobject]@{ value = 1 }"));
        assert!(text.contains("ConvertTo-Json -InputObject $badwireOut -Depth 10 -Compress"));
        assert_eq!(text.matches('{').count(), text.matches('}').count());
    }

    #[test]
    fn clixml_error_output_becomes_plain_text() {
        let raw = "#< CLIXML\r\n<Objs Version=\"1.1.0.1\" xmlns=\"x\"><S S=\"Error\">Get-Item : Cannot \
                   find path 'C:\\nope' &amp; &lt;more&gt;._x000D__x000A_</S><S S=\"Error\">At \
                   line:1 char:1_x000D__x000A_</S></Objs>";
        assert_eq!(
            decode_stderr(raw),
            "Get-Item : Cannot find path 'C:\\nope' & <more>.\nAt line:1 char:1"
        );
        assert_eq!(decode_stderr("  plain error \r\n"), "plain error");
        assert_eq!(unescape_clixml("a_xZZ_b_x0041_"), "a_xZZ_bA");
        assert_eq!(unescape_clixml("_x+041_"), "_x+041_");
    }

    #[test]
    fn a_good_result_is_parsed() {
        let runner = Canned(Ok("{\"ok\":true,\"result\":{\"value\":7},\"error\":null}\r\n".into()));
        assert_eq!(call::<Answer>(&runner, &script("x")), Ok(Answer { value: 7 }));
    }

    #[test]
    fn a_script_error_is_returned_with_its_details() {
        let runner = Canned(Ok("{\"ok\":false,\"result\":null,\"error\":{\"message\":\"denied\",\
                                \"type\":\"T\",\"id\":\"I\",\"access_denied\":true}}"
            .into()));
        let error = call::<Answer>(&runner, &script("x")).unwrap_err();
        match error {
            CallError::Script(error) => {
                assert!(error.access_denied);
                assert_eq!(error.message, "denied");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn malformed_output_is_reported_not_panicked_on() {
        for output in ["", "not json", "{\"ok\":true,\"result\":{\"value\":\"seven\"}}", "[1]"] {
            let runner = Canned(Ok(output.into()));
            let error = call::<Answer>(&runner, &script("x")).unwrap_err();
            assert!(matches!(error, CallError::Malformed { .. }), "{output:?} gave {error:?}");
            assert!(error.to_string().starts_with("unexpected output from PowerShell"));
        }
    }

    #[test]
    fn a_byte_order_mark_before_the_json_is_ignored() {
        let runner =
            Canned(Ok("\u{feff}{\"ok\":true,\"result\":{\"value\":1},\"error\":null}".into()));
        assert_eq!(call::<Answer>(&runner, &script("x")), Ok(Answer { value: 1 }));
    }

    #[test]
    fn output_too_large_names_the_stream_and_the_limit() {
        assert_eq!(
            RunError::OutputTooLarge { stream: "stdout" }.to_string(),
            "PowerShell printed more than 16 MiB on stdout"
        );
    }

    #[test]
    fn the_recorder_logs_every_call_with_its_error_output_and_outcome() {
        struct Noisy;
        impl Runner for Noisy {
            fn run(&self, _script: &Script) -> Result<String, RunError> {
                unreachable!("the recorder asks for the error output")
            }
            fn run_keeping_stderr(&self, script: &Script) -> Ran {
                let result = if script.name == "slow" {
                    Err(RunError::TimedOut { after: script.timeout })
                } else if script.name == "thrown" {
                    Ok(String::from(
                        r#"{"ok": false, "result": null, "error": {"message": "no such checkpoint"}}"#,
                    ))
                } else {
                    Ok(String::from("{}"))
                };
                let kill = (script.name == "slow").then(|| {
                    String::from("the kill script exited with 0\nGet-CimInstance : denied")
                });
                Ran {
                    result,
                    stderr: format!("warning from {}", script.name),
                    elapsed: Duration::from_millis(1500),
                    kill,
                }
            }
        }
        let log =
            std::env::temp_dir().join(format!("badwire-xtask-recorder-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&log);
        let recorder = Recorder::new(&Noisy, log.clone());
        assert!(recorder.run(&script("x")).is_ok());
        let mut slow = script("x");
        slow.name = "slow";
        assert!(recorder.run(&slow).is_err());
        let mut thrown = script("x");
        thrown.name = "thrown";
        assert!(recorder.run(&thrown).is_ok());
        let text = std::fs::read_to_string(&log).unwrap();
        let _ = std::fs::remove_file(&log);
        assert!(
            text.contains("=== call 1: test (limit 30 s, took 1.5 s): ok\nwarning from test"),
            "{text}"
        );
        assert!(text.contains("=== call 2: slow (limit 30 s, took 1.5 s): error: no answer within 30 s\nwarning from slow"), "{text}");
        // The error output of the script that ended the timed-out call's process tree is kept.
        assert!(
            text.contains(
                "warning from slow\n--- its process tree was ended: the kill script exited with \
                 0\nGet-CimInstance : denied\n\n"
            ),
            "{text}"
        );
        assert_eq!(text.matches("--- its process tree").count(), 1, "{text}");
        assert!(
            text.contains("thrown (limit 30 s, took 1.5 s): script error: no such checkpoint\n")
        );
    }

    #[test]
    fn run_errors_pass_through() {
        let runner = Canned(Err(RunError::TimedOut { after: Duration::from_secs(60) }));
        let error = call::<Answer>(&runner, &script("x")).unwrap_err();
        assert_eq!(error.to_string(), "no answer within 60 s");
    }

    /// These run the real `powershell.exe`. They need no Hyper-V and change nothing.
    #[cfg(windows)]
    mod windows {
        use super::*;

        #[test]
        fn a_value_with_quotes_round_trips_unchanged() {
            let tricky =
                "it's \u{2018}odd\u{2019} $(Get-Date) `$x \"q\" ; ' + 'x \u{201a}\u{201b} é";
            let body = format!("[pscustomobject]@{{ text = {} }}", quote(tricky));
            #[derive(Deserialize)]
            struct Text {
                text: String,
            }
            let answer: Text = call(&WindowsPowerShell::new(), &script(&body)).unwrap();
            assert_eq!(answer.text, tricky);
        }

        #[test]
        fn a_thrown_error_arrives_in_the_envelope() {
            let error =
                call::<Answer>(&WindowsPowerShell::new(), &script("throw 'boom'")).unwrap_err();
            match error {
                CallError::Script(error) => {
                    assert_eq!(error.message, "boom");
                    assert!(!error.access_denied);
                }
                other => panic!("unexpected {other:?}"),
            }
        }

        #[test]
        fn a_script_that_does_not_parse_fails_with_readable_text() {
            let error = WindowsPowerShell::new().run(&script("{ (")).unwrap_err();
            match error {
                RunError::Failed { stderr, .. } => {
                    assert!(!stderr.contains("CLIXML"), "{stderr}");
                    assert!(!stderr.is_empty());
                }
                other => panic!("unexpected {other:?}"),
            }
        }

        #[test]
        fn output_held_open_by_a_grandchild_is_an_error_not_empty_output() {
            // The grandchild inherits PowerShell's stdout and outlives it, longer than the 5 s
            // the runner waits for the pipes after PowerShell ends. It writes its process ID to
            // a file first, so the test can end it and leave nothing running.
            let pid_file = std::env::temp_dir()
                .join(format!("badwire-xtask-grandchild-{}.txt", std::process::id()));
            let body = format!(
                "$info = New-Object System.Diagnostics.ProcessStartInfo 'ping.exe', '-n 60 127.0.0.1'\n\
                 $info.UseShellExecute = $false\n\
                 $child = [System.Diagnostics.Process]::Start($info)\n\
                 [System.IO.File]::WriteAllText({}, [string]$child.Id)\n\
                 [pscustomobject]@{{ value = 1 }}",
                quote(&pid_file.display().to_string())
            );
            let result = WindowsPowerShell::new().run(&script(&body));
            if let Ok(pid) = std::fs::read_to_string(&pid_file) {
                let _ = Command::new("taskkill.exe").args(["/F", "/PID", pid.trim()]).output();
                let _ = std::fs::remove_file(&pid_file);
            }
            let error = result.unwrap_err();
            assert!(matches!(error, RunError::Io { .. }), "{error:?}");
            assert!(error.to_string().contains("still holds its output open"), "{error}");
        }

        #[test]
        fn a_call_past_its_time_limit_is_ended() {
            let mut slow = script("Start-Sleep -Seconds 30; 1");
            slow.timeout = Duration::from_secs(2);
            let started = Instant::now();
            let error = WindowsPowerShell::new().run(&slow).unwrap_err();
            assert_eq!(error, RunError::TimedOut { after: Duration::from_secs(2) });
            assert!(started.elapsed() < Duration::from_secs(15));
        }
    }
}
