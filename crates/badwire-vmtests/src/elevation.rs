// SPDX-License-Identifier: MIT OR Apache-2.0
//! Whether this process runs elevated, read without `unsafe` code.
//!
//! Windows gives every token a mandatory integrity label: Medium (`S-1-16-8192`) for a standard
//! user and for an administrator's filtered token, High (`S-1-16-12288`) for an elevated one,
//! System (`S-1-16-16384`) for the local system. `whoami /groups`, documented and present in
//! every Windows since Vista, lists the label of its own token, which it inherits from this
//! process. The label is matched by its SID, which no translation changes, never by its name;
//! and membership of Administrators proves nothing, since a filtered token lists it too.

use std::io::Read as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// The relative ID of the High mandatory level, the lowest that counts as elevated.
pub const HIGH_INTEGRITY_RID: u32 = 12_288;

/// How long `whoami` may take.
const WHOAMI_TIMEOUT: Duration = Duration::from_secs(30);

/// Reads the integrity level from the output of `whoami /groups /fo csv /nh` and says whether
/// it is High or above. An output without exactly one mandatory label is an error.
pub fn elevated_from_groups(output: &str) -> Result<bool, String> {
    let mut levels = Vec::new();
    for line in output.lines() {
        for field in line.split(',') {
            let field = field.trim().trim_matches('"');
            if let Some(rid) = field.strip_prefix("S-1-16-") {
                let rid: u32 = rid
                    .parse()
                    .map_err(|_| format!("whoami listed the integrity SID {field:?}"))?;
                levels.push(rid);
            }
        }
    }
    match levels.as_slice() {
        [rid] => Ok(*rid >= HIGH_INTEGRITY_RID),
        [] => Err(String::from("whoami /groups listed no integrity level (S-1-16-*)")),
        _ => Err(format!("whoami /groups listed {} integrity levels", levels.len())),
    }
}

/// Whether this process runs elevated: it runs `whoami /groups /fo csv /nh` from `System32`, by
/// absolute path, and reads its integrity level. Only on Windows.
pub fn elevated() -> Result<bool, String> {
    if !cfg!(windows) {
        return Err(String::from("elevation is read on Windows only"));
    }
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let program = PathBuf::from(root).join("System32").join("whoami.exe");
    let mut child = Command::new(&program)
        .args(["/groups", "/fo", "csv", "/nh"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("could not start {}: {error}", program.display()))?;
    // The output is read on a thread, so a full pipe cannot stall the wait below.
    let reader = child.stdout.take().map(|mut stdout| {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = stdout.read_to_end(&mut bytes);
            bytes
        })
    });
    let deadline = Instant::now() + WHOAMI_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("whoami gave no answer within {} s", WHOAMI_TIMEOUT.as_secs()));
            }
            Err(error) => {
                let _ = child.kill();
                return Err(format!("waiting for whoami: {error}"));
            }
        }
    };
    if !status.success() {
        return Err(format!("whoami /groups exited with {status}"));
    }
    let bytes = reader.and_then(|reader| reader.join().ok()).unwrap_or_default();
    // The output is in the console's code page; the SIDs are ASCII in every one of them.
    elevated_from_groups(&String::from_utf8_lossy(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `whoami /groups /fo csv /nh` of an elevated administrator, shortened, in German.
    const ELEVATED: &str = "\"Jeder\",\"Bekannte Gruppe\",\"S-1-1-0\",\"Verbindliche Gruppe\"\r\n\
        \"VORDEFINIERT\\Administratoren\",\"Alias\",\"S-1-5-32-544\",\"Verbindliche Gruppe, Besitzer\"\r\n\
        \"Verbindliche Beschriftung\\Hohe Verbindlichkeitsstufe\",\"Bezeichnung\",\"S-1-16-12288\",\"\"\r\n";

    #[test]
    fn the_integrity_level_decides_not_the_label_or_the_groups() {
        assert_eq!(elevated_from_groups(ELEVATED), Ok(true));
        // The same administrator, not elevated: Administrators is still listed (deny-only).
        let filtered = ELEVATED.replace("S-1-16-12288", "S-1-16-8192");
        assert_eq!(elevated_from_groups(&filtered), Ok(false));
        let system = ELEVATED.replace("S-1-16-12288", "S-1-16-16384");
        assert_eq!(elevated_from_groups(&system), Ok(true));
        let medium_plus = ELEVATED.replace("S-1-16-12288", "S-1-16-8448");
        assert_eq!(elevated_from_groups(&medium_plus), Ok(false));
    }

    #[test]
    fn output_without_one_clear_level_is_an_error() {
        assert!(elevated_from_groups("").is_err());
        assert!(
            elevated_from_groups("\"Everyone\",\"Well-known group\",\"S-1-1-0\",\"\"").is_err()
        );
        assert!(elevated_from_groups("\"x\",\"Label\",\"S-1-16-high\",\"\"").is_err());
        let twice = format!("{ELEVATED}\"x\",\"Label\",\"S-1-16-8192\",\"\"\r\n");
        assert!(elevated_from_groups(&twice).is_err());
    }

    /// Runs the real `whoami.exe`; it reads only this process's own token.
    #[cfg(windows)]
    #[test]
    fn the_real_whoami_gives_an_answer() {
        assert!(elevated().is_ok(), "{:?}", elevated());
    }
}
