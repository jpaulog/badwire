// SPDX-License-Identifier: MIT OR Apache-2.0
//! Whether this process runs elevated, read without `unsafe` code.
//!
//! Windows gives every token a mandatory integrity label: Medium (`S-1-16-8192`) for a standard
//! user and for an administrator's filtered token, High (`S-1-16-12288`) for an elevated one,
//! System (`S-1-16-16384`) for the local system. `whoami /groups`, documented and present in
//! every Windows since Vista, lists the label of its own token, which it inherits from this
//! process. The label is matched by its SID, which no translation changes, never by its name;
//! and membership of Administrators proves nothing, since a filtered token lists it too.

use std::time::Duration;

use super::command::run_system32;
use crate::error::ElevationError;

/// The relative ID of the High mandatory level, the lowest that counts as elevated.
pub const HIGH_INTEGRITY_RID: u32 = 12_288;

/// How long `whoami` may take to exit; its output may end up to 5 s later.
pub const WHOAMI_TIMEOUT: Duration = Duration::from_secs(30);

/// Reads the integrity level from the output of `whoami /groups /fo csv /nh` and says whether
/// it is High or above. An output without exactly one mandatory label is an error.
pub fn elevated_from_groups(output: &str) -> Result<bool, ElevationError> {
    let mut levels = Vec::new();
    for line in output.lines() {
        for field in line.split(',') {
            let field = field.trim().trim_matches('"');
            if let Some(rid) = field.strip_prefix("S-1-16-") {
                let rid: u32 = rid.parse().map_err(|_| ElevationError::Sid(field.to_owned()))?;
                levels.push(rid);
            }
        }
    }
    match levels.as_slice() {
        [rid] => Ok(*rid >= HIGH_INTEGRITY_RID),
        [] => Err(ElevationError::NoLevel),
        _ => Err(ElevationError::Levels(levels.len())),
    }
}

/// Whether this process runs elevated: it runs `whoami /groups /fo csv /nh` from `System32`, by
/// absolute path under the Windows folder that the registry names (never `%SystemRoot%` from
/// the environment, see [`super::command`]), and reads its integrity level. Only on Windows.
pub fn elevated() -> Result<bool, ElevationError> {
    if !cfg!(windows) {
        return Err(ElevationError::NotWindows);
    }
    let (status, bytes) =
        run_system32("whoami.exe", &["/groups", "/fo", "csv", "/nh"], WHOAMI_TIMEOUT)?;
    if !status.success() {
        return Err(ElevationError::Exit(status.to_string()));
    }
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
        assert_eq!(elevated_from_groups(""), Err(ElevationError::NoLevel));
        assert_eq!(
            elevated_from_groups("\"Everyone\",\"Well-known group\",\"S-1-1-0\",\"\""),
            Err(ElevationError::NoLevel)
        );
        let odd = elevated_from_groups("\"x\",\"Label\",\"S-1-16-high\",\"\"").unwrap_err();
        assert_eq!(odd, ElevationError::Sid(String::from("S-1-16-high")));
        assert_eq!(odd.to_string(), "whoami listed the integrity SID \"S-1-16-high\"");
        let twice = format!("{ELEVATED}\"x\",\"Label\",\"S-1-16-8192\",\"\"\r\n");
        assert_eq!(elevated_from_groups(&twice), Err(ElevationError::Levels(2)));
    }

    /// Runs the real `whoami.exe`; it reads only this process's own token.
    #[cfg(windows)]
    #[test]
    fn the_real_whoami_gives_an_answer() {
        assert!(elevated().is_ok(), "{:?}", elevated());
    }
}
