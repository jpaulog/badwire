// SPDX-License-Identifier: MIT OR Apache-2.0
//! The state of a Windows service, read with `sc.exe` from `System32`.
//!
//! `sc.exe query` only reads, and it is the only `sc.exe` call this crate makes or offers:
//! [`query`] takes a service name and nothing else. Its exit code is the Win32 error of the
//! call it made (1060 is "no such service"), and the state is taken from the output line whose
//! value is a state code followed by that state's name, which `sc.exe` does not translate.

use std::time::Duration;

use super::command::run_system32;
use crate::error::CommandError;

/// The name WinDivert gives its driver service.
pub const WINDIVERT_SERVICE: &str = "WinDivert";

/// `ERROR_SERVICE_DOES_NOT_EXIST`: what `sc.exe` exits with for a service that is not there.
pub const SERVICE_DOES_NOT_EXIST: i32 = 1060;

/// The state code of a service that runs (`SERVICE_RUNNING`).
pub const RUNNING: u32 = 4;

/// How long one `sc.exe` call may take. It answers in well under a second.
pub const SC_TIMEOUT: Duration = Duration::from_secs(10);

/// What ran, and what it printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tool {
    /// The exit code; `None` if the program was ended by something else.
    pub exit_code: Option<i32>,
    /// Its standard output.
    pub output: String,
}

/// The names and codes of `SERVICE_STATUS.dwCurrentState`, which `sc.exe` prints untranslated.
pub const STATES: [(u32, &str); 7] = [
    (1, "STOPPED"),
    (2, "START_PENDING"),
    (3, "STOP_PENDING"),
    (RUNNING, "RUNNING"),
    (5, "CONTINUE_PENDING"),
    (6, "PAUSE_PENDING"),
    (7, "PAUSED"),
];

/// The service state in the output of `sc.exe query`, `stop` or `queryex`: the line whose value
/// is a state's code followed by that state's name, such as `STATE : 4  RUNNING`. The label
/// before the colon is translated on some systems and is not looked at.
pub fn service_state(output: &str) -> Option<(u32, &'static str)> {
    output.lines().find_map(|line| {
        let (_, value) = line.split_once(':')?;
        let mut words = value.split_whitespace();
        let code: u32 = words.next()?.parse().ok()?;
        let name = words.next()?;
        STATES.iter().find(|(known, token)| *known == code && *token == name).copied()
    })
}

/// The state of the service named `name`, read with `sc.exe query` from `System32`, with a
/// time limit of [`SC_TIMEOUT`]. It changes nothing: the verb is fixed, and `name` is passed
/// as the one argument after it, so no value of it makes `sc.exe` do anything but query.
pub fn query(name: &str) -> Result<Tool, CommandError> {
    let (status, bytes) = run_system32("sc.exe", &["query", name], SC_TIMEOUT)?;
    // The output is in the console's code page; the state names and numbers are ASCII.
    Ok(Tool { exit_code: status.code(), output: String::from_utf8_lossy(&bytes).into_owned() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_is_read_by_code_and_name_whatever_the_label() {
        let english = "SERVICE_NAME: WinDivert \r\n        TYPE               : 1  KERNEL_DRIVER  \r\n        STATE              : 4  RUNNING \r\n";
        assert_eq!(service_state(english), Some((4, "RUNNING")));
        let german = "        TYP                : 1  KERNEL_DRIVER\r\n        STATUS             : 4  RUNNING\r\n";
        assert_eq!(service_state(german), Some((4, "RUNNING")));
        assert_eq!(
            service_state("        STATE              : 1  STOPPED \r\n"),
            Some((1, "STOPPED"))
        );
        // A code and a name that do not belong together name no state.
        assert_eq!(service_state("        STATE              : 4  STOPPED \r\n"), None);
        assert_eq!(service_state("[SC] OpenService FAILED 1060:\r\n"), None);
        assert_eq!(service_state(""), None);
    }

    /// Runs the real `sc.exe query`, which only reads, on a service every Windows has and on a
    /// name no service has. Never on WinDivert's.
    #[cfg(windows)]
    #[test]
    fn the_real_query_tells_a_running_service_from_a_missing_one() {
        let running = query("RpcSs").unwrap();
        assert_eq!(running.exit_code, Some(0), "{}", running.output);
        assert_eq!(service_state(&running.output), Some((RUNNING, "RUNNING")));
        let missing = query("NoSuchServiceOfBadwire").unwrap();
        assert_eq!(missing.exit_code, Some(SERVICE_DOES_NOT_EXIST), "{}", missing.output);
        assert_eq!(service_state(&missing.output), None);
    }
}
