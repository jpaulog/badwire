// SPDX-License-Identifier: MIT OR Apache-2.0
//! Whether `badwire-vmtests` runs inside a Hyper-V guest, read without `unsafe` code, and the
//! refusal of tests that load a driver anywhere else.
//!
//! AGENTS.md forbids loading a driver on the host, and `badwire-vmtests` is an ordinary program
//! that anyone can start there. So before a test marked [`Entry::loads_driver`] runs, it must
//! be shown that the process runs inside a Hyper-V guest. Hyper-V's Data Exchange integration
//! service (KVP) gives a guest the VM's name on the host as the value `VirtualMachineName`
//! under `HKLM\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters`. Microsoft's documentation
//! spells the key `...\Guest\Parameter`; which spelling the test VM has is not yet read, so
//! both are tried. The development host has neither.
//!
//! The crate forbids `unsafe` code, so the registry is read with
//! `%SystemRoot%\System32\reg.exe query <key> /v VirtualMachineName /reg:64`, by absolute path
//! and within [`REG_TIMEOUT`]. It fails closed: a key that is missing, a value that is empty,
//! a `reg.exe` that does not start or answer, all mean "not shown to be a guest", and the
//! driver tests are then errors that never run. There is no override.

use std::time::Duration;

use crate::catalog::Entry;
use crate::command::run_system32;
use crate::report::{TestReport, TestResult};

/// The Data Exchange key's value that names the VM.
pub const VM_NAME_VALUE: &str = "VirtualMachineName";

/// The keys that may hold [`VM_NAME_VALUE`] in a Hyper-V guest, in the order they are read:
/// `Parameters`, then `Parameter`, the spelling of Microsoft's documentation.
pub const DATA_EXCHANGE_KEYS: [&str; 2] = [
    "HKLM\\SOFTWARE\\Microsoft\\Virtual Machine\\Guest\\Parameters",
    "HKLM\\SOFTWARE\\Microsoft\\Virtual Machine\\Guest\\Parameter",
];

/// How long `reg.exe` may take for one key.
pub const REG_TIMEOUT: Duration = Duration::from_secs(30);

/// The non-empty `REG_SZ` data of [`VM_NAME_VALUE`] in the output of `reg query <key> /v
/// VirtualMachineName`, or `None`.
pub fn vm_name_from_query(output: &str) -> Option<String> {
    string_value_from_query(output, VM_NAME_VALUE)
}

/// The non-empty `REG_SZ` data of the value `value` in the output of `reg query <key> /v
/// <value>`, or `None`. Only the value line is read, never `reg.exe`'s messages, which Windows
/// translates. The data may hold spaces; the value's name may not.
pub fn string_value_from_query(output: &str, value: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let line = line.trim_start();
        let (name, rest) = line.split_once(char::is_whitespace)?;
        if !name.eq_ignore_ascii_case(value) {
            return None;
        }
        let rest = rest.trim_start();
        let (kind, data) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        let data = data.trim();
        (kind == "REG_SZ" && !data.is_empty()).then(|| data.to_owned())
    })
}

/// The name of the VM this process runs in, from the Hyper-V Data Exchange key, or why it
/// could not be shown that it runs in one. Only on Windows.
pub fn hyperv_guest() -> Result<String, String> {
    if !cfg!(windows) {
        return Err(String::from("a Hyper-V guest is recognised on Windows only"));
    }
    let mut tried = Vec::new();
    for key in DATA_EXCHANGE_KEYS {
        let args = ["query", key, "/v", VM_NAME_VALUE, "/reg:64"];
        match run_system32("reg.exe", &args, REG_TIMEOUT) {
            Ok((status, output)) if status.success() => {
                // The output is in the console's code page; a name in another script may come
                // out garbled, but not empty.
                match vm_name_from_query(&String::from_utf8_lossy(&output)) {
                    Some(name) => return Ok(name),
                    None => tried.push(format!("{key} has no non-empty {VM_NAME_VALUE}")),
                }
            }
            Ok((status, _)) => tried.push(format!("reading {key} exited with {status}")),
            Err(error) => tried.push(format!("reading {key}: {error}")),
        }
    }
    Err(format!(
        "it was not shown to run inside a Hyper-V guest (reg.exe query; {})",
        tried.join("; ")
    ))
}

/// The report for `entry` if it must not run: it loads a driver, and `guest`, the result of
/// [`hyperv_guest`], is not a VM name (`None` when the check was not made). Such a test is an
/// error and does not run, whether it is implemented or not. `None` means it may run.
pub fn refusal(entry: &Entry, guest: Option<&Result<String, String>>) -> Option<TestReport> {
    if !entry.loads_driver {
        return None;
    }
    let why = match guest {
        Some(Ok(_)) => return None,
        Some(Err(why)) => why.as_str(),
        None => "the check was not made",
    };
    Some(TestReport {
        id: entry.id.to_owned(),
        result: TestResult::Error,
        duration_s: 0.0,
        message: Some(format!(
            "not run: {} loads a driver, and badwire-vmtests runs such a test only inside a \
             Hyper-V guest, never on the host: {why}",
            entry.id
        )),
        artefacts: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{self, Parts, Suite};

    /// `reg query ... /v VirtualMachineName` in a guest, as Windows prints it.
    const FOUND: &str = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Virtual Machine\\Guest\\Parameters\r\n    \
                         VirtualMachineName    REG_SZ    Win11 test VM\r\n\r\n";

    #[test]
    fn the_vm_name_is_read_from_the_value_line() {
        assert_eq!(vm_name_from_query(FOUND).as_deref(), Some("Win11 test VM"));
        assert_eq!(
            vm_name_from_query(&FOUND.replace("VirtualMachineName", "virtualmachinename"))
                .as_deref(),
            Some("Win11 test VM")
        );
    }

    #[test]
    fn no_name_reads_as_none() {
        for output in [
            "",
            "ERROR: The system was unable to find the specified registry key or value.\r\n",
            // An empty name, another value, another type, a longer value name.
            "    VirtualMachineName    REG_SZ    \r\n",
            "    VirtualMachineId    REG_SZ    1234\r\n",
            "    VirtualMachineName    REG_DWORD    0x1\r\n",
            "    VirtualMachineNameX    REG_SZ    x\r\n",
            "    VirtualMachineName\r\n",
        ] {
            assert_eq!(vm_name_from_query(output), None, "{output:?}");
        }
    }

    fn driver_test(implemented: bool) -> Entry {
        Entry {
            id: "T-DRV-1",
            title: "a driver test",
            suites: &[Suite::Full],
            implemented,
            parts: Parts::Guest,
            loads_driver: true,
        }
    }

    #[test]
    fn a_driver_test_is_refused_unless_the_guest_was_shown() {
        let not_guest: Result<String, String> = Err(String::from("no Data Exchange key"));
        for implemented in [false, true] {
            let entry = driver_test(implemented);
            let refused = refusal(&entry, Some(&not_guest)).unwrap();
            assert_eq!(refused.id, "T-DRV-1");
            assert_eq!(refused.result, TestResult::Error);
            let message = refused.message.unwrap_or_default();
            assert!(message.starts_with("not run: T-DRV-1 loads a driver"), "{message}");
            assert!(message.ends_with("no Data Exchange key"), "{message}");
            // A check that was not made refuses it too.
            assert_eq!(refusal(&entry, None).map(|report| report.result), Some(TestResult::Error));
            // Inside a guest it goes ahead.
            assert_eq!(refusal(&entry, Some(&Ok(String::from("Win11")))), None);
        }
        // The planned driver tests of the catalog are refused the same way.
        let planned = catalog::find("T-DRV-2").unwrap();
        assert!(refusal(planned, Some(&not_guest)).is_some());
        // A test that loads no driver always goes ahead.
        let smoke = catalog::find("T-SMOKE-1").unwrap();
        assert_eq!(refusal(smoke, Some(&not_guest)), None);
        assert_eq!(refusal(smoke, None), None);
    }

    /// Runs the real `reg.exe`, which only reads. Whether this machine is a guest differs (a
    /// hosted CI runner is a VM itself), so only that `reg.exe` ran and answered is checked.
    #[cfg(windows)]
    #[test]
    fn the_real_reg_exe_gives_an_answer() {
        match hyperv_guest() {
            Ok(name) => assert!(!name.is_empty()),
            Err(why) => {
                assert!(why.starts_with("it was not shown to run inside a Hyper-V guest"), "{why}");
                assert!(!why.contains("could not start") && !why.contains("no answer"), "{why}");
            }
        }
    }

    /// The parser against what the real `reg.exe` prints for a `REG_SZ` value that every
    /// Windows has, whose data holds spaces ("Windows 10 Pro", say), read the way
    /// [`hyperv_guest`] reads the Data Exchange key. It only reads.
    #[cfg(windows)]
    #[test]
    fn the_parser_reads_what_the_real_reg_exe_prints() {
        let key = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
        let args = ["query", key, "/v", "ProductName", "/reg:64"];
        let (status, output) = run_system32("reg.exe", &args, REG_TIMEOUT).unwrap();
        assert!(status.success(), "{status}");
        let output = String::from_utf8_lossy(&output);
        let name = string_value_from_query(&output, "ProductName");
        assert!(name.as_deref().is_some_and(|name| name.starts_with("Windows ")), "{output:?}");
        assert_eq!(string_value_from_query(&output, VM_NAME_VALUE), None);
    }
}
