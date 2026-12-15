// SPDX-License-Identifier: MIT OR Apache-2.0
//! Whether `badwire-vmtests` runs inside the test VM, read without `unsafe` code in this crate,
//! and the refusal of tests that load a driver anywhere else.
//!
//! AGENTS.md forbids loading a driver on the host, and `badwire-vmtests` is an ordinary program
//! that anyone can start there, on a machine that may itself be a Hyper-V guest (a cloud VM, a
//! Dev Box, a nested VM). So before a test marked [`Entry::loads_driver`] runs, it must be shown
//! that the process runs inside the very VM whose checkpoint the harness restored. The harness
//! passes that VM's ID (`Get-VM`'s `Id`) as `--vm-id`, and Hyper-V's Data Exchange integration
//! service (KVP) gives a guest the values under
//! `HKLM\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters`; Microsoft's documentation spells
//! the key `...\Guest\Parameter`, so that one is read second, only when the first does not
//! exist or holds no ID. The first key that holds an ID decides, and a key that cannot be read
//! ends the check with a refusal. The guest's [`VM_ID_VALUE`] there must equal `--vm-id`,
//! compared as GUIDs (case and braces do not matter). The development host has neither key.
//!
//! **Verified on the real VM** on 14 December 2026 (two smoke runs at 972425b): the key spelled
//! `Parameters` held a `VirtualMachineId` equal to `Get-VM`'s `Id`; see
//! `docs/findings/vm-harness.md`. Without the Data Exchange integration service the value is
//! missing, and every driver test is refused (fail closed).
//!
//! The registry is read through the `winreg` crate, in the 64-bit view, without starting a
//! program and without reading the environment ([`badwire_doctor::host::registry`]). The check fails closed: a
//! missing key, a missing or malformed ID, an ID that differs, no `--vm-id`, a read that fails,
//! all mean "not shown to be the test VM", and the driver tests are then errors that never run.
//! No switch skips the check. It guards against starting the binary on the wrong machine by
//! mistake, not against a caller who passes the ID of the machine it runs on.
//!
//! The proof is [`InTestVm`], which only [`test_vm`] makes; a test is let through only as an
//! [`Admitted`], which only [`admit`] makes, and only with the proof for a test that loads a
//! driver.

use crate::catalog::Entry;
use crate::report::{TestReport, TestResult};
use badwire_doctor::host::registry::{self, Read};

/// The Data Exchange value that holds the VM's ID, a GUID.
pub const VM_ID_VALUE: &str = "VirtualMachineId";

/// The keys under `HKLM` that may hold [`VM_ID_VALUE`] in a Hyper-V guest, in the order they
/// are read: `Parameters`, then `Parameter`, the spelling of Microsoft's documentation.
pub const DATA_EXCHANGE_KEYS: [&str; 2] = [
    "SOFTWARE\\Microsoft\\Virtual Machine\\Guest\\Parameters",
    "SOFTWARE\\Microsoft\\Virtual Machine\\Guest\\Parameter",
];

/// A GUID, such as a Hyper-V VM's ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmId(u128);

impl VmId {
    /// Reads `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` in hexadecimal digits of either case, with
    /// or without surrounding braces. Anything else is `None`.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let bare = match text.strip_prefix('{') {
            Some(inner) => inner.strip_suffix('}')?,
            None => text,
        };
        let groups: Vec<&str> = bare.split('-').collect();
        let lengths: Vec<usize> = groups.iter().map(|group| group.len()).collect();
        if lengths != [8, 4, 4, 4, 12] {
            return None;
        }
        let mut value = 0u128;
        for digit in groups.concat().chars() {
            value = (value << 4) | u128::from(digit.to_digit(16)?);
        }
        Some(Self(value))
    }
}

/// Proof that this process runs inside the test VM: the Data Exchange key [`InTestVm::key`]
/// holds a [`VM_ID_VALUE`] equal to `--vm-id`. Only [`test_vm`] makes one, and a test that loads
/// a driver must take it as a parameter.
#[derive(Debug)]
pub struct InTestVm {
    key: &'static str,
}

impl InTestVm {
    /// The key, under `HKLM`, whose ID matched.
    pub fn key(&self) -> &'static str {
        self.key
    }
}

/// Whether this process runs inside the VM whose ID is `expected` (`--vm-id`): the proof, or
/// why it was not shown. The reason names the keys and whether an ID was found and matched,
/// never the IDs themselves.
pub fn test_vm(expected: Option<VmId>) -> Result<InTestVm, String> {
    judge(|key| registry::hklm_sz(key, VM_ID_VALUE), expected)
}

/// [`test_vm`] over `read`, which reads [`VM_ID_VALUE`] from a key.
fn judge(read: impl Fn(&str) -> Read, expected: Option<VmId>) -> Result<InTestVm, String> {
    let not_shown = |why: String| format!("it was not shown to run inside the test VM: {why}");
    let mut tried = Vec::new();
    for key in DATA_EXCHANGE_KEYS {
        match read(key) {
            Read::NoKey => tried.push(format!("HKLM\\{key} does not exist")),
            Read::NoValue => tried.push(format!("HKLM\\{key} holds no {VM_ID_VALUE}")),
            // A key that cannot be read (wrong type, access denied, any other error) is a check
            // that cannot be made, which counts as not the test VM: the next spelling is read
            // only when this one does not exist or holds no ID.
            Read::Failed(why) => {
                tried.push(why.to_string());
                return Err(not_shown(tried.join("; ")));
            }
            Read::Text(text) => {
                let Some(found) = VmId::parse(&text) else {
                    return Err(not_shown(format!(
                        "HKLM\\{key} answered, but its {VM_ID_VALUE} is not a GUID"
                    )));
                };
                let Some(expected) = expected else {
                    return Err(not_shown(format!(
                        "HKLM\\{key} answered, but no --vm-id was given to compare its \
                         {VM_ID_VALUE} with"
                    )));
                };
                if found != expected {
                    return Err(not_shown(format!(
                        "HKLM\\{key} answered, and its {VM_ID_VALUE} does not match --vm-id"
                    )));
                }
                return Ok(InTestVm { key });
            }
        }
    }
    Err(not_shown(tried.join("; ")))
}

/// A selected test that may run: one that loads no driver, or one that loads a driver together
/// with the proof that this is the test VM. Only [`admit`] makes one.
#[derive(Debug)]
pub struct Admitted<'a> {
    entry: &'a Entry,
    in_test_vm: Option<&'a InTestVm>,
}

impl<'a> Admitted<'a> {
    /// The test's catalog entry.
    pub fn entry(&self) -> &'a Entry {
        self.entry
    }

    /// The proof, for a test that loads a driver, which passes it on to the test's function;
    /// `None` for a test that loads none.
    pub fn in_test_vm(&self) -> Option<&'a InTestVm> {
        self.in_test_vm
    }
}

/// Lets `entry` run, or reports it as an error that does not run: it loads a driver, and
/// `guest`, the result of [`test_vm`], is not the proof. Such a test is refused whether it is
/// implemented or not.
pub fn admit<'a>(
    entry: &'a Entry,
    guest: &'a Result<InTestVm, String>,
) -> Result<Admitted<'a>, TestReport> {
    if !entry.loads_driver {
        return Ok(Admitted { entry, in_test_vm: None });
    }
    match guest {
        Ok(proof) => Ok(Admitted { entry, in_test_vm: Some(proof) }),
        Err(why) => Err(TestReport {
            id: entry.id.to_owned(),
            result: TestResult::Error,
            duration_s: 0.0,
            message: Some(format!(
                "not run: {} loads a driver, and badwire-vmtests runs such a test only inside \
                 the test VM, never on the host: {why}",
                entry.id
            )),
            artefacts: Vec::new(),
        }),
    }
}

/// A proof for the tests of this crate, made by the real check over a registry that answers
/// with one ID. Hand it only to an entry that is not in the catalog, never to a catalog driver
/// test; `crate::dispatch` also panics in tests when one comes with a proof, before it would
/// run it.
#[cfg(test)]
pub(crate) fn test_proof() -> InTestVm {
    const ID: &str = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
    let proof = judge(|_| Read::Text(ID.to_owned()), VmId::parse(ID));
    proof.unwrap_or_else(|why| panic!("{why}"))
}

#[cfg(test)]
mod tests {
    use badwire_doctor::error::RegistryError;

    use super::*;
    use crate::catalog::{self, Parts, Suite};

    const ID: &str = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
    const OTHER: &str = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f1";

    #[test]
    fn a_vm_id_is_a_guid_in_either_case_with_or_without_braces() {
        let id = VmId::parse(ID).unwrap();
        assert_eq!(VmId::parse(&ID.to_uppercase()), Some(id));
        assert_eq!(VmId::parse(&format!("{{{ID}}}")), Some(id));
        assert_eq!(VmId::parse(&format!(" {{{}}}\r\n", ID.to_uppercase())), Some(id));
        assert_ne!(VmId::parse(OTHER), Some(id));
        for bad in [
            "",
            "{}",
            "0b1c2d3e4f5061728394a5b6c7d8e9f0",
            "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f",
            "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f00",
            "0b1c2d3e-4f50-6172-8394a5b6-c7d8e9f0",
            "0b1c2d3g-4f50-6172-8394-a5b6c7d8e9f0",
            "+b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0",
            "{0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0",
            "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0}",
            "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0-0",
        ] {
            assert_eq!(VmId::parse(bad), None, "{bad:?}");
        }
    }

    /// A registry that answers `first` for `...\Parameters` and `second` for `...\Parameter`.
    fn registry(first: Read, second: Read) -> impl Fn(&str) -> Read {
        move |key| if key == DATA_EXCHANGE_KEYS[0] { first.clone() } else { second.clone() }
    }

    #[test]
    fn only_the_vm_with_the_expected_id_is_the_test_vm() {
        let id = VmId::parse(ID);
        let text = |id: &str| Read::Text(id.to_owned());
        // Either spelling of the key, the ID in any form.
        let proof = judge(registry(text(ID), Read::NoKey), id).unwrap();
        assert_eq!(proof.key(), DATA_EXCHANGE_KEYS[0]);
        let proof = judge(registry(Read::NoKey, text(&format!("{{{}}}", ID.to_uppercase()))), id);
        assert_eq!(proof.unwrap().key(), DATA_EXCHANGE_KEYS[1]);
        // The first key without the ID does not hide the second.
        let proof = judge(registry(Read::NoValue, text(ID)), id).unwrap();
        assert_eq!(proof.key(), DATA_EXCHANGE_KEYS[1]);

        let refused = |first: Read, second: Read, expected: Option<VmId>| {
            judge(registry(first, second), expected).map(|proof| proof.key()).unwrap_err()
        };
        // Another VM, such as a host that is itself a Hyper-V guest.
        let why = refused(text(OTHER), Read::NoKey, id);
        assert!(
            why.ends_with("Parameters answered, and its VirtualMachineId does not match --vm-id")
        );
        // The first key that holds an ID decides: a match in the second does not count. The
        // second is read only when the first does not exist or holds no ID; a first key that
        // cannot be read refuses (below).
        assert!(refused(text(OTHER), text(ID), id).contains("does not match"));
        // No --vm-id: nothing to compare with.
        assert!(refused(text(ID), Read::NoKey, None).contains("no --vm-id was given"));
        // Not a GUID.
        assert!(refused(text("Win11 test VM"), Read::NoKey, id).contains("is not a GUID"));
        // The key without the ID (Hyper-V writes it there: verified on the real VM on 14
        // December 2026, two smoke runs at 972425b, where the key spelled `Parameters` held a
        // VirtualMachineId equal to Get-VM's Id; see docs/findings/vm-harness.md), no key, a
        // read that fails.
        let why = refused(Read::NoValue, Read::NoKey, id);
        assert!(why.starts_with("it was not shown to run inside the test VM: "), "{why}");
        assert!(why.contains("Parameters holds no VirtualMachineId"), "{why}");
        assert!(why.ends_with("Parameter does not exist"), "{why}");
        let denied = || {
            Read::Failed(RegistryError::Open {
                key: String::from("K"),
                error: String::from("access is denied"),
            })
        };
        let why = refused(Read::NoKey, denied(), id);
        assert!(
            why.ends_with("does not exist; HKLM\\K could not be opened: access is denied"),
            "{why}"
        );
        // A key that exists but cannot be read ends the check: a matching ID under the other
        // spelling does not count, since the check could not be made.
        let why = refused(denied(), text(ID), id);
        assert!(
            why.ends_with("the test VM: HKLM\\K could not be opened: access is denied"),
            "{why}"
        );
        let why = refused(Read::NoValue, denied(), id);
        assert!(
            why.ends_with(
                "holds no VirtualMachineId; HKLM\\K could not be opened: access is denied"
            ),
            "{why}"
        );
        // The reason never names an ID.
        for why in [refused(text(OTHER), Read::NoKey, id), refused(text(ID), Read::NoKey, None)] {
            assert!(!why.contains(ID) && !why.contains(OTHER), "{why}");
        }
    }

    /// A driver test that is not in the catalog.
    const NOT_IN_CATALOG: Entry = Entry {
        id: "T-NONE-0",
        title: "a driver test",
        suites: &[Suite::Full],
        implemented: true,
        parts: Parts::Guest,
        loads_driver: true,
        time_limit: catalog::PLANNED_TIME_LIMIT,
    };

    #[test]
    fn a_driver_test_is_refused_without_the_proof() {
        assert!(catalog::find(NOT_IN_CATALOG.id).is_none());
        let not_vm: Result<InTestVm, String> = Err(String::from("HKLM\\x does not exist"));
        for implemented in [false, true] {
            let entry = Entry { implemented, ..NOT_IN_CATALOG };
            let refused = admit(&entry, &not_vm).unwrap_err();
            assert_eq!(refused.id, "T-NONE-0");
            assert_eq!(refused.result, TestResult::Error);
            let message = refused.message.unwrap_or_default();
            assert!(message.starts_with("not run: T-NONE-0 loads a driver"), "{message}");
            assert!(message.ends_with("HKLM\\x does not exist"), "{message}");
            // With the proof it goes ahead, and carries the proof.
            let proof = Ok(test_proof());
            let admitted = admit(&entry, &proof).unwrap();
            assert_eq!(admitted.entry().id, "T-NONE-0");
            assert!(admitted.in_test_vm().is_some());
        }
        // The planned driver tests of the catalog are refused the same way.
        let planned = catalog::find("T-DRV-2").unwrap();
        assert!(admit(planned, &not_vm).is_err());
        // A test that loads no driver always goes ahead, without a proof.
        let smoke = catalog::find("T-SMOKE-1").unwrap();
        let admitted = admit(smoke, &not_vm).unwrap();
        assert!(admitted.in_test_vm().is_none());
    }

    /// Reads the real registry, which only reads. Whether this machine is a guest differs (a
    /// hosted CI runner is a VM itself), but without `--vm-id` it is never the test VM.
    #[test]
    fn the_real_registry_never_shows_the_test_vm_without_an_id() {
        let why = test_vm(None).map(|proof| proof.key()).unwrap_err();
        assert!(why.starts_with("it was not shown to run inside the test VM: "), "{why}");
        if cfg!(windows) {
            assert!(!why.contains("could not be"), "{why}");
        }
    }
}
