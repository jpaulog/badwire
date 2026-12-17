// SPDX-License-Identifier: MIT OR Apache-2.0
//! T-DRV-2: the WinDivert driver under the Windows Driver Policy in enforcement mode, for each
//! of the five official releases the binding knows (specification, sections 12 and 14).
//!
//! The harness runs T-DRV-2 in rounds, one per release, each from its own restore of the
//! checkpoint: a second release loaded on the same machine would be tested against the first
//! one's driver, and a blocked start leaves the `WinDivert` service registered. In each round
//! `badwire-vmtests` runs T-DRV-2 alone, with `--release <name>`, the archive name of the
//! release ([`known_release`]). The steps are those of T-DRV-1 in [`crate::drv`], with three
//! differences:
//!
//! - **The gate.** Just before the verification, the test reads the mode of the Windows Driver
//!   Policy itself, from `CiTool.exe -lp -json` and `badwire-doctor`'s reading of it. Unless
//!   the mode is `enforcement`, nothing is verified, loaded or opened: a load while the policy
//!   only audits could reset the evaluation counters and delay enforcement, and it would show
//!   nothing about enforcement. A mode that cannot be read counts as not `enforcement`.
//! - **The pins.** The files must be those of the one release asked for, and of no other.
//! - **No doctor.** `badwire doctor` checks the release badwire ships only; no report is taken.
//!
//! The evidence (`T-DRV-2/evidence.json`) names what came of the round as its `outcome`
//! ([`Outcome`], read by [`outcome`]): `loaded` with the driver's version, `blocked` with the
//! Win32 error Windows refused the open with, `failed` for any other end under enforcement,
//! `not_enforcing` when the gate stopped it, and `error` when nothing can be said. The harness
//! reads the same evidence with the same function and decides the verdict of the test over the
//! five rounds; a refusal by Windows is a result, never something to retry.

use badwire_divert::windivert::{DEFAULT_PINS, DriverPins, KNOWN_RELEASES};
use serde::Serialize;
use serde_json::Value;

/// The catalog ID of the test.
pub const ID: &str = "T-DRV-2";

/// The Win32 errors with which `WinDivertOpen` reports that Windows refused the driver because
/// of its signature or the Code Integrity policy: 577 `ERROR_INVALID_IMAGE_HASH`, 1275
/// `ERROR_DRIVER_BLOCKED`, and 4551 to 4553, the `ERROR_SYSTEM_INTEGRITY_*` errors of an App
/// Control policy. The hosted driver workflow (section 12, Hosted CI) counts the same codes as
/// a block. Error 5 (`ERROR_ACCESS_DENIED`) is not among them: it says that the process was
/// not elevated, not that the driver was refused.
pub const BLOCK_CODES: [u32; 5] = [577, 1275, 4551, 4552, 4553];

/// The mode of the Windows Driver Policy under which a T-DRV-2 round may load the driver, as
/// `badwire doctor` and `policy-report.ps1` spell it.
pub const ENFORCEMENT: &str = "enforcement";

/// What came of one round of T-DRV-2, for one release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Under enforcement, the handle opened and the driver reported its version.
    Loaded,
    /// Under enforcement, Windows refused the open with one of [`BLOCK_CODES`].
    Blocked,
    /// Under enforcement, the test's open of the release returned no handle and was not refused
    /// with one of [`BLOCK_CODES`]: it failed with another error, or the test failed the round
    /// before it, for example because the files did not verify, the library did not load, or
    /// the open with `WINDIVERT_FLAG_NO_INSTALL` was not refused with 1060 as it must be (it
    /// opened, which means that some WinDivert driver was already loaded; it failed with
    /// another code; it left a service or its registry key; or its handle did not close). Not
    /// a refusal by Windows, so never part of a no-go verdict.
    Failed,
    /// The Windows Driver Policy was not in enforcement mode, or its mode could not be read:
    /// the driver was not loaded. Neither a pass nor a block.
    NotEnforcing,
    /// Nothing can be said of the driver: the round broke, its evidence cannot be read or
    /// contradicts itself, or a handle opened without the release's version.
    Error,
    /// The round was not reached: an earlier round's restore failed.
    NotRun,
}

impl Outcome {
    /// The outcome as the evidence and `summary.json` spell it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Loaded => "loaded",
            Self::Blocked => "blocked",
            Self::Failed => "failed",
            Self::NotEnforcing => "not_enforcing",
            Self::Error => "error",
            Self::NotRun => "not_run",
        }
    }

    /// True for the outcomes of a round that ran under enforcement: it says something of the
    /// driver under the enforcing policy.
    pub fn under_enforcement(self) -> bool {
        matches!(self, Self::Loaded | Self::Blocked | Self::Failed)
    }
}

/// The name `badwire-divert` gives the release whose archive is named `archive`: the first
/// hyphen becomes a space, and ` x64` follows. `WinDivert-2.2.1-A` is `WinDivert 2.2.1-A x64`.
/// This is the one mapping between the archive names of `xtask.toml` and the release names of
/// [`KNOWN_RELEASES`]; the harness uses it too.
pub fn release_name(archive: &str) -> String {
    format!("{} x64", archive.replacen('-', " ", 1))
}

/// The archive name of `release`, the inverse of [`release_name`]: ` x64` goes and the first
/// space becomes a hyphen. `WinDivert 2.2.1-A x64` is `WinDivert-2.2.1-A`.
pub fn archive_name(release: &DriverPins) -> String {
    release.name.strip_suffix(" x64").unwrap_or(release.name).replacen(' ', "-", 1)
}

/// The archive names of the known releases, in the order of [`KNOWN_RELEASES`]: the rounds of
/// T-DRV-2, in the order the harness runs them.
pub fn archives() -> Vec<String> {
    KNOWN_RELEASES.iter().map(archive_name).collect()
}

/// True when `archive` is the archive name of a release badwire ships ([`DEFAULT_PINS`]): the
/// harness takes its archive from `[windivert]` only.
pub fn is_shipped(archive: &str) -> bool {
    DEFAULT_PINS.iter().any(|pins| archive_name(pins) == archive)
}

/// The known release whose archive is named `archive`, if there is one. The name must match
/// exactly, letter case included.
pub fn known_release(archive: &str) -> Option<&'static DriverPins> {
    let name = release_name(archive);
    KNOWN_RELEASES.iter().find(|pins| pins.name == name)
}

/// What a T-DRV-2 evidence document, `T-DRV-2/evidence.json`, says came of its round. Read by
/// the test itself for its message and its `outcome`, and by the harness as the start of the
/// round's outcome in `summary.json`. The two can differ: the harness's outcome is the one that
/// counts, and it is `error` where the evidence says `loaded` or `blocked` but `policy-after`
/// did not read enforcement, or the round's results or evidence are a fault of the run. This
/// function does not look for evidence that contradicts itself: [`contradiction`] does, the
/// harness checks it first and it wins, and `outcome` alone must not be used to judge such
/// evidence (a load past a gate that stopped the round reads here as `not_enforcing`, and an
/// open refused with another code without a verification that passed as `failed`). Otherwise:
///
/// - `enforcement` is missing: the round ended before its gate, [`Outcome::Error`];
/// - `enforcement.mode` is not `enforcement`, or is null because it could not be read:
///   [`Outcome::NotEnforcing`], unless the evidence also records a verification or an open,
///   which the gate forbids: then [`Outcome::Error`] (other records past the gate, such as a
///   load, are left to [`contradiction`]);
/// - the open returned a handle and the driver reported version 2.2, as every known release
///   does: [`Outcome::Loaded`]; a handle without that version: [`Outcome::Error`], since a
///   handle that opened is never "not loaded";
/// - the open failed with one of [`BLOCK_CODES`]: [`Outcome::Blocked`];
/// - the open failed with error 5: [`Outcome::Error`], since the process was not elevated;
/// - the open failed with another error, or none was made and the `result` is `failed`:
///   [`Outcome::Failed`];
/// - anything else, a document of another test or another shape among it: [`Outcome::Error`].
pub fn outcome(evidence: &Value) -> Outcome {
    if evidence["test"].as_str() != Some(ID) {
        return Outcome::Error;
    }
    // The gate was not reached: the round ended before it, with nothing said of the policy.
    if !evidence["enforcement"].is_object() {
        return Outcome::Error;
    }
    if evidence["enforcement"]["mode"].as_str() != Some(ENFORCEMENT) {
        // The gate comes before the verification and the open: evidence of either past a gate
        // that stopped the round contradicts itself.
        if !evidence["open"].is_null() || !evidence["verification"].is_null() {
            return Outcome::Error;
        }
        return Outcome::NotEnforcing;
    }
    let open = &evidence["open"];
    match open["ok"].as_bool() {
        Some(true) => {
            // Every known release reports 2.2: another answer is another driver than the one
            // the round loaded, or none that can be named. A handle opened either way, so the
            // round is a fault, never a driver that did not load.
            let version = &evidence["version"];
            if version["major"].as_u64() == Some(2) && version["minor"].as_u64() == Some(2) {
                return Outcome::Loaded;
            }
            return Outcome::Error;
        }
        Some(false) => match open["error"]["code"].as_u64() {
            Some(code) if BLOCK_CODES.iter().any(|block| u64::from(*block) == code) => {
                return Outcome::Blocked;
            }
            Some(5) | None => return Outcome::Error,
            Some(_) => return Outcome::Failed,
        },
        None => {}
    }
    // No open was made: what the test decided says whether it found a fault or broke.
    match evidence["result"].as_str() {
        Some("failed") => Outcome::Failed,
        _ => Outcome::Error,
    }
}

/// Why T-DRV-2 evidence contradicts itself, if it does: it records a verification, a load or an
/// open with no reading of the policy or past a gate that stopped the round, a load or an open
/// under enforcement without a verification that passed, or a handle that opened without the
/// driver reporting version 2.2. [`outcome`] does not check for these and may read such
/// evidence as another outcome; the harness checks this function first, and a contradiction
/// wins: the round is an error and a fault of the run, since such evidence is neither a finding
/// about the release nor a round that merely broke.
pub fn contradiction(evidence: &Value) -> Option<&'static str> {
    // What the test records only after the gate, and only after a verification that passed.
    const PAST_THE_GATE: [&str; 5] = ["verification", "load", "no_install", "open", "version"];
    const PAST_THE_VERIFICATION: [&str; 4] = ["load", "no_install", "open", "version"];
    let recorded = |keys: &[&str]| keys.iter().any(|key| !evidence[*key].is_null());
    if evidence["test"].as_str() != Some(ID) {
        return None;
    }
    if !evidence["enforcement"].is_object() {
        if recorded(&PAST_THE_GATE) {
            return Some(
                "it has no reading of the policy at all, yet records a verification, a load or \
                 an open, which come only after the gate",
            );
        }
        return None;
    }
    if evidence["enforcement"]["mode"].as_str() != Some(ENFORCEMENT) {
        if recorded(&PAST_THE_GATE) {
            return Some(
                "it records a verification, a load or an open past a gate that stopped the \
                 round, before which nothing is verified, loaded or opened",
            );
        }
        return None;
    }
    if evidence["verification"]["passed"].as_bool() != Some(true)
        && recorded(&PAST_THE_VERIFICATION)
    {
        return Some(
            "it records a load or an open without a verification that passed, which the test \
             makes first",
        );
    }
    let version = &evidence["version"];
    if evidence["open"]["ok"].as_bool() == Some(true)
        && !(version["major"].as_u64() == Some(2) && version["minor"].as_u64() == Some(2))
    {
        return Some(
            "a handle opened, but the driver's version was not read as 2.2, which every known \
             release reports: the driver in use is not shown to be the round's",
        );
    }
    None
}

/// The driver's version in `evidence`, as `major.minor`, when both numbers were read.
pub fn driver_version(evidence: &Value) -> Option<String> {
    let version = &evidence["version"];
    Some(format!("{}.{}", version["major"].as_u64()?, version["minor"].as_u64()?))
}

/// The Win32 error the open failed with in `evidence`, if it failed with one.
pub fn open_error(evidence: &Value) -> Option<u32> {
    let open = &evidence["open"];
    if open["ok"].as_bool() != Some(false) {
        return None;
    }
    open["error"]["code"].as_u64().and_then(|code| u32::try_from(code).ok())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// Evidence of a round whose gate read `mode`, whose open did `open` and read `version`.
    /// A round that opened verified its files first, as the test does.
    fn evidence(mode: Value, open: Value, version: Value, result: &str) -> Value {
        let verification = if open.is_null() {
            Value::Null
        } else {
            json!({ "passed": true, "release": "WinDivert 2.2.2-A x64" })
        };
        json!({ "schema_version": 2, "test": ID, "enforcement": { "mode": mode },
            "verification": verification, "open": open, "version": version, "result": result })
    }

    fn opened() -> Value {
        json!({ "ok": true, "error": null })
    }

    fn refused(code: u32) -> Value {
        json!({ "ok": false, "error": { "code": code, "name": null } })
    }

    #[test]
    fn a_round_is_loaded_only_under_enforcement_with_a_version() {
        let version = json!({ "major": 2, "minor": 2 });
        let loaded = evidence(json!("enforcement"), opened(), version.clone(), "passed");
        assert_eq!(outcome(&loaded), Outcome::Loaded);
        assert_eq!(driver_version(&loaded).as_deref(), Some("2.2"));
        // A cleanup that failed afterwards does not undo the load.
        let loaded = evidence(json!("enforcement"), opened(), version.clone(), "failed");
        assert_eq!(outcome(&loaded), Outcome::Loaded);
        // A handle without a version is no proof of a loaded driver of that release, and a
        // handle that opened is never "not loaded": a fault of the round.
        let half = evidence(json!("enforcement"), opened(), json!({ "major": 2 }), "failed");
        assert_eq!(outcome(&half), Outcome::Error);
        assert_eq!(driver_version(&half), None);
        // Another version is another driver than the release's: a fault too.
        let other =
            evidence(json!("enforcement"), opened(), json!({ "major": 2, "minor": 1 }), "failed");
        assert_eq!(outcome(&other), Outcome::Error);
        assert_eq!(driver_version(&other).as_deref(), Some("2.1"));
        let none = evidence(json!("enforcement"), opened(), Value::Null, "failed");
        assert_eq!(outcome(&none), Outcome::Error);
        // A mode other than enforcement stopped the round before anything was verified,
        // loaded or opened. Evidence that says otherwise contradicts itself: a fault.
        for mode in [json!("evaluation"), json!("none"), json!("unknown"), Value::Null] {
            let gated = evidence(mode.clone(), Value::Null, Value::Null, "error");
            assert_eq!(outcome(&gated), Outcome::NotEnforcing, "{mode}");
            let opened = evidence(mode.clone(), opened(), version.clone(), "passed");
            assert_eq!(outcome(&opened), Outcome::Error, "{mode}");
            let refused = evidence(mode.clone(), refused(1275), Value::Null, "failed");
            assert_eq!(outcome(&refused), Outcome::Error, "{mode}");
            let mut verified = gated.clone();
            verified["verification"] =
                json!({ "passed": true, "release": "WinDivert 2.2.2-A x64" });
            assert_eq!(outcome(&verified), Outcome::Error, "{mode}");
        }
        // A round that ended before the gate read nothing of the policy: an error, not a
        // finding about the mode.
        let mut missing = evidence(json!("enforcement"), opened(), version, "passed");
        missing.as_object_mut().unwrap().remove("enforcement");
        assert_eq!(outcome(&missing), Outcome::Error);
        missing["enforcement"] = Value::Null;
        assert_eq!(outcome(&missing), Outcome::Error);
    }

    #[test]
    fn only_evidence_that_contradicts_itself_is_a_contradiction() {
        let version = json!({ "major": 2, "minor": 2 });
        let loaded = evidence(json!("enforcement"), opened(), version.clone(), "passed");
        assert_eq!(contradiction(&loaded), None);
        let blocked = evidence(json!("enforcement"), refused(1275), Value::Null, "failed");
        assert_eq!(contradiction(&blocked), None);
        let gated = evidence(json!("evaluation"), Value::Null, Value::Null, "error");
        assert_eq!(contradiction(&gated), None);
        // Error 5 is an error, but no contradiction: the process was not elevated.
        let denied = evidence(json!("enforcement"), refused(5), Value::Null, "failed");
        assert_eq!(contradiction(&denied), None);
        // Past a gate that stopped the round.
        let past = evidence(json!("evaluation"), opened(), version, "error");
        assert!(contradiction(&past).unwrap().contains("past a gate"));
        let mut verified = gated.clone();
        verified["verification"] = json!({ "passed": false });
        assert!(contradiction(&verified).is_some());
        // No reading of the gate at all, and still something past it.
        let mut no_reading = gated.clone();
        no_reading["enforcement"] = Value::Null;
        assert_eq!(contradiction(&no_reading), None, "a round that ended before its gate");
        no_reading["open"] = opened();
        assert!(contradiction(&no_reading).unwrap().contains("no reading"));
        no_reading.as_object_mut().unwrap().remove("enforcement");
        assert!(contradiction(&no_reading).is_some());
        let mut loaded_library = gated.clone();
        loaded_library["enforcement"] = Value::Null;
        loaded_library["load"] = json!({ "ok": true });
        assert!(contradiction(&loaded_library).is_some());
        // Under enforcement, nothing past the verification without one that passed.
        let mut unverified = evidence(json!("enforcement"), refused(2), Value::Null, "failed");
        unverified["verification"] = Value::Null;
        assert_eq!(outcome(&unverified), Outcome::Failed);
        assert!(contradiction(&unverified).unwrap().contains("verification"));
        unverified["verification"] = json!({ "passed": false, "release": null });
        assert!(contradiction(&unverified).is_some());
        unverified["verification"] = json!({ "passed": true, "release": "WinDivert 2.2.2-A x64" });
        assert_eq!(contradiction(&unverified), None);
        // Files that did not verify, and nothing after: no contradiction.
        let mut refused_files = evidence(json!("enforcement"), Value::Null, Value::Null, "failed");
        refused_files["verification"] = json!({ "passed": false, "release": null });
        assert_eq!(contradiction(&refused_files), None);
        // A handle without version 2.2.
        for version in [Value::Null, json!({ "major": 2 }), json!({ "major": 2, "minor": 1 })] {
            let other = evidence(json!("enforcement"), opened(), version.clone(), "failed");
            assert_eq!(outcome(&other), Outcome::Error, "{version}");
            assert!(contradiction(&other).unwrap().contains("version"), "{version}");
        }
    }

    #[test]
    fn the_block_codes_are_blocks_and_error_5_is_not() {
        for code in BLOCK_CODES {
            let blocked = evidence(json!("enforcement"), refused(code), Value::Null, "failed");
            assert_eq!(outcome(&blocked), Outcome::Blocked, "{code}");
            assert_eq!(open_error(&blocked), Some(code));
        }
        assert_eq!(BLOCK_CODES, [577, 1275, 4551, 4552, 4553]);
        let denied = evidence(json!("enforcement"), refused(5), Value::Null, "failed");
        assert_eq!(outcome(&denied), Outcome::Error);
        let other = evidence(json!("enforcement"), refused(2), Value::Null, "failed");
        assert_eq!(outcome(&other), Outcome::Failed);
        assert_eq!(open_error(&other), Some(2));
        let no_code = evidence(json!("enforcement"), json!({ "ok": false }), Value::Null, "failed");
        assert_eq!(outcome(&no_code), Outcome::Error);
    }

    #[test]
    fn without_an_open_the_tests_own_result_decides_between_failed_and_error() {
        let failed = evidence(json!("enforcement"), Value::Null, Value::Null, "failed");
        assert_eq!(outcome(&failed), Outcome::Failed);
        assert_eq!(open_error(&failed), None);
        for result in ["error", "passed", ""] {
            let broke = evidence(json!("enforcement"), Value::Null, Value::Null, result);
            assert_eq!(outcome(&broke), Outcome::Error, "{result}");
        }
        // The evidence of T-DRV-1, or of nothing, says nothing of T-DRV-2.
        let mut other =
            evidence(json!("enforcement"), opened(), json!({ "major": 2, "minor": 2 }), "passed");
        other["test"] = json!("T-DRV-1");
        assert_eq!(outcome(&other), Outcome::Error);
        assert_eq!(outcome(&json!([])), Outcome::Error);
    }

    #[test]
    fn only_three_outcomes_ran_under_enforcement() {
        let all = [
            Outcome::Loaded,
            Outcome::Blocked,
            Outcome::Failed,
            Outcome::NotEnforcing,
            Outcome::Error,
            Outcome::NotRun,
        ];
        let under: Vec<&str> =
            all.iter().filter(|outcome| outcome.under_enforcement()).map(|o| o.name()).collect();
        assert_eq!(under, ["loaded", "blocked", "failed"]);
        for outcome in all {
            assert_eq!(serde_json::to_value(outcome).unwrap(), json!(outcome.name()));
        }
    }

    #[test]
    fn each_known_release_has_one_archive_name() {
        let names = [
            "WinDivert-2.2.2-A",
            "WinDivert-2.2.1-A",
            "WinDivert-2.2.0-A",
            "WinDivert-2.2.0-B",
            "WinDivert-2.2.0-C",
        ];
        for (name, pins) in names.iter().zip(KNOWN_RELEASES) {
            assert_eq!(release_name(name), pins.name);
            assert_eq!(known_release(name), Some(pins));
        }
        assert_eq!(names.len(), KNOWN_RELEASES.len());
        // badwire ships 2.2.2-A alone.
        let shipped: Vec<&str> = names.iter().copied().filter(|name| is_shipped(name)).collect();
        assert_eq!(shipped, ["WinDivert-2.2.2-A"]);
        assert_eq!(archives(), names);
        for pins in KNOWN_RELEASES {
            assert_eq!(known_release(&archive_name(pins)), Some(pins));
        }
        for unknown in ["WinDivert-2.2.3-A", "windivert-2.2.2-a", "WinDivert 2.2.2-A x64", ""] {
            assert_eq!(known_release(unknown), None, "{unknown}");
        }
    }
}
