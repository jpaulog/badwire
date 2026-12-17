// SPDX-License-Identifier: MIT OR Apache-2.0
//! A run of T-DRV-2 (`cargo xtask vm-test --filter T-DRV-2`): the WinDivert driver under the
//! Windows Driver Policy in enforcement mode, for each of the five official releases
//! (specification, sections 12 and 14).
//!
//! The run's own steps are `check`, `archive` and `build`, as in every driver run, except that
//! `archive` hashes the zipped archives of all five releases, each against its pin in
//! `xtask.toml` ([`round_archives`]): the one of `[windivert]` for the release badwire ships,
//! a `[windivert.variants]` table for each of the other four. If one is missing or differs,
//! the run is refused there, before the VM is touched.
//!
//! Then one round per release, in the order of the known releases ([`drv2::archives`]), each
//! from its own restore: a second release on the same machine would be tested against the
//! first one's driver, and a blocked start leaves the `WinDivert` service registered. A round's
//! steps carry the release's archive name as `variant`, and its files go to
//! `T-DRV-2/<archive name>/` in the run folder:
//!
//! 1. `restore` and `start`, `wait`, `clock`, as in every run.
//! 2. `policy-before`: the policy report, before anything is copied. Unless its
//!    `driver_policy.mode` is `enforcement`, the round ends here: it is `not_enforcing`, and
//!    nothing is copied, loaded or opened. A report that could not be taken or read has no
//!    mode, which is not `enforcement`.
//! 3. `copy`, `payload` (the release's archive and pin; nothing next to `badwire.exe`), and
//!    `run`: `badwire-vmtests --filter T-DRV-2 --release <archive name>`, with `--windivert`
//!    and without `--badwire`. The test reads the mode again itself, just before it verifies
//!    the files ([`badwire_vmtests::drv`]).
//! 4. `policy-after`, after the settle wait, and `collect` into the round's `vm/`.
//!
//! No round has a `firewall`, `service` or doctor step: T-DRV-2 has no part across the switch,
//! and `badwire doctor` checks the files of the shipped release only. After the last round
//! the run restores and starts the VM once more (`final-restore`, `final-start`).
//!
//! A round whose VM stops answering is an error, and the next round's restore, or the final
//! one, restores the VM: no watchdog step. A round whose restore or start fails ends the rounds:
//! it and those after it are `not_run`, and the run fails with that reason.
//!
//! Each round's outcome is read from its evidence with [`drv2::outcome`], as the test itself
//! reads it, once the harness has checked that the evidence is the round's: it names the release
//! the round asked for, the files verified as that release, `badwire-vmtests` reported a
//! result that agrees with it, and the evidence is complete (the test's last save worked).
//! Evidence that fails one of these is a fault that fails the run. A `loaded` or `blocked` round
//! counts only when `policy-after`
//! still reads `enforcement`; otherwise it is an error. The verdict over the rounds is
//! [`rounds_verdict`]: a pass needs one load, a failure five blocks.

use std::path::{Path, PathBuf};

use badwire_vmtests::drv2::{self, Outcome};
use serde::Serialize;
use serde_json::Value;

use super::{
    Built, Config, Duration, Halt, POLICY_SETTLE, Plan, RESULTS_FILE, RESULTS_LIMIT, Run,
    StepResult, TestReport, TestResult, WINDIVERT_RELEASES_URL, WINDIVERT_URL, collected_files, fs,
    guest_artefacts, scrub, scrub_short,
};

/// The message of T-DRV-2 in a run that selected other tests too.
pub(super) const NOT_ALONE: &str = "not run: T-DRV-2 runs only in a run of its own (cargo xtask \
     vm-test --filter T-DRV-2): it restores the checkpoint before each of the five official \
     WinDivert releases and loads each only under the enforcing Windows Driver Policy; no driver \
     was loaded for it in this run";

/// How much of a text from the guest a round's message quotes.
const QUOTED: usize = 200;

/// The verdict of T-DRV-2 over its rounds ([`rounds_verdict`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RoundsVerdict {
    /// At least one release loaded under enforcement: the test passed.
    Passed,
    /// Windows refused every one of the five releases under enforcement with a block code, and
    /// each round's `policy-after` still read enforcement: the test failed, and each round
    /// records its block. Which fallback follows is not the harness's to decide.
    AllBlocked,
    /// No round got past both readings of the policy, `policy-before` and the test's own: no
    /// driver was loaded, and the test is an error. Neither a pass nor a block.
    NotRunUnderEnforcement,
    /// None loaded, not every release was blocked, and at least one round got past both
    /// readings of the policy or got past `policy-before` and then ended in an error: an error,
    /// which speaks of neither a block nor the fallback decision.
    Incomplete,
}

impl RoundsVerdict {
    /// The result of T-DRV-2 that the verdict gives.
    pub(crate) fn result(self) -> TestResult {
        match self {
            Self::Passed => TestResult::Passed,
            Self::AllBlocked => TestResult::Failed,
            Self::NotRunUnderEnforcement | Self::Incomplete => TestResult::Error,
        }
    }
}

/// The verdict over the rounds, one per release in the order they ran, each as its outcome and
/// whether its `policy-before` read enforcement: passed when one loaded; all blocked when every
/// one of the five known releases was blocked; not run under enforcement when no round got past
/// both readings of the policy
/// (a round that passed `policy-before` and then ended in an error may have loaded the driver,
/// so it does not count as unloaded); incomplete otherwise.
pub(crate) fn rounds_verdict(rounds: &[(Outcome, bool)]) -> RoundsVerdict {
    let reached = |&(outcome, gate): &(Outcome, bool)| {
        outcome.under_enforcement() || (gate && outcome == Outcome::Error)
    };
    if rounds.iter().any(|(outcome, _)| *outcome == Outcome::Loaded) {
        RoundsVerdict::Passed
    } else if !rounds.iter().any(reached) {
        RoundsVerdict::NotRunUnderEnforcement
    } else if rounds.len() == drv2::archives().len()
        && rounds.iter().all(|(outcome, _)| *outcome == Outcome::Blocked)
    {
        RoundsVerdict::AllBlocked
    } else {
        RoundsVerdict::Incomplete
    }
}

/// A Code Integrity event 3077 that names WinDivert and that the round's `policy-after`
/// listed and its `policy-before` did not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CiEvent {
    /// Its record ID in the log.
    pub(crate) record_id: Option<u64>,
    /// When it was logged, as the policy report gives it.
    pub(crate) time: Option<String>,
}

/// What one round of T-DRV-2 found, as `summary.json` lists it under `t_drv_2.rounds`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct RoundReport {
    /// The release's archive name, such as `WinDivert-2.2.1-A`.
    pub(crate) variant: String,
    /// The release's name in `badwire-divert`, such as `WinDivert 2.2.1-A x64`.
    pub(crate) release: String,
    /// The Windows Driver Policy's mode in `policy-before`; `null` when it could not be read
    /// or the round did not come to it.
    pub(crate) policy_mode: Option<String>,
    /// The mode in `policy-after`; `null` likewise, and when the round did not run.
    pub(crate) policy_mode_after: Option<String>,
    /// What came of the round.
    pub(crate) outcome: Outcome,
    /// The Win32 error the open failed with, when it failed with one.
    pub(crate) error_code: Option<u32>,
    /// The version the loaded driver reported, as `major.minor`.
    pub(crate) driver_version: Option<String>,
    /// The new events 3077 that name WinDivert; `null` when they are unknown: the round did not
    /// take both policy reports, or one of them could not list the Code Integrity events.
    pub(crate) events_3077: Option<Vec<CiEvent>>,
    /// What the round found: `badwire-vmtests`'s message, or the harness's.
    pub(crate) message: String,
    /// The round's files, relative to the run folder.
    pub(crate) artefacts: Vec<String>,
    /// How long the round took, in seconds. Part of the test's duration, not of the round's
    /// entry.
    #[serde(skip)]
    pub(crate) duration_s: f64,
    /// Whether the round got past its restore and start. Not part of the round's entry.
    #[serde(skip)]
    pub(crate) started: bool,
}

impl RoundReport {
    /// A round of `archive` that nothing has happened in yet.
    fn new(name: &str, release: &str) -> Self {
        Self {
            variant: name.to_owned(),
            release: release.to_owned(),
            policy_mode: None,
            policy_mode_after: None,
            outcome: Outcome::Error,
            error_code: None,
            driver_version: None,
            events_3077: None,
            message: String::new(),
            artefacts: Vec::new(),
            duration_s: 0.0,
            started: false,
        }
    }

    /// Ends the round as an error that says `why`.
    fn error(&mut self, why: String) {
        self.outcome = Outcome::Error;
        self.message = why;
    }

    /// One line of the test's message for this round.
    fn line(&self) -> String {
        let detail = match self.outcome {
            Outcome::Loaded => {
                format!(" (version {})", self.driver_version.as_deref().unwrap_or("unknown"))
            }
            Outcome::Blocked | Outcome::Failed => {
                let events = match self.events_3077.as_ref().map(Vec::len) {
                    None | Some(0) => String::new(),
                    Some(1) => String::from(", 1 event 3077"),
                    Some(n) => format!(", {n} events 3077"),
                };
                match self.error_code {
                    Some(code) => format!(" (error {code}{events})"),
                    None if events.is_empty() => String::new(),
                    None => format!(" ({})", events.trim_start_matches(", ")),
                }
            }
            // policy-before let the round through, so the test's own reading stopped it.
            Outcome::NotEnforcing if self.policy_mode.as_deref() == Some(drv2::ENFORCEMENT) => {
                String::from(
                    " (policy-before read enforcement; the test's own reading of the policy \
                     stopped it)",
                )
            }
            Outcome::NotEnforcing => format!(
                " (policy mode {})",
                self.policy_mode.as_deref().map_or_else(|| String::from("unreadable"), scrub)
            ),
            Outcome::Error | Outcome::NotRun => String::new(),
        };
        format!("{}: {}{detail}", self.release, self.outcome.name())
    }
}

/// `summary.json`'s `t_drv_2`: the verdict of T-DRV-2 and each round, in order.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct DriverPolicyRun {
    /// The verdict over the rounds.
    pub(crate) verdict: RoundsVerdict,
    /// One per official release, in the order of the known releases.
    pub(crate) rounds: Vec<RoundReport>,
}

/// The archive of one round, as `xtask.toml` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RoundArchive {
    /// The archive name, such as `WinDivert-2.2.1-A`.
    pub(crate) name: String,
    /// The release's name in `badwire-divert`.
    pub(crate) release: String,
    /// The zipped archive; after the `archive` step, its path as it was hashed.
    pub(crate) archive: PathBuf,
    /// Its pin.
    pub(crate) sha256: String,
    /// The key of `xtask.toml` that holds the pin.
    key: String,
}

/// The archives of the five rounds, in their order, from `config`: for the release badwire ships
/// the `[windivert]` table, whose archive must be named after it; for each other known release
/// the `[windivert.variants]` table named after its archive. Or why there is not one for each.
pub(crate) fn round_archives(config: &Config) -> Result<Vec<RoundArchive>, String> {
    let names = drv2::archives();
    let rule = "T-DRV-2 loads each of the five official WinDivert releases, one per round, so \
                xtask.toml must name the zipped archive of each";
    let Some(windivert) = &config.windivert else {
        return Err(format!(
            "{rule}, and it has no [windivert] table: add one with `archive`, the path of the \
             zipped WinDivert archive badwire ships ({WINDIVERT_URL}), and `sha256`, its SHA-256, \
             and under it a [windivert.variants.\"<name>\"] table for each other release"
        ));
    };
    let shipped = windivert.archive.file_stem().and_then(|stem| stem.to_str());
    let mut archives = Vec::new();
    let mut missing = Vec::new();
    for name in names {
        let release = drv2::release_name(&name);
        if drv2::is_shipped(&name) {
            // A variant table of its name would be a second pin of the same release: refused,
            // not skipped, so that what is loaded never depends on which table was read.
            if windivert.variant(&name).is_some() {
                return Err(format!(
                    "{rule}; [windivert.variants.\"{name}\"] names the release badwire ships, \
                     which comes from [windivert] only: remove that table"
                ));
            }
            // The release badwire ships comes from [windivert] only, the table T-DRV-1 loads,
            // and a variant table of its name does not stand in for it.
            if !shipped.is_some_and(|stem| stem.eq_ignore_ascii_case(&name)) {
                return Err(format!(
                    "{rule}; the release badwire ships, {name}, comes from [windivert] only, \
                     whose `archive` is {}: point it at the zipped archive {name}.zip \
                     ({WINDIVERT_URL}), with its SHA-256",
                    windivert.archive.display()
                ));
            }
            archives.push(RoundArchive {
                name,
                release,
                archive: windivert.archive.clone(),
                sha256: windivert.sha256.clone(),
                key: String::from("windivert.sha256"),
            });
        } else if let Some(variant) = windivert.variant(&name) {
            archives.push(RoundArchive {
                key: format!("windivert.variants.\"{name}\".sha256"),
                name,
                release,
                archive: variant.archive.clone(),
                sha256: variant.sha256.clone(),
            });
        } else {
            missing.push(format!("[windivert.variants.\"{name}\"]"));
        }
    }
    if !missing.is_empty() {
        return Err(format!(
            "{rule}; it names none for {}: add {} with `archive`, the path of the zipped \
             archive of that name from {WINDIVERT_RELEASES_URL}, and `sha256`, its SHA-256",
            missing.len(),
            missing.join(", ")
        ));
    }
    Ok(archives)
}

/// The Code Integrity events 3077 of `after` that `before` does not list, by record ID, or by
/// time for an event without one: the blocks logged during the round. The policy report lists
/// only events that name WinDivert. `None` when they cannot be known: a report is missing, or
/// its Code Integrity section is not `ok` or holds no list of events. An event with neither a
/// record ID nor a time cannot be told from an older one, and is not counted.
fn new_blocks(before: Option<&Value>, after: Option<&Value>) -> Option<Vec<CiEvent>> {
    let events = |report: Option<&Value>| -> Option<Vec<Value>> {
        let section = &report?["code_integrity_events"];
        if section["status"].as_str() != Some("ok") {
            return None;
        }
        section["events"].as_array().cloned()
    };
    let key = |event: &Value| -> Option<String> {
        match (event["record_id"].as_u64(), event["time"].as_str()) {
            (Some(record), _) => Some(format!("record {record}")),
            (None, Some(time)) => Some(format!("time {time}")),
            (None, None) => None,
        }
    };
    let seen: Vec<String> = events(before)?.iter().filter_map(key).collect();
    let new = events(after)?
        .iter()
        .filter(|event| event["id"].as_u64() == Some(3077))
        .filter(|event| key(event).is_some_and(|key| !seen.contains(&key)))
        .map(|event| CiEvent {
            record_id: event["record_id"].as_u64(),
            time: event["time"].as_str().map(|time| scrub_short(time, 40)),
        })
        .collect();
    Some(new)
}

/// The mode of the Windows Driver Policy in a policy report.
fn mode_of(report: &Result<Value, String>) -> Option<String> {
    report
        .as_ref()
        .ok()
        .and_then(|report| report["driver_policy"]["mode"].as_str())
        .map(|mode| scrub_short(mode, 40))
}

impl Run<'_> {
    /// A run of T-DRV-2 after the setup checks: the archives, the build and the rounds. Returns
    /// a halt when the run is refused before the VM is touched, or when a round's restore or
    /// start failed, which ends the rounds.
    pub(super) fn execute_rounds(&mut self, plan: &Plan) -> Result<(), Halt> {
        let archives = self.check_round_archives()?;
        let built = self.build()?;
        let mut stopped = None;
        for (index, archive) in archives.iter().enumerate() {
            match self.round(plan, &built, archive) {
                Ok(round) => self.rounds.push(round),
                Err(failed) => {
                    let reason = format!(
                        "the round of {} could not restore and start the VM ({failed}); it and \
                         the rounds after it were not run",
                        archive.name
                    );
                    for rest in &archives[index..] {
                        let mut round = RoundReport::new(&rest.name, &rest.release);
                        round.outcome = Outcome::NotRun;
                        round.message = format!("not run: {reason}");
                        self.rounds.push(round);
                    }
                    stopped = Some(Halt::Failed(reason));
                    break;
                }
            }
        }
        // What follows, the final restore and start, is the run's again.
        self.round = None;
        self.place = PathBuf::new();
        self.tests_started = false;
        stopped.map_or(Ok(()), Err)
    }

    /// The `archive` step of a run of T-DRV-2: the archives of all five releases, each hashed on
    /// the host against its pin, never opened. Any one missing or changed refuses the run.
    fn check_round_archives(&mut self) -> Result<Vec<RoundArchive>, Halt> {
        let since = self.host.now();
        let mut archives = match round_archives(self.config) {
            Ok(archives) => archives,
            Err(reason) => return Err(self.fail("archive", since, reason, Halt::Refused)),
        };
        let mut found = Vec::new();
        for archive in &mut archives {
            let source =
                format!("the official release archive of that name, from {WINDIVERT_RELEASES_URL}");
            match self.hash_archive(archive.archive.clone(), &archive.sha256, &archive.key, &source)
            {
                Ok((path, detail)) => {
                    archive.archive = path;
                    found.push(detail);
                }
                Err(reason) => return Err(self.fail("archive", since, reason, Halt::Refused)),
            }
        }
        let detail = format!(
            "the archives of the {} official releases T-DRV-2 loads, one per round: {}",
            archives.len(),
            found.join("; ")
        );
        self.step("archive", since, StepResult::Ok, detail);
        Ok(archives)
    }

    /// One round, for `archive`. Returns what it found, or why its restore or start failed.
    fn round(
        &mut self,
        plan: &Plan,
        built: &Built,
        archive: &RoundArchive,
    ) -> Result<RoundReport, String> {
        let since = self.host.now();
        // Nothing of an earlier round carries over.
        self.round = Some(archive.name.clone());
        self.place = PathBuf::from(drv2::ID).join(&archive.name);
        self.answered = false;
        self.tests_started = false;
        self.vmtests_exit = None;
        self.windivert_dir = None;
        self.earlier = None;
        self.say(&format!("T-DRV-2: the round of {}", archive.name));
        let mut round = RoundReport::new(&archive.name, &archive.release);
        let folder = self.dir.join(&self.place);
        if let Err(error) = fs::create_dir_all(&folder) {
            let why = format!(
                "the round's folder {} could not be created ({error}); the VM was not touched \
                 in this round",
                folder.display()
            );
            self.fault(archive, &mut round, why);
            return Ok(round);
        }
        self.restore_and_start().map_err(Halt::into_reason)?;
        self.restored = true;
        round.started = true;
        self.round_in_guest(plan, built, archive, &mut round);
        for file in
            ["policy-before.json", "policy-before.txt", "policy-after.json", "policy-after.txt"]
        {
            if folder.join(file).is_file() {
                round.artefacts.push(self.shown(file));
            }
        }
        // What the collection copied from the guest, as the run lists it in a run of other
        // tests; the test's own files are already listed, from its results (`classify`).
        for file in collected_files(&self.vm_dir(), self.tests_started) {
            let file = self.shown(&file);
            if !round.artefacts.contains(&file) {
                round.artefacts.push(file);
            }
        }
        round.duration_s = self.host.now().saturating_sub(since).as_secs_f64();
        Ok(round)
    }

    /// A round from the wait for PowerShell Direct to the classification of what it found.
    fn round_in_guest(
        &mut self,
        plan: &Plan,
        built: &Built,
        archive: &RoundArchive,
        round: &mut RoundReport,
    ) {
        let ping = match self.wait_for_guest() {
            Ok(ping) => ping,
            Err(halt) => return round.error(halt.into_reason()),
        };
        if let Err(halt) = self.wait_for_clock(&ping) {
            return round.error(halt.into_reason());
        }
        // The gate: nothing is copied, loaded or opened unless the policy is in enforcement.
        let before = self.policy_report("policy-before", Duration::ZERO);
        round.policy_mode = mode_of(&before);
        if round.policy_mode.as_deref() != Some(drv2::ENFORCEMENT) {
            let found = match (&round.policy_mode, &before) {
                (Some(mode), _) => format!("read the Windows Driver Policy in mode {mode}"),
                (None, Err(problem)) => format!(
                    "could not read the mode of the Windows Driver Policy ({})",
                    scrub_short(problem, QUOTED)
                ),
                (None, Ok(_)) => String::from("found no mode of the Windows Driver Policy"),
            };
            round.outcome = Outcome::NotEnforcing;
            round.message = format!(
                "not run under enforcement: policy-before {found}, not enforcement; nothing was \
                 copied, loaded or opened in this round"
            );
            return;
        }
        let ran = self.round_load(plan, built, archive);
        if let Err(Halt::Unresponsive(reason)) = &ran {
            return round.error(format!(
                "the VM stopped answering ({reason}); nothing more was read from it in this \
                 round, and the next restore restores it"
            ));
        }
        let after = self.policy_report("policy-after", POLICY_SETTLE);
        round.policy_mode_after = mode_of(&after);
        round.events_3077 = new_blocks(before.as_ref().ok(), after.as_ref().ok());
        if let Err(Halt::Unresponsive(reason)) = self.collect() {
            return round.error(format!(
                "the VM stopped answering while the round's results were collected ({reason}); \
                 the next restore restores it"
            ));
        }
        if let Err(halt) = ran {
            return round.error(halt.into_reason());
        }
        self.classify(plan, archive, round);
    }

    /// The part of a round that may load the driver: the binaries, the archive and
    /// `badwire-vmtests` for T-DRV-2 with this round's release.
    fn round_load(
        &mut self,
        plan: &Plan,
        built: &Built,
        archive: &RoundArchive,
    ) -> Result<(), Halt> {
        self.copy_in(built)?;
        let since = self.host.now();
        self.payload_from(since, &archive.archive, &archive.sha256, false)?;
        self.run_tests(plan)
    }

    /// What the round found, from the results and the evidence the collection copied.
    fn classify(&mut self, plan: &Plan, archive: &RoundArchive, round: &mut RoundReport) {
        let results = match self.guest_results() {
            Ok(results) => results,
            Err(why) => return self.fault(archive, round, why),
        };
        let problems = self.result_problems(plan, &results);
        if !problems.is_empty() {
            self.round_problems
                .extend(problems.iter().map(|problem| format!("{}: {problem}", archive.name)));
            return round.error(problems.join("; "));
        }
        let Some(found) = results.tests.iter().find(|test| test.id == drv2::ID) else {
            let file = self.vm_file(RESULTS_FILE);
            return self.fault(archive, round, format!("{file} has no result for T-DRV-2"));
        };
        let said = scrub_short(found.message.as_deref().unwrap_or("no message"), QUOTED * 2);
        if found.result == TestResult::Skipped {
            return self.fault(archive, round, format!("badwire-vmtests skipped it: {said}"));
        }
        match guest_artefacts(&found.artefacts, &self.vm_file(RESULTS_FILE)) {
            Ok(artefacts) => {
                round.artefacts.extend(artefacts.iter().map(|path| self.shown(path)));
            }
            Err(problem) => return self.fault(archive, round, problem),
        }
        let file = self.shown(&format!("vm/{}/{}", drv2::ID, badwire_vmtests::drv::EVIDENCE_FILE));
        let evidence = match self.round_evidence() {
            Ok(evidence) => evidence,
            Err(why) => {
                let why = format!(
                    "{file} could not be read ({why}); badwire-vmtests reported {}: {said}",
                    found.result.name()
                );
                return self.fault(archive, round, why);
            }
        };
        let asked = evidence["release_asked"].as_str();
        if asked != Some(archive.release.as_str()) {
            return self.fault(archive, round, format!(
                "{file} is the evidence of a round of {}, not of {}; badwire-vmtests reported {}: \
                 {said}",
                asked.map_or_else(|| String::from("no release"), |asked| scrub_short(asked, 80)),
                archive.release,
                found.result.name()
            ));
        }
        if let Some(verified) = evidence["verification"]["release"].as_str()
            && verified != archive.release
        {
            return self.fault(
                archive,
                round,
                format!(
                    "the round verified the files as {}, not as {} ({file})",
                    scrub_short(verified, 80),
                    archive.release
                ),
            );
        }
        let outcome = drv2::outcome(&evidence);
        // What the evidence records stays in the round's entry, whatever becomes of the round.
        round.error_code = drv2::open_error(&evidence);
        round.driver_version = drv2::driver_version(&evidence);
        // The guest marks its evidence complete in its last save. Without that, the file is a
        // snapshot from before a save that failed, which may lack the cleanup and what the test
        // decided: a fault of the guest, and neither a load nor a block.
        if evidence["complete"].as_bool() != Some(true) {
            return self.fault(
                archive,
                round,
                format!(
                    "{file} is not complete: the test's last saves failed, so it holds what the \
                     round had recorded before them ({}); badwire-vmtests reported {}: {said}",
                    outcome.name(),
                    found.result.name()
                ),
            );
        }
        // Evidence that contradicts itself is a fault of the run, as evidence that is not the
        // round's is, even beside a release that loaded.
        if let Some(why) = drv2::contradiction(&evidence) {
            return self.fault(
                archive,
                round,
                format!(
                    "{file} contradicts itself: {why}; badwire-vmtests reported {}: {said}",
                    found.result.name()
                ),
            );
        }
        // The driver is opened only after the files verified as the round's release: a load or a
        // block without that on record is not this round's.
        let verified = evidence["verification"]["passed"].as_bool() == Some(true)
            && evidence["verification"]["release"].as_str() == Some(archive.release.as_str());
        if matches!(outcome, Outcome::Loaded | Outcome::Blocked) && !verified {
            return self.fault(
                archive,
                round,
                format!(
                    "{file} reads {} but has no verification that passed for {}",
                    outcome.name(),
                    archive.release
                ),
            );
        }
        if found.result == TestResult::Passed && outcome != Outcome::Loaded {
            return self.fault(
                archive,
                round,
                format!(
                    "badwire-vmtests reported passed, but {file} reads {}: {said}",
                    outcome.name()
                ),
            );
        }
        round.outcome = outcome;
        round.message = said.clone();
        // A load or a block shows something of the enforcing policy only if the policy still
        // enforced after the round: otherwise the round is an error, which neither passes the
        // test nor counts towards a block of every release. What it recorded stays.
        if matches!(outcome, Outcome::Loaded | Outcome::Blocked)
            && round.policy_mode_after.as_deref() != Some(drv2::ENFORCEMENT)
        {
            let after = round.policy_mode_after.as_deref().map_or_else(
                || String::from("could not read the mode of the Windows Driver Policy"),
                |mode| format!("read the Windows Driver Policy in mode {mode}"),
            );
            return round.error(format!(
                "policy-after {after}, not enforcement, so the round's {} does not count; \
                 badwire-vmtests reported {}: {said}",
                outcome.name(),
                found.result.name()
            ));
        }
        // A round that failed under enforcement keeps its outcome, which counts towards no
        // verdict but `incomplete`; a policy that no longer enforced after it is still said.
        if outcome == Outcome::Failed
            && round.policy_mode_after.as_deref() != Some(drv2::ENFORCEMENT)
        {
            let after = round.policy_mode_after.as_deref().map_or_else(
                || String::from("could not read the mode of the Windows Driver Policy"),
                |mode| format!("read the Windows Driver Policy in mode {mode}"),
            );
            self.warnings.push(format!(
                "T-DRV-2: {}: policy-after {after}, not enforcement, after the round",
                archive.release
            ));
        }
        if outcome == Outcome::Loaded && found.result != TestResult::Passed {
            self.warnings.push(format!(
                "T-DRV-2: {} loaded under enforcement, but its round reported {}: {said}",
                archive.release,
                found.result.name()
            ));
        }
        // A refusal fails the test's round; any other result beside a block is said too.
        if outcome == Outcome::Blocked && found.result != TestResult::Failed {
            self.warnings.push(format!(
                "T-DRV-2: {} was blocked under enforcement, but its round reported {}: {said}",
                archive.release,
                found.result.name()
            ));
        }
    }

    /// Ends the round as an error because what it collected cannot be read, is not this round's
    /// or contradicts itself, and makes that a problem of the run, as results that cannot be
    /// taken are: a fault of the harness or of the guest, not a finding about the release.
    fn fault(&mut self, archive: &RoundArchive, round: &mut RoundReport, why: String) {
        self.round_problems.push(format!("{}: {why}", archive.name));
        round.error(why);
    }

    /// The evidence of T-DRV-2 that the collection copied into the round's `vm/`.
    fn round_evidence(&self) -> Result<Value, String> {
        let path: PathBuf = self.vm_dir().join(drv2::ID).join(badwire_vmtests::drv::EVIDENCE_FILE);
        read_object(&path)
    }

    /// The report of T-DRV-2 and `summary.json`'s `t_drv_2`, from the rounds. `reason` is why
    /// the run stopped, if it did.
    pub(super) fn rounds_result(&mut self, reason: Option<&str>) -> (TestReport, DriverPolicyRun) {
        // A run refused before its first round, or stopped in it, still lists every release.
        let mut rounds = std::mem::take(&mut self.rounds);
        // A round started when it got past its restore: one that is `not_run`, or whose folder
        // could not be made, never did.
        let started = rounds.iter().any(|round| round.started);
        // Why no round ran when nothing halted the run: every round that was tried failed on
        // its folder before its restore.
        let unstarted = if rounds.is_empty() {
            "the run stopped"
        } else {
            "no round's folder could be made on the host, so no round restored the VM"
        };
        let reason = reason.or(if started { None } else { Some(unstarted) });
        for name in drv2::archives().into_iter().skip(rounds.len()) {
            let mut round = RoundReport::new(&name, &drv2::release_name(&name));
            round.outcome = Outcome::NotRun;
            round.message = format!("not run: {}", reason.unwrap_or("the run stopped"));
            rounds.push(round);
        }
        let outcomes: Vec<Outcome> = rounds.iter().map(|round| round.outcome).collect();
        let gates: Vec<(Outcome, bool)> = rounds
            .iter()
            .map(|round| (round.outcome, round.policy_mode.as_deref() == Some(drv2::ENFORCEMENT)))
            .collect();
        let verdict = rounds_verdict(&gates);
        let lines: Vec<String> = rounds.iter().map(RoundReport::line).collect();
        let lines = lines.join("; ");
        let total = rounds.len();
        let message = match verdict {
            _ if !started => format!("not run: {}", reason.unwrap_or("the run stopped")),
            RoundsVerdict::Passed => {
                let loaded = outcomes.iter().filter(|outcome| **outcome == Outcome::Loaded).count();
                format!(
                    "loaded under enforcement: {loaded} of {total} official WinDivert releases \
                     loaded under the enforcing Windows Driver Policy: {lines}"
                )
            }
            RoundsVerdict::AllBlocked => format!(
                "blocked under enforcement: Windows refused all {total} official WinDivert \
                 releases under the enforcing Windows Driver Policy: {lines}; the fallback \
                 decision of section 14 is for a person, not the harness"
            ),
            RoundsVerdict::NotRunUnderEnforcement => format!(
                "not run under enforcement: in no round did both policy-before and the test read \
                 the Windows Driver Policy in enforcement mode, so no driver was loaded: {lines}"
            ),
            RoundsVerdict::Incomplete => format!(
                "incomplete: no release loaded under enforcement, and not every release was \
                 refused by Windows under it: {lines}"
            ),
        };
        // A pass does not cover the releases that did not run under enforcement, nor those that
        // got past the gate and then broke, which may have loaded.
        if verdict == RoundsVerdict::Passed {
            for round in rounds.iter().filter(|round| !round.outcome.under_enforcement()) {
                let said = scrub_short(&round.message, QUOTED * 2);
                let gate = round.policy_mode.as_deref() == Some(drv2::ENFORCEMENT);
                self.warnings.push(if gate && round.outcome == Outcome::Error {
                    format!(
                        "T-DRV-2: {} got past policy-before in enforcement mode and then ended \
                         in an error; it may have loaded the driver: {said}",
                        round.release
                    )
                } else {
                    format!(
                        "T-DRV-2: {} did not run under enforcement ({}): {said}",
                        round.release,
                        round.outcome.name()
                    )
                });
            }
        }
        let artefacts = rounds.iter().flat_map(|round| round.artefacts.clone()).collect();
        let test = TestReport {
            id: drv2::ID.to_owned(),
            result: verdict.result(),
            duration_s: rounds.iter().map(|round| round.duration_s).sum(),
            message: Some(message),
            artefacts,
        };
        (test, DriverPolicyRun { verdict, rounds })
    }
}

/// Reads the JSON object in `path`, at most [`RESULTS_LIMIT`] bytes, or says why it cannot be.
fn read_object(path: &Path) -> Result<Value, String> {
    let size = fs::metadata(path)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => String::from("there is no such file"),
            _ => error.to_string(),
        })?
        .len();
    if size > RESULTS_LIMIT {
        return Err(format!("it is {size} bytes, more than {RESULTS_LIMIT}"));
    }
    let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
    let value: Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|problem| format!("it is malformed: {problem}"))?;
    if value.is_object() { Ok(value) } else { Err(String::from("it is not a JSON object")) }
}
