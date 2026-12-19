// SPDX-License-Identifier: MIT OR Apache-2.0
//! `cargo xtask vm-test`: the one command of section 12.
//!
//! In order, each a step in `summary.json`:
//!
//! 1. `check`: the checks of `vm-setup --check`. If any is not ok or a warning, the run stops
//!    here and changes nothing. Warnings are listed and do not stop it.
//! 2. `build`: the release build of `badwire-probe`, `badwire-vmtests` and `badwire` with a
//!    static C runtime, checked to import no C runtime DLL. It comes before the restore, so a
//!    build error leaves the VM untouched.
//! 3. `restore`: the checkpoint that step 1 read, told from any other of that name by its ID,
//!    after turning the VM off if it runs. Then `start`, if the VM is saved or off afterwards,
//!    which the harness refuses while automatic checkpoints are on.
//! 4. `wait`: PowerShell Direct must answer, from an elevated session, within 300 s.
//! 5. `clock`: the guest's clock must be within 2 s of the host's, waiting up to 120 s for time
//!    synchronisation. The harness never sets a clock.
//! 6. `copy`: the binaries into `C:\badwire-test\bin`, checked by SHA-256 on both sides.
//! 7. `firewall`: for a test with a part across the internal switch, an inbound rule in the
//!    guest for `badwire-probe`, from the host's address to the VM's only.
//! 8. `service`: skipped until `badwired` exists (the service half of section 12's step 3; its
//!    doctor half is the two `doctor` steps of a run with a driver test, below).
//! 9. `run`: `badwire-vmtests`, started detached in the guest and polled every 10 s.
//! 10. `switch`: the host's part of T-SMOKE-1: an echo server in the guest, `connect` and `tcp`
//!     runs from the host.
//! 11. `collect`: Event Log excerpts and the guest's results folder, copied to `vm/`.
//!
//! The watchdog: once PowerShell Direct has answered after the restore, a guest call that gets
//! no answer within its time limit, or calls that keep failing for 60 s in the poll and clock
//! loops, make the harness restore the checkpoint and fail the run with that reason. Before
//! that first answer, the boot deadline of step 4 applies instead and nothing is restored
//! again. Any other failure after that first answer (a quick error in the copy, the firewall
//! rule or the launch, a clock that stays off, a session that is not elevated) restores
//! nothing, since the next run restores anyway, but still runs step 11 before the run ends.
//!
//! A run whose selected tests include one that loads a driver has more steps, and ends as it
//! began, with the VM running from the checkpoint:
//!
//! - `archive`, after `check` and before `build`: the zipped WinDivert archive of
//!   `xtask.toml`'s `[windivert]` table exists on the host and has the pinned SHA-256. If not,
//!   the run stops here, before the VM is touched, and says what to download.
//! - `payload`, after `copy`: the archive is copied into the guest, checked there against the
//!   same pin and unpacked there. It is never unpacked on the host. `badwire-vmtests` gets the
//!   unpacked `x64` folder as `--windivert`. The guest also copies the two WinDivert files from
//!   that folder next to `badwire.exe`, where `badwire doctor` looks for them (not in a variant
//!   run, below).
//! - `doctor-before`, after `service`, and `doctor-after`, after `policy-after`:
//!   `badwire doctor --json` runs in the guest, what it printed is saved in the run folder as
//!   `doctor-before.json` and `doctor-after.json`, and each report must be clean as
//!   [`badwire_vmtests::doctor`] defines it. A report that is not clean, or that could not be
//!   taken, fails its step and so the run. For `doctor-before` that is the environment problem
//!   of section 12's step 3, and the run fails there: `policy-before` and `run` do not happen,
//!   so no test loads a driver, and the selected tests are reported as not run, T-DRV-1 with
//!   the report among its files. Step 11 and the final restore and start still follow. After
//!   a `doctor-after` that fails, the run goes on to step 11. Both reports are also part of
//!   the verdict of T-DRV-1, whose criterion asks for them. `badwire-vmtests` gets
//!   `badwire.exe` as `--badwire`, for the report T-DRV-1 takes while its handle is open.
//! - `policy-before`, just before `run`, and `policy-after`, after `run` and a settle wait:
//!   the read-only `spikes/driver-probe/policy-report.ps1` runs in the guest and its JSON is
//!   saved in the run folder. A failure is a warning and a skipped step, never a failed one.
//! - `final-restore` and `final-start`, after everything else, whatever happened once the
//!   first restore and start had succeeded: the checkpoint is restored again and the VM
//!   started, so no driver stays loaded in it. If that fails, the run fails and says that the
//!   VM may still hold the driver.
//!
//! A variant run (`--variant <name>`, with `--filter T-DRV-1` and no suite; section 12, Variant
//! runs) is a driver run of T-DRV-1 alone with another official WinDivert release, one of the
//! `[windivert.variants]` tables of `xtask.toml`. It differs from a driver run in this:
//!
//! - `archive` and `payload` take the variant's archive and its pin, and the guest copies
//!   nothing next to `badwire.exe`;
//! - `doctor-before` and `doctor-after` are recorded as skipped: `badwire doctor` checks the
//!   release badwire ships only, and would report any other as a failed check. The verdict of
//!   T-DRV-1 is then what `badwire-vmtests` reported, with no doctor report folded into it;
//! - `badwire-vmtests` gets `--variant` and no `--badwire`;
//! - `summary.json` names the variant under `variant` and carries a warning that the run is
//!   not a result of T-DRV-1's criterion;
//! - the harness reads the test's evidence, `vm/T-DRV-1/evidence.json`: the release the test
//!   verified must be the one the variant's name stands for ([`variant_release`]), or the
//!   test is an error whatever it reported ([`variant_verdict`]);
//! - every message of the test starts with `variant run of`, the ones the harness writes
//!   itself included, and in `junit.xml` the test case is named
//!   `T-DRV-1 (variant <name>)`, since that file holds no message for a test that passed.
//!
//! The policy reports, the time limits, the collection and the final restore and start are
//! those of every driver run.
//!
//! A run of T-DRV-2 alone (`--filter T-DRV-2`, with or without `--suite full`) runs in rounds,
//! one per official WinDivert release, each from its own restore and gated on the Windows
//! Driver Policy being in enforcement mode; its steps, files and verdict are in [`rounds`], and
//! `summary.json` lists the rounds under `t_drv_2`. In any other selection T-DRV-2 is an error
//! that says to run it alone, and nothing is loaded for it.
//!
//! The run passes when no step failed and every implemented test that was selected passed. It
//! fails too when `results.json` does not say that `badwire-vmtests` ran elevated, when it holds
//! a failed or errored entry that no verdict used, or when `badwire-vmtests` exited with 1 while
//! none of the results the verdicts used failed.
//!
//! `latest` is removed as soon as the run has its folder, before step 1, and made again by
//! [`finish`]; an interrupted run leaves none.

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use badwire_vmtests::catalog::{self, Entry, Parts, Selection, Suite};
use badwire_vmtests::checks::{self, CheckError};
use badwire_vmtests::doctor::{self, Moment};
use badwire_vmtests::report::{self, GuestReport, RESULTS_FILE, TestReport, TestResult};
use badwire_vmtests::{drv, drv2, smoke};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::{self, Config, VariantConfig, WindivertConfig};
use crate::powershell::{
    CallError, Recorder, RunError, Runner, Script, WindowsPowerShell, call, quote,
};
use crate::process::{self, Ended};
use crate::vm_actions::{
    self, ArchiveReport, Collected, FileText, FirewallReport, GUEST_BIN, GUEST_DOCTOR,
    GUEST_RESULTS, GUEST_UNPACKED, GUEST_WINDIVERT, Launch, Launched, Linked, PayloadReport,
    PingReport, PollReport, PrepareReport, RestoreReport, StartReport, Stopped,
};
use crate::vm_build::{self, Built};
use crate::vm_setup::{self, Status};

mod rounds;

pub(crate) use rounds::DriverPolicyRun;
#[cfg(test)]
pub(crate) use rounds::{RoundsVerdict, round_archives, rounds_verdict};

/// Version of `summary.json`. Raised when a key is removed, renamed or changes meaning.
pub(crate) const SUMMARY_SCHEMA_VERSION: u32 = 1;

/// How long the VM may give no answer before the watchdog restores it (section 12).
pub(crate) const WATCHDOG: Duration = Duration::from_secs(60);

/// How long PowerShell Direct may take to answer after the restore.
pub(crate) const BOOT_DEADLINE: Duration = Duration::from_secs(300);

/// The pause between two attempts that failed quickly.
pub(crate) const RETRY_PAUSE: Duration = Duration::from_secs(5);

/// How far the guest's clock may be from the host's, in milliseconds.
pub(crate) const CLOCK_TOLERANCE_MS: i64 = 2_000;

/// How long to wait for the guest's clock to be synchronised.
pub(crate) const CLOCK_DEADLINE: Duration = Duration::from_secs(120);

/// How often the running tests are polled; each poll is also the watchdog's heartbeat.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_secs(10);

/// How long the guest's echo server serves the host's part of T-SMOKE-1.
const SWITCH_ECHO_SECONDS: u64 = 30;

/// How long the echo server may take to announce its address.
const ANNOUNCE_DEADLINE: Duration = Duration::from_secs(30);

/// Time limit of one host probe run.
const HOST_PROBE_TIMEOUT: Duration = Duration::from_secs(60);

/// How far before the restore, or the guest's first clock reading, the Event Log excerpt starts.
const EVENT_MARGIN_MS: i64 = 5 * 60 * 1000;

/// The largest `results.json` read from the guest.
const RESULTS_LIMIT: u64 = 16 * 1024 * 1024;

/// The most bytes read from a guest file in one call.
const READ_LIMIT: u32 = 1024 * 1024;

/// How long the harness waits after a driver test before the second policy report: Code
/// Integrity can log its events a little after the load it judged.
pub(crate) const POLICY_SETTLE: Duration = Duration::from_secs(15);

/// How long one `badwire doctor --json` may run in the guest before it is stopped. Its own
/// checks are bounded below this: four bounded commands (`whoami.exe`, `sc.exe`, `CiTool.exe`
/// and the Event Log query, three minutes together at worst) and one handle on a driver that
/// already runs.
pub(crate) const DOCTOR_LIMIT: Duration = Duration::from_secs(240);

/// The two WinDivert files `badwire doctor` reads next to `badwire.exe`.
const WINDIVERT_FILES: [&str; 2] = ["WinDivert.dll", "WinDivert64.sys"];

/// Where the WinDivert 2.2.2-A archive is published, for the message of a missing archive.
const WINDIVERT_URL: &str =
    "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip";

/// Where every official WinDivert release is published, for the message of a variant's missing
/// archive: a variant's name says which archive, and the harness builds no URL from it.
const WINDIVERT_RELEASES_URL: &str = "https://github.com/basil00/WinDivert/releases";

/// The detail of the two doctor steps of a variant run, which are skipped.
const VARIANT_DOCTOR_SKIPPED: &str = "not run: this is a variant run, and badwire doctor checks \
     the WinDivert release badwire ships only";

/// The policy report the harness runs in the guest, relative to the repository root.
const POLICY_SCRIPT: [&str; 3] = ["spikes", "driver-probe", "policy-report.ps1"];

/// The most `badwire-vmtests` may run in each suite before it is stopped, whatever its tests'
/// own limits add up to ([`tests_timeout`]).
pub(crate) fn suite_timeout(suite: Option<Suite>) -> Duration {
    match suite {
        Some(Suite::Smoke) => Duration::from_secs(15 * 60),
        Some(Suite::Soak) => Duration::from_secs(3 * 3600),
        Some(Suite::Full) | None => Duration::from_secs(4 * 3600),
    }
}

/// What `badwire-vmtests` itself may take besides its tests: starting, reading whether it runs
/// elevated and inside the test VM, writing its results.
pub(crate) const VMTESTS_OVERHEAD: Duration = Duration::from_secs(60);

/// How long `badwire-vmtests` may run for `plan` before it is stopped: the time limits of the
/// selected, built tests (in the catalog) added up, plus [`VMTESTS_OVERHEAD`], and never more
/// than the suite's limit. So a test that hangs, such as a driver test inside `WinDivertOpen`,
/// is stopped after minutes, not after the hours of a suite. Limits that add up to more than a
/// `Duration` holds count as the longest one there is, which the suite's limit then caps.
/// T-DRV-2 counts only in a run of its own: in any other, `badwire-vmtests` answers it at once
/// with "not run" ([`Plan::t_drv_2_alone`]).
pub(crate) fn tests_timeout(plan: &Plan) -> Duration {
    let alone = plan.t_drv_2_alone();
    // Not `sum()`: that panics when the durations overflow.
    let tests = plan
        .selection
        .run
        .iter()
        .filter(|entry| alone || entry.id != drv2::ID)
        .fold(Duration::ZERO, |total, entry| total.saturating_add(entry.time_limit));
    suite_timeout(plan.suite).min(tests.saturating_add(VMTESTS_OVERHEAD))
}

/// What the host does besides PowerShell: time, the build, host processes and the `latest`
/// link. Tier 1 tests use a fake with a virtual clock.
pub(crate) trait Host {
    /// Monotonic time since an arbitrary start.
    fn now(&self) -> Duration;
    /// The wall clock, in milliseconds since the Unix epoch, UTC.
    fn utc_ms(&self) -> i64;
    /// Waits.
    fn sleep(&self, duration: Duration);
    /// Builds the VM binaries, writing the build's output to `log`.
    fn build(&self, log: &Path) -> Result<Built, String>;
    /// Runs `badwire-probe` on the host with `args`, its output going to the two files.
    fn probe(&self, program: &Path, args: &[String], stdout: &Path, stderr: &Path) -> ProbeRun;
    /// Points `root/latest` at `run`. Returns how: `junction` or `copy`.
    fn link_latest(&self, root: &Path, run: &Path) -> Result<&'static str, String>;
    /// Removes `root/latest`, never what it points at. Ok if there is none.
    fn remove_latest(&self, root: &Path) -> Result<(), String>;
}

/// The result of a probe run on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProbeRun {
    /// The exit code; `None` if it did not exit by itself.
    pub(crate) code: Option<i32>,
    /// Its standard output.
    pub(crate) stdout: String,
    /// Why it could not run, or the last line of its error output.
    pub(crate) error: Option<String>,
}

/// What a run selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plan {
    /// `--suite`.
    pub(crate) suite: Option<Suite>,
    /// `--filter`.
    pub(crate) filter: Option<String>,
    /// `--variant`: the name of the `[windivert.variants]` table whose archive the run loads
    /// in place of the one badwire ships. Only a run of T-DRV-1 alone has one
    /// ([`variant_problem`]).
    pub(crate) variant: Option<String>,
    /// The tests.
    pub(crate) selection: Selection,
}

/// Why `--variant` cannot be used with `suite` and `selection`, if it cannot: a variant run is
/// a run of T-DRV-1 alone, by `--filter T-DRV-1` and without a suite. Another selection would
/// run other tests against a release badwire does not ship, or put T-DRV-1's variant result
/// among a suite's. `badwire-vmtests` refuses the same selections.
pub(crate) fn variant_problem(suite: Option<Suite>, selection: &Selection) -> Option<String> {
    let ids = |entries: &[&Entry]| -> Vec<&'static str> {
        entries.iter().map(|entry| entry.id).collect()
    };
    let rule = format!(
        "--variant is for a run of {} alone (--filter {}, without --suite)",
        drv::ID,
        drv::ID
    );
    if let Some(suite) = suite {
        return Some(format!("{rule}; this run has --suite {}", suite.name()));
    }
    if ids(&selection.run) == [drv::ID] && selection.not_implemented.is_empty() {
        return None;
    }
    let mut selected = ids(&selection.run);
    selected.extend(ids(&selection.not_implemented));
    Some(format!("{rule}; this run selects {}", selected.join(", ")))
}

/// The `[windivert.variants]` table of `config` that `--variant name` asks for, or why there
/// is none. The name is taken as `xtask.toml` spells it.
pub(crate) fn variant_of<'a>(config: &'a Config, name: &str) -> Result<&'a VariantConfig, String> {
    let table = format!("[windivert.variants.\"{name}\"]");
    let add = format!(
        "add a {table} table with `archive`, the path of the zipped {name}.zip, and `sha256`, \
         its SHA-256"
    );
    let Some(windivert) = &config.windivert else {
        return Err(format!(
            "--variant {name}: xtask.toml has no [windivert] table, which names the archive \
             badwire ships and, under it, the variants"
        ));
    };
    if let Some(variant) = windivert.variant(name) {
        return Ok(variant);
    }
    if windivert.variants.is_empty() {
        return Err(format!("--variant {name}: xtask.toml names no variant: {add}"));
    }
    let names: Vec<&str> = windivert.variants.iter().map(|variant| variant.name.as_str()).collect();
    let mut problem = format!(
        "--variant {name}: xtask.toml has no {table} table; xtask.toml names these: {}",
        names.join(", ")
    );
    let shipped = windivert.archive.file_stem().and_then(|stem| stem.to_str());
    if shipped.is_some_and(|stem| stem.eq_ignore_ascii_case(name)) {
        let _ = write!(
            problem,
            "; {name} is the archive of [windivert], the release badwire ships: run {} with it \
             without --variant",
            drv::ID
        );
    }
    Err(problem)
}

/// The name `badwire-divert` gives the release whose archive the variant `name` is called
/// after: the first hyphen becomes a space, and ` x64` follows. `WinDivert-2.2.1-A` is
/// `WinDivert 2.2.1-A x64`. This is the one mapping between the two tables of names, the
/// `[windivert.variants]` tables of `xtask.toml` and `KNOWN_RELEASES` in `badwire-divert`; a
/// test holds that it maps the four variants of the repository onto the four known releases
/// that are not the default.
pub(crate) fn variant_release(name: &str) -> String {
    drv2::release_name(name)
}

/// What the harness reads from the evidence of T-DRV-1 after a variant run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VariantEvidence {
    /// `variant` is true: the test ran as a variant run.
    pub(crate) variant: bool,
    /// `verification.release`: the name of the release the two files verified as, if the
    /// verification named one.
    pub(crate) release: Option<String>,
}

/// Reads `text`, the evidence of T-DRV-1, as far as a variant run's verdict needs it.
pub(crate) fn variant_evidence(text: &str) -> Result<VariantEvidence, String> {
    let value: serde_json::Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|problem| format!("it is malformed: {problem}"))?;
    if !value.is_object() {
        return Err(String::from("it is not a JSON object"));
    }
    Ok(VariantEvidence {
        variant: value["variant"].as_bool() == Some(true),
        release: value["verification"]["release"].as_str().map(str::to_owned),
    })
}

/// The verdict of T-DRV-1 in a variant run with the variant `name`: `report`, what
/// `badwire-vmtests` reported, unless `evidence`, what the test's evidence file says, does not
/// show that the test verified the release `name` stands for. Then the test is an error that
/// names both, whatever it reported:
///
/// - the evidence does not say that the test ran as a variant run;
/// - the evidence names another release than [`variant_release`] gives for `name`: an
///   archive under another's name, or pins of another release, would otherwise be reported
///   under the name that was asked for;
/// - the test passed, but the evidence names no release or could not be read: nothing then
///   shows which release passed.
///
/// A test that did not pass and whose evidence names no release, or cannot be read, keeps its
/// result: it verified nothing, or died before it wrote what it found.
pub(crate) fn variant_verdict(
    name: &str,
    report: TestReport,
    evidence: Result<VariantEvidence, String>,
) -> TestReport {
    let expected = variant_release(name);
    let file = format!("vm/{}/{}", drv::ID, drv::EVIDENCE_FILE);
    let problem = match evidence {
        Ok(evidence) if !evidence.variant => format!(
            "{file} does not say that the test ran as a variant run (`variant` is not true), \
             so nothing shows that it verified {expected}, the release of the variant {name}"
        ),
        Ok(VariantEvidence { release: Some(release), .. }) if release == expected => {
            return report;
        }
        Ok(VariantEvidence { release: Some(release), .. }) => format!(
            "the test verified the files as {}, not as {expected}, the release of the variant \
             {name} that was asked for ({file})",
            scrub_short(&release, RELEASE_SHOWN)
        ),
        Ok(VariantEvidence { release: None, .. }) if report.result != TestResult::Passed => {
            return report;
        }
        Ok(VariantEvidence { release: None, .. }) => format!(
            "the test reports passed, but {file} names no verified release, so nothing shows \
             that it verified {expected}, the release of the variant {name}"
        ),
        Err(_) if report.result != TestResult::Passed => return report,
        Err(why) => format!(
            "the test reports passed, but {file} could not be read ({why}), so nothing shows \
             that it verified {expected}, the release of the variant {name}"
        ),
    };
    let said = report.message.as_deref().unwrap_or("no message");
    TestReport {
        result: TestResult::Error,
        message: Some(format!(
            "{}{name}: {problem}; badwire-vmtests reported {}: {said}",
            drv::VARIANT_PREFIX,
            report.result.name()
        )),
        ..report
    }
}

/// Starts the message of `report`, a test of a variant run with the variant `name`, with
/// `variant run of`, unless it starts so already: what `badwire-vmtests --variant` wrote
/// does, with the name of the release it verified, and what the harness writes itself (a test
/// that did not run, results that are missing) gets the variant's name.
pub(crate) fn mark_variant(name: &str, report: &mut TestReport) {
    let message = report.message.take().unwrap_or_default();
    report.message = Some(if message.starts_with(drv::VARIANT_PREFIX) {
        message
    } else if message.is_empty() {
        format!("{}{name}", drv::VARIANT_PREFIX)
    } else {
        format!("{}{name}: {message}", drv::VARIANT_PREFIX)
    });
}

/// How much of the release name from the guest's evidence a message shows. The longest name
/// `badwire-divert` knows has 21 characters; the evidence file may hold up to
/// [`RESULTS_LIMIT`] bytes, and the message goes whole into `summary.json` and `junit.xml`.
const RELEASE_SHOWN: usize = 80;

/// [`scrub`] of `text`, cut to `limit` characters when it has more: the last three are then
/// `...`.
fn scrub_short(text: &str, limit: usize) -> String {
    let clean = scrub(text);
    if clean.chars().count() > limit {
        format!("{}...", clean.chars().take(limit.saturating_sub(3)).collect::<String>())
    } else {
        clean
    }
}

/// The warning every variant run carries in `summary.json` and on the screen.
pub(crate) fn variant_warning(name: &str) -> String {
    format!(
        "variant run with {name}: not the WinDivert release badwire ships; this is not a result \
         of {}'s criterion",
        drv::ID
    )
}

impl Plan {
    /// True if a selected test has a part the host runs across the internal switch.
    fn has_host_part(&self) -> bool {
        self.selection.run.iter().any(|entry| entry.parts == Parts::GuestAndHost)
    }

    /// True if a test that will run loads a driver: the run then needs the WinDivert archive,
    /// reports the guest's driver policy around the tests and restores the checkpoint again at
    /// its end.
    pub(crate) fn loads_driver(&self) -> bool {
        self.selection.run.iter().any(|entry| entry.loads_driver)
    }

    /// True if the run is a run of T-DRV-2 alone, with or without a suite and without a
    /// variant: the only run in which T-DRV-2 runs, in its rounds ([`rounds`]).
    pub(crate) fn t_drv_2_alone(&self) -> bool {
        self.variant.is_none()
            && self.selection.not_implemented.is_empty()
            && matches!(self.selection.run.as_slice(), [entry] if entry.id == drv2::ID)
    }
}

/// How the run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RunResult {
    /// Every selected test that is built passed.
    Passed,
    /// A test failed, or the run stopped.
    Failed,
}

/// How a step ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StepResult {
    /// Done.
    Ok,
    /// Failed; the detail says why.
    Failed,
    /// Not done; the detail says why.
    Skipped,
}

/// One step of the run.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct Step {
    /// Its name, such as `restore`.
    pub(crate) name: &'static str,
    /// How it ended.
    pub(crate) result: StepResult,
    /// How long it took, in seconds.
    pub(crate) duration_s: f64,
    /// What it found or why it failed.
    pub(crate) detail: String,
    /// In a run of T-DRV-2, the archive name of the release whose round the step belongs to,
    /// such as `WinDivert-2.2.1-A`. Absent from `summary.json` for every other step.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) variant: Option<String>,
}

/// The VM a run used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct VmSummary {
    /// `vm.name` from `xtask.toml`.
    pub(crate) name: String,
    /// `vm.checkpoint`.
    pub(crate) checkpoint: String,
}

/// `summary.json`. Its keys are listed in AGENTS.md and section 12.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct Summary {
    /// [`SUMMARY_SCHEMA_VERSION`].
    pub(crate) schema_version: u32,
    /// `smoke`, `full` or `soak`; `null` when only a filter was given.
    pub(crate) suite: Option<String>,
    /// The filter, or `null`.
    pub(crate) filter: Option<String>,
    /// The name of the variant, for a variant run (`--variant`); otherwise `null`. A run with
    /// a variant is not a result of T-DRV-1's criterion: it loaded a WinDivert release that
    /// badwire does not ship.
    pub(crate) variant: Option<String>,
    /// Start of the run, RFC 3339 UTC, from the host's clock.
    pub(crate) started_at: String,
    /// End of the run, likewise.
    pub(crate) ended_at: String,
    /// Length of the run in seconds.
    pub(crate) duration_s: f64,
    /// `passed` or `failed`.
    pub(crate) result: RunResult,
    /// Why the run failed apart from its tests' own results: it stopped before they could
    /// finish, or the results `badwire-vmtests` wrote cannot be taken as they are (not shown to
    /// be elevated, a failure no verdict used, an exit code that contradicts them). Otherwise
    /// `null`.
    pub(crate) reason: Option<String>,
    /// The guest's Windows build, once PowerShell Direct answered; otherwise `null`.
    pub(crate) windows_build: Option<String>,
    /// The VM and checkpoint.
    pub(crate) vm: VmSummary,
    /// The warnings of the setup checks and then of the run's steps (doctor's Code Integrity
    /// warnings, a policy report that was not collected, processes that outlived a stop),
    /// after the `latest is STALE` message when `latest` could not be removed as the run
    /// opened, and after the [`variant_warning`] of a variant run. [`finish`] replaces the
    /// `latest is STALE` message with [`STALE_REPLACED`] when it then makes `latest` show this
    /// run.
    pub(crate) warnings: Vec<String>,
    /// The steps, in order.
    pub(crate) steps: Vec<Step>,
    /// Every selected test, in catalog order.
    pub(crate) tests: Vec<TestReport>,
    /// In a run of T-DRV-2 alone, its verdict and what each of its rounds found
    /// ([`DriverPolicyRun`]); `null` in every other run.
    pub(crate) t_drv_2: Option<DriverPolicyRun>,
    /// The run's own files, relative to the run folder.
    pub(crate) artefacts: Vec<String>,
    /// `badwire-vmtests` was started in the guest, so what the collection copied from the
    /// guest's results folder is this run's. Not part of `summary.json`.
    #[serde(skip)]
    pub(crate) tests_started: bool,
}

/// How a `latest is STALE` warning starts.
const STALE_PREFIX: &str = "latest is STALE: ";

/// What replaces the open-time `latest is STALE` warning once the run made `latest` show itself.
pub(crate) const STALE_REPLACED: &str = "latest could not be removed when the run opened (see \
     harness.log); it was replaced when the run finished and shows this run";

/// The name of the extra test case in `junit.xml` that carries a failure outside the verdicts.
pub(crate) const HARNESS_CASE: &str = "harness";

impl Summary {
    /// True if the run passed.
    pub(crate) fn passed(&self) -> bool {
        self.result == RunResult::Passed
    }
}

/// Why the run stopped early.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Halt {
    /// Before the restore; nothing was changed.
    Refused(String),
    /// After the restore, with the VM answering.
    Failed(String),
    /// The VM gave no answer for [`WATCHDOG`] or longer.
    Unresponsive(String),
}

impl Halt {
    /// Why the run stopped.
    fn into_reason(self) -> String {
        match self {
            Self::Refused(reason) | Self::Failed(reason) | Self::Unresponsive(reason) => reason,
        }
    }
}

/// Why a guest call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum GuestError {
    /// No answer within the call's time limit.
    NoAnswer(String),
    /// An answer that was an error.
    Failed(String),
}

/// The host's part of a test.
#[derive(Debug, Clone, PartialEq)]
struct Part {
    result: TestResult,
    message: String,
    artefacts: Vec<String>,
    duration_s: f64,
}

/// One run in progress.
struct Run<'a> {
    runner: &'a dyn Runner,
    host: &'a dyn Host,
    config: &'a Config,
    dir: &'a Path,
    echo: bool,
    steps: Vec<Step>,
    warnings: Vec<String>,
    windows_build: Option<String>,
    vm_id: String,
    /// The ID of the checkpoint the setup check judged; the only one a restore accepts.
    checkpoint_id: String,
    last_answer: Duration,
    /// PowerShell Direct has answered since the restore: from then on a failure still collects
    /// what the guest holds.
    answered: bool,
    /// The reason of a failure after the guest answered, kept when the collection that followed
    /// it got no answer and the watchdog's reason is added.
    earlier: Option<String>,
    events_since_ms: i64,
    tests_started: bool,
    vmtests_exit: Option<Option<i32>>,
    switch: Option<Part>,
    /// What each `badwire doctor` run of this harness gave, for the verdict of T-DRV-1.
    doctor: Vec<(Moment, Part)>,
    host_probe: Option<PathBuf>,
    /// The WinDivert archive on the host, once the `archive` step found it with the pinned
    /// hash, and that hash.
    archive: Option<(PathBuf, String)>,
    /// The guest folder with the unpacked x64 WinDivert files, once the `payload` step put
    /// them there.
    windivert_dir: Option<String>,
    /// The first restore and start succeeded, so the VM ran this run's guest steps: a run with
    /// a driver test owes it a final restore.
    restored: bool,
    /// In a run of T-DRV-2, the archive name of the release whose round runs now; its steps
    /// carry it as `variant`.
    round: Option<String>,
    /// Where the files of the round that runs now go, relative to the run folder:
    /// `T-DRV-2/<archive name>`. Empty outside a round: the run folder itself.
    place: PathBuf,
    /// What each round of T-DRV-2 found, in order.
    rounds: Vec<rounds::RoundReport>,
    /// Why the results of a round cannot be taken as they are, each after the round's name:
    /// they fail the run, as [`Run::result_problems`] does for any other run.
    round_problems: Vec<String>,
}

/// Runs `plan` against the VM of `config`, writing into the run folder `dir`. `stale` is what
/// [`open_run`] said of a `latest` it could not remove; the run logs it and lists it under
/// `warnings`.
pub(crate) fn run(
    runner: &dyn Runner,
    host: &dyn Host,
    config: &Config,
    plan: &Plan,
    dir: &Path,
    echo: bool,
    stale: Option<&str>,
) -> Summary {
    let started_ms = host.utc_ms();
    let started = host.now();
    let mut run = Run {
        runner,
        host,
        config,
        dir,
        echo,
        steps: Vec::new(),
        warnings: Vec::new(),
        windows_build: None,
        vm_id: String::new(),
        checkpoint_id: String::new(),
        last_answer: started,
        answered: false,
        earlier: None,
        events_since_ms: started_ms,
        tests_started: false,
        vmtests_exit: None,
        switch: None,
        doctor: Vec::new(),
        host_probe: None,
        archive: None,
        windivert_dir: None,
        restored: false,
        round: None,
        place: PathBuf::new(),
        rounds: Vec::new(),
        round_problems: Vec::new(),
    };
    if let Some(stale) = stale {
        run.say(stale);
        run.warnings.push(stale.to_owned());
    }
    if let Some(name) = &plan.variant {
        // Said first and kept whatever happens: nobody may read this run as T-DRV-1's result.
        let warning = variant_warning(name);
        run.say(&warning);
        run.warnings.push(warning);
    }
    let halt = run.execute(plan).err();
    let reason = match halt {
        None => None,
        Some(Halt::Refused(reason)) => Some(format!("{reason}; nothing was changed")),
        Some(Halt::Failed(reason)) => Some(reason),
        Some(Halt::Unresponsive(reason)) => {
            let watchdog = run.watchdog(&reason, plan.loads_driver() && run.restored);
            Some(match run.earlier.take() {
                Some(first) => format!("{first}; then {watchdog}"),
                None => watchdog,
            })
        }
    };
    // A run that could have loaded a driver ends as it began: from the checkpoint, running.
    let final_restore =
        if plan.loads_driver() && run.restored { run.final_restore() } else { None };
    let guest = if run.tests_started { Some(run.guest_results()) } else { None };
    // A run of T-DRV-2 takes its one test's verdict from its rounds.
    let (tests, t_drv_2) = if plan.t_drv_2_alone() {
        let (test, rounds) = run.rounds_result(reason.as_deref());
        (vec![test], Some(rounds))
    } else {
        (run.tests(plan, guest.as_ref(), reason.as_deref()), None)
    };
    let mut reasons: Vec<String> = reason.into_iter().collect();
    if let Some(Ok(results)) = &guest {
        reasons.extend(run.result_problems(plan, results));
    }
    reasons.append(&mut run.round_problems);
    reasons.extend(final_restore);
    let reason = if reasons.is_empty() { None } else { Some(reasons.join("; ")) };
    let failed = reason.is_some()
        || run.steps.iter().any(|step| step.result == StepResult::Failed)
        || tests.iter().any(|test| test.result.is_failure());
    Summary {
        schema_version: SUMMARY_SCHEMA_VERSION,
        suite: plan.suite.map(|suite| suite.name().to_owned()),
        filter: plan.filter.clone(),
        variant: plan.variant.clone(),
        started_at: rfc3339(started_ms),
        ended_at: rfc3339(host.utc_ms()),
        duration_s: host.now().saturating_sub(started).as_secs_f64(),
        result: if failed { RunResult::Failed } else { RunResult::Passed },
        reason,
        windows_build: run.windows_build,
        vm: VmSummary { name: config.vm.name.clone(), checkpoint: config.vm.checkpoint.clone() },
        warnings: run.warnings,
        steps: run.steps,
        tests,
        t_drv_2,
        artefacts: Vec::new(),
        tests_started: run.tests_started,
    }
}

impl Run<'_> {
    /// Writes a line to `harness.log`, and to stderr when the run is interactive.
    fn say(&self, line: &str) {
        // Text from the guest may hold control characters; never pass them to a terminal.
        let line = scrub(line);
        let elapsed = self.host.now().as_secs_f64();
        if let Ok(mut file) =
            fs::OpenOptions::new().create(true).append(true).open(self.dir.join("harness.log"))
        {
            let _ = writeln!(file, "[{elapsed:9.1} s] {line}");
        }
        if self.echo {
            eprintln!("vm-test: {line}");
        }
    }

    /// Records a step that began at `since`.
    fn step(&mut self, name: &'static str, since: Duration, result: StepResult, detail: String) {
        let label = match result {
            StepResult::Ok => "ok",
            StepResult::Failed => "failed",
            StepResult::Skipped => "skipped",
        };
        match &self.round {
            Some(round) => self.say(&format!("{name} ({round}): {label}: {detail}")),
            None => self.say(&format!("{name}: {label}: {detail}")),
        }
        let duration_s = self.host.now().saturating_sub(since).as_secs_f64();
        let variant = self.round.clone();
        self.steps.push(Step { name, result, duration_s, detail, variant });
    }

    /// Records step `name` as failed with `reason` and returns `halt` built from it.
    fn fail(
        &mut self,
        name: &'static str,
        since: Duration,
        reason: String,
        halt: fn(String) -> Halt,
    ) -> Halt {
        self.step(name, since, StepResult::Failed, reason.clone());
        halt(reason)
    }

    /// Records step `name` as failed with `reason` and returns the reason.
    fn fail_step(&mut self, name: &'static str, since: Duration, reason: String) -> String {
        self.step(name, since, StepResult::Failed, reason.clone());
        reason
    }

    /// Runs a guest script. A good answer resets the watchdog.
    fn guest<T: DeserializeOwned>(&mut self, what: &str, script: &Script) -> Result<T, GuestError> {
        match call::<T>(self.runner, script) {
            Ok(value) => {
                self.last_answer = self.host.now();
                self.answered = true;
                Ok(value)
            }
            Err(CallError::Run(RunError::TimedOut { after })) => Err(GuestError::NoAnswer(
                format!("{what} gave no answer within {} s", after.as_secs()),
            )),
            Err(error) => Err(GuestError::Failed(format!("{what} failed: {error}"))),
        }
    }

    /// Turns a guest error in step `name` into a halt: no answer starts the watchdog.
    fn halt_on(&mut self, name: &'static str, since: Duration, error: GuestError) -> Halt {
        match error {
            GuestError::NoAnswer(reason) => self.fail(name, since, reason, Halt::Unresponsive),
            GuestError::Failed(reason) => self.fail(name, since, reason, Halt::Failed),
        }
    }

    /// The watchdog: restores the checkpoint after the VM stopped answering, and returns the
    /// run's reason. `restored_again` says that a final restore and start follow, so a VM this
    /// restore leaves saved or off needs no start by hand.
    fn watchdog(&mut self, reason: &str, restored_again: bool) -> String {
        let since = self.host.now();
        let checkpoint = quote(&self.config.vm.checkpoint);
        let script =
            vm_actions::restore(&self.vm_id, &self.config.vm.checkpoint, &self.checkpoint_id);
        match call::<RestoreReport>(self.runner, &script) {
            Ok(report) => {
                let detail = format!(
                    "restored {checkpoint} after the VM stopped answering; the VM is {}",
                    report.state
                );
                self.step("watchdog", since, StepResult::Ok, detail);
                let next = if report.state == "Running" || restored_again {
                    String::new()
                } else {
                    format!(
                        " and the VM left {}: start it (Start-VM) before the next run",
                        report.state
                    )
                };
                format!(
                    "the VM stopped answering ({reason}); the checkpoint {checkpoint} was \
                     restored{next}"
                )
            }
            Err(error) => {
                self.step(
                    "watchdog",
                    since,
                    StepResult::Failed,
                    format!("restore failed: {error}"),
                );
                format!(
                    "the VM stopped answering ({reason}), and restoring the checkpoint \
                     {checkpoint} failed too: {error}"
                )
            }
        }
    }

    fn execute(&mut self, plan: &Plan) -> Result<(), Halt> {
        let (vm_id, checkpoint_id) = self.preflight()?;
        self.vm_id = vm_id;
        self.checkpoint_id = checkpoint_id;
        if plan.t_drv_2_alone() {
            return self.execute_rounds(plan);
        }
        if plan.loads_driver() {
            self.check_archive(plan)?;
        }
        let built = self.build()?;
        self.restore_and_start()?;
        self.restored = true;
        let first = match self.in_guest(plan, &built) {
            Ok(()) => None,
            // The watchdog restores a VM that stopped answering; there is nothing to collect.
            Err(Halt::Unresponsive(reason)) => return Err(Halt::Unresponsive(reason)),
            // A guest that never answered holds nothing of this run.
            Err(halt) if !self.answered => return Err(halt),
            Err(halt) => Some(halt),
        };
        // Whatever failed after PowerShell Direct first answered, the evidence is collected,
        // once; a quick error restores nothing, since the next run restores anyway.
        match (self.collect(), first) {
            // A VM that stopped answering outranks an earlier failure: the watchdog must restore
            // it. The earlier reason stays first.
            (Err(Halt::Unresponsive(reason)), first) => {
                self.earlier = first.map(Halt::into_reason);
                Err(Halt::Unresponsive(reason))
            }
            (_, Some(first)) => Err(first),
            (collected, None) => collected,
        }
    }

    /// Everything from the wait for PowerShell Direct to the host's part of the tests.
    fn in_guest(&mut self, plan: &Plan, built: &Built) -> Result<(), Halt> {
        let ping = self.wait_for_guest()?;
        self.wait_for_clock(&ping)?;
        self.copy_in(built)?;
        if plan.loads_driver() {
            self.copy_payload(plan)?;
        }
        if plan.has_host_part() {
            self.add_firewall_rule()?;
        } else {
            let now = self.host.now();
            self.step(
                "firewall",
                now,
                StepResult::Skipped,
                String::from("no selected test needs it"),
            );
        }
        let now = self.host.now();
        let doctor = if plan.variant.is_some() {
            "badwire doctor --json is not run in a variant run (the doctor steps)"
        } else {
            "badwire doctor --json runs in the doctor steps of a run with a driver test"
        };
        self.step(
            "service",
            now,
            StepResult::Skipped,
            format!(
                "the service half of section 12's step 3 (install badwired) waits for the \
                 service, which is not built yet; {doctor}"
            ),
        );
        if plan.loads_driver() {
            if plan.variant.is_some() {
                self.skip_doctor("doctor-before");
            } else {
                // A first report that is not clean, or that could not be taken, ends here: the
                // caller still collects, and the run still restores and starts the VM at its
                // end.
                self.doctor_report("doctor-before", Moment::Before)?;
            }
            // Evidence only: a report that was not collected is a warning.
            let _ = self.policy_report("policy-before", Duration::ZERO);
        }
        let ran = self.run_tests(plan);
        // The second reports come whatever the tests did, unless the VM stopped answering:
        // then the watchdog restores it, and nothing can be read from it.
        if plan.loads_driver() && !matches!(ran, Err(Halt::Unresponsive(_))) {
            let _ = self.policy_report("policy-after", POLICY_SETTLE);
            if plan.variant.is_some() {
                self.skip_doctor("doctor-after");
            } else if let Err(halt) = self.doctor_report("doctor-after", Moment::After) {
                // Only a VM that stopped answering ends here. It outranks what the tests did,
                // whose reason stays first.
                if let Err(first) = ran {
                    self.earlier = Some(first.into_reason());
                }
                return Err(halt);
            }
        }
        ran?;
        if plan.has_host_part() { self.switch_part() } else { Ok(()) }
    }

    /// The `archive` step: the zipped WinDivert archive of `xtask.toml` is on the host and has
    /// the pinned SHA-256. Nothing has touched the VM yet, and the archive is only hashed,
    /// never opened. In a variant run the archive and the pin are the variant's.
    fn check_archive(&mut self, plan: &Plan) -> Result<(), Halt> {
        let since = self.host.now();
        // The archive, its pin, the key of xtask.toml that holds the pin, and where the
        // archive is published.
        let (archive, sha256, key, source) = if let Some(name) = &plan.variant {
            match variant_of(self.config, name) {
                Ok(variant) => (
                    variant.archive.clone(),
                    variant.sha256.clone(),
                    format!("windivert.variants.\"{name}\".sha256"),
                    format!(
                        "the official release archive of that name, from {WINDIVERT_RELEASES_URL}"
                    ),
                ),
                Err(reason) => return Err(self.fail("archive", since, reason, Halt::Refused)),
            }
        } else {
            let Some(WindivertConfig { archive, sha256, .. }) = self.config.windivert.clone()
            else {
                let reason = format!(
                    "a selected test loads a driver, and xtask.toml has no [windivert] table: \
                     add one with `archive`, the path of the zipped WinDivert archive \
                     ({WINDIVERT_URL}), and `sha256`, its SHA-256"
                );
                return Err(self.fail("archive", since, reason, Halt::Refused));
            };
            (
                archive,
                sha256,
                String::from("windivert.sha256"),
                format!("WinDivert 2.2.2-A is at {WINDIVERT_URL}"),
            )
        };
        match self.hash_archive(archive, &sha256, &key, &source) {
            Ok((path, detail)) => {
                self.step("archive", since, StepResult::Ok, detail);
                self.archive = Some((path, sha256));
                Ok(())
            }
            Err(reason) => Err(self.fail("archive", since, reason, Halt::Refused)),
        }
    }

    /// Hashes the zipped WinDivert archive at `archive` on the host, never opening it, and
    /// checks it against `sha256`, the pin that `key` of `xtask.toml` holds; `source` says where
    /// the archive is published. Returns the archive's path, relative paths taken under the
    /// repository root, and what was found; or why the run is refused, with what to download.
    fn hash_archive(
        &self,
        archive: PathBuf,
        sha256: &str,
        key: &str,
        source: &str,
    ) -> Result<(PathBuf, String), String> {
        let path =
            if archive.is_absolute() { archive } else { vm_build::workspace_root().join(archive) };
        let shown = path.display().to_string();
        let name = path.file_name().map(|name| name.to_string_lossy().into_owned());
        let name = name.unwrap_or_else(|| shown.clone());
        let how = format!(
            "download {name} ({source}), put it at {shown} without unpacking it, since the \
             harness unpacks it only inside the VM, and run again; its SHA-256 must be \
             {sha256}, the value of {key} in xtask.toml"
        );
        let report: ArchiveReport =
            call(self.runner, &vm_actions::archive(&path)).map_err(|error| {
                format!("the WinDivert archive at {shown} could not be read: {error}")
            })?;
        if !report.exists {
            return Err(format!("the WinDivert archive is missing: {how}"));
        }
        if !report.sha256.eq_ignore_ascii_case(sha256) {
            return Err(format!(
                "the WinDivert archive at {shown} ({} bytes) has the SHA-256 {}, not the pinned \
                 one: {how}",
                report.length,
                report.sha256.to_ascii_lowercase()
            ));
        }
        let detail = format!(
            "{shown}: {} bytes, SHA-256 {sha256} as {key} pins it; still zipped",
            report.length
        );
        Ok((path, detail))
    }

    /// The `payload` step: the archive into the guest, checked there against the pin and
    /// unpacked there. Sets the folder `badwire-vmtests` gets as `--windivert`. In a variant
    /// run nothing is copied next to `badwire.exe`: no doctor runs, and the files are not
    /// those of the release badwire ships.
    fn copy_payload(&mut self, plan: &Plan) -> Result<(), Halt> {
        let since = self.host.now();
        let Some((archive, pin)) = self.archive.clone() else {
            let reason = String::from("the archive step did not run before the payload step");
            return Err(self.fail("payload", since, reason, Halt::Failed));
        };
        self.payload_from(since, &archive, &pin, plan.variant.is_none())
    }

    /// The `payload` step for the archive `archive`, pinned to `pin`, that began at `since`.
    /// With `place`, the guest also copies the two files next to `badwire.exe`.
    fn payload_from(
        &mut self,
        since: Duration,
        archive: &Path,
        pin: &str,
        place: bool,
    ) -> Result<(), Halt> {
        let script =
            vm_actions::payload(&self.vm_id, &self.config.vm.credential, archive, pin, place);
        let report: PayloadReport = match self.guest("copying the WinDivert archive", &script) {
            Ok(report) => report,
            Err(error) => return Err(self.halt_on("payload", since, error)),
        };
        let folder = match payload_folder(&report, pin, place) {
            Ok(folder) => folder,
            Err(reason) => return Err(self.fail("payload", since, reason, Halt::Failed)),
        };
        let placed = if place {
            format!(", and the VM copied both to {GUEST_BIN}, next to badwire.exe")
        } else if self.round.is_some() {
            String::from(
                "; nothing was copied next to badwire.exe, since a round of T-DRV-2 runs no doctor",
            )
        } else {
            String::from("; nothing was copied next to badwire.exe, since this is a variant run")
        };
        let detail = format!(
            "the archive was copied to {GUEST_WINDIVERT} (SHA-256 equal to the pin on both \
             sides) and unpacked in the VM; WinDivert.dll and WinDivert64.sys are in \
             {folder}{placed}"
        );
        self.step("payload", since, StepResult::Ok, detail);
        self.windivert_dir = Some(folder);
        Ok(())
    }

    /// The `doctor-before` and `doctor-after` steps of a variant run: recorded, and skipped.
    /// `badwire doctor` verifies the files next to `badwire.exe` against the pins of the
    /// release badwire ships, so it has nothing to say of another release but that it is not
    /// that one. Nothing is kept for the verdict of T-DRV-1 ([`Run::test`]).
    fn skip_doctor(&mut self, name: &'static str) {
        let now = self.host.now();
        self.step(name, now, StepResult::Skipped, VARIANT_DOCTOR_SKIPPED.to_owned());
    }

    /// The `doctor-before` and `doctor-after` steps: `badwire doctor --json` runs in the guest,
    /// what it printed is saved in the run folder, and the report must be clean for `moment`
    /// ([`doctor::judge`]). The report is judged from its document, never from the exit code.
    ///
    /// A report that is not clean or could not be taken fails the step, and what happened is
    /// kept for the verdict of T-DRV-1. Before the tests that is an environment problem, and
    /// it ends the run's work in the guest there (section 12, step 3): no test starts, so
    /// nothing loads a driver in a VM that doctor did not show to be clean. After the tests the
    /// run goes on, to collect what they left. A VM that stopped answering ends the run at
    /// either moment.
    fn doctor_report(&mut self, name: &'static str, moment: Moment) -> Result<(), Halt> {
        let since = self.host.now();
        let part = self.doctor_part(name, moment, since)?;
        let duration_s = self.host.now().saturating_sub(since).as_secs_f64();
        // The step is recorded as failed already; the halt only carries its reason.
        let halt = (moment == Moment::Before && part.result != TestResult::Passed)
            .then(|| Halt::Failed(part.message.clone()));
        self.doctor.push((moment, Part { duration_s, ..part }));
        halt.map_or(Ok(()), Err)
    }

    /// Runs doctor, records the step `name` and returns its part of the verdict of T-DRV-1.
    fn doctor_part(
        &mut self,
        name: &'static str,
        moment: Moment,
        since: Duration,
    ) -> Result<Part, Halt> {
        let part = |result: TestResult, message: String, artefacts: Vec<String>| Part {
            result,
            message,
            artefacts,
            duration_s: 0.0,
        };
        let launch = Launch {
            program: format!("{GUEST_BIN}\\badwire.exe"),
            arguments: vec![String::from("doctor"), String::from("--json")],
            stdout: format!("{GUEST_DOCTOR}\\{}", moment.file()),
            stderr: format!("{GUEST_DOCTOR}\\{name}.stderr.txt"),
            exit: format!("{GUEST_DOCTOR}\\{name}.exit.txt"),
            folder: GUEST_DOCTOR.to_owned(),
        };
        let stderr = format!("its stderr is collected as vm/doctor/{name}.stderr.txt");
        self.say(&format!("running badwire doctor --json in the VM ({name})"));
        let code = match self.launch_and_wait(name, since, &launch, DOCTOR_LIMIT) {
            Ok(code) => code,
            Err(Halt::Unresponsive(reason)) => return Err(Halt::Unresponsive(reason)),
            // The step is recorded as failed already.
            Err(halt) => {
                let reason = halt.into_reason();
                return Ok(part(TestResult::Error, format!("{name}: {reason}"), Vec::new()));
            }
        };
        let exited = code.map_or_else(
            || String::from("ended without an exit code"),
            |code| format!("exited with {code}"),
        );
        let failed = |run: &mut Self, result: TestResult, detail: String, files: Vec<String>| {
            run.step(name, since, StepResult::Failed, detail.clone());
            part(result, format!("{name}: {detail}"), files)
        };
        let script =
            vm_actions::read(&self.vm_id, &self.config.vm.credential, &launch.stdout, READ_LIMIT);
        let text = match self.guest::<FileText>("reading the doctor report", &script) {
            Ok(FileText { exists: true, text: Some(text) }) => text,
            Ok(_) => {
                let detail = format!("badwire doctor (it {exited}) wrote no report; {stderr}");
                return Ok(failed(self, TestResult::Error, detail, Vec::new()));
            }
            Err(GuestError::NoAnswer(reason)) => {
                return Err(self.fail(name, since, reason, Halt::Unresponsive));
            }
            Err(GuestError::Failed(reason)) => {
                return Ok(failed(self, TestResult::Error, reason, Vec::new()));
            }
        };
        // What it printed is kept as it came. Text that is not a JSON object gets another name,
        // so that a `.json` file in the run folder is always one.
        let is_document =
            serde_json::from_str::<serde_json::Value>(&text).is_ok_and(|value| value.is_object());
        let file = if is_document { moment.file().to_owned() } else { format!("{name}.txt") };
        if let Err(error) = fs::write(self.dir.join(&file), &text) {
            let detail = format!("{file} could not be written: {error}");
            return Ok(failed(self, TestResult::Error, detail, Vec::new()));
        }
        Ok(match doctor::judge(&text, moment) {
            Ok(clean) => {
                self.warnings.extend(clean.warnings);
                let detail = format!("saved as {file}; badwire doctor {exited}; {}", clean.summary);
                self.step(name, since, StepResult::Ok, detail);
                part(TestResult::Passed, clean.summary, vec![file])
            }
            Err(not_clean) => {
                let detail = format!(
                    "badwire doctor is not clean (saved as {file}; it {exited}): {}; {stderr}",
                    scrub(&not_clean.to_string())
                );
                failed(self, TestResult::Failed, detail, vec![file])
            }
        })
    }

    /// The `policy-before` and `policy-after` steps: the read-only policy report runs in the
    /// guest, after waiting `settle`, and its JSON is saved in the run folder as `<name>.json`,
    /// or in a round of T-DRV-2 in the round's folder. Evidence only: whatever goes wrong is a
    /// warning and a skipped step, and the run goes on. Returns the report, or why there is
    /// none, for a round of T-DRV-2, which reads the policy's mode from it.
    fn policy_report(
        &mut self,
        name: &'static str,
        settle: Duration,
    ) -> Result<serde_json::Value, String> {
        let since = self.host.now();
        if !settle.is_zero() {
            self.host.sleep(settle);
        }
        let script_path =
            POLICY_SCRIPT.iter().fold(vm_build::workspace_root(), |path, part| path.join(part));
        let script = vm_actions::policy(&self.vm_id, &self.config.vm.credential, &script_path);
        let outcome = match self.guest::<String>("the policy report", &script) {
            Ok(text) => self.save_policy_report(name, &text),
            Err(GuestError::NoAnswer(reason) | GuestError::Failed(reason)) => Err(reason),
        };
        match outcome {
            Ok((detail, report)) => {
                self.step(name, since, StepResult::Ok, detail);
                Ok(report)
            }
            Err(problem) => {
                // In a round of T-DRV-2 the report is the gate and the check of the result, not
                // evidence only.
                let warning = match (self.round.as_deref(), name) {
                    (Some(round), "policy-before") => format!(
                        "{name} ({round}): the policy report was not collected ({problem}); \
                         without it the round cannot pass its gate, so the round stopped there: \
                         nothing was copied, loaded or opened"
                    ),
                    (Some(round), _) => format!(
                        "{name} ({round}): the policy report was not collected ({problem}); \
                         without it the round's load or block does not count"
                    ),
                    (None, _) => format!(
                        "{name}: the policy report was not collected ({problem}); it is \
                         evidence only, so the run went on"
                    ),
                };
                self.warnings.push(warning.clone());
                self.step(name, since, StepResult::Skipped, warning);
                Err(problem)
            }
        }
    }

    /// Saves the policy report's text and returns the step's detail and the report. Text that
    /// is not a JSON object is kept too, as `<file>.txt`, and is an error.
    fn save_policy_report(
        &self,
        file: &str,
        text: &str,
    ) -> Result<(String, serde_json::Value), String> {
        let text = text.trim_start_matches('\u{feff}').trim();
        let save = |name: &str| {
            fs::write(self.dir.join(&self.place).join(name), text)
                .map_err(|error| format!("{} could not be written: {error}", self.shown(name)))
        };
        let report = match serde_json::from_str::<serde_json::Value>(text) {
            Ok(report) if report.is_object() => report,
            _ => {
                save(&format!("{file}.txt"))?;
                return Err(format!(
                    "what the script printed is not a JSON document; it is kept as {}",
                    self.shown(&format!("{file}.txt"))
                ));
            }
        };
        save(&format!("{file}.json"))?;
        let mode = report["driver_policy"]["mode"].as_str().unwrap_or("not reported");
        let incomplete: Vec<&str> = report["incomplete_sections"]
            .as_array()
            .map(|sections| sections.iter().filter_map(|section| section.as_str()).collect())
            .unwrap_or_default();
        let incomplete =
            if incomplete.is_empty() { String::from("none") } else { incomplete.join(", ") };
        let detail = format!(
            "saved as {}; Windows Driver Policy mode: {mode}; incomplete sections: {incomplete}",
            self.shown(&format!("{file}.json"))
        );
        Ok((detail, report))
    }

    /// `file`, a file of the run folder or of the round that runs now, as the run folder's
    /// files are named in `summary.json`: relative to it, with `/`.
    fn shown(&self, file: &str) -> String {
        if self.place.as_os_str().is_empty() {
            return file.to_owned();
        }
        let place: Vec<String> = self
            .place
            .components()
            .map(|part| part.as_os_str().to_string_lossy().into_owned())
            .collect();
        format!("{}/{file}", place.join("/"))
    }

    /// `file`, a file the collection copied from the guest, named as [`Self::shown`] names it:
    /// `vm/<file>`, under the round's folder in a run of T-DRV-2.
    fn vm_file(&self, file: &str) -> String {
        self.shown(&format!("vm/{file}"))
    }

    /// Where the collection puts what it copies from the guest: `vm` in the run folder, or in
    /// the folder of the round that runs now.
    fn vm_dir(&self) -> PathBuf {
        self.dir.join(&self.place).join("vm")
    }

    /// The end of a run with a driver test: restores the checkpoint again and starts the VM,
    /// so that no driver stays loaded in it. Returns why the run fails if that did not work.
    fn final_restore(&mut self) -> Option<String> {
        self.say("restoring the checkpoint again: a selected test loads a driver");
        let failed = self.restore_then_start("final-restore", "final-start").err()?;
        Some(format!(
            "the final restore failed ({failed}): the VM may still hold the WinDivert driver; \
             restore the checkpoint {} and start the VM before anything else uses it",
            quote(&self.config.vm.checkpoint)
        ))
    }

    /// Step 1: the setup checks. Returns the VM's ID and the ID of the checkpoint that was
    /// checked.
    fn preflight(&mut self) -> Result<(String, String), Halt> {
        let since = self.host.now();
        let report = vm_setup::check(self.runner, self.config);
        let text = report.render(self.config);
        let _ = fs::write(self.dir.join("setup-check.txt"), &text);
        self.warnings.extend(
            report
                .outcomes
                .iter()
                .filter(|outcome| outcome.status == Status::Warning)
                .map(|outcome| format!("{}: {}", outcome.check.title(), outcome.detail)),
        );
        let count = |status: Status| {
            report.outcomes.iter().filter(|outcome| outcome.status == status).count()
        };
        if !report.passed() {
            if self.echo {
                // The report quotes the guest (its account, its addresses, error messages).
                eprintln!("{}", scrub_lines(&text));
            }
            let problems: Vec<String> = report
                .outcomes
                .iter()
                .filter(|outcome| !matches!(outcome.status, Status::Ok | Status::Warning))
                .filter(|outcome| {
                    outcome.status != Status::Skipped || outcome.instruction.is_some()
                })
                .map(|outcome| format!("{}: {}", outcome.check.title(), outcome.detail))
                .collect();
            let reason = format!(
                "the VM is not ready ({}); setup-check.txt has the instructions",
                problems.join("; ")
            );
            return Err(self.fail("check", since, reason, Halt::Refused));
        }
        let Some(vm) = report.vm else {
            return Err(self.fail("check", since, String::from("no VM was read"), Halt::Refused));
        };
        // The restore, which may come half an hour later, takes this checkpoint and no other.
        let Some(checkpoint_id) = vm_setup::checkpoint_id(&vm, &self.config.vm.checkpoint) else {
            let reason = format!(
                "the ID of the checkpoint {} could not be read as a GUID, so the restore could \
                 not tell it from another checkpoint of that name",
                quote(&self.config.vm.checkpoint)
            );
            return Err(self.fail("check", since, reason, Halt::Refused));
        };
        let detail = format!(
            "{} ok, {} warning (setup-check.txt); checkpoint {} has the ID {checkpoint_id}",
            count(Status::Ok),
            count(Status::Warning),
            quote(&self.config.vm.checkpoint)
        );
        self.step("check", since, StepResult::Ok, detail);
        Ok((vm.id, checkpoint_id))
    }

    /// Step 2: the static release build.
    fn build(&mut self) -> Result<Built, Halt> {
        let since = self.host.now();
        self.say("building the VM binaries with a static C runtime");
        match self.host.build(&self.dir.join("build.log")) {
            Ok(built) => {
                let names: Vec<String> = built
                    .files
                    .iter()
                    .filter_map(|file| file.file_name().map(|n| n.to_string_lossy().into_owned()))
                    .collect();
                let detail =
                    format!("{}, none importing a C runtime DLL (build.log)", names.join(", "));
                self.step("build", since, StepResult::Ok, detail);
                self.host_probe = built.files.first().cloned();
                Ok(built)
            }
            Err(error) => Err(self.fail("build", since, error, Halt::Refused)),
        }
    }

    /// Step 3: restore, then start the VM if the restore left it saved or off.
    fn restore_and_start(&mut self) -> Result<(), Halt> {
        self.events_since_ms = self.host.utc_ms();
        self.last_answer = self.host.now();
        self.restore_then_start("restore", "start").map_err(Halt::Failed)
    }

    /// Restores the checkpoint, then starts the VM if the restore left it saved or off,
    /// recording the two steps under the names given. Returns why it failed.
    fn restore_then_start(
        &mut self,
        restore: &'static str,
        start: &'static str,
    ) -> Result<(), String> {
        let since = self.host.now();
        let checkpoint = quote(&self.config.vm.checkpoint);
        self.say(&format!("restoring {checkpoint}"));
        let script =
            vm_actions::restore(&self.vm_id, &self.config.vm.checkpoint, &self.checkpoint_id);
        let report: RestoreReport = match call(self.runner, &script) {
            Ok(report) => report,
            Err(error) => {
                // A timeout ends only powershell.exe: Hyper-V may still be turning the VM off
                // or restoring it, so the report must not read as if nothing happened.
                let unknown = if matches!(error, CallError::Run(RunError::TimedOut { .. })) {
                    "; Hyper-V may still be working on it, and the VM may be off or part-way \
                     restored: check its state before the next run"
                } else {
                    ""
                };
                let reason = format!("restoring {checkpoint} failed: {error}{unknown}");
                return Err(self.fail_step(restore, since, reason));
            }
        };
        let turned_off = if report.turned_off { ", turned off first" } else { "" };
        let detail = format!(
            "{checkpoint} restored; the VM was {}{turned_off} and is {}",
            report.state_before, report.state
        );
        if report.automatic_checkpoints {
            let reason = format!(
                "{detail}, but automatic checkpoints are on, so the harness does not start it: \
                 run Set-VM -Name {} -AutomaticCheckpointsEnabled $false, then take the \
                 checkpoint again",
                quote(&self.config.vm.name)
            );
            return Err(self.fail_step(restore, since, reason));
        }
        self.step(restore, since, StepResult::Ok, detail);
        let since = self.host.now();
        match report.state.as_str() {
            "Running" => {
                self.step(start, since, StepResult::Skipped, String::from("the VM runs"));
                Ok(())
            }
            "Saved" | "Off" => {
                match call::<StartReport>(self.runner, &vm_actions::start(&self.vm_id)) {
                    Ok(started) if started.state == "Running" => {
                        let detail = format!("started from {}; the VM is Running", report.state);
                        self.step(start, since, StepResult::Ok, detail);
                        Ok(())
                    }
                    Ok(started) => {
                        let reason = format!("Start-VM left the VM {}", started.state);
                        Err(self.fail_step(start, since, reason))
                    }
                    Err(error) => {
                        let reason = format!(
                            "starting the VM failed: {error}; the restore left it {}, so it may \
                             not be running",
                            report.state
                        );
                        Err(self.fail_step(start, since, reason))
                    }
                }
            }
            other => {
                let reason =
                    format!("the restore left the VM {other}, which the harness does not start");
                Err(self.fail_step(start, since, reason))
            }
        }
    }

    /// Step 4: PowerShell Direct answers, from an elevated session. Returns the answer.
    fn wait_for_guest(&mut self) -> Result<PingReport, Halt> {
        let since = self.host.now();
        let deadline = since + BOOT_DEADLINE;
        let script = vm_actions::ping(&self.vm_id, &self.config.vm.credential);
        loop {
            let answer = self.guest::<PingReport>("PowerShell Direct", &script);
            let error = match answer {
                Ok(ping) if !ping.elevated => {
                    let reason = format!(
                        "the PowerShell Direct session of {} is not elevated; the tests run \
                         elevated (see vm-setup --check)",
                        quote(&ping.user)
                    );
                    return Err(self.fail("wait", since, reason, Halt::Failed));
                }
                Ok(ping) => {
                    self.windows_build = Some(ping.build.clone());
                    // A restored guest logs on its checkpoint's clock until it is synchronised.
                    self.events_since_ms =
                        self.events_since_ms.min(ping.utc_ms).saturating_sub(EVENT_MARGIN_MS);
                    let detail = format!(
                        "PowerShell Direct answered as {}, Windows build {}, elevated",
                        ping.computer, ping.build
                    );
                    self.step("wait", since, StepResult::Ok, detail);
                    return Ok(ping);
                }
                Err(GuestError::NoAnswer(message) | GuestError::Failed(message)) => message,
            };
            if self.host.now() >= deadline {
                let reason = format!(
                    "PowerShell Direct did not answer within {} s after the restore: {error}",
                    BOOT_DEADLINE.as_secs()
                );
                return Err(self.fail("wait", since, reason, Halt::Failed));
            }
            self.host.sleep(RETRY_PAUSE);
        }
    }

    /// Step 5: the guest's clock is within [`CLOCK_TOLERANCE_MS`] of the host's.
    fn wait_for_clock(&mut self, first: &PingReport) -> Result<(), Halt> {
        let since = self.host.now();
        let deadline = since + CLOCK_DEADLINE;
        let script = vm_actions::ping(&self.vm_id, &self.config.vm.credential);
        let tolerance = CLOCK_TOLERANCE_MS.unsigned_abs();
        let mut reading = ClockReading::of(first);
        loop {
            if reading.worst_ms <= tolerance {
                let detail = format!(
                    "the guest's clock is {} ms from the host's, at most {} ms counting the \
                     call's round trip (tolerance {tolerance} ms)",
                    reading.estimate_ms, reading.worst_ms
                );
                self.step("clock", since, StepResult::Ok, detail);
                return Ok(());
            }
            if self.host.now() >= deadline {
                let side = if reading.estimate_ms < 0 { "behind" } else { "ahead of" };
                let reason = format!(
                    "the guest's clock is {:.1} s {side} the host's (at most {:.1} s off counting \
                     the call's round trip) after {} s of waiting for time synchronisation \
                     (tolerance {} s). The harness never sets a clock; check that the VM's Time \
                     Synchronization integration service is on (Get-VMIntegrationService \
                     -VMName {})",
                    reading.estimate_ms.unsigned_abs() as f64 / 1000.0,
                    reading.worst_ms as f64 / 1000.0,
                    CLOCK_DEADLINE.as_secs(),
                    tolerance / 1000,
                    quote(&self.config.vm.name)
                );
                return Err(self.fail("clock", since, reason, Halt::Failed));
            }
            self.host.sleep(RETRY_PAUSE);
            match self.guest::<PingReport>("PowerShell Direct", &script) {
                Ok(ping) => reading = ClockReading::of(&ping),
                Err(GuestError::NoAnswer(reason)) => {
                    return Err(self.fail("clock", since, reason, Halt::Unresponsive));
                }
                Err(GuestError::Failed(_)) if self.host.now() < self.last_answer + WATCHDOG => {}
                Err(GuestError::Failed(reason)) => {
                    return Err(self.fail("clock", since, reason, Halt::Unresponsive));
                }
            }
        }
    }

    /// Step 6: the binaries into the guest, checked by hash.
    fn copy_in(&mut self, built: &Built) -> Result<(), Halt> {
        let since = self.host.now();
        let files: Vec<&Path> = built.files.iter().map(PathBuf::as_path).collect();
        let script = vm_actions::prepare(&self.vm_id, &self.config.vm.credential, &files);
        let report: PrepareReport = match self.guest("copying the binaries", &script) {
            Ok(report) => report,
            Err(error) => return Err(self.halt_on("copy", since, error)),
        };
        for file in &report.host {
            let copied =
                report.guest.iter().find(|guest| guest.name.eq_ignore_ascii_case(&file.name));
            let problem = match copied {
                None => Some(format!("{} is missing in the VM after the copy", file.name)),
                Some(copied)
                    if !copied.sha256.eq_ignore_ascii_case(&file.sha256)
                        || file.sha256.is_empty() =>
                {
                    Some(format!("{} differs in the VM after the copy (SHA-256)", file.name))
                }
                Some(_) => None,
            };
            if let Some(problem) = problem {
                return Err(self.fail("copy", since, problem, Halt::Failed));
            }
        }
        if report.host.len() != built.files.len() {
            let reason = format!(
                "{} of {} files were hashed on the host",
                report.host.len(),
                built.files.len()
            );
            return Err(self.fail("copy", since, reason, Halt::Failed));
        }
        let detail = format!(
            "{} files copied to {GUEST_BIN}, SHA-256 equal on both sides",
            report.host.len()
        );
        self.step("copy", since, StepResult::Ok, detail);
        Ok(())
    }

    /// Step 7: the inbound rule in the guest for the host's part across the switch.
    fn add_firewall_rule(&mut self) -> Result<(), Halt> {
        let since = self.host.now();
        let program = format!("{GUEST_BIN}\\badwire-probe.exe");
        let script = vm_actions::firewall(
            &self.vm_id,
            &self.config.vm.credential,
            &program,
            self.config.network.vm_address.address,
            self.config.network.host_address.address,
        );
        let report: FirewallReport = match self.guest("adding the firewall rule", &script) {
            Ok(report) => report,
            Err(error) => return Err(self.halt_on("firewall", since, error)),
        };
        let profiles: Vec<String> =
            report.profiles.iter().map(|p| format!("{} {}", p.alias, p.category)).collect();
        if report.enabled != "True" {
            let reason = format!("the rule {} reads Enabled {}", report.name, report.enabled);
            return Err(self.fail("firewall", since, reason, Halt::Failed));
        }
        let detail = format!(
            "inbound TCP to badwire-probe from {} to {} allowed (rule {}); guest profiles: {}",
            self.config.network.host_address.address,
            self.config.network.vm_address.address,
            report.name,
            if profiles.is_empty() { String::from("none") } else { profiles.join(", ") }
        );
        self.step("firewall", since, StepResult::Ok, detail);
        Ok(())
    }

    /// Starts `launch` in the guest and polls it until it ends or `limit` passes. Returns its
    /// exit code, `None` if it left none. Polling is the watchdog's heartbeat.
    fn launch_and_wait(
        &mut self,
        name: &'static str,
        since: Duration,
        launch: &Launch,
        limit: Duration,
    ) -> Result<Option<i32>, Halt> {
        let script = match vm_actions::launch(&self.vm_id, &self.config.vm.credential, launch) {
            Ok(script) => script,
            Err(reason) => return Err(self.fail(name, since, reason, Halt::Failed)),
        };
        let launched: Launched = match self.guest("starting a process in the VM", &script) {
            Ok(launched) => launched,
            Err(error) => return Err(self.halt_on(name, since, error)),
        };
        self.wait_for_exit(name, since, &launched, &launch.exit, limit)
    }

    /// Polls `launched` until it ends or `limit` passes.
    fn wait_for_exit(
        &mut self,
        name: &'static str,
        since: Duration,
        launched: &Launched,
        exit_file: &str,
        limit: Duration,
    ) -> Result<Option<i32>, Halt> {
        let deadline = self.host.now() + limit;
        let script = vm_actions::poll(&self.vm_id, &self.config.vm.credential, launched, exit_file);
        loop {
            self.host.sleep(POLL_INTERVAL);
            match self.guest::<PollReport>("polling the VM", &script) {
                Ok(report) if !report.alive => {
                    return Ok(report.exit_code.and_then(|code| code.trim().parse().ok()));
                }
                Ok(_) => {}
                Err(GuestError::NoAnswer(reason)) => {
                    return Err(self.fail(name, since, reason, Halt::Unresponsive));
                }
                Err(GuestError::Failed(reason)) => {
                    if self.host.now() >= self.last_answer + WATCHDOG {
                        return Err(self.fail(name, since, reason, Halt::Unresponsive));
                    }
                    self.say(&format!("{reason}; trying again"));
                }
            }
            if self.host.now() >= deadline {
                let late = format!("the process did not finish within {} s", limit.as_secs());
                return Err(match self.stop_guest_processes() {
                    Ok(stopped) => {
                        self.fail(name, since, format!("{late}; {stopped}"), Halt::Failed)
                    }
                    Err(reason) => self.fail(
                        name,
                        since,
                        format!("{late}, and stopping it got no answer: {reason}"),
                        Halt::Unresponsive,
                    ),
                });
            }
        }
    }

    /// Stops the harness's processes in the guest. Returns what happened, for a message, or
    /// why the guest gave no answer. A process that survives is a warning of the run: it may
    /// hold its output files open, or still write them, while they are collected.
    fn stop_guest_processes(&mut self) -> Result<String, String> {
        let script = vm_actions::stop(&self.vm_id, &self.config.vm.credential);
        match self.guest::<Stopped>("stopping the processes in the VM", &script) {
            Ok(stopped) => {
                if let Some(survivors) = stopped.survivors() {
                    let run = if stopped.alive.len() == 1 { "runs" } else { "run" };
                    let told = if stopped.alive.len() == 1 { "it was" } else { "they were" };
                    let warning = format!(
                        "{survivors} still {run} in the VM after {told} told to stop: {}",
                        vm_actions::PARTIAL
                    );
                    self.say(&warning);
                    self.warnings.push(warning);
                }
                Ok(stopped.message())
            }
            Err(GuestError::Failed(reason)) => Ok(reason),
            Err(GuestError::NoAnswer(reason)) => Err(reason),
        }
    }

    /// Step 9: `badwire-vmtests` in the guest.
    fn run_tests(&mut self, plan: &Plan) -> Result<(), Halt> {
        let since = self.host.now();
        let mut arguments = Vec::new();
        if let Some(suite) = plan.suite {
            arguments.extend([String::from("--suite"), suite.name().to_owned()]);
        }
        if let Some(filter) = &plan.filter {
            arguments.extend([String::from("--filter"), filter.clone()]);
        }
        arguments.extend([
            String::from("--out"),
            GUEST_RESULTS.to_owned(),
            String::from("--probe"),
            format!("{GUEST_BIN}\\badwire-probe.exe"),
            // The ID of the VM whose checkpoint was restored: `badwire-vmtests` runs a test that
            // loads a driver only where the guest's own Data Exchange ID equals it.
            String::from("--vm-id"),
            self.vm_id.clone(),
        ]);
        if let Some(folder) = &self.windivert_dir {
            // The unpacked x64 WinDivert files, for the tests that load the driver.
            arguments.extend([String::from("--windivert"), folder.clone()]);
            if let Some(round) = &self.round {
                // A round of T-DRV-2 loads the one release it names, and takes no doctor report.
                arguments.extend([String::from("--release"), round.clone()]);
            } else if plan.variant.is_some() {
                // T-DRV-1 then verifies the files against the releases the binding knows, and
                // takes no doctor report: it gets no `--badwire`.
                arguments.push(String::from("--variant"));
            } else {
                // The doctor that T-DRV-1 runs while its handle is open.
                arguments.extend([String::from("--badwire"), format!("{GUEST_BIN}\\badwire.exe")]);
            }
        }
        let launch = Launch {
            program: format!("{GUEST_BIN}\\badwire-vmtests.exe"),
            arguments,
            stdout: format!("{GUEST_RESULTS}\\vmtests.stdout.txt"),
            stderr: format!("{GUEST_RESULTS}\\vmtests.stderr.txt"),
            exit: format!("{GUEST_RESULTS}\\vmtests.exit.txt"),
            folder: GUEST_RESULTS.to_owned(),
        };
        self.tests_started = true;
        self.say("running badwire-vmtests in the VM");
        let code = self.launch_and_wait("run", since, &launch, tests_timeout(plan))?;
        self.vmtests_exit = Some(code);
        match code {
            // 1 means that a test failed. The results, read after the collection, must agree:
            // see `exit_mismatch`.
            Some(code @ (0 | 1)) => {
                let detail = format!("badwire-vmtests exited with {code}");
                self.step("run", since, StepResult::Ok, detail);
            }
            Some(code) => {
                let detail = format!(
                    "badwire-vmtests exited with {code}: it crashed or was misused ({})",
                    self.vm_file("vmtests.stderr.txt")
                );
                self.step("run", since, StepResult::Failed, detail);
            }
            None => {
                let detail = String::from(
                    "badwire-vmtests ended without an exit code: it, or the cmd.exe that started \
                     it, was killed",
                );
                self.step("run", since, StepResult::Failed, detail);
            }
        }
        Ok(())
    }

    /// Step 10: the host's part of T-SMOKE-1, across the internal switch.
    fn switch_part(&mut self) -> Result<(), Halt> {
        let since = self.host.now();
        let part = self.switch_part_inner(since)?;
        let mut detail = part.message.clone();
        if part.result != TestResult::Passed {
            // The echo server may still run and hold its files open; collect needs them closed.
            // What the stop found goes into the step's detail: a process it left alone, or a
            // stop that failed, is named nowhere else.
            match self.stop_guest_processes() {
                Ok(stopped) => detail = format!("{detail}; {stopped}"),
                Err(reason) => return Err(self.fail("switch", since, reason, Halt::Unresponsive)),
            }
        }
        let result =
            if part.result == TestResult::Passed { StepResult::Ok } else { StepResult::Failed };
        self.step("switch", since, result, detail);
        self.switch =
            Some(Part { duration_s: self.host.now().saturating_sub(since).as_secs_f64(), ..part });
        Ok(())
    }

    fn switch_part_inner(&mut self, since: Duration) -> Result<Part, Halt> {
        let id = smoke::ID;
        let vm_address = self.config.network.vm_address.address;
        let guest_dir = format!("{GUEST_RESULTS}\\{id}");
        let echo = Launch {
            program: format!("{GUEST_BIN}\\badwire-probe.exe"),
            arguments: [
                "--tag",
                "smoke-switch-echo",
                "echo",
                "--bind",
                &format!("{vm_address}:0"),
                "--duration",
                &SWITCH_ECHO_SECONDS.to_string(),
            ]
            .map(String::from)
            .to_vec(),
            stdout: format!("{guest_dir}\\switch-echo.json"),
            stderr: format!("{guest_dir}\\switch-echo.stderr.txt"),
            exit: format!("{guest_dir}\\switch-echo.exit.txt"),
            folder: guest_dir.clone(),
        };
        let mut artefacts =
            vec![format!("vm/{id}/switch-echo.json"), format!("vm/{id}/switch-echo.stderr.txt")];
        let error = |message: String, artefacts: &[String]| Part {
            result: TestResult::Error,
            message: format!("switch: {message}"),
            artefacts: artefacts.to_vec(),
            duration_s: 0.0,
        };
        let script = match vm_actions::launch(&self.vm_id, &self.config.vm.credential, &echo) {
            Ok(script) => script,
            Err(message) => return Ok(error(message, &artefacts)),
        };
        let launched: Launched = match self.guest("starting the echo server in the VM", &script) {
            Ok(launched) => launched,
            Err(GuestError::NoAnswer(reason)) => {
                return Err(self.fail("switch", since, reason, Halt::Unresponsive));
            }
            Err(GuestError::Failed(message)) => return Ok(error(message, &artefacts)),
        };

        // The server announces the address it listens on, with the port the system chose.
        let deadline = self.host.now() + ANNOUNCE_DEADLINE;
        let read =
            vm_actions::read(&self.vm_id, &self.config.vm.credential, &echo.stderr, READ_LIMIT);
        let address = loop {
            match self.guest::<vm_actions::FileText>("reading the echo server's output", &read) {
                Ok(file) => {
                    let text = file.text.unwrap_or_default();
                    if let Some(address) = checks::listening_address(&text) {
                        break address;
                    }
                    if self.host.now() >= deadline {
                        let last =
                            text.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("nothing");
                        let message = format!(
                            "the echo server in the VM did not announce its address within {} s \
                             (its stderr: {last})",
                            ANNOUNCE_DEADLINE.as_secs()
                        );
                        return Ok(error(message, &artefacts));
                    }
                }
                Err(GuestError::NoAnswer(reason)) => {
                    return Err(self.fail("switch", since, reason, Halt::Unresponsive));
                }
                Err(GuestError::Failed(message)) => return Ok(error(message, &artefacts)),
            }
            self.host.sleep(Duration::from_secs(1));
        };
        if address.ip() != std::net::IpAddr::V4(vm_address) {
            return Ok(error(
                format!("the echo server listens on {address}, not on {vm_address}"),
                &artefacts,
            ));
        }

        // The host only connects out: no listener, so no host firewall rule and no prompt.
        let Some(program) = self.host_probe.clone() else {
            return Ok(error(String::from("no host build of badwire-probe"), &artefacts));
        };
        let host_dir = self.dir.join("host").join(id);
        if let Err(problem) = fs::create_dir_all(&host_dir) {
            return Ok(error(
                format!("could not create {}: {problem}", host_dir.display()),
                &artefacts,
            ));
        }
        let target = address.to_string();
        let attempts = smoke::CONNECT_ATTEMPTS.to_string();
        let runs: [(&str, Vec<&str>); 2] = [
            (
                "switch-connect",
                vec![
                    "connect",
                    "--target",
                    &target,
                    "--count",
                    &attempts,
                    "--rate",
                    "10",
                    "--timeout",
                    "2",
                ],
            ),
            ("switch-tcp", vec!["tcp", "--target", &target, "--duration", "3"]),
        ];
        let mut summaries = Vec::new();
        let mut failure: Option<(TestResult, String)> = None;
        for (name, args) in runs {
            let mut full = vec![String::from("--tag"), format!("smoke-{name}")];
            full.extend(args.iter().map(|arg| (*arg).to_owned()));
            let stdout = host_dir.join(format!("{name}.json"));
            let stderr = host_dir.join(format!("{name}.stderr.txt"));
            artefacts.push(format!("host/{id}/{name}.json"));
            artefacts.push(format!("host/{id}/{name}.stderr.txt"));
            self.say(&format!("host: badwire-probe {}", full.join(" ")));
            let ran = self.host.probe(&program, &full, &stdout, &stderr);
            let checked = match (&ran.error, ran.code) {
                (Some(problem), _) => Err(CheckError::Malformed(format!("{name}: {problem}"))),
                (None, Some(0)) if name == "switch-connect" => {
                    checks::connect(&ran.stdout, smoke::CONNECT_ATTEMPTS)
                }
                (None, Some(0)) => checks::tcp(&ran.stdout),
                (None, code) => Err(CheckError::Malformed(format!("{name} exited with {code:?}"))),
            };
            match checked {
                Ok(summary) => summaries.push(summary),
                Err(CheckError::Failed(message)) => {
                    failure = Some((TestResult::Failed, message));
                    break;
                }
                Err(CheckError::Malformed(message)) => {
                    failure = Some((TestResult::Error, message));
                    break;
                }
            }
        }
        if let Some((result, message)) = failure {
            return Ok(Part {
                result,
                message: format!("switch: {message}"),
                artefacts,
                duration_s: 0.0,
            });
        }

        // The echo server reports when its time is up.
        let limit = Duration::from_secs(SWITCH_ECHO_SECONDS) + WATCHDOG;
        let code = self.wait_for_exit("switch", since, &launched, &echo.exit, limit)?;
        if code != Some(0) {
            return Ok(error(
                format!("the echo server in the VM exited with {code:?}"),
                &artefacts,
            ));
        }
        let read =
            vm_actions::read(&self.vm_id, &self.config.vm.credential, &echo.stdout, READ_LIMIT);
        let served =
            match self.guest::<vm_actions::FileText>("reading the echo server's report", &read) {
                Ok(file) => file.text.unwrap_or_default(),
                Err(GuestError::NoAnswer(reason)) => {
                    return Err(self.fail("switch", since, reason, Halt::Unresponsive));
                }
                Err(GuestError::Failed(message)) => return Ok(error(message, &artefacts)),
            };
        match checks::echo(&served, smoke::CONNECT_ATTEMPTS + 1) {
            Ok(summary) => summaries.push(summary),
            Err(CheckError::Failed(message)) => {
                return Ok(Part {
                    result: TestResult::Failed,
                    message: format!("switch: {message}"),
                    artefacts,
                    duration_s: 0.0,
                });
            }
            Err(CheckError::Malformed(message)) => return Ok(error(message, &artefacts)),
        }
        Ok(Part {
            result: TestResult::Passed,
            message: format!("switch: {}", summaries.join("; ")),
            artefacts,
            duration_s: 0.0,
        })
    }

    /// Step 11: Event Log excerpts and the guest's results, into `vm/`.
    fn collect(&mut self) -> Result<(), Halt> {
        let since = self.host.now();
        let destination = self.vm_dir();
        let script = vm_actions::collect(
            &self.vm_id,
            &self.config.vm.credential,
            &destination,
            self.events_since_ms,
        );
        match self.guest::<Collected>("collecting the results", &script) {
            Ok(collected) => {
                // Before the tests start, the guest's results folder holds nothing of this run
                // but the Event Log export: it may come from the checkpoint. It is kept as
                // evidence and not listed as the run's artefacts (see `finish`).
                let vm = self.vm_file("");
                let before = if self.tests_started {
                    String::new()
                } else if self.doctor.is_empty() {
                    format!(
                        "; the tests did not start, so any file in {vm} other than eventlog.json \
                         predates them (it may come from the checkpoint) and is not listed as an \
                         artefact"
                    )
                } else {
                    format!(
                        "; the tests did not start, so any file in {vm} other than eventlog.json \
                         and what badwire doctor wrote to {vm}doctor/ predates them (it may come \
                         from the checkpoint) and is not listed as an artefact"
                    )
                };
                let detail = format!(
                    "{} files copied to {vm}, {} Event Log entries since the restore{before}",
                    collected.files.len(),
                    collected.events
                );
                self.step("collect", since, StepResult::Ok, detail);
                Ok(())
            }
            Err(GuestError::NoAnswer(reason)) => {
                Err(self.fail("collect", since, reason, Halt::Unresponsive))
            }
            Err(GuestError::Failed(reason)) => {
                // The tests' results are judged from what arrived; missing ones become errors.
                self.step("collect", since, StepResult::Failed, reason);
                Ok(())
            }
        }
    }

    /// The results of every selected test.
    fn tests(
        &self,
        plan: &Plan,
        guest: Option<&Result<GuestReport, String>>,
        reason: Option<&str>,
    ) -> Vec<TestReport> {
        let mut tests = Vec::new();
        for entry in &plan.selection.run {
            if entry.id == drv2::ID {
                // Here only among other tests: T-DRV-2 runs in a run of its own.
                tests.push(TestReport {
                    id: entry.id.to_owned(),
                    result: TestResult::Error,
                    duration_s: 0.0,
                    message: Some(String::from(rounds::NOT_ALONE)),
                    artefacts: Vec::new(),
                });
                continue;
            }
            let mut report = self.test(plan, entry, guest, reason);
            if let Some(name) = &plan.variant {
                mark_variant(name, &mut report);
            }
            tests.push(report);
        }
        for entry in &plan.selection.not_implemented {
            tests.push(TestReport {
                id: entry.id.to_owned(),
                result: TestResult::Skipped,
                duration_s: 0.0,
                message: Some(String::from("not implemented yet")),
                artefacts: Vec::new(),
            });
        }
        tests.sort_by_key(|test| catalog::CATALOG.iter().position(|entry| entry.id == test.id));
        tests
    }

    fn test(
        &self,
        plan: &Plan,
        entry: &Entry,
        guest: Option<&Result<GuestReport, String>>,
        reason: Option<&str>,
    ) -> TestReport {
        let error = |message: String| TestReport {
            id: entry.id.to_owned(),
            result: TestResult::Error,
            duration_s: 0.0,
            message: Some(message),
            artefacts: Vec::new(),
        };
        let mut report = match guest {
            None => {
                let mut report = error(format!("not run: {}", reason.unwrap_or("the run stopped")));
                if entry.id == drv::ID {
                    // A first doctor report that ended the run is T-DRV-1's evidence of why.
                    let taken = self.doctor.iter().flat_map(|(_, part)| part.artefacts.clone());
                    report.artefacts.extend(taken);
                }
                return report;
            }
            Some(Err(why)) => error(why.clone()),
            Some(Ok(results)) => match results.tests.iter().find(|test| test.id == entry.id) {
                Some(found) if found.result == TestResult::Skipped => error(format!(
                    "badwire-vmtests skipped it although it is implemented: {}",
                    found.message.as_deref().unwrap_or("no reason given")
                )),
                Some(found) => match guest_artefacts(&found.artefacts, &self.vm_file(RESULTS_FILE))
                {
                    Ok(artefacts) => {
                        let report = TestReport { artefacts, ..found.clone() };
                        match &plan.variant {
                            // What the test verified must be what was asked for.
                            Some(name) if entry.id == drv::ID => {
                                variant_verdict(name, report, self.read_variant_evidence())
                            }
                            _ => report,
                        }
                    }
                    Err(problem) => error(problem),
                },
                None => error(format!("{} has no result for it", self.vm_file(RESULTS_FILE))),
            },
        };
        if entry.parts == Parts::GuestAndHost {
            let part = self.switch.clone().unwrap_or_else(|| Part {
                result: TestResult::Error,
                message: format!(
                    "switch: not run ({})",
                    reason.unwrap_or("the part inside the VM did not complete")
                ),
                artefacts: Vec::new(),
                duration_s: 0.0,
            });
            report.result = report.result.worst(part.result);
            report.duration_s += part.duration_s;
            report.message = Some(match report.message.take() {
                Some(message) => format!("{message}; {}", part.message),
                None => part.message,
            });
            report.artefacts.extend(part.artefacts);
        }
        // A variant run takes no doctor report, by design and not by accident: its verdict is
        // what `badwire-vmtests --variant` reported, and it is not a result of the criterion.
        if entry.id == drv::ID && plan.variant.is_none() {
            // The criterion of T-DRV-1 asks that doctor is clean before and after. A report
            // that was not taken has not shown that, and is an error.
            for (moment, name) in
                [(Moment::Before, "doctor-before"), (Moment::After, "doctor-after")]
            {
                let found = self.doctor.iter().find(|(taken, _)| *taken == moment);
                let part = found.map_or_else(
                    || Part {
                        result: TestResult::Error,
                        message: format!(
                            "{name}: not run ({})",
                            reason.unwrap_or("the run did not come to it")
                        ),
                        artefacts: Vec::new(),
                        duration_s: 0.0,
                    },
                    |(_, part)| part.clone(),
                );
                report.result = report.result.worst(part.result);
                report.duration_s += part.duration_s;
                report.message = Some(match report.message.take() {
                    Some(message) => format!("{message}; {}", part.message),
                    None => part.message,
                });
                report.artefacts.extend(part.artefacts);
            }
        }
        report
    }

    /// Why the results `badwire-vmtests` wrote, `results`, fail the run although the verdicts
    /// taken from them may pass, in this order:
    ///
    /// - they do not say that it ran elevated;
    /// - an entry that no verdict used, because it repeats an ID that already has one, names an
    ///   ID that was not selected, or names a selected test that is not implemented (reported
    ///   skipped), failed or ended in an error;
    /// - it exited with 1, but none of the guest's results that the verdicts used failed or
    ///   ended in an error: the exit code and the results contradict each other. Judged on the
    ///   guest's own results, since the host's part of a test has no bearing on that exit code.
    fn result_problems(&self, plan: &Plan, results: &GuestReport) -> Vec<String> {
        let mut problems = Vec::new();
        let file = self.vm_file(RESULTS_FILE);
        let stderr = self.vm_file("vmtests.stderr.txt");
        match results.elevated {
            Some(true) => {}
            Some(false) => problems.push(format!(
                "badwire-vmtests ran without elevation ({file} reads elevated false); the tests \
                 run elevated (section 12)"
            )),
            None => problems.push(format!(
                "{file} does not say whether badwire-vmtests ran elevated (see {stderr}); the \
                 tests run elevated (section 12)"
            )),
        }
        // A verdict takes the first entry for each selected, implemented ID; see `test`.
        let used: Vec<usize> = plan
            .selection
            .run
            .iter()
            .filter_map(|entry| results.tests.iter().position(|test| test.id == entry.id))
            .collect();
        let unused: Vec<String> = results
            .tests
            .iter()
            .enumerate()
            .filter(|(index, test)| !used.contains(index) && test.result.is_failure())
            .map(|(index, test)| {
                let why = if results.tests.iter().take(index).any(|earlier| earlier.id == test.id) {
                    "a later entry for an ID that already has one"
                } else if plan.selection.not_implemented.iter().any(|entry| entry.id == test.id) {
                    "not implemented yet, so reported skipped"
                } else {
                    "not selected"
                };
                format!("{} {} ({why})", test.id, test.result.name())
            })
            .collect();
        if !unused.is_empty() {
            problems.push(format!(
                "{file} holds failed or errored entries that no verdict used: {}",
                unused.join(", ")
            ));
        }
        let used_failed = used
            .iter()
            .any(|&index| results.tests.get(index).is_some_and(|test| test.result.is_failure()));
        if self.vmtests_exit == Some(Some(1)) && !used_failed {
            problems.push(format!(
                "badwire-vmtests exited with 1, but no result the verdicts used is failed or \
                 errored: the exit code and {file} disagree (see {stderr}), so the results are \
                 not taken as the verdict"
            ));
        }
        problems
    }

    /// Reads the evidence of T-DRV-1 that the collection copied, `vm/T-DRV-1/evidence.json`,
    /// as far as a variant run's verdict needs it, or says why it cannot be read.
    fn read_variant_evidence(&self) -> Result<VariantEvidence, String> {
        let path = self.dir.join("vm").join(drv::ID).join(drv::EVIDENCE_FILE);
        let size = fs::metadata(&path)
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => String::from("there is no such file"),
                _ => error.to_string(),
            })?
            .len();
        if size > RESULTS_LIMIT {
            return Err(format!("it is {size} bytes, more than {RESULTS_LIMIT}"));
        }
        let text = fs::read_to_string(&path).map_err(|error| error.to_string())?;
        variant_evidence(&text)
    }

    /// Reads `vm/results.json`, the round's in a run of T-DRV-2, or says why it cannot be used.
    fn guest_results(&self) -> Result<GuestReport, String> {
        let exit = match self.vmtests_exit {
            Some(Some(code)) => format!("badwire-vmtests exited with {code}"),
            Some(None) => String::from("badwire-vmtests left no exit code"),
            None => String::from("badwire-vmtests did not finish"),
        };
        let path = self.vm_dir().join(RESULTS_FILE);
        let file = self.vm_file(RESULTS_FILE);
        let size = fs::metadata(&path).map_err(|_| format!("no {file} ({exit})"))?.len();
        if size > RESULTS_LIMIT {
            return Err(format!("{file} is {size} bytes, more than {RESULTS_LIMIT}"));
        }
        let text = fs::read_to_string(&path).map_err(|_| format!("no {file} ({exit})"))?;
        let results: GuestReport = serde_json::from_str(text.trim_start_matches('\u{feff}'))
            .map_err(|problem| format!("{file} is malformed: {problem} ({exit})"))?;
        if results.schema_version != report::RESULTS_SCHEMA_VERSION {
            return Err(format!(
                "{file} has schema_version {}, expected {}",
                results.schema_version,
                report::RESULTS_SCHEMA_VERSION
            ));
        }
        Ok(results)
    }
}

/// `text` with every control character replaced by a space, line breaks included. Everything
/// `vm-test` prints passes through this, or through [`scrub_lines`], before it reaches the
/// terminal: each line of `harness.log` (which is also what goes to stderr), the setup report,
/// the one-screen summary with its line about `latest`, and the messages of a run that stops
/// before it has a folder. Text from the guest or from Windows could otherwise hold an escape
/// sequence that moves the cursor, recolours or overwrites what the harness printed.
///
/// It is one of two such filters. `vm_setup`'s `printable` does the same for the report of
/// `vm-setup --check`, but puts U+FFFD in place of each control character; that report is
/// filtered by both when `vm-test` prints it.
pub(crate) fn scrub(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

/// [`scrub`] for text of several lines: the line breaks stay, as `\n`.
pub(crate) fn scrub_lines(text: &str) -> String {
    text.lines().map(scrub).collect::<Vec<_>>().join("\n")
}

/// The one unpacked `x64` folder of a payload, after checking what the `payload` script
/// reported: both hashes are the pinned one, the guest unpacked the archive, exactly one
/// folder holds the two files, and the guest copied both next to `badwire.exe`, if `place`
/// asked for that, and neither if not (a variant run). The folder comes from the guest, so it
/// must be a plain path under [`GUEST_UNPACKED`] before it goes onto a command line.
pub(crate) fn payload_folder(
    report: &PayloadReport,
    pin: &str,
    place: bool,
) -> Result<String, String> {
    if !report.host_sha256.eq_ignore_ascii_case(pin) {
        return Err(format!(
            "the WinDivert archive on the host has the SHA-256 {}, not the pinned {pin}",
            scrub(&report.host_sha256)
        ));
    }
    if !report.guest_sha256.eq_ignore_ascii_case(pin) {
        return Err(format!(
            "the WinDivert archive differs in the VM after the copy: its SHA-256 there is {}, \
             not the pinned {pin}; it was not unpacked",
            scrub(&report.guest_sha256)
        ));
    }
    if !report.unpacked {
        return Err(String::from("the VM did not unpack the WinDivert archive"));
    }
    let [folder] = report.x64.as_slice() else {
        return Err(format!(
            "the unpacked WinDivert archive holds {} folders named x64 with WinDivert.dll and \
             WinDivert64.sys; exactly one is expected",
            report.x64.len()
        ));
    };
    let prefix = format!("{GUEST_UNPACKED}\\");
    let inside =
        folder.get(..prefix.len()).is_some_and(|start| start.eq_ignore_ascii_case(&prefix));
    let plain = folder
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '\\' | ':' | '.' | '_' | '-'));
    let parts_ok = folder.get(prefix.len()..).is_some_and(|rest| {
        rest.split('\\').all(|part| !part.is_empty() && part != ".." && part != ".")
    });
    let named = folder.to_ascii_lowercase().ends_with("\\x64");
    // WinDivert builds the driver's path from this folder in a 260-unit buffer.
    if !(inside && plain && parts_ok && named) || folder.len() > 200 {
        return Err(format!(
            "the VM reported the unpacked folder {:?}, which is not a plain path under \
             {GUEST_UNPACKED} that ends in x64",
            scrub(folder)
        ));
    }
    if !place {
        // The script of a variant run has no such copy; a guest that reports one ran another.
        if !report.placed.is_empty() {
            return Err(format!(
                "the VM put {} next to badwire.exe in {GUEST_BIN}, which the payload of a \
                 variant run does not do",
                scrub(&report.placed.join(", "))
            ));
        }
        return Ok(folder.clone());
    }
    let missing: Vec<&str> = WINDIVERT_FILES
        .into_iter()
        .filter(|file| !report.placed.iter().any(|placed| placed.eq_ignore_ascii_case(file)))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "the VM did not put {} next to badwire.exe in {GUEST_BIN}, where badwire doctor \
             looks for it",
            missing.join(", ")
        ));
    }
    Ok(folder.clone())
}

/// The files the collection copies from the guest that exist in `vm`, as `vm/<file>`. Before
/// the tests start, the guest's results folder holds nothing of the run but the Event Log
/// export: anything else may come from the checkpoint, so it is listed only if `tests_started`.
pub(crate) fn collected_files(vm: &Path, tests_started: bool) -> Vec<String> {
    ["eventlog.json", "vmtests.stdout.txt", "vmtests.stderr.txt", "junit.xml", RESULTS_FILE]
        .into_iter()
        .filter(|name| tests_started || *name == "eventlog.json")
        .filter(|name| vm.join(name).is_file())
        .map(|name| format!("vm/{name}"))
        .collect()
}

/// The guest's artefact paths, under `vm/`. Each must be relative and stay inside the results
/// folder, since an agent opens them. `results` names the file that listed them, for the error.
pub(crate) fn guest_artefacts(paths: &[String], results: &str) -> Result<Vec<String>, String> {
    paths
        .iter()
        .map(|path| {
            let parts: Vec<&str> = path.split(['/', '\\']).collect();
            let unsafe_part =
                parts.iter().any(|part| part.is_empty() || *part == ".." || *part == ".")
                    || path.contains(':');
            if unsafe_part {
                Err(format!("{results} names the artefact {path:?}, outside its folder"))
            } else {
                Ok(format!("vm/{}", parts.join("/")))
            }
        })
        .collect()
}

/// The guest's clock against the host's, from one ping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClockReading {
    /// The guest's reading minus the midpoint of the host's two readings: negative when the
    /// guest is behind.
    pub(crate) estimate_ms: i64,
    /// The largest the true offset can be, since the guest read its clock at some moment
    /// between the host's two readings.
    pub(crate) worst_ms: u64,
}

impl ClockReading {
    /// The reading of `ping`.
    pub(crate) fn of(ping: &PingReport) -> Self {
        clock_reading(ping.host_before_ms, ping.host_after_ms, ping.utc_ms)
    }
}

/// The guest's reading `guest` against the host's readings `before` and `after`.
pub(crate) fn clock_reading(before: i64, after: i64, guest: i64) -> ClockReading {
    let (before, after, guest) = (i128::from(before), i128::from(after), i128::from(guest));
    let (low, high) = if before <= after { (before, after) } else { (after, before) };
    let estimate = guest - (low + (high - low) / 2);
    let worst = (guest - low).abs().max((guest - high).abs());
    ClockReading {
        estimate_ms: i64::try_from(estimate).unwrap_or(if estimate < 0 {
            i64::MIN
        } else {
            i64::MAX
        }),
        worst_ms: u64::try_from(worst).unwrap_or(u64::MAX),
    }
}

/// Days since 1970-01-01 to a civil date (proleptic Gregorian).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, u32::try_from(month).unwrap_or(1), u32::try_from(day).unwrap_or(1))
}

/// The date and time of `utc_ms` as (year, month, day, hour, minute, second, millisecond).
fn civil(utc_ms: i64) -> (i64, u32, u32, i64, i64, i64, i64) {
    let seconds = utc_ms.div_euclid(1000);
    let millis = utc_ms.rem_euclid(1000);
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    let time = seconds.rem_euclid(86_400);
    (year, month, day, time / 3600, time % 3600 / 60, time % 60, millis)
}

/// `utc_ms` as RFC 3339 UTC with milliseconds.
pub(crate) fn rfc3339(utc_ms: i64) -> String {
    let (y, mo, d, h, mi, s, ms) = civil(utc_ms);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{ms:03}Z")
}

/// The run folder's name for `utc_ms`: RFC 3339 without characters Windows forbids.
pub(crate) fn folder_name(utc_ms: i64) -> String {
    let (y, mo, d, h, mi, s, _) = civil(utc_ms);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}-{mi:02}-{s:02}Z")
}

/// Creates a new run folder under `root`, named for `utc_ms`, with a suffix if taken.
pub(crate) fn create_run_dir(root: &Path, utc_ms: i64) -> Result<PathBuf, String> {
    fs::create_dir_all(root)
        .map_err(|error| format!("could not create {}: {error}", root.display()))?;
    let name = folder_name(utc_ms);
    for attempt in 1..=100 {
        let candidate =
            if attempt == 1 { root.join(&name) } else { root.join(format!("{name}-{attempt}")) };
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(format!("could not create {}: {error}", candidate.display())),
        }
    }
    Err(format!("could not find a free run folder name under {}", root.display()))
}

/// Creates the run folder under `root` and removes `latest`, which shows an older run, through
/// `host`. This comes before anything touches the VM, so a run that is interrupted (Ctrl-C, a
/// crash, a restart of the host) leaves no `latest` at all rather than an older run's. Returns
/// the folder and, if `latest` could not be removed, what to tell the user, which [`run`] writes
/// to the run's `harness.log` and lists under `warnings`.
pub(crate) fn open_run(
    host: &dyn Host,
    root: &Path,
    utc_ms: i64,
) -> Result<(PathBuf, Option<String>), String> {
    let dir = create_run_dir(root, utc_ms)?;
    let stale = host.remove_latest(root).err().map(|error| {
        stale_latest(root, &format!("{error}; it stays so unless this run can replace it"))
    });
    Ok((dir, stale))
}

/// The message for a `latest` that does not show this run and could not be removed.
fn stale_latest(root: &Path, why: &str) -> String {
    format!(
        "{STALE_PREFIX}{} shows an older run or part of one, not this run; do not read it as \
         this run's result ({why})",
        root.join("latest").display()
    )
}

/// The test cases of `junit.xml`: `summary`'s tests and, when the run failed although none of
/// them failed or ended in an error, one more, [`HARNESS_CASE`], as an error that carries the
/// run's `reason`, or the failed steps when there is none. A CI system that reads only
/// `junit.xml` then sees the failure too. `summary.json` lists the tests alone.
///
/// In a variant run each test's case is named `<id> (variant <name>)`
/// ([`report::variant_cases`]): the file holds no message for a test that passed, so the name
/// is what says that the case is not a result of the release badwire ships. Every other run's
/// file is as it was.
pub(crate) fn junit_cases(summary: &Summary) -> Vec<TestReport> {
    let mut cases = match &summary.variant {
        Some(name) => report::variant_cases(&summary.tests, &format!("variant {name}")),
        None => summary.tests.clone(),
    };
    let any_failed = summary.tests.iter().any(|test| test.result.is_failure());
    if summary.passed() || any_failed {
        return cases;
    }
    let message = summary.reason.clone().unwrap_or_else(|| {
        let steps: Vec<String> = summary
            .steps
            .iter()
            .filter(|step| step.result == StepResult::Failed)
            .map(|step| format!("the step {} failed: {}", step.name, step.detail))
            .collect();
        if steps.is_empty() { String::from("the run failed") } else { steps.join("; ") }
    });
    cases.push(TestReport {
        id: HARNESS_CASE.to_owned(),
        result: TestResult::Error,
        duration_s: 0.0,
        message: Some(message),
        artefacts: vec![String::from("summary.json"), String::from("harness.log")],
    });
    cases
}

/// Writes `xml`, a `junit.xml` that shows a failure, to `path` with `write`, once the run has
/// failed after `path` may have been written as passing. If that fails, `path` is removed, so
/// that no `junit.xml` outlives the run that contradicts it. `None` when it was written;
/// otherwise what became of it, for the run's last line.
pub(crate) fn rewrite_junit(
    path: &Path,
    xml: &str,
    write: impl FnOnce(&Path, &str) -> std::io::Result<()>,
) -> Option<String> {
    let error = write(path, xml).err()?;
    Some(match fs::remove_file(path) {
        Ok(()) => format!("junit.xml could not be written again ({error}) and was removed"),
        Err(second) if second.kind() == std::io::ErrorKind::NotFound => {
            format!("junit.xml could not be written ({error}); there is none")
        }
        Err(second) => format!(
            "junit.xml could not be written again ({error}) nor removed ({second}): it may not \
             show this failure"
        ),
    })
}

/// Writes `summary.json` and the merged `junit.xml` ([`junit_cases`]), lists the run's own
/// files, and points `latest` at the run. Returns what became of `latest`, as found afterwards:
/// how it was made; or that there is none, when it could not be made or the run's files could
/// not be written; or that it is stale, when it then could not be removed either. If either
/// file cannot be written, the run fails, saying so, `junit.xml` is written again with that
/// failure, or removed if it cannot be ([`rewrite_junit`], whose outcome the returned text then
/// adds), and `latest` is not pointed at the run.
///
/// The guest's files under `vm/` are listed only if the tests started; before that, the
/// guest's results folder may hold files from the checkpoint, and only `vm/eventlog.json` is
/// the run's.
///
/// A `latest is STALE` warning from the run's opening is replaced by [`STALE_REPLACED`] in the
/// `summary.json` that `latest` is made from; if `latest` then cannot be made, the warning is
/// put back and `summary.json` written again.
pub(crate) fn finish(host: &dyn Host, root: &Path, dir: &Path, summary: &mut Summary) -> String {
    let suite = summary.suite.clone().unwrap_or_else(|| String::from("filter"));
    let junit = fs::write(dir.join("junit.xml"), report::junit(&suite, &junit_cases(summary)))
        .map_err(|error| format!("junit.xml could not be written: {error}"));
    let candidates = [
        "summary.json",
        "junit.xml",
        "harness.log",
        "powershell.log",
        "setup-check.txt",
        "build.log",
        "doctor-before.json",
        "doctor-before.txt",
        "doctor-after.json",
        "doctor-after.txt",
        "policy-before.json",
        "policy-before.txt",
        "policy-after.json",
        "policy-after.txt",
    ];
    let mut artefacts: Vec<String> = candidates
        .iter()
        .filter(|name| **name == "summary.json" || dir.join(name).is_file())
        .map(|name| (*name).to_owned())
        .collect();
    artefacts.extend(collected_files(&dir.join("vm"), summary.tests_started));
    summary.artefacts = artefacts;
    // The warning goes before `latest` is made from this summary.json, and comes back if not.
    let stale = summary.warnings.iter().position(|warning| warning.starts_with(STALE_PREFIX));
    let stale = stale
        .map(|at| (at, std::mem::replace(&mut summary.warnings[at], STALE_REPLACED.to_owned())));
    let write_summary = |summary: &Summary| {
        let text = serde_json::to_string_pretty(summary)
            .map_err(|error| format!("summary.json could not be built: {error}"))?;
        fs::write(dir.join("summary.json"), text)
            .map_err(|error| format!("summary.json could not be written: {error}"))
    };
    let put_back = |summary: &mut Summary| {
        if let Some((at, warning)) = &stale {
            summary.warnings[*at].clone_from(warning);
        }
    };
    let written = junit.and_then(|()| write_summary(summary));
    if let Err(problem) = written {
        put_back(summary);
        summary.result = RunResult::Failed;
        summary.reason = Some(match summary.reason.take() {
            Some(reason) => format!("{reason}; {problem}"),
            None => problem,
        });
        // junit.xml may have been written before summary.json failed: it must fail too, or go.
        let junit = rewrite_junit(
            &dir.join("junit.xml"),
            &report::junit(&suite, &junit_cases(summary)),
            |path, xml| fs::write(path, xml),
        );
        let latest = match host.remove_latest(root) {
            Ok(()) => String::from("latest was removed: this run's files are incomplete"),
            Err(error) => {
                stale_latest(root, &format!("this run's files are incomplete, and {error}"))
            }
        };
        // What became of `latest` comes first: the last line of the output starts with it.
        return match junit {
            Some(junit) => format!("{latest}; {junit}"),
            None => latest,
        };
    }
    match host.link_latest(root, dir) {
        Ok(how) => format!("latest: {} ({how})", root.join("latest").display()),
        // What is there now may be an older run's link or part of a copy of this run.
        Err(error) => {
            let mut said = match host.remove_latest(root) {
                Ok(()) => format!("there is no latest: it could not be made ({error})"),
                Err(second) => {
                    stale_latest(root, &format!("it could not be made ({error}), and {second}"))
                }
            };
            if stale.is_some() {
                put_back(summary);
                if let Err(problem) = write_summary(summary) {
                    let _ = write!(
                        said,
                        "; {problem}, so the run's summary.json says that latest was replaced, \
                         which it was not"
                    );
                }
            }
            said
        }
    }
}

/// The one-screen summary.
pub(crate) fn render(summary: &Summary, dir: &Path, latest: &str) -> String {
    // Only a variant run names a variant: the first line of every other run is as it was.
    let variant = summary
        .variant
        .as_deref()
        .map(|name| format!(", variant {}", scrub(name)))
        .unwrap_or_default();
    let mut text = format!(
        "vm-test: suite {}, filter {}{variant}, VM {}, checkpoint {}, Windows build {}\n",
        summary.suite.as_deref().unwrap_or("none"),
        summary.filter.as_deref().unwrap_or("none"),
        quote(&summary.vm.name),
        quote(&summary.vm.checkpoint),
        // The build number is the guest's own answer.
        scrub(summary.windows_build.as_deref().unwrap_or("unknown")),
    );
    let short = |text: &str| scrub_short(text, 160);
    for step in &summary.steps {
        let label = match step.result {
            StepResult::Ok => "ok",
            StepResult::Failed => "FAILED",
            StepResult::Skipped => "skipped",
        };
        let detail = match &step.variant {
            Some(round) => format!("{round}: {}", step.detail),
            None => step.detail.clone(),
        };
        let _ = writeln!(text, "  {label:<8} {:<9} {}", step.name, short(&detail));
    }
    let count = |result: TestResult| summary.tests.iter().filter(|t| t.result == result).count();
    for test in summary.tests.iter().filter(|test| test.result != TestResult::Skipped) {
        let label = match test.result {
            TestResult::Passed => "passed",
            TestResult::Failed => "FAILED",
            TestResult::Error => "ERROR",
            TestResult::Skipped => "skipped",
        };
        let _ = writeln!(
            text,
            "  {label:<8} {:<9} {:>6.1} s  {}",
            test.id,
            test.duration_s,
            short(test.message.as_deref().unwrap_or(""))
        );
    }
    let skipped = count(TestResult::Skipped);
    if skipped > 0 {
        let _ =
            writeln!(text, "  ({skipped} selected tests are not implemented yet and were skipped)");
    }
    for warning in &summary.warnings {
        let _ = writeln!(text, "  warning: {}", short(warning));
    }
    let verdict = if summary.passed() { "PASSED" } else { "FAILED" };
    let _ = write!(
        text,
        "{verdict}{}: {} passed, {} failed, {} errors, {skipped} skipped in {:.0} s.\nResults: {}\n{latest}",
        summary.reason.as_deref().map(|reason| format!(" ({})", short(reason))).unwrap_or_default(),
        count(TestResult::Passed),
        count(TestResult::Failed),
        count(TestResult::Error),
        summary.duration_s,
        dir.display(),
        // What became of `latest` can quote an error from Windows.
        latest = scrub(latest),
    );
    text
}

/// The real host.
struct RealHost {
    started: Instant,
    /// `powershell.log` of the run, for the junction call.
    log: PathBuf,
}

impl Host for RealHost {
    fn now(&self) -> Duration {
        self.started.elapsed()
    }

    fn utc_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| i64::try_from(since.as_millis()).unwrap_or(i64::MAX))
    }

    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }

    fn build(&self, log: &Path) -> Result<Built, String> {
        vm_build::build(log)
    }

    fn probe(&self, program: &Path, args: &[String], stdout: &Path, stderr: &Path) -> ProbeRun {
        let mut command = Command::new(program);
        command.args(args);
        match process::run_bounded(&mut command, HOST_PROBE_TIMEOUT, 16 * 1024 * 1024) {
            Ok(ran) => {
                let out = ran.stdout.text();
                let err = ran.stderr.text();
                let _ = fs::write(stdout, &out);
                let _ = fs::write(stderr, &err);
                let last =
                    err.lines().rev().find(|line| !line.trim().is_empty()).map(str::to_owned);
                match ran.ended {
                    Ended::Exited { code } => ProbeRun {
                        code,
                        stdout: out,
                        error: if code == Some(0) { None } else { last },
                    },
                    Ended::TimedOut => {
                        // The kill script is a PowerShell call: its report goes with the others.
                        if let Some(kill) = &ran.kill {
                            let entry = format!(
                                "=== {} on the host timed out after {} s; its process tree was \
                                 ended: {kill}\n\n",
                                program.display(),
                                HOST_PROBE_TIMEOUT.as_secs()
                            );
                            if let Ok(mut file) =
                                fs::OpenOptions::new().create(true).append(true).open(&self.log)
                            {
                                let _ = file.write_all(entry.as_bytes());
                            }
                        }
                        ProbeRun {
                            code: None,
                            stdout: out,
                            error: Some(format!(
                                "no result within {} s; it was ended",
                                HOST_PROBE_TIMEOUT.as_secs()
                            )),
                        }
                    }
                }
            }
            Err(error) => ProbeRun { code: None, stdout: String::new(), error: Some(error) },
        }
    }

    fn link_latest(&self, root: &Path, run: &Path) -> Result<&'static str, String> {
        let powershell = WindowsPowerShell::new();
        link_latest(&Recorder::new(&powershell, self.log.clone()), root, run)
    }

    fn remove_latest(&self, root: &Path) -> Result<(), String> {
        remove_latest(&root.join("latest"))
    }
}

/// Points `root/latest` at `run`: a directory junction on Windows, which needs no administrator
/// rights or developer mode; a copy where that fails.
pub(crate) fn link_latest(
    runner: &dyn Runner,
    root: &Path,
    run: &Path,
) -> Result<&'static str, String> {
    let latest = root.join("latest");
    remove_latest(&latest)?;
    if cfg!(windows) && call::<Linked>(runner, &vm_actions::junction(&latest, run)).is_ok() {
        return Ok("junction");
    }
    copy_dir(run, &latest).map(|()| "copy")
}

/// Removes `latest`: only the link if it is a junction or symbolic link, never what it points to.
pub(crate) fn remove_latest(latest: &Path) -> Result<(), String> {
    let removed = match fs::symlink_metadata(latest) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => Err(error),
        Ok(metadata) if metadata.file_type().is_symlink() => {
            fs::remove_dir(latest).or_else(|_| fs::remove_file(latest))
        }
        Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(latest),
        Ok(_) => fs::remove_file(latest),
    };
    removed.map_err(|error| format!("could not remove {}: {error}", latest.display()))
}

/// Copies the folder `from` to `to`, which must not exist.
fn copy_dir(from: &Path, to: &Path) -> Result<(), String> {
    let fail =
        |path: &Path, error: std::io::Error| format!("could not copy {}: {error}", path.display());
    fs::create_dir(to).map_err(|error| fail(to, error))?;
    for entry in fs::read_dir(from).map_err(|error| fail(from, error))? {
        let entry = entry.map_err(|error| fail(from, error))?;
        let kind = entry.file_type().map_err(|error| fail(&entry.path(), error))?;
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else if kind.is_file() {
            fs::copy(entry.path(), &target).map_err(|error| fail(&entry.path(), error))?;
        }
    }
    Ok(())
}

/// `cargo xtask vm-test`. `variant` is the value of `--variant`, if it was given.
pub(crate) fn main(
    suite: Option<Suite>,
    filter: Option<&str>,
    variant: Option<&str>,
    config_path: &Path,
) -> ExitCode {
    let selection = match catalog::select(suite, filter) {
        Ok(selection) => selection,
        Err(error) => {
            eprintln!("vm-test: {}", scrub(&error.to_string()));
            return ExitCode::from(2);
        }
    };
    // A usage error, like a filter that selects nothing: nothing is read or removed.
    if variant.is_some()
        && let Some(problem) = variant_problem(suite, &selection)
    {
        eprintln!("vm-test: {}", scrub(&problem));
        return ExitCode::from(2);
    }
    let root = vm_build::workspace_root().join("target").join("vm-results");
    // A run that ends before it has a folder of its own removes `latest` too, so that an older
    // run is not read as this one's result.
    let stop = |message: String| {
        let removed = match remove_latest(&root.join("latest")) {
            Ok(()) => String::from("latest was removed"),
            Err(error) => stale_latest(&root, &error),
        };
        // The message can quote Windows (an I/O error, a path from the configuration file).
        eprintln!("vm-test: {}", scrub(&format!("{message} ({removed})")));
        ExitCode::FAILURE
    };
    if selection.run.is_empty() {
        let ids: Vec<&str> = selection.not_implemented.iter().map(|entry| entry.id).collect();
        return stop(format!(
            "nothing to run: {} not implemented yet. Nothing was changed.",
            ids.join(", ")
        ));
    }
    let config = match config::load(config_path) {
        Ok(config) => config,
        Err(error) => return stop(error.to_string()),
    };
    // A variant that xtask.toml does not name ends the run here, before it has a folder. The
    // archive itself is checked by the run's `archive` step, before the VM is touched.
    if let Some(name) = variant
        && let Err(problem) = variant_of(&config, name)
    {
        return stop(format!("{problem}. Nothing was changed."));
    }
    let started = Instant::now();
    let opening = RealHost { started, log: PathBuf::new() };
    // `latest` goes as soon as the run has a folder and before anything touches the VM.
    let (dir, stale) = match open_run(&opening, &root, opening.utc_ms()) {
        Ok(opened) => opened,
        Err(error) => return stop(error),
    };
    let host = RealHost { started, log: dir.join("powershell.log") };
    let plan = Plan {
        suite,
        filter: filter.map(str::to_owned),
        variant: variant.map(str::to_owned),
        selection,
    };
    let powershell = WindowsPowerShell::new();
    let recorder = Recorder::new(&powershell, dir.join("powershell.log"));
    // A `latest` that could not be removed is written to harness.log, to stderr and to
    // summary.json's warnings by the run.
    let mut summary = run(&recorder, &host, &config, &plan, &dir, true, stale.as_deref());
    let latest = finish(&host, &root, &dir, &mut summary);
    println!("{}", render(&summary, &dir, &latest));
    if summary.passed() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

#[cfg(test)]
mod tests;
