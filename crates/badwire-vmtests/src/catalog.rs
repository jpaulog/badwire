// SPDX-License-Identifier: MIT OR Apache-2.0
//! The VM test catalog of section 12, and how a suite and a filter select tests from it.

use std::fmt;
use std::time::Duration;

/// A test suite of `cargo xtask vm-test --suite`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    /// Quick checks that the harness and the VM work.
    Smoke,
    /// Every test except the soak test.
    Full,
    /// The long-running test.
    Soak,
}

impl Suite {
    /// Every suite.
    pub const ALL: [Suite; 3] = [Suite::Smoke, Suite::Full, Suite::Soak];

    /// The suite's name on the command line and in the results.
    pub fn name(self) -> &'static str {
        match self {
            Self::Smoke => "smoke",
            Self::Full => "full",
            Self::Soak => "soak",
        }
    }

    /// The suite named `name`, if there is one.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|suite| suite.name() == name)
    }
}

impl fmt::Display for Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Where the parts of a test run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parts {
    /// Entirely inside the VM, in `badwire-vmtests`.
    Guest,
    /// Inside the VM, and also from the host across the internal switch, which the harness
    /// runs. The test passes only if both parts pass.
    GuestAndHost,
}

/// One test of the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// The catalog ID, such as `T-SMOKE-1`.
    pub id: &'static str,
    /// What the test covers, from the catalog.
    pub title: &'static str,
    /// The suites the test belongs to.
    pub suites: &'static [Suite],
    /// Whether the test is built yet. A selected test that is not is reported as skipped.
    pub implemented: bool,
    /// Where its parts run.
    pub parts: Parts,
    /// The test loads WinDivert or another driver, or may: `badwire-vmtests` runs it only
    /// after it has shown that it runs inside the test VM whose ID the harness passed
    /// ([`crate::guest`]), and its function takes that proof ([`crate::dispatch`]).
    pub loads_driver: bool,
    /// How long the test's part in the guest may take. The harness stops `badwire-vmtests`
    /// once the limits of the selected, built tests have added up, so a test that hangs (a
    /// driver test inside `WinDivertOpen`, say) does not wait for the hours of its suite.
    pub time_limit: Duration,
}

/// The time limit of a test that is not built yet: a placeholder, set when the test is built.
pub const PLANNED_TIME_LIMIT: Duration = Duration::from_secs(10 * 60);

const FULL: &[Suite] = &[Suite::Full];
const SMOKE: &[Suite] = &[Suite::Smoke, Suite::Full];
const SOAK: &[Suite] = &[Suite::Soak];

/// A catalog entry for a test that is not built yet. It counts as loading a driver: every
/// planned test diverts traffic through WinDivert, calls into it, or installs software that
/// brings its own driver, and a test that does not can say so when it is built.
const fn planned(id: &'static str, title: &'static str, suites: &'static [Suite]) -> Entry {
    Entry {
        id,
        title,
        suites,
        implemented: false,
        parts: Parts::Guest,
        loads_driver: true,
        time_limit: PLANNED_TIME_LIMIT,
    }
}

/// The VM test catalog of section 12, in its order.
pub const CATALOG: &[Entry] = &[
    Entry {
        id: "T-SMOKE-1",
        title: "badwire-probe over loopback in the VM, and from the host to the VM across the \
                internal switch, with no driver",
        suites: SMOKE,
        implemented: true,
        parts: Parts::GuestAndHost,
        loads_driver: false,
        // What the smoke suite always had for its one test.
        time_limit: Duration::from_secs(15 * 60),
    },
    Entry {
        id: "T-DRV-1",
        title: "Driver loads, reports its version, unloads on uninstall",
        suites: FULL,
        implemented: true,
        parts: Parts::Guest,
        loads_driver: true,
        // Its own worst case outside the driver is seven minutes
        // (`drv::WORST_CASE_OUTSIDE_THE_DRIVER`), just under half of it the limit of the doctor
        // run; the rest is for the load, the two opens and the close, which have no limit of
        // their own.
        time_limit: Duration::from_secs(10 * 60),
    },
    Entry {
        id: "T-DRV-2",
        title: "Driver load with the Windows Driver Policy enforcing, for each official \
                WinDivert release",
        suites: FULL,
        implemented: true,
        parts: Parts::Guest,
        loads_driver: true,
        // The limit of one round, for one release: the harness runs `badwire-vmtests` once per
        // round, from its own restore (`drv2`). A round runs CiTool.exe where T-DRV-1 runs
        // doctor, whose limit is longer, so T-DRV-1's room is enough.
        time_limit: Duration::from_secs(10 * 60),
    },
    planned("T-FILT-1", "Filter evaluator against WinDivertHelperEvalFilter", FULL),
    planned("T-PASS-1", "Diverted traffic with an empty chain", FULL),
    planned("T-DELAY-1", "Fixed delay and jitter distributions", FULL),
    planned("T-LOSS-1", "Random loss", FULL),
    planned("T-LOSS-2", "Gilbert-Elliott and four-state loss models", FULL),
    planned("T-BW-1", "Bandwidth, TCP and UDP, each direction", FULL),
    planned("T-BW-2", "Queue limits and AQM modes", FULL),
    planned("T-ORD-1", "Reorder, duplicate, stall, slot", FULL),
    planned("T-CORR-1", "Corrupt with checksum fix and keep", FULL),
    planned("T-CONN-1", "reset, refuse, connect_timeout, icmp, lifetime", FULL),
    planned("T-IDLE-1", "idle_timeout", FULL),
    planned("T-MTU-1", "mtu in each mode", FULL),
    planned("T-DNS-1", "Each dns action", FULL),
    planned("T-APP-1", "Target by pid, path, name, cmdline, service", FULL),
    planned("T-APP-2", "Isolation under 30% loss on the target", FULL),
    planned("T-APP-3", "First-packet race", FULL),
    planned("T-APP-4", "Child started after the rule is on; exclude", FULL),
    planned("T-APP-5", "Rule enabled after a connection is established", FULL),
    planned("T-APP-6", "badwire exec", FULL),
    planned("T-APP-7", "Loopback side; a listening server process as target", FULL),
    planned("T-TGT-1", "target add and rm from CLI, API and Lua on a live flow", FULL),
    planned("T-SCN-1", "Timeline, ramps, triggers, signals, expectations, matrix", FULL),
    planned("T-LUA-1", "Sandbox, budgets, per-packet verdicts, shared store", FULL),
    planned("T-API-1", "Leases, transactions, remote TCP with token and TLS", FULL),
    planned("T-SAFE-1", "Service killed during a blackhole", FULL),
    planned("T-SAFE-2", "Device-wide blackhole with --all-traffic", FULL),
    planned("T-SAFE-3", "Rule ttl, remote lease expiry, engine watchdog", FULL),
    planned("T-SAFE-4", "Backend abort, process kill, shutdown and drain", FULL),
    planned("T-SEND-1", "A send batch with one packet the driver refuses", FULL),
    planned("T-MATRIX", "Core tests across IPv4 and IPv6, TCP and UDP, loopback and switch", FULL),
    planned("T-OFFL-1", "Core tests with offload on and off", FULL),
    planned("T-PERF-1", "Section 11 targets", FULL),
    planned("T-SOAK-1", "One hour of a mixed scenario", SOAK),
    planned("T-COEX-1", "Defender in its default configuration; one VPN client", FULL),
    planned("T-GW-1", "Gateway mode with a second VM routed through the first", FULL),
];

/// The most characters a filter may have.
const FILTER_LIMIT: usize = 32;

/// What a suite and a filter select.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    /// The selected tests that are built, in catalog order.
    pub run: Vec<&'static Entry>,
    /// The selected tests that are not built yet, in catalog order.
    pub not_implemented: Vec<&'static Entry>,
}

/// Why a suite and a filter select nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectError {
    /// Neither a suite nor a filter was given.
    Nothing,
    /// The filter has a character other than an ASCII letter, digit or `-`, or is too long.
    BadFilter(String),
    /// The filter matches no ID of the catalog, or none in the suite.
    NoMatch {
        /// The filter.
        filter: String,
        /// The suite it was applied to, if any.
        suite: Option<Suite>,
    },
}

impl fmt::Display for SelectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Nothing => f.write_str("give --suite smoke|full|soak, --filter <id>, or both"),
            Self::BadFilter(filter) => write!(
                f,
                "the filter {filter:?} is not a test ID: use ASCII letters, digits and '-', at \
                 most {FILTER_LIMIT} characters"
            ),
            Self::NoMatch { filter, suite: Some(suite) } => {
                write!(f, "no test of suite {suite} matches {filter:?}")
            }
            Self::NoMatch { filter, suite: None } => {
                write!(f, "no test of the catalog matches {filter:?}")
            }
        }
    }
}

impl std::error::Error for SelectError {}

/// True if `filter` selects the test `id`: the IDs are equal, or `filter` is a prefix of `id`
/// that ends where a `-` follows (`T-APP` selects `T-APP-1`, not `T-APPX-1`). Letters are
/// compared without regard to case.
pub fn matches(filter: &str, id: &str) -> bool {
    let (filter, id) = (filter.to_ascii_uppercase(), id.to_ascii_uppercase());
    id == filter || id.strip_prefix(&filter).is_some_and(|rest| rest.starts_with('-'))
}

/// Checks that `filter` is safe to put on a command line: ASCII letters, digits and `-`.
pub fn validate_filter(filter: &str) -> Result<(), SelectError> {
    let good = !filter.is_empty()
        && filter.len() <= FILTER_LIMIT
        && filter.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    if good { Ok(()) } else { Err(SelectError::BadFilter(filter.to_owned())) }
}

/// The tests that `suite` and `filter` select. With a suite only, all of its tests; with a filter
/// only, the matching tests of the whole catalog; with both, the matching tests of the suite.
pub fn select(suite: Option<Suite>, filter: Option<&str>) -> Result<Selection, SelectError> {
    if let Some(filter) = filter {
        validate_filter(filter)?;
    }
    if suite.is_none() && filter.is_none() {
        return Err(SelectError::Nothing);
    }
    let chosen: Vec<&'static Entry> = CATALOG
        .iter()
        .filter(|entry| suite.is_none_or(|suite| entry.suites.contains(&suite)))
        .filter(|entry| filter.is_none_or(|filter| matches(filter, entry.id)))
        .collect();
    if chosen.is_empty() {
        return Err(SelectError::NoMatch { filter: filter.unwrap_or_default().to_owned(), suite });
    }
    let (run, not_implemented) = chosen.into_iter().partition(|entry| entry.implemented);
    Ok(Selection { run, not_implemented })
}

/// The catalog entry with the ID `id`, compared without regard to case.
pub fn find(id: &str) -> Option<&'static Entry> {
    CATALOG.iter().find(|entry| entry.id.eq_ignore_ascii_case(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(entries: &[&Entry]) -> Vec<&'static str> {
        entries.iter().map(|entry| entry.id).collect()
    }

    #[test]
    fn ids_are_unique_and_safe_as_filters() {
        for (index, entry) in CATALOG.iter().enumerate() {
            assert!(validate_filter(entry.id).is_ok(), "{}", entry.id);
            assert!(!entry.suites.is_empty(), "{}", entry.id);
            assert!(
                CATALOG[index + 1..].iter().all(|other| other.id != entry.id),
                "{} twice",
                entry.id
            );
        }
    }

    #[test]
    fn smoke_runs_the_smoke_test_and_full_includes_it() {
        let smoke = select(Some(Suite::Smoke), None).unwrap();
        assert_eq!(ids(&smoke.run), ["T-SMOKE-1"]);
        assert!(smoke.not_implemented.is_empty());
        let full = select(Some(Suite::Full), None).unwrap();
        assert_eq!(ids(&full.run), ["T-SMOKE-1", "T-DRV-1", "T-DRV-2"]);
        assert!(full.not_implemented.iter().any(|entry| entry.id == "T-FILT-1"));
        assert!(full.not_implemented.iter().all(|entry| entry.id != "T-SOAK-1"));
        let soak = select(Some(Suite::Soak), None).unwrap();
        assert!(soak.run.is_empty());
        assert_eq!(ids(&soak.not_implemented), ["T-SOAK-1"]);
    }

    #[test]
    fn the_built_tests_are_the_smoke_test_and_the_two_driver_tests() {
        let built: Vec<&str> =
            CATALOG.iter().filter(|entry| entry.implemented).map(|entry| entry.id).collect();
        assert_eq!(built, ["T-SMOKE-1", "T-DRV-1", "T-DRV-2"]);
        // The driver tests load the driver, so they are guarded, run entirely in the VM, and
        // are not in the smoke suite, which loads none.
        for id in ["T-DRV-1", "T-DRV-2"] {
            let drv = find(id).unwrap();
            assert!(drv.loads_driver, "{id}");
            assert_eq!(drv.parts, Parts::Guest, "{id}");
            assert_eq!(drv.suites, [Suite::Full], "{id}");
        }
        let smoke = select(Some(Suite::Smoke), None).unwrap();
        assert!(smoke.run.iter().chain(&smoke.not_implemented).all(|entry| !entry.loads_driver));
        // A filter selects each alone, and their prefix selects both.
        let one = select(None, Some("T-DRV-1")).unwrap();
        assert_eq!((ids(&one.run), one.not_implemented.len()), (vec!["T-DRV-1"], 0));
        let two = select(None, Some("T-DRV-2")).unwrap();
        assert_eq!((ids(&two.run), two.not_implemented.len()), (vec!["T-DRV-2"], 0));
        let both = select(None, Some("T-DRV")).unwrap();
        assert_eq!(ids(&both.run), ["T-DRV-1", "T-DRV-2"]);
        assert!(both.not_implemented.is_empty());
    }

    #[test]
    fn every_test_has_a_time_limit_and_the_built_ones_have_their_own() {
        assert!(CATALOG.iter().all(|entry| entry.time_limit > Duration::ZERO));
        // T-SMOKE-1 keeps the 15 minutes the smoke suite always had.
        assert_eq!(find("T-SMOKE-1").unwrap().time_limit, Duration::from_secs(15 * 60));
        // T-DRV-1 can hang inside WinDivertOpen: its limit is minutes, not the hours of a
        // suite. (That it covers the test's own worst case is checked in `drv`.)
        assert_eq!(find("T-DRV-1").unwrap().time_limit, Duration::from_secs(10 * 60));
        // T-DRV-2's limit is that of one round (`drv`).
        assert_eq!(find("T-DRV-2").unwrap().time_limit, Duration::from_secs(10 * 60));
        // A test that is not built has the placeholder, to be set when it is built.
        assert!(
            CATALOG
                .iter()
                .filter(|entry| !entry.implemented)
                .all(|entry| entry.time_limit == PLANNED_TIME_LIMIT)
        );
    }

    #[test]
    fn a_filter_matches_whole_ids_or_prefixes_at_a_dash() {
        assert!(matches("T-SMOKE-1", "T-SMOKE-1"));
        assert!(matches("t-smoke-1", "T-SMOKE-1"));
        assert!(matches("T-APP", "T-APP-1"));
        assert!(!matches("T-AP", "T-APP-1"));
        assert!(!matches("T-APP-1", "T-APP-10"));
        let apps = select(None, Some("T-APP")).unwrap();
        assert_eq!(apps.not_implemented.len(), 7);
        let one = select(Some(Suite::Smoke), Some("t-smoke-1")).unwrap();
        assert_eq!(ids(&one.run), ["T-SMOKE-1"]);
    }

    #[test]
    fn nothing_selected_is_an_error_that_says_why() {
        assert_eq!(select(None, None), Err(SelectError::Nothing));
        let error = select(Some(Suite::Smoke), Some("T-DRV-1")).unwrap_err();
        assert_eq!(error.to_string(), "no test of suite smoke matches \"T-DRV-1\"");
        let error = select(None, Some("T-NOPE-1")).unwrap_err();
        assert_eq!(error.to_string(), "no test of the catalog matches \"T-NOPE-1\"");
    }

    #[test]
    fn a_filter_that_could_change_a_command_line_is_refused() {
        for bad in ["", "T-SMOKE-1 --out C:\\", "T&calc", "T'x", &"T".repeat(33)] {
            assert!(matches!(select(None, Some(bad)), Err(SelectError::BadFilter(_))), "{bad:?}");
        }
    }

    #[test]
    fn every_test_but_the_smoke_test_loads_a_driver() {
        let without: Vec<&str> =
            CATALOG.iter().filter(|entry| !entry.loads_driver).map(|entry| entry.id).collect();
        assert_eq!(without, ["T-SMOKE-1"]);
        for id in ["T-DRV-1", "T-DRV-2", "T-FILT-1", "T-PASS-1", "T-COEX-1", "T-GW-1"] {
            assert!(find(id).is_some_and(|entry| entry.loads_driver), "{id}");
        }
    }

    #[test]
    fn suites_parse_by_name_only() {
        assert_eq!(Suite::parse("smoke"), Some(Suite::Smoke));
        assert_eq!(Suite::parse("Smoke"), None);
        assert_eq!(Suite::parse("all"), None);
        assert_eq!(find("t-smoke-1").map(|entry| entry.parts), Some(Parts::GuestAndHost));
    }
}
