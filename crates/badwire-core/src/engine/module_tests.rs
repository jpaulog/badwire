// SPDX-License-Identifier: MIT OR Apache-2.0
//! Tests of task M1-03: the modules `delay`, `loss` and `blackhole` inside
//! an engine, built by the factory from the settings of a rule
//! (`Command::RuleAdd`), on the virtual clock. Each module's own tests,
//! with no engine, are in its file under `crate::modules`.
//!
//! The statistical tests run at least 100,000 packets with a fixed seed.
//! Their tolerances come from the sample size, by the formula each states,
//! and were not tuned (specification, section 12, Tier 1).

use super::testing::{Rig, packet, rule, udp4};
use crate::{
    Command, Count, Counters, Direction, EngineConfig, ModuleSettings, PortRange, Predicate, Rule,
};

/// The length of a test packet from `testing::udp4`.
const LEN: u64 = 44;

fn count(packets: u64, bytes: u64) -> Count {
    Count { packets, bytes }
}

fn port(dport: u16) -> Predicate {
    Predicate { remote_ports: Some(PortRange::new(dport, dport).unwrap()), ..Predicate::default() }
}

/// An engine with seed `seed` and one rule, identity 1, that claims every
/// packet and runs `chain`, added through `Command::RuleAdd`.
fn rig_with(chain: Vec<ModuleSettings>, seed: u64) -> Rig {
    let mut rig = Rig::with(EngineConfig::default(), seed);
    assert!(rig.apply(Command::RuleAdd(Rule { chain, ..rule(1, 0) }), 0).is_ok());
    rig
}

// --- blackhole ---------------------------------------------------------

#[test]
fn a_blackhole_drops_every_packet_at_once_and_the_engine_counts_it() {
    let mut rig = rig_with(vec![ModuleSettings::Blackhole], 1);
    for tag in 1..=3 {
        rig.send(tag, 10);
    }
    assert_eq!(rig.next_deadline(), Some(10), "the spent buffers are due at once");
    assert_eq!(rig.poll(10), (vec![], vec![1, 2, 3]));
    let dropped =
        Counters { matched: count(3, 3 * LEN), dropped: count(3, 3 * LEN), ..Counters::default() };
    assert_eq!(rig.stats().rules()[0].up, dropped);
    assert_eq!(rig.stats().modules(0)[0].up, dropped);
    assert_eq!(rig.next_deadline(), None);
}

#[test]
fn a_blackhole_after_another_module_drops_what_reaches_it() {
    // A rule with a port picks the packets; the blackhole drops only those.
    let mut rig = Rig::new();
    let picky = Rule { predicate: port(53), chain: vec![ModuleSettings::Blackhole], ..rule(1, 0) };
    assert!(rig.apply(Command::RuleAdd(picky), 0).is_ok());
    rig.send(1, 0);
    rig.ingest(packet(&udp4(5_000, 80, 2), Direction::Outbound, 0), 0);
    assert_eq!(rig.poll(0), (vec![2], vec![1]), "port 80 passes, port 53 is dropped");
}

#[test]
fn a_blackhole_drops_all_of_100_000_packets() {
    // Not statistical: a blackhole has no randomness. The count is exact.
    const PACKETS: u64 = 100_000;
    let mut rig = rig_with(vec![ModuleSettings::Blackhole], 0xB1AC);
    let mut sent = 0_usize;
    let mut spent = 0_usize;
    for step in 0..PACKETS {
        rig.send(0, step * 1_000);
        let (out, gone) = rig.poll(step * 1_000);
        sent += out.len();
        spent += gone.len();
    }
    assert_eq!((sent, spent), (0, 100_000));
    let rule = rig.stats().rules()[0].up;
    assert_eq!(rule.matched, count(PACKETS, PACKETS * LEN));
    assert_eq!(rule.dropped, count(PACKETS, PACKETS * LEN));
    assert_eq!(rule.passed, Count::default());
}
