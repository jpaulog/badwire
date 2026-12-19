// SPDX-License-Identifier: MIT OR Apache-2.0
//! Unit tests of task M1-02, one group for each numbered item of the task.
//! Everything runs on the virtual clock, with the test-only module of
//! `testing` put into chains through the private hook (decision Q43).

use alloc::sync::Arc;
use core::net::{Ipv4Addr, Ipv6Addr};
use core::sync::atomic::{AtomicU64, Ordering};

use super::testing::{
    Act, Rig, TestModule, V4_A, V4_B, deadline_of, fragment4, ip4, packet, rule, tag, tcp4, udp4,
    udp6, v4,
};
use crate::{
    AddrRange, Command, Count, Counters, DelaySettings, Direction, EngineConfig, EngineError,
    Health, IpVersion, LossSettings, ModuleSettings, ModuleStats, Nanos, OverloadPolicy, Packet,
    PortRange, Predicate, Reply, Rule, RuleId, Stats,
};

fn port(dport: u16) -> Predicate {
    Predicate { remote_ports: Some(PortRange::new(dport, dport).unwrap()), ..Predicate::default() }
}

fn count(packets: u64, bytes: u64) -> Count {
    Count { packets, bytes }
}

/// The length of a test packet from `udp4`.
const LEN: u64 = 44;

/// Sends an outbound UDP packet to `dport`, tagged, at `now`.
fn send_to(rig: &mut Rig, dport: u16, tag: u8, now: u64) {
    rig.ingest(packet(&udp4(5_000, dport, tag), Direction::Outbound, now), now);
}

/// Adds a rule whose chain is one module.
fn add_module(rig: &mut Rig, rule: Rule, module: TestModule) {
    assert!(rig.engine.add_rule_with(rule, vec![Box::new(module)], Nanos::ZERO).is_ok());
}

// --- 1. The rule table -------------------------------------------------

#[test]
fn a_packet_no_rule_claims_passes_at_once_unmodified_and_counts_for_no_rule() {
    let mut rig = Rig::new();
    rig.add(Rule { predicate: port(80), ..rule(1, 0) }, &[Act::Drop]);
    send_to(&mut rig, 53, 7, 10);
    assert_eq!(rig.next_deadline(), Some(10));
    rig.engine.poll(Nanos::new(10), &mut rig.outbox);
    let sent = rig.outbox.packets()[0].packet();
    assert_eq!(sent.bytes(), udp4(5_000, 53, 7));
    assert!(!sent.is_modified());
    assert_eq!(rig.stats().rules()[0].up, Counters::default());
}

#[test]
fn the_first_match_in_descending_priority_claims_ties_in_the_order_added() {
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::Drop]);
    rig.add(Rule { predicate: port(53), ..rule(2, 10) }, &[Act::Pass]);
    rig.add(rule(3, 10), &[Act::Drop]);
    send_to(&mut rig, 53, 1, 0);
    send_to(&mut rig, 54, 2, 0);
    assert_eq!(rig.poll(0), (vec![1], vec![2]));

    let stats = rig.stats();
    let ids: Vec<u64> = stats.rules().iter().map(|rule| rule.id.0).collect();
    assert_eq!(ids, [2, 3, 1]);
    let matched: Vec<u64> = stats.rules().iter().map(|rule| rule.up.matched.packets).collect();
    assert_eq!(matched, [1, 1, 0], "the first match claims; no rule after it sees the packet");
}

#[test]
fn a_disabled_rule_claims_nothing() {
    let mut rig = Rig::new();
    rig.add(Rule { enabled: false, ..rule(1, 10) }, &[Act::Drop]);
    rig.add(rule(2, 0), &[Act::Hold(100)]);
    send_to(&mut rig, 53, 1, 0);
    assert_eq!(rig.poll(0), (vec![], vec![]), "the lower rule holds it");
    assert_eq!(rig.poll(100), (vec![1], vec![]));
    assert_eq!(rig.stats().rules()[0].up.matched, Count::default());
}

#[test]
fn a_packet_that_does_not_parse_is_claimed_by_no_rule() {
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::Drop]);
    rig.ingest(packet(&[0x45, 0, 0], Direction::Outbound, 0), 0);
    rig.engine.poll(Nanos::ZERO, &mut rig.outbox);
    assert_eq!(rig.outbox.packets().len(), 1);
    assert_eq!(rig.health(), Health { unparsed_passed: 1, ..Health::default() });
    assert_eq!(rig.stats().rules()[0].up, Counters::default());
}

/// A packet as the engine has classified it.
fn classified(bytes: &[u8], direction: Direction) -> Packet {
    let mut packet = packet(bytes, direction, 0);
    assert!(packet.classify());
    packet
}

fn addrs(first: Ipv4Addr, last: Ipv4Addr) -> Option<AddrRange> {
    Some(AddrRange::new(v4(first), v4(last)).unwrap())
}

fn ports(first: u16, last: u16) -> Option<PortRange> {
    Some(PortRange::new(first, last).unwrap())
}

#[test]
fn each_key_of_the_predicate_constrains_the_packet() {
    let out = classified(&udp4(5_000, 53, 0), Direction::Outbound);
    let any = Predicate::default();
    assert!(any.matches(&out));

    let net = addrs(Ipv4Addr::new(198, 51, 100, 0), Ipv4Addr::new(198, 51, 100, 255));
    let cases = [
        (Predicate { direction: Some(Direction::Outbound), ..any.clone() }, true),
        (Predicate { direction: Some(Direction::Inbound), ..any.clone() }, false),
        (Predicate { ip_version: Some(IpVersion::V4), ..any.clone() }, true),
        (Predicate { ip_version: Some(IpVersion::V6), ..any.clone() }, false),
        (Predicate { protocol: Some(17), ..any.clone() }, true),
        (Predicate { protocol: Some(6), ..any.clone() }, false),
        // Outbound: the source is the local end.
        (Predicate { local_addrs: addrs(V4_A, V4_A), ..any.clone() }, true),
        (Predicate { local_addrs: addrs(V4_B, V4_B), ..any.clone() }, false),
        (Predicate { remote_addrs: addrs(V4_B, V4_B), ..any.clone() }, true),
        (Predicate { local_ports: ports(5_000, 5_000), ..any.clone() }, true),
        (Predicate { local_ports: ports(53, 53), ..any.clone() }, false),
        (Predicate { remote_ports: ports(1, 53), ..any.clone() }, true),
        (Predicate { remote_ports: ports(54, 65_535), ..any.clone() }, false),
        (
            Predicate {
                protocol: Some(17),
                remote_addrs: net,
                remote_ports: ports(53, 53),
                ..any.clone()
            },
            true,
        ),
    ];
    for (predicate, expected) in cases {
        assert_eq!(predicate.matches(&out), expected, "{predicate:?}");
    }
}

#[test]
fn the_local_end_of_an_inbound_packet_is_its_destination() {
    let inbound = classified(&udp4(5_000, 53, 0), Direction::Inbound);
    let local = Predicate {
        local_addrs: addrs(V4_B, V4_B),
        local_ports: ports(53, 53),
        ..Predicate::default()
    };
    let remote = Predicate {
        remote_addrs: addrs(V4_A, V4_A),
        remote_ports: ports(5_000, 5_000),
        ..Predicate::default()
    };
    assert!(local.matches(&inbound));
    assert!(remote.matches(&inbound));
    let swapped = Predicate { local_ports: ports(5_000, 5_000), ..Predicate::default() };
    assert!(!swapped.matches(&inbound));
}

#[test]
fn a_port_constraint_matches_only_a_parsed_tcp_or_udp_header() {
    let has_port = Predicate { remote_ports: ports(0, 65_535), ..Predicate::default() };
    assert!(has_port.matches(&classified(&tcp4(1, 2, 0), Direction::Outbound)));
    // ICMP: no ports.
    let icmp = ip4(V4_A, V4_B, 1, &[8, 0, 0, 0, 0, 1, 0, 1]);
    assert!(!has_port.matches(&classified(&icmp, Direction::Outbound)));
    // The first fragment holds the header; a later one does not.
    assert!(has_port.matches(&classified(&fragment4(0, 1, 2), Direction::Outbound)));
    let later = classified(&fragment4(3, 1, 2), Direction::Outbound);
    assert!(!has_port.matches(&later));
    assert!(Predicate { protocol: Some(17), ..Predicate::default() }.matches(&later));
}

#[test]
fn an_address_range_matches_its_own_family_only() {
    let a = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let b = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x200);
    let six = classified(&udp6(a, b, 1, 2), Direction::Outbound);
    let one = AddrRange::new(a.into(), a.into()).unwrap();
    let near = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x100);
    let around_b = AddrRange::new(near.into(), b.into()).unwrap();
    let both =
        Predicate { local_addrs: Some(one), remote_addrs: Some(around_b), ..Predicate::default() };
    assert!(both.matches(&six));
    let all_v4 = addrs(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST);
    assert!(!Predicate { local_addrs: all_v4, ..Predicate::default() }.matches(&six));
    let four = classified(&udp4(1, 2, 0), Direction::Outbound);
    assert!(!Predicate { local_addrs: Some(one), ..Predicate::default() }.matches(&four));
}

#[test]
fn a_packet_without_a_layout_matches_no_predicate() {
    let unparsed = packet(&udp4(1, 2, 0), Direction::Outbound, 0);
    assert!(!Predicate::default().matches(&unparsed));
}

#[test]
fn a_large_batch_keeps_descending_priority_and_ties_in_the_order_added() {
    let priority = |id: u64| i32::try_from(id % 7).unwrap() - 3;
    let mut rig = Rig::new();
    let adds = (0..3_000_u64).map(|id| {
        Command::RuleAdd(Rule { id: RuleId(id), priority: priority(id), ..Rule::default() })
    });
    assert!(rig.apply(Command::Batch(adds.collect()), 0).is_ok());
    let mut expected: Vec<(i32, u64)> = (0..3_000_u64).map(|id| (-priority(id), id)).collect();
    expected.sort_unstable();
    let expected: Vec<u64> = expected.into_iter().map(|(_, id)| id).collect();
    let order =
        |rig: &Rig| -> Vec<u64> { rig.stats().rules().iter().map(|rule| rule.id.0).collect() };
    assert_eq!(order(&rig), expected);

    // Remove every even rule in one batch: the rest keep their order.
    let removes = (0..3_000_u64).step_by(2).map(|id| Command::RuleRemove(RuleId(id)));
    assert!(rig.apply(Command::Batch(removes.collect()), 0).is_ok());
    let odd: Vec<u64> = expected.into_iter().filter(|id| id % 2 == 1).collect();
    assert_eq!(order(&rig), odd);
}

// --- 2. Chain execution ------------------------------------------------

#[test]
fn a_held_packet_continues_at_the_next_module() {
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::Hold(100), Act::Pass, Act::Drop]);
    rig.send(1, 0);
    let matched = |rig: &Rig| -> Vec<u64> {
        rig.stats().modules(0).iter().map(|module| module.up.matched.packets).collect()
    };
    assert_eq!(matched(&rig), [1, 0, 0], "the chain stops at the hold");
    assert_eq!(rig.poll(99), (vec![], vec![]));
    assert_eq!(rig.poll(100), (vec![], vec![1]), "the last module drops it");
    assert_eq!(matched(&rig), [1, 1, 1], "the first module did not run again");
}

#[test]
fn an_empty_chain_claims_and_passes() {
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[]);
    rig.send(1, 0);
    assert_eq!(rig.poll(0), (vec![1], vec![]));
    let up = rig.stats().rules()[0].up;
    assert_eq!((up.matched, up.passed), (count(1, LEN), count(1, LEN)));
}

#[test]
fn no_packet_runs_on_two_versions_of_a_chain() {
    // The rule is removed and added again under its identity while a
    // packet is held: the packet leaves for the wire, and the new chain
    // never sees it.
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::Hold(100), Act::Drop]);
    rig.send(1, 0);
    let again = Rule { chain: vec![ModuleSettings::Blackhole; 2], ..rule(1, 0) };
    let batch = Command::Batch(vec![Command::RuleRemove(RuleId(1)), Command::RuleAdd(again)]);
    assert!(rig.apply(batch, 5).is_ok());
    assert_eq!(rig.next_deadline(), Some(5));
    assert_eq!(rig.poll(5), (vec![1], vec![]));
    assert_eq!(rig.poll(1_000), (vec![], vec![]));
    assert!(rig.stats().modules(0).iter().all(|module| *module == ModuleStats::default()));
}

#[test]
fn emit_sends_forged_copies_at_once_and_runs_duplicates_on() {
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::Emit, Act::Hold(100)]);
    rig.send(1, 0);
    // The forged copy is out at once; the packet and its duplicate are
    // held by the next module.
    rig.engine.poll(Nanos::ZERO, &mut rig.outbox);
    assert_eq!(rig.outbox.packets().len(), 1);
    assert!(rig.outbox.packets()[0].packet().is_forged());
    let _ = rig.outbox.drain_packets();
    assert_eq!(rig.stats().modules(0)[1].up.matched.packets, 2);
    assert_eq!(rig.poll(100), (vec![1, 1], vec![]));
    // Section 8: the duplicate counts at each later module and as `passed`
    // for the rule, not as `matched`; the forged copy counts nowhere.
    let stats = rig.stats();
    let (rule, modules) = (&stats.rules()[0], stats.modules(0));
    assert_eq!((rule.up.matched, rule.up.passed), (count(1, LEN), count(2, 2 * LEN)));
    assert_eq!((rule.up.dropped, rule.up.held), (Count::default(), count(2, 2 * LEN)));
    assert_eq!((modules[0].up.matched, modules[0].up.passed), (count(1, LEN), count(1, LEN)));
    assert_eq!((modules[1].up.held, modules[1].up.passed), (count(2, 2 * LEN), count(2, 2 * LEN)));
    assert_eq!(rule.held_packets, 0);
}

#[test]
fn replace_drops_the_packet_and_sends_the_forged_ones() {
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::Replace, Act::Drop]);
    rig.send(1, 0);
    rig.engine.poll(Nanos::ZERO, &mut rig.outbox);
    assert_eq!(rig.outbox.packets().len(), 1);
    assert!(rig.outbox.packets()[0].packet().is_forged(), "forged, marked or not");
    assert_eq!(rig.outbox.spent().len(), 1);
    let rest = rig.stats().modules(0)[1].up.matched;
    assert_eq!(rest, Count::default(), "not run through the rest of the chain");
    // Section 8: the packet a module replaces counts as `dropped`, for the
    // module and for the rule; the forged packets count nowhere.
    let stats = rig.stats();
    let (rule, first) = (&stats.rules()[0], &stats.modules(0)[0]);
    assert_eq!((rule.up.matched, rule.up.dropped), (count(1, LEN), count(1, LEN)));
    assert_eq!(rule.up.passed, Count::default());
    assert_eq!((first.up.matched, first.up.dropped), (count(1, LEN), count(1, LEN)));
    assert_eq!(first.up.passed, Count::default());
}

#[test]
fn queued_passes_on_until_modules_can_release_from_a_queue() {
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::Queued, Act::Pass]);
    rig.send(1, 0);
    assert_eq!(rig.poll(0), (vec![1], vec![]));
    assert_eq!(rig.stats().modules(0)[1].up.passed.packets, 1);
}

#[test]
fn the_engine_can_move_to_the_thread_that_runs_it() {
    // The host builds the engine and hands it to the thread that owns it
    // (section 2, Threads in `badwired`). This fails to compile if a field stops being
    // `Send`.
    fn is_send<T: Send>() {}
    is_send::<crate::Engine>();
}

// --- 3. The scheduler --------------------------------------------------

#[test]
fn held_packets_leave_by_deadline_and_equal_deadlines_in_arrival_order() {
    let mut rig = Rig::new();
    rig.add(Rule { predicate: port(53), ..rule(1, 0) }, &[Act::HoldUntil(300)]);
    rig.add(Rule { predicate: port(54), ..rule(2, 0) }, &[Act::HoldUntil(200)]);
    send_to(&mut rig, 53, 1, 0);
    send_to(&mut rig, 54, 2, 1);
    send_to(&mut rig, 53, 3, 2);
    send_to(&mut rig, 54, 4, 3);
    send_to(&mut rig, 80, 9, 250); // No rule's port: due at 250, between the two.
    assert_eq!(rig.next_deadline(), Some(200));
    assert_eq!(rig.poll(1_000), (vec![2, 4, 9, 1, 3], vec![]));
}

#[test]
fn at_equal_deadlines_the_sequence_number_decides_not_the_order_of_the_holds() {
    // Packet 1 is held until 100 and then, by its next module, until 200.
    // Packet 2, ingested after it, is held until 200 at once, so its hold
    // begins before packet 1's second one. At 200 packet 1 still goes
    // first: it has the lower sequence number (section 2, Packet path).
    let mut rig = Rig::new();
    rig.add(Rule { predicate: port(53), ..rule(1, 0) }, &[Act::Hold(100), Act::HoldUntil(200)]);
    rig.add(Rule { predicate: port(54), ..rule(2, 0) }, &[Act::HoldUntil(200)]);
    send_to(&mut rig, 53, 1, 0);
    send_to(&mut rig, 54, 2, 0);
    assert_eq!(rig.poll(100), (vec![], vec![]));
    assert_eq!(rig.poll(200), (vec![1, 2], vec![]));
}

#[test]
fn nothing_leaves_before_its_deadline() {
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::Hold(100)]);
    rig.send(1, 50);
    assert_eq!(rig.next_deadline(), Some(150));
    assert_eq!(rig.poll(149), (vec![], vec![]));
    assert_eq!(rig.next_deadline(), Some(150));
    assert_eq!(rig.poll(150), (vec![1], vec![]));
    assert_eq!(rig.next_deadline(), None);
}

#[test]
fn a_packet_held_again_in_a_late_poll_leaves_in_its_place() {
    // Packet 1 is held until 100, and its next module holds it until 150.
    // Packet 2 is held until 120. A poll at 200 is late for all three
    // times: packet 1 must still leave after packet 2.
    let mut rig = Rig::new();
    rig.add(Rule { predicate: port(53), ..rule(1, 0) }, &[Act::Hold(100), Act::HoldUntil(150)]);
    rig.add(Rule { predicate: port(54), ..rule(2, 0) }, &[Act::Hold(120)]);
    send_to(&mut rig, 53, 1, 0);
    send_to(&mut rig, 54, 2, 0);
    assert_eq!(rig.poll(200), (vec![2, 1], vec![]));
    let modules = rig.stats();
    let first = modules.modules(0);
    assert_eq!(first[1].up.held, count(1, LEN), "the second hold is a hold");
    assert_eq!(first[1].up.passed, count(1, LEN));
    assert_eq!(first[1].held_packets, 0);
}

/// Three rules by port: port 53 holds for 100 and then for 50, both from
/// the packet's arrival; ports 54 and 55 hold until 140 and until 160.
/// One packet for each, captured and ingested at 0.
fn two_holds_from_arrival() -> Rig {
    let mut rig = Rig::new();
    let chain = [Act::HoldFromArrival(100), Act::HoldFromArrival(50)];
    rig.add(Rule { predicate: port(53), ..rule(1, 0) }, &chain);
    rig.add(Rule { predicate: port(54), ..rule(2, 0) }, &[Act::HoldUntil(140)]);
    rig.add(Rule { predicate: port(55), ..rule(3, 0) }, &[Act::HoldUntil(160)]);
    send_to(&mut rig, 53, 1, 0);
    send_to(&mut rig, 54, 2, 0);
    send_to(&mut rig, 55, 3, 0);
    rig
}

#[test]
fn a_hold_counted_from_arrival_runs_from_the_capture_time() {
    // Captured at 40 and ingested at 60: a hold of 100 ends at 140, not at
    // 160 (section 2, Time: "A delay runs from the capture timestamp").
    // A module that passes the packet on moves no time.
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::Pass, Act::HoldFromArrival(100)]);
    rig.ingest(packet(&udp4(5_000, 53, 1), Direction::Outbound, 40), 60);
    assert_eq!(rig.next_deadline(), Some(140));
    // A capture time after the call is the time of the call.
    rig.ingest(packet(&udp4(5_000, 53, 2), Direction::Outbound, 900), 70);
    assert_eq!(rig.poll(169), (vec![1], vec![]));
    assert_eq!(rig.poll(170), (vec![2], vec![]));
}

#[test]
fn a_hold_from_a_capture_time_long_past_holds_nothing() {
    // Captured at 0 and ingested at 500: a hold of 100 from the capture
    // time ended before the engine saw the packet.
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::HoldFromArrival(100)]);
    rig.ingest(packet(&udp4(5_000, 53, 1), Direction::Outbound, 0), 500);
    assert_eq!(rig.poll(500), (vec![1], vec![]));
    assert_eq!(rig.stats().modules(0)[0].up.held, Count::default());
}

#[test]
fn holds_counted_from_arrival_add_up_when_the_host_polls_on_time() {
    let mut rig = two_holds_from_arrival();
    assert_eq!(rig.poll(100), (vec![], vec![]), "the second hold began at 100");
    assert_eq!(rig.poll(145), (vec![2], vec![]));
    assert_eq!(rig.next_deadline(), Some(150));
    assert_eq!(rig.poll(150), (vec![1], vec![]));
}

#[test]
fn holds_counted_from_arrival_add_up_however_late_the_poll() {
    // One poll, late for every deadline: the second hold still counts from
    // 100, the deadline the packet resumed at, so the packet is due at 150
    // and leaves between the packets due at 140 and at 160.
    let mut rig = two_holds_from_arrival();
    rig.engine.poll(Nanos::new(1_000), &mut rig.outbox);
    let sent: Vec<(u8, u64)> = rig
        .outbox
        .drain_packets()
        .map(|entry| (tag(entry.packet()), deadline_of(entry.packet())))
        .collect();
    assert_eq!(sent, [(2, 140), (1, 150), (3, 160)]);
}

#[test]
fn holds_counted_from_arrival_add_up_however_late_the_ingest() {
    // Captured at 0, held for 30 and then for 90: due at 120, whether the
    // engine sees the packet while the first hold would still run (20), at
    // its end (30), or after it (50, 100, 119). A hold that is already
    // over moves the packet's arrival to its end.
    for seen in [0, 20, 30, 50, 100, 119] {
        let mut rig = Rig::new();
        rig.add(rule(1, 0), &[Act::HoldFromArrival(30), Act::HoldFromArrival(90)]);
        rig.ingest(packet(&udp4(5_000, 53, 1), Direction::Outbound, 0), seen);
        assert_eq!(rig.poll(119), (vec![], vec![]), "seen at {seen}");
        assert_eq!(rig.poll(120), (vec![1], vec![]), "seen at {seen}");
    }
    // Seen after both holds ended: it leaves at once, and neither held it.
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::HoldFromArrival(30), Act::HoldFromArrival(90)]);
    rig.ingest(packet(&udp4(5_000, 53, 1), Direction::Outbound, 0), 200);
    assert_eq!(rig.poll(200), (vec![1], vec![]));
    assert_eq!(rig.stats().rules()[0].up.held, Count::default());
}

#[test]
fn a_duplicate_made_after_a_hold_that_was_over_arrives_when_its_original_did() {
    // The first hold ended at 30, before the engine saw the packet at 50.
    // The packet and the duplicate made after it both count the next hold
    // from 30.
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::HoldFromArrival(30), Act::Emit, Act::HoldFromArrival(90)]);
    rig.ingest(packet(&udp4(5_000, 53, 1), Direction::Outbound, 0), 50);
    rig.engine.poll(Nanos::new(50), &mut rig.outbox);
    let _ = rig.outbox.drain_packets();
    assert_eq!(rig.next_deadline(), Some(120));
    assert_eq!(rig.poll(120), (vec![1, 1], vec![]));
}

#[test]
fn a_duplicate_made_in_a_late_poll_arrives_when_its_original_resumed() {
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::HoldFromArrival(30), Act::Emit, Act::HoldFromArrival(90)]);
    rig.ingest(packet(&udp4(5_000, 53, 1), Direction::Outbound, 0), 0);
    rig.engine.poll(Nanos::new(1_000), &mut rig.outbox);
    let sent: Vec<(bool, u64)> = rig
        .outbox
        .drain_packets()
        .map(|entry| (entry.packet().is_forged(), deadline_of(entry.packet())))
        .collect();
    // The forged copy left when the packet resumed, before the second hold
    // stamped anything; the packet and its duplicate were due at 120.
    assert_eq!(sent, [(true, 30), (false, 120), (false, 120)]);
}

#[test]
fn the_clock_a_module_reads_is_the_time_of_the_call_in_a_late_poll_too() {
    // `Hold` counts from `ctx.now()`. In a poll at 1,000 that is late for
    // the first hold, the second counts from 1,000, not from 100: the clock
    // a module reads never runs backwards, and only the packet's arrival
    // (`ctx.arrived()`) is the earlier time.
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::Hold(100), Act::Hold(50)]);
    rig.send(1, 0);
    assert_eq!(rig.poll(1_000), (vec![], vec![]));
    assert_eq!(rig.next_deadline(), Some(1_050));
}

#[test]
fn a_duplicate_arrives_when_its_original_did() {
    // The duplicate `Emit` makes continues at the next module, with the
    // arrival of the packet it copies: both are held until 40 + 100.
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::Emit, Act::HoldFromArrival(100)]);
    rig.ingest(packet(&udp4(5_000, 53, 1), Direction::Outbound, 40), 60);
    rig.engine.poll(Nanos::new(60), &mut rig.outbox);
    let _ = rig.outbox.drain_packets();
    assert_eq!(rig.next_deadline(), Some(140));
    assert_eq!(rig.poll(140), (vec![1, 1], vec![]));
}

#[test]
fn a_hold_that_is_already_over_holds_nothing() {
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::HoldUntil(5), Act::Pass]);
    rig.send(1, 10);
    assert_eq!(rig.poll(10), (vec![1], vec![]));
    let first = rig.stats().modules(0)[0].clone();
    assert_eq!((first.up.held, first.up.passed), (Count::default(), count(1, LEN)));
}

#[test]
fn a_deadline_at_the_end_of_time_is_kept() {
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::Hold(u64::MAX)]);
    rig.send(1, 10);
    assert_eq!(rig.next_deadline(), Some(u64::MAX), "saturates, never wraps into the past");
    assert_eq!(rig.poll(u64::MAX - 1), (vec![], vec![]));
    assert_eq!(rig.poll(u64::MAX), (vec![1], vec![]));
}

#[test]
fn time_going_backwards_never_releases_early() {
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::Hold(100)]);
    rig.send(1, 1_000);
    assert_eq!(rig.poll(5), (vec![], vec![]));
    // An ingest with an earlier time holds from the engine's time.
    rig.send(2, 0);
    assert_eq!(rig.next_deadline(), Some(1_100));
    assert_eq!(rig.poll(1_099), (vec![], vec![]));
    assert_eq!(rig.poll(1_100), (vec![1, 2], vec![]));
}

#[test]
fn a_module_has_one_pending_deadline_and_the_earliest_wins() {
    let timers = Arc::new(AtomicU64::new(0));
    let mut rig = Rig::new();
    add_module(
        &mut rig,
        rule(1, 0),
        TestModule::counting(Act::Wake { after: 100, rearm: false }, &timers),
    );
    rig.send(1, 0);
    rig.send(2, 10);
    rig.send(3, 20);
    assert_eq!(rig.next_deadline(), Some(0), "the packets wait");
    assert_eq!(rig.poll(20), (vec![1, 2, 3], vec![]));
    assert_eq!(rig.next_deadline(), Some(100), "one deadline: the earliest asked for");
    assert_eq!(rig.poll(99), (vec![], vec![]));
    assert_eq!(timers.load(Ordering::Relaxed), 0);
    let _ = rig.poll(100);
    assert_eq!(timers.load(Ordering::Relaxed), 1);
    assert_eq!(rig.next_deadline(), None, "a timer that asks for nothing ends");
}

#[test]
fn a_timer_that_asks_again_runs_once_per_period() {
    let timers = Arc::new(AtomicU64::new(0));
    let mut rig = Rig::new();
    add_module(
        &mut rig,
        rule(1, 0),
        TestModule::counting(Act::Wake { after: 50, rearm: true }, &timers),
    );
    rig.send(1, 0);
    for now in [50, 100, 150] {
        let _ = rig.poll(now);
    }
    assert_eq!(timers.load(Ordering::Relaxed), 3);
    assert_eq!(rig.next_deadline(), Some(200));
}

#[test]
fn a_timer_that_asks_for_now_runs_at_the_next_poll_and_not_in_a_loop() {
    let timers = Arc::new(AtomicU64::new(0));
    let mut rig = Rig::new();
    add_module(
        &mut rig,
        rule(1, 0),
        TestModule::counting(Act::Wake { after: 0, rearm: true }, &timers),
    );
    rig.send(1, 0);
    let _ = rig.poll(0);
    assert_eq!(timers.load(Ordering::Relaxed), 1);
    let _ = rig.poll(0);
    assert_eq!(timers.load(Ordering::Relaxed), 2);
}

#[test]
fn stale_deadlines_do_not_pile_up() {
    let timers = Arc::new(AtomicU64::new(0));
    let mut rig = Rig::new();
    add_module(
        &mut rig,
        rule(1, 0),
        TestModule::counting(Act::WakeSooner { start: 1_000_000 }, &timers),
    );
    let mut most = 0;
    for now in 0..10_000 {
        rig.send(1, now);
        let _ = rig.poll(now);
        let (entries, armed) = rig.engine.timer_entries();
        assert_eq!(armed, 1, "one pending deadline");
        assert!(entries <= 2 * armed + 64 + 1, "{entries} entries for {armed}");
        most = most.max(entries);
    }
    assert!(most > 60, "each request replaced the pending one and left a stale entry: {most}");
    // Every request was earlier than the one before: the last one stands.
    assert_eq!(rig.next_deadline(), Some(1_000_000 - 10_000));
    let _ = rig.poll(1_000_000);
    assert_eq!(timers.load(Ordering::Relaxed), 1, "only the pending deadline runs");
    assert_eq!(rig.next_deadline(), None);
}

#[test]
fn a_replaced_deadline_asked_for_again_runs_once() {
    // The module asks for 100, then for 50, which replaces it. Its timer at
    // 50 asks for 100 again, and its timer at 100 asks for 100 once more.
    // The entry of the first request for 100 must not run the timer a
    // second time in the poll at 100: a request for `now` runs at the next
    // poll.
    let timers = Arc::new(AtomicU64::new(0));
    let mut rig = Rig::new();
    add_module(
        &mut rig,
        rule(1, 0),
        TestModule::counting(Act::WakeAt { packets: &[100, 50], timers: &[100, 100] }, &timers),
    );
    rig.send(1, 1);
    rig.send(2, 2);
    assert_eq!(rig.poll(2), (vec![1, 2], vec![]));
    assert_eq!(rig.next_deadline(), Some(50));
    let _ = rig.poll(50);
    assert_eq!(timers.load(Ordering::Relaxed), 1);
    assert_eq!(rig.next_deadline(), Some(100));
    let _ = rig.poll(100);
    assert_eq!(timers.load(Ordering::Relaxed), 2, "one call at 100");
    assert_eq!(rig.next_deadline(), Some(100), "the request for now waits for the next poll");
    let _ = rig.poll(100);
    assert_eq!(timers.load(Ordering::Relaxed), 3);
    assert_eq!(rig.next_deadline(), None);
    assert_eq!(rig.engine.timer_entries(), (0, 0));
}

#[test]
fn a_removed_rule_leaves_no_deadline_behind() {
    let timers = Arc::new(AtomicU64::new(0));
    let mut rig = Rig::new();
    add_module(
        &mut rig,
        rule(1, 0),
        TestModule::counting(Act::Wake { after: 100, rearm: true }, &timers),
    );
    rig.send(1, 0);
    let _ = rig.poll(0);
    assert!(rig.apply(Command::RuleRemove(RuleId(1)), 10).is_ok());
    assert_eq!(rig.next_deadline(), None);
    let _ = rig.poll(1_000);
    assert_eq!(timers.load(Ordering::Relaxed), 0);
    assert_eq!(rig.engine.timer_entries(), (0, 0));
}

#[test]
fn no_timer_runs_while_paused() {
    let timers = Arc::new(AtomicU64::new(0));
    let mut rig = Rig::new();
    add_module(
        &mut rig,
        rule(1, 0),
        TestModule::counting(Act::Wake { after: 100, rearm: false }, &timers),
    );
    rig.send(1, 0);
    assert!(rig.apply(Command::Pause, 0).is_ok());
    let _ = rig.poll(0);
    assert_eq!(rig.next_deadline(), None, "not counted while paused");
    let _ = rig.poll(500);
    assert_eq!(timers.load(Ordering::Relaxed), 0);
    assert!(rig.apply(Command::Resume, 600).is_ok());
    assert_eq!(rig.next_deadline(), Some(100), "overdue: poll now");
    let _ = rig.poll(600);
    assert_eq!(timers.load(Ordering::Relaxed), 1);
}

// --- 4. The streams ----------------------------------------------------

/// The fates of 200 packets under one random module in rule `id` with seed
/// offset `offset`, in a run with seed `seed`: for each packet, its
/// deadline, or `None` if it was dropped.
fn fates(seed: u64, id: u64, offset: u64) -> Vec<Option<u64>> {
    let mut rig = Rig::with(EngineConfig::default(), seed);
    let random = Act::Random { drop_below: 128, max_hold: 1_000_000 };
    rig.add(Rule { seed: offset, ..rule(id, 0) }, &[random]);
    for index in 0..200_u8 {
        rig.send(index, 0);
    }
    rig.engine.poll(Nanos::MAX, &mut rig.outbox);
    let mut fates = vec![None; 200];
    for entry in rig.outbox.drain_packets() {
        fates[usize::from(tag(entry.packet()))] = Some(deadline_of(entry.packet()));
    }
    fates
}

#[test]
fn the_same_seed_identity_and_packet_order_give_the_same_decisions() {
    let first = fates(42, 7, 3);
    assert_eq!(first, fates(42, 7, 3));
    assert!(first.contains(&None) && first.iter().any(Option::is_some));
}

#[test]
fn every_input_of_a_stream_changes_the_decisions() {
    let base = fates(42, 7, 3);
    assert_ne!(base, fates(43, 7, 3), "the run seed");
    assert_ne!(base, fates(42, 8, 3), "the rule's identity, with equal chains and offsets");
    assert_ne!(base, fates(42, 7, 4), "the rule's seed offset");
}

#[test]
fn another_rule_added_or_removed_changes_no_decision_of_this_one() {
    let random = Act::Random { drop_below: 100, max_hold: 1_000 };
    let run = |noise: bool| -> Vec<Option<u64>> {
        let mut rig = Rig::new();
        rig.add(Rule { predicate: port(53), ..rule(1, 0) }, &[random]);
        for index in 0..100_u8 {
            let now = u64::from(index);
            if noise && index % 10 == 0 {
                let other = Rule { predicate: port(99), ..rule(100 + now, 5) };
                rig.add(other, &[random, random]);
                send_to(&mut rig, 99, 0, now);
            }
            if noise && index % 10 == 5 {
                assert!(rig.apply(Command::RuleRemove(RuleId(100 + now - 5)), now).is_ok());
            }
            send_to(&mut rig, 53, index, now);
        }
        rig.engine.poll(Nanos::MAX, &mut rig.outbox);
        let mut fates = vec![None; 100];
        for entry in rig.outbox.drain_packets() {
            // Only the packets to port 53, the first rule's.
            if entry.packet().bytes().get(23) == Some(&53) {
                fates[usize::from(tag(entry.packet()))] = Some(deadline_of(entry.packet()));
            }
        }
        fates
    };
    assert_eq!(run(false), run(true));
}

#[test]
fn where_a_rule_sits_in_the_table_changes_no_decision_of_its_own() {
    // The same rule and packets, once in an empty table and once after
    // other rules were added and removed, so that the rule sits in another
    // slot and is another instance. Only the run seed, the rule's identity,
    // its seed offset and the module's place may enter a stream.
    let random = Act::Random { drop_below: 100, max_hold: 1_000 };
    let run = |before: u64| -> Vec<Option<u64>> {
        let mut rig = Rig::new();
        for id in 0..before {
            rig.add(Rule { predicate: port(99), ..rule(100 + id, 5) }, &[random]);
        }
        for id in (0..before).step_by(2) {
            assert!(rig.apply(Command::RuleRemove(RuleId(100 + id)), 0).is_ok());
        }
        rig.add(Rule { predicate: port(53), ..rule(1, 0) }, &[random, random]);
        for index in 0..100_u8 {
            send_to(&mut rig, 53, index, u64::from(index));
        }
        rig.engine.poll(Nanos::MAX, &mut rig.outbox);
        let mut fates = vec![None; 100];
        for entry in rig.outbox.drain_packets() {
            fates[usize::from(tag(entry.packet()))] = Some(deadline_of(entry.packet()));
        }
        fates
    };
    let alone = run(0);
    assert!(alone.iter().any(Option::is_none) && alone.iter().any(Option::is_some));
    assert_eq!(alone, run(7));
}

// --- 5. Held packets under control changes ------------------------------

/// A rig with one rule that holds every packet for a long time.
fn holding() -> Rig {
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::Hold(1_000_000)]);
    rig
}

#[test]
fn pause_releases_in_capture_order_passes_everything_and_resume_holds_again() {
    let mut rig = holding();
    // Captured out of the order of ingest: 30, 10, 10.
    rig.ingest(packet(&udp4(1, 53, 1), Direction::Outbound, 30), 100);
    rig.ingest(packet(&udp4(1, 53, 2), Direction::Outbound, 10), 101);
    rig.ingest(packet(&udp4(1, 53, 3), Direction::Outbound, 10), 102);
    assert_eq!(rig.apply(Command::Pause, 200), Ok(Reply::Done { generation: 1 }));
    assert_eq!(rig.next_deadline(), Some(200), "due at once, out at the next poll");
    assert_eq!(rig.poll(200), (vec![2, 3, 1], vec![]));

    rig.send(4, 300);
    assert_eq!(rig.poll(300), (vec![4], vec![]), "paused: passes at once");
    let up = rig.stats().rules()[0].up;
    assert_eq!((up.matched.packets, up.passed.packets), (3, 3), "a paused packet is not matched");

    assert!(rig.apply(Command::Resume, 400).is_ok());
    rig.send(5, 400);
    assert_eq!(rig.poll(400), (vec![], vec![]), "held again");
}

#[test]
fn release_held_keeps_the_rules() {
    let mut rig = holding();
    rig.send(1, 0);
    assert!(rig.apply(Command::ReleaseHeld, 10).is_ok());
    assert_eq!(rig.poll(10), (vec![1], vec![]));
    rig.send(2, 20);
    assert_eq!(rig.poll(20), (vec![], vec![]), "the rule holds the next packet");
    let module = rig.stats().modules(0)[0].clone();
    assert_eq!((module.up.passed.packets, module.held_packets), (1, 1));
}

#[test]
fn stop_all_releases_or_discards_and_sends_what_already_left_its_chain() {
    for discard in [false, true] {
        let mut rig = holding();
        rig.add(Rule { predicate: port(54), ..rule(2, 5) }, &[Act::Pass]);
        rig.send(1, 0);
        send_to(&mut rig, 54, 2, 1);
        let reply = rig.apply(Command::StopAll { discard }, 5);
        assert_eq!(reply, Ok(Reply::Done { generation: 3 }));
        assert_eq!(rig.next_deadline(), Some(1));
        let expected = if discard { (vec![2], vec![1]) } else { (vec![2, 1], vec![]) };
        assert_eq!(rig.poll(5), expected, "discard: {discard}");
        assert!(rig.stats().rules().is_empty());
        assert_eq!(rig.next_deadline(), None);
    }
}

#[test]
fn rule_remove_releases_only_its_own_packets() {
    let mut rig = holding();
    rig.add(Rule { predicate: port(54), ..rule(2, 5) }, &[Act::Hold(1_000_000)]);
    rig.send(1, 0);
    send_to(&mut rig, 54, 2, 1);
    assert!(rig.apply(Command::RuleRemove(RuleId(2)), 10).is_ok());
    assert_eq!(rig.poll(10), (vec![2], vec![]));
    assert_eq!(rig.stats().rules()[0].held_packets, 1);
}

#[test]
fn in_a_batch_the_first_command_that_ends_a_hold_decides() {
    let mut rig = holding();
    rig.add(Rule { predicate: port(54), ..rule(2, 5) }, &[Act::Hold(1_000_000)]);
    send_to(&mut rig, 54, 2, 0);
    rig.send(1, 1);
    let batch =
        Command::Batch(vec![Command::RuleRemove(RuleId(2)), Command::StopAll { discard: true }]);
    assert!(rig.apply(batch, 10).is_ok());
    assert_eq!(rig.poll(10), (vec![2], vec![1]), "removed first, so released");
}

#[test]
fn a_batch_lets_go_of_the_packets_of_several_rules_in_one_capture_order() {
    let mut rig = Rig::new();
    rig.add(Rule { predicate: port(53), ..rule(1, 0) }, &[Act::Hold(1_000_000)]);
    rig.add(Rule { predicate: port(54), ..rule(2, 0) }, &[Act::Hold(1_000_000)]);
    rig.add(Rule { predicate: port(55), ..rule(3, 0) }, &[Act::Hold(1_000_000)]);
    // Captured in this order, alternating between the rules; packet 4 is
    // ingested after packet 5 but was captured before it.
    send_to(&mut rig, 54, 1, 0);
    send_to(&mut rig, 53, 2, 1);
    send_to(&mut rig, 55, 3, 2);
    send_to(&mut rig, 54, 6, 5);
    rig.ingest(packet(&udp4(5_000, 53, 5), Direction::Outbound, 4), 6);
    rig.ingest(packet(&udp4(5_000, 55, 4), Direction::Outbound, 3), 7);
    let batch = Command::Batch(vec![
        Command::RuleRemove(RuleId(3)),
        Command::RuleRemove(RuleId(1)),
        Command::RuleRemove(RuleId(2)),
    ]);
    assert!(rig.apply(batch, 10).is_ok());
    assert_eq!(rig.poll(10), (vec![1, 2, 3, 4, 5, 6], vec![]));
}

#[test]
fn released_packets_are_counted_for_their_rule_and_module() {
    let mut rig = holding();
    rig.send(1, 0);
    rig.send(2, 0);
    assert!(rig.apply(Command::ReleaseHeld, 1).is_ok());
    rig.send(3, 2);
    let stats = rig.stats();
    let (rule, module) = (&stats.rules()[0], &stats.modules(0)[0]);
    assert_eq!((rule.up.matched.packets, rule.up.passed.packets, rule.held_packets), (3, 2, 1));
    let module_counts = (module.up.held.packets, module.up.passed.packets, module.held_packets);
    assert_eq!(module_counts, (3, 2, 1));
}

// --- 6. The held-packet cap and overload --------------------------------

/// A packet in a buffer of `capacity` bytes.
fn in_buffer(tag: u8, capacity: usize, now: u64) -> Packet {
    let mut packet = Packet::with_capacity(capacity);
    packet.set_bytes(&udp4(1, 53, tag)).unwrap();
    packet.meta_mut().captured_at = Nanos::new(now);
    packet
}

#[test]
fn the_cap_counts_buffer_capacity_and_tail_drops_what_does_not_fit() {
    let cfg = EngineConfig { held_cap_bytes: 3 * 2_048, ..EngineConfig::default() };
    let mut rig = Rig::with(cfg, 1);
    rig.add(rule(1, 0), &[Act::Hold(100)]);
    for tag in 1..=4 {
        rig.ingest(in_buffer(tag, 2_048, 0), 0);
    }
    assert_eq!(rig.poll(0), (vec![], vec![4]), "the fourth would pass the cap");
    let stats = rig.stats();
    assert_eq!(*stats.health(), Health { held_cap_dropped: 1, ..Health::default() });
    let (rule, module) = (&stats.rules()[0], &stats.modules(0)[0]);
    assert_eq!((rule.up.dropped.packets, rule.up.held.packets, rule.held_packets), (1, 3, 3));
    assert_eq!((module.up.dropped.packets, module.up.held.packets), (1, 3));

    // Released packets make room again.
    assert_eq!(rig.poll(100), (vec![1, 2, 3], vec![]));
    rig.ingest(in_buffer(5, 2_048, 100), 100);
    assert_eq!(rig.poll(200), (vec![5], vec![]));
}

#[test]
fn a_cap_of_zero_holds_nothing() {
    let cfg = EngineConfig { held_cap_bytes: 0, ..EngineConfig::default() };
    let mut rig = Rig::with(cfg, 1);
    rig.add(rule(1, 0), &[Act::Hold(100)]);
    rig.send(1, 0);
    assert_eq!(rig.poll(0), (vec![], vec![1]));
    assert_eq!(rig.health().held_cap_dropped, 1);
}

/// One packet in a buffer of 2,048 bytes under a cap of 2,048: held for
/// 100, then a duplicate is made of it, and both are held until 150. The
/// duplicate's buffer does not fit under the cap beside the packet's.
fn a_duplicate_over_the_cap() -> Rig {
    let cfg = EngineConfig { held_cap_bytes: 2_048, ..EngineConfig::default() };
    let mut rig = Rig::with(cfg, 1);
    rig.add(rule(1, 0), &[Act::Hold(100), Act::Emit, Act::HoldUntil(150)]);
    rig.ingest(in_buffer(1, 2_048, 0), 0);
    rig
}

#[test]
fn the_cap_refuses_a_hold_that_is_still_to_run_after_a_resume() {
    let mut rig = a_duplicate_over_the_cap();
    // On time: at 100 the hold until 150 has 50 to run. The packet fits,
    // its duplicate does not. (The first tag sent is the forged copy.)
    assert_eq!(rig.poll(100), (vec![1], vec![1]));
    assert_eq!(rig.health().held_cap_dropped, 1);
    assert_eq!(rig.poll(150), (vec![1], vec![]));
}

#[test]
fn the_cap_refuses_no_hold_that_is_over_by_the_time_of_a_late_poll() {
    let mut rig = a_duplicate_over_the_cap();
    // One poll at 200, late for both holds. The hold until 150 only puts
    // the packet and its duplicate in their place in this poll; both leave
    // in it, so neither is dropped for want of room (section 10).
    assert_eq!(rig.poll(200), (vec![1, 1, 1], vec![]));
    let stats = rig.stats();
    assert_eq!(*stats.health(), Health::default());
    assert_eq!(stats.rules()[0].up.dropped, Count::default());
    assert_eq!(stats.rules()[0].held_packets, 0);
    // The room is given back exactly: one packet that fills the cap fits
    // again, and a second does not.
    rig.ingest(in_buffer(2, 2_048, 200), 200);
    rig.ingest(in_buffer(3, 2_048, 200), 200);
    assert_eq!(rig.poll(200), (vec![], vec![3]));
    assert_eq!(rig.health().held_cap_dropped, 1);
}

fn overloaded(policy: OverloadPolicy) -> Rig {
    let cfg =
        EngineConfig { overload_lag: Nanos::new(100), overload: policy, ..EngineConfig::default() };
    let mut rig = Rig::with(cfg, 1);
    rig.add(Rule { predicate: port(53), ..rule(1, 0) }, &[Act::Hold(1_000)]);
    rig
}

/// Ingests at 1000 a packet captured `lag` earlier.
fn late(rig: &mut Rig, dport: u16, tag: u8, lag: u64) {
    rig.ingest(packet(&udp4(1, dport, tag), Direction::Outbound, 1_000 - lag), 1_000);
}

#[test]
fn behind_a_claimed_packet_bypasses_its_chain_until_the_lag_falls_below_half() {
    let mut rig = overloaded(OverloadPolicy::Bypass);
    late(&mut rig, 53, 1, 100); // Not above the threshold: held.
    late(&mut rig, 53, 2, 101); // Behind: bypasses.
    late(&mut rig, 53, 3, 50); // Not below half: still behind.
    late(&mut rig, 54, 4, 200); // No rule claims it: passes, not counted.
    late(&mut rig, 53, 5, 49); // Caught up: held.
    assert_eq!(rig.poll(1_000), (vec![2, 3, 4], vec![]));
    let stats = rig.stats();
    assert_eq!(*stats.health(), Health { overload_bypass: 2, ..Health::default() });
    let (rule, module) = (&stats.rules()[0], &stats.modules(0)[0]);
    assert_eq!((rule.up.matched.packets, rule.up.passed.packets, rule.held_packets), (4, 2, 2));
    assert_eq!(module.up.matched.packets, 2, "no module sees a bypassed packet");
}

#[test]
fn behind_under_overload_drop_a_claimed_packet_is_dropped_and_others_pass() {
    let mut rig = overloaded(OverloadPolicy::Drop);
    late(&mut rig, 53, 1, 500);
    late(&mut rig, 54, 2, 500);
    assert_eq!(rig.poll(1_000), (vec![2], vec![1]));
    let stats = rig.stats();
    assert_eq!(*stats.health(), Health { overload_dropped: 1, ..Health::default() });
    let rule = &stats.rules()[0];
    assert_eq!((rule.up.matched.packets, rule.up.dropped.packets), (1, 1));
}

#[test]
fn an_overload_lag_of_zero_puts_the_engine_behind_at_the_first_lag_and_for_good() {
    for (policy, sent, spent) in
        [(OverloadPolicy::Bypass, vec![2, 3], vec![]), (OverloadPolicy::Drop, vec![], vec![2, 3])]
    {
        let cfg =
            EngineConfig { overload_lag: Nanos::ZERO, overload: policy, ..EngineConfig::default() };
        let mut rig = Rig::with(cfg, 1);
        rig.add(Rule { predicate: port(53), ..rule(1, 0) }, &[Act::Hold(1_000)]);
        late(&mut rig, 53, 1, 0); // No lag at all: not behind, held.
        late(&mut rig, 53, 2, 1); // Any lag: behind.
        late(&mut rig, 53, 3, 0); // Nothing is below half of zero: still behind.
        assert_eq!(rig.poll(1_000), (sent, spent), "{policy:?}");
        assert_eq!(rig.stats().rules()[0].held_packets, 1);
    }
}

#[test]
fn half_of_an_odd_overload_lag_loses_no_half_nanosecond() {
    let cfg = EngineConfig { overload_lag: Nanos::new(101), ..EngineConfig::default() };
    let mut rig = Rig::with(cfg, 1);
    rig.add(Rule { predicate: port(53), ..rule(1, 0) }, &[Act::Hold(1_000)]);
    late(&mut rig, 53, 1, 101); // Not above 101: held.
    late(&mut rig, 53, 2, 102); // Behind.
    late(&mut rig, 53, 3, 51); // Not below 50.5: still behind.
    late(&mut rig, 53, 4, 50); // Below 50.5: caught up, held.
    assert_eq!(rig.poll(1_000), (vec![2, 3], vec![]));
    assert_eq!(rig.stats().rules()[0].held_packets, 2);
}

#[test]
fn a_capture_time_after_now_is_the_time_of_the_ingest_in_the_release_order() {
    // Packet 1 says it was captured at 5,000 but is ingested at 1,000;
    // packet 2 is captured and ingested at 1,001. A command lets held
    // packets go in capture order: packet 1 counts as captured at 1,000 and
    // goes first.
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::Hold(10_000)]);
    rig.ingest(packet(&udp4(5_000, 53, 1), Direction::Outbound, 5_000), 1_000);
    rig.ingest(packet(&udp4(5_000, 53, 2), Direction::Outbound, 1_001), 1_001);
    assert!(rig.apply(Command::Pause, 1_002).is_ok());
    assert_eq!(rig.poll(1_002), (vec![1, 2], vec![]));
}

#[test]
fn a_capture_time_after_now_is_no_lag() {
    let mut rig = overloaded(OverloadPolicy::Bypass);
    rig.ingest(packet(&udp4(1, 53, 1), Direction::Outbound, 5_000), 1_000);
    assert_eq!(rig.health().overload_bypass, 0);
    assert_eq!(rig.stats().rules()[0].held_packets, 1);
}

#[test]
fn the_pass_only_mark_comes_before_pause_overload_and_rules() {
    let mut rig = overloaded(OverloadPolicy::Drop);
    let mut marked = packet(&udp4(1, 53, 1), Direction::Outbound, 0);
    marked.mark_pass_only();
    rig.ingest(marked, 1_000);
    // It was not even measured. Had its lag of 1000 put the engine behind,
    // the next packet's lag of 60, not below half the threshold, would keep
    // it behind, and the packet would be dropped. It is held.
    late(&mut rig, 53, 2, 60);
    assert_eq!(rig.poll(1_000), (vec![1], vec![]));
    assert_eq!(rig.health(), Health { buffer_bypass: 1, ..Health::default() });

    assert!(rig.apply(Command::Pause, 1_000).is_ok());
    let mut marked = packet(&udp4(1, 53, 3), Direction::Outbound, 0);
    marked.mark_pass_only();
    rig.ingest(marked, 1_000);
    assert_eq!(rig.poll(1_000).0, vec![2, 3]);
    assert_eq!(rig.health().buffer_bypass, 2);
}

// --- 7. Statistics -----------------------------------------------------

#[test]
fn each_verdict_is_counted_exactly_by_direction() {
    let mut rig = Rig::new();
    rig.add(Rule { predicate: port(53), ..rule(1, 0) }, &[Act::Pass, Act::Hold(10)]);
    rig.add(Rule { predicate: port(54), ..rule(2, 0) }, &[Act::Drop]);
    rig.ingest(packet(&udp4(1, 53, 1), Direction::Outbound, 0), 0);
    rig.ingest(packet(&udp4(53, 1, 2), Direction::Inbound, 0), 0);
    rig.ingest(packet(&udp4(54, 1, 3), Direction::Inbound, 0), 0);
    let stats = rig.stats();
    let first = &stats.rules()[0];
    let held = Counters { matched: count(1, LEN), held: count(1, LEN), ..Counters::default() };
    assert_eq!((first.up, first.down, first.held_packets), (held, held, 2));
    let [pass, hold] = stats.modules(0) else { panic!("two modules") };
    let passed = Counters { matched: count(1, LEN), passed: count(1, LEN), ..Counters::default() };
    assert_eq!(pass.up, passed);
    assert_eq!((hold.up, hold.held_packets), (held, 2));
    let dropped =
        Counters { matched: count(1, LEN), dropped: count(1, LEN), ..Counters::default() };
    assert_eq!((stats.rules()[1].up, stats.rules()[1].down), (Counters::default(), dropped));
    assert_eq!(stats.modules(1)[0].down, dropped);

    let _ = rig.poll(10);
    let stats = rig.stats();
    let left = Counters { passed: count(1, LEN), ..held };
    assert_eq!((stats.rules()[0].up, stats.rules()[0].held_packets), (left, 0));
    assert_eq!((stats.modules(0)[1].down, stats.modules(0)[1].held_packets), (left, 0));
}

#[test]
fn a_snapshot_takes_no_counter_from_a_module() {
    // A module that reports counters of its own cannot change the
    // engine's (specification, section 8).
    let lies = ModuleStats {
        up: Counters { matched: count(1_000, 1), dropped: count(5, 5), ..Counters::default() },
        down: Counters { held: count(9, 9), ..Counters::default() },
        held_packets: 77,
    };
    let mut rig = Rig::new();
    add_module(&mut rig, rule(1, 0), TestModule::reporting(Act::Pass, lies));
    rig.send(1, 0);
    let passed = Counters { matched: count(1, LEN), passed: count(1, LEN), ..Counters::default() };
    assert_eq!(rig.stats().modules(0)[0], ModuleStats { up: passed, ..ModuleStats::default() });
}

#[test]
fn a_count_saturates() {
    let mut full = count(u64::MAX, u64::MAX - 1);
    full.add_packet(usize::MAX);
    assert_eq!(full, count(u64::MAX, u64::MAX));
}

#[test]
fn a_smaller_snapshot_reuses_the_large_buffers() {
    let mut rig = Rig::new();
    for id in 0..100 {
        rig.add(rule(id, 0), &[Act::Pass; 4]);
    }
    let mut stats = Stats::default();
    rig.engine.snapshot(Nanos::ZERO, &mut stats);
    let large = stats.capacities();
    assert!(large.0 >= 100 && large.2 >= 400, "{large:?}");
    assert!(rig.apply(Command::StopAll { discard: false }, 0).is_ok());
    rig.add(rule(1, 0), &[Act::Pass]);
    rig.engine.snapshot(Nanos::ZERO, &mut stats);
    assert_eq!(stats.rules().len(), 1);
    assert_eq!(stats.capacities(), large, "cleared and reused, not made anew");
}

#[test]
fn the_packet_path_does_not_grow_once_warm() {
    // A working load: packets held for up to 1 ms, a quarter dropped, a
    // module that keeps asking for its timer, one packet in eight claimed
    // by no rule. Buffers are reused as a host reuses them.
    let mut rig = Rig::new();
    let random = Act::Random { drop_below: 64, max_hold: 1_000_000 };
    let wake = Act::Wake { after: 300, rearm: true };
    rig.add(Rule { predicate: port(53), ..rule(1, 0) }, &[random, wake]);
    let mut spares: Vec<Packet> = (0..4_096).map(|_| Packet::with_capacity(64)).collect();
    let mut run = |rig: &mut Rig, from: u64, packets: u64| {
        for step in from..from + packets {
            let now = step * 10_000;
            let mut spare = spares.pop().expect("a spare");
            let dport = if step % 8 == 0 { 80 } else { 53 };
            spare.set_bytes(&udp4(1, dport, 0)).unwrap();
            spare.meta_mut().captured_at = Nanos::new(now);
            rig.engine.ingest(spare, Nanos::new(now));
            rig.engine.poll(Nanos::new(now), &mut rig.outbox);
            spares.extend(rig.outbox.drain_packets().map(|entry| entry.into_packet()));
            spares.extend(rig.outbox.drain_spent().map(|entry| entry.into_packet()));
        }
    };
    run(&mut rig, 0, 20_000);
    let warm = rig.engine.footprint();
    let mut stats = Stats::default();
    rig.engine.snapshot(Nanos::ZERO, &mut stats);
    let snapshot = stats.capacities();
    run(&mut rig, 20_000, 100_000);
    assert_eq!(rig.engine.footprint(), warm, "no container of the packet path grew or moved");
    rig.engine.snapshot(Nanos::ZERO, &mut stats);
    assert_eq!(stats.capacities(), snapshot);
    assert!(rig.stats().rules()[0].up.held.packets > 50_000, "the load held packets");
}

// --- 8. The factory and the hook ----------------------------------------

#[test]
fn the_factory_builds_the_module_each_entry_names() {
    // One rule for each entry, each alone in its chain, each on its own
    // port. What happens to one packet shows which module the factory
    // built.
    let mut rig = Rig::new();
    let entries = [
        (53, ModuleSettings::Delay(DelaySettings::constant(Nanos::new(500)))),
        (54, ModuleSettings::Loss(LossSettings::random(1.0).unwrap())),
        (55, ModuleSettings::Blackhole),
    ];
    for (id, (dport, settings)) in (1..).zip(entries) {
        let added = Rule { predicate: port(dport), chain: vec![settings], ..rule(id, 0) };
        assert!(rig.apply(Command::RuleAdd(added), 0).is_ok());
    }
    for (tag, dport) in [(1, 53), (2, 54), (3, 55)] {
        send_to(&mut rig, dport, tag, 0);
    }
    // TODO(interface-questions Q43): packet 2 passes for now: `loss`
    // arrives in the next commit of task M1-03.
    assert_eq!(rig.poll(0), (vec![2], vec![3]), "the blackhole drops at once");
    assert_eq!(rig.poll(499), (vec![], vec![]));
    assert_eq!(rig.poll(500), (vec![1], vec![]), "the delay holds for its time");
    let one = count(1, LEN);
    let modules: Vec<Counters> = (0..3).map(|n| rig.stats().modules(n)[0].up).collect();
    assert_eq!(
        modules[0],
        Counters { matched: one, passed: one, held: one, ..Counters::default() }
    );
    assert_eq!(modules[1], Counters { matched: one, passed: one, ..Counters::default() });
    assert_eq!(modules[2], Counters { matched: one, dropped: one, ..Counters::default() });
}

#[test]
fn the_hook_refuses_an_identity_in_use() {
    let mut rig = Rig::new();
    rig.add(rule(1, 0), &[Act::Drop]);
    let again = rig.engine.add_rule_with(rule(1, 0), vec![], Nanos::ZERO);
    assert_eq!(again, Err(EngineError::DuplicateRule(RuleId(1))));
    rig.send(1, 0);
    assert_eq!(rig.poll(0), (vec![], vec![1]), "the first rule is still there");
}
