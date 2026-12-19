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
    Command, Count, Counters, DelaySettings, Direction, EngineConfig, LossSettings, ModuleSettings,
    Nanos, ParamError, PortRange, Predicate, Rule, RuleId, Value,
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
    // A rule with a port picks the packets. Its delay holds them for 10,
    // and the blackhole after it drops them when the hold ends, not before.
    let mut rig = Rig::new();
    let chain = vec![
        ModuleSettings::Delay(DelaySettings::constant(Nanos::new(10))),
        ModuleSettings::Blackhole,
    ];
    let picky = Rule { predicate: port(53), chain, ..rule(1, 0) };
    assert!(rig.apply(Command::RuleAdd(picky), 0).is_ok());
    rig.send(1, 0);
    rig.ingest(packet(&udp4(5_000, 80, 2), Direction::Outbound, 0), 0);
    assert_eq!(rig.poll(0), (vec![2], vec![]), "port 80 passes; port 53 is held");
    assert_eq!(rig.poll(9), (vec![], vec![]));
    assert_eq!(rig.poll(10), (vec![], vec![1]), "dropped when it reaches the blackhole");
    let stats = rig.stats();
    let modules = stats.modules(0);
    assert_eq!((modules[0].up.held, modules[0].up.passed), (count(1, LEN), count(1, LEN)));
    assert_eq!((modules[1].up.matched, modules[1].up.dropped), (count(1, LEN), count(1, LEN)));
    assert_eq!(stats.rules()[0].up.dropped, count(1, LEN));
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

// --- delay -------------------------------------------------------------

fn delay(nanos: u64) -> ModuleSettings {
    ModuleSettings::Delay(DelaySettings::constant(Nanos::new(nanos)))
}

/// Ingests at `now` an outbound UDP packet to port `dport`, tagged `tag`,
/// captured at `captured`.
fn ingest_to(rig: &mut Rig, dport: u16, tag: u8, captured: u64, now: u64) {
    rig.ingest(packet(&udp4(5_000, dport, tag), Direction::Outbound, captured), now);
}

#[test]
fn a_delay_holds_each_packet_for_its_time_from_its_capture() {
    let mut rig = rig_with(vec![delay(100)], 1);
    rig.send(1, 10);
    // Captured at 20 and seen at 50: the delay runs from 20.
    ingest_to(&mut rig, 53, 2, 20, 50);
    assert_eq!(rig.next_deadline(), Some(110));
    assert_eq!(rig.poll(109), (vec![], vec![]));
    assert_eq!(rig.poll(110), (vec![1], vec![]));
    assert_eq!(rig.next_deadline(), Some(120));
    assert_eq!(rig.poll(119), (vec![], vec![]));
    assert_eq!(rig.poll(120), (vec![2], vec![]));
    let two = count(2, 2 * LEN);
    let held = Counters { matched: two, passed: two, held: two, ..Counters::default() };
    assert_eq!(rig.stats().modules(0)[0].up, held);
    assert_eq!(rig.stats().modules(0)[0].held_packets, 0);
}

#[test]
fn a_packet_seen_after_its_delay_has_ended_is_not_delayed_again() {
    let mut rig = rig_with(vec![delay(100)], 1);
    ingest_to(&mut rig, 53, 1, 0, 500);
    assert_eq!(rig.next_deadline(), Some(500), "due at once");
    assert_eq!(rig.poll(500), (vec![1], vec![]));
    let one = count(1, LEN);
    let passed = Counters { matched: one, passed: one, ..Counters::default() };
    assert_eq!(rig.stats().modules(0)[0].up, passed, "no hold began");
}

#[test]
fn a_zero_delay_holds_nothing() {
    let mut rig = rig_with(vec![delay(0)], 1);
    rig.send(1, 40);
    assert_eq!(rig.next_deadline(), Some(40));
    assert_eq!(rig.poll(40), (vec![1], vec![]));
    assert_eq!(rig.stats().modules(0)[0].up.held, Count::default());
}

#[test]
fn a_delay_at_the_limit_of_nanos_holds_until_the_rule_ends() {
    let mut rig = rig_with(vec![ModuleSettings::Delay(DelaySettings::constant(Nanos::MAX))], 1);
    rig.send(1, 5);
    assert_eq!(rig.next_deadline(), Some(u64::MAX), "saturated, not wrapped");
    assert_eq!(rig.poll(u64::MAX - 1), (vec![], vec![]));
    assert_eq!(rig.stats().rules()[0].held_packets, 1);
    // Removing the rule ends its hold: the packet passes at once (§2).
    assert!(rig.apply(Command::RuleRemove(RuleId(1)), u64::MAX - 1).is_ok());
    assert_eq!(rig.poll(u64::MAX - 1), (vec![1], vec![]));
    assert_eq!(rig.next_deadline(), None);
}

#[test]
fn a_delay_at_the_limit_of_nanos_after_another_delay_saturates_too() {
    let mut rig =
        rig_with(vec![delay(10), ModuleSettings::Delay(DelaySettings::constant(Nanos::MAX))], 1);
    rig.send(1, 5);
    assert_eq!(rig.poll(15), (vec![], vec![]));
    assert_eq!(rig.next_deadline(), Some(u64::MAX));
    assert_eq!(rig.poll(u64::MAX), (vec![1], vec![]), "released at the end of time, not before");
}

#[test]
fn a_change_of_time_while_packets_are_held_applies_to_the_next_packets_only() {
    let mut rig = rig_with(vec![delay(100)], 1);
    rig.send(1, 0);
    let ten = Value::Duration(Nanos::new(10));
    assert_eq!(rig.engine.set_param_with(RuleId(1), 0, "time", &ten), Some(Ok(())));
    rig.send(2, 50);
    assert_eq!(rig.next_deadline(), Some(60));
    assert_eq!(rig.poll(60), (vec![2], vec![]), "the new time for the new packet");
    assert_eq!(rig.poll(99), (vec![], vec![]), "the held packet keeps its deadline");
    assert_eq!(rig.poll(100), (vec![1], vec![]));
    // A refused change changes nothing.
    let wrong = Value::Number(0.5);
    assert_eq!(
        rig.engine.set_param_with(RuleId(1), 0, "time", &wrong),
        Some(Err(ParamError::WrongType))
    );
    rig.send(3, 200);
    assert_eq!(rig.next_deadline(), Some(210));
}

// --- delay then delay --------------------------------------------------

/// Three rules on three ports: `delay 30` then `delay 50` on port 53, one
/// `delay 70` on port 54 and one `delay 90` on port 55. A packet captured
/// at 100 is due at 180 on port 53, at 170 on port 54 and at 190 on port
/// 55.
fn rig_with_two_delays() -> Rig {
    let mut rig = Rig::new();
    let rules =
        [(1, 53, vec![delay(30), delay(50)]), (2, 54, vec![delay(70)]), (3, 55, vec![delay(90)])];
    for (id, dport, chain) in rules {
        let added = Rule { predicate: port(dport), chain, ..rule(id, 0) };
        assert!(rig.apply(Command::RuleAdd(added), 0).is_ok());
    }
    rig
}

#[test]
fn two_delays_add_up_when_the_host_polls_on_time() {
    let mut rig = rig_with_two_delays();
    rig.send(1, 100);
    assert_eq!(rig.next_deadline(), Some(130));
    assert_eq!(rig.poll(130), (vec![], vec![]), "the first delay ends, the second begins");
    assert_eq!(rig.next_deadline(), Some(180));
    assert_eq!(rig.poll(179), (vec![], vec![]));
    assert_eq!(rig.poll(180), (vec![1], vec![]));
}

#[test]
fn two_delays_add_up_in_one_poll_late_for_both() {
    // One poll at 1_000, long after every deadline. The packets leave in
    // the order of their deadlines: 170, 180, 190. Had the second delay
    // counted from the poll, packet 1 would still be held; had it counted
    // from the capture time, it would be due at 150 and leave first.
    let mut rig = rig_with_two_delays();
    ingest_to(&mut rig, 55, 3, 100, 100);
    rig.send(1, 100);
    ingest_to(&mut rig, 54, 2, 100, 100);
    assert_eq!(rig.poll(1_000), (vec![2, 1, 3], vec![]));
    assert_eq!(rig.next_deadline(), None);
}

#[test]
fn two_delays_add_up_when_the_packet_is_ingested_after_the_first_has_ended() {
    // Captured at 100, seen at 150: the first delay ended at 130 and
    // holds nothing; the second runs from 130, not from 150 or 100.
    let mut rig = rig_with_two_delays();
    ingest_to(&mut rig, 53, 1, 100, 150);
    assert_eq!(rig.next_deadline(), Some(180));
    assert_eq!(rig.poll(179), (vec![], vec![]));
    assert_eq!(rig.poll(180), (vec![1], vec![]));
    let modules = rig.stats().modules(0).to_vec();
    assert_eq!(modules[0].up.held, Count::default(), "the first delay held nothing");
    assert_eq!(modules[1].up.held, count(1, LEN));
}

// --- delay: statistical ------------------------------------------------

/// A test packet whose last eight bytes carry `index`, so that it can be
/// told apart from 100,000 others on the way out.
fn indexed(index: u64, captured: u64) -> crate::Packet {
    let mut bytes = udp4(5_000, 53, 0);
    let start = bytes.len() - 8;
    bytes[start..].copy_from_slice(&index.to_be_bytes());
    packet(&bytes, Direction::Outbound, captured)
}

fn index_of(packet: &crate::Packet) -> u64 {
    let bytes = packet.bytes();
    u64::from_be_bytes(bytes[bytes.len() - 8..].try_into().unwrap())
}

/// One packet that left: its index, capture time, ingest time and the
/// time of the poll that sent it.
type Departure = (u64, u64, u64, u64);

/// Runs `PACKETS` packets through an engine with one rule of `chain`, on
/// the virtual clock. Packet `n` is captured at a random time and ingested
/// up to `max_late` nanoseconds after its capture, in capture order. When
/// `on_time`, the host polls at every ingest and at every deadline the
/// engine names; otherwise only at random times, up to 3 ms apart. Returns
/// the packets in the order sent, and the time of every poll.
fn delay_run(
    chain: Vec<ModuleSettings>,
    max_late: u64,
    on_time: bool,
) -> (Vec<Departure>, Vec<u64>) {
    use chacha20::ChaCha8Rng;
    use chacha20::rand_core::{Rng, SeedableRng};

    const PACKETS: u64 = 100_000;
    let mut random = ChaCha8Rng::seed_from_u64(0xDE1A_u64);
    let mut rig = rig_with(chain, 7);
    let mut times = Vec::with_capacity(100_000);
    let mut captured = 1_000_u64;
    let mut ingested = 0_u64;
    for _ in 0..PACKETS {
        captured += random.next_u64() % 20_000;
        // The ingest order is the capture order, and time never runs
        // backwards.
        ingested = ingested.max(captured + random.next_u64() % (max_late + 1));
        times.push((captured, ingested));
    }
    let mut out = Vec::with_capacity(100_000);
    let send = |rig: &mut Rig, now: u64, out: &mut Vec<Departure>| {
        rig.engine.poll(Nanos::new(now), &mut rig.outbox);
        for entry in rig.outbox.drain_packets() {
            let index = index_of(entry.packet());
            let (captured, ingested) = times[usize::try_from(index).unwrap()];
            out.push((index, captured, ingested, now));
        }
        assert_eq!(rig.outbox.drain_spent().count(), 0, "a delay drops nothing");
    };
    let mut polls = Vec::new();
    let mut next = 0_usize;
    let mut next_poll = 0_u64;
    loop {
        let ingest = times.get(next).map(|&(_, at)| at);
        let poll = if on_time {
            rig.next_deadline()
        } else {
            (ingest.is_some() || rig.next_deadline().is_some()).then_some(next_poll)
        };
        let Some(now) = [ingest, poll].into_iter().flatten().min() else { break };
        while let Some(&(captured, at)) = times.get(next).filter(|&&(_, at)| at <= now) {
            rig.ingest(indexed(u64::try_from(next).unwrap(), captured), at);
            next += 1;
        }
        if on_time || now >= next_poll {
            send(&mut rig, now, &mut out);
            polls.push(now);
            // A late host wakes up to 3 ms after its last poll, at random,
            // whatever the engine's deadlines; it ingests in between.
            next_poll = now + 1 + random.next_u64() % 3_000_000;
        }
    }
    assert_eq!(out.len(), 100_000, "every packet leaves once");
    (out, polls)
}

#[test]
fn over_100_000_packets_every_delayed_packet_leaves_at_its_deadline_when_polled_on_time() {
    // A constant delay has no randomness of its own; the run draws the
    // capture times and the lateness of ingest at random, some beyond the
    // delay. Every packet leaves at the later of its capture time plus the
    // delay and the time it was ingested, exactly.
    const DELAY: u64 = 50_000;
    let (out, _) = delay_run(vec![delay(DELAY)], 2 * DELAY, true);
    let mut late = 0;
    for &(index, captured, ingested, sent) in &out {
        let deadline = captured + DELAY;
        assert_eq!(sent, deadline.max(ingested), "packet {index}");
        late += usize::from(ingested > deadline);
    }
    assert!(late > 10_000 && late < 90_000, "both kinds of packet occur: {late}");
}

#[test]
fn over_100_000_packets_two_delays_leave_at_the_first_poll_after_their_deadline_however_late() {
    // Two delays in a chain; the host polls late, at random, up to 3 ms
    // apart. A packet may leave once its capture time plus both delays has
    // come, or once it was ingested if that is later. It leaves in the
    // first poll at or after that time: never before, and never in a later
    // poll, which a hold counted from the time of the call would cause.
    let (out, polls) = delay_run(vec![delay(30_000), delay(20_000)], 60_000, false);
    let mut late = 0;
    for &(index, captured, ingested, sent) in &out {
        let due = (captured + 50_000).max(ingested);
        let first = polls[polls.partition_point(|&poll| poll < due)];
        assert_eq!(sent, first, "packet {index}, due at {due}");
        late += usize::from(sent > due);
    }
    assert!(late > 90_000, "the host was late for most packets: {late}");
}

// --- loss --------------------------------------------------------------

fn loss(rate: f64, correlation: f64) -> ModuleSettings {
    ModuleSettings::Loss(LossSettings::random(rate).unwrap().with_correlation(correlation).unwrap())
}

#[test]
fn loss_at_rates_0_and_1_passes_all_and_drops_all() {
    let mut rig = Rig::new();
    for (id, dport, rate) in [(1, 53, 0.0), (2, 54, 1.0)] {
        let added = Rule { predicate: port(dport), chain: vec![loss(rate, 0.0)], ..rule(id, 0) };
        assert!(rig.apply(Command::RuleAdd(added), 0).is_ok());
    }
    for tag in 0..50 {
        ingest_to(&mut rig, 53, tag, 0, 0);
        ingest_to(&mut rig, 54, 100 + tag, 0, 0);
    }
    let (sent, spent) = rig.poll(0);
    assert_eq!(sent, (0..50).collect::<Vec<u8>>());
    assert_eq!(spent, (100..150).collect::<Vec<u8>>());
}

#[test]
fn delay_then_loss_decides_after_the_hold() {
    // Loss at rate 1 after a delay: the packet is held first and dropped
    // when it reaches `loss`, at its deadline.
    let mut rig = rig_with(vec![delay(100), loss(1.0, 0.0)], 1);
    rig.send(1, 0);
    assert_eq!(rig.poll(99), (vec![], vec![]));
    assert_eq!(rig.stats().modules(0)[1].up, Counters::default(), "loss has not seen it yet");
    assert_eq!(rig.poll(100), (vec![], vec![1]));
    let one = count(1, LEN);
    let modules = rig.stats().modules(0).to_vec();
    assert_eq!(
        modules[0].up,
        Counters { matched: one, passed: one, held: one, ..Counters::default() }
    );
    assert_eq!(modules[1].up, Counters { matched: one, dropped: one, ..Counters::default() });
    assert_eq!(rig.stats().rules()[0].up.dropped, one);
}

#[test]
fn a_change_of_rate_while_packets_are_held_applies_when_they_reach_loss() {
    let mut rig = rig_with(vec![delay(100), loss(0.0, 0.0)], 1);
    rig.send(1, 0);
    rig.send(2, 10);
    assert_eq!(rig.poll(100), (vec![1], vec![]));
    let all = Value::Number(1.0);
    assert_eq!(rig.engine.set_param_with(RuleId(1), 1, "rate", &all), Some(Ok(())));
    assert_eq!(rig.poll(110), (vec![], vec![2]), "held before the change, decided after it");
    let refused = Value::Number(2.0);
    assert_eq!(
        rig.engine.set_param_with(RuleId(1), 1, "rate", &refused),
        Some(Err(ParamError::OutOfRange))
    );
    rig.send(3, 200);
    assert_eq!(rig.poll(300), (vec![], vec![3]), "the refused change left rate 1");
}

#[test]
fn over_100_000_packets_the_loss_rate_is_within_4_standard_errors() {
    // n packets each dropped with probability p, independently: the count
    // dropped is binomial, and the share dropped has a standard error of
    // sqrt(p (1 - p) / n). The tolerance is 4 of them, as section 11 sets
    // for T-LOSS-1. The engine's counters must agree with the packets.
    const PACKETS: u64 = 100_000;
    for (seed, rate) in [(0x1055_0001, 0.01), (0x1055_0005, 0.05), (0x1055_0030, 0.3)] {
        let mut rig = rig_with(vec![loss(rate, 0.0)], seed);
        let mut spent = 0_u64;
        for step in 0..PACKETS {
            rig.send(0, step * 1_000);
            let (_, gone) = rig.poll(step * 1_000);
            spent += u64::try_from(gone.len()).unwrap();
        }
        let n = PACKETS as f64;
        let share = spent as f64 / n;
        let tolerance = 4.0 * (rate * (1.0 - rate) / n).sqrt();
        assert!((share - rate).abs() <= tolerance, "rate {rate}: {share}, tolerance {tolerance}");
        let counted = rig.stats().rules()[0].up;
        assert_eq!(counted.dropped, count(spent, spent * LEN));
        assert_eq!(counted.passed.packets, PACKETS - spent);
    }
}

#[test]
fn equal_seeds_give_equal_losses_and_other_seeds_other_losses() {
    let run = |seed| {
        let mut rig = rig_with(vec![loss(0.3, 0.25)], seed);
        (0..2_000_u64)
            .map(|step| {
                rig.send(0, step);
                rig.poll(step).1.len()
            })
            .collect::<Vec<usize>>()
    };
    assert_eq!(run(5), run(5));
    assert_ne!(run(5), run(6));
}

// --- no growth once warm -----------------------------------------------

#[test]
fn the_real_modules_do_not_grow_the_packet_path_once_warm() {
    // As `the_packet_path_does_not_grow_once_warm`, with the modules the
    // factory builds: `delay` then `loss` on port 53, `blackhole` on port
    // 80, one packet in eight to port 80. Buffers are reused as a host
    // reuses them. The engine's containers keep their capacity and their
    // buffers' addresses over 100,000 packets after a warm-up.
    let mut rig = rig_with(vec![delay(1_000_000), loss(0.25, 0.0)], 9);
    let blackhole =
        Rule { predicate: port(80), chain: vec![ModuleSettings::Blackhole], ..rule(2, 1) };
    assert!(rig.apply(Command::RuleAdd(blackhole), 0).is_ok());
    let mut spares: Vec<crate::Packet> =
        (0..4_096).map(|_| crate::Packet::with_capacity(64)).collect();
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
    run(&mut rig, 20_000, 100_000);
    assert_eq!(rig.engine.footprint(), warm, "no container of the packet path grew or moved");
    // The blackhole's rule has the higher priority, so it is checked, and
    // listed, first. Of the 120,000 packets, 105,000 go to port 53 and
    // 15,000 to port 80; `loss` at 25% then drops about 26,000, far above
    // the bound below, which only says that it ran.
    let stats = rig.stats();
    assert!(stats.rules()[0].up.dropped.packets > 10_000, "the blackhole dropped packets");
    assert!(stats.rules()[1].up.held.packets > 100_000, "the delay held packets");
    assert!(stats.modules(1)[1].up.dropped.packets > 10_000, "the loss dropped packets");
}
