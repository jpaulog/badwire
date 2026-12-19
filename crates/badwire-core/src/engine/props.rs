// SPDX-License-Identifier: MIT OR Apache-2.0
//! Property tests of the engine (specification, section 12, Tier 1):
//! packets are conserved, also across rule removal, pause and `StopAll`;
//! nothing is released before its deadline, also when `now` goes
//! backwards; equal seeds give equal output; and a rule's decisions do not
//! change when an unrelated rule is added or removed.
//!
//! Every run uses a fixed seed, so the gate is deterministic, and writes no
//! regression file.

use alloc::collections::BTreeMap;

use proptest::prelude::*;
use proptest::test_runner::RngSeed;

use super::testing::{Act, Rig, deadline_of, packet, rule, udp4};
use crate::{
    Command, Direction, EngineConfig, Nanos, OverloadPolicy, PortRange, Predicate, Rule, RuleId,
    Stats,
};

/// One step of a test module's chain. `Emit` and `Replace` are left out:
/// they add packets, and conservation counts packets one for one.
fn act() -> impl Strategy<Value = Act> {
    prop_oneof![
        Just(Act::Pass),
        Just(Act::Drop),
        (1_u64..5_000).prop_map(Act::Hold),
        // Times around the host's clock, which starts at 1_000_000: some
        // holds are already over, most are not.
        (999_000_u64..1_050_000).prop_map(Act::HoldUntil),
        // A hold counted from the packet's arrival: its capture time, or
        // the end of the hold before it.
        (0_u64..5_000).prop_map(Act::HoldFromArrival),
        (any::<u8>(), 0_u64..5_000)
            .prop_map(|(drop_below, max_hold)| Act::Random { drop_below, max_hold }),
        (0_u64..3_000, any::<bool>()).prop_map(|(after, rearm)| Act::Wake { after, rearm }),
        Just(Act::Queued),
    ]
}

/// One thing the host does.
#[derive(Debug, Clone)]
enum Op {
    /// Ingests a UDP packet to `port`, captured `lag` before the call, with
    /// a `now` that is `back` before the host's clock.
    Ingest {
        port: u16,
        inbound: bool,
        lag: u64,
        back: u64,
    },
    /// The host's clock moves on.
    Advance(u64),
    /// Polls with a `now` that is `back` before the host's clock.
    Poll {
        back: u64,
    },
    Add {
        id: u64,
        priority: i32,
        port: Option<u16>,
        chain: Vec<Act>,
    },
    Remove(u64),
    Pause,
    Resume,
    ReleaseHeld,
    StopAll(bool),
    /// A batch of control commands, applied whole or not at all.
    Batch(Vec<Op>),
}

fn back() -> impl Strategy<Value = u64> {
    prop_oneof![4 => Just(0_u64), 1 => 0_u64..20_000]
}

fn port() -> impl Strategy<Value = u16> {
    prop_oneof![Just(53_u16), Just(54), Just(80)]
}

fn control() -> impl Strategy<Value = Op> {
    prop_oneof![
        (
            0_u64..4,
            -2_i32..3,
            prop::option::of(prop_oneof![Just(53_u16), Just(54)]),
            prop::collection::vec(act(), 0..4)
        )
            .prop_map(|(id, priority, port, chain)| Op::Add { id, priority, port, chain }),
        (0_u64..4).prop_map(Op::Remove),
        Just(Op::Pause),
        Just(Op::Resume),
        Just(Op::ReleaseHeld),
        any::<bool>().prop_map(Op::StopAll),
    ]
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        8 => (port(), any::<bool>(), prop_oneof![3 => 0_u64..1_000, 1 => 0_u64..50_000], back())
            .prop_map(|(port, inbound, lag, back)| Op::Ingest { port, inbound, lag, back }),
        4 => (0_u64..3_000).prop_map(Op::Advance),
        4 => back().prop_map(|back| Op::Poll { back }),
        3 => control(),
        1 => prop::collection::vec(control(), 0..4).prop_map(Op::Batch),
    ]
}

/// The engine settings a run uses: the default, or a small cap and a short
/// overload threshold, so that tail drops and the bypass happen.
fn config() -> impl Strategy<Value = EngineConfig> {
    prop_oneof![
        Just(EngineConfig::default()),
        (0_u64..2_000, 1_u64..20_000, any::<bool>()).prop_map(|(cap, lag, drop)| EngineConfig {
            held_cap_bytes: cap,
            overload_lag: Nanos::new(lag),
            overload: if drop { OverloadPolicy::Drop } else { OverloadPolicy::Bypass },
            ..EngineConfig::default()
        }),
    ]
}

fn predicate(port: Option<u16>) -> Predicate {
    let remote_ports = port.map(|port| PortRange::new(port, port).unwrap());
    Predicate { remote_ports, ..Predicate::default() }
}

/// Turns an `Op` that is a control command into its `Command`.
fn command(op: &Op) -> Option<Command> {
    Some(match op {
        Op::Add { id, priority, port, .. } => {
            Command::RuleAdd(Rule { predicate: predicate(*port), ..rule(*id, *priority) })
        }
        Op::Remove(id) => Command::RuleRemove(RuleId(*id)),
        Op::Pause => Command::Pause,
        Op::Resume => Command::Resume,
        Op::ReleaseHeld => Command::ReleaseHeld,
        Op::StopAll(discard) => Command::StopAll { discard: *discard },
        Op::Batch(ops) => Command::Batch(ops.iter().filter_map(command).collect()),
        Op::Ingest { .. } | Op::Advance(_) | Op::Poll { .. } => return None,
    })
}

/// What left the engine: each packet's sequence number, whether it was
/// sent, and its bytes, in the order of leaving.
type Log = Vec<(u64, bool, Vec<u8>)>;

/// A host that runs ops against an engine and checks it after each one.
struct Host {
    rig: Rig,
    /// The host's clock.
    clock: u64,
    /// The largest `now` passed: the engine's time.
    engine_time: u64,
    ingested: u64,
    /// Every packet that has left, by sequence number.
    left: BTreeMap<u64, bool>,
    /// Grows with every command applied that can end a hold early: a
    /// pause, a release, a stop, a removal, or a batch with one of them.
    epoch: u64,
    /// The epoch each packet was ingested in, and the engine's time then.
    ingested_in: BTreeMap<u64, (u64, u64)>,
    /// The time and sequence number of the last packet sent that no
    /// command released.
    last_sent: (u64, u64),
    /// The time and sequence number of the last packet sent from a hold
    /// that no command ended.
    last_held: (u64, u64),
    log: Log,
}

/// Whether a command can end a hold before its deadline.
fn ends_holds(op: &Op) -> bool {
    match op {
        Op::Pause | Op::ReleaseHeld | Op::StopAll(_) | Op::Remove(_) => true,
        Op::Batch(ops) => ops.iter().any(ends_holds),
        _ => false,
    }
}

/// Whether a command ends every hold.
fn ends_all_holds(op: &Op) -> bool {
    match op {
        Op::Pause | Op::ReleaseHeld | Op::StopAll(_) => true,
        Op::Batch(ops) => ops.iter().any(ends_all_holds),
        _ => false,
    }
}

impl Host {
    fn new(cfg: EngineConfig, seed: u64) -> Self {
        Self {
            rig: Rig::with(cfg, seed),
            clock: 1_000_000,
            engine_time: 0,
            ingested: 0,
            left: BTreeMap::new(),
            epoch: 0,
            ingested_in: BTreeMap::new(),
            last_sent: (0, 0),
            last_held: (0, 0),
            log: Vec::new(),
        }
    }

    fn time(&mut self, back: u64) -> u64 {
        let now = self.clock.saturating_sub(back);
        self.engine_time = self.engine_time.max(now);
        now
    }

    fn run(&mut self, op: &Op) -> Result<(), TestCaseError> {
        match op {
            Op::Ingest { port, inbound, lag, back } => {
                let now = self.time(*back);
                let direction = if *inbound { Direction::Inbound } else { Direction::Outbound };
                let bytes = if *inbound { udp4(*port, 5_000, 0) } else { udp4(5_000, *port, 0) };
                self.rig.ingest(packet(&bytes, direction, now.saturating_sub(*lag)), now);
                self.ingested += 1;
                self.ingested_in.insert(self.ingested, (self.epoch, self.engine_time));
            }
            Op::Advance(by) => self.clock += by,
            Op::Poll { back } => {
                let now = self.time(*back);
                self.rig.engine.poll(Nanos::new(now), &mut self.rig.outbox);
                self.drain()?;
            }
            Op::Add { chain, .. } => {
                // Through the hook, so the chain is made of test modules.
                let Some(Command::RuleAdd(rule)) = command(op) else { unreachable!() };
                let modules =
                    chain.iter().map(|&act| super::testing::TestModule::boxed(act)).collect();
                let now = self.time(0);
                let _ = self.rig.engine.add_rule_with(rule, modules, Nanos::new(now));
            }
            other => {
                let now = self.time(0);
                let reply = self.rig.engine.apply(command(other).unwrap(), Nanos::new(now));
                if reply.is_ok() && ends_holds(other) {
                    self.epoch += 1;
                    if ends_all_holds(other) {
                        prop_assert_eq!(
                            self.rig.engine.held_len(),
                            0,
                            "a hold outlived {:?}",
                            other
                        );
                    }
                }
            }
        }
        self.check()
    }

    /// Takes what a poll handed out, and checks that nothing left twice,
    /// and that a packet no command released left no earlier than its
    /// deadline and in the order of the times it was due: the time it left
    /// its chain, or the deadline it was held to, with equal deadlines in
    /// arrival order.
    fn drain(&mut self) -> Result<(), TestCaseError> {
        let sent: Vec<_> =
            self.rig.outbox.drain_packets().map(|e| (true, e.into_packet())).collect();
        let spent: Vec<_> =
            self.rig.outbox.drain_spent().map(|e| (false, e.into_packet())).collect();
        for (was_sent, packet) in sent.into_iter().chain(spent) {
            let seq = packet.seq();
            prop_assert!(self.left.insert(seq, was_sent).is_none(), "packet {seq} left twice");
            let ingested = self.ingested_in.get(&seq).copied();
            let untouched = ingested.filter(|&(epoch, _)| epoch == self.epoch);
            if let (true, Some((_, at_ingest))) = (was_sent, untouched) {
                let deadline = deadline_of(&packet);
                prop_assert!(
                    self.engine_time >= deadline,
                    "packet {seq} left at {} before its deadline {deadline}",
                    self.engine_time
                );
                let due = deadline.max(at_ingest);
                prop_assert!(
                    due >= self.last_sent.0,
                    "packet {seq}, due at {due}, left after one due at {}",
                    self.last_sent.0
                );
                self.last_sent = (due, seq);
                if deadline > at_ingest {
                    prop_assert!(
                        (due, seq) > self.last_held,
                        "held packet {seq}, due at {due}, left after {:?}",
                        self.last_held
                    );
                    self.last_held = (due, seq);
                }
            }
            self.log.push((seq, was_sent, packet.bytes().to_vec()));
        }
        Ok(())
    }

    /// Conservation, and the counter identities of section 8.
    fn check(&self) -> Result<(), TestCaseError> {
        // What waits for the next poll makes the next deadline "now".
        if self.rig.engine.inside() > self.rig.engine.held_len() {
            let next = self.rig.engine.next_deadline().map(Nanos::as_u64);
            prop_assert!(next.is_some_and(|at| at <= self.engine_time), "{next:?}");
        }
        let accounted = self.left.len() + self.rig.engine.inside();
        prop_assert_eq!(u64::try_from(accounted).unwrap(), self.ingested, "packets lost or made");
        // The count the held-packet cap is compared with is exact.
        let (counted, taken) = self.rig.engine.held_bytes();
        prop_assert_eq!(counted, taken, "held bytes counted and taken");

        let mut stats = Stats::default();
        self.rig.engine.snapshot(Nanos::ZERO, &mut stats);
        for (index, rule) in stats.rules().iter().enumerate() {
            let (up, down) = (rule.up, rule.down);
            let matched = up.matched.packets + down.matched.packets;
            let ended =
                up.passed.packets + down.passed.packets + up.dropped.packets + down.dropped.packets;
            prop_assert_eq!(matched, ended + rule.held_packets, "rule {:?}", rule.id);
            let mut held = 0;
            for module in stats.modules(index) {
                let (up, down) = (module.up, module.down);
                let matched = up.matched.packets + down.matched.packets;
                let ended = up.passed.packets
                    + down.passed.packets
                    + up.dropped.packets
                    + down.dropped.packets;
                prop_assert_eq!(matched, ended + module.held_packets);
                held += module.held_packets;
            }
            prop_assert_eq!(held, rule.held_packets);
        }
        Ok(())
    }

    /// Ends every hold, polls, and checks that every packet ingested left
    /// exactly once.
    fn finish(&mut self) -> Result<(), TestCaseError> {
        let now = self.time(0);
        let stopped = self.rig.engine.apply(Command::StopAll { discard: false }, Nanos::new(now));
        prop_assert!(stopped.is_ok());
        prop_assert!(self.rig.engine.next_deadline().is_none_or(|at| at.as_u64() <= now));
        self.rig.engine.poll(Nanos::new(now), &mut self.rig.outbox);
        // StopAll ends every hold early.
        self.epoch += 1;
        self.drain()?;
        prop_assert_eq!(self.rig.engine.inside(), 0);
        prop_assert_eq!(u64::try_from(self.left.len()).unwrap(), self.ingested);
        Ok(())
    }
}

/// Runs the ops on a new engine and returns what left it and its final
/// statistics.
fn run(cfg: &EngineConfig, seed: u64, ops: &[Op]) -> Result<(Log, Stats), TestCaseError> {
    let mut host = Host::new(cfg.clone(), seed);
    for op in ops {
        host.run(op)?;
    }
    let mut stats = Stats::default();
    host.rig.engine.snapshot(Nanos::ZERO, &mut stats);
    host.finish()?;
    Ok((host.log, stats))
}

/// The fate of each packet to port 53, by its place among them: its
/// deadline if it was sent, `None` if it was dropped.
fn fates(log: &Log) -> BTreeMap<u64, Option<u64>> {
    log.iter()
        .filter(|(_, _, bytes)| bytes.get(23) == Some(&53))
        .map(|(_, sent, bytes)| {
            let ordinal = u64::from_be_bytes(bytes[28..36].try_into().unwrap());
            let fate = sent.then(|| deadline_of(&packet(bytes, Direction::Outbound, 0)));
            (ordinal, fate)
        })
        .collect()
}

/// What happens besides the first rule's traffic in the unrelated-rule
/// property.
#[derive(Debug, Clone)]
enum Noise {
    Add { id: u64, chain: Vec<Act> },
    Remove(u64),
    Packet,
}

fn noise() -> impl Strategy<Value = Option<Noise>> {
    prop::option::weighted(
        0.5,
        prop_oneof![
            (2_u64..5, prop::collection::vec(act(), 0..3))
                .prop_map(|(id, chain)| Noise::Add { id, chain }),
            (2_u64..5).prop_map(Noise::Remove),
            Just(Noise::Packet),
        ],
    )
}

/// The first rule's traffic: a packet to port 53, the clock moving on, or
/// a poll.
#[derive(Debug, Clone, Copy)]
enum Base {
    Packet,
    Advance(u64),
    Poll,
}

fn base() -> impl Strategy<Value = Base> {
    prop_oneof![3 => Just(Base::Packet), 2 => (0_u64..3_000).prop_map(Base::Advance), 2 => Just(Base::Poll)]
}

/// Runs the first rule's traffic, with or without the noise, and returns
/// the fates of its packets.
fn with_noise(
    chain: &[Act],
    steps: &[(Base, Option<Noise>)],
    noisy: bool,
) -> BTreeMap<u64, Option<u64>> {
    let mut rig = Rig::new();
    rig.add(Rule { predicate: predicate(Some(53)), ..rule(1, 0) }, chain);
    let mut clock = 0;
    let mut ordinal = 0_u64;
    let mut log = Log::new();
    let drain = |rig: &mut Rig, log: &mut Log| {
        for entry in rig.outbox.drain_packets() {
            log.push((0, true, entry.packet().bytes().to_vec()));
        }
        for entry in rig.outbox.drain_spent() {
            log.push((0, false, entry.packet().bytes().to_vec()));
        }
    };
    for (base, noise) in steps {
        if noisy {
            match noise {
                Some(Noise::Add { id, chain }) => {
                    let other = Rule { predicate: predicate(Some(54)), ..rule(*id, 1) };
                    let modules =
                        chain.iter().map(|&act| super::testing::TestModule::boxed(act)).collect();
                    let _ = rig.engine.add_rule_with(other, modules, Nanos::new(clock));
                }
                Some(Noise::Remove(id)) => {
                    let _ = rig.engine.apply(Command::RuleRemove(RuleId(*id)), Nanos::new(clock));
                }
                Some(Noise::Packet) => {
                    rig.ingest(packet(&udp4(5_000, 54, 0), Direction::Outbound, clock), clock);
                }
                None => {}
            }
        }
        match base {
            Base::Packet => {
                let mut bytes = udp4(5_000, 53, 0);
                bytes[28..36].copy_from_slice(&ordinal.to_be_bytes());
                ordinal += 1;
                rig.ingest(packet(&bytes, Direction::Outbound, clock), clock);
            }
            Base::Advance(by) => clock += by,
            Base::Poll => {
                rig.engine.poll(Nanos::new(clock), &mut rig.outbox);
                drain(&mut rig, &mut log);
            }
        }
    }
    rig.engine.poll(Nanos::MAX, &mut rig.outbox);
    drain(&mut rig, &mut log);
    fates(&log)
}

proptest! {
    // A fixed seed keeps tier 1 deterministic (specification, section 12).
    // No regression files are written.
    #![proptest_config(ProptestConfig {
        cases: 256,
        rng_seed: RngSeed::Fixed(0x6261_6477_6972_6502),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Every packet ingested leaves exactly once, sent or spent, across
    /// rule removal, pause, `StopAll` and batches; none leaves before its
    /// deadline unless a command ended its hold; the counters of section 8
    /// add up after every step; and `now` going backwards changes none of
    /// it.
    #[test]
    fn packets_are_conserved_and_never_leave_early(
        cfg in config(),
        seed in any::<u64>(),
        ops in prop::collection::vec(op(), 1..80),
    ) {
        run(&cfg, seed, &ops)?;
    }

    /// The same seed and the same ops give the same output, packet for
    /// packet, and the same statistics.
    #[test]
    fn equal_seeds_give_equal_output(
        cfg in config(),
        seed in any::<u64>(),
        ops in prop::collection::vec(op(), 1..60),
    ) {
        let first = run(&cfg, seed, &ops)?;
        let second = run(&cfg, seed, &ops)?;
        prop_assert_eq!(first, second);
    }

    /// A rule's decisions do not change when an unrelated rule, which
    /// claims none of its packets, is added, removed or sent packets.
    #[test]
    fn an_unrelated_rule_changes_no_decision(
        chain in prop::collection::vec(act(), 1..4),
        steps in prop::collection::vec((base(), noise()), 1..120),
    ) {
        prop_assert_eq!(with_noise(&chain, &steps, false), with_noise(&chain, &steps, true));
    }
}
