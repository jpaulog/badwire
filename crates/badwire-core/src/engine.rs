// SPDX-License-Identifier: MIT OR Apache-2.0
//! The engine API of the specification, section 2 (Engine contract).

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use alloc::vec::Vec;
use core::fmt;

use crate::{
    Command, Counters, Direction, EngineError, Health, Module, Nanos, Outbox, Packet, Reply, Rule,
    SideEvent, Stats, Verdict,
};

mod held;
mod table;

#[cfg(test)]
mod core_tests;
#[cfg(test)]
mod module_tests;
#[cfg(test)]
mod props;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

use held::{Held, Timer};
use table::{ModuleState, Table, build_module};

/// What the engine does with packets while it is behind (specification,
/// section 10, "Engine falls behind").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum OverloadPolicy {
    /// Packets bypass the chain unmodified and `overload_bypass` counts
    /// them. The default.
    #[default]
    Bypass,
    /// `overload: drop`: packets are dropped while the engine is behind.
    Drop,
}

/// Engine settings fixed when the engine is created.
///
/// Every field is public and the type has a [`Default`], so a host writes
/// only what it changes, and a new field breaks no caller that builds the
/// value with `..Default::default()` (or `..EngineConfig::default()`):
///
/// ```
/// use badwire_core::{EngineConfig, Nanos};
///
/// let cfg = EngineConfig { classify_grace: Nanos::from_millis(10), ..EngineConfig::default() };
/// assert_eq!(cfg.held_cap_bytes, 256 * 1024 * 1024);
/// ```
///
/// The engine reads `held_cap_bytes`, `overload` and `overload_lag`. It
/// does not read `classify_grace`, `reserve_packets` or `hash_key` yet:
/// they belong to application targeting, to modules that emit packets and
/// to the flow table.
///
/// The type has no equality: comparing two values would compare their hash
/// keys, and not in constant time.
#[derive(Clone)]
pub struct EngineConfig {
    /// How long the engine holds a packet whose flow has no known owner
    /// while a process rule is enabled, and how long again for the host's
    /// answer to an owner request (specification, section 5, step 6).
    /// Default 5 ms.
    pub classify_grace: Nanos,
    /// The most memory held packets may take, counted as the capacity of
    /// their buffers, in bytes (specification, sections 10 and 11).
    /// Default 256 MiB. A packet a module wants held that would take the
    /// total above this is dropped instead, and `held_cap_dropped` counts
    /// it.
    pub held_cap_bytes: u64,
    /// What happens to the packets rules claim while the engine is behind.
    pub overload: OverloadPolicy,
    /// The lag, `now` minus a packet's capture time at ingest, above which
    /// the engine counts as behind. It counts as caught up again when the
    /// lag falls below half of it (specification, section 10). Default
    /// 20 ms. With zero, any lag above zero puts the engine behind and nothing brings
    /// it back, since no lag is below zero; zero suits tests only.
    // TODO(interface-questions Q29): decided; the default is confirmed
    // against M1's performance baseline.
    pub overload_lag: Nanos,
    /// How many spare buffers the engine keeps for the packets modules
    /// make: duplicates and forged replies. It refills the reserve from its
    /// own spent packets (specification, section 2, Buffer flow).
    // TODO(interface-questions Q4): decided that the reserve is sized
    // here; its default and the size of its buffers arrive with the first
    // module that emits a packet (M2). Zero until then.
    pub reserve_packets: usize,
    /// The key of the engine's hash maps. The flow table is keyed by
    /// addresses and ports that a remote host chooses, so a host that runs
    /// real traffic fills this from the operating system's random source.
    /// Tests fix it. No decision and no output of the engine depends on it
    /// (specification, section 2).
    ///
    /// The default is all zeroes, which is right for tests only.
    // TODO(interface-questions Q41): the list of exempted ports, which no
    // rule may impair (specification, section 10, Blast-radius limits),
    // is not here yet. It is a field of this type, added before any host
    // runs rules on live traffic.
    // TODO(interface-questions Q9): decided; the hasher that takes this
    // key arrives with the first hash map in `badwire-core`, which also
    // confirms the key's width. The engine has none yet.
    pub hash_key: [u8; 16],
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            classify_grace: Nanos::from_millis(5),
            held_cap_bytes: 256 * 1024 * 1024,
            overload: OverloadPolicy::default(),
            overload_lag: Nanos::from_millis(20),
            reserve_packets: 0,
            hash_key: [0; 16],
        }
    }
}

/// Shows every setting except the hash key, which must not reach a log: a
/// remote host that knows it can aim colliding flows at the flow table.
impl fmt::Debug for EngineConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineConfig")
            .field("classify_grace", &self.classify_grace)
            .field("held_cap_bytes", &self.held_cap_bytes)
            .field("overload", &self.overload)
            .field("overload_lag", &self.overload_lag)
            .field("reserve_packets", &self.reserve_packets)
            .finish_non_exhaustive()
    }
}

/// The engine: every packet decision, with no I/O and no clock.
///
/// The host feeds it packets, side-band events and the current time, and
/// drains its output. One thread owns it. It is [`Send`] and not [`Sync`]:
/// its modules are `Send` only.
///
/// # Time
///
/// [`ingest`](Engine::ingest), [`notify`](Engine::notify),
/// [`poll`](Engine::poll) and [`apply`](Engine::apply) take `now`, the time
/// of the call on the engine clock. Time never runs backwards inside the
/// engine: if a host passes a `now` smaller than an earlier one, the engine
/// uses the largest value it has seen. A packet's capture time is at most
/// `now`, and a later one is treated as `now` (specification, section 2,
/// Time).
///
/// # What happens to a packet
///
/// At [`ingest`](Engine::ingest), in this order (specification, sections 2,
/// 5 and 10):
///
/// 1. A packet the host [marked "pass only"](Packet::mark_pass_only) passes
///    at once, and `buffer_bypass` counts it. Nothing else is done with it.
/// 2. The engine measures its lag from the packet's capture time.
/// 3. A packet that does not parse as IP passes, and `unparsed_passed`
///    counts it.
/// 4. While the engine is [paused](Command::Pause), every packet passes and
///    counts for no rule, and no module's timer runs.
/// 5. The rules are checked in descending priority, rules of equal priority
///    in the order they were added; the first enabled rule whose predicate
///    matches claims the packet. A packet no rule claims passes at once,
///    unmodified, and counts for no rule.
/// 6. While the engine is behind, a claimed packet does not enter its
///    rule's chain: it passes unmodified and `overload_bypass` counts it,
///    or under [`OverloadPolicy::Drop`] it is dropped and
///    `overload_dropped` counts it.
/// 7. Otherwise the rule's modules run on it in chain order.
///
/// What passes leaves through the next [`poll`](Engine::poll); what is
/// dropped comes back there as a spent packet.
///
/// # The chain
///
/// A module's [`Verdict`] decides what follows:
///
/// - `Pass`: the packet continues at the next module, or leaves for the
///   wire after the last one.
/// - `Drop`: the packet is dropped.
/// - `HoldUntil(t)`: the engine holds the packet until `t` and then
///   continues it at the next module. A time that is not after `now`
///   holds nothing: the packet continues at once. A packet that resumes
///   from a hold during a late [`poll`](Engine::poll) is on its own course
///   at the deadline it resumed at, not at `now`: a time after that
///   deadline holds it again, so that it leaves in its place among the
///   packets of that poll. A hold that would take
///   the held packets above [`EngineConfig::held_cap_bytes`] is refused,
///   and the packet is dropped and counted as `held_cap_dropped`, with one
///   exception: the cap refuses no hold whose time has come. A packet that
///   resumes during a late `poll` and is held again until a time that is
///   not after `now` leaves in that same `poll`, whatever the cap
///   (specification, section 10, "Held-packet memory cap reached").
/// - `Emit(packets)`: as `Pass`, and each packet a module marked as
///   [forged](Packet::is_forged) leaves for the wire at once; each other
///   one is a duplicate and continues at the next module.
/// - `Replace(packets)`: the packet is dropped, and the packets go to the
///   wire as forged ones.
/// - `Queued`: until the queue methods of `Ctx` exist (M2), as `Pass`.
///
/// Held packets leave in deadline order, and packets with equal deadlines
/// in the order they arrived. A packet leaves no earlier than its
/// deadline.
///
/// ```
/// use badwire_core::{Engine, EngineConfig, Nanos, Outbox, Packet, PacketMeta};
///
/// let mut engine = Engine::new(EngineConfig::default(), 42);
/// let mut outbox = Outbox::new();
///
/// let now = Nanos::from_millis(5);
/// let meta = PacketMeta { captured_at: now, ..PacketMeta::default() };
/// engine.ingest(Packet::from_bytes(&[0x45, 0x00], meta), now);
///
/// // No rule claims the packet, so it is due at once.
/// assert_eq!(engine.next_deadline(), Some(now));
/// engine.poll(now, &mut outbox);
/// assert_eq!(outbox.packets()[0].packet().bytes(), [0x45, 0x00]);
/// assert_eq!(engine.next_deadline(), None);
/// ```
///
/// # Costs
///
/// Once its containers have grown to the working size, nothing on the
/// packet path allocates: `ingest`, `poll` and `next_deadline` reuse what
/// they have. Matching is linear in the number of rules until the
/// per-flow verdict cache arrives with the flow table. Holding and
/// releasing a packet are logarithmic in the number held.
///
/// The control plane may cost more. One call to [`apply`](Engine::apply)
/// with `k` commands, a [batch](Command::Batch) or one alone, on an engine
/// with `n` rules costs about `(n + k) log(n + k)`: the checking order is
/// rebuilt once for the whole call. A call that ends holds also goes once
/// through every held packet, and sorts the `r` it lets go into capture
/// order, which costs about `h + r log r` for `h` held packets. Adding a
/// rule allocates its modules. A [`snapshot`](Engine::snapshot) is linear
/// in the number of rules and modules.
pub struct Engine {
    cfg: EngineConfig,
    /// The run seed, from which every module's stream is derived.
    seed: u64,
    /// The rules, their module instances and their counters.
    table: Table,
    /// Packets that have left their chain or never entered one, in the
    /// order they did, each with the time from which it may be sent. The
    /// times never decrease along the queue, because `now` never does.
    due: VecDeque<(Nanos, Packet)>,
    /// Buffers the engine no longer needs, for the next poll.
    spent: Vec<Packet>,
    /// Held packets, earliest deadline first.
    held: BinaryHeap<Held>,
    /// The capacity of the buffers of the held packets, in bytes: what the
    /// held-packet cap counts. Never above `cfg.held_cap_bytes` between
    /// calls. During one late `poll` it can be above it, by the packets held
    /// again until a time that is not after `now` (Q53); they leave in that
    /// call, so it is within the cap again when the call returns.
    held_bytes: u64,
    /// Counts the holds begun, to order equal holds.
    next_hold: u64,
    /// The pending module deadlines.
    timers: Timers,
    /// The deadlines due at the poll being made, earliest first.
    firing: Vec<Timer>,
    /// Held packets taken out by a command, before they are sorted.
    released: Vec<Held>,
    /// Duplicates waiting to run the rest of their chain within one call.
    work: VecDeque<Work>,
    /// The largest `now` any call has passed: the engine's time.
    now: Nanos,
    /// The sequence number of the next packet ingested.
    next_seq: u64,
    /// Grows whenever rules or target groups change.
    generation: u64,
    /// Set by `Pause`, cleared by `Resume`.
    paused: bool,
    /// Whether the engine is behind (specification, section 10).
    behind: bool,
    /// The health counters. Each saturates and never wraps.
    health: Health,
}

/// The pending module deadlines: a min-heap of entries, of which those
/// whose module's deadline has moved since are stale and skipped.
#[derive(Default)]
struct Timers {
    heap: BinaryHeap<Timer>,
    /// How many module instances have a pending deadline: the valid
    /// entries. The heap is compacted when stale entries outnumber them,
    /// so it does not grow without bound.
    armed: usize,
    /// Counts the entries made, to order equal deadlines.
    next_order: u64,
}

/// How many stale entries the timer heap may hold beyond the valid ones
/// before it is compacted.
const TIMER_SLACK: usize = 64;

impl Timers {
    /// Records that the module at `place` of the rule in `slot` asked for
    /// `at`. Of a pending deadline and a new one, the earlier is kept; the
    /// module asks again from its timer for a later one.
    fn arm(
        &mut self,
        module: &mut ModuleState,
        at: Nanos,
        slot: usize,
        instance: u64,
        place: usize,
    ) {
        match module.wake {
            None => self.armed = self.armed.saturating_add(1),
            Some((pending, _)) if pending <= at => return,
            Some(_) => {}
        }
        let order = self.next_order;
        self.next_order = self.next_order.wrapping_add(1);
        module.wake = Some((at, order));
        self.heap.push(Timer { at, order, slot, instance, place });
    }
}

/// A packet that runs part of its rule's chain within one call.
struct Work {
    packet: Packet,
    /// The place in the chain of the next module to run.
    place: usize,
    direction: Direction,
    captured: Nanos,
    /// When the packet reached the module at `place` on its own course
    /// (`Ctx::arrived`): its capture time, at most the time of the ingest,
    /// until a hold moves it. A hold that held the packet moves it to the
    /// deadline the packet resumed at, and a hold that was already over
    /// moves it to the end of that hold. A module that passes the packet
    /// on moves no time, and a duplicate starts from the arrival of the
    /// packet it copies.
    arrived: Nanos,
}

/// Where a packet that leaves for the wire during one call goes: to the
/// queue of due packets, or, during a poll, straight into the outbox, so
/// that a poll hands packets out in the order of their times.
enum Wire<'o> {
    Due,
    /// During a poll, for a held packet that resumes at its deadline, the
    /// time of that deadline.
    Out(&'o mut Outbox, Nanos),
}

impl Wire<'_> {
    fn send(&mut self, due: &mut VecDeque<(Nanos, Packet)>, now: Nanos, packet: Packet) {
        match self {
            Wire::Due => due.push_back((now, packet)),
            Wire::Out(out, _) => out.push_packet(packet),
        }
    }

    /// The time on the packet's own course: `now`, or during a poll the
    /// deadline the packet resumed at. A hold until a time not after this
    /// one is over; a later one is held, even if it is not after `now`,
    /// so that the poll hands the packet out in its place among the others.
    fn time(&self, now: Nanos) -> Nanos {
        match self {
            Wire::Due => now,
            Wire::Out(_, at) => (*at).min(now),
        }
    }
}

/// The holds that the commands of one call end, and how.
///
/// The first command that ends a hold decides its packets' fate: a rule
/// removed before a `StopAll { discard: true }` in one batch has its
/// packets released, not dropped.
#[derive(Default)]
struct Ending {
    /// Every hold ends: `Some(discard)`.
    all: Option<bool>,
    /// The holds of these rule instances end, each released (`false`) or
    /// dropped (`true`).
    rules: BTreeMap<(usize, u64), bool>,
}

impl Ending {
    /// The holds of one removed rule instance end: released.
    fn end_rule(&mut self, slot: usize, instance: u64) {
        if self.all.is_none() {
            self.rules.entry((slot, instance)).or_insert(false);
        }
    }

    /// Every hold ends.
    fn end_all(&mut self, discard: bool) {
        let _ = self.all.get_or_insert(discard);
    }

    /// Whether a held packet of this rule instance is dropped (`true`) or
    /// released (`false`), or `None` if its hold goes on.
    fn discard(&self, slot: usize, instance: u64) -> Option<bool> {
        self.rules.get(&(slot, instance)).copied().or(self.all)
    }
}

/// What happens to a packet a rule claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// It runs the rule's chain.
    Chain,
    /// The engine is behind: it passes unmodified (`overload_bypass`).
    Bypass,
    /// The engine is behind under `overload: drop` (`overload_dropped`).
    Drop,
}

/// The counters of one direction, from a rule's or a module's pair.
fn counters<'c>(
    up: &'c mut Counters,
    down: &'c mut Counters,
    direction: Direction,
) -> &'c mut Counters {
    match direction {
        Direction::Outbound => up,
        Direction::Inbound => down,
    }
}

/// The size of a packet's buffer as the held-packet cap counts it.
fn cost(packet: &Packet) -> u64 {
    u64::try_from(packet.capacity()).unwrap_or(u64::MAX)
}

impl Engine {
    /// Creates an engine with no rules. `seed` is the run seed from which
    /// every random stream is derived: the same seed and packet order give
    /// the same decisions.
    #[must_use]
    pub fn new(cfg: EngineConfig, seed: u64) -> Self {
        Self {
            cfg,
            seed,
            table: Table::default(),
            due: VecDeque::new(),
            spent: Vec::new(),
            held: BinaryHeap::new(),
            held_bytes: 0,
            next_hold: 0,
            timers: Timers::default(),
            firing: Vec::new(),
            released: Vec::new(),
            work: VecDeque::new(),
            now: Nanos::ZERO,
            next_seq: 1,
            generation: 0,
            paused: false,
            behind: false,
            health: Health::default(),
        }
    }

    /// Moves the engine's time forward to `now`, if that is forward, and
    /// returns the engine's time.
    fn advance(&mut self, now: Nanos) -> Nanos {
        self.now = self.now.max(now);
        self.now
    }

    /// Feeds one captured packet. Never blocks.
    ///
    /// The packet carries its capture metadata; `meta().captured_at` is its
    /// arrival time, and `now` is the time of this call. The engine stamps
    /// the packet with the next [sequence number](Packet::seq) and removes
    /// its "modified" and "forged" marks, so nothing a reused buffer
    /// carried before survives. It then decides the packet's fate in the
    /// order the [type's documentation](Engine#what-happens-to-a-packet)
    /// gives.
    ///
    /// Three kinds of packet pass at once, unmodified, whatever the rules
    /// say, and a health counter says so (specification, sections 2 and
    /// 10):
    ///
    /// - A packet the host [marked "pass only"](Packet::mark_pass_only) is
    ///   counted as `buffer_bypass`. It is not parsed, and the engine takes
    ///   the mark off.
    /// - A packet that does not parse as IP is counted as
    ///   `unparsed_passed`.
    /// - A packet a rule claims while the engine is behind is counted as
    ///   `overload_bypass`, or dropped and counted as `overload_dropped`
    ///   under [`OverloadPolicy::Drop`].
    pub fn ingest(&mut self, mut pkt: Packet, now: Nanos) {
        let now = self.advance(now);
        pkt.stamp(self.next_seq);
        // A 64-bit count cannot run out in practice. Wrapping keeps the
        // arithmetic total, and zero stays the mark of a packet that was
        // never ingested.
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        // The mark is looked at first: such a packet must be on its way
        // back to the host before anything else is done with it.
        if pkt.take_pass_only() {
            self.health.buffer_bypass = self.health.buffer_bypass.saturating_add(1);
            self.due.push_back((now, pkt));
            return;
        }
        let captured = pkt.meta().captured_at.min(now);
        self.measure_lag(now.saturating_sub(captured));
        if !pkt.classify() {
            self.health.unparsed_passed = self.health.unparsed_passed.saturating_add(1);
            self.due.push_back((now, pkt));
            return;
        }
        if self.paused {
            self.due.push_back((now, pkt));
            return;
        }
        let Some((slot, instance)) = self.table.claim(&pkt) else {
            self.due.push_back((now, pkt));
            return;
        };
        let direction = pkt.meta().direction;
        let fate = self.overload_fate();
        if let Some(rule) = self.table.get_mut(slot, instance) {
            let counts = counters(&mut rule.up, &mut rule.down, direction);
            counts.matched.add_packet(pkt.len());
            match fate {
                Fate::Chain => {}
                Fate::Bypass => counts.passed.add_packet(pkt.len()),
                Fate::Drop => counts.dropped.add_packet(pkt.len()),
            }
        }
        match fate {
            Fate::Chain => {
                let work = Work { packet: pkt, place: 0, direction, captured, arrived: captured };
                self.run(slot, instance, work, now, &mut Wire::Due);
                self.settle_timers();
            }
            Fate::Bypass => {
                self.health.overload_bypass = self.health.overload_bypass.saturating_add(1);
                self.due.push_back((now, pkt));
            }
            Fate::Drop => {
                self.health.overload_dropped = self.health.overload_dropped.saturating_add(1);
                self.spent.push(pkt);
            }
        }
    }

    /// Updates whether the engine is behind from one packet's lag: above
    /// `overload_lag` it is, and it is caught up again when the lag falls
    /// below half of that (specification, section 10). Every packet that
    /// is not "pass only" is measured, whether a rule claims it or not.
    fn measure_lag(&mut self, lag: Nanos) {
        let lag = lag.as_u64();
        let threshold = self.cfg.overload_lag.as_u64();
        // `2 * lag < threshold` is "below half" without losing the half
        // nanosecond of an odd threshold.
        self.behind =
            if self.behind { lag.saturating_mul(2) >= threshold } else { lag > threshold };
    }

    /// What happens to a packet a rule claimed, given whether the engine
    /// is behind.
    ///
    /// This is the one place of the overload rule (section 10). It runs
    /// after matching: a packet no rule claims passes as always and no
    /// overload counter counts it, so `overload_bypass` counts the packets
    /// a rule should have impaired and did not. The other reading, a
    /// bypass before matching, is open for the maintainer
    /// (interface-questions, Q37).
    fn overload_fate(&self) -> Fate {
        match (self.behind, self.cfg.overload) {
            (false, _) => Fate::Chain,
            (true, OverloadPolicy::Bypass) => Fate::Bypass,
            (true, OverloadPolicy::Drop) => Fate::Drop,
        }
    }

    /// Runs a packet through the chain of the rule in `slot` from the
    /// place `work` names, and then every duplicate made on the way.
    fn run(&mut self, slot: usize, instance: u64, work: Work, now: Nanos, wire: &mut Wire<'_>) {
        self.run_one(slot, instance, work, now, wire);
        while let Some(duplicate) = self.work.pop_front() {
            self.run_one(slot, instance, duplicate, now, wire);
        }
    }

    /// Runs one packet through the chain until it leaves it, is dropped or
    /// is held. Duplicates it makes on the way are queued in `work`.
    fn run_one(&mut self, slot: usize, instance: u64, work: Work, now: Nanos, wire: &mut Wire<'_>) {
        let Work { mut packet, mut place, direction, captured, mut arrived } = work;
        loop {
            let Some(rule) = self.table.get_mut(slot, instance) else {
                // The rule is gone. No command runs inside a call, so this
                // cannot happen; were it to, the packet passes.
                wire.send(&mut self.due, now, packet);
                return;
            };
            let Some(module) = rule.modules.get_mut(place) else {
                // The end of the chain.
                counters(&mut rule.up, &mut rule.down, direction).passed.add_packet(packet.len());
                wire.send(&mut self.due, now, packet);
                return;
            };
            module.stats.counters_mut(direction).matched.add_packet(packet.len());
            let (verdict, wake) = module.on_packet(&mut packet, now, arrived);
            if let Some(at) = wake {
                self.timers.arm(module, at, slot, instance, place);
            }
            let len = packet.len();
            let module_counts = module.stats.counters_mut(direction);
            let rule_counts = counters(&mut rule.up, &mut rule.down, direction);
            match verdict {
                // TODO(interface-questions Q10): `Queued` puts the packet in
                // the queue the engine keeps for the module, once `Ctx` has
                // the methods to release it (M2). Until then nothing could
                // ever release it, so it passes on.
                Verdict::Pass | Verdict::Queued => module_counts.passed.add_packet(len),
                Verdict::HoldUntil(at) if at <= wire.time(now) => {
                    module_counts.passed.add_packet(len);
                    // The hold is over, and it ended at `at`: the next
                    // module's hold counts from there, as it would had the
                    // engine seen the packet in time to hold it. `at` is
                    // at most `now`, so the arrival stays at most `now`.
                    arrived = arrived.max(at);
                }
                Verdict::HoldUntil(at) => {
                    // A hold that is over by `now` can only come from a
                    // packet that resumes in a late poll. It puts the
                    // packet in its place among the others, the packet
                    // leaves in this same poll, and so the cap does not
                    // refuse it: its time has come (section 10).
                    let total = self
                        .held_bytes
                        .checked_add(cost(&packet))
                        .filter(|&total| total <= self.cfg.held_cap_bytes || at <= now);
                    let Some(total) = total else {
                        // The cap: the packet is tail-dropped (section 10).
                        module_counts.dropped.add_packet(len);
                        rule_counts.dropped.add_packet(len);
                        self.health.held_cap_dropped =
                            self.health.held_cap_dropped.saturating_add(1);
                        self.spent.push(packet);
                        return;
                    };
                    self.held_bytes = total;
                    module_counts.held.add_packet(len);
                    rule_counts.held.add_packet(len);
                    module.stats.held_packets = module.stats.held_packets.saturating_add(1);
                    rule.held_packets = rule.held_packets.saturating_add(1);
                    let order = self.next_hold;
                    self.next_hold = self.next_hold.wrapping_add(1);
                    let seq = packet.seq();
                    self.held.push(Held {
                        at,
                        seq,
                        order,
                        slot,
                        instance,
                        place,
                        direction,
                        captured,
                        packet,
                    });
                    return;
                }
                Verdict::Drop => {
                    module_counts.dropped.add_packet(len);
                    rule_counts.dropped.add_packet(len);
                    self.spent.push(packet);
                    return;
                }
                // TODO(interface-questions Q4, Q28): the buffers of these
                // packets come from the engine's reserve, and the engine
                // numbers them, from M2 on. Until then a packet keeps the
                // number the module gave it.
                Verdict::Emit(extra) => {
                    module_counts.passed.add_packet(len);
                    for other in extra {
                        if other.is_forged() {
                            wire.send(&mut self.due, now, other);
                        } else {
                            let next = place.saturating_add(1);
                            self.work.push_back(Work {
                                packet: other,
                                place: next,
                                direction,
                                captured,
                                arrived,
                            });
                        }
                    }
                }
                Verdict::Replace(forged) => {
                    module_counts.dropped.add_packet(len);
                    rule_counts.dropped.add_packet(len);
                    self.spent.push(packet);
                    for mut other in forged {
                        other.mark_forged();
                        wire.send(&mut self.due, now, other);
                    }
                    return;
                }
            }
            place = place.saturating_add(1);
        }
    }

    /// Feeds a side-band event: flow opened or closed, process started or
    /// exited, DNS answer observed.
    ///
    /// The engine of M1 has no flow table and no process rules, so it has
    /// no use for the event and drops it.
    pub fn notify(&mut self, ev: SideEvent, now: Nanos) {
        let _ = self.advance(now);
        let _ = ev;
    }

    /// Earliest time at which [`poll`](Engine::poll) will have work, if
    /// any. The host sets its timer to it. A time that is not in the future
    /// means "poll now": packets or spent buffers are waiting.
    ///
    /// While the engine is paused, module deadlines are not counted: no
    /// module's timer runs until [`Command::Resume`].
    #[must_use]
    pub fn next_deadline(&self) -> Option<Nanos> {
        let spent = (!self.spent.is_empty()).then_some(self.now);
        let due = self.due.front().map(|(at, _)| *at);
        let held = self.held.peek().map(|held| held.at);
        let timer = if self.paused { None } else { self.timers.heap.peek().map(|timer| timer.at) };
        [spent, due, held, timer].into_iter().flatten().min()
    }

    /// Drains everything due at `now` into `out`: packets to send, spent
    /// packets, events to log and requests to the host. Nothing is
    /// released before its deadline.
    ///
    /// Packets leave in the order of their times: the time a packet left
    /// its chain, or the deadline of a hold. At equal times, packets that
    /// had already left their chain go first, then held packets, then the
    /// modules' timers run. A module whose timer asks again for a time
    /// that is not in the future is called again at the next poll, not in
    /// this one.
    pub fn poll(&mut self, now: Nanos, out: &mut Outbox) {
        let now = self.advance(now);
        self.collect_timers(now);
        let mut fired = 0;
        loop {
            let due = self.due.front().map(|(at, _)| *at);
            let held = self.held.peek().map(|held| held.at).filter(|&at| at <= now);
            let timer = self.firing.get(fired).map(|timer| timer.at);
            let mut next: Option<(Nanos, u8)> = None;
            for (at, kind) in [(due, 0), (held, 1), (timer, 2)] {
                if let Some(at) = at
                    && next.is_none_or(|(best, _)| at < best)
                {
                    next = Some((at, kind));
                }
            }
            match next {
                None => break,
                Some((_, 0)) => {
                    if let Some((_, packet)) = self.due.pop_front() {
                        out.push_packet(packet);
                    }
                }
                Some((_, 1)) => {
                    if let Some(held) = self.held.pop() {
                        self.resume(held, now, out);
                    }
                }
                Some(_) => {
                    if let Some(&timer) = self.firing.get(fired) {
                        self.fire(timer, now);
                    }
                    fired = fired.saturating_add(1);
                }
            }
        }
        self.firing.clear();
        for packet in self.spent.drain(..) {
            out.push_spent(packet);
        }
        self.settle_timers();
    }

    /// Takes the valid module deadlines due at `now` out of the timer heap,
    /// in order, unless the engine is paused.
    fn collect_timers(&mut self, now: Nanos) {
        self.firing.clear();
        if self.paused {
            return;
        }
        while let Some(&timer) = self.timers.heap.peek() {
            if timer.at > now {
                break;
            }
            self.timers.heap.pop();
            if self.table.is_armed(&timer) {
                self.firing.push(timer);
            }
        }
    }

    /// Calls a module's timer, if its deadline is still the one the entry
    /// names.
    fn fire(&mut self, timer: Timer, now: Nanos) {
        let Some(rule) = self.table.get_mut(timer.slot, timer.instance) else { return };
        let Some(module) = rule.modules.get_mut(timer.place) else { return };
        if module.wake != Some((timer.at, timer.order)) {
            return;
        }
        module.wake = None;
        self.timers.armed = self.timers.armed.saturating_sub(1);
        if let Some(at) = module.on_timer(now) {
            self.timers.arm(module, at, timer.slot, timer.instance, timer.place);
        }
    }

    /// Removes stale entries from the top of the timer heap, so that
    /// [`next_deadline`](Engine::next_deadline) is exact, and compacts the
    /// heap when stale entries outnumber the valid ones.
    fn settle_timers(&mut self) {
        let table = &self.table;
        let timers = &mut self.timers;
        let limit = timers.armed.saturating_mul(2).saturating_add(TIMER_SLACK);
        if timers.heap.len() > limit {
            timers.heap.retain(|timer| table.is_armed(timer));
        }
        while let Some(timer) = timers.heap.peek() {
            if table.is_armed(timer) {
                break;
            }
            timers.heap.pop();
        }
    }

    /// Continues a held packet whose deadline has come at the module after
    /// the one that held it.
    fn resume(&mut self, held: Held, now: Nanos, out: &mut Outbox) {
        self.held_bytes = self.held_bytes.saturating_sub(cost(&held.packet));
        let Some(rule) = self.table.get_mut(held.slot, held.instance) else {
            // A rule's held packets leave when it is removed, so this
            // cannot happen; were it to, the packet passes.
            out.push_packet(held.packet);
            return;
        };
        let len = held.packet.len();
        rule.held_packets = rule.held_packets.saturating_sub(1);
        if let Some(module) = rule.modules.get_mut(held.place) {
            module.stats.held_packets = module.stats.held_packets.saturating_sub(1);
            module.stats.counters_mut(held.direction).passed.add_packet(len);
        }
        let work = Work {
            packet: held.packet,
            place: held.place.saturating_add(1),
            direction: held.direction,
            captured: held.captured,
            // The packet goes on from the deadline it resumed at.
            arrived: held.at.min(now),
        };
        self.run(held.slot, held.instance, work, now, &mut Wire::Out(out, held.at));
    }

    /// Ends the holds the commands of one call decided on: the packets
    /// are due at once, in order of capture time and then sequence number,
    /// and leave straight for the wire, or with `discard` they are dropped
    /// (specification, section 10, "A rule's hold on its packets ends").
    ///
    /// One pass over the held packets, whatever the number of commands,
    /// plus a sort of those released: "in order" then holds over everything
    /// one call releases.
    fn end_holds(&mut self, ending: &Ending, now: Nanos) {
        if ending.all.is_none() && ending.rules.is_empty() {
            return;
        }
        let mut kept = core::mem::take(&mut self.held).into_vec();
        let mut index = 0;
        while let Some(held) = kept.get(index) {
            if ending.discard(held.slot, held.instance).is_some() {
                self.released.push(kept.swap_remove(index));
            } else {
                index = index.saturating_add(1);
            }
        }
        self.held = BinaryHeap::from(kept);
        self.released.sort_unstable_by_key(Held::release_key);
        for held in self.released.drain(..) {
            let discard = ending.discard(held.slot, held.instance).unwrap_or(false);
            self.held_bytes = self.held_bytes.saturating_sub(cost(&held.packet));
            let len = held.packet.len();
            // A removed rule's counters are gone with it; a rule that stays
            // counts what became of its packets.
            if let Some(rule) = self.table.get_mut(held.slot, held.instance) {
                rule.held_packets = rule.held_packets.saturating_sub(1);
                let rule_counts = counters(&mut rule.up, &mut rule.down, held.direction);
                if discard {
                    rule_counts.dropped.add_packet(len);
                } else {
                    rule_counts.passed.add_packet(len);
                }
                if let Some(module) = rule.modules.get_mut(held.place) {
                    module.stats.held_packets = module.stats.held_packets.saturating_sub(1);
                    let module_counts = module.stats.counters_mut(held.direction);
                    if discard {
                        module_counts.dropped.add_packet(len);
                    } else {
                        module_counts.passed.add_packet(len);
                    }
                }
            }
            if discard {
                self.spent.push(held.packet);
            } else {
                self.due.push_back((now, held.packet));
            }
        }
    }

    /// Applies one control-plane change, atomically, between packets.
    ///
    /// A command hands no packet back itself. The packets it releases are
    /// due at once and the ones it discards are spent, and both leave
    /// through the next [`poll`](Engine::poll):
    /// [`next_deadline`](Engine::next_deadline) is then not in the future.
    /// A host that needs them out, before the system suspends for example,
    /// polls after the command.
    ///
    /// What each command does with held packets (specification, sections
    /// 2 and 10):
    ///
    /// - [`Command::RuleRemove`] releases the rule's held packets, which
    ///   skip the rest of their chain. In a batch, a removal that comes
    ///   before a `StopAll { discard: true }` decides that its rule's
    ///   packets are released, and they leave with everything else the
    ///   batch lets go of, in one capture order.
    /// - [`Command::Pause`] and [`Command::ReleaseHeld`] release every held
    ///   packet in the same way. While paused, every packet passes and no
    ///   module's timer runs.
    /// - [`Command::StopAll`] releases them, or with `discard` drops them,
    ///   and removes every rule. Packets that have left their chain and
    ///   only wait for the next poll are sent in either case.
    ///
    /// # Errors
    ///
    /// An [`EngineError`] if the command is refused. A refused command
    /// changes nothing but the engine's time: `now` is the time of the
    /// call for every call, refused or not.
    pub fn apply(&mut self, cmd: Command, now: Nanos) -> Result<Reply, EngineError> {
        let now = self.advance(now);
        // Validate everything before anything changes, so that a batch is
        // applied whole or not at all. Once a command has validated, it
        // cannot fail to apply.
        self.validate(&cmd)?;
        let mut ending = Ending::default();
        match cmd {
            Command::Batch(commands) => {
                for command in commands {
                    self.apply_one(command, &mut ending);
                }
            }
            single => self.apply_one(single, &mut ending),
        }
        self.table.finish();
        self.end_holds(&ending, now);
        self.settle_timers();
        Ok(Reply::Done { generation: self.generation })
    }

    /// Checks a command against the rules as they are. Nothing of the
    /// engine changes.
    fn validate(&self, cmd: &Command) -> Result<(), EngineError> {
        match cmd {
            Command::Batch(commands) => self.validate_batch(commands),
            Command::RuleAdd(rule) => match self.table.slot_of(rule.id) {
                Some(_) => Err(EngineError::DuplicateRule(rule.id)),
                None => Ok(()),
            },
            Command::RuleRemove(id) => match self.table.slot_of(*id) {
                Some(_) => Ok(()),
                None => Err(EngineError::UnknownRule(*id)),
            },
            Command::Pause | Command::Resume | Command::ReleaseHeld | Command::StopAll { .. } => {
                Ok(())
            }
        }
    }

    /// Checks the commands of a batch, each against the rules as the
    /// commands before it leave them. Nothing of the engine changes.
    fn validate_batch(&self, commands: &[Command]) -> Result<(), EngineError> {
        // Only the identities decide whether a rule command is valid, so
        // the batch is played on a copy of them.
        let mut ids: BTreeSet<_> = self.table.ids().collect();
        for command in commands {
            match command {
                Command::RuleAdd(rule) => {
                    if !ids.insert(rule.id) {
                        return Err(EngineError::DuplicateRule(rule.id));
                    }
                }
                Command::RuleRemove(id) => {
                    if !ids.remove(id) {
                        return Err(EngineError::UnknownRule(*id));
                    }
                }
                Command::StopAll { .. } => ids.clear(),
                // Refused without descending into it.
                Command::Batch(_) => return Err(EngineError::NestedBatch),
                Command::Pause | Command::Resume | Command::ReleaseHeld => {}
            }
        }
        Ok(())
    }

    /// Applies one command that has validated. A command that changes the
    /// rules advances the generation, so that cached verdicts go stale.
    /// What the command does to held packets is recorded in `ending`, and
    /// done once the whole call has been applied: no packet runs between
    /// two commands of a call, so nothing can tell the difference.
    fn apply_one(&mut self, cmd: Command, ending: &mut Ending) {
        match cmd {
            Command::RuleAdd(rule) => {
                let modules: Vec<Box<dyn Module>> = rule.chain.iter().map(build_module).collect();
                self.insert_rule(rule, modules);
            }
            Command::RuleRemove(id) => {
                if let Some(slot) = self.table.slot_of(id)
                    && let Some(removed) = self.table.remove(slot)
                {
                    ending.end_rule(slot, removed.instance);
                    let armed =
                        removed.modules.iter().filter(|module| module.wake.is_some()).count();
                    self.timers.armed = self.timers.armed.saturating_sub(armed);
                }
                self.advance_generation();
            }
            Command::StopAll { discard } => {
                ending.end_all(discard);
                self.table.clear();
                self.timers.heap.clear();
                self.timers.armed = 0;
                self.advance_generation();
            }
            Command::Pause => {
                ending.end_all(false);
                self.paused = true;
            }
            Command::Resume => self.paused = false,
            Command::ReleaseHeld => ending.end_all(false),
            // A validated command is never a batch.
            Command::Batch(_) => {}
        }
    }

    /// Adds a rule whose identity is free, with one module instance for
    /// each entry of `modules`, each with its own stream.
    fn insert_rule(&mut self, rule: Rule, modules: Vec<Box<dyn Module>>) {
        let seed = self.seed;
        let states = modules
            .into_iter()
            .enumerate()
            .map(|(place, module)| ModuleState::new(module, seed, &rule, place))
            .collect();
        self.table.insert(rule, states);
        self.advance_generation();
    }

    /// Adds a rule whose chain is `modules`, in place of what the factory
    /// builds from its settings: the hook through which the engine's tests
    /// put a test module into a chain (decision Q43). `rule.chain` is
    /// ignored. Refused as [`Command::RuleAdd`] is.
    #[cfg(test)]
    pub(crate) fn add_rule_with(
        &mut self,
        rule: Rule,
        modules: Vec<Box<dyn Module>>,
        now: Nanos,
    ) -> Result<Reply, EngineError> {
        let _ = self.advance(now);
        if self.table.slot_of(rule.id).is_some() {
            return Err(EngineError::DuplicateRule(rule.id));
        }
        self.insert_rule(rule, modules);
        self.table.finish();
        Ok(Reply::Done { generation: self.generation })
    }

    /// Changes the parameter `path` of the module at place `place` of the
    /// chain of rule `id`, between two calls, as a live change will once a
    /// command carries one (the API's `rule.set_param`, M3): the hook
    /// through which the engine's tests reach
    /// [`Module::set_param`](crate::Module::set_param), which no
    /// [`Command`] reaches in M1 (interface-questions, Q56). `None` if the
    /// engine has no such rule or module.
    #[cfg(test)]
    pub(crate) fn set_param_with(
        &mut self,
        id: crate::RuleId,
        place: usize,
        path: &str,
        value: &crate::Value,
    ) -> Option<Result<(), crate::ParamError>> {
        let slot = self.table.slot_of(id)?;
        let instance = self.table.get(slot)?.instance;
        let module = self.table.get_mut(slot, instance)?.modules.get_mut(place)?;
        Some(module.module.set_param(path, value))
    }

    /// The capacity and the address of every container the packet path
    /// uses. While they stay the same, the packet path has not allocated
    /// in them.
    #[cfg(test)]
    pub(crate) fn footprint(&self) -> Vec<(usize, usize)> {
        let place = |pointer: *const u8| pointer as usize;
        vec![
            (self.due.capacity(), 0),
            (self.spent.capacity(), place(self.spent.as_ptr().cast())),
            (self.held.capacity(), place(self.held.as_slice().as_ptr().cast())),
            (self.timers.heap.capacity(), place(self.timers.heap.as_slice().as_ptr().cast())),
            (self.firing.capacity(), place(self.firing.as_ptr().cast())),
            (self.released.capacity(), place(self.released.as_ptr().cast())),
            (self.work.capacity(), 0),
        ]
    }

    /// How many packets the engine has inside: held, due, or spent and not
    /// yet handed back.
    #[cfg(test)]
    pub(crate) fn inside(&self) -> usize {
        self.held.len() + self.due.len() + self.spent.len()
    }

    /// How many packets the engine holds.
    #[cfg(test)]
    pub(crate) fn held_len(&self) -> usize {
        self.held.len()
    }

    /// The bytes the engine counts against the held-packet cap, and the
    /// bytes the packets it holds really take: the two are always equal.
    #[cfg(test)]
    pub(crate) fn held_bytes(&self) -> (u64, u64) {
        (self.held_bytes, self.held.iter().map(|held| cost(&held.packet)).sum())
    }

    /// How many entries the timer heap holds, stale ones included, and how
    /// many module instances have a pending deadline.
    #[cfg(test)]
    pub(crate) fn timer_entries(&self) -> (usize, usize) {
        (self.timers.heap.len(), self.timers.armed)
    }

    /// One more generation. The count saturates: 2^64 rule changes do not
    /// happen, and a generation must never go back to an earlier value.
    fn advance_generation(&mut self) {
        self.generation = self.generation.saturating_add(1);
    }

    /// Fills `out` with the engine's statistics as they stand, in place of
    /// whatever it held. The host keeps two [`Stats`] values, lets the
    /// engine fill the spare one on the engine thread and swaps them, so
    /// readers never lock the data path (specification, section 2).
    ///
    /// The engine counts `matched`, `passed`, `dropped`, `held` and
    /// `held_packets` for every rule and module itself (specification,
    /// section 8). From a module's [`stats`](Module::stats) it takes only
    /// the fields it cannot count itself, so no module can change the
    /// engine's counts; in M1 there is no such field, and a snapshot takes
    /// nothing from a module.
    ///
    /// The call reuses the buffers of `out`. It allocates only when the
    /// engine has more rules or modules than `out` has ever held: once
    /// each of the host's two values has held a snapshot of the rules,
    /// taking another allocates nothing. It is linear in the number of
    /// rules and modules.
    ///
    /// The call does not change the engine, its time included.
    ///
    /// ```
    /// use badwire_core::{Engine, EngineConfig, Nanos, Stats};
    ///
    /// let engine = Engine::new(EngineConfig::default(), 1);
    /// let (mut published, mut spare) = (Stats::default(), Stats::default());
    ///
    /// engine.snapshot(Nanos::from_secs(1), &mut spare);
    /// core::mem::swap(&mut published, &mut spare);
    /// assert!(published.rules().is_empty());
    /// ```
    pub fn snapshot(&self, now: Nanos, out: &mut Stats) {
        let _ = now;
        out.begin(self.health);
        for rule in self.table.in_order() {
            // TODO(interface-questions Q37): when `ModuleStats` gains a
            // counter only a module can keep (`reordered`, `resets_sent`,
            // M2), the snapshot takes that field from `Module::stats`. It
            // never takes a field the engine counts itself.
            let modules = rule.modules.iter().map(|module| module.stats.clone());
            out.push_rule(rule.rule.id, rule.up, rule.down, rule.held_packets, modules);
        }
    }
}

/// Shows the engine's state in numbers, and nothing of a packet or a
/// stream.
impl fmt::Debug for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Engine")
            .field("cfg", &self.cfg)
            .field("now", &self.now)
            .field("generation", &self.generation)
            .field("rules", &self.table.len())
            .field("due", &self.due.len())
            .field("held", &self.held.len())
            .field("held_bytes", &self.held_bytes)
            .field("spent", &self.spent.len())
            .field("paused", &self.paused)
            .field("behind", &self.behind)
            .field("health", &self.health)
            .finish_non_exhaustive()
    }
}
