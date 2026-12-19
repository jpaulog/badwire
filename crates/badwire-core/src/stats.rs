// SPDX-License-Identifier: MIT OR Apache-2.0
//! The engine's statistics: the counters and gauges of the specification,
//! section 8, and the snapshot that carries them to the host.
//!
//! # Who counts
//!
//! The engine counts `matched`, `passed`, `dropped` and `held` itself, for
//! each rule and for each module of its chain, from the verdicts and from
//! what later happens to a held packet. Only the engine knows whether a
//! packet a module asked it to hold was released at its time, released
//! early because the rule ended, dropped at the memory cap or discarded,
//! so only the engine can keep these counters exact. A module reports
//! through [`Module::stats`](crate::Module::stats) what the engine cannot
//! see, and nothing else.
//!
//! The engine ignores every field of a module's report that it counts
//! itself. In M1 that is every field of [`ModuleStats`], so a snapshot
//! takes nothing from [`Module::stats`](crate::Module::stats).

use alloc::vec::Vec;

use crate::{Direction, RuleId};

/// A count of packets and of their bytes. The bytes are the lengths of the
/// packets as they were when they were counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Count {
    /// How many packets.
    pub packets: u64,
    /// How many bytes those packets had together.
    pub bytes: u64,
}

impl Count {
    /// Counts one more packet of `len` bytes. Both counts saturate and
    /// never wrap.
    pub(crate) fn add_packet(&mut self, len: usize) {
        self.packets = self.packets.saturating_add(1);
        self.bytes = self.bytes.saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
    }
}

/// What a chain, or one module of it, did with the packets of one
/// direction: the counters of the specification, section 8, named as it
/// names them.
///
/// The fields are public and the type has a [`Default`]. Code that names
/// the fields it reads, and writes `..Counters::default()` for the rest,
/// is not broken by a counter added in a later milestone (`duplicated`,
/// `reordered`, `corrupted`, `forged`, `resets_sent`).
///
/// A packet that was matched is, at any moment, passed, dropped or still
/// held. While no module adds packets of its own, which none does before
/// M2, `matched` therefore equals `passed` plus `dropped` plus the packets
/// held now, taken over both directions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counters {
    /// For a rule: the packets it claimed, including those that bypassed
    /// or were dropped ahead of its chain because the engine was behind.
    /// For a module: the packets that reached it.
    pub matched: Count,
    /// For a rule: its packets that left the chain for the wire, at the
    /// end of the chain or released by the engine when a hold ended early,
    /// and those that bypassed the chain, unmodified, because the engine
    /// was behind (specification, section 10, "Engine falls behind").
    /// For a module: the packets it let go on, at once or after holding
    /// them.
    pub passed: Count,
    /// For a rule: its packets that were not sent, including those dropped
    /// ahead of its chain because the engine was behind and the policy is
    /// `overload: drop`. For a module: the packets it dropped, and the
    /// ones the engine dropped while the module held or wanted to hold
    /// them, at the memory cap or because held packets were discarded.
    pub dropped: Count,
    /// For a module: the packets the engine held or queued for it. For a
    /// rule: the sum over its modules, so a packet held by two modules
    /// counts twice. This counts holds that began; the packets held now
    /// are `held_packets`.
    pub held: Count,
}

/// The counters of one module of a rule's chain, for each direction.
///
/// The same type serves in three places: in a [`Stats`] snapshot, for each
/// module of each rule; in [`Ctx::stats`](crate::Ctx::stats), where a
/// module reads its own, as the engine counted them; and as what
/// [`Module::stats`](crate::Module::stats) returns, of which the engine
/// ignores every field it counts itself: in M1, all of them.
///
/// `up` counts the packets captured as outbound and `down` those captured
/// as inbound. A loopback packet is captured once, as outbound, so until
/// the flow table arrives (M4) it counts as `up`. The specification's
/// meaning of `up` for a loopback flow, from the connection's initiator to
/// its listener (section 5, Direction and loopback), needs that table.
///
/// The type is not `Copy`: the histograms of section 8 may join it, and a
/// reader should borrow it. Whatever joins it must be stored inline:
/// [`Module::stats`](crate::Module::stats) returns the type by value, and
/// a snapshot must not allocate.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModuleStats {
    /// The packets leaving this machine.
    pub up: Counters,
    /// The packets arriving at this machine.
    pub down: Counters,
    /// `held_packets`: how many packets the engine holds or queues for the
    /// module now, in both directions.
    pub held_packets: u64,
}

impl ModuleStats {
    /// The counters of the direction a packet was captured in.
    pub(crate) fn counters_mut(&mut self, direction: Direction) -> &mut Counters {
        match direction {
            Direction::Outbound => &mut self.up,
            Direction::Inbound => &mut self.down,
        }
    }
}

/// The counters of one rule in a [`Stats`] snapshot. The counters of the
/// modules of its chain are read with [`Stats::modules`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuleStats {
    /// Which rule.
    pub id: RuleId,
    /// The packets leaving this machine, as for [`ModuleStats::up`].
    pub up: Counters,
    /// The packets arriving at this machine.
    pub down: Counters,
    /// `held_packets`: how many of the rule's packets the engine holds or
    /// queues now, in both directions.
    pub held_packets: u64,
}

/// The engine's health counters (specification, section 8). Each counts
/// packets, and any value above zero is worth a warning: it means packets
/// went past the rules, or were lost, for a reason no rule asked for.
///
/// The fields are public and the type has a [`Default`], so a counter
/// added later (`unclassified_passed`, `script_errors`) breaks no caller
/// that builds the value with `..Default::default()`.
/// `oversize_dropped`, `send_refused` and `tap_dropped` are counted by the
/// backend and the host, not by the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Health {
    /// Packets that a rule claimed and that bypassed its chain,
    /// unmodified, because the engine was behind (specification, section
    /// 10, "Engine falls behind"). A packet no rule claims passes as
    /// always and is not counted here. Each is also counted as `matched`
    /// and `passed` for its rule, and for none of its modules.
    pub overload_bypass: u64,
    /// Packets that a rule claimed and that were dropped ahead of its
    /// chain because the engine was behind and the policy is
    /// `overload: drop`. Each is also counted as `matched` and `dropped`
    /// for its rule, and for none of its modules.
    pub overload_dropped: u64,
    /// Diverted packets that did not parse as IP and passed unmodified.
    pub unparsed_passed: u64,
    /// Packets that arrived marked "pass only", because the host had no
    /// spare buffer left, and passed unmodified at once.
    pub buffer_bypass: u64,
    /// Packets a module wanted held or queued that were dropped instead,
    /// because the held-packet memory cap was reached. Each is also
    /// counted as `dropped` for its rule and module.
    pub held_cap_dropped: u64,
}

/// The engine's statistics at one moment, filled by
/// [`Engine::snapshot`](crate::Engine::snapshot): the health counters, and
/// the counters and gauges of every rule and every module of its chain
/// (specification, section 8).
///
/// The host keeps two values. It lets the engine fill the spare one, on
/// the engine thread, and swaps it with the published one, so readers
/// never lock the data path. Filling reuses the value's buffers: it
/// allocates only when the engine has more rules or modules than this
/// value has ever held.
///
/// ```
/// use badwire_core::{
///     Command, DelaySettings, Engine, EngineConfig, ModuleSettings, Nanos, Rule, Stats,
/// };
///
/// let mut engine = Engine::new(EngineConfig::default(), 1);
/// let rule = Rule {
///     chain: vec![
///         ModuleSettings::Delay(DelaySettings::constant(Nanos::ZERO)),
///         ModuleSettings::Blackhole,
///     ],
///     ..Rule::default()
/// };
/// engine.apply(Command::RuleAdd(rule), Nanos::ZERO)?;
///
/// let mut stats = Stats::default();
/// engine.snapshot(Nanos::ZERO, &mut stats);
///
/// assert_eq!(stats.rules().len(), 1);
/// for (index, rule) in stats.rules().iter().enumerate() {
///     assert_eq!(stats.modules(index).len(), 2);
///     let held: u64 = stats.modules(index).iter().map(|module| module.held_packets).sum();
///     assert_eq!(held, rule.held_packets);
/// }
/// assert_eq!(stats.health().unparsed_passed, 0);
/// # Ok::<(), badwire_core::EngineError>(())
/// ```
///
/// The flow table is not part of a snapshot; it is read through a paged
/// query of its own.
// TODO(interface-questions Q27): decided; the flow-table query arrives
// with the flow table (M3, M4), and the roll-ups for groups, processes and
// flows with those.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Stats {
    health: Health,
    /// One entry for each rule, in the order the engine checks them.
    rules: Vec<RuleStats>,
    /// For each rule, in the same order, where its modules end in
    /// `modules`. They start where those of the rule before it end.
    chain_ends: Vec<usize>,
    /// The modules of all rules, rule after rule, each chain in order.
    modules: Vec<ModuleStats>,
}

impl Stats {
    /// The engine's health counters.
    #[must_use]
    pub fn health(&self) -> &Health {
        &self.health
    }

    /// The counters of every rule, in the order the engine checks the
    /// rules: descending priority, and rules of equal priority in the
    /// order they were added.
    #[must_use]
    pub fn rules(&self) -> &[RuleStats] {
        &self.rules
    }

    /// The counters of the modules of one rule, in the order of its chain.
    /// `rule` is the rule's place in [`rules`](Stats::rules). Empty if the
    /// snapshot has no rule at that place.
    #[must_use]
    pub fn modules(&self, rule: usize) -> &[ModuleStats] {
        let Some(&end) = self.chain_ends.get(rule) else { return &[] };
        let first = match rule.checked_sub(1) {
            Some(before) => self.chain_ends.get(before).copied().unwrap_or(end),
            None => 0,
        };
        self.modules.get(first..end).unwrap_or_default()
    }

    /// The capacities of the three lists: how many rules, chain ends and
    /// modules the value can hold without allocating.
    #[cfg(test)]
    pub(crate) fn capacities(&self) -> (usize, usize, usize) {
        (self.rules.capacity(), self.chain_ends.capacity(), self.modules.capacity())
    }

    /// Starts a new snapshot: removes every rule and module, keeps the
    /// buffers and sets the health counters.
    pub(crate) fn begin(&mut self, health: Health) {
        self.health = health;
        self.rules.clear();
        self.chain_ends.clear();
        self.modules.clear();
    }

    /// Adds the next rule in checking order, with the counters of the
    /// modules of its chain.
    pub(crate) fn push_rule(
        &mut self,
        id: RuleId,
        up: Counters,
        down: Counters,
        held_packets: u64,
        modules: impl IntoIterator<Item = ModuleStats>,
    ) {
        self.modules.extend(modules);
        self.chain_ends.push(self.modules.len());
        self.rules.push(RuleStats { id, up, down, held_packets });
    }
}

#[cfg(test)]
mod tests {
    use super::{Count, Counters, Health, ModuleStats, RuleStats, Stats};
    use crate::RuleId;

    fn count(packets: u64, bytes: u64) -> Count {
        Count { packets, bytes }
    }

    fn module(matched: u64) -> ModuleStats {
        ModuleStats {
            up: Counters { matched: count(matched, matched * 100), ..Counters::default() },
            ..ModuleStats::default()
        }
    }

    /// A snapshot of three rules with two, no and one module.
    fn filled(stats: &mut Stats) {
        stats.begin(Health { unparsed_passed: 3, ..Health::default() });
        let up = Counters { matched: count(9, 900), passed: count(4, 400), ..Counters::default() };
        stats.push_rule(RuleId(7), up, Counters::default(), 5, [module(1), module(2)]);
        stats.push_rule(RuleId(3), Counters::default(), Counters::default(), 0, []);
        stats.push_rule(RuleId(8), Counters::default(), up, 0, [module(3)]);
    }

    #[test]
    fn new_statistics_are_empty_and_zero() {
        let stats = Stats::default();
        assert_eq!(*stats.health(), Health::default());
        assert!(stats.rules().is_empty());

        let health = Health::default();
        assert_eq!(
            [
                health.overload_bypass,
                health.overload_dropped,
                health.unparsed_passed,
                health.buffer_bypass,
                health.held_cap_dropped,
            ],
            [0; 5]
        );
        assert_eq!(ModuleStats::default().up.matched, count(0, 0));
        assert_eq!(ModuleStats::default().held_packets, 0);
    }

    #[test]
    fn a_module_reports_only_the_counters_it_names() {
        // A module writes the fields it counts and the default for the
        // rest, so a field added later breaks no module.
        let dropped = Counters { dropped: count(2, 120), ..Counters::default() };
        let stats = ModuleStats { down: dropped, ..ModuleStats::default() };
        assert_eq!(stats.down.dropped, count(2, 120));
        assert_eq!(stats.down.matched, Count::default());
        assert_eq!(stats.down.passed, Count::default());
        assert_eq!(stats.down.held, Count::default());
        assert_eq!(stats.up, Counters::default());
    }

    #[test]
    fn a_snapshot_lists_each_rule_with_the_modules_of_its_chain() {
        let mut stats = Stats::default();
        filled(&mut stats);

        assert_eq!(stats.health().unparsed_passed, 3);
        let ids: Vec<RuleId> = stats.rules().iter().map(|rule| rule.id).collect();
        assert_eq!(ids, [RuleId(7), RuleId(3), RuleId(8)], "in the order they were pushed");

        let [first, second, third] = stats.rules() else { panic!("not three rules") };
        assert_eq!(first.up.matched, count(9, 900));
        assert_eq!(first.up.passed, count(4, 400));
        assert_eq!(first.down, Counters::default());
        assert_eq!(first.held_packets, 5);
        assert_eq!(stats.modules(0), [module(1), module(2)]);
        assert_eq!(second.id, RuleId(3));
        assert!(stats.modules(1).is_empty());
        assert_eq!(third.down.matched, count(9, 900));
        assert_eq!(stats.modules(2), [module(3)]);
    }

    #[test]
    fn filling_again_replaces_everything_and_keeps_the_buffers() {
        let mut stats = Stats::default();
        filled(&mut stats);
        let buffers = |stats: &Stats| {
            let places = (stats.rules.as_ptr(), stats.chain_ends.as_ptr(), stats.modules.as_ptr());
            let sizes =
                (stats.rules.capacity(), stats.chain_ends.capacity(), stats.modules.capacity());
            (places, sizes)
        };
        let before = buffers(&stats);
        let first = stats.clone();

        // The same rules again: nothing is left over and nothing moves.
        filled(&mut stats);
        assert_eq!(stats, first);
        assert_eq!(buffers(&stats), before, "no new allocation");

        // Fewer rules: the rest is gone, and the buffers are still there.
        stats.begin(Health::default());
        stats.push_rule(RuleId(1), Counters::default(), Counters::default(), 0, [module(9)]);
        assert_eq!(stats.rules().len(), 1);
        assert_eq!(stats.modules(0), [module(9)]);
        assert!(stats.modules(1).is_empty(), "the modules of a rule that is gone");
        assert_eq!(*stats.health(), Health::default());
        assert_eq!(buffers(&stats), before);
    }

    #[test]
    fn a_smaller_snapshot_keeps_the_large_buffers() {
        // Only a buffer that is cleared and reused keeps its size: one made
        // anew for a single rule would be small.
        let mut stats = Stats::default();
        stats.begin(Health::default());
        for id in 0..200 {
            stats.push_rule(
                RuleId(id),
                Counters::default(),
                Counters::default(),
                0,
                [module(1), module(2), module(3)],
            );
        }
        let large = stats.capacities();
        assert!(large.0 >= 200 && large.1 >= 200 && large.2 >= 600, "{large:?}");

        stats.begin(Health::default());
        stats.push_rule(RuleId(1), Counters::default(), Counters::default(), 0, [module(9)]);
        assert_eq!(stats.rules().len(), 1);
        assert_eq!(stats.capacities(), large);
    }

    #[test]
    fn the_modules_of_a_rule_that_is_not_there_are_none() {
        let mut stats = Stats::default();
        assert!(stats.modules(0).is_empty());
        filled(&mut stats);
        for index in [3, 4, usize::MAX] {
            assert!(stats.modules(index).is_empty(), "{index}");
        }
    }

    #[test]
    fn rule_statistics_compare_by_what_they_count() {
        // Two snapshots list a rule at different places; its entry is the
        // same when its counters are.
        let mut one = Stats::default();
        one.begin(Health::default());
        one.push_rule(RuleId(1), Counters::default(), Counters::default(), 0, [module(1)]);
        one.push_rule(RuleId(2), Counters::default(), Counters::default(), 4, [module(2)]);
        let mut other = Stats::default();
        other.begin(Health::default());
        other.push_rule(RuleId(2), Counters::default(), Counters::default(), 4, [module(2)]);

        assert_eq!(one.rules()[1], other.rules()[0]);
        assert_eq!(
            one.rules()[1],
            RuleStats { id: RuleId(2), held_packets: 4, ..RuleStats::default() }
        );
        assert_ne!(one.rules()[0], other.rules()[0]);
    }
}
