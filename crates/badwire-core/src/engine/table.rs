// SPDX-License-Identifier: MIT OR Apache-2.0
//! The rule table: the rules in the order they are checked, each with the
//! module instances of its chain and the counters the engine keeps for
//! both (specification, sections 5 and 8).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cmp::Reverse;

use super::held::Timer;
use crate::module::Stream;
use crate::{
    Counters, Ctx, Module, ModuleSettings, ModuleStats, Nanos, Packet, ParamError, Rule, RuleId,
    Value, Verdict,
};

/// One module instance of a rule's chain and everything the engine keeps
/// for it. In M1 a module has one scope instance, the rule, so its counters
/// and its pending deadline sit here too.
pub(super) struct ModuleState {
    /// The module itself.
    pub(super) module: Box<dyn Module>,
    /// The module instance's random stream (decision Q36).
    pub(super) stream: Stream,
    /// What the engine has counted for the module (decision Q37).
    pub(super) stats: ModuleStats,
    /// The module's pending deadline, one for each module instance and
    /// scope instance (decision Q12), with the order number of the timer
    /// entry that stands for it. Only that entry is valid: an older entry
    /// for the same time, left from a request that was replaced, is not.
    pub(super) wake: Option<(Nanos, u64)>,
}

impl ModuleState {
    /// A module instance at place `place` of the chain of `rule`, in a run
    /// with seed `run`.
    pub(super) fn new(module: Box<dyn Module>, run: u64, rule: &Rule, place: usize) -> Self {
        Self {
            module,
            stream: Stream::for_module(run, rule.id, rule.seed, place),
            stats: ModuleStats::default(),
            wake: None,
        }
    }

    /// Calls the module at `now` for one packet, which reached it at
    /// `arrived`. Returns its verdict and the deadline it asked for during
    /// the call, if any.
    pub(super) fn on_packet(
        &mut self,
        packet: &mut Packet,
        now: Nanos,
        arrived: Nanos,
    ) -> (Verdict, Option<Nanos>) {
        let mut ctx = Ctx::from_parts(now, arrived, &mut self.stream, &self.stats);
        let verdict = self.module.on_packet(packet, &mut ctx);
        (verdict, ctx.requested_wake())
    }

    /// Calls the module's timer, at `now`. Returns the deadline it asked
    /// for during the call, if any.
    pub(super) fn on_timer(&mut self, now: Nanos) -> Option<Nanos> {
        let mut ctx = Ctx::from_parts(now, now, &mut self.stream, &self.stats);
        self.module.on_timer(&mut ctx);
        ctx.requested_wake()
    }
}

/// One rule of the table, its module instances and its counters.
pub(super) struct RuleState {
    /// The rule as it was added.
    pub(super) rule: Rule,
    /// Tells this rule apart from every other rule that was ever in the
    /// same slot, so that nothing kept for a removed rule reaches its
    /// successor.
    pub(super) instance: u64,
    /// One instance for each entry of the chain, in chain order.
    pub(super) modules: Vec<ModuleState>,
    /// The rule's counters for packets captured as outbound.
    pub(super) up: Counters,
    /// The rule's counters for packets captured as inbound.
    pub(super) down: Counters,
    /// How many of the rule's packets the engine holds now.
    pub(super) held_packets: u64,
}

/// The rules, each in a slot that does not move while the rule exists, and
/// the order in which they are checked.
///
/// A slot is what a held packet and a pending deadline keep to find their
/// rule again in constant time. The checking order is a separate list of
/// slots, so a rule added or removed moves no slot.
///
/// # Costs
///
/// Matching a packet walks the enabled rules in checking order until one
/// claims it, so it is linear in the number of rules. The per-flow verdict
/// cache of section 11 (Data-path rules), which makes it one hash lookup
/// after a flow's first packet, arrives with the flow table.
///
/// Finding a rule by its identity, adding one and removing one each cost a
/// logarithm of the number of rules. The checking order is rebuilt once,
/// by [`Table::finish`], after all the commands of one call, so a batch of
/// `k` rule commands applied to `n` rules costs about `(n + k) log(n + k)`.
#[derive(Default)]
pub(super) struct Table {
    slots: Vec<Option<RuleState>>,
    /// Slots that hold no rule, for reuse.
    free: Vec<usize>,
    /// The slot of each rule, by identity. A `BTreeMap` and not a hash
    /// map: the host chooses identities, and nothing here may depend on a
    /// hash map's order (specification, section 2).
    ids: BTreeMap<RuleId, usize>,
    /// The slots of the rules in checking order: descending priority, and
    /// rules of equal priority in the order they were added. Valid only
    /// when `stale` is false.
    order: Vec<usize>,
    /// Rules were added or removed since `order` was built.
    stale: bool,
    /// The instance number of the next rule added. It also orders rules of
    /// equal priority: a rule added later has a larger one.
    next_instance: u64,
}

impl Table {
    /// How many rules the table holds.
    pub(super) fn len(&self) -> usize {
        self.ids.len()
    }

    /// The slot of the rule with this identity.
    pub(super) fn slot_of(&self, id: RuleId) -> Option<usize> {
        self.ids.get(&id).copied()
    }

    /// The identities of the rules, in no particular order.
    pub(super) fn ids(&self) -> impl Iterator<Item = RuleId> + '_ {
        self.ids.keys().copied()
    }

    /// The rule in a slot.
    pub(super) fn get(&self, slot: usize) -> Option<&RuleState> {
        self.slots.get(slot).and_then(Option::as_ref)
    }

    /// The rule in a slot, if it is the instance named.
    pub(super) fn get_mut(&mut self, slot: usize, instance: u64) -> Option<&mut RuleState> {
        self.slots.get_mut(slot).and_then(Option::as_mut).filter(|rule| rule.instance == instance)
    }

    /// Whether a timer entry is the one that stands for its module's
    /// pending deadline: its rule is the instance named, and the module at
    /// its place waits for this very entry.
    pub(super) fn is_armed(&self, timer: &Timer) -> bool {
        self.get(timer.slot)
            .filter(|rule| rule.instance == timer.instance)
            .and_then(|rule| rule.modules.get(timer.place))
            .is_some_and(|module| module.wake == Some((timer.at, timer.order)))
    }

    /// The rules in checking order. Call [`Table::finish`] first after a
    /// change.
    pub(super) fn in_order(&self) -> impl Iterator<Item = &RuleState> {
        self.order.iter().filter_map(|&slot| self.get(slot))
    }

    /// The slot and instance of the first enabled rule, in checking order,
    /// whose predicate the packet matches.
    pub(super) fn claim(&self, packet: &Packet) -> Option<(usize, u64)> {
        self.order.iter().find_map(|&slot| {
            self.get(slot)
                .filter(|rule| rule.rule.enabled && rule.rule.predicate.matches(packet))
                .map(|rule| (slot, rule.instance))
        })
    }

    /// Adds a rule with its module instances and returns its slot. The
    /// caller has checked that no rule has its identity. The rule is
    /// checked after every rule of the same or a higher priority once
    /// [`Table::finish`] has run.
    pub(super) fn insert(&mut self, rule: Rule, modules: Vec<ModuleState>) -> usize {
        let instance = self.next_instance;
        // 2^64 rules are never added; wrapping keeps the arithmetic total.
        self.next_instance = self.next_instance.wrapping_add(1);
        let id = rule.id;
        let state = RuleState {
            rule,
            instance,
            modules,
            up: Counters::default(),
            down: Counters::default(),
            held_packets: 0,
        };
        let slot = match self.free.pop() {
            Some(slot) => {
                if let Some(free) = self.slots.get_mut(slot) {
                    *free = Some(state);
                }
                slot
            }
            None => {
                self.slots.push(Some(state));
                self.slots.len().saturating_sub(1)
            }
        };
        self.ids.insert(id, slot);
        self.stale = true;
        slot
    }

    /// Removes the rule in a slot and frees the slot.
    pub(super) fn remove(&mut self, slot: usize) -> Option<RuleState> {
        let removed = self.slots.get_mut(slot).and_then(Option::take)?;
        self.ids.remove(&removed.rule.id);
        self.free.push(slot);
        self.stale = true;
        Some(removed)
    }

    /// Removes every rule.
    pub(super) fn clear(&mut self) {
        self.slots.clear();
        self.free.clear();
        self.ids.clear();
        self.order.clear();
        self.stale = false;
    }

    /// Rebuilds the checking order after rules were added or removed:
    /// descending priority, then the order of adding. Linear in the number
    /// of rules, times a logarithm for the sort.
    pub(super) fn finish(&mut self) {
        if !self.stale {
            return;
        }
        self.order.clear();
        self.order.extend(self.ids.values().copied());
        let slots = &self.slots;
        self.order.sort_unstable_by_key(|&slot| {
            slots
                .get(slot)
                .and_then(Option::as_ref)
                .map(|rule| (Reverse(rule.rule.priority), rule.instance))
        });
        self.stale = false;
    }
}

/// Builds the module for one entry of a rule's chain (decision Q43).
///
/// The engine calls this once for each entry when a rule is added, never
/// on the packet path.
// TODO(interface-questions Q43): task M1-03 replaces the three
// pass-through modules with `delay`, `loss` and `blackhole`, and the test
// `the_factory_gives_every_entry_a_module_that_passes_every_packet`.
pub(super) fn build_module(settings: &ModuleSettings) -> Box<dyn Module> {
    match settings {
        ModuleSettings::Delay(_) | ModuleSettings::Loss(_) | ModuleSettings::Blackhole => {
            Box::new(PassThrough)
        }
    }
}

/// The module every chain entry gets until task M1-03: it passes every
/// packet unchanged and has no parameter.
struct PassThrough;

impl Module for PassThrough {
    fn on_packet(&mut self, _pkt: &mut Packet, _ctx: &mut Ctx<'_>) -> Verdict {
        Verdict::Pass
    }

    fn set_param(&mut self, _path: &str, _value: &Value) -> Result<(), ParamError> {
        Err(ParamError::UnknownPath)
    }

    fn stats(&self) -> ModuleStats {
        ModuleStats::default()
    }
}
