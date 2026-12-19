// SPDX-License-Identifier: MIT OR Apache-2.0
//! The engine API of the specification, section 2 (Engine contract).

use alloc::collections::{BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::fmt;

use crate::{
    Command, Counters, EngineError, Health, ModuleStats, Nanos, Outbox, Packet, Reply, Rule,
    RuleId, SideEvent, Stats,
};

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
/// only what it changes, and a new field does not break it:
///
/// ```
/// use badwire_core::{EngineConfig, Nanos};
///
/// let cfg = EngineConfig { classify_grace: Nanos::from_millis(10), ..EngineConfig::default() };
/// assert_eq!(cfg.held_cap_bytes, 256 * 1024 * 1024);
/// ```
///
/// The engine of this change matches no rule and reads none of these
/// settings yet.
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
    /// Default 256 MiB.
    pub held_cap_bytes: u64,
    /// What happens to packets while the engine is behind.
    pub overload: OverloadPolicy,
    /// The lag, `now` minus a packet's capture time at ingest, above which
    /// the engine counts as behind. It counts as caught up again below half
    /// of it (specification, section 10). Default 20 ms.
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
    // confirms the key's width.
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
/// drains its output. One thread owns it.
///
/// # Time
///
/// [`ingest`](Engine::ingest), [`notify`](Engine::notify),
/// [`poll`](Engine::poll) and [`apply`](Engine::apply) take `now`, the time
/// of the call on the engine clock. Time never runs backwards inside the
/// engine: if a host passes a `now` smaller than an earlier one, the engine
/// uses the largest value it has seen. A packet's capture time and an
/// event's time are at most `now`, and a later one is treated as `now`
/// (specification, section 2, Time). The engine of this draft reads
/// neither, so that last rule has no effect yet.
///
/// # What the engine does today
///
/// It has the API of the specification and passes every packet through:
/// "a packet no rule claims is reinjected at once, unmodified" (section 5,
/// Rule model). It keeps the rules it is given, in the order it will check
/// them, and matches no packet against them yet. The rule table, the module
/// chains, the scheduler and the PRNG streams are the next changes of M1.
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
// TODO(interface-questions Q29): decided; the engine measures its lag at
// ingest and bypasses the chain above `EngineConfig::overload_lag`. It
// arrives in M1 with the first module chain.
#[derive(Debug)]
pub struct Engine {
    #[expect(dead_code, reason = "read from M1 on; kept so `new` has the spec's signature")]
    cfg: EngineConfig,
    #[expect(dead_code, reason = "read from M1 on; kept so `new` has the spec's signature")]
    seed: u64,
    /// Packets waiting for the next poll, in the order they were ingested,
    /// each with the time from which it may be sent. The times never
    /// decrease along the queue, because `now` never does.
    // TODO(interface-questions Q10, Q31): decided; the engine's heap of
    // held packets and the queues it keeps for modules arrive with the
    // first module that holds a packet. Until then this queue is all the
    // engine has.
    // TODO(interface-questions Q31): nothing bounds this queue yet; the
    // held-packet memory cap of section 11, which the engine counts over
    // its heap and every queue, arrives with them.
    due: VecDeque<(Nanos, Packet)>,
    /// The largest `now` any call has passed: the engine's time.
    now: Nanos,
    /// The sequence number of the next packet ingested.
    next_seq: u64,
    /// Grows whenever rules or target groups change.
    generation: u64,
    /// The rules, in the order they are checked: descending priority, and
    /// rules of equal priority in the order they were added. No two have
    /// the same identity.
    rules: Vec<Rule>,
    /// The health counters. Each saturates and never wraps.
    health: Health,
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
            due: VecDeque::new(),
            now: Nanos::ZERO,
            next_seq: 1,
            generation: 0,
            rules: Vec::new(),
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
    /// carried before survives.
    ///
    /// The engine then parses the packet, once, and keeps the layout with
    /// it. Two kinds of packet pass at once, unmodified, whatever the
    /// rules say, and a health counter says so (specification, sections 2
    /// and 10):
    ///
    /// - A packet the host [marked "pass only"](Packet::mark_pass_only) is
    ///   counted as `buffer_bypass`. It is not parsed, and the engine takes
    ///   the mark off.
    /// - A packet that does not parse as IP is counted as
    ///   `unparsed_passed`.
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
        } else if !pkt.classify() {
            self.health.unparsed_passed = self.health.unparsed_passed.saturating_add(1);
        }
        self.due.push_back((now, pkt));
    }

    /// Feeds a side-band event: flow opened or closed, process started or
    /// exited, DNS answer observed.
    ///
    /// An engine with no rules has no use for the event and drops it.
    pub fn notify(&mut self, ev: SideEvent, now: Nanos) {
        let _ = self.advance(now);
        let _ = ev;
    }

    /// Earliest time at which [`poll`](Engine::poll) will have work, if
    /// any. The host sets its timer to it. A time that is not in the future
    /// means "poll now".
    #[must_use]
    pub fn next_deadline(&self) -> Option<Nanos> {
        self.due.front().map(|(at, _)| *at)
    }

    /// Drains everything due at `now` into `out`: packets to send, spent
    /// packets, events to log and requests to the host. Nothing is
    /// released before its deadline.
    pub fn poll(&mut self, now: Nanos, out: &mut Outbox) {
        let now = self.advance(now);
        while self.due.front().is_some_and(|(at, _)| *at <= now) {
            if let Some((_, pkt)) = self.due.pop_front() {
                out.push_packet(pkt);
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
    /// The engine of this change matches no packet against its rules and
    /// holds none, so a command changes the rules and no packet. Packets
    /// waiting for the next poll have left their chain and are sent
    /// whatever the command.
    ///
    /// # Errors
    ///
    /// An [`EngineError`] if the command is refused. A refused command
    /// changes nothing but the engine's time: `now` is the time of the
    /// call for every call, refused or not.
    pub fn apply(&mut self, cmd: Command, now: Nanos) -> Result<Reply, EngineError> {
        let _ = self.advance(now);
        // Validate everything before anything changes, so that a batch is
        // applied whole or not at all. Once a command has validated, it
        // cannot fail to apply.
        self.validate(&cmd)?;
        match cmd {
            Command::Batch(commands) => {
                for command in commands {
                    self.apply_one(command);
                }
            }
            single => self.apply_one(single),
        }
        Ok(Reply::Done { generation: self.generation })
    }

    /// Where the rule with this identity is in the table.
    fn rule_position(&self, id: RuleId) -> Option<usize> {
        self.rules.iter().position(|rule| rule.id == id)
    }

    /// Checks a command against the rules as they are. Nothing of the
    /// engine changes.
    fn validate(&self, cmd: &Command) -> Result<(), EngineError> {
        match cmd {
            Command::Batch(commands) => self.validate_batch(commands),
            Command::RuleAdd(rule) => match self.rule_position(rule.id) {
                Some(_) => Err(EngineError::DuplicateRule(rule.id)),
                None => Ok(()),
            },
            Command::RuleRemove(id) => match self.rule_position(*id) {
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
        let mut ids: BTreeSet<RuleId> = self.rules.iter().map(|rule| rule.id).collect();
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
    fn apply_one(&mut self, cmd: Command) {
        match cmd {
            Command::RuleAdd(rule) => {
                // After every rule of the same or a higher priority: ties
                // are checked in the order they were added.
                let at = self.rules.partition_point(|other| other.priority >= rule.priority);
                self.rules.insert(at, rule);
                self.advance_generation();
            }
            Command::RuleRemove(id) => {
                if let Some(at) = self.rule_position(id) {
                    self.rules.remove(at);
                }
                self.advance_generation();
            }
            Command::StopAll { .. } => {
                self.rules.clear();
                self.advance_generation();
            }
            // Nothing is held and nothing is impaired yet, so there is
            // nothing to pause or release. A validated command is never a
            // batch.
            Command::Pause | Command::Resume | Command::ReleaseHeld | Command::Batch(_) => {}
        }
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
    /// The call reuses the buffers of `out`. It allocates only when the
    /// engine has more rules or modules than `out` has ever held: once
    /// each of the host's two values has held a snapshot of the rules,
    /// taking another allocates nothing.
    ///
    /// The call does not change the engine, its time included.
    ///
    /// The engine of this change matches no packet against its rules, so
    /// every rule and module counter is zero.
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
        for rule in &self.rules {
            let modules = rule.chain.iter().map(|_| ModuleStats::default());
            out.push_rule(rule.id, Counters::default(), Counters::default(), 0, modules);
        }
    }
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr};

    use super::{Engine, EngineConfig, OverloadPolicy};
    use crate::{
        Command, DelaySettings, Direction, Endpoint, EngineError, FlowOperation, Health,
        ModuleSettings, ModuleStats, Nanos, Outbox, Packet, PacketMeta, ProcessKey, Reply, Rule,
        RuleId, SideEvent, Stats,
    };

    fn engine() -> Engine {
        Engine::new(EngineConfig::default(), 1)
    }

    fn meta(captured_at: u64) -> PacketMeta {
        PacketMeta {
            captured_at: Nanos::new(captured_at),
            direction: Direction::Inbound,
            interface: 2,
            ..PacketMeta::default()
        }
    }

    fn ingest(engine: &mut Engine, byte: u8, now: u64) {
        engine.ingest(Packet::from_bytes(&[byte, byte], meta(now)), Nanos::new(now));
    }

    fn first_bytes(outbox: &Outbox) -> Vec<u8> {
        outbox.packets().iter().map(|entry| entry.packet().bytes()[0]).collect()
    }

    #[test]
    fn a_new_engine_has_no_work() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        assert_eq!(engine.next_deadline(), None);
        engine.poll(Nanos::new(1_000), &mut outbox);
        assert!(outbox.is_empty());
    }

    #[test]
    fn packets_come_back_unchanged_and_in_order() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        for byte in 1..=5 {
            ingest(&mut engine, byte, 100);
        }
        assert_eq!(engine.next_deadline(), Some(Nanos::new(100)));

        engine.poll(Nanos::new(100), &mut outbox);
        assert!(outbox.spent().is_empty() && outbox.requests().is_empty());
        let sent: Vec<Packet> = outbox.drain_packets().map(|e| e.into_packet()).collect();
        assert_eq!(sent.len(), 5);
        for (byte, packet) in (1..=5_u8).zip(&sent) {
            assert_eq!(packet.bytes(), [byte, byte]);
            assert_eq!(*packet.meta(), meta(100));
        }
        assert_eq!(engine.next_deadline(), None);
    }

    #[test]
    fn a_packet_is_due_from_the_time_it_was_ingested() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        ingest(&mut engine, 1, 500);
        assert_eq!(engine.next_deadline(), Some(Nanos::new(500)));
        ingest(&mut engine, 2, 800);
        assert_eq!(engine.next_deadline(), Some(Nanos::new(500)), "the earliest one");

        engine.poll(Nanos::new(800), &mut outbox);
        assert_eq!(first_bytes(&outbox), [1, 2]);
        assert_eq!(engine.next_deadline(), None);
    }

    #[test]
    fn ingest_numbers_packets_in_order_and_removes_their_marks() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        for byte in 1..=3 {
            // A reused buffer: filled by a backend, and marked by whatever
            // used it before.
            let mut packet = Packet::with_capacity(16);
            packet.set_bytes(&[byte]).unwrap();
            packet.mark_forged();
            assert!(packet.is_modified());
            engine.ingest(packet, Nanos::new(10));
        }

        engine.poll(Nanos::new(10), &mut outbox);
        let numbers: Vec<u64> = outbox.packets().iter().map(|e| e.packet().seq()).collect();
        assert_eq!(numbers, [1, 2, 3]);
        for entry in outbox.packets() {
            assert!(!entry.packet().is_modified());
            assert!(!entry.packet().is_forged());
        }
    }

    #[test]
    fn the_packet_keeps_the_metadata_it_arrived_with() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        let captured = PacketMeta { backend_token: 7, ..meta(40) };
        engine.ingest(Packet::from_bytes(&[9], captured), Nanos::new(50));

        engine.poll(Nanos::new(50), &mut outbox);
        assert_eq!(*outbox.packets()[0].packet().meta(), captured);
    }

    #[test]
    fn a_poll_with_an_earlier_time_uses_the_latest_time_seen() {
        // Time never runs backwards inside the engine. The packet was
        // ingested at 900, so the engine's time is 900 and the packet is
        // due, whatever a later call claims.
        let mut engine = engine();
        let mut outbox = Outbox::new();
        ingest(&mut engine, 1, 900);

        engine.poll(Nanos::new(400), &mut outbox);
        assert_eq!(first_bytes(&outbox), [1]);
        assert_eq!(engine.next_deadline(), None);
    }

    #[test]
    fn an_ingest_with_an_earlier_time_is_due_at_the_latest_time_seen() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        engine.poll(Nanos::new(1_000), &mut outbox);
        ingest(&mut engine, 1, 300);
        assert_eq!(engine.next_deadline(), Some(Nanos::new(1_000)));

        // Every call moves the engine's time, `notify` and `apply` too.
        let process = ProcessKey { pid: 1, created: 0 };
        engine.notify(SideEvent::ProcessExited { at: Nanos::new(1), process }, Nanos::new(2_000));
        ingest(&mut engine, 2, 300);
        assert_eq!(
            engine.apply(Command::Pause, Nanos::new(3_000)),
            Ok(Reply::Done { generation: 0 })
        );
        ingest(&mut engine, 3, 300);

        engine.poll(Nanos::new(1_999), &mut outbox);
        assert_eq!(first_bytes(&outbox), [1, 2, 3], "the engine's time is 3000 by now");
    }

    #[test]
    fn time_going_backwards_never_panics_or_reorders() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        let times = [u64::MAX, 0, 5, u64::MAX - 1, 0, 77];
        for (byte, now) in (1_u8..).zip(times) {
            ingest(&mut engine, byte, now);
            engine.poll(Nanos::new(now / 2), &mut outbox);
        }
        assert_eq!(first_bytes(&outbox), [1, 2, 3, 4, 5, 6]);
        assert_eq!(engine.next_deadline(), None);
    }

    #[test]
    fn poll_appends_to_what_the_outbox_already_holds() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        ingest(&mut engine, 1, 10);
        engine.poll(Nanos::new(10), &mut outbox);
        ingest(&mut engine, 2, 20);
        engine.poll(Nanos::new(20), &mut outbox);

        assert_eq!(first_bytes(&outbox), [1, 2]);
    }

    #[test]
    fn side_events_do_not_disturb_packets() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        ingest(&mut engine, 1, 10);
        let process = ProcessKey { pid: 4, created: 0 };
        let flow = Endpoint {
            protocol: 17,
            local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: 53,
            remote: None,
        };
        let opened = SideEvent::FlowOpened {
            at: Nanos::new(5),
            flow,
            operation: FlowOperation::Bind,
            process,
        };
        engine.notify(opened, Nanos::new(10));
        engine.notify(SideEvent::ProcessExited { at: Nanos::new(9), process }, Nanos::new(10));

        assert_eq!(engine.next_deadline(), Some(Nanos::new(10)));
        engine.poll(Nanos::new(10), &mut outbox);
        assert_eq!(outbox.packets().len(), 1);
        assert!(outbox.events().is_empty());
    }

    #[test]
    fn commands_succeed_and_keep_waiting_packets() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        ingest(&mut engine, 1, 10);

        let now = Nanos::new(10);
        let unchanged = Ok(Reply::Done { generation: 0 });
        assert_eq!(engine.apply(Command::Pause, now), unchanged);
        assert_eq!(engine.apply(Command::ReleaseHeld, now), unchanged);
        assert_eq!(engine.apply(Command::Resume, now), unchanged);
        assert_eq!(engine.apply(Command::Batch(Vec::new()), now), unchanged);

        // A packet that only waits for the next poll is sent even when
        // held packets are to be discarded.
        let stopped = engine.apply(Command::StopAll { discard: true }, now);
        assert_eq!(stopped, Ok(Reply::Done { generation: 1 }));
        engine.poll(now, &mut outbox);
        assert_eq!(outbox.packets().len(), 1);
        assert!(outbox.spent().is_empty());
    }

    #[test]
    fn a_batch_replies_with_the_generation_after_all_of_it() {
        let mut engine = engine();
        let batch = Command::Batch(vec![
            Command::StopAll { discard: false },
            Command::Pause,
            Command::StopAll { discard: false },
        ]);
        assert_eq!(engine.apply(batch, Nanos::ZERO), Ok(Reply::Done { generation: 2 }));
    }

    #[test]
    fn a_refused_batch_changes_nothing() {
        let mut engine = engine();
        let batch = Command::Batch(vec![
            Command::StopAll { discard: false },
            Command::Batch(vec![Command::Pause]),
        ]);
        assert_eq!(engine.apply(batch, Nanos::ZERO), Err(EngineError::NestedBatch));

        // The valid first command of the refused batch was not applied.
        assert_eq!(engine.apply(Command::Resume, Nanos::ZERO), Ok(Reply::Done { generation: 0 }));
    }

    #[test]
    fn a_refused_command_changes_nothing_but_the_time() {
        let mut engine = engine();
        let nested =
            Command::Batch(vec![Command::StopAll { discard: true }, Command::Batch(Vec::new())]);
        assert_eq!(engine.apply(nested, Nanos::new(900)), Err(EngineError::NestedBatch));

        // The time of the refused call is the engine's time now: a packet
        // ingested with an earlier time is due from 900.
        ingest(&mut engine, 1, 400);
        assert_eq!(engine.next_deadline(), Some(Nanos::new(900)));

        // Nothing else changed: the generation is where it was.
        assert_eq!(engine.apply(Command::Pause, Nanos::ZERO), Ok(Reply::Done { generation: 0 }));
    }

    fn rule(id: u64) -> Rule {
        Rule { id: RuleId(id), ..Rule::default() }
    }

    fn add(id: u64) -> Command {
        Command::RuleAdd(rule(id))
    }

    fn remove(id: u64) -> Command {
        Command::RuleRemove(RuleId(id))
    }

    fn done(generation: u64) -> Result<Reply, EngineError> {
        Ok(Reply::Done { generation })
    }

    /// The identities of the engine's rules, in the order it checks them.
    fn rule_ids(engine: &Engine) -> Vec<u64> {
        engine.rules.iter().map(|rule| rule.id.0).collect()
    }

    #[test]
    fn adding_and_removing_a_rule_each_advance_the_generation() {
        let mut engine = engine();
        assert_eq!(engine.apply(add(1), Nanos::ZERO), done(1));
        assert_eq!(engine.apply(add(2), Nanos::ZERO), done(2));
        assert_eq!(rule_ids(&engine), [1, 2]);

        assert_eq!(engine.apply(remove(1), Nanos::ZERO), done(3));
        assert_eq!(rule_ids(&engine), [2]);

        // The identity is free again once its rule is gone.
        assert_eq!(engine.apply(add(1), Nanos::ZERO), done(4));
        assert_eq!(rule_ids(&engine), [2, 1]);
    }

    #[test]
    fn a_rule_added_twice_is_refused() {
        let mut engine = engine();
        assert_eq!(engine.apply(add(7), Nanos::ZERO), done(1));

        // The identity decides, whatever else differs.
        let other = Rule { name: "another".into(), priority: 9, ..rule(7) };
        assert_eq!(
            engine.apply(Command::RuleAdd(other), Nanos::ZERO),
            Err(EngineError::DuplicateRule(RuleId(7)))
        );
        assert_eq!(rule_ids(&engine), [7]);
        assert!(engine.rules[0].name.is_empty(), "the first rule is untouched");
        assert_eq!(engine.apply(Command::Pause, Nanos::ZERO), done(1), "no generation was used");
    }

    #[test]
    fn removing_an_unknown_rule_is_refused() {
        let mut engine = engine();
        assert_eq!(engine.apply(remove(3), Nanos::ZERO), Err(EngineError::UnknownRule(RuleId(3))));
        assert_eq!(engine.apply(add(3), Nanos::ZERO), done(1));
        assert_eq!(engine.apply(remove(3), Nanos::ZERO), done(2));
        assert_eq!(
            engine.apply(remove(3), Nanos::ZERO),
            Err(EngineError::UnknownRule(RuleId(3))),
            "a rule is removed once"
        );
        assert_eq!(engine.apply(Command::Pause, Nanos::ZERO), done(2));
    }

    #[test]
    fn rules_are_kept_in_descending_priority_and_ties_in_the_order_added() {
        let mut engine = engine();
        let priorities =
            [(1, 0), (2, 100), (3, 0), (4, i32::MAX), (5, i32::MIN), (6, 100), (7, -1)];
        for (id, priority) in priorities {
            let rule = Rule { priority, ..rule(id) };
            assert!(engine.apply(Command::RuleAdd(rule), Nanos::ZERO).is_ok());
        }
        assert_eq!(rule_ids(&engine), [4, 2, 6, 1, 3, 7, 5]);

        assert!(engine.apply(remove(2), Nanos::ZERO).is_ok());
        assert_eq!(rule_ids(&engine), [4, 6, 1, 3, 7, 5], "removal keeps the order of the rest");
    }

    #[test]
    fn stop_all_removes_every_rule() {
        let mut engine = engine();
        assert_eq!(engine.apply(add(1), Nanos::ZERO), done(1));
        assert_eq!(engine.apply(add(2), Nanos::ZERO), done(2));

        assert_eq!(engine.apply(Command::StopAll { discard: false }, Nanos::ZERO), done(3));
        assert_eq!(rule_ids(&engine), [0_u64; 0]);
        assert_eq!(engine.apply(remove(1), Nanos::ZERO), Err(EngineError::UnknownRule(RuleId(1))));
        assert_eq!(engine.apply(add(1), Nanos::ZERO), done(4));
    }

    #[test]
    fn pausing_resuming_and_releasing_keep_the_rules_and_the_generation() {
        let mut engine = engine();
        assert_eq!(engine.apply(add(1), Nanos::ZERO), done(1));
        for command in [Command::Pause, Command::ReleaseHeld, Command::Resume] {
            assert_eq!(engine.apply(command, Nanos::ZERO), done(1));
        }
        assert_eq!(rule_ids(&engine), [1]);
    }

    #[test]
    fn a_batch_sees_its_own_earlier_commands() {
        let mut engine = engine();
        assert_eq!(engine.apply(add(1), Nanos::ZERO), done(1));

        // Remove and add again; add and remove a second rule; stop and
        // start over. Each command is checked against the rules as the
        // commands before it leave them.
        let batch = Command::Batch(vec![remove(1), add(1), add(2), remove(2), add(3)]);
        assert_eq!(engine.apply(batch, Nanos::ZERO), done(6));
        assert_eq!(rule_ids(&engine), [1, 3]);

        let restart = Command::Batch(vec![Command::StopAll { discard: false }, add(3), add(1)]);
        assert_eq!(engine.apply(restart, Nanos::ZERO), done(9));
        assert_eq!(rule_ids(&engine), [3, 1]);
    }

    #[test]
    fn a_batch_with_a_refused_rule_command_changes_nothing() {
        let mut engine = engine();
        assert_eq!(engine.apply(add(1), Nanos::ZERO), done(1));

        let twice = Command::Batch(vec![add(2), add(3), add(2)]);
        assert_eq!(engine.apply(twice, Nanos::ZERO), Err(EngineError::DuplicateRule(RuleId(2))));
        let existing = Command::Batch(vec![add(2), add(1)]);
        assert_eq!(engine.apply(existing, Nanos::ZERO), Err(EngineError::DuplicateRule(RuleId(1))));
        let gone = Command::Batch(vec![remove(1), add(2), remove(1)]);
        assert_eq!(engine.apply(gone, Nanos::ZERO), Err(EngineError::UnknownRule(RuleId(1))));
        let stopped = Command::Batch(vec![Command::StopAll { discard: true }, remove(1)]);
        assert_eq!(engine.apply(stopped, Nanos::ZERO), Err(EngineError::UnknownRule(RuleId(1))));
        let nested = Command::Batch(vec![remove(1), Command::Batch(Vec::new())]);
        assert_eq!(engine.apply(nested, Nanos::ZERO), Err(EngineError::NestedBatch));

        assert_eq!(rule_ids(&engine), [1], "no command of a refused batch was applied");
        assert_eq!(engine.apply(Command::Pause, Nanos::ZERO), done(1));
    }

    #[test]
    fn a_snapshot_of_an_engine_with_no_rules_is_empty() {
        let engine = engine();
        let mut stats = Stats::default();
        engine.snapshot(Nanos::new(5), &mut stats);
        assert_eq!(stats, Stats::default());
        assert_eq!(*stats.health(), Health::default());
    }

    #[test]
    fn a_snapshot_lists_the_rules_in_checking_order_with_their_modules() {
        let mut engine = engine();
        let delay = ModuleSettings::Delay(DelaySettings::constant(Nanos::from_millis(1)));
        let rules = [
            Rule { priority: 1, chain: vec![delay.clone()], ..rule(10) },
            Rule { priority: 5, chain: vec![delay, ModuleSettings::Blackhole], ..rule(20) },
            Rule { priority: 1, ..rule(30) },
        ];
        for rule in rules {
            assert!(engine.apply(Command::RuleAdd(rule), Nanos::ZERO).is_ok());
        }

        let mut stats = Stats::default();
        engine.snapshot(Nanos::ZERO, &mut stats);
        let ids: Vec<u64> = stats.rules().iter().map(|rule| rule.id.0).collect();
        assert_eq!(ids, [20, 10, 30]);
        let chains: Vec<usize> = (0..3).map(|rule| stats.modules(rule).len()).collect();
        assert_eq!(chains, [2, 1, 0], "one entry for each module of a chain");

        // Nothing is matched yet, so every counter is zero.
        for (index, rule) in stats.rules().iter().enumerate() {
            assert_eq!((rule.up, rule.down, rule.held_packets), Default::default());
            assert!(stats.modules(index).iter().all(|module| *module == ModuleStats::default()));
        }
    }

    #[test]
    fn a_snapshot_replaces_what_the_value_held_and_does_not_change_the_engine() {
        let mut engine = engine();
        let mut stats = Stats::default();
        assert!(engine.apply(add(1), Nanos::ZERO).is_ok());
        assert!(engine.apply(add(2), Nanos::ZERO).is_ok());
        engine.snapshot(Nanos::ZERO, &mut stats);
        assert_eq!(stats.rules().len(), 2);

        assert!(engine.apply(remove(1), Nanos::ZERO).is_ok());
        engine.snapshot(Nanos::ZERO, &mut stats);
        assert_eq!(stats.rules().len(), 1, "the removed rule is gone from the snapshot");
        assert_eq!(stats.rules()[0].id, RuleId(2));

        // A snapshot does not move the engine's time, whatever `now` says.
        engine.snapshot(Nanos::new(9_000), &mut stats);
        ingest(&mut engine, 1, 100);
        assert_eq!(engine.next_deadline(), Some(Nanos::new(100)));
    }

    #[test]
    fn a_value_that_has_held_the_rules_is_filled_again_in_place() {
        let mut engine = engine();
        for id in 1..=8 {
            let chain = vec![ModuleSettings::Blackhole; 3];
            let rule = Rule { chain, ..rule(id) };
            assert!(engine.apply(Command::RuleAdd(rule), Nanos::ZERO).is_ok());
        }
        // The host keeps two values and swaps them. Each allocates when it
        // is first filled, and not again while the rules stay.
        let (mut published, mut spare) = (Stats::default(), Stats::default());
        engine.snapshot(Nanos::ZERO, &mut spare);
        core::mem::swap(&mut published, &mut spare);
        engine.snapshot(Nanos::ZERO, &mut spare);
        let buffers = |stats: &Stats| (stats.rules().as_ptr(), stats.modules(0).as_ptr());
        let before = (buffers(&published), buffers(&spare));

        for _ in 0..4 {
            core::mem::swap(&mut published, &mut spare);
            engine.snapshot(Nanos::ZERO, &mut spare);
            assert_eq!(spare, published);
        }
        // After four swaps each value is where it started.
        assert_eq!((buffers(&published), buffers(&spare)), before, "the buffers are reused");
    }

    /// An IPv4 UDP datagram with a 4-byte payload.
    const UDP_V4: [u8; 32] = [
        0x45, 0x00, 0x00, 0x20, 0x00, 0x01, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, //
        192, 0, 2, 1, 192, 0, 2, 2, //
        0x13, 0x88, 0x00, 0x35, 0x00, 0x0C, 0x00, 0x00, //
        1, 2, 3, 4,
    ];

    fn health(engine: &Engine) -> Health {
        let mut stats = Stats::default();
        engine.snapshot(Nanos::ZERO, &mut stats);
        *stats.health()
    }

    #[test]
    fn a_packet_that_parses_keeps_its_layout_and_counts_as_nothing() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        engine.ingest(Packet::from_bytes(&UDP_V4, meta(10)), Nanos::new(10));

        engine.poll(Nanos::new(10), &mut outbox);
        let packet = outbox.packets()[0].packet();
        assert_eq!(packet.bytes(), UDP_V4);
        assert!(!packet.is_modified());
        assert_eq!(
            packet.layout().map(|layout| layout.protocol),
            Some(17),
            "parsed once, at ingest"
        );
        assert_eq!(health(&engine), Health::default());
    }

    #[test]
    fn a_packet_that_does_not_parse_passes_unmodified_and_is_counted() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        let hostile: [&[u8]; 4] = [&[], &[0xFF; 40], &UDP_V4[..31], &[0x45, 0x00]];
        for bytes in hostile {
            engine.ingest(Packet::from_bytes(bytes, meta(10)), Nanos::new(10));
        }
        engine.ingest(Packet::from_bytes(&UDP_V4, meta(10)), Nanos::new(10));

        assert_eq!(engine.next_deadline(), Some(Nanos::new(10)), "due at once");
        engine.poll(Nanos::new(10), &mut outbox);
        assert_eq!(outbox.packets().len(), 5);
        assert!(outbox.spent().is_empty(), "nothing is dropped");
        for (entry, bytes) in outbox.packets().iter().zip(hostile) {
            assert_eq!(entry.packet().bytes(), bytes);
            assert!(!entry.packet().is_modified());
            assert_eq!(entry.packet().layout(), None);
        }
        assert_eq!(health(&engine), Health { unparsed_passed: 4, ..Health::default() });
    }

    #[test]
    fn a_pass_only_packet_passes_at_once_and_is_counted_as_a_buffer_bypass() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        let mut last_spare = Packet::from_bytes(&UDP_V4, meta(10));
        last_spare.mark_pass_only();
        engine.ingest(last_spare, Nanos::new(10));

        // One that does not parse either is still counted once.
        let mut garbage = Packet::from_bytes(&[0xFF; 8], meta(10));
        garbage.mark_pass_only();
        engine.ingest(garbage, Nanos::new(10));

        assert_eq!(engine.next_deadline(), Some(Nanos::new(10)));
        engine.poll(Nanos::new(10), &mut outbox);
        assert_eq!(first_bytes(&outbox), [0x45, 0xFF]);
        assert!(outbox.spent().is_empty());
        assert_eq!(outbox.packets()[0].packet().layout(), None, "it is not even parsed");
        assert_eq!(health(&engine), Health { buffer_bypass: 2, ..Health::default() });
    }

    #[test]
    fn the_pass_only_mark_does_not_survive_the_engine() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        let mut packet = Packet::from_bytes(&UDP_V4, meta(10));
        packet.mark_pass_only();
        engine.ingest(packet, Nanos::new(10));
        engine.poll(Nanos::new(10), &mut outbox);

        // The host reuses the buffer for the next capture and does not
        // mark it. The engine must treat it as any other packet.
        let reused = outbox.drain_packets().next().unwrap().into_packet();
        engine.ingest(reused, Nanos::new(20));
        engine.poll(Nanos::new(20), &mut outbox);
        assert!(outbox.packets()[0].packet().layout().is_some());
        assert_eq!(health(&engine), Health { buffer_bypass: 1, ..Health::default() });
    }

    #[test]
    fn the_health_counters_saturate() {
        let mut engine = engine();
        engine.health.unparsed_passed = u64::MAX;
        engine.health.buffer_bypass = u64::MAX;
        ingest(&mut engine, 1, 0);
        let mut marked = Packet::from_bytes(&[1], meta(0));
        marked.mark_pass_only();
        engine.ingest(marked, Nanos::ZERO);
        assert_eq!(health(&engine).unparsed_passed, u64::MAX);
        assert_eq!(health(&engine).buffer_bypass, u64::MAX);
    }

    #[test]
    fn a_rule_does_not_impair_yet() {
        // The engine of this change keeps rules and matches none: the rule
        // table and the modules arrive with the next ones. Until then even
        // a rule that would drop everything changes no packet.
        let mut engine = engine();
        let mut outbox = Outbox::new();
        let blackhole = Rule { chain: vec![ModuleSettings::Blackhole], ..rule(1) };
        assert!(engine.apply(Command::RuleAdd(blackhole), Nanos::ZERO).is_ok());

        ingest(&mut engine, 1, 10);
        engine.poll(Nanos::new(10), &mut outbox);
        assert_eq!(first_bytes(&outbox), [1]);
        assert!(outbox.spent().is_empty());
    }

    #[test]
    fn the_sequence_number_skips_zero_when_it_wraps() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        engine.next_seq = u64::MAX;
        ingest(&mut engine, 1, 0);
        ingest(&mut engine, 2, 0);
        ingest(&mut engine, 3, 0);

        engine.poll(Nanos::ZERO, &mut outbox);
        let numbers: Vec<u64> = outbox.packets().iter().map(|e| e.packet().seq()).collect();
        assert_eq!(numbers, [u64::MAX, 1, 2], "zero marks a packet that was never ingested");
    }

    #[test]
    fn the_default_settings_are_the_specified_ones() {
        let cfg = EngineConfig::default();
        assert_eq!(cfg.classify_grace, Nanos::from_millis(5));
        assert_eq!(cfg.held_cap_bytes, 268_435_456);
        assert_eq!(cfg.overload, OverloadPolicy::Bypass);
        assert_eq!(cfg.overload_lag, Nanos::from_millis(20));
    }

    #[test]
    fn debug_output_leaves_out_the_hash_key() {
        let cfg = EngineConfig { hash_key: [0xAB; 16], ..EngineConfig::default() };
        let text = format!("{cfg:?}");
        assert!(text.contains("classify_grace"), "{text}");
        assert!(!text.contains("hash_key") && !text.contains("171"), "{text}");
    }
}
