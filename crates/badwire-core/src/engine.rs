// SPDX-License-Identifier: MIT OR Apache-2.0
//! The engine API of the specification, section 2 (Engine contract).

use alloc::collections::VecDeque;
use core::fmt;

use crate::{Command, EngineError, Nanos, Outbox, Packet, Reply, SideEvent};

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
/// The engine of this draft has no rules and reads none of these settings
/// yet.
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

/// The engine's statistics at one moment, filled by
/// [`Engine::snapshot`]: counters and gauges for rules, modules and groups
/// (specification, section 8).
///
/// It has no fields yet. The flow table is not part of it; it is read
/// through a paged query of its own.
// TODO(interface-questions Q27): decided; the fields arrive with the first
// counters in M1, and the flow-table query with the flow table (M3, M4).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Stats {}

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
/// # What this draft does
///
/// This draft has the API of the specification and the behaviour of an
/// engine with no rules: "a packet no rule claims is reinjected at once,
/// unmodified" (section 5, Rule model). Rules, flows, module chains, the
/// PRNG streams and statistics arrive in M1.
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
}

impl Engine {
    /// Creates an engine with no rules. `seed` is the run seed from which
    /// every random stream is derived: the same seed and packet order give
    /// the same decisions.
    #[must_use]
    pub fn new(cfg: EngineConfig, seed: u64) -> Self {
        Self { cfg, seed, due: VecDeque::new(), now: Nanos::ZERO, next_seq: 1, generation: 0 }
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
    pub fn ingest(&mut self, mut pkt: Packet, now: Nanos) {
        let now = self.advance(now);
        pkt.stamp(self.next_seq);
        // A 64-bit count cannot run out in practice. Wrapping keeps the
        // arithmetic total, and zero stays the mark of a packet that was
        // never ingested.
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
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
    /// An engine with no rules has nothing to pause, remove or release, so
    /// every command succeeds and changes no packet. Packets waiting for
    /// the next poll have left their chain and are sent whatever the
    /// command.
    ///
    /// # Errors
    ///
    /// An [`EngineError`] if the command is refused. A refused command
    /// changes nothing but the engine's time: `now` is the time of the
    /// call for every call, refused or not.
    pub fn apply(&mut self, cmd: Command, now: Nanos) -> Result<Reply, EngineError> {
        let _ = self.advance(now);
        // Validate everything before anything changes, so that a batch is
        // applied whole or not at all.
        let bumps = match &cmd {
            Command::Batch(commands) => {
                let mut bumps: u64 = 0;
                for command in commands {
                    if matches!(command, Command::Batch(_)) {
                        return Err(EngineError::NestedBatch);
                    }
                    bumps = bumps.saturating_add(Self::generations(command));
                }
                bumps
            }
            single => Self::generations(single),
        };
        self.generation = self.generation.saturating_add(bumps);
        Ok(Reply::Done { generation: self.generation })
    }

    /// By how much one command, not a batch, advances the generation.
    fn generations(cmd: &Command) -> u64 {
        match cmd {
            // The rule set changes, so cached verdicts are stale.
            Command::StopAll { .. } => 1,
            Command::Pause | Command::Resume | Command::ReleaseHeld | Command::Batch(_) => 0,
        }
    }

    /// Fills `out` with the engine's statistics as they stand. It
    /// allocates nothing: the host keeps two [`Stats`] values, lets the
    /// engine fill the spare one on the engine thread and swaps them, so
    /// readers never lock the data path (specification, section 2).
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
    /// ```
    pub fn snapshot(&self, now: Nanos, out: &mut Stats) {
        let _ = now;
        *out = Stats {};
    }
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr};

    use super::{Engine, EngineConfig, OverloadPolicy};
    use crate::{
        Command, Direction, Endpoint, EngineError, FlowOperation, Nanos, Outbox, Packet,
        PacketMeta, ProcessKey, Reply, SideEvent,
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
