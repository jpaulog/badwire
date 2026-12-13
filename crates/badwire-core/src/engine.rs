// SPDX-License-Identifier: MIT OR Apache-2.0
//! The engine API of the specification, section 2 (Engine contract).

use alloc::collections::VecDeque;

use crate::{Command, EngineError, Nanos, Outbox, Packet, PacketMeta, Reply, SideEvent};

/// Engine settings fixed when the engine is created.
///
/// It has no settings yet. The first ones the specification names are
/// `classify_grace` (section 5), the held-packet memory cap (section 10)
/// and the overload policy (section 10).
// TODO(interface-questions Q15): the spec names `EngineConfig` and lists no
// fields.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct EngineConfig {}

/// The engine: every packet decision, with no I/O and no clock.
///
/// The host feeds it packets, side-band events and the current time, and
/// drains its output. One thread owns it. [`ingest`](Engine::ingest),
/// [`notify`](Engine::notify), [`poll`](Engine::poll) and
/// [`apply`](Engine::apply) take `now`, the current time on the engine
/// clock, which must never be less than in an earlier call.
///
/// This draft has the API of the specification and the behaviour of an
/// engine with no rules: "a packet no rule claims is reinjected at once,
/// unmodified" (section 5, Rule model). Rules, flows, module chains, the
/// PRNG streams and statistics arrive in M1.
///
/// Three things the specification asks of the engine have no place in this
/// API yet: statistics snapshots, what the capture taps record about each
/// packet, and bypassing the chain when the engine falls behind.
///
/// ```
/// use badwire_core::{Engine, EngineConfig, Nanos, Outbox, Packet, PacketMeta};
///
/// let mut engine = Engine::new(EngineConfig::default(), 42);
/// let mut outbox = Outbox::new();
///
/// let now = Nanos::from_millis(5);
/// let meta = PacketMeta { captured_at: now, ..PacketMeta::default() };
/// engine.ingest(Packet::from_bytes(&[0x45, 0x00], meta), meta, now);
///
/// // No rule claims the packet, so it is due at once.
/// assert_eq!(engine.next_deadline(), Some(now));
/// engine.poll(now, &mut outbox);
/// assert_eq!(outbox.packets()[0].bytes(), [0x45, 0x00]);
/// assert_eq!(engine.next_deadline(), None);
/// ```
// TODO(interface-questions Q27): no method returns statistics.
// TODO(interface-questions Q28): the capture taps need the rule and verdict
// of every packet, dropped ones included.
// TODO(interface-questions Q29): nothing tells the engine it is behind, and
// no command releases held packets while keeping the rules.
#[derive(Debug)]
pub struct Engine {
    #[expect(dead_code, reason = "read from M1 on; kept so `new` has the spec's signature")]
    cfg: EngineConfig,
    #[expect(dead_code, reason = "read from M1 on; kept so `new` has the spec's signature")]
    seed: u64,
    /// Packets waiting for the next poll, oldest first, each with the time
    /// from which it may be sent. The times never decrease along the queue.
    // TODO(interface-questions Q5): nothing bounds this queue yet; the
    // held-packet memory cap of section 10 arrives with the first module
    // that holds packets.
    due: VecDeque<(Nanos, Packet)>,
    /// The latest `now` passed to `ingest`.
    latest: Nanos,
}

impl Engine {
    /// Creates an engine with no rules. `seed` is the run seed from which
    /// every random stream is derived: the same seed and packet order give
    /// the same decisions.
    #[must_use]
    pub fn new(cfg: EngineConfig, seed: u64) -> Self {
        Self { cfg, seed, due: VecDeque::new(), latest: Nanos::ZERO }
    }

    /// Feeds one captured packet. Never blocks.
    ///
    /// `meta` is stored in the packet, replacing whatever metadata it
    /// carried, and stays with it until it is sent. `meta.captured_at` is
    /// the packet's arrival time; `now` is the time of this call.
    // TODO(interface-questions Q1): `meta` is redundant once `Packet`
    // carries its metadata, as forged packets require. The spec's signature
    // is kept until the user decides.
    // TODO(interface-questions Q3): the spec does not say which of `now`
    // and the capture time is which.
    pub fn ingest(&mut self, mut pkt: Packet, meta: PacketMeta, now: Nanos) {
        *pkt.meta_mut() = meta;
        // A host that breaks the rule and passes an earlier `now` must not
        // put a packet behind one that is due later, where `poll` and
        // `next_deadline`, which look only at the front, would miss it.
        self.latest = self.latest.max(now);
        self.due.push_back((self.latest, pkt));
    }

    /// Feeds a side-band event: flow opened or closed, process started or
    /// exited, DNS answer observed.
    ///
    /// An engine with no rules has no use for the event and drops it.
    pub fn notify(&mut self, ev: SideEvent, now: Nanos) {
        let _ = (ev, now);
    }

    /// Earliest time at which [`poll`](Engine::poll) will have work, if
    /// any. The host sets its timer to it. A time that is not in the future
    /// means "poll now".
    #[must_use]
    pub fn next_deadline(&self) -> Option<Nanos> {
        self.due.front().map(|(at, _)| *at)
    }

    /// Drains everything due at `now` into `out`: packets to send and
    /// events to log. Nothing is released before its deadline.
    pub fn poll(&mut self, now: Nanos, out: &mut Outbox) {
        while self.due.front().is_some_and(|(at, _)| *at <= now) {
            if let Some((_, pkt)) = self.due.pop_front() {
                out.push_packet(pkt);
            }
        }
    }

    /// Applies one control-plane change, atomically, between packets.
    ///
    /// An engine with no rules has nothing to pause, remove or release, so
    /// every drafted command succeeds and changes nothing. Packets waiting
    /// for the next poll are not held packets: `StopAll` with `discard`
    /// leaves them to be sent.
    ///
    /// # Errors
    ///
    /// None yet; see [`EngineError`].
    // TODO(interface-questions Q15): whether `StopAll` with `discard` also
    // drops packets that only wait for the next poll is not in the spec.
    pub fn apply(&mut self, cmd: Command, now: Nanos) -> Result<Reply, EngineError> {
        let _ = now;
        match cmd {
            Command::Pause | Command::Resume | Command::StopAll { .. } => Ok(Reply::Done),
        }
    }
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr};

    use super::{Engine, EngineConfig};
    use crate::{
        Command, Direction, Endpoint, Nanos, Outbox, Packet, PacketMeta, ProcessKey, Reply,
        SideEvent,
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
        let meta = meta(now);
        engine.ingest(Packet::from_bytes(&[byte, byte], meta), meta, Nanos::new(now));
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
        let sent: Vec<Packet> = outbox.drain_packets().collect();
        assert_eq!(sent.len(), 5);
        for (byte, packet) in (1..=5_u8).zip(&sent) {
            assert_eq!(packet.bytes(), [byte, byte]);
            assert_eq!(*packet.meta(), meta(100));
        }
        assert_eq!(engine.next_deadline(), None);
    }

    #[test]
    fn nothing_is_released_before_its_deadline() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        ingest(&mut engine, 1, 500);
        ingest(&mut engine, 2, 800);

        engine.poll(Nanos::new(499), &mut outbox);
        assert!(outbox.is_empty());

        engine.poll(Nanos::new(500), &mut outbox);
        assert_eq!(outbox.packets().len(), 1);
        assert_eq!(engine.next_deadline(), Some(Nanos::new(800)));

        engine.poll(Nanos::new(10_000), &mut outbox);
        assert_eq!(outbox.packets().len(), 2);
        assert_eq!(engine.next_deadline(), None);
    }

    #[test]
    fn a_clock_that_steps_back_cannot_strand_a_packet() {
        // The host must never pass an earlier `now`. If it does, order and
        // deadlines still hold: the later call counts as the latest time.
        let mut engine = engine();
        let mut outbox = Outbox::new();
        ingest(&mut engine, 1, 900);
        ingest(&mut engine, 2, 400);
        assert_eq!(engine.next_deadline(), Some(Nanos::new(900)));

        engine.poll(Nanos::new(899), &mut outbox);
        assert!(outbox.is_empty());
        engine.poll(Nanos::new(900), &mut outbox);
        let first_bytes: Vec<u8> = outbox.packets().iter().map(|p| p.bytes()[0]).collect();
        assert_eq!(first_bytes, [1, 2]);
        assert_eq!(engine.next_deadline(), None);
    }

    #[test]
    fn ingest_stores_the_metadata_it_is_given() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        let stale = meta(1);
        let captured = PacketMeta { backend_token: 7, ..meta(40) };
        engine.ingest(Packet::from_bytes(&[9], stale), captured, Nanos::new(50));

        engine.poll(Nanos::new(50), &mut outbox);
        assert_eq!(*outbox.packets()[0].meta(), captured);
    }

    #[test]
    fn poll_appends_to_what_the_outbox_already_holds() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        ingest(&mut engine, 1, 10);
        engine.poll(Nanos::new(10), &mut outbox);
        ingest(&mut engine, 2, 20);
        engine.poll(Nanos::new(20), &mut outbox);

        let first_bytes: Vec<u8> = outbox.packets().iter().map(|p| p.bytes()[0]).collect();
        assert_eq!(first_bytes, [1, 2]);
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
        engine.notify(SideEvent::FlowOpened { at: Nanos::new(5), flow, process }, Nanos::new(10));
        engine.notify(SideEvent::ProcessExited { at: Nanos::new(9), process }, Nanos::new(10));

        assert_eq!(engine.next_deadline(), Some(Nanos::new(10)));
        engine.poll(Nanos::new(10), &mut outbox);
        assert_eq!(outbox.packets().len(), 1);
        assert!(outbox.events().is_empty());
    }

    #[test]
    fn drafted_commands_succeed_and_keep_waiting_packets() {
        let mut engine = engine();
        let mut outbox = Outbox::new();
        ingest(&mut engine, 1, 10);

        let now = Nanos::new(10);
        assert_eq!(engine.apply(Command::Pause, now), Ok(Reply::Done));
        assert_eq!(engine.apply(Command::Resume, now), Ok(Reply::Done));
        assert_eq!(engine.apply(Command::StopAll { discard: false }, now), Ok(Reply::Done));
        assert_eq!(engine.apply(Command::StopAll { discard: true }, now), Ok(Reply::Done));

        engine.poll(now, &mut outbox);
        assert_eq!(outbox.packets().len(), 1);
    }
}
