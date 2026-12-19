// SPDX-License-Identifier: MIT OR Apache-2.0
//! What the engine's tests share: a test-only module, packets to feed it
//! and a small driver (decision Q43).

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::sync::atomic::{AtomicU64, Ordering};

use smallvec::SmallVec;

use super::Engine;
use crate::{
    Command, Ctx, Direction, EngineConfig, EngineError, Health, Module, ModuleStats, Nanos, Outbox,
    Packet, PacketMeta, ParamError, Reply, Rule, RuleId, Stats, Value, Verdict,
};

/// What a [`TestModule`] does with each packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Act {
    /// `Pass`.
    Pass,
    /// `Drop`.
    Drop,
    /// `HoldUntil(now + d)`, and the deadline is written into the last
    /// eight bytes of the packet, so a test can read it on the way out.
    Hold(u64),
    /// `HoldUntil(t)` for exactly this `t`, written into the packet as
    /// `Hold` does.
    HoldUntil(u64),
    /// `HoldUntil(arrived + d)`: the hold counts from the time the packet
    /// reached the module (`Ctx::arrived`), not from the time of the call.
    /// The deadline is written into the packet as `Hold` does.
    HoldFromArrival(u64),
    /// Draws one number: drops the packet if its low byte is below
    /// `drop_below`, and otherwise holds it for the rest modulo `max_hold`
    /// nanoseconds (zero: no hold), writing the deadline as `Hold` does.
    Random { drop_below: u8, max_hold: u64 },
    /// `Pass`, and asks to be woken `d` nanoseconds later. Its timer asks
    /// again for the same distance while `rearm` is set.
    Wake { after: u64, rearm: bool },
    /// `Emit` one duplicate and one forged copy of the packet.
    Emit,
    /// `Replace` the packet with one forged copy.
    Replace,
    /// `Queued`.
    Queued,
    /// `Pass`, and asks to be woken at the time `start - n` for its `n`th
    /// packet: each request is earlier than the one pending, and replaces
    /// it.
    WakeSooner { start: u64 },
    /// `Pass`, and asks to be woken at the time `packets[n - 1]` for its
    /// `n`th packet; its `n`th timer call asks for `timers[n - 1]`. Past the
    /// end of a list it asks for nothing.
    WakeAt { packets: &'static [u64], timers: &'static [u64] },
}

/// The test-only module: it does what its [`Act`] says, counts its timer
/// calls, reports `reported` through `stats`, and draws from its stream
/// only where the act says so.
pub(super) struct TestModule {
    act: Act,
    timers: Arc<AtomicU64>,
    reported: ModuleStats,
    /// How many packets it has seen.
    calls: u64,
}

impl TestModule {
    pub(super) fn new(act: Act) -> Self {
        Self::counting(act, &Arc::new(AtomicU64::new(0)))
    }

    /// A module that counts its timer calls in `timers`.
    pub(super) fn counting(act: Act, timers: &Arc<AtomicU64>) -> Self {
        Self { act, timers: Arc::clone(timers), reported: ModuleStats::default(), calls: 0 }
    }

    /// A module that reports `reported` through `stats`.
    pub(super) fn reporting(act: Act, reported: ModuleStats) -> Self {
        Self { reported, ..Self::new(act) }
    }

    pub(super) fn boxed(act: Act) -> Box<dyn Module> {
        Box::new(Self::new(act))
    }
}

/// Writes a deadline into the last eight bytes of a packet, unless the
/// packet carries a later one already: after several holds the packet
/// carries the latest deadline it was given, the one it leaves no earlier
/// than.
fn stamp_deadline(packet: &mut Packet, at: Nanos) {
    let at = at.as_u64().max(deadline_of(packet));
    let bytes = packet.bytes_mut();
    let start = bytes.len().saturating_sub(8);
    if let Some(tail) = bytes.get_mut(start..)
        && tail.len() == 8
    {
        tail.copy_from_slice(&at.to_be_bytes());
    }
}

/// The deadline a holding test module wrote into a packet.
pub(super) fn deadline_of(packet: &Packet) -> u64 {
    let bytes = packet.bytes();
    let start = bytes.len().saturating_sub(8);
    bytes.get(start..).and_then(|tail| tail.try_into().ok()).map_or(0, u64::from_be_bytes)
}

/// A copy of a packet in a new buffer, with the same metadata.
fn copy(packet: &Packet) -> Packet {
    Packet::from_bytes(packet.bytes(), *packet.meta())
}

impl Module for TestModule {
    fn on_packet(&mut self, pkt: &mut Packet, ctx: &mut Ctx<'_>) -> Verdict {
        self.calls = self.calls.saturating_add(1);
        match self.act {
            Act::Pass => Verdict::Pass,
            Act::Drop => Verdict::Drop,
            Act::Hold(after) => {
                let at = ctx.now().saturating_add(Nanos::new(after));
                stamp_deadline(pkt, at);
                Verdict::HoldUntil(at)
            }
            Act::HoldUntil(at) => {
                stamp_deadline(pkt, Nanos::new(at));
                Verdict::HoldUntil(Nanos::new(at))
            }
            Act::HoldFromArrival(after) => {
                let at = ctx.arrived().saturating_add(Nanos::new(after));
                stamp_deadline(pkt, at);
                Verdict::HoldUntil(at)
            }
            Act::Random { drop_below, max_hold } => {
                let draw = ctx.random_u64();
                if (draw & 0xFF) < u64::from(drop_below) {
                    return Verdict::Drop;
                }
                let after = if max_hold == 0 { 0 } else { (draw >> 8) % max_hold };
                let at = ctx.now().saturating_add(Nanos::new(after));
                stamp_deadline(pkt, at);
                Verdict::HoldUntil(at)
            }
            Act::Wake { after, .. } => {
                ctx.wake_at(ctx.now().saturating_add(Nanos::new(after)));
                Verdict::Pass
            }
            Act::Emit => {
                let mut forged = copy(pkt);
                forged.mark_forged();
                Verdict::Emit(SmallVec::from_iter([copy(pkt), forged]))
            }
            Act::Replace => Verdict::Replace(SmallVec::from_iter([copy(pkt)])),
            Act::Queued => Verdict::Queued,
            Act::WakeSooner { start } => {
                ctx.wake_at(Nanos::new(start.saturating_sub(self.calls)));
                Verdict::Pass
            }
            Act::WakeAt { packets, .. } => {
                let index = usize::try_from(self.calls).unwrap_or(usize::MAX).saturating_sub(1);
                if let Some(&at) = packets.get(index) {
                    ctx.wake_at(Nanos::new(at));
                }
                Verdict::Pass
            }
        }
    }

    fn on_timer(&mut self, ctx: &mut Ctx<'_>) {
        let before = self.timers.fetch_add(1, Ordering::Relaxed);
        assert_eq!(ctx.arrived(), ctx.now(), "a timer call is for no packet");
        match self.act {
            Act::Wake { after, rearm: true } => {
                ctx.wake_at(ctx.now().saturating_add(Nanos::new(after)));
            }
            Act::WakeAt { timers, .. } => {
                let index = usize::try_from(before).unwrap_or(usize::MAX);
                if let Some(&at) = timers.get(index) {
                    ctx.wake_at(Nanos::new(at));
                }
            }
            _ => {}
        }
    }

    fn set_param(&mut self, _path: &str, _value: &Value) -> Result<(), ParamError> {
        Err(ParamError::UnknownPath)
    }

    fn stats(&self) -> ModuleStats {
        self.reported.clone()
    }
}

/// The source of the test packets of version 4.
pub(super) const V4_A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// The destination of the test packets of version 4.
pub(super) const V4_B: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);

/// An IPv4 UDP datagram from `V4_A:sport` to `V4_B:dport`, with a payload
/// of eight bytes of `tag` followed by eight zero bytes.
pub(super) fn udp4(sport: u16, dport: u16, tag: u8) -> Vec<u8> {
    ip4(V4_A, V4_B, 17, &transport(sport, dport, 17, tag))
}

/// An IPv4 TCP segment with no payload beyond sixteen bytes of `tag`.
pub(super) fn tcp4(sport: u16, dport: u16, tag: u8) -> Vec<u8> {
    ip4(V4_A, V4_B, 6, &transport(sport, dport, 6, tag))
}

/// A transport header and a sixteen-byte payload.
fn transport(sport: u16, dport: u16, protocol: u8, tag: u8) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(sport.to_be_bytes());
    bytes.extend(dport.to_be_bytes());
    if protocol == 6 {
        // Sequence, acknowledgement, data offset 5, ACK, window, checksum,
        // urgent pointer.
        bytes.extend([0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x10, 0xFF, 0xFF, 0, 0, 0, 0]);
    } else {
        bytes.extend((8_u16 + 16).to_be_bytes());
        bytes.extend([0, 0]);
    }
    bytes.extend([tag; 8]);
    bytes.extend([0; 8]);
    bytes
}

/// An IPv4 packet around `payload`.
pub(super) fn ip4(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: u8,
    payload: &[u8],
) -> Vec<u8> {
    let total = u16::try_from(20 + payload.len()).unwrap();
    let mut bytes = vec![0x45, 0];
    bytes.extend(total.to_be_bytes());
    bytes.extend([0, 1, 0x40, 0, 64, protocol, 0, 0]);
    bytes.extend(source.octets());
    bytes.extend(destination.octets());
    bytes.extend(payload);
    bytes
}

/// An IPv4 packet with the "more fragments" flag set and offset `offset`
/// in units of eight bytes, around a UDP datagram's first bytes.
pub(super) fn fragment4(offset: u16, sport: u16, dport: u16) -> Vec<u8> {
    let mut bytes = udp4(sport, dport, 0);
    let flags = 0x2000_u16 | offset;
    bytes[6..8].copy_from_slice(&flags.to_be_bytes());
    bytes
}

/// An IPv6 UDP datagram from `a` to `b`.
pub(super) fn udp6(a: Ipv6Addr, b: Ipv6Addr, sport: u16, dport: u16) -> Vec<u8> {
    let payload = transport(sport, dport, 17, 0);
    let mut bytes = vec![0x60, 0, 0, 0];
    bytes.extend(u16::try_from(payload.len()).unwrap().to_be_bytes());
    bytes.extend([17, 64]);
    bytes.extend(a.octets());
    bytes.extend(b.octets());
    bytes.extend(payload);
    bytes
}

/// The test addresses as `IpAddr`.
pub(super) fn v4(addr: Ipv4Addr) -> IpAddr {
    IpAddr::V4(addr)
}

/// A packet with these bytes, captured at `captured` in `direction`.
pub(super) fn packet(bytes: &[u8], direction: Direction, captured: u64) -> Packet {
    let meta = PacketMeta { captured_at: Nanos::new(captured), direction, ..PacketMeta::default() };
    Packet::from_bytes(bytes, meta)
}

/// A rule with this identity and priority that matches every packet.
pub(super) fn rule(id: u64, priority: i32) -> Rule {
    Rule { id: RuleId(id), priority, ..Rule::default() }
}

/// An engine and an outbox, driven together.
pub(super) struct Rig {
    pub(super) engine: Engine,
    pub(super) outbox: Outbox,
}

impl Rig {
    pub(super) fn new() -> Self {
        Self::with(EngineConfig::default(), 1)
    }

    pub(super) fn with(cfg: EngineConfig, seed: u64) -> Self {
        Self { engine: Engine::new(cfg, seed), outbox: Outbox::new() }
    }

    /// Adds a rule whose chain is these test modules.
    pub(super) fn add(&mut self, rule: Rule, acts: &[Act]) {
        let modules = acts.iter().map(|&act| TestModule::boxed(act)).collect();
        let reply = self.engine.add_rule_with(rule, modules, Nanos::ZERO);
        assert!(reply.is_ok(), "{reply:?}");
    }

    pub(super) fn apply(&mut self, command: Command, now: u64) -> Result<Reply, EngineError> {
        self.engine.apply(command, Nanos::new(now))
    }

    /// Ingests an outbound UDP packet to port 53 tagged `tag`, captured
    /// and ingested at `now`.
    pub(super) fn send(&mut self, tag: u8, now: u64) {
        self.ingest(packet(&udp4(5_000, 53, tag), Direction::Outbound, now), now);
    }

    pub(super) fn ingest(&mut self, packet: Packet, now: u64) {
        self.engine.ingest(packet, Nanos::new(now));
    }

    /// Polls at `now` and returns the tags of the packets sent and of the
    /// spent ones, taking both out of the outbox.
    pub(super) fn poll(&mut self, now: u64) -> (Vec<u8>, Vec<u8>) {
        self.engine.poll(Nanos::new(now), &mut self.outbox);
        let sent = self.outbox.drain_packets().map(|entry| tag(entry.packet())).collect();
        let spent = self.outbox.drain_spent().map(|entry| tag(entry.packet())).collect();
        (sent, spent)
    }

    pub(super) fn next_deadline(&self) -> Option<u64> {
        self.engine.next_deadline().map(Nanos::as_u64)
    }

    pub(super) fn stats(&self) -> Stats {
        let mut stats = Stats::default();
        self.engine.snapshot(Nanos::ZERO, &mut stats);
        stats
    }

    pub(super) fn health(&self) -> Health {
        *self.stats().health()
    }
}

/// The tag of a test packet: the first byte of its payload, or the first
/// byte of a packet too short to have one.
pub(super) fn tag(packet: &Packet) -> u8 {
    let bytes = packet.bytes();
    let at = if bytes.first().is_some_and(|b| b >> 4 == 6) { 48 } else { 28 };
    bytes.get(at).or(bytes.first()).copied().unwrap_or(0)
}
