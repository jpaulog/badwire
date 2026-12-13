// SPDX-License-Identifier: MIT OR Apache-2.0
//! End-to-end tier 1 test of the interface drafts (task M0-06): an engine
//! with no rules, fed by `SimBackend` on the virtual clock, returns every
//! packet unchanged and in order.
//!
//! The host loop below is the smallest single-threaded stand-in for the
//! capture and engine threads of section 2 of the specification. It uses
//! only the parts of a `PacketBackend` and the `Engine` API, plus the
//! simulated backend's own "when is the next delivery" query, which a real
//! backend replaces with a blocking receive.
//!
//! The loop follows the buffer rules of the specification (section 2,
//! Buffer flow; section 3, Buffer sizes): it receives into small buffers,
//! answers `BufferTooSmall` with its one large spare, and takes every
//! buffer back from the engine's outbox. It has no last-spare rule and no
//! "pass only" mark: an engine with no rules holds nothing, so every buffer
//! is back after the next poll and the pools never run dry, which the
//! tests assert.

#![allow(
    clippy::unwrap_used,
    reason = "test code; allow-unwrap-in-tests does not cover helper functions"
)]

use std::io::Cursor;

use badwire_core::{
    Checksums, Direction, Engine, EngineConfig, MAX_PACKET_LEN, Nanos, Outbox, Packet, PacketMeta,
    SMALL_PACKET_LEN,
};
use badwire_divert::sim::{SentPacket, SimBackend, SimHandle, SimPacket, VirtualClock};
use badwire_divert::{
    BackendControl, BackendError, PacketBackend, PacketReceiver, PacketSender, Recv,
};
use proptest::prelude::*;
use proptest::test_runner::RngSeed;

/// Packets asked for in one receive call. Small, so bursts span several calls.
const BATCH: usize = 4;
/// Small spare buffers the host starts with, besides the receive batch.
const SPARES: usize = 4;
/// Every buffer the host owns: the batch, the small spares and one large
/// spare for the packets that fit no small one.
const BUFFERS: usize = BATCH + SPARES + 1;

/// The buffers of the host loop. They are allocated once; a run that works
/// allocates no more.
struct Buffers {
    /// The spares `recv` fills.
    batch: Vec<Packet>,
    /// Small spares, of `SMALL_PACKET_LEN` bytes.
    small: Vec<Packet>,
    /// Large spares, of `MAX_PACKET_LEN` bytes. The host keeps one.
    large: Vec<Packet>,
    /// Packets taken from the outbox, on their way to `send`.
    sending: Vec<Packet>,
    /// Buffers the loop had to allocate because a pool ran dry.
    allocated: usize,
}

impl Buffers {
    fn new() -> Self {
        let small = || Packet::with_capacity(SMALL_PACKET_LEN);
        Self {
            batch: (0..BATCH).map(|_| small()).collect(),
            small: (0..SPARES).map(|_| small()).collect(),
            large: vec![Packet::with_capacity(MAX_PACKET_LEN)],
            sending: Vec::with_capacity(BATCH),
            allocated: 0,
        }
    }

    /// The same buffers, each left as a used one is: filled, modified and
    /// marked as forged. Nothing of that may reach a later packet.
    fn dirty() -> Self {
        let mut buffers = Self::new();
        let all = buffers.batch.iter_mut().chain(&mut buffers.small).chain(&mut buffers.large);
        for packet in all {
            packet.set_bytes(&[0xEE; 40]).unwrap();
            *packet.meta_mut() = meta_for(999, Nanos::new(1));
            packet.mark_forged();
        }
        buffers
    }

    fn take_small(&mut self) -> Packet {
        self.small.pop().unwrap_or_else(|| {
            self.allocated += 1;
            Packet::with_capacity(SMALL_PACKET_LEN)
        })
    }

    fn take_large(&mut self) -> Packet {
        self.large.pop().unwrap_or_else(|| {
            self.allocated += 1;
            Packet::with_capacity(MAX_PACKET_LEN)
        })
    }

    /// Takes a buffer back, by its size.
    fn give_back(&mut self, packet: Packet) {
        if packet.capacity() >= MAX_PACKET_LEN {
            self.large.push(packet);
        } else {
            self.small.push(packet);
        }
    }

    fn total(&self) -> usize {
        self.batch.len() + self.small.len() + self.large.len() + self.sending.len()
    }
}

/// What one run of the host loop did, for the assertions.
#[derive(Debug, Default)]
struct Run {
    /// Buffers in the host's hands when the loop ended.
    buffers_at_end: usize,
    /// Buffers the loop had to allocate because a pool ran dry.
    allocated: usize,
    /// Times the loop answered `BufferTooSmall` with its large spare.
    retries: usize,
    /// Packets the backend refused to send.
    refused: usize,
    /// Events the engine asked the host to log.
    events: usize,
    /// Requests the engine made to the host.
    requests: usize,
    /// Whether the receiving part reported `Closed`.
    closed: bool,
}

/// Sends what the engine has due and takes every buffer back.
fn flush(
    engine: &mut Engine,
    now: Nanos,
    sender: &mut impl PacketSender,
    outbox: &mut Outbox,
    buffers: &mut Buffers,
    run: &mut Run,
) -> Result<(), BackendError> {
    engine.poll(now, outbox);
    buffers.sending.extend(outbox.drain_packets().map(|entry| entry.into_packet()));
    run.refused += sender.send(&buffers.sending)?.refused;
    while let Some(packet) = buffers.sending.pop() {
        buffers.give_back(packet);
    }
    for entry in outbox.drain_spent() {
        buffers.give_back(entry.into_packet());
    }
    run.events += outbox.drain_events().count();
    run.requests += outbox.drain_requests().count();
    Ok(())
}

/// Receives everything that has arrived by `now` and feeds it to the
/// engine, sending what is due after every batch so that the spare buffers
/// are refilled between receive calls.
fn pump(
    engine: &mut Engine,
    now: Nanos,
    receiver: &mut impl PacketReceiver,
    sender: &mut impl PacketSender,
    outbox: &mut Outbox,
    buffers: &mut Buffers,
    run: &mut Run,
) -> Result<(), BackendError> {
    loop {
        match receiver.recv(&mut buffers.batch) {
            Ok(Recv::Ready(filled)) => {
                for index in 0..filled {
                    let spare = buffers.take_small();
                    let packet = std::mem::replace(&mut buffers.batch[index], spare);
                    engine.ingest(packet, now);
                }
                flush(engine, now, sender, outbox, buffers, run)?;
            }
            Ok(Recv::Idle) => return Ok(()),
            Ok(Recv::Closed) => {
                run.closed = true;
                return Ok(());
            }
            // The next packet fits no small buffer: put the large spare at
            // the front and receive again. The backend never reports this
            // for a large buffer, so the loop cannot spin.
            Err(BackendError::BufferTooSmall { .. })
                if buffers.batch[0].capacity() < MAX_PACKET_LEN =>
            {
                run.retries += 1;
                let large = buffers.take_large();
                let small = std::mem::replace(&mut buffers.batch[0], large);
                buffers.give_back(small);
            }
            Err(error) => return Err(error),
        }
    }
}

/// Runs the engine over the backend's parts until neither has work left.
fn run_parts(
    clock: &VirtualClock,
    handle: &SimHandle,
    receiver: &mut impl PacketReceiver,
    sender: &mut impl PacketSender,
    engine: &mut Engine,
    mut buffers: Buffers,
) -> Result<Run, BackendError> {
    let mut outbox = Outbox::new();
    let mut run = Run::default();

    // Wake at the earlier of the next scripted delivery and the engine's next
    // deadline, as the engine thread does with its ring and timer.
    while let Some(next) =
        [handle.next_delivery(), engine.next_deadline()].into_iter().flatten().min()
    {
        clock.advance_to(next);
        let now = clock.now();
        pump(engine, now, receiver, sender, &mut outbox, &mut buffers, &mut run)?;
        // Release anything whose deadline was reached with no new arrival.
        flush(engine, now, sender, &mut outbox, &mut buffers, &mut run)?;
    }
    // One more receive, to learn whether the backend has closed.
    pump(engine, clock.now(), receiver, sender, &mut outbox, &mut buffers, &mut run)?;

    run.buffers_at_end = buffers.total();
    run.allocated = buffers.allocated;
    Ok(run)
}

/// Splits `backend` and runs the engine over it with clean buffers. Returns
/// the test's handle on the backend with the result.
fn run_host(
    clock: &VirtualClock,
    backend: SimBackend,
    engine: &mut Engine,
) -> Result<(SimHandle, Run), BackendError> {
    let handle = backend.handle();
    let (mut receiver, mut sender, _control) = backend.split();
    let run = run_parts(clock, &handle, &mut receiver, &mut sender, engine, Buffers::new())?;
    Ok((handle, run))
}

/// An IPv4 UDP datagram whose payload identifies it. The checksums are not
/// filled in: nothing on the pass-through path may look at or change them.
fn datagram(index: u16, payload_len: usize) -> Vec<u8> {
    let total = 28 + payload_len;
    let mut bytes = Vec::with_capacity(total);
    let total_be = u16::try_from(total).unwrap().to_be_bytes();
    let index_be = index.to_be_bytes();
    bytes.extend_from_slice(&[0x45, 0x00, total_be[0], total_be[1]]);
    bytes.extend_from_slice(&[index_be[0], index_be[1], 0x40, 0x00]);
    bytes.extend_from_slice(&[64, 17, 0x00, 0x00]);
    bytes.extend_from_slice(&[10, 0, 0, 1]);
    bytes.extend_from_slice(&[10, 0, 0, 2]);
    let udp_len = u16::try_from(8 + payload_len).unwrap().to_be_bytes();
    bytes.extend_from_slice(&[0x13, 0x88, 0x00, 0x35, udp_len[0], udp_len[1], 0x00, 0x00]);
    bytes.extend((0..payload_len).map(|i| (usize::from(index) + i) as u8));
    bytes
}

/// Capture metadata that differs from packet to packet, so a mix-up between
/// two packets' metadata fails the comparison.
fn meta_for(index: u16, captured_at: Nanos) -> PacketMeta {
    PacketMeta {
        captured_at,
        direction: if index.is_multiple_of(3) { Direction::Inbound } else { Direction::Outbound },
        loopback: index.is_multiple_of(5),
        forwarded: index.is_multiple_of(7),
        interface: 3 + u32::from(index % 2),
        sub_interface: u32::from(index % 4),
        checksums: Checksums {
            ip: index.is_multiple_of(2),
            tcp: false,
            udp: !index.is_multiple_of(3),
        },
        backend_token: 0xB0B0_0000 + u64::from(index),
    }
}

/// Asserts that the backend recorded exactly `expected`, in order: the same
/// count, bytes, metadata and send time for every packet.
fn assert_sent(sent: &[SentPacket], expected: &[SimPacket]) {
    assert_eq!(sent.len(), expected.len(), "every packet comes back exactly once");
    for (position, (sent, expected)) in sent.iter().zip(expected).enumerate() {
        assert_eq!(sent.bytes, expected.bytes, "bytes of packet {position}");
        assert_eq!(sent.meta, expected.meta, "metadata of packet {position}");
        assert_eq!(sent.sent_at, expected.deliver_at, "packet {position} is reinjected at once");
    }
}

#[test]
fn packet_list_passes_through_unchanged_and_in_order() {
    // 200 packets: bursts of up to six at one instant (more than one receive
    // batch), gaps between bursts, every size from an empty payload upwards,
    // and every fortieth too long for a small buffer.
    let mut script = Vec::new();
    let mut time = 1_000_u64;
    for index in 0..200_u16 {
        if index.is_multiple_of(6) {
            time += 250_000 + u64::from(index) * 17;
        }
        let at = Nanos::new(time);
        let payload_len = if index % 40 == 39 {
            2_021 + usize::from(index) * 100
        } else {
            usize::from(index) * 7 % 1400
        };
        script.push(SimPacket::new(datagram(index, payload_len), meta_for(index, at)));
    }
    // The longest datagram IPv4 allows, and a packet of exactly the largest
    // size a backend delivers, back to back.
    let at = Nanos::new(time + 1_000);
    script.push(SimPacket::new(datagram(200, 65_507), meta_for(200, at)));
    script.push(SimPacket::new(vec![0x60; MAX_PACKET_LEN], meta_for(201, at)));

    let clock = VirtualClock::new();
    let backend = SimBackend::from_packets(clock.clone(), script.clone());
    let mut engine = Engine::new(EngineConfig::default(), 42);

    let (handle, run) = run_host(&clock, backend, &mut engine).unwrap();

    let sent = handle.sent();
    assert_sent(&sent, &script);
    assert!(sent.iter().all(|packet| !packet.modified && !packet.forged));
    assert_eq!(handle.pending(), 0);
    assert_eq!(handle.oversize_dropped(), 0);
    assert_eq!(engine.next_deadline(), None, "the engine holds nothing at the end");
    assert_eq!(run.events, 0, "an engine with no rules logs nothing");
    assert_eq!(run.requests, 0, "and asks its host for nothing");
    assert_eq!(run.refused, 0);
    assert_eq!(run.retries, 7, "five long datagrams in the list and the two at the end");
    assert_eq!(run.allocated, 0, "the steady state allocates no buffer");
    assert_eq!(run.buffers_at_end, BUFFERS, "every buffer returns to the host");
    assert!(!run.closed, "nobody shut the backend down");
    assert_eq!(clock.now(), script.last().unwrap().deliver_at);
}

/// Builds a classic pcap file: little-endian, microsecond timestamps,
/// link type 101 (raw IP).
fn pcap_file(records: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
    let mut file = Vec::new();
    file.extend_from_slice(&0xA1B2_C3D4_u32.to_le_bytes());
    file.extend_from_slice(&2_u16.to_le_bytes());
    file.extend_from_slice(&4_u16.to_le_bytes());
    file.extend_from_slice(&0_u32.to_le_bytes());
    file.extend_from_slice(&0_u32.to_le_bytes());
    file.extend_from_slice(&65_535_u32.to_le_bytes());
    file.extend_from_slice(&101_u32.to_le_bytes());
    for (seconds, micros, bytes) in records {
        let len = u32::try_from(bytes.len()).unwrap();
        file.extend_from_slice(&seconds.to_le_bytes());
        file.extend_from_slice(&micros.to_le_bytes());
        file.extend_from_slice(&len.to_le_bytes());
        file.extend_from_slice(&len.to_le_bytes());
        file.extend_from_slice(bytes);
    }
    file
}

#[test]
fn pcap_passes_through_unchanged_and_in_order() {
    // Timestamps are absolute in the file; the backend replays them relative
    // to the first record. Two records share a timestamp.
    let records = vec![
        (1_800_000_000, 500_000, datagram(1, 12)),
        (1_800_000_000, 500_250, datagram(2, 900)),
        (1_800_000_000, 500_250, datagram(3, 0)),
        (1_800_000_001, 20, datagram(4, 1400)),
        (1_800_000_003, 999_999, datagram(5, 64)),
    ];
    let offsets_ns = [0_u64, 250_000, 250_000, 500_020_000, 3_499_999_000];
    let template = PacketMeta {
        direction: Direction::Inbound,
        interface: 9,
        checksums: Checksums { ip: true, tcp: true, udp: true },
        ..PacketMeta::default()
    };
    let expected: Vec<SimPacket> = records
        .iter()
        .zip(offsets_ns)
        .map(|((_, _, bytes), offset)| {
            let at = Nanos::new(offset);
            SimPacket::new(bytes.clone(), PacketMeta { captured_at: at, ..template })
        })
        .collect();

    let clock = VirtualClock::new();
    let backend =
        SimBackend::from_pcap(clock.clone(), Cursor::new(pcap_file(&records)), template).unwrap();
    let mut engine = Engine::new(EngineConfig::default(), 7);

    let (handle, run) = run_host(&clock, backend, &mut engine).unwrap();

    assert_sent(&handle.sent(), &expected);
    assert_eq!(run.allocated, 0);
    assert_eq!(run.buffers_at_end, BUFFERS);
}

#[test]
fn a_packet_delivered_late_keeps_its_capture_time() {
    // The capture timestamp is the driver's; user mode may see the packet
    // later (specification, section 3). The engine must not rewrite it.
    let captured = Nanos::new(5_000);
    let delivered = Nanos::new(80_000);
    let packet = SimPacket::new(datagram(1, 32), meta_for(1, captured)).delivered_at(delivered);

    let clock = VirtualClock::new();
    let backend = SimBackend::from_packets(clock.clone(), [packet.clone()]);
    let mut engine = Engine::new(EngineConfig::default(), 0);
    let (handle, _) = run_host(&clock, backend, &mut engine).unwrap();

    let sent = handle.sent();
    assert_sent(&sent, &[packet]);
    assert_eq!(sent[0].meta.captured_at, captured);
    assert_eq!(sent[0].sent_at, delivered);
}

#[test]
fn packets_scripted_out_of_order_are_delivered_by_time() {
    let early = SimPacket::new(datagram(1, 8), meta_for(1, Nanos::new(100)));
    let late = SimPacket::new(datagram(2, 8), meta_for(2, Nanos::new(900)));

    let clock = VirtualClock::new();
    let backend = SimBackend::new(clock.clone());
    backend.push(late.clone());
    backend.push(early.clone());
    let mut engine = Engine::new(EngineConfig::default(), 0);
    let (handle, _) = run_host(&clock, backend, &mut engine).unwrap();

    assert_sent(&handle.sent(), &[early, late]);
}

#[test]
fn what_a_reused_buffer_carried_before_reaches_no_later_packet() {
    // Every buffer starts as a used one: stale bytes and metadata, modified
    // and marked as forged. The capture overwrites the first two and the
    // engine removes the marks at ingest.
    let script: Vec<SimPacket> = (0..20_u16)
        .map(|index| {
            let at = Nanos::new(1_000 * u64::from(index));
            let payload_len = if index == 7 { 5_000 } else { usize::from(index) };
            SimPacket::new(datagram(index, payload_len), meta_for(index, at))
        })
        .collect();

    let clock = VirtualClock::new();
    let backend = SimBackend::from_packets(clock.clone(), script.clone());
    let handle = backend.handle();
    let (mut receiver, mut sender, _control) = backend.split();
    let mut engine = Engine::new(EngineConfig::default(), 0);
    let run = run_parts(&clock, &handle, &mut receiver, &mut sender, &mut engine, Buffers::dirty())
        .unwrap();

    let sent = handle.sent();
    assert_sent(&sent, &script);
    assert!(sent.iter().all(|packet| !packet.modified), "no packet counts as modified");
    assert!(sent.iter().all(|packet| !packet.forged), "no packet counts as forged");
    assert_eq!(run.buffers_at_end, BUFFERS);
}

#[test]
fn capture_stops_at_shutdown_and_captured_packets_still_come_back() {
    let first = SimPacket::new(datagram(1, 100), meta_for(1, Nanos::new(1_000)));
    let second = SimPacket::new(datagram(2, 100), meta_for(2, Nanos::new(2_000)));

    let clock = VirtualClock::new();
    let backend = SimBackend::from_packets(clock.clone(), [first.clone(), second]);
    let handle = backend.handle();
    let (mut receiver, mut sender, control) = backend.split();
    let mut engine = Engine::new(EngineConfig::default(), 0);

    // Capture stops between the two packets: the second is never diverted.
    clock.advance_to(Nanos::new(1_500));
    control.shutdown().unwrap();
    assert!(!handle.is_diverting());
    let run = run_parts(&clock, &handle, &mut receiver, &mut sender, &mut engine, Buffers::new())
        .unwrap();

    let sent = handle.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].bytes, first.bytes);
    assert_eq!(sent[0].meta, first.meta);
    assert_eq!(sent[0].sent_at, Nanos::new(1_500), "it was waiting in the queue at shutdown");
    assert_eq!(handle.pending(), 0, "a packet that arrives after shutdown is not captured");
    assert!(run.closed, "the drain ended with `Closed`");
    assert_eq!(run.buffers_at_end, BUFFERS);
}

#[test]
fn an_abort_while_idle_closes_the_receiver_and_fails_the_sender() {
    let waiting = SimPacket::new(datagram(1, 10), meta_for(1, Nanos::new(100)));
    let later = SimPacket::new(datagram(2, 10), meta_for(2, Nanos::new(9_000)));

    let clock = VirtualClock::new();
    let backend = SimBackend::from_packets(clock.clone(), [waiting, later]);
    let handle = backend.handle();
    let (mut receiver, mut sender, control) = backend.split();
    let mut batch = [Packet::with_capacity(SMALL_PACKET_LEN)];

    clock.advance_to(Nanos::new(500));
    assert!(handle.is_diverting());
    control.abort();

    // Diversion has ended. The packet that was waiting inside is lost.
    assert!(!handle.is_diverting());
    assert_eq!(handle.pending(), 0);
    assert_eq!(receiver.recv(&mut batch), Ok(Recv::Closed));
    assert_eq!(receiver.recv(&mut batch), Ok(Recv::Closed));
    assert_eq!(sender.send(&batch), Err(BackendError::Aborted));
    assert!(handle.sent().is_empty());

    // A second abort, and a shutdown after it, do nothing.
    control.abort();
    assert_eq!(control.shutdown(), Ok(()));
    assert_eq!(receiver.recv(&mut batch), Ok(Recv::Closed));
}

#[test]
fn dropping_every_part_ends_diversion() {
    let clock = VirtualClock::new();
    let waiting = SimPacket::new(datagram(1, 10), meta_for(1, Nanos::ZERO));
    let backend = SimBackend::from_packets(clock.clone(), [waiting.clone()]);
    let handle = backend.handle();
    let (receiver, sender, control) = backend.split();

    drop(receiver);
    drop(control);
    assert!(handle.is_diverting(), "one part is still alive");
    drop(sender);
    assert!(!handle.is_diverting());
    assert_eq!(handle.pending(), 0);

    // A backend dropped before it is split ends the same way, and the
    // test's handle does not keep it alive.
    let backend = SimBackend::from_packets(clock, [waiting]);
    let handle = backend.handle();
    assert!(handle.is_diverting());
    drop(backend);
    assert!(!handle.is_diverting());
}

#[test]
fn an_oversize_packet_never_stalls_a_receive_loop() {
    // A packet longer than `MAX_PACKET_LEN` fits no buffer. The backend
    // discards and counts it, and the packets around it pass.
    let before = SimPacket::new(datagram(1, 10), meta_for(1, Nanos::new(100)));
    let oversize = SimPacket::new(vec![0x45; MAX_PACKET_LEN + 1], meta_for(2, Nanos::new(100)));
    let after = SimPacket::new(datagram(3, 10), meta_for(3, Nanos::new(100)));

    let clock = VirtualClock::new();
    let script = [before.clone(), oversize.clone(), after.clone()];
    let backend = SimBackend::from_packets(clock.clone(), script.clone());
    let mut engine = Engine::new(EngineConfig::default(), 0);
    let (handle, run) = run_host(&clock, backend, &mut engine).unwrap();

    assert_sent(&handle.sent(), &[before.clone(), after.clone()]);
    assert_eq!(handle.oversize_dropped(), 1);
    assert_eq!(run.retries, 0, "no buffer is asked for a packet none can hold");
    assert_eq!(run.buffers_at_end, BUFFERS);

    // The same while a backend is drained after shutdown: the drain ends.
    let backend = SimBackend::from_packets(clock.clone(), script);
    let handle = backend.handle();
    let (mut receiver, mut sender, control) = backend.split();
    control.shutdown().unwrap();
    let mut engine = Engine::new(EngineConfig::default(), 0);
    let run = run_parts(&clock, &handle, &mut receiver, &mut sender, &mut engine, Buffers::new())
        .unwrap();
    assert!(run.closed);
    assert_eq!(handle.sent().len(), 2);
    assert_eq!(handle.oversize_dropped(), 1);
}

#[test]
fn a_refused_packet_does_not_block_the_rest_of_its_batch() {
    // The simulated driver refuses a packet with no bytes. All three
    // arrive at one instant, so they are sent as one batch.
    let at = Nanos::new(100);
    let first = SimPacket::new(datagram(1, 10), meta_for(1, at));
    let refused = SimPacket::new(Vec::new(), meta_for(2, at));
    let last = SimPacket::new(datagram(3, 10), meta_for(3, at));

    let clock = VirtualClock::new();
    let backend = SimBackend::from_packets(clock.clone(), [first.clone(), refused, last.clone()]);
    let mut engine = Engine::new(EngineConfig::default(), 0);
    let (handle, run) = run_host(&clock, backend, &mut engine).unwrap();

    assert_sent(&handle.sent(), &[first, last]);
    assert_eq!(run.refused, 1);
    assert_eq!(run.buffers_at_end, BUFFERS, "the refused packet's buffer comes back too");
}

#[test]
fn a_host_clock_that_runs_backwards_loses_and_reorders_nothing() {
    // The virtual clock cannot run backwards, so this test passes the times
    // itself. The engine uses the largest time it has seen.
    let clock = VirtualClock::new();
    let backend = SimBackend::new(clock);
    let handle = backend.handle();
    let (_receiver, mut sender, _control) = backend.split();
    let mut engine = Engine::new(EngineConfig::default(), 0);
    let mut outbox = Outbox::new();
    let mut buffers = Buffers::new();
    let mut run = Run::default();

    let times = [5_000_u64, 100, u64::MAX, 0, 7];
    for (index, now) in (0_u16..).zip(times) {
        let mut packet = buffers.take_small();
        packet.set_bytes(&datagram(index, 4)).unwrap();
        engine.ingest(packet, Nanos::new(now));
        let earlier = Nanos::new(now / 2);
        flush(&mut engine, earlier, &mut sender, &mut outbox, &mut buffers, &mut run).unwrap();
    }

    let sent = handle.sent();
    let order: Vec<u8> = sent.iter().map(|packet| packet.bytes[5]).collect();
    assert_eq!(order, [0, 1, 2, 3, 4], "every packet, in the order ingested");
    assert_eq!(engine.next_deadline(), None);
}

proptest! {
    // A fixed seed keeps tier 1 deterministic (specification, section 12).
    // No regression files are written.
    #![proptest_config(ProptestConfig {
        rng_seed: RngSeed::Fixed(0x6261_6477_6972_6507),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Packets are conserved and keep their order for any arrival schedule
    /// (specification, section 12, property tests). One packet in ten is
    /// too long for a small buffer.
    #[test]
    fn any_schedule_passes_through_unchanged(
        schedule in prop::collection::vec(
            (0_u64..50_000, prop_oneof![9 => 0_usize..1200, 1 => 2_021_usize..9_000], 0_u64..2_000),
            0..120,
        ),
    ) {
        let script: Vec<SimPacket> = schedule
            .iter()
            .enumerate()
            .map(|(index, &(at, payload_len, lateness))| {
                let index = u16::try_from(index).unwrap();
                let captured = Nanos::new(at);
                SimPacket::new(datagram(index, payload_len), meta_for(index, captured))
                    .delivered_at(Nanos::new(at + lateness))
            })
            .collect();
        // Delivery is by delivery time; packets due at the same instant keep
        // the order in which they were scripted.
        let mut expected = script.clone();
        expected.sort_by_key(|packet| packet.deliver_at);
        let long = script.iter().filter(|packet| packet.bytes.len() > SMALL_PACKET_LEN).count();

        let clock = VirtualClock::new();
        let backend = SimBackend::from_packets(clock.clone(), script);
        let mut engine = Engine::new(EngineConfig::default(), 1);
        let (handle, run) = run_host(&clock, backend, &mut engine).unwrap();

        let sent = handle.sent();
        prop_assert_eq!(sent.len(), expected.len());
        for (sent, expected) in sent.iter().zip(&expected) {
            prop_assert_eq!(&sent.bytes, &expected.bytes);
            prop_assert_eq!(sent.meta, expected.meta);
            prop_assert_eq!(sent.sent_at, expected.deliver_at);
        }
        prop_assert_eq!(run.retries, long);
        prop_assert_eq!(run.allocated, 0);
        prop_assert_eq!(run.buffers_at_end, BUFFERS);
    }
}
