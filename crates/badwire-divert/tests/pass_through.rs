// SPDX-License-Identifier: MIT OR Apache-2.0
//! End-to-end tier 1 test of the interface drafts (task M0-06): an engine
//! with no rules, fed by `SimBackend` on the virtual clock, returns every
//! packet unchanged and in order.
//!
//! The host loop below is the smallest single-threaded stand-in for the
//! capture and engine threads of section 2 of the specification. It uses
//! only the `PacketBackend` trait and the `Engine` API, plus the simulated
//! backend's own "when is the next delivery" query, which a real backend
//! replaces with a blocking receive.

#![allow(
    clippy::unwrap_used,
    reason = "test code; allow-unwrap-in-tests does not cover helper functions"
)]

use std::io::Cursor;

use badwire_core::{Checksums, Direction, Engine, EngineConfig, Nanos, Outbox, Packet, PacketMeta};
use badwire_divert::sim::{SentPacket, SimBackend, SimPacket, VirtualClock};
use badwire_divert::{BackendError, PacketBackend, Recv};
use proptest::prelude::*;
use proptest::test_runner::RngSeed;

/// Capacity of every pooled buffer in these tests.
const BUFFER_CAPACITY: usize = 2048;
/// Packets asked for in one receive call. Small, so bursts span several calls.
const BATCH: usize = 4;
/// Spare buffers the host starts with, besides the receive batch.
const SPARES: usize = 4;

/// What one run of the host loop did, for the assertions.
struct Run {
    /// Buffers in the host's hands when the loop ended: batch plus spares.
    buffers_at_end: usize,
    /// Buffers the loop had to allocate because its pool ran dry.
    allocated: usize,
    /// Events the engine asked the host to log.
    events: usize,
}

/// Runs the engine over the backend until neither has work left.
fn run_host(
    clock: &VirtualClock,
    backend: &SimBackend,
    engine: &mut Engine,
) -> Result<Run, BackendError> {
    let mut batch: Vec<Packet> =
        (0..BATCH).map(|_| Packet::with_capacity(BUFFER_CAPACITY)).collect();
    let mut spares: Vec<Packet> =
        (0..SPARES).map(|_| Packet::with_capacity(BUFFER_CAPACITY)).collect();
    let mut outbox = Outbox::new();
    let mut allocated = 0;
    let mut events = 0;

    // Wake at the earlier of the next scripted delivery and the engine's next
    // deadline, as the engine thread does with its ring and timer.
    while let Some(next) =
        [backend.next_delivery(), engine.next_deadline()].into_iter().flatten().min()
    {
        clock.advance_to(next);
        let now = clock.now();

        // Capture and ingest everything that has arrived by now.
        while let Recv::Ready(filled) = backend.recv(&mut batch)? {
            for slot in &mut batch[..filled] {
                let spare = spares.pop().unwrap_or_else(|| {
                    allocated += 1;
                    Packet::with_capacity(BUFFER_CAPACITY)
                });
                let packet = std::mem::replace(slot, spare);
                let meta = *packet.meta();
                engine.ingest(packet, meta, now);
            }
            // Reinject what is due before reading more, so the pool of spare
            // buffers is refilled between receive calls.
            engine.poll(now, &mut outbox);
            backend.send(outbox.packets())?;
            spares.extend(outbox.drain_packets());
            events += outbox.drain_events().count();
        }

        // Release anything whose deadline was reached with no new arrival.
        engine.poll(now, &mut outbox);
        backend.send(outbox.packets())?;
        spares.extend(outbox.drain_packets());
        events += outbox.drain_events().count();
    }

    Ok(Run { buffers_at_end: batch.len() + spares.len(), allocated, events })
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
    // batch), gaps between bursts, and every size from empty payload upwards.
    let mut script = Vec::new();
    let mut time = 1_000_u64;
    for index in 0..200_u16 {
        if index.is_multiple_of(6) {
            time += 250_000 + u64::from(index) * 17;
        }
        let at = Nanos::new(time);
        let bytes = datagram(index, usize::from(index) * 7 % 1400);
        script.push(SimPacket::new(bytes, meta_for(index, at)));
    }

    let clock = VirtualClock::new();
    let backend = SimBackend::from_packets(clock.clone(), script.clone());
    let mut engine = Engine::new(EngineConfig::default(), 42);

    let run = run_host(&clock, &backend, &mut engine).unwrap();

    assert_sent(&backend.sent(), &script);
    assert_eq!(backend.pending(), 0);
    assert_eq!(engine.next_deadline(), None, "the engine holds nothing at the end");
    assert_eq!(run.events, 0, "an engine with no rules logs nothing");
    assert_eq!(run.allocated, 0, "the steady state allocates no buffer");
    assert_eq!(run.buffers_at_end, BATCH + SPARES, "every buffer returns to the host");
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

    let run = run_host(&clock, &backend, &mut engine).unwrap();

    assert_sent(&backend.sent(), &expected);
    assert_eq!(run.allocated, 0);
    assert_eq!(run.buffers_at_end, BATCH + SPARES);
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
    run_host(&clock, &backend, &mut engine).unwrap();

    let sent = backend.sent();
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
    run_host(&clock, &backend, &mut engine).unwrap();

    assert_sent(&backend.sent(), &[early, late]);
}

#[test]
fn capture_stops_at_shutdown_and_delivered_packets_still_come_back() {
    let first = SimPacket::new(datagram(1, 100), meta_for(1, Nanos::new(1_000)));
    let second = SimPacket::new(datagram(2, 100), meta_for(2, Nanos::new(2_000)));

    let clock = VirtualClock::new();
    let backend = SimBackend::from_packets(clock.clone(), [first.clone(), second]);
    let mut engine = Engine::new(EngineConfig::default(), 0);

    // Capture stops between the two packets: the second is never diverted.
    clock.advance_to(Nanos::new(1_500));
    backend.shutdown().unwrap();
    run_host(&clock, &backend, &mut engine).unwrap();

    let sent = backend.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].bytes, first.bytes);
    assert_eq!(sent[0].meta, first.meta);
    assert_eq!(sent[0].sent_at, Nanos::new(1_500), "it was waiting in the queue at shutdown");
    assert_eq!(backend.pending(), 0, "a packet that arrives after shutdown is not captured");
    let mut batch = [Packet::with_capacity(BUFFER_CAPACITY)];
    assert_eq!(backend.recv(&mut batch).unwrap(), Recv::Closed);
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
    /// (specification, section 12, property tests).
    #[test]
    fn any_schedule_passes_through_unchanged(
        schedule in prop::collection::vec((0_u64..50_000, 0_usize..1200, 0_u64..2_000), 0..120),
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

        let clock = VirtualClock::new();
        let backend = SimBackend::from_packets(clock.clone(), script);
        let mut engine = Engine::new(EngineConfig::default(), 1);
        let run = run_host(&clock, &backend, &mut engine).unwrap();

        let sent = backend.sent();
        prop_assert_eq!(sent.len(), expected.len());
        for (sent, expected) in sent.iter().zip(&expected) {
            prop_assert_eq!(&sent.bytes, &expected.bytes);
            prop_assert_eq!(sent.meta, expected.meta);
            prop_assert_eq!(sent.sent_at, expected.deliver_at);
        }
        prop_assert_eq!(run.allocated, 0);
        prop_assert_eq!(run.buffers_at_end, BATCH + SPARES);
    }
}
