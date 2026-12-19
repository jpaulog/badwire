// SPDX-License-Identifier: MIT OR Apache-2.0
//! Golden traces of the modules of M1 (specification, section 12, Tier 1:
//! "pcap in, scenario and seed, pcap and event log out").
//!
//! Each trace takes one synthetic capture, built below and read through
//! `SimBackend::from_pcap`, one rule and one run seed, and runs them
//! through an `Engine` on the virtual clock with a small test pump. What
//! comes out is compared with two committed snapshots under
//! `tests/golden/`:
//!
//! - `<trace>.pcap`: every packet the backend was asked to send, in order,
//!   as a classic pcap file with nanosecond timestamps (the send time on
//!   the virtual clock) and link type 101, raw IP;
//! - `<trace>.events`: every event the engine put in its outbox, one line
//!   each, with the time of the poll that drained it. The engine of M1
//!   emits no event, so every one of these files is empty; the file is
//!   there so that the snapshot keeps its form when events arrive.
//!
//! A trace pins the run seed, the rule's identity and seed offset, the
//! derivation of the module streams and the order in which the pump
//! ingests and polls (interface-questions, Q54): a change to any of them
//! changes a trace. Each test also checks what the trace must show,
//! independently of the snapshot, so that a snapshot regenerated with a
//! fault in it still fails.
//!
//! To regenerate the snapshots after an intended change, run the tests
//! with `BADWIRE_BLESS=1` set, and review the diff of `tests/golden/`. A
//! missing snapshot fails the test unless `BADWIRE_BLESS` is set. When a
//! snapshot differs, the test writes what it got next to the build's
//! temporary files and names the place.
//!
//! The capture is synthetic: built by `capture()` from fixed values. No
//! capture of real traffic is used or committed.

#![allow(
    clippy::unwrap_used,
    reason = "test code; allow-unwrap-in-tests does not cover helper functions"
)]

use std::fmt::Write as _;
use std::io::Cursor;
use std::path::PathBuf;

use badwire_core::{
    Command, DelaySettings, Direction, Engine, EngineConfig, LossSettings, ModuleSettings, Nanos,
    Outbox, Packet, PacketMeta, PortRange, Predicate, Rule, RuleId, SMALL_PACKET_LEN,
};
use badwire_divert::sim::{SentPacket, SimBackend, VirtualClock};
use badwire_divert::{PacketBackend, PacketReceiver, PacketSender, Recv};

/// The magic number of a classic pcap file with nanosecond timestamps.
const PCAP_MAGIC_NANOS: u32 = 0xA1B2_3C4D;
/// `LINKTYPE_RAW`: each record is a bare IP packet.
const LINKTYPE_RAW: u32 = 101;
/// The packets of the capture.
const PACKETS: u16 = 120;

// --- the capture -------------------------------------------------------

/// An IPv4 packet from 192.0.2.1 to 198.51.100.2 around a transport
/// header and a payload whose bytes count up from `index`.
fn ipv4(protocol: u8, sport: u16, dport: u16, index: u16, payload_len: usize) -> Vec<u8> {
    let transport = transport(protocol, sport, dport, index, payload_len);
    let total = u16::try_from(20 + transport.len()).unwrap();
    let mut bytes = vec![0x45, 0];
    bytes.extend(total.to_be_bytes());
    bytes.extend(index.to_be_bytes());
    bytes.extend([0x40, 0, 64, protocol, 0, 0]);
    bytes.extend([192, 0, 2, 1, 198, 51, 100, 2]);
    bytes.extend(transport);
    bytes
}

/// An IPv6 packet from 2001:db8::1 to 2001:db8::2 around a transport
/// header and a payload.
fn ipv6(protocol: u8, sport: u16, dport: u16, index: u16, payload_len: usize) -> Vec<u8> {
    let transport = transport(protocol, sport, dport, index, payload_len);
    let mut bytes = vec![0x60, 0, 0, 0];
    bytes.extend(u16::try_from(transport.len()).unwrap().to_be_bytes());
    bytes.extend([protocol, 64]);
    let address = |last: u8| {
        let mut address = [0_u8; 16];
        address[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        address[15] = last;
        address
    };
    bytes.extend(address(1));
    bytes.extend(address(2));
    bytes.extend(transport);
    bytes
}

/// A TCP (6) or UDP (17) header and a payload. Checksums are left zero:
/// no module of M1 reads or changes them.
fn transport(protocol: u8, sport: u16, dport: u16, index: u16, payload_len: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(sport.to_be_bytes());
    bytes.extend(dport.to_be_bytes());
    if protocol == 6 {
        // Sequence number, acknowledgement, data offset 5, ACK, window,
        // checksum, urgent pointer.
        bytes.extend(u32::from(index).to_be_bytes());
        bytes.extend([0, 0, 0, 1, 0x50, 0x10, 0xFF, 0xFF, 0, 0, 0, 0]);
    } else {
        bytes.extend(u16::try_from(8 + payload_len).unwrap().to_be_bytes());
        bytes.extend([0, 0]);
    }
    bytes.extend((0..payload_len).map(|offset| (usize::from(index) + offset) as u8));
    bytes
}

/// The synthetic capture of every trace: 120 packets over about 120 ms,
/// in bursts of up to four at one instant. Two packets in three are UDP
/// to port 53, the others TCP to port 443; one in five is IPv6. The
/// capture times, in nanoseconds from the first packet, are those of the
/// records.
fn capture() -> Vec<(u64, Vec<u8>)> {
    let mut time = 0_u64;
    (0..PACKETS)
        .map(|index| {
            if index % 4 == 0 && index > 0 {
                time += 3_000_000 + u64::from(index) * 12_345;
            } else if index % 4 == 3 {
                time += 7_919;
            }
            let payload_len = usize::from(index) * 37 % 400;
            let (protocol, sport, dport) =
                if index % 3 == 2 { (6, 49_152, 443) } else { (17, 50_000 + index, 53) };
            let bytes = if index % 5 == 4 {
                ipv6(protocol, sport, dport, index, payload_len)
            } else {
                ipv4(protocol, sport, dport, index, payload_len)
            };
            (time, bytes)
        })
        .collect()
}

/// A classic pcap file with nanosecond timestamps and link type 101.
fn pcap(records: impl IntoIterator<Item = (u64, Vec<u8>)>) -> Vec<u8> {
    let mut file = Vec::new();
    file.extend(PCAP_MAGIC_NANOS.to_le_bytes());
    file.extend(2_u16.to_le_bytes());
    file.extend(4_u16.to_le_bytes());
    file.extend(0_u32.to_le_bytes());
    file.extend(0_u32.to_le_bytes());
    file.extend(65_535_u32.to_le_bytes());
    file.extend(LINKTYPE_RAW.to_le_bytes());
    for (at, bytes) in records {
        let seconds = u32::try_from(at / 1_000_000_000).unwrap();
        let nanos = u32::try_from(at % 1_000_000_000).unwrap();
        let len = u32::try_from(bytes.len()).unwrap();
        file.extend(seconds.to_le_bytes());
        file.extend(nanos.to_le_bytes());
        file.extend(len.to_le_bytes());
        file.extend(len.to_le_bytes());
        file.extend(bytes);
    }
    file
}

// --- the pump ----------------------------------------------------------

/// What one trace produced.
struct Trace {
    /// The packets the backend was asked to send, in order.
    sent: Vec<SentPacket>,
    /// The events the engine put in its outbox, one line each.
    events: String,
}

/// Runs the capture through an engine with seed `seed` and the one rule
/// `rule`, with `SimBackend` on the virtual clock.
///
/// The pump is a test's, not the host loop: one thread, no watchdog, no
/// protected ports, no last-spare rule. It moves the clock to the earlier
/// of the next delivery and the engine's next deadline; there it receives
/// everything delivered, ingests each packet at that time, polls, sends
/// what is due and takes back every buffer. A fresh buffer is allocated
/// whenever its pool is empty: held packets keep theirs.
fn run(rule: Rule, seed: u64) -> Trace {
    let clock = VirtualClock::new();
    let template = PacketMeta { direction: Direction::Outbound, ..PacketMeta::default() };
    let input = pcap(capture());
    let backend = SimBackend::from_pcap(clock.clone(), Cursor::new(input), template).unwrap();
    let handle = backend.handle();
    let (mut receiver, mut sender, _control) = backend.split();

    let mut engine = Engine::new(EngineConfig::default(), seed);
    assert!(engine.apply(Command::RuleAdd(rule), Nanos::ZERO).is_ok());
    let mut outbox = Outbox::new();
    let mut pool: Vec<Packet> = Vec::new();
    let mut batch: Vec<Packet> = Vec::new();
    let mut sending: Vec<Packet> = Vec::new();
    let mut events = String::new();

    while let Some(next) =
        [handle.next_delivery(), engine.next_deadline()].into_iter().flatten().min()
    {
        clock.advance_to(next);
        let now = clock.now();
        loop {
            batch.resize_with(4, || {
                pool.pop().unwrap_or_else(|| Packet::with_capacity(SMALL_PACKET_LEN))
            });
            match receiver.recv(&mut batch).unwrap() {
                Recv::Ready(filled) => {
                    for packet in batch.drain(..filled) {
                        engine.ingest(packet, now);
                    }
                }
                Recv::Idle | Recv::Closed => break,
            }
        }
        engine.poll(now, &mut outbox);
        sending.extend(outbox.drain_packets().map(|entry| entry.into_packet()));
        assert_eq!(sender.send(&sending).unwrap().refused, 0);
        pool.append(&mut sending);
        pool.extend(outbox.drain_spent().map(|entry| entry.into_packet()));
        for event in outbox.drain_events() {
            writeln!(events, "{} {event:?}", now.as_u64()).unwrap();
        }
        assert_eq!(outbox.drain_requests().count(), 0, "the engine of M1 asks for nothing");
    }
    assert_eq!(handle.pending(), 0, "every packet was delivered");
    Trace { sent: handle.sent(), events }
}

// --- the snapshots -----------------------------------------------------

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("golden")
}

/// Whether this run writes the snapshots: only when `BADWIRE_BLESS` is
/// exactly `1`, and never where `CI` is set, so that no run of CI can pass
/// by writing what it should compare.
fn blessing() -> bool {
    let asked = std::env::var_os("BADWIRE_BLESS").is_some_and(|value| value == "1");
    assert!(
        !(asked && std::env::var_os("CI").is_some()),
        "BADWIRE_BLESS=1 is refused where CI is set: snapshots are written by a person"
    );
    asked
}

/// Compares `actual` with the snapshot `file`, or writes it when
/// `BADWIRE_BLESS` is `1`. A text snapshot is compared with Unix line
/// ends, whatever the checkout made of them.
fn check_snapshot(file: &str, actual: &[u8], text: bool, describe: fn(&[u8]) -> String) {
    let path = golden_dir().join(file);
    if blessing() {
        std::fs::create_dir_all(golden_dir()).unwrap();
        std::fs::write(&path, actual).unwrap();
        return;
    }
    let mut expected = std::fs::read(&path).unwrap_or_else(|error| {
        panic!("no snapshot {}: {error}; run with BADWIRE_BLESS=1 to write it", path.display())
    });
    if text {
        expected = String::from_utf8(expected).unwrap().replace("\r\n", "\n").into_bytes();
    }
    if expected != actual {
        let got = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(file);
        std::fs::write(&got, actual).unwrap();
        panic!(
            "{file} differs from its snapshot; what the test got is in {}\nexpected:\n{}\ngot:\n{}",
            got.display(),
            describe(&expected),
            describe(actual),
        );
    }
}

/// The records of a pcap file this test wrote, one line each: index,
/// time, length and the first bytes, for a readable failure.
fn describe_pcap(file: &[u8]) -> String {
    let mut text = String::new();
    let mut rest = file.get(24..).unwrap_or_default();
    let mut index = 0;
    while rest.len() >= 16 {
        let word = |at: usize| u32::from_le_bytes(rest[at..at + 4].try_into().unwrap());
        let len = usize::try_from(word(8)).unwrap();
        let bytes = rest.get(16..16 + len).unwrap_or_default();
        let head: String = bytes.iter().take(12).map(|byte| format!("{byte:02x}")).collect();
        writeln!(text, "  {index:3} {}.{:09} {len:4} {head}", word(0), word(4)).unwrap();
        rest = rest.get(16 + len..).unwrap_or_default();
        index += 1;
    }
    text
}

/// Checks a trace against the snapshots `<name>.pcap` and `<name>.events`.
fn check_trace(name: &str, trace: &Trace) {
    let out = pcap(trace.sent.iter().map(|sent| (sent.sent_at.as_u64(), sent.bytes.clone())));
    check_snapshot(&format!("{name}.pcap"), &out, false, describe_pcap);
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    check_snapshot(&format!("{name}.events"), trace.events.as_bytes(), true, text);
}

/// The rule of every trace: identity 1, seed offset 0, `chain`, claiming
/// what `predicate` matches.
fn rule(predicate: Predicate, chain: Vec<ModuleSettings>) -> Rule {
    Rule { id: RuleId(1), name: "golden".into(), predicate, chain, ..Rule::default() }
}

// --- the traces --------------------------------------------------------

#[test]
fn golden_trace_of_an_empty_chain() {
    // The tier 1 form of T-PASS-1: a rule that claims every packet and has
    // an empty chain passes every packet unmodified, in order, at once.
    let trace = run(rule(Predicate::default(), vec![]), 1);
    let sent: Vec<(u64, Vec<u8>)> =
        trace.sent.iter().map(|sent| (sent.sent_at.as_u64(), sent.bytes.clone())).collect();
    assert_eq!(sent, capture());
    assert!(trace.sent.iter().all(|sent| !sent.modified && !sent.forged));
    assert!(trace.events.is_empty());
    check_trace("empty_chain", &trace);
}

#[test]
fn golden_trace_of_delay() {
    // `delay` of 20 ms: every packet, in order, 20 ms after its capture.
    const DELAY: u64 = 20_000_000;
    let settings = DelaySettings::constant(Nanos::new(DELAY));
    let trace = run(rule(Predicate::default(), vec![ModuleSettings::Delay(settings)]), 2);
    let sent: Vec<(u64, Vec<u8>)> =
        trace.sent.iter().map(|sent| (sent.sent_at.as_u64(), sent.bytes.clone())).collect();
    let expected: Vec<(u64, Vec<u8>)> =
        capture().into_iter().map(|(at, bytes)| (at + DELAY, bytes)).collect();
    assert_eq!(sent, expected);
    assert!(trace.events.is_empty());
    check_trace("delay", &trace);
}

#[test]
fn golden_trace_of_loss() {
    // Random `loss` at 30% with a correlation of 25%: what passes, passes
    // unchanged, in order, at once; some packets are lost and some pass.
    let settings = LossSettings::random(0.3).unwrap().with_correlation(0.25).unwrap();
    let trace = run(rule(Predicate::default(), vec![ModuleSettings::Loss(settings)]), 3);
    let input = capture();
    let mut rest = input.iter();
    for sent in &trace.sent {
        let found = rest.by_ref().find(|(_, bytes)| *bytes == sent.bytes);
        let (at, _) = found.expect("every packet sent is one of the input, in order");
        assert_eq!(sent.sent_at.as_u64(), *at, "sent at once");
    }
    let lost = input.len() - trace.sent.len();
    assert!(lost > 0 && lost < input.len(), "{lost} of {} lost", input.len());
    // The snapshot holds the exact pattern, and the recurrence test of
    // `badwire-core` pins the formula. This bound keeps a snapshot written
    // from a module that drops almost nothing or almost everything from
    // being blessed: the count lies within 4 standard errors of 30% of an
    // independent series, 4 * sqrt(n * 0.3 * 0.7). The correlation makes
    // the share smaller than 30% (Q56), which the bound leaves room for.
    let n = f64::from(u32::try_from(input.len()).unwrap());
    let lost_count = f64::from(u32::try_from(lost).unwrap());
    let spread = 4.0 * (n * 0.3 * 0.7).sqrt();
    assert!((lost_count - 0.3 * n).abs() <= spread, "{lost} lost, 36 +- {spread:.1} expected");
    assert!(trace.events.is_empty());
    check_trace("loss", &trace);
}

#[test]
fn golden_trace_of_blackhole() {
    // `blackhole` in a rule that claims UDP to port 53: every such packet
    // is dropped, and the TCP packets, which no rule claims, pass.
    let dns = Predicate {
        protocol: Some(17),
        remote_ports: Some(PortRange::new(53, 53).unwrap()),
        ..Predicate::default()
    };
    let trace = run(rule(dns, vec![ModuleSettings::Blackhole]), 4);
    let sent: Vec<(u64, Vec<u8>)> =
        trace.sent.iter().map(|sent| (sent.sent_at.as_u64(), sent.bytes.clone())).collect();
    let tcp: Vec<(u64, Vec<u8>)> = capture()
        .into_iter()
        .enumerate()
        .filter(|(index, _)| index % 3 == 2)
        .map(|(_, p)| p)
        .collect();
    assert_eq!(sent, tcp);
    assert!(trace.events.is_empty());
    check_trace("blackhole", &trace);
}

#[test]
fn a_blackhole_on_every_packet_gives_a_capture_with_no_record() {
    // Not a snapshot: the output of a rule that drops everything is a pcap
    // file header and nothing else.
    let trace = run(rule(Predicate::default(), vec![ModuleSettings::Blackhole]), 5);
    assert!(trace.sent.is_empty());
    let out = pcap(trace.sent.iter().map(|sent| (sent.sent_at.as_u64(), sent.bytes.clone())));
    assert_eq!(out.len(), 24);
}
