// SPDX-License-Identifier: MIT OR Apache-2.0
//! The simulated packet backend.

use std::io::Read;
use std::sync::{Arc, Mutex};

use badwire_core::{MAX_PACKET_LEN, Nanos, Packet, PacketMeta};

use super::pcap::{self, PcapError};
use super::{Timeline, VirtualClock, lock};
use crate::{
    BackendControl, BackendError, PacketBackend, PacketReceiver, PacketSender, Recv, SendOutcome,
};

/// A packet in a [`SimBackend`]'s script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimPacket {
    /// The virtual time at which [`PacketReceiver::recv`] hands the packet
    /// over.
    pub deliver_at: Nanos,
    /// The IP packet.
    pub bytes: Vec<u8>,
    /// The capture metadata the packet arrives with. Its `captured_at` is
    /// the driver's capture time, which may be earlier than `deliver_at`.
    pub meta: PacketMeta,
}

impl SimPacket {
    /// A packet delivered at its capture time, `meta.captured_at`.
    #[must_use]
    pub fn new(bytes: Vec<u8>, meta: PacketMeta) -> Self {
        Self { deliver_at: meta.captured_at, bytes, meta }
    }

    /// The same packet, delivered at `deliver_at` instead: user mode sees
    /// it later than the driver captured it.
    #[must_use]
    pub fn delivered_at(mut self, deliver_at: Nanos) -> Self {
        self.deliver_at = deliver_at;
        self
    }
}

/// A packet a [`SimBackend`] was asked to send, and sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentPacket {
    /// The virtual time of the send call.
    pub sent_at: Nanos,
    /// The packet's bytes as sent.
    pub bytes: Vec<u8>,
    /// The packet's metadata as sent.
    pub meta: PacketMeta,
    /// Whether the packet carried the engine's "modified" mark.
    pub modified: bool,
    /// Whether the packet carried the engine's "forged" mark.
    pub forged: bool,
}

#[derive(Debug, Default)]
struct State {
    script: Timeline<SimPacket>,
    sent: Vec<SentPacket>,
    /// `shutdown` was called: nothing new is captured.
    shut_down: bool,
    /// Diversion has ended: `abort` was called or every part was dropped.
    ended: bool,
    /// How many of the backend's parts are alive. An unsplit backend counts
    /// as one.
    parts: usize,
    oversize_dropped: u64,
}

impl State {
    /// Ends diversion. The packets still inside are lost.
    fn end(&mut self) {
        self.ended = true;
        self.script.retain(|_, _| false);
    }
}

#[derive(Debug)]
struct Shared {
    clock: VirtualClock,
    state: Mutex<State>,
}

impl Shared {
    fn push(&self, packet: SimPacket) {
        let mut state = lock(&self.state);
        if !state.shut_down && !state.ended {
            state.script.insert(packet.deliver_at, packet);
        }
    }
}

/// One live part of a simulated backend. When the last one is dropped,
/// diversion ends, as it does for a real backend.
#[derive(Debug)]
struct Part(Arc<Shared>);

impl Part {
    fn new(shared: &Arc<Shared>) -> Self {
        lock(&shared.state).parts += 1;
        Self(Arc::clone(shared))
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        let mut state = lock(&self.0.state);
        state.parts = state.parts.saturating_sub(1);
        if state.parts == 0 {
            state.end();
        }
    }
}

/// A [`PacketBackend`] with no driver: it delivers a scripted list of
/// packets on a [`VirtualClock`] and records everything it is asked to
/// send.
///
/// The script comes from a list of [`SimPacket`]s or from a pcap file.
/// [`recv`](PacketReceiver::recv) never blocks: it hands over the packets
/// whose delivery time has been reached and returns [`Recv::Idle`] when
/// none has. The test moves the clock, to
/// [`next_delivery`](SimHandle::next_delivery) for example.
///
/// [`split`](PacketBackend::split) consumes the backend, so a test takes a
/// [`SimHandle`] first. Through it the test scripts more packets and reads
/// what came back.
///
/// The backend captures every scripted packet. It does not model a driver
/// filter. As a driver, it behaves like this:
///
/// - It discards a scripted packet longer than [`MAX_PACKET_LEN`] when the
///   packet falls due, and counts it.
/// - It refuses to send a packet with no bytes or with more than
///   `MAX_PACKET_LEN` bytes, and sends the rest of the batch.
///
/// ```
/// use badwire_core::{Nanos, Packet, PacketMeta, SMALL_PACKET_LEN};
/// use badwire_divert::sim::{SimBackend, SimPacket, VirtualClock};
/// use badwire_divert::{PacketBackend, PacketReceiver, PacketSender, Recv};
///
/// # fn main() -> Result<(), badwire_divert::BackendError> {
/// let clock = VirtualClock::new();
/// let meta = PacketMeta { captured_at: Nanos::from_millis(3), ..PacketMeta::default() };
/// let backend = SimBackend::from_packets(clock.clone(), [SimPacket::new(vec![0x45, 0x00], meta)]);
/// let handle = backend.handle();
/// let (mut receiver, mut sender, _control) = backend.split();
///
/// // Nothing is due at time zero.
/// let mut batch = [Packet::with_capacity(SMALL_PACKET_LEN)];
/// assert_eq!(receiver.recv(&mut batch)?, Recv::Idle);
///
/// clock.advance_to(Nanos::from_millis(3));
/// assert_eq!(receiver.recv(&mut batch)?, Recv::Ready(1));
/// assert_eq!(batch[0].bytes(), [0x45, 0x00]);
///
/// assert_eq!(sender.send(&batch)?.refused, 0);
/// assert_eq!(handle.sent()[0].sent_at, Nanos::from_millis(3));
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct SimBackend {
    part: Part,
}

impl SimBackend {
    /// A backend with an empty script, on `clock`.
    #[must_use]
    pub fn new(clock: VirtualClock) -> Self {
        let shared = Arc::new(Shared { clock, state: Mutex::default() });
        Self { part: Part::new(&shared) }
    }

    /// A backend that delivers `packets`. See [`push`](SimBackend::push)
    /// for the order.
    #[must_use]
    pub fn from_packets(clock: VirtualClock, packets: impl IntoIterator<Item = SimPacket>) -> Self {
        let backend = Self::new(clock);
        for packet in packets {
            backend.push(packet);
        }
        backend
    }

    /// A backend that replays a classic pcap file of raw IP packets (link
    /// type 101, 228 or 229), in file order.
    ///
    /// The first record is delivered at virtual time zero and each later
    /// one at its timestamp's distance from the first; a record stamped
    /// earlier than the one before it is delivered at that one's time. A
    /// pcap file holds no capture metadata, so every packet gets a copy of
    /// `template` with `captured_at` set to its delivery time.
    ///
    /// # Errors
    ///
    /// A [`PcapError`] if `reader` fails or the file is not a classic pcap
    /// file of whole, raw IP packets.
    pub fn from_pcap(
        clock: VirtualClock,
        mut reader: impl Read,
        template: PacketMeta,
    ) -> Result<Self, PcapError> {
        let mut file = Vec::new();
        reader.read_to_end(&mut file)?;
        let packets = pcap::parse(&file)?.into_iter().map(|record| {
            let meta = PacketMeta { captured_at: record.offset, ..template };
            SimPacket::new(record.bytes, meta)
        });
        Ok(Self::from_packets(clock, packets))
    }

    /// Adds a packet to the script. Packets are delivered in `deliver_at`
    /// order, and those due at the same instant in the order they were
    /// added.
    pub fn push(&self, packet: SimPacket) {
        self.part.0.push(packet);
    }

    /// The test's handle on this backend, which stays usable after
    /// [`split`](PacketBackend::split).
    #[must_use]
    pub fn handle(&self) -> SimHandle {
        SimHandle { shared: Arc::clone(&self.part.0) }
    }
}

impl PacketBackend for SimBackend {
    type Receiver = SimReceiver;
    type Sender = SimSender;
    type Control = SimControl;

    fn split(self) -> (SimReceiver, SimSender, SimControl) {
        let shared = &self.part.0;
        // The three new parts are counted before the unsplit backend's own
        // part goes, so the count never touches zero in between.
        let parts = (
            SimReceiver { part: Part::new(shared) },
            SimSender { part: Part::new(shared) },
            SimControl { part: Part::new(shared) },
        );
        drop(self);
        parts
    }
}

/// A test's hold on a [`SimBackend`]: it scripts packets and reads what
/// the backend did. It is not one of the backend's parts, so holding it
/// does not keep diversion on.
#[derive(Debug, Clone)]
pub struct SimHandle {
    shared: Arc<Shared>,
}

impl SimHandle {
    /// Adds a packet to the script, as [`SimBackend::push`] does. A packet
    /// added after a shutdown or an abort is never delivered.
    ///
    /// A shutdown keeps the packets the driver had captured by then: those
    /// whose `captured_at` is not later than the shutdown, even if they are
    /// delivered later, and those already due, whatever their `captured_at`
    /// says. It forgets the rest: they are no longer diverted.
    pub fn push(&self, packet: SimPacket) {
        self.shared.push(packet);
    }

    /// The virtual time at which the next packet is due, or `None` when
    /// the script has run out. A time that is not in the future means a
    /// packet is waiting now.
    #[must_use]
    pub fn next_delivery(&self) -> Option<Nanos> {
        lock(&self.shared.state).script.next_delivery()
    }

    /// How many scripted packets are still to be received.
    #[must_use]
    pub fn pending(&self) -> usize {
        lock(&self.shared.state).script.len()
    }

    /// Every packet sent so far, in sending order. Refused packets are not
    /// among them.
    #[must_use]
    pub fn sent(&self) -> Vec<SentPacket> {
        lock(&self.shared.state).sent.clone()
    }

    /// Whether the backend still diverts new packets: it has not been shut
    /// down or aborted, and at least one of its parts is alive.
    #[must_use]
    pub fn is_diverting(&self) -> bool {
        let state = lock(&self.shared.state);
        !state.shut_down && !state.ended
    }

    /// How many scripted packets the backend discarded because they were
    /// longer than [`MAX_PACKET_LEN`]: the `oversize_dropped` counter of
    /// the specification's section 8.
    #[must_use]
    pub fn oversize_dropped(&self) -> u64 {
        lock(&self.shared.state).oversize_dropped
    }
}

/// The receiving part of a [`SimBackend`].
#[derive(Debug)]
pub struct SimReceiver {
    part: Part,
}

impl PacketReceiver for SimReceiver {
    fn recv(&mut self, batch: &mut [Packet]) -> Result<Recv, BackendError> {
        let shared = &self.part.0;
        let now = shared.clock.now();
        let mut state = lock(&shared.state);
        let mut filled = 0;
        while let Some(spare) = batch.get_mut(filled) {
            let Some(next) = state.script.peek_due(now) else { break };
            if next.bytes.len() > MAX_PACKET_LEN {
                // No buffer can hold it, so asking for one would stall the
                // caller for good.
                let _discarded = state.script.pop_due(now);
                state.oversize_dropped = state.oversize_dropped.saturating_add(1);
                continue;
            }
            if spare.set_bytes(&next.bytes).is_err() {
                if filled > 0 {
                    // Hand over what fits; the error comes on the next call.
                    break;
                }
                return Err(BackendError::BufferTooSmall {
                    needed: next.bytes.len(),
                    capacity: spare.capacity(),
                });
            }
            *spare.meta_mut() = next.meta;
            // The packet is in the spare now, so it leaves the script.
            let _delivered = state.script.pop_due(now);
            filled += 1;
        }
        Ok(match filled {
            0 if state.ended || (state.shut_down && state.script.len() == 0) => Recv::Closed,
            0 => Recv::Idle,
            filled => Recv::Ready(filled),
        })
    }
}

/// The sending part of a [`SimBackend`].
#[derive(Debug)]
pub struct SimSender {
    part: Part,
}

impl PacketSender for SimSender {
    fn send(&mut self, packets: &[Packet]) -> Result<SendOutcome, BackendError> {
        let shared = &self.part.0;
        let sent_at = shared.clock.now();
        let mut state = lock(&shared.state);
        if state.ended {
            return Err(BackendError::Aborted);
        }
        let mut refused = 0;
        for packet in packets {
            if packet.is_empty() || packet.len() > MAX_PACKET_LEN {
                refused += 1;
                continue;
            }
            state.sent.push(SentPacket {
                sent_at,
                bytes: packet.bytes().to_vec(),
                meta: *packet.meta(),
                modified: packet.is_modified(),
                forged: packet.is_forged(),
            });
        }
        Ok(SendOutcome { refused })
    }
}

/// The control part of a [`SimBackend`].
#[derive(Debug)]
pub struct SimControl {
    part: Part,
}

impl BackendControl for SimControl {
    fn shutdown(&self) -> Result<(), BackendError> {
        let shared = &self.part.0;
        let now = shared.clock.now();
        let mut state = lock(&shared.state);
        if !state.shut_down && !state.ended {
            state.shut_down = true;
            // Packets the driver has not captured yet are no longer
            // diverted. Those it has captured stay, however late they are
            // delivered. A packet that is already due was captured, even
            // if the script stamps it with a later capture time.
            state
                .script
                .retain(|deliver_at, packet| deliver_at <= now || packet.meta.captured_at <= now);
        }
        Ok(())
    }

    fn abort(&self) {
        lock(&self.part.0.state).end();
    }
}

#[cfg(test)]
mod tests {
    use badwire_core::{Direction, MAX_PACKET_LEN, Nanos, Packet, PacketMeta};

    use super::{SimBackend, SimPacket};
    use crate::sim::{PcapError, VirtualClock};
    use crate::{
        BackendControl, BackendError, PacketBackend, PacketReceiver, PacketSender, Recv,
        SendOutcome,
    };

    fn packet(byte: u8, len: usize, at: u64) -> SimPacket {
        let meta = PacketMeta {
            captured_at: Nanos::new(at),
            direction: Direction::Inbound,
            backend_token: u64::from(byte),
            ..PacketMeta::default()
        };
        SimPacket::new(vec![byte; len], meta)
    }

    fn spares(count: usize, capacity: usize) -> Vec<Packet> {
        (0..count).map(|_| Packet::with_capacity(capacity)).collect()
    }

    #[test]
    fn an_empty_backend_is_idle() {
        let backend = SimBackend::new(VirtualClock::new());
        let handle = backend.handle();
        let (mut receiver, _sender, _control) = backend.split();
        let mut batch = spares(2, 64);
        assert_eq!(handle.next_delivery(), None);
        assert_eq!(handle.pending(), 0);
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Idle));
        assert!(handle.sent().is_empty());
        assert!(handle.is_diverting());
    }

    #[test]
    fn packets_arrive_only_when_the_clock_reaches_them() {
        let clock = VirtualClock::new();
        let backend =
            SimBackend::from_packets(clock.clone(), [packet(1, 4, 100), packet(2, 6, 200)]);
        let handle = backend.handle();
        let (mut receiver, _sender, _control) = backend.split();
        let mut batch = spares(4, 64);

        assert_eq!(handle.next_delivery(), Some(Nanos::new(100)));
        clock.advance_to(Nanos::new(99));
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Idle));

        clock.advance_to(Nanos::new(100));
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Ready(1)));
        assert_eq!(batch[0].bytes(), [1; 4]);
        assert_eq!(batch[0].meta().captured_at, Nanos::new(100));
        assert_eq!(batch[0].meta().backend_token, 1);
        assert!(batch[1].is_empty(), "spares beyond the count are untouched");
        assert_eq!(handle.next_delivery(), Some(Nanos::new(200)));

        clock.advance_to(Nanos::new(500));
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Ready(1)));
        assert_eq!(batch[0].bytes(), [2; 6]);
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Idle));
        assert_eq!(handle.pending(), 0);
    }

    #[test]
    fn a_burst_is_split_across_calls_by_the_batch_size() {
        let clock = VirtualClock::new();
        let burst = (1..=5).map(|byte| packet(byte, 2, 10));
        let backend = SimBackend::from_packets(clock.clone(), burst);
        let (mut receiver, _sender, _control) = backend.split();
        let mut batch = spares(2, 64);
        clock.advance_to(Nanos::new(10));

        let mut seen = Vec::new();
        while let Ok(Recv::Ready(filled)) = receiver.recv(&mut batch) {
            seen.extend(batch[..filled].iter().map(|packet| packet.bytes()[0]));
        }
        assert_eq!(seen, [1, 2, 3, 4, 5]);
    }

    #[test]
    fn an_empty_batch_receives_nothing() {
        let clock = VirtualClock::new();
        let backend = SimBackend::from_packets(clock.clone(), [packet(1, 4, 0)]);
        let handle = backend.handle();
        let (mut receiver, _sender, _control) = backend.split();
        assert_eq!(receiver.recv(&mut []), Ok(Recv::Idle));
        assert_eq!(handle.pending(), 1);
    }

    #[test]
    fn a_packet_that_does_not_fit_a_small_buffer_waits_for_a_large_one() {
        let clock = VirtualClock::new();
        let backend = SimBackend::from_packets(
            clock.clone(),
            [packet(1, 4, 0), packet(2, 100, 0), packet(3, MAX_PACKET_LEN, 0)],
        );
        let handle = backend.handle();
        let (mut receiver, _sender, _control) = backend.split();

        // The first fits; the second does not, and is reported next time.
        let mut batch = spares(2, 8);
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Ready(1)));
        let too_small = Err(BackendError::BufferTooSmall { needed: 100, capacity: 8 });
        assert_eq!(receiver.recv(&mut batch), too_small);
        assert_eq!(receiver.recv(&mut batch), too_small, "it stays until it is received");
        assert_eq!(handle.pending(), 2);

        // A buffer of the largest size holds any packet the backend keeps.
        let mut large = spares(1, MAX_PACKET_LEN);
        assert_eq!(receiver.recv(&mut large), Ok(Recv::Ready(1)));
        assert_eq!(large[0].bytes(), [2; 100]);
        assert_eq!(large[0].meta().backend_token, 2);
        assert_eq!(receiver.recv(&mut large), Ok(Recv::Ready(1)));
        assert_eq!(large[0].len(), MAX_PACKET_LEN);
        assert_eq!(handle.oversize_dropped(), 0);
    }

    #[test]
    fn an_oversize_packet_is_discarded_and_counted_whatever_the_buffer() {
        let clock = VirtualClock::new();
        let script = [
            packet(1, MAX_PACKET_LEN + 1, 0),
            packet(2, 4, 0),
            packet(3, MAX_PACKET_LEN + 1, 0),
            packet(4, 70_000, 0),
        ];
        let backend = SimBackend::from_packets(clock.clone(), script);
        let handle = backend.handle();
        let (mut receiver, _sender, _control) = backend.split();

        // Even a buffer far too small for it is never asked to grow.
        let mut batch = spares(2, 8);
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Ready(1)));
        assert_eq!(batch[0].bytes(), [2; 4]);
        assert_eq!(handle.pending(), 0, "the oversize packets behind it are gone too");
        assert_eq!(handle.oversize_dropped(), 3);
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Idle));
    }

    #[test]
    fn an_oversize_packet_that_is_not_due_is_left_alone() {
        let clock = VirtualClock::new();
        let backend = SimBackend::from_packets(clock.clone(), [packet(1, MAX_PACKET_LEN + 1, 50)]);
        let handle = backend.handle();
        let (mut receiver, _sender, _control) = backend.split();
        let mut batch = spares(1, 8);

        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Idle));
        assert_eq!(handle.oversize_dropped(), 0);
        clock.advance_to(Nanos::new(50));
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Idle));
        assert_eq!(handle.oversize_dropped(), 1);
    }

    #[test]
    fn send_records_bytes_metadata_marks_and_time_in_order() {
        let clock = VirtualClock::new();
        let backend = SimBackend::new(clock.clone());
        let handle = backend.handle();
        let (_receiver, mut sender, _control) = backend.split();
        let first = Packet::from_bytes(&[1, 2], packet(1, 0, 5).meta);
        let mut second = Packet::from_bytes(&[3], packet(2, 0, 6).meta);
        let _ = second.bytes_mut();
        second.mark_forged();

        clock.advance_to(Nanos::new(40));
        assert_eq!(sender.send(&[first]), Ok(SendOutcome { refused: 0 }));
        clock.advance_to(Nanos::new(70));
        assert_eq!(sender.send(&[second]), Ok(SendOutcome { refused: 0 }));
        assert_eq!(sender.send(&[]), Ok(SendOutcome::default()));

        let sent = handle.sent();
        assert_eq!(sent.len(), 2);
        assert_eq!((sent[0].sent_at, sent[0].bytes.as_slice()), (Nanos::new(40), &[1, 2][..]));
        assert_eq!(sent[0].meta.captured_at, Nanos::new(5));
        assert!(!sent[0].modified && !sent[0].forged);
        assert_eq!((sent[1].sent_at, sent[1].bytes.as_slice()), (Nanos::new(70), &[3][..]));
        assert_eq!(sent[1].meta.backend_token, 2);
        assert!(sent[1].modified && sent[1].forged);
    }

    #[test]
    fn a_refused_packet_is_skipped_and_the_rest_of_the_batch_is_sent() {
        let backend = SimBackend::new(VirtualClock::new());
        let handle = backend.handle();
        let (_receiver, mut sender, _control) = backend.split();
        let meta = PacketMeta::default();
        let mut too_long = Packet::with_capacity(MAX_PACKET_LEN + 1);
        too_long.set_len(MAX_PACKET_LEN + 1).unwrap();
        let batch = [
            Packet::with_capacity(64),
            Packet::from_bytes(&[1], meta),
            too_long,
            Packet::from_bytes(&[2], meta),
            Packet::with_capacity(0),
        ];

        assert_eq!(sender.send(&batch), Ok(SendOutcome { refused: 3 }));
        let sent: Vec<Vec<u8>> = handle.sent().into_iter().map(|packet| packet.bytes).collect();
        assert_eq!(sent, [[1], [2]]);
    }

    #[test]
    fn shutdown_drains_what_was_captured_and_then_closes() {
        let clock = VirtualClock::new();
        let backend = SimBackend::from_packets(
            clock.clone(),
            [packet(1, 4, 10), packet(2, 4, 20), packet(3, 4, 90)],
        );
        let handle = backend.handle();
        let (mut receiver, mut sender, control) = backend.split();
        let mut batch = spares(4, 64);

        clock.advance_to(Nanos::new(50));
        assert!(handle.is_diverting());
        control.shutdown().unwrap();
        control.shutdown().unwrap();
        assert!(!handle.is_diverting());
        assert_eq!(handle.pending(), 2, "the packet due after the shutdown is not captured");

        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Ready(2)));
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Closed));
        assert_eq!(receiver.recv(&mut []), Ok(Recv::Closed));

        // Sending still works after a shutdown.
        assert_eq!(sender.send(&batch[..2]), Ok(SendOutcome { refused: 0 }));
        assert_eq!(handle.sent().len(), 2);

        // Nothing scripted now is ever delivered.
        handle.push(packet(4, 4, 60));
        assert_eq!(handle.pending(), 0);
    }

    #[test]
    fn shutdown_keeps_a_packet_captured_before_it_and_delivered_after() {
        let clock = VirtualClock::new();
        let captured_before = packet(1, 4, 5).delivered_at(Nanos::new(80));
        let captured_after = packet(2, 4, 60).delivered_at(Nanos::new(70));
        let backend = SimBackend::from_packets(clock.clone(), [captured_after, captured_before]);
        let handle = backend.handle();
        let (mut receiver, _sender, control) = backend.split();
        let mut batch = spares(2, 64);

        clock.advance_to(Nanos::new(50));
        control.shutdown().unwrap();
        assert_eq!(handle.pending(), 1);
        assert_eq!(handle.next_delivery(), Some(Nanos::new(80)));
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Idle), "not closed: one is on its way");

        clock.advance_to(Nanos::new(80));
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Ready(1)));
        assert_eq!(batch[0].bytes(), [1; 4]);
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Closed));
    }

    #[test]
    fn a_drain_after_shutdown_ends_with_a_large_buffer_at_hand() {
        let clock = VirtualClock::new();
        let script = [packet(1, 100, 0), packet(2, MAX_PACKET_LEN + 1, 0), packet(3, 4, 0)];
        let backend = SimBackend::from_packets(clock.clone(), script);
        let handle = backend.handle();
        let (mut receiver, _sender, control) = backend.split();
        control.shutdown().unwrap();

        // The small buffer is refused once, for a packet a large one holds.
        let mut small = spares(1, 64);
        assert_eq!(
            receiver.recv(&mut small),
            Err(BackendError::BufferTooSmall { needed: 100, capacity: 64 })
        );
        let mut large = spares(1, MAX_PACKET_LEN);
        assert_eq!(receiver.recv(&mut large), Ok(Recv::Ready(1)));
        assert_eq!(large[0].bytes(), [1; 100]);

        // The oversize packet is discarded and the drain goes on to its end.
        assert_eq!(receiver.recv(&mut small), Ok(Recv::Ready(1)));
        assert_eq!(small[0].bytes(), [3; 4]);
        assert_eq!(receiver.recv(&mut small), Ok(Recv::Closed));
        assert_eq!(handle.oversize_dropped(), 1);
    }

    #[test]
    fn shutdown_keeps_a_due_packet_stamped_with_a_later_capture_time() {
        let clock = VirtualClock::new();
        let due = packet(1, 4, 90).delivered_at(Nanos::new(40));
        let not_due = packet(2, 4, 90).delivered_at(Nanos::new(60));
        let backend = SimBackend::from_packets(clock.clone(), [due, not_due]);
        let handle = backend.handle();
        let (mut receiver, _sender, control) = backend.split();
        let mut batch = spares(2, 64);

        clock.advance_to(Nanos::new(50));
        control.shutdown().unwrap();
        assert_eq!(handle.pending(), 1);
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Ready(1)));
        assert_eq!(batch[0].bytes(), [1; 4]);
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Closed));
    }

    #[test]
    fn abort_ends_diversion_at_once_and_loses_what_was_inside() {
        let clock = VirtualClock::new();
        let backend = SimBackend::from_packets(clock.clone(), [packet(1, 4, 0), packet(2, 4, 90)]);
        let handle = backend.handle();
        let (mut receiver, mut sender, control) = backend.split();
        let mut batch = spares(2, 64);

        control.abort();
        assert!(!handle.is_diverting());
        assert_eq!(handle.pending(), 0);
        assert_eq!(handle.next_delivery(), None);
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Closed));
        assert_eq!(sender.send(&batch), Err(BackendError::Aborted));
        assert_eq!(sender.send(&[]), Err(BackendError::Aborted));
        assert!(handle.sent().is_empty());

        // Nothing brings it back.
        handle.push(packet(3, 4, 0));
        assert_eq!(handle.pending(), 0);
        assert_eq!(control.shutdown(), Ok(()));
        control.abort();
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Closed));
    }

    #[test]
    fn abort_after_shutdown_cuts_the_drain_short() {
        let clock = VirtualClock::new();
        let backend = SimBackend::from_packets(clock.clone(), [packet(1, 4, 0), packet(2, 4, 0)]);
        let (mut receiver, _sender, control) = backend.split();
        let mut batch = spares(1, 64);

        control.shutdown().unwrap();
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Ready(1)));
        control.abort();
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Closed));
    }

    #[test]
    fn an_empty_batch_receives_and_discards_nothing() {
        let clock = VirtualClock::new();
        let oversize = packet(1, MAX_PACKET_LEN + 1, 0);
        let backend = SimBackend::from_packets(clock.clone(), [oversize, packet(2, 4, 0)]);
        let handle = backend.handle();
        let (mut receiver, _sender, control) = backend.split();

        assert_eq!(receiver.recv(&mut []), Ok(Recv::Idle));
        assert_eq!(handle.pending(), 2);
        assert_eq!(handle.oversize_dropped(), 0);

        control.abort();
        assert_eq!(receiver.recv(&mut []), Ok(Recv::Closed));
    }

    #[test]
    fn an_empty_batch_after_shutdown_closes_only_when_nothing_is_held() {
        let clock = VirtualClock::new();
        let oversize = packet(1, MAX_PACKET_LEN + 1, 0);
        let backend = SimBackend::from_packets(clock.clone(), [oversize]);
        let handle = backend.handle();
        let (mut receiver, _sender, control) = backend.split();

        control.shutdown().unwrap();
        // The oversize packet is still held: an empty batch discards
        // nothing, so the backend cannot say yet that nothing more comes.
        assert_eq!(receiver.recv(&mut []), Ok(Recv::Idle));
        assert_eq!(handle.pending(), 1);
        assert_eq!(handle.oversize_dropped(), 0);

        // One spare is enough to end the drain.
        assert_eq!(receiver.recv(&mut spares(1, 64)), Ok(Recv::Closed));
        assert_eq!(handle.oversize_dropped(), 1);
        assert_eq!(receiver.recv(&mut []), Ok(Recv::Closed));
    }

    #[test]
    fn abort_from_another_thread_closes_both_data_parts() {
        let clock = VirtualClock::new();
        let backend = SimBackend::from_packets(clock.clone(), [packet(1, 4, 0)]);
        let handle = backend.handle();
        let (mut receiver, mut sender, control) = backend.split();
        let batch = spares(1, 64);

        // The control part moves to a thread of its own, as to a watchdog.
        let watchdog = std::thread::spawn(move || {
            control.abort();
            control
        });
        let control = watchdog.join().unwrap();

        assert!(!handle.is_diverting());
        assert_eq!(receiver.recv(&mut spares(1, 64)), Ok(Recv::Closed));
        assert_eq!(sender.send(&batch), Err(BackendError::Aborted));
        assert!(handle.sent().is_empty());
        drop(control);
    }

    #[test]
    fn abort_ends_a_receive_loop_on_another_thread() {
        let backend = SimBackend::new(VirtualClock::new());
        let handle = backend.handle();
        let (mut receiver, _sender, control) = backend.split();
        let (running, is_running) = std::sync::mpsc::channel::<()>();

        let turns = std::thread::scope(|scope| {
            let capture = scope.spawn(move || {
                let mut batch = spares(1, 64);
                let mut turns: u64 = 0;
                // Nothing is scripted, so the loop sees `Idle` until the
                // abort, and only the abort ends it.
                loop {
                    match receiver.recv(&mut batch) {
                        Ok(Recv::Closed) => return Some(turns),
                        Ok(Recv::Idle) => {}
                        Ok(Recv::Ready(_)) | Err(_) => return None,
                    }
                    if turns == 0 {
                        let _ = running.send(());
                    }
                    turns = turns.saturating_add(1);
                    std::thread::yield_now();
                }
            });
            // The loop is running before the abort.
            assert_eq!(is_running.recv(), Ok(()));
            assert!(handle.is_diverting());
            control.abort();
            capture.join().ok().flatten()
        });

        assert!(turns.is_some_and(|turns| turns >= 1), "the loop ran and then saw `Closed`");
        assert!(!handle.is_diverting());
    }

    #[test]
    fn diversion_ends_when_the_last_part_is_dropped() {
        let backend = SimBackend::from_packets(VirtualClock::new(), [packet(1, 4, 0)]);
        let handle = backend.handle();
        let other_handle = handle.clone();
        let (receiver, sender, control) = backend.split();
        assert!(handle.is_diverting(), "splitting does not end it");
        assert_eq!(handle.pending(), 1);

        drop(sender);
        drop(receiver);
        assert!(handle.is_diverting());
        drop(control);
        assert!(!handle.is_diverting());
        assert!(!other_handle.is_diverting());
        assert_eq!(handle.pending(), 0);
    }

    #[test]
    fn an_unsplit_backend_that_is_dropped_ends_diversion() {
        let backend = SimBackend::new(VirtualClock::new());
        let handle = backend.handle();
        assert!(handle.is_diverting());
        drop(backend);
        assert!(!handle.is_diverting());
    }

    #[test]
    fn each_part_moves_to_its_own_thread() {
        let clock = VirtualClock::new();
        // The first packet is captured and due before the shutdown. The
        // second is captured before it and delivered after it. The third
        // would be captured after it, so it is never diverted.
        let backend = SimBackend::from_packets(
            clock.clone(),
            [packet(1, 4, 0), packet(2, 4, 10).delivered_at(Nanos::new(80)), packet(3, 4, 90)],
        );
        let handle = backend.handle();
        let (mut receiver, mut sender, control) = backend.split();
        let (to_sender, from_receiver) = std::sync::mpsc::channel::<Vec<Packet>>();
        clock.advance_to(Nanos::new(50));

        let (drained, received, sent) = std::thread::scope(|scope| {
            // The control part is shared by reference, as a watchdog and a
            // control thread would share it. The shutdown is over before
            // the other two threads start, so the order is fixed.
            let control = &control;
            let stopper = scope.spawn(move || control.shutdown());
            assert_eq!(stopper.join().ok(), Some(Ok(())));
            assert!(!handle.is_diverting(), "the shutdown did something");
            clock.advance_to(Nanos::new(100));

            // The receiving part and the sending part each have a thread
            // of their own, and the packets cross between them.
            let capture = scope.spawn(move || {
                let mut received = 0;
                loop {
                    let mut batch = spares(1, 64);
                    match receiver.recv(&mut batch) {
                        Ok(Recv::Ready(filled)) => {
                            batch.truncate(filled);
                            received += filled;
                            if to_sender.send(batch).is_err() {
                                return (false, received);
                            }
                        }
                        Ok(Recv::Closed) => return (true, received),
                        // Without the shutdown the drain would never end.
                        Ok(Recv::Idle) | Err(_) => return (false, received),
                    }
                }
            });
            let inject = scope.spawn(move || {
                let mut sent = 0;
                while let Ok(batch) = from_receiver.recv() {
                    if sender.send(&batch).is_ok() {
                        sent += batch.len();
                    }
                }
                sent
            });
            let (drained, received) = capture.join().unwrap_or((false, 0));
            (drained, received, inject.join().unwrap_or(0))
        });

        // The shutdown kept both packets captured before it and nothing
        // captured after it, and the drain ended with `Closed`.
        assert!(drained);
        assert_eq!((received, sent), (2, 2));
        let sent_first_bytes: Vec<u8> = handle.sent().iter().map(|sent| sent.bytes[0]).collect();
        assert_eq!(sent_first_bytes, [1, 2]);
    }

    #[test]
    fn a_pcap_file_becomes_a_script() {
        let mut file = Vec::new();
        file.extend_from_slice(&0xA1B2_3C4D_u32.to_be_bytes());
        file.extend_from_slice(&[0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF]);
        file.extend_from_slice(&228_u32.to_be_bytes());
        for (seconds, nanos, byte) in [(7_u32, 100_u32, 0x45_u8), (7, 900, 0x46)] {
            file.extend_from_slice(&seconds.to_be_bytes());
            file.extend_from_slice(&nanos.to_be_bytes());
            file.extend_from_slice(&2_u32.to_be_bytes());
            file.extend_from_slice(&2_u32.to_be_bytes());
            file.extend_from_slice(&[byte, byte]);
        }
        let template =
            PacketMeta { direction: Direction::Inbound, interface: 6, ..PacketMeta::default() };

        let clock = VirtualClock::new();
        let backend = SimBackend::from_pcap(clock.clone(), file.as_slice(), template).unwrap();
        let handle = backend.handle();
        let (mut receiver, _sender, _control) = backend.split();
        assert_eq!(handle.pending(), 2);
        assert_eq!(handle.next_delivery(), Some(Nanos::ZERO));

        let mut batch = spares(2, 64);
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Ready(1)));
        assert_eq!(batch[0].bytes(), [0x45, 0x45]);
        assert_eq!(*batch[0].meta(), template);

        clock.advance_to(Nanos::new(800));
        assert_eq!(receiver.recv(&mut batch), Ok(Recv::Ready(1)));
        assert_eq!(batch[0].bytes(), [0x46, 0x46]);
        assert_eq!(*batch[0].meta(), PacketMeta { captured_at: Nanos::new(800), ..template });
    }

    #[test]
    fn a_bad_pcap_file_is_an_error() {
        let clock = VirtualClock::new();
        let result = SimBackend::from_pcap(clock, &b"not a pcap"[..], PacketMeta::default());
        assert!(matches!(result, Err(PcapError::Truncated)));
    }

    #[test]
    fn a_failing_reader_is_an_error() {
        struct Broken;
        impl std::io::Read for Broken {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("disk on fire"))
            }
        }
        let result = SimBackend::from_pcap(VirtualClock::new(), Broken, PacketMeta::default());
        let Err(error) = result else { panic!("the read error was swallowed") };
        assert!(matches!(error, PcapError::Io(_)));
        assert!(std::error::Error::source(&error).is_some());
        assert!(error.to_string().contains("disk on fire"));
    }

    #[test]
    fn the_parts_have_the_bounds_the_host_threads_need() {
        fn assert_backend<B: PacketBackend>()
        where
            B::Receiver: Send + 'static,
            B::Sender: Send + 'static,
            B::Control: Send + Sync + 'static,
        {
        }
        assert_backend::<SimBackend>();
    }
}
