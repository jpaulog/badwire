// SPDX-License-Identifier: MIT OR Apache-2.0
//! The simulated packet backend.

use std::io::Read;
use std::sync::Mutex;

use badwire_core::{Nanos, Packet, PacketMeta};

use super::pcap::{self, PcapError};
use super::{Timeline, VirtualClock, lock};
use crate::{BackendError, PacketBackend, Recv};

/// A packet in a [`SimBackend`]'s script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimPacket {
    /// The virtual time at which [`PacketBackend::recv`] hands the packet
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

/// A packet a [`SimBackend`] was asked to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentPacket {
    /// The virtual time of the send call.
    pub sent_at: Nanos,
    /// The packet's bytes as sent.
    pub bytes: Vec<u8>,
    /// The packet's metadata as sent.
    pub meta: PacketMeta,
}

#[derive(Debug, Default)]
struct State {
    script: Timeline<SimPacket>,
    sent: Vec<SentPacket>,
    shut_down: bool,
}

/// A [`PacketBackend`] with no driver: it delivers a scripted list of
/// packets on a [`VirtualClock`] and records everything it is asked to
/// send.
///
/// The script comes from a list of [`SimPacket`]s or from a pcap file.
/// [`recv`](PacketBackend::recv) never blocks: it hands over the packets
/// whose delivery time has been reached and returns [`Recv::Idle`] when
/// none has. The test moves the clock, to
/// [`next_delivery`](SimBackend::next_delivery) for example, and reads
/// what came back with [`sent`](SimBackend::sent).
///
/// The backend captures every scripted packet. It does not model a driver
/// filter.
///
/// ```
/// use badwire_core::{Nanos, Packet, PacketMeta};
/// use badwire_divert::sim::{SimBackend, SimPacket, VirtualClock};
/// use badwire_divert::{PacketBackend, Recv};
///
/// # fn main() -> Result<(), badwire_divert::BackendError> {
/// let clock = VirtualClock::new();
/// let meta = PacketMeta { captured_at: Nanos::from_millis(3), ..PacketMeta::default() };
/// let backend = SimBackend::from_packets(clock.clone(), [SimPacket::new(vec![0x45, 0x00], meta)]);
///
/// // Nothing is due at time zero.
/// let mut batch = [Packet::with_capacity(1600)];
/// assert_eq!(backend.recv(&mut batch)?, Recv::Idle);
///
/// clock.advance_to(Nanos::from_millis(3));
/// assert_eq!(backend.recv(&mut batch)?, Recv::Ready(1));
/// assert_eq!(batch[0].bytes(), [0x45, 0x00]);
///
/// backend.send(&batch)?;
/// assert_eq!(backend.sent()[0].sent_at, Nanos::from_millis(3));
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct SimBackend {
    clock: VirtualClock,
    state: Mutex<State>,
}

impl SimBackend {
    /// A backend with an empty script, on `clock`.
    #[must_use]
    pub fn new(clock: VirtualClock) -> Self {
        Self { clock, state: Mutex::default() }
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
    /// added. A packet added after a shutdown is never delivered.
    ///
    /// A shutdown keeps the packets the driver had captured by then: those
    /// whose `captured_at` is not later than the shutdown, even if they are
    /// delivered later, and those already due, whatever their `captured_at`
    /// says. It forgets the rest: they are no longer diverted.
    pub fn push(&self, packet: SimPacket) {
        let mut state = lock(&self.state);
        if !state.shut_down {
            state.script.insert(packet.deliver_at, packet);
        }
    }

    /// The virtual time at which the next packet is due, or `None` when
    /// the script has run out. A time that is not in the future means a
    /// packet is waiting now.
    #[must_use]
    pub fn next_delivery(&self) -> Option<Nanos> {
        lock(&self.state).script.next_delivery()
    }

    /// How many scripted packets are still to be received.
    #[must_use]
    pub fn pending(&self) -> usize {
        lock(&self.state).script.len()
    }

    /// Every packet sent so far, in sending order.
    #[must_use]
    pub fn sent(&self) -> Vec<SentPacket> {
        lock(&self.state).sent.clone()
    }
}

impl PacketBackend for SimBackend {
    fn recv(&self, batch: &mut [Packet]) -> Result<Recv, BackendError> {
        let now = self.clock.now();
        let mut state = lock(&self.state);
        let mut filled = 0;
        for spare in batch.iter_mut() {
            let Some(next) = state.script.peek_due(now) else { break };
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
            0 if state.shut_down && state.script.len() == 0 => Recv::Closed,
            0 => Recv::Idle,
            filled => Recv::Ready(filled),
        })
    }

    fn send(&self, packets: &[Packet]) -> Result<(), BackendError> {
        let sent_at = self.clock.now();
        let mut state = lock(&self.state);
        state.sent.extend(packets.iter().map(|packet| SentPacket {
            sent_at,
            bytes: packet.bytes().to_vec(),
            meta: *packet.meta(),
        }));
        Ok(())
    }

    fn shutdown(&self) -> Result<(), BackendError> {
        let now = self.clock.now();
        let mut state = lock(&self.state);
        if !state.shut_down {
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
}

#[cfg(test)]
mod tests {
    use badwire_core::{Direction, Nanos, Packet, PacketMeta};

    use super::{SimBackend, SimPacket};
    use crate::sim::{PcapError, VirtualClock};
    use crate::{BackendError, PacketBackend, Recv};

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
        let mut batch = spares(2, 64);
        assert_eq!(backend.next_delivery(), None);
        assert_eq!(backend.pending(), 0);
        assert_eq!(backend.recv(&mut batch), Ok(Recv::Idle));
        assert!(backend.sent().is_empty());
    }

    #[test]
    fn packets_arrive_only_when_the_clock_reaches_them() {
        let clock = VirtualClock::new();
        let backend =
            SimBackend::from_packets(clock.clone(), [packet(1, 4, 100), packet(2, 6, 200)]);
        let mut batch = spares(4, 64);

        assert_eq!(backend.next_delivery(), Some(Nanos::new(100)));
        clock.advance_to(Nanos::new(99));
        assert_eq!(backend.recv(&mut batch), Ok(Recv::Idle));

        clock.advance_to(Nanos::new(100));
        assert_eq!(backend.recv(&mut batch), Ok(Recv::Ready(1)));
        assert_eq!(batch[0].bytes(), [1; 4]);
        assert_eq!(batch[0].meta().captured_at, Nanos::new(100));
        assert_eq!(batch[0].meta().backend_token, 1);
        assert!(batch[1].is_empty(), "spares past the count are untouched");
        assert_eq!(backend.pending(), 1);
        assert_eq!(backend.next_delivery(), Some(Nanos::new(200)));

        clock.advance_to(Nanos::new(5_000));
        assert_eq!(backend.recv(&mut batch), Ok(Recv::Ready(1)));
        assert_eq!(batch[0].bytes(), [2; 6], "a reused spare is overwritten");
        assert_eq!(backend.recv(&mut batch), Ok(Recv::Idle));
        assert_eq!(backend.next_delivery(), None);
    }

    #[test]
    fn a_burst_is_split_across_calls_by_the_batch_size() {
        let clock = VirtualClock::new();
        let burst = (1..=5).map(|byte| packet(byte, 3, 10));
        let backend = SimBackend::from_packets(clock.clone(), burst);
        clock.advance_to(Nanos::new(10));

        let mut batch = spares(2, 64);
        let mut seen = Vec::new();
        while let Ok(Recv::Ready(filled)) = backend.recv(&mut batch) {
            seen.extend(batch[..filled].iter().map(|packet| packet.bytes()[0]));
        }
        assert_eq!(seen, [1, 2, 3, 4, 5]);
    }

    #[test]
    fn an_empty_batch_receives_nothing() {
        let clock = VirtualClock::new();
        let backend = SimBackend::from_packets(clock.clone(), [packet(1, 4, 0)]);
        assert_eq!(backend.recv(&mut []), Ok(Recv::Idle));
        assert_eq!(backend.pending(), 1);
    }

    #[test]
    fn a_packet_that_does_not_fit_stays_in_the_script() {
        let clock = VirtualClock::new();
        let backend = SimBackend::from_packets(clock.clone(), [packet(1, 4, 0), packet(2, 100, 0)]);

        // The first fits; the second does not, and is reported next time.
        let mut batch = spares(2, 8);
        assert_eq!(backend.recv(&mut batch), Ok(Recv::Ready(1)));
        assert_eq!(
            backend.recv(&mut batch),
            Err(BackendError::BufferTooSmall { needed: 100, capacity: 8 })
        );
        assert_eq!(backend.pending(), 1);

        let mut roomy = spares(1, 128);
        assert_eq!(backend.recv(&mut roomy), Ok(Recv::Ready(1)));
        assert_eq!(roomy[0].bytes(), [2; 100]);
    }

    #[test]
    fn send_records_bytes_metadata_and_time_in_order() {
        let clock = VirtualClock::new();
        let backend = SimBackend::new(clock.clone());
        let first = Packet::from_bytes(&[1, 2], packet(1, 2, 5).meta);
        let second = Packet::from_bytes(&[3], packet(3, 1, 6).meta);

        clock.advance_to(Nanos::new(40));
        backend.send(&[first]).unwrap();
        clock.advance_to(Nanos::new(70));
        backend.send(&[second]).unwrap();
        backend.send(&[]).unwrap();

        let sent = backend.sent();
        assert_eq!(sent.len(), 2);
        assert_eq!((sent[0].sent_at, sent[0].bytes.as_slice()), (Nanos::new(40), &[1, 2][..]));
        assert_eq!(sent[0].meta, packet(1, 2, 5).meta);
        assert_eq!((sent[1].sent_at, sent[1].bytes.as_slice()), (Nanos::new(70), &[3][..]));
    }

    #[test]
    fn shutdown_drains_what_was_captured_and_then_closes() {
        let clock = VirtualClock::new();
        let script = [packet(1, 4, 10), packet(2, 4, 20), packet(3, 4, 30)];
        let backend = SimBackend::from_packets(clock.clone(), script);
        let mut batch = spares(1, 64);

        clock.advance_to(Nanos::new(20));
        backend.shutdown().unwrap();
        backend.shutdown().unwrap();
        assert_eq!(backend.pending(), 2, "the packet due at 30 is no longer diverted");

        assert_eq!(backend.recv(&mut batch), Ok(Recv::Ready(1)));
        assert_eq!(backend.recv(&mut batch), Ok(Recv::Ready(1)));
        assert_eq!(batch[0].bytes(), [2; 4]);
        assert_eq!(backend.recv(&mut batch), Ok(Recv::Closed));
        assert_eq!(backend.recv(&mut []), Ok(Recv::Closed));

        // Nothing is captured after a shutdown, and sending still works.
        backend.push(packet(4, 4, 25));
        assert_eq!(backend.pending(), 0);
        backend.send(&batch).unwrap();
        assert_eq!(backend.sent().len(), 1);
    }

    #[test]
    fn shutdown_keeps_a_packet_captured_before_it_and_delivered_after() {
        let clock = VirtualClock::new();
        let captured_before = packet(1, 4, 5).delivered_at(Nanos::new(80));
        let captured_after = packet(2, 4, 60).delivered_at(Nanos::new(70));
        let backend = SimBackend::from_packets(clock.clone(), [captured_after, captured_before]);
        let mut batch = spares(2, 64);

        clock.advance_to(Nanos::new(50));
        backend.shutdown().unwrap();
        assert_eq!(backend.pending(), 1);
        assert_eq!(backend.next_delivery(), Some(Nanos::new(80)));
        assert_eq!(backend.recv(&mut batch), Ok(Recv::Idle), "not closed: one is on its way");

        clock.advance_to(Nanos::new(80));
        assert_eq!(backend.recv(&mut batch), Ok(Recv::Ready(1)));
        assert_eq!(batch[0].bytes(), [1; 4]);
        assert_eq!(backend.recv(&mut batch), Ok(Recv::Closed));
    }

    #[test]
    fn after_shutdown_a_packet_that_does_not_fit_is_reported_and_not_closed_over() {
        let clock = VirtualClock::new();
        let backend = SimBackend::from_packets(clock.clone(), [packet(1, 100, 0)]);
        backend.shutdown().unwrap();

        // Draining with a spare that is too small never reaches `Closed`.
        let mut small = spares(1, 64);
        let too_small = Err(BackendError::BufferTooSmall { needed: 100, capacity: 64 });
        assert_eq!(backend.recv(&mut small), too_small);
        assert_eq!(backend.recv(&mut small), too_small);
        assert_eq!(backend.pending(), 1);

        // The spare the error asked for ends the drain.
        let mut large = spares(1, 100);
        assert_eq!(backend.recv(&mut large), Ok(Recv::Ready(1)));
        assert_eq!(large[0].bytes(), [1; 100]);
        assert_eq!(backend.recv(&mut large), Ok(Recv::Closed));
    }

    #[test]
    fn shutdown_keeps_a_due_packet_stamped_with_a_later_capture_time() {
        let clock = VirtualClock::new();
        let due = packet(1, 4, 90).delivered_at(Nanos::new(40));
        let not_due = packet(2, 4, 90).delivered_at(Nanos::new(60));
        let backend = SimBackend::from_packets(clock.clone(), [due, not_due]);
        let mut batch = spares(2, 64);

        clock.advance_to(Nanos::new(50));
        backend.shutdown().unwrap();
        assert_eq!(backend.pending(), 1);
        assert_eq!(backend.recv(&mut batch), Ok(Recv::Ready(1)));
        assert_eq!(batch[0].bytes(), [1; 4]);
        assert_eq!(backend.recv(&mut batch), Ok(Recv::Closed));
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
        assert_eq!(backend.pending(), 2);
        assert_eq!(backend.next_delivery(), Some(Nanos::ZERO));

        let mut batch = spares(2, 64);
        assert_eq!(backend.recv(&mut batch), Ok(Recv::Ready(1)));
        assert_eq!(batch[0].bytes(), [0x45, 0x45]);
        assert_eq!(*batch[0].meta(), template);

        clock.advance_to(Nanos::new(800));
        assert_eq!(backend.recv(&mut batch), Ok(Recv::Ready(1)));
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
    fn the_backend_is_shared_between_threads() {
        fn assert_backend<T: PacketBackend + 'static>() {}
        assert_backend::<SimBackend>();
    }
}
