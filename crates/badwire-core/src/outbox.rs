// SPDX-License-Identifier: MIT OR Apache-2.0
//! What the engine hands back to its host.

use alloc::vec::{Drain, Vec};

use crate::{Event, Packet};

/// Everything the engine wants done: packets to send and events to log
/// (specification, section 2).
///
/// The host owns one `Outbox`, passes it to
/// [`Engine::poll`](crate::Engine::poll) and drains it afterwards. Draining
/// keeps the allocations, so a warmed-up outbox does not allocate.
///
/// Packets are sent in the order they were pushed. After sending, the host
/// reuses each packet's buffer for a later capture.
///
/// ```
/// use badwire_core::{Outbox, Packet, PacketMeta};
///
/// let mut outbox = Outbox::new();
/// outbox.push_packet(Packet::from_bytes(&[0x45], PacketMeta::default()));
/// assert_eq!(outbox.packets().len(), 1);
///
/// let sent: Vec<Packet> = outbox.drain_packets().collect();
/// assert_eq!(sent[0].bytes(), [0x45]);
/// assert!(outbox.is_empty());
/// ```
// TODO(interface-questions Q4): a dropped packet's buffer has no way back
// to the host yet.
// TODO(interface-questions Q17): requests to the host, such as an owner
// lookup, have no place here yet.
#[derive(Debug, Default)]
pub struct Outbox {
    packets: Vec<Packet>,
    events: Vec<Event>,
}

impl Outbox {
    /// An empty outbox. Nothing is allocated until something is pushed.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty outbox with room for `packets` packets and `events` events,
    /// so the first polls do not allocate.
    #[must_use]
    pub fn with_capacity(packets: usize, events: usize) -> Self {
        Self { packets: Vec::with_capacity(packets), events: Vec::with_capacity(events) }
    }

    /// Queues a packet for sending, after those already queued.
    pub fn push_packet(&mut self, packet: Packet) {
        self.packets.push(packet);
    }

    /// Queues an event for the log.
    pub fn push_event(&mut self, event: Event) {
        self.events.push(event);
    }

    /// The packets to send, in sending order.
    #[must_use]
    pub fn packets(&self) -> &[Packet] {
        &self.packets
    }

    /// The events to log, in the order they were raised.
    #[must_use]
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// Removes the queued packets and yields them in sending order, so the
    /// host can reuse their buffers.
    pub fn drain_packets(&mut self) -> Drain<'_, Packet> {
        self.packets.drain(..)
    }

    /// Removes the queued events and yields them in order.
    pub fn drain_events(&mut self) -> Drain<'_, Event> {
        self.events.drain(..)
    }

    /// Whether there is nothing to send and nothing to log.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty() && self.events.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::Outbox;
    use crate::{Event, EventKind, Nanos, Packet, PacketMeta, ProcessKey};

    fn packet(byte: u8) -> Packet {
        Packet::from_bytes(&[byte], PacketMeta::default())
    }

    fn event(at: u64) -> Event {
        let process = ProcessKey { pid: 1, created: 1 };
        Event { at: Nanos::new(at), kind: EventKind::ProcessExit { process } }
    }

    #[test]
    fn a_new_outbox_is_empty() {
        assert!(Outbox::new().is_empty());
        assert!(Outbox::with_capacity(8, 2).is_empty());
    }

    #[test]
    fn packets_and_events_keep_their_order() {
        let mut outbox = Outbox::new();
        outbox.push_packet(packet(1));
        outbox.push_event(event(10));
        outbox.push_packet(packet(2));
        outbox.push_event(event(20));
        assert!(!outbox.is_empty());

        let bytes: Vec<&[u8]> = outbox.packets().iter().map(Packet::bytes).collect();
        assert_eq!(bytes, [[1], [2]]);
        assert_eq!(outbox.events(), [event(10), event(20)]);
    }

    #[test]
    fn draining_empties_the_outbox_and_keeps_its_capacity() {
        let mut outbox = Outbox::with_capacity(4, 4);
        outbox.push_packet(packet(1));
        outbox.push_packet(packet(2));
        outbox.push_event(event(5));

        let drained: Vec<Packet> = outbox.drain_packets().collect();
        assert_eq!(drained, [packet(1), packet(2)]);
        assert!(!outbox.is_empty(), "the event is still queued");

        assert_eq!(outbox.drain_events().collect::<Vec<_>>(), [event(5)]);
        assert!(outbox.is_empty());
        assert!(outbox.packets.capacity() >= 4);
        assert!(outbox.events.capacity() >= 4);
    }
}
