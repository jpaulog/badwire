// SPDX-License-Identifier: MIT OR Apache-2.0
//! What the engine hands back to its host.

use alloc::vec::Vec;

use crate::{Endpoint, Event, Packet};

/// One packet the engine hands back: one to send, or a spent one.
///
/// The packet is reached through methods and not as a public field, so
/// that a capture note (rule, module, verdict) and the packet's bytes as
/// captured can be added here without breaking the hosts that read it. A
/// capture needs the note for a dropped packet as much as for a sent one.
// TODO(interface-questions Q28): decided; the note and the captured bytes
// of a modified packet arrive with packet capture in M6.
#[derive(Debug, PartialEq, Eq)]
pub struct OutPacket {
    packet: Packet,
}

impl OutPacket {
    /// The packet.
    #[must_use]
    pub fn packet(&self) -> &Packet {
        &self.packet
    }

    /// Takes the packet out, to send it or to reuse its buffer.
    #[must_use]
    pub fn into_packet(self) -> Packet {
        self.packet
    }
}

/// Something the engine needs from its host and cannot do itself, because
/// it performs no I/O (specification, section 2).
///
/// The host answers through [`Engine::notify`](crate::Engine::notify). The
/// engine never waits for an answer without a time limit of its own.
// TODO(interface-questions Q17): decided; the same list later carries the
// classifier requests of Lua scripts (M6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Look up the owner of this endpoint in the system's owner tables: a
    /// packet arrived for it, and no event named its owner within
    /// `classify_grace` (specification, section 5, step 6).
    ///
    /// The host answers with a
    /// [`SideEvent::FlowOpened`](crate::SideEvent::FlowOpened) if the
    /// system knows the owner, and with nothing if it does not: the engine
    /// stops waiting after one more `classify_grace` and passes the packet.
    Owner {
        /// The endpoint or flow whose owner is wanted.
        flow: Endpoint,
    },
}

/// Everything the engine hands back from a poll (specification, section 2):
///
/// - packets to send, in sending order;
/// - spent packets: buffers the engine no longer needs, because it dropped,
///   discarded or replaced the packet. The host reuses them;
/// - events to log;
/// - requests to the host.
///
/// The host owns one `Outbox`, passes it to
/// [`Engine::poll`](crate::Engine::poll) and drains all four lists
/// afterwards. Draining keeps the allocations, so a warmed-up outbox does
/// not allocate. Every buffer the host gave the engine comes back through
/// the first two lists, apart from the few the engine keeps in reserve.
///
/// ```
/// use badwire_core::{Engine, EngineConfig, Nanos, Outbox, Packet, PacketMeta};
///
/// let mut engine = Engine::new(EngineConfig::default(), 1);
/// let mut outbox = Outbox::new();
/// engine.ingest(Packet::from_bytes(&[0x45], PacketMeta::default()), Nanos::ZERO);
/// engine.poll(Nanos::ZERO, &mut outbox);
/// assert_eq!(outbox.packets()[0].packet().bytes(), [0x45]);
///
/// // The host sends the packets and keeps their buffers.
/// let sent: Vec<Packet> = outbox.drain_packets().map(|entry| entry.into_packet()).collect();
/// assert_eq!(sent.len(), 1);
/// assert!(outbox.is_empty());
/// ```
///
/// The four `drain_` methods return an iterator and do not say which
/// collection is behind it, so the outbox can change how it stores its
/// lists:
///
/// ```compile_fail
/// use badwire_core::{OutPacket, Outbox};
///
/// let mut outbox = Outbox::new();
/// let packets: std::vec::Drain<'_, OutPacket> = outbox.drain_packets();
/// ```
#[derive(Debug, Default)]
pub struct Outbox {
    packets: Vec<OutPacket>,
    spent: Vec<OutPacket>,
    events: Vec<Event>,
    requests: Vec<Request>,
}

impl Outbox {
    /// An empty outbox. Nothing is allocated until the engine fills it.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty outbox with room for `packets` packets to send, as many
    /// spent packets, and `events` events, so the first polls do not
    /// allocate.
    #[must_use]
    pub fn with_capacity(packets: usize, events: usize) -> Self {
        Self {
            packets: Vec::with_capacity(packets),
            spent: Vec::with_capacity(packets),
            events: Vec::with_capacity(events),
            requests: Vec::new(),
        }
    }

    /// Queues a packet for sending, after those already queued.
    pub(crate) fn push_packet(&mut self, mut packet: Packet) {
        // No buffer leaves the engine with the "pass only" mark, whoever
        // set it since ingest.
        let _ = packet.take_pass_only();
        self.packets.push(OutPacket { packet });
    }

    /// Hands back a packet the engine no longer needs.
    #[cfg_attr(not(test), expect(dead_code, reason = "used from M1 on, when the engine can drop"))]
    pub(crate) fn push_spent(&mut self, mut packet: Packet) {
        let _ = packet.take_pass_only();
        self.spent.push(OutPacket { packet });
    }

    /// Queues an event for the log.
    #[cfg_attr(not(test), expect(dead_code, reason = "used from M1 on, with the first event"))]
    pub(crate) fn push_event(&mut self, event: Event) {
        self.events.push(event);
    }

    /// Queues a request to the host.
    #[cfg_attr(not(test), expect(dead_code, reason = "used from M5 on, with process rules"))]
    pub(crate) fn push_request(&mut self, request: Request) {
        self.requests.push(request);
    }

    /// The packets to send, in sending order.
    #[must_use]
    pub fn packets(&self) -> &[OutPacket] {
        &self.packets
    }

    /// The spent packets: buffers for the host to reuse. The engine is
    /// done with them and nothing of them is to be sent.
    #[must_use]
    pub fn spent(&self) -> &[OutPacket] {
        &self.spent
    }

    /// The events to log, in the order they were raised.
    #[must_use]
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// The requests to the host, in the order they were raised.
    #[must_use]
    pub fn requests(&self) -> &[Request] {
        &self.requests
    }

    /// Removes the packets to send and yields them in sending order.
    ///
    /// As for every `drain_` method: the list is empty once the iterator
    /// is dropped, whether or not it was read to its end, and what was not
    /// taken is dropped with it. The list keeps its allocation.
    pub fn drain_packets(&mut self) -> impl Iterator<Item = OutPacket> {
        self.packets.drain(..)
    }

    /// Removes the spent packets and yields them, so the host can reuse
    /// their buffers.
    pub fn drain_spent(&mut self) -> impl Iterator<Item = OutPacket> {
        self.spent.drain(..)
    }

    /// Removes the queued events and yields them in order.
    pub fn drain_events(&mut self) -> impl Iterator<Item = Event> {
        self.events.drain(..)
    }

    /// Removes the queued requests and yields them in order.
    pub fn drain_requests(&mut self) -> impl Iterator<Item = Request> {
        self.requests.drain(..)
    }

    /// Whether all four lists are empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
            && self.spent.is_empty()
            && self.events.is_empty()
            && self.requests.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr};

    use super::{Outbox, Request};
    use crate::{Endpoint, Event, EventKind, Nanos, Packet, PacketMeta, ProcessKey};

    fn packet(byte: u8) -> Packet {
        Packet::from_bytes(&[byte], PacketMeta::default())
    }

    fn event(at: u64) -> Event {
        let process = ProcessKey { pid: 1, created: 1 };
        Event { at: Nanos::new(at), kind: EventKind::ProcessExit { process } }
    }

    fn request(port: u16) -> Request {
        Request::Owner {
            flow: Endpoint {
                protocol: 17,
                local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                local_port: port,
                remote: None,
            },
        }
    }

    #[test]
    fn a_new_outbox_is_empty() {
        assert!(Outbox::new().is_empty());
        assert!(Outbox::with_capacity(8, 2).is_empty());
    }

    #[test]
    fn each_list_keeps_its_order() {
        let mut outbox = Outbox::new();
        outbox.push_packet(packet(1));
        outbox.push_event(event(10));
        outbox.push_spent(packet(7));
        outbox.push_request(request(53));
        outbox.push_packet(packet(2));
        outbox.push_event(event(20));
        outbox.push_spent(packet(8));
        outbox.push_request(request(54));
        assert!(!outbox.is_empty());

        let to_send: Vec<&[u8]> = outbox.packets().iter().map(|e| e.packet().bytes()).collect();
        assert_eq!(to_send, [[1], [2]]);
        let spent: Vec<&[u8]> = outbox.spent().iter().map(|e| e.packet().bytes()).collect();
        assert_eq!(spent, [[7], [8]]);
        assert_eq!(outbox.events(), [event(10), event(20)]);
        assert_eq!(outbox.requests(), [request(53), request(54)]);
    }

    #[test]
    fn any_one_list_makes_the_outbox_non_empty() {
        let mut outbox = Outbox::new();
        outbox.push_spent(packet(1));
        assert!(!outbox.is_empty());
        assert_eq!(outbox.drain_spent().count(), 1);
        assert!(outbox.is_empty());

        outbox.push_request(request(1));
        assert!(!outbox.is_empty());
        assert_eq!(outbox.drain_requests().count(), 1);
        assert!(outbox.is_empty());
    }

    #[test]
    fn no_packet_leaves_the_engine_with_the_pass_only_mark() {
        // The engine reads the mark at ingest only. A module that sets it
        // on a packet it was lent, or on one it made, must not make the
        // host's next packet in that buffer bypass the rules.
        let mut outbox = Outbox::new();
        let mut sent = packet(1);
        sent.mark_pass_only();
        let mut dropped = packet(2);
        dropped.mark_pass_only();
        outbox.push_packet(sent);
        outbox.push_spent(dropped);

        let mut sent = outbox.drain_packets().next().unwrap().into_packet();
        let mut dropped = outbox.drain_spent().next().unwrap().into_packet();
        assert!(!sent.take_pass_only());
        assert!(!dropped.take_pass_only());
        assert_eq!((sent.bytes(), dropped.bytes()), (&[1_u8][..], &[2_u8][..]));
    }

    #[test]
    fn a_drain_that_is_dropped_early_still_empties_its_list() {
        let mut outbox = Outbox::new();
        for byte in 1..=3 {
            outbox.push_packet(packet(byte));
            outbox.push_spent(packet(byte));
            outbox.push_event(event(u64::from(byte)));
            outbox.push_request(request(u16::from(byte)));
        }

        assert_eq!(outbox.drain_packets().next().map(|e| e.into_packet()), Some(packet(1)));
        assert!(outbox.packets().is_empty(), "the packets not taken are dropped");
        drop(outbox.drain_spent());
        let _ = outbox.drain_events().next();
        let _ = outbox.drain_requests().nth(1);
        assert!(outbox.is_empty());
    }

    #[test]
    fn draining_empties_the_outbox_and_keeps_its_capacity() {
        let mut outbox = Outbox::with_capacity(4, 4);
        outbox.push_packet(packet(1));
        outbox.push_packet(packet(2));
        outbox.push_event(event(5));

        let drained: Vec<Packet> = outbox.drain_packets().map(|e| e.into_packet()).collect();
        assert_eq!(drained, [packet(1), packet(2)]);
        assert!(!outbox.is_empty(), "the event is still queued");

        assert_eq!(outbox.drain_events().collect::<Vec<_>>(), [event(5)]);
        assert!(outbox.is_empty());
        assert!(outbox.packets.capacity() >= 4);
        assert!(outbox.spent.capacity() >= 4);
        assert!(outbox.events.capacity() >= 4);
    }
}
