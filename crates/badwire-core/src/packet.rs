// SPDX-License-Identifier: MIT OR Apache-2.0
//! The packet the engine works on: a pooled buffer and its capture
//! metadata.

use alloc::boxed::Box;
use alloc::vec;
use core::fmt;

use badwire_packet::{Fragmentation, IpPacket, TransportKind};

use crate::{IpVersion, Nanos};

/// The length in bytes of the largest packet a capture backend delivers:
/// a 40-byte IPv6 header and the largest payload its 16-bit length field
/// can state. A buffer of this size holds any IP packet. It is the large
/// one of the two buffer sizes (specification, section 3, Buffer sizes).
// TODO(interface-questions Q5): the value is WinDivert's `WINDIVERT_MTU_MAX`
// as read on its master branch; M1 confirms it against the pinned release.
pub const MAX_PACKET_LEN: usize = 40 + 0xFFFF;

/// The capacity in bytes of a small buffer, the size nearly every packet
/// fits. A packet that does not fit one is received into a buffer of
/// [`MAX_PACKET_LEN`] bytes.
pub const SMALL_PACKET_LEN: usize = 2_048;

/// Which way a packet travels, seen from this machine.
///
/// `Outbound` is the specification's `up` and `Inbound` its `down`
/// (section 4, Direction). A loopback packet is captured once, as outbound;
/// what `up` means for a loopback flow is decided by the engine, not by
/// this field (section 5, Direction and loopback).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Direction {
    /// Leaving this machine: `up`.
    #[default]
    Outbound,
    /// Arriving at this machine: `down`.
    Inbound,
}

/// Which checksums of a packet are known to be correct.
///
/// With checksum offload a captured packet can carry any checksum value,
/// and the backend says so here (specification, section 3). A `false`
/// field means "not known to be correct", so the default claims nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Checksums {
    /// The IPv4 header checksum is correct. Meaningless for IPv6.
    pub ip: bool,
    /// The TCP checksum is correct.
    pub tcp: bool,
    /// The UDP checksum is correct.
    pub udp: bool,
}

/// What the capture backend knows about a packet besides its bytes.
///
/// The backend fills this in at capture and reads it back at reinjection.
/// The engine keeps it with the packet, so direction, interface and the
/// loopback flag are never rebuilt (specification, section 3, Capture and
/// reinjection rules). A module that forges a packet copies the metadata of
/// the packet that triggered it and changes only what differs, usually the
/// direction.
///
/// No field has a WinDivert type, so another capture backend can fill it in
/// without a change to this struct.
///
/// The default value describes no real packet. It is what a spare, empty
/// [`Packet`] carries until a backend fills it.
///
/// A WinDivert backend rebuilds its address from these fields on send. Its
/// impostor flag, which protects against reinjection loops, has no field
/// here: that backend carries it in the token and restores it
/// (specification, section 3, Capture and reinjection rules).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PacketMeta {
    /// When the driver captured the packet, on the engine clock. This is
    /// the packet's arrival time: delay is measured from here, not from
    /// when user mode first saw the packet (specification, section 3).
    pub captured_at: Nanos,
    /// Which way the packet travels.
    pub direction: Direction,
    /// The packet is on the loopback path: both ends are on this machine.
    pub loopback: bool,
    /// The packet is routed through this machine for another device
    /// (gateway mode, specification section 5), not sent or received by it.
    pub forwarded: bool,
    /// Index of the network interface the packet arrived on or leaves by.
    pub interface: u32,
    /// Index of the sub-interface, where the operating system has one.
    pub sub_interface: u32,
    /// Which checksums are known to be correct.
    pub checksums: Checksums,
    /// A value owned by the backend. The engine never reads it; it copies
    /// it with the rest of the metadata, also onto duplicated and forged
    /// packets. A backend that needs more than the fields above to reinject
    /// a packet keeps it here: a few flags of its own, or the key to a
    /// table it keeps (a frame-level backend needs the adapter and the
    /// link addresses, for example).
    ///
    /// The token must not name something that exists once per packet. The
    /// engine drops packets, duplicates them and forges new ones, and the
    /// backend is told of none of it, so it could never free such a thing
    /// at the right time.
    pub backend_token: u64,
}

/// A packet could not take the bytes or length asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PacketError {
    /// The length asked for exceeds the buffer's capacity.
    TooLarge {
        /// The length asked for, in bytes.
        len: usize,
        /// The buffer's capacity, in bytes.
        capacity: usize,
    },
}

impl fmt::Display for PacketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { len, capacity } => {
                write!(f, "{len} bytes do not fit a packet buffer of {capacity} bytes")
            }
        }
    }
}

impl core::error::Error for PacketError {}

/// What parsing a packet found: the layout the engine stores with the
/// packet, so that a packet is parsed once (specification, section 2,
/// Packet path, step 2).
///
/// The layout describes the packet as it was captured. The engine matches
/// rules against it before any module runs. A module that changes the
/// packet in place keeps the length, so both offsets stay inside the
/// packet, but the other fields may no longer describe the bytes: whatever
/// reads the layout after a module has run checks what it reads.
// TODO(interface-questions Q39): this is the engine's own, private summary,
// taken from the public getters of `badwire_packet::IpPacket`. Decision Q6
// asks `badwire-packet` to make its layout public, with a way to build a
// view from it without parsing again. The first module that needs a view of
// the packet (M2) needs that; until then nothing outside this crate reads
// the layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Layout {
    /// The IP version.
    pub(crate) version: IpVersion,
    /// The upper-layer protocol: the IPv4 protocol field, or the last next
    /// header value of the IPv6 extension header chain.
    pub(crate) protocol: u8,
    /// Which transport header was parsed. Ports are at the transport
    /// offset for TCP and UDP, and nowhere otherwise.
    pub(crate) transport: TransportKind,
    /// Whether the packet is an IP fragment.
    pub(crate) fragmentation: Fragmentation,
    /// Where the transport header starts, in bytes from the IP header.
    pub(crate) transport_offset: u32,
    /// Where the transport payload starts.
    pub(crate) payload_offset: u32,
}

impl Layout {
    /// Parses `bytes` as one IP packet. `None` if they are not one.
    fn parse(bytes: &[u8]) -> Option<Self> {
        let view = IpPacket::parse(bytes).ok()?;
        Some(Self {
            version: view.version(),
            protocol: view.protocol(),
            transport: view.transport(),
            fragmentation: view.fragmentation(),
            // A packet is at most `MAX_PACKET_LEN` bytes long, so its
            // offsets fit. One that claims otherwise is not parsed.
            transport_offset: u32::try_from(view.transport_offset()).ok()?,
            payload_offset: u32::try_from(view.payload_offset()).ok()?,
        })
    }
}

/// One IP packet: its bytes in a pooled buffer, and its capture metadata.
///
/// A `Packet` owns a buffer of fixed capacity, allocated once. The packet's
/// bytes are the first [`len`](Packet::len) bytes of it. Modules change the
/// bytes in place, and nothing on the packet path allocates: a packet whose
/// work is done is handed back to the host, which uses it for a later
/// capture. "Pooled" means exactly that reuse. The host owns the spare
/// packets; this crate has no pool object, and dropping a `Packet` only
/// frees its buffer (specification, section 2, Buffer flow).
///
/// The type is deliberately not `Clone`, because a clone would allocate. A
/// duplicate is made by copying the bytes and metadata into a spare.
///
/// The bytes are one IP packet starting at the IP header, as the driver
/// delivers it. The engine parses them once, with `badwire-packet`, when it
/// takes the packet, and keeps what it found with the packet. A packet
/// that does not parse passes unmodified.
///
/// Besides bytes and metadata a packet carries four things the engine
/// keeps track of. [`Engine::ingest`](crate::Engine::ingest) sets the
/// first three, so what a reused buffer carried before does not matter,
/// and takes the fourth off:
///
/// - a [sequence number](Packet::seq), stamped at ingest;
/// - the ["modified" mark](Packet::is_modified), set by every call that
///   can change the bytes, which tells the engine to recompute checksums
///   before the packet is sent;
/// - the ["forged" mark](Packet::is_forged), which a module sets on a
///   packet it made up, such as a reset or a DNS reply;
/// - the ["pass only" mark](Packet::mark_pass_only), which the host sets
///   before ingest on a packet it received into its last spare buffer.
///
/// ```
/// use badwire_core::{Direction, Packet, PacketMeta};
///
/// # fn main() -> Result<(), badwire_core::PacketError> {
/// // At start-up the host allocates its spare packets.
/// let mut packet = Packet::with_capacity(badwire_core::SMALL_PACKET_LEN);
///
/// // A backend fills one at capture.
/// packet.set_bytes(&[0x45, 0x00, 0x00, 0x14])?;
/// packet.meta_mut().direction = Direction::Inbound;
/// assert_eq!(packet.len(), 4);
///
/// // A module changes it in place, which marks it as modified.
/// packet.bytes_mut()[1] = 0x08;
/// assert_eq!(packet.bytes(), [0x45, 0x08, 0x00, 0x14]);
/// assert!(packet.is_modified());
///
/// // After reinjection the host reuses the buffer for another capture.
/// packet.set_bytes(&[0x60])?;
/// *packet.meta_mut() = PacketMeta::default();
/// assert_eq!(packet.capacity(), 2_048);
/// # Ok(())
/// # }
/// ```
pub struct Packet {
    /// The pooled buffer. Its length is the capacity.
    buf: Box<[u8]>,
    /// How many bytes of `buf` are the packet. Never exceeds `buf.len()`.
    len: usize,
    meta: PacketMeta,
    /// The engine's sequence number, stamped at ingest.
    seq: u64,
    /// The bytes may differ from what was captured.
    modified: bool,
    /// A module made this packet up.
    forged: bool,
    /// The host received this packet into its last spare buffer.
    pass_only: bool,
    /// What parsing found, once the engine has classified the packet.
    /// `None` before that, and for a packet that does not parse.
    layout: Option<Layout>,
}

impl Packet {
    /// An empty packet over a new buffer of `capacity` bytes.
    ///
    /// This allocates. Call it when the pool is created or grown, never per
    /// packet. The two sizes in use are [`SMALL_PACKET_LEN`] and
    /// [`MAX_PACKET_LEN`].
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: vec![0; capacity].into_boxed_slice(),
            len: 0,
            meta: PacketMeta::default(),
            seq: 0,
            modified: false,
            forged: false,
            pass_only: false,
            layout: None,
        }
    }

    /// A packet holding a copy of `bytes`, in a new buffer of exactly that
    /// size.
    ///
    /// This allocates. It is for tests, simulated backends and set-up code,
    /// not for the packet path.
    #[must_use]
    pub fn from_bytes(bytes: &[u8], meta: PacketMeta) -> Self {
        Self {
            buf: bytes.into(),
            len: bytes.len(),
            meta,
            seq: 0,
            modified: false,
            forged: false,
            pass_only: false,
            layout: None,
        }
    }

    /// The size of the buffer: the longest packet this value can hold.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// The length of the packet in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the packet holds no bytes, as a spare does.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The packet's bytes, starting at the IP header.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }

    /// The packet's bytes, for changing in place. The packet counts as
    /// [modified](Packet::is_modified) from this call on, whether or not a
    /// byte is then changed.
    #[must_use]
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        self.modified = true;
        self.buf.get_mut(..self.len).unwrap_or_default()
    }

    /// Replaces the packet's bytes with a copy of `bytes`. The metadata is
    /// left as it is, and the packet counts as
    /// [modified](Packet::is_modified).
    ///
    /// A backend fills a spare with this call at capture. The mark it
    /// leaves does no harm there:
    /// [`Engine::ingest`](crate::Engine::ingest) clears it.
    ///
    /// # Errors
    ///
    /// [`PacketError::TooLarge`] if `bytes` is longer than the capacity. The
    /// packet is then unchanged.
    pub fn set_bytes(&mut self, bytes: &[u8]) -> Result<(), PacketError> {
        let capacity = self.buf.len();
        let Some(target) = self.buf.get_mut(..bytes.len()) else {
            return Err(PacketError::TooLarge { len: bytes.len(), capacity });
        };
        target.copy_from_slice(bytes);
        self.len = bytes.len();
        self.modified = true;
        // What was parsed describes the bytes that were here before.
        self.layout = None;
        Ok(())
    }

    /// Sets the packet's length, to cut a packet short or to make room for
    /// a longer one. Bytes gained by growing read as zero, never as what an
    /// earlier packet left in the buffer. The packet counts as
    /// [modified](Packet::is_modified).
    ///
    /// # Errors
    ///
    /// [`PacketError::TooLarge`] if `len` exceeds the capacity. The packet
    /// is then unchanged.
    pub fn set_len(&mut self, len: usize) -> Result<(), PacketError> {
        let capacity = self.buf.len();
        if len > capacity {
            return Err(PacketError::TooLarge { len, capacity });
        }
        if let Some(gained) = self.buf.get_mut(self.len..len) {
            gained.fill(0);
        }
        self.len = len;
        self.modified = true;
        // The offsets that were parsed may lie past the new end.
        self.layout = None;
        Ok(())
    }

    /// The capture metadata.
    #[must_use]
    pub fn meta(&self) -> &PacketMeta {
        &self.meta
    }

    /// The capture metadata, for a backend to fill in or a module to adjust
    /// on a packet it forged.
    #[must_use]
    pub fn meta_mut(&mut self) -> &mut PacketMeta {
        &mut self.meta
    }

    /// The sequence number the engine stamped on the packet at ingest:
    /// packets ingested later have larger numbers. It tells apart packets
    /// with equal capture times wherever the engine orders packets, and a
    /// capture uses it to match a packet with its record (specification,
    /// sections 2 and 8). Zero until the packet is ingested.
    // TODO(interface-questions Q28): how the engine numbers the duplicates
    // and forged packets a module hands it arrives with the first module
    // that emits one (M2).
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Whether the bytes may differ from what was captured. The engine
    /// recomputes the checksums of a modified packet before it is sent
    /// (specification, section 3). [`bytes_mut`](Packet::bytes_mut),
    /// [`set_bytes`](Packet::set_bytes) and [`set_len`](Packet::set_len)
    /// set the mark.
    #[must_use]
    pub fn is_modified(&self) -> bool {
        self.modified
    }

    /// Removes the "modified" mark, so the packet is sent with the
    /// checksums it now carries. `corrupt` with `checksum: keep` calls this
    /// after it has damaged the packet.
    pub fn clear_modified(&mut self) {
        self.modified = false;
    }

    /// Whether a module made this packet up, as it does a reset, an ICMP
    /// error or a DNS reply. A forged packet goes straight to the wire and
    /// not through the rest of the chain, and it is counted and captured
    /// as forged (specification, sections 2 and 8).
    #[must_use]
    pub fn is_forged(&self) -> bool {
        self.forged
    }

    /// Marks the packet as forged. A module calls this on every packet it
    /// makes up and hands over in [`Verdict::Emit`](crate::Verdict::Emit);
    /// a duplicate is not forged. The packets of
    /// [`Verdict::Replace`](crate::Verdict::Replace) are forged by
    /// definition, marked or not.
    // TODO(interface-questions Q4): when the engine lends a module a spare
    // from its reserve (M2), it calls `Packet::recycle` first. A reused
    // buffer may still carry "forged" or "modified" from the packet it
    // last held.
    pub fn mark_forged(&mut self) {
        self.forged = true;
    }

    /// Marks the packet "pass only": the engine never holds, queues,
    /// drops or changes it, and passes it at once (specification,
    /// sections 3 and 10).
    ///
    /// The capture thread calls this on a packet it received into the
    /// spare buffer it keeps in reserve, because its pool had no other.
    /// The buffer then comes back with the next poll, so a shortage of
    /// buffers lets traffic through unimpaired and never blocks it. The
    /// host may set the mark before or after it fills the buffer: on the
    /// way in, nothing but [`Engine::ingest`](crate::Engine::ingest)
    /// removes it. Ingest takes the mark off and counts the packet as
    /// `buffer_bypass`.
    ///
    /// Only the host's mark has an effect. The engine reads the mark at
    /// ingest and nowhere else, and it hands no packet back with the mark
    /// on, so a module that sets it changes nothing, and a buffer never
    /// carries the mark from the engine into its next use.
    pub fn mark_pass_only(&mut self) {
        self.pass_only = true;
    }

    /// Whether the host marked the packet "pass only". The mark is removed.
    pub(crate) fn take_pass_only(&mut self) -> bool {
        core::mem::take(&mut self.pass_only)
    }

    /// Parses the packet and stores its layout. Returns whether the bytes
    /// are an IP packet; if they are not, the packet has no layout.
    pub(crate) fn classify(&mut self) -> bool {
        self.layout = Layout::parse(self.bytes());
        self.layout.is_some()
    }

    /// What parsing found, if the engine has classified the packet and it
    /// parsed.
    pub(crate) fn layout(&self) -> Option<&Layout> {
        self.layout.as_ref()
    }

    /// Makes a spent buffer a clean spare for the engine's reserve: no
    /// sequence number, no mark and no layout, so nothing of the packet it
    /// last held carries over. The bytes and metadata stay until the
    /// module that borrows it writes its own.
    #[cfg_attr(not(test), expect(dead_code, reason = "used by the engine's reserve, from M2 on"))]
    pub(crate) fn recycle(&mut self) {
        self.seq = 0;
        self.modified = false;
        self.forged = false;
        self.pass_only = false;
        self.layout = None;
    }

    /// Makes the packet a newly captured one for the engine: stamps the
    /// sequence number, removes the "modified" and "forged" marks and
    /// forgets a layout the buffer carried from an earlier packet. The
    /// "pass only" mark stays: the host set it for this packet.
    pub(crate) fn stamp(&mut self, seq: u64) {
        self.seq = seq;
        self.modified = false;
        self.forged = false;
        self.layout = None;
    }
}

/// Shows the packet's length, capacity, metadata, sequence number and
/// marks, and none of its bytes or of what was parsed from them.
///
/// The buffer is left out on purpose. Beyond the packet's length it holds
/// what earlier packets left there, and a packet's payload does not belong
/// in a log (specification, section 10, Privacy).
impl fmt::Debug for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Packet")
            .field("len", &self.len)
            .field("capacity", &self.buf.len())
            .field("meta", &self.meta)
            .field("seq", &self.seq)
            .field("modified", &self.modified)
            .field("forged", &self.forged)
            .field("pass_only", &self.pass_only)
            .finish()
    }
}

/// Two packets are equal when their bytes and metadata are. The capacity
/// of their buffers, the sequence number and the marks do not count.
impl PartialEq for Packet {
    fn eq(&self, other: &Self) -> bool {
        self.bytes() == other.bytes() && self.meta == other.meta
    }
}

impl Eq for Packet {}

#[cfg(test)]
mod tests {
    use badwire_packet::{Fragmentation, TransportKind};

    use super::{Checksums, Direction, Layout, Packet, PacketError, PacketMeta};
    use crate::{IpVersion, Nanos};

    /// An IPv4 UDP datagram from 10.0.0.1:5000 to 10.0.0.2:53 with an
    /// 8-byte payload.
    const UDP_V4: [u8; 36] = [
        0x45, 0x00, 0x00, 0x24, 0x00, 0x01, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, //
        10, 0, 0, 1, 10, 0, 0, 2, //
        0x13, 0x88, 0x00, 0x35, 0x00, 0x10, 0x00, 0x00, //
        b'p', b'a', b'y', b'l', b'o', b'a', b'd', b'!',
    ];

    /// An IPv6 TCP segment with one hop-by-hop extension header and no
    /// payload.
    fn tcp_v6() -> Vec<u8> {
        let mut bytes = vec![0x60, 0, 0, 0, 0, 28, 0, 64];
        bytes.extend([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        bytes.extend([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        // Hop-by-hop options: next header TCP, 8 bytes, one PadN option.
        bytes.extend([6, 0, 1, 4, 0, 0, 0, 0]);
        // TCP: ports 50000 and 443, data offset 5, SYN.
        bytes.extend([0xC3, 0x50, 0x01, 0xBB, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xFF, 0xFF]);
        bytes.extend([0, 0, 0, 0]);
        bytes
    }

    fn meta() -> PacketMeta {
        PacketMeta {
            captured_at: Nanos::new(77),
            direction: Direction::Inbound,
            loopback: true,
            forwarded: false,
            interface: 4,
            sub_interface: 1,
            checksums: Checksums { ip: true, tcp: false, udp: true },
            backend_token: 99,
        }
    }

    #[test]
    fn a_new_packet_is_empty_with_default_metadata() {
        let packet = Packet::with_capacity(64);
        assert_eq!(packet.capacity(), 64);
        assert_eq!(packet.len(), 0);
        assert!(packet.is_empty());
        assert!(packet.bytes().is_empty());
        assert_eq!(*packet.meta(), PacketMeta::default());
    }

    #[test]
    fn a_packet_with_no_capacity_takes_no_bytes() {
        let mut packet = Packet::with_capacity(0);
        assert_eq!(packet.capacity(), 0);
        assert!(packet.is_empty());
        assert_eq!(packet.set_bytes(&[]), Ok(()));
        assert_eq!(packet.set_bytes(&[1]), Err(PacketError::TooLarge { len: 1, capacity: 0 }));
    }

    #[test]
    fn a_packet_value_stays_small() {
        // The engine moves packets by value between its queues and the
        // outbox, so what a packet carries beside its buffer is kept to a
        // few words.
        assert!(size_of::<Packet>() <= 12 * size_of::<u64>(), "{}", size_of::<Packet>());
    }

    #[test]
    fn the_two_buffer_sizes_are_the_specified_ones() {
        assert_eq!(super::MAX_PACKET_LEN, 65_575);
        assert_eq!(super::SMALL_PACKET_LEN, 2_048);
    }

    #[test]
    fn a_new_packet_is_unmarked_and_unnumbered() {
        for packet in [Packet::with_capacity(8), Packet::from_bytes(&[1, 2], meta())] {
            assert_eq!(packet.seq(), 0);
            assert!(!packet.is_modified());
            assert!(!packet.is_forged());
        }
    }

    #[test]
    fn every_call_that_can_change_the_bytes_marks_the_packet_modified() {
        let mut packet = Packet::from_bytes(&[1, 2, 3], meta());
        let _ = packet.bytes_mut();
        assert!(packet.is_modified(), "bytes_mut");

        packet.clear_modified();
        assert!(!packet.is_modified());
        packet.set_len(2).unwrap();
        assert!(packet.is_modified(), "set_len");

        packet.clear_modified();
        packet.set_bytes(&[9]).unwrap();
        assert!(packet.is_modified(), "set_bytes");
    }

    #[test]
    fn a_refused_change_leaves_the_mark_as_it_was() {
        let mut packet = Packet::from_bytes(&[1, 2, 3], meta());
        assert!(packet.set_bytes(&[0; 4]).is_err());
        assert!(packet.set_len(4).is_err());
        assert!(!packet.is_modified());
    }

    #[test]
    fn reading_does_not_mark_the_packet() {
        let mut packet = Packet::from_bytes(&[1, 2, 3], meta());
        let _ = (packet.bytes(), packet.len(), packet.meta(), packet.capacity());
        packet.meta_mut().interface = 9;
        assert!(!packet.is_modified(), "metadata is not part of the bytes");
    }

    #[test]
    fn the_forged_mark_is_set_by_the_module_and_stays() {
        let mut packet = Packet::from_bytes(&[1], meta());
        packet.mark_forged();
        assert!(packet.is_forged());
        packet.set_bytes(&[2]).unwrap();
        assert!(packet.is_forged());
    }

    #[test]
    fn classifying_stores_the_layout_of_an_ipv4_packet() {
        let mut packet = Packet::from_bytes(&UDP_V4, meta());
        assert_eq!(packet.layout(), None, "nothing is parsed until the engine classifies");

        assert!(packet.classify());
        let expected = Layout {
            version: IpVersion::V4,
            protocol: 17,
            transport: TransportKind::Udp,
            fragmentation: Fragmentation::None,
            transport_offset: 20,
            payload_offset: 28,
        };
        assert_eq!(packet.layout(), Some(&expected));
        assert!(!packet.is_modified(), "parsing reads the bytes and changes none");
        assert_eq!(packet.bytes(), UDP_V4);
    }

    #[test]
    fn classifying_follows_ipv6_extension_headers() {
        let mut packet = Packet::from_bytes(&tcp_v6(), meta());
        assert!(packet.classify());
        let expected = Layout {
            version: IpVersion::V6,
            protocol: 6,
            transport: TransportKind::Tcp,
            fragmentation: Fragmentation::None,
            transport_offset: 48,
            payload_offset: 68,
        };
        assert_eq!(packet.layout(), Some(&expected));
    }

    #[test]
    fn a_packet_that_does_not_parse_has_no_layout() {
        let truncated = &UDP_V4[..UDP_V4.len() - 1];
        let no_version = [0x05, 0x00, 0x00, 0x14];
        let hostile: [&[u8]; 6] = [&[], &[0x45], &[0xFF; 64], &no_version, truncated, &[0x60; 39]];
        for bytes in hostile {
            let mut packet = Packet::from_bytes(bytes, meta());
            assert!(!packet.classify(), "{bytes:?}");
            assert_eq!(packet.layout(), None);
            assert_eq!(packet.bytes(), bytes, "a packet that does not parse is left as it is");
        }
    }

    #[test]
    fn classifying_again_replaces_the_layout() {
        let mut packet = Packet::with_capacity(128);
        packet.set_bytes(&UDP_V4).unwrap();
        assert!(packet.classify());

        // The buffer is reused for a packet that does not parse.
        packet.set_bytes(&[0xFF; 20]).unwrap();
        assert!(!packet.classify());
        assert_eq!(packet.layout(), None);

        packet.set_bytes(&tcp_v6()).unwrap();
        assert!(packet.classify());
        assert_eq!(packet.layout().map(|layout| layout.version), Some(IpVersion::V6));
    }

    #[test]
    fn a_change_of_length_or_of_all_bytes_forgets_the_layout() {
        // Offsets found in one packet must never be used on another, or on
        // a shorter one.
        let mut packet = Packet::with_capacity(128);
        packet.set_bytes(&UDP_V4).unwrap();
        assert!(packet.classify());
        packet.set_len(UDP_V4.len() - 4).unwrap();
        assert_eq!(packet.layout(), None, "set_len");

        packet.set_bytes(&UDP_V4).unwrap();
        assert!(packet.classify());
        packet.set_bytes(&UDP_V4).unwrap();
        assert_eq!(packet.layout(), None, "set_bytes");

        assert!(packet.classify());
        packet.stamp(1);
        assert_eq!(packet.layout(), None, "a newly ingested packet is classified again");

        // A refused change leaves the packet, and so its layout, alone.
        assert!(packet.classify());
        assert!(packet.set_len(129).is_err());
        assert!(packet.set_bytes(&[0; 129]).is_err());
        assert!(packet.layout().is_some());

        // A change in place keeps the length, so the offsets stay inside
        // the packet.
        let _ = packet.bytes_mut();
        assert!(packet.layout().is_some());
    }

    #[test]
    fn the_pass_only_mark_is_set_by_the_host_and_taken_once() {
        let mut packet = Packet::from_bytes(&[1, 2], meta());
        assert!(!packet.take_pass_only(), "a new packet is not marked");

        packet.mark_pass_only();
        packet.mark_pass_only();
        assert!(packet.take_pass_only());
        assert!(!packet.take_pass_only(), "taking the mark removes it");
        assert_eq!(packet.bytes(), [1, 2]);
        assert!(!packet.is_modified());
    }

    #[test]
    fn the_pass_only_mark_survives_whatever_the_host_does_before_ingest() {
        // The capture thread may mark the spare before or after it fills
        // it. Either way the engine must see the mark.
        let mut packet = Packet::with_capacity(64);
        packet.mark_pass_only();
        packet.set_bytes(&UDP_V4).unwrap();
        *packet.meta_mut() = meta();
        packet.set_len(20).unwrap();
        let _ = packet.bytes_mut();
        packet.stamp(9);
        assert!(packet.take_pass_only());
    }

    #[test]
    fn recycling_leaves_no_number_mark_or_layout() {
        let mut packet = Packet::from_bytes(&UDP_V4, meta());
        assert!(packet.classify());
        packet.stamp(12);
        assert!(packet.classify());
        let _ = packet.bytes_mut();
        packet.mark_forged();
        packet.mark_pass_only();

        packet.recycle();
        assert_eq!(packet.seq(), 0);
        assert!(!packet.is_modified() && !packet.is_forged());
        assert!(!packet.take_pass_only());
        assert_eq!(packet.layout(), None, "a stale layout must never describe new bytes");
    }

    #[test]
    fn stamping_numbers_the_packet_and_removes_both_marks() {
        let mut packet = Packet::from_bytes(&[1, 2], meta());
        let _ = packet.bytes_mut();
        packet.mark_forged();

        packet.stamp(41);
        assert_eq!(packet.seq(), 41);
        assert!(!packet.is_modified());
        assert!(!packet.is_forged());
        assert_eq!(packet.bytes(), [1, 2]);
        assert_eq!(*packet.meta(), meta());
    }

    #[test]
    fn set_bytes_copies_and_keeps_metadata() {
        let mut packet = Packet::with_capacity(8);
        *packet.meta_mut() = meta();
        packet.set_bytes(&[1, 2, 3]).unwrap();
        assert_eq!(packet.bytes(), [1, 2, 3]);
        assert_eq!(packet.len(), 3);
        assert_eq!(*packet.meta(), meta());

        packet.set_bytes(&[9; 8]).unwrap();
        assert_eq!(packet.bytes(), [9; 8]);
    }

    #[test]
    fn set_bytes_rejects_what_does_not_fit_and_changes_nothing() {
        let mut packet = Packet::with_capacity(4);
        packet.set_bytes(&[1, 2]).unwrap();
        assert_eq!(packet.set_bytes(&[7; 5]), Err(PacketError::TooLarge { len: 5, capacity: 4 }));
        assert_eq!(packet.bytes(), [1, 2]);
    }

    #[test]
    fn bytes_mut_changes_the_packet_in_place() {
        let mut packet = Packet::from_bytes(&[1, 2, 3], meta());
        packet.bytes_mut()[1] = 0xFF;
        assert_eq!(packet.bytes(), [1, 0xFF, 3]);
        assert_eq!(packet.bytes_mut().len(), 3);
    }

    #[test]
    fn set_len_truncates_and_grows_with_zeroes() {
        let mut packet = Packet::with_capacity(6);
        packet.set_bytes(&[1, 2, 3, 4, 5, 6]).unwrap();
        packet.set_len(2).unwrap();
        assert_eq!(packet.bytes(), [1, 2]);

        // The bytes of the longer, earlier packet must not come back.
        packet.set_len(5).unwrap();
        assert_eq!(packet.bytes(), [1, 2, 0, 0, 0]);

        assert_eq!(packet.set_len(7), Err(PacketError::TooLarge { len: 7, capacity: 6 }));
        assert_eq!(packet.len(), 5);
    }

    #[test]
    fn equality_ignores_capacity_number_and_marks() {
        let exact = Packet::from_bytes(&[1, 2], meta());
        let mut roomy = Packet::with_capacity(100);
        roomy.set_bytes(exact.bytes()).unwrap();
        *roomy.meta_mut() = *exact.meta();
        roomy.mark_forged();
        roomy.mark_pass_only();
        roomy.seq = 7;
        assert!(roomy.is_modified());
        assert_eq!(exact, roomy);

        roomy.meta_mut().direction = Direction::Outbound;
        assert_ne!(exact, roomy);
    }

    #[test]
    fn set_len_to_the_same_length_changes_nothing() {
        let mut packet = Packet::from_bytes(&[1, 2, 3], meta());
        packet.set_len(3).unwrap();
        assert_eq!(packet.bytes(), [1, 2, 3]);

        let mut empty = Packet::with_capacity(0);
        assert_eq!(empty.set_len(0), Ok(()));
        assert_eq!(empty.set_len(1), Err(PacketError::TooLarge { len: 1, capacity: 0 }));
    }

    #[test]
    fn debug_output_shows_no_bytes() {
        // A spare that held a longer packet before: neither the current
        // bytes nor the stale ones may reach a log.
        let mut packet = Packet::with_capacity(8);
        packet.set_bytes(&[0xAA; 8]).unwrap();
        packet.set_bytes(&[0xBB]).unwrap();
        let text = format!("{packet:?}");
        assert!(text.starts_with("Packet { len: 1, capacity: 8, meta: PacketMeta {"), "{text}");
        assert!(
            text.ends_with("seq: 0, modified: true, forged: false, pass_only: false }"),
            "{text}"
        );
        assert!(!text.contains("170") && !text.contains("187"), "{text}");
    }

    #[test]
    fn the_error_says_what_did_not_fit() {
        let error = PacketError::TooLarge { len: 9, capacity: 4 };
        assert_eq!(error.to_string(), "9 bytes do not fit a packet buffer of 4 bytes");
    }
}
