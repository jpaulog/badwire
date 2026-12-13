// SPDX-License-Identifier: MIT OR Apache-2.0
//! The packet the engine works on: a pooled buffer and its capture
//! metadata.

use alloc::boxed::Box;
use alloc::vec;
use core::fmt;

use crate::Nanos;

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

impl Direction {
    /// The opposite direction, for a forged reply to the packet's sender.
    #[must_use]
    pub const fn reversed(self) -> Self {
        match self {
            Self::Outbound => Self::Inbound,
            Self::Inbound => Self::Outbound,
        }
    }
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
// TODO(interface-questions Q8): the field list, and the opaque
// `backend_token`, are a proposal. WinDivert's sniffed and impostor flags
// are left out.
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

/// One IP packet: its bytes in a pooled buffer, and its capture metadata.
///
/// A `Packet` owns a buffer of fixed capacity, allocated once. The packet's
/// bytes are the first [`len`](Packet::len) bytes of it. Modules change the
/// bytes in place, and nothing on the packet path allocates: a packet whose
/// work is done is handed back to the host, which [`clear`](Packet::clear)s
/// it and uses it for a later capture. "Pooled" means exactly that reuse;
/// who keeps the spare packets is the host's business.
///
/// The type is deliberately not `Clone`, because a clone would allocate. A
/// duplicate is made with [`copy_from`](Packet::copy_from) into a spare.
///
/// The bytes are one IP packet starting at the IP header, as the driver
/// delivers it. Parsing is `badwire-packet`'s job.
///
/// ```
/// use badwire_core::{Direction, Packet, PacketMeta};
///
/// # fn main() -> Result<(), badwire_core::PacketError> {
/// // At start-up the host allocates its spare packets.
/// let mut packet = Packet::with_capacity(1600);
///
/// // A backend fills one at capture.
/// packet.set_bytes(&[0x45, 0x00, 0x00, 0x14])?;
/// packet.meta_mut().direction = Direction::Inbound;
/// assert_eq!(packet.len(), 4);
///
/// // A module changes it in place.
/// packet.bytes_mut()[1] = 0x08;
/// assert_eq!(packet.bytes(), [0x45, 0x08, 0x00, 0x14]);
///
/// // After reinjection the host reuses the buffer.
/// packet.clear();
/// assert!(packet.is_empty());
/// assert_eq!(*packet.meta(), PacketMeta::default());
/// assert_eq!(packet.capacity(), 1600);
/// # Ok(())
/// # }
/// ```
// TODO(interface-questions Q4): who owns the pool, how a dropped packet's
// buffer returns to it and where a module gets a buffer for a forged packet
// are open.
// TODO(interface-questions Q5): one fixed capacity for every buffer may not
// fit the held-packet memory cap.
// TODO(interface-questions Q6): "each packet is parsed once" needs a place
// to keep the parsed layout; this draft keeps none.
// TODO(interface-questions Q7): nothing records that a module changed the
// bytes, which reinjection needs to know to recompute checksums.
#[derive(Default)]
pub struct Packet {
    /// The pooled buffer. Its length is the capacity.
    buf: Box<[u8]>,
    /// How many bytes of `buf` are the packet. Never exceeds `buf.len()`.
    len: usize,
    meta: PacketMeta,
}

impl Packet {
    /// An empty packet over a new buffer of `capacity` bytes.
    ///
    /// This allocates. Call it when the pool is created or grown, never per
    /// packet. `Packet::default()` is the empty packet with no buffer, and
    /// does not allocate.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self { buf: vec![0; capacity].into_boxed_slice(), len: 0, meta: PacketMeta::default() }
    }

    /// A packet holding a copy of `bytes`, in a new buffer of exactly that
    /// size.
    ///
    /// This allocates. It is for tests, simulated backends and set-up code,
    /// not for the packet path.
    #[must_use]
    pub fn from_bytes(bytes: &[u8], meta: PacketMeta) -> Self {
        Self { buf: bytes.into(), len: bytes.len(), meta }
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

    /// The packet's bytes, for changing in place.
    #[must_use]
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        self.buf.get_mut(..self.len).unwrap_or_default()
    }

    /// Replaces the packet's bytes with a copy of `bytes`. The metadata is
    /// left as it is.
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
        Ok(())
    }

    /// Sets the packet's length, to cut a packet short or to make room for
    /// a longer one. Bytes gained by growing read as zero, never as what an
    /// earlier packet left in the buffer.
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

    /// Makes this packet a copy of `source`: the same bytes and metadata,
    /// in this packet's own buffer. This is how a duplicate is made.
    ///
    /// # Errors
    ///
    /// [`PacketError::TooLarge`] if `source` is longer than this packet's
    /// capacity. The packet is then unchanged.
    pub fn copy_from(&mut self, source: &Self) -> Result<(), PacketError> {
        self.set_bytes(source.bytes())?;
        self.meta = source.meta;
        Ok(())
    }

    /// Empties the packet and resets its metadata, keeping the buffer, so
    /// the value can serve as a spare again.
    pub fn clear(&mut self) {
        self.len = 0;
        self.meta = PacketMeta::default();
    }

    /// Takes the packet out of `self`, leaving the empty packet with no
    /// buffer behind. Nothing is allocated.
    ///
    /// A module handed `&mut Packet` uses this to keep the packet when it
    /// returns [`Verdict::Queued`](crate::Verdict::Queued).
    // TODO(interface-questions Q10): the spec does not say how a module
    // that only borrows the packet comes to own it.
    #[must_use]
    pub fn take(&mut self) -> Self {
        core::mem::take(self)
    }
}

/// Shows the packet's length, capacity and metadata, and none of its bytes.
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
            .finish()
    }
}

/// Two packets are equal when their bytes and metadata are. The capacity
/// of their buffers does not count.
impl PartialEq for Packet {
    fn eq(&self, other: &Self) -> bool {
        self.bytes() == other.bytes() && self.meta == other.meta
    }
}

impl Eq for Packet {}

#[cfg(test)]
mod tests {
    use super::{Checksums, Direction, Packet, PacketError, PacketMeta};
    use crate::Nanos;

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
    fn the_default_packet_has_no_buffer() {
        let mut packet = Packet::default();
        assert_eq!(packet.capacity(), 0);
        assert!(packet.is_empty());
        assert_eq!(packet.set_bytes(&[]), Ok(()));
        assert_eq!(packet.set_bytes(&[1]), Err(PacketError::TooLarge { len: 1, capacity: 0 }));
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
    fn copy_from_duplicates_bytes_and_metadata() {
        let original = Packet::from_bytes(&[5, 6, 7], meta());
        let mut spare = Packet::with_capacity(16);
        spare.copy_from(&original).unwrap();
        assert_eq!(spare, original);
        assert_eq!(spare.capacity(), 16);

        let mut small = Packet::with_capacity(2);
        assert_eq!(small.copy_from(&original), Err(PacketError::TooLarge { len: 3, capacity: 2 }));
        assert!(small.is_empty());
        assert_eq!(*small.meta(), PacketMeta::default());
    }

    #[test]
    fn clear_keeps_the_buffer_for_reuse() {
        let mut packet = Packet::from_bytes(&[1, 2, 3, 4], meta());
        packet.clear();
        assert!(packet.is_empty());
        assert_eq!(packet.capacity(), 4);
        assert_eq!(*packet.meta(), PacketMeta::default());
    }

    #[test]
    fn take_leaves_the_empty_packet_behind() {
        let mut slot = Packet::from_bytes(&[1, 2, 3], meta());
        let taken = slot.take();
        assert_eq!(taken.bytes(), [1, 2, 3]);
        assert_eq!(*taken.meta(), meta());
        assert_eq!(slot.capacity(), 0);
        assert!(slot.is_empty());
        assert_eq!(*slot.meta(), PacketMeta::default());
    }

    #[test]
    fn equality_ignores_capacity() {
        let exact = Packet::from_bytes(&[1, 2], meta());
        let mut roomy = Packet::with_capacity(100);
        roomy.copy_from(&exact).unwrap();
        assert_eq!(exact, roomy);

        roomy.meta_mut().direction = Direction::Outbound;
        assert_ne!(exact, roomy);
    }

    #[test]
    fn set_len_to_the_same_length_changes_nothing() {
        let mut packet = Packet::from_bytes(&[1, 2, 3], meta());
        packet.set_len(3).unwrap();
        assert_eq!(packet.bytes(), [1, 2, 3]);

        let mut empty = Packet::default();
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
        assert!(!text.contains("170") && !text.contains("187"), "{text}");
    }

    #[test]
    fn reversed_flips_the_direction() {
        assert_eq!(Direction::Outbound.reversed(), Direction::Inbound);
        assert_eq!(Direction::Inbound.reversed(), Direction::Outbound);
    }

    #[test]
    fn the_error_says_what_did_not_fit() {
        let error = PacketError::TooLarge { len: 9, capacity: 4 };
        assert_eq!(error.to_string(), "9 bytes do not fit a packet buffer of 4 bytes");
    }
}
