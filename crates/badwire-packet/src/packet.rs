// SPDX-License-Identifier: MIT OR Apache-2.0
//! A zero-copy view of a whole IP packet, with in-place mutation.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::checksum::{self, Accumulator};
use crate::icmp::IcmpHeader;
use crate::ipv4::{self, Ipv4Header};
use crate::ipv6::{self, ExtensionHeaders, Ipv6Header};
use crate::tcp::{self, TcpHeader};
use crate::udp::{self, UdpHeader};
use crate::{Error, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, bytes, icmp};

/// The IP version of a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpVersion {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

/// The transport header [`IpPacket`] found and parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportKind {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// ICMP over IPv4.
    Icmpv4,
    /// ICMPv6 over IPv6.
    Icmpv6,
    /// No transport header was parsed: another protocol, ESP, No Next
    /// Header, a fragment other than the first, or a first fragment too
    /// short to hold its transport header. The payload is everything after
    /// the IP headers.
    Opaque,
}

/// Whether a packet is an IP fragment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fragmentation {
    /// A whole packet.
    None,
    /// The first fragment: offset 0 with more fragments to follow. It holds
    /// the transport header, but its checksum covers the whole datagram.
    First,
    /// A later fragment: it holds no transport header.
    Later,
}

/// The result of checking one checksum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChecksumState {
    /// The checksum is correct.
    Valid,
    /// The checksum is wrong, or zero on a UDP datagram over IPv6, where
    /// zero is not allowed (RFC 8200, section 8.1).
    Invalid,
    /// A UDP datagram over IPv4 carries checksum zero: the sender computed
    /// none (RFC 768).
    Absent,
    /// There is no checksum to check: IPv6 has no header checksum, and a
    /// fragment or an opaque payload cannot be checked here.
    NotApplicable,
}

/// The state of a packet's checksums.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChecksumStatus {
    /// The IPv4 header checksum.
    pub ip_header: ChecksumState,
    /// The TCP, UDP, ICMP or ICMPv6 checksum.
    pub transport: ChecksumState,
}

impl ChecksumStatus {
    /// Whether neither checksum is [`Invalid`](ChecksumState::Invalid).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.ip_header != ChecksumState::Invalid && self.transport != ChecksumState::Invalid
    }
}

/// Offsets found by parsing. Every offset is within the first `len` bytes
/// of the buffer, and the buffer's length never changes afterwards, so
/// reads at these offsets cannot fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Layout {
    version: IpVersion,
    /// Length of the IP packet, from its length field.
    len: usize,
    /// Length of the IPv4 header with options, or of the fixed IPv6 header.
    ip_header_len: usize,
    /// The upper-layer protocol: the IPv4 protocol field or the last IPv6
    /// next header value.
    protocol: u8,
    transport: TransportKind,
    transport_offset: usize,
    payload_offset: usize,
    /// End of the transport data: `len`, or the end given by the UDP length.
    payload_end: usize,
    fragmentation: Fragmentation,
    /// Offset of the destination address that pseudo-headers use.
    pseudo_dst_offset: usize,
}

/// A zero-copy view of one IP packet over a byte buffer `T`.
///
/// [`parse`](Self::parse) reads the IP header, the IPv6 extension header
/// chain and the transport header once and keeps only their offsets. The
/// getters read the buffer; the setters, available when `T` is mutable,
/// change it in place and keep checksums consistent. Nothing allocates.
///
/// The buffer may be longer than the packet: the IPv4 total length or the
/// IPv6 payload length decides where the packet ends, and
/// [`total_len`](Self::total_len) gives that length.
///
/// After changing bytes through [`as_mut_bytes`](Self::as_mut_bytes) or
/// [`payload_mut`](Self::payload_mut), call
/// [`recompute_checksums`](Self::recompute_checksums); after changing a
/// header field that way, parse the packet again.
#[derive(Debug, Clone)]
pub struct IpPacket<T> {
    buf: T,
    layout: Layout,
}

impl<T: AsRef<[u8]>> IpPacket<T> {
    /// Parses an IPv4 or IPv6 packet at the start of `buf`.
    ///
    /// Checksums are not checked. IPv6 jumbograms (RFC 2675) are not
    /// supported. The pseudo-header uses the final destination of an IPv4
    /// source route and of an IPv6 Routing header of type 0, 2 or 4; for an
    /// RPL Source Route Header (type 3) or a Mobile IPv6 Home Address
    /// option, computed transport checksums come out wrong.
    ///
    /// # Errors
    ///
    /// - [`Error::BadVersion`] if the version is neither 4 nor 6.
    /// - [`Error::Truncated`] if the buffer is shorter than a header or than
    ///   the length fields say.
    /// - [`Error::BadHeaderLength`], [`Error::BadLength`] or
    ///   [`Error::BadOption`] for a malformed IP or transport header.
    ///
    /// A first fragment too short for its transport header is not an error;
    /// its transport is [`TransportKind::Opaque`].
    pub fn parse(buf: T) -> Result<Self, Error> {
        let layout = Layout::parse(buf.as_ref())?;
        Ok(Self { buf, layout })
    }

    /// Returns the buffer.
    pub fn into_inner(self) -> T {
        self.buf
    }

    fn data(&self) -> &[u8] {
        self.buf.as_ref()
    }

    fn read_u8(&self, off: usize) -> u8 {
        bytes::u8_at(self.data(), off).unwrap_or(0)
    }

    fn read_u16(&self, off: usize) -> u16 {
        bytes::u16_at(self.data(), off).unwrap_or(0)
    }

    fn slice(&self, start: usize, end: usize) -> &[u8] {
        self.data().get(start..end).unwrap_or(&[])
    }

    /// The packet's bytes: the buffer up to [`total_len`](Self::total_len).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.slice(0, self.layout.len)
    }

    /// Length of the packet according to its length fields: the IPv4 total
    /// length, or 40 plus the IPv6 payload length. It can exceed the MTU for
    /// a large segment (specification, section 3). It is not checked
    /// against what the driver captured beyond being no longer than the
    /// buffer; bandwidth accounting should use the captured length.
    #[must_use]
    pub fn total_len(&self) -> usize {
        self.layout.len
    }

    /// The IP version.
    #[must_use]
    pub fn version(&self) -> IpVersion {
        self.layout.version
    }

    /// The source address.
    #[must_use]
    pub fn src_addr(&self) -> IpAddr {
        match self.layout.version {
            IpVersion::V4 => IpAddr::V4(Ipv4Addr::from(self.addr4(12))),
            IpVersion::V6 => IpAddr::V6(Ipv6Addr::from(self.addr6(8))),
        }
    }

    /// The destination address, from the header's Destination Address
    /// field.
    #[must_use]
    pub fn dst_addr(&self) -> IpAddr {
        match self.layout.version {
            IpVersion::V4 => IpAddr::V4(Ipv4Addr::from(self.addr4(16))),
            IpVersion::V6 => IpAddr::V6(Ipv6Addr::from(self.addr6(24))),
        }
    }

    fn addr4(&self, off: usize) -> [u8; 4] {
        bytes::array(self.data(), off).unwrap_or([0; 4])
    }

    fn addr6(&self, off: usize) -> [u8; 16] {
        bytes::array(self.data(), off).unwrap_or([0; 16])
    }

    /// The IPv4 TTL or the IPv6 hop limit.
    #[must_use]
    pub fn ttl(&self) -> u8 {
        match self.layout.version {
            IpVersion::V4 => self.read_u8(8),
            IpVersion::V6 => self.read_u8(7),
        }
    }

    /// The IPv4 type of service byte or the IPv6 traffic class.
    #[must_use]
    pub fn traffic_class(&self) -> u8 {
        match self.layout.version {
            IpVersion::V4 => self.read_u8(1),
            IpVersion::V6 => {
                let word = self.read_u16(0);
                ((word >> 4) & 0xFF).to_be_bytes()[1]
            }
        }
    }

    /// The DSCP, 0 to 63.
    #[must_use]
    pub fn dscp(&self) -> u8 {
        self.traffic_class() >> 2
    }

    /// The ECN field, 0 to 3.
    #[must_use]
    pub fn ecn(&self) -> u8 {
        self.traffic_class() & 0x03
    }

    /// The IPv4 Don't Fragment flag, or `None` for IPv6, which has no such
    /// flag.
    #[must_use]
    pub fn dont_fragment(&self) -> Option<bool> {
        match self.layout.version {
            IpVersion::V4 => Some(self.read_u16(6) & 0x4000 != 0),
            IpVersion::V6 => None,
        }
    }

    /// Whether the packet is a fragment, and which.
    #[must_use]
    pub fn fragmentation(&self) -> Fragmentation {
        self.layout.fragmentation
    }

    /// The upper-layer protocol number: the IPv4 protocol field, or the
    /// next header value that ends the IPv6 extension header chain.
    #[must_use]
    pub fn protocol(&self) -> u8 {
        self.layout.protocol
    }

    /// The transport header that was parsed.
    #[must_use]
    pub fn transport(&self) -> TransportKind {
        self.layout.transport
    }

    /// The decoded IPv4 header, if this is IPv4.
    #[must_use]
    pub fn ipv4_header(&self) -> Option<Ipv4Header> {
        match self.layout.version {
            IpVersion::V4 => Ipv4Header::parse(self.data()).ok(),
            IpVersion::V6 => None,
        }
    }

    /// The decoded fixed IPv6 header, if this is IPv6.
    #[must_use]
    pub fn ipv6_header(&self) -> Option<Ipv6Header> {
        match self.layout.version {
            IpVersion::V4 => None,
            IpVersion::V6 => Ipv6Header::parse(self.data()).ok(),
        }
    }

    /// The IPv4 header with its options, or the fixed IPv6 header.
    #[must_use]
    pub fn ip_header(&self) -> &[u8] {
        self.slice(0, self.layout.ip_header_len)
    }

    /// The IPv6 extension headers, in order. Empty for IPv4.
    #[must_use]
    pub fn extension_headers(&self) -> ExtensionHeaders<'_> {
        match self.layout.version {
            IpVersion::V4 => ExtensionHeaders::new(ipv6::NO_NEXT_HEADER, &[]),
            IpVersion::V6 => ExtensionHeaders::new(
                self.read_u8(6),
                self.slice(ipv6::HEADER_LEN, self.layout.transport_offset),
            ),
        }
    }

    /// Offset of the transport header: after the IPv4 header, or after the
    /// IPv6 extension headers.
    #[must_use]
    pub fn transport_offset(&self) -> usize {
        self.layout.transport_offset
    }

    /// Offset of the transport payload.
    #[must_use]
    pub fn payload_offset(&self) -> usize {
        self.layout.payload_offset
    }

    /// The transport header bytes, options included. Empty when the
    /// transport is [`TransportKind::Opaque`].
    #[must_use]
    pub fn transport_header(&self) -> &[u8] {
        self.slice(self.layout.transport_offset, self.layout.payload_offset)
    }

    /// The transport payload: the bytes after the transport header, up to
    /// the end of the packet or, for UDP, the end its length field gives.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        self.slice(self.layout.payload_offset, self.layout.payload_end)
    }

    /// The decoded TCP header, if the transport is TCP.
    #[must_use]
    pub fn tcp_header(&self) -> Option<TcpHeader> {
        match self.layout.transport {
            TransportKind::Tcp => TcpHeader::parse(self.transport_header()).ok(),
            _ => None,
        }
    }

    /// The decoded UDP header, if the transport is UDP.
    #[must_use]
    pub fn udp_header(&self) -> Option<UdpHeader> {
        match self.layout.transport {
            TransportKind::Udp => UdpHeader::parse(self.transport_header()).ok(),
            _ => None,
        }
    }

    /// The decoded ICMP or ICMPv6 header, if the transport is either.
    #[must_use]
    pub fn icmp_header(&self) -> Option<IcmpHeader> {
        match self.layout.transport {
            TransportKind::Icmpv4 | TransportKind::Icmpv6 => {
                IcmpHeader::parse(self.transport_header()).ok()
            }
            _ => None,
        }
    }

    /// The TCP or UDP source port.
    #[must_use]
    pub fn src_port(&self) -> Option<u16> {
        match self.layout.transport {
            TransportKind::Tcp | TransportKind::Udp => {
                Some(self.read_u16(self.layout.transport_offset))
            }
            _ => None,
        }
    }

    /// The TCP or UDP destination port.
    #[must_use]
    pub fn dst_port(&self) -> Option<u16> {
        match self.layout.transport {
            TransportKind::Tcp | TransportKind::Udp => {
                Some(self.read_u16(self.layout.transport_offset + 2))
            }
            _ => None,
        }
    }

    /// Absolute offset of the transport checksum field, if the transport has
    /// one.
    fn transport_checksum_offset(&self) -> Option<usize> {
        let field = match self.layout.transport {
            TransportKind::Tcp => tcp::CHECKSUM_OFFSET,
            TransportKind::Udp => udp::CHECKSUM_OFFSET,
            TransportKind::Icmpv4 | TransportKind::Icmpv6 => icmp::CHECKSUM_OFFSET,
            TransportKind::Opaque => return None,
        };
        Some(self.layout.transport_offset + field)
    }

    /// Whether this is UDP over IPv4 with checksum zero: no checksum.
    fn udp_checksum_absent(&self) -> bool {
        self.layout.transport == TransportKind::Udp
            && self.layout.version == IpVersion::V4
            && self.transport_checksum_offset().is_some_and(|off| self.read_u16(off) == 0)
    }

    /// The sum of the pseudo-header, if this transport uses one.
    fn pseudo_header(&self, length: usize) -> Option<Accumulator> {
        let protocol = self.layout.protocol;
        match (self.layout.version, self.layout.transport) {
            (_, TransportKind::Opaque | TransportKind::Icmpv4) => None,
            (IpVersion::V4, _) => Some(checksum::pseudo_header_ipv4(
                Ipv4Addr::from(self.addr4(12)),
                Ipv4Addr::from(self.addr4(self.layout.pseudo_dst_offset)),
                protocol,
                u16::try_from(length).unwrap_or(u16::MAX),
            )),
            (IpVersion::V6, _) => Some(checksum::pseudo_header_ipv6(
                Ipv6Addr::from(self.addr6(8)),
                Ipv6Addr::from(self.addr6(self.layout.pseudo_dst_offset)),
                protocol,
                u32::try_from(length).unwrap_or(u32::MAX),
            )),
        }
    }

    /// Computes the correct transport checksum from the current bytes,
    /// without the UDP zero-to-0xFFFF rule.
    fn transport_sum(&self) -> Option<u16> {
        if self.layout.fragmentation != Fragmentation::None {
            return None;
        }
        let field = self.transport_checksum_offset()?;
        let start = self.layout.transport_offset;
        let end = self.layout.payload_end;
        let mut acc = match self.layout.transport {
            TransportKind::Icmpv4 => Accumulator::new(),
            _ => self.pseudo_header(end - start)?,
        };
        // The field sits at an even offset of the region, so the two slices
        // keep their word alignment.
        acc.add_bytes(self.slice(start, field));
        acc.add_bytes(self.slice(field + 2, end));
        Some(acc.checksum())
    }

    /// The correct transport checksum for the current bytes, as it should be
    /// stored: a UDP checksum that computes to zero is stored as 0xFFFF
    /// (RFC 768; RFC 8200, section 8.1).
    ///
    /// `None` when the transport is opaque or the packet is a fragment.
    #[must_use]
    pub fn compute_transport_checksum(&self) -> Option<u16> {
        let sum = self.transport_sum()?;
        if self.layout.transport == TransportKind::Udp && sum == 0 {
            return Some(0xFFFF);
        }
        Some(sum)
    }

    /// The correct IPv4 header checksum for the current bytes, or `None`
    /// for IPv6.
    #[must_use]
    pub fn compute_ipv4_header_checksum(&self) -> Option<u16> {
        match self.layout.version {
            IpVersion::V4 => ipv4::header_checksum(self.ip_header()).ok(),
            IpVersion::V6 => None,
        }
    }

    /// Checks the IPv4 header checksum and the transport checksum.
    ///
    /// With checksum offload, a captured packet can fail this check and
    /// still be sent correctly by the network adapter (specification,
    /// section 3).
    #[must_use]
    pub fn verify_checksums(&self) -> ChecksumStatus {
        let ip_header = match self.layout.version {
            IpVersion::V4 => {
                let mut acc = Accumulator::new();
                acc.add_bytes(self.ip_header());
                if acc.sum() == 0xFFFF { ChecksumState::Valid } else { ChecksumState::Invalid }
            }
            IpVersion::V6 => ChecksumState::NotApplicable,
        };
        let transport = self.verify_transport();
        ChecksumStatus { ip_header, transport }
    }

    fn verify_transport(&self) -> ChecksumState {
        let Some(field) = self.transport_checksum_offset() else {
            return ChecksumState::NotApplicable;
        };
        if self.layout.fragmentation != Fragmentation::None {
            return ChecksumState::NotApplicable;
        }
        let stored = self.read_u16(field);
        if self.layout.transport == TransportKind::Udp && stored == 0 {
            return match self.layout.version {
                IpVersion::V4 => ChecksumState::Absent,
                IpVersion::V6 => ChecksumState::Invalid,
            };
        }
        // Summing the stored checksum with the rest gives 0xFFFF when it is
        // right; stored 0 and 0xFFFF are the same ones' complement value.
        let Some(sum) = self.transport_sum() else { return ChecksumState::NotApplicable };
        let mut acc = Accumulator::new();
        acc.add_u16(!sum);
        acc.add_u16(stored);
        if acc.sum() == 0xFFFF { ChecksumState::Valid } else { ChecksumState::Invalid }
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> IpPacket<T> {
    /// The packet's bytes, mutably: the buffer up to
    /// [`total_len`](Self::total_len). Writing here does not update
    /// checksums or the parsed layout.
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        let len = self.layout.len;
        let buf = self.buf.as_mut();
        let len = len.min(buf.len());
        buf.get_mut(..len).unwrap_or(&mut [])
    }

    /// The transport payload, mutably. Call
    /// [`recompute_checksums`](Self::recompute_checksums) afterwards, or use
    /// [`write_payload`](Self::write_payload) instead, which updates the
    /// checksum incrementally.
    pub fn payload_mut(&mut self) -> &mut [u8] {
        let (start, end) = (self.layout.payload_offset, self.layout.payload_end);
        self.buf.as_mut().get_mut(start..end).unwrap_or(&mut [])
    }

    /// Changes one 16-bit word of the IPv4 header and updates the header
    /// checksum incrementally.
    fn set_ipv4_word(&mut self, off: usize, new: u16) -> Result<(), Error> {
        let buf = self.buf.as_mut();
        let old = bytes::u16_at(buf, off)?;
        let sum = bytes::u16_at(buf, ipv4::CHECKSUM_OFFSET)?;
        bytes::put_u16(buf, off, new)?;
        bytes::put_u16(buf, ipv4::CHECKSUM_OFFSET, checksum::update_u16(sum, old, new))
    }

    /// Sets the IPv4 TTL or the IPv6 hop limit. The IPv4 header checksum is
    /// updated incrementally.
    ///
    /// # Errors
    ///
    /// None in practice; the `Result` covers a buffer that shrank after
    /// parsing.
    pub fn set_ttl(&mut self, ttl: u8) -> Result<(), Error> {
        match self.layout.version {
            IpVersion::V4 => {
                let word = u16::from_be_bytes([ttl, self.layout.protocol]);
                self.set_ipv4_word(8, word)
            }
            IpVersion::V6 => bytes::put_u8(self.buf.as_mut(), 7, ttl),
        }
    }

    fn set_traffic_class(&mut self, class: u8) -> Result<(), Error> {
        match self.layout.version {
            IpVersion::V4 => {
                let first = self.read_u8(0);
                self.set_ipv4_word(0, u16::from_be_bytes([first, class]))
            }
            IpVersion::V6 => {
                let buf = self.buf.as_mut();
                let word = bytes::u32_at(buf, 0)?;
                let word = (word & 0xF00F_FFFF) | (u32::from(class) << 20);
                bytes::put_u32(buf, 0, word)
            }
        }
    }

    /// Sets the DSCP, keeping the ECN bits. The IPv4 header checksum is
    /// updated incrementally.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] if `dscp` is above 63.
    pub fn set_dscp(&mut self, dscp: u8) -> Result<(), Error> {
        if dscp > 63 {
            return Err(Error::InvalidValue);
        }
        self.set_traffic_class((dscp << 2) | self.ecn())
    }

    /// Sets the ECN field, keeping the DSCP. The IPv4 header checksum is
    /// updated incrementally.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] if `ecn` is above 3.
    pub fn set_ecn(&mut self, ecn: u8) -> Result<(), Error> {
        if ecn > 3 {
            return Err(Error::InvalidValue);
        }
        self.set_traffic_class((self.dscp() << 2) | ecn)
    }

    /// Sets or clears the IPv4 Don't Fragment flag. The header checksum is
    /// updated incrementally.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for IPv6, which has no such flag: routers
    /// never fragment IPv6 packets.
    pub fn set_dont_fragment(&mut self, dont_fragment: bool) -> Result<(), Error> {
        if self.layout.version != IpVersion::V4 {
            return Err(Error::Unsupported);
        }
        let word = self.read_u16(6);
        let word = if dont_fragment { word | 0x4000 } else { word & !0x4000 };
        self.set_ipv4_word(6, word)
    }

    /// Writes `new` over transport bytes at absolute offset `off` and
    /// updates the transport checksum incrementally. A UDP-over-IPv4
    /// checksum of zero (none) stays zero.
    ///
    /// RFC 1624 equation 3 is exact except in one case: data that becomes
    /// all zeros, whose only valid checksum is 0xFFFF while the equation
    /// gives 0x0000. TCP, UDP and ICMPv6 data can never be all zeros, as
    /// their pseudo-header holds a non-zero protocol number, but an ICMPv4
    /// message can. A UDP result of zero is stored as 0xFFFF anyway; an
    /// ICMPv4 result of zero becomes 0xFFFF only when the whole message is
    /// zeros after the write and the checksum was valid before it.
    ///
    /// A zero result on an all-zero message means the old checksum matched
    /// the old data modulo 0xFFFF: either it was valid, or the message was
    /// already all zeros with a stored 0x0000, which is invalid. The second
    /// case keeps 0x0000, so a checksum that was wrong before stays wrong.
    fn write_transport(&mut self, off: usize, new: &[u8]) -> Result<(), Error> {
        let field = self.transport_checksum_offset();
        let absent = self.udp_checksum_absent();
        let kind = self.layout.transport;
        let odd = off.checked_sub(self.layout.transport_offset).ok_or(Error::OutOfRange)? % 2 == 1;
        let buf = self.buf.as_mut();
        // (field, new checksum, whether the checksum was 0x0000 over bytes
        // that were already zeros)
        let updated = match field {
            Some(field) if !absent => {
                let old = bytes::range(buf, off, new.len())?;
                let stored = bytes::u16_at(buf, field)?;
                let zero_before = stored == 0 && old.iter().all(|&b| b == 0);
                let sum = checksum::update_bytes(stored, odd, old, new);
                let sum = if kind == TransportKind::Udp && sum == 0 { 0xFFFF } else { sum };
                Some((field, sum, zero_before))
            }
            _ => None,
        };
        bytes::put(buf, off, new)?;
        if let Some((field, sum, zero_before)) = updated {
            bytes::put_u16(buf, field, sum)?;
            if kind == TransportKind::Icmpv4
                && sum == 0
                && !zero_before
                && self.icmpv4_message_is_zero(field)
            {
                bytes::put_u16(self.buf.as_mut(), field, 0xFFFF)?;
            }
        }
        Ok(())
    }

    /// Whether the upper-layer protocol is one whose header and checksum
    /// this crate parses: TCP, UDP, ICMP over IPv4 or ICMPv6 over IPv6.
    fn is_checksummed_protocol(&self) -> bool {
        matches!(
            (self.layout.version, self.layout.protocol),
            (_, PROTO_TCP | PROTO_UDP)
                | (IpVersion::V4, PROTO_ICMP)
                | (IpVersion::V6, PROTO_ICMPV6)
        )
    }

    /// Whether a whole (unfragmented) ICMPv4 message is zeros apart from its
    /// checksum field at `field`.
    fn icmpv4_message_is_zero(&self, field: usize) -> bool {
        let (start, end) = (self.layout.transport_offset, self.layout.payload_end);
        self.layout.fragmentation == Fragmentation::None
            && self.slice(start, field).iter().all(|&b| b == 0)
            && self.slice(field + 2, end).iter().all(|&b| b == 0)
    }

    /// Sets the TCP window. The TCP checksum is updated incrementally.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] if the transport is not TCP.
    pub fn set_tcp_window(&mut self, window: u16) -> Result<(), Error> {
        if self.layout.transport != TransportKind::Tcp {
            return Err(Error::Unsupported);
        }
        let off = self.layout.transport_offset + tcp::WINDOW_OFFSET;
        self.write_transport(off, &window.to_be_bytes())
    }

    /// Rewrites the value of the MSS option of a SYN or SYN-ACK. The TCP
    /// checksum is updated incrementally. An option is never added: that
    /// would make the packet longer.
    ///
    /// # Errors
    ///
    /// - [`Error::Unsupported`] if the transport is not TCP.
    /// - [`Error::NotSyn`] if SYN is not set.
    /// - [`Error::NoMssOption`] if the segment has no MSS option.
    pub fn set_tcp_mss(&mut self, mss: u16) -> Result<(), Error> {
        if self.layout.transport != TransportKind::Tcp {
            return Err(Error::Unsupported);
        }
        let start = self.layout.transport_offset;
        if self.read_u16(start + 12) & tcp::SYN == 0 {
            return Err(Error::NotSyn);
        }
        let options_start = start + tcp::MIN_HEADER_LEN;
        let options = self.slice(options_start, self.layout.payload_offset);
        let off = tcp::mss_value_offset(options).ok_or(Error::NoMssOption)?;
        self.write_transport(options_start + off, &mss.to_be_bytes())
    }

    /// Overwrites payload bytes starting at `offset` within the payload. The
    /// transport checksum is updated incrementally, so it stays correct if
    /// it was correct before. In a first fragment the checksum covers the
    /// whole datagram, and the incremental update keeps it correct too.
    ///
    /// The payload of a protocol this crate does not parse (GRE, ESP, SCTP
    /// and the like; see [`TransportKind::Opaque`]) has no checksum this
    /// crate knows, and is written as is, in a fragment too.
    ///
    /// # Errors
    ///
    /// - [`Error::OutOfRange`] if the bytes do not fit inside the payload.
    /// - [`Error::Fragment`] for a fragment of TCP, UDP, ICMP over IPv4 or
    ///   ICMPv6 over IPv6 whose transport header was not parsed: a later
    ///   fragment, whose transport checksum is in the first fragment, or a
    ///   first fragment too short for its transport header, whose payload
    ///   would overlap that header. Neither checksum can be kept correct.
    ///   Use [`payload_mut`](Self::payload_mut) to change the bytes anyway.
    pub fn write_payload(&mut self, offset: usize, data: &[u8]) -> Result<(), Error> {
        if self.layout.fragmentation != Fragmentation::None
            && self.layout.transport == TransportKind::Opaque
            && self.is_checksummed_protocol()
        {
            return Err(Error::Fragment);
        }
        let payload_len = self.layout.payload_end.saturating_sub(self.layout.payload_offset);
        let end = offset.checked_add(data.len()).ok_or(Error::OutOfRange)?;
        if end > payload_len {
            return Err(Error::OutOfRange);
        }
        self.write_transport(self.layout.payload_offset + offset, data)
    }

    /// Cuts the transport payload to `new_len` bytes and corrects every
    /// length field: the IPv4 total length, the IPv6 payload length and the
    /// UDP length. Then recomputes the IPv4 header checksum and the
    /// transport checksum in full.
    ///
    /// Returns the new packet length. The buffer keeps its size: the caller
    /// shortens it, for example with `Vec::truncate`.
    ///
    /// # Errors
    ///
    /// - [`Error::OutOfRange`] if `new_len` is longer than the payload.
    /// - [`Error::Fragment`] if the packet is a fragment: its transport
    ///   checksum covers bytes that are not here, and cutting a fragment
    ///   would leave a gap in the datagram.
    pub fn truncate_payload(&mut self, new_len: usize) -> Result<usize, Error> {
        if self.layout.fragmentation != Fragmentation::None {
            return Err(Error::Fragment);
        }
        let payload_len = self.layout.payload_end.saturating_sub(self.layout.payload_offset);
        if new_len > payload_len {
            return Err(Error::OutOfRange);
        }
        let new_total = self.layout.payload_offset + new_len;
        let version = self.layout.version;
        let transport = self.layout.transport;
        let transport_offset = self.layout.transport_offset;
        let buf = self.buf.as_mut();
        match version {
            IpVersion::V4 => {
                let total = u16::try_from(new_total).map_err(|_| Error::BadLength)?;
                bytes::put_u16(buf, 2, total)?;
            }
            IpVersion::V6 => {
                let payload = new_total.checked_sub(ipv6::HEADER_LEN).ok_or(Error::BadLength)?;
                let payload = u16::try_from(payload).map_err(|_| Error::BadLength)?;
                bytes::put_u16(buf, 4, payload)?;
            }
        }
        if transport == TransportKind::Udp {
            let length = u16::try_from(udp::HEADER_LEN + new_len).map_err(|_| Error::BadLength)?;
            bytes::put_u16(buf, transport_offset + udp::LENGTH_OFFSET, length)?;
        }
        self.layout.len = new_total;
        self.layout.payload_end = new_total;
        self.recompute_checksums()?;
        Ok(new_total)
    }

    /// Recomputes the IPv4 header checksum and the transport checksum in
    /// full.
    ///
    /// The transport checksum is left alone when it cannot be computed here
    /// (a fragment or an opaque payload), and when a UDP datagram over IPv4
    /// carries zero, meaning no checksum.
    ///
    /// # Errors
    ///
    /// None in practice; the `Result` covers a buffer that shrank after
    /// parsing.
    pub fn recompute_checksums(&mut self) -> Result<(), Error> {
        self.recompute(false)
    }

    /// Recomputes both checksums; `force_udp` also fills a UDP-over-IPv4
    /// checksum that is zero. Forged packets always carry a checksum.
    pub(crate) fn recompute(&mut self, force_udp: bool) -> Result<(), Error> {
        if self.layout.version == IpVersion::V4 {
            let header_len = self.layout.ip_header_len;
            let header = bytes::range_mut(self.buf.as_mut(), 0, header_len)?;
            ipv4::fill_checksum(header)?;
        }
        if !force_udp && self.udp_checksum_absent() {
            return Ok(());
        }
        if let (Some(field), Some(sum)) =
            (self.transport_checksum_offset(), self.compute_transport_checksum())
        {
            bytes::put_u16(self.buf.as_mut(), field, sum)?;
        }
        Ok(())
    }
}

impl Layout {
    fn parse(buf: &[u8]) -> Result<Self, Error> {
        match bytes::u8_at(buf, 0)? >> 4 {
            4 => Self::parse_v4(buf),
            6 => Self::parse_v6(buf),
            _ => Err(Error::BadVersion),
        }
    }

    fn parse_v4(buf: &[u8]) -> Result<Self, Error> {
        let header = Ipv4Header::parse(buf)?;
        let len = usize::from(header.total_len);
        if len > buf.len() {
            return Err(Error::Truncated);
        }
        let header_len = header.header_len();
        let fragmentation = if header.fragment_offset != 0 {
            Fragmentation::Later
        } else if header.more_fragments {
            Fragmentation::First
        } else {
            Fragmentation::None
        };
        let pseudo_dst_offset = ipv4::source_route_final_destination(header.options.as_slice())
            .map_or(16, |off| ipv4::MIN_HEADER_LEN + off);
        Self::finish(Partial {
            version: IpVersion::V4,
            buf,
            len,
            ip_header_len: header_len,
            protocol: header.protocol,
            transport_offset: header_len,
            fragmentation,
            pseudo_dst_offset,
        })
    }

    fn parse_v6(buf: &[u8]) -> Result<Self, Error> {
        let header = Ipv6Header::parse(buf)?;
        let len = ipv6::HEADER_LEN + usize::from(header.payload_len);
        if len > buf.len() {
            return Err(Error::Truncated);
        }
        let chain = ipv6::walk(
            header.next_header,
            bytes::range(buf, ipv6::HEADER_LEN, len - ipv6::HEADER_LEN)?,
        )?;
        let fragmentation = match chain.fragment {
            None => Fragmentation::None,
            Some(f) if f.offset != 0 => Fragmentation::Later,
            Some(_) => Fragmentation::First,
        };
        Self::finish(Partial {
            version: IpVersion::V6,
            buf,
            len,
            ip_header_len: ipv6::HEADER_LEN,
            protocol: chain.protocol,
            transport_offset: ipv6::HEADER_LEN + chain.len,
            fragmentation,
            pseudo_dst_offset: chain.final_destination.map_or(24, |off| ipv6::HEADER_LEN + off),
        })
    }

    /// Parses the transport header and builds the layout.
    fn finish(p: Partial<'_>) -> Result<Self, Error> {
        let data_len = p.len.checked_sub(p.transport_offset).ok_or(Error::BadLength)?;
        let data = bytes::range(p.buf, p.transport_offset, data_len)?;
        let first_fragment = p.fragmentation == Fragmentation::First;
        let kind = match (p.version, p.protocol) {
            _ if p.fragmentation == Fragmentation::Later => TransportKind::Opaque,
            (_, PROTO_TCP) => TransportKind::Tcp,
            (_, PROTO_UDP) => TransportKind::Udp,
            (IpVersion::V4, PROTO_ICMP) => TransportKind::Icmpv4,
            (IpVersion::V6, PROTO_ICMPV6) => TransportKind::Icmpv6,
            _ => TransportKind::Opaque,
        };
        // (kind, transport header length, end of transport data)
        let parsed: Result<(TransportKind, usize, usize), Error> = match kind {
            TransportKind::Tcp => TcpHeader::parse(data).map(|h| (kind, h.header_len(), p.len)),
            TransportKind::Udp => UdpHeader::parse(data).and_then(|h| {
                let udp_len = usize::from(h.length);
                if first_fragment {
                    // The length covers the whole datagram, not this fragment.
                    Ok((kind, udp::HEADER_LEN, p.len))
                } else if udp_len < udp::HEADER_LEN || udp_len > data.len() {
                    Err(Error::BadLength)
                } else {
                    Ok((kind, udp::HEADER_LEN, p.transport_offset + udp_len))
                }
            }),
            TransportKind::Icmpv4 | TransportKind::Icmpv6 => {
                IcmpHeader::parse(data).map(|_| (kind, icmp::HEADER_LEN, p.len))
            }
            TransportKind::Opaque => Ok((kind, 0, p.len)),
        };
        let (transport, header_len, payload_end) = match parsed {
            Ok(found) => found,
            Err(_) if first_fragment => (TransportKind::Opaque, 0, p.len),
            Err(e) => return Err(e),
        };
        Ok(Self {
            version: p.version,
            len: p.len,
            ip_header_len: p.ip_header_len,
            protocol: p.protocol,
            transport,
            transport_offset: p.transport_offset,
            payload_offset: p.transport_offset + header_len,
            payload_end,
            fragmentation: p.fragmentation,
            pseudo_dst_offset: p.pseudo_dst_offset,
        })
    }
}

/// What the IP layer parse found, before the transport header.
struct Partial<'a> {
    version: IpVersion,
    buf: &'a [u8],
    len: usize,
    ip_header_len: usize,
    protocol: u8,
    transport_offset: usize,
    fragmentation: Fragmentation,
    pseudo_dst_offset: usize,
}
