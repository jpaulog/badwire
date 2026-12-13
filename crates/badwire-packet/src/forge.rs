// SPDX-License-Identifier: MIT OR Apache-2.0
//! Builders for forged packets: TCP resets, ICMP and ICMPv6 errors, and DNS
//! replies.
//!
//! Every builder writes a whole IP packet, with correct checksums, to the
//! start of a buffer the caller supplies, and returns its length. Nothing
//! allocates. The caller copies interface indexes and direction from the
//! packet that triggered the forgery (specification, section 3).

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::icmp::{self, IcmpHeader};
use crate::ipv4::{self, Ipv4Header};
use crate::ipv6::{self, Ipv6Header};
use crate::tcp::{self, TcpHeader};
use crate::udp::{self, UdpHeader};
use crate::{
    Error, Fragmentation, IpPacket, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, TransportKind,
    bytes, dns,
};

/// TTL or hop limit of every forged packet.
pub const FORGED_TTL: u8 = 64;

/// The most bytes an ICMP error over IPv4 may take: RFC 1812, section
/// 4.3.2.3, quotes as much of the original as fits in 576 bytes.
pub const ICMPV4_ERROR_MAX_LEN: usize = 576;

/// The most bytes an ICMPv6 error may take: the IPv6 minimum MTU (RFC 4443,
/// section 2.4 (c)).
pub const ICMPV6_ERROR_MAX_LEN: usize = 1280;

/// The fields of a forged TCP reset.
///
/// [`toward_source`](Self::toward_source) and
/// [`toward_destination`](Self::toward_destination) derive them from an
/// observed segment of the flow. Build one directly to reset a flow from
/// stored state instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpReset {
    /// Source address of the reset.
    pub src: IpAddr,
    /// Destination address of the reset.
    pub dst: IpAddr,
    /// Source port of the reset.
    pub src_port: u16,
    /// Destination port of the reset.
    pub dst_port: u16,
    /// Sequence number.
    pub seq: u32,
    /// Acknowledgment number. `Some` sets ACK as well as RST.
    pub ack: Option<u32>,
}

impl TcpReset {
    /// A reset sent back to the sender of `observed`, as if from its
    /// destination. It follows the reset generation rule of RFC 9293, section 3.5.2:
    /// if `observed` carries ACK, the reset takes its sequence number from
    /// that acknowledgment number; otherwise its sequence number is zero and
    /// it acknowledges the observed sequence number plus the segment length.
    ///
    /// # Errors
    ///
    /// - [`Error::Unsupported`] if `observed` is not TCP, or carries RST: a
    ///   reset is never sent in reply to a reset (RFC 9293, section 3.5.2).
    /// - [`Error::Fragment`] if it is a fragment, whose segment length is
    ///   unknown.
    pub fn toward_source<T: AsRef<[u8]>>(observed: &IpPacket<T>) -> Result<Self, Error> {
        let (header, seg_len) = observed_segment(observed)?;
        let (seq, ack) = if header.has(tcp::ACK) {
            (header.ack, None)
        } else {
            (0, Some(header.seq.wrapping_add(seg_len)))
        };
        Ok(Self {
            src: observed.dst_addr(),
            dst: observed.src_addr(),
            src_port: header.dst_port,
            dst_port: header.src_port,
            seq,
            ack,
        })
    }

    /// A reset sent on to the destination of `observed`, as if from its
    /// sender. Its sequence number is the observed sequence number plus the
    /// segment length, the next number the receiver expects, so the reset
    /// lands inside the receive window. If `observed` carries ACK, so does
    /// the reset, with the same acknowledgment number.
    ///
    /// That sequence number is exactly the one the receiver expects only if
    /// `observed` itself reaches the receiver first. If the caller drops or
    /// holds `observed`, a receiver that follows RFC 5961 answers the reset
    /// with a challenge ACK instead of closing; build a [`TcpReset`] with
    /// `observed`'s own sequence number in that case.
    ///
    /// # Errors
    ///
    /// As for [`toward_source`](Self::toward_source).
    pub fn toward_destination<T: AsRef<[u8]>>(observed: &IpPacket<T>) -> Result<Self, Error> {
        let (header, seg_len) = observed_segment(observed)?;
        let ack = header.has(tcp::ACK).then_some(header.ack);
        Ok(Self {
            src: observed.src_addr(),
            dst: observed.dst_addr(),
            src_port: header.src_port,
            dst_port: header.dst_port,
            seq: header.seq.wrapping_add(seg_len),
            ack,
        })
    }

    /// Writes the reset as an IP packet to the start of `out` and returns
    /// its length: 40 bytes over IPv4, 60 over IPv6.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] if the addresses mix IPv4 and IPv6, and
    /// [`Error::BufferTooSmall`] if `out` is too short.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        let header_len = write_ip_header(out, self.src, self.dst, PROTO_TCP, tcp::MIN_HEADER_LEN)?;
        let mut flags = tcp::RST;
        if self.ack.is_some() {
            flags |= tcp::ACK;
        }
        let header = TcpHeader {
            src_port: self.src_port,
            dst_port: self.dst_port,
            seq: self.seq,
            ack: self.ack.unwrap_or(0),
            flags,
            ..TcpHeader::default()
        };
        let tail = out.get_mut(header_len..).ok_or(Error::BufferTooSmall)?;
        let tcp_len = header.write(tail)?;
        finish(out, header_len + tcp_len)
    }
}

/// The TCP header of an observed segment and its sequence space length:
/// payload bytes, plus one each for SYN and FIN.
fn observed_segment<T: AsRef<[u8]>>(observed: &IpPacket<T>) -> Result<(TcpHeader, u32), Error> {
    if observed.fragmentation() != Fragmentation::None {
        return Err(Error::Fragment);
    }
    let header = observed.tcp_header().ok_or(Error::Unsupported)?;
    if header.has(tcp::RST) {
        return Err(Error::Unsupported);
    }
    let payload = u32::try_from(observed.payload().len()).map_err(|_| Error::BadLength)?;
    let seg_len = payload + u32::from(header.has(tcp::SYN)) + u32::from(header.has(tcp::FIN));
    Ok((header, seg_len))
}

/// The kind of ICMP or ICMPv6 error to forge. Each maps to a type and code
/// in both versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IcmpErrorKind {
    /// Destination unreachable: net unreachable (ICMPv6: no route).
    NetUnreachable,
    /// Destination unreachable: host unreachable (ICMPv6: address
    /// unreachable).
    HostUnreachable,
    /// Destination unreachable: port unreachable.
    PortUnreachable,
    /// Destination unreachable: communication administratively prohibited.
    AdminProhibited,
    /// Time exceeded in transit (TTL or hop limit reached zero).
    TimeExceeded,
    /// IPv4 fragmentation needed and DF set, or ICMPv6 Packet Too Big,
    /// carrying the next-hop MTU. Over IPv4 the MTU must fit 16 bits.
    PacketTooBig {
        /// The MTU to report.
        mtu: u32,
    },
}

impl IcmpErrorKind {
    /// The ICMP type, code and four type-specific bytes for IPv4.
    fn v4(self) -> Result<(u8, u8, [u8; 4]), Error> {
        Ok(match self {
            Self::NetUnreachable => {
                (icmp::V4_DEST_UNREACHABLE, icmp::V4_CODE_NET_UNREACHABLE, [0; 4])
            }
            Self::HostUnreachable => {
                (icmp::V4_DEST_UNREACHABLE, icmp::V4_CODE_HOST_UNREACHABLE, [0; 4])
            }
            Self::PortUnreachable => {
                (icmp::V4_DEST_UNREACHABLE, icmp::V4_CODE_PORT_UNREACHABLE, [0; 4])
            }
            Self::AdminProhibited => {
                (icmp::V4_DEST_UNREACHABLE, icmp::V4_CODE_ADMIN_PROHIBITED, [0; 4])
            }
            Self::TimeExceeded => (icmp::V4_TIME_EXCEEDED, 0, [0; 4]),
            Self::PacketTooBig { mtu } => {
                let [hi, lo] = u16::try_from(mtu).map_err(|_| Error::InvalidValue)?.to_be_bytes();
                (icmp::V4_DEST_UNREACHABLE, icmp::V4_CODE_FRAGMENTATION_NEEDED, [0, 0, hi, lo])
            }
        })
    }

    /// The ICMPv6 type, code and four type-specific bytes.
    fn v6(self) -> (u8, u8, [u8; 4]) {
        match self {
            Self::NetUnreachable => (icmp::V6_DEST_UNREACHABLE, icmp::V6_CODE_NO_ROUTE, [0; 4]),
            Self::HostUnreachable => {
                (icmp::V6_DEST_UNREACHABLE, icmp::V6_CODE_ADDRESS_UNREACHABLE, [0; 4])
            }
            Self::PortUnreachable => {
                (icmp::V6_DEST_UNREACHABLE, icmp::V6_CODE_PORT_UNREACHABLE, [0; 4])
            }
            Self::AdminProhibited => {
                (icmp::V6_DEST_UNREACHABLE, icmp::V6_CODE_ADMIN_PROHIBITED, [0; 4])
            }
            Self::TimeExceeded => (icmp::V6_TIME_EXCEEDED, 0, [0; 4]),
            Self::PacketTooBig { mtu } => (icmp::V6_PACKET_TOO_BIG, 0, mtu.to_be_bytes()),
        }
    }
}

/// Writes an ICMP or ICMPv6 error about `trigger` to the start of `out`,
/// sent from `reporter` to the trigger's source, and returns its length.
///
/// The error quotes the start of the trigger: as much as fits in 576 bytes
/// over IPv4 (RFC 1812, section 4.3.2.3), or in 1280 bytes over IPv6 (RFC
/// 4443, section 2.4). `reporter` is the router or host that claims to send
/// the error; for unreachable errors from the far end it is usually the
/// trigger's destination.
///
/// # Errors
///
/// - [`Error::Unsupported`] if `reporter` and the trigger differ in IP
///   version.
/// - [`Error::IcmpNotPermitted`] where RFC 1122 (section 3.2.2) and RFC 4443
///   (section 2.4 (e)) forbid an error: the trigger is itself an ICMP error,
///   a fragment other than the first, from a source that cannot be
///   answered (IPv4: 0.0.0.0/8, multicast, 240.0.0.0/4 and broadcast; IPv6:
///   unspecified or multicast), or to a multicast or broadcast destination (ICMPv6
///   Packet Too Big excepted).
/// - [`Error::InvalidValue`] for an IPv4 MTU above 65535.
/// - [`Error::BufferTooSmall`] if `out` is too short.
pub fn icmp_error<T: AsRef<[u8]>>(
    trigger: &IpPacket<T>,
    kind: IcmpErrorKind,
    reporter: IpAddr,
    out: &mut [u8],
) -> Result<usize, Error> {
    check_icmp_permitted(trigger, kind)?;
    let (protocol, (icmp_type, code, rest), max_len) = match trigger.src_addr() {
        IpAddr::V4(_) => (PROTO_ICMP, kind.v4()?, ICMPV4_ERROR_MAX_LEN),
        IpAddr::V6(_) => (PROTO_ICMPV6, kind.v6(), ICMPV6_ERROR_MAX_LEN),
    };
    let ip_len = match trigger.src_addr() {
        IpAddr::V4(_) => ipv4::MIN_HEADER_LEN,
        IpAddr::V6(_) => ipv6::HEADER_LEN,
    };
    let room = max_len - ip_len - icmp::HEADER_LEN;
    let original = trigger.as_bytes();
    let quoted = original.get(..room.min(original.len())).unwrap_or(original);
    let header_len = write_ip_header(
        out,
        reporter,
        trigger.src_addr(),
        protocol,
        icmp::HEADER_LEN + quoted.len(),
    )?;
    let header = IcmpHeader { icmp_type, code, checksum: 0, rest };
    let tail = out.get_mut(header_len..).ok_or(Error::BufferTooSmall)?;
    header.write(tail)?;
    bytes::put(out, header_len + icmp::HEADER_LEN, quoted)?;
    finish(out, header_len + icmp::HEADER_LEN + quoted.len())
}

fn check_icmp_permitted<T: AsRef<[u8]>>(
    trigger: &IpPacket<T>,
    kind: IcmpErrorKind,
) -> Result<(), Error> {
    let is_error = match trigger.transport() {
        TransportKind::Icmpv4 => {
            trigger.icmp_header().is_none_or(|h| icmp::is_v4_error(h.icmp_type))
        }
        TransportKind::Icmpv6 => {
            trigger.icmp_header().is_none_or(|h| icmp::is_v6_error(h.icmp_type))
        }
        _ => false,
    };
    if is_error || trigger.fragmentation() == Fragmentation::Later {
        return Err(Error::IcmpNotPermitted);
    }
    let forbidden = match (trigger.src_addr(), trigger.dst_addr()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            bad_v4_source(src) || dst.is_multicast() || dst.is_broadcast()
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            bad_v6_source(src)
                || (dst.is_multicast() && !matches!(kind, IcmpErrorKind::PacketTooBig { .. }))
        }
        _ => true,
    };
    if forbidden { Err(Error::IcmpNotPermitted) } else { Ok(()) }
}

/// RFC 1122, section 3.2.2: no error to a source in 0.0.0.0/8, a multicast
/// or broadcast address, or class E (240.0.0.0/4, which holds the limited
/// broadcast address). Loopback sources are allowed: the tool impairs
/// loopback traffic too (specification, section 5).
fn bad_v4_source(src: Ipv4Addr) -> bool {
    let first = src.octets()[0];
    first == 0 || first >= 240 || src.is_multicast()
}

fn bad_v6_source(src: Ipv6Addr) -> bool {
    src.is_unspecified() || src.is_multicast()
}

/// Writes a DNS response to the UDP DNS message in `query` to the start of
/// `out`, and returns its length. The response goes from the query's
/// destination to its source, with the ports swapped, and carries the
/// question and `rcode` as [`dns::build_response`] builds them.
///
/// # Errors
///
/// - [`Error::Unsupported`] if `query` is not UDP.
/// - [`Error::Fragment`] if it is a fragment.
/// - Any error of [`dns::build_response`].
/// - [`Error::BufferTooSmall`] if `out` is too short.
pub fn dns_response<T: AsRef<[u8]>>(
    query: &IpPacket<T>,
    rcode: u8,
    out: &mut [u8],
) -> Result<usize, Error> {
    if query.fragmentation() != Fragmentation::None {
        return Err(Error::Fragment);
    }
    let request = query.udp_header().ok_or(Error::Unsupported)?;
    let ip_len = match query.src_addr() {
        IpAddr::V4(_) => ipv4::MIN_HEADER_LEN,
        IpAddr::V6(_) => ipv6::HEADER_LEN,
    };
    let message_start = ip_len + udp::HEADER_LEN;
    let tail = out.get_mut(message_start..).ok_or(Error::BufferTooSmall)?;
    let message_len = dns::build_response(query.payload(), rcode, tail)?;
    let udp_len = udp::HEADER_LEN + message_len;
    let header_len = write_ip_header(out, query.dst_addr(), query.src_addr(), PROTO_UDP, udp_len)?;
    let header = UdpHeader {
        src_port: request.dst_port,
        dst_port: request.src_port,
        length: u16::try_from(udp_len).map_err(|_| Error::BufferTooSmall)?,
        checksum: 0,
    };
    let tail = out.get_mut(header_len..).ok_or(Error::BufferTooSmall)?;
    header.write(tail)?;
    finish(out, header_len + udp_len)
}

/// Writes an IPv4 header (DF set, identification 0, no options) or an IPv6
/// header for a payload of `payload_len` bytes, and returns its length. The
/// IPv4 checksum is filled by [`finish`].
fn write_ip_header(
    out: &mut [u8],
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    payload_len: usize,
) -> Result<usize, Error> {
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let total = ipv4::MIN_HEADER_LEN + payload_len;
            Ipv4Header {
                total_len: u16::try_from(total).map_err(|_| Error::InvalidValue)?,
                dont_fragment: true,
                ttl: FORGED_TTL,
                protocol,
                src,
                dst,
                ..Ipv4Header::default()
            }
            .write(out)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => Ipv6Header {
            payload_len: u16::try_from(payload_len).map_err(|_| Error::InvalidValue)?,
            next_header: protocol,
            hop_limit: FORGED_TTL,
            src,
            dst,
            ..Ipv6Header::default()
        }
        .write(out),
        _ => Err(Error::Unsupported),
    }
}

/// Fills every checksum of the packet of `len` bytes at the start of `out`
/// and returns `len`.
fn finish(out: &mut [u8], len: usize) -> Result<usize, Error> {
    let packet = bytes::range_mut(out, 0, len)?;
    IpPacket::parse(packet)?.recompute(true)?;
    Ok(len)
}
