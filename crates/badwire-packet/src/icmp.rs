// SPDX-License-Identifier: MIT OR Apache-2.0
//! The ICMP (RFC 792) and ICMPv6 (RFC 4443) header. Both start with the same
//! 8 bytes: type, code, checksum and four bytes whose meaning depends on the
//! type.

use crate::{Error, bytes};

/// Length of the ICMP and ICMPv6 header.
pub const HEADER_LEN: usize = 8;

/// Offset of the checksum field.
pub(crate) const CHECKSUM_OFFSET: usize = 2;

/// ICMP type: Echo Reply.
pub const V4_ECHO_REPLY: u8 = 0;
/// ICMP type: Destination Unreachable.
pub const V4_DEST_UNREACHABLE: u8 = 3;
/// ICMP type: Source Quench (deprecated, RFC 6633).
pub const V4_SOURCE_QUENCH: u8 = 4;
/// ICMP type: Redirect.
pub const V4_REDIRECT: u8 = 5;
/// ICMP type: Echo Request.
pub const V4_ECHO_REQUEST: u8 = 8;
/// ICMP type: Time Exceeded.
pub const V4_TIME_EXCEEDED: u8 = 11;
/// ICMP type: Parameter Problem.
pub const V4_PARAMETER_PROBLEM: u8 = 12;

/// ICMP Destination Unreachable code: net unreachable.
pub const V4_CODE_NET_UNREACHABLE: u8 = 0;
/// ICMP Destination Unreachable code: host unreachable.
pub const V4_CODE_HOST_UNREACHABLE: u8 = 1;
/// ICMP Destination Unreachable code: port unreachable.
pub const V4_CODE_PORT_UNREACHABLE: u8 = 3;
/// ICMP Destination Unreachable code: fragmentation needed and DF set.
pub const V4_CODE_FRAGMENTATION_NEEDED: u8 = 4;
/// ICMP Destination Unreachable code: communication administratively
/// prohibited (RFC 1812).
pub const V4_CODE_ADMIN_PROHIBITED: u8 = 13;

/// ICMPv6 type: Destination Unreachable.
pub const V6_DEST_UNREACHABLE: u8 = 1;
/// ICMPv6 type: Packet Too Big.
pub const V6_PACKET_TOO_BIG: u8 = 2;
/// ICMPv6 type: Time Exceeded.
pub const V6_TIME_EXCEEDED: u8 = 3;
/// ICMPv6 type: Parameter Problem.
pub const V6_PARAMETER_PROBLEM: u8 = 4;
/// ICMPv6 type: Echo Request.
pub const V6_ECHO_REQUEST: u8 = 128;
/// ICMPv6 type: Echo Reply.
pub const V6_ECHO_REPLY: u8 = 129;

/// ICMPv6 Destination Unreachable code: no route to destination.
pub const V6_CODE_NO_ROUTE: u8 = 0;
/// ICMPv6 Destination Unreachable code: communication administratively
/// prohibited.
pub const V6_CODE_ADMIN_PROHIBITED: u8 = 1;
/// ICMPv6 Destination Unreachable code: address unreachable.
pub const V6_CODE_ADDRESS_UNREACHABLE: u8 = 3;
/// ICMPv6 Destination Unreachable code: port unreachable.
pub const V6_CODE_PORT_UNREACHABLE: u8 = 4;

/// An ICMP or ICMPv6 header, decoded into an owned value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct IcmpHeader {
    /// Message type.
    pub icmp_type: u8,
    /// Message code.
    pub code: u8,
    /// Checksum as stored. Parsing does not check it.
    pub checksum: u16,
    /// The four type-specific bytes: identifier and sequence number for an
    /// echo, the MTU for Packet Too Big, unused for most errors.
    pub rest: [u8; 4],
}

impl IcmpHeader {
    /// Parses the header at the start of `buf`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if `buf` is shorter than 8 bytes.
    pub fn parse(buf: &[u8]) -> Result<Self, Error> {
        let [t, code, c0, c1, r0, r1, r2, r3] = bytes::array::<HEADER_LEN>(buf, 0)?;
        Ok(Self {
            icmp_type: t,
            code,
            checksum: u16::from_be_bytes([c0, c1]),
            rest: [r0, r1, r2, r3],
        })
    }

    /// Writes the header to the start of `out` and returns its length, 8.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `out` is shorter than 8 bytes.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        let out = bytes::range_mut(out, 0, HEADER_LEN)?;
        bytes::put_u8(out, 0, self.icmp_type)?;
        bytes::put_u8(out, 1, self.code)?;
        bytes::put_u16(out, CHECKSUM_OFFSET, self.checksum)?;
        bytes::put(out, 4, &self.rest)?;
        Ok(HEADER_LEN)
    }
}

/// Whether an ICMP (IPv4) type is an error message: Destination
/// Unreachable, Source Quench, Redirect, Time Exceeded or Parameter Problem.
#[must_use]
pub fn is_v4_error(icmp_type: u8) -> bool {
    matches!(
        icmp_type,
        V4_DEST_UNREACHABLE
            | V4_SOURCE_QUENCH
            | V4_REDIRECT
            | V4_TIME_EXCEEDED
            | V4_PARAMETER_PROBLEM
    )
}

/// Whether an ICMPv6 type is an error message: types 0 to 127 (RFC 4443,
/// section 2.1).
#[must_use]
pub fn is_v6_error(icmp_type: u8) -> bool {
    icmp_type < 128
}
