// SPDX-License-Identifier: MIT OR Apache-2.0
//! The IPv6 header (RFC 8200) and its extension header chain.

use core::net::Ipv6Addr;

use crate::{Error, bytes};

/// Length of the fixed IPv6 header.
pub const HEADER_LEN: usize = 40;

/// Next header value: Hop-by-Hop Options.
pub const HOP_BY_HOP: u8 = 0;
/// Next header value: Routing.
pub const ROUTING: u8 = 43;
/// Next header value: Fragment.
pub const FRAGMENT: u8 = 44;
/// Next header value: Encapsulating Security Payload. It ends the chain
/// that can be parsed, because what follows is encrypted.
pub const ESP: u8 = 50;
/// Next header value: Authentication Header.
pub const AUTHENTICATION: u8 = 51;
/// Next header value: No Next Header.
pub const NO_NEXT_HEADER: u8 = 59;
/// Next header value: Destination Options.
pub const DESTINATION_OPTIONS: u8 = 60;
/// Next header value: Mobility (RFC 6275).
pub const MOBILITY: u8 = 135;
/// Next header value: Host Identity Protocol (RFC 7401).
pub const HIP: u8 = 139;
/// Next header value: Shim6 (RFC 5533).
pub const SHIM6: u8 = 140;

/// An IPv6 fixed header, decoded into an owned value.
///
/// [`parse`](Self::parse) then [`write`](Self::write) gives back the input
/// bytes exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6Header {
    /// Traffic class: DSCP in the high six bits, ECN in the low two.
    pub traffic_class: u8,
    /// Flow label, 20 bits.
    pub flow_label: u32,
    /// Payload length: everything after the fixed header, extension headers
    /// included.
    pub payload_len: u16,
    /// Type of the first extension header or of the upper-layer header.
    pub next_header: u8,
    /// Hop limit.
    pub hop_limit: u8,
    /// Source address.
    pub src: Ipv6Addr,
    /// Destination address.
    pub dst: Ipv6Addr,
}

impl Default for Ipv6Header {
    /// A header with zero fields, a hop limit of 64 and unspecified
    /// addresses.
    fn default() -> Self {
        Self {
            traffic_class: 0,
            flow_label: 0,
            payload_len: 0,
            next_header: NO_NEXT_HEADER,
            hop_limit: 64,
            src: Ipv6Addr::UNSPECIFIED,
            dst: Ipv6Addr::UNSPECIFIED,
        }
    }
}

impl Ipv6Header {
    /// Parses the fixed header at the start of `buf`. Bytes after it are
    /// ignored.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if `buf` is shorter than 40 bytes, and
    /// [`Error::BadVersion`] if the version is not 6.
    pub fn parse(buf: &[u8]) -> Result<Self, Error> {
        let first = bytes::u32_at(buf, 0)?;
        if first >> 28 != 6 {
            return Err(Error::BadVersion);
        }
        Ok(Self {
            // The shift leaves 8 bits.
            traffic_class: u8::try_from((first >> 20) & 0xFF).map_err(|_| Error::InvalidValue)?,
            flow_label: first & 0x000F_FFFF,
            payload_len: bytes::u16_at(buf, 4)?,
            next_header: bytes::u8_at(buf, 6)?,
            hop_limit: bytes::u8_at(buf, 7)?,
            src: Ipv6Addr::from(bytes::array::<16>(buf, 8)?),
            dst: Ipv6Addr::from(bytes::array::<16>(buf, 24)?),
        })
    }

    /// The DSCP: the high six bits of the traffic class.
    #[must_use]
    pub fn dscp(&self) -> u8 {
        self.traffic_class >> 2
    }

    /// The ECN field: the low two bits of the traffic class.
    #[must_use]
    pub fn ecn(&self) -> u8 {
        self.traffic_class & 0x03
    }

    /// Writes the fixed header to the start of `out` and returns its length,
    /// 40.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `out` is shorter than 40 bytes, and
    /// [`Error::InvalidValue`] if the flow label does not fit 20 bits.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        if self.flow_label > 0x000F_FFFF {
            return Err(Error::InvalidValue);
        }
        let out = bytes::range_mut(out, 0, HEADER_LEN)?;
        let first = (6 << 28) | (u32::from(self.traffic_class) << 20) | self.flow_label;
        bytes::put_u32(out, 0, first)?;
        bytes::put_u16(out, 4, self.payload_len)?;
        bytes::put_u8(out, 6, self.next_header)?;
        bytes::put_u8(out, 7, self.hop_limit)?;
        bytes::put(out, 8, &self.src.octets())?;
        bytes::put(out, 24, &self.dst.octets())?;
        Ok(HEADER_LEN)
    }
}

/// Whether `next_header` names an extension header this crate walks over:
/// Hop-by-Hop, Routing, Fragment, Destination Options, Authentication,
/// Mobility, HIP or Shim6. ESP and No Next Header end the chain.
#[must_use]
pub fn is_extension_header(next_header: u8) -> bool {
    matches!(
        next_header,
        HOP_BY_HOP
            | ROUTING
            | FRAGMENT
            | DESTINATION_OPTIONS
            | AUTHENTICATION
            | MOBILITY
            | HIP
            | SHIM6
    )
}

/// The fields of a Fragment header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FragmentHeader {
    /// Fragment offset in units of 8 bytes.
    pub offset: u16,
    /// The M flag: more fragments follow.
    pub more: bool,
    /// Identification.
    pub identification: u32,
}

impl FragmentHeader {
    /// Whether this is a real fragment. A Fragment header with offset 0 and
    /// M clear is an atomic fragment (RFC 6946): the packet is whole.
    #[must_use]
    pub fn is_fragmented(&self) -> bool {
        self.more || self.offset != 0
    }
}

/// One extension header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtensionHeader<'a> {
    /// The type of this header, as named by the previous next header field.
    pub kind: u8,
    /// Offset of this header from the end of the fixed header.
    pub offset: usize,
    /// The whole header, its next header and length bytes included.
    pub bytes: &'a [u8],
}

impl ExtensionHeader<'_> {
    /// The type of the header that follows.
    #[must_use]
    pub fn next_header(&self) -> u8 {
        self.bytes.first().copied().unwrap_or(NO_NEXT_HEADER)
    }

    /// The decoded fields, if this is a Fragment header.
    #[must_use]
    pub fn fragment(&self) -> Option<FragmentHeader> {
        if self.kind != FRAGMENT {
            return None;
        }
        let off_flags = bytes::u16_at(self.bytes, 2).ok()?;
        Some(FragmentHeader {
            offset: off_flags >> 3,
            more: off_flags & 1 != 0,
            identification: bytes::u32_at(self.bytes, 4).ok()?,
        })
    }
}

/// Iterator over the extension header chain that follows the fixed header.
///
/// Items are `Err` if a header does not fit; the iterator then ends. It
/// also ends at the first header that is not an extension header, and after
/// a Fragment header with a non-zero offset, because what follows it is the
/// middle of the original packet, not a header. Each header is at least 8
/// bytes long, so the walk is bounded by the input length.
#[derive(Debug, Clone)]
pub struct ExtensionHeaders<'a> {
    next: u8,
    data: &'a [u8],
    pos: usize,
    done: bool,
}

impl<'a> ExtensionHeaders<'a> {
    /// Walks the chain in `data`, the bytes after the fixed header, starting
    /// with header type `first`, the fixed header's next header field.
    #[must_use]
    pub fn new(first: u8, data: &'a [u8]) -> Self {
        Self { next: first, data, pos: 0, done: false }
    }

    fn read(&mut self) -> Result<Option<ExtensionHeader<'a>>, Error> {
        if self.done || !is_extension_header(self.next) {
            return Ok(None);
        }
        let len_byte = usize::from(bytes::u8_at(self.data, self.pos + 1)?);
        let len = match self.next {
            FRAGMENT => 8,
            AUTHENTICATION => (len_byte + 2) * 4,
            _ => (len_byte + 1) * 8,
        };
        let header_bytes = bytes::range(self.data, self.pos, len)?;
        let header = ExtensionHeader { kind: self.next, offset: self.pos, bytes: header_bytes };
        self.pos += len;
        self.next = header.next_header();
        if header.fragment().is_some_and(|f| f.offset != 0) {
            self.done = true;
        }
        Ok(Some(header))
    }
}

impl<'a> Iterator for ExtensionHeaders<'a> {
    type Item = Result<ExtensionHeader<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let item = self.read().transpose();
        if matches!(item, Some(Err(_))) {
            self.done = true;
        }
        item
    }
}

/// Where the extension header chain ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ChainEnd {
    /// The upper-layer protocol: the last next header value.
    pub(crate) protocol: u8,
    /// Length of all extension headers.
    pub(crate) len: usize,
    /// The first Fragment header that marks a real fragment.
    pub(crate) fragment: Option<FragmentHeader>,
    /// Offset, from the end of the fixed header, of the final destination
    /// named by a Routing header with segments left.
    pub(crate) final_destination: Option<usize>,
}

/// Walks the whole chain.
pub(crate) fn walk(first: u8, data: &[u8]) -> Result<ChainEnd, Error> {
    let mut iter = ExtensionHeaders::new(first, data);
    let mut end = ChainEnd { protocol: first, len: 0, fragment: None, final_destination: None };
    for header in &mut iter {
        let header = header?;
        end.len = header.offset + header.bytes.len();
        end.protocol = header.next_header();
        if let Some(fragment) = header.fragment()
            && fragment.is_fragmented()
            && end.fragment.is_none()
        {
            end.fragment = Some(fragment);
        }
        if header.kind == ROUTING && end.final_destination.is_none() {
            end.final_destination =
                routing_final_destination(header.bytes).map(|off| header.offset + off);
        }
    }
    Ok(end)
}

/// The offset, within a Routing header, of the final destination, if the
/// header still has segments left. Types 0 and 2 list it last (RFC 8200,
/// section 8.1; RFC 6275); a Segment Routing Header (type 4, RFC 8754)
/// lists it first. Other types leave the Destination Address as the final
/// destination; that is wrong for the RPL Source Route Header (type 3, RFC
/// 6554), whose compressed addresses are not decoded here.
///
/// Also not handled: the Home Address destination option of Mobile IPv6
/// (RFC 6275, section 6.3), which replaces the source address in the
/// pseudo-header. Checksums of such packets come out wrong.
fn routing_final_destination(header: &[u8]) -> Option<usize> {
    let ext_len = usize::from(bytes::u8_at(header, 1).ok()?);
    let routing_type = bytes::u8_at(header, 2).ok()?;
    let segments_left = bytes::u8_at(header, 3).ok()?;
    if segments_left == 0 {
        return None;
    }
    let addresses = ext_len / 2;
    if addresses == 0 {
        return None;
    }
    match routing_type {
        0 | 2 => Some(8 + (addresses - 1) * 16),
        4 => Some(8),
        _ => None,
    }
}
