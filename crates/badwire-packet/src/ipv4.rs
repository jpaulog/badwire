// SPDX-License-Identifier: MIT OR Apache-2.0
//! The IPv4 header and its options (RFC 791).

use core::net::Ipv4Addr;

use crate::options::{RawOptions, validate};
use crate::{Error, HeaderOptions, bytes, checksum};

/// Length of an IPv4 header without options.
pub const MIN_HEADER_LEN: usize = 20;
/// Length of an IPv4 header with the most options (IHL 15).
pub const MAX_HEADER_LEN: usize = 60;

/// Option kind: End of Option List.
pub const OPTION_EOL: u8 = 0;
/// Option kind: No Operation.
pub const OPTION_NOP: u8 = 1;
/// Option kind: Record Route.
pub const OPTION_RECORD_ROUTE: u8 = 7;
/// Option kind: Loose Source and Record Route.
pub const OPTION_LSRR: u8 = 131;
/// Option kind: Strict Source and Record Route.
pub const OPTION_SSRR: u8 = 137;

/// Offset of the header checksum field.
pub(crate) const CHECKSUM_OFFSET: usize = 10;

/// An IPv4 header, decoded into an owned value.
///
/// [`parse`](Self::parse) then [`write`](Self::write) gives back the input
/// bytes exactly, the checksum field and option padding included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Header {
    /// Differentiated Services Code Point, 0 to 63.
    pub dscp: u8,
    /// Explicit Congestion Notification, 0 to 3.
    pub ecn: u8,
    /// Total length of the packet, header included.
    pub total_len: u16,
    /// Identification field.
    pub identification: u16,
    /// The reserved flag bit, which must be zero on the wire.
    pub reserved_flag: bool,
    /// Don't Fragment.
    pub dont_fragment: bool,
    /// More Fragments.
    pub more_fragments: bool,
    /// Fragment offset in units of 8 bytes, 0 to 8191.
    pub fragment_offset: u16,
    /// Time to live.
    pub ttl: u8,
    /// Protocol of the payload.
    pub protocol: u8,
    /// Header checksum as stored. Parsing does not check it.
    pub checksum: u16,
    /// Source address.
    pub src: Ipv4Addr,
    /// Destination address.
    pub dst: Ipv4Addr,
    /// Options, padding included.
    pub options: HeaderOptions,
}

impl Default for Ipv4Header {
    /// A header with zero fields, a TTL of 64, unspecified addresses and no
    /// options.
    fn default() -> Self {
        Self {
            dscp: 0,
            ecn: 0,
            total_len: 0,
            identification: 0,
            reserved_flag: false,
            dont_fragment: false,
            more_fragments: false,
            fragment_offset: 0,
            ttl: 64,
            protocol: 0,
            checksum: 0,
            src: Ipv4Addr::UNSPECIFIED,
            dst: Ipv4Addr::UNSPECIFIED,
            options: HeaderOptions::EMPTY,
        }
    }
}

impl Ipv4Header {
    /// Parses the header at the start of `buf`. Bytes after the header are
    /// ignored.
    ///
    /// # Errors
    ///
    /// - [`Error::Truncated`] if `buf` is shorter than the header.
    /// - [`Error::BadVersion`] if the version is not 4.
    /// - [`Error::BadHeaderLength`] if IHL is below 5.
    /// - [`Error::BadLength`] if the total length is below the header length.
    /// - [`Error::BadOption`] if an option is malformed.
    pub fn parse(buf: &[u8]) -> Result<Self, Error> {
        let fixed: [u8; MIN_HEADER_LEN] = bytes::array(buf, 0)?;
        let [
            vihl,
            tos,
            tl0,
            tl1,
            id0,
            id1,
            ff0,
            ff1,
            ttl,
            protocol,
            c0,
            c1,
            s0,
            s1,
            s2,
            s3,
            d0,
            d1,
            d2,
            d3,
        ] = fixed;
        if vihl >> 4 != 4 {
            return Err(Error::BadVersion);
        }
        let header_len = usize::from(vihl & 0x0F) * 4;
        if header_len < MIN_HEADER_LEN {
            return Err(Error::BadHeaderLength);
        }
        let option_bytes = bytes::range(buf, MIN_HEADER_LEN, header_len - MIN_HEADER_LEN)?;
        let total_len = u16::from_be_bytes([tl0, tl1]);
        if usize::from(total_len) < header_len {
            return Err(Error::BadLength);
        }
        validate(option_bytes)?;
        let flags_frag = u16::from_be_bytes([ff0, ff1]);
        Ok(Self {
            dscp: tos >> 2,
            ecn: tos & 0x03,
            total_len,
            identification: u16::from_be_bytes([id0, id1]),
            reserved_flag: flags_frag & 0x8000 != 0,
            dont_fragment: flags_frag & 0x4000 != 0,
            more_fragments: flags_frag & 0x2000 != 0,
            fragment_offset: flags_frag & 0x1FFF,
            ttl,
            protocol,
            checksum: u16::from_be_bytes([c0, c1]),
            src: Ipv4Addr::new(s0, s1, s2, s3),
            dst: Ipv4Addr::new(d0, d1, d2, d3),
            options: HeaderOptions::new(option_bytes)?,
        })
    }

    /// Length of the header, options included.
    #[must_use]
    pub fn header_len(&self) -> usize {
        MIN_HEADER_LEN + self.options.len()
    }

    /// Whether this packet is a fragment: More Fragments is set or the
    /// fragment offset is not zero.
    #[must_use]
    pub fn is_fragment(&self) -> bool {
        self.more_fragments || self.fragment_offset != 0
    }

    /// The options, one at a time.
    #[must_use]
    pub fn options_iter(&self) -> Ipv4Options<'_> {
        Ipv4Options::new(self.options.as_slice())
    }

    /// Writes the header to the start of `out` with the checksum field as
    /// stored in [`checksum`](Self::checksum), and returns its length. Use
    /// [`fill_checksum`] afterwards to set a correct checksum.
    ///
    /// # Errors
    ///
    /// - [`Error::BufferTooSmall`] if `out` is shorter than the header.
    /// - [`Error::InvalidValue`] if `dscp`, `ecn` or `fragment_offset` does
    ///   not fit its field.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        if self.dscp > 63 || self.ecn > 3 || self.fragment_offset > 0x1FFF {
            return Err(Error::InvalidValue);
        }
        let header_len = self.header_len();
        let ihl = u8::try_from(header_len / 4).map_err(|_| Error::InvalidValue)?;
        let mut flags_frag = self.fragment_offset;
        if self.reserved_flag {
            flags_frag |= 0x8000;
        }
        if self.dont_fragment {
            flags_frag |= 0x4000;
        }
        if self.more_fragments {
            flags_frag |= 0x2000;
        }
        let out = bytes::range_mut(out, 0, header_len)?;
        bytes::put_u8(out, 0, 0x40 | ihl)?;
        bytes::put_u8(out, 1, (self.dscp << 2) | self.ecn)?;
        bytes::put_u16(out, 2, self.total_len)?;
        bytes::put_u16(out, 4, self.identification)?;
        bytes::put_u16(out, 6, flags_frag)?;
        bytes::put_u8(out, 8, self.ttl)?;
        bytes::put_u8(out, 9, self.protocol)?;
        bytes::put_u16(out, CHECKSUM_OFFSET, self.checksum)?;
        bytes::put(out, 12, &self.src.octets())?;
        bytes::put(out, 16, &self.dst.octets())?;
        bytes::put(out, MIN_HEADER_LEN, self.options.as_slice())?;
        Ok(header_len)
    }
}

/// Computes the checksum of an IPv4 header, treating its checksum field as
/// zero. `header` holds the header and may continue past it; the IHL field
/// gives the header's length.
///
/// # Errors
///
/// [`Error::Truncated`] if `header` is shorter than its IHL says, and
/// [`Error::BadHeaderLength`] if IHL is below 5.
pub fn header_checksum(header: &[u8]) -> Result<u16, Error> {
    let header_len = header_len_of(header)?;
    let mut acc = checksum::Accumulator::new();
    acc.add_bytes(bytes::range(header, 0, CHECKSUM_OFFSET)?);
    acc.add_bytes(bytes::range(header, CHECKSUM_OFFSET + 2, header_len - CHECKSUM_OFFSET - 2)?);
    Ok(acc.checksum())
}

/// Sets the checksum field of the IPv4 header at the start of `header`.
///
/// # Errors
///
/// As for [`header_checksum`].
pub fn fill_checksum(header: &mut [u8]) -> Result<(), Error> {
    let sum = header_checksum(header)?;
    bytes::put_u16(header, CHECKSUM_OFFSET, sum)
}

/// The header length given by the IHL field of `header`, checked against
/// its length.
fn header_len_of(header: &[u8]) -> Result<usize, Error> {
    let header_len = usize::from(bytes::u8_at(header, 0)? & 0x0F) * 4;
    if header_len < MIN_HEADER_LEN {
        return Err(Error::BadHeaderLength);
    }
    if header.len() < header_len {
        return Err(Error::Truncated);
    }
    Ok(header_len)
}

/// One IPv4 option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Option<'a> {
    /// The option kind (type) byte.
    pub kind: u8,
    /// The bytes after the kind and length bytes. Empty for a NOP.
    pub data: &'a [u8],
}

/// Iterator over IPv4 options. It stops at End of Option List, at the end of
/// the bytes, or at the first malformed option.
#[derive(Debug, Clone)]
pub struct Ipv4Options<'a>(RawOptions<'a>);

impl<'a> Ipv4Options<'a> {
    /// Walks raw option bytes, such as [`HeaderOptions::as_slice`].
    #[must_use]
    pub fn new(options: &'a [u8]) -> Self {
        Self(RawOptions::new(options))
    }
}

impl<'a> Iterator for Ipv4Options<'a> {
    type Item = Ipv4Option<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|raw| Ipv4Option { kind: raw.kind, data: raw.data })
    }
}

/// Finds the final destination of a source-routed packet: the offset, within
/// the option bytes, of the last address of an LSRR or SSRR option whose
/// route is not yet used up. The sender computes the TCP and UDP
/// pseudo-header with that address, as Linux does, and it is still the
/// final destination at every hop until the route is used up.
pub(crate) fn source_route_final_destination(options: &[u8]) -> Option<usize> {
    RawOptions::new(options).filter(|o| o.kind == OPTION_LSRR || o.kind == OPTION_SSRR).find_map(
        |o| {
            // data = pointer byte, then the route addresses.
            let (&pointer, route) = o.data.split_first()?;
            let option_len = o.data.len() + 2;
            let addresses = route.len() / 4;
            if addresses == 0 || usize::from(pointer) > option_len {
                return None;
            }
            Some(o.offset + 3 + (addresses - 1) * 4)
        },
    )
}
