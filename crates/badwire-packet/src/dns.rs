// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reading the question of a DNS message and building a minimal response
//! (RFC 1035).
//!
//! Functions here take a DNS message: a UDP payload, or a TCP payload after
//! its two-byte length prefix, which [`tcp_message`] strips.
//!
//! Name compression is loop-safe: a compression pointer must point strictly
//! before the label sequence it ends, so every jump moves backwards, and a
//! name may follow at most [`MAX_POINTERS`] pointers.

use core::fmt;

use crate::{Error, bytes};

/// Length of the DNS header.
pub const HEADER_LEN: usize = 12;
/// The longest name in wire format, the root label included (RFC 1035,
/// section 2.3.4).
pub const MAX_NAME_LEN: usize = 255;
/// The longest label.
pub const MAX_LABEL_LEN: usize = 63;
/// The most compression pointers one name may follow.
pub const MAX_POINTERS: usize = 127;

/// Response code: no error.
pub const RCODE_NOERROR: u8 = 0;
/// Response code: format error.
pub const RCODE_FORMERR: u8 = 1;
/// Response code: server failure.
pub const RCODE_SERVFAIL: u8 = 2;
/// Response code: name error, the name does not exist.
pub const RCODE_NXDOMAIN: u8 = 3;
/// Response code: not implemented.
pub const RCODE_NOTIMP: u8 = 4;
/// Response code: refused.
pub const RCODE_REFUSED: u8 = 5;

/// Query type A.
pub const TYPE_A: u16 = 1;
/// Query type NS.
pub const TYPE_NS: u16 = 2;
/// Query type CNAME.
pub const TYPE_CNAME: u16 = 5;
/// Query type SOA.
pub const TYPE_SOA: u16 = 6;
/// Query type PTR.
pub const TYPE_PTR: u16 = 12;
/// Query type MX.
pub const TYPE_MX: u16 = 15;
/// Query type TXT.
pub const TYPE_TXT: u16 = 16;
/// Query type AAAA.
pub const TYPE_AAAA: u16 = 28;
/// Query type SRV.
pub const TYPE_SRV: u16 = 33;
/// Query type SVCB.
pub const TYPE_SVCB: u16 = 64;
/// Query type HTTPS.
pub const TYPE_HTTPS: u16 = 65;
/// Query type ANY.
pub const TYPE_ANY: u16 = 255;
/// Class IN.
pub const CLASS_IN: u16 = 1;

const FLAG_QR: u16 = 0x8000;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;

/// The DNS message header.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct DnsHeader {
    /// Message ID.
    pub id: u16,
    /// QR, opcode, AA, TC, RD, RA, Z, AD, CD and the response code.
    pub flags: u16,
    /// Number of questions.
    pub question_count: u16,
    /// Number of answer records.
    pub answer_count: u16,
    /// Number of authority records.
    pub authority_count: u16,
    /// Number of additional records.
    pub additional_count: u16,
}

impl DnsHeader {
    /// Parses the header at the start of `msg`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if `msg` is shorter than 12 bytes.
    pub fn parse(msg: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            id: bytes::u16_at(msg, 0)?,
            flags: bytes::u16_at(msg, 2)?,
            question_count: bytes::u16_at(msg, 4)?,
            answer_count: bytes::u16_at(msg, 6)?,
            authority_count: bytes::u16_at(msg, 8)?,
            additional_count: bytes::u16_at(msg, 10)?,
        })
    }

    /// Writes the header to the start of `out` and returns its length, 12.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `out` is shorter than 12 bytes.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        let out = bytes::range_mut(out, 0, HEADER_LEN)?;
        bytes::put_u16(out, 0, self.id)?;
        bytes::put_u16(out, 2, self.flags)?;
        bytes::put_u16(out, 4, self.question_count)?;
        bytes::put_u16(out, 6, self.answer_count)?;
        bytes::put_u16(out, 8, self.authority_count)?;
        bytes::put_u16(out, 10, self.additional_count)?;
        Ok(HEADER_LEN)
    }

    /// Whether QR is set: the message is a response.
    #[must_use]
    pub fn is_response(&self) -> bool {
        self.flags & FLAG_QR != 0
    }

    /// The opcode, 0 for a standard query.
    #[must_use]
    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0x0F).to_be_bytes()[1]
    }

    /// Whether TC is set: the message was truncated.
    #[must_use]
    pub fn truncated(&self) -> bool {
        self.flags & FLAG_TC != 0
    }

    /// Whether RD is set: recursion desired.
    #[must_use]
    pub fn recursion_desired(&self) -> bool {
        self.flags & FLAG_RD != 0
    }

    /// The response code in the header, 0 to 15.
    #[must_use]
    pub fn rcode(&self) -> u8 {
        (self.flags & 0x000F).to_be_bytes()[1]
    }
}

/// A domain name, decompressed into wire format: length-prefixed labels
/// ending with the empty root label. Stored inline, at most 255 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DnsName {
    // Bytes past `len` are always zero.
    wire: [u8; MAX_NAME_LEN],
    len: u8,
}

impl DnsName {
    /// The root name, `.`.
    pub const ROOT: Self = Self { wire: [0; MAX_NAME_LEN], len: 1 };

    /// The name in uncompressed wire format, the root label included.
    #[must_use]
    pub fn as_wire(&self) -> &[u8] {
        self.wire.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// The labels, from the leftmost; the root label is not included.
    #[must_use]
    pub fn labels(&self) -> Labels<'_> {
        Labels { rest: self.as_wire() }
    }

    /// Whether both names are equal, ignoring ASCII case as DNS does
    /// (RFC 4343).
    #[must_use]
    pub fn eq_ignore_ascii_case(&self, other: &Self) -> bool {
        self.as_wire().eq_ignore_ascii_case(other.as_wire())
    }

    /// Appends one label. The caller checks the label's length.
    fn push_label(&mut self, label: &[u8]) -> Result<(), Error> {
        let start = usize::from(self.len);
        // Leave room for the root label.
        let end = start + 1 + label.len();
        if end >= MAX_NAME_LEN {
            return Err(Error::BadDnsName);
        }
        let length = u8::try_from(label.len()).map_err(|_| Error::BadDnsName)?;
        bytes::put_u8(&mut self.wire, start, length)?;
        bytes::put(&mut self.wire, start + 1, label)?;
        self.len = u8::try_from(end).map_err(|_| Error::BadDnsName)?;
        Ok(())
    }

    /// Appends the root label.
    fn finish(&mut self) -> Result<(), Error> {
        let start = usize::from(self.len);
        bytes::put_u8(&mut self.wire, start, 0).map_err(|_| Error::BadDnsName)?;
        self.len = u8::try_from(start + 1).map_err(|_| Error::BadDnsName)?;
        Ok(())
    }
}

impl fmt::Display for DnsName {
    /// Writes the name in presentation format without the trailing dot, or
    /// `.` for the root. Dots and backslashes inside labels are escaped with
    /// a backslash, and bytes outside printable ASCII as `\DDD`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for label in self.labels() {
            if !first {
                f.write_str(".")?;
            }
            first = false;
            for &byte in label {
                match byte {
                    b'.' | b'\\' => write!(f, "\\{}", char::from(byte))?,
                    0x21..=0x7E => write!(f, "{}", char::from(byte))?,
                    _ => write!(f, "\\{byte:03}")?,
                }
            }
        }
        if first {
            f.write_str(".")?;
        }
        Ok(())
    }
}

impl fmt::Debug for DnsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DnsName({self})")
    }
}

/// Iterator over the labels of a [`DnsName`].
#[derive(Debug, Clone)]
pub struct Labels<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Labels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        let (&len, tail) = self.rest.split_first()?;
        if len == 0 {
            self.rest = &[];
            return None;
        }
        let label = tail.get(..usize::from(len))?;
        self.rest = tail.get(usize::from(len)..).unwrap_or(&[]);
        Some(label)
    }
}

/// Reads the possibly compressed name at `offset` in `msg`. Returns the
/// name and the offset just after it in the message, which for a
/// compressed name is after its first pointer.
///
/// # Errors
///
/// - [`Error::Truncated`] if the name runs past the end of `msg`.
/// - [`Error::BadDnsName`] for a label type other than a plain label or a
///   pointer, or a name longer than 255 bytes.
/// - [`Error::DnsPointerLoop`] for a pointer that does not point strictly
///   before the label sequence it ends, or more than [`MAX_POINTERS`]
///   pointers.
pub fn read_name(msg: &[u8], offset: usize) -> Result<(DnsName, usize), Error> {
    let mut name = DnsName { wire: [0; MAX_NAME_LEN], len: 0 };
    let mut pos = offset;
    // Start of the label sequence being read: a pointer must point before it.
    let mut sequence_start = offset;
    let mut end = None;
    let mut pointers = 0;
    loop {
        let len = bytes::u8_at(msg, pos)?;
        match len >> 6 {
            0b00 if len == 0 => {
                name.finish()?;
                return Ok((name, end.unwrap_or(pos + 1)));
            }
            0b00 => {
                let label = bytes::range(msg, pos + 1, usize::from(len))?;
                name.push_label(label)?;
                pos += 1 + usize::from(len);
            }
            0b11 => {
                let target = usize::from(bytes::u16_at(msg, pos)? & 0x3FFF);
                pointers += 1;
                if target >= sequence_start || pointers > MAX_POINTERS {
                    return Err(Error::DnsPointerLoop);
                }
                end.get_or_insert(pos + 2);
                pos = target;
                sequence_start = target;
            }
            _ => return Err(Error::BadDnsName),
        }
    }
}

/// The first question of a DNS message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DnsQuestion {
    /// The queried name.
    pub name: DnsName,
    /// The query type, such as [`TYPE_A`].
    pub qtype: u16,
    /// The query class, normally [`CLASS_IN`].
    pub qclass: u16,
}

/// Reads the first question of a query or a response.
///
/// # Errors
///
/// [`Error::NoDnsQuestion`] if the question count is zero, and any error of
/// [`DnsHeader::parse`] or [`read_name`].
pub fn parse_question(msg: &[u8]) -> Result<DnsQuestion, Error> {
    let header = DnsHeader::parse(msg)?;
    if header.question_count == 0 {
        return Err(Error::NoDnsQuestion);
    }
    let (name, end) = read_name(msg, HEADER_LEN)?;
    Ok(DnsQuestion { name, qtype: bytes::u16_at(msg, end)?, qclass: bytes::u16_at(msg, end + 2)? })
}

/// Builds a minimal response to `msg` with response code `rcode` and writes
/// it to the start of `out`, returning its length.
///
/// The response keeps the ID, the opcode and the RD and CD bits of `msg`;
/// sets QR and RA; clears AA, TC and AD; and carries the first question,
/// uncompressed, with no answer, authority or additional records. `msg` may
/// be a query or a response.
///
/// # Errors
///
/// - [`Error::InvalidValue`] if `rcode` is above 15; larger codes need EDNS.
/// - [`Error::BufferTooSmall`] if `out` is too short.
/// - Any error of [`parse_question`].
pub fn build_response(msg: &[u8], rcode: u8, out: &mut [u8]) -> Result<usize, Error> {
    if rcode > 15 {
        return Err(Error::InvalidValue);
    }
    let request = DnsHeader::parse(msg)?;
    let question = parse_question(msg)?;
    // Opcode (bits 11-14), RD and CD (0x0010) come from the request.
    let kept = request.flags & (0x7800 | FLAG_RD | 0x0010);
    let header = DnsHeader {
        id: request.id,
        flags: FLAG_QR | kept | FLAG_RA | u16::from(rcode),
        question_count: 1,
        answer_count: 0,
        authority_count: 0,
        additional_count: 0,
    };
    let mut pos = header.write(out)?;
    let name = question.name.as_wire();
    bytes::put(out, pos, name)?;
    pos += name.len();
    bytes::put_u16(out, pos, question.qtype)?;
    bytes::put_u16(out, pos + 2, question.qclass)?;
    Ok(pos + 4)
}

/// Returns the first DNS message in a TCP payload, after its two-byte
/// length prefix (RFC 1035, section 4.2.2).
///
/// # Errors
///
/// [`Error::Truncated`] if the payload is shorter than the prefix says: the
/// message continues in a later segment.
pub fn tcp_message(payload: &[u8]) -> Result<&[u8], Error> {
    let len = usize::from(bytes::u16_at(payload, 0)?);
    bytes::range(payload, 2, len)
}
