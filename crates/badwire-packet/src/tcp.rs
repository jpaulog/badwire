// SPDX-License-Identifier: MIT OR Apache-2.0
//! The TCP header and its options (RFC 9293).

use crate::options::{RawOptions, validate};
use crate::{Error, HeaderOptions, bytes};

/// Length of a TCP header without options.
pub const MIN_HEADER_LEN: usize = 20;
/// Length of a TCP header with the most options (data offset 15).
pub const MAX_HEADER_LEN: usize = 60;

/// Flag bit FIN, in [`TcpHeader::flags`].
pub const FIN: u16 = 0x001;
/// Flag bit SYN.
pub const SYN: u16 = 0x002;
/// Flag bit RST.
pub const RST: u16 = 0x004;
/// Flag bit PSH.
pub const PSH: u16 = 0x008;
/// Flag bit ACK.
pub const ACK: u16 = 0x010;
/// Flag bit URG.
pub const URG: u16 = 0x020;
/// Flag bit ECE.
pub const ECE: u16 = 0x040;
/// Flag bit CWR.
pub const CWR: u16 = 0x080;
/// Flag bit AE (Accurate ECN), formerly NS (RFC 3540).
pub const AE: u16 = 0x100;

/// Option kind: End of Option List.
pub const OPTION_EOL: u8 = 0;
/// Option kind: No Operation.
pub const OPTION_NOP: u8 = 1;
/// Option kind: Maximum Segment Size.
pub const OPTION_MSS: u8 = 2;
/// Option kind: Window Scale (RFC 7323).
pub const OPTION_WINDOW_SCALE: u8 = 3;
/// Option kind: SACK Permitted (RFC 2018).
pub const OPTION_SACK_PERMITTED: u8 = 4;
/// Option kind: SACK (RFC 2018).
pub const OPTION_SACK: u8 = 5;
/// Option kind: Timestamps (RFC 7323).
pub const OPTION_TIMESTAMPS: u8 = 8;

/// Offset of the window field.
pub(crate) const WINDOW_OFFSET: usize = 14;
/// Offset of the checksum field.
pub(crate) const CHECKSUM_OFFSET: usize = 16;

/// A TCP header, decoded into an owned value.
///
/// [`parse`](Self::parse) then [`write`](Self::write) gives back the input
/// bytes exactly, the reserved bits and option padding included.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct TcpHeader {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Sequence number.
    pub seq: u32,
    /// Acknowledgment number.
    pub ack: u32,
    /// The 12 bits after the data offset: three reserved bits, then AE, CWR,
    /// ECE, URG, ACK, PSH, RST, SYN and FIN. See [`SYN`] and the other flag
    /// constants.
    pub flags: u16,
    /// Window.
    pub window: u16,
    /// Checksum as stored. Parsing does not check it.
    pub checksum: u16,
    /// Urgent pointer.
    pub urgent_ptr: u16,
    /// Options, padding included.
    pub options: HeaderOptions,
}

impl TcpHeader {
    /// Parses the header at the start of `buf`. Bytes after the header are
    /// ignored.
    ///
    /// # Errors
    ///
    /// - [`Error::Truncated`] if `buf` is shorter than the header.
    /// - [`Error::BadHeaderLength`] if the data offset is below 5.
    /// - [`Error::BadOption`] if an option is malformed.
    pub fn parse(buf: &[u8]) -> Result<Self, Error> {
        let fixed: [u8; MIN_HEADER_LEN] = bytes::array(buf, 0)?;
        let [s0, s1, d0, d1, q0, q1, q2, q3, a0, a1, a2, a3, off, fl, w0, w1, c0, c1, u0, u1] =
            fixed;
        let header_len = usize::from(off >> 4) * 4;
        if header_len < MIN_HEADER_LEN {
            return Err(Error::BadHeaderLength);
        }
        let option_bytes = bytes::range(buf, MIN_HEADER_LEN, header_len - MIN_HEADER_LEN)?;
        validate(option_bytes)?;
        Ok(Self {
            src_port: u16::from_be_bytes([s0, s1]),
            dst_port: u16::from_be_bytes([d0, d1]),
            seq: u32::from_be_bytes([q0, q1, q2, q3]),
            ack: u32::from_be_bytes([a0, a1, a2, a3]),
            flags: u16::from_be_bytes([off & 0x0F, fl]),
            window: u16::from_be_bytes([w0, w1]),
            checksum: u16::from_be_bytes([c0, c1]),
            urgent_ptr: u16::from_be_bytes([u0, u1]),
            options: HeaderOptions::new(option_bytes)?,
        })
    }

    /// Length of the header, options included.
    #[must_use]
    pub fn header_len(&self) -> usize {
        MIN_HEADER_LEN + self.options.len()
    }

    /// Whether every bit of `flag` is set.
    #[must_use]
    pub fn has(&self, flag: u16) -> bool {
        self.flags & flag == flag
    }

    /// The options, one at a time.
    #[must_use]
    pub fn options_iter(&self) -> TcpOptions<'_> {
        TcpOptions::new(self.options.as_slice())
    }

    /// The value of the first well-formed MSS option, if there is one.
    #[must_use]
    pub fn mss(&self) -> Option<u16> {
        self.options_iter().find_map(|o| match o {
            TcpOption::Mss(mss) => Some(mss),
            _ => None,
        })
    }

    /// Writes the header to the start of `out` with the checksum field as
    /// stored, and returns its length.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `out` is shorter than the header, and
    /// [`Error::InvalidValue`] if `flags` uses more than 12 bits.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        if self.flags > 0x0FFF {
            return Err(Error::InvalidValue);
        }
        let header_len = self.header_len();
        let data_offset = u16::try_from(header_len / 4).map_err(|_| Error::InvalidValue)?;
        let out = bytes::range_mut(out, 0, header_len)?;
        bytes::put_u16(out, 0, self.src_port)?;
        bytes::put_u16(out, 2, self.dst_port)?;
        bytes::put_u32(out, 4, self.seq)?;
        bytes::put_u32(out, 8, self.ack)?;
        bytes::put_u16(out, 12, (data_offset << 12) | self.flags)?;
        bytes::put_u16(out, WINDOW_OFFSET, self.window)?;
        bytes::put_u16(out, CHECKSUM_OFFSET, self.checksum)?;
        bytes::put_u16(out, 18, self.urgent_ptr)?;
        bytes::put(out, MIN_HEADER_LEN, self.options.as_slice())?;
        Ok(header_len)
    }
}

/// One TCP option. Known kinds with the wrong length come back as
/// [`Unknown`](TcpOption::Unknown).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpOption<'a> {
    /// No Operation.
    Nop,
    /// Maximum Segment Size.
    Mss(u16),
    /// Window Scale shift count.
    WindowScale(u8),
    /// SACK Permitted.
    SackPermitted,
    /// SACK blocks: pairs of left and right edges, 8 bytes each.
    Sack(&'a [u8]),
    /// Timestamps.
    Timestamps {
        /// TSval.
        value: u32,
        /// TSecr.
        echo_reply: u32,
    },
    /// Any other option, or a known kind with an unexpected length.
    Unknown {
        /// The kind byte.
        kind: u8,
        /// The bytes after the kind and length bytes.
        data: &'a [u8],
    },
}

/// Iterator over TCP options. It stops at End of Option List, at the end
/// of the bytes, or at the first malformed option.
#[derive(Debug, Clone)]
pub struct TcpOptions<'a>(RawOptions<'a>);

impl<'a> TcpOptions<'a> {
    /// Walks raw option bytes, such as [`HeaderOptions::as_slice`].
    #[must_use]
    pub fn new(options: &'a [u8]) -> Self {
        Self(RawOptions::new(options))
    }
}

impl<'a> Iterator for TcpOptions<'a> {
    type Item = TcpOption<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let raw = self.0.next()?;
        Some(decode(raw.kind, raw.data))
    }
}

fn decode(kind: u8, data: &[u8]) -> TcpOption<'_> {
    match (kind, data) {
        (OPTION_NOP, []) => TcpOption::Nop,
        (OPTION_MSS, &[a, b]) => TcpOption::Mss(u16::from_be_bytes([a, b])),
        (OPTION_WINDOW_SCALE, &[shift]) => TcpOption::WindowScale(shift),
        (OPTION_SACK_PERMITTED, []) => TcpOption::SackPermitted,
        (OPTION_SACK, blocks) if !blocks.is_empty() && blocks.len() % 8 == 0 => {
            TcpOption::Sack(blocks)
        }
        (OPTION_TIMESTAMPS, &[v0, v1, v2, v3, e0, e1, e2, e3]) => TcpOption::Timestamps {
            value: u32::from_be_bytes([v0, v1, v2, v3]),
            echo_reply: u32::from_be_bytes([e0, e1, e2, e3]),
        },
        _ => TcpOption::Unknown { kind, data },
    }
}

/// Finds the first well-formed MSS option in raw option bytes and returns
/// the offset, within them, of its 16-bit value.
pub(crate) fn mss_value_offset(options: &[u8]) -> Option<usize> {
    RawOptions::new(options)
        .find(|o| o.kind == OPTION_MSS && o.data.len() == 2)
        .map(|o| o.offset + 2)
}
