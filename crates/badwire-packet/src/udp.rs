// SPDX-License-Identifier: MIT OR Apache-2.0
//! The UDP header (RFC 768).

use crate::{Error, bytes};

/// Length of the UDP header.
pub const HEADER_LEN: usize = 8;

/// Offset of the length field.
pub(crate) const LENGTH_OFFSET: usize = 4;
/// Offset of the checksum field.
pub(crate) const CHECKSUM_OFFSET: usize = 6;

/// A UDP header, decoded into an owned value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct UdpHeader {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Length of the header and data.
    pub length: u16,
    /// Checksum as stored. Over IPv4, zero means the sender computed none.
    pub checksum: u16,
}

impl UdpHeader {
    /// Parses the header at the start of `buf`. The length field is not
    /// checked against `buf` here; [`IpPacket`](crate::IpPacket) does that.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if `buf` is shorter than 8 bytes.
    pub fn parse(buf: &[u8]) -> Result<Self, Error> {
        let [s0, s1, d0, d1, l0, l1, c0, c1] = bytes::array::<HEADER_LEN>(buf, 0)?;
        Ok(Self {
            src_port: u16::from_be_bytes([s0, s1]),
            dst_port: u16::from_be_bytes([d0, d1]),
            length: u16::from_be_bytes([l0, l1]),
            checksum: u16::from_be_bytes([c0, c1]),
        })
    }

    /// Writes the header to the start of `out` and returns its length, 8.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `out` is shorter than 8 bytes.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        let out = bytes::range_mut(out, 0, HEADER_LEN)?;
        bytes::put_u16(out, 0, self.src_port)?;
        bytes::put_u16(out, 2, self.dst_port)?;
        bytes::put_u16(out, LENGTH_OFFSET, self.length)?;
        bytes::put_u16(out, CHECKSUM_OFFSET, self.checksum)?;
        Ok(HEADER_LEN)
    }
}
