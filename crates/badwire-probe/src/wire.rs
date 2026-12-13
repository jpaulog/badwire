// SPDX-License-Identifier: MIT OR Apache-2.0
//! The bytes the probe puts on the network.
//!
//! UDP datagrams carry a 28-byte header followed by zero padding up to the
//! requested size. TCP uses length-prefixed frames with a 20-byte header, so an
//! echo server can return them without understanding them. All integers are
//! little-endian.

/// Why decoding a header failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecodeError {
    /// Fewer bytes than the header needs.
    Short,
    /// The magic bytes do not match: not a probe datagram.
    BadMagic,
    /// The kind byte is not one this version knows.
    BadKind,
}

/// What a UDP datagram is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpKind {
    /// A measured packet: `seq` is its sequence number.
    Data,
    /// End of run: `seq` is the number of data packets the sender sent.
    Fin,
}

/// The header of a UDP probe datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UdpHeader {
    /// Data or end of run.
    pub(crate) kind: UdpKind,
    /// Identifies one sender run, so stale datagrams of an earlier run are
    /// told apart.
    pub(crate) session: u32,
    /// Sequence number, or the sent count for [`UdpKind::Fin`].
    pub(crate) seq: u64,
    /// The sender's timestamp, nanoseconds on the clock of `crate::clock`.
    pub(crate) send_ns: u64,
}

/// Size of the UDP header in bytes, and the smallest allowed payload.
pub(crate) const UDP_HEADER_LEN: usize = 28;
const UDP_MAGIC: [u8; 4] = *b"BWPU";

impl UdpHeader {
    /// Writes the header at the start of `buf`, which must hold at least
    /// [`UDP_HEADER_LEN`] bytes. The rest of `buf` is left untouched.
    pub(crate) fn encode(&self, buf: &mut [u8]) {
        buf[0..4].copy_from_slice(&UDP_MAGIC);
        buf[4] = match self.kind {
            UdpKind::Data => 1,
            UdpKind::Fin => 2,
        };
        buf[5..8].fill(0);
        buf[8..12].copy_from_slice(&self.session.to_le_bytes());
        buf[12..20].copy_from_slice(&self.seq.to_le_bytes());
        buf[20..28].copy_from_slice(&self.send_ns.to_le_bytes());
    }

    /// Reads a header from the start of a datagram.
    pub(crate) fn decode(buf: &[u8]) -> Result<Self, DecodeError> {
        if buf.len() < UDP_HEADER_LEN {
            return Err(DecodeError::Short);
        }
        if buf[0..4] != UDP_MAGIC {
            return Err(DecodeError::BadMagic);
        }
        let kind = match buf[4] {
            1 => UdpKind::Data,
            2 => UdpKind::Fin,
            _ => return Err(DecodeError::BadKind),
        };
        Ok(Self {
            kind,
            session: u32::from_le_bytes(array(&buf[8..12])),
            seq: u64::from_le_bytes(array(&buf[12..20])),
            send_ns: u64::from_le_bytes(array(&buf[20..28])),
        })
    }
}

/// Size of a TCP frame header: length, sequence number and timestamp.
pub(crate) const TCP_HEADER_LEN: usize = 20;

/// The header of a TCP probe frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TcpHeader {
    /// Total frame length in bytes, header included.
    pub(crate) len: u32,
    /// Sequence number of the frame.
    pub(crate) seq: u64,
    /// The sender's timestamp, nanoseconds on the clock of `crate::clock`.
    pub(crate) send_ns: u64,
}

impl TcpHeader {
    /// Writes the header at the start of `buf` (at least [`TCP_HEADER_LEN`]).
    pub(crate) fn encode(&self, buf: &mut [u8]) {
        buf[0..4].copy_from_slice(&self.len.to_le_bytes());
        buf[4..12].copy_from_slice(&self.seq.to_le_bytes());
        buf[12..20].copy_from_slice(&self.send_ns.to_le_bytes());
    }

    /// Reads a header from exactly [`TCP_HEADER_LEN`] bytes.
    pub(crate) fn decode(buf: &[u8; TCP_HEADER_LEN]) -> Self {
        Self {
            len: u32::from_le_bytes(array(&buf[0..4])),
            seq: u64::from_le_bytes(array(&buf[4..12])),
            send_ns: u64::from_le_bytes(array(&buf[12..20])),
        }
    }
}

/// Copies a slice of known length into an array. The callers pass slices cut
/// to the right length, so the fallback of zeros is never used.
fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    if bytes.len() == N {
        out.copy_from_slice(bytes);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_header_round_trips() {
        let header = UdpHeader { kind: UdpKind::Data, session: 0xdead_beef, seq: 42, send_ns: 7 };
        let mut buf = [0xaa; 64];
        header.encode(&mut buf);
        assert_eq!(UdpHeader::decode(&buf), Ok(header));
        assert_eq!(buf[UDP_HEADER_LEN], 0xaa, "bytes past the header are untouched");
        let fin = UdpHeader { kind: UdpKind::Fin, ..header };
        fin.encode(&mut buf);
        assert_eq!(UdpHeader::decode(&buf[..UDP_HEADER_LEN]), Ok(fin));
    }

    #[test]
    fn udp_decode_rejects_bad_input() {
        let mut buf = [0u8; UDP_HEADER_LEN];
        let header = UdpHeader { kind: UdpKind::Data, session: 1, seq: 1, send_ns: 1 };
        header.encode(&mut buf);
        assert_eq!(UdpHeader::decode(&buf[..27]), Err(DecodeError::Short));
        let mut bad = buf;
        bad[0] = b'X';
        assert_eq!(UdpHeader::decode(&bad), Err(DecodeError::BadMagic));
        let mut bad = buf;
        bad[4] = 9;
        assert_eq!(UdpHeader::decode(&bad), Err(DecodeError::BadKind));
        assert_eq!(UdpHeader::decode(&[]), Err(DecodeError::Short));
    }

    #[test]
    fn tcp_header_round_trips() {
        let header = TcpHeader { len: 1_000, seq: u64::MAX, send_ns: 12_345 };
        let mut buf = [0u8; TCP_HEADER_LEN];
        header.encode(&mut buf);
        assert_eq!(TcpHeader::decode(&buf), header);
    }
}
