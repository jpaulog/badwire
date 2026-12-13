// SPDX-License-Identifier: MIT OR Apache-2.0
//! The Internet checksum (RFC 1071), the TCP, UDP and ICMPv6 pseudo-headers
//! and incremental update (RFC 1624).
//!
//! A checksum is the ones' complement of the ones' complement sum of 16-bit
//! big-endian words. [`Accumulator`] builds that sum over any number of byte
//! slices, keeping track of odd lengths so slices can be split anywhere.

use core::net::{Ipv4Addr, Ipv6Addr};

/// A running ones' complement sum.
///
/// Bytes added at an even offset of the checksummed region are the high
/// byte of a word. After an odd-length slice the next byte is a low byte, so
/// splitting a region into slices at any point gives the same sum.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Accumulator {
    // Sum of 16-bit words, folded only at the end. Each addition is at most
    // 0xFFFF, so overflowing a u64 would take 2^48 words: more than any
    // packet, by many orders of magnitude.
    sum: u64,
    // True after an odd number of bytes: the next byte is a low byte.
    odd: bool,
}

impl Accumulator {
    /// An empty sum.
    #[must_use]
    pub const fn new() -> Self {
        Self { sum: 0, odd: false }
    }

    /// An empty sum whose first byte sits at an odd offset of the region,
    /// that is, in the low half of a word.
    #[must_use]
    pub const fn new_at_odd_offset() -> Self {
        Self { sum: 0, odd: true }
    }

    /// Adds bytes that follow everything added so far.
    pub fn add_bytes(&mut self, data: &[u8]) {
        let mut data = data;
        if self.odd {
            match data.split_first() {
                Some((&first, rest)) => {
                    self.sum += u64::from(first);
                    self.odd = false;
                    data = rest;
                }
                None => return,
            }
        }
        let (words, rest) = data.as_chunks::<2>();
        for &word in words {
            self.sum += u64::from(u16::from_be_bytes(word));
        }
        if let &[last] = rest {
            self.sum += u64::from(last) << 8;
            self.odd = true;
        }
    }

    /// Adds a big-endian `u16`, as [`add_bytes`](Self::add_bytes) would.
    pub fn add_u16(&mut self, value: u16) {
        self.add_bytes(&value.to_be_bytes());
    }

    /// Adds a big-endian `u32`, as [`add_bytes`](Self::add_bytes) would.
    pub fn add_u32(&mut self, value: u32) {
        self.add_bytes(&value.to_be_bytes());
    }

    /// The folded ones' complement sum, not yet complemented.
    #[must_use]
    pub fn sum(&self) -> u16 {
        fold(self.sum)
    }

    /// The checksum: the ones' complement of [`sum`](Self::sum).
    #[must_use]
    pub fn checksum(&self) -> u16 {
        !self.sum()
    }
}

/// Folds carries back into the low 16 bits (end-around carry).
fn fold(mut sum: u64) -> u16 {
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    // The loop leaves sum <= 0xFFFF.
    u16::try_from(sum).unwrap_or(u16::MAX)
}

/// The Internet checksum of `data` (RFC 1071).
#[must_use]
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut acc = Accumulator::new();
    acc.add_bytes(data);
    acc.checksum()
}

/// Updates checksum `checksum` after one 16-bit word of the covered data
/// changed from `old` to `new`, by equation 3 of RFC 1624:
/// `HC' = ~(~HC + ~m + m')`.
///
/// The result equals a full recomputation only if `checksum` was correct
/// for the old data. A wrong checksum, such as one left unset by checksum
/// offload, stays wrong by the same amount. One corner differs: if the new
/// data is all zeros, a full recomputation gives 0xFFFF and this gives
/// 0x0000. Data under a pseudo-header is never all zeros;
/// [`IpPacket`](crate::IpPacket) handles the ICMPv4 case.
#[must_use]
pub fn update_u16(checksum: u16, old: u16, new: u16) -> u16 {
    let sum = u64::from(!checksum) + u64::from(!old) + u64::from(new);
    !fold(sum)
}

/// Updates a checksum after a 32-bit value at an even offset changed, as
/// two [`update_u16`] steps.
#[must_use]
pub fn update_u32(checksum: u16, old: u32, new: u32) -> u16 {
    let [o1, o2, o3, o4] = old.to_be_bytes();
    let [n1, n2, n3, n4] = new.to_be_bytes();
    let c = update_u16(checksum, u16::from_be_bytes([o1, o2]), u16::from_be_bytes([n1, n2]));
    update_u16(c, u16::from_be_bytes([o3, o4]), u16::from_be_bytes([n3, n4]))
}

/// Updates a checksum after the bytes at one position of the covered data
/// changed from `old` to `new`.
///
/// `odd_offset` tells whether that position is at an odd offset from the
/// start of the checksummed region. `old` and `new` normally have the same
/// length; if not, the result is the checksum with the contribution of `old`
/// removed and that of `new` added at the same position.
#[must_use]
pub fn update_bytes(checksum: u16, odd_offset: bool, old: &[u8], new: &[u8]) -> u16 {
    let start = if odd_offset { Accumulator::new_at_odd_offset() } else { Accumulator::new() };
    let mut old_sum = start;
    old_sum.add_bytes(old);
    let mut new_sum = start;
    new_sum.add_bytes(new);
    let sum = u64::from(!checksum) + u64::from(!old_sum.sum()) + u64::from(new_sum.sum());
    !fold(sum)
}

/// The sum of the IPv4 pseudo-header used by TCP and UDP (RFC 9293,
/// section 3.1; RFC 768): source, destination, a zero byte, the protocol and
/// the transport length.
#[must_use]
pub fn pseudo_header_ipv4(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, length: u16) -> Accumulator {
    let mut acc = Accumulator::new();
    acc.add_bytes(&src.octets());
    acc.add_bytes(&dst.octets());
    acc.add_bytes(&[0, protocol]);
    acc.add_u16(length);
    acc
}

/// The sum of the IPv6 pseudo-header used by TCP, UDP and ICMPv6 (RFC 8200,
/// section 8.1): source, destination, the 32-bit upper-layer length, three
/// zero bytes and the next header value.
///
/// With a Routing header, `dst` is the final destination, not the
/// Destination Address field.
#[must_use]
pub fn pseudo_header_ipv6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
    length: u32,
) -> Accumulator {
    let mut acc = Accumulator::new();
    acc.add_bytes(&src.octets());
    acc.add_bytes(&dst.octets());
    acc.add_u32(length);
    acc.add_bytes(&[0, 0, 0, next_header]);
    acc
}
