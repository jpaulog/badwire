// SPDX-License-Identifier: MIT OR Apache-2.0
//! Packet parsing, in-place mutation and checksums for IPv4, IPv6, TCP, UDP,
//! ICMP and DNS.
//!
//! Parsers never panic on malformed input. See sections 3 and 4 of the
//! specification.
//!
//! The crate is `no_std` and does not link `alloc`, so nothing in it can
//! allocate: parsers borrow the caller's buffer, mutators change it in place
//! and builders write into a buffer the caller supplies.
//!
//! - [`IpPacket`] is the zero-copy view of a whole IP packet: it parses the
//!   IP header, the IPv6 extension header chain and the transport header,
//!   and offers the in-place mutations the impairment modules need.
//! - [`ipv4`], [`ipv6`], [`tcp`], [`udp`] and [`icmp`] hold owned,
//!   fixed-size header types that parse from and write to bytes.
//! - [`checksum`] has the Internet checksum, its pseudo-headers and the
//!   incremental update of RFC 1624.
//! - [`forge`] builds forged TCP resets, ICMP and ICMPv6 errors and DNS
//!   replies.
//! - [`dns`] reads the question of a DNS message and builds a minimal
//!   response.
//!
//! Checksums are never checked while parsing: with checksum offload a
//! captured packet can carry any checksum value (specification, section 3).
//! Use [`IpPacket::verify_checksums`] to check them.
//!
//! ```
//! use badwire_packet::{IpPacket, TransportKind};
//!
//! # fn main() -> Result<(), badwire_packet::Error> {
//! // An IPv4 UDP datagram with an 8-byte payload.
//! let mut bytes = vec![
//!     0x45, 0x00, 0x00, 0x24, 0x00, 0x01, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, //
//!     10, 0, 0, 1, 10, 0, 0, 2, //
//!     0x13, 0x88, 0x00, 0x35, 0x00, 0x10, 0x00, 0x01, //
//!     b'p', b'a', b'y', b'l', b'o', b'a', b'd', b'!',
//! ];
//! let mut packet = IpPacket::parse(&mut bytes[..])?;
//! assert_eq!(packet.transport(), TransportKind::Udp);
//! packet.recompute_checksums()?;
//!
//! // Change the TTL and part of the payload; checksums follow incrementally.
//! packet.set_ttl(1)?;
//! packet.write_payload(0, b"P")?;
//! assert!(packet.verify_checksums().is_valid());
//!
//! // Cut the payload to 4 bytes; every length field is corrected.
//! let new_len = packet.truncate_payload(4)?;
//! bytes.truncate(new_len);
//! assert_eq!(IpPacket::parse(&bytes[..])?.payload(), b"Payl");
//! # Ok(())
//! # }
//! ```

#![no_std]
#![forbid(unsafe_code)]

mod bytes;
pub mod checksum;
pub mod dns;
mod error;
pub mod forge;
pub mod icmp;
pub mod ipv4;
pub mod ipv6;
mod options;
mod packet;
pub mod tcp;
pub mod udp;

pub use error::Error;
pub use options::HeaderOptions;
pub use packet::{
    ChecksumState, ChecksumStatus, Fragmentation, IpPacket, IpVersion, TransportKind,
};

/// IP protocol number of ICMP for IPv4.
pub const PROTO_ICMP: u8 = 1;
/// IP protocol number of TCP.
pub const PROTO_TCP: u8 = 6;
/// IP protocol number of UDP.
pub const PROTO_UDP: u8 = 17;
/// IP protocol number of ICMPv6.
pub const PROTO_ICMPV6: u8 = 58;
