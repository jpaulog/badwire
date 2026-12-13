// SPDX-License-Identifier: MIT OR Apache-2.0
//! Checksum vectors from RFC 1071 and RFC 1624, and pseudo-header checks
//! against packets built by an independent implementation.

#![allow(
    clippy::unwrap_used,
    reason = "test code; allow-unwrap-in-tests does not cover helper functions"
)]

mod common;

use badwire_packet::checksum::{
    Accumulator, internet_checksum, pseudo_header_ipv4, pseudo_header_ipv6, update_bytes,
    update_u16, update_u32,
};
use badwire_packet::{ChecksumState, IpPacket};
use common::vectors;

/// RFC 1071, section 3: the sum of 00 01 f2 03 f4 f5 f6 f7 is ddf2, so the
/// checksum is 220d.
#[test]
fn rfc1071_example() {
    let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    let mut acc = Accumulator::new();
    acc.add_bytes(&data);
    assert_eq!(acc.sum(), 0xddf2);
    assert_eq!(internet_checksum(&data), 0x220d);
}

/// The sum does not depend on how the data is split into slices, odd
/// lengths included (RFC 1071, section 2 (B), byte-order independence).
#[test]
fn split_at_odd_boundaries() {
    let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7, 0x5a];
    let whole = internet_checksum(&data);
    for split in 0..=data.len() {
        for split2 in split..=data.len() {
            let mut acc = Accumulator::new();
            acc.add_bytes(&data[..split]);
            acc.add_bytes(&data[split..split2]);
            acc.add_bytes(&data[split2..]);
            assert_eq!(acc.checksum(), whole, "split at {split} and {split2}");
        }
    }
}

/// An odd trailing byte is padded with zero on the right.
#[test]
fn odd_length_pads_right() {
    assert_eq!(internet_checksum(&[0x01]), !0x0100);
    assert_eq!(internet_checksum(&[]), 0xFFFF);
}

/// RFC 1624, section 4: changing a word from 0x5555 to 0x3285 under
/// checksum 0xdd2f gives 0x0000 by equation 3 (equation 2 of RFC 1141
/// would wrongly give 0xffff).
#[test]
fn rfc1624_example() {
    assert_eq!(update_u16(0xdd2f, 0x5555, 0x3285), 0x0000);
}

#[test]
fn incremental_matches_full_on_ipv4_header() {
    let mut header = vectors::IPV4_TCP_SYN[..20].to_vec();
    let before = u16::from_be_bytes([header[10], header[11]]);
    // TTL 128 to 1: the TTL and protocol share the word at offset 8.
    let old = u16::from_be_bytes([header[8], header[9]]);
    header[8] = 1;
    let new = u16::from_be_bytes([header[8], header[9]]);
    let incremental = update_u16(before, old, new);
    header[10..12].copy_from_slice(&[0, 0]);
    assert_eq!(incremental, internet_checksum(&header));
}

#[test]
fn update_u32_and_bytes_match_full() {
    let mut data: Vec<u8> = (0u8..64).map(|i| i.wrapping_mul(37).wrapping_add(11)).collect();
    let sum = internet_checksum(&data);

    let old = u32::from_be_bytes(data[8..12].try_into().unwrap());
    data[8..12].copy_from_slice(&0xdead_beef_u32.to_be_bytes());
    let sum = update_u32(sum, old, 0xdead_beef);
    assert_eq!(sum, internet_checksum(&data));

    for start in 0..10 {
        let old = data[start..start + 5].to_vec();
        let new = [0x11, 0x22, 0x33, 0x44, 0x55];
        let before = internet_checksum(&data);
        data[start..start + 5].copy_from_slice(&new);
        assert_eq!(update_bytes(before, start % 2 == 1, &old, &new), internet_checksum(&data));
    }
}

/// The pseudo-header sums agree with the TCP checksums of packets built by
/// an independent implementation.
#[test]
fn pseudo_headers_match_vectors() {
    let v4 = vectors::IPV4_TCP_SYN;
    let segment = &v4[20..];
    let mut acc = pseudo_header_ipv4(
        [192, 0, 2, 1].into(),
        [198, 51, 100, 2].into(),
        6,
        u16::try_from(segment.len()).unwrap(),
    );
    acc.add_bytes(segment);
    assert_eq!(acc.sum(), 0xFFFF);

    let v6 = vectors::IPV6_TCP_PSH_ACK;
    let segment = &v6[40..];
    let src: [u8; 16] = v6[8..24].try_into().unwrap();
    let dst: [u8; 16] = v6[24..40].try_into().unwrap();
    let mut acc =
        pseudo_header_ipv6(src.into(), dst.into(), 6, u32::try_from(segment.len()).unwrap());
    acc.add_bytes(segment);
    assert_eq!(acc.sum(), 0xFFFF);
}

/// Every independent vector verifies, and zeroing its checksums then
/// recomputing them gives the vector back.
#[test]
fn vectors_verify_and_recompute() {
    for (name, bytes) in [
        ("IPV4_TCP_SYN", vectors::IPV4_TCP_SYN),
        ("IPV4_UDP_DNS_QUERY", vectors::IPV4_UDP_DNS_QUERY),
        ("IPV4_ICMP_ECHO", vectors::IPV4_ICMP_ECHO),
        ("IPV6_TCP_PSH_ACK", vectors::IPV6_TCP_PSH_ACK),
        ("IPV6_HBH_DEST_UDP", vectors::IPV6_HBH_DEST_UDP),
        ("IPV6_ICMPV6_ECHO", vectors::IPV6_ICMPV6_ECHO),
        ("IPV6_ROUTING_UDP", vectors::IPV6_ROUTING_UDP),
        ("IPV4_LSRR_UDP", vectors::IPV4_LSRR_UDP),
        ("IPV4_RR_UDP", vectors::IPV4_RR_UDP),
        ("IPV6_ROUTING0_TWO_UDP", vectors::IPV6_ROUTING0_TWO_UDP),
        ("IPV6_SRH_UDP", vectors::IPV6_SRH_UDP),
        ("IPV6_ROUTING_DONE_UDP", vectors::IPV6_ROUTING_DONE_UDP),
        ("IPV6_ROUTING_UNKNOWN_UDP", vectors::IPV6_ROUTING_UNKNOWN_UDP),
        ("IPV4_LSRR_TWO_UDP", vectors::IPV4_LSRR_TWO_UDP),
        ("IPV4_SSRR_UDP", vectors::IPV4_SSRR_UDP),
        ("IPV4_LSRR_DONE_UDP", vectors::IPV4_LSRR_DONE_UDP),
    ] {
        let packet = IpPacket::parse(bytes).unwrap();
        let status = packet.verify_checksums();
        assert!(status.is_valid(), "{name}: {status:?}");
        assert_eq!(status.transport, ChecksumState::Valid, "{name}");

        let mut copy = bytes.to_vec();
        let (ip_field, transport_field) = {
            let p = IpPacket::parse(&copy[..]).unwrap();
            let field = match p.transport() {
                badwire_packet::TransportKind::Tcp => 16,
                badwire_packet::TransportKind::Udp => 6,
                _ => 2,
            };
            (bytes[0] >> 4 == 4, p.transport_offset() + field)
        };
        if ip_field {
            copy[10..12].copy_from_slice(&[0x12, 0x34]);
        }
        // Not zero: zero means "no checksum" for UDP over IPv4.
        copy[transport_field..transport_field + 2].copy_from_slice(&[0x12, 0x34]);
        let mut p = IpPacket::parse(&mut copy[..]).unwrap();
        assert!(!p.verify_checksums().is_valid(), "{name}");
        p.recompute_checksums().unwrap();
        assert_eq!(copy, bytes, "{name}");
    }
}
