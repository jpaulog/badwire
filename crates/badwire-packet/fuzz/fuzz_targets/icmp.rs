// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fuzzes the ICMP and ICMPv6 header parser, alone and as the payload of
//! IPv4 and IPv6 packets, including the original packet an error quotes.

#![no_main]

use badwire_packet::icmp::{self, IcmpHeader};
use badwire_packet::{IpPacket, PROTO_ICMP, PROTO_ICMPV6};
use libfuzzer_sys::fuzz_target;

fn wrap(v6: bool, data: &[u8]) -> Option<Vec<u8>> {
    let mut packet = if v6 {
        let mut h = vec![0x60, 0, 0, 0, 0, 0, PROTO_ICMPV6, 64];
        h[4..6].copy_from_slice(&u16::try_from(data.len()).ok()?.to_be_bytes());
        h.extend_from_slice(&[0xfd; 16]);
        h.extend_from_slice(&[0xfe; 16]);
        h
    } else {
        let total = u16::try_from(data.len() + 20).ok()?;
        let mut h =
            vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, PROTO_ICMP, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
        h[2..4].copy_from_slice(&total.to_be_bytes());
        h
    };
    packet.extend_from_slice(data);
    Some(packet)
}

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = IcmpHeader::parse(data) {
        let mut out = [0u8; icmp::HEADER_LEN];
        assert_eq!(header.write(&mut out), Ok(icmp::HEADER_LEN));
        assert_eq!(&out[..], &data[..icmp::HEADER_LEN], "parse then write is the identity");
        let _ = (icmp::is_v4_error(header.icmp_type), icmp::is_v6_error(header.icmp_type));
        // An error message quotes the start of the original packet.
        if let Some(quoted) = data.get(icmp::HEADER_LEN..)
            && let Ok(inner) = IpPacket::parse(quoted)
        {
            let _ = (inner.src_port(), inner.dst_port(), inner.protocol());
        }
    }
    for v6 in [false, true] {
        let Some(mut packet) = wrap(v6, data) else { continue };
        let Ok(mut p) = IpPacket::parse(&mut packet[..]) else { continue };
        let _ = (p.icmp_header(), p.verify_checksums());
        p.recompute_checksums().expect("recompute");
        assert!(p.verify_checksums().is_valid());
        let len = p.payload().len();
        if len > 0 {
            p.write_payload(0, &[0xA5]).expect("in range");
            assert!(p.verify_checksums().is_valid());
        }
    }
});
