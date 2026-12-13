// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fuzzes the UDP header parser, alone and inside IPv4 and IPv6 packets. A
//! header that parses writes back to the same bytes.

#![no_main]

use badwire_packet::udp::{self, UdpHeader};
use badwire_packet::{IpPacket, PROTO_UDP};
use libfuzzer_sys::fuzz_target;

/// Wraps `data` as the payload of a minimal IPv4 or IPv6 packet.
fn wrap(v6: bool, protocol: u8, data: &[u8]) -> Option<Vec<u8>> {
    let mut packet = if v6 {
        let mut h = vec![0x60, 0, 0, 0, 0, 0, protocol, 64];
        h[4..6].copy_from_slice(&u16::try_from(data.len()).ok()?.to_be_bytes());
        h.extend_from_slice(&[0xfd; 16]);
        h.extend_from_slice(&[0xfe; 16]);
        h
    } else {
        let total = u16::try_from(data.len() + 20).ok()?;
        let mut h =
            vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, protocol, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
        h[2..4].copy_from_slice(&total.to_be_bytes());
        h
    };
    packet.extend_from_slice(data);
    Some(packet)
}

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = UdpHeader::parse(data) {
        let mut out = [0u8; udp::HEADER_LEN];
        assert_eq!(header.write(&mut out), Ok(udp::HEADER_LEN));
        assert_eq!(&out[..], &data[..udp::HEADER_LEN], "parse then write is the identity");
    }
    for v6 in [false, true] {
        let Some(mut packet) = wrap(v6, PROTO_UDP, data) else { continue };
        let Ok(mut p) = IpPacket::parse(&mut packet[..]) else { continue };
        let _ = (p.udp_header(), p.payload().len(), p.verify_checksums());
        p.recompute_checksums().expect("recompute");
        assert!(p.verify_checksums().is_valid());
    }
});
