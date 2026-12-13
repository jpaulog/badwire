// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fuzzes the whole-packet parser, every mutator and the forged-packet
//! builders. Checks, on top of "no panic":
//! - every mutation keeps checksums equal to a full recomputation;
//! - recomputed checksums verify;
//! - truncation leaves a packet that parses and verifies;
//! - every forged packet parses and verifies.

#![no_main]

use badwire_packet::forge::{self, IcmpErrorKind, TcpReset};
use badwire_packet::{ChecksumState, IpPacket};
use libfuzzer_sys::fuzz_target;

fn read_all<T: AsRef<[u8]>>(p: &IpPacket<T>) {
    let _ = (p.src_addr(), p.dst_addr(), p.ttl(), p.dscp(), p.ecn(), p.dont_fragment());
    let _ = (p.protocol(), p.fragmentation(), p.src_port(), p.dst_port());
    let _ = (p.ip_header(), p.transport_header(), p.payload(), p.as_bytes());
    let _ = (p.ipv4_header(), p.ipv6_header(), p.tcp_header(), p.udp_header(), p.icmp_header());
    let _ = p.extension_headers().count();
    let _ = (p.compute_transport_checksum(), p.compute_ipv4_header_checksum());
    let _ = p.verify_checksums();
    assert!(p.transport_offset() <= p.payload_offset());
    assert!(p.payload_offset() <= p.total_len());
}

fn assert_forged_valid(out: &[u8]) {
    let p = IpPacket::parse(out).expect("forged packet parses");
    let status = p.verify_checksums();
    assert!(status.is_valid(), "forged packet checksums: {status:?}");
    assert_ne!(status.transport, ChecksumState::Absent);
}

fuzz_target!(|data: &[u8]| {
    let Ok(p) = IpPacket::parse(data) else { return };
    read_all(&p);

    // Canonical start: checksums recomputed in full.
    let mut base = p.as_bytes().to_vec();
    let mut q = IpPacket::parse(&mut base[..]).expect("reparse");
    q.recompute_checksums().expect("recompute");
    assert!(q.verify_checksums().is_valid(), "recomputed checksums verify");

    // Mutations, with parameters taken from the input.
    let seed = data.iter().fold(0u32, |a, &b| a.rotate_left(5) ^ u32::from(b));
    let [s0, s1, s2, s3] = seed.to_be_bytes();
    let mut changed = base.clone();
    {
        let mut m = IpPacket::parse(&mut changed[..]).expect("reparse");
        let _ = m.set_ttl(s0);
        let _ = m.set_dscp(s1 & 63);
        let _ = m.set_ecn(s2 & 3);
        let _ = m.set_dont_fragment(s3 & 1 == 0);
        let _ = m.set_tcp_window(u16::from_be_bytes([s0, s2]));
        let _ = m.set_tcp_mss(u16::from_be_bytes([s1, s3]));
        let len = m.payload().len();
        if len > 0 {
            let at = usize::from(s2) % len;
            let end = (at + 5).min(len);
            let _ = m.write_payload(at, &[s0, s1, s2, s3, s0][..end - at]);
        }
        assert!(m.verify_checksums().is_valid(), "incremental update keeps checksums valid");
    }
    let mut full = changed.clone();
    IpPacket::parse(&mut full[..]).expect("reparse").recompute_checksums().expect("recompute");
    assert_eq!(changed, full, "incremental update equals full recomputation");

    // Truncation.
    let mut cut = base.clone();
    let mut t = IpPacket::parse(&mut cut[..]).expect("reparse");
    let keep = t.payload().len() / 2;
    let expected = t.payload()[..keep].to_vec();
    if let Ok(new_len) = t.truncate_payload(keep) {
        assert!(t.verify_checksums().is_valid());
        cut.truncate(new_len);
        let t = IpPacket::parse(&cut[..]).expect("truncated packet parses");
        assert_eq!(t.payload(), &expected[..]);
        assert!(t.verify_checksums().is_valid());
    }

    // Forged packets.
    let mut out = [0u8; 1500];
    for reset in
        [TcpReset::toward_source(&p), TcpReset::toward_destination(&p)].into_iter().flatten()
    {
        let n = reset.write(&mut out).expect("reset fits");
        assert_forged_valid(&out[..n]);
    }
    for kind in [
        IcmpErrorKind::NetUnreachable,
        IcmpErrorKind::HostUnreachable,
        IcmpErrorKind::PortUnreachable,
        IcmpErrorKind::AdminProhibited,
        IcmpErrorKind::TimeExceeded,
        IcmpErrorKind::PacketTooBig { mtu: u32::from(u16::from_be_bytes([s0, s1])) },
    ] {
        if let Ok(n) = forge::icmp_error(&p, kind, p.dst_addr(), &mut out) {
            assert_forged_valid(&out[..n]);
        }
    }
    if let Ok(n) = forge::dns_response(&p, s3 & 15, &mut out) {
        assert_forged_valid(&out[..n]);
    }
});
