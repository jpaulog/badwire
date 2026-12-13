// SPDX-License-Identifier: MIT OR Apache-2.0
//! Tests of the whole-packet view: parsing, fragments, and every in-place
//! mutation.

#![allow(
    clippy::unwrap_used,
    reason = "test code; allow-unwrap-in-tests does not cover helper functions"
)]

mod common;

use std::net::IpAddr;

use badwire_packet::{
    ChecksumState, Error, Fragmentation, IpPacket, IpVersion, TransportKind, ipv6, tcp,
};
use common::{Proto, Spec, build, syn, vectors};

fn all_vectors() -> [&'static [u8]; 9] {
    [
        vectors::IPV4_TCP_SYN,
        vectors::IPV4_UDP_DNS_QUERY,
        vectors::IPV4_ICMP_ECHO,
        vectors::IPV6_TCP_PSH_ACK,
        vectors::IPV6_HBH_DEST_UDP,
        vectors::IPV6_ICMPV6_ECHO,
        vectors::IPV6_ROUTING_UDP,
        vectors::IPV4_LSRR_UDP,
        vectors::IPV4_RR_UDP,
    ]
}

fn assert_valid<T: AsRef<[u8]>>(p: &IpPacket<T>) {
    let status = p.verify_checksums();
    assert!(status.is_valid(), "{status:?}");
}

#[test]
fn parses_each_vector() {
    let p = IpPacket::parse(vectors::IPV4_TCP_SYN).unwrap();
    assert_eq!(p.version(), IpVersion::V4);
    assert_eq!(p.transport(), TransportKind::Tcp);
    assert_eq!((p.src_port(), p.dst_port()), (Some(49152), Some(80)));
    assert_eq!(p.ttl(), 128);
    assert_eq!(p.dont_fragment(), Some(true));
    assert_eq!(p.fragmentation(), Fragmentation::None);
    assert_eq!(p.transport_header().len(), 32);
    assert!(p.payload().is_empty());
    assert_eq!(p.src_addr(), "192.0.2.1".parse::<IpAddr>().unwrap());

    let p = IpPacket::parse(vectors::IPV4_UDP_DNS_QUERY).unwrap();
    assert_eq!(p.transport(), TransportKind::Udp);
    assert_eq!(p.payload().len(), 29);

    let p = IpPacket::parse(vectors::IPV4_ICMP_ECHO).unwrap();
    assert_eq!(p.transport(), TransportKind::Icmpv4);
    assert_eq!(p.payload(), b"abcdefgh");
    assert_eq!(p.src_port(), None);

    let p = IpPacket::parse(vectors::IPV6_TCP_PSH_ACK).unwrap();
    assert_eq!(p.version(), IpVersion::V6);
    assert_eq!(p.payload(), b"hello");
    assert_eq!(p.dont_fragment(), None);
    assert_eq!(p.tcp_header().unwrap().ack, 2000);

    let p = IpPacket::parse(vectors::IPV6_HBH_DEST_UDP).unwrap();
    assert_eq!(p.transport(), TransportKind::Udp);
    assert_eq!(p.protocol(), 17);
    assert_eq!(p.transport_offset(), 56);
    assert_eq!(p.extension_headers().count(), 2);
    assert_eq!(p.payload(), b"payload!");

    let p = IpPacket::parse(vectors::IPV6_ICMPV6_ECHO).unwrap();
    assert_eq!(p.transport(), TransportKind::Icmpv6);
    assert_eq!(p.icmp_header().unwrap().icmp_type, 128);

    // Routing header with a segment left, and IPv4 loose source route:
    // the pseudo-header uses the final destination, and the vectors were
    // built that way.
    for bytes in [vectors::IPV6_ROUTING_UDP, vectors::IPV4_LSRR_UDP] {
        let p = IpPacket::parse(bytes).unwrap();
        assert_eq!(p.verify_checksums().transport, ChecksumState::Valid);
    }
}

#[test]
fn buffer_longer_than_packet() {
    let mut bytes = vectors::IPV4_ICMP_ECHO.to_vec();
    bytes.extend_from_slice(&[0xEE; 10]);
    let p = IpPacket::parse(&bytes[..]).unwrap();
    assert_eq!(p.total_len(), vectors::IPV4_ICMP_ECHO.len());
    assert_eq!(p.as_bytes(), vectors::IPV4_ICMP_ECHO);
    assert_eq!(p.payload(), b"abcdefgh");
    assert_valid(&p);
}

#[test]
fn every_prefix_is_an_error_not_a_panic() {
    for bytes in all_vectors() {
        for len in 0..bytes.len() {
            assert!(IpPacket::parse(&bytes[..len]).is_err(), "prefix {len}");
        }
        assert!(IpPacket::parse(bytes).is_ok());
    }
}

#[test]
fn malformed_packets() {
    assert_eq!(IpPacket::parse(&[][..]).unwrap_err(), Error::Truncated);
    assert_eq!(IpPacket::parse(&[0x50; 40][..]).unwrap_err(), Error::BadVersion);

    // UDP length above the datagram, and below the header.
    for length in [38u16, 7] {
        let mut bytes = vectors::IPV4_UDP_DNS_QUERY.to_vec();
        bytes[24..26].copy_from_slice(&length.to_be_bytes());
        assert_eq!(IpPacket::parse(&bytes[..]).unwrap_err(), Error::BadLength, "{length}");
    }

    // TCP data offset past the end of the packet.
    let mut bytes = vectors::IPV6_TCP_PSH_ACK.to_vec();
    bytes[52] = 0xF0;
    assert_eq!(IpPacket::parse(&bytes[..]).unwrap_err(), Error::Truncated);

    // IPv6 jumbogram: payload length zero with a Hop-by-Hop header.
    let mut bytes = vectors::IPV6_HBH_DEST_UDP.to_vec();
    bytes[4..6].copy_from_slice(&[0, 0]);
    assert_eq!(IpPacket::parse(&bytes[..]).unwrap_err(), Error::Truncated);
}

#[test]
fn udp_length_shorter_than_ip_payload() {
    let mut bytes = vectors::IPV4_UDP_DNS_QUERY.to_vec();
    // Cut the UDP length by 4: the last 4 bytes are outside the datagram.
    bytes[24..26].copy_from_slice(&33u16.to_be_bytes());
    let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
    assert_eq!(p.payload().len(), 25);
    assert_eq!(p.total_len(), 57);
    p.recompute_checksums().unwrap();
    assert_valid(&p);
}

#[test]
fn ipv4_fragments() {
    let spec = Spec { dont_fragment: false, ..Spec::default() };
    let mut first = build(&spec);
    first[6] |= 0x20; // More Fragments
    let p = IpPacket::parse(&first[..]).unwrap();
    assert_eq!(p.fragmentation(), Fragmentation::First);
    assert_eq!(p.transport(), TransportKind::Tcp);
    assert_eq!(p.verify_checksums().transport, ChecksumState::NotApplicable);
    assert_eq!(p.compute_transport_checksum(), None);

    // A first fragment too short for its TCP header is opaque, not an error.
    let mut tiny = first[..30].to_vec();
    tiny[2..4].copy_from_slice(&30u16.to_be_bytes());
    let p = IpPacket::parse(&tiny[..]).unwrap();
    assert_eq!(p.transport(), TransportKind::Opaque);
    assert_eq!(p.payload().len(), 10);

    let mut later = build(&spec);
    later[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
    let mut p = IpPacket::parse(&mut later[..]).unwrap();
    assert_eq!(p.fragmentation(), Fragmentation::Later);
    assert_eq!(p.transport(), TransportKind::Opaque);
    assert_eq!(p.protocol(), 6);
    assert_eq!(p.src_port(), None);
    assert_eq!(p.truncate_payload(0), Err(Error::Fragment));
    // The IPv4 header checksum is still recomputed.
    p.recompute_checksums().unwrap();
    assert_eq!(p.verify_checksums().ip_header, ChecksumState::Valid);
}

#[test]
fn ipv6_fragments_and_esp() {
    let base = build(&Spec { v6: true, proto: Proto::Udp, ..Spec::default() });
    let with_fragment = |off_flags: u16| {
        let mut bytes = base[..40].to_vec();
        bytes[6] = ipv6::FRAGMENT;
        bytes.extend_from_slice(&[17, 0]);
        bytes.extend_from_slice(&off_flags.to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 9]);
        bytes.extend_from_slice(&base[40..]);
        let len = u16::try_from(bytes.len() - 40).unwrap();
        bytes[4..6].copy_from_slice(&len.to_be_bytes());
        bytes
    };
    let first = with_fragment(0x0001);
    let p = IpPacket::parse(&first[..]).unwrap();
    assert_eq!(p.fragmentation(), Fragmentation::First);
    assert_eq!(p.transport(), TransportKind::Udp);
    assert_eq!(p.dst_port(), Some(443));

    let later = with_fragment(0x0008);
    let p = IpPacket::parse(&later[..]).unwrap();
    assert_eq!(p.fragmentation(), Fragmentation::Later);
    assert_eq!(p.transport(), TransportKind::Opaque);
    assert_eq!(p.protocol(), 17);
    assert_eq!(p.transport_offset(), 48);

    let atomic = with_fragment(0x0000);
    let p = IpPacket::parse(&atomic[..]).unwrap();
    assert_eq!(p.fragmentation(), Fragmentation::None);
    assert_eq!(p.verify_checksums().transport, ChecksumState::Valid);

    let mut esp = base.clone();
    esp[6] = ipv6::ESP;
    let p = IpPacket::parse(&esp[..]).unwrap();
    assert_eq!(p.transport(), TransportKind::Opaque);
    assert_eq!(p.protocol(), ipv6::ESP);
    assert_eq!(p.payload().len(), base.len() - 40);
}

#[test]
fn set_ttl_and_hop_limit() {
    for v6 in [false, true] {
        let mut bytes = build(&Spec { v6, ..Spec::default() });
        let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
        p.set_ttl(3).unwrap();
        assert_eq!(p.ttl(), 3);
        assert_valid(&p);
    }
}

#[test]
fn set_dscp_and_ecn() {
    for v6 in [false, true] {
        let mut bytes =
            build(&Spec { v6, flow_label: 0xABCDE, traffic_class: 0x03, ..Spec::default() });
        let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
        p.set_dscp(46).unwrap();
        assert_eq!((p.dscp(), p.ecn()), (46, 3));
        p.set_ecn(1).unwrap();
        assert_eq!((p.dscp(), p.ecn()), (46, 1));
        assert_eq!(p.set_dscp(64), Err(Error::InvalidValue));
        assert_eq!(p.set_ecn(4), Err(Error::InvalidValue));
        assert_valid(&p);
        if v6 {
            assert_eq!(p.ipv6_header().unwrap().flow_label, 0xABCDE);
            assert_eq!(p.ipv6_header().unwrap().traffic_class, (46 << 2) | 1);
        }
    }
}

#[test]
fn set_dont_fragment() {
    let mut bytes = build(&Spec::default());
    let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
    p.set_dont_fragment(false).unwrap();
    assert_eq!(p.dont_fragment(), Some(false));
    p.set_dont_fragment(true).unwrap();
    assert_eq!(p.dont_fragment(), Some(true));
    assert_valid(&p);

    let mut bytes = build(&Spec { v6: true, ..Spec::default() });
    let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
    assert_eq!(p.set_dont_fragment(true), Err(Error::Unsupported));
}

#[test]
fn set_tcp_window() {
    for v6 in [false, true] {
        let mut bytes = build(&Spec { v6, ..Spec::default() });
        let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
        p.set_tcp_window(0).unwrap();
        assert_eq!(p.tcp_header().unwrap().window, 0);
        assert_valid(&p);
    }
    let mut bytes = build(&Spec { proto: Proto::Udp, ..Spec::default() });
    let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
    assert_eq!(p.set_tcp_window(0), Err(Error::Unsupported));
}

#[test]
fn set_tcp_mss() {
    // MSS first (even offset), and after one NOP (its value at an odd
    // offset of the segment).
    for options in [vec![2, 4, 0x05, 0xb4], vec![1, 2, 4, 0x05, 0xb4, 1, 1, 1]] {
        for v6 in [false, true] {
            let mut bytes = syn(v6, &options);
            let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
            p.set_tcp_mss(536).unwrap();
            assert_eq!(p.tcp_header().unwrap().mss(), Some(536));
            assert_valid(&p);
        }
    }
    let mut bytes = syn(false, &[1, 1, 1, 1]);
    let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
    assert_eq!(p.set_tcp_mss(536), Err(Error::NoMssOption));

    let mut bytes = build(&Spec { tcp_options: vec![2, 4, 5, 0xb4], ..Spec::default() });
    let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
    assert_eq!(p.set_tcp_mss(536), Err(Error::NotSyn));

    // A SYN-ACK carries an MSS too.
    let mut bytes = build(&Spec {
        tcp_flags: tcp::SYN | tcp::ACK,
        tcp_options: vec![2, 4, 5, 0xb4],
        ..Spec::default()
    });
    let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
    p.set_tcp_mss(1200).unwrap();
    assert_valid(&p);
}

#[test]
fn write_payload_updates_checksum() {
    for proto in [Proto::Tcp, Proto::Udp, Proto::Icmp] {
        for v6 in [false, true] {
            let mut bytes = build(&Spec { v6, proto, ..Spec::default() });
            let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
            for offset in 0..5 {
                p.write_payload(offset, b"XYZ").unwrap();
                assert_valid(&p);
                assert_eq!(p.verify_checksums().transport, ChecksumState::Valid);
            }
            assert_eq!(&p.payload()[..7], b"XXXXXYZ");
            let len = p.payload().len();
            assert_eq!(p.write_payload(len - 1, b"ab"), Err(Error::OutOfRange));
            assert_eq!(p.write_payload(usize::MAX, b"ab"), Err(Error::OutOfRange));
            p.write_payload(len, b"").unwrap();
        }
    }
}

#[test]
fn payload_mut_then_recompute() {
    let mut bytes =
        build(&Spec { v6: true, ext_headers: true, proto: Proto::Udp, ..Spec::default() });
    let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
    p.payload_mut()[0] ^= 0xFF;
    assert!(!p.verify_checksums().is_valid());
    p.recompute_checksums().unwrap();
    assert_valid(&p);
}

#[test]
fn truncate_fixes_every_length() {
    for proto in [Proto::Tcp, Proto::Udp, Proto::Icmp, Proto::Other(47)] {
        for (v6, ext_headers) in [(false, false), (true, false), (true, true)] {
            let spec =
                Spec { v6, ext_headers, proto, ipv4_options: vec![1, 1, 1, 1], ..Spec::default() };
            let mut bytes = build(&spec);
            let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
            let header_len = p.payload_offset();
            assert_eq!(p.truncate_payload(13), Err(Error::OutOfRange));
            let new_len = p.truncate_payload(5).unwrap();
            assert_eq!(new_len, header_len + 5);
            assert_eq!(p.total_len(), new_len);
            assert_eq!(p.payload(), b"hello");
            assert_valid(&p);
            bytes.truncate(new_len);
            let p = IpPacket::parse(&bytes[..]).unwrap();
            assert_eq!(p.payload(), b"hello", "{spec:?}");
            assert_valid(&p);
            if let Some(udp) = p.udp_header() {
                assert_eq!(udp.length, 13);
            }
            if let Some(h) = p.ipv4_header() {
                assert_eq!(usize::from(h.total_len), new_len);
            }
            if let Some(h) = p.ipv6_header() {
                assert_eq!(usize::from(h.payload_len), new_len - 40);
            }
            if proto != Proto::Other(47) {
                assert_ne!(p.verify_checksums().transport, ChecksumState::NotApplicable);
            }
        }
    }
}

#[test]
fn truncate_to_zero() {
    let mut bytes = build(&Spec { proto: Proto::Udp, ..Spec::default() });
    let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
    assert_eq!(p.truncate_payload(0), Ok(28));
    assert_valid(&p);
}

#[test]
fn udp_zero_checksum_rule() {
    // Over IPv4, zero means "no checksum", and stays zero through changes.
    let mut bytes = build(&Spec { proto: Proto::Udp, udp_no_checksum: true, ..Spec::default() });
    let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
    assert_eq!(p.verify_checksums().transport, ChecksumState::Absent);
    assert!(p.verify_checksums().is_valid());
    p.write_payload(0, b"J").unwrap();
    p.truncate_payload(4).unwrap();
    p.recompute_checksums().unwrap();
    assert_eq!(p.udp_header().unwrap().checksum, 0);
    assert_eq!(p.verify_checksums().transport, ChecksumState::Absent);

    // Over IPv6, zero is invalid, and recomputing fixes it.
    let mut bytes = build(&Spec { v6: true, proto: Proto::Udp, ..Spec::default() });
    let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
    let off = p.transport_offset() + 6;
    p.as_mut_bytes()[off..off + 2].copy_from_slice(&[0, 0]);
    assert_eq!(p.verify_checksums().transport, ChecksumState::Invalid);
    p.recompute_checksums().unwrap();
    assert_eq!(p.verify_checksums().transport, ChecksumState::Valid);
}

#[test]
fn udp_checksum_that_computes_to_zero_is_sent_as_ffff() {
    for v6 in [false, true] {
        let mut bytes =
            build(&Spec { v6, proto: Proto::Udp, payload: vec![0, 0], ..Spec::default() });
        // Choose the payload word that makes the sum 0xFFFF, so the
        // computed checksum is zero.
        let fill = {
            let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
            p.payload_mut().copy_from_slice(&[0, 0]);
            let off = p.transport_offset() + 6;
            p.as_mut_bytes()[off..off + 2].copy_from_slice(&[0, 0]);
            // With checksum field zero, sum = ~compute; the word needed is
            // that checksum.
            p.compute_transport_checksum().unwrap()
        };
        let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
        p.payload_mut().copy_from_slice(&fill.to_be_bytes());
        let off = p.transport_offset() + 6;
        p.as_mut_bytes()[off..off + 2].copy_from_slice(&[0x12, 0x34]);
        p.recompute_checksums().unwrap();
        assert_eq!(p.udp_header().unwrap().checksum, 0xFFFF, "v6 {v6}");
        assert_eq!(p.verify_checksums().transport, ChecksumState::Valid);
        // An incremental change that lands on zero is stored as 0xFFFF too.
        p.write_payload(0, &[0x00, 0x01]).unwrap();
        p.write_payload(0, &fill.to_be_bytes()).unwrap();
        assert_eq!(p.udp_header().unwrap().checksum, 0xFFFF);
    }
}

/// An ICMPv4 message that becomes all zeros has one valid checksum,
/// 0xFFFF; RFC 1624 equation 3 alone would give 0x0000.
#[test]
fn icmpv4_all_zero_message_keeps_a_valid_checksum() {
    let mut bytes =
        build(&Spec { proto: Proto::Icmp, icmp_type: 0, payload: vec![0; 4], ..Spec::default() });
    let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
    let start = p.transport_offset();
    p.as_mut_bytes()[start + 4..start + 8].copy_from_slice(&[0; 4]);
    p.write_payload(0, &[1]).unwrap();
    p.recompute_checksums().unwrap();
    p.write_payload(0, &[0]).unwrap();
    assert_eq!(p.icmp_header().unwrap().checksum, 0xFFFF);
    assert_eq!(p.verify_checksums().transport, ChecksumState::Valid);

    // A checksum that was already wrong stays wrong by the same amount,
    // even when the incremental result is 0x0000.
    let mut bytes =
        build(&Spec { proto: Proto::Icmp, icmp_type: 8, payload: vec![0; 4], ..Spec::default() });
    let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
    let field = p.transport_offset() + 2;
    // Off by one: the incremental update of writing 0x0001 at payload
    // offset 0 subtracts 1, landing on 0x0000 when the stored value is 1.
    let wrong = 1u16;
    p.as_mut_bytes()[field..field + 2].copy_from_slice(&wrong.to_be_bytes());
    p.write_payload(0, &[0, 1]).unwrap();
    assert_eq!(p.icmp_header().unwrap().checksum, 0);
    assert_eq!(p.verify_checksums().transport, ChecksumState::Invalid);

    // An all-zero message with a stored 0x0000 is invalid, and a write
    // that leaves it all zeros must not repair it.
    let mut bytes =
        build(&Spec { proto: Proto::Icmp, icmp_type: 0, payload: vec![0; 4], ..Spec::default() });
    let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
    let start = p.transport_offset();
    p.as_mut_bytes()[start..start + 8].copy_from_slice(&[0; 8]);
    assert_eq!(p.verify_checksums().transport, ChecksumState::Invalid);
    let len = p.payload().len();
    for (offset, data) in [(0, &[0u8][..]), (len, &[][..]), (1, &[0, 0][..])] {
        p.write_payload(offset, data).unwrap();
        assert_eq!(p.icmp_header().unwrap().checksum, 0, "write at {offset}");
        assert_eq!(p.verify_checksums().transport, ChecksumState::Invalid);
    }
}

#[test]
fn write_payload_refuses_later_fragments() {
    let mut later = build(&Spec { dont_fragment: false, ..Spec::default() });
    later[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
    let mut p = IpPacket::parse(&mut later[..]).unwrap();
    assert_eq!(p.write_payload(0, b"x"), Err(Error::Fragment));
    // A first fragment too short for its TCP header: its payload is the
    // partial header, checksum field included.
    let mut tiny = build(&Spec { dont_fragment: false, ..Spec::default() });
    tiny[6] |= 0x20;
    tiny.truncate(30);
    tiny[2..4].copy_from_slice(&30u16.to_be_bytes());
    let mut p = IpPacket::parse(&mut tiny[..]).unwrap();
    assert_eq!(p.transport(), TransportKind::Opaque);
    assert_eq!(p.write_payload(0, b"x"), Err(Error::Fragment));
    // A later UDP fragment too.
    let mut udp_later = build(&Spec { proto: Proto::Udp, dont_fragment: false, ..Spec::default() });
    udp_later[6..8].copy_from_slice(&0x0002u16.to_be_bytes());
    let mut p = IpPacket::parse(&mut udp_later[..]).unwrap();
    assert_eq!(p.write_payload(0, b"x"), Err(Error::Fragment));

    // Fragments of protocols the crate does not parse are written as is:
    // GRE (47) first and later fragments over IPv4, and protocol 1 (ICMP
    // for IPv4) in a first fragment over IPv6.
    for off_flags in [0x2000u16, 0x0003] {
        let mut gre =
            build(&Spec { proto: Proto::Other(47), dont_fragment: false, ..Spec::default() });
        gre[6..8].copy_from_slice(&off_flags.to_be_bytes());
        let mut p = IpPacket::parse(&mut gre[..]).unwrap();
        assert_ne!(p.fragmentation(), Fragmentation::None);
        p.write_payload(1, b"GRE").unwrap();
        assert_eq!(&p.payload()[1..4], b"GRE");
    }
    let base = build(&Spec { v6: true, proto: Proto::Other(1), ..Spec::default() });
    let mut v6_first = base[..40].to_vec();
    v6_first[6] = ipv6::FRAGMENT;
    v6_first.extend_from_slice(&[1, 0, 0x00, 0x01, 0, 0, 0, 5]);
    v6_first.extend_from_slice(&base[40..]);
    let len = u16::try_from(v6_first.len() - 40).unwrap();
    v6_first[4..6].copy_from_slice(&len.to_be_bytes());
    let mut p = IpPacket::parse(&mut v6_first[..]).unwrap();
    assert_eq!((p.fragmentation(), p.transport()), (Fragmentation::First, TransportKind::Opaque));
    p.write_payload(0, b"x").unwrap();
    assert_eq!(p.payload()[0], b'x');
    // A first fragment's checksum covers the datagram; the incremental
    // update keeps it in step.
    let mut first = build(&Spec { dont_fragment: false, ..Spec::default() });
    let whole = {
        let mut copy = first.clone();
        let mut p = IpPacket::parse(&mut copy[..]).unwrap();
        p.write_payload(2, b"zz").unwrap();
        p.tcp_header().unwrap().checksum
    };
    first[6] |= 0x20;
    let mut p = IpPacket::parse(&mut first[..]).unwrap();
    p.write_payload(2, b"zz").unwrap();
    assert_eq!(p.tcp_header().unwrap().checksum, whole);
}

#[test]
fn into_inner_and_owned_buffers() {
    let mut p = IpPacket::parse(vectors::IPV4_TCP_SYN.to_vec()).unwrap();
    p.set_ttl(1).unwrap();
    let bytes = p.into_inner();
    assert_eq!(bytes[8], 1);
}
