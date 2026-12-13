// SPDX-License-Identifier: MIT OR Apache-2.0
//! Tests of the forged-packet builders.

#![allow(
    clippy::unwrap_used,
    reason = "test code; allow-unwrap-in-tests does not cover helper functions"
)]

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use badwire_packet::forge::{self, IcmpErrorKind, TcpReset};
use badwire_packet::{ChecksumState, Error, IpPacket, TransportKind, dns, icmp, tcp};
use common::{DST4, DST6, Proto, SRC4, SRC6, Spec, build, syn, vectors};

fn parse_valid(bytes: &[u8]) -> IpPacket<&[u8]> {
    let p = IpPacket::parse(bytes).unwrap();
    let status = p.verify_checksums();
    assert!(status.is_valid(), "{status:?}");
    assert_ne!(status.transport, ChecksumState::Absent);
    p
}

#[test]
fn reset_toward_source_of_a_syn() {
    // No ACK on the trigger: seq 0, and ACK the SYN (RFC 9293, 3.5.2).
    let trigger = syn(false, &[2, 4, 5, 0xb4]);
    let observed = IpPacket::parse(&trigger[..]).unwrap();
    let reset = TcpReset::toward_source(&observed).unwrap();
    assert_eq!(reset.seq, 0);
    assert_eq!(reset.ack, Some(1001));
    let mut out = [0u8; 100];
    let len = reset.write(&mut out).unwrap();
    assert_eq!(len, 40);
    let p = parse_valid(&out[..len]);
    let h = p.tcp_header().unwrap();
    assert_eq!(h.flags, tcp::RST | tcp::ACK);
    assert_eq!((h.seq, h.ack, h.window), (0, 1001, 0));
    assert_eq!((h.src_port, h.dst_port), (443, 40000));
    assert_eq!((p.src_addr(), p.dst_addr()), (IpAddr::V4(DST4), IpAddr::V4(SRC4)));
    assert_eq!(p.ttl(), forge::FORGED_TTL);
    assert_eq!(p.dont_fragment(), Some(true));
}

#[test]
fn reset_toward_source_of_an_ack() {
    // ACK on the trigger: the reset's seq is the trigger's ack, no ACK flag.
    let trigger = build(&Spec::default());
    let observed = IpPacket::parse(&trigger[..]).unwrap();
    let reset = TcpReset::toward_source(&observed).unwrap();
    let mut out = [0u8; 40];
    reset.write(&mut out).unwrap();
    let h = parse_valid(&out).tcp_header().unwrap();
    assert_eq!(h.flags, tcp::RST);
    assert_eq!((h.seq, h.ack), (2000, 0));
}

#[test]
fn reset_toward_destination() {
    // Spoofs the sender: next expected sequence number, same ack.
    for v6 in [false, true] {
        let trigger = build(&Spec { v6, tcp_flags: tcp::ACK | tcp::FIN, ..Spec::default() });
        let observed = IpPacket::parse(&trigger[..]).unwrap();
        let reset = TcpReset::toward_destination(&observed).unwrap();
        let mut out = [0u8; 60];
        let len = reset.write(&mut out).unwrap();
        assert_eq!(len, if v6 { 60 } else { 40 });
        let p = parse_valid(&out[..len]);
        let h = p.tcp_header().unwrap();
        // 12 payload bytes plus one for FIN.
        assert_eq!((h.seq, h.ack), (1000 + 12 + 1, 2000));
        assert_eq!(h.flags, tcp::RST | tcp::ACK);
        assert_eq!((h.src_port, h.dst_port), (40000, 443));
        assert_eq!(p.src_addr(), observed.src_addr());
        assert_eq!(p.dst_addr(), observed.dst_addr());
    }
}

#[test]
fn reset_sequence_wraps() {
    let trigger = build(&Spec { seq: u32::MAX - 3, ..Spec::default() });
    let observed = IpPacket::parse(&trigger[..]).unwrap();
    assert_eq!(TcpReset::toward_destination(&observed).unwrap().seq, 8);
}

#[test]
fn reset_errors() {
    // Never a reset in reply to a reset.
    let rst =
        build(&Spec { tcp_flags: tcp::RST | tcp::ACK, payload: Vec::new(), ..Spec::default() });
    let observed = IpPacket::parse(&rst[..]).unwrap();
    assert_eq!(TcpReset::toward_source(&observed), Err(Error::Unsupported));
    assert_eq!(TcpReset::toward_destination(&observed), Err(Error::Unsupported));

    let udp = build(&Spec { proto: Proto::Udp, ..Spec::default() });
    let observed = IpPacket::parse(&udp[..]).unwrap();
    assert_eq!(TcpReset::toward_source(&observed), Err(Error::Unsupported));

    let mut fragment = build(&Spec { dont_fragment: false, ..Spec::default() });
    fragment[6] |= 0x20;
    let observed = IpPacket::parse(&fragment[..]).unwrap();
    assert_eq!(TcpReset::toward_destination(&observed), Err(Error::Fragment));

    let mixed = TcpReset {
        src: IpAddr::V4(SRC4),
        dst: IpAddr::V6(DST6),
        src_port: 1,
        dst_port: 2,
        seq: 0,
        ack: None,
    };
    assert_eq!(mixed.write(&mut [0u8; 100]), Err(Error::Unsupported));
    let ok = TcpReset { dst: IpAddr::V4(DST4), ..mixed };
    assert_eq!(ok.write(&mut [0u8; 39]), Err(Error::BufferTooSmall));
}

#[test]
fn icmpv4_errors() {
    let trigger = IpPacket::parse(vectors::IPV4_UDP_DNS_QUERY).unwrap();
    let reporter = trigger.dst_addr();
    for (kind, icmp_type, code, rest) in [
        (IcmpErrorKind::NetUnreachable, 3, 0, [0; 4]),
        (IcmpErrorKind::HostUnreachable, 3, 1, [0; 4]),
        (IcmpErrorKind::PortUnreachable, 3, 3, [0; 4]),
        (IcmpErrorKind::AdminProhibited, 3, 13, [0; 4]),
        (IcmpErrorKind::TimeExceeded, 11, 0, [0; 4]),
        (IcmpErrorKind::PacketTooBig { mtu: 1400 }, 3, 4, [0, 0, 0x05, 0x78]),
    ] {
        let mut out = [0u8; 600];
        let len = forge::icmp_error(&trigger, kind, reporter, &mut out).unwrap();
        let p = parse_valid(&out[..len]);
        assert_eq!(p.transport(), TransportKind::Icmpv4);
        let h = p.icmp_header().unwrap();
        assert_eq!((h.icmp_type, h.code, h.rest), (icmp_type, code, rest), "{kind:?}");
        assert_eq!(p.dst_addr(), trigger.src_addr());
        assert_eq!(p.src_addr(), reporter);
        // The whole trigger fits, so it is quoted whole.
        assert_eq!(p.payload(), vectors::IPV4_UDP_DNS_QUERY);
    }
    let mut out = [0u8; 600];
    assert_eq!(
        forge::icmp_error(
            &trigger,
            IcmpErrorKind::PacketTooBig { mtu: 70_000 },
            reporter,
            &mut out
        ),
        Err(Error::InvalidValue)
    );
}

#[test]
fn icmpv6_errors() {
    let trigger = IpPacket::parse(vectors::IPV6_TCP_PSH_ACK).unwrap();
    let reporter = trigger.dst_addr();
    for (kind, icmp_type, code, rest) in [
        (IcmpErrorKind::NetUnreachable, 1, 0, [0; 4]),
        (IcmpErrorKind::HostUnreachable, 1, 3, [0; 4]),
        (IcmpErrorKind::PortUnreachable, 1, 4, [0; 4]),
        (IcmpErrorKind::AdminProhibited, 1, 1, [0; 4]),
        (IcmpErrorKind::TimeExceeded, 3, 0, [0; 4]),
        (IcmpErrorKind::PacketTooBig { mtu: 1280 }, 2, 0, [0, 0, 0x05, 0x00]),
    ] {
        let mut out = [0u8; 1280];
        let len = forge::icmp_error(&trigger, kind, reporter, &mut out).unwrap();
        let p = parse_valid(&out[..len]);
        assert_eq!(p.transport(), TransportKind::Icmpv6);
        let h = p.icmp_header().unwrap();
        assert_eq!((h.icmp_type, h.code, h.rest), (icmp_type, code, rest), "{kind:?}");
        assert_eq!(p.dst_addr(), trigger.src_addr());
        assert_eq!(p.payload(), vectors::IPV6_TCP_PSH_ACK);
    }
}

#[test]
fn icmp_errors_quote_at_most_the_limit() {
    let big = vec![0x5A; 3000];
    for (v6, limit) in [(false, forge::ICMPV4_ERROR_MAX_LEN), (true, forge::ICMPV6_ERROR_MAX_LEN)] {
        let trigger_bytes =
            build(&Spec { v6, proto: Proto::Udp, payload: big.clone(), ..Spec::default() });
        let trigger = IpPacket::parse(&trigger_bytes[..]).unwrap();
        let mut out = [0u8; 2000];
        let len = forge::icmp_error(
            &trigger,
            IcmpErrorKind::PortUnreachable,
            trigger.dst_addr(),
            &mut out,
        )
        .unwrap();
        assert_eq!(len, limit);
        let p = parse_valid(&out[..len]);
        assert_eq!(p.payload(), &trigger_bytes[..p.payload().len()]);
        let mut small = [0u8; 100];
        assert_eq!(
            forge::icmp_error(
                &trigger,
                IcmpErrorKind::PortUnreachable,
                trigger.dst_addr(),
                &mut small
            ),
            Err(Error::BufferTooSmall)
        );
    }
}

#[test]
fn icmp_errors_that_are_not_permitted() {
    let mut out = [0u8; 1500];
    let reporter4 = IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9));
    let reporter6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let kind = IcmpErrorKind::HostUnreachable;

    // In reply to an ICMP error.
    let error_trigger = build(&Spec {
        proto: Proto::Icmp,
        icmp_type: icmp::V4_DEST_UNREACHABLE,
        ..Spec::default()
    });
    let p = IpPacket::parse(&error_trigger[..]).unwrap();
    assert_eq!(forge::icmp_error(&p, kind, reporter4, &mut out), Err(Error::IcmpNotPermitted));
    let error_trigger = build(&Spec {
        v6: true,
        proto: Proto::Icmp,
        icmp_type: icmp::V6_PACKET_TOO_BIG,
        ..Spec::default()
    });
    let p = IpPacket::parse(&error_trigger[..]).unwrap();
    assert_eq!(forge::icmp_error(&p, kind, reporter6, &mut out), Err(Error::IcmpNotPermitted));

    // An echo request may get an error.
    let p = IpPacket::parse(vectors::IPV4_ICMP_ECHO).unwrap();
    assert!(forge::icmp_error(&p, kind, reporter4, &mut out).is_ok());

    // A fragment other than the first.
    let mut later = build(&Spec { dont_fragment: false, ..Spec::default() });
    later[6..8].copy_from_slice(&[0, 1]);
    let p = IpPacket::parse(&later[..]).unwrap();
    assert_eq!(forge::icmp_error(&p, kind, reporter4, &mut out), Err(Error::IcmpNotPermitted));

    // A multicast or broadcast destination, and a multicast source.
    for (offset, addr) in [
        (16, [224, 0, 0, 251]),
        (16, [255, 255, 255, 255]),
        (12, [239, 1, 1, 1]),
        (12, [0, 1, 2, 3]),
        (12, [240, 0, 0, 1]),
        (12, [255, 255, 255, 255]),
    ] {
        let mut bytes = vectors::IPV4_UDP_DNS_QUERY.to_vec();
        bytes[offset..offset + 4].copy_from_slice(&addr);
        let p = IpPacket::parse(&bytes[..]).unwrap();
        assert_eq!(forge::icmp_error(&p, kind, reporter4, &mut out), Err(Error::IcmpNotPermitted));
    }

    // IPv6 multicast destination: only Packet Too Big is allowed.
    let mut bytes = vectors::IPV6_TCP_PSH_ACK.to_vec();
    bytes[24] = 0xff;
    let p = IpPacket::parse(&bytes[..]).unwrap();
    assert_eq!(forge::icmp_error(&p, kind, reporter6, &mut out), Err(Error::IcmpNotPermitted));
    assert!(
        forge::icmp_error(&p, IcmpErrorKind::PacketTooBig { mtu: 1280 }, reporter6, &mut out)
            .is_ok()
    );

    // The reporter must be of the trigger's IP version.
    let p = IpPacket::parse(vectors::IPV4_TCP_SYN).unwrap();
    assert_eq!(forge::icmp_error(&p, kind, reporter6, &mut out), Err(Error::Unsupported));
}

#[test]
fn dns_response_packets() {
    let query = IpPacket::parse(vectors::IPV4_UDP_DNS_QUERY).unwrap();
    let mut out = [0u8; 600];
    let len = forge::dns_response(&query, dns::RCODE_NXDOMAIN, &mut out).unwrap();
    let p = parse_valid(&out[..len]);
    assert_eq!(p.verify_checksums().transport, ChecksumState::Valid);
    assert_eq!((p.src_port(), p.dst_port()), (Some(53), Some(53000)));
    assert_eq!((p.src_addr(), p.dst_addr()), (query.dst_addr(), query.src_addr()));
    let header = dns::DnsHeader::parse(p.payload()).unwrap();
    assert_eq!(header.id, 0xABCD);
    assert_eq!(header.flags, 0x8183);
    let question = dns::parse_question(p.payload()).unwrap();
    assert_eq!(question.name.to_string(), "example.com");
    assert_eq!(question.qtype, dns::TYPE_A);

    // Over IPv6, built from a packet of the test builder.
    let mut message = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    message.extend_from_slice(b"\x03www\x07example\x03org\x00\x00\x1c\x00\x01");
    let query_bytes = build(&Spec {
        v6: true,
        proto: Proto::Udp,
        src_port: 5353,
        dst_port: 53,
        payload: message,
        ..Spec::default()
    });
    let query = IpPacket::parse(&query_bytes[..]).unwrap();
    let mut out = [0u8; 600];
    let len = forge::dns_response(&query, dns::RCODE_SERVFAIL, &mut out).unwrap();
    let p = parse_valid(&out[..len]);
    assert_eq!((p.src_addr(), p.dst_addr()), (IpAddr::V6(DST6), IpAddr::V6(SRC6)));
    let header = dns::DnsHeader::parse(p.payload()).unwrap();
    assert_eq!(header.rcode(), dns::RCODE_SERVFAIL);
    assert_eq!(dns::parse_question(p.payload()).unwrap().qtype, dns::TYPE_AAAA);

    let tcp_query = IpPacket::parse(vectors::IPV4_TCP_SYN).unwrap();
    assert_eq!(forge::dns_response(&tcp_query, 3, &mut out), Err(Error::Unsupported));
    let query = IpPacket::parse(vectors::IPV4_UDP_DNS_QUERY).unwrap();
    assert_eq!(forge::dns_response(&query, 3, &mut out[..56]), Err(Error::BufferTooSmall));
}
