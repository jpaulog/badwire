// SPDX-License-Identifier: MIT OR Apache-2.0
//! Property tests: parse then serialise is the identity, a recomputed
//! checksum verifies, and incremental update equals full recomputation.

#![allow(
    clippy::unwrap_used,
    reason = "test code; allow-unwrap-in-tests does not cover helper functions"
)]

mod common;

use badwire_packet::checksum::{internet_checksum, update_bytes};
use badwire_packet::dns::{self, DnsHeader, build_response, parse_question};
use badwire_packet::icmp::IcmpHeader;
use badwire_packet::ipv4::Ipv4Header;
use badwire_packet::ipv6::Ipv6Header;
use badwire_packet::tcp::TcpHeader;
use badwire_packet::udp::UdpHeader;
use badwire_packet::{HeaderOptions, IpPacket, TransportKind};
use common::{Proto, Spec, build, pad_options};
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::test_runner::RngSeed;

/// Well-formed kind-length-value options, at most 40 bytes, padded.
fn options() -> impl Strategy<Value = Vec<u8>> {
    vec((1u8..=255, vec(any::<u8>(), 0..6)), 0..8).prop_map(|items| {
        let mut out = Vec::new();
        for (kind, data) in items {
            let option: Vec<u8> = if kind == 1 {
                vec![1]
            } else {
                let mut o = vec![kind, u8::try_from(data.len() + 2).unwrap()];
                o.extend_from_slice(&data);
                o
            };
            if out.len() + option.len() > 40 {
                break;
            }
            out.extend_from_slice(&option);
        }
        pad_options(out)
    })
}

fn proto() -> impl Strategy<Value = Proto> {
    prop_oneof![Just(Proto::Tcp), Just(Proto::Udp), Just(Proto::Icmp), Just(Proto::Other(47))]
}

fn spec() -> impl Strategy<Value = Spec> {
    let ip = (
        any::<bool>(),
        proto(),
        vec(any::<u8>(), 0..300),
        any::<u8>(),
        any::<u8>(),
        0u32..=0xF_FFFF,
        any::<bool>(),
        any::<u16>(),
        options(),
        any::<bool>(),
    );
    let transport = (
        any::<u16>(),
        any::<u16>(),
        any::<u32>(),
        any::<u32>(),
        0u16..=0xFFF,
        any::<u16>(),
        options(),
        any::<bool>(),
        // Echo request and reply only: errors are tested elsewhere.
        prop_oneof![Just(8u8), Just(0u8), Just(128u8), Just(129u8)],
    );
    (ip, transport).prop_map(
        |(
            (
                v6,
                proto,
                payload,
                ttl,
                traffic_class,
                flow_label,
                dont_fragment,
                identification,
                ipv4_options,
                ext,
            ),
            (
                src_port,
                dst_port,
                seq,
                ack,
                tcp_flags,
                window,
                tcp_options,
                udp_no_checksum,
                icmp_type,
            ),
        )| Spec {
            v6,
            proto,
            payload,
            ttl,
            traffic_class,
            flow_label,
            dont_fragment,
            identification,
            ipv4_options,
            ext_headers: ext,
            src_port,
            dst_port,
            seq,
            ack,
            tcp_flags,
            window,
            tcp_options,
            udp_no_checksum,
            icmp_type,
        },
    )
}

/// Rebuilds a packet from its decoded headers and its raw extension
/// headers and payload.
fn reserialise(p: &IpPacket<&[u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 60];
    if let Some(h) = p.ipv4_header() {
        let n = h.write(&mut buf).unwrap();
        out.extend_from_slice(&buf[..n]);
    }
    if let Some(h) = p.ipv6_header() {
        let n = h.write(&mut buf).unwrap();
        out.extend_from_slice(&buf[..n]);
        for ext in p.extension_headers() {
            out.extend_from_slice(ext.unwrap().bytes);
        }
    }
    let n = match p.transport() {
        TransportKind::Tcp => p.tcp_header().unwrap().write(&mut buf).unwrap(),
        TransportKind::Udp => p.udp_header().unwrap().write(&mut buf).unwrap(),
        TransportKind::Icmpv4 | TransportKind::Icmpv6 => {
            p.icmp_header().unwrap().write(&mut buf).unwrap()
        }
        TransportKind::Opaque => 0,
    };
    out.extend_from_slice(&buf[..n]);
    out.extend_from_slice(p.payload());
    out
}

#[derive(Debug, Clone)]
enum Op {
    Ttl(u8),
    Dscp(u8),
    Ecn(u8),
    DontFragment(bool),
    Window(u16),
    Mss(u16),
    Payload(usize, Vec<u8>),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        any::<u8>().prop_map(Op::Ttl),
        (0u8..64).prop_map(Op::Dscp),
        (0u8..4).prop_map(Op::Ecn),
        any::<bool>().prop_map(Op::DontFragment),
        any::<u16>().prop_map(Op::Window),
        any::<u16>().prop_map(Op::Mss),
        (0usize..300, vec(any::<u8>(), 0..20)).prop_map(|(o, d)| Op::Payload(o, d)),
    ]
}

fn apply(p: &mut IpPacket<&mut [u8]>, op: &Op) {
    // Ops that do not apply to this packet return errors; that is fine.
    let _ = match op {
        Op::Ttl(v) => p.set_ttl(*v),
        Op::Dscp(v) => p.set_dscp(*v),
        Op::Ecn(v) => p.set_ecn(*v),
        Op::DontFragment(v) => p.set_dont_fragment(*v),
        Op::Window(v) => p.set_tcp_window(*v),
        Op::Mss(v) => p.set_tcp_mss(*v),
        Op::Payload(offset, data) => p.write_payload(*offset, data),
    };
}

fn label() -> impl Strategy<Value = Vec<u8>> {
    vec(any::<u8>(), 1..=63)
}

proptest! {
    // A fixed seed keeps tier 1 deterministic (specification, section 12);
    // the fuzz targets explore further. No regression files are written.
    #![proptest_config(ProptestConfig {
        cases: 2000,
        rng_seed: RngSeed::Fixed(0x6261_6477_6972_6501),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Building, parsing and rebuilding a packet from its decoded headers
    /// gives the same bytes.
    #[test]
    fn packet_parse_then_serialise_is_identity(spec in spec()) {
        let bytes = build(&spec);
        let p = IpPacket::parse(&bytes[..]).unwrap();
        prop_assert_eq!(p.as_bytes(), &bytes[..]);
        prop_assert_eq!(reserialise(&p), bytes.clone());
        prop_assert_eq!(p.payload(), &spec.payload[..]);
    }

    /// For any bytes a header parser accepts, writing the parsed header
    /// gives back the same bytes.
    #[test]
    fn header_parsers_roundtrip_any_input(bytes in vec(any::<u8>(), 0..80)) {
        let mut out = [0u8; 60];
        if let Ok(h) = Ipv4Header::parse(&bytes) {
            let n = h.write(&mut out).unwrap();
            prop_assert_eq!(&out[..n], &bytes[..n]);
        }
        if let Ok(h) = Ipv6Header::parse(&bytes) {
            let n = h.write(&mut out).unwrap();
            prop_assert_eq!(&out[..n], &bytes[..n]);
        }
        if let Ok(h) = TcpHeader::parse(&bytes) {
            let n = h.write(&mut out).unwrap();
            prop_assert_eq!(&out[..n], &bytes[..n]);
        }
        if let Ok(h) = UdpHeader::parse(&bytes) {
            let n = h.write(&mut out).unwrap();
            prop_assert_eq!(&out[..n], &bytes[..n]);
        }
        if let Ok(h) = IcmpHeader::parse(&bytes) {
            let n = h.write(&mut out).unwrap();
            prop_assert_eq!(&out[..n], &bytes[..n]);
        }
        if let Ok(h) = DnsHeader::parse(&bytes) {
            let n = h.write(&mut out).unwrap();
            prop_assert_eq!(&out[..n], &bytes[..n]);
        }
    }

    /// Writing a header and parsing it back gives the same header.
    #[test]
    fn header_write_then_parse_is_identity(
        fields in (any::<u16>(), any::<u16>(), any::<u32>(), any::<u32>(), 0u16..=0xFFF, any::<u16>()),
        tcp_options in options(),
        ip in (0u8..64, 0u8..4, any::<u16>(), any::<bool>(), any::<bool>(), 0u16..=0x1FFF, any::<u8>(), any::<u8>()),
        ip_options in options(),
    ) {
        let (src_port, dst_port, seq, ack, flags, window) = fields;
        let t = TcpHeader {
            src_port, dst_port, seq, ack, flags, window,
            checksum: window ^ 0x5555,
            urgent_ptr: dst_port,
            options: HeaderOptions::new(&tcp_options).unwrap(),
        };
        let mut out = [0u8; 60];
        let n = t.write(&mut out).unwrap();
        prop_assert_eq!(TcpHeader::parse(&out[..n]).unwrap(), t);

        let (dscp, ecn, identification, dont_fragment, more_fragments, fragment_offset, ttl, protocol) = ip;
        let options = HeaderOptions::new(&ip_options).unwrap();
        let h = Ipv4Header {
            dscp, ecn, identification, dont_fragment, more_fragments, fragment_offset, ttl, protocol,
            total_len: u16::try_from(20 + options.len()).unwrap() + u16::from(ttl),
            checksum: identification,
            options,
            ..Ipv4Header::default()
        };
        let n = h.write(&mut out).unwrap();
        prop_assert_eq!(Ipv4Header::parse(&out[..n]).unwrap(), h);
    }

    /// The whole-packet parser never panics, and anything it accepts can be
    /// read in full.
    #[test]
    fn packet_parser_total_on_any_input(bytes in vec(any::<u8>(), 0..200)) {
        if let Ok(p) = IpPacket::parse(&bytes[..]) {
            let _ = (p.src_addr(), p.dst_addr(), p.ttl(), p.dscp(), p.ecn(), p.payload().len());
            let _ = (p.tcp_header(), p.udp_header(), p.icmp_header(), p.verify_checksums());
            prop_assert!(p.payload_offset() <= p.total_len());
            prop_assert!(p.total_len() <= bytes.len());
        }
    }

    /// After a random byte of the transport data changes, recomputing the
    /// checksums makes them verify.
    #[test]
    fn recomputed_checksums_verify(spec in spec(), at in any::<usize>(), flip in 1u8..=255) {
        let mut bytes = build(&spec);
        let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
        prop_assert!(p.verify_checksums().is_valid());
        let len = p.payload().len();
        if len > 0 {
            p.payload_mut()[at % len] ^= flip;
        }
        p.recompute_checksums().unwrap();
        prop_assert!(p.verify_checksums().is_valid());
    }

    /// Every in-place mutation updates checksums incrementally to exactly
    /// what a full recomputation gives.
    #[test]
    fn incremental_update_equals_full_recomputation(spec in spec(), ops in vec(op(), 1..8)) {
        let mut bytes = build(&spec);
        {
            let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
            for op in &ops {
                apply(&mut p, op);
            }
        }
        let mut full = bytes.clone();
        IpPacket::parse(&mut full[..]).unwrap().recompute_checksums().unwrap();
        prop_assert_eq!(bytes, full);
    }

    /// The same, for SYNs that always carry an MSS option somewhere.
    #[test]
    fn mss_rewrite_equals_full_recomputation(
        v6 in any::<bool>(),
        nops in 0usize..4,
        before in 0u16..=0xFFFF,
        after in any::<u16>(),
    ) {
        let mut options = vec![1; nops];
        options.extend_from_slice(&[2, 4]);
        options.extend_from_slice(&before.to_be_bytes());
        let mut bytes = common::syn(v6, &options);
        let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
        p.set_tcp_mss(after).unwrap();
        prop_assert_eq!(p.tcp_header().unwrap().mss(), Some(after));
        let mut full = bytes.clone();
        IpPacket::parse(&mut full[..]).unwrap().recompute_checksums().unwrap();
        prop_assert_eq!(bytes, full);
    }

    /// Incremental update of raw data at any offset equals recomputation,
    /// unless the result is all zeros, whose checksum is ambiguous in ones'
    /// complement (0x0000 and 0xFFFF).
    #[test]
    fn raw_incremental_update(
        data in vec(any::<u8>(), 1..200),
        at in any::<usize>(),
        new in vec(any::<u8>(), 0..20),
    ) {
        let start = at % data.len();
        let end = (start + new.len()).min(data.len());
        let new = &new[..end - start];
        let mut changed = data.clone();
        changed[start..end].copy_from_slice(new);
        prop_assume!(changed.iter().any(|&b| b != 0));
        let incremental = update_bytes(internet_checksum(&data), start % 2 == 1, &data[start..end], new);
        prop_assert_eq!(incremental, internet_checksum(&changed));
    }

    /// Truncation keeps the packet valid and parseable.
    #[test]
    fn truncation_keeps_packets_valid(spec in spec(), keep in any::<usize>()) {
        let mut bytes = build(&spec);
        let mut p = IpPacket::parse(&mut bytes[..]).unwrap();
        let keep = keep % (p.payload().len() + 1);
        let new_len = p.truncate_payload(keep).unwrap();
        prop_assert!(p.verify_checksums().is_valid());
        bytes.truncate(new_len);
        let p = IpPacket::parse(&bytes[..]).unwrap();
        prop_assert_eq!(p.payload(), &spec.payload[..keep]);
        prop_assert!(p.verify_checksums().is_valid());
    }

    /// DNS names survive a query and a minimal response unchanged.
    #[test]
    fn dns_question_roundtrip(labels in vec(label(), 0..4), qtype in any::<u16>(), rcode in 0u8..16) {
        let mut wire = Vec::new();
        for l in &labels {
            wire.push(u8::try_from(l.len()).unwrap());
            wire.extend_from_slice(l);
        }
        wire.push(0);
        prop_assume!(wire.len() <= dns::MAX_NAME_LEN);
        let mut msg = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        msg.extend_from_slice(&wire);
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&[0, 1]);
        let q = parse_question(&msg).unwrap();
        prop_assert_eq!(q.name.as_wire(), &wire[..]);
        prop_assert_eq!(q.qtype, qtype);
        let mut out = [0u8; 600];
        let n = build_response(&msg, rcode, &mut out).unwrap();
        let r = parse_question(&out[..n]).unwrap();
        prop_assert_eq!(r, q);
        prop_assert_eq!(DnsHeader::parse(&out).unwrap().rcode(), rcode);
    }
}
