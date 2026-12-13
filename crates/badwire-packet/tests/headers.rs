// SPDX-License-Identifier: MIT OR Apache-2.0
//! Unit tests for each header type: IPv4, IPv6 and its extension headers,
//! TCP, UDP and ICMP.

#![allow(
    clippy::unwrap_used,
    reason = "test code; allow-unwrap-in-tests does not cover helper functions"
)]

mod common;

use std::net::{Ipv4Addr, Ipv6Addr};

use badwire_packet::Error;
use badwire_packet::icmp::{self, IcmpHeader};
use badwire_packet::ipv4::{self, Ipv4Header, Ipv4Option};
use badwire_packet::ipv6::{self, ExtensionHeaders, Ipv6Header};
use badwire_packet::tcp::{self, TcpHeader, TcpOption};
use badwire_packet::udp::UdpHeader;
use common::vectors;

fn roundtrip_ipv4(bytes: &[u8]) -> Ipv4Header {
    let header = Ipv4Header::parse(bytes).unwrap();
    let mut out = [0u8; 60];
    let len = header.write(&mut out).unwrap();
    assert_eq!(&out[..len], &bytes[..len]);
    header
}

#[test]
fn ipv4_fields() {
    let h = roundtrip_ipv4(vectors::IPV4_TCP_SYN);
    assert_eq!(h.header_len(), 20);
    assert_eq!(h.total_len, 52);
    assert_eq!(h.identification, 0x1234);
    assert!(h.dont_fragment && !h.more_fragments && !h.reserved_flag);
    assert_eq!(h.fragment_offset, 0);
    assert_eq!(h.ttl, 128);
    assert_eq!(h.protocol, 6);
    assert_eq!(h.src, Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(h.dst, Ipv4Addr::new(198, 51, 100, 2));
    assert!(!h.is_fragment());
    assert_eq!(ipv4::header_checksum(vectors::IPV4_TCP_SYN).unwrap(), h.checksum);
}

#[test]
fn ipv4_options() {
    let h = roundtrip_ipv4(vectors::IPV4_RR_UDP);
    assert_eq!(h.header_len(), 32);
    assert_eq!(h.dscp, 0xB8 >> 2);
    assert_eq!(h.ecn, 0);
    let options: Vec<Ipv4Option<'_>> = h.options_iter().collect();
    assert_eq!(options.len(), 1);
    assert_eq!(options[0].kind, ipv4::OPTION_RECORD_ROUTE);
    assert_eq!(options[0].data.len(), 9);

    let h = roundtrip_ipv4(vectors::IPV4_LSRR_UDP);
    let kinds: Vec<u8> = h.options_iter().map(|o| o.kind).collect();
    assert_eq!(kinds, [ipv4::OPTION_NOP, ipv4::OPTION_LSRR]);
}

#[test]
fn ipv4_padding_after_eol_is_kept() {
    let mut bytes = vectors::IPV4_ICMP_ECHO[..20].to_vec();
    bytes[0] = 0x46;
    bytes[3] += 4;
    // EOL, then non-zero padding that is never read.
    bytes.extend_from_slice(&[0, 0xAA, 0xBB, 0xCC]);
    let h = roundtrip_ipv4(&bytes);
    assert_eq!(h.options_iter().count(), 0);
}

#[test]
fn ipv4_errors() {
    let good = vectors::IPV4_TCP_SYN;
    assert_eq!(Ipv4Header::parse(&good[..19]), Err(Error::Truncated));
    assert_eq!(Ipv4Header::parse(&[]), Err(Error::Truncated));

    let mut bad = good.to_vec();
    bad[0] = 0x65;
    assert_eq!(Ipv4Header::parse(&bad), Err(Error::BadVersion));

    let mut bad = good.to_vec();
    bad[0] = 0x44;
    assert_eq!(Ipv4Header::parse(&bad), Err(Error::BadHeaderLength));

    let mut bad = good.to_vec();
    bad[0] = 0x4F;
    assert_eq!(Ipv4Header::parse(&bad), Err(Error::Truncated));

    let mut bad = good.to_vec();
    bad[2..4].copy_from_slice(&19u16.to_be_bytes());
    assert_eq!(Ipv4Header::parse(&bad), Err(Error::BadLength));

    // An option with length 1, and one that runs past the header.
    for option in [[7u8, 1, 0, 0], [7, 9, 4, 0]] {
        let mut bad = good[..20].to_vec();
        bad[0] = 0x46;
        bad.extend_from_slice(&option);
        bad.extend_from_slice(&[0; 40]);
        assert_eq!(Ipv4Header::parse(&bad), Err(Error::BadOption), "{option:?}");
    }
}

#[test]
fn ipv4_write_rejects_out_of_range_fields() {
    let mut out = [0u8; 60];
    for h in [
        Ipv4Header { dscp: 64, ..Ipv4Header::default() },
        Ipv4Header { ecn: 4, ..Ipv4Header::default() },
        Ipv4Header { fragment_offset: 0x2000, ..Ipv4Header::default() },
    ] {
        assert_eq!(h.write(&mut out), Err(Error::InvalidValue));
    }
    assert_eq!(Ipv4Header::default().write(&mut out[..19]), Err(Error::BufferTooSmall));
}

#[test]
fn ipv6_fields_and_roundtrip() {
    let bytes = vectors::IPV6_TCP_PSH_ACK;
    let h = Ipv6Header::parse(bytes).unwrap();
    assert_eq!(h.payload_len, 25);
    assert_eq!(h.next_header, 6);
    assert_eq!(h.hop_limit, 64);
    assert_eq!(h.src, "2001:db8::1".parse::<Ipv6Addr>().unwrap());
    assert_eq!(h.dst, "2001:db8::2".parse::<Ipv6Addr>().unwrap());
    let mut out = [0u8; 40];
    assert_eq!(h.write(&mut out), Ok(40));
    assert_eq!(&out[..], &bytes[..40]);

    let h = Ipv6Header { traffic_class: 0xB9, flow_label: 0xABCDE, ..h };
    h.write(&mut out).unwrap();
    let back = Ipv6Header::parse(&out).unwrap();
    assert_eq!(back, h);
    assert_eq!(back.dscp(), 0xB9 >> 2);
    assert_eq!(back.ecn(), 1);
}

#[test]
fn ipv6_errors() {
    let bytes = vectors::IPV6_TCP_PSH_ACK;
    assert_eq!(Ipv6Header::parse(&bytes[..39]), Err(Error::Truncated));
    let mut bad = bytes.to_vec();
    bad[0] = 0x40;
    assert_eq!(Ipv6Header::parse(&bad), Err(Error::BadVersion));
    let h = Ipv6Header { flow_label: 0x10_0000, ..Ipv6Header::default() };
    assert_eq!(h.write(&mut [0u8; 40]), Err(Error::InvalidValue));
}

#[test]
fn ipv6_extension_chain() {
    let bytes = vectors::IPV6_HBH_DEST_UDP;
    let headers: Vec<_> = ExtensionHeaders::new(bytes[6], &bytes[40..]).collect();
    assert_eq!(headers.len(), 2);
    let hbh = headers[0].unwrap();
    let dest = headers[1].unwrap();
    assert_eq!((hbh.kind, hbh.offset, hbh.bytes.len(), hbh.next_header()), (0, 0, 8, 60));
    assert_eq!((dest.kind, dest.offset, dest.bytes.len(), dest.next_header()), (60, 8, 8, 17));
}

#[test]
fn ipv6_extension_lengths() {
    // Authentication header: length in 4-byte units, plus 2.
    let mut chain = vec![ipv6::DESTINATION_OPTIONS, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    // Destination options with length 1: 16 bytes.
    chain.extend_from_slice(&[17, 1]);
    chain.extend_from_slice(&[0; 14]);
    let headers: Vec<_> =
        ExtensionHeaders::new(ipv6::AUTHENTICATION, &chain).map(Result::unwrap).collect();
    assert_eq!(headers.len(), 2);
    assert_eq!(headers[0].bytes.len(), 12);
    assert_eq!(headers[1].offset, 12);
    assert_eq!(headers[1].bytes.len(), 16);

    // A header that runs past the end is an error, and ends the walk.
    let items: Vec<_> = ExtensionHeaders::new(ipv6::HOP_BY_HOP, &chain[..7]).collect();
    assert_eq!(items, [Err(Error::Truncated)]);

    // ESP ends the walk: what follows is encrypted.
    assert_eq!(ExtensionHeaders::new(ipv6::ESP, &chain).count(), 0);
}

#[test]
fn ipv6_fragment_header() {
    // Fragment header: next 17, offset 0x100 (units of 8), M set, id 7.
    let chain = [17, 0, 0x08, 0x01, 0, 0, 0, 7, 0xAA, 0xBB];
    let mut iter = ExtensionHeaders::new(ipv6::FRAGMENT, &chain);
    let fragment = iter.next().unwrap().unwrap().fragment().unwrap();
    assert_eq!(fragment.offset, 0x100);
    assert!(fragment.more && fragment.is_fragmented());
    assert_eq!(fragment.identification, 7);
    // A non-first fragment ends the walk even if the next header says
    // Hop-by-Hop: the bytes after it are data.
    let chain = [0, 0, 0x00, 0x08, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut iter = ExtensionHeaders::new(ipv6::FRAGMENT, &chain);
    assert!(iter.next().unwrap().is_ok());
    assert!(iter.next().is_none());
    // An atomic fragment is not a fragment (RFC 6946).
    let chain = [17, 0, 0, 0, 0, 0, 0, 1];
    let fragment = ExtensionHeaders::new(ipv6::FRAGMENT, &chain).next().unwrap().unwrap();
    assert!(!fragment.fragment().unwrap().is_fragmented());
}

#[test]
fn tcp_syn_options() {
    let bytes = &vectors::IPV4_TCP_SYN[20..];
    let h = TcpHeader::parse(bytes).unwrap();
    assert_eq!((h.src_port, h.dst_port), (49152, 80));
    assert_eq!(h.seq, 0x0102_0304);
    assert_eq!(h.flags, tcp::SYN);
    assert!(h.has(tcp::SYN) && !h.has(tcp::ACK));
    assert_eq!(h.window, 65535);
    assert_eq!(h.header_len(), 32);
    let options: Vec<TcpOption<'_>> = h.options_iter().collect();
    assert_eq!(
        options,
        [
            TcpOption::Mss(1460),
            TcpOption::Nop,
            TcpOption::WindowScale(8),
            TcpOption::Nop,
            TcpOption::Nop,
            TcpOption::SackPermitted,
        ]
    );
    assert_eq!(h.mss(), Some(1460));
    let mut out = [0u8; 60];
    let len = h.write(&mut out).unwrap();
    assert_eq!(&out[..len], bytes);
}

#[test]
fn tcp_option_decoding() {
    let options = [
        8, 10, 0, 0, 0, 1, 0, 0, 0, 2, // timestamps
        5, 10, 0, 0, 0, 1, 0, 0, 0, 9, // one SACK block
        2, 3, 9, // MSS with the wrong length
        0, // end of list
    ];
    let decoded: Vec<_> = tcp::TcpOptions::new(&options).collect();
    assert_eq!(
        decoded,
        [
            TcpOption::Timestamps { value: 1, echo_reply: 2 },
            TcpOption::Sack(&[0, 0, 0, 1, 0, 0, 0, 9]),
            TcpOption::Unknown { kind: 2, data: &[9] },
        ]
    );
}

#[test]
fn tcp_errors() {
    let bytes = &vectors::IPV4_TCP_SYN[20..];
    assert_eq!(TcpHeader::parse(&bytes[..19]), Err(Error::Truncated));
    assert_eq!(TcpHeader::parse(&bytes[..31]), Err(Error::Truncated));
    let mut bad = bytes.to_vec();
    bad[12] = 0x40;
    assert_eq!(TcpHeader::parse(&bad), Err(Error::BadHeaderLength));
    let mut bad = bytes.to_vec();
    bad[20..24].copy_from_slice(&[2, 0, 0, 0]);
    assert_eq!(TcpHeader::parse(&bad), Err(Error::BadOption));
    let h = TcpHeader { flags: 0x1000, ..TcpHeader::default() };
    assert_eq!(h.write(&mut [0u8; 60]), Err(Error::InvalidValue));
}

#[test]
fn udp_header() {
    let bytes = &vectors::IPV4_UDP_DNS_QUERY[20..];
    let h = UdpHeader::parse(bytes).unwrap();
    assert_eq!((h.src_port, h.dst_port, h.length), (53000, 53, 37));
    let mut out = [0u8; 8];
    assert_eq!(h.write(&mut out), Ok(8));
    assert_eq!(&out, &bytes[..8]);
    assert_eq!(UdpHeader::parse(&bytes[..7]), Err(Error::Truncated));
}

#[test]
fn icmp_header() {
    let bytes = &vectors::IPV4_ICMP_ECHO[20..];
    let h = IcmpHeader::parse(bytes).unwrap();
    assert_eq!((h.icmp_type, h.code, h.rest), (icmp::V4_ECHO_REQUEST, 0, [0, 1, 0, 1]));
    let mut out = [0u8; 8];
    h.write(&mut out).unwrap();
    assert_eq!(&out, &bytes[..8]);
    assert_eq!(IcmpHeader::parse(&bytes[..7]), Err(Error::Truncated));

    let h6 = IcmpHeader::parse(&vectors::IPV6_ICMPV6_ECHO[40..]).unwrap();
    assert_eq!(h6.icmp_type, icmp::V6_ECHO_REQUEST);

    assert!(icmp::is_v4_error(icmp::V4_DEST_UNREACHABLE));
    assert!(icmp::is_v4_error(icmp::V4_TIME_EXCEEDED));
    assert!(!icmp::is_v4_error(icmp::V4_ECHO_REQUEST));
    assert!(icmp::is_v6_error(icmp::V6_PACKET_TOO_BIG));
    assert!(!icmp::is_v6_error(icmp::V6_ECHO_REPLY));
}
