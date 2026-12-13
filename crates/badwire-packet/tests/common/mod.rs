// SPDX-License-Identifier: MIT OR Apache-2.0
//! Helpers shared by the integration tests.

#![allow(
    dead_code,
    unreachable_pub,
    reason = "shared helper module; each test binary uses only some items"
)]

pub mod vectors;

use std::net::{Ipv4Addr, Ipv6Addr};

use badwire_packet::icmp::IcmpHeader;
use badwire_packet::ipv4::Ipv4Header;
use badwire_packet::ipv6::Ipv6Header;
use badwire_packet::tcp::TcpHeader;
use badwire_packet::udp::UdpHeader;
use badwire_packet::{HeaderOptions, IpPacket};

/// Which transport a built packet carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
    /// Another protocol number, with an opaque payload.
    Other(u8),
}

/// What [`build`] puts in a packet. Checksums are always filled.
#[derive(Debug, Clone)]
pub struct Spec {
    pub v6: bool,
    pub proto: Proto,
    pub payload: Vec<u8>,
    pub ttl: u8,
    pub traffic_class: u8,
    pub flow_label: u32,
    pub dont_fragment: bool,
    pub identification: u16,
    pub ipv4_options: Vec<u8>,
    /// IPv6 only: add a Hop-by-Hop and a Destination Options header.
    pub ext_headers: bool,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub tcp_flags: u16,
    pub window: u16,
    pub tcp_options: Vec<u8>,
    /// UDP over IPv4 only: send checksum zero (none).
    pub udp_no_checksum: bool,
    pub icmp_type: u8,
}

impl Default for Spec {
    fn default() -> Self {
        Self {
            v6: false,
            proto: Proto::Tcp,
            payload: b"hello, world".to_vec(),
            ttl: 64,
            traffic_class: 0,
            flow_label: 0,
            dont_fragment: true,
            identification: 1,
            ipv4_options: Vec::new(),
            ext_headers: false,
            src_port: 40000,
            dst_port: 443,
            seq: 1000,
            ack: 2000,
            tcp_flags: badwire_packet::tcp::ACK | badwire_packet::tcp::PSH,
            window: 1024,
            tcp_options: Vec::new(),
            udp_no_checksum: false,
            icmp_type: 8,
        }
    }
}

pub const SRC4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
pub const DST4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
pub const SRC6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
pub const DST6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);

/// Pads options to a multiple of 4 with End of Option List bytes.
pub fn pad_options(mut options: Vec<u8>) -> Vec<u8> {
    while !options.len().is_multiple_of(4) {
        options.push(0);
    }
    options
}

/// Builds a packet with correct checksums.
pub fn build(spec: &Spec) -> Vec<u8> {
    let mut transport = Vec::new();
    let protocol = match spec.proto {
        Proto::Tcp => {
            let header = TcpHeader {
                src_port: spec.src_port,
                dst_port: spec.dst_port,
                seq: spec.seq,
                ack: spec.ack,
                flags: spec.tcp_flags,
                window: spec.window,
                checksum: 0,
                urgent_ptr: 0,
                options: HeaderOptions::new(&pad_options(spec.tcp_options.clone())).unwrap(),
            };
            let mut bytes = [0u8; 60];
            let len = header.write(&mut bytes).unwrap();
            transport.extend_from_slice(&bytes[..len]);
            6
        }
        Proto::Udp => {
            let header = UdpHeader {
                src_port: spec.src_port,
                dst_port: spec.dst_port,
                length: u16::try_from(8 + spec.payload.len()).unwrap(),
                // Non-zero, so recompute_checksums fills it.
                checksum: 0xFFFF,
            };
            let mut bytes = [0u8; 8];
            header.write(&mut bytes).unwrap();
            transport.extend_from_slice(&bytes);
            17
        }
        Proto::Icmp => {
            let header =
                IcmpHeader { icmp_type: spec.icmp_type, code: 0, checksum: 0, rest: [0, 1, 0, 2] };
            let mut bytes = [0u8; 8];
            header.write(&mut bytes).unwrap();
            transport.extend_from_slice(&bytes);
            if spec.v6 { 58 } else { 1 }
        }
        Proto::Other(p) => p,
    };
    transport.extend_from_slice(&spec.payload);

    let mut packet = Vec::new();
    if spec.v6 {
        let mut ext = Vec::new();
        let mut next = protocol;
        if spec.ext_headers {
            // Hop-by-Hop with PadN, then Destination Options with PadN.
            ext.extend_from_slice(&[60, 0, 1, 4, 0, 0, 0, 0]);
            ext.extend_from_slice(&[protocol, 0, 1, 4, 0, 0, 0, 0]);
            next = 0;
        }
        let header = Ipv6Header {
            traffic_class: spec.traffic_class,
            flow_label: spec.flow_label,
            payload_len: u16::try_from(ext.len() + transport.len()).unwrap(),
            next_header: next,
            hop_limit: spec.ttl,
            src: SRC6,
            dst: DST6,
        };
        let mut bytes = [0u8; 40];
        header.write(&mut bytes).unwrap();
        packet.extend_from_slice(&bytes);
        packet.extend_from_slice(&ext);
    } else {
        let options = HeaderOptions::new(&pad_options(spec.ipv4_options.clone())).unwrap();
        let header = Ipv4Header {
            dscp: spec.traffic_class >> 2,
            ecn: spec.traffic_class & 3,
            total_len: u16::try_from(20 + options.len() + transport.len()).unwrap(),
            identification: spec.identification,
            dont_fragment: spec.dont_fragment,
            ttl: spec.ttl,
            protocol,
            src: SRC4,
            dst: DST4,
            options,
            ..Ipv4Header::default()
        };
        let mut bytes = [0u8; 60];
        let len = header.write(&mut bytes).unwrap();
        packet.extend_from_slice(&bytes[..len]);
    }
    packet.extend_from_slice(&transport);
    IpPacket::parse(&mut packet[..]).unwrap().recompute_checksums().unwrap();
    if spec.udp_no_checksum && !spec.v6 && spec.proto == Proto::Udp {
        let mut p = IpPacket::parse(&mut packet[..]).unwrap();
        let off = p.transport_offset() + 6;
        p.as_mut_bytes()[off..off + 2].copy_from_slice(&[0, 0]);
    }
    packet
}

/// A TCP SYN with an MSS option, over IPv4 or IPv6.
pub fn syn(v6: bool, tcp_options: &[u8]) -> Vec<u8> {
    build(&Spec {
        v6,
        payload: Vec::new(),
        tcp_flags: badwire_packet::tcp::SYN,
        ack: 0,
        tcp_options: tcp_options.to_vec(),
        ..Spec::default()
    })
}
