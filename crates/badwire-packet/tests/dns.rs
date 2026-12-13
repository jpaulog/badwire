// SPDX-License-Identifier: MIT OR Apache-2.0
//! Tests of DNS question parsing, name decompression and minimal responses.

#![allow(
    clippy::unwrap_used,
    reason = "test code; allow-unwrap-in-tests does not cover helper functions"
)]

use badwire_packet::Error;
use badwire_packet::dns::{
    self, DnsHeader, MAX_POINTERS, build_response, parse_question, read_name, tcp_message,
};

fn header(id: u16, flags: u16, qd: u16, an: u16) -> Vec<u8> {
    let mut out = vec![0u8; 12];
    DnsHeader {
        id,
        flags,
        question_count: qd,
        answer_count: an,
        authority_count: 0,
        additional_count: 0,
    }
    .write(&mut out)
    .unwrap();
    out
}

fn name(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in text.split('.').filter(|l| !l.is_empty()) {
        out.push(u8::try_from(label.len()).unwrap());
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn query(text: &str, qtype: u16) -> Vec<u8> {
    let mut msg = header(0xBEEF, 0x0100, 1, 0);
    msg.extend_from_slice(&name(text));
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&dns::CLASS_IN.to_be_bytes());
    msg
}

#[test]
fn question_of_a_query() {
    let msg = query("www.Example.com", dns::TYPE_AAAA);
    let q = parse_question(&msg).unwrap();
    assert_eq!(q.name.to_string(), "www.Example.com");
    assert_eq!(q.qtype, dns::TYPE_AAAA);
    assert_eq!(q.qclass, dns::CLASS_IN);
    assert_eq!(q.name.labels().count(), 3);
    assert_eq!(q.name.as_wire(), name("www.Example.com").as_slice());
    let lower = parse_question(&query("www.example.COM", 1)).unwrap();
    assert!(q.name.eq_ignore_ascii_case(&lower.name));
    assert_ne!(q.name, lower.name);
    let h = DnsHeader::parse(&msg).unwrap();
    assert!(!h.is_response() && h.recursion_desired() && !h.truncated());
    assert_eq!((h.opcode(), h.rcode()), (0, 0));
}

#[test]
fn question_and_compressed_answer_of_a_response() {
    // Response: question example.com A, answer with a pointer to offset 12.
    let mut msg = header(1, 0x8180, 1, 1);
    msg.extend_from_slice(&name("example.com"));
    msg.extend_from_slice(&[0, 1, 0, 1]);
    let answer_at = msg.len();
    msg.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 215, 14]);
    let q = parse_question(&msg).unwrap();
    assert_eq!(q.name.to_string(), "example.com");
    let (answer_name, end) = read_name(&msg, answer_at).unwrap();
    assert_eq!(answer_name, q.name);
    assert_eq!(end, answer_at + 2);

    // A label sequence that ends in a pointer: "www" then the pointer.
    let mut msg2 = msg.clone();
    let at = msg2.len();
    msg2.extend_from_slice(&[3, b'w', b'w', b'w', 0xC0, 12]);
    let (n, end) = read_name(&msg2, at).unwrap();
    assert_eq!(n.to_string(), "www.example.com");
    assert_eq!(end, at + 6);

    // A pointer to a pointer.
    let at2 = msg2.len();
    msg2.extend_from_slice(&[0xC0, u8::try_from(at).unwrap()]);
    assert_eq!(read_name(&msg2, at2).unwrap().0.to_string(), "www.example.com");
}

#[test]
fn compression_loops_are_rejected() {
    let base = header(1, 0, 1, 0);
    // A pointer to itself.
    let mut msg = base.clone();
    msg.extend_from_slice(&[0xC0, 12]);
    assert_eq!(read_name(&msg, 12).unwrap_err(), Error::DnsPointerLoop);
    // A forward pointer.
    let mut msg = base.clone();
    msg.extend_from_slice(&[0xC0, 14, 0]);
    assert_eq!(read_name(&msg, 12).unwrap_err(), Error::DnsPointerLoop);
    // Two pointers that point at each other's label sequences.
    let mut msg = base.clone();
    msg.extend_from_slice(&[1, b'a', 0xC0, 16, 1, b'b', 0xC0, 12]);
    assert_eq!(read_name(&msg, 16).unwrap_err(), Error::DnsPointerLoop);
    assert_eq!(read_name(&msg, 12).unwrap_err(), Error::DnsPointerLoop);
}

#[test]
fn pointer_chain_limit() {
    // Root name at 12, then pointers that each point at the one before.
    let chain = |count: usize| {
        let mut msg = header(1, 0, 1, 0);
        msg.push(0);
        let mut target = 12u16;
        for _ in 0..count {
            let at = u16::try_from(msg.len()).unwrap();
            msg.extend_from_slice(&(0xC000 | target).to_be_bytes());
            target = at;
        }
        (msg, usize::from(target))
    };
    let (msg, last) = chain(MAX_POINTERS);
    let (n, _) = read_name(&msg, last).unwrap();
    assert_eq!(n.to_string(), ".");
    let (msg, last) = chain(MAX_POINTERS + 1);
    assert_eq!(read_name(&msg, last).unwrap_err(), Error::DnsPointerLoop);
}

#[test]
fn name_length_limits() {
    let label = |n: usize| "a".repeat(n);
    // 64 + 64 + 64 + 62 + root = 255 bytes: the longest name.
    let longest = [label(63), label(63), label(63), label(61)].join(".");
    let q = parse_question(&query(&longest, 1)).unwrap();
    assert_eq!(q.name.as_wire().len(), 255);
    let too_long = [label(63), label(63), label(63), label(62)].join(".");
    assert_eq!(parse_question(&query(&too_long, 1)).unwrap_err(), Error::BadDnsName);

    // Label types 01 and 10 are reserved.
    for first in [0x40, 0x80] {
        let mut msg = header(1, 0, 1, 0);
        msg.extend_from_slice(&[first, 0, 0, 1, 0, 1]);
        assert_eq!(parse_question(&msg).unwrap_err(), Error::BadDnsName);
    }
}

#[test]
fn malformed_messages() {
    let msg = query("example.com", 1);
    for len in 0..msg.len() {
        assert!(parse_question(&msg[..len]).is_err(), "prefix {len}");
    }
    assert_eq!(parse_question(&header(1, 0, 0, 0)).unwrap_err(), Error::NoDnsQuestion);
}

#[test]
fn display_escapes() {
    let mut msg = header(1, 0, 1, 0);
    msg.extend_from_slice(&[3, b'a', b'.', b'b', 2, 0x01, b'\\', 0, 0, 1, 0, 1]);
    let q = parse_question(&msg).unwrap();
    assert_eq!(q.name.to_string(), "a\\.b.\\001\\\\");
    assert_eq!(format!("{:?}", q.name), "DnsName(a\\.b.\\001\\\\)");
}

#[test]
fn minimal_response() {
    for rcode in [dns::RCODE_NXDOMAIN, dns::RCODE_SERVFAIL, dns::RCODE_REFUSED, dns::RCODE_NOERROR]
    {
        let msg = query("example.org", dns::TYPE_MX);
        let mut out = [0u8; 512];
        let len = build_response(&msg, rcode, &mut out).unwrap();
        let response = &out[..len];
        let h = DnsHeader::parse(response).unwrap();
        assert_eq!(h.id, 0xBEEF);
        assert!(h.is_response() && h.recursion_desired() && !h.truncated());
        assert_eq!(h.flags & 0x0080, 0x0080, "RA set");
        assert_eq!(h.rcode(), rcode);
        assert_eq!(
            (h.question_count, h.answer_count, h.authority_count, h.additional_count),
            (1, 0, 0, 0)
        );
        // Same question, byte for byte.
        assert_eq!(&response[12..], &msg[12..]);
    }
}

#[test]
fn minimal_response_from_a_response() {
    // A response with an answer section: the minimal response carries only
    // the question.
    let mut msg = header(7, 0x8180, 1, 1);
    msg.extend_from_slice(&name("example.net"));
    msg.extend_from_slice(&[0, 1, 0, 1]);
    msg.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
    let mut out = [0u8; 512];
    let len = build_response(&msg, dns::RCODE_NXDOMAIN, &mut out).unwrap();
    assert_eq!(len, 12 + 13 + 4);
    let h = DnsHeader::parse(&out).unwrap();
    assert_eq!((h.id, h.answer_count, h.rcode()), (7, 0, dns::RCODE_NXDOMAIN));
}

#[test]
fn response_errors() {
    let msg = query("example.org", 1);
    let mut out = [0u8; 512];
    assert_eq!(build_response(&msg, 16, &mut out), Err(Error::InvalidValue));
    assert_eq!(build_response(&msg, 3, &mut out[..20]), Err(Error::BufferTooSmall));
    assert_eq!(build_response(&msg[..5], 3, &mut out), Err(Error::Truncated));
}

#[test]
fn tcp_length_prefix() {
    let msg = query("example.org", 1);
    let mut framed = u16::try_from(msg.len()).unwrap().to_be_bytes().to_vec();
    framed.extend_from_slice(&msg);
    assert_eq!(tcp_message(&framed).unwrap(), msg.as_slice());
    framed.extend_from_slice(&[1, 2, 3]);
    assert_eq!(tcp_message(&framed).unwrap(), msg.as_slice());
    assert_eq!(tcp_message(&framed[..10]).unwrap_err(), Error::Truncated);
    assert_eq!(tcp_message(&[0]).unwrap_err(), Error::Truncated);
}
