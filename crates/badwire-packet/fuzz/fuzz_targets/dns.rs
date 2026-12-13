// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fuzzes the DNS header, name and question parsers, the TCP length prefix
//! and the minimal response builder.

#![no_main]

use badwire_packet::dns::{self, DnsHeader};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = DnsHeader::parse(data) {
        let mut out = [0u8; dns::HEADER_LEN];
        assert_eq!(header.write(&mut out), Ok(dns::HEADER_LEN));
        assert_eq!(&out[..], &data[..dns::HEADER_LEN], "parse then write is the identity");
        let _ = (header.opcode(), header.rcode(), header.is_response(), header.truncated());
    }
    // Names at a few offsets, as compressed names in later sections would be.
    for offset in [dns::HEADER_LEN, usize::from(data.first().copied().unwrap_or(0))] {
        if let Ok((name, end)) = dns::read_name(data, offset) {
            assert!(name.as_wire().len() <= dns::MAX_NAME_LEN);
            assert!(end <= data.len());
            let _ = name.labels().count();
            let _ = name.to_string();
        }
    }
    if let Ok(question) = dns::parse_question(data) {
        let mut out = [0u8; 600];
        let rcode = data.get(3).map_or(0, |b| b & 15);
        let n =
            dns::build_response(data, rcode, &mut out).expect("a parsed question fits 600 bytes");
        let echoed = dns::parse_question(&out[..n]).expect("the response parses");
        assert_eq!(echoed, question);
        let response = DnsHeader::parse(&out).expect("header");
        assert!(response.is_response());
        assert_eq!(response.rcode(), rcode);
    }
    if let Ok(message) = dns::tcp_message(data) {
        let _ = dns::parse_question(message);
    }
});
