// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fuzzes the IPv6 header parser and the extension header chain walk. A
//! header that parses writes back to the same bytes, and every extension
//! header lies inside the input.

#![no_main]

use badwire_packet::ipv6::{self, ExtensionHeaders, Ipv6Header};
use libfuzzer_sys::fuzz_target;

fn walk(first: u8, chain: &[u8]) {
    let mut end = 0;
    for header in ExtensionHeaders::new(first, chain) {
        let Ok(header) = header else { break };
        assert_eq!(header.offset, end, "headers are contiguous");
        assert!(header.bytes.len() >= 8);
        end = header.offset + header.bytes.len();
        assert!(end <= chain.len());
        let _ = (header.next_header(), header.fragment());
    }
}

fuzz_target!(|data: &[u8]| {
    // The first byte names the first header; the rest is the chain.
    if let Some((&first, chain)) = data.split_first() {
        walk(first, chain);
    }
    let Ok(header) = Ipv6Header::parse(data) else { return };
    let mut out = [0u8; ipv6::HEADER_LEN];
    assert_eq!(header.write(&mut out), Ok(ipv6::HEADER_LEN));
    assert_eq!(&out[..], &data[..ipv6::HEADER_LEN], "parse then write is the identity");
    let _ = (header.dscp(), header.ecn());
    walk(header.next_header, &data[ipv6::HEADER_LEN..]);
});
