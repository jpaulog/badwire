// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fuzzes the IPv4 header and option parsers. A header that parses writes
//! back to the same bytes.

#![no_main]

use badwire_packet::ipv4::{self, Ipv4Header, Ipv4Options};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = Ipv4Options::new(data).count();
    let _ = ipv4::header_checksum(data);
    let mut copy = data.to_vec();
    if ipv4::fill_checksum(&mut copy).is_ok() {
        assert_eq!(ipv4::header_checksum(&copy), ipv4::header_checksum(data));
    }
    let Ok(header) = Ipv4Header::parse(data) else { return };
    let mut out = [0u8; ipv4::MAX_HEADER_LEN];
    let n = header.write(&mut out).expect("a parsed header writes");
    assert_eq!(&out[..n], &data[..n], "parse then write is the identity");
    assert_eq!(n, header.header_len());
    let _ = header.options_iter().count();
    let _ = header.is_fragment();
});
