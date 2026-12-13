// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fuzzes the TCP header and option parsers. A header that parses writes
//! back to the same bytes.

#![no_main]

use badwire_packet::tcp::{self, TcpHeader, TcpOptions};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = TcpOptions::new(data).count();
    let Ok(header) = TcpHeader::parse(data) else { return };
    let mut out = [0u8; tcp::MAX_HEADER_LEN];
    let n = header.write(&mut out).expect("a parsed header writes");
    assert_eq!(&out[..n], &data[..n], "parse then write is the identity");
    assert_eq!(n, header.header_len());
    let _ = header.options_iter().count();
    let _ = (header.mss(), header.has(tcp::SYN));
});
