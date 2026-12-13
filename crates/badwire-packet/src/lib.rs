// SPDX-License-Identifier: MIT OR Apache-2.0
//! Packet parsing, in-place mutation and checksums for IPv4, IPv6, TCP, UDP,
//! ICMP and DNS.
//!
//! Parsers never panic on malformed input. See sections 3 and 4 of the
//! specification.

#![forbid(unsafe_code)]
