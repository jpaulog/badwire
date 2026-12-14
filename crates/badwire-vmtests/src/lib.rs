// SPDX-License-Identifier: MIT OR Apache-2.0
//! The tier 2 tests of section 12 of the specification, by VM test catalog ID.
//!
//! `badwire-vmtests` runs inside the Windows test VM, elevated, started by `cargo xtask
//! vm-test`. This library holds what the binary and the harness share: the catalog and how a
//! suite and a filter select from it ([`catalog`]), the result files the binary writes
//! ([`report`]), how the output of `badwire-probe` is judged ([`checks`]), how the binary tells
//! whether it runs elevated ([`elevation`]) and the tests themselves ([`smoke`]). Everything
//! here builds and is tested on every OS; only the binary refuses to run outside Windows.

#![forbid(unsafe_code)]

pub mod catalog;
pub mod checks;
pub mod elevation;
pub mod report;
pub mod smoke;
