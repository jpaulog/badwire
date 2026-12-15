// SPDX-License-Identifier: MIT OR Apache-2.0
//! The tier 2 tests of section 12 of the specification, by VM test catalog ID.
//!
//! `badwire-vmtests` runs inside the Windows test VM, elevated, started by `cargo xtask
//! vm-test`. This library holds what the binary and the harness share: the catalog and how a
//! suite and a filter select from it ([`catalog`]), the result files the binary writes
//! ([`report`]), how the output of `badwire-probe` is judged ([`checks`]), how the binary tells
//! whether it runs elevated ([`elevation`]) and whether it runs inside the test VM, without
//! which it refuses every test that loads a driver ([`guest`]), how a selected test is run by
//! its ID ([`dispatch`]), and the tests themselves ([`smoke`], [`drv`]). Everything here builds
//! and is tested on every OS; only the binary refuses to run outside Windows, and the part of
//! [`drv`] that loads the WinDivert driver exists only in the Windows library, outside its
//! tests.

#![forbid(unsafe_code)]

pub mod catalog;
pub mod checks;
mod command;
pub mod dispatch;
pub mod drv;
pub mod elevation;
pub mod guest;
mod registry;
pub mod report;
pub mod smoke;
