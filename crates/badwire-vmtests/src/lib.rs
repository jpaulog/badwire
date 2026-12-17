// SPDX-License-Identifier: MIT OR Apache-2.0
//! The tier 2 tests of section 12 of the specification, by VM test catalog ID.
//!
//! `badwire-vmtests` runs inside the Windows test VM, elevated, started by `cargo xtask
//! vm-test`. This library holds what the binary and the harness share: the catalog and how a
//! suite and a filter select from it ([`catalog`]), the result files the binary writes
//! ([`report`]), how the output of `badwire-probe` is judged ([`checks`]), how the binary tells
//! whether it runs inside the test VM, without
//! which it refuses every test that loads a driver ([`guest`]), how a selected test is run by
//! its ID ([`dispatch`]), when a report of `badwire doctor` is clean ([`doctor`]), the tests
//! themselves ([`smoke`], [`drv`]), and what a round of T-DRV-2 found, which the binary and the
//! harness read alike ([`drv2`]). Everything here builds
//! and is tested on every OS; only the binary refuses to run outside Windows, and the part of
//! [`drv`] that loads the WinDivert driver exists only in the Windows library, outside its
//! tests.

#![forbid(unsafe_code)]

pub mod catalog;
pub mod checks;
pub mod dispatch;
pub mod doctor;
pub mod drv;
pub mod drv2;
pub mod guest;
pub mod report;
pub mod smoke;
