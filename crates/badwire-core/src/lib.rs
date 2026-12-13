// SPDX-License-Identifier: MIT OR Apache-2.0
//! The badwire engine: rule matching, impairment modules, the scheduler,
//! PRNG streams and statistics.
//!
//! This crate performs no I/O and reads no clock. The host feeds it packets
//! and time and drains its output, so everything here is testable on any
//! operating system with no driver. See section 2 of the specification.

#![forbid(unsafe_code)]
