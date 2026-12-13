// SPDX-License-Identifier: MIT OR Apache-2.0
//! The packet and process backends: the `PacketBackend` and `ProcessSource`
//! traits, their simulated implementations `SimBackend` and
//! `SimProcessSource`, and on Windows the WinDivert binding, the capture and
//! send loops, the process tracker and the high-resolution timer.
//!
//! The traits and the simulated implementations build and are tested on every
//! operating system, so everything above them runs in tier 1 tests anywhere.
//! Only the WinDivert and Windows code is behind `cfg(windows)`.
//!
//! This is the only crate in the workspace that may contain `unsafe` code,
//! and every `unsafe` block needs a `SAFETY` comment. See sections 2, 3, 5
//! and 12 of the specification.

#![deny(unsafe_op_in_unsafe_fn)]

// Every open design choice in this crate is marked
// `TODO(interface-questions Qn)`, where `Qn` is a question in
// `docs/findings/interface-questions.md`.
// TODO(interface-questions Q30): which of this crate's types are
// `#[non_exhaustive]` is a proposal.

mod backend;
mod process;
pub mod sim;

pub use backend::{BackendError, PacketBackend, Recv};
pub use process::{EndpointEvent, EndpointEventKind, EndpointOwner, ProcessEvent, ProcessSource};
