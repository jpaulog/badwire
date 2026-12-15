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
// `unsafe` is allowed module by module: so far only in `windivert::sys`.
#![deny(unsafe_code)]

// The design choices behind this crate's traits are decided in
// `docs/findings/interface-questions.md`. A `TODO(interface-questions Qn)`
// marks a part of decision `Qn` that a later milestone builds.

mod backend;
mod process;
pub mod sim;
pub mod windivert;

pub use backend::{
    BackendControl, BackendError, PacketBackend, PacketReceiver, PacketSender, Recv, SendOutcome,
};
pub use process::{EndpointEvent, EndpointEventKind, EndpointOwner, ProcessEvent, ProcessSource};
