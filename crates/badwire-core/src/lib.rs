// SPDX-License-Identifier: MIT OR Apache-2.0
//! The badwire engine: rule matching, impairment modules, the scheduler,
//! PRNG streams and statistics.
//!
//! This crate performs no I/O and reads no clock. The host feeds it packets
//! and time and drains its output, so everything here is testable on any
//! operating system with no driver. See section 2 of the specification.
//!
//! The crate is `no_std` and uses only `alloc`, so it cannot reach a clock,
//! a thread, a socket or a file even by accident.
//!
//! What is here is the M0 draft of the engine's interfaces, with no
//! behaviour beyond passing packets through:
//!
//! - [`Nanos`] is time on the engine clock.
//! - [`Packet`] is one IP packet in a pooled buffer, with its
//!   [`PacketMeta`].
//! - [`Engine`] is the engine API: [`ingest`](Engine::ingest),
//!   [`notify`](Engine::notify), [`next_deadline`](Engine::next_deadline),
//!   [`poll`](Engine::poll) and [`apply`](Engine::apply), with [`SideEvent`],
//!   [`Command`], [`Reply`] and [`Outbox`].
//! - [`Module`] and [`Verdict`] are the impairment module interface.
//!
//! Every open design choice is marked `TODO(interface-questions Qn)`, where
//! `Qn` is a question in `docs/findings/interface-questions.md`.

// TODO(interface-questions Q9): `no_std` is a proposal.
// TODO(interface-questions Q30): which of the drafted types are
// `#[non_exhaustive]` is a proposal.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

mod command;
mod engine;
mod event;
mod module;
mod outbox;
mod packet;
mod time;

pub use command::{Command, EngineError, Reply};
pub use engine::{Engine, EngineConfig};
pub use event::{Endpoint, Event, EventKind, ProcessInfo, ProcessKey, SideEvent};
pub use module::{Ctx, Module, ModuleStats, ParamError, Value, Verdict};
pub use outbox::Outbox;
pub use packet::{Checksums, Direction, Packet, PacketError, PacketMeta};
pub use time::Nanos;
