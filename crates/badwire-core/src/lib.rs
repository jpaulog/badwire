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
//! What is here are the engine's interfaces as M1 freezes them, and the
//! engine core behind them: the rule table, the chain, the scheduler of
//! held packets, the ChaCha8 stream of each module, the held-packet cap,
//! the overload rule and the statistics, and the module `blackhole`. The
//! modules `delay` and `loss` follow in task M1-03; until then their
//! entries in a chain run a module that passes every packet.
//!
//! - [`Nanos`] is time on the engine clock.
//! - [`Packet`] is one IP packet in a pooled buffer, with its
//!   [`PacketMeta`].
//! - [`Engine`] is the engine API: [`ingest`](Engine::ingest),
//!   [`notify`](Engine::notify), [`next_deadline`](Engine::next_deadline),
//!   [`poll`](Engine::poll), [`apply`](Engine::apply) and
//!   [`snapshot`](Engine::snapshot), with [`SideEvent`], [`Command`],
//!   [`Reply`], [`Outbox`] and [`Stats`].
//! - [`Rule`] is what [`Command::RuleAdd`] carries: a [`Predicate`] that
//!   picks packets and a chain of [`ModuleSettings`].
//! - [`Module`] and [`Verdict`] are the impairment module interface, and
//!   [`Ctx`] is what the engine lends a module for one call.
//!
//! The design choices behind these types are decided in
//! `docs/findings/interface-questions.md`. A `TODO(interface-questions Qn)`
//! marks a part of decision `Qn` that a later task or milestone builds.
//!
//! Only the error enums and [`Value`] are `#[non_exhaustive]`. Every other
//! enum must be matched completely, so that a new event or command fails to
//! compile until it is handled.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

/// The IP version of a packet, for [`Predicate::ip_version`].
///
/// The type is `badwire-packet`'s, re-exported, so it is part of this
/// crate's interface as much as a type defined here: a change to it in
/// `badwire-packet` changes `badwire-core`'s interface.
pub use badwire_packet::IpVersion;

mod command;
mod engine;
mod event;
mod module;
mod modules;
mod outbox;
mod packet;
mod rule;
mod stats;
mod time;

pub use command::{Command, EngineError, Reply};
pub use engine::{Engine, EngineConfig, OverloadPolicy};
pub use event::{Endpoint, Event, EventKind, FlowOperation, ProcessInfo, ProcessKey, SideEvent};
pub use module::{Ctx, Module, ModuleEnv, ParamError, Value, Verdict};
pub use outbox::{OutPacket, Outbox, Request};
pub use packet::{
    Checksums, Direction, MAX_PACKET_LEN, Packet, PacketError, PacketMeta, SMALL_PACKET_LEN,
};
pub use rule::{
    AddrRange, DelaySettings, LossSettings, ModuleSettings, PortRange, Predicate, PredicateError,
    Rule, RuleId,
};
pub use stats::{Count, Counters, Health, ModuleStats, RuleStats, Stats};
pub use time::Nanos;
