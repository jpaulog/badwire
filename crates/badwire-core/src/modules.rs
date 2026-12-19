// SPDX-License-Identifier: MIT OR Apache-2.0
//! The impairment modules of M1 (specification, section 4): `delay` with a
//! constant time, random `loss` and `blackhole`.
//!
//! Each is a [`Module`](crate::Module) that the engine's factory builds
//! from a chain entry when a rule is added (decision Q43). They are private
//! to the crate: a host names a module through
//! [`ModuleSettings`](crate::ModuleSettings), never through these types.
//!
//! What every module here keeps to:
//!
//! - It never allocates on the packet path, and keeps no packet: a hold is
//!   a verdict, and the engine holds the packet.
//! - It counts nothing. The engine counts every packet from the verdicts
//!   (decision Q37), so [`stats`](crate::Module::stats) returns the
//!   default.
//! - It draws random numbers only through
//!   [`Ctx::random_u64`](crate::Ctx::random_u64).

mod blackhole;
mod delay;
mod loss;

pub(crate) use blackhole::Blackhole;
pub(crate) use delay::Delay;
pub(crate) use loss::Loss;
