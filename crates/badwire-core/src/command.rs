// SPDX-License-Identifier: MIT OR Apache-2.0
//! Control-plane changes applied to the engine, and their results.

use core::fmt;

/// One control-plane change, applied with
/// [`Engine::apply`](crate::Engine::apply) atomically and between two
/// packets, never part-way through a module chain (specification,
/// section 2).
///
/// Only the commands that do not depend on the rule and target schema are
/// drafted. Adding, changing and removing rules and target-group members,
/// forging a reset and applying several changes as one transaction arrive
/// with that schema.
// TODO(interface-questions Q15): the command set, and what `Pause` does to
// packets, are not in the spec.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Command {
    /// `engine.pause`: stop impairing until [`Command::Resume`]. Rules and
    /// their state are kept.
    Pause,
    /// `engine.resume`: impair again after [`Command::Pause`].
    Resume,
    /// `engine.stop_all`, `badwire stop`: remove every rule and let go of
    /// every held packet (specification, sections 3 and 7).
    StopAll {
        /// `false` releases held packets at once, in order. `true` drops
        /// them instead, as `--discard` asks.
        discard: bool,
    },
}

/// The result of a [`Command`] that was applied.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reply {
    /// The command was applied.
    // TODO(interface-questions Q31): what a change does to the packets
    // held at that moment is specified for a stop and a lost client only.
    Done,
}

/// Why the engine refused a [`Command`]. A refused command changes nothing.
///
/// No error is defined yet, because none of the drafted commands can fail.
/// Errors for a rule that does not validate or a parameter path that does
/// not exist arrive with the commands that raise them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EngineError {}

impl fmt::Display for EngineError {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {}
    }
}

impl core::error::Error for EngineError {}
