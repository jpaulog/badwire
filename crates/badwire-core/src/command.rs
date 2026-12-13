// SPDX-License-Identifier: MIT OR Apache-2.0
//! Control-plane changes applied to the engine, and their results.

use alloc::vec::Vec;
use core::fmt;

/// One control-plane change, applied with
/// [`Engine::apply`](crate::Engine::apply) atomically and between two
/// packets (specification, section 2, Commands).
///
/// There is one variant for each change the engine knows, and the type is
/// not `#[non_exhaustive]`: a new command must fail to compile wherever
/// commands are matched, until it is handled.
///
/// Only the commands that do not depend on the rule and target schema are
/// here. Adding, changing and removing rules and target-group members and
/// forging a reset arrive with that schema.
// TODO(interface-questions Q15): decided; the rule and target commands
// arrive with the minimal rule type in M1 and the full schema in M3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `engine.pause`: every packet passes unmodified until
    /// [`Command::Resume`], and held packets are released as by
    /// [`Command::ReleaseHeld`]. Rules and their state are kept. A rule's
    /// `ttl` keeps running, so a paused rule still expires.
    ///
    /// The host sends this before the system suspends, so that no packet
    /// is held across sleep, and [`Command::Resume`] on wake unless the
    /// user had paused (specification, section 10).
    Pause,
    /// `engine.resume`: impair again after [`Command::Pause`].
    Resume,
    /// Release every held packet at once, in order, straight to the wire,
    /// and keep rules and their state. [`Command::Pause`] includes it.
    ///
    /// The rules stay on, so the next packet can be held again. Before
    /// the system suspends the host therefore sends `Pause`, not this
    /// alone (specification, section 2, Commands).
    ReleaseHeld,
    /// `engine.stop_all`, `badwire stop`: remove every rule and let go of
    /// every held packet (specification, sections 3 and 7).
    StopAll {
        /// `false` releases held packets at once, in order. `true` drops
        /// them instead, as `--discard` asks, and their buffers come back
        /// as spent packets. A packet that has already left its chain and
        /// only waits for the next poll is sent in either case.
        discard: bool,
    },
    /// `rule.transaction`: several changes as one. All of them are
    /// validated first; they are then applied together, between two
    /// packets, or not at all. A batch may not contain a batch.
    ///
    /// The engine refuses a nested batch without descending into it. The
    /// value itself can still be nested to any depth, and dropping,
    /// cloning or printing it descends all the way, so whatever decodes
    /// commands from a client must refuse nesting before it builds one
    /// (specification, section 10, Input limits).
    Batch(Vec<Command>),
}

/// The result of a [`Command`] that was applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// The command was applied.
    Done {
        /// The engine's generation after the command. It grows whenever
        /// rules or target groups change, and a flow's cached verdict is
        /// good for one generation (specification, sections 5 and 7).
        // TODO(interface-questions Q15): decided that the reply carries
        // it; which rule and group commands advance it is fixed with those
        // commands in M1. Of the commands here only `StopAll` does.
        generation: u64,
    },
}

/// Why the engine refused a [`Command`]. A refused command changes nothing
/// but the engine's time: `now` is the time of the call, refused or not.
///
/// Errors for a rule that does not validate or a parameter path that does
/// not exist arrive with the commands that raise them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EngineError {
    /// A [`Command::Batch`] contained another batch.
    NestedBatch,
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NestedBatch => "a batch of commands may not contain another batch",
        })
    }
}

impl core::error::Error for EngineError {}

#[cfg(test)]
mod tests {
    use super::EngineError;

    #[test]
    fn the_error_says_what_was_refused() {
        assert_eq!(
            EngineError::NestedBatch.to_string(),
            "a batch of commands may not contain another batch"
        );
    }
}
