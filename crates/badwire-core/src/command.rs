// SPDX-License-Identifier: MIT OR Apache-2.0
//! Control-plane changes applied to the engine, and their results.

use alloc::vec::Vec;
use core::fmt;

use crate::{Rule, RuleId};

/// One control-plane change, applied with
/// [`Engine::apply`](crate::Engine::apply) atomically and between two
/// packets (specification, section 2, Commands).
///
/// There is one variant for each change the engine knows, and the type is
/// not `#[non_exhaustive]`: a new command must fail to compile wherever
/// commands are matched, until it is handled.
///
/// Of the rule commands only adding and removing a rule are here, which is
/// the minimal API of M1. Changing, enabling and disabling a rule, a live
/// parameter change, target-group members and forging a reset arrive with
/// the rule and target schema.
// TODO(interface-questions Q15): decided; the remaining rule commands and
// the target commands arrive with the full schema in M3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `rule.add`: add one rule. It is checked with the rules the engine
    /// has, in descending priority, from the next packet on. A packet that
    /// is already in a chain stays on the chain it started on.
    ///
    /// Refused with [`EngineError::DuplicateRule`] if the engine has a
    /// rule with the same [identity](Rule::id).
    RuleAdd(Rule),
    /// `rule.remove`: remove one rule. Its held packets are released at
    /// once, in capture order, without running the rest of the chain
    /// (specification, section 10). They leave through the next
    /// [`Engine::poll`](crate::Engine::poll), which the host calls, and
    /// whose packets it sends, right after the command.
    ///
    /// Refused with [`EngineError::UnknownRule`] if the engine has no rule
    /// with this identity.
    RuleRemove(RuleId),
    /// `engine.pause`: every packet passes unmodified until
    /// [`Command::Resume`], and held packets are released as by
    /// [`Command::ReleaseHeld`]. Rules and their state are kept. A rule's
    /// `ttl` keeps running, so a paused rule still expires.
    ///
    /// The released packets leave through the next
    /// [`Engine::poll`](crate::Engine::poll): the host polls and sends
    /// them right after the command.
    ///
    /// The host sends this before the system suspends, so that no packet
    /// is held across sleep, and [`Command::Resume`] on wake unless the
    /// user had paused (specification, section 10). It polls and sends the
    /// released packets before it lets the system sleep.
    Pause,
    /// `engine.resume`: impair again after [`Command::Pause`].
    Resume,
    /// Release every held packet at once, in capture order, without
    /// running the rest of its chain, and keep rules and their state.
    /// [`Command::Pause`] includes it. The released packets leave through
    /// the next [`Engine::poll`](crate::Engine::poll): the host polls and
    /// sends them right after the command, and before it lets the system
    /// sleep when it sends this on suspend.
    ///
    /// The rules stay on, so the next packet can be held again. Before
    /// the system suspends the host therefore sends `Pause`, not this
    /// alone (specification, section 2, Commands).
    ReleaseHeld,
    /// `engine.stop_all`, `badwire stop`: remove every rule and let go of
    /// every held packet (specification, sections 3 and 7).
    StopAll {
        /// `false` releases held packets at once, in capture order. `true`
        /// drops them instead, as `--discard` asks, and their buffers come
        /// back as spent packets. A packet that has already left its chain
        /// and only waits for the next poll is sent in either case.
        ///
        /// Both leave through the next
        /// [`Engine::poll`](crate::Engine::poll): the host polls, and sends
        /// what it is given, right after the command, and before it lets
        /// the system sleep when it sends this on suspend.
        discard: bool,
    },
    /// `rule.transaction`: several changes as one. All of them are
    /// validated first; they are then applied together, between two
    /// packets, or not at all. A batch may not contain a batch.
    ///
    /// Each command is validated against the rules as the commands before
    /// it in the batch leave them: a batch may remove a rule and add one
    /// with the same identity, and it is refused if it adds one identity
    /// twice.
    ///
    /// When several commands of a batch end the same held packet, the
    /// first of them decides whether it is released or discarded. Every
    /// packet a batch lets go of leaves in one capture order, through the
    /// next [`Engine::poll`](crate::Engine::poll).
    ///
    /// The engine refuses a nested batch without descending into it. The
    /// value itself can still be nested to any depth, and dropping,
    /// cloning or printing it descends all the way, so whatever decodes
    /// commands from a client must refuse nesting before it builds one
    /// (specification, section 10, Input limits).
    Batch(Vec<Command>),
}

/// The result of a [`Command`] that was applied.
///
/// The type is not `Copy`, so that a variant that carries more than a
/// number can join it later without breaking a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// The command was applied.
    Done {
        /// The engine's generation after the command. A flow's cached
        /// verdict is good for one generation (specification, sections 5
        /// and 7).
        ///
        /// The generation grows by one for each command applied that
        /// changes the rules: [`Command::RuleAdd`],
        /// [`Command::RuleRemove`] and [`Command::StopAll`], the last
        /// also when the engine had no rule. [`Command::Pause`],
        /// [`Command::Resume`] and [`Command::ReleaseHeld`] leave it as it
        /// is: they change no rule. A [`Command::Batch`] replies with the
        /// generation after all of it, and a refused command changes
        /// nothing.
        // TODO(interface-questions Q15): the rule and target-group
        // commands of M3 and M5 say here whether they advance it.
        generation: u64,
    },
}

/// Why the engine refused a [`Command`]. A refused command changes nothing
/// but the engine's time: `now` is the time of the call, refused or not.
///
/// In a refused [`Command::Batch`] the error is that of the first command
/// that does not validate.
///
/// An error for a parameter path that does not exist arrives with the
/// command that raises it.
///
/// The type is not `Copy`, so that an error that carries more than a
/// number, a parameter path for example, can join it later without
/// breaking a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EngineError {
    /// A [`Command::Batch`] contained another batch.
    NestedBatch,
    /// A [`Command::RuleAdd`] named an identity that a rule of the engine
    /// has already.
    DuplicateRule(RuleId),
    /// A [`Command::RuleRemove`] named an identity that no rule of the
    /// engine has.
    UnknownRule(RuleId),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NestedBatch => f.write_str("a batch of commands may not contain another batch"),
            Self::DuplicateRule(id) => write!(f, "a rule with identity {} exists already", id.0),
            Self::UnknownRule(id) => write!(f, "no rule has identity {}", id.0),
        }
    }
}

impl core::error::Error for EngineError {}

#[cfg(test)]
mod tests {
    use super::EngineError;
    use crate::RuleId;

    #[test]
    fn the_error_says_what_was_refused() {
        assert_eq!(
            EngineError::NestedBatch.to_string(),
            "a batch of commands may not contain another batch"
        );
        assert_eq!(
            EngineError::DuplicateRule(RuleId(7)).to_string(),
            "a rule with identity 7 exists already"
        );
        assert_eq!(
            EngineError::UnknownRule(RuleId(u64::MAX)).to_string(),
            "no rule has identity 18446744073709551615"
        );
    }
}
