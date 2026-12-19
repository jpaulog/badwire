// SPDX-License-Identifier: MIT OR Apache-2.0
//! What the scheduler keeps: held packets and pending module deadlines,
//! each ordered for a min-heap (specification, section 2, Packet path,
//! step 4).

use core::cmp::Ordering;

use crate::{Direction, Nanos, Packet};

/// A packet a module asked the engine to hold, with where it continues.
///
/// The heap orders held packets by deadline, then by sequence number, then
/// by the order in which they were held, so equal deadlines leave in
/// arrival order and no output depends on the heap's internal order.
pub(super) struct Held {
    /// When the packet may continue.
    pub(super) at: Nanos,
    /// The packet's sequence number.
    pub(super) seq: u64,
    /// Counts every hold the engine began: the last tie-breaker, for
    /// packets that share a sequence number.
    pub(super) order: u64,
    /// The rule's slot and instance.
    pub(super) slot: usize,
    pub(super) instance: u64,
    /// The place in the chain of the module that holds it. The packet
    /// continues at the next one.
    pub(super) place: usize,
    /// The direction it was captured in, which its counters follow.
    pub(super) direction: Direction,
    /// Its capture time, at most the time it was ingested: the first key
    /// of "in order" when a hold ends early (specification, section 10).
    pub(super) captured: Nanos,
    pub(super) packet: Packet,
}

impl Held {
    /// The key of the heap.
    fn key(&self) -> (Nanos, u64, u64) {
        (self.at, self.seq, self.order)
    }

    /// The key of "in order" when a hold ends early: capture time, then
    /// sequence number (specification, section 10).
    pub(super) fn release_key(&self) -> (Nanos, u64, u64) {
        (self.captured, self.seq, self.order)
    }
}

/// Reversed, so that the standard max-heap yields the earliest first.
impl Ord for Held {
    fn cmp(&self, other: &Self) -> Ordering {
        other.key().cmp(&self.key())
    }
}

impl PartialOrd for Held {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Held {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for Held {}

/// A pending module deadline.
///
/// An entry is valid while its module's pending deadline is still `at`:
/// a deadline that moves earlier leaves its old entry behind, and the
/// engine skips such an entry when it meets it.
#[derive(Clone, Copy)]
pub(super) struct Timer {
    pub(super) at: Nanos,
    /// Counts every entry the engine made: equal deadlines fire in the
    /// order they were asked for.
    pub(super) order: u64,
    pub(super) slot: usize,
    pub(super) instance: u64,
    pub(super) place: usize,
}

impl Timer {
    fn key(&self) -> (Nanos, u64) {
        (self.at, self.order)
    }
}

/// Reversed, as for [`Held`].
impl Ord for Timer {
    fn cmp(&self, other: &Self) -> Ordering {
        other.key().cmp(&self.key())
    }
}

impl PartialOrd for Timer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Timer {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for Timer {}
