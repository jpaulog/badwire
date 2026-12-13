// SPDX-License-Identifier: MIT OR Apache-2.0
//! Simulated backends for tier 1 tests: no driver, no network, no real
//! time.
//!
//! [`SimBackend`] and [`SimProcessSource`] play back a script on a
//! [`VirtualClock`] the test moves by hand, so a test decides the exact
//! order in which packets and process events reach the code under test.
//!
//! Every script entry has two times. The time inside the packet's metadata
//! or the event is when the driver saw it; `deliver_at` is when user mode
//! receives it. They are equal by default. Setting them apart scripts the
//! races of the specification's section 12, such as a packet that arrives
//! before the socket event that explains it.
//!
//! Entries are delivered in `deliver_at` order. Entries of one source due
//! at the same instant keep the order in which they were scripted. Where a
//! process event and a packet are due at the same instant, the host loop
//! takes the process event first (specification, section 2, Threads); to
//! script the other order, give the entries different delivery times, one
//! nanosecond apart if need be.
//!
//! A host loop over the simulated backends is single-threaded: it moves
//! the clock to the earliest of [`SimHandle::next_delivery`],
//! [`SimProcessSource::next_delivery`] and the engine's next deadline, then
//! receives, ingests, polls and sends.
// TODO(interface-questions Q24): decided; the clock trait through which one
// host loop reads time and waits, in production and here, arrives in M1
// and is frozen with `PacketBackend`. Only the simulated clock is drafted.

mod backend;
mod pcap;
mod process;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use badwire_core::Nanos;

pub use backend::{
    SentPacket, SimBackend, SimControl, SimHandle, SimPacket, SimReceiver, SimSender,
};
pub use pcap::PcapError;
pub use process::{SimProcess, SimProcessEvent, SimProcessSource};

/// A clock that moves only when the test says so.
///
/// Clones share one time, so a [`SimBackend`], a [`SimProcessSource`] and
/// the test's host loop all read the same clock. It never goes backwards.
///
/// ```
/// use badwire_core::Nanos;
/// use badwire_divert::sim::VirtualClock;
///
/// let clock = VirtualClock::new();
/// let shared = clock.clone();
/// clock.advance_to(Nanos::from_millis(5));
/// shared.advance_by(Nanos::from_micros(250));
/// assert_eq!(clock.now(), Nanos::new(5_250_000));
///
/// // Moving to an earlier time does nothing.
/// clock.advance_to(Nanos::from_millis(1));
/// assert_eq!(clock.now(), Nanos::new(5_250_000));
/// ```
#[derive(Debug, Clone, Default)]
pub struct VirtualClock {
    // Every access uses `SeqCst`: this is test support, where the simplest
    // ordering to reason about is worth more than speed.
    nanos: Arc<AtomicU64>,
}

impl VirtualClock {
    /// A clock at time zero.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The current virtual time.
    #[must_use]
    pub fn now(&self) -> Nanos {
        Nanos::new(self.nanos.load(Ordering::SeqCst))
    }

    /// Moves the clock forward to `time`. A `time` that is not later than
    /// now leaves the clock where it is.
    pub fn advance_to(&self, time: Nanos) {
        self.nanos.fetch_max(time.as_u64(), Ordering::SeqCst);
    }

    /// Moves the clock forward by `duration`, stopping at [`Nanos::MAX`].
    pub fn advance_by(&self, duration: Nanos) {
        let step = duration.as_u64();
        self.nanos.update(Ordering::SeqCst, Ordering::SeqCst, |now| now.saturating_add(step));
    }
}

/// Script entries in delivery order. Entries due at the same instant keep
/// the order in which they were added.
#[derive(Debug)]
struct Timeline<T> {
    entries: VecDeque<(Nanos, T)>,
}

impl<T> Default for Timeline<T> {
    fn default() -> Self {
        Self { entries: VecDeque::new() }
    }
}

impl<T> Timeline<T> {
    /// Adds an entry to deliver at `deliver_at`, after every entry already
    /// due at or before that time.
    fn insert(&mut self, deliver_at: Nanos, entry: T) {
        let position = self.entries.partition_point(|(at, _)| *at <= deliver_at);
        self.entries.insert(position, (deliver_at, entry));
    }

    /// When the next entry is due.
    fn next_delivery(&self) -> Option<Nanos> {
        self.entries.front().map(|(at, _)| *at)
    }

    /// The next entry, if it is due at `now`.
    fn peek_due(&self, now: Nanos) -> Option<&T> {
        self.entries.front().filter(|(at, _)| *at <= now).map(|(_, entry)| entry)
    }

    /// Removes and returns the next entry, if it is due at `now`.
    fn pop_due(&mut self, now: Nanos) -> Option<T> {
        self.peek_due(now)?;
        self.entries.pop_front().map(|(_, entry)| entry)
    }

    /// Forgets every entry for which `keep`, given the entry's delivery
    /// time and the entry, is false. The others keep their order.
    fn retain(&mut self, mut keep: impl FnMut(Nanos, &T) -> bool) {
        self.entries.retain(|(at, entry)| keep(*at, entry));
    }

    /// How many entries are still to be delivered.
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Locks simulated state. A test that panicked while holding the lock has
/// already failed, so the state behind a poisoned lock is still served.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use badwire_core::Nanos;

    use super::{Timeline, VirtualClock};

    #[test]
    fn the_clock_starts_at_zero_and_never_goes_back() {
        let clock = VirtualClock::new();
        assert_eq!(clock.now(), Nanos::ZERO);
        clock.advance_to(Nanos::new(500));
        clock.advance_to(Nanos::new(200));
        assert_eq!(clock.now(), Nanos::new(500));
        clock.advance_by(Nanos::new(25));
        assert_eq!(clock.now(), Nanos::new(525));
    }

    #[test]
    fn the_clock_saturates() {
        let clock = VirtualClock::new();
        clock.advance_to(Nanos::new(u64::MAX - 1));
        clock.advance_by(Nanos::new(10));
        assert_eq!(clock.now(), Nanos::MAX);
    }

    #[test]
    fn clones_share_one_time() {
        let clock = VirtualClock::new();
        let other = clock.clone();
        other.advance_by(Nanos::new(9));
        assert_eq!(clock.now(), Nanos::new(9));
    }

    #[test]
    fn a_timeline_delivers_by_time_and_then_by_insertion() {
        let mut timeline = Timeline::default();
        timeline.insert(Nanos::new(30), "c");
        timeline.insert(Nanos::new(10), "a1");
        timeline.insert(Nanos::new(20), "b");
        timeline.insert(Nanos::new(10), "a2");
        assert_eq!(timeline.len(), 4);
        assert_eq!(timeline.next_delivery(), Some(Nanos::new(10)));

        assert_eq!(timeline.pop_due(Nanos::new(9)), None);
        assert_eq!(timeline.pop_due(Nanos::new(10)), Some("a1"));
        assert_eq!(timeline.pop_due(Nanos::new(10)), Some("a2"));
        assert_eq!(timeline.pop_due(Nanos::new(10)), None);
        assert_eq!(timeline.peek_due(Nanos::new(25)), Some(&"b"));

        timeline.retain(|at, _| at < Nanos::new(30));
        assert_eq!(timeline.len(), 1);
        assert_eq!(timeline.pop_due(Nanos::MAX), Some("b"));
        assert_eq!(timeline.pop_due(Nanos::MAX), None);
        assert_eq!(timeline.next_delivery(), None);
    }
}
