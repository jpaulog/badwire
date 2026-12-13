// SPDX-License-Identifier: MIT OR Apache-2.0
//! The clock every timestamp in a probe run comes from.
//!
//! One-way delay is `arrival - departure`, so the two timestamps must come from
//! one clock. The sender and the receiver are separate processes on one machine
//! (section 12, `badwire-probe`), and the standard library does not expose a
//! raw monotonic reading that two processes can compare: an `Instant` has no
//! public origin. [`Clock`] therefore reads the wall clock exactly once, when it
//! is created, to learn how a monotonic `Instant` relates to the Unix epoch.
//! After that it only reads the monotonic clock. Processes on one machine that
//! each build a `Clock` then agree on "now" to within the error of that one
//! reading, a few microseconds, and a later step of the system time (NTP, a
//! manual change) cannot move a timestamp or make time run backwards.
//!
//! The agreement holds only if the wall clock was neither stepped nor slewed
//! between the moments two processes anchored. An adjustment in that gap
//! becomes a constant bias in every one-way delay. [`Clock::drift_ns`] measures
//! how far the wall clock has moved against this clock since the anchor, and
//! every document reports it as `clock_drift_ms`, so a run whose clock moved
//! can be told from one whose clock did not.
//!
//! The values are meaningful across processes only on one machine. Across two
//! machines the offset between their wall clocks is unknown, so a one-way delay
//! is not measurable; use round-trip times there.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::stats::diff_ns;

/// How many times the wall clock and the monotonic clock are paired when the
/// clock is created. The pairing with the narrowest bracket wins.
const ANCHOR_ATTEMPTS: usize = 8;

/// A monotonic clock in nanoseconds on a timeline shared by every process on
/// this machine (see the module documentation).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Clock {
    /// A monotonic reading taken at the anchor.
    origin: Instant,
    /// Nanoseconds since the Unix epoch that the wall clock showed at `origin`.
    origin_ns: u64,
}

impl Clock {
    /// Creates a clock anchored to the wall clock now.
    pub(crate) fn new() -> Self {
        let mut best: Option<(Duration, Instant, u64)> = None;
        for _ in 0..ANCHOR_ATTEMPTS {
            let before = SystemTime::now();
            let at = Instant::now();
            let after = SystemTime::now();
            let width = after.duration_since(before).unwrap_or(Duration::MAX);
            // The monotonic reading lies between the two wall-clock readings,
            // so the midpoint is the best estimate of the wall time at `at`.
            let mid = before.duration_since(UNIX_EPOCH).unwrap_or_default() + width / 2;
            let mid_ns = u64::try_from(mid.as_nanos()).unwrap_or(u64::MAX);
            if best.is_none_or(|(w, _, _)| width < w) {
                best = Some((width, at, mid_ns));
            }
        }
        // `best` is always `Some` after the loop; the fallback is unreachable.
        let (_, origin, origin_ns) = best.unwrap_or((Duration::ZERO, Instant::now(), 0));
        Self { origin, origin_ns }
    }

    /// How far this clock is ahead of a clock anchored to the wall clock now,
    /// in nanoseconds: the change of the wall clock, against the monotonic one,
    /// since this clock was created, plus the few microseconds of error of
    /// anchoring. A large value means the wall clock was stepped or slewed
    /// during the run, and that delays measured against another process's
    /// clock may carry that much bias.
    pub(crate) fn drift_ns(&self) -> i64 {
        let fresh = Self::new();
        diff_ns(self.now_ns(), fresh.now_ns())
    }

    /// The current time in nanoseconds on the shared timeline.
    pub(crate) fn now_ns(&self) -> u64 {
        let elapsed = u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.origin_ns.saturating_add(elapsed)
    }
}

/// Waits until `due`, sleeping for the long part and spinning for the end, so a
/// paced sender neither wakes late nor burns a core while idle.
pub(crate) fn wait_until(due: Instant) {
    wait_until_unless(due, || false);
}

/// Like [`wait_until`], but gives up as soon as `cancelled` returns true, which
/// it checks at least every 10 ms. Returns false if it gave up.
pub(crate) fn wait_until_unless(due: Instant, cancelled: impl Fn() -> bool) -> bool {
    loop {
        let Some(remaining) = due.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())
        else {
            return true;
        };
        if cancelled() {
            return false;
        }
        if remaining > Duration::from_millis(2) {
            std::thread::sleep(
                (remaining - Duration::from_millis(1)).min(Duration::from_millis(10)),
            );
        } else {
            std::hint::spin_loop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_goes_backwards() {
        let clock = Clock::new();
        let mut last = clock.now_ns();
        for _ in 0..10_000 {
            let now = clock.now_ns();
            assert!(now >= last);
            last = now;
        }
    }

    #[test]
    fn two_clocks_on_one_machine_agree() {
        let a = Clock::new();
        std::thread::sleep(Duration::from_millis(20));
        let b = Clock::new();
        let from_a = a.now_ns();
        let from_b = b.now_ns();
        // Separate anchors, same machine: a generous 5 ms bound still catches
        // an anchor that is wrong by a clock tick or an epoch.
        assert!(from_a.abs_diff(from_b) < 5_000_000, "{from_a} vs {from_b}");
    }

    #[test]
    fn drift_is_small_when_nothing_moves_the_wall_clock() {
        let clock = Clock::new();
        std::thread::sleep(Duration::from_millis(50));
        let drift = clock.drift_ns();
        assert!(drift.abs() < 5_000_000, "{drift}");
    }

    #[test]
    fn a_wait_can_be_cancelled() {
        let began = Instant::now();
        let finished = wait_until_unless(began + Duration::from_secs(60), || true);
        assert!(!finished);
        assert!(began.elapsed() < Duration::from_secs(5));
        assert!(wait_until_unless(Instant::now() + Duration::from_millis(5), || false));
    }

    #[test]
    fn is_near_the_unix_epoch_clock() {
        let clock = Clock::new();
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        assert!(u128::from(clock.now_ns()).abs_diff(wall) < 5_000_000_000);
    }
}
