// SPDX-License-Identifier: MIT OR Apache-2.0
//! Engine time: a count of nanoseconds supplied by the caller.

/// A count of nanoseconds on the engine clock.
///
/// The engine never reads a clock. Its host passes the current time into
/// every call, from `QueryPerformanceCounter` in production and from a
/// counter in tests (specification, section 2). The clock's zero is the
/// host's choice; the engine relies only on the clock never going backwards.
///
/// One type serves both for a point in time and for a length of time, as
/// the specification's `HoldUntil(Nanos)` and its durations suggest. The
/// arithmetic is checked or saturating, never wrapping: `u64::MAX`
/// nanoseconds is about 584 years, so saturation is reached only by a bug
/// or a hostile parameter, and then it must not wrap a deadline into the
/// past.
///
/// ```
/// use badwire_core::Nanos;
///
/// let captured = Nanos::from_millis(10);
/// let release = captured.saturating_add(Nanos::from_micros(250));
/// assert_eq!(release.as_u64(), 10_250_000);
/// assert_eq!(release.checked_sub(captured), Some(Nanos::from_micros(250)));
/// assert_eq!(captured.checked_sub(release), None);
/// ```
// TODO(interface-questions Q2): a newtype, where the spec says "a u64
// nanosecond count"; and one type for instants and durations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Nanos(u64);

impl Nanos {
    /// Time zero, and the empty duration.
    pub const ZERO: Self = Self(0);
    /// The largest value: the result of an addition that saturates.
    pub const MAX: Self = Self(u64::MAX);

    /// A count of `nanos` nanoseconds.
    #[must_use]
    pub const fn new(nanos: u64) -> Self {
        Self(nanos)
    }

    /// `micros` microseconds, saturating at [`Nanos::MAX`].
    #[must_use]
    pub const fn from_micros(micros: u64) -> Self {
        Self(micros.saturating_mul(1_000))
    }

    /// `millis` milliseconds, saturating at [`Nanos::MAX`].
    #[must_use]
    pub const fn from_millis(millis: u64) -> Self {
        Self(millis.saturating_mul(1_000_000))
    }

    /// `secs` seconds, saturating at [`Nanos::MAX`].
    #[must_use]
    pub const fn from_secs(secs: u64) -> Self {
        Self(secs.saturating_mul(1_000_000_000))
    }

    /// The count of nanoseconds.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// `self + other`, or `None` on overflow.
    #[must_use]
    pub const fn checked_add(self, other: Self) -> Option<Self> {
        match self.0.checked_add(other.0) {
            Some(sum) => Some(Self(sum)),
            None => None,
        }
    }

    /// `self + other`, saturating at [`Nanos::MAX`].
    #[must_use]
    pub const fn saturating_add(self, other: Self) -> Self {
        Self(self.0.saturating_add(other.0))
    }

    /// `self - other`, or `None` if `other` is later than `self`.
    #[must_use]
    pub const fn checked_sub(self, other: Self) -> Option<Self> {
        match self.0.checked_sub(other.0) {
            Some(difference) => Some(Self(difference)),
            None => None,
        }
    }

    /// `self - other`, or [`Nanos::ZERO`] if `other` is later than `self`.
    #[must_use]
    pub const fn saturating_sub(self, other: Self) -> Self {
        Self(self.0.saturating_sub(other.0))
    }
}

#[cfg(test)]
mod tests {
    use super::Nanos;

    #[test]
    fn unit_constructors_scale_to_nanoseconds() {
        assert_eq!(Nanos::new(7).as_u64(), 7);
        assert_eq!(Nanos::from_micros(7).as_u64(), 7_000);
        assert_eq!(Nanos::from_millis(7).as_u64(), 7_000_000);
        assert_eq!(Nanos::from_secs(7).as_u64(), 7_000_000_000);
        assert_eq!(Nanos::default(), Nanos::ZERO);
    }

    #[test]
    fn unit_constructors_saturate() {
        assert_eq!(Nanos::from_micros(u64::MAX), Nanos::MAX);
        assert_eq!(Nanos::from_millis(u64::MAX / 1_000), Nanos::MAX);
        assert_eq!(Nanos::from_secs(u64::MAX / 1_000_000), Nanos::MAX);
    }

    #[test]
    fn addition_never_wraps() {
        let late = Nanos::new(u64::MAX - 5);
        assert_eq!(late.checked_add(Nanos::new(5)), Some(Nanos::MAX));
        assert_eq!(late.checked_add(Nanos::new(6)), None);
        assert_eq!(late.saturating_add(Nanos::new(6)), Nanos::MAX);
        assert_eq!(Nanos::new(2).saturating_add(Nanos::new(3)), Nanos::new(5));
    }

    #[test]
    fn subtraction_never_wraps() {
        let early = Nanos::new(10);
        let late = Nanos::new(25);
        assert_eq!(late.checked_sub(early), Some(Nanos::new(15)));
        assert_eq!(early.checked_sub(late), None);
        assert_eq!(early.saturating_sub(late), Nanos::ZERO);
        assert_eq!(late.saturating_sub(early), Nanos::new(15));
    }

    #[test]
    fn ordering_follows_the_count() {
        assert!(Nanos::new(1) < Nanos::new(2));
        assert_eq!([Nanos::new(9), Nanos::new(3)].into_iter().min(), Some(Nanos::new(3)));
    }
}
