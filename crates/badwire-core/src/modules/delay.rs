// SPDX-License-Identifier: MIT OR Apache-2.0
//! `delay` with a constant `time` (specification, section 4, Timing).

use crate::{Ctx, DelaySettings, Module, ModuleStats, Nanos, Packet, ParamError, Value, Verdict};

/// The `delay` module of M1: holds every packet for `time`, counted from
/// the time the packet reached the module.
///
/// The verdict is `HoldUntil(arrived + time)`, where `arrived` is
/// [`Ctx::arrived`] (decision Q52), and never a time counted from
/// [`Ctx::now`]:
///
/// - the first hold of a chain runs from the packet's capture time
///   (specification, section 2, Time), so a packet the engine sees late is
///   not delayed twice: one seen after its delay has ended holds nothing
///   and continues at once (decision Q46);
/// - after a hold, `arrived` is the time that hold ended, so the delays of
///   a chain add up to the capture time plus their sum, however late the
///   host polls.
///
/// The sum saturates at [`Nanos::MAX`]: a delay at the limit holds the
/// packet until the rule ends or the engine clock reaches `Nanos::MAX`, and
/// never wraps a deadline into the past.
///
/// A delay of zero asks for a hold that is already over, so it holds
/// nothing. The module draws no random number; `jitter`, `distribution`,
/// `correlation` and `keep_order` arrive in M2.
#[derive(Debug)]
pub(crate) struct Delay {
    /// `time`.
    time: Nanos,
}

impl Delay {
    /// A `delay` module with these settings.
    pub(crate) fn new(settings: &DelaySettings) -> Self {
        Self { time: settings.time }
    }
}

impl Module for Delay {
    fn on_packet(&mut self, _pkt: &mut Packet, ctx: &mut Ctx<'_>) -> Verdict {
        Verdict::HoldUntil(ctx.arrived().saturating_add(self.time))
    }

    /// One parameter, `time`, a [`Value::Duration`]; every duration is
    /// valid. The new time applies from the next packet. A packet held
    /// already keeps the deadline it was given: the engine holds it, not
    /// the module.
    fn set_param(&mut self, path: &str, value: &Value) -> Result<(), ParamError> {
        match (path, value) {
            ("time", Value::Duration(time)) => {
                self.time = *time;
                Ok(())
            }
            ("time", _) => Err(ParamError::WrongType),
            _ => Err(ParamError::UnknownPath),
        }
    }

    fn stats(&self) -> ModuleStats {
        ModuleStats::default()
    }
}

#[cfg(test)]
mod tests {
    use super::Delay;
    use crate::{
        Ctx, DelaySettings, Module, ModuleEnv, ModuleStats, Nanos, Packet, PacketMeta, ParamError,
        Value, Verdict,
    };

    fn delay(time: u64) -> Delay {
        Delay::new(&DelaySettings::constant(Nanos::new(time)))
    }

    /// The deadline the module asks for, for a packet that reached it at
    /// `arrived`, in a call made at `now`.
    fn deadline(module: &mut Delay, now: u64, arrived: u64) -> Nanos {
        let mut env = ModuleEnv::new(0);
        let mut packet = Packet::from_bytes(&[0x45, 0, 0, 20], PacketMeta::default());
        let mut ctx = Ctx::new(Nanos::new(now), &mut env).arrived_at(Nanos::new(arrived));
        let verdict = module.on_packet(&mut packet, &mut ctx);
        assert_eq!(ctx.requested_wake(), None, "it asks for no timer");
        assert!(!packet.is_modified());
        match verdict {
            Verdict::HoldUntil(at) => at,
            other => panic!("not a hold: {other:?}"),
        }
    }

    #[test]
    fn a_hold_counts_from_the_arrival_and_not_from_the_call() {
        let mut module = delay(30);
        assert_eq!(deadline(&mut module, 100, 100), Nanos::new(130));
        // Captured at 80 and seen at 100: due at 110, not at 130.
        assert_eq!(deadline(&mut module, 100, 80), Nanos::new(110));
        // Seen after the delay has ended: the hold is over before it
        // begins, and the engine holds nothing (Q46).
        assert_eq!(deadline(&mut module, 1_000, 10), Nanos::new(40));
    }

    #[test]
    fn a_zero_delay_asks_for_a_hold_that_is_already_over() {
        let mut module = delay(0);
        assert_eq!(deadline(&mut module, 500, 500), Nanos::new(500));
        assert_eq!(deadline(&mut module, 500, 200), Nanos::new(200));
    }

    #[test]
    fn a_delay_at_the_limit_saturates_and_never_wraps() {
        let mut module = Delay::new(&DelaySettings::constant(Nanos::MAX));
        assert_eq!(deadline(&mut module, 0, 0), Nanos::MAX);
        assert_eq!(deadline(&mut module, u64::MAX, 7), Nanos::MAX);
        let mut module = delay(10);
        assert_eq!(deadline(&mut module, u64::MAX, u64::MAX - 3), Nanos::MAX);
    }

    #[test]
    fn a_live_change_of_time_applies_from_the_next_packet() {
        let mut module = delay(30);
        assert_eq!(deadline(&mut module, 100, 100), Nanos::new(130));
        assert_eq!(module.set_param("time", &Value::Duration(Nanos::new(5))), Ok(()));
        assert_eq!(deadline(&mut module, 100, 100), Nanos::new(105));
        assert_eq!(module.set_param("time", &Value::Duration(Nanos::MAX)), Ok(()));
        assert_eq!(deadline(&mut module, 100, 100), Nanos::MAX);
    }

    #[test]
    fn a_refused_change_leaves_the_module_as_it_was() {
        let mut module = delay(30);
        for value in [Value::Number(0.005), Value::Integer(5), Value::Bool(true)] {
            assert_eq!(module.set_param("time", &value), Err(ParamError::WrongType), "{value:?}");
        }
        for path in ["jitter", "Time", ""] {
            let value = Value::Duration(Nanos::new(1));
            assert_eq!(module.set_param(path, &value), Err(ParamError::UnknownPath), "{path}");
        }
        assert_eq!(deadline(&mut module, 100, 100), Nanos::new(130));
        assert_eq!(module.stats(), ModuleStats::default(), "the engine counts, not the module");
    }

    #[test]
    fn it_draws_no_random_number() {
        let mut env = ModuleEnv::new(4);
        let mut packet = Packet::from_bytes(&[0x45], PacketMeta::default());
        for _ in 0..10 {
            let _ = delay(3).on_packet(&mut packet, &mut Ctx::new(Nanos::ZERO, &mut env));
        }
        let next = Ctx::new(Nanos::ZERO, &mut env).random_u64();
        assert_eq!(next, Ctx::new(Nanos::ZERO, &mut ModuleEnv::new(4)).random_u64());
    }
}
