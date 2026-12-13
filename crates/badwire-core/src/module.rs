// SPDX-License-Identifier: MIT OR Apache-2.0
//! The impairment module interface of the specification, section 13
//! (Interfaces to freeze first).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use smallvec::SmallVec;

use crate::{Nanos, Outbox, Packet};

/// One impairment in a rule's chain: `delay`, `loss`, `bandwidth` and the
/// rest of the specification's section 4.
///
/// The engine calls a module from its own thread only, once per packet the
/// rule claims, in chain order. A module changes the packet in place and
/// never allocates per packet.
///
/// The trait and [`Verdict`] are the specification's, unchanged. The types
/// they name without defining ([`Ctx`], [`Value`], [`ParamError`],
/// [`ModuleStats`]) are placeholders.
// TODO(interface-questions Q31): no method makes a module hand back the
// packets it keeps after `Verdict::Queued`. Stop, rule removal, lease
// expiry and suspend (sections 3 and 10) must release them, and with this
// trait the engine can only drop the module and lose them.
pub trait Module: Send {
    /// Decide what happens to one packet. `ctx` gives the time, this
    /// module's PRNG stream, per-scope state and counters.
    fn on_packet(&mut self, pkt: &mut Packet, ctx: &mut Ctx<'_>) -> Verdict;

    /// Called when a deadline this module asked for is reached.
    // TODO(interface-questions Q12): how a module asks for a deadline is
    // not in the spec; this draft uses `Ctx::wake_at`.
    // TODO(interface-questions Q13): whether packets pushed to `out` go to
    // the next module in the chain or straight to the wire is not in the
    // spec.
    fn on_timer(&mut self, ctx: &mut Ctx<'_>, out: &mut Outbox) {
        let _ = (ctx, out);
    }

    /// Apply a live parameter change.
    ///
    /// # Errors
    ///
    /// A [`ParamError`] if the module has no such parameter or cannot take
    /// the value. The module is then unchanged.
    fn set_param(&mut self, path: &str, value: &Value) -> Result<(), ParamError>;

    /// The module's counters, for a statistics snapshot.
    fn stats(&self) -> ModuleStats;
}

/// What a module decided for one packet.
// TODO(interface-questions Q7): section 2 lists "mutate" among the
// outcomes; here a module that changed the packet returns `Pass`, and
// nothing tells the engine the bytes changed.
// TODO(interface-questions Q11): no variant drops the packet and sends a
// forged reply in its place, which `refuse`, `icmp`, `mtu` and `dns` need.
#[derive(Debug)]
pub enum Verdict {
    /// Let the packet continue.
    Pass,
    /// Discard the packet.
    Drop,
    /// The engine holds the packet until the given time.
    // TODO(interface-questions Q13): what happens to the packet at that
    // time, the next module or the wire, is not in the spec.
    HoldUntil(Nanos),
    /// The module keeps the packet and releases it from on_timer.
    // TODO(interface-questions Q10): the module takes the packet out of
    // the `&mut Packet` it was given with `Packet::take`.
    // TODO(interface-questions Q31): `on_timer` is the only way out for
    // such a packet; nothing releases it on demand.
    Queued,
    /// Pass, and also send these packets: duplicates or forged replies.
    // TODO(interface-questions Q4): where the module gets the buffers for
    // these packets is open.
    Emit(SmallVec<[Packet; 2]>),
}

/// What the engine lends a module for one call: the time, and later this
/// module's PRNG stream, its per-scope state and its counters.
///
/// Only the time and the timer request are drafted.
// TODO(interface-questions Q14): the spec names what `Ctx` gives and
// defines none of it.
#[derive(Debug)]
pub struct Ctx<'a> {
    now: Nanos,
    wake_at: Option<Nanos>,
    /// Holds the lifetime for the state the engine will lend from M1 on.
    _engine: PhantomData<&'a mut ()>,
}

impl Ctx<'_> {
    /// A context for a call made at `now`. The engine makes one for each
    /// call into a module; a module's own tests make one the same way.
    #[must_use]
    pub fn new(now: Nanos) -> Self {
        Self { now, wake_at: None, _engine: PhantomData }
    }

    /// The current time on the engine clock.
    #[must_use]
    pub fn now(&self) -> Nanos {
        self.now
    }

    /// Asks the engine to call this module's
    /// [`on_timer`](Module::on_timer) at `at`. Of several requests in one
    /// call the earliest is kept; the module asks again from `on_timer` if
    /// it needs a later one.
    // TODO(interface-questions Q12): proposed; not in the spec.
    pub fn wake_at(&mut self, at: Nanos) {
        self.wake_at = Some(self.wake_at.map_or(at, |earlier| earlier.min(at)));
    }

    /// The earliest deadline the module asked for during this call, for the
    /// engine to schedule.
    #[must_use]
    pub fn requested_wake(&self) -> Option<Nanos> {
        self.wake_at
    }
}

/// A parameter value for [`Module::set_param`], already parsed from its
/// textual form: a duration arrives as nanoseconds, a rate as bits per
/// second and a probability as a fraction, whatever notation the user
/// wrote.
// TODO(interface-questions Q14): the spec names `Value` and does not
// define it.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Value {
    /// A switch, such as `keep_order`.
    Bool(bool),
    /// A whole number: a count, a size in bytes, a rate in bits per second.
    Integer(i64),
    /// A fraction or other real number, such as a probability.
    Number(f64),
    /// A length of time, such as a delay.
    Duration(Nanos),
    /// Text: a name, a distribution, a pattern.
    Text(String),
    /// Several values, such as a list of names.
    List(Vec<Value>),
}

/// Why a module refused a parameter change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParamError {
    /// The module has no parameter at this path.
    UnknownPath,
    /// The value is of the wrong kind for the parameter.
    WrongType,
    /// The value is of the right kind and outside the range the parameter
    /// accepts.
    OutOfRange,
}

impl fmt::Display for ParamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownPath => "no parameter at this path",
            Self::WrongType => "value of the wrong kind for this parameter",
            Self::OutOfRange => "value outside the range this parameter accepts",
        })
    }
}

impl core::error::Error for ParamError {}

/// A module's counters at one moment.
///
/// It has no fields yet. The metrics of the specification's section 8
/// (`matched`, `passed`, `dropped`, `held` and so on, in packets and bytes)
/// are added with the first module in M1.
// TODO(interface-questions Q14): the spec names `ModuleStats` and does not
// define it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct ModuleStats {}

#[cfg(test)]
mod tests {
    use smallvec::smallvec;

    use super::{Ctx, Module, ModuleStats, ParamError, Value, Verdict};
    use crate::{Nanos, Outbox, Packet, PacketMeta};

    /// A module that holds one packet for a fixed time, to show that the
    /// drafted trait can be implemented and used as a trait object.
    #[derive(Default)]
    struct HoldOne {
        hold: Nanos,
        held: Option<Packet>,
    }

    impl Module for HoldOne {
        fn on_packet(&mut self, pkt: &mut Packet, ctx: &mut Ctx<'_>) -> Verdict {
            if self.held.is_some() {
                return Verdict::Pass;
            }
            self.held = Some(pkt.take());
            ctx.wake_at(ctx.now().saturating_add(self.hold));
            Verdict::Queued
        }

        fn on_timer(&mut self, _ctx: &mut Ctx<'_>, out: &mut Outbox) {
            if let Some(packet) = self.held.take() {
                out.push_packet(packet);
            }
        }

        fn set_param(&mut self, path: &str, value: &Value) -> Result<(), ParamError> {
            match (path, value) {
                ("hold", Value::Duration(hold)) => {
                    self.hold = *hold;
                    Ok(())
                }
                ("hold", _) => Err(ParamError::WrongType),
                _ => Err(ParamError::UnknownPath),
            }
        }

        fn stats(&self) -> ModuleStats {
            ModuleStats::default()
        }
    }

    /// A module that relies on the default `on_timer`.
    struct PassAll;

    impl Module for PassAll {
        fn on_packet(&mut self, _pkt: &mut Packet, _ctx: &mut Ctx<'_>) -> Verdict {
            Verdict::Pass
        }

        fn set_param(&mut self, _path: &str, _value: &Value) -> Result<(), ParamError> {
            Err(ParamError::UnknownPath)
        }

        fn stats(&self) -> ModuleStats {
            ModuleStats::default()
        }
    }

    #[test]
    fn a_module_can_keep_a_packet_and_release_it_from_its_timer() {
        let mut module: Box<dyn Module> = Box::new(HoldOne::default());
        assert_eq!(module.set_param("hold", &Value::Duration(Nanos::new(300))), Ok(()));

        let mut packet = Packet::from_bytes(&[1, 2, 3], PacketMeta::default());
        let mut ctx = Ctx::new(Nanos::new(1_000));
        assert!(matches!(module.on_packet(&mut packet, &mut ctx), Verdict::Queued));
        assert!(packet.is_empty(), "the module took the packet");
        assert_eq!(ctx.requested_wake(), Some(Nanos::new(1_300)));

        let mut outbox = Outbox::new();
        let mut ctx = Ctx::new(Nanos::new(1_300));
        module.on_timer(&mut ctx, &mut outbox);
        assert_eq!(outbox.packets()[0].bytes(), [1, 2, 3]);
        assert_eq!(module.stats(), ModuleStats::default());
    }

    #[test]
    fn set_param_reports_what_is_wrong() {
        let mut module = HoldOne::default();
        assert_eq!(module.set_param("hold", &Value::Bool(true)), Err(ParamError::WrongType));
        assert_eq!(module.set_param("rate", &Value::Number(0.5)), Err(ParamError::UnknownPath));
        assert_eq!(
            ParamError::OutOfRange.to_string(),
            "value outside the range this parameter accepts"
        );
    }

    #[test]
    fn the_default_timer_does_nothing() {
        let mut module = PassAll;
        let mut outbox = Outbox::new();
        let mut ctx = Ctx::new(Nanos::ZERO);
        module.on_timer(&mut ctx, &mut outbox);
        assert!(outbox.is_empty());
        assert_eq!(ctx.requested_wake(), None);
    }

    #[test]
    fn the_earliest_wake_request_wins() {
        let mut ctx = Ctx::new(Nanos::new(10));
        assert_eq!(ctx.requested_wake(), None);
        ctx.wake_at(Nanos::new(50));
        ctx.wake_at(Nanos::new(30));
        ctx.wake_at(Nanos::new(90));
        assert_eq!(ctx.requested_wake(), Some(Nanos::new(30)));
    }

    #[test]
    fn emit_carries_packets_inline() {
        let duplicate = Packet::from_bytes(&[7], PacketMeta::default());
        let verdict = Verdict::Emit(smallvec![duplicate]);
        let Verdict::Emit(packets) = verdict else { panic!("not Emit") };
        assert_eq!(packets.len(), 1);
        assert!(!packets.spilled(), "up to two packets need no allocation");
    }
}
