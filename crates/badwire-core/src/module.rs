// SPDX-License-Identifier: MIT OR Apache-2.0
//! The impairment module interface of the specification, section 13
//! (Interfaces to freeze first).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use smallvec::SmallVec;

use crate::{Nanos, Packet};

/// One impairment in a rule's chain: `delay`, `loss`, `bandwidth` and the
/// rest of the specification's section 4.
///
/// The engine calls a module from its own thread only, once per packet the
/// rule claims, in chain order. A module changes the packet in place and
/// never allocates per packet.
///
/// A module never keeps a packet. Every held packet is in the engine: in
/// its heap after [`Verdict::HoldUntil`], or in the queue the engine keeps
/// for the module after [`Verdict::Queued`]. The engine can therefore
/// always release or drop every held packet itself, whatever a module
/// does (specification, section 10, "A rule's hold on its packets ends").
///
/// The trait and [`Verdict`] are the specification's. The types they name
/// without defining ([`Ctx`], [`Value`], [`ParamError`], [`ModuleStats`])
/// are placeholders that grow in M1 and M2.
pub trait Module: Send {
    /// Decide what happens to one packet. `ctx` gives the time, this
    /// module's PRNG stream, per-scope state, counters and queue.
    fn on_packet(&mut self, pkt: &mut Packet, ctx: &mut Ctx<'_>) -> Verdict;

    /// Called when a deadline this module asked for with
    /// [`Ctx::wake_at`] is reached, with the `ctx` of the scope that asked.
    /// The module releases and drops packets of its queue, and sends forged
    /// ones, through `ctx`; the engine routes them.
    fn on_timer(&mut self, ctx: &mut Ctx<'_>) {
        let _ = ctx;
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
///
/// There is no verdict for "changed": a module that changes the packet's
/// bytes returns [`Verdict::Pass`], and the packet's
/// ["modified" mark](Packet::is_modified) tells the engine.
///
/// Where a packet goes next (specification, section 2, Packet path):
/// one the module lets go continues at the next module of the chain; a
/// [forged](Packet::is_forged) one goes straight to the wire.
#[derive(Debug)]
pub enum Verdict {
    /// Let the packet continue.
    Pass,
    /// Discard the packet.
    Drop,
    /// The engine holds the packet until the given time. It then continues
    /// at the next module.
    HoldUntil(Nanos),
    /// The engine appends the packet to this module's queue for the
    /// current scope. The module releases it later through `ctx`.
    // TODO(interface-questions Q10): decided; the queue methods of `Ctx`
    // arrive with the first queueing module in M2.
    Queued,
    /// Pass, and also send these packets: duplicates or forged replies. A
    /// duplicate continues at the next module; a packet the module
    /// [marked as forged](Packet::mark_forged) goes straight to the wire.
    // TODO(interface-questions Q4): decided; `Ctx` lends the buffers for
    // these packets from the engine's reserve, from M2 on.
    Emit(SmallVec<[Packet; 2]>),
    /// Drop this packet and send these in its place. They are forged
    /// packets, whether or not the module marked them, and go straight to
    /// the wire: a reset for `refuse`, an ICMP error, a DNS answer.
    Replace(SmallVec<[Packet; 2]>),
}

/// What the engine lends a module for one call: the time, and later this
/// module's PRNG stream, its per-scope state, its counters, a spare buffer
/// and its queue.
///
/// Only the time and the timer request are drafted.
// TODO(interface-questions Q14): decided; the PRNG stream, per-scope state
// and counters arrive in M1, the spare buffer (Q4) and the queue (Q10) in
// M2. All of them are additions.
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
    ///
    /// There is one pending deadline for each pair of module instance and
    /// scope instance (rule, process, host or flow), and the engine keeps
    /// them all, so a module needs no timer logic of its own.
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
/// are added with the first module in M1, as public fields: a module
/// writes the ones it counts and `..ModuleStats::default()` for the rest.
// TODO(interface-questions Q14): decided to be one fixed struct; its
// fields arrive in M1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ModuleStats {}

#[cfg(test)]
mod tests {
    use smallvec::smallvec;

    use super::{Ctx, Module, ModuleStats, ParamError, Value, Verdict};
    use crate::{Nanos, Packet, PacketMeta};

    /// A module that queues every packet and asks to be woken after a fixed
    /// time, to show that the drafted trait can be implemented and used as
    /// a trait object. It keeps no packet: the engine owns the queue.
    #[derive(Default)]
    struct QueueAll {
        hold: Nanos,
        timers: u32,
    }

    impl Module for QueueAll {
        fn on_packet(&mut self, _pkt: &mut Packet, ctx: &mut Ctx<'_>) -> Verdict {
            ctx.wake_at(ctx.now().saturating_add(self.hold));
            Verdict::Queued
        }

        fn on_timer(&mut self, ctx: &mut Ctx<'_>) {
            self.timers += 1;
            ctx.wake_at(ctx.now().saturating_add(self.hold));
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
    fn a_module_queues_a_packet_without_keeping_it() {
        let mut module: Box<dyn Module> = Box::new(QueueAll::default());
        assert_eq!(module.set_param("hold", &Value::Duration(Nanos::new(300))), Ok(()));

        let mut packet = Packet::from_bytes(&[1, 2, 3], PacketMeta::default());
        let mut ctx = Ctx::new(Nanos::new(1_000));
        assert!(matches!(module.on_packet(&mut packet, &mut ctx), Verdict::Queued));
        assert_eq!(packet.bytes(), [1, 2, 3], "the packet stays with the engine");
        assert_eq!(ctx.requested_wake(), Some(Nanos::new(1_300)));

        let mut ctx = Ctx::new(Nanos::new(1_300));
        module.on_timer(&mut ctx);
        assert_eq!(ctx.requested_wake(), Some(Nanos::new(1_600)), "it asks again from its timer");
        assert_eq!(module.stats(), ModuleStats::default());
    }

    #[test]
    fn set_param_reports_what_is_wrong() {
        let mut module = QueueAll::default();
        assert_eq!(module.set_param("hold", &Value::Bool(true)), Err(ParamError::WrongType));
        assert_eq!(module.set_param("rate", &Value::Number(0.5)), Err(ParamError::UnknownPath));
        assert_eq!(module.timers, 0);
        assert_eq!(
            ParamError::OutOfRange.to_string(),
            "value outside the range this parameter accepts"
        );
    }

    #[test]
    fn the_default_timer_does_nothing() {
        let mut module = PassAll;
        let mut ctx = Ctx::new(Nanos::ZERO);
        module.on_timer(&mut ctx);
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
    fn emit_and_replace_carry_packets_inline() {
        let packet = |byte| Packet::from_bytes(&[byte], PacketMeta::default());
        let Verdict::Emit(packets) = Verdict::Emit(smallvec![packet(7), packet(8)]) else {
            panic!("not Emit")
        };
        assert_eq!(packets.len(), 2);
        assert!(!packets.spilled(), "two packets need no allocation");

        let mut reset = packet(9);
        reset.mark_forged();
        let Verdict::Replace(replies) = Verdict::Replace(smallvec![reset, packet(10)]) else {
            panic!("not Replace")
        };
        assert!(replies[0].is_forged());
        assert!(!replies.spilled(), "two packets need no allocation");
    }

    #[test]
    fn a_module_marks_what_it_changes_and_what_it_forges() {
        /// Changes the first byte and answers with a forged packet.
        struct Tamper;
        impl Module for Tamper {
            fn on_packet(&mut self, pkt: &mut Packet, _ctx: &mut Ctx<'_>) -> Verdict {
                if let Some(first) = pkt.bytes_mut().first_mut() {
                    *first ^= 0xFF;
                }
                let mut reply = Packet::from_bytes(&[0], *pkt.meta());
                reply.mark_forged();
                Verdict::Emit(smallvec![reply])
            }
            fn set_param(&mut self, _path: &str, _value: &Value) -> Result<(), ParamError> {
                Err(ParamError::UnknownPath)
            }
            fn stats(&self) -> ModuleStats {
                ModuleStats::default()
            }
        }

        let mut packet = Packet::from_bytes(&[0x0F], PacketMeta::default());
        let verdict = Tamper.on_packet(&mut packet, &mut Ctx::new(Nanos::ZERO));
        assert_eq!(packet.bytes(), [0xF0]);
        assert!(packet.is_modified(), "the engine learns of the change from the mark");
        assert!(!packet.is_forged());
        let Verdict::Emit(emitted) = verdict else { panic!("not Emit") };
        assert!(emitted[0].is_forged());
    }
}
