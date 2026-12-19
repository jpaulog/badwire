// SPDX-License-Identifier: MIT OR Apache-2.0
//! `blackhole`: drops every packet silently, like a pulled cable
//! (specification, section 4, Loss).

use crate::{Ctx, Module, ModuleStats, Packet, ParamError, Value, Verdict};

/// The `blackhole` module: every packet that reaches it is dropped. It has
/// no parameters and draws no random number.
///
/// A half-open link is a `blackhole` in a rule that claims one direction
/// only; the module itself has no `direction` until M2.
#[derive(Debug, Default)]
pub(crate) struct Blackhole;

impl Module for Blackhole {
    fn on_packet(&mut self, _pkt: &mut Packet, _ctx: &mut Ctx<'_>) -> Verdict {
        Verdict::Drop
    }

    /// `blackhole` has no parameter: every path is unknown.
    fn set_param(&mut self, _path: &str, _value: &Value) -> Result<(), ParamError> {
        Err(ParamError::UnknownPath)
    }

    fn stats(&self) -> ModuleStats {
        ModuleStats::default()
    }
}

#[cfg(test)]
mod tests {
    use super::Blackhole;
    use crate::{Ctx, Module, ModuleEnv, ModuleStats, Nanos, Packet, PacketMeta, ParamError};
    use crate::{Value, Verdict};

    #[test]
    fn every_packet_is_dropped_whatever_its_time() {
        let mut module = Blackhole;
        let mut env = ModuleEnv::new(3);
        for (at, arrived) in [(0, 0), (1_000, 10), (u64::MAX, u64::MAX)] {
            let mut packet = Packet::from_bytes(&[0x45, 0, 0, 20], PacketMeta::default());
            let mut ctx = Ctx::new(Nanos::new(at), &mut env).arrived_at(Nanos::new(arrived));
            assert!(matches!(module.on_packet(&mut packet, &mut ctx), Verdict::Drop));
            assert_eq!(ctx.requested_wake(), None, "it asks for no timer");
            assert!(!packet.is_modified(), "it does not touch the packet");
        }
    }

    #[test]
    fn it_draws_no_random_number() {
        let mut env = ModuleEnv::new(9);
        let mut packet = Packet::from_bytes(&[0x45], PacketMeta::default());
        for _ in 0..10 {
            let _ = Blackhole.on_packet(&mut packet, &mut Ctx::new(Nanos::ZERO, &mut env));
        }
        let next = Ctx::new(Nanos::ZERO, &mut env).random_u64();
        assert_eq!(next, Ctx::new(Nanos::ZERO, &mut ModuleEnv::new(9)).random_u64());
    }

    #[test]
    fn it_has_no_parameter_and_counts_nothing() {
        let mut module = Blackhole;
        for (path, value) in [
            ("rate", Value::Number(0.5)),
            ("time", Value::Duration(Nanos::from_millis(1))),
            ("", Value::Bool(true)),
        ] {
            assert_eq!(module.set_param(path, &value), Err(ParamError::UnknownPath));
        }
        assert_eq!(module.stats(), ModuleStats::default());
    }
}
