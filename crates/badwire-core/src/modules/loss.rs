// SPDX-License-Identifier: MIT OR Apache-2.0
//! `loss`, the random model: `rate` and `correlation` (specification,
//! section 4, Loss).

use crate::{Ctx, LossSettings, Module, ModuleStats, Packet, ParamError, Value, Verdict};

/// 2^64, the scale of the fixed-point fractions below.
const ONE: u128 = 1 << 64;

/// The random `loss` module.
///
/// For each packet it draws one number `u` from its stream
/// ([`Ctx::random_u64`]), a fraction from 0 to 1 in steps of 2^-64, and
/// mixes it with the value of the packet before, as netem's correlated
/// generator does:
///
/// ```text
/// x(1) = u(1)
/// x(n) = (1 - correlation) * u(n) + correlation * x(n - 1)
/// drop packet n  if  x(n) < rate
/// ```
///
/// - With a `correlation` of 0, each packet is dropped with probability
///   `rate`, independently of every other: rate 0 drops none and rate 1
///   drops all, exactly.
/// - A `correlation` above 0 makes the value of one packet depend on the
///   one before, which is netem's meaning (tc-netem(8): "each successive
///   probability depends is biased by 25% of the previous one" for a
///   correlation of 25%, wording as in the page; "This isn't a true
///   statistical correlation, but an approximation"). Losses then come in
///   bursts, and **the share of packets dropped is no longer `rate`**: the
///   mixed values crowd towards the middle, so a rate below one half drops
///   fewer packets than `rate` says, and one above it more. At rate 5% and
///   correlation 25%, a simulation dropped about 0.2%. This is netem's
///   behaviour and an open question (interface-questions, Q56).
/// - A `correlation` of 1 never changes the value again after the first
///   packet: the module then drops every packet, with probability `rate`,
///   or none.
///
/// The formula is that of netem's source (`get_crandom` and `loss_event`
/// in the Linux kernel's `sch_netem.c`), not of the manual page, which
/// gives none. Q56 lists where this module differs from it; two of the
/// differences are: the first packet uses its own draw, and the
/// previous value is kept also while the correlation is 0, so that a live
/// change of `correlation` is defined at every packet.
///
/// The module draws exactly one number for each packet, whatever its
/// settings, so a live change of `rate` or `correlation` does not move
/// the stream: the same seed and packet order give the same draws. The
/// arithmetic is in fixed point on 64-bit fractions, so it gives the same
/// decisions on every machine, and it allocates nothing.
#[derive(Debug)]
pub(crate) struct Loss {
    /// The settings, as the last change left them.
    settings: LossSettings,
    /// `rate` in units of 2^-64, from 0 to 2^64: a packet is dropped when
    /// its value is below it.
    threshold: u128,
    /// `correlation` in units of 2^-64, from 0 to 2^64.
    correlation: u128,
    /// The value of the packet before; `None` before the first packet.
    last: Option<u64>,
}

/// A fraction from 0 to 1 in units of 2^-64, from 0 to 2^64. The
/// multiplication by a power of two is exact, and the conversion rounds
/// towards zero, so 0 gives 0 and 1 gives 2^64.
fn fixed(fraction: f64) -> u128 {
    // `LossSettings` holds only numbers from 0 to 1, so the product is from
    // 0 to 2^64 and the conversion neither saturates nor sees a NaN.
    (fraction * 18_446_744_073_709_551_616.0) as u128
}

impl Loss {
    /// A random `loss` module with these settings.
    pub(crate) fn new(settings: &LossSettings) -> Self {
        Self {
            threshold: fixed(settings.rate()),
            correlation: fixed(settings.correlation()),
            settings: settings.clone(),
            last: None,
        }
    }

    /// The value of a packet whose draw is `draw`: the draw mixed with the
    /// value of the packet before.
    fn value(&self, draw: u64) -> u64 {
        let Some(last) = self.last else { return draw };
        // At most (2^64 - 1) * (2^64 - c) + (2^64 - 1) * c, which is below
        // 2^128, and after the shift below 2^64.
        let mixed =
            u128::from(draw) * (ONE - self.correlation) + u128::from(last) * self.correlation;
        u64::try_from(mixed >> 64).unwrap_or(u64::MAX)
    }
}

impl Module for Loss {
    fn on_packet(&mut self, _pkt: &mut Packet, ctx: &mut Ctx<'_>) -> Verdict {
        let value = self.value(ctx.random_u64());
        self.last = Some(value);
        if u128::from(value) < self.threshold { Verdict::Drop } else { Verdict::Pass }
    }

    /// Two parameters, `rate` and `correlation`, each a [`Value::Number`]
    /// from 0 to 1. A change applies from the next packet that reaches the
    /// module, also to a packet the engine holds now for an earlier module
    /// of the chain, since the decision is made when the packet arrives.
    fn set_param(&mut self, path: &str, value: &Value) -> Result<(), ParamError> {
        match (path, value) {
            ("rate", Value::Number(rate)) => {
                self.settings.set_rate(*rate)?;
                self.threshold = fixed(self.settings.rate());
                Ok(())
            }
            ("correlation", Value::Number(correlation)) => {
                self.settings.set_correlation(*correlation)?;
                self.correlation = fixed(self.settings.correlation());
                Ok(())
            }
            ("rate" | "correlation", _) => Err(ParamError::WrongType),
            _ => Err(ParamError::UnknownPath),
        }
    }

    fn stats(&self) -> ModuleStats {
        ModuleStats::default()
    }
}

#[cfg(test)]
mod tests {
    use super::{Loss, ONE, fixed};
    use crate::{
        Ctx, LossSettings, Module, ModuleEnv, ModuleStats, Nanos, Packet, PacketMeta, ParamError,
        Value, Verdict,
    };

    /// The seed of every test here.
    const SEED: u64 = 0x1055;

    fn loss(rate: f64, correlation: f64) -> Loss {
        Loss::new(&LossSettings::random(rate).unwrap().with_correlation(correlation).unwrap())
    }

    /// The decisions of `module` for `count` packets, `true` for a drop,
    /// drawn from `env`.
    fn decide(module: &mut Loss, env: &mut ModuleEnv, count: usize) -> Vec<bool> {
        let mut packet = Packet::from_bytes(&[0x45, 0, 0, 20], PacketMeta::default());
        (0..count)
            .map(|_| {
                let mut ctx = Ctx::new(Nanos::ZERO, env);
                let verdict = module.on_packet(&mut packet, &mut ctx);
                assert_eq!(ctx.requested_wake(), None);
                match verdict {
                    Verdict::Drop => true,
                    Verdict::Pass => false,
                    other => panic!("neither pass nor drop: {other:?}"),
                }
            })
            .collect()
    }

    /// The next number of a stream.
    fn next(env: &mut ModuleEnv) -> u64 {
        Ctx::new(Nanos::ZERO, env).random_u64()
    }

    #[test]
    fn rates_of_0_and_1_are_exact() {
        let mut env = ModuleEnv::new(SEED);
        assert!(decide(&mut loss(0.0, 0.0), &mut env, 10_000).iter().all(|&drop| !drop));
        assert!(decide(&mut loss(1.0, 0.0), &mut env, 10_000).iter().all(|&drop| drop));
        // Whatever the correlation.
        for correlation in [0.3, 1.0] {
            assert!(decide(&mut loss(0.0, correlation), &mut env, 1_000).iter().all(|&d| !d));
            assert!(decide(&mut loss(1.0, correlation), &mut env, 1_000).iter().all(|&d| d));
        }
        // The ends of the fixed-point scale.
        assert_eq!((fixed(0.0), fixed(1.0), fixed(0.5)), (0, ONE, ONE / 2));
    }

    #[test]
    fn each_packet_draws_exactly_one_number_whatever_the_settings() {
        for (rate, correlation) in [(0.0, 0.0), (1.0, 0.0), (0.3, 0.0), (0.3, 0.7), (0.5, 1.0)] {
            let mut env = ModuleEnv::new(SEED);
            let _ = decide(&mut loss(rate, correlation), &mut env, 25);
            let mut twin = ModuleEnv::new(SEED);
            for _ in 0..25 {
                let _ = next(&mut twin);
            }
            assert_eq!(next(&mut env), next(&mut twin), "rate {rate}, correlation {correlation}");
        }
    }

    #[test]
    fn the_decisions_follow_the_recurrence_over_the_same_draws() {
        // A reference written apart from the module, in floating point,
        // over the draws of a twin stream. Rounding could differ from the
        // fixed point only for a value within about 2^-52 of the rate,
        // which none of these 20,000 is.
        for (rate, correlation) in [(0.3, 0.0), (0.05, 0.25), (0.4, 0.5), (0.6, 0.9)] {
            let mut env = ModuleEnv::new(SEED);
            let decisions = decide(&mut loss(rate, correlation), &mut env, 20_000);
            let mut twin = ModuleEnv::new(SEED);
            let mut last: Option<f64> = None;
            let expected: Vec<bool> = (0..20_000)
                .map(|_| {
                    let draw = next(&mut twin) as f64 / 18_446_744_073_709_551_616.0;
                    let value = last.map_or(draw, |x| (1.0 - correlation) * draw + correlation * x);
                    last = Some(value);
                    value < rate
                })
                .collect();
            assert_eq!(decisions, expected, "rate {rate}, correlation {correlation}");
        }
    }

    #[test]
    fn a_correlation_of_1_freezes_the_first_value() {
        // Every packet then gets the decision of the first: all dropped or
        // none. Over 64 seeds at rate one half, both happen.
        let mut all = 0;
        let mut none = 0;
        for seed in 0..64 {
            let mut module = loss(0.5, 1.0);
            let decisions = decide(&mut module, &mut ModuleEnv::new(seed), 1_000);
            let first = module.last;
            assert!(decisions.iter().all(|&drop| drop == decisions[0]), "seed {seed}");
            let _ = decide(&mut module, &mut ModuleEnv::new(seed + 1_000), 10);
            assert_eq!(module.last, first, "the value never moves");
            if decisions[0] { all += 1 } else { none += 1 }
        }
        assert!(all > 0 && none > 0, "{all} all, {none} none");
    }

    #[test]
    fn a_live_change_applies_from_the_next_packet() {
        let mut module = loss(0.0, 0.0);
        let mut env = ModuleEnv::new(SEED);
        assert!(!decide(&mut module, &mut env, 100).contains(&true));
        assert_eq!(module.set_param("rate", &Value::Number(1.0)), Ok(()));
        assert!(!decide(&mut module, &mut env, 100).contains(&false));
        assert_eq!(module.set_param("correlation", &Value::Number(1.0)), Ok(()));
        assert_eq!(module.set_param("rate", &Value::Number(0.0)), Ok(()));
        assert!(!decide(&mut module, &mut env, 100).contains(&true));

        // The same draws, the same settings: a change moves nothing else.
        let mut module = loss(0.3, 0.0);
        let mut changed = loss(0.9, 0.2);
        assert_eq!(changed.set_param("rate", &Value::Number(0.3)), Ok(()));
        assert_eq!(changed.set_param("correlation", &Value::Number(0.0)), Ok(()));
        assert_eq!(
            decide(&mut module, &mut ModuleEnv::new(7), 1_000),
            decide(&mut changed, &mut ModuleEnv::new(7), 1_000)
        );
    }

    #[test]
    fn the_value_before_is_kept_while_the_correlation_is_0() {
        // Ten packets at correlation 0, then a change to correlation 1.
        // The value freezes at that of the tenth packet, so every later
        // decision is the tenth packet's: the change is defined at once,
        // from a value the module kept although it did not use it.
        let (mut all, mut none) = (0, 0);
        for seed in 0..40 {
            let mut module = loss(0.5, 0.0);
            let mut env = ModuleEnv::new(seed);
            let before = decide(&mut module, &mut env, 10);
            assert_eq!(module.set_param("correlation", &Value::Number(1.0)), Ok(()));
            let after = decide(&mut module, &mut env, 50);
            assert!(after.iter().all(|&drop| drop == before[9]), "seed {seed}");
            if before[9] { all += 1 } else { none += 1 }
        }
        assert!(all > 0 && none > 0, "{all} all, {none} none");
    }

    #[test]
    fn a_refused_change_leaves_the_module_as_it_was() {
        let mut module = loss(0.25, 0.5);
        for bad in [-0.1, 1.5, f64::NAN, f64::INFINITY] {
            for path in ["rate", "correlation"] {
                let refused = module.set_param(path, &Value::Number(bad));
                assert_eq!(refused, Err(ParamError::OutOfRange), "{path} {bad}");
            }
        }
        for value in [Value::Integer(0), Value::Bool(true), Value::Duration(Nanos::new(1))] {
            assert_eq!(module.set_param("rate", &value), Err(ParamError::WrongType));
            assert_eq!(module.set_param("correlation", &value), Err(ParamError::WrongType));
        }
        for path in ["p", "Rate", "loss.rate", ""] {
            assert_eq!(module.set_param(path, &Value::Number(0.5)), Err(ParamError::UnknownPath));
        }
        assert_eq!((module.threshold, module.correlation), (fixed(0.25), fixed(0.5)));
        assert_eq!(
            module.settings,
            LossSettings::random(0.25).unwrap().with_correlation(0.5).unwrap()
        );
        assert_eq!(module.stats(), ModuleStats::default(), "the engine counts, not the module");
    }

    // --- statistical: 100,000 packets, fixed seed --------------------------

    const PACKETS: usize = 100_000;

    /// The lag-1 sample correlation of a series: Pearson's coefficient of
    /// the pairs of successive terms.
    fn lag1(series: &[f64]) -> f64 {
        let (a, b) = (&series[..series.len() - 1], &series[1..]);
        let n = a.len() as f64;
        let (mean_a, mean_b) = (a.iter().sum::<f64>() / n, b.iter().sum::<f64>() / n);
        let mut cov = 0.0;
        let (mut var_a, mut var_b) = (0.0, 0.0);
        for (x, y) in a.iter().zip(b) {
            cov += (x - mean_a) * (y - mean_b);
            var_a += (x - mean_a) * (x - mean_a);
            var_b += (y - mean_b) * (y - mean_b);
        }
        cov / (var_a * var_b).sqrt()
    }

    fn as_series(decisions: &[bool]) -> Vec<f64> {
        decisions.iter().map(|&drop| f64::from(u8::from(drop))).collect()
    }

    #[test]
    fn without_correlation_successive_decisions_are_uncorrelated() {
        // For independent decisions the lag-1 sample correlation has a
        // standard error of 1 / sqrt(n); the tolerance is 4 of them.
        let tolerance = 4.0 / (PACKETS as f64).sqrt();
        for rate in [0.01, 0.05, 0.3, 0.5] {
            let decisions = decide(&mut loss(rate, 0.0), &mut ModuleEnv::new(SEED), PACKETS);
            let r1 = lag1(&as_series(&decisions));
            assert!(r1.abs() <= tolerance, "rate {rate}: r1 = {r1}, tolerance {tolerance}");
        }
    }

    #[test]
    fn with_correlation_successive_values_correlate_by_the_correlation() {
        // The values follow x(n) = (1 - c) u(n) + c x(n - 1), an
        // autoregressive series of order 1 whose lag-1 correlation is c.
        // Bartlett's formula gives the sample correlation a standard error
        // of sqrt((1 - c^2) / n); the tolerance is 4 of them.
        for correlation in [0.0, 0.25, 0.5, 0.9] {
            let mut module = loss(0.5, correlation);
            let mut env = ModuleEnv::new(SEED);
            let mut packet = Packet::from_bytes(&[0x45], PacketMeta::default());
            let values: Vec<f64> = (0..PACKETS)
                .map(|_| {
                    let _ = module.on_packet(&mut packet, &mut Ctx::new(Nanos::ZERO, &mut env));
                    module.last.unwrap() as f64
                })
                .collect();
            let r1 = lag1(&values);
            let tolerance = 4.0 * ((1.0 - correlation * correlation) / PACKETS as f64).sqrt();
            assert!(
                (r1 - correlation).abs() <= tolerance,
                "correlation {correlation}: r1 = {r1}, tolerance {tolerance}"
            );
        }
    }

    #[test]
    fn with_correlation_successive_decisions_correlate() {
        // At rate one half both outcomes are common. The decisions'
        // correlation has no simple closed form under netem's mixing; the
        // test asks that it be positive beyond 4 standard errors of an
        // independent series, 4 / sqrt(n), and that it grow with the
        // correlation.
        let floor = 4.0 / (PACKETS as f64).sqrt();
        let mut before = 0.0;
        for correlation in [0.25, 0.5, 0.9] {
            let decisions = decide(&mut loss(0.5, correlation), &mut ModuleEnv::new(SEED), PACKETS);
            let r1 = lag1(&as_series(&decisions));
            assert!(r1 > floor && r1 > before, "correlation {correlation}: r1 = {r1}");
            before = r1;
        }
    }

    #[test]
    fn with_correlation_the_share_dropped_is_not_the_rate() {
        // netem's mixing, pinned so that Q56 stays visible: at rate 5% and
        // correlation 25%, the share dropped is far below 5%. The bound is
        // the rate less 4 standard errors of an independent series,
        // sqrt(p (1 - p) / n).
        let rate = 0.05;
        let decisions = decide(&mut loss(rate, 0.25), &mut ModuleEnv::new(SEED), PACKETS);
        let share = decisions.iter().filter(|&&drop| drop).count() as f64 / PACKETS as f64;
        let bound = rate - 4.0 * (rate * (1.0 - rate) / PACKETS as f64).sqrt();
        assert!(share < bound, "share {share}, bound {bound}");
    }
}
