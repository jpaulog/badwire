// SPDX-License-Identifier: MIT OR Apache-2.0
//! The impairment module interface of the specification, section 13
//! (Interfaces to freeze first).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use chacha20::ChaCha8Rng;
use chacha20::rand_core::{Rng, SeedableRng};
use smallvec::SmallVec;

use crate::{ModuleStats, Nanos, Packet, RuleId};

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
/// The trait and [`Verdict`] are the specification's, and so are the
/// types they name: [`Ctx`], [`Value`], [`ParamError`] and
/// [`ModuleStats`].
pub trait Module: Send {
    /// Decide what happens to one packet. `ctx` gives the time, this
    /// module's PRNG stream, per-scope state, counters and queue.
    ///
    /// Every random decision is drawn from `ctx`
    /// ([`Ctx::random_u64`]), and from nowhere else: the same seed and
    /// packet order then give the same decisions.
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

    /// What the module itself counted, for a statistics snapshot.
    ///
    /// A module counts only what the engine cannot see, and leaves every
    /// other field at its default. The engine counts `matched`, `passed`,
    /// `dropped`, `held` and `held_packets` for every module from the
    /// verdicts, so no module counts those, and the modules of M1 have
    /// nothing to add: they return [`ModuleStats::default`].
    ///
    /// The engine ignores every field of what this returns that it counts
    /// itself. In M1 that is every field of [`ModuleStats`], so a snapshot
    /// takes nothing from this method, and the engine does not call it. A
    /// counter that only a module can keep, added in a later milestone, is
    /// the first field a snapshot takes from here.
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

/// What a [`Ctx`] borrows: the surroundings of one module, which the
/// engine keeps and lends to the module for each call. It holds the
/// module's PRNG stream and its counters, and from later changes its
/// pending deadline, its per-scope state, its queue and a spare buffer.
///
/// Inside an engine these parts are not kept in one place. The stream
/// belongs to the module instance: every module of every rule has a ChaCha8
/// stream of its own, derived from the run seed, the rule's identity and
/// seed offset, and the module's place in the chain (specification,
/// sections 2 and 4), whatever the module's `scope`. The
/// counters and the state belong to the scope instance the packet is in,
/// which in M1 is always the rule. A context borrows each part from where
/// it is kept, and a module sees only the context. It cannot reach the
/// surroundings of another module: `Ctx` gives out numbers, never the
/// stream.
///
/// This type is the same set of parts in one value, for a module's own
/// tests, which have no engine. A test makes one with [`ModuleEnv::new`]
/// and keeps it for as many calls as it makes:
///
/// ```
/// use badwire_core::{Ctx, ModuleEnv, Nanos};
///
/// let mut env = ModuleEnv::new(42);
/// let first = Ctx::new(Nanos::ZERO, &mut env).random_u64();
/// let second = Ctx::new(Nanos::from_millis(1), &mut env).random_u64();
///
/// // The stream outlives the context: a second run with the same seed
/// // draws the same numbers, in the same order.
/// let mut again = ModuleEnv::new(42);
/// let mut ctx = Ctx::new(Nanos::ZERO, &mut again);
/// assert_eq!([ctx.random_u64(), ctx.random_u64()], [first, second]);
/// ```
pub struct ModuleEnv {
    stream: Stream,
    /// What the engine has counted for the module. Nothing counts outside
    /// an engine.
    stats: ModuleStats,
}

impl ModuleEnv {
    /// The surroundings of a module in a test: a stream that starts from
    /// `seed`, and counters at zero. Equal seeds give equal streams.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self { stream: Stream::new(seed), stats: ModuleStats::default() }
    }
}

/// Shows nothing of the stream: its state is of no use in a log.
impl fmt::Debug for ModuleEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModuleEnv").finish_non_exhaustive()
    }
}

/// One PRNG stream: ChaCha8 (specification, section 2).
///
/// A ChaCha8 generator has a 256-bit key and a 64-bit stream number. The
/// engine gives every module instance a pair of its own (decision Q36):
///
/// - the key is four little-endian 64-bit words: the run seed, the rule's
///   identity, the rule's seed offset, and a tag that tells the engine's
///   streams from those of [`ModuleEnv`];
/// - the stream number is the module's place in the rule's chain, from 0.
///
/// The mapping is one to one, so two module instances that differ in any
/// of the four values draw from different ChaCha8 streams, and nothing a
/// stream depends on changes when another rule is added or removed. A rule
/// removed and added again under the same identity starts its streams
/// again.
///
/// The numbers a seed gives are part of what a run reproduces: a change to
/// this derivation changes every golden trace.
pub(crate) struct Stream {
    rng: ChaCha8Rng,
}

/// The tag in the last key word of a stream the engine derives for a module
/// instance: "badwire" and a version byte, so that a later derivation can
/// differ.
const ENGINE_STREAM_TAG: u64 = u64::from_le_bytes(*b"badwire\x01");

/// The tag of a stream made by [`ModuleEnv::new`] for a module's own tests.
const TEST_STREAM_TAG: u64 = u64::from_le_bytes(*b"modenv\x00\x01");

impl Stream {
    /// The ChaCha8 generator with this key, at the start of this stream.
    fn from_words(words: [u64; 4], stream: u64) -> Self {
        let mut key = [0_u8; 32];
        for (chunk, word) in key.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        let mut rng = ChaCha8Rng::from_seed(key);
        rng.set_stream(stream);
        Self { rng }
    }

    /// The stream of a [`ModuleEnv`] made with this seed.
    fn new(seed: u64) -> Self {
        Self::from_words([seed, 0, 0, TEST_STREAM_TAG], 0)
    }

    /// The stream of the module at place `place` of the chain of rule
    /// `rule`, whose seed offset is `offset`, in a run with seed `run`.
    pub(crate) fn for_module(run: u64, rule: RuleId, offset: u64, place: usize) -> Self {
        // A chain longer than 2^64 modules cannot exist; the conversion
        // only keeps the arithmetic total.
        let place = u64::try_from(place).unwrap_or(u64::MAX);
        Self::from_words([run, rule.0, offset, ENGINE_STREAM_TAG], place)
    }

    /// The next 64 bits of the stream.
    fn next_u64(&mut self) -> u64 {
        self.rng.next_u64()
    }
}

/// What the engine lends a module for one call: the time, the timer
/// request, the module's PRNG stream and its counters, and later a spare
/// buffer and the module's queue.
///
/// The engine makes one for each call into a module, from the parts it
/// keeps for that module instance and for the scope instance the packet
/// belongs to. A module's own tests make one from a [`ModuleEnv`].
// TODO(interface-questions Q14): decided; the spare buffer (Q4) and the
// queue (Q10) arrive in M2, and state for each scope instance with the
// first module that keeps any. All of them are additions: a context
// borrows each part separately, so `ModuleEnv` can grow without a change
// to `Ctx::new`.
pub struct Ctx<'a> {
    now: Nanos,
    /// When the packet of the call reached the module; `now` for a timer.
    arrived: Nanos,
    wake_at: Option<Nanos>,
    /// The stream of the module instance.
    stream: &'a mut Stream,
    /// The counters of the module instance in the scope instance.
    stats: &'a ModuleStats,
}

/// Shows the time and the timer request, and nothing of the stream.
impl fmt::Debug for Ctx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ctx")
            .field("now", &self.now)
            .field("arrived", &self.arrived)
            .field("wake_at", &self.wake_at)
            .finish_non_exhaustive()
    }
}

impl<'a> Ctx<'a> {
    /// A context for a call made at `now`, over the surroundings `env`.
    /// This is how a module's own tests make one. The packet of the call
    /// arrives at `now`; [`arrived_at`](Ctx::arrived_at) gives it an
    /// earlier arrival.
    #[must_use]
    pub fn new(now: Nanos, env: &'a mut ModuleEnv) -> Self {
        Self::from_parts(now, now, &mut env.stream, &env.stats)
    }

    /// The same context for a packet that reached the module at `at`. A
    /// packet cannot arrive after the call that hands it over, so a later
    /// `at` is the time of the call. A module's own tests use this to play
    /// a packet captured before the call, or one that resumes from a hold
    /// during a late poll.
    #[must_use]
    pub fn arrived_at(mut self, at: Nanos) -> Self {
        self.arrived = at.min(self.now);
        self
    }

    /// A context for a call made at `now` for a packet that reached the
    /// module at `arrived`, from parts the engine keeps in different
    /// places: the stream of the module instance and the counters of the
    /// scope instance (decision Q43).
    pub(crate) fn from_parts(
        now: Nanos,
        arrived: Nanos,
        stream: &'a mut Stream,
        stats: &'a ModuleStats,
    ) -> Self {
        Self { now, arrived: arrived.min(now), wake_at: None, stream, stats }
    }

    /// The time of the call on the engine clock: the `now` of the
    /// `ingest` or `poll` that makes it. From one call into a module to the
    /// next it never runs backwards.
    ///
    /// It is not the time a packet's hold should count from: the engine
    /// may see a packet some time after its capture, and a poll may come
    /// after the deadline of the hold a packet resumes from. A module that
    /// holds a packet for a duration counts from
    /// [`arrived`](Ctx::arrived).
    #[must_use]
    pub fn now(&self) -> Nanos {
        self.now
    }

    /// The time the packet of this call reached the module on its own
    /// course, never after [`now`](Ctx::now):
    ///
    /// - its capture time, until a module asks for a hold;
    /// - after a hold, the time that hold ended: the deadline the packet
    ///   resumed at, however late the poll that resumes it, or, for a hold
    ///   that was already over when the module asked for it, the time it
    ///   named.
    ///
    /// A module that holds a packet for a duration returns
    /// `HoldUntil(arrived + duration)`. A delay then runs from the capture
    /// timestamp (specification, section 2, Time) and the holds of a chain
    /// add up. The packet leaves at the same time however late the host
    /// called, unless that time has passed by then, and then it leaves at
    /// once. A hold counted from `now` instead would add the lateness of
    /// the call to every delay.
    ///
    /// In [`on_timer`](Module::on_timer), which is for no packet, this is
    /// `now`.
    #[must_use]
    pub fn arrived(&self) -> Nanos {
        self.arrived
    }

    /// The next 64 random bits of this module's stream, each bit 0 or 1
    /// with equal probability.
    ///
    /// This is the only source of randomness a module has, and it reaches
    /// one stream only: that of the module instance the call is for. The
    /// draw advances the stream, so the number of draws a module makes for
    /// a packet is part of what a seed reproduces.
    pub fn random_u64(&mut self) -> u64 {
        self.stream.next_u64()
    }

    /// This module's counters for the scope instance the call is for, as
    /// the engine has counted them up to this call: the packets that
    /// reached the module, and what became of them. In M1 the scope is
    /// always the rule, so these are the module's counters as a snapshot
    /// shows them.
    ///
    /// The counters are the engine's and a module only reads them. Outside
    /// an engine nothing counts, and they stay at zero.
    #[must_use]
    pub fn stats(&self) -> &ModuleStats {
        self.stats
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

#[cfg(test)]
mod tests {
    use chacha20::ChaCha8Rng;
    use chacha20::rand_core::{Rng, SeedableRng};
    use smallvec::smallvec;

    use super::{Ctx, Module, ModuleEnv, ModuleStats, ParamError, Stream, Value, Verdict};
    use crate::{Count, Counters, Nanos, Packet, PacketMeta, RuleId};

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

        let mut env = ModuleEnv::new(0);
        let mut packet = Packet::from_bytes(&[1, 2, 3], PacketMeta::default());
        let mut ctx = Ctx::new(Nanos::new(1_000), &mut env);
        assert!(matches!(module.on_packet(&mut packet, &mut ctx), Verdict::Queued));
        assert_eq!(packet.bytes(), [1, 2, 3], "the packet stays with the engine");
        assert_eq!(ctx.requested_wake(), Some(Nanos::new(1_300)));

        let mut ctx = Ctx::new(Nanos::new(1_300), &mut env);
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
        let mut env = ModuleEnv::new(0);
        let mut ctx = Ctx::new(Nanos::ZERO, &mut env);
        module.on_timer(&mut ctx);
        assert_eq!(ctx.requested_wake(), None);
    }

    #[test]
    fn the_earliest_wake_request_wins() {
        let mut env = ModuleEnv::new(0);
        let mut ctx = Ctx::new(Nanos::new(10), &mut env);
        assert_eq!(ctx.requested_wake(), None);
        ctx.wake_at(Nanos::new(50));
        ctx.wake_at(Nanos::new(30));
        ctx.wake_at(Nanos::new(90));
        assert_eq!(ctx.requested_wake(), Some(Nanos::new(30)));
    }

    /// The next `count` numbers of a stream, drawn through one context.
    fn draw(env: &mut ModuleEnv, count: usize) -> Vec<u64> {
        let mut ctx = Ctx::new(Nanos::ZERO, env);
        (0..count).map(|_| ctx.random_u64()).collect()
    }

    #[test]
    fn equal_seeds_give_equal_streams_and_other_seeds_other_streams() {
        let first = draw(&mut ModuleEnv::new(42), 16);
        assert_eq!(first, draw(&mut ModuleEnv::new(42), 16));
        assert_ne!(first, draw(&mut ModuleEnv::new(43), 16));
        assert_ne!(first, draw(&mut ModuleEnv::new(0), 16));

        // Not a constant, and not a counter.
        let mut distinct = first.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), 16);
    }

    #[test]
    fn a_stream_goes_on_where_the_last_context_left_it() {
        let whole = draw(&mut ModuleEnv::new(7), 6);

        // The engine makes a context for every call. The stream belongs to
        // the module, so it does not start again with each one.
        let mut env = ModuleEnv::new(7);
        let mut in_parts = draw(&mut env, 2);
        in_parts.extend(draw(&mut env, 1));
        in_parts.extend(draw(&mut env, 3));
        assert_eq!(in_parts, whole);
    }

    /// The first `count` numbers of the engine's stream for one module
    /// instance.
    fn module_stream(run: u64, rule: u64, offset: u64, place: usize, count: usize) -> Vec<u64> {
        let mut stream = Stream::for_module(run, RuleId(rule), offset, place);
        let stats = ModuleStats::default();
        let mut ctx = Ctx::from_parts(Nanos::ZERO, Nanos::ZERO, &mut stream, &stats);
        (0..count).map(|_| ctx.random_u64()).collect()
    }

    #[test]
    fn a_module_stream_is_chacha8_keyed_by_seed_rule_offset_and_place() {
        // The key layout, spelled out: four little-endian words, and the
        // place in the chain as the stream number.
        let mut key = [0_u8; 32];
        key[..8].copy_from_slice(&7_u64.to_le_bytes());
        key[8..16].copy_from_slice(&11_u64.to_le_bytes());
        key[16..24].copy_from_slice(&13_u64.to_le_bytes());
        key[24..].copy_from_slice(b"badwire\x01");
        let mut reference = ChaCha8Rng::from_seed(key);
        reference.set_stream(2);
        let expected: Vec<u64> = (0..40).map(|_| reference.next_u64()).collect();
        assert_eq!(module_stream(7, 11, 13, 2, 40), expected);
    }

    #[test]
    fn the_derivation_of_a_module_stream_is_pinned() {
        // Golden traces and every recorded run depend on these numbers. A
        // change here is a change of every seed's meaning.
        assert_eq!(module_stream(0, 0, 0, 0, 2), PINNED_ZERO);
        assert_eq!(module_stream(42, 7, 3, 1, 2), PINNED_OTHER);
    }

    const PINNED_ZERO: [u64; 2] = [6_215_525_546_581_261_756, 18_039_084_482_759_894_709];
    const PINNED_OTHER: [u64; 2] = [11_140_540_324_120_355_838, 6_624_532_157_163_293_492];

    #[test]
    fn every_input_of_the_derivation_changes_the_stream() {
        let base = module_stream(1, 2, 3, 4, 8);
        assert_eq!(base, module_stream(1, 2, 3, 4, 8), "the same inputs, the same stream");
        for other in [
            module_stream(9, 2, 3, 4, 8),
            module_stream(1, 9, 3, 4, 8),
            module_stream(1, 2, 9, 4, 8),
            module_stream(1, 2, 3, 9, 8),
            // The words are not interchangeable: swapping the identity and
            // the seed offset gives another stream.
            module_stream(1, 3, 2, 4, 8),
        ] {
            assert_ne!(base, other);
        }
        // The engine's streams are not those a module test makes.
        assert_ne!(module_stream(5, 0, 0, 0, 8), draw(&mut ModuleEnv::new(5), 8));
    }

    #[test]
    fn a_module_draws_only_from_the_stream_it_is_lent() {
        /// Drops a packet when the next number of its stream is odd.
        struct Coin;
        impl Module for Coin {
            fn on_packet(&mut self, _pkt: &mut Packet, ctx: &mut Ctx<'_>) -> Verdict {
                if ctx.random_u64() & 1 == 1 { Verdict::Drop } else { Verdict::Pass }
            }
            fn set_param(&mut self, _path: &str, _value: &Value) -> Result<(), ParamError> {
                Err(ParamError::UnknownPath)
            }
            fn stats(&self) -> ModuleStats {
                ModuleStats::default()
            }
        }

        /// The decisions of a `Coin` for `count` packets in these
        /// surroundings.
        fn decisions(env: &mut ModuleEnv, count: usize) -> Vec<bool> {
            let mut module: Box<dyn Module> = Box::new(Coin);
            let mut packet = Packet::from_bytes(&[1], PacketMeta::default());
            (0..count)
                .map(|_| {
                    let mut ctx = Ctx::new(Nanos::ZERO, env);
                    matches!(module.on_packet(&mut packet, &mut ctx), Verdict::Drop)
                })
                .collect()
        }

        // Two module instances, each with the stream the engine keeps for
        // it. What one draws does not move the other's stream.
        let alone = decisions(&mut ModuleEnv::new(1), 64);
        let (mut one, mut other) = (ModuleEnv::new(1), ModuleEnv::new(2));
        let mut interleaved = Vec::new();
        for _ in 0..64 {
            interleaved.extend(decisions(&mut one, 1));
            let _ = decisions(&mut other, 3);
        }
        assert_eq!(interleaved, alone);
        assert!(alone.contains(&true) && alone.contains(&false));
    }

    #[test]
    fn a_context_outside_an_engine_arrives_at_its_own_time_unless_told() {
        let mut env = ModuleEnv::new(1);
        let at = Nanos::new(70);
        assert_eq!(Ctx::new(at, &mut env).arrived(), at);
        assert_eq!(Ctx::new(at, &mut env).arrived_at(Nanos::new(40)).arrived(), Nanos::new(40));
        // A packet cannot have arrived after the call that hands it over.
        assert_eq!(Ctx::new(at, &mut env).arrived_at(Nanos::new(90)).arrived(), at);
        assert_eq!(Ctx::new(at, &mut env).arrived_at(Nanos::new(40)).now(), at);
    }

    #[test]
    fn a_context_shows_the_counters_it_was_lent() {
        let mut env = ModuleEnv::new(0);
        assert_eq!(*Ctx::new(Nanos::ZERO, &mut env).stats(), ModuleStats::default());

        // The engine counts; the module reads the counts through `ctx`.
        env.stats.up.matched = Count { packets: 3, bytes: 180 };
        env.stats.held_packets = 2;
        let ctx = Ctx::new(Nanos::ZERO, &mut env);
        assert_eq!(ctx.stats().up.matched, Count { packets: 3, bytes: 180 });
        assert_eq!(ctx.stats().held_packets, 2);
        assert_eq!(ctx.stats().down, Counters::default());
    }

    #[test]
    fn debug_output_shows_nothing_of_a_stream() {
        let mut env = ModuleEnv::new(0x1234_5678_9ABC_DEF0);
        let mut text = format!("{env:?}");
        text.push_str(&format!("{:?}", Ctx::new(Nanos::ZERO, &mut env)));
        assert!(text.contains("ModuleEnv"), "{text}");
        assert!(!text.contains("1311768467463790320") && !text.contains("stream"), "{text}");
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

        let mut env = ModuleEnv::new(0);
        let mut packet = Packet::from_bytes(&[0x0F], PacketMeta::default());
        let verdict = Tamper.on_packet(&mut packet, &mut Ctx::new(Nanos::ZERO, &mut env));
        assert_eq!(packet.bytes(), [0xF0]);
        assert!(packet.is_modified(), "the engine learns of the change from the mark");
        assert!(!packet.is_forged());
        let Verdict::Emit(emitted) = verdict else { panic!("not Emit") };
        assert!(emitted[0].is_forged());
    }
}
