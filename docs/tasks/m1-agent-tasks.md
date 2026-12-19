# M1 agent tasks: the engine, without the driver

M1 (spec section 13) is the core data path. This file breaks down only the part of it that needs
no driver: the engine in `badwire-core` with `delay`, random `loss` and `blackhole`, tested on the
virtual clock and against `SimBackend`. It was started on 19 December 2026, on the owner's
approval, while T-DRV-2 waits for a machine in enforcement mode.

The rest of M1 is not broken down here and no task below may start it: the WinDivert backend, the
capture and send loops, the clock trait and the high-resolution timer, `CaptureScope` and
`set_capture`, `badwire apply --standalone` with the watchdog and the protected ports, the minimal
API, and the VM tests of M1's exit gate (T-PASS-1, T-DELAY-1, T-LOSS-1, T-SAFE-4, T-SEND-1).

## What this part cannot finish

- **M1's exit gate.** Every test in it runs on the VM through the driver. Nothing here closes M1.
- **A module's definition of done (section 4).** Of its five items these tasks meet three: the
  deterministic unit tests, the statistical test and the golden trace. The VM test needs the
  driver path, and the schema, CLI flag, Lua binding and reference page arrive in M3 and M6. So
  no module is done when these tasks end, and no report may say that one is.
- **The go or fallback decision.** It is still open (step H-4). If the capture backend changes,
  `PacketBackend` may change with it; the engine does not depend on that trait, and these tasks
  must keep it so.

## Models and effort

As in `m0-agent-tasks.md`: Fable 5.2 for the interface change, Opus 5.5 with effort high for the
engine and the modules, where being right depends on cases that are easy to overlook.

## Task overview

The tasks run in order, on one branch, each in commits of its own.

| ID | Task | Needs | Model | Effort |
| --- | --- | --- | --- | --- |
| M1-01 | Engine interface freeze | M0-06 | Fable 5.2 | high |
| M1-02 | Engine core: rules, chains, scheduler, streams, statistics | M1-01 | Opus 5.5 | high |
| M1-03 | `delay`, random `loss` and `blackhole`, with golden traces | M1-02 | Opus 5.5 | high |

## Human review

Each of these is on the list of `AGENTS.md` and is never merged by an agent:

- M1-01 as a whole: it changes the Engine API, the `Module` trait's `Ctx`, and adds the first rule
  type and rule commands.
- In M1-02: the held-packet cap, `overload_bypass`, and what `Pause`, `ReleaseHeld`, `StopAll` and
  a rule's removal do with held packets. These are the fail-open rules of section 10 as far as the
  engine carries them.

## M1-01 Engine interface freeze

**Fable 5.2, effort high.** Spec section 13 starts each milestone with a short change that fixes
its interfaces. What is public after this task is what M2 to M6 build on.

```text
Task M1-01: engine interface freeze.
Read first: AGENTS.md; docs/spec/badwire-spec.md sections 2 (Packet path, Engine contract), 4
(Behaviour common to all modules, Timing, Loss), 5 (Target scopes, Rule model), 8 (Metrics), 10
(Fail-open behaviour, Blast-radius limits) and 13 (Interfaces to freeze first);
docs/findings/interface-questions.md, every decision that names M1; and every
TODO(interface-questions Qn) in crates/badwire-core.

Files you may touch: crates/badwire-core/**, the spec, docs/findings/interface-questions.md,
Cargo.lock. Fix a caller in another crate only where your change stops it compiling.

Add to badwire-core, as compiling Rust with full doc comments, what M1 needs and the decisions
already fixed. No behaviour beyond what the tests of this task need: the engine still passes
every packet through.
1. The minimal rule type of decision Q15: a rule's identity, name, priority, enabled flag, seed
   offset, a minimal predicate and an ordered chain of module settings. The predicate is the
   smallest one that M1's tests and VM tests need (direction, IP version, protocol, local and
   remote address ranges and port ranges) and that M3's schema can grow from without breaking.
   The filter language, `when`, `scope`, `ttl`, `continue`, tags, groups and process selectors
   are not in it; say in the doc comments where each arrives.
2. The module settings for `delay` (constant `time` only), `loss` (random: `rate`,
   `correlation`) and `blackhole`, as a typed enum that validates its values. Section 4 names
   more parameters for `delay`; they arrive in M2.
3. Commands for `rule.add` and `rule.remove`, their errors in EngineError, and which commands
   advance the generation.
4. What decision Q14 gives `Ctx` in M1: this module's PRNG stream and its counters. Per-scope
   state has one scope in M1, the rule. Decide how a module reads random numbers so that no
   module can reach another's stream.
5. `Stats` and `ModuleStats` with the first counters (decision Q27), named as section 8 names
   them, filled without allocating.
6. The remaining M1 parts of decisions Q5 (the pass-only mark), Q6 (the parsed layout a packet
   stores, `unparsed_passed`) and Q28 (the sequence number, Outbox entries with accessors).
7. Remove each TODO(interface-questions Qn) you resolve. Leave the ones for later milestones.

Rules:
- Tests first: for each addition, a test that fails to compile or fails before it exists.
- Prefer the smallest public surface. Everything public here is frozen; say in the report what
  you made public and why.
- `Module::on_packet`, `on_timer`, `set_param`, `stats` and the variants of `Verdict` keep the
  signatures section 13 prints. If you think one must change, stop and report; do not change it.
- badwire-core stays no_std with alloc, with no OS call and no unsafe code.
- Where the spec is silent or contradicts a decision, do not decide silently: add the question
  to docs/findings/interface-questions.md with your proposed answer, and take the smallest form.
- A change in behaviour or in a printed signature edits the spec in the same commit.

Done when: the commit gate is green; every public addition has a doc comment and a test; the
report lists every public item added, every spec edit and every open question; and the user has
reviewed the interfaces.
```

## M1-02 Engine core

**Opus 5.5, effort high.** The scheduler, the release rules and the determinism rule each have
cases that only a property test finds.

```text
Task M1-02: engine core.
Read first: AGENTS.md; docs/spec/badwire-spec.md sections 2 (Packet path, Engine contract), 5
(Rule model), 8 (Metrics), 10 (Fail-open behaviour), 11 (Data-path rules) and 12 (Tier 1);
docs/findings/interface-questions.md, the decisions Q4, Q9, Q10, Q12, Q13, Q14, Q15, Q27, Q29
and Q31, and all of Q32 to Q43 with the lists that follow them; and the report of task M1-01.

Files you may touch: crates/badwire-core/**, the spec, docs/findings/, Cargo.lock.

Implement behind the interfaces of M1-01, with no change to any public signature:
1. The rule table: rules checked in descending priority, the first match claims the packet, a
   packet no rule claims passes at once and unmodified, a disabled rule claims nothing.
2. Chain execution: modules run in the order written; a packet held by one module continues at
   the next module when it is released; a control change takes effect between packets, never
   between two modules of one call; no packet runs on two versions of a chain.
3. The scheduler: held packets ordered by deadline, with ties in arrival order; one pending
   deadline for each module instance; next_deadline; nothing leaves before its deadline; time
   never runs backwards.
4. The streams: one ChaCha8 stream for each module instance, derived from the run seed, the
   rule's identity, its seed offset and the module's place in the chain (decision Q36), so that
   adding or removing another rule changes no decision of this one. The same seed and packet
   order give the same output. Remove the stand-in generator of M1-01.
5. Held packets under control changes: `Pause`, `Resume`, `ReleaseHeld`, `StopAll` with and
   without `discard`, `rule.remove`, and a batch, as section 2 states them. Every buffer comes
   back through Outbox.
6. The held-packet cap and `overload_bypass` (decisions Q29, Q37 and Q38), with their counters.
   The pass-only check stays ahead of pause, overload and rule matching (decision Q40).
7. The statistics of M1-01, counted by the engine (decision Q37), exact, and `snapshot` without
   allocating once its buffers have their size.
8. The private factory from a chain entry to a module, and the test-only hook, of decision Q43.
   Until M1-03 each of the three entries gets a private module that passes every packet.

Tests, written before the code they test:
- Unit tests on the virtual clock for each numbered item, using a test-only module, inside
  crates/badwire-core/src (decision Q43).
- Property tests (proptest): packets are conserved, also across rule removal, pause and
  `StopAll`; nothing is released before its deadline; equal seeds give equal output; a rule's
  decisions do not change when an unrelated rule is added or removed; `now` going backwards
  never panics and never releases early.
- No test may depend on the iteration order of a hash map.

Rules:
- No allocation per packet on the hot path once the engine has reached its working size, and no
  lock. Say in the report how you checked the first.
- Add only no_std dependencies, and only what the task needs (a ChaCha8 generator, a hasher).
  cargo deny must pass; if a license fails, report it and do not edit deny.toml.
- Malformed or hostile input (a packet that does not parse, a priority or time at its limit, a
  rule added twice, an unknown rule removed) returns an error or passes the packet; it never
  panics. No unwrap outside tests.
- The three modules are task M1-03. Do not add them here.
- No rule runs on live traffic: the engine has no exemption list yet (decision Q41). Tests run
  on the virtual clock only.
- If an interface of M1-01 cannot carry what a numbered item needs, stop and report the gap
  instead of changing the interface.

Done when: the commit gate is green; every numbered item has a test; the property tests run in
the gate; the report lists what needs human review (items 5 and 6) and anything in the spec that
was unclear.
```

## M1-03 `delay`, random `loss` and `blackhole`

**Opus 5.5, effort high.** Three small modules, but each later accuracy claim rests on their
statistics.

```text
Task M1-03: the delay, loss and blackhole modules, with golden traces.
Read first: AGENTS.md; docs/findings/interface-questions.md, Q32 to Q52, with "Smaller choices
of task M1-02" and "Not verified in task M1-02";
docs/spec/badwire-spec.md sections 4 (Behaviour common to all modules,
Timing, Loss, Definition of done for a module), 11 (Targets) and 12 (Tier 1, the rows
T-PASS-1, T-DELAY-1 and T-LOSS-1 of the catalog); the tc-netem manual page for `loss` and its
`correlation`; and the reports of tasks M1-01 and M1-02.

Files you may touch: crates/badwire-core/**, crates/badwire-divert/tests/** and its test data,
crates/badwire-divert/src/sim/** for a pcap writer if the golden traces need one, the spec,
docs/findings/, Cargo.lock.

Implement in badwire-core, each as a Module behind the settings of M1-01:
1. `delay` with a constant `time`: the verdict is `HoldUntil(ctx.arrived() + time)` (Q52). The
   delay then runs from the capture timestamp, a packet captured late is not delayed twice, and
   two delays in one chain add up however late the host polls. Never count a hold from
   `ctx.now()`.
2. `loss`, random: each packet is dropped with probability `rate`; `correlation` has the meaning
   it has in netem. State the formula in the doc comment and in the spec if it is not there.
3. `blackhole`: every packet is dropped.
All three: a live parameter change through `set_param`, and no allocation per packet. The
engine counts (decision Q37), so `stats` returns the default; replace the pass-through modules
and the test that names them (decision Q43). Remove the two
`cfg_attr(not(test), expect(dead_code))` attributes, on the accessors of `LossSettings` and on
`Packet::recycle`, once the code uses what they cover; leave one in place if it still covers
nothing. Draw random numbers only through `ctx.random_u64`.

What the engine does with a verdict, which the modules rely on (Q44, Q46, Q52):
- A hold until a time that is not after the time it is compared with holds nothing. At ingest
  that time is `now`; for a packet that resumes from a hold it is the deadline it resumed at, so
  in a late poll a hold that is not after `now` can still hold the packet.
- `Queued` passes the packet on.
- No rule may run on live traffic until the exemption list of Q41 exists.

Tests, written first:
- Deterministic unit tests on the virtual clock for each module, including rates of 0 and 1, a
  zero delay, a delay at the limit of Nanos, and a parameter change while packets are held.
- A statistical test for each of `loss` and `delay`, over at least 100,000 packets with a fixed
  seed: the loss rate within 4 standard errors at 1%, 5% and 30%; the correlation of successive
  loss decisions; every delayed packet released at its deadline and never before.
- Chain tests: `delay` then `loss` runs `loss` after the hold; `delay` then `delay` releases at
  the capture time plus both times, with a poll on time, with one poll late for both, and with
  an ingest that comes after the first delay has ended.
- Golden traces in crates/badwire-divert/tests: a pcap in, a rule and a seed, and the pcap that
  comes out through SimBackend, compared with a committed snapshot; one for each module and one
  for an empty chain (the tier 1 form of T-PASS-1). Section 12 defines a golden trace as "pcap
  and event log out": the snapshot also holds the events the engine put in the outbox. The
  engine of M1 emits none; keep the snapshot's form and say so in the report, and add no event.
  The input captures are synthetic, built by the test code or committed as small files; no
  capture of real traffic is committed.

Rules:
- A test pump that moves packets from SimBackend to the engine and back belongs to the tests. It
  is not the host loop: no watchdog, no protected ports, no threads.
- Tolerances are computed from the sample size, never tuned until the test passes.
- Section 13 lists "seeded streams; golden traces" under M2. This task brings the traces of
  three modules forward; say so in the report, and change no milestone row.
- Do not claim a module done: the VM test, the schema, the CLI flag, the Lua binding and the
  reference page are not part of this task. List them as open for each module.

Done when: the commit gate is green; each module has its unit tests, its statistical test and
its golden trace; and the report says, for each module, which items of section 4's definition of
done are met and which are open.
```
