# Interface questions from the M0-06 drafts

Task M0-06 drafted the engine and backend interfaces as compiling Rust. This file lists every place where the specification is silent or contradicts itself, so that you can decide each one before M1 freezes the contracts.

## How to read this file

- **"The draft"** is the code on branch `m0-06-interfaces`: `crates/badwire-core/src/` and `crates/badwire-divert/src/`.
- **§N** is section N of `docs/spec/badwire-spec.md`.
- A `TODO(interface-questions Qn)` in the code marks a part of decision `Qn` that a later milestone builds. Search for `Qn` to find where a question touches the code.
- The decisions are applied: the spec and the draft carry the decided signatures. Before the decisions, the draft kept every signature the spec printed (`Engine`, `Module`, `Verdict`) exactly, even where this file proposed a change, and implemented the proposed answer only where the spec named a type without defining it.
- Each question ends with a **Decision**. The "Proposed answer" and "The draft" paragraphs are kept as written before the decisions, so they describe the draft as it was then.
- The task asked for "a pass-through engine stub". The draft has no separate stub: `badwire_core::Engine` itself behaves as an engine with no rules, which §5 defines ("A packet no rule claims is reinjected at once, unmodified").
- `docs/findings/capture-backend-options.md`, cited in Q8 and Q19, is not on main yet. It is on branch `m0-02-capture-backend-options`.

The drafted types and traits are interface changes under `AGENTS.md` ("Needs human review"): the Engine API, `Module` and `Verdict`, `PacketBackend` and `ProcessSource`.

## Decisions

Every question below now ends with a decision, taken on 13 December 2026. The maintainer asked Claude to decide them for efficiency, performance and robustness; they take effect when the maintainer approves this pull request. Where a decision changes the spec, the spec is edited in the same commit. Where it changes a drafted signature, the draft is changed; where it needs a type that does not exist yet, the shape is recorded here and M1's interface-freeze change builds it.

Three principles decided the cases where the proposal was changed:

- **Fail-open must not depend on module code.** The engine owns every held packet, so it can always release or drop them (Q10, Q31).
- **Every loop on a fail-open path ends.** A shortage of buffers cannot block traffic, a refused packet cannot block a batch, and the watchdog's call is defined by its effect (Q5, Q20, Q22).
- **The compiler checks what it can.** One receiver and one sender by ownership, complete `match`es on events and commands, and `no_std` for the engine (Q9, Q20, Q30).

No decision removes a fail-open behaviour of §10. Six strengthen or complete it: Q5, Q19, Q20, Q22, Q29 and Q31. One allowance goes the other way: under Q19 a fallback backend with a weaker filter may divert more traffic than the rule predicates ask for, though never exempted traffic.

A review of the applied decisions found gaps in three of them, and they were closed the same day:

- **Q5:** the argument that the one large spare always comes back was wrong, because a held packet keeps it. The last-spare rule replaces it.
- **Q20:** nothing covered an `abort` that does not return, or a backend that fails while the engine thread is healthy. The watchdog now bounds `abort`, and a failed receive, send or data-path thread ends diversion.
- **Q29:** a release before sleep did not stop packets from being held again. The host now pauses the engine before sleep.

| # | Decision | Against the proposal |
| --- | --- | --- |
| Q1 | Drop the `meta` parameter of `ingest` | As proposed |
| Q2 | `Nanos` is a checked newtype; one type for instants and durations | As proposed |
| Q3 | `now` is the time of the call; time never runs backwards inside the engine | As proposed, plus a rule |
| Q4 | The host owns the spare buffers; `Outbox` returns spent ones | As proposed |
| Q5 | Two buffer sizes; a shortage of buffers passes traffic and never blocks it | As proposed, strengthened (§10) |
| Q6 | The parsed layout is stored in `Packet`; unparseable packets pass | As proposed |
| Q7 | A "modified" mark on `Packet`; no `Mutate` verdict | As proposed |
| Q8 | Seven neutral metadata fields and an opaque token; `Impostor` must survive a send | As proposed, plus a requirement |
| Q9 | `no_std`; hash maps use a key from `EngineConfig` | As proposed, plus a rule |
| Q10 | The engine owns every queue; `Packet::take` is removed | Changed |
| Q11 | `Verdict::Replace` | As proposed |
| Q12 | `Ctx::wake_at`, one deadline per module and scope | As proposed, refined |
| Q13 | Released packets continue at the next module; a structural change releases held packets | As proposed, refined |
| Q14 | `Value`, `ParamError`, `ModuleStats` and `Ctx` owned by `badwire-core` | As proposed |
| Q15 | Typed commands, `Batch`, `ReleaseHeld`; pause passes everything and releases | As proposed |
| Q16 | Five events; the engine keeps the endpoint table; unreadable fields never impair | As proposed |
| Q17 | `Outbox` carries requests to the host | As proposed |
| Q18 | Typed engine events with engine time | As proposed |
| Q19 | `set_capture` with a neutral scope; exemptions must hold in the kernel | As proposed, strengthened (§10) |
| Q20 | Backend split into receiving, sending and control parts; `shutdown` and `abort` | Changed (§10) |
| Q21 | The caller supplies buffers; one copy each way | As proposed |
| Q22 | A refused packet never blocks the rest; `send` reports how many | Contract fixed (§10) |
| Q23 | `ProcessSource` as drafted; frozen in M5, not M1 | As proposed, freeze moved |
| Q24 | A clock trait in M1; one ring per producer; process events first on ties | As proposed |
| Q25 | Classic raw-IP pcap now; more in M2 | As proposed |
| Q26 | `badwire-divert` depends on `badwire-core` | As proposed |
| Q27 | `Engine::snapshot` fills a caller-owned value | As proposed, refined |
| Q28 | `pre` stays as captured; M1 freezes a sequence number and entry accessors | Changed |
| Q29 | The engine detects overload from its lag; `Pause` before suspend | As proposed (§10) |
| Q30 | `#[non_exhaustive]` only on error enums and `Value` | Changed |
| Q31 | The engine owns every queue, so no `release_all` | Changed (§10) |

**Checked against the WinDivert 2.2 documentation on 13 December 2026** (https://reqrypt.org/windivert-doc.html): the batch layout, the timestamp clock, the `Impostor` flag, the checksum rule on send, and that a handle without `SNIFF` drops what it diverts. **Not stated there, so M1 must test it in the VM:** whether `WinDivertShutdown` or `WinDivertClose` ends diversion, and what one invalid packet does to a `WinDivertSendEx` batch. The largest packet size (65,575 bytes) and the batch limit (255 packets) come from `windivert.h` on the master branch; M1 confirms both against the pinned release.

## What needs a decision first

Fourteen questions came first. Each changes or adds to a signature the spec prints or to a trait M1 freezes, which is expensive to change later, or touches the fail-open rules of §10, which `AGENTS.md` puts under human review. The last column marks the five §10 questions. The table shows the proposals as they stood before the decisions; the table under "Decisions" says what was decided, and for Q20, Q28 and Q31 that differs from the proposal.

| Question | Proposal | Changes | §10 |
| --- | --- | --- | --- |
| Q1 | Drop the `meta` parameter of `ingest` | §2 code block | |
| Q4 | `Outbox` returns dropped packets to the host | `Outbox` (§2) | |
| Q5 | Two buffer sizes; the host always holds one spare of the largest size | Contract of `PacketBackend::recv` | Yes: a packet that fits no spare stops all diverted traffic |
| Q11 | Add `Verdict::Replace` for "drop and reply" | §13 code block | |
| Q12 | A module asks for its timer through `Ctx::wake_at` | `Ctx` (§13) | |
| Q13 | A packet a module releases continues at the next module | Meaning of `on_timer`'s `out` (§13) | |
| Q17 | `Outbox` carries requests to the host, for the owner lookup | `Outbox` (§2), §5 step 6 | |
| Q19 | `PacketBackend::set_capture` takes a backend-neutral scope | `PacketBackend` | |
| Q20 | One shared backend object; `shutdown` is what the watchdog calls | `PacketBackend` | Yes: unverified whether `shutdown` ends diversion or only delivery |
| Q22 | `send` skips a packet the driver refuses and says which | Return type of `PacketBackend::send` | Yes: today the host cannot tell which packet failed, so one refusal can hold back the rest |
| Q27 | `Engine` gains a method that returns a statistics snapshot | Engine API (§2) | |
| Q28 | `Outbox` carries a note on each packet for the capture taps | `Outbox` (§2), with Q4 | |
| Q29 | The engine detects overload itself; a command releases held packets and keeps the rules | `EngineConfig`, `Command` (§2) | Yes: the trigger of `overload_bypass`, and release before suspend |
| Q31 | `Module` gains a method that makes it hand back the packets it holds | §13 code block | Yes: without it stop, rule removal, lease expiry and suspend lose the packets a module holds |

## All questions

The last column describes the draft as it was before the decisions. The "Decisions" section and each question's **Decision** say what holds now.

| # | Question | Proposed answer | Draft follows the proposal |
| --- | --- | --- | --- |
| Q1 | `ingest` takes `meta` beside a packet that must carry it | Keep the metadata in `Packet`; drop the parameter | No: the spec's three parameters are kept |
| Q2 | Is `Nanos` a bare `u64`? One type for instants and durations? | A newtype with checked arithmetic; one type | Yes |
| Q3 | Which time is `now`, and which is the capture time? | `now` is the time of the call; the capture time travels in the metadata | Yes |
| Q4 | Who owns the buffer pool, and how do buffers return? | The host owns spare packets; the engine returns dropped ones through `Outbox` | Partly: no return path yet |
| Q5 | One buffer size cannot fit the 256 MiB cap | Two size classes | No: capacity is per packet, nothing fixed |
| Q6 | Where does "parsed once" keep its result? | A small layout value in `Packet`, from `badwire-packet` | No: not drafted |
| Q7 | How does the engine know a packet was modified? | A mark on `Packet`; no `Mutate` verdict | No: not drafted |
| Q8 | Which fields does `PacketMeta` hold? | Eight fields: seven backend-neutral ones and an opaque backend token | Yes |
| Q9 | Should `badwire-core` be `no_std`? | Yes | Yes |
| Q10 | How does a module keep a packet it only borrows? | `Packet::take` | Yes |
| Q11 | No verdict drops a packet and sends a reply | Add `Verdict::Replace` | No: `Verdict` is the spec's |
| Q12 | How does a module ask for a deadline? | `Ctx::wake_at` | Yes |
| Q13 | Do released packets go to the next module or to the wire? | To the next module; forged replies to the wire | No: nothing decides it yet |
| Q14 | `Ctx`, `Value`, `ParamError`, `ModuleStats` are named, not defined | Small types owned by `badwire-core` | Yes, as placeholders |
| Q15 | What are `Command`, `Reply`, `EngineError`, `EngineConfig`? What does pause do? | Typed enums; a batch command for transactions; pause passes everything | Partly: three commands only |
| Q16 | `notify` has no bind or listen event; who keeps the endpoint table? | Five events; the engine keeps the table | Partly: the events only, no table |
| Q17 | The engine "queries the owner-PID table", but does no I/O | A request in `Outbox`, answered through `notify` | No: not drafted |
| Q18 | Which events does the engine emit? | Typed events with engine time; the host adds the rest | Partly: one event |
| Q19 | How is a backend told what to capture? | `set_capture` with a backend-neutral scope | No: not drafted |
| Q20 | One shared backend object, or two halves? May `recv` block? | One object, `&self` methods, blocking `recv` | Yes |
| Q21 | Who supplies the buffers `recv` fills? | The caller; one copy per packet | Yes |
| Q22 | One error type or one per backend? What does a failed send leave? | One neutral enum; send skips a refused packet | Partly |
| Q23 | What does `ProcessSource` deliver, and what does it leave out? | Raw events and three queries; the tracker sits above it | Yes |
| Q24 | Through what does host code read time and wait? | A `Clock` trait in M1; process events before packets at one instant | Partly: only `VirtualClock` |
| Q25 | Which capture files does `SimBackend` read? | Classic pcap of raw IP now; Ethernet and pcapng in M2 | Yes |
| Q26 | May `badwire-divert` depend on `badwire-core`? | Yes | Yes |
| Q27 | How do statistics leave the engine? | A snapshot method on `Engine` | No: not drafted |
| Q28 | What do the capture taps need from the engine? | Dropped packets and a per-packet note, through `Outbox` | No: not drafted |
| Q29 | How does the engine learn it is behind, or that the system suspends? | Lag from the capture time; a command that releases without removing rules | No: not drafted |
| Q30 | Which drafted types may grow without breaking their users? | The enums and structs that will gain variants or fields | Yes |
| Q31 | Nothing makes a module give up the packets it holds | A `release_all` method on `Module`; one rule for every way a rule ends | No: the trait is the spec's |

---

## Engine contract and packets

### Q1. `ingest` takes `meta` beside a packet that must carry it

**Spec text.** §2: `pub fn ingest(&mut self, pkt: Packet, meta: PacketMeta, now: Nanos);`. §13: `fn on_packet(&mut self, pkt: &mut Packet, ctx: &mut Ctx<'_>) -> Verdict;` and `Emit(SmallVec<[Packet; 2]>)`. §3: "The captured address is kept with the packet and reused on send", and "Forged packets (RST, ICMP, DNS replies) copy interface indexes from the packet that triggered them".

**The problem.** A module sees only a `Packet`, and the packets it emits are only `Packet`s. A forged reset to the local side of an outbound packet must be injected inbound, so its direction has to travel inside the `Packet`. Once `Packet` carries its metadata, the `meta` parameter of `ingest` repeats it.

**The draft.** `Packet` holds a `PacketMeta`. `ingest` keeps the spec's three parameters and stores `meta` into the packet, replacing what it carried. The host passes `*pkt.meta()`.

**Proposed answer.** Change §2 to `ingest(&mut self, pkt: Packet, now: Nanos)`.

**Alternatives.**
- Keep three parameters. The cost is two sources for one fact, and a host that passes the wrong one gets no error.
- Keep metadata out of `Packet`. Then `Outbox` yields pairs, `Ctx` exposes the current packet's metadata, and `Emit` carries pairs. That changes `Verdict`, which is the more widely used type.

**Consequences.** Every host loop and every engine test calls `ingest`, so the change is mechanical now and expensive after M1. The task prompt already describes `Packet` as "pooled buffer plus metadata".

**Decision: as proposed.** `ingest(&mut self, pkt: Packet, now: Nanos)`. The packet carries its metadata, so there is one source for each fact. §2 and the draft change.

### Q2. Is `Nanos` a bare `u64`? One type for instants and durations?

**Spec text.** §2: "Time is a `u64` nanosecond count supplied by the caller." §13: `HoldUntil(Nanos)`.

**The draft.** `Nanos` is a newtype over `u64` with a private field. It has unit constructors and checked and saturating addition and subtraction, and no `+` or `-` operators. One type serves for a point in time and for a length of time.

**Proposed answer.** Keep both choices.

**Alternatives.**
- `type Nanos = u64`. It matches the sentence literally. A time, a byte count and a packet count then add without complaint, and `now + delay` wraps silently in release builds.
- Two types, an instant and a duration. This catches "instant plus instant". It costs a second type in every signature, and the spec uses one name.

**Consequences.** Modules in M1 and M2 compute deadlines with these methods. A hostile or mistaken parameter saturates at about 584 years and cannot wrap a deadline into the past. The zero of the clock stays the host's choice.

**Decision: as proposed.** `Nanos` stays a newtype with checked and saturating arithmetic and no operators, and one type serves for instants and durations.

### Q3. Which time is `now`, and which is the capture time?

**Spec text.** §2: `ingest`, `notify`, `poll` and `apply` take `now: Nanos`. §3: "The capture timestamp in `WINDIVERT_ADDRESS` is the packet's arrival time for the engine. Delay is measured from capture, not from when user mode ran." §5 step 6: the engine "orders it against tracker events by capture timestamp".

**The problem.** The spec does not say whether `now` in `ingest` is the capture time or the time of the call, whether `now` may go backwards, or what happens when a capture time is later than `now`.

**The draft.** `PacketMeta::captured_at` and the `at` field of every `SideEvent` say when the thing happened. `now` is documented as the time of the call, never less than in an earlier call. The pass-through engine uses only `now`.

**Proposed answer.**
- `now` is the host's current time and never decreases across calls to one engine.
- `captured_at` and `at` are stamped by the driver, converted to the engine clock by the backend, and are at most `now`.
- A delay runs from `captured_at`. If the deadline has already passed at `ingest`, the packet is due at once.
- A capture time later than `now` is treated as `now`.

**Alternatives.** Pass the capture time as `now`. The engine then never learns the current time at `ingest`, and `now` jumps back and forth as capture batches and timers interleave.

**Consequences.** Each backend must convert its timestamps to the engine clock. WinDivert's are `QueryPerformanceCounter` values, the same clock the host reads. A backend with no driver timestamp stamps packets in user mode, which redefines `user_mode_latency` (§8) for that backend.

**Decision: as proposed, with one addition.**
- `now` is the time of the call. `captured_at` and `at` are at most `now`; a later value is treated as `now`. A delay runs from `captured_at`.
- If a host passes a `now` smaller than an earlier one, the engine uses the largest value it has seen. It never panics on time going backwards.
- Verified in the WinDivert 2.2 documentation (section 5.3): the timestamp "uses the same clock as QueryPerformanceCounter()" and is set when the packet is first captured.

### Q4. Who owns the buffer pool, and how do buffers return?

**Spec text.** §2: "`Packet` owns its bytes in a pooled buffer; modules mutate in place and never allocate per packet on the hot path." §11: "Packet buffers come from a pool. The steady state allocates nothing per packet", and "No locks on the data path."

**The problem.** The capture thread takes buffers and the engine thread finishes with them. The spec does not say:
- who owns the pool;
- how a buffer crosses back between threads without a lock;
- where the buffer of a dropped packet goes, since `Outbox` holds only "packets to send and events to log";
- where a module gets a buffer for a duplicate or a forged reply.

**The draft.** A `Packet` owns one buffer of fixed capacity, and pooling is reuse of `Packet` values. There is no pool type and no `Drop` behaviour. The host recycles packets after sending them; the end-to-end test asserts that a run allocates no buffer after start-up. A packet dropped inside the engine would be freed, not recycled. Nothing drops yet.

**Proposed answer.**
1. `badwire-core` has no shared pool object. The pool is the set of spare `Packet`s the host keeps.
2. `Outbox` gains a third list: packets the engine dropped or used up, handed back for reuse.
3. The engine holds a small reserve of spares for `Emit`, sized in `EngineConfig` and refilled from its own dropped packets. `Ctx` lends one to a module. With the reserve empty, the module cannot emit, and a counter says so.
4. The host moves spent buffers from the engine thread back to the capture thread over a second bounded single-producer ring.

**Alternatives.**
- A buffer handle whose `Drop` returns it to a shared lock-free pool. It is the easiest for module authors. It puts a concurrent structure inside `badwire-core` and hides where buffers flow.
- The backend owns the pool. Then buffers of emitted packets leave one pool and enter another.

**Consequences.** `Outbox` is part of the Engine API that M1 freezes, so the third list should be decided now. The M1 capture loop needs the return ring.

**Decision: as proposed.** This is the explicit buffer flow that AF_XDP uses with its fill and completion rings.
- The host owns the spare packets. `badwire-core` has no shared pool object and no `Drop` behaviour.
- `Outbox` gains a list of spent packets: every buffer the engine no longer needs comes back through it, whether the packet was dropped, discarded or replaced.
- The engine keeps a small reserve of spares for `Emit`, `Replace` and forged packets, sized in `EngineConfig` and refilled from its own spent packets. `Ctx` lends one. With the reserve empty the module cannot emit, and a counter says so.
- The host returns buffers from the engine thread to the capture thread over a bounded single-producer ring of its own, the return ring.

### Q5. One buffer size cannot fit the 256 MiB cap

**Spec text.** §3, Large segments: "one captured packet can be far larger than the MTU." §11: "Held packets capped at 256 MiB by default", and a target of 100,000 packets per second.

**The problem.** A 500 ms delay at 100,000 packets per second holds 50,000 packets. If every buffer is sized for the largest IP packet (65,575 bytes), that is about 3.3 GB, and 256 MiB holds about 4,000 packets.

**The draft.** Each `Packet` has its own capacity and nothing fixes a size.

**Proposed answer.** Two size classes: about 2 KiB, which covers a 1,500-byte MTU, and one for the largest packet. The cap counts buffer capacity, which is the memory really used, not packet length.

**Alternatives.** One size with a far higher cap; or buffers cut to each packet's length, which means an allocator on the packet path.

**Consequences.**
- `recv` fills the spares it is given in order, so it cannot pick a buffer by packet size. With size classes the capture loop offers small spares, and on `BufferTooSmall` offers a large one; the drafted contract keeps the packet for that retry. If that proves clumsy in M1, `recv` needs a different way to get buffers (Q21).
- A packet that does not fit blocks every packet behind it. If the host has no large spare left, capture stalls and all diverted traffic stops, which is the opposite of fail-open (§10). The trait's documentation therefore requires the host to offer a large enough spare or to shut the backend down. M1 must keep one largest-size spare in reserve at all times, or let the backend pass such a packet through by itself.
- The same holds while a backend is drained after `shutdown`, as §3 does at every rule change ("shuts the old one down for receive, drains it and closes it"). The drafted contract says that `recv` keeps reporting `BufferTooSmall` and does not return `Closed` while such a packet waits, so a drain loop that only waits for `Closed` never ends. The host offers the spare the error asks for, or stops draining and drops the backend, which loses the packets still inside. `SimBackend` behaves so, and a test shows it. The alternative is that a shut-down backend discards a packet that does not fit and counts it: the drain then always ends, and the loss is hidden inside the backend. Decide with the reserve rule above.

**Decision: as proposed, with rules that keep a shortage of buffers from blocking traffic.** This is a §10 decision and it only strengthens fail-open.
- Two size classes: 2,048 bytes and `MAX_PACKET_LEN`, a constant in `badwire-core`. Its value is 65,575 bytes: `windivert.h` defines `WINDIVERT_MTU_MAX` as `40 + 0xFFFF` (checked on the WinDivert master branch on 13 December 2026). M1 confirms it against the pinned 2.2 release and in the VM.
- The held-packet cap counts buffer capacity.
- `recv` reports `BufferTooSmall` only for a buffer smaller than `MAX_PACKET_LEN`, and the capture loop then retries with a large one. The retry costs no system call: the packet waits in the backend's own batch buffer. With offload on, large packets are routine (§3, Large segments), so M1's baseline measures this path.
- The host's pool grows in chunks, never per packet, up to a limit a little above the held-packet cap, so the cap is normally reached first. M1 fixes the numbers.
- **Last spare.** The capture thread keeps one spare of each size in reserve. When the pool cannot supply another, it receives into the reserved spare and marks the packet "pass only". The engine never holds, queues or drops such a packet: it passes it unmodified at once and counts it (`buffer_bypass`), and the buffer returns with the next `poll`. The capture thread waits at most one turn of the engine thread for its reserve, and the watchdog bounds that turn. Running out of buffers lets traffic through unimpaired, as an overload does; it never blocks it. The mark is not in the draft; it arrives with the first engine that holds packets (M1).
- An earlier form of this decision said the one large spare always comes back because the engine enforces the cap. Review showed that to be wrong: a large packet held below the cap keeps the spare. The last-spare rule replaces that argument.
- A packet that does not fit a `MAX_PACKET_LEN` buffer is discarded by the backend and counted (`oversize_dropped`), before and after shutdown. It cannot be a valid IP packet, and one lost packet is better than a stalled capture. So every receive loop and every drain loop ends.

### Q6. Where does "parsed once" keep its result?

**Spec text.** §2, Packet path step 2: "Each packet is parsed once". §2, Threads: the capture thread "parses headers". §11: "one hash lookup per packet after a flow's first packet".

**The problem.** `badwire_packet::IpPacket<T>` is a view over a buffer `T` and parses when it is built. A module that is handed `&mut Packet` and builds a view over its bytes parses again, so the packet is parsed once per module. A view over borrowed bytes cannot be stored in the `Packet` that owns them.

**The draft.** `Packet` holds bytes and metadata only. Neither `badwire-core` nor `badwire-divert` depends on `badwire-packet` yet.

**Proposed answer.** In M1:
- `badwire-core` depends on `badwire-packet`, which is `no_std` and allocation-free, so the core rules hold.
- `badwire-packet` makes its layout value public: a small `Copy` struct with the IP version, protocol and header offsets, taken from a parsed `IpPacket`, and a way to rebuild the view from bytes and layout without validating again. It has this type privately today.
- `Packet` stores the layout once, when the packet is classified.
- A diverted packet that does not parse passes unmodified and is counted. The spec does not say what happens to it.

**Alternatives.**
- Parse in each module. It is simple and costs some tens of nanoseconds per module per packet **(estimate, not measured)**.
- `Packet` is itself an `IpPacket` that owns the buffer. `IpPacket<T>` allows an owning `T`. The engine's central type is then defined by `badwire-packet`, and a spare, or a packet that does not parse, needs a second representation.

**Consequences.** A small addition to `badwire-packet`'s public interface and one more field in `Packet`. Any module that changes header lengths must refresh the layout.

**Decision: as proposed, for M1.** `badwire-core` depends on `badwire-packet`, `badwire-packet` makes its layout value public, and `Packet` stores it once. A diverted packet that does not parse passes unmodified and is counted (`unparsed_passed`); §2 gains that sentence. The cost figures in this question are estimates; M1's baseline measures them.

### Q7. How does the engine know a packet was modified?

**Spec text.** §2, step 3: "Each module returns pass, drop, hold until time T, mutate, or emit extra packets". §2, step 5: "Mutated packets get fresh checksums." §3: "Unmodified packets are sent as captured, with their checksum flags untouched. Modified packets get checksums recomputed by `badwire-packet`, except in `corrupt` mode with `checksum: keep`." §13: `Verdict` has no "mutate".

**The problem.** The two sections disagree on whether "mutate" is a verdict, and nothing tells the engine that a packet's bytes changed.

**The draft.** Nothing. A module that changes a packet returns `Pass`.

**Proposed answer.**
- No `Mutate` verdict. A module changes the bytes and returns `Pass`.
- `Packet` carries a "modified" mark, set by `bytes_mut` and `set_len` and cleared at capture.
- Before it sends a modified packet, the engine recomputes its checksums with `badwire-packet` and sets the `Checksums` flags.
- `corrupt` with `checksum: keep` clears the mark after writing.

**Alternatives.**
- Modules keep checksums right themselves with `badwire-packet`'s incremental updates. It avoids a full recomputation. With checksum offload the starting checksum is arbitrary, so every module would have to check the flags first.
- Add `Verdict::Mutated`. That changes the printed enum, and a module that mutates and also holds needs two verdicts at once.

**Consequences.** One flag and one method on `Packet`. `badwire-packet` cannot recompute the transport checksum of an IP fragment, so M2 must say what `corrupt` does to fragments.

**Decision: as proposed.** No `Mutate` verdict. `Packet` carries a "modified" mark, the engine recomputes the checksums of a modified packet before sending it, and `corrupt` with `checksum: keep` clears the mark. §2 step 3 is reworded so that it no longer lists "mutate" among the verdicts. Verified in the WinDivert documentation (section 5.7): "Injected packets must have the correct checksums or have the corresponding pAddr->*Checksum flag unset".

### Q8. Which fields does `PacketMeta` hold?

**Spec text.** §3: "The captured address is kept with the packet and reused on send. Direction, interface indexes and the loopback flag are never rebuilt", and "Checksums may be unset". `docs/findings/capture-backend-options.md` (not yet on main), section 8.4: keep WinDivert types out of `PacketBackend` and `ProcessSource`, or a fallback backend costs an interface break.

**The draft.** `PacketMeta` is a plain `Copy` struct with public fields:

| Field | Meaning | WinDivert source |
| --- | --- | --- |
| `captured_at` | Capture time on the engine clock | `Timestamp` |
| `direction` | Outbound (`up`) or inbound (`down`) | `Outbound` |
| `loopback` | Both ends on this machine | `Loopback` |
| `forwarded` | Routed through this machine (gateway mode) | The Forward handle's layer |
| `interface`, `sub_interface` | Interface indexes | `IfIdx`, `SubIfIdx` |
| `checksums` | Which of the IP, TCP and UDP checksums are known correct | `IPChecksum`, `TCPChecksum`, `UDPChecksum` |
| `backend_token` | A `u64` the backend owns and the engine only copies | No field of its own; it would carry `Impostor` (see below) |

Left out: `IPv6`, which the bytes say; `Sniffed`, since the Data handle never sniffs; `Impostor`, which has no field of its own and would travel in the token.

**Why the token.** A frame-level backend such as WinpkFilter needs the adapter and the link addresses to reinject, and an IP-only buffer has no room for a link header. With the token, such a backend keeps what it needs in its own table and finds it again, also for a forged packet that copied the metadata of its trigger. `direction` tells it which way to address the frame.

**A limit on the token.** The engine drops, duplicates and forges packets, and tells the backend of none of it. A token must therefore never name something that exists once per packet, or the backend could not free it at the right time. It may hold flags, or the key of something long-lived such as an adapter and a pair of link addresses. The field's documentation says so.

**A conflict with §3.** §3 says the captured address is "reused on send". The draft does not keep the WinDivert address: the backend rebuilds it from these fields. What the rebuild loses is the `Impostor` flag, which marks a packet another WinDivert user injected. I recall that WinDivert uses it to stop reinjection loops **(from memory, not verified)**. If so, the WinDivert backend must carry that flag in the token and put it back on send.

**Proposed answer.** Keep these fields. Do not expose `Impostor` to the engine, which has no rule that treats packets injected by another tool differently; the WinDivert backend keeps it in the token. Change §3 to say that the backend restores the address from the packet's metadata.

**Alternatives.**
- An opaque byte array for the whole address. The engine could not read direction or interface, which rules need.
- No token. WinDivert needs none. A frame-level backend would then need an interface change or headroom in every buffer.

**Consequences.** Every backend fills this struct. The `interface` selector's names and types (§5) are mapped to indexes by the host.

**Decision: as proposed.** `PacketMeta` keeps the seven backend-neutral fields and the opaque token, eight in all, and §3 changes to say that the backend restores the address from the metadata.
- Verified in the WinDivert documentation (sections 5.3 and 5.7): the `Impostor` flag marks a packet injected by another driver, and for such packets WinDivert decrements the TTL before reinjection "to mitigate infinite loops". The WinDivert backend must therefore carry the flag in the token and put it back on send. This is a requirement, not an option.
- A duplicated or forged packet copies the whole metadata of its trigger, token included, so the loop defence stays on for it.

### Q9. Should `badwire-core` be `no_std`?

**Spec text.** §2: "No OS calls: no clocks, threads, sockets, files or global random source."

**The draft.** `badwire-core` is `#![no_std]` with `alloc`. The compiler then enforces the rule: `std::time`, `std::thread`, `std::net` sockets, `std::fs` and the randomly seeded `std::collections::HashMap` cannot be named.

**Proposed answer.** Keep it. Removing the attribute later is a one-line change that breaks nothing; adding it later means rewriting whatever crept in.

**Costs.**
- `alloc` has no `HashMap`. The flow table needs the `hashbrown` crate with a fixed hasher. A fixed hasher is needed anyway, because the standard one seeds itself from the operating system.
- `core` has no `ln`, `exp`, `sqrt` or `powf` for `f64`. The M2 distributions need the `libm` crate. That also makes results identical on Linux and Windows, where the platform's maths library can otherwise differ in the last bit.
- Every dependency of the engine must build without `std`. `smallvec` does, and `rand_chacha` does **(from memory; check when it is added)**.

**Alternatives.** Keep `std` and rely on review, as `AGENTS.md` and the `rust-reviewer` checklist do today.

**Consequences.** M1 and M2 pick `no_std` dependencies. Tests in the crate still use `std`.

**Decision: as proposed, with a rule for the hasher.** `badwire-core` stays `no_std` with `alloc`.
- The flow table is keyed by addresses and ports that a remote host chooses, inside a service that runs as LocalSystem. A fixed hasher would let anyone on the network slow the engine down with colliding flows. Hash maps in `badwire-core` therefore use a keyed hasher, and the key is a field of `EngineConfig`: the host fills it from the operating system's random source in production, and tests fix it.
- No decision and no output may depend on the iteration order of a hash map. The same seed and packet order then still give the same decisions, whatever the key.

## The module interface

### Q10. How does a module keep a packet it only borrows?

**Spec text.** §13: `fn on_packet(&mut self, pkt: &mut Packet, ...)`, and `Queued`: "The module keeps the packet and releases it from on_timer."

**The problem.** A module cannot keep what it borrows.

**The draft.** `Packet::take` moves the packet out and leaves an empty packet with no buffer. It allocates nothing. `Packet::default()` is that empty packet.

**Proposed answer.** Keep it. After `Queued` the engine discards the husk.

**Alternatives.** Pass the packet by value and return it inside the verdict (`Pass(Packet)`). That changes both printed signatures. Or the engine keeps per-module queues and the module only names the packets to release, which is a larger design.

**Consequences.**
- `bandwidth`, `pps`, `slot`, `stall` and `reorder` (M2) use it.
- Two module mistakes become possible, and the type system catches neither. The engine can detect both, because an empty packet has no buffer:
  - `Queued` without `take`: the engine still has the packet. Proposed: the engine passes it on and counts a module error.
  - `take` and then `Pass`, `HoldUntil` or `Emit`: the engine is left with an empty packet and the module with the real one. Proposed: the engine sends nothing for it, counts a module error, and treats the packet as queued. It must never send the empty packet.
- Passing the packet by value, the first alternative above, makes both mistakes impossible. That is its main merit.
- A packet a module took can only come back through `on_timer`; see Q31.

**Decision: changed, together with Q31. The engine owns every queue; a module never keeps a packet.**
- `Verdict::Queued` means: the engine appends the packet to this module's queue for the current scope. `Packet::take` and the empty packet it left behind are removed, and with them both mistakes listed above.
- A module works on its queue through `Ctx`: its length in packets and bytes, access to a queued packet and its queueing time, release of a packet (the head, or any index, for `reorder`), drop of a packet, and adding a copy. These methods are additive. They arrive with M2's first queueing module; the principle and the `Queued` meaning are fixed now.
- `on_timer` loses its `out` parameter: `fn on_timer(&mut self, ctx: &mut Ctx<'_>) {}`. A module releases, drops and sends forged packets through `Ctx`, and the engine routes them (Q13). The host-facing `Outbox` is no longer handed to modules.
- See Q31 for why: fail-open, the memory cap and packet conservation then hold by construction and no longer depend on each module's code.

### Q11. No verdict drops a packet and sends a reply

**Spec text.** §13, `Emit`: "Pass, and also send these packets: duplicates or forged replies." §4: `refuse` "Answers a SYN with RST, so connect fails at once"; `icmp` "Drops the packet and answers with a forged ICMP or ICMPv6 error"; `mtu` in `icmp` mode drops and sends; `dns` answers a query itself.

**The problem.** `Emit` passes the original. For `refuse`, `icmp`, `mtu` and `dns` the original must not continue: a refused SYN would still reach the server, and a forged DNS answer would race the real one.

**The draft.** `Verdict` is the spec's, with five variants.

**Proposed answer.** Add `Replace(SmallVec<[Packet; 2]>)`: drop the packet and send these.

**Alternatives.**
- The module rewrites the packet in place into the reply, reverses its direction and returns `Pass`. It needs no extra buffer. It allows one reply only, and the counters would call the packet "passed".
- `Emit` gains a flag saying whether the original passes.

**Consequences.** `Verdict` is frozen in M1, and the first module that needs this is in M4. Deciding now avoids an interface break then.

**Decision: as proposed.** `Verdict` gains `Replace(SmallVec<[Packet; 2]>)`: drop this packet and send these. The replies are forged packets and go straight to the wire (Q13). §13 and the draft change.

### Q12. How does a module ask for a deadline?

**Spec text.** §13: `on_timer` is "Called when a deadline this module asked for is reached." Nothing says how a module asks.

**The draft.** `Ctx::wake_at(at)`. Of several requests in one call the earliest wins, and the module asks again from `on_timer`.

**Proposed answer.** Keep it: one pending deadline per module instance. A module with per-flow state (`scope: flow`) keeps its own order of who is due next.

**Alternatives.** Carry the deadline in the verdict, as `Queued(Nanos)`. That changes the printed enum, and `on_timer` returns no verdict through which to ask again.

**Consequences.** The M1 scheduler keeps one timer entry per module instance beside the heap of held packets.

**Decision: as proposed, with the timer kept per scope.** A module asks with `Ctx::wake_at`. There is one pending deadline for each pair of module instance and scope instance (rule, process, host or flow), and the engine keeps all of them in its one timer structure. `on_timer` is called with the `Ctx` of the scope whose deadline came. A module with `scope: flow` then needs no ordering of its own, and the timer logic exists once.

### Q13. Do released packets go to the next module or to the wire?

**Spec text.** §4: "Modules run in the order written", and the CLI order puts `bandwidth` before `delay`. §13: `fn on_timer(&mut self, ctx: &mut Ctx<'_>, out: &mut Outbox)`, and `HoldUntil`.

**The problem.** `Outbox` is what `poll` hands to the host: "packets to send". If a packet that `bandwidth` releases from `on_timer` goes straight to the wire, the `delay` after it never runs. The same question arises for a packet whose `HoldUntil` time has come and for the duplicates in `Emit`.

**The draft.** Nothing decides it. `on_timer` takes an `Outbox`, as printed.

**Proposed answer.**
- A packet that module k releases (after `HoldUntil`, from `on_timer`, or as a duplicate) continues at module k+1.
- The `Outbox` passed to `on_timer` is that module's staging area, and the engine routes its packets on.
- A forged reply (RST, ICMP, DNS) goes straight to the wire. Later modules of the rule must not drop or delay the fault itself.
- To tell the two apart, a forged packet is marked as forged, which the `forged` counter and the capture comment of §8 need too.

**Alternatives.** Everything a module emits goes straight to the wire. That is simpler, and wrong for `duplicate` followed by `delay`: netem delays both copies.

**Consequences.**
- M1 needs the rule at once: `delay` followed by `loss` must run `loss` after the hold. It fixes what the scheduler stores with each held packet: its rule and its position in the chain.
- It collides with §2: "A control change takes effect between packets, never part-way through a module chain." A packet that module k holds for 500 ms is part-way through its chain for 500 ms. A parameter change, a reordered chain or a removed module in that time reaches the packet when it resumes at module k+1. Two ways out:
  - The engine keeps the old chain alive until its held packets have left, and new packets use the new one. Then no packet sees two versions. It costs two sets of module state for a while, and a rate limiter's budget would exist twice.
  - §2 is narrowed to "never between two modules within one engine call". A held packet resumes on the chain as it then is; if its position no longer exists, it is released to the wire as in Q31. This is the proposal, and it needs a sentence in §2.

**Decision: as proposed, with a precise rule for control changes.**
- A packet that module k lets go (after `HoldUntil`, by releasing it from its queue, or as a duplicate in `Emit`) continues at module k+1.
- A forged packet (from `Replace`, a forged reply in `Emit`, or one a module sends from `on_timer`) goes straight to the wire. `Packet` carries a "forged" mark, which the `forged` counter and the capture comment of §8 also use.
- A parameter change keeps the chain. A packet that resumes sees the parameters then in force, which is what a live change and a `ramp` mean.
- A structural change to a rule's chain (a module added, removed, replaced or moved) ends the old chain. Its held packets are released at once, in order, straight to the wire, as when a rule ends (Q31). No packet ever runs on two versions of a chain, and the engine keeps no second set of module state.
- §2's sentence becomes: a control change takes effect between packets, never between two modules within one engine call.

### Q14. `Ctx`, `Value`, `ParamError`, `ModuleStats` are named, not defined

**Spec text.** §13: "`ctx` gives the time, this module's PRNG stream, per-scope state and counters"; `fn set_param(&mut self, path: &str, value: &Value) -> Result<(), ParamError>`; `fn stats(&self) -> ModuleStats`.

**The draft.** Placeholders, so that the trait compiles:
- `Ctx<'a>`: the time and `wake_at` only.
- `Value`: `Bool`, `Integer`, `Number`, `Duration`, `Text`, `List`.
- `ParamError`: `UnknownPath`, `WrongType`, `OutOfRange`.
- `ModuleStats`: no fields.

**Proposed answer.**
- `Value` is the engine's own enum of values that are already parsed. `150ms`, `5mbit` and `2.5%` are parsed once, in `badwire-scenario`, so the CLI, the API and Lua cannot disagree.
- `path` is relative to the module (`time`, `up.rate`). The engine strips `chain.delay.`.
- `ParamError` carries no path. The engine adds it for the `data.path` of §7.
- `ModuleStats` is one fixed struct with the counters of §8, in packets and bytes for each direction.
- `Ctx` lends the PRNG stream, the per-scope state and a spare buffer (Q4) in M1.
- `Ctx::new` and `Ctx::requested_wake` are public in the draft, so that a module's own unit tests can build a context and read back what the module asked for. They freeze with the rest.

**Alternatives.** `serde_json::Value` for `Value`. It brings a JSON type into the engine and leaves unit parsing to each module.

**Consequences.** All four are frozen with the `Module` trait in M1. The Lua `:set(path, value)` and the API's `rule.set_param` map onto them (M3, M6).

**Decision: as proposed.** `Value` is the engine's own enum of parsed values, paths are relative to the module, `ParamError` carries no path, and `ModuleStats` is one fixed struct. `Ctx` grows in M1 and M2 by the PRNG stream, the per-scope state, the counters, the spare buffer (Q4) and the queue (Q10).

## Commands and events

### Q15. What are `Command`, `Reply`, `EngineError` and `EngineConfig`? What does pause do?

**Spec text.** §2: `pub fn new(cfg: EngineConfig, seed: u64) -> Self;` and `pub fn apply(&mut self, cmd: Command, now: Nanos) -> Result<Reply, EngineError>;`. §7: "`rule.transaction` applies several changes between two packets", and the methods `engine.pause`, `engine.resume` and `engine.stop_all`. Nothing defines the four types, or what pause does to packets.

**The draft.**
- `Command`: `Pause`, `Resume`, `StopAll { discard }`. These are the commands that do not depend on the rule schema.
- `Reply`: `Done`.
- `EngineError`: no variants, because no drafted command can fail.
- `EngineConfig`: no fields.

All four are `#[non_exhaustive]`.

**Proposed answer.**
- One typed variant per engine-level change. Rule and target variants take the schema types (a minimal rule in M1, the full schema in M3).
- A transaction is `Command::Batch(Vec<Command>)`, applied whole or not at all.
- `Reply` carries the new generation number, as the `rule.add` example of §7 shows.
- Statistics are not a command: §2 publishes them as snapshots.
- Pause: every packet passes unmodified, as if no rule claimed it; held packets are released in order; rules, their state and their `ttl` stay. This one needs your call, because the spec gives no hint. Releasing the packets a module keeps needs the method of Q31.
- `EngineConfig` holds `classify_grace` (§5), the held-packet cap and the overload policy (§10), and the reserve of Q4.
- In the draft, `StopAll` with `discard` leaves alone the packets that only wait for the next poll. They are not held by any module. M1 decides whether "held" includes them.

**Alternatives.**
- One generic command that carries the API method name and its JSON parameters. The engine then mirrors §7 with no second list of variants. It brings JSON and string matching into `badwire-core`, and a misspelt method is found at run time.
- No `Command` type: one method on `Engine` per change (`pause`, `add_rule`). It reads well in tests. It changes the `apply` that §2 prints, and a transaction then needs its own mechanism.
- A transaction as two commands, begin and commit, in place of `Batch`. A client that dies between them leaves the engine half-way, so the engine would need a timeout.
- Other meanings of pause:
  - Stop taking in packets and hold everything. That is the opposite of fail-open.
  - New packets pass, and packets already held stay until their own deadlines. It avoids a burst at the moment of pausing; a paused `stall` would then keep its packets for as long as the pause lasts.
  - Pause as "disable every rule", which also resets rule state. Resume then starts every model from its beginning.
- What pause and stop do to packets inside a module depends on Q31.

**Consequences.** M1's minimal API (`rule.add`, `rule.remove`) adds the first rule commands and the first error.

**Decision: as proposed, with pause decided.**
- `Command` is a typed enum with one variant per engine-level change. A transaction is `Batch(Vec<Command>)`, validated first and applied whole or not at all. `Reply` carries the new generation number.
- **Pause:** every packet passes unmodified, held packets are released at once in order, and rules, their state and their `ttl` stay. The `ttl` keeps running while paused, so a paused rule still expires.
- **`ReleaseHeld`** is a command of its own: it releases every held packet and keeps rules and state. Pause includes it. Before the system suspends the host sends `Pause`, not `ReleaseHeld` alone (Q29).
- **`StopAll { discard }`:** packets that have already left their chain and only wait for the next `poll` are sent in either case. `discard` applies to packets still held.
- `EngineConfig` holds `classify_grace`, the held-packet cap, the overload policy and threshold (Q29), the reserve (Q4) and the hash key (Q9).

### Q16. `notify` has no bind or listen event; who keeps the endpoint table?

**Spec text.** §2: `notify` takes "flow opened or closed, process started or exited, DNS answer observed". §5 step 1: SOCKET and FLOW events. §5 step 2: "Bind and listen events register a local port before the first packet exists", and the tracker "maintains an endpoint table". §5 step 6: "the engine holds it ... and orders it against tracker events by capture timestamp".

**The problems.**
1. The list for `notify` has no bind, listen or connect.
2. Step 2 gives the endpoint table to the tracker, and step 6 has the engine order packets against the events.
3. WinDivert reports a process only when it touches a socket. Nothing says what raises `process_start`.
4. The form of `user` ("Account name or SID") and the unit of the creation time are open.
5. §5 fills the name-to-address set from "DNS answers seen on the wire" and from active resolution. Nothing says whether the engine parses the answers in diverted packets itself or the host tells it.
6. For a loopback flow, `up` means "from the connection's initiator to its listener" (§5), and the `side` selector tells source from destination. An event that only says "flow opened" loses who initiated.
7. A field of `ProcessInfo` can be unreadable, for a protected process for example. §5 does not say how a selector treats a field it cannot read, and for `exclude` ("Any selector above, subtracted") the two readings differ in who gets impaired.

**The draft.**
- `SideEvent` has `FlowOpened`, `FlowClosed`, `ProcessStarted`, `ProcessExited` and `DnsAnswer`, each with the time it happened.
- A bind or listen is a `FlowOpened` whose endpoint has no remote address.
- A process is named by `ProcessKey` (PID and creation time). `ProcessInfo` has the fields of the `proc` table in §5 except `name`, which is the last component of `path`, and `start_time`, which is `created` in the key.
- `Endpoint` holds addresses and ports as separate fields, not socket addresses. An IPv6 socket address also carries a scope ID and flow information, which would make two endpoints for one flow compare unequal.
- The draft has no endpoint table anywhere. The simulated process source keeps its own model of the system's tables.
- An unreadable field of `ProcessInfo` is `None`. The draft does not say what a selector does with it.

**Proposed answer.**
1. Keep the five events.
2. The engine keeps the endpoint-to-owner table. It has to: ordering events against packets must be deterministic and testable in tier 1. The tracker in `badwire-divert` keeps the PID-to-identity cache and turns raw events into `SideEvent`s.
3. `process_start` means "first seen by the tracker": at the process's first socket call, or in the seed snapshot. That is enough for traffic rules. A `process_start` hook then fires later than the real start; real creation events would be one more `ProcessSource` event later.
4. Decide the form of `user` in M5. The creation time stays opaque to the engine, but Lua exposes it as `start_time`, so its unit must be fixed by M6.
5. `DnsAnswer` comes from the host, for active resolution, and carries one lifetime for all its addresses. The engine parses the answers in the packets it sees itself, with `badwire-packet`.
6. Add the kind of operation to `FlowOpened` (bind, listen, connect, accept, established), so that the engine knows the initiator of a loopback flow. The draft does not have it yet.
7. The host feeds `ProcessStarted` before the first `FlowOpened` that names the process. The draft documents this as a rule; it is a proposal like the rest.
8. An unreadable field never causes impairment. A selector that includes does not match on it. An `exclude` selector on it does exclude: the process is left alone, and a counter and `badwire explain` say why.

**Alternatives.**
- Seven events: add bind and listen variants to `SideEvent`. They say more than a `FlowOpened` with no remote address, and they change the list §2 gives for `notify`. Point 6 of the proposal gets the same information with one more field.
- The tracker keeps the endpoint table, as step 2 says literally, and the engine asks it. The engine may not do I/O, so every question becomes a request and a wait (Q17), and the order of events and packets is then decided outside the engine, where tier 1 cannot test it.
- Real process creation events from the system (ETW or WMI) for `process_start`. The hook then fires at the real start. It is a second event source next to WinDivert, with its own failure modes.
- For point 8, "an unknown field matches nothing", for `exclude` too. It is the simpler rule. Its consequence: a process whose path cannot be read is not excluded by `exclude: { path: ... }`. If a wider selector claims it, a user or a process tree for example, it is impaired, although the user meant to spare it. This is a blast-radius matter in the sense of §10.

**Consequences.**
- M5 builds on this. `parent` in `ProcessInfo` is a `ProcessKey`, so the source must look up the parent's creation time, and gets nothing if the parent has exited.
- Point 8 needs a sentence in §5 whichever way it goes, and a row in the T-APP tests of §12.

**Decision: as proposed, all eight points.**
- The engine keeps the endpoint-to-owner table, so that ordering events against packets is deterministic and tested in tier 1. §5 step 2 changes.
- `FlowOpened` gains the kind of operation (bind, listen, connect, accept, established). The draft adds it now.
- `process_start` means "first seen by the tracker".
- An unreadable process field never causes impairment: a selector that includes does not match on it, and an `exclude` selector on it does exclude. This is the narrow reading, in line with "narrow by default" (§1). A counter and `badwire explain` say when it happened. §5 gains the sentence.

### Q17. The engine "queries the owner-PID table", but does no I/O

**Spec text.** §5 step 6: "On timeout it queries the owner-PID table directly. If the owner is still unknown, the packet matches no process selector and passes". §2: "The engine performs no I/O".

**The problem.** Only the host can query the table, and the engine has no way to ask it.

**The draft.** `ProcessSource::owner_of` exists for the query. Nothing connects the engine to it.

**Proposed answer.**
- `Outbox` gains a list of requests to the host, with one kind for now: resolve the owner of this endpoint.
- The host runs `owner_of` and `identify` on the tracker thread, never on the engine thread, and answers through `notify`: a `FlowOpened`, or a new "owner unknown" event.
- The engine holds the packet for a second, bounded wait and then passes it, counting `unclassified_passed`.
- The same list serves Lua classifiers. §5 has `badwire.classify` run "once per new flow", and §6 runs classifiers in the control state on the control thread, while the engine classifies flows. So the engine must ask for a verdict and receive it later, in the same way.

**Alternatives.** Give the engine a callback into the host. That puts I/O inside an engine call and ends determinism.

**Consequences.** The lookup is needed in M5, but `Outbox` is frozen in M1. Deciding now whether `Outbox` has a request list avoids an interface break in M5. The spec's step 6 needs a sentence about the second wait.

**Decision: as proposed.** `Outbox` gains a list of requests to the host. The first kind asks for the owner of an endpoint; the host answers through `notify` from the tracker thread. The engine waits one more `classify_grace` for the answer and then passes the packet, counting `unclassified_passed`. The same list later carries classifier requests for Lua. §5 step 6 gains the sentence. There is no "owner unknown" event: a host that finds no owner sends nothing, the second `classify_grace` ends the wait, and the events stay the five of Q16.

### Q18. Which events does the engine emit?

**Spec text.** §2: `poll` drains "packets to send and events to log". §8: "Every event has `t` (seconds on the engine clock), `wall` (UTC), `type` and `run`", and a list of nineteen types.

**The draft.** `Event { at, kind }`, where `EventKind` has one variant, `ProcessExit`, the one event §5 says the engine emits.

**Proposed answer.**
- The engine emits typed events with the engine time only. The host adds `wall` and `run`.
- The engine raises what only it knows: `flow_open`, `flow_close`, `process_start`, `process_exit`, `reset_sent`, `dns_action`, `overload`, `script_error`, and the sampled per-packet trace.
- The service raises the control-plane events: `rule_added`, `step_started`, `lease_expired`, `panic_stop` and the like.
- `badwire-proto` gives the variants the spelling of §8.

**Alternatives.**
- The engine emits finished events with all four fields. It would need the wall-clock time and the run ID, which §2 keeps out of the engine.
- Untyped events: a type name and a list of key and value pairs. New event types then need no interface change. It allocates per event, and a misspelt key is found at run time.
- The engine emits no events, and the host derives them from the packets and commands it sees. The host cannot know of a flow the engine classified or a reset a module forged.

**Consequences.** `badwire-proto`'s event types in M3 mirror `EventKind`.

**Decision: as proposed.** The engine emits typed events with the engine time. The host adds `wall` and `run`, and the service raises the control-plane events.

## The backend traits

### Q19. How is a backend told what to capture?

**Spec text.** §3, Driver filter compilation: "The Data handle's filter is the OR of every enabled rule's packet-level predicate, ANDed with the exemption list", and "When rules change, the service opens a new handle with the new filter, then shuts the old one down for receive, drains it and closes it." The capture-backend finding, section 8.4: keep filter text out of the trait.

**The problem.** The filter is where WinDivert shows through most. The trait must say what to capture without WinDivert filter text.

**The draft.** `PacketBackend` has `recv`, `send` and `shutdown`. It has no way to set what is captured, and `SimBackend` delivers every scripted packet.

**Proposed answer.**
- Add `fn set_capture(&self, scope: &CaptureScope) -> Result<(), BackendError>`.
- `CaptureScope` is backend-neutral data that `badwire-core` builds from the enabled rules: clauses of protocol, address ranges, port ranges, direction and interface, combined with OR; the exemption list; whether forwarded traffic is wanted; and the raw text of a `filter:` escape hatch.
- The WinDivert backend renders the scope to filter text and does the open, shut down, drain and close sequence inside itself. `recv` keeps returning packets across the change.
- A backend with a weaker kernel filter captures more than asked. The engine's own evaluator still decides, which §3 requires anyway.
- `badwire explain` prints the compiled filter through a plain function of the WinDivert backend, not through the trait.

**Alternatives.**
- Pass WinDivert filter text. It is the smallest change and ties the trait to WinDivert.
- Build a new backend for each filter change. The host then does the handle sequence, and packets held across two backends need care.

**Consequences.** M1 needs this on the day the WinDivert backend lands, and it needs a minimal rule predicate type in `badwire-core` first. `SimBackend` could then apply the scope too, and a tier 1 test could show that traffic no rule matches is never captured.

**Decision: as proposed, with two rules for the exemption list.** This touches §10. The exemption rules strengthen it. The allowance for a weaker filter, which is part of the proposal, widens what a fallback backend diverts: more traffic passes through user mode there. That is the price of having a fallback; it never applies to exemptions, and the WinDivert backend renders the predicates exactly.
- `set_capture` takes a backend-neutral `CaptureScope`. It belongs to the control part of the backend (Q20). The type arrives with M1's freeze change, when the minimal rule predicate exists.
- **The exemption list must hold in the kernel.** §10 says protected ports "are excluded in the driver filter itself". A backend that cannot keep exempted traffic from being diverted must refuse the scope with an error. "A weaker backend captures more" applies to rule predicates only, never to exemptions.
- **Second line of defence:** the engine lets no rule impair a packet that matches the exemption list, whatever the backend delivered. The one exception is a rule given `--allow-protected`: the filter then admits those ports, and the engine still shields them from every other rule. So one rule's override never exposes the protected ports to another rule, such as a device-wide blackhole.
- **Atomic:** a `set_capture` that fails leaves the previous scope in force. If there was none, nothing is captured.

### Q20. One shared backend object, or two halves? May `recv` block?

**Spec text.** §2, Threads: the capture thread receives and the engine thread sends. §10: "A watchdog closes the Data handle".

**The draft.** One object with `&self` methods, `Send + Sync`. `recv` may block. It returns `Recv::Ready(n)`, `Recv::Idle` (nothing now, call again) or `Recv::Closed` (shut down and drained). `shutdown` can be called from any thread and wakes a blocked `recv`. Dropping the backend ends diversion. `SimBackend` never blocks and returns `Idle` when nothing is due at the virtual time.

**Proposed answer.** Keep it. A WinDivert handle is used from several threads in just this way. The trait's documentation adds one rule: only one thread calls `recv` at a time, and only one calls `send`.

**A weak point.** A packet that does not fit its spare "stays with the backend" until the next call (Q21). A real backend must keep it somewhere between two `recv(&self)` calls. With one receiving thread that needs no lock, but the compiler cannot check the one-thread rule on a `&self` method. Split halves with `&mut self` would let it.

**Alternatives.**
- Split the backend into an owned receiving half and an owned sending half. Neither needs `Sync`. It costs two more types and a third handle for shutdown.
- A non-blocking `recv` and a wait handle, so one thread can wait for packets and a timer together. That brings an operating-system wait object into the trait.

**Consequences.** The watchdog of §10 calls `shutdown`. M1 must confirm in the VM that `WinDivertShutdown` ends diversion at once and not only delivery to user mode **(not verified here)**. If it does not, the trait needs a `close` method.

**Decision: changed. The backend splits into three parts.** This touches §10.
- `PacketBackend::split(self)` gives a receiving part with `recv(&mut self, ...)`, a sending part with `send(&mut self, ...)`, and a control part that is `Send + Sync` and can be called from any thread.
- Why: WinDivert packs a batch into one contiguous buffer (verified, documentation sections 5.6 and 5.8), so a receiver needs a staging buffer, and so does a sender. With `&self` methods that state needs a lock, which §11 forbids on the data path, or unchecked `unsafe` code. With `&mut self` it is a plain field, and the compiler enforces "one thread receives, one sends".
- The control part has two ways to stop, each defined by its effect and not by a WinDivert call:
  - `shutdown`: stop capturing new packets. `recv` hands over what is queued and then reports `Closed`. Used for a graceful stop and inside `set_capture`.
  - `abort`: when it returns, diversion has ended. It may be called while `recv` or `send` blocks, and packets still inside the backend may be lost. This is what the watchdog of §10 calls. Dropping every part has the same effect.
- The WinDivert documentation does not say whether `WinDivertShutdown` or `WinDivertClose` ends diversion. It does say (section 5.4 and 5.11) that a handle without `SNIFF` drops what it diverts and that unread packets are dropped after the queue time. So a stuck engine blocks traffic until `abort` works. M1 must show in the VM that `abort` restores traffic before anything else builds on the backend. That test is T-SAFE-4, a new entry in §12's catalog and in M1's exit gate; T-SAFE-1 and T-SAFE-3 stay in M3, where the service, `ttl` and leases exist. T-SAFE-4 also kills the standalone process, and tests `shutdown` followed by a drain under load: `set_capture` does that at every rule change, so traffic must flow while the old handle drains.
- **`abort` cannot fail, and the watchdog does not depend on it returning.** If `abort` has not returned within 1 s, the watchdog ends the process, which closes every handle. T-SAFE-4's kill case tests that path.
- **The watchdog watches both data-path threads:** the engine thread, and the capture thread whenever it is not waiting inside a receive. It belongs to every host that diverts traffic, so M1's standalone host has it, with the host's fail-open rules and the protected-port exemptions; §13's M1 row says so. Tier 1 tests it over the simulated backend.
- **Known limits, which nothing inside the process can cover:** a process frozen from outside, by a debugger for example, and a receive that never returns inside the driver. In both the driver drops what it has queued for longer than its queue time, until the process is ended.
- **A backend that fails while the engine is healthy ends diversion.** A receive or send error other than `BufferTooSmall`, or a data-path thread that ends without being asked to (a panic included), makes the host call `abort` and log `panic_stop`. §10 gains the row.
- **For M1's review of `unsafe` code:** `abort` runs while another thread may be inside a call on the same handle. The WinDivert backend must wake those calls, wait until no part is inside one, and close each handle exactly once; dropping the last part must not close it again. The same holds when `set_capture` swaps handles. The trait allows this, and the spec names no WinDivert call for it.

### Q21. Who supplies the buffers `recv` fills?

**Spec text.** §11: "Packet buffers come from a pool", and "Receive and send always use batches."

**The draft.** `recv(&self, batch: &mut [Packet])`. The caller passes spare packets, as `WinDivertRecvEx` is passed a buffer. The backend copies each captured packet into one spare and sets its metadata. A packet that does not fit stays with the backend, and the call reports `BufferTooSmall`.

**Proposed answer.** Keep it. The cost is one copy per packet on receive: 1,500 bytes at 100,000 packets per second is 150 MB per second, far below what a memory copy can do **(estimate, not measured)**. `send(&[Packet])` costs a second copy for a driver that wants a batch in one contiguous buffer, as I recall `WinDivertSendEx` does **(from memory, not verified)**.

**Alternatives.**
- The backend takes buffers from a pool object. That freezes a pool type in the trait (Q4).
- No copy: packets are slices of a shared batch buffer. A packet held for 500 ms then pins its whole batch, and a packet cannot grow in place.

**Consequences.** See Q5: with two buffer sizes, the capture loop retries a large packet with a large spare.

**Decision: as proposed.** The caller supplies the spare packets and the backend copies each captured packet into one. The contiguous batch layout is verified (see Q20), so one copy on receive and one on send are the price of batching, which saves far more in system calls. The throughput figures here are estimates; M1's baseline measures them.

### Q22. One error type or one per backend? What does a failed send leave?

**Spec text.** None. §10 lists failures of the service, not of driver calls.

**The draft.** One `BackendError` enum for both traits, with `BufferTooSmall` and `Os { code }`. `send` takes a batch and documents that "packets before the one that failed may have been sent". It returns `()` or one error, so the host cannot tell which packet failed or how many went out. It can then only resend the batch, which duplicates packets, or give it up, which loses the packets behind the refused one.

**Proposed answer.**
- Keep one neutral enum. The host's fail-open code then handles every backend alike.
- A packet the driver refuses, for example one left malformed by `corrupt`, is counted and skipped, and the rest of the batch is still sent. `send` therefore has to say which packet failed. Decide the exact return type in M1 with the WinDivert backend, where `WinDivertSendEx` shows what can be known.

**Alternatives.** An associated `Error` type for each backend. Host code generic over the backend could then only print the error.

**Consequences.** §10's fail-open paths depend on it: an error must never stop the release of the other held packets.

**Decision: the contract is fixed now; M1 confirms the exact type.** This touches §10.
- One neutral `BackendError` for every backend.
- A packet the driver refuses never holds back the rest of its batch. The backend skips it, sends the others and reports how many it refused. The host counts them (`send_refused`).
- `send` returns an error only when the backend as a whole can no longer send, for example after `abort`.
- The draft's return type becomes `Result<SendOutcome, BackendError>`, where `SendOutcome` holds the number refused. The WinDivert documentation does not say what one invalid packet does to a `WinDivertSendEx` batch, so the WinDivert backend may have to resend a failed batch packet by packet to find the one at fault. M1 tests that in the VM (T-SEND-1, a new entry in §12's catalog and in M1's exit gate) and confirms or adjusts the type. T-SEND-1 requires every other packet to arrive exactly once, because a resend must not duplicate the packets sent before the refused one.

### Q23. What does `ProcessSource` deliver, and what does it leave out?

**Spec text.** §5, How ownership is resolved, steps 1 to 6. §12: "`ProcessSource` has a Windows implementation and `SimProcessSource`", and the simulated service runs over "a fake process table". §13 freezes `ProcessSource` in M1; the milestone table builds it in M5.

**The draft.** One method for each thing §5 asks of the system:

| Method | §5 step | Windows source |
| --- | --- | --- |
| `recv` | 1: socket and flow events with a PID | SOCKET and FLOW handles |
| `snapshot` | 3: the owner tables as they stand | `GetExtendedTcpTable`, `GetExtendedUdpTable` |
| `identify` | 4: a PID's identity; the source then watches for its exit | Process queries, a held handle |
| `owner_of` | 6: the owner of one endpoint | The owner tables |
| `shutdown` | | |

Events carry a PID, not an identity. The tracker above the trait keeps the cache and feeds the engine.

**Proposed answer.** Keep this shape. It leaves out three uses of the driver on purpose:
- **`socket_block` (§4).** It blocks socket calls, which is an action and not an observation, and a non-WinDivert backend may not have it. Give it its own small trait in M5.
- **The Forward handle (§3).** Gateway mode is the same `PacketBackend` with forwarded traffic switched on in the capture scope (Q19), and `PacketMeta::forwarded` on its packets.
- **The Reflect handle (§3).** It serves `doctor` and uninstall, is WinDivert-specific, and belongs to neither trait.

It also leaves out two selectors of §5: `window_title`, which needs a query for a window's process, and `job`, which needs membership of a Job object. The proposal is that the service resolves both to process IDs and feeds them in as target-group members, so that they need nothing from `ProcessSource`.

**A race the trait does not close.** An event names its process by ID only, and the tracker calls `identify` afterwards. If the process exits and its ID is reused in between, `identify` describes the wrong process. §12 lists PID reuse among the races to test. Closing it needs either the creation time in the event, which WinDivert does not give, or a check in the tracker that the process `identify` returns started before the event. For that check the creation time must be comparable with the engine clock, which the opaque `created` of Q16 is not. Decide in M5; it may change `ProcessInfo`.

**The simulated source is a model.** `SimProcessSource` decides how its owner tables react to each event and in what order `owner_of` falls back from a flow to a socket to a wildcard socket. Its documentation lists the rules. Tier 1 tests will treat them as correct, so M5 must check them against Windows.

**Alternatives.** `ProcessSource` delivers finished `SideEvent`s. The trait is smaller, but the cache, PID reuse and seeding would then live in each implementation, out of reach of the simulated tests.

**Consequences.** The trait is frozen in M1 and first implemented for Windows in M5. Four milestones lie between, so expect M5 to ask for a change; a freeze of `ProcessSource` in M1 is weaker than it looks.

**Decision: as proposed, with an honest freeze date.** `ProcessSource` keeps this shape. `socket_block` gets its own trait in M5, and the service resolves `window_title` and `job` to process IDs. Because the first Windows implementation arrives in M5, `ProcessSource` is drafted in M1 and frozen in M5; §13 changes to say so. The PID-reuse race is decided in M5 with that implementation.

### Q24. Through what does host code read time and wait?

**Spec text.** §2: "Production uses `QueryPerformanceCounter`; tests use a counter." §2, Threads: the engine thread "waits on the ring and a high-resolution timer set to `next_deadline()`". §12: the whole service runs over the simulated backends.

**The problem.** For one host loop to run in production and in the simulated service, it must read time and wait through an interface. The spec names none, and none is on the freeze list.

**The draft.** `VirtualClock` is a concrete type shared by `SimBackend`, `SimProcessSource` and the test. Both sources report when their next entry is due. The end-to-end test has its own small host loop.

**Proposed answer.**
- M1 defines a small clock trait in `badwire-divert` with "now" and "wait until this deadline or a wake-up", an implementation on the high-resolution timer and one on `VirtualClock`, and freezes it with `PacketBackend`.
- §2 calls the ring that feeds the engine "single-producer", and then has the tracker feed `notify()` "through the same ring", which makes two producers. Either the ring takes several producers, or there are two rings and the engine thread merges them. The merge order is the rule below.
- Where a process event and a packet are due at the same instant, the host takes the process event first. That is the order on a real machine, where a bind or connect precedes the first packet. A test that wants the other order sets the delivery times one nanosecond apart.

**Alternatives.**
- No clock trait and two host loops, one for production and one for tests. Then the loop the tests exercise is not the loop that ships.
- No clock trait; the simulated backends block in `recv` on real threads and advance the virtual time themselves. The production loop runs unchanged, but thread scheduling then decides the order of events, and equal seeds no longer give equal output.
- For the tie: packets first, or one shared script for both simulated sources, so that the order of insertion decides. The second is the most exact, and it ties the two simulated types together.

**Consequences.** The M1 engine loop and the M3 simulated service both depend on it. Without it the host loop is written twice.

**Decision: as proposed.**
- M1 defines a small clock trait in `badwire-divert` with "now" and "wait until this deadline or a wake-up", and freezes it with `PacketBackend`. One host loop then runs in production and in the simulated service.
- Each producer has its own single-producer ring: capture to engine, and tracker to engine. The engine thread merges them by timestamp. §2's thread table changes, because "the same ring" would give the single-producer ring two producers.
- At equal instants the process event comes first.

### Q25. Which capture files does `SimBackend` read?

**Spec text.** §12: "`SimBackend`, which replays pcaps or synthetic flows", and golden traces are "pcap in, scenario and seed, pcap and event log out". §8: the tool's own captures are pcapng.

**The draft.**
- A reader of about 200 lines in `badwire-divert`, with no dependency: classic pcap, both byte orders, microsecond and nanosecond timestamps.
- Only link types 101, 228 and 229, whose records are bare IP packets. That is what the engine works on.
- Only whole packets. A record cut by a snapshot length is an error.
- The reader is strict: a record longer than the packet it claims to come from, a fraction of a second that is a second or more, or a link-type field with any high bit set is an error.
- The first record is delivered at time zero and the rest at their distance from it.
- A pcap holds no direction or interface, so every packet gets a copy of the caller's `PacketMeta`.
- "Synthetic flows" are a programmatic packet list. There is no flow generator.

**Why no crate.** The M0-06 task prompt says nothing about a pcap crate. The session instructions under which this task ran allowed a pcap reader crate if it is well maintained and permissively licensed, and asked for a justification. Classic pcap is a 24-byte header and 16 bytes before each record. A crate would bring more dependencies than the reader has lines to review. The picture changes when pcapng is needed.

**Proposed answer.** Keep this for M0. In M2, with the golden traces, add:
- Ethernet captures, which is what Wireshark writes on a network adapter, by stripping the link header and skipping non-IP frames;
- a pcap writer for the "pcap out" side;
- a way to set each packet's direction, for example from a list of local addresses;
- pcapng reading, when the tap writer of §8 exists, so that the tool's own captures can be replayed.

**Alternatives.**
- A pcap crate now. It would read Ethernet captures and pcapng at once. No candidate was evaluated or run through `cargo deny` in this task, so this is a choice for M2, with the crate named and checked then.
- pcapng only, from the start, since §8 writes pcapng. The reader is several times larger, and most public sample captures are classic pcap.
- Accept Ethernet captures now. It is about twenty more lines, and it raises what to do with VLAN tags and non-IP frames, which no M0 test needs.
- No capture files in M0, packet lists only. The task asks for a pcap file.

**Consequences.** M2 decides the golden-trace file format. Until then a golden trace must be a raw IP pcap, and its packets all travel in one direction unless the test builds a packet list.

**Decision: as proposed.** Classic raw-IP pcap with the project's own reader for M0. M2 adds Ethernet captures, a writer, per-packet direction and pcapng, and decides then between extending the reader and a crate that has passed `cargo deny`.

### Q26. May `badwire-divert` depend on `badwire-core`?

**Spec text.** The crate table of §2 lists contents, not dependencies. §9 forbids the GUI to link either crate.

**The draft.** `badwire-divert` depends on `badwire-core`, because `Packet`, `PacketMeta`, `Nanos`, `Endpoint` and `ProcessInfo` appear in the two traits. `badwire-core` depends on `smallvec` alone, which `Verdict::Emit` requires. Neither crate uses `badwire-packet` yet (Q6).

**Proposed answer.** Keep it.

**Alternatives.** A third crate for the shared types, so that the backends do not link the engine. The service links both in any case, so it buys nothing.

**Consequences.** `cargo xtask check-deps` is unaffected.

**Decision: as proposed.** `badwire-divert` depends on `badwire-core`.

## Found in review

The `reviewer` subagent found Q27 to Q30, and the final review of the branch found Q31. Nothing was drafted for Q27 to Q29 and Q31 before the decisions.

### Q27. How do statistics leave the engine?

**Spec text.** §2: "Statistics are published as immutable snapshots swapped atomically, so readers never lock the data path." §11: "Counters are thread-local and merged when a snapshot is taken." §6: the `bytes`, `packets` and `stat` triggers, and `badwire.stats{...}`, read them. The Engine API of §2 has no method that returns statistics.

**The draft.** Nothing. `Module::stats` exists, as printed, and nothing calls it.

**Proposed answer.** `Engine` gains a method that builds a snapshot (`fn snapshot(&self, now: Nanos) -> Stats`). The host calls it on the engine thread at an interval and publishes the result behind an atomically swapped pointer. The engine stays free of threads and atomics, and the snapshot type is the same in tests.

**Alternatives.** The engine writes into shared atomics that readers read at any time. That puts shared state into `badwire-core`, and a reader can see half an update.

**Consequences.** One more method on the Engine API, which M1 freezes, and M1 already needs `stats.snapshot`. Decide it with Q15.

**Decision: as proposed, with a signature that does not allocate.** `fn snapshot(&self, now: Nanos, out: &mut Stats)`: the host owns two `Stats` values, lets the engine fill the spare one on the engine thread and swaps them atomically. The snapshot covers rules, modules and groups. The flow table is read through its own paged query, defined with the flow table in M3 and M4, so a snapshot's cost does not grow with 100,000 flows. §2 gains the method.

### Q28. What do the capture taps need from the engine?

**Spec text.** §2, step 6: "Optional pcapng taps sit before step 3 and after step 5." §8: "Each packet carries a comment with the rule, the verdict and the owning process", and "A dropped packet appears on `pre` only, commented `dropped by <rule>/<module>`."

**The problem.** The `pre` tap needs the rule, verdict and owner of a packet, which only the engine knows, and it needs them for dropped packets too. `Outbox` returns the packets to send and nothing about the others.

**The draft.** Nothing.

**Proposed answer.** The third `Outbox` list of Q4 carries each dropped packet with a short note (rule, module, verdict), and each sent packet carries the same note. The host writes both taps from what `poll` returns, so the `pre` tap is written after the engine decided, not before. Notes are filled in only while a capture runs.

**Alternatives.** Both keep `pre` as captured.
- The host copies each packet into the tap before `ingest` and joins the comment on when `poll` returns the note. That needs a packet identity that survives the engine, a sequence number in the metadata for example. The tap must also wait for the note, so a packet held for a second delays its `pre` record or puts it out of order.
- The engine keeps the captured bytes of a packet at the first change: while a capture runs, the first write to a packet copies it into a spare, and `Outbox` returns that copy with the note. Only modified packets cost a copy. It needs the "modified" mark of Q7 and the reserve of Q4.

**Consequences.**
- It shapes the `Outbox` list of Q4, which M1 freezes, though captures arrive in M6. The note must not allocate per packet.
- The proposal breaks §8 as written: "`pre` holds packets as captured". A packet that `corrupt`, `rewrite` or `payload` changed would appear on `pre` already changed, because the host writes `pre` from what `poll` returns. `pre` and `post` would then show the same bytes, and the capture would no longer show what the fault did. So the proposal holds only for packets no module changed. For the others one of the two alternatives is needed; the second fits the rest of the design better.

**Decision: changed. §8 stands: `pre` holds packets as captured.** The proposal would have shown modified packets as already modified.
- M1 freezes only what a later capture design needs: the engine stamps every packet with a sequence number at `ingest`, readable on the packet, and `Outbox` hands out its packets as entries with accessor methods, so that a note and the original bytes can be added without breaking callers.
- The mechanism is built in M6. The direction is the second alternative: while a capture runs, the engine keeps a copy of a packet's captured bytes at its first modification, and returns it with the packet and a note (rule, module, verdict). Only modified packets cost a copy.
- The sequence number also breaks ties wherever the engine orders packets, so equal timestamps never make the output depend on a container's internal order.

### Q29. How does the engine learn it is behind, or that the system suspends?

**Spec text.** §10: "Engine falls behind: Packets bypass the chain unmodified and `overload_bypass` counts them. `overload: drop` is the alternative", and "System suspends: Held packets are released before sleep; rules resume on wake".

**The problem.** Nothing in the Engine API tells the engine that it is behind. No command releases held packets while keeping the rules: `StopAll` removes them.

**The draft.** Nothing.

**Proposed answer.**
- The engine measures its own lag at `ingest` as `now` minus the packet's capture time, and bypasses the chain above a threshold in `EngineConfig`. No new parameter is needed. Q3's two times make it possible.
- A new command releases every held packet in order and keeps rules and state, for suspend. Pause (Q15) may be the same command. For the packets a module keeps, it needs the method of Q31.

**Alternatives.** The host decides that the engine is behind, from the depth of its ring, and says so with a flag on `ingest`. The host knows the ring; the engine knows the chain's cost. Both could be used.

**Consequences.** `overload_bypass` is a fail-open rule of §10, so its trigger needs your review, and it must work in M1, where the first held packets appear.

**Decision: as proposed.** This is a §10 decision.
- The engine measures its lag at `ingest` as `now` minus the capture time. Above `overload_lag` it bypasses the chain and counts `overload_bypass`; it returns to normal when the lag falls below half the threshold, so it does not flap. `overload: drop` is the other policy. The default threshold is 20 ms, to be confirmed against M1's baseline.
- The check is inside the engine, so tier 1 tests cover it with the virtual clock.
- When the capture ring is full, the capture thread waits. The driver then holds packets for its queue time and drops them after it (verified, documentation section 5.11). The bypass keeps the engine fast enough to empty the ring, and if the engine thread is stuck the watchdog calls `abort` (Q20).
- No packet is held across sleep. Before the system suspends, the host sends `Pause` (Q15), and it resumes on wake unless the user had paused. The pause for sleep is the host's own: a resume that a client, a scenario or a script asks for before wake takes effect on wake. `ReleaseHeld` alone would not do: with rules still on, a packet captured just before sleep could be held again.

### Q30. Which drafted types may grow without breaking their users?

**Spec text.** None. §13 freezes interfaces by milestone; all crates live in one workspace.

**The draft.** `#[non_exhaustive]` is on the types that are sure to gain variants or fields: `SideEvent`, `Command`, `Reply`, `EngineError`, `EventKind`, `Value`, `ParamError`, `ModuleStats`, `EngineConfig`, `PacketError`, `BackendError`, `ProcessEvent` and `PcapError`. It is not on `Verdict`, which the spec prints in full; on `PacketMeta` and `ProcessInfo`, which backends and tests build field by field; or on `Recv`, `Direction`, `Checksums` and `EndpointEventKind`.

**Proposed answer.** Keep the split. A new field in `PacketMeta` should make every backend fail to compile until it fills the field in.

**Alternatives.**
- The attribute on nothing. All crates are in one workspace, so a new variant breaks a `match` at compile time and is fixed in the same commit. The attribute forces a wildcard arm on every `match` in another crate, and a wildcard arm hides a new variant from the compiler. This is a serious alternative for the enums the host must handle completely, `SideEvent` and `ProcessEvent` above all.
- The attribute on everything, `PacketMeta` and `ProcessInfo` included. Backends and tests could then not build these with a struct literal; they would need constructors, and a forgotten field would get a default silently.

**Consequences.** A new `EndpointEventKind` or a new `PacketMeta` field after M1 is a breaking change that touches every backend, which is the intent.

**Surface beyond the task's list.** The review asked whether every public item is needed, since M1 freezes what is public. Two were removed: `Direction::reversed` and `Packet::copy_from`, which only tests used. A duplicate is made with `set_bytes` and `meta_mut`. These stay, each for a reason:
- `Packet::set_len`: a module that shortens or lengthens a packet in place (`corrupt`, a rewritten DNS answer) has no other way to change the length without a second buffer. Only its own tests call it today.
- `Packet::clear`: it resets a returned packet, so that no stale metadata survives in a spare. Only its own tests call it today, because a backend overwrites bytes and metadata when it fills a spare. It could go; say so if you want the smaller surface.
- `Packet::set_bytes` and `Packet::default()`: a backend fills a spare with the first, and `take` (Q10) leaves the second behind.
- `Ctx::new` and `Ctx::requested_wake`: see Q14.
- The types the traits need but the task did not name: `Direction`, `Checksums`, `PacketError`, `Endpoint`, `ProcessKey`, `ProcessInfo`, `Event`, `EventKind`, `EngineConfig`, `EngineError`, `Recv`, `BackendError`, and the event types of `ProcessSource`.

**Decision: changed. `#[non_exhaustive]` only where a catch-all arm is the natural handling.**
- Removed from the enums that the host or the engine must handle completely: `SideEvent`, `ProcessEvent`, `Command`, `Reply` and `EventKind`. All crates are in one workspace and nothing is published, so a new variant should fail to compile at every `match` until it is handled. A forced wildcard arm would hide exactly the cases a fail-open tool must not miss.
- Removed from `EngineConfig` and `ModuleStats`. They get `Default` and public fields, so callers write `..Default::default()` and a new field breaks nobody.
- Kept on the error enums (`EngineError`, `ParamError`, `PacketError`, `BackendError`, `PcapError`) and on `Value`, where a catch-all arm is what a caller writes anyway.
- `Packet::clear` is removed: nothing needs it. `Packet::set_len`, `Packet::set_bytes`, `Ctx::new` and `Ctx::requested_wake` stay.

### Q31. Nothing makes a module give up the packets it holds

This is a §10 matter: the fail-open paths below depend on it.

**Spec text.**
- §13, `Queued`: "The module keeps the packet and releases it from on_timer." `on_timer` is "Called when a deadline this module asked for is reached."
- §3: "On graceful stop, held packets are released at once in order. `--discard` drops them instead."
- §7: "`stop` removes all rules and releases held packets".
- §10: "Client disconnects: Its lease ends, its non-detached rules are removed and their held packets are released"; "Rule outlives its `ttl`: The rule is removed"; "System suspends: Held packets are released before sleep; rules resume on wake".
- §5: "When a matched process exits, its flows and state are released".

**The problems.**
1. After `Queued` the packet is inside the module. The trait has four methods, and none hands packets back on demand: `on_timer` runs only at a deadline the module chose. When a rule is removed, by `stop`, `rule.remove`, its `ttl`, a lost client or an expired lease, the engine can only drop the module, and the packets go with it. The same holds for suspend, for pause (Q15) and for the release command of Q29, which both assume an ability the trait lacks. The modules concerned are `bandwidth`, `pps`, `slot`, `stall` and `reorder`. Packets under `HoldUntil` are in the engine's own heap, and the engine can release those itself.
2. The spec says what happens to held packets at a graceful stop, a lost client and a suspend. It does not say it for `ttl` expiry, `rule.remove`, a disabled rule, a rule change that replaces a module, a target member that drops out, or a process that exits.
3. "In order" is not defined once packets come from several modules and from the engine's heap.
4. With `--discard` the packets are dropped, and their buffers must still come back for reuse (Q4).

**The draft.** Nothing. `Module` is the spec's. The documentation of `Reply::Done` says only that the command was applied, and no longer that a change applies to "every packet ingested from now on", which implied that held packets keep the old behaviour.

**Proposed answer.**
- Add a method to `Module`:
  ```rust
  /// Hand over every packet this module keeps, in the order it would
  /// have released them. Afterwards the module holds no packet.
  fn release_all(&mut self, ctx: &mut Ctx<'_>, out: &mut Outbox) {
      let _ = (ctx, out);
  }
  ```
  The default does nothing, which is right for a module that never returns `Queued`.
- The engine calls it whenever a rule's hold on its packets ends: the rule is removed for any reason, disabled or paused; a change replaces the module; the system suspends; the flow or process that owns per-scope state ends.
- The module does not know whether the packets will be sent or dropped. The engine sends them, or with `--discard` drops them, and returns the buffers either way.
- Packets released like this go straight to the wire, not on to module k+1 as in Q13. The rule is gone or suspended, and "at once" leaves no room for a later `delay`.
- One rule for every way a rule ends: its held packets are released, unless the user asked for `--discard`. §10 gains the sentence for `ttl` expiry and `rule.remove`.
- "In order" means by capture time over everything released by one command, and by order of arrival where capture times are equal. A `reorder` module's packets then leave in their original order.

**Alternatives.**
- The engine owns every queue (the last alternative of Q10). A module never keeps a packet; `Queued` names a queue, and the module says when to release from it. The engine can then always release, a module cannot lose a packet, and the held-packet cap of §11 is counted in one place. It is a larger design, and it changes what `Queued` means.
- No new method; `Ctx` carries a "release everything now" flag into `on_timer`. Every queueing module must remember to test it, and one that forgets keeps its packets without any error.
- The module's `Drop` sends its packets. It has no `Outbox` there.
- Accept the loss. That contradicts §3 and §10.

**Consequences.**
- It changes the trait §13 prints, which M1 freezes. The first queueing module comes in M2. `rule.remove` is in M1, and `ttl` and leases are in M3, so the method should be in the frozen trait.
- The fail-open paths of §10 (lost client, `ttl`, lease expiry, suspend, `stop`) are only as good as every module's `release_all`. Each queueing module needs a test that it hands back everything, and the tier 1 property "Packets are conserved" (§12) should run across rule removal.
- The held-packet cap (§11) must count packets inside modules. Either `ModuleStats` reports them or the engine counts what goes in and comes out.
- Q15 (pause) and Q29 (release before suspend) both rest on this answer.

**Decision: changed. The engine owns every queue (first alternative), so there is no `release_all`.** This is a §10 decision.
- With queues inside modules, every fail-open path would be only as good as each module's `release_all`, the memory cap could not see what modules hold, and a module bug could strand packets silently. With queues inside the engine, none of that can happen: the engine can always release or drop every held packet itself.
- **One rule for every way a hold ends.** The engine releases a rule's held packets at once, in order, straight to the wire, when the rule is removed for any reason (`stop`, `rule.remove`, `ttl`, a lost client, an expired lease), disabled, paused or structurally changed (Q13); when the system suspends; and for a flow, process or target member whose per-scope state ends. With `--discard` the packets are dropped instead, and their buffers return through `Outbox` (Q4). §10 gains the cases the spec leaves open.
- **"In order"** means by capture time, and by the engine's sequence number (Q28) where capture times are equal.
- **The cap** (§11) is counted by the engine over its heap and all queues. When it is reached, a new packet that a module wants held or queued is tail-dropped and counted, as §10 requires.
- **Conservation** ("Packets are conserved", §12) is then a property of the engine alone, and its tier 1 test runs across rule removal, pause and structural change.
- The queue methods on `Ctx` are listed under Q10. §13's `Module` trait changes as shown there.

---

## Choices made while applying the decisions

The decisions leave these points open. The draft takes the smallest form for each; none is frozen before M1's interface-freeze change.

| Point | What the draft does | Decision it belongs to |
| --- | --- | --- |
| Who removes the marks of a reused buffer | `Engine::ingest` stamps the sequence number and removes the "modified" and "forged" marks. `Packet::set_bytes`, `set_len` and `bytes_mut` set "modified"; a backend that fills a spare with `set_bytes` therefore needs no reset call, and cannot forget one | Q7, Q13, Q28, Q30 |
| How a module sets and clears the marks | `Packet::mark_forged` and `Packet::clear_modified` are public, for `Emit` and for `corrupt` with `checksum: keep`. Only the engine can stamp the sequence number | Q7, Q13 |
| Equality of packets | Bytes and metadata, as before. The sequence number and the marks do not count | Q28 |
| Which commands advance the generation | Of the drafted commands only `StopAll`. A batch replies with the generation after all of it | Q15 |
| A batch inside a batch | Refused with `EngineError::NestedBatch`, the first engine error. It keeps `apply` free of recursion on input a client controls | Q15 |
| The hash key | `EngineConfig::hash_key: [u8; 16]`. `EngineConfig::default()` gives an all-zero key, which suits tests only, and the type's `Debug` output leaves the key out | Q9 |
| The reserve | `EngineConfig::reserve_packets`, default zero. The engine of this draft keeps no reserve | Q4 |
| `Stats` | An empty struct. `snapshot` takes `now` and uses it for nothing yet | Q27 |
| An "owner unknown" answer | None. A host that finds no owner sends nothing, and the engine's second `classify_grace` ends the wait. The proposal of Q17 mentioned such an event; Q16 fixes the events at five | Q16, Q17 |
| The kind of operation for a seeded endpoint | `FlowOperation` has the five decided kinds. For an endpoint found in the owner tables the host reports `Listen` or `Bind` without a remote address and `Established` with one | Q16 |
| The shape of the split | `PacketBackend::split(self)` returns three associated types, bound by the traits `PacketReceiver`, `PacketSender` and `BackendControl`. Host code is generic over the backend, so no call on the data path is dynamic | Q20 |
| Whether `abort` can fail | It cannot: `abort(&self)` returns nothing, because the decision defines it by its effect ("when it returns, diversion has ended"). The watchdog bounds the call all the same and ends the process if it has not returned within 1 s. `shutdown` still returns `Result` | Q20 |
| An empty batch | `recv(&mut [])` receives and discards nothing. It reports `Closed` if the backend was aborted, or was shut down and holds no packet, and `Idle` otherwise. A packet the backend would discard still counts as held, so a drain loop must offer at least one spare | Q5, Q20 |
| The time of a refused command | A refused command changes nothing but the engine's time, because `now` is the time of the call for every call | Q3, Q15 |
| `SendOutcome` | `#[must_use]`, so that a host cannot drop the count of refused packets unseen | Q22 |
| The form of a spent packet | An `Outbox` entry like a packet to send, so that a dropped packet can carry its capture note in M6 (§8: a dropped packet appears on `pre` with a comment) | Q4, Q28 |
| The sequence number of a duplicate or a forged packet | Not drafted. `Engine::ingest` numbers captured packets from 1; how the engine numbers what a module hands it in `Emit` or `Replace` arrives with the first such module (M2) | Q28 |
| How the host reads `oversize_dropped` | Not in `PacketReceiver`. `SimHandle::oversize_dropped` serves the tests; the way a host reads a backend's counters is fixed with the first counters in M1 | Q5 |
| A capture time later than `now` | The rule is in the spec and in the `Engine` documentation. The engine of this draft reads no capture time, so no code applies it yet | Q3 |
| Equality of `EngineConfig` | None, so that no code compares hash keys, which would not be constant-time | Q9 |
| The error of a send after `abort` | `BackendError::Aborted` | Q22 |
| What the simulated driver refuses | A packet with no bytes or with more than `MAX_PACKET_LEN` bytes | Q22 |
| How a test reads a split `SimBackend` | Through `SimHandle`, which is not one of the three parts and does not keep diversion on | Q20 |

These parts of the decisions are not in the draft: the task builds no behaviour, and the engine has no rules. Each has a `TODO` in the code, or a rule in the spec, or both. Where a decision names a milestone, it is given:

- `set_capture` and `CaptureScope` (Q19) and the clock trait (Q24): M1.
- The parsed layout that a packet stores (Q6): M1.
- The VM tests of the backend (Q20, Q22): M1. T-SAFE-4 covers `abort`, a kill of the standalone process, and `shutdown` followed by a drain; T-SEND-1 covers a refused packet in a batch.
- The "pass only" mark on a packet received into the last spare, and the `buffer_bypass` counter (Q5): M1.
- The watchdog's 1 s bound on `abort`, and the host's call to `abort` when a receive, a send or a data-path thread fails (Q20): M1, with the capture and send loops. The traits' documentation states both.
- The queue methods of `Ctx` (Q10): M2.
- The capture note and the captured bytes of a modified packet (Q28): M6.
- The keyed hasher that reads `EngineConfig::hash_key` (Q9): with the first hash map in `badwire-core`.
- The engine's heap and queues, the held-packet cap and every rule for a hold that ends (Q10, Q31), and overload detection by lag (Q29): with the first module that holds a packet. `Command::ReleaseHeld` and `Command::Pause` exist and change nothing in an engine that holds nothing.
- The engine's endpoint table and the second `classify_grace` (Q16, Q17): with application targeting.

Three points for M1's interface-freeze change. They are recorded here only; the draft is not changed:

- **`'static` on the parts.** The associated types of `PacketBackend` (`Receiver`, `Sender`, `Control`) have no `'static` bound. A host that moves the parts to threads it spawns needs one. `SimBackend`'s parts are `'static`; the trait does not say so. **Still open:** task M1-01 may not touch `badwire-divert`.
- **`Outbox::drain_*`.** They return `alloc::vec::Drain`, which ties the frozen API to `Vec`. `impl Iterator<Item = ...> + '_` would not. **Done in task M1-01:** the four methods return `impl Iterator`, and a `compile_fail` doc test shows that a caller cannot name the collection.
- **How backend-level VM tests run.** §12's harness steps install the service and drive it through `badwire-client` (steps 3 and 4). M1 has no service: it has `badwire apply --standalone`, and `badwired` arrives in M3. This holds for T-PASS-1 as much as for T-SAFE-4 and T-SEND-1. M0-08 or M1 must define how a VM test runs against the backend or the standalone process. **Still open:** it is not part of task M1-01.

## Dependencies added

The decisions add no dependency. `Verdict::Replace` uses `smallvec`, which the first draft already added.

| Crate | Where | Why | License |
| --- | --- | --- | --- |
| `smallvec` 1.16.6, `default-features = false` | `badwire-core` | §13 prints `Verdict::Emit(SmallVec<[Packet; 2]>)` and `Verdict::Replace(SmallVec<[Packet; 2]>)` | MIT OR Apache-2.0 |
| `proptest` 1 | `badwire-divert`, dev only | Property tests of the pcap reader and of pass-through order; already in `Cargo.lock` for `badwire-packet` | MIT OR Apache-2.0 |

## Not verified

- Nothing here was run against a driver. The "Decisions" section says which WinDivert facts were checked against its documentation and which M1 must test in the VM. The check was made when the decisions were taken and was not repeated when they were applied to the draft. The statements about WinDivert in the older "Proposed answer" paragraphs come from memory.
- M1's VM tests of the backend have two new catalog IDs, both added to M1's exit gate in §13: T-SAFE-4 (`abort`, and a kill of the standalone process) and T-SEND-1 (a refused packet in a batch). The decision of Q20 first named T-SAFE-1 and T-SAFE-3, which belong to M3; it was corrected. T-SAFE-4 also covers `shutdown` followed by a drain.
- §10's row "Service crashes or is killed" says "Its WinDivert handles close with the process and diversion stops". The decision of Q20 says the WinDivert documentation does not state which call ends diversion, so T-SAFE-4 tests that sentence too, by killing the standalone process. The row was not edited.
- **Open, not decided here:** §3 says exemptions "always exclude the control port and the protected ports", while §10 says `--allow-protected` "overrides this per rule" for a list that includes the control port. The decision of Q19 settles how a per-rule override works for the protected ports. Whether a rule may ever impair the tool's own control port is a §10 question for the maintainer; the safer answer is never.
- The commit gate ran on Windows only. No code in this task is behind `cfg(windows)`, but the Linux build was not run locally; CI runs it.
- `badwire-core` was built as `no_std` for the host target, not for a target that has no `std` at all.

---

## Questions from M1's interface freeze (task M1-01)

Task M1-01 turned the decisions that name M1 into types in `badwire-core`. It met twelve places where the spec is silent or where a decision could not be applied as written. Each has a proposed answer, and the code takes the smallest form of it, so that tasks M1-02 and M1-03 can build. Each now ends with a provisional decision, recorded on 19 December 2026 by Claude without being asked, so that the engine work could go on. The maintainer asked Claude to decide the 31 questions above, not these twelve. They are proposals the code is built on, and none takes effect until the maintainer approves the pull request. In Q36, the part about a rule's identity entering the derivation is Claude's addition to the proposal. Where that form is behaviour, the spec says the same, in the same commit; those sentences take effect when the maintainer approves the change, as the decisions above did.

Everything in this section is an interface change under `AGENTS.md` ("Needs human review"). Q34, Q35, Q37, Q40 and Q41 touch §10: Q34 through the device-wide rule that needs `--all-traffic`, Q35 through the input limits, Q37 through the overload rule, Q40 through the last spare and Q41 through the protected ports.

| # | Question | Proposed answer | In the code |
| --- | --- | --- | --- |
| Q32 | What names a rule to the engine? | A number the host chooses; the name is for people | Yes |
| Q33 | In what order are rules of equal priority checked? | In the order they were added; a priority is an `i32` | Yes |
| Q34 | How much of a target does the minimal predicate hold? | One optional value for each of seven keys | Yes |
| Q35 | Where are the input limits on rules enforced? | By whatever decodes rules from a client, not by the engine | Yes: the engine has none |
| Q36 | How does a module read random numbers? | `Ctx::random_u64`, from the stream of its module instance | Yes: ChaCha8 since task M1-02 |
| Q37 | Who counts: the engine or each module? | The engine counts what a verdict shows; a module only what the engine cannot see | Yes, since task M1-02 |
| Q38 | Two counters §8 requires and does not name | `held_cap_dropped` and `overload_dropped` | Yes, counted since task M1-02 |
| Q39 | Q6 asks `badwire-packet` to make its layout public | Later, with the first module that needs a view (M2) | A private layout in `badwire-core` |
| Q40 | Who removes the "pass only" mark, and which counter counts such a packet? | `Engine::ingest` removes it, and no packet leaves the engine with it; only `buffer_bypass` counts it | Yes |
| Q41 | Where do the engine's exemption list and `--allow-protected` go? | `EngineConfig` and a field of `Rule`, with the standalone host | No |
| Q42 | What range has `correlation`, and can settings be read back? | 0 to 1; no getters until something outside the crate reads them | Yes |
| Q43 | How does a chain entry become a module, and how is the engine tested before the modules exist? | A private factory; a test-only module through a private hook | Yes: the factory since task M1-02, the three modules since task M1-03 |

### Q32. What names a rule to the engine?

**Spec text.** §5: each rule has a `name`. §7: `{"result":{"rule":"lossy","generation":12}}`, so the API names a rule by its name. §8: "Metrics exist per rule". Task M1-01 asks for "a rule's identity, name".

**The problem.** A name is a string. Naming a rule by it in a statistics snapshot would copy a string for each rule, and `snapshot` must not allocate (Q27). A held packet also has to say which rule it belongs to. The spec does not say who chooses a rule's identity, or whether two rules may share a name.

**Proposed answer.**
- `RuleId(pub u64)` is the identity. The host chooses it; the engine only compares it. `rule.add` with an identity in use is refused (`EngineError::DuplicateRule`), and `rule.remove` of one that does not exist is refused (`EngineError::UnknownRule`). There is no silent replace: `rule.update` is its own command in M3.
- `Rule::name` is a `String` the engine never reads. The host keeps names unique if the API needs that, and maps an identity back to a name for events, statistics and capture comments.
- A host should not reuse the identity of a removed rule for a different rule during one run. The engine does not enforce this: a batch may remove a rule and add one with the same identity.

**Alternatives.** The engine assigns identities and returns one in `Reply`: then the identity of a rule depends on what was added before it, and so would its random stream if the identity enters the derivation (Q36). The name as identity: allocation in snapshots, and string comparison in the engine.

**What the code does.** As proposed. §2 (Commands) says so.

**Decision: as proposed.**

### Q33. In what order are rules of equal priority checked?

**Spec text.** §5: "Rules are checked in descending `priority`. The first match claims the packet." The example has `priority: 100`.

**The problem.** Two rules with the same priority that both match one packet: the spec does not say which claims it. The answer must not depend on a container's internal order (§2). The spec gives no type for a priority.

**Proposed answer.** Rules of equal priority are checked in the order they were added, so the rules of a scenario file with no priorities are checked from top to bottom. A priority is an `i32`: every value is valid, negative ones included, and the default is 0.

**Alternatives.** Ties by identity, lowest first: independent of the order of commands, and surprising for a scenario file whose rules were numbered in another order. Refuse equal priorities: then every rule needs an explicit priority.

**What the code does.** As proposed. The engine keeps its rules in checking order, and `Stats::rules` lists them in it. §5 gains the sentence.

**Decision: as proposed.**

### Q34. How much of a target does the minimal predicate hold?

**Spec text.** §5, Target scopes: "Keys of different kinds combine with AND. Lists inside one key combine with OR. `not:` negates any block." Task M1-01: "direction, IP version, protocol, local and remote address ranges and port ranges", and a predicate "that M3's schema can grow from without breaking".

**The problem.** Four points the task and the spec leave open:
1. One value for each key, or a list?
2. What is the local end of a loopback packet?
3. Does a constraint on ports match a packet that has no ports?
4. Is an address range a prefix or any first and last address?

**Proposed answer.**
1. One optional value for each key: `direction`, `ip_version`, `protocol`, `local_addrs`, `remote_addrs`, `local_ports`, `remote_ports`. `None` means "any", and the set constraints combine with AND. M1's tests need no list: a rule for TCP and one for UDP do what `protocol: [tcp, udp]` does. `Predicate` has public fields and a `Default`, as Q30 decided for `EngineConfig`, so a field added in M3 breaks no caller that builds the value with `..Default::default()`, and lists, `not` and groups can be built as types around it.
2. The local end is the source of an outbound packet and the destination of an inbound one. A loopback packet is captured once, as outbound, and until the flow table arrives (M4) the engine takes it as that: its source is its local end, and a predicate for the inbound direction does not match it. **This differs from §5 both ways.** In §5, `up` on a loopback flow means from the connection's initiator to its listener. Here, a predicate for the outbound direction also matches the listener's replies, which §5 calls `down` (broader), and a predicate for the inbound direction matches no loopback packet (narrower). The engine cannot know the initiator without the flow table. The user documentation of M1 must say so.
3. No. A constraint on ports matches only a packet whose TCP or UDP header was parsed. A packet of another protocol and a later IP fragment do not match and pass unimpaired. A rule with a port therefore impairs only the first fragment of a fragmented datagram, which the user documentation must say until the flow table can follow fragments.
4. Any first and last address of one family, both included. A prefix and a single address are such ranges, and a WinDivert filter can state one with two comparisons. An IPv4-mapped IPv6 address is an IPv6 address. `AddrRange::new` refuses two families and a reversed range; `PortRange::new` refuses a reversed range.

The predicate is read from outside the crate through its public fields and the `first` and `last` of the two range types, because the capture filter is compiled from it (§3; `CaptureScope`, Q19, which is not part of this task). The engine's own matching is private and arrives in task M1-02.

**What the code does.** As proposed. A predicate whose constraints contradict each other, an IPv4 range with `ip_version: V6` for example, is valid and matches nothing.

**Decision: as proposed.** The loopback difference from §5 stays until the flow table arrives (M4), and the user documentation of M1 says so.

**Added in task M1-02, which built the matching.**
- The local and remote ends of a loopback reply are swapped against its request, since both are taken as outbound. A predicate with `remote_ports` naming a listener's port matches the requests sent to that listener and not its replies: in a reply that port is the local port. The documentation of `Predicate` says so.
- `Predicate::default()` matches every packet, so a rule with it is device-wide, which §5 and §10 allow only with `--all-traffic`. The engine does not check this: it takes any predicate it is given, and the check belongs to whatever decodes a rule from a client.

**Open for the maintainer: which layer refuses a device-wide rule without `--all-traffic`?** This is a §10 matter. The proposal is the layer that decodes a rule from a client (the CLI, the API, the scenario loader), as for the input limits of Q35, because only it knows whether the flag was given. The engine could check it too, with a field of `Rule` that says the user gave the flag: one more frozen field, and the engine cannot tell a deliberate device-wide predicate from a decoder that forgot a key. The code takes the first: the engine checks nothing.

- §5's `interface` key (Target scopes, the Adapter row) is not in `Predicate`. The milestone table of §13 does not say in which milestone it arrives; the documentation of `Predicate` says so.

### Q35. Where are the input limits on rules enforced?

**Spec text.** §10, Input limits: "Maximum message size, scenario size, rule count, group members and Lua memory are all bounded and configurable."

**The problem.** The engine could bound the number of rules, the length of a name and the length of a chain, or leave all three to its host.

**Proposed answer.** The host bounds them, where it decodes a rule from a client, as `Command::Batch` already asks for nesting. The limits are configurable (§10), and the service configuration arrives in M3. The engine's only caller is the host.

**What the code does.** The engine has no limit. A `Rule` value is always valid, because the types of its fields refuse what they cannot hold, so `rule.add` is refused only for its identity. The cost is stated. Since task M1-02 a call to `apply` with `k` commands, one alone or a batch, on an engine with `n` rules costs about `(n + k) log(n + k)`: the rules are found by identity in a sorted map, and the checking order is rebuilt once for the whole call, not once for each command. A call that ends holds also goes once through the `h` held packets and sorts the `r` it lets go, about `h + r log r`. A test applies a batch of several thousand commands and checks the resulting order.

**Decision: as proposed.** The engine stays free of limits; the host bounds what it decodes.

### Q36. How does a module read random numbers?

**Spec text.** §2: "Randomness comes from per-rule, per-module ChaCha8 streams derived from the run seed." §4: "Each module instance has its own PRNG stream." §13: "`ctx` gives the time, this module's PRNG stream". Task M1-01: "Decide how a module reads random numbers so that no module can reach another's stream."

**Proposed answer.**
- The stream belongs to the module instance, as §4 says, whatever the module's `scope`: with `scope: flow` the flows of a rule share the module's stream, so that "the nth packet of each rule" (§6) gets the same decision in every run. The counters and the per-scope state belong to the scope instance (Q12). A `Ctx` therefore borrows its parts separately: the stream from the module instance, the counters from the scope instance, and from M2 a spare from the engine's reserve (Q4) and the queue (Q10).
- `Ctx::random_u64` returns the next 64 bits of that stream. `Ctx` gives out numbers and never the stream or its type, so no generator crate is in the public interface, and a module has nothing through which to reach another stream.
- `ModuleEnv` holds one part of each kind in one value, for a module's own tests, which have no engine. `Ctx::new(now, &mut env)` replaces `Ctx::new(now)`. With the old form a context made for each call would start its stream again each time, so a test could not draw a sequence. `Ctx::new` and `Ctx::requested_wake` stay public, as Q14 and Q30 decided; only the parameter is new. Because `Ctx` borrows the parts separately, `ModuleEnv` can gain a reserve and a queue in M2 with no change to `Ctx::new`, and the engine builds its contexts through a private constructor of its own.
- One method only. A module derives what it needs from 64 bits. A helper for a fraction from 0 to 1 can be added in task M1-03 if `loss` wants one, as an addition.

**Still open for task M1-02, which builds the streams.**
- The generator in this task is a stand-in (SplitMix64) behind two private functions, marked with a `TODO`. M1-02 adds the ChaCha8 crate, as its prompt says. No test pins a value the stand-in produces. *Done in task M1-02: the stand-in is gone.*
- Whether a rule's identity enters the derivation. §2 says "derived from the run seed"; the prompt of M1-02 says "from the run seed and the rule's seed offset". If only those two and the module's place in the chain enter, two rules with seed offset 0 and equal chains draw identical streams, and their losses fall on the same packet numbers. Proposed: the identity enters too. It is stable, because the host chooses it (Q32).

**Decision: as proposed, and a rule's identity enters the derivation.** A stream is derived from the run seed, the rule's identity, the rule's seed offset and the module's place in the chain, so two rules with equal chains and seed offsets draw different streams, and a rule that is removed and added again under the same identity starts its streams again. Task M1-02 builds it on ChaCha8 and removes the stand-in.

**Open for the maintainer: does a rule's identity enter the derivation?** The decision above took it in, and that part is Claude's addition, not the maintainer's. Two options:
- **The identity enters** (the code). Two rules with equal chains and seed offsets draw different streams. A run reproduces an earlier one only if the host gives each rule the same identity again, so a host that numbers rules by the order they were added must add them in the same order, and the scenario runner and the API must keep identities stable across runs (§6). Since §2 now says that the identity is an input, this is a statement about the host.
- **The identity does not enter.** A stream depends on the run seed, the seed offset and the place only, so a run reproduces whatever identities the host chooses. Two rules with equal chains and seed offset 0 then make the same decisions on the same packet numbers, unless the user gives them different seed offsets.

**What task M1-02 built.** The derivation is in one private function, `Stream::for_module` in `module.rs`. The ChaCha8 key is four little-endian 64-bit words: the run seed, the rule's identity, the seed offset, and the tag `badwire\x01`. The stream number of ChaCha8 is the module's place in the chain. `ModuleEnv` keys its stream with the seed alone and another tag, so no module test can draw an engine's stream by accident. One test, `the_derivation_of_a_module_stream_is_pinned`, pins the first numbers of two streams, so a change to the derivation is seen. Removing the identity is a change to that function and to the pinned values. §2's randomness bullet states the four inputs and the reproducibility condition.

### Q37. Who counts: the engine or each module?

**Spec text.** §13 prints `fn stats(&self) -> ModuleStats` and says "`ctx` gives the time, this module's PRNG stream, per-scope state, counters and queue". Q14 decided that `ModuleStats` is "one fixed struct with the counters of §8, in packets and bytes for each direction". §8: "Every engine decision is counted". The prompt of M1-03 asks for "counters through `stats`".

**The problem.** There are two ways for a counter to leave a module, `Module::stats` and the counters of `Ctx`, and nothing says which counter goes which way. A module also cannot keep `passed`, `dropped` and `held` exact. After `HoldUntil` it is not called again for the packet, so it never learns whether the engine released the packet at its time, released it early because the rule ended, dropped it at the memory cap or discarded it.

**Proposed answer.** The engine counts what a verdict shows, and what later happens to a held packet: `matched`, `passed`, `dropped`, `held` and the gauge `held_packets`, for each rule and each module. The counters are then exact whatever a module does, as fail-open is (Q31). A module reports through `Module::stats` only what the engine cannot see: from M2 on, `reordered` and `resets_sent`, for example. In a snapshot the engine adds what `Module::stats` returns to its own counts, field by field, for the fields it does not count itself (see Consequences). `Ctx::stats` lets a module read the counters the engine keeps for its scope; it cannot change them.

The meaning of each counter is in the documentation of `Counters`, and §8 gains it:
- For a module: `matched` is the packets that reached it, `passed` those it let go on, at once or after holding them, `dropped` those it dropped or that the engine dropped while the module held or wanted to hold them, and `held` the holds that began.
- For a rule: `matched` is the packets it claimed, `passed` those that left the chain for the wire, `dropped` those that were not sent, and `held` the sum over its modules.
- While no module adds packets, `matched` equals `passed` plus `dropped` plus `held_packets`. Task M1-02's conservation test can use this.
- `up` and `down` follow the direction the packet was captured in. A loopback packet counts as `up` until the flow table arrives.

**Consequences.**
- In M1 every field of `ModuleStats` is one the engine counts. `delay`, `loss` and `blackhole` therefore return `ModuleStats::default()` from `stats`. An earlier wording of M1-03's prompt asked for "counters through `stats`"; the prompt now says the same as this decision, and task M1-03 built the three modules so.
- A packet that bypasses its chain because the engine is behind counts as `matched` and `passed` for its rule, and one dropped under `overload: drop` as `matched` and `dropped`, as the note on the overload bypass below says; §8 says so. Where the bypass comes in the order of the packet path is open there.
- The engine ignores every field of what `Module::stats` returns that it counts itself. In M1 that is every field, so a snapshot takes nothing from `Module::stats` and the engine does not call it; a test gives a module that reports non-zero counters and checks that the snapshot shows the engine's counts only. The sentence above, "the engine adds what `Module::stats` returns to its own counts", applies only to fields that a later milestone adds and that only a module can count. The documentation of `Module::stats`, of `ModuleStats` and §8 say so.

**Alternatives.** Each module counts its own verdicts and the engine counts only for rules: nothing in the engine per module, but the counters are wrong for every held packet that does not leave at its deadline, and every module repeats the same counting.

**What the code does.** The types, and `Ctx::stats`. The engine of task M1-01 matched nothing, so every rule and module counter was zero; task M1-02 counts them. `ModuleStats` and `RuleStats` are `Clone` and not `Copy`, so that the histograms of §8 can join them later; `Count`, `Counters` and `Health` are `Copy`.

**Decision: as proposed.**

**Open for the maintainer: does the overload bypass come before or after rule matching?** This is a §10 matter. §10 says that above `overload_lag` "packets bypass the chain unmodified and `overload_bypass` counts them". Two readings:
- **Before matching.** Every packet that arrives while the engine is behind skips matching and is counted. It is the cheapest path when the engine is late, but `overload_bypass` then also counts traffic that no rule wanted, which had no chain to bypass.
- **After matching.** Matching still runs. A packet no rule claims passes as always and is not counted. A packet a rule claims bypasses that rule's chain: it passes unmodified at once, `overload_bypass` counts it, and it counts as `matched` and `passed` for the rule, so `matched = passed + dropped + held_packets` still holds; no module counter moves. Under `overload: drop` such a packet is dropped instead, `overload_dropped` counts it, and it counts as `matched` and `dropped` for the rule. `overload_bypass` then means "packets a rule should have impaired and did not".

The code of task M1-02 takes the second reading, in one place (`Engine::overload_fate`), so the first is a small change. An earlier form of this decision took the first; it was withdrawn before task M1-02 built either.

### Q38. Two counters §8 requires and does not name

**Spec text.** §10: "Held-packet memory cap reached: New packets for the full queue are tail-dropped and counted", and "`overload: drop` is the alternative". §8 lists the health counters, and neither of these is among them. `AGENTS.md`: metrics use the exact spelling of the spec.

**Proposed answer.** `held_cap_dropped` for packets tail-dropped at the cap; each is also counted as `dropped` for its rule and module. `overload_dropped` for packets dropped under `overload: drop`. Both are health counters: a value above zero is flagged in reports.

**What the code does.** `Health` has the two fields, with `overload_bypass`, `unparsed_passed` and `buffer_bypass`. §8 gains the two names. `held_packets` is a field of `RuleStats` and of `ModuleStats`; §8 names it as a gauge. No gauge shows the bytes held against the cap: §8 names none, and it can be added.

**Decision: as proposed.**

### Q39. Q6 asks `badwire-packet` to make its layout public

**Decision text.** Q6: "`badwire-core` depends on `badwire-packet`, `badwire-packet` makes its layout value public, and `Packet` stores it once."

**The problem.** `badwire_packet::packet::Layout` is private, and task M1-01 may touch only `crates/badwire-core`. Nothing in M1 needs what Q6 wanted a public layout for, which is to build a view of the packet again without validating: `delay`, `loss` and `blackhole` read no header, and rule matching needs only the version, the protocol, the addresses and the ports.

**Proposed answer.** Keep Q6 and move its second half to the first module that needs a view of the packet (M2: `corrupt`, `rewrite`). That task adds the public layout and the unvalidated constructor to `badwire-packet`, and `Packet` then stores that type.

**What the code does.** `badwire-core` depends on `badwire-packet`. `Engine::ingest` parses each packet once with `IpPacket::parse` and stores a private summary in `Packet`: IP version, protocol, transport kind, fragmentation, and the offsets of the transport header and of the payload. Nothing outside the crate can read it, so replacing it in M2 breaks no caller. `set_bytes`, `set_len` and the next `ingest` forget it. A packet that does not parse passes unmodified and `unparsed_passed` counts it. The engine parses every packet it is given, also when it has no rule; with no rule a backend diverts nothing.

One type of `badwire-packet` is public through `badwire-core`: `IpVersion`, re-exported for `Predicate::ip_version` (the smaller choices below). The re-export makes that enum part of `badwire-core`'s frozen interface, so a change to it in `badwire-packet` is an interface change of `badwire-core` and needs the same review.

**Decision: as proposed.**

### Q40. Who removes the "pass only" mark, and which counter counts such a packet?

This is a §10 matter.

**Spec text.** §3, Last spare: the capture thread "marks the packet 'pass only'. The engine never holds, queues or drops such a packet: it passes it unmodified at once, `buffer_bypass` counts it".

**The problem.** A mark that stays on a buffer makes every later packet in that buffer bypass the rules, unseen. A mark that is removed too early, by `set_bytes` when the backend fills the spare for example, lets the engine hold the packet in the host's last spare, and capture then stalls. The spec also does not say what counts a pass-only packet that does not parse.

**Proposed answer.** On the way in, only `Engine::ingest` removes the mark, and it always does. The host may set the mark before or after it fills the buffer. The engine reads the mark at `ingest` and nowhere else, and it hands no packet back with the mark on: `Outbox` clears it on every packet to send and every spent one. A module can call `mark_pass_only` on a packet it is lent, because the method is public for the host; that changes nothing. The engine looks at the mark before anything else: a marked packet is not parsed, is counted as `buffer_bypass` and by no other health counter, and is due at once. Task M1-02 keeps this check ahead of pause, overload and rule matching.

**What the code does.** As proposed: `Packet::mark_pass_only` is public and nothing public reads or clears the mark. §3 gains the sentences. One path is left to the host: if it marks a packet and never ingests it, after a failed receive or at shutdown for example, the mark stays on the buffer, and the next packet in it bypasses the rules and is counted. That errs on the side of passing traffic. The capture loop of M1 must ingest every packet it marks, or drop the buffer.

**Decision: as proposed.** This touches §10.

### Q41. Where do the engine's exemption list and `--allow-protected` go?

This is a §10 matter.

**Spec text.** §10, Blast-radius limits: "the engine lets no rule impair a packet that matches the exemption list, whatever the backend delivered. The one exception is a rule given `--allow-protected`".

**The problem.** The engine needs the list of exempted ports and, for each rule, whether it may override the list. Task M1-01 lists neither, and says the capture scope and the standalone host are not part of it. §13 puts "the protected-port exemptions of section 10" in M1.

**Proposed answer.** Both arrive with the standalone host of M1, as additions: a field of `EngineConfig` for the list and a field of `Rule` for the override. `EngineConfig` and `Rule` have public fields and a `Default`, so neither addition breaks a caller that builds the value with `..Default::default()`.

**What the code does.** Nothing but a `TODO(interface-questions Q41)` on `EngineConfig` and on `Rule`. The engine of task M1-01 impaired no packet; the engine of task M1-02 runs chains, and every test of it runs on the virtual clock. **Until the list exists, the engine has no second line of defence for the protected ports**, so no host may run rules from task M1-02 or M1-03 on live traffic before it does.

**Decision: as proposed, and the warning is binding: tasks M1-02 and M1-03 run rules only on the virtual clock and against `SimBackend`, and no host runs them on live traffic before the exemption list exists.** This touches §10.

### Q42. What range has `correlation`, and can settings be read back?

**Spec text.** §4: "Every probability accepts `correlation`, with the meaning it has in Linux netem." "Probabilities `2.5%` or `0.025`." Task M1-01: module settings "as a typed enum that validates its values".

**Proposed answer.**
- A probability and a correlation are fractions from 0 to 1, both ends included, as `f64`. Anything else, a NaN included, is refused with `ParamError::OutOfRange`, the error `set_param` gives for the same value. netem states a correlation in percent, from 0 to 100.
- `LossSettings::random(rate)` and `.with_correlation(correlation)` each check one value, so the caller knows which parameter was refused, as it does with `set_param(path, value)`. `ParamError` carries no path (Q14).
- `DelaySettings::constant(time)` takes any time, zero and the largest included.
- The settings have no getters. Nothing outside `badwire-core` reads a setting in M1: the modules are in the crate. `rule.get` and `rule.list` (M3) need them, and they are additions. The types have private fields, so a parameter added in M2 breaks no caller.
- `ModuleSettings` is not `#[non_exhaustive]` (Q30): a new module must fail to compile wherever settings are matched.

**What the code does.** As proposed. `LossSettings` is `Eq`, which a NaN would make unsound; the type cannot hold one. A negative zero is stored as zero.

**Decision: as proposed.**

### Q43. How does a chain entry become a module, and how is the engine tested before the modules exist?

**Task text.** M1-02 tests "using a test-only module", may not add `delay`, `loss` or `blackhole`, and may change no public signature. M1-03 writes the three modules "each as a `Module` behind the settings of M1-01".

**The problem.** `Rule::chain` is a `Vec<ModuleSettings>`, and `ModuleSettings` is a closed enum of the three modules. Nothing public turns an entry into a `Module`, and nothing public puts another `Module` into a chain. That is intended: a public way to add any `Module` to a rule would be one more frozen interface, and M1 has no user for it. But it leaves two things unsaid for M1-02.

**Proposed answer.**
- The engine builds a module from each entry when the rule is added, in a private factory. Task M1-02 writes the factory and task M1-03 the three modules behind it.
- M1-02 puts its test-only module into a chain through a hook that is private to the crate and compiled for tests only, a way to add a rule with the module instances given, for example. Its unit and property tests therefore live inside `crates/badwire-core/src`, not in `tests/`. No public signature changes.
- Until M1-03, the factory gives each of the three entries a private module that passes every packet, marked with a `TODO`, and a test says so. M1-03 replaces the three and that test. Refusing such a rule instead would need a new `EngineError`, which is a public change, and would be removed again one task later.
- The private parts that Q36 and Q37 speak of do not exist yet, and M1-02 adds them, all `pub(crate)` or private: a constructor of `Ctx` from separately borrowed parts, the visibility of the stream type, and the place where the engine keeps each module instance's stream and each scope instance's counters.

**What the code does.** Nothing: the engine of M1-01 keeps the chain as settings and builds no module.

*Task M1-03:* the factory builds `delay`, `loss` and `blackhole` (`crate::modules`), the pass-through module is gone, and `the_factory_builds_the_module_each_entry_names` replaces the test that named it.

**Decision: as proposed.**

### Smaller choices of task M1-01

| Point | What the code does | Belongs to |
| --- | --- | --- |
| Which commands advance the generation | `RuleAdd`, `RuleRemove` and `StopAll`, each by one; `StopAll` also when the engine has no rule, as the M0 draft did. `Pause`, `Resume` and `ReleaseHeld` do not: they change no rule. The count saturates | Q15 |
| A batch that names one rule twice | Each command is validated against the rules as the earlier commands of the batch leave them. Remove and add again is valid; add twice is refused, and nothing is applied | Q15 |
| The error of a refused batch | That of its first command that does not validate. It names the rule, not the position in the batch | Q15 |
| A snapshot that allocates | `snapshot` reuses the buffers of the value it is given. It allocates only when the engine has more rules or modules than that value ever held, so each of the host's two values allocates when it is first filled. §2's comment on `snapshot` says so; it said "Allocates nothing" | Q27 |
| The shape of `Stats` | Private fields. `health()`, `rules()` in checking order, and `modules(n)` for the rule at place `n` of `rules()`, over flat lists, so that filling it never frees a buffer. `RuleStats` holds counters only, so two entries compare by what they count | Q27 |
| How a command's packets leave | `apply` takes no `Outbox`. What a command releases is due at once, what it discards is spent, and both leave through the next `poll`; `next_deadline` is then not in the future. Before the system suspends the host polls after `Pause`. §2 (Commands) says so; task M1-02 builds it | Q15, Q29, Q31 |
| `Outbox::drain_*` | `impl Iterator`, as parked above | Q28 |
| A layout after the packet changes | `set_bytes` and `set_len` forget it; `bytes_mut` keeps it, since the length is the same. The layout describes the packet as captured and serves rule matching, which runs before any module; whatever reads it after a module has run checks what it reads | Q6 |
| `IpVersion` | `badwire-core` re-exports `badwire_packet::IpVersion` for `Predicate::ip_version`, which makes it part of `badwire-core`'s frozen interface (Q39) | Q6 |
| Where `scope` and a module's own `direction` arrive | The milestone table of §13 does not say. The documentation of `Rule` says M2, with the first module that keeps state for each scope | Q14 |

### Not verified in task M1-01

- The commit gate ran on Windows only. No code of this task is behind `cfg(windows)`; CI runs the Linux build.
- `badwire-core` was built as `no_std` for the host target, not for a target that has no `std` at all.
- `MAX_PACKET_LEN` against the pinned WinDivert release (Q5) and the default of `overload_lag` against a baseline (Q29) need the driver; their `TODO`s stay.
- Nothing measures the cost of parsing at `ingest`. Q6's figures are estimates until M1's baseline.
- Whether every packet WinDivert delivers parses. If a large segment arrives with an IP length field that does not state its real length (§3, Large segments), `badwire-packet` refuses it, and it would pass unimpaired as `unparsed_passed`. Only the VM can show this; M1's VM tests should read that counter.
- That a refilled snapshot allocates nothing is shown by the buffers staying where they are and as large as they were, not by counting allocations: a counting allocator needs `unsafe` code, which `badwire-core` forbids.
- The generator behind `Ctx::random_u64` is not ChaCha8 until task M1-02 replaces it (Q36). `AGENTS.md` allows no other source of randomness, so the stand-in must not outlive that task.

---

## Questions from M1's engine core (task M1-02)

Task M1-02 built the engine core behind the interfaces of task M1-01: the rule table, the chain, the scheduler of held packets, the ChaCha8 streams, what each control change does to held packets, the held-packet cap, the overload rule, the statistics and the factory of Q43. It met eight places where the spec is silent. None of the eight changes a public signature. Three more, Q52 to Q54, came out of the reviews of the task: Q52 adds two methods to `Ctx`, Q53 touches §10, and Q54 has no answer in the code. Each has a proposed answer and no decision: they are **open for the maintainer**. Where the answer is behaviour, §2, §8 or §10 says the same, and where it touches the fail-open rules of §10 the code takes the form that passes more traffic.

The task changed the public interface in three ways, all for human review: `Ctx` gained `arrived` and `arrived_at` (Q52); `Reply` and `EngineError` are no longer `Copy` (its own commit, asked for in review, so that a variant that owns memory can join either type later), and `Engine` is no longer `Sync`, because it now holds `Box<dyn Module>` and §13 declares `Module: Send` only. Nothing in the workspace copied either type or needed `Engine: Sync`. Q44, Q45, Q47 and Q53 touch §10, as do the overload reading of Q37 and the open layer of Q34 above.

| # | Question | Proposed answer | §10 |
| --- | --- | --- | --- |
| Q44 | What does `Verdict::Queued` do before the queues exist? | It passes, as `Pass` | Yes |
| Q45 | While the engine is paused, are packets counted, and do module timers run? | No to both | Yes |
| Q46 | What does a hold until a time that is not after `now` do? | It holds nothing: the packet continues at once | No |
| Q47 | Several commands of one batch end the same held packet | The first decides; everything leaves in one capture order | Yes |
| Q48 | A module asks for a wake-up at or before the time of the call that fires it | It runs at the next `poll` | No |
| Q49 | An `overload_lag` of zero | Any lag puts the engine behind and nothing brings it back; documented, not refused | No |
| Q50 | How are the packets a module adds counted, and how are they numbered? | Duplicates run the rest of the chain and count as they go; forged packets count nowhere; both keep the number the module gave them until M2 | No |
| Q51 | Which packets does the lag measurement see? | Every packet that is not "pass only", claimed or not, paused or not | No |
| Q52 | From which time does a module count a hold? | From the packet's arrival at the module, which `Ctx` now gives: the capture time, or the end of the hold before it | No |
| Q53 | Does the cap refuse a hold whose time has already come? | No: a packet held again in a late `poll` until a time not after `now` leaves in that poll, whatever the cap | Yes |
| Q54 | Does the order in which a module sees packets depend on when the host polls? | It does today. No answer taken: settle it with the host loop | No |

### Q44. What does `Verdict::Queued` do before the queues exist?

**Spec text.** §2, Packet path: "queued packets enter the queue the engine keeps for that module and scope". Q10 decided that the queue methods of `Ctx` arrive with the first queueing module in M2.

**The problem.** In M1 a module can return `Queued`, but nothing can ever release the packet: `Ctx` has no method for it. Holding it would keep it until the rule ends.

**Proposed answer.** Until the queues exist, `Queued` is taken as `Pass`: the packet continues at once and the module's `passed` counts it. No module of M1 returns it. This passes traffic that a stuck queue would keep.

**What the code does.** As proposed, with a `TODO(interface-questions Q10)` at the verdict, and a test (`queued_passes_on_until_modules_can_release_from_a_queue`). The documentation of `Engine` and §2, Packet path, step 4 say so.

### Q45. While the engine is paused, are packets counted, and do module timers run?

**Spec text.** §2: "`Pause`: every packet passes unmodified, held packets are released at once in order, and rules, their state and their `ttl` stay."

**The problem.** The spec does not say whether a packet that passes during a pause counts as `matched` for the rule that would have claimed it, nor whether the wake-ups modules asked for still run.

**Proposed answer.** A paused engine does not match: a packet passes and counts for no rule and no module, and pausing adds no counter of its own, since the pause was asked for. The checks ahead of the pause still count: a "pass only" packet as `buffer_bypass`, one that does not parse as `unparsed_passed`. A module's wake-up does not run while paused, and `next_deadline` leaves it out, so a paused engine wakes the host only for packets; the wake-ups that came due run at the first `poll` after `Resume`. Counting paused packets as matched would make `matched` say a rule saw traffic it did not impair. Running timers while paused would let a module send forged packets, or (from M2) release queued ones, while the user asked it to stop.

**What the code does.** As proposed, with tests (`no_timer_runs_while_paused` and the pause tests of item 5). §2's `Pause` bullet says both.

### Q46. What does a hold until a time that is not after `now` do?

**Spec text.** §2, Packet path: "Held packets enter a min-heap keyed by release time."

**The problem.** A `delay` of zero, or a deadline computed from a capture time far in the past, asks for a hold that is already over.

**Proposed answer.** It holds nothing: the packet continues at the next module at once, the module's `passed` counts it, and `held` does not. It takes no room under the cap and cannot be tail-dropped there.

A packet that resumes from a hold during a late `poll` is on its own course at the deadline it resumed at. A later module's hold is compared with that deadline, not with `now`: a hold after it holds the packet again, even if it is not after `now`, and the poll hands the packet out in its place among the others. Comparing with `now` would send it at once, ahead of packets due before its new deadline.

**What the code does.** As proposed, with tests (`a_hold_that_is_already_over_holds_nothing`, `a_packet_held_again_in_a_late_poll_leaves_in_its_place`). §2, Packet path, step 4 says so.

### Q47. Several commands of one batch end the same held packet

This is a §10 matter.

**Spec text.** §2: a batch is "applied whole or not at all". §10: a rule's held packets are released "at once, in order"; "With `--discard` the packets are dropped instead".

**The problem.** In one batch, `RuleRemove(1)` and then `StopAll { discard: true }` both end the holds of rule 1: one releases them, the other discards them. And if each command released its packets in its own capture order, the packets of one batch would leave in two runs, not one order.

**Proposed answer.** The first command of the batch that ends a hold decides whether that packet is released or discarded. Every packet the batch lets go of leaves in one capture order, after the whole batch is applied. This follows the order the user wrote, and in the example passes the packets of rule 1.

**What the code does.** As proposed. The engine records each command's decision for each rule and the decision for all held packets, keeps the first, and ends the holds once, at the end of `apply`. Tests: `in_a_batch_the_first_command_that_ends_a_hold_decides`, `a_batch_lets_go_of_the_packets_of_several_rules_in_one_capture_order`, and the property test of conservation across commands. §2 (Commands, `Batch`) says so.

### Q48. A module asks for a wake-up at or before the time of the call that fires it

**Spec text.** §13: "`ctx` gives the time ...". Q12 decided that a module asks for a deadline with `ctx.wake_at` and the engine keeps one pending deadline for each module and scope instance. The documentation of `Ctx::wake_at` (task M1-01) keeps the earliest of several requests in one call.

**The problem.** A module whose `on_timer` asks again for `now`, or an earlier time, would be called again in the same `poll`, and again, without end.

**Proposed answer.** The timers due at the start of a `poll` are collected first; a wake-up asked for during that `poll` for a time not after `now` runs at the next `poll`, and `next_deadline` reports it as due. Of a pending deadline and a new request the earlier is kept, as `Ctx::wake_at` already says; a module asks again from `on_timer` for a later one.

**What the code does.** As proposed, with tests (`a_timer_that_asks_for_now_runs_at_the_next_poll_and_not_in_a_loop`, `a_module_has_one_pending_deadline_and_the_earliest_wins`, `stale_deadlines_do_not_pile_up`). §2, Packet path, step 4 says so.

### Q49. An `overload_lag` of zero

**Spec text.** §10: "Above `overload_lag` ... the engine returns to normal when the lag falls below half the threshold."

**The problem.** With a threshold of zero, any lag above zero puts the engine behind, and no lag is below zero, so it never returns to normal.

**Proposed answer.** Take the rule as written and document it: zero suits tests only. Refusing it would need an error from `Engine::new`, which returns no `Result`. Under the default policy a stuck "behind" passes traffic. **Under `overload: drop` it drops every packet a rule claims, for good**, which is a §10 matter: the user chose both settings, but the maintainer may prefer that zero means "never behind", or that the host refuses zero. The code takes the rule as written.

**What the code does.** As proposed: the documentation of `EngineConfig::overload_lag` and §10 say so, and the comparison is exact (`2 * lag < threshold`) so that an odd threshold loses no half nanosecond. Tests: `an_overload_lag_of_zero_puts_the_engine_behind_at_the_first_lag_and_for_good`, under both policies, and `half_of_an_odd_overload_lag_loses_no_half_nanosecond`. A lag of exactly zero does not put the engine behind.

**Also seen in review.** One `now` far ahead of the real time has the same effect at any threshold: time never runs backwards in the engine (§2), so every later packet measures a huge lag and the engine stays behind. Under the default policy that passes traffic; under `overload: drop` it drops every claimed packet. The Rust review proposes that a lag of zero always counts as caught up, or that a threshold of zero means "never behind". Neither is taken: both change §10's rule.

### Q50. How are the packets a module adds counted, and how are they numbered?

**Spec text.** §2, Packet path: "A packet a module lets go, after a hold, from its queue or as a duplicate, continues at the next module. A forged packet carries a 'forged' mark and goes straight to the wire." §8: "While no module adds packets of its own, `matched` equals `passed` plus `dropped` plus `held_packets`."

**The problem.** No module of M1 emits, but the engine must do something with `Emit` and `Replace`.

**Proposed answer.**
- `Emit`: the original counts as `passed` for the module and continues. Each extra packet marked forged goes to the wire at once and is counted nowhere. Each other one is a duplicate: it continues at the next module, counts at each later module like any packet, and as `passed` or `dropped` for the rule at the end. It is not counted as `matched` for the rule, so the identity of §8 no longer holds, as §8 allows.
- `Replace`: the original counts as `dropped` for the module and the rule, its buffer is spent, and the replacements are marked forged and go to the wire.
- The extra packets keep the sequence number the module gave them. Q4 and Q28 decided that they come from the engine's reserve and are numbered by the engine from M2 on; the `TODO(interface-questions Q4, Q28)` stays at the verdict.

**What the code does.** As proposed, with tests (`emit_sends_forged_copies_at_once_and_runs_duplicates_on` and `replace_drops_the_packet_and_sends_the_forged_ones`, which check the counts of the rule and of each module). §8 says how such packets are counted. The counter of §2 for an empty reserve ("a counter says so") arrives with the reserve.

### Q51. Which packets does the lag measurement see?

**Spec text.** §10: "The engine measures its lag at ingest as the current time minus the capture time."

**The problem.** Whether the packets that no rule claims, that do not parse, or that arrive while paused move the measurement.

**Proposed answer.** Every packet except a "pass only" one is measured, before it is parsed: the lag is a property of the capture path, not of the rules. A "pass only" packet is not measured, because Q40 puts its check ahead of everything. A capture time after `now` is a lag of zero.

**What the code does.** As proposed, with tests (`a_capture_time_after_now_is_no_lag`, `the_pass_only_mark_comes_before_pause_overload_and_rules`, the overload tests of item 6). §10's row "Engine falls behind" says so, with the threshold of zero of Q49.

### Q52. From which time does a module count a hold?

**Spec text.** §2, Time: "`now` is the time of the call. [...] A delay runs from the capture timestamp." §3: "Delay is measured from capture, not from when user mode ran." §2, Packet path, step 4, as Q46 left it: for a packet that resumes during a late `poll`, "the time that counts is the deadline it resumed at".

**The problem.** After Q46 the engine and a module read different clocks. The engine compares a resumed packet's next hold with the deadline it resumed at; the module read only `ctx.now()`, the time of the call. The follow-up review of the scheduler found the consequences:

- A module that returned `HoldUntil(ctx.now() + d)` added the lateness of the poll to its delay, so the output of a chain depended on when the host called.
- A module had no time to count from that gave both "a delay runs from the capture timestamp" and two delays in a chain that add up. The capture time is right for the first hold and wrong after one: a second delay counted from it ends at the later of the two deadlines, not at their sum. `ctx.now()` is wrong for the first hold.

**Alternatives.**

1. `ctx.now()` becomes the packet's own time during a late poll. One clock, and no new method. But a module would then see `now` run backwards from one call to the next (a packet ingested at 100, then a packet resumed at 90 in a poll at 200), and a delay still could not run from the capture time.
2. Leave the split and document it. Every delay in a chain after a hold then depends on the host's timer.
3. `Ctx` gives both times: `now`, the time of the call, and `arrived`, the time the packet reached the module on its own course.

**Proposed answer.** The third. `ctx.arrived()` is the packet's capture time, at most `now`, until a module asks for a hold. A hold moves it to the time the hold ended:

- a hold the engine kept moves it to the deadline the packet resumed at, however late the poll;
- a hold that was already over when the module asked for it (Q46) moves it to the time the hold named. Without this, a packet the engine first sees after its first delay has ended would count its second delay from the capture time again, and the release time would depend on how late the host called `ingest`. The independent review of this question found that case.

A module that passes a packet on moves no time. A duplicate starts from the arrival of the packet it copies. In `on_timer`, which is for no packet, it is `now`. A module that holds for a duration returns `HoldUntil(ctx.arrived() + d)`. `ctx.now()` stays the time of the call and never runs backwards.

The engine's comparison is unchanged: at ingest a hold is compared with `now`, so a hold counted from a capture time long past holds nothing (Q46), and a resumed packet's hold is compared with the deadline it resumed at. So `HoldUntil(ctx.now())` in a late poll still holds the packet again, until that same poll hands it out in its place; that is §2's text and not a fault.

**Consequences.** Two methods are added to `Ctx`: `arrived`, and `arrived_at` for a module's own tests, which have no engine. No signature of `Module` or `Verdict` changes. Through any chain of holds counted from the arrival, a packet leaves at the same time whether the host calls on time or late, unless that time has passed by then, and then it leaves at once; the golden traces need this. A module that counts from `ctx.now()` still adds the lateness; the documentation of `Ctx::now` says so. The capture time a module reads through `ctx.arrived()` is clamped to `now`; `meta().captured_at` stays as the backend gave it.

**Not decided here.** What `arrived` is for a packet a module releases from its queue. The queues arrive in M2 (Q10, Q44), and the answer is needed with them.

**What the code does.** As proposed, with tests, each of which fails without the line it covers:

- `a_hold_counted_from_arrival_runs_from_the_capture_time`, `a_hold_from_a_capture_time_long_past_holds_nothing`;
- `holds_counted_from_arrival_add_up_when_the_host_polls_on_time`, `holds_counted_from_arrival_add_up_however_late_the_poll`, `holds_counted_from_arrival_add_up_however_late_the_ingest`;
- `a_duplicate_arrives_when_its_original_did`, `a_duplicate_made_after_a_hold_that_was_over_arrives_when_its_original_did`, `a_duplicate_made_in_a_late_poll_arrives_when_its_original_resumed`;
- `the_clock_a_module_reads_is_the_time_of_the_call_in_a_late_poll_too`, and in `module.rs` `a_context_outside_an_engine_arrives_at_its_own_time_unless_told`.

The property tests use it too: `props.rs` draws `Act::HoldFromArrival` among its acts, so the properties' deadline and order checks cover holds counted from the arrival. §2, Packet path, step 4 says what is proposed. This is an addition to the Engine contract made after the task's own reviews: **for the maintainer**.

### Q53. Does the held-packet cap refuse a hold whose time has already come?

**Spec text.** §10: "Held-packet memory cap reached | New packets for the full queue are tail-dropped and counted."

**The problem.** A packet that resumes from a hold during a late `poll` and is held again (Q46) went through the cap as any hold does. The room it took was given back when it resumed, so the cap refused it only when the packet had grown or a module had made duplicates of it. It was then dropped, although its new deadline had already passed and it would have left in that same poll. That drops traffic the user did not ask to lose, for a hold that takes no room beyond the call.

**Alternatives.**

1. Leave it: the cap is the cap. Simple, and it drops such a packet.
2. Pass the packet at once when the cap refuses it. Nothing is dropped, but it leaves ahead of packets due before it.
3. The cap does not refuse a hold that is not after `now`. The packet is held, takes its place among the others, and leaves in the same poll.

**Proposed answer.** The third. Such a hold exists only inside one `poll`, and the bytes it counts are given back before the call returns, so the cap still bounds what is held from one call to the next. A hold that is still to run (after `now`) is refused at the cap as before, also for a packet that has just resumed.

**Consequences.** Within one late `poll` the count of held bytes can pass the cap for the length of the call. The packets that do so were already in memory. This is §10: **for the maintainer**.

**What the code does.** As proposed, with tests (`the_cap_refuses_no_hold_that_is_over_by_the_time_of_a_late_poll`, which also checks that the room is given back exactly, and `the_cap_refuses_a_hold_that_is_still_to_run_after_a_resume`). §10's row "Held-packet memory cap reached" says so.

### Q54. Does the order in which a module sees packets depend on when the host polls?

**Spec text.** §2: "The same seed and packet order give the same decisions."

**The problem.** `ingest` does not first resume the held packets whose deadline has passed. Take a chain of two modules where the first holds packet A until 100 and passes packet B, ingested at 150. If the host polls at 100, the second module sees A and then B. If it polls only at 200, it sees B and then A, draws from its stream in the other order, and reads an arrival of 150 and then of 100. So a module that comes after a hold makes the same decisions only for the same sequence of calls with the same times. On a real host, when `poll` runs between two calls of `ingest` depends on the scheduler of the operating system. The independent Rust review of the task found this.

**Alternatives.**

1. Leave it, and say what a seed reproduces: the decisions of a run are those of its sequence of calls and times. The virtual clock and the golden traces give that sequence exactly. A run on live traffic is then reproduced in distribution, not packet for packet, which is already so for another reason: a packet's `now` is when the host ran, and packets arrive in batches.
2. The engine catches up at the start of `ingest` and `apply`: it runs every hold and wake-up that is due before the new packet, into the queue of due packets. One look at two heaps for each packet. The order then no longer depends on when the host polled, only on the times it passed.
3. The host's duty: its loop polls before it ingests whenever `next_deadline` is not after `now`. The engine stays as it is, and a host that forgets changes the order.

**Proposed answer.** None is taken: the code does what the first describes, and no spec text was changed. The second and third both belong with the host loop, which this part of M1 does not build. **Open for the maintainer**, to settle before the host loop is written.

### Smaller choices of task M1-02

| Point | What the code does | Belongs to |
| --- | --- | --- |
| The order of packets a command lets go | Capture time (clamped to the time of ingest), then sequence number, then the order the holds began, which separates duplicates that share a number. This is §10's "in order" | §10 |
| What a packet released early does | It skips the rest of its chain and leaves at once. It counts as `passed` for its module and its rule; discarded, as `dropped` for both. A packet whose rule no longer exists after the command (`StopAll`) is counted for no rule, since the rule's counters went with it | Q37 |
| Equal times in one `poll` | Packets that had left their chain first, then held packets, then module wake-ups. §2, Packet path, step 4 says so | §2 |
| Which timer entry is valid | Each module keeps the order number of the one entry that stands for its pending deadline. An entry left from a replaced request is stale even when the module later asks for the same time again, so a timer never runs twice in one poll. Test: `a_replaced_deadline_asked_for_again_runs_once` | Q12, Q48 |
| When a duplicate runs | A duplicate that `Emit` makes runs the rest of the chain after the packet it copies has left the chain, been dropped or been held, and several duplicates run in the order the module gave them. This fixes the order of the draws of later modules and the order of the output | §2, Q50 |
| `Reply` and `EngineError` | No longer `Copy`; still `Clone`, `Debug`, `PartialEq` and `Eq`. An interface change, for human review | Q15 |
| A module sees the capture time as captured | The engine clamps a capture time after `now` for its own use only; `meta().captured_at` stays as the backend gave it. A module that runs a delay from the capture time (§2, Time) reads `ctx.arrived()`, which is clamped (Q52) | §2, Q52 |
| A hold refused at the cap | `dropped` for the module and the rule and `held_cap_dropped`; `held` does not count it. The cap compares the sum of the buffer capacities of the held packets with `held_cap_bytes`; a hold that would take the sum above it is refused | Q38, §10 |
| How the rules are kept | A sorted map from identity to a slot, a list of slots in checking order rebuilt once for each call to `apply`, and an instance number for each rule added, which orders equal priorities and tells a held packet or a wake-up of a removed rule from those of a rule added again under its identity. No hash map: Q9's hasher still waits for the flow table | Q32, Q33 |
| Stale wake-ups | A removed rule's wake-ups stay in the timer heap and are skipped; the heap is compacted when it holds more than twice the valid ones plus 64 | Q12 |
| `Engine` is `Send` and not `Sync` | `Box<dyn Module>` is `Send` only, as §13 declares `Module: Send`. One thread owns the engine. Nothing in the workspace needs `Sync` | §2 |
| `LossSettings` | Crate-private checked setters and getters for rate and correlation, for M1-03's `loss` and a live parameter change | Q42 |
| `Packet::recycle` | A crate-private method that clears the number, the marks and the layout, for the reserve of Q4 | Q4 |

### Dependencies added in task M1-02

| Crate | Where | Why | License |
| --- | --- | --- | --- |
| `chacha20` 0.10.2, `default-features = false`, feature `rng` | `badwire-core` | ChaCha8 for the module streams (§2). `no_std`; the stream cipher part is not built. It brings `rand_core` 0.10.1, `cfg-if` 1.0.5 and, on x86 only, `cpufeatures` 0.3.2, which picks a SIMD backend with the `cpuid` instruction and caches the answer in a static; it makes no OS call. All four were already in `Cargo.lock` | MIT OR Apache-2.0 (all four) |
| `proptest` 1, `default-features = false`, feature `std` | `badwire-core`, dev only | The property tests of the engine; already in `Cargo.lock` | MIT OR Apache-2.0 |

### Not verified in task M1-02

- That nothing on the packet path allocates once warm is shown by the engine's containers keeping their capacity and their buffers' addresses over 100,000 packets after a warm-up, not by counting allocations: a counting allocator needs `unsafe` code, which `badwire-core` forbids. The check does not see an allocation that is freed within the same call, nor allocations inside a module, and the pass-through modules of the factory allocate nothing. *Task M1-03:* the pass-through modules are gone; `the_real_modules_do_not_grow_the_packet_path_once_warm` runs the same check over `delay`, `loss` and `blackhole`.
- Each SIMD backend of `chacha20` gives the same numbers: one test pins the first numbers of two streams, which shows it for the backend this machine picks and the one CI's machines pick, not for every backend.
- No rule ran on live traffic, and none may until the exemption list of Q41 exists. Nothing was run in the VM.
- No cost was measured. The costs in the documentation of `Engine` are by construction.
- The property `packets_are_conserved_and_never_leave_early` exempts from its deadline and order checks every packet ingested before a command that can end a hold, the removal of any rule included, since the test host does not track which rule claimed a packet. The unit tests of item 5 check the released packets exactly.
- The property tests leave out `Emit` and `Replace`, which add packets, and a rule added inside a batch gets no test modules there, so it never holds. Duplicates, the engine's queue of them and rules added in a batch have unit tests only. After every step the properties do check that the bytes counted against the held-packet cap equal the bytes the held packets take.
- `the_packet_path_does_not_grow_once_warm` polls on time at every step and uses no `Emit`, no late poll, no command and no overload.
- The commit gate ran on Windows only; CI runs the Linux build.

---

## Questions from M1's modules (task M1-03)

Task M1-03 built the three modules of M1 behind the factory of Q43: `delay` with a constant `time`, random `loss` and `blackhole`. No public signature changed and no public item was added: the modules are private to `badwire-core`, and a host names them through `ModuleSettings`. The questions below are **open for the maintainer**. None touches §10.

| # | Question | Proposed answer | §10 |
| --- | --- | --- | --- |
| Q55 | No command reaches `Module::set_param` in M1 | A command arrives with the API's `rule.set_param` (M3); a change applies from the next packet, and held packets keep their deadlines | No |
| Q56 | What does `correlation` do in random `loss`? | netem's mixing of each draw with the value before, which the code builds; it does not keep the rate, and the alternative keeps it | No |
| Q57 | Which VM test covers `blackhole`? | None is assigned in §12's catalog; add one before the module can be done | No |

No module is done. Section 4's definition of done has five items, and this task could meet three of them:

| Item of §4 | `delay` | `loss` (random) | `blackhole` |
| --- | --- | --- | --- |
| Deterministic unit tests with the virtual clock | Met | Met | Met |
| Statistical property test over at least 100,000 packets with a fixed seed | Met | Met, for the rate at `correlation` 0; with a correlation the tests check the formula, not a rate (Q56) | Met as an exact count: the module has no randomness |
| Golden-trace test | Met | Met, at `correlation` 0.25, so it changes with Q56 | Met |
| VM test with `badwire-probe` | Open: T-DELAY-1 | Open: T-LOSS-1 | Open: no test is assigned (Q57) |
| Schema, CLI flag, Lua binding and reference page | Open | Open | Open |

### Q55. No command reaches `Module::set_param` in M1

**Spec text.** §4: "Every parameter can be changed while packets flow." §7 lists `rule.set_param` among the API's methods, and §9: "Live edits are sent as `rule.set_param`". §13 prints `fn set_param(&mut self, path: &str, value: &Value) -> Result<(), ParamError>`. M1's minimal API is `hello`, `rule.add`, `rule.remove` and `stats.snapshot` (§13, the M1 row). Task M1-03 asks each module for "a live parameter change through `set_param`" and a test of "a parameter change while packets are held".

**The problem.** `Command` has no variant that calls `set_param`, and the task may add none (it would be a public change). So in M1 a module's `set_param` is reached only by the module's own tests. The spec also does not say what a change does to the packets a module has already asked the engine to hold.

**Proposed answer.**
- The command arrives with `rule.set_param` (M3), as a variant of `Command` that names the rule, the module's place in the chain and the path. It is an interface change, for review then. Like every command it is applied between two calls, so it takes effect between packets (§2).
- A change applies from the next packet that reaches the module. A packet already held keeps the deadline it was given: the engine holds it, not the module, and a module cannot reach it. A `delay` shortened from 100 ms to 10 ms therefore lets a packet captured after the change leave before one captured before it. §4 gives `delay` a `keep_order` that is true by default ("jitter never reorders a flow"); it arrives in M2, and with it the maintainer must say whether a live change may reorder a flow while `keep_order` is true, or whether the new time waits behind the packets held.
- Whether the change advances the generation is for M3 to say with the command.

**What the code does.** `delay` takes `time` (a `Value::Duration`), `loss` takes `rate` and `correlation` (each a `Value::Number`), and `blackhole` takes nothing; a wrong kind of value is `ParamError::WrongType`, an unknown path `UnknownPath`, a value out of range `OutOfRange`, and a refused change leaves the module as it was. The engine's tests reach a module through a hook compiled for tests only, `Engine::set_param_with`, as they reach a chain through `add_rule_with` (Q43). Test: `a_change_of_time_while_packets_are_held_applies_to_the_next_packets_only`.

### Q56. What does `correlation` do in random `loss`?

**Spec text.** §4, Behaviour common to all modules: "Every probability accepts `correlation`, with the meaning it has in Linux netem." §4: "Parameter names and model definitions follow tc-netem wherever netem has an equivalent, so existing netem settings carry over." §4, Loss, before this task: "`loss` (random) | Drops each packet independently | `rate`, `correlation`". §11: "Loss accuracy, random model | Observed rate within 4 standard errors of the configured rate over 100,000 packets". Task M1-03: "each packet is dropped with probability `rate`; `correlation` has the meaning it has in netem. State the formula".

**Where the formula comes from.** The task allowed one web page, the tc-netem manual page (man7.org, iproute2, page dated 25 November 2011, fetched on 19 December 2026). It gives no formula. What it says: correlation "is set by specifying a percent of how much the previous delay will impact the current random value"; for loss, an "optional correlation may also be added. This causes the random number generator to be less random and can be used to emulate packet burst losses"; for `loss 0.3% 25%`, "This will cause 0.3% of packets to be lost, and each successive probability depends is biased by 25% of the previous one" (the page's wording); for the random model in its options, "Each packet loss is independent"; nothing on that version of the page calls loss correlation deprecated or faulty (older versions do, see below); and "This isn't a true statistical correlation, but an approximation." The formula below is netem's correlated generator, `get_crandom` in the kernel's `net/sched/sch_netem.c`. The task, which was allowed the manual page only, wrote it down as recalled. After the task, the session that coordinates these tasks had the kernel's source fetched (the `master` branch, 19 December 2026) and checked the formula against it. The source has these two lines: `answer = (value * ((1ull<<32) - rho) + state->last * rho) >> 32;` in `get_crandom`, and `return q->loss && q->loss >= get_crandom(&q->loss_cor, &q->prng);` for the random model in `loss_event`. With no correlation `get_crandom` returns a plain draw. The check did not read how `rho` and `last` are set up.

```text
value = next random 32-bit number
answer = (value * (2^32 - rho) + last * rho) >> 32    (rho is the correlation scaled to 32 bits, plus 1)
last = answer
drop when loss >= answer                               (loss is the rate scaled to 32 bits; never when it is 0)
```

In fractions: `x(n) = (1 - c) u(n) + c x(n - 1)`, and the packet is dropped when `x(n)` is at most the rate.

**What older versions of the manual page say.** The page above is the current one. The same page as Debian ships it for iproute2 5.10 (bullseye) and 6.1 (bookworm), read on 19 December 2026 after the task, says under `loss random`: "It is also possible to add a correlation, but this option is now deprecated due to the noticed bad behavior." The page for iproute2 7.3 (Debian unstable) no longer has that sentence. So netem's own documentation called this option deprecated for years, for the behaviour described next, and has since dropped the warning without a change to the formula that this check could see.

**The problem.** That mixing does not keep the rate. The mixed values crowd towards one half: their mean stays one half but their spread shrinks as `c` grows. A rate below one half is therefore met less often than `rate` says, and one above it more often. A simulation of the formula in floating point (Python, 200,000 packets for each pair, one fixed seed) gave:

| rate | c = 0 | c = 0.25 | c = 0.5 | c = 0.9 |
| --- | --- | --- | --- | --- |
| 1% | 1.00% | 0.00% | 0.00% | 0.00% |
| 5% | 4.99% | 0.19% | 0.00% | 0.00% |
| 30% | 30.1% | 23.5% | 12.9% | 0.10% |

So netem's own example, `loss 0.3% 25%`, drops almost nothing. The spec's three sentences then disagree: "the meaning it has in netem" and "netem settings carry over" ask for this formula; "each packet is dropped with probability `rate`" (the task) and §11's accuracy target, read for any correlation, ask for a model that keeps the rate.

**Alternatives.**
1. **netem's mixing** (the code). Settings behave as they do under netem, bias included. `rate` is the drop probability only at `correlation` 0, which is how T-LOSS-1 runs it.
2. **A two-state model that keeps the rate**: after a drop the next packet is dropped with probability `rate + c (1 - rate)`, after a pass with probability `rate (1 - c)`. The share dropped is `rate` for every `c`, the lag-1 correlation of successive decisions is exactly `c`, and the mean burst length is `1 / ((1 - rate)(1 - c))`. It is not netem's formula, so a netem setting with a correlation gives other numbers here, and the documentation must say so.
3. Refuse a `correlation` above 0 for `loss` until this is settled. The setting exists in `LossSettings` (Q42), so this would be a change there.

**Proposed answer.** The first, because §4 says netem's meaning twice and the second is a model definition netem does not have; the documentation states the bias with the table above, and §4 now does. If the maintainer prefers the rate to hold (the second), the change is one function, `Loss::value` and its decision, and the tests named below; the statistical tests then compare the decisions' correlation with `c` directly.

**Where the code differs from netem's formula.**
- The first packet uses its own draw, unmixed. netem starts `last` from a random number at setup, as recalled; the module has no stream before its first packet.
- The previous value is kept at every packet, also while `c` is 0, so that a live change of `correlation` is defined at once. netem does not update it while `c` is 0, as recalled.
- A packet is dropped when `x < rate` and not when `x <= rate`, so that rate 0 drops none and rate 1 drops all exactly. netem's `loss >= answer` with `loss` 0 is guarded by "loss is not 0".
- Fixed point on 64-bit fractions, not 32: the same decisions on every machine, from one `u64` drawn for each packet.
- At `c` = 1 the value never changes after the first packet: every packet is dropped, with probability `rate`, or none.

**What the code does.** As proposed, in `crate::modules::loss`; its documentation and §4 (Randomness, and the Loss row) state the formula and the bias, and §11 (Loss accuracy) and the T-LOSS-1 row of §12 now say "at `correlation` 0". The golden trace of `loss` runs at correlation 0.25 and changes with any other answer. Tests: `the_decisions_follow_the_recurrence_over_the_same_draws` (against a floating-point reference over a twin stream), `with_correlation_successive_values_correlate_by_the_correlation` (the mixed values have lag-1 correlation `c` within 4 standard errors by Bartlett's formula), `with_correlation_successive_decisions_correlate`, `without_correlation_successive_decisions_are_uncorrelated`, `a_correlation_of_1_freezes_the_first_value`, and `with_correlation_the_share_dropped_is_not_the_rate`, which pins the bias so that this question stays visible. The rate test of 100,000 packets at 1%, 5% and 30% runs at `c` = 0.

### Q57. Which VM test covers `blackhole`?

**Spec text.** §4, Definition of done for a module: "A VM test with `badwire-probe`." §12's catalog has T-DELAY-1 for `delay` and T-LOSS-1 for `loss`. `blackhole` appears in T-SAFE-1 ("Service killed during a blackhole") and T-SAFE-2 ("Device-wide blackhole with `--all-traffic`"), which test the fail-open rules and the protected ports, not that the module drops what its rule claims and nothing else. M1's exit gate names T-PASS-1, T-DELAY-1, T-LOSS-1, T-SAFE-4 and T-SEND-1.

**The problem.** The module cannot meet its definition of done: no test ID in the catalog is its own. `AGENTS.md` says to add an ID to the catalog before using it. The independent review of task M1-03 found this.

**Proposed answer.** Add one row to §12's catalog, for example "T-BLACK-1 | `blackhole` on one port | No packet to that port arrives; traffic to another port is not affected", and say which milestone's gate it joins. The row is not added here: the catalog and the exit gates are the maintainer's. **Open for the maintainer.**

### Smaller choices of task M1-03

| Point | What the code does | Belongs to |
| --- | --- | --- |
| Where the modules live | `crate::modules`, one private file for each, built only by the factory of Q43. Nothing public was added for them | Q43 |
| A `delay` of zero | `HoldUntil(arrived)`, which the engine takes as a hold that is already over: the packet continues at once and `held` does not count it | Q46 |
| A `delay` at the limit | `arrived + time` saturates at `Nanos::MAX`, so the packet is held until its rule ends or a poll at `Nanos::MAX` | §2, Time |
| The values `set_param` takes | `time` a `Value::Duration`; `rate` and `correlation` a `Value::Number` from 0 to 1. A `Value::Integer` is `WrongType` for all three, also 0 and 1 for a probability; parsing a written value into a number is the caller's (`Value`'s documentation) | Q14, Q55 |
| The form of a golden trace | `crates/badwire-divert/tests/golden_traces.rs`: a synthetic capture built by the test, read through `SimBackend::from_pcap`; one rule and a run seed; a test pump on the virtual clock. The snapshot is two files under `tests/golden/`: `<trace>.pcap`, the packets sent, as a classic pcap file with nanosecond timestamps and link type 101; and `<trace>.events`, one line for each event the engine put in its outbox, which in M1 is none, so each is empty. `BADWIRE_BLESS=1` rewrites them; a missing one fails | §12, Tier 1 |
| The pcap writer | In the test file, not in `badwire_divert::sim`: no public item is added, and `TODO(interface-questions Q25)` in `sim/pcap.rs` still stands for the writer of M2 | Q25 |
| A golden trace takes a rule, not a scenario | §12 defines a golden trace as "pcap in, scenario and seed, pcap and event log out". There is no scenario parser before M6, so each trace builds its rule in code. The traces move to scenario files when those exist | §12 |
| Writing a snapshot | Only with `BADWIRE_BLESS=1`, and refused where `CI` is set, so no CI run can pass by writing what it should compare. Any other value compares | §12 |
| `Packet::recycle` keeps its lint attribute | `expect(dead_code)` stays on it: nothing uses the method until the reserve of Q4 (M2). The attributes on the accessors of `LossSettings` are gone | Q4 |
| Golden traces before M2 | §13 lists golden traces under M2. This task brings forward those of `delay`, `loss`, `blackhole` and an empty chain (the tier 1 form of T-PASS-1), and no milestone row changed | §13 |

### Not verified in task M1-03

- The formula of `correlation` was checked against two lines of netem's source after the task (Q56). How netem sets up its first value and scales the correlation was not read.
- The statistical tests use one fixed seed each. Their tolerances are 4 standard errors, from the sample size by the formula each states. A correct module would fail one such two-sided check by chance with a probability of about 6 in 100,000; with a fixed seed the outcome is the same on every run.
- No module ran on live traffic, and none may until the exemption list of Q41 exists. Nothing was run in the VM; T-DELAY-1 and T-LOSS-1 need the driver.
- That no module allocates on the packet path is by construction: no module holds a collection. `the_real_modules_do_not_grow_the_packet_path_once_warm` runs the engine's footprint check over `delay` then `loss`, and over `blackhole`; it watches the engine's containers, so it sees neither an allocation made inside a module nor one freed within the same call. A counting allocator would, and needs `unsafe` code, which `badwire-core` forbids.
- The golden traces pin the order in which the test pump ingests and polls. If Q54 is settled with the engine catching up at `ingest`, a trace whose chain holds before another module may change. The trace of `loss` runs at correlation 0.25, so it changes if Q56 is settled for the rate-keeping model or against correlation.
- The test of the decisions' correlation above 0 (`with_correlation_successive_decisions_correlate`) checks only that it is positive and grows with `correlation`. No expected value is derived for it; the recurrence test and the test of the values' correlation carry the formula.
- The commit gate ran on Windows only; CI runs the Linux build.
