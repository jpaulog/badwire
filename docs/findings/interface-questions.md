# Interface questions from the M0-06 drafts

Task M0-06 drafted the engine and backend interfaces as compiling Rust. This file lists every place where the specification is silent or contradicts itself, so that you can decide each one before M1 freezes the contracts.

## How to read this file

- **"The draft"** is the code on branch `m0-06-interfaces`: `crates/badwire-core/src/` and `crates/badwire-divert/src/`.
- **§N** is section N of `docs/spec/badwire-spec.md`.
- Each open choice in the code carries `TODO(interface-questions Qn)`. Search for `Qn` to find where a question touches the code.
- Where the spec prints a signature (`Engine`, `Module`, `Verdict`), the draft keeps it exactly, even where this file proposes a change. Where the spec only names a type, the draft implements the proposed answer.
- Nothing here is decided. Every proposed answer waits for your review, and no spec text was changed.
- The task asked for "a pass-through engine stub". The draft has no separate stub: `badwire_core::Engine` itself behaves as an engine with no rules, which §5 defines ("A packet no rule claims is reinjected at once, unmodified").
- `docs/findings/capture-backend-options.md`, cited in Q8 and Q19, is not on main yet. It is on branch `m0-02-capture-backend-options`.

The drafted types and traits are interface changes under `AGENTS.md` ("Needs human review"): the Engine API, `Module` and `Verdict`, `PacketBackend` and `ProcessSource`.

## What needs a decision first

Fourteen questions come first. Each changes or adds to a signature the spec prints or to a trait M1 freezes, which is expensive to change later, or touches the fail-open rules of §10, which `AGENTS.md` puts under human review. The last column marks the five §10 questions.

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

| # | Question | Proposed answer | Draft follows the proposal |
| --- | --- | --- | --- |
| Q1 | `ingest` takes `meta` beside a packet that must carry it | Keep the metadata in `Packet`; drop the parameter | No: the spec's three parameters are kept |
| Q2 | Is `Nanos` a bare `u64`? One type for instants and durations? | A newtype with checked arithmetic; one type | Yes |
| Q3 | Which time is `now`, and which is the capture time? | `now` is the time of the call; the capture time travels in the metadata | Yes |
| Q4 | Who owns the buffer pool, and how do buffers return? | The host owns spare packets; the engine returns dropped ones through `Outbox` | Partly: no return path yet |
| Q5 | One buffer size cannot fit the 256 MiB cap | Two size classes | No: capacity is per packet, nothing fixed |
| Q6 | Where does "parsed once" keep its result? | A small layout value in `Packet`, from `badwire-packet` | No: not drafted |
| Q7 | How does the engine know a packet was modified? | A mark on `Packet`; no `Mutate` verdict | No: not drafted |
| Q8 | Which fields does `PacketMeta` hold? | Eight backend-neutral fields, one of them an opaque backend token | Yes |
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

### Q2. Is `Nanos` a bare `u64`? One type for instants and durations?

**Spec text.** §2: "Time is a `u64` nanosecond count supplied by the caller." §13: `HoldUntil(Nanos)`.

**The draft.** `Nanos` is a newtype over `u64` with a private field. It has unit constructors and checked and saturating addition and subtraction, and no `+` or `-` operators. One type serves for a point in time and for a length of time.

**Proposed answer.** Keep both choices.

**Alternatives.**
- `type Nanos = u64`. It matches the sentence literally. A time, a byte count and a packet count then add without complaint, and `now + delay` wraps silently in release builds.
- Two types, an instant and a duration. This catches "instant plus instant". It costs a second type in every signature, and the spec uses one name.

**Consequences.** Modules in M1 and M2 compute deadlines with these methods. A hostile or mistaken parameter saturates at about 584 years and cannot wrap a deadline into the past. The zero of the clock stays the host's choice.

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

### Q11. No verdict drops a packet and sends a reply

**Spec text.** §13, `Emit`: "Pass, and also send these packets: duplicates or forged replies." §4: `refuse` "Answers a SYN with RST, so connect fails at once"; `icmp` "Drops the packet and answers with a forged ICMP or ICMPv6 error"; `mtu` in `icmp` mode drops and sends; `dns` answers a query itself.

**The problem.** `Emit` passes the original. For `refuse`, `icmp`, `mtu` and `dns` the original must not continue: a refused SYN would still reach the server, and a forged DNS answer would race the real one.

**The draft.** `Verdict` is the spec's, with five variants.

**Proposed answer.** Add `Replace(SmallVec<[Packet; 2]>)`: drop the packet and send these.

**Alternatives.**
- The module rewrites the packet in place into the reply, reverses its direction and returns `Pass`. It needs no extra buffer. It allows one reply only, and the counters would call the packet "passed".
- `Emit` gains a flag saying whether the original passes.

**Consequences.** `Verdict` is frozen in M1, and the first module that needs this is in M4. Deciding now avoids an interface break then.

### Q12. How does a module ask for a deadline?

**Spec text.** §13: `on_timer` is "Called when a deadline this module asked for is reached." Nothing says how a module asks.

**The draft.** `Ctx::wake_at(at)`. Of several requests in one call the earliest wins, and the module asks again from `on_timer`.

**Proposed answer.** Keep it: one pending deadline per module instance. A module with per-flow state (`scope: flow`) keeps its own order of who is due next.

**Alternatives.** Carry the deadline in the verdict, as `Queued(Nanos)`. That changes the printed enum, and `on_timer` returns no verdict through which to ask again.

**Consequences.** The M1 scheduler keeps one timer entry per module instance beside the heap of held packets.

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

### Q20. One shared backend object, or two halves? May `recv` block?

**Spec text.** §2, Threads: the capture thread receives and the engine thread sends. §10: "A watchdog closes the Data handle".

**The draft.** One object with `&self` methods, `Send + Sync`. `recv` may block. It returns `Recv::Ready(n)`, `Recv::Idle` (nothing now, call again) or `Recv::Closed` (shut down and drained). `shutdown` can be called from any thread and wakes a blocked `recv`. Dropping the backend ends diversion. `SimBackend` never blocks and returns `Idle` when nothing is due at the virtual time.

**Proposed answer.** Keep it. A WinDivert handle is used from several threads in just this way. The trait's documentation adds one rule: only one thread calls `recv` at a time, and only one calls `send`.

**A weak point.** A packet that does not fit its spare "stays with the backend" until the next call (Q21). A real backend must keep it somewhere between two `recv(&self)` calls. With one receiving thread that needs no lock, but the compiler cannot check the one-thread rule on a `&self` method. Split halves with `&mut self` would let it.

**Alternatives.**
- Split the backend into an owned receiving half and an owned sending half. Neither needs `Sync`. It costs two more types and a third handle for shutdown.
- A non-blocking `recv` and a wait handle, so one thread can wait for packets and a timer together. That brings an operating-system wait object into the trait.

**Consequences.** The watchdog of §10 calls `shutdown`. M1 must confirm in the VM that `WinDivertShutdown` ends diversion at once and not only delivery to user mode **(not verified here)**. If it does not, the trait needs a `close` method.

### Q21. Who supplies the buffers `recv` fills?

**Spec text.** §11: "Packet buffers come from a pool", and "Receive and send always use batches."

**The draft.** `recv(&self, batch: &mut [Packet])`. The caller passes spare packets, as `WinDivertRecvEx` is passed a buffer. The backend copies each captured packet into one spare and sets its metadata. A packet that does not fit stays with the backend, and the call reports `BufferTooSmall`.

**Proposed answer.** Keep it. The cost is one copy per packet on receive: 1,500 bytes at 100,000 packets per second is 150 MB per second, far below what a memory copy can do **(estimate, not measured)**. `send(&[Packet])` costs a second copy for a driver that wants a batch in one contiguous buffer, as I recall `WinDivertSendEx` does **(from memory, not verified)**.

**Alternatives.**
- The backend takes buffers from a pool object. That freezes a pool type in the trait (Q4).
- No copy: packets are slices of a shared batch buffer. A packet held for 500 ms then pins its whole batch, and a packet cannot grow in place.

**Consequences.** See Q5: with two buffer sizes, the capture loop retries a large packet with a large spare.

### Q22. One error type or one per backend? What does a failed send leave?

**Spec text.** None. §10 lists failures of the service, not of driver calls.

**The draft.** One `BackendError` enum for both traits, with `BufferTooSmall` and `Os { code }`. `send` takes a batch and documents that "packets before the one that failed may have been sent". It returns `()` or one error, so the host cannot tell which packet failed or how many went out. It can then only resend the batch, which duplicates packets, or give it up, which loses the packets behind the refused one.

**Proposed answer.**
- Keep one neutral enum. The host's fail-open code then handles every backend alike.
- A packet the driver refuses, for example one left malformed by `corrupt`, is counted and skipped, and the rest of the batch is still sent. `send` therefore has to say which packet failed. Decide the exact return type in M1 with the WinDivert backend, where `WinDivertSendEx` shows what can be known.

**Alternatives.** An associated `Error` type for each backend. Host code generic over the backend could then only print the error.

**Consequences.** §10's fail-open paths depend on it: an error must never stop the release of the other held packets.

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

### Q26. May `badwire-divert` depend on `badwire-core`?

**Spec text.** The crate table of §2 lists contents, not dependencies. §9 forbids the GUI to link either crate.

**The draft.** `badwire-divert` depends on `badwire-core`, because `Packet`, `PacketMeta`, `Nanos`, `Endpoint` and `ProcessInfo` appear in the two traits. `badwire-core` depends on `smallvec` alone, which `Verdict::Emit` requires. Neither crate uses `badwire-packet` yet (Q6).

**Proposed answer.** Keep it.

**Alternatives.** A third crate for the shared types, so that the backends do not link the engine. The service links both in any case, so it buys nothing.

**Consequences.** `cargo xtask check-deps` is unaffected.

## Found in review

The `reviewer` subagent found Q27 to Q30, and the final review of the branch found Q31. Nothing is drafted for Q27 to Q29 and Q31.

### Q27. How do statistics leave the engine?

**Spec text.** §2: "Statistics are published as immutable snapshots swapped atomically, so readers never lock the data path." §11: "Counters are thread-local and merged when a snapshot is taken." §6: the `bytes`, `packets` and `stat` triggers, and `badwire.stats{...}`, read them. The Engine API of §2 has no method that returns statistics.

**The draft.** Nothing. `Module::stats` exists, as printed, and nothing calls it.

**Proposed answer.** `Engine` gains a method that builds a snapshot (`fn snapshot(&self, now: Nanos) -> Stats`). The host calls it on the engine thread at an interval and publishes the result behind an atomically swapped pointer. The engine stays free of threads and atomics, and the snapshot type is the same in tests.

**Alternatives.** The engine writes into shared atomics that readers read at any time. That puts shared state into `badwire-core`, and a reader can see half an update.

**Consequences.** One more method on the Engine API, which M1 freezes, and M1 already needs `stats.snapshot`. Decide it with Q15.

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

### Q29. How does the engine learn it is behind, or that the system suspends?

**Spec text.** §10: "Engine falls behind: Packets bypass the chain unmodified and `overload_bypass` counts them. `overload: drop` is the alternative", and "System suspends: Held packets are released before sleep; rules resume on wake".

**The problem.** Nothing in the Engine API tells the engine that it is behind. No command releases held packets while keeping the rules: `StopAll` removes them.

**The draft.** Nothing.

**Proposed answer.**
- The engine measures its own lag at `ingest` as `now` minus the packet's capture time, and bypasses the chain above a threshold in `EngineConfig`. No new parameter is needed. Q3's two times make it possible.
- A new command releases every held packet in order and keeps rules and state, for suspend. Pause (Q15) may be the same command. For the packets a module keeps, it needs the method of Q31.

**Alternatives.** The host decides that the engine is behind, from the depth of its ring, and says so with a flag on `ingest`. The host knows the ring; the engine knows the chain's cost. Both could be used.

**Consequences.** `overload_bypass` is a fail-open rule of §10, so its trigger needs your review, and it must work in M1, where the first held packets appear.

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

---

## Dependencies added

| Crate | Where | Why | License |
| --- | --- | --- | --- |
| `smallvec` 1.16.6, `default-features = false` | `badwire-core` | §13 prints `Verdict::Emit(SmallVec<[Packet; 2]>)` | MIT OR Apache-2.0 |
| `proptest` 1 | `badwire-divert`, dev only | Property tests of the pcap reader and of pass-through order; already in `Cargo.lock` for `badwire-packet` | MIT OR Apache-2.0 |

## Not verified

- Nothing here was run against a driver. Every statement about WinDivert comes from the spec and from memory of the WinDivert 2.2 documentation, not from a test.
- The commit gate ran on Windows only. No code in this task is behind `cfg(windows)`, but the Linux build was not run locally; CI runs it.
- `badwire-core` was built as `no_std` for the host target, not for a target that has no `std` at all.
