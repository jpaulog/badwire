# WinDivert network fault injector: technical specification

Exported from the working document on 13 December 2026.

## 1. Summary

`badwire` is an open-source Windows tool that injects network faults into live traffic, device-wide or scoped to a single application: delay, jitter, loss, bandwidth limits, reordering, duplication, corruption, resets, DNS failures and full disconnects. It captures and reinjects packets through the WinDivert driver and runs as a background service. A CLI, a GUI, scenario files, embedded Lua and a JSON-RPC API all drive the same engine, so every feature is scriptable.

This document is written to be handed to coding agents. Each section states behaviour precisely enough to implement and test; section 13 breaks the work into milestones with exit criteria.

### Decisions already taken

| Topic | Decision | Reason |
| --- | --- | --- |
| Packet capture | WinDivert 2.2.x, official signed binaries, loaded as a DLL | No kernel code to write or sign |
| Language | Rust, one Cargo workspace | Single static binaries; the compiler catches a large class of agent mistakes |
| Process model | Privileged service plus unprivileged clients; a portable single-process mode as well | Scripting and CI need a long-lived daemon; quick manual use needs one exe |
| Engine design | Pure library with no I/O and an injected clock | Most logic is testable on any OS with no driver |
| Scripting | CLI with JSON output, YAML scenarios, embedded Lua, JSON-RPC API, Python and PowerShell clients | Covers one-liners, CI pipelines and closed-loop tests |
| Testing | Deterministic tests everywhere; driver tests on a local Hyper-V VM, driven over PowerShell Direct; one driver-load check on a hosted runner (section 12, Hosted CI) | Matches the available environment |
| Name | badwire | No existing project was found under that name |
| License | MIT or Apache-2.0, at the user's choice, for the project's own code | The usual Rust dual license; WinDivert keeps its own license |
| Hosting and CI | GitHub with GitHub Actions | Deterministic tests on every push; driver tests on the local VM; a check that the hosted runner still loads the driver on every push to `main` |
| GUI toolkit | egui | One language and a single binary; accessibility is not a priority for this tool |

### Goals

- **Superset of clumsy.** Every clumsy function exists, with statistical models and connection-level faults that clumsy lacks.
- **Nothing is GUI-only.** The GUI is a client of the same API the CLI uses.
- **Reproducible.** A scenario plus a seed gives the same per-packet decisions on every run.
- **Self-measuring.** The tool reports its own timing error and queue behaviour, so results can be trusted.
- **Fail-open.** A crash, a lost client or an expired timer always restores normal networking.
- **Narrow by default.** Rules target a process, host, port or flow; whole-machine impairment needs an explicit flag.

### Non-goals

- A custom kernel driver.
- Platforms other than Windows 10 and 11 and Windows Server 2019 and later, on x64. ARM64 Windows is out of scope until a signed ARM64 WinDivert driver exists.
- Decrypting TLS. Encrypted payloads can be delayed, dropped or corrupted but not read.
- Layer 2 faults. WinDivert works on IP packets, so ARP, Ethernet and Wi-Fi frame faults are out of scope.
- Impairing other machines, except traffic routed through this one (gateway mode, section 5).

## 2. Architecture

One engine library does all packet decisions; a privileged service hosts it and owns the driver; every client talks to the service over one API.

```mermaid
flowchart TD
    CLI["badwire CLI<br/>one-liners, scenarios, exec, CI"]
    GUI["badwire-gui<br/>dashboard, rules, timeline"]
    LIB["Client libraries<br/>Rust, Python, PowerShell, .NET"]
    CLI -->|"JSON-RPC 2.0 over a named pipe or TCP"| API
    GUI --> API
    LIB --> API

    subgraph SVC["badwired: Windows service running as LocalSystem"]
        API["API server<br/>auth, leases, audit"]
        RUN["Scenario runner<br/>timeline, triggers"]
        LUA["Lua control state<br/>hooks, classifiers"]
        STATS["Stats and events<br/>counters, log, pcapng"]
        TRK["Process tracker<br/>owner of each port and flow"]
        subgraph PATH["Packet path"]
            CAP["Capture<br/>RecvEx batches"] --> CLS["Classify<br/>flow and owner"]
            CLS --> IMP["Impair<br/>module chain"]
            IMP --> SCH["Schedule<br/>deadline heap"]
            SCH --> RE["Reinject<br/>SendEx batches"]
        end
        API --> RUN
        RUN -->|commands| IMP
        LUA -->|commands| IMP
        SCH -->|snapshots| STATS
        TRK --> CLS
    end

    DRV["WinDivert driver (kernel)<br/>traffic no rule can match never leaves the kernel"]
    DRV -->|"diverted packets"| CAP
    DRV -->|"socket and flow events"| TRK
    RE -->|"reinjected packets"| DRV
```

Clients send JSON-RPC to the service. Only the service opens WinDivert handles that capture or inject, and a packet reaches user mode only when the compiled filter matches it. What `badwire doctor` opens now is one handle, and only on a driver that already runs: a SNIFF handle with the filter `false`, which matches no packet, to read the driver's version (section 3). The Reflect handle that section 3 also gives doctor, to list other WinDivert users, is not built yet.

### Processes

| Binary | Runs as | Role |
| --- | --- | --- |
| `badwired.exe` | Windows service, LocalSystem | Owns the WinDivert handles, runs the engine, serves the control API |
| `badwire.exe` | The calling user | CLI. With `--standalone` and elevation it hosts the engine in-process, with no service installed |
| `badwire-gui.exe` | The calling user | GUI client of the same API |
| `badwire-probe.exe` | The calling user | Traffic generator and measurement tool for tests and `badwire doctor` |

### Workspace crates

| Crate | Contents | Builds on |
| --- | --- | --- |
| `badwire-core` | Engine: rule matching, impairment modules, scheduler, PRNG streams, statistics. Depends on `badwire-packet`, `smallvec` and `chacha20` | Any OS |
| `badwire-packet` | IPv4, IPv6, TCP, UDP, ICMP and DNS parsing, mutation and checksums | Any OS |
| `badwire-scenario` | Scenario schema, parser, validator, timeline compiler | Any OS |
| `badwire-script` | Lua host and the script API | Any OS |
| `badwire-proto` | JSON-RPC message types and generated JSON Schema | Any OS |
| `badwire-divert` | `PacketBackend` and `ProcessSource` traits with their simulated implementations (section 12); WinDivert FFI, capture and send loops, process tracker, high-resolution timer. The SHA-256 pins of the WinDivert files and the hashing build on every OS; the verification and the loading are Windows only (section 3). Depends on `badwire-core`, `sha2` and, on Windows only, `windows-sys` | Any OS for the traits, simulated implementations, pins and hashing; Windows for the rest |
| `badwire-service` | `badwired`: service lifecycle, control plane, leases, persistence | Windows |
| `badwire-cli` | `badwire`. Depends on `badwire-doctor` on Windows | Windows |
| `badwire-gui` | `badwire-gui` | Windows |
| `badwire-probe` | `badwire-probe` | Any OS |
| `badwire-client` | Rust client library; Python and PowerShell clients live in `clients/` | Any OS |
| `badwire-doctor` | The checks of `badwire doctor` and the document it prints (section 7), as a library: the checks run against a trait for the machine, so they are tested with injected facts, and `badwire-vmtests` judges a report with the types that wrote it. Also the host queries that doctor and `badwire-vmtests` share: programs from `System32` run with a time limit, the registry, whether the process is elevated, the state of a service, the Event Log. Doctor uses them only to read, and the one `sc.exe` call the crate itself makes is `sc.exe query <name>`. Its runner of `System32` programs is public and takes any arguments: `badwire-vmtests` builds on it the `sc.exe` calls with which T-DRV-1 stops and deletes its driver service, and that code is in `badwire-vmtests` only. Depends on `badwire-divert`, `serde`, `serde_json` and, on Windows only, `winreg` | Any OS; it reads a machine on Windows only |
| `badwire-vmtests` | `badwire-vmtests`, the tier 2 test binary that runs in the VM by catalog ID (section 12); the catalog, the result files and the checks of `badwire-probe` output, which `xtask` shares. Depends on `badwire-divert`, through which T-DRV-1 verifies, loads and opens the driver inside the test VM, on `badwire-doctor`, whose host queries it uses and whose reports it judges, and on `serde` and `serde_json`; runs `badwire-probe` and `badwire` as separate programs | Any OS; the binary runs its tests on Windows only |
| `xtask` | Build, package, and VM test orchestration. It links `badwire-doctor` through `badwire-vmtests`, and its tests name it directly, as a dev-dependency, to build the doctor reports they judge | Any OS |

### Packet path

1. **Capture.** A reader thread calls `WinDivertRecvEx` in batches on a NETWORK-layer handle. The handle's filter is compiled from the active rules, so traffic no rule can match never leaves the kernel.
2. **Classify.** Each packet is parsed once, attached to a flow record, annotated with process and hostname where known, and matched against rules in priority order. The parsed layout is stored with the packet. A diverted packet that does not parse passes unmodified, and `unparsed_passed` counts it.
3. **Impair.** The claiming rule's module chain runs. Each module returns a verdict: pass, drop, hold until time T, queue, emit extra packets (duplicates or forged replies), or replace the packet with forged ones (RST, ICMP or DNS replies). A module changes a packet in place, which sets the packet's "modified" mark; there is no verdict for it. A packet a module lets go, after a hold, from its queue or as a duplicate, continues at the next module. A forged packet carries a "forged" mark and goes straight to the wire.
4. **Schedule.** Held packets enter a min-heap keyed by release time, and queued packets enter the queue the engine keeps for that module and scope. A hold until a time that is not after `now` holds nothing: the packet continues at once. For a packet that resumes from a hold during a late `poll`, the time that counts is the deadline it resumed at, so a later hold, even one not after `now`, holds it again and it leaves in its place. A module reads two times from `ctx`. `ctx.now` is the time of the call, and from one call into a module to the next it never runs backwards. `ctx.arrived` is the time the packet reached the module on its own course: its capture timestamp, at most `now`, until a module asks for a hold, and after a hold the time that hold ended, whether the engine held the packet until then or the hold was over when the module asked for it. A module that holds a packet for a duration counts from `ctx.arrived`, so a delay runs from the capture timestamp and the holds of a chain add up. A packet then leaves at the same time however late the host called, unless that time has already passed, and then it leaves at once. Until the queues exist (M2), a `queue` verdict passes the packet on as `pass` does. Within one `poll` packets leave in the order of their times; at equal times, packets that had already left their chain go first, then held packets, and then module wake-ups run. A module instance has at most one pending wake-up (`ctx.wake_at`) for each scope; of a pending one and a new request the earlier is kept, and the module asks again from its timer for a later one. A wake-up asked for at or before the time of the call that fires it runs at the next `poll`. The engine stamps every packet with a sequence number at ingest. Wherever it orders packets, the sequence number decides between equal times, so no output depends on a container's internal order.
5. **Reinject.** The engine thread wakes at each deadline and calls `WinDivertSendEx` in batches. Packets marked as modified get fresh checksums.
6. **Account.** Counters, histograms, the flow table and the event log update. Optional pcapng taps sit before step 3 and after step 5.

### Engine contract

The engine performs no I/O and reads no clock. The host feeds it packets and time, and drains its output.

```rust
pub struct Engine { /* rules, flows, queues, rng streams, stats */ }

impl Engine {
    pub fn new(cfg: EngineConfig, seed: u64) -> Self;

    /// Feed one captured packet, which carries its capture metadata.
    /// Never blocks.
    pub fn ingest(&mut self, pkt: Packet, now: Nanos);

    /// Feed a side-band event: flow opened or closed, process started or
    /// exited, DNS answer observed.
    pub fn notify(&mut self, ev: SideEvent, now: Nanos);

    /// Earliest time at which poll() will have work, if any.
    pub fn next_deadline(&self) -> Option<Nanos>;

    /// Drain everything due at `now`: packets to send, spent packets,
    /// events to log and requests to the host.
    pub fn poll(&mut self, now: Nanos, out: &mut Outbox);

    /// Apply one control-plane change, atomically, between packets.
    pub fn apply(&mut self, cmd: Command, now: Nanos) -> Result<Reply, EngineError>;

    /// Fill `out` with the current statistics, reusing its buffers: no
    /// allocation once `out` has held a snapshot of the same rules.
    pub fn snapshot(&self, now: Nanos, out: &mut Stats);
}
```

Rules for `badwire-core`:

- No OS calls: no clocks, threads, sockets, files or global random source. The crate is `no_std` with `alloc`, so the compiler enforces this.
- Time is a `u64` nanosecond count supplied by the caller. Production uses `QueryPerformanceCounter`; tests use a counter.
- **Time.** `now` is the time of the call. Time never runs backwards inside the engine: if the host passes a `now` smaller than an earlier one, the engine uses the largest value it has seen, and it never panics. A capture timestamp or event timestamp is at most `now`; a later one is treated as `now`. A delay runs from the capture timestamp.
- Randomness comes from per-rule, per-module ChaCha8 streams derived from the run seed. The same seed and packet order give the same decisions. The stream of one module instance is derived from four inputs: the run seed, the rule's identity, the rule's seed offset and the module's place in the chain. The first three, with a fixed tag that names the derivation, are the ChaCha8 key and the place is its stream number, so no other rule, and no rule added or removed, changes a rule's decisions. A run reproduces an earlier one's decisions (section 6) only if the host gives each rule the same identity and seed offset again. A module draws random numbers only through `ctx`, which lends it the stream of its own module instance: `ctx` gives out numbers and never the stream, so no module can reach another's.
- Hash maps use a keyed hasher, because remote hosts choose the addresses and ports that key the flow table. The key is a field of `EngineConfig`: the host fills it from the operating system's random source, and tests fix it. No decision and no output depends on the iteration order of a hash map.
- A control change takes effect between packets, never between two modules within one engine call. A parameter change keeps the chain: a held packet that resumes sees the parameters then in force. A structural change to a rule's chain (a module added, removed, replaced or moved) ends the old chain, and its held packets are released at once, in order, straight to the wire. No packet runs on two versions of a chain.
- `Packet` owns its bytes in a pooled buffer and carries its capture metadata; modules mutate in place and never allocate per packet on the hot path.
- **Buffer flow.** The host owns the spare buffers; `badwire-core` has no shared pool. Every buffer the engine no longer needs comes back through `Outbox` as a spent packet, whether its packet was dropped, discarded or replaced. The engine keeps a small reserve of spares for duplicates and forged packets, sized in `EngineConfig` and refilled from its own spent packets. With the reserve empty a module cannot emit, and a counter says so. The host returns buffers from the engine thread to the capture thread over the return ring (Threads, below).
- **Requests.** Where the engine needs something only the host can do, `poll` hands a request to the host in `Outbox`, and the host answers through `notify`. The first kind asks for the owner of an endpoint (section 5). The engine never waits for an answer without a time limit of its own.
- **Commands.** `Command` is a typed enum with one variant per engine-level change, and `Reply` carries the new generation number.
  - `RuleAdd` adds one rule (`rule.add`) and `RuleRemove` removes one (`rule.remove`). The engine names a rule by an identity that the host chooses: a number, so that naming a rule on the packet path and in a statistics snapshot allocates nothing. The rule's name is for people, and the host maps the identity back to it. Adding a rule whose identity is in use is refused, and so is removing one that does not exist. `RuleRemove` releases the rule's held packets (section 10).
  - `Batch` holds several commands. They are validated first and applied whole or not at all; it carries `rule.transaction`. Each command is validated against the rules as the commands before it in the batch leave them. Where several commands of a batch end the same held packet, the first of them decides whether it is released or discarded, and everything the batch lets go of leaves in one capture order.
  - **Generation.** It advances by one for each `RuleAdd`, `RuleRemove` and `StopAll` applied; for `StopAll` also when the engine had no rule. `Pause`, `Resume` and `ReleaseHeld` change no rule and leave it. A batch replies with the generation after all of it, and a refused command or batch changes nothing but the engine's time.
  - `Pause`: every packet passes unmodified and counts for no rule, no module's wake-up runs until `Resume`, held packets are released at once in order, and rules, their state and their `ttl` stay. The `ttl` keeps running, so a paused rule still expires.
  - `ReleaseHeld` releases every held packet at once, in order, straight to the wire, and keeps rules and state. `Pause` includes it. Before the system suspends the host sends `Pause`, so that nothing is held again before sleep (section 10).
  - `StopAll { discard }` removes every rule. `discard` applies to packets still held; a packet that has left its chain and only waits for the next `poll` is sent in either case.
  - A command hands no packet back itself. What it releases is due at once and what it discards is spent, and both leave through the next `poll`; `next_deadline` is then not in the future. A host that needs them out, before the system suspends for example, polls after the command.
- `EngineConfig` holds `classify_grace`, the held-packet cap, the overload policy and threshold, the size of the reserve and the hash key.

### Threads in `badwired`

| Thread | Work |
| --- | --- |
| Capture | `WinDivertRecvEx` batches; parses headers; pushes into the capture ring; takes spare buffers from the return ring |
| Engine | Sole owner of `Engine`. Waits on the capture ring, the tracker ring and a high-resolution timer set to `next_deadline()`; merges the two rings by timestamp, taking a process event before a packet at equal instants; ingests, polls, sends; pushes spent buffers into the return ring |
| Tracker | Reads SOCKET and FLOW layer events; feeds `notify()` through the tracker ring |
| Control | Async runtime for the API, scenario runner and leases; sends `Command`s to the engine thread |
| Tap writer | Writes pcapng and the event log from a lossy bounded queue, so disk stalls never delay packets |

The threads share three rings, each bounded and with a single producer: the capture ring (capture thread to engine thread, packets), the tracker ring (tracker thread to engine thread, side-band events) and the return ring (engine thread to capture thread, spare buffers). The return ring can hold every buffer the pool may have, so the engine thread never waits on it.

Statistics are published as immutable snapshots swapped atomically, so readers never lock the data path. The host owns two `Stats` values: the engine thread fills the spare one with `snapshot`, and the two are swapped. A snapshot covers rules, modules and groups. The flow table is read through a paged query of its own, so a snapshot's cost does not grow with the number of flows.

The engine thread reads time and waits through a small clock trait in `badwire-divert`, so one host loop runs in production and over the simulated backends (section 12).

## 3. WinDivert integration

The service opens one WinDivert handle that diverts packets and two that only observe which process owns each connection. Facts in this section come from the [WinDivert 2.2 documentation](https://reqrypt.org/windivert-doc.html).

### Handles

| Handle | Layer | Flags | Filter | Purpose |
| --- | --- | --- | --- | --- |
| Data | `NETWORK` | none | Compiled from active rules | Capture and reinject packets to and from this machine |
| Forward | `NETWORK_FORWARD` | none | Compiled from active rules | Gateway mode only: packets routed through this machine |
| Socket | `SOCKET` | `SNIFF`, `RECV_ONLY` | `true` | Bind, connect, listen, accept and close events, each with a process ID |
| Flow | `FLOW` | `SNIFF`, `RECV_ONLY` | `true` | Flow established and deleted events, each with a process ID |
| Reflect | `REFLECT` | `SNIFF`, `RECV_ONLY` | `true` | Used by `badwire doctor` to list other WinDivert users |
| Socket block | `SOCKET` | `RECV_ONLY` | Target process IDs | Only while a `socket_block` fault is active (section 4) |

### Driver behaviour the design depends on

- **Process IDs exist only at the FLOW, SOCKET and REFLECT layers.** The NETWORK layer has none, so per-application rules need the tracker described in section 5.
- **Loopback packets are captured once, as outbound.** Inbound-only rules never see loopback traffic; section 5 defines direction for loopback.
- **No reinjection loops.** An injected packet is offered only to lower-priority handles, and a packet is diverted once per priority level.
- **Checksums may be unset.** With checksum offload, captured packets can carry arbitrary checksum values, flagged in the address. Injected packets must be correct or flagged.
- **Inbound fragments arrive reassembled** unless the `FRAGMENTS` flag is set. The tool leaves it unset.
- **The filter is not optimised by the driver.** Keep compiled filters short and selective.
- **The driver installs itself on the first `WinDivertOpen` call**, which needs Administrator rights.

### Binding

`badwire-divert` declares its own FFI for the dozen functions it uses and loads `WinDivert.dll` at runtime. It does not depend on the published Rust crates.

The library is loaded only by its absolute path, from a folder that passed the verification of "Driver lifecycle and licensing" below; in code, the load takes the proof that the verification returns and nothing else. The folder is an absolute path on a drive letter, without a `..` component, and at most 242 UTF-16 units long, which is what WinDivert 2.2 can build the driver file's path from. A relative, UNC, verbatim (`\\?\`) or device (`\\.\`) path is refused, so nothing is loaded from the current directory or through the DLL search path; the library's own dependencies are looked for only in its folder and in `System32`.

- Functions: `WinDivertOpen`, `RecvEx`, `SendEx`, `Shutdown`, `Close`, `SetParam`, `GetParam`, `HelperCalcChecksums`, `HelperCompileFilter`, `HelperEvalFilter`.
- [windivert-sys](https://lib.rs/crates/windivert-sys) last shipped a beta (0.11.0-beta.0, December 2024), and the higher-level `windivert` wrapper describes itself as work in progress with breaking changes before 1.0.
- All calls use overlapped I/O and batches of up to `WINDIVERT_BATCH_MAX` packets.
- At open, set the queue length, queue time and queue size parameters to the maximums defined in `windivert.h`.

### Driver filter compilation

The Data handle's filter is the OR of every enabled rule's packet-level predicate, ANDed with the exemption list.

- Packet-level predicates are protocol, addresses, ports, direction, interface and raw filter text. Process, hostname and schedule conditions are evaluated in user mode.
- A rule with only process or hostname conditions contributes `true` for its protocols. Section 5 covers the cost.
- Exemptions always exclude the control port and the protected ports (section 10).
- `badwire-core` states what to capture as a backend-neutral scope: the rules' packet-level predicates, the exemption list, whether forwarded traffic is wanted, and raw filter text. The backend's control part takes it with `set_capture`. The WinDivert backend renders the scope to filter text itself.
- The exemption list must hold in the kernel. A backend that cannot keep exempted traffic from being diverted refuses the scope with an error. A backend with a weaker filter may capture more than the rule predicates ask for, never more than the exemptions allow. More traffic then passes through user mode, which is the price of a fallback backend; the WinDivert backend renders the predicates exactly. The engine's own evaluator still decides which packets a rule claims.
- `set_capture` is atomic: if it fails, the previous scope stays in force. If there was none, nothing is captured.
- When rules change, the WinDivert backend's `set_capture` opens a new handle with the new filter and shuts the old one down for receive. The receiving part drains the old handle and goes on with the new one, and the old handle is closed once it is drained. A handle is reopened only when the compiled filter text changes. Packets the engine still holds are sent through the new handle.
- `badwire-core` has its own evaluator for the WinDivert filter language, so rules can be matched in tests with no driver. A VM test compares it with `WinDivertHelperEvalFilter` on random packets.

### Capture and reinjection rules

- The capture timestamp in `WINDIVERT_ADDRESS` is the packet's arrival time for the engine. Delay is measured from capture, not from when user mode ran.
- The packet carries its capture metadata in backend-neutral form: capture time, direction, loopback and forwarded flags, interface indexes, checksum flags and an opaque token the backend owns. The backend restores the address from this metadata on send. Direction, interface indexes and the loopback flag are kept as captured and never rebuilt.
- The `Impostor` flag marks a packet that another driver injected, and WinDivert uses it to mitigate reinjection loops. The engine does not see it: the WinDivert backend carries it in the token and restores it on send.
- Unmodified packets are sent as captured, with their checksum flags untouched.
- Modified packets get checksums recomputed by `badwire-packet`, except in `corrupt` mode with `checksum: keep`.
- Duplicated and forged packets (RST, ICMP, DNS replies) copy the whole metadata of the packet that triggered them, token included, and change only what differs, such as the direction.
- On graceful stop, held packets are released at once in order. `--discard` drops them instead.

### Backend parts

A `PacketBackend` is used through three parts, so the compiler enforces that one thread receives and one sends, and neither needs a lock on the data path.

- The receiving part belongs to the capture thread and the sending part to the engine thread. WinDivert packs a batch into one contiguous buffer, and each part keeps its own as plain state.
- The control part can be called from any thread, also while the other parts block. It takes the capture scope and has two ways to stop, each defined by its effect and not by a WinDivert call:
  - `shutdown` stops capturing new packets. Receiving hands over what is queued and then reports that the backend is closed. It serves a graceful stop. Inside `set_capture`, the WinDivert backend stops its old handle the same way, and receiving goes on from the new one.
  - `abort` ends diversion: when it returns, traffic flows as if the backend did not exist. It may be called while a receive or a send blocks, and packets still inside the backend may be lost. Dropping every part has the same effect. The call cannot fail. The watchdog bounds it all the same: if `abort` has not returned within 1 s, the process exits (section 10).
- A packet the driver refuses on send never holds back the rest of its batch. The backend skips it, sends the others and reports how many it refused; `send_refused` counts them. A send fails as a whole only when the backend can no longer send, for example after `abort`.
- If the backend fails as a whole, the host ends diversion. A receive or send error other than a too-small buffer, or a data-path thread that ends without being asked to, makes the host call `abort` (section 10).
- The WinDivert documentation does not say whether `WinDivertShutdown` or `WinDivertClose` ends diversion, whether traffic flows while a handle that was shut down is drained, nor what one invalid packet does to a `WinDivertSendEx` batch. M1 tests all three in the VM (T-SAFE-4, T-SEND-1), and shows that `abort` restores traffic, before anything else builds on the backend.

### Buffer sizes

- Buffers come in two sizes: 2,048 bytes, and `MAX_PACKET_LEN`, which is 65,575 bytes, the largest packet WinDivert delivers (`WINDIVERT_MTU_MAX` in `windivert.h` on WinDivert's master branch). M1 confirms the value against the pinned release and in the VM.
- The held-packet cap (section 11) counts buffer capacity.
- The capture loop receives into small buffers. A receive reports a buffer as too small only if it is smaller than `MAX_PACKET_LEN`; the loop then retries with a large one. The retry costs no system call, because the packet waits in the backend's own batch buffer. With offload on, large packets are routine (Large segments, below), so M1's baseline measures this path.
- The host's pool grows in chunks, never per packet, up to a limit a little above the held-packet cap, so the cap is normally reached first. M1 fixes the numbers.
- **Last spare.** The capture thread keeps one spare of each size in reserve. When the pool cannot supply another, because it is at its limit or memory is short, the thread receives into the reserved spare and marks the packet "pass only". The engine never holds, queues or drops such a packet: it passes it unmodified at once, `buffer_bypass` counts it, and the buffer returns with the next `poll`. The engine looks at the mark before anything else, so such a packet is not parsed and no other health counter counts it, and it takes the mark off at `ingest`. It reads the mark nowhere else and hands no packet back with the mark on, so a module that sets it changes nothing and a buffer never carries the mark from the engine into its next use. The capture thread therefore waits at most one turn of the engine thread for its reserve, and the watchdog bounds that turn (section 10). Running out of buffers lets traffic through unimpaired; it never blocks it.
- A packet that does not fit a buffer of `MAX_PACKET_LEN` bytes cannot be a valid IP packet. The backend discards it and `oversize_dropped` counts it, before and after shutdown. So every receive loop and every drain loop ends.

### Large segments

With large send offload or receive coalescing enabled, one captured packet can be far larger than the MTU. A single drop then removes tens of kilobytes.

- Bandwidth accounting always uses real byte lengths.
- `badwire doctor` reports offload state per adapter.
- `engine.segment_large: true` splits oversized TCP segments to the flow's MSS before the module chain. Default off; milestone M8.
- `badwire adapter offload disable <name>` turns offload off for a test adapter and restores it on stop. It is opt-in because it changes system settings.

### Driver lifecycle and licensing

- Ship the unmodified `WinDivert.dll` and `WinDivert64.sys` of the official release next to `badwired.exe`. Pin their SHA-256 hashes, and verify at start the Authenticode signature of `WinDivert64.sys`. The official `WinDivert.dll` (2.2.2-A, x64) carries no signature, only the driver file does; so the library's check is its pin. An Administrator can turn the pin off in the service configuration to run their own WinDivert build, and then both files need a valid signature.
- The verification runs before `WinDivert.dll` is loaded, and the library is not loaded unless it passes. In order: the folder's path (Binding, above), and that it leads to each file through no link (below); the SHA-256 of both files, which must be the two files of one pinned release (the default pins in code are those of the official WinDivert 2.2.2-A x64 files, the one release badwire ships, and nothing else is accepted by default); the Authenticode signatures. `WinDivert64.sys` needs a valid signature, always. `WinDivert.dll` needs one when the pin is off; a pinned `WinDivert.dll` of which `WinVerifyTrust` says `TRUST_E_NOSIGNATURE` passes on its pin, and that answer is recorded, while any other answer but a valid signature, such as a signature that does not fit the file, refuses it. `TRUST_E_NOSIGNATURE` is what Windows says of the official library, but it is not proof that a file carries no signature: Windows also gives it for a signature it cannot read and for a file it cannot open. What identifies the library is its pin. The caller passes the pins, so the pin can be turned off and other releases can be pinned; the Authenticode check has no switch. A refusal says which check failed and for which file.
- The binding calls the library's functions through signatures written for WinDivert 2.2, from `windivert.h` of release 2.2.2, and only the hash of a release the binding knows shows that a file has them. The binding knows the five official x64 releases whose archives hold that same header, byte for byte (its SHA-256 starts `5017a1768c1592fd`): 2.2.0-A, 2.2.0-B, 2.2.0-C, 2.2.1-A and 2.2.2-A (`KNOWN_RELEASES` in code). So the binding's safe loading function loads only the library of one of these. That list is not what the product accepts: the default pins (`DEFAULT_PINS` in code) are still the 2.2.2-A files alone, the verification with them refuses the files of the other four before anything is loaded, and `badwire doctor` verifies with the default pins. A library of one of the other four is loaded only when a caller pins that release on purpose, which only the variant runs of T-DRV-1 and the rounds of T-DRV-2 do, inside the test VM (section 12, Variant runs and T-DRV-2). The header shows the signatures and the values of the flags; what the library does behind them, such as that `WINDIVERT_FLAG_NO_INSTALL` installs nothing, was read from the source of 2.2.2 only. A library verified with pins of a release the binding does not know, or with the pin off, is loaded only through a function marked `unsafe`, whose caller answers for the build; since `unsafe` code is allowed in `badwire-divert` only, the service's way to an Administrator's own build is a function there, still to be designed (`docs/findings/vm-harness.md`).
- The Authenticode check is `WinVerifyTrust` with the generic verification policy on the file's embedded signature, without a revocation check and without network retrieval, so its result does not depend on what the machine can reach. It is not what Code Integrity decides when the driver starts: a file that passes can still be refused there with error 1275. Whether this is the check the product wants (which signature, revocation, catalog signatures) is an open question in `docs/findings/vm-harness.md`.
- The verification opens each of the two files once, for reading and sharing only read access, hashes it through that handle, and keeps both handles open: in the proof it returns, and in the library loaded from it, for as long as either lives. Until then Windows refuses every other open of the files for writing or deleting. So the library that is loaded is the file that was hashed, and when `WinDivertOpen` installs the driver service itself, the driver file it registers is the file that was hashed. When a service named `WinDivert` is already registered, `WinDivertOpen` starts that service, and the driver that starts is that service's, whatever file it points at; T-DRV-1 refuses to load when such a service exists, and whether the service checks a registered service's image path before it opens is an open question for M1 in `docs/findings/vm-harness.md`. A file that another program has open for writing, and a file that is a link, fail the verification. So does a folder that is reached through a link or another redirection, which two checks look for with each file held. First, the verification asks the system for the final path of what the file's path leads to, and refuses, naming both paths, unless that is the path it was given, compared without the `\\?\` prefix and ignoring the case of ASCII letters: a substituted or mapped drive, a short (8.3) name and a link that leads to a path spelled otherwise are refused this way. Second, it looks at every folder on the path, from the file's own up to the drive's root, without following it, and refuses, naming the folder, one that is a reparse point: a junction, a symbolic link or another one, also where the path it leads to differs from its own only in the case of letters, which the comparison cannot see where names are case-sensitive. A folder whose attributes cannot be read is refused too. A volume mounted on a folder is believed to make that folder a reparse point, and so to be refused; no test shows it. So an install directory that is reached through a link on purpose must be given by its real path. The handles hold the files and not the path: that the path keeps leading to them rests on Windows refusing to rename or replace a folder while a file below it is open, and both checks read the path by name after the file was opened, so a link swapped for a real folder in between is not seen. So the folders on the path must still be writable by Administrators only. Section 10 (Install directory) says that of `%ProgramFiles%\badwire` itself; for the folders above it this rests on the Windows defaults for `%ProgramFiles%` and the drive root, and no check of badwire enforces it. Both points are open in `docs/findings/vm-harness.md`.
- `badwire service uninstall` removes the driver service only if the Reflect handle shows no other WinDivert user.
- `badwire doctor` prints the loaded driver version from `WINDIVERT_PARAM_VERSION_MAJOR` and `MINOR`, and warns if another tool loaded a different one. On ARM64 Windows, where x64 kernel drivers cannot load, it and the installer stop with a clear message. It also reports the Windows Driver Policy mode and any Code Integrity event that names the WinDivert driver.
- `badwire doctor` never installs or starts the driver, and `WinDivertOpen` does both when no driver is loaded. So doctor first reads the state of the service named `WinDivert` with `sc.exe query`, which only reads, and opens nothing unless that service runs: no such service is the plain result "not loaded". Only when it runs, the process is elevated and the two files passed the verification above does doctor load `WinDivert.dll` and open a handle: NETWORK layer, filter `false`, the flags SNIFF and `WINDIVERT_FLAG_NO_INSTALL`. With that flag `WinDivertOpen` fails with error 1060 when the driver is not loaded and installs nothing, so a driver that stops between the query and the open is reported as stopped, with a warning: the refused open shows that no driver is loaded, not that its service is no longer registered. Doctor reads the two version parameters and closes the handle. A loaded driver that the library cannot use is refused by `WinDivertOpen` with error 654; doctor reports that as the warning for a different driver, without a version. A driver loaded under another service name is not found by the query, and is reported as not loaded.
- `badwire doctor` reads `WinDivert.dll` and `WinDivert64.sys` in the folder of its own executable: `badwire.exe` is installed in the folder of `badwired.exe`, where the files ship. It takes no flag that names another folder. The program may have been started through a link, a substituted or mapped drive or a short name, and the verification refuses such a path; so doctor first asks the system for the real path of that folder, and reads, verifies and, when a driver runs, loads from there. It reports that folder, and beside it the path it was started through when that is another. If the real path is refused as redirected all the same, doctor says that badwire has to be installed in a folder that no link leads to, because no other path can be given. For each file it reports the length, the SHA-256, the pinned SHA-256, and what `WinVerifyTrust` said, and for the pair the result of the verification above with the default pins.
- WinDivert is dual-licensed under LGPL v3 or GPL v2. The project uses it under the LGPL v3 option, ships its license text and loads it dynamically.

The project's own code is dual-licensed `MIT OR Apache-2.0`. The repository carries `LICENSE-MIT` and `LICENSE-APACHE`, every source file has an SPDX header, and `cargo deny` rejects copyleft and unknown dependency licenses. WinDivert stays under its own license: the installer includes its license texts and a notice, and the matching WinDivert source is made available alongside each release.

## 4. Impairment modules

A rule applies an ordered chain of modules to every packet it claims. The catalog below covers every clumsy function (lag, drop, throttle, duplicate, out of order, tamper, TCP reset, bandwidth) and adds statistical models, connection-level faults, DNS, MTU and adapter control.

### Behaviour common to all modules

- **Order.** Modules run in the order written. CLI shorthand flags use a fixed order: `dns`, `loss`, `corrupt`, `duplicate`, `bandwidth`, `delay`, `reorder`, `reset`.
- **Direction.** `direction: both | up | down`. `up` is outbound from this machine. `up:` and `down:` blocks give asymmetric parameters.
- **Condition.** `when:` takes a filter expression evaluated per packet, for example `tcp.Syn and not tcp.Ack`.
- **State scope.** `scope: rule | process | host | flow` decides whether state such as a token bucket or a loss-model state is shared or kept per process, remote host or flow.
- **Randomness.** Every probability accepts `correlation`, with the meaning it has in Linux netem. Each module instance has its own PRNG stream.
  - netem's meaning, as random `loss` builds it: for each packet the module draws a value `u` from 0 to 1 and mixes it with the value of the packet before, `x(n) = (1 - correlation) * u(n) + correlation * x(n - 1)`, with `x(1) = u(1)`; a packet is dropped when `x(n) < rate`. Exactly one value is drawn for each packet whatever the settings, so a live change does not move the stream. With `correlation` 0 each packet is dropped with probability `rate`, independently. Above 0 losses come in bursts and the share dropped is no longer `rate`: below a rate of one half it is smaller (at 5% and a correlation of 25%, about 0.2% in a simulation), above it larger. At `correlation` 1 the first value never changes, so every packet or none is dropped. The formula is that of `get_crandom` and `loss_event` in netem's source, `sch_netem.c`; the manual page gives none. Whether badwire keeps it is open (interface-questions, Q56).
- **Units.** Durations `250us`, `150ms`, `1.5s`. Rates in decimal bits per second: `256kbit`, `5mbit`, `1gbit`. Sizes `1500b`, `64kB`, `1MiB`. Probabilities `2.5%` or `0.025`.
- **Distributions.** Any duration can be `{dist, mean, stddev, min, max}`. `100ms±20ms` is shorthand for a mean with jitter in the module's distribution.
- **Live change.** Every parameter can be changed while packets flow; scenarios can ramp numeric parameters over time.

Parameter names and model definitions follow [tc-netem](https://man7.org/linux/man-pages/man8/tc-netem.8.html) wherever netem has an equivalent, so existing netem settings carry over.

### Timing

| Module | Effect | Parameters |
| --- | --- | --- |
| `delay` | Holds each packet for a time drawn per packet | `time`, `jitter`, `distribution` (constant, uniform, normal, pareto, paretonormal, lognormal, or a table file; default normal), `correlation`, `keep_order` (default true: jitter never reorders a flow) |
| `slot` | Releases held packets only at slot boundaries, like a bursty Wi-Fi, LTE or cable MAC | `min`, `max` or a distribution, `packets`, `bytes` per slot |
| `stall` | Holds all packets for a period, then releases them in one burst | `every` or `probability`, `for`, `max_held`, `on_overflow: drop or release` |

### Loss

| Module | Effect | Parameters |
| --- | --- | --- |
| `loss` (random) | At `correlation` 0, drops each packet with probability `rate`, independently. Above 0, losses come in bursts and the share dropped differs from `rate` (Randomness, above) | `rate`, `correlation` |
| `loss` (gilbert) | Gilbert-Elliott burst loss | `p`, `r`, `loss_bad`, `loss_good` |
| `loss` (state) | Four-state Markov loss | `p13`, `p31`, `p32`, `p23`, `p14` |
| `loss` (pattern) | Deterministic loss | `every: N`, `burst: M`, or an explicit bit string; `first: N` per flow |
| `blackhole` | Drops everything silently, like a pulled cable. With `direction`, gives a half-open link | none |
| `outage` | Repeating blackhole | `every`, `for`, `jitter` |

### Rate and queueing

| Module | Effect | Parameters |
| --- | --- | --- |
| `bandwidth` | Token bucket with a bounded queue | `rate`, `burst`, `queue` (packets, bytes or time), `aqm: tail, head, codel or red`, `ecn` (mark instead of drop), `overhead` bytes per packet |
| `bandwidth` (trace) | Follows a recorded rate over time | `trace` (CSV of time and rate, or a packet-delivery trace), `loop` |
| `pps` | Caps packets per second | `rate`, `burst`, `queue` |

### Ordering and duplication

| Module | Effect | Parameters |
| --- | --- | --- |
| `reorder` | Sends some packets ahead of earlier ones | `rate`, `correlation`, `gap`, or `swap_window: K` packets |
| `duplicate` | Sends extra copies | `rate`, `count`, `correlation`, `spacing` between copies |

### Corruption and rewriting

| Module | Effect | Parameters |
| --- | --- | --- |
| `corrupt` | Flips bits | `rate`, `bits`, `region: payload, transport, ip or any`, `checksum: fix or keep`. `fix` delivers corrupt data to the application; `keep` makes the receiving stack discard the packet |
| `truncate` | Cuts the payload and fixes length fields | `to` bytes, `rate` |
| `rewrite` | Sets header fields | `ttl`, `dscp`, `ecn`, `df`, `tcp.window` (0 gives a zero-window stall), `tcp.mss` on SYN |
| `payload` | Same-length find and replace in the payload | `find`, `replace` (hex or text), `rate` |

### Connection faults

| Module | Effect | Parameters |
| --- | --- | --- |
| `reset` | Forges a TCP RST | `to: local, remote or both`; trigger `rate`, `after_bytes`, `after`, or the scenario action `reset_now` |
| `refuse` | Answers a SYN with RST, so connect fails at once | `rate` |
| `connect_timeout` | Drops SYNs silently, so connect hangs until the stack gives up | `rate`, `first: N` |
| `icmp` | Drops the packet and answers with a forged ICMP or ICMPv6 error | `type: host_unreachable, net_unreachable, port_unreachable, admin_prohibited or ttl_exceeded`, `rate` |
| `idle_timeout` | Emulates NAT binding expiry: once a flow is idle for the period, its later packets are dropped | `after`, `action: drop or reset`, per-protocol overrides |
| `lifetime` | Ends a flow by age or volume | `after`, `after_bytes`, `action: drop or reset` |
| `socket_block` | Fails the target process's bind, connect, listen or accept calls before any packet exists. Needs a process match | `ops` |

The error an application sees from `socket_block` is to be recorded in M5; the WinDivert documentation does not state it. Close events cannot be blocked, so the fault covers bind, connect, listen and accept only.

### MTU

| Module | Effect | Parameters |
| --- | --- | --- |
| `mtu` | Enforces a path MTU | `size`, `mode: drop` (silent, a PMTU blackhole), `icmp` (drop and send fragmentation-needed or packet-too-big) or `fragment` (IPv4 without DF) |

### DNS

| Module | Effect | Parameters |
| --- | --- | --- |
| `dns` | Acts on plaintext DNS over UDP and TCP port 53 | `names` (globs), `qtypes`, `action: drop, delay, nxdomain, servfail, refused, nodata, truncate` (sets TC to force TCP retry) or `answer` (given addresses), `ttl` |

Encrypted DNS (DoH, DoT, DoQ) cannot be parsed. Block it with a host or port rule to force fallback.

### Adapter control

`adapter` is a scenario action, not a per-packet module. `adapter: {name, state: disabled | enabled}` and `wifi: disconnect` cause a real media disconnect, so Windows raises network-change notifications that a blackhole does not. It acts outside WinDivert and needs `--allow-adapter-control`.

### Scripted

`lua` runs a per-packet hook that can pass, drop, hold, duplicate or modify the packet. Section 6 defines the API.

### Presets

A preset is a named module chain in `presets/*.yaml`, applied with `badwire preset apply <name>`. Every shipped preset copies published values and cites them; none are invented.

- **Sources, in order of preference:** throttling profiles in browser developer tools, WebPageTest connection profiles, Apple's Network Link Conditioner, then standards bodies and measurement reports from reputable publishers.
- **Citation in the file:** each preset records its source, URL and retrieval date. `badwire preset show <name>` prints the values with the citation.
- **Naming:** `<source>-<profile>`, so results are comparable with the tool the profile came from. Generic aliases such as `3g` and `lte` each point to one named preset.
- **No source, no preset.** A profile with no citable source is not shipped. Tunnel and elevator outages ship as example scenarios instead.
- **User presets** live in `%ProgramData%\badwire\presets` and may use any values.
- **Timing:** the preset list and values are fixed in M6, when each source is opened and checked.

### Definition of done for a module

- [ ] Deterministic unit tests with the virtual clock
- [ ] A statistical property test over at least 100,000 packets with a fixed seed
- [ ] A golden-trace test (pcap in, pcap out)
- [ ] A VM test with `badwire-probe` (section 12)
- [ ] Schema, CLI flag, Lua binding and a reference page

## 5. Targeting and rules

A rule pairs a target with a module chain. A target can be the whole device, one adapter, one application, one remote host or one flow, and every targeting feature is scriptable from scenarios, the CLI, the API and Lua.

### Target scopes

| Scope | Selects | Selector keys |
| --- | --- | --- |
| Device | All IP traffic of this machine | `all: true`; needs `--all-traffic` |
| Adapter | Traffic on one interface | `interface: {name, index, type: wifi, ethernet, vpn or loopback}` |
| Application | Traffic owned by matching processes | `process: {...}` (below) |
| Remote | Traffic to or from addresses, ports or hostnames | `remote: {addrs, cidrs, ports, hosts}`, `protocol` |
| Flow | One connection | `flow: {protocol, local, remote}` |
| Gateway | Traffic routed through this machine | `forwarded: {clients}` |

Keys of different kinds combine with AND. Lists inside one key combine with OR. `not:` negates any block. `filter:` accepts raw WinDivert filter text as an escape hatch.

### Rule model

```yaml
groups:
  victims:
    process:
      any:
        - path: 'C:\Program Files\Acme\updater.exe'
        - name: acme-helper.exe
      include_children: true

rules:
  - name: slow-updater
    priority: 100
    target:
      group: victims
      remote: {hosts: ['*.acme.example'], ports: [443]}
      protocol: [tcp, udp]
    chain:
      - delay: {time: 200ms, jitter: 40ms}
      - loss: {rate: 2%}
    ttl: 10m
```

- Rules are checked in descending `priority`. The first match claims the packet. Rules of equal priority are checked in the order they were added.
- `continue: true` lets lower rules also apply; their chains run in priority order.
- A packet no rule claims is reinjected at once, unmodified.
- Each rule has `enabled`, `ttl`, `tags` and its own `seed` offset.

### Application targeting

Faults can apply to one application while every other process on the device keeps a clean network.

| Selector | Matches | Notes |
| --- | --- | --- |
| `pid` | One process instance | Paired with the process creation time, so a reused PID never matches |
| `path` | Full image path; case-insensitive; globs and environment variables allowed | Also matches processes started later |
| `name` | Image file name |  |
| `cmdline` | Regular expression on the command line | Separates several `java.exe`, `python.exe` or `node.exe` instances |
| `service` | Windows service name | Resolves to the hosting process; a shared `svchost.exe` matches every service in it |
| `package` | MSIX or UWP package family name |  |
| `user`, `session` | Account name or SID; session ID |  |
| `window_title` | Regular expression on a top-level window title | Resolved to a PID when the rule loads; the GUI has a pick-window tool |
| `include_children` | Descendants of any matched process, including ones started later |  |
| `job` | Every process launched by `badwire exec` | Exact tree tracking through a Job object |
| `exclude` | Any selector above, subtracted |  |
| `side` | For loopback flows: `source`, `destination` or `either` (default) | Both ends are local processes |

#### How ownership is resolved

1. The tracker reads SOCKET and FLOW events. Each carries a process ID, protocol, local and remote address and port, and a timestamp.
2. The tracker passes them to the engine as side-band events, each with the kind of operation: bind, listen, connect, accept or established. The engine maintains the endpoint table from protocol, local address and local port (and the remote pair once known) to the owning process, so that the order of events and packets is decided in one place and tested in tier 1. Bind and listen events register a local port before the first packet exists.
3. When the first process rule is enabled, the table is seeded from the system's owner-PID tables (`GetExtendedTcpTable`, `GetExtendedUdpTable`) for IPv4 and IPv6, because the FLOW layer does not report flows older than its handle.
4. A process ID is resolved once to an identity: image path, command line, parent, user, session, package and services. The identity is cached under PID plus creation time, and a process handle is held to detect exit. `process_start` means first seen by the tracker: at the process's first socket operation, or in the seed of step 3. The host feeds the engine a process's start event before the first flow event that names the process.
5. Each new flow is classified once against all process selectors. The verdict is cached in the flow record, so the per-packet cost is one hash lookup.
6. If a packet arrives for a flow with no known owner while a process rule is enabled, the engine holds it for up to `classify_grace` (default 5 ms) and orders it against tracker events by capture timestamp. On timeout it asks the host for the owner through a request in `Outbox` (section 2). The host queries the owner-PID table on the tracker thread and answers through `notify`, and the engine waits one more `classify_grace` for the answer. If the owner is still unknown, the packet matches no process selector and passes; `unclassified_passed` counts these.

#### Guarantees

- Packets of non-matching processes are never dropped, modified or reordered. Their only cost is one user-mode round trip.
- A process selector that matches nothing is not an error; the rule waits for a matching process.
- A process field that cannot be read, as for a protected process, never causes impairment: a selector that includes does not match on it, and an `exclude` selector on it does exclude. A counter and `badwire explain` say when this happened.
- When a matched process exits, its flows and state are released and a `process_exit` event is emitted.

#### Capture cost

The NETWORK layer cannot filter by process, so an application-only rule diverts all traffic of its protocols and passes non-target packets straight back. Adding `remote` ports or hosts narrows the driver filter. `capture: narrow` restricts the driver filter to the target's current local ports and reopens the handle as they change; it has lower overhead but can miss the first packets of a new flow. It is experimental and lands in M8.

#### Limits to document for users

- **DNS.** Lookups are usually sent by the DNS Client service, not by the application, so a per-application rule does not see them. Use the `dns` module with `names`. Attribution through the DNS Client ETW provider is planned for M8.
- **Kernel traffic.** SMB and HTTP.sys listeners (IIS) are owned by the System process, PID 4.
- **WSL2, Hyper-V guests and containers.** Their packets are forwarded traffic with no Windows process. Target them by address in gateway mode.
- **VPN clients.** On the tunnel adapter, packets belong to the application. The encapsulated packets belong to the VPN process.
- **Handed-over sockets.** WinDivert reports the process that executed each socket operation, so a connection opened by one process and then passed to another stays attributed to the opener. A test in M5 confirms this.

#### Launching an application under the tool

`badwire exec --scenario flaky.yaml -- myapp.exe --flag` creates the process suspended inside a Job object, registers the job as a temporary target group, resumes it, runs the scenario, removes the rules when the job ends and returns the child's exit code. The group exists before the application's first socket call, so no packet escapes.

### Scriptable targeting

Targets are data that scripts can change while rules stay in place.

- **Target groups.** A group is a named, live set of selectors. Rules reference it with `target: {group: <name>}`.
- **Live edits from every surface.** `badwire target add|rm|set|list|show`, the API methods `target.add`, `target.remove`, `target.set`, `target.list`, and `badwire.target(name)` in Lua.
- **Member lifetime.** Each member can carry a `ttl`; expired members drop out without touching the rule.
- **Immediate effect.** A membership change bumps a generation counter. Existing flows are re-classified on their next packet.
- **Lua classifiers.** `badwire.classify(group, fn)` registers a function called once per new flow, and again when the group changes. It receives the flow and the owning process and returns true or false. The result is cached; it never runs per packet.
- **Event hooks.** `process_start`, `process_exit`, `flow_open`, `flow_close` and `dns_answer` events are available to Lua and as scenario triggers, so a script can retarget as the system changes.
- **Introspection.** `badwire ps` lists processes with live flows; `badwire flows --json` lists flows with owner, matched rule and group.

```
badwire apply --pid 4312 --loss 5%
badwire apply --process "C:\Games\game.exe" --tree --delay 120ms+-30ms --for 5m
badwire apply --service Spooler --blackhole
badwire target add victims --name chrome.exe --cmdline "--type=utility" --ttl 10m
badwire target rm victims --pid 4312
badwire exec --scenario flaky.yaml -- myapp.exe --flag
```

```lua
-- Impair only the renderer processes of one application, and only on port 443.
badwire.classify("victims", function(flow, proc)
  return proc.name == "acme.exe"
     and proc.cmdline:find("--type=renderer", 1, true) ~= nil
     and flow.remote_port == 443
end)

-- Add anything the launcher starts, for ten minutes.
badwire.on("process_start", function(proc)
  if proc.parent and proc.parent.name == "launcher.exe" then
    badwire.target("victims"):add{ pid = proc.pid, ttl = "10m" }
  end
end)
```

Fields available to classifiers and hooks:

| Object | Fields |
| --- | --- |
| `proc` | `pid`, `path`, `name`, `cmdline`, `parent`, `user`, `session`, `package`, `services`, `start_time` |
| `flow` | `protocol`, `local_addr`, `local_port`, `remote_addr`, `remote_port`, `direction`, `host`, `interface`, `loopback`, `opened_at` |

### Remote hosts by name

`remote.hosts` takes hostname globs. Names map to addresses in three ways, in this order:

1. DNS answers seen on the wire fill a name-to-address set that honours TTL.
2. The server name in a TLS ClientHello tags the flow directly.
3. `resolve: active` resolves the name when the rule loads and at each TTL expiry.

Encrypted Client Hello hides the server name and encrypted DNS hides answers; active resolution covers both. Server names in QUIC Initial packets are planned for M8.

### Direction and loopback

`up` is outbound from this machine and `down` is inbound. A loopback packet is captured once, so for loopback flows `up` means from the connection's initiator to its listener.

### Gateway mode

With `gateway: true` the service opens the Forward handle. It then impairs traffic that Windows routes for other devices, for example phones on the Windows mobile hotspot or guests behind Internet Connection Sharing. Targets are client addresses; no process information exists for forwarded packets.

## 6. Scenarios and scripting

Scripting has three layers on one engine: declarative scenario files for timelines, Lua for logic that depends on what happens at run time, and the CLI and API (section 7) for driving both from outside.

### Scenario files

A scenario is a YAML 1.2 file (JSON is accepted) holding variables, target groups, rules, a timeline and expectations. Its JSON Schema is generated from the Rust types and published as `schema/scenario.schema.json` for editor completion.

```yaml
version: 1
name: checkout-under-flaky-mobile
seed: 42
vars:
  app: 'C:\Program Files\Shop\shop.exe'
  loss: 3%
scripts: [lua/logic.lua]

groups:
  shop:
    process: {path: '${app}', include_children: true}

rules:
  - name: mobile
    enabled: false
    target: {group: shop}
    chain:
      - bandwidth: {up: {rate: 1mbit}, down: {rate: 8mbit}, queue: 100ms}
      - delay: {time: 60ms, jitter: 15ms}
      - loss: {rate: '${loss}'}

timeline:
  - at: 0s
    do: [{enable: mobile}]
  - at: 30s
    name: degrade
    ramp: {rule: mobile, set: chain.delay.time, to: 400ms, over: 20s}
  - at: 60s
    name: outage
    for: 8s
    do: [{add: {name: cut, target: {group: shop}, chain: [{blackhole: {}}]}}]
  - after: outage
    name: reconnect
    wait: {event: flow_open, group: shop, timeout: 15s}
    on_timeout: fail
  - at: +10s
    do: [{reset_now: {group: shop}}, {mark: forced reset}]
  - at: +20s
    do: [{stop: all}]

expect:
  - name: app survives
    process_alive: {group: shop}
  - name: reconnects within 15 s
    step_completed: reconnect
```

#### Timeline steps

| Field | Meaning |
| --- | --- |
| `at` | Start time from scenario start, or `+duration` after the previous step |
| `after` | Start when the named step ends |
| `wait` | Block until a trigger fires or `timeout` passes |
| `do` | Actions applied atomically |
| `for` | Undo this step's `add` and `enable` actions after the duration |
| `ramp` | Interpolate one numeric parameter; `curve: linear, ease or step` |
| `repeat` | `{times: N}` or `{until: duration}` around nested `steps` |
| `parallel` | Nested tracks that run concurrently |
| `choose` | Weighted random choice between branches, drawn from the scenario seed |
| `on_timeout` | `fail` or `continue` |

#### Actions

`enable`, `disable`, `add`, `remove`, `set` (rule, parameter path, value), `preset`, `target_add`, `target_remove`, `reset_now`, `adapter`, `capture` (start or stop a pcapng), `mark` (a named marker in the event log and capture), `lua` (call a function), `emit` (custom event to API subscribers), `pause`, `stop`, and `exec`.

`exec` runs a command on the client side, as the user who ran `badwire run`. The service never starts processes.

#### Triggers

`flow_open`, `flow_close`, `process_start`, `process_exit`, `dns_query`, `dns_answer`, `bytes` and `packets` (volume on a target), `idle` (no packets for a period), `stat` (a counter crossing a threshold), `signal` (raised by `badwire signal <name>` or the API, to synchronise with an external test harness) and `lua` (a predicate function).

#### Expectations

Expectations turn a scenario into a test. Each yields pass or fail in the report.

- `process_alive`, `process_exit_code`
- `step_completed`, `step_duration: {step, under}`
- `flow_reopened: {group, within}`, `no_flow_to: {hosts}`
- `stat: {rule, metric, above or below}`
- `lua: <function>`

`badwire run` writes a JSON report and, with `--junit`, a JUnit XML file. Exit codes are in section 7.

#### Variables, matrices and includes

- `vars` are overridden with `--set name=value`; `${env:NAME}` reads the client's environment.
- `matrix: {loss: [0%, 1%, 5%], rtt: [20ms, 200ms]}` with `badwire run --matrix` runs every combination in turn and reports each cell.
- `include: [presets/lte.yaml]` merges groups and rules from other files.
- `badwire validate` checks a file against the schema and semantic rules. `badwire explain` prints the resolved timeline, groups and compiled driver filter without touching the network.

#### Reproducibility

The scenario seed feeds every random draw: module streams, `choose` and Lua's `badwire.random()`. Two runs with the same seed make the same decision for the nth packet of each rule. Packet arrival times still vary between runs, so wall-clock traces are similar, not identical.

### Lua

Lua 5.4 is embedded through [mlua](https://docs.rs/crate/mlua/latest) with its vendored build, so no Lua installation is needed.

#### Sandbox

- Loaded libraries: base, `string`, `table`, `math`, `utf8`. `io`, `os`, `debug` and `package` are absent, as are `dofile` and `loadfile`.
- `require` resolves only pure-Lua files under the scenario's `lua/` directory.
- Each callback has an instruction budget and the state has a memory limit. Exceeding either aborts the callback and emits a `script_error` event.
- `on_script_error: pass | drop | stop` per rule decides what happens to the packet; the default is `pass`.
- `math.random` is replaced by the engine's seeded stream. Time comes from `badwire.now()`.

mlua's documentation says it does not provide absolute safety. Loading Lua into the service is therefore limited to Administrators by default; `lua.allow_users: true` in the service configuration extends it to `badwire-users`.

#### Two Lua states

| State | Runs on | Hosts |
| --- | --- | --- |
| Control | Control thread | Event hooks, timers, classifiers, timeline `lua` actions, expectations |
| Packet | Engine thread | Per-packet `lua` modules only |

The states share data through `badwire.shared`, a key-value store copied atomically between them. Control-state code can never stall the packet path.

#### API

| Call | Purpose |
| --- | --- |
| `badwire.rule(name)` | Handle with `:enable()`, `:disable()`, `:set(path, value)`, `:get(path)`, `:stats()`, `:remove()` |
| `badwire.add_rule(tbl)` | Create a rule from a table with the scenario's rule shape |
| `badwire.target(group)` | Handle with `:add{}`, `:remove{}`, `:set{}`, `:members()` |
| `badwire.classify(group, fn)` | Per-flow classifier (section 5) |
| `badwire.on(event, fn)` | Subscribe to any trigger event, plus `step` and `signal` |
| `badwire.after(dur, fn)`, `badwire.every(dur, fn)` | Timers on the engine clock |
| `badwire.flows{...}`, `badwire.procs{...}` | Query live flows and processes |
| `badwire.stats{...}` | Counter and rate snapshot for a rule, group or flow |
| `badwire.reset(selector)` | Forge a TCP reset now |
| `badwire.signal.raise(name)`, `badwire.signal.wait(name, timeout)` | Synchronise with other scripts or an external harness |
| `badwire.mark(text)`, `badwire.log(level, text)`, `badwire.emit(name, data)` | Markers, logs, custom events |
| `badwire.expect(cond, name)`, `badwire.fail(reason)` | Test verdicts |
| `badwire.shared` | Store shared between the two states |
| `badwire.now()`, `badwire.random()` | Engine time and seeded randomness |

#### Per-packet hook

```lua
-- scenario: chain: [{lua: {fn: shape}}]
function shape(pkt, flow)
  if pkt.tcp and pkt.tcp.payload_len > 1200 and badwire.random() < 0.3 then
    return badwire.hold("80ms")
  end
  if pkt.udp and pkt.payload:byte(1) == 0x17 then
    return badwire.drop()
  end
  return badwire.pass()
end
```

Verdicts are `badwire.pass()`, `badwire.drop()`, `badwire.hold(duration)`, `badwire.dup(n)`, `badwire.modify{...}` and `badwire.reset()`. `pkt` exposes `len`, `dir`, `ip`, `tcp`, `udp`, `icmp` header fields and a lazily copied `payload` string.

#### Closed-loop example

```lua
-- Raise loss by one point a second while the app still downloads above 500 kB/s.
badwire.every("1s", function()
  local s = badwire.stats{ group = "shop" }
  if s.down.bytes_per_s > 500e3 then
    local r = badwire.rule("mobile")
    r:set("chain.loss.rate", math.min(r:get("chain.loss.rate") + 0.01, 0.5))
  end
end)
```

## 7. Control interfaces

The CLI, the GUI and the client libraries all speak one JSON-RPC 2.0 protocol to the service. The CLI is the reference client, and every command has machine-readable output.

### CLI

| Command | Purpose |
| --- | --- |
| `apply [flags]` | Create an ad-hoc rule from flags. It lasts until `--for` expires, Ctrl+C, or `stop` |
| `run <file>` | Run a scenario. `--set`, `--seed`, `--matrix`, `--report`, `--junit`, `--detach`, `--start-on signal` |
| `exec --scenario <file> -- <cmd>` | Launch an application under a scenario (section 5) |
| `rule add, list, show, set, enable, disable, rm` | Manage rules |
| `target add, rm, set, list, show` | Manage target groups |
| `preset list, show, apply` | Presets |
| `signal <name>` | Raise a scenario signal |
| `reset <selector>` | Forge a TCP reset now |
| `status` | Service, driver, active rules, leases |
| `stats [--watch]` | Counters and rates by rule, group or flow |
| `flows`, `ps` | Live flows; processes with live flows |
| `events [--follow]` | Event stream as NDJSON |
| `capture start, stop, status` | pcapng capture |
| `pause`, `resume`, `stop` | `stop` removes all rules and releases held packets |
| `validate <file>`, `explain <file>` | Check and dry-run a scenario |
| `doctor` | Environment checks: elevation, driver version and signature, Windows Driver Policy mode, other WinDivert users, timer resolution, adapter offload, security products |
| `adapter list, offload` | Adapters and their offload settings |
| `service install, uninstall, start, stop, status` | Service lifecycle |
| `completions <shell>`, `version` | Shell completion; versions of CLI, service, API and driver |

Global flags: `--json`, `--connect <pipe or tcp://host:port>`, `--token-file`, `--standalone`, `--quiet`.

`apply` flags:

- **Target:** `--pid`, `--process` (name or path), `--tree`, `--service`, `--group`, `--host`, `--remote`, `--port`, `--proto`, `--iface`, `--dir`, `--filter`, `--all-traffic`
- **Faults:** `--delay`, `--jitter`, `--loss`, `--loss-model`, `--bw`, `--bw-up`, `--bw-down`, `--dup`, `--reorder`, `--corrupt`, `--stall`, `--reset`, `--blackhole`, `--mtu`, `--dns`, `--preset`
- **Lifetime:** `--for`, `--detach`, `--seed`, `--name`

`+-` is accepted wherever `±` is.

#### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success; all expectations passed |
| 1 | At least one expectation failed |
| 2 | Invalid scenario, rule or arguments |
| 3 | Environment error: service unreachable, driver missing, not elevated |
| 4 | Aborted: stopped by another client, lease lost, or dead-man timer fired |

`exec` returns the child's exit code when expectations pass. The JSON report always holds both the child's code and the verdict.

#### `doctor`

What exists now (task M0-09) is `badwire doctor`, with or without `--json`, and `--help`, alone or with `doctor`. Every other command, and every other flag, is refused with exit code 2 and the words `not implemented yet`, until its milestone builds it, also when `--help` stands beside it; a command line without a command, or with a word after `doctor`, is refused with exit code 2 and says which. `doctor` talks to no service, changes no setting and writes no file of its own. It reads with programs of Windows (`whoami.exe`, `sc.exe`, `CiTool.exe`, and `powershell.exe` for the event log), and those may leave their own traces, such as an event that logs the script PowerShell was given. It starts each of them without the environment variable `PSModulePath`: started from PowerShell 7, `badwire` inherits a module path with which Windows PowerShell cannot load some of its own modules (`Microsoft.PowerShell.Security`, for one), and without the variable Windows PowerShell builds its default.

It runs six checks, in this order. Each has an ID, a status, a one-line message and structured details.

| ID | What it reads | Status |
| --- | --- | --- |
| `elevation` | Whether the process is elevated | `ok`; `fail` when it is not: that is the environment error "not elevated" of exit code 3, and the checks that need Administrator rights are then skipped; `error` when it cannot be read |
| `architecture` | The machine's native architecture, from `PROCESSOR_ARCHITECTURE` of the system environment in the registry, which does not depend on how the process itself was built | `ok` on x64; `fail` on anything else, on ARM64 with the message that x64 kernel drivers cannot load there. After a `fail` doctor stops: the four checks below are `skipped` and read nothing. `error` when the architecture cannot be read; doctor then goes on |
| `driver_files` | `WinDivert.dll` and `WinDivert64.sys` in the folder of `badwire.exe`, taken by the path the system resolves it to, and the verification of section 3 with the default pins. The details hold that path as `folder`, and as `launch_folder` the path the program was started through when it is another, else null | `ok` when the verification passes; `fail` when it does not, naming the check and the file, and saying to install badwire in another folder when the resolved folder is itself refused as reached through a link; `error` when the folder of the program cannot be found, or its real path cannot be read |
| `loaded_driver` | The state of the service named `WinDivert`, and the version of the driver when it runs (section 3, Driver lifecycle and licensing) | `ok` when no such service exists, or when the driver reports the version of the pinned release, 2.2; `warning` when it reports another version, when `WinDivertOpen` refuses the loaded driver as one it cannot use (error 654, a driver older than 2.0 or not WinDivert's, whose version is then not read), when the service is registered and not running, or when the service ran at the query and no driver was loaded any more at the open (error 1060; the state is then `stopped_before_open`, because the service may still be registered); `skipped` when the driver runs and its version was not read, because the process is not elevated, its elevation could not be read, or `driver_files` did not pass; `error` when the state, the version or the handle could not be read, opened or closed |
| `driver_policy` | The Windows Driver Policy mode (section 14), from `CiTool.exe -lp -json` in `System32`. The two policies are found by their IDs, `{784C4414-79F4-4C32-A6A5-F0FB42A51D0D}` (audit) and `{8F9CB695-5D48-48D6-A329-7202B44607E3}` (enforce), never by name, because CiTool lists the vulnerable driver blocklist under the name "Microsoft Windows Driver Policy". A policy counts when it is listed as enforced and authorized. The mode is `enforcement` when the enforce policy counts, else `evaluation` when the audit policy counts, else `none` | `ok` for each of the three modes: the mode is a fact, not a fault; `skipped` when the process is not elevated, which CiTool needs, when its elevation could not be read, or when this Windows has no `CiTool.exe`; `error` when CiTool fails or its output cannot be read, with the mode `unknown` when a policy's flags are neither true nor false. The mode is never guessed |
| `code_integrity_events` | The newest 512 events with ID 3076 (audited) or 3077 (blocked) in `Microsoft-Windows-CodeIntegrity/Operational`, of which those whose data names WinDivert in any field, in any letter case, are listed with ID, time and record ID | `ok` when none names WinDivert and the log held fewer such events than the limit; `warning` when only audited loads do, and also when none does but the read stopped at its limit of 512, because older events were then not read and one of them may name WinDivert; `fail` when a blocked load does; `skipped` when the log may not be read and the process is not elevated or its elevation could not be read; `error` when it cannot be read otherwise. The query selects the two IDs before the limit applies, so the limit counts only such events. A log that could not be read is never reported as holding no events. When the log was read, the details hold the numbers of listed events of each kind as `audited` and `blocked`; a `warning` always holds `blocked` as 0 |

The verdict is the worst status of the checks, in the order `fail`, `error`, `warning`, `ok`; a `skipped` check adds nothing to it. The exit code is 0 for the verdicts `ok` and `warning`, 3 for `fail` and `error`, and 2 for a usage error. So `badwire doctor` without elevation exits with 3, the environment error "not elevated" of the table above. It does not stop there: it runs every check it can without elevation and reports them all, with the checks that need elevation `skipped`.

`--json` prints one JSON document on stdout and nothing else there:

```json
{
  "schema_version": 1,
  "tool": "badwire",
  "command": "doctor",
  "version": "0.0.0",
  "verdict": "ok",
  "checks": [
    {
      "id": "loaded_driver",
      "status": "ok",
      "message": "no WinDivert driver is loaded: no service named WinDivert exists; nothing was opened",
      "details": { "state": "not_installed", "opened": false, "version": null }
    }
  ]
}
```

`checks` holds the six checks, each once, in the order of the table; the example shows one, with part of its details. `schema_version` is raised when a key is removed or renamed or changes its meaning; a new key does not raise it. Without `--json`, doctor prints one line for each check (status, ID, message) and a last line with the verdict.

The other checks of the command table (other WinDivert users, timer resolution, adapter offload, security products) and `--bench` come with the parts of the product they read.

### Control API

- **Protocol.** JSON-RPC 2.0, one UTF-8 JSON object per line.
- **Default transport.** Named pipe `\\.\pipe\badwire`. Its ACL admits Administrators and members of the local group `badwire-users`.
- **Remote transport.** TCP, off by default, for driving a VM or lab machine from another host. It requires a bearer token from `%ProgramData%\badwire\token` and supports TLS.
- **Handshake.** `hello` carries client name, API version and token; the reply carries server version, capabilities and a lease ID.
- **Leases.** Rules belong to the connection that made them and are removed when it ends, unless created with `detach: true`.
- **Transactions.** `rule.transaction` applies several changes between two packets.
- **Errors.** JSON-RPC errors carry `code`, `message` and `data.path`, the path of the offending field.
- **Schema.** `badwire-proto` generates JSON Schema for every method. Reference documentation and the client libraries are generated from it.

| Namespace | Methods |
| --- | --- |
| `rule` | `add`, `update`, `remove`, `list`, `get`, `enable`, `disable`, `set_param`, `transaction` |
| `target` | `add`, `remove`, `set`, `list`, `get` |
| `scenario` | `load`, `start`, `pause`, `resume`, `stop`, `status`, `signal` |
| `engine` | `status`, `pause`, `resume`, `stop_all` |
| `stats` | `snapshot`, `subscribe` |
| `flows`, `procs` | `list`; `flows.reset` |
| `events` | `subscribe`, `unsubscribe` |
| `capture` | `start`, `stop`, `status` |
| `lua` | `load`, `eval` (control state only) |
| `preset`, `adapter`, `doctor` | `list`, `apply`; `list`, `set_offload`; `run` |

Server notifications: `event`, `stats`, `step`, `lease_expiring`.

```json
{"jsonrpc":"2.0","id":1,"method":"hello","params":{"client":"pytest","api":1}}
{"jsonrpc":"2.0","id":1,"result":{"api":1,"server":"0.1.0","lease":"L-7f3a"}}
{"jsonrpc":"2.0","id":2,"method":"rule.add","params":{"name":"lossy","target":{"process":{"pid":4312}},"chain":[{"loss":{"rate":0.05}}],"ttl":"60s"}}
{"jsonrpc":"2.0","id":2,"result":{"rule":"lossy","generation":12}}
{"jsonrpc":"2.0","method":"event","params":{"t":1834.120331,"type":"flow_open","rule":"lossy","pid":4312,"remote":"203.0.113.7:443"}}
```

### Client libraries

| Library | Contents |
| --- | --- |
| Rust `badwire-client` | Typed client used by the CLI and GUI |
| Python `badwire` | Sync and asyncio clients, context managers, a pytest plugin with a `badwire` fixture |
| PowerShell `BadWire` | Cmdlets such as `Add-BadWireRule`, `Start-BadWireScenario`, `Stop-BadWire`; Pester helpers |
| .NET `BadWire.Client` | Typed client for xUnit and NUnit tests; milestone M8 |

```python
from badwire import BadWire

with BadWire() as wire:
    with wire.rule(target={"process": {"name": "shop.exe"}},
                 chain=[{"delay": {"time": "200ms"}}, {"loss": {"rate": "2%"}}]) as rule:
        run_checkout_test()
        assert rule.stats().dropped > 0
```

### Service configuration

`%ProgramData%\badwire\config.yaml` holds the pipe ACL group, the TCP listener, protected ports, default and maximum rule lifetimes, memory limits and log locations. `badwire service install` writes defaults; the service reloads the file on change.

## 8. Observability

Every engine decision is counted and can be logged and captured, and the tool measures its own timing error so results can be trusted.

### Metrics

Metrics exist per rule, per module and per direction, with roll-ups per group, process and flow.

| Metric | Kind | Meaning |
| --- | --- | --- |
| `matched`, `passed`, `dropped`, `held`, `duplicated`, `reordered`, `corrupted`, `forged`, `resets_sent` | Counters, in packets and bytes | What the chain did |
| `packets_per_s`, `bytes_per_s` | Rates over 1 s and 10 s | Throughput before and after the chain |
| `queue_depth`, `queue_bytes`, `held_packets` | Gauges | Current backlog |
| `applied_delay` | Histogram | Delay the engine intended per packet |
| `release_lateness` | Histogram | Actual release time minus scheduled time: the tool's own timing error |
| `user_mode_latency` | Histogram | Capture to reinjection for packets that passed untouched |
| `overload_bypass`, `overload_dropped`, `unclassified_passed`, `unparsed_passed`, `oversize_dropped`, `buffer_bypass`, `held_cap_dropped`, `send_refused`, `script_errors`, `tap_dropped` | Counters | Health; any non-zero value is flagged in reports |

Histograms use log-linear buckets from 1 microsecond to 60 seconds.

The engine counts `matched`, `passed`, `dropped`, `held` and `held_packets` itself, for each rule and for each module of its chain, from the verdicts and from what later happens to a held packet. Only the engine knows whether a packet that a module asked it to hold was released at its time, released early, dropped at the memory cap or discarded, so the counters do not depend on module code. A module reports through `stats` only what the engine cannot see. The engine ignores every field of that report that it counts itself; in M1 that is every field, so a snapshot takes nothing from `stats`. For a rule, `matched` is the packets it claimed, `passed` those that left the chain for the wire, `dropped` those that were not sent, and `held` the holds its modules began; `held_packets` is what is held now. While no module adds packets of its own, `matched` equals `passed` plus `dropped` plus `held_packets`, taken over both directions. A module that emits packets adds them: a duplicate continues at the next module and counts at each later module and, at the end of the chain, as `passed` or `dropped` for the rule, but not as `matched`; a forged packet goes to the wire and counts nowhere; a packet a module replaces counts as `dropped`. A packet a rule claimed that bypasses its chain because the engine is behind counts as `matched` and `passed` for the rule and for none of its modules, and one dropped under `overload: drop` as `matched` and `dropped` (whether the bypass comes before or after rule matching is open: `docs/findings/interface-questions.md`, Q37). `held_cap_dropped` counts the packets tail-dropped at the held-packet memory cap, and `overload_dropped` those dropped under `overload: drop` (section 10).

### Flow table

Each flow records protocol, addresses and ports, owning process, hostname, interface, TCP state, packets and bytes each way, open and last-seen times, the rule and group that matched, and per-fault counts.

### Event log

- NDJSON, one event per line, written to `%ProgramData%\badwire\logs\events-<run>.ndjson` and streamed to API subscribers.
- Every event has `t` (seconds on the engine clock), `wall` (UTC), `type` and `run`.
- Types: `rule_added`, `rule_changed`, `rule_removed`, `target_changed`, `step_started`, `step_ended`, `trigger_fired`, `flow_open`, `flow_close`, `process_start`, `process_exit`, `reset_sent`, `dns_action`, `mark`, `expectation`, `script_error`, `overload`, `lease_expired`, `panic_stop`.
- `trace: {rule, sample: 1%}` adds per-packet verdicts (rule, module, verdict, delay) for a sampled share of packets.

### Packet capture

- Captures are pcapng files with two interfaces: `pre` holds packets as captured and `post` holds them as reinjected. Wireshark then shows both sides of every fault.
- Each packet carries a comment with the rule, the verdict and the owning process.
- A dropped packet appears on `pre` only, commented `dropped by <rule>/<module>`.
- A modified packet appears on `pre` as captured. The planned mechanism, built in M6: while a capture runs, the engine keeps a copy of a packet's captured bytes at its first modification and hands it back with the packet and a note (rule, module, verdict). Only modified packets cost a copy.
- `mark` actions are written as a comment on the next packet and as an event.
- Options: `--rule`, `--group`, `--snaplen`, `--max-size`, `--ring <files>`.

### Run report

`badwire run --report out.json` records the scenario and seed, versions of the tool, driver and Windows build, the timeline with actual step times, expectation results, per-rule totals, a timing-accuracy summary (`release_lateness` at p50, p99 and max) and any health warnings. `--junit` maps each expectation to a test case.

### Other outputs

- `badwire stats --watch` shows a live table in the terminal.
- Service lifecycle and safety events (panic stop, dead-man timer, driver errors) go to the Windows Event Log.
- A Prometheus text endpoint on loopback is opt-in and lands in M8.

## 9. GUI

The GUI is an unprivileged client of the control API, built in Rust with egui. It offers nothing the CLI cannot do.

| Screen | Shows | Actions |
| --- | --- | --- |
| Dashboard | Master switch, active rules, live charts of throughput, applied delay and loss, health warnings | Panic stop, pause, one-click presets |
| Applications | Processes with live flows: icon, name, path, PID, rates | Impair this application, pick a window with a crosshair, add to a group |
| Rules | Rule list and editor: target builder, module chain with drag to reorder, live sliders | Enable, disable, duplicate, export |
| Scenario | Timeline with tracks, playhead, step states and expectations | Load, start, pause, skip a step, raise a signal |
| Flows | Filterable flow table with owner and matched rule | Reset a flow, impair a flow, copy as target |
| Events and capture | Live event stream; capture controls | Start and stop capture, open the file in Wireshark |
| Presets | Preset cards with their module chains | Apply to a target |
| Settings | Local or remote service, protected ports, hotkey, theme |  |

Required behaviour:

- **Copy as CLI and Copy as YAML** on every rule and target form. This teaches scripting and proves parity.
- **Tray icon** showing idle, active or paused, with panic stop. A configurable global hotkey triggers panic stop from any application.
- **No private state.** The GUI stores window layout only. Rules and groups are saved as scenario files.
- **Remote use.** The GUI can connect to a service in a VM over TCP.
- **No service installed.** The GUI offers to install it, or starts `badwire --standalone` elevated and connects to its pipe.
- **Live edits** are sent as `rule.set_param`, debounced to one call per 50 ms.
- **Accessibility.** Full keyboard navigation and per-monitor DPI scaling are required. Screen-reader and high-contrast support are whatever egui provides and are not release requirements; the CLI covers every function.

`badwire-gui` may depend on `badwire-client` and `badwire-proto` only. CI fails if it links `badwire-core` or `badwire-divert`.

## 10. Safety and security

The tool can cut a machine off its network, so it fails open, limits its own blast radius and treats its control surface as a privilege boundary.

### Fail-open behaviour

| Failure | Required behaviour |
| --- | --- |
| Service crashes or is killed | Its WinDivert handles close with the process and diversion stops. Packets held in user mode are lost, which the network sees as one short loss burst |
| Client disconnects | Its lease ends, its non-detached rules are removed and their held packets are released |
| Rule outlives its `ttl` | The rule is removed and its held packets are released. Default `ttl` is 30 minutes; `--no-ttl` must be given explicitly |
| A rule's hold on its packets ends | The engine owns every held packet, in its heap and in the queues it keeps for modules, so releasing never depends on module code. It releases a rule's held packets at once, in order, straight to the wire, when the rule is removed for any reason (`stop`, `rule.remove`, `ttl`, a lost client, an expired lease), disabled, paused or structurally changed (section 2), when the system suspends, and for a flow, process or target member whose per-scope state ends. In order means by capture time, and by the engine's sequence number where capture times are equal. With `--discard` the packets are dropped instead, and their buffers return to the host |
| Remote controller goes silent | TCP leases need a heartbeat every 2 s and expire after 10 s, because a blackholed controller cannot send `stop` |
| Engine falls behind | The engine measures its lag at ingest as the current time minus the capture time. Above `overload_lag` (default 20 ms, to be confirmed against M1's baseline) packets bypass the chain unmodified and `overload_bypass` counts them; the engine returns to normal when the lag falls below half the threshold. Every packet except a "pass only" one is measured, whether a rule claims it or not; a capture time after `now` is a lag of zero. A threshold of zero puts the engine behind at the first lag above zero and never lets it return, which suits tests only. `overload: drop` is the alternative. When the capture ring is full the capture thread waits, and the driver drops what it has queued for longer than its queue time; the bypass keeps the engine fast enough to empty the ring |
| Held-packet memory cap reached | New packets for the full queue are tail-dropped and counted. The engine counts the cap itself, over its heap and every queue, as buffer capacity. The cap refuses no hold whose time has come: a packet that resumes during a late `poll` and is held again until a time that is not after `now` leaves in that same `poll`, whatever the cap |
| A captured packet fits no small buffer | The capture loop retries with a buffer of the largest size. A packet larger than that is discarded by the backend and `oversize_dropped` counts it (section 3) |
| The host runs out of spare buffers | Traffic passes unimpaired; it is never blocked. The capture thread receives into the spare it keeps in reserve and marks the packet "pass only"; the engine passes it unmodified at once and `buffer_bypass` counts it. The thread waits at most one turn of the engine thread for that spare (section 3, Buffer sizes) |
| The driver refuses a packet on send | The backend skips it and sends the rest of its batch; `send_refused` counts it (section 3) |
| A data-path thread unresponsive for 2 s | A watchdog watches the engine thread, and the capture thread whenever it is not waiting inside a receive. It calls the backend's `abort`, which ends diversion when it returns (section 3), and logs `panic_stop`. If `abort` has not returned within 1 s, the watchdog ends the process, which stops diversion as in the first row. The watchdog is part of every host that diverts traffic, the standalone host of M1 included |
| A data-path thread ends without being asked to, or a receive or send fails as a whole | The host calls `abort` and logs `panic_stop`, as when a thread is unresponsive |
| System suspends | No packet is held across sleep. Before sleep the host pauses the engine, so every held packet is released and every packet passes (section 2, `Pause`), and it polls the engine and sends the released packets before it lets the system sleep. This pause is the host's own: a resume that a client, a scenario or a script asks for before wake takes effect on wake. Rules resume on wake, unless the user had paused them |
| Reboot | No rule survives a restart of the service, by design. For a permanently impaired lab machine or gateway, the documentation gives a startup-task recipe that runs a detached scenario at boot |

### Blast-radius limits

- **Protected ports.** RDP (3389), SSH (22), WinRM (5985, 5986) and the tool's own control port are excluded in the driver filter itself. `--allow-protected` overrides this per rule. The exemptions hold in the kernel: a backend that cannot keep exempted traffic from being diverted refuses to capture (section 3). As a second line of defence, the engine lets no rule impair a packet that matches the exemption list, whatever the backend delivered. The one exception is a rule given `--allow-protected`: the filter then admits those ports, and the engine still shields them from every other rule.
- **Device-wide rules** need `--all-traffic`.
- **Disconnect-class faults** (`blackhole`, `outage`, adapter actions) on non-loopback traffic ask for confirmation in an interactive terminal unless `--yes` is given.
- **Panic stop** is available as `badwire stop`, the tray icon, the global hotkey, `engine.stop_all`, and stopping the Windows service.

### Privilege boundary

`badwired` runs as LocalSystem and parses scenario files, API messages and Lua. All three are attack surface.

- **Pipe access.** Administrators and members of `badwire-users` may connect. The group is empty after install. Membership lets a user disrupt, and see metadata of, all traffic on the machine; the documentation says so plainly.
- **Administrator-only operations.** Payload capture, adapter control, gateway mode, the TCP listener, `lua.eval`, loading Lua scripts and editing service configuration.
- **No process creation.** The service never starts programs and never loads native Lua modules. `exec` actions run in the client.
- **File writes** stay inside `%ProgramData%\badwire`. Capture files are ACL'd to the requesting user.
- **Install directory.** `%ProgramFiles%\badwire` is writable by Administrators only. `WinDivert.dll` is loaded by absolute path after the hash and signature checks of section 3 (Driver lifecycle and licensing): the pinned library is checked by its hash, since the official one carries no signature, and the driver file by its hash and its signature.
- **TCP listener.** Off by default, bound to an explicit address, 256-bit random token compared in constant time, failed attempts rate-limited, TLS available.
- **Input limits.** Maximum message size, scenario size, rule count, group members and Lua memory are all bounded and configurable.
- **Parsers.** `badwire-packet`, `badwire-scenario` and `badwire-proto` contain no `unsafe` code and are fuzzed (section 12).
- **Audit.** Every control change is logged with the client's identity: the user SID for pipe clients, the token ID and remote address for TCP clients.

### Privacy

- Captures hold headers only by default; `--payload` (Administrators) includes payload bytes.
- Event logs contain hostnames and process paths. Default retention is 7 days.
- The tool sends no telemetry and opens no outbound connections of its own.

### Coexistence

- Antivirus, EDR and anti-cheat products may flag WinDivert. `badwire doctor` lists installed security products and the documentation explains the warning. The tool never tries to evade detection.
- Other WinDivert tools are listed through the Reflect handle. The Data handle's priority is configurable so the order relative to them is explicit.
- VPN clients and third-party firewalls are part of the VM test matrix.

### Authorised use

The documentation states that the tool is for machines and networks the user is authorised to test, and that gateway mode affects other people's devices.

## 11. Performance and timing

The numbers below are design targets for the reference VM in section 12, not measurements. M1 records a baseline, and the table is revised once at the end of M2.

### Targets

| Property | Target | Measured by |
| --- | --- | --- |
| Traffic no rule can match | Never diverted; throughput within 2% of a run without the tool | iperf3 with a rule on another port |
| Latency added to diverted but unimpaired packets | p50 at most 100 µs, p99 at most 1 ms | `user_mode_latency` |
| Delay accuracy for delays of 5 ms or more | Mean error at most 0.5 ms; p99 `release_lateness` at most 2 ms | `badwire-probe` over loopback |
| Loss accuracy, random model | Observed rate within 4 standard errors of the configured rate over 100,000 packets, at `correlation` 0 (above 0 netem's correlation moves the rate: section 4, Randomness; interface-questions, Q56) | `badwire-probe` |
| Bandwidth accuracy | Within 3% of the configured rate over any 10 s window after the first second | `badwire-probe`, iperf3 |
| Throughput through an impairing chain | At least 500 Mbit/s TCP and 100,000 packets/s UDP | iperf3, `badwire-probe` |
| Per-packet Lua hook | At least 50,000 packets/s with a trivial hook | `badwire-probe` |
| Concurrent flows | 100,000 | Synthetic flow generator |
| Rules | 1,000, with one hash lookup per packet after a flow's first packet | Criterion benchmark |
| Rule change | In effect when the API call returns | VM test |
| Panic stop | Traffic normal within 100 ms | VM test |
| Memory | Held packets capped at 256 MiB by default; idle service under 50 MiB | Soak test |

### Timer

- The engine thread waits on a waitable timer created with `CREATE_WAITABLE_TIMER_HIGH_RESOLUTION`, which [Microsoft documents](https://learn.microsoft.com/windows/win32/api/synchapi/nf-synchapi-createwaitabletimerexw) as supported from Windows 10 version 1803.
- On older builds it falls back to `timeBeginPeriod(1)`.
- `engine.spin: 200us` busy-waits for the last part of each deadline. It trades CPU for accuracy and is off by default.
- Packets due within `engine.coalesce` (default 100 µs) of each other are sent in one `WinDivertSendEx` batch.
- Capture and engine threads run above normal priority. `engine.priority: realtime` is opt-in.

### Data-path rules

- Per-flow verdict caching: rule matching and process classification run once per flow and again only when the rule or group generation changes.
- Packet buffers come from a pool. The steady state allocates nothing per packet.
- No locks on the data path. Counters are thread-local and merged when a snapshot is taken.
- Receive and send always use batches.
- Criterion benchmarks report nanoseconds per packet for each module. A regression of more than 10% fails the benchmark job.

### Reporting the floor

Virtual machines add timer jitter. `badwire doctor --bench` runs a 10-second self-test and prints this machine's measured `release_lateness`, so users know the smallest delay and jitter they can trust.

## 12. Testing

Tests run at two tiers: deterministic tests on any OS with no driver, and driver tests inside a local Windows VM started by one command. Agents run tier 1 on every change and tier 2 before a milestone closes.

### Tier 1: deterministic, no driver

| Kind | Covers | Tooling |
| --- | --- | --- |
| Unit | Each module on the virtual clock; scheduler; parsers; filter evaluator; timeline compiler | `cargo nextest` |
| Property | Packets are conserved, also across rule removal, pause and structural change; flow order holds under `keep_order`; a token bucket never exceeds rate times time plus burst; nothing is released before its deadline; equal seeds give equal output | proptest |
| Statistical | Delay distributions (Kolmogorov-Smirnov), loss-model stationary rate and mean burst length, correlation | Fixed seeds; tolerances derived from sample size |
| Golden trace | pcap in, scenario and seed, pcap and event log out | Snapshot files |
| Simulated service | The whole service, scenario runner, Lua and API over a fake packet backend and a fake process table | `SimBackend`, `SimProcessSource` |
| Race | Packet arrives before its tracker event; PID reuse; process exit during classification | Scripted event orders on the virtual clock |
| Protocol | Recorded JSON-RPC sessions replayed against the simulated service | Conformance suite |
| Fuzz | `badwire-packet` parsers, filter language, scenario parser, JSON-RPC decoder, Lua API | cargo-fuzz with a committed corpus |
| Benchmark | Nanoseconds per packet per module | Criterion |

`badwire-divert` hides the driver behind two traits. `PacketBackend` has a WinDivert implementation and `SimBackend`, which replays pcaps or synthetic flows. `ProcessSource` has a Windows implementation and `SimProcessSource`. Everything above those traits runs on Linux, macOS and Windows.

The gate on every commit is `cargo fmt --check`, `cargo clippy -D warnings`, `cargo nextest run` and `cargo deny check`.

### Tier 2: Windows VM

#### Reference VM

- A Hyper-V Generation 2 guest on the Windows 11 development machine: Windows 11, current release, 4 virtual CPUs, 8 GB RAM, dynamic memory off.
- Two virtual adapters: the Hyper-V Default Switch for internet access, and an internal switch with static addresses as the test network between host and VM.
- Secure Boot on. Whether the official WinDivert driver loads here, including with the Windows Driver Policy enforcing, is the first thing M0 checks (T-DRV-1 and T-DRV-2).
- A local administrator account for PowerShell Direct, which is the harness's control channel. OpenSSH Server is also enabled, as a target for the protected-port tests.
- No build tools. Binaries are built on the host with a static C runtime and copied in.
- A checkpoint named `clean` taken after setup, as a standard checkpoint of the running VM, so a restore returns a running machine in seconds.
- Automatic checkpoints off, so no start of the VM by the harness creates a checkpoint.

Windows 10 22H2 and a current Windows Server VM are secondary targets, run before each release. Windows 10 stays a target until its [Extended Security Updates program](https://www.microsoft.com/en-gb/windows/extended-security-updates) ends in October 2027. It is best-effort: a failure that appears only on Windows 10 is recorded and triaged, and does not block a milestone or a release.

#### One command

`cargo xtask vm-test --suite smoke|full|soak [--filter <id>] [--config <path>]` (`--config` reads the settings from that file instead of `xtask.toml`; only `vm-test` takes it; `--variant <name>`, with `--filter T-DRV-1` and no `--suite`, makes a variant run, and `--filter T-DRV-2` makes a run of T-DRV-2 in rounds, both described under Runs with a driver test; T-DRV-2 runs only when it is the one test selected, and in any selection that holds another test, `--suite full` and a prefix such as `--filter T-DRV` included, it is an error and the run fails, which conflicts with M9's "full suite green" and is open, Selection below):

1. Restores the `clean` checkpoint with Restore-VMCheckpoint, using the VM name set in `xtask.toml` (or in the file `--config` names), then waits until PowerShell Direct answers.
2. Builds release binaries on the host and copies them into the VM over PowerShell Direct.
3. Installs the service and runs `badwire doctor --json`; an environment problem fails the run here. A run of T-DRV-2 runs no doctor (Runs with a driver test, below).
4. Runs `badwire-vmtests`, an elevated test binary that drives the service through `badwire-client` and measures with `badwire-probe`.
5. Copies JUnit XML, run reports, event logs, pcapng files and Windows Event Log excerpts to `target/vm-results/<timestamp>/`.
6. Prints a one-screen summary and exits non-zero on any failure.

The harness controls the VM through PowerShell Direct, which runs over the Hyper-V VMBus and not over the network, so no fault under test can cut the harness off. If the VM stops answering for 60 seconds, the harness restores the checkpoint (what counts as not answering is under "Watchdog and other failures in the guest" below). Running the harness needs membership of the Hyper-V Administrators group on the host. The test account's password is read from Windows Credential Manager, never from a file in the repository.

How the harness carries out these steps (task M0-08; the reasons are in `docs/findings/vm-harness.md`):

- **Order.** It first runs the checks of `cargo xtask vm-setup --check` and then the release build. Anything missing, or a failed build, ends the run before the VM is touched, with the same instructions as `--check`. Warnings do not block; they are listed in the summary. Only then does it restore the checkpoint (step 1) and copy the binaries (step 2), so the build of step 2 comes before the restore of step 1 and the copy after it.
- **Restore and start.** The one checkpoint named `clean` is found first, and it must still be the checkpoint that the setup check read (the same ID), so a missing or replaced one leaves the VM as it was; then a running or paused VM is turned off, the checkpoint is restored, and the VM is started if the restore leaves it saved or off. The harness refuses to start a VM with automatic checkpoints on. It waits up to 5 minutes for PowerShell Direct to answer as an elevated account.
- **Guest clock.** A restored VM wakes with the clock of its checkpoint. Before any test the guest clock must be within 2 seconds of the host's, counting the uncertainty of the call's round trip (the host reads its clock just before and after one call into an open PowerShell Direct session); the harness waits up to 2 minutes for Hyper-V time synchronization and then fails the run, naming the offset. It never sets a clock, on the host or in the VM.
- **Binaries.** Built with `--target x86_64-pc-windows-msvc` and `+crt-static` into `target/vm-build/`, without changing the developer or CI build; the build fails if a binary imports a C runtime DLL. They are `badwire-probe.exe`, `badwire-vmtests.exe` and `badwire.exe`, the last for `badwire doctor`. They are copied to `C:\badwire-test\bin` and checked by SHA-256 on both sides. `cargo xtask vm-build` runs this build and the import check alone, writing `target/vm-build/build.log`, and does not touch the VM.
- **Running the tests.** `badwire-vmtests` is started detached in the VM, so it does not depend on one PowerShell Direct call lasting the whole suite, and polled every 10 seconds. Each poll is also the watchdog's heartbeat. Each test has a time limit for its part in the guest, in the catalog in code (T-SMOKE-1 15 minutes, T-DRV-1 10 minutes, T-DRV-2 10 minutes for each of its rounds, each of which runs `badwire-vmtests` once). `badwire-vmtests` may run for the limits of the selected, built tests added up, plus one minute for itself (T-DRV-2's limit counts only in a run of T-DRV-2 alone: in any other, `badwire-vmtests` answers it at once), and never longer than its suite's limit (smoke 15 minutes, full 4 hours, soak 3 hours, and 4 hours for a run with `--filter` and no `--suite`). The harness waits for one process and does not know which test is running, so the limit is on the run, not on each test by itself. A run past it is stopped and fails: the harness stops its processes in the VM, looks for up to 5 s whether each is gone, and collects what they left; a process that still runs then is named in the run's reason and in the summary's `warnings`, because what is collected may be partial. Just before it stops a process, the harness reads it again by its ID: if the process with that ID has another creation time or program path than the one listed, nothing is stopped, and the run's reason names the listed process as not told to stop, never as stopped. So a test that hangs, such as a driver test inside `WinDivertOpen`, costs minutes and its evidence is kept; only if the VM no longer answers does the watchdog restore it. `badwire-vmtests` reads whether its own process is elevated (its token's integrity level is High or System, read from `whoami /groups` by SID) and writes it to `results.json`; the run fails unless that says it was. The harness passes it the ID of the VM whose checkpoint it restored (`--vm-id`, the GUID `Get-VM` gives). Before any test `badwire-vmtests` reads whether it runs inside that VM: the Data Exchange key `HKLM\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters` (or `...\Guest\Parameter`, as Microsoft's documentation spells it, read second, only when the first does not exist or holds no ID) must exist and hold a `VirtualMachineId` equal to `--vm-id`, compared as GUIDs (case and braces do not matter). Both values are read from the registry directly, in its 64-bit view, without starting a program and without reading the environment; the `System32` folder of `whoami` is found the same way, from `SystemRoot` under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, which must be an absolute drive path ending in a folder named `Windows`. Its stderr says which key answered and whether the ID matched, never the IDs. Unless the ID matched, every selected test that loads a driver (marked in the catalog in code; every test below but T-SMOKE-1), implemented or not, is reported as an error and does not run, and such an error fails the run. So `badwire-vmtests` started anywhere but the test VM (on the host, or on a host that is itself a Hyper-V guest) does not load a driver there; a test that loads one takes the proof of this check as a parameter in code. A check that cannot be made, a missing key, a missing or differing ID and a missing `--vm-id` all count as not the test VM; no switch skips the check, though a caller who passes the ID of the machine it runs on is not stopped. Hyper-V writes `VirtualMachineId` under this key, equal to `Get-VM`'s ID (seen in the test VM on 14 December 2026, `docs/findings/vm-harness.md`); without the Data Exchange integration service the value is missing and every driver test is refused.
- **Watchdog and other failures in the guest.** Most guest calls have a time limit of 60 seconds; the copy and the collection have 5 minutes. Once PowerShell Direct has first answered after the restore, the watchdog restores the checkpoint and fails the run when a guest call gets no answer within its limit, or when calls keep failing for 60 seconds in the loops that poll the tests and wait for the clock. The VM is left as the restore leaves it, so it may need `Start-VM` before the next run. This restore too takes only the checkpoint that the setup check read: if that checkpoint was replaced during the run, the VM is left as it is and the run's reason says so. Any other failure after that first answer, such as a quick error in the copy, the firewall rule or the start of a process, a guest clock that stays off or a session that is not elevated, fails the run without a restore, after collecting what the guest holds (step 5); if that collection fails too, it is recorded as a step and the first failure stays the run's reason. The next run's restore cleans up. A round of T-DRV-2 is the exception (T-DRV-2, below): no watchdog step is taken in it; a failed `copy`, `payload` or `run` ends that round as an `error`, `policy-after` is still taken and the results collected, and the next round starts from its own restore; a VM that stops answering is restored by the next round's restore, or the final one, and what becomes of its round depends on the step it stopped in (T-DRV-2, below: an `error` in most, `not_enforcing` during `policy-before`). Before PowerShell Direct first answers, only the 5-minute wait applies and nothing is collected.
- **Step 3.** The service does not exist yet, so nothing is installed: a step named `service` is recorded as skipped. `badwire doctor --json` runs in a run with a driver test only, as two steps of its own, before and after the tests (Doctor, below), and not in a variant run, which records both steps as skipped (Variant runs, below), nor in a run of T-DRV-2, which has no doctor step at all (T-DRV-2, below). A run without a driver test copies `badwire.exe` into the VM and does not run it: without the WinDivert files beside it, doctor's file check fails. A `doctor-before` report that is not clean, or that could not be taken, is the environment problem of step 3: the run fails there and no test runs (Doctor, below).
- **Firewall.** The host only connects out to the VM; the harness never changes a host network or firewall setting. After each restore, when a selected test has a part across the internal switch, it adds one inbound rule in the VM, limited to TCP, the `badwire-probe` program, the VM's test address and the host's, with `-Profile Any`, since the test adapter has no gateway and Windows puts it in the Public profile. The rule stays in the VM until the next restore removes it.
- **Runs with a driver test.** A run whose selected, implemented tests include one that loads a driver (marked in the catalog in code) has eight more steps in `summary.json`: `archive`, `payload`, `doctor-before`, `policy-before`, `policy-after`, `doctor-after`, `final-restore` and `final-start`. A run without such a test has none of them and behaves as the other points here say. A variant run (Variant runs, below) has the same eight, the two doctor steps as `skipped`. A run of T-DRV-2 has steps of its own (T-DRV-2, below).
  - *Payload.* `xtask.toml` names the official WinDivert release archive and its SHA-256 in an optional `[windivert]` table: `archive`, a `.zip` path relative to the repository root unless it is absolute, and `sha256`. Tables under it, `[windivert.variants."<name>"]`, name other official release archives for variant runs (below). After the setup checks and before the build, the harness hashes the archive, still zipped (`archive`). If the table or the file is missing, or the hash differs, the run stops there, before the VM is touched, and says what to download and where to put it. After the binaries are copied, the harness copies the archive to `C:\badwire-test\windivert`; the guest compares the copy's SHA-256 with the same pin and only then unpacks it (`payload`). The archive is never unpacked on the host, and nothing under that folder is copied back. `badwire-vmtests` gets, as `--windivert`, the one unpacked folder named `x64` that holds `WinDivert.dll` and `WinDivert64.sys`; the harness passes the path on only if it is a plain path under the unpack folder and at most 200 characters long (WinDivert itself takes a folder of at most 242 UTF-16 units, section 3). In the same step the guest copies `WinDivert.dll` and `WinDivert64.sys` from that folder into `C:\badwire-test\bin`, next to `badwire.exe`, where `badwire doctor` reads them (section 3). The guest makes that copy from its own unpacked files; only the zipped archive crosses from the host. The step fails unless the guest reports both files as copied. A variant run makes no such copy (below).
  - *Doctor.* After the `service` step and before the first policy report (`doctor-before`), and again after the second policy report (`doctor-after`), the harness runs, except in a variant run and in a run of T-DRV-2 (below), `C:\badwire-test\bin\badwire.exe doctor --json` in the guest, started detached and polled like `badwire-vmtests`, with a limit of 4 minutes. What it printed is saved in the run folder as `doctor-before.json` and `doctor-after.json`, or as `doctor-before.txt` and `doctor-after.txt` when it is not a JSON object; its stderr and exit code are collected under `vm/doctor/`. T-DRV-1 takes a third report itself, while its handle is open (`vm/T-DRV-1/doctor-during.json`, below). `badwire-vmtests` gets the program's path as `--badwire` for it.

    Each report is judged from its document, never from the exit code of the process. A report is **clean** when all of this holds:
    - It is the document of `badwire doctor` with `schema_version` 1 (section 7), it holds each of the six checks exactly once and no check with another ID, and its verdict is the one its checks give.
    - No check is `fail`, `error` or `skipped`. A check that did not run, or could not, has not shown that the machine is clean.
    - No check is a `warning`, except `code_integrity_events`, and that one only when its details hold `blocked` as the number 0. A warning of that check with a count above zero, or without a count that can be read, is not clean.
    - `driver_policy` names one of the modes `enforcement`, `evaluation` and `none`. Any other mode, and no mode, is not clean, whatever the check's status.
    - `loaded_driver` says what the moment asks. Before and after: no service named `WinDivert` exists, and nothing was opened. During: the service runs, doctor opened a handle and closed it, and the driver reports version 2.2.

    The Windows Driver Policy mode never decides: `enforcement`, `evaluation` and `none` are each `ok` in doctor, so a VM in evaluation mode is clean. An audited load that names WinDivert (event 3076) is doctor's `warning` and stays one: the report is clean, and the warning is listed under `warnings` in `summary.json`, or in the evidence of T-DRV-1 for the report it takes. The same holds for the other warning of that check, a read of the log that stopped at its limit of 512 events and found none that names WinDivert: the report is clean and the warning is passed on, since nothing was found in what was read, and the summary then says that older events were not read. A blocked load (event 3077) is `fail`, and the report is not clean. On a Windows without `CiTool.exe` the policy check is `skipped`, so no report is clean there (an open question in `docs/findings/vm-harness.md`).

    A run of T-DRV-2 takes neither report, so what follows does not apply to it, and no doctor report shows that its VM held no WinDivert service before or after a round (T-DRV-2, below). A report that is not clean, and a report that could not be taken (doctor did not start, did not end within its limit and was stopped, wrote no report, or its report could not be saved), fails its step and so the run. For `doctor-before` the run fails there, as step 3 says: the first policy report is not taken and `badwire-vmtests` is not started, so no test loads a driver in a VM that doctor did not show to be clean. Every selected, implemented test is then an error that says it did not run and why, T-DRV-1 with the saved report among its artefacts. The collection (step 5) and the restore at the end still follow, as after any other failed step of such a run. After a `doctor-after` that fails, the run goes on to the collection. A VM that stops answering ends the run at either report, through the watchdog; `doctor-after` is not attempted after that. Both reports are part of the verdict of a T-DRV-1 that ran, whose criterion asks for them: one that is not clean fails the test, one that was not taken makes it an error, their summaries are added to its message and the two files to its artefacts.
  - *Policy evidence.* Just before `badwire-vmtests` starts (`policy-before`), and again after it has ended and 15 seconds have passed, since Code Integrity can log late (`policy-after`), the read-only `spikes/driver-probe/policy-report.ps1` runs in the guest. The host hands its text over as the script block of the PowerShell Direct call, so no script file runs in the guest and no execution-policy setting is read or changed. What it prints is saved in the run folder as `policy-before.json` and `policy-after.json`. A report that fails, gets no answer within 3 minutes or is not JSON is a warning and a skipped step: outside a run of T-DRV-2 it never fails a test and never keeps one from running. In a round of T-DRV-2 (below) the two reports are not evidence only: a `policy-before` that fails stops the round at its gate, before anything is copied, and a `policy-after` that fails makes a load or a block of the round an `error`. The second report is not attempted when the VM stopped answering.
  - *T-DRV-1.* The test runs in the guest only, and its function can be reached only with the proof that `badwire-vmtests` runs inside the test VM. It writes `vm/T-DRV-1/evidence.json` (`schema_version` 2; adding a key does not raise it) before the first step and after each one, so a test that dies in a step leaves what was found until then, with `complete` false. Like every file under `vm/`, it reaches the host only when the guest still answers: after a guest that hangs or restarts in a step, the watchdog restores the checkpoint and the file is lost. If the file cannot be written at the start, nothing is loaded. The steps:
    1. *Before.* `badwire-vmtests` must have been given `--badwire` (except in a variant run, below), the path of `badwire.exe` as an absolute path on a drive: a drive letter, a colon and a backslash, then the rest. The text is judged by this one rule on every system the code is built on, so a relative path, a UNC path, a path with a `\\?\` prefix and a drive path written with a slash are refused. Without such a path the test is an error and nothing is loaded. Then the state of a service named `WinDivert`, from `sc.exe query` and from its registry key. It must not exist. If it exists, or if that cannot be told, the test is an error: nothing is loaded, because `WinDivertOpen` would start that service whatever file it points at, and nothing is removed, because the service is not the test's.
    2. *Verification.* The length, SHA-256 and `WinVerifyTrust` result of `WinDivert.dll` and `WinDivert64.sys` in the `--windivert` folder are recorded, then the signer of both files (status, subject, issuer, thumbprint, timestamp signer) from `Get-AuthenticodeSignature`, run through `powershell.exe` from `System32` with `-NoProfile`, without the environment variable `PSModulePath` (section 7, `doctor`) and with a limit of 60 s; it is evidence only, and failing to collect it is a warning. Then the verification of section 3 runs with the default pins (in a variant run with the releases the binding knows, below), so that nothing slow sits between it and the load. Files that are not the pinned ones, or a driver file without a valid signature, fail the test and are not loaded; the library passes on its pin, and the evidence records what `WinVerifyTrust` said of it (`verification.library_signature_valid`, and `verification.library_signature_error` with the status when that is `false`); a folder or file that cannot be read is an error, and so is a folder that is reached through a link.
    3. *Open.* `WinDivert.dll` is loaded. First the test makes the open that must be refused: the call below with `WINDIVERT_FLAG_NO_INSTALL` added, which is how `badwire doctor` opens (section 3). No WinDivert driver is loaded at that point, so the call must fail with 1060 (`ERROR_SERVICE_DOES_NOT_EXIST`), and right after it `sc.exe query` must still exit with 1060 and the service's registry key must still be absent. A handle (which is closed again), a close of that handle that fails, another error, and a service or a registry key that exists afterwards each fail the test; a state that cannot be read is an error, whose reason says whether the call returned a handle and nothing else about the driver. In each of these cases the open below is not made, and step 5 removes whatever was left. The call, its result and the look at the service are recorded under `no_install` in the evidence. Then `WinDivertOpen` is called on the NETWORK layer with the filter `false`, priority 0 and the SNIFF flag, which diverts nothing. A failure is recorded with its Win32 code, name and text (1275, `ERROR_DRIVER_BLOCKED`, is what Code Integrity gives) and fails the test.
    4. *Version, doctor and close.* `WINDIVERT_PARAM_VERSION_MAJOR` and `WINDIVERT_PARAM_VERSION_MINOR` are read. A version other than the pinned release's is a warning here, and fails the test through the doctor report that follows. A variant run takes no doctor report (below) and goes on to the close. With the handle still open, the test runs `badwire.exe doctor --json` with a limit of 200 s, saves what it printed as `doctor-during.json` beside the evidence, and judges it (Doctor, above): the driver runs, so doctor opens a handle of its own, reads the version and closes it, which is the only place where that path of doctor runs. A report that is not clean fails the test; a doctor that could not be run, or a report that could not be saved, is an error. Then the test's handle is closed.
    5. *Afterwards.* Whatever happened after step 1, the driver service is removed with `sc.exe` from `System32`, never by opening WinDivert again, which would install it again: `stop` if it runs, `delete` if it is stopped and still registered, which is what a failed start leaves. The service, and once `sc.exe` no longer lists it its registry key, are looked at every 500 ms until both are gone or 30 s have passed on the clock; a look under way when the 30 s pass still finishes, and so does the `stop` or `delete` its answer calls for; such a command is followed by one pause and one last look, so the verdict never comes from a look made before the last command; nothing more is sent after that look, and the registry key is looked at once even then. One `sc.exe` call may take 10 s, and 15 s with the time its output is given, so the wait ends within about 76 s at worst. Every state seen is recorded. Outside `WinDivert.dll` the whole test is bounded at about seven minutes, just under half of it the limit of the doctor run; the load, the two opens and the close have no limit of their own, and the test's time limit in the catalog, 10 minutes, covers them.

    The test passes only if the files are the pinned ones and the driver file's signature is valid, the open with `WINDIVERT_FLAG_NO_INSTALL` was refused with 1060 and left neither a service nor its registry key, the handle opened, both version numbers were read, the doctor report taken while the handle was open is clean, the handle closed, and at the end `sc.exe query` exits with 1060 (no such service) and the service's registry key is absent. A service that is still listed when the wait ends fails the test, also when it is stopped and marked for deletion. The catalog's criterion also asks that `badwire doctor` is clean before and after: those two reports are the harness's (Doctor, above), which adds them to the test's verdict in `summary.json`; the entry in `results.json`, which `badwire-vmtests` writes, holds the test's own part only.

    *With `--variant`*, `badwire-vmtests` runs the same steps as a variant run, for an official release that need not be the one badwire ships (Variant runs, below). The flag takes no value, and it is a usage error (exit code 2) unless T-DRV-1 is the one test selected. Three things differ. Step 1 asks for no `--badwire`: a program that is given all the same is recorded, and neither judged nor run. Step 2 verifies with the five releases the binding knows as its pins (section 3) in place of the default pins, so the two files must be the files of one of those releases: `verification.release` names which, and each file's `pinned_sha256` is its hash in that release (in the release badwire ships, when the files are those of none). Step 4 takes no doctor report: `doctor` stays null in the evidence, `doctor_note` says why, no `doctor-during.json` is written, and a driver that reports a version other than 2.2 fails the test itself, since no doctor report can. The load, the open that must be refused, the open, the close and the removal are as above, and so are the rules for a failed test and for an error: an open that Windows refuses fails the test with its code, as in a normal run. The evidence holds `variant`, true in such a run and false otherwise. The test's message starts with `variant run of`, the release's name and a colon (`variant run of no verified release:` when no verification passed), so that nobody reads it as the result of the release badwire ships. A variant run passes when the files verified as one of the five releases and the driver file's signature is valid, the open with `WINDIVERT_FLAG_NO_INSTALL` was refused with 1060 and left nothing, the handle opened, the driver reported version 2.2, the handle closed, and the service and its registry key are gone at the end. It says nothing of doctor, and it is not a result of the catalog's criterion for T-DRV-1.
  - *Restore at the end.* Once the first restore and start have succeeded, the run ends by restoring the checkpoint again and starting the VM (`final-restore`, `final-start`): after the collection, or after the watchdog's restore, and whether the run passed or failed. So the VM ends as it began, running from `clean`, and no driver stays loaded in it. If that restore or start fails, the run fails and its `reason` says that the VM may still hold the driver.
  - *Variant runs.* `cargo xtask vm-test --filter T-DRV-1 --variant <name>` runs T-DRV-1 with an official WinDivert release other than the one badwire ships, to record what Windows does when that release's driver is loaded in the VM. `<name>` is the name of a `[windivert.variants."<name>"]` table of `xtask.toml`. The table is named after its archive, the file name without `.zip` in ASCII letters, digits, `.`, `_` and `-`, and holds `archive`, which must be the path of `<name>.zip` (the case of letters aside), and `sha256`, as `[windivert]` does; any other key is refused. The `xtask.toml` of the repository names the four other official 2.2.x x64 archives: `WinDivert-2.2.1-A`, `WinDivert-2.2.0-A`, `WinDivert-2.2.0-B` and `WinDivert-2.2.0-C`. With the shipped 2.2.2-A they are the five releases the binding knows (section 3). `--variant` is a usage error (exit code 2) with `--suite`, without `--filter`, with a name in other characters, or when the selection is not T-DRV-1 alone. A name that `xtask.toml` does not have ends the run with exit code 1 before it has a folder, and the message lists the names there are. A variant run is a run with a driver test, with these differences:
    - `archive` and `payload` take the variant's archive and its pin. A missing archive or another hash stops the run before the VM is touched, as for the shipped archive. The guest copies nothing next to `badwire.exe`, and the `payload` step fails if the guest reports such a copy.
    - `doctor-before` and `doctor-after` are recorded as `skipped`, and `badwire doctor` is not run. Doctor verifies the files next to `badwire.exe` with the default pins (section 3): for any other release its `driver_files` check fails, no report would be clean, and the run would end before the test. So no doctor report shows that the VM held no WinDivert service before or after. What remains is the test's own look at the service before it loads anything and after it removed it (T-DRV-1, steps 1 and 5), and the restores around the run. The harness adds no doctor report to the test's verdict: the verdict in `summary.json` is the entry of `results.json`, but for the check of the release below.
    - `badwire-vmtests` gets `--variant` and no `--badwire` (T-DRV-1, With `--variant`, above).
    - `summary.json` holds the variant's name under `variant`, and its `warnings` hold `variant run with <name>: not the WinDivert release badwire ships; this is not a result of T-DRV-1's criterion`. The run prints that warning with the others, and its first line names the variant.
    - The harness checks that the test verified the release that was asked for. A variant's name stands for one release name of the binding (section 3): the name with its first hyphen as a space and ` x64` after it, so `WinDivert-2.2.1-A` stands for `WinDivert 2.2.1-A x64`. After the collection the harness reads `vm/T-DRV-1/evidence.json`. If its `variant` is not true, or its `verification.release` is another release than the one the name stands for, the test is an `error`, whatever the test reported. Its message names the release that was asked for and the variant, and for another release also the release the test verified, of whose name it shows at most 80 characters: an archive under another archive's name, or a pin of another release, is not reported under the name on the command line. If the test reported `passed` and the evidence names no release or cannot be read, the test is an `error` too, since nothing shows which release passed. A test that did not pass and whose evidence names no release, or cannot be read, keeps its result: it verified nothing, or died before it wrote what it found.
    - Every message of the test starts with `variant run of`. What `badwire-vmtests` wrote goes on with the name of the release it verified (T-DRV-1, With `--variant`, above). What the harness writes itself, for a test that did not run, for results that did not come back or cannot be used, and for the error of the point above, goes on with the variant's name: `variant run of WinDivert-2.2.1-A: not run: ...`.
    - `junit.xml` names the test case `T-DRV-1 (variant <name>)`, as in `<testcase classname="badwire.vm" name="T-DRV-1 (variant WinDivert-2.2.1-A)" ...>`. That file holds a message only for a test that failed, ended in an error or was skipped, so for a variant run that passed the name is all that says what it is, and a CI system does not add the case to the history of `T-DRV-1`. `vm/junit.xml`, which `badwire-vmtests` writes in the guest without knowing the archive's name, names it `T-DRV-1 (variant run)`. `summary.json` and `results.json` keep the ID `T-DRV-1`. The `junit.xml` of every other run is unchanged.

    Everything else is as in every run with a driver test: the two policy reports, which carry the Windows Driver Policy mode and the Code Integrity events 3076 and 3077, the time limits, the collection, and the restore at the end. A variant run that passes shows that the two files are those of one of the five releases, and that in this VM, under the policy the reports show, the driver loaded, reported version 2.2 and was removed. A variant run that fails because Windows refused the open holds the error code in the test's message and in its evidence. Neither is a result of T-DRV-1 in the catalog: that criterion is about the pinned files and asks for a clean doctor, and a variant run meets neither part. `latest` shows a variant run like any other run, so `summary.json` must be read with its `variant` key: a run whose `variant` is not null says nothing of the release badwire ships.
  - *T-DRV-2.* `cargo xtask vm-test --filter T-DRV-2`, with or without `--suite full` and never with `--variant`, loads each of the five official releases the binding knows (section 3) in the VM once, under the Windows Driver Policy in enforcement mode (section 14). It runs only when T-DRV-2 is the one test selected. In any other selection (`--suite full` alone, `--filter T-DRV`) T-DRV-2 is an error whose message starts `not run: T-DRV-2 runs only in a run of its own (cargo xtask vm-test --filter T-DRV-2)`, nothing is loaded for it, and so such a run cannot pass; `badwire-vmtests` reports it as an error too, since it gets no `--release` there. The VM and the checkpoint are those of `xtask.toml`, or of the file `--config` names, as for every run. The run:
    - `check`, `archive` and `build`, as in every driver run, except that `archive` hashes, still zipped and each against its pin, the archives of all five releases: for the release badwire ships the one of `[windivert]` (the file `WinDivert-2.2.2-A.zip`), and only that one: a `[windivert.variants."WinDivert-2.2.2-A"]` table is refused, as is a `[windivert]` whose archive is named after another release; for each other release the `[windivert.variants."<name>"]` table named after its archive (`WinDivert-2.2.1-A`, `WinDivert-2.2.0-A`, `WinDivert-2.2.0-B`, `WinDivert-2.2.0-C`). If one is not named, is missing or has another hash, the run is refused there, before the VM is touched, and says which and what to download.
    - Then one round per release, in that order: 2.2.2-A, 2.2.1-A, 2.2.0-A, 2.2.0-B, 2.2.0-C. Each round starts from its own restore of the checkpoint, because a second release loaded in the same VM would be tested against the first one's driver, and a blocked start leaves the `WinDivert` service registered (`docs/findings/driver-policy.md`, One variant per clean machine). A round's steps are `restore`, `start`, `wait`, `clock` and `policy-before`; then, only under enforcement, `copy`, `payload`, `run`, `policy-after` and `collect`. Each of these steps carries the release's archive name under `variant` in `summary.json`. A round has no `firewall`, `service`, `doctor-before` or `doctor-after` step: T-DRV-2 has no part across the switch, and `badwire doctor` checks the files of the release badwire ships only. Its files go to `T-DRV-2/<archive name>/` in the run folder: `policy-before.json`, `policy-after.json`, and under `vm/` what the collection copied, with the test's `vm/T-DRV-2/evidence.json`.
    - *The gate.* The round reads the policy report of `policy-before` on the freshly restored VM, before anything is copied. Unless its `driver_policy.mode` is `enforcement`, the round ends there as `not_enforcing`: nothing is copied, no driver is loaded or opened, and nothing is collected. A load in evaluation mode would show nothing about enforcement, and it may reset the VM's evaluation counters and delay enforcement. A report that could not be taken or is not JSON has no mode, and no mode is not `enforcement`. `badwire-vmtests` reads the mode a second time itself (below).
    - *Under enforcement*, the round copies the binaries, then the release's archive, checked in the guest against the same pin and unpacked there, with nothing copied next to `badwire.exe` (`payload`). It runs `badwire-vmtests --filter T-DRV-2 --release <archive name>` with `--windivert` and without `--badwire`, and with `--suite full` when the run was given it, with T-DRV-2's limit (10 minutes, and one more for `badwire-vmtests` itself). It then takes `policy-after` 15 seconds later and collects into the round's `vm/`. A refusal by Windows is a result of the round: no round is tried again.
    - In the guest, `--release` names the release by its archive name, and it is a usage error (exit code 2) for a name that is not one of the five, or unless T-DRV-2 is the one test selected; T-DRV-2 without it is an error and loads nothing. The test is T-DRV-1's steps with these differences, and its function too takes the proof that `badwire-vmtests` runs in the test VM. Step 1 asks for no `--badwire`. After the signers and before the verification of step 2, it reads the mode of the Windows Driver Policy itself, as `badwire doctor` does (`CiTool.exe -lp -json` from `System32`, the policies told by their IDs, section 7), and records it under `enforcement` (`mode`, `command`, `exit_code`, `problem`). Unless the mode is `enforcement`, the test is an error whose message says `not run under enforcement`, and nothing is verified, loaded or opened; a `CiTool.exe` that fails, is missing or prints no list counts as not `enforcement`. Step 2 verifies with the pins of the one release asked for, so files of another release fail and are not loaded. Step 4 takes no doctor report, and a version other than 2.2 fails the test (its outcome is then `error`, below). Steps 3 and 5 are those of T-DRV-1: an open that Windows refuses fails the test with its code, and the service it leaves is removed. The evidence, `vm/T-DRV-2/evidence.json` (`schema_version` 2), also holds `release_asked` and `outcome`; the message starts with the release's name and the outcome, as in `WinDivert 2.2.1-A x64: blocked: ...`. When the last save of the evidence fails, the test is an error and the outcome in its message is read again, as the harness reads it, from that result: `error`, unless the test's own gate stopped the round, which keeps `not_enforcing`, or the evidence records an open, which keeps the outcome the open gives. The harness makes such a round a fault in any case, since the file it collects is the snapshot of an earlier save (below).
    - *Outcome of a round*, read from its evidence once the harness has checked that it is the round's (it names the release asked for, files it verified are of that release, a `loaded` or `blocked` round has a verification that passed for that release, and a test that reported passed also loaded). The outcome in `summary.json` is the harness's and is the one that counts: it can be `error` whatever the evidence's own `outcome` says, `loaded`, `blocked`, `failed` or `not_enforcing` (the `policy-after` rule and the faults below). It is one of:
      - `loaded`: under enforcement the handle opened and the driver reported version 2.2, and `policy-after` still read `enforcement`.
      - `blocked`: under enforcement the open failed with 577, 1275 or 4551 to 4553, and `policy-after` still read `enforcement`.
      - `failed`: under enforcement the test's open of the release returned no handle and was not refused with one of those codes: it failed with another error (even when an event 3077 names WinDivert), or the test failed the round before it, for example because the files did not verify, the library did not load, or the open with `WINDIVERT_FLAG_NO_INSTALL` was not refused with 1060 as it must be (it opened, which means that some WinDivert driver was already loaded; it failed with another code; it left a service or its registry key; or its handle did not close). It is not a refusal by Windows.
      - `not_enforcing`: the gate of the harness or of the test stopped the round, and the evidence records nothing past the gate (no verification, load or open).
      - `error`: nothing can be said of the driver, for example because the round broke, the VM stopped answering, the evidence is missing, is not the round's, is not complete or contradicts itself, the results cannot be taken, the open failed with 5, which says that the process was not elevated, or a handle opened but the driver's version was not read or was not 2.2: a handle that opened is never a driver that did not load. A round that would be `loaded` or `blocked` but whose `policy-after` read another mode, or could not be read, is an `error` too; its error code and driver version stay recorded.
      - `not_run`: the round was not reached.
      
      A round that ended `failed` while its `policy-after` read another mode, or could not be read, keeps `failed`, with a warning. A round that loaded keeps `loaded` when `badwire-vmtests` reported it `failed` or `error` (the removal of the service failed, for one), and that is a warning; likewise a round that was blocked keeps `blocked` when its result is `error` rather than `failed`, the result a refusal gives, with a warning, and still counts towards `all_blocked`. A result of `skipped`, or `passed` without a load, is a fault (below). No watchdog step is recorded in a round, and a VM that stops answering is restored by the next round's restore, or the final one. If it stops answering during `wait` or `clock`, the round is an `error` and nothing is collected; during `policy-before`, the report fails and the gate makes the round `not_enforcing`, with nothing copied; during `copy`, `payload` or `run`, the round is an `error`, without `policy-after` or the collection; during `policy-after`, that report fails and the collection is still tried; and if the collection then gets no answer, the round is an `error`. A round whose restore or start fails ends the rounds: it and the rounds after it are `not_run`, and the run fails with that reason. Results that cannot be taken as they are (not elevated, an exit code that contradicts them, as for any run), and results or evidence that cannot be read, have no entry for T-DRV-2, report it skipped, fail the checks above or contradict themselves, and evidence whose `complete` is not true (the snapshot of an earlier save, left when the test's last saves failed, which may lack the removal of the service), make the round an `error` and fail the run, with the reason after the round's archive name, even when another release loaded; the error code and driver version that incomplete evidence records stay in the round's entry. Evidence contradicts itself when it records a verification, a load or an open with no reading of the policy (`enforcement` null or missing) or past a gate that stopped the round; when under enforcement it records a load or an open (refused or not) without a verification that passed; or when a handle opened without the driver reporting version 2.2. Its error code and driver version stay recorded in the round's entry. A round whose folder `T-DRV-2/<archive name>/` cannot be created on the host is an `error` too and fails the run; its VM is not restored and it has no steps, so it does not count as a round that got past its restore.
    - *Verdict.* T-DRV-2 passed when at least one release loaded under enforcement. Each round that is not `loaded`, `blocked` or `failed` is then a warning: one that got past `policy-before` in enforcement mode and then ended in an `error` is named as such, since it may have loaded the driver; any other as not run under enforcement. T-DRV-2 failed (`all_blocked`) only when all five rounds ended `blocked`; its message starts `blocked under enforcement:`, lists each round's block and ends saying that the fallback decision of section 14 (the Windows Driver Policy risk) is for a person, not the harness. The catalog row's second branch, that the fallback decision is taken before M1, is that person's decision: the harness records the blocks and takes no decision. It is an error whose message starts `not run under enforcement:` when in no round did both readings, `policy-before` and the test's own, find enforcement, so no driver was loaded; a round whose `policy-before` read enforcement and that then ended in an `error` may have loaded the driver and does not count as such. Otherwise, with no load and anything other than a block in some round (`failed` included), it is an error whose message starts `incomplete:`, lists every round, and speaks of neither a block of every release nor the fallback decision. When no round got past its restore, the message starts `not run:` and gives the run's reason, or, when nothing halted the run because every round's folder could not be made, says so. A run in which no release ran under enforcement therefore never passes, and it reads as neither a pass nor a block.
    - After the last round the checkpoint is restored and the VM started once more (`final-restore`, `final-start`), so a run of T-DRV-2 restores six times. `summary.json` holds the one test, T-DRV-2, with the rounds' files as its artefacts, and `t_drv_2` (below). Each round lists its policy reports, the files the collection copied that a run of other tests lists too (`vm/eventlog.json`, and once the tests started `vm/vmtests.stdout.txt`, `vm/vmtests.stderr.txt`, `vm/junit.xml` and `vm/results.json`), and the test's own, each under `T-DRV-2/<archive name>/`; a message about one of them names it there.
- **Timeouts.** Every PowerShell call of the harness runs Windows PowerShell from `System32`, started without the environment variable `PSModulePath`, so that `cargo xtask` started from PowerShell 7 does not hand it a module path with which it cannot load some of its own modules. Every PowerShell call has a time limit. On timeout the harness ends the process it started and every descendant it can still trace to it: a process whose parent is the started process or one already found, created no earlier than that parent, and still holding its ID. It ends a process only through a handle on which the process's listed creation time matches, never by process ID alone, so a process that took over the ID of an ended tree member is not followed or ended. Creation times are wall-clock times, so a backward step of the clock, or two creations in the same tick, can still add an unrelated process; and since the started process's creation time is taken as one second before the harness started it, a still-running child of an earlier holder of its ID, created in that second, can be ended. A descendant whose parent has already ended is not found. The error output of every call is kept in `powershell.log` in the results folder, including that of the script that ends a process tree after a timeout (after a build that timed out, in `build.log`).
- **Results.** `target/vm-results/<UTC time as YYYY-MM-DDTHH-MM-SSZ>/` holds `summary.json`, `junit.xml`, `harness.log`, `powershell.log`, `build.log`, the setup check, in a run with a driver test the doctor and policy reports (a run of T-DRV-2 has no doctor report, and keeps each round's policy reports and collection under `T-DRV-2/<archive name>/`), each test's artefacts and, under `vm/`, everything copied back from the VM, including `eventlog.json` (System and Application events from 5 minutes before the restore or before the guest's first clock reading, whichever is earlier, because the guest logs on its checkpoint's clock until it is synchronised). If the run stopped before `badwire-vmtests` started, whatever the guest's results folder held is still copied to `vm/`, but only `vm/eventlog.json` is listed under `artefacts`, since the rest may come from the checkpoint, and the `collect` step says so. `junit.xml` holds every selected test (in a variant run under a name of its own, Variant runs above); when the run fails although none of them failed or ended in an error (a `reason` below, or a failed step), it holds one more test case, `harness`, as an error carrying the `reason` or the failed steps, so a CI system that reads only `junit.xml` sees the failure. If `summary.json` cannot be written after `junit.xml` was, `junit.xml` is written again with that failure; if that fails too, it is removed, and the run's last line says so. `target/vm-results/latest` is a directory junction to the last run that finished (a copy where a junction cannot be made), so it needs neither administrator rights nor developer mode. A run removes `latest` as soon as it has a folder of its own, before it touches the VM, and makes it again once its `summary.json` and `junit.xml` are written; so while a run is in progress, and after one that was interrupted, there is no `latest`. A run that ends before it has a folder, or whose files cannot be written, removes `latest` too. If `latest` cannot be removed when the run opens, the run writes `latest is STALE` to `harness.log` and lists it under `warnings` in `summary.json`; if the run then makes `latest` at the end, that warning is replaced in `summary.json` by a note that `latest` was replaced and shows this run; if it can then be neither made nor removed at the end, it still shows an older run, and the run ends its output with `latest is STALE`. `latest` also shows another run after a usage error (exit code 2), which leaves it alone because nothing ran, and when two runs overlap, which nothing prevents yet.
- **`summary.json`** (`schema_version` 1; adding a key does not raise it): `suite` (`smoke`, `full`, `soak`, or null with only `--filter`), `filter`, `variant` (the name given to `--variant` in a variant run, null in every other run), `started_at` and `ended_at` (RFC 3339, UTC), `duration_s`, `result` (`passed` or `failed`), `reason` (null when passed), `windows_build` of the VM (null if it never answered), `vm` (`name`, `checkpoint`), `warnings` (the warning of a variant run, which says that the run is not a result of T-DRV-1's criterion; those of the setup checks; in a run with a driver test, the Code Integrity warnings of the doctor reports the harness took, each a clean report's `code_integrity_events` message after `doctor before:` or `doctor after:`, and a policy report that was not collected; in a run of T-DRV-2, the warnings of its rounds (a `loaded` round whose test reported `failed` or `error`, a `blocked` round whose test reported `error`, a `failed` round whose `policy-after` did not read `enforcement`, and on a pass each round that did not run under enforcement or that got past `policy-before` and then ended in an error); the processes that still ran in the VM after a stop; and `latest is STALE` when `latest` could not be removed as the run opened, or the note that replaces it once the run made `latest` show itself), `steps` (each `name`, `result` of `ok`, `failed` or `skipped`, `duration_s`, `detail`, and in a run of T-DRV-2 `variant`, the archive name of the release whose round the step belongs to; a step outside a round has no `variant` key), `tests` (each `id`, `result` of `passed`, `failed`, `error` or `skipped`, `duration_s`, `message`, `artefacts`), `t_drv_2` (null except in a run of T-DRV-2, Runs with a driver test above: `verdict`, one of `passed`, `all_blocked`, `not_run_under_enforcement` and `incomplete`, and `rounds`, one per release in the order they ran, each `variant` (the archive name), `release` (the name in `badwire-divert`), `policy_mode` and `policy_mode_after` (the modes the two policy reports read, null when unread), `outcome` (`loaded`, `blocked`, `failed`, `not_enforcing`, `error` or `not_run`), `error_code` (the Win32 error of the open, or null), `driver_version` (`major.minor`, or null), `events_3077` (each `record_id` and `time` of an event 3077 naming WinDivert that `policy-after` lists and `policy-before` did not, matched by record ID, or by time for an event without one; an event with neither is not counted; null when the round did not take both reports, or when either report's `code_integrity_events` is not `ok` or holds no list of events), `message` and `artefacts`) and `artefacts` (the run's own files). Paths are relative to the run folder. The run passes when no step failed and every implemented test that was selected passed; a test that is not implemented yet is skipped and does not fail it, while an implemented test that `badwire-vmtests` reports as skipped is an error. A test's verdict takes the first entry for its ID in `results.json`. The run also fails, with a `reason` that says why, when `results.json` does not say that `badwire-vmtests` ran elevated; when it holds a failed or errored entry that no verdict used (a later entry for the same ID, an ID that was not selected, a selected test that is not implemented); and when `badwire-vmtests` exited with 1 while none of the entries the verdicts used failed or ended in an error. In a run of T-DRV-2 it fails too, with the reason after the round's archive name, when a round's results or evidence are a fault of the run (T-DRV-2, above: they cannot be taken or read, are not the round's, are not complete, contradict themselves, or the round's folder could not be made), even when T-DRV-2 passed and no step failed. The exit code is 0 when it passes, 1 otherwise, 2 for a usage error.
- **`results.json`**, which `badwire-vmtests` writes in the VM (`schema_version` 1; adding a field does not raise it): `suite`, `filter`, `elevated` (true, false, or null when it could not be read) and `tests`, in the form of `summary.json`'s.
- **Selection.** `smoke` is T-SMOKE-1 until the tests that need the driver exist (T-DRV-1, the first test that loads it, is in `full` only); `full` is every catalog ID except T-SOAK-1; `soak` is T-SOAK-1. `--filter` takes a catalog ID, or a prefix of one ending at a hyphen (`T-APP` selects every `T-APP-*`); without `--suite` it selects from the whole catalog. `--variant <name>` goes only with a `--filter` that selects T-DRV-1 alone, and never with `--suite` (Variant runs, above). T-DRV-2 runs only when it is the one test selected, by `--filter T-DRV-2` with or without `--suite full` (T-DRV-2, above); in any selection that holds another test, `--suite full` alone and a prefix such as `--filter T-DRV` included, it is an error, so such a run, the full suite included, does not pass. This conflicts with M9's exit gate, "full suite green" (section 13); how the two fit is open (`docs/findings/driver-policy.md`, conflict 14). Tests that are not implemented yet are reported as skipped; a selection with none implemented exits 1 before anything is built.

#### `badwire-probe`

| Mode | Measures |
| --- | --- |
| `udp` | Sequence numbers and send timestamps in each payload: loss, burst lengths, duplicates, reordering, one-way delay distribution, inter-arrival times |
| `tcp` | Throughput per second; application-level round-trip time; resets and where they occurred |
| `connect` | Outcome and duration of each connect: success, refused, timed out, reset |
| `dns` | Response code, answers and time for each query against a chosen resolver |
| `mtu` | Largest payload delivered with DF set; whether ICMP errors arrive |
| `echo` | Server side for all of the above |

Sender and receiver run in the same VM for one-way delay, so both timestamps come from one clock. Tests across the internal switch use round-trip time. `--tag <text>` adds a marker to the command line so two instances can be told apart by process rules.

How the tool behaves (task M0-07):

- **Command line.** `badwire-probe [--tag <text>] [--pretty] <mode> ...`. `udp` takes `--role send|recv`, so one `udp --help` documents both; `tcp` and `connect` are clients and `echo` is the server for both (TCP and UDP on one port, announced on stderr as `listening on <addr>`). With port 0 the system chooses the port for UDP. When TCP cannot have it because the port is in use or excluded (Windows reserves ranges for one protocol only), `echo` tries ports spread over 49152-65535 (the IANA dynamic range and the Windows default; the candidates come from it even where the system's own range differs), binding both protocols explicitly, 64 ports in all; it exits 1 if none is free for both, and at once on any other bind error. A port bound explicitly can be shared with a program that holds it on another address (see `docs/findings/probe-port-sharing.md`). A port other than 0 is bound as given, with no fallback. `dns` and `mtu` print a JSON document with `status: not_implemented` and exit 2.
- **Output.** One JSON document on stdout with an integer `schema_version` (1). Adding a field does not raise it; removing or renaming one, or changing its meaning, does. Each mode's `--help` lists every field. The exit code is 0 for a completed run whatever loss, reset or refusal it measured, 1 when the run could not be carried out, 2 for a usage error or a stub mode.
- **Clock.** Timestamps come from a monotonic clock. The standard library gives two processes no shared monotonic reading, so each process anchors its monotonic clock to the wall clock once, at start-up. It reads the wall clock again only once, at the end, to compute `clock_drift_ms`, and never for a timestamp. Processes on one machine then agree to within a few microseconds provided the wall clock was not stepped or slewed between their start-ups; an adjustment in that gap is a constant bias in every one-way delay, and a later one cannot disturb a run. Each document reports `clock_drift_ms`, the process's clock minus the wall clock at the end of the run (negative if the system time was stepped forward), so a suspect run can be recognised. One-way delay is valid only on one machine; across machines use the round-trip time of `tcp`.
- **`udp` statistics.** The receiver learns the number of packets sent from an end-of-run datagram the sender repeats eight times (or from `--expect`), so loss at the tail of the run is counted. A packet that arrives late is received, not lost. Reordering follows RFC 4737 in counting a packet as reordered when a higher sequence number arrived before it; its extent is that highest number minus its own. Jitter is the RFC 3550 estimator. Percentiles are nearest-rank.

#### VM test catalog

| ID | Test | Passes when |
| --- | --- | --- |
| T-SMOKE-1 | The harness itself, with no driver: `badwire-probe` over loopback in the VM, and from the host to an `echo` listener in the VM across the internal switch | Every `badwire-probe` run completes (`status` `completed`, `schema_version` 1, exit code 0). Loopback, on 127.0.0.1: `tcp` for 2 s ends `completed` with no reset and frames received equal to frames sent, more than zero; all 10 `connect` attempts succeed; `udp` sends 1,000 packets and receives all 1,000, with no duplicates and a one-way delay p99 of at most 100 ms; `echo` accepted at least 11 TCP connections. Switch, from the host to the VM's test address: `echo` listens on that address; all 10 `connect` attempts succeed; `tcp` for 3 s ends `completed` with no reset and frames received equal to frames sent, more than zero; `echo` accepted at least 11 TCP connections |
| T-DRV-1 | Driver loads, reports its version, unloads on uninstall | The pinned WinDivert files pass the verification of section 3; while no driver is loaded, an open with `WINDIVERT_FLAG_NO_INSTALL` is refused with error 1060 and installs nothing; a handle opens on the NETWORK layer and reports the driver's version; it closes; no `WinDivert` service is left afterwards; `doctor` is clean before and after, and while the handle is open ("clean" is defined under Tier 2, Runs with a driver test) |
| T-DRV-2 | Driver load on Windows 11 with the Windows Driver Policy in enforcement mode, for each official WinDivert variant | A variant loads; or the block is recorded and the fallback decision is taken before M1 (open: the harness reports every release blocked as `failed` and takes no decision, `docs/findings/driver-policy.md`, conflict 11) |
| T-FILT-1 | `badwire-core` filter evaluator against `WinDivertHelperEvalFilter` on one million random packet and filter pairs | Zero disagreements |
| T-PASS-1 | Diverted traffic with an empty chain | No loss or reordering; latency target met |
| T-DELAY-1 | Fixed delay of 5, 50 and 500 ms; each jitter distribution | Accuracy targets met; distribution test passes |
| T-LOSS-1 | Random loss at 1%, 5% and 30%, `correlation` 0 | Within 4 standard errors |
| T-LOSS-2 | Gilbert-Elliott and four-state models | Stationary loss and mean burst length within tolerance |
| T-BW-1 | Bandwidth at 256 kbit/s, 5 Mbit/s and 100 Mbit/s, TCP and UDP, each direction | Within 3% |
| T-BW-2 | Queue limits and AQM modes | Drops begin at the limit; queueing delay matches `queue` |
| T-ORD-1 | Reorder, duplicate, stall, slot | Measured rates and burst shapes match settings |
| T-CORR-1 | Corrupt with `checksum: fix` and `keep` | `fix`: altered payload delivered. `keep`: nothing delivered |
| T-CONN-1 | `reset`, `refuse`, `connect_timeout`, `icmp`, `lifetime` | `badwire-probe connect` reports the expected outcome and timing |
| T-IDLE-1 | `idle_timeout` | A flow idle past the limit is dead; one with keepalives inside the limit survives |
| T-MTU-1 | `mtu` in each mode | `drop`: large sends stall. `icmp`: the stack lowers its segment size and continues |
| T-DNS-1 | Each `dns` action | Resolver sees the expected response code, answer or timeout |
| T-APP-1 | Target by `pid`, `path`, `name`, `cmdline`, `service` with two `badwire-probe` instances | Only the target is impaired |
| T-APP-2 | Isolation under 30% loss on the target | The other instance has zero loss and reordering and meets the pass-through latency target |
| T-APP-3 | First-packet race: 1,000 short connections from the target under `connect_timeout` at 100% | No connection succeeds |
| T-APP-4 | Child started after the rule is on; `exclude` | Child impaired; excluded process clean |
| T-APP-5 | Rule enabled after a connection is established | The existing connection is impaired |
| T-APP-6 | `badwire exec` | Impaired from the first packet; child's exit code returned; no rule left behind |
| T-APP-7 | Loopback `side`; a listening server process as target | Only the selected side or server is impaired |
| T-TGT-1 | `target add` and `rm` from CLI, API and Lua on a live flow; member `ttl`; Lua classifier | Change takes effect on the next packet; expiry removes the member |
| T-SCN-1 | Timeline, ramps, triggers, signals, expectations, matrix | Steps start within 20 ms of schedule; exit codes and JUnit match |
| T-LUA-1 | Sandbox, budgets, per-packet verdicts, shared store | Escapes fail; overruns abort; verdicts applied |
| T-API-1 | Leases, transactions, remote TCP with token and TLS | Rules vanish with the lease; a bad token is refused |
| T-SAFE-1 | Service killed during a blackhole | Connectivity returns within 1 s |
| T-SAFE-2 | Device-wide blackhole with `--all-traffic` | An SSH session from the host to the VM survives |
| T-SAFE-3 | Rule `ttl`, remote lease expiry, engine watchdog | Each restores normal traffic and logs why |
| T-SAFE-4 | Backend `abort`, and a kill of the standalone process, each while packets are diverted and none is reinjected; `shutdown` followed by a drain under load | Connectivity returns within 1 s after `abort` and after the kill. During and after the drain traffic flows, and every packet queued before the `shutdown` is received |
| T-SEND-1 | A send batch with one packet the driver refuses | Every other packet of the batch is delivered exactly once; `send_refused` counts one |
| T-MATRIX | Core tests across IPv4 and IPv6, TCP and UDP, loopback and the internal-switch adapter, up and down | All cells pass |
| T-OFFL-1 | Core tests with offload on and off | Bandwidth accuracy holds in both; loss granularity matches the documentation |
| T-PERF-1 | Section 11 targets | Each target met or the table revised with a recorded reason |
| T-SOAK-1 | One hour of a mixed scenario | Memory and handle counts flat; health counters zero |
| T-COEX-1 | Defender in its default configuration; one VPN client | Behaviour recorded in the documentation |
| T-GW-1 | Gateway mode with a second VM routed through the first | The second VM's traffic is impaired by client address |

#### Flake policy

Statistical tests use fixed seeds and tolerances computed from the sample size. A VM test may retry once, and every retry is logged. A test that needs a retry in more than 1% of runs is treated as a bug. A round of T-DRV-2 is never retried: a load that Windows refuses is the result.

### Hosted CI

The repository is hosted on GitHub. Tier 1 runs in GitHub Actions on Linux and Windows runners, on every push to `main` and for every pull request.

M0 included a one-job experiment that tried to load WinDivert on a hosted Windows runner, and the driver loaded (`docs/findings/hosted-ci-driver.md`). The workflow of that experiment, `.github/workflows/hosted-driver-experiment.yml`, now also runs on every push to `main`, as test T-HOST-1 of the hosted test catalog below. It is the only place outside the test VM where a driver is loaded.

- **When it runs.** On a push to `main`, and when the owner starts it by hand (`workflow_dispatch`). It has no pull request trigger, and its job is skipped on any ref but `main` and in a fork of the repository, so as the workflow stands it loads a driver for the code of `main` only. It is a workflow of its own and not part of the commit gate: a pull request is not held back by it, and a failed T-HOST-1 leaves the gate's result as it is.
- **What it does.** On a `windows-latest` runner the job builds `spikes/driver-probe`, downloads the official archive of the WinDivert release badwire ships from a pinned URL, and unpacks it only when its SHA-256 is the pinned one. It takes a policy report with `policy-report.ps1`, runs `driver-probe`, which opens one handle on the NETWORK layer with the filter `false` and the sniff flag, reads the driver's version and closes the handle, and takes a second policy report. It uploads the JSON documents and its `verdict.json` as an artefact. The workflow uses no secrets, has read access to the repository only, and pins every action by commit. The verdict is decided by `.github/scripts/hosted-verdict.ps1`, which only reads those documents; `hosted-verdict.tests.ps1` next to it tests it against made-up documents. The job runs that test before it downloads or loads anything, and so does the commit gate's workflow, which loads nothing.
- **Verdict.** `driver_loaded`: `driver-probe` exited with 0 and its `outcome` is `opened`; a version that could not be read, or a close that failed, is a note in the summary and does not change it. `driver_blocked`: the open was refused with error 577, 1275, 4551, 4552 or 4553. `driver_not_loaded_other`: the open was refused with any other error but 5, or with none recorded. `experiment_broke`: there is no result about the driver, because no exit code of `driver-probe` was saved (an earlier step failed, or the probe never ran or did not end within its 10 minutes), it exited with another code than 0, or with 0 and an `outcome` that is neither `opened` nor `open_failed` (it could not attempt the open), it printed no JSON document with `schema_version` 1, or the open was refused with error 5 (it was not elevated). A policy report that is missing or is not JSON makes the verdict `experiment_broke` whatever the probe said, `driver_loaded` included.
- **Result of the job.** On a push the job is T-HOST-1, and it passes only with `driver_loaded`. Started by hand it is the experiment, for which a driver that Windows refuses is a result: its verdict fails it only with `experiment_broke`. Under both rules a step that fails, such as the upload, also fails the job. `verdict.json` holds `event` and, on a push, `t_host_1` (`passed` or `failed`; null when started by hand).
- **A failed T-HOST-1** with `driver_blocked` or `driver_not_loaded_other` says that the runner image no longer loads the driver, not that the commit is at fault. It is recorded in `docs/findings/hosted-ci-driver.md`. With `experiment_broke`, or with a failed step and any verdict, it says nothing about the driver: the logs say what broke.
- **What a pass does not show.** It is neither T-DRV-1 nor T-DRV-2. The probe is not badwire's binding, the runner is a server image and not Windows 11, and a hosted runner is a fresh image that is probably still in the driver policy's evaluation period, so a pass says nothing about a machine where the policy enforces.

The smoke suite, T-DRV-1, T-DRV-2 and the full suite stay on the local VM. T-SMOKE-1 needs the test VM and its internal switch, and the function of T-DRV-1 can be reached only with the proof that `badwire-vmtests` runs inside the test VM (Tier 2, above).

#### Hosted test catalog

A hosted test is not in the VM test catalog: `cargo xtask vm-test` neither selects nor runs it, and it is in no suite.

| ID | Test | Passes when |
| --- | --- | --- |
| T-HOST-1 | The official WinDivert driver loads on a GitHub-hosted Windows runner, on every push to `main` | The verdict of the hosted workflow is `driver_loaded` |

## 13. Milestones and agent workflow

Ten milestones take the project from an empty repository to a release. Each closes only when its exit gate passes on the VM.

```mermaid
flowchart TD
    M0["M0 Foundations"] --> M1["M1 Core data path"]
    M1 --> M2["M2 Packet-level modules"]
    M1 --> M3["M3 Service and API"]
    M2 --> M4["M4 Connection, DNS and MTU faults"]
    M2 --> M5["M5 Application targeting"]
    M3 --> M4
    M3 --> M5
    M4 --> M6["M6 Scenarios and Lua"]
    M5 --> M6
    M6 --> M7["M7 GUI and client libraries"]
    M6 --> M8["M8 Extended features"]
    M7 --> M9["M9 Release"]
    M8 --> M9
```

M2 and M3 can be built in parallel once M1 is done, as can M4 and M5, and M7 and M8.

| Milestone | Delivers | Exit gate |
| --- | --- | --- |
| M0 Foundations | Cargo workspace and crates; commit gate; `AGENTS.md`; `badwire-packet`; `badwire-probe`; `SimBackend`; `xtask vm-setup` and `vm-test` | Tier 1 gate green; T-DRV-1; T-DRV-2 decided |
| M1 Core data path | WinDivert FFI; capture and send loops; engine with `delay`, random `loss` and `blackhole`; high-resolution timer; `badwire apply --standalone` with the watchdog, the fail-open rules of the host loop and the protected-port exemptions of section 10; minimal API (`hello`, `rule.add`, `rule.remove`, `stats.snapshot`) | T-PASS-1, T-DELAY-1 for fixed delay, T-LOSS-1, T-SAFE-4, T-SEND-1; baseline performance recorded |
| M2 Packet-level modules | Remaining timing, loss, rate, ordering, corruption and rewrite modules; `when` conditions; filter-language evaluator; seeded streams; golden traces | T-FILT-1, T-DELAY-1, T-LOSS-2, T-BW-1, T-BW-2, T-ORD-1, T-CORR-1, T-MATRIX, T-PERF-1; targets table revised |
| M3 Service and API | `badwired`; full JSON-RPC API and schema; leases; rule priorities and transactions; metrics and events; `ttl`, protected ports, watchdog, panic stop; complete CLI | T-API-1, T-SAFE-1, T-SAFE-2, T-SAFE-3 |
| M4 Connection, DNS and MTU faults | Flow table with TCP state; `reset`, `refuse`, `connect_timeout`, `icmp`, `idle_timeout`, `lifetime`, `mtu`, `dns`; hostname targets from DNS and TLS | T-CONN-1, T-IDLE-1, T-MTU-1, T-DNS-1 |
| M5 Application targeting | Tracker on the SOCKET and FLOW layers; `ProcessSource`; every process selector; target groups with live edits from CLI and API; `badwire exec`; `socket_block`; `ps` and `flows` | T-APP-1 to T-APP-7; T-TGT-1 for CLI and API |
| M6 Scenarios and Lua | Scenario schema, timeline, triggers, expectations, reports, matrix, presets; pcapng capture; both Lua states, the `badwire` API, classifiers and hooks | T-SCN-1, T-LUA-1; T-TGT-1 for Lua |
| M7 GUI and client libraries | `badwire-gui`; Python package with pytest plugin; PowerShell module | GUI checklist walked on the VM; dependency lint; client conformance suite |
| M8 Extended features | Gateway mode; `capture: narrow`; `segment_large`; DNS attribution through ETW; QUIC server names; bandwidth traces; Prometheus endpoint; .NET client | T-GW-1, T-OFFL-1; each feature's own tests |
| M9 Release | Installer and winget manifest; code signing; documentation site with reference pages generated from the schemas | T-SOAK-1, T-COEX-1; full suite green on Windows 11 and Windows Server; Windows 10 run recorded, not blocking (open: T-DRV-2 makes a full-suite run fail, section 12, Selection) |

The M0 tasks, each with a ready-to-paste prompt, a suggested model and an effort level, are in [M0 agent tasks](../tasks/m0-agent-tasks.md).

### Interfaces to freeze first

Each milestone starts with a short change that fixes its interfaces, so parallel work cannot drift. The module interface is fixed in M1:

```rust
pub trait Module: Send {
    /// Decide what happens to one packet. `ctx` gives the time, this module's
    /// PRNG stream, per-scope state, counters and queue.
    fn on_packet(&mut self, pkt: &mut Packet, ctx: &mut Ctx<'_>) -> Verdict;

    /// Called when a deadline this module asked for with `ctx.wake_at` is
    /// reached. The module releases, drops and forges packets through `ctx`.
    fn on_timer(&mut self, ctx: &mut Ctx<'_>) {}

    /// Apply a live parameter change.
    fn set_param(&mut self, path: &str, value: &Value) -> Result<(), ParamError>;

    fn stats(&self) -> ModuleStats;
}

pub enum Verdict {
    Pass,
    Drop,
    HoldUntil(Nanos),
    /// The engine appends the packet to this module's queue for the current
    /// scope. The module releases it later through `ctx`.
    Queued,
    /// Pass, and also send these packets: duplicates or forged replies.
    Emit(SmallVec<[Packet; 2]>),
    /// Drop this packet and send these forged packets in its place.
    Replace(SmallVec<[Packet; 2]>),
}
```

A module never keeps a packet. The engine owns every queue, so it can always release or drop what is held (section 10). There is one pending deadline for each pair of module instance and scope instance, and the engine keeps them all. The queue methods of `ctx` arrive with the first queueing module in M2, as additions.

Other frozen interfaces: `PacketBackend` and the host clock trait (M1), `ProcessSource` (drafted in M1, frozen in M5 with its first Windows implementation), the rule and target schema (M3), `badwire-proto` message types (M3), the scenario schema (M6) and the Lua `badwire` table (M6).

### Working with agents

- **`AGENTS.md`** at the repository root holds the `badwire-core` rules, the commit gate, how to run the VM suite, naming conventions and the definition of done.
- **The spec lives in the repository.** This document is copied to `docs/spec/`, one file per section. A change in behaviour changes the spec in the same commit.
- **Task shape.** One task covers one crate or one module. It names the spec section, the trait or schema to implement, the test IDs to make pass and the files it may touch.
- **Tests first.** Tier 1 tests for a task are written before its implementation, and its VM test ID is assigned.
- **Running tests.** Agents run the tier 1 gate themselves. For tier 2 they run `cargo xtask vm-test --filter <id>` and read `target/vm-results/latest/summary.json`.
- **Parallel work.** Inside a paired milestone, each agent works in its own git worktree and branch, one per crate.
- **Review.** A second agent with a fresh context reviews each change against its spec section.

### Steps a person does

- [ ] Create the Hyper-V VM and internal switch, install Windows, create the test account and take the `clean` checkpoint
- [ ] Review every interface change
- [ ] Review all `unsafe` code in `badwire-divert`
- [ ] Review the pipe ACL, token handling and the fail-open tests
- [ ] Obtain the code-signing certificate and cut releases

## 14. Risks and open questions

The largest risk is external: Windows now refuses kernel drivers that are only cross-signed, and a report says this blocks WinDivert 2.2.2. M0 settles it before other work starts. After that, the main technical risks are the first-packet race in application targeting and timing accuracy inside a VM; both have a named test and a milestone where they are measured.

### Risks

| Risk | Effect | Mitigation |
| --- | --- | --- |
| The Windows Driver Policy blocks the WinDivert driver | No capture on Windows 11 24H2 and later or Windows Server 2025 once the policy enforces | T-DRV-2 is the go or no-go gate in M0; doctor reports the policy mode; fallbacks are a WinDivert build signed through the Windows Hardware Compatibility Program, then another backend behind PacketBackend |
| First-packet race in application targeting | A target's first packet passes unimpaired | Bind and connect events register ports early; `classify_grace` hold; T-APP-3 in M5 |
| Application-only rules divert all traffic of their protocols | Extra latency and CPU for non-target traffic | Fast pass path with cached verdicts; narrowing by port or host; `capture: narrow` in M8 |
| Driver queue overflows under load | Silent loss inside the driver that the tool cannot count | Maximum queue parameters, batching, T-PERF-1, and `overload_bypass` as an early warning |
| Timer jitter in virtual machines | Delay accuracy below target | `doctor --bench` reports the floor; `engine.spin`; targets revised at M2 |
| Send and receive offload | One drop removes a large segment | `segment_large`; `adapter offload disable`; documented |
| Security products flag WinDivert | Install blocked; users alarmed; anti-cheat systems may penalise a game account | Signed binaries, `doctor`, clear documentation; no evasion |
| Another tool loads a different WinDivert version | The Data handle fails to open | `doctor` reports the loaded version and the owning process |
| WinDivert stops being maintained | A future Windows build breaks capture | `PacketBackend` isolates the driver so another backend can replace it |
| A LocalSystem service parses untrusted input | A parser bug becomes privilege escalation | No `unsafe` in parsers, fuzzing, pipe ACL, input limits |
| Scope | The full feature list is large | Each milestone is usable alone: M1 matches clumsy's core from the command line; M3 is scriptable; M5 adds per-application faults |

### Windows Driver Policy

Since the April 2026 security update, Windows no longer trusts cross-signed kernel drivers by default. When the policy is enforcing, only drivers signed through the Windows Hardware Compatibility Program, or on Microsoft's allow list, can load ([Microsoft support article](https://support.microsoft.com/topic/ecd2a78c-750c-415d-93f2-e37302ce0443)).

- **Scope.** Windows 11 24H2 and later, and Windows Server 2025.
- **Evaluation first.** A device starts in evaluation mode, where affected drivers still load and are logged. It switches to enforcement after 250 hours of uptime and three restarts with no violation. A freshly restored test VM is therefore still in evaluation and would hide the problem.
- **Reported effect on WinDivert.** A [report on the WinDivert tracker](https://github.com/basil00/WinDivert/issues/414) dated 2 December 2026 says WinDivert 2.2.2 variant A fails to load with error 1275 on such a system. It had no maintainer reply when read.
- **Unknown.** Whether another official WinDivert variant loads, and whether WinDivert is on the allow list.
- **No per-driver exception.** An administrator can only remove the whole policy, which lowers the machine's security. The tool never does this, and its documentation does not recommend it.

Plan:

1. T-DRV-2 in M0 loads each official WinDivert variant on Windows 11 with the policy enforcing. This is the go or no-go gate for building on WinDivert as shipped. The fallbacks are researched in M0 as well, in parallel with the test, so a decision can follow its result at once: the signing route and cost for a WinDivert build, and the candidate alternative backends.
2. `badwire doctor` reports the policy mode and any Code Integrity event (3076 audited, 3077 blocked) that names the WinDivert driver.
3. If every variant is blocked, the fallbacks in order are a WinDivert build signed through the Windows Hardware Compatibility Program, from upstream or submitted by this project, and then another capture backend behind `PacketBackend`.

### Open questions

- [ ] Project name: `badwire` is the chosen name. A web search found no project using it. Before publishing, confirm it is free on crates.io, PyPI, the PowerShell Gallery and GitHub, and check trademarks.
- [ ] WinDivert redistribution: confirm the installer meets the LGPL v3 terms for the bundled DLL and driver (license texts, notice, matching source, user-replaceable library).
- [ ] Which error does an application see from `socket_block`? The WinDivert documentation does not say; M5 measures it.

## Sources

- [WinDivert 2.2 documentation](https://reqrypt.org/windivert-doc.html): layers, flags, filter fields, checksums, loopback, priorities, installation and licensing
- [windivert-sys on lib.rs](https://lib.rs/crates/windivert-sys): state of the Rust bindings
- [tc-netem manual page](https://man7.org/linux/man-pages/man8/tc-netem.8.html): delay distributions, loss models, slot, reorder and correlation semantics
- [CreateWaitableTimerExW on Microsoft Learn](https://learn.microsoft.com/windows/win32/api/synchapi/nf-synchapi-createwaitabletimerexw): high-resolution waitable timer
- [mlua on docs.rs](https://docs.rs/crate/mlua/latest): embedded Lua 5.4 with a vendored build
- [clumsy](https://jagt.github.io/clumsy/): the feature baseline

* [The Windows Driver Policy, Microsoft Support](https://support.microsoft.com/topic/ecd2a78c-750c-415d-93f2-e37302ce0443): which kernel drivers load, evaluation and enforcement, event IDs
* [WinDivert issue 414](https://github.com/basil00/WinDivert/issues/414): report that WinDivert 2.2.2 is blocked under the policy
* [Windows 10 Extended Security Updates, Microsoft](https://www.microsoft.com/en-gb/windows/extended-security-updates): end date of Windows 10 updates
