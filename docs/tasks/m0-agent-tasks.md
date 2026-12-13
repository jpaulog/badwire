# M0 agent tasks

M0 breaks into 11 agent tasks and 5 steps for you. The driver test and the fallback research run first, because their result decides whether the rest of the plan stands.

## Models and effort

The suggestions assume Claude Code. Set the model with `/model <alias>` and the effort with `/effort <level>` at the start of each task's session, or with `model:` and `effort:` in a subagent file.

| Setting | Used for |
| --- | --- |
| Claude Fable 5.2 (`fable`) | Architecture, research that ends in a recommendation, and the exit review: work where one wrong judgment costs the most |
| Claude Opus 5.5 (`opus`) | Implementation with hidden edge cases: the driver probe, packet parsing, the Hyper-V harness |
| Claude Sonnet 5.5 (`sonnet`) | Fully specified implementation and CI plumbing |
| Effort `medium` | Work with a clear scope. It is the default |
| Effort `high` or `xhigh` | Work where being right depends on cases that are easy to overlook |
| Effort `max` | Not used in M0. On ordinary tasks it costs more without a better result |

The split follows Anthropic's guidance in [Claude Code best practices](https://code.claude.com/docs/en/best-practices.md): Opus 5.5 for most coding, Sonnet for routine work, and higher effort where overlooked cases matter.

Working rules:

- One task per fresh session. Run `/clear` before starting the next.
- Paste the task's prompt as the first message. Each prompt names the spec sections to read.
- After each task, have the read-only reviewer subagent at the end of this tab check the work before merging.

## Task overview

Tasks in the same wave can run in parallel, each in its own git worktree.

| ID | Task | Wave | Needs | Model | Effort |
| --- | --- | --- | --- | --- | --- |
| M0-01 | Driver go or no-go probe (T-DRV-1, T-DRV-2) | 1 | H-0, H-2 | Opus 5.5 | xhigh |
| M0-02 | Capture-driver fallback research | 1 | H-0 | Fable 5.2 | xhigh |
| M0-03 | Repository scaffold, commit gate and CI | 1 | H-0, H-1 | Sonnet 5.5 | medium |
| M0-04 | `AGENTS.md` and reviewer subagent | 2 | M0-03 | Opus 5.5 | medium |
| M0-05 | `badwire-packet` | 2 | M0-03 | Opus 5.5 | high |
| M0-06 | Interface drafts and `SimBackend` skeleton | 2 | M0-03 | Fable 5.2 | high |
| M0-07 | `badwire-probe` | 2 | M0-03 | Sonnet 5.5 | high |
| M0-08 | Hyper-V test harness in `xtask` | 2 | M0-03, H-2 | Opus 5.5 | high |
| M0-09 | T-DRV-1 in the harness, first `doctor` checks | 3 | M0-01, M0-08 | Sonnet 5.5 | medium |
| M0-10 | Hosted-runner driver experiment | 3 | M0-01, M0-03 | Sonnet 5.5 | medium |
| M0-11 | M0 exit review | 4 | All tasks | Fable 5.2 | high |

## Your steps

- [x] **H-0.** The specification is in the repository as `docs/spec/badwire-spec.md`.
- [ ] **H-1.** Create the GitHub repository, private until the name and license checks are done, and enable Actions.
- [ ] **H-2.** Create the Hyper-V VM described in section 12 of the spec: Generation 2, Windows 11, internal switch with static addresses, a local administrator test account with its password in Windows Credential Manager, and the `clean` checkpoint.
- [ ] **H-3.** Decide where T-DRV-2 can run. M0-01 produces a read-only script that reports the Windows Driver Policy mode; run it in the VM and, if you choose, on the host.
- [ ] **H-4.** Review and approve three results: the go or fallback decision from M0-01 and M0-02, the interfaces from M0-06, and the exit report from M0-11.

## Wave 1

### M0-01 Driver go or no-go probe

**Opus 5.5, effort xhigh.** The code is small, but the result steers the whole project and depends on details that are easy to miss: policy mode, driver variant, signer chain.

```text
Task M0-01: driver go or no-go probe.
Read first: docs/spec/badwire-spec.md sections 3, 12 (T-DRV-1, T-DRV-2) and 14 (Windows Driver Policy).

Goal: find out whether an official WinDivert driver loads on current Windows 11, both in the Windows Driver Policy's evaluation mode and with the policy enforcing.

Build, in spikes/driver-probe/ (a standalone Cargo project, MIT OR Apache-2.0):
1. driver-probe.exe. It loads WinDivert.dll from a folder given on the command line, calls WinDivertOpen on the NETWORK layer with the filter "false" and the SNIFF flag, then closes the handle. It prints JSON: success or the Win32 error code and text, the driver version from WinDivertGetParam, and the SHA-256 and Authenticode signer chain of the DLL and SYS files.
2. policy-report.ps1, read-only. It prints the Windows build, the Windows Driver Policy mode from citool -lp -json (the audit and enforce policy GUIDs are in the Microsoft article linked from spec section 14), and the CodeIntegrity/Operational events 3076 and 3077 that name WinDivert.
3. run-matrix.ps1. For every official WinDivert 2.2.x variant archive placed in spikes/driver-probe/variants/, it runs the probe and the report and writes results/<variant>.json.

Then write docs/findings/driver-policy.md: a table of variant by policy mode by result, the evidence (error codes, event IDs, signer chains), and one paragraph that says go, or names the fallback to pursue.

Rules:
- Download WinDivert only from its official release page. Record the URL and SHA-256 of each archive.
- Run the probe only inside the test VM. Run it on the host only if the user approves that explicitly in this session.
- Never remove, disable or edit a Code Integrity policy on any machine.
- Find out from Microsoft documentation whether a VM can be put into enforcement for testing without waiting out the evaluation period. Report what you find with links. Do not guess.
- If no enforcing system is available, say so and state exactly what the user must provide.
- Change nothing outside spikes/driver-probe/ and docs/findings/.

Done when: results exist for every variant in evaluation mode; T-DRV-2 has a result in enforcing mode or a precise statement of what is missing; the findings file says go or no-go.
```

### M0-02 Capture-driver fallback research

**Fable 5.2, effort xhigh.** Multi-source research where sources may conflict, ending in a recommendation that could redirect the project.

```text
Task M0-02: capture-driver fallback research.
Read first: docs/spec/badwire-spec.md sections 2 (PacketBackend), 3, 5 and 14 (Windows Driver Policy).

Goal: if no official WinDivert driver loads under the Windows Driver Policy, the project needs a decided fallback on the day M0-01 reports. Research the options and recommend one.

Cover each of these from primary sources (Microsoft Learn and Microsoft Support, vendor documentation, license texts, project issue trackers):
1. Upstream. The state of WinDivert issue 414, any maintainer statement, any newer release, and whether any published WinDivert build is signed through the Windows Hardware Compatibility Program.
2. Signing a WinDivert build ourselves. What the policy accepts (full certification versus attestation signing), what a submission needs (EV certificate, Partner Center account, HLK tests for a WFP callout driver), realistic cost and elapsed time, what the LGPL requires of a re-signed build, and who would maintain it.
3. Other capture backends that could sit behind PacketBackend. For each: signing status under the policy, license and redistribution terms compatible with an MIT OR Apache-2.0 project, and support for packet reinjection, loopback, IPv6, forwarded traffic and process attribution (spec section 5 depends on socket and flow events).
4. Writing our own WFP callout driver: scope, signing path, effort.

Deliver docs/findings/capture-backend-options.md: a comparison table, a ranked recommendation, the effect on each spec section if the fallback is taken, and open questions. Mark every claim as sourced (link and date read) or as your inference.

Rules:
- Research and writing only. No code.
- State no signing rule and no price without a source.
- Where sources conflict, show both.

Done when: a reader can choose a fallback from the document alone.
```

### M0-03 Repository scaffold, commit gate and CI

**Delivered with the initial commit.** What remains is to push it and confirm the workflow is green on both runners. The prompt is kept for reference.

**Sonnet 5.5, effort medium.** Routine and fully specified.

```text
Task M0-03: repository scaffold, commit gate and CI.
Read first: the specification file the user provides, sections 2 (workspace crates), 3 (licensing), 9 (dependency rule) and 12 (tier 1 gate, hosted CI).

Create:
1. A Cargo workspace with the crates of section 2 as empty libraries or binaries that compile: badwire-core, badwire-packet, badwire-scenario, badwire-script, badwire-proto, badwire-divert, badwire-service, badwire-cli, badwire-gui, badwire-probe, badwire-client, xtask. Windows-only crates compile to an empty stub on other platforms.
2. LICENSE-MIT and LICENSE-APACHE, license = "MIT OR Apache-2.0" in every manifest, and an SPDX header in every source file.
3. rust-toolchain.toml with a pinned toolchain, rustfmt.toml, clippy configuration with warnings denied, nextest configuration, and a deny.toml that allows permissive licenses and rejects copyleft and unknown ones.
4. A GitHub Actions workflow that runs the commit gate on Linux and Windows runners: cargo fmt --check, cargo clippy -D warnings, cargo nextest run, cargo deny check.
5. A CI check that fails if badwire-gui depends on badwire-core or badwire-divert.
6. README.md: what the project is, its status (pre-alpha), the license, and that WinDivert is a separate LGPL component.
7. docs/spec/badwire-spec.md, copied unchanged from the file the user provides.

Rules:
- No functionality beyond what compiles.
- No dependency this task does not need.
- Pin every GitHub Action by commit.

Done when: the workflow is green on both runners from a clean clone, and cargo xtask --help runs.
```

## Wave 2

### M0-04 AGENTS.md and reviewer subagent

**Opus 5.5, effort medium.** Short, but every later task reads it, so wording and omissions matter.

```text
Task M0-04: AGENTS.md and the reviewer subagent.
Read first: docs/spec/badwire-spec.md in full, especially sections 2 (engine contract), 4 (definition of done for a module), 10, 12 and 13 (working with agents).

Write AGENTS.md at the repository root. It is the standing instruction file for every later agent task, so it must be short enough to read in full each time: under 150 lines.

Include:
1. What the project is, in three sentences, and that docs/spec/badwire-spec.md is the source of truth. A change in behaviour edits the spec in the same commit.
2. The badwire-core rules from section 2: no OS calls, no clocks, no global randomness, no per-packet allocation on the hot path.
3. The commit gate commands, how to run the VM suite, and how to read target/vm-results/latest/summary.json.
4. Safety rules for agents: never load the driver or change network settings on the host; driver tests run only in the VM through xtask; never touch a Code Integrity policy; never weaken the fail-open behaviour of section 10 without a spec change.
5. The task shape and definition of done from section 13, and the per-module checklist from section 4.
6. Conventions: naming, error handling, and unsafe code only in badwire-divert with a SAFETY comment on each block.
7. What needs human review: interface changes, unsafe code, pipe ACL and token handling, anything in section 10.

Also add .claude/agents/reviewer.md exactly as given at the end of the M0 task list.

Rules:
- State rules, not rationale. Link to spec sections for the reasons.
- Do not restate the spec.

Done when: a fresh agent given only AGENTS.md and one task can find every command and rule it needs.
```

### M0-05 badwire-packet

**Opus 5.5, effort high.** Parsers and checksums fail on edge cases, and every module depends on this crate.

```text
Task M0-05: badwire-packet.
Read first: AGENTS.md and docs/spec/badwire-spec.md sections 2, 3 (checksums, large segments), 4 (corrupt, rewrite, truncate, mtu, dns, connection faults) and 12 (fuzzing).

Implement a zero-copy packet view and mutation library over a byte buffer:
1. Parse IPv4 with options, IPv6 including the extension header chain, TCP with options including MSS, UDP, ICMP and ICMPv6. Malformed input returns an error and never panics.
2. Mutate in place: TTL or hop limit, DSCP and ECN, DF, TCP window, the MSS option on a SYN, payload bytes, and payload truncation with every length field corrected.
3. Checksums: IPv4 header, TCP, UDP (with the IPv6 pseudo-header and the UDP zero-checksum rule), ICMP and ICMPv6. Provide full recomputation and incremental update.
4. Builders for forged packets used by later milestones: a TCP RST for a given flow in either direction, and ICMP and ICMPv6 unreachable, time exceeded and packet too big.
5. DNS: read the question name and type from a query or a response, and build a minimal response with a given response code. Handle name compression and make it loop-safe.

Tests:
- Unit tests per header type, and checksum vectors from the RFCs.
- Property tests: parse then serialise is the identity; a recomputed checksum verifies; incremental update equals full recomputation.
- A cargo-fuzz target for every parser, with a seed corpus.

Rules:
- No unsafe code, no allocation in parse or mutate paths, no OS dependencies.
- Either use a well-maintained, permissively licensed crate or write the code directly, and justify the choice in the pull request.

Done when: the commit gate is green, each fuzz target runs for 10 minutes without a finding, and every public item is documented.
```

### M0-06 Interface drafts and SimBackend skeleton

**Fable 5.2, effort high.** This task defines the contracts everything else is built on, and it has to notice where the spec is silent.

```text
Task M0-06: interface drafts and SimBackend skeleton.
Read first: AGENTS.md and docs/spec/badwire-spec.md sections 2 (engine contract, threads), 5 (how ownership is resolved), 12 (tier 1) and 13 (interfaces to freeze). Read docs/findings/capture-backend-options.md if it exists.

Draft the following as compiling Rust with full doc comments and no behaviour yet:
1. In badwire-core: Nanos, Packet (pooled buffer plus metadata), PacketMeta, SideEvent, Command, Reply, Outbox, the Engine API, and the Module trait with Verdict, as far as sections 2 and 13 define them.
2. In badwire-divert: the PacketBackend and ProcessSource traits, shaped so that a WinDivert implementation, a simulated one and a possible non-WinDivert backend can all implement them.
3. SimBackend: reads a pcap file or a programmatic packet list, delivers packets on a virtual clock, and records what the engine sends. SimProcessSource: scripted socket and flow events on the same clock.
4. One end-to-end tier 1 test: a pass-through engine stub fed by SimBackend returns every packet unchanged and in order.

Where the spec is silent or inconsistent, do not decide silently. List each question in docs/findings/interface-questions.md with your proposed answer and its consequences.

Rules:
- M1 freezes these contracts, so prefer the smallest surface that satisfies sections 2 to 6.
- Nothing in badwire-core may depend on the OS.
- Mark every open design choice with a TODO that points to the questions file.

Done when: the commit gate is green, the questions file exists, and the user has reviewed both.
```

### M0-07 badwire-probe

**Sonnet 5.5, effort high.** Well specified, but every later accuracy test trusts its statistics.

```text
Task M0-07: badwire-probe.
Read first: AGENTS.md and docs/spec/badwire-spec.md section 12 (badwire-probe modes, how one-way delay is measured) and section 11 (the targets it must be able to verify).

Implement the measurement tool so that it builds on Windows and Linux:
1. Modes udp, tcp, connect and echo as in section 12. The dns and mtu modes are stubs that report "not implemented".
2. udp: a sender and a receiver. Each payload carries a sequence number and a send timestamp. The receiver reports packets sent and received, loss rate, a histogram of loss burst lengths, duplicates, reordering count and extent, one-way delay (minimum, mean, p50, p99, maximum) and inter-arrival jitter.
3. tcp: throughput per second, application-level round-trip time, and where a reset occurred.
4. connect: outcome and duration of each attempt (success, refused, timed out, reset) for N attempts at a given rate.
5. Output: one JSON document on stdout with a schema version. --tag adds a marker to the command line. The exit code is 0 for a completed run, whatever loss was measured.

Tests:
- Run sender and receiver over loopback in tier 1 and assert zero loss and plausible delays.
- Unit-test the statistics against hand-computed cases, including reordering and burst histograms.

Rules:
- Timestamps come from a monotonic clock. Sender and receiver on one machine share it; say so in the code where it matters.
- No dependency on other badwire crates.

Done when: the commit gate is green and badwire-probe udp --help documents every field of the JSON output.
```

### M0-08 Hyper-V test harness

**Opus 5.5, effort high.** Hyper-V and PowerShell have many quiet failure modes, and every driver test depends on this harness.

```text
Task M0-08: Hyper-V test harness.
Read first: AGENTS.md and docs/spec/badwire-spec.md section 12 (reference VM, one command, control channel) and section 10 (protected ports).

Implement in xtask, driving PowerShell from Rust:
1. cargo xtask vm-setup --check. It verifies that the VM named in xtask.toml exists, has the clean checkpoint, has an internal-switch adapter with the configured static address, and that PowerShell Direct works with the credential stored in Windows Credential Manager. It reports what is missing and changes nothing.
2. cargo xtask vm-test --suite smoke|full|soak [--filter <id>]. It performs the six steps of section 12: restore the checkpoint with Restore-VMCheckpoint, wait for PowerShell Direct, build release binaries on the host with a static C runtime, copy them in, run the test binary elevated, copy results to target/vm-results/<timestamp>/ and update target/vm-results/latest.
3. summary.json: suite, start and end time, Windows build, and for each test its ID, result, duration and artefact paths. Exit non-zero on any failure.
4. A watchdog: if the VM does not answer for 60 seconds, restore the checkpoint and fail the run with a clear reason.
5. A smoke test that needs no driver: run badwire-probe over loopback inside the VM, and across the internal switch between host and VM.

Rules:
- The harness never changes host network settings and never loads a driver on the host.
- The VM name, addresses and credential name come from xtask.toml, which holds no secrets.
- Every PowerShell call has a timeout, and its error output is kept in the results folder.
- A missing prerequisite produces an instruction for the user, not a stack trace.

Done when: cargo xtask vm-test --suite smoke passes twice in a row from a restored checkpoint, and fails cleanly when the VM is off.
```

## Waves 3 and 4

### M0-09 T-DRV-1 in the harness, first doctor checks

**Sonnet 5.5, effort medium.** It assembles parts that earlier tasks finished and tested.

```text
Task M0-09: T-DRV-1 in the harness and the first doctor checks.
Read first: AGENTS.md, docs/findings/driver-policy.md, and docs/spec/badwire-spec.md sections 3 (driver lifecycle), 7 (doctor) and 12 (T-DRV-1).

If docs/findings/driver-policy.md concludes no-go, stop and report. Do not build on WinDivert.

Otherwise:
1. Move the reusable parts of spikes/driver-probe into badwire-divert as a minimal, documented FFI layer: load the DLL by absolute path, WinDivertOpen, WinDivertGetParam, WinDivertClose. Verify the SHA-256 pin and the Authenticode signature before loading, as section 3 requires.
2. Add the first VM test, T-DRV-1: the driver loads inside the VM, reports its version, the handle closes, and the driver service can be stopped and removed afterwards.
3. Add badwire doctor --json with the checks that are possible so far: elevation, architecture (refuse ARM64), driver files and signature, loaded driver version, Windows Driver Policy mode, and Code Integrity events that name WinDivert.

Rules:
- Unsafe code only in badwire-divert, each block with a SAFETY comment.
- The test leaves the VM as it found it.

Done when: cargo xtask vm-test --filter T-DRV-1 passes and the doctor output is saved with the results.
```

### M0-10 Hosted-runner driver experiment

**Sonnet 5.5, effort medium.** CI plumbing with a yes or no outcome.

```text
Task M0-10: hosted-runner driver experiment.
Read first: AGENTS.md and docs/spec/badwire-spec.md section 12 (hosted CI). Uses spikes/driver-probe from M0-01.

1. Add a manually triggered GitHub Actions workflow that, on a hosted Windows runner, downloads the official WinDivert archive (pinned URL and SHA-256), runs policy-report.ps1 and driver-probe.exe, and uploads their JSON output as an artefact.
2. Run it and record the outcome in docs/findings/hosted-ci-driver.md: runner image, Windows build, policy mode, whether the driver loaded, and the error code if it did not.
3. If the driver loads, add a job that runs the driver-free smoke tests and T-DRV-1 on every push. Note in the findings that a hosted runner is a fresh image, probably still in the policy's evaluation period, so it cannot replace T-DRV-2.

Rules:
- The workflow uses no secrets and pins every action by commit.
- A failed driver load is a valid result, not a failed task.

Done when: the findings file states the outcome and CI reflects it.
```

### M0-11 M0 exit review

**Fable 5.2, effort high, in a fresh session with read-only tools.** An independent check before M1 builds on M0.

```text
Task M0-11: M0 exit review.
Read first: AGENTS.md, docs/spec/badwire-spec.md sections 13 (the M0 row and its exit gate) and 14, and everything in docs/findings/.

Review the repository against M0's deliverables and exit gate:
1. For each M0 deliverable, state done, partial or missing, with file paths as evidence.
2. Re-run the commit gate and report the result. Read the latest VM results and report T-DRV-1 and the smoke suite.
3. State the T-DRV-2 outcome. Say whether driver-policy.md and capture-backend-options.md support the go or fallback decision, and list anything they assert without evidence.
4. List every place where code or findings contradict the spec, and every item in interface-questions.md that M1 needs answered before the interfaces freeze.
5. Check that the safety rules in AGENTS.md were followed: no driver loaded on the host, no policy changed, no secrets in the repository.

Deliver docs/findings/m0-exit-report.md with a clear verdict: M0 closed, or the exact list of what blocks it. Propose the spec edits M1 needs as a list. Do not make them.

Rules:
- Report gaps that affect correctness, safety or the M1 plan. Skip style.
- Change no file except the report.
```

## Reviewer subagent

M0-04 adds this file as `.claude/agents/reviewer.md`. It can read but not edit, and it runs on Opus 5.5 at high effort whatever the main session uses. After a task, ask Claude Code to have the reviewer check the work against the task's spec sections.

```text
---
name: reviewer
description: Reviews a finished task against its spec sections and AGENTS.md. Use after every task, before merging.
tools: Read, Grep, Glob
model: opus
effort: high
---
You are reviewing work you did not write. Compare the changed files with the spec sections named in the task and with AGENTS.md. Check that every item in the task's "Done when" is met and tested, that the badwire-core rules hold, and that nothing weakens the fail-open behaviour in section 10 of the spec. Report only gaps that affect correctness or safety, each with file and line. Skip style.
```

## Sources

- [Claude Code best practices](https://code.claude.com/docs/en/best-practices.md): models, effort levels and when to change them
- [Claude Code subagents](https://code.claude.com/docs/en/sub-agents.md): the `model`, `effort` and `tools` fields of a subagent file
