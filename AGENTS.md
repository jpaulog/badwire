# AGENTS.md

Read all of this, then the spec sections your task names. "§N" is section N of the spec.
Task prompts are in `docs/tasks/`.

## The project

badwire is a Windows tool that injects network faults into live traffic, device-wide or for a
single application. It captures and reinjects packets through the WinDivert driver, and a
privileged service hosts one pure engine library that a CLI, a GUI, scenario files, Lua and a
JSON-RPC API all drive. It is pre-alpha, and `docs/spec/badwire-spec.md` is the source of truth
for its behaviour.

- A change in behaviour edits the spec in the same commit.
- If this file and the spec disagree, the spec wins. Report the conflict.
- Where the spec is silent or inconsistent, do not decide silently. Ask, or record the question
  in `docs/findings/` if your task says to.

## badwire-core rules (§2, Engine contract)

- No OS calls: no clocks, threads, sockets, files or global random source.
- Time is a `u64` nanosecond count passed in by the caller.
- Randomness comes only from per-rule, per-module ChaCha8 streams derived from the run seed. The
  same seed and packet order give the same decisions.
- A control change takes effect between packets, never between two modules in one engine call.
- No allocation per packet on the hot path: modules mutate the pooled `Packet` buffer in place.
- No locks on the data path (§11, Data-path rules).

## Dependency rules

- `badwire-gui` depends on `badwire-client` and `badwire-proto` only (§9). `cargo xtask
  check-deps` catches only `badwire-core` and `badwire-divert`; check the rest yourself.
- `badwire-divert` has its own WinDivert FFI and loads `WinDivert.dll` at run time (§3, Binding).
- Add only the dependencies your task needs. Their licenses must pass `cargo deny check`. If
  one fails, report it; do not loosen `deny.toml`.
- `badwire-service`, `badwire-cli` and `badwire-gui` are Windows-only and compile on Linux as
  stubs. In `badwire-divert`, only the WinDivert and Windows code sits behind `cfg(windows)`:
  the `PacketBackend` and `ProcessSource` traits, `SimBackend` and `SimProcessSource` build and
  pass their tests on every OS (§12, Tier 1).

## Commit gate

Run all of these before every commit. Every one must pass.

```
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo nextest run --workspace --locked
cargo test --workspace --doc --locked
cargo deny check
cargo xtask check-deps
```

- Install the tools with `cargo install --locked cargo-nextest cargo-deny`. The toolchain is
  pinned in `rust-toolchain.toml`; change it only in a commit of its own. CI runs the gate on
  Linux and Windows, but `cargo deny` on Linux only: run it locally too.
- The parsers in `badwire-packet`, `badwire-scenario` and `badwire-proto` are fuzzed with
  cargo-fuzz. From the crate's `fuzz/` folder run `cargo +nightly fuzz run <target>
  corpus/<target> seeds/<target> -- -max_total_time=600`. Commit seeds in `fuzz/seeds/`;
  `corpus/` is generated. On Windows, first put the MSVC `bin\Hostx64\x64` folder that holds
  `clang_rt.asan_dynamic-x86_64.dll` on PATH. Never change the pinned toolchain to fuzz.

## VM suite (tier 2, §12)

```
cargo xtask vm-setup --check
cargo xtask vm-test --suite smoke|full|soak
cargo xtask vm-test --filter <test-id>
cargo xtask vm-test --filter T-DRV-1 --variant <name>
cargo xtask vm-test --filter T-DRV-2
```

- `vm-setup --check` reports what is missing and changes nothing; `vm-test` runs it first and
  restores nothing unless it passes. The VM name, addresses and credential name come from
  `xtask.toml`, or from the file `--config` names. The suite needs Hyper-V Administrators on the
  host.
- A run that selects a test that loads a driver needs the zipped WinDivert archive that
  `xtask.toml` names under `[windivert]`. Its SHA-256 is pinned there, it is never unpacked on
  the host, and without it the run is refused before the VM is touched. Such a run takes a
  `badwire doctor` report before and after the tests, stops before any test when the first is
  not clean, and ends with a second restore of the checkpoint (§12).
- A run of T-DRV-2 needs all five official archives, those of `[windivert]` and
  `[windivert.variants]`. It takes no doctor report, restores the checkpoint before each release
  and once more at the end, and loads a release only when the VM's Windows Driver Policy reads
  `enforcement`; in any other mode nothing is copied or loaded (§12). So it needs a VM whose
  policy enforces, named with `--config`: on the test VM of `xtask.toml` it ends as an error,
  not run under enforcement. When Windows blocks all five it fails, and the fallback decision
  is a person's.
- `--variant` loads another official WinDivert release that `xtask.toml` names under
  `[windivert.variants]`. It takes no doctor report, and a `summary.json` whose `variant` is
  set does not show that T-DRV-1 passed (§12).
- `xtask.enforcing.toml` names a second VM, `badwire-enforcing`, left running until its policy
  enforces (`docs/findings/driver-policy.md`, The enforcement VM). Until its mode reads
  `enforcement`, never restore it, load a driver in it or give it a checkpoint, even where the
  setup check's refusal prints the commands to take one. After that it is a test VM, for
  T-DRV-2 only.
- T-DRV-2 runs only in a run of its own, never with `--variant`. In any selection that holds
  another test it is an error, so `--suite full` alone does not pass; how that fits M9's exit
  gate is open (§12, Selection).
- Runs write to `target/vm-results/<timestamp>/`; `latest/` is the last run that finished. There
  is no `latest` during a run or after an interrupted one, and a `latest is STALE` warning means
  it shows another run (§12). Failures exit non-zero.
- `latest/summary.json` (§12) holds `schema_version`, `suite`, `filter`, `started_at`, `ended_at`,
  `duration_s`, `result`, `reason`, `windows_build`, `vm`, `variant`, `warnings`, `steps[]`,
  `artefacts` and `tests[]` (`id`, `result`, `duration_s`, `message`, `artefacts`: paths relative
  to the run folder; open them to diagnose a failure). Retries follow §12's flake policy.
- In a run of T-DRV-2, each step of a round names its release under `steps[].variant`, and
  `t_drv_2` holds the `verdict` and one entry in `rounds[]` for each release. `t_drv_2` is null
  in every other run (§12).

## Safety rules

- Never load any driver on the host, WinDivert included, or run a binary there that opens it.
- Never change network settings on the host: adapters, offload, addresses, routes, DNS, firewall
  or virtual switches.
- Driver tests run only inside the test VM through `cargo xtask vm-test`. The one exception is
  the hosted-runner workflow of §12 (Hosted CI).
- Never remove, disable, edit or add a Code Integrity or Windows Driver Policy on any machine,
  VM included. Reading it is allowed.
- Never weaken the fail-open behaviour or the blast-radius limits of §10 without a spec change in
  the same commit, and flag that change for human review.
- Never commit secrets (passwords, tokens, keys), WinDivert binaries or raw probe result files;
  a summary of a run goes in `docs/findings/`. The VM password stays in Windows Credential
  Manager, and `xtask.toml` holds no secrets.
- Never add code that hides the tool from security products (§10, Coexistence).

## Task shape and definition of done (§13, Working with agents)

A task covers one crate or one module. Its prompt names the spec sections, the trait or schema to
implement, the test IDs to make pass and the files it may touch. Change only those files; if it
lists none, stay inside the crate or module it names. You may also edit what the rules here
require: the spec, `docs/findings/`, and the manifests and `Cargo.lock` for a dependency you add.
Ask before touching anything else.

A task is done when:

1. Its tier 1 tests were written before the implementation, and any VM test ID is assigned.
2. Every item under the task's "Done when" is met and has a test.
3. The commit gate passes.
4. For each VM test ID: `cargo xtask vm-test --filter <id>` passes, as `summary.json` shows.
5. The spec is updated for any behaviour change, and open questions are written down.
6. The reviewer subagent (`.claude/agents/reviewer.md`) has checked it; every gap is fixed.
7. Everything that needs human review (below) is listed in the pull request or the final report.

Parallel tasks each use their own git worktree and branch. A milestone closes only when its
exit gate in §13 passes on the VM.

### Per-module checklist (§4, Definition of done for a module)

Every impairment module needs:

- [ ] Deterministic unit tests with the virtual clock
- [ ] A statistical property test over at least 100,000 packets with a fixed seed
- [ ] A golden-trace test (pcap in, pcap out)
- [ ] A VM test with `badwire-probe` (§12)
- [ ] Schema, CLI flag, Lua binding and a reference page

## Conventions

- **Names.** Crates are `badwire-<name>`. Rust items follow the standard Rust API naming
  guidelines. Modules, parameters, CLI flags, events and metrics use the exact spelling of the
  spec. VM test IDs come from the catalog in §12; add a new ID to the catalog before using it.
- **Headers.** Every source file starts with `// SPDX-License-Identifier: MIT OR Apache-2.0`
  (`#` in TOML and YAML). Every manifest takes its version, edition, license and publish fields
  from the workspace and sets `[lints] workspace = true`.
- **Docs.** Document every public item. The gate denies `missing_docs`.
- **Errors.** Library code returns `Result` with a typed error. Malformed input returns an error
  and never panics. No `unwrap` outside tests; the gate denies it. The `badwire` CLI uses
  the exit codes in §7.
- **Unsafe code.** Only in `badwire-divert`; every other crate keeps `#![forbid(unsafe_code)]` at
  its root. Each `unsafe` block has a `// SAFETY:` comment directly above it stating why the
  block is sound.

## Needs human review: do not merge these yourself, list them for the user

- Interface changes: the Engine API, the `Module` trait and `Verdict`, `PacketBackend`,
  `ProcessSource`, the host clock trait, the rule and target schema, `badwire-proto` types, the
  scenario schema and the Lua `badwire` table (§13, Interfaces to freeze first).
- Any `unsafe` code.
- The pipe ACL, token handling and the TCP listener's authentication.
- Anything in §10, including the fail-open tests.
