# badwire

badwire injects network faults into live traffic on Windows: delay, jitter,
loss, bandwidth limits, reordering, duplication, corruption, resets, DNS
failures and full disconnects. Faults can apply to the whole device or to a
single application, and every feature is scriptable.

**Status: pre-alpha.** This repository is a scaffold. The crates compile and
the commit gate runs, but nothing is implemented yet.

## Where things are

| Path | Contents |
| --- | --- |
| `docs/spec/badwire-spec.md` | The specification. It is the source of truth |
| `docs/tasks/m0-agent-tasks.md` | The M0 tasks, each with a prompt, a model and an effort level |
| `docs/findings/` | Results of investigations the specification depends on |
| `crates/` | The workspace crates listed in section 2 of the specification |
| `xtask/` | Workspace automation, run as `cargo xtask <command>` |

## Commit gate

Every change must pass these before it is merged. CI runs them on Linux and
Windows.

```
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo nextest run --workspace --locked
cargo test --workspace --doc --locked
cargo deny check
cargo xtask check-deps
```

The Rust toolchain is pinned in `rust-toolchain.toml`. `cargo nextest` and
`cargo deny` are separate tools: install them with
`cargo install --locked cargo-nextest cargo-deny`.

## Driver tests

Tests that load the packet-capture driver never run on a development machine.
They run inside a local Hyper-V VM through `cargo xtask vm-test`. The one
exception is a hosted workflow that loads the driver on a GitHub runner, on
every push to `main` (test T-HOST-1) and when the owner starts it by hand; it
is not part of the commit gate. See section 12 of the specification.

## WinDivert and the Windows Driver Policy

badwire captures and reinjects packets through
[WinDivert](https://reqrypt.org/windivert.html), a separate component under
its own license (LGPL v3 or GPL v2). badwire uses it under the LGPL v3
option, unmodified, and loads it at run time.

Since April 2026, Windows refuses kernel drivers that are only cross-signed
once its driver policy is enforcing, and WinDivert 2.2.2 has been reported as
blocked. The first task of M0 tests this before anything is built on the
driver. See section 14 of the specification.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
