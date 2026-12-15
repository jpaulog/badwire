# Hosted CI: does the driver load on a GitHub-hosted Windows runner? (task M0-10)

**Status on 15 December 2026: run once; the driver loaded.** Step 1 of task M0-10 (the
workflow) is built and step 2 (one run, recorded under "Result") is done. Step 3 (a job on
every push) is not done: it conflicts with what exists and is the owner's decision ("Conflicts
and open questions", 1 and 2). The owner approved the one run; the session that coordinates the
M0 tasks started it and read its artefact. The artefact's JSON files are not committed.

## What was built

`.github/workflows/hosted-driver-experiment.yml`, started by `workflow_dispatch` only, one job on
`windows-latest`, no secrets, `permissions: contents: read`:

1. Check out; install the toolchain from `rust-toolchain.toml` (as `ci.yml` does).
2. Build `spikes/driver-probe` in release mode, from that folder, so that its `.cargo/config.toml`
   links the C runtime statically.
3. Record the runner (`ImageOS`, `ImageVersion`, Windows build) in `runner.json`.
4. Download `WinDivert-2.2.2-A.zip` from the official URL and compare its SHA-256 with
   `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15` (the value in
   `xtask.toml` and in `driver-policy.md`, "Provenance of the downloaded archive"). A mismatch
   deletes the file and fails the job before anything is unpacked or run.
5. Unpack, run `policy-report.ps1` (`policy-before.json`), run `driver-probe.exe --pretty <x64
   folder>` (`probe.json`), run `policy-report.ps1` again (`policy-after.json`). The probe's and
   the scripts' exit codes are saved in `*.exit` files, not propagated.
   The two policy-report steps start `powershell.exe` from `cmd`, not from `pwsh`: a Windows
   PowerShell that inherits PowerShell 7's `PSModulePath` can fail to load its own modules (seen
   in this repository's CI, `vm-harness.md`), and `cmd` writes the script's output to the file
   byte for byte. The checkout keeps no token (`persist-credentials: false`), since the job
   runs third-party binaries.
6. Verdict: write `verdict.json` and the job summary.
7. Upload the output folder as the artefact `hosted-driver-experiment`, with `if: always()`.

Pinned actions:

| Action | Tag | Commit | How it was checked |
|---|---|---|---|
| `actions/checkout` | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` | The SHA `ci.yml` already uses, reused; `gh api repos/actions/checkout/git/ref/tags/v7.0.1` returns the same commit. |
| `actions/upload-artifact` | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | New in the repository. `gh api repos/actions/upload-artifact/releases/latest` gave `v7.0.2`; `gh api repos/actions/upload-artifact/git/ref/tags/v7.0.2` gave an object of type `commit` (a lightweight tag, so no dereferencing was needed) with that SHA. Looked up on 15 December 2026. |

## How the job tells "blocked by Windows" from "the experiment broke"

From `spikes/driver-probe/src/args.rs` (the `USAGE` text, "EXIT CODES") and `src/report.rs`
(`Outcome::exit_code`): exit 0 means the open was attempted and `outcome` is `opened` or
`open_failed`; exit 1 means it could not be attempted (`load_failed` or `not_attempted`); exit 2
is a usage error.

| Verdict | Condition | Job |
|---|---|---|
| `driver_loaded` | exit 0, `outcome` `opened` | green |
| `driver_blocked` | exit 0, `open_failed`, error code 577, 1275, 4551, 4552 or 4553 | green |
| `driver_not_loaded_other` | exit 0, `open_failed`, any other code except 5 | green, read `probe.json` |
| `experiment_broke` | exit 1 or 2, no exit code (step timed out or never ran), no JSON with `schema_version` 1, `open_failed` with code 5 (not elevated), or a `policy-report.ps1` output that is missing or not JSON | red |

Why: the probe's exit 0 is exactly "WinDivertOpen was called", so what Windows then said is a
result, however bad. Anything before that call (the folder, the files, the DLL) is a fault of the
experiment. The codes 577 (`ERROR_INVALID_IMAGE_HASH`), 1275 (`ERROR_DRIVER_BLOCKED`) and
4551 to 4553 (`ERROR_SYSTEM_INTEGRITY_*`) are the ones the policy produces; GitHub issue 414 of
WinDivert reports 1275 for variant A on build 26300. Code 5 is treated as a broken experiment
because a hosted runner's user is an administrator, so a denial means the probe lacked rights,
which says nothing about the policy. Both lists are my reading of the probe's code table
(`src/winerr.rs`), not something a run has confirmed. A step that fails earlier (for example the
hash check) leaves no `probe.exit`, so the verdict step reports `experiment_broke`.

## What the run will record

Runner image (`ImageOS`, `ImageVersion`); Windows build (`windows.build` of the policy report,
and the registry in `runner.json`); the Windows Driver Policy mode before and after the probe
(`driver_policy.mode`: `evaluation`, `enforcement`, `not_available` or `unknown`); whether the
driver loaded (`outcome`); and, if not, the error code and its name; plus the Code Integrity
events 3076 and 3077 that name WinDivert, and any section of the policy report that is
incomplete (`incomplete_sections`).

## How to run it (a human decides when)

A hosted runner is a GitHub-owned throwaway VM, so loading a driver there does not touch a
developer's machine (AGENTS.md, Safety rules: the hosted-runner workflow is the stated
exception). Start it from the Actions tab ("Hosted driver experiment", "Run workflow") or with
`gh workflow run hosted-driver-experiment.yml --ref <branch>`; `workflow_dispatch` needs the file
to be on the default branch first, or `gh` with `--ref` once it is pushed. The artefact
`hosted-driver-experiment` appears on the run page and downloads with `gh run download <id> -n
hosted-driver-experiment`. The job summary states the verdict. Per AGENTS.md, probe results are
not committed: this file records the outcome in words and numbers only.

## Result

| Date | Runner image | Windows build | Policy mode | Driver loaded | Error code | Run |
|---|---|---|---|---|---|---|
| 2026-12-15 | `win25-vs2026` 20261207.335.1 (`windows-latest`) | 26100.33828, Windows Server 2025 Datacenter 24H2 | evaluation, before and after | yes: verdict `driver_loaded`, probe exit 0, `outcome` `opened`, driver version 2.2 | none | run 49672650911, attempt 1, at commit `828f8cc` |

### What the run showed

- **The official 2.2.2-A driver loads on the hosted runner.** The archive's SHA-256 matched
  the pin before it was unpacked. The probe found the two x64 files with the sizes and
  SHA-256 values of `pin.rs` (47,616 and 94,144 bytes), found no WinDivert service registered,
  loaded the library, opened a handle (layer NETWORK, filter `false`, flag SNIFF), read
  driver version 2.2 and closed the handle without error.
- **The policy was auditing, not enforcing.** `CiTool` listed the audit policy
  `{784C4414-79F4-4C32-A6A5-F0FB42A51D0D}` (version 10.29480.0.0, "Enabled:Audit Mode") as
  enforced and authorized, and no enforce policy `{8F9CB695-5D48-48D6-A329-7202B44607E3}`.
  The mode read `evaluation` before and after the probe. This is the same state as on the
  test VM (`driver-policy.md`, "Results").
- **No Code Integrity event named WinDivert:** 0 events 3076 or 3077 since the runner's boot,
  in the report taken after the probe.
- **Both policy reports were complete** (`incomplete_sections` empty, both scripts exit 0):
  the job was elevated and the image has `CiTool.exe`.
- **Every step of the job succeeded**, in about one minute.

### What it does not show

- **Nothing about enforcement.** The image is fresh and the policy audits, so this run cannot
  stand in for T-DRV-2. The task and section 12 say as much.
- **The runner is not Windows 11.** It is Windows Server 2025 (build 26100, 24H2). The test VM
  is Windows 11 build 26300. A Windows 11 client build may differ.
- **Secure Boot was off on the runner** (`Confirm-SecureBootUEFI` answered false), and
  virtualization-based security was running without memory integrity. The test VM has Secure
  Boot on. A driver that loads without Secure Boot says less about a customer's machine.
- **One run, one image version, one variant.** The image changes weekly. Whether the hosted
  runner keeps loading the driver is unknown; a job on every push would show it over time.
- **The verdict's list of blocking error codes** is still unconfirmed: this run took the
  `driver_loaded` branch, so `driver_blocked`, `driver_not_loaded_other` and
  `experiment_broke` have never run.

## Conflicts and open questions

1. **Step 3 and T-SMOKE-1 (known).** Step 3 of the task, and spec section 12 ("the smoke suite
   also runs there on every push"), want the driver-free smoke tests on a hosted runner. T-SMOKE-1
   as built needs the Hyper-V test VM (it runs `badwire-probe` inside the VM and from the host
   across the internal switch), so it cannot run on a hosted runner. A hosted job would need a
   different test, defined in the §12 catalog first. Not decided here.
2. **"Every push" and a driver.** Step 3 says to run T-DRV-1 on every push if the driver loads;
   the spec says only the smoke suite. T-DRV-1 is in the `full` suite and runs in the VM
   (`vm-harness.md`). Which of them runs hosted is open.
3. **Spec: "one-job experiment that tries to load WinDivert" and "T-DRV-2 ... stay on the local
   VM".** Consistent with this workflow. A factual correction I propose, not made: the spec text
   says nothing of `workflow_dispatch`, the pinned archive, or that the job is green when the
   driver is blocked; one sentence in section 12, Hosted CI, would say so.
4. **Evaluation wording.** The task and the spec say a hosted runner is "probably still in the
   evaluation period". The workflow records the mode but cannot show elapsed hours; a loaded
   driver on a fresh image proves nothing about enforcement, whatever the mode reads.
5. **Which variant.** Only 2.2.2-A is tried, as badwire ships it. The other four archives
   (`driver-policy.md`) are not tried on the hosted runner.
6. **Not verifiable without running it** (written before the run; the run confirmed each of
   these on image 20261207.335.1: the tools exist, the job is elevated and has `CiTool.exe`,
   the archive unpacks to `WinDivert-2.2.2-A\x64`, the static build works and no service was
   registered). That `windows-latest` has `rustup`, PowerShell 7 and
   Windows PowerShell 5.1 (the parse of every `pwsh` step was checked; nothing was executed);
   that `CiTool.exe` exists and the job is elevated, so the policy report is complete; that
   `Expand-Archive` yields `WinDivert-2.2.2-A\x64`, which `run-matrix.ps1` assumes only through
   a search; that the probe's static-CRT build works on the image; and the `windivert_service`
   check: a service already registered would make the probe stop before the open.
7. **`docs/findings/README.md` already lists this file**, so the index needed no change.
