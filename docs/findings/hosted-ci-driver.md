# Hosted CI: does the driver load on a GitHub-hosted Windows runner? (task M0-10)

**Status on 15 December 2026: run once; the driver loaded.** Step 1 of task M0-10 (the
workflow) is built and step 2 (one run, recorded under "Result") is done. Step 3 (a job on
every push) is not done: it conflicts with what exists and is the owner's decision ("Conflicts
and open questions", 1 and 2). The owner approved the one run; the session that coordinates the
M0 tasks started it and read its artefact. The artefact's JSON files are not committed.

**Status on 16 December 2026: step 3 is built in a changed form, and has not run.** The owner
decided the two conflicts of step 3: no smoke test and no T-DRV-1 on a hosted runner, but the
same workflow on every push to `main`, as a new test T-HOST-1 ("Step 3: the job on every push").
The push rule was tested against JSON fixtures only. No push has started the workflow yet: it
starts for the first time when this change is merged.

**Later on 16 December 2026: T-HOST-1 has run once, on a push, and passed.** The merge of
pull request 18 into `main` (`c9e77cd`) started run 49781972755. The job ran and was not
skipped, every step succeeded, and the verdict was `driver_loaded` with `t_host_1` `passed`, on
a newer runner image than the run by hand ("Result"). Task M0-10 is done; the policy still
audits, so this says nothing about T-DRV-2.

## What was built

`.github/workflows/hosted-driver-experiment.yml`, one job on `windows-latest`, no secrets,
`permissions: contents: read`. For the run of 15 December it was started by `workflow_dispatch`
only and was named "Hosted driver experiment"; since step 3 it is named "Hosted driver load" and
also starts on a push to `main`. The file kept its name, so that AGENTS.md's "the hosted-runner
workflow" still names one file and the run history stays in one place.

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
6. Verdict: write `verdict.json` and the job summary. (Since step 3 the script of this step is
   the file `.github/scripts/hosted-verdict.ps1`; for the run of 15 December it was inline.
   Since step 3 the job also runs that script's test, as its second step, after the checkout.)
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

| Verdict | Condition | Job, started by hand | Job, on a push (T-HOST-1) |
|---|---|---|---|
| `driver_loaded` | exit 0, `outcome` `opened` | green | green |
| `driver_blocked` | exit 0, `open_failed`, error code 577, 1275, 4551, 4552 or 4553 | green | red |
| `driver_not_loaded_other` | exit 0, `open_failed`, any other code except 5, or none recorded | green, read `probe.json` | red |
| `experiment_broke` | any exit code but 0, exit 0 with another `outcome`, no exit code (step timed out or never ran), no JSON with `schema_version` 1, `open_failed` with code 5 (not elevated), or a `policy-report.ps1` output that is missing or not JSON | red | red |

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
exception). Starting it by hand is the owner's decision each time: the owner approved one such
run, that of 15 December. Start it from the Actions tab ("Hosted driver load", "Run workflow")
or with `gh workflow run hosted-driver-experiment.yml --ref main`. Since step 3 the job is
skipped on any other ref, so a run started for a branch loads nothing. The artefact
`hosted-driver-experiment` appears on the run page and downloads with `gh run download <id> -n
hosted-driver-experiment`. The job summary states the verdict. Per AGENTS.md, probe results are
not committed: this file records the outcome in words and numbers only.

## Result

| Date | Runner image | Windows build | Policy mode | Driver loaded | Error code | Run |
|---|---|---|---|---|---|---|
| 2026-12-15 | `win25-vs2026` 20261207.335.1 (`windows-latest`) | 26100.33828, Windows Server 2025 Datacenter 24H2 | evaluation, before and after | yes: verdict `driver_loaded`, probe exit 0, `outcome` `opened`, driver version 2.2 | none | run 49672650911, attempt 1, at commit `828f8cc` |
| 2026-12-16 | `win25-vs2026` 20261213.340.1 (`windows-latest`) | 26100.34034, Windows Server 2025 Datacenter 24H2 | evaluation, before and after | yes: verdict `driver_loaded`, probe exit 0, `outcome` `opened`, driver version 2.2; T-HOST-1 `passed` | none | run 49781972755, attempt 1, started by the push of `c9e77cd` |

The second row is the first run under the push rule. As on the first run, both policy reports
were complete, Secure Boot was off, and no event 3076 or 3077 named WinDivert.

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
  `experiment_broke` have never run on a runner. Since 16 December they have run against
  fixtures ("Step 3: the job on every push"), which shows what the script does with such a
  document, not that Windows produces it.

## Step 3: the job on every push (T-HOST-1)

**The decision (the owner's, 16 December 2026).** Step 3 of the task asks for "the driver-free
smoke tests and T-DRV-1 on every push". Neither can run on a hosted runner as built: T-SMOKE-1
needs the Hyper-V test VM and its internal switch, and T-DRV-1's function is reached only with
the proof that `badwire-vmtests` runs inside the test VM, which a hosted runner cannot give and
must not be able to give. The owner chose what the session proposed instead: the existing
workflow, with the existing probe, on every push to `main`, under a new test ID. The task's
prompt in `docs/tasks/m0-agent-tasks.md` is left as written.

**What changed.**

- The workflow starts on `push` to `main` as well as by hand. It has no `pull_request` trigger
  and is not a job of `ci.yml`, so a pull request starts no driver load and the job is not
  part of the commit gate.
- The verdict step has two rules. On a push the job is T-HOST-1 and is red unless the verdict
  is `driver_loaded`. Started by hand it is the experiment as before: red only for
  `experiment_broke`. `verdict.json` gained `event` and `t_host_1` (`passed`, `failed`, or null
  when started by hand); its `schema_version` stays 1.
- The job has a condition: `github.ref == 'refs/heads/main'` and not a fork. A run started by
  hand for another branch, or any run in a fork, is skipped. The first version of this change
  had no such condition, and the spec review found that a run by hand with `--ref <branch>`
  would have built that branch's probe and loaded the driver for code that is not on `main`.
  The condition holds for the workflow as written: a branch that edits the workflow file can
  remove it, as with any workflow, and whoever can push such a branch can start it. A run by
  hand uses the workflow file of the ref it is started for, so a ref that still holds the file
  without the condition is not covered either. On 16 December 2026 the only such ref was
  `main` itself: the repository had no other branch on GitHub and no tag, and it is not a
  fork. Once this change is merged no ref holds the old file.
- The verdict's script moved out of the YAML into `.github/scripts/hosted-verdict.ps1`, with
  `hosted-verdict.tests.ps1` next to it, and the job runs that test as its second step, before
  anything is downloaded or loaded. The script sets `$ErrorActionPreference = 'Stop'` itself,
  as GitHub does for an inline `pwsh` step, guards an empty `.exit` file (which made the
  inline version throw before it wrote `verdict.json`), and adds a note, without changing the
  verdict, when the handle opened but the version was not read or the close failed.
- The download asks for three retries, five seconds apart (`-MaximumRetryCount`,
  `-RetryIntervalSec`). They cover a failed HTTP response; whether they also cover a fault of
  the connection itself was not checked.
- The artefact of a push run is kept 30 days, that of a run by hand 90 days.
- Spec section 12, Hosted CI, is rewritten: it had "if it loads, the smoke suite also runs
  there on every push". It now describes the workflow, its verdicts and both rules, and holds a
  hosted test catalog with T-HOST-1, apart from the VM test catalog, so that `cargo xtask
  vm-test` does not select it and `catalog.rs` needs no entry. `README.md` no longer says that
  driver tests never run in hosted CI.

**What T-HOST-1 is for, and what it is not.** It shows, push by push, whether the hosted image
still loads the official driver; the image changes about weekly. A red T-HOST-1 with
`driver_blocked` or `driver_not_loaded_other` is a finding about the image, to be recorded
here, not a fault in the commit. A green one is neither T-DRV-1 nor T-DRV-2 ("What it does not
show").

**How it was tested: made-up documents only.** `hosted-verdict.tests.ps1` writes the files of
a run into a temporary folder (JSON documents made up from the shape of the probe's output, not
results of a run), starts `hosted-verdict.ps1` with `RUNNER_TEMP`, `GITHUB_EVENT_NAME` and
`GITHUB_STEP_SUMMARY` set, and checks the exit code, the verdict, `event`, `t_host_1`, for some
cases the number of notes, and that the summary names the verdict. Neither script starts a probe
or a policy script or loads anything. 28 sets of documents, each as `workflow_dispatch` and as
`push`, 56 cases, all pass with PowerShell 7.6 on a development machine:

| Documents | Verdict | Exit by hand | Exit on a push |
|---|---|---|---|
| Opened; opened with the version unread and the close failed; opened with a policy script that exited with 1 | `driver_loaded` | 0 | 0 |
| Refused with 1275; 577; 4551; 4552; 4553 | `driver_blocked` | 0 | 1 |
| Refused with 2; refused with no code recorded | `driver_not_loaded_other` | 0 | 1 |
| Refused with 5 | `experiment_broke` | 1 | 1 |
| `load_failed` or `not_attempted` with exit 1; `not_attempted` with exit 0; exit 2 with and without a document; `opened` with exit 1; a crash's exit code with an empty document | `experiment_broke` | 1 | 1 |
| No `probe.exit`; an empty one; one that is not a number; a document that is not JSON; one of another schema | `experiment_broke` | 1 | 1 |
| Opened, with either policy report missing, or the first not JSON; refused with 1275 and a policy report missing | `experiment_broke` | 1 | 1 |
| No output folder at all | `experiment_broke` | 1 | 1 |

The test runs in two places: as the second step of the hosted job, before anything is
downloaded or loaded, and as a step of `ci.yml`, on Linux and Windows, for every pull request
and every push to `main`. The second was added after the spec review pointed out that a pull
request could otherwise break the verdict and only a red T-HOST-1 after the merge would show
it. It adds no driver load to the commit gate's workflow: the test only reads and writes files.
The six commands of AGENTS.md's commit gate do not run it.

Not covered by the test: the `problems` of the probe copied into the notes; the fields
`error_code`, `error_name`, `policy_mode_before`, `windows_build` and `probe_exit` of
`verdict.json`; a run with `GITHUB_STEP_SUMMARY` unset; and a policy report that is valid JSON
but holds no mode (it counts as a report, so such a run can pass with `policy_mode_before`
null).

Checks made by hand and not kept in the repository. The script's exit code reaches the caller
when it is started the way GitHub starts a `pwsh` step (`pwsh -command ". '<file>'"`, where the
file calls the script and then exits with `$LASTEXITCODE`). The test fails when a rule is taken
out of a copy of the script: without the push rule 7 of the 56 cases fail, without the
policy-report override 8, without the exit for a broken run 18, with 1275 taken off the list of
blocking codes 2, and with code 5 treated as any other code 2. An earlier, inline version of the
script gave the same
verdicts against copies of the files of run 49672650911.

**Not verified until a push runs it.** The `push` trigger itself; the job's condition (a wrong
one would skip the job without failing it, so the first run has to be looked at: a skipped job
is not a pass); the two script steps as the runner starts them, from the checkout (the pull
request's CI run shows the test step on both runners, not the verdict step); the
expression that sets the artefact's retention; and the two retry parameters on the runner's
PowerShell (they exist in PowerShell 7.6 on the development machine; the step was not run
there). A pull request cannot start the workflow, and the session did not start it by hand to
test the change, because the owner's approval covered the job on every push and one run by
hand, already used. So the first run under the push rule is the merge of this change. The
documents for a refused open are made up from the probe's JSON shape: no real refusal has been
seen on any machine.

*Outcome, run 49781972755 (16 December 2026):* the push of `c9e77cd` started the workflow, the
job's condition let it run on `main` (it was not skipped), the verdict-script test and the
verdict step ran from the checkout, the download step with its retry parameters and the upload
step with the retention expression succeeded. The documents for a refused open are still made
up: this run took the `driver_loaded` branch again.

**What departs from the task's text.** The task's rule "a failed driver load is a valid
result, not a failed task" still holds for a run by hand. On a push a refused load now turns
the job red: that is what T-HOST-1 is for, and it is the owner's decision.

## Conflicts and open questions

Points 1 to 3 were open when the workflow was built and are decided since 16 December 2026
("Step 3: the job on every push"). They are kept as written, each with its outcome.

1. **Step 3 and T-SMOKE-1 (known).** Step 3 of the task, and spec section 12 ("the smoke suite
   also runs there on every push"), want the driver-free smoke tests on a hosted runner. T-SMOKE-1
   as built needs the Hyper-V test VM (it runs `badwire-probe` inside the VM and from the host
   across the internal switch), so it cannot run on a hosted runner. A hosted job would need a
   different test, defined in the §12 catalog first. *Decided: no smoke test runs hosted; the
   spec sentence is replaced.*
2. **"Every push" and a driver.** Step 3 says to run T-DRV-1 on every push if the driver loads;
   the spec says only the smoke suite. T-DRV-1 is in the `full` suite and runs in the VM
   (`vm-harness.md`). *Decided: T-DRV-1 stays in the VM; the probe runs hosted as T-HOST-1.*
3. **Spec: "one-job experiment that tries to load WinDivert" and "T-DRV-2 ... stay on the local
   VM".** The spec text said nothing of `workflow_dispatch`, the pinned archive, or that the job
   is green when the driver is blocked. *Done: section 12, Hosted CI, now says all three.*
   Two sentences of the probe still say it runs only inside the test VM
   (`spikes/driver-probe/src/main.rs`, the crate comment, and the `USAGE` text in
   `src/args.rs`), and so does a refusal message of `run-matrix.ps1`. They were already out of
   date for the run of 15 December. This change touches neither the probe nor that script, so
   they are left; they should name the hosted workflow when the probe is next edited.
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
