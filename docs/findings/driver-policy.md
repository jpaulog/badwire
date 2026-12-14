# Driver go or no-go: WinDivert under the Windows Driver Policy (task M0-01)

Status on 14 December 2026: **build part done, nothing run yet.** The probe, the policy report
and the matrix runner exist in `spikes/driver-probe/`. No driver has been loaded anywhere, no
WinDivert archive has been downloaded or unpacked, and neither script has run on any machine.
This file therefore holds no go or no-go. It records the method, the sources, the research and
the empty results table that the run part fills in (T-DRV-1, T-DRV-2; spec sections 3, 12, 14).

## What was built

`spikes/driver-probe/` is a standalone Cargo project with its own `[workspace]`, so the main
workspace and its commit gate do not see it. MIT OR Apache-2.0, SPDX headers on every file.

- **`driver-probe.exe <folder>`** resolves `<folder>\WinDivert.dll` and `<folder>\WinDivert64.sys`,
  hashes both and reads their Authenticode signatures, then loads the DLL with
  `LoadLibraryExW(LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)`, calls
  `WinDivertOpen("false", WINDIVERT_LAYER_NETWORK, 0, WINDIVERT_FLAG_SNIFF)`, reads
  `WINDIVERT_PARAM_VERSION_MAJOR` and `MINOR` with `WinDivertGetParam`, and closes the handle. It
  prints one ASCII JSON document (`schema_version` 1) with `outcome` (`opened`, `open_failed`,
  `load_failed`, `not_attempted`), the Win32 error code, its name, the system text and the
  WinDivert documentation's meaning of that code, the driver version, and for each file its size,
  SHA-256 and signatures. It does not load the DLL when the `.sys` file is missing or a file
  cannot be read, because WinDivert would then register a service that points at nothing; nor
  when a `WinDivert` service is already registered or its registry key cannot be read
  (`windivert_service` in the report), because `WinDivertOpen` would then use that service's
  driver instead of the files in the folder.
  Exit code 0 when the open was attempted (whatever its result), 1 when it was not, 2 for a usage
  error. The C runtime is linked statically (`.cargo/config.toml`, and a `compile_error!` if it
  is not); the release build imports only `kernel32`, `ntdll`, `advapi32`, `crypt32`, `wintrust`
  and one `api-ms-win-core-synch` API set, read from its PE import table without running it.
- **`policy-report.ps1`** (read-only, Windows PowerShell 5.1) prints JSON with the Windows build,
  Secure Boot, `Win32_DeviceGuard` (memory integrity applies its own driver rules), the Windows
  Driver Policy mode from `CiTool.exe -lp -json`, and the CodeIntegrity/Operational events 3076
  and 3077 whose event data names WinDivert, each with the 3089 signature events that share its
  correlation ID. Each section has a `status`: `ok`, `no_rights`, `not_available` or `error`,
  and `incomplete_sections` lists the ones that are not `ok`. Without elevation it does not run
  CiTool or `Confirm-SecureBootUEFI` and says `no_rights`.
- **`run-matrix.ps1`** runs the probe and the report for each `WinDivert-2.2.<n>-<letter>.zip`
  in `variants/` and writes `results/<variant>.json`, never overwriting one. See "How the matrix
  runs" below.
- **`.gitignore`** in the spike ignores `variants/`, `work/` and `results/` at any depth,
  `target/`, every JSON file, any file whose name starts with "windivert" in any letter case,
  and every `.dll`, `.sys`, `.lib`, `.cat`, `.zip`, `.exe` and `.pdb` file; checked with
  `git check-ignore` (case-sensitive too).
- **Tests** (`cargo test`: 57, plus 1 ignored by default): argument parsing, path rules, JSON shape, hashing, hex and Base64,
  error-code names and texts (checked against `windows-sys` constants), certificate decoding,
  the mapping from raw signature data to the report, the service check, WinVerifyTrust on
  `ntoskrnl.exe` and on an unsigned file (one more test, ignored by default and run with
  `cargo test -- --include-ignored`, checks the secondary-signature and timestamp paths on the
  development host, whose `ntoskrnl.exe` is dual-signed and timestamped; it fails on a host where
  it is not, which matters if task M0-10 reuses the spike), and the registry read on the `Tcpip` service. No test loads
  `WinDivert.dll` or starts `driver-probe.exe`. Both scripts are parsed (not run) by the Windows
  PowerShell 5.1 parser; the tests allow-list the commands and .NET methods they call, pin the
  one program each starts, and check by text position that `run-matrix.ps1`'s top-level VM
  check, refusal and elevation check come before its first change. The spike also passes clippy
  for `x86_64-unknown-linux-gnu`, where it builds a stub.

## Method

1. Download each official WinDivert 2.2.x archive (table below) on the host, record its SHA-256
   here and in `variants/SHA256SUMS`, and never unpack it on the host.
2. In the test VM, from a fresh restore of the `clean` checkpoint, run `policy-report.ps1` and
   then `run-matrix.ps1 -Variant <one variant>`. One variant per restore: see "One variant per
   clean machine".
3. Read `results/<variant>.json`: the probe's outcome and error code, the driver version, the
   signer chains, the WinDivert service before and after, the System log events from WinDivert
   and the Service Control Manager, and the 3076 and 3077 events before and after the probe.
4. Repeat on a machine whose `driver_policy.mode` is `enforcement` (T-DRV-2), if one exists.

### How the signer chain is read, and its limits

The probe calls `WinVerifyTrust` itself (`WINTRUST_ACTION_GENERIC_VERIFY_V2`, no UI, file
choice) once per embedded signature: `WINTRUST_SIGNATURE_SETTINGS` with
`WSS_VERIFY_SPECIFIC | WSS_GET_SECONDARY_SIG_COUNT` for the primary signature, then
`WSS_VERIFY_SPECIFIC` for each nested one (Windows 8 and later). From the provider data
(`WTHelperProvDataFromStateData`, `WTHelperGetProvSignerFromChain`) it takes each signature's
status, digest algorithm, signing time, the chain that CryptoAPI built (subject, issuer, serial,
validity, EKUs, SHA-1 and SHA-256 of each certificate, its trust status bits and the DER in
Base64) and the timestamp counter-signer's chain. It also lists the certificates embedded in the
file (`CryptQueryObject`, `CertEnumCertificatesInStore`). A test checks this on `ntoskrnl.exe`,
which on the development host has two signatures, each with a chain to Microsoft Root
Certificate Authority 2010.

Why not `Get-AuthenticodeSignature`: it reports one signature (the first, or a catalog signature
if the file has none), only the signer and timestamper certificates without the chain or its
status bits, and it would mean the probe starts PowerShell. A driver file can carry several signatures (for
example SHA-1 and SHA-256), and which of them, if any, Windows accepts is the question; the
WinDivert files' signatures have not been looked at yet.

Limits, which the report repeats in `authenticode.method`:

- It is the **user-mode** view. Kernel-mode Code Integrity builds its own chain against its own
  roots and applies the Windows Driver Policy; a `trusted` signature here does not mean the
  driver loads, and a cross-signed chain can be trusted here and refused by the kernel. The
  3076, 3077 and 3089 events are the kernel's view and are what decides the result.
- **Catalog signatures are not looked up.** WinDivert ships embedded-signed files, so this only
  matters if a variant has no embedded signature; the report then says `TRUST_E_NOSIGNATURE`.
- **Cross-certificates** (the cross-signing CA certificate issued by a Microsoft root) are not
  part of the chain that user-mode CryptoAPI builds. They appear only in `embedded_certificates`,
  and only for the primary signature: the certificates embedded in a nested signature are not
  listed, although its built chain is.
- **No revocation check and no network retrieval** (`WTD_REVOKE_NONE`,
  `WTD_CACHE_ONLY_URL_RETRIEVAL`): the VM is offline, and the result must not depend on it.
- Chains use the machine's root store at the time of the run, so the same file can report
  differently on another machine.
- At most 16 signatures are read; `secondary_signature_count` is the count the file declares.

### How the matrix runs

`run-matrix.ps1` refuses (exit code 3) before it changes anything unless all of these hold:

- **It runs in the test VM.** Hyper-V's Data Exchange (KVP) integration service writes values
  from the host into every guest under `HKLM\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters`
  ([Microsoft Learn: Data Exchange](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/integration-services-data-exchange),
  which spells the key `Guest\Parameter`; both spellings are checked). The script requires
  `VirtualMachineName` there to equal `-VmName`, default `win11` from `xtask.toml`, compared
  without regard to case (Hyper-V shows `Win11`). The host has no such key (checked read-only on
  the development host: `...\Virtual Machine` exists, `...\Guest\Parameters` does not). A missing
  key or value is a refusal, never a guess. The value name `VirtualMachineName` is not listed on
  that Microsoft page; it is what Hyper-V is known to write, **unverified until the first run in
  the VM**, where a refusal would show it. The key and the name are copied into each result.
- **Or the user approved a run elsewhere.** `-ApproveRunOutsideTestVm <this computer's name>`
  overrides the VM check; the value must equal `$env:COMPUTERNAME`, letter case included. PowerShell accepts
  abbreviated parameter names, so the typed computer name is the deliberate part. There is no
  environment variable or default that does the same. This exists only for a run on the host that
  the user approves explicitly in the session.
- It runs elevated; `driver-probe.exe`, `policy-report.ps1` and `variants/SHA256SUMS` exist; and
  no selected variant has a result file yet. Any other error before the first variant also
  refuses. Paths are made absolute against the PowerShell location first, so that .NET calls
  and cmdlets see the same files.

Then, per variant: verify the archive against `SHA256SUMS`; check that no `WinDivert` driver
service exists (`Win32_SystemDriver` and the `Services\WinDivert` key) or record the variant as
`not_run` with the reason; run `policy-report.ps1`; unpack into `work/<variant>/`; pick the one
folder with a 64-bit (PE machine 0x8664) `WinDivert.dll` beside `WinDivert64.sys` (the `x86`
folder also holds a `WinDivert64.sys`); run the probe with a 120 s limit (every wait after it is
bounded too); wait `-SettleSeconds` (15 s) for the logs; record the service afterwards (state and image path, which shows which `.sys` file
was started), the System log events since the probe started that come from WinDivert or name it,
and `policy-report.ps1` again for the events since the probe started. Each of these after-steps
is recorded on its own, so one failure loses nothing else. The probe's and the reports' JSON are
embedded verbatim. A result's `status` is `ran` (the probe printed its report, exited 0 or 1 and
attempted the load), `probe_failed` (it timed out, could not be ended, crashed, printed no
report or stopped before loading; the driver may have started) or `not_run`; `probe_started` says whether it was started. If a result file
cannot be written, the record is printed on the console. Exit code 0 when every selected variant
has status `ran`, 1 otherwise.

### One variant per clean machine

From `dll/windivert.c` at tag v2.2.2 (read, not vendored):

- `WinDivertOpen` first opens `\\.\WinDivert` (line 531). If a WinDivert driver is already
  loaded, it is used, whatever its version or signature, and nothing is installed.
- Otherwise it installs: if a service named `WinDivert` exists, it starts that service with the
  image path it already has (lines 326-331); only if none exists does it create one pointing at
  the `WinDivert64.sys` beside the DLL (lines 333-343).
- `DeleteService` is called only after `StartService` succeeds (lines 357-375). A driver that
  fails to start (error 1275 when Code Integrity blocks it) leaves the service registered,
  pointing at that variant's `.sys` file. A driver that loads stays loaded until `sc stop
  WinDivert` or a reboot.
- The `.sys` path is built in a `MAX_PATH` buffer (around line 244), so the folder may hold at
  most 242 UTF-16 units; the probe checks this before loading.
- `WinDivertOpen` returns `FALSE` (NULL), not `INVALID_HANDLE_VALUE`, on two heap failures (lines
  510 and 519); the probe treats both values as failure.

So a second variant on the same machine would test the first variant's driver. The matrix and
the probe itself refuse that, and the run steps restore the `clean` checkpoint before each
variant. Neither can see a WinDivert driver that some other program loaded under another service
name; the clean checkpoint rules that out.

## Research

All pages were opened on 14 December 2026 unless stated.

### (a) Official WinDivert 2.2.x archives

The official site [reqrypt.org/windivert.html](https://reqrypt.org/windivert.html) links one
binary package, `download/WinDivert-2.2.2-A.zip` (relative link; the absolute URL
`https://reqrypt.org/download/WinDivert-2.2.2-A.zip` is inferred and was not opened), and says:
"The WinDivert A/B/C variants are identical except for the driver signature." It thanks the
sponsor "who helped sign the drivers", names Mistiny Technology, and says "Commercial users of
WinDivert ought to sign the driver with their own certificate, if possible." It publishes no
hash and says nothing about Secure Boot, the Windows Driver Policy or blocked drivers.

The official repository's [release page](https://github.com/basil00/WinDivert/releases) did not
list its assets when fetched (the asset lists load separately), so the assets were read from the
GitHub REST API (`gh api repos/basil00/WinDivert/releases`), which serves the same releases:

| Archive | Release | Published (UTC) | Size (bytes) | URL | Published SHA-256 |
| --- | --- | --- | --- | --- | --- |
| WinDivert-2.2.2-A.zip | [v2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2) | 2022-09-21 | 405137 | https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip | none |
| WinDivert-2.2.1-A.zip | [v2.2.1](https://github.com/basil00/WinDivert/releases/tag/v2.2.1) | 2022-08-03 | 405023 | https://github.com/basil00/WinDivert/releases/download/v2.2.1/WinDivert-2.2.1-A.zip | none |
| WinDivert-2.2.0-A.zip | [v2.2.0](https://github.com/basil00/WinDivert/releases/tag/v2.2.0) | 2019-10-22 | 394610 | https://github.com/basil00/WinDivert/releases/download/v2.2.0/WinDivert-2.2.0-A.zip | none |
| WinDivert-2.2.0-B.zip | v2.2.0 | 2019-10-22 | 391608 | https://github.com/basil00/WinDivert/releases/download/v2.2.0/WinDivert-2.2.0-B.zip | none |
| WinDivert-2.2.0-C.zip | v2.2.0 | 2019-10-25 (asset added) | 393068 | https://github.com/basil00/WinDivert/releases/download/v2.2.0/WinDivert-2.2.0-C.zip | none |

- No SHA-256 is published anywhere: not on reqrypt.org, not in the release notes, and the API's
  `digest` field is null for every asset. The run part records the hash of each download here.
- The v2.2.0 notes say "Variants A, B and C are equivalent modulo the driver signature." The
  v2.2.1 and v2.2.2 notes contain only the version title. B and C exist only for 2.2.0, which
  predates the fixes in 2.2.1 and 2.2.2, so "each official variant" (T-DRV-2) means these five
  archives.
- Nothing was downloaded. Whether the reqrypt.org copy of 2.2.2-A is byte-identical to the
  GitHub one is unknown until both are hashed.
- The spec cites [WinDivert issue 414](https://github.com/basil00/WinDivert/issues/414)
  (2 December 2026): WinDivert 2.2.2 variant A fails with error 1275 on Windows 11 build 26300
  with the Windows Driver Policy enabled. On 14 December 2026 it is open with no comments and no
  maintainer reply.

### (b) Can a VM be put into enforcement without waiting out the evaluation?

**What Microsoft documents:**

- [The Windows Driver Policy](https://support.microsoft.com/topic/ecd2a78c-750c-415d-93f2-e37302ce0443)
  (Microsoft Support; no update date shown; also reached through `go.microsoft.com/fwlink/?linkid=2352532`):
  a device starts in evaluation (audit) mode. Under "Evaluation criteria": "System uptime: Your
  device must have accumulated 250 hours of active use", and it "must have been rebooted at least
  3 times (2 times on Windows Server) since evaluation began". "Once the evaluation criteria are
  met, Windows automatically transitions to enforcement mode." If a driver that would be blocked
  is loaded during evaluation, "the uptime and boot session counters are reset to zero". "If you
  reset or reinstall Windows, the feature will start fresh in evaluation mode." "There is
  currently no way to bypass the policy for individual drivers." It gives the audit policy
  `{784C4414-79F4-4C32-A6A5-F0FB42A51D0D}`, the enforce policy
  `{8F9CB695-5D48-48D6-A329-7202B44607E3}`, a check script based on `citool -lp -json`
  (enforce policy `IsEnforced` and `IsAuthorized` means enforcement, otherwise the audit policy
  means evaluation, otherwise not available), and events 3076 (audited) and 3077 (blocked) in
  `Microsoft-Windows-CodeIntegrity/Operational`. It describes how to turn the policy off (a
  CiTool removal and restart on devices with the July 2026 update or later), which this project
  forbids. It says nothing about starting or forcing enforcement, test systems, virtual machines
  or Hyper-V.
- [Advancing Windows driver security: Removing trust for the cross-signed driver program](https://techcommunity.microsoft.com/blog/windows-itpro-blog/advancing-windows-driver-security-removing-trust-for-the-cross-signed-driver-pro/4504818)
  (Windows IT Pro Blog, 26 March 2026, updated 22 October 2026; linked from the support article
  as `go.microsoft.com/fwlink/?linkid=2356646`): evaluation starts with the April 2026 update on
  Windows 11 24H2, 25H2 and 26H1 and Windows Server 2025; an editor's note says the threshold
  changed from 100 to 250 hours, effective with the June 9 (6B) release; three restarts (two on
  Server). It says App Control for Business "always provides the ability to configure a more
  restrictive security policy". Nothing on forcing the inbox policy into enforcement or on VMs.
- [Inbox App Control policies](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/inbox-appcontrol-policies)
  (Microsoft Learn, updated 17 November 2026): `{8F9CB695-...}` is "Microsoft Windows Cross
  Certificates for Code Integrity Exceptions Policy" and `{784C4414-...}` its audit variant;
  Windows controls their activation and lifecycle. `{d2bda982-ccf6-4344-ac5b-0b44427b6816}`
  ("Microsoft Windows Driver Policy" in CiTool) is the vulnerable driver blocklist, a different
  policy, which the report also prints.
- [Managing CI policies and tokens with CiTool](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/citool-commands)
  (Microsoft Learn, updated 17 November 2026): CiTool ships with Windows 11 22H2 and later and
  Windows Server 2025; `-lp` lists policies; `-json` gives `PolicyID`, `FriendlyName`,
  `IsEnforced`, `IsAuthorized`, `IsSystemPolicy` and more. No command that changes the inbox
  policy's mode.
- [Understanding App Control event IDs](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-id-explanations)
  (Microsoft Learn, updated 17 November 2026): 3076, 3077, and 3089 (signature information,
  correlated by activity ID), which the report reads.
- [What's new in Windows 11, version 26H2 for IT pros](https://learn.microsoft.com/en-us/windows/whats-new/whats-new-windows-11-version-26h2)
  (Microsoft Learn, updated 29 September 2026): "Windows audits driver compatibility for at least
  100 hours and three restarts before enabling enforcement." This contradicts the 250 hours of
  the support article and the blog's editor's note; the 26H2 page looks out of date.
- [Custom kernel signers for App Control for Business](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/custom-kernel-signers)
  (Microsoft Learn, updated 17 November 2026; linked from the support article as
  `go.microsoft.com/fwlink/?linkid=2348122`): a PK-signed App Control policy, Secure Boot, a clean
  install or reset, AMD64 Windows 11 24H2 or later with the April 2026 update. This adds a
  policy; it is not a switch for the inbox policy.

**Answer:** Microsoft documents no way to put a device, VM or not, into Windows Driver Policy
enforcement without meeting the evaluation criteria. None of the pages above mentions one, and
the support article says Windows makes the transition automatically. That is an absence of
documentation, not a documented "impossible".

Not documentation: a [Microsoft Q&A thread](https://learn.microsoft.com/en-us/answers/questions/5933941/request-for-a-supported-method-to-trigger-windows)
(30 June 2026) asks for exactly this; its only answer is AI-generated ("no supported way to
force") and is not cited as evidence.

**What is inferred, not documented:**

- An App Control for Business policy that blocks cross-signed drivers would be "more
  restrictive", but it would be a different policy from the inbox one, and AGENTS.md forbids
  adding any Code Integrity policy on any machine, the VM included. It would also not answer
  T-DRV-2, which asks about the inbox policy. Not pursued; it needs a human decision and a rule
  change.
- Microsoft does not say whether "active use" means uptime, interactive use or something else.
  An idle VM may accrue it more slowly than wall-clock time, or not at all.
- Microsoft does not say where the counters are kept. Restoring a Hyper-V checkpoint most likely
  rewinds them with the rest of the disk, so a checkpoint taken during evaluation stays in
  evaluation, and one taken after the VM reached enforcement would come back enforcing.
  Unverified.
- Loading WinDivert during evaluation is, if WinDivert is not allowed, a violation that resets
  the counters. A VM meant to reach enforcement must not run the probe on the way there; the
  evaluation-mode runs must start from a checkpoint and be rolled back afterwards, which the run
  steps do. The same applies to the host: a probe run there would reset the host's own progress.
- A hosted CI runner is a fresh image and is therefore in evaluation (spec section 12).

### What an enforcing test needs

No machine is known to be enforcing today. T-DRV-2 in enforcement needs one of:

1. A Windows 11 24H2 or later machine (with the April 2026 update or later) on which
   `policy-report.ps1` reports `driver_policy.mode` `enforcement`, that the user approves for the
   probe. Ideally a Hyper-V checkpoint of the test VM taken once it has reached enforcement, for
   example named `enforcing`, so that each variant can run from it.
2. Or a VM brought there: from the `clean` checkpoint, used for at least 250 hours of active use
   with at least 3 restarts and no violating driver loaded (no probe run), checked with
   `policy-report.ps1`, then checkpointed. Its duration is at least about 10.5 days and may be
   longer, since "active use" is not defined.

## Results

**Not run yet.** One row per variant and policy mode, filled from `results/<variant>.json`.

| Variant | Policy mode (`driver_policy.mode`) | Windows build | Outcome | Error code | Driver version | 3076 / 3077 | `.sys` signer chain | Result |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| WinDivert-2.2.2-A | evaluation | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet |
| WinDivert-2.2.1-A | evaluation | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet |
| WinDivert-2.2.0-A | evaluation | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet |
| WinDivert-2.2.0-B | evaluation | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet |
| WinDivert-2.2.0-C | evaluation | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet |
| WinDivert-2.2.2-A | enforcement | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet |
| WinDivert-2.2.1-A | enforcement | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet |
| WinDivert-2.2.0-A | enforcement | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet |
| WinDivert-2.2.0-B | enforcement | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet |
| WinDivert-2.2.0-C | enforcement | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet |

Archive hashes (SHA-256, recorded at download): not downloaded yet.

## Conflicts and open questions

These are reported, not resolved:

1. **Unsafe code outside `badwire-divert`.** AGENTS.md allows `unsafe` only in `badwire-divert`.
   The task asks for a standalone project in `spikes/driver-probe/`, whose FFI to `WinDivert.dll`,
   WinTrust and CryptoAPI needs `unsafe`. It is confined to `src/sys.rs`; every other module
   denies `unsafe_code`, and every block has a `// SAFETY:` comment. It needs human review.
2. **Driver tests outside `cargo xtask vm-test`.** AGENTS.md says driver tests run only inside the
   test VM through `cargo xtask vm-test`, and that a task needing it while it is missing must stop
   and report. `vm-test` still exits with "not implemented yet" (task M0-08), and the task asks
   for `run-matrix.ps1`. The run part needs the user to decide whether `run-matrix.ps1` may run in
   the VM by hand, or must wait for `vm-test`.
3. **The spec's evaluation wording.** Spec section 14 says "250 hours of uptime and three restarts
   with no violation". Microsoft says "250 hours of active use" and two restarts on Windows
   Server; the 26H2 "What's new" page says 100 hours. The spec was not edited (outside this
   task's files).
4. **Each official variant.** B and C exist only for 2.2.0. Whether T-DRV-2's "each official
   WinDivert variant" includes the older 2.2.0 and 2.2.1 archives is assumed yes here.
5. **Unverified until the first run** (each fails safe or shows in the result):
   - the KVP value name `VirtualMachineName`, which is not on the Microsoft page that was
     opened (if it is wrong, the script refuses in the VM);
   - CiTool's JSON key names and output encoding on the VM's build (an unexpected shape gives
     `driver_policy.status` `error`, never a mode);
   - the service name `WinDivert` (`WINDIVERT_DEVICE_NAME` in `include/windivert_device.h`,
     read at tag v2.2.2 only) for the 2.2.0 and 2.2.1 archives;
   - the line references into `dll/windivert.c`, read at tag v2.2.2 only;
   - `load`, `open`, `get_param` and `close` in the probe, which have never run;
   - both scripts as a whole: they were parsed by the Windows PowerShell 5.1 parser, never run;
   - whether `driver-probe.exe`, which is not code-signed, starts in the VM: if Smart App
     Control is on there, it may not (the `policies` list of `policy-report.ps1` shows the
     Smart App Control policy if it is active; run-matrix then records `probe_failed`);
   - how soon Code Integrity events appear in the log after the probe: run-matrix waits
     `-SettleSeconds` (15) before reading them, and the run steps read them again later, so an
     empty event list right after the probe is not proof that nothing was audited.
6. **The spike's manifest.** AGENTS.md asks every manifest to take its version, edition, license
   and publish fields from the workspace and to set `[lints] workspace = true`. The spike has its
   own workspace root, as the task asks, so it cannot; it sets them itself, with the workspace's
   lints plus `unsafe_op_in_unsafe_fn = "deny"`, `undocumented_unsafe_blocks` and
   `multiple_unsafe_ops_per_block`.

## Run part: steps

In order. Steps marked **approval** need the user's explicit approval in the session.

1. **Approval (downloads WinDivert binaries).** On the host, download the five archives from the
   URLs in the table into `spikes/driver-probe/variants/` (git-ignored). Do not unpack them.
2. Hash them on the host: `Get-FileHash -Algorithm SHA256 variants\*.zip`. Write
   `variants\SHA256SUMS` as `<lower-case hash>  <file name>` per line, and record URL and hash in
   this file.
3. Build: `cargo build --release` in `spikes/driver-probe/`. Do not run the binary. Stage a folder
   with `target\release\driver-probe.exe`, `policy-report.ps1`, `run-matrix.ps1` and `variants\`.
4. **Approval (touches the VM; rule conflict 2 above).** Restore the `clean` checkpoint of the test
   VM and start it.
5. **Approval (copies into the VM).** Copy the staged folder into the VM, for example to
   `C:\badwire\driver-probe\`, through PowerShell Direct: a session from
   `New-PSSession -VMName <VM> -Credential <the badwire-vm credential>`, then
   `Copy-Item -ToSession`. (`Copy-VMFile` copies only from the host into the guest, since its
   `-FileSource` accepts only `Host`
   ([Microsoft Learn: Copy-VMFile](https://learn.microsoft.com/en-us/powershell/module/hyper-v/copy-vmfile)),
   and needs the Guest Service Interface; it cannot do step 8.)
6. In the VM, in an elevated PowerShell, in that folder (read-only, step H-3; records the policy
   mode before anything loads):
   `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\policy-report.ps1 | Out-File -Encoding utf8 .\policy-initial.json`.
   `-ExecutionPolicy Bypass` applies to that one process and changes no setting; a default
   Windows 11 client refuses to run an unsigned script otherwise.
7. **Approval (loads the WinDivert driver in the VM).**
   `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\run-matrix.ps1 -Variant WinDivert-2.2.2-A`.
8. Before restoring anything, wait a few minutes and read the events again:
   `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\policy-report.ps1 | Out-File -Encoding utf8 .\results\WinDivert-2.2.2-A.policy-late.json`
   (events since the last boot, which include the probe's). Then copy `results\` and
   `policy-initial.json` out of the VM with `Copy-Item -FromSession` into
   `spikes/driver-probe/results/` (git-ignored; never committed). Restoring the checkpoint
   destroys the VM's logs.
9. Restore `clean` again and repeat steps 5 to 8 for WinDivert-2.2.1-A, 2.2.0-A, 2.2.0-B and
   2.2.0-C, one variant per restore.
10. **Approval (needs an enforcing machine, see above).** Repeat steps 5 to 9 from an enforcing
    checkpoint, if the user provides one.
11. **Approval, only if the user chooses it (step H-3 and a host run).** On the host, read-only:
    `policy-report.ps1`. A probe run on the host needs `-ApproveRunOutsideTestVm <host name>`; it
    loads the driver there, leaves the WinDivert service until a reboot, and, if the host is in
    evaluation and WinDivert violates the policy, resets the host's evaluation counters.
12. Fill in the results table, the evidence and the go or no-go paragraph; the user reviews it
    (step H-4).
