# Driver go or no-go: WinDivert under the Windows Driver Policy (task M0-01)

Status on 14 December 2026: **build part done, nothing run yet.** The probe, the policy report
and the matrix runner exist in `spikes/driver-probe/`. No driver has been loaded anywhere, and
neither script has run on any machine. This file therefore holds no go or no-go. It records
the method, the sources, the research and the empty results table that the run part fills in
(T-DRV-1, T-DRV-2; spec sections 3, 12, 14).

Update of 15 December 2026 (task M0-09): one archive, `WinDivert-2.2.2-A.zip`, has been
downloaded, and it alone ("Provenance of the downloaded archive" below). The other four have
not. No archive has been unpacked to disk anywhere, still no driver has been loaded, and still
neither script has run. Everything else in this file is as it was on 14 December.

Second update of 15 December 2026 (task M0-09): the paragraph above was true when written.
Since then `cargo xtask vm-test --filter T-DRV-1` has run in the test VM three times, with
that one archive, which the harness unpacks in the guest only; `policy-report.ps1` ran as
two steps of each run. `run-matrix.ps1` has not run, the other four archives have not been
downloaded, and nothing has run on the host. What the runs showed is not written in this
file, and the table below is unchanged: what of a driver run may be committed is conflict 8
below, the owner's call, which has not been made. See the tenth part of
`docs/findings/vm-harness.md`.

Third update of 15 December 2026: the owner has ruled on conflict 8 (a summary may be
recorded, the result files may not), and the 2.2.2-A row for evaluation mode is filled:
"Results" below.

Fourth update of 15 December 2026: on the owner's approval the four other archives were
downloaded ("Who did what, for the four archives" below), and each was loaded once in the
test VM through a variant run of T-DRV-1; their evaluation rows are filled. `run-matrix.ps1`
has still not run, nothing has run on the host, and no enforcement row is filled. This file
still holds no go or no-go, so task M0-01 is not done.

Update of 17 December 2026 (branch `m0-t-drv-2-harness`): T-DRV-2 is now a test of the
harness, `cargo xtask vm-test --filter T-DRV-2` ("T-DRV-2 in the harness" below). It has run
against the harness's fake runner in the tier 1 tests, and twice on the test VM, which is in
evaluation mode: both runs stopped at the gate in every round and loaded nothing ("T-DRV-2 in
the harness" below). No machine in enforcement exists yet, so the enforcement branch has never
run. No enforcement row is filled, and this file still holds no go or no-go.

Update of 19 December 2026 (step H-3): a second VM, `badwire-enforcing`, now runs on the same
Hyper-V host, a copy of the test VM at `clean` that is left alone until its policy enforces
("The enforcement VM" below). Its policy reads `evaluation`. Nothing has been loaded in it, no
machine enforces yet, no enforcement row is filled, and this file still holds no go or no-go.

## What was built

`spikes/driver-probe/` is a standalone Cargo project with its own `[workspace]`, as the task
asks. MIT OR Apache-2.0, with an SPDX header on every source, script, manifest and ignore file
(`Cargo.lock` and the test certificate in `tests/data/` have none).

**The commit gate, CI and `cargo deny check` do not see this project**, because it is not a
member of the main workspace: a green CI run says nothing about it. Its own checks are run by
hand, from `spikes/driver-probe/`: `cargo fmt --check`,
`cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked`, and from the
repository root `cargo deny --manifest-path spikes/driver-probe/Cargo.toml --config deny.toml check`
(the repository's `deny.toml`, unchanged). All four passed on 14 December 2026. The manifest sets
most lints to `warn`, so only running clippy with `-D warnings` enforces them.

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
  CiTool or `Confirm-SecureBootUEFI` and says `no_rights`. A policy mode that cannot be read
  (`unknown`) sets `driver_policy.status` to `error`.
- **`run-matrix.ps1`** runs the probe and the report for one `WinDivert-2.2.<n>-<letter>.zip`
  in `variants/` per call and writes `results/<variant>.json`, never overwriting one. The task
  asks for every variant in one run; "One variant per clean machine" below says why that cannot
  give a valid result. See "How the matrix runs".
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

The statements in this section about how Windows itself behaves (what
`Get-AuthenticodeSignature` reports, how kernel Code Integrity builds its chain, where
cross-certificates appear) are **unsourced**: they come from general knowledge of these APIs, and
no Microsoft page was opened for them. The first run's events confirm or contradict them.

Why not `Get-AuthenticodeSignature`: it reports one signature (the first, or a catalog signature
if the file has none), only the signer and timestamper certificates without the chain or its
status bits, and it would mean the probe starts PowerShell. A driver file can carry several signatures (for
example SHA-1 and SHA-256), and which of them, if any, Windows accepts is the question. No
signer chain of a WinDivert file has been read yet; what is known so far is whether the two
x64 files of 2.2.2-A carry a signature at all:

**PE headers of the 2.2.2-A x64 files (read on 15 December 2026).** The session that
orchestrates task M0-09 read the PE headers of two entries of `WinDivert-2.2.2-A.zip` from the
zip stream on the host, in memory; nothing was written to disk, loaded or run. This is a
reading of file headers, not a probe result: `driver-probe` and both scripts still have not
run anywhere.

- `x64/WinDivert.dll`: the certificate table is empty (security directory offset 0, size 0).
  The official library carries **no embedded signature**.
- `x64/WinDivert64.sys`: a certificate table at file offset 72704, 21440 bytes long. The
  driver file carries an embedded signature. Who signed it, with how many signatures, and how
  its chain builds are not known.

What follows from it: `WinVerifyTrust` can only say "no signature" of the library, so a rule
that asks both files for a valid Authenticode signature refuses the official release. Spec
section 3 said to ship the "signed `WinDivert.dll` and `WinDivert64.sys`" and to "verify the
Authenticode signature at start"; task M0-09 corrected it to what is true (the library is
checked by its SHA-256 pin, the driver file by its pin and its signature, and with the pin
off both need a signature). That correction also changes what section 10's install-directory
control means by "signature checks", so it needs the owner's review
(`docs/findings/vm-harness.md`, third part).

Limits, which the report repeats in `authenticode.method`:

- It is the **user-mode** view. Kernel-mode Code Integrity builds its own chain against its own
  roots and applies the Windows Driver Policy; a `trusted` signature here does not mean the
  driver loads, and a cross-signed chain can be trusted here and refused by the kernel. The
  3076, 3077 and 3089 events are the kernel's view and are what decides the result.
- **Catalog signatures are not looked up.** WinDivert's files are expected to carry embedded
  signatures; that is not checked yet, since no archive has been opened. If a variant has none,
  the report says `TRUST_E_NOSIGNATURE` and a catalog signature, if there is one, is not found.
- **Cross-certificates** (the cross-signing CA certificate issued by a Microsoft root) are not
  part of the chain that user-mode CryptoAPI builds. They appear only in `embedded_certificates`,
  and only for the primary signature: the certificates embedded in a nested signature are not
  listed, although its built chain is.
- **No revocation check and no network retrieval** (`WTD_REVOKE_NONE`,
  `WTD_CACHE_ONLY_URL_RETRIEVAL`): the result must not depend on what the machine can reach at
  that moment. (The test VM is not offline: it has the Default Switch for internet access, spec
  section 12.)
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
  without regard to case (`cargo xtask vm-setup --check`, which only reads, reports the VM as
  `Win11`). The host has no such key (checked read-only on the one development host:
  `...\Virtual Machine` exists, `...\Guest\Parameters` does not). A missing
  key or value is a refusal, never a guess. The value name `VirtualMachineName` is not listed on
  that Microsoft page; it is what Hyper-V is known to write, **unverified until the first run in
  the VM**, where a refusal would show it. The key and the name are copied into each result.
- **Or the user approved a run elsewhere.** `-ApproveRunOutsideTestVm <this computer's name>`
  overrides the VM check; the value must equal `$env:COMPUTERNAME`, letter case included. PowerShell accepts
  abbreviated parameter names, so the typed computer name is the deliberate part. There is no
  environment variable or default that does the same. This exists only for a run on the host that
  the user approves explicitly in the session, which the task allows and AGENTS.md forbids:
  conflict 7 below. It is blocked until the owner rules.
- **`-VmName` is the second input to the check.** The script accepts the Hyper-V guest that
  carries the given name, so passing a name other than the test VM's is the same deliberate act
  as the override and needs the same approval. It is a parameter because the VM's name comes
  from `xtask.toml`.
- **No refusal hands over a way past the check.** The refusals print neither the override, nor
  this computer's name, nor the guest's name; a script test checks that.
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

Only the first selected variant runs in one call. Any other selected variant is named in a
warning and gets no result file, and the exit code is then 1. A `not_run` file for it would block
its real run after the next restore, and would collide with that run's result when the results
of five restores are copied into one folder on the host.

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
  WinDivert` or a reboot (unsourced: this is how a demand-start driver service is expected to
  behave, not something read from the WinDivert source or a Microsoft page).
- The `.sys` path is built in a `MAX_PATH` buffer (around line 244), so the folder may hold at
  most 242 UTF-16 units; the probe checks this before loading.
- `WinDivertOpen` returns `FALSE` (NULL), not `INVALID_HANDLE_VALUE`, on two heap failures (lines
  510 and 519); the probe treats both values as failure.

So a second variant on the same machine would test the first variant's driver. The matrix and
the probe itself refuse that, and the run steps restore the `clean` checkpoint before each
variant. Neither can see a WinDivert driver that some other program loaded under another service
name. The run steps assume the `clean` checkpoint holds no such driver; nothing checks that.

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

- No published SHA-256 was found in the three places looked at: reqrypt.org, the release notes,
  and the API's `digest` field, which is null for every asset. The run part records the hash of
  each download here. Such a hash shows only that a file is the one that was downloaded. That
  the file is genuine rests on where it came from (the project's GitHub releases over HTTPS) and
  on the signatures the probe reports; nothing compares it with a value from the author.
- The v2.2.0 notes say "Variants A, B and C are equivalent modulo the driver signature." The
  v2.2.1 and v2.2.2 notes contain only the version title, so what those two releases changed
  was not read. B and C exist only for 2.2.0, the oldest of the three, so "each official variant"
  (T-DRV-2) is taken to mean these five archives (conflict 4).
- When this was written, only `WinDivert-2.2.2-A.zip` from GitHub had been downloaded
  ("Provenance of the downloaded archive"). The other four followed on 15 December 2026 and
  are recorded there too. The reqrypt.org copy has not been downloaded: whether that copy of
  2.2.2-A is byte-identical to the GitHub one is unknown until both are hashed.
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
- A hosted CI runner is a fresh image and is probably in evaluation. Spec section 12 says
  "probably" too; nobody has read the mode on one. *Since 15 December 2026 one has been read:
  `evaluation`, on a `windows-latest` runner (`hosted-ci-driver.md`, "Result").*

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

Route 2 does not fit the test VM as the suite uses it. `cargo xtask vm-test` restores `clean` at
the start of every run (spec section 12), and a restore most likely rewinds the evaluation
counters with the rest of the disk (inferred, see above). So the VM cannot reach enforcement
while the suite runs on it. Route 2 needs a second VM that is left alone, or at least 10.5 days
in which nothing restores this one. The spec's plan for T-DRV-2 does not account for this
(conflict 9).

### The enforcement VM (19 December 2026)

Route 2 above, started on the owner's approval of 19 December 2026. It is an attempt, not a
result: nothing here shows that the VM will reach enforcement.

**What it is.** A second Hyper-V VM named `badwire-enforcing`, on the same host as the test VM.
The `clean` checkpoint of the test VM was exported (`Export-VMSnapshot`, 25.7 GB) and imported
as a copy with a new ID (`Import-VM -Copy -GenerateNewId`), so it has its own disk with no parent
shared with the test VM, and the firmware state and virtual TPM of `clean`. The export folder
was deleted afterwards. The test VM was not stopped, restored or changed; its setup check read
15 ok and 2 warnings afterwards, as before.

**How it differs from `clean`.**

- It started cold: the checkpoint's saved state was discarded before the first start, so that
  the guest did not resume with the test VM's address.
- The install media of the two DVD drives were ejected: the copy's first start was refused
  because a VM with a new ID has no rights on those files, and it does not need them.
- 4 virtual processors and 8 GB of static memory, the reference values of spec section 12
  (the test VM has 16 and dynamic memory).
- Its adapter on the test switch has the static address 192.168.77.3/24, set in the guest
  while that adapter was disconnected; the test VM keeps 192.168.77.2. Hyper-V gave both of
  its adapters new MAC addresses.
- The guest's computer name, the test account and its password are those of the test VM, so
  the one credential in Credential Manager serves both. Two machines with one name share the
  Default Switch; nothing in the harness depends on the name.
- It has no checkpoint, automatic checkpoints are off, and its checkpoint type is Standard.

**State when it started.** First start on 19 December 2026 at 09:35 UTC, Windows build
26300.10251. Read in the guest with `CiTool -lp -json` at 09:38 UTC: the audit policy
`{784C4414-...}` enforced and authorized, the enforce policy `{8F9CB695-...}` not listed, so
`evaluation`; no service named WinDivert; no event 3076 or 3077 naming WinDivert. The guest
was restarted once at 09:38 UTC, and the address, OpenSSH Server and the mode were the same
after it.

**The interlock.** `xtask.enforcing.toml` names this VM, the address above and a checkpoint
named `enforcing`, which does not exist. A run with that file is therefore refused by the setup
check before the VM is touched. This was tried once, with the smoke suite and so with no driver
test selected: 16 ok, no warning, 1 missing (the checkpoint), and the run ended at `check`,
before any restore. The check itself opens PowerShell Direct sessions and reads; it changes
nothing. The checkpoint must not be taken before the mode reads `enforcement`: every run
restores it, and a restore to an earlier state most likely rewinds the evaluation counters with
the rest of the disk (inferred, see above).

**The refusal says the opposite, and must not be followed.** For a missing checkpoint the setup
check prints the commands that take it (`Set-VM ... -CheckpointType Standard` and
`Checkpoint-VM ... -SnapshotName 'enforcing'`). That advice is written for the test VM and
`clean`. For this VM it is wrong until the mode reads `enforcement`: followed earlier, the next
run would restore the VM to that moment and throw away its evaluation time. The header of
`xtask.enforcing.toml` says so too. The check also prints `(from xtask.toml)` whatever file
`--config` names; the values it printed were those of `xtask.enforcing.toml`. Neither message
was changed here.

**Rules while it waits.**

- No `cargo xtask vm-test` run names it until the checkpoint exists, apart from the one above
  that confirmed the interlock, and nothing that opens WinDivert runs in it: a load that the
  policy would block resets the counters to zero (Microsoft's support article, above).
- It is never restored, and it gets no checkpoint until it enforces.
- It needs at least three restarts since evaluation began. Three were made on 19 December 2026,
  at 09:38, 09:59 and 10:31 UTC, each a restart from inside the guest, and the mode read
  `evaluation` before and after each. Whether restarts that close together count is not known;
  a later one costs nothing.
- The mode is read without changing anything, from an elevated PowerShell on the host, which
  asks for the test account's password:

  ```powershell
  Invoke-Command -VMName badwire-enforcing -Credential (Get-Credential) {
      (CiTool.exe -lp -json | ConvertFrom-Json).Policies |
          Where-Object { $_.PolicyID -match '8F9CB695|784C4414' } |
          Select-Object PolicyID, IsEnforced, IsAuthorized
  }
  ```

  `enforcement` is the `8F9CB695` policy listed with `IsEnforced` and `IsAuthorized` true.
  This is the rule `spikes/driver-probe/policy-report.ps1` applies, which a run of T-DRV-2
  uses for its gate. The script block was run as written in the guest on 19 December 2026
  (Windows PowerShell 5.1) and listed the `784c4414` policy with both values true.

**When it reads `enforcement`.** With the VM running: `Checkpoint-VM -Name badwire-enforcing
-SnapshotName enforcing`, then `cargo xtask vm-test --filter T-DRV-2 --config
xtask.enforcing.toml`. That run restores the checkpoint six times and tries to load each
release once, in the rounds whose policy still reads `enforcement` after the restore (spec
section 12).

**Not known.**

- Whether it gets there, and when. If the counters start from this VM's first start, 250 hours
  end on 29 December 2026 at about 19:35 UTC. They most likely live on the disk (inferred, see
  above), so the copy starts with whatever `clean` held and may enforce a little sooner: the
  mode is worth reading from now on, not from that date. Microsoft does not say what "active
  use" is, and this VM sits idle, so it may also take longer or never happen.
- Whether a checkpoint taken in enforcement still enforces after a restore, and everything else
  listed under "T-DRV-2 in the harness" as not verified.
- What Windows Update does meanwhile. The VM is on the Default Switch and may install updates,
  so the build that enforces may not be 26300.10251.
- Spec section 12 writes the checkpoint's name as `clean` in two sentences (step 1 of a run, and
  the watchdog). The code restores the checkpoint the config file names, and the T-DRV-2
  paragraph says so; the two sentences were not edited here.

### T-DRV-2 in the harness (17 December 2026; never run under enforcement)

What was built, on the branch `m0-t-drv-2-harness` (spec section 12, "T-DRV-2"; the
harness side is the thirteenth part of `vm-harness.md`):

- **A run of its own.** `cargo xtask vm-test --filter T-DRV-2` selects T-DRV-2 alone. In a
  run that selects other tests too (`--suite full`, `--filter T-DRV`), T-DRV-2 is not run
  and is reported as an error that says it runs only alone; no driver is loaded for it.
- **T-DRV-1's guards, but one.** The setup check, the test-VM proof in the guest, and the
  pinned archives: all five are hashed against their pins in `xtask.toml` (2.2.2-A, the
  release badwire ships, from `[windivert]` only, and a `[windivert.variants]` table of its
  name is refused; a `[windivert.variants]` table named after the archive for the other
  four) before the VM is touched, and a missing or different one
  refuses the run. `DEFAULT_PINS` and what the product accepts are unchanged. **The guard
  that is missing:** a round has no `doctor-before` report, so nothing like T-DRV-1's doctor
  gate shows that the freshly restored VM holds no WinDivert service before the load, and no
  `doctor-after` shows it after. Doctor checks only the release badwire ships, so it could not
  judge four of the five rounds. This departs from the AGENTS.md bullet on driver runs ("Such
  a run takes a `badwire doctor` report before and after the tests, stops before any test when
  the first is not clean") and is listed for human review.
- **One round per release, each from its own restore**, in the order of `KNOWN_RELEASES`
  (2.2.2-A, 2.2.1-A, 2.2.0-A, 2.2.0-B, 2.2.0-C), and a final restore after the last: six
  restores of the configured checkpoint in all. The VM name and the checkpoint come from the
  configuration, as for every run.
- **The enforcement gate, twice, before anything loads.** The host takes the policy report
  (`policy-report.ps1`) on the freshly restored VM. Unless its `driver_policy.mode` is
  `enforcement`, the round is `not_enforcing`: nothing is copied, loaded or opened. A report
  that cannot be taken or read, or names no mode, counts as not enforcement. When the host
  reads `enforcement`, the guest test reads `CiTool.exe -lp -json` itself, just before it
  verifies the files, and stops the same way unless it too reads `enforcement`.
- **The outcome of a round** (`drv2::outcome` in `badwire-vmtests`):
  `loaded` (opened under enforcement, driver version 2.2), `blocked` (the open failed under
  enforcement with 577, 1275, 4551, 4552 or 4553), `failed` (under enforcement, the test's
  open returned no handle and was not refused with a block code: another code, or the round
  stopped before the open), `not_enforcing`, `error` (the round could not show anything:
  error 5, a VM that stopped answering, evidence that is not the round's, is not complete
  or contradicts itself, a handle that opened without version 2.2) and `not_run` (an earlier restore
  failed). A `loaded` or `blocked` round counts only when `policy-after` still reads
  `enforcement`; otherwise it is an `error`. A round that took both policy reports records
  each event 3077 that names WinDivert and that the report after the round has and the one
  before did not, or null when either report could not list the events. A refusal by Windows
  is the round's result and is never retried.
- **The verdict.** Passed when at least one release loaded under enforcement. Failed
  (`all_blocked`) only when Windows refused all five with a block code, with each block
  recorded. An error, never a pass or a block, when no round got past both readings of the
  policy, so no driver was loaded (`not_run_under_enforcement`), or when none loaded and some
  round ended otherwise than blocked, `failed` included (`incomplete`). A round that passed `policy-before` in
  enforcement and then ended in an error (the VM stopped answering after the start, say) may
  have loaded the driver, so it makes the rounds `incomplete`, never "not run under
  enforcement". `summary.json` holds the verdict and every round under the key `t_drv_2`.
- **Evidence that is not the round's fails the run**, even beside a release that loaded: a
  `loaded` or `blocked` round needs a verification that passed for its own release on record,
  and results or evidence that cannot be read, name another release, are not complete (the
  test's last saves failed) or contradict the test's result are a fault of the harness or the
  guest, not a finding about the release.

What this has run against: **the fake runner, and two runs on the test VM in evaluation
mode.** The tier 1 tests in `xtask/src/vm_test/tests/driver/t_drv_2.rs` and
`crates/badwire-vmtests/src/drv/tests.rs` script the answers of the VM and of the guest
machine. What could not be run is the enforcement branch: no machine enforces.

*The first run on the test VM (17 December 2026, commit `bd5118d`, run folder
`2026-12-17T01-13-43Z`, Windows build 26300).* `cargo xtask vm-test --filter T-DRV-2` after
a clean setup check (15 ok, 2 warnings):

- The five archives matched their pins before the VM was touched.
- Each of the five rounds restored `clean`, started the VM, waited for it, compared the
  clocks and took `policy-before`, which read `evaluation` with no incomplete section.
- No round has a `copy`, `payload`, `run`, `policy-after` or `collect` step: nothing was
  copied into the VM, and no driver was verified, loaded or opened.
- `final-restore` and `final-start` followed, so `summary.json` holds six restores.
- Every round's outcome is `not_enforcing`, the verdict is `not_run_under_enforcement`, the
  test's result is `error`, and the run took 117 seconds. The command's exit code, as seen on
  the console, was 1; the run folder does not record an exit code.

A second run at the branch's last code commit (`f40e71f`, run folder `2026-12-17T01-22-56Z`)
gave the same result in 108 seconds: `evaluation` in every round, nothing copied or loaded,
six restores, `not_run_under_enforcement`.

What these runs do not show: the guest's own reading of the policy, which no round reached
because the host's gate stopped each one first; and everything under "Unverified until an
enforcing machine exists" below.

Unverified until an enforcing machine exists:

- that `policy-report.ps1` and CiTool read `enforcement` on a machine that enforces (both have
  read only `evaluation` so far; the mapping from `IsEnforced` and `IsAuthorized` is
  Microsoft's check script, never seen to give `enforcement`);
- which code a blocked load returns: 1275 is reported by WinDivert issue 414; 577 and 4551 to
  4553 are read from Microsoft's documentation of Code Integrity, not seen in this project;
- whether a 3077 event that names WinDivert appears within the settle wait after the round;
- whether the guest test's cleanup after a blocked start (stop and delete of the registered
  `WinDivert` service) works when the driver never ran;
- whether a checkpoint taken in enforcement comes back enforcing after a restore ("What is
  inferred" above): if it does not, every round reads `evaluation` and the run is
  `not_run_under_enforcement`, which is what the gate is for.

What the first run on an enforcing machine has to show, before any enforcement row is filled:
the policy report before each round reads `enforcement` and the guest's CiTool reading agrees;
each round's outcome is one of `loaded`, `blocked` or `failed` with its evidence (error code
and 3077 events for a block, driver version for a load); the policy report after each round
still reads `enforcement`; and every round started from its own restore (six `restore` steps
in `summary.json`).

### Provenance of the downloaded archive

Five archives are on the host, zipped, in `spikes/driver-probe/variants/` (git-ignored, never
committed). The first was `WinDivert-2.2.2-A.zip`, the release badwire ships: the points
below were written for it when it was the only one. The other four are under "The four other
archives" at the end of this section.

- **Who, when, how.** The session that orchestrates task M0-09 downloaded it on 15 December
  2026 with `curl` from
  `https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip`.
- **On what approval.** The owner approved in that session "downloading the WinDivert archive
  and loading the driver inside the Win11 VM through `cargo xtask vm-test` for M0-09". When
  this was written, only this archive was approved and downloaded; the other four (2.2.1-A,
  2.2.0-A, 2.2.0-B, 2.2.0-C) were not. They have been downloaded since (below); that
  approval names this archive only.
- **What it is.** 405137 bytes, the size the GitHub API lists for the asset (table above).
  SHA-256 `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15`. As said above,
  that hash shows only that a file is the one that was downloaded; no value from the author
  exists to compare it with.
- **The files inside.** The same session computed the SHA-256 of the inner files on the host
  with a script that read each zip entry into memory and hashed it; no entry was written to
  disk. `x64/WinDivert.dll`: `c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2`,
  47616 bytes. `x64/WinDivert64.sys`:
  `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2`, 94144 bytes. The `x86`
  folder's `WinDivert64.sys` has the same hash as the `x64` one. The archive's layout is known
  from that zip listing: it holds an `x64` folder with those two files. (The harness does not
  rely on the path above `x64`: it takes the one folder named `x64` that holds both files, as
  the guest reports it after unpacking.)
- **Open question for the owner: is that "unpacked on the host"?** Method step 1 and spec
  section 12 say the archives are never unpacked on the host. The listing, the two inner
  hashes and the PE headers ("How the signer chain is read, and its limits") were read from
  the zip stream in memory. Nothing was written to disk, loaded or run, and the task that
  built T-DRV-1 did not open the archive at all: it only hashed the zip file. Whether reading
  entries in memory is inside that rule is for the owner to say; if it is not, the pins in
  `badwire-divert` have to be computed again inside the VM.

**The four other archives** (for the variant runs of T-DRV-1; `vm-harness.md`, twelfth part).
They were downloaded on 15 December 2026 from the project's GitHub releases, at the URLs of
the table in "(a) Official WinDivert 2.2.x archives". Each has the size that table lists for
it from GitHub's release listing. They are kept zipped beside the first one and are
git-ignored.

| Archive | Size (bytes) | SHA-256 of the archive | URL |
| --- | --- | --- | --- |
| WinDivert-2.2.1-A.zip | 405023 | `cf78031e9de3948e65a7d1ef197dbc3c9d4d67c5ac6a220f3b8a1c540b5e5dfd` | https://github.com/basil00/WinDivert/releases/download/v2.2.1/WinDivert-2.2.1-A.zip |
| WinDivert-2.2.0-A.zip | 394610 | `2a7630aac0914746fbc565ac862fa096e3e54233883ac52d17c83107496b7a7f` | https://github.com/basil00/WinDivert/releases/download/v2.2.0/WinDivert-2.2.0-A.zip |
| WinDivert-2.2.0-B.zip | 391608 | `9314cc87a362476e71f0818399fea57d05fd75ab33019962ed909cc5919a234c` | https://github.com/basil00/WinDivert/releases/download/v2.2.0/WinDivert-2.2.0-B.zip |
| WinDivert-2.2.0-C.zip | 393068 | `bb66d1a8fa068c91fd9ec0710288da882464552e211fa8f903c8f0185880f915` | https://github.com/basil00/WinDivert/releases/download/v2.2.0/WinDivert-2.2.0-C.zip |

The files inside, hashed as those of 2.2.2-A were: from the zip stream in memory on the host,
with no entry written to disk, and nothing loaded or run.

| Archive | `x64/WinDivert.dll` (bytes, SHA-256) | `x64/WinDivert64.sys` (bytes, SHA-256) |
| --- | --- | --- |
| WinDivert-2.2.1-A.zip | 47616, `4b0bdd875d02df084d87d1573bcecf393d67da4ab3ddcce725af2f477b90d87e` | 94664, `8248306bcc5fae20fd4f3d5c44f962c85cddbe020b34a1799350ce2034154b7d` |
| WinDivert-2.2.0-A.zip | 47104, `6110bfa44667405179c3e15e12af1b62037e447ed59b054b19042032995e6c7e` | 90288, `5c3e7bbb06ebb134bed7b1231fdf3139a2052cbe5e8c8418e54237933b51bb4e` |
| WinDivert-2.2.0-B.zip | 47104, `6110bfa44667405179c3e15e12af1b62037e447ed59b054b19042032995e6c7e` | 89152, `d996bfeaeee6065c68e7898105e84639511e0a64efc5b975efdb7b2b09a55e33` |
| WinDivert-2.2.0-C.zip | 47104, `6110bfa44667405179c3e15e12af1b62037e447ed59b054b19042032995e6c7e` | 90456, `66b458d7ad2ea9db7771f656892bf95a330cf243f4914cd01fbcdbd3b3eaacc3` |

What holds for all five archives, 2.2.2-A included, read the same way:

- Each holds `<archive name>/x64/WinDivert.dll` and `<archive name>/x64/WinDivert64.sys`.
- **`include/windivert.h` is the same file in all five, byte for byte** (its SHA-256 starts
  `5017a1768c1592fd`). It declares `WinDivertOpen(const char *filter, WINDIVERT_LAYER layer,
  INT16 priority, UINT64 flags)`, `WinDivertGetParam(HANDLE, WINDIVERT_PARAM, UINT64 *)` and
  `WinDivertClose(HANDLE)`, with `WINDIVERT_LAYER_NETWORK = 0`, `WINDIVERT_FLAG_SNIFF =
  0x0001`, `WINDIVERT_FLAG_NO_INSTALL = 0x0010`, `WINDIVERT_PARAM_VERSION_MAJOR = 3` and
  `WINDIVERT_PARAM_VERSION_MINOR = 4`. `badwire-divert` rests on this: its safe load takes the
  library of any of the five (`KNOWN_RELEASES`), while the default pins stay 2.2.2-A alone
  (section 3).
- **The three 2.2.0 archives hold one `WinDivert.dll`** and differ in `WinDivert64.sys`, as
  their release notes say ("equivalent modulo the driver signature"). A pin of a release is
  the pair of both hashes, so the driver file tells A, B and C apart.
- No `WinDivert.dll` carries an embedded signature (its certificate table is empty), and
  every `WinDivert64.sys` has a certificate table. Whose signatures those are, and whether
  Windows accepts them, is for the runs.

Who did what, for the four archives: on 15 December 2026 the owner was asked "do you want me
to download the other four official WinDivert archives (2.2.1-A, 2.2.0-A, 2.2.0-B, 2.2.0-C)
and run T-DRV-1 for each in the VM?" and answered "yes, record the results and run the other
four variants". The session that coordinates the M0 tasks then downloaded them with `curl`
from the URLs above and computed every value in this section with a script that reads the
zip stream in memory, the header's SHA-256 included: `include/windivert.h` is 20,041 bytes
with SHA-256 `5017a1768c1592fd664c0c2d3d2d30f81fad4ab98d322b1914c6f0a33fcacdf9` in each of
the five. No human has confirmed that hash independently; the owner's confirmation is
outstanding, and the safe load of the four releases other than 2.2.2-A rests on this one
computation until it is given. The task that built the variant run was given these values
and did not open, hash or unpack an archive itself. The earlier approval quoted above names
2.2.2-A only. The open question
above, whether reading zip entries in memory is "unpacked on the host", holds for these four
as well.

## Results

**Run for all five variants in evaluation mode; not run in enforcement.** The 2.2.2-A row is
filled from five runs of T-DRV-1 through `cargo xtask vm-test` on 15 December 2026 ("What the
2.2.2-A runs showed" below). The four other evaluation rows are filled from one variant run
each, and a second of 2.2.0-B, the same day ("What the four variant runs showed" below). Every enforcement row is
still not run. The rows were meant to come from
`run-matrix.ps1` and `results/<variant>.json`; that script has not run, and this row comes
from the harness's `summary.json`, `evidence.json`, the two policy reports and the collected
Event Log of each run. Those files stay out of git.

| Variant | Policy mode (`driver_policy.mode`) | Windows build | Outcome | Error code | Driver version | 3076 / 3077 | `.sys` signer chain | Result |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| WinDivert-2.2.2-A | evaluation | 26300.10251 | loaded, opened, closed, removed | none | 2.2 | 0 / 0 | Sectigo EV chain valid; a nested Microsoft signature is present but was not validated (below) | T-DRV-1 passed, 5 runs of 5 |
| WinDivert-2.2.1-A | evaluation | 26300.10251 | loaded, opened, closed, removed | none | 2.2 | 0 / 0 | Sectigo EV chain valid (same signer as 2.2.2-A); nested Microsoft signature present, not validated | variant run passed, 1 run of 1 |
| WinDivert-2.2.0-A | evaluation | 26300.10251 | loaded, opened, closed, removed | none | 2.2 | 0 / 0 | COMODO EV chain valid; nested Microsoft signature present, not validated | variant run passed, 1 run of 1 |
| WinDivert-2.2.0-B | evaluation | 26300.10251 | loaded, opened, closed, removed | none | 2.2 | 0 / 0 | DigiCert EV chain valid; nested Microsoft signature present, not validated | variant run passed, 2 runs of 2 |
| WinDivert-2.2.0-C | evaluation | 26300.10251 | loaded, opened, closed, removed | none | 2.2 | 0 / 0 | DigiCert EV chain valid; block also names a Microsoft cross-certificate root; nested Microsoft signature present, not validated | variant run passed, 1 run of 1 |
| WinDivert-2.2.2-A | enforcement | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet |
| WinDivert-2.2.1-A | enforcement | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet |
| WinDivert-2.2.0-A | enforcement | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet |
| WinDivert-2.2.0-B | enforcement | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet |
| WinDivert-2.2.0-C | enforcement | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet | not run yet |

### What the 2.2.2-A runs showed (evaluation mode)

Recorded on the owner's ruling of 15 December 2026 (conflict 8 below): a summary, not the
result files. Machine and account names are left out.

- **Machine.** The Hyper-V test VM, restored from its `clean` checkpoint before every run:
  Windows 11 Pro 26H2, build 26300.10251, Generation 2, Secure Boot on, virtualization-based
  security off (no memory integrity). It has 16 virtual processors and dynamic memory, not
  the reference VM's 4 and static 8 GB.
- **Policy.** `CiTool.exe -lp -json` lists the audit policy
  `{784C4414-79F4-4C32-A6A5-F0FB42A51D0D}` and not the enforce policy
  `{8F9CB695-5D48-48D6-A329-7202B44607E3}`: mode `evaluation`, before and after each run.
- **Runs.** Four, at the commits `a40afef`, `2a85293`, `f96af45` and `d919f01` of the M0-09
  branch. All four passed; none was retried. The last three include `badwire doctor` and the
  open with `WINDIVERT_FLAG_NO_INSTALL`.
- **Files.** `WinDivert.dll` and `WinDivert64.sys` from `x64/` of the archive had the pinned
  SHA-256 in the guest. `WinVerifyTrust` answered `TRUST_E_NOSIGNATURE` (0x800B0100) for the
  library and a valid signature for the driver file.
- **Load.** `WinDivertOpen` (NETWORK layer, filter `false`, SNIFF) returned a handle in
  1.3 to 2.2 s; the Service Control Manager logged event 7045 (service `WinDivert`
  installed) and WinDivert logged 12589 "WinDivert2.2 LOAD". Both version parameters read
  2 and 2. The handle closed.
- **Removal.** `sc.exe stop WinDivert` took the service from RUNNING to STOPPED, the next
  query answered 1060 (no such service) and the service's registry key was gone. No
  `sc.exe delete` was needed. WinDivert logged 12589 "UNLOAD".
- **No install without the driver.** With no driver loaded, the open with
  `WINDIVERT_FLAG_NO_INSTALL` failed with 1060 and left neither a service nor a registry key
  (three runs).
- **Code Integrity.** No event 3076 (audited) and no event 3077 (blocked) that names
  WinDivert, in the policy report taken after each run and in doctor's check.
- **Signer of `WinDivert64.sys`, as `Get-AuthenticodeSignature` reports it.** Status `Valid`.
  Subject `CN=成都密思听科技有限公司` (serial number 91510107MA7E8Y2876), issued by
  `Sectigo Public Code Signing CA EV R36`, thumbprint
  `043589F75FCE2795E7F2CC3E526D46784D5DDAB3`, certificate valid until 25 May 2023, with a
  timestamp by `Sectigo RSA Time Stamping Signer #3`.
- **A second, nested signature.** Read on the host from the bytes of the zip entry, never
  written to disk: the certificate table (21,440 bytes) holds the nested-signature attribute
  (OID 1.3.6.1.4.1.311.2.4.1) and the names "Microsoft Windows Hardware Compatibility
  Publisher", "Microsoft Windows Third Party Component CA 2014" and "Microsoft Root
  Certificate Authority 2010". These are strings found in the block. No chain was built or
  validated for them.

What this does **not** show:

- **Nothing about enforcement.** The policy only audits on this VM. T-DRV-2 is undecided, and
  WinDivert issue 414 reports error 1275 for this same variant on this build once the policy
  enforces.
- **No audit event is weak evidence.** The second policy report is taken about half a minute
  after the load, and Code Integrity events can be written later than that. An audit policy
  that would block this driver should have logged 3076; that none appeared fits the nested
  Microsoft signature, but that signature was not validated, so the link is a guess.
- **The verification used the network.** In each run, at verification time, CAPI2 logged
  event 4097, "Successful auto update of third-party root certificate", for "Sectigo Public
  Code Signing Root R46" and "USERTrust RSA Certification Authority". A machine with no
  route to Windows Update might not accept the driver file's signature. Open question for
  the installer.
- **One machine, one build.** An Insider build, freshly restored each time.

Archive hashes (SHA-256, recorded at download):

- `WinDivert-2.2.2-A.zip`: `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15`
  (405137 bytes; "Provenance of the downloaded archive").
- The other four archives: not downloaded yet.

Whether this table and the hashes may be committed at all is conflict 8 below. The table holds
no result, and stays empty until a run fills it.

### What the four variant runs showed (evaluation mode)

One run each, on 15 December 2026, through
`cargo xtask vm-test --filter T-DRV-1 --variant <name>` at commit `6b4a762` of the branch
`m0-01-variant-matrix`: the same VM, restored from `clean` before each run and again after
it, the same build and the same policy mode as the 2.2.2-A runs above. None was retried.
Two more runs followed at commit `7b113c7`, after the harness learned to compare the release
the test verified with the variant it was asked for: 2.2.0-B a second time, and the normal
T-DRV-1 with 2.2.2-A a fifth time, on the branch whose safe load knows five releases. Both
ended as before. A
variant run is not T-DRV-1's verdict: `badwire doctor` is not run in it, because doctor
checks the shipped release only (`docs/findings/vm-harness.md`, twelfth part).

The same in all four:

- **Files.** The two x64 files had the SHA-256 of the release the run was asked for, in the
  guest, and the release the test verified was the one named on the command line.
  `WinVerifyTrust` answered `TRUST_E_NOSIGNATURE` for the library and a valid signature for
  the driver file.
- **No install without the driver.** The open with `WINDIVERT_FLAG_NO_INSTALL` failed with
  1060 and left no service, with the 2.2.0 library and with the 2.2.1 library as well.
- **Load.** `WinDivertOpen` returned a handle; events 7045 (service `WinDivert` installed)
  and 12589 "WinDivert2.2 LOAD". Both version parameters read 2 and 2. The handle closed.
- **Removal.** `sc.exe stop` took the service from RUNNING to STOPPED, the next query
  answered 1060 and the registry key was gone; 12589 "UNLOAD".
- **Code Integrity.** No event 3076 and no event 3077 that names WinDivert, in the policy
  report before and after each run. No doctor check stands behind this in a variant run.
- **Nested signature.** Each driver file's certificate table, read on the host from the zip
  entry in memory, holds the nested-signature attribute and the names "Microsoft Windows
  Hardware Compatibility Publisher", "Microsoft Windows Third Party Component CA 2014" and
  "Microsoft Root Certificate Authority 2010". Strings found in the block; no chain was
  validated.

The signer of `WinDivert64.sys`, as `Get-AuthenticodeSignature` reports it in the guest
(status `Valid` for all four), and the root certificates Windows fetched at verification
time (CAPI2 event 4097):

| Variant | Signer subject | Issuer | Thumbprint | Certificate valid until | Timestamp signer | Roots fetched |
| --- | --- | --- | --- | --- | --- | --- |
| WinDivert-2.2.1-A | 成都密思听科技有限公司 | Sectigo Public Code Signing CA EV R36 | `043589F75FCE2795E7F2CC3E526D46784D5DDAB3` | 25 May 2023 | Sectigo RSA Time Stamping Signer #3 | Sectigo Public Code Signing Root R46, USERTrust RSA Certification Authority |
| WinDivert-2.2.0-A | Cloudveil Technology Inc. | COMODO RSA Extended Validation Code Signing CA | `CCB01F0924E5250FE5E7E11857E1C51F97254D56` | 12 October 2020 | Sectigo RSA Time Stamping Signer #1 | COMODO RSA Certification Authority, USERTrust RSA Certification Authority |
| WinDivert-2.2.0-B | Preempt Security, Inc. | DigiCert EV Code Signing CA (SHA2) | `8E036712225F571E152DB3C81F8114A862444A60` | 29 January 2020 | DigiCert SHA2 Timestamp Responder | DigiCert High Assurance EV Root CA |
| WinDivert-2.2.0-C | Ars Nova Systems | DigiCert EV Code Signing CA (SHA2) | `D43FFBC0CACAC02B6FE77B827068C287DDFB9A1E` | 30 September 2020 | TIMESTAMP-SHA256-2019-10-15 (DigiCert) | DigiCert High Assurance EV Root CA |

2.2.1-A has the same signer certificate as 2.2.2-A. The certificate table of 2.2.0-C also
holds the name "Microsoft Code Verification Root", the root of the cross-certificates the
Windows Driver Policy is about; the other four do not.

What this does and does not show:

- **In evaluation mode the five official releases behave alike on this VM**: each loads, and
  the audit policy logs nothing for any of them. So this table does not rank the variants,
  and it gives no reason to ship another release than 2.2.2-A.
- **It does not tell which of them an enforcing policy would block.** The expected signal
  would have been an audit event (3076) for a driver that enforcement would refuse. None
  appeared, not even for 2.2.0-C with its cross-certificate name. Either every one of these
  drivers satisfies the policy through its nested Microsoft signature, or the audit policy
  on this build does not log what enforcement will block, or the events come later than the
  15 seconds the second policy report waits. WinDivert issue 414 (error 1275 for 2.2.2-A once the policy
  enforces) speaks against the first reading. The runs cannot tell these apart.
- **Each run fetched root certificates from the network**, as the 2.2.2-A runs did.
- **One run each, two of 2.2.0-B**, on one VM and one Insider build. The 2.2.2-A caveats
  above hold here too.

## Conflicts and open questions

These are reported, not resolved:

1. **Unsafe code outside `badwire-divert`.** AGENTS.md allows `unsafe` only in `badwire-divert`.
   The task asks for a standalone project in `spikes/driver-probe/`, whose FFI to `WinDivert.dll`,
   WinTrust and CryptoAPI needs `unsafe`. It is confined to `src/sys.rs`; every other module
   denies `unsafe_code`, and every block has a `// SAFETY:` comment. It needs human review.
2. **Driver tests outside `cargo xtask vm-test`.** AGENTS.md says driver tests run only inside the
   test VM through `cargo xtask vm-test`, and that a task needing it while it is missing must stop
   and report. On `main`, `vm-test` still exits with "not implemented yet" (task M0-08); on 14
   December 2026 it exists on an unmerged branch and has not run against the VM. The task asks
   for `run-matrix.ps1`. The run part needs the user to decide whether `run-matrix.ps1` may run in
   the VM by hand, or must go through `vm-test`. Once `vm-test` works, check first whether the
   restore, the copy into the VM and the copy out can go through the harness: the exception may
   then not be needed.

   *15 December 2026, for one run only.* `vm-test` exists now (M0-08 is merged), and task
   M0-09 built T-DRV-1 into it. The owner's approval quoted under "Provenance of the downloaded
   archive" covers loading the driver "inside the Win11 VM through `cargo xtask vm-test` for
   M0-09". So the first T-DRV-1 run goes through `vm-test`, which is what AGENTS.md asks, and
   this conflict does not arise for it. It is not settled for `run-matrix.ps1`, which has
   still not run and still needs the ruling.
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
   - that a service marked for deletion keeps its registry key until its driver stops
     (`service_key` in `src/sys.rs`; unsourced). The one-variant-per-machine guard in the probe
     and in run-matrix rests on it. If it is wrong, a second variant on the same machine would
     open the first variant's driver and its result would be mislabelled, and `driver_version`
     could not show it, since every archive reports 2.2. The run steps do not depend on the
     guard: they restore `clean` before each variant;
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
   `multiple_unsafe_ops_per_block`. Three more departures from AGENTS.md's conventions follow
   from the same choice: the crate is named `driver-probe`, not `badwire-<name>`; argument and
   path errors are `Result<_, String>` (`src/args.rs`, `src/paths.rs`), which is a binary's
   message to its user and not a library's typed error; and the gate does not run here (see
   "What was built").
7. **A probe run on the host.** AGENTS.md: "Never load any driver on the host, WinDivert
   included, or run a binary there that opens it." It gives no exception. The task: "Run it on
   the host only if the user approves that explicitly in this session." This branch built what
   the task allows: `-ApproveRunOutsideTestVm` in `run-matrix.ps1`, and run step 11. Both are
   **blocked until the owner rules.** If a host run is to be possible, AGENTS.md needs an
   exception (outside this task's files); if not, the override and step 11 should be removed.
   Two facts for that ruling:
   - `driver-probe.exe` has no check of its own. Started directly and elevated, with a folder
     of unpacked WinDivert files, it loads the driver on any machine; `cargo run -- <folder>` in
     this folder does the same. The task fixes the probe's command line, so no guard was added.
   - What stands between the host and a driver load today: the archives stay zipped on the host
     (run step 1), only `run-matrix.ps1` unpacks them, after its checks, and the load needs
     elevation.
8. **Results in the repository.** AGENTS.md: "Never commit ... probe results." The task asks this
   file for "a table of variant by policy mode by result, the evidence (error codes, event IDs,
   signer chains)" and the SHA-256 of each archive. The raw `results/*.json` files are
   git-ignored and stay out either way. Whether the summary table, the evidence and the hashes
   count as probe results is for the owner; it blocks the commit of the run part, not this one.

   *15 December 2026.* Three hashes are committed on the branch of task M0-09, and this file
   now repeats them: the archive's SHA-256, in `xtask.toml` (`[windivert]`), and the SHA-256
   of the two x64 files, as the pins in `badwire-divert` (`windivert/pin.rs`). They are there
   because spec section 3 requires the shipped files to be pinned, and because the harness
   refuses a run unless the zipped archive has the pinned hash. They identify inputs; they are
   not what a probe found. Whether they nevertheless fall under "probe results" is still the
   owner's ruling, and nothing was decided here. No result table is filled in.

   *Ruling, 15 December 2026.* Asked whether the T-DRV-1 result and an evidence summary
   (pass, version, policy mode, signer names) may be recorded in `docs/findings/`, the owner
   answered yes. So: a summary of a driver run, with its error codes, event IDs, signer names
   and the hashes of its inputs, may be committed here. The raw result files
   (`target/vm-results/`, `results/*.json`) stay out of git, and so do machine and account
   names. `AGENTS.md` said "never commit ... probe results" without this distinction; its
   sentence now says "raw probe result files" and points here. That edit of a safety rule
   is for the owner to confirm.
9. **Spec questions this work raises.** The spec was not edited (outside this task's files).
   - *Section 3, "The driver installs itself on the first `WinDivertOpen` call".* The 2.2.2
     source says more (see "One variant per clean machine"): `WinDivertOpen` uses a WinDivert
     driver that is already loaded or a service that is already registered, whatever file it
     points at, and a failed start leaves the service registered. That bears on "Driver lifecycle
     and licensing" in the same section: pinning the SHA-256 of the shipped files does not show
     which driver is in use if another tool loaded its own first, and
     `badwire service uninstall` has a left-over service to consider after a blocked start.
   - *T-DRV-1 is only partly covered here.* The probe covers "loads, reports its version". It
     does not cover "unloads on uninstall" or "`doctor` is clean before and after", which need
     `badwire` itself (task M0-09).
   - *`doctor` and CiTool's names.* CiTool lists the vulnerable driver blocklist
     (`{d2bda982-...}`) as "Microsoft Windows Driver Policy", the name the spec uses for a
     different policy (the cross-signed driver policy, `{8F9CB695-...}` and `{784C4414-...}`).
     `doctor` must match on the policy IDs, not the name. `CiTool -lp` also needs elevation.
   - *T-DRV-2's plan and the 250 hours.* Reaching enforcement takes at least about 10.5 days
     without a restore, and `vm-test` restores `clean` on every run ("What an enforcing test
     needs").
10. **M0-09's entry condition, and what its first run can show.** The prompt of task M0-09 says
   to stop if this file concludes no-go. This file concludes nothing: the run part of M0-01
   never ran, so there is no go and no no-go. Task M0-09's first slice went ahead on the
   owner's approval quoted under "Provenance of the downloaded archive". Three things follow,
   recorded so that the first result is not read for more than it is:
   - The first T-DRV-1 run will be the first time WinDivert is loaded anywhere in this
     project. Nothing in this file has been confirmed by a run before it.
   - It runs through `cargo xtask vm-test`, in the test VM, with 2.2.2-A only.
   - A pass with the Windows Driver Policy in evaluation mode is **not** a "go". It shows that
     the driver loads on that build while the policy audits. T-DRV-2, the load with the policy
     enforcing, stays undecided, and so does the go or no-go of this file.
11. **T-DRV-2's second branch is not the harness's to take** (17 December 2026). The catalog
   row reads "A variant loads; or the block is recorded and the fallback decision is taken
   before M1". The harness reads it this way: when Windows refused every one of the five
   releases with a block code under enforcement, T-DRV-2 is **failed** (`all_blocked`), with
   the block of each release recorded in `summary.json`; the fallback decision (spec section
   14, the fallbacks named for the Windows Driver Policy) is then for a person. The other
   reading, that a recorded block with a decision taken makes the test pass, was not chosen,
   because the harness cannot know that a decision was taken. Whether a failed
   T-DRV-2 with a recorded decision satisfies M0's exit gate is the owner's to rule; it is
   not settled here.
12. **The setup check and an enforcing machine** (17 December 2026). An enforcing machine for
   T-DRV-2 is most likely a second VM, or a checkpoint other than `clean`, both named through
   `--config` ("What an enforcing test needs"). `cargo xtask vm-test` runs the setup check
   first, and every blocking check applies to that machine too, though T-DRV-2 needs some of
   them and not others:
   - needed: the VM, Generation 2 and Secure Boot (the policy is about a Secure Boot
     machine), the checkpoint, the credential, PowerShell Direct and elevation;
   - not needed by T-DRV-2, yet blocking: the internal switch, the VM's adapter on it, the
     host's and the VM's addresses, and OpenSSH Server in the VM. T-DRV-2 has no part across
     the switch.
   A machine brought to enforcement without these fails the check and is refused. The check
   was not loosened. The plausible way through is to give that VM the same internal switch,
   addresses and OpenSSH as the test VM before it starts its 250 hours, since adding them
   later from a checkpoint in enforcement would mean changing that checkpoint. Processors,
   memory and the Default Switch are warnings only and do not stop a run.
13. **Only five blocks make the no-go verdict** (17 December 2026, revised after review).
   T-DRV-2 is failed, and its message points to the fallback decision, only when all five
   rounds ended `blocked`: a refusal by Windows with 577, 1275 or 4551 to 4553, with
   `policy-after` still in enforcement. A run with no load and anything else in some round is
   `incomplete`, an error that lists every round and speaks of neither a block of every
   release nor the fallback decision. In particular `failed` does not count: it covers an open
   that failed with another code (even with an event 3077 that names WinDivert), and rounds
   that stopped before the open (files that did not verify, a library that did not load, an
   open with `WINDIVERT_FLAG_NO_INSTALL` that was not refused), some of which can come from
   this project, such as an `xtask.toml` that pins the wrong archive under a release's name.
   A handle that opened without version 2.2 is an `error`, never a driver that did not load.
   This is the coordinator's conservative choice, made with the review; the first version
   counted `failed` like a block. The owner may widen it.
14. **`--suite full` cannot pass any more** (17 December 2026). T-DRV-2 is in the full suite
   (catalog), but it runs only in a run of its own, so in a full run it is an error that says
   so, and the run fails. The alternative, leaving T-DRV-2 out of the full suite, would hide
   it from a reader of a full run's `summary.json`. Milestone M9 asks for the full suite
   green; how the two fit is the owner's call.

## Run part: steps

In order. Steps marked **approval** need the user's explicit approval in the session. Steps 4,
5, 7, 8, 9 and 10 are the hand-run route of conflict 2 and wait for that decision.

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
11. **On the host: the report only.** `policy-report.ps1` reads and loads nothing, so it may run
    on the host if the user wants the host's policy mode (step H-3). **A probe run on the host is
    blocked** (conflict 7): AGENTS.md forbids it, and it is not part of this plan. For the
    owner's ruling, what it would do: load the driver there, leave the WinDivert service until a
    reboot, and, if the host is in evaluation and WinDivert violates the policy, reset the host's
    evaluation counters.
12. Fill in the results table, the evidence and the go or no-go paragraph; the user reviews it
    (step H-4).
