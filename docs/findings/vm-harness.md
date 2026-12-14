# Hyper-V harness: decisions and open questions (task M0-08)

The first part of task M0-08 built `xtask.toml` and `cargo xtask vm-setup --check`; the second
part built `cargo xtask vm-test`, `cargo xtask vm-build` and the `badwire-vmtests` crate. This
file records where §12 is silent and what each part decided, what was verified on the
development host, what the first real runs showed, and what is still unverified. The second
part's sections start at "Second part: `vm-test`".

## What was built

- `xtask.toml` at the repository root holds `vm.name`, `vm.checkpoint`, `vm.credential`,
  `network.switch`, `network.host_address` and `network.vm_address`. The two addresses carry a
  prefix length. A missing, unknown or malformed key is an error that names the key. The two
  addresses must differ, must lie in one network with one prefix length, and up to /30 must not
  be the network's first or last address. Names must be non-empty and at most 100 characters
  long. They must not contain control characters, surrounding spaces, double quotes (straight or
  typographic: U+201C, U+201D, U+201E), `$`, backticks or `%`. The report prints names in
  commands to paste, one inside double quotes, where cmd expands `%` and PowerShell expands `$`
  and backticks and ends the string at any double quote.
- `cargo xtask vm-setup --check` runs 13 checks (17 since the second part). Each ends as `ok`,
  `warning`, `missing`, `could not check` or `skipped`. Every outcome except `ok` and `skipped`
  carries one instruction line. A skipped check names the check it waits for, and that check carries
  the instruction. The run exits 0 when every check is `ok` or `warning`, and 1 otherwise, including
  when `xtask.toml` cannot be used. (In the first part, `vm-setup` without `--check` and `vm-test`
  exited 2 with "not implemented yet"; see the second part.)
- The PowerShell layer is in `xtask/src/powershell.rs`, behind the `Runner` trait. It runs Windows
  PowerShell 5.1 by absolute path, with `-NoLogo -NoProfile -NonInteractive -OutputFormat Text
  -EncodedCommand`, stdin closed, a hidden console of its own (`CREATE_NO_WINDOW`, so a script
  cannot change the caller's console code page), at most 16 MiB kept from each output stream,
  and a time limit on every call. Values from `xtask.toml` reach a
  script only as single-quoted literals. All five single-quote characters that PowerShell
  recognises are doubled; a Windows test round-trips such a value through the real
  `powershell.exe`. Another Windows test parses every script and checks that each command it
  runs is on an allow-list: `Get-*`, `Import-Module`, `New-Object`, `Where-Object`,
  `ForEach-Object`, `Add-Type`, `Invoke-Command`, `ConvertTo-Json` and the envelope's own helper.
  Text from the guest or from Windows is printed with control characters replaced.
- Each script prints one JSON envelope on stdout. Errors are caught inside the script, because
  Windows PowerShell writes its error stream as CLIXML when the stream is redirected. A refusal
  is recognised by exception type, error code or the `PermissionDenied` category, not by its
  translated message. On this host, `Get-VMHost` threw `VirtualizationException`, which wraps a
  `ServerConnectionException`, which wraps a `CimException` with `NativeErrorCode`
  `AccessDenied`; the check recognised it. A test replays the access script's real output.

## Decisions where §12 is silent

1. **Which reference-VM settings are required.** §12 lists the reference VM without saying which
   properties are mandatory. The check fails on Generation 1 and on Secure Boot off. T-DRV-1 and
   T-DRV-2 test whether the driver loads with Secure Boot on, so a VM without it cannot answer
   M0's first question, and only a Generation 2 VM has Secure Boot. The check warns, and still
   exits 0, when the VM has other than 4 virtual processors, other than 8192 MB of startup
   memory, or dynamic memory on. These affect timing and soak results, not whether the harness
   works.
2. **What counts as the `clean` checkpoint.** §12 asks for "a standard checkpoint of the running
   VM, so a restore returns a running machine". The check requires exactly one checkpoint with
   the configured name, and its `SnapshotType` must be `Standard`. Two signals must then agree:
   its WMI settings (`Msvm_VirtualSystemSettingData.IsSaved`) and the VM state that
   `Get-VMSnapshot` recorded. On the development host (see "Verified on the first real run")
   a standard checkpoint taken with the VM running reads `IsSaved` true and state `Saved`, and
   one taken with the VM off reads false and `Off`. So `IsSaved` true with state `Saved` passes.
   `IsSaved` false with state `Off` fails as "taken with the VM off", with the instruction to
   replace it with one taken while the VM runs. Every other combination, including an empty or
   unknown state, gives `could not check` with both values. Two checkpoints with the name fail
   too, because a restore by name would be ambiguous. Every instruction that ends in taking the
   checkpoint again says to remove or rename the old one first, for the same reason. What a
   production checkpoint reads has not been observed; it falls under `could not check` unless it
   reads false and `Off`.
3. **Two VMs or two switches with one name.** Hyper-V allows duplicate names. The check fails and
   asks the user to rename all but one, so the harness never picks one silently.
4. **Static addresses.** §12 says "static addresses" without naming them. The values are the
   user's choice: 192.168.77.1/24 on the host and 192.168.77.2/24 in the VM. The check requires
   the configured address and prefix length with `PrefixOrigin` `Manual`. A DHCP or link-local
   address fails. Inside the VM the address must be on the adapter whose MAC address matches the
   VM's adapter on the internal switch.
5. **The credential.** §12 says the password is read from Windows Credential Manager, without
   giving the credential's form. The check expects a generic credential (`CRED_TYPE_GENERIC`)
   whose target name is `vm.credential` and whose user name is the VM's local administrator
   account. It can be created with `cmdkey /generic:badwire-vm /user:<account> /pass`. The
   existence check calls `CredReadW`, which always returns the decrypted password in the calling
   process's memory. The check reads only the user name and whether the password is empty. It
   never inspects or returns the password, and it zeroes the buffer before freeing it.
6. **Reading the password.** The task says to never read the credential's password, and
   PowerShell Direct cannot log on without it. Only the PowerShell Direct script reads it. That
   script copies it character by character into a read-only `SecureString` inside its own
   `powershell.exe`, builds the `PSCredential` there, and never prints, logs or stores it.
   Nothing reaches Rust or stdout. A test checks that no other script calls the password
   function. Please confirm that this reading of the rule is the intended one.
   **Second part:** the same snippet, unchanged, is now shared (`vm_scripts::guest_credential`)
   by every script that talks to the guest: `direct`, `ping`, `prepare`, `firewall`, `launch`,
   `poll`, `read`, `stop` and `collect`. So the password is read once per guest call, including
   every 10 s poll. Each script drops the `PSCredential` (`$credential = $null`) right after the
   session is made; tests check that only these scripts call the password function and that each
   calls it once. The confirmation asked for above now covers these scripts too.
7. **Who may use Hyper-V.** §12 says the harness needs Hyper-V Administrators. The check also
   accepts an elevated administrator, which Hyper-V allows, and says which applies. When Hyper-V
   refuses the logon, the instruction depends on two facts. One is whether the account is listed
   in the group (`Get-LocalGroupMember -SID S-1-5-32-578`). The other is whether this logon's
   token carries the group. Listed but not in the token means "sign out and sign in again". Not
   listed means "ask an administrator to add you, then sign out and in".
8. **Time limits.** A host query may take 60 s. PowerShell Direct may take 60 s too, which matches
   §12's 60-second limit for a VM that does not answer. A call past its limit is ended and
   reported, and is never retried silently.
9. **A VM that is not running.** `--check` never starts a VM. When the VM is not `Running`, the
   PowerShell Direct and VM-address checks are skipped with an instruction to start the VM.
   Because a check did not run, the run exits 1.
10. **Names are compared without regard to case.** Hyper-V matches VM, checkpoint and switch
    names without regard to case, and so does PowerShell's `-eq` in the scripts. The Rust side
    therefore compares them the same way. `clean` and `Clean` on one VM count as two checkpoints
    with one name.
11. **The VM's address must be on the internal-switch adapter.** The check compares MAC
    addresses, so a VM with no adapter on the switch skips this check, and a guest interface
    without a MAC address gives `could not check`.
12. **The checkpoint's name is configurable.** The task puts the checkpoint name in `xtask.toml`,
    while §12 names it `clean`. The file sets `clean`, and the spec is unchanged.

## Verified on the first real run

On 14 December 2026, after the user signed out and in, Hyper-V accepted this logon and
`cargo xtask vm-setup --check` ran every check against the VM `Win11`. Read-only queries
confirmed the scripts' assumptions:

| Checkpoint | `Get-VMSnapshot` State | `IsSaved` | `InstanceID` | How it was taken |
| --- | --- | --- | --- | --- |
| Automatic Checkpoint - Win11 - (13/12/2026 - 20:23:14) | `Off` | false | `Microsoft:9AD3DDB8-...` | automatically, VM off |
| Clean state | `Saved` | true | `Microsoft:527EBC33-...` | by the user, VM running |
| clean | `Saved` | true | `Microsoft:8C659387-...` | by the user, VM running |

All three have `SnapshotType` `Standard`. The VM's own settings read `IsSaved` false with type
`Microsoft:Hyper-V:System:Realized`; the script keeps only `Microsoft:Hyper-V:Snapshot:*`.

- **`InstanceID`** is `Microsoft:` followed by the checkpoint's ID in upper case, so the
  case-insensitive match on the ID works; the fallback to the name was not needed.
- **The VM query** read the VM `Win11` for the configured `win11` (names match without regard to
  case), its generation, firmware, processors, memory, checkpoints and adapters.
- **The network query** found the internal switch `badwire-test`, the host adapter
  `vEthernet (badwire-test)` by MAC address (`00155D012102` from `Get-VMNetworkAdapter
  -ManagementOS`, `00-15-5D-01-21-02` from `Get-NetAdapter`), and its static address
  192.168.77.1/24. No hidden adapter shares that MAC address.
- **The credential and PowerShell Direct:** `Describe` found `badwire-vm` with an account and a
  password, and `Password` built the `PSCredential` that PowerShell Direct accepted: the VM
  answered with its name and Windows build. The stored-credential path has therefore run. The
  buffer zeroing ran too but cannot be observed from outside.
- **Guest addresses:** the guest reports MAC addresses as `00-15-5D-01-21-01`, which normalises to
  the host's `00155D012101` for the VM's adapter, so the VM-address check can match the adapter
  once one is on the internal switch.


### Still unverified from the first part

- How `Invoke-Command -VMId` reports a wrong password or an account that is not an
  administrator. The check treats an access-denied error there as the VM refusing the account,
  because Hyper-V has already accepted this logon. No credential was changed to test it.
- What a production checkpoint reads in `IsSaved` and `Get-VMSnapshot`'s State.
- `Add-VMNetworkAdapter` on the running VM. Microsoft documents hot add of network adapters for
  Generation 2 VMs, so the instruction does not say to turn the VM off. (The user has since added
  the adapter by hand; how is not recorded here.)
- **Wildcards in printed commands.** The scripts never pass a name to a cmdlet parameter that
  takes wildcards, but the printed instructions use `-Name` and `-VMName`. For a name that
  contains `*`, `?` or `[`, a pasted command could act on other VMs. The instructions could use
  `Get-VM -Id '<guid>' | ...` instead. Still open.

## Second part: `vm-test`

### What was built

- **`cargo xtask vm-test --suite smoke|full|soak [--filter <id>] [--config <path>]`**
  (`xtask/src/vm_test.rs`, the Hyper-V and guest scripts in `xtask/src/vm_actions.rs`). Steps, in
  order, each recorded in `summary.json` under `steps`: `check`, `build`, `restore`, `start`,
  `wait`, `clock`, `copy`, `firewall`, `service`, `run`, `switch`, `collect`, and `watchdog` when
  it fires. `--config` exists so a run can be pointed at a test configuration; the default is
  `xtask.toml`.
- **`cargo xtask vm-build`** runs the release build alone (`xtask/src/vm_build.rs`) and writes
  `target/vm-build/build.log`.
- **`badwire-vmtests`** (`crates/badwire-vmtests`), the binary that runs in the VM. It holds the
  §12 catalog in order, with `implemented` and the suites of each ID, selects by suite and filter,
  runs the implemented tests and writes `results.json` and `junit.xml` to `--out`. Off Windows it
  is a stub that exits 1. It depends only on `serde` and `serde_json` (MIT OR Apache-2.0, already
  in the lock file). xtask depends on it for the catalog and the result types.
- **`vm-setup --check`** has four more checks, all read-only: `Auto checkpoints`, `Default
  Switch`, `Elevation` and `OpenSSH Server`. `vm-setup` without `--check` is now a usage error
  (exit 2), because the setup itself is done by hand.
- **Processes** (`xtask/src/process.rs`): every child of xtask, PowerShell or cargo, runs with a
  time limit, stdin closed and both output streams drained in full up to a size limit.
- **PE reading** (`xtask/src/pe.rs`): the import and delay-import tables of a PE file, read with
  checked arithmetic, so the build can refuse a binary that imports a C runtime DLL.

### Decisions where §12 is silent

1. **Step order: checks and build before the restore.** §12 lists the restore first and the
   build second. The harness runs the setup checks and the build first, so that a VM that is not
   ready or a build that fails leaves the VM exactly as it was. Every refusal before the restore
   ends with "nothing was changed" and the same instructions as `--check` (also in
   `setup-check.txt`).
2. **Warnings do not block.** A warning (processor count, memory, no Default Switch adapter)
   affects timing, not whether the harness works. It is listed under `warnings` in `summary.json`
   and in the one-screen summary. Anything `missing` or `could not check`, and any check skipped
   for want of another, blocks. Because the PowerShell Direct checks need a running VM, `vm-test`
   refuses to restore a VM that is off; that is how "fails cleanly when the VM is off" is met.
3. **Automatic checkpoints are `missing`, not a warning.** With them on, every `Start-VM` creates
   a checkpoint, and the harness starts the VM after each restore. The check fails, and the
   instruction is to turn them off and then take `clean` again (the setting may be part of what
   a restore puts back; unverified). The `start` script refuses too, as a second guard, and a
   restore that reports them on stops the run before `Start-VM`. On the first real runs they
   were off, and the start created no checkpoint. The spec's reference VM now
   says automatic checkpoints are off.
4. **The Default Switch adapter is a warning.** §12 asks for it, but the harness never uses it.
   An adapter counts when its switch ID is the Default Switch's fixed ID
   (`c08cb7b8-9b3c-408e-8e30-5e16a3aeb444`), or failing an ID, when the switch is named
   `Default Switch`.
5. **Elevation is `missing` when the PowerShell Direct session is not elevated.** The tests run
   elevated, and a non-elevated session could not add the firewall rule. The check reports the
   account and whether its token holds the Administrators role (`IsInRole`).
6. **OpenSSH Server is `missing` when the `sshd` service is absent or not running.** T-SAFE-2
   needs it. The instruction installs the capability, sets the service to start automatically
   and starts it.
7. **Restore of a running VM.** `Restore-VMCheckpoint` refuses a running VM. The `restore`
   script finds the VM by ID and exactly one checkpoint whose name equals the configured one
   (otherwise it stops and leaves the VM as it was), then turns the VM off (`Stop-VM -TurnOff`)
   if it is `Running` or `Paused`, and restores the checkpoint. Any other state (`Saving`,
   `Starting`...) fails the run. Turning off is safe, because the restore discards the VM's
   state anyway. Verified on the first real runs: the VM was `Running` before each restore, and
   `Stop-VM -TurnOff` followed by `Restore-VMCheckpoint` worked.
   **The checkpoint is the one that was checked.** The setup check reads one checkpoint's type
   and saved state; the restore can follow up to half an hour later (the build lies between),
   and the watchdog's restore hours later. A checkpoint removed and taken again under the same
   name in between is another checkpoint, which nothing has checked. So the check hands the
   checkpoint's ID to both restores (`vm_setup::checkpoint_id`, the same "exactly one of that
   name" rule as the check), and the script requires the one checkpoint of that name to have
   that ID. If it does not, it stops before `Stop-VM` with "the checkpoint changed since the
   check; the VM was left as it was". A checkpoint whose ID is not a GUID is refused before the
   build. The watchdog therefore leaves a hung VM alone when the checkpoint was replaced during
   the run, and says so; whether it should rather restore the new checkpoint of that name is
   for the user to decide. The comparison itself runs in a Windows test through the real
   PowerShell, on a stand-in for the checkpoint (same ID in another case passes, another ID
   throws); it has not run against Hyper-V.
8. **State after the restore.** `Running` goes on; `Saved` or `Off` gets `Start-VM`; anything else
   fails. Verified on the first real runs: the Standard checkpoint taken of the running VM
   restored to `Saved`, and `Start-VM` resumed it to `Running`.
9. **Waiting for the guest.** After the start, a PowerShell Direct ping is retried every 5 s for
   up to 5 minutes. A guest that never answers fails the run as "PowerShell Direct did not answer
   within 300 s after the restore"; the watchdog does not restore again here, because the VM has
   just been restored.
10. **Guest clock.** The ping opens a PowerShell Direct session and asks the guest for its name,
    build and account first. Then it reads the host's clock just before and just after a second
    call that only returns the guest's UTC time in milliseconds, so neither PowerShell's start,
    the session's setup nor the other queries lie between the two readings. The guest
    read its clock at some moment between them, so the true offset is at most the larger distance
    from the guest's reading to either host reading. That bound, not the estimate from the midpoint,
    must be within the tolerance: a slow round trip cannot hide a guest that is behind. Tolerance is
    2 s, and the harness waits up to 2 minutes (one ping every 5 s) for Hyper-V time synchronisation
    to bring it in. Past that the run fails, saying how far behind or ahead the guest is and naming
    `Get-VMIntegrationService`. It never sets a clock, on the host or in the VM; a test checks that
    no script contains `Set-Date` or `w32tm`.
11. **Where the binaries go.** `C:\badwire-test\bin` and results in `C:\badwire-test\results`,
    both deleted and created again after every restore. One `New-PSSession` copies the files,
    and `Get-FileHash` (SHA-256) on both sides must agree.
12. **Running the tests detached.** One `Invoke-Command` lasting a whole suite would tie the run
    to one PowerShell Direct call, so a hang and a long suite could not be told apart. The
    harness starts `cmd.exe /d /s /v:on /c ""prog" args 1> "out" 2> "err" & echo !errorlevel! >
    "exit""` through `Invoke-CimMethod Win32_Process Create`, so the process belongs to no
    PowerShell session, and records its process ID and creation time. It polls every 10 s
    whether that process (ID and creation time, so a reused ID does not count) still runs, and
    then reads the exit file. Values containing `"`, `%`, `!`, `^`, `&`, `|`, `<`, `>`, `(`,
    `)` or a control character are refused, since cmd would interpret them, and so are
    arguments containing white space, since they are joined unquoted.
13. **The watchdog.** §12: "If the VM stops answering for 60 seconds, the harness restores the
    checkpoint." The short guest calls (ping, poll, read, firewall, launch, stop) have a 60 s
    limit, the copy in and the collection 5 minutes. After the guest has first answered, a call
    that reaches its limit, or calls that keep failing for 60 s after the last good answer, end
    the run: the harness restores the checkpoint (the `watchdog` step, so the VM is not left
    hung) and fails with a reason that starts "the VM stopped answering", naming the call. The
    VM is left as the restore leaves it (`Saved`, as after the restores of the first real runs),
    so the next run needs `Start-VM` first, and the reason says so. The watchdog itself has not
    fired against the real VM. The 10 s poll is the heartbeat while the tests run. A VM
    that stops answering outranks every other failure: if the tests had already failed, or the
    harness was stopping them at the suite limit, the watchdog still restores the VM.
14. **Suite limits.** `badwire-vmtests` gets 15 minutes for `smoke`, 4 hours for `full` or a
    filter, and 3 hours for `soak`. Past the limit the harness stops every process in the VM
    whose path is under `C:\badwire-test\bin` and fails the run.
15. **Exit codes of `badwire-vmtests`.** 0 and 1 are normal (1 means a test failed; the results
    say which). Anything else, such as `-1073741819` (an access violation), is a crash; no exit
    code at all means it or its `cmd.exe` was killed. Both fail the `run` step, and every test
    without a result is reported as `error`. **The run fails whenever a step failed**, even if
    `results.json` says every test passed (a crash on the way out, or a collection that failed
    after copying the results). **Exit code 1 must agree with the results.** `badwire-vmtests`
    writes `results.json` first and `junit.xml` second, and exits with 1 if either write fails;
    so it can exit with 1 after writing results in which every test passed. The harness
    therefore fails the run when the exit code is 1 and `results.json` holds no failed or
    errored test, with the reason "badwire-vmtests exited with 1, but vm/results.json holds no
    failed or errored test: ...". It compares the guest's own results, before the host's part
    of a test is merged in, since a failure on the host does not explain an exit code in the
    guest. The `run` step still reads `ok` in that case (the results arrive only with the
    collection); the run's `reason` carries the failure.
16. **Results that are missing or malformed.** If `results.json` is absent, unreadable or of
    another schema version, every selected test is `error` with the reason and the exit code of
    `badwire-vmtests`. A test that was selected but has no entry is `error` too; an entry for an
    ID that was not selected is ignored. An implemented test that the guest reports `skipped`
    is `error`, so it cannot merge into a pass with the host's part. Artefact paths from the
    guest must be relative and stay inside its results folder (no `..`, `.`, empty part, drive
    or UNC path), or the test is `error`; `results.json` over 16 MiB is not read.
17. **Step 3 is skipped**, with a detail saying why, until `badwired` and `badwire doctor` exist.
18. **Results folder.** `target/vm-results/<UTC time>/`, named `YYYY-MM-DDTHH-MM-SSZ` (no `:`,
    which Windows forbids in names), with `-2`, `-3`... if two runs start in one second. It holds
    `summary.json`, `junit.xml` (the guest's tests plus the host part), `harness.log` (every
    line the run printed), `powershell.log` (every PowerShell call: its name, time limit, time
    taken, result and its stderr, also on success and on timeout), `setup-check.txt`,
    `build.log` (cargo's output and each binary's imports), `host/` (the host part's probe
    output) and `vm/` (everything copied back, including `eventlog.json`). The Event Log
    excerpt starts 5 minutes before the restore or before the guest's first clock reading,
    whichever is earlier, because the restored guest logs on its checkpoint's clock until it is
    synchronised, and filtering by the host's time alone would drop exactly those events.
19. **`latest`.** A directory junction made with `New-Item -ItemType Junction`, which needs
    neither administrator rights nor developer mode (a symbolic link needs one of them). If the
    junction cannot be made, `latest` is a copy of the run folder. An old `latest` is removed
    as a link (never following it into the run it points at); a test checks that Rust's
    `is_symlink()` is true for a junction, which it is on this host. On the first real runs
    `latest` was made as a junction.
    **When `latest` shows which run.** A run removes `latest` as soon as it has its folder,
    before the setup checks and so before anything touches the VM, and makes it again at the
    very end, after `junit.xml` and `summary.json` are written. So during a run, and after one
    that was interrupted (Ctrl-C, a crash, a restart of the host), there is no `latest`; before
    this change it stayed on the previous run, which could be an older passing one. A run that
    ends before it has a folder (nothing implemented, `xtask.toml` unusable, the folder cannot
    be made), or whose `junit.xml` or `summary.json` cannot be written, removes `latest` and
    fails. If `latest` cannot be made (neither junction nor copy), whatever is there, an older
    link or part of a copy, is removed, and the run ends with "there is no latest". The message
    reports what was done, not what was tried: only if that removal fails too, or the removal
    at the start fails and the end cannot replace it, does `latest` still show an older run,
    and then the run says "latest is STALE: ... do not read it as this run's result", at the
    start and as the last line of its output. The failures are injected in tier 1 tests; none
    was provoked on a real file system. `latest` can show another run in two more cases. A
    usage error (exit 2) leaves `latest` alone, because nothing ran. And two runs at once
    (decision 22: there is no lock) each remove and make `latest`, so while the later one is
    still running, or after it was interrupted, `latest` can be the earlier one's.
20. **`summary.json` keys** are fixed in §12 and AGENTS.md: `schema_version`, `suite`, `filter`,
    `started_at`, `ended_at`, `duration_s`, `result`, `reason`, `windows_build`, `vm` (`name`,
    `checkpoint`), `warnings`, `steps[]` (`name`, `result`, `duration_s`, `detail`), `tests[]`
    (`id`, `result`, `duration_s`, `message`, `artefacts`), `artefacts`. Every selected test
    appears, in catalog order; one that is not implemented is `skipped`, and does not fail the
    run.
21. **Selection.** A filter is a catalog ID or a prefix of one ending at a hyphen, compared
    without regard to case, made of letters, digits and hyphens, at most 32 characters. With no
    `--suite` it selects from the whole catalog. A selection with nothing implemented exits 1
    before the build, so an empty run cannot pass.
22. **No retries yet.** §12's flake policy is not applied automatically; a failure is reported
    once. **No lock** stops two runs at once on one VM; a second run would restore the VM under
    the first. Both are open.
23. **The release build.** `cargo build --release --locked --target x86_64-pc-windows-msvc
    --target-dir target/vm-build -p badwire-probe -p badwire-vmtests` with
    `CARGO_ENCODED_RUSTFLAGS=-Ctarget-feature=+crt-static`. Giving `--target` means the flag
    reaches only the target's code, not build scripts or proc macros, and the separate target
    folder keeps the developer's and CI's builds untouched. `CARGO_ENCODED_RUSTFLAGS` takes
    precedence over a `RUSTFLAGS` in the caller's environment. After the build, each binary's
    import table is read, and any C runtime DLL (`vcruntime*`, `msvcp*`, `msvcr*`, `ucrtbase`,
    `api-ms-win-crt-*`, `concrt*`, `vccorlib*`) fails the build.

### The timeout and the process tree

The first part ended only `powershell.exe` on a timeout. A Job Object with kill-on-close is the
complete fix, but the standard library has no API for it, xtask forbids `unsafe`, and the crates
that wrap it assign the process after it is created, which leaves the same gap for anything it
starts at once. Instead, on a timeout xtask:

1. kills the root process through its `Child` handle, which xtask keeps open, so the root's
   process ID cannot be reused while the next step runs;
2. runs a short PowerShell script (30 s limit) that lists `Win32_Process` once and walks it
   from the root's ID, breadth first. It takes a listed process as a descendant, and looks at
   that process's children, only if the process was created no earlier than its parent and,
   after the listing, a handle opened on the process that holds its ID shows the listed
   creation time (within 1 ms; the listing rounds to microseconds). The handle stays open until
   the script ends, so the ID cannot be reused meanwhile, and each process is ended through its
   handle (`Process.Kill()`), never by ID;
3. waits up to 5 s for the output pipes to close, and reports "still holds its output open" if a
   descendant keeps them open, rather than returning partial output as complete.

**What a reused process ID can and cannot do.** The first version followed any process whose
parent ID was in the tree and that was created after that parent's recorded creation time. If a
tree member ended and an unrelated process took its ID and started a child, that child passed
both tests and was stopped; and `Stop-Process -Id` could hit whichever process held a found ID
by then. Now a process that passed the handle check has held its ID from its creation until
after the listing, so a listed process that names it as parent and is no older is its child;
and a process that took over an ID is refused, with everything below it, because its creation
time differs. Three Windows tests cover it: the walk run by the real PowerShell over made-up
listings (the reuse case, an ended parent, older processes with a reused parent ID); the handle
check against a real `ping.exe` (refused with another creation time, held and ended with its
own, and the `Process` object does keep its handle open after `Handle` is read, which the test
reads from the object's private `haveProcessHandle` field); and the test below.

Still not guaranteed:

- The root has ended when the script runs, so its creation time is not read but taken as one
  second before xtask started it (creation times come from a coarser clock than Rust's
  `SystemTime`). xtask's open `Child` handle reserves the root's ID from the start, but a
  process created within that one second by an earlier holder of that ID, and still running,
  would be taken for a child and ended.
- A process that a descendant creates after the listing escapes; a process whose parent has
  already ended is orphaned and not found; and a process that xtask's account may not open with
  full access is neither ended nor followed.
- A step of the wall clock between two creations can hide a descendant.
- That a listed creation time and the one read through a handle agree within 1 ms was observed
  on this host only (6 ticks, 0.6 µs, apart).

The walk's own error output is discarded, so `powershell.log` does not show whether it
succeeded. A Windows test starts PowerShell, which starts `ping -n 120` and records its process
ID, times the run out after 15 s, and checks that the `ping` is gone; it passes.

Ctrl-C is not handled. Every child runs with `CREATE_NO_WINDOW` (its own hidden console, so a
script cannot change the caller's code page), so a Ctrl-C in the developer's console reaches only
xtask, which ends without running the tree kill. A PowerShell call that was restoring or copying,
or the cargo build, keeps running in the background. Handling it needs a console control handler
(`unsafe`, or a new dependency such as `ctrlc`) or a Job Object; neither was added. Until then,
after a Ctrl-C, check `Get-VM` before running again.

### The smoke test: T-SMOKE-1

§12's catalog had no test that runs without the driver, so T-SMOKE-1 was added to it. It has two
parts, merged into one result (the worse of the two, with both messages and both sets of
artefacts):

- **Loopback, in the VM** (`badwire-vmtests`): `badwire-probe echo` on `127.0.0.1:0` for 15 s;
  `tcp` for 2 s (passes with no reset); `connect` 10 times at 20 per second (all succeed); `udp`
  receiver and sender, 1000 packets at 1000 per second (no loss, no duplicates, p99 one-way delay
  at most 100 ms); the echo server reports at least 11 connections.
- **Across the internal switch, host to VM** (the harness): the VM runs `badwire-probe echo` on
  the VM's test address, port 0, for 30 s, started detached; the harness reads its `listening on`
  line from the guest's stderr file (30 s limit), then runs on the host only clients:
  `connect` 10 times and `tcp` for 3 s against that address. Afterwards the echo server's report
  must show at least 11 connections.

Firewall design (the spec is silent):

- The host never listens and never changes a network or firewall setting. Outbound connections
  are allowed by the default Windows firewall policy, and a client raises no prompt. The host
  runs the statically built `badwire-probe.exe` from `target/vm-build`.
- The VM's test adapter has no gateway, so Windows puts it in the Public profile (on the first
  real runs both of the guest's network profiles were Public), where inbound connections are
  blocked. After each restore the harness adds one rule in the VM,
  `badwire-test-probe-from-host`: inbound, allow, TCP, program
  `C:\badwire-test\bin\badwire-probe.exe`, local address the VM's test address, remote address
  the host's, every profile. A rule of that name is removed first. Nothing depends on a rule in
  the checkpoint, and the restore removes it again. The step records the guest's connection
  profiles.
- UDP across the switch is not tested yet; the rule is TCP only.

### Verified on this host (14 December 2026)

Before the first real runs, without touching the VM:

- `badwire-vmtests --suite smoke` ran on the host and passed T-SMOKE-1's loopback part in 15.5 s:
  `tcp` 132,873 frames, p50 0.055 ms, p99 0.133 ms; `connect` 10 of 10; `udp` 1000 of 1000, none
  reordered, p99 0.043 ms; `echo` 11 connections.
- `cargo xtask vm-build` built both binaries in about 19 s. Their imports, by xtask's reader and
  by `dumpbin /dependents`, agree: `badwire-probe.exe` imports `kernel32.dll`, `ws2_32.dll`,
  `ntdll.dll` and `api-ms-win-core-synch-l1-2-0.dll`; `badwire-vmtests.exe` imports
  `KERNEL32.dll`, `ntdll.dll` and `api-ms-win-core-synch-l1-2-0.dll`. No C runtime DLL. The
  default debug build of `badwire-probe.exe` imports `VCRUNTIME140.dll` and `api-ms-win-crt-*`,
  which the reader reports as C runtime DLLs. With `RUSTFLAGS=-Ctarget-feature=-crt-static` in the
  environment, the build still used `+crt-static`.
- `cargo xtask vm-test --suite smoke --config <file naming a VM that does not exist>` refused in
  7 s with exit 1, wrote `summary.json`, `junit.xml`, `harness.log`, `powershell.log` (four calls,
  each with its stderr) and `setup-check.txt`, and made `latest` a junction. Run again after
  the review fixes: the same, and the junction call is in `powershell.log` too. Then
  `vm-test --filter T-DRV-1` exited 1 with "nothing to run" and removed `latest`, leaving the
  run folders. The real `xtask.toml` was never used with `vm-test`.
- The process-tree test and the junction test pass on this host.
- The `ping` script, run three times against the running `Win11` through the real runner (a
  read-only query; nothing in the VM changed, nothing restored): Windows build 26300, session
  elevated, the bracketed clock call took 24-38 ms, the guest's clock was 19-26 ms behind (at
  most 43 ms counting the round trip), while each whole call took 2.3-2.9 s. So the bound is
  far inside the 2 s tolerance, and bracketing the whole call, as the first version did, would
  have spent most of the tolerance on PowerShell's start and the session's setup.
- `cargo xtask vm-setup --check` against `Win11` (read-only) at the end of the second part: see
  the next section.

The healthy path of `vm-test` (restore, start, wait, clock, copy, firewall, launch and poll, the
switch part, collect, `latest`) has since run against the real VM: see "First real runs". Its
failure paths (a restore that fails or times out, a guest that never answers, a clock that
stays off, a copy that differs, the suite limit, the watchdog, a failed collection) have run
only against the fake runner: the 55 tier 1 tests in `xtask/src/vm_test/tests.rs` cover the
healthy run and every failure mode above. Every script parses in the real Windows PowerShell
and runs only allowed commands.

### `--check` on 14 December 2026

Run twice while the user was still setting the VM up; both runs only read.

- With the VM off: 9 ok, 2 warnings (16 virtual processors; 8192 MB with dynamic memory on),
  2 missing (no checkpoint `clean`; automatic checkpoints on), and the four checks that need
  PowerShell Direct skipped. The adapter on `badwire-test` was found.
- With the VM running, at the end of the second part: 12 ok, 2 warnings (as above), 3 missing
  (no checkpoint `clean`; automatic checkpoints on; the VM has no 192.168.77.2/24 yet, only a
  link-local address on the test adapter and a Default Switch address). The new guest checks ran
  for real: `Elevation` ok (the session of `DESKTOP-LS4Q1FE\User` runs elevated), `OpenSSH
  Server` ok (`sshd` running, start type Automatic), `Default Switch` ok (adapter `Network
  Adapter`), PowerShell Direct answered with Windows build 26300.

### First real runs (14 December 2026)

The smoke suite (`cargo xtask vm-test --suite smoke`) ran twice in a row against the real VM
and passed both times, in about 96 s each. The harness was at commit 74b39d5. The VM: Windows
build 26300, 16 virtual processors and dynamic memory on, hence two setup warnings. This meets
"the smoke suite passes twice in a row" of task M0-08.

Everything changed after 74b39d5 has **not** run against the VM: the checkpoint ID that the
restore now requires, the removal of `latest` at the start of a run, the exit-code rule of
decision 15, and the reworked process-tree kill.

Observed, on both runs unless a pair of values is given:

- **Check.** The setup checks gave the two warnings above and the run went on, which it does
  only when every other check is ok.
- **Restore.** The VM was `Running` before each restore; `Stop-VM -TurnOff` followed by
  `Restore-VMCheckpoint` worked. The Standard checkpoint taken of the running VM restored to
  state `Saved`.
- **Start.** `Start-VM` resumed the VM from `Saved` to `Running`. With automatic checkpoints
  off, the start created no checkpoint.
- **PowerShell Direct** answered after the start, from an elevated session.
- **Guest clock.** -7 ms and 2 ms from the host's, at most 19 ms and 14 ms counting the round
  trip of the call: far inside the 2 s tolerance on the readings the `clock` step reports.
- **Copy in.** 2 files copied to `C:\badwire-test\bin`, SHA-256 equal on both sides.
- **Firewall.** The guest rule `badwire-test-probe-from-host` admitted the host: `connect`
  succeeded 10 of 10 times from 192.168.77.1 to 192.168.77.2, so no block rule took precedence
  over it. Both of the guest's network profiles were Public.
- **Detached run.** `badwire-vmtests` started detached in the guest, ran to the end and exited
  with 0. The harness starts it in one PowerShell Direct call and polls it in later ones, and
  reads the exit code from the file the `cmd.exe` wrapper writes; so the process outlived the
  call that started it and the wrapper wrote that file.
- **T-SMOKE-1** passed in about 52.5 s. A pass needs both parts: loopback in the VM, and
  `connect` and `tcp` from the host across the internal switch.
- **Collection.** 19 files copied to `vm/`, and 11 Event Log entries since the restore. A
  passing test is read from `vm/results.json`, so `Copy-Item -FromSession` put the guest's
  results folder at `vm/` and not at `vm/results/`.
- **`latest`** was created as a junction.

### Still unverified after the first real runs

Not observed on those runs:

- **Any failure path against the real VM:** a restore that fails or times out, a timeout of
  any call, and the watchdog (a VM that stops answering is restored and the run fails).
- **A run with the VM off beforehand.** The tier 1 tests say it refuses and changes nothing.
- **Ctrl-C** during a run (see "The timeout and the process tree").
- How long PowerShell Direct takes to answer after the start, and how long time
  synchronisation takes after a resume: the runs recorded offsets, not these durations.
- Whether the detached `badwire-vmtests` runs elevated. The session that starts it is
  elevated; nothing in T-SMOKE-1 needs elevation, so the test passing does not show it. The
  driver tests and the service will need it.
- That the host's `connect` and `tcp` raise no prompt on the host. None was reported, and none
  is expected for outbound connections, but nobody watched for one.
- Whether `Restore-VMCheckpoint` puts back `AutomaticCheckpointsEnabled` as it was at the
  checkpoint (see "Open questions"). The runs show only that it was off after the restore.
- The Event Log excerpt when the guest wakes with a clock far behind the host's: on these runs
  the two clocks were milliseconds apart at the first reading.

### Open questions

- **Hosted CI.** §12 (Hosted CI) says that if WinDivert loads on a hosted runner, "the smoke
  suite also runs there". The smoke suite is now T-SMOKE-1, which needs the Hyper-V VM and the
  internal switch, so it cannot run on a hosted runner as it is. Task M0-10 must decide what
  runs there (for example the loopback part alone, or the driver tests when they exist).
- **Ctrl-C** leaves PowerShell and cargo children running (see "The timeout and the process
  tree").
- `latest` is made through a second recorder, so the junction call appears in
  `powershell.log` numbered from 1 again.
- **A stale `latest` and the exit code.** When `latest` can be neither made nor removed, the
  run says "latest is STALE" but its result and exit code stay what the tests gave: a passing
  run still exits 0 while `latest/summary.json` is an older run's. §12 does not say whether
  such a run should fail. Failing it would mean changing a `summary.json` that is already
  written, or an exit code that disagrees with it. Left as it is until decided.
- **AGENTS.md says "`latest/` is the last"** run. Since `latest` is removed when a run starts,
  that holds only once a run has finished: during a run, and after an interrupted one, there
  is no `latest`. §12 now says so; AGENTS.md was not edited (outside this task's files).
- **`badwire-vmtests` exits with 1 both for a failed test and for results it could not
  write.** The harness now tells the two apart from `results.json` (decision 15). A separate
  exit code for "could not write the results" would say it directly.

- Retries under §12's flake policy, and a lock against two runs on one VM.
- OpenSSH Server's own firewall rule for T-SAFE-2, which `--check` does not inspect.
- Whether `Restore-VMCheckpoint` puts back `AutomaticCheckpointsEnabled` as it was at the
  checkpoint. The instruction says to take the checkpoint again after turning them off, so
  either way the setting holds.
- The guest's firewall may hold a block rule for `badwire-probe.exe` if anyone ever ran it
  interactively in the VM before the checkpoint; block rules win over allow rules.
