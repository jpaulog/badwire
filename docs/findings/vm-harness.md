# Hyper-V harness: decisions and open questions (task M0-08, first part)

The first part of task M0-08 built `xtask.toml` and `cargo xtask vm-setup --check`. It did not
build `vm-test`. This file records where §12 is silent and what the check decided. It also lists
what could not be verified on the development host, because Hyper-V refused this session's logon.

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
- `cargo xtask vm-setup --check` runs 13 checks. Each ends as `ok`, `warning`, `missing`,
  `could not check` or `skipped`. Every outcome except `ok` and `skipped` carries one instruction
  line. A skipped check names the check it waits for, and that check carries the instruction. The
  run exits 0 when every check is `ok` or `warning`, and 1 otherwise, including when `xtask.toml`
  cannot be used. `vm-setup` without `--check` and `vm-test` still exit 2 with "not implemented
  yet".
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

## Not verified yet

- The VM-address check against a real adapter on the internal switch: the VM has none yet.
- What a production checkpoint reads in `IsSaved` and `Get-VMSnapshot`'s State.
- How `Invoke-Command -VMId` reports a wrong password or an account that is not an
  administrator. The check treats an access-denied error there as the VM refusing the account,
  because Hyper-V has already accepted this logon. No credential was changed to test it.
- `Add-VMNetworkAdapter` on the running VM. Microsoft documents hot add of network adapters for
  Generation 2 VMs, so the instruction no longer says to turn the VM off; it was not run here.

## Open questions for the rest of M0-08

- **The VM's state after a restore.** §12 says a restore of the `clean` checkpoint "returns a
  running machine in seconds". Microsoft's documentation implies that applying a standard
  checkpoint resumes the saved running state, but does not say so outright. `vm-test` should
  check the VM's state after `Restore-VMCheckpoint`, and call `Start-VM` if it is `Saved` or
  `Off`, before it waits for PowerShell Direct. A good checkpoint records state `Saved`, which
  suggests the VM comes back saved and needs `Start-VM`. Confirm this on the host.
- **Descendant processes on a timeout.** When a call passes its time limit, only
  `powershell.exe` is ended, not processes it started, such as `csc.exe` from `Add-Type`. Reading
  their output is bounded, so `--check` cannot hang, but a descendant may keep running. A Windows
  Job Object with kill-on-close is the full fix; `vm-test`, which starts longer-lived processes,
  should build it.
- **Wildcards in printed commands.** The scripts never pass a name to a cmdlet parameter that
  takes wildcards, but the printed instructions use `-Name` and `-VMName`. For a name that
  contains `*`, `?` or `[`, a pasted command could act on other VMs. The instructions could use
  `Get-VM -Id '<guid>' | ...` instead.
- **Further reference-VM checks.** §12 also asks for a second adapter on the Default Switch and for
  OpenSSH Server in the VM, which the protected-port test T-SAFE-2 uses (§10, protected ports).
  `--check` does not verify either yet. PowerShell Direct runs over VMBus, so the protected-port
  exemptions do not affect the harness's own control channel.
