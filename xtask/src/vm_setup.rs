// SPDX-License-Identifier: MIT OR Apache-2.0
//! `cargo xtask vm-setup --check`: reports whether the Hyper-V test VM of section 12 is ready,
//! and changes nothing.
//!
//! Each check ends as ok, warning, missing, could not check, or skipped. Every warning, missing
//! and could-not-check outcome carries one line that tells the user what to do. A check that
//! depends on one that did not pass is skipped with the reason and no instruction, so one
//! problem is reported once; the one skip with an instruction is PowerShell Direct on a VM that
//! is not running, because no earlier check failed.
//!
//! `--check` never starts, stops, restores, checkpoints or changes the VM, never changes a host
//! network setting, and never prints, logs or stores the credential's password.

use std::fmt;
use std::fmt::Write as _;

use crate::config::{Config, Ipv4Prefix};
use crate::powershell::{CallError, RunError, Runner, call, first_line, quote};
use crate::vm_scripts::{
    self, AccessReport, AdapterInfo, AddressInfo, CredentialReport, DirectReport, ERROR_NOT_FOUND,
    HYPER_V_ADMINISTRATORS_SID, NetworkReport, VmInfo, VmReport,
};

/// Startup memory of the reference VM: 8 GB, as Hyper-V counts it (8192 MB).
const REFERENCE_MEMORY_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Virtual processors of the reference VM.
const REFERENCE_PROCESSORS: u32 = 4;

/// The checks, in the order they are reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Check {
    /// The Hyper-V module is present and this logon may use it.
    HyperV,
    /// Exactly one VM has the configured name.
    Vm,
    /// The VM is Generation 2.
    Generation,
    /// Secure Boot is on.
    SecureBoot,
    /// The VM has 4 virtual processors.
    Processors,
    /// The VM has 8 GB of startup memory and dynamic memory off.
    Memory,
    /// The checkpoint exists, is Standard and holds the running VM.
    Checkpoint,
    /// Automatic checkpoints are off, so starting the VM takes no checkpoint.
    AutomaticCheckpoints,
    /// The VM has an adapter on the Hyper-V Default Switch.
    DefaultSwitch,
    /// The switch exists and is Internal.
    Switch,
    /// The VM has an adapter on the switch.
    VmAdapter,
    /// The host's adapter on the switch has the configured static address.
    HostAddress,
    /// The credential exists in Windows Credential Manager.
    Credential,
    /// PowerShell Direct answers with the credential.
    PowerShellDirect,
    /// The PowerShell Direct session runs elevated.
    Elevation,
    /// The VM has the configured static address.
    VmAddress,
    /// OpenSSH Server is installed and running in the VM.
    OpenSsh,
}

impl Check {
    /// The check's label in the report.
    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::HyperV => "Hyper-V access",
            Self::Vm => "VM",
            Self::Generation => "Generation",
            Self::SecureBoot => "Secure Boot",
            Self::Processors => "Processors",
            Self::Memory => "Memory",
            Self::Checkpoint => "Checkpoint",
            Self::AutomaticCheckpoints => "Auto checkpoints",
            Self::DefaultSwitch => "Default Switch",
            Self::Switch => "Switch",
            Self::VmAdapter => "VM adapter",
            Self::HostAddress => "Host address",
            Self::Credential => "Credential",
            Self::PowerShellDirect => "PowerShell Direct",
            Self::Elevation => "Elevation",
            Self::VmAddress => "VM address",
            Self::OpenSsh => "OpenSSH Server",
        }
    }
}

/// How a check ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    /// As section 12 and `xtask.toml` require.
    Ok,
    /// Differs from the reference VM of section 12 in a way the harness can work with.
    Warning,
    /// Absent or wrong; the harness cannot work until it is fixed.
    Missing,
    /// The check ran but could not reach a verdict.
    CouldNotCheck,
    /// Not run, because a check it needs did not pass.
    Skipped,
}

impl Status {
    /// The label in the report.
    fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warning => "warning",
            Self::Missing => "missing",
            Self::CouldNotCheck => "could not check",
            Self::Skipped => "skipped",
        }
    }

    /// True if the run can exit 0 with this outcome.
    fn passes(self) -> bool {
        matches!(self, Self::Ok | Self::Warning)
    }
}

/// The result of one check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Outcome {
    /// Which check.
    pub(crate) check: Check,
    /// How it ended.
    pub(crate) status: Status,
    /// What was found.
    pub(crate) detail: String,
    /// What the user should do; `None` for ok, and for a check skipped because another failed.
    pub(crate) instruction: Option<String>,
}

impl Outcome {
    fn ok(check: Check, detail: impl Into<String>) -> Self {
        Self { check, status: Status::Ok, detail: detail.into(), instruction: None }
    }

    fn not_ok(
        check: Check,
        status: Status,
        detail: impl Into<String>,
        instruction: impl Into<String>,
    ) -> Self {
        Self { check, status, detail: detail.into(), instruction: Some(instruction.into()) }
    }

    /// A check not run because one it needs did not pass. That check carries the instruction.
    fn skipped(check: Check, reason: impl Into<String>) -> Self {
        Self { check, status: Status::Skipped, detail: reason.into(), instruction: None }
    }
}

/// All outcomes of one `--check` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Report {
    /// The outcomes, in report order.
    pub(crate) outcomes: Vec<Outcome>,
    /// The VM, when exactly one has the configured name.
    pub(crate) vm: Option<VmInfo>,
}

impl Report {
    /// True when every check is ok or a warning.
    pub(crate) fn passed(&self) -> bool {
        self.outcomes.iter().all(|outcome| outcome.status.passes())
    }

    /// The outcome of `check`, if it was reported.
    #[cfg(test)]
    pub(crate) fn get(&self, check: Check) -> Option<&Outcome> {
        self.outcomes.iter().find(|outcome| outcome.check == check)
    }

    /// The report as printed, settings line first and summary last.
    pub(crate) fn render(&self, config: &Config) -> String {
        let mut text = format!(
            "vm-setup --check: VM {}, checkpoint {}, switch {}, host {}, VM {}, credential {} \
             (from xtask.toml)\n\n",
            quote(&config.vm.name),
            quote(&config.vm.checkpoint),
            quote(&config.network.switch),
            config.network.host_address,
            config.network.vm_address,
            quote(&config.vm.credential),
        );
        for outcome in &self.outcomes {
            let _ = writeln!(
                text,
                "{:<16} {:<18} {}",
                outcome.status.label(),
                outcome.check.title(),
                printable(&outcome.detail)
            );
            if let Some(instruction) = &outcome.instruction {
                let _ = writeln!(text, "{:<16} {:<18} -> {}", "", "", printable(instruction));
            }
        }
        let count = |status: Status| {
            self.outcomes.iter().filter(|outcome| outcome.status == status).count()
        };
        let _ = write!(
            text,
            "\n{} ok, {} warning, {} missing, {} could not check, {} skipped. Nothing was changed.",
            count(Status::Ok),
            count(Status::Warning),
            count(Status::Missing),
            count(Status::CouldNotCheck),
            count(Status::Skipped),
        );
        text
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Runs every check against the host through `runner`.
pub(crate) fn check(runner: &dyn Runner, config: &Config) -> Report {
    let mut outcomes = Vec::new();

    // Hyper-V access gates every Hyper-V query.
    let access = check_access(runner);
    let hyper_v_ok = access.status == Status::Ok;
    outcomes.push(access);

    // The VM and what is read with it.
    let vm = if hyper_v_ok {
        let (vm_outcomes, vm) = check_vm(runner, config);
        outcomes.extend(vm_outcomes);
        vm
    } else {
        for check in [
            Check::Vm,
            Check::Generation,
            Check::SecureBoot,
            Check::Processors,
            Check::Memory,
            Check::Checkpoint,
            Check::AutomaticCheckpoints,
            Check::DefaultSwitch,
        ] {
            outcomes.push(needs_hyper_v(check));
        }
        None
    };

    // The switch, the VM's adapter on it and the host's address.
    if hyper_v_ok {
        outcomes.extend(check_network(runner, config, vm.as_ref()));
    } else {
        for check in [Check::Switch, Check::VmAdapter, Check::HostAddress] {
            outcomes.push(needs_hyper_v(check));
        }
    }

    // The credential needs no Hyper-V access.
    let credential = check_credential(runner, config);
    let credential_ok = credential.status == Status::Ok;
    outcomes.push(credential);

    // PowerShell Direct, and the address inside the VM.
    outcomes.extend(check_direct(runner, config, hyper_v_ok, vm.as_ref(), credential_ok));

    Report { outcomes, vm }
}

/// The outcome of a Hyper-V check skipped because Hyper-V access failed.
fn needs_hyper_v(check: Check) -> Outcome {
    Outcome::skipped(check, "needs Hyper-V access, which is not available")
}

/// The instruction for a logon that Hyper-V refuses.
fn access_instruction(report: Option<&AccessReport>) -> String {
    let fallback = format!(
        "Make sure your account is a member of Hyper-V Administrators ({HYPER_V_ADMINISTRATORS_SID}), \
         then sign out of Windows and sign in again: a new group membership takes effect only at \
         sign-in."
    );
    let Some(report) = report else { return fallback };
    match (report.listed_member, report.token_has_group) {
        (Some(true), false) => String::from(
            "You are a member of Hyper-V Administrators, but this logon started before you were \
             added. Sign out of Windows and sign in again (a new group membership takes effect \
             only at sign-in), then run this check again.",
        ),
        (Some(false), false) => format!(
            "Ask an administrator to run, in an elevated PowerShell: Add-LocalGroupMember -SID \
             '{HYPER_V_ADMINISTRATORS_SID}' -Member {}. Then sign out of Windows and sign in again: \
             a new group membership takes effect only at sign-in.",
            quote(&report.user)
        ),
        (_, true) => String::from(
            "Your logon carries Hyper-V Administrators and Hyper-V still refused it. Check that the \
             Hyper-V Virtual Machine Management service (vmms) runs and that no policy removes \
             the group's rights, then run this check again.",
        ),
        (None, false) => fallback,
    }
}

/// Turns a failed call into an outcome for `check`.
fn call_failure(check: Check, what: &str, error: &CallError) -> Outcome {
    let hyper_v = check != Check::Credential;
    match error {
        CallError::Script(script) if script.access_denied && hyper_v => Outcome::not_ok(
            check,
            Status::Missing,
            format!("Hyper-V refused {what}: {}", first_line(&script.message)),
            access_instruction(None),
        ),
        CallError::Script(script) if script.access_denied => Outcome::not_ok(
            check,
            Status::CouldNotCheck,
            format!("{what} was refused: {}", first_line(&script.message)),
            "Run this check from your own Windows session, not as another user or service, \
             then run it again.",
        ),
        CallError::Run(RunError::NotWindows) => Outcome::not_ok(
            check,
            Status::CouldNotCheck,
            "Hyper-V and PowerShell need a Windows host",
            "Run cargo xtask vm-setup --check on the Windows development machine.",
        ),
        CallError::Run(RunError::TimedOut { after }) => Outcome::not_ok(
            check,
            Status::CouldNotCheck,
            format!("{what} gave no answer within {} s and was ended", after.as_secs()),
            if hyper_v {
                "Check that the Hyper-V Virtual Machine Management service (vmms) responds \
                 (Get-Service vmms), then run this check again."
            } else {
                "Run this check again; if it repeats, check that Windows PowerShell 5.1 starts \
                 promptly (powershell.exe -NoProfile -Command 1)."
            },
        ),
        CallError::Run(error) => Outcome::not_ok(
            check,
            Status::CouldNotCheck,
            format!("{what} could not run: {error}"),
            "Check that Windows PowerShell 5.1 runs on this host \
             (powershell.exe -NoProfile -Command 1), then run this check again.",
        ),
        CallError::Script(script) => Outcome::not_ok(
            check,
            Status::CouldNotCheck,
            format!("{what} failed: {}", first_line(&script.message)),
            "Fix the error above, then run this check again.",
        ),
        CallError::Malformed { .. } => Outcome::not_ok(
            check,
            Status::CouldNotCheck,
            format!("{what}: {error}"),
            "Run this check again; if it repeats, report it as a harness bug with this output.",
        ),
    }
}

/// Whether the Hyper-V module is present and this logon may use it.
fn check_access(runner: &dyn Runner) -> Outcome {
    let report: AccessReport = match call(runner, &vm_scripts::access()) {
        Ok(report) => report,
        Err(error) => return call_failure(Check::HyperV, "the Hyper-V access query", &error),
    };
    if !report.module_present {
        return Outcome::not_ok(
            Check::HyperV,
            Status::Missing,
            "the Hyper-V PowerShell module is not installed",
            "Turn on Hyper-V with its management tools: in an elevated PowerShell run \
             Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All, then \
             restart Windows.",
        );
    }
    match report.probe.as_str() {
        "ok" => {
            let how = if report.token_has_group {
                "as a member of Hyper-V Administrators"
            } else if report.elevated {
                "as an elevated administrator"
            } else {
                "through a grant other than Hyper-V Administrators"
            };
            Outcome::ok(
                Check::HyperV,
                format!("the Hyper-V module is present and {} may use it {how}", report.user),
            )
        }
        "access_denied" => {
            let membership = match (report.listed_member, report.token_has_group) {
                (Some(true), false) => {
                    "is listed in Hyper-V Administrators, but this logon's token does not carry \
                     the group yet"
                }
                (_, true) => {
                    "carries Hyper-V Administrators in this logon's token, perhaps through a \
                     nested group"
                }
                (Some(false), false) => "is not a member of Hyper-V Administrators",
                (None, false) => {
                    "does not carry Hyper-V Administrators (the member list could not be read)"
                }
            };
            Outcome::not_ok(
                Check::HyperV,
                Status::Missing,
                format!("Hyper-V refused this logon: {} {membership}", report.user),
                access_instruction(Some(&report)),
            )
        }
        _ => {
            let message = report.probe_error.as_deref().map(first_line).unwrap_or("no message");
            match report.vmms.as_deref() {
                Some("Running") => Outcome::not_ok(
                    Check::HyperV,
                    Status::CouldNotCheck,
                    format!("Get-VMHost failed: {message}"),
                    "Fix the error above, then run this check again.",
                ),
                Some(state) => Outcome::not_ok(
                    Check::HyperV,
                    Status::Missing,
                    format!(
                        "the Hyper-V Virtual Machine Management service (vmms) is {state}: \
                         {message}"
                    ),
                    "Start it in an elevated PowerShell (Start-Service vmms), or restart \
                     Windows, then run this check again.",
                ),
                None => Outcome::not_ok(
                    Check::HyperV,
                    Status::Missing,
                    format!("the Hyper-V service (vmms) does not exist: {message}"),
                    "Turn on Hyper-V: in an elevated PowerShell run Enable-WindowsOptionalFeature \
                     -Online -FeatureName Microsoft-Hyper-V-All, then restart Windows.",
                ),
            }
        }
    }
}

/// The VM checks. Returns their outcomes and the VM, if exactly one was found.
fn check_vm(runner: &dyn Runner, config: &Config) -> (Vec<Outcome>, Option<VmInfo>) {
    let dependents = [
        Check::Generation,
        Check::SecureBoot,
        Check::Processors,
        Check::Memory,
        Check::Checkpoint,
        Check::AutomaticCheckpoints,
        Check::DefaultSwitch,
    ];
    let name = &config.vm.name;
    let skip_all = |first: Outcome, reason: &str| {
        let mut outcomes = vec![first];
        outcomes.extend(dependents.iter().map(|&check| Outcome::skipped(check, reason)));
        (outcomes, None)
    };

    let report: VmReport = match call(runner, &vm_scripts::vm(name)) {
        Ok(report) => report,
        Err(error) => {
            return skip_all(
                call_failure(Check::Vm, "the VM query", &error),
                "needs the VM, which could not be read",
            );
        }
    };
    let mut vms = report.vms;
    let vm = match vms.len() {
        0 => {
            return skip_all(
                Outcome::not_ok(
                    Check::Vm,
                    Status::Missing,
                    format!("no VM is named {}", quote(name)),
                    format!(
                        "Create the reference VM of specification section 12, or set vm.name in \
                         xtask.toml to the VM's name as Get-VM shows it (now {}).",
                        quote(name)
                    ),
                ),
                "needs the VM, which does not exist",
            );
        }
        1 => vms.remove(0),
        count => {
            return skip_all(
                Outcome::not_ok(
                    Check::Vm,
                    Status::Missing,
                    format!("{count} VMs are named {}", quote(name)),
                    "Rename all but one of them (Rename-VM), so the harness knows which to use.",
                ),
                "needs one VM, and the name is ambiguous",
            );
        }
    };

    let mut outcomes =
        vec![Outcome::ok(Check::Vm, format!("{} exists and is {}", quote(&vm.name), vm.state))];
    let retake = format!(
        "then start it. A restore also restores these settings, so {}",
        retake_checkpoint(&vm.name, &config.vm.checkpoint)
    );

    // Generation 2 and Secure Boot are required: T-DRV-1 and T-DRV-2 test whether the driver
    // loads with Secure Boot on, and only a Generation 2 VM has Secure Boot.
    let generation_2 = vm.generation == 2;
    outcomes.push(if generation_2 {
        Outcome::ok(Check::Generation, "Generation 2")
    } else {
        Outcome::not_ok(
            Check::Generation,
            Status::Missing,
            format!("Generation {}; section 12 requires Generation 2", vm.generation),
            "A VM's generation cannot change: create a Generation 2 VM (New-VM -Generation 2) as \
             section 12 describes.",
        )
    });
    outcomes.push(match (generation_2, vm.secure_boot.as_deref()) {
        (false, _) => Outcome::skipped(Check::SecureBoot, "a Generation 1 VM has no Secure Boot"),
        (true, Some("On")) => Outcome::ok(
            Check::SecureBoot,
            format!("on, template {}", vm.secure_boot_template.as_deref().unwrap_or("unknown")),
        ),
        (true, state) => Outcome::not_ok(
            Check::SecureBoot,
            Status::Missing,
            format!(
                "Secure Boot is {}; section 12 requires it on, because T-DRV-1 and T-DRV-2 test \
                 the driver under it",
                state.unwrap_or("unknown")
            ),
            format!(
                "With the VM off, run Set-VMFirmware -VMName {} -EnableSecureBoot On \
                 -SecureBootTemplate MicrosoftWindows, {retake}",
                quote(&vm.name)
            ),
        ),
    });

    // Processors and memory: the reference values, reported as warnings when they differ.
    outcomes.push(if vm.processor_count == REFERENCE_PROCESSORS {
        Outcome::ok(Check::Processors, "4 virtual processors")
    } else {
        Outcome::not_ok(
            Check::Processors,
            Status::Warning,
            format!(
                "{} virtual processors; the reference VM has {REFERENCE_PROCESSORS}",
                vm.processor_count
            ),
            format!(
                "With the VM off, run Set-VM -Name {} -ProcessorCount {REFERENCE_PROCESSORS}, \
                 {retake}",
                quote(&vm.name)
            ),
        )
    });
    let memory_mb = vm.memory_startup / (1024 * 1024);
    outcomes.push(if vm.memory_startup == REFERENCE_MEMORY_BYTES && !vm.dynamic_memory {
        Outcome::ok(Check::Memory, "8192 MB, dynamic memory off")
    } else {
        let dynamic = if vm.dynamic_memory { "on" } else { "off" };
        Outcome::not_ok(
            Check::Memory,
            Status::Warning,
            format!(
                "{memory_mb} MB, dynamic memory {dynamic}; the reference VM has 8192 MB with \
                 dynamic memory off"
            ),
            format!(
                "With the VM off, run Set-VM -Name {} -StaticMemory -MemoryStartupBytes 8GB, \
                 {retake}",
                quote(&vm.name)
            ),
        )
    });

    outcomes.push(check_checkpoint(&vm, &config.vm.checkpoint));

    // Automatic checkpoints would make every Start-VM of the harness take a checkpoint. Whether
    // a restore brings back the setting the checkpoint was taken with is not known yet, so the
    // instruction turns it off before the checkpoint is taken again.
    outcomes.push(if vm.automatic_checkpoints {
        Outcome::not_ok(
            Check::AutomaticCheckpoints,
            Status::Missing,
            "on: Hyper-V would take a checkpoint each time the harness starts the VM",
            format!(
                "Run Set-VM -Name {} -AutomaticCheckpointsEnabled $false; then, {}",
                quote(&vm.name),
                retake_checkpoint(&vm.name, &config.vm.checkpoint)
            ),
        )
    } else {
        Outcome::ok(Check::AutomaticCheckpoints, "off")
    });

    // Section 12's second adapter, for internet access. No test of M0 needs it, so its absence
    // is a warning.
    outcomes.push(match vm.adapters.iter().find(|adapter| on_default_switch(adapter)) {
        Some(adapter) => Outcome::ok(
            Check::DefaultSwitch,
            format!("{} has adapter {} on it", quote(&vm.name), quote(&adapter.name)),
        ),
        None => Outcome::not_ok(
            Check::DefaultSwitch,
            Status::Warning,
            format!(
                "no adapter of {} is on the Default Switch, so the VM has no internet access",
                quote(&vm.name)
            ),
            format!(
                "Run Add-VMNetworkAdapter -VMName {} -SwitchName 'Default Switch'; then, {}",
                quote(&vm.name),
                retake_checkpoint(&vm.name, &config.vm.checkpoint)
            ),
        ),
    });
    (outcomes, Some(vm))
}

/// The ID Hyper-V gives its Default Switch on every host.
const DEFAULT_SWITCH_ID: &str = "c08cb7b8-9b3c-408e-8e30-5e16a3aeb444";

/// True if `adapter` is connected to the Hyper-V Default Switch, by its fixed ID or, when no ID
/// was reported, by its name.
fn on_default_switch(adapter: &AdapterInfo) -> bool {
    match adapter.switch_id.as_deref() {
        Some(id) if !id.is_empty() => id.eq_ignore_ascii_case(DEFAULT_SWITCH_ID),
        _ => on_switch(adapter, "Default Switch"),
    }
}

/// The checkpoints of `vm` named `name`.
fn checkpoints_named<'a>(vm: &'a VmInfo, name: &str) -> Vec<&'a vm_scripts::CheckpointInfo> {
    vm.checkpoints.iter().filter(|checkpoint| same_name(&checkpoint.name, name)).collect()
}

/// The ID of the one checkpoint of `vm` named `name`: the checkpoint that the `Checkpoint`
/// check judged. `None` if there is not exactly one, or if its ID is not a GUID. `vm-test`
/// hands the ID to its restore, which refuses any other checkpoint of that name.
pub(crate) fn checkpoint_id(vm: &VmInfo, name: &str) -> Option<String> {
    match checkpoints_named(vm, name).as_slice() {
        [one] if is_guid(&one.id) => Some(one.id.clone()),
        _ => None,
    }
}

/// Whether the checkpoint exists, is Standard and holds the running VM's state.
///
/// A production checkpoint, or a standard one taken while the VM was off, holds no saved state,
/// and restoring it returns a VM that is off; section 12 needs one that resumes in seconds.
fn check_checkpoint(vm: &VmInfo, name: &str) -> Outcome {
    let take_it = format!("With the VM set up, {}", retake_checkpoint(&vm.name, name));
    let matching = checkpoints_named(vm, name);
    let checkpoint = match matching.as_slice() {
        [] => {
            return Outcome::not_ok(
                Check::Checkpoint,
                Status::Missing,
                format!(
                    "{} has no checkpoint named {} (it takes {} checkpoints)",
                    quote(&vm.name),
                    quote(name),
                    vm.checkpoint_type
                ),
                take_it,
            );
        }
        [one] => *one,
        many => {
            return Outcome::not_ok(
                Check::Checkpoint,
                Status::Missing,
                format!(
                    "{} checkpoints are named {}, so a restore by name is ambiguous",
                    many.len(),
                    quote(name)
                ),
                "Remove or rename all but one of them (Remove-VMCheckpoint, \
                 Rename-VMCheckpoint).",
            );
        }
    };
    if checkpoint.snapshot_type != "Standard" {
        return Outcome::not_ok(
            Check::Checkpoint,
            Status::Missing,
            format!("{} is a {} checkpoint, not Standard", quote(name), checkpoint.snapshot_type),
            take_it.clone(),
        );
    }
    let Some(states) = &vm.saved_states else {
        return Outcome::not_ok(
            Check::Checkpoint,
            Status::CouldNotCheck,
            format!(
                "{} is Standard, but whether it holds the running VM could not be read: {}",
                quote(name),
                first_line(vm.saved_state_error.as_deref().unwrap_or("no message"))
            ),
            "Check that WMI namespace root/virtualization/v2 can be read, then run this check \
             again.",
        );
    };
    let id = checkpoint.id.to_ascii_lowercase();
    let state = states
        .iter()
        .find(|state| !id.is_empty() && state.instance_id.to_ascii_lowercase().contains(&id))
        .or_else(|| {
            let by_name: Vec<_> =
                states.iter().filter(|state| same_name(&state.name, name)).collect();
            if by_name.len() == 1 { by_name.first().copied() } else { None }
        });
    // Two signals: WMI's IsSaved and the state that Get-VMSnapshot records. On the development
    // host (docs/findings/vm-harness.md) a standard checkpoint taken with the VM running reads
    // IsSaved true and state Saved, and one taken with the VM off reads false and Off. Only when
    // the two agree does the check call the checkpoint good or tell the user to replace it.
    let is_saved = state.and_then(|state| state.is_saved);
    let recorded = match checkpoint.state.as_deref() {
        None => "unknown",
        Some("") => "empty",
        Some(state) => state,
    };
    let signals = format!(
        "IsSaved {}, recorded state {recorded}",
        is_saved.map_or("unknown", |saved| if saved { "true" } else { "false" })
    );
    match (is_saved, recorded) {
        // Only the state seen on a checkpoint of a running VM counts; an empty or unknown one
        // does not.
        (Some(true), "Saved") => Outcome::ok(
            Check::Checkpoint,
            format!("{} is a Standard checkpoint of the running VM ({signals})", quote(name)),
        ),
        (Some(false), "Off") => Outcome::not_ok(
            Check::Checkpoint,
            Status::Missing,
            format!(
                "{} holds no running state: it was taken with the VM off, so a restore returns a \
                 VM that is off ({signals})",
                quote(name)
            ),
            take_it,
        ),
        (Some(_), _) => Outcome::not_ok(
            Check::Checkpoint,
            Status::CouldNotCheck,
            format!(
                "{} is Standard, but its signals disagree on whether it holds the running VM \
                 ({signals})",
                quote(name)
            ),
            "Report it as a harness bug with this output; do not remove the checkpoint on this \
             evidence.",
        ),
        (None, _) => Outcome::not_ok(
            Check::Checkpoint,
            Status::CouldNotCheck,
            format!(
                "{} is Standard, but WMI did not say whether it holds the running VM",
                quote(name)
            ),
            "Run this check again; if it repeats, report it as a harness bug with this output.",
        ),
    }
}

/// The switch, the VM's adapter on it and the host's address on it.
fn check_network(runner: &dyn Runner, config: &Config, vm: Option<&VmInfo>) -> Vec<Outcome> {
    let switch = &config.network.switch;
    let report: NetworkReport = match call(runner, &vm_scripts::network(switch)) {
        Ok(report) => report,
        Err(error) => {
            let reason = "needs the switch, which could not be read";
            return vec![
                call_failure(Check::Switch, "the switch query", &error),
                Outcome::skipped(Check::VmAdapter, reason),
                Outcome::skipped(Check::HostAddress, reason),
            ];
        }
    };

    let create = format!(
        "Create it in an elevated PowerShell: New-VMSwitch -Name {} -SwitchType Internal. \
         (The harness never changes host network settings.)",
        quote(switch)
    );
    let switch_outcome = match report.switches.as_slice() {
        [] => Outcome::not_ok(
            Check::Switch,
            Status::Missing,
            format!("no virtual switch is named {}", quote(switch)),
            create.clone(),
        ),
        [one] if one.switch_type == "Internal" => {
            Outcome::ok(Check::Switch, format!("{} is an internal switch", quote(&one.name)))
        }
        [one] => Outcome::not_ok(
            Check::Switch,
            Status::Missing,
            format!("{} is {}, not Internal", quote(&one.name), one.switch_type),
            format!(
                "Use an internal switch: set network.switch in xtask.toml to one, or create one. \
                 {create}"
            ),
        ),
        many => Outcome::not_ok(
            Check::Switch,
            Status::Missing,
            format!("{} switches are named {}", many.len(), quote(switch)),
            "Rename all but one of them (Rename-VMSwitch).",
        ),
    };
    let switch_ok = switch_outcome.status == Status::Ok;
    let mut outcomes = vec![switch_outcome];

    // The VM's adapter on the switch.
    outcomes.push(match (switch_ok, vm) {
        (false, _) => Outcome::skipped(Check::VmAdapter, "needs the internal switch"),
        (true, None) => Outcome::skipped(Check::VmAdapter, "needs the VM"),
        (true, Some(vm)) => {
            if vm.adapters.iter().any(|adapter| on_switch(adapter, switch)) {
                Outcome::ok(
                    Check::VmAdapter,
                    format!("{} has an adapter on {}", quote(&vm.name), quote(switch)),
                )
            } else {
                let connected: Vec<String> = vm
                    .adapters
                    .iter()
                    .map(|adapter| {
                        format!(
                            "{} on {}",
                            quote(&adapter.name),
                            adapter
                                .switch_name
                                .as_deref()
                                .map_or_else(|| "no switch".into(), quote)
                        )
                    })
                    .collect();
                let found = if connected.is_empty() {
                    String::from("it has no network adapter")
                } else {
                    format!("it has {}", connected.join(", "))
                };
                Outcome::not_ok(
                    Check::VmAdapter,
                    Status::Missing,
                    format!("no adapter of {} is on {}: {found}", quote(&vm.name), quote(switch)),
                    format!(
                        "Run Add-VMNetworkAdapter -VMName {} -SwitchName {} and set its static \
                         address inside the VM; then, {}",
                        quote(&vm.name),
                        quote(switch),
                        retake_checkpoint(&vm.name, &config.vm.checkpoint)
                    ),
                )
            }
        }
    });

    // The host's address on the switch.
    outcomes.push(if !switch_ok {
        Outcome::skipped(Check::HostAddress, "needs the internal switch")
    } else if report.host_adapters.is_empty() {
        Outcome::not_ok(
            Check::HostAddress,
            Status::Missing,
            format!("the host has no adapter on {}", quote(switch)),
            format!(
                "An internal switch gives the host an adapter; recreate the switch as Internal. \
                 {create}"
            ),
        )
    } else {
        let alias = report
            .host_adapters
            .iter()
            .flat_map(|adapter| adapter.interfaces.iter())
            .next()
            .cloned()
            .unwrap_or_else(|| format!("vEthernet ({switch})"));
        let addresses: Vec<&AddressInfo> =
            report.host_adapters.iter().flat_map(|adapter| adapter.addresses.iter()).collect();
        let instruction = format!(
            "In an elevated PowerShell run New-NetIPAddress -InterfaceAlias {} -IPAddress {} \
             -PrefixLength {}. (The harness never changes host network settings.)",
            quote(&alias),
            config.network.host_address.address,
            config.network.host_address.prefix_length
        );
        address_outcome(
            Check::HostAddress,
            &format!("the host adapter {}", quote(&alias)),
            config.network.host_address,
            &addresses,
            None,
            instruction,
        )
    });
    outcomes
}

/// Whether `addresses` include `expected` as a static address with its prefix length, and,
/// when `mac` is given, on the interface with that MAC address.
fn address_outcome(
    check: Check,
    place: &str,
    expected: Ipv4Prefix,
    addresses: &[&AddressInfo],
    mac: Option<&str>,
    instruction: String,
) -> Outcome {
    let wanted = expected.address.to_string();
    let Some(found) = addresses.iter().find(|address| address.address == wanted) else {
        let present: Vec<String> = addresses
            .iter()
            .filter(|address| !address.address.starts_with("127."))
            .map(|address| format!("{}/{}", address.address, address.prefix_length))
            .collect();
        let present =
            if present.is_empty() { String::from("no IPv4 address") } else { present.join(", ") };
        return Outcome::not_ok(
            check,
            Status::Missing,
            format!("{place} has {present}, not {expected}"),
            instruction,
        );
    };
    if found.prefix_length != expected.prefix_length {
        return Outcome::not_ok(
            check,
            Status::Missing,
            format!("{place} has {}/{}, not {expected}", found.address, found.prefix_length),
            instruction,
        );
    }
    if found.origin != "Manual" {
        return Outcome::not_ok(
            check,
            Status::Missing,
            format!("{expected} on {place} is assigned by {}, not static", found.origin),
            instruction,
        );
    }
    if let Some(expected_mac) = mac {
        let Some(found_mac) = found.mac.as_deref() else {
            return Outcome::not_ok(
                check,
                Status::CouldNotCheck,
                format!(
                    "{expected} is on interface {}, whose MAC address the VM did not report",
                    quote(&printable(&found.interface))
                ),
                "Run this check again; if it repeats, report it as a harness bug with this output.",
            );
        };
        if normalise_mac(expected_mac) != normalise_mac(found_mac) {
            return Outcome::not_ok(
                check,
                Status::Missing,
                format!(
                    "{expected} is on interface {}, which is not the adapter on the internal \
                     switch",
                    quote(&printable(&found.interface))
                ),
                instruction,
            );
        }
    }
    Outcome::ok(check, format!("{expected}, static, on {}", quote(&printable(&found.interface))))
}

/// How to replace the checkpoint once the VM is as it should be. The check requires exactly
/// one checkpoint with the name, so the old one goes first.
fn retake_checkpoint(vm: &str, checkpoint: &str) -> String {
    format!(
        "with the VM running, remove or rename any checkpoint named {checkpoint} \
         (Remove-VMCheckpoint, Rename-VMCheckpoint), because the check requires exactly one, \
         then run Set-VM -Name {vm} -CheckpointType Standard and Checkpoint-VM -Name {vm} \
         -SnapshotName {checkpoint}.",
        vm = quote(vm),
        checkpoint = quote(checkpoint)
    )
}

/// `text` with every control character replaced by U+FFFD, so text from the guest or from
/// Windows cannot move the cursor, clear the screen or fake a line of the report.
fn printable(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { '\u{fffd}' } else { c }).collect()
}

/// True if two Hyper-V names are equal. Hyper-V, and PowerShell's `-eq` in the scripts, compare
/// names without regard to case, so the checks do too.
fn same_name(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// True if `adapter` is connected to the switch named `switch`.
fn on_switch(adapter: &AdapterInfo, switch: &str) -> bool {
    adapter.switch_name.as_deref().is_some_and(|name| same_name(name, switch))
}

/// A MAC address as twelve upper-case hex digits.
fn normalise_mac(mac: &str) -> String {
    mac.chars().filter(char::is_ascii_hexdigit).map(|c| c.to_ascii_uppercase()).collect()
}

/// The instruction that creates the credential.
fn credential_instruction(target: &str) -> String {
    // Double quotes keep the name one argument in both cmd and PowerShell. Nothing inside them
    // expands, because xtask.toml rejects every name with a double quote (straight or
    // typographic), `$`, a backtick or `%`.
    let target = format!("\"{target}\"");
    format!(
        "Store the VM's local administrator account: cmdkey /generic:{target} \
         /user:<account> /pass (cmdkey asks for the password, so it stays out of your shell \
         history)."
    )
}

/// Whether the generic credential exists, with an account and a non-empty password.
fn check_credential(runner: &dyn Runner, config: &Config) -> Outcome {
    let target = &config.vm.credential;
    let report: CredentialReport = match call(runner, &vm_scripts::credential(target)) {
        Ok(report) => report,
        Err(error) => {
            return call_failure(Check::Credential, "the Credential Manager query", &error);
        }
    };
    match report.error_code {
        0 => {}
        ERROR_NOT_FOUND => {
            return Outcome::not_ok(
                Check::Credential,
                Status::Missing,
                format!("Windows Credential Manager has no generic credential {}", quote(target)),
                credential_instruction(target),
            );
        }
        code => {
            return Outcome::not_ok(
                Check::Credential,
                Status::CouldNotCheck,
                format!("Credential Manager could not be read (Win32 error {code})"),
                "Fix the error above, then run this check again.",
            );
        }
    }
    let user = report.user_name.unwrap_or_default();
    if user.is_empty() {
        return Outcome::not_ok(
            Check::Credential,
            Status::Missing,
            format!("the credential {} has no account name", quote(target)),
            credential_instruction(target),
        );
    }
    if !report.has_password {
        return Outcome::not_ok(
            Check::Credential,
            Status::Missing,
            format!("the credential {} has an empty password", quote(target)),
            credential_instruction(target),
        );
    }
    Outcome::ok(
        Check::Credential,
        format!("generic credential {} for account {}", quote(target), quote(&user)),
    )
}

/// PowerShell Direct and the static address inside the VM.
fn check_direct(
    runner: &dyn Runner,
    config: &Config,
    hyper_v_ok: bool,
    vm: Option<&VmInfo>,
    credential_ok: bool,
) -> Vec<Outcome> {
    // The checks that read what PowerShell Direct answers, skipped when it does not.
    let dependents = || {
        [Check::Elevation, Check::VmAddress, Check::OpenSsh]
            .map(|check| Outcome::skipped(check, "needs PowerShell Direct"))
    };
    let with_dependents = |direct: Outcome| {
        let mut outcomes = vec![direct];
        outcomes.extend(dependents());
        outcomes
    };
    let skip = |reason: &str| with_dependents(Outcome::skipped(Check::PowerShellDirect, reason));
    if !hyper_v_ok {
        return skip("needs Hyper-V access, which is not available");
    }
    let Some(vm) = vm else {
        return skip("needs the VM");
    };
    if !credential_ok {
        return skip("needs the credential");
    }
    if vm.state != "Running" {
        let reason = format!("the VM is {}; --check never starts or resumes a VM", vm.state);
        let cmdlet = if vm.state == "Paused" { "Resume-VM" } else { "Start-VM" };
        let instruction = format!(
            "Run {cmdlet} -Name {}, wait until Windows has started, then run this check again.",
            quote(&vm.name)
        );
        // Not a failure of an earlier check, so this skip carries its own instruction.
        return with_dependents(Outcome::not_ok(
            Check::PowerShellDirect,
            Status::Skipped,
            reason,
            instruction,
        ));
    }
    if !is_guid(&vm.id) {
        return with_dependents(Outcome::not_ok(
            Check::PowerShellDirect,
            Status::CouldNotCheck,
            format!("Hyper-V gave the VM an ID that is not a GUID: {:?}", vm.id),
            "Report it as a harness bug with this output.",
        ));
    }

    let report: DirectReport =
        match call(runner, &vm_scripts::direct(&vm.id, &config.vm.credential)) {
            Ok(report) => report,
            Err(error) => {
                let direct = match &error {
                    CallError::Run(RunError::TimedOut { after }) => Outcome::not_ok(
                        Check::PowerShellDirect,
                        Status::Missing,
                        format!(
                            "PowerShell Direct gave no answer within {} s and was ended",
                            after.as_secs()
                        ),
                        format!(
                            "Make sure Windows inside the VM has finished starting and its guest \
                             services run (Get-VMIntegrationService -VMName {}), then run this \
                             check again.",
                            quote(&vm.name)
                        ),
                    ),
                    // Hyper-V already accepted this logon, so a refusal here is most likely the
                    // guest refusing the account.
                    CallError::Script(script) if script.access_denied => Outcome::not_ok(
                        Check::PowerShellDirect,
                        Status::Missing,
                        format!("the VM refused the logon: {}", first_line(&script.message)),
                        format!(
                            "Check that the credential {} names a local administrator account of \
                             the VM, with its current password. {}",
                            quote(&config.vm.credential),
                            credential_instruction(&config.vm.credential)
                        ),
                    ),
                    CallError::Script(script) => Outcome::not_ok(
                        Check::PowerShellDirect,
                        Status::Missing,
                        format!("PowerShell Direct failed: {}", first_line(&script.message)),
                        format!(
                            "Make sure Windows inside the VM has finished starting, and that the \
                             credential {} holds a local administrator account of the VM with its \
                             current password. {}",
                            quote(&config.vm.credential),
                            credential_instruction(&config.vm.credential)
                        ),
                    ),
                    other => call_failure(Check::PowerShellDirect, "PowerShell Direct", other),
                };
                return with_dependents(direct);
            }
        };

    let mut outcomes = vec![Outcome::ok(
        Check::PowerShellDirect,
        format!(
            "answered as {}, Windows build {}",
            printable(&report.computer),
            printable(&report.build)
        ),
    )];
    outcomes.push(elevation_outcome(&report, &config.vm.credential));
    outcomes.push(vm_address_outcome(&report, config, vm));
    outcomes.push(open_ssh_outcome(&report, vm, &config.vm.checkpoint));
    outcomes
}

/// Whether the PowerShell Direct session runs elevated. The harness adds a firewall rule in the
/// VM and runs the tests elevated, so a session without administrator rights cannot be used.
fn elevation_outcome(report: &DirectReport, credential: &str) -> Outcome {
    if report.elevated {
        return Outcome::ok(
            Check::Elevation,
            format!("the session of {} runs elevated", quote(&printable(&report.user))),
        );
    }
    Outcome::not_ok(
        Check::Elevation,
        Status::Missing,
        format!(
            "the session of {} does not run elevated: the account is not an administrator of \
             the VM, or Windows gave it a filtered token",
            quote(&printable(&report.user))
        ),
        format!(
            "Store a local administrator account of the VM whose PowerShell Direct session is \
             elevated in the credential {}. {}",
            quote(credential),
            credential_instruction(credential)
        ),
    )
}

/// Whether OpenSSH Server runs in the VM, as section 12 asks; T-SAFE-2 connects to it.
fn open_ssh_outcome(report: &DirectReport, vm: &VmInfo, checkpoint: &str) -> Outcome {
    let retake = retake_checkpoint(&vm.name, checkpoint);
    match &report.sshd {
        None => Outcome::not_ok(
            Check::OpenSsh,
            Status::Missing,
            "the sshd service is not installed in the VM",
            format!(
                "Inside the VM, in an elevated PowerShell, run Add-WindowsCapability -Online \
                 -Name OpenSSH.Server~~~~0.0.1.0, Set-Service sshd -StartupType Automatic and \
                 Start-Service sshd; then, {retake}"
            ),
        ),
        Some(service) if service.status == "Running" => Outcome::ok(
            Check::OpenSsh,
            format!("sshd is running, start type {}", printable(&service.start_type)),
        ),
        Some(service) => Outcome::not_ok(
            Check::OpenSsh,
            Status::Missing,
            format!(
                "sshd is {}, start type {}",
                printable(&service.status),
                printable(&service.start_type)
            ),
            format!(
                "Inside the VM, in an elevated PowerShell, run Set-Service sshd -StartupType \
                 Automatic and Start-Service sshd; then, {retake}"
            ),
        ),
    }
}

/// Whether the VM has the configured static address on its adapter on the internal switch.
fn vm_address_outcome(report: &DirectReport, config: &Config, vm: &VmInfo) -> Outcome {
    let switch_mac = vm
        .adapters
        .iter()
        .find(|adapter| on_switch(adapter, &config.network.switch))
        .and_then(|adapter| adapter.mac.as_deref())
        .filter(|mac| normalise_mac(mac).chars().any(|c| c != '0'));
    let Some(switch_mac) = switch_mac else {
        // Without the adapter's MAC address, an address on any other adapter would pass.
        return Outcome::skipped(Check::VmAddress, "needs the VM's adapter on the internal switch");
    };
    let addresses: Vec<&AddressInfo> = report.addresses.iter().collect();
    let alias = report
        .addresses
        .iter()
        .find(|address| {
            address.mac.as_deref().map(normalise_mac) == Some(normalise_mac(switch_mac))
        })
        .map_or_else(
            || String::from("<adapter on the internal switch>"),
            |a| printable(&a.interface),
        );
    let instruction = format!(
        "Inside the VM, in an elevated PowerShell, run New-NetIPAddress -InterfaceAlias {} \
         -IPAddress {} -PrefixLength {}; then, {}",
        quote(&alias),
        config.network.vm_address.address,
        config.network.vm_address.prefix_length,
        retake_checkpoint(&vm.name, &config.vm.checkpoint)
    );
    address_outcome(
        Check::VmAddress,
        "the VM",
        config.network.vm_address,
        &addresses,
        Some(switch_mac),
        instruction,
    )
}

/// True for a GUID written as 8-4-4-4-12 hex digits.
fn is_guid(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.len() == 5
        && groups.iter().zip([8, 4, 4, 4, 12]).all(|(group, length)| {
            group.len() == length && group.chars().all(|c| c.is_ascii_hexdigit())
        })
}

#[cfg(test)]
mod tests;
