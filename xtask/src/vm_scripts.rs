// SPDX-License-Identifier: MIT OR Apache-2.0
//! The read-only PowerShell scripts of `cargo xtask vm-setup --check`, and the shapes of the
//! JSON they print.
//!
//! No script starts, stops, restores, checkpoints or changes the VM, and none changes a host
//! setting. Values from `xtask.toml` enter a script only through [`quote`]. A script finds a
//! VM, checkpoint or switch by listing and comparing names, never by passing the name to a
//! cmdlet parameter that would read it as a wildcard pattern.

use std::time::Duration;

use serde::Deserialize;

use crate::powershell::{Script, quote};

/// Time limit of a query on the host.
pub(crate) const HOST_TIMEOUT: Duration = Duration::from_secs(60);

/// Time limit of the PowerShell Direct call. Section 12 restores the VM when it has not
/// answered for 60 seconds, so the check waits as long before it reports no answer.
pub(crate) const DIRECT_TIMEOUT: Duration = Duration::from_secs(60);

/// Well-known SID of the local Hyper-V Administrators group.
pub(crate) const HYPER_V_ADMINISTRATORS_SID: &str = "S-1-5-32-578";

/// Whether this logon may use Hyper-V, and if not, why.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct AccessReport {
    /// The Hyper-V PowerShell module is installed.
    pub(crate) module_present: bool,
    /// This logon's token carries the Hyper-V Administrators group.
    pub(crate) token_has_group: bool,
    /// This process runs elevated as an administrator.
    pub(crate) elevated: bool,
    /// The account is listed as a member of Hyper-V Administrators; `None` if the list could
    /// not be read.
    pub(crate) listed_member: Option<bool>,
    /// The account, as `DOMAIN\user`.
    pub(crate) user: String,
    /// The status of the Hyper-V Virtual Machine Management service, if it exists.
    pub(crate) vmms: Option<String>,
    /// `ok`, `access_denied`, `error`, or `not_run` when the module is missing.
    pub(crate) probe: String,
    /// The message of a probe that failed for a reason other than a refusal.
    pub(crate) probe_error: Option<String>,
}

/// The VMs with the configured name.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct VmReport {
    /// Every VM whose name equals `vm.name`; Hyper-V allows duplicates.
    pub(crate) vms: Vec<VmInfo>,
}

/// One VM's settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct VmInfo {
    /// The VM's ID, a GUID.
    pub(crate) id: String,
    /// The VM's name.
    pub(crate) name: String,
    /// The VM's state, such as `Running` or `Off`.
    pub(crate) state: String,
    /// 1 or 2.
    pub(crate) generation: u32,
    /// Number of virtual processors.
    pub(crate) processor_count: u32,
    /// Startup memory in bytes.
    pub(crate) memory_startup: u64,
    /// Dynamic memory is on.
    pub(crate) dynamic_memory: bool,
    /// The type of checkpoint the VM takes next: `Standard`, `Production`, ...
    pub(crate) checkpoint_type: String,
    /// Hyper-V takes a checkpoint by itself each time the VM starts.
    pub(crate) automatic_checkpoints: bool,
    /// `On` or `Off`; `None` for a Generation 1 VM, which has no Secure Boot.
    pub(crate) secure_boot: Option<String>,
    /// The Secure Boot template, such as `MicrosoftWindows`.
    pub(crate) secure_boot_template: Option<String>,
    /// The VM's checkpoints.
    pub(crate) checkpoints: Vec<CheckpointInfo>,
    /// Whether each checkpoint holds saved state, from WMI; `None` if WMI could not be read.
    pub(crate) saved_states: Option<Vec<SavedState>>,
    /// Why WMI could not be read.
    pub(crate) saved_state_error: Option<String>,
    /// The VM's network adapters.
    pub(crate) adapters: Vec<AdapterInfo>,
}

/// One checkpoint, from `Get-VMSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct CheckpointInfo {
    /// The checkpoint's name.
    pub(crate) name: String,
    /// The checkpoint's ID, a GUID.
    pub(crate) id: String,
    /// `Standard`, `Recovery`, `Planned`, ...
    pub(crate) snapshot_type: String,
    /// The VM state the checkpoint recorded, such as `Running` or `Off`, if reported.
    pub(crate) state: Option<String>,
}

/// A checkpoint's settings in WMI (`Msvm_VirtualSystemSettingData`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct SavedState {
    /// `InstanceID`, which contains the checkpoint's ID.
    pub(crate) instance_id: String,
    /// `ElementName`, the checkpoint's name.
    pub(crate) name: String,
    /// `IsSaved`: the checkpoint refers to a saved-state file, so it holds a running VM.
    pub(crate) is_saved: Option<bool>,
}

/// One network adapter of the VM.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct AdapterInfo {
    /// The adapter's name.
    pub(crate) name: String,
    /// The switch it is connected to, if any.
    pub(crate) switch_name: Option<String>,
    /// The ID of that switch, a GUID, if any.
    pub(crate) switch_id: Option<String>,
    /// Its MAC address, twelve hex digits.
    pub(crate) mac: Option<String>,
}

/// The configured switch and the host's adapters on it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct NetworkReport {
    /// Every switch whose name equals `network.switch`.
    pub(crate) switches: Vec<SwitchInfo>,
    /// The host's adapters on that switch.
    pub(crate) host_adapters: Vec<HostAdapter>,
}

/// One virtual switch.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct SwitchInfo {
    /// The switch's name.
    pub(crate) name: String,
    /// `Internal`, `External` or `Private`.
    pub(crate) switch_type: String,
}

/// The host's adapter on the switch.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct HostAdapter {
    /// The Hyper-V name of the adapter.
    pub(crate) name: String,
    /// The names Windows gives its network interfaces, such as `vEthernet (badwire-test)`.
    pub(crate) interfaces: Vec<String>,
    /// Its IPv4 addresses.
    pub(crate) addresses: Vec<AddressInfo>,
}

/// One IPv4 address of an interface.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct AddressInfo {
    /// The address.
    pub(crate) address: String,
    /// Its prefix length.
    pub(crate) prefix_length: u8,
    /// `Manual` for a static address; `Dhcp`, `WellKnown`, ... otherwise.
    pub(crate) origin: String,
    /// The interface's name.
    pub(crate) interface: String,
    /// The interface's MAC address, if known.
    pub(crate) mac: Option<String>,
}

/// What Windows Credential Manager holds under the configured name. Never the password.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct CredentialReport {
    /// 0 when found; the Win32 error of `CredReadW` otherwise (1168: not found).
    pub(crate) error_code: u32,
    /// The account name stored with it.
    pub(crate) user_name: Option<String>,
    /// The stored password is not empty. The password itself is never read.
    pub(crate) has_password: bool,
}

/// Win32 `ERROR_NOT_FOUND`.
pub(crate) const ERROR_NOT_FOUND: u32 = 1168;

/// What the VM answered over PowerShell Direct.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct DirectReport {
    /// The VM's computer name.
    pub(crate) computer: String,
    /// The Windows build number inside the VM.
    pub(crate) build: String,
    /// The account the session runs as, as `COMPUTER\user`.
    pub(crate) user: String,
    /// The session's token holds the Administrators group enabled, so it runs elevated.
    pub(crate) elevated: bool,
    /// The OpenSSH Server service (`sshd`), or `None` if it is not installed.
    pub(crate) sshd: Option<ServiceInfo>,
    /// The VM's IPv4 addresses.
    pub(crate) addresses: Vec<AddressInfo>,
}

/// A Windows service inside the VM.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct ServiceInfo {
    /// `Running`, `Stopped`, ...
    pub(crate) status: String,
    /// `Automatic`, `Manual`, `Disabled`, ...
    pub(crate) start_type: String,
}

/// Whether Hyper-V's module is present and this logon may use it.
pub(crate) fn access() -> Script {
    let body = format!(
        r#"$module = @(Get-Module -ListAvailable -Name 'Hyper-V').Count -gt 0
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$groupSid = '{HYPER_V_ADMINISTRATORS_SID}'
$tokenHasGroup = @($identity.Groups | Where-Object {{ $_.Value -eq $groupSid }}).Count -gt 0
$principal = New-Object System.Security.Principal.WindowsPrincipal $identity
$elevated = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
$listed = $null
try {{
    $members = @(Get-LocalGroupMember -SID $groupSid -ErrorAction Stop)
    $listed = @($members | Where-Object {{ [string]$_.SID.Value -eq $identity.User.Value }}).Count -gt 0
}} catch {{ $listed = $null }}
$vmms = $null
try {{ $vmms = [string](Get-Service -Name 'vmms' -ErrorAction Stop).Status }} catch {{ $vmms = $null }}
$probe = 'not_run'
$probeError = $null
if ($module) {{
    try {{
        Import-Module -Name 'Hyper-V' -ErrorAction Stop
        $null = Get-VMHost -ErrorAction Stop
        $probe = 'ok'
    }} catch {{
        if ((Test-BadwireAccessDenied $_.Exception) -or ([string]$_.CategoryInfo.Category -eq 'PermissionDenied')) {{ $probe = 'access_denied' }}
        else {{ $probe = 'error'; $probeError = [string]$_.Exception.Message }}
    }}
}}
[pscustomobject]@{{
    module_present = [bool]$module
    token_has_group = [bool]$tokenHasGroup
    elevated = [bool]$elevated
    listed_member = $listed
    user = [string]$identity.Name
    vmms = $vmms
    probe = $probe
    probe_error = $probeError
}}"#
    );
    Script { name: "access", body, timeout: HOST_TIMEOUT }
}

/// The VMs named `vm_name`: settings, firmware, checkpoints and adapters.
pub(crate) fn vm(vm_name: &str) -> Script {
    let body = format!(
        r#"Import-Module -Name 'Hyper-V'
$vmName = {name}
$found = @(foreach ($candidate in @(Get-VM)) {{ if ($candidate.Name -eq $vmName) {{ $candidate }} }})
$vms = @(foreach ($vm in $found) {{
    $secureBoot = $null
    $template = $null
    if ($vm.Generation -eq 2) {{
        $firmware = Get-VMFirmware -VM $vm
        $secureBoot = [string]$firmware.SecureBoot
        $template = [string]$firmware.SecureBootTemplate
    }}
    $checkpoints = @(foreach ($snapshot in @(Get-VMSnapshot -VM $vm)) {{
        [pscustomobject]@{{
            name = [string]$snapshot.Name
            id = [string]$snapshot.Id
            snapshot_type = [string]$snapshot.SnapshotType
            state = [string]$snapshot.State
        }}
    }})
    $savedStates = $null
    $savedStateError = $null
    try {{
        $filter = "VirtualSystemIdentifier = '" + [string]$vm.Id + "'"
        $settings = @(Get-CimInstance -Namespace 'root/virtualization/v2' -ClassName 'Msvm_VirtualSystemSettingData' -Filter $filter)
        $savedStates = @(foreach ($setting in $settings) {{
            if ([string]$setting.VirtualSystemType -like 'Microsoft:Hyper-V:Snapshot:*') {{
                [pscustomobject]@{{
                    instance_id = [string]$setting.InstanceID
                    name = [string]$setting.ElementName
                    is_saved = $setting.IsSaved
                }}
            }}
        }})
    }} catch {{ $savedStates = $null; $savedStateError = [string]$_.Exception.Message }}
    $adapters = @(foreach ($adapter in @(Get-VMNetworkAdapter -VM $vm)) {{
        $switchName = $null
        if ($null -ne $adapter.SwitchName) {{ $switchName = [string]$adapter.SwitchName }}
        $switchId = $null
        if ($null -ne $adapter.SwitchId) {{ $switchId = [string]$adapter.SwitchId }}
        [pscustomobject]@{{
            name = [string]$adapter.Name
            switch_name = $switchName
            switch_id = $switchId
            mac = [string]$adapter.MacAddress
        }}
    }})
    [pscustomobject]@{{
        id = [string]$vm.Id
        name = [string]$vm.Name
        state = [string]$vm.State
        generation = [int]$vm.Generation
        processor_count = [int]$vm.ProcessorCount
        memory_startup = [uint64]$vm.MemoryStartup
        dynamic_memory = [bool]$vm.DynamicMemoryEnabled
        checkpoint_type = [string]$vm.CheckpointType
        automatic_checkpoints = [bool]$vm.AutomaticCheckpointsEnabled
        secure_boot = $secureBoot
        secure_boot_template = $template
        checkpoints = $checkpoints
        saved_states = $savedStates
        saved_state_error = $savedStateError
        adapters = $adapters
    }}
}})
[pscustomobject]@{{ vms = $vms }}"#,
        name = quote(vm_name)
    );
    Script { name: "vm", body, timeout: HOST_TIMEOUT }
}

/// The switch named `switch_name` and the host's IPv4 addresses on it. Reads only.
pub(crate) fn network(switch_name: &str) -> Script {
    let body = format!(
        r#"Import-Module -Name 'Hyper-V'
$switchName = {name}
$switches = @(foreach ($switch in @(Get-VMSwitch)) {{
    if ($switch.Name -eq $switchName) {{
        [pscustomobject]@{{ name = [string]$switch.Name; switch_type = [string]$switch.SwitchType }}
    }}
}})
$netAdapters = @(Get-NetAdapter)
$hostAdapters = @(foreach ($vnic in @(Get-VMNetworkAdapter -ManagementOS)) {{
    if ($vnic.SwitchName -eq $switchName) {{
        $mac = [string]$vnic.MacAddress
        $interfaces = @(foreach ($netAdapter in $netAdapters) {{
            if (([string]$netAdapter.MacAddress -replace '-', '') -eq $mac) {{ $netAdapter }}
        }})
        $addresses = @(foreach ($interface in $interfaces) {{
            foreach ($ip in @(Get-NetIPAddress -InterfaceIndex $interface.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {{
                [pscustomobject]@{{
                    address = [string]$ip.IPAddress
                    prefix_length = [int]$ip.PrefixLength
                    origin = [string]$ip.PrefixOrigin
                    interface = [string]$ip.InterfaceAlias
                    mac = $mac
                }}
            }}
        }})
        [pscustomobject]@{{
            name = [string]$vnic.Name
            interfaces = @(foreach ($interface in $interfaces) {{ [string]$interface.Name }})
            addresses = $addresses
        }}
    }}
}})
[pscustomobject]@{{ switches = $switches; host_adapters = $hostAdapters }}"#,
        name = quote(switch_name)
    );
    Script { name: "network", body, timeout: HOST_TIMEOUT }
}

/// C# that reads a generic credential through `CredReadW`.
///
/// `CredReadW` always returns the decrypted password in the caller's memory. `Describe` reports
/// whether the credential exists, its account name and whether its password is empty; it never
/// inspects or returns the password's bytes. `Password` copies the password into a read-only
/// `SecureString` one character at a time, so it never becomes a managed string; only the
/// PowerShell Direct script calls it, and the password never leaves that process. Both zero the
/// returned buffer and free it in `finally` blocks, and `Password` disposes a partly built
/// `SecureString` when it fails.
const CREDENTIAL_TYPE: &str = r#"Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security;
public static class BadwireCredential {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Credential {
        public int Flags;
        public int Type;
        public IntPtr TargetName;
        public IntPtr Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public int CredentialBlobSize;
        public IntPtr CredentialBlob;
        public int Persist;
        public int AttributeCount;
        public IntPtr Attributes;
        public IntPtr TargetAlias;
        public IntPtr UserName;
    }
    private const int CredTypeGeneric = 1;
    [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredRead(string target, int type, int flags, out IntPtr credential);
    [DllImport("advapi32.dll")]
    private static extern void CredFree(IntPtr buffer);
    private static void Zero(IntPtr blob, int size) {
        if (blob == IntPtr.Zero) { return; }
        for (int offset = 0; offset < size; offset++) { Marshal.WriteByte(blob, offset, 0); }
    }
    // Each method marshals the structure once and keeps the password buffer's address and size.
    // The buffer is zeroed in a finally block and the credential freed in an outer one, so an
    // exception cannot skip either. If marshalling itself fails, the buffer's address is not
    // known and only the free runs.
    public static int Describe(string target, out string userName, out bool hasPassword) {
        userName = null;
        hasPassword = false;
        IntPtr pointer;
        if (!CredRead(target, CredTypeGeneric, 0, out pointer)) { return Marshal.GetLastWin32Error(); }
        try {
            IntPtr blob = IntPtr.Zero;
            int size = 0;
            try {
                Credential credential = (Credential)Marshal.PtrToStructure(pointer, typeof(Credential));
                blob = credential.CredentialBlob;
                size = credential.CredentialBlobSize;
                userName = Marshal.PtrToStringUni(credential.UserName);
                hasPassword = size > 0;
                return 0;
            } finally { Zero(blob, size); }
        } finally { CredFree(pointer); }
    }
    public static SecureString Password(string target) {
        IntPtr pointer;
        if (!CredRead(target, CredTypeGeneric, 0, out pointer)) {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }
        try {
            IntPtr blob = IntPtr.Zero;
            int size = 0;
            SecureString password = new SecureString();
            bool built = false;
            try {
                Credential credential = (Credential)Marshal.PtrToStructure(pointer, typeof(Credential));
                blob = credential.CredentialBlob;
                size = credential.CredentialBlobSize;
                for (int offset = 0; offset + 1 < size; offset += 2) {
                    password.AppendChar((char)Marshal.ReadInt16(blob, offset));
                }
                password.MakeReadOnly();
                built = true;
                return password;
            } finally {
                Zero(blob, size);
                if (!built) { password.Dispose(); }
            }
        } finally { CredFree(pointer); }
    }
}
'@
"#;

/// Whether a generic credential named `target` exists. Never reads the password.
pub(crate) fn credential(target: &str) -> Script {
    let body = format!(
        r#"{CREDENTIAL_TYPE}$target = {target}
$userName = $null
$hasPassword = $false
$code = [BadwireCredential]::Describe($target, [ref]$userName, [ref]$hasPassword)
[pscustomobject]@{{
    error_code = [int]$code
    user_name = $userName
    has_password = [bool]$hasPassword
}}"#,
        target = quote(target)
    );
    Script { name: "credential", body, timeout: HOST_TIMEOUT }
}

/// Asks the VM with ID `vm_id`, over PowerShell Direct with the credential named `target`, for
/// its name, Windows build and IPv4 addresses. Reads only, on both sides.
pub(crate) fn direct(vm_id: &str, target: &str) -> Script {
    let body = format!(
        r#"{credential}$answer = Invoke-Command -VMId ([guid]{vm_id}) -Credential $credential -ErrorAction Stop -ScriptBlock {{
    $ErrorActionPreference = 'Stop'
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal $identity
    $elevated = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    $sshd = $null
    $service = Get-Service -Name 'sshd' -ErrorAction SilentlyContinue
    if ($null -ne $service) {{ $sshd = [pscustomobject]@{{ status = [string]$service.Status; start_type = [string]$service.StartType }} }}
    $macs = @{{}}
    foreach ($adapter in @(Get-NetAdapter)) {{ $macs[[int]$adapter.ifIndex] = [string]$adapter.MacAddress }}
    $addresses = @(foreach ($ip in @(Get-NetIPAddress -AddressFamily IPv4)) {{
        [pscustomobject]@{{
            address = [string]$ip.IPAddress
            prefix_length = [int]$ip.PrefixLength
            origin = [string]$ip.PrefixOrigin
            interface = [string]$ip.InterfaceAlias
            mac = $macs[[int]$ip.InterfaceIndex]
        }}
    }})
    [pscustomobject]@{{
        computer = [string]$env:COMPUTERNAME
        build = [string]$os.BuildNumber
        user = [string]$identity.Name
        elevated = [bool]$elevated
        sshd = $sshd
        addresses = $addresses
    }}
}}
$credential = $null
$sshd = $null
if ($null -ne $answer.sshd) {{
    $sshd = [pscustomobject]@{{ status = [string]$answer.sshd.status; start_type = [string]$answer.sshd.start_type }}
}}
[pscustomobject]@{{
    computer = [string]$answer.computer
    build = [string]$answer.build
    user = [string]$answer.user
    elevated = [bool]$answer.elevated
    sshd = $sshd
    addresses = @(foreach ($ip in @($answer.addresses)) {{
        $mac = $null
        if ($null -ne $ip.mac) {{ $mac = [string]$ip.mac }}
        [pscustomobject]@{{
            address = [string]$ip.address
            prefix_length = [int]$ip.prefix_length
            origin = [string]$ip.origin
            interface = [string]$ip.interface
            mac = $mac
        }}
    }})
}}"#,
        credential = guest_credential(target),
        vm_id = quote(vm_id)
    );
    Script { name: "direct", body, timeout: DIRECT_TIMEOUT }
}

/// Script text that leaves in `$credential` the `PSCredential` for PowerShell Direct, built from
/// the generic credential named `target`. Every script that talks to the guest starts with it,
/// and no other script reads the password. The password goes from Credential Manager into a
/// read-only `SecureString` in this `powershell.exe` and is never printed, logged or stored.
pub(crate) fn guest_credential(target: &str) -> String {
    format!(
        r#"{CREDENTIAL_TYPE}$target = {target}
$userName = $null
$hasPassword = $false
$code = [BadwireCredential]::Describe($target, [ref]$userName, [ref]$hasPassword)
if ($code -ne 0) {{ throw "The credential could not be read (Win32 error $code)." }}
$credential = New-Object System.Management.Automation.PSCredential -ArgumentList $userName, ([BadwireCredential]::Password($target))
"#,
        target = quote(target)
    )
}
