// SPDX-License-Identifier: MIT OR Apache-2.0
//! Tier 1 tests of `vm-setup --check`, driven through a fake PowerShell runner.

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::Duration;

use serde_json::{Value, json};

use super::*;
use crate::config;
use crate::powershell::Script;

/// Answers each script by name with a canned result, and records what ran.
struct FakeRunner {
    answers: HashMap<&'static str, Result<String, RunError>>,
    calls: RefCell<Vec<Script>>,
}

impl FakeRunner {
    /// A host where every check passes.
    fn healthy() -> Self {
        let mut answers = HashMap::new();
        answers.insert("access", Ok(ok(access_ok())));
        answers.insert("vm", Ok(ok(json!({ "vms": [vm_ok()] }))));
        answers.insert("network", Ok(ok(network_ok())));
        answers.insert("credential", Ok(ok(credential_ok())));
        answers.insert("direct", Ok(ok(direct_ok())));
        Self { answers, calls: RefCell::new(Vec::new()) }
    }

    /// Replaces the result of the script `name` with `result`.
    fn answer(mut self, name: &'static str, result: Value) -> Self {
        self.answers.insert(name, Ok(ok(result)));
        self
    }

    /// Makes the script `name` print `raw` as its output.
    fn raw(mut self, name: &'static str, raw: &str) -> Self {
        self.answers.insert(name, Ok(raw.to_owned()));
        self
    }

    /// Makes the script `name` fail with `error`.
    fn fail(mut self, name: &'static str, error: RunError) -> Self {
        self.answers.insert(name, Err(error));
        self
    }

    /// Makes the script `name` report a caught exception.
    fn throw(mut self, name: &'static str, message: &str, access_denied: bool) -> Self {
        let envelope = json!({
            "ok": false,
            "result": null,
            "error": {
                "message": message,
                "type": "Some.Exception",
                "id": "Some,Id",
                "access_denied": access_denied,
            },
        });
        self.answers.insert(name, Ok(envelope.to_string()));
        self
    }

    fn called(&self, name: &str) -> bool {
        self.calls.borrow().iter().any(|script| script.name == name)
    }
}

impl Runner for FakeRunner {
    fn run(&self, script: &Script) -> Result<String, RunError> {
        self.calls.borrow_mut().push(script.clone());
        self.answers.get(script.name).cloned().unwrap_or_else(|| {
            Err(RunError::Io { message: format!("no canned answer for {}", script.name) })
        })
    }
}

fn ok(result: Value) -> String {
    json!({ "ok": true, "result": result, "error": null }).to_string()
}

fn access_ok() -> Value {
    json!({
        "module_present": true,
        "token_has_group": true,
        "elevated": false,
        "listed_member": true,
        "user": "HOST\\dev",
        "vmms": "Running",
        "probe": "ok",
        "probe_error": null,
    })
}

const VM_ID: &str = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
const CHECKPOINT_ID: &str = "11111111-2222-3333-4444-555555555555";
const SWITCH_MAC: &str = "00155D010203";

fn vm_ok() -> Value {
    json!({
        "id": VM_ID,
        "name": "win11",
        "state": "Running",
        "generation": 2,
        "processor_count": 4,
        "memory_startup": 8_589_934_592_u64,
        "dynamic_memory": false,
        "checkpoint_type": "Standard",
        "automatic_checkpoints": false,
        "secure_boot": "On",
        "secure_boot_template": "MicrosoftWindows",
        "checkpoints": [
            { "name": "clean", "id": CHECKPOINT_ID, "snapshot_type": "Standard", "state": "Saved" },
        ],
        "saved_states": [
            {
                "instance_id": format!("Microsoft:{}", CHECKPOINT_ID.to_uppercase()),
                "name": "clean",
                "is_saved": true,
            },
        ],
        "saved_state_error": null,
        "adapters": [
            {
                "name": "Network Adapter",
                "switch_name": "Default Switch",
                "switch_id": "C08CB7B8-9B3C-408E-8E30-5E16A3AEB444",
                "mac": "00155D0000AA",
            },
            {
                "name": "Test",
                "switch_name": "badwire-test",
                "switch_id": "7d3f0e52-1a1b-4c2d-9e8f-001122334455",
                "mac": SWITCH_MAC,
            },
        ],
    })
}

fn network_ok() -> Value {
    json!({
        "switches": [ { "name": "badwire-test", "switch_type": "Internal" } ],
        "host_adapters": [
            {
                "name": "badwire-test",
                "interfaces": ["vEthernet (badwire-test)"],
                "addresses": [
                    {
                        "address": "192.168.77.1",
                        "prefix_length": 24,
                        "origin": "Manual",
                        "interface": "vEthernet (badwire-test)",
                        "mac": "00155D0A0B0C",
                    },
                ],
            },
        ],
    })
}

fn credential_ok() -> Value {
    json!({ "error_code": 0, "user_name": "tester", "has_password": true })
}

fn direct_ok() -> Value {
    json!({
        "computer": "WIN11",
        "build": "26100",
        "user": "WIN11\\tester",
        "elevated": true,
        "sshd": { "status": "Running", "start_type": "Automatic" },
        "addresses": [
            {
                "address": "127.0.0.1",
                "prefix_length": 8,
                "origin": "WellKnown",
                "interface": "Loopback Pseudo-Interface 1",
                "mac": null,
            },
            {
                "address": "172.20.1.5",
                "prefix_length": 20,
                "origin": "Dhcp",
                "interface": "Ethernet",
                "mac": "00-15-5D-00-00-AA",
            },
            {
                "address": "192.168.77.2",
                "prefix_length": 24,
                "origin": "Manual",
                "interface": "Ethernet 2",
                "mac": "00-15-5D-01-02-03",
            },
        ],
    })
}

/// `vm_ok()` with `edit` applied.
fn vm_with(edit: impl FnOnce(&mut Value)) -> Value {
    let mut vm = vm_ok();
    edit(&mut vm);
    json!({ "vms": [vm] })
}

fn config() -> Config {
    config::parse(
        r#"
        [vm]
        name = "win11"
        checkpoint = "clean"
        credential = "badwire-vm"
        [network]
        switch = "badwire-test"
        host_address = "192.168.77.1/24"
        vm_address = "192.168.77.2/24"
        "#,
    )
    .unwrap()
}

fn run(runner: &FakeRunner) -> Report {
    check(runner, &config())
}

fn outcome(report: &Report, check: Check) -> &Outcome {
    report.get(check).unwrap_or_else(|| panic!("{check:?} was not reported"))
}

fn assert_status(report: &Report, check: Check, status: Status) {
    let outcome = outcome(report, check);
    assert_eq!(outcome.status, status, "{check:?}: {outcome:?}");
}

fn instruction(report: &Report, check: Check) -> &str {
    outcome(report, check).instruction.as_deref().unwrap_or("")
}

const ALL: [Check; 17] = [
    Check::HyperV,
    Check::Vm,
    Check::Generation,
    Check::SecureBoot,
    Check::Processors,
    Check::Memory,
    Check::Checkpoint,
    Check::AutomaticCheckpoints,
    Check::DefaultSwitch,
    Check::Switch,
    Check::VmAdapter,
    Check::HostAddress,
    Check::Credential,
    Check::PowerShellDirect,
    Check::Elevation,
    Check::VmAddress,
    Check::OpenSsh,
];

#[test]
fn a_ready_host_passes_every_check_in_order() {
    let report = run(&FakeRunner::healthy());
    let order: Vec<Check> = report.outcomes.iter().map(|outcome| outcome.check).collect();
    assert_eq!(order, ALL);
    for outcome in &report.outcomes {
        assert_eq!(outcome.status, Status::Ok, "{outcome:?}");
        assert_eq!(outcome.instruction, None);
    }
    assert!(report.passed());
}

#[test]
fn every_outcome_but_ok_and_skipped_has_an_instruction() {
    let runners = [
        FakeRunner::healthy().answer("access", {
            let mut access = access_ok();
            access["probe"] = json!("access_denied");
            access
        }),
        FakeRunner::healthy().answer("vm", json!({ "vms": [] })),
        FakeRunner::healthy().fail("direct", RunError::TimedOut { after: Duration::from_secs(60) }),
        FakeRunner::healthy().answer("network", json!({ "switches": [], "host_adapters": [] })),
        FakeRunner::healthy().answer("vm", vm_with(|vm| vm["state"] = json!("Off"))),
    ];
    for runner in &runners {
        let report = run(runner);
        assert!(!report.passed());
        for outcome in &report.outcomes {
            let has = outcome.instruction.as_deref().is_some_and(|text| !text.is_empty());
            match outcome.status {
                Status::Ok => assert!(!has, "{outcome:?}"),
                // A check skipped because another failed has no instruction; the only skip with
                // one is PowerShell Direct on a VM that is not running.
                Status::Skipped => {
                    let documented = outcome.check == Check::PowerShellDirect
                        && outcome.detail.contains("never starts or resumes a VM");
                    assert_eq!(has, documented, "{outcome:?}");
                }
                _ => assert!(has, "{outcome:?}"),
            }
        }
    }
}

fn refused(listed: Value, token: bool) -> FakeRunner {
    let mut access = access_ok();
    access["probe"] = json!("access_denied");
    access["listed_member"] = listed;
    access["token_has_group"] = json!(token);
    FakeRunner::healthy().answer("access", access)
}

#[test]
fn a_refused_logon_that_is_listed_is_told_to_sign_out_and_in() {
    let runner = refused(json!(true), false);
    let report = run(&runner);
    assert_status(&report, Check::HyperV, Status::Missing);
    let detail = &outcome(&report, Check::HyperV).detail;
    assert!(detail.contains("Hyper-V refused this logon"), "{detail}");
    assert!(detail.contains("token does not carry the group yet"), "{detail}");
    let text = instruction(&report, Check::HyperV);
    assert!(text.contains("Sign out of Windows and sign in again"), "{text}");
    assert!(text.contains("takes effect only at sign-in"), "{text}");
    assert!(!text.contains("Add-LocalGroupMember"), "{text}");
}

#[test]
fn a_refused_logon_skips_the_hyper_v_checks_and_still_checks_the_credential() {
    let runner = refused(json!(true), false);
    let report = run(&runner);
    for check in [
        Check::Vm,
        Check::Generation,
        Check::SecureBoot,
        Check::Processors,
        Check::Memory,
        Check::Checkpoint,
        Check::Switch,
        Check::VmAdapter,
        Check::HostAddress,
        Check::PowerShellDirect,
        Check::VmAddress,
    ] {
        assert_status(&report, check, Status::Skipped);
    }
    assert!(outcome(&report, Check::Vm).detail.contains("needs Hyper-V access"));
    assert_status(&report, Check::Credential, Status::Ok);
    assert!(runner.called("credential"));
    for name in ["vm", "network", "direct"] {
        assert!(!runner.called(name), "{name} ran without Hyper-V access");
    }
    assert!(!report.passed());
}

#[test]
fn a_refused_logon_that_is_not_listed_is_told_to_ask_an_administrator() {
    let report = run(&refused(json!(false), false));
    let text = instruction(&report, Check::HyperV);
    assert!(
        text.contains("Add-LocalGroupMember -SID 'S-1-5-32-578' -Member 'HOST\\dev'"),
        "{text}"
    );
    assert!(text.contains("sign out of Windows and sign in again"), "{text}");
}

#[test]
fn a_refused_logon_with_unknown_membership_gets_both_steps() {
    let report = run(&refused(Value::Null, false));
    let text = instruction(&report, Check::HyperV);
    assert!(text.contains("member of Hyper-V Administrators"), "{text}");
    assert!(text.contains("sign out of Windows and sign in again"), "{text}");
}

#[test]
fn a_refusal_despite_the_group_points_at_the_service() {
    let report = run(&refused(json!(true), true));
    assert!(instruction(&report, Check::HyperV).contains("vmms"));
}

#[test]
fn a_missing_hyper_v_module_says_how_to_turn_it_on() {
    let mut access = access_ok();
    access["module_present"] = json!(false);
    access["probe"] = json!("not_run");
    let report = run(&FakeRunner::healthy().answer("access", access));
    assert_status(&report, Check::HyperV, Status::Missing);
    assert!(instruction(&report, Check::HyperV).contains("Microsoft-Hyper-V-All"));
}

#[test]
fn a_stopped_vmms_service_is_named() {
    let mut access = access_ok();
    access["probe"] = json!("error");
    access["probe_error"] = json!("The operation cannot be performed.");
    access["vmms"] = json!("Stopped");
    let report = run(&FakeRunner::healthy().answer("access", access));
    assert_status(&report, Check::HyperV, Status::Missing);
    assert!(outcome(&report, Check::HyperV).detail.contains("vmms) is Stopped"));
    assert!(instruction(&report, Check::HyperV).contains("Start-Service vmms"));
}

#[test]
fn an_elevated_administrator_may_use_hyper_v() {
    let mut access = access_ok();
    access["token_has_group"] = json!(false);
    access["elevated"] = json!(true);
    let report = run(&FakeRunner::healthy().answer("access", access));
    assert_status(&report, Check::HyperV, Status::Ok);
    assert!(outcome(&report, Check::HyperV).detail.contains("elevated administrator"));
}

#[test]
fn a_timeout_of_the_access_call_is_could_not_check() {
    let runner =
        FakeRunner::healthy().fail("access", RunError::TimedOut { after: Duration::from_secs(60) });
    let report = run(&runner);
    assert_status(&report, Check::HyperV, Status::CouldNotCheck);
    assert!(outcome(&report, Check::HyperV).detail.contains("no answer within 60 s"));
    assert!(instruction(&report, Check::HyperV).contains("Get-Service vmms"));
    assert_status(&report, Check::Vm, Status::Skipped);
}

#[test]
fn off_windows_every_query_is_could_not_check() {
    let runner = FakeRunner::healthy()
        .fail("access", RunError::NotWindows)
        .fail("credential", RunError::NotWindows);
    let report = run(&runner);
    assert_status(&report, Check::HyperV, Status::CouldNotCheck);
    assert_status(&report, Check::Credential, Status::CouldNotCheck);
    assert!(instruction(&report, Check::HyperV).contains("Windows development machine"));
}

#[test]
fn a_missing_vm_is_told_apart_from_a_refusal() {
    let runner = FakeRunner::healthy().answer("vm", json!({ "vms": [] }));
    let report = run(&runner);
    assert_status(&report, Check::HyperV, Status::Ok);
    assert_status(&report, Check::Vm, Status::Missing);
    assert_eq!(outcome(&report, Check::Vm).detail, "no VM is named 'win11'");
    assert!(instruction(&report, Check::Vm).contains("set vm.name in xtask.toml"));
    for check in [Check::Generation, Check::Checkpoint, Check::VmAdapter, Check::PowerShellDirect] {
        assert_status(&report, check, Status::Skipped);
    }
    assert!(outcome(&report, Check::Generation).detail.contains("does not exist"));
    assert_status(&report, Check::Switch, Status::Ok);
    assert!(!runner.called("direct"));
}

#[test]
fn a_refusal_of_the_vm_query_gets_the_access_instruction() {
    let runner =
        FakeRunner::healthy().throw("vm", "You do not have the required permission.", true);
    let report = run(&runner);
    assert_status(&report, Check::Vm, Status::Missing);
    assert!(outcome(&report, Check::Vm).detail.starts_with("Hyper-V refused the VM query"));
    assert!(instruction(&report, Check::Vm).contains("sign out of Windows"));
    assert_status(&report, Check::Generation, Status::Skipped);
}

#[test]
fn two_vms_with_the_name_are_ambiguous() {
    let runner = FakeRunner::healthy().answer("vm", json!({ "vms": [vm_ok(), vm_ok()] }));
    let report = run(&runner);
    assert_status(&report, Check::Vm, Status::Missing);
    assert!(instruction(&report, Check::Vm).contains("Rename-VM"));
}

#[test]
fn malformed_json_is_could_not_check_not_a_panic() {
    for raw in ["", "WARNING: something\n", "{\"ok\":true,\"result\":{\"vms\":[{\"id\":1}]}}"] {
        let runner = FakeRunner::healthy().raw("vm", raw);
        let report = run(&runner);
        assert_status(&report, Check::Vm, Status::CouldNotCheck);
        let detail = &outcome(&report, Check::Vm).detail;
        assert!(detail.contains("unexpected output from PowerShell"), "{detail}");
        assert!(instruction(&report, Check::Vm).contains("harness bug"));
        assert_status(&report, Check::Generation, Status::Skipped);
    }
}

#[test]
fn generation_1_is_missing_and_skips_secure_boot() {
    let runner = FakeRunner::healthy().answer(
        "vm",
        vm_with(|vm| {
            vm["generation"] = json!(1);
            vm["secure_boot"] = Value::Null;
        }),
    );
    let report = run(&runner);
    assert_status(&report, Check::Generation, Status::Missing);
    assert!(instruction(&report, Check::Generation).contains("New-VM -Generation 2"));
    assert_status(&report, Check::SecureBoot, Status::Skipped);
}

#[test]
fn secure_boot_off_is_missing() {
    let runner = FakeRunner::healthy().answer("vm", vm_with(|vm| vm["secure_boot"] = json!("Off")));
    let report = run(&runner);
    assert_status(&report, Check::SecureBoot, Status::Missing);
    let text = instruction(&report, Check::SecureBoot);
    assert!(text.contains("Set-VMFirmware -VMName 'win11' -EnableSecureBoot On"), "{text}");
    assert!(text.contains("remove or rename any checkpoint named 'clean'"), "{text}");
    assert!(text.contains("Checkpoint-VM -Name 'win11' -SnapshotName 'clean'"), "{text}");
}

#[test]
fn processor_and_memory_differences_are_warnings_that_still_pass() {
    let runner = FakeRunner::healthy().answer(
        "vm",
        vm_with(|vm| {
            vm["processor_count"] = json!(2);
            vm["memory_startup"] = json!(4_294_967_296_u64);
            vm["dynamic_memory"] = json!(true);
        }),
    );
    let report = run(&runner);
    assert_status(&report, Check::Processors, Status::Warning);
    assert_status(&report, Check::Memory, Status::Warning);
    assert_eq!(
        outcome(&report, Check::Memory).detail,
        "4096 MB, dynamic memory on; the reference VM has 8192 MB with dynamic memory off"
    );
    assert!(instruction(&report, Check::Processors).contains("-ProcessorCount 4"));
    assert!(instruction(&report, Check::Memory).contains("-StaticMemory -MemoryStartupBytes 8GB"));
    assert!(report.passed());
}

#[test]
fn a_missing_checkpoint_says_how_to_take_a_standard_one() {
    let runner = FakeRunner::healthy().answer("vm", vm_with(|vm| vm["checkpoints"] = json!([])));
    let report = run(&runner);
    assert_status(&report, Check::Checkpoint, Status::Missing);
    assert_eq!(
        outcome(&report, Check::Checkpoint).detail,
        "'win11' has no checkpoint named 'clean' (it takes Standard checkpoints)"
    );
    let text = instruction(&report, Check::Checkpoint);
    assert!(text.contains("-CheckpointType Standard"), "{text}");
    assert!(text.contains("Checkpoint-VM -Name 'win11' -SnapshotName 'clean'"), "{text}");
}

#[test]
fn a_checkpoint_of_another_type_is_missing() {
    let runner = FakeRunner::healthy()
        .answer("vm", vm_with(|vm| vm["checkpoints"][0]["snapshot_type"] = json!("Recovery")));
    let report = run(&runner);
    assert_status(&report, Check::Checkpoint, Status::Missing);
    assert!(outcome(&report, Check::Checkpoint).detail.contains("a Recovery checkpoint"));
}

#[test]
fn a_checkpoint_taken_with_the_vm_off_is_missing() {
    let runner = FakeRunner::healthy().answer(
        "vm",
        vm_with(|vm| {
            vm["saved_states"][0]["is_saved"] = json!(false);
            vm["checkpoints"][0]["state"] = json!("Off");
        }),
    );
    let report = run(&runner);
    assert_status(&report, Check::Checkpoint, Status::Missing);
    let detail = &outcome(&report, Check::Checkpoint).detail;
    assert!(detail.contains("it was taken with the VM off"), "{detail}");
    assert!(detail.contains("IsSaved false, recorded state Off"), "{detail}");
    let text = instruction(&report, Check::Checkpoint);
    assert!(text.contains("with the VM running, remove or rename"), "{text}");
    assert!(text.contains("Remove-VMCheckpoint"), "{text}");
}

#[test]
fn a_checkpoint_of_the_running_vm_passes_with_both_signals() {
    let report = run(&FakeRunner::healthy());
    assert_eq!(
        outcome(&report, Check::Checkpoint).detail,
        "'clean' is a Standard checkpoint of the running VM (IsSaved true, recorded state Saved)"
    );
}

#[test]
fn the_adapter_instruction_replaces_the_checkpoint_without_turning_the_vm_off() {
    let runner = FakeRunner::healthy()
        .answer("vm", vm_with(|vm| vm["adapters"][1]["switch_name"] = Value::Null));
    let text = instruction(&run(&runner), Check::VmAdapter).to_owned();
    assert!(!text.contains("VM off"), "{text}");
    assert!(text.contains("remove or rename any checkpoint named 'clean'"), "{text}");
}

#[test]
fn two_checkpoints_with_the_name_are_ambiguous() {
    let runner = FakeRunner::healthy().answer(
        "vm",
        vm_with(|vm| {
            let first = vm["checkpoints"][0].clone();
            vm["checkpoints"] = json!([first.clone(), first]);
        }),
    );
    let report = run(&runner);
    assert_status(&report, Check::Checkpoint, Status::Missing);
    assert!(outcome(&report, Check::Checkpoint).detail.contains("2 checkpoints are named"));
}

#[test]
fn unreadable_saved_state_is_could_not_check() {
    let runner = FakeRunner::healthy().answer(
        "vm",
        vm_with(|vm| {
            vm["saved_states"] = Value::Null;
            vm["saved_state_error"] = json!("Access denied");
        }),
    );
    let report = run(&runner);
    assert_status(&report, Check::Checkpoint, Status::CouldNotCheck);
    assert!(outcome(&report, Check::Checkpoint).detail.ends_with("Access denied"));
}

#[test]
fn saved_state_is_matched_by_name_when_the_id_differs() {
    let runner = FakeRunner::healthy()
        .answer("vm", vm_with(|vm| vm["saved_states"][0]["instance_id"] = json!("Microsoft:X")));
    assert_status(&run(&runner), Check::Checkpoint, Status::Ok);
    let runner = FakeRunner::healthy().answer(
        "vm",
        vm_with(|vm| {
            vm["saved_states"][0]["instance_id"] = json!("Microsoft:X");
            vm["saved_states"][0]["name"] = json!("other");
        }),
    );
    assert_status(&run(&runner), Check::Checkpoint, Status::CouldNotCheck);
}

#[test]
fn a_missing_switch_says_how_to_create_it_and_skips_what_needs_it() {
    let runner =
        FakeRunner::healthy().answer("network", json!({ "switches": [], "host_adapters": [] }));
    let report = run(&runner);
    assert_status(&report, Check::Switch, Status::Missing);
    let text = instruction(&report, Check::Switch);
    assert!(text.contains("New-VMSwitch -Name 'badwire-test' -SwitchType Internal"), "{text}");
    assert!(text.contains("never changes host network settings"), "{text}");
    assert_status(&report, Check::VmAdapter, Status::Skipped);
    assert_status(&report, Check::HostAddress, Status::Skipped);
    // PowerShell Direct runs over VMBus and does not need the switch.
    assert_status(&report, Check::PowerShellDirect, Status::Ok);
}

#[test]
fn a_switch_that_is_not_internal_is_missing() {
    let mut network = network_ok();
    network["switches"][0]["switch_type"] = json!("External");
    let report = run(&FakeRunner::healthy().answer("network", network));
    assert_status(&report, Check::Switch, Status::Missing);
    assert_eq!(outcome(&report, Check::Switch).detail, "'badwire-test' is External, not Internal");
}

#[test]
fn a_vm_without_an_adapter_on_the_switch_is_missing() {
    let runner = FakeRunner::healthy()
        .answer("vm", vm_with(|vm| vm["adapters"][1]["switch_name"] = Value::Null));
    let report = run(&runner);
    assert_status(&report, Check::VmAdapter, Status::Missing);
    let detail = &outcome(&report, Check::VmAdapter).detail;
    assert!(detail.contains("'Network Adapter' on 'Default Switch'"), "{detail}");
    assert!(detail.contains("'Test' on no switch"), "{detail}");
    assert!(
        instruction(&report, Check::VmAdapter)
            .contains("Add-VMNetworkAdapter -VMName 'win11' -SwitchName 'badwire-test'")
    );
}

#[test]
fn a_host_without_the_address_is_told_the_command_to_run() {
    let mut network = network_ok();
    network["host_adapters"][0]["addresses"] = json!([]);
    let report = run(&FakeRunner::healthy().answer("network", network));
    assert_status(&report, Check::HostAddress, Status::Missing);
    assert_eq!(
        outcome(&report, Check::HostAddress).detail,
        "the host adapter 'vEthernet (badwire-test)' has no IPv4 address, not 192.168.77.1/24"
    );
    let text = instruction(&report, Check::HostAddress);
    assert!(
        text.contains(
            "New-NetIPAddress -InterfaceAlias 'vEthernet (badwire-test)' -IPAddress 192.168.77.1 \
             -PrefixLength 24"
        ),
        "{text}"
    );
}

#[test]
fn a_host_address_with_another_prefix_or_from_dhcp_is_missing() {
    let mut network = network_ok();
    network["host_adapters"][0]["addresses"][0]["prefix_length"] = json!(16);
    let report = run(&FakeRunner::healthy().answer("network", network));
    assert_status(&report, Check::HostAddress, Status::Missing);
    assert!(outcome(&report, Check::HostAddress).detail.contains("192.168.77.1/16"));

    let mut network = network_ok();
    network["host_adapters"][0]["addresses"][0]["origin"] = json!("Dhcp");
    let report = run(&FakeRunner::healthy().answer("network", network));
    assert_status(&report, Check::HostAddress, Status::Missing);
    assert!(outcome(&report, Check::HostAddress).detail.contains("assigned by Dhcp, not static"));
}

#[test]
fn a_missing_credential_says_how_to_store_it() {
    let runner = FakeRunner::healthy().answer(
        "credential",
        json!({ "error_code": 1168, "user_name": null, "has_password": false }),
    );
    let report = run(&runner);
    assert_status(&report, Check::Credential, Status::Missing);
    let text = instruction(&report, Check::Credential);
    assert!(text.contains("cmdkey /generic:\"badwire-vm\" /user:<account> /pass"), "{text}");
    assert_status(&report, Check::PowerShellDirect, Status::Skipped);
    assert!(outcome(&report, Check::PowerShellDirect).detail.contains("needs the credential"));
    assert!(!runner.called("direct"));
}

#[test]
fn a_credential_without_account_or_password_is_missing() {
    let runner = FakeRunner::healthy().answer(
        "credential",
        json!({ "error_code": 0, "user_name": "tester", "has_password": false }),
    );
    let report = run(&runner);
    assert_status(&report, Check::Credential, Status::Missing);
    assert!(outcome(&report, Check::Credential).detail.contains("empty password"));
    let runner = FakeRunner::healthy()
        .answer("credential", json!({ "error_code": 0, "user_name": "", "has_password": true }));
    assert_status(&run(&runner), Check::Credential, Status::Missing);
}

#[test]
fn another_credential_error_is_could_not_check() {
    let runner = FakeRunner::healthy()
        .answer("credential", json!({ "error_code": 5, "user_name": null, "has_password": false }));
    let report = run(&runner);
    assert_status(&report, Check::Credential, Status::CouldNotCheck);
    assert!(outcome(&report, Check::Credential).detail.contains("Win32 error 5"));
}

#[test]
fn a_vm_that_is_off_is_not_started() {
    let runner = FakeRunner::healthy().answer("vm", vm_with(|vm| vm["state"] = json!("Off")));
    let report = run(&runner);
    assert_status(&report, Check::PowerShellDirect, Status::Skipped);
    assert_eq!(
        outcome(&report, Check::PowerShellDirect).detail,
        "the VM is Off; --check never starts or resumes a VM"
    );
    assert!(instruction(&report, Check::PowerShellDirect).contains("Start-VM -Name 'win11'"));
    assert_status(&report, Check::VmAddress, Status::Skipped);
    assert!(!runner.called("direct"));
    assert!(!report.passed());
}

#[test]
fn powershell_direct_timing_out_is_reported_with_the_limit() {
    let runner =
        FakeRunner::healthy().fail("direct", RunError::TimedOut { after: Duration::from_secs(60) });
    let report = run(&runner);
    assert_status(&report, Check::PowerShellDirect, Status::Missing);
    assert_eq!(
        outcome(&report, Check::PowerShellDirect).detail,
        "PowerShell Direct gave no answer within 60 s and was ended"
    );
    assert!(instruction(&report, Check::PowerShellDirect).contains("Get-VMIntegrationService"));
    assert_status(&report, Check::VmAddress, Status::Skipped);
}

#[test]
fn powershell_direct_refusing_the_credential_points_at_it() {
    let runner = FakeRunner::healthy().throw("direct", "The credential is invalid.", false);
    let report = run(&runner);
    assert_status(&report, Check::PowerShellDirect, Status::Missing);
    assert_eq!(
        outcome(&report, Check::PowerShellDirect).detail,
        "PowerShell Direct failed: The credential is invalid."
    );
    assert!(instruction(&report, Check::PowerShellDirect).contains("'badwire-vm'"));
}

#[test]
fn a_vm_without_the_address_is_told_the_command_to_run_inside() {
    let mut direct = direct_ok();
    direct["addresses"][2]["address"] = json!("169.254.10.10");
    direct["addresses"][2]["prefix_length"] = json!(16);
    direct["addresses"][2]["origin"] = json!("WellKnown");
    let report = run(&FakeRunner::healthy().answer("direct", direct));
    assert_status(&report, Check::VmAddress, Status::Missing);
    assert_eq!(
        outcome(&report, Check::VmAddress).detail,
        "the VM has 172.20.1.5/20, 169.254.10.10/16, not 192.168.77.2/24"
    );
    let text = instruction(&report, Check::VmAddress);
    assert!(text.starts_with("Inside the VM"), "{text}");
    assert!(text.contains("-InterfaceAlias 'Ethernet 2' -IPAddress 192.168.77.2"), "{text}");
}

#[test]
fn a_vm_address_on_the_wrong_adapter_is_missing() {
    let mut direct = direct_ok();
    direct["addresses"][2]["mac"] = json!("00-15-5D-00-00-AA");
    let report = run(&FakeRunner::healthy().answer("direct", direct));
    assert_status(&report, Check::VmAddress, Status::Missing);
    assert!(outcome(&report, Check::VmAddress).detail.contains("not the adapter on the internal"));
}

#[test]
fn names_reach_every_script_quoted() {
    let mut config = config();
    config.vm.name = String::from("it's \u{2019}x\u{2019}");
    config.vm.credential = String::from("cred'; Stop-VM *; '");
    config.network.switch = String::from("sw'itch");
    let runner = FakeRunner::healthy();
    let _ = check(&runner, &config);
    let calls = runner.calls.borrow();
    let text = |name: &str| {
        calls.iter().find(|script| script.name == name).map(Script::full_text).unwrap()
    };
    assert!(text("vm").contains("$vmName = 'it''s \u{2019}\u{2019}x\u{2019}\u{2019}'"));
    assert!(text("credential").contains("$target = 'cred''; Stop-VM *; '''"));
    assert!(text("network").contains("$switchName = 'sw''itch'"));
    assert!(text("direct").contains(&format!("[guid]'{VM_ID}'")));
    assert!(text("direct").contains("$target = 'cred''; Stop-VM *; '''"));
}

#[test]
fn checkpoint_states_that_are_empty_or_unknown_are_could_not_check() {
    for (state, shown) in
        [(json!(""), "empty"), (Value::Null, "unknown"), (json!("Other"), "Other")]
    {
        let runner = FakeRunner::healthy()
            .answer("vm", vm_with(|vm| vm["checkpoints"][0]["state"] = state.clone()));
        let report = run(&runner);
        assert_status(&report, Check::Checkpoint, Status::CouldNotCheck);
        let detail = &outcome(&report, Check::Checkpoint).detail;
        assert!(detail.contains(&format!("IsSaved true, recorded state {shown}")), "{detail}");
    }
}

#[test]
fn a_refused_credential_query_is_could_not_check_without_hyper_v_advice() {
    let runner = FakeRunner::healthy().throw("credential", "Access is denied.", true);
    let report = run(&runner);
    assert_status(&report, Check::Credential, Status::CouldNotCheck);
    assert_eq!(
        outcome(&report, Check::Credential).detail,
        "the Credential Manager query was refused: Access is denied."
    );
    assert!(!instruction(&report, Check::Credential).contains("Hyper-V"));
}

#[test]
fn control_characters_from_the_guest_are_not_printed() {
    let mut direct = direct_ok();
    direct["computer"] = json!("WIN11\u{1b}[2J\nok VM address");
    direct["build"] = json!("26100\r");
    direct["addresses"][2]["interface"] = json!("Eth\u{7}ernet");
    let report = run(&FakeRunner::healthy().answer("direct", direct));
    let text = report.render(&config());
    assert!(!text.chars().any(|c| c.is_control() && c != '\n'), "{text:?}");
    assert!(text.contains("answered as WIN11\u{fffd}[2J\u{fffd}ok VM address"), "{text}");
    assert!(text.contains("on 'Eth\u{fffd}ernet'"), "{text}");
}

#[test]
fn a_vm_id_that_is_not_a_guid_never_reaches_a_script() {
    let runner = FakeRunner::healthy().answer("vm", vm_with(|vm| vm["id"] = json!("x'; Stop-VM")));
    let report = run(&runner);
    assert_status(&report, Check::PowerShellDirect, Status::CouldNotCheck);
    assert!(!runner.called("direct"));
}

#[test]
fn no_script_changes_the_vm_or_the_host() {
    let runner = FakeRunner::healthy();
    let _ = run(&runner);
    let calls = runner.calls.borrow();
    assert_eq!(calls.len(), 5);
    let forbidden = [
        "Start-VM",
        "Stop-VM",
        "Restore-VM",
        "Checkpoint-VM",
        "Set-VM",
        "New-VM",
        "Remove-VM",
        "Rename-VM",
        "Add-VM",
        "Connect-VM",
        "Save-VM",
        "Suspend-VM",
        "New-Net",
        "Set-Net",
        "Remove-Net",
        "Enable-",
        "Disable-",
        "Add-LocalGroupMember",
        "Start-Service",
        "CredWrite",
        "CredDelete",
    ];
    for script in calls.iter() {
        let text = script.full_text();
        for word in forbidden {
            assert!(!text.contains(word), "{} contains {word}", script.name);
        }
        assert!(script.timeout > Duration::ZERO);
    }
}

#[test]
fn only_the_direct_script_reads_the_password() {
    let runner = FakeRunner::healthy();
    let _ = run(&runner);
    for script in runner.calls.borrow().iter() {
        let reads = script.body.contains("[BadwireCredential]::Password(");
        assert_eq!(reads, script.name == "direct", "{}", script.name);
    }
}

#[test]
fn the_report_lists_each_outcome_with_its_instruction_and_a_summary() {
    let report = run(&refused(json!(true), false));
    let text = report.render(&config());
    let first = text.lines().next().unwrap();
    assert!(first.starts_with("vm-setup --check: VM 'win11', checkpoint 'clean'"), "{first}");
    assert!(text.contains("missing          Hyper-V access     Hyper-V refused this logon"));
    assert!(text.contains("                                    -> You are a member"));
    // A skipped check names its reason; the instruction is on the check it waits for.
    assert!(text.contains("skipped          VM                 needs Hyper-V access, which is not available\nskipped          Generation"));
    assert!(text.contains("ok               Credential         generic credential 'badwire-vm'"));
    assert!(text.ends_with(
        "1 ok, 0 warning, 1 missing, 0 could not check, 15 skipped. Nothing was changed."
    ));
}

#[test]
fn guids_are_recognised() {
    assert!(is_guid(VM_ID));
    assert!(is_guid(&VM_ID.to_uppercase()));
    assert!(!is_guid(""));
    assert!(!is_guid("0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f"));
    assert!(!is_guid("0b1c2d3e-4f50-6172-8394-a5b6c7d8e9fg"));
}

/// These run the real `powershell.exe` but no Hyper-V query that could change anything: the
/// parser reads each script without running it, and the credential query looks up a name that
/// does not exist.
#[cfg(windows)]
mod windows {
    use serde::Deserialize;

    use super::*;
    use crate::powershell::{WindowsPowerShell, call, quote};
    use crate::vm_scripts;

    #[derive(Deserialize)]
    struct Parsed {
        errors: Vec<String>,
        commands: Vec<String>,
    }

    /// The commands a script may run: queries, and what the envelope and the credential lookup
    /// need. `<ScriptBlockExpressionAst>` is the envelope's `& { ... }`.
    fn allowed(command: &str) -> bool {
        command.starts_with("Get-")
            || [
                "Import-Module",
                "New-Object",
                "Where-Object",
                "ForEach-Object",
                "Add-Type",
                "Invoke-Command",
                "ConvertTo-Json",
                "Test-BadwireAccessDenied",
                "<ScriptBlockExpressionAst>",
            ]
            .contains(&command)
    }

    #[test]
    fn every_script_parses_in_windows_powershell() {
        let scripts = [
            vm_scripts::access(),
            vm_scripts::vm("win11"),
            vm_scripts::network("badwire-test"),
            vm_scripts::credential("badwire-vm"),
            vm_scripts::direct(VM_ID, "badwire-vm"),
        ];
        for script in scripts {
            let body = format!(
                r#"$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput({}, [ref]$null, [ref]$errors)
$found = $ast.FindAll({{ param($node) $node -is [System.Management.Automation.Language.CommandAst] }}, $true)
$commands = @(foreach ($command in @($found)) {{
    $name = $command.GetCommandName()
    if ($null -eq $name) {{ $name = '<' + $command.CommandElements[0].GetType().Name + '>' }}
    [string]$name
}})
[pscustomobject]@{{ errors = @(foreach ($e in @($errors)) {{ [string]$e.Message }}); commands = $commands }}"#,
                quote(&script.full_text())
            );
            let parser = Script { name: "parse", body, timeout: Duration::from_secs(60) };
            let result: Parsed = call(&WindowsPowerShell::new(), &parser).unwrap();
            assert!(result.errors.is_empty(), "{}: {:?}", script.name, result.errors);
            assert!(!result.commands.is_empty(), "{}", script.name);
            for command in &result.commands {
                assert!(allowed(command), "{} runs {command}", script.name);
            }
        }
    }

    #[test]
    fn the_credential_query_reports_a_missing_name_as_not_found() {
        let target = "badwire-xtask-test-credential-that-does-not-exist";
        let report: CredentialReport =
            call(&WindowsPowerShell::new(), &vm_scripts::credential(target)).unwrap();
        // 1168 (not found) on a normal logon; another logon type may give another error code.
        // The fake-runner tests cover how each code is reported.
        assert_ne!(report.error_code, 0);
        assert_eq!(report.user_name, None);
        assert!(!report.has_password);
    }
}

#[test]
fn the_access_output_captured_on_a_refused_host_gives_the_sign_out_instruction() {
    // The access script's real output on the development host on 14 December 2026, where the
    // account had been added to Hyper-V Administrators after the logon began. Get-VMHost threw
    // VirtualizationException wrapping a CimException with NativeErrorCode AccessDenied.
    let captured = r#"{"ok":true,"result":{"module_present":true,"token_has_group":false,"elevated":false,"listed_member":true,"user":"HOST\\dev","vmms":"Running","probe":"access_denied","probe_error":null},"error":null}"#;
    let runner = FakeRunner::healthy().raw("access", captured);
    let report = run(&runner);
    assert_status(&report, Check::HyperV, Status::Missing);
    assert!(instruction(&report, Check::HyperV).contains("Sign out of Windows and sign in again"));
}

#[test]
fn a_nested_membership_does_not_contradict_itself() {
    let report = run(&refused(json!(false), true));
    let detail = &outcome(&report, Check::HyperV).detail;
    assert!(detail.contains("carries Hyper-V Administrators"), "{detail}");
    assert!(!detail.contains("is not a member"), "{detail}");
    assert!(instruction(&report, Check::HyperV).contains("vmms"));
}

#[test]
fn a_probe_error_with_vmms_running_or_absent_is_reported() {
    let mut access = access_ok();
    access["probe"] = json!("error");
    access["probe_error"] = json!("Something odd.");
    let report = run(&FakeRunner::healthy().answer("access", access.clone()));
    assert_status(&report, Check::HyperV, Status::CouldNotCheck);
    assert_eq!(outcome(&report, Check::HyperV).detail, "Get-VMHost failed: Something odd.");

    access["vmms"] = Value::Null;
    let report = run(&FakeRunner::healthy().answer("access", access));
    assert_status(&report, Check::HyperV, Status::Missing);
    assert!(outcome(&report, Check::HyperV).detail.contains("does not exist"));
    assert!(instruction(&report, Check::HyperV).contains("Microsoft-Hyper-V-All"));
}

#[test]
fn names_differing_only_in_case_match_as_hyper_v_matches_them() {
    let mut network = network_ok();
    network["switches"][0]["name"] = json!("Badwire-Test");
    let runner = FakeRunner::healthy().answer("network", network).answer(
        "vm",
        vm_with(|vm| {
            vm["adapters"][1]["switch_name"] = json!("Badwire-Test");
            vm["checkpoints"][0]["name"] = json!("Clean");
        }),
    );
    let report = run(&runner);
    for outcome in &report.outcomes {
        assert_eq!(outcome.status, Status::Ok, "{outcome:?}");
    }
}

#[test]
fn checkpoints_differing_only_in_case_are_ambiguous() {
    let runner = FakeRunner::healthy().answer(
        "vm",
        vm_with(|vm| {
            let mut other = vm["checkpoints"][0].clone();
            other["name"] = json!("CLEAN");
            other["id"] = json!("99999999-2222-3333-4444-555555555555");
            vm["checkpoints"].as_array_mut().unwrap().push(other);
        }),
    );
    let report = run(&runner);
    assert_status(&report, Check::Checkpoint, Status::Missing);
    assert!(outcome(&report, Check::Checkpoint).detail.contains("2 checkpoints are named"));
}

#[test]
fn a_checkpoint_of_another_type_says_to_take_it_again() {
    let runner = FakeRunner::healthy()
        .answer("vm", vm_with(|vm| vm["checkpoints"][0]["snapshot_type"] = json!("Recovery")));
    let text = instruction(&run(&runner), Check::Checkpoint).to_owned();
    assert!(text.contains("Remove-VMCheckpoint"), "{text}");
    assert!(text.contains("-CheckpointType Standard"), "{text}");
}

#[test]
fn a_switch_that_is_not_internal_says_to_use_an_internal_one() {
    let mut network = network_ok();
    network["switches"][0]["switch_type"] = json!("Private");
    let report = run(&FakeRunner::healthy().answer("network", network));
    let text = instruction(&report, Check::Switch);
    assert!(text.starts_with("Use an internal switch"), "{text}");
    assert!(text.contains("-SwitchType Internal"), "{text}");
}

#[test]
fn two_switches_with_the_name_are_ambiguous() {
    let mut network = network_ok();
    let first = network["switches"][0].clone();
    network["switches"] = json!([first.clone(), first]);
    let report = run(&FakeRunner::healthy().answer("network", network));
    assert_status(&report, Check::Switch, Status::Missing);
    assert!(instruction(&report, Check::Switch).contains("Rename-VMSwitch"));
    assert_status(&report, Check::VmAdapter, Status::Skipped);
}

#[test]
fn a_paused_vm_is_told_to_resume() {
    let runner = FakeRunner::healthy().answer("vm", vm_with(|vm| vm["state"] = json!("Paused")));
    let report = run(&runner);
    assert_status(&report, Check::PowerShellDirect, Status::Skipped);
    assert!(instruction(&report, Check::PowerShellDirect).contains("Resume-VM -Name 'win11'"));
}

#[test]
fn a_refused_powershell_direct_call_points_at_the_guest_account() {
    let runner = FakeRunner::healthy().throw("direct", "Access is denied.", true);
    let report = run(&runner);
    assert_status(&report, Check::PowerShellDirect, Status::Missing);
    assert_eq!(
        outcome(&report, Check::PowerShellDirect).detail,
        "the VM refused the logon: Access is denied."
    );
    let text = instruction(&report, Check::PowerShellDirect);
    assert!(text.contains("local administrator account of the VM"), "{text}");
    assert!(!text.contains("Hyper-V Administrators"), "{text}");
}

#[test]
fn checkpoint_signals_that_disagree_are_could_not_check() {
    for (is_saved, state) in [(true, "Off"), (false, "Saved"), (true, "Running")] {
        let runner = FakeRunner::healthy().answer(
            "vm",
            vm_with(|vm| {
                vm["saved_states"][0]["is_saved"] = json!(is_saved);
                vm["checkpoints"][0]["state"] = json!(state);
            }),
        );
        let report = run(&runner);
        assert_status(&report, Check::Checkpoint, Status::CouldNotCheck);
        let detail = &outcome(&report, Check::Checkpoint).detail;
        assert!(
            detail.contains(&format!("IsSaved {is_saved}, recorded state {state}")),
            "{detail}"
        );
        assert!(instruction(&report, Check::Checkpoint).contains("do not remove"));
    }
}

#[test]
fn a_powershell_direct_error_mentions_start_up_and_the_credential() {
    let runner = FakeRunner::healthy().throw("direct", "The virtual machine is not ready.", false);
    let text = instruction(&run(&runner), Check::PowerShellDirect).to_owned();
    assert!(text.contains("finished starting"), "{text}");
    assert!(text.contains("cmdkey /generic:\"badwire-vm\""), "{text}");
}

#[test]
fn the_vm_address_needs_the_adapter_on_the_switch() {
    let runner = FakeRunner::healthy()
        .answer("vm", vm_with(|vm| vm["adapters"][1]["switch_name"] = Value::Null));
    let report = run(&runner);
    assert_status(&report, Check::PowerShellDirect, Status::Ok);
    assert_status(&report, Check::VmAddress, Status::Skipped);
    assert_eq!(
        outcome(&report, Check::VmAddress).detail,
        "needs the VM's adapter on the internal switch"
    );
}

#[test]
fn a_vm_address_without_a_reported_mac_is_could_not_check() {
    let mut direct = direct_ok();
    direct["addresses"][2]["mac"] = Value::Null;
    let report = run(&FakeRunner::healthy().answer("direct", direct));
    assert_status(&report, Check::VmAddress, Status::CouldNotCheck);
}

#[test]
fn a_credential_query_timeout_does_not_blame_hyper_v() {
    let runner = FakeRunner::healthy()
        .fail("credential", RunError::TimedOut { after: Duration::from_secs(60) });
    let report = run(&runner);
    assert_status(&report, Check::Credential, Status::CouldNotCheck);
    assert!(!instruction(&report, Check::Credential).contains("vmms"));
}

#[test]
fn automatic_checkpoints_on_are_missing_and_say_to_turn_them_off_before_the_checkpoint() {
    let runner =
        FakeRunner::healthy().answer("vm", vm_with(|vm| vm["automatic_checkpoints"] = json!(true)));
    let report = run(&runner);
    assert_status(&report, Check::AutomaticCheckpoints, Status::Missing);
    let text = instruction(&report, Check::AutomaticCheckpoints);
    assert!(
        text.starts_with("Run Set-VM -Name 'win11' -AutomaticCheckpointsEnabled $false; then,")
    );
    assert!(text.contains("Checkpoint-VM -Name 'win11' -SnapshotName 'clean'"), "{text}");
    assert!(!report.passed());
}

#[test]
fn the_default_switch_is_found_by_its_id_or_its_name_and_its_absence_is_a_warning() {
    // By ID, whatever the switch is called.
    let renamed = vm_with(|vm| vm["adapters"][0]["switch_name"] = json!("Standardswitch"));
    assert_status(
        &run(&FakeRunner::healthy().answer("vm", renamed)),
        Check::DefaultSwitch,
        Status::Ok,
    );
    // By name when Hyper-V reports no ID.
    let no_id = vm_with(|vm| vm["adapters"][0]["switch_id"] = json!(null));
    assert_status(
        &run(&FakeRunner::healthy().answer("vm", no_id)),
        Check::DefaultSwitch,
        Status::Ok,
    );
    // An adapter on another switch called "Default Switch" but with another ID does not count.
    let other = vm_with(|vm| {
        vm["adapters"][0]["switch_id"] = json!("11111111-1111-1111-1111-111111111111")
    });
    let report = run(&FakeRunner::healthy().answer("vm", other));
    assert_status(&report, Check::DefaultSwitch, Status::Warning);
    assert!(
        instruction(&report, Check::DefaultSwitch)
            .starts_with("Run Add-VMNetworkAdapter -VMName 'win11' -SwitchName 'Default Switch'")
    );
    assert!(report.passed(), "a warning still passes");
}

#[test]
fn a_session_that_is_not_elevated_is_missing() {
    let mut direct = direct_ok();
    direct["elevated"] = json!(false);
    let report = run(&FakeRunner::healthy().answer("direct", direct));
    assert_status(&report, Check::Elevation, Status::Missing);
    assert!(
        outcome(&report, Check::Elevation).detail.contains("'WIN11\\tester' does not run elevated")
    );
    assert!(instruction(&report, Check::Elevation).contains("cmdkey /generic:\"badwire-vm\""));
    assert!(!report.passed());
}

#[test]
fn open_ssh_server_must_be_installed_and_running() {
    let mut absent = direct_ok();
    absent["sshd"] = json!(null);
    let report = run(&FakeRunner::healthy().answer("direct", absent));
    assert_status(&report, Check::OpenSsh, Status::Missing);
    assert!(instruction(&report, Check::OpenSsh).contains("Add-WindowsCapability -Online"));

    let mut stopped = direct_ok();
    stopped["sshd"] = json!({ "status": "Stopped", "start_type": "Manual" });
    let report = run(&FakeRunner::healthy().answer("direct", stopped));
    assert_status(&report, Check::OpenSsh, Status::Missing);
    assert_eq!(outcome(&report, Check::OpenSsh).detail, "sshd is Stopped, start type Manual");
    assert!(instruction(&report, Check::OpenSsh).contains("Start-Service sshd"));
}

#[test]
fn the_checks_that_read_powershell_direct_are_skipped_without_it() {
    let runner =
        FakeRunner::healthy().fail("direct", RunError::TimedOut { after: Duration::from_secs(60) });
    let report = run(&runner);
    for check in [Check::Elevation, Check::VmAddress, Check::OpenSsh] {
        assert_status(&report, check, Status::Skipped);
        assert_eq!(outcome(&report, check).instruction, None);
    }
}
