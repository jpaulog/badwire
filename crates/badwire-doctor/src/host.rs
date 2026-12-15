// SPDX-License-Identifier: MIT OR Apache-2.0
//! Queries of the Windows host, without `unsafe` code: a program run by absolute
//! path with a time limit ([`command`]), values under `HKEY_LOCAL_MACHINE` ([`registry`]),
//! whether the process is elevated ([`elevation`]), the state of a service ([`service`]), the
//! machine's native architecture ([`architecture`]), events of an event log ([`event_log`])
//! and the real path of a folder ([`folder`]).
//!
//! `badwire doctor` and the VM tests share them. Doctor only reads with them. One of them runs
//! whatever it is given, [`command::run`]; the only `sc.exe` call here is
//! [`service::query`]. The runner of `sc.exe` with which T-DRV-1 stops and deletes its driver
//! service is `badwire-vmtests`' own. Everything builds on every OS; outside Windows the
//! readers return an error.

pub mod architecture;
pub mod command;
pub mod elevation;
pub mod event_log;
pub mod folder;
pub mod registry;
pub mod service;
