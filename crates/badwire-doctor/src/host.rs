// SPDX-License-Identifier: MIT OR Apache-2.0
//! Queries of the Windows host, without `unsafe` code: a program run by absolute
//! path with a time limit ([`command`]), values under `HKEY_LOCAL_MACHINE` ([`registry`]),
//! whether the process is elevated ([`elevation`]), the state of a service ([`service`]), the
//! machine's native architecture ([`architecture`]) and events of an event log ([`event_log`]).
//!
//! `badwire doctor` and the VM tests share them. Doctor only reads with them. Two of them run
//! whatever they are given, [`command::run`] and [`service::sc_exe`]: T-DRV-1 stops and
//! deletes its driver service through the second. Everything builds on every OS; outside Windows
//! the readers return an error.

pub mod architecture;
pub mod command;
pub mod elevation;
pub mod event_log;
pub mod registry;
pub mod service;
