// SPDX-License-Identifier: MIT OR Apache-2.0
//! Side-band events fed into the engine, events the engine asks its host to
//! log, and the process and endpoint types both use.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use crate::Nanos;

/// One instance of a process.
///
/// The operating system reuses process IDs, so a process is named by its ID
/// together with its creation time (specification, section 5: "paired with
/// the process creation time, so a reused PID never matches").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcessKey {
    /// The process ID.
    pub pid: u32,
    /// The process creation time as the operating system reports it. The
    /// engine only compares it for equality. Its unit and zero are the
    /// process source's: it is not a time on the engine clock.
    pub created: u64,
}

/// What is known about a process: the fields process selectors, Lua
/// classifiers and event hooks read (specification, section 5).
///
/// A field is `None` when the process source could not read it, for
/// example for a protected process. A field that could not be read never
/// causes impairment: a selector that includes does not match on it, and
/// an `exclude` selector on it does exclude (specification, section 5).
// TODO(interface-questions Q16): the field list follows the `proc` table of
// section 5; the form of `user` and the unit of `created` are fixed in M5
// and M6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    /// Which process instance this describes.
    pub key: ProcessKey,
    /// Full path of the process image. The image file name, which the
    /// `name` selector matches, is its last component.
    pub path: Option<String>,
    /// The command line.
    pub cmdline: Option<String>,
    /// The process that started this one.
    pub parent: Option<ProcessKey>,
    /// The account the process runs as.
    pub user: Option<String>,
    /// The session ID.
    pub session: Option<u32>,
    /// The MSIX or UWP package family name, for a packaged application.
    pub package: Option<String>,
    /// Names of the Windows services hosted in the process. Empty when it
    /// hosts none.
    pub services: Vec<String>,
}

/// A transport endpoint or flow, as the process tracker's table keys it
/// (specification, section 5, How ownership is resolved): protocol, local
/// address and port, and the remote pair once known.
///
/// Addresses and ports are separate fields, not socket addresses: an IPv6
/// socket address also carries a scope ID and flow information, and two
/// endpoints must compare equal whether they came from a packet or from a
/// socket event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Endpoint {
    /// The IP protocol number: 6 for TCP, 17 for UDP.
    pub protocol: u8,
    /// The address on this machine.
    pub local_addr: IpAddr,
    /// The port on this machine.
    pub local_port: u16,
    /// The address and port of the other end. `None` for a socket that is
    /// bound or listening and has no peer yet.
    pub remote: Option<(IpAddr, u16)>,
}

/// What a process did to come to own an endpoint or flow
/// (specification, section 5, How ownership is resolved).
///
/// For an endpoint found in the system's owner tables, and not reported by
/// an event, the host gives the operation the table implies: `Listen` or
/// `Bind` for one with no remote address, `Established` for a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowOperation {
    /// The process bound a local port.
    Bind,
    /// The process listens on a local port.
    Listen,
    /// The process connected: it is the initiator of the flow.
    Connect,
    /// The process accepted a connection: it is the listener of the flow.
    Accept,
    /// The system reported the flow as established, without saying which
    /// end initiated it.
    Established,
}

/// A side-band event fed into the engine with
/// [`Engine::notify`](crate::Engine::notify): a flow opened or closed, a
/// process started or exited, or a DNS answer observed (specification,
/// section 2).
///
/// Every event carries `at`, the time it happened on the engine clock, as
/// the driver or the process source stamped it. That can be earlier than
/// the `now` passed to `notify`. The engine orders packets against these
/// events by `at` and the packet's capture time (section 5, step 6).
///
/// The engine keeps the table from endpoint to owning process and fills it
/// from these events (section 5, step 2). The type is not
/// `#[non_exhaustive]`: the engine must handle every event, so a new one
/// must fail to compile until it does.
// TODO(interface-questions Q16): decided; the endpoint table itself
// arrives with process rules in M5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SideEvent {
    /// A process now owns an endpoint or flow: it bound or listened on a
    /// local port (`flow.remote` is `None`), connected, accepted, or the
    /// flow was established. Also the answer to a
    /// [`Request::Owner`](crate::Request::Owner), and used for flows found
    /// in the system's owner tables when the first process rule is
    /// enabled.
    FlowOpened {
        /// When it happened.
        at: Nanos,
        /// The endpoint or flow.
        flow: Endpoint,
        /// What the process did. It tells the engine which end of a
        /// loopback flow initiated it.
        operation: FlowOperation,
        /// The owning process.
        process: ProcessKey,
    },
    /// An endpoint was closed or a flow deleted.
    FlowClosed {
        /// When it happened.
        at: Nanos,
        /// The endpoint or flow.
        flow: Endpoint,
        /// The process that owned it.
        process: ProcessKey,
    },
    /// A process was seen for the first time, with its identity. The host
    /// feeds this before any `FlowOpened` that names the process.
    ProcessStarted {
        /// When the process was first seen.
        at: Nanos,
        /// Its identity.
        process: ProcessInfo,
    },
    /// A process exited. The engine releases its flows and state.
    ProcessExited {
        /// When the exit was detected.
        at: Nanos,
        /// The process that exited.
        process: ProcessKey,
    },
    /// A DNS answer was observed outside the packet path, for example by
    /// active resolution of a `remote.hosts` name (specification,
    /// section 5, Remote hosts by name).
    DnsAnswer {
        /// When the answer was observed.
        at: Nanos,
        /// The name that was resolved.
        name: String,
        /// The addresses it resolved to.
        addrs: Vec<IpAddr>,
        /// How long the answer is valid, in seconds.
        ttl_secs: u32,
    },
}

impl SideEvent {
    /// When the event happened, on the engine clock.
    #[must_use]
    pub fn at(&self) -> Nanos {
        match self {
            Self::FlowOpened { at, .. }
            | Self::FlowClosed { at, .. }
            | Self::ProcessStarted { at, .. }
            | Self::ProcessExited { at, .. }
            | Self::DnsAnswer { at, .. } => *at,
        }
    }
}

/// An event the engine asks its host to log and to stream to subscribers
/// (specification, section 8, Event log).
///
/// The host adds what the engine cannot know: the wall-clock time and the
/// run identifier.
// TODO(interface-questions Q18): decided; only the one event section 5
// says the engine emits is here. The rest of section 8's list arrives with
// the features that raise them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// When the event happened, on the engine clock.
    pub at: Nanos,
    /// What happened.
    pub kind: EventKind,
}

/// What an [`Event`] reports. Variant names follow the event types of the
/// specification, section 8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventKind {
    /// `process_exit`: a process matched by a rule exited, and its flows
    /// and state were released (specification, section 5, Guarantees).
    ProcessExit {
        /// The process that exited.
        process: ProcessKey,
    },
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr};

    use super::{Endpoint, FlowOperation, ProcessInfo, ProcessKey, SideEvent};
    use crate::Nanos;

    #[test]
    fn every_side_event_reports_when_it_happened() {
        let process = ProcessKey { pid: 4312, created: 1 };
        let flow = Endpoint {
            protocol: 6,
            local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: 50_000,
            remote: None,
        };
        let info = ProcessInfo {
            key: process,
            path: None,
            cmdline: None,
            parent: None,
            user: None,
            session: None,
            package: None,
            services: Vec::new(),
        };
        let events = [
            SideEvent::FlowOpened {
                at: Nanos::new(1),
                flow,
                operation: FlowOperation::Connect,
                process,
            },
            SideEvent::FlowClosed { at: Nanos::new(2), flow, process },
            SideEvent::ProcessStarted { at: Nanos::new(3), process: info },
            SideEvent::ProcessExited { at: Nanos::new(4), process },
            SideEvent::DnsAnswer {
                at: Nanos::new(5),
                name: "example.test".into(),
                addrs: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))],
                ttl_secs: 60,
            },
        ];
        let times: Vec<u64> = events.iter().map(|event| event.at().as_u64()).collect();
        assert_eq!(times, [1, 2, 3, 4, 5]);
    }

    #[test]
    fn a_reused_pid_is_a_different_process() {
        let first = ProcessKey { pid: 800, created: 10 };
        let second = ProcessKey { pid: 800, created: 11 };
        assert_ne!(first, second);
    }
}
