// SPDX-License-Identifier: MIT OR Apache-2.0
//! The process source: which process owns each socket and flow.

use badwire_core::{Endpoint, Nanos, ProcessInfo, ProcessKey};

use crate::{BackendError, Recv};

/// What happened to an endpoint or flow. The first five are socket
/// operations and the last two are flow events (specification, section 3,
/// Handles).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndpointEventKind {
    /// A socket was bound to a local address and port.
    Bind,
    /// A socket connected to a remote address and port.
    Connect,
    /// A socket started listening.
    Listen,
    /// A listening socket accepted a connection.
    Accept,
    /// A socket was closed.
    Close,
    /// A flow was established.
    FlowEstablished,
    /// A flow was deleted.
    FlowDeleted,
}

/// A socket or flow event: it "carries a process ID, protocol, local and
/// remote address and port, and a timestamp" (specification, section 5,
/// How ownership is resolved, step 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EndpointEvent {
    /// When it happened, on the engine clock. Packets are ordered against
    /// events by this time and their capture time.
    pub at: Nanos,
    /// What happened.
    pub kind: EndpointEventKind,
    /// The ID of the process that did it.
    pub pid: u32,
    /// The endpoint or flow. Its `remote` is `None` where the operation has
    /// no peer, as for a bind or a listen.
    pub endpoint: Endpoint,
}

/// One event from a [`ProcessSource`]. The tracker must handle every one,
/// so the type is not `#[non_exhaustive]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcessEvent {
    /// A socket or flow event.
    Endpoint(EndpointEvent),
    /// A process the source knows exited.
    Exited {
        /// When the exit was detected, on the engine clock.
        at: Nanos,
        /// The process that exited.
        process: ProcessKey,
    },
}

impl ProcessEvent {
    /// When the event happened, on the engine clock.
    #[must_use]
    pub fn at(&self) -> Nanos {
        match self {
            Self::Endpoint(event) => event.at,
            Self::Exited { at, .. } => *at,
        }
    }
}

/// An endpoint or flow and the process that owns it: one row of the
/// system's owner tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EndpointOwner {
    /// The endpoint or flow.
    pub endpoint: Endpoint,
    /// The ID of the owning process.
    pub pid: u32,
}

/// The operating system seen from the process tracker: who owns each
/// socket and flow, and who each process is.
///
/// The methods are the four things section 5 of the specification (How
/// ownership is resolved) asks of the system: a stream of socket and flow
/// events (step 1), the owner tables as they stand (step 3), the identity
/// of a process (step 4) and the owner of one endpoint (step 6). The
/// tracker above this trait resolves process IDs to identities, caches
/// them, and turns what it learns into the engine's
/// [`SideEvent`](badwire_core::SideEvent)s. That logic is the same over the
/// Windows implementation and over [`SimProcessSource`], so it runs with no
/// driver (specification, section 12).
///
/// An event names its process by ID only. The operating system reuses IDs,
/// so between an event and the [`identify`](ProcessSource::identify) call
/// that follows it the ID can come to name another process. Nothing in
/// this trait lets the tracker notice.
///
/// Nothing in the trait is a WinDivert type, so a source built on another
/// event feed can implement it.
///
/// [`SimProcessSource`]: crate::sim::SimProcessSource
// TODO(interface-questions Q23): decided; the trait is drafted here and
// frozen in M5, with its first Windows implementation. M5 also decides how
// the tracker notices a process ID reused between an event and `identify`,
// and gives `socket_block` a trait of its own.
pub trait ProcessSource: Send + Sync {
    /// Receives events, appending them to `out` in the order the source
    /// got them, and returns how many it appended. That is not always the
    /// order in which they happened: each event's `at` says when it did.
    ///
    /// The call may block until an event arrives or the source is shut
    /// down; see [`Recv`].
    ///
    /// # Errors
    ///
    /// A [`BackendError`] if the system refused.
    fn recv(&self, out: &mut Vec<ProcessEvent>) -> Result<Recv, BackendError>;

    /// Appends to `out` every endpoint and flow the system's owner tables
    /// hold now, for IPv4 and IPv6. The tracker calls this when the first
    /// process rule is enabled, because the event stream does not report
    /// what is older than itself.
    ///
    /// # Errors
    ///
    /// A [`BackendError`] if the system refused.
    fn snapshot(&self, out: &mut Vec<EndpointOwner>) -> Result<(), BackendError>;

    /// Looks up the owner of one endpoint in the system's owner tables,
    /// for a packet whose flow no event has explained by the end of
    /// `classify_grace`. `None` means the system knows no owner.
    ///
    /// # Errors
    ///
    /// A [`BackendError`] if the system refused.
    fn owner_of(&self, endpoint: &Endpoint) -> Result<Option<u32>, BackendError>;

    /// Resolves a process ID to an identity. `None` means no such process
    /// is running: it exited before it could be asked.
    ///
    /// From a successful call on, the source watches the process and
    /// reports its exit as [`ProcessEvent::Exited`].
    ///
    /// # Errors
    ///
    /// A [`BackendError`] if the system refused.
    fn identify(&self, pid: u32) -> Result<Option<ProcessInfo>, BackendError>;

    /// Stops the event stream. Events that happened before the call can
    /// still be received, after which [`recv`](ProcessSource::recv) returns
    /// [`Recv::Closed`]; a blocked `recv` wakes up. The queries keep
    /// working. A second call does nothing.
    ///
    /// # Errors
    ///
    /// A [`BackendError`] if the system refused.
    fn shutdown(&self) -> Result<(), BackendError>;
}
