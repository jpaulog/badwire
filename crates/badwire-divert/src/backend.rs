// SPDX-License-Identifier: MIT OR Apache-2.0
//! The packet backend: where diverted packets come from and where the
//! engine's packets go.

use core::fmt;

use badwire_core::Packet;

/// What a receive call brought back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Recv {
    /// This many items were received. Never zero.
    Ready(usize),
    /// Nothing was received and more may come: call again. A backend that
    /// blocks returns this only after a spurious wake-up. A simulated
    /// backend never blocks, and returns it whenever nothing is due at the
    /// current virtual time.
    Idle,
    /// The backend was shut down and everything it had captured has been
    /// received. Nothing more will come.
    Closed,
}

/// Why a backend call failed.
// TODO(interface-questions Q22): one error type for every backend, where
// each could have its own; and what a failed batch send leaves sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BackendError {
    /// The next captured packet does not fit the spare packet it was to be
    /// received into. The packet stays with the backend and is offered
    /// again on the next call.
    BufferTooSmall {
        /// The packet's length in bytes.
        needed: usize,
        /// The capacity of the spare packet offered.
        capacity: usize,
    },
    /// The operating system or the driver refused the call.
    Os {
        /// The operating system's error code.
        code: i32,
    },
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall { needed, capacity } => write!(
                f,
                "a captured packet of {needed} bytes does not fit a buffer of {capacity} bytes"
            ),
            Self::Os { code } => write!(f, "the operating system returned error {code}"),
        }
    }
}

impl core::error::Error for BackendError {}

/// The driver seen from above: packets diverted from the network come out
/// of it, and the packets the engine releases go back in.
///
/// The WinDivert backend, the simulated one ([`SimBackend`]) and any other
/// capture driver implement this trait, so everything above it runs with no
/// driver (specification, section 12). Nothing in it is a WinDivert type:
/// what a backend needs in order to reinject a packet travels in the
/// packet's [`PacketMeta`], which the engine carries and never rebuilds.
///
/// One backend is shared by the capture thread, which calls
/// [`recv`](PacketBackend::recv), the engine thread, which calls
/// [`send`](PacketBackend::send), and whoever stops capture, so every
/// method takes `&self`. Only one thread calls `recv` at a time, and only
/// one calls `send`; an implementation may rely on that and need not make
/// two concurrent `recv` calls work.
///
/// A backend stops diverting when it is dropped: traffic then flows
/// normally. That is the first fail-open rule of the specification's
/// section 10, and every implementation must keep it.
///
/// [`SimBackend`]: crate::sim::SimBackend
/// [`PacketMeta`]: badwire_core::PacketMeta
// TODO(interface-questions Q19): how a backend is told what to capture is
// not drafted; the WinDivert filter text must not appear here.
// TODO(interface-questions Q20): `&self` methods on one shared object,
// where the backend could split into a receiving and a sending half.
pub trait PacketBackend: Send + Sync {
    /// Receives captured packets into the spare packets of `batch`,
    /// starting at the front, and returns how many it filled.
    ///
    /// For each one the backend replaces the spare's bytes and metadata.
    /// `captured_at` in the metadata is the driver's capture time on the
    /// engine clock. Spares beyond the returned count are untouched. The
    /// caller takes the filled packets out and puts new spares in their
    /// place before the next call.
    ///
    /// The call may block until a packet arrives or the backend is shut
    /// down; see [`Recv`].
    ///
    /// # Errors
    ///
    /// [`BackendError::BufferTooSmall`] if the first packet does not fit
    /// `batch[0]`. If a later packet does not fit its spare, the call
    /// returns the packets before it and reports the error on the next
    /// call. No packet is lost either way.
    ///
    /// The packet that did not fit blocks every packet behind it until it
    /// is received, so the caller must answer the error by offering a
    /// spare of at least `needed` bytes. A caller that cannot must shut the
    /// backend down, so that traffic flows again; retrying with the same
    /// spare would hold up all diverted traffic for good. A spare of 65,575
    /// bytes holds any IP packet.
    ///
    /// The rule is the same after [`shutdown`](PacketBackend::shutdown): a
    /// captured packet that does not fit is reported with this error on
    /// every call, and [`Recv::Closed`] is not returned while it waits. A
    /// caller that drains a backend must therefore not loop until `Closed`
    /// without answering the error. If it cannot offer a large enough
    /// spare, it stops draining and drops the backend, and the packets
    /// still inside are lost.
    // TODO(interface-questions Q5): the host needs a spare of the largest
    // size at hand at all times, or capture stalls.
    // TODO(interface-questions Q21): the caller supplies the buffers, and
    // the backend copies each packet into one.
    fn recv(&self, batch: &mut [Packet]) -> Result<Recv, BackendError>;

    /// Reinjects `packets`, in order. Each goes out as its metadata says:
    /// direction, interface, loopback flag and checksum flags are used as
    /// they are.
    ///
    /// The packets are only read. The caller keeps them and reuses their
    /// buffers.
    ///
    /// # Errors
    ///
    /// A [`BackendError`] if the driver refused. Packets before the one
    /// that failed may have been sent.
    fn send(&self, packets: &[Packet]) -> Result<(), BackendError>;

    /// Stops capturing. From this call on no packet is diverted. Packets
    /// already captured can still be received, after which
    /// [`recv`](PacketBackend::recv) returns [`Recv::Closed`]; a blocked
    /// `recv` wakes up. Sending still works. A second call does nothing.
    ///
    /// `Closed` comes only once every captured packet has been received.
    /// One that does not fit the caller's spare still has to be received
    /// first; see the errors of `recv`.
    ///
    /// # Errors
    ///
    /// A [`BackendError`] if the driver refused.
    fn shutdown(&self) -> Result<(), BackendError>;
}
