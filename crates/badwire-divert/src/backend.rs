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
    /// Nothing more will come: the backend was shut down and everything it
    /// had captured has been received, or it was aborted.
    Closed,
}

/// What a send call did with its batch.
// TODO(interface-questions Q22): decided that `send` reports how many
// packets the driver refused; M1 confirms this type with the WinDivert
// backend, where the VM shows what a refused packet does to a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[must_use = "the host counts the refused packets as `send_refused`"]
pub struct SendOutcome {
    /// How many packets of the batch the driver refused. They were skipped
    /// and every other packet was sent. The host counts them as
    /// `send_refused` (specification, section 8).
    pub refused: usize,
}

/// Why a backend call failed. One type serves every backend, so the host's
/// fail-open code handles them all alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BackendError {
    /// The next captured packet does not fit the spare packet it was to be
    /// received into, and that spare is smaller than
    /// [`MAX_PACKET_LEN`](badwire_core::MAX_PACKET_LEN). The packet stays
    /// with the backend and is offered again on the next call.
    BufferTooSmall {
        /// The packet's length in bytes. Never more than `MAX_PACKET_LEN`.
        needed: usize,
        /// The capacity of the spare packet offered.
        capacity: usize,
    },
    /// The backend was aborted and can no longer send.
    Aborted,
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
            Self::Aborted => f.write_str("the backend was aborted"),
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
/// A backend is used through its three parts, which [`split`] hands out
/// (specification, section 3, Backend parts):
///
/// - the [receiving part](PacketReceiver), owned by the capture thread;
/// - the [sending part](PacketSender), owned by the engine thread;
/// - the [control part](BackendControl), which any thread may call to stop
///   the backend.
///
/// The first two take `&mut self`. A backend that packs a batch into one
/// buffer keeps that buffer as a plain field of the part, with no lock on
/// the data path, and the compiler sees to it that one thread receives and
/// one sends.
///
/// Diversion ends when all three parts have been dropped, as it does after
/// [`BackendControl::abort`], and when the backend is dropped before it is
/// split: traffic then flows normally. That is the first fail-open rule of
/// the specification's section 10, and every implementation must keep it.
///
/// [`split`]: PacketBackend::split
/// [`SimBackend`]: crate::sim::SimBackend
/// [`PacketMeta`]: badwire_core::PacketMeta
pub trait PacketBackend {
    /// The receiving part.
    type Receiver: PacketReceiver;
    /// The sending part.
    type Sender: PacketSender;
    /// The control part.
    type Control: BackendControl;

    /// Takes the backend apart into its receiving, sending and control
    /// parts.
    fn split(self) -> (Self::Receiver, Self::Sender, Self::Control);
}

/// The receiving part of a [`PacketBackend`]. One thread owns it.
// TODO(interface-questions Q5): decided that the backend counts the
// packets it discards as `oversize_dropped`; how the host reads that count
// from a backend is fixed with the first counters in M1.
pub trait PacketReceiver: Send {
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
    /// down or aborted; see [`Recv`].
    ///
    /// With an empty `batch` the call receives and discards nothing. It
    /// reports [`Recv::Closed`] if the backend was aborted, or was shut
    /// down and holds no packet, and [`Recv::Idle`] otherwise. A packet
    /// the backend would discard still counts as held, so a loop that
    /// receives until `Closed` must offer at least one spare.
    ///
    /// A receive loop always ends (specification, section 3, Buffer sizes):
    ///
    /// - A packet that fits no buffer of
    ///   [`MAX_PACKET_LEN`](badwire_core::MAX_PACKET_LEN) bytes is not an
    ///   IP packet. The backend discards it, counts it as
    ///   `oversize_dropped` and goes on with the next one, before and after
    ///   a shutdown.
    /// - Every other packet fits a spare of `MAX_PACKET_LEN` bytes. A
    ///   packet that did not fit a smaller spare waits inside the backend
    ///   for the retry described below.
    /// - The caller can always offer a spare, after waiting at most one
    ///   turn of the engine thread. The capture thread keeps one of each
    ///   size in reserve. When its pool can supply no other, it
    ///   receives into the reserved one and marks the packet "pass only":
    ///   the engine passes that packet unmodified at once, so its buffer is
    ///   back with the next poll. Running out of buffers lets traffic
    ///   through unimpaired and never blocks it.
    ///
    /// # Errors
    ///
    /// [`BackendError::BufferTooSmall`] if the first packet does not fit
    /// `batch[0]` and `batch[0]` is smaller than `MAX_PACKET_LEN`. If a
    /// later packet does not fit its spare, the call returns the packets
    /// before it and reports the error on the next call. No packet is lost
    /// either way: the caller puts a spare of `MAX_PACKET_LEN` bytes at the
    /// front and calls again. The error is never reported for a spare of
    /// that size, so the retry succeeds, and a loop that receives until
    /// [`Recv::Closed`] ends.
    ///
    /// Any other [`BackendError`] means the backend has failed as a whole.
    /// The host then calls [`abort`](BackendControl::abort), so that
    /// diversion never stays on with nobody receiving (specification,
    /// section 10).
    fn recv(&mut self, batch: &mut [Packet]) -> Result<Recv, BackendError>;
}

/// The sending part of a [`PacketBackend`]. One thread owns it.
pub trait PacketSender: Send {
    /// Reinjects `packets`, in order. Each goes out as its metadata says:
    /// direction, interface, loopback flag and checksum flags are used as
    /// they are.
    ///
    /// The packets are only read. The caller keeps them and reuses their
    /// buffers.
    ///
    /// A packet the driver refuses, one left malformed by a fault for
    /// example, never holds back the rest of its batch: the backend skips
    /// it, sends the others and says in the [`SendOutcome`] how many it
    /// skipped. Sending still works after
    /// [`shutdown`](BackendControl::shutdown).
    ///
    /// # Errors
    ///
    /// A [`BackendError`] only when the backend as a whole can no longer
    /// send, for example [`BackendError::Aborted`] after
    /// [`abort`](BackendControl::abort). None of the batch is then known
    /// to have been sent. The host answers such an error by calling
    /// `abort`, which does nothing if the backend was aborted already
    /// (specification, section 10).
    fn send(&mut self, packets: &[Packet]) -> Result<SendOutcome, BackendError>;
}

/// The control part of a [`PacketBackend`]: the two ways to stop it. Any
/// thread may call it, also while the other two parts block in a call.
///
/// Each way is defined by its effect and not by a driver call, so a
/// backend on another driver can keep the same promise.
// TODO(interface-questions Q19): decided; `set_capture(&CaptureScope)`,
// which tells the backend what to capture and which exemptions to hold in
// the kernel, belongs to this part. It arrives with `CaptureScope` in M1.
// TODO(interface-questions Q20): decided; M1 must show in the VM
// (T-SAFE-4) that `abort` restores traffic on WinDivert, because the
// WinDivert documentation does not say which call ends diversion. The
// watchdog does not depend on `abort` returning: it bounds the call with a
// timeout of 1 s and then ends the process, which closes every handle.
// TODO(interface-questions Q20): for M1's review of `unsafe` code. `abort`
// runs while another thread may be inside a call on the same handle. The
// WinDivert backend must wake those calls, wait until no part is inside
// one, and close each handle exactly once; dropping the last part must not
// close it again. The same holds when `set_capture` swaps handles.
pub trait BackendControl: Send + Sync {
    /// Stops capturing new packets. Packets already captured can still be
    /// received, after which [`recv`](PacketReceiver::recv) reports
    /// [`Recv::Closed`]; a blocked `recv` wakes up. Sending still works.
    /// A second call does nothing. This is the graceful stop.
    ///
    /// # Errors
    ///
    /// A [`BackendError`] if the driver refused.
    fn shutdown(&self) -> Result<(), BackendError>;

    /// Ends diversion: when the call returns, traffic flows as if the
    /// backend did not exist. Packets still inside the backend may be
    /// lost. From then on [`recv`](PacketReceiver::recv) reports
    /// [`Recv::Closed`] and [`send`](PacketSender::send) fails with
    /// [`BackendError::Aborted`]; calls blocked in either wake up. Calling
    /// it again is harmless, and every call returns only once diversion
    /// has ended.
    ///
    /// This is what the watchdog of the specification's section 10 calls
    /// when a data-path thread is stuck, and what the host calls when a
    /// receive or a send fails as a whole or a data-path thread ends
    /// without being asked to. The call cannot fail: its contract is its
    /// effect, and an implementation must not return before diversion has
    /// ended. The watchdog bounds it all the same: if the call has not
    /// returned within 1 s, the watchdog ends the process.
    fn abort(&self);
}

#[cfg(test)]
mod tests {
    use super::BackendError;

    #[test]
    fn errors_say_what_happened() {
        let too_small = BackendError::BufferTooSmall { needed: 3_000, capacity: 2_048 };
        assert_eq!(
            too_small.to_string(),
            "a captured packet of 3000 bytes does not fit a buffer of 2048 bytes"
        );
        assert_eq!(BackendError::Aborted.to_string(), "the backend was aborted");
        assert_eq!(
            BackendError::Os { code: 5 }.to_string(),
            "the operating system returned error 5"
        );
    }
}
