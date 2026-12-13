// SPDX-License-Identifier: MIT OR Apache-2.0
//! The error type of a probe run that could not be carried out. A run that was
//! carried out and measured loss, resets or refusals is not an error.

use std::fmt;
use std::io;

/// A run could not start or could not continue.
#[derive(Debug)]
pub(crate) enum Error {
    /// An operating-system call failed.
    Io {
        /// What the probe was doing.
        context: String,
        /// The underlying error.
        source: io::Error,
    },
    /// An argument is out of range or inconsistent.
    Usage(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::Usage(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {}

/// Result of a probe operation.
pub(crate) type Result<T> = std::result::Result<T, Error>;

/// Adds context to an I/O result.
pub(crate) trait Context<T> {
    /// Maps the error to [`Error::Io`] with `context`.
    fn context(self, context: impl FnOnce() -> String) -> Result<T>;
}

impl<T> Context<T> for io::Result<T> {
    fn context(self, context: impl FnOnce() -> String) -> Result<T> {
        self.map_err(|source| Error::Io { context: context(), source })
    }
}

/// True for the errors a TCP peer's reset shows up as: `ECONNRESET`,
/// `ECONNABORTED` and a write to a connection the peer has reset.
pub(crate) fn is_reset(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

/// True for the errors a read or connect timeout shows up as. Unix reports
/// `WouldBlock` for a socket read timeout and Windows reports `TimedOut`.
pub(crate) fn is_timeout(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}
