// SPDX-License-Identifier: MIT OR Apache-2.0
//! Storage and walking of IPv4 and TCP options, which share one
//! kind-length-value layout: kind 0 ends the list, kind 1 is a one-byte NOP,
//! and every other kind is followed by a length byte that counts the kind
//! and length bytes too.

use crate::Error;

/// The most option bytes an IPv4 or TCP header can carry.
pub(crate) const MAX_OPTIONS_LEN: usize = 40;

/// Option bytes of an IPv4 or TCP header, stored inline: up to 40 bytes,
/// a multiple of 4.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct HeaderOptions {
    // Bytes past `len` are always zero, so the derived comparisons are
    // comparisons of the used bytes.
    bytes: [u8; MAX_OPTIONS_LEN],
    len: u8,
}

impl HeaderOptions {
    /// No options.
    pub const EMPTY: Self = Self { bytes: [0; MAX_OPTIONS_LEN], len: 0 };

    /// Copies option bytes, padding included.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] if `bytes` is longer than 40 bytes or not a
    /// multiple of 4. The layout of the options is not checked here.
    pub fn new(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_OPTIONS_LEN || !bytes.len().is_multiple_of(4) {
            return Err(Error::InvalidValue);
        }
        let mut out = Self::EMPTY;
        let slot = out.bytes.get_mut(..bytes.len()).ok_or(Error::InvalidValue)?;
        slot.copy_from_slice(bytes);
        out.len = u8::try_from(bytes.len()).map_err(|_| Error::InvalidValue)?;
        Ok(out)
    }

    /// The option bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// The number of option bytes, a multiple of 4.
    #[must_use]
    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    /// Whether there are no option bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Default for HeaderOptions {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl core::fmt::Debug for HeaderOptions {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("HeaderOptions").field(&self.as_slice()).finish()
    }
}

/// One raw option: its kind and the bytes after the kind and length bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RawOption<'a> {
    /// Offset of the kind byte within the options.
    pub(crate) offset: usize,
    pub(crate) kind: u8,
    pub(crate) data: &'a [u8],
}

/// Walks kind-length-value options. Stops at End of Option List, at the end
/// of the bytes, or at the first malformed option.
#[derive(Debug, Clone)]
pub(crate) struct RawOptions<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> RawOptions<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    /// Reads the option at the current position.
    fn read(&self) -> Result<Option<(RawOption<'a>, usize)>, Error> {
        let Some(&kind) = self.bytes.get(self.pos) else { return Ok(None) };
        match kind {
            0 => Ok(None),
            1 => Ok(Some((RawOption { offset: self.pos, kind, data: &[] }, 1))),
            _ => {
                let len = usize::from(*self.bytes.get(self.pos + 1).ok_or(Error::BadOption)?);
                if len < 2 {
                    return Err(Error::BadOption);
                }
                let data = crate::bytes::range(self.bytes, self.pos + 2, len - 2)
                    .map_err(|_| Error::BadOption)?;
                Ok(Some((RawOption { offset: self.pos, kind, data }, len)))
            }
        }
    }
}

impl<'a> Iterator for RawOptions<'a> {
    type Item = RawOption<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.read() {
            Ok(Some((option, len))) => {
                self.pos += len;
                Some(option)
            }
            Ok(None) | Err(_) => {
                self.pos = self.bytes.len();
                None
            }
        }
    }
}

/// Checks that options are well formed: every option fits and has a length
/// of at least 2. Bytes after End of Option List are padding and not read.
pub(crate) fn validate(bytes: &[u8]) -> Result<(), Error> {
    let mut walker = RawOptions::new(bytes);
    while let Some((_, len)) = walker.read()? {
        walker.pos += len;
    }
    Ok(())
}
