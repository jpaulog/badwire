// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bounds-checked big-endian reads and writes. Every access to packet bytes
//! goes through these, so an offset taken from the input can never panic.

use crate::Error;

/// Returns `len` bytes starting at `start`.
pub(crate) fn range(buf: &[u8], start: usize, len: usize) -> Result<&[u8], Error> {
    let end = start.checked_add(len).ok_or(Error::Truncated)?;
    buf.get(start..end).ok_or(Error::Truncated)
}

/// Returns `len` bytes starting at `start`, mutably.
pub(crate) fn range_mut(buf: &mut [u8], start: usize, len: usize) -> Result<&mut [u8], Error> {
    let end = start.checked_add(len).ok_or(Error::BufferTooSmall)?;
    buf.get_mut(start..end).ok_or(Error::BufferTooSmall)
}

/// Reads a fixed-size array at `off`.
pub(crate) fn array<const N: usize>(buf: &[u8], off: usize) -> Result<[u8; N], Error> {
    range(buf, off, N)?.try_into().map_err(|_| Error::Truncated)
}

/// Reads one byte.
pub(crate) fn u8_at(buf: &[u8], off: usize) -> Result<u8, Error> {
    buf.get(off).copied().ok_or(Error::Truncated)
}

/// Reads a big-endian `u16`.
pub(crate) fn u16_at(buf: &[u8], off: usize) -> Result<u16, Error> {
    array::<2>(buf, off).map(u16::from_be_bytes)
}

/// Reads a big-endian `u32`.
pub(crate) fn u32_at(buf: &[u8], off: usize) -> Result<u32, Error> {
    array::<4>(buf, off).map(u32::from_be_bytes)
}

/// Writes bytes at `off`.
pub(crate) fn put(buf: &mut [u8], off: usize, data: &[u8]) -> Result<(), Error> {
    range_mut(buf, off, data.len())?.copy_from_slice(data);
    Ok(())
}

/// Writes one byte.
pub(crate) fn put_u8(buf: &mut [u8], off: usize, v: u8) -> Result<(), Error> {
    let slot = buf.get_mut(off).ok_or(Error::BufferTooSmall)?;
    *slot = v;
    Ok(())
}

/// Writes a big-endian `u16`.
pub(crate) fn put_u16(buf: &mut [u8], off: usize, v: u16) -> Result<(), Error> {
    put(buf, off, &v.to_be_bytes())
}

/// Writes a big-endian `u32`.
pub(crate) fn put_u32(buf: &mut [u8], off: usize, v: u32) -> Result<(), Error> {
    put(buf, off, &v.to_be_bytes())
}
