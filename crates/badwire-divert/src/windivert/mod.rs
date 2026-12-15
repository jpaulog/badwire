// SPDX-License-Identifier: MIT OR Apache-2.0
//! The WinDivert binding (specification, section 3): verify the two WinDivert files, load
//! `WinDivert.dll` by absolute path, open a handle, read a parameter, close the handle.
//!
//! This is the minimal layer of task M0-09. The capture and send loops and the rest of the
//! functions of section 3 (Binding) come with the backend in M1.
//!
//! # Nothing is loaded that was not verified
//!
//! `WinDivertOpen` installs and starts a kernel driver, so the library that does it is never
//! loaded on trust. `verify` checks a folder and returns a `Verified`; `WinDivert::load` takes
//! only that, and loads only the library of a release this crate itself pins. (These three
//! exist on Windows only.) The checks, in order:
//!
//! 1. **The folder.** An absolute path on a drive letter, without `..`, at most
//!    [`MAX_FOLDER_UTF16`] UTF-16 units long. A relative path is refused, so nothing is loaded
//!    from the current directory or through the DLL search path.
//! 2. **The SHA-256 pin.** `WinDivert.dll` and `WinDivert64.sys` must be the files of one
//!    release in the caller's [`PinPolicy`]; [`DEFAULT_PINS`] holds the official 2.2.2-A files.
//!    The caller can pass other pins or turn the pin off.
//! 3. **Authenticode.** `WinVerifyTrust` must accept `WinDivert64.sys`, always. It must
//!    accept `WinDivert.dll` too when the pin is off. A pinned `WinDivert.dll` of which it
//!    says `TRUST_E_NOSIGNATURE` passes on its pin, and that answer is kept in the
//!    `Verified`: the official 2.2.2-A x64 library is not signed, only the driver is
//!    (`docs/findings/driver-policy.md`). The answer itself proves nothing of a file, since
//!    Windows also gives it for a signature it cannot read; the pin is the library's check.
//!
//! A [`VerifyError`] says which check failed and for which file.
//!
//! # Another build is loaded only through `unsafe`
//!
//! This crate calls three exports of the library through function signatures written from
//! `windivert.h` of release 2.2.2. Of a library whose SHA-256 is in [`DEFAULT_PINS`] it knows
//! that they fit. Of any other it does not: a caller's own pins and
//! [`PinPolicy::Unpinned`] verify the files, not what they export. So the safe
//! `WinDivert::load` refuses such a library ([`LoadError::UnknownLibrary`]), and the `unsafe`
//! `WinDivert::load_unpinned` takes it, with the caller answering for the signatures. Since
//! `unsafe` code lives only in this crate, a host that is to load an Administrator's own
//! build needs a function here that takes that responsibility; none exists yet
//! (`docs/findings/vm-harness.md`).
//!
//! # What the Authenticode check is, and is not
//!
//! It is the user-mode check, `WinVerifyTrust` with `WINTRUST_ACTION_GENERIC_VERIFY_V2`, on the
//! embedded signature that Windows chooses, with no revocation check and no network retrieval
//! (`WTD_REVOKE_NONE`, `WTD_CACHE_ONLY_URL_RETRIEVAL`), so the result does not depend on what
//! the machine can reach at that moment. Catalog signatures are not looked up. Kernel-mode Code
//! Integrity builds its own chain and applies the Windows Driver Policy when the driver starts:
//! a file that passes here can still be refused there, with error 1275
//! ([`Win32Error::DRIVER_BLOCKED`]). The specification does not say which signature, which
//! revocation mode or which retrieval mode "verify the Authenticode signature" means; the
//! choices here are recorded as an open question in `docs/findings/vm-harness.md`.
//!
//! # The files stay open from the check to the load
//!
//! `verify` opens each of the two files once, for reading and sharing only read access,
//! hashes it through that handle, and keeps the handles in the `Verified`; a loaded
//! `WinDivert` keeps them too. Until the last of these is dropped, Windows refuses every
//! other open of the files for writing or deleting, under any of their names, so they cannot
//! be changed, deleted, renamed or replaced: the file the loader maps, and the file the
//! driver service starts from, is the file that was hashed. A file that is a link is refused,
//! because the handle would hold the link's target while the path could be pointed elsewhere.
//!
//! # What is not covered
//!
//! - The loader and `WinVerifyTrust` open the files again by path. The held handles keep the
//!   files as they were, and not the path: whoever can replace a folder on the path by a link
//!   to another folder leads the load to another file. The hold also does not undo a writable
//!   mapping of a file that was made before `verify` opened it. So the folders on the path
//!   must be ones that only Administrators can write to. Whether `verify` should refuse a
//!   path with a link in it is an open question (`docs/findings/vm-harness.md`).
//! - The library's own dependencies are resolved from its folder first and then from
//!   `System32` (`LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`). A DLL that someone puts beside
//!   `WinDivert.dll` under the name of one of its imports is loaded unchecked, which is one
//!   more reason for the folder's access rights.
//! - `WinDivertOpen` uses a WinDivert driver that is already loaded, or a `WinDivert` service
//!   that is already registered, whatever file it points at
//!   (`docs/findings/driver-policy.md`). The checks cover the files in the folder, not a driver
//!   that another program loaded first.
//!
//! # Safety rule of the repository
//!
//! Loading the library and opening a handle load a kernel driver. Neither may run on a
//! development host or in the commit gate: driver tests run only inside the test VM
//! (AGENTS.md). No test of this crate loads `WinDivert.dll` or opens a handle.

mod error;
mod hash;
mod pin;
#[cfg(windows)]
mod sys;
#[cfg(windows)]
mod verify;

pub use error::{Check, DriverFile, FolderError, LoadError, VerifyError, Win32Error};
pub use hash::{FileDigest, ParseDigestError, Sha256Digest, sha256_file, sha256_reader};
pub use pin::{DEFAULT_PINS, DriverPins, PinPolicy, WINDIVERT_2_2_2_A};
#[cfg(windows)]
pub use sys::{Handle, Layer, OpenFlags, Param, WinDivert};
#[cfg(windows)]
pub use verify::{Verified, authenticode, driver_folder, verify};

/// The longest folder, in UTF-16 units, that WinDivert 2.2 can start its driver from.
///
/// `WinDivertGetDriverFileName` in `dll/windivert.c` (release 2.2.2) copies the library's path
/// into a `MAX_PATH` (260) buffer, cuts it after the last backslash and appends
/// `\WinDivert64.sys` (16 units), failing with `ERROR_BAD_PATHNAME` unless folder + 16 + 1 is
/// less than 260.
pub const MAX_FOLDER_UTF16: usize = 242;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_folder_limit_leaves_exactly_room_for_the_driver_file_name() {
        let driver = format!("\\{}", DriverFile::Sys.file_name());
        assert_eq!(driver.len(), 16);
        assert!(MAX_FOLDER_UTF16 + driver.len() + 1 < 260);
        assert!(MAX_FOLDER_UTF16 + 1 + driver.len() + 1 >= 260);
    }
}
