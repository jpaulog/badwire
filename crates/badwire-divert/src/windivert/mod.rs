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
//! only that, and loads only the library of a release this crate knows ([`KNOWN_RELEASES`]).
//! (These three exist on Windows only.) The checks, in order:
//!
//! 1. **The folder.** An absolute path on a drive letter, without `..`, at most
//!    [`MAX_FOLDER_UTF16`] UTF-16 units long. A relative path is refused, so nothing is loaded
//!    from the current directory or through the DLL search path. Once each file is held (see
//!    below), two things are asked of the file's path. The system must resolve it to that
//!    same path, compared ignoring the case of ASCII letters: a substituted or mapped drive,
//!    a short (8.3) name and a link that leads to a path spelled otherwise are refused
//!    ([`VerifyError::Redirected`]). And no folder on it, from the file's own up to the
//!    drive's root, may be a reparse point: a junction, a symbolic link or another one is
//!    refused ([`VerifyError::LinkOnPath`]), also where the path it leads to differs from
//!    its own only in the case of letters.
//! 2. **The SHA-256 pin.** `WinDivert.dll` and `WinDivert64.sys` must be the files of one
//!    release in the caller's [`PinPolicy`]; [`DEFAULT_PINS`] holds the official 2.2.2-A files,
//!    the one release badwire ships and accepts by default. The caller can pass other pins,
//!    such as [`KNOWN_RELEASES`], or turn the pin off.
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
//! `windivert.h` of release 2.2.2. That header is the same file, byte for byte, in the
//! archives of the five official x64 releases 2.2.0-A, 2.2.0-B, 2.2.0-C, 2.2.1-A and 2.2.2-A
//! (its SHA-256 starts `5017a1768c1592fd`; `docs/findings/driver-policy.md`). Of a library
//! whose SHA-256 is that of one of them ([`KNOWN_RELEASES`]) the crate knows that the
//! signatures fit. Of any other it does not: a caller's own pins and
//! [`PinPolicy::Unpinned`] verify the files, not what they export. So the safe
//! `WinDivert::load` refuses such a library ([`LoadError::UnknownLibrary`]), and the `unsafe`
//! `WinDivert::load_unpinned` takes it, with the caller answering for the signatures. Since
//! `unsafe` code lives only in this crate, a host that is to load an Administrator's own
//! build needs a function here that takes that responsibility; none exists yet
//! (`docs/findings/vm-harness.md`).
//!
//! [`KNOWN_RELEASES`] is not what badwire accepts. The default policy pins one release,
//! [`DEFAULT_PINS`], and refuses the other four at the SHA-256 check, before any load. A
//! caller gets one of them loaded only by pinning it on purpose, which the variant runs of
//! T-DRV-1 do inside the test VM (specification, section 12). What the header does not show,
//! the behaviour behind the exports, was read from the source of 2.2.2 only: that
//! `WINDIVERT_FLAG_NO_INSTALL` installs nothing, what the library's entry point does, and the
//! length of the folder it can start the driver from ([`MAX_FOLDER_UTF16`]).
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
//! be changed, deleted, renamed or replaced. What that guarantees: the library the loader
//! maps is the file that was hashed, and when `WinDivertOpen` installs the driver service
//! itself, the driver file it registers is the file that was hashed. When a service named
//! `WinDivert` is already registered, `WinDivertOpen` starts that service, and the driver that
//! starts is that service's, whatever file it points at (below). A file that is a link is
//! refused, because the handle would hold the link's target while the path could be pointed
//! elsewhere; so is a folder that is reached through a link, for the same reason.
//!
//! # What is not covered
//!
//! - The loader and `WinVerifyTrust` open the files again by path. The held handles keep the
//!   files as they were, and not the path. What `verify` shows of the path is this and no
//!   more: with each file held, the system resolved the file's path to that same path but
//!   for the case of ASCII letters, and each folder on it, from the file's own up to the
//!   drive's root, was no reparse point when it was looked at. That the path then keeps
//!   leading to the held files rests on Windows refusing to rename or replace a folder while
//!   a file below it is open. A test of this crate sees that on the machine it runs on; it
//!   is not shown for every Windows version and file system
//!   (`docs/findings/vm-harness.md`).
//! - Both checks of the path read it by name: the resolution opens the path a second time,
//!   and each folder is looked at once, one after the other. Neither asks the held handle
//!   where it is. A link on the path that is swapped for a real folder between `verify`'s
//!   open of the file and these looks is not seen: `verify` then holds and hashes one file
//!   while the path leads to another. Asking the held handle for its own final path would
//!   close that; it needs an `unsafe` call that is not made yet
//!   (`docs/findings/vm-harness.md`). Because of this, and because the hold does not undo a
//!   writable mapping of a file that was made before `verify` opened it, the folders on the
//!   path must still be ones that only Administrators can write to.
//! - A volume that is mounted on a folder: the folder is believed to be a reparse point, and
//!   so to be refused. No test shows it, because a test may not mount a volume.
//! - `WinVerifyTrust` is given the path, not the held handle. With the pin off, the signature
//!   that is checked is that of whatever the path leads to at that moment, which the two
//!   points above tie to the held file only as far as they go.
//! - Every reparse point is refused, not only links: a file that is compressed by the system,
//!   deduplicated or a cloud provider's placeholder may be one, and then fails the
//!   verification although it is a plain file to every reader. That fails closed.
//! - The library's own dependencies are resolved from its folder first and then from
//!   `System32` (`LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`). A DLL that someone puts beside
//!   `WinDivert.dll` under the name of one of its imports is loaded unchecked, which is one
//!   more reason for the folder's access rights.
//! - `WinDivertOpen` uses a WinDivert driver that is already loaded, or a `WinDivert` service
//!   that is already registered, whatever file it points at
//!   (`docs/findings/driver-policy.md`). The checks cover the files in the folder, not a driver
//!   that another program loaded first, and not the file a registered service points at.
//!   T-DRV-1 refuses to load when a `WinDivert` service exists; the service of M1 has to check
//!   a registered service's image path before it opens (`docs/findings/vm-harness.md`).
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
pub use pin::{
    DEFAULT_PINS, DriverPins, KNOWN_RELEASES, PinPolicy, WINDIVERT_2_2_0_A, WINDIVERT_2_2_0_B,
    WINDIVERT_2_2_0_C, WINDIVERT_2_2_1_A, WINDIVERT_2_2_2_A,
};
#[cfg(windows)]
pub use sys::{Handle, Layer, OpenFlags, Param, WinDivert};
#[cfg(windows)]
pub use verify::{Verified, authenticode, driver_folder, verify};

/// The longest folder, in UTF-16 units, that WinDivert 2.2 can start its driver from.
///
/// `WinDivertGetDriverFileName` in `dll/windivert.c` (release 2.2.2) copies the library's path
/// into a `MAX_PATH` (260) buffer, cuts it after the last backslash and appends
/// `\WinDivert64.sys` (16 units), failing with `ERROR_BAD_PATHNAME` unless folder + 16 + 1 is
/// less than 260. The source of 2.2.0 and 2.2.1, whose libraries the safe load also takes
/// ([`KNOWN_RELEASES`]), was not read for this.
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
