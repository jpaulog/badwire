// SPDX-License-Identifier: MIT OR Apache-2.0
//! Every foreign call of the WinDivert binding, and so all of this crate's `unsafe` code.
//!
//! Two groups of calls live here:
//!
//! - **WinDivert.** `WinDivert.dll` is loaded at run time and three of its exports are called:
//!   `WinDivertOpen`, `WinDivertGetParam` and `WinDivertClose`. The declarations are written
//!   from the WinDivert 2.2 documentation and `windivert.h` of release 2.2.2; the header is not
//!   copied. The archives of the five official x64 releases 2.2.0-A, 2.2.0-B, 2.2.0-C, 2.2.1-A
//!   and 2.2.2-A hold that same header, byte for byte (SHA-256 `5017a1768c1592fd...`), so the
//!   declarations are those of each of them (`KNOWN_RELEASES` in `pin.rs`).
//! - **Authenticode.** `WinVerifyTrust` checks a file's signature. It only reads the file.
//!
//! Everything that leaves this module is owned data or a type whose methods keep the
//! invariants: errors are Win32 codes, and a handle is closed exactly once.
#![allow(unsafe_code)]

use std::ffi::{CStr, c_char, c_int};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::Arc;

use windows_sys::Win32::Foundation::{HANDLE, HMODULE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::core::BOOL;

use super::error::{DriverFile, LoadError, Win32Error};
use super::verify::{Held, Verified};

/// `HANDLE WinDivertOpen(const char *filter, WINDIVERT_LAYER layer, INT16 priority,
/// UINT64 flags)`. `windivert.h` names no calling convention, so it is the C default, which is
/// the only one on x86-64. `WINDIVERT_LAYER` is a C enum, so an `int`.
type WinDivertOpenFn = unsafe extern "C" fn(*const c_char, c_int, i16, u64) -> HANDLE;
/// `BOOL WinDivertClose(HANDLE handle)`.
type WinDivertCloseFn = unsafe extern "C" fn(HANDLE) -> BOOL;
/// `BOOL WinDivertGetParam(HANDLE handle, WINDIVERT_PARAM param, UINT64 *pValue)`.
type WinDivertGetParamFn = unsafe extern "C" fn(HANDLE, c_int, *mut u64) -> BOOL;
/// The type `GetProcAddress` returns a symbol as, before it is cast to its real signature.
type RawProc = unsafe extern "system" fn() -> isize;

/// The calling thread's last Win32 error code. Read it right after the call that failed,
/// before anything else can change it.
fn last_error() -> Win32Error {
    Win32Error::new(std::io::Error::last_os_error().raw_os_error().map_or(0, i32::cast_unsigned))
}

/// `path` as a NUL-terminated UTF-16 string, or `None` if it holds a NUL character.
pub(super) fn to_wide(path: &Path) -> Option<Vec<u16>> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return None;
    }
    wide.push(0);
    Some(wide)
}

/// Size of a wintrust structure for its `cbStruct` member.
fn struct_size<T>() -> u32 {
    u32::try_from(size_of::<T>()).unwrap_or(u32::MAX)
}

/// What `WinVerifyTrust` returns for the file at `wide`, a NUL-terminated UTF-16 path: 0 when
/// its Authenticode signature verified, otherwise an HRESULT such as `TRUST_E_NOSIGNATURE`.
///
/// The check is `WINTRUST_ACTION_GENERIC_VERIFY_V2` on the embedded signature that Windows
/// chooses (no `WINTRUST_SIGNATURE_SETTINGS`), with no user interface, no revocation check and
/// no network retrieval. It only reads the file.
pub(super) fn trust_status(wide: &[u16]) -> i32 {
    // The caller's slice ends in a NUL (`to_wide`); a slice that does not is refused here, so
    // the pointer below always names a terminated string.
    if wide.last() != Some(&0) {
        return windows_sys::Win32::Foundation::E_INVALIDARG;
    }
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: struct_size::<WINTRUST_FILE_INFO>(),
        pcwszFilePath: wide.as_ptr(),
        hFile: ptr::null_mut(),
        pgKnownSubject: ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: struct_size::<WINTRUST_DATA>(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &raw mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: `data` is a fully initialised WINTRUST_DATA whose cbStruct is its size; its file
    // info points to `file`, whose path is `wide`, checked above to end in a NUL; every other
    // pointer member is null, which the API allows. `file`, `wide`, `action` and `data` outlive
    // this call and the CLOSE call below. INVALID_HANDLE_VALUE as the window means no user
    // interface, as does WTD_UI_NONE.
    let status =
        unsafe { WinVerifyTrust(INVALID_HANDLE_VALUE, &raw mut action, (&raw mut data).cast()) };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: the same structures, still alive and unmoved; CLOSE releases the state that the
    // VERIFY call stored in `data.hWVTStateData`, which nothing else has read or freed.
    let _ =
        unsafe { WinVerifyTrust(INVALID_HANDLE_VALUE, &raw mut action, (&raw mut data).cast()) };
    status
}

/// A WinDivert layer a handle can be opened on (`WINDIVERT_LAYER` in `windivert.h`).
///
/// Only the layer this crate uses so far; the others of section 3 come with the backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Layer {
    /// `WINDIVERT_LAYER_NETWORK` (0): packets to and from this machine.
    Network,
}

impl Layer {
    /// The `WINDIVERT_LAYER` value in `windivert.h`.
    fn code(self) -> c_int {
        match self {
            Self::Network => 0,
        }
    }
}

/// The flags of `WinDivertOpen` (`WINDIVERT_FLAG_*` in `windivert.h`).
///
/// Only [`OpenFlags::SNIFF`] and [`OpenFlags::NO_INSTALL`] exist so far: every handle this
/// crate can open today copies packets and diverts none. The flags of section 3 come with the
/// backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OpenFlags(u64);

impl OpenFlags {
    /// `WINDIVERT_FLAG_SNIFF` (0x0001): the handle gets copies of the packets that match its
    /// filter; the packets themselves are not diverted.
    pub const SNIFF: Self = Self(0x0001);

    /// `WINDIVERT_FLAG_NO_INSTALL` (0x0010): `WinDivertOpen` fails with
    /// [`Win32Error::SERVICE_DOES_NOT_EXIST`] (1060) when no WinDivert driver is loaded,
    /// instead of installing and starting one. The flag is in the API since WinDivert 2.0.
    /// [`WinDivert::open_existing`] always sets it.
    pub const NO_INSTALL: Self = Self(0x0010);

    /// These flags and those of `other`. `SNIFF` and `NO_INSTALL` are valid together
    /// (`WINDIVERT_FLAGS_VALID` in `windivert_device.h`).
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every flag of `other` is set in these.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The flag bits as `WinDivertOpen` takes them.
    pub const fn bits(self) -> u64 {
        self.0
    }
}

/// A `WinDivertGetParam` parameter (`WINDIVERT_PARAM` in `windivert.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Param {
    /// `WINDIVERT_PARAM_VERSION_MAJOR` (3): the loaded driver's major version.
    VersionMajor,
    /// `WINDIVERT_PARAM_VERSION_MINOR` (4): the loaded driver's minor version.
    VersionMinor,
}

impl Param {
    /// The `WINDIVERT_PARAM` value in `windivert.h`.
    fn code(self) -> c_int {
        match self {
            Self::VersionMajor => 3,
            Self::VersionMinor => 4,
        }
    }
}

/// The WinDivert exports this crate calls, from a `WinDivert.dll` that stays loaded until the
/// process exits.
///
/// It keeps the two verified files open, as the [`Verified`] it was loaded from does, for as
/// long as it lives: when `WinDivertOpen` installs the driver service itself, it registers the
/// `WinDivert64.sys` beside the library, and that file must still be the one that was
/// verified. When a service named `WinDivert` is already registered, `WinDivertOpen` starts
/// that service instead, and the driver that starts is that service's, whatever file it points
/// at: the hold says nothing of it. T-DRV-1 refuses to load when such a service exists.
#[derive(Debug)]
pub struct WinDivert {
    open: WinDivertOpenFn,
    close: WinDivertCloseFn,
    get_param: WinDivertGetParamFn,
    _held: Arc<Held>,
}

/// Looks up one export of `module`.
fn symbol(module: HMODULE, name: &'static CStr, shown: &'static str) -> Result<RawProc, LoadError> {
    // SAFETY: `module` is a module handle that LoadLibraryExW returned and that is never freed,
    // and `name` is a NUL-terminated string that outlives the call.
    let found = unsafe { GetProcAddress(module, name.as_ptr().cast()) };
    match found {
        Some(found) => Ok(found),
        None => Err(LoadError::Symbol { name: shown, error: last_error() }),
    }
}

/// Refuses a verified library that is not that of a release this crate knows
/// ([`Verified::library_is_known`], `KNOWN_RELEASES`): the gate of the safe
/// [`WinDivert::load`]. That is wider than what badwire accepts by default: the caller's pin
/// policy decided before this which files were verified at all.
pub(super) fn refuse_unknown_library(verified: &Verified) -> Result<(), LoadError> {
    if verified.library_is_known() {
        Ok(())
    } else {
        Err(LoadError::UnknownLibrary {
            path: verified.dll_path().to_path_buf(),
            found: verified.digest(DriverFile::Dll),
        })
    }
}

impl WinDivert {
    /// Loads the `WinDivert.dll` that `verified` names, by its absolute path, and looks up the
    /// exports. The library's own dependencies are searched for only in its folder and in
    /// `System32` (`LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`), never
    /// in the current directory or on `PATH`.
    ///
    /// Only the library of a release this crate knows is loaded
    /// ([`Verified::library_is_known`]): one of the five official x64 releases in
    /// `KNOWN_RELEASES`, 2.2.0-A, 2.2.0-B, 2.2.0-C, 2.2.1-A and 2.2.2-A. Any other, verified
    /// with the caller's own pins or with the pin off, is refused with
    /// [`LoadError::UnknownLibrary`] before anything is loaded. The exports are called with
    /// the signatures of `windivert.h`, which is the same file in the archives of those five
    /// releases (SHA-256 `5017a1768c1592fd...`), and the SHA-256 of a library of one of them
    /// is what shows that the file has those exports. For another build there is the `unsafe`
    /// [`WinDivert::load_unpinned`].
    ///
    /// The gate is not the pin policy. With the default policy `verify` accepts the files of
    /// the one release badwire ships (`DEFAULT_PINS`), so only that library gets here; one of
    /// the other four gets here only when the caller pinned it on purpose, as a variant run of
    /// T-DRV-1 does in the test VM.
    ///
    /// The module is never freed, so the functions stay valid for the rest of the process.
    /// Loading runs the library's entry point. In release 2.2.2 that is `WinDivertDllEntry`
    /// in `dll/windivert.c`, which only allocates a thread-local slot and an event; the
    /// source of 2.2.0 and 2.2.1 was not read, so this is not known of their libraries.
    /// Nothing here installs or starts the driver; [`WinDivert::open`] does.
    ///
    /// Never call this on a development host or from a test of the commit gate: see the
    /// module's documentation.
    #[expect(
        clippy::disallowed_methods,
        reason = "the safe loader is the one place that may call the unsafe one: it has just \
                  checked that the library is that of a release in KNOWN_RELEASES (clippy.toml)"
    )]
    pub fn load(verified: &Verified) -> Result<Self, LoadError> {
        refuse_unknown_library(verified)?;
        // SAFETY: the SHA-256 that `verify` computed is that of the library of a release in
        // `KNOWN_RELEASES`, checked just above, and the three exports of those releases have
        // exactly the signatures of `WinDivertOpenFn`, `WinDivertCloseFn` and
        // `WinDivertGetParamFn`. Those were written from windivert.h of release 2.2.2, and
        // that header is the same file, byte for byte, in the archives of all five releases
        // in `KNOWN_RELEASES` (2.2.0-A, 2.2.0-B, 2.2.0-C, 2.2.1-A, 2.2.2-A): in each of
        // them `include/windivert.h` is 20,041 bytes with the SHA-256
        // 5017a1768c1592fd664c0c2d3d2d30f81fad4ab98d322b1914c6f0a33fcacdf9.
        // Who established that: the session that downloaded the archives computed it on
        // 15 December 2026, from each zip stream in memory, and it is recorded in
        // docs/findings/driver-policy.md ("Provenance of the downloaded archive", the
        // paragraph "Who did what, for the four archives"). No human has confirmed it
        // independently: the owner's confirmation is outstanding, and until it is given
        // this argument rests, for the four releases other than 2.2.2-A, on that one
        // computation. Otherwise the argument is the one made for 2.2.2-A alone before, and
        // rests on each archive's header describing the library beside it, as it did then.
        // The digest of the library is of the file the loader maps: `verify` hashed
        // the file through a handle that `verified` still holds and that denies every other
        // open for writing or deleting, so since it was hashed the file could not be
        // changed, deleted, renamed or replaced, and it was not a link. With the file held,
        // `verify` also checked the file's path, in two ways. It had the system resolve the
        // path, and refused unless the answer was that same path but for the case of ASCII
        // letters: no substituted or mapped drive and no short name. And it looked at each
        // folder on the path, from the file's own up to the drive's root, without following
        // it, and refused one that was a reparse point: none was a junction, a symbolic
        // link or another reparse point when it was looked at, also not one that leads to a
        // path spelled like its own but for the case of letters.
        //
        // This rests on things the call cannot check, which are the preconditions of the
        // safe `load` (module documentation, "What is not covered"):
        // - The path still leads to the held file. Every folder on it was checked at
        //   verification time and the files below it are held from then on; that Windows
        //   refuses to rename or replace a folder while a file below it is open is believed,
        //   and seen by a test on the machine the test runs on, not shown for every Windows
        //   version and file system.
        // - The file `verify` holds is the file its path led to when the path was checked.
        //   Both checks read the path by name, the resolution by opening it a second time
        //   and the look at the folders one folder after the other; neither asks the held
        //   handle. So a link on the path that was swapped for a real folder between
        //   `verify`'s open of the file and those looks is not seen. The folders on the
        //   path must be writable by Administrators only.
        // - A volume mounted on a folder of the path is refused only if that folder is a
        //   reparse point, which is believed and not shown by a test.
        // - Nobody mapped the file for writing before `verify` opened it; the sharing mode
        //   refuses new writers and does not undo such a mapping.
        // - No library of another build was loaded from this path earlier in the process by
        //   `load_unpinned`: the loader would return that module again. Its caller answers
        //   for that (`load_unpinned`, Safety).
        unsafe { Self::load_unpinned(verified) }
    }

    /// Loads the `WinDivert.dll` that `verified` names like [`WinDivert::load`], without
    /// asking that it is the library of a release this crate knows (`KNOWN_RELEASES`): for
    /// another build, which the caller verified with pins of its own or with the pin off
    /// ([`PinPolicy::Unpinned`](super::PinPolicy::Unpinned)).
    ///
    /// Never call this on a development host or from a test of the commit gate.
    ///
    /// # Safety
    ///
    /// The library must export `WinDivertOpen`, `WinDivertClose` and `WinDivertGetParam` with
    /// the signatures and the calling convention of WinDivert 2.2 (`windivert.h`, release
    /// 2.2.2), as declared in this module. This crate calls whatever the library exports under
    /// those names through those signatures; a library where they differ makes every later
    /// call through the returned value undefined behaviour. A signature on the file does not
    /// show this, and neither does a pin the caller made: the caller must know what the build
    /// is.
    ///
    /// The caller also answers for what loading does besides:
    ///
    /// - **The file that is loaded.** The loader opens `verified`'s path again. `verified`
    ///   holds the file it hashed open against writers and deleters, so that file is
    ///   unchanged. `verify` refused a path that the system resolved to another one (but for
    ///   the case of ASCII letters), and a path with a folder that was a reparse point when
    ///   it was looked at, from the file's own folder up to the drive's root; the files below
    ///   are held from then on. What rests on the system and on the caller: that Windows
    ///   refuses to rename or replace a folder while a file below it is open is believed, not
    ///   shown for every Windows version and file system; both checks read the path by name,
    ///   after the file was opened, so a link on it that was swapped for a real folder in
    ///   between is not seen; that a folder with a volume mounted on it is a reparse point is
    ///   believed, not shown; and the hold does not undo a writable mapping made before
    ///   `verify`. The folders on the path must be writable by Administrators only.
    /// - **Code that runs during the load.** Loading runs the library's `DllMain`, and that
    ///   of every import the loader resolves for it, first from the library's own folder and
    ///   then from `System32`. A DLL placed in that folder under the name of an import is
    ///   loaded and run with no check at all.
    /// - **The module stays for good.** It is never freed. A later load of the same path in
    ///   this process, the safe [`WinDivert::load`] included, gets this module again from
    ///   the loader, whatever file is at the path by then. So after this call the process
    ///   must not load another build from the same path and expect to get it: the caller
    ///   must see to it that the safe `load` is never given a path this function has loaded
    ///   another build from.
    pub unsafe fn load_unpinned(verified: &Verified) -> Result<Self, LoadError> {
        let path = verified.dll_path();
        let library = |error| LoadError::Library { path: path.to_path_buf(), error };
        // `verify` refused a path with a NUL, so this cannot fail; if it did, nothing is loaded.
        let wide = to_wide(path).ok_or_else(|| library(Win32Error::new(87)))?;
        // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives the call, the reserved
        // file handle is null as the API requires, and the flags are documented values that
        // are valid together for an absolute path, which `verify` established.
        let module = unsafe {
            LoadLibraryExW(
                wide.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(library(last_error()));
        }
        let open = symbol(module, c"WinDivertOpen", "WinDivertOpen")?;
        let close = symbol(module, c"WinDivertClose", "WinDivertClose")?;
        let get_param = symbol(module, c"WinDivertGetParam", "WinDivertGetParam")?;
        // SAFETY: both are function pointers of the same size. `RawProc` is only how
        // GetProcAddress types every export; the pointer is never called through it, so its
        // "system" ABI does not matter. The caller of this function guarantees that the
        // library's export WinDivertOpen has exactly the signature and C calling convention
        // of `WinDivertOpenFn` (this function's safety contract; `load` meets it with the
        // SHA-256 of the library of a release in `KNOWN_RELEASES`).
        let open = unsafe { std::mem::transmute::<RawProc, WinDivertOpenFn>(open) };
        // SAFETY: as above, for WinDivertClose and `WinDivertCloseFn`.
        let close = unsafe { std::mem::transmute::<RawProc, WinDivertCloseFn>(close) };
        // SAFETY: as above, for WinDivertGetParam and `WinDivertGetParamFn`.
        let get_param = unsafe { std::mem::transmute::<RawProc, WinDivertGetParamFn>(get_param) };
        Ok(Self { open, close, get_param, _held: verified.held() })
    }

    /// Opens a handle on `layer` with the WinDivert filter `filter`, `priority` (WinDivert
    /// takes -30000 to 30000) and `flags`.
    ///
    /// If no WinDivert driver is loaded, this installs and starts one, which needs
    /// Administrator rights: the service named `WinDivert` if one is registered, whatever file
    /// it points at, otherwise a new one for the `WinDivert64.sys` beside the library. A driver
    /// that fails to start leaves its service registered (`docs/findings/driver-policy.md`).
    ///
    /// The error is the Win32 code read right after the call. `WinDivertOpen` reports failure
    /// as `INVALID_HANDLE_VALUE` and, on two allocation failures, as `NULL`
    /// (`dll/windivert.c`, 2.2.2; the source of the other known releases was not read); both
    /// are failures here, whichever library returned them, and the code can then be 0.
    /// [`Win32Error::DRIVER_BLOCKED`] (1275) means Code Integrity or security software refused
    /// the driver.
    pub fn open(
        &self,
        filter: &CStr,
        layer: Layer,
        priority: i16,
        flags: OpenFlags,
    ) -> Result<Handle<'_>, Win32Error> {
        // SAFETY: `filter` is a NUL-terminated string that outlives the call; the layer and
        // the flags are values of windivert.h, which `Layer` and `OpenFlags` only hold; any
        // priority is passed as it is: it is an INT16 passed by value, which every value
        // fits, and that WinDivertOpen itself refuses one out of range with
        // ERROR_INVALID_PARAMETER was read from the source of 2.2.2 only and is not what
        // makes the call sound; `self.open` is WinDivertOpen, with this signature by the
        // safety contract of `load_unpinned`, from a module that is never unloaded.
        let raw = unsafe { (self.open)(filter.as_ptr(), layer.code(), priority, flags.bits()) };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(last_error());
        }
        Ok(Handle { library: self, raw, closed: false })
    }

    /// Opens a handle like [`WinDivert::open`], but only on a WinDivert driver that is already
    /// loaded: [`OpenFlags::NO_INSTALL`] is added to `flags`, whatever they are.
    ///
    /// With that flag `WinDivertOpen` of WinDivert 2.2.2 never reaches its install path. It
    /// first opens the device `\\.\WinDivert`; if that does not exist, it returns
    /// `ERROR_SERVICE_DOES_NOT_EXIST` before it would call `WinDivertDriverInstall`
    /// (`dll/windivert.c`, release 2.2.2, read and not vendored). So this call does not
    /// create, start or change a driver service, also when the driver stops between the
    /// caller's look at the service and this call: the error is then
    /// [`Win32Error::SERVICE_DOES_NOT_EXIST`]. That was read for the library of release 2.2.2,
    /// the one badwire ships and accepts by default, and so the only one `badwire doctor`
    /// loads. The safe [`WinDivert::load`] also loads the libraries of 2.2.0 and 2.2.1 when a
    /// caller pinned them (`KNOWN_RELEASES`): their header defines the same flag, but their
    /// source was not read, so of them, as of any other build, only a run can say what the
    /// flag does. T-DRV-1 checks it in every run, variant runs included (specification,
    /// section 12).
    ///
    /// The driver that answers is whichever is loaded, whatever file it was started from.
    pub fn open_existing(
        &self,
        filter: &CStr,
        layer: Layer,
        priority: i16,
        flags: OpenFlags,
    ) -> Result<Handle<'_>, Win32Error> {
        #[expect(
            clippy::disallowed_methods,
            reason = "this is the open that installs nothing: NO_INSTALL is added here \
                      (clippy.toml)"
        )]
        self.open(filter, layer, priority, flags.with(OpenFlags::NO_INSTALL))
    }
}

/// An open WinDivert handle. It is closed exactly once: by [`Handle::close`], or when it is
/// dropped without that call. Closing the handle does not stop or remove the driver.
#[derive(Debug)]
pub struct Handle<'a> {
    library: &'a WinDivert,
    raw: HANDLE,
    closed: bool,
}

impl Handle<'_> {
    /// Reads one parameter of the handle (`WinDivertGetParam`). The error is the Win32 code
    /// read right after the call.
    pub fn param(&self, param: Param) -> Result<u64, Win32Error> {
        let mut value = 0_u64;
        // SAFETY: `self.raw` is open (it is closed only by `close`, which consumes `self`, or
        // by `drop`); `value` is a writable u64 that outlives the call; the parameter is a
        // WINDIVERT_PARAM value of windivert.h, which `Param` only holds.
        let ok = unsafe { (self.library.get_param)(self.raw, param.code(), &raw mut value) };
        if ok == 0 { Err(last_error()) } else { Ok(value) }
    }

    /// Closes the handle (`WinDivertClose`). The error is the Win32 code read right after the
    /// call; the handle is not closed again when this fails.
    pub fn close(mut self) -> Result<(), Win32Error> {
        self.closed = true;
        self.close_raw()
    }

    fn close_raw(&self) -> Result<(), Win32Error> {
        // SAFETY: `self.raw` is an open WinDivert handle and this is its only close: `close`
        // and `drop` both set `closed` before calling here, and `drop` calls only when `closed`
        // was still false.
        let ok = unsafe { (self.library.close)(self.raw) };
        if ok == 0 { Err(last_error()) } else { Ok(()) }
    }
}

impl Drop for Handle<'_> {
    fn drop(&mut self) {
        if !self.closed {
            self.closed = true;
            // Nothing can report the error from here; `close` is the path that reports it.
            let _ = self.close_raw();
        }
    }
}

#[cfg(test)]
mod tests {
    //! Nothing here loads a library or opens a handle: see the module's documentation.

    use super::*;

    #[test]
    fn a_path_becomes_a_nul_terminated_wide_string() {
        let wide = to_wide(Path::new(r"C:\x\WinDivert.dll")).unwrap();
        assert_eq!(wide.last(), Some(&0));
        assert_eq!(String::from_utf16(&wide[..wide.len() - 1]).unwrap(), r"C:\x\WinDivert.dll");
        assert_eq!(wide.iter().filter(|&&unit| unit == 0).count(), 1);
    }

    #[test]
    fn a_path_with_a_nul_character_is_refused() {
        assert_eq!(to_wide(Path::new("C:\\x\0y")), None);
    }

    #[test]
    fn the_constants_are_those_of_windivert_h() {
        assert_eq!(Layer::Network.code(), 0);
        assert_eq!(OpenFlags::SNIFF.bits(), 1);
        assert_eq!(OpenFlags::NO_INSTALL.bits(), 0x10);
        let both = OpenFlags::SNIFF.with(OpenFlags::NO_INSTALL);
        assert_eq!(both.bits(), 0x11);
        assert!(both.contains(OpenFlags::NO_INSTALL) && both.contains(OpenFlags::SNIFF));
        assert!(!OpenFlags::SNIFF.contains(OpenFlags::NO_INSTALL));
        // Adding the flag twice changes nothing.
        assert_eq!(both.with(OpenFlags::NO_INSTALL), both);
        assert_eq!(Param::VersionMajor.code(), 3);
        assert_eq!(Param::VersionMinor.code(), 4);
    }

    #[test]
    fn a_path_that_is_not_terminated_is_never_handed_to_wintrust() {
        let unterminated: Vec<u16> = "C:\\x".encode_utf16().collect();
        assert_eq!(trust_status(&unterminated), windows_sys::Win32::Foundation::E_INVALIDARG);
        assert_eq!(trust_status(&[]), windows_sys::Win32::Foundation::E_INVALIDARG);
    }
}
