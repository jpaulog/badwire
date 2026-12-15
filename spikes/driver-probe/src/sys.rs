// SPDX-License-Identifier: MIT OR Apache-2.0
//! Every foreign call of the probe, and so all of its `unsafe` code.
//!
//! Two groups of calls live here:
//!
//! - **WinDivert.** `WinDivert.dll` is loaded at run time from the folder on the command line,
//!   and three of its exports are called: `WinDivertOpen`, `WinDivertGetParam` and
//!   `WinDivertClose`. The declarations are written from the WinDivert 2.2 documentation and
//!   `windivert.h` of release 2.2.2; the header is not copied. Opening a handle installs and
//!   starts the WinDivert driver, so nothing in this module may run outside the test VM.
//! - **Authenticode.** `WinVerifyTrust` checks each signature of a file and gives the chain it
//!   built; `CryptQueryObject` lists the certificates embedded in the file's signature. Both
//!   only read the file.
//! - **Registry.** One read of a service's key, to see whether a WinDivert service is already
//!   registered before the probe opens anything.
//!
//! Everything that leaves this module is owned data: certificates as DER bytes, errors as Win32
//! codes. Decoding and formatting happen in safe code elsewhere.
#![allow(unsafe_code)]

use std::ffi::{CStr, c_char, c_int, c_void};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_SUCCESS, FILETIME,
    HANDLE, HMODULE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Cryptography::{
    CERT_CHAIN_CONTEXT, CERT_CONTEXT, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
    CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CERT_SIMPLE_CHAIN, CertCloseStore,
    CertEnumCertificatesInStore, CryptMsgClose, CryptQueryObject, HCERTSTORE,
};
use windows_sys::Win32::Security::WinTrust::{
    CRYPT_PROVIDER_SGNR, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WINTRUST_SIGNATURE_SETTINGS, WSS_GET_SECONDARY_SIG_COUNT,
    WSS_VERIFY_SPECIFIC, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
    RegCloseKey, RegGetValueW, RegOpenKeyExW,
};
use windows_sys::core::BOOL;

/// `WINDIVERT_LAYER_NETWORK` in `windivert.h`. `WINDIVERT_LAYER` is a C enum, so an `int`.
const WINDIVERT_LAYER_NETWORK: c_int = 0;
/// `WINDIVERT_FLAG_SNIFF` in `windivert.h`: copy packets instead of diverting them.
const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
/// The filter the probe opens with: it matches no packet.
const FILTER_FALSE: &CStr = c"false";

/// `HANDLE WinDivertOpen(const char *filter, WINDIVERT_LAYER layer, INT16 priority,
/// UINT64 flags)`. `windivert.h` names no calling convention, so it is the C default, which is
/// the only one on x86-64.
type WinDivertOpenFn = unsafe extern "C" fn(*const c_char, c_int, i16, u64) -> HANDLE;
/// `BOOL WinDivertClose(HANDLE handle)`.
type WinDivertCloseFn = unsafe extern "C" fn(HANDLE) -> BOOL;
/// `BOOL WinDivertGetParam(HANDLE handle, WINDIVERT_PARAM param, UINT64 *pValue)`.
type WinDivertGetParamFn = unsafe extern "C" fn(HANDLE, c_int, *mut u64) -> BOOL;
/// The type `GetProcAddress` returns a symbol as, before it is cast to its real signature.
type RawProc = unsafe extern "system" fn() -> isize;

/// The calling thread's last Win32 error code. Read it right after the call that failed.
fn last_error() -> u32 {
    std::io::Error::last_os_error().raw_os_error().map_or(0, i32::cast_unsigned)
}

/// `path` as a NUL-terminated UTF-16 string, or `None` if it holds a NUL character.
pub(crate) fn to_wide(path: &Path) -> Option<Vec<u16>> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return None;
    }
    wide.push(0);
    Some(wide)
}

/// `len` values at `ptr` as a slice, or an empty slice when `ptr` is null or `len` is zero.
///
/// # Safety
///
/// When `ptr` is non-null and `len` is non-zero, `ptr` must point to `len` initialised, aligned
/// values of `T` that stay valid and unchanged for as long as the returned slice is used.
unsafe fn slice_or_empty<'a, T>(ptr: *const T, len: u32) -> &'a [T] {
    let Ok(len) = usize::try_from(len) else {
        return &[];
    };
    if ptr.is_null() || len == 0 {
        return &[];
    }
    // SAFETY: `ptr` is non-null and the caller guarantees `len` valid values behind it for the
    // lifetime of the slice.
    unsafe { std::slice::from_raw_parts(ptr, len) }
}

/// Why `WinDivert.dll` or one of its exports could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoadError {
    /// The call that failed, such as `LoadLibraryExW` or `GetProcAddress(WinDivertOpen)`.
    pub(crate) step: String,
    /// Its Win32 error code.
    pub(crate) code: u32,
}

/// The three WinDivert exports the probe calls, from a `WinDivert.dll` that stays loaded until
/// the process exits.
pub(crate) struct WinDivert {
    open: WinDivertOpenFn,
    close: WinDivertCloseFn,
    get_param: WinDivertGetParamFn,
}

/// A `WinDivertGetParam` parameter the probe reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Param {
    /// `WINDIVERT_PARAM_VERSION_MAJOR` (3): the loaded driver's major version.
    VersionMajor,
    /// `WINDIVERT_PARAM_VERSION_MINOR` (4): the loaded driver's minor version.
    VersionMinor,
}

impl Param {
    /// The `WINDIVERT_PARAM` value in `windivert.h`.
    fn code(self) -> c_int {
        match self {
            Param::VersionMajor => 3,
            Param::VersionMinor => 4,
        }
    }
}

/// Looks up one export of `module`.
fn symbol(module: HMODULE, name: &CStr) -> Result<RawProc, LoadError> {
    // SAFETY: `module` is a module handle that LoadLibraryExW returned and that is never freed,
    // and `name` is a NUL-terminated string that outlives the call.
    let proc = unsafe { GetProcAddress(module, name.as_ptr().cast()) };
    match proc {
        Some(proc) => Ok(proc),
        None => {
            let code = last_error();
            Err(LoadError { step: format!("GetProcAddress({})", name.to_string_lossy()), code })
        }
    }
}

impl WinDivert {
    /// Loads `dll`, which must be an absolute path, and looks up the three exports.
    ///
    /// The DLL's own dependencies are searched for only in its folder and in System32. The
    /// module is never freed, so the function pointers stay valid for the rest of the process.
    /// Loading runs the DLL's entry point; WinDivert's (`WinDivertDllEntry` in
    /// `dll/windivert.c`) only allocates a thread-local slot and an event. Nothing here
    /// installs or starts the driver; [`WinDivert::open_network_sniff_false`] does.
    ///
    /// Precondition, which this function cannot check: `dll` is an official WinDivert 2.x
    /// `WinDivert.dll`. Loading any DLL runs its code, and the three exports are called with the
    /// signatures of WinDivert 2.2. Nothing in this program establishes it. `run-matrix.ps1`
    /// checks each archive's SHA-256 against the hash recorded when it was downloaded, which
    /// shows only that the bytes are the ones downloaded: WinDivert publishes no hash, so that
    /// the file is genuine rests on where it was downloaded from.
    pub(crate) fn load(dll: &Path) -> Result<WinDivert, LoadError> {
        let wide = to_wide(dll)
            .ok_or_else(|| LoadError { step: "path".to_owned(), code: ERROR_INVALID_PARAMETER })?;
        // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives the call, the reserved
        // file handle is null as the API requires, and the flags are documented values that
        // are valid together.
        let module = unsafe {
            LoadLibraryExW(
                wide.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            let code = last_error();
            return Err(LoadError { step: "LoadLibraryExW".to_owned(), code });
        }
        let open = symbol(module, c"WinDivertOpen")?;
        let close = symbol(module, c"WinDivertClose")?;
        let get_param = symbol(module, c"WinDivertGetParam")?;
        // SAFETY: both are function pointers of the same size. `RawProc` is only how
        // GetProcAddress types every export; the pointer is never called through it, so its
        // "system" ABI does not matter. Given `load`'s precondition (the file is WinDivert 2.x),
        // the export WinDivertOpen has exactly the signature and C calling convention of
        // `WinDivertOpenFn` (windivert.h, 2.2.2).
        let open = unsafe { std::mem::transmute::<RawProc, WinDivertOpenFn>(open) };
        // SAFETY: as above, for WinDivertClose and `WinDivertCloseFn`.
        let close = unsafe { std::mem::transmute::<RawProc, WinDivertCloseFn>(close) };
        // SAFETY: as above, for WinDivertGetParam and `WinDivertGetParamFn`.
        let get_param = unsafe { std::mem::transmute::<RawProc, WinDivertGetParamFn>(get_param) };
        Ok(WinDivert { open, close, get_param })
    }

    /// Opens a handle on the NETWORK layer with the filter `false`, priority 0 and the SNIFF
    /// flag. This installs and starts the WinDivert driver if it is not running, which needs
    /// Administrator rights. Returns the Win32 error code on failure.
    pub(crate) fn open_network_sniff_false(&self) -> Result<DivertHandle<'_>, u32> {
        // SAFETY: the filter is a static NUL-terminated string; layer 0 (NETWORK), priority 0
        // (within +-30000) and flag 1 (SNIFF) are valid values in windivert.h; `self.open` is
        // WinDivertOpen from a module that is never unloaded.
        let raw = unsafe {
            (self.open)(FILTER_FALSE.as_ptr(), WINDIVERT_LAYER_NETWORK, 0, WINDIVERT_FLAG_SNIFF)
        };
        // WinDivertOpen returns INVALID_HANDLE_VALUE on failure, and NULL on two allocation
        // failures (dll/windivert.c, 2.2.2). Both are failures. The error code can be 0 if a
        // failure path set none; `winerr::describe_open` says so.
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(last_error());
        }
        Ok(DivertHandle { library: self, raw, closed: false })
    }
}

/// An open WinDivert handle. It is closed exactly once: by [`DivertHandle::close`], or when it
/// is dropped without that call.
pub(crate) struct DivertHandle<'a> {
    library: &'a WinDivert,
    raw: HANDLE,
    closed: bool,
}

impl DivertHandle<'_> {
    /// Reads one parameter. Returns the Win32 error code on failure.
    pub(crate) fn get_param(&self, param: Param) -> Result<u64, u32> {
        let mut value = 0_u64;
        // SAFETY: `self.raw` is open (it is closed only by `close`, which consumes `self`, or by
        // `drop`); `value` is a writable u64 that outlives the call; the parameter is a valid
        // WINDIVERT_PARAM value.
        let ok = unsafe { (self.library.get_param)(self.raw, param.code(), &raw mut value) };
        if ok == 0 { Err(last_error()) } else { Ok(value) }
    }

    /// Closes the handle. Returns the Win32 error code on failure.
    pub(crate) fn close(mut self) -> Result<(), u32> {
        self.closed = true;
        self.close_raw()
    }

    fn close_raw(&self) -> Result<(), u32> {
        // SAFETY: `self.raw` is an open WinDivert handle and this is its only close: `close`
        // and `drop` both set `closed` before calling here, and `drop` calls only when `closed`
        // was still false.
        let ok = unsafe { (self.library.close)(self.raw) };
        if ok == 0 { Err(last_error()) } else { Ok(()) }
    }
}

impl Drop for DivertHandle<'_> {
    fn drop(&mut self) {
        if !self.closed {
            self.closed = true;
            // Nothing can report the error from here; `close` is the path that reports it.
            let _ = self.close_raw();
        }
    }
}

/// One certificate of a chain that `WinVerifyTrust` built, with its trust status bits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RawElement {
    /// The certificate, DER-encoded.
    pub(crate) der: Vec<u8>,
    /// `CERT_TRUST_STATUS.dwErrorStatus` of this element.
    pub(crate) error_status: u32,
    /// `CERT_TRUST_STATUS.dwInfoStatus` of this element.
    pub(crate) info_status: u32,
}

/// The chain `WinVerifyTrust` built for one signer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RawChain {
    /// `CERT_CHAIN_CONTEXT.TrustStatus.dwErrorStatus`.
    pub(crate) error_status: u32,
    /// `CERT_CHAIN_CONTEXT.TrustStatus.dwInfoStatus`.
    pub(crate) info_status: u32,
    /// `CERT_CHAIN_CONTEXT.cChain`: more than one only when trust came through a CTL.
    pub(crate) simple_chains: u32,
    /// The first simple chain, from the signing certificate up to the root.
    pub(crate) elements: Vec<RawElement>,
}

/// A signer, or the timestamp counter-signer of one, as `WinVerifyTrust` saw it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RawSigner {
    /// `sftVerifyAsOf`: the time the signature was checked as of, in 100 ns units since
    /// 1601-01-01 UTC. It is the timestamp's time when one is present, otherwise the time of the
    /// check.
    pub(crate) verify_as_of: u64,
    /// The OID of the signer's digest algorithm (`psSigner->HashAlgorithm`).
    pub(crate) digest_algorithm: Option<String>,
    /// `dwError` of this signer.
    pub(crate) error: u32,
    /// The chain built for it.
    pub(crate) chain: Option<RawChain>,
    /// The first timestamp counter-signer, for a signer.
    pub(crate) timestamp: Option<Box<RawSigner>>,
}

/// The result of checking one signature of a file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RawSignature {
    /// 0 for the primary signature, then 1, 2, ... for the secondary (nested) ones.
    pub(crate) index: u32,
    /// What `WinVerifyTrust` returned: 0 when the signature verified, otherwise an HRESULT
    /// such as `TRUST_E_NOSIGNATURE`.
    pub(crate) status: i32,
    /// For index 0: how many secondary signatures the file has.
    pub(crate) secondary_signatures: Option<u32>,
    /// The signer, when wintrust got far enough to have one.
    pub(crate) signer: Option<RawSigner>,
}

/// The most signatures read from one file; a real file has one or two.
const MAX_SIGNATURES: u32 = 16;

/// Checks every Authenticode signature embedded in the file at `path`, without revocation
/// checks and without fetching anything from the network.
pub(crate) fn verify_signatures(path: &Path) -> Result<Vec<RawSignature>, u32> {
    let wide = to_wide(path).ok_or(ERROR_INVALID_PARAMETER)?;
    let first = verify_one(&wide, 0, true);
    let secondary = first.secondary_signatures.unwrap_or(0).min(MAX_SIGNATURES);
    let mut all = vec![first];
    for index in 1..=secondary {
        all.push(verify_one(&wide, index, false));
    }
    Ok(all)
}

/// Size of a wintrust structure for its `cbStruct` member.
fn struct_size<T>() -> u32 {
    u32::try_from(size_of::<T>()).unwrap_or(u32::MAX)
}

/// Runs `WinVerifyTrust` for the signature at `index` of the file `wide`, copies out what the
/// probe reports, and releases wintrust's state.
fn verify_one(wide: &[u16], index: u32, count_secondary: bool) -> RawSignature {
    let mut settings = WINTRUST_SIGNATURE_SETTINGS {
        cbStruct: struct_size::<WINTRUST_SIGNATURE_SETTINGS>(),
        dwIndex: index,
        dwFlags: WSS_VERIFY_SPECIFIC
            | if count_secondary { WSS_GET_SECONDARY_SIG_COUNT } else { 0 },
        ..Default::default()
    };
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
        pSignatureSettings: &raw mut settings,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: `data` is a fully initialised WINTRUST_DATA whose cbStruct is its size; its file
    // info points to `file`, whose path is the NUL-terminated `wide`, and its signature settings
    // point to `settings`; all of them outlive this call and the CLOSE call below.
    // INVALID_HANDLE_VALUE as the window means no user interface, as does WTD_UI_NONE.
    let status =
        unsafe { WinVerifyTrust(INVALID_HANDLE_VALUE, &raw mut action, (&raw mut data).cast()) };
    let signer = read_state(data.hWVTStateData);
    let secondary_signatures = count_secondary.then_some(settings.cSecondarySigs);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: the same structures, still alive and unmoved; CLOSE releases the state that the
    // VERIFY call stored in `data.hWVTStateData`, after `read_state` copied what it needs.
    let _ =
        unsafe { WinVerifyTrust(INVALID_HANDLE_VALUE, &raw mut action, (&raw mut data).cast()) };
    RawSignature { index, status, secondary_signatures, signer }
}

/// Copies the first signer out of the wintrust state of a VERIFY call.
fn read_state(state: HANDLE) -> Option<RawSigner> {
    if state.is_null() {
        return None;
    }
    // SAFETY: `state` is the hWVTStateData of a VERIFY call whose CLOSE has not run yet.
    let provider = unsafe { WTHelperProvDataFromStateData(state) };
    if provider.is_null() {
        return None;
    }
    // SAFETY: `provider` is the live provider data of that state; signer 0 with FALSE and 0
    // selects the first signer itself rather than a counter-signer.
    let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, 0, 0) };
    // SAFETY: `signer` is null or points into the provider data, which stays valid until CLOSE.
    unsafe { read_signer(signer, true) }
}

/// Copies one CRYPT_PROVIDER_SGNR.
///
/// # Safety
///
/// `signer` must be null or point to a CRYPT_PROVIDER_SGNR, at least `cbStruct` bytes long,
/// that stays valid while this function runs.
unsafe fn read_signer(
    signer: *const CRYPT_PROVIDER_SGNR,
    with_timestamp: bool,
) -> Option<RawSigner> {
    if signer.is_null() {
        return None;
    }
    // SAFETY: `signer` is non-null and points to a provider signer structure whose first
    // member, cbStruct, is always present; this only computes that member's address.
    let declared = unsafe { &raw const (*signer).cbStruct };
    // SAFETY: `declared` is the aligned address of an initialised u32 inside the structure.
    let declared = unsafe { declared.read() };
    if declared < struct_size::<CRYPT_PROVIDER_SGNR>() {
        // An older, shorter layout: the members read below might not exist.
        return None;
    }
    // SAFETY: the structure is non-null, valid for this call, and at least as long as the
    // layout this crate reads.
    let signer = unsafe { &*signer };
    // SAFETY: psSigner is null or points to the CMSG_SIGNER_INFO the provider data owns.
    let info = unsafe { signer.psSigner.as_ref() };
    let digest_algorithm = info.and_then(|info| {
        let oid = info.HashAlgorithm.pszObjId;
        if oid.is_null() {
            return None;
        }
        // SAFETY: a non-null pszObjId is a NUL-terminated ASCII OID owned by the provider data.
        let oid = unsafe { CStr::from_ptr(oid.cast::<c_char>()) };
        Some(oid.to_string_lossy().into_owned())
    });
    // SAFETY: pChainContext is null or the chain context the provider data owns.
    let chain = unsafe { read_chain(signer.pChainContext) };
    let timestamp = if with_timestamp && signer.csCounterSigners > 0 {
        // SAFETY: with csCounterSigners > 0, pasCounterSigners is null or points to that many
        // provider signer structures; only the first is read.
        unsafe { read_signer(signer.pasCounterSigners, false) }.map(Box::new)
    } else {
        None
    };
    Some(RawSigner {
        verify_as_of: filetime(signer.sftVerifyAsOf),
        digest_algorithm,
        error: signer.dwError,
        chain,
        timestamp,
    })
}

/// A FILETIME as one 64-bit count of 100 ns intervals.
fn filetime(time: FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

/// Copies the first simple chain of a chain context.
///
/// # Safety
///
/// `context` must be null or point to a CERT_CHAIN_CONTEXT that stays valid, with everything it
/// points to, while this function runs.
unsafe fn read_chain(context: *const CERT_CHAIN_CONTEXT) -> Option<RawChain> {
    // SAFETY: the caller's contract.
    let context = unsafe { context.as_ref() }?;
    // SAFETY: rgpChain holds cChain pointers to simple chains owned by the context.
    let chains = unsafe { slice_or_empty(context.rgpChain.cast_const(), context.cChain) };
    // SAFETY: each entry is null or a simple chain owned by the context.
    let first: Option<&CERT_SIMPLE_CHAIN> =
        chains.first().and_then(|chain| unsafe { chain.as_ref() });
    let mut elements = Vec::new();
    if let Some(first) = first {
        // SAFETY: rgpElement holds cElement pointers to elements owned by the context.
        let pointers = unsafe { slice_or_empty(first.rgpElement.cast_const(), first.cElement) };
        for pointer in pointers {
            // SAFETY: each entry is null or an element owned by the context.
            let Some(element) = (unsafe { pointer.as_ref() }) else {
                continue;
            };
            elements.push(RawElement {
                // SAFETY: pCertContext is null or a certificate context owned by the context.
                der: unsafe { certificate_der(element.pCertContext) },
                error_status: element.TrustStatus.dwErrorStatus,
                info_status: element.TrustStatus.dwInfoStatus,
            });
        }
    }
    Some(RawChain {
        error_status: context.TrustStatus.dwErrorStatus,
        info_status: context.TrustStatus.dwInfoStatus,
        simple_chains: context.cChain,
        elements,
    })
}

/// Copies the DER encoding of a certificate context; empty for a null pointer.
///
/// # Safety
///
/// `context` must be null or point to a CERT_CONTEXT that stays valid while this function runs.
unsafe fn certificate_der(context: *const CERT_CONTEXT) -> Vec<u8> {
    // SAFETY: the caller's contract.
    let Some(context) = (unsafe { context.as_ref() }) else {
        return Vec::new();
    };
    // SAFETY: pbCertEncoded holds cbCertEncoded bytes owned by the certificate context.
    unsafe { slice_or_empty(context.pbCertEncoded.cast_const(), context.cbCertEncoded) }.to_vec()
}

/// Closes what CryptQueryObject opened, on every path out of [`embedded_certificates`].
struct QueryHandles {
    store: HCERTSTORE,
    message: *mut c_void,
}

impl Drop for QueryHandles {
    fn drop(&mut self) {
        if !self.store.is_null() {
            // SAFETY: `store` came from CryptQueryObject, is closed only here, and no certificate
            // context from it is still in use (the enumeration copied each one).
            let _ = unsafe { CertCloseStore(self.store, 0) };
        }
        if !self.message.is_null() {
            // SAFETY: `message` came from CryptQueryObject and is closed only here.
            let _ = unsafe { CryptMsgClose(self.message) };
        }
    }
}

/// The certificates embedded in the primary Authenticode signature of the file at `path`, as
/// DER, in the order the message store enumerates them (not documented to be the order in the
/// signature). Returns the Win32 or HRESULT error code when the file has no embedded signature
/// (`CRYPT_E_NO_MATCH`) or cannot be read.
pub(crate) fn embedded_certificates(path: &Path) -> Result<Vec<Vec<u8>>, u32> {
    let wide = to_wide(path).ok_or(ERROR_INVALID_PARAMETER)?;
    let mut handles = QueryHandles { store: ptr::null_mut(), message: ptr::null_mut() };
    let (mut encoding, mut content, mut format) = (0, 0, 0);
    // SAFETY: for CERT_QUERY_OBJECT_FILE the object is a NUL-terminated UTF-16 path, which
    // `wide` is and which outlives the call; every out-pointer points to a local; the context
    // out-pointer may be null. The returned store and message are owned by `handles`.
    let ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide.as_ptr().cast(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            &raw mut encoding,
            &raw mut content,
            &raw mut format,
            &raw mut handles.store,
            &raw mut handles.message,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    let mut certificates = Vec::new();
    let mut previous: *const CERT_CONTEXT = ptr::null();
    loop {
        // SAFETY: the store is open until `handles` drops; `previous` is null or the context
        // the previous call returned, which this call frees, so every context is freed once.
        let next = unsafe { CertEnumCertificatesInStore(handles.store, previous) };
        if next.is_null() {
            break;
        }
        // SAFETY: `next` is a live certificate context from the store.
        certificates.push(unsafe { certificate_der(next) });
        previous = next;
    }
    Ok(certificates)
}

/// The longest `ImagePath` read, in UTF-16 units.
const MAX_IMAGE_PATH_UNITS: usize = 32_768;

/// `text` as a NUL-terminated UTF-16 string.
fn wide_str(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A registered service, read from `HKLM\SYSTEM\CurrentControlSet\Services\<name>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceKey {
    /// Its `ImagePath` as stored (environment variables not expanded), when the value exists.
    pub(crate) image_path: Option<String>,
}

/// Closes a registry key on every path out of [`service_key`].
struct KeyHandle(HKEY);

impl Drop for KeyHandle {
    fn drop(&mut self) {
        // SAFETY: the key came from a successful RegOpenKeyExW and is closed only here.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

/// Whether the service `name` is registered, and its image path. It only reads the registry.
/// `Ok(None)` when the service's key does not exist; the Win32 error code when it cannot be
/// read. A service marked for deletion keeps its key until its driver stops, so a WinDivert
/// driver that an earlier run left loaded is found here too.
pub(crate) fn service_key(name: &str) -> Result<Option<ServiceKey>, u32> {
    if name.is_empty() || name.contains(['\\', '\0']) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let path = wide_str(&format!(r"SYSTEM\CurrentControlSet\Services\{name}"));
    let mut raw: HKEY = ptr::null_mut();
    // SAFETY: HKEY_LOCAL_MACHINE is a predefined key; `path` is a NUL-terminated UTF-16 string
    // that outlives the call; `raw` is a writable local that receives the opened key.
    let status =
        unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &raw mut raw) };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        return Err(status);
    }
    let key = KeyHandle(raw);
    let value = wide_str("ImagePath");
    let mut buffer = vec![0_u16; 512];
    loop {
        let mut bytes = u32::try_from(buffer.len().saturating_mul(2)).unwrap_or(u32::MAX);
        // SAFETY: `key.0` is open until `key` drops; a null subkey means the key itself;
        // `value` is NUL-terminated; the type out-pointer may be null; `buffer` is writable for
        // `bytes` bytes, and `bytes` is a writable local. All outlive the call.
        let status = unsafe {
            RegGetValueW(
                key.0,
                ptr::null(),
                value.as_ptr(),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
                ptr::null_mut(),
                buffer.as_mut_ptr().cast(),
                &raw mut bytes,
            )
        };
        match status {
            ERROR_SUCCESS => {
                let units = usize::try_from(bytes / 2).unwrap_or(0).min(buffer.len());
                let text = &buffer[..units];
                let end = text.iter().position(|&unit| unit == 0).unwrap_or(text.len());
                let image_path = Some(String::from_utf16_lossy(&text[..end]));
                return Ok(Some(ServiceKey { image_path }));
            }
            ERROR_FILE_NOT_FOUND => return Ok(Some(ServiceKey { image_path: None })),
            ERROR_MORE_DATA if buffer.len() < MAX_IMAGE_PATH_UNITS => {
                let wanted = usize::try_from(bytes / 2 + 1).unwrap_or(MAX_IMAGE_PATH_UNITS);
                buffer.resize(wanted.clamp(buffer.len() + 1, MAX_IMAGE_PATH_UNITS), 0);
            }
            other => return Err(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_registered_service_has_its_image_path_read() {
        // Tcpip is registered on every Windows; this only reads its key.
        let key = service_key("Tcpip").unwrap().unwrap();
        let image_path = key.image_path.unwrap().to_ascii_lowercase();
        assert!(image_path.ends_with(r"drivers\tcpip.sys"), "{image_path}");
    }

    #[test]
    fn a_service_that_does_not_exist_is_none() {
        assert_eq!(service_key("driver-probe-no-such-service-7f3a"), Ok(None));
    }

    #[test]
    fn a_service_name_with_a_separator_is_refused() {
        assert_eq!(service_key(r"Tcpip\Parameters"), Err(ERROR_INVALID_PARAMETER));
        assert_eq!(service_key(""), Err(ERROR_INVALID_PARAMETER));
    }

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
    fn a_filetime_joins_its_two_halves() {
        let time = FILETIME { dwLowDateTime: 0x8000_0001, dwHighDateTime: 0x01D9_0000 };
        assert_eq!(filetime(time), 0x01D9_0000_8000_0001);
    }

    #[test]
    fn an_empty_or_null_slice_is_empty() {
        // SAFETY: a null pointer and a zero length are both handled without a dereference.
        let empty: &[u8] = unsafe { slice_or_empty(ptr::null(), 4) };
        assert!(empty.is_empty());
        let bytes = [1_u8, 2, 3];
        // SAFETY: `bytes` has three valid elements and outlives the slice.
        let none: &[u8] = unsafe { slice_or_empty(bytes.as_ptr(), 0) };
        assert!(none.is_empty());
        // SAFETY: as above.
        let all: &[u8] = unsafe { slice_or_empty(bytes.as_ptr(), 3) };
        assert_eq!(all, &bytes);
    }
}
