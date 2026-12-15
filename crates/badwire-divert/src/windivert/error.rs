// SPDX-License-Identifier: MIT OR Apache-2.0
//! The errors of the WinDivert binding: Win32 codes with their names, and why a folder, a
//! verification or a load was refused.

use core::fmt;
use std::io;
use std::path::PathBuf;

use super::hash::FileDigest;

/// A Win32 error code, or an HRESULT kept as its bit pattern.
///
/// `Display` prints the number, eight hexadecimal digits and the Windows SDK name when this
/// crate knows it, such as `1275 (0x000004FB, ERROR_DRIVER_BLOCKED)`. It never prints the
/// system's message, which is in the machine's language; [`Win32Error::describe`] adds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Win32Error(u32);

/// The codes this binding can meet, with their Windows SDK names. On Windows a test checks
/// each number against the `windows-sys` constant of the same name.
const NAMES: &[(u32, &str)] = &[
    (0, "ERROR_SUCCESS"),
    (2, "ERROR_FILE_NOT_FOUND"),
    (3, "ERROR_PATH_NOT_FOUND"),
    (5, "ERROR_ACCESS_DENIED"),
    (6, "ERROR_INVALID_HANDLE"),
    (32, "ERROR_SHARING_VIOLATION"),
    (87, "ERROR_INVALID_PARAMETER"),
    (110, "ERROR_OPEN_FAILED"),
    (126, "ERROR_MOD_NOT_FOUND"),
    (127, "ERROR_PROC_NOT_FOUND"),
    (161, "ERROR_BAD_PATHNAME"),
    (193, "ERROR_BAD_EXE_FORMAT"),
    (577, "ERROR_INVALID_IMAGE_HASH"),
    (652, "ERROR_DRIVER_DATABASE_ERROR"),
    (654, "ERROR_DRIVER_FAILED_PRIOR_UNLOAD"),
    (1056, "ERROR_SERVICE_ALREADY_RUNNING"),
    (1058, "ERROR_SERVICE_DISABLED"),
    (1060, "ERROR_SERVICE_DOES_NOT_EXIST"),
    (1062, "ERROR_SERVICE_NOT_ACTIVE"),
    (1072, "ERROR_SERVICE_MARKED_FOR_DELETE"),
    (1114, "ERROR_DLL_INIT_FAILED"),
    (1275, "ERROR_DRIVER_BLOCKED"),
    (1753, "EPT_S_NOT_REGISTERED"),
    (4551, "ERROR_SYSTEM_INTEGRITY_POLICY_VIOLATION"),
    (4552, "ERROR_SYSTEM_INTEGRITY_INVALID_POLICY"),
    (4553, "ERROR_SYSTEM_INTEGRITY_POLICY_NOT_SIGNED"),
    (0x800B_0001, "TRUST_E_PROVIDER_UNKNOWN"),
    (0x800B_0002, "TRUST_E_ACTION_UNKNOWN"),
    (0x800B_0003, "TRUST_E_SUBJECT_FORM_UNKNOWN"),
    (0x800B_0004, "TRUST_E_SUBJECT_NOT_TRUSTED"),
    (0x800B_0100, "TRUST_E_NOSIGNATURE"),
    (0x800B_0101, "CERT_E_EXPIRED"),
    (0x800B_0102, "CERT_E_VALIDITYPERIODNESTING"),
    (0x800B_0106, "CERT_E_PURPOSE"),
    (0x800B_0109, "CERT_E_UNTRUSTEDROOT"),
    (0x800B_010A, "CERT_E_CHAINING"),
    (0x800B_010B, "TRUST_E_FAIL"),
    (0x800B_010C, "CERT_E_REVOKED"),
    (0x800B_010D, "CERT_E_UNTRUSTEDTESTROOT"),
    (0x800B_010E, "CERT_E_REVOCATION_FAILURE"),
    (0x800B_0110, "CERT_E_WRONG_USAGE"),
    (0x800B_0111, "TRUST_E_EXPLICIT_DISTRUST"),
    (0x8009_6001, "TRUST_E_SYSTEM_ERROR"),
    (0x8009_6002, "TRUST_E_NO_SIGNER_CERT"),
    (0x8009_6003, "TRUST_E_COUNTER_SIGNER"),
    (0x8009_6004, "TRUST_E_CERT_SIGNATURE"),
    (0x8009_6005, "TRUST_E_TIME_STAMP"),
    (0x8009_6010, "TRUST_E_BAD_DIGEST"),
    (0x8009_2003, "CRYPT_E_FILE_ERROR"),
    (0x8009_2009, "CRYPT_E_NO_MATCH"),
    (0x8009_200D, "CRYPT_E_BAD_MSG"),
    (0x8009_2026, "CRYPT_E_SECURITY_SETTINGS"),
];

impl Win32Error {
    /// `ERROR_DRIVER_BLOCKED` (1275): what `WinDivertOpen` reports when Code Integrity or
    /// security software refuses the driver.
    pub const DRIVER_BLOCKED: Self = Self(1275);

    /// `ERROR_DRIVER_FAILED_PRIOR_UNLOAD` (654): what `WinDivertOpen` of WinDivert 2.2 reports
    /// when the driver that is loaded is not one it can use: its answer to the first control
    /// call does not carry the driver's mark, or names a major version below 2.
    pub const DRIVER_FAILED_PRIOR_UNLOAD: Self = Self(654);

    /// `ERROR_SERVICE_DOES_NOT_EXIST` (1060): what `WinDivertOpen` reports with
    /// `WINDIVERT_FLAG_NO_INSTALL` when no WinDivert driver is loaded.
    pub const SERVICE_DOES_NOT_EXIST: Self = Self(1060);

    /// `TRUST_E_NOSIGNATURE` (0x800B0100): what `WinVerifyTrust` returns when it finds no
    /// signature that it can check. A file that carries none gets it, and the official
    /// `WinDivert.dll` of release 2.2.2-A is such a file; so does a file whose signature
    /// Windows cannot read, and one it cannot open. It is not proof that a file is unsigned.
    pub const NO_SIGNATURE: Self = Self(0x800B_0100);

    /// The error with the Win32 code `code`.
    pub const fn new(code: u32) -> Self {
        Self(code)
    }

    /// The error with the HRESULT `hresult`, kept as its bit pattern.
    pub const fn from_hresult(hresult: i32) -> Self {
        Self(hresult.cast_unsigned())
    }

    /// The code as an unsigned 32-bit value.
    pub const fn code(self) -> u32 {
        self.0
    }

    /// The code as `0x` and eight upper-case hexadecimal digits.
    pub fn hex(self) -> String {
        format!("0x{:08X}", self.0)
    }

    /// The Windows SDK name of the code, when this crate knows it.
    pub fn name(self) -> Option<&'static str> {
        NAMES.iter().find(|(known, _)| *known == self.0).map(|(_, name)| *name)
    }

    /// The system's message for the code, in the machine's display language, without a line
    /// break at its end. `None` outside Windows, where these codes have no message.
    pub fn system_message(self) -> Option<String> {
        if !cfg!(windows) {
            return None;
        }
        let code = self.0.cast_signed();
        // The standard library asks FormatMessageW and appends " (os error N)".
        let text = io::Error::from_raw_os_error(code).to_string();
        Some(strip_os_error_suffix(&text, code))
    }

    /// The `Display` text, followed by the system's message when there is one.
    pub fn describe(self) -> String {
        match self.system_message() {
            Some(message) if !message.is_empty() => format!("{self}: {message}"),
            _ => self.to_string(),
        }
    }
}

/// Removes the ` (os error N)` that `std::io::Error` appends to the system's message.
fn strip_os_error_suffix(text: &str, code: i32) -> String {
    let suffix = format!(" (os error {code})");
    text.strip_suffix(&suffix).unwrap_or(text).trim().to_owned()
}

impl fmt::Display for Win32Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => write!(f, "{} (0x{:08X}, {name})", self.0, self.0),
            None => write!(f, "{} (0x{:08X})", self.0, self.0),
        }
    }
}

impl std::error::Error for Win32Error {}

/// One of the two files WinDivert consists of on x64 Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DriverFile {
    /// `WinDivert.dll`, the user-mode library this crate loads.
    Dll,
    /// `WinDivert64.sys`, the kernel driver that the library installs from its own folder.
    Sys,
}

impl DriverFile {
    /// Both files, in the order they are checked.
    pub const ALL: [Self; 2] = [Self::Dll, Self::Sys];

    /// The file's name inside the WinDivert folder.
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::Dll => "WinDivert.dll",
            Self::Sys => "WinDivert64.sys",
        }
    }
}

impl fmt::Display for DriverFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.file_name())
    }
}

/// Why a folder cannot be the folder WinDivert is loaded from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FolderError {
    /// The path is relative. Only an absolute path is taken, so nothing is ever loaded from
    /// the current directory or through the DLL search path.
    NotAbsolute,
    /// The path is absolute but not a plain path on a drive letter such as `C:\`: a UNC
    /// (`\\server\share`), verbatim (`\\?\`) or device (`\\.\`) path. WinDivert would hand it
    /// unchanged to the driver service as its image path.
    NotOnDrive,
    /// The path has a `..` component.
    ParentComponent,
    /// The path holds a NUL character.
    Nul,
    /// The folder is longer than [`MAX_FOLDER_UTF16`](super::MAX_FOLDER_UTF16) UTF-16 units,
    /// so WinDivert could not build the path of the driver file.
    TooLong {
        /// The folder's length in UTF-16 units.
        units: usize,
    },
}

impl fmt::Display for FolderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAbsolute => f.write_str("it is not an absolute path"),
            Self::NotOnDrive => f.write_str(
                "it is not a plain path on a drive letter such as C:\\ (no \\\\?\\, \\\\.\\ or \
                 UNC path)",
            ),
            Self::ParentComponent => f.write_str("it has a `..` component"),
            Self::Nul => f.write_str("it holds a NUL character"),
            Self::TooLong { units } => write!(
                f,
                "it is {units} UTF-16 units long, and WinDivert needs at most {}",
                super::MAX_FOLDER_UTF16
            ),
        }
    }
}

impl std::error::Error for FolderError {}

/// The check that refused a WinDivert folder, in the order the checks run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Check {
    /// The folder's path: its text ([`FolderError`]), and, once a file in it is held, that the
    /// system resolves the file's path to that same path ([`VerifyError::Redirected`]) and
    /// that no folder on it is a link ([`VerifyError::LinkOnPath`]).
    Folder,
    /// Reading a file to hash it.
    Read,
    /// The SHA-256 pin.
    Pin,
    /// The Authenticode signature.
    Authenticode,
}

impl fmt::Display for Check {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Folder => "folder",
            Self::Read => "read",
            Self::Pin => "SHA-256 pin",
            Self::Authenticode => "Authenticode",
        })
    }
}

/// Why WinDivert was not verified, and so will not be loaded.
#[derive(Debug)]
pub enum VerifyError {
    /// The folder's path is not one WinDivert can be loaded from.
    Folder {
        /// The folder as given.
        folder: PathBuf,
        /// What is wrong with it.
        problem: FolderError,
    },
    /// A file could not be read.
    Read {
        /// Which file.
        file: DriverFile,
        /// Its path.
        path: PathBuf,
        /// The error from the file system.
        source: io::Error,
    },
    /// The system resolves a file's path to another path: a folder on it is a junction, a
    /// symbolic link, a substituted or mapped drive or a short (8.3) name. What such a path
    /// leads to can be changed after the check without touching the files that were checked,
    /// so nothing is loaded through it.
    Redirected {
        /// The file whose path it is.
        file: DriverFile,
        /// The path that was given, in its plain form.
        path: PathBuf,
        /// The path the system reports for the file, without the `\\?\` prefix.
        resolved: PathBuf,
    },
    /// A folder on a file's path is a reparse point: a junction, a symbolic link, the root of
    /// a mounted volume or another one. What such a folder leads to can be changed after the
    /// check without touching the files that were checked, so nothing is loaded through it.
    /// This also refuses a link that [`VerifyError::Redirected`] cannot see, because the path
    /// it leads to is spelled like its own but for the case of letters.
    LinkOnPath {
        /// The file whose path it is.
        file: DriverFile,
        /// The path that was given, in its plain form.
        path: PathBuf,
        /// The folder on that path that is a reparse point.
        folder: PathBuf,
    },
    /// The files are not a pinned WinDivert release: this file's SHA-256 is not the one the
    /// pins expect.
    PinMismatch {
        /// The file whose hash is not pinned. It is the library if no pin has its hash, and
        /// the driver if a pin has the library's hash but not the driver's.
        file: DriverFile,
        /// Its path.
        path: PathBuf,
        /// What the file hashes to.
        found: FileDigest,
    },
    /// A file's Authenticode signature did not verify, and the file needs one: the driver
    /// always, the library unless it is pinned and `WinVerifyTrust` said
    /// `TRUST_E_NOSIGNATURE` of it.
    Untrusted {
        /// Which file.
        file: DriverFile,
        /// Its path.
        path: PathBuf,
        /// What `WinVerifyTrust` returned, such as `TRUST_E_NOSIGNATURE`.
        status: Win32Error,
    },
}

impl VerifyError {
    /// The check that failed.
    pub fn check(&self) -> Check {
        match self {
            Self::Folder { .. } | Self::Redirected { .. } | Self::LinkOnPath { .. } => {
                Check::Folder
            }
            Self::Read { .. } => Check::Read,
            Self::PinMismatch { .. } => Check::Pin,
            Self::Untrusted { .. } => Check::Authenticode,
        }
    }

    /// The file the failed check was about; `None` for the text of the folder's path.
    pub fn file(&self) -> Option<DriverFile> {
        match self {
            Self::Folder { .. } => None,
            Self::Read { file, .. }
            | Self::Redirected { file, .. }
            | Self::LinkOnPath { file, .. }
            | Self::PinMismatch { file, .. }
            | Self::Untrusted { file, .. } => Some(*file),
        }
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Folder { folder, problem } => {
                write!(f, "WinDivert is not loaded from {}: {problem}", folder.display())
            }
            Self::Read { path, source, .. } => {
                write!(f, "{} could not be read: {source}", path.display())
            }
            Self::Redirected { path, resolved, .. } => write!(
                f,
                "WinDivert is not loaded from {}: the system resolves that path to {}, so a \
                 folder on it is a link, a substituted or mapped drive or a short name, and \
                 what it leads to could change after the check; give the folder by the path \
                 the system reports",
                path.display(),
                resolved.display()
            ),
            Self::LinkOnPath { path, folder, .. } => write!(
                f,
                "WinDivert is not loaded from {}: the folder {} on that path is a junction, a \
                 symbolic link, a mounted volume or another reparse point, and what it leads to \
                 could change after the check; give the folder by a path that leads through \
                 none",
                path.display(),
                folder.display()
            ),
            Self::PinMismatch { path, found, .. } => write!(
                f,
                "the SHA-256 pin check failed: {} ({} bytes, SHA-256 {}) is not a file of a \
                 pinned WinDivert release",
                path.display(),
                found.len,
                found.sha256
            ),
            Self::Untrusted { path, status, .. } => write!(
                f,
                "the Authenticode check failed: WinVerifyTrust returned {} for {}",
                status.describe(),
                path.display()
            ),
        }
    }
}

impl std::error::Error for VerifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Folder { problem, .. } => Some(problem),
            Self::Read { source, .. } => Some(source),
            Self::Untrusted { status, .. } => Some(status),
            Self::PinMismatch { .. } | Self::Redirected { .. } | Self::LinkOnPath { .. } => None,
        }
    }
}

/// Why a verified `WinDivert.dll` could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// `LoadLibraryExW` failed.
    Library {
        /// The library's path.
        path: PathBuf,
        /// The Win32 error.
        error: Win32Error,
    },
    /// The library has no export of this name, so it is not WinDivert 2.x.
    Symbol {
        /// The export that `GetProcAddress` did not find.
        name: &'static str,
        /// The Win32 error.
        error: Win32Error,
    },
    /// The library is not that of a release this crate knows (`KNOWN_RELEASES`), so nothing
    /// shows that its exports have the signatures this crate calls them with. Nothing was
    /// loaded. Such a library is loaded only through the `unsafe` `WinDivert::load_unpinned`.
    UnknownLibrary {
        /// The library's path.
        path: PathBuf,
        /// What the library hashed to when it was verified.
        found: FileDigest,
    },
}

impl LoadError {
    /// The Win32 error of the call that failed; `None` when no call was made
    /// ([`LoadError::UnknownLibrary`]).
    pub fn error(&self) -> Option<Win32Error> {
        match self {
            Self::Library { error, .. } | Self::Symbol { error, .. } => Some(*error),
            Self::UnknownLibrary { .. } => None,
        }
    }
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Library { path, error } => {
                write!(f, "LoadLibraryExW({}) failed: {}", path.display(), error.describe())
            }
            Self::Symbol { name, error } => {
                write!(f, "GetProcAddress({name}) failed: {}", error.describe())
            }
            Self::UnknownLibrary { path, found } => write!(
                f,
                "{} ({} bytes, SHA-256 {}) is not the library of a WinDivert release this \
                 program knows, so it was not loaded",
                path.display(),
                found.len,
                found.sha256
            ),
        }
    }
}

impl std::error::Error for LoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Library { error, .. } | Self::Symbol { error, .. } => Some(error),
            Self::UnknownLibrary { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windivert::Sha256Digest;

    #[test]
    fn a_code_prints_its_number_its_hex_digits_and_its_name() {
        assert_eq!(
            Win32Error::DRIVER_BLOCKED.to_string(),
            "1275 (0x000004FB, ERROR_DRIVER_BLOCKED)"
        );
        assert_eq!(Win32Error::new(0).to_string(), "0 (0x00000000, ERROR_SUCCESS)");
        assert_eq!(Win32Error::new(0xDEAD_BEEF).to_string(), "3735928559 (0xDEADBEEF)");
        assert_eq!(Win32Error::new(1275).hex(), "0x000004FB");
        assert_eq!(Win32Error::new(1275).code(), 1275);
        assert_eq!(Win32Error::new(0xDEAD_BEEF).name(), None);
    }

    #[test]
    fn an_hresult_keeps_its_bit_pattern() {
        let no_signature = Win32Error::from_hresult(-2_146_762_496);
        assert_eq!(no_signature.code(), 0x800B_0100);
        assert_eq!(no_signature.name(), Some("TRUST_E_NOSIGNATURE"));
        assert_eq!(no_signature.to_string(), "2148204800 (0x800B0100, TRUST_E_NOSIGNATURE)");
    }

    #[test]
    fn every_code_is_listed_once() {
        for (index, (code, _)) in NAMES.iter().enumerate() {
            assert!(
                !NAMES[index + 1..].iter().any(|(other, _)| other == code),
                "{code} listed twice"
            );
        }
    }

    #[test]
    fn the_os_error_suffix_is_removed() {
        assert_eq!(strip_os_error_suffix("Access is denied. (os error 5)", 5), "Access is denied.");
        assert_eq!(
            strip_os_error_suffix("No signature. (os error -2146762496)", -2_146_762_496),
            "No signature."
        );
        // Another code's suffix is left alone.
        assert_eq!(strip_os_error_suffix("Text (os error 6)", 5), "Text (os error 6)");
        assert_eq!(strip_os_error_suffix("  Text\r\n", 5), "Text");
    }

    #[test]
    fn the_description_starts_with_the_display_text() {
        let error = Win32Error::DRIVER_BLOCKED;
        let described = error.describe();
        assert!(described.starts_with("1275 (0x000004FB, ERROR_DRIVER_BLOCKED)"), "{described}");
        if cfg!(windows) {
            let message = error.system_message().unwrap();
            assert!(!message.is_empty());
            assert!(!message.contains("(os error"), "{message}");
            assert!(!message.ends_with('\n'), "{message}");
            assert_eq!(described, format!("{error}: {message}"));
        } else {
            assert_eq!(error.system_message(), None);
            assert_eq!(described, error.to_string());
        }
    }

    #[test]
    fn a_verification_error_says_which_check_failed_and_for_which_file() {
        let folder =
            VerifyError::Folder { folder: PathBuf::from("x64"), problem: FolderError::NotAbsolute };
        assert_eq!(folder.check(), Check::Folder);
        assert_eq!(folder.file(), None);
        assert_eq!(
            folder.to_string(),
            "WinDivert is not loaded from x64: it is not an absolute path"
        );

        let read = VerifyError::Read {
            file: DriverFile::Sys,
            path: PathBuf::from("WinDivert64.sys"),
            source: io::Error::new(io::ErrorKind::NotFound, "no such file"),
        };
        assert_eq!((read.check(), read.file()), (Check::Read, Some(DriverFile::Sys)));
        assert_eq!(read.to_string(), "WinDivert64.sys could not be read: no such file");

        let found = FileDigest { len: 3, sha256: Sha256Digest::new([0xAB; 32]) };
        let pin = VerifyError::PinMismatch {
            file: DriverFile::Dll,
            path: PathBuf::from("WinDivert.dll"),
            found,
        };
        assert_eq!((pin.check(), pin.file()), (Check::Pin, Some(DriverFile::Dll)));
        let text = pin.to_string();
        assert!(text.starts_with("the SHA-256 pin check failed: WinDivert.dll (3 bytes"), "{text}");
        assert!(text.contains(&"ab".repeat(32)), "{text}");

        let untrusted = VerifyError::Untrusted {
            file: DriverFile::Sys,
            path: PathBuf::from("WinDivert64.sys"),
            status: Win32Error::new(0x800B_0100),
        };
        assert_eq!(untrusted.check(), Check::Authenticode);
        let text = untrusted.to_string();
        assert!(
            text.starts_with(
                "the Authenticode check failed: WinVerifyTrust returned 2148204800 (0x800B0100, \
                 TRUST_E_NOSIGNATURE)"
            ),
            "{text}"
        );
        assert!(text.ends_with(" for WinDivert64.sys"), "{text}");
        assert_eq!(Check::Pin.to_string(), "SHA-256 pin");

        let redirected = VerifyError::Redirected {
            file: DriverFile::Dll,
            path: PathBuf::from("C:\\via\\x64\\WinDivert.dll"),
            resolved: PathBuf::from("C:\\real\\x64\\WinDivert.dll"),
        };
        assert_eq!((redirected.check(), redirected.file()), (Check::Folder, Some(DriverFile::Dll)));
        assert_eq!(
            redirected.to_string(),
            "WinDivert is not loaded from C:\\via\\x64\\WinDivert.dll: the system resolves that \
             path to C:\\real\\x64\\WinDivert.dll, so a folder on it is a link, a substituted or \
             mapped drive or a short name, and what it leads to could change after the check; \
             give the folder by the path the system reports"
        );
        assert!(std::error::Error::source(&redirected).is_none());

        let link = VerifyError::LinkOnPath {
            file: DriverFile::Sys,
            path: PathBuf::from("C:\\cs\\wd\\WinDivert64.sys"),
            folder: PathBuf::from("C:\\cs\\wd"),
        };
        assert_eq!((link.check(), link.file()), (Check::Folder, Some(DriverFile::Sys)));
        assert_eq!(
            link.to_string(),
            "WinDivert is not loaded from C:\\cs\\wd\\WinDivert64.sys: the folder C:\\cs\\wd on that \
             path is a junction, a symbolic link, a mounted volume or another reparse point, and \
             what it leads to could change after the check; give the folder by a path that \
             leads through none"
        );
        assert!(std::error::Error::source(&link).is_none());
    }

    #[test]
    fn a_folder_error_says_what_is_wrong() {
        assert_eq!(
            FolderError::TooLong { units: 243 }.to_string(),
            "it is 243 UTF-16 units long, and WinDivert needs at most 242"
        );
        assert!(FolderError::NotOnDrive.to_string().contains("drive letter"));
        assert!(FolderError::ParentComponent.to_string().contains(".."));
        assert!(FolderError::Nul.to_string().contains("NUL"));
    }

    #[test]
    fn a_load_error_names_the_call_that_failed() {
        let library = LoadError::Library {
            path: PathBuf::from("WinDivert.dll"),
            error: Win32Error::new(126),
        };
        let text = library.to_string();
        assert!(
            text.starts_with(
                "LoadLibraryExW(WinDivert.dll) failed: 126 (0x0000007E, ERROR_MOD_NOT_FOUND)"
            ),
            "{text}"
        );
        let symbol = LoadError::Symbol { name: "WinDivertOpen", error: Win32Error::new(127) };
        let text = symbol.to_string();
        assert!(
            text.starts_with(
                "GetProcAddress(WinDivertOpen) failed: 127 (0x0000007F, ERROR_PROC_NOT_FOUND)"
            ),
            "{text}"
        );
        assert_eq!(symbol.error(), Some(Win32Error::new(127)));
        let unknown = LoadError::UnknownLibrary {
            path: PathBuf::from("WinDivert.dll"),
            found: FileDigest { len: 9, sha256: Sha256Digest::new([0xAB; 32]) },
        };
        assert_eq!(
            unknown.to_string(),
            format!(
                "WinDivert.dll (9 bytes, SHA-256 {}) is not the library of a WinDivert release \
                 this program knows, so it was not loaded",
                "ab".repeat(32)
            )
        );
        assert_eq!(unknown.error(), None);
        assert_eq!(Win32Error::NO_SIGNATURE.name(), Some("TRUST_E_NOSIGNATURE"));
    }

    #[test]
    fn the_files_have_the_names_windivert_gives_them() {
        assert_eq!(DriverFile::Dll.file_name(), "WinDivert.dll");
        assert_eq!(DriverFile::Sys.to_string(), "WinDivert64.sys");
        assert_eq!(DriverFile::ALL, [DriverFile::Dll, DriverFile::Sys]);
    }

    #[cfg(windows)]
    #[test]
    fn the_names_match_the_windows_sdk() {
        use windows_sys::Win32::Foundation as f;
        let win32 = [
            (f::ERROR_SUCCESS, "ERROR_SUCCESS"),
            (f::ERROR_FILE_NOT_FOUND, "ERROR_FILE_NOT_FOUND"),
            (f::ERROR_PATH_NOT_FOUND, "ERROR_PATH_NOT_FOUND"),
            (f::ERROR_ACCESS_DENIED, "ERROR_ACCESS_DENIED"),
            (f::ERROR_INVALID_HANDLE, "ERROR_INVALID_HANDLE"),
            (f::ERROR_SHARING_VIOLATION, "ERROR_SHARING_VIOLATION"),
            (f::ERROR_INVALID_PARAMETER, "ERROR_INVALID_PARAMETER"),
            (f::ERROR_OPEN_FAILED, "ERROR_OPEN_FAILED"),
            (f::ERROR_MOD_NOT_FOUND, "ERROR_MOD_NOT_FOUND"),
            (f::ERROR_PROC_NOT_FOUND, "ERROR_PROC_NOT_FOUND"),
            (f::ERROR_BAD_PATHNAME, "ERROR_BAD_PATHNAME"),
            (f::ERROR_BAD_EXE_FORMAT, "ERROR_BAD_EXE_FORMAT"),
            (f::ERROR_INVALID_IMAGE_HASH, "ERROR_INVALID_IMAGE_HASH"),
            (f::ERROR_DRIVER_DATABASE_ERROR, "ERROR_DRIVER_DATABASE_ERROR"),
            (f::ERROR_DRIVER_FAILED_PRIOR_UNLOAD, "ERROR_DRIVER_FAILED_PRIOR_UNLOAD"),
            (f::ERROR_SERVICE_ALREADY_RUNNING, "ERROR_SERVICE_ALREADY_RUNNING"),
            (f::ERROR_SERVICE_DISABLED, "ERROR_SERVICE_DISABLED"),
            (f::ERROR_SERVICE_DOES_NOT_EXIST, "ERROR_SERVICE_DOES_NOT_EXIST"),
            (f::ERROR_SERVICE_NOT_ACTIVE, "ERROR_SERVICE_NOT_ACTIVE"),
            (f::ERROR_SERVICE_MARKED_FOR_DELETE, "ERROR_SERVICE_MARKED_FOR_DELETE"),
            (f::ERROR_DLL_INIT_FAILED, "ERROR_DLL_INIT_FAILED"),
            (f::ERROR_DRIVER_BLOCKED, "ERROR_DRIVER_BLOCKED"),
            (f::ERROR_SYSTEM_INTEGRITY_POLICY_VIOLATION, "ERROR_SYSTEM_INTEGRITY_POLICY_VIOLATION"),
            (f::ERROR_SYSTEM_INTEGRITY_INVALID_POLICY, "ERROR_SYSTEM_INTEGRITY_INVALID_POLICY"),
            (
                f::ERROR_SYSTEM_INTEGRITY_POLICY_NOT_SIGNED,
                "ERROR_SYSTEM_INTEGRITY_POLICY_NOT_SIGNED",
            ),
        ];
        let hresults = [
            (f::TRUST_E_PROVIDER_UNKNOWN, "TRUST_E_PROVIDER_UNKNOWN"),
            (f::TRUST_E_ACTION_UNKNOWN, "TRUST_E_ACTION_UNKNOWN"),
            (f::TRUST_E_SUBJECT_FORM_UNKNOWN, "TRUST_E_SUBJECT_FORM_UNKNOWN"),
            (f::TRUST_E_SUBJECT_NOT_TRUSTED, "TRUST_E_SUBJECT_NOT_TRUSTED"),
            (f::TRUST_E_NOSIGNATURE, "TRUST_E_NOSIGNATURE"),
            (f::CERT_E_EXPIRED, "CERT_E_EXPIRED"),
            (f::CERT_E_VALIDITYPERIODNESTING, "CERT_E_VALIDITYPERIODNESTING"),
            (f::CERT_E_PURPOSE, "CERT_E_PURPOSE"),
            (f::CERT_E_UNTRUSTEDROOT, "CERT_E_UNTRUSTEDROOT"),
            (f::CERT_E_CHAINING, "CERT_E_CHAINING"),
            (f::TRUST_E_FAIL, "TRUST_E_FAIL"),
            (f::CERT_E_REVOKED, "CERT_E_REVOKED"),
            (f::CERT_E_UNTRUSTEDTESTROOT, "CERT_E_UNTRUSTEDTESTROOT"),
            (f::CERT_E_REVOCATION_FAILURE, "CERT_E_REVOCATION_FAILURE"),
            (f::CERT_E_WRONG_USAGE, "CERT_E_WRONG_USAGE"),
            (f::TRUST_E_EXPLICIT_DISTRUST, "TRUST_E_EXPLICIT_DISTRUST"),
            (f::TRUST_E_SYSTEM_ERROR, "TRUST_E_SYSTEM_ERROR"),
            (f::TRUST_E_NO_SIGNER_CERT, "TRUST_E_NO_SIGNER_CERT"),
            (f::TRUST_E_COUNTER_SIGNER, "TRUST_E_COUNTER_SIGNER"),
            (f::TRUST_E_CERT_SIGNATURE, "TRUST_E_CERT_SIGNATURE"),
            (f::TRUST_E_TIME_STAMP, "TRUST_E_TIME_STAMP"),
            (f::TRUST_E_BAD_DIGEST, "TRUST_E_BAD_DIGEST"),
            (f::CRYPT_E_FILE_ERROR, "CRYPT_E_FILE_ERROR"),
            (f::CRYPT_E_NO_MATCH, "CRYPT_E_NO_MATCH"),
            (f::CRYPT_E_BAD_MSG, "CRYPT_E_BAD_MSG"),
            (f::CRYPT_E_SECURITY_SETTINGS, "CRYPT_E_SECURITY_SETTINGS"),
        ];
        let checked = win32.len() + hresults.len();
        for (code, expected) in win32 {
            assert_eq!(Win32Error::new(code).name(), Some(expected), "{code}");
        }
        for (code, expected) in hresults {
            assert_eq!(Win32Error::from_hresult(code).name(), Some(expected), "{code:#X}");
        }
        // EPT_S_NOT_REGISTERED (1753) is an RPC code outside Foundation; every other entry of
        // the table is checked above.
        assert_eq!(checked + 1, NAMES.len());
    }
}
