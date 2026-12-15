// SPDX-License-Identifier: MIT OR Apache-2.0
//! The checks that come before `WinDivert.dll` is loaded: the folder, the SHA-256 pin and the
//! Authenticode signature of both files.

use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf, Prefix};

use super::MAX_FOLDER_UTF16;
use super::error::{DriverFile, FolderError, VerifyError, Win32Error};
use super::hash::{FileDigest, sha256_file};
use super::pin::PinPolicy;
use super::sys;

/// Checks that WinDivert can be loaded from `folder` and returns it in its plain form: with
/// backslashes, without `.` components and without a separator at its end (a drive root keeps
/// its backslash).
///
/// The folder must be an absolute path on a drive letter, without a `..` component or a NUL
/// character, and at most [`MAX_FOLDER_UTF16`] UTF-16 units long. A relative path is refused,
/// never made absolute: what it means depends on the current directory. UNC, verbatim (`\\?\`)
/// and device (`\\.\`) paths are refused because WinDivert would hand them unchanged to the
/// driver service as its image path.
///
/// Only the text of the path is checked. The folder is not opened, and links in it are not
/// resolved.
pub fn driver_folder(folder: &Path) -> Result<PathBuf, FolderError> {
    if folder.as_os_str().encode_wide().any(|unit| unit == 0) {
        return Err(FolderError::Nul);
    }
    let mut components = folder.components();
    let on_drive = match components.next() {
        Some(Component::Prefix(prefix)) => matches!(prefix.kind(), Prefix::Disk(_)),
        _ => return Err(FolderError::NotAbsolute),
    };
    if !on_drive {
        return Err(FolderError::NotOnDrive);
    }
    // `C:folder` names a folder under the current directory of drive C.
    if components.next() != Some(Component::RootDir) {
        return Err(FolderError::NotAbsolute);
    }
    if components.any(|component| component == Component::ParentDir) {
        return Err(FolderError::ParentComponent);
    }
    let plain: PathBuf = folder.components().collect();
    let mut units = plain.as_os_str().encode_wide().count();
    // A drive root keeps its backslash, and WinDivert does not count it twice.
    if plain.as_os_str().encode_wide().last() == Some(u16::from(b'\\')) {
        units = units.saturating_sub(1);
    }
    if units > MAX_FOLDER_UTF16 {
        return Err(FolderError::TooLong { units });
    }
    Ok(plain)
}

/// Checks the Authenticode signature of the file at `path` with `WinVerifyTrust`. The error is
/// the HRESULT it returned, such as `TRUST_E_NOSIGNATURE`.
///
/// What exactly is checked is in the documentation of the [`windivert`](super) module. The
/// call only reads the file. [`verify`] runs this check on both WinDivert files; the function
/// is public so that a caller can record the result for each file.
pub fn authenticode(path: &Path) -> Result<(), Win32Error> {
    // 87 is ERROR_INVALID_PARAMETER: a path with a NUL character names no file.
    let wide = sys::to_wide(path).ok_or(Win32Error::new(87))?;
    match sys::trust_status(&wide) {
        0 => Ok(()),
        status => Err(Win32Error::from_hresult(status)),
    }
}

/// Proof that a folder's `WinDivert.dll` and `WinDivert64.sys` passed every check of
/// [`verify`]. Only `verify` makes one, and
/// [`WinDivert::load`](super::WinDivert::load) takes nothing else, so the library cannot be
/// loaded unchecked.
///
/// The proof is about the files as they were when `verify` read them: see "What is not
/// covered" in the documentation of the [`windivert`](super) module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    folder: PathBuf,
    dll_path: PathBuf,
    sys_path: PathBuf,
    dll: FileDigest,
    sys: FileDigest,
    release: Option<&'static str>,
}

impl Verified {
    /// The folder, in the plain form [`driver_folder`] returns.
    pub fn folder(&self) -> &Path {
        &self.folder
    }

    /// The absolute path of `WinDivert.dll`.
    pub fn dll_path(&self) -> &Path {
        &self.dll_path
    }

    /// The absolute path of `WinDivert64.sys`.
    pub fn sys_path(&self) -> &Path {
        &self.sys_path
    }

    /// The length and SHA-256 of `file` as `verify` read it.
    pub fn digest(&self, file: DriverFile) -> FileDigest {
        match file {
            DriverFile::Dll => self.dll,
            DriverFile::Sys => self.sys,
        }
    }

    /// The name of the pinned release the files are, such as `WinDivert 2.2.2-A x64`; `None`
    /// when the pin was turned off.
    pub fn release(&self) -> Option<&'static str> {
        self.release
    }
}

/// Verifies the WinDivert files in `folder` (specification, section 3): the folder's path
/// ([`driver_folder`]), then the SHA-256 of `WinDivert.dll` and `WinDivert64.sys` against
/// `pins`, then the Authenticode signature of both ([`authenticode`]).
///
/// The checks run in that order and the first failure is returned; the error says which check
/// failed and for which file. The Authenticode check runs whatever `pins` is. Nothing is
/// loaded, installed or changed: the two files are only read.
pub fn verify(folder: &Path, pins: &PinPolicy<'_>) -> Result<Verified, VerifyError> {
    let plain = driver_folder(folder)
        .map_err(|problem| VerifyError::Folder { folder: folder.to_path_buf(), problem })?;
    let dll_path = plain.join(DriverFile::Dll.file_name());
    let sys_path = plain.join(DriverFile::Sys.file_name());
    let path_of = |file| match file {
        DriverFile::Dll => dll_path.clone(),
        DriverFile::Sys => sys_path.clone(),
    };

    let hash = |file| {
        sha256_file(&path_of(file)).map_err(|source| VerifyError::Read {
            file,
            path: path_of(file),
            source,
        })
    };
    let dll = hash(DriverFile::Dll)?;
    let sys = hash(DriverFile::Sys)?;

    let release = match pins.check(&dll.sha256, &sys.sha256) {
        Ok(release) => release.map(|pins| pins.name),
        Err(file) => {
            let found = if file == DriverFile::Dll { dll } else { sys };
            return Err(VerifyError::PinMismatch { file, path: path_of(file), found });
        }
    };

    for file in DriverFile::ALL {
        authenticode(&path_of(file)).map_err(|status| VerifyError::Untrusted {
            file,
            path: path_of(file),
            status,
        })?;
    }

    Ok(Verified { folder: plain, dll_path, sys_path, dll, sys, release })
}

#[cfg(test)]
mod tests {
    //! Nothing here loads a library or opens a handle. The signed file the last tests use is a
    //! Windows file that is copied and read, never run.

    use super::*;
    use crate::windivert::{Check, DriverPins, Sha256Digest};

    /// A new, empty folder under the temporary folder, removed when it is dropped.
    struct TempFolder(PathBuf);

    impl TempFolder {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("badwire-divert-verify-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn write(&self, file: DriverFile, bytes: &[u8]) {
            std::fs::write(self.0.join(file.file_name()), bytes).unwrap();
        }
    }

    impl Drop for TempFolder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn pins_of(dll: &[u8], sys: &[u8]) -> DriverPins {
        DriverPins { name: "test files", dll: Sha256Digest::of(dll), sys: Sha256Digest::of(sys) }
    }

    #[test]
    fn a_drive_path_is_returned_in_its_plain_form() {
        for given in [r"C:\wd\x64", r"C:\wd\x64\", "C:/wd/x64/", r"C:\wd\.\x64"] {
            assert_eq!(driver_folder(Path::new(given)), Ok(PathBuf::from(r"C:\wd\x64")), "{given}");
        }
        assert_eq!(driver_folder(Path::new(r"D:\")), Ok(PathBuf::from(r"D:\")));
    }

    #[test]
    fn a_relative_path_is_refused_and_never_made_absolute() {
        for given in ["", "x64", r".\x64", r"wd\x64", r"\wd\x64", "C:x64", "C:", "WinDivert.dll"] {
            assert_eq!(driver_folder(Path::new(given)), Err(FolderError::NotAbsolute), "{given}");
        }
    }

    #[test]
    fn unc_verbatim_and_device_paths_are_refused() {
        for given in [r"\\?\C:\wd\x64", r"\\server\share\x64", r"\\.\C:\wd", r"\\?\UNC\s\share\x"] {
            assert_eq!(driver_folder(Path::new(given)), Err(FolderError::NotOnDrive), "{given}");
        }
    }

    #[test]
    fn a_parent_component_and_a_nul_character_are_refused() {
        for given in [r"C:\wd\..\x64", r"C:\..", r"C:\wd\x64\.."] {
            assert_eq!(
                driver_folder(Path::new(given)),
                Err(FolderError::ParentComponent),
                "{given}"
            );
        }
        assert_eq!(driver_folder(Path::new("C:\\wd\0\\x64")), Err(FolderError::Nul));
    }

    #[test]
    fn the_length_limit_is_exact() {
        // "C:\" is 3 units; pad the folder's name to the limit and one past it.
        let at_limit = format!(r"C:\{}", "a".repeat(MAX_FOLDER_UTF16 - 3));
        assert!(driver_folder(Path::new(&at_limit)).is_ok());
        let past_limit = format!(r"C:\{}", "a".repeat(MAX_FOLDER_UTF16 - 2));
        assert_eq!(
            driver_folder(Path::new(&past_limit)),
            Err(FolderError::TooLong { units: MAX_FOLDER_UTF16 + 1 })
        );
        // A separator at the end is not counted: it is not part of the plain form.
        assert!(driver_folder(Path::new(&format!(r"{at_limit}\"))).is_ok());
        // The limit is in UTF-16 units, not in bytes or characters.
        // Each of these characters is two units: 4 + 2 * 119 = 242, and one more unit is 243.
        let pairs = "\u{1F600}".repeat((MAX_FOLDER_UTF16 - 4) / 2);
        let wide = format!(r"C:\a{pairs}");
        assert!(driver_folder(Path::new(&wide)).is_ok());
        let wide = format!(r"C:\aa{pairs}");
        assert_eq!(
            driver_folder(Path::new(&wide)),
            Err(FolderError::TooLong { units: MAX_FOLDER_UTF16 + 1 })
        );
    }

    #[test]
    fn a_bad_folder_is_refused_before_any_file_is_read() {
        let error = verify(Path::new("x64"), &PinPolicy::default()).unwrap_err();
        assert_eq!((error.check(), error.file()), (Check::Folder, None));
        assert!(matches!(
            error,
            VerifyError::Folder { ref folder, problem: FolderError::NotAbsolute }
                if folder == Path::new("x64")
        ));
    }

    #[test]
    fn a_missing_file_is_a_read_error_that_names_it() {
        let folder = TempFolder::new("missing");
        let error = verify(&folder.0, &PinPolicy::default()).unwrap_err();
        assert_eq!((error.check(), error.file()), (Check::Read, Some(DriverFile::Dll)));

        folder.write(DriverFile::Dll, b"a library");
        let error = verify(&folder.0, &PinPolicy::default()).unwrap_err();
        assert_eq!((error.check(), error.file()), (Check::Read, Some(DriverFile::Sys)));
        let VerifyError::Read { path, source, .. } = error else { panic!("not a read error") };
        assert!(path.ends_with("WinDivert64.sys"));
        assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn files_that_are_not_pinned_are_refused_with_their_hash() {
        let folder = TempFolder::new("unpinned");
        folder.write(DriverFile::Dll, b"a library");
        folder.write(DriverFile::Sys, b"a driver");

        let error = verify(&folder.0, &PinPolicy::default()).unwrap_err();
        let VerifyError::PinMismatch { file, path, found } = error else { panic!("{error}") };
        assert_eq!(file, DriverFile::Dll);
        assert!(path.ends_with("WinDivert.dll"));
        assert_eq!(found, FileDigest { len: 9, sha256: Sha256Digest::of(b"a library") });

        // The library is pinned and the driver beside it is another file: the driver is named.
        let pins = [pins_of(b"a library", b"another driver")];
        let error = verify(&folder.0, &PinPolicy::Pinned(&pins)).unwrap_err();
        let VerifyError::PinMismatch { file, found, .. } = error else { panic!("{error}") };
        assert_eq!(file, DriverFile::Sys);
        assert_eq!(found, FileDigest { len: 8, sha256: Sha256Digest::of(b"a driver") });
    }

    #[test]
    fn pinned_files_without_a_signature_are_refused_by_authenticode() {
        let folder = TempFolder::new("unsigned");
        folder.write(DriverFile::Dll, b"a library");
        folder.write(DriverFile::Sys, b"a driver");
        let pins = [pins_of(b"a library", b"a driver")];

        for policy in [PinPolicy::Pinned(&pins), PinPolicy::Unpinned] {
            let error = verify(&folder.0, &policy).unwrap_err();
            assert_eq!((error.check(), error.file()), (Check::Authenticode, Some(DriverFile::Dll)));
            let VerifyError::Untrusted { status, .. } = error else { panic!("{error}") };
            assert_ne!(status.code(), 0);
            // An HRESULT that reports a failure has its top bit set.
            assert_ne!(status.code() & 0x8000_0000, 0, "{status}");
        }
    }

    #[test]
    fn authenticode_reports_a_missing_file_and_a_bad_path_as_errors() {
        let folder = TempFolder::new("nofile");
        assert!(authenticode(&folder.0.join("WinDivert.dll")).is_err());
        assert_eq!(authenticode(Path::new("C:\\x\0y")), Err(Win32Error::new(87)));
    }

    /// A Windows file with an embedded signature that `authenticode` accepts on this machine.
    /// The boot loader and the kernel carry one, because they are checked before any catalog
    /// can be read.
    fn signed_windows_file() -> PathBuf {
        let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap();
        let candidates = ["winload.exe", "winload.efi", "ntoskrnl.exe", "hal.dll", "ci.dll"];
        let mut seen = Vec::new();
        for name in candidates {
            let path = root.join("System32").join(name);
            match authenticode(&path) {
                Ok(()) => return path,
                Err(status) => seen.push(format!("{name}: {status}")),
            }
        }
        panic!("no Windows file with an embedded signature verified: {seen:?}");
    }

    #[test]
    fn signed_files_pass_with_the_pin_off_and_with_their_own_pins() {
        let signed = std::fs::read(signed_windows_file()).unwrap();
        let folder = TempFolder::new("signed");
        folder.write(DriverFile::Dll, &signed);
        folder.write(DriverFile::Sys, &signed);
        let digest =
            FileDigest { len: signed.len() as u64, sha256: Sha256Digest::of(signed.as_slice()) };

        let verified = verify(&folder.0, &PinPolicy::Unpinned).unwrap();
        assert_eq!(verified.release(), None);
        assert_eq!(verified.folder(), driver_folder(&folder.0).unwrap());
        assert_eq!(verified.dll_path(), verified.folder().join("WinDivert.dll"));
        assert_eq!(verified.sys_path(), verified.folder().join("WinDivert64.sys"));
        assert_eq!(verified.digest(DriverFile::Dll), digest);
        assert_eq!(verified.digest(DriverFile::Sys), digest);

        let pins = [pins_of(&signed, &signed)];
        let verified = verify(&folder.0, &PinPolicy::Pinned(&pins)).unwrap();
        assert_eq!(verified.release(), Some("test files"));

        // Signed, but not a pinned WinDivert release: the default pins still refuse it.
        let error = verify(&folder.0, &PinPolicy::default()).unwrap_err();
        assert_eq!((error.check(), error.file()), (Check::Pin, Some(DriverFile::Dll)));
    }

    #[test]
    fn a_signed_library_beside_an_unsigned_driver_is_refused_for_the_driver() {
        let signed = std::fs::read(signed_windows_file()).unwrap();
        let folder = TempFolder::new("half");
        folder.write(DriverFile::Dll, &signed);
        folder.write(DriverFile::Sys, b"a driver");

        let error = verify(&folder.0, &PinPolicy::Unpinned).unwrap_err();
        assert_eq!((error.check(), error.file()), (Check::Authenticode, Some(DriverFile::Sys)));

        // A signed file with one byte changed no longer verifies.
        let mut changed = signed;
        let middle = changed.len() / 2;
        changed[middle] ^= 0xFF;
        folder.write(DriverFile::Dll, &changed);
        let error = verify(&folder.0, &PinPolicy::Unpinned).unwrap_err();
        assert_eq!((error.check(), error.file()), (Check::Authenticode, Some(DriverFile::Dll)));
    }
}
