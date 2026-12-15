// SPDX-License-Identifier: MIT OR Apache-2.0
//! The checks that come before `WinDivert.dll` is loaded: the folder and the path to each
//! file, the SHA-256 pin and the Authenticode signatures.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::Arc;

use super::MAX_FOLDER_UTF16;
use super::error::{DriverFile, FolderError, VerifyError, Win32Error};
use super::hash::{FileDigest, sha256_reader};
use super::pin::{KNOWN_RELEASES, PinPolicy};
use super::sys;

/// `FILE_SHARE_READ`: while the file is open, others may open it for reading, and not for
/// writing or deleting.
const FILE_SHARE_READ: u32 = 0x0000_0001;

/// `FILE_FLAG_OPEN_REPARSE_POINT`: open a link itself, not what it points at.
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// `FILE_ATTRIBUTE_REPARSE_POINT`: the file is a symbolic link or another reparse point.
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// The two WinDivert files, open for as long as a [`Verified`], or a library loaded from
/// one, lives. Each was opened once, for reading, sharing only read access: until the handle
/// is closed, Windows refuses every open of the file for writing or deleting, by this name or
/// by another hard link, and so every change, deletion, rename and replacement of it.
#[derive(Debug)]
pub(super) struct Held {
    _dll: File,
    _sys: File,
}

/// Opens the file at `path` as [`Held`] keeps it. The caller hashes it through the returned
/// handle, so the digest is of the very file the handle holds.
///
/// A link is refused: the handle would hold what the link points at, while the path, which is
/// what the loader opens, could be pointed elsewhere. So is every other reparse point, which
/// may be a file that is compressed, deduplicated or a placeholder of a cloud provider: the
/// check cannot tell them from a link, and refuses them all.
fn hold(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the file is a symbolic link or another reparse point; it must be a file",
        ));
    }
    Ok(file)
}

/// `resolved`, a path as [`std::fs::canonicalize`] returns it, without the `\\?\` prefix that
/// function puts before a drive path. A path on a network share then starts with `UNC\`, and
/// equals no drive path.
fn without_verbatim_prefix(resolved: &Path) -> PathBuf {
    let units: Vec<u16> = resolved.as_os_str().encode_wide().collect();
    let prefix: Vec<u16> = "\\\\?\\".encode_utf16().collect();
    match units.strip_prefix(prefix.as_slice()) {
        Some(rest) => PathBuf::from(OsString::from_wide(rest)),
        None => resolved.to_path_buf(),
    }
}

/// Refuses the file at `path`, a path in the plain form of [`driver_folder`], unless the
/// system resolves that path to itself.
///
/// [`std::fs::canonicalize`] opens the path and asks the system for the final path of what it
/// opened. That differs from `path` when the drive is a substituted or a mapped one, when a
/// name on the path is a short (8.3) name, and when a link on it leads to a path that is
/// spelled otherwise. Such a path is refused whatever it leads to: where it leads can be
/// changed without touching the held file.
///
/// The comparison ignores the case of ASCII letters, so it does not see a link that leads to
/// a path spelled like its own but for that case, which can exist where names are
/// case-sensitive. [`refuse_links_above`] is the check that refuses links; this one is for
/// what is no reparse point.
///
/// The caller holds the file while this runs. This opens the path a second time, and does not
/// ask the held handle: a link that was on the path when the file was opened and is a real
/// folder by now is not seen (module documentation, "What is not covered").
fn refuse_redirected(file: DriverFile, path: &Path) -> Result<(), VerifyError> {
    let resolved = std::fs::canonicalize(path).map_err(|source| VerifyError::Read {
        file,
        path: path.to_path_buf(),
        source,
    })?;
    let resolved = without_verbatim_prefix(&resolved);
    if is_same_path(path, &resolved) {
        Ok(())
    } else {
        Err(VerifyError::Redirected { file, path: path.to_path_buf(), resolved })
    }
}

/// Refuses the file at `path`, a path in the plain form of [`driver_folder`], when a folder
/// on it is a reparse point: a junction, a symbolic link, the root of a mounted volume or
/// another one. Every folder is looked at, from the file's own up to the drive's root, by its
/// path and without following it ([`std::fs::symlink_metadata`]).
///
/// [`refuse_redirected`] cannot see every link: where names are case-sensitive, a link can
/// lead to a folder whose path is its own but for the case of letters. A folder whose
/// attributes cannot be read is refused too, as a read error that names it.
///
/// Each folder is read once, by name, when this runs: a link that is put on the path later,
/// or was one a moment earlier, is not seen (module documentation, "What is not covered").
fn refuse_links_above(file: DriverFile, path: &Path) -> Result<(), VerifyError> {
    for folder in path.ancestors().skip(1) {
        let attributes = std::fs::symlink_metadata(folder)
            .map_err(|source| VerifyError::Read { file, path: folder.to_path_buf(), source })?
            .file_attributes();
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(VerifyError::LinkOnPath {
                file,
                path: path.to_path_buf(),
                folder: folder.to_path_buf(),
            });
        }
    }
    Ok(())
}

/// Whether `plain` and `resolved` are the same path, unit for unit, but for the case of ASCII
/// letters. The case of other letters is not ignored, although the file system ignores it: a
/// path that differs there is refused, and can be given as the system reports it.
fn is_same_path(plain: &Path, resolved: &Path) -> bool {
    let fold = |unit: u16| match u8::try_from(unit) {
        Ok(byte) => u16::from(byte.to_ascii_lowercase()),
        Err(_) => unit,
    };
    let plain = plain.as_os_str().encode_wide().map(fold);
    let resolved = resolved.as_os_str().encode_wide().map(fold);
    plain.eq(resolved)
}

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
/// resolved: [`verify`] does that, once it holds the files.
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
/// call only reads the file. [`verify`] runs this check on both WinDivert files and decides
/// what each result means; the function is public so that a caller can record the result for
/// each file.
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
/// It also holds what `verify` found: the digests, the pinned release, and what
/// `WinVerifyTrust` said of the library, which a pinned library may pass without.
///
/// The proof keeps both files open, sharing only read access, until it and every clone of it
/// are dropped, and a library loaded from it keeps them open for as long as it lives. In that
/// time the files cannot be written, deleted, renamed or replaced, so the library that is
/// loaded from the proof is the file that was hashed, and so is the driver file that
/// `WinDivertOpen` registers when it installs the driver service itself. A service named
/// `WinDivert` that is already registered starts from whatever file it points at. That, and
/// what else this does not cover, is in "What is not covered" in the documentation of the
/// [`windivert`](super) module.
#[derive(Debug, Clone)]
pub struct Verified {
    folder: PathBuf,
    dll_path: PathBuf,
    sys_path: PathBuf,
    dll: FileDigest,
    sys: FileDigest,
    release: Option<&'static str>,
    dll_signature: Result<(), Win32Error>,
    held: Arc<Held>,
}

impl Verified {
    /// The open files, for a library loaded from this proof to keep.
    pub(super) fn held(&self) -> Arc<Held> {
        Arc::clone(&self.held)
    }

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

    /// What `WinVerifyTrust` said of `WinDivert.dll` ([`authenticode`]): `Ok` for a valid
    /// signature. For a pinned library it can also be [`Win32Error::NO_SIGNATURE`], which
    /// `verify` lets through on the pin; nothing else gets this far. The driver file's
    /// signature is always valid in a `Verified`.
    pub fn dll_signature(&self) -> Result<(), Win32Error> {
        self.dll_signature
    }

    /// Whether `WinDivert.dll` is the library of a release this crate knows
    /// ([`KNOWN_RELEASES`]: the five official x64 releases whose `windivert.h` is the one
    /// header this crate's signatures were written from), whatever pins the caller passed to
    /// `verify`. Only of such a library does this crate know that its exports have the
    /// signatures it calls them with, so only such a library is loaded by the safe
    /// [`WinDivert::load`](super::WinDivert::load).
    ///
    /// This is wider than what badwire accepts by default
    /// ([`DEFAULT_PINS`](super::DEFAULT_PINS), one release): which files are verified at all
    /// is the caller's [`PinPolicy`], and this says only which verified libraries the safe
    /// load takes. The library's hash decides, not the driver file beside it.
    pub fn library_is_known(&self) -> bool {
        KNOWN_RELEASES.iter().any(|pins| pins.dll == self.dll.sha256)
    }
}

/// Verifies the WinDivert files in `folder` (specification, section 3): the folder's path
/// ([`driver_folder`]) and that it leads to each file through no link or other redirection
/// that these checks can see, then the SHA-256 of
/// `WinDivert.dll` and `WinDivert64.sys` against `pins`, then the Authenticode signatures
/// ([`authenticode`]).
///
/// The Authenticode rule depends on the pin, because the official `WinDivert.dll` carries no
/// signature:
///
/// - `WinDivert64.sys` must have a valid signature, always.
/// - `WinDivert.dll` must have a valid signature when the pin is off
///   ([`PinPolicy::Unpinned`]). When it is pinned, its SHA-256 pin is its check: a library
///   of which `WinVerifyTrust` says [`Win32Error::NO_SIGNATURE`] passes, and that answer is
///   kept in [`Verified::dll_signature`]. Any other result, such as a signature that does not
///   fit the file, still refuses it.
///
/// [`Win32Error::NO_SIGNATURE`] does not prove that a file carries no signature: Windows also
/// gives that answer for a signature it cannot read and for a file it cannot open. So the
/// rule is not "an unsigned library passes". It is "a pinned library is not refused for that
/// answer", and what says which file it is, byte for byte, is the pin alone.
///
/// The checks run in that order, the library before the driver, and the first failure is
/// returned; the error says which check failed and for which file. Nothing is loaded,
/// installed or changed: the two files are only read.
///
/// Each file is opened once, sharing only read access, and hashed through that handle; the
/// handles stay open in the returned [`Verified`]. So a file that another program has open
/// for writing is a read error (a sharing violation), and so is a file that is a link. While
/// the proof lives, nobody else can write, delete or replace the two files.
///
/// With each file held, the path to it is checked in two ways, because where such a path
/// leads can be changed after the check without touching the held files:
///
/// - The system is asked for the final path of what the file's path leads to
///   ([`std::fs::canonicalize`]). Unless that is the path that was given, in its plain form
///   and but for the case of ASCII letters, the folder is refused with
///   [`VerifyError::Redirected`], which names both paths. This refuses a substituted or
///   mapped drive, a short (8.3) name, and a link that leads to a path spelled otherwise.
/// - Every folder on the path, from the file's own up to the drive's root, is looked at
///   without following it ([`std::fs::symlink_metadata`]). One that is a reparse point (a
///   junction, a symbolic link, or another one) is refused with
///   [`VerifyError::LinkOnPath`], which names it; one that cannot be read is a read error.
///   This also refuses a link that the first check lets through, one that leads to a path
///   spelled like its own but for the case of letters. The root folder of a volume that is
///   mounted on a folder is believed to be a reparse point too, and so to be refused; no
///   test shows it.
///
/// So a folder that is reached through a link on purpose must be given by its real path.
/// Both checks read the path by name, once, when `verify` runs: what they do not show is in
/// "What is not covered" in the documentation of the [`windivert`](super) module.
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
        let read = |source| VerifyError::Read { file, path: path_of(file), source };
        let held = hold(&path_of(file)).map_err(read)?;
        // With the file held, and before anything is made of its bytes.
        refuse_redirected(file, &path_of(file))?;
        refuse_links_above(file, &path_of(file))?;
        let digest = sha256_reader(&held).map_err(read)?;
        Ok((held, digest))
    };
    let (dll_file, dll) = hash(DriverFile::Dll)?;
    let (sys_file, sys) = hash(DriverFile::Sys)?;
    let held = Arc::new(Held { _dll: dll_file, _sys: sys_file });

    let release = match pins.check(&dll.sha256, &sys.sha256) {
        Ok(release) => release.map(|pins| pins.name),
        Err(file) => {
            let found = if file == DriverFile::Dll { dll } else { sys };
            return Err(VerifyError::PinMismatch { file, path: path_of(file), found });
        }
    };

    let untrusted = |file, status| VerifyError::Untrusted { file, path: path_of(file), status };
    let dll_signature = authenticode(&dll_path);
    if let Err(status) = dll_signature {
        // A pinned library is the file that was pinned, byte for byte, and "no signature" is
        // what Windows says of the official one. That answer proves nothing of the file (a
        // signature that cannot be read gets it too); the pin does. With the pin off, the
        // signature is all there is.
        let pinned_without_signature = release.is_some() && status == Win32Error::NO_SIGNATURE;
        if !pinned_without_signature {
            return Err(untrusted(DriverFile::Dll, status));
        }
    }
    authenticode(&sys_path).map_err(|status| untrusted(DriverFile::Sys, status))?;

    Ok(Verified { folder: plain, dll_path, sys_path, dll, sys, release, dll_signature, held })
}

#[cfg(test)]
mod tests {
    //! Nothing here loads a library or opens a handle. The signed file the last tests use is a
    //! Windows file that is copied and read, never run.

    use super::*;
    use crate::windivert::{Check, DriverPins, LoadError, Sha256Digest, WINDIVERT_2_2_2_A};

    /// A new, empty folder under the temporary folder, removed when it is dropped.
    struct TempFolder(PathBuf);

    impl TempFolder {
        /// The folder's path is the one the system reports for it: the temporary folder is
        /// often given by a short name (`RUNNER~1`), which `verify` refuses.
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("badwire-divert-verify-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(without_verbatim_prefix(&std::fs::canonicalize(&path).unwrap()))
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
    fn files_that_are_no_programs_are_refused_by_authenticode_pinned_or_not() {
        // Windows does not say "no signature" of a file that is no program, so not even the
        // pinned library passes.
        let folder = TempFolder::new("unsigned");
        folder.write(DriverFile::Dll, b"a library");
        folder.write(DriverFile::Sys, b"a driver");
        let pins = [pins_of(b"a library", b"a driver")];

        for policy in [PinPolicy::Pinned(&pins), PinPolicy::Unpinned] {
            let error = verify(&folder.0, &policy).unwrap_err();
            assert_eq!((error.check(), error.file()), (Check::Authenticode, Some(DriverFile::Dll)));
            let VerifyError::Untrusted { status, .. } = error else { panic!("{error}") };
            assert_ne!(status.code(), 0);
            assert_ne!(status, Win32Error::NO_SIGNATURE);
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

    /// A program file without a signature: this test program itself, which is read, not run.
    fn unsigned_program() -> Vec<u8> {
        let bytes = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(&bytes[..2], b"MZ");
        bytes
    }

    #[test]
    fn a_pinned_library_without_a_signature_passes_on_its_pin() {
        // The official WinDivert.dll carries no signature: its pin is its check.
        let signed = std::fs::read(signed_windows_file()).unwrap();
        let unsigned = unsigned_program();
        let folder = TempFolder::new("pinned-unsigned-dll");
        folder.write(DriverFile::Dll, &unsigned);
        folder.write(DriverFile::Sys, &signed);
        let pins = [pins_of(&unsigned, &signed)];
        let verified = verify(&folder.0, &PinPolicy::Pinned(&pins)).unwrap();
        assert_eq!(verified.release(), Some("test files"));
        // What WinVerifyTrust said of the library is kept.
        assert_eq!(verified.dll_signature(), Err(Win32Error::NO_SIGNATURE));
        assert_eq!(authenticode(verified.dll_path()), Err(Win32Error::NO_SIGNATURE));

        // A signed library says so. The first proof holds the files until it is dropped.
        drop(verified);
        folder.write(DriverFile::Dll, &signed);
        let pins = [pins_of(&signed, &signed)];
        let verified = verify(&folder.0, &PinPolicy::Pinned(&pins)).unwrap();
        assert_eq!(verified.dll_signature(), Ok(()));
    }

    #[test]
    fn only_a_library_this_crate_knows_passes_the_gate_of_the_safe_load() {
        // The caller's own pins, and no pin, verify a library this crate knows nothing of:
        // the safe load refuses it before anything is loaded. (`load` itself is never called
        // in a test.)
        let signed = std::fs::read(signed_windows_file()).unwrap();
        let folder = TempFolder::new("gate");
        folder.write(DriverFile::Dll, &signed);
        folder.write(DriverFile::Sys, &signed);
        let pins = [pins_of(&signed, &signed)];
        for policy in [PinPolicy::Pinned(&pins), PinPolicy::Unpinned] {
            let verified = verify(&folder.0, &policy).unwrap();
            assert!(!verified.library_is_known());
            let refused = sys::refuse_unknown_library(&verified).unwrap_err();
            let LoadError::UnknownLibrary { path, found } = &refused else { panic!("{refused}") };
            assert_eq!(path, verified.dll_path());
            assert_eq!(*found, verified.digest(DriverFile::Dll));
            assert_eq!(refused.error(), None);
        }

        // A proof whose library has the hash of a known release passes the gate. No such
        // file is on this machine: the proof is written by hand and names no real file. The
        // files it holds open are two stand-ins.
        let held = TempFolder::new("gate-held");
        held.write(DriverFile::Dll, b"a stand-in");
        held.write(DriverFile::Sys, b"a stand-in");
        let dll_file = hold(&held.0.join("WinDivert.dll")).unwrap();
        let sys_file = hold(&held.0.join("WinDivert64.sys")).unwrap();
        let known = Verified {
            folder: PathBuf::from(r"C:\no-such-folder"),
            dll_path: PathBuf::from(r"C:\no-such-folder\WinDivert.dll"),
            sys_path: PathBuf::from(r"C:\no-such-folder\WinDivert64.sys"),
            dll: FileDigest { len: 47_616, sha256: WINDIVERT_2_2_2_A.dll },
            sys: FileDigest { len: 94_144, sha256: WINDIVERT_2_2_2_A.sys },
            release: Some(WINDIVERT_2_2_2_A.name),
            dll_signature: Err(Win32Error::NO_SIGNATURE),
            held: Arc::new(Held { _dll: dll_file, _sys: sys_file }),
        };
        assert!(known.library_is_known());
        assert_eq!(sys::refuse_unknown_library(&known), Ok(()));
        // The library decides, not the name of the release or the driver beside it.
        let renamed = Verified { release: None, sys: known.dll, ..known.clone() };
        assert!(renamed.library_is_known());
        // So does a proof with the library of each other official release whose header is the
        // one the signatures were written from: a caller pinned it on purpose, as a variant
        // run of T-DRV-1 does. The default policy never makes such a proof (`pin.rs`).
        for pins in KNOWN_RELEASES {
            let proof = Verified {
                dll: FileDigest { len: 47_104, sha256: pins.dll },
                sys: FileDigest { len: 90_288, sha256: pins.sys },
                release: Some(pins.name),
                ..known.clone()
            };
            assert!(proof.library_is_known(), "{}", pins.name);
            assert_eq!(sys::refuse_unknown_library(&proof), Ok(()), "{}", pins.name);
        }
        assert_eq!(KNOWN_RELEASES.len(), 5);
        let other = Verified { dll: known.sys, ..known };
        assert!(!other.library_is_known());
        assert!(sys::refuse_unknown_library(&other).is_err());
    }

    /// `ERROR_SHARING_VIOLATION`.
    const SHARING_VIOLATION: i32 = 32;

    /// `ERROR_ACCESS_DENIED`.
    const ACCESS_DENIED: i32 = 5;

    #[test]
    fn the_verified_files_cannot_be_changed_or_replaced_while_the_proof_lives() {
        let signed = std::fs::read(signed_windows_file()).unwrap();
        let folder = TempFolder::new("held");
        folder.write(DriverFile::Dll, &signed);
        folder.write(DriverFile::Sys, &signed);
        // Another name of the same file, as a hard link gives it.
        let other_name = folder.0.join("another-name.dll");
        std::fs::hard_link(folder.0.join("WinDivert.dll"), &other_name).unwrap();

        let verified = verify(&folder.0, &PinPolicy::Unpinned).unwrap();
        let clone = verified.clone();
        // Each is refused with a sharing violation, but putting another file in its place,
        // which Windows refuses with "access denied".
        let refused = |what: &str, result: std::io::Result<()>, code: i32| {
            assert_eq!(result.unwrap_err().raw_os_error(), Some(code), "{what}");
        };
        for path in [verified.dll_path(), verified.sys_path()] {
            // No writer, by this name or by another of the same file.
            let opened = OpenOptions::new().write(true).open(path).map(drop);
            refused("open for writing", opened, SHARING_VIOLATION);
            let opened = OpenOptions::new().append(true).open(path).map(drop);
            refused("open for appending", opened, SHARING_VIOLATION);
            refused("write", std::fs::write(path, b"other bytes"), SHARING_VIOLATION);
            // No deletion, and neither the file moved away nor another moved into its place.
            refused("remove", std::fs::remove_file(path), SHARING_VIOLATION);
            let moved = std::fs::rename(path, folder.0.join("moved-away"));
            refused("move away", moved, SHARING_VIOLATION);
            let other = folder.0.join("other-file");
            std::fs::write(&other, b"other bytes").unwrap();
            refused("replace", std::fs::rename(&other, path), ACCESS_DENIED);
        }
        let opened = OpenOptions::new().write(true).open(&other_name).map(drop);
        refused("open the other name for writing", opened, SHARING_VIOLATION);
        assert_eq!(std::fs::read(verified.dll_path()).unwrap(), signed);

        // What the load path still needs works while the files are held: an ordinary read,
        // WinVerifyTrust (which `verify` itself ran with the files held), and an open as the
        // loader makes it for an image, with execute access and sharing read and delete.
        // Nothing is loaded here.
        const FILE_EXECUTE: u32 = 0x0020;
        const SYNCHRONIZE: u32 = 0x0010_0000;
        const FILE_SHARE_DELETE: u32 = 0x0004;
        for path in [verified.dll_path(), verified.sys_path()] {
            assert!(File::open(path).is_ok());
            assert_eq!(authenticode(path), Ok(()));
            let as_the_loader = OpenOptions::new()
                .access_mode(FILE_EXECUTE | SYNCHRONIZE)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
                .open(path);
            assert!(as_the_loader.is_ok(), "{as_the_loader:?}");
            // A second verification of the same files, as another process would run it.
            assert!(verify(&folder.0, &PinPolicy::Unpinned).is_ok());
        }

        // A clone holds them as well: they are free only when the last proof is gone.
        drop(verified);
        refused("write", std::fs::write(clone.dll_path(), b"other bytes"), SHARING_VIOLATION);
        let dll_path = clone.dll_path().to_path_buf();
        drop(clone);
        std::fs::write(&dll_path, b"other bytes").unwrap();
        std::fs::remove_file(&dll_path).unwrap();
    }

    #[test]
    fn a_file_that_another_program_has_open_for_writing_is_a_read_error() {
        let signed = std::fs::read(signed_windows_file()).unwrap();
        let folder = TempFolder::new("writer");
        folder.write(DriverFile::Dll, &signed);
        folder.write(DriverFile::Sys, &signed);
        let writer = OpenOptions::new().write(true).open(folder.0.join("WinDivert64.sys")).unwrap();
        let error = verify(&folder.0, &PinPolicy::Unpinned).unwrap_err();
        assert_eq!((error.check(), error.file()), (Check::Read, Some(DriverFile::Sys)));
        let VerifyError::Read { source, .. } = error else { panic!("not a read error") };
        assert_eq!(source.raw_os_error(), Some(SHARING_VIOLATION));
        drop(writer);
        assert!(verify(&folder.0, &PinPolicy::Unpinned).is_ok());
    }

    #[test]
    fn a_file_that_is_a_link_is_refused() {
        // A symbolic link can be pointed at another file while its target is held, so the two
        // files must be files. Making a link needs a privilege or developer mode: without it
        // this test checks nothing, and says so.
        let signed = std::fs::read(signed_windows_file()).unwrap();
        let folder = TempFolder::new("link");
        let target = folder.0.join("the-real-library.dll");
        std::fs::write(&target, &signed).unwrap();
        folder.write(DriverFile::Sys, &signed);
        let link = folder.0.join("WinDivert.dll");
        if let Err(error) = std::os::windows::fs::symlink_file(&target, &link) {
            eprintln!("no symbolic link could be made here ({error}); nothing was checked");
            return;
        }
        // Through the link the file reads and verifies as the signed one.
        assert_eq!(authenticode(&link), Ok(()));
        let error = verify(&folder.0, &PinPolicy::Unpinned).unwrap_err();
        assert_eq!((error.check(), error.file()), (Check::Read, Some(DriverFile::Dll)));
        let VerifyError::Read { source, .. } = error else { panic!("not a read error") };
        assert!(source.to_string().contains("link"), "{source}");
    }

    #[test]
    fn a_resolved_path_is_compared_without_its_prefix_and_without_ascii_case() {
        let same = |plain: &str, resolved: &str| {
            is_same_path(Path::new(plain), &without_verbatim_prefix(Path::new(resolved)))
        };
        assert!(same(r"C:\wd\x64\WinDivert.dll", r"\\?\C:\wd\x64\WinDivert.dll"));
        assert!(same(r"c:\WD\x64\windivert.DLL", r"\\?\C:\wd\X64\WinDivert.dll"));
        assert!(same(r"D:\WinDivert.dll", r"\\?\D:\WinDivert.dll"));
        // A path that carries no prefix is compared as it is.
        assert!(same(r"C:\wd\WinDivert.dll", r"C:\wd\WinDivert.dll"));
        // Another folder, a longer path, a short name, a mapped drive.
        assert!(!same(r"C:\wd\x64\WinDivert.dll", r"\\?\C:\other\x64\WinDivert.dll"));
        assert!(!same(r"C:\wd\WinDivert.dll", r"\\?\C:\wd\WinDivert.dll2"));
        assert!(!same(r"C:\wd\WinDivert.dll2", r"\\?\C:\wd\WinDivert.dll"));
        assert!(!same(r"C:\PROGRA~1\wd\WinDivert.dll", r"\\?\C:\Program Files\wd\WinDivert.dll"));
        assert!(!same(r"X:\x64\WinDivert.dll", r"\\?\UNC\server\share\x64\WinDivert.dll"));
        // Only the case of ASCII letters is ignored.
        assert!(!same("C:\\w\u{e9}\\WinDivert.dll", "\\\\?\\C:\\w\u{c9}\\WinDivert.dll"));
        assert!(!same(r"C:\wd@\WinDivert.dll", r"\\?\C:\wd`\WinDivert.dll"));
        assert!(!same(r"C:\wd[\WinDivert.dll", r"\\?\C:\wd{\WinDivert.dll"));
    }

    /// The two ways a folder can lead to another folder that this test can make.
    #[derive(Debug, Clone, Copy)]
    enum FolderLink {
        /// Made with `mklink /J` of `cmd.exe` from `System32`, which needs no privilege.
        Junction,
        /// Needs a privilege or developer mode.
        Symbolic,
    }

    /// Runs `command` to its end. An error names the command, how it ended and what it printed.
    fn ran(command: &mut std::process::Command) -> Result<(), String> {
        let shown = format!("{command:?}");
        match command.output() {
            Err(error) => Err(format!("{shown} could not be started: {error}")),
            Ok(output) if output.status.success() => Ok(()),
            Ok(output) => Err(format!(
                "{shown} ended with {}; its output: {} {}",
                output.status,
                String::from_utf8_lossy(&output.stdout).trim(),
                String::from_utf8_lossy(&output.stderr).trim()
            )),
        }
    }

    /// The program `name` under `System32` of the folder that `SystemRoot` names.
    fn system32(name: &str) -> Result<PathBuf, String> {
        let root = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
        Ok(PathBuf::from(root).join("System32").join(name))
    }

    /// Makes `link` lead to the folder `target`, or says which command failed and how.
    fn link_folder(kind: FolderLink, target: &Path, link: &Path) -> Result<(), String> {
        match kind {
            FolderLink::Symbolic => std::os::windows::fs::symlink_dir(target, link)
                .map_err(|error| format!("symlink_dir failed: {error}")),
            FolderLink::Junction => {
                let mut mklink = std::process::Command::new(system32("cmd.exe")?);
                mklink.args(["/d", "/c", "mklink", "/J"]).arg(link).arg(target);
                ran(&mut mklink)?;
                if link.is_dir() { Ok(()) } else { Err(format!("{mklink:?} made no folder")) }
            }
        }
    }

    /// What a test does when it could not make what it checks with (`what`), for the reason
    /// `why`. On a developer's machine it says so, and the test then checks nothing more.
    /// Where the variable `CI` is set it fails: nobody reads a skip there, and with one the
    /// gate stays green when the code the test is for is taken out.
    fn skip_unless_ci(what: &str, why: &str) {
        assert!(
            std::env::var_os("CI").is_none(),
            "{what}, and the variable CI is set, where this test may not be skipped: {why}"
        );
        eprintln!("{what}; it was not checked: {why}");
    }

    #[test]
    fn a_folder_reached_through_a_link_is_refused() {
        // A junction or a symbolic link on the path can be pointed at another folder while the
        // files it led to are held, without renaming anything. Where neither can be made, this
        // test checks only the plain path, and says so.
        let signed = std::fs::read(signed_windows_file()).unwrap();
        let folder = TempFolder::new("redirected");
        let real = folder.0.join("real");
        let x64 = real.join("x64");
        std::fs::create_dir_all(&x64).unwrap();
        for file in DriverFile::ALL {
            std::fs::write(x64.join(file.file_name()), &signed).unwrap();
        }
        // By its own path the folder passes.
        let verified = verify(&x64, &PinPolicy::Unpinned).unwrap();
        assert_eq!(verified.folder(), x64);
        drop(verified);

        let mut checked = 0;
        for kind in [FolderLink::Junction, FolderLink::Symbolic] {
            // The link is a folder above the files' folder, and the files' folder itself.
            let above = folder.0.join(format!("above-{kind:?}"));
            let itself = folder.0.join(format!("itself-{kind:?}"));
            let made =
                link_folder(kind, &real, &above).and_then(|()| link_folder(kind, &x64, &itself));
            if let Err(why) = made {
                match kind {
                    // A junction needs no privilege: where it cannot be made, something is
                    // wrong with the machine or with this test.
                    FolderLink::Junction => skip_unless_ci("no junction could be made here", &why),
                    FolderLink::Symbolic => eprintln!(
                        "no symbolic link to a folder could be made here; it was not checked: {why}"
                    ),
                }
                continue;
            }
            for given in [above.join("x64"), itself] {
                // Through the link the files are there and their signature verifies.
                let dll = given.join("WinDivert.dll");
                assert_eq!(authenticode(&dll), Ok(()));
                let error = verify(&given, &PinPolicy::Unpinned).unwrap_err();
                assert_eq!((error.check(), error.file()), (Check::Folder, Some(DriverFile::Dll)));
                let VerifyError::Redirected { file, path, resolved } = error else {
                    panic!("{error}")
                };
                assert_eq!(file, DriverFile::Dll);
                assert_eq!(path, dll, "{kind:?}");
                assert_eq!(resolved, x64.join("WinDivert.dll"), "{kind:?}");
                // With the pins too: the path is checked before the files are judged.
                let pins = [pins_of(&signed, &signed)];
                let error = verify(&given, &PinPolicy::Pinned(&pins)).unwrap_err();
                assert!(matches!(error, VerifyError::Redirected { .. }), "{error}");
                checked += 1;
            }
        }
        if checked == 0 {
            eprintln!("no link to a folder could be made here; only the plain path was checked");
        }
    }

    #[test]
    fn the_walk_names_the_folder_that_is_a_link_and_refuses_one_it_cannot_read() {
        let folder = TempFolder::new("walk");
        let real = folder.0.join("real");
        let x64 = real.join("x64");
        std::fs::create_dir_all(&x64).unwrap();
        let file = |folder: &Path| folder.join("WinDivert.dll");
        // No file needs to exist: only the folders above it are looked at.
        assert!(refuse_links_above(DriverFile::Dll, &file(&x64)).is_ok());
        assert!(refuse_links_above(DriverFile::Dll, &file(&folder.0)).is_ok());

        // A folder that is not there cannot be shown to be no link.
        let missing = folder.0.join("missing").join("x64");
        let error = refuse_links_above(DriverFile::Sys, &file(&missing)).unwrap_err();
        assert_eq!((error.check(), error.file()), (Check::Read, Some(DriverFile::Sys)));
        let VerifyError::Read { path, source, .. } = error else { panic!("not a read error") };
        assert_eq!(path, missing);
        assert_eq!(source.kind(), std::io::ErrorKind::NotFound);

        let above = folder.0.join("above");
        let itself = folder.0.join("itself");
        let made = link_folder(FolderLink::Junction, &real, &above)
            .and_then(|()| link_folder(FolderLink::Junction, &x64, &itself));
        if let Err(why) = made {
            skip_unless_ci(
                "no junction could be made here, so only real folders were looked at",
                &why,
            );
            return;
        }
        for (given, link) in [(above.join("x64"), &above), (itself.clone(), &itself)] {
            let error = refuse_links_above(DriverFile::Dll, &file(&given)).unwrap_err();
            assert_eq!((error.check(), error.file()), (Check::Folder, Some(DriverFile::Dll)));
            let VerifyError::LinkOnPath { path, folder, .. } = error else { panic!("{error}") };
            assert_eq!(path, file(&given));
            assert_eq!(&folder, link);
        }
    }

    /// Makes names in the folder `folder` case-sensitive, with `fsutil.exe` from `System32`,
    /// or says how that failed. It changes one attribute of that folder, which the test
    /// made; Windows refuses it where the feature is not installed.
    fn make_case_sensitive(folder: &Path) -> Result<(), String> {
        let mut fsutil = std::process::Command::new(system32("fsutil.exe")?);
        fsutil.args(["file", "setCaseSensitiveInfo"]).arg(folder).arg("enable");
        ran(&mut fsutil)
    }

    #[test]
    fn a_junction_that_differs_from_its_target_only_in_letter_case_is_refused() {
        // Where names are case-sensitive, `wd` can be a junction to `WD` beside it. The system
        // resolves a path through it to one that differs only in the case of a letter, which
        // the comparison of the two paths lets through; the look at each folder does not.
        //
        // This is the only test that reaches that look through `verify`: every other link a
        // test can make is refused by the comparison before it. So where such a folder or a
        // junction cannot be made, the test fails if the variable `CI` is set, with the
        // command that failed and its output; elsewhere it checks nothing, and says so.
        let signed = std::fs::read(signed_windows_file()).unwrap();
        let folder = TempFolder::new("case-junction");
        let sensitive = folder.0.join("cs");
        std::fs::create_dir(&sensitive).unwrap();
        if let Err(why) = make_case_sensitive(&sensitive) {
            skip_unless_ci("no case-sensitive folder could be made here", &why);
            return;
        }
        let real = sensitive.join("WD");
        std::fs::create_dir(&real).unwrap();
        for file in DriverFile::ALL {
            std::fs::write(real.join(file.file_name()), &signed).unwrap();
        }
        let link = sensitive.join("wd");
        if let Err(why) = link_folder(FolderLink::Junction, &real, &link) {
            skip_unless_ci("no junction could be made in a case-sensitive folder here", &why);
            return;
        }
        // The comparison alone accepts the path: this is what it cannot see.
        let dll = link.join("WinDivert.dll");
        let resolved = without_verbatim_prefix(&std::fs::canonicalize(&dll).unwrap());
        assert_eq!(resolved, real.join("WinDivert.dll"));
        assert!(is_same_path(&dll, &resolved));
        assert!(refuse_redirected(DriverFile::Dll, &dll).is_ok());

        let error = verify(&link, &PinPolicy::Unpinned).unwrap_err();
        assert_eq!((error.check(), error.file()), (Check::Folder, Some(DriverFile::Dll)));
        let VerifyError::LinkOnPath { path, folder: found, .. } = error else { panic!("{error}") };
        assert_eq!(path, dll);
        assert_eq!(found, link);
        // By its own name the folder passes.
        assert!(verify(&real, &PinPolicy::Unpinned).is_ok());
    }

    #[test]
    fn a_path_that_differs_only_in_the_case_of_ascii_letters_passes() {
        let signed = std::fs::read(signed_windows_file()).unwrap();
        let folder = TempFolder::new("Case-Of-Letters");
        folder.write(DriverFile::Dll, &signed);
        folder.write(DriverFile::Sys, &signed);
        let as_reported = folder.0.to_str().unwrap();
        let (upper, lower) = (as_reported.to_ascii_uppercase(), as_reported.to_ascii_lowercase());
        assert_ne!(upper, lower);
        for given in [upper.as_str(), lower.as_str(), as_reported] {
            let verified = verify(Path::new(given), &PinPolicy::Unpinned).unwrap();
            // The proof names the folder as it was given.
            assert_eq!(verified.folder().to_str(), Some(given));
        }
    }

    #[test]
    fn a_folder_cannot_be_renamed_away_while_a_file_in_it_is_held() {
        // What the check of the path rests on: once every folder on the path is a real folder
        // and the files in it are held, the path keeps leading to them, because Windows
        // refuses to rename a folder while a file below it is open. This is a property of the
        // system that this test sees on the machine it runs on, and no more.
        let signed = std::fs::read(signed_windows_file()).unwrap();
        let folder = TempFolder::new("held-path");
        let parent = folder.0.join("parent");
        let x64 = parent.join("x64");
        std::fs::create_dir_all(&x64).unwrap();
        for file in DriverFile::ALL {
            std::fs::write(x64.join(file.file_name()), &signed).unwrap();
        }
        let verified = verify(&x64, &PinPolicy::Unpinned).unwrap();
        for (held, elsewhere) in [(&x64, parent.join("moved")), (&parent, folder.0.join("moved"))] {
            let renamed = std::fs::rename(held, &elsewhere);
            assert!(renamed.is_err(), "{} was renamed with its files held", held.display());
            assert!(held.is_dir() && !elsewhere.exists());
        }
        // Nor can it be removed, or made a link: it is not empty, and its files cannot go.
        assert!(std::fs::remove_dir(&x64).is_err());
        // The control: without the hold the rename works, so the hold was what refused it.
        // Another program may look into a new folder for a moment (a scanner, an indexer),
        // so this is tried for a second, and a machine where it never works only says so.
        drop(verified);
        let moved = folder.0.join("moved");
        let freed = (0..20).any(|attempt| {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            std::fs::rename(&parent, &moved).is_ok()
        });
        if !freed {
            eprintln!("the folder could not be renamed after the proof was dropped either");
        }
    }

    #[test]
    fn a_pinned_driver_without_a_valid_signature_is_refused() {
        let signed = std::fs::read(signed_windows_file()).unwrap();
        let unsigned = unsigned_program();
        let folder = TempFolder::new("pinned-unsigned-sys");
        // Neither file is signed: the library passes on its pin, the driver does not.
        folder.write(DriverFile::Dll, &unsigned);
        folder.write(DriverFile::Sys, &unsigned);
        let pins = [pins_of(&unsigned, &unsigned)];
        let error = verify(&folder.0, &PinPolicy::Pinned(&pins)).unwrap_err();
        assert_eq!((error.check(), error.file()), (Check::Authenticode, Some(DriverFile::Sys)));
        let VerifyError::Untrusted { status, .. } = error else { panic!("{error}") };
        assert_eq!(status.name(), Some("TRUST_E_NOSIGNATURE"));

        // A pinned driver whose signature no longer fits its bytes is refused too.
        let mut changed = signed;
        let middle = changed.len() / 2;
        changed[middle] ^= 0xFF;
        folder.write(DriverFile::Sys, &changed);
        let pins = [pins_of(&unsigned, &changed)];
        let error = verify(&folder.0, &PinPolicy::Pinned(&pins)).unwrap_err();
        assert_eq!((error.check(), error.file()), (Check::Authenticode, Some(DriverFile::Sys)));
    }

    #[test]
    fn with_the_pin_off_a_library_without_a_signature_is_refused() {
        let signed = std::fs::read(signed_windows_file()).unwrap();
        let folder = TempFolder::new("unpinned-unsigned-dll");
        folder.write(DriverFile::Dll, &unsigned_program());
        folder.write(DriverFile::Sys, &signed);
        let error = verify(&folder.0, &PinPolicy::Unpinned).unwrap_err();
        assert_eq!((error.check(), error.file()), (Check::Authenticode, Some(DriverFile::Dll)));
        let VerifyError::Untrusted { status, .. } = error else { panic!("{error}") };
        assert_eq!(status.name(), Some("TRUST_E_NOSIGNATURE"));
    }

    #[test]
    fn a_pinned_library_whose_signature_is_broken_is_refused() {
        // Only the answer "no signature" is let through for a pinned library. A signature
        // that is there and does not verify refuses it, pinned or not.
        let signed = std::fs::read(signed_windows_file()).unwrap();
        let mut changed = signed.clone();
        let middle = changed.len() / 2;
        changed[middle] ^= 0xFF;
        let folder = TempFolder::new("pinned-broken-dll");
        folder.write(DriverFile::Dll, &changed);
        folder.write(DriverFile::Sys, &signed);
        let pins = [pins_of(&changed, &signed)];
        let error = verify(&folder.0, &PinPolicy::Pinned(&pins)).unwrap_err();
        assert_eq!((error.check(), error.file()), (Check::Authenticode, Some(DriverFile::Dll)));
        let VerifyError::Untrusted { status, .. } = error else { panic!("{error}") };
        assert_ne!(status.name(), Some("TRUST_E_NOSIGNATURE"), "{status}");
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
