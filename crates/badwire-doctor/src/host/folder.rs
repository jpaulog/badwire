// SPDX-License-Identifier: MIT OR Apache-2.0
//! The real path of a folder.
//!
//! A program can be started through a path that is not its folder's real one: a junction or a
//! symbolic link, a substituted or mapped drive, a short (8.3) name. The verification of
//! `badwire-divert` refuses such a path, because where it leads can change. `badwire doctor`
//! has no flag that names a folder, so it asks the system where its folder really is and
//! verifies that.
//!
//! [`resolved`] only reads: it opens the folder and asks for its final path.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf, Prefix};

use crate::error::FileError;

/// `resolved`, a path as [`std::fs::canonicalize`] returns it on Windows, without the verbatim
/// prefix: `\\?\C:\dir` becomes `C:\dir`, and `\\?\UNC\server\share\dir` becomes
/// `\\server\share\dir`. Any other path is returned as it is.
pub fn plain(resolved: &Path) -> PathBuf {
    let mut components = resolved.components();
    let mut plain = OsString::new();
    match components.next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::VerbatimDisk(letter) => {
                plain.push(char::from(letter).to_string());
                plain.push(":");
            }
            Prefix::VerbatimUNC(server, share) => {
                plain.push("\\\\");
                plain.push(server);
                plain.push("\\");
                plain.push(share);
            }
            _ => return resolved.to_path_buf(),
        },
        _ => return resolved.to_path_buf(),
    }
    // What follows the prefix starts with the root, so with a separator.
    let rest: PathBuf = components.collect();
    plain.push(rest.as_os_str());
    PathBuf::from(plain)
}

/// The path the system reports for `folder`, in the plain form of [`plain`]: every link,
/// substituted drive and short name on it replaced by what it leads to.
pub fn resolved(folder: &Path) -> Result<PathBuf, FileError> {
    match std::fs::canonicalize(folder) {
        Ok(resolved) => Ok(plain(&resolved)),
        Err(error) => {
            Err(FileError::Resolve { folder: folder.to_path_buf(), error: error.to_string() })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn the_verbatim_prefix_is_taken_off_a_drive_path_and_a_share() {
        for (resolved, expected) in [
            (r"\\?\C:\Program Files\badwire", r"C:\Program Files\badwire"),
            // The standard library reads the drive letter of such a path in upper case.
            (r"\\?\d:\", r"D:\"),
            (r"\\?\UNC\server\share\bin", r"\\server\share\bin"),
            (r"\\?\UNC\server\share\", r"\\server\share\"),
            // Not a path `canonicalize` returns for a folder: left as it is.
            (r"C:\Program Files\badwire", r"C:\Program Files\badwire"),
            (r"\\.\C:\bin", r"\\.\C:\bin"),
            (r"\\?\Volume{0}\bin", r"\\?\Volume{0}\bin"),
            (r"bin", r"bin"),
        ] {
            assert_eq!(plain(Path::new(resolved)).as_os_str(), expected, "{resolved}");
        }
    }

    /// A new, empty folder under the temporary folder, removed when it is dropped.
    struct TempFolder(PathBuf);

    impl TempFolder {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("badwire-doctor-folder-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempFolder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_folder_resolves_to_a_plain_path_that_resolves_to_itself() {
        let folder = TempFolder::new("plain");
        let real = resolved(&folder.0).unwrap();
        assert!(real.is_absolute() && real.is_dir(), "{}", real.display());
        assert!(!real.as_os_str().to_string_lossy().starts_with(r"\\?\"), "{}", real.display());
        assert_eq!(resolved(&real).unwrap().as_os_str(), real.as_os_str());
        // A folder below it resolves to a path below it.
        let below = folder.0.join("bin");
        std::fs::create_dir(&below).unwrap();
        assert_eq!(resolved(&below).unwrap(), real.join("bin"));
    }

    #[test]
    fn a_folder_that_is_not_there_cannot_be_resolved() {
        let folder = TempFolder::new("missing");
        let missing = folder.0.join("no-such-folder");
        let error = resolved(&missing).unwrap_err();
        let FileError::Resolve { folder: named, error: why } = &error else { panic!("{error}") };
        assert_eq!(named, &missing);
        assert!(!why.is_empty());
        assert!(error.to_string().starts_with("the system could not resolve "), "{error}");
    }

    #[cfg(windows)]
    #[test]
    fn a_folder_reached_through_a_junction_resolves_to_its_target() {
        // `mklink /J` of `cmd.exe` from `System32` needs no privilege. Where it does not
        // work, this test checks nothing, and says so.
        let folder = TempFolder::new("junction");
        let real = resolved(&folder.0).unwrap().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = folder.0.join("link");
        let made = std::env::var_os("SystemRoot").is_some_and(|root| {
            std::process::Command::new(PathBuf::from(root).join("System32").join("cmd.exe"))
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&link)
                .arg(&real)
                .output()
                .is_ok_and(|made| made.status.success())
        });
        if !made {
            eprintln!("no junction could be made here; nothing was checked");
            return;
        }
        assert_eq!(resolved(&link).unwrap().as_os_str(), real.as_os_str());
    }
}
