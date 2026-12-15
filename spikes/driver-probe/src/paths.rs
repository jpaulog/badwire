// SPDX-License-Identifier: MIT OR Apache-2.0
//! Checks the folder from the command line before anything is loaded from it.

use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf, Prefix};

/// The longest folder, in UTF-16 units, that WinDivert 2.2 can start its driver from.
///
/// `WinDivertGetDriverFileName` in `dll/windivert.c` copies the DLL's path into a `MAX_PATH`
/// (260) buffer, cuts it after the last backslash and appends `\WinDivert64.sys` (16 units),
/// failing with `ERROR_BAD_PATHNAME` unless folder + 16 + 1 < 260.
pub(crate) const MAX_FOLDER_UTF16: usize = 242;

/// The two files the probe works with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Targets {
    /// The folder, absolute, without a trailing separator (except for a drive root).
    pub(crate) folder: PathBuf,
    /// `<folder>\WinDivert.dll`.
    pub(crate) dll: PathBuf,
    /// `<folder>\WinDivert64.sys`, which `WinDivert.dll` installs from its own folder.
    pub(crate) sys: PathBuf,
}

/// Makes `folder` absolute and checks that WinDivert can start a driver from it: a plain path
/// on a drive letter (no `\\?\` or UNC form, which would reach the driver service's image path
/// unchanged) and short enough for WinDivert's buffer.
pub(crate) fn resolve(folder: &Path) -> Result<Targets, String> {
    let absolute = std::path::absolute(folder)
        .map_err(|error| format!("cannot make {} absolute: {error}", folder.display()))?;
    let on_drive = matches!(
        absolute.components().next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_))
    );
    if !on_drive {
        return Err(format!(
            "{} is not a plain path on a drive letter such as C:\\; copy the files to a local \
             folder and give its path without \\\\?\\",
            absolute.display()
        ));
    }
    let folder: PathBuf = absolute.components().collect();
    let mut units = folder.as_os_str().encode_wide().count();
    if folder.as_os_str().encode_wide().last() == Some(u16::from(b'\\')) {
        units -= 1;
    }
    if units > MAX_FOLDER_UTF16 {
        return Err(format!(
            "{} is {units} UTF-16 units long; WinDivert needs at most {MAX_FOLDER_UTF16}",
            folder.display()
        ));
    }
    Ok(Targets { dll: folder.join("WinDivert.dll"), sys: folder.join("WinDivert64.sys"), folder })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_drive_path_is_accepted_without_its_trailing_separator() {
        let targets = resolve(Path::new(r"C:\spike\WinDivert-2.2.2-A\x64\")).unwrap();
        assert_eq!(targets.folder, PathBuf::from(r"C:\spike\WinDivert-2.2.2-A\x64"));
        assert_eq!(targets.dll, PathBuf::from(r"C:\spike\WinDivert-2.2.2-A\x64\WinDivert.dll"));
        assert_eq!(targets.sys, PathBuf::from(r"C:\spike\WinDivert-2.2.2-A\x64\WinDivert64.sys"));
    }

    #[test]
    fn a_relative_path_becomes_absolute() {
        let targets = resolve(Path::new(r"variants\x64")).unwrap();
        assert!(targets.folder.is_absolute());
        assert!(targets.folder.ends_with(r"variants\x64"));
    }

    #[test]
    fn a_drive_root_is_accepted() {
        let targets = resolve(Path::new(r"D:\")).unwrap();
        assert_eq!(targets.dll, PathBuf::from(r"D:\WinDivert.dll"));
    }

    #[test]
    fn verbatim_and_unc_paths_are_refused() {
        for path in [r"\\?\C:\spike\x64", r"\\server\share\x64", r"\\.\C:\spike"] {
            let error = resolve(Path::new(path)).unwrap_err();
            assert!(error.contains("drive letter"), "{path}: {error}");
        }
    }

    #[test]
    fn the_length_limit_is_exact() {
        // "C:\" is 3 units; pad the folder name to the limit and one past it.
        let at_limit = format!(r"C:\{}", "a".repeat(MAX_FOLDER_UTF16 - 3));
        assert!(resolve(Path::new(&at_limit)).is_ok());
        let past_limit = format!(r"C:\{}", "a".repeat(MAX_FOLDER_UTF16 - 2));
        let error = resolve(Path::new(&past_limit)).unwrap_err();
        assert!(error.contains("243 UTF-16 units"), "{error}");
        // The limit leaves exactly room for WinDivert's check: folder + 16 + 1 < 260.
        assert!(MAX_FOLDER_UTF16 + "\\WinDivert64.sys".len() + 1 < 260);
        assert!(MAX_FOLDER_UTF16 + 1 + "\\WinDivert64.sys".len() + 1 >= 260);
    }
}
