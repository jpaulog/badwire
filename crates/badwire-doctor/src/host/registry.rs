// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reads one `REG_SZ` value under `HKEY_LOCAL_MACHINE`, through the `winreg` crate, in the
//! 64-bit view, without starting a program and without reading the environment. This crate
//! keeps `forbid(unsafe_code)`; the unsafe calls into the registry API are `winreg`'s.
//! Nothing here writes to the registry.

use crate::error::RegistryError;

/// What reading one value gave. Outside Windows only [`Read::Failed`] is made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Read {
    /// The key does not exist.
    NoKey,
    /// The key exists, without the value.
    NoValue,
    /// The value's text, a `REG_SZ` without its trailing NULs.
    Text(String),
    /// The value is of another type, or the key or value could not be read: why.
    Failed(RegistryError),
}

/// Reads the `REG_SZ` value `value` of `HKLM\<key>`. Only `REG_SZ` is taken: a `REG_EXPAND_SZ`
/// would name the environment, which this module does not trust.
#[cfg(windows)]
pub fn hklm_sz(key: &str, value: &str) -> Read {
    use std::io::ErrorKind;

    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WOW64_64KEY, RegType};

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let opened = match hklm.open_subkey_with_flags(key, KEY_QUERY_VALUE | KEY_WOW64_64KEY) {
        Ok(opened) => opened,
        Err(error) if error.kind() == ErrorKind::NotFound => return Read::NoKey,
        Err(error) => {
            return Read::Failed(RegistryError::Open {
                key: key.to_owned(),
                error: error.to_string(),
            });
        }
    };
    match opened.get_raw_value(value) {
        Ok(raw) if raw.vtype == RegType::REG_SZ => Read::Text(utf16_text(&raw.bytes)),
        Ok(raw) => Read::Failed(RegistryError::NotText {
            key: key.to_owned(),
            value: value.to_owned(),
            found: format!("{:?}", raw.vtype),
        }),
        Err(error) if error.kind() == ErrorKind::NotFound => Read::NoValue,
        Err(error) => Read::Failed(RegistryError::Read {
            key: key.to_owned(),
            value: value.to_owned(),
            error: error.to_string(),
        }),
    }
}

/// Outside Windows there is no registry.
#[cfg(not(windows))]
pub fn hklm_sz(_key: &str, _value: &str) -> Read {
    Read::Failed(RegistryError::NotWindows)
}

/// Whether a key and one of its values exist. Outside Windows only [`Presence::Failed`] is
/// made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Presence {
    /// The key does not exist.
    NoKey,
    /// The key exists, without the value.
    NoValue,
    /// The key holds the value, of whatever type.
    Value,
    /// The key or the value could not be read: why.
    Failed(RegistryError),
}

/// Reads whether `HKLM\<key>` exists and holds a value named `value`, of any type, in the
/// 64-bit view. The value's data is not used.
#[cfg(windows)]
pub fn hklm_presence(key: &str, value: &str) -> Presence {
    use std::io::ErrorKind;

    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WOW64_64KEY};

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let opened = match hklm.open_subkey_with_flags(key, KEY_QUERY_VALUE | KEY_WOW64_64KEY) {
        Ok(opened) => opened,
        Err(error) if error.kind() == ErrorKind::NotFound => return Presence::NoKey,
        Err(error) => {
            return Presence::Failed(RegistryError::Open {
                key: key.to_owned(),
                error: error.to_string(),
            });
        }
    };
    match opened.get_raw_value(value) {
        Ok(_) => Presence::Value,
        Err(error) if error.kind() == ErrorKind::NotFound => Presence::NoValue,
        Err(error) => Presence::Failed(RegistryError::Read {
            key: key.to_owned(),
            value: value.to_owned(),
            error: error.to_string(),
        }),
    }
}

/// Outside Windows there is no registry, and only a test asks.
#[cfg(not(windows))]
pub fn hklm_presence(_key: &str, _value: &str) -> Presence {
    Presence::Failed(RegistryError::NotWindows)
}

/// The text of `REG_SZ` data: UTF-16 little-endian, read without `unsafe`, with its trailing
/// NULs removed. A stray odd byte is dropped; a lone surrogate becomes U+FFFD.
#[cfg(any(windows, test))]
fn utf16_text(bytes: &[u8]) -> String {
    let words: Vec<u16> =
        bytes.as_chunks::<2>().0.iter().map(|&pair| u16::from_le_bytes(pair)).collect();
    String::from_utf16_lossy(&words).trim_end_matches('\0').to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reg_sz_data_is_read_as_utf16_without_its_nuls() {
        let bytes: Vec<u8> = "C:\\Windows\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(utf16_text(&bytes), "C:\\Windows");
        assert_eq!(utf16_text(&[]), "");
        assert_eq!(utf16_text(&[b'A', 0, b'B']), "A");
    }

    /// Reads a value every Windows has, whose data holds spaces ("Windows 10 Pro", say), and
    /// one it does not have. It only reads.
    #[cfg(windows)]
    #[test]
    fn the_real_registry_answers() {
        let key = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
        match hklm_sz(key, "ProductName") {
            Read::Text(name) => assert!(name.starts_with("Windows "), "{name}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(hklm_sz(key, "NoSuchValueOfBadwire"), Read::NoValue);
        assert_eq!(hklm_sz("SOFTWARE\\NoSuchKeyOfBadwire", "x"), Read::NoKey);
        // A REG_DWORD is not taken, and the error names the type it found.
        match hklm_sz(key, "CurrentMajorVersionNumber") {
            Read::Failed(RegistryError::NotText { found, .. }) => assert_eq!(found, "REG_DWORD"),
            other => panic!("{other:?}"),
        }
    }

    /// Reads whether keys and values every Windows has, or does not have, exist. It only reads.
    #[cfg(windows)]
    #[test]
    fn the_real_registry_says_what_exists() {
        let key = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
        assert_eq!(hklm_presence(key, "ProductName"), Presence::Value);
        // A value of another type than REG_SZ is there all the same.
        assert_eq!(hklm_presence(key, "CurrentMajorVersionNumber"), Presence::Value);
        assert_eq!(hklm_presence(key, "NoSuchValueOfBadwire"), Presence::NoValue);
        assert_eq!(hklm_presence("SOFTWARE\\NoSuchKeyOfBadwire", "x"), Presence::NoKey);
        // A service every Windows has: its key holds no DeleteFlag.
        let rpc = "SYSTEM\\CurrentControlSet\\Services\\RpcSs";
        assert_eq!(hklm_presence(rpc, "DeleteFlag"), Presence::NoValue);
    }

    #[cfg(not(windows))]
    #[test]
    fn there_is_no_registry_outside_windows() {
        assert_eq!(hklm_presence("SOFTWARE", "x"), Presence::Failed(RegistryError::NotWindows));
        assert_eq!(hklm_sz("SOFTWARE", "x"), Read::Failed(RegistryError::NotWindows));
    }
}
