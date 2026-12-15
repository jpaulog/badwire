// SPDX-License-Identifier: MIT OR Apache-2.0
//! The machine's native processor architecture.
//!
//! It is read from the registry, from the machine's own environment block
//! (`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, value
//! `PROCESSOR_ARCHITECTURE`), in the 64-bit view. Neither the process's environment nor the
//! architecture this program was built for would do: `badwire.exe` is an x64 program, and on
//! ARM64 Windows it runs under emulation, where both say x64.

use super::registry::{self, Read};
use crate::error::ArchitectureError;

/// The key that holds the machine's environment variables.
pub const ENVIRONMENT_KEY: &str =
    "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment";

/// The value that names the native architecture: `AMD64`, `ARM64` or `x86`.
pub const ARCHITECTURE_VALUE: &str = "PROCESSOR_ARCHITECTURE";

/// What the registry value says, such as `AMD64`, or why it could not be read.
pub fn architecture_from(read: Read) -> Result<String, ArchitectureError> {
    match read {
        Read::Text(text) if !text.trim().is_empty() => Ok(text.trim().to_owned()),
        Read::Text(_) => Err(ArchitectureError::Empty),
        Read::NoKey => Err(ArchitectureError::NoKey),
        Read::NoValue => Err(ArchitectureError::NoValue),
        Read::Failed(why) => Err(ArchitectureError::Registry(why)),
    }
}

/// The machine's native architecture as Windows names it: `AMD64`, `ARM64` or `x86`.
pub fn native() -> Result<String, ArchitectureError> {
    architecture_from(registry::hklm_sz(ENVIRONMENT_KEY, ARCHITECTURE_VALUE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::RegistryError;

    #[test]
    fn the_value_is_taken_as_it_is_and_a_missing_one_is_an_error() {
        assert_eq!(architecture_from(Read::Text(String::from("ARM64"))), Ok(String::from("ARM64")));
        assert_eq!(
            architecture_from(Read::Text(String::from(" AMD64 "))),
            Ok(String::from("AMD64"))
        );
        let place = "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment";
        let said = |read: Read| architecture_from(read).unwrap_err().to_string();
        assert_eq!(architecture_from(Read::Text(String::new())), Err(ArchitectureError::Empty));
        assert_eq!(
            said(Read::Text(String::from("  "))),
            format!("PROCESSOR_ARCHITECTURE in {place} is empty")
        );
        assert_eq!(architecture_from(Read::NoKey), Err(ArchitectureError::NoKey));
        assert_eq!(said(Read::NoKey), format!("{place} does not exist"));
        assert_eq!(architecture_from(Read::NoValue), Err(ArchitectureError::NoValue));
        assert_eq!(said(Read::NoValue), format!("{place} holds no PROCESSOR_ARCHITECTURE"));
        // A read that failed keeps the registry's own reason, word for word.
        let denied = RegistryError::Open { key: String::from("K"), error: String::from("denied") };
        assert_eq!(
            architecture_from(Read::Failed(denied.clone())),
            Err(ArchitectureError::Registry(denied.clone()))
        );
        assert_eq!(said(Read::Failed(denied.clone())), denied.to_string());
    }

    /// Reads the real value. It only reads.
    #[cfg(windows)]
    #[test]
    fn the_real_registry_names_an_architecture() {
        let native = native().unwrap();
        assert!(["AMD64", "ARM64", "x86"].contains(&native.as_str()), "{native}");
    }
}
