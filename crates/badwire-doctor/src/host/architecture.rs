// SPDX-License-Identifier: MIT OR Apache-2.0
//! The machine's native processor architecture.
//!
//! It is read from the registry, from the machine's own environment block
//! (`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, value
//! `PROCESSOR_ARCHITECTURE`), in the 64-bit view. Neither the process's environment nor the
//! architecture this program was built for would do: `badwire.exe` is an x64 program, and on
//! ARM64 Windows it runs under emulation, where both say x64.

use super::registry::{self, Read};

/// The key that holds the machine's environment variables.
pub const ENVIRONMENT_KEY: &str =
    "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment";

/// The value that names the native architecture: `AMD64`, `ARM64` or `x86`.
pub const ARCHITECTURE_VALUE: &str = "PROCESSOR_ARCHITECTURE";

/// What the registry value says, such as `AMD64`, or why it could not be read.
pub fn architecture_from(read: Read) -> Result<String, String> {
    let place = format!("HKLM\\{ENVIRONMENT_KEY}");
    match read {
        Read::Text(text) if !text.trim().is_empty() => Ok(text.trim().to_owned()),
        Read::Text(_) => Err(format!("{ARCHITECTURE_VALUE} in {place} is empty")),
        Read::NoKey => Err(format!("{place} does not exist")),
        Read::NoValue => Err(format!("{place} holds no {ARCHITECTURE_VALUE}")),
        Read::Failed(why) => Err(why),
    }
}

/// The machine's native architecture as Windows names it: `AMD64`, `ARM64` or `x86`.
pub fn native() -> Result<String, String> {
    architecture_from(registry::hklm_sz(ENVIRONMENT_KEY, ARCHITECTURE_VALUE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_value_is_taken_as_it_is_and_a_missing_one_is_an_error() {
        assert_eq!(architecture_from(Read::Text(String::from("ARM64"))), Ok(String::from("ARM64")));
        assert_eq!(
            architecture_from(Read::Text(String::from(" AMD64 "))),
            Ok(String::from("AMD64"))
        );
        assert!(architecture_from(Read::Text(String::new())).is_err());
        assert!(architecture_from(Read::NoKey).is_err());
        assert!(architecture_from(Read::NoValue).is_err());
        assert_eq!(
            architecture_from(Read::Failed(String::from("denied"))),
            Err(String::from("denied"))
        );
    }

    /// Reads the real value. It only reads.
    #[cfg(windows)]
    #[test]
    fn the_real_registry_names_an_architecture() {
        let native = native().unwrap();
        assert!(["AMD64", "ARM64", "x86"].contains(&native.as_str()), "{native}");
    }
}
