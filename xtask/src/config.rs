// SPDX-License-Identifier: MIT OR Apache-2.0
//! The harness settings in `xtask.toml` at the repository root (specification, section 12).
//!
//! The file names the test VM, its checkpoint, the internal switch, the static addresses of
//! the test network and the name of the credential in Windows Credential Manager. It holds no
//! secrets. Every error names the key it is about, as `section.key`.

use std::fmt;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

/// Characters a name must not contain, because a printed command would expand or end on them.
const UNSAFE_IN_COMMANDS: [char; 7] = ['"', '\u{201c}', '\u{201d}', '\u{201e}', '$', '`', '%'];

/// The longest name accepted for a VM, checkpoint, switch or credential.
///
/// Hyper-V limits VM and checkpoint names to 100 characters; the other names have no smaller
/// documented limit, and a longer name in this file is far more likely a mistake.
const MAX_NAME_CHARS: usize = 100;

/// The parsed contents of `xtask.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Config {
    /// The `[vm]` section.
    pub(crate) vm: VmConfig,
    /// The `[network]` section.
    pub(crate) network: NetworkConfig,
}

/// The `[vm]` section of `xtask.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VmConfig {
    /// `vm.name`: the Hyper-V VM's name.
    pub(crate) name: String,
    /// `vm.checkpoint`: the checkpoint every run restores.
    pub(crate) checkpoint: String,
    /// `vm.credential`: target name of the generic credential in Windows Credential Manager.
    pub(crate) credential: String,
}

/// The `[network]` section of `xtask.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NetworkConfig {
    /// `network.switch`: the internal virtual switch of the test network.
    pub(crate) switch: String,
    /// `network.host_address`: the host's static address on that switch.
    pub(crate) host_address: Ipv4Prefix,
    /// `network.vm_address`: the VM's static address on that switch.
    pub(crate) vm_address: Ipv4Prefix,
}

/// An IPv4 address with a prefix length, written `192.168.77.1/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ipv4Prefix {
    /// The address.
    pub(crate) address: Ipv4Addr,
    /// The prefix length, 1 to 32. Up to /30 the address is neither the network's first nor its
    /// last.
    pub(crate) prefix_length: u8,
}

impl Ipv4Prefix {
    /// Parses `a.b.c.d/n`, with `n` from 1 to 32.
    fn parse(text: &str) -> Option<Self> {
        let (address, length) = text.split_once('/')?;
        let address = address.parse::<Ipv4Addr>().ok()?;
        if length.is_empty() || !length.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let prefix_length = length.parse::<u8>().ok()?;
        if !(1..=32).contains(&prefix_length) {
            return None;
        }
        let prefix = Self { address, prefix_length };
        // Up to /30 a network has a network and a broadcast address, and neither is a host's.
        let host_bits = u32::from(address) & !prefix.mask();
        if prefix_length <= 30 && (host_bits == 0 || host_bits == !prefix.mask()) {
            return None;
        }
        Some(prefix)
    }

    /// The network mask.
    fn mask(self) -> u32 {
        u32::MAX << (32 - u32::from(self.prefix_length))
    }

    /// The network part of the address.
    fn network(self) -> u32 {
        u32::from(self.address) & self.mask()
    }
}

impl fmt::Display for Ipv4Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix_length)
    }
}

/// Why `xtask.toml` could not be used.
#[derive(Debug)]
pub(crate) enum ConfigError {
    /// The file could not be read.
    Read {
        /// The path that was tried.
        path: PathBuf,
        /// The error from the file system.
        source: std::io::Error,
    },
    /// The file is not valid TOML.
    Syntax {
        /// The parser's message, which gives the line and column.
        message: String,
    },
    /// A section or key the harness needs is absent.
    Missing {
        /// The missing `section` or `section.key`.
        key: String,
    },
    /// A key or section the harness does not know, most likely a misspelling.
    Unknown {
        /// The unknown `section` or `section.key`.
        key: String,
    },
    /// A value has the wrong TOML type.
    WrongType {
        /// The `section` or `section.key`.
        key: String,
        /// What the key should hold.
        expected: &'static str,
    },
    /// A value has the right type but cannot be used.
    Invalid {
        /// The `section.key`, or two keys joined by ` and `.
        key: String,
        /// Why the value cannot be used.
        reason: String,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, source } if source.kind() == std::io::ErrorKind::NotFound => {
                write!(
                    f,
                    "xtask.toml was not found at {}. It belongs at the repository root; \
                     restore it from git (git checkout -- xtask.toml).",
                    path.display()
                )
            }
            Self::Read { path, source } => {
                write!(f, "xtask.toml could not be read at {}: {source}", path.display())
            }
            Self::Syntax { message } => {
                write!(f, "xtask.toml is not valid TOML: {}", message.trim_end())
            }
            Self::Missing { key } => write!(f, "xtask.toml: `{key}` is missing."),
            Self::Unknown { key } => write!(
                f,
                "xtask.toml: `{key}` is not a known setting. Known settings: vm.name, \
                 vm.checkpoint, vm.credential, network.switch, network.host_address, \
                 network.vm_address."
            ),
            Self::WrongType { key, expected } => {
                write!(f, "xtask.toml: `{key}` must be {expected}.")
            }
            Self::Invalid { key, reason } => write!(f, "xtask.toml: `{key}` {reason}."),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// The path of `xtask.toml`: the root of the workspace that contains this xtask.
pub(crate) fn default_path() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir.parent().unwrap_or(manifest_dir).join("xtask.toml")
}

/// Reads and parses `xtask.toml` at `path`.
pub(crate) fn load(path: &Path) -> Result<Config, ConfigError> {
    let text = std::fs::read_to_string(path)
        .map_err(|source| ConfigError::Read { path: path.to_path_buf(), source })?;
    parse(&text)
}

/// Parses the text of `xtask.toml`.
pub(crate) fn parse(text: &str) -> Result<Config, ConfigError> {
    let root = text
        .parse::<toml::Table>()
        .map_err(|error| ConfigError::Syntax { message: error.to_string() })?;

    if let Some(key) = root.keys().find(|key| !["vm", "network"].contains(&key.as_str())) {
        return Err(ConfigError::Unknown { key: key.clone() });
    }

    let vm = section(&root, "vm", &["name", "checkpoint", "credential"])?;
    let network = section(&root, "network", &["switch", "host_address", "vm_address"])?;

    let config = Config {
        vm: VmConfig {
            name: name(vm, "vm", "name")?,
            checkpoint: name(vm, "vm", "checkpoint")?,
            credential: name(vm, "vm", "credential")?,
        },
        network: NetworkConfig {
            switch: name(network, "network", "switch")?,
            host_address: prefix(network, "network", "host_address")?,
            vm_address: prefix(network, "network", "vm_address")?,
        },
    };

    let host = config.network.host_address;
    let guest = config.network.vm_address;
    let both = String::from("network.host_address and network.vm_address");
    if host.address == guest.address {
        return Err(ConfigError::Invalid {
            key: both,
            reason: String::from("must be two different addresses"),
        });
    }
    if host.prefix_length != guest.prefix_length || host.network() != guest.network() {
        return Err(ConfigError::Invalid {
            key: both,
            reason: format!(
                "must be in one network with one prefix length, not {host} and {guest}"
            ),
        });
    }
    Ok(config)
}

/// Returns the table `[name]`, rejecting keys other than `known`.
fn section<'a>(
    root: &'a toml::Table,
    name: &str,
    known: &[&str],
) -> Result<&'a toml::Table, ConfigError> {
    let value = root.get(name).ok_or_else(|| ConfigError::Missing { key: name.to_owned() })?;
    let table = value.as_table().ok_or_else(|| ConfigError::WrongType {
        key: name.to_owned(),
        expected: "a table, written [section]",
    })?;
    if let Some(key) = table.keys().find(|key| !known.contains(&key.as_str())) {
        return Err(ConfigError::Unknown { key: format!("{name}.{key}") });
    }
    Ok(table)
}

/// Returns the string at `section.key`.
fn string<'a>(table: &'a toml::Table, section: &str, key: &str) -> Result<&'a str, ConfigError> {
    let value =
        table.get(key).ok_or_else(|| ConfigError::Missing { key: format!("{section}.{key}") })?;
    value.as_str().ok_or_else(|| ConfigError::WrongType {
        key: format!("{section}.{key}"),
        expected: "a string in double quotes",
    })
}

/// Returns the name at `section.key`: a non-empty string without control characters or
/// surrounding white space, at most [`MAX_NAME_CHARS`] characters long.
fn name(table: &toml::Table, section: &str, key: &str) -> Result<String, ConfigError> {
    let value = string(table, section, key)?;
    let invalid = |reason: &str| ConfigError::Invalid {
        key: format!("{section}.{key}"),
        reason: reason.to_owned(),
    };
    if value.is_empty() {
        return Err(invalid("must not be empty"));
    }
    if value.chars().any(char::is_control) {
        return Err(invalid("must not contain control characters such as a line break"));
    }
    if value.trim() != value {
        return Err(invalid("must not start or end with white space"));
    }
    if value.chars().count() > MAX_NAME_CHARS {
        return Err(invalid("must be at most 100 characters long"));
    }
    // The report prints names in commands for the user to paste, some inside double quotes,
    // where cmd expands `%` and PowerShell expands `$` and backticks and also ends the string at
    // a typographic double quote.
    if let Some(character) = value.chars().find(|c| UNSAFE_IN_COMMANDS.contains(c)) {
        return Err(invalid(&format!(
            "must not contain {character:?}: double quotes (straight or typographic), `$`, \
             backticks and `%` would change a printed command"
        )));
    }
    Ok(value.to_owned())
}

/// Returns the IPv4 address and prefix length at `section.key`.
fn prefix(table: &toml::Table, section: &str, key: &str) -> Result<Ipv4Prefix, ConfigError> {
    let value = string(table, section, key)?;
    Ipv4Prefix::parse(value).ok_or_else(|| ConfigError::Invalid {
        key: format!("{section}.{key}"),
        reason: format!(
            "must be an IPv4 host address with a prefix length from 1 to 32, such as \
             192.168.77.1/24, not {value:?}"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
        [vm]
        name = "win11"
        checkpoint = "clean"
        credential = "badwire-vm"

        [network]
        switch = "badwire-test"
        host_address = "192.168.77.1/24"
        vm_address = "192.168.77.2/24"
    "#;

    fn error_of(text: &str) -> String {
        match parse(text) {
            Ok(config) => panic!("expected an error, got {config:?}"),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    fn the_repository_file_parses() {
        // Only that it parses: the values are the user's to change.
        if let Err(error) = load(&default_path()) {
            panic!("{error}");
        }
    }

    #[test]
    fn a_good_file_parses() {
        let config = parse(GOOD).unwrap();
        assert_eq!(config.network.vm_address.address, Ipv4Addr::new(192, 168, 77, 2));
        assert_eq!(config.network.vm_address.prefix_length, 24);
    }

    #[test]
    fn a_missing_file_says_where_it_belongs() {
        let error = load(Path::new("no/such/dir/xtask.toml")).unwrap_err().to_string();
        assert!(error.contains("was not found"), "{error}");
        assert!(error.contains("repository root"), "{error}");
    }

    #[test]
    fn a_syntax_error_is_reported_as_such() {
        let error = error_of("[vm\nname = 1");
        assert!(error.starts_with("xtask.toml is not valid TOML"), "{error}");
    }

    #[test]
    fn a_missing_section_or_key_is_named() {
        let without_checkpoint = GOOD.replace("checkpoint = \"clean\"", "");
        assert_eq!(error_of(&without_checkpoint), "xtask.toml: `vm.checkpoint` is missing.");
        let without_network = GOOD.split("[network]").next().unwrap();
        assert_eq!(error_of(without_network), "xtask.toml: `network` is missing.");
    }

    #[test]
    fn an_unknown_key_is_named() {
        let error = error_of(&GOOD.replace("checkpoint =", "checkpiont ="));
        assert!(error.starts_with("xtask.toml: `vm.checkpiont` is not a known setting"), "{error}");
        let error = error_of(&format!("{GOOD}\n[extra]\n"));
        assert!(error.starts_with("xtask.toml: `extra` is not a known setting"), "{error}");
    }

    #[test]
    fn a_wrong_type_is_named() {
        let error = error_of(&GOOD.replace("name = \"win11\"", "name = 11"));
        assert_eq!(error, "xtask.toml: `vm.name` must be a string in double quotes.");
        let error = error_of("vm = 1\n[network]\n");
        assert!(error.starts_with("xtask.toml: `vm` must be a table"), "{error}");
    }

    #[test]
    fn unusable_names_are_rejected() {
        let error = error_of(&GOOD.replace("\"clean\"", "\"\""));
        assert_eq!(error, "xtask.toml: `vm.checkpoint` must not be empty.");
        let error = error_of(&GOOD.replace("\"win11\"", "\"win\\n11\""));
        assert!(error.starts_with("xtask.toml: `vm.name` must not contain control"), "{error}");
        let error = error_of(&GOOD.replace("\"badwire-test\"", "\" badwire-test\""));
        assert!(error.contains("`network.switch` must not start or end"), "{error}");
        let long = "x".repeat(101);
        let error = error_of(&GOOD.replace("\"badwire-vm\"", &format!("\"{long}\"")));
        assert!(error.contains("`vm.credential` must be at most 100"), "{error}");
        for bad in [
            "bad\"wire",
            "bad\u{201c}wire",
            "bad\u{201d}wire",
            "bad\u{201e}wire",
            "$env",
            "a`b",
            "%PATH%",
        ] {
            let error = error_of(&GOOD.replace("\"badwire-vm\"", &format!("'{bad}'")));
            assert!(error.starts_with("xtask.toml: `vm.credential` must not contain"), "{error}");
            let error = error_of(&GOOD.replace("\"win11\"", &format!("'{bad}'")));
            assert!(error.starts_with("xtask.toml: `vm.name` must not contain"), "{error}");
        }
    }

    #[test]
    fn bad_addresses_are_rejected_with_the_key() {
        for bad in [
            "192.168.77.1",
            "192.168.77.1/33",
            "192.168.77.1/0",
            "192.168.77/24",
            "x/24",
            "192.168.77.1/+24",
        ] {
            let error = error_of(&GOOD.replace("192.168.77.1/24", bad));
            assert!(
                error.starts_with("xtask.toml: `network.host_address` must be an IPv4"),
                "{error}"
            );
        }
        for bad in ["192.168.77.0/24", "192.168.77.255/24"] {
            let error = error_of(&GOOD.replace("192.168.77.2/24", bad));
            assert!(
                error.starts_with("xtask.toml: `network.vm_address` must be an IPv4 host"),
                "{error}"
            );
        }
        assert!(Ipv4Prefix::parse("10.0.0.0/31").is_some());
        assert!(Ipv4Prefix::parse("10.0.0.0/32").is_some());
        let error = error_of(&GOOD.replace("192.168.77.2/24", "192.168.77.1/24"));
        assert!(error.contains("must be two different addresses"), "{error}");
        let error = error_of(&GOOD.replace("192.168.77.2/24", "192.168.78.2/24"));
        assert!(error.contains("must be in one network"), "{error}");
        let error = error_of(&GOOD.replace("192.168.77.2/24", "192.168.77.2/16"));
        assert!(error.contains("must be in one network"), "{error}");
    }
}
