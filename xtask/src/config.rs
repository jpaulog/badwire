// SPDX-License-Identifier: MIT OR Apache-2.0
//! The harness settings in `xtask.toml` at the repository root (specification, section 12).
//!
//! The file names the test VM, its checkpoint, the internal switch, the static addresses of
//! the test network and the name of the credential in Windows Credential Manager. It holds no
//! secrets. Every error names the key it is about, as `section.key`.
//!
//! The `[windivert]` table is optional: it names the WinDivert archive that a run with a test
//! that loads a driver copies into the VM, and the archive's SHA-256. Only such a run needs it.
//! Under it, `[windivert.variants."<name>"]` tables name the other official archives, each
//! with its own `archive` and `sha256`: what `vm-test --variant <name>` loads instead, in a
//! variant run of T-DRV-1 (specification, section 12).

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
    /// The `[windivert]` section, if the file has one.
    pub(crate) windivert: Option<WindivertConfig>,
}

/// The `[windivert]` section of `xtask.toml`: the payload of the tests that load a driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WindivertConfig {
    /// `windivert.archive`: the official WinDivert release archive, still zipped. A relative
    /// path is relative to the repository root. The harness never unpacks it on the host.
    pub(crate) archive: PathBuf,
    /// `windivert.sha256`: the archive's SHA-256, 64 lower-case hexadecimal digits.
    pub(crate) sha256: String,
    /// `windivert.variants`: the other official archives, for variant runs, in the order of
    /// their names. Empty when the file names none.
    pub(crate) variants: Vec<VariantConfig>,
}

impl WindivertConfig {
    /// The variant named `name`, exactly as `xtask.toml` spells it.
    pub(crate) fn variant(&self, name: &str) -> Option<&VariantConfig> {
        self.variants.iter().find(|variant| variant.name == name)
    }
}

/// One `[windivert.variants."<name>"]` table of `xtask.toml`: an official WinDivert archive
/// that is not the one badwire ships, for a variant run of T-DRV-1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VariantConfig {
    /// The table's name: the archive's file name without `.zip`, such as `WinDivert-2.2.1-A`.
    pub(crate) name: String,
    /// `archive`: the zipped archive, as `windivert.archive` is given.
    pub(crate) archive: PathBuf,
    /// `sha256`: the archive's SHA-256, 64 lower-case hexadecimal digits.
    pub(crate) sha256: String,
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
                 network.vm_address, windivert.archive, windivert.sha256, \
                 windivert.variants.\"<name>\".archive, windivert.variants.\"<name>\".sha256."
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

    if let Some(key) =
        root.keys().find(|key| !["vm", "network", "windivert"].contains(&key.as_str()))
    {
        return Err(ConfigError::Unknown { key: key.clone() });
    }

    let vm = section(&root, "vm", &["name", "checkpoint", "credential"])?;
    let network = section(&root, "network", &["switch", "host_address", "vm_address"])?;
    let windivert = if root.contains_key("windivert") {
        let table = section(&root, "windivert", &["archive", "sha256", "variants"])?;
        Some(WindivertConfig {
            archive: archive(table, "windivert")?,
            sha256: sha256(table, "windivert")?,
            variants: variants(table)?,
        })
    } else {
        None
    };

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
        windivert,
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

/// Returns the tables under `windivert.variants`, one per variant. Each is named after its
/// archive, the file name without `.zip`, and holds `archive` and `sha256` and nothing else.
fn variants(windivert: &toml::Table) -> Result<Vec<VariantConfig>, ConfigError> {
    let Some(value) = windivert.get("variants") else {
        return Ok(Vec::new());
    };
    let table = value.as_table().ok_or_else(|| ConfigError::WrongType {
        key: String::from("windivert.variants"),
        expected: "a table of tables, each written [windivert.variants.\"<archive name>\"]",
    })?;
    let mut found = Vec::new();
    for (name, value) in table {
        // The name goes into messages, into `summary.json` and beside the archive's file
        // name: it takes the characters an archive's file name may hold.
        let plain = !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if !plain {
            return Err(ConfigError::Invalid {
                key: String::from("windivert.variants"),
                reason: format!(
                    "holds the name {name:?}, and a variant is named after its archive: only \
                     ASCII letters, digits, `.`, `_` and `-`, such as WinDivert-2.2.1-A"
                ),
            });
        }
        // As TOML spells the table: the name holds dots, so it is quoted.
        let section = format!("windivert.variants.\"{name}\"");
        let entry = value.as_table().ok_or_else(|| ConfigError::WrongType {
            key: section.clone(),
            expected: "a table, written [windivert.variants.\"<archive name>\"]",
        })?;
        if let Some(key) = entry.keys().find(|key| !["archive", "sha256"].contains(&key.as_str())) {
            return Err(ConfigError::Unknown { key: format!("{section}.{key}") });
        }
        let archive = archive(entry, &section)?;
        // A variant named after another archive than the one it loads would be reported
        // under the wrong name.
        let file_name = archive.file_name().and_then(|file| file.to_str()).unwrap_or_default();
        if !file_name.eq_ignore_ascii_case(&format!("{name}.zip")) {
            return Err(ConfigError::Invalid {
                key: format!("{section}.archive"),
                reason: format!(
                    "must be the path of {name}.zip, since a variant is named after its \
                     archive, not of {file_name}"
                ),
            });
        }
        found.push(VariantConfig { name: name.clone(), archive, sha256: sha256(entry, &section)? });
    }
    found.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(found)
}

/// Returns `<section>.archive`: the path of a `.zip` file. Its file name may hold only ASCII
/// letters, digits, `.`, `_` and `-`: the file keeps that name in the guest, where it is part
/// of paths the harness passes on.
fn archive(table: &toml::Table, section: &str) -> Result<PathBuf, ConfigError> {
    let value = string(table, section, "archive")?;
    let invalid = |reason: &str| ConfigError::Invalid {
        key: format!("{section}.archive"),
        reason: reason.to_owned(),
    };
    if value.is_empty() {
        return Err(invalid("must not be empty"));
    }
    if value.chars().any(char::is_control) {
        return Err(invalid("must not contain control characters such as a line break"));
    }
    let path = PathBuf::from(value);
    let file_name = path.file_name().and_then(|name| name.to_str()).unwrap_or_default();
    let plain = !file_name.is_empty()
        && file_name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !plain || !file_name.to_ascii_lowercase().ends_with(".zip") || file_name.len() <= 4 {
        return Err(invalid(
            "must be the path of a .zip file whose name holds only ASCII letters, digits, `.`, \
             `_` and `-`, such as spikes/driver-probe/variants/WinDivert-2.2.2-A.zip",
        ));
    }
    Ok(path)
}

/// Returns `<section>.sha256` in lower case: 64 hexadecimal digits.
fn sha256(table: &toml::Table, section: &str) -> Result<String, ConfigError> {
    let value = string(table, section, "sha256")?;
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ConfigError::Invalid {
            key: format!("{section}.sha256"),
            reason: String::from("must be a SHA-256 hash: 64 hexadecimal digits"),
        });
    }
    Ok(value.to_ascii_lowercase())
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

    const WINDIVERT: &str = r#"
        [windivert]
        archive = "spikes/driver-probe/variants/WinDivert-2.2.2-A.zip"
        sha256 = "63CB41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15"
    "#;

    #[test]
    fn the_windivert_table_is_optional_and_its_hash_is_read_in_lower_case() {
        assert_eq!(parse(GOOD).unwrap().windivert, None);
        let config = parse(&format!("{GOOD}{WINDIVERT}")).unwrap();
        assert_eq!(
            config.windivert,
            Some(WindivertConfig {
                archive: PathBuf::from("spikes/driver-probe/variants/WinDivert-2.2.2-A.zip"),
                sha256: String::from(
                    "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15"
                ),
                variants: Vec::new(),
            })
        );
    }

    /// Two variants, written out of order, the second with an absolute path and capitals.
    fn with_variants() -> String {
        let absolute = if cfg!(windows) { "C:\\payload" } else { "/payload" };
        let separator = if cfg!(windows) { "\\" } else { "/" };
        format!(
            r#"{GOOD}{WINDIVERT}
        [windivert.variants."WinDivert-2.2.1-A"]
        archive = "spikes/driver-probe/variants/WinDivert-2.2.1-A.zip"
        sha256 = "CF78031e9de3948e65a7d1ef197dbc3c9d4d67c5ac6a220f3b8a1c540b5e5dfd"

        [windivert.variants."WinDivert-2.2.0-B"]
        archive = '{absolute}{separator}windivert-2.2.0-b.ZIP'
        sha256 = "9314cc87a362476e71f0818399fea57d05fd75ab33019962ed909cc5919a234c"
        "#
        )
    }

    #[test]
    fn the_variants_are_read_by_name_each_with_its_archive_and_hash() {
        assert!(
            parse(&format!("{GOOD}{WINDIVERT}")).unwrap().windivert.unwrap().variants.is_empty()
        );
        let windivert = parse(&with_variants()).unwrap().windivert.unwrap();
        // The archive badwire ships is still the table's own.
        assert_eq!(
            windivert.archive,
            PathBuf::from("spikes/driver-probe/variants/WinDivert-2.2.2-A.zip")
        );
        let names: Vec<&str> = windivert.variants.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(names, ["WinDivert-2.2.0-B", "WinDivert-2.2.1-A"]);
        let variant = windivert.variant("WinDivert-2.2.1-A").unwrap();
        assert_eq!(
            variant.archive,
            PathBuf::from("spikes/driver-probe/variants/WinDivert-2.2.1-A.zip")
        );
        assert_eq!(
            variant.sha256,
            "cf78031e9de3948e65a7d1ef197dbc3c9d4d67c5ac6a220f3b8a1c540b5e5dfd"
        );
        // The file name may differ from the name in the case of its letters only.
        let other = windivert.variant("WinDivert-2.2.0-B").unwrap();
        assert!(other.archive.is_absolute(), "{}", other.archive.display());
        // A name is taken as it is spelled, and the shipped archive is no variant.
        assert_eq!(windivert.variant("windivert-2.2.1-a"), None);
        assert_eq!(windivert.variant("WinDivert-2.2.2-A"), None);
        assert_eq!(windivert.variant(""), None);
    }

    #[test]
    fn a_variant_table_must_be_complete_well_formed_and_named_after_its_archive() {
        let zeros = "0".repeat(64);
        let variant = |name: &str, body: &str| {
            format!("{GOOD}{WINDIVERT}\n[windivert.variants.\"{name}\"]\n{body}\n")
        };
        let error = error_of(&variant("V-1", "archive = \"x/V-1.zip\""));
        assert_eq!(error, "xtask.toml: `windivert.variants.\"V-1\".sha256` is missing.");
        let error = error_of(&variant("V-1", &format!("sha256 = \"{zeros}\"")));
        assert_eq!(error, "xtask.toml: `windivert.variants.\"V-1\".archive` is missing.");
        // An unknown key is refused in a variant's table as in every other.
        let body = format!("archive = \"x/V-1.zip\"\nsha256 = \"{zeros}\"\nurl = \"x\"");
        let error = error_of(&variant("V-1", &body));
        assert!(
            error
                .starts_with("xtask.toml: `windivert.variants.\"V-1\".url` is not a known setting"),
            "{error}"
        );
        assert!(error.contains("windivert.variants.\"<name>\".archive"), "{error}");
        let body = "archive = \"x/V-1.zip\"\nsha256 = \"63cb\"";
        assert_eq!(
            error_of(&variant("V-1", body)),
            "xtask.toml: `windivert.variants.\"V-1\".sha256` must be a SHA-256 hash: 64 hexadecimal \
             digits."
        );
        let body = format!("archive = \"x/a b.zip\"\nsha256 = \"{zeros}\"");
        let error = error_of(&variant("V-1", &body));
        assert!(
            error.starts_with(
                "xtask.toml: `windivert.variants.\"V-1\".archive` must be the path of a"
            ),
            "{error}"
        );
        // The name is the archive's file name without `.zip`.
        let body = format!("archive = \"x/WinDivert-2.2.0-A.zip\"\nsha256 = \"{zeros}\"");
        assert_eq!(
            error_of(&variant("WinDivert-2.2.0-B", &body)),
            "xtask.toml: `windivert.variants.\"WinDivert-2.2.0-B\".archive` must be the path of \
             WinDivert-2.2.0-B.zip, since a variant is named after its archive, not of \
             WinDivert-2.2.0-A.zip."
        );
        for bad in ["", "a b", "it's", "a/b", "é"] {
            let body = format!("archive = \"x/V-1.zip\"\nsha256 = \"{zeros}\"");
            let error = error_of(&variant(bad, &body));
            assert!(
                error.starts_with("xtask.toml: `windivert.variants` holds the name "),
                "{bad}: {error}"
            );
        }
        // Not tables.
        let text = format!("{GOOD}{WINDIVERT}        variants = \"WinDivert-2.2.1-A\"\n");
        assert!(
            error_of(&text).starts_with("xtask.toml: `windivert.variants` must be a table of"),
            "{}",
            error_of(&text)
        );
        let text = format!("{GOOD}{WINDIVERT}\n[windivert.variants]\nV-1 = \"x/V-1.zip\"\n");
        assert!(
            error_of(&text).starts_with("xtask.toml: `windivert.variants.\"V-1\"` must be a table"),
            "{}",
            error_of(&text)
        );
        // Variants alone do not make a [windivert] table: the shipped archive is still asked for.
        let text = format!(
            "{GOOD}\n[windivert.variants.\"V-1\"]\narchive = \"x/V-1.zip\"\nsha256 = \"{zeros}\"\n"
        );
        assert_eq!(error_of(&text), "xtask.toml: `windivert.archive` is missing.");
    }

    /// The four official archives that are not the one badwire ships, with the SHA-256 of
    /// each (`docs/findings/driver-policy.md`, "Provenance of the downloaded archive").
    const OTHER_ARCHIVES: [(&str, &str); 4] = [
        ("WinDivert-2.2.0-A", "2a7630aac0914746fbc565ac862fa096e3e54233883ac52d17c83107496b7a7f"),
        ("WinDivert-2.2.0-B", "9314cc87a362476e71f0818399fea57d05fd75ab33019962ed909cc5919a234c"),
        ("WinDivert-2.2.0-C", "bb66d1a8fa068c91fd9ec0710288da882464552e211fa8f903c8f0185880f915"),
        ("WinDivert-2.2.1-A", "cf78031e9de3948e65a7d1ef197dbc3c9d4d67c5ac6a220f3b8a1c540b5e5dfd"),
    ];

    #[test]
    fn the_repository_file_names_exactly_the_four_other_official_archives() {
        let windivert = load(&default_path()).unwrap().windivert.unwrap();
        let found: Vec<(&str, &str)> = windivert
            .variants
            .iter()
            .map(|variant| (variant.name.as_str(), variant.sha256.as_str()))
            .collect();
        assert_eq!(found, OTHER_ARCHIVES);
        for variant in &windivert.variants {
            // Beside the shipped archive, in the folder git ignores.
            let expected =
                PathBuf::from("spikes/driver-probe/variants").join(format!("{}.zip", variant.name));
            assert_eq!(variant.archive, expected);
            assert_ne!(variant.sha256, windivert.sha256);
        }
        // The shipped archive is unchanged.
        assert_eq!(
            windivert.archive,
            PathBuf::from("spikes/driver-probe/variants/WinDivert-2.2.2-A.zip")
        );
        assert_eq!(
            windivert.sha256,
            "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15"
        );
    }

    #[test]
    fn the_variants_are_the_releases_the_binding_knows_and_does_not_accept_by_default() {
        use badwire_divert::windivert::{DEFAULT_PINS, KNOWN_RELEASES};

        // The mapping the harness judges a variant run's evidence with.
        use crate::vm_test::variant_release as release_name;
        assert_eq!(release_name("WinDivert-2.2.1-A"), "WinDivert 2.2.1-A x64");
        assert_eq!(release_name("WinDivert-2.2.0-B"), "WinDivert 2.2.0-B x64");

        // The archive hashes live in xtask.toml and the file hashes in `pin.rs`; the names tie
        // the two tables together, one to one.
        let windivert = load(&default_path()).unwrap().windivert.unwrap();
        let mut variants: Vec<String> =
            windivert.variants.iter().map(|variant| release_name(&variant.name)).collect();
        variants.sort();
        let mut known: Vec<String> = KNOWN_RELEASES
            .iter()
            .filter(|pins| !DEFAULT_PINS.contains(pins))
            .map(|pins| pins.name.to_owned())
            .collect();
        known.sort();
        assert_eq!(variants, known);
        assert_eq!(known.len(), 4);
        // And the archive of the [windivert] table itself is the one release that is.
        let shipped = windivert.archive.file_stem().and_then(|stem| stem.to_str()).unwrap();
        let default: Vec<&str> = DEFAULT_PINS.iter().map(|pins| pins.name).collect();
        assert_eq!([release_name(shipped).as_str()], default.as_slice());
    }

    #[test]
    fn the_repository_file_pins_the_windivert_archive() {
        let config = load(&default_path()).unwrap();
        let windivert = config.windivert.expect("xtask.toml has a [windivert] table");
        assert!(windivert.archive.is_relative(), "{}", windivert.archive.display());
        assert_eq!(windivert.sha256.len(), 64);
    }

    #[test]
    fn a_windivert_table_must_be_complete_and_well_formed() {
        let error = error_of(&format!("{GOOD}\n[windivert]\narchive = \"a.zip\"\n"));
        assert_eq!(error, "xtask.toml: `windivert.sha256` is missing.");
        let error = error_of(&format!("{GOOD}\n[windivert]\nsha256 = \"00\"\n"));
        assert_eq!(error, "xtask.toml: `windivert.archive` is missing.");
        let error = error_of(&format!("{GOOD}{WINDIVERT}        url = \"x\"\n"));
        assert!(error.starts_with("xtask.toml: `windivert.url` is not a known setting"), "{error}");
        assert!(error.contains("windivert.archive, windivert.sha256"), "{error}");
        for bad in ["63cb", &"g".repeat(64), &"0".repeat(65), &format!(" {}", "0".repeat(63))] {
            let text = format!("{GOOD}\n[windivert]\narchive = \"a.zip\"\nsha256 = \"{bad}\"\n");
            assert_eq!(
                error_of(&text),
                "xtask.toml: `windivert.sha256` must be a SHA-256 hash: 64 hexadecimal digits."
            );
        }
        for bad in ["", "WinDivert", "x/.zip", "a b.zip", "x/it's.zip", "a&b.zip", "dir/", "é.zip"]
        {
            let text = format!(
                "{GOOD}\n[windivert]\narchive = \"{bad}\"\nsha256 = \"{}\"\n",
                "0".repeat(64)
            );
            let error = error_of(&text);
            assert!(error.starts_with("xtask.toml: `windivert.archive` must"), "{bad}: {error}");
        }
        // An absolute path and an upper-case extension are fine. (A backslash separates folders
        // only on Windows, where the harness runs; elsewhere this file is only parsed.)
        let absolute = if cfg!(windows) {
            "C:\\payload\\WinDivert-2.2.2-A.ZIP"
        } else {
            "/payload/WinDivert-2.2.2-A.ZIP"
        };
        let text = format!(
            "{GOOD}\n[windivert]\narchive = '{absolute}'\nsha256 = \"{}\"\n",
            "0".repeat(64)
        );
        let archive = parse(&text).unwrap().windivert.unwrap().archive;
        assert_eq!(archive, PathBuf::from(absolute));
        assert!(archive.is_absolute());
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
