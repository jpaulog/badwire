// SPDX-License-Identifier: MIT OR Apache-2.0
//! The command line.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

/// The help text.
pub(crate) const USAGE: &str = "\
driver-probe: does the WinDivert driver in a folder load on this machine?

USAGE:
    driver-probe [--pretty] <FOLDER>
    driver-probe --help
    driver-probe --version

<FOLDER> holds the 64-bit WinDivert.dll and WinDivert64.sys of one official WinDivert 2.2
release, such as the x64 folder of WinDivert-2.2.2-A.zip. It must be on a drive letter (C:\\...)
and at most 242 UTF-16 units long, because WinDivert.dll builds the driver's path in a
260-character buffer. Use a local fixed disk: the probe does not check the drive type, and the
service manager, running as SYSTEM, cannot see a mapped network drive.

The probe hashes both files and reads their Authenticode signatures. If a WinDivert service is
already registered it stops there, because WinDivertOpen would use that service's driver and
the result would say nothing about the files in <FOLDER>. Otherwise it loads WinDivert.dll,
opens one handle on the NETWORK layer with the filter \"false\" and the SNIFF flag, reads the
driver version and closes the handle. Opening the handle installs and starts the WinDivert
driver, which stays loaded until it is stopped or the machine restarts. Run the probe only
inside the test VM, as Administrator, through run-matrix.ps1.

OUTPUT:
    One JSON document on stdout, in ASCII, with schema_version 1. --pretty indents it.

EXIT CODES:
    0  the open was attempted; `outcome` is opened or open_failed
    1  the open could not be attempted; `outcome` is not_attempted or load_failed
    2  usage error
";

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Command {
    /// Print [`USAGE`].
    Help,
    /// Print the version.
    Version,
    /// Probe the WinDivert files in `folder`.
    Probe {
        /// The folder with `WinDivert.dll` and `WinDivert64.sys`.
        folder: PathBuf,
        /// Indent the JSON.
        pretty: bool,
    },
}

/// Parses the arguments after the program name.
pub(crate) fn parse(args: &[OsString]) -> Result<Command, String> {
    let mut pretty = false;
    let mut folder: Option<&OsStr> = None;
    let mut options_ended = false;
    for arg in args {
        let text = arg.to_str();
        if !options_ended {
            match text {
                Some("--help" | "-h") => return Ok(Command::Help),
                Some("--version" | "-V") => return Ok(Command::Version),
                Some("--pretty") => {
                    pretty = true;
                    continue;
                }
                Some("--") => {
                    options_ended = true;
                    continue;
                }
                Some(option) if option.starts_with('-') && option.len() > 1 => {
                    return Err(format!("unknown option {option}"));
                }
                _ => {}
            }
        }
        if folder.is_some() {
            return Err("give exactly one folder".to_owned());
        }
        if arg.is_empty() {
            return Err("the folder must not be empty".to_owned());
        }
        folder = Some(arg.as_os_str());
    }
    let folder = folder.ok_or_else(|| "give the folder that holds WinDivert.dll".to_owned())?;
    Ok(Command::Probe { folder: PathBuf::from(folder), pretty })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn a_folder_is_probed() {
        assert_eq!(
            parse(&args(&[r"C:\v\x64"])),
            Ok(Command::Probe { folder: PathBuf::from(r"C:\v\x64"), pretty: false })
        );
        assert_eq!(
            parse(&args(&["--pretty", r"C:\v\x64"])),
            Ok(Command::Probe { folder: PathBuf::from(r"C:\v\x64"), pretty: true })
        );
        assert_eq!(
            parse(&args(&[r"C:\v\x64", "--pretty"])),
            Ok(Command::Probe { folder: PathBuf::from(r"C:\v\x64"), pretty: true })
        );
    }

    #[test]
    fn help_and_version_win_over_everything_else() {
        assert_eq!(parse(&args(&["--help"])), Ok(Command::Help));
        assert_eq!(parse(&args(&["-h", "x"])), Ok(Command::Help));
        assert_eq!(parse(&args(&["x", "--version"])), Ok(Command::Version));
        assert_eq!(parse(&args(&["-V"])), Ok(Command::Version));
    }

    #[test]
    fn a_double_dash_ends_the_options() {
        assert_eq!(
            parse(&args(&["--", "-odd-folder"])),
            Ok(Command::Probe { folder: PathBuf::from("-odd-folder"), pretty: false })
        );
        assert_eq!(
            parse(&args(&["--", "--help"])),
            Ok(Command::Probe { folder: PathBuf::from("--help"), pretty: false })
        );
    }

    #[test]
    fn usage_errors() {
        assert!(parse(&args(&[])).unwrap_err().contains("folder"));
        assert!(parse(&args(&["--pretty"])).unwrap_err().contains("folder"));
        assert!(parse(&args(&["a", "b"])).unwrap_err().contains("exactly one"));
        assert!(parse(&args(&["--filter", "x"])).unwrap_err().contains("--filter"));
        assert!(parse(&args(&[""])).unwrap_err().contains("empty"));
    }

    #[test]
    fn a_lone_dash_is_a_folder_name() {
        assert_eq!(
            parse(&args(&["-"])),
            Ok(Command::Probe { folder: PathBuf::from("-"), pretty: false })
        );
    }
}
