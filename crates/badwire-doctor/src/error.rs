// SPDX-License-Identifier: MIT OR Apache-2.0
//! Why a query of the host failed, or why its answer could not be read.
//!
//! Each type holds what the checks need to word their message, and its `Display` text is what
//! a report shows. A system error (`std::io::Error`, an exit status, the reason of
//! `serde_json`) is carried as its text, so that every type here can be cloned and compared:
//! the Windows folder is read once and its error handed out again, and the tests give these
//! errors to a fake host as facts.

use std::error::Error;
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use crate::host::architecture::{ARCHITECTURE_VALUE, ENVIRONMENT_KEY};
use crate::host::command::CURRENT_VERSION;

/// Why a value under `HKEY_LOCAL_MACHINE` could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    /// The key exists, as far as is known, and could not be opened.
    Open {
        /// The key, below `HKLM`.
        key: String,
        /// The system's reason.
        error: String,
    },
    /// The value is of another type than `REG_SZ`.
    NotText {
        /// The key, below `HKLM`.
        key: String,
        /// The value's name.
        value: String,
        /// The type it has, as `winreg` names it, such as `REG_DWORD`.
        found: String,
    },
    /// The value could not be read.
    Read {
        /// The key, below `HKLM`.
        key: String,
        /// The value's name.
        value: String,
        /// The system's reason.
        error: String,
    },
    /// There is no registry outside Windows.
    NotWindows,
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open { key, error } => write!(f, "HKLM\\{key} could not be opened: {error}"),
            Self::NotText { key, value, found } => {
                write!(f, "HKLM\\{key} holds {value} as {found}, not REG_SZ")
            }
            Self::Read { key, value, error } => {
                write!(f, "{value} in HKLM\\{key} could not be read: {error}")
            }
            Self::NotWindows => f.write_str("the registry exists on Windows only"),
        }
    }
}

impl Error for RegistryError {}

/// Why a program was not run to its end, or why its output was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandError {
    /// `SystemRoot` in the registry is not an absolute drive path to a folder named `Windows`,
    /// so no program is run from below it.
    WindowsFolder(
        /// The text of `SystemRoot`.
        String,
    ),
    /// The registry holds no `SystemRoot`.
    NoSystemRoot,
    /// `SystemRoot` could not be read from the registry.
    Registry(RegistryError),
    /// The program could not be started.
    Start {
        /// The program's path.
        path: PathBuf,
        /// The system's reason.
        error: String,
    },
    /// The thread that reads the program's output could not be started. The program was
    /// killed.
    Reader {
        /// The program's file name.
        program: String,
        /// The system's reason.
        error: String,
        /// Why the program could not be killed, if it could not.
        kill: Option<String>,
    },
    /// The program did not exit within its time limit and was killed.
    TimedOut {
        /// The program's file name.
        program: String,
        /// The time limit.
        limit: Duration,
        /// Why the program could not be killed, if it could not.
        kill: Option<String>,
    },
    /// Waiting for the program failed. The program was killed.
    Wait {
        /// The program's file name.
        program: String,
        /// The system's reason.
        error: String,
        /// Why the program could not be killed, if it could not.
        kill: Option<String>,
    },
    /// The program exited, and its output could not be read.
    Output {
        /// The program's file name.
        program: String,
        /// The system's reason; `None` when the reader ended without one.
        error: Option<String>,
    },
    /// The program exited, and its output did not end in time: a process it started may still
    /// hold the pipe open.
    OutputTimedOut {
        /// The program's file name.
        program: String,
        /// How long the output was waited for, from the start of the program.
        limit: Duration,
    },
}

/// The end of a message about a program that was killed: empty when the kill worked.
fn killed(kill: Option<&String>) -> String {
    kill.map_or_else(String::new, |error| format!("; it could not be stopped: {error}"))
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WindowsFolder(text) => {
                write!(f, "the Windows folder {text:?} is not an absolute path to Windows")
            }
            Self::NoSystemRoot => write!(
                f,
                "HKLM\\{CURRENT_VERSION} holds no SystemRoot: the Windows folder is unknown"
            ),
            Self::Registry(why) => write!(f, "the Windows folder is unknown: {why}"),
            Self::Start { path, error } => {
                write!(f, "could not start {}: {error}", path.display())
            }
            Self::Reader { program, error, kill } => write!(
                f,
                "could not start a thread to read the output of {program}: {error}{}",
                killed(kill.as_ref())
            ),
            Self::TimedOut { program, limit, kill } => write!(
                f,
                "{program} gave no answer within {} s{}",
                limit.as_secs(),
                killed(kill.as_ref())
            ),
            Self::Wait { program, error, kill } => {
                write!(f, "waiting for {program}: {error}{}", killed(kill.as_ref()))
            }
            Self::Output { program, error: Some(why) } => {
                write!(f, "the output of {program} could not be read: {why}")
            }
            Self::Output { program, error: None } => {
                write!(f, "the output of {program} could not be read")
            }
            Self::OutputTimedOut { program, limit } => write!(
                f,
                "{program} exited, but its output did not end within {} s",
                limit.as_secs()
            ),
        }
    }
}

impl Error for CommandError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Registry(why) => Some(why),
            _ => None,
        }
    }
}

/// Why it could not be read whether the process runs elevated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevationError {
    /// Elevation is read on Windows only.
    NotWindows,
    /// `whoami.exe` could not be run to its end.
    Command(CommandError),
    /// `whoami /groups` exited with a failure.
    Exit(
        /// Its exit status, as the standard library words it.
        String,
    ),
    /// `whoami` listed an integrity SID whose last part is not a number.
    Sid(
        /// The SID as listed.
        String,
    ),
    /// `whoami /groups` listed no integrity level.
    NoLevel,
    /// `whoami /groups` listed more than one integrity level.
    Levels(
        /// How many.
        usize,
    ),
}

impl fmt::Display for ElevationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotWindows => f.write_str("elevation is read on Windows only"),
            Self::Command(why) => why.fmt(f),
            Self::Exit(status) => write!(f, "whoami /groups exited with {status}"),
            Self::Sid(field) => write!(f, "whoami listed the integrity SID {field:?}"),
            Self::NoLevel => f.write_str("whoami /groups listed no integrity level (S-1-16-*)"),
            Self::Levels(count) => write!(f, "whoami /groups listed {count} integrity levels"),
        }
    }
}

impl Error for ElevationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Command(why) => Some(why),
            _ => None,
        }
    }
}

impl From<CommandError> for ElevationError {
    fn from(why: CommandError) -> Self {
        Self::Command(why)
    }
}

/// Why the machine's native architecture could not be read from the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchitectureError {
    /// The value is empty.
    Empty,
    /// The key of the machine's environment does not exist.
    NoKey,
    /// The key holds no `PROCESSOR_ARCHITECTURE`.
    NoValue,
    /// The value could not be read.
    Registry(RegistryError),
}

impl fmt::Display for ArchitectureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "{ARCHITECTURE_VALUE} in HKLM\\{ENVIRONMENT_KEY} is empty"),
            Self::NoKey => write!(f, "HKLM\\{ENVIRONMENT_KEY} does not exist"),
            Self::NoValue => write!(f, "HKLM\\{ENVIRONMENT_KEY} holds no {ARCHITECTURE_VALUE}"),
            Self::Registry(why) => why.fmt(f),
        }
    }
}

impl Error for ArchitectureError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Registry(why) => Some(why),
            _ => None,
        }
    }
}

/// Why the folder of the running program, or a file in it, could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileError {
    /// The path of the running program could not be read.
    Program(
        /// The system's reason.
        String,
    ),
    /// The path of the running program has no folder.
    NoFolder(
        /// The program's path.
        PathBuf,
    ),
    /// The system could not say what a folder's path leads to.
    Resolve {
        /// The folder.
        folder: PathBuf,
        /// The system's reason.
        error: String,
    },
    /// The file could not be opened or read to its end.
    Read(
        /// The system's reason.
        String,
    ),
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Program(error) | Self::Read(error) => f.write_str(error),
            Self::NoFolder(program) => write!(f, "{} has no folder", program.display()),
            Self::Resolve { folder, error } => {
                write!(f, "the system could not resolve {}: {error}", folder.display())
            }
        }
    }
}

impl Error for FileError {}

/// Why the list of policies that `CiTool.exe -lp -json` printed could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// The output is not JSON.
    NotJson(
        /// The parser's reason.
        String,
    ),
    /// The output has no `Policies` list.
    NoPolicies,
    /// No policy in the list has a `PolicyID`.
    NoPolicyId,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotJson(error) => write!(f, "the output of CiTool.exe is not JSON: {error}"),
            Self::NoPolicies => f.write_str("the output of CiTool.exe has no Policies list"),
            Self::NoPolicyId => f.write_str(
                "the Policies list of CiTool.exe holds no policy with a PolicyID, so the mode \
                 cannot be read",
            ),
        }
    }
}

impl Error for PolicyError {}

/// Why the events of a log could not be read: the query could not be made or run, or its
/// answer is not the document it prints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventLogError {
    /// The log's name holds a character that is not written into the script.
    LogName(
        /// The name.
        String,
    ),
    /// No event ID was asked for.
    NoEventId,
    /// `powershell.exe` could not be run to its end.
    Command(CommandError),
    /// `powershell.exe` exited with a failure.
    Exit(
        /// Its exit status, as the standard library words it.
        String,
    ),
    /// The answer is not JSON.
    NotJson(
        /// The parser's reason.
        String,
    ),
    /// The answer has no `status`.
    NoStatus,
    /// The answer has no `events` list.
    NoEvents,
    /// An event has no numeric `id`.
    EventId,
    /// An event has no `time`.
    EventTime,
    /// An event's `data` is not an object.
    EventData,
}

impl fmt::Display for EventLogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LogName(log) => {
                write!(f, "the log name {log:?} holds a character that is not passed to PowerShell")
            }
            Self::NoEventId => f.write_str("no event ID was given"),
            Self::Command(why) => why.fmt(f),
            Self::Exit(status) => write!(f, "powershell.exe exited with {status}"),
            Self::NotJson(error) => {
                write!(f, "the answer of the event log query is not JSON: {error}")
            }
            Self::NoStatus => f.write_str("the answer of the event log query has no status"),
            Self::NoEvents => f.write_str("the answer of the event log query has no events list"),
            Self::EventId => f.write_str("an event has no numeric id"),
            Self::EventTime => f.write_str("an event has no time"),
            Self::EventData => f.write_str("an event's data is not an object"),
        }
    }
}

impl Error for EventLogError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Command(why) => Some(why),
            _ => None,
        }
    }
}

impl From<CommandError> for EventLogError {
    fn from(why: CommandError) -> Self {
        Self::Command(why)
    }
}

/// The report could not be written as JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    /// The reason `serde_json` gave.
    pub reason: String,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl Error for JsonError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// The messages are part of what a report shows: they keep their wording.
    #[test]
    fn each_error_words_its_message() {
        let open = RegistryError::Open { key: String::from("K"), error: String::from("denied") };
        assert_eq!(open.to_string(), "HKLM\\K could not be opened: denied");
        let not_text = RegistryError::NotText {
            key: String::from("K"),
            value: String::from("V"),
            found: String::from("REG_DWORD"),
        };
        assert_eq!(not_text.to_string(), "HKLM\\K holds V as REG_DWORD, not REG_SZ");
        let read = RegistryError::Read {
            key: String::from("K"),
            value: String::from("V"),
            error: String::from("denied"),
        };
        assert_eq!(read.to_string(), "V in HKLM\\K could not be read: denied");

        let timed_out = |kill: Option<&str>| CommandError::TimedOut {
            program: String::from("sc.exe"),
            limit: Duration::from_secs(10),
            kill: kill.map(str::to_owned),
        };
        assert_eq!(timed_out(None).to_string(), "sc.exe gave no answer within 10 s");
        assert_eq!(
            timed_out(Some("access is denied")).to_string(),
            "sc.exe gave no answer within 10 s; it could not be stopped: access is denied"
        );
        assert_eq!(
            CommandError::WindowsFolder(String::from("C:\\Temp")).to_string(),
            "the Windows folder \"C:\\\\Temp\" is not an absolute path to Windows"
        );
        assert_eq!(
            CommandError::Registry(open.clone()).to_string(),
            "the Windows folder is unknown: HKLM\\K could not be opened: denied"
        );
        assert_eq!(
            CommandError::NoSystemRoot.to_string(),
            "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion holds no SystemRoot: the \
             Windows folder is unknown"
        );
        let output = |error: Option<&str>| CommandError::Output {
            program: String::from("x.exe"),
            error: error.map(str::to_owned),
        };
        assert_eq!(output(None).to_string(), "the output of x.exe could not be read");
        assert_eq!(
            output(Some("the pipe broke")).to_string(),
            "the output of x.exe could not be read: the pipe broke"
        );

        // An error that wraps another shows the inner one's text, and names it as its source.
        let wrapped = ElevationError::from(timed_out(None));
        assert_eq!(wrapped.to_string(), "sc.exe gave no answer within 10 s");
        assert!(wrapped.source().is_some());
        assert!(ElevationError::NoLevel.source().is_none());
        assert_eq!(
            ElevationError::Levels(2).to_string(),
            "whoami /groups listed 2 integrity levels"
        );
        assert_eq!(
            ArchitectureError::NoValue.to_string(),
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment holds no \
             PROCESSOR_ARCHITECTURE"
        );
        assert_eq!(
            ArchitectureError::Registry(open).to_string(),
            "HKLM\\K could not be opened: denied"
        );
        assert_eq!(
            FileError::NoFolder(PathBuf::from("badwire.exe")).to_string(),
            "badwire.exe has no folder"
        );
        assert_eq!(
            FileError::Resolve { folder: PathBuf::from("X:\\bin"), error: String::from("gone") }
                .to_string(),
            "the system could not resolve X:\\bin: gone"
        );
        assert_eq!(
            PolicyError::NoPolicies.to_string(),
            "the output of CiTool.exe has no Policies list"
        );
        assert_eq!(EventLogError::EventTime.to_string(), "an event has no time");
        assert_eq!(JsonError { reason: String::from("why") }.to_string(), "why");
    }
}
