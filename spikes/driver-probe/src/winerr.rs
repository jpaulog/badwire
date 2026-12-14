// SPDX-License-Identifier: MIT OR Apache-2.0
//! Win32 error codes and HRESULTs as the report shows them: number, symbolic name, the
//! system's message text and, for `WinDivertOpen`, what the WinDivert documentation says the
//! code means.

use serde::Serialize;

/// One error code, described.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ErrorReport {
    /// The code as an unsigned 32-bit value; an HRESULT keeps its bit pattern.
    pub(crate) code: u32,
    /// The code as eight hexadecimal digits, such as `0x000004FB`.
    pub(crate) hex: String,
    /// The symbolic name from the Windows SDK, when the probe knows it.
    pub(crate) name: Option<&'static str>,
    /// The system's message text, in the language of the machine that ran the probe.
    pub(crate) message: String,
    /// What the WinDivert 2.2 documentation says the code means for `WinDivertOpen`.
    pub(crate) windivert_meaning: Option<&'static str>,
}

/// Codes the probe can meet, with their SDK names. The Windows tests check each number against
/// the `windows-sys` constant of the same name.
const NAMES: &[(u32, &str)] = &[
    (0, "ERROR_SUCCESS"),
    (2, "ERROR_FILE_NOT_FOUND"),
    (3, "ERROR_PATH_NOT_FOUND"),
    (5, "ERROR_ACCESS_DENIED"),
    (6, "ERROR_INVALID_HANDLE"),
    (87, "ERROR_INVALID_PARAMETER"),
    (110, "ERROR_OPEN_FAILED"),
    (126, "ERROR_MOD_NOT_FOUND"),
    (127, "ERROR_PROC_NOT_FOUND"),
    (161, "ERROR_BAD_PATHNAME"),
    (193, "ERROR_BAD_EXE_FORMAT"),
    (577, "ERROR_INVALID_IMAGE_HASH"),
    (652, "ERROR_DRIVER_DATABASE_ERROR"),
    (654, "ERROR_DRIVER_FAILED_PRIOR_UNLOAD"),
    (1056, "ERROR_SERVICE_ALREADY_RUNNING"),
    (1058, "ERROR_SERVICE_DISABLED"),
    (1060, "ERROR_SERVICE_DOES_NOT_EXIST"),
    (1072, "ERROR_SERVICE_MARKED_FOR_DELETE"),
    (1114, "ERROR_DLL_INIT_FAILED"),
    (1275, "ERROR_DRIVER_BLOCKED"),
    (1753, "EPT_S_NOT_REGISTERED"),
    (4551, "ERROR_SYSTEM_INTEGRITY_POLICY_VIOLATION"),
    (4552, "ERROR_SYSTEM_INTEGRITY_INVALID_POLICY"),
    (4553, "ERROR_SYSTEM_INTEGRITY_POLICY_NOT_SIGNED"),
    (0x800B_0001, "TRUST_E_PROVIDER_UNKNOWN"),
    (0x800B_0002, "TRUST_E_ACTION_UNKNOWN"),
    (0x800B_0003, "TRUST_E_SUBJECT_FORM_UNKNOWN"),
    (0x800B_0004, "TRUST_E_SUBJECT_NOT_TRUSTED"),
    (0x800B_0100, "TRUST_E_NOSIGNATURE"),
    (0x800B_0101, "CERT_E_EXPIRED"),
    (0x800B_0102, "CERT_E_VALIDITYPERIODNESTING"),
    (0x800B_0106, "CERT_E_PURPOSE"),
    (0x800B_0109, "CERT_E_UNTRUSTEDROOT"),
    (0x800B_010A, "CERT_E_CHAINING"),
    (0x800B_010B, "TRUST_E_FAIL"),
    (0x800B_010C, "CERT_E_REVOKED"),
    (0x800B_010D, "CERT_E_UNTRUSTEDTESTROOT"),
    (0x800B_010E, "CERT_E_REVOCATION_FAILURE"),
    (0x800B_0110, "CERT_E_WRONG_USAGE"),
    (0x800B_0111, "TRUST_E_EXPLICIT_DISTRUST"),
    (0x8009_6001, "TRUST_E_SYSTEM_ERROR"),
    (0x8009_6002, "TRUST_E_NO_SIGNER_CERT"),
    (0x8009_6003, "TRUST_E_COUNTER_SIGNER"),
    (0x8009_6004, "TRUST_E_CERT_SIGNATURE"),
    (0x8009_6005, "TRUST_E_TIME_STAMP"),
    (0x8009_6010, "TRUST_E_BAD_DIGEST"),
    (0x8009_2003, "CRYPT_E_FILE_ERROR"),
    (0x8009_2004, "CRYPT_E_NOT_FOUND"),
    (0x8009_2009, "CRYPT_E_NO_MATCH"),
    (0x8009_200D, "CRYPT_E_BAD_MSG"),
    (0x8009_2026, "CRYPT_E_SECURITY_SETTINGS"),
];

/// The `WinDivertOpen` errors of the WinDivert 2.2 documentation (section 5.4), quoted.
const WINDIVERT_MEANINGS: &[(u32, &str)] = &[
    (2, "The driver files WinDivert32.sys or WinDivert64.sys were not found."),
    (5, "The calling application does not have Administrator privileges."),
    (87, "This indicates an invalid packet filter string, layer, priority, or flags."),
    (577, "The WinDivert32.sys or WinDivert64.sys driver does not have a valid digital signature"),
    (654, "An incompatible version of the WinDivert driver is currently loaded."),
    (
        1060,
        "The handle was opened with the WINDIVERT_FLAG_NO_INSTALL flag and the WinDivert driver \
         is not already installed.",
    ),
    (
        1275,
        "This error occurs for various reasons, including: the WinDivert driver is blocked by \
         security software; or you are using a virtualization environment that does not support \
         drivers.",
    ),
    (1753, "This error occurs when the Base Filtering Engine service has been disabled."),
];

/// The SDK name of `code`, if the probe knows it.
pub(crate) fn name(code: u32) -> Option<&'static str> {
    NAMES.iter().find(|(known, _)| *known == code).map(|(_, name)| *name)
}

/// What the WinDivert documentation says `code` means after `WinDivertOpen`.
pub(crate) fn windivert_meaning(code: u32) -> Option<&'static str> {
    WINDIVERT_MEANINGS.iter().find(|(known, _)| *known == code).map(|(_, meaning)| *meaning)
}

/// `code` as `0x` and eight upper-case hexadecimal digits.
pub(crate) fn hex(code: u32) -> String {
    format!("0x{code:08X}")
}

/// Removes the ` (os error N)` that `std::io::Error` appends to the system's message.
pub(crate) fn strip_os_error_suffix(text: &str, code: i32) -> String {
    let suffix = format!(" (os error {code})");
    text.strip_suffix(&suffix).unwrap_or(text).trim().to_owned()
}

/// The system's message for `code`. On Windows this is `FormatMessageW` through the standard
/// library, so it is in the machine's display language.
pub(crate) fn system_message(code: u32) -> String {
    let code = code.cast_signed();
    let text = std::io::Error::from_raw_os_error(code).to_string();
    strip_os_error_suffix(&text, code)
}

/// Describes an error code that is not a `WinDivertOpen` result.
pub(crate) fn describe(code: u32) -> ErrorReport {
    ErrorReport {
        code,
        hex: hex(code),
        name: name(code),
        message: system_message(code),
        windivert_meaning: None,
    }
}

/// What a failed `WinDivertOpen` with error code 0 means: not a success.
const OPEN_WITHOUT_CODE: &str = "WinDivertOpen failed but left no error code; the code says \
    nothing about why (the probe treats both NULL and INVALID_HANDLE_VALUE as failure).";

/// Describes the error code after `WinDivertOpen` failed.
pub(crate) fn describe_open(code: u32) -> ErrorReport {
    let meaning = if code == 0 { Some(OPEN_WITHOUT_CODE) } else { windivert_meaning(code) };
    ErrorReport { windivert_meaning: meaning, ..describe(code) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_open_without_an_error_code_is_not_called_a_success() {
        let report = describe_open(0);
        assert_eq!(report.windivert_meaning, Some(OPEN_WITHOUT_CODE));
        assert_eq!(describe(0).windivert_meaning, None);
    }

    #[test]
    fn codes_print_as_eight_hex_digits() {
        assert_eq!(hex(1275), "0x000004FB");
        assert_eq!(hex(0x800B_0100), "0x800B0100");
        assert_eq!(hex(0), "0x00000000");
    }

    #[test]
    fn known_codes_have_names() {
        assert_eq!(name(1275), Some("ERROR_DRIVER_BLOCKED"));
        assert_eq!(name(577), Some("ERROR_INVALID_IMAGE_HASH"));
        assert_eq!(name(0x800B_0100), Some("TRUST_E_NOSIGNATURE"));
        assert_eq!(name(0xDEAD_BEEF), None);
    }

    #[test]
    fn every_code_is_listed_once() {
        for (index, (code, _)) in NAMES.iter().enumerate() {
            assert!(
                !NAMES[index + 1..].iter().any(|(other, _)| other == code),
                "{code} listed twice"
            );
        }
    }

    #[test]
    fn every_windivert_meaning_has_a_name() {
        for (code, _) in WINDIVERT_MEANINGS {
            assert!(name(*code).is_some(), "{code}");
        }
    }

    #[test]
    fn only_open_errors_carry_the_windivert_meaning() {
        assert!(describe_open(1275).windivert_meaning.unwrap().contains("blocked"));
        assert_eq!(describe(1275).windivert_meaning, None);
        assert_eq!(describe_open(4551).windivert_meaning, None);
    }

    #[test]
    fn the_os_error_suffix_is_removed() {
        assert_eq!(strip_os_error_suffix("Access is denied. (os error 5)", 5), "Access is denied.");
        assert_eq!(
            strip_os_error_suffix("No signature. (os error -2146762496)", -2_146_762_496),
            "No signature."
        );
        // Another code's suffix is left alone.
        assert_eq!(strip_os_error_suffix("Text (os error 6)", 5), "Text (os error 6)");
        assert_eq!(strip_os_error_suffix("  Text\r\n", 5), "Text");
    }

    #[cfg(windows)]
    #[test]
    fn the_system_message_is_text_without_the_suffix() {
        for code in [5, 1275, 0x800B_0100] {
            let message = system_message(code);
            assert!(!message.is_empty(), "{code}");
            assert!(!message.contains("(os error"), "{code}: {message}");
            assert!(!message.ends_with('\n'), "{code}: {message}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn the_names_match_the_windows_sdk() {
        use windows_sys::Win32::Foundation as f;
        let win32 = [
            (f::ERROR_SUCCESS, "ERROR_SUCCESS"),
            (f::ERROR_FILE_NOT_FOUND, "ERROR_FILE_NOT_FOUND"),
            (f::ERROR_PATH_NOT_FOUND, "ERROR_PATH_NOT_FOUND"),
            (f::ERROR_ACCESS_DENIED, "ERROR_ACCESS_DENIED"),
            (f::ERROR_INVALID_HANDLE, "ERROR_INVALID_HANDLE"),
            (f::ERROR_INVALID_PARAMETER, "ERROR_INVALID_PARAMETER"),
            (f::ERROR_OPEN_FAILED, "ERROR_OPEN_FAILED"),
            (f::ERROR_MOD_NOT_FOUND, "ERROR_MOD_NOT_FOUND"),
            (f::ERROR_PROC_NOT_FOUND, "ERROR_PROC_NOT_FOUND"),
            (f::ERROR_BAD_PATHNAME, "ERROR_BAD_PATHNAME"),
            (f::ERROR_BAD_EXE_FORMAT, "ERROR_BAD_EXE_FORMAT"),
            (f::ERROR_INVALID_IMAGE_HASH, "ERROR_INVALID_IMAGE_HASH"),
            (f::ERROR_DRIVER_DATABASE_ERROR, "ERROR_DRIVER_DATABASE_ERROR"),
            (f::ERROR_DRIVER_FAILED_PRIOR_UNLOAD, "ERROR_DRIVER_FAILED_PRIOR_UNLOAD"),
            (f::ERROR_SERVICE_ALREADY_RUNNING, "ERROR_SERVICE_ALREADY_RUNNING"),
            (f::ERROR_SERVICE_DISABLED, "ERROR_SERVICE_DISABLED"),
            (f::ERROR_SERVICE_DOES_NOT_EXIST, "ERROR_SERVICE_DOES_NOT_EXIST"),
            (f::ERROR_SERVICE_MARKED_FOR_DELETE, "ERROR_SERVICE_MARKED_FOR_DELETE"),
            (f::ERROR_DLL_INIT_FAILED, "ERROR_DLL_INIT_FAILED"),
            (f::ERROR_DRIVER_BLOCKED, "ERROR_DRIVER_BLOCKED"),
            (f::ERROR_SYSTEM_INTEGRITY_POLICY_VIOLATION, "ERROR_SYSTEM_INTEGRITY_POLICY_VIOLATION"),
            (f::ERROR_SYSTEM_INTEGRITY_INVALID_POLICY, "ERROR_SYSTEM_INTEGRITY_INVALID_POLICY"),
            (
                f::ERROR_SYSTEM_INTEGRITY_POLICY_NOT_SIGNED,
                "ERROR_SYSTEM_INTEGRITY_POLICY_NOT_SIGNED",
            ),
        ];
        let hresults = [
            (f::TRUST_E_PROVIDER_UNKNOWN, "TRUST_E_PROVIDER_UNKNOWN"),
            (f::TRUST_E_ACTION_UNKNOWN, "TRUST_E_ACTION_UNKNOWN"),
            (f::TRUST_E_SUBJECT_FORM_UNKNOWN, "TRUST_E_SUBJECT_FORM_UNKNOWN"),
            (f::TRUST_E_SUBJECT_NOT_TRUSTED, "TRUST_E_SUBJECT_NOT_TRUSTED"),
            (f::TRUST_E_NOSIGNATURE, "TRUST_E_NOSIGNATURE"),
            (f::CERT_E_EXPIRED, "CERT_E_EXPIRED"),
            (f::CERT_E_VALIDITYPERIODNESTING, "CERT_E_VALIDITYPERIODNESTING"),
            (f::CERT_E_PURPOSE, "CERT_E_PURPOSE"),
            (f::CERT_E_UNTRUSTEDROOT, "CERT_E_UNTRUSTEDROOT"),
            (f::CERT_E_CHAINING, "CERT_E_CHAINING"),
            (f::TRUST_E_FAIL, "TRUST_E_FAIL"),
            (f::CERT_E_REVOKED, "CERT_E_REVOKED"),
            (f::CERT_E_UNTRUSTEDTESTROOT, "CERT_E_UNTRUSTEDTESTROOT"),
            (f::CERT_E_REVOCATION_FAILURE, "CERT_E_REVOCATION_FAILURE"),
            (f::CERT_E_WRONG_USAGE, "CERT_E_WRONG_USAGE"),
            (f::TRUST_E_EXPLICIT_DISTRUST, "TRUST_E_EXPLICIT_DISTRUST"),
            (f::TRUST_E_SYSTEM_ERROR, "TRUST_E_SYSTEM_ERROR"),
            (f::TRUST_E_NO_SIGNER_CERT, "TRUST_E_NO_SIGNER_CERT"),
            (f::TRUST_E_COUNTER_SIGNER, "TRUST_E_COUNTER_SIGNER"),
            (f::TRUST_E_CERT_SIGNATURE, "TRUST_E_CERT_SIGNATURE"),
            (f::TRUST_E_TIME_STAMP, "TRUST_E_TIME_STAMP"),
            (f::TRUST_E_BAD_DIGEST, "TRUST_E_BAD_DIGEST"),
            (f::CRYPT_E_FILE_ERROR, "CRYPT_E_FILE_ERROR"),
            (f::CRYPT_E_NOT_FOUND, "CRYPT_E_NOT_FOUND"),
            (f::CRYPT_E_NO_MATCH, "CRYPT_E_NO_MATCH"),
            (f::CRYPT_E_BAD_MSG, "CRYPT_E_BAD_MSG"),
            (f::CRYPT_E_SECURITY_SETTINGS, "CRYPT_E_SECURITY_SETTINGS"),
        ];
        let checked = win32.len() + hresults.len();
        for (code, expected) in win32 {
            assert_eq!(name(code), Some(expected), "{code}");
        }
        for (code, expected) in hresults {
            assert_eq!(name(code.cast_unsigned()), Some(expected), "{code:#X}");
        }
        // EPT_S_NOT_REGISTERED (1753) is an RPC code outside Foundation; every other entry of
        // the table is checked above.
        assert_eq!(checked + 1, NAMES.len());
    }
}
