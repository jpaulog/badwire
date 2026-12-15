// SPDX-License-Identifier: MIT OR Apache-2.0
//! The JSON document the probe prints. Its shape is fixed by the tests below; adding a field
//! keeps `schema_version`, removing or renaming one raises it.

use serde::Serialize;

use crate::cert::{CertificateReport, OidReport};
use crate::encode::ascii_json;
use crate::winerr::ErrorReport;

/// The version of this document's shape.
pub(crate) const SCHEMA_VERSION: u32 = 1;

/// How far the probe got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    /// `WinDivertOpen` returned a handle: the driver is loaded.
    Opened,
    /// `WinDivertOpen` failed; `open.error` says why.
    OpenFailed,
    /// `WinDivert.dll` or one of its exports could not be loaded; nothing was opened.
    LoadFailed,
    /// The folder or its files were not usable; nothing was loaded.
    NotAttempted,
}

impl Outcome {
    /// The process exit code: 0 when the open was attempted, whatever its result, 1 otherwise.
    pub(crate) fn exit_code(self) -> u8 {
        match self {
            Outcome::Opened | Outcome::OpenFailed => 0,
            Outcome::LoadFailed | Outcome::NotAttempted => 1,
        }
    }
}

/// The whole report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Report {
    /// [`SCHEMA_VERSION`].
    pub(crate) schema_version: u32,
    /// This program's version.
    pub(crate) probe_version: &'static str,
    /// How far the probe got.
    pub(crate) outcome: Outcome,
    /// The folder, made absolute.
    pub(crate) folder: String,
    /// `WinDivert.dll`, then `WinDivert64.sys`.
    pub(crate) files: Vec<FileReport>,
    /// Why the open was not attempted, in words; empty when it was.
    pub(crate) problems: Vec<String>,
    /// The `WinDivert` service before anything was loaded, when the files were usable.
    pub(crate) windivert_service: Option<ServiceReport>,
    /// Loading `WinDivert.dll`, when attempted.
    pub(crate) load: Option<LoadReport>,
    /// `WinDivertOpen`, when attempted.
    pub(crate) open: Option<OpenReport>,
    /// The loaded driver's version, when a handle was opened.
    pub(crate) driver_version: Option<DriverVersionReport>,
    /// `WinDivertClose`, when a handle was opened.
    pub(crate) close: Option<CloseReport>,
}

impl Report {
    /// The report as one line of ASCII JSON, or indented with `pretty`.
    pub(crate) fn to_json(&self, pretty: bool) -> String {
        let json =
            if pretty { serde_json::to_string_pretty(self) } else { serde_json::to_string(self) };
        // Serialising these plain structures cannot fail; keep a valid document if it does.
        let json = json.unwrap_or_else(|error| {
            serde_json::json!({ "schema_version": SCHEMA_VERSION, "serialize_error": error.to_string() })
                .to_string()
        });
        ascii_json(&json)
    }
}

/// One of the two WinDivert files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct FileReport {
    /// `dll` or `sys`.
    pub(crate) role: &'static str,
    /// Absolute path.
    pub(crate) path: String,
    /// Size in bytes, when the file was read.
    pub(crate) size: Option<u64>,
    /// SHA-256, lower-case hexadecimal, when the file was read.
    pub(crate) sha256: Option<String>,
    /// Why the file could not be read.
    pub(crate) read_error: Option<String>,
    /// Its Authenticode signatures, when the file was read.
    pub(crate) authenticode: Option<AuthenticodeReport>,
}

/// What `WinVerifyTrust` and `CryptQueryObject` say about a file's embedded signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct AuthenticodeReport {
    /// How the signatures were checked, so the document explains itself.
    pub(crate) method: &'static str,
    /// Why the signatures could not be checked at all.
    pub(crate) error: Option<ErrorReport>,
    /// How many secondary (nested) signatures the file declares.
    pub(crate) secondary_signature_count: Option<u32>,
    /// The primary signature, then each secondary one, at most 16 in all.
    pub(crate) signatures: Vec<SignatureReport>,
    /// The certificates embedded in the primary signature, in stored order. A cross-certificate
    /// for kernel-mode signing appears here and not in a chain, which user mode builds to its
    /// own roots.
    pub(crate) embedded_certificates: Vec<CertificateReport>,
    /// Why the embedded certificates could not be listed (`CRYPT_E_NO_MATCH` when the file has
    /// no embedded signature).
    pub(crate) embedded_certificates_error: Option<ErrorReport>,
}

/// One signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SignatureReport {
    /// 0 for the primary signature, 1 and up for secondary ones.
    pub(crate) index: u32,
    /// Whether `WinVerifyTrust` returned success for this signature.
    pub(crate) trusted: bool,
    /// What `WinVerifyTrust` returned.
    pub(crate) status: ErrorReport,
    /// The digest algorithm of the signature.
    pub(crate) digest_algorithm: Option<OidReport>,
    /// The time the signature was checked as of: its timestamp when it has one.
    pub(crate) verified_as_of: Option<String>,
    /// The signer's own error code, when not zero.
    pub(crate) signer_error: Option<ErrorReport>,
    /// The chain user mode built from the signing certificate to a root.
    pub(crate) chain: Option<ChainReport>,
    /// The timestamp counter-signature.
    pub(crate) timestamp: Option<TimestampReport>,
}

/// A timestamp counter-signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct TimestampReport {
    /// The digest algorithm of the timestamp.
    pub(crate) digest_algorithm: Option<OidReport>,
    /// The time it was checked as of.
    pub(crate) verified_as_of: Option<String>,
    /// The counter-signer's error code, when not zero.
    pub(crate) signer_error: Option<ErrorReport>,
    /// The chain built for the timestamping certificate.
    pub(crate) chain: Option<ChainReport>,
}

/// A certificate chain built by CryptoAPI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ChainReport {
    /// `CERT_TRUST_STATUS.dwErrorStatus` of the whole chain (`CERT_TRUST_*` bits).
    pub(crate) error_status: String,
    /// `CERT_TRUST_STATUS.dwInfoStatus` of the whole chain.
    pub(crate) info_status: String,
    /// How many simple chains the context had; the report lists the first.
    pub(crate) simple_chains: u32,
    /// From the signing certificate up to the root.
    pub(crate) elements: Vec<ChainElementReport>,
}

/// One certificate of a chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ChainElementReport {
    /// The certificate.
    #[serde(flatten)]
    pub(crate) certificate: CertificateReport,
    /// Its `dwErrorStatus`.
    pub(crate) trust_error_status: String,
    /// Its `dwInfoStatus`.
    pub(crate) trust_info_status: String,
}

/// The `WinDivert` driver service as the registry shows it before the probe loads anything.
/// `WinDivertOpen` uses a registered service, or a driver already loaded, instead of the files in
/// the folder; so the probe opens only when none is registered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ServiceReport {
    /// Whether `HKLM\SYSTEM\CurrentControlSet\Services\WinDivert` exists.
    pub(crate) registered: bool,
    /// Its `ImagePath`, as stored.
    pub(crate) image_path: Option<String>,
    /// Why the key could not be read; the probe then does not open.
    pub(crate) error: Option<ErrorReport>,
}

/// Loading `WinDivert.dll`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct LoadReport {
    /// Whether the DLL and all three exports were found.
    pub(crate) ok: bool,
    /// The call that failed.
    pub(crate) failed_step: Option<String>,
    /// Its error.
    pub(crate) error: Option<ErrorReport>,
}

/// The `WinDivertOpen` call, with the arguments it was made with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct OpenReport {
    /// Always `NETWORK`.
    pub(crate) layer: &'static str,
    /// Always `false`: the handle matches no packet.
    pub(crate) filter: &'static str,
    /// Always 0.
    pub(crate) priority: i16,
    /// Always `["SNIFF"]`.
    pub(crate) flags: Vec<&'static str>,
    /// Whether a handle was returned.
    pub(crate) ok: bool,
    /// `GetLastError` after a failure.
    pub(crate) error: Option<ErrorReport>,
}

/// `WinDivertGetParam` for the version parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct DriverVersionReport {
    /// `WINDIVERT_PARAM_VERSION_MAJOR`.
    pub(crate) major: Option<u64>,
    /// `WINDIVERT_PARAM_VERSION_MINOR`.
    pub(crate) minor: Option<u64>,
    /// Why the major version could not be read.
    pub(crate) major_error: Option<ErrorReport>,
    /// Why the minor version could not be read.
    pub(crate) minor_error: Option<ErrorReport>,
}

/// `WinDivertClose`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CloseReport {
    /// Whether it succeeded.
    pub(crate) ok: bool,
    /// Its error.
    pub(crate) error: Option<ErrorReport>,
}

/// The `open` section for the one call the probe makes.
pub(crate) fn open_report(error: Option<ErrorReport>) -> OpenReport {
    OpenReport {
        layer: "NETWORK",
        filter: "false",
        priority: 0,
        flags: vec!["SNIFF"],
        ok: error.is_none(),
        error,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn error(code: u32, name: &'static str) -> ErrorReport {
        ErrorReport {
            code,
            hex: crate::winerr::hex(code),
            name: Some(name),
            message: "text".to_owned(),
            windivert_meaning: None,
        }
    }

    fn certificate() -> CertificateReport {
        CertificateReport {
            subject: Some("CN=Leaf".to_owned()),
            issuer: Some("CN=Root".to_owned()),
            serial_number: Some("01".to_owned()),
            not_before: Some("2020-01-01T00:00:00Z".to_owned()),
            not_after: Some("2030-01-01T00:00:00Z".to_owned()),
            self_issued: Some(false),
            extended_key_usages: vec![OidReport::new("1.3.6.1.5.5.7.3.3")],
            sha1_thumbprint: "aa".to_owned(),
            sha256_fingerprint: "bb".to_owned(),
            decode_error: None,
            der_base64: "AQ==".to_owned(),
        }
    }

    fn file(role: &'static str) -> FileReport {
        FileReport {
            role,
            path: format!(r"C:\v\{role}"),
            size: Some(3),
            sha256: Some("cc".to_owned()),
            read_error: None,
            authenticode: Some(AuthenticodeReport {
                method: "m",
                error: None,
                secondary_signature_count: Some(0),
                signatures: vec![SignatureReport {
                    index: 0,
                    trusted: true,
                    status: error(0, "ERROR_SUCCESS"),
                    digest_algorithm: Some(OidReport::new("2.16.840.1.101.3.4.2.1")),
                    verified_as_of: Some("2022-09-21T00:08:53Z".to_owned()),
                    signer_error: None,
                    chain: Some(ChainReport {
                        error_status: "0x00000000".to_owned(),
                        info_status: "0x00000100".to_owned(),
                        simple_chains: 1,
                        elements: vec![ChainElementReport {
                            certificate: certificate(),
                            trust_error_status: "0x00000000".to_owned(),
                            trust_info_status: "0x00000102".to_owned(),
                        }],
                    }),
                    timestamp: None,
                }],
                embedded_certificates: vec![certificate()],
                embedded_certificates_error: None,
            }),
        }
    }

    #[test]
    fn exit_codes_follow_the_outcome() {
        assert_eq!(Outcome::Opened.exit_code(), 0);
        assert_eq!(Outcome::OpenFailed.exit_code(), 0);
        assert_eq!(Outcome::LoadFailed.exit_code(), 1);
        assert_eq!(Outcome::NotAttempted.exit_code(), 1);
    }

    #[test]
    fn a_blocked_open_has_this_shape() {
        let mut blocked = error(1275, "ERROR_DRIVER_BLOCKED");
        blocked.windivert_meaning = Some("blocked");
        let report = Report {
            schema_version: SCHEMA_VERSION,
            probe_version: "0.1.0",
            outcome: Outcome::OpenFailed,
            folder: r"C:\v".to_owned(),
            files: vec![file("dll"), file("sys")],
            problems: vec![],
            windivert_service: Some(ServiceReport {
                registered: false,
                image_path: None,
                error: None,
            }),
            load: Some(LoadReport { ok: true, failed_step: None, error: None }),
            open: Some(open_report(Some(blocked))),
            driver_version: None,
            close: None,
        };
        let value: serde_json::Value = serde_json::from_str(&report.to_json(false)).unwrap();
        let expected_certificate = json!({
            "subject": "CN=Leaf",
            "issuer": "CN=Root",
            "serial_number": "01",
            "not_before": "2020-01-01T00:00:00Z",
            "not_after": "2030-01-01T00:00:00Z",
            "self_issued": false,
            "extended_key_usages": [{ "oid": "1.3.6.1.5.5.7.3.3", "name": "szOID_PKIX_KP_CODE_SIGNING" }],
            "sha1_thumbprint": "aa",
            "sha256_fingerprint": "bb",
            "decode_error": null,
            "der_base64": "AQ=="
        });
        let mut element = expected_certificate.clone();
        element["trust_error_status"] = json!("0x00000000");
        element["trust_info_status"] = json!("0x00000102");
        let expected_file = |role: &str| {
            json!({
                "role": role,
                "path": format!(r"C:\v\{role}"),
                "size": 3,
                "sha256": "cc",
                "read_error": null,
                "authenticode": {
                    "method": "m",
                    "error": null,
                    "secondary_signature_count": 0,
                    "signatures": [{
                        "index": 0,
                        "trusted": true,
                        "status": { "code": 0, "hex": "0x00000000", "name": "ERROR_SUCCESS", "message": "text", "windivert_meaning": null },
                        "digest_algorithm": { "oid": "2.16.840.1.101.3.4.2.1", "name": "szOID_NIST_sha256" },
                        "verified_as_of": "2022-09-21T00:08:53Z",
                        "signer_error": null,
                        "chain": {
                            "error_status": "0x00000000",
                            "info_status": "0x00000100",
                            "simple_chains": 1,
                            "elements": [element]
                        },
                        "timestamp": null
                    }],
                    "embedded_certificates": [expected_certificate],
                    "embedded_certificates_error": null
                }
            })
        };
        let expected = json!({
            "schema_version": 1,
            "probe_version": "0.1.0",
            "outcome": "open_failed",
            "folder": r"C:\v",
            "files": [expected_file("dll"), expected_file("sys")],
            "problems": [],
            "windivert_service": { "registered": false, "image_path": null, "error": null },
            "load": { "ok": true, "failed_step": null, "error": null },
            "open": {
                "layer": "NETWORK",
                "filter": "false",
                "priority": 0,
                "flags": ["SNIFF"],
                "ok": false,
                "error": { "code": 1275, "hex": "0x000004FB", "name": "ERROR_DRIVER_BLOCKED", "message": "text", "windivert_meaning": "blocked" }
            },
            "driver_version": null,
            "close": null
        });
        assert_eq!(value, expected);
    }

    #[test]
    fn a_successful_open_reports_version_and_close() {
        let report = Report {
            schema_version: SCHEMA_VERSION,
            probe_version: "0.1.0",
            outcome: Outcome::Opened,
            folder: r"C:\v".to_owned(),
            files: vec![],
            problems: vec![],
            windivert_service: None,
            load: Some(LoadReport { ok: true, failed_step: None, error: None }),
            open: Some(open_report(None)),
            driver_version: Some(DriverVersionReport {
                major: Some(2),
                minor: Some(2),
                major_error: None,
                minor_error: None,
            }),
            close: Some(CloseReport { ok: true, error: None }),
        };
        let value: serde_json::Value = serde_json::from_str(&report.to_json(true)).unwrap();
        assert_eq!(value["outcome"], "opened");
        assert_eq!(value["open"]["ok"], true);
        assert_eq!(value["open"]["error"], serde_json::Value::Null);
        assert_eq!(
            value["driver_version"],
            json!({ "major": 2, "minor": 2, "major_error": null, "minor_error": null })
        );
        assert_eq!(value["close"], json!({ "ok": true, "error": null }));
    }

    #[test]
    fn the_output_is_ascii_even_for_localised_messages() {
        let mut denied = error(5, "ERROR_ACCESS_DENIED");
        denied.message = "Acesso negado. N\u{e3}o".to_owned();
        let report = Report {
            schema_version: SCHEMA_VERSION,
            probe_version: "0.1.0",
            outcome: Outcome::OpenFailed,
            folder: "C:\\v\u{e7}".to_owned(),
            files: vec![],
            problems: vec![],
            windivert_service: None,
            load: Some(LoadReport { ok: true, failed_step: None, error: None }),
            open: Some(open_report(Some(denied))),
            driver_version: None,
            close: None,
        };
        for pretty in [false, true] {
            let json = report.to_json(pretty);
            assert!(json.is_ascii());
            let value: serde_json::Value = serde_json::from_str(&json).unwrap();
            assert_eq!(value["open"]["error"]["message"], "Acesso negado. N\u{e3}o");
            assert_eq!(value["folder"], "C:\\v\u{e7}");
        }
    }
}
