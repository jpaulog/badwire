// SPDX-License-Identifier: MIT OR Apache-2.0
//! Describes a DER certificate for the report, in safe code: names, serial number, validity,
//! extended key usages and fingerprints. A certificate that does not decode is still reported
//! with its fingerprints and its DER, so nothing is lost.

use std::time::Duration;

use serde::Serialize;
use x509_cert::certificate::{CertificateInner, Raw};
use x509_cert::der::{DateTime, Decode};
use x509_cert::ext::pkix::ExtendedKeyUsage;

use crate::encode::{base64, hex_upper};
use crate::hash::{sha1_hex, sha256_hex};

/// An object identifier with the SDK name of the constant that holds it, when known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct OidReport {
    /// Dotted decimal form.
    pub(crate) oid: String,
    /// The `szOID_*` constant in `wincrypt.h` with this value.
    pub(crate) name: Option<&'static str>,
}

impl OidReport {
    /// Describes `oid`.
    pub(crate) fn new(oid: &str) -> OidReport {
        OidReport { oid: oid.to_owned(), name: oid_name(oid) }
    }
}

/// `szOID_*` constants of `wincrypt.h` that matter for code signing, with their values as the
/// `windows-sys` crate (0.101) defines them.
const OID_NAMES: &[(&str, &str)] = &[
    ("1.3.14.3.2.26", "szOID_OIWSEC_sha1"),
    ("2.16.840.1.101.3.4.2.1", "szOID_NIST_sha256"),
    ("2.16.840.1.101.3.4.2.2", "szOID_NIST_sha384"),
    ("2.16.840.1.101.3.4.2.3", "szOID_NIST_sha512"),
    ("1.2.840.113549.2.5", "szOID_RSA_MD5"),
    ("1.3.6.1.5.5.7.3.3", "szOID_PKIX_KP_CODE_SIGNING"),
    ("1.3.6.1.5.5.7.3.8", "szOID_PKIX_KP_TIMESTAMP_SIGNING"),
    ("1.3.6.1.4.1.311.10.3.2", "szOID_KP_TIME_STAMP_SIGNING"),
    ("1.3.6.1.4.1.311.10.3.5", "szOID_WHQL_CRYPTO"),
    ("1.3.6.1.4.1.311.10.3.5.1", "szOID_ATTEST_WHQL_CRYPTO"),
    ("1.3.6.1.4.1.311.10.3.6", "szOID_NT5_CRYPTO"),
    ("1.3.6.1.4.1.311.10.3.7", "szOID_OEM_WHQL_CRYPTO"),
    ("1.3.6.1.4.1.311.10.3.8", "szOID_EMBEDDED_NT_CRYPTO"),
    ("1.3.6.1.4.1.311.10.3.13", "szOID_KP_LIFETIME_SIGNING"),
    ("1.3.6.1.4.1.311.10.3.20", "szOID_WINDOWS_KITS_SIGNER"),
    ("1.3.6.1.4.1.311.10.3.21", "szOID_WINDOWS_RT_SIGNER"),
    ("1.3.6.1.4.1.311.10.3.22", "szOID_PROTECTED_PROCESS_LIGHT_SIGNER"),
    ("1.3.6.1.4.1.311.10.3.23", "szOID_WINDOWS_TCB_SIGNER"),
    ("1.3.6.1.4.1.311.10.3.25", "szOID_WINDOWS_THIRD_PARTY_COMPONENT_SIGNER"),
    ("1.3.6.1.4.1.311.10.3.26", "szOID_WINDOWS_SOFTWARE_EXTENSION_SIGNER"),
    ("1.3.6.1.4.1.311.61.1.1", "szOID_KP_KERNEL_MODE_CODE_SIGNING"),
    ("1.3.6.1.4.1.311.61.4.1", "szOID_KP_KERNEL_MODE_TRUSTED_BOOT_SIGNING"),
    ("1.3.6.1.4.1.311.61.5.1", "szOID_KP_KERNEL_MODE_HAL_EXTENSION_SIGNING"),
    ("1.3.6.1.4.1.311.76.5.1", "szOID_DYNAMIC_CODE_GEN_SIGNER"),
    ("1.3.6.1.4.1.311.76.8.1", "szOID_MICROSOFT_PUBLISHER_SIGNER"),
];

/// The `szOID_*` name of `oid`, if listed.
pub(crate) fn oid_name(oid: &str) -> Option<&'static str> {
    OID_NAMES.iter().find(|(value, _)| *value == oid).map(|(_, name)| *name)
}

/// One certificate, decoded as far as possible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CertificateReport {
    /// Subject distinguished name, RFC 4514 order.
    pub(crate) subject: Option<String>,
    /// Issuer distinguished name, RFC 4514 order.
    pub(crate) issuer: Option<String>,
    /// Serial number in upper-case hexadecimal, as Windows shows it.
    pub(crate) serial_number: Option<String>,
    /// Start of validity, UTC.
    pub(crate) not_before: Option<String>,
    /// End of validity, UTC.
    pub(crate) not_after: Option<String>,
    /// Whether subject and issuer are the same name (a root, or a self-issued certificate).
    pub(crate) self_issued: Option<bool>,
    /// The extended key usages, empty when the extension is absent.
    pub(crate) extended_key_usages: Vec<OidReport>,
    /// SHA-1 of the DER: the thumbprint Windows shows.
    pub(crate) sha1_thumbprint: String,
    /// SHA-256 of the DER.
    pub(crate) sha256_fingerprint: String,
    /// Why the certificate did not decode, when it did not.
    pub(crate) decode_error: Option<String>,
    /// The certificate itself, Base64 DER, for `certutil -dump` and similar tools.
    pub(crate) der_base64: String,
}

/// Describes the DER certificate `der`.
pub(crate) fn describe(der: &[u8]) -> CertificateReport {
    let mut report = CertificateReport {
        subject: None,
        issuer: None,
        serial_number: None,
        not_before: None,
        not_after: None,
        self_issued: None,
        extended_key_usages: Vec::new(),
        sha1_thumbprint: sha1_hex(der),
        sha256_fingerprint: sha256_hex(der),
        decode_error: None,
        der_base64: base64(der),
    };
    let certificate = match CertificateInner::<Raw>::from_der(der) {
        Ok(certificate) => certificate,
        Err(error) => {
            report.decode_error = Some(error.to_string());
            return report;
        }
    };
    let tbs = certificate.tbs_certificate();
    report.subject = Some(tbs.subject().to_string());
    report.issuer = Some(tbs.issuer().to_string());
    report.serial_number = Some(hex_upper(tbs.serial_number().as_bytes()));
    report.not_before = Some(tbs.validity().not_before.to_string());
    report.not_after = Some(tbs.validity().not_after.to_string());
    report.self_issued = Some(tbs.subject() == tbs.issuer());
    let eku_oid = "2.5.29.37";
    for extension in tbs.extensions().map(Vec::as_slice).unwrap_or_default() {
        if extension.extn_id.to_string() != eku_oid {
            continue;
        }
        match ExtendedKeyUsage::from_der(extension.extn_value.as_bytes()) {
            Ok(usages) => {
                report.extended_key_usages =
                    usages.0.iter().map(|oid| OidReport::new(&oid.to_string())).collect();
            }
            Err(error) => {
                report.decode_error = Some(format!("extended key usage: {error}"));
            }
        }
    }
    report
}

/// 100 ns intervals from 1601-01-01 to 1970-01-01, both UTC.
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

/// A FILETIME count (100 ns since 1601-01-01 UTC) as `YYYY-MM-DDTHH:MM:SSZ`, or `None` before
/// 1970 or after 9999.
pub(crate) fn filetime_to_utc(ticks: u64) -> Option<String> {
    let since_epoch = ticks.checked_sub(FILETIME_UNIX_EPOCH)?;
    let seconds = since_epoch / 10_000_000;
    DateTime::from_unix_duration(Duration::from_secs(seconds)).ok().map(|time| time.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "Microsoft Root Certificate Authority 2010", a public root certificate that Windows
    /// ships, Base64 DER as exported from the certificate store.
    const MICROSOFT_ROOT_2010: &str = include_str!("../tests/data/microsoft-root-2010.b64");

    fn decode_base64(text: &str) -> Vec<u8> {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut bits = 0_u32;
        let mut count = 0;
        let mut bytes = Vec::new();
        for symbol in text.bytes().filter(|byte| !byte.is_ascii_whitespace() && *byte != b'=') {
            let value = alphabet.iter().position(|&a| a == symbol).unwrap() as u32;
            bits = (bits << 6) | value;
            count += 6;
            if count >= 8 {
                count -= 8;
                bytes.push((bits >> count) as u8);
                bits &= (1 << count) - 1;
            }
        }
        bytes
    }

    #[test]
    fn a_real_root_certificate_is_described() {
        let der = decode_base64(MICROSOFT_ROOT_2010);
        assert_eq!(base64(&der), MICROSOFT_ROOT_2010.trim());
        let report = describe(&der);
        assert_eq!(report.decode_error, None);
        let subject = report.subject.unwrap();
        assert!(subject.contains("CN=Microsoft Root Certificate Authority 2010"), "{subject}");
        assert_eq!(report.issuer.as_deref(), Some(subject.as_str()));
        assert_eq!(report.self_issued, Some(true));
        assert_eq!(report.sha1_thumbprint, "3b1efd3a66ea28b16697394703a72ca340a05bd5");
        assert_eq!(report.serial_number.as_deref(), Some("28CC3A25BFBA44AC449A9B586B4339AA"));
        assert_eq!(report.not_before.as_deref(), Some("2010-06-23T21:57:24Z"));
        assert_eq!(report.not_after.as_deref(), Some("2035-06-23T22:04:01Z"));
        assert!(report.extended_key_usages.is_empty());
    }

    #[test]
    fn garbage_keeps_its_fingerprints_and_reports_why() {
        let report = describe(b"not a certificate");
        assert!(report.decode_error.is_some());
        assert_eq!(report.subject, None);
        assert_eq!(report.sha256_fingerprint, sha256_hex(b"not a certificate"));
        assert_eq!(report.der_base64, base64(b"not a certificate"));
    }

    #[test]
    fn code_signing_oids_have_their_sdk_names() {
        assert_eq!(oid_name("1.3.6.1.4.1.311.10.3.5"), Some("szOID_WHQL_CRYPTO"));
        assert_eq!(oid_name("1.3.6.1.4.1.311.10.3.5.1"), Some("szOID_ATTEST_WHQL_CRYPTO"));
        assert_eq!(oid_name("1.3.6.1.5.5.7.3.3"), Some("szOID_PKIX_KP_CODE_SIGNING"));
        assert_eq!(oid_name("2.16.840.1.101.3.4.2.1"), Some("szOID_NIST_sha256"));
        assert_eq!(oid_name("1.2.3"), None);
    }

    #[test]
    fn filetimes_become_utc_text() {
        assert_eq!(filetime_to_utc(FILETIME_UNIX_EPOCH).as_deref(), Some("1970-01-01T00:00:00Z"));
        // 2022-09-21T00:08:53Z, when the WinDivert 2.2.2 archive was uploaded.
        let ticks = FILETIME_UNIX_EPOCH + 1_663_718_933 * 10_000_000 + 9_999_999;
        assert_eq!(filetime_to_utc(ticks).as_deref(), Some("2022-09-21T00:08:53Z"));
        assert_eq!(filetime_to_utc(0), None);
        assert_eq!(filetime_to_utc(u64::MAX), None);
    }
}
