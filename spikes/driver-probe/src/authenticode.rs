// SPDX-License-Identifier: MIT OR Apache-2.0
//! Turns what [`crate::sys`] reads about a file's Authenticode signatures into the report.

use std::path::Path;

use crate::cert::{OidReport, describe, filetime_to_utc};
use crate::report::{
    AuthenticodeReport, ChainElementReport, ChainReport, SignatureReport, TimestampReport,
};
use crate::sys::{self, RawChain, RawSignature, RawSigner};
use crate::winerr::{self, ErrorReport};

/// How the signatures are checked, printed in every report.
pub(crate) const METHOD: &str = "User-mode WinVerifyTrust with WINTRUST_ACTION_GENERIC_VERIFY_V2 \
    on each embedded signature (WINTRUST_SIGNATURE_SETTINGS), with no revocation check and no \
    network retrieval (WTD_CACHE_ONLY_URL_RETRIEVAL); chains as CryptoAPI built them on this \
    machine; embedded certificates of the primary signature from CryptQueryObject. Catalog \
    signatures are not looked up. Kernel-mode Code Integrity builds its own chain and applies \
    the Windows Driver Policy, so a trusted result here does not mean the driver loads.";

/// Checks every embedded signature of `path` and lists the certificates embedded in it.
pub(crate) fn inspect(path: &Path) -> AuthenticodeReport {
    let (signatures, error) = match sys::verify_signatures(path) {
        Ok(raw) => (raw, None),
        Err(code) => (Vec::new(), Some(winerr::describe(code))),
    };
    let (embedded, embedded_error) = match sys::embedded_certificates(path) {
        Ok(certificates) => (certificates, None),
        Err(code) => (Vec::new(), Some(winerr::describe(code))),
    };
    AuthenticodeReport {
        method: METHOD,
        error,
        secondary_signature_count: signatures.first().and_then(|first| first.secondary_signatures),
        signatures: signatures.iter().map(signature_report).collect(),
        embedded_certificates: embedded.iter().map(|der| describe(der)).collect(),
        embedded_certificates_error: embedded_error,
    }
}

/// The report of one signature.
pub(crate) fn signature_report(raw: &RawSignature) -> SignatureReport {
    let status = raw.status.cast_unsigned();
    let signer = raw.signer.as_ref();
    SignatureReport {
        index: raw.index,
        trusted: status == 0,
        status: winerr::describe(status),
        digest_algorithm: signer.and_then(digest),
        verified_as_of: signer.and_then(|signer| filetime_to_utc(signer.verify_as_of)),
        signer_error: signer.and_then(signer_error),
        chain: signer.and_then(|signer| signer.chain.as_ref()).map(chain_report),
        timestamp: signer.and_then(|signer| signer.timestamp.as_deref()).map(|timestamp| {
            TimestampReport {
                digest_algorithm: digest(timestamp),
                verified_as_of: filetime_to_utc(timestamp.verify_as_of),
                signer_error: signer_error(timestamp),
                chain: timestamp.chain.as_ref().map(chain_report),
            }
        }),
    }
}

fn digest(signer: &RawSigner) -> Option<OidReport> {
    signer.digest_algorithm.as_deref().map(OidReport::new)
}

fn signer_error(signer: &RawSigner) -> Option<ErrorReport> {
    (signer.error != 0).then(|| winerr::describe(signer.error))
}

/// The report of one chain.
pub(crate) fn chain_report(raw: &RawChain) -> ChainReport {
    ChainReport {
        error_status: winerr::hex(raw.error_status),
        info_status: winerr::hex(raw.info_status),
        simple_chains: raw.simple_chains,
        elements: raw
            .elements
            .iter()
            .map(|element| ChainElementReport {
                certificate: describe(&element.der),
                trust_error_status: winerr::hex(element.error_status),
                trust_info_status: winerr::hex(element.info_status),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::sys::RawElement;

    const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
    const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B_0003;
    const CRYPT_E_NO_MATCH: u32 = 0x8009_2009;

    fn system32(file: &str) -> PathBuf {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        PathBuf::from(root).join("System32").join(file)
    }

    #[test]
    fn raw_results_map_to_the_report() {
        let raw = RawSignature {
            index: 1,
            status: TRUST_E_NOSIGNATURE.cast_signed(),
            secondary_signatures: None,
            signer: Some(RawSigner {
                verify_as_of: 116_444_736_000_000_000,
                digest_algorithm: Some("1.3.14.3.2.26".to_owned()),
                error: 0,
                chain: Some(RawChain {
                    error_status: 0x20,
                    info_status: 0x100,
                    simple_chains: 1,
                    elements: vec![RawElement {
                        der: b"x".to_vec(),
                        error_status: 0x20,
                        info_status: 0,
                    }],
                }),
                timestamp: Some(Box::new(RawSigner {
                    verify_as_of: 116_444_736_000_000_000,
                    digest_algorithm: None,
                    error: TRUST_E_NOSIGNATURE,
                    chain: None,
                    timestamp: None,
                })),
            }),
        };
        let report = signature_report(&raw);
        assert_eq!(report.index, 1);
        assert!(!report.trusted);
        assert_eq!(report.status.name, Some("TRUST_E_NOSIGNATURE"));
        assert_eq!(report.digest_algorithm.unwrap().name, Some("szOID_OIWSEC_sha1"));
        assert_eq!(report.verified_as_of.as_deref(), Some("1970-01-01T00:00:00Z"));
        assert_eq!(report.signer_error, None);
        let chain = report.chain.unwrap();
        assert_eq!(chain.error_status, "0x00000020");
        assert_eq!(chain.elements.len(), 1);
        assert!(chain.elements[0].certificate.decode_error.is_some());
        let timestamp = report.timestamp.unwrap();
        assert_eq!(timestamp.signer_error.unwrap().name, Some("TRUST_E_NOSIGNATURE"));
        assert_eq!(timestamp.chain, None);
    }

    /// A Windows kernel image always carries an embedded signature; reading it loads nothing.
    #[test]
    fn the_kernel_image_has_a_trusted_embedded_signature() {
        let report = inspect(&system32("ntoskrnl.exe"));
        assert_eq!(report.error, None);
        let primary = report.signatures.first().expect("a primary signature");
        assert!(primary.trusted, "{:?}", primary.status);
        let chain = primary.chain.as_ref().expect("a chain");
        assert!(chain.elements.len() >= 2, "{chain:?}");
        let leaf = &chain.elements[0].certificate;
        assert!(leaf.subject.as_deref().unwrap_or_default().contains("Microsoft"), "{leaf:?}");
        let root = &chain.elements[chain.elements.len() - 1].certificate;
        assert_eq!(root.self_issued, Some(true), "{root:?}");
        assert!(!report.embedded_certificates.is_empty());
        assert_eq!(report.embedded_certificates_error, None);
        assert_eq!(report.secondary_signature_count.map(|count| count <= 16), Some(true));
        assert_eq!(report.signatures.len(), 1 + report.secondary_signature_count.unwrap() as usize);
        for (index, signature) in report.signatures.iter().enumerate() {
            assert_eq!(signature.index as usize, index);
            assert!(signature.trusted, "{index}: {:?}", signature.status);
            assert!(signature.chain.as_ref().is_some_and(|chain| !chain.elements.is_empty()));
            assert!(signature.digest_algorithm.is_some(), "{index}");
        }
    }

    /// The leaf certificate's SHA-256 of one signature.
    fn leaf(signature: &SignatureReport) -> String {
        let chain = signature.chain.as_ref().expect("a chain");
        chain.elements.first().expect("a leaf").certificate.sha256_fingerprint.clone()
    }

    /// The development host's kernel (Windows 11 build 26300) is dual-signed, with a different
    /// signing certificate in each signature, and each signature carries an RFC 3161 timestamp.
    /// This checks that WSS_VERIFY_SPECIFIC really selects each signature (signature 1 is not
    /// signature 0 again) and that the timestamp counter-signer is read. It fails on a machine
    /// whose kernel has one signature; the secondary path is then untested there. Run it with
    /// `cargo test -- --include-ignored` on the development host.
    #[test]
    #[ignore = "needs a dual-signed, timestamped ntoskrnl.exe, as on the development host"]
    fn each_signature_of_the_kernel_image_is_read_on_its_own() {
        let report = inspect(&system32("ntoskrnl.exe"));
        let count = report.secondary_signature_count.unwrap_or(0);
        assert!(count >= 1, "this ntoskrnl.exe has no secondary signature: path untested here");
        assert_ne!(leaf(&report.signatures[0]), leaf(&report.signatures[1]));
        for signature in &report.signatures {
            let timestamp = signature.timestamp.as_ref().expect("a timestamp counter-signer");
            assert!(timestamp.verified_as_of.is_some(), "{timestamp:?}");
            assert!(timestamp.chain.as_ref().is_some_and(|chain| !chain.elements.is_empty()));
            assert!(timestamp.digest_algorithm.is_some(), "{timestamp:?}");
        }
    }

    #[test]
    fn an_unsigned_file_has_no_signature() {
        let path =
            std::env::temp_dir().join(format!("driver-probe-unsigned-{}.txt", std::process::id()));
        std::fs::write(&path, b"not signed").unwrap();
        let report = inspect(&path);
        std::fs::remove_file(&path).unwrap();
        let primary = report.signatures.first().expect("a result for the primary signature");
        assert!(!primary.trusted);
        assert!(
            [TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN].contains(&primary.status.code),
            "{:?}",
            primary.status
        );
        assert!(report.embedded_certificates.is_empty());
        assert_eq!(
            report.embedded_certificates_error.map(|error| error.code),
            Some(CRYPT_E_NO_MATCH)
        );
    }

    #[test]
    fn a_missing_file_is_reported_not_trusted() {
        let report = inspect(Path::new(r"C:\driver-probe-no-such-folder-7f3a\WinDivert64.sys"));
        let primary = report.signatures.first().expect("a result for the primary signature");
        assert!(!primary.trusted);
        assert!(report.embedded_certificates_error.is_some());
    }
}
