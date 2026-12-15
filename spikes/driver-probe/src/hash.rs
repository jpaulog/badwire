// SPDX-License-Identifier: MIT OR Apache-2.0
//! SHA-256 of files and SHA-1 and SHA-256 fingerprints of certificates.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::encode::hex_lower;

/// The size and SHA-256 of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileDigest {
    /// Bytes read.
    pub(crate) size: u64,
    /// SHA-256 in lower-case hexadecimal (`Get-FileHash` prints the same digits in upper case).
    pub(crate) sha256: String,
}

/// Reads `path` to its end and hashes it.
pub(crate) fn sha256_file(path: &Path) -> io::Result<FileDigest> {
    sha256_reader(File::open(path)?)
}

/// Reads `reader` to its end and hashes it.
pub(crate) fn sha256_reader(mut reader: impl Read) -> io::Result<FileDigest> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut size = 0_u64;
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let chunk = buffer.get(..read).unwrap_or_default();
        hasher.update(chunk);
        size = size.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    }
    Ok(FileDigest { size, sha256: hex_lower(&hasher.finalize()) })
}

/// SHA-1 of `bytes` in lower-case hexadecimal: a certificate's thumbprint.
pub(crate) fn sha1_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha1::digest(bytes))
}

/// SHA-256 of `bytes` in lower-case hexadecimal.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn known_sha256_vectors() {
        assert_eq!(sha256_hex(b""), EMPTY_SHA256);
        assert_eq!(sha256_hex(b"abc"), ABC_SHA256);
    }

    #[test]
    fn known_sha1_vectors() {
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    #[test]
    fn a_reader_is_hashed_across_buffer_boundaries() {
        let data: Vec<u8> = (0..200_000_u32).map(|n| (n % 251) as u8).collect();
        let digest = sha256_reader(&data[..]).unwrap();
        assert_eq!(digest.size, 200_000);
        assert_eq!(digest.sha256, sha256_hex(&data));
    }

    #[test]
    fn a_file_is_hashed() {
        let path =
            std::env::temp_dir().join(format!("driver-probe-hash-{}.bin", std::process::id()));
        std::fs::write(&path, b"abc").unwrap();
        let digest = sha256_file(&path);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(digest.unwrap(), FileDigest { size: 3, sha256: ABC_SHA256.to_owned() });
    }

    #[test]
    fn a_missing_file_is_an_error() {
        let path = std::env::temp_dir().join("driver-probe-no-such-file-7f3a.bin");
        assert_eq!(sha256_file(&path).unwrap_err().kind(), io::ErrorKind::NotFound);
    }
}
