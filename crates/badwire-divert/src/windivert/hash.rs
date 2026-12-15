// SPDX-License-Identifier: MIT OR Apache-2.0
//! SHA-256 of a file, for the pin check.

use core::fmt;
use core::str::FromStr;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

/// A SHA-256 digest. It prints as 64 lower-case hexadecimal digits and parses from digits of
/// either case (`Get-FileHash` prints them in upper case).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// The digest with these bytes.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The digest's bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The SHA-256 of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Why a text is not a SHA-256 digest: it is not 64 hexadecimal digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ParseDigestError;

impl fmt::Display for ParseDigestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a SHA-256 digest is 64 hexadecimal digits")
    }
}

impl std::error::Error for ParseDigestError {}

impl FromStr for Sha256Digest {
    type Err = ParseDigestError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let digits = text.as_bytes();
        if digits.len() != 64 {
            return Err(ParseDigestError);
        }
        let nibble = |digit: u8| char::from(digit).to_digit(16).and_then(|n| u8::try_from(n).ok());
        let mut bytes = [0_u8; 32];
        let (pairs, _) = digits.as_chunks::<2>();
        for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
            let (Some(high), Some(low)) = (nibble(*high), nibble(*low)) else {
                return Err(ParseDigestError);
            };
            *byte = (high << 4) | low;
        }
        Ok(Self(bytes))
    }
}

/// The length and SHA-256 of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileDigest {
    /// The number of bytes read.
    pub len: u64,
    /// Their SHA-256.
    pub sha256: Sha256Digest,
}

/// Reads the file at `path` to its end and hashes it.
pub fn sha256_file(path: &Path) -> io::Result<FileDigest> {
    sha256_reader(File::open(path)?)
}

/// Reads `reader` to its end and hashes what it gave.
pub fn sha256_reader(mut reader: impl Read) -> io::Result<FileDigest> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut len = 0_u64;
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        hasher.update(buffer.get(..read).unwrap_or_default());
        len = len.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    }
    Ok(FileDigest { len, sha256: Sha256Digest(hasher.finalize().into()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn known_vectors_hash_to_their_digests() {
        assert_eq!(Sha256Digest::of(b"").to_string(), EMPTY);
        assert_eq!(Sha256Digest::of(b"abc").to_string(), ABC);
    }

    #[test]
    fn a_digest_parses_from_hex_digits_of_either_case_and_nothing_else() {
        let abc = Sha256Digest::of(b"abc");
        assert_eq!(ABC.parse(), Ok(abc));
        assert_eq!(ABC.to_uppercase().parse(), Ok(abc));
        assert_eq!(abc.as_bytes()[0], 0xba);
        assert_eq!(Sha256Digest::new(*abc.as_bytes()), abc);
        for bad in [
            String::new(),
            ABC[..63].to_owned(),
            format!("{ABC}0"),
            format!("{}g", &ABC[..63]),
            format!("+{}", &ABC[..63]),
            format!(" {}", &ABC[..63]),
            format!("{}\u{e9}", &ABC[..62]),
        ] {
            assert_eq!(bad.parse::<Sha256Digest>(), Err(ParseDigestError), "{bad:?}");
        }
        assert_eq!(ParseDigestError.to_string(), "a SHA-256 digest is 64 hexadecimal digits");
    }

    #[test]
    fn a_reader_is_hashed_across_buffer_boundaries() {
        let data: Vec<u8> = (0..200_000_u32).map(|n| (n % 251) as u8).collect();
        let digest = sha256_reader(&data[..]).unwrap();
        assert_eq!(digest.len, 200_000);
        assert_eq!(digest.sha256, Sha256Digest::of(&data));
    }

    /// Gives its bytes one at a time, after an interruption, then fails if asked to.
    struct Awkward {
        left: &'static [u8],
        interrupted: bool,
        fail_at_end: bool,
    }

    impl Read for Awkward {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            let Some((first, rest)) = self.left.split_first() else {
                return if self.fail_at_end {
                    Err(io::Error::other("the disk broke"))
                } else {
                    Ok(0)
                };
            };
            buffer[0] = *first;
            self.left = rest;
            Ok(1)
        }
    }

    #[test]
    fn an_interrupted_read_is_retried_and_a_failed_one_is_an_error() {
        let reader = Awkward { left: b"abc", interrupted: false, fail_at_end: false };
        assert_eq!(sha256_reader(reader).unwrap().sha256.to_string(), ABC);
        // A read error is an error, never the hash of the part read before it.
        let reader = Awkward { left: b"abc", interrupted: false, fail_at_end: true };
        assert_eq!(sha256_reader(reader).unwrap_err().to_string(), "the disk broke");
    }

    #[test]
    fn a_file_is_hashed_and_a_missing_one_is_an_error() {
        let path =
            std::env::temp_dir().join(format!("badwire-divert-hash-{}.bin", std::process::id()));
        std::fs::write(&path, b"abc").unwrap();
        let digest = sha256_file(&path);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(digest.unwrap(), FileDigest { len: 3, sha256: ABC.parse().unwrap() });
        assert_eq!(sha256_file(&path).unwrap_err().kind(), io::ErrorKind::NotFound);
    }
}
