// SPDX-License-Identifier: MIT OR Apache-2.0
//! The SHA-256 pins of the WinDivert files, and the pin policy a caller passes to the
//! verification (specification, section 3, Driver lifecycle and licensing).

use super::error::DriverFile;
use super::hash::Sha256Digest;

/// The SHA-256 of both files of one WinDivert release for x64 Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DriverPins {
    /// The release these are the files of, such as `WinDivert 2.2.2-A x64`.
    pub name: &'static str,
    /// SHA-256 of `WinDivert.dll`.
    pub dll: Sha256Digest,
    /// SHA-256 of `WinDivert64.sys`.
    pub sys: Sha256Digest,
}

/// A digest from 64 hexadecimal digits. Only for the constants below, which are evaluated when
/// the crate is compiled: anything else stops the build.
const fn pinned(hex: &str) -> Sha256Digest {
    const fn nibble(digit: u8) -> u8 {
        match digit {
            b'0'..=b'9' => digit - b'0',
            b'a'..=b'f' => digit - b'a' + 10,
            _ => panic!("a pin is written in lower-case hexadecimal digits"),
        }
    }
    let digits = hex.as_bytes();
    assert!(digits.len() == 64, "a pin has 64 hexadecimal digits");
    let mut bytes = [0_u8; 32];
    let mut index = 0;
    while index < 32 {
        bytes[index] = (nibble(digits[2 * index]) << 4) | nibble(digits[2 * index + 1]);
        index += 1;
    }
    Sha256Digest::new(bytes)
}

/// The official WinDivert 2.2.2-A files for x64 Windows: `x64/WinDivert.dll` (47,616 bytes) and
/// `x64/WinDivert64.sys` (94,144 bytes) of the archive `WinDivert-2.2.2-A.zip` (405,137 bytes,
/// SHA-256 `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15`) from
/// <https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip>.
///
/// WinDivert publishes no hashes. These were computed from that download in December 2026:
/// they show that a file is the one that was downloaded. That the download is genuine rests on
/// where it came from and, for the driver file, on its Authenticode signature; the library in
/// this archive carries no signature (`docs/findings/driver-policy.md`).
pub const WINDIVERT_2_2_2_A: DriverPins = DriverPins {
    name: "WinDivert 2.2.2-A x64",
    dll: pinned("c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2"),
    sys: pinned("8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"),
};

/// The releases badwire accepts unless the caller passes other pins.
pub const DEFAULT_PINS: &[DriverPins] = &[WINDIVERT_2_2_2_A];

/// Which WinDivert files the verification accepts. The caller passes it, so the service can
/// turn the pin off from its configuration (specification, section 3) and other releases can
/// be pinned without a change here. The default is [`DEFAULT_PINS`].
///
/// The Authenticode check always runs. The driver file needs a valid signature under either
/// policy; what the library needs depends on the policy, as the variants say.
///
/// Whatever the policy, the safe `WinDivert::load` loads only a library whose hash is in
/// [`DEFAULT_PINS`]: other pins and [`PinPolicy::Unpinned`] verify files whose exports this
/// crate does not know, and those are loaded only through the `unsafe`
/// `WinDivert::load_unpinned`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PinPolicy<'a> {
    /// Both files must be the files of one of these releases: `WinDivert.dll` and
    /// `WinDivert64.sys` must have the two hashes of the same entry. An empty list accepts
    /// nothing.
    ///
    /// A pinned `WinDivert.dll` of which `WinVerifyTrust` says `TRUST_E_NOSIGNATURE` is
    /// accepted on its pin, since the official library is not signed. Any other answer but a
    /// valid signature refuses it.
    Pinned(&'a [DriverPins]),
    /// No hash is compared, for an Administrator who runs their own WinDivert build. Both
    /// files must then have a valid Authenticode signature.
    Unpinned,
}

impl Default for PinPolicy<'_> {
    fn default() -> Self {
        Self::Pinned(DEFAULT_PINS)
    }
}

impl<'a> PinPolicy<'a> {
    /// Compares the hashes of the two files with the policy. `Ok` holds the pinned release
    /// they are the files of, or `None` when the policy is [`PinPolicy::Unpinned`]. `Err` names
    /// the file whose hash is not pinned: the library when no entry has its hash, the driver
    /// when an entry has the library's hash but not the driver's.
    pub fn check(
        &self,
        dll: &Sha256Digest,
        sys: &Sha256Digest,
    ) -> Result<Option<&'a DriverPins>, DriverFile> {
        let pins = match self {
            Self::Unpinned => return Ok(None),
            Self::Pinned(pins) => *pins,
        };
        if let Some(found) = pins.iter().find(|entry| entry.dll == *dll && entry.sys == *sys) {
            return Ok(Some(found));
        }
        if pins.iter().any(|entry| entry.dll == *dll) {
            Err(DriverFile::Sys)
        } else {
            Err(DriverFile::Dll)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OTHER: DriverPins = DriverPins {
        name: "another release",
        dll: Sha256Digest::new([0x11; 32]),
        sys: Sha256Digest::new([0x22; 32]),
    };

    #[test]
    fn the_default_pins_are_the_official_2_2_2_a_files() {
        assert_eq!(
            WINDIVERT_2_2_2_A.dll.to_string(),
            "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2"
        );
        assert_eq!(
            WINDIVERT_2_2_2_A.sys.to_string(),
            "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"
        );
        assert_eq!(DEFAULT_PINS, [WINDIVERT_2_2_2_A]);
        assert_eq!(PinPolicy::default(), PinPolicy::Pinned(DEFAULT_PINS));
    }

    #[test]
    fn a_compile_time_pin_reads_its_digits() {
        let digits = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        let mut expected = [0_u8; 32];
        for (index, byte) in expected.iter_mut().enumerate() {
            *byte = u8::try_from(index).unwrap();
        }
        assert_eq!(pinned(digits), Sha256Digest::new(expected));
        assert_eq!(pinned(digits).to_string(), digits);
    }

    #[test]
    fn both_files_must_be_those_of_one_pinned_release() {
        let policy = PinPolicy::default();
        let pins = WINDIVERT_2_2_2_A;
        assert_eq!(policy.check(&pins.dll, &pins.sys), Ok(Some(&DEFAULT_PINS[0])));
        // The library is not pinned: it is named, whatever the driver is.
        assert_eq!(policy.check(&OTHER.dll, &pins.sys), Err(DriverFile::Dll));
        assert_eq!(policy.check(&OTHER.dll, &OTHER.sys), Err(DriverFile::Dll));
        // The library is pinned, the driver beside it is not.
        assert_eq!(policy.check(&pins.dll, &OTHER.sys), Err(DriverFile::Sys));
        // The two files swapped match nothing.
        assert_eq!(policy.check(&pins.sys, &pins.dll), Err(DriverFile::Dll));
    }

    #[test]
    fn files_of_two_different_releases_do_not_pass_together() {
        let both = [WINDIVERT_2_2_2_A, OTHER];
        let policy = PinPolicy::Pinned(&both);
        assert_eq!(policy.check(&OTHER.dll, &OTHER.sys), Ok(Some(&both[1])));
        assert_eq!(policy.check(&WINDIVERT_2_2_2_A.dll, &OTHER.sys), Err(DriverFile::Sys));
        assert_eq!(policy.check(&OTHER.dll, &WINDIVERT_2_2_2_A.sys), Err(DriverFile::Sys));
    }

    #[test]
    fn an_empty_pin_list_accepts_nothing_and_no_pin_accepts_anything() {
        let pins = WINDIVERT_2_2_2_A;
        assert_eq!(PinPolicy::Pinned(&[]).check(&pins.dll, &pins.sys), Err(DriverFile::Dll));
        assert_eq!(PinPolicy::Unpinned.check(&OTHER.dll, &OTHER.sys), Ok(None));
        assert_eq!(PinPolicy::Unpinned.check(&pins.sys, &pins.dll), Ok(None));
    }
}
