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

/// The official WinDivert 2.2.1-A files for x64 Windows: `x64/WinDivert.dll` (47,616 bytes) and
/// `x64/WinDivert64.sys` (94,664 bytes) of the archive `WinDivert-2.2.1-A.zip` (405,023 bytes,
/// SHA-256 `cf78031e9de3948e65a7d1ef197dbc3c9d4d67c5ac6a220f3b8a1c540b5e5dfd`) from
/// <https://github.com/basil00/WinDivert/releases/download/v2.2.1/WinDivert-2.2.1-A.zip>.
///
/// Not a release badwire ships or accepts by default: see [`KNOWN_RELEASES`]. The hashes were
/// computed from that download in December 2026, and say what those of [`WINDIVERT_2_2_2_A`]
/// say: that a file is the one that was downloaded.
pub const WINDIVERT_2_2_1_A: DriverPins = DriverPins {
    name: "WinDivert 2.2.1-A x64",
    dll: pinned("4b0bdd875d02df084d87d1573bcecf393d67da4ab3ddcce725af2f477b90d87e"),
    sys: pinned("8248306bcc5fae20fd4f3d5c44f962c85cddbe020b34a1799350ce2034154b7d"),
};

/// The official WinDivert 2.2.0-A files for x64 Windows: `x64/WinDivert.dll` (47,104 bytes) and
/// `x64/WinDivert64.sys` (90,288 bytes) of the archive `WinDivert-2.2.0-A.zip` (394,610 bytes,
/// SHA-256 `2a7630aac0914746fbc565ac862fa096e3e54233883ac52d17c83107496b7a7f`) from
/// <https://github.com/basil00/WinDivert/releases/download/v2.2.0/WinDivert-2.2.0-A.zip>.
///
/// The three 2.2.0 archives (A, B and C) hold the same `WinDivert.dll` and differ in the
/// driver file; the release notes call them equivalent but for the driver's signature. Not a
/// release badwire ships or accepts by default: see [`KNOWN_RELEASES`]. The hashes were
/// computed from that download in December 2026.
pub const WINDIVERT_2_2_0_A: DriverPins = DriverPins {
    name: "WinDivert 2.2.0-A x64",
    dll: pinned("6110bfa44667405179c3e15e12af1b62037e447ed59b054b19042032995e6c7e"),
    sys: pinned("5c3e7bbb06ebb134bed7b1231fdf3139a2052cbe5e8c8418e54237933b51bb4e"),
};

/// The official WinDivert 2.2.0-B files for x64 Windows: `x64/WinDivert.dll` (47,104 bytes, the
/// library of [`WINDIVERT_2_2_0_A`]) and `x64/WinDivert64.sys` (89,152 bytes) of the archive
/// `WinDivert-2.2.0-B.zip` (391,608 bytes, SHA-256
/// `9314cc87a362476e71f0818399fea57d05fd75ab33019962ed909cc5919a234c`) from
/// <https://github.com/basil00/WinDivert/releases/download/v2.2.0/WinDivert-2.2.0-B.zip>.
///
/// Not a release badwire ships or accepts by default: see [`KNOWN_RELEASES`]. The hashes were
/// computed from that download in December 2026.
pub const WINDIVERT_2_2_0_B: DriverPins = DriverPins {
    name: "WinDivert 2.2.0-B x64",
    dll: pinned("6110bfa44667405179c3e15e12af1b62037e447ed59b054b19042032995e6c7e"),
    sys: pinned("d996bfeaeee6065c68e7898105e84639511e0a64efc5b975efdb7b2b09a55e33"),
};

/// The official WinDivert 2.2.0-C files for x64 Windows: `x64/WinDivert.dll` (47,104 bytes, the
/// library of [`WINDIVERT_2_2_0_A`]) and `x64/WinDivert64.sys` (90,456 bytes) of the archive
/// `WinDivert-2.2.0-C.zip` (393,068 bytes, SHA-256
/// `bb66d1a8fa068c91fd9ec0710288da882464552e211fa8f903c8f0185880f915`) from
/// <https://github.com/basil00/WinDivert/releases/download/v2.2.0/WinDivert-2.2.0-C.zip>.
///
/// Not a release badwire ships or accepts by default: see [`KNOWN_RELEASES`]. The hashes were
/// computed from that download in December 2026.
pub const WINDIVERT_2_2_0_C: DriverPins = DriverPins {
    name: "WinDivert 2.2.0-C x64",
    dll: pinned("6110bfa44667405179c3e15e12af1b62037e447ed59b054b19042032995e6c7e"),
    sys: pinned("66b458d7ad2ea9db7771f656892bf95a330cf243f4914cd01fbcdbd3b3eaacc3"),
};

/// The releases badwire accepts unless the caller passes other pins.
pub const DEFAULT_PINS: &[DriverPins] = &[WINDIVERT_2_2_2_A];

/// The official x64 releases whose library this crate knows the exports of: the five
/// archives of WinDivert 2.2.0, 2.2.1 and 2.2.2, whose `include/windivert.h` is the same
/// file, byte for byte, and that header is the one this crate's function signatures were
/// written from.
///
/// Who established that, and how: in each of the five archives `include/windivert.h` is
/// 20,041 bytes with the SHA-256
/// `5017a1768c1592fd664c0c2d3d2d30f81fad4ab98d322b1914c6f0a33fcacdf9`. The session that
/// downloaded the archives computed that on 15 December 2026, from each zip stream in
/// memory, and it is recorded in `docs/findings/driver-policy.md` ("Provenance of the
/// downloaded archive", the paragraph "Who did what, for the four archives"). No human has
/// confirmed it independently: the owner's confirmation is outstanding. The safe
/// `WinDivert::load` rests on it for the four releases other than 2.2.2-A.
///
/// This is **not** what badwire accepts by default: that is [`DEFAULT_PINS`], the one release
/// it ships, and [`PinPolicy::default`] refuses the other four. It is two other things:
///
/// - what a caller may pin on purpose, as `PinPolicy::Pinned(KNOWN_RELEASES)`: the variant
///   runs of T-DRV-1 in the test VM do, to load each official release once (specification,
///   section 12);
/// - the libraries the safe `WinDivert::load` loads, once the caller's policy has verified
///   them: a library whose SHA-256 is that of one of these releases.
///
/// The header shows the signatures of the exports and the values of the flags, layers and
/// parameters. It does not show what a library does with them: what this crate says of the
/// behaviour of `WinDivertOpen` and of the library's entry point was read from the source of
/// release 2.2.2 only.
pub const KNOWN_RELEASES: &[DriverPins] = &[
    WINDIVERT_2_2_2_A,
    WINDIVERT_2_2_1_A,
    WINDIVERT_2_2_0_A,
    WINDIVERT_2_2_0_B,
    WINDIVERT_2_2_0_C,
];

/// Which WinDivert files the verification accepts. The caller passes it, so the service can
/// turn the pin off from its configuration (specification, section 3) and other releases can
/// be pinned without a change here. The default is [`DEFAULT_PINS`].
///
/// The Authenticode check always runs. The driver file needs a valid signature under either
/// policy; what the library needs depends on the policy, as the variants say.
///
/// Whatever the policy, the safe `WinDivert::load` loads only a library whose hash is that of
/// a release in [`KNOWN_RELEASES`]: other pins and [`PinPolicy::Unpinned`] verify files whose
/// exports this crate does not know, and those are loaded only through the `unsafe`
/// `WinDivert::load_unpinned`. The policy still decides first: with the default policy only
/// the files of [`DEFAULT_PINS`] are verified, so nothing else reaches the load.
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

    /// The x64 files of the five official archives, as `docs/findings/driver-policy.md`
    /// records them: the name, the SHA-256 of `WinDivert.dll` and that of `WinDivert64.sys`.
    const OFFICIAL: [(&str, &str, &str); 5] = [
        (
            "WinDivert 2.2.2-A x64",
            "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2",
            "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
        ),
        (
            "WinDivert 2.2.1-A x64",
            "4b0bdd875d02df084d87d1573bcecf393d67da4ab3ddcce725af2f477b90d87e",
            "8248306bcc5fae20fd4f3d5c44f962c85cddbe020b34a1799350ce2034154b7d",
        ),
        (
            "WinDivert 2.2.0-A x64",
            "6110bfa44667405179c3e15e12af1b62037e447ed59b054b19042032995e6c7e",
            "5c3e7bbb06ebb134bed7b1231fdf3139a2052cbe5e8c8418e54237933b51bb4e",
        ),
        (
            "WinDivert 2.2.0-B x64",
            "6110bfa44667405179c3e15e12af1b62037e447ed59b054b19042032995e6c7e",
            "d996bfeaeee6065c68e7898105e84639511e0a64efc5b975efdb7b2b09a55e33",
        ),
        (
            "WinDivert 2.2.0-C x64",
            "6110bfa44667405179c3e15e12af1b62037e447ed59b054b19042032995e6c7e",
            "66b458d7ad2ea9db7771f656892bf95a330cf243f4914cd01fbcdbd3b3eaacc3",
        ),
    ];

    #[test]
    fn the_known_releases_are_the_five_official_ones_and_the_default_is_still_one() {
        let known: Vec<(&str, String, String)> = KNOWN_RELEASES
            .iter()
            .map(|pins| (pins.name, pins.dll.to_string(), pins.sys.to_string()))
            .collect();
        let official: Vec<(&str, String, String)> = OFFICIAL
            .iter()
            .map(|(name, dll, sys)| (*name, (*dll).to_owned(), (*sys).to_owned()))
            .collect();
        assert_eq!(known, official);
        assert_eq!(
            KNOWN_RELEASES,
            [
                WINDIVERT_2_2_2_A,
                WINDIVERT_2_2_1_A,
                WINDIVERT_2_2_0_A,
                WINDIVERT_2_2_0_B,
                WINDIVERT_2_2_0_C
            ]
        );
        // What badwire accepts by default did not grow with what it knows.
        assert_eq!(DEFAULT_PINS, [WINDIVERT_2_2_2_A]);
        assert_eq!(PinPolicy::default(), PinPolicy::Pinned(DEFAULT_PINS));
        // No two known releases are the same pair of files, and no name is used twice.
        for (index, pins) in KNOWN_RELEASES.iter().enumerate() {
            for other in &KNOWN_RELEASES[index + 1..] {
                assert_ne!(pins.name, other.name);
                assert_ne!((pins.dll, pins.sys), (other.dll, other.sys));
                assert_ne!(pins.sys, other.sys);
            }
        }
    }

    #[test]
    fn the_default_policy_refuses_every_known_release_but_the_one_badwire_ships() {
        let policy = PinPolicy::default();
        for pins in KNOWN_RELEASES {
            let checked = policy.check(&pins.dll, &pins.sys);
            if *pins == WINDIVERT_2_2_2_A {
                assert_eq!(checked, Ok(Some(&DEFAULT_PINS[0])));
            } else {
                // The library of no other release is the pinned one, so the library is named.
                assert_eq!(checked, Err(DriverFile::Dll), "{}", pins.name);
            }
        }
    }

    #[test]
    fn the_known_releases_as_pins_name_the_release_of_each_pair_of_files() {
        let policy = PinPolicy::Pinned(KNOWN_RELEASES);
        for pins in KNOWN_RELEASES {
            assert_eq!(policy.check(&pins.dll, &pins.sys), Ok(Some(pins)), "{}", pins.name);
        }
        // The three 2.2.0 archives hold one library: the driver file decides which it is.
        assert_eq!(WINDIVERT_2_2_0_A.dll, WINDIVERT_2_2_0_B.dll);
        assert_eq!(WINDIVERT_2_2_0_B.dll, WINDIVERT_2_2_0_C.dll);
        let found = policy.check(&WINDIVERT_2_2_0_A.dll, &WINDIVERT_2_2_0_B.sys);
        assert_eq!(found.map(|pins| pins.map(|pins| pins.name)), Ok(Some("WinDivert 2.2.0-B x64")));
        let found = policy.check(&WINDIVERT_2_2_0_C.dll, &WINDIVERT_2_2_0_B.sys);
        assert_eq!(found, Ok(Some(&WINDIVERT_2_2_0_B)));
    }

    #[test]
    fn files_of_two_known_releases_do_not_pass_together() {
        let policy = PinPolicy::Pinned(KNOWN_RELEASES);
        // A 2.2.0 library with the 2.2.2 driver file: the library is known, the driver beside
        // it is that of no release with this library.
        assert_eq!(
            policy.check(&WINDIVERT_2_2_0_A.dll, &WINDIVERT_2_2_2_A.sys),
            Err(DriverFile::Sys)
        );
        assert_eq!(
            policy.check(&WINDIVERT_2_2_2_A.dll, &WINDIVERT_2_2_1_A.sys),
            Err(DriverFile::Sys)
        );
        assert_eq!(policy.check(&OTHER.dll, &WINDIVERT_2_2_1_A.sys), Err(DriverFile::Dll));
    }
}
