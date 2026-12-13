// SPDX-License-Identifier: MIT OR Apache-2.0
//! A reader for classic pcap files of raw IP packets.
//!
//! This is the smallest reader that lets [`SimBackend`](super::SimBackend)
//! replay a capture: the classic pcap format in either byte order, with
//! microsecond or nanosecond timestamps, and only the link types whose
//! records are bare IP packets, which is what the engine works on. Malformed
//! input gives an error and never panics.
// TODO(interface-questions Q25): pcapng and Ethernet captures are not read,
// and a pcap says nothing of a packet's direction.

use std::fmt;
use std::io;

use badwire_core::Nanos;

/// Magic number of a pcap file with microsecond timestamps.
const MAGIC_MICROS: u32 = 0xA1B2_C3D4;
/// Magic number of a pcap file with nanosecond timestamps.
const MAGIC_NANOS: u32 = 0xA1B2_3C4D;
/// First four bytes of a pcapng file, which this reader does not read.
const MAGIC_PCAPNG: u32 = 0x0A0D_0D0A;

/// Link types whose records are bare IP packets: `LINKTYPE_RAW`,
/// `LINKTYPE_IPV4` and `LINKTYPE_IPV6`.
const RAW_IP_LINK_TYPES: [u32; 3] = [101, 228, 229];

/// Length of the file header.
const FILE_HEADER_LEN: usize = 24;
/// Length of the header before each record's bytes.
const RECORD_HEADER_LEN: usize = 16;
/// The longest IP packet: an IPv6 header and a full 16-bit payload length.
const MAX_PACKET_LEN: usize = 40 + 0xFFFF;

/// Why a pcap file could not be read.
#[derive(Debug)]
#[non_exhaustive]
pub enum PcapError {
    /// The file could not be read.
    Io(io::Error),
    /// The file ends inside its header or inside a record.
    Truncated,
    /// The file does not start with a pcap magic number.
    BadMagic(u32),
    /// The file is pcapng, which is not read yet.
    PcapNg,
    /// The file's link type is not one whose records are bare IP packets.
    UnsupportedLinkType(u32),
    /// A record is empty, longer than any IP packet, or longer than the
    /// packet it says it was cut from.
    BadRecordLength {
        /// The record's position in the file, counted from zero.
        record: usize,
        /// The length the record claims, in bytes.
        len: u32,
    },
    /// A record's timestamp has a fraction of a second that is a second or
    /// more.
    BadTimestamp {
        /// The record's position in the file, counted from zero.
        record: usize,
    },
    /// A record holds only part of its packet, because the capture was
    /// taken with a snapshot length. It cannot be replayed.
    CutShort {
        /// The record's position in the file, counted from zero.
        record: usize,
    },
}

impl fmt::Display for PcapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "could not read the pcap file: {error}"),
            Self::Truncated => f.write_str("the pcap file ends inside a header or a record"),
            Self::BadMagic(magic) => write!(f, "not a pcap file (magic number {magic:#010x})"),
            Self::PcapNg => f.write_str("pcapng files are not supported, only classic pcap"),
            Self::UnsupportedLinkType(link_type) => {
                write!(f, "pcap link type {link_type} is not raw IP (101, 228 or 229)")
            }
            Self::BadRecordLength { record, len } => {
                write!(f, "pcap record {record} has an impossible length of {len} bytes")
            }
            Self::BadTimestamp { record } => {
                write!(f, "pcap record {record} has a timestamp fraction of a second or more")
            }
            Self::CutShort { record } => {
                write!(f, "pcap record {record} holds only part of its packet")
            }
        }
    }
}

impl std::error::Error for PcapError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for PcapError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// One packet of a pcap file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PcapRecord {
    /// The record's timestamp, counted from the first record of the file.
    /// It is never earlier than the record before it.
    pub(super) offset: Nanos,
    /// The IP packet.
    pub(super) bytes: Vec<u8>,
}

/// The byte order and timestamp unit a file's magic number announces.
#[derive(Clone, Copy)]
struct Format {
    big_endian: bool,
    nanos: bool,
}

impl Format {
    /// Reads the `u32` at `offset`, or `None` if `bytes` ends before it.
    fn u32_at(self, bytes: &[u8], offset: usize) -> Option<u32> {
        let end = offset.checked_add(4)?;
        let field: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
        Some(if self.big_endian { u32::from_be_bytes(field) } else { u32::from_le_bytes(field) })
    }

    /// A record timestamp in nanoseconds since the file's epoch, or `None`
    /// if the fraction is a whole second or more.
    fn timestamp(self, seconds: u32, fraction: u32) -> Option<u64> {
        let (per_second, unit) = if self.nanos { (1_000_000_000, 1) } else { (1_000_000, 1_000) };
        if fraction >= per_second {
            return None;
        }
        // At most 2^32 seconds and one more: far below `u64::MAX`.
        Some(
            u64::from(seconds)
                .saturating_mul(1_000_000_000)
                .saturating_add(u64::from(fraction).saturating_mul(unit)),
        )
    }
}

/// Parses a whole classic pcap file held in memory.
///
/// Records come back in file order. Timestamps are made relative to the
/// first record, and a record stamped earlier than the one before it takes
/// that one's time, so the offsets never decrease.
pub(super) fn parse(file: &[u8]) -> Result<Vec<PcapRecord>, PcapError> {
    let header = file.get(..FILE_HEADER_LEN).ok_or(PcapError::Truncated)?;
    let little = Format { big_endian: false, nanos: false };
    let magic = little.u32_at(header, 0).ok_or(PcapError::Truncated)?;
    let format = match magic {
        MAGIC_MICROS => little,
        MAGIC_NANOS => Format { big_endian: false, nanos: true },
        _ => match magic.swap_bytes() {
            MAGIC_MICROS => Format { big_endian: true, nanos: false },
            MAGIC_NANOS => Format { big_endian: true, nanos: true },
            _ if magic == MAGIC_PCAPNG => return Err(PcapError::PcapNg),
            _ => return Err(PcapError::BadMagic(magic)),
        },
    };
    // The whole field is compared. Its high bits can describe a frame check
    // sequence, which a raw IP capture does not have.
    let link_type = format.u32_at(header, 20).ok_or(PcapError::Truncated)?;
    if !RAW_IP_LINK_TYPES.contains(&link_type) {
        return Err(PcapError::UnsupportedLinkType(link_type));
    }

    let mut records = Vec::new();
    let mut rest = file.get(FILE_HEADER_LEN..).unwrap_or_default();
    let mut first_timestamp = None;
    let mut previous_offset = 0;
    while !rest.is_empty() {
        let record = records.len();
        let header = rest.get(..RECORD_HEADER_LEN).ok_or(PcapError::Truncated)?;
        let seconds = format.u32_at(header, 0).ok_or(PcapError::Truncated)?;
        let fraction = format.u32_at(header, 4).ok_or(PcapError::Truncated)?;
        let captured_len = format.u32_at(header, 8).ok_or(PcapError::Truncated)?;
        let original_len = format.u32_at(header, 12).ok_or(PcapError::Truncated)?;

        let len = usize::try_from(captured_len)
            .ok()
            .filter(|len| (1..=MAX_PACKET_LEN).contains(len))
            .ok_or(PcapError::BadRecordLength { record, len: captured_len })?;
        if original_len > captured_len {
            return Err(PcapError::CutShort { record });
        }
        if original_len < captured_len {
            return Err(PcapError::BadRecordLength { record, len: captured_len });
        }
        let body = rest.get(RECORD_HEADER_LEN..).unwrap_or_default();
        let bytes = body.get(..len).ok_or(PcapError::Truncated)?;
        rest = body.get(len..).unwrap_or_default();

        let timestamp =
            format.timestamp(seconds, fraction).ok_or(PcapError::BadTimestamp { record })?;
        let first = *first_timestamp.get_or_insert(timestamp);
        let offset = timestamp.saturating_sub(first).max(previous_offset);
        previous_offset = offset;
        records.push(PcapRecord { offset: Nanos::new(offset), bytes: bytes.to_vec() });
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use badwire_core::Nanos;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{MAX_PACKET_LEN, PcapError, parse};

    /// Builds a pcap file. `swap` writes it big-endian.
    fn file(magic: u32, swap: bool, link_type: u32, records: &[(u32, u32, &[u8])]) -> Vec<u8> {
        let put32 = |out: &mut Vec<u8>, value: u32| {
            out.extend_from_slice(&if swap { value.to_be_bytes() } else { value.to_le_bytes() });
        };
        let put16 = |out: &mut Vec<u8>, value: u16| {
            out.extend_from_slice(&if swap { value.to_be_bytes() } else { value.to_le_bytes() });
        };
        let mut out = Vec::new();
        put32(&mut out, magic);
        put16(&mut out, 2);
        put16(&mut out, 4);
        put32(&mut out, 0);
        put32(&mut out, 0);
        put32(&mut out, 262_144);
        put32(&mut out, link_type);
        for (seconds, fraction, bytes) in records {
            let len = u32::try_from(bytes.len()).unwrap();
            put32(&mut out, *seconds);
            put32(&mut out, *fraction);
            put32(&mut out, len);
            put32(&mut out, len);
            out.extend_from_slice(bytes);
        }
        out
    }

    const MICROS: u32 = 0xA1B2_C3D4;
    const NANOS: u32 = 0xA1B2_3C4D;

    #[test]
    fn reads_records_in_order_with_offsets_from_the_first() {
        let records: [(u32, u32, &[u8]); 3] =
            [(100, 999_000, &[0x45, 1]), (101, 250, &[0x45, 2, 3]), (103, 0, &[0x60])];
        let parsed = parse(&file(MICROS, false, 101, &records)).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].offset, Nanos::ZERO);
        assert_eq!(parsed[0].bytes, [0x45, 1]);
        assert_eq!(parsed[1].offset, Nanos::new(1_250_000));
        assert_eq!(parsed[1].bytes, [0x45, 2, 3]);
        assert_eq!(parsed[2].offset, Nanos::new(2_001_000_000));
        assert_eq!(parsed[2].bytes, [0x60]);
    }

    #[test]
    fn reads_both_byte_orders_and_both_timestamp_units() {
        let records: [(u32, u32, &[u8]); 2] = [(5, 100, &[0x45]), (5, 600, &[0x45, 0xAA])];
        for swap in [false, true] {
            let micros = parse(&file(MICROS, swap, 228, &records)).unwrap();
            assert_eq!(micros[1].offset, Nanos::new(500_000), "microseconds, swapped: {swap}");
            assert_eq!(micros[1].bytes, [0x45, 0xAA]);

            let nanos = parse(&file(NANOS, swap, 229, &records)).unwrap();
            assert_eq!(nanos[1].offset, Nanos::new(500), "nanoseconds, swapped: {swap}");
        }
    }

    #[test]
    fn a_file_with_no_records_is_empty() {
        assert_eq!(parse(&file(MICROS, false, 101, &[])).unwrap(), []);
    }

    #[test]
    fn timestamps_that_go_back_are_clamped() {
        let records: [(u32, u32, &[u8]); 3] = [(10, 0, &[1]), (9, 0, &[2]), (10, 5, &[3])];
        let parsed = parse(&file(MICROS, false, 101, &records)).unwrap();
        let offsets: Vec<u64> = parsed.iter().map(|record| record.offset.as_u64()).collect();
        assert_eq!(offsets, [0, 0, 5_000]);
    }

    #[test]
    fn a_link_type_with_high_bits_set_is_not_raw_ip() {
        let records: [(u32, u32, &[u8]); 1] = [(0, 0, &[0x45])];
        let result = parse(&file(MICROS, false, 0x1000_0065, &records));
        assert!(matches!(result, Err(PcapError::UnsupportedLinkType(0x1000_0065))));
    }

    #[test]
    fn accepts_the_longest_ip_packet_and_nothing_longer() {
        let longest = vec![0x60; 65_575];
        let parsed = parse(&file(MICROS, false, 229, &[(0, 0, &longest)])).unwrap();
        assert_eq!(parsed[0].bytes.len(), 65_575);

        let too_long = vec![0x60; 65_576];
        assert!(matches!(
            parse(&file(MICROS, false, 229, &[(0, 0, &too_long)])),
            Err(PcapError::BadRecordLength { record: 0, len: 65_576 })
        ));
    }

    #[test]
    fn rejects_a_record_longer_than_its_packet() {
        let mut odd = file(MICROS, false, 101, &[]);
        odd.extend_from_slice(&[0; 8]);
        odd.extend_from_slice(&4_u32.to_le_bytes());
        odd.extend_from_slice(&2_u32.to_le_bytes());
        odd.extend_from_slice(&[0x45, 0, 0, 2]);
        assert!(matches!(parse(&odd), Err(PcapError::BadRecordLength { record: 0, len: 4 })));
    }

    #[test]
    fn rejects_a_fraction_of_a_second_or_more() {
        let packet: &[u8] = &[0x45];
        let last_micro = [(1, 999_999, packet)];
        assert!(parse(&file(MICROS, false, 101, &last_micro)).is_ok());
        let one_second_of_micros = [(0, 0, packet), (1, 1_000_000, packet)];
        assert!(matches!(
            parse(&file(MICROS, false, 101, &one_second_of_micros)),
            Err(PcapError::BadTimestamp { record: 1 })
        ));

        // The same number is a valid count of nanoseconds.
        let nanos = parse(&file(NANOS, false, 101, &one_second_of_micros)).unwrap();
        assert_eq!(nanos[1].offset, Nanos::new(1_001_000_000));
        let one_second_of_nanos = [(1, 1_000_000_000, packet)];
        assert!(matches!(
            parse(&file(NANOS, true, 101, &one_second_of_nanos)),
            Err(PcapError::BadTimestamp { record: 0 })
        ));
    }

    #[test]
    fn rejects_what_is_not_classic_raw_ip_pcap() {
        let ethernet = file(MICROS, false, 1, &[]);
        assert!(matches!(parse(&ethernet), Err(PcapError::UnsupportedLinkType(1))));

        let mut pcapng = vec![0x0A, 0x0D, 0x0D, 0x0A];
        pcapng.resize(64, 0);
        assert!(matches!(parse(&pcapng), Err(PcapError::PcapNg)));

        let text = b"this is not a capture file at all";
        assert!(matches!(parse(text), Err(PcapError::BadMagic(_))));
    }

    #[test]
    fn rejects_truncated_files() {
        let records: [(u32, u32, &[u8]); 1] = [(1, 2, &[0x45, 0, 0, 20])];
        let whole = file(MICROS, false, 101, &records);
        assert!(parse(&whole).is_ok());
        // Every proper prefix that cuts the header or the record is an error.
        for cut in (0..24).chain(25..whole.len()) {
            assert!(matches!(parse(&whole[..cut]), Err(PcapError::Truncated)), "cut at {cut}");
        }
    }

    #[test]
    fn rejects_impossible_record_lengths() {
        let mut empty = file(MICROS, false, 101, &[]);
        empty.extend_from_slice(&[0; 16]);
        assert!(matches!(parse(&empty), Err(PcapError::BadRecordLength { record: 0, len: 0 })));

        // A length field far beyond the file must not be allocated or read.
        let mut huge = file(MICROS, false, 101, &[(0, 0, &[0x45])]);
        huge.extend_from_slice(&[0; 8]);
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            parse(&huge),
            Err(PcapError::BadRecordLength { record: 1, len: u32::MAX })
        ));
    }

    #[test]
    fn rejects_packets_cut_by_a_snapshot_length() {
        let mut cut = file(MICROS, false, 101, &[]);
        cut.extend_from_slice(&[0; 8]);
        cut.extend_from_slice(&4_u32.to_le_bytes());
        cut.extend_from_slice(&1500_u32.to_le_bytes());
        cut.extend_from_slice(&[0x45, 0, 5, 220]);
        assert!(matches!(parse(&cut), Err(PcapError::CutShort { record: 0 })));
    }

    #[test]
    fn errors_describe_themselves() {
        assert_eq!(
            PcapError::UnsupportedLinkType(1).to_string(),
            "pcap link type 1 is not raw IP (101, 228 or 229)"
        );
        assert_eq!(
            PcapError::BadMagic(0x1234).to_string(),
            "not a pcap file (magic number 0x00001234)"
        );
    }

    /// Records as a capture tool could write them: any time, a fraction
    /// within the second, and a short body.
    fn records() -> impl Strategy<Value = Vec<(u32, u32, Vec<u8>)>> {
        let record = (any::<u32>(), 0_u32..1_000_000, prop::collection::vec(any::<u8>(), 1..48));
        prop::collection::vec(record, 0..12)
    }

    proptest! {
        // A fixed seed keeps tier 1 deterministic (specification, section
        // 12). No regression files are written.
        #![proptest_config(ProptestConfig {
            cases: 1000,
            rng_seed: RngSeed::Fixed(0x6261_6477_6972_6506),
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        /// A well-formed file gives back every record's bytes, in order,
        /// at offsets that never decrease.
        #[test]
        fn well_formed_files_round_trip(
            swap in any::<bool>(),
            nanos in any::<bool>(),
            records in records(),
        ) {
            let borrowed: Vec<(u32, u32, &[u8])> = records
                .iter()
                .map(|(seconds, fraction, bytes)| (*seconds, *fraction, bytes.as_slice()))
                .collect();
            let bytes = file(if nanos { NANOS } else { MICROS }, swap, 101, &borrowed);
            let parsed = parse(&bytes).unwrap();

            prop_assert_eq!(parsed.len(), records.len());
            let mut previous = Nanos::ZERO;
            for (parsed, (_, _, expected)) in parsed.iter().zip(&records) {
                prop_assert_eq!(&parsed.bytes, expected);
                prop_assert!(parsed.offset >= previous);
                previous = parsed.offset;
            }
            if let Some(first) = parsed.first() {
                prop_assert_eq!(first.offset, Nanos::ZERO);
            }
        }

        /// Malformed input gives an error and never panics: a well-formed
        /// file is cut at any point and has any of its bytes overwritten.
        /// Whatever still parses holds only whole, non-empty packets.
        #[test]
        fn damaged_files_never_panic(
            swap in any::<bool>(),
            nanos in any::<bool>(),
            records in records(),
            cut in any::<prop::sample::Index>(),
            damage in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..6),
        ) {
            let borrowed: Vec<(u32, u32, &[u8])> = records
                .iter()
                .map(|(seconds, fraction, bytes)| (*seconds, *fraction, bytes.as_slice()))
                .collect();
            let mut bytes = file(if nanos { NANOS } else { MICROS }, swap, 101, &borrowed);
            for (position, value) in damage {
                let position = position.index(bytes.len());
                bytes[position] = value;
            }
            bytes.truncate(cut.index(bytes.len() + 1));

            if let Ok(parsed) = parse(&bytes) {
                let mut previous = Nanos::ZERO;
                for record in parsed {
                    prop_assert!(!record.bytes.is_empty());
                    prop_assert!(record.bytes.len() <= MAX_PACKET_LEN);
                    prop_assert!(record.offset >= previous);
                    previous = record.offset;
                }
            }
        }

        /// Bytes that were never a capture file do not panic either.
        #[test]
        fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
            let _ = parse(&bytes);
        }
    }
}
