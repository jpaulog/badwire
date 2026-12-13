// SPDX-License-Identifier: MIT OR Apache-2.0
//! The error type shared by every parser, mutator and builder.

use core::fmt;

/// Why a packet could not be parsed, changed or built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The input ends before the structure being read, or a length field
    /// claims more bytes than the input holds.
    Truncated,
    /// The IP version field is not the one expected (4 or 6).
    BadVersion,
    /// A header length field is below its minimum.
    BadHeaderLength,
    /// A length field is inconsistent: an IPv4 total length shorter than its
    /// header, or a UDP length outside the datagram.
    BadLength,
    /// An IPv4 or TCP option is malformed: a length below 2 or past the end
    /// of the options.
    BadOption,
    /// The output buffer is too small for what is being written.
    BufferTooSmall,
    /// A value does not fit its field, for example a DSCP above 63.
    InvalidValue,
    /// An offset or length lies outside the payload.
    OutOfRange,
    /// The operation does not apply to this packet: a DF bit on IPv6, a TCP
    /// change on a UDP packet, or IPv4 and IPv6 addresses mixed.
    Unsupported,
    /// The operation does not apply to an IP fragment: its TCP, UDP, ICMP or
    /// ICMPv6 checksum covers bytes that are not here, or lies in a header
    /// this fragment cuts short, or changing its length would leave a gap
    /// in the datagram.
    Fragment,
    /// The MSS can be set only on a segment with SYN set.
    NotSyn,
    /// The SYN carries no MSS option to rewrite.
    NoMssOption,
    /// An ICMP error must not be sent in reply to this packet (RFC 1122,
    /// section 3.2.2, and RFC 4443, section 2.4).
    IcmpNotPermitted,
    /// A DNS label uses a reserved type, or a name is longer than 255 bytes.
    BadDnsName,
    /// A DNS compression pointer does not point strictly backwards, or a name
    /// follows too many pointers.
    DnsPointerLoop,
    /// The DNS message carries no question.
    NoDnsQuestion,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Truncated => "input truncated",
            Self::BadVersion => "unexpected IP version",
            Self::BadHeaderLength => "header length below minimum",
            Self::BadLength => "inconsistent length field",
            Self::BadOption => "malformed option",
            Self::BufferTooSmall => "output buffer too small",
            Self::InvalidValue => "value does not fit its field",
            Self::OutOfRange => "offset or length outside the payload",
            Self::Unsupported => "operation does not apply to this packet",
            Self::Fragment => "packet is an IP fragment",
            Self::NotSyn => "segment is not a SYN",
            Self::NoMssOption => "SYN has no MSS option",
            Self::IcmpNotPermitted => "an ICMP error must not answer this packet",
            Self::BadDnsName => "malformed DNS name",
            Self::DnsPointerLoop => "DNS compression pointer loop",
            Self::NoDnsQuestion => "DNS message has no question",
        };
        f.write_str(text)
    }
}

impl core::error::Error for Error {}
