// SPDX-License-Identifier: MIT OR Apache-2.0
//! The rule the engine is given: its identity, what it matches and the
//! chain of module settings it applies (specification, section 5, Rule
//! model).
//!
//! This is the minimal rule of M1: what `rule.add` needs for `delay`,
//! random `loss` and `blackhole` on traffic picked by direction, IP
//! version, protocol, addresses and ports. The full rule and target schema
//! is frozen in M3 and grows from these types by addition.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::net::IpAddr;

use badwire_packet::TransportKind;

use crate::packet::Layout;
use crate::{Direction, IpVersion, Nanos, Packet, ParamError};

/// The identity of a rule inside one engine.
///
/// The host chooses it and the engine only compares it: two rules in one
/// engine never share an identity, and
/// [`Command::RuleRemove`](crate::Command::RuleRemove) and the per-rule
/// statistics name a rule by it. It is a number and not the rule's name, so
/// that naming a rule on the packet path and in a statistics snapshot
/// copies eight bytes and allocates nothing.
///
/// A host should not give the identity of a removed rule to a different
/// rule during one run: statistics and events that name the old rule would
/// then seem to continue.
///
/// The identity is also an input of the random streams of the rule's
/// modules (see [`Rule::seed`]): a run reproduces the decisions of an
/// earlier one only if the host gives each rule the same identity again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct RuleId(pub u64);

/// One rule: which packets it claims, and the chain of modules it runs on
/// them (specification, section 5, Rule model).
///
/// Every field is public and the type has a [`Default`], so a host writes
/// only what it sets, and a field added in a later milestone breaks no
/// caller that builds the value with `..Default::default()` (or
/// `..Rule::default()`):
///
/// ```
/// use badwire_core::{
///     DelaySettings, Direction, ModuleSettings, Nanos, PortRange, Predicate, Rule, RuleId,
/// };
///
/// # fn main() -> Result<(), badwire_core::PredicateError> {
/// let rule = Rule {
///     id: RuleId(1),
///     name: "slow-dns".into(),
///     priority: 100,
///     predicate: Predicate {
///         direction: Some(Direction::Outbound),
///         protocol: Some(17),
///         remote_ports: Some(PortRange::new(53, 53)?),
///         ..Predicate::default()
///     },
///     chain: vec![ModuleSettings::Delay(DelaySettings::constant(Nanos::from_millis(200)))],
///     ..Rule::default()
/// };
/// assert!(rule.enabled);
/// # Ok(())
/// # }
/// ```
///
/// A value of this type is always valid: the types of its fields refuse
/// what they cannot hold when they are built. The engine therefore refuses
/// a rule only for its identity
/// ([`EngineError::DuplicateRule`](crate::EngineError::DuplicateRule)).
/// It sets no limit on the number of rules, on the length of a name or on
/// the length of a chain: whatever decodes rules from a client bounds them
/// before it builds one (specification, section 10, Input limits).
///
/// # What is not here yet
///
/// These parts of the specification's rule are additions of later
/// milestones:
///
/// - `when` conditions, the filter language and a `direction` for each
///   module: M2.
/// - `scope`: with the first module that keeps state for each scope (M2).
///   Until then a module has one scope, the rule. Its `host` and `flow`
///   values need the flow table (M4), and `process` needs application
///   targeting (M5).
/// - `ttl`, `tags` and `continue`: M3, with the rule and target schema.
/// - Target groups and process selectors: M5.
/// - The override of the protected ports for one rule
///   (`--allow-protected`): with the engine's list of exempted ports
///   (specification, section 10), which is not built yet.
// TODO(interface-questions Q41): the override of the protected ports for
// one rule is a field of this type, added with the engine's exemption list
// and before any host runs rules on live traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// The rule's identity, chosen by the host.
    pub id: RuleId,
    /// The rule's name, for people: the engine never reads it and does not
    /// require it to be unique. Events and statistics name a rule by its
    /// [`id`](Rule::id); the host maps that back to the name.
    pub name: String,
    /// Rules are checked in descending priority, and the first match
    /// claims the packet. Rules of equal priority are checked in the order
    /// they were added. Any value is valid.
    pub priority: i32,
    /// A disabled rule claims no packet. The default is `true`.
    pub enabled: bool,
    /// The rule's seed offset. The engine derives the random stream of
    /// each of the rule's modules from the run seed, the rule's
    /// [`id`](Rule::id), this value and the module's place in the chain.
    /// Two runs with the same run seed, the same identity and offset for
    /// the rule and the same packets in the same order make the same
    /// decisions for the rule, whatever other rules exist (specification,
    /// sections 2 and 6). The identity is part of what a seed reproduces: a
    /// host that numbers its rules differently in a second run gets other
    /// decisions.
    pub seed: u64,
    /// Which packets the rule claims.
    pub predicate: Predicate,
    /// The modules the rule runs on every packet it claims, in this order
    /// (specification, section 4). An empty chain claims its packets and
    /// passes them unmodified.
    pub chain: Vec<ModuleSettings>,
}

impl Default for Rule {
    /// An enabled rule with identity zero, no name, priority zero, seed
    /// offset zero, a predicate that matches every packet and an empty
    /// chain.
    fn default() -> Self {
        Self {
            id: RuleId::default(),
            name: String::new(),
            priority: 0,
            enabled: true,
            seed: 0,
            predicate: Predicate::default(),
            chain: Vec::new(),
        }
    }
}

/// Which packets a rule claims: the minimal predicate of M1.
///
/// Every field is one constraint, and `None` means "any". A packet matches
/// when it meets every constraint that is set, so the default predicate
/// matches every packet. The fields are public and the type has a
/// [`Default`], as for [`Rule`], so a field added later breaks no caller
/// that builds the value with `..Default::default()`; they are also what a
/// capture backend reads to narrow what it diverts (specification, section
/// 3, Driver filter compilation).
///
/// # The default predicate is device-wide
///
/// A rule with the default predicate claims every IP packet of the machine.
/// The specification lets that run only with `--all-traffic` (section 5,
/// Target scopes; section 10). The engine does not check it: it takes any
/// predicate it is given. The check belongs to whatever decodes a rule
/// from a client, before it builds this type. Which layer that is, is open
/// for the maintainer (interface-questions, Q34).
///
/// # Local and remote
///
/// The local end of a packet is the one on this machine: the source of an
/// outbound packet and the destination of an inbound one.
///
/// A loopback packet is captured once, as outbound. Until the flow table
/// arrives (M4) the engine takes it as that: its source is its local end,
/// its destination its remote end, and a predicate for
/// [`Direction::Inbound`] does not match it. This differs from the
/// specification both ways. There, `up` on a loopback flow means from the
/// connection's initiator to its listener (section 5, Direction and
/// loopback). Here, a predicate for [`Direction::Outbound`] also matches
/// the listener's replies, which the specification calls `down`, and a
/// predicate for [`Direction::Inbound`] matches no loopback packet. The
/// engine cannot know the initiator without that table.
///
/// The local and remote ends of a loopback reply are therefore swapped
/// against its request. A predicate with `remote_ports` naming a
/// listener's port matches the requests sent to that listener, but not its
/// replies: in a reply that port is the local port.
///
/// # Packets a constraint cannot be checked on
///
/// A constraint on ports matches only a packet whose TCP or UDP header was
/// parsed. A packet of another protocol, and an IP fragment that does not
/// hold that header, do not match it and pass unimpaired.
///
/// # What is not here yet
///
/// One value for each key is all M1 needs. Lists of values and `not`
/// arrive with the target schema (M3), hostnames in M4, process selectors
/// and target groups in M5 and `forwarded` in M8, as further fields and as
/// types built around this one. The filter language, which also carries
/// raw filter text, arrives in M2. The `interface` key (section 5, Target
/// scopes) is not here either; the specification does not say in which
/// milestone it arrives.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Predicate {
    /// The direction the packet travels: `up` is
    /// [`Direction::Outbound`], `down` is [`Direction::Inbound`].
    pub direction: Option<Direction>,
    /// The IP version.
    pub ip_version: Option<IpVersion>,
    /// The IP protocol number of the packet's upper-layer protocol: 6 for
    /// TCP, 17 for UDP. For IPv6 it is the protocol after the extension
    /// headers.
    pub protocol: Option<u8>,
    /// The addresses of the local end.
    pub local_addrs: Option<AddrRange>,
    /// The addresses of the remote end.
    pub remote_addrs: Option<AddrRange>,
    /// The ports of the local end.
    pub local_ports: Option<PortRange>,
    /// The ports of the remote end.
    pub remote_ports: Option<PortRange>,
}

impl Predicate {
    /// Whether the packet meets every constraint that is set. A packet with
    /// no layout, because it was not parsed or did not parse, matches
    /// nothing, the default predicate included: it passes unmodified
    /// (specification, section 2, Packet path).
    ///
    /// The cost is constant: a few comparisons and reads of the header.
    pub(crate) fn matches(&self, packet: &Packet) -> bool {
        let Some(layout) = packet.layout() else { return false };
        let direction = packet.meta().direction;
        if self.direction.is_some_and(|wanted| wanted != direction) {
            return false;
        }
        if self.ip_version.is_some_and(|wanted| wanted != layout.version) {
            return false;
        }
        if self.protocol.is_some_and(|wanted| wanted != layout.protocol) {
            return false;
        }
        let bytes = packet.bytes();
        let outbound = direction == Direction::Outbound;
        if self.local_addrs.is_some() || self.remote_addrs.is_some() {
            let Some((source, destination)) = addresses(bytes, layout.version) else {
                return false;
            };
            let (local, remote) =
                if outbound { (source, destination) } else { (destination, source) };
            if self.local_addrs.is_some_and(|range| !range.contains(local))
                || self.remote_addrs.is_some_and(|range| !range.contains(remote))
            {
                return false;
            }
        }
        if self.local_ports.is_some() || self.remote_ports.is_some() {
            let Some((source, destination)) = ports(bytes, layout) else { return false };
            let (local, remote) =
                if outbound { (source, destination) } else { (destination, source) };
            if self.local_ports.is_some_and(|range| !range.contains(local))
                || self.remote_ports.is_some_and(|range| !range.contains(remote))
            {
                return false;
            }
        }
        true
    }
}

/// The source and destination addresses of a parsed packet. `None` only if
/// the bytes are shorter than the header the layout claims, which a parsed
/// packet's are not.
fn addresses(bytes: &[u8], version: IpVersion) -> Option<(IpAddr, IpAddr)> {
    match version {
        IpVersion::V4 => {
            let source: [u8; 4] = bytes.get(12..16)?.try_into().ok()?;
            let destination: [u8; 4] = bytes.get(16..20)?.try_into().ok()?;
            Some((IpAddr::from(source), IpAddr::from(destination)))
        }
        IpVersion::V6 => {
            let source: [u8; 16] = bytes.get(8..24)?.try_into().ok()?;
            let destination: [u8; 16] = bytes.get(24..40)?.try_into().ok()?;
            Some((IpAddr::from(source), IpAddr::from(destination)))
        }
    }
}

/// The source and destination ports, if a TCP or UDP header was parsed.
fn ports(bytes: &[u8], layout: &Layout) -> Option<(u16, u16)> {
    if !matches!(layout.transport, TransportKind::Tcp | TransportKind::Udp) {
        return None;
    }
    let start = usize::try_from(layout.transport_offset).ok()?;
    let header = bytes.get(start..start.checked_add(4)?)?;
    let source = u16::from_be_bytes([*header.first()?, *header.get(1)?]);
    let destination = u16::from_be_bytes([*header.get(2)?, *header.get(3)?]);
    Some((source, destination))
}

/// A range of IP addresses of one family, both ends included. One address
/// is a range whose ends are equal, and a prefix such as `10.0.0.0/8` is
/// the range from its first address to its last.
///
/// A range of IPv4 addresses matches no IPv6 packet and the reverse. An
/// IPv4-mapped IPv6 address is an IPv6 address here: it is not compared
/// with the IPv4 address it maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AddrRange {
    /// Never after `last`, and of the same family.
    first: IpAddr,
    last: IpAddr,
}

impl AddrRange {
    /// The addresses from `first` to `last`, both included.
    ///
    /// # Errors
    ///
    /// [`PredicateError::MixedFamilies`] if one address is IPv4 and the
    /// other IPv6, and [`PredicateError::Reversed`] if `first` is after
    /// `last`.
    pub fn new(first: IpAddr, last: IpAddr) -> Result<Self, PredicateError> {
        let in_order = match (first, last) {
            (IpAddr::V4(first), IpAddr::V4(last)) => first <= last,
            (IpAddr::V6(first), IpAddr::V6(last)) => first <= last,
            _ => return Err(PredicateError::MixedFamilies),
        };
        if in_order { Ok(Self { first, last }) } else { Err(PredicateError::Reversed) }
    }

    /// The first address of the range.
    #[must_use]
    pub fn first(&self) -> IpAddr {
        self.first
    }

    /// The last address of the range.
    #[must_use]
    pub fn last(&self) -> IpAddr {
        self.last
    }

    /// Whether `addr` is in the range. An address of the other family is
    /// not.
    pub(crate) fn contains(&self, addr: IpAddr) -> bool {
        match (self.first, self.last, addr) {
            (IpAddr::V4(first), IpAddr::V4(last), IpAddr::V4(addr)) => {
                first <= addr && addr <= last
            }
            (IpAddr::V6(first), IpAddr::V6(last), IpAddr::V6(addr)) => {
                first <= addr && addr <= last
            }
            _ => false,
        }
    }
}

/// A range of TCP or UDP ports, both ends included. One port is a range
/// whose ends are equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortRange {
    /// Never after `last`.
    first: u16,
    last: u16,
}

impl PortRange {
    /// The ports from `first` to `last`, both included.
    ///
    /// # Errors
    ///
    /// [`PredicateError::Reversed`] if `first` is after `last`.
    pub const fn new(first: u16, last: u16) -> Result<Self, PredicateError> {
        if first <= last { Ok(Self { first, last }) } else { Err(PredicateError::Reversed) }
    }

    /// The first port of the range.
    #[must_use]
    pub const fn first(&self) -> u16 {
        self.first
    }

    /// The last port of the range.
    #[must_use]
    pub const fn last(&self) -> u16 {
        self.last
    }

    /// Whether `port` is in the range.
    pub(crate) const fn contains(&self, port: u16) -> bool {
        self.first <= port && port <= self.last
    }
}

/// Why a part of a [`Predicate`] could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PredicateError {
    /// The first value of a range is after its last.
    Reversed,
    /// An address range has an IPv4 address at one end and an IPv6 address
    /// at the other.
    MixedFamilies,
}

impl fmt::Display for PredicateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Reversed => "the first value of a range is after its last",
            Self::MixedFamilies => "an address range mixes IPv4 and IPv6",
        })
    }
}

impl core::error::Error for PredicateError {}

/// The settings of one module in a rule's chain: which impairment it is
/// and its parameters, already parsed and checked (specification,
/// section 4).
///
/// There is one variant for each module the engine has, named as the
/// specification names the module. The type is not `#[non_exhaustive]`: a
/// new module must fail to compile wherever settings are matched, until it
/// is handled. M1 has three modules; the others arrive in M2 and M4.
///
/// A value of this type is always valid. The settings of a module refuse a
/// parameter outside its range when they are built, with the
/// [`ParamError`] that [`Module::set_param`](crate::Module::set_param)
/// gives for the same value in a live change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleSettings {
    /// `delay`: holds each packet for a time.
    Delay(DelaySettings),
    /// `loss`: drops packets at random.
    Loss(LossSettings),
    /// `blackhole`: drops every packet silently, like a pulled cable. It
    /// has no parameters.
    Blackhole,
}

/// The settings of a `delay` module (specification, section 4, Timing).
///
/// M1 has the constant delay only. `jitter`, `distribution`, `correlation`
/// and `keep_order` arrive in M2, as further ways to build this type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelaySettings {
    /// `time`.
    pub(crate) time: Nanos,
}

impl DelaySettings {
    /// A delay of `time` for every packet, measured from the packet's
    /// capture time. Every time is valid, zero and [`Nanos::MAX`] included.
    #[must_use]
    pub const fn constant(time: Nanos) -> Self {
        Self { time }
    }
}

/// The settings of a `loss` module (specification, section 4, Loss).
///
/// M1 has random loss only. The `gilbert`, `state` and `pattern` models
/// arrive in M2, as further ways to build this type.
#[derive(Debug, Clone, PartialEq)]
pub struct LossSettings {
    /// `rate`: never NaN, and from 0 to 1. Private, so that every write
    /// goes through the check that the hand-written `Eq` relies on.
    rate: f64,
    /// `correlation`: never NaN, and from 0 to 1.
    correlation: f64,
}

/// The fields are never NaN, so equality is reflexive.
impl Eq for LossSettings {}

impl LossSettings {
    /// Random loss: each packet is dropped with probability `rate`, a
    /// fraction from 0 to 1, with no `correlation`.
    ///
    /// # Errors
    ///
    /// [`ParamError::OutOfRange`] if `rate` is not a number from 0 to 1.
    pub fn random(rate: f64) -> Result<Self, ParamError> {
        Ok(Self { rate: probability(rate)?, correlation: 0.0 })
    }

    /// The same settings with `correlation`, a fraction from 0 to 1 with
    /// the meaning it has in Linux netem: each packet's random value is
    /// `(1 - correlation) * u + correlation * x`, with `u` a fresh draw and
    /// `x` the value of the packet before, and the packet is dropped when
    /// the value is below `rate`. Losses then come in bursts, and above 0
    /// the share of packets dropped is no longer `rate`: lower for a rate
    /// below one half, higher above it (specification, section 4,
    /// Randomness; interface-questions, Q56).
    ///
    /// # Errors
    ///
    /// [`ParamError::OutOfRange`] if `correlation` is not a number from 0
    /// to 1.
    pub fn with_correlation(self, correlation: f64) -> Result<Self, ParamError> {
        Ok(Self { correlation: probability(correlation)?, ..self })
    }

    /// `rate`, a fraction from 0 to 1.
    pub(crate) fn rate(&self) -> f64 {
        self.rate
    }

    /// `correlation`, a fraction from 0 to 1.
    pub(crate) fn correlation(&self) -> f64 {
        self.correlation
    }

    /// Changes `rate`, for a live parameter change.
    ///
    /// # Errors
    ///
    /// [`ParamError::OutOfRange`] if `rate` is not a number from 0 to 1;
    /// the settings are then unchanged.
    pub(crate) fn set_rate(&mut self, rate: f64) -> Result<(), ParamError> {
        self.rate = probability(rate)?;
        Ok(())
    }

    /// Changes `correlation`, for a live parameter change.
    ///
    /// # Errors
    ///
    /// [`ParamError::OutOfRange`] if `correlation` is not a number from 0
    /// to 1; the settings are then unchanged.
    pub(crate) fn set_correlation(&mut self, correlation: f64) -> Result<(), ParamError> {
        self.correlation = probability(correlation)?;
        Ok(())
    }
}

/// Checks a probability: a number from 0 to 1, which a NaN is not. A
/// negative zero comes back as zero, so equal settings have equal bits.
fn probability(value: f64) -> Result<f64, ParamError> {
    if (0.0..=1.0).contains(&value) { Ok(value + 0.0) } else { Err(ParamError::OutOfRange) }
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{
        AddrRange, DelaySettings, LossSettings, ModuleSettings, PortRange, Predicate,
        PredicateError, Rule, RuleId,
    };
    use crate::{Direction, IpVersion, Nanos, ParamError};

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn v6(last: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last))
    }

    #[test]
    fn a_default_rule_is_enabled_matches_everything_and_does_nothing() {
        let rule = Rule::default();
        assert_eq!(rule.id, RuleId(0));
        assert!(rule.name.is_empty());
        assert_eq!(rule.priority, 0);
        assert!(rule.enabled, "a rule is on unless it says otherwise");
        assert_eq!(rule.seed, 0);
        assert_eq!(rule.predicate, Predicate::default());
        assert!(rule.chain.is_empty());
    }

    #[test]
    fn a_default_predicate_has_no_constraint() {
        let predicate = Predicate::default();
        assert_eq!(predicate.direction, None);
        assert_eq!(predicate.ip_version, None);
        assert_eq!(predicate.protocol, None);
        assert_eq!(predicate.local_addrs, None);
        assert_eq!(predicate.remote_addrs, None);
        assert_eq!(predicate.local_ports, None);
        assert_eq!(predicate.remote_ports, None);
    }

    #[test]
    fn a_rule_is_written_field_by_field_over_the_default() {
        let rule = Rule {
            id: RuleId(7),
            name: "slow-probe".into(),
            priority: 100,
            seed: 3,
            predicate: Predicate {
                direction: Some(Direction::Outbound),
                ip_version: Some(IpVersion::V4),
                protocol: Some(17),
                remote_addrs: Some(AddrRange::new(v4(10, 0, 0, 0), v4(10, 0, 0, 255)).unwrap()),
                remote_ports: Some(PortRange::new(5_000, 5_010).unwrap()),
                ..Predicate::default()
            },
            chain: vec![
                ModuleSettings::Delay(DelaySettings::constant(Nanos::from_millis(200))),
                ModuleSettings::Loss(LossSettings::random(0.02).unwrap()),
                ModuleSettings::Blackhole,
            ],
            ..Rule::default()
        };
        assert!(rule.enabled);
        assert_eq!(rule.chain.len(), 3);
        assert_eq!(rule.clone(), rule);
    }

    #[test]
    fn rule_ids_order_by_their_number() {
        assert!(RuleId(1) < RuleId(2));
        assert_eq!(RuleId(9), RuleId(9));
        assert_eq!(RuleId::default(), RuleId(0));
    }

    #[test]
    fn a_port_range_holds_both_ends() {
        let range = PortRange::new(1_024, 65_535).unwrap();
        assert_eq!((range.first(), range.last()), (1_024, 65_535));

        let one = PortRange::new(443, 443).unwrap();
        assert_eq!((one.first(), one.last()), (443, 443));

        let all = PortRange::new(0, u16::MAX).unwrap();
        assert_eq!((all.first(), all.last()), (0, 65_535));
    }

    #[test]
    fn a_reversed_port_range_is_refused() {
        assert_eq!(PortRange::new(2, 1), Err(PredicateError::Reversed));
        assert_eq!(PortRange::new(u16::MAX, 0), Err(PredicateError::Reversed));
    }

    #[test]
    fn an_address_range_holds_both_ends() {
        let range = AddrRange::new(v4(192, 0, 2, 0), v4(192, 0, 2, 255)).unwrap();
        assert_eq!((range.first(), range.last()), (v4(192, 0, 2, 0), v4(192, 0, 2, 255)));

        let one = AddrRange::new(v6(1), v6(1)).unwrap();
        assert_eq!((one.first(), one.last()), (v6(1), v6(1)));

        let everything_v4 = AddrRange::new(v4(0, 0, 0, 0), v4(255, 255, 255, 255)).unwrap();
        assert_eq!(everything_v4.first(), v4(0, 0, 0, 0));
    }

    #[test]
    fn an_address_range_compares_addresses_as_numbers() {
        // 10.0.1.0 is after 10.0.0.255, though its last byte is smaller.
        assert!(AddrRange::new(v4(10, 0, 0, 255), v4(10, 0, 1, 0)).is_ok());
        assert_eq!(
            AddrRange::new(v4(10, 0, 1, 0), v4(10, 0, 0, 255)),
            Err(PredicateError::Reversed)
        );
        assert!(AddrRange::new(v6(0x00ff), v6(0x0100)).is_ok());
        assert_eq!(AddrRange::new(v6(0x0100), v6(0x00ff)), Err(PredicateError::Reversed));
    }

    #[test]
    fn an_address_range_of_two_families_is_refused() {
        assert_eq!(AddrRange::new(v4(10, 0, 0, 1), v6(1)), Err(PredicateError::MixedFamilies));
        assert_eq!(AddrRange::new(v6(1), v4(10, 0, 0, 1)), Err(PredicateError::MixedFamilies));

        // An IPv4-mapped IPv6 address is an IPv6 address.
        let mapped = IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped());
        assert_eq!(AddrRange::new(v4(10, 0, 0, 1), mapped), Err(PredicateError::MixedFamilies));
    }

    #[test]
    fn the_predicate_error_says_what_is_wrong() {
        assert_eq!(
            PredicateError::Reversed.to_string(),
            "the first value of a range is after its last"
        );
        assert_eq!(
            PredicateError::MixedFamilies.to_string(),
            "an address range mixes IPv4 and IPv6"
        );
    }

    #[test]
    fn a_delay_takes_any_time() {
        for time in [Nanos::ZERO, Nanos::from_millis(150), Nanos::MAX] {
            assert_eq!(DelaySettings::constant(time).time, time);
        }
    }

    #[test]
    fn a_loss_rate_is_a_probability() {
        for rate in [0.0_f64, 0.025, 0.5, 1.0] {
            let loss = LossSettings::random(rate).unwrap();
            assert_eq!(loss.rate.to_bits(), rate.to_bits());
            assert_eq!(loss.correlation.to_bits(), 0.0_f64.to_bits(), "no correlation by default");
        }
        for rate in [-0.001, 1.000_001, 2.0, f64::INFINITY, f64::NEG_INFINITY, f64::NAN] {
            assert_eq!(LossSettings::random(rate), Err(ParamError::OutOfRange), "{rate}");
        }
    }

    #[test]
    fn a_loss_correlation_is_a_probability() {
        let loss = LossSettings::random(0.05).unwrap();
        for correlation in [0.0_f64, 0.25, 1.0] {
            let correlated = loss.clone().with_correlation(correlation).unwrap();
            assert_eq!(correlated.correlation.to_bits(), correlation.to_bits());
            assert_eq!(correlated.rate.to_bits(), 0.05_f64.to_bits(), "the rate is kept");
        }
        for correlation in [-0.5, 1.5, f64::INFINITY, f64::NAN] {
            assert_eq!(
                loss.clone().with_correlation(correlation),
                Err(ParamError::OutOfRange),
                "{correlation}"
            );
        }
    }

    #[test]
    fn a_live_change_of_loss_settings_is_checked_too() {
        let mut loss = LossSettings::random(0.1).unwrap();
        assert_eq!(loss.set_rate(0.25), Ok(()));
        assert_eq!(loss.set_correlation(0.5), Ok(()));
        assert_eq!((loss.rate(), loss.correlation()), (0.25, 0.5));
        for bad in [f64::NAN, -0.1, 1.5, f64::INFINITY] {
            assert_eq!(loss.set_rate(bad), Err(ParamError::OutOfRange));
            assert_eq!(loss.set_correlation(bad), Err(ParamError::OutOfRange));
        }
        assert_eq!((loss.rate(), loss.correlation()), (0.25, 0.5), "a refused change keeps them");
        assert_eq!(loss.set_rate(-0.0), Ok(()));
        assert_eq!(loss.rate().to_bits(), 0);
    }

    #[test]
    fn a_negative_zero_is_stored_as_zero() {
        // So that equal settings have equal bits, whatever the sign of a
        // zero the caller computed.
        let loss = LossSettings::random(-0.0).unwrap().with_correlation(-0.0).unwrap();
        assert_eq!(loss.rate.to_bits(), 0);
        assert_eq!(loss.correlation.to_bits(), 0);
    }

    #[test]
    fn module_settings_compare_by_value() {
        let delay =
            |millis| ModuleSettings::Delay(DelaySettings::constant(Nanos::from_millis(millis)));
        let loss = |rate| ModuleSettings::Loss(LossSettings::random(rate).unwrap());
        assert_eq!(delay(5), delay(5));
        assert_ne!(delay(5), delay(6));
        assert_eq!(loss(0.5), loss(0.5));
        assert_ne!(loss(0.5), loss(0.25));
        assert_ne!(delay(5), ModuleSettings::Blackhole);
        assert_eq!(ModuleSettings::Blackhole, ModuleSettings::Blackhole);
    }
}
