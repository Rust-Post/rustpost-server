//! What an administrator can change while the server runs: the switch, the
//! scoring numbers, the blocklists, and the senders that always pass or
//! never do. A [`Policy`] is a plain value; [`crate::Filter::set_policy`]
//! swaps it in.

use crate::score::{Action, Scoring, Signal};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// What a blocklist is asked about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ListKind {
    /// The client address, reversed (RFC 5782, section 2.1).
    Ip,
    /// The domain of the envelope sender and the HELO name (section 3).
    Domain,
}

impl ListKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Domain => "domain",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [Self::Ip, Self::Domain]
            .into_iter()
            .find(|kind| kind.as_str() == text)
    }
}

/// What a listing does to a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ListAction {
    /// Refuse: at RCPT for a listed client, after DATA for a listed domain.
    Reject,
    /// Deliver to Junk.
    Junk,
    /// Add the blocklist's weight to the score.
    Score,
}

impl ListAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reject => "reject",
            Self::Junk => "junk",
            Self::Score => "score",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [Self::Reject, Self::Junk, Self::Score]
            .into_iter()
            .find(|action| action.as_str() == text)
    }
}

/// Answers from `first` to `last` are listings, and mean `meaning`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeRule {
    pub first: Ipv4Addr,
    pub last: Ipv4Addr,
    /// Such as `XBL`; may be empty.
    pub meaning: String,
}

impl CodeRule {
    pub fn covers(&self, answer: Ipv4Addr) -> bool {
        (u32::from(self.first)..=u32::from(self.last)).contains(&u32::from(answer))
    }
}

/// Whether `code` can be a listing: inside 127.0.0.0/8 and outside the
/// 127.255.255.0/24 that lists use to refuse a query.
pub fn valid_code(code: Ipv4Addr) -> bool {
    let [a, b, c, _] = code.octets();
    a == 127 && !(b == 255 && c == 255)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Blocklist {
    /// Stable identity, for health reports and cooldowns.
    pub id: String,
    pub name: String,
    pub kind: ListKind,
    /// The zone as it may be shown to anyone, such as `zen.spamhaus.org`.
    pub zone: String,
    /// The zone that is asked. Differs from `zone` when a private key is
    /// part of it, so it must never reach an SMTP reply or a header.
    pub query_zone: String,
    pub enabled: bool,
    /// Whether IPv6 clients are looked up too (kind `Ip`).
    pub ipv6: bool,
    pub action: ListAction,
    /// What a listing adds to the score when the action is `Score`.
    pub weight: f64,
    /// Empty: every answer in 127.0.0.0/8 is a listing.
    pub codes: Vec<CodeRule>,
    /// The entry a domain list keeps listed for tests; `test` (RFC 5782)
    /// unless the list documents another.
    pub test_entry: Option<String>,
}

impl Blocklist {
    /// A list of client addresses with the defaults of a hand-made one.
    pub fn ip(zone: &str, action: ListAction) -> Self {
        Self {
            id: zone.to_owned(),
            name: zone.to_owned(),
            kind: ListKind::Ip,
            zone: zone.to_owned(),
            query_zone: zone.to_owned(),
            enabled: true,
            ipv6: true,
            action,
            weight: Signal::DnsblListed.default_weight(),
            codes: Vec::new(),
            test_entry: None,
        }
    }
}

/// A blocklist an administrator can add without typing its details.
#[derive(Clone, Copy, Debug)]
pub struct Preset {
    pub id: &'static str,
    pub name: &'static str,
    pub kind: ListKind,
    pub zone: &'static str,
    /// With a Data Query Service key the zone is `<key>.<dqs_zone>`.
    pub dqs_zone: Option<&'static str>,
    pub ipv6: bool,
    pub action: ListAction,
    pub weight: f64,
    /// `(first, last, meaning)`, from each list's public documentation.
    pub codes: &'static [(Ipv4Addr, Ipv4Addr, &'static str)],
    pub test_entry: Option<&'static str>,
}

impl Preset {
    pub fn code_rules(&self) -> Vec<CodeRule> {
        self.codes
            .iter()
            .map(|(first, last, meaning)| CodeRule {
                first: *first,
                last: *last,
                meaning: (*meaning).to_owned(),
            })
            .collect()
    }

    /// The zone to ask, given the administrator's zone and key.
    pub fn query_zone(&self, zone: &str, dqs_key: Option<&str>) -> String {
        match (self.dqs_zone, dqs_key) {
            (Some(dqs_zone), Some(key)) => format!("{key}.{dqs_zone}"),
            _ => zone.to_owned(),
        }
    }
}

const fn code(last_two: [u8; 2]) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, last_two[0], last_two[1])
}

const PRESETS: [Preset; 4] = [
    Preset {
        id: "spamhaus-zen",
        name: "Spamhaus ZEN",
        kind: ListKind::Ip,
        zone: "zen.spamhaus.org",
        dqs_zone: Some("zen.dq.spamhaus.net"),
        ipv6: true,
        action: ListAction::Reject,
        weight: 5.0,
        codes: &[
            (code([0, 2]), code([0, 2]), "SBL"),
            (code([0, 3]), code([0, 3]), "CSS"),
            (code([0, 4]), code([0, 7]), "XBL"),
            (code([0, 9]), code([0, 9]), "DROP"),
            (code([0, 10]), code([0, 11]), "PBL"),
        ],
        test_entry: None,
    },
    Preset {
        id: "spamhaus-dbl",
        name: "Spamhaus DBL",
        kind: ListKind::Domain,
        zone: "dbl.spamhaus.org",
        dqs_zone: Some("dbl.dq.spamhaus.net"),
        ipv6: false,
        action: ListAction::Reject,
        weight: 5.0,
        codes: &[
            (code([1, 2]), code([1, 2]), "spam domain"),
            (code([1, 4]), code([1, 4]), "phishing domain"),
            (code([1, 5]), code([1, 5]), "malware domain"),
            (code([1, 6]), code([1, 6]), "botnet C&C domain"),
        ],
        test_entry: Some("dbltest.com"),
    },
    Preset {
        id: "spamcop",
        name: "SpamCop",
        kind: ListKind::Ip,
        zone: "bl.spamcop.net",
        dqs_zone: None,
        ipv6: false,
        action: ListAction::Reject,
        weight: 5.0,
        codes: &[(code([0, 2]), code([0, 2]), "listed")],
        test_entry: None,
    },
    Preset {
        id: "barracuda",
        name: "Barracuda Reputation Block List",
        kind: ListKind::Ip,
        zone: "b.barracudacentral.org",
        dqs_zone: None,
        ipv6: false,
        action: ListAction::Reject,
        weight: 5.0,
        codes: &[(code([0, 2]), code([0, 2]), "listed")],
        test_entry: None,
    },
];

pub fn presets() -> &'static [Preset] {
    &PRESETS
}

pub fn preset(id: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|preset| preset.id == id)
}

/// Whether `key` can be a Data Query Service key: it becomes a DNS label.
pub fn valid_dqs_key(key: &str) -> bool {
    (10..=63).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// An address or a network in CIDR notation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

fn mask_v4(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    Ipv4Addr::from(u32::from(ip) & mask)
}

fn mask_v6(ip: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
    Ipv6Addr::from(u128::from(ip) & mask)
}

impl Cidr {
    /// `192.0.2.7`, `192.0.2.0/24`, `2001:db8::/32`. Host bits are
    /// cleared; an IPv4 address written as IPv6 becomes IPv4.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => {
                // `parse` alone would take "+8".
                if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                (address, Some(prefix.parse::<u8>().ok()?))
            }
            None => (text, None),
        };
        let address = address.parse::<IpAddr>().ok()?;
        let mapped = matches!(address, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
        match address.to_canonical() {
            IpAddr::V4(ip) => {
                let prefix = match prefix {
                    Some(prefix) if mapped => prefix.checked_sub(96)?,
                    Some(prefix) => prefix,
                    None => 32,
                };
                (prefix <= 32).then(|| Self {
                    network: IpAddr::V4(mask_v4(ip, prefix)),
                    prefix,
                })
            }
            IpAddr::V6(ip) => {
                let prefix = prefix.unwrap_or(128);
                (prefix <= 128).then(|| Self {
                    network: IpAddr::V6(mask_v6(ip, prefix)),
                    prefix,
                })
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => mask_v4(ip, self.prefix) == network,
            (IpAddr::V6(network), IpAddr::V6(ip)) => mask_v6(ip, self.prefix) == network,
            _ => false,
        }
    }
}

impl fmt::Display for Cidr {
    /// A single address is written without its prefix.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let host = match self.network {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if self.prefix == host {
            write!(f, "{}", self.network)
        } else {
            write!(f, "{}/{}", self.network, self.prefix)
        }
    }
}

/// Whether `name` is `domain` or one of its subdomains. Both lowercase.
pub fn within(name: &str, domain: &str) -> bool {
    name == domain
        || name
            .strip_suffix(domain)
            .is_some_and(|rest| rest.ends_with('.'))
}

/// Who a sender entry is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Matcher {
    /// A whole address, lowercase.
    Address(String),
    /// A domain and its subdomains, lowercase.
    Domain(String),
    /// The client address.
    Net(Cidr),
}

impl Matcher {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Address(_) => "address",
            Self::Domain(_) => "domain",
            Self::Net(_) => "ip",
        }
    }

    pub fn value(&self) -> String {
        match self {
            Self::Address(value) | Self::Domain(value) => value.clone(),
            Self::Net(net) => net.to_string(),
        }
    }

    /// Whether the entry is about `address` (lowercase, `local@domain`).
    pub fn covers_address(&self, address: &str) -> bool {
        match self {
            Self::Address(entry) => entry == address,
            Self::Domain(entry) => address
                .rsplit_once('@')
                .is_some_and(|(_, domain)| within(domain, entry)),
            Self::Net(_) => false,
        }
    }

    pub fn covers_ip(&self, ip: IpAddr) -> bool {
        matches!(self, Self::Net(net) if net.contains(ip))
    }
}

/// One allowed or blocked sender.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderRule {
    pub matcher: Matcher,
    /// `Accept` for an allowed sender; `Junk` or `Reject` for a blocked
    /// one.
    pub action: Action,
}

impl SenderRule {
    pub fn allows(&self) -> bool {
        self.action == Action::Accept
    }

    pub(crate) fn matched(&self) -> RuleMatch {
        RuleMatch {
            action: self.action,
            kind: self.matcher.kind(),
            value: self.matcher.value(),
        }
    }
}

/// The sender entry that decided a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleMatch {
    /// `Accept` when the sender is allowed.
    pub action: Action,
    /// `address`, `domain` or `ip`.
    pub kind: &'static str,
    pub value: String,
}

/// Everything about the filter that can change at run time.
#[derive(Clone, Debug, PartialEq)]
pub struct Policy {
    /// Off: mail is neither verified nor filtered.
    pub enabled: bool,
    pub scoring: Scoring,
    pub blocklists: Vec<Blocklist>,
    pub senders: Vec<SenderRule>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            enabled: true,
            scoring: Scoring::default(),
            blocklists: Vec::new(),
            senders: Vec::new(),
        }
    }
}

impl Policy {
    /// The entry for a client address: an allowing one before a blocking
    /// one.
    pub fn client_rule(&self, ip: IpAddr) -> Option<RuleMatch> {
        let matching = || {
            self.senders
                .iter()
                .filter(|rule| rule.matcher.covers_ip(ip))
        };
        matching()
            .find(|rule| rule.allows())
            .or_else(|| matching().next())
            .map(SenderRule::matched)
    }

    /// The allow entry that covers one of `proven`, the addresses the
    /// message is authenticated for.
    pub fn allowed_sender(&self, proven: &[&str]) -> Option<RuleMatch> {
        self.senders
            .iter()
            .filter(|rule| rule.allows())
            .find(|rule| proven.iter().any(|a| rule.matcher.covers_address(a)))
            .map(SenderRule::matched)
    }

    /// The block entry that covers one of `claimed`, the addresses the
    /// message says it is from: one that rejects before one that sends to
    /// Junk, so that claiming more addresses never softens the outcome.
    pub fn blocked_sender(&self, claimed: &[&str]) -> Option<RuleMatch> {
        let matching = || {
            self.senders.iter().filter(|rule| {
                !rule.allows() && claimed.iter().any(|a| rule.matcher.covers_address(a))
            })
        };
        matching()
            .find(|rule| rule.action == Action::Reject)
            .or_else(|| matching().next())
            .map(SenderRule::matched)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn cidr_parses_masks_and_prints() {
        for (text, printed) in [
            ("192.0.2.7", "192.0.2.7"),
            ("192.0.2.7/32", "192.0.2.7"),
            ("192.0.2.77/24", "192.0.2.0/24"),
            ("10.0.0.0/8", "10.0.0.0/8"),
            ("0.0.0.0/0", "0.0.0.0/0"),
            ("2001:DB8::1", "2001:db8::1"),
            ("2001:db8:ffff::/32", "2001:db8::/32"),
            ("::ffff:192.0.2.7", "192.0.2.7"),
            ("::ffff:192.0.2.7/120", "192.0.2.0/24"),
            (" 192.0.2.7 ", "192.0.2.7"),
        ] {
            assert_eq!(Cidr::parse(text).unwrap().to_string(), printed, "{text}");
        }
        for bad in [
            "",
            "192.0.2",
            "192.0.2.7/33",
            "192.0.2.7/",
            "192.0.2.7/+8",
            "2001:db8::/129",
            "example.org",
            "192.0.2.7/24/1",
            "::ffff:192.0.2.7/64",
        ] {
            assert!(Cidr::parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn cidr_contains_its_addresses_only() {
        let net = Cidr::parse("192.0.2.0/24").unwrap();
        assert!(net.contains(ip("192.0.2.200")));
        assert!(net.contains(ip("::ffff:192.0.2.1")));
        assert!(!net.contains(ip("192.0.3.1")));
        assert!(!net.contains(ip("2001:db8::1")));
        let net = Cidr::parse("2001:db8::/32").unwrap();
        assert!(net.contains(ip("2001:db8:1::5")));
        assert!(!net.contains(ip("2001:db9::5")));
        assert!(!net.contains(ip("192.0.2.1")));
        assert!(
            Cidr::parse("0.0.0.0/0")
                .unwrap()
                .contains(ip("203.0.113.9"))
        );
    }

    #[test]
    fn domains_cover_their_subdomains_and_nothing_else() {
        assert!(within("example.org", "example.org"));
        assert!(within("mail.example.org", "example.org"));
        assert!(!within("badexample.org", "example.org"));
        assert!(!within("example.org", "mail.example.org"));
        let domain = Matcher::Domain("example.org".into());
        assert!(domain.covers_address("eva@example.org"));
        assert!(domain.covers_address("eva@news.example.org"));
        assert!(!domain.covers_address("eva@example.org.evil.test"));
        assert!(!domain.covers_address("example.org"));
        let address = Matcher::Address("eva@example.org".into());
        assert!(address.covers_address("eva@example.org"));
        assert!(!address.covers_address("ana@example.org"));
        assert!(!address.covers_ip(ip("192.0.2.1")));
    }

    #[test]
    fn an_allowed_client_wins_over_a_blocked_network() {
        let rule = |text: &str, action| SenderRule {
            matcher: Matcher::Net(Cidr::parse(text).unwrap()),
            action,
        };
        let policy = Policy {
            senders: vec![
                rule("192.0.2.0/24", Action::Reject),
                rule("192.0.2.7", Action::Accept),
            ],
            ..Policy::default()
        };
        assert_eq!(
            policy.client_rule(ip("192.0.2.7")).unwrap().action,
            Action::Accept
        );
        let blocked = policy.client_rule(ip("192.0.2.8")).unwrap();
        assert_eq!((blocked.action, blocked.kind), (Action::Reject, "ip"));
        assert_eq!(blocked.value, "192.0.2.0/24");
        assert_eq!(policy.client_rule(ip("198.51.100.1")), None);
    }

    #[test]
    fn presets_are_well_formed() {
        for preset in presets() {
            assert!(crate::dnsbl::valid_zone(preset.zone), "{}", preset.id);
            assert!(preset.dqs_zone.is_none_or(crate::dnsbl::valid_zone));
            for rule in preset.code_rules() {
                assert!(valid_code(rule.first) && valid_code(rule.last));
                assert!(rule.first <= rule.last);
            }
            assert_eq!(super::preset(preset.id).unwrap().zone, preset.zone);
        }
        let zen = preset("spamhaus-zen").unwrap();
        assert_eq!(zen.query_zone("zen.spamhaus.org", None), "zen.spamhaus.org");
        assert_eq!(
            zen.query_zone("zen.spamhaus.org", Some("abcdefghij1234567890")),
            "abcdefghij1234567890.zen.dq.spamhaus.net"
        );
        let spamcop = preset("spamcop").unwrap();
        assert_eq!(
            spamcop.query_zone("bl.spamcop.net", Some("key")),
            "bl.spamcop.net"
        );
        assert!(valid_dqs_key("abcdefghij1234567890"));
        for bad in [
            "",
            "short",
            "has.dot.in.it.x",
            "white space1",
            &"a".repeat(64),
        ] {
            assert!(!valid_dqs_key(bad), "{bad:?}");
        }
    }
}
