//! Verification of inbound mail: SPF, DKIM, DMARC, ARC and reverse DNS.
//!
//! [`Resolver`] owns the DNS side. In production it queries through hickory
//! (the system resolver, or name servers given explicitly); tests build it
//! with [`Resolver::fixed`] from a [`StaticDns`], which answers every query
//! from memory so nothing reaches the network.
//!
//! A DNS failure is never a verdict: it comes back as
//! [`Outcome::TempError`], and callers must let such mail through.

use mail_auth::dkim::DomainKey;
use mail_auth::dmarc::verify::DmarcParameters;
use mail_auth::dmarc::{DmarcRecord, Policy};
use mail_auth::dns::TxtRecordParser;
use mail_auth::hickory_resolver::config::{
    ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts,
};
use mail_auth::hickory_resolver::proto::op::ResponseCode;
use mail_auth::hickory_resolver::system_conf::read_system_conf;
use mail_auth::spf::SpfRecord;
use mail_auth::spf::verify::SpfParameters;
use mail_auth::{
    AuthenticatedMessage, DkimResult, DmarcResult, DnsCache, DnsError, Error, IprevResult,
    MessageAuthenticator, Mx, Negative, Parameters, RecordSet, ResolverCache, SpfResult, TxtRecord,
};
use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

/// How long one DNS query may take, and how often it is tried.
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const QUERY_ATTEMPTS: usize = 2;

/// The result of one authentication method, named as in RFC 8601.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Outcome {
    Pass,
    Fail,
    SoftFail,
    Neutral,
    /// The method does not apply: no record, no signature.
    None,
    /// DNS did not answer. Never grounds for refusing mail.
    TempError,
    PermError,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::SoftFail => "softfail",
            Self::Neutral => "neutral",
            Self::None => "none",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
        }
    }
}

/// What the sender's DMARC record asks receivers to do with failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DmarcPolicy {
    None,
    Quarantine,
    Reject,
}

impl DmarcPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Quarantine => "quarantine",
            Self::Reject => "reject",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spf {
    pub result: Outcome,
    /// The domain whose record was evaluated: that of MAIL FROM, or the
    /// HELO name when the sender is empty.
    pub domain: String,
}

/// One DKIM signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dkim {
    pub result: Outcome,
    pub domain: String,
    pub selector: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dmarc {
    pub result: Outcome,
    /// The domain of the From header, empty when DMARC could not apply.
    pub domain: String,
    /// The policy that applies to this message; only meaningful when a
    /// record was found.
    pub policy: DmarcPolicy,
}

/// Everything [`Resolver::verify`] found out about one message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthResults {
    pub spf: Spf,
    /// One entry per signature; empty when the message is unsigned.
    pub dkim: Vec<Dkim>,
    pub dmarc: Dmarc,
    pub arc: Outcome,
    /// Whether the client address has a reverse name that points back to
    /// it (RFC 8601, section 2.7.3).
    pub iprev: Outcome,
}

impl AuthResults {
    /// What to report when verification could not run at all. The one
    /// DKIM entry, without a domain, says that signatures went unchecked.
    pub fn temp_error() -> Self {
        Self {
            spf: Spf {
                result: Outcome::TempError,
                domain: String::new(),
            },
            dkim: vec![Dkim {
                result: Outcome::TempError,
                domain: String::new(),
                selector: String::new(),
            }],
            dmarc: Dmarc {
                result: Outcome::TempError,
                domain: String::new(),
                policy: DmarcPolicy::None,
            },
            arc: Outcome::None,
            iprev: Outcome::TempError,
        }
    }

    pub fn dkim_pass(&self) -> bool {
        self.dkim.iter().any(|d| d.result == Outcome::Pass)
    }
}

/// The SMTP session a message arrived in.
#[derive(Clone, Copy, Debug)]
pub struct Session<'a> {
    pub ip: IpAddr,
    pub helo: &'a str,
    /// The envelope sender, empty for bounces.
    pub mail_from: &'a str,
    /// Our own name.
    pub hostname: &'a str,
}

/// A DNS query that got no answer in time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unavailable;

/// Fixed DNS contents for tests and closed networks. Names are matched
/// without case or trailing dot; anything not listed does not exist.
#[derive(Clone, Debug, Default)]
pub struct StaticDns {
    txt: HashMap<String, Vec<String>>,
    a: HashMap<String, Vec<Ipv4Addr>>,
    aaaa: HashMap<String, Vec<Ipv6Addr>>,
    mx: HashMap<String, Vec<(u16, String)>>,
    ptr: HashMap<IpAddr, Vec<String>>,
    failing: HashSet<String>,
}

fn fqdn(name: &str) -> String {
    format!("{}.", name.trim_end_matches('.').to_ascii_lowercase())
}

impl StaticDns {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn txt(mut self, name: &str, value: &str) -> Self {
        self.txt
            .entry(fqdn(name))
            .or_default()
            .push(value.to_owned());
        self
    }

    pub fn address(mut self, name: &str, ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => self.a.entry(fqdn(name)).or_default().push(ip),
            IpAddr::V6(ip) => self.aaaa.entry(fqdn(name)).or_default().push(ip),
        }
        self
    }

    pub fn mx(mut self, name: &str, preference: u16, exchange: &str) -> Self {
        self.mx
            .entry(fqdn(name))
            .or_default()
            .push((preference, fqdn(exchange)));
        self
    }

    pub fn ptr(mut self, ip: IpAddr, name: &str) -> Self {
        self.ptr.entry(ip).or_default().push(fqdn(name));
        self
    }

    /// Makes TXT queries for `name`, and this crate's own address queries
    /// for it, fail as a timeout would. Address queries that SPF makes for
    /// `a` and `mx` mechanisms cannot be made to fail this way.
    pub fn failing(mut self, name: &str) -> Self {
        self.failing.insert(fqdn(name));
        self
    }
}

/// One record type of a [`Zone`]. Without `entries` it is a cache that
/// never holds anything, so every query goes to the real resolver.
struct Table<K, V> {
    entries: Option<HashMap<K, V>>,
    absent: fn() -> V,
}

impl<K: Hash + Eq, V: Clone> ResolverCache<K, V> for Table<K, V> {
    fn get<Q>(&self, name: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let entries = self.entries.as_ref()?;
        Some(entries.get(name).cloned().unwrap_or_else(self.absent))
    }

    fn remove<Q>(&self, _: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    fn insert(&self, _: K, _: V, _: Instant) {}
}

type Answer<T> = std::result::Result<RecordSet<T>, Negative>;

fn nxdomain<T>() -> Answer<T> {
    Err(Negative {
        code: ResponseCode::NXDomain,
    })
}

fn no_txt() -> TxtRecord {
    TxtRecord::Error(Error::Dns(DnsError::RecordNotFound(ResponseCode::NXDomain)))
}

fn records<T>(items: Vec<T>) -> Answer<T> {
    Ok(RecordSet {
        records: items.into(),
        dnssec_status: Default::default(),
    })
}

/// What mail-auth consults before it queries. For a fixed resolver it
/// answers everything; otherwise nothing.
struct Zone {
    txt: Table<Box<str>, TxtRecord>,
    mx: Table<Box<str>, Answer<Mx>>,
    ipv4: Table<Box<str>, Answer<Ipv4Addr>>,
    ipv6: Table<Box<str>, Answer<Ipv6Addr>>,
    ptr: Table<IpAddr, Answer<Box<str>>>,
}

impl Zone {
    fn live() -> Self {
        Self {
            txt: Table {
                entries: None,
                absent: no_txt,
            },
            mx: Table {
                entries: None,
                absent: nxdomain,
            },
            ipv4: Table {
                entries: None,
                absent: nxdomain,
            },
            ipv6: Table {
                entries: None,
                absent: nxdomain,
            },
            ptr: Table {
                entries: None,
                absent: nxdomain,
            },
        }
    }

    fn fixed(dns: &StaticDns) -> Self {
        let mut txt: HashMap<Box<str>, TxtRecord> = HashMap::new();
        for (name, values) in &dns.txt {
            if let Some(record) = parse_txt(name, values) {
                txt.insert(name.as_str().into(), record);
            }
        }
        for name in &dns.failing {
            let error = Error::Dns(DnsError::Resolver("simulated failure".into()));
            txt.insert(name.as_str().into(), TxtRecord::Error(error));
        }
        let mx = dns.mx.iter().map(|(name, list)| {
            let list = list.iter().map(|(preference, exchange)| Mx {
                exchanges: Box::new([exchange.as_str().into()]),
                preference: *preference,
            });
            (name.as_str().into(), records(list.collect()))
        });
        let ipv4 = dns
            .a
            .iter()
            .map(|(name, ips)| (name.as_str().into(), records(ips.clone())));
        let ipv6 = dns
            .aaaa
            .iter()
            .map(|(name, ips)| (name.as_str().into(), records(ips.clone())));
        let ptr = dns.ptr.iter().map(|(ip, names)| {
            let names = names.iter().map(|name| name.as_str().into()).collect();
            (*ip, records(names))
        });
        Self {
            txt: Table {
                entries: Some(txt),
                absent: no_txt,
            },
            mx: Table {
                entries: Some(mx.collect()),
                absent: nxdomain,
            },
            ipv4: Table {
                entries: Some(ipv4.collect()),
                absent: nxdomain,
            },
            ipv6: Table {
                entries: Some(ipv6.collect()),
                absent: nxdomain,
            },
            ptr: Table {
                entries: Some(ptr.collect()),
                absent: nxdomain,
            },
        }
    }
}

/// mail-auth caches TXT records parsed, so a fixed zone has to decide what
/// each one is: by its version tag, or by the name for DKIM keys, which
/// may leave the tag out.
fn parse_txt(name: &str, values: &[String]) -> Option<TxtRecord> {
    let tagged = |tag: &str| {
        values.iter().find(|value| {
            value
                .get(..tag.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(tag))
        })
    };
    if let Some(value) = tagged("v=spf1") {
        Some(SpfRecord::parse(value.as_bytes()).into())
    } else if let Some(value) = tagged("v=DMARC1") {
        Some(DmarcRecord::parse(value.as_bytes()).into())
    } else if name.contains("._domainkey.") {
        let value = values.first()?;
        Some(DomainKey::parse(value.as_bytes()).into())
    } else {
        None
    }
}

impl DnsCache for Zone {
    type Txt = Table<Box<str>, TxtRecord>;
    type Mx = Table<Box<str>, Answer<Mx>>;
    type Ipv4 = Table<Box<str>, Answer<Ipv4Addr>>;
    type Ipv6 = Table<Box<str>, Answer<Ipv6Addr>>;
    type Ptr = Table<IpAddr, Answer<Box<str>>>;

    fn txt(&self) -> Option<&Self::Txt> {
        Some(&self.txt)
    }
    fn mx(&self) -> Option<&Self::Mx> {
        Some(&self.mx)
    }
    fn ipv4(&self) -> Option<&Self::Ipv4> {
        Some(&self.ipv4)
    }
    fn ipv6(&self) -> Option<&Self::Ipv6> {
        Some(&self.ipv6)
    }
    fn ptr(&self) -> Option<&Self::Ptr> {
        Some(&self.ptr)
    }
}

/// DNS access for inbound checks.
pub struct Resolver {
    authenticator: MessageAuthenticator,
    zone: Zone,
    failing: HashSet<String>,
}

fn options() -> ResolverOpts {
    let mut options = ResolverOpts::default();
    options.timeout = QUERY_TIMEOUT;
    options.attempts = QUERY_ATTEMPTS;
    options
}

impl Resolver {
    fn live(servers: Vec<NameServerConfig>) -> Result<Self, String> {
        // No search domains: every name looked up here is fully qualified.
        let config = ResolverConfig::from_parts(None, Vec::new(), servers);
        Ok(Self {
            authenticator: MessageAuthenticator::new(config, options())
                .map_err(|e| e.to_string())?,
            zone: Zone::live(),
            failing: HashSet::new(),
        })
    }

    /// The name servers of the system (`/etc/resolv.conf`).
    pub fn system() -> Result<Self, String> {
        let (config, _) = read_system_conf().map_err(|e| e.to_string())?;
        let (_, _, servers) = config.into_parts();
        if servers.is_empty() {
            return Err("the system configures no name servers".to_owned());
        }
        Self::live(servers)
    }

    /// The given name servers, over UDP and TCP, instead of the system's.
    pub fn with_nameservers(servers: &[SocketAddr]) -> Result<Self, String> {
        let servers = servers
            .iter()
            .map(|server| {
                let mut udp = ConnectionConfig::udp();
                udp.port = server.port();
                let mut tcp = ConnectionConfig::tcp();
                tcp.port = server.port();
                NameServerConfig::new(server.ip(), true, vec![udp, tcp])
            })
            .collect();
        Self::live(servers)
    }

    /// Answers from `dns` alone; nothing is ever sent.
    pub fn fixed(dns: StaticDns) -> Result<Self, String> {
        // The resolver underneath has no servers. It is only reached if a
        // name holds a TXT record of another kind than the one asked for,
        // and then fails at once.
        let config = ResolverConfig::from_parts(None, Vec::new(), Vec::new());
        Ok(Self {
            authenticator: MessageAuthenticator::new(config, options())
                .map_err(|e| e.to_string())?,
            zone: Zone::fixed(&dns),
            failing: dns.failing,
        })
    }

    fn fails(&self, name: &str) -> bool {
        !self.failing.is_empty() && self.failing.contains(&fqdn(name))
    }

    /// The A records of `name`; empty when it has none.
    pub async fn ipv4(&self, name: &str) -> Result<Vec<Ipv4Addr>, Unavailable> {
        if self.fails(name) {
            return Err(Unavailable);
        }
        match self
            .authenticator
            .ipv4_lookup(name, Some(&self.zone.ipv4))
            .await
        {
            Ok(found) => Ok(found.records.to_vec()),
            Err(Error::Dns(DnsError::Resolver(_))) => Err(Unavailable),
            Err(_) => Ok(Vec::new()),
        }
    }

    /// The A records of `name` with the time until which the answer may
    /// be reused, from the records' TTL. Nothing is cached here. A fixed
    /// resolver knows no TTL and gives `None`.
    pub async fn ipv4_expiring(
        &self,
        name: &str,
    ) -> Result<(Vec<Ipv4Addr>, Option<Instant>), Unavailable> {
        if self.zone.ipv4.entries.is_some() {
            return Ok((self.ipv4(name).await?, None));
        }
        match self.authenticator.ipv4_lookup_raw(&fqdn(name)).await {
            Ok(found) => Ok((found.entry.to_vec(), Some(found.expires))),
            Err(Error::Dns(DnsError::Resolver(_))) => Err(Unavailable),
            Err(_) => Ok((Vec::new(), None)),
        }
    }

    /// Whether `name` has an A or AAAA record.
    pub async fn has_address(&self, name: &str) -> Result<bool, Unavailable> {
        if self.fails(name) {
            return Err(Unavailable);
        }
        match self
            .authenticator
            .exists(name, Some(&self.zone.ipv4), Some(&self.zone.ipv6))
            .await
        {
            Ok(exists) => Ok(exists),
            Err(Error::Dns(DnsError::Resolver(_))) => Err(Unavailable),
            Err(_) => Ok(false),
        }
    }

    /// Checks SPF, DKIM, ARC, reverse DNS and then DMARC for a message as
    /// it arrived, before any header of ours is added.
    pub async fn verify(&self, session: &Session<'_>, raw: &[u8]) -> AuthResults {
        let auth = &self.authenticator;
        let zone = &self.zone;
        let spf_params = SpfParameters::mail_from(
            session.ip,
            session.helo,
            session.hostname,
            session.mail_from,
        );
        let spf = auth.verify_spf(Parameters::new(spf_params).with_cache(zone));
        let iprev = auth.verify_iprev(Parameters::new(session.ip).with_cache(zone));

        // A message without a single header has nothing to sign or align.
        let Some(message) = AuthenticatedMessage::parse(raw) else {
            let (spf, iprev) = tokio::join!(spf, iprev);
            return AuthResults {
                spf: Spf {
                    result: spf_outcome(spf.result()),
                    domain: spf.domain().to_owned(),
                },
                dkim: Vec::new(),
                dmarc: Dmarc {
                    result: Outcome::None,
                    domain: String::new(),
                    policy: DmarcPolicy::None,
                },
                arc: Outcome::None,
                iprev: iprev_outcome(&iprev.result),
            };
        };

        let dkim = auth.verify_dkim(Parameters::new(&message).with_cache(zone));
        let arc = auth.verify_arc(Parameters::new(&message).with_cache(zone));
        let (spf, iprev, dkim, arc) = tokio::join!(spf, iprev, dkim, arc);
        let dmarc_params = DmarcParameters::new(&message, &dkim, spf.domain(), &spf);
        let dmarc = auth
            .verify_dmarc(Parameters::new(dmarc_params).with_cache(zone))
            .await;

        AuthResults {
            spf: Spf {
                result: spf_outcome(spf.result()),
                domain: spf.domain().to_owned(),
            },
            dkim: dkim
                .iter()
                .filter_map(|output| {
                    let signature = output.signature()?;
                    Some(Dkim {
                        result: dkim_outcome(output.result()),
                        domain: signature.d.clone(),
                        selector: signature.s.clone(),
                    })
                })
                .collect(),
            dmarc: Dmarc {
                result: match dmarc.result() {
                    DmarcResult::Pass => Outcome::Pass,
                    DmarcResult::Fail(_) => Outcome::Fail,
                    DmarcResult::TempError(_) => Outcome::TempError,
                    DmarcResult::PermError(_) => Outcome::PermError,
                    DmarcResult::None => Outcome::None,
                },
                domain: dmarc.domain().to_owned(),
                policy: match dmarc.policy() {
                    Policy::Reject => DmarcPolicy::Reject,
                    Policy::Quarantine => DmarcPolicy::Quarantine,
                    Policy::None | Policy::Unspecified => DmarcPolicy::None,
                },
            },
            arc: dkim_outcome(arc.result()),
            iprev: iprev_outcome(&iprev.result),
        }
    }
}

fn spf_outcome(result: SpfResult) -> Outcome {
    match result {
        SpfResult::Pass => Outcome::Pass,
        SpfResult::Fail => Outcome::Fail,
        SpfResult::SoftFail => Outcome::SoftFail,
        SpfResult::Neutral => Outcome::Neutral,
        SpfResult::TempError => Outcome::TempError,
        SpfResult::PermError => Outcome::PermError,
        SpfResult::None => Outcome::None,
    }
}

fn dkim_outcome(result: &DkimResult) -> Outcome {
    match result {
        DkimResult::Pass => Outcome::Pass,
        DkimResult::Neutral(_) => Outcome::Neutral,
        DkimResult::Fail(_) => Outcome::Fail,
        DkimResult::PermError(_) => Outcome::PermError,
        DkimResult::TempError(_) => Outcome::TempError,
        DkimResult::None => Outcome::None,
    }
}

/// RFC 8601 calls "no reverse name" and "a name that does not point back"
/// both `fail`.
fn iprev_outcome(result: &IprevResult) -> Outcome {
    match result {
        IprevResult::Pass => Outcome::Pass,
        IprevResult::TempError(_) => Outcome::TempError,
        IprevResult::Fail(_) | IprevResult::PermError(_) | IprevResult::None => Outcome::Fail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Algorithm, DkimKey};

    const BODY: &[u8] = b"From: Eva <eva@sender.test>\r\nTo: ana@example.org\r\n\
        Subject: Hi\r\nDate: Fri, 27 Nov 2026 10:00:00 +0000\r\n\
        Message-ID: <1@sender.test>\r\n\r\nBody\r\n";

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn session<'a>(client: &str, mail_from: &'a str) -> Session<'a> {
        Session {
            ip: ip(client),
            helo: "mta.sender.test",
            mail_from,
            hostname: "mx.example.org",
        }
    }

    fn sender_zone() -> StaticDns {
        StaticDns::new()
            .txt("sender.test", "v=spf1 ip4:192.0.2.10 mx -all")
            .txt("sender.test", "some-site-verification=abc")
            .mx("sender.test", 10, "mta.sender.test")
            .address("mta.sender.test", ip("192.0.2.25"))
            .address("mta.sender.test", ip("2001:db8::25"))
            .ptr(ip("192.0.2.10"), "mta.sender.test")
            .ptr(ip("192.0.2.25"), "mta.sender.test")
    }

    async fn verify(dns: StaticDns, client: &str, mail_from: &str, raw: &[u8]) -> AuthResults {
        let resolver = Resolver::fixed(dns).unwrap();
        resolver.verify(&session(client, mail_from), raw).await
    }

    #[tokio::test]
    async fn spf_follows_the_published_record() {
        let pass = verify(sender_zone(), "192.0.2.10", "eva@sender.test", BODY).await;
        assert_eq!(pass.spf.result, Outcome::Pass);
        assert_eq!(pass.spf.domain, "sender.test");
        // Through the mx mechanism, for IPv4 and IPv6 clients.
        let mx = verify(sender_zone(), "192.0.2.25", "eva@sender.test", BODY).await;
        assert_eq!(mx.spf.result, Outcome::Pass);
        let v6 = verify(sender_zone(), "2001:db8::25", "eva@sender.test", BODY).await;
        assert_eq!(v6.spf.result, Outcome::Pass);

        let fail = verify(sender_zone(), "198.51.100.1", "eva@sender.test", BODY).await;
        assert_eq!(fail.spf.result, Outcome::Fail);

        let soft = StaticDns::new().txt("sender.test", "v=spf1 ~all");
        let soft = verify(soft, "198.51.100.1", "eva@sender.test", BODY).await;
        assert_eq!(soft.spf.result, Outcome::SoftFail);

        let none = verify(StaticDns::new(), "198.51.100.1", "eva@sender.test", BODY).await;
        assert_eq!(none.spf.result, Outcome::None);
        assert_eq!(none.dmarc.result, Outcome::None);
        assert!(none.dkim.is_empty());
    }

    #[tokio::test]
    async fn a_bounce_is_checked_against_the_helo_name() {
        let dns = StaticDns::new().txt("mta.sender.test", "v=spf1 ip4:192.0.2.10 -all");
        let result = verify(dns, "192.0.2.10", "", BODY).await;
        assert_eq!(result.spf.result, Outcome::Pass);
        assert_eq!(result.spf.domain, "mta.sender.test");
    }

    #[tokio::test]
    async fn reverse_dns_must_point_back() {
        let good = verify(sender_zone(), "192.0.2.25", "eva@sender.test", BODY).await;
        assert_eq!(good.iprev, Outcome::Pass);
        // 192.0.2.10 has a PTR, but the name resolves elsewhere.
        let mismatch = verify(sender_zone(), "192.0.2.10", "eva@sender.test", BODY).await;
        assert_eq!(mismatch.iprev, Outcome::Fail);
        let missing = verify(sender_zone(), "198.51.100.1", "eva@sender.test", BODY).await;
        assert_eq!(missing.iprev, Outcome::Fail);
    }

    fn signed(domain: &str) -> (Vec<u8>, String) {
        let key = DkimKey::generate(Algorithm::Ed25519).unwrap();
        let mut raw = key.sign(domain, "sel", BODY).unwrap().into_bytes();
        raw.extend_from_slice(BODY);
        (raw, key.dns_record().unwrap())
    }

    #[tokio::test]
    async fn dkim_and_dmarc_pass_for_an_aligned_signature() {
        let (raw, record) = signed("sender.test");
        let dns = StaticDns::new()
            .txt("sel._domainkey.sender.test", &record)
            .txt("_dmarc.sender.test", "v=DMARC1; p=reject");
        // SPF finds no record, so only DKIM can carry DMARC.
        let result = verify(dns, "198.51.100.1", "eva@sender.test", &raw).await;
        assert_eq!(
            result.dkim,
            vec![Dkim {
                result: Outcome::Pass,
                domain: "sender.test".into(),
                selector: "sel".into(),
            }]
        );
        assert!(result.dkim_pass());
        assert_eq!(result.dmarc.result, Outcome::Pass);
        assert_eq!(result.dmarc.domain, "sender.test");
        assert_eq!(result.dmarc.policy, DmarcPolicy::Reject);
        assert_eq!(result.arc, Outcome::None);
    }

    #[tokio::test]
    async fn dmarc_fails_without_an_aligned_pass() {
        // Signed by another domain, sent from an address SPF refuses.
        let (raw, record) = signed("other.test");
        let dns = sender_zone()
            .txt("sel._domainkey.other.test", &record)
            .txt("_dmarc.sender.test", "v=DMARC1; p=quarantine");
        let result = verify(dns, "198.51.100.1", "eva@sender.test", &raw).await;
        assert_eq!(result.dkim[0].result, Outcome::Pass);
        assert_eq!(result.spf.result, Outcome::Fail);
        assert_eq!(result.dmarc.result, Outcome::Fail);
        assert_eq!(result.dmarc.policy, DmarcPolicy::Quarantine);

        // SPF passes, but for a domain that is not the author's.
        let dns = StaticDns::new()
            .txt("bounces.test", "v=spf1 +all")
            .txt("_dmarc.sender.test", "v=DMARC1; p=reject");
        let result = verify(dns, "198.51.100.1", "x@bounces.test", BODY).await;
        assert_eq!(result.spf.result, Outcome::Pass);
        assert_eq!(result.dmarc.result, Outcome::Fail);
        assert_eq!(result.dmarc.policy, DmarcPolicy::Reject);

        // The same message with an aligned SPF pass.
        let dns = sender_zone().txt("_dmarc.sender.test", "v=DMARC1; p=reject");
        let result = verify(dns, "192.0.2.10", "eva@sender.test", BODY).await;
        assert_eq!(result.dmarc.result, Outcome::Pass);
    }

    #[tokio::test]
    async fn a_tampered_message_fails_dkim() {
        let (raw, record) = signed("sender.test");
        let raw = String::from_utf8(raw)
            .unwrap()
            .replace("Subject: Hi", "Subject: Buy");
        let dns = StaticDns::new().txt("sel._domainkey.sender.test", &record);
        let result = verify(dns, "198.51.100.1", "eva@sender.test", raw.as_bytes()).await;
        assert_eq!(result.dkim[0].result, Outcome::Fail);
        assert!(!result.dkim_pass());
    }

    #[tokio::test]
    async fn dns_failures_are_temporary_errors_never_failures() {
        let (raw, _) = signed("sender.test");
        let dns = StaticDns::new()
            .failing("sender.test")
            .failing("sel._domainkey.sender.test")
            .failing("_dmarc.sender.test");
        let result = verify(dns, "198.51.100.1", "eva@sender.test", &raw).await;
        assert_eq!(result.spf.result, Outcome::TempError);
        assert_eq!(result.dkim[0].result, Outcome::TempError);
        assert_eq!(result.dmarc.result, Outcome::TempError);

        // The DMARC record is there and strict, but the key cannot be
        // fetched: still no failure.
        let dns = StaticDns::new()
            .failing("sel._domainkey.sender.test")
            .txt("_dmarc.sender.test", "v=DMARC1; p=reject");
        let result = verify(dns, "198.51.100.1", "eva@sender.test", &raw).await;
        assert_eq!(result.dmarc.result, Outcome::TempError);
    }

    #[tokio::test]
    async fn address_lookups_answer_from_the_fixed_zone() {
        let dns = sender_zone().failing("slow.test");
        let resolver = Resolver::fixed(dns).unwrap();
        assert_eq!(
            resolver.ipv4("MTA.sender.test.").await.unwrap(),
            vec![Ipv4Addr::new(192, 0, 2, 25)]
        );
        assert!(resolver.ipv4("nothing.test").await.unwrap().is_empty());
        assert!(resolver.has_address("mta.sender.test").await.unwrap());
        assert!(!resolver.has_address("nothing.test").await.unwrap());
        assert_eq!(resolver.ipv4("slow.test").await, Err(Unavailable));
        assert_eq!(resolver.has_address("slow.test").await, Err(Unavailable));
    }

    /// Run by hand: `cargo test -p rp-mailauth -- --ignored`.
    #[tokio::test]
    #[ignore = "queries the real DNS"]
    async fn system_resolver_verifies_a_real_domain() {
        let resolver = Resolver::system().unwrap();
        let session = Session {
            ip: ip("192.0.2.1"),
            helo: "mail.example.com",
            mail_from: "someone@gmail.com",
            hostname: "mx.example.org",
        };
        let raw = b"From: someone@gmail.com\r\nSubject: x\r\n\r\nx\r\n";
        let result = resolver.verify(&session, raw).await;
        // gmail.com publishes SPF and DMARC; a documentation address is
        // not one of its senders and has no reverse name.
        assert!(
            matches!(result.spf.result, Outcome::SoftFail | Outcome::Fail),
            "{result:?}"
        );
        assert_eq!(result.dmarc.result, Outcome::Fail, "{result:?}");
        assert_eq!(result.iprev, Outcome::Fail, "{result:?}");
        assert!(resolver.has_address("gmail.com").await.unwrap());
        assert!(!resolver.has_address("nx.invalid").await.unwrap());
        assert!(resolver.ipv4("nx.invalid").await.unwrap().is_empty());
    }

    #[test]
    fn a_message_without_headers_is_not_an_error() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(verify(sender_zone(), "192.0.2.10", "eva@sender.test", b""));
        assert_eq!(result.spf.result, Outcome::Pass);
        assert_eq!(result.dmarc.result, Outcome::None);
    }
}
