//! Inbound protection for mail arriving on port 25.
//!
//! A [`Filter`] does two things for the SMTP server. Before a recipient is
//! accepted, [`Filter::screen`] compares the client address with the
//! administrator's allowed and blocked senders and looks it up in the
//! blocklists. Once the message is in, [`Filter::check`] verifies SPF,
//! DKIM, DMARC and ARC, turns the results and a few facts about the
//! session into a [`Verdict`], and returns the header fields that record
//! it.
//!
//! The rules are fixed and few:
//!
//! - An allowed sender passes; a blocked one is refused or junked.
//! - DMARC fails and the domain asks for `p=reject`: refuse.
//! - DMARC fails and the domain asks for `p=quarantine`: Junk.
//! - SPF hard fail and the domain has no DMARC record: Junk.
//! - The client or its domain is on a blocklist: refuse, Junk or a
//!   higher score, as that blocklist says.
//! - Otherwise the score decides; see [`Signal`] for what counts.
//!
//! Every lookup that fails for lack of an answer is a temporary error, and
//! temporary errors never count against a message: without DNS, mail is
//! delivered unfiltered rather than refused.
//!
//! What an administrator can change while the server runs is the
//! [`Policy`]; [`Filter::set_policy`] replaces it between two commands.

pub mod dnsbl;
mod headers;
pub mod policy;
mod score;

pub use dnsbl::Reply;
pub use headers::{Origin, authentication_results, spam_status, strip_forged_results};
pub use policy::{
    Blocklist, Cidr, CodeRule, ListAction, ListKind, Matcher, Policy, Preset, RuleMatch, SenderRule,
};
pub use rp_mailauth::verify::{
    AuthResults, Dkim, Dmarc, DmarcPolicy, Outcome, Resolver, Spf, StaticDns,
};
pub use score::{
    Action, DEFAULT_JUNK_THRESHOLD, DEFAULT_REJECT_THRESHOLD, Facts, Helo, Listing, Reason,
    Scoring, Signal, Verdict, Weights, decide,
};

use rp_mailauth::verify::Session;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime};
use tokio::time::timeout;

/// What to do with a client that is on a blocklist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsblAction {
    /// Refuse its recipients with a 554.
    Reject,
    /// Take the mail and deliver it to Junk.
    Junk,
}

/// How long a blocklist that refused a query is left alone, and one that
/// did not answer.
const REFUSED_COOLDOWN: Duration = Duration::from_secs(300);
const TIMEOUT_COOLDOWN: Duration = Duration::from_secs(60);
/// The longest one lookup of the test and of the lookup tool may take.
const TOOL_TIMEOUT: Duration = Duration::from_secs(5);

/// What a filter starts with. Everything but the name and the time limits
/// can be replaced later through [`Filter::set_policy`].
#[derive(Clone, Debug)]
pub struct Config {
    /// Our name: the authserv-id of the header we add, and the one we do
    /// not accept from anyone else.
    pub hostname: String,
    pub scoring: Scoring,
    /// Blocklist zones, such as `zen.spamhaus.org`. Empty: no lookups.
    pub dnsbl: Vec<String>,
    pub dnsbl_action: DnsblAction,
    /// Longest time all checks of one message may take before it is let
    /// through unverified.
    pub message_timeout: Duration,
    /// Longest time the blocklist lookups of one client may take.
    pub dnsbl_timeout: Duration,
}

impl Config {
    pub fn new(hostname: impl Into<String>) -> Self {
        Self {
            hostname: hostname.into(),
            scoring: Scoring::default(),
            dnsbl: Vec::new(),
            dnsbl_action: DnsblAction::Reject,
            message_timeout: Duration::from_secs(30),
            dnsbl_timeout: Duration::from_secs(10),
        }
    }

    /// The policy these settings describe: on, with each zone as a
    /// blocklist of client addresses.
    pub fn policy(&self) -> Policy {
        let action = match self.dnsbl_action {
            DnsblAction::Reject => ListAction::Reject,
            DnsblAction::Junk => ListAction::Junk,
        };
        Policy {
            enabled: true,
            scoring: self.scoring.clone(),
            blocklists: self
                .dnsbl
                .iter()
                .map(|zone| Blocklist::ip(zone, action))
                .collect(),
            senders: Vec::new(),
        }
    }
}

/// What is known about a client before its message: the sender entry for
/// its address and the blocklists it is on.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Screening {
    /// The allowed or blocked sender entry for the client address.
    pub rule: Option<RuleMatch>,
    pub listings: Vec<Listing>,
}

impl Screening {
    /// The reply that refuses this client's recipients, if it is to be
    /// refused before it sends anything.
    pub fn refusal(&self) -> Option<String> {
        match &self.rule {
            Some(rule) if rule.action == Action::Reject => {
                Some("554 5.7.1 client address is blocked by this server".to_owned())
            }
            Some(_) => None,
            None => self
                .listings
                .iter()
                .find(|listing| listing.action == ListAction::Reject)
                .map(|listing| format!("554 5.7.1 client address is listed in {}", listing.zone)),
        }
    }
}

/// The SMTP session a message arrived in.
#[derive(Clone, Copy, Debug)]
pub struct Client<'a> {
    pub ip: IpAddr,
    pub helo: &'a str,
    /// The envelope sender, empty for bounces.
    pub mail_from: &'a str,
    /// What [`Filter::screen`] found out about the client.
    pub screening: Option<&'a Screening>,
}

/// A message after filtering.
#[derive(Clone, Debug)]
pub struct Checked {
    pub verdict: Verdict,
    /// `Authentication-Results` and `X-Spam-Status`, to put in front of
    /// `message`.
    pub headers: String,
    /// `Authentication-Results` alone, for callers that write their own
    /// spam fields (the content filter, docs/spam-engine.md 6).
    pub authentication_results: String,
    /// The message without forged `Authentication-Results` fields.
    pub message: Vec<u8>,
}

/// How a blocklist stands, as its test found it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Ok,
    /// The list refuses this server's resolver (127.255.255.x).
    Refused,
    /// No answer in time.
    Timeout,
    /// The entry every list must have is missing: no such zone, or not a
    /// blocklist.
    NotFound,
    /// The entry no list may have is there: a wildcard zone.
    ListsEverything,
    /// IPv4 works; the IPv6 test entry is missing.
    NoIpv6,
}

impl Health {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Refused => "refused",
            Self::Timeout => "timeout",
            Self::NotFound => "not_found",
            Self::ListsEverything => "lists_everything",
            Self::NoIpv6 => "no_ipv6",
        }
    }
}

/// One question of a blocklist test.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    /// The test entry: an address or a name.
    pub subject: String,
    /// The DNS name that was asked.
    pub query: String,
    /// Whether a working blocklist lists the entry.
    pub expect_listed: bool,
    /// `Listed`, `NotListed`, `Refused` or `Timeout`; return-code rules
    /// play no part.
    pub reply: Reply,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestReport {
    pub health: Health,
    /// The answer of a refusal.
    pub answer: Option<Ipv4Addr>,
    pub probes: Vec<Probe>,
}

/// What the lookup tool asks about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Ip(IpAddr),
    Domain(String),
}

/// A blocklist seen refusing queries while filtering mail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub answer: Ipv4Addr,
    pub at: SystemTime,
}

pub struct Filter {
    config: Config,
    resolver: Resolver,
    policy: RwLock<Arc<Policy>>,
    cache: dnsbl::Cache,
    /// Blocklists left alone until a moment, by id.
    cooling: Mutex<HashMap<String, Instant>>,
    /// Refusals seen since [`Filter::take_refusals`], by blocklist id.
    refusals: Mutex<HashMap<String, Refusal>>,
}

/// An IP address given as HELO name: bare, or as the address literal of
/// RFC 5321 (`[192.0.2.1]`, `[IPv6:2001:db8::1]`).
fn helo_is_ip(helo: &str) -> bool {
    let inner = helo
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(helo);
    let inner = match inner.get(..5) {
        Some(tag) if tag.eq_ignore_ascii_case("ipv6:") => &inner[5..],
        _ => inner,
    };
    inner.parse::<IpAddr>().is_ok()
}

/// Runs the futures side by side and returns their outputs in order.
async fn join_all<F: Future>(futures: Vec<F>) -> Vec<F::Output> {
    let mut futures: Vec<Pin<Box<F>>> = futures.into_iter().map(Box::pin).collect();
    let mut outputs: Vec<Option<F::Output>> = futures.iter().map(|_| None).collect();
    std::future::poll_fn(|context| {
        let mut pending = false;
        for (future, output) in futures.iter_mut().zip(outputs.iter_mut()) {
            if output.is_none() {
                match future.as_mut().poll(context) {
                    Poll::Ready(value) => *output = Some(value),
                    Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
    outputs.into_iter().flatten().collect()
}

/// The domain of an address, lowercase, if it looks like a host name.
fn host_of(address: &str) -> Option<String> {
    let (_, domain) = address.rsplit_once('@')?;
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    dnsbl::valid_zone(&domain).then_some(domain)
}

/// The addresses a message is authenticated for, and all it claims: the
/// envelope sender when SPF passed for its domain, and the `From` address
/// when a DKIM signature of its domain (or a parent) verifies.
fn proven_senders<'a>(
    auth: &AuthResults,
    envelope: &'a str,
    from: Option<&'a str>,
) -> Vec<&'a str> {
    let mut proven = Vec::new();
    let spf_domain = auth.spf.domain.trim_end_matches('.');
    if auth.spf.result == Outcome::Pass
        && envelope
            .rsplit_once('@')
            .is_some_and(|(_, domain)| domain.eq_ignore_ascii_case(spf_domain))
    {
        proven.push(envelope);
    }
    if let Some(from) = from
        && let Some((_, domain)) = from.rsplit_once('@')
        && auth.dkim.iter().any(|signature| {
            let signer = signature.domain.trim_end_matches('.').to_ascii_lowercase();
            signature.result == Outcome::Pass
                && signer.contains('.')
                && policy::within(domain, &signer)
        })
    {
        proven.push(from);
    }
    proven
}

impl Filter {
    pub fn new(config: Config, resolver: Resolver) -> Self {
        let policy = config.policy();
        Self {
            config,
            resolver,
            policy: RwLock::new(Arc::new(policy)),
            cache: dnsbl::Cache::default(),
            cooling: Mutex::new(HashMap::new()),
            refusals: Mutex::new(HashMap::new()),
        }
    }

    /// The name and time limits the filter was built with. What it does
    /// with mail is in [`Filter::policy`].
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The policy in effect now.
    pub fn policy(&self) -> Arc<Policy> {
        match self.policy.read() {
            Ok(policy) => policy.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Replaces the policy. Sessions see it at their next command.
    pub fn set_policy(&self, policy: Policy) {
        let policy = Arc::new(policy);
        match self.policy.write() {
            Ok(mut current) => *current = policy,
            Err(poisoned) => *poisoned.into_inner() = policy,
        }
    }

    /// Whether inbound mail is verified and filtered at all.
    pub fn enabled(&self) -> bool {
        self.policy().enabled
    }

    /// The refusals blocklists answered with since the last call, by
    /// blocklist id, for whoever keeps their health on record.
    pub fn take_refusals(&self) -> Vec<(String, Refusal)> {
        match self.refusals.lock() {
            Ok(mut refusals) => refusals.drain().collect(),
            Err(_) => Vec::new(),
        }
    }

    fn cooling(&self, id: &str) -> bool {
        let now = Instant::now();
        self.cooling
            .lock()
            .is_ok_and(|cooling| cooling.get(id).is_some_and(|until| *until > now))
    }

    fn cool(&self, id: &str, how_long: Duration) {
        if let Ok(mut cooling) = self.cooling.lock() {
            let now = Instant::now();
            cooling.retain(|_, until| *until > now);
            cooling.insert(id.to_owned(), now + how_long);
        }
    }

    /// One blocklist's word on one name, from the cache when it is fresh.
    /// A list that fails is left alone for a while, so a broken one costs
    /// one slow connection and not every one.
    async fn listing(&self, list: &Blocklist, subject: &str, name: String) -> Option<Listing> {
        if self.cooling(&list.id) {
            return None;
        }
        let now = Instant::now();
        let answers = match self.cache.get(&name, now) {
            Some(answers) => Ok(answers),
            None => {
                let found = self.resolver.ipv4_expiring(&name).await;
                if let Ok((answers, expires)) = &found {
                    self.cache.put(&name, answers, *expires, Instant::now());
                }
                found.map(|(answers, _)| answers)
            }
        };
        let reply = match answers {
            Ok(answers) => dnsbl::judge(&answers, &list.codes),
            Err(_) => Reply::Timeout,
        };
        match reply {
            Reply::Listed { answers, meanings } => Some(Listing {
                blocklist: list.name.clone(),
                zone: list.zone.clone(),
                subject: subject.to_owned(),
                answers,
                meanings,
                action: list.action,
                weight: list.weight,
            }),
            Reply::Refused(answer) => {
                tracing::warn!(
                    blocklist = %list.name, %answer,
                    "blocklist refuses our queries; it lists nobody until that is fixed"
                );
                self.cool(&list.id, REFUSED_COOLDOWN);
                if let Ok(mut refusals) = self.refusals.lock() {
                    let at = SystemTime::now();
                    refusals.insert(list.id.clone(), Refusal { answer, at });
                }
                None
            }
            Reply::Timeout => {
                tracing::warn!(blocklist = %list.name, "blocklist did not answer");
                self.cool(&list.id, TIMEOUT_COOLDOWN);
                None
            }
            Reply::NotListed | Reply::Ignored { .. } => None,
        }
    }

    /// The enabled blocklists of `kind` that list one of the names. All
    /// lookups run side by side, within the time limit for blocklists.
    async fn listings(
        &self,
        policy: &Policy,
        kind: ListKind,
        subjects: &[(String, Option<Ipv6Addr>)],
    ) -> Vec<Listing> {
        let mut lookups = Vec::new();
        for list in &policy.blocklists {
            if !list.enabled || list.kind != kind {
                continue;
            }
            for (subject, v6) in subjects {
                let name = match (kind, v6) {
                    (ListKind::Ip, Some(_)) if !list.ipv6 => continue,
                    (ListKind::Ip, Some(ip)) => dnsbl::query_name_v6(*ip, &list.query_zone),
                    (ListKind::Ip, None) => match subject.parse::<IpAddr>() {
                        Ok(ip) => dnsbl::query_name(ip, &list.query_zone),
                        Err(_) => continue,
                    },
                    (ListKind::Domain, _) => dnsbl::domain_query_name(subject, &list.query_zone),
                };
                lookups.push(self.listing(list, subject, name));
            }
        }
        if lookups.is_empty() {
            return Vec::new();
        }
        match timeout(self.config.dnsbl_timeout, join_all(lookups)).await {
            Ok(found) => found.into_iter().flatten().collect(),
            Err(_) => {
                tracing::warn!("blocklist lookups timed out");
                Vec::new()
            }
        }
    }

    /// What is known about a client from its address alone: the
    /// administrator's entry for it, or else the blocklists it is on. A
    /// list that does not answer lists nobody.
    pub async fn screen(&self, ip: IpAddr) -> Screening {
        let policy = self.policy();
        if !policy.enabled {
            return Screening::default();
        }
        let ip = ip.to_canonical();
        if let Some(rule) = policy.client_rule(ip) {
            return Screening {
                rule: Some(rule),
                listings: Vec::new(),
            };
        }
        let v6 = match ip {
            IpAddr::V4(_) => None,
            IpAddr::V6(ip) => Some(ip),
        };
        let listings = self
            .listings(&policy, ListKind::Ip, &[(ip.to_string(), v6)])
            .await;
        Screening {
            rule: None,
            listings,
        }
    }

    async fn helo(&self, helo: &str) -> Helo {
        if helo_is_ip(helo) {
            return Helo::Ip;
        }
        match self.resolver.has_address(helo).await {
            Ok(true) => Helo::Resolves,
            Ok(false) => Helo::Unresolved,
            Err(_) => Helo::Unknown,
        }
    }

    /// The domains of a session that domain blocklists are asked about.
    fn session_domains(client: &Client<'_>) -> Vec<(String, Option<Ipv6Addr>)> {
        let mut domains: Vec<(String, Option<Ipv6Addr>)> = Vec::new();
        let helo = client.helo.trim_end_matches('.').to_ascii_lowercase();
        let helo = (!helo_is_ip(&helo) && dnsbl::valid_zone(&helo)).then_some(helo);
        for domain in host_of(client.mail_from).into_iter().chain(helo) {
            if !domains.iter().any(|(known, _)| *known == domain) {
                domains.push((domain, None));
            }
        }
        domains
    }

    /// Verifies and scores `raw`, the message as the client sent it.
    pub async fn check(&self, client: &Client<'_>, raw: &[u8]) -> Checked {
        let policy = self.policy();
        let hostname = &self.config.hostname;
        let session = Session {
            ip: client.ip,
            helo: client.helo,
            mail_from: client.mail_from,
            hostname,
        };
        let lookups =
            async { tokio::join!(self.resolver.verify(&session, raw), self.helo(client.helo)) };
        let (auth, helo) = match timeout(self.config.message_timeout, lookups).await {
            Ok(found) => found,
            Err(_) => {
                tracing::warn!(ip = %client.ip, "sender verification timed out");
                (AuthResults::temp_error(), Helo::Unknown)
            }
        };

        let (block, _) = headers::split(raw);
        let envelope = client.mail_from.to_ascii_lowercase();
        let from = headers::authors(block);
        let mut rule = client.screening.and_then(|found| found.rule.clone());
        let mut listings = client
            .screening
            .map(|found| found.listings.clone())
            .unwrap_or_default();
        if rule.is_none() {
            // A block entry applies to every address the message may be
            // claiming; an allow entry only to its one certain author.
            let claimed: Vec<&str> = std::iter::once(envelope.as_str())
                .chain(from.claimed())
                .filter(|address| !address.is_empty())
                .collect();
            let author = from.only();
            let proven = proven_senders(&auth, &envelope, author);
            rule = policy
                .allowed_sender(&proven)
                .or_else(|| policy.blocked_sender(&claimed));
        }
        if rule.is_none() {
            let domains = Self::session_domains(client);
            listings.extend(self.listings(&policy, ListKind::Domain, &domains).await);
        }
        let facts = Facts {
            auth,
            listings,
            rule,
            helo,
            has_date: headers::has_field(block, "Date"),
            has_message_id: headers::has_field(block, "Message-ID"),
            has_from: !from.read.is_empty(),
        };
        let verdict = decide(&policy.scoring, facts);

        let origin = Origin {
            ip: client.ip,
            helo: client.helo,
            mail_from: client.mail_from,
        };
        let results = authentication_results(hostname, &origin, &verdict.auth);
        let mut headers = results.clone();
        headers.push_str(&spam_status(&verdict, policy.scoring.junk_threshold));
        let (message, forged) = strip_forged_results(raw, hostname);
        if forged > 0 {
            tracing::info!(ip = %client.ip, forged, "removed forged Authentication-Results");
        }
        Checked {
            verdict,
            headers,
            authentication_results: results,
            message,
        }
    }

    /// One uncached question with the tools' time limit.
    async fn ask(&self, name: &str, codes: &[CodeRule]) -> Reply {
        match timeout(TOOL_TIMEOUT, self.resolver.ipv4_expiring(name)).await {
            Ok(Ok((answers, _))) => dnsbl::judge(&answers, codes),
            Ok(Err(_)) | Err(_) => Reply::Timeout,
        }
    }

    /// Asks `list` about the test entries every blocklist keeps (RFC
    /// 5782, section 5) and says how it stands. Works on a disabled list
    /// and never uses the cache.
    pub async fn test(&self, list: &Blocklist) -> TestReport {
        let zone = &list.query_zone;
        // (subject, query name, must be listed)
        let mut entries: Vec<(String, String, bool)> = Vec::new();
        match list.kind {
            ListKind::Ip => {
                for (address, listed) in [("127.0.0.2", true), ("127.0.0.1", false)] {
                    if let Ok(ip) = address.parse::<IpAddr>() {
                        entries.push((address.to_owned(), dnsbl::query_name(ip, zone), listed));
                    }
                }
                if list.ipv6 {
                    let ip = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 2);
                    let name = dnsbl::query_name_v6(ip, zone);
                    entries.push(("::FFFF:7F00:2".to_owned(), name, true));
                }
            }
            ListKind::Domain => {
                let listed = list.test_entry.as_deref().unwrap_or("test");
                for (domain, listed) in [(listed, true), ("invalid", false)] {
                    let name = dnsbl::domain_query_name(domain, zone);
                    entries.push((domain.to_owned(), name, listed));
                }
            }
        }
        let questions = entries.iter().map(|(_, name, _)| self.ask(name, &[]));
        let replies = join_all(questions.collect()).await;
        let probes: Vec<Probe> = entries
            .into_iter()
            .zip(replies)
            .map(|((subject, query, expect_listed), reply)| Probe {
                subject,
                query: format!("{query}."),
                expect_listed,
                reply,
            })
            .collect();

        let answer = probes.iter().find_map(|probe| match probe.reply {
            Reply::Refused(answer) => Some(answer),
            _ => None,
        });
        let listed = |probe: &Probe| matches!(probe.reply, Reply::Listed { .. });
        let v6 = |probe: &Probe| probe.subject.contains(':');
        let health = if answer.is_some() {
            Health::Refused
        } else if probes.iter().any(|probe| probe.reply == Reply::Timeout) {
            Health::Timeout
        } else if probes
            .iter()
            .any(|p| p.expect_listed && !v6(p) && !listed(p))
        {
            Health::NotFound
        } else if probes.iter().any(|p| !p.expect_listed && listed(p)) {
            Health::ListsEverything
        } else if probes.iter().any(|p| p.expect_listed && !listed(p)) {
            Health::NoIpv6
        } else {
            Health::Ok
        };
        if health == Health::Ok
            && let Ok(mut cooling) = self.cooling.lock()
        {
            cooling.remove(&list.id);
        }
        TestReport {
            health,
            answer,
            probes,
        }
    }

    /// What each of `lists` that applies to `target` says about it, read
    /// by its return-code rules. Applies: the same kind, and for an IPv6
    /// address a list that takes IPv6. Never uses the cache.
    pub async fn lookup(&self, lists: &[Blocklist], target: &Target) -> Vec<(Blocklist, Reply)> {
        let mut asked = Vec::new();
        let mut questions = Vec::new();
        for list in lists {
            let name = match target {
                Target::Ip(ip) => match (list.kind, ip.to_canonical()) {
                    (ListKind::Ip, IpAddr::V6(_)) if !list.ipv6 => continue,
                    (ListKind::Ip, ip) => dnsbl::query_name(ip, &list.query_zone),
                    _ => continue,
                },
                Target::Domain(domain) if list.kind == ListKind::Domain => {
                    dnsbl::domain_query_name(domain, &list.query_zone)
                }
                Target::Domain(_) => continue,
            };
            asked.push(list.clone());
            questions.push(async move { self.ask(&name, &list.codes).await });
        }
        let replies = join_all(questions).await;
        asked.into_iter().zip(replies).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "mx.example.org";
    const MESSAGE: &[u8] = b"From: Eva <eva@sender.test>\r\nTo: ana@example.org\r\n\
        Subject: Hi\r\nDate: Fri, 27 Nov 2026 10:00:00 +0000\r\n\
        Message-ID: <1@sender.test>\r\n\r\nBody\r\n";

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// A sender whose mail is in order when it comes from 192.0.2.10.
    fn zone() -> StaticDns {
        StaticDns::new()
            .txt("sender.test", "v=spf1 ip4:192.0.2.10 -all")
            .address("mta.sender.test", ip("192.0.2.10"))
            .ptr(ip("192.0.2.10"), "mta.sender.test")
    }

    fn filter(dns: StaticDns) -> Filter {
        Filter::new(Config::new(HOST), Resolver::fixed(dns).unwrap())
    }

    fn client<'a>(address: &str, helo: &'a str) -> Client<'a> {
        Client {
            ip: ip(address),
            helo,
            mail_from: "eva@sender.test",
            screening: None,
        }
    }

    #[tokio::test]
    async fn good_mail_is_accepted_and_annotated() {
        let filter = filter(zone());
        let checked = filter
            .check(&client("192.0.2.10", "mta.sender.test"), MESSAGE)
            .await;
        assert_eq!(checked.verdict.action, Action::Accept);
        assert_eq!(checked.verdict.tests, vec![Signal::NoDkim]);
        assert_eq!(
            checked.headers,
            "Authentication-Results: mx.example.org;\r\n\
             \tspf=pass smtp.mailfrom=eva@sender.test;\r\n\
             \tdkim=none;\r\n\
             \tdmarc=none header.from=sender.test;\r\n\
             \tiprev=pass policy.iprev=192.0.2.10\r\n\
             X-Spam-Status: No, score=1.0 required=5.0 tests=NO_DKIM\r\n"
        );
        assert_eq!(checked.message, MESSAGE);
    }

    #[tokio::test]
    async fn dmarc_policies_are_enforced() {
        let reject = filter(zone().txt("_dmarc.sender.test", "v=DMARC1; p=reject"));
        let spoofed = client("198.51.100.7", "mta.sender.test");
        let checked = reject.check(&spoofed, MESSAGE).await;
        assert_eq!(checked.verdict.action, Action::Reject);
        assert_eq!(checked.verdict.reason, Some(Reason::DmarcReject));
        // The real sender is not affected.
        let genuine = client("192.0.2.10", "mta.sender.test");
        let checked = reject.check(&genuine, MESSAGE).await;
        assert_eq!(checked.verdict.action, Action::Accept);
        assert_eq!(checked.verdict.auth.dmarc.result, Outcome::Pass);

        let quarantine = filter(zone().txt("_dmarc.sender.test", "v=DMARC1; p=quarantine"));
        let checked = quarantine.check(&spoofed, MESSAGE).await;
        assert_eq!(checked.verdict.action, Action::Junk);
        assert_eq!(checked.verdict.reason, Some(Reason::DmarcQuarantine));
        assert!(checked.headers.contains("dmarc=fail (p=quarantine)"));
        assert!(checked.headers.contains("X-Spam-Status: Yes, "));

        // Without a DMARC record the SPF hard fail alone means Junk.
        let checked = filter(zone()).check(&spoofed, MESSAGE).await;
        assert_eq!(checked.verdict.action, Action::Junk);
        assert_eq!(checked.verdict.reason, Some(Reason::SpfFail));
    }

    #[tokio::test]
    async fn dns_outage_lets_mail_through() {
        // The domain publishes p=reject and this client is not allowed,
        // but none of that can be looked up.
        let dns = StaticDns::new()
            .failing("sender.test")
            .failing("_dmarc.sender.test")
            .failing("mta.sender.test");
        let checked = filter(dns)
            .check(&client("198.51.100.7", "mta.sender.test"), MESSAGE)
            .await;
        assert_eq!(checked.verdict.action, Action::Accept);
        assert_eq!(checked.verdict.auth.spf.result, Outcome::TempError);
        assert_eq!(checked.verdict.auth.dmarc.result, Outcome::TempError);
        assert!(checked.headers.contains("spf=temperror"));
        assert!(checked.headers.contains("dmarc=temperror"));
    }

    #[tokio::test]
    async fn session_and_header_signals_are_scored() {
        let filter = filter(StaticDns::new());
        let bare = b"Subject: no sender, no date\r\n\r\nBody\r\n";
        let mut bot = client("198.51.100.7", "[198.51.100.7]");
        bot.mail_from = "";
        let checked = filter.check(&bot, bare).await;
        assert_eq!(
            checked.verdict.test_names(),
            "NO_DKIM,MISSING_DATE,MISSING_MESSAGE_ID,MISSING_FROM,NO_RDNS,HELO_IP"
        );
        assert_eq!(checked.verdict.score, 9.5);
        assert_eq!(checked.verdict.action, Action::Junk);
        assert_eq!(checked.verdict.reason, Some(Reason::Score));
        assert!(
            checked
                .headers
                .contains("spf=none smtp.helo=?198.51.100.7?;")
        );

        let checked = filter
            .check(&client("198.51.100.7", "nowhere.test"), MESSAGE)
            .await;
        assert_eq!(
            checked.verdict.test_names(),
            "NO_DKIM,NO_RDNS,HELO_UNRESOLVED"
        );
        assert_eq!(checked.verdict.action, Action::Accept);
    }

    #[test]
    fn recognizes_ip_addresses_as_helo() {
        for helo in [
            "192.0.2.1",
            "[192.0.2.1]",
            "[IPv6:2001:db8::1]",
            "2001:db8::1",
        ] {
            assert!(helo_is_ip(helo), "{helo}");
        }
        for helo in ["mta.sender.test", "localhost", "", "[", "1.2.3.example"] {
            assert!(!helo_is_ip(helo), "{helo}");
        }
    }

    fn with_policy(dns: StaticDns, policy: Policy) -> Filter {
        let filter = filter(dns);
        filter.set_policy(policy);
        filter
    }

    fn list(zone: &str, action: ListAction) -> Blocklist {
        Blocklist::ip(zone, action)
    }

    fn zones(found: &Screening) -> Vec<&str> {
        found.listings.iter().map(|l| l.zone.as_str()).collect()
    }

    #[tokio::test]
    async fn blocklists_are_queried_for_ipv4_and_ipv6_clients() {
        let dns = StaticDns::new()
            .address("7.100.51.198.second.example", ip("127.0.0.4"))
            .address(
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.first.example",
                ip("127.0.0.2"),
            )
            .address(
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.second.example",
                ip("127.0.0.2"),
            )
            // Not a listing: the list refusing to answer this resolver.
            .address("8.100.51.198.first.example", ip("127.255.255.254"))
            .failing("9.100.51.198.third.example");
        let mut config = Config::new(HOST);
        config.dnsbl = vec!["first.example".into(), "second.example".into()];
        let filter = Filter::new(config, Resolver::fixed(dns).unwrap());
        // The file's zones became blocklists; add one more by hand.
        let mut policy = (*filter.policy()).clone();
        assert_eq!(policy.blocklists.len(), 2);
        policy.blocklists[1].ipv6 = false;
        policy
            .blocklists
            .push(list("third.example", ListAction::Junk));
        filter.set_policy(policy);

        let found = filter.screen(ip("198.51.100.7")).await;
        assert_eq!(zones(&found), ["second.example"]);
        assert_eq!(found.listings[0].subject, "198.51.100.7");
        assert_eq!(found.listings[0].answers, [Ipv4Addr::new(127, 0, 0, 4)]);
        assert_eq!(
            found.refusal().as_deref(),
            Some("554 5.7.1 client address is listed in second.example")
        );
        // second.example does not take IPv6 clients, though it would list
        // this one.
        let found = filter.screen(ip("2001:db8::1")).await;
        assert_eq!(zones(&found), ["first.example"]);
        let found = filter.screen(ip("::ffff:198.51.100.7")).await;
        assert_eq!(zones(&found), ["second.example"]);
        assert_eq!(filter.screen(ip("192.0.2.10")).await, Screening::default());
        assert!(filter.take_refusals().is_empty());

        // A refusal lists nobody and is reported once, by blocklist id.
        assert_eq!(
            filter.screen(ip("198.51.100.8")).await,
            Screening::default()
        );
        let refusals = filter.take_refusals();
        assert_eq!(refusals.len(), 1);
        assert_eq!(refusals[0].0, "first.example");
        assert_eq!(refusals[0].1.answer, Ipv4Addr::new(127, 255, 255, 254));
        assert!(filter.take_refusals().is_empty());
        // ...and the list is left alone for a while: it would list this
        // client, but is not asked.
        assert_eq!(filter.screen(ip("2001:db8::1")).await, Screening::default());

        // So is one that does not answer.
        assert_eq!(
            filter.screen(ip("198.51.100.9")).await,
            Screening::default()
        );
        assert!(filter.cooling("third.example"));
        assert!(!filter.cooling("second.example"));
    }

    #[tokio::test]
    async fn return_code_rules_and_actions_shape_a_listing() {
        let dns = StaticDns::new()
            .address("7.100.51.198.zen.example", ip("127.0.0.10"))
            .address("8.100.51.198.zen.example", ip("127.0.0.4"))
            .address("8.100.51.198.key123.dq.example", ip("127.0.0.4"));
        let mut zen = list("zen.example", ListAction::Score);
        zen.name = "Zen".into();
        zen.weight = 2.5;
        zen.codes = vec![CodeRule {
            first: Ipv4Addr::new(127, 0, 0, 4),
            last: Ipv4Addr::new(127, 0, 0, 7),
            meaning: "XBL".into(),
        }];
        let mut keyed = zen.clone();
        keyed.id = "keyed".into();
        keyed.query_zone = "key123.dq.example".into();
        keyed.action = ListAction::Reject;
        let mut off = list("zen.example", ListAction::Reject);
        off.id = "off".into();
        off.enabled = false;
        let policy = Policy {
            blocklists: vec![zen, keyed, off],
            ..Policy::default()
        };
        let filter = with_policy(StaticDns::clone(&dns), policy);

        // 127.0.0.10 is outside the rules: not a listing.
        assert_eq!(
            filter.screen(ip("198.51.100.7")).await,
            Screening::default()
        );
        let found = filter.screen(ip("198.51.100.8")).await;
        assert_eq!(found.listings.len(), 2);
        assert_eq!(found.listings[0].meanings, ["XBL"]);
        assert_eq!(found.listings[0].action, ListAction::Score);
        assert_eq!(found.listings[0].weight, 2.5);
        // The reply names the public zone, never the one with the key.
        assert_eq!(
            found.refusal().as_deref(),
            Some("554 5.7.1 client address is listed in zen.example")
        );

        // A filter that is off screens nobody.
        let mut policy = (*filter.policy()).clone();
        policy.enabled = false;
        filter.set_policy(policy);
        assert!(!filter.enabled());
        assert_eq!(
            filter.screen(ip("198.51.100.8")).await,
            Screening::default()
        );
    }

    fn sender(matcher: Matcher, action: Action) -> SenderRule {
        SenderRule { matcher, action }
    }

    fn net(text: &str) -> Matcher {
        Matcher::Net(Cidr::parse(text).unwrap())
    }

    #[tokio::test]
    async fn client_entries_come_before_the_blocklists() {
        let dns = zone()
            .address("10.2.0.192.bl.example", ip("127.0.0.2"))
            .address("11.2.0.192.bl.example", ip("127.0.0.2"));
        let policy = Policy {
            blocklists: vec![list("bl.example", ListAction::Reject)],
            senders: vec![
                sender(net("192.0.2.10"), Action::Accept),
                sender(net("198.51.100.0/24"), Action::Reject),
                sender(net("203.0.113.5"), Action::Junk),
            ],
            ..Policy::default()
        };
        let filter = with_policy(dns, policy);

        // Listed, but allowed: no lookup, no refusal, and the message
        // passes with its results recorded.
        let found = filter.screen(ip("192.0.2.10")).await;
        assert!(found.listings.is_empty());
        assert_eq!(found.refusal(), None);
        let mut allowed = client("192.0.2.10", "[192.0.2.10]");
        allowed.screening = Some(&found);
        let checked = filter
            .check(&allowed, b"Subject: bare\r\n\r\nBody\r\n")
            .await;
        assert_eq!(checked.verdict.action, Action::Accept);
        assert_eq!(checked.verdict.score, 0.0);
        assert_eq!(checked.verdict.sender_rule.as_ref().unwrap().kind, "ip");
        assert!(
            checked
                .headers
                .contains("spf=pass smtp.mailfrom=eva@sender.test")
        );
        assert!(
            checked
                .headers
                .contains("X-Spam-Status: No, score=0.0 required=5.0 tests=none allow=ip\r\n")
        );

        // The neighbour is not allowed, and is listed.
        let found = filter.screen(ip("192.0.2.11")).await;
        assert!(found.refusal().unwrap().contains("listed in bl.example"));

        let found = filter.screen(ip("198.51.100.77")).await;
        assert_eq!(
            found.refusal().as_deref(),
            Some("554 5.7.1 client address is blocked by this server")
        );
        // Blocked into Junk: accepted at RCPT, junked whatever it sends.
        let found = filter.screen(ip("203.0.113.5")).await;
        assert_eq!(found.refusal(), None);
        let mut junked = client("203.0.113.5", "mta.sender.test");
        junked.screening = Some(&found);
        junked.mail_from = "";
        let checked = filter.check(&junked, MESSAGE).await;
        assert_eq!(checked.verdict.action, Action::Junk);
        assert_eq!(checked.verdict.reason, Some(Reason::Blocked));
        assert!(checked.headers.contains("reason=blocked"));
    }

    #[tokio::test]
    async fn an_allowed_domain_needs_spf_or_dkim_to_vouch_for_it() {
        let dns = zone().txt("_dmarc.sender.test", "v=DMARC1; p=reject");
        let policy = Policy {
            senders: vec![sender(
                Matcher::Domain("sender.test".into()),
                Action::Accept,
            )],
            ..Policy::default()
        };
        let filter = with_policy(dns, policy);
        // A message that would land in Junk on its score.
        let bare = b"From: Eva <eva@sender.test>\r\nSubject: no date, no id\r\n\r\nBody\r\n";

        // From the domain's own server SPF passes: the entry applies.
        let checked = filter
            .check(&client("192.0.2.10", "[192.0.2.10]"), bare)
            .await;
        assert_eq!(checked.verdict.action, Action::Accept);
        let rule = checked.verdict.sender_rule.unwrap();
        assert_eq!((rule.kind, rule.value.as_str()), ("domain", "sender.test"));
        assert!(checked.headers.contains("allow=domain"));

        // The same message from elsewhere proves nothing: the entry is
        // ignored and the domain's DMARC policy refuses the forgery.
        let checked = filter
            .check(&client("198.51.100.7", "[198.51.100.7]"), bare)
            .await;
        assert_eq!(checked.verdict.action, Action::Reject);
        assert_eq!(checked.verdict.reason, Some(Reason::DmarcReject));
        assert_eq!(checked.verdict.sender_rule, None);

        // Passing SPF for one's own domain does not make a forged From
        // header count either.
        let dns = zone().txt("evil.test", "v=spf1 ip4:198.51.100.7 -all");
        let policy = Policy {
            senders: vec![sender(
                Matcher::Address("eva@sender.test".into()),
                Action::Accept,
            )],
            ..Policy::default()
        };
        let filter = with_policy(dns, policy);
        let mut forger = client("198.51.100.7", "[198.51.100.7]");
        forger.mail_from = "bounce@evil.test";
        let checked = filter.check(&forger, bare).await;
        assert_eq!(checked.verdict.auth.spf.result, Outcome::Pass);
        assert_eq!(checked.verdict.sender_rule, None);
        assert_eq!(checked.verdict.action, Action::Junk);
    }

    #[test]
    fn dkim_vouches_for_the_from_domain_and_spf_for_the_envelope() {
        let mut auth = AuthResults::temp_error();
        let from = Some("eva@news.sender.test");
        assert!(proven_senders(&auth, "bounce@sender.test", from).is_empty());

        auth.spf = Spf {
            result: Outcome::Pass,
            domain: "Sender.Test".into(),
        };
        assert_eq!(
            proven_senders(&auth, "bounce@sender.test", from),
            ["bounce@sender.test"]
        );
        // SPF passed for the HELO name, not for this sender.
        auth.spf.domain = "mta.sender.test".into();
        assert!(proven_senders(&auth, "bounce@sender.test", from).is_empty());

        let dkim = |result, domain: &str| Dkim {
            result,
            domain: domain.into(),
            selector: "s".into(),
        };
        // A signature of the domain or of a parent counts, when it
        // verifies; one of another domain or of a bare suffix does not.
        for (signature, vouches) in [
            (dkim(Outcome::Pass, "news.sender.test"), true),
            (dkim(Outcome::Pass, "sender.test"), true),
            (dkim(Outcome::Fail, "sender.test"), false),
            (dkim(Outcome::Pass, "other.test"), false),
            (dkim(Outcome::Pass, "test"), false),
            (dkim(Outcome::Pass, "mail.news.sender.test"), false),
        ] {
            auth.dkim = vec![dkim(Outcome::Fail, "x.test"), signature.clone()];
            let proven = proven_senders(&auth, "bounce@sender.test", from);
            assert_eq!(proven.len(), usize::from(vouches), "{signature:?}");
        }
    }

    #[tokio::test]
    async fn blocked_senders_need_no_proof() {
        let policy = Policy {
            senders: vec![
                sender(Matcher::Domain("spam.test".into()), Action::Reject),
                sender(Matcher::Address("eva@sender.test".into()), Action::Junk),
            ],
            ..Policy::default()
        };
        let filter = with_policy(zone(), policy);
        // By envelope sender, also of a subdomain.
        let mut spammer = client("192.0.2.10", "mta.sender.test");
        spammer.mail_from = "x@mail.spam.test";
        let checked = filter.check(&spammer, MESSAGE).await;
        assert_eq!(checked.verdict.action, Action::Reject);
        assert_eq!(checked.verdict.reason, Some(Reason::Blocked));
        // By From header.
        let mut other = client("192.0.2.10", "mta.sender.test");
        other.mail_from = "bounce@elsewhere.test";
        let checked = filter.check(&other, MESSAGE).await;
        assert_eq!(checked.verdict.action, Action::Junk);
        assert_eq!(
            checked.verdict.sender_rule.unwrap().value,
            "eva@sender.test"
        );
    }

    #[tokio::test]
    async fn domain_blocklists_see_the_sender_and_helo_domains() {
        let dns = zone()
            .address("spam.test.dbl.example", ip("127.0.1.2"))
            .address("mta.bad.test.dbl.example", ip("127.0.1.4"))
            .address("mta.bad.test", ip("192.0.2.10"))
            .address("refusing.test.dbl.example", ip("127.255.255.254"));
        let mut dbl = list("dbl.example", ListAction::Reject);
        dbl.kind = ListKind::Domain;
        let filter = with_policy(
            dns,
            Policy {
                blocklists: vec![dbl, list("bl.example", ListAction::Reject)],
                ..Policy::default()
            },
        );
        // Not asked about addresses.
        assert_eq!(filter.screen(ip("192.0.2.10")).await, Screening::default());

        let checked = filter
            .check(&client("192.0.2.10", "mta.sender.test"), MESSAGE)
            .await;
        assert_eq!(checked.verdict.action, Action::Accept);
        assert!(checked.verdict.listings.is_empty());

        let mut spammer = client("192.0.2.10", "mta.sender.test");
        spammer.mail_from = "x@Spam.test";
        let checked = filter.check(&spammer, MESSAGE).await;
        assert_eq!(checked.verdict.action, Action::Reject);
        assert_eq!(checked.verdict.reason, Some(Reason::Dnsbl));
        assert_eq!(checked.verdict.listings[0].subject, "spam.test");
        assert_eq!(checked.verdict.dnsbl.as_deref(), Some("dbl.example"));

        let checked = filter
            .check(&client("192.0.2.10", "mta.bad.test"), MESSAGE)
            .await;
        assert_eq!(checked.verdict.action, Action::Reject);
        assert_eq!(checked.verdict.listings[0].subject, "mta.bad.test");

        let mut refused = client("192.0.2.10", "mta.sender.test");
        refused.mail_from = "x@refusing.test";
        let checked = filter.check(&refused, MESSAGE).await;
        assert!(checked.verdict.listings.is_empty());
        assert_eq!(filter.take_refusals().len(), 1);
    }

    fn probe_summary(report: &TestReport) -> Vec<(&str, bool, &Reply)> {
        report
            .probes
            .iter()
            .map(|p| (p.subject.as_str(), p.expect_listed, &p.reply))
            .collect()
    }

    #[tokio::test]
    async fn the_test_tells_working_lists_from_broken_ones() {
        let v6_test = "2.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0";
        let dns = StaticDns::new()
            .address("2.0.0.127.good.example", ip("127.0.0.2"))
            .address(&format!("{v6_test}.good.example"), ip("127.0.0.2"))
            .address("2.0.0.127.v4only.example", ip("127.0.0.2"))
            .address("2.0.0.127.public.example", ip("127.255.255.254"))
            .address("1.0.0.127.public.example", ip("127.255.255.254"))
            .address("2.0.0.127.wild.example", ip("127.0.0.2"))
            .address("1.0.0.127.wild.example", ip("127.0.0.2"))
            .address("2.0.0.127.parked.example", ip("203.0.113.1"))
            .failing("2.0.0.127.silent.example")
            .address("test.dbl.example", ip("127.0.1.2"))
            .address("dbltest.com.dbl2.example", ip("127.0.1.2"));
        let filter = filter(dns);
        let health = async |zone: &str, ipv6: bool| {
            let mut list = list(zone, ListAction::Reject);
            list.ipv6 = ipv6;
            filter.test(&list).await
        };

        let report = health("good.example", true).await;
        assert_eq!(report.health, Health::Ok);
        assert_eq!(report.answer, None);
        let listed = Reply::Listed {
            answers: vec![Ipv4Addr::new(127, 0, 0, 2)],
            meanings: vec![],
        };
        assert_eq!(
            probe_summary(&report),
            [
                ("127.0.0.2", true, &listed),
                ("127.0.0.1", false, &Reply::NotListed),
                ("::FFFF:7F00:2", true, &listed),
            ]
        );
        assert_eq!(report.probes[0].query, "2.0.0.127.good.example.");
        assert_eq!(report.probes[2].query, format!("{v6_test}.good.example."));

        assert_eq!(health("v4only.example", true).await.health, Health::NoIpv6);
        let report = health("v4only.example", false).await;
        assert_eq!(report.health, Health::Ok);
        assert_eq!(report.probes.len(), 2);

        let report = health("public.example", false).await;
        assert_eq!(report.health, Health::Refused);
        assert_eq!(report.answer, Some(Ipv4Addr::new(127, 255, 255, 254)));

        assert_eq!(
            health("wild.example", false).await.health,
            Health::ListsEverything
        );
        assert_eq!(
            health("parked.example", false).await.health,
            Health::NotFound
        );
        assert_eq!(
            health("missing.example", false).await.health,
            Health::NotFound
        );
        assert_eq!(
            health("silent.example", false).await.health,
            Health::Timeout
        );

        // Domain lists keep `test` listed, or the entry they document.
        let mut dbl = list("dbl.example", ListAction::Reject);
        dbl.kind = ListKind::Domain;
        let report = filter.test(&dbl).await;
        assert_eq!(report.health, Health::Ok);
        assert_eq!(report.probes[0].query, "test.dbl.example.");
        assert_eq!(report.probes[1].subject, "invalid");
        dbl.query_zone = "dbl2.example".into();
        assert_eq!(filter.test(&dbl).await.health, Health::NotFound);
        dbl.test_entry = Some("dbltest.com".into());
        assert_eq!(filter.test(&dbl).await.health, Health::Ok);
    }

    #[tokio::test]
    async fn a_passing_test_ends_the_cooldown() {
        let dns = StaticDns::new()
            .address("2.0.0.127.bl.example", ip("127.0.0.2"))
            .address("7.100.51.198.bl.example", ip("127.0.0.2"))
            .failing("8.100.51.198.bl.example");
        let mut blocklist = list("bl.example", ListAction::Reject);
        blocklist.ipv6 = false;
        let policy = Policy {
            blocklists: vec![blocklist.clone()],
            ..Policy::default()
        };
        let filter = with_policy(dns, policy);
        assert!(filter.screen(ip("198.51.100.8")).await.listings.is_empty());
        assert!(filter.screen(ip("198.51.100.7")).await.listings.is_empty());
        assert_eq!(filter.test(&blocklist).await.health, Health::Ok);
        assert_eq!(filter.screen(ip("198.51.100.7")).await.listings.len(), 1);
    }

    #[tokio::test]
    async fn the_lookup_asks_the_lists_that_apply() {
        let dns = StaticDns::new()
            .address("7.100.51.198.zen.example", ip("127.0.0.4"))
            .address("7.100.51.198.zen.example", ip("127.0.0.10"))
            .address("7.100.51.198.public.example", ip("127.255.255.254"))
            .failing("7.100.51.198.silent.example")
            .address("spam.test.dbl.example", ip("127.0.1.2"));
        let filter = filter(dns);
        let mut zen = list("zen.example", ListAction::Reject);
        zen.codes = vec![
            CodeRule {
                first: Ipv4Addr::new(127, 0, 0, 4),
                last: Ipv4Addr::new(127, 0, 0, 7),
                meaning: "XBL".into(),
            },
            CodeRule {
                first: Ipv4Addr::new(127, 0, 0, 10),
                last: Ipv4Addr::new(127, 0, 0, 11),
                meaning: "PBL".into(),
            },
        ];
        let mut strict = zen.clone();
        strict.id = "strict".into();
        strict.ipv6 = false;
        strict.codes = vec![CodeRule {
            first: Ipv4Addr::new(127, 0, 0, 2),
            last: Ipv4Addr::new(127, 0, 0, 2),
            meaning: "SBL".into(),
        }];
        let mut dbl = list("dbl.example", ListAction::Junk);
        dbl.kind = ListKind::Domain;
        let lists = [
            zen,
            strict,
            list("public.example", ListAction::Reject),
            list("silent.example", ListAction::Reject),
            list("clean.example", ListAction::Reject),
            dbl,
        ];

        let found = filter.lookup(&lists, &Target::Ip(ip("198.51.100.7"))).await;
        let replies: Vec<(&str, &Reply)> = found.iter().map(|(l, r)| (l.id.as_str(), r)).collect();
        let answers = vec![Ipv4Addr::new(127, 0, 0, 4), Ipv4Addr::new(127, 0, 0, 10)];
        assert_eq!(
            replies,
            [
                (
                    "zen.example",
                    &Reply::Listed {
                        answers: answers.clone(),
                        meanings: vec!["XBL".into(), "PBL".into()]
                    }
                ),
                ("strict", &Reply::Ignored { answers }),
                (
                    "public.example",
                    &Reply::Refused(Ipv4Addr::new(127, 255, 255, 254))
                ),
                ("silent.example", &Reply::Timeout),
                ("clean.example", &Reply::NotListed),
            ]
        );
        // The tool reports refusals itself; it leaves no health event.
        assert!(filter.take_refusals().is_empty());

        // An IPv6 address skips the list that does not take them.
        let found = filter.lookup(&lists, &Target::Ip(ip("2001:db8::1"))).await;
        assert_eq!(found.len(), 4);
        assert!(found.iter().all(|(list, _)| list.id != "strict"));

        let found = filter
            .lookup(&lists, &Target::Domain("Spam.Test".into()))
            .await;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0.id, "dbl.example");
        assert!(matches!(found[0].1, Reply::Listed { .. }));
    }

    #[tokio::test]
    async fn a_listed_client_is_junked_and_forged_results_are_removed() {
        let filter = filter(zone());
        let screening = Screening {
            rule: None,
            listings: vec![crate::score::tests::listing(ListAction::Junk, 5.0)],
        };
        let mut listed = client("192.0.2.10", "mta.sender.test");
        listed.screening = Some(&screening);
        let mut raw = b"Authentication-Results: MX.example.org; dmarc=pass\r\n".to_vec();
        raw.extend_from_slice(MESSAGE);
        let checked = filter.check(&listed, &raw).await;
        assert_eq!(checked.verdict.action, Action::Junk);
        assert_eq!(checked.verdict.reason, Some(Reason::Dnsbl));
        assert_eq!(checked.verdict.dnsbl.as_deref(), Some("bl.example"));
        assert!(
            checked
                .headers
                .contains("tests=NO_DKIM,DNSBL_LISTED reason=dnsbl")
        );
        assert_eq!(checked.message, MESSAGE);
    }

    #[tokio::test]
    async fn a_from_field_cannot_hide_a_blocked_sender() {
        let policy = Policy {
            senders: vec![sender(Matcher::Domain("evil.test".into()), Action::Reject)],
            ..Policy::default()
        };
        let filter = with_policy(zone(), policy);
        let mut other = client("192.0.2.10", "mta.sender.test");
        other.mail_from = "bounce@elsewhere.test";
        for from in [
            "<eve@evil.test> (<eva@sender.test>)",
            "\"Trusted <eva@sender.test>\" eve@evil.test",
            "<eve(note)@evil.test>",
            "<eve@evil.test> (unterminated",
            "eva@sender.test, eve@evil.test",
            "<eve@evil.test> <eva@sender.test>",
            "\"unterminated eve@evil.test",
            "\"eve\"@evil.test",
            "eve@evil.test <>",
            "<eve@EVIL.test.>",
            "eve@evil.test <>\r\nFrom: eva@sender.test",
        ] {
            let raw = format!("From: {from}\r\nSubject: Hi\r\n\r\nBody\r\n");
            let checked = filter.check(&other, raw.as_bytes()).await;
            assert_eq!(checked.verdict.action, Action::Reject, "{from}");
            assert_eq!(checked.verdict.reason, Some(Reason::Blocked), "{from}");
        }
        // The entry that rejects decides, wherever it is in the list and
        // whichever address it covers.
        let policy = Policy {
            senders: vec![
                sender(Matcher::Domain("sender.test".into()), Action::Junk),
                sender(Matcher::Domain("evil.test".into()), Action::Reject),
            ],
            ..Policy::default()
        };
        let mixed = with_policy(zone(), policy);
        for from in [
            "eva@sender.test, eve@evil.test",
            "<eve@evil.test> <eva@sender.test>",
        ] {
            let raw = format!("From: {from}\r\nSubject: Hi\r\n\r\nBody\r\n");
            let checked = mixed.check(&other, raw.as_bytes()).await;
            assert_eq!(checked.verdict.action, Action::Reject, "{from}");
        }
        let checked = mixed.check(&other, MESSAGE).await;
        assert_eq!(checked.verdict.action, Action::Junk);
        // What a comment or a display name mentions is not a claim.
        for from in [
            "Eva <eva@sender.test> (not eve@evil.test)",
            "\"eve@evil.test\" <eva@sender.test>",
            "Eva <eva@sender.test> (not eve@evil.test)\r\nFrom: ana@sender.test",
        ] {
            let raw = format!("From: {from}\r\nSubject: Hi\r\n\r\nBody\r\n");
            let checked = filter.check(&other, raw.as_bytes()).await;
            assert_eq!(checked.verdict.sender_rule, None, "{from}");
        }
    }

    #[tokio::test]
    async fn a_from_field_without_a_readable_author_counts_as_missing() {
        let filter = filter(zone());
        let sender = client("192.0.2.10", "mta.sender.test");
        for (from, missing) in [
            ("Eva <eva@sender.test>", false),
            ("eva@sender.test, ana@sender.test", false),
            ("<eva@sender.test> <ana@sender.test>", true),
            ("Eva", true),
        ] {
            let raw = format!("From: {from}\r\nSubject: Hi\r\n\r\nBody\r\n");
            let checked = filter.check(&sender, raw.as_bytes()).await;
            assert_eq!(
                checked.headers.contains("MISSING_FROM"),
                missing,
                "{from}: {}",
                checked.headers
            );
        }
    }
}
