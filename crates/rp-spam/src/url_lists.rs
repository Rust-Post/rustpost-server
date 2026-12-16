//! DNS lists of link domains (docs/spam-engine.md 5, "urls"): the
//! `url-lists` analyzer asks each enabled `urls.dnsbl` zone about the
//! registrable domains of a message's links, and about their IP addresses
//! for zones that list addresses.
//!
//! Rules the analyzer keeps:
//!
//! 1. Only registrable domains and IP addresses are sent, never a host's
//!    other labels, a path or a query (docs/spam-engine.md rule 11).
//!    Domains on the allowlist, protected brands' domains and the server's
//!    own domains are not asked about.
//! 2. At most `urls.maxLookups` questions go to the network per message;
//!    answers from the cache are free.
//! 3. An answer in 127.255.255.0/24, or 127.0.0.1 (how URIBL says the
//!    same), means "this list refuses us": it is never a listing, it is
//!    never cached, and the zone gets no question for
//!    [`REFUSED_COOLDOWN`]. A question that gets no answer within
//!    [`LOOKUP_TIMEOUT`] leaves the zone alone for [`TIMEOUT_COOLDOWN`].
//!    A cooldown is only ever extended, never shortened, by a later
//!    failure, and it is checked again right before each question is
//!    sent. Cached answers keep counting while a zone cools down.
//! 4. Every question has a time limit, shorter than the engine's limit
//!    for the analyzer. Dropping the analysis (the engine's own limit)
//!    cancels the questions in flight, and each one cancelled before its
//!    answer counts as a timeout of its zone.
//!
//! Rules the [`Cache`] keeps:
//!
//! 1. An entry is returned only while `now < expires`: never a stale hit.
//! 2. It never holds more than the capacity it is given (`urls.cacheSize`);
//!    with capacity 0 it holds nothing.
//! 3. When full, expired entries go first, then the least recently used.
//! 4. An entry lives `urls.cacheTtlSeconds` at most, less when the DNS
//!    answer's own TTL is shorter; "not listed" lives at most
//!    [`NEGATIVE_TTL`]. A lifetime of zero stores nothing.
//! 5. An answer is stored only if its question was asked no earlier than
//!    that of any answer known for its name, stored, evicted or replaced:
//!    a slow answer to an old question never overwrites a newer one, not
//!    even after the newer one left the cache. A newer answer that is not
//!    stored (lifetime zero) still removes the older one. An answer slower
//!    than the longest wait (`max_late`) is ignored, which bounds how long
//!    the cache remembers what it let go of.
//! 6. Time never goes back inside the cache: a put judges lateness,
//!    pruning and expiry by the latest time any put brought.
//! 7. The clock is injected ([`Clock`]), so all of this is tested with a
//!    fake one.

use crate::catalog;
use crate::engine::{BoxFuture, Failure, Hit, Input, Kind, Output, SpamAnalyzer, join_all};
use crate::metrics::{CacheStats, Metrics};
use crate::url::{normalize_domain, registrable_domain};
use rp_antispam::Resolver;
use rp_antispam::dnsbl::{domain_query_name, query_name, valid_zone};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A refusing list is left alone this long.
pub const REFUSED_COOLDOWN: Duration = Duration::from_secs(300);
/// A list that did not answer is left alone this long.
pub const TIMEOUT_COOLDOWN: Duration = Duration::from_secs(60);
/// The longest one question may take.
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
/// "Not listed" carries no TTL we can see; it is reused at most this long.
pub const NEGATIVE_TTL: Duration = Duration::from_secs(900);

/// The name the analyzer reports its cache under in [`Metrics`].
pub const CACHE_NAME: &str = "url-lists";

/// A DNS answer: the A records and, when the answer says, how long they
/// may be reused; `Err` when no answer came.
pub type Answer = Result<(Vec<Ipv4Addr>, Option<Duration>), ()>;

/// What bounds the [`Cache`]: how many entries it holds (`urls.cacheSize`)
/// and how late an answer may arrive and still count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    pub capacity: usize,
    pub max_late: Duration,
}

/// Where time comes from.
pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> Instant;
}

/// The real clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// The DNS the analyzer asks.
pub trait Dns: Send + Sync + 'static {
    /// The A records of `name`, and how long they may be reused when the
    /// answer says. `Err` when there was no answer.
    fn ipv4<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Answer>;
}

impl Dns for Resolver {
    fn ipv4<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Answer> {
        Box::pin(async move {
            let (answers, expires) = self.ipv4_expiring(name).await.map_err(|_| ())?;
            Ok((
                answers,
                expires.map(|at| at.saturating_duration_since(Instant::now())),
            ))
        })
    }
}

struct Entry {
    answers: Vec<Ipv4Addr>,
    expires: Instant,
    /// When the question of this answer was asked.
    asked: Instant,
    /// Recency: larger is more recent; also the entry's unique id.
    tick: u64,
}

#[derive(Default)]
struct Inner {
    entries: HashMap<String, Entry>,
    /// tick → name, least recently used first.
    by_use: BTreeMap<u64, String>,
    /// (expires, tick), soonest first.
    by_expiry: BTreeSet<(Instant, u64)>,
    /// Name → when the newest answer the cache let go of (evicted, or
    /// replaced by a newer one it did not store) was asked; kept while an
    /// older answer could still arrive (rule 5).
    forgotten: HashMap<String, Instant>,
    forgotten_by_age: BTreeSet<(Instant, String)>,
    /// The latest `now` any put brought: a put whose clock was read
    /// before another's took the lock never judges by an older time.
    latest: Option<Instant>,
    tick: u64,
    hits: u64,
    misses: u64,
}

impl Inner {
    fn next_tick(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }

    fn forget(&mut self, name: &str, asked: Instant) {
        let previous = self.forgotten.get(name).copied();
        if previous.is_some_and(|p| p >= asked) {
            return;
        }
        if let Some(previous) = previous {
            self.forgotten_by_age.remove(&(previous, name.to_owned()));
        }
        self.forgotten.insert(name.to_owned(), asked);
        self.forgotten_by_age.insert((asked, name.to_owned()));
    }

    /// Drops what no answer that is still accepted can be older than.
    fn prune(&mut self, oldest: Instant) {
        while let Some((asked, name)) = self.forgotten_by_age.first().cloned()
            && asked <= oldest
        {
            self.forgotten_by_age.remove(&(asked, name.clone()));
            self.forgotten.remove(&name);
        }
    }

    /// When the newest answer known for `name` was asked.
    fn known(&self, name: &str) -> Option<Instant> {
        let stored = self.entries.get(name).map(|e| e.asked);
        let forgotten = self.forgotten.get(name).copied();
        stored.max(forgotten)
    }

    fn remove(&mut self, name: &str) -> Option<Entry> {
        let entry = self.entries.remove(name)?;
        self.by_use.remove(&entry.tick);
        self.by_expiry.remove(&(entry.expires, entry.tick));
        Some(entry)
    }

    /// Cache rule 3: expired entries first, then the least recently used,
    /// until at most `limit` are left.
    fn fit(&mut self, limit: usize, now: Instant) {
        while self.entries.len() > limit {
            let expired = self
                .by_expiry
                .first()
                .filter(|(expires, _)| *expires <= now)
                .and_then(|(_, tick)| self.by_use.get(tick).cloned());
            let victim = match expired {
                Some(name) => name,
                None => match self.by_use.first_key_value() {
                    Some((_, name)) => name.clone(),
                    None => return,
                },
            };
            if let Some(entry) = self.remove(&victim) {
                self.forget(&victim, entry.asked);
            }
        }
    }
}

/// Answers by query name: bounded, with a time to live, least recently
/// used out first. See the module's cache rules.
#[derive(Default)]
pub struct Cache {
    inner: Mutex<Inner>,
}

impl Cache {
    /// The answers stored for `name`, if they are still fresh (rule 1).
    pub fn get(&self, name: &str, now: Instant) -> Option<Vec<Ipv4Addr>> {
        let mut inner = self.inner.lock().ok()?;
        let fresh = inner.entries.get(name).is_some_and(|e| now < e.expires);
        if !fresh {
            inner.misses += 1;
            return None;
        }
        inner.hits += 1;
        let tick = inner.next_tick();
        let entry = inner.entries.get_mut(name)?;
        let old = std::mem::replace(&mut entry.tick, tick);
        let (expires, answers) = (entry.expires, entry.answers.clone());
        inner.by_use.remove(&old);
        inner.by_use.insert(tick, name.to_owned());
        inner.by_expiry.remove(&(expires, old));
        inner.by_expiry.insert((expires, tick));
        Some(answers)
    }

    /// Stores the answer to a question asked at `asked`, arriving `now`,
    /// to be reused for `lifetime` (rules 2 to 5). An answer that took
    /// longer than `bounds.max_late` is ignored: no question waits that long.
    pub fn put(
        &self,
        name: &str,
        answers: &[Ipv4Addr],
        lifetime: Duration,
        asked: Instant,
        now: Instant,
        bounds: Bounds,
    ) {
        let Bounds { capacity, max_late } = bounds;
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let now = inner.latest.map_or(now, |latest| latest.max(now));
        inner.latest = Some(now);
        let late = now.saturating_duration_since(asked) > max_late;
        // Rule 5: an answer to an older question than one already known
        // changes nothing.
        let older = late || inner.known(name).is_some_and(|known| known > asked);
        let store = !older && capacity > 0 && !lifetime.is_zero();
        if !older {
            inner.remove(name);
            if !store {
                inner.forget(name, asked);
            }
        }
        // Rule 2, also when the capacity just shrank.
        inner.fit(if store { capacity - 1 } else { capacity }, now);
        // After the evictions, which may forget old answers too.
        if let Some(oldest) = now.checked_sub(max_late) {
            inner.prune(oldest);
        }
        if !store {
            return;
        }
        let tick = inner.next_tick();
        let expires = now + lifetime;
        inner.by_use.insert(tick, name.to_owned());
        inner.by_expiry.insert((expires, tick));
        inner.entries.insert(
            name.to_owned(),
            Entry {
                answers: answers.to_vec(),
                expires,
                asked,
                tick,
            },
        );
    }

    pub fn len(&self) -> usize {
        self.inner.lock().map_or(0, |i| i.entries.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn stats(&self) -> CacheStats {
        self.inner.lock().map_or_else(
            |_| CacheStats::default(),
            |i| CacheStats {
                entries: i.entries.len() as u64,
                hits: i.hits,
                misses: i.misses,
            },
        )
    }

    /// When the oldest answer the cache still remembers letting go of was
    /// asked.
    #[cfg(test)]
    fn oldest_forgotten(&self) -> Option<Instant> {
        let inner = self.inner.lock().unwrap();
        inner.forgotten_by_age.first().map(|(asked, _)| *asked)
    }

    /// The names that would be returned at `now`, without touching their
    /// recency.
    #[cfg(test)]
    fn live(&self, now: Instant) -> BTreeSet<String> {
        let inner = self.inner.lock().unwrap();
        inner
            .entries
            .iter()
            .filter(|(_, e)| now < e.expires)
            .map(|(n, _)| n.clone())
            .collect()
    }
}

/// Whether an answer is a list refusing us (rule 3), not a listing.
pub fn refused(answers: &[Ipv4Addr]) -> bool {
    rp_antispam::dnsbl::refusal(answers).is_some() || answers.contains(&Ipv4Addr::new(127, 0, 0, 1))
}

/// Whether an answer lists the name: inside 127.0.0.0/8 and not a refusal.
pub fn listed(answers: &[Ipv4Addr]) -> bool {
    !refused(answers) && answers.iter().any(|a| a.octets()[0] == 127)
}

/// How long an answer is reused (cache rule 4).
pub fn lifetime(answers: &[Ipv4Addr], record_ttl: Option<Duration>, setting: Duration) -> Duration {
    let ceiling = if listed(answers) {
        setting
    } else {
        setting.min(NEGATIVE_TTL)
    };
    record_ttl.map_or(ceiling, |ttl| ttl.min(ceiling))
}

pub struct UrlLists {
    dns: Arc<dyn Dns>,
    clock: Arc<dyn Clock>,
    cache: Cache,
    /// Zone → the moment questions may go to it again.
    cooling: Mutex<HashMap<String, Instant>>,
    metrics: Option<Arc<Metrics>>,
    lookup_timeout: Duration,
}

/// The URL DNS lists analyzer, asking `resolver`. With `metrics`, it
/// reports its cache there as [`CACHE_NAME`].
pub fn url_lists(resolver: Arc<Resolver>, metrics: Option<Arc<Metrics>>) -> Arc<dyn SpamAnalyzer> {
    Arc::new(UrlLists::new(resolver, Arc::new(SystemClock), metrics))
}

/// One thing to ask about.
#[derive(Clone, Debug)]
enum Subject {
    Domain(String),
    Ip(IpAddr),
}

impl Subject {
    fn shown(&self) -> String {
        match self {
            Subject::Domain(d) => d.clone(),
            Subject::Ip(ip) => ip.to_string(),
        }
    }
}

/// Whether an address can be on a public list: not private, loopback,
/// link-local, shared (100.64/10), multicast, reserved or unspecified.
pub fn public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_multicast()
                || (a == 100 && (64..128).contains(&b))
                || a >= 240
                || a == 0)
        }
        IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80)
        }
    }
}

impl UrlLists {
    pub fn new(dns: Arc<dyn Dns>, clock: Arc<dyn Clock>, metrics: Option<Arc<Metrics>>) -> Self {
        Self {
            dns,
            clock,
            cache: Cache::default(),
            cooling: Mutex::new(HashMap::new()),
            metrics,
            lookup_timeout: LOOKUP_TIMEOUT,
        }
    }

    pub fn cache(&self) -> &Cache {
        &self.cache
    }

    fn cooling(&self, zone: &str, now: Instant) -> bool {
        self.cooling
            .lock()
            .is_ok_and(|c| c.get(zone).is_some_and(|until| now < *until))
    }

    /// Rule 3: a cooldown only grows.
    fn cool(&self, zone: &str, how_long: Duration) {
        let now = self.clock.now();
        if let Ok(mut cooling) = self.cooling.lock() {
            // One entry per zone ever configured: at most a few dozen.
            let until = cooling.entry(zone.to_owned()).or_insert(now);
            *until = (*until).max(now + how_long);
        }
    }

    /// What to ask about: distinct registrable domains and public IPs of
    /// the links, in order, without the domains nobody needs to ask about
    /// (rule 1).
    fn subjects(input: &Input, ips: bool) -> Vec<Subject> {
        let settings = &input.settings;
        // Entries as the settings allow them (`Bücher.example.`), in the
        // form links have: ASCII, lower case, registrable.
        let registrable =
            |domain: &String| normalize_domain(domain).and_then(|d| registrable_domain(&d));
        let skip: HashSet<String> = settings
            .urls
            .allowlist
            .iter()
            .chain(&settings.phishing.protected_domains)
            .chain(settings.phishing.brands.iter().flat_map(|b| &b.domains))
            .chain(input.local_domains.iter())
            .filter_map(registrable)
            .collect();
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for link in &input.view.links {
            if let Some(ip) = link.ip {
                if ips && public_ip(ip) && seen.insert(ip.to_string()) {
                    out.push(Subject::Ip(ip));
                }
            } else if let Some(reg) = &link.registrable
                && !skip.contains(reg)
                && seen.insert(reg.clone())
            {
                out.push(Subject::Domain(reg.clone()));
            }
        }
        out
    }

    /// What one answer does, the moment it arrives: a refusal or a failure
    /// cools the zone, anything else is cached. Whether it is a listing.
    fn take(
        &self,
        zone: &str,
        name: &str,
        answer: Answer,
        asked: Instant,
        setting: Duration,
        cache_size: usize,
    ) -> bool {
        match answer {
            Ok((answers, _)) if refused(&answers) => {
                tracing::warn!(zone = %zone, "URL list refuses our queries");
                self.cool(zone, REFUSED_COOLDOWN);
                false
            }
            Ok((answers, ttl)) => {
                self.cache.put(
                    name,
                    &answers,
                    lifetime(&answers, ttl, setting),
                    asked,
                    self.clock.now(),
                    Bounds {
                        capacity: cache_size,
                        max_late: self.lookup_timeout * 2,
                    },
                );
                listed(&answers)
            }
            Err(()) => {
                tracing::debug!(zone = %zone, "URL list did not answer");
                self.cool(zone, TIMEOUT_COOLDOWN);
                false
            }
        }
    }

    async fn run(&self, input: &Input) -> Result<Output, Failure> {
        let urls = &input.settings.urls;
        let zones: Vec<&crate::settings::UrlList> = urls
            .dnsbl
            .iter()
            .filter(|l| l.enabled && valid_zone(&l.zone))
            .collect();
        if zones.is_empty() {
            return Err(Failure::Skipped("no URL lists are configured".into()));
        }
        let ips = zones.iter().any(|z| z.ips);
        let subjects = Self::subjects(input, ips);
        let setting = Duration::from_secs(urls.cache_ttl_seconds);
        let started = self.clock.now();

        let mut found: Vec<String> = Vec::new();
        let mut questions = Vec::new();
        for subject in &subjects {
            for zone in &zones {
                let name = match subject {
                    Subject::Domain(domain) => domain_query_name(domain, &zone.zone),
                    Subject::Ip(_) if !zone.ips => continue,
                    Subject::Ip(ip) => query_name(*ip, &zone.zone),
                };
                if let Some(answers) = self.cache.get(&name, started) {
                    if listed(&answers) {
                        found.push(format!("{} ({})", subject.shown(), zone.zone));
                    }
                    continue;
                }
                if self.cooling(&zone.zone, started) {
                    continue;
                }
                // Rule 2; the cache is still read for the rest.
                if questions.len() >= urls.max_lookups {
                    continue;
                }
                questions.push((subject.clone(), zone.zone.clone(), name));
            }
        }

        // Each answer takes effect when it arrives (cooldown, cache), not
        // when the slowest question of the message is done.
        let cache_size = urls.cache_size;
        // Rule 4: the question's own limit must end before the engine's,
        // so a list that does not answer is seen to fail.
        let engine_limit = Duration::from_millis(input.settings.limits.analyzer_timeout_ms);
        let limit = self.lookup_timeout.min(engine_limit * 3 / 4);
        let answered = join_all(
            questions
                .into_iter()
                .map(|(subject, zone, name)| async move {
                    // Rule 3: another question's refusal may have arrived
                    // since the plan was made.
                    let asked = self.clock.now();
                    if self.cooling(&zone, asked) {
                        return None;
                    }
                    let mut pending = Pending {
                        lists: self,
                        zone: &zone,
                        answered: false,
                    };
                    let answer = tokio::time::timeout(limit, self.dns.ipv4(&name))
                        .await
                        .unwrap_or(Err(()));
                    pending.answered = true;
                    let listing = self.take(&zone, &name, answer, asked, setting, cache_size);
                    listing.then(|| format!("{} ({zone})", subject.shown()))
                })
                .collect(),
        )
        .await;
        found.extend(answered.into_iter().flatten());
        if let Some(metrics) = &self.metrics {
            metrics.cache(CACHE_NAME, self.cache.stats());
        }
        let mut output = Output::default();
        if !found.is_empty() {
            found.dedup();
            output.hits.push(
                Hit::new(
                    "URL_DNSBL",
                    "a link goes to a domain or address on a URL blocklist",
                )
                .evidence(found),
            );
        }
        Ok(output)
    }
}

/// A question in flight. Dropped before its answer (the engine's time
/// limit ran out first), it counts as a list that did not answer.
struct Pending<'a> {
    lists: &'a UrlLists,
    zone: &'a str,
    answered: bool,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.answered {
            self.lists.cool(self.zone, TIMEOUT_COOLDOWN);
        }
    }
}

impl SpamAnalyzer for UrlLists {
    fn name(&self) -> &'static str {
        catalog::URL_LISTS
    }

    fn kind(&self) -> Kind {
        Kind::Io
    }

    fn analyze<'a>(&'a self, input: &'a Input) -> BoxFuture<'a, Result<Output, Failure>> {
        Box::pin(self.run(input))
    }
}

#[cfg(test)]
mod tests;
