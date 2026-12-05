//! MTA-STS for outgoing mail (RFC 8461, docs/mta-sts.md).
//!
//! A domain without DNSSEC can still say "my mail servers speak TLS with
//! valid certificates, and these are their names": a TXT record at
//! `_mta-sts.<domain>` announces a policy, and the policy itself is a small
//! text file served over HTTPS from `mta-sts.<domain>`. Once we hold a
//! policy in `enforce` mode, mail for that domain only goes to MX hosts the
//! policy names, over TLS with a certificate the web PKI vouches for.
//!
//! This module parses both halves, keeps the policies it learned and
//! answers the queue's question, [`TlsPolicySource::policy`]. The HTTPS
//! request is behind [`PolicyFetch`], so nothing here touches the network
//! in tests.

use crate::dns::Resolve;
use crate::tls::{TlsPolicy, TlsPolicySource};
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// The largest `max_age` a policy may ask for: about a year (section 3.2).
pub const MAX_AGE_LIMIT: u64 = 31_557_600;
/// The largest policy file read. Real ones are a few hundred bytes.
pub const MAX_POLICY_SIZE: usize = 64 * 1024;
/// How long an answer stands before the TXT record is looked at again.
/// A new policy id is noticed within this time, and a domain without
/// MTA-STS costs one TXT lookup per interval, not one per message.
pub const RECHECK_AFTER: i64 = 5 * 60;
/// Above this many domains, entries with nothing to remember are dropped.
const PRUNE_AT: usize = 50_000;

/// Seconds since the Unix epoch. Read again after every network call, so
/// that a slow lookup neither shortens a policy nor stretches one.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Deliver only to matching MX hosts with a valid certificate.
    Enforce,
    /// Deliver as without a policy; failures are only noted.
    Testing,
    /// The domain withdrew its policy.
    None,
}

/// A policy file's content (section 3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub mode: Mode,
    /// Host names or `*.` wildcards, lowercase, without a trailing dot.
    pub mx: Vec<String>,
    /// Seconds the policy may be used after it was fetched.
    pub max_age: u64,
}

impl Policy {
    /// Whether `host` is one of the policy's MX hosts.
    pub fn allows(&self, host: &str) -> bool {
        self.mx.iter().any(|pattern| mx_matches(pattern, host))
    }
}

/// Whether an `mx` pattern covers `host` (section 4.1): the same name, or
/// with `*.` in front the same name with exactly one more label on the
/// left. Case and a trailing dot do not count.
pub fn mx_matches(pattern: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    match pattern.strip_prefix("*.") {
        Some(suffix) => host
            .split_once('.')
            .is_some_and(|(label, rest)| !label.is_empty() && rest == suffix),
        None => host == pattern,
    }
}

/// The policy id the TXT records at `_mta-sts.<domain>` announce (section
/// 3.1). `None` means the domain does not use MTA-STS: no record starting
/// with `v=STSv1` and a `;`, more than one, or one without a valid `id`.
/// Records that do not start that way, a bare `v=STSv1` included, are left
/// out before counting.
pub fn record_id(records: &[String]) -> Option<String> {
    let mut ours = records.iter().filter(|record| {
        record
            .trim_start()
            .strip_prefix("v=STSv1")
            .is_some_and(|rest| rest.trim_start().starts_with(';'))
    });
    let record = ours.next()?;
    if ours.next().is_some() {
        return None;
    }
    let mut id = None;
    for field in record.split(';').skip(1) {
        let Some((name, value)) = field.split_once('=') else {
            continue;
        };
        if name.trim() == "id" {
            // The first one counts, like any repeated field.
            id.get_or_insert(value.trim());
        }
    }
    let id = id?;
    let valid = (1..=32).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric());
    valid.then(|| id.to_owned())
}

/// Reads a policy file (section 3.2): `key: value` lines ending in CRLF or
/// LF. Unknown keys are skipped; of a repeated key other than `mx` the
/// first counts.
pub fn parse_policy(text: &str) -> Result<Policy, String> {
    let mut version = None;
    let mut mode = None;
    let mut max_age = None;
    let mut mx = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            return Err(format!("line without a colon: {line:?}"));
        };
        let value = value.trim();
        match key.trim() {
            "version" => {
                version.get_or_insert(value);
            }
            "mode" => {
                mode.get_or_insert(value);
            }
            "max_age" => {
                max_age.get_or_insert(value);
            }
            "mx" => {
                let pattern = value.trim_end_matches('.').to_ascii_lowercase();
                if !valid_pattern(&pattern) {
                    return Err(format!("not an MX pattern: {value:?}"));
                }
                if !mx.contains(&pattern) {
                    mx.push(pattern);
                }
            }
            _ => {}
        }
    }
    if version != Some("STSv1") {
        return Err("version is not STSv1".into());
    }
    let mode = match mode {
        Some("enforce") => Mode::Enforce,
        Some("testing") => Mode::Testing,
        Some("none") => Mode::None,
        Some(other) => return Err(format!("unknown mode {other:?}")),
        None => return Err("no mode".into()),
    };
    let max_age = max_age
        .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or("no valid max_age")?
        .min(MAX_AGE_LIMIT);
    if mx.is_empty() && mode != Mode::None {
        return Err("no mx".into());
    }
    Ok(Policy { mode, mx, max_age })
}

/// A host name, or one with `*.` in front.
fn valid_pattern(pattern: &str) -> bool {
    let name = pattern.strip_prefix("*.").unwrap_or(pattern);
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Gets a domain's policy file. Implementations make one HTTPS GET of
/// `https://mta-sts.<domain>/.well-known/mta-sts.txt` with a certificate
/// valid for that name, follow no redirect, accept only a 200 answer of
/// type `text/plain`, and stop reading at [`MAX_POLICY_SIZE`] (section 3.3).
#[async_trait]
pub trait PolicyFetch: Send + Sync + 'static {
    async fn fetch(&self, domain: &str) -> Result<String, String>;
}

/// What is known about one domain.
#[derive(Clone)]
struct Entry {
    /// The policy and the id it was fetched under, usable until
    /// `expires_at`. `None`: the domain had no policy when last asked.
    policy: Option<(String, Arc<Policy>)>,
    /// The order of the fetch the policy came from: a fetch issued later
    /// has a larger number. 0 without a policy.
    seq: u64,
    /// When the policy file was fetched.
    fetched_at: i64,
    expires_at: i64,
    /// When the TXT record was last looked up.
    checked_at: i64,
    /// When a fetch of the policy file last failed while this policy was
    /// held, if one did. Kept apart from `checked_at`: a TXT lookup is not
    /// a fetch.
    failed_at: Option<i64>,
}

impl Entry {
    fn live(&self, now: i64) -> Option<(&str, &Arc<Policy>)> {
        self.policy
            .as_ref()
            .filter(|_| self.expires_at > now)
            .map(|(id, policy)| (id.as_str(), policy))
    }

    /// Half the policy's life is over: time to fetch it again, so that it
    /// does not run out while someone blocks the way to a new one
    /// (section 10.2).
    fn refresh_due(&self, now: i64) -> bool {
        now >= self.refresh_at()
    }

    fn refresh_at(&self) -> i64 {
        let life = self.expires_at.saturating_sub(self.fetched_at);
        self.fetched_at.saturating_add(life / 2)
    }

    /// The refresh came due after the last fetch, successful or failed, so
    /// it is still to be tried. A policy shorter than the recheck interval
    /// would otherwise never be refreshed before it ran out. One so short
    /// that its halfway point is when it arrived (max_age 0 or 1) is not
    /// refreshed: it would be fetched for every message. After a failed
    /// fetch, not before the interval is over (section 3.3).
    fn refresh_untried(&self, now: i64) -> bool {
        let last_fetch = self
            .failed_at
            .map_or(self.fetched_at, |failed| failed.max(self.fetched_at));
        self.refresh_due(now) && self.refresh_at() > last_fetch && self.may_fetch_again(now)
    }

    /// No fetch failed in the last interval.
    fn may_fetch_again(&self, now: i64) -> bool {
        self.failed_at
            .is_none_or(|failed| now.saturating_sub(failed) >= RECHECK_AFTER)
    }

    /// The policy ran out after the record was last looked at, and no
    /// fetch failed in the last interval (section 3.3 asks for no more than
    /// one failed fetch per interval): renew it now.
    fn renewal_due(&self, now: i64) -> bool {
        self.policy.is_some()
            && self.expires_at <= now
            && self.expires_at > self.checked_at
            && self.may_fetch_again(now)
    }
}

/// A fetch under way. Dropped before it finishes, because the delivery
/// that asked gave up, it counts as a failed fetch, so the next lookup
/// waits the interval instead of asking again at once.
struct InFlight<'a> {
    cache: &'a Mutex<HashMap<String, Entry>>,
    domain: &'a str,
    /// The entry the lookup started from, live or not: the one the
    /// failure is recorded on, unless another lookup replaced it.
    known_seq: u64,
    asked: i64,
    finished: bool,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let Ok(mut cache) = self.cache.lock() else {
            return;
        };
        let entry = cache
            .entry(self.domain.to_owned())
            .or_insert_with(|| Entry {
                policy: None,
                seq: 0,
                fetched_at: 0,
                expires_at: 0,
                checked_at: self.asked,
                failed_at: None,
            });
        if entry.seq == self.known_seq {
            entry.checked_at = entry.checked_at.max(self.asked);
            entry.failed_at = entry.failed_at.max(Some(self.asked));
        }
    }
}

/// What one lookup ends with.
enum Found {
    /// A policy file was fetched and parsed: it replaces what was held,
    /// even one that is over at once (`max_age: 0`).
    Fetched(Entry),
    /// Nothing new: no record, the same id, or a failed fetch. What was
    /// held, if anything, stays.
    Kept(Entry),
}

/// The MTA-STS policies of destination domains, learned on demand and kept
/// in memory until they expire. Each node learns them for itself, and a
/// restart forgets them: the next message to a domain fetches its policy
/// again.
pub struct MtaSts {
    resolver: Arc<dyn Resolve>,
    fetch: Arc<dyn PolicyFetch>,
    cache: Mutex<HashMap<String, Entry>>,
    /// One lookup on the network per domain at a time.
    gates: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// The last fetch sequence number given out.
    issued: AtomicU64,
    clock: Clock,
}

impl MtaSts {
    pub fn new(resolver: Arc<dyn Resolve>, fetch: Arc<dyn PolicyFetch>) -> Self {
        Self::with_clock(resolver, fetch, Arc::new(unix_now))
    }

    /// With another clock than the system's, for tests.
    pub fn with_clock(
        resolver: Arc<dyn Resolve>,
        fetch: Arc<dyn PolicyFetch>,
        clock: Clock,
    ) -> Self {
        Self {
            resolver,
            fetch,
            cache: Mutex::new(HashMap::new()),
            gates: Mutex::new(HashMap::new()),
            issued: AtomicU64::new(0),
            clock,
        }
    }

    fn cached(&self, domain: &str) -> Option<Entry> {
        self.cache.lock().ok()?.get(domain).cloned()
    }

    fn gate(&self, domain: &str) -> Arc<tokio::sync::Mutex<()>> {
        let Ok(mut gates) = self.gates.lock() else {
            return Arc::default();
        };
        if gates.len() >= PRUNE_AT {
            gates.retain(|_, gate| Arc::strong_count(gate) > 1);
        }
        gates.entry(domain.to_owned()).or_default().clone()
    }

    /// Records what a lookup found and returns the policy for its caller.
    /// Lookups for one domain can still overlap (a waiting one gives up
    /// its turn only to the one ahead), so the cache is checked again
    /// here: a policy from a fetch issued later always wins, and a lookup
    /// that fetched nothing never displaces a live policy another one
    /// stored meanwhile.
    fn store(&self, domain: &str, found: Found, now: i64) -> Option<Arc<Policy>> {
        let (entry, fetched) = match found {
            Found::Fetched(entry) => (entry, true),
            Found::Kept(entry) => (entry, false),
        };
        // A policy just fetched applies to the message that fetched it,
        // even one with max_age 0 (section 5.1: valid until its age
        // exceeds max_age).
        let ours = if fetched {
            entry.policy.as_ref().map(|(_, policy)| policy.clone())
        } else {
            entry.live(now).map(|(_, policy)| policy.clone())
        };
        let Ok(mut cache) = self.cache.lock() else {
            return ours;
        };
        if let Some(current) = cache.get_mut(domain)
            && (current.seq > entry.seq || (!fetched && current.live(now).is_some()))
        {
            current.checked_at = current.checked_at.max(entry.checked_at);
            // A failed fetch while this same policy was held counts; a
            // lookup that held another policy, or none, says nothing of it.
            if current.seq == entry.seq {
                current.failed_at = current.failed_at.max(entry.failed_at);
            }
            return current.live(now).map(|(_, policy)| policy.clone());
        }
        if cache.len() >= PRUNE_AT {
            // What was looked at recently stays, so that a lookup still
            // under way cannot bring back what it replaced.
            cache.retain(|_, e| {
                e.live(now).is_some() || now.saturating_sub(e.checked_at) < RECHECK_AFTER
            });
        }
        cache.insert(domain.to_owned(), entry);
        ours
    }

    /// The answer from memory, when the record was looked at recently
    /// enough and nothing is due. `None`: go to the network.
    fn remembered(&self, domain: &str) -> Option<Option<Arc<Policy>>> {
        let now = (self.clock)();
        let entry = self.cached(domain)?;
        if now.saturating_sub(entry.checked_at) >= RECHECK_AFTER {
            return None;
        }
        match entry.live(now) {
            Some((_, policy)) if !entry.refresh_untried(now) => Some(Some(policy.clone())),
            Some(_) => None,
            // A policy that ran out since the last look is renewed now,
            // not after the interval: until then the domain would be
            // unprotected. Anything else was looked at a moment ago.
            None if entry.renewal_due(now) => None,
            None => Some(None),
        }
    }

    /// The policy to apply to `domain` now, `None` when it has none.
    /// Never fails: without a policy we can trust, mail goes as it would
    /// to a domain without MTA-STS (section 3.3).
    pub async fn lookup(&self, domain: &str) -> Option<Arc<Policy>> {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        if let Some(answer) = self.remembered(&domain) {
            return answer;
        }
        // One lookup goes to the network for a domain at a time. Others
        // meanwhile use the live policy if there is one, and otherwise
        // wait for the answer instead of asking again.
        let gate = self.gate(&domain);
        let _turn = match gate.clone().try_lock_owned() {
            Ok(turn) => turn,
            Err(_) => {
                let now = (self.clock)();
                if let Some(entry) = self.cached(&domain)
                    && let Some((_, policy)) = entry.live(now)
                {
                    return Some(policy.clone());
                }
                gate.lock_owned().await
            }
        };
        if let Some(answer) = self.remembered(&domain) {
            return answer;
        }
        self.discover(&domain).await
    }

    /// Looks the record up and fetches the policy file if needed.
    async fn discover(&self, domain: &str) -> Option<Arc<Policy>> {
        let now = (self.clock)();
        let known = self.cached(domain);
        // A policy that has not expired stays in force whatever DNS says
        // now: removing or blocking the TXT record must not switch it off.
        let live = known.as_ref().filter(|entry| entry.live(now).is_some());
        let held = live.and_then(|entry| entry.policy.clone());
        let announced = match self.resolver.txt(&format!("_mta-sts.{domain}")).await {
            Ok(records) => record_id(&records),
            Err(error) => {
                tracing::debug!(%domain, %error, "MTA-STS record lookup failed");
                None
            }
        };
        let checked = (self.clock)();
        // Judged after the TXT lookup, which may have taken the policy
        // past its halfway point.
        let refresh_due = live.is_some_and(|entry| entry.refresh_due(checked));
        // What was held keeps its own dates: a failed refresh never makes
        // a policy last longer. `failed` is when this lookup's fetch
        // failed, if it did.
        let keep = |failed: Option<i64>| {
            Found::Kept(Entry {
                policy: held.clone(),
                seq: live.map_or(0, |entry| entry.seq),
                fetched_at: live.map_or(0, |entry| entry.fetched_at),
                expires_at: live.map_or(0, |entry| entry.expires_at),
                checked_at: checked,
                failed_at: failed.or_else(|| live.and_then(|entry| entry.failed_at)),
            })
        };
        // The id to fetch the file under, if it is to be fetched: a new
        // id, or the held policy halfway through its life. That refresh
        // does not depend on the record, which an attacker could block.
        let held_id = held.as_ref().map(|(id, _)| id.as_str());
        let fetch_as = match (announced, held_id) {
            (Some(id), Some(held)) if id == held && !refresh_due => None,
            (Some(id), _) => Some(id),
            (None, Some(held)) if refresh_due => Some(held.to_owned()),
            (None, _) => None,
        };
        let found = match fetch_as {
            None => keep(None),
            Some(id) => {
                // Numbered as it is issued: of two overlapping fetches,
                // the later one saw the domain as it is now.
                let seq = self.issued.fetch_add(1, Ordering::Relaxed) + 1;
                let asked = (self.clock)();
                let mut in_flight = InFlight {
                    cache: &self.cache,
                    domain,
                    known_seq: known.as_ref().map_or(0, |entry| entry.seq),
                    asked,
                    finished: false,
                };
                let fetched = self.fetch.fetch(domain).await;
                in_flight.finished = true;
                match fetched {
                    Ok(text) => match parse_policy(&text) {
                        Ok(policy) => {
                            tracing::info!(%domain, %id, mode = ?policy.mode,
                                max_age = policy.max_age, "MTA-STS policy fetched");
                            let max_age = i64::try_from(policy.max_age).unwrap_or(i64::MAX);
                            // max_age counts from when the policy arrived,
                            // and so does the recheck interval: a policy
                            // over on arrival (max_age 0) is not taken for
                            // one that ran out later and fetched again.
                            let fetched = (self.clock)();
                            Found::Fetched(Entry {
                                policy: Some((id, Arc::new(policy))),
                                seq,
                                fetched_at: fetched,
                                expires_at: fetched.saturating_add(max_age),
                                checked_at: fetched,
                                failed_at: None,
                            })
                        }
                        Err(error) => {
                            tracing::warn!(%domain, %error, "MTA-STS policy is not valid");
                            keep(Some(asked))
                        }
                    },
                    Err(error) => {
                        tracing::warn!(%domain, %error, "MTA-STS policy could not be fetched");
                        keep(Some(asked))
                    }
                }
            }
        };
        // Whether a policy is in force is judged when the answer is known,
        // not when the question was asked.
        self.store(domain, found, (self.clock)())
    }
}

#[async_trait]
impl TlsPolicySource for MtaSts {
    async fn policy(&self, domain: &str) -> TlsPolicy {
        match self.lookup(domain).await {
            Some(policy) if policy.mode != Mode::None => TlsPolicy::Sts(policy),
            _ => TlsPolicy::Opportunistic,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::MxAnswer;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicI64, AtomicUsize};

    #[test]
    fn mx_patterns_match_one_label() {
        assert!(mx_matches("mx.example.com", "MX.Example.com."));
        assert!(!mx_matches("mx.example.com", "mx2.example.com"));
        assert!(mx_matches("*.example.com", "mx.example.com"));
        // A wildcard stands for exactly one label.
        assert!(!mx_matches("*.example.com", "example.com"));
        assert!(!mx_matches("*.example.com", "a.b.example.com"));
        assert!(!mx_matches("*.example.com", ".example.com"));
        assert!(!mx_matches("*.example.com", "mx.example.com.evil.test"));
    }

    #[test]
    fn txt_records_announce_one_id() {
        let id = |records: &[&str]| {
            let records: Vec<String> = records.iter().map(|r| r.to_string()).collect();
            record_id(&records)
        };
        assert_eq!(
            id(&["v=STSv1; id=20160831085700Z;"]).unwrap(),
            "20160831085700Z"
        );
        assert_eq!(id(&["v=STSv1;id=a1 ; ext=x"]).unwrap(), "a1");
        // Other TXT records at the name are not ours.
        assert_eq!(id(&["v=spf1 -all", "v=STSv1; id=7"]).unwrap(), "7");
        assert_eq!(id(&[]), None);
        assert_eq!(id(&["v=spf1 -all"]), None);
        // Two records: as if there were none.
        assert_eq!(id(&["v=STSv1; id=1", "v=STSv1; id=2"]), None);
        assert_eq!(id(&["v=STSv1;"]), None);
        assert_eq!(id(&["v=STSv1; id=not-valid"]), None);
        assert_eq!(id(&[&format!("v=STSv1; id={}", "a".repeat(33))]), None);
        assert_eq!(id(&["v=STSv10; id=1"]), None);
        // A bare version is not an announcement and does not mask one.
        assert_eq!(id(&["v=STSv1", "v=STSv1; id=7"]).unwrap(), "7");
        assert_eq!(id(&["v=STSv1"]), None);
    }

    #[test]
    fn policies_parse_as_rfc_8461_writes_them() {
        let policy = parse_policy(
            "version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\n\
             mx: *.Example.net.\r\nmx: backupmx.example.com\r\nmax_age: 604800\r\n",
        )
        .unwrap();
        assert_eq!(policy.mode, Mode::Enforce);
        assert_eq!(
            policy.mx,
            ["mail.example.com", "*.example.net", "backupmx.example.com"]
        );
        assert_eq!(policy.max_age, 604_800);
        assert!(policy.allows("mx1.example.net") && !policy.allows("example.net"));

        // LF line endings, unknown keys, and a max_age above the limit.
        let policy = parse_policy(
            "version: STSv1\nmode: testing\nfuture: x\nmx: a.test\nmax_age: 99999999999\n",
        )
        .unwrap();
        assert_eq!(
            (policy.mode, policy.max_age),
            (Mode::Testing, MAX_AGE_LIMIT)
        );
        // "none" needs no mx.
        let none = parse_policy("version: STSv1\nmode: none\nmax_age: 86400\n").unwrap();
        assert_eq!(none.mode, Mode::None);

        for bad in [
            "version: STSv2\nmode: enforce\nmx: a.test\nmax_age: 1\n",
            "mode: enforce\nmx: a.test\nmax_age: 1\n",
            "version: STSv1\nmode: strict\nmx: a.test\nmax_age: 1\n",
            "version: STSv1\nmode: enforce\nmax_age: 1\n",
            "version: STSv1\nmode: enforce\nmx: a.test\n",
            "version: STSv1\nmode: enforce\nmx: a.test\nmax_age: -1\n",
            "version: STSv1\nmode: enforce\nmx: a.*.test\nmax_age: 1\n",
            "version: STSv1\nmode: enforce\nmx: \nmax_age: 1\n",
            "<html>not a policy</html>",
        ] {
            assert!(parse_policy(bad).is_err(), "{bad:?}");
        }
    }

    /// DNS and the policy host of one domain, both changeable.
    struct World {
        txt: Mutex<Result<Vec<String>, String>>,
        file: Mutex<Result<String, String>>,
        lookups: AtomicUsize,
        fetches: AtomicUsize,
        /// The time the cache sees.
        clock: AtomicI64,
        /// How many seconds a policy fetch takes.
        fetch_takes: AtomicI64,
        /// Policy fetches never answer.
        hang: std::sync::atomic::AtomicBool,
        /// How many seconds a TXT lookup takes.
        txt_takes: AtomicI64,
    }

    impl World {
        /// The cache's answer for `domain` when asked at `now`.
        async fn at(&self, sts: &MtaSts, domain: &str, now: i64) -> Option<Arc<Policy>> {
            self.clock.store(now, Ordering::SeqCst);
            sts.lookup(domain).await
        }
        fn set_txt(&self, record: Option<&str>) {
            *self.txt.lock().unwrap() = Ok(record.iter().map(|r| r.to_string()).collect());
        }
        fn set_file(&self, file: Result<&str, &str>) {
            *self.file.lock().unwrap() = file.map(str::to_owned).map_err(str::to_owned);
        }
        fn counts(&self) -> (usize, usize) {
            (
                self.lookups.load(Ordering::SeqCst),
                self.fetches.load(Ordering::SeqCst),
            )
        }
    }

    struct Dns(Arc<World>);

    #[async_trait]
    impl Resolve for Dns {
        async fn mx(&self, _: &str) -> Result<MxAnswer, String> {
            Err("unused".into())
        }
        async fn ips(&self, _: &str) -> Result<Vec<IpAddr>, String> {
            Err("unused".into())
        }
        async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
            assert_eq!(name, "_mta-sts.example.com");
            self.0.lookups.fetch_add(1, Ordering::SeqCst);
            // Lets overlapping lookups run in between.
            tokio::task::yield_now().await;
            let takes = self.0.txt_takes.load(Ordering::SeqCst);
            self.0.clock.fetch_add(takes, Ordering::SeqCst);
            self.0.txt.lock().unwrap().clone()
        }
    }

    struct Web(Arc<World>);

    #[async_trait]
    impl PolicyFetch for Web {
        async fn fetch(&self, domain: &str) -> Result<String, String> {
            assert_eq!(domain, "example.com");
            self.0.fetches.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            if self.0.hang.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            let takes = self.0.fetch_takes.load(Ordering::SeqCst);
            self.0.clock.fetch_add(takes, Ordering::SeqCst);
            self.0.file.lock().unwrap().clone()
        }
    }

    fn world() -> (Arc<World>, MtaSts) {
        let world = Arc::new(World {
            txt: Mutex::new(Ok(Vec::new())),
            file: Mutex::new(Err("no such host".into())),
            lookups: AtomicUsize::new(0),
            fetches: AtomicUsize::new(0),
            clock: AtomicI64::new(0),
            fetch_takes: AtomicI64::new(0),
            hang: false.into(),
            txt_takes: AtomicI64::new(0),
        });
        let clock = world.clone();
        let sts = MtaSts::with_clock(
            Arc::new(Dns(world.clone())),
            Arc::new(Web(world.clone())),
            Arc::new(move || clock.clock.load(Ordering::SeqCst)),
        );
        (world, sts)
    }

    const ENFORCE: &str = "version: STSv1\nmode: enforce\nmx: mx.example.com\nmax_age: 3600\n";
    const TESTING: &str = "version: STSv1\nmode: testing\nmx: mx.example.com\nmax_age: 3600\n";

    #[tokio::test]
    async fn a_domain_without_a_record_has_no_policy_and_is_asked_rarely() {
        let (world, sts) = world();
        assert!(world.at(&sts, "Example.COM.", 1000).await.is_none());
        assert!(
            world
                .at(&sts, "example.com", 1000 + RECHECK_AFTER - 1)
                .await
                .is_none()
        );
        assert_eq!(world.counts(), (1, 0), "no fetch without a record");
        assert!(
            world
                .at(&sts, "example.com", 1000 + RECHECK_AFTER)
                .await
                .is_none()
        );
        assert_eq!(world.counts(), (2, 0));
    }

    #[tokio::test]
    async fn a_policy_is_fetched_once_and_kept_until_its_id_changes() {
        let (world, sts) = world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(ENFORCE));
        let policy = world.at(&sts, "example.com", 1000).await.unwrap();
        assert_eq!(policy.mode, Mode::Enforce);
        // Same id: looked up again after the interval, not fetched again.
        world
            .at(&sts, "example.com", 1000 + RECHECK_AFTER)
            .await
            .unwrap();
        assert_eq!(world.counts(), (2, 1));
        // A new id brings the new policy in.
        world.set_txt(Some("v=STSv1; id=2"));
        world.set_file(Ok(TESTING));
        let policy = world
            .at(&sts, "example.com", 1000 + 2 * RECHECK_AFTER)
            .await
            .unwrap();
        assert_eq!(policy.mode, Mode::Testing);
        assert_eq!(world.counts(), (3, 2));
    }

    #[tokio::test]
    async fn a_held_policy_survives_whatever_an_attacker_can_break() {
        let (world, sts) = world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(ENFORCE));
        world.at(&sts, "example.com", 0).await.unwrap();
        let mut now = 0;
        let mut ask = async || {
            now += RECHECK_AFTER;
            let policy = world.at(&sts, "example.com", now).await;
            policy.map(|p| p.mode)
        };
        // The record is gone.
        world.set_txt(None);
        assert_eq!(ask().await, Some(Mode::Enforce));
        // DNS fails.
        *world.txt.lock().unwrap() = Err("SERVFAIL".into());
        assert_eq!(ask().await, Some(Mode::Enforce));
        // A new id whose policy cannot be fetched, or is rubbish.
        world.set_txt(Some("v=STSv1; id=2"));
        world.set_file(Err("connection refused"));
        assert_eq!(ask().await, Some(Mode::Enforce));
        world.set_file(Ok("<html>"));
        assert_eq!(ask().await, Some(Mode::Enforce));
        // It still ends when max_age is over.
        assert!(world.at(&sts, "example.com", 3600).await.is_none());
        // And comes back once the file can be fetched.
        world.set_file(Ok(TESTING));
        let policy = world.at(&sts, "example.com", 3600 + RECHECK_AFTER).await;
        assert_eq!(policy.unwrap().mode, Mode::Testing);
    }

    #[tokio::test]
    async fn a_policy_that_runs_out_is_renewed_at_once() {
        let (world, sts) = world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(
            "version: STSv1\nmode: enforce\nmx: a.test\nmax_age: 60\n",
        ));
        world.at(&sts, "example.com", 0).await.unwrap();
        // No mail at the halfway point. Inside the recheck interval, but
        // the policy is over: asked for again at once.
        assert!(world.at(&sts, "example.com", 70).await.is_some());
        assert_eq!(world.counts(), (2, 2));
    }

    #[tokio::test]
    async fn a_failed_fetch_is_not_repeated_within_the_interval() {
        let (world, sts) = world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(
            "version: STSv1\nmode: enforce\nmx: a.test\nmax_age: 60\n",
        ));
        world.at(&sts, "example.com", 0).await.unwrap();
        // The refresh halfway fails, and is not tried again at once.
        world.set_file(Err("connection refused"));
        assert!(world.at(&sts, "example.com", 30).await.is_some());
        assert!(world.at(&sts, "example.com", 59).await.is_some());
        assert_eq!(world.counts(), (2, 2));
        // Nor when the policy runs out: one failed fetch per interval
        // (section 3.3).
        world.set_file(Ok(
            "version: STSv1\nmode: enforce\nmx: a.test\nmax_age: 60\n",
        ));
        assert!(world.at(&sts, "example.com", 60).await.is_none());
        assert!(world.at(&sts, "example.com", 329).await.is_none());
        assert_eq!(world.counts(), (2, 2));
        assert!(world.at(&sts, "example.com", 330).await.is_some());
        assert_eq!(world.counts(), (3, 3));
    }

    #[tokio::test]
    async fn a_held_policy_is_fetched_again_halfway_through_its_life() {
        let (world, sts) = world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(ENFORCE));
        world.at(&sts, "example.com", 0).await.unwrap();
        world.at(&sts, "example.com", 1500).await.unwrap();
        assert_eq!(world.counts(), (2, 1), "not yet");
        // The same id, half of max_age gone: fetched, and it lasts longer.
        world.at(&sts, "example.com", 1800).await.unwrap();
        assert_eq!(world.counts(), (3, 2));
        assert!(world.at(&sts, "example.com", 3600 + 1700).await.is_some());
        // The refresh does not need the record: with DNS blocked the file
        // is still fetched, and the policy outlives its first expiry.
        let (world, sts) = self::world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(ENFORCE));
        world.at(&sts, "example.com", 0).await.unwrap();
        *world.txt.lock().unwrap() = Err("SERVFAIL".into());
        world.at(&sts, "example.com", 2000).await.unwrap();
        assert_eq!(world.counts().1, 2);
        assert!(world.at(&sts, "example.com", 3600 + 1900).await.is_some());
        // A refresh that fails leaves the policy its original expiry.
        let (world, sts) = self::world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(ENFORCE));
        world.at(&sts, "example.com", 0).await.unwrap();
        world.set_file(Err("connection refused"));
        assert!(world.at(&sts, "example.com", 2000).await.is_some());
        assert!(world.at(&sts, "example.com", 3599).await.is_some());
        assert!(world.at(&sts, "example.com", 3600).await.is_none());
    }

    #[tokio::test]
    async fn a_policy_shorter_than_the_recheck_interval_is_refreshed_in_time() {
        let (world, sts) = world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(
            "version: STSv1\nmode: enforce\nmx: a.test\nmax_age: 60\n",
        ));
        world.at(&sts, "example.com", 0).await.unwrap();
        world.at(&sts, "example.com", 20).await.unwrap();
        assert_eq!(world.counts(), (1, 1));
        // Halfway: refreshed although the record was looked at a moment ago.
        world.at(&sts, "example.com", 30).await.unwrap();
        assert_eq!(world.counts(), (2, 2));
        // With DNS gone, the next refresh still happens, by the held id.
        *world.txt.lock().unwrap() = Err("SERVFAIL".into());
        world.at(&sts, "example.com", 60).await.unwrap();
        assert_eq!(world.counts(), (3, 3));
        // A refresh that fails is not tried again for every message, and
        // the policy ends when its time is up.
        world.set_file(Err("connection refused"));
        assert!(world.at(&sts, "example.com", 90).await.is_some());
        assert_eq!(world.counts(), (4, 4));
        assert!(world.at(&sts, "example.com", 100).await.is_some());
        assert!(world.at(&sts, "example.com", 119).await.is_some());
        assert_eq!(world.counts(), (4, 4));
        assert!(world.at(&sts, "example.com", 120).await.is_none());
    }

    #[tokio::test]
    async fn neither_a_slow_nor_an_overlapping_lookup_skips_the_refresh() {
        const SHORT: &str = "version: STSv1\nmode: enforce\nmx: a.test\nmax_age: 60\n";
        // A lookup that held no policy and found nothing finishes at 40,
        // after another one stored a policy fetched at 0.
        let (world, sts) = world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(SHORT));
        sts.store("example.com", Found::Fetched(entry(SHORT, 1, 0)), 0);
        let nothing = Entry {
            policy: None,
            seq: 0,
            fetched_at: 0,
            expires_at: 0,
            checked_at: 40,
            failed_at: None,
        };
        sts.store("example.com", Found::Kept(nothing), 40);
        // The refresh due at 30 was never tried: it is, at the next message.
        world.at(&sts, "example.com", 45).await.unwrap();
        assert_eq!(world.counts().1, 1);

        // A TXT lookup that takes the policy past its halfway point is
        // followed by the refresh, not taken for one.
        let (world, sts) = self::world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(ENFORCE));
        world.at(&sts, "example.com", 0).await.unwrap();
        world.txt_takes.store(1500, Ordering::SeqCst);
        world.at(&sts, "example.com", 400).await.unwrap();
        assert_eq!(world.counts(), (2, 2));
    }

    fn entry(file: &str, seq: u64, fetched_at: i64) -> Entry {
        let policy = Arc::new(parse_policy(file).unwrap());
        let max_age = i64::try_from(policy.max_age).unwrap();
        Entry {
            policy: Some((seq.to_string(), policy)),
            seq,
            fetched_at,
            expires_at: fetched_at + max_age,
            checked_at: fetched_at,
            failed_at: None,
        }
    }

    #[tokio::test]
    async fn overlapping_lookups_keep_the_latest_fetch() {
        let (world, sts) = world();
        let nothing = Entry {
            policy: None,
            seq: 0,
            fetched_at: 0,
            expires_at: 0,
            checked_at: 11,
            failed_at: None,
        };
        let stored = sts.store("example.com", Found::Fetched(entry(ENFORCE, 2, 10)), 10);
        assert!(stored.is_some());
        // A slower lookup that found nothing gets the stored policy.
        let kept = sts.store("example.com", Found::Kept(nothing.clone()), 11);
        assert_eq!(kept.unwrap().mode, Mode::Enforce);
        assert!(world.at(&sts, "example.com", 12).await.is_some());
        // A fetch issued earlier does not displace it, whenever its lookup
        // started.
        let earlier = sts.store("example.com", Found::Fetched(entry(TESTING, 1, 12)), 12);
        assert_eq!(earlier.unwrap().mode, Mode::Enforce);
        // A fetch issued later does, though its lookup started first.
        let later = sts.store("example.com", Found::Fetched(entry(TESTING, 3, 5)), 12);
        assert_eq!(later.unwrap().mode, Mode::Testing);
        // Once it is over, nothing is what there is.
        assert!(
            sts.store("example.com", Found::Kept(nothing), 3605)
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_policy_over_at_once_still_replaces_the_held_one() {
        let (world, sts) = world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(ENFORCE));
        world.at(&sts, "example.com", 0).await.unwrap();
        // The domain withdraws with a policy that lasts no time at all,
        // and the fetch takes a second.
        world.set_txt(Some("v=STSv1; id=2"));
        world.set_file(Ok("version: STSv1\nmode: none\nmax_age: 0\n"));
        world.fetch_takes.store(1, Ordering::SeqCst);
        // The message that fetched it gets it: the queue sees no MTA-STS.
        let none = world.at(&sts, "example.com", RECHECK_AFTER).await.unwrap();
        assert_eq!(none.mode, Mode::None);
        assert_eq!(world.counts(), (2, 2));
        // The old enforce policy does not come back, and the domain is not
        // fetched again for every message.
        assert!(
            world
                .at(&sts, "example.com", RECHECK_AFTER + 10)
                .await
                .is_none()
        );
        assert_eq!(world.counts(), (2, 2));
    }

    #[tokio::test]
    async fn an_enforced_policy_over_at_once_applies_to_the_message_that_fetched_it() {
        let (world, sts) = world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(
            "version: STSv1\nmode: enforce\nmx: a.test\nmax_age: 0\n",
        ));
        let policy = world.at(&sts, "example.com", 0).await.unwrap();
        assert_eq!(policy.mode, Mode::Enforce);
        // Not kept, and not fetched again for every message.
        assert!(world.at(&sts, "example.com", 1).await.is_none());
        assert_eq!(world.counts(), (1, 1));
    }

    #[tokio::test]
    async fn the_refresh_halfway_waits_for_the_interval_after_a_failed_fetch() {
        let (world, sts) = world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(
            "version: STSv1\nmode: enforce\nmx: a.test\nmax_age: 1000\n",
        ));
        world.at(&sts, "example.com", 0).await.unwrap();
        // A new id whose file cannot be fetched, just before halfway.
        world.set_txt(Some("v=STSv1; id=2"));
        world.set_file(Err("connection refused"));
        world.at(&sts, "example.com", 499).await.unwrap();
        assert_eq!(world.counts(), (2, 2));
        // Halfway, a second later: not fetched again yet.
        world.at(&sts, "example.com", 500).await.unwrap();
        world.at(&sts, "example.com", 798).await.unwrap();
        assert_eq!(world.counts(), (2, 2));
        world.at(&sts, "example.com", 799).await.unwrap();
        assert_eq!(world.counts(), (3, 3));
    }

    #[tokio::test]
    async fn a_fetch_given_up_counts_as_failed() {
        let (world, sts) = world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(ENFORCE));
        world.at(&sts, "example.com", 0).await.unwrap();
        // The refresh halfway hangs, and the delivery that asked gives up.
        world.hang.store(true, Ordering::SeqCst);
        world.clock.store(1800, Ordering::SeqCst);
        let gave_up = tokio::time::timeout(
            std::time::Duration::from_millis(20),
            sts.lookup("example.com"),
        )
        .await;
        assert!(gave_up.is_err());
        assert_eq!(world.counts(), (2, 2));
        // The next message uses the held policy and does not ask again.
        world.hang.store(false, Ordering::SeqCst);
        assert!(world.at(&sts, "example.com", 1801).await.is_some());
        assert_eq!(world.counts(), (2, 2));
        // Once the interval is over, it does.
        assert!(world.at(&sts, "example.com", 2100).await.is_some());
        assert_eq!(world.counts(), (3, 3));

        // A renewal after expiry given up: not repeated at once either.
        let (world, sts) = self::world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(
            "version: STSv1\nmode: enforce\nmx: a.test\nmax_age: 60\n",
        ));
        world.at(&sts, "example.com", 0).await.unwrap();
        world.hang.store(true, Ordering::SeqCst);
        world.clock.store(70, Ordering::SeqCst);
        let gave_up = tokio::time::timeout(
            std::time::Duration::from_millis(20),
            sts.lookup("example.com"),
        )
        .await;
        assert!(gave_up.is_err());
        assert_eq!(world.counts(), (2, 2));
        world.hang.store(false, Ordering::SeqCst);
        assert!(world.at(&sts, "example.com", 71).await.is_none());
        assert_eq!(world.counts(), (2, 2));

        // Cold: a domain whose first fetch was given up is not asked
        // again for every message either.
        let (world, sts) = self::world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(ENFORCE));
        world.hang.store(true, Ordering::SeqCst);
        let gave_up = tokio::time::timeout(
            std::time::Duration::from_millis(20),
            sts.lookup("example.com"),
        )
        .await;
        assert!(gave_up.is_err());
        world.hang.store(false, Ordering::SeqCst);
        assert!(world.at(&sts, "example.com", 10).await.is_none());
        assert_eq!(world.counts(), (1, 1));
    }

    #[tokio::test]
    async fn a_one_second_policy_is_not_fetched_for_every_message() {
        let (world, sts) = world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(
            "version: STSv1\nmode: enforce\nmx: a.test\nmax_age: 1\n",
        ));
        for _ in 0..3 {
            world.at(&sts, "example.com", 100).await.unwrap();
        }
        assert_eq!(world.counts(), (1, 1));
        // Cold and concurrent: the waiters do not repeat the trip.
        let (world, sts) = self::world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(
            "version: STSv1\nmode: enforce\nmx: a.test\nmax_age: 1\n",
        ));
        world.clock.store(100, Ordering::SeqCst);
        let sts = Arc::new(sts);
        let lookups: Vec<_> = (0..5)
            .map(|_| {
                let sts = sts.clone();
                tokio::spawn(async move { sts.lookup("example.com").await })
            })
            .collect();
        for lookup in lookups {
            assert!(lookup.await.unwrap().is_some());
        }
        assert_eq!(world.counts(), (1, 1));
    }

    #[tokio::test]
    async fn overlapping_lookups_share_one_trip_to_the_network() {
        let (world, sts) = world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(ENFORCE));
        world.clock.store(0, Ordering::SeqCst);
        let sts = Arc::new(sts);
        // Cold: the others wait for the first one's answer.
        let ask = || {
            let sts = sts.clone();
            tokio::spawn(async move { sts.lookup("example.com").await })
        };
        let cold: Vec<_> = (0..5).map(|_| ask()).collect();
        for lookup in cold {
            assert!(lookup.await.unwrap().is_some());
        }
        assert_eq!(world.counts(), (1, 1));
        // Halfway, with the policy host hanging: one refresh goes out, the
        // others use the policy held.
        world.clock.store(1800, Ordering::SeqCst);
        world.set_file(Err("timed out"));
        let busy: Vec<_> = (0..5).map(|_| ask()).collect();
        for lookup in busy {
            assert!(lookup.await.unwrap().is_some());
        }
        assert_eq!(world.counts(), (2, 2));
    }

    #[tokio::test]
    async fn a_slow_lookup_neither_shortens_nor_stretches_a_policy() {
        let (world, sts) = world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(
            "version: STSv1\nmode: enforce\nmx: a.test\nmax_age: 120\n",
        ));
        // Asked at 100, the policy arrives at 110: it lasts until 230.
        world.fetch_takes.store(10, Ordering::SeqCst);
        world.at(&sts, "example.com", 100).await.unwrap();
        *world.txt.lock().unwrap() = Err("SERVFAIL".into());
        world.fetch_takes.store(0, Ordering::SeqCst);
        world.set_file(Err("connection refused"));
        assert!(world.at(&sts, "example.com", 225).await.is_some());
        assert!(world.at(&sts, "example.com", 230).await.is_none());

        // A refresh that starts just before the end and fails just after
        // it does not keep the policy alive.
        let (world, sts) = self::world();
        world.set_txt(Some("v=STSv1; id=1"));
        world.set_file(Ok(ENFORCE));
        world.at(&sts, "example.com", 0).await.unwrap();
        world.set_file(Err("connection refused"));
        world.fetch_takes.store(2, Ordering::SeqCst);
        assert!(world.at(&sts, "example.com", 2000).await.is_some());
        assert!(world.at(&sts, "example.com", 3599).await.is_none());
    }

    #[tokio::test]
    async fn a_record_without_a_usable_policy_means_no_mta_sts() {
        let (world, sts) = world();
        world.set_txt(Some("v=STSv1; id=1"));
        assert!(world.at(&sts, "example.com", 0).await.is_none());
        // Not fetched again for every message.
        assert!(world.at(&sts, "example.com", 10).await.is_none());
        assert_eq!(world.counts(), (1, 1));
        // "none" is a policy, and the queue sees no MTA-STS.
        world.set_file(Ok("version: STSv1\nmode: none\nmax_age: 60\n"));
        let policy = world.at(&sts, "example.com", RECHECK_AFTER).await.unwrap();
        assert_eq!(policy.mode, Mode::None);
        assert_eq!(sts.policy("example.com").await, TlsPolicy::Opportunistic);
    }

    /// The world of the randomized tests: one domain whose DNS and policy
    /// host answer after random delays, or not at all. Every network call
    /// moves the shared clock forward, and lookups overlap.
    struct Sim {
        clock: AtomicI64,
        rng: Mutex<u64>,
        /// The policy version published now, which is also its id.
        version: AtomicU64,
        max_age: i64,
        /// Most seconds one network call takes.
        delay: i64,
        /// TXT lookups and policy fetches that fail, per thousand.
        txt_fails: AtomicU64,
        file_fails: AtomicU64,
        /// Policy fetches that succeeded.
        delivered: Mutex<Vec<Delivery>>,
        /// Fetches asked for, in the order they were.
        calls: AtomicUsize,
        /// One order for deliveries and answers alike.
        events: AtomicUsize,
        /// Publish new versions now and then, also while lookups are out.
        bumps: std::sync::atomic::AtomicBool,
    }

    #[derive(Clone, Copy, Debug)]
    struct Delivery {
        call: usize,
        event: usize,
        at: i64,
        version: u64,
    }

    impl Sim {
        fn roll(&self, below: u64) -> u64 {
            let mut state = self.rng.lock().unwrap();
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            *state % below.max(1)
        }

        fn now(&self) -> i64 {
            self.clock.load(Ordering::SeqCst)
        }

        /// Lets other lookups run, then takes up to `delay` seconds.
        async fn wait(&self) {
            for _ in 0..self.roll(3) {
                tokio::task::yield_now().await;
            }
            let took = self.roll(self.delay as u64 + 1) as i64;
            self.clock.fetch_add(took, Ordering::SeqCst);
            if self.bumps.load(Ordering::SeqCst) && self.roll(30) == 0 {
                self.version.fetch_add(1, Ordering::SeqCst);
            }
        }

        fn fails(&self, per_mille: &AtomicU64) -> bool {
            self.roll(1000) < per_mille.load(Ordering::SeqCst)
        }

        /// The delivery from the latest fetch asked for, among those that
        /// arrived before `event`: the one the cache must hold.
        fn newest_before(&self, event: usize) -> Option<Delivery> {
            let delivered = self.delivered.lock().unwrap();
            delivered
                .iter()
                .filter(|d| d.event < event)
                .max_by_key(|d| d.call)
                .copied()
        }
    }

    struct SimDns(Arc<Sim>);

    #[async_trait]
    impl Resolve for SimDns {
        async fn mx(&self, _: &str) -> Result<MxAnswer, String> {
            Err("unused".into())
        }
        async fn ips(&self, _: &str) -> Result<Vec<IpAddr>, String> {
            Err("unused".into())
        }
        async fn txt(&self, _: &str) -> Result<Vec<String>, String> {
            self.0.wait().await;
            if self.0.fails(&self.0.txt_fails) {
                return Err("SERVFAIL".into());
            }
            let version = self.0.version.load(Ordering::SeqCst);
            Ok(vec![format!("v=STSv1; id={version}")])
        }
    }

    struct SimWeb(Arc<Sim>);

    #[async_trait]
    impl PolicyFetch for SimWeb {
        async fn fetch(&self, _: &str) -> Result<String, String> {
            // Runs as soon as the cache asks, so calls are numbered in the
            // order the cache numbers its fetches. The host answers with
            // what it published when the request came in.
            let call = self.0.calls.fetch_add(1, Ordering::SeqCst);
            let version = self.0.version.load(Ordering::SeqCst);
            self.0.wait().await;
            if self.0.fails(&self.0.file_fails) {
                return Err("connection refused".into());
            }
            let event = self.0.events.fetch_add(1, Ordering::SeqCst);
            let at = self.0.now();
            self.0.delivered.lock().unwrap().push(Delivery {
                call,
                event,
                at,
                version,
            });
            Ok(format!(
                "version: STSv1\nmode: enforce\nmx: v{version}.test\nmax_age: {}\n",
                self.0.max_age
            ))
        }
    }

    fn sim(seed: u64, max_age: i64, delay: i64) -> (Arc<Sim>, Arc<MtaSts>) {
        let sim = Arc::new(Sim {
            clock: AtomicI64::new(1_000_000),
            rng: Mutex::new(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
            version: AtomicU64::new(1),
            max_age,
            delay,
            txt_fails: AtomicU64::new(0),
            file_fails: AtomicU64::new(0),
            delivered: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
            events: AtomicUsize::new(0),
            bumps: false.into(),
        });
        let clock = sim.clone();
        let sts = MtaSts::with_clock(
            Arc::new(SimDns(sim.clone())),
            Arc::new(SimWeb(sim.clone())),
            Arc::new(move || clock.now()),
        );
        (sim, Arc::new(sts))
    }

    /// One answer: its place among events, when, and which version.
    type Answer = (usize, i64, Option<u64>);

    /// Rounds of one to four overlapping lookups, a pause of up to `gap`
    /// seconds after each, and with `bumps` now and then a new version.
    async fn run(
        sim: &Arc<Sim>,
        sts: &Arc<MtaSts>,
        rounds: usize,
        gap: i64,
        bumps: bool,
    ) -> Vec<Answer> {
        let mut answers = Vec::new();
        sim.bumps.store(bumps, Ordering::SeqCst);
        for _ in 0..rounds {
            if bumps && sim.roll(20) == 0 {
                sim.version.fetch_add(1, Ordering::SeqCst);
            }
            let mut lookups = tokio::task::JoinSet::new();
            for _ in 0..=sim.roll(4) {
                let (sim, sts) = (sim.clone(), sts.clone());
                lookups.spawn(async move {
                    for _ in 0..sim.roll(3) {
                        tokio::task::yield_now().await;
                    }
                    let policy = sts.lookup("example.com").await;
                    let event = sim.events.fetch_add(1, Ordering::SeqCst);
                    let version = policy.map(|p| {
                        p.mx[0][1..]
                            .split('.')
                            .next()
                            .unwrap()
                            .parse::<u64>()
                            .unwrap()
                    });
                    (event, sim.now(), version)
                });
            }
            while let Some(answer) = lookups.join_next().await {
                answers.push(answer.unwrap());
            }
            let pause = sim.roll(gap as u64 + 1) as i64;
            sim.clock.fetch_add(pause, Ordering::SeqCst);
        }
        answers.sort_by_key(|(event, _, _)| *event);
        answers
    }

    /// The two rules every answer keeps: the policy from the latest fetch
    /// is in force until its time is up, and no version is served after
    /// its time is up.
    fn check_answers(seed: u64, sim: &Sim, answers: &[Answer]) {
        let max_age = sim.max_age;
        for (event, at, version) in answers {
            if let Some(newest) = sim.newest_before(*event)
                && *at < newest.at + max_age
            {
                assert_eq!(
                    *version,
                    Some(newest.version),
                    "seed {seed}, max_age {max_age}: answer {event} at {at} does not hold \
                     version {} fetched at {}",
                    newest.version,
                    newest.at
                );
            }
            if let Some(version) = version {
                let delivered = sim.delivered.lock().unwrap();
                let last = delivered
                    .iter()
                    .filter(|d| d.version == *version && d.event < *event)
                    .map(|d| d.at)
                    .max()
                    .unwrap();
                assert!(
                    *at < last + max_age,
                    "seed {seed}: answer {event} at {at} served version {version} after it ran out"
                );
            }
        }
    }

    /// Whatever the overlaps, delays, versions and failures of DNS and of
    /// the policy host, the cache holds the newest policy it fetched for
    /// as long as that policy lasts, and nothing longer.
    #[tokio::test]
    async fn random_overlaps_and_failures_never_forget_the_newest_policy() {
        for seed in 1..=300u64 {
            let max_age = 40 + (seed * 37 % 2000) as i64;
            let (sim, sts) = sim(seed, max_age, max_age / 50);
            sim.txt_fails.store(300, Ordering::SeqCst);
            sim.file_fails.store(300, Ordering::SeqCst);
            let answers = run(&sim, &sts, 200, max_age / 20, true).await;
            check_answers(seed, &sim, &answers);
        }
    }

    /// While mail keeps coming, the policy is fetched again in time: when
    /// DNS and the policy host both go down at a random moment, the policy
    /// in force is at most about half a lifetime old (plus one round), and
    /// it is never lost before that while the host was reachable.
    #[tokio::test]
    async fn random_outages_find_a_recently_refreshed_policy() {
        for seed in 1..=300u64 {
            let max_age = 40 + (seed * 53 % 3000) as i64;
            let (sim, sts) = sim(seed, max_age, max_age / 50);
            let mut answers = run(&sim, &sts, 3, max_age / 20, false).await;
            // Half the time DNS works throughout: then only the refresh
            // halfway, not a failed TXT lookup, can renew the policy.
            sim.txt_fails
                .store(if seed % 2 == 0 { 300 } else { 0 }, Ordering::SeqCst);
            let rounds = 40 + usize::try_from(sim.roll(200)).unwrap();
            answers.extend(run(&sim, &sts, rounds, max_age / 20, false).await);
            let first = answers.iter().position(|(_, _, v)| v.is_some());
            let first = first.unwrap_or_else(|| panic!("seed {seed}: never learned"));
            assert!(
                answers[first..].iter().all(|(_, _, v)| v.is_some()),
                "seed {seed}: lost while the policy host was reachable"
            );
            // The outage.
            let outage = sim.now();
            let newest = sim.newest_before(usize::MAX).unwrap();
            assert!(
                outage - newest.at <= max_age * 3 / 4,
                "seed {seed}, max_age {max_age}: the policy in force at {outage} was \
                 fetched at {}, not refreshed in time",
                newest.at
            );
            sim.txt_fails.store(1000, Ordering::SeqCst);
            sim.file_fails.store(1000, Ordering::SeqCst);
            answers.extend(run(&sim, &sts, 100, max_age / 20, false).await);
            check_answers(seed, &sim, &answers);
        }
    }

    /// With the policy host down, lookups do not turn into a fetch per
    /// message: a few per recheck interval at most, one per overlapping
    /// lookup.
    #[tokio::test]
    async fn random_overlaps_with_the_host_down_do_not_fetch_per_message() {
        for seed in 1..=100u64 {
            let max_age = 60 + (seed * 53 % 4000) as i64;
            let (sim, sts) = sim(seed, max_age, 3);
            sim.txt_fails.store(300, Ordering::SeqCst);
            run(&sim, &sts, 30, 10, false).await;
            sim.file_fails.store(1000, Ordering::SeqCst);
            let (start, before) = (sim.now(), sim.calls.load(Ordering::SeqCst));
            let answers = run(&sim, &sts, 400, 60, false).await;
            let fetched = sim.calls.load(Ordering::SeqCst) - before;
            let intervals = usize::try_from((sim.now() - start) / RECHECK_AFTER).unwrap();
            assert!(
                fetched <= 4 * (intervals + 4),
                "seed {seed}: {fetched} fetches for {} lookups in {intervals} intervals",
                answers.len()
            );
        }
    }
}
