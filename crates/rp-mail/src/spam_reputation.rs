//! Sender reputation over the store (docs/spam-engine.md 5 "reputation",
//! 8, 9): the data source the analyzer reads and buffers sightings
//! through, the training listener that applies spam and ham reports, the
//! correspondent recorder told about every submission, the daily cleanup
//! and the console's lookups.
//!
//! What the store keeps is keyed: addresses, domains and networks are
//! SHA-256 hashes under the classifiers' secret key
//! (`SpamEngineStore::spam_token_key`), cut to 16 bytes. A database dump
//! says nothing about who wrote to whom.
//!
//! Wiring (the server's start):
//!
//! ```ignore
//! let reputation = ReputationSource::new(store.clone()).await?;
//! tokio::spawn(reputation.clone().run());
//! analyzers.push(Arc::new(ReputationAnalyzer::new(reputation.clone())));
//! let engine = Arc::new(Engine::new(settings, revision, analyzers, metrics));
//! listeners.push(Arc::new(ReputationTrainer::new(store.clone(), engine.clone(), hostname).await?));
//! mail.with_submit_observer(Arc::new(SubmitObservers(vec![
//!     Arc::new(contacts), Arc::new(CorrespondentRecorder::new(store.clone(), engine.clone()).await?),
//! ])));
//! // daily, on every node (one does the work): purge(&*store, &engine.settings().0, node).await
//! // on shutdown, with at least WRITE_TIMEOUT to spare:
//! // reputation.shutdown(Duration::from_secs(6)).await
//! ```
//!
//! Rules this module keeps (with those of `rp_spam::reputation`):
//!
//! 1. A user's report changes the reputation of exactly the keys the
//!    analyzer authenticated when the message was delivered to the user's
//!    organization, remembered by message digest for [`DELIVERY_DAYS`].
//!    A message that was not delivered there (appended, imported, written
//!    by the user, or older) changes no sender's reputation, whatever its
//!    header fields claim (rule 9).
//! 2. Administrator training without a delivery record falls back to our
//!    own `Authentication-Results` field: the administrator chose the
//!    messages.
//! 3. A user without an organization reports nothing (rule 7).
//! 4. Recording correspondents never holds a submission up for more than
//!    [`OBSERVER_TIMEOUT`].

use crate::spam_writer::{Writer, node_nonce};
use crate::{Mail, MailError, Result, SentRecipient, SubmitObserver, unix_now};
use async_trait::async_trait;
use rp_core::AccountId;
use rp_spam::buffer::Config;
use rp_spam::engine::BoxFuture;
use rp_spam::feedback::{Source, Trained, TrainingListener};
use rp_spam::reputation::{
    self, Counters, Delta, Found, Lookup, ReputationData, SHORT_HALF_LIFE_DAYS, Sighting,
};
pub use rp_spam::reputation::{Key, KeyKind};
use rp_spam::{Engine, Settings};
use rp_store::Store;
use rp_store::spam::{
    DeliveryRecord, HalfLives, ReportChange, ReputationDelta, ReputationRecord, SpamReport,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// The scheduled job that deletes old counters and fingerprints.
pub const PURGE_JOB: &str = "spam-reputation-purge";
/// Counters, reports and correspondents untouched this long may go (the
/// counters only once they decayed to nothing).
const KEEP_DAYS: i64 = 400;
const PURGE_CHUNK: i64 = 1000;
/// What a counter that decayed below counts as nothing, for the purge.
const NEGLIGIBLE: f64 = 0.01;
/// How long a delivered message's keys are remembered for reports.
pub const DELIVERY_DAYS: i64 = 30;
/// The longest the correspondent recorder holds a submission up.
pub const OBSERVER_TIMEOUT: Duration = Duration::from_secs(2);

/// Keyed hashes of what the store must not hold in clear.
pub struct SpamHasher {
    key: Vec<u8>,
}

impl SpamHasher {
    /// With the installation's classifier key, made now if there is none.
    pub async fn load(store: &dyn Store) -> Result<Self> {
        let mut candidate = [0u8; rp_spam::tokenize::SECRET_LEN];
        getrandom::fill(&mut candidate).map_err(|e| MailError::Random(e.to_string()))?;
        let secret = store.spam().spam_token_key(&candidate).await?;
        // A key of its own, derived from the installation secret that the
        // other learners derive theirs from.
        let key = rp_spam::tokenize::derive_key(&secret, "reputation").to_vec();
        Ok(Self { key })
    }

    pub fn with_key(key: Vec<u8>) -> Self {
        Self { key }
    }

    fn digest(&self, domain: &str, parts: &[&str]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update((self.key.len() as u64).to_be_bytes());
        hash.update(&self.key);
        hash.update(domain.as_bytes());
        for part in parts {
            hash.update([0]);
            hash.update(part.as_bytes());
        }
        hash.finalize().into()
    }

    /// A reputation key.
    pub fn key(&self, key: &Key) -> Vec<u8> {
        self.digest("rp-spam reputation", &[key.kind.as_str(), &key.value])[..16].to_vec()
    }

    /// An address someone wrote to.
    pub fn address(&self, address: &str) -> Vec<u8> {
        let address = rp_core::normalize_address(address);
        self.digest("rp-spam correspondent", &[&address])[..16].to_vec()
    }

    /// A message's digest, for the delivery records.
    pub fn message(&self, digest: &[u8; 32]) -> Vec<u8> {
        let mut hash = Sha256::new();
        hash.update((self.key.len() as u64).to_be_bytes());
        hash.update(&self.key);
        hash.update(b"rp-spam delivery");
        hash.update([0]);
        hash.update(digest);
        hash.finalize()[..16].to_vec()
    }

    /// A campaign's sender, for its sketches.
    pub fn sender(&self, sender: &str) -> u32 {
        let digest = self.digest("rp-spam campaign sender", &[sender]);
        u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
    }
}

pub fn half_lives(settings: &Settings) -> HalfLives {
    HalfLives {
        long: reputation::half_life_secs(settings.reputation.half_life_days),
        short: reputation::half_life_secs(SHORT_HALF_LIFE_DAYS),
    }
}

fn counters(record: &ReputationRecord) -> Counters {
    Counters {
        messages: record.messages,
        spam: record.spam,
        ham: record.ham,
        short: record.short,
        first_seen: record.first_seen,
        updated_at: record.updated_at,
    }
}

/// `(org, kind, key hash)`.
type RowKey = (String, String, Vec<u8>);

/// `(org, keyed message digest)`.
type DeliveryKey = (String, Vec<u8>);

/// The keys a delivered message had, waiting to be recorded.
pub struct Delivered {
    keys: Vec<(String, Vec<u8>)>,
    at: i64,
    count: u64,
}

impl rp_spam::buffer::Merge for Delivered {
    /// The same message again (another copy to the organization): the
    /// first record stays, as in the store.
    fn merge(&mut self, other: Self) {
        if other.at < self.at {
            self.keys = other.keys;
            self.at = other.at;
        }
        self.count += other.count;
    }

    fn updates(&self) -> u64 {
        self.count
    }
}

/// What the reputation analyzer reads and records through. It needs no
/// settings: the half-life travels with each sighting.
pub struct ReputationSource {
    store: Arc<dyn Store>,
    hasher: Arc<SpamHasher>,
    writer: Arc<Writer<RowKey, Delta>>,
    deliveries: Arc<Writer<DeliveryKey, Delivered>>,
}

impl ReputationSource {
    pub async fn new(store: Arc<dyn Store>) -> Result<Arc<Self>> {
        let hasher = Arc::new(SpamHasher::load(&*store).await?);
        Ok(Self::with_hasher(store, hasher, Config::default()))
    }

    pub fn with_hasher(
        store: Arc<dyn Store>,
        hasher: Arc<SpamHasher>,
        config: Config,
    ) -> Arc<Self> {
        let sink_store = store.clone();
        let writer = Writer::new(
            "reputation",
            config,
            node_nonce(),
            Box::new(move |id, entries: Arc<Vec<(RowKey, Delta)>>| {
                let store = sink_store.clone();
                // Every value of a batch has the half-life of its settings;
                // they differ only across a settings change.
                let lives = HalfLives {
                    long: entries
                        .first()
                        .map_or(reputation::half_life_secs(30.0), |(_, d)| d.half_life),
                    short: reputation::half_life_secs(SHORT_HALF_LIFE_DAYS),
                };
                Box::pin(async move {
                    let rows: Vec<ReputationDelta> = entries
                        .iter()
                        .map(|((org, kind, key), d)| ReputationDelta {
                            org: org.clone(),
                            kind: kind.clone(),
                            key: key.clone(),
                            messages: d.messages,
                            short: d.short,
                            first_seen: d.first_seen,
                            at: d.at,
                        })
                        .collect();
                    store
                        .spam()
                        .apply_reputation_batch(&id, &rows, lives)
                        .await
                        .map_err(|e| e.to_string())
                })
            }),
        );
        let sink_store = store.clone();
        let deliveries = Writer::new(
            "deliveries",
            config,
            node_nonce(),
            Box::new(move |id, entries: Arc<Vec<(DeliveryKey, Delivered)>>| {
                let store = sink_store.clone();
                Box::pin(async move {
                    let rows: Vec<DeliveryRecord> = entries
                        .iter()
                        .flat_map(|((org, digest), delivered)| {
                            delivered.keys.iter().map(|(kind, key)| DeliveryRecord {
                                org: org.clone(),
                                digest: digest.clone(),
                                kind: kind.clone(),
                                key: key.clone(),
                                at: delivered.at,
                            })
                        })
                        .collect();
                    store
                        .spam()
                        .record_deliveries(&id, &rows)
                        .await
                        .map_err(|e| e.to_string())
                })
            }),
        );
        Arc::new(Self {
            store,
            hasher,
            writer: Arc::new(writer),
            deliveries: Arc::new(deliveries),
        })
    }

    /// Writes buffered counters and deliveries as they fall due, forever.
    pub async fn run(self: Arc<Self>) {
        tokio::join!(self.writer.clone().run(), self.deliveries.clone().run());
    }

    /// Writes everything still buffered, within `limit` (a clean stop).
    pub async fn shutdown(&self, limit: Duration) {
        tokio::join!(self.writer.shutdown(limit), self.deliveries.shutdown(limit));
    }

    /// Counter updates accepted, written and dropped.
    pub fn stats(&self) -> rp_spam::buffer::Stats {
        self.writer.stats()
    }
}

impl ReputationData for ReputationSource {
    fn lookup<'a>(
        &'a self,
        lookup: &'a Lookup,
    ) -> BoxFuture<'a, std::result::Result<Found, String>> {
        Box::pin(async move {
            let spam = self.store.spam();
            let mut by_hash: HashMap<(String, Vec<u8>), Key> = HashMap::new();
            let mut hashed = Vec::new();
            for key in &lookup.keys {
                let hash = self.hasher.key(key);
                by_hash.insert((key.kind.as_str().to_owned(), hash.clone()), key.clone());
                hashed.push((key.kind.as_str().to_owned(), hash));
            }
            let records = spam
                .reputation(&lookup.orgs, &hashed)
                .await
                .map_err(|e| e.to_string())?;
            let mut found = Found::default();
            for record in &records {
                if let Some(key) = by_hash.get(&(record.kind.clone(), record.key.clone())) {
                    found
                        .counters
                        .push((record.org.clone(), key.clone(), counters(record)));
                }
            }
            if let Some(relations) = &lookup.relations {
                let accounts: Vec<AccountId> = relations
                    .accounts
                    .iter()
                    .filter_map(|a| a.parse().ok())
                    .collect();
                let (contacts, correspondents) = spam
                    .spam_relations(
                        &accounts,
                        &relations.address,
                        &self.hasher.address(&relations.address),
                        relations.contacts,
                        relations.correspondents,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                found.contacts = contacts.iter().map(|a| a.to_string()).collect();
                found.correspondents = correspondents.iter().map(|a| a.to_string()).collect();
            }
            Ok(found)
        })
    }

    fn sighting(&self, sighting: Sighting) {
        let half_life = sighting.half_life_days;
        let keys: Vec<(String, Vec<u8>)> = sighting
            .keys
            .iter()
            .map(|key| (key.kind.as_str().to_owned(), self.hasher.key(key)))
            .collect();
        let digest = self.hasher.message(&sighting.digest);
        for org in &sighting.orgs {
            for (kind, hash) in &keys {
                self.writer.record(
                    (org.clone(), kind.clone(), hash.clone()),
                    Delta::one(sighting.at, half_life),
                );
            }
            self.deliveries.record(
                (org.clone(), digest.clone()),
                Delivered {
                    keys: keys.clone(),
                    at: sighting.at,
                    count: 1,
                },
            );
        }
    }
}

/// The reputation keys a stored message may be judged by, from our own
/// `Authentication-Results` field (the first one with our `hostname`,
/// which inbound SMTP wrote after removing forged ones): the From address
/// and domain only when that field says the From domain authenticated
/// (rule 9), and the client's network.
pub fn message_keys(raw: &[u8], view: &rp_spam::MessageView, hostname: &str) -> Vec<Key> {
    let results = rp_mime::header_values(raw, "Authentication-Results");
    let ours: Vec<String> = results
        .iter()
        .filter(|value| authserv_id(value).is_some_and(|id| same_host(&id, hostname)))
        .take(1)
        .cloned()
        .collect();
    let mut keys = Vec::new();
    let author = view
        .author()
        .and_then(|a| a.address.as_deref())
        .filter(|a| a.contains('@'))
        .map(rp_core::normalize_address);
    if let Some(address) = &author {
        let trust = rp_mailauth::trust::evaluate(&ours, hostname, address, &[]);
        if trust.is_trusted()
            && let Some((_, domain)) = address.rsplit_once('@')
        {
            keys.push(Key::address(address));
            keys.push(Key::domain(domain));
        }
    }
    if let Some(ip) = ours.first().and_then(|value| client_ip(value)) {
        keys.push(Key::ip(ip));
    }
    keys
}

fn authserv_id(value: &str) -> Option<String> {
    let first = value.split(';').next()?.split_whitespace().next()?;
    Some(first.trim_matches('"').to_owned())
}

fn same_host(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

/// The client address our field names (`policy.iprev=`).
fn client_ip(value: &str) -> Option<IpAddr> {
    value
        .split(|c: char| c.is_whitespace() || c == ';')
        .find_map(|token| token.strip_prefix("policy.iprev="))
        .and_then(|ip| ip.trim_matches(['(', ')', '"']).parse().ok())
}

/// Who a report counts as, and for which organization (rule 7): a user's
/// for their organization, an administrator's for everyone. `None` for a
/// user without an account or an organization (rule 3).
pub(crate) fn reporter(event: &Trained<'_>) -> Option<(String, String)> {
    match event.source {
        Source::User => {
            let account = event.account.filter(|a| !a.is_empty())?;
            let org = event.org.filter(|o| !o.is_empty())?;
            Some((account.to_owned(), org.to_owned()))
        }
        Source::Admin | Source::Import => Some(("admin".to_owned(), reputation::GLOBAL.to_owned())),
    }
}

/// Applies spam and ham reports to the reputation of the reported
/// message's keys.
pub struct ReputationTrainer {
    store: Arc<dyn Store>,
    engine: Arc<Engine>,
    hasher: Arc<SpamHasher>,
    hostname: String,
}

impl ReputationTrainer {
    /// `hostname` is the authserv-id of the `Authentication-Results`
    /// fields inbound SMTP writes.
    pub async fn new(store: Arc<dyn Store>, engine: Arc<Engine>, hostname: &str) -> Result<Self> {
        let hasher = Arc::new(SpamHasher::load(&*store).await?);
        Ok(Self::with_hasher(store, engine, hasher, hostname))
    }

    pub fn with_hasher(
        store: Arc<dyn Store>,
        engine: Arc<Engine>,
        hasher: Arc<SpamHasher>,
        hostname: &str,
    ) -> Self {
        Self {
            store,
            engine,
            hasher,
            hostname: hostname.to_owned(),
        }
    }

    pub async fn train(&self, event: &Trained<'_>) -> Result<Option<ReportChange>> {
        let Some((reporter, org)) = reporter(event) else {
            return Ok(None);
        };
        // Rule 1: the keys the message had when it was delivered to the
        // organization whose mailbox holds it.
        let delivered = match event.org.filter(|o| !o.is_empty()) {
            Some(mailbox_org) => {
                self.store
                    .spam()
                    .delivery_keys(mailbox_org, &self.hasher.message(&event.view.digest))
                    .await?
            }
            None => None,
        };
        let hashed: Vec<(String, Vec<u8>)> = match delivered {
            Some(keys) => keys,
            // Rule 2.
            None if event.source.is_admin() => message_keys(event.raw, event.view, &self.hostname)
                .iter()
                .map(|k| (k.kind.as_str().to_owned(), self.hasher.key(k)))
                .collect(),
            None => Vec::new(),
        };
        if hashed.is_empty() {
            return Ok(None);
        }
        let report = SpamReport {
            reporter,
            digest: event.view.digest.to_vec(),
            org,
            label: event.label.as_str().to_owned(),
            at: unix_now(),
        };
        let lives = half_lives(&self.engine.settings().0);
        Ok(self
            .store
            .spam()
            .report_reputation(&report, &hashed, lives)
            .await?)
    }
}

impl TrainingListener for ReputationTrainer {
    fn name(&self) -> &'static str {
        rp_spam::catalog::REPUTATION
    }

    fn trained<'a>(
        &'a self,
        event: &'a Trained<'a>,
    ) -> BoxFuture<'a, std::result::Result<(), String>> {
        Box::pin(async move {
            self.train(event)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    }
}

/// Records the addresses every submission went to, hashed, for
/// `CORRESPONDENT`.
pub struct CorrespondentRecorder {
    store: Arc<dyn Store>,
    engine: Arc<Engine>,
    hasher: Arc<SpamHasher>,
}

impl CorrespondentRecorder {
    pub async fn new(store: Arc<dyn Store>, engine: Arc<Engine>) -> Result<Self> {
        let hasher = Arc::new(SpamHasher::load(&*store).await?);
        Ok(Self::with_hasher(store, engine, hasher))
    }

    pub fn with_hasher(
        store: Arc<dyn Store>,
        engine: Arc<Engine>,
        hasher: Arc<SpamHasher>,
    ) -> Self {
        Self {
            store,
            engine,
            hasher,
        }
    }
}

#[async_trait]
impl SubmitObserver for CorrespondentRecorder {
    /// Best effort: a failure is logged, the send has succeeded.
    async fn submitted(&self, account: &crate::Account, recipients: Vec<SentRecipient>) {
        if !self.engine.settings().0.reputation.use_correspondents {
            return;
        }
        let hashes: Vec<Vec<u8>> = recipients
            .iter()
            .map(|r| self.hasher.address(&r.address))
            .collect();
        let write = self
            .store
            .spam()
            .record_correspondents(account.id, &hashes, unix_now());
        match tokio::time::timeout(OBSERVER_TIMEOUT, write).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::warn!(%error, account = %account.id, "recording correspondents failed");
            }
            Err(_) => {
                tracing::warn!(account = %account.id, "recording correspondents timed out");
            }
        }
    }
}

/// Tells several observers about every submission, one after the other
/// (`Mail` holds one).
pub struct SubmitObservers(pub Vec<Arc<dyn SubmitObserver>>);

#[async_trait]
impl SubmitObserver for SubmitObservers {
    async fn submitted(&self, account: &crate::Account, recipients: Vec<SentRecipient>) {
        for observer in &self.0 {
            observer.submitted(account, recipients.clone()).await;
        }
    }
}

/// Deletes counters that decayed to nothing, old reports, correspondents
/// and batch ids, and fingerprints not seen for `campaign.ttlDays`. Safe
/// on every node: the holder of the job's lease does the work.
pub async fn purge(store: &dyn Store, settings: &Settings, node: &str) -> Result<u64> {
    let now = unix_now();
    if !store
        .claim_job(PURGE_JOB, node, now, now.saturating_add(3600))
        .await?
    {
        return Ok(0);
    }
    let spam = store.spam();
    let lives = half_lives(settings);
    let before = now - KEEP_DAYS * reputation::DAY;
    let mut purged = 0;
    loop {
        let n = spam
            .purge_reputation(
                before,
                now - DELIVERY_DAYS * reputation::DAY,
                now,
                lives,
                NEGLIGIBLE,
                PURGE_CHUNK,
            )
            .await?;
        purged += n;
        if n == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    let ttl = i64::try_from(settings.campaign.ttl_days).unwrap_or(i64::MAX / 2);
    let seen_before = now.saturating_sub(ttl.saturating_mul(reputation::DAY));
    loop {
        let n = spam.purge_fingerprints(seen_before, PURGE_CHUNK).await?;
        purged += n;
        if n < PURGE_CHUNK as u64 {
            break;
        }
        tokio::task::yield_now().await;
    }
    Ok(purged)
}

/// One organization's counters of a key, decayed to now (the console).
#[derive(Clone, Debug, PartialEq)]
pub struct ReputationEntry {
    /// "" for the global counters of administrator training.
    pub org: String,
    pub counters: Counters,
    pub spam_ratio: f64,
    pub bad: bool,
    pub good: bool,
}

/// The engine settings as saved, or the defaults.
pub(crate) async fn saved_settings(store: &dyn Store) -> Result<Settings> {
    let record = store.spam().spam_settings().await?;
    Ok(record
        .document
        .and_then(|d| serde_json::from_str(&d).ok())
        .and_then(|v| Settings::from_json(v, None).ok())
        .unwrap_or_default())
}

impl Mail {
    /// Every organization's counters of one key.
    pub async fn spam_reputation(&self, key: &Key) -> Result<Vec<ReputationEntry>> {
        let hasher = SpamHasher::load(&*self.store).await?;
        let settings = saved_settings(&*self.store).await?;
        let now = unix_now();
        let records = self
            .store
            .spam()
            .reputation_entries(key.kind.as_str(), &hasher.key(key))
            .await?;
        Ok(records
            .iter()
            .map(|record| {
                let decayed = counters(record).at(now, &settings.reputation);
                ReputationEntry {
                    org: record.org.clone(),
                    spam_ratio: decayed.spam_ratio(),
                    bad: decayed.is_bad(&settings.reputation),
                    good: decayed.is_good(&settings.reputation),
                    counters: decayed,
                }
            })
            .collect())
    }

    /// Forgets one key in every organization; returns how many rows went.
    pub async fn reset_spam_reputation(&self, key: &Key) -> Result<u64> {
        let hasher = SpamHasher::load(&*self.store).await?;
        Ok(self
            .store
            .spam()
            .reset_reputation(key.kind.as_str(), &hasher.key(key))
            .await?)
    }
}

/// A key typed in the console, normalised; `None` when it is not one.
pub fn parse_key(kind: &str, key: &str) -> Option<Key> {
    Key::parse(KeyKind::parse(kind)?, key)
}

#[cfg(test)]
#[path = "spam_reputation_tests.rs"]
mod store_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use rp_spam::feedback::Label;
    use rp_spam::settings::Limits;

    const HOST: &str = "mx.ours.test";

    fn view(raw: &str) -> rp_spam::MessageView {
        rp_spam::MessageView::parse(raw.as_bytes(), &Limits::default())
    }

    #[test]
    fn keys_come_from_our_own_authentication_results_only() {
        let raw = "Authentication-Results: mx.ours.test;\r\n\tspf=pass smtp.mailfrom=bo@partner.test;\r\n\
                   \tdkim=none;\r\n\tdmarc=pass (p=none) header.from=partner.test;\r\n\
                   \tiprev=pass policy.iprev=198.51.100.7\r\n\
                   From: Bo <Bo@Partner.test>\r\nSubject: x\r\n\r\nhello\r\n";
        let keys = message_keys(raw.as_bytes(), &view(raw), HOST);
        assert_eq!(
            keys,
            [
                Key::address("bo@partner.test"),
                Key::domain("partner.test"),
                Key::ip("198.51.100.7".parse().unwrap()),
            ]
        );
        // Another host's field vouches for nothing; without ours, no IP.
        let raw = "Authentication-Results: elsewhere.test; dmarc=pass header.from=partner.test\r\n\
                   From: bo@partner.test\r\n\r\nhello\r\n";
        assert_eq!(message_keys(raw.as_bytes(), &view(raw), HOST), []);
        // Unauthenticated: only the network (rule 9).
        let raw = "Authentication-Results: mx.ours.test; spf=fail smtp.mailfrom=x@spoof.test;\r\n\
                   \tdkim=none; dmarc=fail (p=reject) header.from=bank.test;\r\n\
                   \tiprev=fail policy.iprev=2001:db8::5\r\n\
                   From: bank@bank.test\r\n\r\nhello\r\n";
        assert_eq!(
            message_keys(raw.as_bytes(), &view(raw), HOST),
            [Key::ip("2001:db8::5".parse().unwrap())]
        );
    }

    #[test]
    fn hashes_are_keyed_and_separated() {
        let a = SpamHasher::with_key(vec![1; 16]);
        let b = SpamHasher::with_key(vec![2; 16]);
        let key = Key::address("x@y.test");
        assert_ne!(a.key(&key), b.key(&key));
        assert_eq!(a.key(&key).len(), 16);
        assert_eq!(a.address("X@Y.test "), a.address("x@y.test"));
        assert_ne!(a.address("x@y.test"), a.key(&key));
        assert_ne!(
            a.key(&Key::domain("y.test")),
            a.key(&Key::address("y.test"))
        );
    }

    #[test]
    fn administrators_report_for_everyone_users_for_their_organization() {
        let view = view("Subject: x\r\n\r\nhi");
        let event = |source| Trained {
            view: &view,
            raw: b"",
            label: Label::Spam,
            previous: None,
            source,
            account: Some("acct"),
            org: Some("org1"),
            domain: Some("ours.test"),
        };
        assert_eq!(
            reporter(&event(Source::User)),
            Some(("acct".into(), "org1".into()))
        );
        assert_eq!(
            reporter(&event(Source::Admin)),
            Some(("admin".into(), "".into()))
        );
        assert_eq!(
            reporter(&event(Source::Import)),
            Some(("admin".into(), "".into()))
        );
        let orphan = Trained {
            org: None,
            ..event(Source::User)
        };
        assert_eq!(reporter(&orphan), None);
    }
}
