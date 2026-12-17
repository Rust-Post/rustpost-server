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
//!    analyzer authenticated when the reported presentation was delivered
//!    to the user's organization: the copy's address and domain, and the
//!    network that presented this stored copy (not another that presented
//!    the same copy, as a DKIM replay can), remembered for
//!    [`DELIVERY_DAYS`]. A copy released from quarantine after that can no
//!    longer be reported.
//! 2. The reported presentation is the one the stored message's
//!    `X-Spam-Copy` field names ([`SpamHasher::stamp`], `rp_spam::reputation::token`):
//!    inbound SMTP writes one per recipient organization: the
//!    organization's reference to the copy, the presenting network, and a
//!    MAC (HMAC-SHA-256 under a key derived from the installation secret
//!    for this purpose alone) over both, the organization and the
//!    message's digest. So it verifies only for that organization and in
//!    that very message: moved into another message (a user's own text,
//!    appended) it names nothing. It is never derived again from other
//!    header fields: the client writes them (`EHLO x([198.51.100.7])`
//!    puts an address in our `Received` field), and they change once
//!    stored. Exactly one distinct field must verify; several that do were
//!    put there by someone else, and the message names nothing. Inbound
//!    SMTP and local delivery ([`strip_spam_fields`]) remove the
//!    `X-Spam-*` fields a sender wrote; one that stays (stripping switched
//!    off) still verifies only in the message it was made for. Binding the
//!    organization, not the account, lets the recipients of one
//!    organization with the same fields share a stored copy; it is the
//!    scope deliveries are recorded and counted in anyway.
//! 3. One reporter reports one copy once, whatever messages carry it and
//!    however often: the claim is the copy's reference, not the message.
//!    An administrator's claim is a function of the stored message alone
//!    ([`admin_claim`]), whatever path supplies the keys counted (the
//!    delivery record, or rule 4): the message's digest and the sender our
//!    own `Authentication-Results` field names, authenticated by the
//!    function the analyzer uses (`rp_spam::engine::authenticated_domain`).
//!    So one copy is one claim in every organization, through either path
//!    in any order, and two senders of one text are two. The claim is the only record of what was
//!    counted, on which keys (`rp_store::spam::decide_claim`): a
//!    correction takes the reporter's own label back on those keys and
//!    counts the new one there, never on another presentation's network,
//!    and a label told late never beats one given after it, even a repeat.
//!    A message that was not delivered (appended, imported, written by
//!    the user, or older than the window) changes no sender's reputation
//!    (rule 9), and a report reaches only the sender of the copy reported,
//!    not another who sent the same text. Past the copy budget of inbound
//!    SMTP (recipients of several organizations sharing one stored copy),
//!    a recipient whose copy names another organization reports nothing:
//!    never the wrong sender.
//! 4. Administrator training without a delivery record falls back to our
//!    own `Authentication-Results` field ([`message_keys`]): the
//!    administrator chose the messages. It is read back into the results
//!    inbound SMTP wrote it from ([`our_results`]) and judged by the
//!    analyzer's own function, so the fallback and the delivery agree on
//!    who is authenticated.
//! 5. A user without an organization reports nothing (rule 7).
//! 6. Recording correspondents never holds a submission up for more than
//!    [`OBSERVER_TIMEOUT`].

use crate::spam_writer::{Writer, node_nonce};
use crate::{Mail, MailError, Result, SentRecipient, SubmitObserver, unix_now};
use async_trait::async_trait;
use rp_core::AccountId;
use rp_spam::buffer::{Config, First};
use rp_spam::engine::BoxFuture;
use rp_spam::feedback::{Source, Trained, TrainingListener};
use rp_spam::reputation::token;
use rp_spam::reputation::{
    self, Counters, Found, Lookup, ReputationData, SHORT_HALF_LIFE_DAYS, Sighting,
};
pub use rp_spam::reputation::{Key, KeyKind};
use rp_spam::{Engine, Settings};
use rp_store::Store;
use rp_store::spam::{DeliveryRecord, HalfLives, ReportChange, ReputationRecord, SpamReport};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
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

/// Keyed hashes of what the store must not hold in clear, and the tokens
/// of the `X-Spam-Copy` field.
pub struct SpamHasher {
    key: Vec<u8>,
    /// The MAC key of copy tokens: derived for that purpose alone.
    stamp_key: [u8; 32],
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
        let stamp_key = rp_spam::tokenize::derive_key(&secret, "reputation copy stamp");
        Ok(Self { key, stamp_key })
    }

    /// For tests: the stamp key derived from `key`.
    pub fn with_key(key: Vec<u8>) -> Self {
        let stamp_key = rp_spam::tokenize::derive_key(&key, "reputation copy stamp");
        Self { key, stamp_key }
    }

    /// The organization's reference to a copy ([`token::reference`]):
    /// what its delivery records are keyed by.
    pub fn reference(&self, copy: &[u8; 32], org: &str) -> [u8; token::PART_BYTES] {
        token::reference(&self.stamp_key, copy, org)
    }

    /// The presenting network as the organization names it, from the
    /// network's stored key hash ([`token::network`]).
    pub fn network(&self, ip_key: Option<&[u8]>, org: &str) -> [u8; token::PART_BYTES] {
        token::network(&self.stamp_key, ip_key, org)
    }

    /// The token of `copy`, presented from `network`, for the organization
    /// `org` in the message with `digest` (rule 2).
    pub fn stamp(
        &self,
        copy: &[u8; 32],
        network: Option<&Key>,
        org: &str,
        digest: &[u8; 32],
    ) -> String {
        let ip = network.map(|k| self.key(k));
        token::stamp(
            &self.stamp_key,
            &self.reference(copy, org),
            &self.network(ip.as_deref(), org),
            org,
            digest,
        )
    }

    /// The reference and network a token names, if it was made for `org`
    /// in the message with `digest`.
    pub fn verify(
        &self,
        token: &str,
        org: &str,
        digest: &[u8; 32],
    ) -> Option<([u8; token::PART_BYTES], [u8; token::PART_BYTES])> {
        token::verify(&self.stamp_key, token, org, digest)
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

    /// A copy ([`reputation::copy_id`]), for the delivery records and the
    /// campaign sightings.
    pub fn copy(&self, copy: &[u8; 32]) -> Vec<u8> {
        let mut hash = Sha256::new();
        hash.update((self.key.len() as u64).to_be_bytes());
        hash.update(&self.key);
        hash.update(b"rp-spam copy");
        hash.update([0]);
        hash.update(copy);
        hash.finalize()[..16].to_vec()
    }

    /// The claim key of a copy from the digest and its sender's keys (as
    /// [`admin_claim`] takes them from the message): the address and the
    /// domain when the copy is authenticated, else the network. No
    /// organization enters it, and neither the order nor repeats of the
    /// keys; the network of an authenticated copy stays out, as it does in
    /// the copy itself ([`reputation::copy_id`]).
    fn claim_of(&self, digest: &[u8; 32], keys: &[(String, Vec<u8>)]) -> Vec<u8> {
        let authenticated = keys
            .iter()
            .any(|(kind, _)| kind == KeyKind::Domain.as_str());
        let mut named: Vec<_> = keys
            .iter()
            .filter(|(kind, _)| !authenticated || kind != KeyKind::Ip.as_str())
            .collect();
        named.sort();
        named.dedup();
        let mut hash = Sha256::new();
        hash.update((self.key.len() as u64).to_be_bytes());
        hash.update(&self.key);
        hash.update(b"rp-spam administrator claim");
        hash.update([0]);
        hash.update(digest);
        for (kind, key) in named {
            hash.update((kind.len() as u64).to_be_bytes());
            hash.update(kind.as_bytes());
            hash.update((key.len() as u64).to_be_bytes());
            hash.update(key);
        }
        hash.finalize().to_vec()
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

/// `(org, the organization's copy reference, the presenting network's key
/// hash or empty)`: one entry per presentation network, so a copy's
/// network counts once per network that presented it.
type DeliveryKey = (String, Vec<u8>, Vec<u8>);

/// The first presentation of a copy to an organization: its keys
/// `(kind, key hash)`.
type Delivered = First<Vec<(String, Vec<u8>)>>;

/// What the reputation analyzer reads and records through.
///
/// A delivered copy (one sender's presentation of one message,
/// [`reputation::copy_id`]) is buffered by organization and keyed copy id,
/// and counted once by the store however often it is presented (a sending
/// server retrying after a temporary failure, another node, a batch sent
/// again): the store records the delivery and adds to the counters in one
/// statement, only for deliveries it did not have. Other senders' copies of
/// the same text are other deliveries, each counted for its own sender.
pub struct ReputationSource {
    store: Arc<dyn Store>,
    hasher: Arc<SpamHasher>,
    deliveries: Arc<Writer<DeliveryKey, Delivered>>,
    /// The half-life of the latest sighting's settings, in seconds (`f64`
    /// bits): what the counters decay by when the batch is written.
    half_life: Arc<AtomicU64>,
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
        let half_life = Arc::new(AtomicU64::new(
            reputation::half_life_secs(Settings::default().reputation.half_life_days).to_bits(),
        ));
        let sink_store = store.clone();
        let sink_half_life = half_life.clone();
        let deliveries = Writer::new(
            "reputation",
            config,
            node_nonce(),
            Box::new(move |_id, entries: Arc<Vec<(DeliveryKey, Delivered)>>| {
                let store = sink_store.clone();
                let lives = HalfLives {
                    long: f64::from_bits(sink_half_life.load(Ordering::Relaxed)),
                    short: reputation::half_life_secs(SHORT_HALF_LIFE_DAYS),
                };
                Box::pin(async move {
                    let rows: Vec<DeliveryRecord> = entries
                        .iter()
                        .flat_map(|((org, digest, _), delivered)| {
                            delivered.value.iter().map(|(kind, key)| DeliveryRecord {
                                org: org.clone(),
                                copy: digest.clone(),
                                kind: kind.clone(),
                                key: key.clone(),
                                at: delivered.at,
                            })
                        })
                        .collect();
                    store
                        .spam()
                        .apply_deliveries(&rows, lives)
                        .await
                        .map(|_| true)
                        .map_err(|e| e.to_string())
                })
            }),
        );
        Arc::new(Self {
            store,
            hasher,
            deliveries: Arc::new(deliveries),
            half_life,
        })
    }

    /// Writes buffered deliveries as they fall due, forever.
    pub async fn run(self: Arc<Self>) {
        self.deliveries.clone().run().await;
    }

    /// Writes everything still buffered, within `limit` (a clean stop).
    pub async fn shutdown(&self, limit: Duration) {
        self.deliveries.shutdown(limit).await;
    }

    /// Presentations accepted, written and dropped.
    pub fn stats(&self) -> rp_spam::buffer::Stats {
        self.deliveries.stats()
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

    fn stamp(
        &self,
        copy: &[u8; 32],
        network: Option<&Key>,
        org: &str,
        digest: &[u8; 32],
    ) -> Option<String> {
        Some(self.hasher.stamp(copy, network, org, digest))
    }

    fn sighting(&self, sighting: Sighting) {
        self.half_life.store(
            reputation::half_life_secs(sighting.half_life_days).to_bits(),
            Ordering::Relaxed,
        );
        let mut keys: Vec<(String, Vec<u8>)> = sighting
            .keys
            .iter()
            .map(|key| (key.kind.as_str().to_owned(), self.hasher.key(key)))
            .collect();
        keys.sort();
        let network = keys
            .iter()
            .find(|(kind, _)| kind == KeyKind::Ip.as_str())
            .map(|(_, key)| key.clone())
            .unwrap_or_default();
        for org in &sighting.orgs {
            let reference = self.hasher.reference(&sighting.copy, org).to_vec();
            self.deliveries.record(
                (org.clone(), reference, network.clone()),
                First::new(sighting.at, keys.clone()),
            );
        }
    }
}

/// The reputation keys a stored message may be judged by, from our own
/// `Authentication-Results` field ([`our_results`]): the From address and
/// domain only when the analyzer's own function finds the From domain
/// authenticated (`rp_spam::engine::authenticated_domain`, rule 9), and
/// the client's network.
pub fn message_keys(raw: &[u8], view: &rp_spam::MessageView, hostname: &str) -> Vec<Key> {
    let Some((auth, ip)) = our_results(raw, hostname) else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    let author = view
        .author()
        .and_then(|a| a.address.as_deref())
        .filter(|a| a.contains('@'))
        .map(rp_core::normalize_address);
    if let (Some(address), Some(domain)) =
        (&author, rp_spam::engine::authenticated_domain(&auth, view))
    {
        keys.push(Key::address(address));
        keys.push(Key::domain(&domain));
    }
    if let Some(ip) = ip {
        keys.push(Key::ip(ip));
    }
    keys
}

/// An administrator's claim key of the copy a stored message is (rule
/// 3): a function of the message alone, the same whichever path supplies
/// the keys counted. The digest and the sender [`message_keys`] names.
pub fn admin_claim(
    hasher: &SpamHasher,
    raw: &[u8],
    view: &rp_spam::MessageView,
    hostname: &str,
) -> Vec<u8> {
    let sender: Vec<_> = message_keys(raw, view, hostname)
        .iter()
        .map(|k| (k.kind.as_str().to_owned(), hasher.key(k)))
        .collect();
    hasher.claim_of(&view.digest, &sender)
}

/// The authentication results and client address our own
/// `Authentication-Results` field records: the first one with our
/// `hostname` as authserv-id (inbound SMTP removes forged ones and writes
/// it with `rp_antispam::authentication_results`, which this reads back).
/// `None` without one.
pub fn our_results(
    raw: &[u8],
    hostname: &str,
) -> Option<(rp_antispam::AuthResults, Option<IpAddr>)> {
    use rp_antispam::{Dkim, Outcome};
    let value = rp_mime::header_values(raw, "Authentication-Results")
        .into_iter()
        .find(|value| authserv_id(value).is_some_and(|id| same_host(&id, hostname)))?;
    let outcome = |text: &str| match text.to_ascii_lowercase().as_str() {
        "pass" => Outcome::Pass,
        "fail" => Outcome::Fail,
        "softfail" => Outcome::SoftFail,
        "neutral" => Outcome::Neutral,
        "none" => Outcome::None,
        "temperror" => Outcome::TempError,
        _ => Outcome::PermError,
    };
    let domain_of = |identity: &str| {
        identity
            .rsplit_once('@')
            .map_or(identity, |(_, domain)| domain)
            .to_owned()
    };
    let mut auth = rp_antispam::AuthResults::temp_error();
    auth.dkim.clear();
    auth.spf.result = Outcome::None;
    auth.dmarc.result = Outcome::None;
    auth.iprev = Outcome::None;
    let mut ip = None;
    // Only `rp_antispam::authentication_results` writes it: its one
    // comment, `(p=…)`, is a token no property is read from.
    for part in value.split(';').skip(1) {
        let mut tokens = part.split_whitespace();
        let Some((method, result)) = tokens.next().and_then(|t| t.split_once('=')) else {
            continue;
        };
        let props: Vec<(&str, &str)> = tokens.filter_map(|t| t.split_once('=')).collect();
        let prop = |name: &str| {
            props
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| *value)
        };
        match method.to_ascii_lowercase().as_str() {
            "spf" => {
                auth.spf.result = outcome(result);
                auth.spf.domain = prop("smtp.mailfrom")
                    .or_else(|| prop("smtp.helo"))
                    .map(domain_of)
                    .unwrap_or_default();
            }
            "dkim" => auth.dkim.push(Dkim {
                result: outcome(result),
                domain: prop("header.d").unwrap_or_default().to_owned(),
                selector: prop("header.s").unwrap_or_default().to_owned(),
            }),
            "dmarc" => {
                auth.dmarc.result = outcome(result);
                auth.dmarc.domain = prop("header.from").unwrap_or_default().to_owned();
            }
            "arc" => auth.arc = outcome(result),
            "iprev" => {
                auth.iprev = outcome(result);
                ip = prop("policy.iprev").and_then(|v| v.parse().ok());
            }
            _ => {}
        }
    }
    // `dkim=none` says the message was unsigned: no entry.
    auth.dkim
        .retain(|d| d.result != Outcome::None || !d.domain.is_empty());
    Some((auth, ip))
}

/// The copy reference and presenting network that the stored message's
/// `X-Spam-Copy` fields name for the organization `org` (rule 2): exactly
/// one verifying field, in this very message (its digest). Inbound SMTP
/// writes one; several that verify (even the same one twice) were put
/// there by someone else.
pub fn reported_copy(
    hasher: &SpamHasher,
    view: &rp_spam::MessageView,
    org: &str,
) -> Option<([u8; token::PART_BYTES], [u8; token::PART_BYTES])> {
    let name = reputation::COPY_FIELD.to_ascii_lowercase();
    let verified: Vec<_> = view
        .fields
        .iter()
        .filter(|f| f.name == name)
        .filter_map(|f| hasher.verify(&f.value, org, &view.digest))
        .collect();
    match verified.as_slice() {
        [one] => Some(*one),
        _ => None,
    }
}

/// The message without the `X-Spam-*` and `X-Rspamd-*` header fields a
/// sender wrote: local delivery calls it, as inbound SMTP does (rule 2).
pub fn strip_spam_fields(raw: &[u8]) -> Vec<u8> {
    rp_spam::headers::strip_incoming(raw).0
}

fn authserv_id(value: &str) -> Option<String> {
    let first = value.split(';').next()?.split_whitespace().next()?;
    Some(first.trim_matches('"').to_owned())
}

fn same_host(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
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
        // Rules 1 and 2: the keys the copy named for the mailbox's
        // organization had when that presentation was delivered there.
        let copy = event
            .org
            .and_then(|org| Some((org, reported_copy(&self.hasher, event.view, org)?)));
        let delivered = match copy {
            Some((mailbox_org, (reference, network))) => self
                .store
                .spam()
                .delivery_keys(mailbox_org, &reference)
                .await?
                .map(|keys| {
                    // The address and domain of the copy, and the network
                    // that presented this stored copy, not another.
                    keys.into_iter()
                        .filter(|(kind, key)| {
                            kind != KeyKind::Ip.as_str()
                                || self.hasher.network(Some(key), mailbox_org) == network
                        })
                        .collect::<Vec<_>>()
                })
                .map(|keys| (reference, keys)),
            None => None,
        };
        // The claim key (rule 3, `decide_claim` rule 4): a user's is the
        // organization's reference to the copy, so one reporter reports one
        // copy once whatever message carries it; an administrator's is a
        // function of the message alone ([`admin_claim`]), whichever path
        // supplies the keys counted.
        let (claim, hashed): (Vec<u8>, Vec<(String, Vec<u8>)>) = match delivered {
            Some((reference, keys)) if !event.source.is_admin() => (reference.to_vec(), keys),
            Some((_, keys)) => (self.admin_claim(event), keys),
            // Rule 4.
            None if event.source.is_admin() => (
                self.admin_claim(event),
                message_keys(event.raw, event.view, &self.hostname)
                    .iter()
                    .map(|k| (k.kind.as_str().to_owned(), self.hasher.key(k)))
                    .collect(),
            ),
            None => return Ok(None),
        };
        if hashed.is_empty() {
            return Ok(None);
        }
        let report = SpamReport {
            reporter,
            digest: claim,
            org,
            label: event.label.as_str().to_owned(),
            // When the label was given (queue rule 10).
            at: event.given.at,
            order: event.given.key().to_vec(),
        };
        let lives = half_lives(&self.engine.settings().0);
        Ok(self
            .store
            .spam()
            .report_reputation(&report, &hashed, lives)
            .await?)
    }
}

impl ReputationTrainer {
    fn admin_claim(&self, event: &Trained<'_>) -> Vec<u8> {
        admin_claim(&self.hasher, event.raw, event.view, &self.hostname)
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
/// and the deliveries and campaign sightings past the window in which a
/// message presented again counts once, and fingerprints not seen for
/// `campaign.ttlDays`. Safe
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

    /// Our field read back is what inbound SMTP wrote it from, as far as
    /// the analyzer's authentication reads it: the fallback and the
    /// delivery judge a message alike.
    #[test]
    fn our_results_read_back_what_inbound_smtp_wrote() {
        use rp_antispam::{AuthResults, Dkim, Origin, Outcome};
        let view = view("From: Bo <bo@partner.test>\r\nSubject: x\r\n\r\nhello\r\n");
        let dkim = |result, domain: &str| Dkim {
            result,
            domain: domain.into(),
            selector: "s1".into(),
        };
        let mut cases = Vec::new();
        for spf in [
            Outcome::Pass,
            Outcome::Fail,
            Outcome::None,
            Outcome::TempError,
        ] {
            for dmarc in [
                Outcome::Pass,
                Outcome::Fail,
                Outcome::None,
                Outcome::PermError,
            ] {
                for (dkims, mail_from) in [
                    (vec![], "bounce@mail.partner.test"),
                    (vec![dkim(Outcome::Pass, "partner.test")], "x@other.test"),
                    (
                        vec![
                            dkim(Outcome::Fail, "partner.test"),
                            dkim(Outcome::Pass, "news.partner.test"),
                        ],
                        "",
                    ),
                    (vec![dkim(Outcome::TempError, "")], "bo@partner.test"),
                ] {
                    let mut auth = AuthResults::temp_error();
                    auth.spf.result = spf;
                    auth.spf.domain = if mail_from.is_empty() {
                        "mta.partner.test".into()
                    } else {
                        mail_from.rsplit_once('@').unwrap().1.into()
                    };
                    auth.dkim = dkims;
                    auth.dmarc.result = dmarc;
                    auth.dmarc.domain = "partner.test".into();
                    cases.push((auth, mail_from));
                }
            }
        }
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        for (auth, mail_from) in cases {
            let origin = Origin {
                ip,
                helo: "mta.partner.test",
                mail_from,
            };
            let field = rp_antispam::authentication_results(HOST, &origin, &auth);
            let raw = format!("{field}From: Bo <bo@partner.test>\r\n\r\nhello\r\n");
            let (read, read_ip) = our_results(raw.as_bytes(), HOST).unwrap();
            assert_eq!(read_ip, Some(ip));
            assert_eq!(
                rp_spam::engine::authenticated_domain(&read, &view),
                rp_spam::engine::authenticated_domain(&auth, &view),
                "{field}"
            );
            assert_eq!(
                (read.spf.result, &read.spf.domain),
                (auth.spf.result, &auth.spf.domain)
            );
            assert_eq!(
                (read.dmarc.result, &read.dmarc.domain),
                (auth.dmarc.result, &auth.dmarc.domain)
            );
            let pairs = |a: &AuthResults| -> Vec<_> {
                a.dkim
                    .iter()
                    .map(|d| (d.result, d.domain.clone()))
                    .collect()
            };
            assert_eq!(pairs(&read), pairs(&auth), "{field}");
        }
    }

    /// An administrator's claim does not depend on the order or repeats of
    /// the keys it is given.
    #[test]
    fn a_claim_ignores_the_order_and_repeats_of_its_keys() {
        let hasher = SpamHasher::with_key(vec![3; 16]);
        let digest = [7; 32];
        let a = ("address".to_owned(), vec![1]);
        let d = ("domain".to_owned(), vec![2]);
        let n = ("ip".to_owned(), vec![3]);
        let one = hasher.claim_of(&digest, &[a.clone(), d.clone(), n.clone()]);
        assert_eq!(
            one,
            hasher.claim_of(&digest, &[n.clone(), d.clone(), a.clone()])
        );
        assert_eq!(
            one,
            hasher.claim_of(&digest, &[d.clone(), a.clone(), d.clone(), a.clone()])
        );
        assert_ne!(one, hasher.claim_of(&digest, std::slice::from_ref(&a)));
        assert_ne!(one, hasher.claim_of(&[8; 32], &[a, d]));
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
            given: rp_spam::Given::secs(crate::unix_now()),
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
