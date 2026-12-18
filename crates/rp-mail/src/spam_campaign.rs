//! Campaign fingerprints over the store (docs/spam-engine.md 5
//! "campaign", 8, 9): the data source the analyzer reads and buffers
//! sightings through, the training listener that applies spam and ham
//! reports to a message's fingerprint, and the console's list.
//!
//! Wiring (the server's start):
//!
//! ```ignore
//! let campaigns = CampaignSource::new(store.clone()).await?;
//! tokio::spawn(campaigns.clone().run());
//! analyzers.push(Arc::new(CampaignAnalyzer::new(campaigns.clone())));
//! listeners.push(Arc::new(CampaignTrainer::new(store.clone(), engine.clone())));
//! // on shutdown, with at least WRITE_TIMEOUT to spare:
//! // campaigns.shutdown(Duration::from_secs(6)).await
//! ```

use crate::spam_reputation::{SpamHasher, reporter};
use crate::spam_writer::{Writer, node_nonce};
use crate::{Mail, Result};
use rp_spam::buffer::{Config, First};
use rp_spam::campaign::{CampaignData, Candidate, Query, SKETCH, Sighting, sketch_estimate};
use rp_spam::engine::BoxFuture;
use rp_spam::feedback::{Trained, TrainingListener};
use rp_spam::{Engine, simhash};
use rp_store::Store;
pub use rp_store::spam::CampaignOrder;
use rp_store::spam::{
    FINGERPRINT_CANDIDATES, FingerprintRecord, ReportChange, SightingRecord, SpamReport,
};
use std::sync::Arc;

fn to_u32s(values: &[i64]) -> Vec<u32> {
    values
        .iter()
        .filter_map(|v| u32::try_from(*v).ok())
        .collect()
}

fn candidate(record: &FingerprintRecord) -> Candidate {
    let count = |v: i64| u64::try_from(v).unwrap_or(0);
    Candidate {
        hash: record.hash as u64,
        first_seen: record.first_seen,
        last_seen: record.last_seen,
        sightings: count(record.sightings),
        senders: to_u32s(&record.senders),
        burst_day: record.burst_day,
        burst: to_u32s(&record.burst),
        reports: record
            .reports
            .iter()
            .map(|(org, spam, ham)| (org.clone(), count(*spam), count(*ham)))
            .collect(),
        all_spam: count(record.all_spam),
        all_ham: count(record.all_ham),
    }
}

/// The first presentation of a message: `(fingerprint, sender hash,
/// authenticated)`.
type Seen = First<(u64, u32, bool)>;

/// What the campaign analyzer reads and records through. A delivered copy
/// (one sender's presentation of one message,
/// `rp_spam::reputation::copy_id`) is buffered by its keyed copy id and
/// counted once by the store however often it is presented (a retry after
/// a temporary failure, another node, a batch sent again); other senders'
/// copies of the same text are sightings of their own.
pub struct CampaignSource {
    store: Arc<dyn Store>,
    hasher: Arc<SpamHasher>,
    writer: Arc<Writer<Vec<u8>, Seen>>,
}

impl CampaignSource {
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
            "campaign",
            config,
            node_nonce(),
            Box::new(move |_id, entries: Arc<Vec<(Vec<u8>, Seen)>>| {
                let store = sink_store.clone();
                Box::pin(async move {
                    let rows: Vec<SightingRecord> = entries
                        .iter()
                        .map(|(digest, seen)| {
                            let (hash, sender, authenticated) = seen.value;
                            SightingRecord {
                                copy: digest.clone(),
                                hash: hash as i64,
                                sender: i64::from(sender),
                                authenticated,
                                at: seen.at,
                            }
                        })
                        .collect();
                    store
                        .spam()
                        .apply_sightings(&rows, SKETCH as i64)
                        .await
                        .map(|_| true)
                        .map_err(|e| e.to_string())
                })
            }),
        );
        Arc::new(Self {
            store,
            hasher,
            writer: Arc::new(writer),
        })
    }

    /// Writes buffered sightings as they fall due, forever.
    pub async fn run(self: Arc<Self>) {
        self.writer.clone().run().await;
    }

    /// Writes everything still buffered, within `limit` (a clean stop).
    pub async fn shutdown(&self, limit: std::time::Duration) {
        self.writer.shutdown(limit).await;
    }

    /// Sightings accepted, written and dropped.
    pub fn stats(&self) -> rp_spam::buffer::Stats {
        self.writer.stats()
    }
}

impl CampaignData for CampaignSource {
    fn candidates<'a>(
        &'a self,
        query: &'a Query,
    ) -> BoxFuture<'a, std::result::Result<Vec<Candidate>, String>> {
        Box::pin(async move {
            // The nearest first, as the store chooses for reports.
            let records = self
                .store
                .spam()
                .fingerprint_candidates(query.hash as i64, &query.orgs, FINGERPRINT_CANDIDATES)
                .await
                .map_err(|e| e.to_string())?;
            Ok(records.iter().map(candidate).collect())
        })
    }

    fn sighting(&self, sighting: Sighting) {
        let sender = self.hasher.sender(&sighting.sender);
        self.writer.record(
            self.hasher.copy(&sighting.copy),
            First::new(
                sighting.at,
                (sighting.target, sender, sighting.authenticated),
            ),
        );
    }
}

/// Applies spam and ham reports to the reported message's fingerprint.
pub struct CampaignTrainer {
    store: Arc<dyn Store>,
    engine: Arc<Engine>,
}

impl CampaignTrainer {
    pub fn new(store: Arc<dyn Store>, engine: Arc<Engine>) -> Self {
        Self { store, engine }
    }

    pub async fn train(&self, event: &Trained<'_>) -> Result<Option<ReportChange>> {
        let Some(fingerprint) = simhash::fingerprint(event.view) else {
            return Ok(None);
        };
        let Some((reporter, org)) = reporter(event) else {
            return Ok(None);
        };
        let report = SpamReport {
            reporter,
            digest: event.view.digest.to_vec(),
            org,
            label: event.label.as_str().to_owned(),
            // When the label was given (queue rule 10).
            at: event.given.at,
            order: event.given.key().to_vec(),
        };
        let max_distance = self.engine.settings().0.campaign.max_distance;
        Ok(self
            .store
            .spam()
            .report_fingerprint(&report, fingerprint.hash as i64, max_distance)
            .await?)
    }
}

impl TrainingListener for CampaignTrainer {
    fn name(&self) -> &'static str {
        rp_spam::catalog::CAMPAIGN
    }

    fn trained<'a>(
        &'a self,
        event: &'a Trained<'a>,
    ) -> BoxFuture<'a, std::result::Result<(), rp_spam::Untaken>> {
        Box::pin(async move {
            self.train(event)
                .await
                .map(|_| ())
                .map_err(|e| rp_spam::Untaken::Failed(e.to_string()))
        })
    }
}

/// One fingerprint as the console lists it: counts only, nothing of the
/// messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CampaignSummary {
    /// 16 hexadecimal digits.
    pub fingerprint: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub sightings: u64,
    /// Estimated distinct senders.
    pub senders: u64,
    /// Estimated distinct unauthenticated senders on `burst_day`.
    pub burst_senders: u64,
    /// Unix days, `None` without unauthenticated sightings.
    pub burst_day: Option<i64>,
    pub spam_reports: u64,
    pub ham_reports: u64,
}

impl Mail {
    /// The fingerprints with the most sightings or reports.
    pub async fn spam_campaigns(
        &self,
        order: CampaignOrder,
        limit: i64,
    ) -> Result<Vec<CampaignSummary>> {
        let records = self.store.spam().top_fingerprints(order, limit).await?;
        Ok(records
            .iter()
            .map(|record| {
                let c = candidate(record);
                CampaignSummary {
                    fingerprint: simhash::hex(c.hash),
                    first_seen: c.first_seen,
                    last_seen: c.last_seen,
                    sightings: c.sightings,
                    senders: sketch_estimate(&c.senders),
                    burst_senders: sketch_estimate(&c.burst),
                    burst_day: (c.burst_day > 0).then_some(c.burst_day),
                    spam_reports: c.all_spam,
                    ham_reports: c.all_ham,
                }
            })
            .collect())
    }
}
