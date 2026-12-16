//! The decisions about model versions, without I/O: which version a node
//! uses, when a training stores and activates its model, and what an
//! administrator may activate. The store, the clock and the blocking pool
//! come in through [`Port`] and [`Lease`], so the model test can answer
//! them in any order.
//!
//! Rules:
//!
//! 1. At most one version is active, in the database; an activation and
//!    the revision bump that makes nodes reload are one transaction.
//! 2. A node uses the active version or none. After a reload that read the
//!    active version once nothing changed it any more, the node holds that
//!    version, or none when there is no active version or it cannot be
//!    used (corrupt, another feature extractor). A reload that fails
//!    leaves the node as it was.
//! 3. Reloads on one node never overlap, and each reads the active version
//!    only once it runs, so a slow reload never installs what a later one
//!    already replaced.
//! 4. A node installs only what strict loading accepts (size, checksum,
//!    format, dimension bits, feature extractor, and features hashed with
//!    this installation's key).
//! 5. A training activates its model only if the activation it read
//!    before it trained, and compared against, is still the current one:
//!    any activation that landed in between wins, an administrator's or
//!    another training's, even one that went away and back to the same
//!    version. And only if its model is not worse on the same validation
//!    split, or there was no usable active version.
//! 6. A training stores and activates nothing once its job is no longer
//!    its own: the store refuses its writes when the job is not running
//!    for this worker at the moment it acts (cancelled or taken over), and
//!    the training stops at the first lease renewal that says no.
//! 7. A training below `ml.minSamples` per class loads nothing and stores
//!    nothing, and one that could load fewer than that (memory bound,
//!    unreadable samples) stores nothing.
//! 8. An administrator activates only a version that loads and whose
//!    dimension bits are the settings' (409 otherwise), and the node that
//!    did it uses it when the call returns, unless another activation came
//!    after.
//! 9. Every store call has a time limit (the port's); a flow that runs out
//!    of time is dropped, which cancels everything it has not done yet.

use rp_spam::engine::BoxFuture;
use rp_spam::features::FeatureKey;
use rp_spam::metrics::Metrics;
use rp_spam::ml::{Evaluation, LogisticModel, MlAnalyzer, Model, Sample, TrainConfig, TrainError};
use rp_spam::{Label, features};
use rp_store::spam::{Activation, ActiveGuard, CorpusCounts, CorpusSample, JobFence, ModelRecord};
use std::fmt;
use std::sync::Arc;

/// A store call that did not answer: an error, a lost answer, a timeout.
/// Never a fact about the state; the flow stops and is tried again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortError(pub String);

impl fmt::Display for PortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

pub type PortResult<T> = Result<T, PortError>;

/// What a node needs to know of a stored version to decide about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub id: String,
    pub version: i64,
    pub bits: i64,
    /// The feature extractor and key it was trained with.
    pub feature_space: i64,
    /// The number of its activation, when it is active.
    pub activation: Option<i64>,
}

impl From<&ModelRecord> for Head {
    fn from(record: &ModelRecord) -> Self {
        Self {
            id: record.id.clone(),
            version: record.version,
            bits: record.dimension_bits,
            feature_space: record.feature_space,
            activation: record.activation,
        }
    }
}

pub struct FitRequest {
    pub samples: Vec<Sample>,
    /// The active version, to be judged on the same validation split.
    pub active: Option<Arc<LogisticModel>>,
    pub config: TrainConfig,
    /// What the samples' features are hashed with.
    pub key: FeatureKey,
}

/// A trained model and how it and the active one did on its split.
#[derive(Clone, Debug)]
pub struct Fit {
    pub model: LogisticModel,
    pub validation: Evaluation,
    pub active_validation: Option<Evaluation>,
    pub training_samples: u64,
    pub validation_samples: u64,
    pub epochs: u32,
    pub best_epoch: u32,
}

/// A version to store; the port gives it an id and a time.
pub struct NewVersion {
    pub bits: i64,
    pub weights: Vec<u8>,
    pub metrics: String,
    pub samples: i64,
    pub created_by: String,
}

/// The store, the clock and the blocking pool, as the flows see them.
pub trait Port: Send + Sync {
    fn active(&self) -> BoxFuture<'_, PortResult<Option<Head>>>;
    fn head<'a>(&'a self, id: &'a str) -> BoxFuture<'a, PortResult<Option<Head>>>;
    fn weights<'a>(&'a self, id: &'a str) -> BoxFuture<'a, PortResult<Option<Vec<u8>>>>;
    /// The installation's feature key (rule 4); counts and pages are of
    /// samples hashed with it.
    fn key(&self) -> BoxFuture<'_, PortResult<FeatureKey>>;
    fn counts(&self) -> BoxFuture<'_, PortResult<CorpusCounts>>;
    /// Newest first, after the cursor.
    fn page(
        &self,
        label: Label,
        after: Option<(i64, Vec<u8>)>,
        limit: i64,
    ) -> BoxFuture<'_, PortResult<Vec<CorpusSample>>>;
    /// Trains on the blocking pool.
    fn fit(&self, request: FitRequest) -> BoxFuture<'_, PortResult<Result<Fit, TrainError>>>;
    /// `None` when the fence refused it (rule 6).
    fn insert(
        &self,
        version: NewVersion,
        fence: Option<JobFence>,
    ) -> BoxFuture<'_, PortResult<Option<Head>>>;
    fn activate<'a>(
        &'a self,
        id: &'a str,
        guard: ActiveGuard,
        fence: Option<JobFence>,
    ) -> BoxFuture<'a, PortResult<Activation>>;
}

/// The lease of the job a training runs for.
pub trait Lease: Send + Sync {
    /// Records progress and extends the lease; `false` when the job is no
    /// longer this worker's (taken over or cancelled).
    fn renew<'a>(&'a self, progress: &'a str) -> BoxFuture<'a, PortResult<bool>>;
    /// What the store checks the training's writes against.
    fn fence(&self) -> JobFence;
}

/// What a reload did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reloaded {
    /// The node already had what is active (or knows it cannot use it).
    Unchanged,
    Installed(i64),
    /// The node uses no model now, and why.
    Cleared(String),
}

/// One node's model: the analyzer it feeds and the lock that keeps its
/// reloads apart (rule 3).
pub struct Node {
    analyzer: Arc<MlAnalyzer>,
    metrics: Arc<Metrics>,
    /// The version last refused, so a broken active version is not loaded
    /// again on every poll.
    reload: tokio::sync::Mutex<Option<i64>>,
}

impl Node {
    pub fn new(analyzer: Arc<MlAnalyzer>, metrics: Arc<Metrics>) -> Self {
        Self {
            analyzer,
            metrics,
            reload: tokio::sync::Mutex::new(None),
        }
    }

    pub fn analyzer(&self) -> &Arc<MlAnalyzer> {
        &self.analyzer
    }

    fn install(&self, model: Option<Arc<dyn Model>>) {
        self.metrics
            .model_version(model.as_ref().map_or(0, |m| m.version()));
        self.analyzer.set_model(model);
    }

    /// Makes the node use the active version (rules 2-4).
    pub async fn reload(&self, port: &dyn Port) -> PortResult<Reloaded> {
        let mut refused = self.reload.lock().await;
        // Read only now that no other reload of this node runs (rule 3).
        let Some(head) = port.active().await? else {
            if self.analyzer.model().is_some() {
                self.install(None);
                return Ok(Reloaded::Cleared("no version is active".into()));
            }
            return Ok(Reloaded::Unchanged);
        };
        if self.analyzer.version() == Some(head.version) {
            return Ok(Reloaded::Unchanged);
        }
        if *refused == Some(head.version) {
            return Ok(Reloaded::Unchanged);
        }
        let Some(bytes) = port.weights(&head.id).await? else {
            // Replaced and deleted since; the next reload sees what is
            // active now.
            return Err(PortError(format!("version {} vanished", head.version)));
        };
        let key = port.key().await?;
        match LogisticModel::from_bytes(&bytes, head.version, &key) {
            Ok(model) => {
                *refused = None;
                self.install(Some(Arc::new(model)));
                Ok(Reloaded::Installed(head.version))
            }
            Err(error) => {
                *refused = Some(head.version);
                self.install(None);
                Ok(Reloaded::Cleared(format!(
                    "version {} cannot be used: {error}",
                    head.version
                )))
            }
        }
    }
}

/// Why an administrator's activation was refused (rule 8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    NotFound,
    DimensionBits { model: i64, settings: u8 },
    Unusable(String),
}

/// An administrator's activation: roll back or forward to `id`, then
/// reload this node.
pub async fn activate(
    node: &Node,
    port: &dyn Port,
    id: &str,
    settings_bits: u8,
) -> PortResult<Result<Reloaded, Refusal>> {
    let Some(head) = port.head(id).await? else {
        return Ok(Err(Refusal::NotFound));
    };
    if head.bits != i64::from(settings_bits) {
        return Ok(Err(Refusal::DimensionBits {
            model: head.bits,
            settings: settings_bits,
        }));
    }
    let Some(bytes) = port.weights(id).await? else {
        return Ok(Err(Refusal::NotFound));
    };
    let key = port.key().await?;
    if let Err(error) = LogisticModel::from_bytes(&bytes, head.version, &key) {
        return Ok(Err(Refusal::Unusable(error.to_string())));
    }
    match port.activate(id, ActiveGuard::Any, None).await? {
        Activation::Activated => {}
        Activation::NotFound => return Ok(Err(Refusal::NotFound)),
        Activation::Changed { .. } | Activation::Fenced => {
            return Err(PortError("an unguarded activation was refused".into()));
        }
    }
    Ok(Ok(node.reload(port).await?))
}

/// Whether a new model may replace the active one.
#[derive(Clone, Debug, PartialEq)]
pub struct Judgement {
    pub activate: bool,
    pub reason: String,
}

/// How much worse the validation log loss may be (relative) and the false
/// positive rate (absolute) before a new model counts as worse.
pub const LOSS_TOLERANCE: f64 = 0.02;
pub const FPR_TOLERANCE: f64 = 0.005;

/// Rule 5's comparison, on the same validation split.
pub fn judge(new: &Evaluation, active: Option<&Evaluation>) -> Judgement {
    let Some(active) = active else {
        return Judgement {
            activate: true,
            reason: "there was no usable active version".into(),
        };
    };
    if new.log_loss > active.log_loss * (1.0 + LOSS_TOLERANCE) + 1e-12 {
        return Judgement {
            activate: false,
            reason: format!(
                "its validation log loss {:.4} is worse than the active version's {:.4}",
                new.log_loss, active.log_loss
            ),
        };
    }
    if new.false_positive_rate > active.false_positive_rate + FPR_TOLERANCE {
        return Judgement {
            activate: false,
            reason: format!(
                "its false positive rate {:.4} is worse than the active version's {:.4}",
                new.false_positive_rate, active.false_positive_rate
            ),
        };
    }
    Judgement {
        activate: true,
        reason: "it is not worse than the active version on the same validation split".into(),
    }
}

pub struct TrainOptions {
    pub config: TrainConfig,
    /// Newest samples loaded per class (`ml.maxCorpus`).
    pub max_per_class: u64,
    /// Bytes of features loaded in all, half per class.
    pub budget_bytes: usize,
    pub page: i64,
    pub created_by: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TrainReport {
    pub id: String,
    pub version: i64,
    pub activated: bool,
    /// Why it was or was not activated.
    pub reason: String,
    pub validation: Evaluation,
    pub active_validation: Option<Evaluation>,
    /// The version it was compared against.
    pub compared_with: Option<i64>,
    pub samples: u64,
    /// The corpus held more than the memory budget let it load.
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum TrainFailure {
    NotEnoughSamples {
        spam: i64,
        ham: i64,
        min: u64,
    },
    /// The corpus has enough samples but fewer could be loaded.
    NotEnoughLoaded {
        spam: u64,
        ham: u64,
        min: u64,
    },
    /// The job is no longer this worker's (rule 6).
    Stale,
    Train(TrainError),
    Port(PortError),
}

impl From<PortError> for TrainFailure {
    fn from(error: PortError) -> Self {
        TrainFailure::Port(error)
    }
}

impl fmt::Display for TrainFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrainFailure::NotEnoughSamples { spam, ham, min } => write!(
                f,
                "not enough samples: {spam} spam and {ham} ham, {min} of each needed"
            ),
            TrainFailure::NotEnoughLoaded { spam, ham, min } => write!(
                f,
                "only {spam} spam and {ham} ham samples could be loaded (memory bound or \
                 unreadable samples), {min} of each needed"
            ),
            TrainFailure::Stale => write!(f, "the job is no longer this worker's"),
            TrainFailure::Train(error) => write!(f, "{error}"),
            TrainFailure::Port(error) => write!(f, "{error}"),
        }
    }
}

async fn renew(lease: &dyn Lease, step: &str) -> Result<(), TrainFailure> {
    let progress = serde_json::json!({ "step": step }).to_string();
    if lease.renew(&progress).await? {
        Ok(())
    } else {
        Err(TrainFailure::Stale)
    }
}

/// Loads the newest samples of each class within the bounds; `true` when
/// it stopped at the memory budget.
async fn load(
    port: &dyn Port,
    lease: &dyn Lease,
    options: &TrainOptions,
) -> Result<(Vec<Sample>, bool), TrainFailure> {
    let mut samples = Vec::new();
    let mut truncated = false;
    let budget = options.budget_bytes / 2;
    for label in [Label::Spam, Label::Ham] {
        let mut used = 0usize;
        let mut count = 0u64;
        let mut after: Option<(i64, Vec<u8>)> = None;
        let mut pages = 0u32;
        'pages: loop {
            let page = port.page(label, after.clone(), options.page).await?;
            pages += 1;
            if pages.is_multiple_of(16) {
                renew(lease, "loading").await?;
            }
            let Some(last) = page.last() else {
                break;
            };
            after = Some((last.created_at, last.digest.clone()));
            let last_page = (page.len() as i64) < options.page;
            for stored in page {
                if count >= options.max_per_class {
                    break 'pages;
                }
                let Some(features) = features::Features::from_bytes(&stored.features) else {
                    continue;
                };
                let size = features.len() * 8 + 64;
                if used + size > budget {
                    truncated = true;
                    break 'pages;
                }
                used += size;
                count += 1;
                samples.push(Sample {
                    key: Sample::key_of(&stored.digest),
                    spam: label == Label::Spam,
                    features,
                });
            }
            if last_page {
                break;
            }
        }
    }
    Ok((samples, truncated))
}

/// One training (rules 5-7).
pub async fn train(
    port: &dyn Port,
    lease: &dyn Lease,
    options: &TrainOptions,
) -> Result<TrainReport, TrainFailure> {
    let min = options.config.min_samples;
    let counts = port.counts().await?;
    if counts.spam < min as i64 || counts.ham < min as i64 {
        return Err(TrainFailure::NotEnoughSamples {
            spam: counts.spam,
            ham: counts.ham,
            min,
        });
    }
    let key = port.key().await?;
    // What this training competes with, read before it trains (rule 5).
    let snapshot = port.active().await?;
    let active_model = match &snapshot {
        Some(head) => {
            let Some(bytes) = port.weights(&head.id).await? else {
                // Replaced and deleted since: start again later.
                return Err(TrainFailure::Port(PortError(format!(
                    "version {} vanished",
                    head.version
                ))));
            };
            // A version that does not load is no competition.
            LogisticModel::from_bytes(&bytes, head.version, &key)
                .ok()
                .map(Arc::new)
        }
        None => None,
    };
    renew(lease, "loading").await?;
    let (samples, truncated) = load(port, lease, options).await?;
    let sample_count = samples.len() as u64;
    let loaded_spam = samples.iter().filter(|s| s.spam).count() as u64;
    let loaded_ham = sample_count - loaded_spam;
    if loaded_spam < min || loaded_ham < min {
        return Err(TrainFailure::NotEnoughLoaded {
            spam: loaded_spam,
            ham: loaded_ham,
            min,
        });
    }
    renew(lease, "training").await?;
    let fit = port
        .fit(FitRequest {
            samples,
            active: active_model.clone(),
            config: options.config.clone(),
            key,
        })
        .await?
        .map_err(TrainFailure::Train)?;
    let judgement = judge(&fit.validation, fit.active_validation.as_ref());
    let compared_with = active_model.as_ref().map(|m| m.version());
    let metrics = serde_json::json!({
        "validation": fit.validation,
        "activeValidation": fit.active_validation,
        "comparedWith": compared_with,
        "trainingSamples": fit.training_samples,
        "validationSamples": fit.validation_samples,
        "epochs": fit.epochs,
        "bestEpoch": fit.best_epoch,
        "truncated": truncated,
        "judgement": { "activate": judgement.activate, "reason": judgement.reason },
    })
    .to_string();
    renew(lease, "storing").await?;
    let fence = lease.fence();
    let Some(head) = port
        .insert(
            NewVersion {
                bits: i64::from(fit.model.bits()),
                weights: fit.model.to_bytes(),
                metrics,
                samples: sample_count as i64,
                created_by: options.created_by.clone(),
            },
            Some(fence.clone()),
        )
        .await?
    else {
        return Err(TrainFailure::Stale);
    };
    let mut report = TrainReport {
        id: head.id.clone(),
        version: head.version,
        activated: false,
        reason: judgement.reason.clone(),
        validation: fit.validation.clone(),
        active_validation: fit.active_validation.clone(),
        compared_with,
        samples: sample_count,
        truncated,
    };
    if !judgement.activate {
        return Ok(report);
    }
    renew(lease, "activating").await?;
    // The activation it read, not just the version: one that went away and
    // back is a change too (rule 5).
    let guard = ActiveGuard::Expect(snapshot.and_then(|h| h.activation));
    match port.activate(&head.id, guard, Some(fence)).await? {
        Activation::Activated => report.activated = true,
        Activation::Fenced => return Err(TrainFailure::Stale),
        Activation::Changed { .. } => {
            report.reason =
                "another version was activated while it trained; it was kept inactive".into();
        }
        Activation::NotFound => {
            report.reason = "the new version was deleted before it could be activated".into();
        }
    }
    Ok(report)
}

/// Whether the scheduler should queue a training: retraining is on, the
/// last attempt (the newest version, or the newest training that ended,
/// failed ones included) is `retrain_hours` old, samples arrived since,
/// there are enough of them and no training is queued or running.
pub fn due(
    now: i64,
    retrain_hours: u64,
    last_attempt_at: Option<i64>,
    counts: &CorpusCounts,
    min_samples: u64,
    pending: bool,
) -> bool {
    if retrain_hours == 0 || pending {
        return false;
    }
    if counts.spam < min_samples as i64 || counts.ham < min_samples as i64 {
        return false;
    }
    let Some(newest) = counts.newest else {
        return false;
    };
    match last_attempt_at {
        None => true,
        Some(at) => {
            let period = i64::try_from(retrain_hours.saturating_mul(3600)).unwrap_or(i64::MAX);
            now.saturating_sub(at) >= period && newest > at
        }
    }
}
