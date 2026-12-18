//! The content filter's statistical model, as a service of this node
//! (docs/spam-engine.md 5 "ml", 8, 9): the corpus it learns from, its
//! training jobs, the scheduler that queues them, and the reload that puts
//! the active version into the `ml` analyzer.
//!
//! The decisions live in [`control`], whose rules say what holds across
//! nodes and interleavings; this module gives them the store, the clock
//! and the blocking pool.
//!
//! The integrator builds one [`Models`] per node with the engine and its
//! [`MlAnalyzer`], registers [`Models::corpus_listener`] with the feedback
//! worker, spawns [`Models::run_jobs`] and [`Models::run_scheduler`], and
//! calls [`Models::reload_model`] from the antispam sync loop on every
//! tick (it reads one row when nothing changed).

pub mod control;
#[cfg(test)]
mod model_tests;
#[cfg(test)]
mod tests;

use crate::{Mail, unix_now};
use control::{
    Fit, FitRequest, Head, Lease, NewVersion, Node, Port, PortError, PortResult, Refusal,
    TrainFailure, TrainOptions, TrainReport,
};
use rp_core::{AccountId, OrgId};
use rp_spam::engine::BoxFuture;
use rp_spam::features::{self, AuthFacts, CorpusKey, FeatureKey};
use rp_spam::ml::{MlAnalyzer, TrainConfig, TrainError, evaluate, train};
use rp_spam::{Engine, Label, Source, Trained, TrainingListener};
use rp_store::spam::{
    Activation, ActiveGuard, CorpusCounts, CorpusCursor, CorpusSample, JOB_DONE, JOB_FAILED,
    JOB_QUEUED, JOB_TRAIN_MODEL, JobFence, NewModel,
};
use rp_store::{SpamJobRecord, Store};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

pub use control::Reloaded;
pub use rp_store::spam::ModelRecord;

/// How long one store call may take.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a training may compute.
const FIT_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// How long a whole reload may take.
const RELOAD_TIMEOUT: Duration = Duration::from_secs(60);
/// A training job's lease, renewed at every step. Longer than
/// [`FIT_TIMEOUT`], since nothing renews it while the model is fitted.
const JOB_LEASE: Duration = Duration::from_secs(45 * 60);
/// How often the worker looks for queued trainings.
const JOB_POLL: Duration = Duration::from_secs(30);
/// How often the scheduler looks whether a training is due.
const SCHEDULE_POLL: Duration = Duration::from_secs(5 * 60);
/// The scheduled job lease that makes one node the scheduler.
const SCHEDULE_LEASE: &str = "spam-model-schedule";
/// Versions kept besides the active one.
const KEEP_VERSIONS: i64 = 10;
/// Feature bytes a training loads at most, half per class.
const TRAINING_BUDGET: usize = 256 * 1024 * 1024;
const PAGE: i64 = 500;

#[derive(Debug, Error)]
pub enum ModelError {
    #[error("not found")]
    NotFound,
    /// The version's dimension bits are not the settings' (409).
    #[error("the version has {model} dimension bits, the settings say {settings}")]
    DimensionBits { model: i64, settings: u8 },
    /// The version does not load (409).
    #[error("the version cannot be used: {0}")]
    Unusable(String),
    #[error("{0}")]
    Backend(String),
}

impl From<PortError> for ModelError {
    fn from(error: PortError) -> Self {
        ModelError::Backend(error.0)
    }
}

impl From<rp_store::StoreError> for ModelError {
    fn from(error: rp_store::StoreError) -> Self {
        ModelError::Backend(error.to_string())
    }
}

/// The versions and the corpus, for the console.
#[derive(Clone, Debug)]
pub struct ModelOverview {
    /// Newest first.
    pub versions: Vec<ModelRecord>,
    pub corpus: CorpusCounts,
    /// The version this node uses.
    pub installed: Option<i64>,
    pub min_samples: u64,
    pub dimension_bits: u8,
}

/// [`control::Port`] over the store.
struct StorePort {
    store: Arc<dyn Store>,
    key: Arc<KeySource>,
}

/// The feature key, derived once from the installation secret
/// (docs/spam-engine.md 5 "ml": the corpus and the weights hold keyed
/// hashes only).
struct KeySource {
    store: Arc<dyn Store>,
    keys: tokio::sync::OnceCell<(FeatureKey, CorpusKey)>,
}

impl KeySource {
    /// The feature key.
    async fn get(&self) -> PortResult<FeatureKey> {
        Ok(self.keys().await?.0)
    }

    /// The feature key and the corpus key.
    async fn keys(&self) -> PortResult<(FeatureKey, CorpusKey)> {
        let keys = self
            .keys
            .get_or_try_init(|| async {
                // Stored by whoever asks first; every node gets the same.
                let mut candidate = [0u8; rp_spam::tokenize::SECRET_LEN];
                getrandom::fill(&mut candidate)
                    .map_err(|e| PortError(format!("no random numbers: {e}")))?;
                let secret =
                    timed(CALL_TIMEOUT, self.store.spam().spam_token_key(&candidate)).await?;
                Ok::<_, PortError>((
                    FeatureKey::from_secret(&secret),
                    CorpusKey::from_secret(&secret),
                ))
            })
            .await?;
        Ok(keys.clone())
    }
}

async fn timed<T>(
    limit: Duration,
    call: impl Future<Output = rp_store::Result<T>>,
) -> PortResult<T> {
    match tokio::time::timeout(limit, call).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(PortError(error.to_string())),
        Err(_) => Err(PortError("the store did not answer in time".into())),
    }
}

impl Port for StorePort {
    fn active(&self) -> BoxFuture<'_, PortResult<Option<Head>>> {
        Box::pin(async move {
            let record = timed(CALL_TIMEOUT, self.store.spam().active_model()).await?;
            Ok(record.as_ref().map(Head::from))
        })
    }

    fn head<'a>(&'a self, id: &'a str) -> BoxFuture<'a, PortResult<Option<Head>>> {
        Box::pin(async move {
            let record = timed(CALL_TIMEOUT, self.store.spam().model(id)).await?;
            Ok(record.as_ref().map(Head::from))
        })
    }

    fn weights<'a>(&'a self, id: &'a str) -> BoxFuture<'a, PortResult<Option<Vec<u8>>>> {
        Box::pin(timed(CALL_TIMEOUT, self.store.spam().model_weights(id)))
    }

    fn key(&self) -> BoxFuture<'_, PortResult<FeatureKey>> {
        Box::pin(self.key.get())
    }

    fn counts(&self) -> BoxFuture<'_, PortResult<CorpusCounts>> {
        Box::pin(async move {
            let space = self.key.get().await?.space();
            timed(CALL_TIMEOUT, self.store.spam().corpus_counts(space)).await
        })
    }

    fn page(
        &self,
        label: Label,
        after: Option<CorpusCursor>,
        limit: i64,
    ) -> BoxFuture<'_, PortResult<Vec<CorpusSample>>> {
        Box::pin(async move {
            timed(
                CALL_TIMEOUT,
                self.store.spam().corpus_page(
                    label.as_str(),
                    self.key.get().await?.space(),
                    after,
                    limit,
                ),
            )
            .await
        })
    }

    fn fit(&self, request: FitRequest) -> BoxFuture<'_, PortResult<Result<Fit, TrainError>>> {
        Box::pin(async move {
            let task = tokio::task::spawn_blocking(move || fit(request));
            match tokio::time::timeout(FIT_TIMEOUT, task).await {
                Ok(Ok(result)) => Ok(result),
                Ok(Err(error)) => Err(PortError(format!("the training failed: {error}"))),
                Err(_) => Err(PortError("the training took too long".into())),
            }
        })
    }

    fn insert(
        &self,
        version: NewVersion,
        fence: Option<JobFence>,
    ) -> BoxFuture<'_, PortResult<Option<Head>>> {
        Box::pin(async move {
            let record = timed(
                CALL_TIMEOUT,
                self.store.spam().insert_model(
                    NewModel {
                        id: uuid::Uuid::now_v7().to_string(),
                        created_at: unix_now(),
                        dimension_bits: version.bits,
                        feature_space: self.key.get().await?.space(),
                        weights: version.weights,
                        metrics: version.metrics,
                        samples: version.samples,
                        created_by: version.created_by,
                    },
                    fence,
                ),
            )
            .await?;
            Ok(record.as_ref().map(Head::from))
        })
    }

    fn activate<'a>(
        &'a self,
        id: &'a str,
        guard: ActiveGuard,
        fence: Option<JobFence>,
    ) -> BoxFuture<'a, PortResult<Activation>> {
        Box::pin(timed(
            CALL_TIMEOUT,
            self.store
                .spam()
                .activate_model(id, guard, fence, unix_now()),
        ))
    }
}

/// The training itself, on the blocking pool.
fn fit(request: FitRequest) -> Result<Fit, TrainError> {
    let trained = train(&request.samples, &request.config, &request.key)?;
    let active_validation = request
        .active
        .as_ref()
        .map(|model| evaluate(model.as_ref(), &request.samples));
    Ok(Fit {
        model: trained.model,
        validation: trained.validation,
        active_validation,
        training_samples: trained.training_samples,
        validation_samples: trained.validation_samples,
        epochs: trained.epochs,
        best_epoch: trained.best_epoch,
    })
}

/// [`control::Lease`] over a `spam_job` row.
struct JobLease {
    store: Arc<dyn Store>,
    id: String,
    owner: String,
}

impl Lease for JobLease {
    fn renew<'a>(&'a self, progress: &'a str) -> BoxFuture<'a, PortResult<bool>> {
        Box::pin(async move {
            let now = unix_now();
            timed(
                CALL_TIMEOUT,
                self.store.spam().update_spam_job(
                    &self.id,
                    &self.owner,
                    progress,
                    now + JOB_LEASE.as_secs() as i64,
                    now,
                ),
            )
            .await
        })
    }

    fn fence(&self) -> JobFence {
        JobFence {
            job: self.id.clone(),
            owner: self.owner.clone(),
        }
    }
}

/// A store call outside the flows, with the same time limit.
async fn call<T>(call: impl Future<Output = rp_store::Result<T>>) -> Result<T, ModelError> {
    Ok(timed(CALL_TIMEOUT, call).await?)
}

struct Inner {
    mail: Mail,
    engine: Arc<Engine>,
    node: Node,
    /// This node's name in job leases.
    owner: String,
    port: StorePort,
    /// Wakes the job worker when a training is queued here.
    wake: tokio::sync::Notify,
}

/// The model service of one node. Cheap to clone.
#[derive(Clone)]
pub struct Models {
    inner: Arc<Inner>,
}

impl Models {
    /// `analyzer` is the `ml` analyzer registered with `engine`; `owner`
    /// names this node in job leases.
    pub fn new(
        mail: &Mail,
        engine: Arc<Engine>,
        analyzer: Arc<MlAnalyzer>,
        owner: impl Into<String>,
    ) -> Self {
        let node = Node::new(analyzer, engine.metrics().clone());
        Self {
            inner: Arc::new(Inner {
                mail: mail.clone(),
                port: StorePort {
                    store: mail.store.clone(),
                    key: Arc::new(KeySource {
                        store: mail.store.clone(),
                        keys: tokio::sync::OnceCell::new(),
                    }),
                },
                engine,
                node,
                owner: owner.into(),
                wake: tokio::sync::Notify::new(),
            }),
        }
    }

    fn store(&self) -> &Arc<dyn Store> {
        &self.inner.mail.store
    }

    fn settings(&self) -> rp_spam::settings::Ml {
        self.inner.engine.settings().0.ml.clone()
    }

    /// The listener that adds trained messages to the corpus.
    pub fn corpus_listener(&self) -> Arc<dyn TrainingListener> {
        Arc::new(CorpusListener {
            store: self.store().clone(),
            engine: self.inner.engine.clone(),
            key: self.inner.port.key.clone(),
        })
    }

    /// Puts the active version into the analyzer if it is not there yet
    /// (rules 2-4 of [`control`]). Cheap when nothing changed: one row.
    pub async fn reload_model(&self) -> Result<Reloaded, ModelError> {
        let reload = self.inner.node.reload(&self.inner.port);
        let reloaded = match tokio::time::timeout(RELOAD_TIMEOUT, reload).await {
            Ok(result) => result?,
            Err(_) => return Err(ModelError::Backend("the reload took too long".into())),
        };
        match &reloaded {
            Reloaded::Unchanged => {}
            Reloaded::Installed(version) => {
                tracing::info!(version, "content filter model loaded");
            }
            Reloaded::Cleared(why) => tracing::warn!(%why, "content filter model unloaded"),
        }
        Ok(reloaded)
    }

    /// Versions, corpus counts and what this node uses.
    pub async fn overview(&self) -> Result<ModelOverview, ModelError> {
        let spam = self.store().spam();
        let settings = self.settings();
        Ok(ModelOverview {
            versions: call(spam.models()).await?,
            corpus: call(spam.corpus_counts(self.inner.port.key.get().await?.space())).await?,
            installed: self.inner.node.analyzer().version(),
            min_samples: settings.min_samples,
            dimension_bits: settings.dimension_bits,
        })
    }

    /// Queues a training and wakes this node's worker.
    pub async fn request_training(&self, created_by: &str) -> Result<SpamJobRecord, ModelError> {
        let job = self.queue_training(created_by).await?;
        self.inner.wake.notify_one();
        Ok(job)
    }

    async fn queue_training(&self, created_by: &str) -> Result<SpamJobRecord, ModelError> {
        let now = unix_now();
        let job = SpamJobRecord {
            id: uuid::Uuid::now_v7().to_string(),
            kind: JOB_TRAIN_MODEL.into(),
            state: JOB_QUEUED.into(),
            params: "{}".into(),
            progress: "{}".into(),
            error: None,
            created_by: created_by.into(),
            created_at: now,
            updated_at: now,
            owner: None,
            lease_until: None,
        };
        call(self.store().spam().create_spam_job(job.clone())).await?;
        Ok(job)
    }

    /// Rolls back or forward to version `id`, and loads it on this node
    /// (rule 8 of [`control`]).
    pub async fn activate(&self, id: &str) -> Result<Reloaded, ModelError> {
        let bits = self.settings().dimension_bits;
        let flow = control::activate(&self.inner.node, &self.inner.port, id, bits);
        let outcome = match tokio::time::timeout(RELOAD_TIMEOUT, flow).await {
            Ok(outcome) => outcome?,
            Err(_) => return Err(ModelError::Backend("the activation took too long".into())),
        };
        match outcome {
            Ok(reloaded) => {
                tracing::info!(id, "content filter model activated");
                // Other nodes see the revision; this one's sync loop too.
                self.inner.mail.publish(crate::antispam::ANTISPAM_CHANNEL);
                Ok(reloaded)
            }
            Err(Refusal::NotFound) => Err(ModelError::NotFound),
            Err(Refusal::DimensionBits { model, settings }) => {
                Err(ModelError::DimensionBits { model, settings })
            }
            Err(Refusal::Unusable(why)) => Err(ModelError::Unusable(why)),
        }
    }

    fn options(&self, created_by: &str) -> TrainOptions {
        let settings = self.settings();
        TrainOptions {
            config: TrainConfig::from_settings(&settings),
            max_per_class: settings.max_corpus,
            budget_bytes: TRAINING_BUDGET,
            page: PAGE,
            created_by: created_by.into(),
        }
    }

    /// Runs one claimed training job to its end.
    async fn run_job(&self, job: SpamJobRecord) -> Option<TrainReport> {
        let lease = JobLease {
            store: self.store().clone(),
            id: job.id.clone(),
            owner: self.inner.owner.clone(),
        };
        let options = self.options(&job.created_by);
        let outcome = control::train(&self.inner.port, &lease, &options).await;
        let spam = self.store().spam();
        let now = unix_now();
        let (state, progress, error, report) = match outcome {
            Ok(report) => {
                let progress = serde_json::json!({
                    "step": "done",
                    "modelId": report.id,
                    "version": report.version,
                    "activated": report.activated,
                    "reason": report.reason,
                    "samples": report.samples,
                    "truncated": report.truncated,
                })
                .to_string();
                (JOB_DONE, progress, None, Some(report))
            }
            Err(TrainFailure::Stale) => {
                tracing::info!(job = %job.id, "model training stopped: the job is no longer ours");
                return None;
            }
            Err(failure) => {
                let progress = serde_json::json!({ "step": "failed" }).to_string();
                (JOB_FAILED, progress, Some(failure.to_string()), None)
            }
        };
        if let Err(error) = call(spam.finish_spam_job(
            &job.id,
            &self.inner.owner,
            state,
            &progress,
            error.as_deref(),
            now,
        ))
        .await
        {
            tracing::warn!(%error, job = %job.id, "could not finish a model training job");
        }
        if let Some(report) = &report {
            self.inner.engine.metrics().training("ml-model", 1);
            tracing::info!(
                version = report.version,
                activated = report.activated,
                reason = %report.reason,
                "content filter model trained"
            );
            if let Err(error) = call(spam.prune_models(KEEP_VERSIONS)).await {
                tracing::warn!(%error, "could not delete old model versions");
            }
            if report.activated {
                self.inner.mail.publish(crate::antispam::ANTISPAM_CHANNEL);
                let _ = self.reload_model().await;
            }
        } else if let Some(error) = &error {
            tracing::warn!(job = %job.id, %error, "content filter model training failed");
        }
        report
    }

    /// Claims and runs one queued training, if there is one; the report
    /// when it stored a version.
    pub async fn run_one_job(&self) -> Result<Option<TrainReport>, ModelError> {
        Ok(self.claim_and_run().await?.flatten())
    }

    /// `None` when no training was queued.
    async fn claim_and_run(&self) -> Result<Option<Option<TrainReport>>, ModelError> {
        let now = unix_now();
        let lease_until = now + JOB_LEASE.as_secs() as i64;
        let claim = self
            .store()
            .spam()
            .claim_model_job(&self.inner.owner, now, lease_until);
        let Some(job) = call(claim).await? else {
            return Ok(None);
        };
        Ok(Some(self.run_job(job).await))
    }

    /// Runs queued trainings, forever: when woken, and every
    /// [`JOB_POLL`].
    pub async fn run_jobs(self) {
        loop {
            match self.claim_and_run().await {
                // Ran one, failed or not: look for the next at once.
                Ok(Some(_)) => continue,
                Ok(None) => {}
                Err(error) => tracing::warn!(%error, "could not look for model trainings"),
            }
            tokio::select! {
                () = tokio::time::sleep(JOB_POLL) => {}
                () = self.inner.wake.notified() => {}
            }
        }
    }

    /// One scheduler round: if this node holds the scheduler lease, trims
    /// the corpus and queues a training when one is due. Returns whether
    /// it queued one.
    pub async fn schedule_once(&self, now: i64) -> Result<bool, ModelError> {
        let until = now + 2 * SCHEDULE_POLL.as_secs() as i64;
        let claim = self
            .store()
            .claim_job(SCHEDULE_LEASE, &self.inner.owner, now, until);
        if !call(claim).await? {
            return Ok(false);
        }
        let settings = self.settings();
        let spam = self.store().spam();
        let space = self.inner.port.key.get().await?.space();
        // Samples older than ml.corpusDays go, whoever labelled them.
        let days = i64::try_from(settings.corpus_days).unwrap_or(i64::MAX);
        call(spam.expire_corpus(now.saturating_sub(days.saturating_mul(86_400)))).await?;
        let keep = i64::try_from(settings.max_corpus).unwrap_or(i64::MAX);
        for label in [Label::Spam, Label::Ham] {
            call(spam.trim_corpus(label.as_str(), keep, space)).await?;
        }
        let counts = call(spam.corpus_counts(space)).await?;
        // A failed training counts as an attempt too, or it would be
        // queued again every round.
        let last_version = call(spam.models()).await?.first().map(|m| m.created_at);
        let last_end = call(spam.last_model_job_end()).await?;
        let last = last_version.max(last_end);
        let pending = call(spam.model_job_pending(now)).await?;
        if !control::due(
            now,
            settings.retrain_hours,
            last,
            &counts,
            settings.min_samples,
            pending,
        ) {
            return Ok(false);
        }
        self.queue_training("scheduler").await?;
        self.inner.wake.notify_one();
        Ok(true)
    }

    /// Queues trainings every `ml.retrainHours`, forever; one node at a
    /// time does it.
    pub async fn run_scheduler(self) {
        loop {
            if let Err(error) = self.schedule_once(unix_now()).await {
                tracing::warn!(%error, "content filter model scheduler failed");
            }
            tokio::time::sleep(SCHEDULE_POLL).await;
        }
    }
}

/// Adds every trained message to the corpus: administrator training and
/// imports always, user feedback only with `ml.learnFromFeedback`
/// (docs/spam-engine.md rule 7). Idempotent: the digest is the key, and a
/// correction replaces the label, unless the stored label was given later
/// (an older event told again late never undoes a newer one).
struct CorpusListener {
    store: Arc<dyn Store>,
    engine: Arc<Engine>,
    key: Arc<KeySource>,
}

impl TrainingListener for CorpusListener {
    fn name(&self) -> &'static str {
        "ml-corpus"
    }

    fn trained<'a>(
        &'a self,
        event: &'a Trained<'a>,
    ) -> BoxFuture<'a, Result<(), rp_spam::Untaken>> {
        Box::pin(async move {
            let settings = self.engine.settings().0;
            if event.source == Source::User && !settings.ml.learn_from_feedback {
                return Ok(());
            }
            let auth = AuthFacts::from_view(event.view);
            let (key, corpus) = self
                .key
                .keys()
                .await
                .map_err(|e| rp_spam::Untaken::Failed(e.to_string()))?;
            let features = features::extract(event.view, Some(&auth), &key);
            let sample = CorpusSample {
                // Each organization's label is its own row (rule 7), named by
                // a keyed digest.
                digest: corpus.digest(&event.view.digest).to_vec(),
                label: event.label.as_str().into(),
                source: event.source.as_str().into(),
                feature_space: key.space(),
                features: features.to_bytes(),
                org: event.org.and_then(|o| o.parse::<OrgId>().ok()),
                account: event.account.and_then(|a| a.parse::<AccountId>().ok()),
                // When the label was given: a retelling never replaces a
                // newer label of the organization (queue rule 6).
                created_at: event.given.at,
                label_order: event.given.key().to_vec(),
            };
            timed(CALL_TIMEOUT, self.store.spam().put_corpus_sample(sample))
                .await
                .map_err(|e| rp_spam::Untaken::Failed(e.to_string()))?;
            self.engine.metrics().training("ml", 1);
            Ok(())
        })
    }
}
