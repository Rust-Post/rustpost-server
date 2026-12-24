//! Categories for delivered mail (docs/classify.md 6): after a delivery to
//! a mailbox other than Junk the email is queued, and a background worker
//! runs the zero-shot model over it and adds category keywords
//! (`RP-Finance`, stored `rp-finance` as every keyword is).
//!
//! Rules the queue and its worker keep:
//!
//! 1. Only mail delivered while classification is on, to a mailbox other
//!    than Junk, is queued, once per email: the row is keyed by the email
//!    and stays while the email does.
//! 2. One node works the queue at a time (job lease `spam-classify`), and
//!    every claim leases its rows to a token of its own. A result is
//!    applied only while its row is pending and held by that token, in
//!    the transaction that adds the keywords, so a late answer of a worker
//!    that lost its lease, stalled or restarted is dropped.
//! 3. Keywords are only added, and only those the email lacks and that
//!    fit; an email is applied at most once, so a keyword the user removes
//!    afterwards is never added again.
//! 4. A row whose email is gone is dropped; an email now only in Junk or
//!    Trash is finished without keywords.
//! 5. Each classification has a time limit. A failure gives the row back
//!    with a growing delay; claims are counted, so a row that fails or
//!    crashes the worker every time fails for good after
//!    [`MAX_ATTEMPTS`] claims. Without a loaded model nothing is claimed.
//! 6. A batch runs under the classification settings it started with:
//!    when they change or classification is switched off, the batch stops
//!    after the current await, its unfinished rows go back without
//!    counting the claim, and the answer in hand is not applied.
//! 7. At most `batchSize` rows are claimed at a time, one message is
//!    classified at a time, and its text is bounded (`maxTokens`).
//! 8. Nothing here trains a classifier (docs/spam-engine.md rule 5): the
//!    keywords are written as a store change, not through feedback.
//!
//! Where the models live (docs/classify.md 1), decided by the node's
//! bootstrap config, never by the cluster-wide settings:
//!
//! 9. Only a node with [`Role::Models`] (an AI node) loads models, runs
//!    the phishing model and works the category queue. A node with
//!    [`Role::Client`] never loads a model or claims a row; its `llm`
//!    analyzer asks the AI nodes (`rp_spam::remote`).
//! 10. Every node writes its role and its view of the models to
//!     `spam_classify_nodes` every [`TICK`], so the status endpoint of any
//!     node shows the whole cluster.

use crate::spam::SpamRuntime;
use crate::{Mail, unix_now};
use async_trait::async_trait;
use rp_core::{AccountId, EmailId};
use rp_spam::classify::{
    CategoryScore, ClassifySettings, LlmAnalyzer, Models, PhishingScore, SlotStatus, Which,
    categorize, message_text, phishing_score,
};
use rp_spam::remote::{Dispatcher, NodeState, Question, RemoteLlmAnalyzer};
use rp_spam::settings::Settings;
use rp_spam::{MessageView, SpamAnalyzer};
use rp_store::spam_classify::ClassifyNodeRecord;
use rp_store::spam_classify::{ClassifyApplied, ClassifyQueueStats, ClassifyRow};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const JOB: &str = "spam-classify";
/// How long the job lease lasts; renewed before every message.
pub const JOB_LEASE: i64 = 120;
/// How long a claim holds its rows.
pub const ROW_LEASE: i64 = 900;
pub const MAX_ATTEMPTS: i64 = 5;
/// The time limit of one message's classification.
pub const CATEGORIZE_TIMEOUT: Duration = Duration::from_secs(120);
/// How often the loop looks at the queue and at the settings.
pub const TICK: Duration = Duration::from_secs(10);
/// Worker errors kept for the status endpoint.
const ERRORS_KEPT: usize = 10;

/// What the worker needs from the store and the message store.
#[async_trait]
pub trait ClassifyIo: Send + Sync {
    async fn claim_job(&self, owner: &str, now: i64, until: i64) -> Result<bool, String>;
    async fn claim(
        &self,
        token: &str,
        now: i64,
        lease_until: i64,
        limit: i64,
    ) -> Result<Vec<ClassifyRow>, String>;
    /// The subject and body text of the email; `None` if it is gone.
    async fn text(
        &self,
        account: AccountId,
        email: EmailId,
    ) -> Result<Option<(String, String)>, String>;
    async fn apply(
        &self,
        token: &str,
        account: AccountId,
        email: EmailId,
        keywords: Vec<String>,
        now: i64,
    ) -> Result<ClassifyApplied, String>;
    async fn retry(
        &self,
        token: &str,
        account: AccountId,
        email: EmailId,
        retry_at: i64,
        error: &str,
    ) -> Result<bool, String>;
    async fn release(&self, token: &str) -> Result<u64, String>;
}

/// The model's side: whether it can answer, and its answer (keywords in
/// order of preference, lower case).
#[async_trait]
pub trait Categorizer: Send + Sync {
    fn ready(&self) -> bool;
    async fn categorize(
        &self,
        subject: String,
        body: String,
        settings: ClassifySettings,
    ) -> Result<Vec<String>, String>;
}

/// What one round of the worker did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Round {
    /// Classification is off, or no model is loaded.
    pub idle: bool,
    /// Another node holds the job.
    pub not_holder: bool,
    /// Rows claimed.
    pub claimed: usize,
    pub applied: usize,
    pub retried: usize,
    /// Late or gone: nothing to do.
    pub dropped: usize,
    /// The settings changed or the job was lost: the batch stopped.
    pub stopped: bool,
}

pub type SettingsSource = dyn Fn() -> Arc<Settings> + Send + Sync;
pub type Clock = dyn Fn() -> i64 + Send + Sync;

/// The worker (module rules 2-7). Its I/O is given, so its ordering can
/// be tested against a model of the store.
pub struct Worker {
    io: Arc<dyn ClassifyIo>,
    categorizer: Arc<dyn Categorizer>,
    settings: Arc<SettingsSource>,
    clock: Arc<Clock>,
    owner: String,
    claims: AtomicU64,
}

/// The delay before attempt `attempts + 1`.
pub fn backoff(attempts: i64) -> i64 {
    60i64.saturating_mul(1 << attempts.clamp(0, 6).max(1).saturating_sub(1))
}

impl Worker {
    pub fn new(
        io: Arc<dyn ClassifyIo>,
        categorizer: Arc<dyn Categorizer>,
        settings: Arc<SettingsSource>,
        clock: Arc<Clock>,
        owner: String,
    ) -> Self {
        Self {
            io,
            categorizer,
            settings,
            clock,
            owner,
            claims: AtomicU64::new(0),
        }
    }

    /// Whether the batch begun under `epoch` may go on (rule 6).
    fn current(&self, epoch: &ClassifySettings) -> bool {
        let now = (self.settings)();
        now.classify.enabled && now.classify == *epoch
    }

    async fn stop(&self, token: &str, round: &mut Round) -> Result<(), String> {
        round.stopped = true;
        self.io.release(token).await.map(|_| ())
    }

    /// One batch.
    pub async fn run_once(&self) -> Result<Round, String> {
        let mut round = Round::default();
        let epoch = (self.settings)().classify.clone();
        if !epoch.enabled || !self.categorizer.ready() {
            round.idle = true;
            return Ok(round);
        }
        let now = (self.clock)();
        if !self.io.claim_job(&self.owner, now, now + JOB_LEASE).await? {
            round.not_holder = true;
            return Ok(round);
        }
        let token = format!(
            "{}#{}",
            self.owner,
            self.claims.fetch_add(1, Ordering::SeqCst)
        );
        let limit = i64::try_from(epoch.batch_size).unwrap_or(1);
        let rows = self.io.claim(&token, now, now + ROW_LEASE, limit).await?;
        round.claimed = rows.len();
        for row in rows {
            let now = (self.clock)();
            if !self.current(&epoch)
                || !self.io.claim_job(&self.owner, now, now + JOB_LEASE).await?
            {
                self.stop(&token, &mut round).await?;
                return Ok(round);
            }
            let text = self.io.text(row.account, row.email).await;
            let answer = match text {
                // Gone: its row went with it (rule 4).
                Ok(None) => {
                    round.dropped += 1;
                    continue;
                }
                Ok(Some((subject, body))) => {
                    self.categorizer
                        .categorize(subject, body, epoch.clone())
                        .await
                }
                Err(error) => Err(error),
            };
            // Rule 6: the answer belongs to the settings it was asked under.
            if !self.current(&epoch) {
                self.stop(&token, &mut round).await?;
                return Ok(round);
            }
            let now = (self.clock)();
            match answer {
                Ok(keywords) => {
                    match self
                        .io
                        .apply(&token, row.account, row.email, keywords, now)
                        .await?
                    {
                        ClassifyApplied::Added(_) | ClassifyApplied::Skipped(_) => {
                            round.applied += 1
                        }
                        ClassifyApplied::Gone | ClassifyApplied::LeaseLost => round.dropped += 1,
                    }
                }
                Err(error) => {
                    let retry_at = now + backoff(row.attempts);
                    self.io
                        .retry(&token, row.account, row.email, retry_at, &error)
                        .await?;
                    round.retried += 1;
                }
            }
        }
        Ok(round)
    }
}

/// Where this node's phishing analysis runs (module rule 9).
pub enum Role {
    /// The node holds the models: it loads them, runs the `llm` analyzer
    /// itself, works the category queue and answers nodes without models.
    Models,
    /// The node holds none: its `llm` analyzer asks these AI nodes.
    Client(Arc<Dispatcher>),
}

/// The models of this node, or the AI nodes it asks, and what the worker
/// last went wrong with.
pub struct ClassifyRuntime {
    pub models: Arc<Models>,
    llm: Arc<LlmAnalyzer>,
    role: Role,
    errors: Mutex<VecDeque<(i64, String)>>,
}

impl ClassifyRuntime {
    /// An AI node.
    pub fn new() -> Self {
        Self::with_models(Arc::new(Models::new()))
    }

    /// An AI node with these models.
    pub fn with_models(models: Arc<Models>) -> Self {
        Self::build(models, Role::Models)
    }

    /// A node without models, asking `dispatcher`'s AI nodes.
    pub fn client(dispatcher: Arc<Dispatcher>) -> Self {
        Self::client_with_models(dispatcher, Arc::new(Models::new()))
    }

    /// For tests: a node without models whose (never used) slots are
    /// `models`, to see that nothing loads.
    pub fn client_with_models(dispatcher: Arc<Dispatcher>, models: Arc<Models>) -> Self {
        Self::build(models, Role::Client(dispatcher))
    }

    fn build(models: Arc<Models>, role: Role) -> Self {
        Self {
            llm: Arc::new(LlmAnalyzer::new(models.clone())),
            models,
            role,
            errors: Mutex::new(VecDeque::new()),
        }
    }

    /// Whether this node holds the models (rule 9).
    pub fn holds_models(&self) -> bool {
        matches!(self.role, Role::Models)
    }

    /// The AI nodes this node asks, when it holds no models.
    pub fn dispatcher(&self) -> Option<&Arc<Dispatcher>> {
        match &self.role {
            Role::Client(dispatcher) => Some(dispatcher),
            Role::Models => None,
        }
    }

    /// The local analyzer, which the internal endpoint of an AI node runs
    /// requests through (one bound for both).
    pub fn local(&self) -> &Arc<LlmAnalyzer> {
        &self.llm
    }

    /// The `llm` analyzer of this node, for [`SpamRuntime::new`]: the
    /// local one, or the one that asks the AI nodes.
    pub fn analyzer(&self) -> Arc<dyn SpamAnalyzer> {
        match &self.role {
            Role::Models => self.llm.clone(),
            Role::Client(dispatcher) => Arc::new(RemoteLlmAnalyzer::new(dispatcher.clone())),
        }
    }

    /// What this node says about itself in `spam_classify_nodes`.
    pub fn report(&self) -> NodeReport {
        match &self.role {
            Role::Models => NodeReport {
                models: self.models.status(),
                ai_nodes: Vec::new(),
            },
            Role::Client(dispatcher) => NodeReport {
                models: Vec::new(),
                ai_nodes: dispatcher.status(),
            },
        }
    }

    fn error(&self, error: String) {
        if let Ok(mut errors) = self.errors.lock() {
            if errors.len() == ERRORS_KEPT {
                errors.pop_front();
            }
            errors.push_back((unix_now(), error));
        }
    }

    pub fn errors(&self) -> Vec<(i64, String)> {
        self.errors
            .lock()
            .map(|e| e.iter().cloned().collect())
            .unwrap_or_default()
    }
}

impl Default for ClassifyRuntime {
    fn default() -> Self {
        Self::new()
    }
}

/// What a node writes about itself (module rule 10).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeReport {
    /// An AI node's model slots.
    #[serde(default)]
    pub models: Vec<SlotStatus>,
    /// A node without models: the AI nodes it asks and their breakers.
    #[serde(default)]
    pub ai_nodes: Vec<NodeState>,
}

/// One node of the cluster as the status shows it.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterNode {
    pub node: String,
    pub hostname: String,
    pub holds_models: bool,
    pub seen_at: i64,
    pub report: NodeReport,
}

/// Rows older than this are left out of the status.
pub const NODE_SEEN_WITHIN: i64 = 120;

/// The zero-shot model on the blocking pool, with the time limit.
struct ModelCategorizer {
    models: Arc<Models>,
}

#[async_trait]
impl Categorizer for ModelCategorizer {
    fn ready(&self) -> bool {
        self.models.get(Which::ZeroShot).is_some()
    }

    async fn categorize(
        &self,
        subject: String,
        body: String,
        settings: ClassifySettings,
    ) -> Result<Vec<String>, String> {
        let model = self
            .models
            .get(Which::ZeroShot)
            .ok_or("the zero-shot model is not loaded")?;
        let task = tokio::task::spawn_blocking(move || {
            let text = message_text(&subject, &body, settings.max_tokens);
            categorize(&*model, &text, &settings)
        });
        let scores = match tokio::time::timeout(CATEGORIZE_TIMEOUT, task).await {
            Ok(Ok(Ok(scores))) => scores,
            Ok(Ok(Err(error))) => return Err(error.to_string()),
            Ok(Err(error)) => return Err(format!("classification stopped: {error}")),
            Err(_) => return Err("classification timed out".into()),
        };
        Ok(preferred(&scores))
    }
}

/// The chosen keywords, most probable first, lower case.
pub fn preferred(scores: &[CategoryScore]) -> Vec<String> {
    let mut chosen: Vec<&CategoryScore> = scores.iter().filter(|s| s.chosen).collect();
    chosen.sort_by(|a, b| b.probability.total_cmp(&a.probability));
    chosen
        .into_iter()
        .map(|s| s.keyword.to_ascii_lowercase())
        .collect()
}

/// The store and the message store as the worker sees them.
struct MailIo {
    mail: Mail,
    settings: Arc<SettingsSource>,
}

fn text_error(error: impl std::fmt::Display) -> String {
    error.to_string()
}

#[async_trait]
impl ClassifyIo for MailIo {
    async fn claim_job(&self, owner: &str, now: i64, until: i64) -> Result<bool, String> {
        self.mail
            .store
            .claim_job(JOB, owner, now, until)
            .await
            .map_err(text_error)
    }

    async fn claim(
        &self,
        token: &str,
        now: i64,
        lease_until: i64,
        limit: i64,
    ) -> Result<Vec<ClassifyRow>, String> {
        self.mail
            .store
            .spam()
            .claim_classify(token, now, lease_until, limit, MAX_ATTEMPTS)
            .await
            .map_err(text_error)
    }

    async fn text(
        &self,
        account: AccountId,
        email: EmailId,
    ) -> Result<Option<(String, String)>, String> {
        let Some(info) = self
            .mail
            .store
            .account_info(account)
            .await
            .map_err(text_error)?
        else {
            return Ok(None);
        };
        let Some(record) = self.mail.email(account, email).await.map_err(text_error)? else {
            return Ok(None);
        };
        let raw = match self.mail.email_raw(info.account.org_id, &record).await {
            Ok(raw) => raw,
            Err(error) if error.is_gone() => return Ok(None),
            Err(error) => return Err(error.to_string()),
        };
        let limits = (self.settings)().limits.clone();
        let view = tokio::task::spawn_blocking(move || MessageView::parse(&raw, &limits))
            .await
            .map_err(text_error)?;
        Ok(Some((view.subject.clone(), view.body_text().to_owned())))
    }

    async fn apply(
        &self,
        token: &str,
        account: AccountId,
        email: EmailId,
        keywords: Vec<String>,
        now: i64,
    ) -> Result<ClassifyApplied, String> {
        let applied = self
            .mail
            .store
            .spam()
            .apply_classify(token, account, email, keywords, now)
            .await
            .map_err(text_error)?;
        if matches!(&applied, ClassifyApplied::Added(added) if !added.is_empty()) {
            // Sessions watching the account look again.
            self.mail.changed(account);
        }
        Ok(applied)
    }

    async fn retry(
        &self,
        token: &str,
        account: AccountId,
        email: EmailId,
        retry_at: i64,
        error: &str,
    ) -> Result<bool, String> {
        self.mail
            .store
            .spam()
            .retry_classify(token, account, email, retry_at, error)
            .await
            .map_err(text_error)
    }

    async fn release(&self, token: &str) -> Result<u64, String> {
        self.mail
            .store
            .spam()
            .release_classify(token)
            .await
            .map_err(text_error)
    }
}

/// The status endpoint's answer.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassifyStatus {
    /// Whether this server was built with model support.
    pub available: bool,
    pub enabled: bool,
    pub analyzer_enabled: bool,
    pub models: Vec<SlotStatus>,
    pub labels: Vec<String>,
    pub pending: i64,
    pub done: i64,
    pub skipped: i64,
    pub failed: i64,
    pub oldest_pending: Option<i64>,
    /// Recent worker errors, oldest first: (Unix time, text).
    pub errors: Vec<(i64, String)>,
    /// Whether this node holds the models (an AI node).
    pub holds_models: bool,
    /// A node without models: the AI nodes it asks and their breakers.
    pub ai_nodes: Vec<NodeState>,
    /// Every node seen in the last [`NODE_SEEN_WITHIN`] seconds.
    pub nodes: Vec<ClusterNode>,
}

/// The test endpoint's answer: nothing stored.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassifyTest {
    pub categories: Vec<CategoryScore>,
    /// Lower case, most probable first: what would be set.
    pub keywords: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phishing: Option<PhishingScore>,
    /// Why a part is missing (a model not loaded, an inference error).
    pub errors: Vec<String>,
    pub duration_ms: f64,
}

impl Mail {
    /// Queues delivered emails for categories (module rule 1), when
    /// classification is on. Call it after a delivery to a mailbox other
    /// than Junk; an email delivered to Junk must not be passed. Failures
    /// are logged, never the delivery's.
    pub async fn queue_for_categories(
        &self,
        spam: &SpamRuntime,
        account: AccountId,
        emails: &[EmailId],
    ) {
        if !spam.engine.settings().0.classify.enabled {
            return;
        }
        let now = unix_now();
        for email in emails {
            if let Err(error) = self
                .store
                .spam()
                .enqueue_classify(account, *email, now)
                .await
            {
                tracing::warn!(%error, "could not queue a message for categories");
            }
        }
    }

    /// Keeps this node's models in line with the settings and works the
    /// category queue, every [`TICK`] (module rules 9, 10). Run it on every
    /// node: a node without models only reports itself.
    pub async fn run_classify(
        self,
        spam: Arc<SpamRuntime>,
        classify: Arc<ClassifyRuntime>,
        node: String,
        hostname: String,
    ) {
        let worker = self.classify_worker(&spam, &classify, &node);
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            self.classify_round(&spam, &classify, &worker, &node, &hostname)
                .await;
        }
    }

    /// The category worker of this node.
    pub fn classify_worker(
        &self,
        spam: &Arc<SpamRuntime>,
        classify: &Arc<ClassifyRuntime>,
        node: &str,
    ) -> Worker {
        let engine = spam.engine.clone();
        let settings: Arc<SettingsSource> = Arc::new(move || engine.settings().0);
        Worker::new(
            Arc::new(MailIo {
                mail: self.clone(),
                settings: settings.clone(),
            }),
            Arc::new(ModelCategorizer {
                models: classify.models.clone(),
            }),
            settings,
            Arc::new(unix_now),
            format!("{node}/{:x}", random_u64()),
        )
    }

    /// One round of [`Mail::run_classify`]: report this node, and on an AI
    /// node only, bring the models in line and work the queue.
    pub async fn classify_round(
        &self,
        spam: &SpamRuntime,
        classify: &ClassifyRuntime,
        worker: &Worker,
        node: &str,
        hostname: &str,
    ) {
        loop {
            // Rule 10, also between the batches of a long backlog.
            let report = ClassifyNodeRecord {
                node: node.to_owned(),
                hostname: hostname.to_owned(),
                models: classify.holds_models(),
                status: serde_json::to_string(&classify.report()).unwrap_or_default(),
                seen_at: unix_now(),
            };
            if let Err(error) = self.store.spam().put_classify_node(&report).await {
                tracing::debug!(%error, "could not record this node's models");
            }
            // Rule 9: a node without models never loads one nor claims a
            // row.
            if !classify.holds_models() {
                return;
            }
            // The models follow the settings between batches too.
            classify.models.sync(&spam.engine.settings().0).await;
            match worker.run_once().await {
                Ok(round) if round.claimed > 0 && !round.stopped => {
                    tracing::debug!(?round, "categories");
                }
                Ok(_) => break,
                Err(error) => {
                    tracing::warn!(%error, "categories failed");
                    classify.error(error);
                    break;
                }
            }
        }
    }

    pub async fn classify_status(
        &self,
        spam: &SpamRuntime,
        classify: &ClassifyRuntime,
    ) -> crate::Result<ClassifyStatus> {
        let settings = spam.engine.settings().0;
        let ClassifyQueueStats {
            pending,
            done,
            skipped,
            failed,
            oldest_pending,
        } = self.store.spam().classify_queue_stats().await?;
        let nodes = self
            .store
            .spam()
            .classify_nodes(unix_now() - NODE_SEEN_WITHIN)
            .await?
            .into_iter()
            .map(|row| ClusterNode {
                report: serde_json::from_str(&row.status).unwrap_or_default(),
                node: row.node,
                hostname: row.hostname,
                holds_models: row.models,
                seen_at: row.seen_at,
            })
            .collect();
        Ok(ClassifyStatus {
            holds_models: classify.holds_models(),
            ai_nodes: classify
                .dispatcher()
                .map(|d| d.status())
                .unwrap_or_default(),
            nodes,
            available: rp_classify::available(),
            enabled: settings.classify.enabled,
            analyzer_enabled: settings.analyzer_enabled(rp_spam::catalog::LLM),
            models: classify.models.status(),
            labels: settings
                .classify
                .labels
                .iter()
                .map(|l| l.keyword.clone())
                .collect(),
            pending,
            done,
            skipped,
            failed,
            oldest_pending,
            errors: classify.errors(),
        })
    }

    /// Runs the loaded models over a message and stores nothing.
    pub async fn classify_test(
        &self,
        spam: &SpamRuntime,
        classify: &ClassifyRuntime,
        raw: Vec<u8>,
    ) -> ClassifyTest {
        let settings = spam.engine.settings().0;
        let started = std::time::Instant::now();
        if let Some(dispatcher) = classify.dispatcher() {
            return remote_test(dispatcher, &settings, raw, started).await;
        }
        let zero_shot = classify.models.get(Which::ZeroShot);
        let phishing = classify.models.get(Which::Phishing);
        let work = tokio::task::spawn_blocking(move || {
            let view = MessageView::parse(&raw, &settings.limits);
            let c = &settings.classify;
            let mut errors = Vec::new();
            let categories = match zero_shot {
                Some(model) => {
                    let text = message_text(&view.subject, view.body_text(), c.max_tokens);
                    categorize(&*model, &text, c).unwrap_or_else(|e| {
                        errors.push(format!("categories: {e}"));
                        Vec::new()
                    })
                }
                None => {
                    errors.push("the zero-shot model is not loaded".into());
                    Vec::new()
                }
            };
            let phishing = match phishing {
                Some(model) => {
                    let text = message_text(&view.subject, view.body_text(), c.phishing_max_tokens);
                    phishing_score(&*model, &text, c.phishing_max_tokens)
                        .map_err(|e| errors.push(format!("phishing: {e}")))
                        .ok()
                }
                None => {
                    errors.push("the phishing model is not loaded".into());
                    None
                }
            };
            (categories, phishing, errors)
        });
        let (categories, phishing, errors) =
            match tokio::time::timeout(CATEGORIZE_TIMEOUT, work).await {
                Ok(Ok(result)) => result,
                Ok(Err(error)) => (Vec::new(), None, vec![error.to_string()]),
                Err(_) => (Vec::new(), None, vec!["timed out".into()]),
            };
        ClassifyTest {
            keywords: preferred(&categories),
            categories,
            phishing,
            errors,
            duration_ms: started.elapsed().as_secs_f64() * 1000.0,
        }
    }
}

/// The test of a node without models: the phishing score from an AI
/// node, as a console test (it does not touch the breakers); categories
/// only run on the AI nodes.
async fn remote_test(
    dispatcher: &Dispatcher,
    settings: &Settings,
    raw: Vec<u8>,
    started: std::time::Instant,
) -> ClassifyTest {
    let limits = settings.limits.clone();
    let max_tokens = settings.classify.phishing_max_tokens;
    let text = tokio::task::spawn_blocking(move || {
        let view = MessageView::parse(&raw, &limits);
        message_text(&view.subject, view.body_text(), max_tokens)
    })
    .await
    .unwrap_or_default();
    let mut errors = vec!["categories run on the AI nodes; this node holds no models".to_owned()];
    if text.is_empty() {
        errors.push("phishing: the message has no text to score".into());
        return ClassifyTest {
            categories: Vec::new(),
            keywords: Vec::new(),
            phishing: None,
            errors,
            duration_ms: started.elapsed().as_secs_f64() * 1000.0,
        };
    }
    let question = Question { text, max_tokens };
    let budget = rp_spam::remote::request_timeout(settings);
    let phishing = match dispatcher
        .score(&question, budget, budget, rp_spam::Purpose::Test, 0)
        .await
    {
        Ok(score) => Some(score),
        Err(error) => {
            errors.push(format!("phishing: {error}"));
            None
        }
    };
    ClassifyTest {
        categories: Vec::new(),
        keywords: Vec::new(),
        phishing,
        errors,
        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
    }
}

fn random_u64() -> u64 {
    let mut bytes = [0u8; 8];
    let _ = getrandom::fill(&mut bytes);
    u64::from_le_bytes(bytes)
}

#[cfg(test)]
#[path = "classify_model_tests.rs"]
mod model_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use rp_blob::FsBlobStore;
    use rp_classify::fake::FakeModel;
    use rp_classify::{LoadOptions, TextModel};
    use std::path::Path;

    #[test]
    fn backoff_grows_and_is_bounded() {
        assert_eq!(backoff(0), 60);
        assert_eq!(backoff(1), 60);
        assert_eq!(backoff(2), 120);
        assert_eq!(backoff(3), 240);
        assert_eq!(backoff(100), 60 * 32);
    }

    /// The whole path on PostgreSQL with a fake model: delivery, queue,
    /// worker, keywords; a removed keyword stays removed.
    #[tokio::test(flavor = "multi_thread")]
    async fn delivered_mail_gets_its_keywords_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = rp_store_postgres::testing::store().await;
        let mail = Mail::new(
            Arc::new(store),
            Arc::new(FsBlobStore::new(dir.path().join("blobs"))),
        );
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let ana = mail
            // Never used to sign in: generated, not written here.
            .create_user(
                org,
                "ana@example.org",
                "Ana",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();
        let model: Arc<dyn TextModel> = Arc::new(FakeModel::nli(|text, hypothesis| {
            if text.contains("invoice") && hypothesis.contains("invoice") {
                0.95
            } else {
                0.05
            }
        }));
        let models = Arc::new(Models::with_loader(Arc::new(
            move |_: &Path, _: &LoadOptions| Ok(model.clone()),
        )));
        let classify = Arc::new(ClassifyRuntime::with_models(models));
        let spam = Arc::new(SpamRuntime::new(vec![classify.analyzer()]));
        let mut settings = Settings::default();
        settings.classify.enabled = true;
        spam.engine.set_settings(settings.clone(), 1);
        classify.models.sync(&settings).await;

        let raw = Arc::new(b"Subject: Your invoice\r\n\r\nThe invoice is attached.\r\n".to_vec());
        let delivered = mail.deliver(&ana, raw.clone()).await.unwrap();
        let junk = mail.deliver_junk(&ana, raw).await.unwrap();
        mail.queue_for_categories(&spam, ana.id, &[delivered.email_id])
            .await;

        let engine = spam.engine.clone();
        let source: Arc<SettingsSource> = Arc::new(move || engine.settings().0);
        let worker = Worker::new(
            Arc::new(MailIo {
                mail: mail.clone(),
                settings: source.clone(),
            }),
            Arc::new(ModelCategorizer {
                models: classify.models.clone(),
            }),
            source,
            Arc::new(unix_now),
            "node".into(),
        );
        let round = worker.run_once().await.unwrap();
        assert_eq!((round.claimed, round.applied), (1, 1));
        let email = mail
            .email(ana.id, delivered.email_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(email.keywords, vec!["rp-invoices"]);
        let junk = mail.email(ana.id, junk.email_id).await.unwrap().unwrap();
        assert_eq!(junk.keywords, vec!["$junk"]);

        // The user removes it; queuing again and working change nothing.
        mail.store
            .update_email(
                ana.id,
                delivered.email_id,
                rp_store::EmailChange {
                    remove_keywords: rp_store::KeywordSet {
                        sys_flags: 0,
                        keywords: vec!["rp-invoices".into()],
                    },
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        mail.queue_for_categories(&spam, ana.id, &[delivered.email_id])
            .await;
        let round = worker.run_once().await.unwrap();
        assert_eq!(round.claimed, 0);
        let email = mail
            .email(ana.id, delivered.email_id)
            .await
            .unwrap()
            .unwrap();
        assert!(email.keywords.is_empty());

        let status = mail.classify_status(&spam, &classify).await.unwrap();
        assert_eq!((status.done, status.pending), (1, 0));
        assert!(status.models[1].loaded);
        let test = mail
            .classify_test(
                &spam,
                &classify,
                b"Subject: invoice\r\n\r\ninvoice 12".to_vec(),
            )
            .await;
        assert_eq!(test.keywords, vec!["rp-invoices"]);
        assert_eq!(test.errors, vec!["the phishing model is not loaded"]);
    }

    /// Module rules 9 and 10: a node without models loads none and claims
    /// nothing, while an AI node loads what the settings want and works
    /// the queue; both report themselves.
    #[tokio::test(flavor = "multi_thread")]
    async fn only_an_ai_node_loads_models_and_works_the_queue() {
        use std::sync::atomic::AtomicUsize;
        let dir = tempfile::tempdir().unwrap();
        let store = rp_store_postgres::testing::store().await;
        let mail = Mail::new(
            Arc::new(store),
            Arc::new(FsBlobStore::new(dir.path().join("blobs"))),
        );
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let ana = mail
            // Never used to sign in: generated, not written here.
            .create_user(
                org,
                "ana@example.org",
                "Ana",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();
        let counting = |loads: Arc<AtomicUsize>| {
            Arc::new(Models::with_loader(Arc::new(
                move |_: &Path, _: &LoadOptions| -> Result<Arc<dyn TextModel>, _> {
                    loads.fetch_add(1, Ordering::SeqCst);
                    Ok(Arc::new(FakeModel::nli(|_, h| {
                        if h.contains("invoice") { 0.95 } else { 0.05 }
                    })))
                },
            )))
        };
        let mut settings = Settings::default();
        settings.classify.enabled = true;
        settings.analyzers.insert(
            rp_spam::catalog::LLM.into(),
            rp_spam::settings::AnalyzerSettings {
                enabled: true,
                observe: true,
                ..Default::default()
            },
        );

        let client_loads = Arc::new(AtomicUsize::new(0));
        let transport =
            rp_spam::remote::http::HttpTransport::new(&["http://127.0.0.1:9".to_owned()], [0; 32])
                .unwrap();
        let dispatcher = Arc::new(Dispatcher::new(
            vec!["http://127.0.0.1:9".into()],
            Arc::new(transport),
            Arc::new(rp_spam::breaker::SystemClock::default()),
            None,
        ));
        let client = Arc::new(ClassifyRuntime::client_with_models(
            dispatcher,
            counting(client_loads.clone()),
        ));
        let client_spam = Arc::new(SpamRuntime::new(vec![client.analyzer()]));
        client_spam.engine.set_settings(settings.clone(), 1);
        assert_eq!(client.analyzer().kind(), rp_spam::Kind::Io);

        let raw = Arc::new(b"Subject: Your invoice\r\n\r\nThe invoice is attached.\r\n".to_vec());
        let delivered = mail.deliver(&ana, raw).await.unwrap();
        mail.queue_for_categories(&client_spam, ana.id, &[delivered.email_id])
            .await;

        let worker = mail.classify_worker(&client_spam, &client, "mx1/1/a");
        for _ in 0..3 {
            mail.classify_round(&client_spam, &client, &worker, "mx1/1/a", "mx1")
                .await;
        }
        assert_eq!(
            client_loads.load(Ordering::SeqCst),
            0,
            "no model on a client"
        );
        assert!(
            client
                .models
                .status()
                .iter()
                .all(|s| !s.wanted && !s.loaded)
        );
        let status = mail.classify_status(&client_spam, &client).await.unwrap();
        assert_eq!((status.pending, status.done), (1, 0), "nothing claimed");
        assert!(!status.holds_models);
        assert_eq!(status.ai_nodes[0].breaker, "closed");

        let ai_loads = Arc::new(AtomicUsize::new(0));
        let ai = Arc::new(ClassifyRuntime::with_models(counting(ai_loads.clone())));
        let ai_spam = Arc::new(SpamRuntime::new(vec![ai.analyzer()]));
        ai_spam.engine.set_settings(settings, 1);
        assert_eq!(ai.analyzer().kind(), rp_spam::Kind::Cpu);
        let worker = mail.classify_worker(&ai_spam, &ai, "ai1/1/b");
        mail.classify_round(&ai_spam, &ai, &worker, "ai1/1/b", "ai1")
            .await;
        assert_eq!(
            ai_loads.load(Ordering::SeqCst),
            2,
            "both models on the AI node"
        );
        let status = mail.classify_status(&ai_spam, &ai).await.unwrap();
        assert_eq!((status.pending, status.done), (0, 1));
        assert!(status.holds_models);
        let email = mail
            .email(ana.id, delivered.email_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(email.keywords, vec!["rp-invoices"]);
        // Both nodes are in the cluster's view.
        let nodes: Vec<_> = status
            .nodes
            .iter()
            .map(|n| (n.hostname.as_str(), n.holds_models))
            .collect();
        assert_eq!(nodes, vec![("ai1", true), ("mx1", false)]);
        assert_eq!(status.nodes[0].report.models.len(), 2);
        assert_eq!(status.nodes[1].report.ai_nodes[0].url, "http://127.0.0.1:9");
    }
}
