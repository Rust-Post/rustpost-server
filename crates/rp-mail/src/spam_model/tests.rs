//! The model service against PostgreSQL (corpus, jobs, activation,
//! rollback, scheduler), and direct tests of [`control`] for the cases the
//! model test found, with a port that answers at once.

use super::control::{
    self, Fit, FitRequest, Head, Lease, NewVersion, Node, Port, PortError, PortResult, Reloaded,
    TrainFailure, TrainOptions,
};
use super::*;
use rp_blob::FsBlobStore;
use rp_spam::engine::SpamAnalyzer;
use rp_spam::metrics::Metrics;
use rp_spam::ml::LogisticModel;
use rp_spam::settings::{Limits, Settings};
use rp_spam::{MessageView, Source};
use std::sync::Mutex;
use tempfile::TempDir;

struct Env {
    _dir: TempDir,
    mail: Mail,
    engine: Arc<Engine>,
    analyzer: Arc<MlAnalyzer>,
    models: Models,
}

fn settings(min: u64) -> Settings {
    let mut settings = Settings::default();
    settings.ml.min_samples = min;
    settings.ml.dimension_bits = 12;
    settings.ml.epochs = 4;
    settings.ml.retrain_hours = 1;
    settings
}

async fn env(min: u64) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let mail = Mail::new(
        Arc::new(store),
        Arc::new(FsBlobStore::new(dir.path().join("blobs"))),
    );
    let analyzer = Arc::new(MlAnalyzer::new());
    let engine = Arc::new(Engine::new(
        settings(min),
        1,
        vec![analyzer.clone() as Arc<dyn SpamAnalyzer>],
        Arc::new(Metrics::default()),
    ));
    let models = Models::new(&mail, engine.clone(), analyzer.clone(), "node-a");
    Env {
        _dir: dir,
        mail,
        engine,
        analyzer,
        models,
    }
}

impl Env {
    async fn key(&self) -> FeatureKey {
        self.models.inner.port.key.get().await.unwrap()
    }

    async fn space(&self) -> i64 {
        self.key().await.space()
    }

    /// Another node of the same cluster.
    fn node(&self, owner: &str) -> (Arc<MlAnalyzer>, Models) {
        let analyzer = Arc::new(MlAnalyzer::new());
        let models = Models::new(&self.mail, self.engine.clone(), analyzer.clone(), owner);
        (analyzer, models)
    }

    fn spam(&self) -> &dyn rp_store::SpamStore {
        self.mail.store.spam()
    }
}

const SPAM_WORDS: &[&str] = &[
    "winner", "prize", "cash", "bitcoin", "casino", "urgent", "claim",
];
const HAM_WORDS: &[&str] = &[
    "agenda", "minutes", "project", "lunch", "draft", "budget", "notes",
];

fn raw(i: usize, spam: bool) -> String {
    let words = if spam { SPAM_WORDS } else { HAM_WORDS };
    let body: Vec<&str> = (0..30)
        .map(|k| words[(i * 7 + k * 3) % words.len()])
        .collect();
    if spam {
        format!(
            "From: Win <w{i}@win.example>\r\nSubject: Claim your prize {i}\r\n\
             Message-ID: <s{i}@win.example>\r\n\r\n{} https://win-big.xyz/{i}\r\n",
            body.join(" ")
        )
    } else {
        format!(
            "From: Ana <ana@example.org>\r\nSubject: Notes for the project {i}\r\n\
             Message-ID: <h{i}@example.org>\r\nDate: Mon, 1 Dec 2025 10:00:00 +0000\r\n\r\n{}\r\n",
            body.join(" ")
        )
    }
}

fn view(raw: &str) -> MessageView {
    MessageView::parse(raw.as_bytes(), &Limits::default())
}

async fn learn(listener: &dyn TrainingListener, raw: &str, label: Label, source: Source) {
    let view = view(raw);
    let event = Trained {
        view: &view,
        raw: raw.as_bytes(),
        label,
        previous: None,
        source,
        account: None,
        org: None,
        domain: None,
        given: rp_spam::Given::secs(crate::unix_now()),
    };
    listener.trained(&event).await.unwrap();
}

async fn feed(env: &Env, per_class: usize, offset: usize) {
    let listener = env.models.corpus_listener();
    for i in offset..offset + per_class {
        learn(&*listener, &raw(i, true), Label::Spam, Source::Admin).await;
        learn(&*listener, &raw(i, false), Label::Ham, Source::Import).await;
    }
}

async fn counts(env: &Env) -> (i64, i64) {
    let c = env.spam().corpus_counts(env.space().await).await.unwrap();
    (c.spam, c.ham)
}

#[tokio::test]
async fn the_corpus_takes_admin_training_always_and_user_feedback_only_when_allowed() {
    let env = env(10).await;
    let listener = env.models.corpus_listener();
    learn(&*listener, &raw(1, true), Label::Spam, Source::Admin).await;
    learn(&*listener, &raw(2, false), Label::Ham, Source::User).await;
    assert_eq!(counts(&env).await, (1, 0));
    // The same message again counts once.
    learn(&*listener, &raw(1, true), Label::Spam, Source::Import).await;
    assert_eq!(counts(&env).await, (1, 0));

    let mut opted_in = settings(10);
    opted_in.ml.learn_from_feedback = true;
    env.engine.set_settings(opted_in, 2);
    learn(&*listener, &raw(2, false), Label::Ham, Source::User).await;
    assert_eq!(counts(&env).await, (1, 1));
    // A correction flips the label of the same message.
    learn(&*listener, &raw(1, true), Label::Ham, Source::User).await;
    assert_eq!(counts(&env).await, (0, 2));
    let stored = env
        .spam()
        .corpus_page("ham", env.space().await, None, 10)
        .await
        .unwrap();
    assert!(stored.iter().all(|s| !s.features.is_empty()));
    assert_eq!(env.engine.metrics().snapshot().training.get("ml"), Some(&4));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_training_job_stores_and_activates_a_version_that_every_node_loads() {
    let env = env(20).await;
    feed(&env, 40, 0).await;
    let job = env.models.request_training("root").await.unwrap();
    assert_eq!(job.state, JOB_QUEUED);
    let report = env.models.run_one_job().await.unwrap().unwrap();
    assert!(report.activated, "{report:?}");
    assert_eq!(report.compared_with, None);
    assert_eq!(report.samples, 80);
    assert!(report.validation.samples > 0);

    let job = env.spam().spam_job(&job.id).await.unwrap().unwrap();
    assert_eq!(job.state, JOB_DONE);
    let progress: serde_json::Value = serde_json::from_str(&job.progress).unwrap();
    assert_eq!(progress["activated"], true);
    assert_eq!(progress["version"], report.version);

    // This node loaded it when the job ended; another node on its reload.
    assert_eq!(env.analyzer.version(), Some(report.version));
    assert_eq!(
        env.models.reload_model().await.unwrap(),
        Reloaded::Unchanged
    );
    let (other, models) = env.node("node-b");
    assert_eq!(other.version(), None);
    assert_eq!(
        models.reload_model().await.unwrap(),
        Reloaded::Installed(report.version)
    );
    assert_eq!(
        env.engine.metrics().snapshot().model_version,
        report.version
    );

    // It tells the classes apart.
    let ml = rp_spam::settings::Ml::default();
    let p = |raw: &str| {
        other.score(&view(raw), None, &ml).unwrap().facts.unwrap()["probability"]
            .as_f64()
            .unwrap()
    };
    assert!(p(&raw(1000, true)) > 0.5);
    assert!(p(&raw(1000, false)) < 0.5);

    let overview = env.models.overview().await.unwrap();
    assert_eq!(overview.versions.len(), 1);
    assert!(overview.versions[0].active);
    assert_eq!((overview.corpus.spam, overview.corpus.ham), (40, 40));
    let metrics: serde_json::Value = serde_json::from_str(&overview.versions[0].metrics).unwrap();
    assert!(metrics["validation"]["accuracy"].as_f64().unwrap() > 0.5);
    assert_eq!(metrics["judgement"]["activate"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_training_is_judged_against_the_active_version_on_the_same_split() {
    let env = env(20).await;
    feed(&env, 40, 0).await;
    env.models.request_training("root").await.unwrap();
    let first = env.models.run_one_job().await.unwrap().unwrap();
    feed(&env, 10, 40).await;
    env.models.request_training("root").await.unwrap();
    let second = env.models.run_one_job().await.unwrap().unwrap();
    assert!(second.version > first.version);
    assert_eq!(second.compared_with, Some(first.version));
    let active = second.active_validation.clone().unwrap();
    assert_eq!(active.samples, second.validation.samples);
    let judgement = control::judge(&second.validation, Some(&active));
    assert_eq!(second.activated, judgement.activate, "{second:?}");
    assert_eq!(second.reason, judgement.reason);
    let active_now = env.spam().active_model().await.unwrap().unwrap();
    let expected = if second.activated {
        second.version
    } else {
        first.version
    };
    assert_eq!(active_now.version, expected);
    assert_eq!(env.analyzer.version(), Some(expected));
}

#[tokio::test]
async fn a_training_below_the_minimum_fails_its_job_and_stores_nothing() {
    let env = env(20).await;
    feed(&env, 5, 0).await;
    let job = env.models.request_training("root").await.unwrap();
    assert_eq!(env.models.run_one_job().await.unwrap(), None);
    let job = env.spam().spam_job(&job.id).await.unwrap().unwrap();
    assert_eq!(job.state, JOB_FAILED);
    assert!(
        job.error.as_deref().unwrap().contains("not enough samples"),
        "{job:?}"
    );
    assert!(env.spam().models().await.unwrap().is_empty());
    // Nothing else is queued.
    assert_eq!(env.models.run_one_job().await.unwrap(), None);
}

async fn store_version(env: &Env, bytes: Vec<u8>, bits: i64) -> ModelRecord {
    env.spam()
        .insert_model(
            NewModel {
                id: uuid::Uuid::now_v7().to_string(),
                created_at: unix_now(),
                dimension_bits: bits,
                feature_space: env.space().await,
                weights: bytes,
                metrics: "{}".into(),
                samples: 0,
                created_by: "test".into(),
            },
            None,
        )
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn rollback_activates_an_older_version_and_refuses_what_cannot_be_used() {
    let env = env(20).await;
    let old = store_version(
        &env,
        LogisticModel::zeros(12, &env.key().await).to_bytes(),
        12,
    )
    .await;
    let new = store_version(
        &env,
        LogisticModel::zeros(12, &env.key().await).to_bytes(),
        12,
    )
    .await;
    assert_eq!(
        env.models.activate(&new.id).await.unwrap(),
        Reloaded::Installed(new.version)
    );
    let revision = env.mail.store.antispam_revision().await.unwrap();
    assert_eq!(
        env.models.activate(&old.id).await.unwrap(),
        Reloaded::Installed(old.version)
    );
    assert!(env.mail.store.antispam_revision().await.unwrap() > revision);
    assert_eq!(env.analyzer.version(), Some(old.version));
    assert_eq!(env.spam().active_model().await.unwrap().unwrap().id, old.id);

    assert!(matches!(
        env.models.activate("nope").await,
        Err(ModelError::NotFound)
    ));
    let mut corrupt = LogisticModel::zeros(12, &env.key().await).to_bytes();
    corrupt[100] ^= 1;
    let corrupt = store_version(&env, corrupt, 12).await;
    assert!(matches!(
        env.models.activate(&corrupt.id).await,
        Err(ModelError::Unusable(_))
    ));
    let foreign = LogisticModel::zeros(12, &env.key().await)
        .with_extractor_version(rp_spam::features::EXTRACTOR_VERSION + 1)
        .to_bytes();
    let foreign = store_version(&env, foreign, 12).await;
    assert!(matches!(
        env.models.activate(&foreign.id).await,
        Err(ModelError::Unusable(_))
    ));
    let wide = store_version(
        &env,
        LogisticModel::zeros(14, &env.key().await).to_bytes(),
        14,
    )
    .await;
    assert!(matches!(
        env.models.activate(&wide.id).await,
        Err(ModelError::DimensionBits {
            model: 14,
            settings: 12
        })
    ));
    // Nothing refused was activated.
    assert_eq!(env.spam().active_model().await.unwrap().unwrap().id, old.id);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_scheduler_queues_one_training_when_due_on_one_node() {
    let env = env(20).await;
    let (_, other) = env.node("node-b");
    let now = unix_now();
    // Not enough samples yet.
    assert!(!env.models.schedule_once(now).await.unwrap());
    feed(&env, 25, 0).await;
    assert!(env.models.schedule_once(now).await.unwrap());
    // Queued already; and the other node does not hold the lease.
    assert!(!env.models.schedule_once(now).await.unwrap());
    assert!(!other.schedule_once(now).await.unwrap());
    let report = env.models.run_one_job().await.unwrap().unwrap();
    assert!(report.activated);
    // A recent version: not due; an old one without new samples: not due.
    assert!(!env.models.schedule_once(now + 10).await.unwrap());
    assert!(!env.models.schedule_once(now + 7300).await.unwrap());
    let mut sample = env
        .spam()
        .corpus_page("spam", env.space().await, None, 1)
        .await
        .unwrap()
        .remove(0);
    sample.digest = vec![7; 32];
    sample.created_at = now + 3600;
    env.spam().put_corpus_sample(sample).await.unwrap();
    assert!(env.models.schedule_once(now + 7300).await.unwrap());
    let jobs = env.spam().spam_jobs(10).await.unwrap();
    assert_eq!(jobs.len(), 2);
    assert!(jobs.iter().all(|j| j.kind == JOB_TRAIN_MODEL));
    assert_eq!(jobs[0].created_by, "scheduler");
}

#[tokio::test]
async fn the_scheduler_trims_the_corpus_to_its_bound_keeping_the_newest() {
    let env = env(10).await;
    feed(&env, 12, 0).await;
    let newest = env
        .spam()
        .corpus_page("ham", env.space().await, None, 1)
        .await
        .unwrap()
        .remove(0);
    let mut bounded = settings(10);
    bounded.ml.max_corpus = 8;
    env.engine.set_settings(bounded, 2);
    env.models.schedule_once(unix_now()).await.unwrap();
    assert_eq!(counts(&env).await, (8, 8));
    let kept = env
        .spam()
        .corpus_page("ham", env.space().await, None, 1)
        .await
        .unwrap();
    assert_eq!(kept[0].digest, newest.digest);
}

/// A port that answers at once from memory, with hooks.
struct Script {
    models: Vec<(Head, Vec<u8>)>,
    active: Option<String>,
    activation: Option<i64>,
    activations: i64,
    counts: CorpusCounts,
    /// `(spam, created_at, digest, features)`, any order.
    corpus: Vec<(bool, i64, u8, usize)>,
    calls: Vec<&'static str>,
    lease: Vec<bool>,
    /// Activated, in order, while the model is fitted.
    during_fit: Vec<String>,
    vanish_on_weights: bool,
    /// The job is cancelled right after the renewal of this step said yes.
    cancel_after: Option<&'static str>,
    cancelled: bool,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            models: Vec::new(),
            active: None,
            activation: None,
            activations: 0,
            counts: CorpusCounts {
                spam: 50,
                ham: 50,
                newest: Some(1),
            },
            corpus: (0..100u8)
                .map(|i| (i % 2 == 0, i64::from(i / 2), i, 4))
                .collect(),
            calls: Vec::new(),
            lease: Vec::new(),
            during_fit: Vec::new(),
            vanish_on_weights: false,
            cancel_after: None,
            cancelled: false,
        }
    }
}

impl Script {
    fn set_active(&mut self, id: &str) {
        if self.active.as_deref() != Some(id) {
            self.activations += 1;
            self.activation = Some(self.activations);
            self.active = Some(id.to_owned());
        }
    }

    fn head(&self, id: &str) -> Option<Head> {
        let mut head = self.models.iter().find(|m| m.0.id == id)?.0.clone();
        head.activation = if self.active.as_deref() == Some(id) {
            self.activation
        } else {
            None
        };
        Some(head)
    }
}

struct ScriptPort(Mutex<Script>);

impl ScriptPort {
    fn with(&self) -> std::sync::MutexGuard<'_, Script> {
        self.0.lock().unwrap()
    }

    fn add(&self, bytes: Vec<u8>) -> String {
        let mut s = self.with();
        let version = s.models.len() as i64 + 1;
        let id = format!("v{version}");
        s.models.push((
            Head {
                id: id.clone(),
                version,
                bits: 10,
                feature_space: 1,
                activation: None,
            },
            bytes,
        ));
        id
    }

    fn activate_now(&self, id: &str) {
        self.with().set_active(id);
    }
}

fn ready<T: Send + 'static>(value: T) -> BoxFuture<'static, PortResult<T>> {
    Box::pin(std::future::ready(Ok(value)))
}

fn test_key() -> FeatureKey {
    FeatureKey::from_secret(&[5; 32])
}

impl Port for ScriptPort {
    fn key(&self) -> BoxFuture<'_, PortResult<FeatureKey>> {
        ready(test_key())
    }

    fn active(&self) -> BoxFuture<'_, PortResult<Option<Head>>> {
        let mut s = self.with();
        s.calls.push("active");
        let head = s.active.clone().and_then(|id| s.head(&id));
        ready(head)
    }

    fn head<'a>(&'a self, id: &'a str) -> BoxFuture<'a, PortResult<Option<Head>>> {
        ready(self.with().head(id))
    }

    fn weights<'a>(&'a self, id: &'a str) -> BoxFuture<'a, PortResult<Option<Vec<u8>>>> {
        let mut s = self.with();
        s.calls.push("weights");
        let bytes = if s.vanish_on_weights {
            None
        } else {
            s.models.iter().find(|m| m.0.id == id).map(|m| m.1.clone())
        };
        ready(bytes)
    }

    fn counts(&self) -> BoxFuture<'_, PortResult<CorpusCounts>> {
        let mut s = self.with();
        s.calls.push("counts");
        ready(s.counts)
    }

    fn page(
        &self,
        label: Label,
        after: Option<CorpusCursor>,
        limit: i64,
    ) -> BoxFuture<'_, PortResult<Vec<CorpusSample>>> {
        let mut s = self.with();
        s.calls.push("page");
        let mut rows: Vec<(i64, u8, usize)> = s
            .corpus
            .iter()
            .filter(|r| r.0 == (label == Label::Spam))
            .map(|r| (r.1, r.2, r.3))
            .collect();
        rows.sort_by_key(|r| std::cmp::Reverse((r.0, r.1)));
        let page = rows
            .into_iter()
            .filter(|r| {
                after
                    .as_ref()
                    .is_none_or(|(t, d, _)| (r.0, vec![r.1; 32]) < (*t, d.clone()))
            })
            .take(limit as usize)
            .map(|(at, digest, n)| CorpusSample {
                digest: vec![digest; 32],
                label: label.as_str().into(),
                source: "admin".into(),
                feature_space: 1,
                features: (0..n as u32)
                    .flat_map(|i| [i.to_le_bytes(), 0.5f32.to_le_bytes()].concat())
                    .collect(),
                org: None,
                account: None,
                created_at: at,
                label_order: Vec::new(),
            })
            .collect();
        ready(page)
    }

    fn fit(&self, request: FitRequest) -> BoxFuture<'_, PortResult<Result<Fit, TrainError>>> {
        let mut s = self.with();
        s.calls.push("fit");
        for id in std::mem::take(&mut s.during_fit) {
            s.set_active(&id);
        }
        let fit = Fit {
            model: LogisticModel::zeros(10, &test_key()),
            validation: rp_spam::ml::Evaluation {
                log_loss: 0.1,
                samples: request.samples.len() as u64,
                ..Default::default()
            },
            active_validation: request.active.map(|_| rp_spam::ml::Evaluation {
                log_loss: 0.2,
                ..Default::default()
            }),
            training_samples: 0,
            validation_samples: 0,
            epochs: 1,
            best_epoch: 1,
        };
        ready(Ok(fit))
    }

    fn insert(
        &self,
        _: NewVersion,
        fence: Option<JobFence>,
    ) -> BoxFuture<'_, PortResult<Option<Head>>> {
        if fence.is_some() && self.with().cancelled {
            self.with().calls.push("insert refused");
            return ready(None);
        }
        self.with().calls.push("insert");
        let id = self.add(LogisticModel::zeros(10, &test_key()).to_bytes());
        ready(self.with().head(&id))
    }

    fn activate<'a>(
        &'a self,
        id: &'a str,
        guard: ActiveGuard,
        fence: Option<JobFence>,
    ) -> BoxFuture<'a, PortResult<Activation>> {
        let mut s = self.with();
        if fence.is_some() && s.cancelled {
            s.calls.push("activate refused");
            return ready(Activation::Fenced);
        }
        s.calls.push("activate");
        let outcome = match guard {
            ActiveGuard::Expect(expected) if expected != s.activation => Activation::Changed {
                active: s.active.clone(),
            },
            _ => {
                s.set_active(id);
                Activation::Activated
            }
        };
        ready(outcome)
    }
}

impl Lease for ScriptPort {
    fn renew<'a>(&'a self, progress: &'a str) -> BoxFuture<'a, PortResult<bool>> {
        let mut s = self.with();
        s.calls.push("renew");
        let yes = !s.cancelled
            && if s.lease.is_empty() {
                true
            } else {
                s.lease.remove(0)
            };
        if yes && s.cancel_after.is_some_and(|step| progress.contains(step)) {
            s.cancelled = true;
        }
        ready(yes)
    }

    fn fence(&self) -> JobFence {
        JobFence {
            job: "j".into(),
            owner: "me".into(),
        }
    }
}

fn script() -> ScriptPort {
    ScriptPort(Mutex::new(Script::default()))
}

fn options() -> TrainOptions {
    let mut config = TrainConfig::from_settings(&rp_spam::settings::Ml::default());
    config.min_samples = 10;
    config.bits = 10;
    TrainOptions {
        config,
        max_per_class: 100,
        budget_bytes: 1 << 20,
        page: 10,
        created_by: "test".into(),
    }
}

/// The samples a training got, from the fit's validation count.
async fn trained_on(port: &ScriptPort, options: &TrainOptions) -> Result<u64, TrainFailure> {
    Ok(control::train(port, port, options)
        .await?
        .validation
        .samples)
}

#[tokio::test]
async fn loading_takes_the_newest_samples_within_both_bounds() {
    // At most max_per_class of each class.
    let port = script();
    let mut bounded = options();
    bounded.max_per_class = 20;
    assert_eq!(trained_on(&port, &bounded).await.unwrap(), 40);
    // Half the memory budget per class: 4 features of 8 bytes and 64 bytes
    // of overhead each, so 12 samples' worth stops at 12 of each.
    let port = script();
    let mut tight = options();
    tight.budget_bytes = 2 * 12 * (4 * 8 + 64);
    let report = control::train(&port, &port, &tight).await.unwrap();
    assert_eq!(report.samples, 24);
    assert!(report.truncated);
    // A budget below the minimum loads too few to train.
    let port = script();
    let mut starved = options();
    starved.budget_bytes = 2 * 5 * (4 * 8 + 64);
    assert_eq!(
        control::train(&port, &port, &starved).await.unwrap_err(),
        TrainFailure::NotEnoughLoaded {
            spam: 5,
            ham: 5,
            min: 10
        }
    );
    assert!(!port.with().calls.contains(&"fit"));
}

#[tokio::test]
async fn loading_pages_until_a_short_page_and_renews_on_long_loads() {
    let port = script();
    let mut small = options();
    small.page = 3;
    assert_eq!(trained_on(&port, &small).await.unwrap(), 100);
    let calls = port.with().calls.clone();
    // 50 per class in pages of 3: 16 full pages and a short one each.
    assert_eq!(calls.iter().filter(|c| **c == "page").count(), 34);
    // Loading, every 16 pages (twice), training, storing, activating.
    assert_eq!(calls.iter().filter(|c| **c == "renew").count(), 6);
    // Exactly full pages end with an empty one.
    let port = script();
    let mut exact = options();
    exact.page = 10;
    trained_on(&port, &exact).await.unwrap();
    assert_eq!(
        port.with().calls.iter().filter(|c| **c == "page").count(),
        12
    );
}

#[tokio::test]
async fn a_job_cancelled_after_a_renewal_said_yes_stores_and_activates_nothing() {
    // Found by review: the store's fence, not the renewal, keeps rule 6.
    let port = script();
    port.with().cancel_after = Some("storing");
    assert_eq!(
        control::train(&port, &port, &options()).await.unwrap_err(),
        TrainFailure::Stale
    );
    assert!(port.with().calls.contains(&"insert refused"));
    assert!(port.with().models.is_empty());

    let port = script();
    port.with().cancel_after = Some("activating");
    assert_eq!(
        control::train(&port, &port, &options()).await.unwrap_err(),
        TrainFailure::Stale
    );
    assert!(port.with().calls.contains(&"activate refused"));
    assert_eq!(port.with().active, None);
}

#[tokio::test]
async fn an_activation_away_and_back_during_training_still_wins() {
    // Found by review: A, then B, then A again while it trained.
    let port = script();
    let a = port.add(LogisticModel::zeros(10, &test_key()).to_bytes());
    let b = port.add(LogisticModel::zeros(10, &test_key()).to_bytes());
    port.activate_now(&a);
    port.with().during_fit = vec![b, a.clone()];
    let report = control::train(&port, &port, &options()).await.unwrap();
    assert!(!report.activated, "{report:?}");
    assert_eq!(port.with().active, Some(a));
}

#[tokio::test]
async fn a_training_whose_rival_vanished_stops_instead_of_competing_with_nothing() {
    // Found by the model test (seed 29): the active version read before
    // training was replaced and deleted before its weights were read.
    let port = script();
    let id = port.add(LogisticModel::zeros(10, &test_key()).to_bytes());
    port.activate_now(&id);
    port.with().vanish_on_weights = true;
    let outcome = control::train(&port, &port, &options()).await;
    assert!(matches!(outcome, Err(TrainFailure::Port(_))), "{outcome:?}");
    assert!(!port.with().calls.contains(&"insert"));
}

#[tokio::test]
async fn an_activation_during_training_wins_over_the_trained_model() {
    let port = script();
    let first = port.add(LogisticModel::zeros(10, &test_key()).to_bytes());
    let chosen = port.add(LogisticModel::zeros(10, &test_key()).to_bytes());
    port.activate_now(&first);
    port.with().during_fit = vec![chosen.clone()];
    let report = control::train(&port, &port, &options()).await.unwrap();
    assert!(!report.activated);
    assert!(
        report.reason.contains("another version"),
        "{}",
        report.reason
    );
    assert_eq!(port.with().active, Some(chosen));
}

#[tokio::test]
async fn a_training_whose_job_was_taken_stores_nothing() {
    let port = script();
    // Loading and training renewals say yes, storing says no.
    port.with().lease = vec![true, true, false];
    let outcome = control::train(&port, &port, &options()).await;
    assert_eq!(outcome.unwrap_err(), TrainFailure::Stale);
    assert!(!port.with().calls.contains(&"insert"));
    // And one taken between storing and activating stores but activates
    // nothing.
    let port = script();
    port.with().lease = vec![true, true, true, false];
    assert_eq!(
        control::train(&port, &port, &options()).await.unwrap_err(),
        TrainFailure::Stale
    );
    let calls = port.with().calls.clone();
    assert!(calls.contains(&"insert") && !calls.contains(&"activate"));
}

#[tokio::test]
async fn a_training_below_the_minimum_loads_nothing() {
    let port = script();
    port.with().counts.ham = 9;
    let outcome = control::train(&port, &port, &options()).await;
    assert!(matches!(
        outcome,
        Err(TrainFailure::NotEnoughSamples {
            spam: 50,
            ham: 9,
            min: 10
        })
    ));
    assert_eq!(port.with().calls, ["counts"]);
}

#[tokio::test]
async fn a_broken_active_version_is_refused_once_and_not_loaded_again() {
    let port = script();
    let mut broken = LogisticModel::zeros(10, &test_key()).to_bytes();
    broken[40] ^= 1;
    let id = port.add(broken);
    port.activate_now(&id);
    let node = Node::new(Arc::new(MlAnalyzer::new()), Arc::new(Metrics::default()));
    node.analyzer().set_model(Some(Arc::new(
        LogisticModel::zeros(10, &test_key()).with_version(99),
    )));
    assert!(matches!(
        node.reload(&port).await.unwrap(),
        Reloaded::Cleared(_)
    ));
    assert_eq!(node.analyzer().version(), None);
    port.with().calls.clear();
    assert_eq!(node.reload(&port).await.unwrap(), Reloaded::Unchanged);
    assert_eq!(port.with().calls, ["active"]);
    // A store that fails leaves the node as it is.
    struct Down;
    impl Port for Down {
        fn key(&self) -> BoxFuture<'_, PortResult<FeatureKey>> {
            unreachable!()
        }
        fn active(&self) -> BoxFuture<'_, PortResult<Option<Head>>> {
            Box::pin(std::future::ready(Err(PortError("down".into()))))
        }
        fn head<'a>(&'a self, _: &'a str) -> BoxFuture<'a, PortResult<Option<Head>>> {
            unreachable!()
        }
        fn weights<'a>(&'a self, _: &'a str) -> BoxFuture<'a, PortResult<Option<Vec<u8>>>> {
            unreachable!()
        }
        fn counts(&self) -> BoxFuture<'_, PortResult<CorpusCounts>> {
            unreachable!()
        }
        fn page(
            &self,
            _: Label,
            _: Option<CorpusCursor>,
            _: i64,
        ) -> BoxFuture<'_, PortResult<Vec<CorpusSample>>> {
            unreachable!()
        }
        fn fit(&self, _: FitRequest) -> BoxFuture<'_, PortResult<Result<Fit, TrainError>>> {
            unreachable!()
        }
        fn insert(
            &self,
            _: NewVersion,
            _: Option<JobFence>,
        ) -> BoxFuture<'_, PortResult<Option<Head>>> {
            unreachable!()
        }
        fn activate<'a>(
            &'a self,
            _: &'a str,
            _: ActiveGuard,
            _: Option<JobFence>,
        ) -> BoxFuture<'a, PortResult<Activation>> {
            unreachable!()
        }
    }
    node.analyzer().set_model(Some(Arc::new(
        LogisticModel::zeros(10, &test_key()).with_version(7),
    )));
    assert!(node.reload(&Down).await.is_err());
    assert_eq!(node.analyzer().version(), Some(7));
}

#[test]
fn a_training_is_due_only_with_new_samples_after_the_period() {
    let counts = CorpusCounts {
        spam: 30,
        ham: 30,
        newest: Some(5000),
    };
    assert!(control::due(5000, 1, None, &counts, 20, false));
    assert!(!control::due(5000, 1, None, &counts, 20, true));
    assert!(!control::due(5000, 0, None, &counts, 20, false));
    assert!(!control::due(5000, 1, None, &counts, 31, false));
    let few_ham = CorpusCounts { ham: 19, ..counts };
    assert!(!control::due(5000, 1, None, &few_ham, 20, false));
    let few_spam = CorpusCounts { spam: 19, ..counts };
    assert!(!control::due(5000, 1, None, &few_spam, 20, false));
    assert!(!control::due(5000, 1, Some(4000), &counts, 20, false));
    assert!(control::due(7600, 1, Some(4000), &counts, 20, false));
    assert!(!control::due(7600, 1, Some(5000), &counts, 20, false));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_training_waits_a_period_before_it_is_queued_again() {
    // Found by review: due() looked at versions only, so a training that
    // failed every time was queued again every scheduler round.
    let env = env(20).await;
    let now = unix_now();
    for i in 0..25u8 {
        for (label, base) in [("spam", 0u8), ("ham", 100)] {
            env.spam()
                .put_corpus_sample(CorpusSample {
                    digest: vec![base + i; 32],
                    label: label.into(),
                    source: "admin".into(),
                    feature_space: env.space().await,
                    // Not a whole number of pairs: unreadable.
                    features: vec![1, 2, 3],
                    org: None,
                    account: None,
                    created_at: now,
                    label_order: Vec::new(),
                })
                .await
                .unwrap();
        }
    }
    assert!(env.models.schedule_once(now).await.unwrap());
    assert_eq!(env.models.run_one_job().await.unwrap(), None);
    let job = env.spam().spam_jobs(1).await.unwrap().remove(0);
    assert_eq!(job.state, JOB_FAILED);
    assert!(
        job.error.as_deref().unwrap().contains("could be loaded"),
        "{job:?}"
    );
    let ended = env.spam().last_model_job_end().await.unwrap().unwrap();
    assert!(!env.models.schedule_once(ended + 300).await.unwrap());
    // A period later, with new samples, it is tried again.
    let mut fresh = env
        .spam()
        .corpus_page("spam", env.space().await, None, 1)
        .await
        .unwrap()
        .remove(0);
    fresh.digest = vec![99; 32];
    fresh.created_at = ended + 10;
    env.spam().put_corpus_sample(fresh).await.unwrap();
    assert!(env.models.schedule_once(ended + 3700).await.unwrap());
}

#[tokio::test]
async fn only_the_node_holding_the_scheduler_lease_queues() {
    let env = env(20).await;
    let (_, other) = env.node("node-b");
    let now = unix_now();
    // Node A takes the lease while there is nothing to do.
    assert!(!env.models.schedule_once(now).await.unwrap());
    feed(&env, 25, 0).await;
    assert!(!other.schedule_once(now + 1).await.unwrap());
    assert!(env.spam().spam_jobs(10).await.unwrap().is_empty());
    assert!(env.models.schedule_once(now + 1).await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_training_deletes_old_versions_and_activations_tell_the_sync_loop() {
    let env = env(20).await;
    for _ in 0..12 {
        store_version(
            &env,
            LogisticModel::zeros(12, &env.key().await).to_bytes(),
            12,
        )
        .await;
    }
    feed(&env, 25, 0).await;
    let mut notices = env.mail.subscribe(crate::antispam::ANTISPAM_CHANNEL);
    env.models.request_training("root").await.unwrap();
    let report = env.models.run_one_job().await.unwrap().unwrap();
    assert!(report.activated);
    let versions = env.spam().models().await.unwrap();
    assert_eq!(versions.len(), 10);
    assert!(versions.iter().any(|v| v.active));
    tokio::time::timeout(std::time::Duration::from_secs(5), notices.changed())
        .await
        .expect("a training's activation is announced");

    let mut notices = env.mail.subscribe(crate::antispam::ANTISPAM_CHANNEL);
    let older = versions.last().unwrap().id.clone();
    env.models.activate(&older).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), notices.changed())
        .await
        .expect("an administrator's activation is announced");
}

#[tokio::test]
async fn a_claimed_job_holds_its_lease_longer_than_a_fit_may_take() {
    let env = env(20).await;
    let job = env.models.queue_training("root").await.unwrap();
    let now = unix_now();
    let claimed = env
        .spam()
        .claim_model_job("node-a", now, now + JOB_LEASE.as_secs() as i64)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claimed.id, job.id);
    let lease = JobLease {
        store: env.mail.store.clone(),
        id: job.id.clone(),
        owner: "node-a".into(),
    };
    assert!(lease.renew("{}").await.unwrap());
    let renewed = env.spam().spam_job(&job.id).await.unwrap().unwrap();
    let held = renewed.lease_until.unwrap() - unix_now();
    assert!(held > FIT_TIMEOUT.as_secs() as i64, "{held}");
}

#[tokio::test]
async fn a_version_that_vanishes_during_a_reload_leaves_the_node_as_it_was() {
    let port = script();
    let id = port.add(LogisticModel::zeros(10, &test_key()).to_bytes());
    port.activate_now(&id);
    port.with().vanish_on_weights = true;
    let node = Node::new(Arc::new(MlAnalyzer::new()), Arc::new(Metrics::default()));
    node.analyzer().set_model(Some(Arc::new(
        LogisticModel::zeros(10, &test_key()).with_version(7),
    )));
    assert!(node.reload(&port).await.is_err());
    assert_eq!(node.analyzer().version(), Some(7));
    // And the next reload, once it can read it, loads it.
    port.with().vanish_on_weights = false;
    assert_eq!(node.reload(&port).await.unwrap(), Reloaded::Installed(1));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_corpus_holds_features_hashed_with_the_installation_key() {
    let env = env(10).await;
    let listener = env.models.corpus_listener();
    let message = raw(1, true);
    learn(&*listener, &message, Label::Spam, Source::Admin).await;
    let stored = env
        .spam()
        .corpus_page("spam", env.space().await, None, 1)
        .await
        .unwrap()
        .remove(0);
    // The key comes from the installation secret, the same on every node.
    let secret = env
        .mail
        .store
        .spam()
        .spam_token_key(&[0; 32])
        .await
        .unwrap();
    let key = FeatureKey::from_secret(&secret);
    assert_eq!(key, env.key().await);
    assert_eq!(stored.feature_space, key.space());
    let view = view(&message);
    let auth = AuthFacts::from_view(&view);
    assert_eq!(
        stored.features,
        features::extract(&view, Some(&auth), &key).to_bytes()
    );
    assert_ne!(
        stored.features,
        features::extract(&view, Some(&auth), &FeatureKey::from_secret(&[1; 32])).to_bytes()
    );
    // The row names the message by a keyed digest, not by its own.
    assert_ne!(stored.digest, view.digest.to_vec());
    assert_eq!(
        stored.digest,
        rp_spam::features::CorpusKey::from_secret(&secret)
            .digest(&view.digest)
            .to_vec()
    );
    // A version trained under another key is not activated or loaded.
    let other = store_version(
        &env,
        LogisticModel::zeros(12, &FeatureKey::from_secret(&[1; 32])).to_bytes(),
        12,
    )
    .await;
    assert!(matches!(
        env.models.activate(&other.id).await,
        Err(ModelError::Unusable(_))
    ));
    env.spam()
        .activate_model(&other.id, ActiveGuard::Any, None, unix_now())
        .await
        .unwrap();
    assert!(matches!(
        env.models.reload_model().await.unwrap(),
        Reloaded::Cleared(_) | Reloaded::Unchanged
    ));
    assert_eq!(env.analyzer.version(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn corpus_rows_go_with_the_account_and_expire_after_corpus_days() {
    use crate::admin::NewUser;
    let env = env(10).await;
    env.mail.create_domain("example.org").await.unwrap();
    let user = env
        .mail
        .add_user(NewUser {
            address: "ana@example.org".into(),
            display_name: "Ana".into(),
            // Never used to sign in: generated, not written here.
            password: rp_core::AccountId::generate().to_string(),
            quota_bytes: None,
            grants: vec![],
            directory: None,
        })
        .await
        .unwrap();
    let account = user.account.id.to_string();
    let org = user.account.org_id.to_string();
    let listener = env.models.corpus_listener();
    let message = raw(7, false);
    let view = view(&message);
    listener
        .trained(&Trained {
            view: &view,
            raw: message.as_bytes(),
            label: Label::Ham,
            previous: None,
            source: Source::Admin,
            account: Some(&account),
            org: Some(&org),
            domain: Some("example.org"),
            given: rp_spam::Given::secs(crate::unix_now()),
        })
        .await
        .unwrap();
    learn(&*listener, &raw(8, true), Label::Spam, Source::Import).await;
    let row = env
        .spam()
        .corpus_page("ham", env.space().await, None, 1)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(row.account, Some(user.account.id));
    assert_eq!(row.org, Some(user.account.org_id));
    env.mail.delete_user(None, user.account.id).await.unwrap();
    assert_eq!(counts(&env).await, (1, 0));

    // An old sample expires at the next scheduler round; a recent one stays.
    let now = unix_now();
    let mut old = env
        .spam()
        .corpus_page("spam", env.space().await, None, 1)
        .await
        .unwrap()
        .remove(0);
    old.digest = vec![1; 32];
    old.created_at = now - 366 * 86_400;
    env.spam().put_corpus_sample(old).await.unwrap();
    assert_eq!(counts(&env).await, (2, 0));
    env.models.schedule_once(now).await.unwrap();
    assert_eq!(counts(&env).await, (1, 0));
}

async fn learn_for(
    listener: &dyn TrainingListener,
    raw: &str,
    label: Label,
    org: &str,
    previous: Option<Label>,
) {
    let view = view(raw);
    listener
        .trained(&Trained {
            view: &view,
            raw: raw.as_bytes(),
            label,
            previous,
            source: Source::Admin,
            account: None,
            org: Some(org),
            domain: None,
            given: rp_spam::Given::secs(crate::unix_now()),
        })
        .await
        .unwrap();
}

/// Rule 7 (docs/spam-engine.md): a newsletter both organizations receive
/// is spam to one and ham to the other, and each keeps its own label.
#[tokio::test(flavor = "multi_thread")]
async fn two_organizations_label_one_message_each_in_its_own_row() {
    let env = env(10).await;
    let a = env.mail.create_org("a").await.unwrap().to_string();
    let b = env.mail.create_org("b").await.unwrap().to_string();
    let listener = env.models.corpus_listener();
    let newsletter = raw(3, true);
    learn_for(&*listener, &newsletter, Label::Spam, &a, None).await;
    learn_for(&*listener, &newsletter, Label::Ham, &b, None).await;
    assert_eq!(counts(&env).await, (1, 1));
    let owner = |rows: Vec<CorpusSample>| rows.into_iter().map(|r| r.org_key()).collect::<Vec<_>>();
    let space = env.space().await;
    assert_eq!(
        owner(
            env.spam()
                .corpus_page("spam", space, None, 10)
                .await
                .unwrap()
        ),
        std::slice::from_ref(&a)
    );
    assert_eq!(
        owner(
            env.spam()
                .corpus_page("ham", space, None, 10)
                .await
                .unwrap()
        ),
        std::slice::from_ref(&b)
    );
    // A correction in A flips A's row and leaves B's.
    learn_for(&*listener, &newsletter, Label::Ham, &a, Some(Label::Spam)).await;
    assert_eq!(counts(&env).await, (0, 2));
    let mut ham = owner(
        env.spam()
            .corpus_page("ham", space, None, 10)
            .await
            .unwrap(),
    );
    ham.sort();
    let mut both = vec![a, b];
    both.sort();
    assert_eq!(ham, both);
}

/// Docs/spam-engine.md 8, queue rule 10: the corpus keeps the label given
/// last, whatever order the events arrive in. An older label told late
/// (a retelling) never replaces a newer one, even within one second.
#[tokio::test(flavor = "multi_thread")]
async fn the_corpus_keeps_the_label_given_last() {
    let env = env(5).await;
    let listener = env.models.corpus_listener();
    let message = raw(9, false);
    let view = view(&message);
    let now = unix_now();
    let tell = |label, given| Trained {
        view: &view,
        raw: message.as_bytes(),
        label,
        previous: None,
        source: Source::Admin,
        account: None,
        org: None,
        domain: None,
        given,
    };
    let ana = rp_spam::Given::of_row(&uuid::Uuid::now_v7().simple().to_string(), now);
    let cid = rp_spam::Given::of_row(&uuid::Uuid::now_v7().simple().to_string(), now);
    assert!(ana < cid);
    // Cid's ham is told first; Ana's spam, given before, arrives late.
    listener.trained(&tell(Label::Ham, cid)).await.unwrap();
    listener.trained(&tell(Label::Spam, ana)).await.unwrap();
    assert_eq!(counts(&env).await, (0, 1));
    // A label given later does replace it.
    let later = rp_spam::Given::of_row(&uuid::Uuid::now_v7().simple().to_string(), now);
    listener.trained(&tell(Label::Spam, later)).await.unwrap();
    assert_eq!(counts(&env).await, (1, 0));
}
