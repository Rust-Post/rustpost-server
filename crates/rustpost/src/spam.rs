//! How `rustpost serve` puts the content filter together
//! (docs/spam-engine.md): the analyzers and their data sources, the
//! learners that listen to training, the buffered writers and the
//! background jobs. Each part is built here and nowhere else.

use crate::config::Config;
use anyhow::Context;
use rp_mail::Mail;
use rp_mail::SubmitObserver;
use rp_mail::spam::SpamRuntime;
use rp_mail::spam_campaign::{CampaignSource, CampaignTrainer};
use rp_mail::spam_reputation::{CorrespondentRecorder, ReputationSource, ReputationTrainer};
use rp_spam::TrainingListener;
use rp_store::Store;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;

type Shutdown = Box<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// How often the reputation and campaign data are purged.
const PURGE_EVERY: Duration = Duration::from_secs(24 * 3600);
/// How long a clean stop waits for each source's counters: one write
/// may take five seconds (rp_mail::spam_writer).
const WRITER_SHUTDOWN: Duration = Duration::from_secs(6);
/// How often expired quarantine and old disagreements are removed.
const HOUSEKEEPING_EVERY: Duration = Duration::from_secs(3600);

pub struct SpamParts {
    pub runtime: Arc<SpamRuntime>,
    /// The optional local models (docs/classify.md).
    pub classify: Arc<rp_mail::classify::ClassifyRuntime>,
    /// The key of the requests between nodes and AI nodes.
    pub ai_key: [u8; 32],
    /// The statistical model's service on this node.
    pub models: rp_mail::spam_model::Models,
    /// The feedback queue, training jobs and Bayes cleanup, once started.
    pub bayes: Option<Arc<rp_mail::spam_bayes::SpamBayes>>,
    /// Told about every message learned (docs/spam-engine.md 8).
    pub listeners: Vec<Arc<dyn TrainingListener>>,
    /// Told about every submission, besides the contacts.
    pub observers: Vec<Arc<dyn SubmitObserver>>,
    /// This process's name in leases: host, process and a random part,
    /// unique even for containers that share a host name and PID 1.
    pub node: String,
    /// The node's host name, for the status of the models.
    hostname: String,
    /// Background loops to start with the server.
    loops: Vec<Loop>,
    /// The buffered writers, which a command-line run needs too.
    writers: Vec<Loop>,
    /// What to flush when the server stops.
    shutdowns: Vec<Shutdown>,
}

impl SpamParts {
    /// Builds every part. Nothing runs until [`SpamParts::start`].
    pub async fn build(
        config: &Config,
        store: Arc<dyn Store>,
        mail: &Mail,
    ) -> anyhow::Result<Self> {
        let reputation = ReputationSource::new(store.clone())
            .await
            .context("setting up sender reputation")?;
        let campaigns = CampaignSource::new(store.clone())
            .await
            .context("setting up campaign detection")?;
        let metrics = Arc::new(rp_spam::Metrics::default());
        let rspamd_client = Arc::new(rp_spam::rspamd::Client::new());
        let rspamd = Arc::new(rp_spam::rspamd::RspamdAnalyzer::new(
            rspamd_client.clone(),
            metrics.clone(),
        ));
        let mut analyzers = rp_spam::offline_analyzers();
        analyzers.push(Arc::new(rp_spam::bayes::BayesAnalyzer::new(
            rp_mail::spam_bayes::analyzer_data(mail),
        )));
        // URL DNS lists ask with the same name servers as the inbound
        // filter; skipped while no list is configured.
        let servers = config.antispam.nameservers()?;
        let resolver = if servers.is_empty() {
            rp_antispam::Resolver::system()
        } else {
            rp_antispam::Resolver::with_nameservers(&servers)
        };
        match resolver {
            Ok(resolver) => analyzers.push(rp_spam::url_lists(
                Arc::new(resolver),
                Some(metrics.clone()),
            )),
            Err(error) => tracing::warn!(%error, "no DNS resolver: URL DNS lists are off"),
        }
        // Downloaded lists of dangerous hosts (urls.feeds): the loop below
        // downloads them, the analyzer reads what it published.
        let feed_shelf = Arc::new(rp_spam::url_feeds::Shelf::default());
        analyzers.push(rp_spam::url_feeds(feed_shelf.clone()));
        analyzers.push(Arc::new(rp_spam::reputation::ReputationAnalyzer::new(
            reputation.clone(),
        )));
        analyzers.push(Arc::new(rp_spam::campaign::CampaignAnalyzer::new(
            campaigns.clone(),
        )));
        analyzers.push(rspamd.clone());
        let ml = Arc::new(rp_spam::ml::MlAnalyzer::new());
        analyzers.push(ml.clone());
        // Where the local models live (docs/classify.md 1): the requests
        // between nodes are signed with a key of the installation secret.
        let mut candidate = [0u8; rp_spam::tokenize::SECRET_LEN];
        getrandom::fill(&mut candidate)
            .map_err(|e| anyhow::anyhow!("no randomness for the installation secret: {e}"))?;
        let secret = store
            .spam()
            .spam_token_key(&candidate)
            .await
            .context("reading the installation secret")?;
        let ai_key = rp_spam::remote::key(&secret);
        let publish = rspamd.clone();
        let mut publishers: Vec<rp_mail::spam::Publisher> =
            vec![Box::new(move |settings| publish.publish(settings))];
        let classify = if config.classify.holds_models() {
            tracing::info!("this node holds the local models (an AI node)");
            // Only a node told to hold models is warned: unset is the
            // default of every server, most of them built without models.
            if config.classify.models == Some(true) && !rp_classify::available() {
                tracing::warn!(
                    "[classify] models = true, but this server was built without model \
                     support (cargo feature `onnx`): no model will load"
                );
            }
            Arc::new(rp_mail::classify::ClassifyRuntime::new())
        } else {
            let nodes = config.classify.ai_nodes.clone();
            for node in config.classify.plaintext_nodes() {
                tracing::warn!(
                    node,
                    "the AI node is asked over plain HTTP: message text crosses the network \
                     in clear (use https://, or a network only the cluster reaches)"
                );
            }
            let transport = rp_spam::remote::http::HttpTransport::new(&nodes, ai_key)
                .map_err(|why| anyhow::anyhow!("[classify] ai_nodes: {why}"))?;
            let dispatcher = Arc::new(rp_spam::remote::Dispatcher::new(
                nodes,
                Arc::new(transport),
                Arc::new(rp_spam::breaker::SystemClock::default()),
                Some(metrics.clone()),
            ));
            let publish = dispatcher.clone();
            publishers.push(Box::new(move |_| publish.publish()));
            Arc::new(rp_mail::classify::ClassifyRuntime::client(dispatcher))
        };
        analyzers.push(classify.analyzer());
        let runtime = Arc::new(SpamRuntime::with_metrics(
            analyzers,
            metrics.clone(),
            publishers,
        ));
        let engine = runtime.engine.clone();
        let node = format!(
            "{}/{}/{}",
            config.hostname,
            std::process::id(),
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let models = rp_mail::spam_model::Models::new(mail, engine.clone(), ml, node.clone());
        let listeners: Vec<Arc<dyn TrainingListener>> = vec![
            Arc::new(
                ReputationTrainer::new(store.clone(), engine.clone())
                    .await
                    .context("setting up reputation feedback")?,
            ),
            Arc::new(CampaignTrainer::new(store.clone(), engine.clone())),
            models.corpus_listener(),
            Arc::new(rp_spam::rspamd::RspamdLearner::new(
                rspamd_client,
                metrics,
                {
                    let engine = engine.clone();
                    move || engine.settings().0
                },
            )),
        ];
        let observers: Vec<Arc<dyn SubmitObserver>> = vec![Arc::new(
            CorrespondentRecorder::new(store.clone(), engine.clone())
                .await
                .context("setting up correspondents")?,
        )];
        let mut loops: Vec<Loop> = Vec::new();
        let mut writers: Vec<Loop> = Vec::new();
        let mut shutdowns: Vec<Shutdown> = Vec::new();
        // The sources run their writers, and flush them on a clean stop.
        {
            let run = reputation.clone();
            writers.push(Loop::new("reputation writer", move || {
                let run = run.clone();
                async move {
                    run.run().await;
                    Ok(())
                }
            }));
            let run = campaigns.clone();
            writers.push(Loop::new("campaign writer", move || {
                let run = run.clone();
                async move {
                    run.run().await;
                    Ok(())
                }
            }));
            let stop = reputation.clone();
            shutdowns.push(Box::new(move || {
                let stop = stop.clone();
                Box::pin(async move { stop.shutdown(WRITER_SHUTDOWN).await })
            }));
            let stop = campaigns.clone();
            shutdowns.push(Box::new(move || {
                let stop = stop.clone();
                Box::pin(async move { stop.shutdown(WRITER_SHUTDOWN).await })
            }));
        }
        {
            let (store, engine, node) = (store.clone(), engine.clone(), node.clone());
            loops.push(Loop::new("reputation purge", move || {
                purge_loop(store.clone(), engine.clone(), node.clone())
            }));
        }
        // The statistical model: trainings, the retraining schedule, and
        // loading the active version (docs/spam-engine.md 5, ml).
        let jobs = models.clone();
        loops.push(Loop::new("model trainings", move || {
            let models = jobs.clone();
            async move {
                models.run_jobs().await;
                Ok(())
            }
        }));
        let scheduler = models.clone();
        loops.push(Loop::new("model schedule", move || {
            let models = scheduler.clone();
            async move {
                models.run_scheduler().await;
                Ok(())
            }
        }));
        let reload = models.clone();
        loops.push(Loop::new("model reload", move || {
            reload_loop(reload.clone())
        }));
        match rp_spam::url_feeds::HttpFetch::new() {
            Ok(fetch) => {
                let fetch: Arc<dyn rp_spam::url_feeds::Fetch> = Arc::new(fetch);
                let book = Arc::new(std::sync::Mutex::new(rp_spam::url_feeds::FeedBook::new()));
                let engine = engine.clone();
                loops.push(Loop::new("url feeds", move || {
                    let (book, fetch, shelf, engine) = (
                        book.clone(),
                        fetch.clone(),
                        feed_shelf.clone(),
                        engine.clone(),
                    );
                    async move {
                        rp_spam::url_feeds::run(book, fetch, shelf, move || engine.settings().0)
                            .await;
                        Ok(())
                    }
                }));
            }
            Err(error) => tracing::warn!(%error, "no HTTP client: URL feeds are off"),
        }
        Ok(Self {
            runtime,
            classify,
            ai_key,
            models,
            bayes: None,
            listeners,
            observers,
            node,
            hostname: config.hostname.clone(),
            loops,
            writers,
            shutdowns,
        })
    }

    /// Starts the background loops: settings sync, housekeeping, learning,
    /// classification, writers, purges, each supervised (a loop that ends
    /// or panics is logged and started again). `loaded` is the revision
    /// the runtime was loaded at.
    pub fn start(&mut self, tasks: &mut JoinSet<anyhow::Result<()>>, mail: &Mail, loaded: i64) {
        let (sync_mail, runtime) = (mail.clone(), self.runtime.clone());
        let revision = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(loaded));
        self.loops.push(Loop::new("settings sync", move || {
            let (mail, runtime) = (sync_mail.clone(), runtime.clone());
            let loaded = revision.load(std::sync::atomic::Ordering::Relaxed);
            async move {
                mail.sync_spam(runtime, loaded, rp_mail::antispam::ANTISPAM_POLL)
                    .await;
                Ok(())
            }
        }));
        let (keeper, node) = (mail.clone(), self.node.clone());
        self.loops.push(Loop::new("housekeeping", move || {
            housekeeping(keeper.clone(), node.clone())
        }));
        // Learning from users' moves and administrators' training, with
        // every learner listening (docs/spam-engine.md 8).
        let bayes = rp_mail::spam_bayes::SpamBayes::new(
            mail.clone(),
            self.runtime.engine.clone(),
            self.listeners.clone(),
            self.node.clone(),
        );
        let learner = bayes.clone();
        self.loops.push(Loop::new("feedback and training", move || {
            let worker = rp_mail::spam_bayes::spawn(learner.clone());
            async move {
                worker.await.map_err(|e| anyhow::anyhow!("{e}"))?;
                Ok(())
            }
        }));
        self.bayes = Some(bayes);
        let (classify_mail, runtime, classify, node, hostname) = (
            mail.clone(),
            self.runtime.clone(),
            self.classify.clone(),
            self.node.clone(),
            self.hostname.clone(),
        );
        self.loops.push(Loop::new("categories", move || {
            let work = classify_mail.clone().run_classify(
                runtime.clone(),
                classify.clone(),
                node.clone(),
                hostname.clone(),
            );
            async move {
                work.await;
                Ok(())
            }
        }));
        for lp in self.loops.drain(..).chain(self.writers.drain(..)) {
            tasks.spawn(supervise(lp));
        }
    }

    /// Runs only the buffered writers, for a command-line run that learns
    /// and must not start the server's other loops. Dropping the set stops
    /// them; [`SpamParts::shutdown`] flushes what is left.
    pub fn run_writers(&mut self) -> JoinSet<anyhow::Result<()>> {
        let mut set = JoinSet::new();
        for lp in self.writers.drain(..) {
            set.spawn(supervise(lp));
        }
        set
    }

    /// Flushes what the writers still hold, briefly.
    pub async fn shutdown(&self) {
        // Side by side, so the whole stop fits in `docker stop`'s ten
        // seconds with the trace flush.
        rp_spam::engine::join_all(self.shutdowns.iter().map(|shutdown| shutdown()).collect()).await;
    }
}

type LoopFuture = Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>;

/// A background loop that can be started again.
struct Loop {
    name: &'static str,
    start: Box<dyn Fn() -> LoopFuture + Send + Sync>,
}

impl Loop {
    fn new<F, Fut>(name: &'static str, start: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        Self {
            name,
            start: Box::new(move || Box::pin(start())),
        }
    }
}

/// How long a loop that ended or panicked waits before it starts again.
const RESTART_AFTER: Duration = Duration::from_secs(5);

/// Runs a loop forever: these loops never end on their own, so one that
/// returns, fails or panics is logged and started again. A panic in the
/// content filter never takes the mail server down with it.
async fn supervise(lp: Loop) -> anyhow::Result<()> {
    loop {
        match tokio::spawn((lp.start)()).await {
            Ok(Ok(())) => tracing::warn!(
                task = lp.name,
                "content filter task ended; starting it again"
            ),
            Ok(Err(error)) => {
                tracing::error!(task = lp.name, %error, "content filter task failed; starting it again")
            }
            Err(error) => {
                tracing::error!(task = lp.name, %error, "content filter task panicked; starting it again")
            }
        }
        tokio::time::sleep(RESTART_AFTER).await;
    }
}

async fn housekeeping(mail: Mail, node: String) -> anyhow::Result<()> {
    loop {
        match mail.spam_housekeeping(&node).await {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "removed expired quarantine and disagreements"),
            Err(error) => tracing::warn!(%error, "content filter housekeeping failed"),
        }
        tokio::time::sleep(HOUSEKEEPING_EVERY).await;
    }
}

/// How often the active model version is checked; one row read when
/// nothing changed.
const MODEL_RELOAD_EVERY: Duration = Duration::from_secs(10);

async fn reload_loop(models: rp_mail::spam_model::Models) -> anyhow::Result<()> {
    loop {
        if let Err(error) = models.reload_model().await {
            tracing::warn!(%error, "could not load the content filter's model");
        }
        tokio::time::sleep(MODEL_RELOAD_EVERY).await;
    }
}

async fn purge_loop(
    store: Arc<dyn Store>,
    engine: Arc<rp_spam::Engine>,
    node: String,
) -> anyhow::Result<()> {
    loop {
        let settings = engine.settings().0;
        match rp_mail::spam_reputation::purge(&*store, &settings, &node).await {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "purged old reputation and campaign data"),
            Err(error) => tracing::warn!(%error, "purging reputation and campaign data failed"),
        }
        tokio::time::sleep(PURGE_EVERY).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test(start_paused = true)]
    async fn a_loop_that_panics_or_ends_is_started_again() {
        let starts = Arc::new(AtomicUsize::new(0));
        let counter = starts.clone();
        let lp = Loop::new("test", move || {
            let n = counter.fetch_add(1, Ordering::SeqCst);
            async move {
                match n {
                    0 => panic!("a listener panicked"),
                    1 => Err(anyhow::anyhow!("the database went away")),
                    _ => Ok(()),
                }
            }
        });
        let supervisor = tokio::spawn(supervise(lp));
        for _ in 0..4 {
            tokio::time::sleep(RESTART_AFTER + Duration::from_millis(10)).await;
        }
        assert!(
            starts.load(Ordering::SeqCst) >= 4,
            "{}",
            starts.load(Ordering::SeqCst)
        );
        // The supervisor itself is still running: nothing reached serve.
        assert!(!supervisor.is_finished());
        supervisor.abort();
    }
}
