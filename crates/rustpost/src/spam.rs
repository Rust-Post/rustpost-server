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
    /// The statistical model's service on this node.
    pub models: rp_mail::spam_model::Models,
    /// The feedback queue, training jobs and Bayes cleanup, once started.
    pub bayes: Option<Arc<rp_mail::spam_bayes::SpamBayes>>,
    /// Told about every message learned (docs/spam-engine.md 8).
    pub listeners: Vec<Arc<dyn TrainingListener>>,
    /// Told about every submission, besides the contacts.
    pub observers: Vec<Arc<dyn SubmitObserver>>,
    /// Background loops to start with the server.
    starts: Starts,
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
        analyzers.push(Arc::new(rp_spam::reputation::ReputationAnalyzer::new(
            reputation.clone(),
        )));
        analyzers.push(Arc::new(rp_spam::campaign::CampaignAnalyzer::new(
            campaigns.clone(),
        )));
        analyzers.push(rspamd.clone());
        let ml = Arc::new(rp_spam::ml::MlAnalyzer::new());
        analyzers.push(ml.clone());
        let classify = Arc::new(rp_mail::classify::ClassifyRuntime::new());
        analyzers.push(classify.analyzer());
        let publish = rspamd.clone();
        let publishers: Vec<rp_mail::spam::Publisher> =
            vec![Box::new(move |settings| publish.publish(settings))];
        let runtime = Arc::new(SpamRuntime::with_metrics(
            analyzers,
            metrics.clone(),
            publishers,
        ));
        let engine = runtime.engine.clone();
        let node = format!("{}/{}", config.hostname, std::process::id());
        let models = rp_mail::spam_model::Models::new(mail, engine.clone(), ml, node.clone());
        let listeners: Vec<Arc<dyn TrainingListener>> = vec![
            Arc::new(
                ReputationTrainer::new(store.clone(), engine.clone(), &config.hostname)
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
        let mut starts: Starts = Vec::new();
        let mut shutdowns: Vec<Shutdown> = Vec::new();
        // The sources run their writers, and flush them on a clean stop.
        {
            let run = reputation.clone();
            starts.push(Box::pin(async move {
                run.run().await;
                Ok(())
            }));
            let run = campaigns.clone();
            starts.push(Box::pin(async move {
                run.run().await;
                Ok(())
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
        starts.push(Box::pin(purge_loop(store, engine, node)));
        // The statistical model: trainings, the retraining schedule, and
        // loading the active version (docs/spam-engine.md 5, ml).
        for run in [
            Box::pin({
                let models = models.clone();
                async move {
                    models.run_jobs().await;
                    Ok(())
                }
            }) as Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>,
            Box::pin({
                let models = models.clone();
                async move {
                    models.run_scheduler().await;
                    Ok(())
                }
            }),
            Box::pin(reload_loop(models.clone())),
        ] {
            starts.push(run);
        }
        Ok(Self {
            runtime,
            classify,
            models,
            bayes: None,
            listeners,
            observers,
            starts,
            shutdowns,
        })
    }

    /// Starts the background loops: settings sync, housekeeping, writers,
    /// purges. `loaded` is the revision the runtime was loaded at.
    pub fn start(
        &mut self,
        tasks: &mut JoinSet<anyhow::Result<()>>,
        mail: &Mail,
        hostname: &str,
        loaded: i64,
    ) {
        let sync = mail.clone().sync_spam(
            self.runtime.clone(),
            loaded,
            rp_mail::antispam::ANTISPAM_POLL,
        );
        tasks.spawn(async move {
            sync.await;
            Ok(())
        });
        tasks.spawn(housekeeping(mail.clone(), hostname.to_owned()));
        // Learning from users' moves and administrators' training, with
        // every learner listening (docs/spam-engine.md 8).
        let bayes = rp_mail::spam_bayes::SpamBayes::new(
            mail.clone(),
            self.runtime.engine.clone(),
            self.listeners.clone(),
            format!("{hostname}/{}", std::process::id()),
        );
        let worker = rp_mail::spam_bayes::spawn(bayes.clone());
        tasks.spawn(async move {
            worker.await.ok();
            Ok(())
        });
        self.bayes = Some(bayes);
        let classify = mail.clone().run_classify(
            self.runtime.clone(),
            self.classify.clone(),
            format!("{hostname}/{}", std::process::id()),
        );
        tasks.spawn(async move {
            classify.await;
            Ok(())
        });
        for start in self.starts.drain(..) {
            tasks.spawn(start);
        }
    }

    /// Flushes what the writers still hold, briefly.
    pub async fn shutdown(&self) {
        // Side by side, so the whole stop fits in `docker stop`'s ten
        // seconds with the trace flush.
        rp_spam::engine::join_all(self.shutdowns.iter().map(|shutdown| shutdown()).collect()).await;
    }
}

type Starts = Vec<Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>>;

async fn housekeeping(mail: Mail, hostname: String) -> anyhow::Result<()> {
    let node = format!("{hostname}/{}", std::process::id());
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
