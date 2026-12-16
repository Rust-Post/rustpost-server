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
use rp_mail::spam_writer::Writer;
use rp_spam::TrainingListener;
use rp_spam::buffer::Merge;
use rp_store::Store;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;

type Shutdown = Box<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// How often the reputation and campaign data are purged.
const PURGE_EVERY: Duration = Duration::from_secs(24 * 3600);
/// How often expired quarantine and old disagreements are removed.
const HOUSEKEEPING_EVERY: Duration = Duration::from_secs(3600);

pub struct SpamParts {
    pub runtime: Arc<SpamRuntime>,
    /// The optional local models (docs/classify.md).
    pub classify: Arc<rp_mail::classify::ClassifyRuntime>,
    /// Told about every message learned (docs/spam-engine.md 8). The
    /// feedback worker takes them once lane B's queue is merged.
    #[allow(dead_code)]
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
    pub async fn build(config: &Config, store: Arc<dyn Store>) -> anyhow::Result<Self> {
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
        let listeners: Vec<Arc<dyn TrainingListener>> = vec![
            Arc::new(
                ReputationTrainer::new(store.clone(), engine.clone(), &config.hostname)
                    .await
                    .context("setting up reputation feedback")?,
            ),
            Arc::new(CampaignTrainer::new(store.clone(), engine.clone())),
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
        add_writer(&mut starts, &mut shutdowns, reputation.writer());
        add_writer(&mut starts, &mut shutdowns, campaigns.writer());
        let node = format!("{}/{}", config.hostname, std::process::id());
        starts.push(Box::pin(purge_loop(store, engine, node)));
        Ok(Self {
            runtime,
            classify,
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
        for shutdown in &self.shutdowns {
            shutdown().await;
        }
    }
}

type Starts = Vec<Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>>;

/// A buffered writer runs with the server and is flushed when it stops.
fn add_writer<K, V>(starts: &mut Starts, shutdowns: &mut Vec<Shutdown>, writer: Arc<Writer<K, V>>)
where
    K: Ord + Send + Sync + 'static,
    V: Merge + Send + Sync + 'static,
{
    let run = writer.clone();
    starts.push(Box::pin(async move {
        run.run().await;
        Ok(())
    }));
    shutdowns.push(Box::new(move || {
        let writer = writer.clone();
        Box::pin(async move { writer.shutdown(Duration::from_secs(2)).await })
    }));
}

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
