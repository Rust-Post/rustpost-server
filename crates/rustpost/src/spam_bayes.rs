//! `rustpost antispam train` and `rustpost antispam bayes-stats`: the
//! content filter's Bayesian classifier from the command line
//! (docs/spam-engine.md 8), straight against the configured database.

use anyhow::{Context, bail};
use clap::Subcommand;
use rp_mail::Mail;
use rp_mail::spam_bayes::{Label, Mbox, SpamBayes, TrainCounts};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Messages learned per batch.
const BATCH: usize = 100;
/// How deep directories are walked (a Maildir's `cur` and `new` are one
/// level down).
const MAX_DEPTH: usize = 6;
/// A message larger than this is cut (the analysis reads no more anyway).
const MAX_MESSAGE: usize = 25 * 1024 * 1024;

#[derive(Subcommand)]
pub enum AntispamCommand {
    /// Teach the Bayesian classifier's global scope from EML files, MBOX
    /// files and Maildir directories
    Train {
        /// spam or ham
        #[arg(long)]
        label: String,
        /// Files or directories (searched for message files)
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Print what the Bayesian classifier has learned, per scope
    BayesStats,
}

/// Runs a command with the same learners `rustpost serve` has, so an
/// import teaches the model corpus, reputation, campaigns and Rspamd too
/// (docs/spam-engine.md 8), and flushes their counters at the end.
pub async fn run(
    mail: Mail,
    store: Arc<dyn rp_store::Store>,
    config: &crate::config::Config,
    command: AntispamCommand,
) -> anyhow::Result<()> {
    let mut parts = crate::spam::SpamParts::build(config, store, &mail).await?;
    mail.load_spam(&parts.runtime)
        .await
        .context("reading the content filter settings")?;
    let node = format!("{}/cli/{}", config.hostname, std::process::id());
    let bayes = SpamBayes::new(
        mail,
        parts.runtime.engine.clone(),
        parts.listeners.clone(),
        node,
    );
    let flushing = parts.run_writers();
    let result = match command {
        AntispamCommand::Train { label, paths } => {
            let label = Label::parse(&label).context("--label is spam or ham")?;
            train(&bayes, label, &paths).await
        }
        AntispamCommand::BayesStats => stats(&bayes).await,
    };
    parts.shutdown().await;
    drop(flushing);
    result
}

/// Message files under `path`: the file itself, or every regular file in
/// the directory tree except Maildir's `tmp` and hidden files.
fn files(path: &Path, depth: usize, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    let meta = std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if meta.is_file() {
        out.push(path.to_owned());
        return Ok(());
    }
    if !meta.is_dir() || depth > MAX_DEPTH {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = std::fs::read_dir(path)
        .with_context(|| format!("listing {}", path.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for entry in entries {
        let name = entry.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.starts_with('.') || name == "tmp" {
            continue;
        }
        files(&entry, depth + 1, out)?;
    }
    Ok(())
}

/// Learns a batch and adds its counts to `total`.
async fn flush(
    bayes: &SpamBayes,
    label: Label,
    batch: &mut Vec<Vec<u8>>,
    total: &mut TrainCounts,
) -> anyhow::Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let counts = bayes
        .train_messages(std::mem::take(batch), label)
        .await
        .context("training")?;
    total.processed += counts.processed;
    total.trained += counts.trained;
    total.unchanged += counts.unchanged;
    total.corrected += counts.corrected;
    total.skipped += counts.skipped;
    println!(
        "{} messages: {} learned, {} already known, {} corrected",
        total.processed, total.trained, total.unchanged, total.corrected
    );
    Ok(())
}

async fn train(bayes: &SpamBayes, label: Label, paths: &[PathBuf]) -> anyhow::Result<()> {
    let mut found = Vec::new();
    for path in paths {
        files(path, 0, &mut found)?;
    }
    if found.is_empty() {
        bail!("no message files found");
    }
    println!("learning {} file(s) as {}", found.len(), label.as_str());
    let mut total = TrainCounts::default();
    let mut batch = Vec::with_capacity(BATCH);
    for path in found {
        let file =
            std::fs::File::open(&path).with_context(|| format!("opening {}", path.display()))?;
        let mut reader = BufReader::new(file);
        let mbox = std::io::BufRead::fill_buf(&mut reader)
            .map(|head| head.starts_with(b"From "))
            .unwrap_or(false);
        if mbox {
            // One message at a time: an MBOX file may be larger than memory.
            for message in Mbox::new(reader, MAX_MESSAGE) {
                let message = message.with_context(|| format!("reading {}", path.display()))?;
                batch.push(message);
                if batch.len() >= BATCH {
                    flush(bayes, label, &mut batch, &mut total).await?;
                }
            }
        } else {
            let mut message = Vec::new();
            reader
                .take(MAX_MESSAGE as u64)
                .read_to_end(&mut message)
                .with_context(|| format!("reading {}", path.display()))?;
            batch.push(message);
        }
        if batch.len() >= BATCH {
            flush(bayes, label, &mut batch, &mut total).await?;
        }
    }
    flush(bayes, label, &mut batch, &mut total).await?;
    println!(
        "done: {} messages, {} learned, {} already known, {} corrected, {} skipped",
        total.processed, total.trained, total.unchanged, total.corrected, total.skipped
    );
    Ok(())
}

async fn stats(bayes: &SpamBayes) -> anyhow::Result<()> {
    let stats = bayes.stats(20).await?;
    if stats.kinds.is_empty() {
        println!("nothing learned yet");
    }
    println!("{:<8} {:>7} {:>10} {:>10}", "kind", "scopes", "spam", "ham");
    for kind in &stats.kinds {
        println!(
            "{:<8} {:>7} {:>10} {:>10}",
            kind.kind, kind.scopes, kind.spam, kind.ham
        );
    }
    println!(
        "\n{} token rows; {} feedback rows waiting\n",
        stats.tokens, stats.pending_feedback
    );
    if !stats.top.is_empty() {
        println!(
            "{:<8} {:<40} {:>8} {:>8} {:>9}",
            "kind", "scope", "spam", "ham", "tokens"
        );
        for scope in &stats.top {
            let id = if scope.scope.id.is_empty() {
                "-"
            } else {
                &scope.scope.id
            };
            println!(
                "{:<8} {:<40} {:>8} {:>8} {:>9}",
                scope.scope.kind, id, scope.spam, scope.ham, scope.tokens
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directories_are_walked_without_tmp_or_hidden_files() {
        let dir = tempfile::tempdir().unwrap();
        for path in [
            "cur/1.eml",
            "new/2.eml",
            "tmp/3.eml",
            ".hidden",
            "sub/deep/4.mbox",
        ] {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"x").unwrap();
        }
        let mut found = Vec::new();
        files(dir.path(), 0, &mut found).unwrap();
        let names: Vec<String> = found
            .iter()
            .map(|p| p.strip_prefix(dir.path()).unwrap().display().to_string())
            .collect();
        assert_eq!(names, ["cur/1.eml", "new/2.eml", "sub/deep/4.mbox"]);
    }
}

#[cfg(test)]
mod store_tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    async fn files_and_maildirs_train_the_global_scope() {
        let dir = tempfile::tempdir().unwrap();
        let store = rp_store_postgres::testing::store().await;
        let blobs = rp_blob::FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(Arc::new(store), Arc::new(blobs));
        let message = |n: usize| {
            format!("Message-ID: <{n}@x.test>\r\nSubject: s{n}\r\n\r\ncheap pills {n}\r\n")
        };
        let maildir = dir.path().join("Maildir");
        std::fs::create_dir_all(maildir.join("cur")).unwrap();
        std::fs::write(maildir.join("cur/1"), message(1)).unwrap();
        let mut mbox = String::new();
        for n in 2..5 {
            mbox.push_str(&format!(
                "From x@x.test Mon Jan  1 00:00:00 2024\n{}\n",
                message(n)
            ));
        }
        let mbox_path = dir.path().join("spam.mbox");
        std::fs::write(&mbox_path, mbox).unwrap();
        let (settings, version) = rp_mail::spam_bayes::stored_settings(&mail).await.unwrap();
        let engine = Arc::new(rp_spam::Engine::new(
            settings,
            version,
            vec![],
            Arc::new(rp_spam::Metrics::default()),
        ));
        let bayes = SpamBayes::new(mail, engine, vec![], "cli");
        train(&bayes, Label::Spam, &[maildir, mbox_path.clone()])
            .await
            .unwrap();
        let stats = bayes.stats(10).await.unwrap();
        assert_eq!(stats.kinds.len(), 1);
        assert_eq!(
            (stats.kinds[0].kind.as_str(), stats.kinds[0].spam),
            ("global", 4)
        );
        // Again: known already, nothing counts twice.
        train(&bayes, Label::Spam, &[mbox_path]).await.unwrap();
        assert_eq!(bayes.stats(10).await.unwrap().kinds[0].spam, 4);
    }
}

#[cfg(test)]
mod learner_tests {
    use super::*;
    use rp_store::Store;

    /// An import teaches every learner `rustpost serve` has, the model
    /// corpus included (a review found it reached Bayes alone).
    #[tokio::test(flavor = "multi_thread")]
    async fn an_import_reaches_the_model_corpus() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(rp_store_postgres::testing::store().await);
        let blobs = rp_blob::FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(store.clone(), Arc::new(blobs));
        let file = dir.path().join("1.eml");
        std::fs::write(
            &file,
            "Message-ID: <1@x.test>\r\nFrom: x@x.test\r\nSubject: cheap pills\r\n\r\nbuy cheap pills now\r\n",
        )
        .unwrap();
        let config: crate::config::Config = toml::from_str(
            "hostname = \"mx.test\"\n[store]\nurl = \"postgres://unused\"\n[blobs]\nbackend = \"fs\"\n[blobs.fs]\npath = \"/unused\"\n[smtp]\nlisten = \"127.0.0.1:0\"\n",
        )
        .unwrap();
        run(
            mail,
            store.clone() as Arc<dyn rp_store::Store>,
            &config,
            AntispamCommand::Train {
                label: "spam".into(),
                paths: vec![file],
            },
        )
        .await
        .unwrap();
        // The corpus counts in the feature space of the installation key.
        let secret = store.spam().spam_token_key(&[0; 32]).await.unwrap();
        let space = rp_spam::features::FeatureKey::from_secret(&secret).space();
        let counts = store.spam().corpus_counts(space).await.unwrap();
        assert_eq!(counts.spam, 1);
    }
}
