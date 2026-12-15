//! Administrator training as background jobs (docs/spam-engine.md 8):
//! from a mailbox of an account (`train-mailbox`) and from an uploaded EML
//! or MBOX file (`train-file`).
//!
//! Rules:
//!
//! 1. A job works one batch at a time: a page of the mailbox or a run of
//!    the file's messages is read, tokenised in one blocking task, learned
//!    and recorded as progress, which also renews the job's lease.
//! 2. A cancelled job stops at the next batch: recording progress fails
//!    once the job is no longer running for this node.
//! 3. `train-mailbox` jobs may run on any node: a node that dies leaves
//!    the lease to run out, and the next node to claim the job resumes
//!    after the last UID recorded in its progress.
//! 4. A `train-file` job runs on the node that received the file, which
//!    holds the bytes in memory (at most [`MAX_HELD_BYTES`] on a node in
//!    all). If that node dies, nobody else has the bytes: once the lease
//!    runs out any node marks the job failed, and the file must be sent
//!    again. Learning is idempotent, so sending it again counts nothing
//!    twice.

use super::{BayesError, Lesson, Owner, STORE_TIMEOUT, SpamBayes, TrainCounts, timed, unix_now};
use crate::{MailError, Result};
use rp_core::{AccountId, MailboxId, Uid};
use rp_spam::bayes::Scope;
use rp_spam::{Label, Source};
use rp_store::spam::{JOB_DONE, JOB_FAILED, JOB_QUEUED, JOB_RUNNING, SpamJobRecord};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::Ordering;

pub const JOB_TRAIN_MAILBOX: &str = "train-mailbox";
pub const JOB_TRAIN_FILE: &str = "train-file";
/// File bytes a node holds for its file trainings, in all (rule 4).
pub const MAX_HELD_BYTES: usize = 200 * 1024 * 1024;
/// Messages per batch (rule 1).
const BATCH: usize = 50;
/// How long a job's lease lasts; each batch renews it.
const LEASE_SECONDS: i64 = 300;
/// Why an abandoned file job failed.
const FILE_ABANDONED: &str = "the node that received the file stopped before it was done; \
     send the file again";

/// The format of an uploaded file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileFormat {
    /// One message.
    Eml,
    /// Messages separated by `From ` lines.
    Mbox,
}

impl FileFormat {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "eml" => Some(Self::Eml),
            "mbox" => Some(Self::Mbox),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Eml => "eml",
            Self::Mbox => "mbox",
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MailboxParams {
    account: String,
    account_id: String,
    mailbox: String,
    mailbox_id: MailboxId,
    label: Label,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Progress {
    #[serde(flatten)]
    counts: TrainCounts,
    /// `train-mailbox`: the last UID learned.
    #[serde(skip_serializing_if = "Option::is_none")]
    last_uid: Option<Uid>,
    /// `train-file`: the messages in the file.
    #[serde(skip_serializing_if = "Option::is_none")]
    total: Option<u64>,
}

fn to_json(value: &impl Serialize) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "{}".into())
}

/// The messages of an MBOX file (`mboxo` and `mboxrd`): split at lines
/// that begin with `From `, which are dropped, with one `>` taken off
/// lines that begin with `>From `, `>>From ` and so on. A message is cut
/// at `max_bytes`. Lazy: one message at a time.
pub fn split_mbox(data: &[u8], max_bytes: usize) -> impl Iterator<Item = Vec<u8>> + '_ {
    let mut lines = data.split_inclusive(|b| *b == b'\n').peekable();
    // Text before the first separator is not a message.
    while lines.peek().is_some_and(|l| !l.starts_with(b"From ")) {
        lines.next();
    }
    std::iter::from_fn(move || {
        lines.next()?; // the separator
        let mut message = Vec::new();
        while let Some(line) = lines.peek() {
            if line.starts_with(b"From ") {
                break;
            }
            let line = lines.next().unwrap_or_default();
            let quoted = line.iter().take_while(|b| **b == b'>').count();
            let line = if quoted > 0 && line[quoted..].starts_with(b"From ") {
                &line[1..]
            } else {
                line
            };
            if message.len() < max_bytes {
                let room = max_bytes - message.len();
                message.extend_from_slice(&line[..line.len().min(room)]);
            }
        }
        // The empty line that separates messages is not part of one.
        if message.ends_with(b"\r\n\r\n") {
            message.truncate(message.len() - 2);
        } else if message.ends_with(b"\n\n") {
            message.truncate(message.len() - 1);
        }
        Some(message)
    })
}

impl SpamBayes {
    /// Queues training from a mailbox of an account, as `label`: the
    /// global scope and the account's domain learn it
    /// ([`Source::Admin`]).
    pub async fn start_mailbox_training(
        &self,
        account: &str,
        mailbox: &str,
        label: Label,
        created_by: &str,
    ) -> std::result::Result<SpamJobRecord, BayesError> {
        let found = self
            .mail
            .lookup_recipient(&account.trim().to_lowercase())
            .await?
            .ok_or(BayesError::NotFound("account"))?;
        let found_mailbox = self
            .mail
            .mailbox_by_path(found.id, mailbox)
            .await?
            .ok_or(BayesError::NotFound("mailbox"))?;
        let now = unix_now();
        let job = SpamJobRecord {
            id: uuid::Uuid::now_v7().simple().to_string(),
            kind: JOB_TRAIN_MAILBOX.into(),
            state: JOB_QUEUED.into(),
            params: to_json(&MailboxParams {
                account: found.login.clone(),
                account_id: found.id.to_string(),
                mailbox: found_mailbox.name.clone(),
                mailbox_id: found_mailbox.id,
                label,
            }),
            progress: to_json(&Progress::default()),
            error: None,
            created_by: created_by.into(),
            created_at: now,
            updated_at: now,
            owner: None,
            lease_until: None,
        };
        self.store().spam().create_spam_job(job.clone()).await?;
        Ok(job)
    }

    /// Starts training from an uploaded file on this node (rule 4): the
    /// job is created running, held by this node, and worked in a task of
    /// its own.
    pub async fn start_file_training(
        self: &Arc<Self>,
        bytes: Vec<u8>,
        format: FileFormat,
        label: Label,
        created_by: &str,
    ) -> std::result::Result<SpamJobRecord, BayesError> {
        if bytes.is_empty() {
            return Err(BayesError::Invalid {
                field: "file",
                code: "file.empty",
            });
        }
        let size = bytes.len();
        // Reserve the bytes first; give them back if anything fails.
        let reserved = self
            .held
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |held| {
                (held + size <= MAX_HELD_BYTES).then_some(held + size)
            });
        if reserved.is_err() {
            return Err(BayesError::Busy);
        }
        let release = Release {
            held: self.held.clone(),
            size,
        };
        let now = unix_now();
        let job = SpamJobRecord {
            id: uuid::Uuid::now_v7().simple().to_string(),
            kind: JOB_TRAIN_FILE.into(),
            state: JOB_RUNNING.into(),
            params: to_json(&json!({
                "format": format.as_str(),
                "label": label.as_str(),
                "bytes": size,
                "node": self.node,
            })),
            progress: to_json(&Progress::default()),
            error: None,
            created_by: created_by.into(),
            created_at: now,
            updated_at: now,
            owner: Some(self.node.clone()),
            lease_until: Some(now + LEASE_SECONDS),
        };
        self.store().spam().create_spam_job(job.clone()).await?;
        let bayes = self.clone();
        let id = job.id.clone();
        tokio::spawn(async move {
            let _release = release;
            let result = bayes.run_file(&id, &bytes, format, label).await;
            bayes.end_job(&id, result).await;
        });
        Ok(job)
    }

    /// Runs queued mailbox jobs and fails file jobs whose node died.
    /// Returns how many jobs ran.
    pub async fn run_jobs(&self) -> Result<usize> {
        let now = unix_now();
        let spam = self.store().spam();
        let abandoned = spam
            .fail_abandoned_spam_jobs(&[JOB_TRAIN_FILE], now, FILE_ABANDONED)
            .await?;
        if abandoned > 0 {
            tracing::warn!(abandoned, "file trainings lost with their node");
        }
        let mut ran = 0;
        while let Some(job) = spam
            .claim_spam_job_of(
                &[JOB_TRAIN_MAILBOX],
                &self.node,
                now,
                unix_now() + LEASE_SECONDS,
            )
            .await?
        {
            let result = self.run_mailbox(&job).await;
            self.end_job(&job.id, result).await;
            ran += 1;
        }
        Ok(ran)
    }

    /// Records the end of a job this node holds.
    async fn end_job(&self, id: &str, result: Result<Option<Progress>>) {
        let spam = self.store().spam();
        let ended = match result {
            // Cancelled or taken over: nothing to record.
            Ok(None) => return,
            Ok(Some(progress)) => {
                spam.finish_spam_job(
                    id,
                    &self.node,
                    JOB_DONE,
                    &to_json(&progress),
                    None,
                    unix_now(),
                )
                .await
            }
            Err(error) => {
                let progress = match spam.spam_job(id).await {
                    Ok(Some(job)) => job.progress,
                    _ => "{}".into(),
                };
                spam.finish_spam_job(
                    id,
                    &self.node,
                    JOB_FAILED,
                    &progress,
                    Some(&error.to_string()),
                    unix_now(),
                )
                .await
            }
        };
        if let Err(error) = ended {
            tracing::warn!(job = id, %error, "could not record the end of a training job");
        }
    }

    /// Records progress and renews the lease; `false`: stop (rule 2).
    async fn progress(&self, id: &str, progress: &Progress) -> Result<bool> {
        let store = self.store().clone();
        let (id, node, text) = (id.to_owned(), self.node.clone(), to_json(progress));
        timed(STORE_TIMEOUT, "recording job progress", async move {
            let now = unix_now();
            Ok(store
                .spam()
                .update_spam_job(&id, &node, &text, now + LEASE_SECONDS, now)
                .await?)
        })
        .await
    }

    /// `None` when the job was cancelled or taken over.
    async fn run_mailbox(&self, job: &SpamJobRecord) -> Result<Option<Progress>> {
        let params: MailboxParams = serde_json::from_str(&job.params)
            .map_err(|e| MailError::Store(rp_store::StoreError::Backend(e.to_string())))?;
        let account: AccountId = params
            .account_id
            .parse()
            .map_err(|_| MailError::Store(rp_store::StoreError::NotFound("account")))?;
        // Rule 3: resume where the last holder stopped.
        let mut progress: Progress = serde_json::from_str(&job.progress).unwrap_or_default();
        let Some(owner) = self.owner(account).await? else {
            return Err(MailError::Store(rp_store::StoreError::NotFound("account")));
        };
        let org = owner
            .org
            .as_deref()
            .and_then(|o| o.parse().ok())
            .ok_or(MailError::CorruptMeta)?;
        let mut scopes = vec![Scope::Global];
        if let Some(domain) = &owner.domain {
            scopes.push(Scope::Domain(domain.clone()));
        }
        loop {
            let after = progress.last_uid.unwrap_or(0);
            let page = self
                .store()
                .spam()
                .bayes_mailbox_page(account, params.mailbox_id, after, BATCH as i64)
                .await?;
            let Some(last) = page.last() else {
                return Ok(Some(progress));
            };
            let last_uid = last.uid;
            let mut raws = Vec::with_capacity(page.len());
            for message in &page {
                match self.mail.blobs.get(org, &message.blob_hash).await {
                    Ok(raw) => raws.push(Arc::new(raw)),
                    Err(error) => {
                        tracing::debug!(%error, "a message to learn could not be read");
                        progress.counts.processed += 1;
                        progress.counts.skipped += 1;
                    }
                }
            }
            self.learn_batch(
                raws,
                params.label,
                Source::Admin,
                &scopes,
                &owner,
                &mut progress.counts,
            )
            .await?;
            progress.last_uid = Some(last_uid);
            if !self.progress(&job.id, &progress).await? {
                return Ok(None);
            }
        }
    }

    /// `None` when the job was cancelled.
    async fn run_file(
        &self,
        id: &str,
        bytes: &[u8],
        format: FileFormat,
        label: Label,
    ) -> Result<Option<Progress>> {
        let max = self.engine.settings().0.limits.max_message_bytes;
        let mut progress = Progress::default();
        let mut messages: Box<dyn Iterator<Item = Vec<u8>> + Send + '_> = match format {
            FileFormat::Eml => Box::new(std::iter::once(bytes[..bytes.len().min(max)].to_vec())),
            FileFormat::Mbox => Box::new(split_mbox(bytes, max)),
        };
        loop {
            let batch: Vec<Arc<Vec<u8>>> = messages.by_ref().take(BATCH).map(Arc::new).collect();
            if batch.is_empty() {
                progress.total = Some(progress.counts.processed);
                return Ok(Some(progress));
            }
            self.learn_batch(
                batch,
                label,
                Source::Import,
                &[Scope::Global],
                &Owner::default(),
                &mut progress.counts,
            )
            .await?;
            if !self.progress(id, &progress).await? {
                return Ok(None);
            }
        }
    }

    /// Tokenises a batch in one blocking task, then learns each message.
    async fn learn_batch(
        &self,
        raws: Vec<Arc<Vec<u8>>>,
        label: Label,
        source: Source,
        scopes: &[Scope],
        owner: &Owner,
        counts: &mut TrainCounts,
    ) -> Result<()> {
        if raws.is_empty() {
            return Ok(());
        }
        let prepared = self.prepare(raws.clone()).await?;
        for (raw, (view, hashes)) in raws.iter().zip(prepared) {
            if view.fields.is_empty() && view.text.is_empty() {
                counts.processed += 1;
                counts.skipped += 1;
                continue;
            }
            let outcomes = self
                .learn(
                    &view,
                    raw,
                    hashes,
                    &Lesson {
                        label,
                        source,
                        scopes,
                        owner,
                    },
                )
                .await?;
            counts.count(&outcomes);
        }
        Ok(())
    }
}

/// Gives a file's bytes back to the node's budget when its job ends.
struct Release {
    held: Arc<std::sync::atomic::AtomicUsize>,
    size: usize,
}

impl Drop for Release {
    fn drop(&mut self) {
        self.held.fetch_sub(self.size, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(data: &str) -> Vec<String> {
        split_mbox(data.as_bytes(), 1 << 20)
            .map(|m| String::from_utf8(m).unwrap())
            .collect()
    }

    #[test]
    fn mbox_splits_on_from_lines_and_unquotes() {
        let mbox = "preamble\nFrom a@b Mon Jan 1 00:00:00 2024\nSubject: one\n\nhi\n>From me\n>>From you\n\n\
                    From c@d Mon Jan 1 00:00:00 2024\nSubject: two\n\nbye\n";
        assert_eq!(
            all(mbox),
            [
                "Subject: one\n\nhi\nFrom me\n>From you\n",
                "Subject: two\n\nbye\n"
            ]
        );
        let crlf = "From x\r\nSubject: a\r\n\r\nb\r\n\r\nFrom y\r\nSubject: c\r\n\r\nd\r\n";
        assert_eq!(
            all(crlf),
            ["Subject: a\r\n\r\nb\r\n", "Subject: c\r\n\r\nd\r\n"]
        );
        assert!(all("no separator at all\n").is_empty());
        assert_eq!(all("From x\n"), [""]);
    }

    #[test]
    fn mbox_messages_are_cut_at_the_limit() {
        let big = format!("From x\n{}\nFrom y\nshort\n", "a".repeat(1000));
        let cut: Vec<Vec<u8>> = split_mbox(big.as_bytes(), 100).collect();
        assert_eq!(cut.len(), 2);
        assert_eq!(cut[0].len(), 100);
        assert_eq!(cut[1], b"short\n");
    }
}
