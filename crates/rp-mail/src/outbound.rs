//! The one way a message reaches the outbound queue (docs/attachments.md
//! rules 6 and 12). Every queued message — a submission, a Sieve redirect,
//! an automatic reply, a filter's refusal notice — is signed here, checked
//! here in exactly the bytes that are queued against the policy its kind
//! names, and only then counted against the sending rate and stored.
//!
//! Nothing else builds a queue row or calls `Store::enqueue`: a test
//! (`only_this_module_queues`) fails when another call site appears.

use crate::{Account, Mail, MailError, Result};
use rp_core::{domain_of, normalize_address};
use rp_mime::attachments::Policy;
use rp_store::NewQueuedMessage;
use std::sync::Arc;

/// Whose policy decides what a queued message may carry (rule 6).
#[derive(Clone, Copy, Debug)]
pub(crate) enum PolicyOf<'a> {
    /// A submission: the domain of the envelope sender.
    Sender(&'a str),
    /// Mail the server writes for an account (automatic replies): the
    /// domain of the address it is sent from, its `From`, even when the
    /// envelope sender is null.
    Author(&'a str),
    /// A redirect: the domain of the address that received the message.
    Recipient(&'a str),
    /// A notice of our own (a filter's refusal report), which carries the
    /// refused message's header only: the built-in list.
    Notice,
}

/// What [`Mail::outgoing`] is asked to queue.
pub(crate) struct Draft<'a> {
    pub account: &'a Account,
    /// The envelope sender, "" for a null one.
    pub mail_from: &'a str,
    /// Each recipient with its domain.
    pub recipients: Vec<(String, String)>,
    /// The message as written, before line ends are normalised and it is
    /// signed.
    pub bytes: Vec<u8>,
    pub policy: PolicyOf<'a>,
    /// What to take from the account's sending rate once the message is
    /// checked; `None` when the kind is not counted.
    pub rate: Option<u32>,
    pub id: String,
    pub now: i64,
}

/// A message checked and stored, and the row that queues it.
pub(crate) struct Outgoing {
    message: NewQueuedMessage,
    raw: Arc<Vec<u8>>,
}

impl Outgoing {
    pub(crate) fn message(&self) -> &NewQueuedMessage {
        &self.message
    }

    /// The bytes queued: those checked.
    pub(crate) fn raw(&self) -> &Arc<Vec<u8>> {
        &self.raw
    }
}

impl Mail {
    /// Signs `draft`'s message, checks the signed bytes against the policy
    /// it names (`Attachment` when refused), takes its cost from the
    /// sending rate (`RateLimited`), and stores its blob, giving the rate
    /// back when that fails. The row it returns is written by
    /// [`Mail::queue_outgoing`] or in a filter's delivery transaction.
    pub(crate) async fn outgoing(&self, draft: Draft<'_>) -> Result<Outgoing> {
        let raw = Arc::new(self.sign_outbound(draft.bytes, draft.mail_from).await?);
        let policy = match draft.policy {
            PolicyOf::Notice => Policy::builtin(),
            PolicyOf::Sender(address)
            | PolicyOf::Author(address)
            | PolicyOf::Recipient(address) => {
                let domain = domain_of(address)
                    .map(normalize_address)
                    .unwrap_or_default();
                self.attachment_policy_of(&domain).await?
            }
        };
        if let Some(refusal) = self.attachment_refusal(raw.clone(), vec![policy]).await? {
            return Err(MailError::Attachment(refusal));
        }
        let key = draft.account.id.to_string();
        if let Some(cost) = draft.rate
            && !self.policy.limiter.try_acquire(&key, cost)
        {
            return Err(MailError::RateLimited);
        }
        let blob_hash = match self.blobs.put(draft.account.org_id, raw.clone()).await {
            Ok(hash) => hash,
            Err(error) => {
                if let Some(cost) = draft.rate {
                    self.policy.limiter.refund(&key, cost);
                }
                return Err(error.into());
            }
        };
        let retry_for = i64::try_from(self.policy.retry_for.as_secs()).unwrap_or(i64::MAX);
        let message = NewQueuedMessage {
            id: draft.id,
            org_id: draft.account.org_id,
            account_id: draft.account.id,
            blob_hash,
            size: raw.len() as u64,
            mail_from: draft.mail_from.to_owned(),
            created_at: draft.now,
            expires_at: draft.now.saturating_add(retry_for),
            recipients: draft.recipients,
        };
        Ok(Outgoing { message, raw })
    }

    /// Queues a submission's message: the only call of `Store::enqueue`.
    pub(crate) async fn queue_outgoing(&self, outgoing: &Outgoing) -> Result<()> {
        Ok(self.store.enqueue(outgoing.message.clone()).await?)
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                if path
                    .file_name()
                    .is_some_and(|n| n == "target" || n == "tests")
                {
                    continue;
                }
                sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// Rule 6 is kept by construction only if every queued message comes
    /// through `Mail::outgoing`: no other source file outside the store
    /// builds a queue row or calls `enqueue`. Tests may.
    #[test]
    fn only_this_module_queues() {
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut files = Vec::new();
        sources(&crates, &mut files);
        assert!(files.len() > 100, "{}", crates.display());
        let allowed = |path: &Path| {
            let text = path.to_string_lossy();
            let name = path.file_name().unwrap().to_string_lossy();
            text.contains("/rp-store/")
                || text.contains("/rp-store-postgres/")
                || text.ends_with("/rp-mail/src/outbound.rs")
                || name == "tests.rs"
                || name.ends_with("_tests.rs")
        };
        let mut found = Vec::new();
        for path in files.iter().filter(|p| !allowed(p)) {
            let text = std::fs::read_to_string(path).unwrap();
            for needle in ["NewQueuedMessage {", ".enqueue("] {
                if text.contains(needle) {
                    found.push(format!("{}: {needle}", path.display()));
                }
            }
        }
        assert!(
            found.is_empty(),
            "queued outside Mail::outgoing: {found:#?}"
        );
    }
}
