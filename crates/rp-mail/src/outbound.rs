//! The one way a message reaches the outbound queue (docs/attachments.md
//! rules 6 and 12). Every queued message — a submission, a Sieve redirect,
//! an automatic reply, a filter's refusal notice — is signed here, checked
//! here in exactly the bytes that are queued against the policy its kind
//! names, and only then counted against the sending rate and stored.
//!
//! Nothing else can: a queue row (`rp_store::NewQueuedMessage`) is made
//! only with the scan's proof for its blob's bytes, and a test
//! (`only_this_module_queues`) also fails when another file builds one or
//! calls `Store::enqueue`.

use crate::{Account, Mail, MailError, Result};
use rp_core::{domain_of, normalize_address};
use rp_mime::attachments::Policy;
use rp_store::{NewQueuedMessage, QueueRow};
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
    /// What to take from the account's sending rate; `None` when the kind
    /// is not counted.
    pub rate: Option<u32>,
    /// A refusal still counts against the rate (a submission: an attempt
    /// is an attempt, and a refused message is not scanned again for
    /// free); otherwise it is given back.
    pub refusal_counts: bool,
    pub id: String,
    pub now: i64,
}

/// What a message took from its account's sending rate. It is given back
/// when this is dropped, unless [`RateCharge::keep`] said the message was
/// queued (or was refused, for a kind whose refusals count): a failure
/// anywhere between taking it and the queue's transaction gives it back.
pub(crate) struct RateCharge {
    limiter: Arc<dyn crate::RateLimiter>,
    key: String,
    cost: u32,
    kept: bool,
}

impl RateCharge {
    pub(crate) fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for RateCharge {
    fn drop(&mut self) {
        if !self.kept {
            self.limiter.refund(&self.key, self.cost);
        }
    }
}

/// A message checked and stored, the row that queues it, and what it took
/// from the rate until the row is written.
pub(crate) struct Outgoing {
    message: NewQueuedMessage,
    raw: Arc<Vec<u8>>,
    charge: Option<RateCharge>,
}

impl Outgoing {
    pub(crate) fn message(&self) -> &NewQueuedMessage {
        &self.message
    }

    /// The bytes queued: those checked.
    pub(crate) fn raw(&self) -> &Arc<Vec<u8>> {
        &self.raw
    }

    /// The row was written: what it took from the rate stays taken.
    pub(crate) fn queued(self) {
        if let Some(charge) = self.charge {
            charge.keep();
        }
    }
}

impl Mail {
    /// Takes `draft`'s cost from the sending rate (`RateLimited`), signs
    /// its message, checks the signed bytes against the policy it names
    /// (`Attachment` when refused), and stores its blob. The row it
    /// returns is sealed by the scan's proof of those very bytes, so it
    /// cannot be built otherwise, and is written by
    /// [`Mail::queue_outgoing`] or in a filter's delivery transaction,
    /// which then call [`Outgoing::queued`]. The rate is given back on any
    /// failure, and on a refusal unless refusals count.
    pub(crate) async fn outgoing(&self, draft: Draft<'_>) -> Result<Outgoing> {
        let mut charge = None;
        if let Some(cost) = draft.rate {
            let key = draft.account.id.to_string();
            if !self.policy.limiter.try_acquire(&key, cost) {
                return Err(MailError::RateLimited);
            }
            charge = Some(RateCharge {
                limiter: self.policy.limiter.clone(),
                key,
                cost,
                kept: false,
            });
        }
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
        let checked = match self.attachment_checked(raw.clone(), vec![policy]).await? {
            Ok(checked) => checked,
            Err(refusal) => {
                if draft.refusal_counts
                    && let Some(charge) = charge
                {
                    charge.keep();
                }
                return Err(MailError::Attachment(refusal));
            }
        };
        let blob_hash = self.blobs.put(draft.account.org_id, raw.clone()).await?;
        let retry_for = i64::try_from(self.policy.retry_for.as_secs()).unwrap_or(i64::MAX);
        let row = QueueRow {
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
        // The blob store names a blob by the same hash of its bytes as the
        // proof: a mismatch is a bug, not a message to queue.
        let message = NewQueuedMessage::new(row, &checked)
            .ok_or_else(|| MailError::Scan("the bytes stored are not those checked".into()))?;
        Ok(Outgoing {
            message,
            raw,
            charge,
        })
    }

    /// Queues a submission's message: the only call of `Store::enqueue`.
    /// A failure leaves the rate taken: the queue may have the message.
    pub(crate) async fn queue_outgoing(&self, outgoing: Outgoing) -> Result<Outgoing> {
        let written = self.store.enqueue(outgoing.message.clone()).await;
        match written {
            Ok(()) => Ok(outgoing),
            Err(error) => {
                outgoing.queued();
                Err(error.into())
            }
        }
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

    /// A second line behind the sealed queue row: no other source file
    /// outside the store makes a queue row or calls `enqueue`. Tests may.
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
            for needle in ["NewQueuedMessage::new(", ".enqueue("] {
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

#[cfg(test)]
mod sealed {
    use rp_core::{AccountId, BlobHash, OrgId};
    use rp_store::{NewQueuedMessage, QueueRow};

    /// A queue row is made only with the proof for its blob's bytes.
    #[test]
    fn a_queue_row_needs_the_proof_for_its_bytes() {
        let checked = rp_mime::attachments::checked(b"hello", &[]).unwrap();
        let row = |hash: &str| QueueRow {
            id: "q1".into(),
            org_id: OrgId::generate(),
            account_id: AccountId::generate(),
            blob_hash: BlobHash(hash.into()),
            size: 5,
            mail_from: String::new(),
            created_at: 0,
            expires_at: 0,
            recipients: Vec::new(),
        };
        assert!(NewQueuedMessage::new(row(checked.sha256()), &checked).is_some());
        let other = rp_mime::attachments::checked(b"hellO", &[]).unwrap();
        assert!(NewQueuedMessage::new(row(other.sha256()), &checked).is_none());
        // The hash is the blob store's name for the same bytes.
        assert_eq!(rp_blob::hash_of(b"hello").0, checked.sha256());
    }
}
