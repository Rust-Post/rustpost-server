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
    /// When the row is made, in Unix seconds: the delivery's own time for
    /// a filter's message; `None` for a submission, whose retry interval
    /// starts once it is signed, checked and stored.
    pub now: Option<i64>,
}

/// What a message took from its account's sending rate. It keeps these
/// rules, whatever await point the future that holds it is dropped at:
///
/// 1. Before the work it pays for starts, a drop or a failure gives the
///    rate back. That work is the attachment scan for a kind whose
///    refusals count (a submission), and otherwise the write that queues
///    the row.
/// 2. Once that work has started ([`RateCharge::hold`]), a drop keeps the
///    rate: a scan runs to its end though its caller went away, and a
///    cancelled write may still commit.
/// 3. After that, the rate goes back only on an answer that nothing was
///    written ([`RateCharge::not_written`]): a failure known to come
///    before the write (a scan that failed, a blob that cannot be stored,
///    a blob store that names the bytes otherwise than the proof), or the
///    store saying it did not write the row: a redirect's delivery past
///    its daily limit, or one the store refused (a full mailbox,
///    docs/quota.md 1, rule 3: the refusal rolls the transaction back).
///    Any other error of the write keeps it: the write may have committed. (A proof made under another
///    policy than the kind's can only come from a bug in this module: it
///    fails the same way.)
/// 4. A charge exists only once taken: when the rate refuses, nothing is
///    given back.
///
/// So the rate given back implies no row and no scan a caller could have
/// cancelled for free, and a row implies the rate taken.
pub(crate) struct RateCharge {
    limiter: Arc<dyn crate::RateLimiter>,
    key: String,
    cost: u32,
    state: Charge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Charge {
    /// Taken; the work it pays for has not started (rule 1).
    Taken,
    /// The work it pays for has started (rules 2 and 3).
    Held,
    /// Given back: nothing more to do on a drop.
    Settled,
}

impl RateCharge {
    /// Takes `cost` from `key`'s rate, or `None` when that would pass it.
    pub(crate) fn take(
        limiter: Arc<dyn crate::RateLimiter>,
        key: String,
        cost: u32,
    ) -> Option<Self> {
        // Built only when taken: a guard dropped here would give back
        // what was never taken.
        if !limiter.try_acquire(&key, cost) {
            return None;
        }
        Some(Self {
            limiter,
            key,
            cost,
            state: Charge::Taken,
        })
    }

    /// The work it pays for starts: from here on a drop keeps the rate
    /// (rule 2).
    pub(crate) fn hold(&mut self) {
        self.state = Charge::Held;
    }

    /// The store answered that the row was not written (rule 3).
    pub(crate) fn not_written(mut self) {
        self.state = Charge::Settled;
        self.limiter.refund(&self.key, self.cost);
    }
}

impl Drop for RateCharge {
    fn drop(&mut self) {
        if self.state == Charge::Taken {
            self.limiter.refund(&self.key, self.cost);
        }
    }
}

/// A message checked and stored, the row that queues it, and what it took
/// from the rate.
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

    /// The write that queues the row is about to be sent: the rate stays
    /// taken from now on.
    pub(crate) fn sending(&mut self) {
        if let Some(charge) = self.charge.as_mut() {
            charge.hold();
        }
    }

    /// The store answered that the row was not written: the rate goes
    /// back.
    pub(crate) fn not_written(self) {
        if let Some(charge) = self.charge {
            charge.not_written();
        }
    }
}

/// A failure known to come before the write: what the charge took goes
/// back (rule 3), and the error goes on.
fn give_back(charge: Option<RateCharge>, error: MailError) -> MailError {
    if let Some(charge) = charge {
        charge.not_written();
    }
    error
}

/// The proof was made under the policy the message's kind names.
fn proof_under(checked: &rp_mime::attachments::Checked, policy: &Policy) -> Result<()> {
    if checked.policy() == policy {
        Ok(())
    } else {
        Err(MailError::Scan("checked under another policy".into()))
    }
}

impl Mail {
    /// Signs `draft`'s message, checks the signed bytes against the policy
    /// it names (`Attachment` when refused), takes its cost from the
    /// sending rate (`RateLimited`), and stores its blob. A kind whose
    /// refusals count (a submission) takes the rate first, so a refusal
    /// costs it; another (a redirect) only once its copy passed. The row
    /// it returns is sealed by the scan's proof of those very bytes under
    /// that policy, and is written by [`Mail::queue_outgoing`] or in a
    /// filter's delivery transaction, which call [`Outgoing::sending`]
    /// first. What it took from the rate follows [`RateCharge`]'s rules: a
    /// submission's charge is held from its scan on.
    pub(crate) async fn outgoing(&self, draft: Draft<'_>) -> Result<Outgoing> {
        let key = draft.account.id.to_string();
        let take = |cost| {
            RateCharge::take(self.policy.limiter.clone(), key.clone(), cost)
                .ok_or(MailError::RateLimited)
        };
        let mut charge = match draft.rate {
            Some(cost) if draft.refusal_counts => Some(take(cost)?),
            _ => None,
        };
        // Tests: time taken before the scan (signing, reading the policy).
        #[cfg(test)]
        if let Some(hook) = &self.prepare_hook {
            hook().await;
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
        // A kind whose refusals count pays for its scan: once dispatched,
        // it runs to its end whether or not its caller waits (rule 2).
        if draft.refusal_counts
            && let Some(charge) = charge.as_mut()
        {
            charge.hold();
        }
        // From here, a failure gives the rate back explicitly (rule 3):
        // nothing was written.
        let checked = match self.attachment_checked(raw.clone(), policy.clone()).await {
            Ok(Ok(checked)) => checked,
            // A refusal counts: a submission's charge is held, and dropped
            // here it stays taken (rule 2).
            Ok(Err(refusal)) => return Err(MailError::Attachment(refusal)),
            Err(error) => return Err(give_back(charge, error)),
        };
        // Only a bug makes these differ (rule 3): `attachment_checked` was
        // handed this very policy.
        if let Err(error) = proof_under(&checked, &policy) {
            return Err(give_back(charge, error));
        }
        if let (Some(cost), None) = (draft.rate, charge.as_ref()) {
            charge = Some(take(cost)?);
        }
        let blob_hash = match self.blobs.put(draft.account.org_id, raw.clone()).await {
            Ok(hash) => hash,
            Err(error) => return Err(give_back(charge, error.into())),
        };
        let retry_for = i64::try_from(self.policy.retry_for.as_secs()).unwrap_or(i64::MAX);
        let now = draft.now.unwrap_or_else(crate::unix_now);
        let row = QueueRow {
            id: draft.id,
            org_id: draft.account.org_id,
            account_id: draft.account.id,
            blob_hash,
            size: raw.len() as u64,
            mail_from: draft.mail_from.to_owned(),
            created_at: now,
            expires_at: now.saturating_add(retry_for),
            recipients: draft.recipients,
        };
        // The blob store names a blob by the same hash of its bytes as the
        // proof: a mismatch is a bug, not a message to queue.
        let Some(message) = NewQueuedMessage::new(row, &checked) else {
            let error = MailError::Scan("the bytes stored are not those checked".into());
            return Err(give_back(charge, error));
        };
        Ok(Outgoing {
            message,
            raw,
            charge,
        })
    }

    /// Queues a submission's message: the only call of `Store::enqueue`.
    /// Its caller must hold the charge: a submission's is held from its
    /// scan on ([`RateCharge`] rule 2), so the rate stays taken whatever
    /// the write answers, as the queue may have the message. A kind whose
    /// charge is not held yet calls [`Outgoing::sending`] first.
    pub(crate) async fn queue_outgoing(&self, outgoing: Outgoing) -> Result<Outgoing> {
        self.store.enqueue(outgoing.message.clone()).await?;
        Ok(outgoing)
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
    /// outside the store names the sealed row's type or the queue row (so
    /// a renamed import is found by its `use`), or calls `enqueue`, as a
    /// method or as `Store::enqueue(..)`. Tests may.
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
            for needle in ["NewQueuedMessage", "QueueRow", "enqueue("] {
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

    /// A proof counts only under the policy it was made under.
    #[test]
    fn a_proof_names_its_policy() {
        use rp_mime::attachments::Policy;
        let off = rp_mime::attachments::checked(b"hello", &Policy::off()).unwrap();
        assert!(super::proof_under(&off, &Policy::off()).is_ok());
        assert!(super::proof_under(&off, &Policy::builtin()).is_err());
    }

    /// A queue row is made only with the proof for its blob's bytes.
    #[test]
    fn a_queue_row_needs_the_proof_for_its_bytes() {
        let checked =
            rp_mime::attachments::checked(b"hello", &rp_mime::attachments::Policy::off()).unwrap();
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
        let other =
            rp_mime::attachments::checked(b"hellO", &rp_mime::attachments::Policy::off()).unwrap();
        assert!(NewQueuedMessage::new(row(other.sha256()), &checked).is_none());
        // The hash is the blob store's name for the same bytes.
        assert_eq!(rp_blob::hash_of(b"hello").0, checked.sha256());
    }
}
