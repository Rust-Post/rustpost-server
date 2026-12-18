//! Outgoing mail. This is the seam between composing (JMAP, SMTP submission)
//! and delivery: callers hand over a finished message and an envelope, and
//! the outbound engine owns it from there.

use crate::{Account, Mail, MailError, Result, unix_now};
use async_trait::async_trait;
use rp_core::{domain_of, normalize_address};
use rp_store::NewQueuedMessage;
use std::sync::Arc;

/// One recipient of an accepted submission, as an observer sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentRecipient {
    /// The envelope address, lowercase.
    pub address: String,
    /// The display name the message's `To` or `Cc` field gives it, if any.
    pub name: Option<String>,
}

/// Told about every message [`Mail::submit_from`] accepted, after it is
/// durable (docs/contacts.md section 3.5). The contacts domain records
/// recent recipients through it; `rp-mail` knows nothing about contacts.
#[async_trait]
pub trait SubmitObserver: Send + Sync + 'static {
    /// Called after the message is durable, with every envelope recipient
    /// that is not one of the sender's own addresses. Errors are the
    /// observer's to log: the send has already succeeded.
    async fn submitted(&self, account: &Account, recipients: Vec<SentRecipient>);
}

/// The SMTP envelope of an outgoing message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitEnvelope {
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
}

/// The result of a successful submission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submitted {
    /// Stable id of the submission, usable to look up its delivery status.
    pub id: String,
    /// Recipients accepted for delivery.
    pub recipients: usize,
}

/// RFC 5321 limits: 64 octets of local part, 255 of domain, 256 in a path.
const MAX_ADDRESS: usize = 254;

/// Whether `address` can go in an SMTP path as it is. Quoted local parts
/// and anything that could break out of `<...>` are refused.
pub fn valid_address(address: &str) -> bool {
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    let local_ok = local
        .chars()
        .all(|c| !c.is_control() && !c.is_whitespace() && !"<>\"\\(),;:@[]".contains(c));
    // A name, or an address literal such as `[192.0.2.1]`, which is
    // accepted here and refused by routing.
    let domain_ok = match domain.strip_prefix('[').and_then(|d| d.strip_suffix(']')) {
        Some(literal) => literal
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':')),
        None => domain
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '.' | '_')),
    };
    !local.is_empty()
        && local.len() <= 64
        && !domain.is_empty()
        && address.len() <= MAX_ADDRESS
        && local_ok
        && domain_ok
}

/// Turns every line ending into CRLF. Signing and sending must see the
/// same bytes, so this happens before either.
fn crlf(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + raw.len() / 32);
    let mut bytes = raw.iter().copied().peekable();
    while let Some(b) = bytes.next() {
        match b {
            b'\r' => {
                if bytes.peek() == Some(&b'\n') {
                    bytes.next();
                }
                out.extend_from_slice(b"\r\n");
            }
            b'\n' => out.extend_from_slice(b"\r\n"),
            b => out.push(b),
        }
    }
    out
}

impl Mail {
    /// Normalises line ends and DKIM-signs an outgoing message: for the
    /// author's domain when it is ours (that is what DMARC aligns on),
    /// else for the envelope sender's (none for a null sender).
    pub(crate) async fn sign_outbound(&self, raw: Vec<u8>, from: &str) -> Result<Vec<u8>> {
        let mut message = crlf(&raw);
        if self.policy.dkim {
            let author = rp_mime::parse(&message)
                .envelope
                .from
                .first()
                .and_then(|a| a.address.clone())
                .and_then(|a| domain_of(&a).map(normalize_address))
                .filter(|d| !d.is_empty());
            let author = match author {
                Some(domain) if self.store.domain_exists(&domain).await? => Some(domain),
                _ => None,
            };
            let domain = author.or_else(|| domain_of(from).map(str::to_owned));
            if let Some(domain) = domain {
                message = self.dkim_sign(&domain, message).await?;
            }
        }
        Ok(message)
    }

    /// Accepts a message for delivery on behalf of `account`. When this
    /// returns, the message is durable: the outbound engine delivers it,
    /// local recipients included, retries remote recipients and reports
    /// failures with a DSN to the sender.
    ///
    /// The envelope sender must be one of the account's addresses. The
    /// caller removes any `Bcc` field first. Messages from local domains are
    /// DKIM-signed here, so every attempt sends the same bytes.
    pub async fn submit(
        &self,
        account: &Account,
        envelope: SubmitEnvelope,
        raw: Arc<Vec<u8>>,
    ) -> Result<Submitted> {
        self.submit_from(account, envelope, raw, crate::SubmitOrigin::web())
            .await
    }

    /// [`Mail::submit`], saying where the message came from for its trace.
    ///
    /// Every error before the message is handed to the queue says nothing
    /// was queued: a refusal (`Submission`, `Attachment`, `RateLimited`)
    /// or `NotQueued` for a failure. Any other error came from the queue
    /// itself, which may have taken the message.
    pub async fn submit_from(
        &self,
        account: &Account,
        envelope: SubmitEnvelope,
        raw: Arc<Vec<u8>>,
        origin: crate::SubmitOrigin,
    ) -> Result<Submitted> {
        let prepared = self
            .prepare_submission(account, envelope, raw)
            .await
            .map_err(|error| match error {
                MailError::Submission(_) | MailError::Attachment(_) | MailError::RateLimited => {
                    error
                }
                other => MailError::NotQueued(Box::new(other)),
            })?;
        let Prepared {
            from,
            recipients,
            own,
            message,
        } = prepared;
        let size = message.len() as u64;
        let message = Arc::new(message);
        let blob_hash = self
            .blobs
            .put(account.org_id, message.clone())
            .await
            .map_err(|error| MailError::NotQueued(Box::new(error.into())))?;
        let created_at = unix_now();
        let retry_for = i64::try_from(self.policy.retry_for.as_secs()).unwrap_or(i64::MAX);
        let id = uuid::Uuid::now_v7().simple().to_string();
        let count = recipients.len();
        self.store
            .enqueue(NewQueuedMessage {
                id: id.clone(),
                org_id: account.org_id,
                account_id: account.id,
                blob_hash,
                size,
                mail_from: from.clone(),
                created_at,
                expires_at: created_at.saturating_add(retry_for),
                recipients: recipients.clone(),
            })
            .await?;
        self.trace_submitted(
            &id,
            account.org_id,
            &account.login,
            &from,
            &recipients,
            &message,
            created_at,
            &origin,
        );
        self.wakeup.notify_one();
        if let Some(observer) = &self.observer {
            let sent = sent_recipients(&message, &recipients, &own);
            if !sent.is_empty() {
                observer.submitted(account, sent).await;
            }
        }
        Ok(Submitted {
            id,
            recipients: count,
        })
    }

    /// Everything [`Mail::submit_from`] does before the queue: checks the
    /// sender and recipients, normalises line ends and signs, checks the
    /// attachments of the bytes that will be sent (docs/attachments.md
    /// rule 12), and only then counts against the sending rate.
    async fn prepare_submission(
        &self,
        account: &Account,
        envelope: SubmitEnvelope,
        raw: Arc<Vec<u8>>,
    ) -> Result<Prepared> {
        let refuse = |why: String| Err(MailError::Submission(why));
        if envelope.rcpt_to.is_empty() {
            return refuse("no recipients".into());
        }
        let from = normalize_address(&envelope.mail_from);
        if from.is_empty() || !valid_address(&from) {
            return refuse("a sender address is required".into());
        }
        match self.store.account_by_address(&from).await? {
            Some(owner) if owner.id == account.id => {}
            _ => return refuse(format!("{from} is not an address of this account")),
        }

        // One copy per address; local parts keep their spelling for remote
        // servers, which may treat case as significant.
        let mut recipients: Vec<(String, String)> = Vec::new();
        for rcpt in &envelope.rcpt_to {
            let rcpt = rcpt.trim();
            if !valid_address(rcpt) {
                return refuse(format!("invalid recipient address: {rcpt}"));
            }
            let domain = domain_of(rcpt).map(normalize_address).unwrap_or_default();
            if !recipients.iter().any(|(r, _)| r.eq_ignore_ascii_case(rcpt)) {
                recipients.push((rcpt.to_owned(), domain));
            }
        }
        if recipients.len() > self.policy.max_recipients {
            return refuse(format!(
                "too many recipients (at most {})",
                self.policy.max_recipients
            ));
        }
        // Recipients that are the sender's own addresses (a note to self, a
        // copy to an alias) are not recent recipients.
        let mut own: Vec<String> = Vec::new();
        for (rcpt, domain) in &recipients {
            if self.store.domain_exists(domain).await? {
                match self.lookup_recipient(&normalize_address(rcpt)).await? {
                    None => return refuse(format!("unknown recipient: {rcpt}")),
                    Some(local) if local.id == account.id => own.push(normalize_address(rcpt)),
                    Some(_) => {}
                }
            }
        }
        // The bytes that leave: line ends normalised and signed. They are
        // what is checked.
        let message = Arc::new(self.sign_outbound(raw.to_vec(), &from).await?);
        // Blocked attachment types, by the sender's domain (docs/attachments.md
        // rule 6): refused before anything counts against the rate.
        if let Some(refusal) = self.outbound_refusal(&from, &message).await? {
            tracing::info!(login = %account.login, %from, reason = %refusal.ascii_text(),
                "submission refused for an attachment");
            return Err(MailError::Attachment(refusal));
        }
        let cost = u32::try_from(recipients.len()).unwrap_or(u32::MAX);
        if !self
            .policy
            .limiter
            .try_acquire(&account.id.to_string(), cost)
        {
            return Err(MailError::RateLimited);
        }
        let message = Arc::try_unwrap(message).unwrap_or_else(|shared| shared.to_vec());
        Ok(Prepared {
            from,
            recipients,
            own,
            message,
        })
    }

    /// Installs the observer every accepted submission is reported to.
    pub fn with_submit_observer(mut self, observer: Arc<dyn SubmitObserver>) -> Self {
        self.observer = Some(observer);
        self
    }
}

/// A submission checked and signed, ready for the queue.
struct Prepared {
    from: String,
    recipients: Vec<(String, String)>,
    own: Vec<String>,
    message: Vec<u8>,
}

/// The envelope recipients that are not `own`, each with the name the
/// message's `To` or `Cc` field gives its address (Bcc ones have none).
fn sent_recipients(
    message: &[u8],
    recipients: &[(String, String)],
    own: &[String],
) -> Vec<SentRecipient> {
    let mut named = rp_mime::header_addresses(message, "To");
    named.extend(rp_mime::header_addresses(message, "Cc"));
    recipients
        .iter()
        .map(|(rcpt, _)| normalize_address(rcpt))
        .filter(|address| !own.contains(address))
        .map(|address| {
            let name = named
                .iter()
                .filter(|a| {
                    a.address
                        .as_deref()
                        .is_some_and(|x| normalize_address(x) == address)
                })
                .find_map(|a| a.name.clone().filter(|n| !n.trim().is_empty()));
            SentRecipient { address, name }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_validation() {
        for good in ["ana@example.org", "a.b+c@sub.example.org", "x@[192.0.2.1]"] {
            assert!(valid_address(good), "{good}");
        }
        for bad in [
            "",
            "ana",
            "@example.org",
            "ana@",
            "a b@example.org",
            "ana@exa>mple.org",
            "\"q\"@example.org",
            "a\r\n@example.org",
        ] {
            assert!(!valid_address(bad), "{bad:?}");
        }
    }

    #[test]
    fn line_endings_become_crlf() {
        assert_eq!(crlf(b"a\nb\r\nc\rd"), b"a\r\nb\r\nc\r\nd");
    }

    use crate::{MemoryRateLimiter, OutboundPolicy, RcptStatus};
    use rp_blob::FsBlobStore;
    use std::time::Duration;

    struct Env {
        _dir: tempfile::TempDir,
        mail: Mail,
        ana: Account,
        bob: Account,
    }

    async fn env(policy: OutboundPolicy) -> Env {
        let dir = tempfile::tempdir().unwrap();
        let store = rp_store_postgres::testing::store().await;
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(Arc::new(store), Arc::new(blobs)).with_outbound_policy(policy);
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let ana = mail
            .create_user(
                org,
                "ana@example.org",
                "Ana",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();
        let bob = mail
            .create_user(
                org,
                "bob@example.org",
                "Bob",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();
        Env {
            _dir: dir,
            mail,
            ana,
            bob,
        }
    }

    fn envelope(from: &str, to: &[&str]) -> SubmitEnvelope {
        SubmitEnvelope {
            mail_from: from.into(),
            rcpt_to: to.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn message() -> Arc<Vec<u8>> {
        Arc::new(b"From: Ana <ana@example.org>\nSubject: Hola\n\nCuerpo\n".to_vec())
    }

    fn refused(result: Result<Submitted>) -> String {
        match result {
            Err(MailError::Submission(why)) => why,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn refuses_a_sender_the_account_does_not_own() {
        let env = env(OutboundPolicy::default()).await;
        let to = ["eva@remote.test"];
        let why = refused(
            env.mail
                .submit(&env.ana, envelope("bob@example.org", &to), message())
                .await,
        );
        assert!(why.contains("not an address"), "{why}");
        let why = refused(
            env.mail
                .submit(&env.ana, envelope("eva@remote.test", &to), message())
                .await,
        );
        assert!(why.contains("not an address"), "{why}");
        refused(
            env.mail
                .submit(&env.ana, envelope("", &to), message())
                .await,
        );
        // An alias of the account is fine.
        env.mail
            .store
            .add_address(env.ana.id, "sales@example.org")
            .await
            .unwrap();
        let ok = env
            .mail
            .submit(&env.ana, envelope("Sales@example.org", &to), message())
            .await;
        assert_eq!(ok.unwrap().recipients, 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn queues_signed_mail_for_every_recipient() {
        let env = env(OutboundPolicy::default()).await;
        let to = ["Eva@Remote.test", "eva@remote.test", "bob@example.org"];
        let submitted = env
            .mail
            .submit(&env.ana, envelope("ANA@example.org", &to), message())
            .await
            .unwrap();
        assert_eq!(submitted.recipients, 2);

        let rcpts = env
            .mail
            .submission_status(env.ana.id, &submitted.id)
            .await
            .unwrap()
            .unwrap();
        let mut routed: Vec<_> = rcpts
            .iter()
            .map(|r| (r.rcpt.as_str(), r.domain.as_str(), r.status))
            .collect();
        routed.sort_by_key(|r| r.0);
        assert_eq!(
            routed,
            [
                ("Eva@Remote.test", "remote.test", RcptStatus::Pending),
                ("bob@example.org", "example.org", RcptStatus::Pending),
            ]
        );
        // Nobody else can look it up.
        let other = env.mail.submission_status(env.bob.id, &submitted.id).await;
        assert!(other.unwrap().is_none());

        let queued = env
            .mail
            .queued_message(&submitted.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(queued.mail_from, "ana@example.org");
        assert_eq!(queued.expires_at - queued.created_at, 5 * 24 * 3600);
        let raw = env.mail.queued_message_raw(&queued).await.unwrap();
        let raw = String::from_utf8(raw).unwrap();
        assert!(raw.starts_with("DKIM-Signature: "), "{raw}");
        assert!(raw.contains("d=example.org"));
        assert!(raw.ends_with("Subject: Hola\r\n\r\nCuerpo\r\n"));

        let (selector, txt) = env
            .mail
            .dkim_dns_record("EXAMPLE.org")
            .await
            .unwrap()
            .unwrap();
        assert!(raw.contains(&format!("s={selector}")));
        assert!(txt.starts_with("v=DKIM1; k=rsa; p="));
        assert_eq!(
            env.mail
                .dkim_dns_records("example.org")
                .await
                .unwrap()
                .len(),
            2
        );
        assert!(
            env.mail
                .dkim_dns_record("remote.test")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[derive(Default)]
    struct Recorder(std::sync::Mutex<Vec<(String, Vec<SentRecipient>)>>);

    #[async_trait]
    impl SubmitObserver for Recorder {
        async fn submitted(&self, account: &Account, recipients: Vec<SentRecipient>) {
            self.0
                .lock()
                .unwrap()
                .push((account.login.clone(), recipients));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_observer_hears_recipients_with_their_names() {
        let mut env = env(OutboundPolicy::default()).await;
        let recorder = Arc::new(Recorder::default());
        env.mail = env.mail.clone().with_submit_observer(recorder.clone());
        let raw = Arc::new(
            b"From: Ana <ana@example.org>\r\n\
              To: Eva Remote <EVA@remote.test>, Bob <bob@example.org>\r\n\
              Cc: ana@example.org\r\n\
              Subject: Hola\r\n\r\nCuerpo\r\n"
                .to_vec(),
        );
        let to = [
            "Eva@Remote.test",
            "bob@example.org",
            "ana@example.org",
            "secret@remote.test",
        ];
        env.mail
            .submit(&env.ana, envelope("ana@example.org", &to), raw)
            .await
            .unwrap();
        let heard = recorder.0.lock().unwrap().clone();
        assert_eq!(heard.len(), 1);
        assert_eq!(heard[0].0, "ana@example.org");
        let sent = |address: &str, name: Option<&str>| SentRecipient {
            address: address.into(),
            name: name.map(str::to_owned),
        };
        // The sender's own address is left out; the Bcc one has no name.
        assert_eq!(
            heard[0].1,
            [
                sent("eva@remote.test", Some("Eva Remote")),
                sent("bob@example.org", Some("Bob")),
                sent("secret@remote.test", None),
            ]
        );
        // A refused submission is not heard.
        let _ = env
            .mail
            .submit(&env.ana, envelope(&env.bob.login, &to), message())
            .await;
        assert_eq!(recorder.0.lock().unwrap().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn refuses_bad_envelopes() {
        let policy = OutboundPolicy {
            max_recipients: 2,
            ..OutboundPolicy::default()
        };
        let env = env(policy).await;
        let from = "ana@example.org";
        refused(
            env.mail
                .submit(&env.ana, envelope(from, &[]), message())
                .await,
        );
        let why = refused(
            env.mail
                .submit(&env.ana, envelope(from, &["nadie@example.org"]), message())
                .await,
        );
        assert!(why.contains("unknown recipient"), "{why}");
        let why = refused(
            env.mail
                .submit(&env.ana, envelope(from, &["not an address"]), message())
                .await,
        );
        assert!(why.contains("invalid"), "{why}");
        let three = ["a@x.test", "b@x.test", "c@x.test"];
        let why = refused(
            env.mail
                .submit(&env.ana, envelope(from, &three), message())
                .await,
        );
        assert!(why.contains("too many"), "{why}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rate_limit_counts_recipients_per_account() {
        let policy = OutboundPolicy {
            limiter: Arc::new(MemoryRateLimiter::new(3, Duration::from_secs(3600))),
            ..OutboundPolicy::default()
        };
        let env = env(policy).await;
        let two = ["a@x.test", "b@x.test"];
        let send = |account: &Account, to: &[&str]| {
            let envelope = envelope(&account.login, to);
            let (mail, account) = (env.mail.clone(), account.clone());
            async move { mail.submit(&account, envelope, message()).await }
        };
        send(&env.ana, &two).await.unwrap();
        assert!(matches!(
            send(&env.ana, &two).await,
            Err(MailError::RateLimited)
        ));
        send(&env.ana, &["c@x.test"]).await.unwrap();
        send(&env.bob, &two).await.unwrap();
    }
}
