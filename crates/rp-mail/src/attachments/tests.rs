//! Policies, their administration and rule 5's transaction, with a model
//! test of the latter: an outside world of domains whose policies change
//! at any step, driven by a seeded generator.

use super::*;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rp_blob::FsBlobStore;

/// A message with one attachment, sent in base64.
pub(crate) fn with_attachment(name: &str, body: &[u8]) -> Vec<u8> {
    format!(
        "From: ana@example.org\r\nTo: bob@example.org\r\nSubject: s\r\n\
         MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
         --b\r\nContent-Type: text/plain\r\n\r\nhello\r\n\
         --b\r\nContent-Type: application/octet-stream\r\n\
         Content-Disposition: attachment; filename=\"{name}\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--b--\r\n",
        STANDARD.encode(body)
    )
    .into_bytes()
}

/// A ZIP of one stored entry, encrypted or not.
pub(crate) fn zip_of(name: &str, encrypted: bool) -> Vec<u8> {
    let flags: u16 = if encrypted { 1 } else { 0 };
    let data = b"data";
    let mut out = b"PK\x03\x04\x14\0".to_vec();
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&[0; 10]);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(data);
    let central_at = out.len() as u32;
    let mut central = b"PK\x01\x02\x14\0\x14\0".to_vec();
    central.extend_from_slice(&flags.to_le_bytes());
    central.extend_from_slice(&[0; 10]);
    central.extend_from_slice(&(data.len() as u32).to_le_bytes());
    central.extend_from_slice(&(data.len() as u32).to_le_bytes());
    central.extend_from_slice(&(name.len() as u16).to_le_bytes());
    central.extend_from_slice(&[0; 12]);
    central.extend_from_slice(&0u32.to_le_bytes());
    central.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&central_at.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

fn custom(list: &[&str], enabled: bool, block_encrypted: bool) -> Policy {
    Policy {
        enabled,
        extensions: list.iter().map(|e| (*e).to_owned()).collect(),
        block_encrypted,
    }
}

// --- Model test of rule 5 ------------------------------------------------

/// A xorshift generator, so that a failing seed can be run again.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

const DOMAINS: [&str; 4] = ["a.test", "b.test", "c.test", "d.test"];

/// Policies with different effects, and different policies with the same
/// effect (the three that refuse nothing).
fn policy_pool() -> Vec<Policy> {
    vec![
        Policy::builtin(),
        Policy {
            block_encrypted: true,
            ..Policy::builtin()
        },
        Policy::off(),
        Policy {
            enabled: false,
            ..Policy::builtin()
        },
        custom(&[], true, false),
        custom(&["pdf"], true, false),
        custom(&[], true, true),
    ]
}

fn message_pool() -> Vec<Vec<u8>> {
    vec![
        b"Subject: plain\r\n\r\nno attachment\r\n".to_vec(),
        with_attachment("factura.pdf.exe", b"MZ"),
        with_attachment("factura.pdf", b"%PDF"),
        with_attachment("secret.zip", &zip_of("notes.txt", true)),
        with_attachment("tools.zip", &zip_of("run.js", false)),
    ]
}

/// The model's view of one transaction: what the rules say must hold,
/// kept apart from the controller under test.
#[derive(Default)]
struct Expected {
    /// The effect of the first admitted recipient's policy then.
    first: Option<Policy>,
    /// Every admitted recipient: its domain and its policy's effect then.
    admitted: Vec<(String, Policy)>,
}

fn run_model(seed: u64, steps: usize) -> std::result::Result<(), String> {
    let mut rng = Rng(seed.max(1));
    let pool = policy_pool();
    let messages = message_pool();
    let mut world: BTreeMap<&str, Policy> = DOMAINS
        .iter()
        .map(|d| (*d, pool[rng.below(pool.len())].clone()))
        .collect();
    let mut tx = TransactionPolicies::default();
    let mut expected = Expected::default();
    let mut trace = Vec::new();
    let fail = |trace: &[String], why: String| {
        Err(format!(
            "seed {seed}: {why}\ntrace:\n  {}",
            trace.join("\n  ")
        ))
    };
    for step in 0..steps {
        match rng.below(10) {
            // The outside world: an administrator saves a policy.
            0..3 => {
                let domain = DOMAINS[rng.below(DOMAINS.len())];
                let index = rng.below(pool.len());
                world.insert(domain, pool[index].clone());
                trace.push(format!("{step}: {domain} gets policy {index}"));
            }
            // RCPT TO, with the policy read at that moment.
            3..7 => {
                let domain = DOMAINS[rng.below(DOMAINS.len())];
                // As written: case does not matter.
                let written = if rng.below(2) == 0 {
                    domain.to_owned()
                } else {
                    domain.to_uppercase()
                };
                let now = world[domain].clone();
                let admitted = tx.admit(&written, &now);
                trace.push(format!("{step}: RCPT {written} -> admitted {admitted}"));
                let should = expected
                    .first
                    .as_ref()
                    .is_none_or(|first| *first == now.effective());
                if admitted != should {
                    return fail(
                        &trace,
                        format!("admit gave {admitted}, rule 1/2 says {should}"),
                    );
                }
                if admitted {
                    expected.first.get_or_insert_with(|| now.effective());
                    expected.admitted.push((domain.to_owned(), now.effective()));
                }
                // Rule 1 after every step.
                if let Some(first) = &expected.first
                    && expected.admitted.iter().any(|(_, p)| p != first)
                {
                    return fail(&trace, "admitted policies differ".into());
                }
            }
            // End of DATA: the policies read again, the message checked.
            7..9 => {
                if expected.admitted.is_empty() {
                    continue;
                }
                let index = rng.below(messages.len());
                let raw = &messages[index];
                let domains = tx.domains();
                let mut want: Vec<String> =
                    expected.admitted.iter().map(|(d, _)| d.clone()).collect();
                want.sort();
                want.dedup();
                if domains != want {
                    return fail(
                        &trace,
                        format!("rule 3: domains {domains:?}, admitted {want:?}"),
                    );
                }
                let now: Vec<Policy> = domains.iter().map(|d| world[d.as_str()].clone()).collect();
                let refused = scan_all(raw, &now).is_some();
                let should = want
                    .iter()
                    .any(|d| rp_mime::attachments::scan(raw, &world[d.as_str()]).is_some());
                trace.push(format!("{step}: DATA message {index} -> refused {refused}"));
                if refused != should {
                    return fail(
                        &trace,
                        format!("DATA refused {refused}, policies now say {should}"),
                    );
                }
                tx = TransactionPolicies::default();
                expected = Expected::default();
            }
            // RSET, or the client goes on with a new MAIL.
            _ => {
                trace.push(format!("{step}: RSET"));
                tx = TransactionPolicies::default();
                expected = Expected::default();
            }
        }
        // Keep the trace to the recent past: the failing step is last.
        if trace.len() > 60 {
            trace.drain(..trace.len() - 60);
        }
    }
    Ok(())
}

#[test]
fn model_of_the_transaction_rules() {
    for seed in 1..=200 {
        if let Err(failure) = run_model(seed, 400) {
            panic!("{failure}");
        }
    }
}

#[test]
fn the_first_refused_recipient_does_not_become_the_first() {
    let mut tx = TransactionPolicies::default();
    assert!(tx.admit("a.test", &Policy::builtin()));
    assert!(!tx.admit("b.test", &Policy::off()));
    assert!(tx.admit("c.test", &Policy::builtin()));
    assert_eq!(tx.domains(), ["a.test", "c.test"]);
    // Same effect, different stored values: one transaction.
    let mut tx = TransactionPolicies::default();
    assert!(tx.admit("a.test", &Policy::off()));
    assert!(tx.admit(
        "B.test",
        &Policy {
            enabled: false,
            ..Policy::builtin()
        }
    ));
    assert!(tx.admit("c.test", &custom(&[], true, false)));
    assert!(!tx.admit("d.test", &Policy::builtin()));
    assert_eq!(tx.domains(), ["a.test", "b.test", "c.test"]);
}

// --- Policies in the store -------------------------------------------------

struct Env {
    _dir: tempfile::TempDir,
    mail: Mail,
    ana: Account,
}

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    mail.add_domain(org, "other.org").await.unwrap();
    mail.add_domain(org, "third.org").await.unwrap();
    let ana = mail
        .create_user(
            org,
            "ana@example.org",
            "Ana",
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();
    Env {
        _dir: dir,
        mail,
        ana,
    }
}

fn change(
    use_defaults: bool,
    extensions: &[&str],
    expected_revision: i64,
) -> AttachmentPolicyChange {
    AttachmentPolicyChange {
        enabled: true,
        use_defaults,
        extensions: extensions.iter().map(|e| (*e).to_owned()).collect(),
        block_encrypted: false,
        expected_revision,
        save_id: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_domain_without_a_policy_has_the_defaults() {
    let env = env().await;
    let policy = env.mail.attachment_policy("Example.ORG").await.unwrap();
    assert_eq!(
        policy,
        AttachmentPolicy {
            domain: "example.org".into(),
            enabled: true,
            use_defaults: true,
            extensions: DEFAULT_BLOCKED.iter().map(|e| (*e).to_owned()).collect(),
            block_encrypted: false,
            revision: 0,
            updated_at: None,
            save_id: None,
        }
    );
    assert!(matches!(
        env.mail.attachment_policy("nope.test").await,
        Err(PolicyError::NotFound)
    ));
    assert!(matches!(
        env.mail.attachment_policy("not a domain").await,
        Err(PolicyError::NotFound)
    ));
    let now = env.mail.attachment_policy_of("example.org").await.unwrap();
    assert_eq!(now, Policy::builtin());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_list_is_normalised_and_compare_and_set() {
    let env = env().await;
    let saved = env
        .mail
        .update_attachment_policy("example.org", change(false, &[" .EXE", "js", "exe"], 0))
        .await
        .unwrap();
    assert_eq!(saved.extensions, ["exe", "js"]);
    assert!(!saved.use_defaults);
    assert!(saved.revision > 0);
    let first = saved.revision;
    assert!(saved.updated_at.is_some());
    assert_eq!(
        env.mail.attachment_policy("example.org").await.unwrap(),
        saved
    );
    // Stale.
    assert!(matches!(
        env.mail
            .update_attachment_policy("example.org", change(true, &[], 0))
            .await,
        Err(PolicyError::Changed)
    ));
    // Back to the defaults: the list sent is ignored, even a bad one.
    let saved = env
        .mail
        .update_attachment_policy("example.org", change(true, &["not ok!"], first))
        .await
        .unwrap();
    assert!(saved.use_defaults);
    assert_eq!(saved.extensions.len(), DEFAULT_BLOCKED.len());
    assert!(saved.revision > first);
    // An empty custom list is allowed.
    let saved = env
        .mail
        .update_attachment_policy("example.org", change(false, &[], saved.revision))
        .await
        .unwrap();
    assert!(saved.extensions.is_empty() && !saved.use_defaults);
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_lists_are_refused_before_anything_is_saved() {
    let env = env().await;
    let refused = env
        .mail
        .update_attachment_policy("example.org", change(false, &["exe", "", "a b"], 0))
        .await;
    assert!(
        matches!(refused, Err(PolicyError::InvalidExtension(1))),
        "{refused:?}"
    );
    let many: Vec<String> = (0..=MAX_EXTENSIONS).map(|i| format!("x{i}")).collect();
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let refused = env
        .mail
        .update_attachment_policy("example.org", change(false, &refs, 0))
        .await;
    assert!(
        matches!(refused, Err(PolicyError::TooManyExtensions)),
        "{refused:?}"
    );
    // 500 after duplicates are dropped is fine.
    let mut fine = refs[..MAX_EXTENSIONS].to_vec();
    fine.push("X0");
    env.mail
        .update_attachment_policy("example.org", change(false, &fine, 0))
        .await
        .unwrap();
    assert!(matches!(
        env.mail
            .update_attachment_policy("nope.test", change(true, &[], 0))
            .await,
        Err(PolicyError::NotFound)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_session_lists_enabled_policies_of_the_accounts_domains() {
    let env = env().await;
    env.mail
        .add_alias("ana@other.org", env.ana.id)
        .await
        .unwrap();
    env.mail
        .update_attachment_policy(
            "other.org",
            AttachmentPolicyChange {
                enabled: false,
                ..change(true, &[], 0)
            },
        )
        .await
        .unwrap();
    let policies = env
        .mail
        .account_attachments(&env.ana)
        .await
        .unwrap()
        .policies;
    assert_eq!(policies.keys().collect::<Vec<_>>(), ["example.org"]);
    env.mail
        .update_attachment_policy(
            "other.org",
            change(
                false,
                &["exe"],
                env.mail
                    .attachment_policy("other.org")
                    .await
                    .unwrap()
                    .revision,
            ),
        )
        .await
        .unwrap();
    let policies = env
        .mail
        .account_attachments(&env.ana)
        .await
        .unwrap()
        .policies;
    assert_eq!(
        policies.keys().collect::<Vec<_>>(),
        ["example.org", "other.org"]
    );
    assert_eq!(policies["other.org"], custom(&["exe"], true, false));
}

#[tokio::test(flavor = "multi_thread")]
async fn submission_follows_the_senders_domain() {
    let env = env().await;
    let envelope = || crate::SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: vec!["eva@remote.test".into()],
    };
    let raw = Arc::new(with_attachment("factura.pdf.exe", b"MZ"));
    match env.mail.submit(&env.ana, envelope(), raw.clone()).await {
        Err(MailError::Attachment(refusal)) => {
            assert_eq!(
                refusal.text(),
                "attachment type not allowed: factura.pdf.exe"
            );
        }
        other => panic!("{other:?}"),
    }
    let zip = Arc::new(with_attachment("s.zip", &zip_of("a.txt", true)));
    env.mail
        .submit(&env.ana, envelope(), zip.clone())
        .await
        .unwrap();
    env.mail
        .update_attachment_policy(
            "example.org",
            AttachmentPolicyChange {
                block_encrypted: true,
                ..change(false, &[], 0)
            },
        )
        .await
        .unwrap();
    env.mail.submit(&env.ana, envelope(), raw).await.unwrap();
    match env.mail.submit(&env.ana, envelope(), zip).await {
        Err(MailError::Attachment(refusal)) => {
            assert_eq!(
                refusal.text(),
                "password-protected archive not allowed: s.zip"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_policy_that_cannot_be_read_does_not_let_a_submission_through() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(store.clone(), Arc::new(blobs));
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
    store.break_attachment_policies().await;
    let envelope = crate::SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: vec!["eva@remote.test".into()],
    };
    let raw = Arc::new(with_attachment("factura.pdf", b"%PDF"));
    // A failure before the queue says so: nothing was queued.
    match mail.submit(&ana, envelope, raw).await {
        Err(MailError::NotQueued(error)) => {
            assert!(matches!(*error, MailError::Store(_)), "{error:?}");
        }
        other => panic!("{other:?}"),
    }
    assert!(mail.submissions(ana.id).await.unwrap().is_empty());
}

/// A failure before the scan (the policy cannot be read) gives the rate
/// back: the work the charge pays for never started (RateCharge rule 1).
#[tokio::test(flavor = "multi_thread")]
async fn a_failure_before_the_scan_gives_the_rate_back() {
    let (_dir, mail, ana, store, limiter) = rate_of_one(None).await;
    store.break_attachment_policies().await;
    let raw = Arc::new(with_attachment("factura.pdf", b"%PDF"));
    assert!(matches!(
        mail.submit(&ana, to_eva(), raw).await,
        Err(MailError::NotQueued(_))
    ));
    use crate::RateLimiter;
    assert!(limiter.try_acquire(&ana.id.to_string(), 1));
}

/// Rule 12: the bytes checked are those queued. A bare CR before a
/// delimiter is a line end once the message is normalised for sending,
/// so the part after it is in the message that leaves.
#[tokio::test(flavor = "multi_thread")]
async fn the_bytes_checked_are_the_bytes_queued() {
    let env = env().await;
    let raw = b"From: ana@example.org\r\nTo: eva@remote.test\r\nSubject: s\r\n\
        MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
        --b\r\nContent-Type: text/plain\r\n\r\nhi\r--b\r\n\
        Content-Type: application/octet-stream; name=\"x.exe\"\r\n\r\nMZ\r\n--b--\r\n";
    // As written, mail-parser sees no second part.
    assert_eq!(rp_mime::attachments::scan(raw, &Policy::builtin()), None);
    let envelope = crate::SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: vec!["eva@remote.test".into()],
    };
    match env
        .mail
        .submit(&env.ana, envelope, Arc::new(raw.to_vec()))
        .await
    {
        Err(MailError::Attachment(refusal)) => assert_eq!(refusal.path, ["x.exe"]),
        other => panic!("{other:?}"),
    }
    assert!(env.mail.submissions(env.ana.id).await.unwrap().is_empty());
}

/// Rule 6: a refused submission counts against the sending rate like an
/// accepted one: an attempt is an attempt, and a costly refused message is
/// not scanned again and again for free.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_attachment_counts_against_the_rate() {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let policy = crate::OutboundPolicy {
        limiter: Arc::new(crate::MemoryRateLimiter::new(
            1,
            std::time::Duration::from_secs(3600),
        )),
        ..crate::OutboundPolicy::default()
    };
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
    let envelope = || crate::SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: vec!["eva@remote.test".into()],
    };
    let raw = Arc::new(with_attachment("run.exe", b"MZ"));
    assert!(matches!(
        mail.submit(&ana, envelope(), raw).await,
        Err(MailError::Attachment(_))
    ));
    // The one send the rate allows went to the refused attempt, which is
    // not scanned again: the rate refuses first.
    for name in ["notes.txt", "run.exe"] {
        let raw = Arc::new(with_attachment(name, b"hi"));
        let sent = mail.submit(&ana, envelope(), raw).await;
        assert!(
            matches!(sent, Err(MailError::RateLimited)),
            "{name}: {sent:?}"
        );
    }
}

#[test]
fn the_session_fingerprint_follows_the_policies_not_the_rows_order() {
    let record = |domain: &str, revision: i64, extensions: Option<Vec<String>>| {
        Some(AttachmentPolicyRecord {
            domain: domain.into(),
            enabled: true,
            extensions,
            block_encrypted: false,
            revision,
            updated_at: 0,
            save_id: None,
        })
    };
    let rows = vec![
        ("a.test".to_owned(), record("a.test", 3, None)),
        ("b.test".to_owned(), None),
        (
            "c.test".to_owned(),
            record("c.test", 5, Some(vec!["exe".into()])),
        ),
    ];
    let defaults = ["exe", "js"];
    let state = AccountAttachments::from_rows(&rows, &defaults).state;
    let mut reversed = rows.clone();
    reversed.reverse();
    assert_eq!(
        AccountAttachments::from_rows(&reversed, &defaults).state,
        state
    );
    // A release that changes the built-in list moves it, through the
    // domains that use it.
    assert_ne!(
        AccountAttachments::from_rows(&rows, &["exe", "js", "vbs"]).state,
        state
    );
    // A domain with its own list does not follow the built-in one.
    let own = vec![(
        "c.test".to_owned(),
        record("c.test", 5, Some(vec!["exe".into()])),
    )];
    assert_eq!(
        AccountAttachments::from_rows(&own, &defaults).state,
        AccountAttachments::from_rows(&own, &["vbs"]).state
    );
    // A revision moves it.
    let mut saved = rows.clone();
    saved[0].1 = record("a.test", 4, None);
    assert_ne!(
        AccountAttachments::from_rows(&saved, &defaults).state,
        state
    );
}

/// A domain deleted after the save looked it up and before the save ran:
/// not found, not a change.
#[tokio::test(flavor = "multi_thread")]
async fn a_save_on_a_domain_deleted_meanwhile_is_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(store.clone(), Arc::new(blobs));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "gone.test").await.unwrap();
    let first = mail
        .update_attachment_policy("gone.test", change(true, &[], 0))
        .await
        .unwrap();
    let mut held = store.hold_attachment_policy("gone.test").await;
    let save = {
        let mail = mail.clone();
        tokio::spawn(async move {
            mail.update_attachment_policy("gone.test", change(false, &["exe"], first.revision))
                .await
        })
    };
    held.wait_for_waiter().await;
    held.delete_domain().await;
    assert!(matches!(save.await.unwrap(), Err(PolicyError::NotFound)));
    assert!(matches!(
        mail.attachment_policy("gone.test").await,
        Err(PolicyError::NotFound)
    ));
}

/// A message whose blob cannot be stored was not queued, and says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_submission_whose_blob_cannot_be_stored_was_not_queued() {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    // A file where the blob directory should be: every write fails.
    let blocked = dir.path().join("blobs");
    std::fs::write(&blocked, b"not a directory").unwrap();
    let limiter = Arc::new(crate::MemoryRateLimiter::new(
        1,
        std::time::Duration::from_secs(3600),
    ));
    let policy = crate::OutboundPolicy {
        limiter: limiter.clone(),
        ..crate::OutboundPolicy::default()
    };
    let mail = Mail::new(
        Arc::new(store),
        Arc::new(FsBlobStore::new(blocked.join("x"))),
    )
    .with_outbound_policy(policy);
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
    let envelope = crate::SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: vec!["eva@remote.test".into()],
    };
    let raw = Arc::new(with_attachment("notes.txt", b"hi"));
    match mail.submit(&ana, envelope, raw).await {
        Err(MailError::NotQueued(error)) => {
            assert!(matches!(*error, MailError::Blob(_)), "{error:?}")
        }
        other => panic!("{other:?}"),
    }
    assert!(mail.submissions(ana.id).await.unwrap().is_empty());
    // Nothing went out, so the rate is as it was: its one send is left.
    use crate::RateLimiter;
    assert!(limiter.try_acquire(&ana.id.to_string(), 1));
}

/// Ana's mail with a sending rate of one, its store, and its limiter.
async fn rate_of_one(
    observer: Option<Arc<dyn crate::SubmitObserver>>,
) -> (
    tempfile::TempDir,
    Mail,
    Account,
    Arc<rp_store_postgres::PostgresStore>,
    Arc<crate::MemoryRateLimiter>,
) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let limiter = Arc::new(crate::MemoryRateLimiter::new(
        1,
        std::time::Duration::from_secs(3600),
    ));
    let policy = crate::OutboundPolicy {
        limiter: limiter.clone(),
        ..crate::OutboundPolicy::default()
    };
    let mut mail = Mail::new(
        store.clone(),
        Arc::new(FsBlobStore::new(dir.path().join("b"))),
    )
    .with_outbound_policy(policy);
    if let Some(observer) = observer {
        mail = mail.with_submit_observer(observer);
    }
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
    (dir, mail, ana, store, limiter)
}

fn to_eva() -> crate::SubmitEnvelope {
    crate::SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: vec!["eva@remote.test".into()],
    }
}

/// A send whose caller goes away once the message is queued (a client
/// that disconnects while the observer runs) keeps its rate: the message
/// will go (RateCharge rule 2). Found by review.
#[tokio::test(flavor = "multi_thread")]
async fn a_send_cancelled_after_it_was_queued_keeps_its_rate() {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Hang(Arc<AtomicBool>);
    #[async_trait::async_trait]
    impl crate::SubmitObserver for Hang {
        async fn submitted(&self, _: &Account, _: Vec<crate::SentRecipient>) {
            // Called only once the message is durable in the queue.
            self.0.store(true, Ordering::SeqCst);
            std::future::pending::<()>().await
        }
    }
    let queued = Arc::new(AtomicBool::new(false));
    let (_dir, mail, ana, _store, limiter) =
        rate_of_one(Some(Arc::new(Hang(queued.clone())))).await;
    let raw = Arc::new(with_attachment("notes.txt", b"hi"));
    // Dropped once the observer runs, whatever the time it takes to get
    // there.
    drop_when(Box::pin(mail.submit(&ana, to_eva(), raw)), &queued).await;
    use crate::RateLimiter;
    assert!(
        !limiter.try_acquire(&ana.id.to_string(), 1),
        "the message is in the queue, but its rate was given back"
    );
}

/// Polls `send` (boxed, so that dropping it drops the future itself)
/// until `reached` is set, then drops it. A phase that never comes fails
/// after a minute, saying so.
async fn drop_when<F: std::future::Future<Output = Result<crate::Submitted>> + Unpin>(
    mut send: F,
    reached: &std::sync::atomic::AtomicBool,
) {
    let setup = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        tokio::select! {
            out = &mut send => panic!("finished before the point to drop it: {out:?}"),
            _ = tokio::time::sleep(std::time::Duration::from_millis(5)) => {
                if reached.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                assert!(tokio::time::Instant::now() < setup, "the point to drop it never came");
            }
        }
    }
    drop(send);
}

/// A submission's queue row is stamped once it is prepared: its retry
/// interval does not shrink by the time signing and scanning took.
#[tokio::test(flavor = "multi_thread")]
async fn a_submission_is_stamped_when_it_is_queued() {
    let (_dir, mail, ana, _store, _limiter) = rate_of_one(None).await;
    let mail = mail.with_scan_hook(Arc::new(|| {
        std::thread::sleep(std::time::Duration::from_millis(1100));
    }));
    let before = crate::unix_now();
    let raw = Arc::new(with_attachment("notes.txt", b"hi"));
    let sent = mail.submit(&ana, to_eva(), raw).await.unwrap();
    let queued = mail.queued_message(&sent.id).await.unwrap().unwrap();
    assert!(queued.created_at > before, "{} {before}", queued.created_at);
}

/// A submission whose caller goes away while its scan runs keeps its
/// rate: the scan runs to its end anyway, and cancelling it again and
/// again must not buy free scans (RateCharge rules 1 and 2). Found by
/// review.
#[tokio::test(flavor = "multi_thread")]
async fn a_send_cancelled_during_its_scan_keeps_its_rate() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (_dir, mail, ana, _store, limiter) = rate_of_one(None).await;
    // The scan starts, then waits until the caller has gone away: no
    // clock decides whether the drop came during it.
    let started = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let (seen, go) = (started.clone(), release.clone());
    let mail = mail.with_scan_hook(Arc::new(move || {
        seen.store(true, Ordering::SeqCst);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !go.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }));
    let raw = Arc::new(with_attachment("notes.txt", b"hi"));
    drop_when(Box::pin(mail.submit(&ana, to_eva(), raw)), &started).await;
    release.store(true, Ordering::SeqCst);
    use crate::RateLimiter;
    assert!(
        !limiter.try_acquire(&ana.id.to_string(), 1),
        "a cancelled scan gave its rate back"
    );
}

/// A scan that fails (its task panics) wrote nothing: the rate goes back
/// (RateCharge rule 3).
#[tokio::test(flavor = "multi_thread")]
async fn a_scan_that_fails_gives_the_rate_back() {
    let (_dir, mail, ana, _store, limiter) = rate_of_one(None).await;
    let mail = mail.with_scan_hook(Arc::new(|| panic!("injected scan failure")));
    let raw = Arc::new(with_attachment("notes.txt", b"hi"));
    match mail.submit(&ana, to_eva(), raw).await {
        Err(MailError::NotQueued(error)) => {
            assert!(matches!(*error, MailError::Scan(_)), "{error:?}")
        }
        other => panic!("{other:?}"),
    }
    use crate::RateLimiter;
    assert!(limiter.try_acquire(&ana.id.to_string(), 1));
}

/// A blob store that names the bytes otherwise than the scan's proof:
/// nothing is queued, and the rate goes back (RateCharge rule 3).
#[tokio::test(flavor = "multi_thread")]
async fn a_blob_named_otherwise_than_its_proof_is_not_queued() {
    struct Misnamed;
    #[async_trait::async_trait]
    impl rp_blob::BlobStore for Misnamed {
        async fn put(
            &self,
            _: rp_core::OrgId,
            _: Arc<Vec<u8>>,
        ) -> rp_blob::Result<rp_core::BlobHash> {
            Ok(rp_blob::hash_of(b"other bytes"))
        }
        async fn get(
            &self,
            _: rp_core::OrgId,
            hash: &rp_core::BlobHash,
        ) -> rp_blob::Result<Vec<u8>> {
            Err(rp_blob::BlobError::NotFound(hash.clone()))
        }
    }
    let store = rp_store_postgres::testing::store().await;
    let limiter = Arc::new(crate::MemoryRateLimiter::new(
        1,
        std::time::Duration::from_secs(3600),
    ));
    let policy = crate::OutboundPolicy {
        limiter: limiter.clone(),
        ..crate::OutboundPolicy::default()
    };
    let mail = Mail::new(Arc::new(store), Arc::new(Misnamed)).with_outbound_policy(policy);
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
    let raw = Arc::new(with_attachment("notes.txt", b"hi"));
    match mail.submit(&ana, to_eva(), raw).await {
        Err(MailError::NotQueued(error)) => {
            assert!(matches!(*error, MailError::Scan(_)), "{error:?}")
        }
        other => panic!("{other:?}"),
    }
    assert!(mail.submissions(ana.id).await.unwrap().is_empty());
    use crate::RateLimiter;
    assert!(limiter.try_acquire(&ana.id.to_string(), 1));
}

/// A queue write that fails keeps the rate: it was sent, and a failed
/// write may have committed (RateCharge rule 2).
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_queue_write_keeps_the_rate() {
    let (_dir, mail, ana, store, limiter) = rate_of_one(None).await;
    store
        .execute_sql(
            "CREATE FUNCTION refuse_queue() RETURNS trigger LANGUAGE plpgsql \
             AS $$ BEGIN RAISE EXCEPTION 'injected failure'; END $$; \
             CREATE TRIGGER refuse_queue BEFORE INSERT ON queue_message \
             FOR EACH ROW EXECUTE FUNCTION refuse_queue();",
        )
        .await;
    let raw = Arc::new(with_attachment("notes.txt", b"hi"));
    assert!(mail.submit(&ana, to_eva(), raw).await.is_err());
    use crate::RateLimiter;
    assert!(!limiter.try_acquire(&ana.id.to_string(), 1));
}

/// An address without `@` reads as a NULL domain and one ending in `@` as
/// an empty one; neither is a domain of the account. (Validated addresses
/// have neither; rows written by older code might.)
#[tokio::test(flavor = "multi_thread")]
async fn addresses_without_a_domain_give_none() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(store.clone(), Arc::new(blobs));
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
    let before = mail.account_attachments(&ana).await.unwrap();
    store
        .execute_sql(&format!(
            "INSERT INTO address (address, account_id) VALUES ('nodomain', '{0}'), ('empty@', '{0}')",
            ana.id
        ))
        .await;
    let after = mail.account_attachments(&ana).await.unwrap();
    assert_eq!(after.policies.keys().collect::<Vec<_>>(), ["example.org"]);
    assert_eq!(after, before);
}

/// An unknown domain is not found whatever the change says: the domain is
/// looked up before the list is read.
#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_domain_is_not_found_before_its_list_is_read() {
    let env = env().await;
    let bad = change(false, &["not valid!"], 0);
    assert!(matches!(
        env.mail
            .update_attachment_policy("nope.test", bad.clone())
            .await,
        Err(PolicyError::NotFound)
    ));
    assert!(matches!(
        env.mail.update_attachment_policy("example.org", bad).await,
        Err(PolicyError::InvalidExtension(0))
    ));
}
