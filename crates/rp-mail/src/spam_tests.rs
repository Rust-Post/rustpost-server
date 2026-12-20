//! The content filter runtime against PostgreSQL: cases a review found.
use crate::Mail;
use crate::spam::SpamRuntime;
use rp_blob::FsBlobStore;
use serde_json::json;
use sqlx::Connection;
use std::sync::Arc;
use std::time::Duration;

/// Rule 5: every node reloads within a poll. A reload that read the
/// database before a change must not replace one that read it after.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_reload_never_replaces_a_newer_one() {
    let dir = tempfile::tempdir().unwrap();
    let (store, url) = rp_store_postgres::testing::store_and_url().await;
    let mail = Mail::new(
        Arc::new(store),
        Arc::new(FsBlobStore::new(dir.path().join("b"))),
    );
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    let runtime = Arc::new(SpamRuntime::new(vec![]));
    mail.load_spam(&runtime).await.unwrap();
    for i in 0..30u32 {
        let current = mail.spam_settings().await.unwrap();
        // Hold the domain table so a reload stops after reading the
        // settings, before it applies them.
        let mut lock = sqlx::PgConnection::connect(&url).await.unwrap();
        sqlx::raw_sql("BEGIN; LOCK TABLE domain IN ACCESS EXCLUSIVE MODE")
            .execute(&mut lock)
            .await
            .unwrap();
        // 1. The admin handler's reload (or any load) reads revision r and
        //    the old settings, then waits.
        let h = tokio::spawn({
            let (mail, runtime) = (mail.clone(), runtime.clone());
            async move { mail.load_spam(&runtime).await.unwrap() }
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        // 2. Another console saves new settings: revision r+1.
        let wanted = 2 + i as u64;
        let mut document = current.settings.to_json(false);
        document["quarantineDays"] = json!(wanted);
        mail.save_spam_settings(document, current.version)
            .await
            .unwrap();
        // 3. The sync loop reloads: reads r+1 and the new settings.
        let s = tokio::spawn({
            let (mail, runtime) = (mail.clone(), runtime.clone());
            async move { mail.load_spam(&runtime).await.unwrap() }
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        sqlx::raw_sql("COMMIT").execute(&mut lock).await.unwrap();
        let (old, new) = (h.await.unwrap(), s.await.unwrap());
        // 4. The sync loop now holds loaded = r+1 = the database's
        //    revision, so it never reloads again: what the engine has now
        //    stays until the next change.
        let (settings, revision) = runtime.engine.settings();
        assert_eq!(
            (settings.quarantine_days, revision),
            (wanted, new),
            "iteration {i}: reload of revision {old} applied after the reload of {new}; \
             the node keeps stale settings while the sync loop's loaded = {new}"
        );
    }
}

/// The runtime applies settings, domain policies and hosted domains of
/// one revision together, and never those of an older one after a newer.
#[tokio::test]
async fn an_older_revision_never_replaces_domain_policies() {
    let runtime = SpamRuntime::new(vec![]);
    let policy = |junk: f64| {
        std::collections::HashMap::from([(
            "example.org".to_owned(),
            rp_spam::DomainPolicy {
                junk_threshold: Some(junk),
                ..rp_spam::DomainPolicy::default()
            },
        )])
    };
    assert_eq!(
        runtime.apply_for_test(5, policy(3.0), vec!["example.org".into()]),
        5
    );
    assert_eq!(runtime.apply_for_test(4, policy(9.0), vec![]), 5);
    assert_eq!(
        runtime.domain_policy("example.org").unwrap().junk_threshold,
        Some(3.0)
    );
    assert_eq!(runtime.local_domains().len(), 1);
    assert_eq!(runtime.engine.settings().1, 5);
    assert_eq!(runtime.apply_for_test(5, policy(4.0), vec![]), 5);
    assert_eq!(
        runtime.domain_policy("example.org").unwrap().junk_threshold,
        Some(4.0)
    );
}

async fn two_nodes() -> (tempfile::TempDir, Mail, Mail, rp_core::OrgId) {
    let dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn rp_store::Store> = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = Arc::new(FsBlobStore::new(dir.path().join("b")));
    // Two Mail values over one database, each with its own bus: two nodes.
    let a = Mail::new(store.clone(), blobs.clone());
    let b = Mail::new(store, blobs);
    let org = a.create_org("o").await.unwrap();
    a.add_domain(org, "example.org").await.unwrap();
    (dir, a, b, org)
}

/// Rule 3: a change made on another node arrives within one poll.
#[tokio::test(flavor = "multi_thread")]
async fn other_nodes_follow_a_change_within_a_poll() {
    let (_dir, a, b, _) = two_nodes().await;
    let runtime = Arc::new(SpamRuntime::new(vec![]));
    let loaded = a.load_spam(&runtime).await.unwrap();
    tokio::spawn(
        a.clone()
            .sync_spam(runtime.clone(), loaded, Duration::from_millis(100)),
    );
    let current = b.spam_settings().await.unwrap();
    let mut document = current.settings.to_json(false);
    document["quarantineDays"] = json!(7);
    b.save_spam_settings(document, current.version)
        .await
        .unwrap();
    b.put_spam_domain_policy("example.org", json!({ "junkThreshold": 3.0 }))
        .await
        .unwrap();
    let mut followed = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let policy = runtime.domain_policy("example.org");
        if runtime.engine.settings().0.quarantine_days == 7
            && policy.is_some_and(|p| p.junk_threshold == Some(3.0))
        {
            followed = true;
            break;
        }
    }
    assert!(followed, "node A never picked up node B's change");
    assert_eq!(runtime.local_domains().as_slice(), ["example.org"]);
}

/// Quarantine keeps a message for `quarantineDays`; housekeeping removes
/// what expired and old disagreements, on one node at a time.
#[tokio::test(flavor = "multi_thread")]
async fn quarantine_expires_and_housekeeping_runs_once() {
    let (_dir, a, b, org) = two_nodes().await;
    let ana = a
        .create_user(
            org,
            "ana@example.org",
            "Ana",
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();
    let settings = rp_spam::Settings {
        quarantine_days: 3,
        ..rp_spam::Settings::default()
    };
    let id = a
        .quarantine_message(
            &settings,
            crate::spam::QuarantineNew {
                org,
                account: ana.id,
                rcpt: "Ana@Example.org",
                sender: "x@bad.test",
                subject: Some("Win".into()),
                score: 9.0,
                reason: "score",
                trace_id: None,
                raw: Arc::new(b"Subject: Win\r\n\r\nx\r\n".to_vec()),
            },
        )
        .await
        .unwrap();
    let (entry, raw) = a.quarantined_message(&id).await.unwrap();
    assert_eq!(entry.expires_at - entry.created_at, 3 * 86_400);
    assert_eq!(
        (entry.rcpt.as_str(), entry.rcpt_domain.as_str()),
        ("ana@example.org", "example.org")
    );
    assert_eq!(raw, b"Subject: Win\r\n\r\nx\r\n");
    // An entry already expired, and an old disagreement.
    let mut old = entry.clone();
    old.id = "expired".into();
    old.created_at -= 10 * 86_400;
    old.expires_at = old.created_at + 86_400;
    a.store.spam().add_quarantine(old).await.unwrap();
    a.record_disagreement(rp_store::DisagreementRecord {
        id: "d".into(),
        trace_id: None,
        occurred_at: 1,
        sender: "x@bad.test".into(),
        subject: None,
        native: "inbox".into(),
        rspamd: "junk".into(),
        native_score: 0.0,
        rspamd_score: 9.0,
        primary: "native".into(),
        detail: "{}".into(),
    })
    .await;
    assert_eq!(a.spam_housekeeping("node-a").await.unwrap(), 2);
    assert!(a.quarantined_message("expired").await.is_err());
    // The other node finds the job's lease taken: what expired since
    // waits for the holder's next round.
    let mut later = entry.clone();
    later.id = "expired-later".into();
    later.expires_at = later.created_at - 1;
    a.store.spam().add_quarantine(later).await.unwrap();
    assert_eq!(b.spam_housekeeping("node-b").await.unwrap(), 0);
    assert!(a.quarantined_message("expired-later").await.is_ok());
    assert!(a.quarantined_message(&id).await.is_ok());
    assert!(a.disagreements(None, 10).await.unwrap().is_empty());
}

/// Every learner derives its own key from one installation secret, so the
/// order in which they start does not matter (a review found Bayes unable
/// to train once reputation had stored a 32-byte secret first).
#[tokio::test(flavor = "multi_thread")]
async fn bayes_learns_whichever_learner_made_the_secret() {
    let (_dir, a, _, _) = two_nodes().await;
    let reputation = crate::spam_reputation::SpamHasher::load(&*a.store)
        .await
        .unwrap();
    drop(reputation);
    let runtime = SpamRuntime::new(vec![]);
    let bayes = crate::spam_bayes::SpamBayes::new(a.clone(), runtime.engine.clone(), vec![], "n");
    let spam = b"From: x@bad.test\r\nSubject: cheap pills\r\nMessage-ID: <1@bad.test>\r\n\r\nbuy cheap pills now\r\n";
    bayes
        .train_messages(vec![spam.to_vec()], rp_spam::Label::Spam)
        .await
        .unwrap();
    let data = crate::spam_bayes::analyzer_data(&a);
    let key = data.token_key().await.unwrap();
    assert!(
        key.is_some(),
        "the analyzer has no key, so Bayes stays neutral"
    );
    // The secret is 32 bytes; the keys derived from it differ by purpose.
    let secret = a.store.spam().spam_token_key(&[0; 32]).await.unwrap();
    assert_eq!(secret.len(), rp_spam::tokenize::SECRET_LEN);
    assert_eq!(key, rp_spam::tokenize::key(&secret));
    assert_ne!(
        rp_spam::tokenize::derive_key(&secret, "reputation"),
        rp_spam::tokenize::derive_key(&secret, "bayes")
    );
}

/// A deleted domain's policy leaves every node's
/// runtime, so the name's next owner does not inherit it.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_domains_policy_leaves_every_nodes_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let mail = Mail::new(
        Arc::new(rp_store_postgres::testing::store().await),
        Arc::new(FsBlobStore::new(dir.path().join("b"))),
    );
    let one = mail.create_org("one").await.unwrap();
    mail.add_domain(one, "example.org").await.unwrap();
    mail.put_spam_domain_policy("example.org", json!({"junkThreshold": 1.0}))
        .await
        .unwrap();
    let runtime = Arc::new(SpamRuntime::new(vec![]));
    let loaded = mail.load_spam(&runtime).await.unwrap();
    assert!(runtime.domain_policy("example.org").is_some());
    // 1. The domain is deleted (its policy row goes with it).
    mail.delete_domain("example.org").await.unwrap();
    // 2. Another organization adds the name.
    let two = mail.create_org("two").await.unwrap();
    mail.add_domain(two, "example.org").await.unwrap();
    // 3. The node's sync loop polls (as sync_spam does).
    let revision = mail.store.antispam_revision().await.unwrap();
    if revision != loaded {
        mail.load_spam(&runtime).await.unwrap();
    }
    assert!(
        runtime.domain_policy("example.org").is_none(),
        "org two's mail is judged with org one's policy (revision {loaded} -> {revision})"
    );
}

/// Housekeeping ends even when a page of expired
/// entries is all releases in progress.
#[tokio::test(flavor = "multi_thread")]
async fn housekeeping_ends_past_a_page_of_releases_in_progress() {
    let (_dir, a, _b, org) = two_nodes().await;
    let ana = a
        .store
        .create_account(org, "ana@example.org", "Ana")
        .await
        .unwrap();
    let id = a
        .quarantine_message(
            &rp_spam::Settings::default(),
            crate::spam::QuarantineNew {
                org,
                account: ana.id,
                rcpt: "ana@example.org",
                sender: "x@bad.test",
                subject: None,
                score: 9.0,
                reason: "score",
                trace_id: None,
                raw: Arc::new(b"Subject: Win\r\n\r\nx\r\n".to_vec()),
            },
        )
        .await
        .unwrap();
    let (entry, _) = a.quarantined_message(&id).await.unwrap();
    let now = crate::unix_now();
    // 1. 500 entries expired a while ago; 2. each is being released now
    // (an administrator released them; their deliveries are slow or failed).
    for i in 0..500 {
        let mut old = entry.clone();
        old.id = format!("e{i:04}");
        old.expires_at = now - 10;
        a.store.spam().add_quarantine(old).await.unwrap();
        a.store
            .spam()
            .claim_quarantine_release(&format!("e{i:04}"), now, now - 3600)
            .await
            .unwrap()
            .unwrap();
    }
    // 3. The hourly housekeeping runs.
    let ran = tokio::time::timeout(Duration::from_secs(20), a.spam_housekeeping("n")).await;
    assert!(
        ran.is_ok(),
        "housekeeping never ends: it re-reads the same 500 ids forever"
    );
}
