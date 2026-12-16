//! The engine half of the spam store against PostgreSQL: compare-and-set
//! settings, the hashing key, policies, quarantine with its blob
//! references, disagreements and job leases.

use crate::testing;
use rp_core::BlobHash;
use rp_store::spam::{JOB_CANCELLED, JOB_DONE, JOB_QUEUED, JOB_RUNNING};
use rp_store::{DisagreementRecord, QuarantineQuery, QuarantineRecord, SpamJobRecord, Store};
use std::sync::Arc;

async fn revision(store: &impl Store) -> i64 {
    store.antispam_revision().await.unwrap()
}

#[tokio::test]
async fn settings_save_with_compare_and_set_and_bump_the_revision() {
    let store = testing::store().await;
    let spam = store.spam();
    let first = spam.spam_settings().await.unwrap();
    assert_eq!((first.document, first.version), (None, 0));
    let before = revision(&store).await;
    assert_eq!(
        spam.save_spam_settings("{\"a\":1}", 0, 10).await.unwrap(),
        Some(1)
    );
    assert_eq!(revision(&store).await, before + 1);
    // A save from the same stale version loses and changes nothing.
    assert_eq!(
        spam.save_spam_settings("{\"a\":2}", 0, 11).await.unwrap(),
        None
    );
    assert_eq!(revision(&store).await, before + 1);
    let saved = spam.spam_settings().await.unwrap();
    assert_eq!(
        (saved.document.as_deref(), saved.version, saved.updated_at),
        (Some("{\"a\":1}"), 1, 10)
    );
}

#[tokio::test]
async fn concurrent_saves_from_one_version_let_exactly_one_win() {
    let store = Arc::new(testing::store().await);
    let tasks: Vec<_> = (0..8)
        .map(|i| {
            let store = store.clone();
            tokio::spawn(async move {
                store
                    .spam()
                    .save_spam_settings(&format!("{{\"n\":{i}}}"), 0, i)
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut wins = 0;
    for task in tasks {
        if task.await.unwrap().is_some() {
            wins += 1;
        }
    }
    assert_eq!(wins, 1);
    assert_eq!(store.spam().spam_settings().await.unwrap().version, 1);
}

#[tokio::test]
async fn the_token_key_is_made_once() {
    let store = Arc::new(testing::store().await);
    let tasks: Vec<_> = (0u8..6)
        .map(|i| {
            let store = store.clone();
            tokio::spawn(async move { store.spam().spam_token_key(&[i; 16]).await.unwrap() })
        })
        .collect();
    let mut keys = Vec::new();
    for task in tasks {
        keys.push(task.await.unwrap());
    }
    assert!(keys.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(keys[0].len(), 16);
    assert_eq!(
        store.spam().spam_token_key(&[9; 16]).await.unwrap(),
        keys[0]
    );
}

#[tokio::test]
async fn domain_policies_and_user_preferences_round_trip() {
    let store = testing::store().await;
    let org = store.create_org("o").await.unwrap();
    store.add_domain(org, "example.org").await.unwrap();
    let ana = store
        .create_account(org, "ana@example.org", "Ana")
        .await
        .unwrap();
    let spam = store.spam();
    let before = revision(&store).await;
    spam.put_spam_domain_policy("example.org", "{\"junkThreshold\":4}", 5)
        .await
        .unwrap();
    spam.put_spam_domain_policy("example.org", "{\"junkThreshold\":3}", 6)
        .await
        .unwrap();
    assert_eq!(revision(&store).await, before + 2);
    let all = spam.spam_domain_policies().await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].document, "{\"junkThreshold\":3}");
    assert!(spam.delete_spam_domain_policy("example.org").await.unwrap());
    assert!(!spam.delete_spam_domain_policy("example.org").await.unwrap());
    assert_eq!(revision(&store).await, before + 3);
    assert!(
        spam.spam_domain_policy("example.org")
            .await
            .unwrap()
            .is_none()
    );

    spam.put_spam_user_preference(ana.id, "{\"sensitivity\":\"high\"}", 7)
        .await
        .unwrap();
    let prefs = spam.spam_user_preferences(&[ana.id]).await.unwrap();
    assert_eq!(prefs.len(), 1);
    assert_eq!(prefs[0].key, ana.id.to_string());
    let gone = rp_core::AccountId(uuid::Uuid::now_v7());
    assert!(spam.put_spam_user_preference(gone, "{}", 8).await.is_err());
}

fn entry(org: rp_core::OrgId, account: rp_core::AccountId, id: &str, at: i64) -> QuarantineRecord {
    QuarantineRecord {
        id: id.into(),
        org,
        account,
        rcpt: "ana@example.org".into(),
        rcpt_domain: "example.org".into(),
        sender: "spam@bad.example".into(),
        subject: Some("Win".into()),
        score: 9.5,
        reason: "score".into(),
        trace_id: None,
        blob_hash: BlobHash("abc".into()),
        size: 42,
        created_at: at,
        expires_at: at + 100,
        state: "held".into(),
    }
}

#[tokio::test]
async fn quarantine_holds_a_blob_reference_until_taken() {
    let store = Arc::new(testing::store().await);
    let org = store.create_org("o").await.unwrap();
    store.add_domain(org, "example.org").await.unwrap();
    let ana = store
        .create_account(org, "ana@example.org", "Ana")
        .await
        .unwrap();
    let spam = store.spam();
    spam.add_quarantine(entry(org, ana.id, "q1", 10))
        .await
        .unwrap();
    spam.add_quarantine(entry(org, ana.id, "q2", 20))
        .await
        .unwrap();
    assert_eq!(
        store.blob_refs(org, &BlobHash("abc".into())).await.unwrap(),
        2
    );
    let page = spam
        .quarantine(QuarantineQuery {
            domains: Some(vec!["example.org".into()]),
            limit: 1,
            ..QuarantineQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(
        page.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
        ["q2"]
    );
    let next = spam
        .quarantine(QuarantineQuery {
            before: Some((20, "q2".into())),
            limit: 10,
            ..QuarantineQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(
        next.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
        ["q1"]
    );
    let other = spam
        .quarantine(QuarantineQuery {
            domains: Some(vec!["other.example".into()]),
            limit: 10,
            ..QuarantineQuery::default()
        })
        .await
        .unwrap();
    assert!(other.is_empty());
    assert_eq!(spam.expired_quarantine(115, 0, 10).await.unwrap(), ["q1"]);

    // Two releases race: one claims; a stale claim can be taken over.
    let (a, b) = tokio::join!(
        {
            let s = store.clone();
            async move {
                s.spam()
                    .claim_quarantine_release("q2", 60, 0)
                    .await
                    .unwrap()
            }
        },
        {
            let s = store.clone();
            async move {
                s.spam()
                    .claim_quarantine_release("q2", 60, 0)
                    .await
                    .unwrap()
            }
        }
    );
    assert_eq!(a.is_some() as u8 + b.is_some() as u8, 1);
    assert!(
        spam.claim_quarantine_release("q2", 61, 59)
            .await
            .unwrap()
            .is_none()
    );
    let again = spam
        .claim_quarantine_release("q2", 400, 100)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.state, "releasing");
    // Two takers race for one entry: exactly one gets it.
    let (a, b) = tokio::join!(
        {
            let s = store.clone();
            async move { s.spam().take_quarantine("q1", None, 0, 50).await.unwrap() }
        },
        {
            let s = store.clone();
            async move { s.spam().take_quarantine("q1", None, 0, 50).await.unwrap() }
        }
    );
    assert_eq!(a.is_some() as u8 + b.is_some() as u8, 1);
    assert_eq!(
        store.blob_refs(org, &BlobHash("abc".into())).await.unwrap(),
        1
    );
    assert_eq!(
        spam.quarantine_entry("q2").await.unwrap().unwrap().score,
        9.5
    );
    // q2 is being released (claimed again at 400): a delete or the expiry
    // must leave it, and so must the release that lost its claim; the
    // release holding the claim removes it.
    assert!(
        spam.take_quarantine("q2", None, 100, 401)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        spam.take_quarantine("q2", Some(60), 100, 401)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        spam.take_quarantine("q2", Some(400), 100, 401)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store.blob_refs(org, &BlobHash("abc".into())).await.unwrap(),
        0
    );
}

#[tokio::test]
async fn disagreements_page_newest_first_and_purge() {
    let store = testing::store().await;
    let spam = store.spam();
    for (i, at) in [10, 20, 20, 30].iter().enumerate() {
        spam.add_disagreement(DisagreementRecord {
            id: format!("d{i}"),
            trace_id: None,
            occurred_at: *at,
            sender: "s@x.example".into(),
            subject: None,
            native: "inbox".into(),
            rspamd: "junk".into(),
            native_score: 1.0,
            rspamd_score: 9.0,
            primary: "native".into(),
            detail: "{}".into(),
        })
        .await
        .unwrap();
    }
    let ids = |page: Vec<DisagreementRecord>| page.into_iter().map(|d| d.id).collect::<Vec<_>>();
    assert_eq!(
        ids(spam.disagreements(None, 2).await.unwrap()),
        ["d3", "d2"]
    );
    assert_eq!(
        ids(spam
            .disagreements(Some((20, "d2".into())), 5)
            .await
            .unwrap()),
        ["d1", "d0"]
    );
    assert_eq!(spam.purge_disagreements(20).await.unwrap(), 1);
}

fn job(id: &str, at: i64) -> SpamJobRecord {
    SpamJobRecord {
        id: id.into(),
        kind: "train-file".into(),
        state: JOB_QUEUED.into(),
        params: "{}".into(),
        progress: "{}".into(),
        error: None,
        created_by: "admin".into(),
        created_at: at,
        updated_at: at,
        owner: None,
        lease_until: None,
    }
}

#[tokio::test]
async fn jobs_are_claimed_once_and_reclaimed_after_their_lease() {
    let store = Arc::new(testing::store().await);
    let spam = store.spam();
    spam.create_spam_job(job("j1", 1)).await.unwrap();
    spam.create_spam_job(job("j2", 2)).await.unwrap();
    // Concurrent claims never take the same job.
    let claims: Vec<_> = ["n1", "n2", "n3"]
        .iter()
        .map(|owner| {
            let store = store.clone();
            tokio::spawn(async move {
                store
                    .spam()
                    .claim_spam_job_of(&["train-file"], owner, 10, 100)
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut taken = Vec::new();
    for claim in claims {
        if let Some(job) = claim.await.unwrap() {
            taken.push((job.id, job.owner.unwrap()));
        }
    }
    taken.sort();
    assert_eq!(
        taken.iter().map(|(j, _)| j.as_str()).collect::<Vec<_>>(),
        ["j1", "j2"]
    );
    let owner_of = |id: &str| taken.iter().find(|(j, _)| j == id).unwrap().1.clone();
    // Only the owner may report progress.
    assert!(
        !spam
            .update_spam_job("j1", "intruder", "{}", 200, 20)
            .await
            .unwrap()
    );
    assert!(
        spam.update_spam_job("j1", &owner_of("j1"), "{\"done\":1}", 200, 20)
            .await
            .unwrap()
    );
    // Once its lease ran out another node takes the oldest over; the old
    // owner can no longer write.
    let again = spam
        .claim_spam_job_of(&["train-file"], "n9", 300, 400)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (again.id.as_str(), again.state.as_str()),
        ("j1", JOB_RUNNING)
    );
    assert_eq!(again.progress, "{\"done\":1}");
    assert!(
        !spam
            .update_spam_job("j1", &owner_of("j1"), "{}", 500, 301)
            .await
            .unwrap()
    );
    assert!(
        spam.finish_spam_job("j1", "n9", JOB_DONE, "{}", None, 302)
            .await
            .unwrap()
    );
    assert!(!spam.cancel_spam_job("j1", 303).await.unwrap());
    assert!(spam.cancel_spam_job("j2", 304).await.unwrap());
    assert!(
        !spam
            .update_spam_job("j2", &owner_of("j2"), "{}", 500, 305)
            .await
            .unwrap()
    );
    assert_eq!(
        spam.spam_job("j2").await.unwrap().unwrap().state,
        JOB_CANCELLED
    );
    assert_eq!(spam.spam_jobs(10).await.unwrap().len(), 2);
    assert!(
        spam.claim_spam_job_of(&["train-file"], "n9", 1000, 1100)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_deleted_domains_policy_goes_with_it() {
    let store = testing::store().await;
    let first = store.create_org("first").await.unwrap();
    store.add_domain(first, "example.org").await.unwrap();
    store
        .spam()
        .put_spam_domain_policy("example.org", "{\"junkThreshold\":1.0}", 5)
        .await
        .unwrap();
    store.delete_domain("example.org").await.unwrap();
    let second = store.create_org("second").await.unwrap();
    store.add_domain(second, "example.org").await.unwrap();
    assert!(
        store
            .spam()
            .spam_domain_policy("example.org")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_deleted_accounts_quarantine_and_preferences_go_with_it() {
    let store = Arc::new(testing::store().await);
    let org = store.create_org("o").await.unwrap();
    store.add_domain(org, "example.org").await.unwrap();
    let ana = store
        .create_account(org, "ana@example.org", "Ana")
        .await
        .unwrap();
    let ben = store
        .create_account(org, "ben@example.org", "Ben")
        .await
        .unwrap();
    let spam = store.spam();
    spam.add_quarantine(entry(org, ana.id, "q-ana", 10))
        .await
        .unwrap();
    spam.add_quarantine(entry(org, ben.id, "q-ben", 10))
        .await
        .unwrap();
    spam.put_spam_user_preference(ana.id, "{}", 1)
        .await
        .unwrap();
    assert_eq!(
        store.blob_refs(org, &BlobHash("abc".into())).await.unwrap(),
        2
    );
    store.delete_account(ana.id).await.unwrap();
    assert!(spam.quarantine_entry("q-ana").await.unwrap().is_none());
    assert!(spam.quarantine_entry("q-ben").await.unwrap().is_some());
    assert!(
        spam.spam_user_preferences(&[ana.id])
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.blob_refs(org, &BlobHash("abc".into())).await.unwrap(),
        1
    );
}
