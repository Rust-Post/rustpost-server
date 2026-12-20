//! The Bayesian half of the spam store against PostgreSQL: trainings and
//! corrections (alone and racing), the feedback guard, expiry, resets,
//! statistics, the queue and the classifier's jobs.

use crate::PostgresStore;
use crate::testing;
use rp_core::{AccountId, BlobHash};
use rp_store::spam::{
    BayesScopeKey, BayesScopeOutcome as O, BayesTrainOutcome, BayesTraining, FEEDBACK_DONE,
    FEEDBACK_FAILED, FEEDBACK_GONE, FEEDBACK_PENDING, FEEDBACK_SUPERSEDED, FEEDBACK_TRAINED,
    JOB_FAILED, JOB_QUEUED, JOB_RUNNING, SpamFeedbackRecord, SpamJobRecord,
};
use rp_store::{Account, NewEmail, Store};
use std::sync::Arc;

fn global() -> BayesScopeKey {
    BayesScopeKey::new("global", "")
}

fn domain() -> BayesScopeKey {
    BayesScopeKey::new("domain", "example.org")
}

fn training(digest: u8, label: &str, hashes: &[u64], now: i64) -> BayesTraining {
    BayesTraining {
        scopes: vec![global()],
        digest: vec![digest; 32],
        label: label.into(),
        source: "admin".into(),
        hashes: hashes.to_vec(),
        now,
        feedback: None,
    }
}

/// `(spam, ham)` of each hash in `scope`.
async fn counts(store: &PostgresStore, scope: &BayesScopeKey, hashes: &[u64]) -> Vec<(u32, u32)> {
    let found = store
        .spam()
        .bayes_counts(std::slice::from_ref(scope), hashes)
        .await
        .unwrap();
    hashes
        .iter()
        .map(|h| {
            found
                .iter()
                .find(|c| c.hash == *h)
                .map_or((0, 0), |c| (c.spam, c.ham))
        })
        .collect()
}

async fn totals(store: &PostgresStore, scope: &BayesScopeKey) -> (u64, u64) {
    store
        .spam()
        .bayes_totals(std::slice::from_ref(scope))
        .await
        .unwrap()[0]
}

async fn account(store: &PostgresStore, name: &str) -> Account {
    let org = store.create_org(name).await.unwrap();
    let _ = store.add_domain(org, "example.org").await;
    store
        .create_account(org, &format!("{name}@example.org"), name)
        .await
        .unwrap()
}

fn feedback(id: &str, account: AccountId, email: i64, label: &str) -> SpamFeedbackRecord {
    SpamFeedbackRecord {
        id: id.into(),
        account,
        email,
        label: label.into(),
        source: "user".into(),
        mailbox_role: None,
        created_at: 100,
        state: FEEDBACK_PENDING.into(),
        attempts: 0,
        error: None,
        previous: None,
        processed_at: None,
    }
}

#[tokio::test]
async fn a_training_counts_once_and_a_correction_moves_it() {
    let store = testing::store().await;
    let spam = store.spam();
    // Extreme hashes survive the trip through BIGINT.
    let hashes = [1u64, u64::MAX, 1 << 63];
    assert_eq!(
        spam.bayes_train(training(1, "spam", &hashes, 10))
            .await
            .unwrap(),
        BayesTrainOutcome::Trained(vec![O::Added])
    );
    assert_eq!(totals(&store, &global()).await, (1, 0));
    assert_eq!(counts(&store, &global(), &hashes).await, [(1, 0); 3]);

    // Rule 2: the same digest and label again changes nothing.
    assert_eq!(
        spam.bayes_train(training(1, "spam", &hashes, 11))
            .await
            .unwrap(),
        BayesTrainOutcome::Trained(vec![O::Unchanged])
    );
    assert_eq!(totals(&store, &global()).await, (1, 0));
    assert_eq!(counts(&store, &global(), &hashes).await, [(1, 0); 3]);

    // Another message shares a token.
    spam.bayes_train(training(2, "spam", &[1, 7], 12))
        .await
        .unwrap();
    assert_eq!(totals(&store, &global()).await, (2, 0));

    // A correction with other tokens: the stored ones leave spam, the new
    // ones join ham.
    assert_eq!(
        spam.bayes_train(training(1, "ham", &[1, 9], 13))
            .await
            .unwrap(),
        BayesTrainOutcome::Trained(vec![O::Corrected])
    );
    assert_eq!(totals(&store, &global()).await, (1, 1));
    assert_eq!(
        counts(&store, &global(), &[1, u64::MAX, 1 << 63, 7, 9]).await,
        [(1, 1), (0, 0), (0, 0), (1, 0), (0, 1)]
    );
    // Emptied token rows are gone, not left at zero.
    let stats = spam.bayes_scope_stats(&global()).await.unwrap().unwrap();
    assert_eq!((stats.spam, stats.ham, stats.tokens), (1, 1, 3));
    assert_eq!(stats.last_trained, Some(13));
}

#[tokio::test]
async fn scopes_are_separate_and_a_training_reaches_all_of_its_scopes() {
    let store = testing::store().await;
    let spam = store.spam();
    let mut both = training(1, "spam", &[5], 10);
    both.scopes = vec![domain(), global(), domain()];
    assert_eq!(
        spam.bayes_train(both).await.unwrap(),
        BayesTrainOutcome::Trained(vec![O::Added, O::Added, O::Added])
    );
    let other = BayesScopeKey::new("domain", "other.org");
    assert_eq!(totals(&store, &domain()).await, (1, 0));
    assert_eq!(totals(&store, &global()).await, (1, 0));
    assert_eq!(totals(&store, &other).await, (0, 0));
    assert_eq!(counts(&store, &other, &[5]).await, [(0, 0)]);
    let found = spam
        .bayes_counts(&[other.clone(), domain(), global()], &[5, 6])
        .await
        .unwrap();
    let mut scopes: Vec<usize> = found.iter().map(|c| c.scope).collect();
    scopes.sort();
    assert_eq!(scopes, [1, 2]);
    assert_eq!(
        spam.bayes_totals(&[other, domain()]).await.unwrap(),
        [(0, 0), (1, 0)]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_duplicates_count_once() {
    let store = Arc::new(testing::store().await);
    let hashes: Vec<u64> = (0..300).collect();
    let tasks: Vec<_> = (0..8)
        .map(|i| {
            let store = store.clone();
            let hashes = hashes.clone();
            tokio::spawn(async move {
                let mut t = training(1, "spam", &hashes, 10 + i);
                t.scopes = vec![global(), domain()];
                store.spam().bayes_train(t).await.unwrap()
            })
        })
        .collect();
    let mut added = 0;
    for task in tasks {
        match task.await.unwrap() {
            BayesTrainOutcome::Trained(o) if o == [O::Added, O::Added] => added += 1,
            BayesTrainOutcome::Trained(o) => assert_eq!(o, [O::Unchanged, O::Unchanged]),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(added, 1);
    for scope in [global(), domain()] {
        assert_eq!(totals(&store, &scope).await, (1, 0));
        assert!(
            counts(&store, &scope, &hashes)
                .await
                .iter()
                .all(|c| *c == (1, 0))
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_corrections_leave_one_consistent_label() {
    let store = Arc::new(testing::store().await);
    for round in 0..5u8 {
        let hashes: Vec<u64> = (0..200).map(|h| h + u64::from(round) * 1000).collect();
        let tasks: Vec<_> = (0..8)
            .map(|i| {
                let store = store.clone();
                let hashes = hashes.clone();
                let label = if i % 2 == 0 { "spam" } else { "ham" };
                tokio::spawn(async move {
                    let mut t = training(round, label, &hashes, 10);
                    t.scopes = vec![domain(), global()];
                    store.spam().bayes_train(t).await.unwrap()
                })
            })
            .collect();
        for task in tasks {
            task.await.unwrap();
        }
        // Whatever won, each scope holds the message once, in one class,
        // with every token in that class only.
        for scope in [global(), domain()] {
            let (s, h) = totals(&store, &scope).await;
            assert_eq!(s + h, u64::from(round) + 1, "round {round}");
            let c = counts(&store, &scope, &hashes).await;
            assert!(
                c.iter().all(|x| *x == (1, 0)) || c.iter().all(|x| *x == (0, 1)),
                "round {round}: {:?}",
                &c[..3]
            );
        }
    }
}

#[tokio::test]
async fn feedback_trains_only_while_pending_and_latest() {
    let store = testing::store().await;
    let spam = store.spam();
    let ana = account(&store, "ana").await;
    let user = BayesScopeKey::new("user", &ana.id.to_string());
    spam.add_spam_feedback(vec![
        feedback("01", ana.id, 7, "spam"),
        feedback("02", ana.id, 7, "ham"),
        feedback("03", ana.id, 8, "spam"),
    ])
    .await
    .unwrap();
    let guarded = |id: &str, digest: u8, label: &str| BayesTraining {
        scopes: vec![user.clone(), domain()],
        digest: vec![digest; 32],
        label: label.into(),
        source: "user".into(),
        hashes: vec![1, 2],
        now: 50,
        feedback: Some(id.into()),
    };
    // The later row of email 7 is trained first (another worker had it).
    assert_eq!(
        spam.bayes_train(guarded("02", 7, "ham")).await.unwrap(),
        BayesTrainOutcome::Trained(vec![O::Added, O::Added])
    );
    // The earlier row can never overwrite it.
    assert_eq!(
        spam.bayes_train(guarded("01", 7, "spam")).await.unwrap(),
        BayesTrainOutcome::Superseded
    );
    assert_eq!(totals(&store, &user).await, (0, 1));
    let row = spam.spam_feedback_row("01").await.unwrap().unwrap();
    assert_eq!(row.state, FEEDBACK_SUPERSEDED);
    let row = spam.spam_feedback_row("02").await.unwrap().unwrap();
    assert_eq!(
        (row.state.as_str(), row.previous, row.processed_at),
        (FEEDBACK_TRAINED, None, Some(50))
    );
    // A row that is no longer pending is stale, whoever moved it.
    assert_eq!(
        spam.bayes_train(guarded("02", 7, "ham")).await.unwrap(),
        BayesTrainOutcome::Stale
    );
    assert_eq!(
        spam.bayes_train(guarded("nope", 7, "ham")).await.unwrap(),
        BayesTrainOutcome::Stale
    );
    assert_eq!(totals(&store, &user).await, (0, 1));
    // A correction records what the user's scope held before.
    spam.add_spam_feedback(vec![feedback("04", ana.id, 7, "spam")])
        .await
        .unwrap();
    assert_eq!(
        spam.bayes_train(guarded("04", 7, "spam")).await.unwrap(),
        BayesTrainOutcome::Trained(vec![O::Corrected, O::Corrected])
    );
    let row = spam.spam_feedback_row("04").await.unwrap().unwrap();
    assert_eq!(row.previous.as_deref(), Some("ham"));
    assert_eq!(
        spam.spam_feedback_learned_since(ana.id, 0).await.unwrap(),
        2
    );
    assert_eq!(
        spam.spam_feedback_learned_since(ana.id, 51).await.unwrap(),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_workers_racing_on_one_email_let_the_latest_row_win() {
    let store = Arc::new(testing::store().await);
    let ana = account(&store, "ana").await;
    let user = BayesScopeKey::new("user", &ana.id.to_string());
    for round in 0..10i64 {
        let first = format!("{round:02}a");
        let second = format!("{round:02}b");
        store
            .spam()
            .add_spam_feedback(vec![
                feedback(&first, ana.id, round, "spam"),
                feedback(&second, ana.id, round, "ham"),
            ])
            .await
            .unwrap();
        let tasks: Vec<_> = [(first, "spam"), (second, "ham")]
            .into_iter()
            .map(|(id, label)| {
                let store = store.clone();
                let user = user.clone();
                tokio::spawn(async move {
                    store
                        .spam()
                        .bayes_train(BayesTraining {
                            scopes: vec![user, domain()],
                            digest: vec![round as u8; 32],
                            label: label.into(),
                            source: "user".into(),
                            hashes: vec![round as u64],
                            now: 50,
                            feedback: Some(id),
                        })
                        .await
                        .unwrap()
                })
            })
            .collect();
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(
            counts(&store, &user, &[round as u64]).await,
            [(0, 1)],
            "round {round}"
        );
    }
}

#[tokio::test]
async fn expiry_removes_old_tokens_and_trainings_only() {
    let store = testing::store().await;
    let spam = store.spam();
    spam.bayes_train(training(1, "spam", &[1, 2], 100))
        .await
        .unwrap();
    spam.bayes_train(training(2, "spam", &[2, 3], 200))
        .await
        .unwrap();
    assert_eq!(spam.bayes_expire(150).await.unwrap(), 1);
    assert_eq!(
        counts(&store, &global(), &[1, 2, 3]).await,
        [(0, 0), (2, 0), (1, 0)]
    );
    // The training of digest 1 went too: learning it again adds it.
    assert_eq!(
        spam.bayes_train(training(1, "spam", &[1], 300))
            .await
            .unwrap(),
        BayesTrainOutcome::Trained(vec![O::Added])
    );
    assert_eq!(
        spam.bayes_train(training(2, "spam", &[2, 3], 300))
            .await
            .unwrap(),
        BayesTrainOutcome::Trained(vec![O::Unchanged])
    );
}

#[tokio::test]
async fn resets_and_statistics() {
    let store = testing::store().await;
    let spam = store.spam();
    let ana = account(&store, "ana").await;
    let user = BayesScopeKey::new("user", &ana.id.to_string());
    let mut t = training(1, "spam", &[1, 2, 3], 10);
    t.scopes = vec![user.clone(), domain(), global()];
    spam.bayes_train(t).await.unwrap();
    let mut t = training(2, "ham", &[3, 4], 20);
    t.scopes = vec![domain(), global()];
    spam.bayes_train(t).await.unwrap();
    spam.add_spam_feedback(vec![feedback("01", ana.id, 1, "spam")])
        .await
        .unwrap();

    let stats = spam.bayes_stats(10).await.unwrap();
    let kinds: Vec<(&str, u64, u64, u64)> = stats
        .kinds
        .iter()
        .map(|k| (k.kind.as_str(), k.scopes, k.spam, k.ham))
        .collect();
    assert_eq!(
        kinds,
        [("domain", 1, 1, 1), ("global", 1, 1, 1), ("user", 1, 1, 0)]
    );
    assert_eq!(stats.tokens, 4 + 4 + 3);
    assert_eq!(stats.pending_feedback, 1);
    assert_eq!(stats.top[0].scope, domain());
    assert_eq!(stats.top[0].tokens, 4);
    assert_eq!(stats.top.len(), 3);

    assert_eq!(spam.bayes_reset(Some(&domain())).await.unwrap(), 1);
    assert_eq!(totals(&store, &domain()).await, (0, 0));
    assert_eq!(counts(&store, &domain(), &[1, 2, 3, 4]).await, [(0, 0); 4]);
    assert_eq!(totals(&store, &global()).await, (1, 1));
    assert_eq!(
        spam.bayes_reset(Some(&BayesScopeKey::new("domain", "none.org")))
            .await
            .unwrap(),
        0
    );
    assert_eq!(spam.bayes_reset(None).await.unwrap(), 2);
    let stats = spam.bayes_stats(10).await.unwrap();
    assert!(stats.kinds.is_empty() && stats.top.is_empty());
    assert_eq!(stats.tokens, 0);
}

#[tokio::test]
async fn user_scopes_of_deleted_accounts_go() {
    let store = testing::store().await;
    let spam = store.spam();
    let ana = account(&store, "ana").await;
    let mut t = training(1, "spam", &[1], 10);
    t.scopes = vec![
        BayesScopeKey::new("user", &ana.id.to_string()),
        BayesScopeKey::new("user", &AccountId::generate().to_string()),
        global(),
    ];
    spam.bayes_train(t).await.unwrap();
    assert_eq!(spam.bayes_drop_orphans().await.unwrap(), 1);
    assert_eq!(spam.bayes_stats(10).await.unwrap().top.len(), 2);
}

#[tokio::test]
async fn the_queue_keeps_order_states_and_attempts() {
    let store = testing::store().await;
    let spam = store.spam();
    let ana = account(&store, "ana").await;
    let mut rows = vec![
        feedback("03", ana.id, 3, "spam"),
        feedback("01", ana.id, 1, "spam"),
        feedback("02", ana.id, 2, "ham"),
    ];
    rows[0].mailbox_role = Some("inbox".into());
    // A state given here is ignored.
    rows[1].state = FEEDBACK_DONE.into();
    spam.add_spam_feedback(rows).await.unwrap();
    let open = spam.open_spam_feedback(10).await.unwrap();
    let ids: Vec<&str> = open.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, ["01", "02", "03"]);
    assert!(open.iter().all(|r| r.state == FEEDBACK_PENDING));
    assert_eq!(open[2].mailbox_role.as_deref(), Some("inbox"));
    assert_eq!(spam.open_spam_feedback(1).await.unwrap().len(), 1);

    assert!(
        spam.set_spam_feedback_state("01", FEEDBACK_PENDING, FEEDBACK_GONE, None, 5)
            .await
            .unwrap()
    );
    assert!(
        !spam
            .set_spam_feedback_state("01", FEEDBACK_PENDING, FEEDBACK_DONE, None, 6)
            .await
            .unwrap()
    );
    for attempt in 1..=3 {
        assert!(spam.spam_feedback_failed("02", "boom", 3, 7).await.unwrap());
        let row = spam.spam_feedback_row("02").await.unwrap().unwrap();
        assert_eq!(row.attempts, attempt);
        assert_eq!(row.error.as_deref(), Some("boom"));
        let want = if attempt < 3 {
            FEEDBACK_PENDING
        } else {
            FEEDBACK_FAILED
        };
        assert_eq!(row.state, want);
    }
    assert!(!spam.spam_feedback_failed("02", "boom", 3, 8).await.unwrap());
    let open = spam.open_spam_feedback(10).await.unwrap();
    assert_eq!(open.len(), 1);
    // Finished rows are purged; open ones stay whatever their age.
    assert_eq!(spam.purge_spam_feedback(101).await.unwrap(), 2);
    assert_eq!(spam.open_spam_feedback(10).await.unwrap().len(), 1);
    // Deleting the account takes its rows.
    store.delete_account(ana.id).await.unwrap();
    assert!(spam.open_spam_feedback(10).await.unwrap().is_empty());
}

fn job(id: &str, kind: &str, created_at: i64) -> SpamJobRecord {
    SpamJobRecord {
        id: id.into(),
        kind: kind.into(),
        state: JOB_QUEUED.into(),
        params: "{}".into(),
        progress: "{}".into(),
        error: None,
        created_by: "admin".into(),
        created_at,
        updated_at: created_at,
        owner: None,
        lease_until: None,
    }
}

#[tokio::test]
async fn jobs_are_claimed_by_kind_and_abandoned_ones_fail() {
    let store = testing::store().await;
    let spam = store.spam();
    spam.create_spam_job(job("a", "model-train", 1))
        .await
        .unwrap();
    spam.create_spam_job(job("b", "train-mailbox", 2))
        .await
        .unwrap();
    let mut held = job("c", "train-file", 3);
    held.state = JOB_RUNNING.into();
    held.owner = Some("node-1".into());
    held.lease_until = Some(100);
    spam.create_spam_job(held).await.unwrap();

    let kinds = ["train-mailbox"];
    let claimed = spam
        .claim_spam_job_of(&kinds, "node-2", 10, 50)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claimed.id, "b");
    assert!(
        spam.claim_spam_job_of(&kinds, "node-3", 20, 60)
            .await
            .unwrap()
            .is_none()
    );
    // Its lease ran out: another node takes it over.
    let again = spam
        .claim_spam_job_of(&kinds, "node-3", 51, 90)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (again.id.as_str(), again.owner.as_deref()),
        ("b", Some("node-3"))
    );
    // The file job is only failed once its holder's lease ran out.
    assert_eq!(
        spam.fail_abandoned_spam_jobs(&["train-file"], 99, "gone")
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        spam.fail_abandoned_spam_jobs(&["train-file"], 101, "gone")
            .await
            .unwrap(),
        1
    );
    let c = spam.spam_job("c").await.unwrap().unwrap();
    assert_eq!(
        (c.state.as_str(), c.error.as_deref()),
        (JOB_FAILED, Some("gone"))
    );
    let a = spam.spam_job("a").await.unwrap().unwrap();
    assert_eq!(a.state, JOB_QUEUED);
}

#[tokio::test]
async fn mailbox_pages_follow_uids() {
    let store = testing::store().await;
    let ana = account(&store, "ana").await;
    let inbox = store
        .mailbox_by_name(ana.id, "INBOX")
        .await
        .unwrap()
        .unwrap();
    for tag in 0..5u64 {
        store
            .deliver(NewEmail {
                org_id: ana.org_id,
                account_id: ana.id,
                mailbox_id: inbox.id,
                extra_mailboxes: Vec::new(),
                keywords: Default::default(),
                blob_hash: BlobHash(format!("{tag:0>64}")),
                size: 10,
                internal_date: 1,
                sys_flags: 0,
                meta: "{}".into(),
                imip: false,
                crypto_inbox: false,
                autocrypt_from: None,
                quota: rp_store::QuotaCheck::Exempt,
            })
            .await
            .unwrap();
    }
    let spam = store.spam();
    let first = spam
        .bayes_mailbox_page(ana.id, inbox.id, 0, 2)
        .await
        .unwrap();
    assert_eq!(first.len(), 2);
    let next = spam
        .bayes_mailbox_page(ana.id, inbox.id, first[1].uid, 10)
        .await
        .unwrap();
    assert_eq!(next.len(), 3);
    assert!(next[0].uid > first[1].uid);
    assert_eq!(next[2].blob_hash, BlobHash(format!("{:0>64}", 4)));
}

#[tokio::test]
async fn the_key_is_read_without_being_made() {
    let store = testing::store().await;
    let spam = store.spam();
    assert_eq!(spam.bayes_token_key().await.unwrap(), None);
    let made = spam.spam_token_key(&[4; 16]).await.unwrap();
    assert_eq!(spam.bayes_token_key().await.unwrap(), Some(made));
}

/// Rule 3 of the store: the later-row check runs after the scopes are
/// locked. A trigger holds the first training back just before its first
/// lock; meanwhile the user acts again and another worker learns that
/// newer row. Checked before the locks, the older row would then
/// overwrite it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_row_learned_while_an_older_one_waits_for_its_lock_wins() {
    let store = Arc::new(testing::store().await);
    let ana = account(&store, "ana").await;
    let user = BayesScopeKey::new("user", &ana.id.to_string());
    store
        .execute_sql(
            "CREATE SEQUENCE hold_once; \
             CREATE FUNCTION hold_first() RETURNS trigger AS $$ BEGIN \
               IF nextval('hold_once') = 1 THEN PERFORM pg_sleep(1); END IF; \
               RETURN NEW; END $$ LANGUAGE plpgsql; \
             CREATE TRIGGER hold_first BEFORE INSERT ON spam_bayes_scope \
               FOR EACH ROW EXECUTE FUNCTION hold_first();",
        )
        .await;
    store
        .spam()
        .add_spam_feedback(vec![feedback("01", ana.id, 7, "spam")])
        .await
        .unwrap();
    let guarded = |id: &str, label: &str| BayesTraining {
        scopes: vec![user.clone(), domain()],
        digest: vec![7; 32],
        label: label.into(),
        source: "user".into(),
        hashes: vec![1],
        now: 50,
        feedback: Some(id.into()),
    };
    let older = {
        let store = store.clone();
        let training = guarded("01", "spam");
        tokio::spawn(async move { store.spam().bayes_train(training).await.unwrap() })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    store
        .spam()
        .add_spam_feedback(vec![feedback("02", ana.id, 7, "ham")])
        .await
        .unwrap();
    assert_eq!(
        store
            .spam()
            .bayes_train(guarded("02", "ham"))
            .await
            .unwrap(),
        BayesTrainOutcome::Trained(vec![O::Added, O::Added])
    );
    assert_eq!(older.await.unwrap(), BayesTrainOutcome::Superseded);
    assert_eq!(counts(&store, &user, &[1]).await, [(0, 1)]);
}

/// Review finding: a reset of everything locked scopes by id while a
/// training locks them by (kind, id); with the global scope made first,
/// the two waited for each other and PostgreSQL killed the reset.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resetting_everything_never_deadlocks_with_trainings() {
    let store = Arc::new(testing::store().await);
    for round in 0..15u8 {
        // Global first, so its id is lower than the domain's.
        store
            .spam()
            .bayes_train(training(200, "spam", &[1], 1))
            .await
            .unwrap();
        let mut both = training(201, "spam", &[1], 1);
        both.scopes = vec![global(), domain()];
        store.spam().bayes_train(both).await.unwrap();
        let trainers: Vec<_> = (0..6u8)
            .map(|i| {
                let store = store.clone();
                tokio::spawn(async move {
                    let mut t = training(i, "ham", &(0..200).collect::<Vec<_>>(), 2);
                    t.scopes = vec![global(), domain()];
                    store.spam().bayes_train(t).await.unwrap();
                })
            })
            .collect();
        let reset = store.spam().bayes_reset(None).await;
        assert!(reset.is_ok(), "round {round}: {reset:?}");
        for trainer in trainers {
            trainer.await.unwrap();
        }
        store.spam().bayes_reset(None).await.unwrap();
    }
}

/// Review finding: two workers training the same row at once; the row
/// lock makes the second one stale instead of training it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_row_trained_by_two_workers_at_once_trains_once() {
    let store = Arc::new(testing::store().await);
    let ana = account(&store, "ana").await;
    let user = BayesScopeKey::new("user", &ana.id.to_string());
    for round in 0..10i64 {
        let id = format!("{round:02}");
        store
            .spam()
            .add_spam_feedback(vec![feedback(&id, ana.id, round, "spam")])
            .await
            .unwrap();
        let tasks: Vec<_> = (0..2)
            .map(|_| {
                let (store, user, id) = (store.clone(), user.clone(), id.clone());
                tokio::spawn(async move {
                    store
                        .spam()
                        .bayes_train(BayesTraining {
                            scopes: vec![user, domain()],
                            digest: vec![round as u8; 32],
                            label: "spam".into(),
                            source: "user".into(),
                            hashes: vec![1],
                            now: 50,
                            feedback: Some(id),
                        })
                        .await
                        .unwrap()
                })
            })
            .collect();
        let mut outcomes = Vec::new();
        for task in tasks {
            outcomes.push(task.await.unwrap());
        }
        assert!(
            outcomes.contains(&BayesTrainOutcome::Stale),
            "round {round}: {outcomes:?}"
        );
    }
}

/// Review finding: a deleted domain's scope went to the next owner of the
/// name (docs/spam-engine.md rule 7).
#[tokio::test]
async fn a_deleted_domains_scope_goes_with_it() {
    let store = testing::store().await;
    let spam = store.spam();
    store.create_domain("example.org").await.unwrap();
    let mut t = training(1, "spam", &[1, 2], 10);
    t.scopes = vec![domain(), global()];
    spam.bayes_train(t).await.unwrap();
    assert_eq!(totals(&store, &domain()).await, (1, 0));
    store.delete_domain("example.org").await.unwrap();
    // Another organization takes the name.
    let other = store.create_domain("example.org").await.unwrap();
    assert_ne!(other.name, "");
    assert_eq!(totals(&store, &domain()).await, (0, 0));
    assert_eq!(counts(&store, &domain(), &[1, 2]).await, [(0, 0); 2]);
    // Learning it again counts from nothing.
    let mut t = training(1, "spam", &[1], 20);
    t.scopes = vec![domain()];
    assert_eq!(
        spam.bayes_train(t).await.unwrap(),
        BayesTrainOutcome::Trained(vec![O::Added])
    );
    assert_eq!(totals(&store, &global()).await, (1, 0));
}

#[tokio::test]
async fn domain_scopes_of_deleted_domains_are_orphans() {
    let store = testing::store().await;
    let spam = store.spam();
    store.create_domain("example.org").await.unwrap();
    let mut t = training(1, "spam", &[1], 10);
    t.scopes = vec![domain(), BayesScopeKey::new("domain", "gone.org"), global()];
    spam.bayes_train(t).await.unwrap();
    assert_eq!(spam.bayes_drop_orphans().await.unwrap(), 1);
    let left: Vec<String> = spam
        .bayes_stats(10)
        .await
        .unwrap()
        .top
        .into_iter()
        .map(|s| format!("{}:{}", s.scope.kind, s.scope.id))
        .collect();
    assert_eq!(left.len(), 2);
    assert!(left.contains(&"domain:example.org".to_owned()), "{left:?}");
}

/// Queue rule 6: a learned row ends `done` whatever its learners did; the
/// learners that failed are told again from records of their own, which a
/// later row of the same email supersedes.
#[tokio::test]
async fn learners_to_tell_again_are_kept_per_row_and_superseded() {
    use rp_store::spam::SpamTellRetry;
    let store = testing::store().await;
    let spam = store.spam();
    let ana = account(&store, "ana").await;
    spam.add_spam_feedback(vec![
        feedback("01", ana.id, 7, "spam"),
        feedback("02", ana.id, 8, "spam"),
        feedback("03", ana.id, 7, "ham"),
    ])
    .await
    .unwrap();
    let retry = |listener: &str, next_try: i64| SpamTellRetry {
        listener: listener.into(),
        error: "down".into(),
        next_try,
        stalled: false,
    };
    // Only a trained row is finished.
    assert!(!spam.finish_spam_feedback("01", vec![], 10).await.unwrap());
    // "01" has a later row ("03") of its email: it is superseded. "02"
    // learns.
    for id in ["01", "02"] {
        let mut t = training(id.as_bytes()[1], "spam", &[1], 10);
        t.feedback = Some(id.into());
        t.scopes = vec![BayesScopeKey::new("user", &ana.id.to_string())];
        let _ = spam.bayes_train(t).await.unwrap();
    }
    assert_eq!(
        spam.spam_feedback_row("01").await.unwrap().unwrap().state,
        FEEDBACK_SUPERSEDED
    );
    assert!(
        spam.finish_spam_feedback("02", vec![retry("rspamd", 100), retry("model", 50)], 10)
            .await
            .unwrap()
    );
    assert_eq!(
        spam.spam_feedback_row("02").await.unwrap().unwrap().state,
        FEEDBACK_DONE
    );
    // Due by time, soonest first; the row comes along.
    assert!(spam.due_spam_tells(49, 10).await.unwrap().is_empty());
    let due = spam.due_spam_tells(100, 10).await.unwrap();
    let names: Vec<(&str, i32)> = due
        .iter()
        .map(|d| (d.listener.as_str(), d.attempts))
        .collect();
    assert_eq!(names, [("model", 1), ("rspamd", 1)]);
    assert_eq!(
        (due[0].feedback.id.as_str(), due[0].feedback.email),
        ("02", 8)
    );
    // Told again later, or settled.
    let again = rp_store::spam::SpamTellOutcome::Again {
        attempts: 2,
        stalls: 0,
        next_try: 500,
        error: "still down".into(),
    };
    spam.settle_spam_tell("02", "model", again).await.unwrap();
    spam.settle_spam_tell("02", "rspamd", rp_store::spam::SpamTellOutcome::Told)
        .await
        .unwrap();
    let due = spam.due_spam_tells(1000, 10).await.unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!((due[0].attempts, due[0].next_try), (2, 500));
    // A later row of the same email, once done, supersedes what was left.
    spam.add_spam_feedback(vec![feedback("04", ana.id, 8, "ham")])
        .await
        .unwrap();
    let mut t = training(b'2', "ham", &[1], 20);
    t.feedback = Some("04".into());
    t.scopes = vec![BayesScopeKey::new("user", &ana.id.to_string())];
    spam.bayes_train(t).await.unwrap();
    assert!(spam.finish_spam_feedback("04", vec![], 20).await.unwrap());
    assert!(spam.due_spam_tells(i64::MAX, 10).await.unwrap().is_empty());
}

/// Review finding D3, the store's half: a label told late never replaces
/// one given later, in the corpus (one row per organization and digest)
/// and in a reporter's report (one per reporter and digest).
#[tokio::test]
async fn an_older_label_told_late_never_replaces_a_newer_one() {
    use rp_store::spam::{CorpusSample, ReportChange, ReportClaim, SpamReport};
    let store = testing::store().await;
    let spam = store.spam();
    let sample = |label: &str, at: i64, order: u16| CorpusSample {
        digest: vec![9; 32],
        label: label.into(),
        source: "user".into(),
        feature_space: 1,
        features: vec![9, 0, 0, 0, 0, 0, 128, 63],
        org: None,
        account: None,
        created_at: at,
        label_order: order.to_be_bytes().to_vec(),
    };
    let kept = || async {
        let mut labels = Vec::new();
        for label in ["spam", "ham"] {
            for s in spam.corpus_page(label, 1, None, 10).await.unwrap() {
                labels.push((s.label, s.created_at));
            }
        }
        labels
    };
    spam.put_corpus_sample(sample("ham", 20, 2000))
        .await
        .unwrap();
    spam.put_corpus_sample(sample("spam", 10, 1000))
        .await
        .unwrap();
    assert_eq!(kept().await, [("ham".to_owned(), 20)]);
    // The same second, but given before: still older (review D3, ties).
    spam.put_corpus_sample(sample("spam", 20, 1999))
        .await
        .unwrap();
    assert_eq!(kept().await, [("ham".to_owned(), 20)]);
    spam.put_corpus_sample(sample("spam", 20, 2001))
        .await
        .unwrap();
    assert_eq!(kept().await, [("spam".to_owned(), 20)]);

    // Order keys as rp_spam::Given makes them: milliseconds on top, then
    // the row's own bits, so two labels of one second still compare.
    let report = |label: &str, at: i64, tie: u128| SpamReport {
        reporter: "ana".into(),
        digest: vec![9; 32],
        org: "org".into(),
        label: label.into(),
        at,
        order: (((u128::from(at as u64) * 1000) << 80) | tie)
            .to_be_bytes()
            .to_vec(),
    };
    let mut conn = store.pool.acquire().await.unwrap();
    let mut changes = Vec::new();
    for (label, at, tie) in [
        ("ham", 20, 5),
        ("spam", 10, 9),
        ("spam", 20, 3),
        ("spam", 30, 0),
    ] {
        let report = report(label, at, tie);
        let incoming = ReportClaim {
            label: report.label.clone(),
            order: report.order.clone(),
            at: report.at,
            // A claim counts on something (decide_claim rule 7).
            keys: vec![("address".to_owned(), b"a".to_vec())],
            ..ReportClaim::default()
        };
        let decision = crate::spam_reputation::claim_report(&mut conn, "test", &report, incoming)
            .await
            .unwrap();
        changes.push(decision.and_then(|d| d.change));
    }
    // The older spam, told late, is ignored, even in the same second.
    assert_eq!(
        changes,
        [
            Some(ReportChange::Added),
            None,
            None,
            Some(ReportChange::Corrected)
        ]
    );
}

/// An earlier row finished late (a stale worker's) leaves the records of
/// later rows alone: only what came before a row is superseded by it.
#[tokio::test]
async fn finishing_an_earlier_row_keeps_later_rows_records() {
    use rp_store::spam::SpamTellRetry;
    let store = testing::store().await;
    let spam = store.spam();
    let ana = account(&store, "ana").await;
    let user = BayesScopeKey::new("user", &ana.id.to_string());
    let learn = |id: &str, label: &str| {
        let mut t = training(7, label, &[1], 10);
        t.feedback = Some(id.into());
        t.scopes = vec![user.clone()];
        t
    };
    spam.add_spam_feedback(vec![feedback("01", ana.id, 7, "spam")])
        .await
        .unwrap();
    spam.bayes_train(learn("01", "spam")).await.unwrap();
    spam.add_spam_feedback(vec![feedback("02", ana.id, 7, "ham")])
        .await
        .unwrap();
    spam.bayes_train(learn("02", "ham")).await.unwrap();
    let retry = SpamTellRetry {
        listener: "corpus".into(),
        error: "down".into(),
        next_try: 50,
        stalled: false,
    };
    assert!(
        spam.finish_spam_feedback("02", vec![retry], 10)
            .await
            .unwrap()
    );
    // "01" was left trained by a worker that stopped; one finishes it now.
    assert!(spam.finish_spam_feedback("01", vec![], 11).await.unwrap());
    let due = spam.due_spam_tells(100, 10).await.unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].feedback.id, "02");
}

/// What each learner is still to be told and was told again or given up
/// for is kept in the store, so any node can show it.
#[tokio::test]
async fn learner_retellings_are_counted_in_the_store() {
    use rp_store::spam::{SpamLearnerStats, SpamTellOutcome, SpamTellRetry};
    let store = testing::store().await;
    let spam = store.spam();
    let ana = account(&store, "ana").await;
    let user = BayesScopeKey::new("user", &ana.id.to_string());
    for (id, email) in [("01", 1), ("02", 2), ("03", 3)] {
        spam.add_spam_feedback(vec![feedback(id, ana.id, email, "spam")])
            .await
            .unwrap();
        let mut t = training(email as u8, "spam", &[1], 10);
        t.feedback = Some(id.into());
        t.scopes = vec![user.clone()];
        spam.bayes_train(t).await.unwrap();
        let retries = ["corpus", "rspamd"]
            .map(|l| SpamTellRetry {
                listener: l.into(),
                error: "down".into(),
                next_try: 0,
                stalled: false,
            })
            .to_vec();
        spam.finish_spam_feedback(id, retries, 10).await.unwrap();
    }
    spam.settle_spam_tell("01", "corpus", SpamTellOutcome::Told)
        .await
        .unwrap();
    spam.settle_spam_tell("02", "corpus", SpamTellOutcome::GivenUp)
        .await
        .unwrap();
    spam.settle_spam_tell("03", "rspamd", SpamTellOutcome::Dropped)
        .await
        .unwrap();
    let stalled = SpamTellOutcome::Again {
        attempts: 1,
        stalls: 2,
        next_try: 99,
        error: "unreadable".into(),
    };
    spam.settle_spam_tell("01", "rspamd", stalled)
        .await
        .unwrap();
    // Settling a record that is gone counts nothing.
    spam.settle_spam_tell("01", "corpus", SpamTellOutcome::Told)
        .await
        .unwrap();
    let stats = |listener: &str, retrying, stalled, retold, given_up| SpamLearnerStats {
        listener: listener.into(),
        retrying,
        stalled,
        retold,
        given_up,
    };
    assert_eq!(
        spam.spam_learner_stats().await.unwrap(),
        [stats("corpus", 1, 0, 1, 1), stats("rspamd", 2, 1, 0, 0)]
    );
    let due = spam.due_spam_tells(1000, 10).await.unwrap();
    let rspamd = due.iter().find(|d| d.feedback.id == "01").unwrap();
    assert_eq!((rspamd.attempts, rspamd.stalls), (1, 2));
}

/// A learner that answered "not yet" when a row was finished spent no
/// try: its record starts as one stall (feedback queue rule 6); a failed
/// one as one try.
#[tokio::test]
async fn a_not_yet_record_starts_as_a_stall() {
    use rp_store::spam::SpamTellRetry;
    let store = testing::store().await;
    let spam = store.spam();
    let ana = account(&store, "ana").await;
    let user = BayesScopeKey::new("user", &ana.id.to_string());
    spam.add_spam_feedback(vec![feedback("01", ana.id, 7, "spam")])
        .await
        .unwrap();
    let mut t = training(7, "spam", &[1], 10);
    t.feedback = Some("01".into());
    t.scopes = vec![user];
    spam.bayes_train(t).await.unwrap();
    let retry = |listener: &str, stalled| SpamTellRetry {
        listener: listener.into(),
        error: "x".into(),
        next_try: 50,
        stalled,
    };
    assert!(
        spam.finish_spam_feedback(
            "01",
            vec![retry("reputation", true), retry("corpus", false)],
            10
        )
        .await
        .unwrap()
    );
    let mut due: Vec<_> = spam
        .due_spam_tells(100, 10)
        .await
        .unwrap()
        .into_iter()
        .map(|d| (d.listener, d.attempts, d.stalls))
        .collect();
    due.sort();
    assert_eq!(
        due,
        [("corpus".to_owned(), 1, 0), ("reputation".to_owned(), 0, 1)]
    );
}
