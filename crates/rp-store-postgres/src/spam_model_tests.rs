//! The model half of the spam store against PostgreSQL: versions,
//! activation with its guard and its races, the corpus and its bound, and
//! training job leases.

use crate::testing;
use rp_store::spam::{
    Activation, ActiveGuard, CorpusSample, JOB_FAILED, JOB_QUEUED, JOB_RUNNING, JOB_TRAIN_MODEL,
    JobFence, NewModel,
};
use rp_store::{SpamJobRecord, Store};
use std::sync::Arc;

fn new_model(id: &str, at: i64) -> NewModel {
    NewModel {
        id: id.into(),
        created_at: at,
        dimension_bits: 18,
        feature_space: 1,
        weights: vec![1, 2, 3, id.len() as u8],
        metrics: format!("{{\"id\":\"{id}\"}}"),
        samples: 1000,
        created_by: "admin".into(),
    }
}

fn sample(digest: u8, label: &str, at: i64) -> CorpusSample {
    CorpusSample {
        digest: vec![digest; 32],
        label: label.into(),
        source: "admin".into(),
        feature_space: 1,
        features: vec![digest, 0, 0, 0, 0, 0, 128, 63],
        org: None,
        account: None,
        created_at: at,
        label_order: Vec::new(),
    }
}

async fn revision(store: &impl Store) -> i64 {
    store.antispam_revision().await.unwrap()
}

#[tokio::test]
async fn versions_grow_and_one_is_active_after_activation() {
    let store = testing::store().await;
    let spam = store.spam();
    let a = spam
        .insert_model(new_model("a", 10), None)
        .await
        .unwrap()
        .unwrap();
    let b = spam
        .insert_model(new_model("b", 11), None)
        .await
        .unwrap()
        .unwrap();
    assert!(b.version > a.version);
    assert!(!a.active && !b.active);
    assert_eq!(spam.active_model().await.unwrap(), None);
    assert_eq!(
        spam.model_weights("b").await.unwrap(),
        Some(vec![1, 2, 3, 1])
    );
    assert_eq!(spam.model_weights("zz").await.unwrap(), None);

    let before = revision(&store).await;
    assert_eq!(
        spam.activate_model("a", ActiveGuard::Expect(None), None, 20)
            .await
            .unwrap(),
        Activation::Activated
    );
    assert_eq!(revision(&store).await, before + 1);
    let active = spam.active_model().await.unwrap().unwrap();
    assert_eq!((active.id.as_str(), active.activated_at), ("a", Some(20)));
    let a_activation = active.activation;
    assert!(a_activation.is_some());

    // Activating the active one again changes nothing.
    assert_eq!(
        spam.activate_model("a", ActiveGuard::Any, None, 21)
            .await
            .unwrap(),
        Activation::Activated
    );
    assert_eq!(revision(&store).await, before + 1);

    // A stale guard loses and says who is active.
    assert_eq!(
        spam.activate_model("b", ActiveGuard::Expect(None), None, 22)
            .await
            .unwrap(),
        Activation::Changed {
            active: Some("a".into())
        }
    );
    assert_eq!(
        spam.activate_model("zz", ActiveGuard::Any, None, 22)
            .await
            .unwrap(),
        Activation::NotFound
    );
    // Rolling forward and back.
    assert_eq!(
        spam.activate_model("b", ActiveGuard::Expect(a_activation), None, 23)
            .await
            .unwrap(),
        Activation::Activated
    );
    assert_eq!(
        spam.activate_model("a", ActiveGuard::Any, None, 24)
            .await
            .unwrap(),
        Activation::Activated
    );
    let models = spam.models().await.unwrap();
    assert_eq!(
        models
            .iter()
            .map(|m| (m.id.as_str(), m.active))
            .collect::<Vec<_>>(),
        [("b", false), ("a", true)]
    );
    assert_eq!(revision(&store).await, before + 3);
    assert_eq!(
        spam.model("b").await.unwrap().unwrap().metrics,
        "{\"id\":\"b\"}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn racing_activations_with_the_same_guard_let_exactly_one_win() {
    let store = Arc::new(testing::store().await);
    for id in ["base", "m0", "m1", "m2", "m3", "m4", "m5"] {
        store
            .spam()
            .insert_model(new_model(id, 1), None)
            .await
            .unwrap()
            .unwrap();
    }
    store
        .spam()
        .activate_model("base", ActiveGuard::Any, None, 1)
        .await
        .unwrap();
    for round in 0..3 {
        let current = store.spam().active_model().await.unwrap().unwrap();
        let (expected, activation) = (current.id, current.activation);
        let racers: Vec<String> = (0..6)
            .map(|i| format!("m{i}"))
            .filter(|id| *id != expected)
            .collect();
        let tasks: Vec<_> = racers
            .into_iter()
            .map(|id| {
                let store = store.clone();
                tokio::spawn(async move {
                    let outcome = store
                        .spam()
                        .activate_model(&id, ActiveGuard::Expect(activation), None, 10)
                        .await
                        .unwrap();
                    (id, outcome)
                })
            })
            .collect();
        let mut winners = Vec::new();
        for task in tasks {
            let (id, outcome) = task.await.unwrap();
            match outcome {
                Activation::Activated => winners.push(id),
                Activation::Changed { active } => assert_ne!(active, Some(expected.clone())),
                other => panic!("{id}: {other:?}"),
            }
        }
        assert_eq!(winners.len(), 1, "round {round}: {winners:?}");
        let active = store.spam().active_model().await.unwrap().unwrap();
        assert_eq!(active.id, winners[0]);
        assert_eq!(
            store
                .spam()
                .models()
                .await
                .unwrap()
                .iter()
                .filter(|m| m.active)
                .count(),
            1
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn unguarded_activations_racing_leave_exactly_one_active() {
    let store = Arc::new(testing::store().await);
    for i in 0..8 {
        store
            .spam()
            .insert_model(new_model(&format!("m{i}"), i), None)
            .await
            .unwrap()
            .unwrap();
    }
    let tasks: Vec<_> = (0..8)
        .map(|i| {
            let store = store.clone();
            tokio::spawn(async move {
                store
                    .spam()
                    .activate_model(&format!("m{i}"), ActiveGuard::Any, None, i)
                    .await
                    .unwrap()
            })
        })
        .collect();
    for task in tasks {
        assert_eq!(task.await.unwrap(), Activation::Activated);
    }
    let active: Vec<_> = store
        .spam()
        .models()
        .await
        .unwrap()
        .into_iter()
        .filter(|m| m.active)
        .collect();
    assert_eq!(active.len(), 1);
}

#[tokio::test]
async fn pruning_keeps_the_newest_and_the_active() {
    let store = testing::store().await;
    let spam = store.spam();
    for i in 0..6 {
        spam.insert_model(new_model(&format!("m{i}"), i), None)
            .await
            .unwrap()
            .unwrap();
    }
    spam.activate_model("m0", ActiveGuard::Any, None, 1)
        .await
        .unwrap();
    assert_eq!(spam.prune_models(2).await.unwrap(), 3);
    let left: Vec<_> = spam
        .models()
        .await
        .unwrap()
        .into_iter()
        .map(|m| m.id)
        .collect();
    assert_eq!(left, ["m5", "m4", "m0"]);
}

#[tokio::test]
async fn corpus_samples_are_replaced_by_digest_paged_newest_first_and_trimmed() {
    let store = testing::store().await;
    let spam = store.spam();
    for i in 0..5u8 {
        spam.put_corpus_sample(sample(i, "spam", i64::from(i)))
            .await
            .unwrap();
    }
    spam.put_corpus_sample(sample(9, "ham", 3)).await.unwrap();
    let counts = spam.corpus_counts(1).await.unwrap();
    assert_eq!((counts.spam, counts.ham, counts.newest), (5, 1, Some(4)));

    // A correction flips the label of the same message.
    let mut corrected = sample(2, "ham", 7);
    corrected.source = "user".into();
    spam.put_corpus_sample(corrected.clone()).await.unwrap();
    let counts = spam.corpus_counts(1).await.unwrap();
    assert_eq!((counts.spam, counts.ham, counts.newest), (4, 2, Some(7)));
    assert_eq!(
        spam.corpus_page("ham", 1, None, 10).await.unwrap(),
        vec![corrected, sample(9, "ham", 3)]
    );

    // Pages: newest first, continuing after a cursor.
    let first = spam.corpus_page("spam", 1, None, 2).await.unwrap();
    assert_eq!(
        first.iter().map(|s| s.digest[0]).collect::<Vec<_>>(),
        [4, 3]
    );
    let last = first.last().unwrap();
    let next = spam
        .corpus_page("spam", 1, Some(last.cursor()), 10)
        .await
        .unwrap();
    assert_eq!(next.iter().map(|s| s.digest[0]).collect::<Vec<_>>(), [1, 0]);

    // Samples of another extractor are neither counted nor kept by a trim.
    let mut old = sample(20, "spam", 100);
    old.feature_space = 0;
    spam.put_corpus_sample(old).await.unwrap();
    assert_eq!(spam.corpus_counts(1).await.unwrap().spam, 4);
    assert_eq!(spam.trim_corpus("spam", 2, 1).await.unwrap(), 3);
    let kept = spam.corpus_page("spam", 1, None, 10).await.unwrap();
    assert_eq!(kept.iter().map(|s| s.digest[0]).collect::<Vec<_>>(), [4, 3]);
    assert_eq!(spam.corpus_counts(0).await.unwrap().spam, 0);
    assert_eq!(spam.corpus_counts(1).await.unwrap().ham, 2);
}

fn job(id: &str, kind: &str, at: i64) -> SpamJobRecord {
    SpamJobRecord {
        id: id.into(),
        kind: kind.into(),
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
async fn model_jobs_are_claimed_apart_from_other_jobs() {
    let store = testing::store().await;
    let spam = store.spam();
    assert!(!spam.model_job_pending(0).await.unwrap());
    spam.create_spam_job(job("other", "train-bayes", 1))
        .await
        .unwrap();
    assert!(!spam.model_job_pending(0).await.unwrap());
    assert_eq!(spam.claim_model_job("n1", 5, 100).await.unwrap(), None);
    spam.create_spam_job(job("t1", JOB_TRAIN_MODEL, 2))
        .await
        .unwrap();
    assert!(spam.model_job_pending(0).await.unwrap());
    let claimed = spam.claim_model_job("n1", 5, 100).await.unwrap().unwrap();
    assert_eq!(
        (claimed.id.as_str(), claimed.state.as_str()),
        ("t1", JOB_RUNNING)
    );
    // Held: pending until its lease runs out, and nobody else gets it.
    assert!(spam.model_job_pending(100).await.unwrap());
    assert_eq!(spam.claim_model_job("n2", 50, 200).await.unwrap(), None);
    assert!(!spam.model_job_pending(101).await.unwrap());
    let taken = spam.claim_model_job("n2", 101, 200).await.unwrap().unwrap();
    assert_eq!(taken.owner.as_deref(), Some("n2"));
    // The first owner can no longer report on it.
    assert!(
        !spam
            .update_spam_job("t1", "n1", "{}", 300, 102)
            .await
            .unwrap()
    );
    assert_eq!(
        spam.spam_job("other").await.unwrap().unwrap().state,
        JOB_QUEUED
    );
}

#[tokio::test]
async fn a_version_activated_away_and_back_is_a_new_activation() {
    let store = testing::store().await;
    let spam = store.spam();
    for id in ["a", "b", "new"] {
        spam.insert_model(new_model(id, 1), None).await.unwrap();
    }
    spam.activate_model("a", ActiveGuard::Any, None, 1)
        .await
        .unwrap();
    let read = spam.active_model().await.unwrap().unwrap().activation;
    // A training read `a`; meanwhile an administrator went to `b` and back.
    spam.activate_model("b", ActiveGuard::Any, None, 2)
        .await
        .unwrap();
    spam.activate_model("a", ActiveGuard::Any, None, 3)
        .await
        .unwrap();
    assert_eq!(
        spam.activate_model("new", ActiveGuard::Expect(read), None, 4)
            .await
            .unwrap(),
        Activation::Changed {
            active: Some("a".into())
        }
    );
}

/// The deletion of old versions racing a rollback to one of them: either
/// the rollback finds it gone and changes nothing, or it is active after.
#[tokio::test(flavor = "multi_thread")]
async fn pruning_racing_a_rollback_never_leaves_no_version_active() {
    for prune_first in [true, false] {
        let store = Arc::new(testing::store().await);
        let spam = store.spam();
        for (id, at) in [("old", 1), ("cur", 2)] {
            spam.insert_model(new_model(id, at), None).await.unwrap();
        }
        spam.activate_model("cur", ActiveGuard::Any, None, 2)
            .await
            .unwrap();
        spam.insert_model(new_model("new", 3), None).await.unwrap();
        let racer = store.clone();
        let outcome = if prune_first {
            // The prune holds its row lock while the rollback starts.
            let mut prune = store.pool.begin().await.unwrap();
            let deleted = sqlx::query(
                "DELETE FROM spam_model WHERE NOT active AND id NOT IN \
                 (SELECT id FROM spam_model ORDER BY version DESC LIMIT 2)",
            )
            .execute(&mut *prune)
            .await
            .unwrap()
            .rows_affected();
            assert_eq!(deleted, 1);
            let rollback = tokio::spawn(async move {
                racer
                    .spam()
                    .activate_model("old", ActiveGuard::Any, None, 5)
                    .await
                    .unwrap()
            });
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            prune.commit().await.unwrap();
            rollback.await.unwrap()
        } else {
            // The rollback holds its locks while the prune starts.
            let mut rollback = store.pool.begin().await.unwrap();
            let outcome = super::spam_model::activate_for_test(
                &mut rollback,
                "old".into(),
                ActiveGuard::Any,
                5,
            )
            .await;
            let prune = tokio::spawn(async move { racer.spam().prune_models(2).await.unwrap() });
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            rollback.commit().await.unwrap();
            assert_eq!(prune.await.unwrap(), 0);
            outcome
        };
        let active = store.spam().active_model().await.unwrap().map(|m| m.id);
        match outcome {
            Activation::Activated => assert_eq!(active.as_deref(), Some("old")),
            Activation::NotFound => assert_eq!(active.as_deref(), Some("cur")),
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn writes_for_a_job_that_is_no_longer_its_owners_are_refused() {
    let store = testing::store().await;
    let spam = store.spam();
    spam.create_spam_job(job("t1", JOB_TRAIN_MODEL, 1))
        .await
        .unwrap();
    spam.claim_model_job("n1", 5, 100).await.unwrap().unwrap();
    let fence = |owner: &str| {
        Some(JobFence {
            job: "t1".into(),
            owner: owner.into(),
        })
    };
    assert!(
        spam.insert_model(new_model("a", 1), fence("n2"))
            .await
            .unwrap()
            .is_none()
    );
    spam.insert_model(new_model("a", 1), fence("n1"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        spam.activate_model("a", ActiveGuard::Expect(None), fence("n2"), 6)
            .await
            .unwrap(),
        Activation::Fenced
    );
    assert!(spam.cancel_spam_job("t1", 7).await.unwrap());
    assert!(
        spam.insert_model(new_model("b", 1), fence("n1"))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        spam.activate_model("a", ActiveGuard::Expect(None), fence("n1"), 8)
            .await
            .unwrap(),
        Activation::Fenced
    );
    assert_eq!(spam.active_model().await.unwrap(), None);
    assert_eq!(spam.models().await.unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn one_of_many_nodes_claims_a_model_job() {
    let store = Arc::new(testing::store().await);
    store
        .spam()
        .create_spam_job(job("t1", JOB_TRAIN_MODEL, 1))
        .await
        .unwrap();
    let tasks: Vec<_> = (0..6)
        .map(|i| {
            let store = store.clone();
            tokio::spawn(async move {
                store
                    .spam()
                    .claim_model_job(&format!("n{i}"), 5, 100)
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut claimed = 0;
    for task in tasks {
        claimed += usize::from(task.await.unwrap().is_some());
    }
    assert_eq!(claimed, 1);
}

#[tokio::test]
async fn the_bayes_claimer_leaves_model_jobs_alone() {
    let store = testing::store().await;
    let spam = store.spam();
    spam.create_spam_job(job("t1", JOB_TRAIN_MODEL, 1))
        .await
        .unwrap();
    let bayes = ["train-mailbox", "train-file"];
    assert_eq!(
        spam.claim_spam_job_of(&bayes, "bayes", 5, 100)
            .await
            .unwrap(),
        None
    );
    assert!(spam.claim_model_job("n1", 5, 100).await.unwrap().is_some());
}

#[tokio::test]
async fn corpus_pages_neither_skip_samples_of_one_second_nor_mix_extractors() {
    let store = testing::store().await;
    let spam = store.spam();
    for i in 0..7u8 {
        spam.put_corpus_sample(sample(i, "spam", 50)).await.unwrap();
    }
    let mut other = sample(99, "spam", 50);
    other.feature_space = 2;
    spam.put_corpus_sample(other).await.unwrap();
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let page = spam.corpus_page("spam", 1, after, 3).await.unwrap();
        let Some(last) = page.last() else {
            break;
        };
        after = Some(last.cursor());
        seen.extend(page.iter().map(|s| s.digest[0]));
    }
    assert_eq!(seen, [6, 5, 4, 3, 2, 1, 0]);
    assert_eq!(
        spam.corpus_page("spam", 2, None, 10).await.unwrap().len(),
        1
    );
}

#[tokio::test]
async fn the_last_training_end_is_known() {
    let store = testing::store().await;
    let spam = store.spam();
    assert_eq!(spam.last_model_job_end().await.unwrap(), None);
    spam.create_spam_job(job("t1", JOB_TRAIN_MODEL, 1))
        .await
        .unwrap();
    spam.claim_model_job("n1", 5, 100).await.unwrap().unwrap();
    assert_eq!(spam.last_model_job_end().await.unwrap(), None);
    spam.finish_spam_job("t1", "n1", JOB_FAILED, "{}", Some("x"), 42)
        .await
        .unwrap();
    assert_eq!(spam.last_model_job_end().await.unwrap(), Some(42));
}

#[tokio::test]
async fn corpus_rows_go_with_their_account_and_organization_and_expire() {
    let store = testing::store().await;
    let org = store.create_org("o").await.unwrap();
    store.add_domain(org, "example.org").await.unwrap();
    let ana = store
        .create_account(org, "ana@example.org", "ana")
        .await
        .unwrap();
    let other = store.create_org("p").await.unwrap();
    let spam = store.spam();
    let mut of_ana = sample(1, "spam", 10);
    of_ana.org = Some(org);
    of_ana.account = Some(ana.id);
    spam.put_corpus_sample(of_ana.clone()).await.unwrap();
    let mut of_org = sample(2, "spam", 10);
    of_org.org = Some(other);
    spam.put_corpus_sample(of_org).await.unwrap();
    for (digest, at) in [(3, 10), (4, 500)] {
        spam.put_corpus_sample(sample(digest, "ham", at))
            .await
            .unwrap();
    }
    assert_eq!(
        spam.corpus_page("spam", 1, None, 10).await.unwrap()[1..],
        [of_ana]
    );

    // The account's rows go with the account.
    store.delete_account(ana.id).await.unwrap();
    let left: Vec<u8> = spam
        .corpus_page("spam", 1, None, 10)
        .await
        .unwrap()
        .iter()
        .map(|s| s.digest[0])
        .collect();
    assert_eq!(left, [2]);
    // An organization's rows go with the organization.
    sqlx::query("DELETE FROM org WHERE id = $1")
        .bind(other.to_string())
        .execute(&store.pool)
        .await
        .unwrap();
    assert_eq!(spam.corpus_counts(1).await.unwrap().spam, 0);
    // Old rows expire.
    assert_eq!(spam.expire_corpus(100).await.unwrap(), 1);
    let ham = spam.corpus_page("ham", 1, None, 10).await.unwrap();
    assert_eq!(ham.len(), 1);
    assert_eq!(ham[0].digest[0], 4);
}

/// Rule 7 (docs/spam-engine.md): one organization's label of a message
/// never replaces another's.
#[tokio::test]
async fn each_organization_labels_a_message_in_its_own_row() {
    let store = testing::store().await;
    let a = store.create_org("a").await.unwrap();
    let b = store.create_org("b").await.unwrap();
    let spam = store.spam();
    let mut of_a = sample(1, "spam", 10);
    of_a.org = Some(a);
    let mut of_b = sample(1, "ham", 11);
    of_b.org = Some(b);
    let imported = sample(1, "spam", 12);
    for row in [&of_a, &of_b, &imported] {
        spam.put_corpus_sample(row.clone()).await.unwrap();
    }
    let counts = spam.corpus_counts(1).await.unwrap();
    assert_eq!((counts.spam, counts.ham), (2, 1));
    // A correction in A flips A's row only.
    let mut corrected = of_a.clone();
    corrected.label = "ham".into();
    corrected.created_at = 13;
    spam.put_corpus_sample(corrected.clone()).await.unwrap();
    let counts = spam.corpus_counts(1).await.unwrap();
    assert_eq!((counts.spam, counts.ham), (1, 2));
    let ham = spam.corpus_page("ham", 1, None, 10).await.unwrap();
    assert_eq!(ham, vec![corrected, of_b.clone()]);
    assert_eq!(
        spam.corpus_page("spam", 1, None, 10).await.unwrap(),
        vec![imported]
    );
}

#[tokio::test]
async fn pages_keep_rows_of_one_message_and_second_from_several_organizations() {
    let store = testing::store().await;
    let spam = store.spam();
    let mut orgs = Vec::new();
    for i in 0..5 {
        orgs.push(store.create_org(&format!("o{i}")).await.unwrap());
    }
    for org in &orgs {
        let mut row = sample(7, "spam", 50);
        row.org = Some(*org);
        spam.put_corpus_sample(row).await.unwrap();
    }
    spam.put_corpus_sample(sample(7, "spam", 50)).await.unwrap();
    // With the index, and without it: the order must come from the query,
    // not from whichever plan answers it.
    for drop_index in [false, true] {
        if drop_index {
            sqlx::query("DROP INDEX spam_corpus_label_time")
                .execute(&store.pool)
                .await
                .unwrap();
        }
        let mut seen = Vec::new();
        let mut after = None;
        loop {
            let page = spam.corpus_page("spam", 1, after, 2).await.unwrap();
            let Some(last) = page.last() else {
                break;
            };
            after = Some(last.cursor());
            seen.extend(page.iter().map(|s| s.org_key()));
        }
        assert_eq!(seen.len(), 6, "index dropped: {drop_index}");
        let mut sorted = seen.clone();
        sorted.sort();
        sorted.reverse();
        assert_eq!(seen, sorted, "index dropped: {drop_index}");
    }
    // Trimming counts each organization's row.
    assert_eq!(spam.trim_corpus("spam", 4, 1).await.unwrap(), 2);
    assert_eq!(spam.corpus_counts(1).await.unwrap().spam, 4);
}
