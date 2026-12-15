//! The model half of the spam store against PostgreSQL: versions,
//! activation with its guard and its races, the corpus and its bound, and
//! training job leases.

use crate::testing;
use rp_store::spam::{
    Activation, ActiveGuard, CorpusSample, JOB_QUEUED, JOB_RUNNING, JOB_TRAIN_MODEL, NewModel,
};
use rp_store::{SpamJobRecord, Store};
use std::sync::Arc;

fn new_model(id: &str, at: i64) -> NewModel {
    NewModel {
        id: id.into(),
        created_at: at,
        dimension_bits: 18,
        extractor_version: 1,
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
        extractor_version: 1,
        features: vec![digest, 0, 0, 0, 0, 0, 128, 63],
        org: None,
        created_at: at,
    }
}

async fn revision(store: &impl Store) -> i64 {
    store.antispam_revision().await.unwrap()
}

#[tokio::test]
async fn versions_grow_and_one_is_active_after_activation() {
    let store = testing::store().await;
    let spam = store.spam();
    let a = spam.insert_model(new_model("a", 10)).await.unwrap();
    let b = spam.insert_model(new_model("b", 11)).await.unwrap();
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
        spam.activate_model("a", ActiveGuard::Expect(None), 20)
            .await
            .unwrap(),
        Activation::Activated
    );
    assert_eq!(revision(&store).await, before + 1);
    let active = spam.active_model().await.unwrap().unwrap();
    assert_eq!((active.id.as_str(), active.activated_at), ("a", Some(20)));

    // Activating the active one again changes nothing.
    assert_eq!(
        spam.activate_model("a", ActiveGuard::Any, 21)
            .await
            .unwrap(),
        Activation::Activated
    );
    assert_eq!(revision(&store).await, before + 1);

    // A stale guard loses and says who is active.
    assert_eq!(
        spam.activate_model("b", ActiveGuard::Expect(None), 22)
            .await
            .unwrap(),
        Activation::Changed {
            active: Some("a".into())
        }
    );
    assert_eq!(
        spam.activate_model("zz", ActiveGuard::Any, 22)
            .await
            .unwrap(),
        Activation::NotFound
    );
    // Rolling forward and back.
    assert_eq!(
        spam.activate_model("b", ActiveGuard::Expect(Some("a".into())), 23)
            .await
            .unwrap(),
        Activation::Activated
    );
    assert_eq!(
        spam.activate_model("a", ActiveGuard::Any, 24)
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
        store.spam().insert_model(new_model(id, 1)).await.unwrap();
    }
    store
        .spam()
        .activate_model("base", ActiveGuard::Any, 1)
        .await
        .unwrap();
    for round in 0..3 {
        let expected = store.spam().active_model().await.unwrap().unwrap().id;
        let racers: Vec<String> = (0..6)
            .map(|i| format!("m{i}"))
            .filter(|id| *id != expected)
            .collect();
        let tasks: Vec<_> = racers
            .into_iter()
            .map(|id| {
                let store = store.clone();
                let expected = expected.clone();
                tokio::spawn(async move {
                    let outcome = store
                        .spam()
                        .activate_model(&id, ActiveGuard::Expect(Some(expected)), 10)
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
                Activation::NotFound => panic!("{id} not found"),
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
            .insert_model(new_model(&format!("m{i}"), i))
            .await
            .unwrap();
    }
    let tasks: Vec<_> = (0..8)
        .map(|i| {
            let store = store.clone();
            tokio::spawn(async move {
                store
                    .spam()
                    .activate_model(&format!("m{i}"), ActiveGuard::Any, i)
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
        spam.insert_model(new_model(&format!("m{i}"), i))
            .await
            .unwrap();
    }
    spam.activate_model("m0", ActiveGuard::Any, 1)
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
        .corpus_page("spam", 1, Some((last.created_at, last.digest.clone())), 10)
        .await
        .unwrap();
    assert_eq!(next.iter().map(|s| s.digest[0]).collect::<Vec<_>>(), [1, 0]);

    // Samples of another extractor are neither counted nor kept by a trim.
    let mut old = sample(20, "spam", 100);
    old.extractor_version = 0;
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
