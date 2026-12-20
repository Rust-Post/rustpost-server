//! The compare-and-set of docs/attachments.md rule 10: a save against an
//! older revision changes nothing, and of two saves against the same
//! revision exactly one wins, whether they meet at the insert of the
//! first row or at the update of a later one.

use crate::testing::{self, wait_for_waiter};
use crate::{PostgresStore, attachments};
use rp_store::{AttachmentPolicyRecord, Store, StoreError};
use std::sync::Arc;

fn record(domain: &str, extensions: Option<&[&str]>, at: i64) -> AttachmentPolicyRecord {
    AttachmentPolicyRecord {
        domain: domain.into(),
        enabled: true,
        extensions: extensions.map(|list| list.iter().map(|e| (*e).to_owned()).collect()),
        block_encrypted: at % 2 == 0,
        revision: 0,
        updated_at: at,
        save_id: None,
    }
}

async fn store_with(domains: &[&str]) -> PostgresStore {
    let store = testing::store().await;
    for domain in domains {
        store.create_domain(domain).await.unwrap();
    }
    store
}

async fn stored(store: &PostgresStore, domain: &str) -> Option<AttachmentPolicyRecord> {
    store
        .attachment_policies(&[domain.to_owned()])
        .await
        .unwrap()
        .pop()
}

#[tokio::test(flavor = "multi_thread")]
async fn saves_are_compare_and_set_on_the_revision() {
    let store = store_with(&["a.test", "b.test"]).await;
    assert_eq!(stored(&store, "a.test").await, None);

    let first = store
        .save_attachment_policy(record("a.test", Some(&["exe", "js"]), 10), 0)
        .await
        .unwrap()
        .unwrap();
    assert!(first.revision > 0);
    assert_eq!(first.extensions, Some(vec!["exe".into(), "js".into()]));
    assert_eq!(stored(&store, "a.test").await, Some(first.clone()));

    // A second first save, a stale one, one from the future, a negative.
    let r1 = first.revision;
    for expected in [0, r1 + 1, -1] {
        let lost = store
            .save_attachment_policy(record("a.test", None, 11), expected)
            .await
            .unwrap();
        assert_eq!(lost, None, "expected {expected}");
    }
    assert_eq!(stored(&store, "a.test").await, Some(first));

    let second = store
        .save_attachment_policy(record("a.test", None, 12), r1)
        .await
        .unwrap()
        .unwrap();
    assert!(second.revision > r1);
    assert_eq!((second.extensions, second.updated_at), (None, 12));
    assert_eq!(
        store
            .save_attachment_policy(record("a.test", Some(&[]), 13), r1)
            .await
            .unwrap(),
        None
    );
    let empty = store
        .save_attachment_policy(record("a.test", Some(&[]), 14), second.revision)
        .await
        .unwrap()
        .unwrap();
    assert!(empty.revision > second.revision);
    assert_eq!(empty.extensions, Some(vec![]));

    // Each domain has its own row and revision.
    assert_eq!(stored(&store, "b.test").await, None);
    let all = store
        .attachment_policies(&["a.test".into(), "b.test".into(), "c.test".into()])
        .await
        .unwrap();
    assert_eq!(all.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_domain_is_not_found() {
    let store = store_with(&[]).await;
    let error = store
        .save_attachment_policy(record("nope.test", None, 1), 0)
        .await
        .unwrap_err();
    assert!(matches!(error, StoreError::NotFound(_)), "{error:?}");
    let error = store
        .save_attachment_policy(record("nope.test", None, 1), 1)
        .await
        .unwrap_err();
    assert!(matches!(error, StoreError::NotFound(_)), "{error:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_save_after_the_domain_was_deleted_is_not_found() {
    // The caller saw the domain, then it was deleted before the save: an
    // update from the revision read finds neither row nor domain.
    let store = store_with(&["a.test"]).await;
    let first = store
        .save_attachment_policy(record("a.test", None, 1), 0)
        .await
        .unwrap()
        .unwrap();
    store.delete_domain("a.test").await.unwrap();
    let error = store
        .save_attachment_policy(record("a.test", None, 2), first.revision)
        .await
        .unwrap_err();
    assert!(matches!(error, StoreError::NotFound(_)), "{error:?}");
    // A stale revision of a domain that exists is a change, not NotFound.
    store.create_domain("a.test").await.unwrap();
    assert_eq!(
        store
            .save_attachment_policy(record("a.test", None, 3), first.revision)
            .await
            .unwrap(),
        None
    );
}

/// A save in a transaction of the test, held before its commit, and the
/// store's own save against the same revision, which must wait for it
/// and then find the revision gone.
async fn held_race(store: &Arc<PostgresStore>, expected: i64) -> i64 {
    let mut held = store.begin_alone().await;
    let won = attachments::save(&mut held, record("a.test", Some(&["exe"]), 20), expected)
        .await
        .unwrap();
    assert!(won.is_some());
    let racer = {
        let store = store.clone();
        tokio::spawn(async move {
            store
                .save_attachment_policy(record("a.test", Some(&["js"]), 21), expected)
                .await
        })
    };
    wait_for_waiter(&mut held, "the second save did not wait for the first").await;
    sqlx::raw_sql("COMMIT").execute(&mut held).await.unwrap();
    assert_eq!(racer.await.unwrap().unwrap(), None);
    let now = stored(store, "a.test").await.unwrap();
    assert_eq!(now, won.unwrap());
    assert_eq!(now.extensions, Some(vec!["exe".into()]));
    now.revision
}

#[tokio::test(flavor = "multi_thread")]
async fn of_two_saves_against_one_revision_the_second_loses() {
    let store = Arc::new(store_with(&["a.test"]).await);
    // At the insert of the first row, then at the update of it.
    let first = held_race(&store, 0).await;
    held_race(&store, first).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_saves_against_one_revision_have_one_winner() {
    let store = Arc::new(store_with(&["a.test"]).await);
    let mut expected = 0i64;
    for round in 0..20i64 {
        let save = |list: &'static [&'static str]| {
            let store = store.clone();
            tokio::spawn(async move {
                store
                    .save_attachment_policy(record("a.test", Some(list), round), expected)
                    .await
                    .unwrap()
            })
        };
        let (a, b) = (save(&["exe"]), save(&["js"]));
        let (a, b) = (a.await.unwrap(), b.await.unwrap());
        let winners: Vec<_> = [a, b].into_iter().flatten().collect();
        assert_eq!(winners.len(), 1, "round {round}");
        assert!(winners[0].revision > expected);
        assert_eq!(stored(&store, "a.test").await.as_ref(), Some(&winners[0]));
        expected = winners[0].revision;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_the_domain_deletes_its_policy() {
    let store = store_with(&["a.test"]).await;
    store
        .save_attachment_policy(record("a.test", Some(&["exe"]), 1), 0)
        .await
        .unwrap()
        .unwrap();
    store.delete_domain("a.test").await.unwrap();
    store.create_domain("a.test").await.unwrap();
    assert_eq!(stored(&store, "a.test").await, None);
    let row: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM attachment_policy")
        .fetch_one(&store.pool)
        .await
        .unwrap();
    assert_eq!(row, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revision_is_never_given_twice() {
    // A reads revision r (the first one, then one of an update); the
    // domain is deleted and created again; B saves the new domain's first
    // policy. A's save from r must not land.
    for updates in [0, 1, 2] {
        a_revision_after_updates_is_never_given_again(updates).await;
    }
}

async fn a_revision_after_updates_is_never_given_again(updates: usize) {
    let store = store_with(&["a.test"]).await;
    let mut a = store
        .save_attachment_policy(record("a.test", Some(&["exe"]), 1), 0)
        .await
        .unwrap()
        .unwrap();
    for _ in 0..updates {
        a = store
            .save_attachment_policy(record("a.test", Some(&["exe"]), 1), a.revision)
            .await
            .unwrap()
            .unwrap();
    }
    store.delete_domain("a.test").await.unwrap();
    store.create_domain("a.test").await.unwrap();
    let b = store
        .save_attachment_policy(record("a.test", Some(&["js"]), 2), 0)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(b.revision, a.revision, "after {updates} updates");
    assert_eq!(
        store
            .save_attachment_policy(record("a.test", None, 3), a.revision)
            .await
            .unwrap(),
        None
    );
    assert_eq!(stored(&store, "a.test").await, Some(b));
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_a_domain_waits_for_a_first_save_in_flight() {
    // A first save holds its transaction open; the deletion of the domain
    // must wait for it and then delete its row, not fail on it.
    let store = Arc::new(store_with(&["a.test"]).await);
    let mut held = store.begin_alone().await;
    attachments::save(&mut held, record("a.test", Some(&["exe"]), 1), 0)
        .await
        .unwrap()
        .unwrap();
    let deletion = {
        let store = store.clone();
        tokio::spawn(async move { store.delete_domain("a.test").await })
    };
    wait_for_waiter(&mut held, "the deletion did not wait for the save").await;
    sqlx::raw_sql("COMMIT").execute(&mut held).await.unwrap();
    deletion.await.unwrap().unwrap();
    assert!(!store.domain_exists("a.test").await.unwrap());
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM attachment_policy")
        .fetch_one(&store.pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn every_save_sets_its_save_id() {
    let store = store_with(&["a.test"]).await;
    let with = |id: Option<&str>, at| AttachmentPolicyRecord {
        save_id: id.map(str::to_owned),
        ..record("a.test", None, at)
    };
    let first = store
        .save_attachment_policy(with(Some("first-1"), 1), 0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.save_id.as_deref(), Some("first-1"));
    assert_eq!(stored(&store, "a.test").await, Some(first.clone()));
    let second = store
        .save_attachment_policy(with(Some("second_2"), 2), first.revision)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second.save_id.as_deref(), Some("second_2"));
    // A save that lost leaves the id of the one that won.
    let lost = store
        .save_attachment_policy(with(Some("lost"), 3), first.revision)
        .await
        .unwrap();
    assert_eq!(lost, None);
    assert_eq!(stored(&store, "a.test").await, Some(second.clone()));
    // A save without one clears it.
    let third = store
        .save_attachment_policy(with(None, 4), second.revision)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(third.save_id, None);
    assert_eq!(stored(&store, "a.test").await, Some(third));
}
