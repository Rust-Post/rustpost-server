//! The races of rule 2 and rule 3 (`rp_store::tls`), made deterministic:
//! a transaction of the test holds its locks at the step that matters
//! while the store's own call runs into it. The conformance suite runs the
//! same races freely.

use crate::testing::{self, wait_for_waiter};
use crate::{PostgresStore, ops, tls};
use rp_store::TlsStore;
use rp_store::tls::{
    ACME_LEASE, CertSource, ChallengeKind, EabUpdate, KeyState, KeyType, LeaseGuard,
    NewCertificate, StoredChallenge, TlsSettingsUpdate, UploadKey,
};
use rp_store::{Store, StoreError};
use std::sync::Arc;
use std::time::Duration;

const NOW: i64 = 1_000_000;
/// How long a call that must wait is watched for not finishing.
const WAITS: Duration = Duration::from_millis(300);

/// ACME settings, different from every earlier call, so that storing
/// them is a change.
fn update() -> TlsSettingsUpdate {
    static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let call = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    TlsSettingsUpdate {
        source: CertSource::Acme,
        directory_url: Some("https://acme.test/directory".into()),
        contact: Some(format!("mailto:postmaster+{call}@example.test")),
        eab: EabUpdate::Clear,
        challenge: ChallengeKind::TlsAlpn01,
        key_type: KeyType::EcdsaP256,
        names: Vec::new(),
        expected_epoch: rp_store::tls::ExpectedEpoch::Any,
        account_credentials: None,
    }
}

fn certificate(source: CertSource, key_id: i64) -> NewCertificate {
    NewCertificate {
        source,
        key_id,
        chain_pem: "pem".into(),
        names: vec!["mail.example.test".into()],
        not_before: NOW,
        not_after: NOW + 1000,
    }
}

fn challenge(epoch: i64) -> StoredChallenge {
    StoredChallenge {
        name: "mail.example.test".into(),
        kind: ChallengeKind::TlsAlpn01,
        token: "t".into(),
        key_authorization: "t.k".into(),
        epoch,
        expires_at: i64::MAX,
    }
}

/// Settings, a current key and the lease held by node-a until `NOW + 600`.
async fn leased() -> (Arc<PostgresStore>, LeaseGuard, i64) {
    let store = Arc::new(testing::store().await);
    let settings = store
        .put_tls_settings(update(), NOW)
        .await
        .unwrap()
        .settings;
    assert!(
        store
            .claim_job(ACME_LEASE, "node-a", NOW, NOW + 600)
            .await
            .unwrap()
    );
    let key = store
        .add_tls_key(KeyType::EcdsaP256, b"k", KeyState::Current, NOW)
        .await
        .unwrap();
    let guard = LeaseGuard {
        epoch: settings.epoch,
        owner: "node-a".into(),
        now: NOW + 1,
    };
    (store, guard, key.id)
}

#[derive(Clone, Copy, Debug)]
enum Write {
    Save,
    Challenge,
    Install,
}

const WRITES: [Write; 3] = [Write::Save, Write::Challenge, Write::Install];

/// Runs a guarded write through the store; whether it wrote.
async fn guarded(store: Arc<PostgresStore>, write: Write, guard: LeaseGuard, key: i64) -> bool {
    match write {
        Write::Save => store.save_acme_state(&guard, "{\"w\":1}").await.unwrap(),
        Write::Challenge => store
            .put_challenge(&guard, challenge(guard.epoch))
            .await
            .unwrap(),
        Write::Install => store
            .install_acme_certificate(&guard, certificate(CertSource::Acme, key))
            .await
            .unwrap()
            .is_some(),
    }
}

/// The same write inside the test's own transaction.
async fn guarded_on(
    conn: &mut sqlx::PgConnection,
    write: Write,
    guard: LeaseGuard,
    key: i64,
) -> bool {
    match write {
        Write::Save => tls::save_acme_state(conn, guard, "{\"w\":0}".into())
            .await
            .unwrap(),
        Write::Challenge => {
            let epoch = guard.epoch;
            tls::put_challenge(conn, guard, challenge(epoch))
                .await
                .unwrap()
        }
        Write::Install => {
            tls::install_acme_certificate(conn, guard, certificate(CertSource::Acme, key))
                .await
                .unwrap()
                .is_some()
        }
    }
}

async fn commit(mut conn: sqlx::PgConnection) {
    sqlx::raw_sql("COMMIT").execute(&mut conn).await.unwrap();
}

/// A settings change that has not committed yet: a guarded write waits for
/// it, then sees the new epoch and writes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_guarded_write_waits_for_a_settings_change_and_then_fails() {
    for write in WRITES {
        let (store, guard, key) = leased().await;
        let mut change = store.begin_alone().await;
        tls::put_tls_settings(&mut change, update(), NOW)
            .await
            .unwrap();
        let task = tokio::spawn(guarded(store.clone(), write, guard, key));
        wait_for_waiter(
            &mut change,
            "the guarded write did not wait for the settings",
        )
        .await;
        commit(change).await;
        assert!(!task.await.unwrap(), "{write:?} wrote under a stale epoch");
    }
}

/// A guarded write that has checked and not committed yet holds a settings
/// change off until it has.
#[tokio::test(flavor = "multi_thread")]
async fn a_settings_change_waits_for_a_guarded_write() {
    for write in WRITES {
        let (store, guard, key) = leased().await;
        let mut held = store.begin_alone().await;
        assert!(guarded_on(&mut held, write, guard.clone(), key).await);
        let mut change = tokio::spawn({
            let store = store.clone();
            async move {
                store
                    .put_tls_settings(update(), NOW)
                    .await
                    .unwrap()
                    .settings
            }
        });
        assert!(
            tokio::time::timeout(WAITS, &mut change).await.is_err(),
            "the settings changed under a {write:?} of their epoch"
        );
        commit(held).await;
        assert_eq!(change.await.unwrap().epoch, guard.epoch + 1);
    }
}

/// A lease takeover that has not committed yet: a guarded write waits for
/// it, then sees the new owner and writes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_guarded_write_waits_for_a_lease_takeover_and_then_fails() {
    for write in WRITES {
        let (store, guard, key) = leased().await;
        let mut takeover = store.begin_alone().await;
        assert!(
            ops::claim_job(
                &mut takeover,
                ACME_LEASE.into(),
                "node-b".into(),
                NOW + 600,
                NOW + 1200
            )
            .await
            .unwrap()
        );
        let task = tokio::spawn(guarded(store.clone(), write, guard, key));
        wait_for_waiter(
            &mut takeover,
            "the guarded write did not wait for the lease",
        )
        .await;
        commit(takeover).await;
        assert!(
            !task.await.unwrap(),
            "{write:?} wrote after losing the lease"
        );
    }
}

/// A guarded write that has checked and not committed yet holds a lease
/// takeover off until it has.
#[tokio::test(flavor = "multi_thread")]
async fn a_lease_takeover_waits_for_a_guarded_write() {
    for write in WRITES {
        let (store, guard, key) = leased().await;
        let mut held = store.begin_alone().await;
        assert!(guarded_on(&mut held, write, guard, key).await);
        let mut takeover = tokio::spawn({
            let store = store.clone();
            async move {
                store
                    .claim_job(ACME_LEASE, "node-b", NOW + 600, NOW + 1200)
                    .await
                    .unwrap()
            }
        });
        assert!(
            tokio::time::timeout(WAITS, &mut takeover).await.is_err(),
            "the lease was taken under a {write:?} of its holder"
        );
        commit(held).await;
        assert!(takeover.await.unwrap());
    }
}

/// Two installs: the second waits for the first and numbers after it, so
/// generations follow commit order.
#[tokio::test(flavor = "multi_thread")]
async fn installs_number_in_commit_order() {
    let (store, guard, key) = leased().await;
    for (first, second) in [
        (CertSource::SelfSigned, CertSource::Acme),
        (CertSource::Acme, CertSource::Uploaded),
        (CertSource::Uploaded, CertSource::SelfSigned),
    ] {
        let guard = LeaseGuard {
            epoch: store.tls_settings().await.unwrap().unwrap().epoch,
            ..guard.clone()
        };
        let mut held = store.begin_alone().await;
        let held_generation = match first {
            CertSource::Acme => {
                tls::install_acme_certificate(&mut held, guard.clone(), certificate(first, key))
                    .await
                    .unwrap()
                    .unwrap()
            }
            _ => tls::install_certificate(&mut held, certificate(first, key), NOW)
                .await
                .unwrap(),
        };
        let task = tokio::spawn({
            let (store, guard) = (store.clone(), guard.clone());
            async move {
                match second {
                    CertSource::Acme => store
                        .install_acme_certificate(&guard, certificate(second, key))
                        .await
                        .map(|g| g.expect("the guard holds")),
                    _ => {
                        store
                            .install_certificate(certificate(second, key), NOW)
                            .await
                    }
                }
            }
        });
        wait_for_waiter(&mut held, "the second install did not wait").await;
        commit(held).await;
        let generation = task.await.unwrap().unwrap();
        assert!(
            generation > held_generation,
            "the second install numbers its certificate above the first"
        );
        assert_eq!(
            store
                .current_certificate()
                .await
                .unwrap()
                .unwrap()
                .generation,
            generation
        );
    }
}

/// An upload that has not committed yet ends the epoch of a guarded
/// install that comes in meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_under_way_ends_a_guarded_install() {
    let (store, guard, key) = leased().await;
    let mut upload = store.begin_alone().await;
    tls::install_certificate(&mut upload, certificate(CertSource::Uploaded, key), NOW)
        .await
        .unwrap();
    let task = tokio::spawn(guarded(store.clone(), Write::Install, guard, key));
    wait_for_waiter(&mut upload, "the install did not wait for the upload").await;
    commit(upload).await;
    assert!(!task.await.unwrap());
    let current = store.current_certificate().await.unwrap().unwrap();
    assert_eq!(current.source, CertSource::Uploaded);
}

/// A key that a certificate needs cannot be dropped from under it: the
/// install that names it waits for the drop and then fails, or the drop
/// waits for the install and only retires the key.
#[tokio::test(flavor = "multi_thread")]
async fn a_staged_key_and_an_install_naming_it_do_not_both_go_through() {
    let store = Arc::new(testing::store().await);
    store.put_tls_settings(update(), NOW).await.unwrap();
    let next = store
        .add_tls_key(KeyType::EcdsaP256, b"n", KeyState::Next, NOW)
        .await
        .unwrap();
    let mut install = store.begin_alone().await;
    tls::install_certificate(
        &mut install,
        certificate(CertSource::SelfSigned, next.id),
        NOW,
    )
    .await
    .unwrap();
    let drop = tokio::spawn({
        let store = store.clone();
        let id = next.id;
        async move { store.drop_next_tls_key(id).await }
    });
    wait_for_waiter(&mut install, "the drop did not wait for the install").await;
    commit(install).await;
    drop.await.unwrap().unwrap();
    let keys = store.tls_keys().await.unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].state, KeyState::Retired);

    // The other way round.
    let next = store
        .add_tls_key(KeyType::EcdsaP256, b"m", KeyState::Next, NOW)
        .await
        .unwrap();
    let mut dropping = store.begin_alone().await;
    sqlx::query("SELECT id FROM tls_key WHERE state = 'next' FOR UPDATE")
        .execute(&mut dropping)
        .await
        .unwrap();
    sqlx::query("DELETE FROM tls_key WHERE id = $1")
        .bind(next.id)
        .execute(&mut dropping)
        .await
        .unwrap();
    let install = tokio::spawn({
        let store = store.clone();
        async move {
            store
                .install_certificate(certificate(CertSource::SelfSigned, next.id), NOW)
                .await
        }
    });
    wait_for_waiter(&mut dropping, "the install did not wait for the drop").await;
    commit(dropping).await;
    assert!(matches!(
        install.await.unwrap(),
        Err(StoreError::Backend(_))
    ));
}

/// The TLS store's part of the conformance suite on its own, for working
/// on this store (`tests::conformance` runs it with the rest).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "part of tests::conformance; run alone with --ignored"]
async fn tls_conformance_alone() {
    rp_store::conformance::run_tls(&|| async {
        Arc::new(testing::store().await) as Arc<dyn Store>
    })
    .await;
}

/// Rule 6: an upload changes the key, the source, the epoch and the
/// certificate together, or nothing.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_is_all_or_nothing() {
    let store = Arc::new(testing::store().await);
    let tls: &dyn TlsStore = &*store;
    tls.put_tls_settings(update(), NOW).await.unwrap();
    let old = tls
        .add_tls_key(KeyType::EcdsaP256, b"old", KeyState::Current, NOW)
        .await
        .unwrap();
    tls.add_tls_key(KeyType::EcdsaP256, b"staged", KeyState::Next, NOW)
        .await
        .unwrap();

    // A key that is no longer current: refused, and nothing changed.
    let refused = tls
        .upload_certificate(
            UploadKey::Current(old.id + 100),
            certificate(CertSource::Uploaded, 0),
            None,
            NOW + 1,
        )
        .await;
    assert!(
        matches!(refused, Err(StoreError::Conflict(_))),
        "an upload naming a key that is no longer current is a conflict"
    );
    let settings = tls.tls_settings().await.unwrap().unwrap();
    assert_eq!((settings.epoch, settings.source), (1, CertSource::Acme));
    assert_eq!(tls.current_certificate().await.unwrap(), None);
    assert_eq!(tls.tls_keys().await.unwrap().len(), 2);

    // A new key: it is current, the staged one is gone, the old retired.
    let generation = tls
        .upload_certificate(
            UploadKey::New {
                key_type: KeyType::Rsa2048,
                pkcs8: b"uploaded".to_vec(),
            },
            certificate(CertSource::Uploaded, 0),
            None,
            NOW + 2,
        )
        .await
        .unwrap();
    let settings = tls.tls_settings().await.unwrap().unwrap();
    assert_eq!((settings.epoch, settings.source), (2, CertSource::Uploaded));
    let keys = tls.tls_keys().await.unwrap();
    let current = keys.iter().find(|k| k.state == KeyState::Current).unwrap();
    assert_eq!(current.pkcs8, b"uploaded");
    assert!(keys.iter().all(|k| k.state != KeyState::Next));
    assert_eq!(
        keys.iter().find(|k| k.id == old.id).unwrap().state,
        KeyState::Retired
    );
    let served = tls.current_certificate().await.unwrap().unwrap();
    assert_eq!((served.generation, served.key_id), (generation, current.id));
    assert_eq!(served.source, CertSource::Uploaded);

    // The same key again: kept, and only the certificate is new.
    let again = tls
        .upload_certificate(
            UploadKey::Current(current.id),
            certificate(CertSource::Uploaded, 0),
            Some(generation),
            NOW + 3,
        )
        .await
        .unwrap();
    assert!(again > generation);
    assert_eq!(tls.tls_keys().await.unwrap().len(), keys.len());
}

/// The placeholder checks for a certificate under the install lock: it
/// waits for an upload under way, then sees its certificate and installs
/// nothing, so the upload is not numbered below a placeholder.
#[tokio::test(flavor = "multi_thread")]
async fn the_placeholder_waits_for_an_install_under_way() {
    let (store, _, key) = leased().await;
    let mut upload = store.begin_alone().await;
    let uploaded =
        tls::install_certificate(&mut upload, certificate(CertSource::Uploaded, key), NOW)
            .await
            .unwrap();
    let placeholder = tokio::spawn({
        let store = store.clone();
        async move {
            store
                .install_placeholder(certificate(CertSource::SelfSigned, key), NOW)
                .await
        }
    });
    wait_for_waiter(&mut upload, "the placeholder did not wait").await;
    commit(upload).await;
    assert_eq!(placeholder.await.unwrap().unwrap(), None);
    assert_eq!(
        store
            .current_certificate()
            .await
            .unwrap()
            .unwrap()
            .generation,
        uploaded
    );
}

/// A controller that lost the lease cannot withdraw the next holder's
/// answer: the lease is checked in the delete's transaction.
#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawal_without_the_lease_removes_nothing() {
    let (store, guard, _) = leased().await;
    assert!(
        store
            .put_challenge(&guard, challenge(guard.epoch))
            .await
            .unwrap()
    );
    let stored = challenge(guard.epoch);
    // The lease passes to node-b, which publishes the same token again.
    assert!(
        store
            .claim_job(ACME_LEASE, "node-b", NOW + 700, NOW + 1300)
            .await
            .unwrap()
    );
    let b = LeaseGuard {
        owner: "node-b".into(),
        now: NOW + 701,
        ..guard.clone()
    };
    assert!(store.put_challenge(&b, stored.clone()).await.unwrap());
    // node-a's late withdrawal removes nothing.
    let late = LeaseGuard {
        now: NOW + 702,
        ..guard.clone()
    };
    assert!(
        !store
            .withdraw_challenge(&late, &stored.name, stored.kind, &stored.token)
            .await
            .unwrap()
    );
    assert_eq!(
        store
            .challenges_for(&stored.name, stored.kind, NOW + 702)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// Rule 7 at the moment it matters: an install under way when an upload
/// decided against the generation before it reaches its check. The upload
/// waits for the install lock, then sees the new generation and changes
/// nothing.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_waits_for_an_install_under_way_and_then_fails() {
    let store = Arc::new(testing::store().await);
    store.put_tls_settings(update(), NOW).await.unwrap();
    let key = store
        .add_tls_key(KeyType::EcdsaP256, b"k", KeyState::Current, NOW)
        .await
        .unwrap();
    let decided_against = store.certificate_generation().await.unwrap();
    let epoch = store.tls_settings().await.unwrap().unwrap().epoch;
    let mut install = store.begin_alone().await;
    tls::install_certificate(
        &mut install,
        certificate(CertSource::SelfSigned, key.id),
        NOW,
    )
    .await
    .unwrap();
    let upload = tokio::spawn({
        let store = store.clone();
        async move {
            store
                .upload_certificate(
                    UploadKey::New {
                        key_type: KeyType::EcdsaP256,
                        pkcs8: b"uploaded".to_vec(),
                    },
                    certificate(CertSource::Uploaded, 0),
                    decided_against,
                    NOW,
                )
                .await
        }
    });
    wait_for_waiter(&mut install, "the upload did not wait for the install").await;
    commit(install).await;
    assert!(matches!(
        upload.await.unwrap(),
        Err(StoreError::Conflict("tls_certificate"))
    ));
    let served = store.current_certificate().await.unwrap().unwrap();
    assert_eq!(served.source, CertSource::SelfSigned);
    assert_eq!(store.tls_settings().await.unwrap().unwrap().epoch, epoch);
    assert_eq!(store.tls_keys().await.unwrap().len(), 1);
}

/// Rule 8 at the moment it matters: an upload under way (the source
/// becoming `uploaded`) when a key is staged. The staging waits for the
/// settings row, then sees the new source and stages nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_staging_waits_for_an_upload_under_way_and_then_fails() {
    let store = Arc::new(testing::store().await);
    store.put_tls_settings(update(), NOW).await.unwrap();
    let key = store
        .add_tls_key(KeyType::EcdsaP256, b"k", KeyState::Current, NOW)
        .await
        .unwrap();
    let mut upload = store.begin_alone().await;
    tls::install_certificate(&mut upload, certificate(CertSource::Uploaded, key.id), NOW)
        .await
        .unwrap();
    let stage = tokio::spawn({
        let store = store.clone();
        async move {
            store
                .add_tls_key(KeyType::EcdsaP256, b"n", KeyState::Next, NOW)
                .await
        }
    });
    wait_for_waiter(&mut upload, "the staging did not wait for the upload").await;
    commit(upload).await;
    assert!(matches!(
        stage.await.unwrap(),
        Err(StoreError::Conflict("tls_source"))
    ));
    assert_eq!(store.tls_keys().await.unwrap().len(), 1);
}

/// A drop of the staged key under way when a switch reads it: the switch
/// reads the staged key under its row lock, so it waits, finds it gone
/// and changes nothing (the current key is not retired for a key that is
/// not there).
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_waits_for_a_drop_under_way_and_changes_nothing() {
    let store = Arc::new(testing::store().await);
    let settings = store
        .put_tls_settings(update(), NOW)
        .await
        .unwrap()
        .settings;
    let current = store
        .add_tls_key(KeyType::EcdsaP256, b"c", KeyState::Current, NOW)
        .await
        .unwrap();
    let next = store
        .add_tls_key(KeyType::EcdsaP256, b"n", KeyState::Next, NOW)
        .await
        .unwrap();
    let mut dropping = store.begin_alone().await;
    sqlx::query("SELECT id FROM tls_key WHERE state = 'next' FOR UPDATE")
        .execute(&mut dropping)
        .await
        .unwrap();
    sqlx::query("DELETE FROM tls_key WHERE id = $1")
        .bind(next.id)
        .execute(&mut dropping)
        .await
        .unwrap();
    let switch = tokio::spawn({
        let store = store.clone();
        async move { store.switch_tls_key(next.id, None, NOW).await }
    });
    wait_for_waiter(&mut dropping, "the switch did not wait for the drop").await;
    commit(dropping).await;
    assert!(switch.await.unwrap().is_err());
    let keys = store.tls_keys().await.unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].id, current.id);
    assert_eq!(keys[0].state, KeyState::Current);
    assert_eq!(
        store.tls_settings().await.unwrap().unwrap().epoch,
        settings.epoch
    );
}

/// Rule 8: a save that keeps the binding waits for a save under way and
/// keeps the binding that one stores: with no settings row yet (ordered
/// by the settings save lock) and with one (its row lock).
#[tokio::test(flavor = "multi_thread")]
async fn a_keeping_save_waits_for_a_save_under_way() {
    for with_row in [false, true] {
        let store = Arc::new(testing::store().await);
        if with_row {
            store.put_tls_settings(update(), NOW).await.unwrap();
        }
        let binding = rp_store::tls::Eab {
            key_id: "other".into(),
            hmac_key: uuid::Uuid::now_v7().simple().to_string(),
        };
        let mut held = store.begin_alone().await;
        let setting = TlsSettingsUpdate {
            eab: EabUpdate::Set(binding.clone()),
            ..update()
        };
        tls::put_tls_settings(&mut held, setting, NOW)
            .await
            .unwrap();
        let keeping = tokio::spawn({
            let store = store.clone();
            async move {
                let keep = TlsSettingsUpdate {
                    eab: EabUpdate::Keep,
                    ..update()
                };
                store.put_tls_settings(keep, NOW).await.unwrap()
            }
        });
        wait_for_waiter(&mut held, "the keeping save did not wait").await;
        commit(held).await;
        let kept = keeping.await.unwrap();
        assert!(kept.changed, "with_row {with_row}");
        assert_eq!(kept.settings.eab, Some(binding), "with_row {with_row}");
    }
}

/// Rule 8 against the other writers of the settings row: an upload under
/// way (a new epoch, the source `uploaded`) when a compare-and-set save of
/// the epoch before it runs. The save reads the row under its lock, so it
/// waits, sees the new epoch and writes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_compare_and_set_save_waits_for_an_upload_under_way() {
    let store = Arc::new(testing::store().await);
    let read = store
        .put_tls_settings(update(), NOW)
        .await
        .unwrap()
        .settings;
    let key = store
        .add_tls_key(KeyType::EcdsaP256, b"k", KeyState::Current, NOW)
        .await
        .unwrap();
    let mut upload = store.begin_alone().await;
    tls::install_certificate(&mut upload, certificate(CertSource::Uploaded, key.id), NOW)
        .await
        .unwrap();
    let save = tokio::spawn({
        let store = store.clone();
        async move {
            let save = TlsSettingsUpdate {
                expected_epoch: rp_store::tls::ExpectedEpoch::Epoch(read.epoch),
                account_credentials: None,
                ..update()
            };
            store.put_tls_settings(save, NOW).await
        }
    });
    wait_for_waiter(&mut upload, "the save did not wait for the upload").await;
    commit(upload).await;
    assert!(matches!(
        save.await.unwrap(),
        Err(StoreError::Conflict("tls_settings"))
    ));
    let settings = store.tls_settings().await.unwrap().unwrap();
    assert_eq!(settings.source, CertSource::Uploaded);
    assert_eq!(settings.epoch, read.epoch + 1);
}

/// Rule 8 with no settings row yet: an upload under way makes the row,
/// and a save that expects no settings waits for it (the settings lock is
/// taken by every writer that can make the row), then finds the row and
/// writes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_first_save_waits_for_an_upload_making_the_row() {
    let store = Arc::new(testing::store().await);
    let key = store
        .add_tls_key(KeyType::EcdsaP256, b"k", KeyState::Current, NOW)
        .await
        .unwrap();
    let mut upload = store.begin_alone().await;
    tls::install_certificate(&mut upload, certificate(CertSource::Uploaded, key.id), NOW)
        .await
        .unwrap();
    let save = tokio::spawn({
        let store = store.clone();
        async move {
            let save = TlsSettingsUpdate {
                expected_epoch: rp_store::tls::ExpectedEpoch::NoSettings,
                account_credentials: None,
                ..update()
            };
            store.put_tls_settings(save, NOW).await
        }
    });
    wait_for_waiter(&mut upload, "the save did not wait for the upload").await;
    commit(upload).await;
    assert!(matches!(
        save.await.unwrap(),
        Err(StoreError::Conflict("tls_settings"))
    ));
    let settings = store.tls_settings().await.unwrap().unwrap();
    assert_eq!(settings.source, CertSource::Uploaded);
    assert_eq!(settings.epoch, 1);
}

/// The race tests' wait counts only this store's backends: advisory locks
/// are database-wide, and a backend of another test waiting for one this
/// test holds is no sign that this test's own call is waiting.
#[tokio::test(flavor = "multi_thread")]
async fn only_this_stores_waiters_count() {
    let ours = Arc::new(testing::store().await);
    let theirs = Arc::new(testing::store().await);
    let mut held = ours.begin_alone().await;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(tls::INSTALL_LOCK)
        .execute(&mut held)
        .await
        .unwrap();
    // Each waiter commits as soon as it has the lock, so the order in
    // which they get it does not matter for the cleanup.
    let take_and_commit = |mut conn: sqlx::PgConnection| async move {
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(tls::INSTALL_LOCK)
            .execute(&mut conn)
            .await
            .unwrap();
        commit(conn).await;
    };
    let mut other = theirs.begin_alone().await;
    let other_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut other)
        .await
        .unwrap();
    let other_waits = tokio::spawn(take_and_commit(other));
    // That backend, and no other test's, is waiting before ours starts.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_locks WHERE NOT granted AND pid = $1 \
             AND pg_backend_pid() = ANY(pg_blocking_pids(pid))",
        )
        .bind(other_pid)
        .fetch_one(&mut held)
        .await
        .unwrap();
        if waiting > 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the other store never waited"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(testing::waiters_of_this_store(&mut held).await, 0);
    // One of ours: counted.
    let mine = ours.begin_alone().await;
    let mine_waits = tokio::spawn(take_and_commit(mine));
    wait_for_waiter(&mut held, "our own backend did not wait").await;
    assert_eq!(testing::waiters_of_this_store(&mut held).await, 1);
    commit(held).await;
    other_waits.await.unwrap();
    mine_waits.await.unwrap();
}
