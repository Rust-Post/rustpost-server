//! What every [`TlsStore`] keeps (the rules in [`crate::tls`]), run by
//! [`crate::conformance::run_all`]. The concurrent checks race real tasks
//! and then look at what was committed; a store that keeps the rules
//! passes every interleaving, and one that does not fails most runs. The
//! PostgreSQL store has deterministic versions of the races in its own
//! tests, which hold a lock open at the step that matters.

use crate::tls::{
    ACME_LEASE, CertSource, ChallengeKind, Eab, EabUpdate, ExpectedEpoch, KeyState, KeyType,
    LeaseGuard, NewCertificate, StoredChallenge, TlsSettingsUpdate, UploadKey,
};
use crate::{Store, StoreError};
use std::sync::Arc;

const NOW: i64 = 1_000_000;

/// ACME settings with `names`, different from every earlier call (a new
/// contact each time), so that storing them is a change.
fn acme_update(names: &[&str]) -> TlsSettingsUpdate {
    static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let call = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    TlsSettingsUpdate {
        source: CertSource::Acme,
        directory_url: Some("https://acme.test/directory".into()),
        contact: Some(format!("mailto:postmaster+{call}@example.test")),
        eab: EabUpdate::Clear,
        challenge: ChallengeKind::TlsAlpn01,
        key_type: KeyType::EcdsaP256,
        names: names.iter().map(|n| (*n).to_owned()).collect(),
        expected_epoch: crate::tls::ExpectedEpoch::Any,
        account_credentials: None,
    }
}

/// A current key, for certificates to name.
async fn current_key(store: &dyn Store) -> i64 {
    store
        .tls()
        .add_tls_key(KeyType::EcdsaP256, b"current key", KeyState::Current, NOW)
        .await
        .unwrap()
        .id
}

fn certificate(source: CertSource, key_id: i64, tag: &str) -> NewCertificate {
    NewCertificate {
        source,
        key_id,
        chain_pem: format!("-----BEGIN CERTIFICATE-----\n{tag}\n-----END CERTIFICATE-----\n"),
        names: vec!["mail.example.test".into()],
        not_before: NOW - 10,
        not_after: NOW + 90 * 86_400,
    }
}

fn challenge(name: &str, token: &str, epoch: i64, expires_at: i64) -> StoredChallenge {
    StoredChallenge {
        name: name.into(),
        kind: ChallengeKind::TlsAlpn01,
        token: token.into(),
        key_authorization: format!("{token}.thumb"),
        epoch,
        expires_at,
    }
}

/// Settings with ACME, the `acme` lease held by `node-a` until `NOW + 600`,
/// and a guard that holds.
async fn leased(store: &dyn Store) -> (LeaseGuard, i64) {
    let settings = store
        .tls()
        .put_tls_settings(acme_update(&[]), NOW)
        .await
        .unwrap()
        .settings;
    assert!(
        store
            .claim_job(ACME_LEASE, "node-a", NOW, NOW + 600)
            .await
            .unwrap()
    );
    let key = current_key(store).await;
    (
        LeaseGuard {
            epoch: settings.epoch,
            owner: "node-a".into(),
            now: NOW + 1,
        },
        key,
    )
}

/// Rule 1, and the settings round trip.
pub(crate) async fn settings_changes_bump_the_epoch(store: Arc<dyn Store>) {
    let tls = store.tls();
    assert_eq!(tls.tls_settings().await.unwrap(), None);
    let mut update = acme_update(&["autoconfig.example.test"]);
    let binding = Eab {
        key_id: "kid".into(),
        hmac_key: generated_hmac(),
    };
    update.eab = EabUpdate::Set(binding.clone());
    let first = tls.put_tls_settings(update.clone(), NOW).await.unwrap();
    assert!(first.changed);
    let first = first.settings;
    assert_eq!(first.epoch, 1);
    assert_eq!(first.eab, Some(binding.clone()));
    assert_eq!(first.names, ["autoconfig.example.test"]);
    assert_eq!(first.renew_requested_at, None);
    assert_eq!(tls.tls_settings().await.unwrap(), Some(first.clone()));

    // The same settings again are no change (rule 8): nothing is written,
    // the epoch stays. Keeping the binding for the same directory is the
    // same settings too.
    for eab in [EabUpdate::Set(binding.clone()), EabUpdate::Keep] {
        let again = TlsSettingsUpdate {
            eab,
            ..update.clone()
        };
        let written = tls.put_tls_settings(again, NOW + 1).await.unwrap();
        assert!(!written.changed);
        assert_eq!(written.settings, first);
    }
    // Another value is a change; a kept binding stays.
    let other = TlsSettingsUpdate {
        names: Vec::new(),
        eab: EabUpdate::Keep,
        ..update.clone()
    };
    let second = tls.put_tls_settings(other, NOW + 1).await.unwrap();
    assert!(second.changed);
    let second = second.settings;
    assert_eq!(second.epoch, 2);
    assert_eq!(second.updated_at, NOW + 1);
    assert_eq!(second.eab, Some(binding));

    // "Renew now" is not a change of the settings.
    tls.request_renewal(NOW + 2).await.unwrap();
    let requested = tls.tls_settings().await.unwrap().unwrap();
    assert_eq!(requested.renew_requested_at, Some(NOW + 2));
    assert_eq!(requested.epoch, 2);
    // Only the request it was made for is cleared.
    tls.clear_renewal_request(NOW + 1).await.unwrap();
    assert_eq!(
        tls.tls_settings()
            .await
            .unwrap()
            .unwrap()
            .renew_requested_at,
        Some(NOW + 2)
    );
    tls.clear_renewal_request(NOW + 2).await.unwrap();
    assert_eq!(
        tls.tls_settings()
            .await
            .unwrap()
            .unwrap()
            .renew_requested_at,
        None
    );

    // A key switch is a change.
    let key = current_key(&*store).await;
    let next = tls
        .stage_tls_key(KeyType::EcdsaP256, b"next", None, NOW)
        .await
        .unwrap();
    let switched = tls.switch_tls_key(next.id, None, NOW + 3).await.unwrap();
    assert_eq!(switched.epoch, 3);
    assert_eq!(switched.source, CertSource::Acme);

    // So is an upload, which also becomes the source; a self-signed
    // certificate changes nothing.
    tls.install_certificate(certificate(CertSource::SelfSigned, key, "s"), NOW + 4)
        .await
        .unwrap();
    assert_eq!(tls.tls_settings().await.unwrap().unwrap().epoch, 3);
    tls.install_certificate(certificate(CertSource::Uploaded, key, "u"), NOW + 5)
        .await
        .unwrap();
    let uploaded = tls.tls_settings().await.unwrap().unwrap();
    assert_eq!(uploaded.epoch, 4);
    assert_eq!(uploaded.source, CertSource::Uploaded);
    assert_eq!(uploaded.directory_url, switched.directory_url);
}

/// A switch without a staged key changes nothing.
pub(crate) async fn a_key_switch_needs_a_staged_key(store: Arc<dyn Store>) {
    let tls = store.tls();
    let before = tls
        .put_tls_settings(acme_update(&[]), NOW)
        .await
        .unwrap()
        .settings;
    current_key(&*store).await;
    assert!(matches!(
        tls.switch_tls_key(1, None, NOW).await,
        Err(StoreError::NotFound(_))
    ));
    assert_eq!(tls.tls_settings().await.unwrap(), Some(before));
}

/// Rule 2, one call at a time: every part of the guard is checked.
pub(crate) async fn guarded_writes_need_the_epoch_and_the_lease(store: Arc<dyn Store>) {
    let tls = store.tls();
    let (guard, key) = leased(&*store).await;
    let expired = LeaseGuard {
        now: NOW + 600,
        ..guard.clone()
    };
    let other = LeaseGuard {
        owner: "node-b".into(),
        ..guard.clone()
    };
    let stale = LeaseGuard {
        epoch: guard.epoch - 1,
        ..guard.clone()
    };
    let ahead = LeaseGuard {
        epoch: guard.epoch + 1,
        ..guard.clone()
    };
    for bad in [&expired, &other, &stale, &ahead] {
        assert!(
            !tls.save_acme_state(bad, "{\"x\":1}").await.unwrap(),
            "{bad:?}"
        );
        assert!(
            !tls.put_challenge(
                bad,
                challenge("mail.example.test", "t", bad.epoch, NOW + 99)
            )
            .await
            .unwrap(),
            "{bad:?}"
        );
        assert_eq!(
            tls.install_acme_certificate(bad, certificate(CertSource::Acme, key, "a"))
                .await
                .unwrap(),
            None,
            "{bad:?}"
        );
    }
    assert_eq!(tls.acme_state().await.unwrap(), None);
    assert_eq!(tls.certificate_generation().await.unwrap(), None);
    assert!(
        tls.challenges_for("mail.example.test", ChallengeKind::TlsAlpn01, NOW)
            .await
            .unwrap()
            .is_empty()
    );

    // The guard that holds writes.
    assert!(tls.save_acme_state(&guard, "{\"x\": 2}").await.unwrap());
    let state: serde_like::Value = serde_like::parse(&tls.acme_state().await.unwrap().unwrap());
    assert_eq!(state, serde_like::parse("{\"x\":2}"));
    assert!(
        tls.put_challenge(
            &guard,
            challenge("mail.example.test", "t", guard.epoch, NOW + 99)
        )
        .await
        .unwrap()
    );
    let generation = tls
        .install_acme_certificate(&guard, certificate(CertSource::Acme, key, "a"))
        .await
        .unwrap()
        .expect("the guard holds");
    let current = tls.current_certificate().await.unwrap().unwrap();
    assert_eq!(current.generation, generation);
    assert_eq!(current.source, CertSource::Acme);
    assert_eq!(current.installed_at, guard.now);

    // Another node that took the expired lease holds it now, and the old
    // holder's guard no longer does.
    assert!(
        store
            .claim_job(ACME_LEASE, "node-b", NOW + 600, NOW + 1200)
            .await
            .unwrap()
    );
    let late = LeaseGuard {
        now: NOW + 2,
        ..guard.clone()
    };
    assert!(!tls.save_acme_state(&late, "{}").await.unwrap());
    let taken = LeaseGuard {
        now: NOW + 601,
        ..other
    };
    assert!(tls.save_acme_state(&taken, "{}").await.unwrap());
}

/// Rule 2 without settings: no epoch can match.
pub(crate) async fn guarded_writes_need_settings(store: Arc<dyn Store>) {
    let tls = store.tls();
    let key = current_key(&*store).await;
    let guard = LeaseGuard {
        epoch: 1,
        owner: "node-a".into(),
        now: NOW,
    };
    assert!(
        store
            .claim_job(ACME_LEASE, "node-a", NOW, NOW + 600)
            .await
            .unwrap()
    );
    assert!(!tls.save_acme_state(&guard, "{}").await.unwrap());
    assert_eq!(
        tls.install_acme_certificate(&guard, certificate(CertSource::Acme, key, "a"))
            .await
            .unwrap(),
        None
    );
    tls.put_tls_settings(acme_update(&[]), NOW).await.unwrap();
    assert!(tls.save_acme_state(&guard, "{}").await.unwrap());
}

/// Rule 2 without a lease: nobody holds it.
pub(crate) async fn guarded_writes_need_a_lease(store: Arc<dyn Store>) {
    let tls = store.tls();
    let settings = tls
        .put_tls_settings(acme_update(&[]), NOW)
        .await
        .unwrap()
        .settings;
    let guard = LeaseGuard {
        epoch: settings.epoch,
        owner: "node-a".into(),
        now: NOW,
    };
    assert!(!tls.save_acme_state(&guard, "{}").await.unwrap());
    // Another job's lease is not this one.
    assert!(
        store
            .claim_job("other-job", "node-a", NOW, NOW + 600)
            .await
            .unwrap()
    );
    assert!(!tls.save_acme_state(&guard, "{}").await.unwrap());
    assert!(
        store
            .claim_job(ACME_LEASE, "node-a", NOW, NOW + 600)
            .await
            .unwrap()
    );
    assert!(tls.save_acme_state(&guard, "{}").await.unwrap());
}

/// Rule 3: installs of any source, one after another, number up; the
/// current certificate is the highest.
pub(crate) async fn generations_only_grow(store: Arc<dyn Store>) {
    let tls = store.tls();
    let (guard, key) = leased(&*store).await;
    let a = tls
        .install_certificate(certificate(CertSource::SelfSigned, key, "a"), NOW)
        .await
        .unwrap();
    let b = tls
        .install_acme_certificate(&guard, certificate(CertSource::Acme, key, "b"))
        .await
        .unwrap()
        .unwrap();
    let c = tls
        .install_certificate(certificate(CertSource::Uploaded, key, "c"), NOW)
        .await
        .unwrap();
    assert!(a < b && b < c, "{a} {b} {c}");
    assert_eq!(tls.certificate_generation().await.unwrap(), Some(c));
    let current = tls.current_certificate().await.unwrap().unwrap();
    assert_eq!(current.generation, c);
    assert_eq!(current.source, CertSource::Uploaded);
    assert!(current.chain_pem.contains("\nc\n"));
    assert_eq!(current.key_id, key);
    assert_eq!(current.names, ["mail.example.test"]);
    // An ACME certificate only goes in under a guard.
    assert!(
        tls.install_certificate(certificate(CertSource::Acme, key, "d"), NOW)
            .await
            .is_err()
    );
}

/// Rule 3 under concurrency: installs at once all get in, each with a
/// generation of its own, and the current one is the highest.
pub(crate) async fn concurrent_installs_get_distinct_generations(store: Arc<dyn Store>) {
    let (guard, key) = leased(&*store).await;
    let mut tasks = Vec::new();
    for i in 0..8 {
        let (store, guard) = (store.clone(), guard.clone());
        tasks.push(tokio::spawn(async move {
            let tls = store.tls();
            // Not uploads: they bump the epoch, which the ACME installs'
            // guard needs to keep.
            if i % 2 == 0 {
                tls.install_acme_certificate(&guard, certificate(CertSource::Acme, key, "a"))
                    .await
                    .unwrap()
                    .expect("the guard holds")
            } else {
                tls.install_certificate(certificate(CertSource::SelfSigned, key, "s"), NOW)
                    .await
                    .unwrap()
            }
        }));
    }
    let mut generations = Vec::new();
    for task in tasks {
        generations.push(task.await.unwrap());
    }
    generations.sort_unstable();
    let highest = *generations.last().unwrap();
    generations.dedup();
    assert_eq!(generations.len(), 8, "a generation was handed out twice");
    let tls = store.tls();
    assert_eq!(tls.certificate_generation().await.unwrap(), Some(highest));
    assert_eq!(
        tls.current_certificate().await.unwrap().unwrap().generation,
        highest
    );
}

/// Rule 2 under concurrency: guarded writes of an epoch race the settings
/// change that ends it. Once the change has returned, what the store holds
/// is final for that epoch: no write of the old epoch lands after it.
pub(crate) async fn a_settings_change_racing_guarded_writes_wins_for_good(store: Arc<dyn Store>) {
    let (_, key) = leased(&*store).await;
    for round in 0..12 {
        let tls = store.tls();
        let epoch = tls.tls_settings().await.unwrap().unwrap().epoch;
        let guard = LeaseGuard {
            epoch,
            owner: "node-a".into(),
            now: NOW + 1,
        };
        // The writer: saves and installs until its guard fails.
        let writer = {
            let (store, guard) = (store.clone(), guard.clone());
            tokio::spawn(async move {
                let tls = store.tls();
                let mut seq = 0u64;
                let mut generations = Vec::new();
                loop {
                    seq += 1;
                    let saved = tls
                        .save_acme_state(&guard, &format!("{{\"round\":{round},\"seq\":{seq}}}"))
                        .await
                        .unwrap();
                    let installed = tls
                        .install_acme_certificate(&guard, certificate(CertSource::Acme, key, "w"))
                        .await
                        .unwrap();
                    generations.extend(installed);
                    if !saved && installed.is_none() {
                        return generations;
                    }
                    tokio::task::yield_now().await;
                }
            })
        };
        // The change, after a few writes.
        for _ in 0..(round % 4) {
            tokio::task::yield_now().await;
        }
        let changed = tls
            .put_tls_settings(acme_update(&[]), NOW)
            .await
            .unwrap()
            .settings;
        assert_eq!(changed.epoch, epoch + 1);
        let state_after = tls.acme_state().await.unwrap();
        let generation_after = tls.certificate_generation().await.unwrap();
        let installed = writer.await.unwrap();
        assert_eq!(
            tls.acme_state().await.unwrap(),
            state_after,
            "round {round}: a save of epoch {epoch} landed after the change returned"
        );
        assert_eq!(
            tls.certificate_generation().await.unwrap(),
            generation_after,
            "round {round}: an install of epoch {epoch} landed after the change returned"
        );
        assert!(installed.iter().all(|g| Some(*g) <= generation_after));
    }
}

/// Rule 2 under concurrency: a node whose lease ran out keeps writing
/// while another node takes the lease over. Once the takeover has
/// returned, nothing of the old holder lands.
pub(crate) async fn a_lease_takeover_racing_a_save_wins_for_good(store: Arc<dyn Store>) {
    let (guard, key) = leased(&*store).await;
    let tls = store.tls();
    for round in 0..12i64 {
        // node-a holds the lease until `until`; its clock says it still
        // does, node-b's says it ran out.
        let until = NOW + 1_000 * (round + 1);
        let (holder, taker) = if round % 2 == 0 {
            ("node-a", "node-b")
        } else {
            ("node-b", "node-a")
        };
        assert!(
            store
                .claim_job(ACME_LEASE, holder, until - 500, until)
                .await
                .unwrap(),
            "round {round}"
        );
        let guard = LeaseGuard {
            epoch: guard.epoch,
            owner: holder.into(),
            now: until - 1,
        };
        let writer = {
            let (store, guard) = (store.clone(), guard.clone());
            tokio::spawn(async move {
                let tls = store.tls();
                let mut seq = 0u64;
                loop {
                    seq += 1;
                    let state = format!("{{\"round\":{round},\"seq\":{seq}}}");
                    let saved = tls.save_acme_state(&guard, &state).await.unwrap();
                    let challenge = challenge(
                        "mail.example.test",
                        &format!("t{round}-{seq}"),
                        guard.epoch,
                        i64::MAX,
                    );
                    let put = tls.put_challenge(&guard, challenge).await.unwrap();
                    let installed = tls
                        .install_acme_certificate(&guard, certificate(CertSource::Acme, key, "w"))
                        .await
                        .unwrap();
                    if !saved && !put && installed.is_none() {
                        return;
                    }
                    tokio::task::yield_now().await;
                }
            })
        };
        for _ in 0..(round % 4) {
            tokio::task::yield_now().await;
        }
        assert!(
            store
                .claim_job(ACME_LEASE, taker, until, until + 500)
                .await
                .unwrap()
        );
        let state_after = tls.acme_state().await.unwrap();
        let generation_after = tls.certificate_generation().await.unwrap();
        let challenges_after = tls
            .challenges_for("mail.example.test", ChallengeKind::TlsAlpn01, NOW)
            .await
            .unwrap()
            .len();
        writer.await.unwrap();
        assert_eq!(
            tls.acme_state().await.unwrap(),
            state_after,
            "round {round}"
        );
        assert_eq!(
            tls.certificate_generation().await.unwrap(),
            generation_after,
            "round {round}"
        );
        assert_eq!(
            tls.challenges_for("mail.example.test", ChallengeKind::TlsAlpn01, NOW)
                .await
                .unwrap()
                .len(),
            challenges_after,
            "round {round}"
        );
    }
}

/// Rule 5, also when many nodes create the account at once.
pub(crate) async fn the_first_account_credentials_win(store: Arc<dyn Store>) {
    let tls = store.tls();
    let directory = "https://acme.test/directory";
    assert_eq!(tls.acme_account(directory).await.unwrap(), None);
    assert_eq!(
        tls.put_acme_account(directory, "first", NOW).await.unwrap(),
        "first"
    );
    assert_eq!(
        tls.put_acme_account(directory, "second", NOW)
            .await
            .unwrap(),
        "first"
    );
    assert_eq!(
        tls.acme_account(directory).await.unwrap().as_deref(),
        Some("first")
    );
    // Another directory has its own.
    assert_eq!(
        tls.put_acme_account("https://other.test/dir", "other", NOW)
            .await
            .unwrap(),
        "other"
    );

    let directory = "https://race.test/directory";
    let mut tasks = Vec::new();
    for i in 0..8 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            store
                .tls()
                .put_acme_account(directory, &format!("credentials-{i}"), NOW)
                .await
                .unwrap()
        }));
    }
    let mut answers = Vec::new();
    for task in tasks {
        answers.push(task.await.unwrap());
    }
    let stored = tls.acme_account(directory).await.unwrap().unwrap();
    assert!(stored.starts_with("credentials-"));
    assert!(answers.iter().all(|a| *a == stored), "{answers:?}");
}

/// Rule 4, one call at a time and at once.
pub(crate) async fn one_current_key_and_one_next_key(store: Arc<dyn Store>) {
    let tls = store.tls();
    tls.put_tls_settings(acme_update(&[]), NOW).await.unwrap();
    let first = tls
        .add_tls_key(KeyType::EcdsaP256, b"one", KeyState::Current, NOW)
        .await
        .unwrap();
    assert_eq!(first.state, KeyState::Current);
    assert_eq!(first.pkcs8, b"one");
    assert!(matches!(
        tls.add_tls_key(KeyType::EcdsaP256, b"two", KeyState::Current, NOW)
            .await,
        Err(StoreError::Conflict("tls_key"))
    ));
    assert!(
        tls.add_tls_key(KeyType::EcdsaP256, b"x", KeyState::Retired, NOW)
            .await
            .is_err()
    );

    // Many nodes stage a next key at once: one of them does.
    let mut tasks = Vec::new();
    for i in 0..8u8 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            store
                .tls()
                .stage_tls_key(KeyType::Rsa2048, &[i], None, NOW + 1)
                .await
        }));
    }
    let mut added = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(key) => {
                assert_eq!(key.state, KeyState::Next);
                added += 1;
            }
            Err(StoreError::Conflict("tls_key")) => {}
            Err(other) => panic!("{other}"),
        }
    }
    assert_eq!(added, 1);
    let keys = tls.tls_keys().await.unwrap();
    assert_eq!(keys.len(), 2);
    let next = keys.iter().find(|k| k.state == KeyState::Next).unwrap();
    assert_eq!(next.key_type, KeyType::Rsa2048);
    assert_eq!(next.first_seen_in_dns, None);

    tls.mark_tls_key_seen(next.id, NOW + 5).await.unwrap();
    // The first sighting stays.
    tls.mark_tls_key_seen(next.id, NOW + 9).await.unwrap();
    let seen = tls.tls_keys().await.unwrap();
    let seen = seen.iter().find(|k| k.id == next.id).unwrap();
    assert_eq!(seen.first_seen_in_dns, Some(NOW + 5));

    // A switch and a staging at once never leave two of a kind.
    let switch = {
        let store = store.clone();
        let id = next.id;
        tokio::spawn(async move { store.tls().switch_tls_key(id, Some(NOW + 5), NOW + 6).await })
    };
    let stage = {
        let store = store.clone();
        tokio::spawn(async move {
            store
                .tls()
                .stage_tls_key(KeyType::EcdsaP256, b"three", None, NOW + 6)
                .await
        })
    };
    switch.await.unwrap().unwrap();
    let staged = stage.await.unwrap();
    let keys = tls.tls_keys().await.unwrap();
    let count = |state| keys.iter().filter(|k| k.state == state).count();
    assert_eq!(count(KeyState::Current), 1);
    assert!(count(KeyState::Next) <= 1);
    let current = keys.iter().find(|k| k.state == KeyState::Current).unwrap();
    assert_eq!(current.id, next.id);
    let old = keys.iter().find(|k| k.id == first.id).unwrap();
    assert_eq!(old.state, KeyState::Retired);
    match &staged {
        Ok(key) => assert_eq!(count(KeyState::Next), 1, "{key:?}"),
        Err(StoreError::Conflict("tls_key")) => assert_eq!(count(KeyState::Next), 0),
        Err(other) => panic!("{other}"),
    }

    // Dropping the next key, twice, and staging again.
    if let Ok(staged) = &staged {
        tls.drop_next_tls_key(staged.id).await.unwrap();
    }
    assert!(matches!(
        tls.drop_next_tls_key(next.id).await,
        Err(StoreError::NotFound(_))
    ));
    let keys = tls.tls_keys().await.unwrap();
    assert!(keys.iter().all(|k| k.state != KeyState::Next));
    tls.stage_tls_key(KeyType::EcdsaP256, b"four", None, NOW + 7)
        .await
        .unwrap();
}

/// A staged key a certificate already names is retired, not deleted.
pub(crate) async fn a_dropped_key_in_use_is_retired(store: Arc<dyn Store>) {
    let tls = store.tls();
    tls.put_tls_settings(acme_update(&[]), NOW).await.unwrap();
    current_key(&*store).await;
    let next = tls
        .stage_tls_key(KeyType::EcdsaP256, b"next", None, NOW)
        .await
        .unwrap();
    tls.install_certificate(certificate(CertSource::SelfSigned, next.id, "n"), NOW)
        .await
        .unwrap();
    tls.drop_next_tls_key(next.id).await.unwrap();
    let keys = tls.tls_keys().await.unwrap();
    let kept = keys.iter().find(|k| k.id == next.id).unwrap();
    assert_eq!(kept.state, KeyState::Retired);
}

/// Rule 7: a key switch and a key drop act only on the staged key they
/// name, and an upload only replaces the generation it names. A change in
/// between (another administrator dropping the key and staging another,
/// another upload or an install) makes them change nothing.
pub(crate) async fn admin_changes_commit_only_against_their_baseline(store: Arc<dyn Store>) {
    let tls = store.tls();
    let settings = tls
        .put_tls_settings(acme_update(&[]), NOW)
        .await
        .unwrap()
        .settings;
    let current = current_key(&*store).await;
    let checked = tls
        .stage_tls_key(KeyType::EcdsaP256, b"checked", None, NOW)
        .await
        .unwrap();
    // Another administrator drops it and stages another.
    tls.drop_next_tls_key(checked.id).await.unwrap();
    let other = tls
        .stage_tls_key(KeyType::EcdsaP256, b"other", None, NOW)
        .await
        .unwrap();
    assert!(matches!(
        tls.switch_tls_key(checked.id, None, NOW).await,
        Err(StoreError::Conflict("tls_key"))
    ));
    assert!(matches!(
        tls.drop_next_tls_key(checked.id).await,
        Err(StoreError::Conflict("tls_key"))
    ));
    let keys = tls.tls_keys().await.unwrap();
    let state = |id: i64| keys.iter().find(|k| k.id == id).map(|k| k.state);
    assert_eq!(state(other.id), Some(KeyState::Next));
    assert_eq!(state(current), Some(KeyState::Current));
    assert_eq!(
        tls.tls_settings().await.unwrap().unwrap().epoch,
        settings.epoch
    );
    // The one that is staged goes through.
    tls.switch_tls_key(other.id, None, NOW).await.unwrap();

    // Uploads: decided against "no certificate", then against generation 1.
    let key = |name: &[u8]| UploadKey::New {
        key_type: KeyType::EcdsaP256,
        pkcs8: name.to_vec(),
    };
    let first = tls
        .install_certificate(certificate(CertSource::SelfSigned, other.id, "s"), NOW)
        .await
        .unwrap();
    let before = tls.tls_settings().await.unwrap().unwrap();
    let keys_before = tls.tls_keys().await.unwrap();
    assert!(matches!(
        tls.upload_certificate(
            key(b"a"),
            certificate(CertSource::Uploaded, 0, "a"),
            None,
            &|| NOW
        )
        .await,
        Err(StoreError::Conflict("tls_certificate"))
    ));
    assert_eq!(tls.tls_settings().await.unwrap(), Some(before));
    assert_eq!(tls.tls_keys().await.unwrap(), keys_before);
    assert_eq!(tls.certificate_generation().await.unwrap(), Some(first));
    let uploaded = tls
        .upload_certificate(
            key(b"b"),
            certificate(CertSource::Uploaded, 0, "b"),
            Some(first),
            &|| NOW,
        )
        .await
        .unwrap();
    // A second upload decided before the first committed changes nothing.
    assert!(matches!(
        tls.upload_certificate(
            key(b"c"),
            certificate(CertSource::Uploaded, 0, "c"),
            Some(first),
            &|| NOW
        )
        .await,
        Err(StoreError::Conflict("tls_certificate"))
    ));
    let served = tls.current_certificate().await.unwrap().unwrap();
    assert_eq!(served.generation, uploaded);
    assert!(served.chain_pem.contains("\nb\n"));
}

/// Rule 8: a binding kept is the one stored when the write commits, for
/// the same directory only; a cleared one is gone.
pub(crate) async fn a_kept_binding_is_the_stored_one(store: Arc<dyn Store>) {
    let tls = store.tls();
    let hmac = generated_hmac();
    let eab = |id: &str| Eab {
        key_id: id.into(),
        hmac_key: hmac.clone(),
    };
    let mut first = acme_update(&[]);
    first.eab = EabUpdate::Set(eab("first"));
    tls.put_tls_settings(first, NOW).await.unwrap();
    // Another administrator stores another binding meanwhile.
    let mut other = acme_update(&[]);
    other.eab = EabUpdate::Set(eab("other"));
    tls.put_tls_settings(other, NOW).await.unwrap();
    // A change made without a binding keeps the one stored now.
    let kept = tls
        .put_tls_settings(acme_update(&[]).with_keep(), NOW)
        .await
        .unwrap();
    assert_eq!(kept.settings.eab, Some(eab("other")));
    // Another directory keeps none.
    let mut elsewhere = acme_update(&[]).with_keep();
    elsewhere.directory_url = Some("https://other.test/directory".into());
    let moved = tls.put_tls_settings(elsewhere, NOW).await.unwrap();
    assert_eq!(moved.settings.eab, None);
    let mut cleared = acme_update(&[]);
    cleared.eab = EabUpdate::Set(eab("again"));
    tls.put_tls_settings(cleared.clone(), NOW).await.unwrap();
    cleared.eab = EabUpdate::Clear;
    let cleared = tls.put_tls_settings(cleared, NOW).await.unwrap();
    assert!(cleared.changed);
    assert_eq!(cleared.settings.eab, None);
}

/// Rule 8 for a switch: it commits only with the sighting its wait was
/// decided on, and sets "Renew now" with the switch.
pub(crate) async fn a_switch_needs_its_sighting_and_asks_for_renewal(store: Arc<dyn Store>) {
    let tls = store.tls();
    tls.put_tls_settings(acme_update(&[]), NOW).await.unwrap();
    current_key(&*store).await;
    let next = tls
        .stage_tls_key(KeyType::EcdsaP256, b"n", None, NOW)
        .await
        .unwrap();
    tls.mark_tls_key_seen(next.id, NOW + 1).await.unwrap();
    let epoch = tls.tls_settings().await.unwrap().unwrap().epoch;
    for stale in [None, Some(NOW), Some(NOW + 2)] {
        assert!(
            matches!(
                tls.switch_tls_key(next.id, stale, NOW + 9).await,
                Err(StoreError::Conflict("tls_key_seen"))
            ),
            "{stale:?}"
        );
    }
    let unchanged = tls.tls_settings().await.unwrap().unwrap();
    assert_eq!(unchanged.epoch, epoch);
    assert_eq!(unchanged.renew_requested_at, None);
    let switched = tls
        .switch_tls_key(next.id, Some(NOW + 1), NOW + 9)
        .await
        .unwrap();
    assert_eq!(switched.renew_requested_at, Some(NOW + 9));
    assert_eq!(switched.epoch, epoch + 1);
    assert_eq!(tls.tls_settings().await.unwrap(), Some(switched));
}

/// Rule 8, compare and set: a save that names the settings it read
/// writes only over those.
pub(crate) async fn a_settings_save_is_compare_and_set(store: Arc<dyn Store>) {
    let tls = store.tls();
    let expecting = |expected_epoch| TlsSettingsUpdate {
        expected_epoch,
        ..acme_update(&[])
    };
    assert!(matches!(
        tls.put_tls_settings(expecting(ExpectedEpoch::Epoch(1)), NOW)
            .await,
        Err(StoreError::Conflict("tls_settings"))
    ));
    assert_eq!(tls.tls_settings().await.unwrap(), None);
    let first = tls
        .put_tls_settings(expecting(ExpectedEpoch::NoSettings), NOW)
        .await
        .unwrap()
        .settings;
    for stale in [
        ExpectedEpoch::NoSettings,
        ExpectedEpoch::Epoch(first.epoch + 1),
    ] {
        assert!(matches!(
            tls.put_tls_settings(expecting(stale), NOW).await,
            Err(StoreError::Conflict("tls_settings"))
        ));
    }
    assert_eq!(tls.tls_settings().await.unwrap(), Some(first.clone()));
    let second = tls
        .put_tls_settings(expecting(ExpectedEpoch::Epoch(first.epoch)), NOW)
        .await
        .unwrap();
    assert!(second.changed);
    assert_eq!(second.settings.epoch, first.epoch + 1);
}

/// Rule 8: a key is staged and switched only while the source is ACME, as
/// the store sees it when it writes.
pub(crate) async fn keys_are_staged_and_switched_only_under_acme(store: Arc<dyn Store>) {
    let tls = store.tls();
    let current = current_key(&*store).await;
    // No settings at all: not ACME.
    assert!(matches!(
        tls.stage_tls_key(KeyType::EcdsaP256, b"n", None, NOW).await,
        Err(StoreError::Conflict("tls_source"))
    ));
    tls.put_tls_settings(acme_update(&[]), NOW).await.unwrap();
    let staged = tls
        .stage_tls_key(KeyType::EcdsaP256, b"n", None, NOW)
        .await
        .unwrap();
    // An upload commits: the source is `uploaded`, and the staged key is
    // dropped with it.
    tls.install_certificate(certificate(CertSource::Uploaded, current, "u"), NOW)
        .await
        .unwrap();
    let epoch = tls.tls_settings().await.unwrap().unwrap().epoch;
    assert!(matches!(
        tls.switch_tls_key(staged.id, None, NOW).await,
        Err(StoreError::Conflict("tls_source"))
    ));
    assert!(matches!(
        tls.stage_tls_key(KeyType::EcdsaP256, b"m", None, NOW).await,
        Err(StoreError::Conflict("tls_source"))
    ));
    let keys = tls.tls_keys().await.unwrap();
    let state = |id: i64| keys.iter().find(|k| k.id == id).map(|k| k.state);
    assert_eq!(state(current), Some(KeyState::Current));
    assert_eq!(state(staged.id), Some(KeyState::Next));
    assert_eq!(keys.len(), 2);
    assert_eq!(tls.tls_settings().await.unwrap().unwrap().epoch, epoch);
}

/// Rule 8: sightings are ordered by when they were observed. An absence
/// clears a sighting made at or before it and is kept; a sighting made at
/// or before the latest absence is refused however late it is written; a
/// later one starts the wait again. A key is staged with its RRset TTL in
/// one write, and only through staging.
pub(crate) async fn a_forgotten_sighting_starts_again(store: Arc<dyn Store>) {
    let tls = store.tls();
    tls.put_tls_settings(acme_update(&[]), NOW).await.unwrap();
    assert!(matches!(
        tls.add_tls_key(KeyType::EcdsaP256, b"n", KeyState::Next, NOW)
            .await,
        Err(StoreError::Backend(_))
    ));
    let next = tls
        .stage_tls_key(KeyType::EcdsaP256, b"n", Some(200_000), NOW)
        .await
        .unwrap();
    assert_eq!(next.rrset_ttl_at_staging, Some(200_000));
    let key = |keys: Vec<crate::tls::TlsKey>| keys.into_iter().find(|k| k.id == next.id).unwrap();
    assert_eq!(
        key(tls.tls_keys().await.unwrap()).rrset_ttl_at_staging,
        Some(200_000)
    );
    let seen = |keys: Vec<crate::tls::TlsKey>| key(keys).first_seen_in_dns;
    assert_eq!(
        tls.mark_tls_key_seen(next.id, NOW + 5).await.unwrap(),
        Some(NOW + 5)
    );
    // A competing sighting gets the stored one.
    assert_eq!(
        tls.mark_tls_key_seen(next.id, NOW + 7).await.unwrap(),
        Some(NOW + 5)
    );
    assert_eq!(
        tls.mark_tls_key_seen(next.id + 100, NOW).await.unwrap(),
        None
    );
    // An absence observed before the sighting does not clear it.
    tls.forget_tls_key_seen(next.id, NOW + 4).await.unwrap();
    assert_eq!(seen(tls.tls_keys().await.unwrap()), Some(NOW + 5));
    // One observed at or after it does, and is kept.
    tls.forget_tls_key_seen(next.id, NOW + 10).await.unwrap();
    assert_eq!(seen(tls.tls_keys().await.unwrap()), None);
    assert_eq!(
        key(tls.tls_keys().await.unwrap()).last_absent_at,
        Some(NOW + 10)
    );
    // An older absence written late leaves the latest one.
    tls.forget_tls_key_seen(next.id, NOW + 6).await.unwrap();
    assert_eq!(
        key(tls.tls_keys().await.unwrap()).last_absent_at,
        Some(NOW + 10)
    );
    // A sighting observed before that absence, written after it, is
    // refused: the record was gone since.
    assert_eq!(tls.mark_tls_key_seen(next.id, NOW + 5).await.unwrap(), None);
    assert_eq!(
        tls.mark_tls_key_seen(next.id, NOW + 10).await.unwrap(),
        None
    );
    assert_eq!(seen(tls.tls_keys().await.unwrap()), None);
    // A later one starts the wait again.
    assert_eq!(
        tls.mark_tls_key_seen(next.id, NOW + 11).await.unwrap(),
        Some(NOW + 11)
    );
    // An absence older than the latest one does not clear it either.
    tls.forget_tls_key_seen(next.id, NOW + 8).await.unwrap();
    assert_eq!(seen(tls.tls_keys().await.unwrap()), Some(NOW + 11));
    tls.forget_tls_key_seen(next.id, NOW + 20).await.unwrap();
    assert_eq!(seen(tls.tls_keys().await.unwrap()), None);
}

/// An upload drops a staged key in either key branch, writes the account
/// credentials only with accepted settings, and checks validity at its
/// write (rule 8).
pub(crate) async fn uploads_and_saves_write_all_or_nothing(store: Arc<dyn Store>) {
    let tls = store.tls();
    let settings = tls
        .put_tls_settings(acme_update(&[]), NOW)
        .await
        .unwrap()
        .settings;
    let current = current_key(&*store).await;
    tls.stage_tls_key(KeyType::EcdsaP256, b"staged", None, NOW)
        .await
        .unwrap();
    // Not valid at the write: nothing changes.
    let mut expired = certificate(CertSource::Uploaded, 0, "x");
    expired.not_after = NOW;
    assert!(matches!(
        tls.upload_certificate(UploadKey::Current(current), expired, None, &|| NOW)
            .await,
        Err(StoreError::Conflict("tls_validity"))
    ));
    assert_eq!(tls.current_certificate().await.unwrap(), None);
    assert_eq!(tls.tls_settings().await.unwrap(), Some(settings));
    assert_eq!(tls.tls_keys().await.unwrap().len(), 2);
    // The current key again: the staged key goes too.
    tls.upload_certificate(
        UploadKey::Current(current),
        certificate(CertSource::Uploaded, 0, "same"),
        None,
        &|| NOW,
    )
    .await
    .unwrap();
    let keys = tls.tls_keys().await.unwrap();
    assert!(keys.iter().all(|k| k.state != KeyState::Next), "{keys:?}");

    // Credentials go in with the settings, after their compare and set.
    let refused = TlsSettingsUpdate {
        directory_url: Some("https://new.test/directory".into()),
        expected_epoch: ExpectedEpoch::Epoch(1),
        account_credentials: Some("new account".into()),
        ..acme_update(&[])
    };
    assert!(matches!(
        tls.put_tls_settings(refused.clone(), NOW).await,
        Err(StoreError::Conflict("tls_settings"))
    ));
    assert_eq!(
        tls.acme_account("https://new.test/directory")
            .await
            .unwrap(),
        None
    );
    let accepted = TlsSettingsUpdate {
        expected_epoch: ExpectedEpoch::Any,
        ..refused
    };
    tls.put_tls_settings(accepted, NOW).await.unwrap();
    assert_eq!(
        tls.acme_account("https://new.test/directory")
            .await
            .unwrap()
            .as_deref(),
        Some("new account")
    );
}

/// The challenge answers: those of older epochs and expired ones are left
/// out, names match without regard to case, and withdrawing is unguarded.
pub(crate) async fn challenge_answers_follow_epoch_and_expiry(store: Arc<dyn Store>) {
    let tls = store.tls();
    let (guard, _) = leased(&*store).await;
    let alpn = ChallengeKind::TlsAlpn01;
    assert!(
        tls.put_challenge(
            &guard,
            challenge("Mail.Example.Test", "a", guard.epoch, NOW + 100)
        )
        .await
        .unwrap()
    );
    assert!(
        tls.put_challenge(
            &guard,
            challenge("mail.example.test", "old", guard.epoch - 1, NOW + 100)
        )
        .await
        .unwrap()
    );
    assert!(
        tls.put_challenge(
            &guard,
            challenge("mail.example.test", "gone", guard.epoch, NOW + 5)
        )
        .await
        .unwrap()
    );
    let mut http = challenge("mail.example.test", "h", guard.epoch, NOW + 100);
    http.kind = ChallengeKind::Http01;
    assert!(tls.put_challenge(&guard, http.clone()).await.unwrap());

    let live = tls
        .challenges_for("MAIL.example.test", alpn, NOW + 10)
        .await
        .unwrap();
    let tokens: Vec<&str> = live.iter().map(|c| c.token.as_str()).collect();
    assert_eq!(tokens, ["a"]);
    assert_eq!(live[0].key_authorization, "a.thumb");
    assert_eq!(live[0].expires_at, NOW + 100);
    // Before its expiry the short one counts too.
    assert_eq!(
        tls.challenges_for("mail.example.test", alpn, NOW + 4)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        tls.http_challenge("h", NOW + 10)
            .await
            .unwrap()
            .map(|c| c.kind),
        Some(ChallengeKind::Http01)
    );
    assert_eq!(tls.http_challenge("a", NOW + 10).await.unwrap(), None);
    assert_eq!(tls.http_challenge("h", NOW + 100).await.unwrap(), None);

    // A new epoch makes every answer stale.
    tls.put_tls_settings(acme_update(&[]), NOW).await.unwrap();
    assert!(
        tls.challenges_for("mail.example.test", alpn, NOW)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(tls.http_challenge("h", NOW).await.unwrap(), None);
    assert_eq!(tls.purge_challenges(NOW).await.unwrap(), 4);
    assert_eq!(tls.purge_challenges(NOW).await.unwrap(), 0);

    // Withdrawing needs no guard.
    let settings = tls.tls_settings().await.unwrap().unwrap();
    let guard = LeaseGuard {
        epoch: settings.epoch,
        ..guard
    };
    assert!(
        tls.put_challenge(
            &guard,
            challenge("mail.example.test", "b", guard.epoch, NOW + 100)
        )
        .await
        .unwrap()
    );
    // Writing the same answer again replaces it.
    assert!(
        tls.put_challenge(
            &guard,
            challenge("mail.example.test", "b", guard.epoch, NOW + 200)
        )
        .await
        .unwrap()
    );
    let live = tls
        .challenges_for("mail.example.test", alpn, NOW)
        .await
        .unwrap();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].expires_at, NOW + 200);
    tls.remove_challenge("MAIL.example.test", alpn, "b")
        .await
        .unwrap();
    assert!(
        tls.challenges_for("mail.example.test", alpn, NOW)
            .await
            .unwrap()
            .is_empty()
    );
    // Purging keeps what is live.
    assert!(
        tls.put_challenge(
            &guard,
            challenge("mail.example.test", "c", guard.epoch, NOW + 100)
        )
        .await
        .unwrap()
    );
    assert_eq!(tls.purge_challenges(NOW).await.unwrap(), 0);
    assert_eq!(tls.purge_challenges(NOW + 100).await.unwrap(), 1);
}

/// "Renew now" needs settings to be stored.
pub(crate) async fn a_renewal_request_needs_settings(store: Arc<dyn Store>) {
    assert!(matches!(
        store.tls().request_renewal(NOW).await,
        Err(StoreError::NotFound(_))
    ));
}

/// JSON equality without a JSON dependency: the store may reformat the
/// state it was given (PostgreSQL's JSONB does), but not change it.
mod serde_like {
    #[derive(Debug, PartialEq, Eq)]
    pub struct Value(String);

    pub fn parse(text: &str) -> Value {
        Value(text.chars().filter(|c| !c.is_whitespace()).collect())
    }
}

/// The placeholder goes only into a store without a certificate, and does
/// not stop later installs from numbering above it.
pub(crate) async fn the_placeholder_goes_only_into_an_empty_store(store: Arc<dyn Store>) {
    let tls = store.tls();
    let key = current_key(&*store).await;
    let first = tls
        .install_placeholder(certificate(CertSource::SelfSigned, key, "p"), NOW)
        .await
        .unwrap()
        .expect("an empty store takes the placeholder");
    assert_eq!(
        tls.install_placeholder(certificate(CertSource::SelfSigned, key, "q"), NOW)
            .await
            .unwrap(),
        None
    );
    let upload = tls
        .install_certificate(certificate(CertSource::Uploaded, key, "u"), NOW)
        .await
        .unwrap();
    assert!(upload > first);
    assert_eq!(
        tls.install_placeholder(certificate(CertSource::SelfSigned, key, "r"), NOW)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        tls.current_certificate().await.unwrap().unwrap().generation,
        upload
    );
}

/// A guarded withdrawal needs the lease, not the epoch: a node that lost
/// the lease cannot remove the next holder's answer.
pub(crate) async fn guarded_withdrawals_need_the_lease(store: Arc<dyn Store>) {
    let (guard, _) = leased(&*store).await;
    let tls = store.tls();
    let alpn = ChallengeKind::TlsAlpn01;
    assert!(
        tls.put_challenge(
            &guard,
            challenge("mail.example.test", "w", guard.epoch, NOW + 100)
        )
        .await
        .unwrap()
    );
    // Another owner, or an expired lease: nothing is removed.
    let other = LeaseGuard {
        owner: "node-b".into(),
        ..guard.clone()
    };
    assert!(
        !tls.withdraw_challenge(&other, "mail.example.test", alpn, "w")
            .await
            .unwrap()
    );
    let late = LeaseGuard {
        now: NOW + 600,
        ..guard.clone()
    };
    assert!(
        !tls.withdraw_challenge(&late, "mail.example.test", alpn, "w")
            .await
            .unwrap()
    );
    assert_eq!(
        tls.challenges_for("mail.example.test", alpn, NOW)
            .await
            .unwrap()
            .len(),
        1
    );
    // The holder removes it, also after the epoch moved on.
    tls.put_tls_settings(acme_update(&["autoconfig.example.test"]), NOW)
        .await
        .unwrap();
    assert!(
        tls.withdraw_challenge(&guard, "MAIL.example.test", alpn, "w")
            .await
            .unwrap()
    );
    assert_eq!(tls.purge_challenges(NOW).await.unwrap(), 0);
}

trait KeepBinding {
    fn with_keep(self) -> Self;
}

impl KeepBinding for TlsSettingsUpdate {
    fn with_keep(mut self) -> Self {
        self.eab = EabUpdate::Keep;
        self
    }
}

/// An EAB HMAC key made for the run (base64url): no key in the source.
fn generated_hmac() -> String {
    uuid::Uuid::now_v7().simple().to_string()
}
