//! Conformance of [`CryptoStore`] on PostgreSQL: every method, the
//! one-default rule under concurrent writers, the WKD query against alias
//! changes, and account deletion.

use super::*;
use crate::testing;
use rp_core::BlobHash;
use rp_store::{NewEmail, Store};
use std::sync::Arc;

const NOW: i64 = 1_800_000_000;

async fn account(store: &PostgresStore, address: &str) -> Account {
    let domain = rp_core::domain_of(address).unwrap();
    let org = match store.org_of_domain(domain).await.unwrap() {
        Some(org) => org,
        None => {
            let org = store.create_org(domain).await.unwrap();
            store.add_domain(org, domain).await.unwrap();
            org
        }
    };
    store.create_account(org, address, "User").await.unwrap()
}

fn address(address: &str, data: &[u8]) -> KeyAddressRecord {
    let (local, domain) = address.rsplit_once('@').unwrap();
    KeyAddressRecord {
        address: address.into(),
        domain: domain.into(),
        wkd_hash: format!("h-{local}"),
        wkd_data: Some(data.to_vec()),
    }
}

fn public(data: &[u8], addresses: Vec<KeyAddressRecord>) -> PublicKeyRecord {
    PublicKeyRecord {
        public_data: data.to_vec(),
        chain_data: None,
        algorithm: "ed25519+cv25519".into(),
        user_ids: vec!["Ana <ana@example.org>".into()],
        key_created_at: NOW - 100,
        expires_at: None,
        revoked_at: None,
        addresses,
    }
}

fn new_key(fingerprint: &str, addresses: Vec<KeyAddressRecord>) -> NewCryptoKeyRecord {
    NewCryptoKeyRecord {
        kind: KEY_KIND_OPENPGP.into(),
        fingerprint: fingerprint.into(),
        public: public(fingerprint.as_bytes(), addresses),
        secret: None,
        is_default: false,
        publish: true,
        label: String::new(),
        max_keys: 20,
        now: NOW,
    }
}

fn peer(address: &str, fingerprint: &str, source: &str, now: i64) -> NewPeerKeyRecord {
    NewPeerKeyRecord {
        kind: KEY_KIND_OPENPGP.into(),
        address: address.into(),
        fingerprint: fingerprint.into(),
        public_data: fingerprint.as_bytes().to_vec(),
        chain_data: None,
        source: source.into(),
        verified: false,
        expires_at: None,
        revoked_at: None,
        max_peer_keys: 5000,
        now,
    }
}

fn refusal<T: std::fmt::Debug>(result: CryptoResult<T>) -> CryptoRefusal {
    match result {
        Err(CryptoStoreError::Refused(why)) => why,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

async fn changes(store: &PostgresStore, account: &Account, kind: &str) -> Vec<(i64, String)> {
    store
        .changes_since(account.id, 0, 1000)
        .await
        .unwrap()
        .into_iter()
        .filter(|c| c.kind == kind)
        .map(|c| (c.object_id, c.op))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn own_keys_add_update_remove_and_log() {
    let store = testing::store().await;
    let ana = account(&store, "ana@example.org").await;
    store
        .add_address(ana.id, "sales@example.org")
        .await
        .unwrap();

    let first = store
        .add_crypto_key(
            ana.id,
            new_key("AAAA", vec![address("ana@example.org", b"cut-a")]),
        )
        .await
        .unwrap();
    assert!(first.is_default, "the first key of a kind is the default");
    assert!(!first.directory_synced);
    assert_eq!(first.addresses.len(), 1);
    assert_eq!(first.user_ids, ["Ana <ana@example.org>"]);

    let mut second = new_key(
        "BBBB",
        vec![
            address("ana@example.org", b"cut-b"),
            address("sales@example.org", b"cut-b2"),
        ],
    );
    second.secret = Some(SecretRecord {
        format: SECRET_OPENPGP_TSK.into(),
        data: b"escrow".to_vec(),
    });
    second.is_default = true;
    let second = store.add_crypto_key(ana.id, second).await.unwrap();
    assert!(second.is_default && second.has_secret());
    let first = store.crypto_key(ana.id, first.id).await.unwrap().unwrap();
    assert!(!first.is_default, "setting a default clears the other");
    assert!(first.modseq > first.id);

    assert_eq!(
        refusal(store.add_crypto_key(ana.id, new_key("AAAA", vec![])).await),
        CryptoRefusal::AlreadyExists { existing: first.id }
    );
    let secret = store.crypto_key_secret(ana.id, second.id).await.unwrap();
    assert_eq!(secret.unwrap().data, b"escrow");
    assert_eq!(
        store.crypto_key_secret(ana.id, first.id).await.unwrap(),
        None
    );

    // Update: label, publish, escrow removal, a new public copy.
    let mut newer = public(b"BBBB-v2", vec![address("sales@example.org", b"cut-v2")]);
    newer.expires_at = Some(NOW + 1000);
    let updated = store
        .update_crypto_key(
            ana.id,
            second.id,
            CryptoKeyUpdate {
                public: Some(newer),
                secret: Some(None),
                publish: Some(false),
                label: Some("work".into()),
                now: NOW + 1,
                ..CryptoKeyUpdate::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.public_data, b"BBBB-v2");
    assert_eq!(updated.expires_at, Some(NOW + 1000));
    assert!(!updated.has_secret() && !updated.publish);
    assert_eq!(updated.label, "work");
    assert_eq!(updated.addresses.len(), 1);
    assert_eq!(updated.updated_at, NOW + 1);

    // Making the first the default again.
    let back = store
        .update_crypto_key(
            ana.id,
            first.id,
            CryptoKeyUpdate {
                is_default: Some(true),
                now: NOW + 2,
                ..CryptoKeyUpdate::default()
            },
        )
        .await
        .unwrap();
    assert!(back.is_default);
    let keys = store.crypto_keys(ana.id).await.unwrap();
    assert_eq!(keys.iter().filter(|k| k.is_default).count(), 1);

    // Removing the default promotes the newest other active key.
    store
        .remove_crypto_key(ana.id, first.id, NOW + 3)
        .await
        .unwrap();
    let left = store.crypto_keys(ana.id).await.unwrap();
    assert_eq!(left.len(), 1);
    assert!(left[0].is_default);
    assert!(matches!(
        store.remove_crypto_key(ana.id, first.id, NOW).await,
        Err(CryptoStoreError::Store(StoreError::NotFound(_)))
    ));

    let log = changes(&store, &ana, KIND_CRYPTO_KEY).await;
    assert!(log.contains(&(first.id, "c".into())));
    assert!(log.contains(&(first.id, "d".into())));
    assert!(log.contains(&(second.id, "u".into())));
    let state = store.crypto_state(ana.id, KIND_CRYPTO_KEY).await.unwrap();
    assert!(state >= second.id);
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_the_default_skips_expired_and_revoked_keys() {
    let store = testing::store().await;
    let ana = account(&store, "ana@example.org").await;
    let default = store
        .add_crypto_key(ana.id, new_key("A", vec![]))
        .await
        .unwrap();
    let mut expired = new_key("B", vec![]);
    expired.public.expires_at = Some(NOW - 1);
    expired.public.key_created_at = NOW;
    let expired = store.add_crypto_key(ana.id, expired).await.unwrap();
    let mut older = new_key("C", vec![]);
    older.public.key_created_at = NOW - 1000;
    let older = store.add_crypto_key(ana.id, older).await.unwrap();
    store
        .remove_crypto_key(ana.id, default.id, NOW)
        .await
        .unwrap();
    let keys = store.crypto_keys(ana.id).await.unwrap();
    let defaults: Vec<i64> = keys.iter().filter(|k| k.is_default).map(|k| k.id).collect();
    assert_eq!(defaults, [older.id]);
    assert!(!keys.iter().find(|k| k.id == expired.id).unwrap().is_default);
}

#[tokio::test(flavor = "multi_thread")]
async fn key_limit_and_concurrent_defaults() {
    let store = Arc::new(testing::store().await);
    let ana = account(&store, "ana@example.org").await;
    let mut limited = new_key("X0", vec![]);
    limited.max_keys = 1;
    store.add_crypto_key(ana.id, limited.clone()).await.unwrap();
    limited.fingerprint = "X1".into();
    assert_eq!(
        refusal(store.add_crypto_key(ana.id, limited).await),
        CryptoRefusal::TooManyKeys
    );

    // Two writers each make their key the default at once: exactly one
    // default remains, whichever committed last.
    let mut tasks = Vec::new();
    for i in 0..8 {
        let (store, id) = (store.clone(), ana.id);
        tasks.push(tokio::spawn(async move {
            let mut key = new_key(&format!("D{i}"), vec![]);
            key.is_default = true;
            store.add_crypto_key(id, key).await
        }));
    }
    for task in tasks {
        task.await.unwrap().unwrap();
    }
    let keys = store.crypto_keys(ana.id).await.unwrap();
    assert_eq!(keys.len(), 9);
    assert_eq!(keys.iter().filter(|k| k.is_default).count(), 1);

    let ids: Vec<i64> = keys.iter().map(|k| k.id).collect();
    let mut tasks = Vec::new();
    for id in ids {
        let (store, account) = (store.clone(), ana.id);
        tasks.push(tokio::spawn(async move {
            store
                .update_crypto_key(
                    account,
                    id,
                    CryptoKeyUpdate {
                        is_default: Some(true),
                        now: NOW,
                        ..CryptoKeyUpdate::default()
                    },
                )
                .await
        }));
    }
    for task in tasks {
        task.await.unwrap().unwrap();
    }
    let keys = store.crypto_keys(ana.id).await.unwrap();
    assert_eq!(keys.iter().filter(|k| k.is_default).count(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn wkd_serves_only_while_the_account_owns_the_address() {
    let store = testing::store().await;
    let ana = account(&store, "ana@example.org").await;
    let eva = account(&store, "eva@example.org").await;
    store
        .add_address(ana.id, "sales@example.org")
        .await
        .unwrap();
    let key = store
        .add_crypto_key(
            ana.id,
            new_key(
                "K1",
                vec![
                    address("ana@example.org", b"cut-ana"),
                    address("sales@example.org", b"cut-sales"),
                ],
            ),
        )
        .await
        .unwrap();
    let rows = store
        .wkd_records("example.org", "h-sales", NOW - 1)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].wkd_data, b"cut-sales");
    assert_eq!(rows[0].key_id, key.id);
    assert!(rows[0].is_default);

    // Removed alias: no answer at once.
    store.delete_alias("sales@example.org").await.unwrap();
    assert!(
        store
            .wkd_records("example.org", "h-sales", 0)
            .await
            .unwrap()
            .is_empty()
    );
    // Reassigned alias: still not the old owner's key.
    store
        .add_address(eva.id, "sales@example.org")
        .await
        .unwrap();
    assert!(
        store
            .wkd_records("example.org", "h-sales", 0)
            .await
            .unwrap()
            .is_empty()
    );
    // The purge drops the stale row.
    assert_eq!(store.purge_crypto(NOW).await.unwrap(), 1);
    let key = store.crypto_key(ana.id, key.id).await.unwrap().unwrap();
    assert_eq!(key.addresses.len(), 1);

    // WKD off for the domain, unpublished keys, long-revoked keys.
    assert_eq!(
        store
            .wkd_records("example.org", "h-ana", 0)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(store.domain_wkd("Example.ORG").await.unwrap(), Some(true));
    assert_eq!(store.domain_wkd("other.test").await.unwrap(), None);
    store.set_domain_wkd("example.org", false).await.unwrap();
    assert!(
        store
            .wkd_records("example.org", "h-ana", 0)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(store.account_wkd_domains(ana.id).await.unwrap().is_empty());
    store.set_domain_wkd("example.org", true).await.unwrap();
    assert_eq!(
        store.account_wkd_domains(ana.id).await.unwrap(),
        ["example.org"]
    );
    assert!(matches!(
        store.set_domain_wkd("other.test", true).await,
        Err(CryptoStoreError::Store(StoreError::NotFound(_)))
    ));
    let mut revoked = public(b"K1", vec![address("ana@example.org", b"cut-ana")]);
    revoked.revoked_at = Some(NOW - 10);
    store
        .update_crypto_key(
            ana.id,
            key.id,
            CryptoKeyUpdate {
                public: Some(revoked),
                now: NOW,
                ..CryptoKeyUpdate::default()
            },
        )
        .await
        .unwrap();
    let recent = store.wkd_records("example.org", "h-ana", NOW - 100).await;
    assert_eq!(recent.unwrap()[0].revoked_at, Some(NOW - 10));
    let old = store.wkd_records("example.org", "h-ana", NOW).await;
    assert!(old.unwrap().is_empty());
    store
        .update_crypto_key(
            ana.id,
            key.id,
            CryptoKeyUpdate {
                publish: Some(false),
                now: NOW,
                ..CryptoKeyUpdate::default()
            },
        )
        .await
        .unwrap();
    assert!(
        store
            .wkd_records("example.org", "h-ana", 0)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn local_keys_and_directory_sync() {
    let store = testing::store().await;
    let ana = account(&store, "ana@example.org").await;
    assert!(
        store
            .local_keys("nobody@example.org")
            .await
            .unwrap()
            .is_none()
    );
    let local = store.local_keys("ANA@example.org").await.unwrap().unwrap();
    assert_eq!(local.account.id, ana.id);
    assert!(local.keys.is_empty());
    let key = store
        .add_crypto_key(ana.id, new_key("K", vec![address("ana@example.org", b"x")]))
        .await
        .unwrap();
    let mut hidden = new_key("H", vec![address("ana@example.org", b"y")]);
    hidden.publish = false;
    store.add_crypto_key(ana.id, hidden).await.unwrap();
    let local = store.local_keys("ana@example.org").await.unwrap().unwrap();
    assert_eq!(local.keys.len(), 1);
    assert_eq!(local.keys[0].id, key.id);

    assert_eq!(
        store.unsynced_directory_accounts(10).await.unwrap(),
        [ana.id]
    );
    let state = store.crypto_state(ana.id, KIND_CRYPTO_KEY).await.unwrap();
    // A publish of an older state leaves the account unsynced.
    store
        .mark_directory_synced(ana.id, state - 1)
        .await
        .unwrap();
    assert_eq!(
        store.unsynced_directory_accounts(10).await.unwrap().len(),
        1
    );
    store.mark_directory_synced(ana.id, state).await.unwrap();
    assert!(
        store
            .unsynced_directory_accounts(10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.crypto_account_addresses(ana.id).await.unwrap(),
        ["ana@example.org"]
    );
    let found = store.crypto_account_by_address("Ana@Example.org").await;
    assert_eq!(found.unwrap().unwrap().id, ana.id);
}

#[tokio::test(flavor = "multi_thread")]
async fn peer_keys_upsert_verify_evict_and_remove() {
    let store = testing::store().await;
    let ana = account(&store, "ana@example.org").await;
    let first = store
        .upsert_peer_key(
            ana.id,
            peer("Bo@remote.test", "F1", PEER_SOURCE_AUTOCRYPT, NOW),
        )
        .await
        .unwrap();
    assert_eq!(first.address, "bo@remote.test");
    assert_eq!((first.first_seen_at, first.last_seen_at), (NOW, NOW));
    // The same fingerprint refreshes; an import wins the source.
    let mut again = peer("bo@remote.test", "F1", PEER_SOURCE_IMPORT, NOW + 5);
    again.public_data = b"newer".to_vec();
    let again = store.upsert_peer_key(ana.id, again).await.unwrap();
    assert_eq!(again.id, first.id);
    assert_eq!(again.source, PEER_SOURCE_IMPORT);
    assert_eq!(again.public_data, b"newer");
    assert_eq!((again.first_seen_at, again.last_seen_at), (NOW, NOW + 5));
    let verified = store
        .set_peer_verified(ana.id, first.id, true, NOW + 6)
        .await
        .unwrap();
    assert!(verified.verified);
    // A later collected copy neither unverifies nor downgrades it.
    let collected = store
        .upsert_peer_key(
            ana.id,
            peer("bo@remote.test", "F1", PEER_SOURCE_LOOKUP, NOW + 7),
        )
        .await
        .unwrap();
    assert!(collected.verified);
    assert_eq!(collected.source, PEER_SOURCE_IMPORT);

    // Eviction: least recently seen collected rows go first.
    let mut ids = Vec::new();
    for (i, source) in [
        PEER_SOURCE_AUTOCRYPT,
        PEER_SOURCE_LOOKUP,
        PEER_SOURCE_IMPORT,
    ]
    .iter()
    .enumerate()
    {
        let mut key = peer(
            &format!("p{i}@remote.test"),
            &format!("G{i}"),
            source,
            NOW + i as i64,
        );
        key.max_peer_keys = 4;
        ids.push(store.upsert_peer_key(ana.id, key).await.unwrap().id);
    }
    let mut extra = peer("q@remote.test", "Q", PEER_SOURCE_LOOKUP, NOW + 10);
    extra.max_peer_keys = 4;
    store.upsert_peer_key(ana.id, extra).await.unwrap();
    let left: Vec<i64> = store
        .peer_keys(ana.id, None)
        .await
        .unwrap()
        .iter()
        .map(|p| p.id)
        .collect();
    assert!(!left.contains(&ids[0]), "the oldest autocrypt row went");
    assert_eq!(left.len(), 4);
    // Only protected rows left after evicting the rest: refused.
    for i in 0..2 {
        let mut key = peer(
            &format!("r{i}@remote.test"),
            &format!("R{i}"),
            PEER_SOURCE_IMPORT,
            NOW,
        );
        key.max_peer_keys = 4;
        store.upsert_peer_key(ana.id, key).await.unwrap();
    }
    let mut full = peer("s@remote.test", "S", PEER_SOURCE_IMPORT, NOW);
    full.max_peer_keys = 4;
    assert_eq!(
        refusal(store.upsert_peer_key(ana.id, full).await),
        CryptoRefusal::TooManyPeerKeys
    );

    let bo = store
        .peer_keys(ana.id, Some("BO@remote.test"))
        .await
        .unwrap();
    assert_eq!(bo.len(), 1);
    store.remove_peer_key(ana.id, first.id).await.unwrap();
    assert!(store.peer_key(ana.id, first.id).await.unwrap().is_none());
    assert!(matches!(
        store.remove_peer_key(ana.id, first.id).await,
        Err(CryptoStoreError::Store(StoreError::NotFound(_)))
    ));
    let log = changes(&store, &ana, KIND_CRYPTO_PEER_KEY).await;
    assert!(log.contains(&(ids[0], "d".into())));
    assert!(log.contains(&(first.id, "c".into())));
    assert!(log.contains(&(first.id, "u".into())));
}

#[tokio::test(flavor = "multi_thread")]
async fn autocrypt_state_follows_writes_and_delivery_queues_known_peers() {
    let store = testing::store().await;
    let ana = account(&store, "ana@example.org").await;
    assert!(
        store
            .autocrypt_peer(ana.id, "bo@remote.test")
            .await
            .unwrap()
            .is_none()
    );
    // Without state, a header-less message changes nothing.
    store
        .write_autocrypt(
            ana.id,
            AutocryptWrite::LastSeen {
                address: "bo@remote.test".into(),
                last_seen: NOW,
            },
        )
        .await
        .unwrap();
    assert!(
        store
            .autocrypt_peer(ana.id, "bo@remote.test")
            .await
            .unwrap()
            .is_none()
    );

    store
        .write_autocrypt(
            ana.id,
            AutocryptWrite::Replace {
                last_seen: NOW,
                autocrypt_timestamp: NOW,
                prefer_encrypt: "mutual".into(),
                key: Box::new(peer("bo@remote.test", "A1", PEER_SOURCE_AUTOCRYPT, NOW)),
            },
        )
        .await
        .unwrap();
    let state = store
        .autocrypt_peer(ana.id, "bo@remote.test")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state.prefer_encrypt, "mutual");
    let keys = store
        .peer_keys(ana.id, Some("bo@remote.test"))
        .await
        .unwrap();
    assert_eq!(keys[0].autocrypt.as_ref().unwrap().last_seen, NOW);

    store
        .write_autocrypt(
            ana.id,
            AutocryptWrite::LastSeen {
                address: "bo@remote.test".into(),
                last_seen: NOW + 50,
            },
        )
        .await
        .unwrap();
    let state = store
        .autocrypt_peer(ana.id, "bo@remote.test")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (state.last_seen, state.autocrypt_timestamp),
        (NOW + 50, NOW)
    );

    // A new key replaces the state; the old key keeps no state.
    store
        .write_autocrypt(
            ana.id,
            AutocryptWrite::Replace {
                last_seen: NOW + 60,
                autocrypt_timestamp: NOW + 60,
                prefer_encrypt: "nopreference".into(),
                key: Box::new(peer(
                    "bo@remote.test",
                    "A2",
                    PEER_SOURCE_AUTOCRYPT,
                    NOW + 60,
                )),
            },
        )
        .await
        .unwrap();
    let keys = store
        .peer_keys(ana.id, Some("bo@remote.test"))
        .await
        .unwrap();
    assert_eq!(keys.len(), 2);
    let with_state: Vec<&str> = keys
        .iter()
        .filter(|k| k.autocrypt.is_some())
        .map(|k| k.fingerprint.as_str())
        .collect();
    assert_eq!(with_state, ["A2"]);

    // Delivery: the flag, or a known sender, queues the email.
    let inbox = store
        .mailbox_by_name(ana.id, "INBOX")
        .await
        .unwrap()
        .unwrap();
    let email = |flag: bool, from: Option<&str>| NewEmail {
        org_id: ana.org_id,
        account_id: ana.id,
        mailbox_id: inbox.id,
        extra_mailboxes: Vec::new(),
        keywords: Default::default(),
        blob_hash: BlobHash("b".repeat(64)),
        size: 10,
        internal_date: 1,
        sys_flags: 0,
        meta: "{}".into(),
        imip: false,
        crypto_inbox: flag,
        autocrypt_from: from.map(str::to_owned),
        quota: rp_store::QuotaCheck::Enforce,
    };
    let flagged = store.deliver(email(true, None)).await.unwrap();
    let known = store
        .deliver(email(false, Some("bo@remote.test")))
        .await
        .unwrap();
    let unknown = store
        .deliver(email(false, Some("cy@remote.test")))
        .await
        .unwrap();
    let plain = store.deliver(email(false, None)).await.unwrap();
    let state = |id| store.crypto_inbox_state(ana.id, id);
    assert_eq!(
        state(flagged.email_id).await.unwrap().as_deref(),
        Some("pending")
    );
    assert_eq!(
        state(known.email_id).await.unwrap().as_deref(),
        Some("pending")
    );
    assert_eq!(state(unknown.email_id).await.unwrap(), None);
    assert_eq!(state(plain.email_id).await.unwrap(), None);

    // Claims, leases, retries and finishing.
    let claimed = store
        .claim_crypto_inbox("n1", NOW, NOW + 60, 10)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 2);
    assert!(
        store
            .claim_crypto_inbox("n2", NOW, NOW + 60, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .retry_crypto_inbox("n1", ana.id, claimed[0].email_id, NOW + 30)
            .await
            .unwrap()
    );
    assert!(
        !store
            .finish_crypto_inbox("n2", ana.id, claimed[1].email_id, INBOX_DONE)
            .await
            .unwrap(),
        "only the lease holder finishes"
    );
    assert!(
        store
            .finish_crypto_inbox("n1", ana.id, claimed[1].email_id, INBOX_DONE)
            .await
            .unwrap()
    );
    assert!(
        store
            .claim_crypto_inbox("n2", NOW + 10, NOW + 70, 10)
            .await
            .unwrap()
            .is_empty()
    );
    let again = store
        .claim_crypto_inbox("n2", NOW + 30, NOW + 90, 10)
        .await
        .unwrap();
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].attempts, 1);
    // Finished rows go a day later.
    let now = rp_store_now() + 2 * 86_400;
    assert_eq!(store.purge_crypto(now).await.unwrap(), 1);
}

fn rp_store_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_inbox_claims_never_share_a_row() {
    let store = Arc::new(testing::store().await);
    let ana = account(&store, "ana@example.org").await;
    let inbox = store
        .mailbox_by_name(ana.id, "INBOX")
        .await
        .unwrap()
        .unwrap();
    for _ in 0..20 {
        store
            .deliver(NewEmail {
                org_id: ana.org_id,
                account_id: ana.id,
                mailbox_id: inbox.id,
                extra_mailboxes: Vec::new(),
                keywords: Default::default(),
                blob_hash: BlobHash("c".repeat(64)),
                size: 10,
                internal_date: 1,
                sys_flags: 0,
                meta: "{}".into(),
                imip: false,
                crypto_inbox: true,
                autocrypt_from: None,
                quota: rp_store::QuotaCheck::Enforce,
            })
            .await
            .unwrap();
    }
    let mut tasks = Vec::new();
    for i in 0..4 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            store
                .claim_crypto_inbox(&format!("n{i}"), NOW, NOW + 60, 7)
                .await
                .unwrap()
        }));
    }
    let mut all = Vec::new();
    for task in tasks {
        all.extend(task.await.unwrap().into_iter().map(|r| r.email_id));
    }
    let count = all.len();
    all.sort();
    all.dedup();
    assert_eq!((count, all.len()), (20, 20));
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_policy_roots_and_caches() {
    let store = testing::store().await;
    let ana = account(&store, "ana@example.org").await;
    let defaults = store.crypto_settings(ana.id).await.unwrap();
    assert_eq!(defaults, CryptoSettingsRecord::default());
    let saved = store
        .set_crypto_settings(
            ana.id,
            CryptoSettingsRecord {
                lookup_keyserver: true,
                unlock_minutes: 60,
                ..defaults
            },
            NOW,
        )
        .await
        .unwrap();
    assert!(saved.lookup_keyserver);
    assert_eq!((saved.unlock_minutes, saved.updated_at), (60, NOW));
    assert!(saved.modseq > 0);
    assert_eq!(
        changes(&store, &ana, KIND_CRYPTO_SETTINGS).await,
        [(0, "u".to_owned())]
    );
    assert_eq!(
        store
            .crypto_state(ana.id, KIND_CRYPTO_SETTINGS)
            .await
            .unwrap(),
        saved.modseq
    );

    let policy = store.crypto_policy().await.unwrap();
    assert!(policy.allow_escrow && policy.allow_external_lookup && policy.allow_keyserver);
    let changed = store
        .update_crypto_policy(CryptoPolicyUpdate {
            allow_keyserver: Some(false),
            now: NOW,
            ..CryptoPolicyUpdate::default()
        })
        .await
        .unwrap();
    assert!(!changed.allow_keyserver && changed.allow_escrow);
    assert_eq!(changed.revision, policy.revision + 1);

    let root = TrustRootRecord {
        id: "0193".into(),
        fingerprint: "FP".into(),
        subject: "CN=Root".into(),
        der: b"der".to_vec(),
        not_after: NOW + 10,
        note: String::new(),
        created_at: NOW,
    };
    store.add_trust_root(root.clone()).await.unwrap();
    assert!(matches!(
        store
            .add_trust_root(TrustRootRecord {
                id: "0194".into(),
                ..root.clone()
            })
            .await,
        Err(CryptoStoreError::Store(StoreError::Conflict(_)))
    ));
    assert_eq!(store.trust_roots().await.unwrap(), [root]);
    store.remove_trust_root("0193").await.unwrap();
    assert!(store.remove_trust_root("0193").await.is_err());
    assert_eq!(
        store.crypto_policy().await.unwrap().revision,
        changed.revision + 2
    );

    let record = LookupCacheRecord {
        source: "wkd".into(),
        address: "bo@remote.test".into(),
        status: "found".into(),
        data: Some(b"key".to_vec()),
        method: Some("advanced".into()),
        fetched_at: NOW,
        expires_at: NOW + 100,
    };
    store
        .put_lookup_cache(ana.org_id, record.clone())
        .await
        .unwrap();
    let hit = store
        .lookup_cache(ana.org_id, "wkd", "bo@remote.test", NOW + 1)
        .await
        .unwrap();
    assert_eq!(hit, Some(record.clone()));
    let later = LookupCacheRecord {
        status: "not_found".into(),
        data: None,
        ..record
    };
    store.put_lookup_cache(ana.org_id, later).await.unwrap();
    let hit = store
        .lookup_cache(ana.org_id, "wkd", "bo@remote.test", NOW + 1)
        .await
        .unwrap();
    assert_eq!(hit.unwrap().status, "not_found");
    assert!(
        store
            .lookup_cache(ana.org_id, "wkd", "bo@remote.test", NOW + 100)
            .await
            .unwrap()
            .is_none()
    );
    let pki = PkiCacheRecord {
        key: "k".into(),
        kind: "ocsp".into(),
        status: "ok".into(),
        data: Some(b"resp".to_vec()),
        fetched_at: NOW,
        expires_at: NOW + 10,
    };
    store.put_pki_cache(pki.clone()).await.unwrap();
    assert_eq!(store.pki_cache("k", NOW).await.unwrap(), Some(pki));
    assert!(store.pki_cache("k", NOW + 10).await.unwrap().is_none());
    assert_eq!(store.purge_crypto(NOW + 200).await.unwrap(), 2);
    assert!(
        store
            .claim_crypto_job("crypto-purge", "a", NOW, NOW + 10)
            .await
            .unwrap()
    );
    assert!(
        !store
            .claim_crypto_job("crypto-purge", "b", NOW, NOW + 10)
            .await
            .unwrap()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn stats_counts_and_escrow_purge() {
    let store = testing::store().await;
    let ana = account(&store, "ana@example.org").await;
    let bo = account(&store, "bo@example.org").await;
    let cy = account(&store, "cy@other.test").await;
    let mut escrowed = new_key("E", vec![]);
    escrowed.secret = Some(SecretRecord {
        format: SECRET_OPENPGP_TSK.into(),
        data: b"tsk".to_vec(),
    });
    store.add_crypto_key(ana.id, escrowed).await.unwrap();
    let mut smime = new_key("S", vec![]);
    smime.kind = KEY_KIND_SMIME.into();
    smime.publish = true;
    smime.secret = Some(SecretRecord {
        format: SECRET_PKCS12.into(),
        data: b"pfx".to_vec(),
    });
    store.add_crypto_key(ana.id, smime).await.unwrap();
    let mut private = new_key("P", vec![]);
    private.publish = false;
    store.add_crypto_key(bo.id, private).await.unwrap();

    let stats = store.crypto_stats(None).await.unwrap();
    assert_eq!(stats.len(), 2);
    assert_eq!(
        stats[0],
        CryptoDomainStatsRecord {
            domain: "example.org".into(),
            wkd: true,
            users_with_keys: 2,
            openpgp_keys: 2,
            smime_certificates: 1,
            published_openpgp: 1,
            escrowed_keys: 2,
        }
    );
    assert_eq!(stats[1].users_with_keys, 0);
    let only = store
        .crypto_stats(Some(vec!["other.test".into()]))
        .await
        .unwrap();
    assert_eq!(only.len(), 1);
    let counts = store.crypto_key_counts(vec![ana.id, cy.id]).await.unwrap();
    assert_eq!(
        counts,
        [
            (
                ana.id,
                CryptoKeyCountsRecord {
                    openpgp: 1,
                    smime: 1,
                    escrowed: 2
                }
            ),
            (cy.id, CryptoKeyCountsRecord::default())
        ]
    );
    assert_eq!(store.escrow_count().await.unwrap(), 2);
    let before = store.crypto_state(ana.id, KIND_CRYPTO_KEY).await.unwrap();
    assert_eq!(store.purge_escrow(NOW).await.unwrap(), 2);
    assert_eq!(store.escrow_count().await.unwrap(), 0);
    assert!(store.crypto_state(ana.id, KIND_CRYPTO_KEY).await.unwrap() > before);
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_an_account_leaves_no_crypto_rows() {
    let store = testing::store().await;
    let ana = account(&store, "ana@example.org").await;
    store
        .add_crypto_key(
            ana.id,
            new_key("K", vec![address("ana@example.org", b"cut")]),
        )
        .await
        .unwrap();
    store
        .write_autocrypt(
            ana.id,
            AutocryptWrite::Replace {
                last_seen: NOW,
                autocrypt_timestamp: NOW,
                prefer_encrypt: "mutual".into(),
                key: Box::new(peer("bo@remote.test", "A", PEER_SOURCE_AUTOCRYPT, NOW)),
            },
        )
        .await
        .unwrap();
    store
        .set_crypto_settings(ana.id, CryptoSettingsRecord::default(), NOW)
        .await
        .unwrap();
    let inbox = store
        .mailbox_by_name(ana.id, "INBOX")
        .await
        .unwrap()
        .unwrap();
    store
        .deliver(NewEmail {
            org_id: ana.org_id,
            account_id: ana.id,
            mailbox_id: inbox.id,
            extra_mailboxes: Vec::new(),
            keywords: Default::default(),
            blob_hash: BlobHash("d".repeat(64)),
            size: 10,
            internal_date: 1,
            sys_flags: 0,
            meta: "{}".into(),
            imip: false,
            crypto_inbox: true,
            autocrypt_from: None,
            quota: rp_store::QuotaCheck::Enforce,
        })
        .await
        .unwrap();
    store.delete_account(ana.id).await.unwrap();
    for table in [
        "crypto_inbox",
        "crypto_autocrypt_peer",
        "crypto_peer_key",
        "crypto_key_address",
        "crypto_key",
        "crypto_settings",
    ] {
        let n: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
                .fetch_one(&store.pool)
                .await
                .unwrap();
        assert_eq!(n, 0, "{table}");
    }
    assert!(
        store
            .wkd_records("example.org", "h-ana", 0)
            .await
            .unwrap()
            .is_empty()
    );
}
