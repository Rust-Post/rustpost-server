//! The crypto domain against a real store: own keys and their rules, WKD
//! answers, peer keys, lookups through a local HTTPS server standing in for
//! remote WKD and keys.openpgp.org, the Autocrypt worker, directory
//! publication, trust roots and the PKI relay.

use super::*;
use crate::directory::{MEDIA_PGP_KEYS, Unavailable};
use crate::fetch::{Fetcher, Resolve};
use crate::testutil::{self, Answer};
use async_trait::async_trait;
use base64::Engine;
use rp_blob::FsBlobStore;
use std::collections::HashMap;

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("../../../interop/fixtures/crypto/", $name)).as_slice()
    };
}

const ANA_KEY: &[u8] = fixture!("gpg-ed25519.asc");
const ANA_SECRET: &[u8] = fixture!("gpg-ed25519-secret.asc");
const BO_KEY: &[u8] = fixture!("gpg-rsa3072.asc");
const EVA_KEY: &[u8] = fixture!("gpg-subkey-revoked.asc");
const UNPROTECTED: &[u8] = fixture!("gpg-unprotected-secret.asc");
const JS_SECRET: &[u8] = fixture!("openpgpjs-v4-secret.asc");
const AUTHSERV: &str = "mail.example.test";

/// Answers what tests set, fails for names under `broken.test`.
struct TestResolve(HashMap<String, Vec<IpAddr>>);

#[async_trait]
impl Resolve for TestResolve {
    async fn ips(&self, host: &str) -> std::result::Result<Vec<IpAddr>, String> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if host.ends_with("broken.test") {
            return Err("SERVFAIL".into());
        }
        Ok(self.0.get(&host).cloned().unwrap_or_default())
    }
}

#[derive(Default)]
struct MemoryDirectory {
    keys: Mutex<Vec<ContactKey>>,
    published: Mutex<HashMap<AccountId, Vec<DirectoryKey>>>,
}

#[async_trait]
impl Directory for MemoryDirectory {
    async fn keys_for(&self, _: &Account, addresses: &[String]) -> anyhow::Result<Vec<ContactKey>> {
        Ok(self
            .keys
            .lock()
            .unwrap()
            .iter()
            .filter(|k| addresses.contains(&k.address))
            .cloned()
            .collect())
    }

    async fn publish(&self, account: &Account, keys: Vec<DirectoryKey>) -> anyhow::Result<()> {
        self.published.lock().unwrap().insert(account.id, keys);
        Ok(())
    }
}

struct World {
    _dir: tempfile::TempDir,
    store: Arc<rp_store_postgres::PostgresStore>,
    mail: Mail,
    crypto: Crypto,
    directory: Arc<MemoryDirectory>,
    server: testutil::Server,
    ana: Account,
    fay: Account,
}

fn binary(armored: &[u8]) -> Vec<u8> {
    openpgp::split(armored).unwrap().remove(0)
}

async fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let mail = Mail::new(
        store.clone(),
        Arc::new(FsBlobStore::new(dir.path().join("b"))),
    );
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.test").await.unwrap();
    let ana = mail
        .create_user(
            org,
            "ana@example.test",
            "Ana",
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();
    let fay = mail
        .create_user(
            org,
            "fay@example.test",
            "Fay",
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();

    let bo_hash = wkd::hash("bo");
    let eva_hash = wkd::hash("eva");
    let bo = binary(BO_KEY);
    let eva_armored = String::from_utf8(EVA_KEY.to_vec()).unwrap();
    let server = testutil::serve(
        &[
            "openpgpkey.remote.test",
            "direct.test",
            "keys.test",
            "ca.test",
        ],
        Arc::new(move |host: &str, target: &str| {
            let path = target.split('?').next().unwrap_or("");
            match (host, path) {
                ("openpgpkey.remote.test", p)
                    if p == format!("/.well-known/openpgpkey/remote.test/hu/{bo_hash}") =>
                {
                    Answer::ok(&bo)
                }
                ("keys.test", "/vks/v1/by-email/eva%40remote.test") => Answer {
                    headers: vec![("Content-Type".into(), "application/pgp-keys".into())],
                    ..Answer::ok(eva_armored.as_bytes())
                },
                ("ca.test", "/issuer.cer") => Answer::ok(b"issuer certificate"),
                _ => {
                    let _ = &eva_hash;
                    Answer::status(404)
                }
            }
        }),
    )
    .await;
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    let resolver: Arc<dyn Resolve> = Arc::new(TestResolve(HashMap::from([
        ("openpgpkey.remote.test".to_owned(), vec![loopback]),
        ("direct.test".to_owned(), vec![loopback]),
        ("keys.test".to_owned(), vec![loopback]),
        ("ca.test".to_owned(), vec![loopback]),
        (
            "internal.test".to_owned(),
            vec!["10.1.1.1".parse().unwrap()],
        ),
    ])));
    let mut config = Config::new(AUTHSERV);
    config.keyserver = "https://keys.test".into();
    let fetcher = Fetcher::new(resolver.clone(), std::slice::from_ref(&server.root), false)
        .unwrap()
        .with_exempt_addresses(vec![loopback])
        .with_port_override(Some(server.port));
    let directory = Arc::new(MemoryDirectory::default());
    let crypto = Crypto::with_resolver(store.clone(), mail.clone(), config, resolver)
        .unwrap()
        .with_fetcher(fetcher)
        .with_directory(directory.clone());
    World {
        _dir: dir,
        store,
        mail,
        crypto,
        directory,
        server,
        ana,
        fay,
    }
}

fn openpgp_key(public: &[u8]) -> NewKey {
    NewKey {
        kind: KeyKind::OpenPgp,
        public: public.to_vec(),
        chain: Vec::new(),
        secret: None,
        publish: true,
        is_default: false,
        label: String::new(),
    }
}

fn refusal<T: std::fmt::Debug>(result: Result<T>) -> Refusal {
    match result {
        Err(CryptoError::Refused(why)) => why,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn own_openpgp_keys_bind_publish_and_escrow() {
    let w = world().await;
    let mut new = openpgp_key(ANA_KEY);
    new.secret = Some(SecretBundle {
        format: SecretFormat::OpenPgpTsk,
        data: ANA_SECRET.to_vec(),
    });
    let key = w.crypto.add_key(&w.ana, new).await.unwrap();
    assert_eq!(
        key.addresses,
        ["ana@example.test"],
        "ana@other.test is not hers"
    );
    assert!(key.is_default && key.has_secret && key.publish);
    assert_eq!(key.info.algorithm, "ed25519+cv25519");
    assert_eq!(key.fingerprint, openpgp::fingerprint(ANA_KEY).unwrap());
    let secret = w.crypto.secret(&w.ana, key.id).await.unwrap().unwrap();
    assert_eq!(secret.data, ANA_SECRET);

    // WKD serves the cut key; the hash must match, the domain must be ours.
    let served = w
        .crypto
        .wkd("example.test", &wkd::hash("Ana"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        served,
        openpgp::for_address(ANA_KEY, "ana@example.test").unwrap()
    );
    assert!(
        w.crypto
            .wkd("example.test", &wkd::hash("fay"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        w.crypto
            .wkd("example.test", "not-a-hash")
            .await
            .unwrap()
            .is_none()
    );
    assert!(w.crypto.wkd_enabled("example.test").await.unwrap());
    assert!(!w.crypto.wkd_enabled("other.test").await.unwrap());
    assert_eq!(
        w.crypto.wkd_domains(&w.ana).await.unwrap(),
        ["example.test"]
    );

    // The directory got the key, cut to her login, and the key is synced.
    let published = w
        .directory
        .published
        .lock()
        .unwrap()
        .get(&w.ana.id)
        .cloned();
    let published = published.unwrap();
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].media_type, MEDIA_PGP_KEYS);
    assert!(
        w.store
            .unsynced_directory_accounts(10)
            .await
            .unwrap()
            .is_empty()
    );

    // The same key again, a key of nobody here, secret packets in public.
    assert_eq!(
        refusal(w.crypto.add_key(&w.ana, openpgp_key(ANA_KEY)).await),
        Refusal::AlreadyExists { existing: key.id }
    );
    assert_eq!(
        refusal(w.crypto.add_key(&w.ana, openpgp_key(BO_KEY)).await),
        Refusal::NoOwnAddress
    );
    assert_eq!(
        refusal(w.crypto.add_key(&w.ana, openpgp_key(ANA_SECRET)).await),
        Refusal::SecretPacketInPublic
    );
    assert!(matches!(
        w.crypto.add_key(&w.ana, openpgp_key(b"junk")).await,
        Err(CryptoError::Invalid(_))
    ));

    // Escrow rules on update.
    let escrow = |data: &[u8]| KeyChange {
        secret: Some(Some(SecretBundle {
            format: SecretFormat::OpenPgpTsk,
            data: data.to_vec(),
        })),
        ..KeyChange::default()
    };
    assert_eq!(
        refusal(
            w.crypto
                .update_key(&w.ana, key.id, escrow(UNPROTECTED))
                .await
        ),
        Refusal::UnprotectedSecret
    );
    assert_eq!(
        refusal(w.crypto.update_key(&w.ana, key.id, escrow(JS_SECRET)).await),
        Refusal::FingerprintMismatch
    );
    w.crypto
        .set_policy(PolicyChange {
            allow_escrow: Some(false),
            ..PolicyChange::default()
        })
        .await
        .unwrap();
    assert_eq!(
        refusal(
            w.crypto
                .update_key(&w.ana, key.id, escrow(ANA_SECRET))
                .await
        ),
        Refusal::EscrowDisabled
    );
    assert_eq!(w.crypto.escrow_count().await.unwrap(), 1);
    assert_eq!(w.crypto.purge_escrow().await.unwrap(), 1);
    assert!(!w.crypto.key(&w.ana, key.id).await.unwrap().has_secret);

    // A newer copy must be the same key.
    assert_eq!(
        refusal(
            w.crypto
                .update_key(
                    &w.ana,
                    key.id,
                    KeyChange {
                        public: Some(BO_KEY.to_vec()),
                        ..KeyChange::default()
                    }
                )
                .await
        ),
        Refusal::FingerprintMismatch
    );
    let relabelled = w
        .crypto
        .update_key(
            &w.ana,
            key.id,
            KeyChange {
                public: Some(ANA_KEY.to_vec()),
                label: Some("laptop".into()),
                publish: Some(false),
                ..KeyChange::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(relabelled.label, "laptop");
    assert!(
        w.crypto
            .wkd("example.test", &wkd::hash("ana"))
            .await
            .unwrap()
            .is_none()
    );
    let published = w
        .directory
        .published
        .lock()
        .unwrap()
        .get(&w.ana.id)
        .cloned();
    assert!(
        published.unwrap().is_empty(),
        "unpublished keys leave the directory"
    );

    w.crypto.remove_key(&w.ana, key.id).await.unwrap();
    assert!(matches!(
        w.crypto.key(&w.ana, key.id).await,
        Err(CryptoError::NotFound)
    ));
    let _ = &w.mail;
}

#[tokio::test(flavor = "multi_thread")]
async fn smime_certificates_and_pkcs12_escrow() {
    let w = world().await;
    let cert = |public: &[u8], secret: Option<&[u8]>| NewKey {
        kind: KeyKind::Smime,
        public: public.to_vec(),
        chain: vec![fixture!("smime-ca.pem").to_vec()],
        secret: secret.map(|data| SecretBundle {
            format: SecretFormat::Pkcs12,
            data: data.to_vec(),
        }),
        publish: true,
        is_default: false,
        label: String::new(),
    };
    let key = w
        .crypto
        .add_key(
            &w.ana,
            cert(fixture!("smime-ana.pem"), Some(fixture!("smime-ana.p12"))),
        )
        .await
        .unwrap();
    assert_eq!(key.kind, KeyKind::Smime);
    assert_eq!(key.chain.len(), 1);
    assert_eq!(key.fingerprint.len(), 64);
    assert_eq!(key.addresses, ["ana@example.test"]);
    assert_eq!(
        refusal(
            w.crypto
                .add_key(
                    &w.ana,
                    cert(
                        fixture!("smime-ana-ec.pem"),
                        Some(fixture!("smime-plain-keybag.p12"))
                    )
                )
                .await
        ),
        Refusal::UnprotectedSecret
    );
    assert_eq!(
        refusal(
            w.crypto
                .add_key(&w.ana, cert(fixture!("smime-server-eku.pem"), None))
                .await
        ),
        Refusal::NotEmailCert
    );
    assert_eq!(
        refusal(
            w.crypto
                .add_key(&w.ana, cert(fixture!("smime-sign-only.pem"), None))
                .await
        ),
        Refusal::CannotEncrypt
    );
    // Certificates reach the directory as DER; WKD never serves them.
    let published = w
        .directory
        .published
        .lock()
        .unwrap()
        .get(&w.ana.id)
        .cloned();
    assert_eq!(published.unwrap()[0].media_type, directory::MEDIA_PKIX_CERT);
    assert!(
        w.crypto
            .wkd("example.test", &wkd::hash("ana"))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn peer_keys_must_bind_their_address() {
    let w = world().await;
    let peer = w
        .crypto
        .add_peer_key(
            &w.ana,
            KeyKind::OpenPgp,
            "Bo@Remote.test",
            BO_KEY.to_vec(),
            Vec::new(),
            PeerSource::Import,
            false,
        )
        .await
        .unwrap();
    assert_eq!(peer.address, "bo@remote.test");
    assert_eq!(peer.source, PeerSource::Import);
    assert_eq!(peer.info.algorithm, "rsa3072");
    assert_eq!(
        refusal(
            w.crypto
                .add_peer_key(
                    &w.ana,
                    KeyKind::OpenPgp,
                    "cy@remote.test",
                    BO_KEY.to_vec(),
                    Vec::new(),
                    PeerSource::Import,
                    false
                )
                .await
        ),
        Refusal::NoUserIdForEmail
    );
    let verified = w
        .crypto
        .set_peer_verified(&w.ana, peer.id, true)
        .await
        .unwrap();
    assert!(verified.verified);
    assert_eq!(
        w.crypto
            .peer_keys(&w.ana, Some("bo@remote.test"))
            .await
            .unwrap()
            .len(),
        1
    );
    w.crypto.remove_peer_key(&w.ana, peer.id).await.unwrap();
    assert!(w.crypto.peer_keys(&w.ana, None).await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn lookups_in_order_with_remote_sources() {
    let w = world().await;
    w.crypto
        .add_key(&w.ana, openpgp_key(ANA_KEY))
        .await
        .unwrap();
    w.directory.keys.lock().unwrap().push(ContactKey {
        address: "bo@remote.test".into(),
        media_type: MEDIA_PGP_KEYS.into(),
        data: binary(BO_KEY),
        origin: ContactOrigin::Directory,
    });
    let addresses = [
        "ana@example.test".to_owned(),
        "bo@remote.test".to_owned(),
        "x@direct.test".to_owned(),
        "y@broken.test".to_owned(),
    ];
    let found = w
        .crypto
        .lookup(&w.fay, &addresses, &[KeyKind::OpenPgp], true)
        .await
        .unwrap();
    // A local user: authoritative, nothing remote asked.
    assert_eq!(found[0].candidates.len(), 1);
    assert_eq!(found[0].candidates[0].source, LookupSource::Local);
    assert_eq!(
        (found[0].wkd, found[0].vks),
        (RemoteStatus::Skipped, RemoteStatus::Skipped)
    );
    // A remote user: the GAL, then WKD (advanced method).
    let sources: Vec<LookupSource> = found[1].candidates.iter().map(|c| c.source).collect();
    assert_eq!(sources, [LookupSource::Directory, LookupSource::Wkd]);
    assert_eq!(found[1].wkd, RemoteStatus::Found);
    assert_eq!(found[1].contacts, ContactsStatus::Used);
    assert!(found[1].candidates[1].fetched_at.is_some());
    // No openpgpkey host: the direct method was asked, and had nothing.
    assert_eq!(found[2].wkd, RemoteStatus::NotFound);
    let requests = w.server.requests.lock().unwrap().clone();
    assert!(
        requests.iter().any(|(host, target)| host == "direct.test"
            && target.starts_with("/.well-known/openpgpkey/hu/"))
    );
    // A DNS failure is no reason to fall back to the direct method.
    assert_eq!(found[3].wkd, RemoteStatus::Error);
    assert!(!requests.iter().any(|(host, _)| host.contains("broken")));
    assert_eq!(found[3].vks, RemoteStatus::Disabled, "off by default");

    // The second time comes from the cache, also without remote.
    let again = w
        .crypto
        .lookup(&w.fay, &addresses[1..2], &[], false)
        .await
        .unwrap();
    assert_eq!(again[0].wkd, RemoteStatus::Cached);
    assert_eq!(again[0].candidates.len(), 2);
    let fresh = w
        .crypto
        .lookup(&w.fay, &["new@remote.test".to_owned()], &[], false)
        .await
        .unwrap();
    assert_eq!(fresh[0].wkd, RemoteStatus::Skipped);

    // The key server, once the user turns it on; WKD had nothing for Eva.
    w.crypto
        .set_settings(
            &w.fay,
            SettingsChange {
                lookup_keyserver: Some(true),
                ..SettingsChange::default()
            },
        )
        .await
        .unwrap();
    let eva = w
        .crypto
        .lookup(&w.fay, &["eva@remote.test".to_owned()], &[], true)
        .await
        .unwrap();
    assert_eq!(eva[0].wkd, RemoteStatus::NotFound);
    assert_eq!(eva[0].vks, RemoteStatus::Found);
    assert_eq!(eva[0].candidates[0].source, LookupSource::Vks);

    // The policy turns external lookups off for everyone.
    w.crypto
        .set_policy(PolicyChange {
            allow_external_lookup: Some(false),
            ..PolicyChange::default()
        })
        .await
        .unwrap();
    let off = w
        .crypto
        .lookup(&w.fay, &["z@remote.test".to_owned()], &[], true)
        .await
        .unwrap();
    assert_eq!(
        (off[0].wkd, off[0].vks),
        (RemoteStatus::Disabled, RemoteStatus::Disabled)
    );

    // By fingerprint: own and peer keys.
    let fpr = openpgp::fingerprint(ANA_KEY).unwrap();
    let by = w
        .crypto
        .lookup_fingerprints(&w.ana, &[fpr.to_lowercase()])
        .await
        .unwrap();
    assert!(by[0].by_fingerprint);
    assert_eq!(by[0].address, fpr);
    assert_eq!(by[0].candidates[0].source, LookupSource::Local);
    let many: Vec<String> = (0..51).map(|i| format!("u{i}@x.test")).collect();
    assert_eq!(
        refusal(w.crypto.lookup(&w.fay, &many, &[], false).await),
        Refusal::RequestTooLarge
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_directory_contacts_are_unavailable() {
    let mut w = world().await;
    w.crypto = w.crypto.clone().with_directory(Arc::new(Unavailable));
    let found = w
        .crypto
        .lookup(&w.fay, &["ana@example.test".to_owned()], &[], false)
        .await
        .unwrap();
    assert_eq!(found[0].contacts, ContactsStatus::Unavailable);
    // Publication waits: the key stays unsynced for the purge to retry.
    w.crypto
        .add_key(&w.ana, openpgp_key(ANA_KEY))
        .await
        .unwrap();
    assert_eq!(
        w.store.unsynced_directory_accounts(10).await.unwrap(),
        [w.ana.id]
    );
}

fn autocrypt_message(from: &str, results: &str, header: bool, date: &str) -> Vec<u8> {
    let keydata = base64::engine::general_purpose::STANDARD.encode(binary(BO_KEY));
    let mut folded = String::new();
    for (i, chunk) in keydata.as_bytes().chunks(70).enumerate() {
        folded.push_str(if i == 0 { "" } else { "\r\n " });
        folded.push_str(std::str::from_utf8(chunk).unwrap());
    }
    let autocrypt = if header {
        format!("Autocrypt: addr={from}; prefer-encrypt=mutual; keydata=\r\n {folded}\r\n")
    } else {
        String::new()
    };
    format!(
        "Authentication-Results: {results}\r\n{autocrypt}From: Bo <{from}>\r\n\
         To: ana@example.test\r\nDate: {date}\r\nSubject: hi\r\n\r\nhola\r\n"
    )
    .into_bytes()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_autocrypt_worker_collects_from_verified_senders_only() {
    let w = world().await;
    let verified = format!(
        "{AUTHSERV}; spf=pass smtp.mailfrom=bo@remote.test; dmarc=pass header.from=remote.test"
    );
    let forged = "elsewhere.test; dmarc=pass header.from=remote.test";
    let failing = format!(
        "{AUTHSERV}; spf=fail smtp.mailfrom=bo@remote.test; dmarc=fail header.from=remote.test"
    );
    let date = "Sat, 28 Nov 2026 10:00:00 +0000";
    for results in [forged, failing.as_str()] {
        let raw = Arc::new(autocrypt_message("bo@remote.test", results, true, date));
        let delivered = w.mail.deliver(&w.ana, raw).await.unwrap();
        assert_eq!(w.crypto.run_inbox("n").await.unwrap(), 1);
        let state = w
            .crypto
            .inbox_state(&w.ana, delivered.email_id)
            .await
            .unwrap();
        assert_eq!(state.as_deref(), Some("done"));
    }
    assert!(w.crypto.peer_keys(&w.ana, None).await.unwrap().is_empty());

    let raw = Arc::new(autocrypt_message("bo@remote.test", &verified, true, date));
    w.mail.deliver(&w.ana, raw).await.unwrap();
    assert_eq!(w.crypto.run_inbox("n").await.unwrap(), 1);
    let keys = w
        .crypto
        .peer_keys(&w.ana, Some("bo@remote.test"))
        .await
        .unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].source, PeerSource::Autocrypt);
    let state = keys[0].autocrypt.unwrap();
    assert_eq!(state.prefer_encrypt, PreferEncrypt::Mutual);
    assert_eq!(state.autocrypt_timestamp, 1_795_860_000);

    // A later message without the header is queued (Bo is a known peer)
    // and only moves last_seen.
    let later = "Sun, 29 Nov 2026 10:00:00 +0000";
    let raw = Arc::new(autocrypt_message("bo@remote.test", &verified, false, later));
    let delivered = w.mail.deliver(&w.ana, raw).await.unwrap();
    assert_eq!(
        w.crypto
            .inbox_state(&w.ana, delivered.email_id)
            .await
            .unwrap()
            .as_deref(),
        Some("pending")
    );
    w.crypto.run_inbox("n").await.unwrap();
    let state = w.crypto.peer_keys(&w.ana, None).await.unwrap()[0]
        .autocrypt
        .unwrap();
    // The delivery time bounds the date: the effective date is not in the
    // future of the arrival.
    assert!(state.last_seen > 1_795_860_000);
    assert_eq!(state.autocrypt_timestamp, 1_795_860_000);
    let lookup = w
        .crypto
        .lookup(&w.ana, &["bo@remote.test".to_owned()], &[], false)
        .await
        .unwrap();
    assert!(lookup[0].autocrypt.is_some());
    assert_eq!(lookup[0].candidates[0].source, LookupSource::Peer);

    // Turned off by the user: nothing collected.
    w.crypto
        .set_settings(
            &w.fay,
            SettingsChange {
                autocrypt_collect: Some(false),
                ..SettingsChange::default()
            },
        )
        .await
        .unwrap();
    let raw = Arc::new(autocrypt_message("bo@remote.test", &verified, true, date));
    w.mail.deliver(&w.fay, raw).await.unwrap();
    w.crypto.run_inbox("n").await.unwrap();
    assert!(w.crypto.peer_keys(&w.fay, None).await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_purge_publishes_what_was_left_unsynced() {
    let w = world().await;
    let plain = w.crypto.clone().with_directory(Arc::new(Unavailable));
    plain.add_key(&w.ana, openpgp_key(ANA_KEY)).await.unwrap();
    assert!(w.directory.published.lock().unwrap().is_empty());
    let now = unix_now();
    w.crypto.purge(now).await.unwrap();
    assert_eq!(w.directory.published.lock().unwrap()[&w.ana.id].len(), 1);
    assert!(
        w.store
            .unsynced_directory_accounts(10)
            .await
            .unwrap()
            .is_empty()
    );
    // The job lease keeps a second node out.
    let other = Crypto::with_resolver(
        w.store.clone(),
        w.mail.clone(),
        Config::new(AUTHSERV),
        Arc::new(TestResolve(HashMap::new())),
    )
    .unwrap();
    assert_eq!(other.purge(now).await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_policy_and_trust_roots() {
    let w = world().await;
    let settings = w.crypto.settings(&w.ana).await.unwrap();
    assert_eq!(
        (settings.unlock_minutes, settings.lookup_keyserver),
        (15, false)
    );
    assert_eq!(
        refusal(
            w.crypto
                .set_settings(
                    &w.ana,
                    SettingsChange {
                        unlock_minutes: Some(7),
                        ..SettingsChange::default()
                    }
                )
                .await
        ),
        Refusal::InvalidValue("unlockMinutes")
    );
    w.crypto
        .set_policy(PolicyChange {
            allow_keyserver: Some(false),
            ..PolicyChange::default()
        })
        .await
        .unwrap();
    assert_eq!(
        refusal(
            w.crypto
                .set_settings(
                    &w.ana,
                    SettingsChange {
                        lookup_keyserver: Some(true),
                        ..SettingsChange::default()
                    }
                )
                .await
        ),
        Refusal::KeyserverDisabled
    );
    let changed = w
        .crypto
        .set_settings(
            &w.ana,
            SettingsChange {
                unlock_minutes: Some(0),
                ..SettingsChange::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(changed.unlock_minutes, 0);
    assert_eq!(
        w.crypto.state(&w.ana, KIND_CRYPTO_SETTINGS).await.unwrap(),
        changed.modseq
    );

    let before = w.crypto.policy().await.unwrap().revision;
    let root = w
        .crypto
        .add_trust_root(fixture!("smime-ca.pem").to_vec(), "internal".into())
        .await
        .unwrap();
    assert!(root.subject.contains("Fixture CA"));
    assert!(w.crypto.policy().await.unwrap().revision > before);
    assert_eq!(
        refusal(
            w.crypto
                .add_trust_root(fixture!("smime-ca.pem").to_vec(), String::new())
                .await
        ),
        Refusal::RootTaken
    );
    assert!(matches!(
        w.crypto
            .add_trust_root(fixture!("smime-ana.pem").to_vec(), String::new())
            .await,
        Err(CryptoError::Invalid(KeyError::NotCa))
    ));
    assert_eq!(w.crypto.trust_roots().await.unwrap().len(), 1);
    w.crypto.remove_trust_root(&root.id).await.unwrap();
    assert!(matches!(
        w.crypto.remove_trust_root(&root.id).await,
        Err(CryptoError::NotFound)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_pki_relay_fetches_caches_and_refuses() {
    let w = world().await;
    let request = |url: &str| PkiRequest {
        kind: PkiKind::CaIssuers,
        url: url.into(),
        body: None,
    };
    let answers = w
        .crypto
        .pki_fetch(
            &w.ana,
            vec![
                request("https://ca.test/issuer.cer"),
                request("http://internal.test/issuer.cer"),
                request("https://ca.test/missing.cer"),
                PkiRequest {
                    kind: PkiKind::Ocsp,
                    url: "https://ca.test/ocsp".into(),
                    body: None,
                },
            ],
        )
        .await
        .unwrap();
    let statuses: Vec<RemoteStatus> = answers.iter().map(|a| a.status).collect();
    assert_eq!(
        statuses,
        [
            RemoteStatus::Found,
            RemoteStatus::Forbidden,
            RemoteStatus::Error,
            RemoteStatus::Error
        ]
    );
    assert_eq!(
        answers[0].data.as_deref(),
        Some(b"issuer certificate".as_slice())
    );
    assert_eq!(
        answers[0].content_type.as_deref(),
        Some("application/pkix-cert")
    );
    let served = w.server.requests.lock().unwrap().len();
    let again = w
        .crypto
        .pki_fetch(&w.ana, vec![request("https://ca.test/issuer.cer")])
        .await
        .unwrap();
    assert_eq!(again[0].status, RemoteStatus::Found);
    assert_eq!(
        w.server.requests.lock().unwrap().len(),
        served,
        "from the cache"
    );
    let too_many: Vec<PkiRequest> = (0..11).map(|_| request("https://ca.test/x")).collect();
    assert_eq!(
        refusal(w.crypto.pki_fetch(&w.ana, too_many).await),
        Refusal::RequestTooLarge
    );
}
