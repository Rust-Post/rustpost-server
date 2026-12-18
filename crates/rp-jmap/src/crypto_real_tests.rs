//! The crypto methods against package A's `rp_crypto::Crypto` on
//! PostgreSQL, with the GnuPG, OpenSSL and OpenPGP.js fixtures of
//! `interop/fixtures/crypto/`.

use super::*;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rp_blob::FsBlobStore;
use std::sync::Arc;

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("../../../interop/fixtures/crypto/", $name)).as_slice()
    };
}

const ANA_KEY: &[u8] = fixture!("gpg-ed25519.asc");
const ANA_KEY_BINARY: &[u8] = fixture!("gpg-ed25519.pgp");
const ANA_SECRET: &[u8] = fixture!("gpg-ed25519-secret.asc");
const RSA1024: &[u8] = fixture!("gpg-rsa1024.asc");
const UNPROTECTED: &[u8] = fixture!("gpg-unprotected-secret.asc");
const BO_KEY: &[u8] = fixture!("gpg-rsa3072.asc");
const USING: [&str; 4] = [CORE, MAIL, SUBMISSION, RUSTPOST_CRYPTO];

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

struct World {
    _dir: tempfile::TempDir,
    mail: Mail,
    crypto: rp_crypto::Crypto,
    ana: Account,
    fay: Account,
}

impl World {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(rp_store_postgres::testing::store().await);
        let mail = Mail::new(
            store.clone(),
            Arc::new(FsBlobStore::new(dir.path().join("blobs"))),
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
        let crypto = rp_crypto::Crypto::new(
            store,
            mail.clone(),
            rp_crypto::Config::new("mail.example.test"),
        )
        .unwrap();
        Self {
            _dir: dir,
            mail,
            crypto,
            ana,
            fay,
        }
    }

    fn services(&self) -> Services<'_> {
        Services {
            contacts: None,
            calendars: None,
            crypto: Some(&self.crypto),
            origin: crate::Origin::Internal,
        }
    }

    async fn call_as(&self, account: &Account, name: &str, mut args: Value) -> Value {
        args["accountId"] = json!(account.id.to_string());
        let r = api_for(
            &self.mail,
            self.services(),
            account,
            json!({ "using": USING, "methodCalls": [[name, args, "0"]] }),
        )
        .await
        .unwrap();
        r["methodResponses"][0].clone()
    }

    async fn call(&self, name: &str, args: Value) -> Value {
        self.call_as(&self.ana, name, args).await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn session_reflects_the_real_policy_and_wkd_domains() {
    let w = World::new().await;
    let s = session_for(&w.mail, w.services(), &w.ana).await;
    let own = &s["accounts"][w.ana.id.to_string()]["accountCapabilities"][RUSTPOST_CRYPTO];
    assert_eq!(own["wkdDomains"], json!(["example.test"]), "{s}");
    assert_eq!(own["mayEscrow"], true);
    assert_eq!(own["maxKeys"], 20);
    w.crypto
        .set_policy(rp_crypto::PolicyChange {
            allow_escrow: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    w.crypto
        .set_domain_wkd("example.test", false)
        .await
        .unwrap();
    let s = session_for(&w.mail, w.services(), &w.ana).await;
    let own = &s["accounts"][w.ana.id.to_string()]["accountCapabilities"][RUSTPOST_CRYPTO];
    assert_eq!(own["mayEscrow"], false);
    assert_eq!(own["wkdDomains"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn own_keys_with_gnupg_fixtures() {
    let w = World::new().await;
    let r = w
        .call(
            "CryptoKey/set",
            json!({ "create": { "k": {
                "type": "openpgp", "publicKey": text(ANA_KEY),
                "secretKey": STANDARD.encode(ANA_SECRET), "label": "GnuPG" } } }),
        )
        .await;
    let set = &r[1];
    assert_ne!(set["oldState"], set["newState"], "{r}");
    let created = &set["created"]["k"];
    let id = created["id"].as_str().unwrap().to_owned();
    assert!(id.starts_with('W'), "{r}");
    assert_eq!(created["fingerprint"].as_str().unwrap().len(), 40);
    assert_eq!(created["addresses"], json!(["ana@example.test"]));
    assert_eq!(created["hasSecretKeyOnServer"], true);
    assert_eq!(created["isDefault"], true);
    assert_eq!(created["status"], "active");
    assert_eq!(created["version"], 4);
    assert_eq!(created["canEncrypt"], true);
    assert_eq!(created["userIds"].as_array().unwrap().len(), 2);

    // What comes back is armor rp-crypto reads as the same key, and the
    // escrow is the bytes the browser uploaded.
    let r = w
        .call(
            "CryptoKey/get",
            json!({ "ids": [id.clone()], "properties": ["publicKey", "secretKey", "fingerprint"] }),
        )
        .await;
    let got = &r[1]["list"][0];
    let armored = got["publicKey"].as_str().unwrap();
    let (info, _) = rp_crypto::openpgp::inspect(armored.as_bytes(), request::unix_now()).unwrap();
    assert_eq!(info.emails.len(), 2);
    assert_eq!(
        STANDARD.decode(got["secretKey"].as_str().unwrap()).unwrap(),
        ANA_SECRET
    );

    // Errors from the real inspection.
    let create = |object: Value| {
        let w = &w;
        async move {
            let r = w
                .call("CryptoKey/set", json!({ "create": { "x": object } }))
                .await;
            r[1]["notCreated"]["x"].clone()
        }
    };
    let error =
        create(json!({ "type": "openpgp", "publicKey": STANDARD.encode(ANA_KEY_BINARY) })).await;
    assert_eq!(error["type"], "alreadyExists");
    assert_eq!(error["existingId"], id);
    let error = create(json!({ "type": "openpgp", "publicKey": text(RSA1024) })).await;
    assert_eq!(
        (error["type"].clone(), error["description"].clone()),
        (json!("invalidProperties"), json!("crypto.invalidKey"))
    );
    let error = create(json!({ "type": "openpgp", "publicKey": text(UNPROTECTED) })).await;
    assert_eq!(error["description"], "crypto.secretInPublic");
    let error = create(json!({ "type": "openpgp", "publicKey": text(BO_KEY) })).await;
    assert_eq!(error["description"], "crypto.noOwnAddress");
    let error =
        create(json!({ "type": "smime", "publicKey": text(fixture!("smime-server-eku.pem")) }))
            .await;
    assert_eq!(error["type"], "invalidProperties", "{error}");

    // The escrow can go, and Fay's account never sees Ana's keys.
    let r = w
        .call(
            "CryptoKey/set",
            json!({ "update": { id.clone(): { "secretKey": null, "publish": false } } }),
        )
        .await;
    assert_eq!(r[1]["updated"][&id]["hasSecretKeyOnServer"], false, "{r}");
    assert_eq!(r[1]["updated"][&id]["publish"], false);
    let r = w.call_as(&w.fay, "CryptoKey/get", json!({})).await;
    assert_eq!(r[1]["list"], json!([]));
    let r = w
        .call_as(&w.fay, "CryptoKey/set", json!({ "destroy": [id.clone()] }))
        .await;
    assert_eq!(r[1]["notDestroyed"][&id]["type"], "notFound");
    let r = w
        .call("CryptoKey/set", json!({ "destroy": [id.clone()] }))
        .await;
    assert_eq!(r[1]["destroyed"], json!([id]));
}

#[tokio::test(flavor = "multi_thread")]
async fn smime_certificate_with_pkcs12_escrow() {
    let w = World::new().await;
    let pem = text(fixture!("smime-ana.pem"));
    let r = w
        .call(
            "CryptoKey/set",
            json!({ "create": { "s": {
                "type": "smime", "publicKey": pem,
                "chain": [STANDARD.encode(fixture!("smime-ca.pem"))],
                "secretKey": STANDARD.encode(fixture!("smime-ana.p12")) } } }),
        )
        .await;
    let created = &r[1]["created"]["s"];
    assert_eq!(created["fingerprint"].as_str().unwrap().len(), 64, "{r}");
    assert_eq!(created["version"], 3);
    let id = created["id"].as_str().unwrap();
    let r = w.call("CryptoKey/get", json!({ "ids": [id] })).await;
    let got = &r[1]["list"][0];
    assert_eq!(got["type"], "smime");
    // base64 DER, which the browser hands to PKI.js.
    let der = STANDARD.decode(got["publicKey"].as_str().unwrap()).unwrap();
    assert_eq!(der[0], 0x30);
    assert_eq!(got["chain"].as_array().unwrap().len(), 1);
    let r = w
        .call(
            "CryptoKey/set",
            json!({ "create": { "p": {
                "type": "smime", "publicKey": text(fixture!("smime-ana-ec.pem")),
                "secretKey": STANDARD.encode(fixture!("smime-plain-keybag.p12")) } } }),
        )
        .await;
    assert_eq!(
        r[1]["notCreated"]["p"]["description"], "crypto.unprotectedSecret",
        "{r}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn peer_keys_lookup_settings_trust_and_pki() {
    let w = World::new().await;
    let r = w
        .call(
            "CryptoKey/set",
            json!({ "create": { "k": { "type": "openpgp", "publicKey": text(ANA_KEY) } } }),
        )
        .await;
    let fingerprint = r[1]["created"]["k"]["fingerprint"].clone();

    // Fay keeps Ana's key; a key for another address is refused.
    let r = w
        .call_as(
            &w.fay,
            "PeerKey/set",
            json!({ "create": {
                "a": { "type": "openpgp", "email": "ana@other.test", "publicKey": text(ANA_KEY) },
                "b": { "type": "openpgp", "email": "nobody@other.test", "publicKey": text(ANA_KEY) },
            } }),
        )
        .await;
    let peer = r[1]["created"]["a"]["id"].as_str().unwrap().to_owned();
    assert!(peer.starts_with('Z'), "{r}");
    assert_eq!(r[1]["created"]["a"]["fingerprint"], fingerprint);
    assert_eq!(
        r[1]["notCreated"]["b"],
        json!({ "type": "invalidProperties", "description": "crypto.noUserIdForEmail",
                "properties": ["email"] })
    );
    let r = w
        .call_as(
            &w.fay,
            "PeerKey/set",
            json!({ "update": { peer.clone(): { "verified": true } } }),
        )
        .await;
    assert_eq!(r[1]["updated"], json!({ peer.clone(): null }), "{r}");
    let r = w
        .call_as(
            &w.fay,
            "PeerKey/query",
            json!({ "filter": { "email": "ANA@other.test" } }),
        )
        .await;
    assert_eq!(r[1]["ids"], json!([peer.clone()]));

    // Fay looks Ana up: her published key is the local candidate.
    let r = w
        .call_as(
            &w.fay,
            "KeyLookup/get",
            json!({ "addresses": ["ana@example.test", "ana@other.test"], "remote": false,
                    "fingerprints": [fingerprint] }),
        )
        .await;
    let list = r[1]["list"].as_array().unwrap();
    assert_eq!(list.len(), 3, "{r}");
    assert_eq!(list[0]["address"], "ana@example.test");
    assert_eq!(list[0]["candidates"][0]["source"], "local");
    assert_eq!(list[0]["candidates"][0]["fingerprint"], fingerprint);
    let peer_candidate = &list[1]["candidates"][0];
    assert_eq!(peer_candidate["source"], "peer");
    assert_eq!(peer_candidate["peerKeyId"], peer);
    assert_eq!(peer_candidate["verified"], true);
    assert_eq!(list[2]["fingerprint"], fingerprint);
    assert!(!list[2]["candidates"].as_array().unwrap().is_empty());

    // Settings.
    let r = w
        .call(
            "CryptoSettings/set",
            json!({ "update": { "singleton": { "encryptByDefault": true, "unlockMinutes": 60 } } }),
        )
        .await;
    assert_ne!(r[1]["oldState"], r[1]["newState"], "{r}");
    let r = w.call("CryptoSettings/get", json!({})).await;
    assert_eq!(r[1]["list"][0]["encryptByDefault"], true);
    assert_eq!(r[1]["list"][0]["unlockMinutes"], 60);
    w.crypto
        .set_policy(rp_crypto::PolicyChange {
            allow_keyserver: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    let r = w
        .call(
            "CryptoSettings/set",
            json!({ "update": { "singleton": { "lookupKeyserver": true } } }),
        )
        .await;
    assert_eq!(
        r[1]["notUpdated"]["singleton"]["description"],
        "crypto.keyserverDisabled"
    );

    // Trust roots: the state is the policy revision.
    let before = w.call("CryptoTrust/get", json!({})).await;
    w.crypto
        .add_trust_root(fixture!("smime-ca.pem").to_vec(), String::new())
        .await
        .unwrap();
    let after = w.call("CryptoTrust/get", json!({})).await;
    assert_ne!(before[1]["state"], after[1]["state"]);
    assert_eq!(after[1]["list"].as_array().unwrap().len(), 1, "{after}");

    // The PKI relay refuses loopback before any network.
    let r = w
        .call(
            "CryptoPki/fetch",
            json!({ "requests": [{ "id": "a", "kind": "crl", "url": "http://127.0.0.1/x.crl" }] }),
        )
        .await;
    assert_eq!(r[1]["list"][0]["status"], "forbidden", "{r}");
}
