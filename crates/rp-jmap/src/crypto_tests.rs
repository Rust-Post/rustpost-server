//! The crypto methods of docs/crypto.md section 5, against the in-memory
//! double of the crypto domain, on a real mail store.

use super::*;
use crate::crypto_api::TrustRoot;
use crate::crypto_double::Double;
use crate::import_tests::Env;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

const USING: [&str; 3] = [CORE, MAIL, RUSTPOST_CRYPTO];

/// A key in the double's text format, armored like a real one.
fn key(fpr: &str, uids: &[&str], extra: &str) -> String {
    let mut text = format!("fpr: {fpr}\n");
    for uid in uids {
        text.push_str(&format!("uid: {uid}\n"));
    }
    text.push_str(extra);
    crypto_key::armor(text.as_bytes())
}

fn ana_key(fpr: &str) -> String {
    key(fpr, &["Ana Ruiz <ana@example.org>"], "")
}

struct Crypto {
    env: Env,
    double: Double,
}

impl Crypto {
    async fn new() -> Self {
        Self {
            env: Env::new().await,
            double: Double::new(),
        }
    }

    fn id(&self) -> String {
        self.env.id()
    }

    async fn calls(&self, calls: Value) -> Vec<Value> {
        let r = self
            .env
            .request_with(
                &self.double,
                &self.env.ana,
                json!({ "using": USING, "methodCalls": calls }),
            )
            .await;
        r["methodResponses"].as_array().unwrap().clone()
    }

    async fn call(&self, name: &str, args: Value) -> Value {
        self.calls(json!([[name, args, "c"]])).await.remove(0)
    }

    /// The arguments of `name` with the account filled in.
    async fn on(&self, name: &str, mut args: Value) -> Value {
        args["accountId"] = json!(self.id());
        self.call(name, args).await
    }

    async fn create_key(&self, object: Value) -> Value {
        let r = self
            .on("CryptoKey/set", json!({ "create": { "k": object } }))
            .await;
        r[1].clone()
    }

    async fn keys(&self) -> Vec<Value> {
        let r = self.on("CryptoKey/get", json!({ "ids": null })).await;
        r[1]["list"].as_array().unwrap().clone()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn session_announces_crypto_only_when_enabled() {
    let t = Crypto::new().await;
    let plain = session(&t.env.mail, &t.env.ana).await;
    assert!(plain["capabilities"].get(RUSTPOST_CRYPTO).is_none());
    let services = Services {
        contacts: None,
        calendars: None,
        crypto: Some(&t.double),
        origin: crate::Origin::Internal,
    };
    let s = session_for(&t.env.mail, services, &t.env.ana).await;
    let id = t.id();
    assert_eq!(s["capabilities"][RUSTPOST_CRYPTO], json!({}));
    assert_eq!(s["primaryAccounts"][RUSTPOST_CRYPTO], id);
    assert_eq!(
        s["accounts"][&id]["accountCapabilities"][RUSTPOST_CRYPTO],
        json!({
            "openpgp": true, "smime": true, "mayEscrow": true,
            "mayLookupExternal": true, "mayUseKeyserver": true,
            "wkdDomains": ["example.org"], "maxKeys": 20, "maxKeySize": 262144,
            "maxPeerKeys": 5000, "maxLookupAddresses": 50,
        })
    );
    {
        let mut state = t.double.state.lock().unwrap();
        state.policy.allow_escrow = false;
        state.policy.allow_keyserver = false;
        state.wkd_domains.clear();
    }
    let s = session_for(&t.env.mail, services, &t.env.ana).await;
    let own = &s["accounts"][&id]["accountCapabilities"][RUSTPOST_CRYPTO];
    assert_eq!(own["mayEscrow"], false);
    assert_eq!(own["mayUseKeyserver"], false);
    assert_eq!(own["mayLookupExternal"], true);
    assert_eq!(own["wkdDomains"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn crypto_methods_need_the_capability_and_the_domain() {
    let t = Crypto::new().await;
    let call = json!([["CryptoKey/get", { "accountId": t.id() }, "0"]]);
    // Not in `using`.
    let r = t
        .env
        .request_with(
            &t.double,
            &t.env.ana,
            json!({ "using": [CORE, MAIL], "methodCalls": call }),
        )
        .await;
    assert_eq!(r["methodResponses"][0][1]["type"], "unknownMethod");
    // In `using`, but encryption is off on this server.
    let r = t
        .env
        .request(&t.env.ana, json!({ "using": USING, "methodCalls": call }))
        .await;
    assert_eq!(r["methodResponses"][0][1]["type"], "unknownMethod");
    // Changes are not tracked.
    for name in [
        "CryptoKey/changes",
        "PeerKey/changes",
        "PeerKey/queryChanges",
        "CryptoSettings/changes",
    ] {
        let r = t.on(name, json!({ "sinceState": "1" })).await;
        assert_eq!(r[1]["type"], "cannotCalculateChanges", "{name}");
    }
    let r = t.on("CryptoKey/nope", json!({})).await;
    assert_eq!(r[1]["type"], "unknownMethod");
    let r = t
        .call(
            "CryptoKey/get",
            json!({ "accountId": t.env.eva.id.to_string() }),
        )
        .await;
    assert_eq!(r[1]["type"], "accountNotFound");
}

#[tokio::test(flavor = "multi_thread")]
async fn own_keys_are_created_read_changed_and_destroyed() {
    let t = Crypto::new().await;
    let fpr = "8F3A1C0E5B7D9F21A4C6E8B0D2F4A6C8E0B2D4F6";
    let secret = STANDARD.encode(format!("fpr: {fpr}\nprotected"));
    let r = t
        .create_key(json!({ "type": "openpgp", "publicKey": ana_key(fpr),
                            "secretKey": secret, "publish": true, "label": "Work" }))
        .await;
    let created = &r["created"]["k"];
    assert!(created["id"].as_str().unwrap().starts_with('W'), "{r}");
    assert_eq!(created["fingerprint"], fpr);
    assert_eq!(created["hasSecretKeyOnServer"], true);
    assert_eq!(created["addresses"], json!(["ana@example.org"]));
    assert_eq!(created["userIds"], json!(["Ana Ruiz <ana@example.org>"]));
    assert_eq!(created["algorithm"], "ed25519+cv25519");
    assert_eq!(created["version"], 4);
    assert_eq!(created["createdAt"], "2023-11-14T22:13:20Z");
    assert_eq!(created["expiresAt"], Value::Null);
    assert_eq!(created["status"], "active");
    assert_eq!(created["canEncrypt"], true);
    // The first key of a type is the default whatever isDefault says.
    assert_eq!(created["isDefault"], true);
    let first = created["id"].as_str().unwrap().to_owned();

    // Base64 of the binary form works too; S/MIME has its own default.
    let second_fpr = "C0FFEE00000000000000000000000000000000AA";
    let binary = STANDARD.encode(format!("fpr: {second_fpr}\nuid: <ana@example.org>\n"));
    let r = t
        .create_key(json!({ "type": "openpgp", "publicKey": binary }))
        .await;
    let second = r["created"]["k"]["id"].as_str().unwrap().to_owned();
    assert_eq!(r["created"]["k"]["isDefault"], false);
    assert_eq!(r["created"]["k"]["hasSecretKeyOnServer"], false);
    let smime = STANDARD.encode("fpr: 5C8B\nuid: CN=Ana <ana@example.org>\n");
    let r = t
        .create_key(json!({ "type": "smime", "publicKey": smime, "chain": ["AQID"] }))
        .await;
    assert_eq!(r["created"]["k"]["isDefault"], true, "{r}");
    let smime_id = r["created"]["k"]["id"].as_str().unwrap().to_owned();

    // get: all, without the escrow unless named.
    let keys = t.keys().await;
    assert_eq!(keys.len(), 3);
    let k = keys.iter().find(|k| k["id"] == first).unwrap();
    assert!(k.get("secretKey").is_none());
    assert_eq!(k["type"], "openpgp");
    assert_eq!(k["label"], "Work");
    assert_eq!(k["publish"], true);
    assert_eq!(k["chain"], json!([]));
    let armored = k["publicKey"].as_str().unwrap();
    assert!(armored.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"));
    assert!(armored.ends_with("-----END PGP PUBLIC KEY BLOCK-----\n"));
    let s = keys.iter().find(|k| k["id"] == smime_id).unwrap();
    assert_eq!(s["chain"], json!(["AQID"]));
    assert_eq!(
        STANDARD.decode(s["publicKey"].as_str().unwrap()).unwrap(),
        b"fpr: 5C8B\nuid: CN=Ana <ana@example.org>\n"
    );
    let r = t
        .on(
            "CryptoKey/get",
            json!({ "ids": [first.clone(), second.clone(), "W999", "Z1"],
                    "properties": ["secretKey", "isDefault"] }),
        )
        .await;
    let list = r[1]["list"].as_array().unwrap();
    assert_eq!(
        list[0],
        json!({ "id": first, "secretKey": secret, "isDefault": true })
    );
    assert_eq!(list[1]["secretKey"], Value::Null);
    assert_eq!(r[1]["notFound"], json!(["W999", "Z1"]));
    let r = t
        .on("CryptoKey/get", json!({ "properties": ["nope"] }))
        .await;
    assert_eq!(r[1]["type"], "invalidArguments");

    // update: a newer copy, the default, the escrow, publish and label.
    let newer = key(
        fpr,
        &["Ana Ruiz <ana@example.org>"],
        "expires: 1900000000\n",
    );
    let r = t
        .on(
            "CryptoKey/set",
            json!({ "update": {
                first.clone(): { "publicKey": newer, "secretKey": null, "label": "Old",
                                 "type": "openpgp" },
                second.clone(): { "isDefault": true, "publish": false },
            } }),
        )
        .await;
    assert_eq!(r[1]["notUpdated"], Value::Null, "{r:?}");
    assert_eq!(r[1]["updated"][&first]["expiresAt"], "2030-03-17T17:46:40Z");
    assert_eq!(r[1]["updated"][&first]["hasSecretKeyOnServer"], false);
    assert_eq!(r[1]["updated"][&second]["isDefault"], true);
    let keys = t.keys().await;
    let by_id = |id: &str| keys.iter().find(|k| k["id"] == id).unwrap().clone();
    assert_eq!(by_id(&first)["isDefault"], false);
    assert_eq!(by_id(&first)["label"], "Old");
    assert_eq!(by_id(&second)["publish"], false);
    assert_eq!(by_id(&smime_id)["isDefault"], true);

    // update errors.
    let other = key("AAAA", &["Ana <ana@example.org>"], "");
    let long = "x".repeat(101);
    let r = t
        .on(
            "CryptoKey/set",
            json!({ "update": {
                first.clone(): { "publicKey": other },
                second.clone(): { "type": "smime" },
                smime_id.clone(): { "label": long },
                "W999": { "label": "x" },
                "#nope": { "label": "x" },
            } }),
        )
        .await;
    let errors = &r[1]["notUpdated"];
    assert_eq!(
        errors[&first],
        json!({ "type": "invalidProperties", "description": "crypto.fingerprintMismatch",
                "properties": ["publicKey"] })
    );
    assert_eq!(errors[&second]["properties"], json!(["type"]));
    assert_eq!(errors[&smime_id]["properties"], json!(["label"]));
    assert_eq!(errors["W999"]["type"], "notFound");
    assert_eq!(errors["#nope"]["type"], "notFound");
    let r = t
        .on(
            "CryptoKey/set",
            json!({ "update": { first.clone(): { "fingerprint": "X" } } }),
        )
        .await;
    assert_eq!(
        r[1]["notUpdated"][&first]["properties"],
        json!(["fingerprint"])
    );

    // destroy: the default goes, the newest other active key takes over.
    let r = t
        .on(
            "CryptoKey/set",
            json!({ "destroy": [second.clone(), "W999", "x"] }),
        )
        .await;
    assert_eq!(r[1]["destroyed"], json!([second]));
    assert_eq!(r[1]["notDestroyed"]["W999"]["type"], "notFound");
    assert_eq!(r[1]["notDestroyed"]["x"]["type"], "notFound");
    let keys = t.keys().await;
    assert_eq!(keys.len(), 2);
    assert_eq!(
        keys.iter().find(|k| k["id"] == first).unwrap()["isDefault"],
        true
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn creation_ids_reach_update_and_destroy() {
    let t = Crypto::new().await;
    let r = t
        .calls(json!([
            ["CryptoKey/set", { "accountId": t.id(),
                "create": { "k1": { "type": "openpgp", "publicKey": ana_key("AB01") } } }, "0"],
            ["CryptoKey/set", { "accountId": t.id(),
                "update": { "#k1": { "label": "renamed" } } }, "1"],
            ["CryptoKey/set", { "accountId": t.id(), "destroy": ["#k1"] }, "2"],
        ]))
        .await;
    let id = r[0][1]["created"]["k1"]["id"].clone();
    assert!(r[1][1]["updated"]["#k1"].is_object(), "{r:?}");
    assert_eq!(r[2][1]["destroyed"], json!(["#k1"]));
    assert!(t.keys().await.is_empty(), "{id}");
}

#[tokio::test(flavor = "multi_thread")]
async fn own_key_set_errors() {
    let t = Crypto::new().await;
    let r = t
        .create_key(json!({ "type": "openpgp", "publicKey": ana_key("AB01") }))
        .await;
    let existing = r["created"]["k"]["id"].clone();
    let err = |r: &Value| r["notCreated"]["k"].clone();
    let cases = [
        (
            json!({ "type": "openpgp", "publicKey": key("AB02", &["Eva <eva@example.org>"], "") }),
            json!({ "type": "invalidProperties", "description": "crypto.noOwnAddress",
                    "properties": ["publicKey"] }),
        ),
        (
            json!({ "type": "openpgp", "publicKey": ana_key("AB03").replace("-----END", "x") }),
            json!({ "type": "invalidProperties", "description": "crypto.invalidKey",
                    "properties": ["publicKey"] }),
        ),
        (
            json!({ "type": "openpgp", "publicKey": key("AB04", &["<ana@example.org>"], "secret\n") }),
            json!({ "type": "invalidProperties", "description": "crypto.secretInPublic",
                    "properties": ["publicKey"] }),
        ),
        (
            json!({ "type": "openpgp", "publicKey": ana_key("AB05"),
                    "secretKey": STANDARD.encode("unprotected") }),
            json!({ "type": "invalidProperties", "description": "crypto.unprotectedSecret",
                    "properties": ["secretKey"] }),
        ),
        (
            json!({ "type": "openpgp", "publicKey": ana_key("AB06"),
                    "secretKey": STANDARD.encode("fpr: FFFF") }),
            json!({ "type": "invalidProperties", "description": "crypto.fingerprintMismatch",
                    "properties": ["secretKey"] }),
        ),
        (
            json!({ "type": "openpgp", "publicKey": key("AB07", &["<ana@example.org>"], "encrypt: no\n") }),
            json!({ "type": "invalidProperties", "description": "crypto.cannotEncrypt",
                    "properties": ["publicKey"] }),
        ),
        (
            json!({ "type": "openpgp", "publicKey": ana_key("AB01") }),
            json!({ "type": "alreadyExists", "description": "crypto.alreadyExists",
                    "existingId": existing }),
        ),
        (
            json!({ "type": "openpgp", "publicKey": STANDARD.encode(vec![b'x'; 300_000]) }),
            json!({ "type": "tooLarge", "description": "crypto.tooLarge",
                    "properties": ["publicKey"] }),
        ),
    ];
    for (object, expected) in cases {
        let r = t.create_key(object.clone()).await;
        assert_eq!(err(&r), expected, "{object}");
    }
    for (object, property) in [
        (json!({ "publicKey": ana_key("AB08") }), "type"),
        (
            json!({ "type": "pgp", "publicKey": ana_key("AB08") }),
            "type",
        ),
        (json!({ "type": "openpgp" }), "publicKey"),
        (
            json!({ "type": "openpgp", "publicKey": "%%%" }),
            "publicKey",
        ),
        (
            json!({ "type": "openpgp", "publicKey": ana_key("AB08"), "chain": ["AQ=="] }),
            "chain",
        ),
        (
            json!({ "type": "smime", "publicKey": "AQ==", "chain": "AQ==" }),
            "chain",
        ),
        (
            json!({ "type": "openpgp", "publicKey": ana_key("AB08"), "secretKey": 1 }),
            "secretKey",
        ),
        (
            json!({ "type": "openpgp", "publicKey": ana_key("AB08"), "publish": "yes" }),
            "publish",
        ),
        (
            json!({ "type": "openpgp", "publicKey": ana_key("AB08"), "fingerprint": "AB08" }),
            "fingerprint",
        ),
    ] {
        let r = t.create_key(object.clone()).await;
        assert_eq!(err(&r)["type"], "invalidProperties", "{object}");
        assert_eq!(err(&r)["properties"], json!([property]), "{object}");
    }

    // Escrow switched off by the administrator.
    t.double.state.lock().unwrap().policy.allow_escrow = false;
    let r = t
        .create_key(json!({ "type": "openpgp", "publicKey": ana_key("AB09"),
                            "secretKey": STANDARD.encode("x") }))
        .await;
    assert_eq!(
        err(&r),
        json!({ "type": "forbidden", "description": "crypto.escrowDisabled" })
    );

    // At most 20 keys.
    for i in 0..19 {
        let r = t
            .create_key(json!({ "type": "openpgp", "publicKey": ana_key(&format!("CC{i:02}")) }))
            .await;
        assert!(r["created"]["k"].is_object(), "{i}: {r}");
    }
    let r = t
        .create_key(json!({ "type": "openpgp", "publicKey": ana_key("DD00") }))
        .await;
    assert_eq!(err(&r)["type"], "overQuota");

    let r = t
        .on(
            "CryptoKey/set",
            json!({ "ifInState": "nope", "destroy": [] }),
        )
        .await;
    assert_eq!(r[1]["type"], "stateMismatch");
}

#[tokio::test(flavor = "multi_thread")]
async fn peer_keys_are_kept_queried_and_verified() {
    let t = Crypto::new().await;
    let bo = key("B0B0", &["Bo Ek <bo@remote.test>"], "");
    let r = t
        .on(
            "PeerKey/set",
            json!({ "create": {
                "a": { "type": "openpgp", "email": "Bo@Remote.Test", "publicKey": bo },
                "b": { "type": "openpgp", "email": "cy@remote.test", "source": "lookup",
                       "publicKey": key("C0C0", &["Cy <cy@remote.test>", "Cy Work <cy@work.test>"], "") },
                "c": { "type": "smime", "email": "dee@remote.test", "source": "smime",
                       "verified": true, "chain": ["AQID"],
                       "publicKey": STANDARD.encode("fpr: D0D0\nuid: CN=Dee <dee@remote.test>\n") },
                "noUid": { "type": "openpgp", "email": "eve@remote.test", "publicKey": bo },
                "autocrypt": { "type": "openpgp", "email": "bo@remote.test",
                               "source": "autocrypt", "publicKey": bo },
                "badEmail": { "type": "openpgp", "email": "nope", "publicKey": bo },
                "extra": { "type": "openpgp", "email": "bo@remote.test", "publicKey": bo,
                           "fingerprint": "B0B0" },
            } }),
        )
        .await;
    let created = &r[1]["created"];
    let errors = &r[1]["notCreated"];
    let a = created["a"]["id"].as_str().unwrap().to_owned();
    assert!(a.starts_with('Z'));
    assert_eq!(created["a"]["source"], "import");
    assert_eq!(created["a"]["verified"], false);
    assert_eq!(created["a"]["autocrypt"], Value::Null);
    assert_eq!(created["c"]["verified"], true);
    assert_eq!(
        errors["noUid"],
        json!({ "type": "invalidProperties", "description": "crypto.noUserIdForEmail",
                "properties": ["email"] })
    );
    assert_eq!(errors["autocrypt"]["properties"], json!(["source"]));
    assert_eq!(errors["badEmail"]["properties"], json!(["email"]));
    assert_eq!(errors["extra"]["properties"], json!(["fingerprint"]));

    // The same key for the same address again updates it.
    let r = t
        .on(
            "PeerKey/set",
            json!({ "create": { "again": { "type": "openpgp", "email": "bo@remote.test",
                                           "publicKey": bo, "verified": true } } }),
        )
        .await;
    assert_eq!(r[1]["created"]["again"]["id"], a);

    let r = t
        .on("PeerKey/get", json!({ "ids": [a.clone(), "Z999"] }))
        .await;
    let got = &r[1]["list"][0];
    assert_eq!(got["email"], "bo@remote.test");
    assert_eq!(got["type"], "openpgp");
    assert_eq!(got["fingerprint"], "B0B0");
    assert_eq!(got["verified"], true);
    assert_eq!(got["userIds"], json!(["Bo Ek <bo@remote.test>"]));
    assert!(
        got["publicKey"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN PGP")
    );
    assert!(got["firstSeenAt"].is_string() && got["lastSeenAt"].is_string());
    assert_eq!(r[1]["notFound"], json!(["Z999"]));

    // query: exact address, text in user IDs, sorting and paging.
    let ids = |r: &Value| r[1]["ids"].clone();
    let r = t
        .on(
            "PeerKey/query",
            json!({ "filter": { "email": "BO@remote.test" } }),
        )
        .await;
    assert_eq!(ids(&r), json!([a.clone()]));
    let c = created["c"]["id"].clone();
    let b = created["b"]["id"].clone();
    let r = t
        .on("PeerKey/query", json!({ "filter": { "text": "work" } }))
        .await;
    assert_eq!(ids(&r), json!([b.clone()]));
    let r = t
        .on(
            "PeerKey/query",
            json!({ "sort": [{ "property": "email", "isAscending": false }],
                    "calculateTotal": true }),
        )
        .await;
    assert_eq!(ids(&r), json!([c.clone(), b.clone(), a.clone()]));
    assert_eq!(r[1]["total"], 3);
    assert_eq!(r[1]["canCalculateChanges"], false);
    let r = t
        .on(
            "PeerKey/query",
            json!({ "sort": [{ "property": "email" }], "position": 1, "limit": 1 }),
        )
        .await;
    assert_eq!(ids(&r), json!([b.clone()]));
    for args in [
        json!({ "filter": { "fingerprint": "B0B0" } }),
        json!({ "sort": [{ "property": "fingerprint" }] }),
    ] {
        let r = t.on("PeerKey/query", args.clone()).await;
        assert_eq!(r[0], "error", "{args}");
    }

    // update: verified only.
    let r = t
        .on(
            "PeerKey/set",
            json!({ "update": {
                a.clone(): { "verified": false, "email": "bo@remote.test" },
                b.as_str().unwrap(): { "email": "other@remote.test" },
                "Z999": { "verified": true },
            } }),
        )
        .await;
    assert_eq!(r[1]["updated"], json!({ a.clone(): null }));
    assert_eq!(
        r[1]["notUpdated"][b.as_str().unwrap()]["properties"],
        json!(["email"])
    );
    assert_eq!(r[1]["notUpdated"]["Z999"]["type"], "notFound");
    let r = t
        .on(
            "PeerKey/get",
            json!({ "ids": [a.clone()], "properties": ["verified"] }),
        )
        .await;
    assert_eq!(r[1]["list"][0], json!({ "id": a, "verified": false }));

    let r = t
        .on("PeerKey/set", json!({ "destroy": [a.clone(), "Z999"] }))
        .await;
    assert_eq!(r[1]["destroyed"], json!([a]));
    assert_eq!(r[1]["notDestroyed"]["Z999"]["type"], "notFound");
    let r = t.on("PeerKey/get", json!({})).await;
    assert_eq!(r[1]["list"].as_array().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn key_lookup_answers_in_order_with_every_source() {
    let t = Crypto::new().await;
    // Eva publishes a key; Ana keeps one for Bo; a remote key for Cy.
    let eva = key("E7A0", &["Eva <eva@example.org>"], "");
    let services = Services {
        contacts: None,
        calendars: None,
        crypto: Some(&t.double),
        origin: crate::Origin::Internal,
    };
    let r = api_for(
        &t.env.mail,
        services,
        &t.env.eva,
        json!({ "using": USING, "methodCalls": [["CryptoKey/set",
            { "accountId": t.env.eva.id.to_string(),
              "create": { "k": { "type": "openpgp", "publicKey": eva } } }, "0"]] }),
    )
    .await
    .unwrap();
    assert!(
        r["methodResponses"][0][1]["created"]["k"].is_object(),
        "{r}"
    );
    let bo = key("B0B0", &["Bo <bo@remote.test>"], "");
    let r = t
        .on(
            "PeerKey/set",
            json!({ "create": { "p": { "type": "openpgp", "email": "bo@remote.test",
                                       "publicKey": bo, "verified": true } } }),
        )
        .await;
    let peer = r[1]["created"]["p"]["id"].clone();
    t.double.state.lock().unwrap().remote.insert(
        "cy@remote.test".into(),
        b"fpr: C0C0\nuid: Cy <cy@remote.test>\nexpires: 1700000001\n".to_vec(),
    );

    let r = t
        .on(
            "KeyLookup/get",
            json!({ "addresses": ["Eva@Example.org", "bo@remote.test", "cy@remote.test"],
                    "fingerprints": ["b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"],
                    "types": ["openpgp"] }),
        )
        .await;
    let list = r[1]["list"].as_array().unwrap();
    assert_eq!(list.len(), 4, "{r:?}");
    assert_eq!(list[0]["address"], "eva@example.org");
    assert_eq!(list[0]["wkd"], "skipped");
    assert_eq!(list[0]["contacts"], "unavailable");
    assert_eq!(list[0]["autocrypt"], Value::Null);
    let local = &list[0]["candidates"][0];
    assert_eq!(local["source"], "local");
    assert_eq!(local["type"], "openpgp");
    assert_eq!(local["peerKeyId"], Value::Null);
    assert_eq!(local["fingerprint"], "E7A0");
    assert!(
        local["publicKey"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN PGP")
    );
    assert_eq!(local["chain"], json!([]));
    assert_eq!(local["status"], "active");
    assert_eq!(local["fetchedAt"], Value::Null);
    let candidate = &list[1]["candidates"][0];
    assert_eq!(candidate["source"], "peer");
    assert_eq!(candidate["peerKeyId"], peer);
    assert_eq!(candidate["verified"], true);
    assert_eq!(list[1]["wkd"], "notFound");
    assert_eq!(list[2]["wkd"], "found");
    assert_eq!(list[2]["candidates"][0]["source"], "wkd");
    assert_eq!(list[2]["candidates"][0]["status"], "expired");
    assert_eq!(
        list[2]["candidates"][0]["fetchedAt"],
        "2027-01-15T08:00:00Z"
    );
    assert_eq!(
        list[3]["fingerprint"],
        "B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0"
    );
    assert!(list[3].get("address").is_none());
    let (_, kinds, remote) = t.double.state.lock().unwrap().last_lookup.clone().unwrap();
    assert_eq!((kinds, remote), (vec![crypto_api::KeyKind::OpenPgp], true));

    let r = t
        .on(
            "KeyLookup/get",
            json!({ "addresses": ["cy@remote.test"], "remote": false }),
        )
        .await;
    assert_eq!(r[1]["list"][0]["wkd"], "skipped");
    let (_, kinds, remote) = t.double.state.lock().unwrap().last_lookup.clone().unwrap();
    assert_eq!(kinds.len(), 2);
    assert!(!remote);

    let many: Vec<String> = (0..51).map(|i| format!("u{i}@remote.test")).collect();
    let r = t.on("KeyLookup/get", json!({ "addresses": many })).await;
    assert_eq!(r[1]["type"], "requestTooLarge");
    let r = t
        .on(
            "KeyLookup/get",
            json!({ "fingerprints": (0..11).map(|i| format!("{i:040X}")).collect::<Vec<_>>() }),
        )
        .await;
    assert_eq!(r[1]["type"], "requestTooLarge");
    for args in [
        json!({}),
        json!({ "addresses": [] }),
        json!({ "addresses": ["nope"] }),
        json!({ "fingerprints": ["XYZ"] }),
        json!({ "addresses": ["a@b.test"], "types": ["pgp"] }),
        json!({ "addresses": ["a@b.test"], "remote": "yes" }),
    ] {
        let r = t.on("KeyLookup/get", args.clone()).await;
        assert_eq!(r[1]["type"], "invalidArguments", "{args}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_are_one_object() {
    let t = Crypto::new().await;
    let r = t.on("CryptoSettings/get", json!({ "ids": null })).await;
    assert_eq!(
        r[1]["list"],
        json!([{ "id": "singleton", "defaultType": "openpgp", "signByDefault": false,
                 "encryptByDefault": false, "autocryptSend": true, "autocryptCollect": true,
                 "lookupWkd": true, "lookupKeyserver": false, "unlockMinutes": 15,
                 "smimeHideSubject": false }])
    );
    let r = t
        .on(
            "CryptoSettings/get",
            json!({ "ids": ["singleton", "other"] }),
        )
        .await;
    assert_eq!(r[1]["notFound"], json!(["other"]));
    assert_eq!(r[1]["list"].as_array().unwrap().len(), 1);

    let r = t
        .on(
            "CryptoSettings/set",
            json!({ "update": { "singleton": {
                "defaultType": "smime", "encryptByDefault": true, "unlockMinutes": 0,
                "lookupKeyserver": true, "smimeHideSubject": true } } }),
        )
        .await;
    assert_eq!(r[1]["updated"], json!({ "singleton": null }), "{r:?}");
    let r = t
        .on(
            "CryptoSettings/get",
            json!({ "properties": ["defaultType", "unlockMinutes"] }),
        )
        .await;
    assert_eq!(
        r[1]["list"][0],
        json!({ "id": "singleton", "defaultType": "smime", "unlockMinutes": 0 })
    );

    let r = t
        .on(
            "CryptoSettings/set",
            json!({ "update": {
                        "singleton": { "unlockMinutes": 30 },
                        "other": { "signByDefault": true } },
                    "create": { "x": {} }, "destroy": ["singleton"] }),
        )
        .await;
    assert_eq!(
        r[1]["notUpdated"]["singleton"]["properties"],
        json!(["unlockMinutes"])
    );
    assert_eq!(r[1]["notUpdated"]["other"]["type"], "notFound");
    assert_eq!(r[1]["notCreated"]["x"]["type"], "forbidden");
    assert_eq!(r[1]["notDestroyed"]["singleton"]["type"], "forbidden");
    for patch in [
        json!({ "signByDefault": "yes" }),
        json!({ "defaultType": "pgp" }),
        json!({ "nope": true }),
    ] {
        let r = t
            .on(
                "CryptoSettings/set",
                json!({ "update": { "singleton": patch.clone() } }),
            )
            .await;
        assert_eq!(
            r[1]["notUpdated"]["singleton"]["type"], "invalidProperties",
            "{patch}"
        );
    }

    t.double.state.lock().unwrap().policy.allow_keyserver = false;
    let r = t
        .on(
            "CryptoSettings/set",
            json!({ "update": { "singleton": { "lookupKeyserver": true } } }),
        )
        .await;
    assert_eq!(
        r[1]["notUpdated"]["singleton"],
        json!({ "type": "forbidden", "description": "crypto.keyserverDisabled",
                "properties": ["lookupKeyserver"] })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn pki_relay_and_trust_roots() {
    let t = Crypto::new().await;
    let ocsp = STANDARD.encode([0x30, 0x03, 0x02, 0x01, 0x01]);
    let r = t
        .on(
            "CryptoPki/fetch",
            json!({ "requests": [
                { "id": "a", "kind": "ocsp", "url": "http://ocsp.ca.test/", "body": ocsp },
                { "id": "b", "kind": "caIssuers", "url": "http://ca.test/ca.crt" },
                { "id": "c", "kind": "crl", "url": "http://127.0.0.1/x.crl" },
            ] }),
        )
        .await;
    let list = r[1]["list"].as_array().unwrap();
    assert_eq!(
        list[0],
        json!({ "id": "a", "status": "ok", "contentType": "application/ocsp-response",
                "data": ocsp })
    );
    assert_eq!(list[1]["contentType"], "application/pkix-cert");
    assert_eq!(
        list[2],
        json!({ "id": "c", "status": "forbidden", "contentType": null, "data": null })
    );
    let request = json!({ "id": "x", "kind": "crl", "url": "http://ca.test/x.crl" });
    let r = t
        .on("CryptoPki/fetch", json!({ "requests": vec![request; 11] }))
        // Requests are not ids: repeats count.
        .await;
    assert_eq!(r[1]["type"], "requestTooLarge");
    for requests in [
        json!([]),
        json!("x"),
        json!([{ "id": "x", "kind": "crl", "url": "http://ca.test/", "body": "AQ==" }]),
        json!([{ "id": "x", "kind": "ocsp", "url": "http://ca.test/" }]),
        json!([{ "id": "x", "kind": "dns", "url": "http://ca.test/" }]),
        json!([{ "kind": "crl", "url": "http://ca.test/" }]),
        json!([{ "id": "x", "kind": "crl" }]),
    ] {
        let r = t
            .on("CryptoPki/fetch", json!({ "requests": requests.clone() }))
            .await;
        assert_eq!(r[1]["type"], "invalidArguments", "{requests}");
    }

    t.double.state.lock().unwrap().roots.push(TrustRoot {
        id: "0193".into(),
        fingerprint: "5C8B".into(),
        subject: "CN=Example Internal CA".into(),
        der: vec![0x30, 0x00],
        not_after: 2_000_000_000,
        note: String::new(),
        created_at: 0,
    });
    let r = t.on("CryptoTrust/get", json!({})).await;
    assert_eq!(
        r[1],
        json!({ "accountId": t.id(), "state": "3",
                "list": [{ "fingerprint": "5C8B", "der": "MAA=" }] })
    );
}
