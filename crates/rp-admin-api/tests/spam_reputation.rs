//! The content filter's reputation and campaign endpoints through the real
//! web router, with a disposable PostgreSQL store seeded through the store
//! traits.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rp_blob::FsBlobStore;
use rp_mail::Mail;
use rp_mail::admin::{Grant, NewUser};
use rp_mail::spam_reputation::{Key, SpamHasher};
use rp_spam::campaign::{Delta, SKETCH};
use rp_store::Store;
use rp_store::spam::{FingerprintDelta, HalfLives, ReputationDelta, SpamReport};
use serde_json::{Value, json};
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

const HOST: &str = "mail.example.net";
const BASE: &str = "/api/admin/antispam/engine";
const NOW: i64 = 1_800_000_000;

fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}

struct Env {
    _dir: TempDir,
    router: Router,
    store: Arc<dyn Store>,
    root: String,
    ana: String,
    org: String,
}

struct Reply {
    status: StatusCode,
    body: Value,
}

impl Reply {
    fn ok(self) -> Value {
        assert!(self.status.is_success(), "{} {}", self.status, self.body);
        self.body
    }

    fn errors(&self) -> Vec<(&str, &str)> {
        assert_eq!(
            self.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            self.body
        );
        self.body["errors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e["field"].as_str().unwrap(), e["code"].as_str().unwrap()))
            .collect()
    }
}

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn Store> = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(store.clone(), Arc::new(blobs));
    mail.create_domain("example.org").await.unwrap();
    for (address, grants) in [
        ("root@example.org", vec![Grant::server_admin()]),
        ("dana@example.org", vec![Grant::domain_admin("example.org")]),
        ("ana@example.org", vec![]),
    ] {
        mail.add_user(NewUser {
            address: address.into(),
            display_name: address.split('@').next().unwrap().into(),
            password: test_password().into(),
            quota_bytes: None,
            grants,
            directory: None,
        })
        .await
        .unwrap();
    }
    let org = store
        .account_by_login("ana@example.org")
        .await
        .unwrap()
        .unwrap()
        .org_id
        .to_string();
    let mut config = rp_http::Config::new();
    config.allow_insecure_http = true;
    config.hostname = HOST.into();
    let router = rp_http::router(mail.clone(), &config).unwrap();
    let mut env = Env {
        _dir: dir,
        router,
        store,
        root: String::new(),
        ana: String::new(),
        org,
    };
    env.root = env.login("root").await;
    env.ana = env.login("ana").await;
    env
}

impl Env {
    async fn send(&self, method: &str, path: &str, body: Option<Value>, cookie: &str) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", HOST);
        if method != "GET" {
            request = request.header("x-rustpost-request", "1");
        }
        if body.is_some() {
            request = request.header("content-type", "application/json");
        }
        if !cookie.is_empty() {
            request = request.header("cookie", cookie);
        }
        let body = body.map(|b| Body::from(b.to_string())).unwrap_or_default();
        let mut request = request.body(body).unwrap();
        request
            .extensions_mut()
            .insert(rp_http::Peer("192.0.2.1:50000".parse().unwrap()));
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let cookie = response
            .headers()
            .get("set-cookie")
            .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let mut body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        if let Some(cookie) = cookie {
            body = json!({ "cookie": cookie });
        }
        Reply { status, body }
    }

    async fn login(&self, local: &str) -> String {
        let body = json!({"username": format!("{local}@example.org"), "password": test_password()});
        let reply = self.send("POST", "/api/auth/login", Some(body), "").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body["cookie"].as_str().unwrap().to_owned()
    }

    async fn get(&self, path: &str) -> Reply {
        self.send("GET", &format!("{BASE}{path}"), None, &self.root)
            .await
    }

    /// Bo's address seen 10 times by the organization, 4 of them reported
    /// as spam; Bo's network reported once by an administrator.
    async fn seed(&self) {
        let hasher = SpamHasher::load(&*self.store).await.unwrap();
        let spam = self.store.spam();
        let lives = HalfLives {
            long: 30.0 * 86_400.0,
            short: 86_400.0,
        };
        let address = hasher.key(&Key::address("bo@partner.test"));
        spam.apply_reputation_batch(
            "seed",
            &[ReputationDelta {
                org: self.org.clone(),
                kind: "address".into(),
                key: address.clone(),
                messages: 10.0,
                short: 10.0,
                first_seen: NOW,
                at: NOW,
            }],
            lives,
            NOW,
        )
        .await
        .unwrap();
        for i in 0..4u8 {
            let report = SpamReport {
                reporter: "someone".into(),
                digest: vec![i; 32],
                org: self.org.clone(),
                label: "spam".into(),
                at: NOW,
            };
            spam.report_reputation(&report, &[("address".into(), address.clone())], lives)
                .await
                .unwrap();
        }
        let network = hasher.key(&Key::ip("198.51.100.7".parse().unwrap()));
        let report = SpamReport {
            reporter: "admin".into(),
            digest: vec![9; 32],
            org: String::new(),
            label: "spam".into(),
            at: NOW,
        };
        spam.report_reputation(&report, &[("ip".into(), network)], lives)
            .await
            .unwrap();
        // Two campaigns: one seen often, one reported.
        let delta = |hash: i64, n: i64| {
            let d = Delta::one(7, false, NOW);
            FingerprintDelta {
                hash,
                sightings: n,
                first_seen: d.first_seen,
                last_seen: d.last_seen,
                senders: vec![7],
                burst_day: d.burst_day,
                burst: vec![7],
            }
        };
        spam.apply_fingerprint_batch(
            "campaigns",
            &[delta(0x00ff, 40), delta(-2, 3)],
            SKETCH as i64,
            NOW,
        )
        .await
        .unwrap();
        spam.report_fingerprint(&report, -2, 3).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn lookups_show_every_organizations_counters() {
    let env = env().await;
    env.seed().await;
    let body = env
        .get("/reputation?kind=address&key=%20Bo@Partner.TEST")
        .await
        .ok();
    assert_eq!(body["kind"], "address");
    assert_eq!(body["key"], "bo@partner.test");
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    let entry = &items[0];
    assert_eq!(entry["org"], env.org.as_str());
    assert_eq!(entry["spamReports"], 4.0);
    assert_eq!(entry["spamRatio"], 0.4);
    assert_eq!(entry["bad"], true);
    assert_eq!(entry["good"], false);
    assert!(entry["messages"].as_f64().unwrap() > 9.9);
    assert!(
        entry["firstSeen"]
            .as_str()
            .unwrap()
            .starts_with("2027-01-15")
    );
    // An address of the network finds the network; the global counters of
    // administrator training have no organization.
    let body = env.get("/reputation?kind=ip&key=198.51.100.200").await.ok();
    assert_eq!(body["key"], "198.51.100.0/24");
    assert_eq!(body["items"][0]["org"], Value::Null);
    assert_eq!(body["items"][0]["spamReports"], 1.0);
    // Never seen.
    let body = env
        .get("/reputation?kind=domain&key=nobody.test")
        .await
        .ok();
    assert_eq!(body["items"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_keys_and_callers_are_refused() {
    let env = env().await;
    for (query, errors) in [
        ("kind=user&key=x", vec![("kind", "value.invalid")]),
        ("key=x", vec![("kind", "value.invalid")]),
        ("kind=address", vec![("key", "value.required")]),
        ("kind=address&key=nobody", vec![("key", "value.invalid")]),
        ("kind=ip&key=300.1.1.1", vec![("key", "value.invalid")]),
        ("kind=domain&key=a%20b", vec![("key", "value.invalid")]),
    ] {
        assert_eq!(
            env.get(&format!("/reputation?{query}")).await.errors(),
            errors,
            "{query}"
        );
    }
    assert_eq!(
        env.get("/campaigns?limit=0").await.errors(),
        [("limit", "value.invalid")]
    );
    assert_eq!(
        env.get("/campaigns?limit=501&order=newest").await.errors(),
        [("limit", "value.invalid"), ("order", "value.invalid")]
    );
    for (method, path, body) in [
        ("GET", "/reputation?kind=domain&key=partner.test", None),
        (
            "DELETE",
            "/reputation",
            Some(json!({"kind": "domain", "key": "partner.test"})),
        ),
        ("GET", "/campaigns", None),
    ] {
        let reply = env
            .send(method, &format!("{BASE}{path}"), body.clone(), &env.ana)
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method} {path}");
        let reply = env.send(method, &format!("{BASE}{path}"), body, "").await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reset_forgets_the_key_everywhere() {
    let env = env().await;
    env.seed().await;
    let reply = env
        .send(
            "DELETE",
            &format!("{BASE}/reputation"),
            Some(json!({"kind": "address", "key": "bo@partner.test"})),
            &env.root,
        )
        .await
        .ok();
    assert_eq!(reply, json!({"removed": 1}));
    let body = env
        .get("/reputation?kind=address&key=bo@partner.test")
        .await
        .ok();
    assert_eq!(body["items"], json!([]));
    let reply = env
        .send(
            "DELETE",
            &format!("{BASE}/reputation"),
            Some(json!({"kind": "address", "key": "nobody"})),
            &env.root,
        )
        .await;
    assert_eq!(reply.errors(), [("key", "value.invalid")]);
    // The network's counters are another key.
    let body = env.get("/reputation?kind=ip&key=198.51.100.7").await.ok();
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn campaigns_list_counts_without_content() {
    let env = env().await;
    env.seed().await;
    let body = env.get("/campaigns").await.ok();
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["fingerprint"], "00000000000000ff");
    assert_eq!(items[0]["sightings"], 40);
    assert_eq!(items[0]["senders"], 1);
    assert_eq!(items[0]["burstSenders"], 1);
    assert_eq!(items[0]["burstDay"], "2027-01-15");
    assert_eq!(items[0]["spamReports"], 0);
    assert_eq!(
        items[0].as_object().unwrap().keys().collect::<Vec<_>>(),
        [
            "burstDay",
            "burstSenders",
            "fingerprint",
            "firstSeen",
            "hamReports",
            "lastSeen",
            "senders",
            "sightings",
            "spamReports"
        ]
    );
    let body = env.get("/campaigns?order=reports&limit=1").await.ok();
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["fingerprint"], "fffffffffffffffe");
    assert_eq!(items[0]["spamReports"], 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_openapi_document_describes_the_endpoints() {
    let env = env().await;
    let doc = env
        .send("GET", "/api/admin/openapi.json", None, "")
        .await
        .ok();
    let paths = doc["paths"].as_object().unwrap();
    for (path, methods) in [
        ("/reputation", &["get", "delete"][..]),
        ("/campaigns", &["get"]),
    ] {
        for method in methods {
            let operation = &paths[&format!("{BASE}{path}")][*method];
            assert!(operation["responses"].is_object(), "{method} {path}");
            assert_eq!(operation["tags"], json!(["antispam"]));
        }
    }
    let schemas = doc["components"]["schemas"].as_object().unwrap();
    for name in [
        "SenderReputation",
        "SenderReputationCounters",
        "ResetSenderReputation",
        "SenderReputationReset",
        "SpamCampaign",
        "SpamCampaignList",
    ] {
        assert!(schemas.contains_key(name), "missing schema {name}");
    }
}
