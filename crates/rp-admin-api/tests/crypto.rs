//! The encryption endpoints of the admin API (docs/crypto.md 6) through the
//! real web router, and the WKD record of the DNS check.

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rp_admin_api::{DnsError, DnsResolver, RecordKind};
use rp_blob::FsBlobStore;
use rp_mail::Mail;
use rp_mail::admin::{Grant, NewUser};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const HOST: &str = "mail.example.net";
fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}
const KEY: &[u8] = include_bytes!("../../../interop/fixtures/crypto/gpg-ed25519.asc");
const SECRET: &[u8] = include_bytes!("../../../interop/fixtures/crypto/gpg-ed25519-secret.asc");
const CA: &str = include_str!("../../../interop/fixtures/crypto/smime-ca.pem");
const LEAF: &str = include_str!("../../../interop/fixtures/crypto/smime-ana.pem");
const TLS: &[u8] = include_bytes!("../../../interop/fixtures/crypto/tls-server.pem");

#[derive(Default)]
struct FakeDns(Mutex<HashMap<(String, RecordKind), Vec<String>>>);

impl FakeDns {
    fn set(&self, name: &str, kind: RecordKind, records: &[&str]) {
        let records = records.iter().map(|r| (*r).to_owned()).collect();
        self.0
            .lock()
            .unwrap()
            .insert((name.trim_end_matches('.').to_owned(), kind), records);
    }
}

#[async_trait]
impl DnsResolver for FakeDns {
    async fn lookup(&self, name: &str, kind: RecordKind) -> Result<Vec<String>, DnsError> {
        let key = (name.trim_end_matches('.').to_ascii_lowercase(), kind);
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .unwrap_or_default())
    }
}

struct Env {
    _dir: tempfile::TempDir,
    router: Router,
    dns: Arc<FakeDns>,
    crypto: rp_crypto::Crypto,
    ana: rp_mail::Account,
}

async fn env_with(tls_names: Vec<String>) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let mail = Mail::new(
        store.clone(),
        Arc::new(FsBlobStore::new(dir.path().join("b"))),
    );
    mail.create_domain("example.test").await.unwrap();
    mail.create_domain("other.org").await.unwrap();
    for (address, grants) in [
        ("root@example.test", vec![Grant::server_admin()]),
        (
            "dana@example.test",
            vec![Grant::domain_admin("example.test")],
        ),
        ("ana@example.test", vec![]),
    ] {
        mail.add_user(NewUser {
            address: address.into(),
            display_name: address.into(),
            password: test_password().into(),
            quota_bytes: None,
            grants,
            directory: Default::default(),
        })
        .await
        .unwrap();
    }
    let ana = mail
        .lookup_recipient("ana@example.test")
        .await
        .unwrap()
        .unwrap();
    let crypto = rp_crypto::Crypto::with_resolver(
        store,
        mail.clone(),
        rp_crypto::Config::new(HOST),
        Arc::new(rp_crypto::fetch::StaticResolve::default()),
    )
    .unwrap();
    let mut config = rp_http::Config::new();
    config.allow_insecure_http = true;
    config.hostname = HOST.into();
    let dns = Arc::new(FakeDns::default());
    config.admin_dns = Some(dns.clone());
    config.crypto = Some(crypto.clone());
    if !tls_names.is_empty() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        config.certificates = Some(Arc::new(
            rp_net::CertStore::self_signed(&tls_names, now, 30).unwrap(),
        ));
    }
    let router = rp_http::router(mail, &config).unwrap();
    Env {
        _dir: dir,
        router,
        dns,
        crypto,
        ana,
    }
}

async fn env() -> Env {
    env_with(rp_crypto::x509::dns_names(TLS)).await
}

struct Reply {
    status: StatusCode,
    body: Value,
}

impl Reply {
    fn errors(&self) -> Vec<(String, String)> {
        assert_eq!(
            self.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{:?}",
            self.body
        );
        self.body["errors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["field"].as_str().unwrap().to_owned(),
                    e["code"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }
}

impl Env {
    async fn send(&self, method: &str, path: &str, body: Option<Value>, cookie: &str) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", HOST)
            .header("cookie", cookie);
        if method != "GET" {
            request = request.header("x-rustpost-request", "1");
        }
        if body.is_some() {
            request = request.header("content-type", "application/json");
        }
        let body = body.map(|b| Body::from(b.to_string())).unwrap_or_default();
        let mut request = request.body(body).unwrap();
        request
            .extensions_mut()
            .insert(rp_http::Peer("192.0.2.1:50000".parse().unwrap()));
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        Reply { status, body }
    }

    async fn login(&self, local: &str) -> String {
        let request = Request::post("/api/auth/login")
            .header("host", HOST)
            .header("x-rustpost-request", "1")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"username": format!("{local}@example.test"), "password": test_password()})
                    .to_string(),
            ))
            .unwrap();
        let mut request = request;
        request
            .extensions_mut()
            .insert(rp_http::Peer("192.0.2.1:50000".parse().unwrap()));
        let response = self.router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response.headers()["set-cookie"].to_str().unwrap();
        cookie.split(';').next().unwrap().to_owned()
    }

    async fn add_key(&self, escrow: bool) {
        self.crypto
            .add_key(
                &self.ana,
                rp_crypto::NewKey {
                    kind: rp_crypto::KeyKind::OpenPgp,
                    public: KEY.to_vec(),
                    chain: Vec::new(),
                    secret: escrow.then(|| rp_crypto::SecretBundle {
                        format: rp_crypto::SecretFormat::OpenPgpTsk,
                        data: SECRET.to_vec(),
                    }),
                    publish: true,
                    is_default: true,
                    label: String::new(),
                },
            )
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_and_escrow_purge() {
    let env = env().await;
    env.add_key(true).await;
    let root = env.login("root").await;
    let dana = env.login("dana").await;

    let policy = env
        .send("GET", "/api/admin/crypto/policy", None, &root)
        .await;
    assert_eq!(policy.status, StatusCode::OK);
    assert_eq!(policy.body["allowEscrow"], true);
    assert_eq!(policy.body["allowExternalLookup"], true);
    assert_eq!(policy.body["allowKeyserver"], true);
    assert_eq!(policy.body["escrowedKeys"], 1);
    assert!(policy.body["updatedAt"].is_string());
    let forbidden = env
        .send("GET", "/api/admin/crypto/policy", None, &dana)
        .await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);

    let changed = env
        .send(
            "PATCH",
            "/api/admin/crypto/policy",
            Some(json!({"allowEscrow": false, "allowKeyserver": false})),
            &root,
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK);
    assert_eq!(changed.body["allowEscrow"], false);
    assert_eq!(changed.body["allowKeyserver"], false);
    assert_eq!(changed.body["allowExternalLookup"], true);
    let unknown = env
        .send(
            "PATCH",
            "/api/admin/crypto/policy",
            Some(json!({"allowAll": true})),
            &root,
        )
        .await;
    assert_eq!(unknown.status, StatusCode::UNPROCESSABLE_ENTITY);

    let wrong = env
        .send(
            "POST",
            "/api/admin/crypto/escrow/purge",
            Some(json!({"confirm": "yes"})),
            &root,
        )
        .await;
    assert_eq!(wrong.errors(), [("confirm".into(), "value.invalid".into())]);
    let purged = env
        .send(
            "POST",
            "/api/admin/crypto/escrow/purge",
            Some(json!({"confirm": "delete escrowed keys"})),
            &root,
        )
        .await;
    assert_eq!(purged.status, StatusCode::OK);
    assert_eq!(purged.body, json!({"deleted": 1}));
}

#[tokio::test(flavor = "multi_thread")]
async fn stats_domain_wkd_and_user_keys() {
    let env = env().await;
    env.add_key(true).await;
    let root = env.login("root").await;
    let dana = env.login("dana").await;

    let all = env
        .send("GET", "/api/admin/crypto/stats", None, &root)
        .await;
    let items = all.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(
        items[0],
        json!({"domain": "example.test", "wkd": true, "usersWithKeys": 1, "openpgpKeys": 1,
               "smimeCertificates": 0, "publishedOpenpgp": 1, "escrowedKeys": 1})
    );
    let theirs = env
        .send("GET", "/api/admin/crypto/stats", None, &dana)
        .await;
    assert_eq!(theirs.body["items"].as_array().unwrap().len(), 1);

    let domain = env
        .send("GET", "/api/admin/domains/example.test", None, &root)
        .await;
    assert_eq!(domain.body["wkd"], true);
    let off = env
        .send(
            "PATCH",
            "/api/admin/domains/example.test",
            Some(json!({"wkd": false})),
            &dana,
        )
        .await;
    assert_eq!(off.status, StatusCode::OK);
    assert_eq!(off.body["wkd"], false);
    let not_theirs = env
        .send(
            "PATCH",
            "/api/admin/domains/other.org",
            Some(json!({"wkd": false})),
            &dana,
        )
        .await;
    assert_eq!(not_theirs.status, StatusCode::FORBIDDEN);
    let list = env.send("GET", "/api/admin/domains", None, &root).await;
    let wkd: Vec<&Value> = list.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| &d["wkd"])
        .collect();
    assert_eq!(wkd, [&json!(false), &json!(true)]);

    let users = env.send("GET", "/api/admin/users?q=ana", None, &root).await;
    let ana = &users.body["items"][0];
    assert_eq!(
        ana["keys"],
        json!({"openpgp": 1, "smime": 0, "escrowed": true})
    );
    let id = ana["id"].as_str().unwrap();
    let one = env
        .send("GET", &format!("/api/admin/users/{id}"), None, &root)
        .await;
    assert_eq!(one.body["keys"]["openpgp"], 1);
    // No key material anywhere.
    assert!(!users.body.to_string().contains("BEGIN PGP"));
}

#[tokio::test(flavor = "multi_thread")]
async fn trust_roots() {
    let env = env().await;
    let root = env.login("root").await;
    let created = env
        .send(
            "POST",
            "/api/admin/crypto/roots",
            Some(json!({"pem": CA, "note": "internal"})),
            &root,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert_eq!(created.body["note"], "internal");
    assert!(
        created.body["subject"]
            .as_str()
            .unwrap()
            .contains("Fixture CA")
    );
    assert_eq!(created.body["fingerprint"].as_str().unwrap().len(), 64);
    let taken = env
        .send(
            "POST",
            "/api/admin/crypto/roots",
            Some(json!({"pem": CA})),
            &root,
        )
        .await;
    assert_eq!(taken.errors(), [("pem".into(), "root.taken".into())]);
    let leaf = env
        .send(
            "POST",
            "/api/admin/crypto/roots",
            Some(json!({"pem": LEAF})),
            &root,
        )
        .await;
    assert_eq!(leaf.errors(), [("pem".into(), "root.invalid".into())]);
    let junk = env
        .send(
            "POST",
            "/api/admin/crypto/roots",
            Some(json!({"pem": "x"})),
            &root,
        )
        .await;
    assert_eq!(junk.errors(), [("pem".into(), "root.invalid".into())]);
    let list = env
        .send("GET", "/api/admin/crypto/roots", None, &root)
        .await;
    assert_eq!(list.body.as_array().unwrap().len(), 1);
    let id = created.body["id"].as_str().unwrap();
    let gone = env
        .send(
            "DELETE",
            &format!("/api/admin/crypto/roots/{id}"),
            None,
            &root,
        )
        .await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT);
    let again = env
        .send(
            "DELETE",
            &format!("/api/admin/crypto/roots/{id}"),
            None,
            &root,
        )
        .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
}

async fn check(env: &Env, root: &str) -> Value {
    let reply = env
        .send(
            "GET",
            "/api/admin/domains/example.test/dns/check",
            None,
            root,
        )
        .await;
    wkd_check(&reply)
}

fn wkd_check(reply: &Reply) -> Value {
    reply.body["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["purpose"] == "wkd")
        .cloned()
        .unwrap_or(Value::Null)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_wkd_record_and_its_check() {
    let env = env().await;
    let root = env.login("root").await;
    let records = env
        .send("GET", "/api/admin/domains/example.test/dns", None, &root)
        .await;
    let purposes: Vec<&str> = records
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["purpose"].as_str().unwrap())
        .collect();
    let wkd = purposes.iter().position(|p| *p == "wkd").unwrap();
    assert_eq!(purposes[wkd - 1], "srv");
    let record = &records.body[wkd];
    assert_eq!(record["type"], "CNAME");
    assert_eq!(record["name"], "openpgpkey.example.test.");
    assert_eq!(record["value"], "mail.example.net.");
    assert_eq!(record["required"], false);

    assert_eq!(check(&env, &root).await["status"], "missing");
    // A CNAME to us, and the certificate names openpgpkey.example.test.
    env.dns.set(
        "openpgpkey.example.test",
        RecordKind::Cname,
        &["mail.example.net."],
    );
    assert_eq!(check(&env, &root).await["status"], "ok");
    env.dns.set(
        "openpgpkey.example.test",
        RecordKind::Cname,
        &["web.example.net."],
    );
    let other = check(&env, &root).await;
    assert_eq!(
        (other["status"].as_str(), other["detail"].as_str()),
        (Some("mismatch"), Some("wkd.other_host"))
    );
    // Addresses equal to ours do too.
    env.dns
        .set("openpgpkey.example.test", RecordKind::Cname, &[]);
    env.dns
        .set("mail.example.net", RecordKind::A, &["192.0.2.25"]);
    env.dns
        .set("openpgpkey.example.test", RecordKind::A, &["192.0.2.25"]);
    assert_eq!(check(&env, &root).await["status"], "ok");
    env.dns
        .set("openpgpkey.example.test", RecordKind::A, &["192.0.2.99"]);
    assert_eq!(check(&env, &root).await["detail"], "wkd.other_host");

    // WKD off: no record at all.
    env.crypto
        .set_domain_wkd("example.test", false)
        .await
        .unwrap();
    let records = env
        .send("GET", "/api/admin/domains/example.test/dns", None, &root)
        .await;
    assert!(!records.body.to_string().contains("\"wkd\""));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_check_warns_when_the_certificate_lacks_the_name() {
    let env = env_with(vec!["mail.example.net".into()]).await;
    let root = env.login("root").await;
    env.dns.set(
        "openpgpkey.example.test",
        RecordKind::Cname,
        &["mail.example.net."],
    );
    let reply = env
        .send(
            "GET",
            "/api/admin/domains/example.test/dns/check",
            None,
            &root,
        )
        .await;
    let wkd = wkd_check(&reply);
    assert_eq!(wkd["status"], "warning");
    assert_eq!(wkd["detail"], "wkd.no_certificate");
}
