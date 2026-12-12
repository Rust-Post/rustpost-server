//! The certificate endpoints of the admin API (docs/acme.md 11), against a
//! real store, a fake DNS and a fake ACME authority.
//!
//! Tests marked "needs rp_acme::x509" read or make certificates and keys
//! with the x509 helpers of work package A; they run once those land.

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rp_acme::{AccountRequest, AcmeError, Authorities, AuthzSnapshot, OpenedAccount};
use rp_admin_api::{Admin, Caller, DnsError, DnsResolver, RecordKind, TlsMode};
use rp_blob::FsBlobStore;
use rp_mail::Mail;
use rp_mail::admin::{Grant, NewUser};
use rp_store::TlsStore;
use rp_store::tls::{CertSource, KeyState, KeyType, LeaseGuard, NewCertificate};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

const HOST: &str = "mail.example.net";
const NOW: i64 = 1_800_000_000;
const DIRECTORY: &str = "https://acme.test/directory";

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
        let records = self.0.lock().unwrap().get(&key).cloned();
        match records.as_deref() {
            Some([one]) if one == "FAIL" => Err(DnsError::Failed),
            _ => Ok(records.unwrap_or_default()),
        }
    }
}

/// What the fake authority answers to `open`.
#[derive(Clone)]
enum Answer {
    /// Never answers (egress to the authority blocked).
    Hangs,
    Opens,
    Fails(AcmeError),
}

struct FakeAuthorities {
    answer: Mutex<Answer>,
    requests: Mutex<Vec<AccountRequest>>,
}

struct NoAuthority(rp_acme::DirectoryInfo);

#[async_trait]
impl rp_acme::Authority for NoAuthority {
    fn directory(&self) -> &rp_acme::DirectoryInfo {
        &self.0
    }
    fn key_authorization(&self, token: &str) -> String {
        token.into()
    }
    async fn new_order(
        &self,
        _: &[String],
        _: Option<&[u8]>,
    ) -> Result<rp_acme::OrderSnapshot, AcmeError> {
        Err(AcmeError::Timeout)
    }
    async fn order(&self, _: &str) -> Result<rp_acme::OrderSnapshot, AcmeError> {
        Err(AcmeError::Timeout)
    }
    async fn authorization(&self, _: &str) -> Result<AuthzSnapshot, AcmeError> {
        Err(AcmeError::Timeout)
    }
    async fn challenge_ready(&self, _: &str) -> Result<(), AcmeError> {
        Err(AcmeError::Timeout)
    }
    async fn finalize(&self, _: &str, _: &[u8]) -> Result<rp_acme::OrderSnapshot, AcmeError> {
        Err(AcmeError::Timeout)
    }
    async fn certificate(&self, _: &str) -> Result<String, AcmeError> {
        Err(AcmeError::Timeout)
    }
    async fn renewal_info(&self, _: &[u8]) -> Result<rp_acme::RenewalWindow, AcmeError> {
        Err(AcmeError::Timeout)
    }
}

#[async_trait]
impl Authorities for FakeAuthorities {
    async fn open(&self, request: &AccountRequest) -> Result<OpenedAccount, AcmeError> {
        self.requests.lock().unwrap().push(request.clone());
        let answer = self.answer.lock().unwrap().clone();
        match answer {
            Answer::Fails(error) => Err(error),
            Answer::Hangs => std::future::pending().await,
            Answer::Opens => Ok(OpenedAccount {
                authority: Arc::new(NoAuthority(rp_acme::DirectoryInfo::default())),
                new_credentials: request
                    .credentials
                    .is_none()
                    .then(|| format!("credentials for {}", request.directory_url)),
            }),
        }
    }
}

struct Env {
    _dir: tempfile::TempDir,
    store: Arc<rp_store_postgres::PostgresStore>,
    router: Router,
    dns: Arc<FakeDns>,
    acme: Arc<FakeAuthorities>,
    changes: Arc<AtomicUsize>,
    clock: Arc<AtomicI64>,
    root: Caller,
    dana: Caller,
}

/// What `[tls]` files would load: a certificate for the hostname.
fn served_files() -> Arc<rp_net::CertStore> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    Arc::new(rp_net::CertStore::self_signed(&[HOST.to_string()], now - 60, 30).unwrap())
}

async fn env_with(mode: TlsMode, served: Option<Arc<rp_net::CertStore>>) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let mail = Mail::new(
        store.clone(),
        Arc::new(FsBlobStore::new(dir.path().join("b"))),
    );
    mail.create_domain("example.test").await.unwrap();
    mail.create_domain("other.org").await.unwrap();
    let mut callers = Vec::new();
    for (address, grants) in [
        ("root@example.test", vec![Grant::server_admin()]),
        (
            "dana@example.test",
            vec![Grant::domain_admin("example.test")],
        ),
    ] {
        let info = mail
            .add_user(NewUser {
                address: address.into(),
                display_name: address.into(),
                // Never used to sign in: generated, not written here.
                password: rp_core::AccountId::generate().to_string(),
                quota_bytes: None,
                grants,
                directory: Default::default(),
            })
            .await
            .unwrap();
        callers.push(Caller {
            account: info.account,
            session_token: "token".into(),
        });
    }
    let dns = Arc::new(FakeDns::default());
    let acme = Arc::new(FakeAuthorities {
        answer: Mutex::new(Answer::Opens),
        requests: Mutex::new(Vec::new()),
    });
    let changes = Arc::new(AtomicUsize::new(0));
    let clock = Arc::new(AtomicI64::new(NOW));
    let admin = Admin::new(mail, HOST)
        .with_resolver(dns.clone())
        .with_certificates(served, None)
        .with_tls_mode(mode)
        .with_tls_store(store.clone())
        .with_acme_open_limit(Duration::from_millis(300))
        .with_acme(acme.clone())
        .on_tls_change({
            let changes = changes.clone();
            Arc::new(move || {
                changes.fetch_add(1, Ordering::SeqCst);
            })
        })
        .with_tls_clock({
            let clock = clock.clone();
            Arc::new(move || clock.load(Ordering::SeqCst))
        });
    let router = rp_admin_api::router(admin);
    let dana = callers.pop().unwrap();
    let root = callers.pop().unwrap();
    Env {
        _dir: dir,
        store,
        router,
        dns,
        acme,
        changes,
        clock,
        root,
        dana,
    }
}

async fn managed() -> Env {
    env_with(TlsMode::Managed, None).await
}

struct Reply {
    status: StatusCode,
    retry_after: Option<String>,
    body: Value,
}

impl Reply {
    fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or_default()
    }

    fn errors(&self) -> Vec<(String, String)> {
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
    async fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        caller: Option<&Caller>,
    ) -> Reply {
        let mut request = Request::builder().method(method).uri(path);
        if body.is_some() {
            request = request.header("content-type", "application/json");
        }
        let body = body.map(|b| Body::from(b.to_string())).unwrap_or_default();
        let mut request = request.body(body).unwrap();
        if let Some(caller) = caller {
            request.extensions_mut().insert(caller.clone());
        }
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let retry_after = response
            .headers()
            .get("retry-after")
            .map(|v| v.to_str().unwrap().to_owned());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        Reply {
            status,
            retry_after,
            body,
        }
    }

    async fn root(&self, method: &str, path: &str, body: Option<Value>) -> Reply {
        self.send(method, path, body, Some(&self.root)).await
    }

    fn changes(&self) -> usize {
        self.changes.load(Ordering::SeqCst)
    }

    fn answer(&self, answer: Answer) {
        *self.acme.answer.lock().unwrap() = answer;
    }

    async fn put_acme(&self) -> Reply {
        self.root(
            "PUT",
            "/tls/acme",
            Some(acme_body(&["autoconfig.example.test"])),
        )
        .await
    }
}

fn acme_body(names: &[&str]) -> Value {
    json!({
        "directory": DIRECTORY,
        "contact": "Postmaster@Example.test",
        "challenge": "tls-alpn-01",
        "keyType": "ecdsa-p256",
        "names": names,
        "agreeTerms": true,
        "eab": null,
    })
}

const CHANGES: [(&str, &str); 7] = [
    ("PUT", "/tls/acme"),
    ("POST", "/tls/acme/renew"),
    ("PUT", "/tls/upload"),
    ("POST", "/tls/key/next"),
    ("POST", "/tls/key/switch"),
    ("DELETE", "/tls/key/next"),
    ("PUT", "/tls/upload"),
];

fn change_body(path: &str) -> Option<Value> {
    match path {
        "/tls/acme" => Some(acme_body(&[])),
        "/tls/upload" => Some(json!({"cert": "x", "key": "y"})),
        _ => None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_server_admins_see_or_change_the_certificate() {
    let env = managed().await;
    let anonymous = env.send("GET", "/tls", None, None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let dana = env.send("GET", "/tls", None, Some(&env.dana)).await;
    assert_eq!(dana.status, StatusCode::FORBIDDEN);
    assert_eq!(dana.code(), "admin.forbidden");
    for (method, path) in CHANGES {
        let reply = env
            .send(method, path, change_body(path), Some(&env.dana))
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method} {path}");
    }
    let preflight = env
        .send(
            "POST",
            "/tls/preflight",
            Some(json!({"names": []})),
            Some(&env.dana),
        )
        .await;
    assert_eq!(preflight.status, StatusCode::FORBIDDEN);
    assert_eq!(env.changes(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_from_files_is_shown_and_never_changed() {
    let env = env_with(TlsMode::Files, Some(served_files())).await;
    let tls = env.root("GET", "/tls", None).await;
    assert_eq!(tls.status, StatusCode::OK);
    assert_eq!(tls.body["hostname"], HOST);
    assert_eq!(tls.body["source"], "files");
    assert_eq!(tls.body["editable"], false);
    assert_eq!(tls.body["httpChallengeAvailable"], false);
    assert_eq!(tls.body["acme"], Value::Null);
    assert_eq!(tls.body["keys"], json!({"current": null, "next": null}));
    for (method, path) in CHANGES {
        let reply = env.root(method, path, change_body(path)).await;
        assert_eq!(reply.status, StatusCode::CONFLICT, "{method} {path}");
        assert_eq!(reply.code(), "tls.managed_by_file", "{method} {path}");
    }
    assert_eq!(env.store.tls_settings().await.unwrap(), None);
    assert_eq!(env.changes(), 0);
    // The DNS check changes nothing and is allowed.
    let preflight = env
        .root("POST", "/tls/preflight", Some(json!({"names": []})))
        .await;
    assert_eq!(preflight.status, StatusCode::OK);

    // Without [tls] at all nothing is served.
    let env = env_with(TlsMode::Files, None).await;
    let tls = env.root("GET", "/tls", None).await;
    assert_eq!(tls.body["source"], "none");
    assert_eq!(tls.body["certificate"], Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_server_has_nothing_yet_and_offers_names() {
    let env = managed().await;
    let tls = env.root("GET", "/tls", None).await;
    assert_eq!(tls.status, StatusCode::OK, "{}", tls.body);
    assert_eq!(
        tls.body,
        json!({
            "hostname": HOST,
            "source": "none",
            "editable": true,
            "httpChallengeAvailable": false,
            "certificate": null,
            "acme": null,
            "keys": {"current": null, "next": null},
            "candidates": [
                {"domain": "example.test", "names": [
                    "autoconfig.example.test", "autodiscover.example.test",
                    "mta-sts.example.test", "openpgpkey.example.test"]},
                {"domain": "other.org", "names": [
                    "autoconfig.other.org", "autodiscover.other.org",
                    "mta-sts.other.org", "openpgpkey.other.org"]},
            ],
        })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn acme_settings_are_checked_before_anything_is_stored() {
    let env = managed().await;
    let mut body = acme_body(&["mail.example.com", "not a name", "www.example.test"]);
    body["directory"] = json!("http://acme.test/directory");
    body["contact"] = json!("nobody");
    body["challenge"] = json!("http-01");
    body["keyType"] = json!("ed25519");
    let reply = env.root("PUT", "/tls/acme", Some(body)).await;
    assert_eq!(
        reply.errors(),
        [
            ("directory".into(), "url.invalid".into()),
            ("contact".into(), "address.invalid".into()),
            ("challenge".into(), "challenge.unavailable".into()),
            ("keyType".into(), "value.invalid".into()),
            ("names[0]".into(), "name.unknown".into()),
            ("names[1]".into(), "name.invalid".into()),
        ]
    );
    let mut body = acme_body(&[]);
    body["agreeTerms"] = json!(false);
    let terms = env.root("PUT", "/tls/acme", Some(body)).await;
    assert_eq!(terms.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(terms.code(), "acme.terms");
    let mut body = acme_body(&[]);
    body["eab"] = json!({"keyId": "", "hmacKey": "aG1hYw"});
    assert_eq!(
        env.root("PUT", "/tls/acme", Some(body)).await.errors(),
        [("eab.keyId".into(), "value.required".into())]
    );
    // An HMAC key that is not base64url is the field's fault, not an
    // unreachable authority.
    let mut body = acme_body(&[]);
    body["eab"] = json!({"keyId": "kid", "hmacKey": "not base64!"});
    assert_eq!(
        env.root("PUT", "/tls/acme", Some(body)).await.errors(),
        [("eab.hmacKey".into(), "value.invalid".into())]
    );
    // None of these reached the authority or the store.
    assert!(env.acme.requests.lock().unwrap().is_empty());

    // The directory cannot be read: a hint, and nothing is stored.
    env.answer(Answer::Fails(AcmeError::Transport(
        "connection refused".into(),
    )));
    let unreachable = env.put_acme().await;
    assert_eq!(unreachable.status, StatusCode::BAD_GATEWAY);
    assert_eq!(unreachable.code(), "acme.unreachable");
    assert_eq!(unreachable.body["detail"], "connection refused");
    env.answer(Answer::Fails(AcmeError::Timeout));
    assert_eq!(env.put_acme().await.code(), "acme.unreachable");
    // EAB is required and was not given.
    env.answer(Answer::Fails(AcmeError::Unsupported("eab".into())));
    assert_eq!(
        env.put_acme().await.errors(),
        [("eab".into(), "value.required".into())]
    );
    // The authority's answers.
    let problem = |kind: &str| rp_acme::Problem {
        kind: format!("urn:ietf:params:acme:error:{kind}"),
        detail: Some("said no".into()),
        subproblems: Vec::new(),
    };
    env.answer(Answer::Fails(AcmeError::Problem {
        problem: problem("rateLimited"),
        retry_after: None,
    }));
    let limited = env.put_acme().await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.code(), "acme.rate_limited");
    assert!(limited.retry_after.is_some());
    env.answer(Answer::Fails(AcmeError::Problem {
        problem: problem("invalidContact"),
        retry_after: None,
    }));
    assert_eq!(
        env.put_acme().await.errors(),
        [("contact".into(), "address.invalid".into())]
    );
    env.answer(Answer::Fails(AcmeError::Problem {
        problem: problem("serverInternal"),
        retry_after: None,
    }));
    let refused = env.put_acme().await;
    assert_eq!(refused.code(), "tls.invalid");
    assert!(refused.body["detail"].as_str().unwrap().contains("said no"));

    assert_eq!(env.store.tls_settings().await.unwrap(), None);
    assert_eq!(env.store.acme_account(DIRECTORY).await.unwrap(), None);
    assert_eq!(env.changes(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn switching_to_acme_stores_the_account_and_starts_an_epoch() {
    let env = managed().await;
    let reply = env
        .root(
            "PUT",
            "/tls/acme",
            Some(acme_body(&[
                "autoconfig.example.test",
                "MAIL.example.net",
                "www.other.org",
                "autoconfig.example.test",
            ])),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["source"], "acme");
    assert_eq!(
        reply.body["acme"],
        json!({
            "directory": DIRECTORY,
            "contact": "mailto:postmaster@example.test",
            "challenge": "tls-alpn-01",
            "keyType": "ecdsa-p256",
            "names": ["autoconfig.example.test", "www.other.org"],
            "eab": false,
            "phase": "idle",
            "renewAt": null,
            "nextAttempt": null,
            "renewRequested": false,
            "lastError": null,
            "leftOut": [],
        })
    );
    let settings = env.store.tls_settings().await.unwrap().unwrap();
    assert_eq!(settings.epoch, 1);
    assert_eq!(settings.source, CertSource::Acme);
    assert_eq!(env.changes(), 1);
    // The new account's credentials were stored, and are used next time.
    assert_eq!(
        env.store.acme_account(DIRECTORY).await.unwrap().as_deref(),
        Some("credentials for https://acme.test/directory")
    );
    let first = env.acme.requests.lock().unwrap()[0].clone();
    assert_eq!(first.credentials, None);
    assert_eq!(
        first.contact.as_deref(),
        Some("mailto:postmaster@example.test")
    );

    // The same settings again: the account is opened, nothing changes.
    let again = env
        .root(
            "PUT",
            "/tls/acme",
            Some(acme_body(&["www.other.org", "autoconfig.example.test"])),
        )
        .await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(env.store.tls_settings().await.unwrap().unwrap().epoch, 1);
    assert_eq!(env.changes(), 1);
    let second = env.acme.requests.lock().unwrap()[1].clone();
    assert_eq!(
        second.credentials.as_deref(),
        Some("credentials for https://acme.test/directory")
    );

    // A real change, with EAB, which is never shown.
    let mut body = acme_body(&[]);
    body["eab"] = json!({"keyId": "kid", "hmacKey": "aG1hYw"});
    body["keyType"] = json!("rsa-2048");
    let changed = env.root("PUT", "/tls/acme", Some(body)).await;
    assert_eq!(changed.body["acme"]["eab"], true);
    assert_eq!(changed.body["acme"]["keyType"], "rsa-2048");
    assert!(!changed.body.to_string().contains("aG1hYw"));
    let settings = env.store.tls_settings().await.unwrap().unwrap();
    assert_eq!(settings.epoch, 2);
    assert_eq!(settings.eab.unwrap().key_id, "kid");
    assert_eq!(env.changes(), 2);
}

/// Settings, the lease held by node-a, and a guard of the current epoch.
async fn controller_guard(env: &Env) -> LeaseGuard {
    let settings = env.store.tls_settings().await.unwrap().unwrap();
    use rp_store::Store;
    assert!(
        env.store
            .claim_job(rp_store::tls::ACME_LEASE, "node-a", NOW, NOW + 600)
            .await
            .unwrap()
    );
    LeaseGuard {
        epoch: settings.epoch,
        owner: "node-a".into(),
        now: NOW,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn renew_now_keeps_to_the_limits() {
    let env = managed().await;
    let not_acme = env.root("POST", "/tls/acme/renew", None).await;
    assert_eq!(not_acme.status, StatusCode::CONFLICT);
    assert_eq!(not_acme.code(), "tls.not_acme");

    assert_eq!(env.put_acme().await.status, StatusCode::OK);
    let changes = env.changes();
    let renewed = env.root("POST", "/tls/acme/renew", None).await;
    assert_eq!(renewed.status, StatusCode::OK, "{}", renewed.body);
    assert_eq!(renewed.body["acme"]["renewRequested"], true);
    assert_eq!(env.changes(), changes + 1);
    let settings = env.store.tls_settings().await.unwrap().unwrap();
    assert_eq!(settings.renew_requested_at, Some(NOW));
    assert_eq!(settings.epoch, 1, "Renew now is not a settings change");

    // Three orders in the last hour: the next one waits.
    let guard = controller_guard(&env).await;
    let state = rp_acme::AcmeState {
        epoch: guard.epoch,
        attempts: vec![NOW - 3000, NOW - 600, NOW - 60],
        phase: rp_acme::Phase::Backoff,
        last_error: Some(rp_acme::LastError {
            at: NOW - 60,
            code: "acme.validation".into(),
            problem: Some(rp_acme::Problem {
                kind: "urn:ietf:params:acme:error:connection".into(),
                detail: Some("Timeout during connect".into()),
                subproblems: Vec::new(),
            }),
            names: vec!["autoconfig.example.test".into()],
        }),
        left_out: [(
            "autodiscover.example.test".to_owned(),
            rp_acme::LeftOut {
                reason: "dns.elsewhere".into(),
                detail: None,
                since: NOW - 60,
                until: None,
            },
        )]
        .into(),
        ..Default::default()
    };
    let saved = env
        .store
        .save_acme_state(&guard, &serde_json::to_string(&state).unwrap())
        .await
        .unwrap();
    assert!(saved);
    let limited = env.root("POST", "/tls/acme/renew", None).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.code(), "acme.rate_limited");
    assert_eq!(limited.retry_after.as_deref(), Some("600"));

    let tls = env.root("GET", "/tls", None).await;
    let acme = &tls.body["acme"];
    assert_eq!(acme["phase"], "backoff");
    assert_eq!(acme["nextAttempt"], "2027-01-15T08:10:00Z");
    assert_eq!(
        acme["lastError"],
        json!({"at": "2027-01-15T07:59:00Z", "code": "acme.validation",
               "detail": "Timeout during connect", "names": ["autoconfig.example.test"]})
    );
    assert_eq!(
        acme["leftOut"],
        json!([{"name": "autodiscover.example.test", "reason": "dns.elsewhere",
                "detail": null, "until": null}])
    );

    // Once the settings change, the stored state is of an older epoch.
    env.root("PUT", "/tls/acme", Some(acme_body(&[]))).await;
    let tls = env.root("GET", "/tls", None).await;
    assert_eq!(tls.body["acme"]["phase"], "idle");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_preflight_says_where_each_name_points() {
    let env = managed().await;
    env.dns.set(HOST, RecordKind::A, &["192.0.2.1"]);
    env.dns.set(HOST, RecordKind::Aaaa, &["2001:db8::1"]);
    env.dns
        .set("autoconfig.example.test", RecordKind::A, &["192.0.2.1"]);
    env.dns.set(
        "autodiscover.example.test",
        RecordKind::A,
        &["198.51.100.7"],
    );
    env.dns
        .set("openpgpkey.example.test", RecordKind::Aaaa, &["FAIL"]);
    let reply = env
        .root(
            "POST",
            "/tls/preflight",
            Some(json!({"names": [
                "autoconfig.example.test", "autodiscover.example.test",
                "mta-sts.example.test", "openpgpkey.example.test"]})),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(
        reply.body,
        json!({
            "results": [
                {"name": "autoconfig.example.test", "status": "ok", "addresses": ["192.0.2.1"]},
                {"name": "autodiscover.example.test", "status": "dns.elsewhere",
                 "addresses": ["198.51.100.7"]},
                {"name": "mta-sts.example.test", "status": "dns.missing", "addresses": []},
                {"name": "openpgpkey.example.test", "status": "dns.failed", "addresses": []},
            ],
            "hostnameAddresses": ["192.0.2.1", "2001:db8::1"],
        })
    );
    let unknown = env
        .root(
            "POST",
            "/tls/preflight",
            Some(json!({"names": ["www.example.com"]})),
        )
        .await;
    assert_eq!(
        unknown.errors(),
        [("names[0]".into(), "name.unknown".into())]
    );
    assert_eq!(env.changes(), 0);
}

/// A next key straight in the store: the route that makes one needs the
/// x509 helpers.
async fn stage_directly(env: &Env) -> i64 {
    env.store
        .add_tls_key(KeyType::EcdsaP256, b"next key", KeyState::Next, NOW - 10)
        .await
        .unwrap()
        .id
}

#[tokio::test(flavor = "multi_thread")]
async fn without_dane_the_staged_key_is_switched_at_once() {
    let env = managed().await;
    env.put_acme().await;
    let missing = env.root("POST", "/tls/key/switch", None).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    let old = env
        .store
        .add_tls_key(KeyType::EcdsaP256, b"current", KeyState::Current, NOW - 99)
        .await
        .unwrap();
    let next = stage_directly(&env).await;
    let tls = env.root("GET", "/tls", None).await;
    assert_eq!(tls.body["keys"]["next"]["keyType"], "ecdsa-p256");
    assert_eq!(tls.body["keys"]["next"]["firstSeenInDns"], Value::Null);
    // No TLSA record: allowed now.
    assert_eq!(
        tls.body["keys"]["next"]["switchAllowedAt"],
        "2027-01-15T08:00:00Z"
    );
    let changes = env.changes();
    let switched = env.root("POST", "/tls/key/switch", None).await;
    assert_eq!(switched.status, StatusCode::OK, "{}", switched.body);
    assert_eq!(switched.body["keys"]["next"], Value::Null);
    assert_eq!(switched.body["acme"]["renewRequested"], true);
    assert_eq!(env.changes(), changes + 1);
    let keys = env.store.tls_keys().await.unwrap();
    let state = |id| keys.iter().find(|k| k.id == id).unwrap().state;
    assert_eq!(state(next), KeyState::Current);
    assert_eq!(state(old.id), KeyState::Retired);
    assert_eq!(env.store.tls_settings().await.unwrap().unwrap().epoch, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn with_dane_a_key_whose_record_is_not_seen_waits() {
    let env = managed().await;
    env.put_acme().await;
    stage_directly(&env).await;
    // The hostname publishes a TLSA record for another key.
    env.dns.set(
        &format!("_25._tcp.{HOST}"),
        RecordKind::Tlsa,
        &["3 1 1 0f3a"],
    );
    let tls = env.root("GET", "/tls", None).await;
    assert_eq!(tls.body["keys"]["next"]["switchAllowedAt"], Value::Null);
    let early = env.root("POST", "/tls/key/switch", None).await;
    assert_eq!(early.status, StatusCode::CONFLICT);
    assert_eq!(early.code(), "tls.key_switch_early");
    // A lookup that fails is no sighting either.
    env.dns
        .set(&format!("_25._tcp.{HOST}"), RecordKind::Tlsa, &["FAIL"]);
    let early = env.root("POST", "/tls/key/switch", None).await;
    assert_eq!(early.code(), "tls.key_switch_early");
    let keys = env.store.tls_keys().await.unwrap();
    assert!(keys.iter().any(|k| k.state == KeyState::Next));
    assert_eq!(env.store.tls_settings().await.unwrap().unwrap().epoch, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_staged_key_can_be_dropped() {
    let env = managed().await;
    stage_directly(&env).await;
    let dropped = env.root("DELETE", "/tls/key/next", None).await;
    assert_eq!(dropped.status, StatusCode::OK, "{}", dropped.body);
    assert_eq!(dropped.body["keys"]["next"], Value::Null);
    assert!(env.store.tls_keys().await.unwrap().is_empty());
    assert_eq!(env.changes(), 1);
    // Twice is fine.
    let again = env.root("DELETE", "/tls/key/next", None).await;
    assert_eq!(again.status, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn uploads_that_are_not_certificates_are_refused() {
    let env = managed().await;
    let reply = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": "not pem", "key": "not pem"})),
        )
        .await;
    assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(reply.code(), "tls.invalid");
    assert!(reply.body["detail"].is_string());
    assert_eq!(env.store.current_certificate().await.unwrap(), None);
    assert_eq!(env.changes(), 0);
}

// ---------------------------------------------------------------------------
// With the x509 helpers of work package A.

/// A certificate for `names` and its key, PEM, valid around `NOW`.
fn certificate(names: &[&str]) -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params =
        rcgen::CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>())
            .unwrap();
    params.not_before = time::OffsetDateTime::from_unix_timestamp(NOW - 86_400).unwrap();
    params.not_after = time::OffsetDateTime::from_unix_timestamp(NOW + 90 * 86_400).unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_is_checked_and_becomes_the_source() {
    let env = managed().await;
    env.put_acme().await;
    let (cert, key) = certificate(&[HOST, "autoconfig.example.test"]);
    let (_, other_key) = certificate(&[HOST]);
    let mismatched = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": cert, "key": other_key})),
        )
        .await;
    assert_eq!(mismatched.code(), "tls.invalid");
    let (elsewhere, elsewhere_key) = certificate(&["mail.example.com"]);
    let wrong_name = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": elsewhere, "key": elsewhere_key})),
        )
        .await;
    assert_eq!(wrong_name.code(), "tls.invalid");
    env.clock.store(NOW + 100 * 86_400, Ordering::SeqCst);
    let expired = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": cert, "key": key})),
        )
        .await;
    assert_eq!(expired.code(), "tls.invalid");
    env.clock.store(NOW - 2 * 86_400, Ordering::SeqCst);
    let not_yet = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": cert, "key": key})),
        )
        .await;
    assert_eq!(not_yet.code(), "tls.invalid");
    env.clock.store(NOW, Ordering::SeqCst);
    let changes = env.changes();

    let uploaded = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": cert, "key": key})),
        )
        .await;
    assert_eq!(uploaded.status, StatusCode::OK, "{}", uploaded.body);
    assert_eq!(uploaded.body["source"], "uploaded");
    assert_eq!(uploaded.body["acme"], Value::Null);
    let served = &uploaded.body["certificate"];
    assert_eq!(served["generation"], 1);
    assert_eq!(served["keyType"], "ecdsa-p256");
    assert!(served["tlsa"].as_str().unwrap().starts_with("3 1 1 "));
    assert_eq!(uploaded.body["keys"]["current"]["tlsa"], served["tlsa"]);
    let settings = env.store.tls_settings().await.unwrap().unwrap();
    assert_eq!(settings.source, CertSource::Uploaded);
    // The nodes are told: they serve it at once.
    assert_eq!(env.changes(), changes + 1);

    // Its key came with it: no key is staged or switched under it.
    for path in ["/tls/key/next", "/tls/key/switch"] {
        let refused = env.root("POST", path, None).await;
        assert_eq!(refused.code(), "tls.not_acme", "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_with_another_key_asks_first_under_dane() {
    let env = managed().await;
    let (cert, key) = certificate(&[HOST]);
    let first = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": cert, "key": key})),
        )
        .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let tlsa = first.body["certificate"]["tlsa"]
        .as_str()
        .unwrap()
        .to_owned();
    env.dns
        .set(&format!("_25._tcp.{HOST}"), RecordKind::Tlsa, &[&tlsa]);
    let (cert, key) = certificate(&[HOST]);
    let asked = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": cert, "key": key})),
        )
        .await;
    assert_eq!(asked.status, StatusCode::CONFLICT);
    assert_eq!(asked.code(), "tls.dane_key_change");
    let confirmed = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": cert, "key": key, "confirmKeyChange": true})),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK);
    assert_eq!(confirmed.body["certificate"]["generation"], 2);
    let keys = env.store.tls_keys().await.unwrap();
    assert_eq!(
        keys.iter().filter(|k| k.state == KeyState::Current).count(),
        1
    );
    assert_eq!(
        keys.iter().filter(|k| k.state == KeyState::Retired).count(),
        1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn with_dane_the_staged_key_waits_for_its_record_and_its_ttl() {
    let env = managed().await;
    env.put_acme().await;
    let staged = env.root("POST", "/tls/key/next", None).await;
    assert_eq!(staged.status, StatusCode::OK, "{}", staged.body);
    let next = staged.body["keys"]["next"]["tlsa"]
        .as_str()
        .unwrap()
        .to_owned();
    // Staging again keeps the key.
    let again = env.root("POST", "/tls/key/next", None).await;
    assert_eq!(again.body["keys"]["next"]["tlsa"], next.as_str());

    let name = format!("_25._tcp.{HOST}");
    env.dns.set(&name, RecordKind::Tlsa, &["3 1 1 0f3a"]);
    assert_eq!(
        env.root("POST", "/tls/key/switch", None).await.code(),
        "tls.key_switch_early"
    );
    env.dns.set(&name, RecordKind::Tlsa, &["3 1 1 0f3a", &next]);
    let seen = env.root("GET", "/tls", None).await;
    assert_eq!(
        seen.body["keys"]["next"]["firstSeenInDns"],
        "2027-01-15T08:00:00Z"
    );
    // A fake resolver tells no TTL: an hour. Until then the switch is not
    // allowed, and switchAllowedAt is null (docs/acme.md 11).
    assert_eq!(seen.body["keys"]["next"]["switchAllowedAt"], Value::Null);
    env.clock.store(NOW + 3599, Ordering::SeqCst);
    assert_eq!(
        env.root("POST", "/tls/key/switch", None).await.code(),
        "tls.key_switch_early"
    );
    let early = env.root("GET", "/tls", None).await;
    assert_eq!(early.body["keys"]["next"]["switchAllowedAt"], Value::Null);
    env.clock.store(NOW + 3600, Ordering::SeqCst);
    let allowed = env.root("GET", "/tls", None).await;
    assert_eq!(
        allowed.body["keys"]["next"]["switchAllowedAt"],
        "2027-01-15T09:00:00Z"
    );
    let switched = env.root("POST", "/tls/key/switch", None).await;
    assert_eq!(switched.status, StatusCode::OK, "{}", switched.body);
    assert_eq!(switched.body["keys"]["current"]["tlsa"], next.as_str());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_served_certificate_is_described() {
    let env = managed().await;
    let key = env
        .store
        .add_tls_key(KeyType::EcdsaP256, b"k", KeyState::Current, NOW)
        .await
        .unwrap();
    let (cert, _) = certificate(&[HOST]);
    env.store
        .install_certificate(
            NewCertificate {
                source: CertSource::SelfSigned,
                key_id: key.id,
                chain_pem: cert,
                names: vec![HOST.into()],
                not_before: NOW - 86_400,
                not_after: NOW + 90 * 86_400,
            },
            NOW,
        )
        .await
        .unwrap();
    let tls = env.root("GET", "/tls", None).await;
    let served = &tls.body["certificate"];
    assert_eq!(served["generation"], 1);
    assert_eq!(served["names"], json!([HOST]));
    assert_eq!(served["selfSigned"], true);
    assert_eq!(served["notAfter"], "2027-04-15T08:00:00Z");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_from_files_is_described() {
    let env = env_with(TlsMode::Files, Some(served_files())).await;
    let tls = env.root("GET", "/tls", None).await;
    let served = &tls.body["certificate"];
    assert_eq!(served["generation"], Value::Null);
    assert_eq!(served["names"], json!([HOST]));
    assert!(served["tlsa"].as_str().unwrap().starts_with("3 1 1 "));
    assert_eq!(served["selfSigned"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_null_eab_keeps_the_stored_binding_for_the_same_directory() {
    let env = managed().await;
    let mut body = acme_body(&[]);
    body["eab"] = json!({"keyId": "kid-1", "hmacKey": "aG1hYw"});
    let first = env.root("PUT", "/tls/acme", Some(body)).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(first.body["acme"]["eab"], true);

    // The console sends null when nothing new was typed: the key stays.
    let again = env.root("PUT", "/tls/acme", Some(acme_body(&[]))).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body);
    assert_eq!(again.body["acme"]["eab"], true);
    let settings = env.store.tls_settings().await.unwrap().unwrap();
    assert_eq!(settings.eab.map(|e| e.key_id).as_deref(), Some("kid-1"));
    assert_eq!(settings.epoch, 1);

    // Another directory starts without it.
    let mut other = acme_body(&[]);
    other["directory"] = json!("https://other.test/directory");
    let moved = env.root("PUT", "/tls/acme", Some(other)).await;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.body);
    assert_eq!(moved.body["acme"]["eab"], false);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_authority_that_never_answers_ends_in_acme_unreachable() {
    let env = managed().await;
    env.answer(Answer::Hangs);
    let started = std::time::Instant::now();
    let reply = env.root("PUT", "/tls/acme", Some(acme_body(&[]))).await;
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{}", reply.body);
    assert_eq!(reply.code(), "acme.unreachable");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(env.store.tls_settings().await.unwrap(), None);
    assert_eq!(env.changes(), 0);
}

/// A settings change starts the failure backoff over (docs/acme.md 7): the
/// API shows and enforces the state as the controller will read it, not
/// the older epoch's wait and error. The authority's rateLimited wait
/// stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_settings_change_ends_the_old_backoff_but_not_the_authoritys_wait() {
    let env = managed().await;
    assert_eq!(env.put_acme().await.status, StatusCode::OK);
    let guard = controller_guard(&env).await;
    let failed = rp_acme::AcmeState {
        epoch: guard.epoch,
        failures: 3,
        next_attempt: Some(NOW + 7200),
        phase: rp_acme::Phase::Backoff,
        last_error: Some(rp_acme::LastError {
            at: NOW - 60,
            code: "acme.validation".into(),
            problem: None,
            names: vec![HOST.into()],
        }),
        ..Default::default()
    };
    let json = serde_json::to_string(&failed).unwrap();
    assert!(env.store.save_acme_state(&guard, &json).await.unwrap());
    let waiting = env.root("POST", "/tls/acme/renew", None).await;
    assert_eq!(waiting.status, StatusCode::TOO_MANY_REQUESTS);

    let changed = env.root("PUT", "/tls/acme", Some(acme_body(&[]))).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["acme"]["nextAttempt"], Value::Null);
    assert_eq!(changed.body["acme"]["lastError"], Value::Null);
    let renewed = env.root("POST", "/tls/acme/renew", None).await;
    assert_eq!(renewed.status, StatusCode::OK, "{}", renewed.body);

    // The authority's own wait survives the change.
    let guard = controller_guard(&env).await;
    let limited = rp_acme::AcmeState {
        epoch: guard.epoch,
        rate_limited_until: Some(NOW + 1800),
        rate_limited_directory: Some(DIRECTORY.into()),
        ..Default::default()
    };
    let json = serde_json::to_string(&limited).unwrap();
    assert!(env.store.save_acme_state(&guard, &json).await.unwrap());
    env.put_acme().await;
    let still = env.root("POST", "/tls/acme/renew", None).await;
    assert_eq!(still.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(still.retry_after.as_deref(), Some("1800"));
}

/// Every JSON object under `value` whose `field` is `wanted`.
fn objects_with<'a>(value: &'a Value, field: &str, wanted: &str, found: &mut Vec<&'a Value>) {
    match value {
        Value::Object(map) => {
            if map.get(field).and_then(Value::as_str) == Some(wanted) {
                found.push(value);
            }
            for inner in map.values() {
                objects_with(inner, field, wanted, found);
            }
        }
        Value::Array(items) => {
            for inner in items {
                objects_with(inner, field, wanted, found);
            }
        }
        _ => {}
    }
}

/// Managed: the staged key's TLSA record is on the DNS check as the next
/// key (docs/acme.md 6, step 1), next to the served one.
#[tokio::test(flavor = "multi_thread")]
async fn the_dns_check_shows_the_staged_key_as_next() {
    let env = env_with(TlsMode::Managed, Some(served_files())).await;
    env.put_acme().await;
    let staged = env.root("POST", "/tls/key/next", None).await;
    assert_eq!(staged.status, StatusCode::OK, "{}", staged.body);
    let next = staged.body["keys"]["next"]["tlsa"]
        .as_str()
        .unwrap()
        .to_owned();
    let check = env
        .root("GET", "/domains/example.test/dns/check", None)
        .await;
    assert_eq!(check.status, StatusCode::OK, "{}", check.body);
    let mut found = Vec::new();
    objects_with(&check.body, "value", &next, &mut found);
    assert_eq!(found.len(), 1, "{}", check.body);
    // The fake resolver cannot validate, so its standing is not checked
    // here (tests/admin.rs covers that); only that it is listed.
    assert_eq!(found[0]["type"], "TLSA", "{}", found[0]);
    assert_eq!(found[0]["purpose"], "dane", "{}", found[0]);
}

/// After the switch, the key the next certificate carries is the current
/// one, while the served certificate still has the old key: its TLSA record
/// stays on the DNS check until that certificate is served, or a
/// re-publish from the page would drop it before the install.
#[tokio::test(flavor = "multi_thread")]
async fn after_the_switch_the_new_key_stays_on_the_dns_check() {
    let env = env_with(TlsMode::Managed, Some(served_files())).await;
    env.put_acme().await;
    let staged = env.root("POST", "/tls/key/next", None).await;
    assert_eq!(staged.status, StatusCode::OK, "{}", staged.body);
    let next = staged.body["keys"]["next"]["tlsa"]
        .as_str()
        .unwrap()
        .to_owned();
    let switched = env.root("POST", "/tls/key/switch", None).await;
    assert_eq!(switched.status, StatusCode::OK, "{}", switched.body);
    assert_eq!(switched.body["keys"]["current"]["tlsa"], next.as_str());
    let after = env
        .root("GET", "/domains/example.test/dns/check", None)
        .await;
    let mut found = Vec::new();
    objects_with(&after.body, "value", &next, &mut found);
    assert_eq!(found.len(), 1, "{}", after.body);
}
