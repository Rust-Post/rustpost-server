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

/// Something to run while a TLSA lookup is under way, as another
/// administrator's request would.
type Hook = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

#[derive(Default)]
struct FakeDns(
    Mutex<HashMap<(String, RecordKind), Vec<String>>>,
    Mutex<Option<Hook>>,
    /// When set, validated lookups answer secure, with this TTL.
    Mutex<Option<u32>>,
);

impl FakeDns {
    fn set(&self, name: &str, kind: RecordKind, records: &[&str]) {
        let records = records.iter().map(|r| (*r).to_owned()).collect();
        self.0
            .lock()
            .unwrap()
            .insert((name.trim_end_matches('.').to_owned(), kind), records);
    }

    /// Validated lookups answer secure with `ttl` from now on.
    fn secure_with_ttl(&self, ttl: u32) {
        *self.2.lock().unwrap() = Some(ttl);
    }

    /// Runs `hook` during the next TLSA lookup, after it read its answer.
    fn during_next_tlsa_lookup(&self, hook: Hook) {
        *self.1.lock().unwrap() = Some(hook);
    }
}

#[async_trait]
impl DnsResolver for FakeDns {
    async fn lookup(&self, name: &str, kind: RecordKind) -> Result<Vec<String>, DnsError> {
        let key = (name.trim_end_matches('.').to_ascii_lowercase(), kind);
        let records = self.0.lock().unwrap().get(&key).cloned();
        // The answer is the one from before the hook ran: the lookup was
        // under way when the other request committed.
        if kind == RecordKind::Tlsa {
            let hook = self.1.lock().unwrap().take();
            if let Some(hook) = hook {
                hook.await;
            }
        }
        match records.as_deref() {
            Some([one]) if one == "FAIL" => Err(DnsError::Failed),
            _ => Ok(records.unwrap_or_default()),
        }
    }

    async fn lookup_validated(
        &self,
        name: &str,
        kind: RecordKind,
    ) -> Result<(Vec<String>, rp_admin_api::Status), DnsError> {
        let (records, status, _) = self.lookup_validated_ttl(name, kind).await?;
        Ok((records, status))
    }

    async fn lookup_validated_ttl(
        &self,
        name: &str,
        kind: RecordKind,
    ) -> Result<(Vec<String>, rp_admin_api::Status, Option<u32>), DnsError> {
        let ttl = *self.2.lock().unwrap();
        let Some(ttl) = ttl else {
            return Err(DnsError::Unvalidated);
        };
        let records = self.lookup(name, kind).await?;
        Ok((records, rp_admin_api::Status::Secure, Some(ttl)))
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
    /// Runs while the next account is opened, as another administrator's
    /// request would.
    during_open: Mutex<Option<Hook>>,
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
        let hook = self.during_open.lock().unwrap().take();
        if let Some(hook) = hook {
            hook.await;
        }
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
    /// What the listener serves, when the test gave one.
    served: Option<Arc<rp_net::CertStore>>,
    admin: Admin,
}

/// A listener's store in managed mode before the first reload: a
/// certificate for the hostname that is not from the database, checking
/// what it installs against the test's clock.
fn served_managed() -> Arc<rp_net::CertStore> {
    Arc::new(
        rp_net::CertStore::self_signed(&[HOST.to_string()], NOW - 60, 30)
            .unwrap()
            .with_hostname(HOST)
            .with_clock(Arc::new(|| NOW)),
    )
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
        during_open: Mutex::new(None),
    });
    let changes = Arc::new(AtomicUsize::new(0));
    let clock = Arc::new(AtomicI64::new(NOW));
    let admin = Admin::new(mail, HOST)
        .with_resolver(dns.clone())
        .with_certificates(served.clone(), None)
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
    let router = rp_admin_api::router(admin.clone());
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
        served,
        admin,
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

    /// What the server does after a change: the listener loads the
    /// database's newest certificate (rustpost's reload).
    async fn reload(&self) {
        let served = self.served.as_ref().expect("a listener");
        let certificate = self.store.current_certificate().await.unwrap().unwrap();
        let keys = self.store.tls_keys().await.unwrap();
        let key = keys.iter().find(|k| k.id == certificate.key_id).unwrap();
        served
            .install_pem(certificate.generation, &certificate.chain_pem, &key.pkcs8)
            .unwrap();
    }

    /// The staged key's `3 1 1` record, from the store: a `GET` would
    /// look the records up, and an absence it observes refuses a sighting
    /// dated the same second (rule 8).
    async fn staged_tlsa(&self) -> String {
        let keys = self.store.tls_keys().await.unwrap();
        let next = keys
            .iter()
            .find(|k| k.state == KeyState::Next)
            .expect("a staged key");
        let pem = rp_acme::x509::self_signed(&next.pkcs8, &[HOST.to_owned()], NOW, 1).unwrap();
        let spki = rp_acme::x509::parse_chain(&pem).unwrap().spki_sha256;
        format!("3 1 1 {}", spki.to_ascii_lowercase())
    }

    async fn switch(&self, tlsa: &str) -> Reply {
        self.root("POST", "/tls/key/switch", Some(json!({ "tlsa": tlsa })))
            .await
    }

    async fn drop_staged(&self, tlsa: &str) -> Reply {
        self.root("DELETE", "/tls/key/next", Some(json!({ "tlsa": tlsa })))
            .await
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
            "pendingGeneration": null,
            "settingsEpoch": null,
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
    let pkcs8 = rp_acme::x509::generate_key(KeyType::EcdsaP256).unwrap();
    env.store
        .stage_tls_key(KeyType::EcdsaP256, &pkcs8, None, NOW - 10)
        .await
        .unwrap()
        .id
}

#[tokio::test(flavor = "multi_thread")]
async fn without_dane_the_staged_key_is_switched_at_once() {
    let env = managed().await;
    env.put_acme().await;
    let missing = env.switch("3 1 1 00").await;
    assert_eq!(missing.status, StatusCode::CONFLICT);
    assert_eq!(missing.code(), "tls.key_changed");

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
    // The key is named by the record the administrator saw, which the
    // request must carry.
    let unnamed = env.root("POST", "/tls/key/switch", None).await;
    assert_eq!(
        unnamed.errors(),
        [("tlsa".to_owned(), "value.required".to_owned())]
    );
    let tlsa = tls.body["keys"]["next"]["tlsa"].as_str().unwrap();
    let switched = env
        .switch(&tlsa.to_uppercase().replace("3 1 1 ", "3  1 1 "))
        .await;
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
    let tlsa = tls.body["keys"]["next"]["tlsa"]
        .as_str()
        .unwrap()
        .to_owned();
    let early = env.switch(&tlsa).await;
    assert_eq!(early.status, StatusCode::CONFLICT);
    assert_eq!(early.code(), "tls.key_switch_early");
    // A lookup that fails is no sighting either.
    env.dns
        .set(&format!("_25._tcp.{HOST}"), RecordKind::Tlsa, &["FAIL"]);
    let early = env.switch(&tlsa).await;
    assert_eq!(early.code(), "tls.key_switch_early");
    let keys = env.store.tls_keys().await.unwrap();
    assert!(keys.iter().any(|k| k.state == KeyState::Next));
    assert_eq!(env.store.tls_settings().await.unwrap().unwrap().epoch, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_staged_key_can_be_dropped() {
    let env = managed().await;
    env.put_acme().await;
    let changes = env.changes();
    stage_directly(&env).await;
    let tlsa = env.staged_tlsa().await;
    // The old body-less form names no key: refused.
    let unnamed = env.root("DELETE", "/tls/key/next", None).await;
    assert_eq!(
        unnamed.errors(),
        [("tlsa".to_owned(), "value.required".to_owned())]
    );
    let dropped = env.drop_staged(&tlsa).await;
    assert_eq!(dropped.status, StatusCode::OK, "{}", dropped.body);
    assert_eq!(dropped.body["keys"]["next"], Value::Null);
    assert!(env.store.tls_keys().await.unwrap().is_empty());
    assert_eq!(env.changes(), changes + 1);
    // Twice: the key it names is gone.
    let again = env.drop_staged(&tlsa).await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.code(), "tls.key_changed");
    assert_eq!(env.changes(), changes + 1);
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
    let env = env_with(TlsMode::Managed, Some(served_managed())).await;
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
    assert_eq!(uploaded.body["pendingGeneration"], 1);
    // The listener loads it (what the server does when told).
    env.reload().await;
    let uploaded = env.root("GET", "/tls", None).await;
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
    let env = env_with(TlsMode::Managed, Some(served_managed())).await;
    let (cert, key) = certificate(&[HOST]);
    let first = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": cert, "key": key})),
        )
        .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    env.reload().await;
    let first = env.root("GET", "/tls", None).await;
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
    assert_eq!(confirmed.body["pendingGeneration"], 2);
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
    // A second before the sighting: an absence observed in the same
    // second refuses it (rule 8).
    env.clock.store(NOW - 1, Ordering::SeqCst);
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
    assert_eq!(env.switch(&next).await.code(), "tls.key_switch_early");
    env.clock.store(NOW, Ordering::SeqCst);
    env.dns.set(&name, RecordKind::Tlsa, &["3 1 1 0f3a", &next]);
    let seen = env.root("GET", "/tls", None).await;
    assert_eq!(
        seen.body["keys"]["next"]["firstSeenInDns"],
        "2027-01-15T08:00:00Z"
    );
    // A fake resolver tells no TTL (an hour), and the wait is at least a
    // day whatever the TTL (CodeRabbit 4894302489): a cache may still hold
    // the RRset from before, under the longer TTL it had then. Until then
    // the switch is not allowed, and switchAllowedAt is null
    // (docs/acme.md 11).
    assert_eq!(seen.body["keys"]["next"]["switchAllowedAt"], Value::Null);
    for early_at in [NOW + 3600, NOW + 86_399] {
        env.clock.store(early_at, Ordering::SeqCst);
        assert_eq!(env.switch(&next).await.code(), "tls.key_switch_early");
        let early = env.root("GET", "/tls", None).await;
        assert_eq!(early.body["keys"]["next"]["switchAllowedAt"], Value::Null);
    }
    env.clock.store(NOW + 86_400, Ordering::SeqCst);
    let allowed = env.root("GET", "/tls", None).await;
    assert_eq!(
        allowed.body["keys"]["next"]["switchAllowedAt"],
        "2027-01-16T08:00:00Z"
    );
    let switched = env.switch(&next).await;
    assert_eq!(switched.status, StatusCode::OK, "{}", switched.body);
    assert_eq!(switched.body["keys"]["current"]["tlsa"], next.as_str());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_served_certificate_is_described() {
    let env = env_with(TlsMode::Managed, Some(served_managed())).await;
    let (cert, key) = certificate(&[HOST]);
    let pkcs8 = rp_acme::x509::key_from_pem(&key).unwrap();
    let key = env
        .store
        .add_tls_key(KeyType::EcdsaP256, &pkcs8, KeyState::Current, NOW)
        .await
        .unwrap();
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
    env.reload().await;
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
    let switched = env.switch(&next).await;
    assert_eq!(switched.status, StatusCode::OK, "{}", switched.body);
    assert_eq!(switched.body["keys"]["current"]["tlsa"], next.as_str());
    let after = env
        .root("GET", "/domains/example.test/dns/check", None)
        .await;
    let mut found = Vec::new();
    objects_with(&after.body, "value", &next, &mut found);
    assert_eq!(found.len(), 1, "{}", after.body);

    // A key staged before the switched one is served: both stay listed
    // (CodeRabbit 4897628039), the switched one the next order uses and
    // the staged one, next to the served one.
    let restaged = env.root("POST", "/tls/key/next", None).await;
    let later = restaged.body["keys"]["next"]["tlsa"]
        .as_str()
        .unwrap()
        .to_owned();
    let check = env
        .root("GET", "/domains/example.test/dns/check", None)
        .await;
    for wanted in [&next, &later] {
        let mut found = Vec::new();
        objects_with(&check.body, "value", wanted, &mut found);
        assert_eq!(found.len(), 1, "{wanted}: {}", check.body);
    }
    let mut tlsa = Vec::new();
    objects_with(&check.body, "purpose", "dane", &mut tlsa);
    assert_eq!(tlsa.len(), 3, "the served key and the two to come");
}

// ---------------------------------------------------------------------------
// A change commits only against the state it was checked on (CodeRabbit
// round of PR 34).

/// CodeRabbit 4897628049: the switch names the key the administrator
/// checked. Another administrator dropped it and staged another meanwhile:
/// the switch is refused and promotes nothing; so is a drop of the old one.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_or_drop_acts_only_on_the_key_it_names() {
    let env = managed().await;
    env.put_acme().await;
    stage_directly(&env).await;
    let checked = env.staged_tlsa().await;
    // The other administrator.
    assert_eq!(env.drop_staged(&checked).await.status, StatusCode::OK);
    let other_id = stage_directly(&env).await;
    let other = env.staged_tlsa().await;
    assert_ne!(other, checked);
    let epoch = env.store.tls_settings().await.unwrap().unwrap().epoch;
    for reply in [env.switch(&checked).await, env.drop_staged(&checked).await] {
        assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.body);
        assert_eq!(reply.code(), "tls.key_changed");
    }
    let keys = env.store.tls_keys().await.unwrap();
    let staged = keys.iter().find(|k| k.state == KeyState::Next).unwrap();
    assert_eq!(staged.id, other_id);
    assert!(keys.iter().all(|k| k.state != KeyState::Current));
    assert_eq!(
        env.store.tls_settings().await.unwrap().unwrap().epoch,
        epoch
    );
    // The key that is staged goes through when named.
    assert_eq!(env.switch(&other).await.status, StatusCode::OK);
}

/// CodeRabbit 4897628047: an upload checked against one certificate does
/// not replace another that came in while it was checked. Here the first
/// upload changes the key with no TLSA record published, and during its
/// DNS lookup another upload commits and the record appears: checked again
/// against the new certificate, the first is a DANE key change.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_is_checked_again_when_another_came_in_meanwhile() {
    let env = env_with(TlsMode::Managed, Some(served_managed())).await;
    let (first_cert, first_key) = certificate(&[HOST]);
    let first = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": first_cert, "key": first_key})),
        )
        .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    env.reload().await;

    let (late_cert, late_key) = certificate(&[HOST]);
    let (meanwhile_cert, meanwhile_key) = certificate(&[HOST]);
    let meanwhile_tlsa = {
        let info = rp_acme::x509::parse_chain(&meanwhile_cert).unwrap();
        format!("3 1 1 {}", info.spki_sha256)
    };
    let expected_tlsa = meanwhile_tlsa.clone();
    // While the late upload looks TLSA up: the other upload commits, with
    // its record published.
    let router = env.router.clone();
    let root = env.root.clone();
    let dns = env.dns.clone();
    env.dns.during_next_tlsa_lookup(Box::pin(async move {
        let mut request = Request::builder()
            .method("PUT")
            .uri("/tls/upload")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"cert": meanwhile_cert, "key": meanwhile_key, "confirmKeyChange": true})
                    .to_string(),
            ))
            .unwrap();
        request.extensions_mut().insert(root);
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        dns.set(
            &format!("_25._tcp.{HOST}"),
            RecordKind::Tlsa,
            &[&meanwhile_tlsa],
        );
    }));
    let late = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": late_cert, "key": late_key})),
        )
        .await;
    assert_eq!(late.status, StatusCode::CONFLICT, "{}", late.body);
    assert_eq!(late.code(), "tls.dane_key_change");
    let stored = env.store.current_certificate().await.unwrap().unwrap();
    assert_eq!(stored.generation, 2, "the late upload replaced nothing");
    let served_now = rp_acme::x509::parse_chain(&stored.chain_pem).unwrap();
    assert_eq!(
        format!("3 1 1 {}", served_now.spki_sha256),
        expected_tlsa,
        "the certificate that came in meanwhile stays"
    );
}

/// CodeRabbit 4897628044: every certificate of an uploaded chain must read
/// as the listener reads it. An intermediate whose subjectAltName does not
/// decode is refused before anything is stored.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_with_an_unreadable_intermediate_is_refused() {
    let env = managed().await;
    let (leaf, key) = certificate(&[HOST]);
    let broken = {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.not_before = time::OffsetDateTime::from_unix_timestamp(NOW - 86_400).unwrap();
        params.not_after = time::OffsetDateTime::from_unix_timestamp(NOW + 90 * 86_400).unwrap();
        // subjectAltName (2.5.29.17) holding a BOOLEAN, not a sequence.
        params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[2, 5, 29, 17],
                vec![0x01, 0x01, 0xff],
            ));
        params.self_signed(&key).unwrap().pem()
    };
    // The chain parser reads the leaf only; the listener reads all.
    assert!(rp_acme::x509::parse_chain(&format!("{leaf}{broken}")).is_ok());
    let reply = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": format!("{leaf}{broken}"), "key": key})),
        )
        .await;
    assert_eq!(
        reply.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        reply.body
    );
    assert_eq!(reply.code(), "tls.invalid");
    assert!(
        reply.body["detail"]
            .as_str()
            .unwrap()
            .starts_with("certificate 2 of the chain"),
        "{}",
        reply.body
    );
    assert_eq!(env.store.current_certificate().await.unwrap(), None);
    assert_eq!(env.changes(), 0);
}

/// CodeRabbit 4897628041: the status shows what the listener serves, and
/// a newer certificate in the database that it does not serve yet as
/// `pendingGeneration`.
#[tokio::test(flavor = "multi_thread")]
async fn the_status_shows_the_served_certificate_and_the_pending_one() {
    let env = env_with(TlsMode::Managed, Some(served_managed())).await;
    let before = env.root("GET", "/tls", None).await;
    // The listener's own certificate, not from the database yet.
    assert_eq!(before.body["certificate"]["generation"], Value::Null);
    assert_eq!(before.body["pendingGeneration"], Value::Null);
    let placeholder = before.body["certificate"]["tlsa"].clone();

    let (cert, key) = certificate(&[HOST, "autoconfig.example.test"]);
    let uploaded = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": cert, "key": key})),
        )
        .await;
    assert_eq!(uploaded.status, StatusCode::OK, "{}", uploaded.body);
    // Stored, not served yet: the listener still has the old one.
    assert_eq!(uploaded.body["certificate"]["tlsa"], placeholder);
    assert_eq!(uploaded.body["certificate"]["generation"], Value::Null);
    assert_eq!(uploaded.body["pendingGeneration"], 1);

    env.reload().await;
    let after = env.root("GET", "/tls", None).await;
    assert_eq!(after.body["certificate"]["generation"], 1);
    assert_eq!(
        after.body["certificate"]["names"],
        json!([HOST, "autoconfig.example.test"])
    );
    assert_eq!(after.body["pendingGeneration"], Value::Null);
    assert_eq!(
        after.body["keys"]["current"]["tlsa"],
        after.body["certificate"]["tlsa"]
    );

    // Managed without a listener's store (a command): nothing is served,
    // and the database's newest is pending.
    let unserved = managed().await;
    let tls = unserved.root("GET", "/tls", None).await;
    assert_eq!(tls.body["certificate"], Value::Null);
    assert_eq!(tls.body["pendingGeneration"], Value::Null);
}

/// CodeRabbit 4894302477: `rustpost tls import` moves the certificate an
/// installation serves from files into the database while `[tls]` still
/// names the files, so managed mode starts with it (not a placeholder),
/// and its key stays the current one when ACME is chosen afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_from_files_is_imported_with_its_key() {
    let env = env_with(TlsMode::Files, Some(served_files())).await;
    let (cert, key) = certificate(&[HOST]);
    let generation = env
        .admin
        .import_certificate(&cert, &key, false)
        .await
        .unwrap();
    assert_eq!(generation, 1);
    let stored = env.store.current_certificate().await.unwrap().unwrap();
    assert_eq!(stored.source, CertSource::Uploaded);
    let keys = env.store.tls_keys().await.unwrap();
    let current = keys.iter().find(|k| k.state == KeyState::Current).unwrap();
    assert_eq!(current.pkcs8, rp_acme::x509::key_from_pem(&key).unwrap());
    assert_eq!(stored.key_id, current.id);
    // The same checks as an upload.
    let (other, other_key) = certificate(&["mail.example.com"]);
    let refused = env
        .admin
        .import_certificate(&other, &other_key, false)
        .await;
    assert!(refused.unwrap_err().starts_with("tls.invalid: "));

    // Managed now: the imported certificate is the served one, and moving
    // to ACME keeps its key for the next order.
    let managed = env_with(TlsMode::Managed, Some(served_managed())).await;
    let generation = managed
        .admin
        .import_certificate(&cert, &key, false)
        .await
        .unwrap();
    managed.reload().await;
    assert_eq!(managed.put_acme().await.status, StatusCode::OK);
    let tls = managed.root("GET", "/tls", None).await;
    assert_eq!(tls.body["certificate"]["generation"], generation);
    assert_eq!(tls.body["source"], "acme");
    assert_eq!(
        tls.body["keys"]["current"]["tlsa"],
        tls.body["certificate"]["tlsa"]
    );
}

// ---------------------------------------------------------------------------
// Decisions made inside the store's write (second review of feature/acme).

/// A request to the router as `caller`, from inside a hook.
fn request_as(caller: &Caller, method: &str, path: &str, body: Value) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    request.extensions_mut().insert(caller.clone());
    request
}

/// A certificate for the hostname with a key of the test's own (PEM).
fn certificate_with(key: &rcgen::KeyPair) -> String {
    let mut params = rcgen::CertificateParams::new(vec![HOST.to_owned()]).unwrap();
    params.not_before = time::OffsetDateTime::from_unix_timestamp(NOW - 86_400).unwrap();
    params.not_after = time::OffsetDateTime::from_unix_timestamp(NOW + 90 * 86_400).unwrap();
    params.self_signed(key).unwrap().pem()
}

/// D1: the switch is decided ACME or not when it writes. An upload that
/// keeps the current key commits during the switch's DNS lookup: the
/// source is `uploaded` then, and the staged key is not made current.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_after_an_upload_came_in_is_refused() {
    let env = env_with(TlsMode::Managed, Some(served_managed())).await;
    env.put_acme().await;
    let current = rcgen::KeyPair::generate().unwrap();
    env.store
        .add_tls_key(
            KeyType::EcdsaP256,
            &current.serialize_der(),
            KeyState::Current,
            NOW,
        )
        .await
        .unwrap();
    let staged = stage_directly(&env).await;
    let tlsa = env.staged_tlsa().await;
    let (router, root) = (env.router.clone(), env.root.clone());
    let upload = json!({"cert": certificate_with(&current), "key": current.serialize_pem(),
                        "confirmKeyChange": true});
    env.dns.during_next_tlsa_lookup(Box::pin(async move {
        let response = router
            .oneshot(request_as(&root, "PUT", "/tls/upload", upload))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }));
    let switched = env.switch(&tlsa).await;
    assert_eq!(switched.status, StatusCode::CONFLICT, "{}", switched.body);
    assert_eq!(switched.code(), "tls.not_acme");
    let keys = env.store.tls_keys().await.unwrap();
    let state = |id: i64| keys.iter().find(|k| k.id == id).map(|k| k.state);
    // Not made current: the upload, which keeps its own key, dropped it
    // (CodeRabbit 4934783224).
    assert_eq!(state(staged), None, "the staged key was not switched to");
    assert!(
        keys.iter()
            .any(|k| k.state == KeyState::Current && k.id != staged)
    );
    let settings = env.store.tls_settings().await.unwrap().unwrap();
    assert_eq!(settings.source, CertSource::Uploaded);
}

/// D2: a `null` binding keeps the one stored when the settings are
/// written, not the one read before the account was opened: another
/// administrator's binding, stored meanwhile, stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_null_eab_keeps_a_binding_stored_while_the_account_opened() {
    let env = managed().await;
    let mut body = acme_body(&[]);
    body["eab"] = json!({"keyId": "kid-1", "hmacKey": generated_hmac()});
    assert_eq!(
        env.root("PUT", "/tls/acme", Some(body)).await.status,
        StatusCode::OK
    );
    let store = env.store.clone();
    *env.acme.during_open.lock().unwrap() = Some(Box::pin(async move {
        let stored = store.tls_settings().await.unwrap().unwrap();
        let other = rp_store::tls::TlsSettingsUpdate {
            source: stored.source,
            directory_url: stored.directory_url,
            contact: stored.contact,
            eab: rp_store::tls::EabUpdate::Set(rp_store::tls::Eab {
                key_id: "kid-2".into(),
                hmac_key: generated_hmac(),
            }),
            challenge: stored.challenge,
            key_type: stored.key_type,
            names: stored.names,
            expected_epoch: rp_store::tls::ExpectedEpoch::Any,
            account_credentials: None,
        };
        store.put_tls_settings(other, NOW).await.unwrap();
    }));
    let changed = env
        .root(
            "PUT",
            "/tls/acme",
            Some(acme_body(&["autoconfig.example.test"])),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    let settings = env.store.tls_settings().await.unwrap().unwrap();
    assert_eq!(settings.eab.map(|e| e.key_id).as_deref(), Some("kid-2"));
    assert_eq!(settings.names, ["autoconfig.example.test"]);
}

/// D2: whether a PUT changes anything is decided when it writes: settings
/// another administrator changed meanwhile to what this PUT asks are no
/// change, and wake nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_put_that_another_admin_already_made_changes_nothing() {
    let env = managed().await;
    assert_eq!(env.put_acme().await.status, StatusCode::OK);
    let (router, root) = (env.router.clone(), env.root.clone());
    let wanted = acme_body(&["www.other.org"]);
    let same = wanted.clone();
    *env.acme.during_open.lock().unwrap() = Some(Box::pin(async move {
        let response = router
            .oneshot(request_as(&root, "PUT", "/tls/acme", same))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }));
    let changes = env.changes();
    let epoch = env.store.tls_settings().await.unwrap().unwrap().epoch;
    let reply = env.root("PUT", "/tls/acme", Some(wanted)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    // The other administrator's PUT made the change, this one none.
    assert_eq!(env.changes(), changes + 1);
    assert_eq!(
        env.store.tls_settings().await.unwrap().unwrap().epoch,
        epoch + 1
    );
}

/// D4: the DANE question is decided by the published records. Into an
/// empty database, a key no published record names needs confirming.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_into_an_empty_database_asks_when_records_name_another_key() {
    let env = managed().await;
    env.dns.set(
        &format!("_25._tcp.{HOST}"),
        RecordKind::Tlsa,
        &["3 1 1 0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a"],
    );
    let (cert, key) = certificate(&[HOST]);
    let asked = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": cert, "key": key})),
        )
        .await;
    assert_eq!(asked.status, StatusCode::CONFLICT, "{}", asked.body);
    assert_eq!(asked.code(), "tls.dane_key_change");
    assert_eq!(env.store.current_certificate().await.unwrap(), None);
    // `rustpost tls import` decides the same way.
    let imported = env.admin.import_certificate(&cert, &key, false).await;
    assert_eq!(imported.unwrap_err(), "tls.dane_key_change");
    let confirmed = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": cert, "key": key, "confirmKeyChange": true})),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{}", confirmed.body);
}

/// D4: a new key whose record is already published needs no confirming,
/// whatever was stored before.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_whose_key_is_published_needs_no_confirmation() {
    let env = managed().await;
    let (first, first_key) = certificate(&[HOST]);
    assert_eq!(
        env.root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": first, "key": first_key}))
        )
        .await
        .status,
        StatusCode::OK
    );
    let (next, next_key) = certificate(&[HOST]);
    let first_tlsa = format!(
        "3 1 1 {}",
        rp_acme::x509::parse_chain(&first).unwrap().spki_sha256
    );
    let next_tlsa = format!(
        "3 1 1 {}",
        rp_acme::x509::parse_chain(&next).unwrap().spki_sha256
    );
    env.dns.set(
        &format!("_25._tcp.{HOST}"),
        RecordKind::Tlsa,
        &[&first_tlsa, &next_tlsa],
    );
    let uploaded = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": next, "key": next_key})),
        )
        .await;
    assert_eq!(uploaded.status, StatusCode::OK, "{}", uploaded.body);
}

/// D5: a record seen, then gone, then back is a new sighting: the wait
/// starts again.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_that_was_gone_starts_the_wait_again() {
    let env = managed().await;
    env.put_acme().await;
    stage_directly(&env).await;
    let next = env.staged_tlsa().await;
    let name = format!("_25._tcp.{HOST}");
    let other = "3 1 1 0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a";
    env.dns.set(&name, RecordKind::Tlsa, &[other, &next]);
    let seen = env.root("GET", "/tls", None).await;
    assert_eq!(
        seen.body["keys"]["next"]["firstSeenInDns"],
        "2027-01-15T08:00:00Z"
    );
    // Gone again.
    env.clock.store(NOW + 3600, Ordering::SeqCst);
    env.dns.set(&name, RecordKind::Tlsa, &[other]);
    let gone = env.root("GET", "/tls", None).await;
    assert_eq!(gone.body["keys"]["next"]["firstSeenInDns"], Value::Null);
    // Back a day after the first sighting: not allowed at once.
    env.clock.store(NOW + 86_400, Ordering::SeqCst);
    env.dns.set(&name, RecordKind::Tlsa, &[other, &next]);
    let back = env.root("GET", "/tls", None).await;
    assert_eq!(
        back.body["keys"]["next"]["firstSeenInDns"],
        "2027-01-16T08:00:00Z"
    );
    assert_eq!(back.body["keys"]["next"]["switchAllowedAt"], Value::Null);
    assert_eq!(env.switch(&next).await.code(), "tls.key_switch_early");
    env.clock.store(NOW + 2 * 86_400, Ordering::SeqCst);
    assert_eq!(env.switch(&next).await.status, StatusCode::OK);
}

/// D6: an uploaded or imported certificate may bring a P-384 or a larger
/// RSA key (certbot makes them); ACME settings still name only P-256 and
/// RSA 2048.
#[tokio::test(flavor = "multi_thread")]
async fn uploads_take_p384_and_larger_rsa_keys() {
    let env = env_with(TlsMode::Managed, Some(served_managed())).await;
    for (algorithm, key_type) in [
        (&rcgen::PKCS_ECDSA_P384_SHA384, "ecdsa-p384"),
        (&rcgen::PKCS_RSA_SHA256, "rsa-3072"),
    ] {
        let key = if key_type == "rsa-3072" {
            rcgen::KeyPair::generate_rsa_for(algorithm, rcgen::RsaKeySize::_3072).unwrap()
        } else {
            rcgen::KeyPair::generate_for(algorithm).unwrap()
        };
        let cert = certificate_with(&key);
        let uploaded = env
            .root(
                "PUT",
                "/tls/upload",
                Some(json!({"cert": cert, "key": key.serialize_pem(), "confirmKeyChange": true})),
            )
            .await;
        assert_eq!(
            uploaded.status,
            StatusCode::OK,
            "{key_type}: {}",
            uploaded.body
        );
        env.reload().await;
        let tls = env.root("GET", "/tls", None).await;
        assert_eq!(tls.body["certificate"]["keyType"], key_type);
        assert_eq!(tls.body["keys"]["current"]["keyType"], key_type);
        assert_eq!(
            tls.body["keys"]["current"]["tlsa"],
            tls.body["certificate"]["tlsa"]
        );
    }
    let mut body = acme_body(&[]);
    body["keyType"] = json!("ecdsa-p384");
    assert_eq!(
        env.root("PUT", "/tls/acme", Some(body)).await.errors(),
        [("keyType".to_owned(), "value.invalid".to_owned())]
    );
}

/// An EAB HMAC key made for the run (base64url): no key in the source.
fn generated_hmac() -> String {
    uuid::Uuid::now_v7().simple().to_string()
}

// ---------------------------------------------------------------------------
// Review 4 of feature/acme.

/// D1: the switch commits with the sighting its 24 h wait was decided on.
/// The record is forgotten and seen again by other requests during the
/// switch's own lookup: the sighting is new, so it is too early.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_whose_sighting_was_renewed_meanwhile_is_early() {
    let env = managed().await;
    env.put_acme().await;
    let staged = stage_directly(&env).await;
    let next = env.staged_tlsa().await;
    let name = format!("_25._tcp.{HOST}");
    env.dns.set(&name, RecordKind::Tlsa, &[&next]);
    let seen = env.root("GET", "/tls", None).await;
    assert_eq!(
        seen.body["keys"]["next"]["firstSeenInDns"],
        "2027-01-15T08:00:00Z"
    );
    env.clock.store(NOW + 86_400, Ordering::SeqCst);
    // Other requests: the record was gone (forgotten), and is back now.
    let store = env.store.clone();
    env.dns.during_next_tlsa_lookup(Box::pin(async move {
        store.forget_tls_key_seen(staged, NOW).await.unwrap();
        store.mark_tls_key_seen(staged, NOW + 86_400).await.unwrap();
    }));
    let early = env.switch(&next).await;
    assert_eq!(early.status, StatusCode::CONFLICT, "{}", early.body);
    assert_eq!(early.code(), "tls.key_switch_early");
    let keys = env.store.tls_keys().await.unwrap();
    let key = keys.iter().find(|k| k.id == staged).unwrap();
    assert_eq!(key.state, KeyState::Next);
}

/// The switch asks for the renewal in its own transaction: "Renew now" is
/// set with the switch, never one without the other.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_asks_for_the_renewal_with_it() {
    let env = managed().await;
    env.put_acme().await;
    stage_directly(&env).await;
    let next = env.staged_tlsa().await;
    let switched = env.switch(&next).await;
    assert_eq!(switched.status, StatusCode::OK, "{}", switched.body);
    let settings = env.store.tls_settings().await.unwrap().unwrap();
    assert_eq!(settings.renew_requested_at, Some(NOW));
}

/// The console's compare and set: `settingsEpoch` comes back as
/// `expectedEpoch`; a stale one writes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn acme_settings_are_saved_only_over_what_was_read() {
    let env = managed().await;
    let empty = env.root("GET", "/tls", None).await;
    assert_eq!(empty.body["settingsEpoch"], Value::Null);
    // `null`: no settings expected.
    let mut first = acme_body(&[]);
    first["expectedEpoch"] = Value::Null;
    let saved = env.root("PUT", "/tls/acme", Some(first.clone())).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    assert_eq!(saved.body["settingsEpoch"], 1);
    // The same form again: there are settings now.
    let stale = env.root("PUT", "/tls/acme", Some(first)).await;
    assert_eq!(stale.status, StatusCode::CONFLICT, "{}", stale.body);
    assert_eq!(stale.code(), "tls.settings_changed");
    let mut other = acme_body(&["autoconfig.example.test"]);
    other["expectedEpoch"] = json!(7);
    let stale = env.root("PUT", "/tls/acme", Some(other.clone())).await;
    assert_eq!(stale.code(), "tls.settings_changed");
    let settings = env.store.tls_settings().await.unwrap().unwrap();
    assert_eq!(settings.epoch, 1);
    assert!(settings.names.is_empty());
    assert_eq!(env.changes(), 1);
    // The epoch read: written.
    other["expectedEpoch"] = json!(1);
    let saved = env.root("PUT", "/tls/acme", Some(other)).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    assert_eq!(saved.body["settingsEpoch"], 2);
    // Without expectedEpoch (the command line), whatever is stored.
    assert_eq!(env.put_acme().await.status, StatusCode::OK);
}

/// Two saves of the same epoch at once: one wins. The second one's
/// account is opened while the first is written, so both pass the early
/// check and the store decides.
#[tokio::test(flavor = "multi_thread")]
async fn two_saves_of_one_epoch_have_one_winner() {
    let env = managed().await;
    assert_eq!(env.put_acme().await.status, StatusCode::OK);
    let epoch = env.store.tls_settings().await.unwrap().unwrap().epoch;
    let (router, root) = (env.router.clone(), env.root.clone());
    let mut winner = acme_body(&["openpgpkey.example.test"]);
    winner["expectedEpoch"] = json!(epoch);
    *env.acme.during_open.lock().unwrap() = Some(Box::pin(async move {
        let response = router
            .oneshot(request_as(&root, "PUT", "/tls/acme", winner))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }));
    let mut loser = acme_body(&["www.other.org"]);
    loser["expectedEpoch"] = json!(epoch);
    let reply = env.root("PUT", "/tls/acme", Some(loser)).await;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.body);
    assert_eq!(reply.code(), "tls.settings_changed");
    let settings = env.store.tls_settings().await.unwrap().unwrap();
    assert_eq!(settings.epoch, epoch + 1);
    assert_eq!(settings.names, ["openpgpkey.example.test"]);
}

/// An upload asks when the TLSA lookup fails: what DANE sees cannot be
/// told. The same key again asks too (4936214013): a record may name the
/// old certificate rather than its key.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_tlsa_lookup_asks_for_every_upload() {
    let env = managed().await;
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = certificate_with(&key);
    let first = json!({"cert": cert, "key": key.serialize_pem()});
    assert_eq!(
        env.root("PUT", "/tls/upload", Some(first.clone()))
            .await
            .status,
        StatusCode::OK
    );
    env.dns
        .set(&format!("_25._tcp.{HOST}"), RecordKind::Tlsa, &["FAIL"]);
    let (other, other_key) = certificate(&[HOST]);
    let asked = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": other, "key": other_key})),
        )
        .await;
    assert_eq!(asked.status, StatusCode::CONFLICT, "{}", asked.body);
    assert_eq!(asked.code(), "tls.dane_key_change");
    // certbot --reuse-key: the same key, renewed, on a DNS hiccup.
    let renewed = env.root("PUT", "/tls/upload", Some(first.clone())).await;
    assert_eq!(renewed.code(), "tls.dane_key_change", "{}", renewed.body);
    let mut confirmed = first;
    confirmed["confirmKeyChange"] = json!(true);
    let renewed = env.root("PUT", "/tls/upload", Some(confirmed)).await;
    assert_eq!(renewed.status, StatusCode::OK, "{}", renewed.body);
}

/// A sighting is forgotten when the TLSA RRset disappears entirely, not
/// only when it loses the key's record.
#[tokio::test(flavor = "multi_thread")]
async fn a_sighting_is_forgotten_when_every_record_is_gone() {
    let env = managed().await;
    env.put_acme().await;
    stage_directly(&env).await;
    let next = env.staged_tlsa().await;
    let name = format!("_25._tcp.{HOST}");
    env.dns.set(&name, RecordKind::Tlsa, &[&next]);
    let seen = env.root("GET", "/tls", None).await;
    assert_eq!(
        seen.body["keys"]["next"]["firstSeenInDns"],
        "2027-01-15T08:00:00Z"
    );
    env.dns.set(&name, RecordKind::Tlsa, &[]);
    env.root("GET", "/tls", None).await;
    env.dns.set(&name, RecordKind::Tlsa, &[&next]);
    env.clock.store(NOW + 86_400, Ordering::SeqCst);
    let back = env.root("GET", "/tls", None).await;
    assert_eq!(
        back.body["keys"]["next"]["firstSeenInDns"],
        "2027-01-16T08:00:00Z"
    );
}

/// Staging is refused by the store when the source is not ACME: the
/// answer says so, nothing is staged and nothing is woken.
#[tokio::test(flavor = "multi_thread")]
async fn staging_under_an_upload_answers_not_acme() {
    let env = managed().await;
    env.put_acme().await;
    let (cert, key) = certificate(&[HOST]);
    let uploaded = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": cert, "key": key})),
        )
        .await;
    assert_eq!(uploaded.status, StatusCode::OK, "{}", uploaded.body);
    let changes = env.changes();
    let refused = env.root("POST", "/tls/key/next", None).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(refused.code(), "tls.not_acme");
    let keys = env.store.tls_keys().await.unwrap();
    assert!(keys.iter().all(|k| k.state != KeyState::Next));
    assert_eq!(env.changes(), changes);
}

/// An RSA 4096 certificate (certbot's --rsa-key-size 4096) uploads.
#[tokio::test(flavor = "multi_thread")]
async fn an_rsa_4096_upload_is_taken() {
    let env = env_with(TlsMode::Managed, Some(served_managed())).await;
    let key = rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_4096)
        .unwrap();
    let uploaded = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": certificate_with(&key), "key": key.serialize_pem()})),
        )
        .await;
    assert_eq!(uploaded.status, StatusCode::OK, "{}", uploaded.body);
    env.reload().await;
    let tls = env.root("GET", "/tls", None).await;
    assert_eq!(tls.body["certificate"]["keyType"], "rsa-4096");
    assert_eq!(tls.body["keys"]["current"]["keyType"], "rsa-4096");
}

// ---------------------------------------------------------------------------
// Review 5 of feature/acme.

/// A stale `expectedEpoch` is refused before any account is opened, with
/// settings stored and without.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_save_opens_no_account() {
    let env = managed().await;
    let opened = || env.acme.requests.lock().unwrap().len();
    let mut body = acme_body(&[]);
    body["expectedEpoch"] = json!(5);
    let refused = env.root("PUT", "/tls/acme", Some(body.clone())).await;
    assert_eq!(refused.code(), "tls.settings_changed");
    assert_eq!(opened(), 0, "no settings: no account opened");
    assert_eq!(env.put_acme().await.status, StatusCode::OK);
    let before = opened();
    for expected in [json!(null), json!(9)] {
        body["expectedEpoch"] = expected;
        let refused = env.root("PUT", "/tls/acme", Some(body.clone())).await;
        assert_eq!(refused.code(), "tls.settings_changed");
    }
    assert_eq!(opened(), before, "settings stored: no account opened");
}

/// With no TLSA record published any more and a stale sighting stored,
/// the switch goes by the sighting its lookup left (none), and succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_after_the_records_went_uses_the_cleared_sighting() {
    let env = managed().await;
    env.put_acme().await;
    stage_directly(&env).await;
    let next = env.staged_tlsa().await;
    let name = format!("_25._tcp.{HOST}");
    env.dns.set(&name, RecordKind::Tlsa, &[&next]);
    let seen = env.root("GET", "/tls", None).await;
    assert!(seen.body["keys"]["next"]["firstSeenInDns"].is_string());
    // Every record gone: no DANE, the switch is allowed at once.
    env.dns.set(&name, RecordKind::Tlsa, &[]);
    let switched = env.switch(&next).await;
    assert_eq!(switched.status, StatusCode::OK, "{}", switched.body);
}

/// Staging decided by the store: an upload under way passes the early
/// source check, then commits before the key is added; the staging
/// answers tls.not_acme, stages nothing and wakes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_staging_overtaken_by_an_upload_answers_not_acme() {
    let env = managed().await;
    env.put_acme().await;
    let changes = env.changes();
    let mut upload = env.store.hold_upload().await;
    let stage = tokio::spawn({
        let (router, root) = (env.router.clone(), env.root.clone());
        async move {
            let mut request = Request::builder()
                .method("POST")
                .uri("/tls/key/next")
                .body(Body::empty())
                .unwrap();
            request.extensions_mut().insert(root);
            let response = router.oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        }
    });
    upload.wait_for_waiter().await;
    upload.commit().await;
    let (status, body) = stage.await.unwrap();
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "tls.not_acme");
    let keys = env.store.tls_keys().await.unwrap();
    assert!(keys.iter().all(|k| k.state != KeyState::Next));
    assert_eq!(env.changes(), changes);
}

/// An order holds at most 100 names: the hostname and 99 more
/// (docs/acme.md 4). The 100th optional name is refused before anything
/// is stored or opened.
#[tokio::test(flavor = "multi_thread")]
async fn more_than_ninety_nine_optional_names_are_refused() {
    let env = managed().await;
    let names: Vec<String> = (0..100).map(|i| format!("n{i}.example.test")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let refused = env.root("PUT", "/tls/acme", Some(acme_body(&refs))).await;
    assert_eq!(
        refused.errors(),
        [("names".into(), "names.too_many".into())]
    );
    assert!(env.acme.requests.lock().unwrap().is_empty());
    assert_eq!(env.store.tls_settings().await.unwrap(), None);

    let allowed = env
        .root("PUT", "/tls/acme", Some(acme_body(&refs[..99])))
        .await;
    assert_eq!(allowed.status, StatusCode::OK, "{}", allowed.body);
}

// ---------------------------------------------------------------------------
// CodeRabbit's review of ad723d1 (PR 34).

/// 4934783160: a save refused by its compare and set stores no account:
/// the new credentials go in with the settings write, after its check.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_save_stores_no_account() {
    let env = managed().await;
    assert_eq!(env.put_acme().await.status, StatusCode::OK);
    let epoch = env.store.tls_settings().await.unwrap().unwrap().epoch;
    let (router, root) = (env.router.clone(), env.root.clone());
    *env.acme.during_open.lock().unwrap() = Some(Box::pin(async move {
        let response = router
            .oneshot(request_as(
                &root,
                "PUT",
                "/tls/acme",
                acme_body(&["www.other.org"]),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }));
    let directory = "https://other.test/directory";
    let mut body = acme_body(&[]);
    body["directory"] = json!(directory);
    body["expectedEpoch"] = json!(epoch);
    let refused = env.root("PUT", "/tls/acme", Some(body)).await;
    assert_eq!(refused.code(), "tls.settings_changed", "{}", refused.body);
    assert_eq!(env.store.acme_account(directory).await.unwrap(), None);
    // Accepted, the account is stored with the settings.
    let mut body = acme_body(&[]);
    body["directory"] = json!(directory);
    assert_eq!(
        env.root("PUT", "/tls/acme", Some(body)).await.status,
        StatusCode::OK
    );
    assert!(env.store.acme_account(directory).await.unwrap().is_some());
}

/// 4934783177: after a switch the current key row is the next order's
/// key, not the served certificate's. Uploading a certificate for it
/// while only the served key's record is published asks first.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_with_the_switched_key_asks_under_dane() {
    let env = managed().await;
    env.put_acme().await;
    let served_key = rcgen::KeyPair::generate().unwrap();
    let served = env
        .store
        .add_tls_key(
            KeyType::EcdsaP256,
            &served_key.serialize_der(),
            KeyState::Current,
            NOW,
        )
        .await
        .unwrap();
    let served_cert = certificate_with(&served_key);
    let info = rp_acme::x509::parse_chain(&served_cert).unwrap();
    env.store
        .install_certificate(
            NewCertificate {
                source: CertSource::SelfSigned,
                key_id: served.id,
                chain_pem: served_cert,
                names: info.names,
                not_before: info.not_before,
                not_after: info.not_after,
            },
            NOW,
        )
        .await
        .unwrap();
    let switched_key = rcgen::KeyPair::generate().unwrap();
    let next = env
        .store
        .stage_tls_key(KeyType::EcdsaP256, &switched_key.serialize_der(), None, NOW)
        .await
        .unwrap();
    env.store.switch_tls_key(next.id, None, NOW).await.unwrap();
    env.dns.set(
        &format!("_25._tcp.{HOST}"),
        RecordKind::Tlsa,
        &[&format!("3 1 1 {}", info.spki_sha256)],
    );
    let asked = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": certificate_with(&switched_key), "key": switched_key.serialize_pem()})),
        )
        .await;
    assert_eq!(asked.status, StatusCode::CONFLICT, "{}", asked.body);
    assert_eq!(asked.code(), "tls.dane_key_change");
}

/// 4934783149: an absence observed after another request's sighting
/// clears it, though this request read no sighting before its lookup.
#[tokio::test(flavor = "multi_thread")]
async fn an_absence_clears_a_sighting_made_before_it() {
    let env = managed().await;
    env.put_acme().await;
    let staged = stage_directly(&env).await;
    // Another request sees the record while this one's lookup runs, and
    // this one's lookup finds it gone.
    let store = env.store.clone();
    env.dns.during_next_tlsa_lookup(Box::pin(async move {
        store.mark_tls_key_seen(staged, NOW).await.unwrap();
    }));
    env.dns.set(
        &format!("_25._tcp.{HOST}"),
        RecordKind::Tlsa,
        &["3 1 1 0f3a"],
    );
    env.root("GET", "/tls", None).await;
    let keys = env.store.tls_keys().await.unwrap();
    let key = keys.iter().find(|k| k.id == staged).unwrap();
    assert_eq!(key.first_seen_in_dns, None);
}

/// 4934783149: a competing sighting: the first one stored is the one
/// shown and waited from.
#[tokio::test(flavor = "multi_thread")]
async fn a_competing_sighting_reports_the_stored_one() {
    let env = managed().await;
    env.put_acme().await;
    let staged = stage_directly(&env).await;
    let next = env.staged_tlsa().await;
    env.dns
        .set(&format!("_25._tcp.{HOST}"), RecordKind::Tlsa, &[&next]);
    let store = env.store.clone();
    env.dns.during_next_tlsa_lookup(Box::pin(async move {
        store.mark_tls_key_seen(staged, NOW - 100).await.unwrap();
    }));
    let seen = env.root("GET", "/tls", None).await;
    assert_eq!(
        seen.body["keys"]["next"]["firstSeenInDns"],
        "2027-01-15T07:58:20Z"
    );
}

/// 4934783206: a certificate that expires while the upload looks TLSA up
/// is refused at the write, and nothing changes.
#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_that_expired_meanwhile_is_not_stored() {
    let env = managed().await;
    env.put_acme().await;
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![HOST.to_owned()]).unwrap();
    params.not_before = time::OffsetDateTime::from_unix_timestamp(NOW - 86_400).unwrap();
    params.not_after = time::OffsetDateTime::from_unix_timestamp(NOW + 10).unwrap();
    let cert = params.self_signed(&key).unwrap().pem();
    let clock = env.clock.clone();
    env.dns.during_next_tlsa_lookup(Box::pin(async move {
        clock.store(NOW + 11, Ordering::SeqCst);
    }));
    let before = env.store.tls_settings().await.unwrap();
    let reply = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": cert, "key": key.serialize_pem()})),
        )
        .await;
    assert_eq!(
        reply.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        reply.body
    );
    assert_eq!(reply.code(), "tls.invalid");
    assert_eq!(env.store.current_certificate().await.unwrap(), None);
    assert_eq!(env.store.tls_settings().await.unwrap(), before);
}

/// 4934783192: a published `3 1 2` record (SHA-512 of the key) covers
/// the uploaded key: no confirmation asked.
#[tokio::test(flavor = "multi_thread")]
async fn a_published_sha512_record_covers_the_upload() {
    use rcgen::PublicKeyData;
    use sha2::{Digest, Sha512};
    let env = managed().await;
    let key = rcgen::KeyPair::generate().unwrap();
    let digest: String = Sha512::digest(key.subject_public_key_info())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    env.dns.set(
        &format!("_25._tcp.{HOST}"),
        RecordKind::Tlsa,
        &[&format!("3 1 2 {digest}")],
    );
    let reply = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": certificate_with(&key), "key": key.serialize_pem()})),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    // `rustpost tls import` decides the same way.
    let other = rcgen::KeyPair::generate().unwrap();
    let refused = env
        .admin
        .import_certificate(&certificate_with(&other), &other.serialize_pem(), false)
        .await;
    assert_eq!(refused.unwrap_err(), "tls.dane_key_change");
}

/// 4934587082: the wait covers the TTL the TLSA RRset had when the key
/// was staged, before the record was added and the TTL lowered.
#[tokio::test(flavor = "multi_thread")]
async fn the_wait_covers_the_rrset_ttl_at_staging() {
    let env = managed().await;
    env.put_acme().await;
    let name = format!("_25._tcp.{HOST}");
    let old = "3 1 1 0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a";
    env.dns.set(&name, RecordKind::Tlsa, &[old]);
    env.dns.secure_with_ttl(200_000);
    // Staged a second before the sighting (rule 8).
    env.clock.store(NOW - 1, Ordering::SeqCst);
    let staged = env.root("POST", "/tls/key/next", None).await;
    assert_eq!(staged.status, StatusCode::OK, "{}", staged.body);
    env.clock.store(NOW, Ordering::SeqCst);
    let next = env.staged_tlsa().await;
    // The administrator lowers the TTL and adds the record.
    env.dns.secure_with_ttl(300);
    env.dns.set(&name, RecordKind::Tlsa, &[old, &next]);
    let seen = env.root("GET", "/tls", None).await;
    assert_eq!(
        seen.body["keys"]["next"]["firstSeenInDns"],
        "2027-01-15T08:00:00Z"
    );
    env.clock.store(NOW + 86_400, Ordering::SeqCst);
    assert_eq!(env.switch(&next).await.code(), "tls.key_switch_early");
    env.clock.store(NOW + 200_000, Ordering::SeqCst);
    let switched = env.switch(&next).await;
    assert_eq!(switched.status, StatusCode::OK, "{}", switched.body);
}

/// 4934783121: when the keys cannot be read, the DNS check says the TLSA
/// list is incomplete, and the records for the command line are an error.
#[tokio::test(flavor = "multi_thread")]
async fn unreadable_keys_make_the_tlsa_list_incomplete() {
    let env = env_with(TlsMode::Managed, Some(served_managed())).await;
    env.put_acme().await;
    assert!(env.admin.server_dns_records().await.is_ok());
    env.store
        .execute_sql("ALTER TABLE tls_key RENAME TO tls_key_away")
        .await;
    assert!(env.admin.server_dns_records().await.is_err());
    let check = env
        .root("GET", "/domains/example.test/dns/check", None)
        .await;
    assert_eq!(check.status, StatusCode::OK, "{}", check.body);
    let mut found = Vec::new();
    objects_with(&check.body, "detail", "dane.keys_unreadable", &mut found);
    assert_eq!(found.len(), 1, "{}", check.body);
}

// ---------------------------------------------------------------------------
// CodeRabbit's review of 49d5872 (PR 34).

/// The SHA-256 of `der`, hex.
fn sha256_hex(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A certificate for the hostname with `key`, valid around [`NOW`], with
/// its own serial: a reissue with the same key differs from the first.
fn reissued_with(key: &rcgen::KeyPair, serial: u64) -> String {
    let mut params = rcgen::CertificateParams::new(vec![HOST.to_owned()]).unwrap();
    params.not_before = time::OffsetDateTime::from_unix_timestamp(NOW - 86_400).unwrap();
    params.not_after = time::OffsetDateTime::from_unix_timestamp(NOW + 90 * 86_400).unwrap();
    params.serial_number = Some(rcgen::SerialNumber::from(serial));
    params.self_signed(key).unwrap().pem()
}

/// The DER of the first certificate of `pem`.
fn first_der(pem: &str) -> Vec<u8> {
    rp_crypto::x509::pem_chain(pem.as_bytes()).unwrap()[0].clone()
}

/// A CA and a leaf for the hostname it signed: `(leaf PEM, leaf key PEM,
/// CA PEM)`.
fn ca_signed() -> (String, String, String) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "Test CA");
    ca.not_before = time::OffsetDateTime::from_unix_timestamp(NOW - 86_400).unwrap();
    ca.not_after = time::OffsetDateTime::from_unix_timestamp(NOW + 365 * 86_400).unwrap();
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca, ca_key);
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let mut leaf = rcgen::CertificateParams::new(vec![HOST.to_owned()]).unwrap();
    leaf.not_before = time::OffsetDateTime::from_unix_timestamp(NOW - 86_400).unwrap();
    leaf.not_after = time::OffsetDateTime::from_unix_timestamp(NOW + 90 * 86_400).unwrap();
    let leaf = leaf.signed_by(&leaf_key, &issuer).unwrap();
    (leaf.pem(), leaf_key.serialize_pem(), ca_cert.pem())
}

/// 4936214013: a reissue with the same key is checked against the
/// published records too. A secure `3 0 1` names the old certificate, not
/// the key: asked; a `3 1 1` for the key accepts it without asking.
#[tokio::test(flavor = "multi_thread")]
async fn a_reissue_with_the_same_key_is_asked_under_a_certificate_record() {
    let env = managed().await;
    let key = rcgen::KeyPair::generate().unwrap();
    let first = reissued_with(&key, 1);
    let stored = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": first, "key": key.serialize_pem()})),
        )
        .await;
    assert_eq!(stored.status, StatusCode::OK, "{}", stored.body);
    let name = format!("_25._tcp.{HOST}");
    env.dns.secure_with_ttl(3600);
    env.dns.set(
        &name,
        RecordKind::Tlsa,
        &[&format!("3 0 1 {}", sha256_hex(&first_der(&first)))],
    );
    let second = reissued_with(&key, 2);
    let body = json!({"cert": second, "key": key.serialize_pem()});
    let asked = env.root("PUT", "/tls/upload", Some(body.clone())).await;
    assert_eq!(asked.status, StatusCode::CONFLICT, "{}", asked.body);
    assert_eq!(asked.code(), "tls.dane_key_change");
    let refused = env
        .admin
        .import_certificate(&second, &key.serialize_pem(), false)
        .await;
    assert_eq!(refused.unwrap_err(), "tls.dane_key_change");
    assert_eq!(
        env.store
            .current_certificate()
            .await
            .unwrap()
            .unwrap()
            .generation,
        1
    );
    // A `3 1 1` for the key accepts the reissue.
    let spki = rp_acme::x509::parse_chain(&second).unwrap().spki_sha256;
    env.dns.set(
        &name,
        RecordKind::Tlsa,
        &[&format!("3 1 1 {}", spki.to_ascii_lowercase())],
    );
    let accepted = env.root("PUT", "/tls/upload", Some(body)).await;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.body);
}

/// 4936214024: staging measures the TLSA RRset's TTL before the key can
/// be seen, and stores both in one write; a failed lookup stages nothing.
#[tokio::test(flavor = "multi_thread")]
async fn staging_measures_the_ttl_before_the_key_is_seen() {
    let env = managed().await;
    env.put_acme().await;
    let name = format!("_25._tcp.{HOST}");
    let changes = env.changes();
    env.dns.set(&name, RecordKind::Tlsa, &["FAIL"]);
    let failed = env.root("POST", "/tls/key/next", None).await;
    assert_eq!(failed.status, StatusCode::BAD_GATEWAY, "{}", failed.body);
    assert_eq!(failed.code(), "tls.dns_failed");
    let keys = env.store.tls_keys().await.unwrap();
    assert!(keys.iter().all(|k| k.state != KeyState::Next), "{keys:?}");
    assert_eq!(env.changes(), changes);

    let old = "3 1 1 0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a0f3a";
    env.dns.set(&name, RecordKind::Tlsa, &[old]);
    env.dns.secure_with_ttl(200_000);
    // What the store held while the staging's own lookup ran.
    let staged_during = Arc::new(Mutex::new(None));
    let (store, seen) = (env.store.clone(), staged_during.clone());
    env.dns.during_next_tlsa_lookup(Box::pin(async move {
        let keys = store.tls_keys().await.unwrap();
        *seen.lock().unwrap() = Some(keys.iter().any(|k| k.state == KeyState::Next));
    }));
    let staged = env.root("POST", "/tls/key/next", None).await;
    assert_eq!(staged.status, StatusCode::OK, "{}", staged.body);
    assert_eq!(*staged_during.lock().unwrap(), Some(false));
    let keys = env.store.tls_keys().await.unwrap();
    let next = keys.iter().find(|k| k.state == KeyState::Next).unwrap();
    assert_eq!(next.rrset_ttl_at_staging, Some(200_000));
}

/// 4936214034: a sighting whose write comes after a later absence is
/// refused: the record was gone since, so its return waits again.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_sighting_older_than_an_absence_is_refused() {
    let env = managed().await;
    env.put_acme().await;
    let staged = stage_directly(&env).await;
    let next = env.staged_tlsa().await;
    let name = format!("_25._tcp.{HOST}");
    env.dns.set(&name, RecordKind::Tlsa, &[&next]);
    // This request's lookup answers at NOW + 5; before it writes, another
    // one found the record gone at NOW + 10 and wrote that.
    env.clock.store(NOW + 5, Ordering::SeqCst);
    let store = env.store.clone();
    env.dns.during_next_tlsa_lookup(Box::pin(async move {
        store.forget_tls_key_seen(staged, NOW + 10).await.unwrap();
    }));
    let late = env.root("GET", "/tls", None).await;
    assert_eq!(late.status, StatusCode::OK, "{}", late.body);
    assert_eq!(late.body["keys"]["next"]["firstSeenInDns"], Value::Null);
    let keys = env.store.tls_keys().await.unwrap();
    let key = keys.iter().find(|k| k.id == staged).unwrap();
    assert_eq!(key.first_seen_in_dns, None);
    // The record back, a day later: the wait starts then.
    env.clock.store(NOW + 86_400, Ordering::SeqCst);
    let back = env.root("GET", "/tls", None).await;
    assert_eq!(
        back.body["keys"]["next"]["firstSeenInDns"],
        "2027-01-16T08:00:00Z"
    );
    assert_eq!(env.switch(&next).await.code(), "tls.key_switch_early");
}

/// The DANE entries of the server's own name in the DNS check.
fn dane_checks(check: &Value) -> Vec<&Value> {
    check["server"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["purpose"] == "dane")
        .collect()
}

/// 4936213983: a stored renewal that keeps the served key is checked by
/// its own chain: a `3 0 1` record for the served certificate does not
/// cover it, a `3 1 1` for the key covers both.
#[tokio::test(flavor = "multi_thread")]
async fn a_pending_renewal_with_the_served_key_is_checked_by_its_chain() {
    let env = env_with(TlsMode::Managed, Some(served_managed())).await;
    let key = rcgen::KeyPair::generate().unwrap();
    let first = reissued_with(&key, 1);
    for cert in [&first, &reissued_with(&key, 2)] {
        let stored = env
            .root(
                "PUT",
                "/tls/upload",
                Some(json!({"cert": cert, "key": key.serialize_pem()})),
            )
            .await;
        assert_eq!(stored.status, StatusCode::OK, "{}", stored.body);
        if cert == &first {
            env.reload().await;
        }
    }
    let name = format!("_25._tcp.{HOST}");
    env.dns.secure_with_ttl(3600);
    env.dns.set(
        &name,
        RecordKind::Tlsa,
        &[&format!("3 0 1 {}", sha256_hex(&first_der(&first)))],
    );
    let check = env
        .root("GET", "/domains/example.test/dns/check", None)
        .await;
    assert_eq!(check.status, StatusCode::OK, "{}", check.body);
    let dane = dane_checks(&check.body);
    assert_eq!(dane.len(), 1, "{}", check.body);
    assert_eq!(dane[0]["status"], "warning", "{}", check.body);
    assert_eq!(dane[0]["detail"], "dane.next_key");

    let spki = rp_acme::x509::parse_chain(&first).unwrap().spki_sha256;
    env.dns.set(
        &name,
        RecordKind::Tlsa,
        &[&format!("3 1 1 {}", spki.to_ascii_lowercase())],
    );
    let check = env
        .root("GET", "/domains/example.test/dns/check", None)
        .await;
    let dane = dane_checks(&check.body);
    assert_eq!(dane[0]["status"], "ok", "{}", check.body);
}

/// 4936214004: a `2 x x` record accepts an upload only when the server
/// certificate chains to the certificate it matched, as DANE senders
/// check it; a matching CA certificate next to another CA's leaf does
/// not.
#[tokio::test(flavor = "multi_thread")]
async fn a_dane_ta_record_needs_the_leaf_to_chain_to_it() {
    let env = env_with(TlsMode::Managed, Some(served_managed())).await;
    let (leaf, leaf_key, ca) = ca_signed();
    let (other_leaf, other_key, _) = ca_signed();
    env.dns.secure_with_ttl(3600);
    env.dns.set(
        &format!("_25._tcp.{HOST}"),
        RecordKind::Tlsa,
        &[&format!("2 0 1 {}", sha256_hex(&first_der(&ca)))],
    );
    let mixed = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": format!("{other_leaf}{ca}"), "key": other_key})),
        )
        .await;
    assert_eq!(mixed.status, StatusCode::CONFLICT, "{}", mixed.body);
    assert_eq!(mixed.code(), "tls.dane_key_change");
    let chained = env
        .root(
            "PUT",
            "/tls/upload",
            Some(json!({"cert": format!("{leaf}{ca}"), "key": leaf_key})),
        )
        .await;
    assert_eq!(chained.status, StatusCode::OK, "{}", chained.body);
}

/// 4936214047: the upload's validity is judged at a time read once the
/// write holds its locks: a certificate that expires while the upload
/// waits for another change's locks is refused, and nothing is stored.
#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_that_expires_while_the_upload_waits_is_not_stored() {
    let env = managed().await;
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![HOST.to_owned()]).unwrap();
    params.not_before = time::OffsetDateTime::from_unix_timestamp(NOW - 86_400).unwrap();
    params.not_after = time::OffsetDateTime::from_unix_timestamp(NOW + 10).unwrap();
    let cert = params.self_signed(&key).unwrap().pem();
    let mut held = env.store.hold_upload().await;
    let upload = tokio::spawn({
        let (router, root) = (env.router.clone(), env.root.clone());
        let body = json!({"cert": cert, "key": key.serialize_pem()});
        async move {
            let mut request = Request::builder()
                .method("PUT")
                .uri("/tls/upload")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            request.extensions_mut().insert(root);
            let response = router.oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        }
    });
    held.wait_for_waiter().await;
    env.clock.store(NOW + 11, Ordering::SeqCst);
    held.commit().await;
    let (status, body) = upload.await.unwrap();
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "tls.invalid");
    assert_eq!(env.store.current_certificate().await.unwrap(), None);
}
