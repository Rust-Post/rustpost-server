//! The admin API through the real web router: sessions, CSRF and headers
//! come from `rp-http`, with a disposable PostgreSQL store behind it.

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rp_admin_api::{DnsError, DnsResolver, RecordKind, Status};
use rp_blob::FsBlobStore;
use rp_mail::Mail;
use rp_mail::admin::{Grant, NewUser};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tower::ServiceExt;

const HOST: &str = "mail.example.net";
fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}

type Answer = Result<Vec<String>, DnsError>;

/// DNS as the tests script it. A name nobody set does not exist.
#[derive(Default)]
struct FakeDns {
    answers: Mutex<HashMap<(String, RecordKind), Answer>>,
    /// Makes every lookup wait forever, like a resolver that is gone.
    silent: AtomicBool,
    /// What DNSSEC says of a name, for validated lookups; a name nobody
    /// set cannot be validated.
    validation: Mutex<HashMap<(String, RecordKind), Result<Status, DnsError>>>,
}

impl FakeDns {
    fn key(name: &str, kind: RecordKind) -> (String, RecordKind) {
        (name.trim_end_matches('.').to_ascii_lowercase(), kind)
    }

    /// Publishes `records` (zone-file syntax) at `name`, replacing what was
    /// there; an empty list removes the record.
    fn set(&self, name: &str, kind: RecordKind, records: &[&str]) {
        let records = records.iter().map(|r| (*r).to_owned()).collect();
        let mut answers = self.answers.lock().unwrap();
        answers.insert(Self::key(name, kind), Ok(records));
    }

    fn validate(&self, name: &str, kind: RecordKind, status: Result<Status, DnsError>) {
        let mut validation = self.validation.lock().unwrap();
        validation.insert(Self::key(name, kind), status);
    }

    fn fail(&self, name: &str, kind: RecordKind, error: DnsError) {
        let mut answers = self.answers.lock().unwrap();
        answers.insert(Self::key(name, kind), Err(error));
    }
}

#[async_trait]
impl DnsResolver for FakeDns {
    async fn lookup(&self, name: &str, kind: RecordKind) -> Result<Vec<String>, DnsError> {
        assert!(name.ends_with('.'), "lookups use absolute names: {name}");
        if self.silent.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        let answers = self.answers.lock().unwrap();
        answers
            .get(&Self::key(name, kind))
            .cloned()
            .unwrap_or(Ok(Vec::new()))
    }

    async fn lookup_validated(
        &self,
        name: &str,
        kind: RecordKind,
    ) -> Result<(Vec<String>, Status), DnsError> {
        if self.silent.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        let status = self
            .validation
            .lock()
            .unwrap()
            .get(&Self::key(name, kind))
            .cloned();
        match status {
            None => Err(DnsError::Unvalidated),
            Some(Err(error)) => Err(error),
            Some(Ok(status)) => Ok((self.lookup(name, kind).await?, status)),
        }
    }
}

struct Env {
    _dir: TempDir,
    mail: Mail,
    router: Router,
    dns: Arc<FakeDns>,
}

struct Reply {
    status: StatusCode,
    content_type: String,
    cookie: Option<String>,
    body: Value,
}

impl Reply {
    fn code(&self) -> &str {
        assert_eq!(
            self.content_type, "application/problem+json",
            "{:?}",
            self.body
        );
        self.body["code"].as_str().unwrap_or("")
    }

    /// `(field, code)` of each validation error.
    fn errors(&self) -> Vec<(String, String)> {
        assert_eq!(
            self.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{:?}",
            self.body
        );
        assert_eq!(self.code(), "request.invalid");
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

fn pair(field: &str, code: &str) -> (String, String) {
    (field.to_owned(), code.to_owned())
}

/// Users: `root` (server_admin), `dana` (domain_admin of example.org),
/// `otto` (domain_admin of other.org) and `ana` (no role).
async fn env() -> Env {
    env_with(|_| {}).await
}

async fn env_with(configure: impl FnOnce(&mut rp_http::Config)) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs));
    mail.create_domain("example.org").await.unwrap();
    mail.create_domain("other.org").await.unwrap();
    for (address, grants) in [
        ("root@example.org", vec![Grant::server_admin()]),
        ("dana@example.org", vec![Grant::domain_admin("example.org")]),
        ("otto@other.org", vec![Grant::domain_admin("other.org")]),
        ("ana@example.org", vec![]),
    ] {
        let name = address.split('@').next().unwrap();
        mail.add_user(NewUser {
            address: address.into(),
            display_name: name.into(),
            password: test_password().into(),
            quota_bytes: None,
            grants,
            directory: None,
        })
        .await
        .unwrap();
    }
    let mut config = rp_http::Config::new();
    config.allow_insecure_http = true;
    config.hostname = HOST.into();
    let dns = Arc::new(FakeDns::default());
    config.admin_dns = Some(dns.clone());
    configure(&mut config);
    let router = rp_http::router(mail.clone(), &config).unwrap();
    Env {
        _dir: dir,
        mail,
        router,
        dns,
    }
}

impl Env {
    async fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        cookie: Option<&str>,
    ) -> Reply {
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
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        let body = body.map(|b| Body::from(b.to_string())).unwrap_or_default();
        let mut request = request.body(body).unwrap();
        request
            .extensions_mut()
            .insert(rp_http::Peer("192.0.2.1:50000".parse().unwrap()));
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .map(|v| v.to_str().unwrap().to_owned())
        };
        let content_type = header("content-type").unwrap_or_default();
        let cookie = header("set-cookie").map(|c| c.split(';').next().unwrap().to_owned());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        Reply {
            status,
            content_type,
            cookie,
            body,
        }
    }

    async fn get(&self, path: &str, cookie: &str) -> Reply {
        self.send("GET", path, None, Some(cookie)).await
    }

    async fn post(&self, path: &str, body: Value, cookie: &str) -> Reply {
        self.send("POST", path, Some(body), Some(cookie)).await
    }

    async fn patch(&self, path: &str, body: Value, cookie: &str) -> Reply {
        self.send("PATCH", path, Some(body), Some(cookie)).await
    }

    async fn delete(&self, path: &str, cookie: &str) -> Reply {
        self.send("DELETE", path, None, Some(cookie)).await
    }

    async fn try_login(&self, username: &str, password: &str) -> Reply {
        let body = json!({"username": username, "password": password});
        self.send("POST", "/api/auth/login", Some(body), None).await
    }

    async fn login(&self, local: &str) -> String {
        let address = if local == "otto" {
            "otto@other.org".to_owned()
        } else {
            format!("{local}@example.org")
        };
        let reply = self.try_login(&address, test_password()).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        reply.cookie.unwrap()
    }

    async fn id_of(&self, address: &str) -> String {
        self.mail
            .lookup_recipient(address)
            .await
            .unwrap()
            .unwrap()
            .id
            .to_string()
    }
}

fn user_body(address: &str) -> Value {
    json!({"address": address, "displayName": "New", "password": test_password()})
}

#[tokio::test(flavor = "multi_thread")]
async fn openapi_document_is_served_and_complete() {
    let env = env().await;
    let reply = env.send("GET", "/api/admin/openapi.json", None, None).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.content_type, "application/json");
    let doc = &reply.body;
    assert!(doc["openapi"].as_str().unwrap().starts_with("3.1"));
    let paths = doc["paths"].as_object().unwrap();
    for (path, methods) in [
        ("/api/admin/me", &["get"][..]),
        ("/api/admin/overview", &["get"]),
        ("/api/admin/domains", &["get", "post"]),
        ("/api/admin/domains/{name}", &["get", "delete"]),
        ("/api/admin/domains/{name}/dns", &["get"]),
        ("/api/admin/domains/{name}/dns/check", &["get"]),
        ("/api/admin/domains/{name}/dkim", &["get", "post"]),
        (
            "/api/admin/domains/{name}/dkim/{selector}/activate",
            &["post"],
        ),
        ("/api/admin/domains/{name}/dkim/{selector}", &["delete"]),
        ("/api/admin/users", &["get", "post"]),
        ("/api/admin/users/{id}", &["get", "patch", "delete"]),
        ("/api/admin/aliases", &["get", "post"]),
        ("/api/admin/aliases/{address}", &["delete"]),
        ("/api/admin/openapi.json", &["get"]),
    ] {
        for method in methods {
            let operation = &paths[path][method];
            assert!(operation["responses"].is_object(), "{method} {path}");
        }
    }
    let schemas = doc["components"]["schemas"].as_object().unwrap();
    for name in [
        "User",
        "UserList",
        "Domain",
        "DomainList",
        "DnsRecord",
        "DnsRecordCheck",
        "DnsCheck",
        "DkimKey",
        "CreateDkimKey",
        "ActivateDkimKey",
        "Alias",
        "AliasList",
        "Me",
        "Overview",
        "CreateUser",
        "UpdateUser",
        "CreateDomain",
        "CreateAlias",
        "GrantDto",
        "Problem",
        "FieldError",
    ] {
        assert!(schemas.contains_key(name), "missing schema {name}");
    }
    // A check is a DnsRecord plus how it stands.
    let check = serde_json::to_string(&schemas["DnsRecordCheck"]).unwrap();
    for field in ["DnsRecord", "status", "found", "detail"] {
        assert!(check.contains(field), "DnsRecordCheck.{field}: {check}");
    }
    let key = &schemas["DkimKey"]["properties"];
    for field in [
        "selector",
        "algorithm",
        "state",
        "createdAt",
        "activatedAt",
        "record",
    ] {
        assert!(key[field].is_object(), "DkimKey.{field}");
    }
    let user = &schemas["User"]["properties"];
    for field in ["id", "address", "displayName", "quotaBytes", "lastLoginAt"] {
        assert!(user[field].is_object(), "User.{field}");
    }
    assert_eq!(
        doc["components"]["securitySchemes"]["session"]["in"],
        "cookie"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn me_and_overview_follow_the_grants() {
    let env = env().await;
    let root = env.login("root").await;
    let me = env.get("/api/admin/me", &root).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["username"], "root@example.org");
    assert_eq!(me.body["displayName"], "root");
    assert_eq!(
        me.body["grants"],
        json!([{"role": "server_admin", "scope": "*"}])
    );
    assert_eq!(me.body["accountId"], env.id_of("root@example.org").await);

    let ana = env
        .mail
        .lookup_recipient("ana@example.org")
        .await
        .unwrap()
        .unwrap();
    env.mail
        .deliver(&ana, Arc::new(b"Subject: hi\r\n\r\nbody\r\n".to_vec()))
        .await
        .unwrap();
    let overview = env.get("/api/admin/overview", &root).await;
    assert_eq!(overview.status, StatusCode::OK);
    let body = &overview.body;
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
    assert!(body["uptimeSeconds"].is_u64());
    assert_eq!(
        (&body["domains"], &body["users"], &body["messages"]),
        (&json!(2), &json!(4), &json!(1))
    );
    assert_eq!(body["storageBytes"], 21);

    let dana = env.login("dana").await;
    let scoped = env.get("/api/admin/overview", &dana).await;
    assert_eq!(
        (&scoped.body["domains"], &scoped.body["users"]),
        (&json!(1), &json!(3))
    );
    let otto = env.login("otto").await;
    let scoped = env.get("/api/admin/overview", &otto).await;
    assert_eq!(
        (&scoped.body["users"], &scoped.body["messages"]),
        (&json!(1), &json!(0))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn authorization_matrix() {
    let env = env().await;
    env.mail.create_domain("empty.org").await.unwrap();
    let ana_id = env.id_of("ana@example.org").await;
    let callers = [
        ("anonymous", None),
        ("ana", Some(env.login("ana").await)),
        ("otto", Some(env.login("otto").await)),
        ("dana", Some(env.login("dana").await)),
        ("root", Some(env.login("root").await)),
    ];
    // Expected status for anonymous, a plain user, a domain admin of
    // another domain, the domain's admin, and a server admin.
    let cases: Vec<(&str, String, Option<Value>, [u16; 5])> = vec![
        (
            "GET",
            "/api/admin/me".into(),
            None,
            [401, 403, 200, 200, 200],
        ),
        (
            "GET",
            "/api/admin/overview".into(),
            None,
            [401, 403, 200, 200, 200],
        ),
        (
            "GET",
            "/api/admin/domains".into(),
            None,
            [401, 403, 403, 403, 200],
        ),
        (
            "POST",
            "/api/admin/domains".into(),
            Some(json!({"name": "{caller}.example"})),
            [401, 403, 403, 403, 201],
        ),
        (
            "GET",
            "/api/admin/domains/example.org".into(),
            None,
            [401, 403, 403, 403, 200],
        ),
        (
            "GET",
            "/api/admin/domains/example.org/dns".into(),
            None,
            [401, 403, 403, 200, 200],
        ),
        (
            "GET",
            "/api/admin/users".into(),
            None,
            [401, 403, 200, 200, 200],
        ),
        (
            "GET",
            "/api/admin/users?domain=example.org".into(),
            None,
            [401, 403, 403, 200, 200],
        ),
        (
            "POST",
            "/api/admin/users".into(),
            Some(user_body("{caller}-new@example.org")),
            [401, 403, 403, 201, 201],
        ),
        (
            "GET",
            format!("/api/admin/users/{ana_id}"),
            None,
            [401, 403, 403, 200, 200],
        ),
        (
            "PATCH",
            format!("/api/admin/users/{ana_id}"),
            Some(json!({"displayName": "Ana {caller}"})),
            [401, 403, 403, 200, 200],
        ),
        (
            "GET",
            "/api/admin/aliases".into(),
            None,
            [401, 403, 200, 200, 200],
        ),
        (
            "GET",
            "/api/admin/aliases?domain=example.org".into(),
            None,
            [401, 403, 403, 200, 200],
        ),
        (
            "POST",
            "/api/admin/aliases".into(),
            Some(json!({"address": "{caller}-alias@example.org", "userId": ana_id})),
            [401, 403, 403, 201, 201],
        ),
        (
            "DELETE",
            "/api/admin/aliases/dana-alias@example.org".into(),
            None,
            [401, 403, 403, 204, 404],
        ),
        (
            "DELETE",
            "/api/admin/domains/empty.org".into(),
            None,
            [401, 403, 403, 403, 204],
        ),
    ];
    for (method, path, body, expected) in &cases {
        for ((name, cookie), want) in callers.iter().zip(expected) {
            let body = body
                .as_ref()
                .map(|b| serde_json::from_str(&b.to_string().replace("{caller}", name)).unwrap());
            let reply = env.send(method, path, body, cookie.as_deref()).await;
            assert_eq!(
                reply.status.as_u16(),
                *want,
                "{name}: {method} {path}: {:?}",
                reply.body
            );
            match reply.status.as_u16() {
                401 => assert_eq!(reply.code(), "auth.required"),
                403 => assert_eq!(reply.code(), "admin.forbidden"),
                _ => {}
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn domain_admins_stay_inside_their_domain_and_power() {
    let env = env().await;
    let dana = env.login("dana").await;
    let root_id = env.id_of("root@example.org").await;
    let otto_id = env.id_of("otto@other.org").await;
    let ana_id = env.id_of("ana@example.org").await;

    // Their list is their domain only.
    let users = env.get("/api/admin/users", &dana).await;
    assert_eq!(users.body["total"], 3);
    assert!(
        users.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|u| u["address"].as_str().unwrap().ends_with("@example.org"))
    );

    // A server admin in their domain is out of reach, but visible.
    assert_eq!(
        env.get(&format!("/api/admin/users/{root_id}"), &dana)
            .await
            .status,
        StatusCode::OK
    );
    let patch = env
        .patch(
            &format!("/api/admin/users/{root_id}"),
            json!({"password": "taken over now"}),
            &dana,
        )
        .await;
    assert_eq!(patch.status, StatusCode::FORBIDDEN);
    let delete = env
        .delete(&format!("/api/admin/users/{root_id}"), &dana)
        .await;
    assert_eq!(delete.status, StatusCode::FORBIDDEN);

    // Grants are for server admins, unless sent back unchanged.
    let grant = json!({"grants": [{"role": "server_admin", "scope": "*"}]});
    let reply = env
        .patch(&format!("/api/admin/users/{ana_id}"), grant, &dana)
        .await;
    assert_eq!(reply.code(), "admin.forbidden");
    let same = env
        .patch(
            &format!("/api/admin/users/{ana_id}"),
            json!({"grants": [], "quotaBytes": 10}),
            &dana,
        )
        .await;
    assert_eq!(same.status, StatusCode::OK);
    assert_eq!(same.body["quotaBytes"], 10);
    let mut body = user_body("eve@example.org");
    body["grants"] = json!([{"role": "domain_admin", "scope": "example.org"}]);
    assert_eq!(
        env.post("/api/admin/users", body, &dana).await.code(),
        "admin.forbidden"
    );

    // Aliases need both the alias's domain and the user.
    let foreign_user = json!({"address": "x@example.org", "userId": otto_id});
    assert_eq!(
        env.post("/api/admin/aliases", foreign_user, &dana)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let foreign_domain = json!({"address": "x@other.org", "userId": ana_id});
    assert_eq!(
        env.post("/api/admin/aliases", foreign_domain, &dana)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let other = env.delete("/api/admin/aliases/otto@other.org", &dana).await;
    assert_eq!(other.status, StatusCode::FORBIDDEN);
    assert_eq!(
        env.get(&format!("/api/admin/users/{otto_id}"), &dana)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.get("/api/admin/domains/other.org/dns", &dana)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn validation_errors_carry_field_codes() {
    let env = env().await;
    let root = env.login("root").await;

    let bad = env
        .post("/api/admin/domains", json!({"name": "not a domain"}), &root)
        .await;
    assert_eq!(bad.errors(), [pair("name", "domain.invalid")]);
    let taken = env
        .post("/api/admin/domains", json!({"name": "Example.ORG"}), &root)
        .await;
    assert_eq!(taken.errors(), [pair("name", "domain.taken")]);
    let missing = env.post("/api/admin/domains", json!({}), &root).await;
    assert_eq!(missing.errors(), [pair("name", "value.required")]);
    let created = env
        .post("/api/admin/domains", json!({"name": "New.Example"}), &root)
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    assert_eq!(
        (
            &created.body["name"],
            &created.body["users"],
            &created.body["aliases"]
        ),
        (&json!("new.example"), &json!(0), &json!(0))
    );
    assert!(created.body["createdAt"].as_str().unwrap().ends_with('Z'));

    for (body, expected) in [
        (
            user_body("ana@example.org"),
            vec![pair("address", "address.taken")],
        ),
        (
            user_body("ANA@example.org"),
            vec![pair("address", "address.taken")],
        ),
        (
            user_body("not-an-address"),
            vec![pair("address", "address.invalid")],
        ),
        (
            user_body("eve@nowhere.org"),
            vec![pair("address", "domain.unknown")],
        ),
        (
            json!({"address": "eve@example.org", "displayName": "Eve", "password": "short"}),
            vec![pair("password", "password.weak")],
        ),
        (
            json!({"address": "eve@example.org", "password": test_password()}),
            vec![pair("displayName", "value.required")],
        ),
        (
            json!({"address": "eve@example.org", "displayName": "Eve", "password": test_password(),
                   "quotaBytes": -1}),
            vec![pair("quotaBytes", "value.invalid")],
        ),
        (
            json!({"address": "eve@example.org", "displayName": "Eve", "password": test_password(),
                   "grants": [{"role": "root", "scope": "*"}]}),
            vec![pair("grants", "grant.invalid")],
        ),
        (
            json!({"address": "eve@example.org", "displayName": "Eve", "password": test_password(),
                   "grants": [{"role": "domain_admin", "scope": "nowhere.org"}]}),
            vec![pair("grants", "domain.unknown")],
        ),
        (
            json!({"address": "bad", "displayName": "", "password": "x"}),
            vec![
                pair("address", "address.invalid"),
                pair("displayName", "value.required"),
                pair("password", "password.weak"),
            ],
        ),
    ] {
        let reply = env.post("/api/admin/users", body.clone(), &root).await;
        assert_eq!(reply.errors(), expected, "{body}");
    }

    let ana_id = env.id_of("ana@example.org").await;
    for (body, expected) in [
        (
            json!({"address": "ana@example.org", "userId": ana_id}),
            pair("address", "address.taken"),
        ),
        (
            json!({"address": "nope", "userId": ana_id}),
            pair("address", "address.invalid"),
        ),
        (
            json!({"address": "x@nowhere.org", "userId": ana_id}),
            pair("address", "domain.unknown"),
        ),
        (
            json!({"address": "x@example.org", "userId": "123"}),
            pair("userId", "user.unknown"),
        ),
        (
            json!({"address": "x@example.org", "userId": "0193b9f2-7c1e-7d4a-9a51-3f0c2a1b4c5d"}),
            pair("userId", "user.unknown"),
        ),
    ] {
        let reply = env.post("/api/admin/aliases", body.clone(), &root).await;
        assert_eq!(reply.errors(), [expected], "{body}");
    }

    let weak = env
        .patch(
            &format!("/api/admin/users/{ana_id}"),
            json!({"password": "short"}),
            &root,
        )
        .await;
    assert_eq!(weak.errors(), [pair("password", "password.weak")]);
    let wrong_type = env
        .patch(
            &format!("/api/admin/users/{ana_id}"),
            json!({"disabled": "yes"}),
            &root,
        )
        .await;
    assert_eq!(wrong_type.errors(), [pair("disabled", "value.invalid")]);

    // Not JSON at all is a 400, like the rest of the web API.
    let reply = env
        .send("POST", "/api/admin/domains", None, Some(&root))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.code(), "request.invalid");

    let limit = env.get("/api/admin/users?limit=0", &root).await;
    assert_eq!(limit.errors(), [pair("limit", "value.invalid")]);
    let cursor = env.get("/api/admin/users?cursor=***", &root).await;
    assert_eq!(cursor.errors(), [pair("cursor", "value.invalid")]);

    for path in [
        "/api/admin/users/not-an-id",
        "/api/admin/users/0193b9f2-7c1e-7d4a-9a51-3f0c2a1b4c5d",
        "/api/admin/domains/nowhere.org",
    ] {
        let reply = env.get(path, &root).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(reply.code(), "not_found");
    }
    let put = env
        .send("PUT", "/api/admin/domains", Some(json!({})), Some(&root))
        .await;
    assert_eq!(put.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(put.code(), "request.invalid");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_last_server_admin_is_protected() {
    let env = env().await;
    let root = env.login("root").await;
    let root_id = env.id_of("root@example.org").await;
    let dana_id = env.id_of("dana@example.org").await;
    let path = format!("/api/admin/users/{root_id}");

    for body in [
        json!({"grants": []}),
        json!({"disabled": true}),
        json!({"grants": [{"role": "domain_admin", "scope": "example.org"}]}),
    ] {
        let reply = env.patch(&path, body, &root).await;
        assert_eq!(reply.status, StatusCode::CONFLICT);
        assert_eq!(reply.code(), "admin.last_server_admin");
    }
    let reply = env.delete(&path, &root).await;
    assert_eq!(reply.code(), "admin.last_server_admin");
    // Adding to one's own grants is fine.
    let more = json!({"grants": [{"role": "server_admin", "scope": "*"}, {"role": "domain_admin", "scope": "other.org"}]});
    let reply = env.patch(&path, more, &root).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["grants"].as_array().unwrap().len(), 2);

    // With a second server admin, that one can remove the first.
    let promote = json!({"grants": [{"role": "server_admin", "scope": "*"}]});
    let reply = env
        .patch(&format!("/api/admin/users/{dana_id}"), promote, &root)
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    let dana = env.login("dana").await;
    let reply = env.patch(&path, json!({"grants": []}), &dana).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    let me = env.get("/api/admin/me", &root).await;
    assert_eq!(me.code(), "admin.forbidden");
    let own = env
        .patch(
            &format!("/api/admin/users/{dana_id}"),
            json!({"grants": []}),
            &dana,
        )
        .await;
    assert_eq!(own.code(), "admin.last_server_admin");
}

#[tokio::test(flavor = "multi_thread")]
async fn disabled_users_cannot_log_in_and_lose_their_sessions() {
    let env = env().await;
    let root = env.login("root").await;
    let ana = env.login("ana").await;
    let ana_id = env.id_of("ana@example.org").await;
    let path = format!("/api/admin/users/{ana_id}");

    let user = env.get(&path, &root).await;
    assert!(user.body["lastLoginAt"].as_str().unwrap().ends_with('Z'));
    assert_eq!(user.body["disabled"], false);

    let reply = env.patch(&path, json!({"disabled": true}), &root).await;
    assert_eq!(reply.body["disabled"], true);
    let me = env.send("GET", "/api/auth/me", None, Some(&ana)).await;
    assert_eq!(me.code(), "auth.required");
    let login = env.try_login("ana@example.org", test_password()).await;
    assert_eq!(login.status, StatusCode::UNAUTHORIZED);
    assert_eq!(login.code(), "auth.invalid_credentials");

    let reply = env.patch(&path, json!({"disabled": false}), &root).await;
    assert_eq!(reply.body["disabled"], false);
    env.login("ana").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn password_changes_end_other_sessions() {
    let env = env().await;
    let root = env.login("root").await;
    let root_elsewhere = env.login("root").await;
    let ana = env.login("ana").await;
    let ana_id = env.id_of("ana@example.org").await;
    let root_id = env.id_of("root@example.org").await;

    let new = rp_core::AccountId::generate().to_string();
    let reply = env
        .patch(
            &format!("/api/admin/users/{ana_id}"),
            json!({"password": new.clone()}),
            &root,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        env.send("GET", "/api/auth/me", None, Some(&ana))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        env.try_login("ana@example.org", test_password())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        env.try_login("ana@example.org", &new).await.status,
        StatusCode::OK
    );

    // Changing one's own password keeps the session that did it.
    let reply = env
        .patch(
            &format!("/api/admin/users/{root_id}"),
            json!({"password": new, "displayName": "Root"}),
            &root,
        )
        .await;
    assert_eq!(reply.body["displayName"], "Root");
    assert_eq!(env.get("/api/admin/me", &root).await.status, StatusCode::OK);
    assert_eq!(
        env.get("/api/admin/me", &root_elsewhere).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_a_user_removes_mail_aliases_and_sessions() {
    let env = env().await;
    let root = env.login("root").await;
    let ana = env.login("ana").await;
    let ana_id = env.id_of("ana@example.org").await;
    let account = env
        .mail
        .lookup_recipient("ana@example.org")
        .await
        .unwrap()
        .unwrap();
    env.mail
        .deliver(&account, Arc::new(b"Subject: hi\r\n\r\nbody\r\n".to_vec()))
        .await
        .unwrap();
    let alias = json!({"address": "sales@example.org", "userId": ana_id});
    let reply = env.post("/api/admin/aliases", alias, &root).await;
    assert_eq!(reply.status, StatusCode::CREATED);
    assert_eq!(
        reply.body,
        json!({"address": "sales@example.org", "userId": ana_id, "userAddress": "ana@example.org"})
    );
    let user = env.get(&format!("/api/admin/users/{ana_id}"), &root).await;
    assert_eq!(user.body["aliases"], json!(["sales@example.org"]));
    assert_eq!(user.body["usedBytes"], 21);
    let before = env.get("/api/admin/overview", &root).await;
    assert_eq!(before.body["messages"], 1);

    let reply = env
        .delete(&format!("/api/admin/users/{ana_id}"), &root)
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert_eq!(
        env.get(&format!("/api/admin/users/{ana_id}"), &root)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    for address in ["ana@example.org", "sales@example.org"] {
        assert!(env.mail.lookup_recipient(address).await.unwrap().is_none());
    }
    let after = env.get("/api/admin/overview", &root).await;
    assert_eq!(
        (&after.body["messages"], &after.body["users"]),
        (&json!(0), &json!(3))
    );
    assert_eq!(
        env.send("GET", "/api/auth/me", None, Some(&ana))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let domain = env.get("/api/admin/domains/example.org", &root).await;
    assert_eq!(
        (&domain.body["users"], &domain.body["aliases"]),
        (&json!(2), &json!(0))
    );
    assert_eq!(
        env.delete(&format!("/api/admin/users/{ana_id}"), &root)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn lists_paginate_and_search() {
    let env = env().await;
    let root = env.login("root").await;
    for local in ["u1", "u2", "u3", "u4", "u5", "u6"] {
        let mut body = user_body(&format!("{local}@example.org"));
        body["displayName"] = json!(format!("Zed {local}"));
        assert_eq!(
            env.post("/api/admin/users", body, &root).await.status,
            StatusCode::CREATED
        );
    }

    let mut addresses = Vec::new();
    let mut path = "/api/admin/users?domain=example.org&limit=4".to_owned();
    let mut pages = 0;
    loop {
        let page = env.get(&path, &root).await;
        assert_eq!(page.status, StatusCode::OK);
        assert_eq!(page.body["total"], 9);
        pages += 1;
        for item in page.body["items"].as_array().unwrap() {
            addresses.push(item["address"].as_str().unwrap().to_owned());
        }
        match page.body["nextCursor"].as_str() {
            Some(cursor) => {
                path = format!("/api/admin/users?domain=example.org&limit=4&cursor={cursor}")
            }
            None => break,
        }
    }
    assert_eq!(pages, 3);
    let mut sorted = addresses.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(addresses, sorted);
    assert_eq!(addresses.len(), 9);

    let search = env.get("/api/admin/users?q=ZED%20U", &root).await;
    assert_eq!(search.body["total"], 6);
    let search = env.get("/api/admin/users?q=OTTO", &root).await;
    assert_eq!(search.body["items"][0]["address"], "otto@other.org");
    let none = env.get("/api/admin/users?q=nobody-at-all", &root).await;
    assert_eq!(
        (&none.body["total"], &none.body["nextCursor"]),
        (&json!(0), &Value::Null)
    );

    let ana_id = env.id_of("ana@example.org").await;
    for local in ["a1", "a2", "a3"] {
        let body = json!({"address": format!("{local}@other.org"), "userId": ana_id});
        assert_eq!(
            env.post("/api/admin/aliases", body, &root).await.status,
            StatusCode::CREATED
        );
    }
    let page = env.get("/api/admin/aliases?limit=2", &root).await;
    assert_eq!(page.body["total"], 3);
    assert_eq!(page.body["items"].as_array().unwrap().len(), 2);
    let cursor = page.body["nextCursor"].as_str().unwrap();
    let rest = env
        .get(
            &format!("/api/admin/aliases?limit=2&cursor={cursor}"),
            &root,
        )
        .await;
    assert_eq!(rest.body["items"][0]["address"], "a3@other.org");
    assert_eq!(rest.body["nextCursor"], Value::Null);
    let filtered = env
        .get("/api/admin/aliases?domain=example.org", &root)
        .await;
    assert_eq!(filtered.body["total"], 0);
    let otto = env.login("otto").await;
    // Aliases in other.org belong to its admin's list, whoever they point at.
    let scoped = env.get("/api/admin/aliases?q=A2", &otto).await;
    assert_eq!(scoped.body["items"][0]["userAddress"], "ana@example.org");

    let domains = env.get("/api/admin/domains?q=OTHER", &root).await;
    assert_eq!(domains.body["total"], 1);
    assert_eq!(domains.body["items"][0]["aliases"], 3);
    assert_eq!(domains.body["items"][0]["users"], 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn domains_and_aliases_keep_their_invariants() {
    let env = env().await;
    let root = env.login("root").await;
    let busy = env.delete("/api/admin/domains/other.org", &root).await;
    assert_eq!(busy.status, StatusCode::CONFLICT);
    assert_eq!(busy.code(), "domain.not_empty");
    let primary = env
        .delete("/api/admin/aliases/ana@example.org", &root)
        .await;
    assert_eq!(primary.status, StatusCode::CONFLICT);
    assert_eq!(primary.code(), "alias.primary");
    let unknown = env
        .delete("/api/admin/aliases/nobody@example.org", &root)
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);

    let otto_id = env.id_of("otto@other.org").await;
    assert_eq!(
        env.delete(&format!("/api/admin/users/{otto_id}"), &root)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        env.delete("/api/admin/domains/OTHER.org", &root)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        env.get("/api/admin/domains/other.org", &root).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        env.delete("/api/admin/domains/other.org", &root)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_records_use_the_hostname() {
    let env = env().await;
    let dana = env.login("dana").await;
    let reply = env.get("/api/admin/domains/example.org/dns", &dana).await;
    assert_eq!(reply.status, StatusCode::OK);
    let records = reply.body.as_array().unwrap();
    assert_eq!(
        records[0],
        json!({"type": "MX", "name": "example.org.", "value": format!("10 {HOST}."),
               "purpose": "mx", "required": true})
    );
    let purposes: Vec<_> = records
        .iter()
        .map(|r| r["purpose"].as_str().unwrap())
        .collect();
    assert_eq!(
        purposes,
        [
            "mx",
            "spf",
            "dmarc",
            "autoconfig",
            "autoconfig",
            "srv",
            "srv",
            "srv",
            "dkim",
            "dkim",
            "dnssec"
        ]
    );
    let dkim = &records[8];
    let name = dkim["name"].as_str().unwrap();
    assert!(
        name.starts_with("rsa-") && name.ends_with("._domainkey.example.org."),
        "{name}"
    );
    assert!(
        dkim["value"]
            .as_str()
            .unwrap()
            .starts_with("v=DKIM1; k=rsa; p=")
    );
    assert_eq!(dkim["required"], true);
    assert_eq!(records[9]["required"], false);
    assert_eq!(
        records[10],
        json!({"type": "DS", "name": "example.org.", "value": "", "purpose": "dnssec",
               "required": false})
    );
    let srv: Vec<_> = records
        .iter()
        .filter(|r| r["type"] == "SRV")
        .map(|r| {
            format!(
                "{} {}",
                r["name"].as_str().unwrap(),
                r["value"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(
        srv,
        [
            format!("_submissions._tcp.example.org. 0 1 465 {HOST}."),
            format!("_imaps._tcp.example.org. 0 1 993 {HOST}."),
            format!("_autodiscover._tcp.example.org. 0 1 443 {HOST}."),
        ]
    );
    let root = env.login("root").await;
    let missing = env.get("/api/admin/domains/nowhere.org/dns", &root).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

// DNS check and DKIM keys.

const CHECK: &str = "/api/admin/domains/example.org/dns/check";
const DKIM: &str = "/api/admin/domains/example.org/dkim";
const HOST_V4: &str = "192.0.2.25";
const HOST_V6: &str = "2001:db8::25";
const HOST_V4_PTR: &str = "25.2.0.192.in-addr.arpa.";
const HOST_V6_PTR: &str =
    "5.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.";

/// `(status, detail)` of a check entry.
fn standing(entry: &Value) -> (&str, Option<&str>) {
    (entry["status"].as_str().unwrap(), entry["detail"].as_str())
}

fn found(entry: &Value) -> Vec<&str> {
    let found = entry["found"].as_array().unwrap();
    found.iter().map(|f| f.as_str().unwrap()).collect()
}

impl Env {
    /// The check of example.org, as root.
    async fn check(&self, cookie: &str) -> Value {
        let reply = self.get(CHECK, cookie).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        reply.body
    }

    /// The first entry of `list` (`records` or `server`) with `purpose`.
    async fn checked(&self, cookie: &str, list: &str, purpose: &str) -> Value {
        let check = self.check(cookie).await;
        let entries = check[list].as_array().unwrap();
        let entry = entries.iter().find(|e| e["purpose"] == purpose);
        entry
            .unwrap_or_else(|| panic!("no {purpose} in {list}: {check}"))
            .clone()
    }

    /// Publishes TXT `records` at `name` and returns how `purpose` stands.
    async fn txt_standing(
        &self,
        cookie: &str,
        name: &str,
        purpose: &str,
        records: &[&str],
    ) -> (String, Option<String>) {
        self.dns.set(name, RecordKind::Txt, records);
        let entry = self.checked(cookie, "records", purpose).await;
        assert_eq!(found(&entry), records, "{purpose}");
        let (status, detail) = standing(&entry);
        (status.to_owned(), detail.map(str::to_owned))
    }

    /// Everything example.org and the server should publish, published.
    async fn publish_everything(&self, cookie: &str) {
        let host = format!("{HOST}.");
        let dns = &self.dns;
        dns.set(HOST, RecordKind::A, &[HOST_V4]);
        dns.set(HOST, RecordKind::Aaaa, &[HOST_V6]);
        dns.set(HOST_V4_PTR, RecordKind::Ptr, &[&host]);
        dns.set(HOST_V6_PTR, RecordKind::Ptr, &[&host]);
        dns.validate("example.org.", RecordKind::Mx, Ok(Status::Secure));
        dns.validate(HOST, RecordKind::A, Ok(Status::Secure));
        let records = self.get("/api/admin/domains/example.org/dns", cookie).await;
        for record in records.body.as_array().unwrap() {
            let kind = match record["type"].as_str().unwrap() {
                // Comes from the zone's signer, not from us.
                "DS" => continue,
                "MX" => RecordKind::Mx,
                "TXT" => RecordKind::Txt,
                "CNAME" => RecordKind::Cname,
                "SRV" => RecordKind::Srv,
                other => panic!("unexpected record type {other}"),
            };
            let name = record["name"].as_str().unwrap();
            dns.set(name, kind, &[record["value"].as_str().unwrap()]);
        }
    }
}

fn pair_of(status: &str, detail: Option<&str>) -> (String, Option<String>) {
    (status.to_owned(), detail.map(str::to_owned))
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_check_is_all_ok_when_everything_is_published() {
    let env = env().await;
    let root = env.login("root").await;
    env.publish_everything(&root).await;

    let wanted = env.get("/api/admin/domains/example.org/dns", &root).await;
    let wanted = wanted.body.as_array().unwrap();
    let check = env.check(&root).await;
    let checked_at = check["checkedAt"].as_str().unwrap();
    assert!(
        checked_at.starts_with("20") && checked_at.ends_with('Z'),
        "{checked_at}"
    );

    // The same records in the same order, each with its standing.
    let records = check["records"].as_array().unwrap();
    assert_eq!(records.len(), wanted.len());
    for (record, wanted) in records.iter().zip(wanted) {
        for field in ["type", "name", "value", "purpose", "required"] {
            assert_eq!(record[field], wanted[field], "{field} of {record}");
        }
        assert_eq!(standing(record), ("ok", None), "{record}");
        if record["purpose"] == "dnssec" {
            assert_eq!(found(record), ["secure"]);
        } else {
            assert_eq!(found(record), [wanted["value"].as_str().unwrap()]);
        }
        assert_eq!(record.as_object().unwrap().len(), 8, "{record}");
        assert!(record["detail"].is_null());
    }

    let host = format!("{HOST}.");
    assert_eq!(
        check["server"],
        json!([
            {"type": "A", "name": host, "value": "", "purpose": "host", "required": true,
             "status": "ok", "found": [HOST_V4], "detail": null},
            {"type": "AAAA", "name": host, "value": "", "purpose": "host", "required": true,
             "status": "ok", "found": [HOST_V6], "detail": null},
            {"type": "PTR", "name": HOST_V4_PTR, "value": host, "purpose": "ptr",
             "required": true, "status": "ok", "found": [host], "detail": null},
            {"type": "PTR", "name": HOST_V6_PTR, "value": host, "purpose": "ptr",
             "required": true, "status": "ok", "found": [host], "detail": null},
            {"type": "DS", "name": host, "value": "", "purpose": "dnssec",
             "required": false, "status": "ok", "found": ["secure"], "detail": null},
        ])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_check_with_nothing_published_reports_everything_missing() {
    let env = env().await;
    let root = env.login("root").await;
    let check = env.check(&root).await;
    let records = check["records"].as_array().unwrap();
    assert_eq!(records.len(), 11);
    for record in &records[..10] {
        assert_eq!(standing(record), ("missing", None), "{record}");
        assert!(found(record).is_empty());
    }
    // This fake resolver cannot validate.
    assert_eq!(
        standing(&records[10]),
        ("error", Some("dnssec.unavailable"))
    );
    // Without an address there is nothing to resolve back.
    assert_eq!(
        check["server"],
        json!([{"type": "A", "name": format!("{HOST}."), "value": "", "purpose": "host",
                "required": true, "status": "missing", "found": [], "detail": null},
               {"type": "DS", "name": format!("{HOST}."), "value": "", "purpose": "dnssec",
                "required": false, "status": "error", "found": [],
                "detail": "dnssec.unavailable"}])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_check_judges_mx() {
    let env = env().await;
    let root = env.login("root").await;
    for (records, status, detail) in [
        (&["10 mail.example.net."][..], "ok", None),
        (&["5 MAIL.Example.NET"], "ok", None),
        (
            &["10 mail.example.net.", "20 backup.example.com."],
            "ok",
            None,
        ),
        (&["10 mx.example.com."], "mismatch", Some("mx.other_host")),
        (
            &["20 mail.example.net.", "10 mx.example.com."],
            "warning",
            Some("mx.not_first"),
        ),
        (&[], "missing", None),
    ] {
        env.dns.set("example.org", RecordKind::Mx, records);
        let entry = env.checked(&root, "records", "mx").await;
        assert_eq!(standing(&entry), (status, detail), "{records:?}");
        assert_eq!(found(&entry), records);
    }
    for (error, detail) in [
        (DnsError::Timeout, "dns.timeout"),
        (DnsError::Failed, "dns.failed"),
    ] {
        env.dns.fail("example.org", RecordKind::Mx, error);
        let check = env.check(&root).await;
        let entry = &check["records"][0];
        assert_eq!(standing(entry), ("error", Some(detail)));
        assert!(found(entry).is_empty());
        // One failed lookup does not touch the others.
        assert_eq!(standing(&check["records"][2]), ("missing", None));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_check_judges_spf() {
    let env = env().await;
    let root = env.login("root").await;
    env.dns.set(HOST, RecordKind::A, &[HOST_V4]);
    env.dns.set(HOST, RecordKind::Aaaa, &[HOST_V6]);
    for (records, status, detail) in [
        (&["v=spf1 mx -all"][..], "ok", None),
        (&["v=spf1 a:mail.example.net -all"], "ok", None),
        (&["v=spf1 ip4:192.0.2.0/24 -all"], "ok", None),
        (&["v=spf1 ip6:2001:db8::25 -all"], "ok", None),
        (
            &["v=spf1 mx -all", "v=spf1 a:mail.example.net -all"],
            "mismatch",
            Some("spf.multiple"),
        ),
        (&["v=spf1 -all"], "mismatch", Some("spf.not_authorized")),
        (
            &["v=spf1 ip4:198.51.100.7 a:other.example.com -all"],
            "mismatch",
            Some("spf.not_authorized"),
        ),
        (&["v=spf1 mx ~all"], "warning", Some("spf.soft_fail")),
        (&["v=spf1 mx ?all"], "warning", Some("spf.neutral")),
        (&["v=spf1 mx"], "warning", Some("spf.neutral")),
        (&["v=spf1 mx +all"], "warning", Some("spf.pass_all")),
        (
            &["v=spf1 include:_spf.example.com -all"],
            "warning",
            Some("spf.unverified_include"),
        ),
        (
            &["v=spf1 redirect=_spf.example.com"],
            "warning",
            Some("spf.unverified_include"),
        ),
    ] {
        let got = env.txt_standing(&root, "example.org", "spf", records).await;
        assert_eq!(got, pair_of(status, detail), "{records:?}");
    }

    // Other TXT records at the apex are not SPF: without a `v=spf1` one the
    // record is missing, and next to one they are left out of `found`.
    let verification = "google-site-verification=abc";
    env.dns.set("example.org", RecordKind::Txt, &[verification]);
    let entry = env.checked(&root, "records", "spf").await;
    assert_eq!(standing(&entry), ("missing", None));
    assert!(found(&entry).is_empty());
    env.dns.set(
        "example.org",
        RecordKind::Txt,
        &[verification, "v=spf1 mx -all"],
    );
    let entry = env.checked(&root, "records", "spf").await;
    assert_eq!(standing(&entry), ("ok", None));
    assert_eq!(found(&entry), ["v=spf1 mx -all"]);

    // An `ip4:` only counts while DNS says the hostname has that address.
    env.dns.set(HOST, RecordKind::A, &["198.51.100.99"]);
    let got = env
        .txt_standing(
            &root,
            "example.org",
            "spf",
            &["v=spf1 ip4:192.0.2.0/24 -all"],
        )
        .await;
    assert_eq!(got, pair_of("mismatch", Some("spf.not_authorized")));

    env.dns
        .fail("example.org", RecordKind::Txt, DnsError::Timeout);
    let entry = env.checked(&root, "records", "spf").await;
    assert_eq!(standing(&entry), ("error", Some("dns.timeout")));
    env.dns
        .fail("example.org", RecordKind::Txt, DnsError::Failed);
    let entry = env.checked(&root, "records", "spf").await;
    assert_eq!(standing(&entry), ("error", Some("dns.failed")));
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_check_judges_dmarc() {
    let env = env().await;
    let root = env.login("root").await;
    let name = "_dmarc.example.org";
    for (records, status, detail) in [
        (
            &["v=DMARC1; p=quarantine; rua=mailto:postmaster@example.org"][..],
            "ok",
            None,
        ),
        (
            &["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
            "ok",
            None,
        ),
        (
            &["v=DMARC1; p=none; rua=mailto:postmaster@example.org"],
            "warning",
            Some("dmarc.policy_none"),
        ),
        (&["v=DMARC1; p=none"], "warning", Some("dmarc.policy_none")),
        (&["v=DMARC1; p=reject"], "warning", Some("dmarc.no_reports")),
        (
            &["v=DMARC1; p=reject", "v=DMARC1; p=none"],
            "mismatch",
            Some("dmarc.multiple"),
        ),
        (
            &["v=DMARC1; p=sometimes"],
            "mismatch",
            Some("dmarc.invalid"),
        ),
        (&["v=DMARC1"], "mismatch", Some("dmarc.invalid")),
        (&["p=reject"], "mismatch", Some("dmarc.invalid")),
        (&[], "missing", None),
    ] {
        let standing = env.txt_standing(&root, name, "dmarc", records).await;
        assert_eq!(standing, pair_of(status, detail), "{records:?}");
    }
    for (error, detail) in [
        (DnsError::Timeout, "dns.timeout"),
        (DnsError::Failed, "dns.failed"),
    ] {
        env.dns.fail(name, RecordKind::Txt, error);
        let entry = env.checked(&root, "records", "dmarc").await;
        assert_eq!(standing(&entry), ("error", Some(detail)));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_check_judges_dkim() {
    let env = env().await;
    let root = env.login("root").await;
    let entry = env.checked(&root, "records", "dkim").await;
    assert_eq!(standing(&entry), ("missing", None));
    assert_eq!(entry["required"], true);
    let name = entry["name"].as_str().unwrap().to_owned();
    let value = entry["value"].as_str().unwrap().to_owned();
    let public = value.split("p=").nth(1).unwrap();
    // As a DNS tool folds a long key, with tags of its own.
    let (head, tail) = public.split_at(40);
    let folded = format!("k=rsa; t=s; p={head} {tail};");

    for (records, status, detail) in [
        (&[value.as_str()][..], "ok", None),
        (&[folded.as_str()], "ok", None),
        (
            &["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"],
            "mismatch",
            Some("dkim.other_key"),
        ),
        (&["v=DKIM1; k=rsa"], "mismatch", Some("dkim.other_key")),
        (&["v=DKIM1; k=rsa; p="], "mismatch", Some("dkim.revoked")),
        (&[], "missing", None),
    ] {
        let standing = env.txt_standing(&root, &name, "dkim", records).await;
        assert_eq!(standing, pair_of(status, detail), "{records:?}");
    }
    for (error, detail) in [
        (DnsError::Timeout, "dns.timeout"),
        (DnsError::Failed, "dns.failed"),
    ] {
        env.dns.fail(&name, RecordKind::Txt, error);
        let entry = env.checked(&root, "records", "dkim").await;
        assert_eq!(standing(&entry), ("error", Some(detail)));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_check_judges_autoconfig_and_srv() {
    let env = env().await;
    let root = env.login("root").await;
    for (purpose, name, kind, exact, loose, wrong) in [
        (
            "autoconfig",
            "autoconfig.example.org",
            RecordKind::Cname,
            "mail.example.net.",
            "MAIL.example.net",
            "elsewhere.example.com.",
        ),
        (
            "srv",
            "_submissions._tcp.example.org",
            RecordKind::Srv,
            "0 1 465 mail.example.net.",
            "0 1 465 Mail.Example.Net",
            "0 1 587 mail.example.net.",
        ),
    ] {
        for (records, status) in [
            (&[exact][..], "ok"),
            (&[loose], "ok"),
            (&[wrong], "mismatch"),
            (&[], "missing"),
        ] {
            env.dns.set(name, kind, records);
            let entry = env.checked(&root, "records", purpose).await;
            assert_eq!(standing(&entry), (status, None), "{purpose} {records:?}");
            assert_eq!(found(&entry), records);
        }
        for (error, detail) in [
            (DnsError::Timeout, "dns.timeout"),
            (DnsError::Failed, "dns.failed"),
        ] {
            env.dns.fail(name, kind, error);
            let entry = env.checked(&root, "records", purpose).await;
            assert_eq!(standing(&entry), ("error", Some(detail)), "{purpose}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_check_judges_the_servers_own_name() {
    let env = env().await;
    let root = env.login("root").await;
    let host = format!("{HOST}.");
    // DNSSEC has a test of its own.
    let server = |check: &Value| -> Vec<(String, String, String, Option<String>, bool)> {
        let entries = check["server"].as_array().unwrap();
        entries
            .iter()
            .filter(|e| e["purpose"] != "dnssec")
            .map(|e| {
                let (status, detail) = standing(e);
                (
                    e["purpose"].as_str().unwrap().to_owned(),
                    e["type"].as_str().unwrap().to_owned(),
                    status.to_owned(),
                    detail.map(str::to_owned),
                    e["required"].as_bool().unwrap(),
                )
            })
            .collect()
    };
    let row = |purpose: &str, kind: &str, status: &str, detail: Option<&str>, required: bool| {
        (
            purpose.to_owned(),
            kind.to_owned(),
            status.to_owned(),
            detail.map(str::to_owned),
            required,
        )
    };

    // Only IPv4, and nothing resolves back yet.
    env.dns.set(HOST, RecordKind::A, &[HOST_V4]);
    let check = env.check(&root).await;
    assert_eq!(
        server(&check),
        [
            row("host", "A", "ok", None, true),
            row("ptr", "PTR", "missing", None, true),
        ]
    );
    assert_eq!(check["server"][1]["name"], HOST_V4_PTR);
    assert_eq!(check["server"][1]["value"], host);

    // The provider's default reverse name is the classic mistake.
    env.dns.set(
        HOST_V4_PTR,
        RecordKind::Ptr,
        &["25.2.0.192.static.example.com."],
    );
    let check = env.check(&root).await;
    assert_eq!(
        server(&check)[1],
        row("ptr", "PTR", "mismatch", Some("ptr.other_name"), true)
    );
    assert_eq!(
        found(&check["server"][1]),
        ["25.2.0.192.static.example.com."]
    );

    // One of several names is enough, and so is each address on its own.
    env.dns.set(
        HOST_V4_PTR,
        RecordKind::Ptr,
        &["other.example.com.", "MAIL.example.net."],
    );
    env.dns.set(HOST, RecordKind::Aaaa, &[HOST_V6]);
    env.dns
        .fail(HOST_V6_PTR, RecordKind::Ptr, DnsError::Timeout);
    let check = env.check(&root).await;
    assert_eq!(
        server(&check),
        [
            row("host", "A", "ok", None, true),
            row("host", "AAAA", "ok", None, true),
            row("ptr", "PTR", "ok", None, true),
            row("ptr", "PTR", "error", Some("dns.timeout"), true),
        ]
    );
    assert_eq!(check["server"][3]["name"], HOST_V6_PTR);

    // A family that cannot be looked up is reported, but only required
    // while the other one gives no address.
    env.dns.fail(HOST, RecordKind::Aaaa, DnsError::Failed);
    let check = env.check(&root).await;
    assert_eq!(
        server(&check),
        [
            row("host", "A", "ok", None, true),
            row("host", "AAAA", "error", Some("dns.failed"), false),
            row("ptr", "PTR", "ok", None, true),
        ]
    );
    env.dns.set(HOST, RecordKind::A, &[]);
    let check = env.check(&root).await;
    assert_eq!(
        server(&check),
        [row("host", "AAAA", "error", Some("dns.failed"), true)]
    );
    env.dns.fail(HOST, RecordKind::A, DnsError::Timeout);
    let check = env.check(&root).await;
    assert_eq!(
        server(&check),
        [
            row("host", "A", "error", Some("dns.timeout"), true),
            row("host", "AAAA", "error", Some("dns.failed"), true),
        ]
    );

    // The server list does not depend on the domain.
    let other = env
        .get("/api/admin/domains/other.org/dns/check", &root)
        .await;
    assert_eq!(other.body["server"], check["server"]);
}

/// A self-signed certificate in a PEM file, its key next to it in
/// `<file>.key`, and its DER.
fn certificate(dir: &std::path::Path, file: &str) -> (std::path::PathBuf, Vec<u8>) {
    let certified = rcgen::generate_simple_self_signed(vec![HOST.into()]).unwrap();
    let path = dir.join(file);
    std::fs::write(&path, certified.cert.pem()).unwrap();
    std::fs::write(
        dir.join(format!("{file}.key")),
        certified.signing_key.serialize_pem(),
    )
    .unwrap();
    (path, certified.cert.der().to_vec())
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_check_judges_dnssec_and_the_tlsa_records() {
    let dir = tempfile::tempdir().unwrap();
    let (path, served) = certificate(dir.path(), "cert.pem");
    let config_path = path.clone();
    let store = rp_net::CertStore::from_files(&path, &dir.path().join("cert.pem.key")).unwrap();
    let env = env_with(move |config| {
        config.certificates = Some(std::sync::Arc::new(store));
        config.tls_cert_path = Some(config_path);
    })
    .await;
    let root = env.login("root").await;
    let tlsa_name = format!("_25._tcp.{HOST}.");
    let ours = rp_dane::Tlsa::dane_ee(&served).unwrap().to_string();
    let other = "3 1 1 0101010101010101010101010101010101010101010101010101010101010101";

    // The domain's MX RRset, as validation sees it; none, nothing to judge.
    env.dns
        .validate("example.org.", RecordKind::Mx, Ok(Status::Secure));
    let entry = env.checked(&root, "records", "dnssec").await;
    assert_eq!(standing(&entry), ("missing", None));
    env.dns
        .set("example.org", RecordKind::Mx, &[&format!("10 {HOST}.")]);
    for (status, expected, seen) in [
        (Ok(Status::Secure), ("ok", None), vec!["secure"]),
        (
            Ok(Status::Insecure),
            ("warning", Some("dnssec.insecure")),
            vec!["insecure"],
        ),
        (
            Err(DnsError::Bogus),
            ("mismatch", Some("dnssec.bogus")),
            vec!["bogus"],
        ),
        (
            Err(DnsError::Unvalidated),
            ("error", Some("dnssec.unavailable")),
            vec![],
        ),
        (
            Err(DnsError::Timeout),
            ("error", Some("dns.timeout")),
            vec![],
        ),
    ] {
        env.dns.validate("example.org.", RecordKind::Mx, status);
        let entry = env.checked(&root, "records", "dnssec").await;
        assert_eq!(standing(&entry), expected);
        assert_eq!(found(&entry), seen);
    }

    // The server's TLSA record recommends the key it serves.
    let entries = |check: &Value| -> Vec<Value> {
        check["server"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["purpose"] == "dane")
            .cloned()
            .collect()
    };
    let check = env.check(&root).await;
    let dane = entries(&check);
    assert_eq!(dane.len(), 1);
    assert_eq!(
        dane[0],
        json!({"type": "TLSA", "name": tlsa_name, "value": ours, "purpose": "dane",
               "required": false, "status": "error", "found": [],
               "detail": "dnssec.unavailable"})
    );
    let server_dnssec = check["server"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["purpose"] == "dnssec")
        .unwrap()
        .clone();
    assert_eq!(server_dnssec["name"], format!("{HOST}."));

    let tlsa_standing = |records: &[&str], status: Result<Status, DnsError>| {
        env.dns.set(&tlsa_name, RecordKind::Tlsa, records);
        env.dns.validate(&tlsa_name, RecordKind::Tlsa, status);
        let env = &env;
        let root = &root;
        async move {
            let dane = entries(&env.check(root).await);
            dane.iter()
                .map(|e| {
                    let (status, detail) = standing(e);
                    (status.to_owned(), detail.map(str::to_owned))
                })
                .collect::<Vec<_>>()
        }
    };
    let pair = |status: &str, detail: Option<&str>| (status.to_owned(), detail.map(str::to_owned));
    assert_eq!(
        tlsa_standing(&[], Ok(Status::Secure)).await,
        [pair("missing", None)]
    );
    assert_eq!(
        tlsa_standing(&[&ours], Ok(Status::Secure)).await,
        [pair("ok", None)]
    );
    assert_eq!(
        tlsa_standing(&[other, &ours], Ok(Status::Secure)).await,
        [pair("ok", None)]
    );
    assert_eq!(
        tlsa_standing(&[&ours], Ok(Status::Insecure)).await,
        [pair("warning", Some("dane.insecure"))]
    );
    assert_eq!(
        tlsa_standing(&[other], Ok(Status::Secure)).await,
        [pair("mismatch", Some("dane.other_key"))]
    );
    let pkix = ours.replacen("3 1 1", "1 1 1", 1);
    assert_eq!(
        tlsa_standing(&[&pkix], Ok(Status::Secure)).await,
        [pair("mismatch", Some("dane.unusable"))]
    );
    assert_eq!(
        tlsa_standing(&[&ours], Err(DnsError::Bogus)).await,
        [pair("mismatch", Some("dnssec.bogus"))]
    );

    // Renewed with a new key on disk, not loaded yet: the old record still
    // works, the new one should be published before the next start.
    let (_, renewed) = certificate(dir.path(), "cert.pem");
    let next = rp_dane::Tlsa::dane_ee(&renewed).unwrap().to_string();
    let check = {
        env.dns.set(&tlsa_name, RecordKind::Tlsa, &[&ours]);
        env.dns
            .validate(&tlsa_name, RecordKind::Tlsa, Ok(Status::Secure));
        env.check(&root).await
    };
    let dane = entries(&check);
    assert_eq!(dane.len(), 2);
    assert_eq!(dane[0]["value"], ours.as_str());
    // The served key's record is in use until the served certificate
    // carries the new key (docs/acme.md 6, CodeRabbit 4894302495).
    assert_eq!(standing(&dane[0]), ("ok", Some("dane.in_use")));
    assert_eq!(dane[1]["value"], next.as_str());
    assert_eq!(standing(&dane[1]), ("warning", Some("dane.next_key")));
    assert_eq!(
        tlsa_standing(&[&ours, &next], Ok(Status::Secure)).await,
        [pair("ok", Some("dane.in_use")), pair("ok", None)]
    );
    // Published the new one alone too early: the served key is not covered.
    assert_eq!(
        tlsa_standing(&[&next], Ok(Status::Secure)).await,
        [pair("mismatch", Some("dane.other_key")), pair("ok", None)]
    );
    // GET .../dns does not list them: they are about the server.
    let records = env.get("/api/admin/domains/example.org/dns", &root).await;
    assert!(
        records
            .body
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["type"] != "TLSA"),
        "{}",
        records.body
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_check_waits_five_seconds_once_for_a_silent_resolver() {
    let env = env().await;
    let root = env.login("root").await;
    // Creates the keys first, so the clock only sees lookups.
    env.check(&root).await;
    env.dns.silent.store(true, Ordering::SeqCst);
    let started = std::time::Instant::now();
    let reply = env.get(CHECK, &root).await;
    let took = started.elapsed();
    assert_eq!(reply.status, StatusCode::OK);
    // Fourteen lookups, each with its own 5 s: side by side, not in a row.
    assert!(took.as_secs_f32() >= 4.9 && took.as_secs() < 9, "{took:?}");
    let records = reply.body["records"].as_array().unwrap();
    assert_eq!(records.len(), 11);
    for record in records {
        assert_eq!(standing(record), ("error", Some("dns.timeout")), "{record}");
    }
    let server = reply.body["server"].as_array().unwrap();
    assert_eq!(server.len(), 3);
    for entry in server {
        assert_eq!(standing(entry), ("error", Some("dns.timeout")), "{entry}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_check_and_dkim_keys_follow_the_grants() {
    let env = env().await;
    let (root, dana, otto, ana) = (
        env.login("root").await,
        env.login("dana").await,
        env.login("otto").await,
        env.login("ana").await,
    );
    // The check: server admins and that domain's admins.
    assert_eq!(env.get(CHECK, &root).await.status, StatusCode::OK);
    assert_eq!(env.get(CHECK, &dana).await.status, StatusCode::OK);
    for cookie in [&otto, &ana] {
        let reply = env.get(CHECK, cookie).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert_eq!(reply.code(), "admin.forbidden");
    }
    let other = "/api/admin/domains/other.org/dns/check";
    assert_eq!(env.get(other, &otto).await.status, StatusCode::OK);
    assert_eq!(env.get(other, &dana).await.status, StatusCode::FORBIDDEN);
    let anonymous = env.send("GET", CHECK, None, None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous.code(), "auth.required");
    let unknown = "/api/admin/domains/nowhere.org/dns/check";
    let reply = env.get(unknown, &root).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(reply.code(), "not_found");
    // A domain admin learns nothing about domains that are not theirs.
    assert_eq!(env.get(unknown, &dana).await.status, StatusCode::FORBIDDEN);

    // DKIM keys: server admins only, even for the domain's own admin.
    let keys = env.get(DKIM, &root).await;
    assert_eq!(keys.status, StatusCode::OK);
    let selector = keys.body[0]["selector"].as_str().unwrap().to_owned();
    let one = format!("{DKIM}/{selector}");
    let activate = format!("{one}/activate");
    for cookie in [&dana, &otto, &ana] {
        for reply in [
            env.get(DKIM, cookie).await,
            env.post(DKIM, json!({"algorithm": "rsa"}), cookie).await,
            env.post(&activate, json!({"force": true}), cookie).await,
            env.delete(&one, cookie).await,
        ] {
            assert_eq!(reply.status, StatusCode::FORBIDDEN);
            assert_eq!(reply.code(), "admin.forbidden");
        }
    }
    for (method, path, body) in [
        ("GET", DKIM, None),
        ("POST", DKIM, Some(json!({"algorithm": "rsa"}))),
        ("POST", activate.as_str(), None),
        ("DELETE", one.as_str(), None),
    ] {
        let reply = env.send(method, path, body, None).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method} {path}");
        assert_eq!(reply.code(), "auth.required");
    }
    // Nothing above changed a key.
    assert_eq!(env.get(DKIM, &root).await.body, keys.body);

    // An unknown domain or selector is 404 for the server admin.
    let nowhere = "/api/admin/domains/nowhere.org/dkim";
    for reply in [
        env.get(nowhere, &root).await,
        env.post(nowhere, json!({"algorithm": "rsa"}), &root).await,
        env.send(
            "POST",
            &format!("{nowhere}/{selector}/activate"),
            None,
            Some(&root),
        )
        .await,
        env.delete(&format!("{nowhere}/{selector}"), &root).await,
        env.send(
            "POST",
            &format!("{DKIM}/rsa-19700101/activate"),
            None,
            Some(&root),
        )
        .await,
        env.delete(&format!("{DKIM}/rsa-19700101"), &root).await,
    ] {
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
        assert_eq!(reply.code(), "not_found");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dkim_keys_rotate_through_pending_active_and_retired() {
    let env = env().await;
    let root = env.login("root").await;
    let dns_path = "/api/admin/domains/example.org/dns";
    let states = |keys: &Value| -> Vec<(String, String)> {
        let keys = keys.as_array().unwrap();
        keys.iter()
            .map(|k| {
                (
                    k["selector"].as_str().unwrap().to_owned(),
                    k["state"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    };
    let conflict = |reply: &Reply, code: &str| {
        assert_eq!(reply.status, StatusCode::CONFLICT, "{:?}", reply.body);
        assert_eq!(reply.code(), code);
    };

    // The first keys exist as soon as anyone asks, and sign at once.
    let first = env.get(DKIM, &root).await;
    assert_eq!(first.status, StatusCode::OK);
    // The newest is listed first, and a second may have passed between them.
    let mut keys = first.body.as_array().unwrap().clone();
    keys.sort_by_key(|key| key["algorithm"] != "rsa");
    assert_eq!(keys.len(), 2);
    let old = &keys[0];
    assert_eq!(
        (&old["algorithm"], &old["state"]),
        (&json!("rsa"), &json!("active"))
    );
    assert_eq!(keys[1]["algorithm"], "ed25519");
    assert_eq!(keys[1]["state"], "active");
    assert_eq!(old["activatedAt"], old["createdAt"]);
    let old_selector = old["selector"].as_str().unwrap().to_owned();
    assert_eq!(
        old["record"]["name"],
        format!("{old_selector}._domainkey.example.org.")
    );
    assert_eq!(old["record"]["type"], "TXT");
    assert_eq!(old["record"]["purpose"], "dkim");
    assert_eq!(old["record"]["required"], true);
    assert_eq!(keys[1]["record"]["required"], false);
    let old_value = old["record"]["value"].as_str().unwrap();
    assert!(old_value.starts_with("v=DKIM1; k=rsa; p="));
    assert_eq!(old.as_object().unwrap().len(), 6, "{old}");

    // A new key starts pending.
    let created = env.post(DKIM, json!({"algorithm": "rsa"}), &root).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let new = &created.body;
    assert_eq!(new["state"], "pending");
    assert_eq!(new["algorithm"], "rsa");
    assert!(new["activatedAt"].is_null());
    assert_eq!(new["record"]["required"], false);
    let selector = new["selector"].as_str().unwrap().to_owned();
    assert_ne!(selector, old_selector);
    assert!(selector.starts_with("rsa-"), "{selector}");
    let name = new["record"]["name"].as_str().unwrap().to_owned();
    assert_eq!(name, format!("{selector}._domainkey.example.org."));
    let value = new["record"]["value"].as_str().unwrap().to_owned();
    assert_ne!(value, old_value);

    let again = env.post(DKIM, json!({"algorithm": "rsa"}), &root).await;
    conflict(&again, "dkim.pending_exists");
    let bad = env.post(DKIM, json!({"algorithm": "dsa"}), &root).await;
    assert_eq!(bad.errors(), [pair("algorithm", "value.invalid")]);
    let empty = env.post(DKIM, json!({}), &root).await;
    assert_eq!(empty.errors(), [pair("algorithm", "value.required")]);

    // Newest first.
    let listed = env.get(DKIM, &root).await;
    assert_eq!(listed.body.as_array().unwrap().len(), 3);
    assert_eq!(listed.body[0], *new);

    // The DNS list and the check show it after the signing keys, optional;
    // DNSSEC comes last.
    let records = env.get(dns_path, &root).await;
    let records = records.body.as_array().unwrap();
    assert_eq!(records.len(), 12);
    assert_eq!(records[11]["purpose"], "dnssec");
    assert_eq!(records[8]["name"], old["record"]["name"]);
    assert_eq!(records[8]["required"], true);
    assert_eq!(records[10], new["record"]);
    let check = env.check(&root).await;
    let pending = &check["records"][10];
    assert_eq!(pending["name"], name.as_str());
    assert_eq!(pending["required"], false);
    assert_eq!(standing(pending), ("missing", None));

    // It cannot sign before DNS shows it: not while the record is missing,
    // holds another key, or cannot be looked up.
    let activate = format!("{DKIM}/{selector}/activate");
    let unpublished = env.send("POST", &activate, None, Some(&root)).await;
    conflict(&unpublished, "dkim.not_published");
    env.dns.set(&name, RecordKind::Txt, &[old_value]);
    let other_key = env.post(&activate, json!({}), &root).await;
    conflict(&other_key, "dkim.not_published");
    let not_forced = env.post(&activate, json!({"force": false}), &root).await;
    conflict(&not_forced, "dkim.not_published");
    env.dns.fail(&name, RecordKind::Txt, DnsError::Timeout);
    let no_dns = env.send("POST", &activate, None, Some(&root)).await;
    conflict(&no_dns, "dkim.not_published");
    let bad = env.post(&activate, json!({"force": "yes"}), &root).await;
    assert_eq!(bad.errors(), [pair("force", "value.invalid")]);
    assert_eq!(
        states(&env.get(DKIM, &root).await.body)[0],
        (selector.clone(), "pending".to_owned())
    );

    // Published: the check turns ok, and it can be activated without a body.
    env.dns.set(&name, RecordKind::Txt, &[&value]);
    let check = env.check(&root).await;
    assert_eq!(standing(&check["records"][10]), ("ok", None));
    let activated = env.send("POST", &activate, None, Some(&root)).await;
    assert_eq!(activated.status, StatusCode::OK, "{:?}", activated.body);
    assert_eq!(activated.body["selector"], selector.as_str());
    assert_eq!(activated.body["state"], "active");
    assert!(activated.body["activatedAt"].is_string());
    assert_eq!(activated.body["record"]["required"], true);
    assert_eq!(activated.body["record"]["value"], value.as_str());

    // The key it replaces is retired, and leaves the DNS list.
    let listed = env.get(DKIM, &root).await;
    let now = states(&listed.body);
    assert_eq!(now.len(), 3);
    assert!(now.contains(&(selector.clone(), "active".to_owned())));
    assert!(now.contains(&(old_selector.clone(), "retired".to_owned())));
    let retired = listed.body.as_array().unwrap();
    let retired = retired.iter().find(|k| k["state"] == "retired").unwrap();
    assert_eq!(retired["record"]["required"], false);
    assert_eq!(retired["activatedAt"], old["activatedAt"]);
    let records = env.get(dns_path, &root).await;
    let records = records.body.as_array().unwrap();
    assert_eq!(records.len(), 11);
    assert_eq!(records[8]["name"], name.as_str());
    assert_eq!(records[8]["required"], true);
    assert!(records.iter().all(|r| r["name"] != old["record"]["name"]));

    // Outgoing mail is signed with the new key.
    let signing = env.mail.dkim_dns_record("example.org").await.unwrap();
    assert_eq!(signing.unwrap().0, selector);

    // Neither an active nor a retired key can be activated.
    let twice = env.post(&activate, json!({"force": true}), &root).await;
    conflict(&twice, "dkim.not_pending");
    let old_path = format!("{DKIM}/{old_selector}");
    let back = env
        .post(
            &format!("{old_path}/activate"),
            json!({"force": true}),
            &root,
        )
        .await;
    conflict(&back, "dkim.not_pending");

    // The active key stays; the retired one can go, once.
    let active = env.delete(&format!("{DKIM}/{selector}"), &root).await;
    conflict(&active, "dkim.active");
    let gone = env.delete(&old_path, &root).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT);
    assert_eq!(
        env.delete(&old_path, &root).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(states(&env.get(DKIM, &root).await.body).len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn dkim_keys_can_be_forced_active_and_dropped_while_pending() {
    let env = env().await;
    let root = env.login("root").await;
    // Each algorithm has its own pending key.
    let ed = env.post(DKIM, json!({"algorithm": "ed25519"}), &root).await;
    assert_eq!(ed.status, StatusCode::CREATED, "{:?}", ed.body);
    assert!(ed.body["selector"].as_str().unwrap().starts_with("ed-"));
    assert!(
        ed.body["record"]["value"]
            .as_str()
            .unwrap()
            .starts_with("v=DKIM1; k=ed25519; p=")
    );
    let rsa = env.post(DKIM, json!({"algorithm": "rsa"}), &root).await;
    assert_eq!(rsa.status, StatusCode::CREATED);
    assert_eq!(env.get(DKIM, &root).await.body.as_array().unwrap().len(), 4);

    // `force` skips DNS, which shows nothing here.
    let selector = ed.body["selector"].as_str().unwrap();
    let forced = env
        .post(
            &format!("{DKIM}/{selector}/activate"),
            json!({"force": true}),
            &root,
        )
        .await;
    assert_eq!(forced.status, StatusCode::OK, "{:?}", forced.body);
    assert_eq!(forced.body["state"], "active");
    // Only RSA is required, also for the Ed25519 key that signs.
    assert_eq!(forced.body["record"]["required"], false);
    let keys = env.get(DKIM, &root).await;
    let keys = keys.body.as_array().unwrap();
    let state_of = |algorithm: &str, state: &str| {
        keys.iter()
            .filter(|k| k["algorithm"] == algorithm && k["state"] == state)
            .count()
    };
    assert_eq!(state_of("ed25519", "active"), 1);
    assert_eq!(state_of("ed25519", "retired"), 1);
    assert_eq!(state_of("rsa", "active"), 1);
    assert_eq!(state_of("rsa", "pending"), 1);

    // A pending key can be dropped, which frees the slot for another.
    let pending = format!("{DKIM}/{}", rsa.body["selector"].as_str().unwrap());
    assert_eq!(
        env.delete(&pending, &root).await.status,
        StatusCode::NO_CONTENT
    );
    let again = env.post(DKIM, json!({"algorithm": "rsa"}), &root).await;
    assert_eq!(again.status, StatusCode::CREATED);

    // The keys go with the domain.
    env.mail.create_domain("short.test").await.unwrap();
    let short = "/api/admin/domains/short.test";
    let key = env
        .post(&format!("{short}/dkim"), json!({"algorithm": "rsa"}), &root)
        .await;
    assert_eq!(key.status, StatusCode::CREATED);
    assert_eq!(
        env.delete(short, &root).await.status,
        StatusCode::NO_CONTENT
    );
    let gone = env.get(&format!("{short}/dkim"), &root).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    env.mail.create_domain("short.test").await.unwrap();
    let fresh = env.get(&format!("{short}/dkim"), &root).await;
    let fresh = fresh.body.as_array().unwrap();
    assert_eq!(fresh.len(), 2);
    assert!(fresh.iter().all(|k| k["state"] == "active"));
}

#[tokio::test(flavor = "multi_thread")]
async fn directory_fields_are_set_validated_scoped_and_filtered() {
    let env = env().await;
    let root = env.login("root").await;
    let dana = env.login("dana").await;
    let otto = env.login("otto").await;
    let ana_id = env.id_of("ana@example.org").await;
    let ana = format!("/api/admin/users/{ana_id}");

    // Every user shows a directory entry, shown and empty at first.
    let user = env.get(&ana, &root).await;
    assert_eq!(
        user.body["directory"],
        json!({ "hidden": false, "givenName": null, "surname": null, "title": null,
                "department": null, "workPhone": null, "mobilePhone": null })
    );

    // A domain admin fills it in for a user of their domain.
    let set = env
        .patch(
            &ana,
            json!({ "directory": { "givenName": "Ana", "surname": "García",
            "title": "Account manager", "department": "Sales", "workPhone": "+34 910 000 000" } }),
            &dana,
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{:?}", set.body);
    assert_eq!(
        set.body["directory"],
        json!({ "hidden": false, "givenName": "Ana", "surname": "García", "title": "Account manager",
                "department": "Sales", "workPhone": "+34 910 000 000", "mobilePhone": null })
    );
    // ... and not for another domain's.
    let other = env
        .patch(&ana, json!({ "directory": { "hidden": true } }), &otto)
        .await;
    assert_eq!(other.status, StatusCode::FORBIDDEN);

    // Fields left out stay; null and "" clear.
    let cleared = env
        .patch(
            &ana,
            json!({ "directory": { "hidden": true, "title": null, "department": "" } }),
            &dana,
        )
        .await;
    assert_eq!(cleared.body["directory"]["hidden"], true);
    assert_eq!(cleared.body["directory"]["title"], Value::Null);
    assert_eq!(cleared.body["directory"]["department"], Value::Null);
    assert_eq!(cleared.body["directory"]["givenName"], "Ana");

    // Validation.
    let bad = env
        .patch(
            &ana,
            json!({ "directory": { "title": "x".repeat(101), "mobilePhone": "call me" } }),
            &dana,
        )
        .await;
    assert_eq!(
        bad.errors(),
        [
            pair("directory.title", "value.invalid"),
            pair("directory.mobilePhone", "phone.invalid")
        ]
    );
    let bad = env
        .patch(&ana, json!({ "directory": { "hidden": "yes" } }), &dana)
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    let bad = env
        .patch(&ana, json!({ "directory": { "nickname": "x" } }), &dana)
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);

    // The list filters by it.
    let addresses = |reply: &Reply| -> Vec<String> {
        reply.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u["address"].as_str().unwrap().to_owned())
            .collect()
    };
    let hidden = env.get("/api/admin/users?directory=hidden", &root).await;
    assert_eq!(addresses(&hidden), ["ana@example.org"]);
    assert_eq!(hidden.body["total"], 1);
    let visible = env.get("/api/admin/users?directory=visible", &dana).await;
    assert_eq!(
        addresses(&visible),
        ["dana@example.org", "root@example.org"]
    );
    let wrong = env.get("/api/admin/users?directory=maybe", &root).await;
    assert_eq!(wrong.errors(), [pair("directory", "value.invalid")]);

    // Created with the fields.
    let mut body = user_body("nina@example.org");
    body["directory"] = json!({ "hidden": true, "mobilePhone": "+34 600 000 000" });
    let created = env.post("/api/admin/users", body, &dana).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert_eq!(created.body["directory"]["hidden"], true);
    assert_eq!(created.body["directory"]["mobilePhone"], "+34 600 000 000");

    // The OpenAPI document describes it.
    let doc = env
        .send("GET", "/api/admin/openapi.json", None, None)
        .await
        .body;
    let schemas = &doc["components"]["schemas"];
    assert!(schemas["User"]["properties"]["directory"].is_object());
    assert!(schemas["DirectoryPatch"]["properties"]["workPhone"].is_object());
    let params = doc["paths"]["/api/admin/users"]["get"]["parameters"]
        .as_array()
        .unwrap();
    assert!(params.iter().any(|p| p["name"] == "directory"));
}
