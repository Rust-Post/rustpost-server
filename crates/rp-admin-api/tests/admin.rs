//! The admin API through the real web router: sessions, CSRF and headers
//! come from `rp-http`, with a temporary SQLite store behind it.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rp_blob::FsBlobStore;
use rp_mail::Mail;
use rp_mail::admin::{Grant, NewUser};
use rp_store_sqlite::SqliteStore;
use serde_json::{Value, json};
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

const HOST: &str = "mail.example.net";
const PASSWORD: &str = "long enough password";

struct Env {
    _dir: TempDir,
    mail: Mail,
    router: Router,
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
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(&dir.path().join("t.db")).await.unwrap();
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
            password: PASSWORD.into(),
            quota_bytes: None,
            grants,
        })
        .await
        .unwrap();
    }
    let mut config = rp_http::Config::new();
    config.allow_insecure_http = true;
    config.hostname = HOST.into();
    let router = rp_http::router(mail.clone(), &config).unwrap();
    Env {
        _dir: dir,
        mail,
        router,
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
        let reply = self.try_login(&address, PASSWORD).await;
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
    json!({"address": address, "displayName": "New", "password": PASSWORD})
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
            json!({"address": "eve@example.org", "password": PASSWORD}),
            vec![pair("displayName", "value.required")],
        ),
        (
            json!({"address": "eve@example.org", "displayName": "Eve", "password": PASSWORD,
                   "quotaBytes": -1}),
            vec![pair("quotaBytes", "value.invalid")],
        ),
        (
            json!({"address": "eve@example.org", "displayName": "Eve", "password": PASSWORD,
                   "grants": [{"role": "root", "scope": "*"}]}),
            vec![pair("grants", "grant.invalid")],
        ),
        (
            json!({"address": "eve@example.org", "displayName": "Eve", "password": PASSWORD,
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
    let login = env.try_login("ana@example.org", PASSWORD).await;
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

    let new = "a brand new password";
    let reply = env
        .patch(
            &format!("/api/admin/users/{ana_id}"),
            json!({"password": new}),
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
        env.try_login("ana@example.org", PASSWORD).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        env.try_login("ana@example.org", new).await.status,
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
            "dkim"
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
