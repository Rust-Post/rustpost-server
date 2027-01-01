//! The server settings (docs/server-settings.md) through the real web
//! router and a disposable PostgreSQL store.

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use rp_blob::FsBlobStore;
use rp_mail::Mail;
use rp_mail::admin::{Grant, NewUser};
use serde_json::{Value, json};
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

const HOST: &str = "mail.example.net";
const PATH: &str = "/api/admin/settings";
fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}

struct Env {
    _dir: TempDir,
    router: Router,
}

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(store, Arc::new(blobs));
    mail.create_domain("example.org").await.unwrap();
    for (address, grants) in [
        ("root@example.org", vec![Grant::server_admin()]),
        ("dana@example.org", vec![Grant::domain_admin("example.org")]),
    ] {
        mail.add_user(NewUser {
            address: address.into(),
            display_name: "x".into(),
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
    config.server_info = Some(Arc::new(rp_admin_api::ServerInfo {
        hostname: HOST.into(),
        queue_worker: true,
        ..Default::default()
    }));
    let router = rp_http::router(mail, &config).unwrap();
    Env { _dir: dir, router }
}

impl Env {
    async fn raw(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        cookie: &str,
    ) -> (StatusCode, HeaderMap, Bytes) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", HOST)
            .header("cookie", cookie);
        if method != "GET" {
            request = request
                .header("x-rustpost-request", "1")
                .header("content-type", "application/json");
        }
        let body = body.map(|b| Body::from(b.to_string())).unwrap_or_default();
        let mut request = request.body(body).unwrap();
        request
            .extensions_mut()
            .insert(rp_http::Peer("192.0.2.1:50000".parse().unwrap()));
        let response = self.router.clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        (
            parts.status,
            parts.headers,
            body.collect().await.unwrap().to_bytes(),
        )
    }

    async fn get(&self, cookie: &str) -> Value {
        let (status, _, body) = self.raw("GET", PATH, None, cookie).await;
        assert_eq!(status, StatusCode::OK);
        serde_json::from_slice(&body).unwrap()
    }

    async fn put(&self, body: Value, cookie: &str) -> (StatusCode, Value) {
        let (status, _, body) = self.raw("PUT", PATH, Some(body), cookie).await;
        (status, serde_json::from_slice(&body).unwrap())
    }

    async fn login(&self, address: &str) -> String {
        let body = json!({"username": address, "password": test_password()});
        let (status, headers, _) = self.raw("POST", "/api/auth/login", Some(body), "").await;
        assert_eq!(status, StatusCode::OK);
        let cookie = headers["set-cookie"].to_str().unwrap();
        cookie.split(';').next().unwrap().to_owned()
    }
}

/// What the console sends back to save what it read.
fn as_save(read: &Value) -> Value {
    let mut save = read.clone();
    let fields = save.as_object_mut().unwrap();
    fields.remove("updatedAt");
    let revision = fields.remove("revision").unwrap();
    fields.insert("expectedRevision".into(), revision);
    save
}

#[tokio::test(flavor = "multi_thread")]
async fn only_server_admins_read_or_change_them() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    let save = as_save(&env.get(&root).await);
    let dana = env.login("dana@example.org").await;
    for (cookie, expected) in [
        ("", StatusCode::UNAUTHORIZED),
        (&dana, StatusCode::FORBIDDEN),
    ] {
        for (method, path, body) in [
            ("GET", PATH, None),
            ("PUT", PATH, Some(save.clone())),
            ("GET", "/api/admin/server", None),
        ] {
            let (status, _, _) = env.raw(method, path, body, cookie).await;
            assert_eq!(status, expected, "{method} {path}");
        }
    }
    assert_eq!(env.get(&root).await["revision"], 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn what_was_read_can_be_saved_and_a_stale_save_changes_nothing() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    let read = env.get(&root).await;
    assert_eq!(
        read,
        json!({
            "failedLogins": {"perUser": 10, "perClient": 30, "windowMinutes": 15},
            "connectionsPerClient":
                {"imap": 128, "smtp": 50, "submission": 50, "managesieve": 16},
            "trustedNetworks": [],
            "trustMicrosoft": true,
            "maxRecipientsPerHour": 1000,
            "revision": 0,
            "updatedAt": null,
        })
    );
    let mut save = as_save(&read);
    save["failedLogins"] = json!({"perUser": 11, "perClient": 31, "windowMinutes": 16});
    save["connectionsPerClient"] =
        json!({"imap": 12, "smtp": 13, "submission": 14, "managesieve": 15});
    save["trustedNetworks"] = json!([{"network": "192.0.2.9/24", "note": "Office"}]);
    save["trustMicrosoft"] = json!(false);
    save["maxRecipientsPerHour"] = json!(17);
    let (status, saved) = env.put(save.clone(), &root).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(saved["revision"], 1);
    assert!(saved["updatedAt"].is_string());
    assert_eq!(env.get(&root).await, saved);
    save["trustedNetworks"][0]["network"] = json!("192.0.2.0/24");
    save["expectedRevision"] = json!(1);
    assert_eq!(as_save(&saved), save);

    let mut stale = as_save(&read);
    stale["maxRecipientsPerHour"] = json!(5);
    let (status, problem) = env.put(stale, &root).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], "settings.changed");
    assert_eq!(env.get(&root).await, saved);
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_values_are_named_and_nothing_is_saved() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    let mut save = as_save(&env.get(&root).await);
    save["failedLogins"]["perUser"] = json!(1);
    save["trustedNetworks"] = json!([{"network": "0.0.0.0/0"}]);
    let (status, problem) = env.put(save.clone(), &root).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        problem["errors"],
        json!([
            {"field": "failedLogins.perUser", "code": "value.range"},
            {"field": "trustedNetworks[0].network", "code": "network.too_wide"},
        ])
    );
    // A setting left out is an error, not a silent default.
    save.as_object_mut().unwrap().remove("trustMicrosoft");
    let (status, _) = env.put(save, &root).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(env.get(&root).await["revision"], 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_console_sees_how_the_node_was_started() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    let (status, _, body) = env.raw("GET", "/api/admin/server", None, &root).await;
    assert_eq!(status, StatusCode::OK);
    let info: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(info["hostname"], HOST);
    assert_eq!(info["queueWorker"], true);
}
