//! The mail filter section of the admin API (docs/sieve.md 6.1) through
//! the real web router and a disposable PostgreSQL store.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rp_blob::FsBlobStore;
use rp_mail::Mail;
use rp_mail::admin::{Grant, NewUser};
use rp_mail::sieve::PutScript;
use serde_json::{Value, json};
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

const HOST: &str = "mail.example.net";
fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}

struct Env {
    _dir: TempDir,
    router: Router,
    mail: Mail,
}

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs));
    mail.create_domain("example.org").await.unwrap();
    mail.create_domain("other.org").await.unwrap();
    for (address, grants) in [
        ("root@example.org", vec![Grant::server_admin()]),
        ("dana@example.org", vec![Grant::domain_admin("example.org")]),
        ("ana@example.org", vec![]),
        ("otto@other.org", vec![]),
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
    let mut config = rp_http::Config::new();
    config.allow_insecure_http = true;
    config.hostname = HOST.into();
    config.managesieve_listen = Some("0.0.0.0:4190".into());
    let router = rp_http::router(mail.clone(), &config).unwrap();
    Env {
        _dir: dir,
        router,
        mail,
    }
}

impl Env {
    async fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        cookie: &str,
    ) -> (StatusCode, Value) {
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
        (status, body)
    }

    async fn login(&self, address: &str) -> String {
        let body = json!({"username": address, "password": test_password()});
        let (status, reply) = self.send("POST", "/api/auth/login", Some(body), "").await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        reply["cookie"].as_str().unwrap().to_owned()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_and_domain_overrides() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    let dana = env.login("dana@example.org").await;
    let (status, settings) = env
        .send("GET", "/api/admin/sieve/settings", None, &root)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        settings,
        json!({ "enabled": true, "manageSieve": true, "maxScriptBytes": 65536,
            "maxScripts": 20, "redirect": "any", "maxRedirectsPerMessage": 4,
            "maxRedirectsPerDay": 100, "vacation": true, "listener": "0.0.0.0:4190" })
    );
    let (status, _) = env
        .send("GET", "/api/admin/sieve/settings", None, &dana)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let bad = json!({ "redirect": "maybe", "maxScriptBytes": 10 });
    let (status, problem) = env
        .send("PATCH", "/api/admin/sieve/settings", Some(bad), &root)
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let codes: Vec<_> = problem["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["field"].as_str().unwrap(), e["code"].as_str().unwrap()))
        .collect();
    assert_eq!(
        codes,
        [
            ("maxScriptBytes", "value.range"),
            ("redirect", "value.invalid")
        ]
    );
    let change = json!({ "maxRedirectsPerDay": 50, "manageSieve": false });
    let (_, saved) = env
        .send("PATCH", "/api/admin/sieve/settings", Some(change), &root)
        .await;
    assert_eq!(
        (
            saved["maxRedirectsPerDay"].clone(),
            saved["manageSieve"].clone()
        ),
        (json!(50), json!(false))
    );

    let path = "/api/admin/domains/example.org/sieve";
    let (status, domain) = env.send("GET", path, None, &dana).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(domain["effective"]["maxRedirectsPerDay"], 50);
    assert_eq!(domain["redirect"], Value::Null);
    let (status, _) = env
        .send("PATCH", path, Some(json!({ "redirect": "local" })), &dana)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let change = json!({ "redirect": "local", "vacation": false, "maxRedirectsPerDay": 7 });
    let (_, domain) = env.send("PATCH", path, Some(change), &root).await;
    assert_eq!(
        domain,
        json!({ "domain": "example.org", "enabled": null, "redirect": "local",
            "maxRedirectsPerDay": 7, "vacation": false,
            "effective": { "enabled": true, "redirect": "local", "maxRedirectsPerDay": 7,
                "vacation": false } })
    );
    let (_, domain) = env
        .send("PATCH", path, Some(json!({ "redirect": null })), &root)
        .await;
    assert_eq!(domain["effective"]["redirect"], "any");
    assert_eq!(domain["maxRedirectsPerDay"], 7);
    let (status, _) = env
        .send("GET", "/api/admin/domains/other.org/sieve", None, &dana)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = env
        .send("GET", "/api/admin/domains/nope.test/sieve", None, &root)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_users_filters_are_shown_and_paused() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    let dana = env.login("dana@example.org").await;
    let ana = env
        .mail
        .lookup_recipient("ana@example.org")
        .await
        .unwrap()
        .unwrap();
    let otto = env
        .mail
        .lookup_recipient("otto@other.org")
        .await
        .unwrap()
        .unwrap();
    let put = PutScript {
        id: None,
        name: Some("rules".into()),
        content: Some("keep;\r\n".into()),
        activate: true,
    };
    env.mail.put_script(&ana, put).await.unwrap().unwrap();

    let path = format!("/api/admin/users/{}/sieve", ana.id);
    let (status, view) = env.send("GET", &path, None, &dana).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["suspended"], false);
    assert_eq!(view["scripts"][0]["name"], "rules");
    assert_eq!(view["scripts"][0]["active"], true);
    assert_eq!(view["active"]["content"], "keep;\r\n");
    assert_eq!(
        view["vacation"],
        json!({ "enabled": false, "fromDate": null, "toDate": null, "subject": null })
    );
    let other = format!("/api/admin/users/{}/sieve", otto.id);
    let (status, _) = env.send("GET", &other, None, &dana).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let suspension = format!("{path}/suspension");
    let long = json!({ "reason": "x".repeat(201) });
    let (status, _) = env.send("PUT", &suspension, Some(long), &dana).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let reason = json!({ "reason": "Forwarding loop, call support" });
    let (status, view) = env.send("PUT", &suspension, Some(reason), &dana).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["suspended"], true);
    assert_eq!(view["suspendedBy"], "dana@example.org");
    assert_eq!(view["suspendReason"], "Forwarding loop, call support");
    // Without a body: paused, no reason.
    let (_, view) = env.send("PUT", &suspension, None, &root).await;
    assert_eq!(
        (view["suspended"].clone(), view["suspendReason"].clone()),
        (json!(true), Value::Null)
    );
    let (status, view) = env.send("DELETE", &suspension, None, &root).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["suspended"], false);
}
