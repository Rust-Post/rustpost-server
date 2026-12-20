//! `POST /api/admin/antispam/engine/rspamd/test` against the scripted
//! Rspamd of `rp_spam::rspamd::fake`, through the admin router with a
//! disposable PostgreSQL store. The web server's session and CSRF layers
//! are not part of this router; the caller is put in the request as they
//! would put it.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rp_admin_api::{Admin, Caller, SpamSettingsSource};
use rp_blob::FsBlobStore;
use rp_mail::Mail;
use rp_mail::admin::{Grant, NewUser};
use rp_spam::engine::BoxFuture;
use rp_spam::rspamd::fake::{Answer, FakeRspamd, refused_url};
use rp_spam::settings::REDACTED;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tower::ServiceExt;

const HOST: &str = "mail.example.net";
const PATH: &str = "/antispam/engine/rspamd/test";

fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}

/// Settings held in memory, as the console last saved them.
#[derive(Default)]
struct Saved(Mutex<rp_spam::Settings>);

impl SpamSettingsSource for Saved {
    fn load(&self) -> BoxFuture<'_, Result<rp_spam::Settings, String>> {
        let settings = self.0.lock().unwrap().clone();
        Box::pin(async move { Ok(settings) })
    }
}

struct Env {
    _dir: TempDir,
    mail: Mail,
    with_engine: Router,
    without_engine: Router,
    saved: Arc<Saved>,
}

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs));
    mail.create_domain("example.org").await.unwrap();
    for (address, grants) in [
        ("root@example.org", vec![Grant::server_admin()]),
        ("dana@example.org", vec![Grant::domain_admin("example.org")]),
    ] {
        mail.add_user(NewUser {
            address: address.into(),
            display_name: address.into(),
            password: test_password().into(),
            quota_bytes: None,
            grants,
            directory: None,
        })
        .await
        .unwrap();
    }
    let saved = Arc::new(Saved::default());
    let with_engine =
        rp_admin_api::router(Admin::new(mail.clone(), HOST).with_spam_settings(saved.clone()));
    let without_engine = rp_admin_api::router(Admin::new(mail.clone(), HOST));
    Env {
        _dir: dir,
        mail,
        with_engine,
        without_engine,
        saved,
    }
}

impl Env {
    fn save(&self, change: impl FnOnce(&mut rp_spam::Settings)) {
        change(&mut self.saved.0.lock().unwrap());
    }

    async fn post_as(
        &self,
        router: &Router,
        who: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let account = self
            .mail
            .authenticate(&format!("{who}@example.org"), test_password().into())
            .await
            .unwrap()
            .unwrap();
        let mut request = Request::builder()
            .method("POST")
            .uri(PATH)
            .header("host", HOST);
        if body.is_some() {
            request = request.header("content-type", "application/json");
        }
        let body = body.map(|b| Body::from(b.to_string())).unwrap_or_default();
        let mut request = request.body(body).unwrap();
        request.extensions_mut().insert(Caller {
            account,
            session_token: String::new(),
        });
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn post(&self, body: Option<Value>) -> (StatusCode, Value) {
        self.post_as(&self.with_engine, "root", body).await
    }
}

fn fields(body: &Value) -> Vec<(String, String)> {
    body["errors"]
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

#[tokio::test]
async fn the_saved_settings_are_tested() {
    let env = env().await;
    let fake = FakeRspamd::start().await;
    env.save(|s| {
        s.rspamd.url = fake.url();
        s.rspamd.controller_url = fake.url();
    });
    let (status, body) = env.post(None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["version"], "3.13.2");
    assert!(body["latencyMs"].is_u64());
    assert!(body.get("error").is_none());
    assert!(body.get("controller").is_none(), "no password, no learning");
    assert_eq!(fake.count("/ping"), 1);
    assert_eq!(fake.count("/checkv2"), 0, "a test sends no message");
}

#[tokio::test]
async fn unsaved_settings_can_be_tested_and_the_redacted_password_is_kept() {
    let env = env().await;
    let fake = FakeRspamd::start().await;
    env.save(|s| {
        s.rspamd.password = "s3cret".into();
        s.rspamd.url = fake.url();
        s.rspamd.controller_url = fake.url();
    });
    let (status, body) = env
        .post(Some(json!({ "rspamd": {
            "url": fake.url(), "controllerUrl": fake.url(), "password": REDACTED
        }})))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["controller"], json!({ "ok": true }));
    let stat = fake
        .requests()
        .into_iter()
        .find(|r| r.path == "/stat")
        .unwrap();
    assert_eq!(stat.header("Password"), Some("s3cret"));

    // A new password is used as typed.
    fake.push(
        "/stat",
        Answer::Json(401, r#"{"error":"Unauthorized"}"#.into()),
    );
    let (_, body) = env
        .post(Some(json!({ "rspamd": {
            "url": fake.url(), "controllerUrl": fake.url(), "password": "typo"
        }})))
        .await;
    assert_eq!(body["ok"], true);
    assert_eq!(body["controller"]["ok"], false);
    let error = body["controller"]["error"].as_str().unwrap();
    assert!(error.contains("401") && !error.contains("typo"), "{error}");
    let last = fake.requests().pop().unwrap();
    assert_eq!(last.header("Password"), Some("typo"));
}

#[tokio::test]
async fn an_unreachable_rspamd_is_an_answer_not_an_error() {
    let env = env().await;
    let url = refused_url().await;
    let (status, body) = env.post(Some(json!({ "rspamd": { "url": url } }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], false);
    let error = body["error"].as_str().unwrap();
    assert!(error.contains("cannot connect"), "{error}");
    assert!(error.contains(url.trim_start_matches("http://")), "{error}");
}

#[tokio::test]
async fn invalid_settings_are_named() {
    let env = env().await;
    let (status, body) = env
        .post(Some(json!({ "rspamd": { "url": "", "timeoutMs": 1 } })))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        fields(&body),
        [
            ("rspamd.url".to_owned(), "value.required".to_owned()),
            ("rspamd.timeoutMs".to_owned(), "value.range".to_owned()),
        ]
    );
    let (status, body) = env
        .post(Some(
            json!({ "rspamd": { "url": "http://user:pw@127.0.0.1:11333" } }),
        ))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        fields(&body),
        [("rspamd.url".to_owned(), "url.invalid".to_owned())]
    );
    let (status, body) = env.post(Some(json!({ "rspamd": { "bogus": 1 } }))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        fields(&body),
        [("rspamd.bogus".to_owned(), "field.unknown".to_owned())]
    );
    let (status, body) = env
        .post(Some(
            json!({ "rspamd": { "breaker": { "failures": "x" } } }),
        ))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        fields(&body),
        [(
            "rspamd.breaker.failures".to_owned(),
            "value.invalid".to_owned()
        )]
    );
    let (status, _) = env.post(Some(json!({ "other": 1 }))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn only_server_admins_may_test_and_only_with_the_engine() {
    let env = env().await;
    let (status, body) = env.post_as(&env.with_engine, "dana", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = env.post_as(&env.without_engine, "root", None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "engine.unavailable");
}

#[test]
fn the_endpoint_is_in_the_openapi_document() {
    let doc = serde_json::to_value(rp_admin_api::openapi()).unwrap();
    let operation = &doc["paths"]["/api/admin/antispam/engine/rspamd/test"]["post"];
    assert!(operation.is_object(), "{doc}");
    assert!(doc["components"]["schemas"]["RspamdTest"].is_object());
}

/// Review D3: the saved password must not follow a new host.
#[tokio::test]
async fn the_saved_password_is_not_sent_to_a_new_host() {
    let env = env().await;
    let saved = FakeRspamd::start().await;
    let other = FakeRspamd::start().await;
    env.save(|s| {
        s.rspamd.password = "s3cret".into();
        s.rspamd.url = saved.url();
        s.rspamd.controller_url = saved.url();
    });
    for (url, controller) in [(other.url(), saved.url()), (saved.url(), other.url())] {
        let (status, body) = env
            .post(Some(json!({ "rspamd": {
                "url": url, "controllerUrl": controller, "password": REDACTED
            }})))
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(
            fields(&body),
            [("rspamd.password".to_owned(), "value.required".to_owned())]
        );
    }
    assert!(other.requests().is_empty());
    assert!(saved.requests().is_empty());
}

/// Review D4: the console waits for one time limit, not one per request.
/// Neither answer comes until both requests have arrived: asked one after
/// the other, the first waits for the second until the shared second runs
/// out, and a check fails. No clock is read, so a slow runner cannot fail
/// the test (one did when it compared the elapsed time with a margin).
#[tokio::test]
async fn the_worker_and_the_controller_are_asked_at_once() {
    let env = env().await;
    let fake = FakeRspamd::start().await;
    let both = Arc::new(tokio::sync::Barrier::new(2));
    let together = |answer: Answer| Answer::Together(both.clone(), Box::new(answer));
    fake.set("/ping", together(Answer::Text("pong".into())));
    fake.set("/stat", together(Answer::ok(json!({"version": "3.13.2"}))));
    let (status, body) = env
        .post(Some(json!({ "rspamd": {
            "url": fake.url(), "controllerUrl": fake.url(), "password": "p", "timeoutMs": 1000
        }})))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true, "{body}");
    assert_eq!(body["controller"]["ok"], true, "{body}");
}

/// Saved settings invalid elsewhere (an older version's document) do not
/// stop the Rspamd test.
#[tokio::test]
async fn other_sections_do_not_block_the_test() {
    let env = env().await;
    let fake = FakeRspamd::start().await;
    env.save(|s| {
        s.rspamd.url = fake.url();
        s.limits.max_urls = 0;
    });
    let (status, body) = env.post(None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);
}
