//! The local models' endpoints (docs/admin-api.md, "Local models") through
//! the real web router, with fake models: no files, no inference.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rp_blob::FsBlobStore;
use rp_classify::fake::FakeModel;
use rp_classify::{LoadOptions, TextModel};
use rp_mail::Mail;
use rp_mail::admin::{Grant, NewUser};
use rp_mail::classify::ClassifyRuntime;
use rp_mail::spam::SpamRuntime;
use rp_spam::classify::Models;
use rp_spam::settings::{AnalyzerSettings, Settings};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

const HOST: &str = "mail.example.net";
const PATH: &str = "/api/admin/antispam/engine/classify";

fn password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}

struct Env {
    _dir: TempDir,
    router: Router,
}

/// A fake for each model, chosen by the directory's name.
fn models() -> Arc<Models> {
    Arc::new(Models::with_loader(Arc::new(
        |path: &Path, _: &LoadOptions| -> Result<Arc<dyn TextModel>, rp_classify::ModelError> {
            if path.ends_with("phishing-scam-detector-base") {
                Ok(Arc::new(FakeModel::new(
                    "phishing-scam-detector-base",
                    &["legitimate", "spam", "fraud"],
                    |text, _| {
                        let fraud = if text.contains("password") {
                            0.97
                        } else {
                            0.01
                        };
                        Ok(vec![0.99 - fraud, 0.01, fraud])
                    },
                )))
            } else {
                Ok(Arc::new(FakeModel::nli(|text, hypothesis| {
                    if text.contains("flight") && hypothesis.contains("travel") {
                        0.96
                    } else {
                        0.02
                    }
                })))
            }
        },
    )))
}

async fn env(with_classify: bool) -> Env {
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
            password: password().into(),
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
    if with_classify {
        let classify = Arc::new(ClassifyRuntime::with_models(models()));
        let spam = Arc::new(SpamRuntime::new(vec![classify.analyzer()]));
        let mut settings = Settings::default();
        settings.classify.enabled = true;
        settings.analyzers.insert(
            "llm".into(),
            AnalyzerSettings {
                enabled: true,
                observe: true,
                ..AnalyzerSettings::default()
            },
        );
        spam.engine.set_settings(settings.clone(), 1);
        classify.models.sync(&settings).await;
        config.classify = Some((spam, classify));
    }
    let router = rp_http::router(mail, &config).unwrap();
    Env { _dir: dir, router }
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
        let body = match cookie {
            Some(cookie) => json!({ "cookie": cookie }),
            None if bytes.is_empty() => Value::Null,
            None => serde_json::from_slice(&bytes).unwrap(),
        };
        (status, body)
    }

    async fn login(&self, local: &str) -> String {
        let body = json!({"username": format!("{local}@example.org"), "password": password()});
        let (status, body) = self.send("POST", "/api/auth/login", Some(body), "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["cookie"].as_str().unwrap().to_owned()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn status_and_test_run() {
    let env = env(true).await;
    let root = env.login("root").await;
    let (status, body) = env.send("GET", PATH, None, &root).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], true);
    assert_eq!(body["analyzerEnabled"], true);
    assert_eq!(body["models"][0]["model"], "phishing");
    assert_eq!(body["models"][0]["loaded"], true);
    assert_eq!(body["models"][1]["model"], "zeroShot");
    assert_eq!(
        body["models"][1]["labels"],
        json!(["not_entailment", "entailment"])
    );
    assert_eq!(body["labels"][0], "RP-Finance");
    assert_eq!(body["queue"]["pending"], 0);

    let raw =
        "Subject: Your flight\r\n\r\nYour flight to Lisbon is confirmed. Reset your password here.";
    let (status, body) = env
        .send(
            "POST",
            &format!("{PATH}/test"),
            Some(json!({ "raw": raw })),
            &root,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["keywords"], json!(["rp-travel"]));
    assert_eq!(body["categories"].as_array().unwrap().len(), 9);
    assert!(body["phishing"]["fraud"].as_f64().unwrap() > 0.9);
    assert_eq!(body["errors"], json!([]));

    let (status, body) = env
        .send(
            "POST",
            &format!("{PATH}/test"),
            Some(json!({ "raw": " " })),
            &root,
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["errors"][0]["field"], "raw");

    // Server admins only.
    let dana = env.login("dana").await;
    let (status, _) = env.send("GET", PATH, None, &dana).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_models_runtime_the_endpoints_say_so() {
    let env = env(false).await;
    let root = env.login("root").await;
    let (status, body) = env.send("GET", PATH, None, &root).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "classify.unavailable");
}
