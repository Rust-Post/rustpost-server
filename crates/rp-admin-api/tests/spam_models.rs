//! "Content filter: statistical model" of the admin API, with the admin
//! router mounted directly (the caller put in each request as the web
//! server does), a disposable PostgreSQL store and a real engine.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rp_admin_api::{Admin, Caller};
use rp_blob::FsBlobStore;
use rp_mail::Mail;
use rp_mail::admin::{Grant, NewUser};
use rp_mail::spam_model::Models;
use rp_spam::engine::SpamAnalyzer;
use rp_spam::metrics::Metrics;
use rp_spam::ml::MlAnalyzer;
use rp_spam::settings::{Limits, Settings};
use rp_spam::{Engine, Label, MessageView, Source, Trained};
use serde_json::Value;
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

const HOST: &str = "mail.example.net";
const BASE: &str = "/antispam/engine/models";

fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}

struct Env {
    _dir: TempDir,
    mail: Mail,
    engine: Arc<Engine>,
    models: Models,
    router: Router,
}

struct Reply {
    status: StatusCode,
    body: Value,
}

fn settings(bits: u8) -> Settings {
    let mut settings = Settings::default();
    settings.ml.min_samples = 20;
    settings.ml.dimension_bits = bits;
    settings.ml.epochs = 3;
    settings
}

async fn env_with(engine: bool) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let mail = Mail::new(
        Arc::new(store),
        Arc::new(FsBlobStore::new(dir.path().join("blobs"))),
    );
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
    let analyzer = Arc::new(MlAnalyzer::new());
    let spam_engine = Arc::new(Engine::new(
        settings(12),
        1,
        vec![analyzer.clone() as Arc<dyn SpamAnalyzer>],
        Arc::new(Metrics::default()),
    ));
    let models = Models::new(&mail, spam_engine.clone(), analyzer, "node-a");
    let mut admin = Admin::new(mail.clone(), HOST);
    if engine {
        admin = admin.with_spam_models(models.clone());
    }
    Env {
        _dir: dir,
        mail,
        engine: spam_engine,
        models,
        router: rp_admin_api::router(admin),
    }
}

impl Env {
    async fn send(&self, method: &str, path: &str, who: Option<&str>) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("{BASE}{path}"))
            .body(Body::empty())
            .unwrap();
        if let Some(who) = who {
            let account = self
                .mail
                .authenticate(&format!("{who}@example.org"), test_password().into())
                .await
                .unwrap()
                .unwrap();
            request.extensions_mut().insert(Caller {
                account,
                session_token: "t".into(),
            });
        }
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

    async fn root(&self, method: &str, path: &str) -> Reply {
        self.send(method, path, Some("root")).await
    }

    async fn feed(&self, per_class: usize) {
        let listener = self.models.corpus_listener();
        for i in 0..per_class {
            for (spam, label) in [(true, Label::Spam), (false, Label::Ham)] {
                let raw = message(i, spam);
                let view = MessageView::parse(raw.as_bytes(), &Limits::default());
                listener
                    .trained(&Trained {
                        view: &view,
                        raw: raw.as_bytes(),
                        label,
                        previous: None,
                        source: Source::Admin,
                        account: None,
                        org: None,
                        domain: None,
                        given_at: std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |d| d.as_secs() as i64),
                    })
                    .await
                    .unwrap();
            }
        }
    }

    /// Queues a training through the API and runs it.
    async fn train(&self) -> Value {
        let reply = self.root("POST", "/train").await;
        assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
        self.models.run_one_job().await.unwrap();
        reply.body
    }
}

fn message(i: usize, spam: bool) -> String {
    if spam {
        format!(
            "From: w{i}@win.example\r\nSubject: Claim your prize {i}\r\nMessage-ID: <s{i}@w>\r\n\r\n\
             winner cash bitcoin casino claim now {i} https://win-big.xyz/{i}\r\n"
        )
    } else {
        format!(
            "From: ana@example.org\r\nSubject: Project notes {i}\r\nMessage-ID: <h{i}@e>\r\n\r\n\
             here are the agenda and the minutes of the project meeting {i}\r\n"
        )
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_server_admins_reach_the_model_endpoints() {
    let env = env_with(true).await;
    for (method, path) in [
        ("GET", ""),
        ("POST", "/train"),
        ("POST", "/some-id/activate"),
    ] {
        let anonymous = env.send(method, path, None).await;
        assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED, "{path}");
        let domain_admin = env.send(method, path, Some("dana")).await;
        assert_eq!(domain_admin.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(domain_admin.body["code"], "admin.forbidden");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_engine_the_endpoints_say_so() {
    let env = env_with(false).await;
    let reply = env.root("GET", "").await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert_eq!(reply.body["code"], "antispam.engine_unavailable");
}

#[tokio::test(flavor = "multi_thread")]
async fn training_lists_activates_and_rolls_back_versions() {
    let env = env_with(true).await;
    let empty = env.root("GET", "").await;
    assert_eq!(empty.status, StatusCode::OK);
    assert_eq!(empty.body["items"], serde_json::json!([]));
    assert_eq!(empty.body["corpus"]["spam"], 0);
    assert_eq!(empty.body["minSamples"], 20);
    assert_eq!(empty.body["dimensionBits"], 12);
    assert_eq!(empty.body["installedVersion"], Value::Null);

    // Too few samples: the job is accepted and fails.
    let job = env.train().await;
    assert_eq!(job["kind"], "train-model");
    assert_eq!(job["state"], "queued");
    assert_eq!(job["createdBy"], "root@example.org");
    assert_eq!(
        env.root("GET", "").await.body["items"],
        serde_json::json!([])
    );

    env.feed(30).await;
    env.train().await;
    let listed = env.root("GET", "").await.body;
    let first = listed["items"][0].clone();
    assert_eq!(first["active"], true);
    assert_eq!(first["dimensionBits"], 12);
    assert_eq!(first["samples"], 60);
    assert!(first["metrics"]["validation"]["accuracy"].is_number());
    assert_eq!(first["metrics"]["judgement"]["activate"], true);
    assert_eq!(listed["installedVersion"], first["version"]);
    assert_eq!(listed["corpus"]["spam"], 30);
    assert!(listed["corpus"]["newest"].is_string());

    // A second version, then back to the first.
    env.train().await;
    let listed = env.root("GET", "").await.body;
    assert_eq!(listed["items"].as_array().unwrap().len(), 2);
    let second = listed["items"][0].clone();
    assert!(second["version"].as_i64() > first["version"].as_i64());
    assert_eq!(second["metrics"]["comparedWith"], first["version"]);
    let id = first["id"].as_str().unwrap();
    let rolled = env.root("POST", &format!("/{id}/activate")).await;
    assert_eq!(rolled.status, StatusCode::OK, "{}", rolled.body);
    assert_eq!(rolled.body["active"], true);
    assert_eq!(rolled.body["id"], first["id"]);
    let listed = env.root("GET", "").await.body;
    assert_eq!(listed["installedVersion"], first["version"]);
    assert_eq!(listed["items"][0]["active"], false);

    let missing = env.root("POST", "/nope/activate").await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    // A version of other dimension bits than the settings' is refused.
    env.engine.set_settings(settings(13), 2);
    env.train().await;
    env.engine.set_settings(settings(12), 3);
    let listed = env.root("GET", "").await.body;
    let wide = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["dimensionBits"] == 13)
        .unwrap()
        .clone();
    let refused = env
        .root(
            "POST",
            &format!("/{}/activate", wide["id"].as_str().unwrap()),
        )
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(refused.body["code"], "model.dimension_bits");
}

#[tokio::test]
async fn the_openapi_document_has_the_model_endpoints() {
    let document = rp_admin_api::openapi().to_json().unwrap();
    for path in [
        "/api/admin/antispam/engine/models",
        "/api/admin/antispam/engine/models/train",
        "/api/admin/antispam/engine/models/{id}/activate",
    ] {
        assert!(document.contains(path), "{path}");
    }
}
