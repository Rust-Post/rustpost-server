//! "Content filter: Bayes and training" of the admin API through the real
//! web router, with a disposable PostgreSQL store.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rp_blob::FsBlobStore;
use rp_mail::Mail;
use rp_mail::admin::{Grant, NewUser};
use rp_mail::spam_bayes::SpamBayes;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tower::ServiceExt;

const HOST: &str = "mail.example.net";
const BASE: &str = "/api/admin/antispam/engine";

fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}

struct Env {
    _dir: TempDir,
    router: Router,
    mail: Mail,
    /// The store under `mail`, for jobs of other kinds.
    store: Arc<rp_store_postgres::PostgresStore>,
    root: String,
    dana: String,
}

struct Reply {
    status: StatusCode,
    body: Value,
}

impl Reply {
    fn ok(self) -> Value {
        assert!(self.status.is_success(), "{} {}", self.status, self.body);
        self.body
    }

    fn field_error(&self) -> (String, String) {
        assert_eq!(
            self.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            self.body
        );
        let e = &self.body["errors"][0];
        (
            e["field"].as_str().unwrap().to_owned(),
            e["code"].as_str().unwrap().to_owned(),
        )
    }
}

fn message(n: usize) -> String {
    format!(
        "Message-ID: <{n}@sender.test>\r\nFrom: a@sender.test\r\nSubject: cheap {n}\r\n\r\ncheap pills {n}\r\n"
    )
}

async fn env(with_bayes: bool) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(store.clone(), Arc::new(blobs));
    mail.create_domain("example.org").await.unwrap();
    for (address, grants) in [
        ("root@example.org", vec![Grant::server_admin()]),
        ("dana@example.org", vec![Grant::domain_admin("example.org")]),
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
    if with_bayes {
        let engine = Arc::new(rp_spam::Engine::new(
            rp_spam::Settings::default(),
            1,
            vec![],
            Arc::new(rp_spam::Metrics::default()),
        ));
        config.spam_bayes = Some(SpamBayes::new(mail.clone(), engine, vec![], "node-a"));
    }
    let router = rp_http::router(mail.clone(), &config).unwrap();
    let mut env = Env {
        _dir: dir,
        router,
        mail,
        store,
        root: String::new(),
        dana: String::new(),
    };
    env.root = env.login("root").await;
    env.dana = env.login("dana").await;
    env
}

impl Env {
    async fn raw(
        &self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
        cookie: &str,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", HOST);
        if method != "GET" {
            request = request.header("x-rustpost-request", "1");
        }
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        if !cookie.is_empty() {
            request = request.header("cookie", cookie);
        }
        let mut request = request.body(Body::from(body)).unwrap();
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
        Reply { status, body }
    }

    async fn send(&self, method: &str, path: &str, body: Option<Value>, cookie: &str) -> Reply {
        let (content_type, bytes) = match body {
            Some(body) => (Some("application/json"), body.to_string().into_bytes()),
            None => (None, Vec::new()),
        };
        self.raw(method, path, content_type, bytes, cookie).await
    }

    async fn login(&self, local: &str) -> String {
        let body = json!({"username": format!("{local}@example.org"), "password": test_password()});
        let reply = self.send("POST", "/api/auth/login", Some(body), "").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body["cookie"].as_str().unwrap().to_owned()
    }

    async fn get(&self, path: &str) -> Reply {
        self.send("GET", &format!("{BASE}{path}"), None, &self.root)
            .await
    }

    async fn post(&self, path: &str, body: Value) -> Reply {
        self.send("POST", &format!("{BASE}{path}"), Some(body), &self.root)
            .await
    }

    async fn wait(&self, id: &str) -> Value {
        for _ in 0..300 {
            let job = self.get(&format!("/jobs/{id}")).await.ok();
            if job["state"] != "running" && job["state"] != "queued" {
                return job;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("job {id} never ended");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_server_admins_reach_bayes_and_training() {
    let env = env(true).await;
    for (method, path, body) in [
        ("GET", "/bayes", None),
        (
            "POST",
            "/bayes/reset",
            Some(json!({"scope": "all", "confirm": "RESET"})),
        ),
        (
            "POST",
            "/train/mailbox",
            Some(json!({"account": "root@example.org", "mailbox": "Junk", "label": "spam"})),
        ),
        ("GET", "/jobs", None),
        ("GET", "/jobs/x", None),
        ("POST", "/jobs/x/cancel", None),
    ] {
        let path = format!("{BASE}{path}");
        let reply = env.send(method, &path, body.clone(), &env.dana).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method} {path}");
        let reply = env.send(method, &path, body, "").await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
    let reply = env
        .raw(
            "POST",
            &format!("{BASE}/train?label=spam"),
            Some("message/rfc822"),
            b"x".to_vec(),
            &env.dana,
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_classifier_the_endpoints_answer_409() {
    let env = env(false).await;
    let reply = env.get("/bayes").await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert_eq!(reply.body["code"], "bayes.unavailable");
}

#[tokio::test(flavor = "multi_thread")]
async fn files_train_global_and_stats_and_resets_follow() {
    let env = env(true).await;
    // A raw MBOX body, label and format in the query.
    let mut mbox = String::new();
    for n in 0..3 {
        mbox.push_str("From a@sender.test Mon Jan  1 00:00:00 2024\n");
        mbox.push_str(&message(n));
        mbox.push('\n');
    }
    let reply = env
        .raw(
            "POST",
            &format!("{BASE}/train?label=spam&format=mbox"),
            Some("application/mbox"),
            mbox.into_bytes(),
            &env.root,
        )
        .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    assert_eq!(reply.body["kind"], "train-file");
    assert_eq!(reply.body["params"]["format"], "mbox");
    assert_eq!(reply.body["createdBy"], "root@example.org");
    let job = env.wait(reply.body["id"].as_str().unwrap()).await;
    assert_eq!(job["state"], "done", "{job}");
    assert_eq!(job["progress"]["trained"], 3);

    // A multipart form with an EML file.
    let form = format!(
        "--b0\r\nContent-Disposition: form-data; name=\"label\"\r\n\r\nham\r\n\
         --b0\r\nContent-Disposition: form-data; name=\"format\"\r\n\r\neml\r\n\
         --b0\r\nContent-Disposition: form-data; name=\"file\"; filename=\"m.eml\"\r\n\
         Content-Type: message/rfc822\r\n\r\n{}\r\n--b0--\r\n",
        message(10)
    );
    let reply = env
        .raw(
            "POST",
            &format!("{BASE}/train"),
            Some("multipart/form-data; boundary=b0"),
            form.into_bytes(),
            &env.root,
        )
        .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    let job = env.wait(reply.body["id"].as_str().unwrap()).await;
    assert_eq!(job["progress"]["trained"], 1, "{job}");

    let stats = env.get("/bayes").await.ok();
    assert_eq!(stats["kinds"][0]["kind"], "global");
    assert_eq!(stats["kinds"][0]["spam"], 3);
    assert_eq!(stats["kinds"][0]["ham"], 1);
    assert!(stats["tokens"].as_u64().unwrap() > 0);
    assert_eq!(stats["top"][0]["kind"], "global");
    assert!(stats["top"][0]["lastTrained"].is_string());
    let jobs = env.get("/jobs").await.ok();
    assert_eq!(jobs["items"].as_array().unwrap().len(), 2);

    // Bad requests.
    let reply = env
        .raw(
            "POST",
            &format!("{BASE}/train?format=eml"),
            Some("message/rfc822"),
            message(1).into_bytes(),
            &env.root,
        )
        .await;
    assert_eq!(
        reply.field_error(),
        ("label".into(), "value.required".into())
    );
    let reply = env
        .raw(
            "POST",
            &format!("{BASE}/train?label=spam&format=zip"),
            Some("message/rfc822"),
            message(1).into_bytes(),
            &env.root,
        )
        .await;
    assert_eq!(
        reply.field_error(),
        ("format".into(), "value.invalid".into())
    );
    let reply = env
        .raw(
            "POST",
            &format!("{BASE}/train?label=spam"),
            Some("message/rfc822"),
            Vec::new(),
            &env.root,
        )
        .await;
    assert_eq!(reply.field_error(), ("file".into(), "file.empty".into()));

    // Resets want the word.
    let reply = env.post("/bayes/reset", json!({"scope": "all"})).await;
    assert_eq!(
        reply.field_error(),
        ("confirm".into(), "confirm.required".into())
    );
    let reply = env
        .post(
            "/bayes/reset",
            json!({"scope": "everything", "confirm": "RESET"}),
        )
        .await;
    assert_eq!(
        reply.field_error(),
        ("scope".into(), "scope.invalid".into())
    );
    let reply = env
        .post(
            "/bayes/reset",
            json!({"scope": "user:nobody@example.org", "confirm": "RESET"}),
        )
        .await;
    assert_eq!(reply.field_error(), ("scope".into(), "user.unknown".into()));
    let reply = env
        .post(
            "/bayes/reset",
            json!({"scope": "global", "confirm": "RESET"}),
        )
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let stats = env.get("/bayes").await.ok();
    assert_eq!(stats["kinds"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn mailbox_jobs_are_queued_listed_and_cancelled() {
    let env = env(true).await;
    let root = env
        .mail
        .lookup_recipient("root@example.org")
        .await
        .unwrap()
        .unwrap();
    env.mail
        .deliver_junk(&root, Arc::new(message(1).into_bytes()))
        .await
        .unwrap();
    let reply = env
        .post(
            "/train/mailbox",
            json!({"account": "root@example.org", "mailbox": "Junk", "label": "spam"}),
        )
        .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    assert_eq!(reply.body["kind"], "train-mailbox");
    assert_eq!(reply.body["state"], "queued");
    assert_eq!(reply.body["params"]["mailbox"], "Junk");
    let id = reply.body["id"].as_str().unwrap().to_owned();
    let job = env.get(&format!("/jobs/{id}")).await.ok();
    assert_eq!(job["id"], id.as_str());
    let reply = env
        .post(&format!("/jobs/{id}/cancel"), json!({}))
        .await
        .ok();
    assert_eq!(reply["state"], "cancelled");
    let reply = env.post(&format!("/jobs/{id}/cancel"), json!({})).await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert_eq!(reply.body["code"], "job.ended");
    assert_eq!(env.get("/jobs/nope").await.status, StatusCode::NOT_FOUND);

    let reply = env
        .post(
            "/train/mailbox",
            json!({"account": "nobody@example.org", "mailbox": "Junk", "label": "spam"}),
        )
        .await;
    assert_eq!(
        reply.field_error(),
        ("account".into(), "account.unknown".into())
    );
    let reply = env
        .post(
            "/train/mailbox",
            json!({"account": "root@example.org", "mailbox": "Nope", "label": "spam"}),
        )
        .await;
    assert_eq!(
        reply.field_error(),
        ("mailbox".into(), "mailbox.unknown".into())
    );
    let reply = env
        .post(
            "/train/mailbox",
            json!({"account": "root@example.org", "mailbox": "Junk", "label": "maybe"}),
        )
        .await;
    assert_eq!(
        reply.field_error(),
        ("label".into(), "value.invalid".into())
    );
}

#[test]
fn the_openapi_document_lists_the_bayes_endpoints() {
    let doc = rp_admin_api::openapi();
    let paths: Vec<&String> = doc.paths.paths.keys().collect();
    for path in [
        "/api/admin/antispam/engine/bayes",
        "/api/admin/antispam/engine/bayes/reset",
        "/api/admin/antispam/engine/train",
        "/api/admin/antispam/engine/train/mailbox",
        "/api/admin/antispam/engine/jobs",
        "/api/admin/antispam/engine/jobs/{id}",
        "/api/admin/antispam/engine/jobs/{id}/cancel",
    ] {
        assert!(paths.iter().any(|p| *p == path), "{path}");
    }
}

/// The Bayes job endpoints see and cancel Bayes jobs only: a model
/// training (another lane's job) is not theirs.
#[tokio::test(flavor = "multi_thread")]
async fn other_kinds_of_jobs_are_not_found() {
    use rp_store::Store;
    let env = env(true).await;
    env.store
        .spam()
        .create_spam_job(rp_store::spam::SpamJobRecord {
            id: "model-1".into(),
            kind: rp_store::spam::JOB_TRAIN_MODEL.into(),
            state: rp_store::spam::JOB_QUEUED.into(),
            params: "{}".into(),
            progress: "{}".into(),
            error: None,
            created_by: "root@example.org".into(),
            created_at: 1,
            updated_at: 1,
            owner: None,
            lease_until: None,
        })
        .await
        .unwrap();
    assert_eq!(env.get("/jobs/model-1").await.status, StatusCode::NOT_FOUND);
    let reply = env.post("/jobs/model-1/cancel", json!({})).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND, "{}", reply.body);
    assert_eq!(env.get("/jobs").await.ok()["items"], json!([]));
    let job = env.store.spam().spam_job("model-1").await.unwrap().unwrap();
    assert_eq!(job.state, rp_store::spam::JOB_QUEUED);
}

/// The Bayes numbers show each learner's retellings, from the store, so
/// any node answers the same.
#[tokio::test(flavor = "multi_thread")]
async fn learners_still_to_tell_are_shown() {
    use rp_store::Store;
    use rp_store::spam::{
        BayesScopeKey, BayesTraining, SpamFeedbackRecord, SpamTellOutcome, SpamTellRetry,
    };
    let env = env(true).await;
    let none = env.get("/bayes").await.ok();
    assert_eq!(
        (
            none["learners"].clone(),
            none["learnersUnavailable"].clone()
        ),
        (json!([]), json!(false))
    );
    let root = env
        .mail
        .lookup_recipient("root@example.org")
        .await
        .unwrap()
        .unwrap();
    let spam = env.store.spam();
    for (id, email) in [("01", 1), ("02", 2)] {
        spam.add_spam_feedback(vec![SpamFeedbackRecord {
            id: id.into(),
            account: root.id,
            email,
            label: "spam".into(),
            source: "user".into(),
            mailbox_role: None,
            created_at: 1,
            state: "pending".into(),
            attempts: 0,
            error: None,
            previous: None,
            processed_at: None,
        }])
        .await
        .unwrap();
        spam.bayes_train(BayesTraining {
            scopes: vec![BayesScopeKey::new("user", &root.id.to_string())],
            digest: vec![email as u8; 32],
            label: "spam".into(),
            source: "user".into(),
            hashes: vec![1],
            now: 1,
            feedback: Some(id.into()),
        })
        .await
        .unwrap();
        let retry = SpamTellRetry {
            listener: "rspamd".into(),
            error: "down".into(),
            next_try: 0,
            stalled: false,
        };
        spam.finish_spam_feedback(id, vec![retry], 1).await.unwrap();
    }
    spam.settle_spam_tell("01", "rspamd", SpamTellOutcome::GivenUp)
        .await
        .unwrap();
    let stats = env.get("/bayes").await.ok();
    assert_eq!(
        stats["learners"],
        json!([{ "learner": "rspamd", "retrying": 1, "stalled": 0, "retold": 0, "givenUp": 1 }])
    );
}

/// Review U1: when the learners' counts cannot be read, the answer says
/// so; it is not what a healthy server with nothing to show answers, and
/// the Bayes numbers still come back.
#[tokio::test(flavor = "multi_thread")]
async fn unreadable_learners_are_not_all_is_well() {
    let env = env(true).await;
    let healthy = env.get("/bayes").await.ok();
    assert_eq!(healthy["learners"], json!([]));
    assert_eq!(healthy["learnersUnavailable"], false);
    env.store
        .execute_sql(
            "INSERT INTO spam_learner_count (listener, retold, given_up) VALUES ('rspamd', 0, 3)",
        )
        .await;
    let shown = env.get("/bayes").await.ok();
    assert_eq!(shown["learners"][0]["givenUp"], 3, "{shown}");
    // The learners' table cannot be read any more.
    env.store
        .execute_sql("ALTER TABLE spam_learner_count RENAME TO spam_learner_count_gone")
        .await;
    let broken = env.get("/bayes").await.ok();
    assert_eq!(broken["learners"], Value::Null, "{broken}");
    assert_eq!(broken["learnersUnavailable"], true, "{broken}");
    assert_eq!(
        broken["pendingFeedback"], 0,
        "the Bayes numbers stand: {broken}"
    );
}
