//! The content filter's settings, rules, test, statistics, domain
//! policies, quarantine and export through the real web router, with a
//! disposable PostgreSQL store and a fake analyzer.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rp_blob::FsBlobStore;
use rp_mail::Mail;
use rp_mail::admin::{Grant, NewUser};
use rp_mail::spam::{QuarantineNew, SpamRuntime};
use rp_spam::{BoxFuture, Failure, Hit, Input, Kind, Output, SpamAnalyzer};
use rp_store::Store;
use serde_json::{Value, json};
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

const HOST: &str = "mail.example.net";
const BASE: &str = "/api/admin/antispam/engine";

fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}

/// Fires HTML_ONLY for anything that says `<html`.
struct Fake;

impl SpamAnalyzer for Fake {
    fn name(&self) -> &'static str {
        rp_spam::catalog::HEURISTICS
    }
    fn kind(&self) -> Kind {
        Kind::Cpu
    }
    fn analyze<'a>(&'a self, input: &'a Input) -> BoxFuture<'a, Result<Output, Failure>> {
        Box::pin(async move {
            let html = input.view.html.is_some();
            Ok(Output {
                hits: if html {
                    vec![Hit::new("HTML_ONLY", "html")]
                } else {
                    Vec::new()
                },
                ..Output::default()
            })
        })
    }
}

struct Env {
    _dir: TempDir,
    router: Router,
    mail: Mail,
    store: Arc<dyn Store>,
    root: String,
    dana: String,
    ana: String,
}

struct Reply {
    status: StatusCode,
    body: Value,
    text: String,
}

impl Reply {
    fn ok(self) -> Value {
        assert!(self.status.is_success(), "{} {}", self.status, self.text);
        self.body
    }

    fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or("")
    }

    fn fields(&self) -> Vec<&str> {
        assert_eq!(
            self.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            self.text
        );
        self.body["errors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["field"].as_str().unwrap())
            .collect()
    }
}

async fn env(with_engine: bool) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn Store> = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(store.clone(), Arc::new(blobs));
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
    if with_engine {
        let runtime = Arc::new(SpamRuntime::new(vec![Arc::new(Fake)]));
        mail.load_spam(&runtime).await.unwrap();
        config.spam = Some(runtime);
        config.metrics_token = Some("scrape-token".into());
    }
    let router = rp_http::router(mail.clone(), &config).unwrap();
    let mut env = Env {
        _dir: dir,
        router,
        mail,
        store,
        root: String::new(),
        dana: String::new(),
        ana: String::new(),
    };
    env.root = env.login("root@example.org").await;
    env.dana = env.login("dana@example.org").await;
    env.ana = env.login("ana@example.org").await;
    env
}

impl Env {
    async fn send(&self, method: &str, path: &str, body: Option<Value>, cookie: &str) -> Reply {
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
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let mut body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if let Some(cookie) = cookie {
            body = json!({ "cookie": cookie });
        }
        Reply { status, body, text }
    }

    async fn login(&self, user: &str) -> String {
        let body = json!({"username": user, "password": test_password()});
        let reply = self.send("POST", "/api/auth/login", Some(body), "").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
        reply.body["cookie"].as_str().unwrap().to_owned()
    }

    async fn root(&self, method: &str, path: &str, body: Option<Value>) -> Reply {
        self.send(method, &format!("{BASE}{path}"), body, &self.root)
            .await
    }
}

#[tokio::test]
async fn settings_save_with_compare_and_set() {
    let env = env(true).await;
    let first = env.root("GET", "/settings", None).await.ok();
    assert_eq!(
        (first["version"].as_i64(), first["source"].as_str()),
        (Some(0), Some("default"))
    );
    assert_eq!(first["settings"]["mode"], "native");
    assert_eq!(first["analyzers"], json!(["heuristics"]));
    let mut settings = first["settings"].clone();
    settings["contentReject"] = json!(true);
    settings["rspamd"]["password"] = json!("s3cret");
    let saved = env
        .root(
            "PUT",
            "/settings",
            Some(json!({ "settings": settings, "expectedVersion": 0 })),
        )
        .await
        .ok();
    assert_eq!(saved["version"], 1);
    assert_eq!(saved["settings"]["rspamd"]["password"], "********");
    // A stale version loses.
    let stale = env
        .root(
            "PUT",
            "/settings",
            Some(json!({ "settings": settings, "expectedVersion": 0 })),
        )
        .await;
    assert_eq!(
        (stale.status, stale.code()),
        (StatusCode::CONFLICT, "engine.settings_changed")
    );
    // The redacted password keeps the saved one.
    let mut again = saved["settings"].clone();
    again["observe"] = json!(true);
    env.root(
        "PUT",
        "/settings",
        Some(json!({ "settings": again, "expectedVersion": 1 })),
    )
    .await
    .ok();
    let stored = env.mail.spam_settings().await.unwrap();
    assert_eq!(stored.settings.rspamd.password, "s3cret");
    assert!(stored.settings.observe && stored.settings.content_reject);
    // Every invalid field is named.
    let bad = env
        .root(
            "PUT",
            "/settings",
            Some(json!({ "settings": { "limits": { "maxUrls": 0 }, "rules": { "NOPE": {} } }, "expectedVersion": 2 })),
        )
        .await;
    let fields = bad.fields();
    assert!(
        fields.contains(&"limits.maxUrls") && fields.contains(&"rules.NOPE"),
        "{fields:?}"
    );
    // Only server admins.
    let denied = env
        .send("GET", &format!("{BASE}/settings"), None, &env.dana)
        .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn rules_show_their_weights_and_reset() {
    let env = env(true).await;
    let mut settings = env.root("GET", "/settings", None).await.ok()["settings"].clone();
    settings["rules"] = json!({ "HTML_ONLY": { "weight": 2.5 }, "URL_IP": { "enabled": false } });
    env.root(
        "PUT",
        "/settings",
        Some(json!({ "settings": settings, "expectedVersion": 0 })),
    )
    .await
    .ok();
    let rules = env.root("GET", "/rules", None).await.ok();
    let rule = |id: &str| {
        rules["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(
        (
            rule("HTML_ONLY")["weight"].as_f64(),
            rule("HTML_ONLY")["customized"].as_bool()
        ),
        (Some(2.5), Some(true))
    );
    assert_eq!(rule("URL_IP")["enabled"], false);
    assert_eq!(rule("BAYES_HAM")["defaultWeight"], -2.0);
    env.root(
        "POST",
        "/settings/reset-weights",
        Some(json!({ "expectedVersion": 1 })),
    )
    .await
    .ok();
    let rules = env.root("GET", "/rules", None).await.ok();
    let rule = |id: &str| {
        rules["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(rule("HTML_ONLY")["weight"], 0.5);
    assert_eq!(rule("URL_IP")["enabled"], false);
}

#[tokio::test]
async fn the_test_scores_without_delivering() {
    let env = env(true).await;
    let raw = "From: x@sender.test\nTo: ana@example.org\nSubject: Hi\nContent-Type: text/html\n\n<html><p>Hello</p></html>\n";
    let analysis = env
        .root(
            "POST",
            "/analyze",
            Some(json!({ "raw": raw, "envelope": { "rcpt": ["ana@example.org"] } })),
        )
        .await
        .ok();
    let engine = &analysis["engine"];
    assert_eq!(engine["signals"][0]["rule"], "HTML_ONLY");
    assert_eq!(engine["recipients"][0]["rcpt"], "ana@example.org");
    assert_eq!(engine["recipients"][0]["disposition"], "inbox");
    assert_eq!(analysis["auth"]["verified"], false);
    assert_eq!(analysis["message"]["subject"], "Hi");
    // Nothing reached a mailbox.
    let ana = env
        .store
        .account_by_login("ana@example.org")
        .await
        .unwrap()
        .unwrap();
    let inbox = env.mail.mailbox(ana.id, "INBOX").await.unwrap().unwrap();
    assert!(
        env.mail
            .messages(ana.id, inbox.id)
            .await
            .unwrap()
            .is_empty()
    );
    let unknown = env
        .root(
            "POST",
            "/analyze",
            Some(json!({ "raw": raw, "envelope": { "rcpt": ["nobody@example.org"] } })),
        )
        .await;
    assert_eq!(unknown.fields(), ["envelope.rcpt[0]"]);
    let empty = env
        .root("POST", "/analyze", Some(json!({ "raw": " " })))
        .await;
    assert_eq!(empty.fields(), ["raw"]);
    // The statistics and metrics of this node.
    let stats = env.root("GET", "/stats", None).await.ok();
    // A test is not mail: the node's numbers do not count it.
    assert!(stats["analyzers"].as_array().unwrap().is_empty(), "{stats}");
    let metrics = env.root("GET", "/metrics", None).await;
    assert_eq!(metrics.status, StatusCode::OK);
    assert!(
        metrics
            .text
            .contains("# TYPE rustpost_spam_messages_total counter")
            && !metrics.text.contains("analyzer=\"heuristics\""),
        "{}",
        metrics.text
    );
}

#[tokio::test]
async fn domain_admins_set_their_domains_policy() {
    let env = env(true).await;
    let path = format!("{BASE}/domains/example.org");
    let reply = env
        .send(
            "PUT",
            &path,
            Some(json!({ "junkThreshold": 4.0, "quarantineThreshold": 9.0 })),
            &env.dana,
        )
        .await;
    assert_eq!(reply.ok()["policy"]["junkThreshold"], 4.0);
    let other = env
        .send(
            "PUT",
            &format!("{BASE}/domains/other.org"),
            Some(json!({})),
            &env.dana,
        )
        .await;
    assert_eq!(other.status, StatusCode::FORBIDDEN);
    let user = env.send("GET", &path, None, &env.ana).await;
    assert_eq!(user.status, StatusCode::FORBIDDEN);
    let bad = env
        .send(
            "PUT",
            &path,
            Some(json!({ "junkThreshold": 9.0, "rejectThreshold": 8.0 })),
            &env.dana,
        )
        .await;
    assert_eq!(bad.fields(), ["rejectThreshold"]);
    let list = env
        .send("GET", &format!("{BASE}/domains"), None, &env.dana)
        .await
        .ok();
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        env.send("DELETE", &path, None, &env.dana).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        env.send("GET", &path, None, &env.dana).await.ok()["policy"],
        json!({})
    );
    let missing = env.root("GET", "/domains/nowhere.test", None).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn quarantine_lists_releases_once_and_respects_domains() {
    let env = env(true).await;
    let settings = env.mail.spam_settings().await.unwrap().settings;
    let mut ids = Vec::new();
    for login in ["ana@example.org", "otto@other.org"] {
        let account = env.store.account_by_login(login).await.unwrap().unwrap();
        let id = env
            .mail
            .quarantine_message(
                &settings,
                QuarantineNew {
                    org: account.org_id,
                    account: account.id,
                    rcpt: login,
                    sender: "spam@bad.test",
                    subject: Some("Win".into()),
                    score: 9.5,
                    reason: "score",
                    trace_id: None,
                    raw: Arc::new(b"Subject: Win\r\n\r\nbody\r\n".to_vec()),
                },
            )
            .await
            .unwrap();
        ids.push(id);
    }
    let all = env.root("GET", "/quarantine", None).await.ok();
    assert_eq!(all["items"].as_array().unwrap().len(), 2);
    let dana = env
        .send("GET", &format!("{BASE}/quarantine"), None, &env.dana)
        .await
        .ok();
    assert_eq!(dana["items"].as_array().unwrap().len(), 1);
    assert_eq!(dana["items"][0]["rcpt"], "ana@example.org");
    // Otto's message is not hers to see or release.
    let hidden = env
        .send(
            "POST",
            &format!("{BASE}/quarantine/{}/release", ids[1]),
            None,
            &env.dana,
        )
        .await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    let raw = env
        .send(
            "GET",
            &format!("{BASE}/quarantine/{}/raw", ids[0]),
            None,
            &env.dana,
        )
        .await;
    assert_eq!(raw.status, StatusCode::OK);
    assert!(raw.text.starts_with("Subject: Win"));
    let released = env
        .send(
            "POST",
            &format!("{BASE}/quarantine/{}/release", ids[0]),
            None,
            &env.dana,
        )
        .await;
    assert_eq!(released.ok()["rcpt"], "ana@example.org");
    let again = env
        .send(
            "POST",
            &format!("{BASE}/quarantine/{}/release", ids[0]),
            None,
            &env.dana,
        )
        .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert_eq!(
        env.root("DELETE", &format!("/quarantine/{}", ids[1]), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert!(
        env.root("GET", "/quarantine", None).await.ok()["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn configurations_export_and_import() {
    let env = env(true).await;
    let mut settings = env.root("GET", "/settings", None).await.ok()["settings"].clone();
    settings["quarantineThreshold"] = json!(9.0);
    settings["rspamd"]["password"] = json!("s3cret");
    env.root(
        "PUT",
        "/settings",
        Some(json!({ "settings": settings, "expectedVersion": 0 })),
    )
    .await
    .ok();
    env.root(
        "PUT",
        "/domains/example.org",
        Some(json!({ "junkThreshold": 4.0 })),
    )
    .await
    .ok();
    let exported = env.root("GET", "/export", None).await.ok();
    assert_eq!(exported["format"], "rustpost-spam-config");
    assert_eq!(exported["settings"]["rspamd"]["password"], "");
    let mut document = exported.clone();
    document["settings"]["quarantineThreshold"] = json!(10.0);
    document["domainPolicies"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "domain": "elsewhere.test", "policy": {} }));
    let result = env
        .root(
            "POST",
            "/import",
            Some(json!({ "document": document, "expectedVersion": 1 })),
        )
        .await
        .ok();
    assert_eq!(result["domainPolicies"], 1);
    assert_eq!(result["skippedDomains"], json!(["elsewhere.test"]));
    let stored = env.mail.spam_settings().await.unwrap().settings;
    assert_eq!(stored.quarantine_threshold, Some(10.0));
    assert_eq!(stored.rspamd.password, "s3cret");
    let wrong = env
        .root(
            "POST",
            "/import",
            Some(json!({ "document": { "format": "other" }, "expectedVersion": 2 })),
        )
        .await;
    assert_eq!(wrong.fields(), ["format"]);
}

#[tokio::test]
async fn without_the_engine_its_endpoints_say_so() {
    let env = env(false).await;
    let reply = env.root("GET", "/settings", None).await;
    assert_eq!(
        (reply.status, reply.code()),
        (StatusCode::CONFLICT, "engine.unavailable")
    );
}

#[tokio::test]
async fn users_set_their_own_spam_preferences() {
    let env = env(true).await;
    let path = "/api/spam/preferences";
    let first = env.send("GET", path, None, &env.ana).await.ok();
    // The account the answer is for, so a page notices another sign-in.
    let ana_id = env
        .store
        .account_by_login("ana@example.org")
        .await
        .unwrap()
        .unwrap()
        .id
        .to_string();
    assert_eq!(
        first,
        json!({ "sensitivity": "normal", "quarantine": true, "accountId": ana_id })
    );
    let saved = env
        .send(
            "PUT",
            path,
            Some(json!({ "sensitivity": "high", "quarantine": false, "accountId": ana_id })),
            &env.ana,
        )
        .await
        .ok();
    assert_eq!(saved["sensitivity"], "high");
    assert_eq!(env.send("GET", path, None, &env.ana).await.ok(), saved);
    // A page loaded for another account never writes to this one.
    let other = env
        .send("PUT", path, Some(json!({ "sensitivity": "low", "quarantine": true, "accountId": "0193-someone-else" })), &env.ana)
        .await;
    assert_eq!(
        (other.status, other.code()),
        (StatusCode::CONFLICT, "preferences.account_changed")
    );
    assert_eq!(
        env.send("GET", path, None, &env.ana).await.ok()["sensitivity"],
        "high"
    );
    // Dana's are her own.
    assert_eq!(
        env.send("GET", path, None, &env.dana).await.ok()["sensitivity"],
        "normal"
    );
    let bad = env
        .send(
            "PUT",
            path,
            Some(json!({ "sensitivity": "paranoid" })),
            &env.ana,
        )
        .await;
    assert!(bad.status.is_client_error(), "{}", bad.text);
    let anonymous = env.send("GET", path, None, "").await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn prometheus_scrapes_with_the_token_only() {
    let with = env(true).await;
    let off = env(false).await;
    let env = with;
    let scrape = |token: Option<&'static str>| {
        let mut request = Request::builder().uri("/metrics").header("host", HOST);
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let mut request = request.body(Body::empty()).unwrap();
        request
            .extensions_mut()
            .insert(rp_http::Peer("192.0.2.1:50000".parse().unwrap()));
        env.router.clone().oneshot(request)
    };
    assert_eq!(
        scrape(None).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        scrape(Some("scrape-tokeX")).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let ok = scrape(Some("scrape-token")).await.unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let text = ok.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&text).contains("rustpost_spam_messages_total"));
    // Without the filter (or a token) the path is the webmail's, like any
    // other: no metrics, and nothing that tells it apart.
    let get = |path: &'static str| {
        let mut request = Request::builder()
            .uri(path)
            .header("host", HOST)
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(rp_http::Peer("192.0.2.1:50000".parse().unwrap()));
        off.router.clone().oneshot(request)
    };
    let metrics = get("/metrics").await.unwrap();
    let other = get("/no-such-page").await.unwrap();
    assert_eq!(metrics.status(), other.status());
    let body = metrics.into_body().collect().await.unwrap().to_bytes();
    assert!(!String::from_utf8_lossy(&body).contains("rustpost_spam"));
}

#[tokio::test]
async fn domain_admins_reach_only_their_domains() {
    let env = env(true).await;
    env.root(
        "PUT",
        "/domains/other.org",
        Some(json!({ "junkThreshold": 6.0 })),
    )
    .await
    .ok();
    env.root(
        "PUT",
        "/domains/example.org",
        Some(json!({ "junkThreshold": 4.0 })),
    )
    .await
    .ok();
    let as_dana = |method: &'static str, path: String| {
        let env = &env;
        async move {
            env.send(method, &format!("{BASE}{path}"), None, &env.dana)
                .await
        }
    };
    let mine = as_dana("GET", "/domains".into()).await.ok();
    let domains: Vec<&str> = mine["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["domain"].as_str().unwrap())
        .collect();
    assert_eq!(domains, ["example.org"]);
    assert_eq!(
        as_dana("GET", "/domains/other.org".into()).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        as_dana("DELETE", "/domains/other.org".into()).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.root("GET", "/domains/other.org", None).await.ok()["policy"]["junkThreshold"],
        6.0
    );
    // Otto's held message is invisible to her, raw included.
    let settings = env.mail.spam_settings().await.unwrap().settings;
    let otto = env
        .store
        .account_by_login("otto@other.org")
        .await
        .unwrap()
        .unwrap();
    let id = env
        .mail
        .quarantine_message(
            &settings,
            QuarantineNew {
                org: otto.org_id,
                account: otto.id,
                rcpt: "otto@other.org",
                sender: "x@bad.test",
                subject: None,
                score: 9.0,
                reason: "score",
                trace_id: None,
                raw: Arc::new(b"Subject: s\r\n\r\nx\r\n".to_vec()),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        as_dana("GET", format!("/quarantine/{id}/raw")).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        as_dana("DELETE", format!("/quarantine/{id}")).await.status,
        StatusCode::NOT_FOUND
    );
    // The test of a message and the settings are server admins' only.
    let analyze = env
        .send(
            "POST",
            &format!("{BASE}/analyze"),
            Some(json!({ "raw": "Subject: x\n\nx" })),
            &env.dana,
        )
        .await;
    assert_eq!(analyze.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_import_with_a_bad_domain_policy_changes_nothing() {
    let env = env(true).await;
    let mut document = env.root("GET", "/export", None).await.ok();
    document["settings"]["quarantineThreshold"] = json!(10.0);
    document["domainPolicies"] = json!([
        { "domain": "example.org", "policy": { "junkThreshold": 9.0, "rejectThreshold": 8.0 } }
    ]);
    let reply = env
        .root(
            "POST",
            "/import",
            Some(json!({ "document": document, "expectedVersion": 0 })),
        )
        .await;
    assert_eq!(reply.fields(), ["domainPolicies[0].policy"]);
    assert_eq!(
        env.mail
            .spam_settings()
            .await
            .unwrap()
            .settings
            .quarantine_threshold,
        None
    );
    assert_eq!(
        env.root("GET", "/domains/example.org", None).await.ok()["policy"],
        json!({})
    );
}

#[tokio::test]
async fn an_import_for_another_rspamd_asks_for_its_password_again() {
    let env = env(true).await;
    let mut settings = env.root("GET", "/settings", None).await.ok()["settings"].clone();
    settings["rspamd"]["password"] = json!("s3cret");
    env.root(
        "PUT",
        "/settings",
        Some(json!({ "settings": settings, "expectedVersion": 0 })),
    )
    .await
    .ok();
    let mut document = env.root("GET", "/export", None).await.ok();
    document["settings"]["rspamd"]["url"] = json!("http://rspamd.elsewhere.example:11333");
    let result = env
        .root(
            "POST",
            "/import",
            Some(json!({ "document": document, "expectedVersion": 1 })),
        )
        .await
        .ok();
    assert_eq!(result["rspamdPasswordCleared"], true);
    let stored = env.mail.spam_settings().await.unwrap().settings;
    assert_eq!(stored.rspamd.url, "http://rspamd.elsewhere.example:11333");
    assert_eq!(stored.rspamd.password, "");
}
