//! The tracking center and the log endpoint through the real web router.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rp_admin_api::LogBuffer;
use rp_blob::FsBlobStore;
use rp_mail::admin::{Grant, NewUser};
use rp_mail::trace::{AttemptResult, AttemptTrace, InboundOutcome, InboundTrace, TraceClient};
use rp_mail::{Mail, SubmitEnvelope, SubmitOrigin};
use serde_json::{Value, json};
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;
use tracing_subscriber::layer::SubscriberExt;

const HOST: &str = "mail.example.net";
fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}

struct Env {
    _dir: TempDir,
    mail: Mail,
    router: Router,
    logs: LogBuffer,
}

/// Users: `root` (server_admin), `dana` (domain_admin of example.org),
/// `otto` (domain_admin of other.org) and `ana` (no role).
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
        ("otto@other.org", vec![Grant::domain_admin("other.org")]),
        ("ana@example.org", vec![]),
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
    let logs = LogBuffer::new(HOST, 50);
    let mut config = rp_http::Config::new();
    config.allow_insecure_http = true;
    config.hostname = HOST.into();
    config.admin_logs = Some(logs.clone());
    let router = rp_http::router(mail.clone(), &config).unwrap();
    Env {
        _dir: dir,
        mail,
        router,
        logs,
    }
}

impl Env {
    async fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        cookie: Option<&str>,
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
        let cookie = response
            .headers()
            .get("set-cookie")
            .map(|c| c.to_str().unwrap().split(';').next().unwrap().to_owned());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let mut body: Value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        if let Some(cookie) = cookie {
            body["cookie"] = cookie.into();
        }
        (status, body)
    }

    async fn login(&self, address: &str) -> String {
        let body = json!({"username": address, "password": test_password()});
        let (status, body) = self.send("POST", "/api/auth/login", Some(body), None).await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        body["cookie"].as_str().unwrap().to_owned()
    }

    async fn get(&self, path: &str, cookie: &str) -> (StatusCode, Value) {
        self.send("GET", path, None, Some(cookie)).await
    }

    /// The items of a search that must succeed.
    async fn search(&self, query: &str, cookie: &str) -> Vec<Value> {
        let path = format!("/api/admin/tracking/messages{query}");
        let (status, body) = self.get(&path, cookie).await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert!(body.get("total").is_none(), "the trace list has no total");
        body["items"].as_array().unwrap().clone()
    }
}

fn client() -> TraceClient {
    TraceClient {
        ip: "192.0.2.7".parse().unwrap(),
        helo: "mx.remote.test".into(),
        tls: true,
    }
}

fn subjects(items: &[Value]) -> Vec<&str> {
    items
        .iter()
        .map(|item| item["subject"].as_str().unwrap_or("-"))
        .collect()
}

/// Four traces, oldest first: junk mail for ana and otto ("Offer"), mail
/// for otto alone ("Private"), a refused recipient at example.org, and a
/// message ana sent to bob@far.test and otto ("Report") that reached otto
/// and bounced for bob.
async fn seed(env: &Env) -> String {
    let mail = &env.mail;
    let verdict = rp_mail::trace::TraceVerdict {
        action: "junk".into(),
        reason: Some("score".into()),
        score: 6.5,
        tests: vec![rp_mail::trace::TraceTest {
            name: "SPF_FAIL".into(),
            score: 3.0,
        }],
        spf: auth("fail", None, None),
        dkim: vec![auth("pass", Some("s1"), None)],
        dmarc: auth("fail", None, Some("quarantine")),
        dnsbl: None,
        engine: None,
    };
    let both = ["Ana@example.org".to_owned(), "otto@other.org".to_owned()];
    mail.trace_inbound(InboundTrace {
        id: None,
        client: client(),
        sender: "eva@remote.test",
        recipients: &both,
        org: None,
        raw: b"Subject: Offer\r\nMessage-ID: <offer@remote.test>\r\n\r\nx",
        verdict: Some(verdict),
        outcome: InboundOutcome::Stored {
            junk: true,
            delivered: 2,
            reply: "250 2.0.0 message accepted".into(),
            fates: Vec::new(),
        },
        filters: Vec::new(),
    });
    mail.flush_traces().await;
    let otto = ["otto@other.org".to_owned()];
    mail.trace_inbound(InboundTrace {
        id: None,
        client: client(),
        sender: "eva@remote.test",
        recipients: &otto,
        org: None,
        raw: b"Subject: Private\r\n\r\nx",
        verdict: None,
        outcome: InboundOutcome::Stored {
            junk: false,
            delivered: 1,
            reply: "250 2.0.0 message accepted".into(),
            fates: Vec::new(),
        },
        filters: Vec::new(),
    });
    mail.flush_traces().await;
    mail.trace_refused_recipient(
        &client(),
        "eva@remote.test",
        "nadie@example.org",
        None,
        "unknown_recipient",
        "550 5.1.1 unknown recipient",
    );
    mail.flush_traces().await;

    let ana = mail
        .lookup_recipient("ana@example.org")
        .await
        .unwrap()
        .unwrap();
    let envelope = SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: vec!["bob@far.test".into(), "otto@other.org".into()],
    };
    let raw = b"From: ana@example.org\r\nSubject: Report\r\n\r\nx\r\n".to_vec();
    let origin = SubmitOrigin {
        source: "smtp",
        client: Some(("192.0.2.9".parse().unwrap(), "laptop.test".into())),
        tls: true,
    };
    let id = mail
        .submit_from(&ana, envelope, Arc::new(raw), origin)
        .await
        .unwrap()
        .id;
    let at = 1_800_000_000;
    mail.trace_attempt(AttemptTrace {
        queue_id: &id,
        rcpt: "otto@other.org",
        at,
        result: AttemptResult::Delivered,
        local: true,
        remote_host: None,
        remote_ip: None,
        tls: None,
        tls_policy: None,
        reply: "250 2.0.0 delivered to mailbox",
    });
    mail.trace_attempt(AttemptTrace {
        queue_id: &id,
        rcpt: "bob@far.test",
        at,
        result: AttemptResult::Deferred {
            next_attempt_at: at + 300,
        },
        local: false,
        remote_host: Some("mx.far.test"),
        remote_ip: Some("192.0.2.25".parse().unwrap()),
        tls: Some(Some(("TLSv1.3".into(), Some(true)))),
        tls_policy: Some("dane"),
        reply: "451 4.7.1 greylisted",
    });
    mail.flush_traces().await;
    id
}

fn auth(result: &str, selector: Option<&str>, policy: Option<&str>) -> rp_mail::trace::TraceAuth {
    rp_mail::trace::TraceAuth {
        result: result.into(),
        domain: "remote.test".into(),
        selector: selector.map(Into::into),
        policy: policy.map(Into::into),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn search_filters_and_pages() {
    let env = env().await;
    let sent = seed(&env).await;
    let root = env.login("root@example.org").await;

    let all = env.search("", &root).await;
    assert_eq!(subjects(&all), ["Report", "-", "Private", "Offer"]);
    assert_eq!(
        all[3],
        json!({
            "id": all[3]["id"], "time": all[3]["time"],
            "direction": "inbound", "status": "junk", "sender": "eva@remote.test",
            "recipients": ["ana@example.org", "otto@other.org"],
            "subject": "Offer", "messageId": "offer@remote.test", "size": 52,
            "spamScore": 6.5, "queueId": null,
        })
    );
    let time = all[3]["time"].as_str().unwrap();
    assert!(time.ends_with('Z') && time.len() == 20, "{time}");
    assert_eq!(all[0]["id"], sent.as_str());
    assert_eq!(all[0]["queueId"], sent.as_str());
    assert_eq!(all[0]["status"], "deferred");
    assert_eq!(all[0]["spamScore"], Value::Null);
    assert_eq!(
        (&all[1]["status"], &all[1]["size"], &all[1]["messageId"]),
        (&json!("rejected"), &Value::Null, &Value::Null)
    );

    for (query, expected) in [
        ("?direction=outbound", vec!["Report"]),
        ("?direction=inbound&status=rejected", vec!["-"]),
        ("?status=junk", vec!["Offer"]),
        ("?sender=EVA%40remote", vec!["-", "Private", "Offer"]),
        ("?recipient=Far.test", vec!["Report"]),
        ("?recipient=otto", vec!["Report", "Private", "Offer"]),
        ("?q=PRIV", vec!["Private"]),
        ("?messageId=%3Coffer%40remote.test%3E", vec!["Offer"]),
        ("?messageId=offer%40remote.test", vec!["Offer"]),
        ("?from=2100-01-01T00:00:00Z", vec![]),
        (
            "?until=2100-01-01T00:00:00Z&from=2000-01-01T00:00:00Z&limit=2",
            vec!["Report", "-"],
        ),
        ("?status=bounced", vec![]),
    ] {
        let found = env.search(query, &root).await;
        assert_eq!(subjects(&found), expected, "{query}");
    }

    // Pages of one, following the cursor to the end.
    let mut seen = Vec::new();
    let mut path = "/api/admin/tracking/messages?limit=1".to_owned();
    loop {
        let (status, body) = env.get(&path, &root).await;
        assert_eq!(status, StatusCode::OK);
        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        seen.push(items[0]["id"].clone());
        match body["nextCursor"].as_str() {
            Some(cursor) => path = format!("/api/admin/tracking/messages?limit=1&cursor={cursor}"),
            None => break,
        }
    }
    let ids: Vec<Value> = all.iter().map(|t| t["id"].clone()).collect();
    assert_eq!(seen, ids);

    let (status, body) = env
        .get(
            "/api/admin/tracking/messages?status=lost&from=now&cursor=x",
            &root,
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["code"], "request.invalid");
    assert_eq!(
        body["errors"],
        json!([
            {"field": "from", "code": "value.invalid"},
            {"field": "status", "code": "value.invalid"},
            {"field": "cursor", "code": "value.invalid"},
        ])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn one_trace_has_its_whole_timeline() {
    let env = env().await;
    let sent = seed(&env).await;
    let root = env.login("root@example.org").await;
    let all = env.search("", &root).await;

    let path = format!(
        "/api/admin/tracking/messages/{}",
        all[3]["id"].as_str().unwrap()
    );
    let (status, junk) = env.get(&path, &root).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(junk["subject"], "Offer");
    assert_eq!(junk["source"], "smtp");
    assert_eq!(
        junk["client"],
        json!({"ip": "192.0.2.7", "helo": "mx.remote.test", "tls": true})
    );
    assert_eq!(junk["account"], Value::Null);
    assert_eq!(
        junk["verdict"],
        json!({
            "action": "junk", "reason": "score", "score": 6.5,
            "tests": [{"name": "SPF_FAIL", "score": 3.0}],
            "spf": {"result": "fail", "domain": "remote.test"},
            "dkim": [{"result": "pass", "domain": "remote.test", "selector": "s1"}],
            "dmarc": {"result": "fail", "domain": "remote.test", "policy": "quarantine"},
            "dnsbl": null,
        })
    );
    let reply = "250 2.0.0 message accepted";
    assert_eq!(
        junk["deliveries"],
        json!([
            {"recipient": "ana@example.org", "status": "junk", "reply": reply, "nextAttemptAt": null},
            {"recipient": "otto@other.org", "status": "junk", "reply": reply, "nextAttemptAt": null},
        ])
    );
    let time = &junk["time"];
    assert_eq!(
        junk["events"],
        json!([
            {"time": time, "kind": "received", "recipient": null,
             "clientIp": "192.0.2.7", "helo": "mx.remote.test", "tls": true},
            {"time": time, "kind": "filtered", "recipient": null, "action": "junk", "score": 6.5},
            {"time": time, "kind": "delivered", "recipient": "ana@example.org", "mailbox": "junk"},
            {"time": time, "kind": "delivered", "recipient": "otto@other.org", "mailbox": "junk"},
        ])
    );

    let path = format!(
        "/api/admin/tracking/messages/{}",
        all[1]["id"].as_str().unwrap()
    );
    let (_, refused) = env.get(&path, &root).await;
    assert_eq!(refused["verdict"], Value::Null);
    assert_eq!(
        refused["events"],
        json!([{"time": refused["time"], "kind": "rejected", "recipient": "nadie@example.org",
            "stage": "rcpt", "reason": "unknown_recipient",
            "reply": "550 5.1.1 unknown recipient"}])
    );

    let (status, out) = env
        .get(&format!("/api/admin/tracking/messages/{sent}"), &root)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(out["direction"], "outbound");
    assert_eq!(out["account"], "ana@example.org");
    assert_eq!(out["client"]["ip"], "192.0.2.9");
    assert_eq!(
        out["deliveries"],
        json!([
            {"recipient": "bob@far.test", "status": "deferred", "reply": "451 4.7.1 greylisted",
             "nextAttemptAt": "2027-01-15T08:05:00Z"},
            {"recipient": "otto@other.org", "status": "delivered",
             "reply": "250 2.0.0 delivered to mailbox", "nextAttemptAt": null},
        ])
    );
    let events = out["events"].as_array().unwrap();
    let kinds: Vec<&str> = events.iter().map(|e| e["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["submitted", "queued", "attempt", "attempt"]);
    assert_eq!(
        events[0],
        json!({"time": out["time"], "kind": "submitted", "recipient": null,
            "account": "ana@example.org", "source": "smtp", "clientIp": "192.0.2.9", "tls": true})
    );
    assert_eq!(events[1]["queueId"], sent.as_str());
    assert_eq!(
        events[2],
        json!({"time": "2027-01-15T08:00:00Z", "kind": "attempt", "recipient": "otto@other.org",
            "result": "delivered", "local": true, "remoteHost": null, "remoteIp": null,
            "tls": null, "tlsPolicy": null, "reply": "250 2.0.0 delivered to mailbox",
            "nextAttemptAt": null})
    );
    assert_eq!(
        events[3],
        json!({"time": "2027-01-15T08:00:00Z", "kind": "attempt", "recipient": "bob@far.test",
            "result": "deferred", "local": false, "remoteHost": "mx.far.test",
            "remoteIp": "192.0.2.25", "tls": {"version": "TLSv1.3", "verified": true},
            "tlsPolicy": "dane", "reply": "451 4.7.1 greylisted", "nextAttemptAt": "2027-01-15T08:05:00Z"})
    );

    for unknown in [
        "0193a1b2c3d4e5f60718293a4b5c6d7e",
        "nope",
        "0193A1B2C3D4E5F60718293A4B5C6D7E",
    ] {
        let (status, body) = env
            .get(&format!("/api/admin/tracking/messages/{unknown}"), &root)
            .await;
        assert_eq!(
            (status, &body["code"]),
            (StatusCode::NOT_FOUND, &json!("not_found"))
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn domain_admins_see_their_domains_only() {
    let env = env().await;
    let sent = seed(&env).await;
    let root = env.login("root@example.org").await;
    let dana = env.login("dana@example.org").await;
    let otto = env.login("otto@other.org").await;
    let all = env.search("", &root).await;
    let id = |i: usize| all[i]["id"].as_str().unwrap().to_owned();
    let one = |id: String| format!("/api/admin/tracking/messages/{id}");

    // dana: what example.org sent or received. Of the inbound message she
    // sees her own recipient; of the one her user sent, everyone.
    let hers = env.search("", &dana).await;
    assert_eq!(subjects(&hers), ["Report", "-", "Offer"]);
    assert_eq!(hers[2]["recipients"], json!(["ana@example.org"]));
    assert_eq!(
        hers[0]["recipients"],
        json!(["bob@far.test", "otto@other.org"])
    );
    // Searching for someone else's recipient does not reveal them.
    assert_eq!(
        subjects(&env.search("?recipient=otto", &dana).await),
        ["Report", "Offer"]
    );
    let (status, offer) = env.get(&one(id(3)), &dana).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(offer["recipients"], json!(["ana@example.org"]));
    assert_eq!(offer["deliveries"].as_array().unwrap().len(), 1);
    let recipients: Vec<&Value> = offer["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["recipient"])
        .collect();
    assert_eq!(
        recipients,
        [&Value::Null, &Value::Null, &json!("ana@example.org")]
    );
    let (status, body) = env.get(&one(id(2)), &dana).await;
    assert_eq!(
        (status, &body["code"]),
        (StatusCode::FORBIDDEN, &json!("admin.forbidden"))
    );

    // otto: of the message ana sent, only his own recipient.
    let his = env.search("", &otto).await;
    assert_eq!(subjects(&his), ["Report", "Private", "Offer"]);
    assert_eq!(his[0]["recipients"], json!(["otto@other.org"]));
    let (status, report) = env.get(&one(sent), &otto).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(report["deliveries"].as_array().unwrap().len(), 1);
    let kinds: Vec<&str> = report["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["submitted", "queued", "attempt"]);
    let (status, _) = env.get(&one(id(1)), &otto).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // No role, no session.
    let ana = env.login("ana@example.org").await;
    for path in [
        "/api/admin/tracking/messages".to_owned(),
        one(id(3)),
        "/api/admin/logs".to_owned(),
    ] {
        let (status, body) = env.get(&path, &ana).await;
        assert_eq!(
            (status, &body["code"]),
            (StatusCode::FORBIDDEN, &json!("admin.forbidden"))
        );
        let (status, body) = env.send("GET", &path, None, None).await;
        assert_eq!(
            (status, &body["code"]),
            (StatusCode::UNAUTHORIZED, &json!("auth.required"))
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn logs_are_for_server_admins_and_follow_a_cursor() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    let dana = env.login("dana@example.org").await;
    let (status, body) = env.get("/api/admin/logs", &dana).await;
    assert_eq!(
        (status, &body["code"]),
        (StatusCode::FORBIDDEN, &json!("admin.forbidden"))
    );

    let log = |work: fn()| {
        let subscriber = tracing_subscriber::registry().with(env.logs.layer());
        tracing::subscriber::with_default(subscriber, work);
    };
    log(|| {
        tracing::info!(target: "rp_smtp", peer = "192.0.2.7:50000", size = 2048, "message accepted");
        tracing::warn!(target: "rp_queue", password = "hunter2", "queue purge failed");
    });

    let (status, body) = env.get("/api/admin/logs", &root).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body["node"]
            .as_str()
            .unwrap()
            .starts_with("mail.example.net/")
    );
    assert_eq!(
        (&body["capacity"], &body["reset"]),
        (&json!(50), &json!(false))
    );
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let time = items[0]["time"].as_str().unwrap();
    assert!(time.ends_with('Z') && time.contains('T'), "{time}");
    assert_eq!(
        items[0],
        json!({"seq": 1, "time": time, "level": "info", "target": "rp_smtp",
            "message": "message accepted",
            "fields": {"peer": "192.0.2.7:50000", "size": "2048"}})
    );
    assert_eq!(items[1]["fields"], json!({"password": "[redacted]"}));
    let cursor = body["nextCursor"].as_str().unwrap().to_owned();

    let follow = format!("/api/admin/logs?since={cursor}");
    let (_, body) = env.get(&follow, &root).await;
    assert_eq!(
        (body["items"].as_array().unwrap().len(), &body["reset"]),
        (0, &json!(false))
    );
    assert_eq!(body["nextCursor"], cursor.as_str());
    log(|| tracing::error!(target: "rp_smtp::session", "delivery failed"));
    let (_, body) = env.get(&follow, &root).await;
    assert_eq!(body["items"][0]["message"], "delivery failed");
    assert_eq!(body["items"].as_array().unwrap().len(), 1);

    for (query, expected) in [
        ("?level=warn", vec!["queue purge failed", "delivery failed"]),
        ("?level=error", vec!["delivery failed"]),
        (
            "?target=rp_smtp",
            vec!["message accepted", "delivery failed"],
        ),
        ("?q=192.0.2", vec!["message accepted"]),
        ("?limit=1", vec!["delivery failed"]),
    ] {
        let (status, body) = env.get(&format!("/api/admin/logs{query}"), &root).await;
        assert_eq!(status, StatusCode::OK);
        let messages: Vec<&str> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["message"].as_str().unwrap())
            .collect();
        assert_eq!(messages, expected, "{query}");
    }

    // A cursor that is not this node's starts over and says so.
    let (status, body) = env.get("/api/admin/logs?since=bm9kZTo0NzEx", &root).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["reset"], true);
    assert_eq!(body["items"].as_array().unwrap().len(), 3);

    let (status, body) = env.get("/api/admin/logs?level=loud&limit=0", &root).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        body["errors"],
        json!([
            {"field": "level", "code": "value.invalid"},
            {"field": "limit", "code": "value.invalid"},
        ])
    );
}
