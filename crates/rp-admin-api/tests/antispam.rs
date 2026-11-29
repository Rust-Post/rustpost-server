//! The antispam section of the admin API through the real web router, with
//! a disposable PostgreSQL store and a filter whose DNS is answered from
//! memory.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rp_antispam::{Filter, ListAction, Resolver, StaticDns};
use rp_blob::FsBlobStore;
use rp_mail::Mail;
use rp_mail::admin::{Grant, NewUser};
use rp_mail::antispam::Defaults;
use serde_json::{Value, json};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tower::ServiceExt;

const HOST: &str = "mail.example.net";
fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}
const BASE: &str = "/api/admin/antispam";
const V6_TEST: &str = "2.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0";

struct Env {
    _dir: TempDir,
    router: Router,
    filter: Arc<Filter>,
    root: String,
}

struct Reply {
    status: StatusCode,
    body: Value,
}

impl Reply {
    /// `(field, code)` of each validation error.
    fn errors(&self) -> Vec<(&str, &str)> {
        assert_eq!(
            self.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            self.body
        );
        assert_eq!(self.body["code"], "request.invalid");
        self.body["errors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e["field"].as_str().unwrap(), e["code"].as_str().unwrap()))
            .collect()
    }

    fn ok(self) -> Value {
        assert!(self.status.is_success(), "{} {}", self.status, self.body);
        self.body
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// What the lists of these tests answer.
fn dns() -> StaticDns {
    StaticDns::new()
        // A working list that also takes IPv6.
        .address("2.0.0.127.good.test", ip("127.0.0.2"))
        .address(&format!("{V6_TEST}.good.test"), ip("127.0.0.2"))
        .address("7.100.51.198.good.test", ip("127.0.0.4"))
        // Spamhaus as seen through a public resolver.
        .address("2.0.0.127.zen.spamhaus.org", ip("127.255.255.254"))
        .address("1.0.0.127.zen.spamhaus.org", ip("127.255.255.254"))
        .address(
            &format!("{V6_TEST}.zen.spamhaus.org"),
            ip("127.255.255.254"),
        )
        .address("7.100.51.198.zen.spamhaus.org", ip("127.255.255.254"))
        // ...and with a Data Query Service key.
        .address(
            "2.0.0.127.abcdefghij0123456789.zen.dq.spamhaus.net",
            ip("127.0.0.2"),
        )
        .address(
            &format!("{V6_TEST}.abcdefghij0123456789.zen.dq.spamhaus.net"),
            ip("127.0.0.2"),
        )
        .address(
            "7.100.51.198.abcdefghij0123456789.zen.dq.spamhaus.net",
            ip("127.0.0.10"),
        )
        .address("2.0.0.127.v4only.test", ip("127.0.0.2"))
        .address("2.0.0.127.wild.test", ip("127.0.0.2"))
        .address("1.0.0.127.wild.test", ip("127.0.0.2"))
        .failing("2.0.0.127.silent.test")
        .address("dbltest.com.dbl.spamhaus.org", ip("127.0.1.2"))
        .address("spam.test.dbl.spamhaus.org", ip("127.0.1.4"))
}

/// Users: `root` (server_admin), `dana` (domain_admin of example.org) and
/// `ana` (no role). `defaults` is what the configuration file would say.
async fn env_with(defaults: Defaults, with_filter: bool) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs)).with_antispam_defaults(defaults);
    mail.create_domain("example.org").await.unwrap();
    for (address, grants) in [
        ("root@example.org", vec![Grant::server_admin()]),
        ("dana@example.org", vec![Grant::domain_admin("example.org")]),
        ("ana@example.org", vec![]),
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
    let filter = Arc::new(Filter::new(
        rp_antispam::Config::new(HOST),
        Resolver::fixed(dns()).unwrap(),
    ));
    let loaded = mail.load_antispam(&filter).await.unwrap();
    // Only a notice can wake this before the test ends.
    tokio::spawn(
        mail.clone()
            .sync_antispam(filter.clone(), loaded, Duration::from_secs(3600)),
    );
    let mut config = rp_http::Config::new();
    config.allow_insecure_http = true;
    config.hostname = HOST.into();
    if with_filter {
        config.antispam = Some(filter.clone());
    }
    let router = rp_http::router(mail.clone(), &config).unwrap();
    let mut env = Env {
        _dir: dir,
        router,
        filter,
        root: String::new(),
    };
    env.root = env.login("root").await;
    env
}

async fn env() -> Env {
    env_with(Defaults::default(), true).await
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

    async fn patch(&self, path: &str, body: Value) -> Reply {
        self.send("PATCH", &format!("{BASE}{path}"), Some(body), &self.root)
            .await
    }

    async fn delete(&self, path: &str) -> Reply {
        self.send("DELETE", &format!("{BASE}{path}"), None, &self.root)
            .await
    }

    /// Waits for the running filter to take a saved change.
    async fn until(&self, what: &str, done: impl Fn(&rp_antispam::Policy) -> bool) {
        for _ in 0..200 {
            if done(&self.filter.policy()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the filter never saw: {what}");
    }
}

fn weight(settings: &Value, name: &str) -> (f64, f64) {
    let signal = settings["signals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == name)
        .unwrap();
    (
        signal["weight"].as_f64().unwrap(),
        signal["default"].as_f64().unwrap(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn only_server_admins_reach_the_antispam_section() {
    let env = env().await;
    let list = env
        .post("/blocklists", json!({"preset": "spamcop"}))
        .await
        .ok();
    let sender = env
        .post(
            "/senders",
            json!({"list": "allow", "kind": "ip", "value": "192.0.2.1"}),
        )
        .await
        .ok();
    let blocklist = format!("/blocklists/{}", list["id"].as_str().unwrap());
    let entry = format!("/senders/{}", sender["id"].as_str().unwrap());
    let requests: Vec<(&str, String, Option<Value>)> = vec![
        ("GET", "/settings".into(), None),
        ("PATCH", "/settings".into(), Some(json!({"enabled": false}))),
        ("GET", "/blocklist-presets".into(), None),
        ("GET", "/blocklists".into(), None),
        (
            "POST",
            "/blocklists".into(),
            Some(json!({"preset": "barracuda"})),
        ),
        ("GET", blocklist.clone(), None),
        ("PATCH", blocklist.clone(), Some(json!({"enabled": true}))),
        ("POST", format!("{blocklist}/test"), None),
        ("DELETE", blocklist, None),
        (
            "POST",
            "/lookup".into(),
            Some(json!({"value": "192.0.2.1"})),
        ),
        ("GET", "/senders".into(), None),
        (
            "POST",
            "/senders".into(),
            Some(json!({"list": "block", "kind": "domain", "value": "spam.test"})),
        ),
        ("DELETE", entry, None),
    ];
    let dana = env.login("dana").await;
    let ana = env.login("ana").await;
    for (method, path, body) in &requests {
        let path = format!("{BASE}{path}");
        for (cookie, status, code) in [
            ("", StatusCode::UNAUTHORIZED, "auth.required"),
            (dana.as_str(), StatusCode::FORBIDDEN, "admin.forbidden"),
            (ana.as_str(), StatusCode::FORBIDDEN, "admin.forbidden"),
        ] {
            let reply = env.send(method, &path, body.clone(), cookie).await;
            assert_eq!(reply.status, status, "{method} {path}");
            assert_eq!(reply.body["code"], code, "{method} {path}");
        }
    }
    // Nothing a refused caller sent took effect.
    let settings = env.get("/settings").await.ok();
    assert_eq!(settings["enabled"], true);
    assert_eq!(env.get("/blocklists").await.ok()["total"], 1);
    assert_eq!(env.get("/senders").await.ok()["total"], 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_file_applies_until_something_is_saved() {
    let mut defaults = Defaults {
        enabled: true,
        blocklists: vec![("good.test".into(), ListAction::Junk)],
        ..Defaults::default()
    };
    defaults.scoring.junk_threshold = 4.0;
    defaults
        .scoring
        .weights
        .set(rp_antispam::Signal::NoDkim, 0.5);
    let env = env_with(defaults, true).await;

    let settings = env.get("/settings").await.ok();
    assert_eq!(settings["source"], "file");
    assert_eq!(settings["junkThreshold"], 4.0);
    assert_eq!(settings["rejectThreshold"], 12.0);
    assert_eq!(
        settings["defaults"],
        json!({"junkThreshold": 5.0, "rejectThreshold": 12.0})
    );
    assert_eq!(weight(&settings, "NO_DKIM"), (0.5, 1.0));
    assert_eq!(settings["signals"].as_array().unwrap().len(), 11);
    assert_eq!(settings["signals"][0]["name"], "DMARC_FAIL");

    // The file's zone shows as a blocklist, and the filter uses it.
    let lists = env.get("/blocklists").await.ok();
    assert_eq!(lists["total"], 1);
    assert_eq!(lists["nextCursor"], Value::Null);
    let list = &lists["items"][0];
    assert_eq!(list["id"], "file-good.test");
    assert_eq!(list["zone"], "good.test");
    assert_eq!(list["queryZone"], "good.test");
    assert_eq!(list["enabled"], true);
    assert_eq!(list["action"], "junk");
    assert_eq!(list["preset"], Value::Null);
    assert_eq!(list["health"]["status"], "untested");
    assert_eq!(env.filter.policy().blocklists[0].zone, "good.test");
    // Reading and testing saved nothing.
    let test = env
        .post("/blocklists/file-good.test/test", json!({}))
        .await
        .ok();
    assert_eq!(test["status"], "ok");
    assert_eq!(env.get("/settings").await.ok()["source"], "file");

    // The first save moves everything to the database: the change, the
    // file's other values, and its blocklist under the same id.
    let settings = env
        .patch("/settings", json!({"rejectThreshold": 9}))
        .await
        .ok();
    assert_eq!(settings["source"], "database");
    assert_eq!(settings["junkThreshold"], 4.0);
    assert_eq!(settings["rejectThreshold"], 9.0);
    assert_eq!(weight(&settings, "NO_DKIM"), (0.5, 1.0));
    let lists = env.get("/blocklists").await.ok();
    assert_eq!(lists["total"], 1);
    assert_eq!(lists["items"][0]["id"], "file-good.test");
    assert_eq!(lists["items"][0]["action"], "junk");
    env.until("the new threshold", |p| p.scoring.reject_threshold == 9.0)
        .await;
    assert_eq!(env.filter.policy().blocklists.len(), 1);

    // Now it can be changed and removed like any other, and stays gone.
    let list = env
        .patch("/blocklists/file-good.test", json!({"enabled": false}))
        .await
        .ok();
    assert_eq!(list["enabled"], false);
    assert_eq!(
        env.delete("/blocklists/file-good.test").await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(env.get("/blocklists").await.ok()["total"], 0);
    env.until("no blocklists", |p| p.blocklists.is_empty())
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_save_of_another_kind_also_keeps_the_file_values() {
    let mut defaults = Defaults {
        enabled: false,
        blocklists: vec![("good.test".into(), ListAction::Reject)],
        ..Defaults::default()
    };
    defaults.scoring.reject_threshold = 20.0;
    let env = env_with(defaults, true).await;
    assert!(!env.filter.enabled());
    // Changing a file blocklist is a first save too.
    let list = env
        .patch(
            "/blocklists/file-good.test",
            json!({"action": "score", "weight": 2}),
        )
        .await
        .ok();
    assert_eq!(
        (list["action"].as_str(), list["weight"].as_f64()),
        (Some("score"), Some(2.0))
    );
    let settings = env.get("/settings").await.ok();
    assert_eq!(settings["source"], "database");
    assert_eq!(settings["enabled"], false);
    assert_eq!(settings["rejectThreshold"], 20.0);

    // Switching the filter on reaches the running server.
    env.patch("/settings", json!({"enabled": true})).await.ok();
    env.until("enabled", |p| p.enabled).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_validate_thresholds_and_weights() {
    let env = env().await;
    let settings = env
        .patch(
            "/settings",
            json!({"enabled": false, "junkThreshold": 6.5, "rejectThreshold": 15,
                   "weights": {"NO_DKIM": 0, "HELO_IP": 3.25}}),
        )
        .await
        .ok();
    assert_eq!(settings["enabled"], false);
    assert_eq!(
        (
            settings["junkThreshold"].as_f64(),
            settings["rejectThreshold"].as_f64()
        ),
        (Some(6.5), Some(15.0))
    );
    assert_eq!(weight(&settings, "NO_DKIM"), (0.0, 1.0));
    assert_eq!(weight(&settings, "HELO_IP"), (3.25, 2.0));
    assert_eq!(weight(&settings, "SPF_FAIL"), (3.0, 3.0));
    env.until("the weights", |p| {
        !p.enabled && p.scoring.weights.get(rp_antispam::Signal::HeloIp) == 3.25
    })
    .await;

    // null puts one signal back; the others stay.
    let settings = env
        .patch("/settings", json!({"weights": {"HELO_IP": null}}))
        .await
        .ok();
    assert_eq!(weight(&settings, "HELO_IP"), (2.0, 2.0));
    assert_eq!(weight(&settings, "NO_DKIM"), (0.0, 1.0));
    assert_eq!(settings["junkThreshold"], 6.5);

    for (body, expected) in [
        (
            json!({"junkThreshold": 0}),
            vec![("junkThreshold", "threshold.range")],
        ),
        (
            json!({"junkThreshold": -1}),
            vec![("junkThreshold", "threshold.range")],
        ),
        (
            json!({"rejectThreshold": 1001}),
            vec![("rejectThreshold", "threshold.range")],
        ),
        // Against the stored 6.5.
        (
            json!({"rejectThreshold": 6}),
            vec![("rejectThreshold", "threshold.order")],
        ),
        (
            json!({"junkThreshold": 16}),
            vec![("rejectThreshold", "threshold.order")],
        ),
        (
            json!({"junkThreshold": 9, "rejectThreshold": 8}),
            vec![("rejectThreshold", "threshold.order")],
        ),
        (
            json!({"weights": {"BAYES_99": 1, "NO_DKIM": -0.5, "SPF_FAIL": 100.5}}),
            vec![
                ("weights.BAYES_99", "signal.unknown"),
                ("weights.NO_DKIM", "weight.range"),
                ("weights.SPF_FAIL", "weight.range"),
            ],
        ),
        (
            json!({"enabled": "yes"}),
            vec![("enabled", "value.invalid")],
        ),
        (
            json!({"weights": {"NO_DKIM": "high"}}),
            vec![("weights.NO_DKIM", "value.invalid")],
        ),
    ] {
        let reply = env.patch("/settings", body.clone()).await;
        assert_eq!(reply.errors(), expected, "{body}");
    }
    // Equal thresholds are fine, and nothing above was saved.
    let settings = env.get("/settings").await.ok();
    assert_eq!(settings["junkThreshold"], 6.5);
    assert_eq!(weight(&settings, "NO_DKIM"), (0.0, 1.0));
    env.patch("/settings", json!({"junkThreshold": 15}))
        .await
        .ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn blocklists_come_from_presets_or_by_hand() {
    let env = env().await;
    let presets = env.get("/blocklist-presets").await.ok();
    let ids: Vec<&str> = presets["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        ["spamhaus-zen", "spamhaus-dbl", "spamcop", "barracuda"]
    );
    let zen = &presets["items"][0];
    assert_eq!(zen["zone"], "zen.spamhaus.org");
    assert_eq!(zen["dqsZone"], "zen.dq.spamhaus.net");
    assert_eq!(
        zen["codes"][2],
        json!({"first": "127.0.0.4", "last": "127.0.0.7", "meaning": "XBL"})
    );
    assert_eq!(presets["items"][2]["dqsZone"], Value::Null);
    // Nothing exists until it is added.
    assert_eq!(env.get("/blocklists").await.ok()["total"], 0);

    // One click: the preset's values, switched off.
    let reply = env
        .post("/blocklists", json!({"preset": "spamhaus-zen"}))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let zen = reply.body;
    let id = zen["id"].as_str().unwrap().to_owned();
    assert_eq!(zen["name"], "Spamhaus ZEN");
    assert_eq!(zen["preset"], "spamhaus-zen");
    assert_eq!(zen["kind"], "ip");
    assert_eq!(zen["enabled"], false);
    assert_eq!(zen["ipv6"], true);
    assert_eq!(zen["action"], "reject");
    assert_eq!(zen["weight"], 5.0);
    assert_eq!(zen["dqsKey"], Value::Null);
    assert_eq!(zen["queryZone"], "zen.spamhaus.org");
    assert_eq!(zen["codes"].as_array().unwrap().len(), 5);
    assert_eq!(
        zen["health"],
        json!({"status": "untested", "answer": null,
        "checkedAt": null, "source": null})
    );
    assert!(zen["createdAt"].as_str().unwrap().ends_with('Z'));
    env.until("the list, disabled", |p| {
        p.blocklists.len() == 1 && !p.blocklists[0].enabled
    })
    .await;
    // The same list twice is refused.
    let twice = env
        .post("/blocklists", json!({"preset": "spamhaus-zen"}))
        .await;
    assert_eq!(twice.errors(), [("zone", "zone.taken")]);

    // A Data Query Service key changes the zone that is asked.
    let keyed = env
        .patch(
            &format!("/blocklists/{id}"),
            json!({"dqsKey": "ABCDEFGHIJ0123456789", "enabled": true}),
        )
        .await
        .ok();
    assert_eq!(keyed["dqsKey"], "abcdefghij0123456789");
    assert_eq!(keyed["zone"], "zen.spamhaus.org");
    assert_eq!(
        keyed["queryZone"],
        "abcdefghij0123456789.zen.dq.spamhaus.net"
    );
    env.until("the keyed zone", |p| {
        p.blocklists[0].enabled
            && p.blocklists[0].query_zone == "abcdefghij0123456789.zen.dq.spamhaus.net"
            && p.blocklists[0].zone == "zen.spamhaus.org"
    })
    .await;
    assert_eq!(env.get(&format!("/blocklists/{id}")).await.ok(), keyed);
    for empty in [json!(null), json!("")] {
        let plain = env
            .patch(&format!("/blocklists/{id}"), json!({"dqsKey": empty}))
            .await
            .ok();
        assert_eq!(plain["dqsKey"], Value::Null);
        assert_eq!(plain["queryZone"], "zen.spamhaus.org");
    }

    // By hand, with return codes; `last` defaults to `first`.
    let custom = env
        .post(
            "/blocklists",
            json!({"name": " My list ", "zone": "Good.Test.", "action": "score", "weight": 2.5,
                   "enabled": true,
                   "codes": [{"first": "127.0.0.4", "last": "127.0.0.7", "meaning": " exploits "},
                             {"first": "127.0.0.2"}]}),
        )
        .await
        .ok();
    assert_eq!(custom["name"], "My list");
    assert_eq!(custom["zone"], "good.test");
    assert_eq!(custom["preset"], Value::Null);
    assert_eq!(custom["kind"], "ip");
    assert_eq!(custom["ipv6"], false);
    assert_eq!(custom["enabled"], true);
    assert_eq!(
        custom["codes"],
        json!([{"first": "127.0.0.4", "last": "127.0.0.7", "meaning": "exploits"},
               {"first": "127.0.0.2", "last": "127.0.0.2", "meaning": ""}])
    );
    let custom_id = custom["id"].as_str().unwrap();
    // Oldest first.
    let lists = env.get("/blocklists").await.ok();
    assert_eq!(lists["total"], 2);
    assert_eq!(lists["items"][0]["id"], id.as_str());
    assert_eq!(lists["items"][1]["id"], custom_id);

    // The domain preset is of kind domain and never takes IPv6 clients.
    let dbl = env
        .post(
            "/blocklists",
            json!({"preset": "spamhaus-dbl", "ipv6": true, "action": "junk"}),
        )
        .await
        .ok();
    assert_eq!(
        (dbl["kind"].as_str(), dbl["ipv6"].as_bool()),
        (Some("domain"), Some(false))
    );
    assert_eq!(dbl["action"], "junk");

    assert_eq!(
        env.delete(&format!("/blocklists/{custom_id}")).await.status,
        StatusCode::NO_CONTENT
    );
    for reply in [
        env.delete(&format!("/blocklists/{custom_id}")).await,
        env.get(&format!("/blocklists/{custom_id}")).await,
        env.patch(
            &format!("/blocklists/{custom_id}"),
            json!({"enabled": true}),
        )
        .await,
        env.post(&format!("/blocklists/{custom_id}/test"), json!({}))
            .await,
    ] {
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
        assert_eq!(reply.body["code"], "not_found");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn blocklists_validate_their_fields() {
    let env = env().await;
    let custom = |extra: Value| {
        let mut body = json!({"name": "List", "zone": "bl.test"});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    };
    for (body, expected) in [
        (
            json!({}),
            vec![("name", "value.required"), ("zone", "value.required")],
        ),
        (
            json!({"name": "  ", "zone": ""}),
            vec![("name", "value.required"), ("zone", "value.required")],
        ),
        (
            json!({"preset": "sorbs"}),
            vec![
                ("preset", "preset.unknown"),
                ("name", "value.required"),
                ("zone", "value.required"),
            ],
        ),
        (
            custom(json!({"zone": "not a zone"})),
            vec![("zone", "zone.invalid")],
        ),
        (
            custom(json!({"zone": "localhost"})),
            vec![("zone", "zone.invalid")],
        ),
        (
            custom(json!({"name": "x".repeat(101)})),
            vec![("name", "value.invalid")],
        ),
        (
            custom(json!({"kind": "url"})),
            vec![("kind", "value.invalid")],
        ),
        (
            custom(json!({"action": "drop"})),
            vec![("action", "value.invalid")],
        ),
        (
            custom(json!({"weight": 100.5})),
            vec![("weight", "weight.range")],
        ),
        (
            custom(json!({"weight": -1})),
            vec![("weight", "weight.range")],
        ),
        (
            custom(json!({"dqsKey": "abcdefghij0123456789"})),
            vec![("dqsKey", "dqs.unsupported")],
        ),
        (
            json!({"preset": "spamcop", "dqsKey": "abcdefghij0123456789"}),
            vec![("dqsKey", "dqs.unsupported")],
        ),
        (
            json!({"preset": "spamhaus-zen", "dqsKey": "has.a.dot.in.it"}),
            vec![("dqsKey", "dqs.invalid")],
        ),
        (
            json!({"preset": "spamhaus-zen", "dqsKey": "short"}),
            vec![("dqsKey", "dqs.invalid")],
        ),
        (
            json!({"preset": "spamhaus-zen", "kind": "domain"}),
            vec![("kind", "value.invalid")],
        ),
        (
            custom(json!({"codes": [
                {"first": "127.0.0.2"},
                {"first": "10.0.0.1"},
                {"first": "127.255.255.254"},
                {"first": "127.0.0.9", "last": "127.0.0.4"},
                {"first": "127.0.0.2", "last": "nope", "meaning": "x".repeat(101)},
            ]})),
            vec![
                ("codes[1].first", "code.invalid"),
                ("codes[2].first", "code.invalid"),
                ("codes[3].last", "code.order"),
                ("codes[4].last", "code.invalid"),
                ("codes[4].meaning", "value.invalid"),
            ],
        ),
        (
            custom(json!({"codes": [{"last": "127.0.0.2"}]})),
            vec![("codes[0].first", "value.required")],
        ),
        (
            custom(json!({"codes": vec![json!({"first": "127.0.0.2"}); 33]})),
            vec![("codes", "value.invalid")],
        ),
    ] {
        let reply = env.post("/blocklists", body.clone()).await;
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(reply.errors(), expected, "{body}");
    }
    assert_eq!(env.get("/blocklists").await.ok()["total"], 0);

    let first = env.post("/blocklists", custom(json!({}))).await.ok();
    let second = env
        .post("/blocklists", custom(json!({"zone": "other.test"})))
        .await
        .ok();
    assert_eq!(
        env.post("/blocklists", custom(json!({"zone": "BL.test."})))
            .await
            .errors(),
        [("zone", "zone.taken")]
    );
    let path = format!("/blocklists/{}", second["id"].as_str().unwrap());
    for (body, expected) in [
        (json!({"zone": "bl.test"}), vec![("zone", "zone.taken")]),
        (json!({"zone": "x"}), vec![("zone", "zone.invalid")]),
        (json!({"name": ""}), vec![("name", "value.required")]),
        (json!({"weight": 101}), vec![("weight", "weight.range")]),
        (
            json!({"dqsKey": "abcdefghij0123456789"}),
            vec![("dqsKey", "dqs.unsupported")],
        ),
        (
            json!({"codes": [{"first": "8.8.8.8"}]}),
            vec![("codes[0].first", "code.invalid")],
        ),
        (json!({"action": 5}), vec![("action", "value.invalid")]),
    ] {
        let reply = env.patch(&path, body.clone()).await;
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(reply.errors(), expected, "{body}");
    }
    // Refused changes changed nothing; its own zone is not "taken".
    assert_eq!(env.get(&path).await.ok(), second);
    env.patch(&path, json!({"zone": "other.test", "name": "Other"}))
        .await
        .ok();
    assert_eq!(first["zone"], "bl.test");
}

async fn add(env: &Env, body: Value) -> String {
    let list = env.post("/blocklists", body).await.ok();
    list["id"].as_str().unwrap().to_owned()
}

fn probes(test: &Value) -> Vec<(&str, &str, &str)> {
    test["probes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["subject"].as_str().unwrap(),
                p["expect"].as_str().unwrap(),
                p["outcome"].as_str().unwrap(),
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_test_says_how_a_blocklist_stands_and_keeps_it() {
    let env = env().await;
    let good = add(
        &env,
        json!({"name": "Good", "zone": "good.test", "ipv6": true}),
    )
    .await;
    let test = env
        .post(&format!("/blocklists/{good}/test"), json!({}))
        .await
        .ok();
    assert_eq!(test["status"], "ok");
    assert_eq!(test["answer"], Value::Null);
    assert_eq!(
        probes(&test),
        [
            ("127.0.0.2", "listed", "listed"),
            ("127.0.0.1", "not_listed", "not_listed"),
            ("::FFFF:7F00:2", "listed", "listed"),
        ]
    );
    assert_eq!(test["probes"][0]["query"], "2.0.0.127.good.test.");
    assert_eq!(test["probes"][0]["answers"], json!(["127.0.0.2"]));
    assert_eq!(test["probes"][1]["answers"], json!([]));
    // The result is the list's health from now on, also though disabled.
    let health = &test["blocklist"]["health"];
    assert_eq!(health["status"], "ok");
    assert_eq!(health["source"], "test");
    assert_eq!(health["checkedAt"], test["checkedAt"]);
    assert_eq!(test["blocklist"]["enabled"], false);
    assert_eq!(
        &env.get(&format!("/blocklists/{good}")).await.ok()["health"],
        health
    );

    // Spamhaus through a public resolver: refused, never "listed".
    let zen = add(&env, json!({"preset": "spamhaus-zen"})).await;
    let test = env
        .post(&format!("/blocklists/{zen}/test"), Value::Null)
        .await
        .ok();
    assert_eq!(test["status"], "refused");
    assert_eq!(test["answer"], "127.255.255.254");
    assert_eq!(
        probes(&test),
        [
            ("127.0.0.2", "listed", "refused"),
            ("127.0.0.1", "not_listed", "refused"),
            ("::FFFF:7F00:2", "listed", "refused"),
        ]
    );
    assert_eq!(test["probes"][0]["answers"], json!(["127.255.255.254"]));
    assert_eq!(
        test["blocklist"]["health"],
        json!({"status": "refused", "answer": "127.255.255.254",
               "checkedAt": test["checkedAt"], "source": "test"})
    );
    // With a key the same list works, and the old result no longer
    // describes it: untested until it is tested again.
    let keyed = env
        .patch(
            &format!("/blocklists/{zen}"),
            json!({"dqsKey": "abcdefghij0123456789"}),
        )
        .await
        .ok();
    assert_eq!(keyed["health"]["status"], "untested");
    let test = env
        .post(&format!("/blocklists/{zen}/test"), json!({}))
        .await
        .ok();
    assert_eq!(test["status"], "ok");
    assert_eq!(
        test["probes"][0]["query"],
        "2.0.0.127.abcdefghij0123456789.zen.dq.spamhaus.net."
    );
    // A change that leaves the zone alone keeps the health.
    let renamed = env
        .patch(&format!("/blocklists/{zen}"), json!({"name": "ZEN"}))
        .await
        .ok();
    assert_eq!(renamed["health"]["status"], "ok");

    for (zone, ipv6, status) in [
        ("wild.test", false, "lists_everything"),
        ("silent.test", false, "timeout"),
        ("missing.test", false, "not_found"),
        ("other.good.test", true, "not_found"),
        // IPv4 works, but the list keeps no IPv6 test entry.
        ("v4only.test", true, "no_ipv6"),
    ] {
        let id = add(&env, json!({"name": zone, "zone": zone, "ipv6": ipv6})).await;
        let test = env
            .post(&format!("/blocklists/{id}/test"), json!({}))
            .await
            .ok();
        assert_eq!(test["status"], status, "{zone}");
        assert_eq!(test["blocklist"]["health"]["status"], status);
    }
    let dbl = add(&env, json!({"preset": "spamhaus-dbl"})).await;
    let test = env
        .post(&format!("/blocklists/{dbl}/test"), json!({}))
        .await
        .ok();
    assert_eq!(test["status"], "ok");
    assert_eq!(
        probes(&test),
        [
            ("dbltest.com", "listed", "listed"),
            ("invalid", "not_listed", "not_listed")
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_seen_in_traffic_becomes_the_health_of_the_list() {
    let env = env().await;
    let zen = add(&env, json!({"preset": "spamhaus-zen", "enabled": true})).await;
    env.until("the list", |p| p.blocklists.len() == 1).await;
    // A client arrives; the list refuses the query: nobody is listed.
    let screening = env.filter.screen(ip("198.51.100.7")).await;
    assert!(screening.listings.is_empty());
    assert_eq!(screening.refusal(), None);
    // The next change (or the next poll) writes the refusal down.
    env.patch("/settings", json!({"junkThreshold": 5.5}))
        .await
        .ok();
    for _ in 0..200 {
        let list = env.get(&format!("/blocklists/{zen}")).await.ok();
        if list["health"]["status"] == "refused" {
            assert_eq!(list["health"]["answer"], "127.255.255.254");
            assert_eq!(list["health"]["source"], "traffic");
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the refusal never became the list's health");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_lookup_shows_who_lists_an_address() {
    let env = env().await;
    let good = add(
        &env,
        json!({"name": "Good", "zone": "good.test", "enabled": true, "action": "junk",
               "codes": [{"first": "127.0.0.4", "last": "127.0.0.7", "meaning": "XBL"}]}),
    )
    .await;
    let zen = add(&env, json!({"preset": "spamhaus-zen", "enabled": true})).await;
    add(&env, json!({"name": "Off", "zone": "wild.test"})).await;
    let dbl = add(&env, json!({"preset": "spamhaus-dbl", "enabled": true})).await;
    for body in [
        json!({"list": "block", "kind": "ip", "value": "198.51.100.0/24", "action": "junk"}),
        json!({"list": "allow", "kind": "domain", "value": "spam.test"}),
        json!({"list": "block", "kind": "address", "value": "eva@mail.spam.test"}),
        json!({"list": "allow", "kind": "ip", "value": "2001:db8::/32"}),
    ] {
        env.post("/senders", body).await.ok();
    }

    let found = env
        .post("/lookup", json!({"value": " 198.51.100.7 "}))
        .await
        .ok();
    assert_eq!(
        (found["value"].as_str(), found["kind"].as_str()),
        (Some("198.51.100.7"), Some("ip"))
    );
    // Enabled lists of kind ip, oldest first; the disabled one is not asked.
    assert_eq!(
        found["results"],
        json!([
            {"id": good, "name": "Good", "queryZone": "good.test", "action": "junk",
             "outcome": "listed", "answers": ["127.0.0.4"], "meanings": ["XBL"]},
            {"id": zen, "name": "Spamhaus ZEN", "queryZone": "zen.spamhaus.org",
             "action": "reject", "outcome": "refused", "answers": ["127.255.255.254"],
             "meanings": []},
        ])
    );
    assert_eq!(found["senders"].as_array().unwrap().len(), 1);
    assert_eq!(found["senders"][0]["value"], "198.51.100.0/24");
    assert_eq!(found["senders"][0]["list"], "block");

    // With the key the address is listed, but as PBL, which this copy of
    // the rules no longer counts.
    env.patch(
        &format!("/blocklists/{zen}"),
        json!({"dqsKey": "abcdefghij0123456789",
               "codes": [{"first": "127.0.0.2", "last": "127.0.0.9", "meaning": "SBL/XBL"}]}),
    )
    .await
    .ok();
    let found = env
        .post("/lookup", json!({"value": "198.51.100.7"}))
        .await
        .ok();
    assert_eq!(found["results"][1]["outcome"], "ignored");
    assert_eq!(found["results"][1]["answers"], json!(["127.0.0.10"]));
    assert_eq!(
        found["results"][1]["queryZone"],
        "abcdefghij0123456789.zen.dq.spamhaus.net"
    );

    let found = env
        .post("/lookup", json!({"value": "192.0.2.99"}))
        .await
        .ok();
    assert_eq!(found["results"][0]["outcome"], "not_listed");
    assert_eq!(found["senders"], json!([]));
    // An IPv6 address only goes to lists that take them.
    let found = env
        .post("/lookup", json!({"value": "2001:DB8::1"}))
        .await
        .ok();
    assert_eq!(found["value"], "2001:db8::1");
    assert_eq!(found["results"].as_array().unwrap().len(), 1);
    assert_eq!(found["results"][0]["id"], zen.as_str());
    assert_eq!(found["senders"][0]["value"], "2001:db8::/32");

    let found = env
        .post("/lookup", json!({"value": "Spam.Test."}))
        .await
        .ok();
    assert_eq!(
        (found["value"].as_str(), found["kind"].as_str()),
        (Some("spam.test"), Some("domain"))
    );
    assert_eq!(
        found["results"],
        json!([{"id": dbl, "name": "Spamhaus DBL", "queryZone": "dbl.spamhaus.org",
                "action": "reject", "outcome": "listed", "answers": ["127.0.1.4"],
                "meanings": ["phishing domain"]}])
    );
    assert_eq!(found["senders"].as_array().unwrap().len(), 1);
    assert_eq!(found["senders"][0]["kind"], "domain");
    // An address is looked up by its domain, and matches entries for it
    // and for a domain above it.
    let found = env
        .post("/lookup", json!({"value": "Eva@Mail.Spam.test"}))
        .await
        .ok();
    assert_eq!(
        (found["value"].as_str(), found["kind"].as_str()),
        (Some("eva@mail.spam.test"), Some("address"))
    );
    assert_eq!(found["results"][0]["outcome"], "not_listed");
    assert_eq!(found["senders"].as_array().unwrap().len(), 2);

    for (body, expected) in [
        (json!({"value": ""}), vec![("value", "value.required")]),
        (json!({}), vec![("value", "value.required")]),
        (
            json!({"value": "not a host"}),
            vec![("value", "lookup.invalid")],
        ),
        (
            json!({"value": "localhost"}),
            vec![("value", "lookup.invalid")],
        ),
        (
            json!({"value": "@spam.test"}),
            vec![("value", "lookup.invalid")],
        ),
        (
            json!({"value": "192.0.2.0/24"}),
            vec![("value", "lookup.invalid")],
        ),
    ] {
        assert_eq!(
            env.post("/lookup", body.clone()).await.errors(),
            expected,
            "{body}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn senders_are_added_listed_and_removed() {
    let env = env().await;
    let reply = env
        .post("/senders", json!({"list": "allow", "kind": "domain", "value": " Partner.Example. ", "note": " our bank "}))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let allowed = reply.body;
    assert_eq!(allowed["list"], "allow");
    assert_eq!(allowed["kind"], "domain");
    assert_eq!(allowed["value"], "partner.example");
    assert_eq!(allowed["action"], Value::Null);
    assert_eq!(allowed["note"], "our bank");
    assert!(allowed["createdAt"].as_str().unwrap().ends_with('Z'));

    let blocked = env
        .post(
            "/senders",
            json!({"list": "block", "kind": "address", "value": "Spam@Bad.example"}),
        )
        .await
        .ok();
    assert_eq!(
        (blocked["value"].as_str(), blocked["action"].as_str()),
        (Some("spam@bad.example"), Some("reject"))
    );
    let net = env
        .post(
            "/senders",
            json!({"list": "block", "kind": "ip", "value": "203.0.113.77/24", "action": "junk"}),
        )
        .await
        .ok();
    assert_eq!(
        (net["value"].as_str(), net["action"].as_str()),
        (Some("203.0.113.0/24"), Some("junk"))
    );
    let host = env
        .post(
            "/senders",
            json!({"list": "allow", "kind": "ip", "value": "2001:DB8::25"}),
        )
        .await
        .ok();
    assert_eq!(host["value"], "2001:db8::25");
    env.until("four entries", |p| p.senders.len() == 4).await;

    let all = env.get("/senders").await.ok();
    assert_eq!(all["total"], 4);
    assert_eq!(all["nextCursor"], Value::Null);
    let values = |list: &Value| -> Vec<String> {
        let mut values: Vec<String> = list["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["value"].as_str().unwrap().to_owned())
            .collect();
        values.sort();
        values
    };
    assert_eq!(
        values(&env.get("/senders?list=allow").await.ok()),
        ["2001:db8::25", "partner.example"]
    );
    assert_eq!(
        values(&env.get("/senders?list=block").await.ok()),
        ["203.0.113.0/24", "spam@bad.example"]
    );
    assert_eq!(
        values(&env.get("/senders?q=EXAMPLE").await.ok()),
        ["partner.example", "spam@bad.example"]
    );
    assert_eq!(
        values(&env.get("/senders?q=bank").await.ok()),
        ["partner.example"]
    );
    assert_eq!(
        values(&env.get("/senders?list=block&q=example").await.ok()),
        ["spam@bad.example"]
    );
    assert_eq!(
        env.get("/senders?list=grey").await.errors(),
        [("list", "value.invalid")]
    );

    for (body, expected) in [
        (
            json!({"kind": "domain", "value": "x.test"}),
            vec![("list", "value.required")],
        ),
        (
            json!({"list": "allow", "value": "x.test"}),
            vec![("kind", "value.required")],
        ),
        (
            json!({"list": "allow", "kind": "domain"}),
            vec![("value", "value.required")],
        ),
        (
            json!({"list": "allow", "kind": "domain", "value": " "}),
            vec![("value", "value.required")],
        ),
        (
            json!({"list": "grey", "kind": "domain", "value": "x.test"}),
            vec![("list", "value.invalid")],
        ),
        (
            json!({"list": "allow", "kind": "url", "value": "x.test"}),
            vec![("kind", "value.invalid")],
        ),
        (
            json!({"list": "allow", "kind": "domain", "value": "eva@x.test"}),
            vec![("value", "domain.invalid")],
        ),
        (
            json!({"list": "allow", "kind": "domain", "value": "localhost"}),
            vec![("value", "domain.invalid")],
        ),
        (
            json!({"list": "allow", "kind": "address", "value": "x.test"}),
            vec![("value", "address.invalid")],
        ),
        (
            json!({"list": "block", "kind": "ip", "value": "192.0.2.1/33"}),
            vec![("value", "cidr.invalid")],
        ),
        (
            json!({"list": "block", "kind": "ip", "value": "x.test"}),
            vec![("value", "cidr.invalid")],
        ),
        (
            json!({"list": "allow", "kind": "domain", "value": "x.test", "action": "junk"}),
            vec![("action", "value.invalid")],
        ),
        (
            json!({"list": "block", "kind": "domain", "value": "x.test", "action": "score"}),
            vec![("action", "value.invalid")],
        ),
        (
            json!({"list": "block", "kind": "domain", "value": "x.test", "note": "n".repeat(201)}),
            vec![("note", "value.invalid")],
        ),
        // Already there: in the same list, or in the other one.
        (
            json!({"list": "allow", "kind": "domain", "value": "PARTNER.example"}),
            vec![("value", "sender.duplicate")],
        ),
        (
            json!({"list": "block", "kind": "domain", "value": "partner.example"}),
            vec![("value", "sender.duplicate")],
        ),
        (
            json!({"list": "allow", "kind": "ip", "value": "203.0.113.0/24"}),
            vec![("value", "sender.duplicate")],
        ),
    ] {
        assert_eq!(
            env.post("/senders", body.clone()).await.errors(),
            expected,
            "{body}"
        );
    }
    assert_eq!(env.get("/senders").await.ok()["total"], 4);

    let path = format!("/senders/{}", allowed["id"].as_str().unwrap());
    assert_eq!(env.delete(&path).await.status, StatusCode::NO_CONTENT);
    let again = env.delete(&path).await;
    assert_eq!(
        (again.status, again.body["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );
    env.until("three entries", |p| p.senders.len() == 3).await;
    // Free again, for either list.
    env.post(
        "/senders",
        json!({"list": "block", "kind": "domain", "value": "partner.example"}),
    )
    .await
    .ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn tools_need_the_filter_but_settings_do_not() {
    let env = env_with(Defaults::default(), false).await;
    let id = add(&env, json!({"preset": "spamcop"})).await;
    env.patch("/settings", json!({"junkThreshold": 4}))
        .await
        .ok();
    for reply in [
        env.post(&format!("/blocklists/{id}/test"), json!({})).await,
        env.post("/lookup", json!({"value": "192.0.2.1"})).await,
    ] {
        assert_eq!(reply.status, StatusCode::CONFLICT);
        assert_eq!(reply.body["code"], "antispam.unavailable");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_openapi_document_describes_the_section() {
    let env = env().await;
    let doc = env
        .send("GET", "/api/admin/openapi.json", None, "")
        .await
        .ok();
    let paths = doc["paths"].as_object().unwrap();
    for (path, methods) in [
        ("/settings", &["get", "patch"][..]),
        ("/blocklist-presets", &["get"]),
        ("/blocklists", &["get", "post"]),
        ("/blocklists/{id}", &["get", "patch", "delete"]),
        ("/blocklists/{id}/test", &["post"]),
        ("/lookup", &["post"]),
        ("/senders", &["get", "post"]),
        ("/senders/{id}", &["delete"]),
    ] {
        for method in methods {
            let operation = &paths[&format!("{BASE}{path}")][*method];
            assert!(operation["responses"].is_object(), "{method} {path}");
            assert_eq!(operation["tags"], json!(["antispam"]));
        }
    }
    let schemas = doc["components"]["schemas"].as_object().unwrap();
    for name in [
        "AntispamSettings",
        "UpdateAntispamSettings",
        "SignalWeight",
        "BlocklistPreset",
        "BlocklistPresetList",
        "Blocklist",
        "BlocklistList",
        "BlocklistHealth",
        "ReturnCode",
        "CreateBlocklist",
        "UpdateBlocklist",
        "BlocklistTest",
        "BlocklistProbe",
        "LookupRequest",
        "Lookup",
        "LookupResult",
        "SenderEntry",
        "SenderEntryList",
        "CreateSenderEntry",
    ] {
        assert!(schemas.contains_key(name), "missing schema {name}");
    }
    let blocklist = &schemas["Blocklist"]["properties"];
    for field in ["id", "queryZone", "dqsKey", "health", "codes", "createdAt"] {
        assert!(blocklist[field].is_object(), "Blocklist.{field}");
    }
}
