//! The branding (docs/branding.md) through the real web router and a
//! disposable PostgreSQL store: saved in the admin API, seen in the pages.

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http_body_util::BodyExt;
use rp_blob::FsBlobStore;
use rp_mail::Mail;
use rp_mail::admin::{Grant, NewUser};
use serde_json::{Value, json};
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

const HOST: &str = "mail.example.net";
const PATH: &str = "/api/admin/branding";
const INDEX: &str = "<!doctype html><html><head><meta nonce=\"__CSP_NONCE__\"></head><body>";

fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}

struct Env {
    _dir: TempDir,
    router: Router,
    store: Arc<rp_store_postgres::PostgresStore>,
}

async fn env() -> Env {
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
            display_name: "x".into(),
            password: test_password().into(),
            quota_bytes: None,
            grants,
            directory: None,
        })
        .await
        .unwrap();
    }
    let root = |name: &str| {
        let root = dir.path().join(name);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("index.html"), INDEX).unwrap();
        Some(root)
    };
    let mut config = rp_http::Config::new();
    config.allow_insecure_http = true;
    config.hostname = HOST.into();
    config.web_root = root("web");
    config.admin_root = root("admin");
    let router = rp_http::router(mail, &config).unwrap();
    Env {
        _dir: dir,
        router,
        store,
    }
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

    async fn page(&self, path: &str) -> String {
        let (status, _, body) = self.raw("GET", path, None, "").await;
        assert_eq!(status, StatusCode::OK);
        String::from_utf8(body.to_vec()).unwrap()
    }

    async fn login(&self, address: &str) -> String {
        let body = json!({"username": address, "password": test_password()});
        let (status, headers, _) = self.raw("POST", "/api/auth/login", Some(body), "").await;
        assert_eq!(status, StatusCode::OK);
        let cookie = headers["set-cookie"].to_str().unwrap();
        cookie.split(';').next().unwrap().to_owned()
    }
}

/// A whole PNG of one colour; `tag` makes its bytes differ.
fn png(width: u32, height: u32, tag: u8) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width, height);
    encoder.set_color(png::ColorType::Grayscale);
    let mut writer = encoder.write_header().unwrap();
    writer
        .write_image_data(&vec![tag; (width * height) as usize])
        .unwrap();
    writer.finish().unwrap();
    out
}

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

#[tokio::test(flavor = "multi_thread")]
async fn only_server_admins_read_or_change_it() {
    let env = env().await;
    let dana = env.login("dana@example.org").await;
    for (cookie, expected) in [
        ("", StatusCode::UNAUTHORIZED),
        (&dana, StatusCode::FORBIDDEN),
    ] {
        for (method, body) in [
            ("GET", None),
            ("PUT", Some(json!({"name": "X", "expectedRevision": 0}))),
        ] {
            let (status, _, _) = env.raw(method, PATH, body, cookie).await;
            assert_eq!(status, expected, "{method}");
        }
    }
    let root = env.login("root@example.org").await;
    assert_eq!(env.get(&root).await["revision"], 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_save_shows_in_both_apps_and_a_reset_removes_it() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    assert!(!env.page("/").await.contains("rustpost-branding"));

    let logo = png(300, 80, 1);
    let name = "A&B \"<script>\" __CSP_NONCE__";
    let (status, saved) = env
        .put(
            json!({"name": name, "primaryColor": "#1A6BB8", "logo": b64(&logo),
                "expectedRevision": 0}),
            &root,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["primaryColor"], "#1a6bb8");
    assert_eq!(
        (&saved["logo"]["width"], &saved["logo"]["height"]),
        (&json!(300), &json!(80))
    );
    assert_eq!(saved["icon"], Value::Null);
    assert_eq!(env.get(&root).await, saved);

    for path in ["/", "/mail/inbox", "/admin/", "/admin/users"] {
        let page = env.page(path).await;
        let start = page
            .find("<meta name=\"rustpost-branding\" content=\"")
            .unwrap();
        assert!(start < page.find("</head>").unwrap());
        let content = page[start..].split("content=\"").nth(1).unwrap();
        let content = content.split('"').next().unwrap();
        assert!(!content.contains(['<', '>']), "{content}");
        let content = content
            .replace("&quot;", "\"")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&");
        let content: Value = serde_json::from_str(&content).unwrap();
        assert_eq!(
            content,
            json!({"name": name, "primaryColor": "#1a6bb8", "logo": saved["logo"]})
        );
    }

    let (status, _) = env
        .put(json!({"logo": null, "expectedRevision": 1}), &root)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!env.page("/").await.contains("rustpost-branding"));
}

#[tokio::test(flavor = "multi_thread")]
async fn images_are_public_and_cached_by_content() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    let (first, second) = (png(64, 64, 1), png(64, 64, 2));
    let (_, saved) = env
        .put(json!({"icon": b64(&first), "expectedRevision": 0}), &root)
        .await;
    let old = saved["icon"]["url"].as_str().unwrap().to_owned();
    let (status, headers, body) = env.raw("GET", &old, None, "").await;
    assert_eq!((status, body.as_ref()), (StatusCode::OK, first.as_slice()));
    assert_eq!(headers["content-type"], "image/png");
    assert_eq!(headers["x-content-type-options"], "nosniff");
    assert_eq!(
        headers["cache-control"],
        "public, max-age=31536000, immutable"
    );

    // Left out: kept.
    let (_, kept) = env
        .put(json!({"name": "Acme", "expectedRevision": 1}), &root)
        .await;
    assert_eq!(kept["icon"], saved["icon"]);

    let (_, changed) = env
        .put(json!({"icon": b64(&second), "expectedRevision": 2}), &root)
        .await;
    assert_ne!(changed["icon"]["url"], saved["icon"]["url"]);
    assert_eq!(changed["name"], Value::Null, "a text left out is cleared");
    let (status, headers, body) = env.raw("GET", &old, None, "").await;
    assert_eq!((status, body.as_ref()), (StatusCode::OK, second.as_slice()));
    assert_eq!(headers["cache-control"], "no-store");

    for path in ["/api/branding/logo/x", "/api/branding/other/x"] {
        assert_eq!(
            env.raw("GET", path, None, "").await.0,
            StatusCode::NOT_FOUND
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stale_save_changes_nothing() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    let save = |tag: u8, revision: i64| {
        json!({"name": format!("n{tag}"), "logo": b64(&png(10, 10, tag)),
            "expectedRevision": revision})
    };
    // Two first saves at once: one wins, whole.
    let (a, b) = tokio::join!(env.put(save(1, 0), &root), env.put(save(2, 0), &root));
    let (won, lost) = if a.0 == StatusCode::OK {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(won.0, StatusCode::OK);
    assert_eq!(
        (lost.0, &lost.1["code"]),
        (StatusCode::CONFLICT, &json!("branding.changed"))
    );
    assert_eq!(env.get(&root).await, won.1);

    let (a, b) = tokio::join!(env.put(save(3, 1), &root), env.put(save(4, 1), &root));
    let (won, lost) = if a.0 == StatusCode::OK {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!((won.0, lost.0), (StatusCode::OK, StatusCode::CONFLICT));
    assert_eq!(won.1["revision"], 2);

    for stale in [0, 1, 3, i64::MAX] {
        assert_eq!(env.put(save(5, stale), &root).await.0, StatusCode::CONFLICT);
    }
    assert_eq!(env.get(&root).await, won.1);
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_values_are_named_and_nothing_is_saved() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    let svg = b64(b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>");
    let mut damaged = png(10, 10, 1);
    let at = damaged.windows(4).position(|w| w == b"IDAT").unwrap();
    damaged[at + 6] ^= 0x55;
    let mut big = png(10, 10, 1);
    big.splice(33..33, vec![0; 256 * 1024]);
    for (field, value, code) in [
        ("name", json!("x".repeat(61)), "value.invalid"),
        ("primaryColor", json!("red"), "value.invalid"),
        ("accentColor", json!("#12345"), "value.invalid"),
        ("logo", json!(svg), "image.invalid"),
        ("logoDark", json!("not base64!"), "image.invalid"),
        ("icon", json!(b64(&damaged)), "image.invalid"),
        ("icon", json!(b64(&png(4000, 10, 1))), "image.too_large"),
        ("logo", json!(b64(&big)), "image.too_large"),
    ] {
        let mut body = json!({"expectedRevision": 0});
        body[field] = value;
        let (status, problem) = env.put(body, &root).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{field}");
        assert_eq!(problem["errors"], json!([{"field": field, "code": code}]));
    }
    let (status, _) = env
        .put(
            json!({"logo": "A".repeat(1600 * 1024), "expectedRevision": 0}),
            &root,
        )
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(env.get(&root).await["revision"], 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn pages_load_when_the_branding_cannot_be_read() {
    let env = env().await;
    env.store.break_branding().await;
    let page = env.page("/").await;
    assert!(page.contains("</head>") && !page.contains("rustpost-branding"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_page_does_not_wait_for_a_stuck_database() {
    let env = env().await;
    let held = env.store.hold_branding().await;
    let page = tokio::time::timeout(std::time::Duration::from_secs(20), env.page("/"))
        .await
        .expect("the page waited for the database");
    assert!(page.contains("</head>") && !page.contains("rustpost-branding"));
    drop(held);
}

/// `GET path` as a visitor without a session sends it.
fn visit(env: &Env, path: &str) -> impl Future<Output = StatusCode> + Send + 'static {
    let mut request = Request::get(path)
        .header("host", HOST)
        .body(Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(rp_http::Peer("192.0.2.1:50000".parse().unwrap()));
    let router = env.router.clone();
    async move { router.oneshot(request).await.unwrap().status() }
}

async fn save_icon(env: &Env) -> String {
    let root = env.login("root@example.org").await;
    let icon = json!({"icon": b64(&png(8, 8, 1)), "expectedRevision": 0});
    let (_, saved) = env.put(icon, &root).await;
    saved["icon"]["url"].as_str().unwrap().to_owned()
}

/// More pages and images than the store has connections, while the
/// branding is locked: the mail goes on meanwhile, and so do the pages
/// once the lock is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_stuck_branding_does_not_take_the_connections_of_the_mail() {
    let env = env().await;
    let image = save_icon(&env).await;
    for path in ["/", image.as_str()] {
        let held = env.store.hold_branding().await;
        let mut requests = tokio::task::JoinSet::new();
        for _ in 0..8 {
            requests.spawn(visit(&env, path));
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        env.login("dana@example.org").await;
        assert!(
            requests.try_join_next().is_none(),
            "{path}: the login waited for the lock"
        );
        // Each waits at most for a connection and then for the lock.
        tokio::time::timeout(std::time::Duration::from_secs(20), requests.join_all())
            .await
            .unwrap_or_else(|_| panic!("{path}: a request waits for the lock"));
        drop(held);
        assert_eq!(visit(&env, path).await, StatusCode::OK);
    }
    assert!(env.page("/").await.contains("rustpost-branding"));
}

/// Browsers that go away at every point of a read leave nothing behind on
/// a connection, neither the mail's nor the pages'.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_that_is_given_up_breaks_no_connection() {
    let env = env().await;
    let image = save_icon(&env).await;
    for round in 0..120 {
        let path = if round % 2 == 0 { "/" } else { &image };
        let mut request = Box::pin(visit(&env, path));
        for _ in 0..round / 2 % 12 {
            let polled = poll_once(&mut request).await;
            tokio::time::sleep(std::time::Duration::from_micros(300)).await;
            if polled {
                break;
            }
        }
        drop(request);
        // After each one: the next page would repair the connection.
        for n in 0..3 {
            let name = format!("d{round}-{n}.example");
            rp_store::Store::create_domain(&*env.store, &name)
                .await
                .unwrap_or_else(|error| panic!("round {round}: {error}"));
        }
        let page = env.page("/").await;
        assert!(page.contains("rustpost-branding"), "round {round}");
    }
}

/// Polls once; whether it finished.
async fn poll_once(future: &mut (impl Future<Output = StatusCode> + Unpin)) -> bool {
    std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::pin::Pin::new(&mut *future).poll(cx).is_ready())
    })
    .await
}
