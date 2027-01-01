use super::*;
use axum::body::Body;
use axum::http::{Request as HttpRequest, StatusCode};
use http_body_util::BodyExt;
use rp_blob::FsBlobStore;
use rp_net::access::AccessPolicy;
use serde_json::{Value, json};
use std::path::Path;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HOST: &str = "mail.example.org";
const USER: &str = "ana@example.org";
fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}
const INDEX: &str = "<!doctype html><meta property=\"csp-nonce\" nonce=\"__CSP_NONCE__\">\
                     <script nonce=\"__CSP_NONCE__\" src=\"/assets/app.js\"></script>";

struct Env {
    dir: TempDir,
    mail: Mail,
    router: Router,
    store: Arc<rp_store_postgres::PostgresStore>,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }

    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .map(|v| v.to_str().unwrap())
            .unwrap_or_default()
    }

    fn code(&self) -> String {
        assert_eq!(self.header("content-type"), "application/problem+json");
        self.json()["code"].as_str().unwrap_or("").to_owned()
    }

    fn text(&self) -> String {
        String::from_utf8(self.body.clone()).unwrap()
    }

    /// The `name=value` pair of the session cookie, ready for a request.
    fn cookie(&self) -> String {
        let set = self.header("set-cookie");
        set.split(';').next().unwrap().to_owned()
    }
}

/// A self-signed certificate for `localhost`, as PEM files in `dir`.
fn certificate(dir: &Path) -> (PathBuf, PathBuf, Vec<u8>) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert, certified.cert.pem()).unwrap();
    std::fs::write(&key, certified.signing_key.serialize_pem()).unwrap();
    (cert, key, certified.cert.der().to_vec())
}

fn acceptor(dir: &Path) -> TlsAcceptor {
    let (cert, key, _) = certificate(dir);
    rp_net::load_tls_alpn(&cert, &key, vec![b"h2".to_vec(), b"http/1.1".to_vec()]).unwrap()
}

/// The web root sits next to a file it must never serve, with a symlink
/// pointing at it.
fn web_root(dir: &Path) -> PathBuf {
    let root = dir.join("web");
    std::fs::create_dir_all(root.join("assets")).unwrap();
    std::fs::write(root.join("index.html"), INDEX).unwrap();
    std::fs::write(root.join("assets/app.js"), "console.log(1)").unwrap();
    std::fs::write(root.join("assets/worker.mjs"), "onmessage = () => {}").unwrap();
    std::fs::write(root.join("assets/app.css"), "body{}").unwrap();
    std::fs::write(root.join("favicon.ico"), [0u8, 0, 1, 0]).unwrap();
    std::fs::write(root.join(".env"), "SECRET=1").unwrap();
    std::fs::write(dir.join("secret.txt"), "top secret").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.join("secret.txt"), root.join("assets/link.txt")).unwrap();
    root
}

async fn env_with(configure: impl FnOnce(&mut Config, &Path)) -> Env {
    env_full(false, configure).await
}

/// With `crypto`, the crypto domain on the same store.
async fn env_full(crypto: bool, configure: impl FnOnce(&mut Config, &Path)) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(store.clone(), Arc::new(blobs));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    mail.create_user(org, USER, "Ana", test_password().into())
        .await
        .unwrap();

    let mut config = Config::new();
    config.tls = Some(acceptor(dir.path()));
    config.web_root = Some(web_root(dir.path()));
    if crypto {
        let settings = rp_crypto::Config::new("mail.example.org");
        config.crypto =
            Some(rp_crypto::Crypto::new(store.clone(), mail.clone(), settings).unwrap());
    }
    configure(&mut config, dir.path());
    let router = router(mail.clone(), &config).unwrap();
    Env {
        dir,
        mail,
        router,
        store,
    }
}

async fn env() -> Env {
    env_with(|_, _| {}).await
}

impl Env {
    async fn call(&self, mut request: HttpRequest<Body>) -> Reply {
        request
            .extensions_mut()
            .insert(Peer("192.0.2.1:50000".parse().unwrap()));
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Reply {
            status,
            headers,
            body: body.to_vec(),
        }
    }

    async fn get(&self, path: &str, cookie: Option<&str>) -> Reply {
        let mut request = HttpRequest::get(path).header("host", HOST);
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        self.call(request.body(Body::empty()).unwrap()).await
    }

    async fn post(&self, path: &str, body: Value, cookie: Option<&str>) -> Reply {
        let mut request = post(path);
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        self.call(request.body(Body::from(body.to_string())).unwrap())
            .await
    }

    async fn login(&self, password: &str) -> Reply {
        self.post(
            "/api/auth/login",
            json!({"username": USER, "password": password}),
            None,
        )
        .await
    }

    async fn session(&self) -> String {
        let reply = self.login(test_password()).await;
        assert_eq!(reply.status, StatusCode::OK);
        reply.cookie()
    }
}

fn post(path: &str) -> axum::http::request::Builder {
    HttpRequest::post(path)
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("x-rustpost-request", "1")
}

#[tokio::test(flavor = "multi_thread")]
async fn login_sets_a_strict_host_only_cookie() {
    let env = env().await;
    let reply = env.login(test_password()).await;
    assert_eq!(reply.status, StatusCode::OK);
    let me = reply.json();
    assert_eq!(me["username"], USER);
    assert_eq!(me["displayName"], "Ana");
    assert_eq!(me["admin"], false);
    assert!(me["accountId"].as_str().is_some_and(|id| !id.is_empty()));

    let cookie = reply.header("set-cookie");
    let (pair, attributes) = cookie.split_once("; ").unwrap();
    let token = pair.strip_prefix("__Host-rp_session=").unwrap();
    assert_eq!(token.len(), 43);
    assert_eq!(attributes, "Path=/; HttpOnly; Secure; SameSite=Strict");
    assert_eq!(reply.header("cache-control"), "no-store");

    let idle = Duration::from_secs(60);
    let account = env.mail.web_session(token, idle).await.unwrap().unwrap();
    assert_eq!(me["accountId"], account.id.to_string());
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_password_and_unknown_user_are_the_same_401() {
    let env = env().await;
    let wrong_password = rp_core::AccountId::generate().to_string();
    let wrong = env.login(&wrong_password).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.code(), "auth.invalid_credentials");
    assert_eq!(wrong.json()["type"], "about:blank");
    assert_eq!(wrong.json()["status"], 401);
    assert!(wrong.headers.get("set-cookie").is_none());

    let unknown = env
        .post(
            "/api/auth/login",
            json!({"username": "eva@example.org", "password": "x"}),
            None,
        )
        .await;
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unknown.code(), "auth.invalid_credentials");
}

#[tokio::test(flavor = "multi_thread")]
async fn login_needs_a_small_json_body() {
    let env = env().await;
    let form = HttpRequest::post("/api/auth/login")
        .header("host", HOST)
        .header("x-rustpost-request", "1")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("username=a&password=b"))
        .unwrap();
    let reply = env.call(form).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.code(), "request.invalid");

    let missing = env
        .post("/api/auth/login", json!({"username": USER}), None)
        .await;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST);

    let huge = "x".repeat(20_000);
    let big = env
        .post(
            "/api/auth/login",
            json!({"username": USER, "password": huge}),
            None,
        )
        .await;
    assert_eq!(big.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(big.code(), "request.invalid");
}

#[tokio::test(flavor = "multi_thread")]
async fn state_changes_need_the_csrf_header() {
    let env = env().await;
    for path in ["/api/auth/login", "/api/auth/logout", "/jmap/api"] {
        let request = HttpRequest::post(path)
            .header("host", HOST)
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let reply = env.call(request).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(reply.code(), "csrf.missing_header");
    }
    let wrong_value = HttpRequest::post("/api/auth/logout")
        .header("host", HOST)
        .header("x-rustpost-request", "yes")
        .body(Body::empty())
        .unwrap();
    assert_eq!(env.call(wrong_value).await.code(), "csrf.missing_header");
}

#[tokio::test(flavor = "multi_thread")]
async fn foreign_origin_is_refused() {
    let env = env().await;
    let body = json!({"username": USER, "password": test_password()}).to_string();
    for (origin, expected) in [
        ("https://evil.example", StatusCode::FORBIDDEN),
        ("http://mail.example.org", StatusCode::FORBIDDEN),
        ("null", StatusCode::FORBIDDEN),
        ("https://mail.example.org", StatusCode::OK),
        ("https://MAIL.example.org:443", StatusCode::OK),
    ] {
        let request = post("/api/auth/login")
            .header("origin", origin)
            .body(Body::from(body.clone()))
            .unwrap();
        let reply = env.call(request).await;
        assert_eq!(reply.status, expected, "{origin}");
        if expected == StatusCode::FORBIDDEN {
            assert_eq!(reply.code(), "csrf.bad_origin");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn me_needs_a_live_session() {
    let env = env().await;
    let none = env.get("/api/auth/me", None).await;
    assert_eq!(none.status, StatusCode::UNAUTHORIZED);
    assert_eq!(none.code(), "auth.required");

    let forged = format!("__Host-rp_session={}", "A".repeat(43));
    let forged = env.get("/api/auth/me", Some(&forged)).await;
    assert_eq!(forged.code(), "auth.required");

    let cookie = env.session().await;
    let me = env.get("/api/auth/me", Some(&cookie)).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.json()["username"], USER);

    // The cookie is found among others.
    let mixed = format!("theme=dark; {cookie}; lang=es");
    assert_eq!(
        env.get("/api/auth/me", Some(&mixed)).await.status,
        StatusCode::OK
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_deletes_the_session_on_the_server() {
    let env = env().await;
    let cookie = env.session().await;
    let token = cookie.split_once('=').unwrap().1.to_owned();

    let reply = env.post("/api/auth/logout", json!({}), Some(&cookie)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert_eq!(
        reply.header("set-cookie"),
        "__Host-rp_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"
    );
    // Replaying the old cookie must not work, even though a browser would
    // have dropped it.
    let me = env.get("/api/auth/me", Some(&cookie)).await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    let idle = Duration::from_secs(60);
    assert!(env.mail.web_session(&token, idle).await.unwrap().is_none());

    let again = env.post("/api/auth/logout", json!({}), None).await;
    assert_eq!(again.status, StatusCode::NO_CONTENT);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_login_replaces_the_old_session() {
    let env = env().await;
    let old = env.session().await;
    let request = post("/api/auth/login")
        .header("cookie", &old)
        .body(Body::from(
            json!({"username": USER, "password": test_password()}).to_string(),
        ))
        .unwrap();
    let new = env.call(request).await.cookie();
    assert_ne!(old, new);
    assert_eq!(
        env.get("/api/auth/me", Some(&old)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        env.get("/api/auth/me", Some(&new)).await.status,
        StatusCode::OK
    );
}

/// A login that verified the password just before a reset committed opens
/// no session: the reset could not have ended it, and it could approve
/// OAuth grants. The reset here keeps the password but salts it anew, so
/// what is refused is the stale check, not the password.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_overtaken_by_a_password_reset_opens_no_session() {
    use rp_store::Store;
    let env = env().await;
    let ana = env.store.account_by_login(USER).await.unwrap().unwrap();
    let rehashed = rp_identity::hash_password(test_password().into())
        .await
        .unwrap();

    // The login reads the old hash and verifies it, then waits for the
    // account the reset holds; the reset commits; the login goes on.
    let mut reset = env.store.hold_account(ana.id).await;
    let (stale, ()) = tokio::join!(env.login(test_password()), async move {
        reset.wait_for_waiter().await;
        reset.change_password(rehashed).await;
    });
    assert_eq!(stale.status, StatusCode::UNAUTHORIZED);
    assert_eq!(stale.code(), "auth.invalid_credentials");
    assert!(stale.headers.get(header::SET_COOKIE).is_none());

    // A login that checks the new hash works.
    let cookie = env.session().await;
    assert_eq!(
        env.get("/api/auth/me", Some(&cookie)).await.status,
        StatusCode::OK
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_sessions_are_rejected() {
    let absolute = env_with(|c, _| c.session_lifetime = Duration::ZERO).await;
    let cookie = absolute.session().await;
    let reply = absolute.get("/api/auth/me", Some(&cookie)).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.code(), "auth.required");

    let idle = env_with(|c, _| c.session_idle = Duration::ZERO).await;
    let cookie = idle.session().await;
    let reply = idle.get("/api/auth/me", Some(&cookie)).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
}

/// A database that does not answer must not use up the logins of the user,
/// which every protocol shares.
#[tokio::test(flavor = "multi_thread")]
async fn logins_that_could_not_be_checked_are_not_failures() {
    let env = env_with(|c, _| {
        c.access = Access::new(AccessPolicy {
            failed_per_user: 3,
            ..AccessPolicy::default()
        });
    })
    .await;
    env.store.break_logins(true).await;
    for _ in 0..5 {
        let reply = env.login(test_password()).await;
        assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    }
    env.store.break_logins(false).await;
    assert_eq!(env.login(test_password()).await.status, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn repeated_failures_are_rate_limited() {
    let env = env_with(|c, _| {
        c.access = Access::new(AccessPolicy {
            failed_per_user: 3,
            ..AccessPolicy::default()
        });
    })
    .await;
    let wrong_password = rp_core::AccountId::generate().to_string();
    for _ in 0..3 {
        assert_eq!(
            env.login(&wrong_password).await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    // Even the right password waits out the window now.
    let limited = env.login(test_password()).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.code(), "auth.rate_limited");
}

#[tokio::test(flavor = "multi_thread")]
async fn jmap_needs_a_session() {
    let env = env().await;
    for path in [
        "/jmap/session",
        "/.well-known/jmap",
        "/jmap/download/x/y/z.txt",
    ] {
        let reply = env.get(path, None).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(reply.code(), "auth.required");
    }
    let api = env.post("/jmap/api", json!({}), None).await;
    assert_eq!(api.status, StatusCode::UNAUTHORIZED);
    assert_eq!(api.code(), "auth.required");
}

#[tokio::test(flavor = "multi_thread")]
async fn jmap_reaches_the_crypto_domain_when_enabled() {
    let crypto = rp_jmap::RUSTPOST_CRYPTO;
    let call = json!({
        "using": ["urn:ietf:params:jmap:core", crypto],
        "methodCalls": [["CryptoSettings/get", { "accountId": "ACCOUNT" }, "0"]],
    });
    for enabled in [false, true] {
        let env = env_full(enabled, |_, _| {}).await;
        let cookie = env.session().await;
        let session = env.get("/jmap/session", Some(&cookie)).await.json();
        assert_eq!(
            session["capabilities"].get(crypto).is_some(),
            enabled,
            "{session}"
        );
        let account = session["primaryAccounts"]["urn:ietf:params:jmap:core"]
            .as_str()
            .unwrap()
            .to_owned();
        let body: Value =
            serde_json::from_str(&call.to_string().replace("ACCOUNT", &account)).unwrap();
        let reply = env.post("/jmap/api", body, Some(&cookie)).await.json();
        let answer = &reply["methodResponses"][0];
        if enabled {
            assert_eq!(answer[0], "CryptoSettings/get", "{reply}");
            assert_eq!(answer[1]["list"][0]["id"], "singleton");
        } else {
            assert_eq!(answer[1]["type"], "unknownMethod");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn jmap_passes_through_to_rm_jmap() {
    let env = env().await;
    let cookie = env.session().await;

    let session = env.get("/jmap/session", Some(&cookie)).await;
    assert_eq!(session.status, StatusCode::OK);
    assert!(session.json().is_object());
    assert_eq!(session.header("cache-control"), "no-store");

    let well_known = env.get("/.well-known/jmap", Some(&cookie)).await;
    assert_eq!(well_known.status, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(well_known.header("location"), "/jmap/session");

    // Valid JSON but not a JMAP request: rp-jmap's own error comes back as a
    // problem document typed with its URN.
    let api = env
        .post("/jmap/api", json!({"nonsense": true}), Some(&cookie))
        .await;
    assert_eq!(api.header("content-type"), "application/problem+json");
    assert_eq!(api.json()["type"], "urn:ietf:params:jmap:error:notRequest");
    assert_eq!(api.json()["status"], api.status.as_u16());

    let broken = post("/jmap/api")
        .header("cookie", &cookie)
        .body(Body::from("{not json"))
        .unwrap();
    let broken = env.call(broken).await;
    assert_eq!(broken.status, StatusCode::BAD_REQUEST);
    assert_eq!(broken.json()["type"], "urn:ietf:params:jmap:error:notJSON");

    let me = env.get("/api/auth/me", Some(&cookie)).await.json();
    let account = me["accountId"].as_str().unwrap();
    let missing = env
        .get(
            &format!("/jmap/download/{account}/nope/a.txt?type=text/plain"),
            Some(&cookie),
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    let foreign = env
        .get("/jmap/download/someone-else/nope/a.txt", Some(&cookie))
        .await;
    assert_eq!(foreign.status, StatusCode::NOT_FOUND);
    assert_eq!(foreign.code(), "not_found");
}

#[tokio::test(flavor = "multi_thread")]
async fn jmap_request_size_is_limited() {
    let env = env_with(|c, _| c.max_request_size = 64).await;
    let cookie = env.session().await;
    let big = json!({"using": [], "methodCalls": [], "pad": "x".repeat(100)});
    let reply = env.post("/jmap/api", big, Some(&cookie)).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.json()["type"], "urn:ietf:params:jmap:error:limit");
    assert_eq!(reply.json()["limit"], "maxSizeRequest");
}

fn nonce_of(reply: &Reply) -> String {
    let csp = reply.header("content-security-policy");
    let start = csp.find("'nonce-").unwrap() + "'nonce-".len();
    let end = start + csp[start..].find('\'').unwrap();
    csp[start..end].to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn index_gets_a_fresh_nonce_each_time() {
    let env = env().await;
    let first = env.get("/", None).await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.header("content-type"), "text/html; charset=utf-8");
    assert_eq!(first.header("cache-control"), "no-store");
    let nonce = nonce_of(&first);
    assert!(nonce.len() >= 22);
    assert_eq!(first.header("content-security-policy"), files::csp(&nonce));
    let body = first.text();
    assert!(!body.contains("__CSP_NONCE__"));
    assert_eq!(body.matches(&format!("nonce=\"{nonce}\"")).count(), 2);

    let second = env.get("/mail/inbox", None).await;
    assert_eq!(second.status, StatusCode::OK);
    let other = nonce_of(&second);
    assert_ne!(nonce, other);
    assert!(second.text().contains(&other));

    let direct = env.get("/index.html", None).await;
    assert!(!direct.text().contains("__CSP_NONCE__"));
}

#[test]
fn csp_matches_the_contract() {
    let nonce = rp_core::AccountId::generate().to_string();
    let expected = format!(
        "default-src 'self'; script-src 'self' 'nonce-{nonce}' 'wasm-unsafe-eval'; \
         style-src 'self' 'nonce-{nonce}'; style-src-attr 'unsafe-inline'; \
         img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; \
         frame-src 'self' blob:; worker-src 'self'; object-src 'none'; base-uri 'none'; \
         frame-ancestors 'none'; form-action 'self'"
    );
    assert_eq!(files::csp(&nonce), expected);
    assert_eq!(
        files::WORKER_CSP,
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn assets_are_immutable_and_typed() {
    let env = env().await;
    let js = env.get("/assets/app.js", None).await;
    assert_eq!(js.status, StatusCode::OK);
    assert_eq!(js.header("content-type"), "text/javascript; charset=utf-8");
    assert_eq!(
        js.header("cache-control"),
        "public, max-age=31536000, immutable"
    );
    assert_eq!(js.text(), "console.log(1)");
    // The policy a Worker started from a built script gets (crypto 8.6).
    assert_eq!(js.header("content-security-policy"), files::WORKER_CSP);
    let worker = env.get("/assets/worker.mjs", None).await;
    assert_eq!(worker.header("content-security-policy"), files::WORKER_CSP);
    let style = env.get("/assets/app.css", None).await;
    assert_eq!(style.status, StatusCode::OK);
    assert_eq!(style.header("content-security-policy"), "");

    let icon = env.get("/favicon.ico", None).await;
    assert_eq!(icon.header("content-type"), "image/x-icon");
    assert_eq!(icon.header("cache-control"), "no-cache");
    assert_eq!(icon.header("content-security-policy"), "");

    // Built in: the web root has no robots.txt of its own.
    let robots = env.get("/robots.txt", None).await;
    assert_eq!(robots.status, StatusCode::OK);
    assert_eq!(robots.header("content-type"), "text/plain; charset=utf-8");
    assert_eq!(robots.text(), files::ROBOTS_TXT);
    assert_eq!(robots.text(), "User-agent: *\nDisallow: /\n");

    assert_eq!(
        env.get("/assets/missing.js", None).await.status,
        StatusCode::NOT_FOUND
    );
    let api = env.get("/api/nothing-here", None).await;
    assert_eq!(api.status, StatusCode::NOT_FOUND);
    assert_eq!(api.code(), "not_found");
    let put = HttpRequest::delete("/assets/app.js")
        .header("host", HOST)
        .header("x-rustpost-request", "1")
        .body(Body::empty())
        .unwrap();
    assert_eq!(env.call(put).await.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test(flavor = "multi_thread")]
async fn paths_cannot_leave_the_web_root() {
    let env = env().await;
    for path in [
        "/../secret.txt",
        "/assets/../../secret.txt",
        "/%2e%2e/secret.txt",
        "/assets/%2E%2E/%2e%2e/secret.txt",
        "/%2Fetc%2Fpasswd",
        "/..%5csecret.txt",
        "/.env",
        "/assets/link.txt",
    ] {
        let reply = env.get(path, None).await;
        assert!(
            reply.status == StatusCode::BAD_REQUEST || reply.status == StatusCode::NOT_FOUND,
            "{path}: {}",
            reply.status
        );
        assert!(!reply.text().contains("top secret"), "{path}");
        assert!(!reply.text().contains("SECRET=1"), "{path}");
    }
    // An absolute path is just a path below the root, here an app route.
    let absolute = env.get("//etc/passwd", None).await;
    assert!(absolute.text().contains("csp-nonce"));
    let absolute = env.get("//etc/hosts.txt", None).await;
    assert_eq!(absolute.status, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn every_response_has_the_security_headers() {
    let env = env().await;
    let cookie = env.session().await;
    let replies = [
        env.get("/", None).await,
        env.get("/assets/app.js", None).await,
        env.get("/missing.png", None).await,
        env.get("/api/auth/me", None).await,
        env.get("/api/auth/me", Some(&cookie)).await,
        env.post("/api/auth/logout", json!({}), None).await,
    ];
    for reply in replies {
        assert_eq!(reply.header("x-robots-tag"), "noindex, nofollow");
        assert_eq!(reply.header("x-content-type-options"), "nosniff");
        assert_eq!(reply.header("referrer-policy"), "no-referrer");
        assert_eq!(
            reply.header("strict-transport-security"),
            "max-age=31536000"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_web_root_the_page_says_so() {
    let env = env_with(|c, _| c.web_root = None).await;
    let reply = env.get("/", None).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.text().contains("not installed"));
    assert_eq!(
        env.get("/assets/app.js", None).await.status,
        StatusCode::NOT_FOUND
    );
}

const ADMIN_INDEX: &str = "<!doctype html><title>admin</title>\
                           <script nonce=\"__CSP_NONCE__\" src=\"/admin/assets/a.js\"></script>";

fn admin_root(dir: &Path) -> PathBuf {
    let root = dir.join("admin");
    std::fs::create_dir_all(root.join("assets")).unwrap();
    std::fs::write(root.join("index.html"), ADMIN_INDEX).unwrap();
    std::fs::write(root.join("assets/a.js"), "admin()").unwrap();
    std::fs::write(root.join("logo.svg"), "<svg/>").unwrap();
    std::fs::write(root.join(".env"), "SECRET=1").unwrap();
    root
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_console_is_served_under_admin() {
    let env = env_with(|c, dir| c.admin_root = Some(admin_root(dir))).await;
    for path in [
        "/admin",
        "/admin/",
        "/admin/users/123",
        "/admin/index.html",
        // Routes that end in a domain or an address are not files.
        "/admin/domains/example.org",
        "/admin/users/ana@example.com",
    ] {
        let page = env.get(path, None).await;
        assert_eq!(page.status, StatusCode::OK, "{path}");
        assert_eq!(page.header("cache-control"), "no-store");
        let nonce = nonce_of(&page);
        assert_eq!(page.header("content-security-policy"), files::csp(&nonce));
        assert!(page.text().contains("<title>admin</title>"), "{path}");
        assert!(page.text().contains(&format!("nonce=\"{nonce}\"")));
    }
    let js = env.get("/admin/assets/a.js", None).await;
    assert_eq!(js.text(), "admin()");
    assert_eq!(
        js.header("cache-control"),
        "public, max-age=31536000, immutable"
    );
    let logo = env.get("/admin/logo.svg", None).await;
    assert_eq!(logo.header("content-type"), "image/svg+xml");
    assert_eq!(logo.header("cache-control"), "no-cache");
    for path in [
        "/admin/.env",
        "/admin/assets/missing.js",
        "/admin/../secret.txt",
        "/admin/%2e%2e/secret.txt",
        // The webmail's files are not the console's.
        "/admin/favicon.ico",
    ] {
        let reply = env.get(path, None).await;
        assert!(
            reply.status == StatusCode::BAD_REQUEST || reply.status == StatusCode::NOT_FOUND,
            "{path}: {}",
            reply.status
        );
    }
    // The webmail keeps the rest of the namespace.
    assert!(env.get("/mail", None).await.text().contains("csp-nonce"));
}

#[tokio::test(flavor = "multi_thread")]
async fn without_an_admin_root_the_console_says_so() {
    let env = env().await;
    let page = env.get("/admin/", None).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text().contains("admin console is not installed"));
    let asset = env.get("/admin/assets/a.js", None).await;
    assert_eq!(asset.status, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_api_is_behind_the_session_and_csrf_layers() {
    let env = env().await;
    let anonymous = env.get("/api/admin/me", None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous.code(), "auth.required");
    assert_eq!(anonymous.header("cache-control"), "no-store");
    assert_eq!(anonymous.header("x-content-type-options"), "nosniff");

    // A plain user is signed in but holds no admin grant.
    let cookie = env.session().await;
    let user = env.get("/api/admin/me", Some(&cookie)).await;
    assert_eq!(user.status, StatusCode::FORBIDDEN);
    assert_eq!(user.code(), "admin.forbidden");

    let no_header = HttpRequest::post("/api/admin/domains")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("cookie", &cookie)
        .body(Body::from(r#"{"name":"x.org"}"#))
        .unwrap();
    assert_eq!(env.call(no_header).await.code(), "csrf.missing_header");
    let foreign = post("/api/admin/domains")
        .header("origin", "https://evil.example")
        .header("cookie", &cookie)
        .body(Body::from(r#"{"name":"x.org"}"#))
        .unwrap();
    assert_eq!(env.call(foreign).await.code(), "csrf.bad_origin");
    let delete = HttpRequest::delete("/api/admin/domains/example.org")
        .header("host", HOST)
        .header("cookie", &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(env.call(delete).await.code(), "csrf.missing_header");

    let missing = env.get("/api/admin/nothing", Some(&cookie)).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.code(), "not_found");
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_http_needs_an_explicit_opt_in() {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let refused = serve(listener, mail, Config::new()).await;
    assert!(refused.unwrap_err().to_string().contains("tls"));

    let env = env_with(|c, _| {
        c.tls = None;
        c.allow_insecure_http = true;
    })
    .await;
    let reply = env.login(test_password()).await;
    let cookie = reply.header("set-cookie");
    assert!(cookie.starts_with("rp_session="), "{cookie}");
    assert!(cookie.ends_with("; Path=/; HttpOnly; SameSite=Strict"));
    let ok = post("/api/auth/login")
        .header("origin", "http://mail.example.org")
        .body(Body::from(
            json!({"username": USER, "password": test_password()}).to_string(),
        ))
        .unwrap();
    assert_eq!(env.call(ok).await.status, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_web_root_fails_at_startup() {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs));
    let mut config = Config::new();
    config.allow_insecure_http = true;
    config.web_root = Some(dir.path().join("nope"));
    assert!(router(mail, &config).is_err());
}

/// One request over a real TLS connection; returns the raw response.
async fn https(
    port: u16,
    roots: &rustls::RootCertStore,
    alpn: &[u8],
    request: String,
) -> (Option<Vec<u8>>, String) {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots.clone())
    .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(name, tcp).await.unwrap();
    let negotiated = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    if request.is_empty() {
        return (negotiated, String::new());
    }
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    tls.read_to_end(&mut response).await.unwrap();
    (negotiated, String::from_utf8(response).unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_over_real_tls() {
    let env = env().await;
    let (cert, key, der) = certificate(env.dir.path());
    let mut config = Config::new();
    config.tls = Some(
        rp_net::load_tls_alpn(&cert, &key, vec![b"h2".to_vec(), b"http/1.1".to_vec()]).unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(serve(listener, env.mail.clone(), config));

    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.into()).unwrap();

    let (h2, _) = https(port, &roots, b"h2", String::new()).await;
    assert_eq!(h2.as_deref(), Some(&b"h2"[..]));

    let body = json!({"username": USER, "password": test_password()}).to_string();
    let login = format!(
        "POST /api/auth/login HTTP/1.1\r\nHost: localhost:{port}\r\n\
         Origin: https://localhost:{port}\r\nX-RustPost-Request: 1\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let (alpn, response) = https(port, &roots, b"http/1.1", login).await;
    assert_eq!(alpn.as_deref(), Some(&b"http/1.1"[..]));
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let cookie = response
        .lines()
        .find_map(|line| line.strip_prefix("set-cookie: "))
        .and_then(|value| value.split(';').next())
        .unwrap()
        .to_owned();
    assert!(cookie.starts_with("__Host-rp_session="));

    let me = format!(
        "GET /api/auth/me HTTP/1.1\r\nHost: localhost:{port}\r\nCookie: {cookie}\r\n\
         Connection: close\r\n\r\n"
    );
    let (_, response) = https(port, &roots, b"http/1.1", me).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains(USER));
}

/// A raw upload with the CSRF header, optionally declaring its length.
fn upload_request(
    path: &str,
    cookie: &str,
    bytes: Vec<u8>,
    declare_length: bool,
) -> axum::http::request::Builder {
    let mut request = HttpRequest::post(path)
        .header("host", HOST)
        .header("cookie", cookie)
        .header("x-rustpost-request", "1")
        .header("content-type", "image/png");
    if declare_length {
        request = request.header("content-length", bytes.len().to_string());
    }
    request
}

async fn account_of(env: &Env, cookie: &str) -> String {
    let me = env.get("/api/auth/me", Some(cookie)).await.json();
    me["accountId"].as_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn uploads_round_trip_through_download() {
    let env = env().await;
    let cookie = env.session().await;
    let account = account_of(&env, &cookie).await;
    let bytes: Vec<u8> = (0..=255u8).cycle().take(100_000).collect();
    let request = upload_request(
        &format!("/jmap/upload/{account}/"),
        &cookie,
        bytes.clone(),
        true,
    )
    .body(Body::from(bytes.clone()))
    .unwrap();
    let reply = env.call(request).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text());
    let answer = reply.json();
    assert_eq!(answer["accountId"], account);
    assert_eq!(answer["type"], "image/png");
    assert_eq!(answer["size"], bytes.len());
    let blob = answer["blobId"].as_str().unwrap();

    let download = env
        .get(
            &format!("/jmap/download/{account}/{blob}/logo.png"),
            Some(&cookie),
        )
        .await;
    assert_eq!(download.status, StatusCode::OK);
    assert_eq!(download.header("content-type"), "image/png");
    assert_eq!(download.body, bytes);

    // Without a usable type the upload is just bytes.
    let request = HttpRequest::post(format!("/jmap/upload/{account}/"))
        .header("host", HOST)
        .header("cookie", &cookie)
        .header("x-rustpost-request", "1")
        .header("content-type", "text/html\r\nx")
        .body(Body::from("hi"));
    let reply = match request {
        Ok(request) => env.call(request).await,
        // The client library may refuse the header itself; then use none.
        Err(_) => {
            let request = HttpRequest::post(format!("/jmap/upload/{account}/"))
                .header("host", HOST)
                .header("cookie", &cookie)
                .header("x-rustpost-request", "1")
                .body(Body::from("hi"))
                .unwrap();
            env.call(request).await
        }
    };
    assert_eq!(reply.status, StatusCode::CREATED);
    assert_eq!(reply.json()["type"], "application/octet-stream");
}

#[tokio::test(flavor = "multi_thread")]
async fn uploads_need_a_session_csrf_and_the_own_account() {
    let env = env().await;
    let cookie = env.session().await;
    let account = account_of(&env, &cookie).await;
    let path = format!("/jmap/upload/{account}/");

    let anonymous = HttpRequest::post(&path)
        .header("host", HOST)
        .header("x-rustpost-request", "1")
        .body(Body::from("x"))
        .unwrap();
    let reply = env.call(anonymous).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.code(), "auth.required");

    let no_header = HttpRequest::post(&path)
        .header("host", HOST)
        .header("cookie", &cookie)
        .body(Body::from("x"))
        .unwrap();
    assert_eq!(env.call(no_header).await.code(), "csrf.missing_header");

    let cross_site = upload_request(&path, &cookie, b"x".to_vec(), true)
        .header("origin", "https://evil.example")
        .body(Body::from("x"))
        .unwrap();
    assert_eq!(env.call(cross_site).await.code(), "csrf.bad_origin");

    let foreign = upload_request("/jmap/upload/someone-else/", &cookie, b"x".to_vec(), true)
        .body(Body::from("x"))
        .unwrap();
    let reply = env.call(foreign).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(reply.code(), "not_found");
}

#[tokio::test(flavor = "multi_thread")]
async fn uploads_are_size_limited() {
    let env = env_with(|c, _| c.max_upload_size = 1_000).await;
    let cookie = env.session().await;
    let account = account_of(&env, &cookie).await;
    let path = format!("/jmap/upload/{account}/");
    // Refused up front when the length is declared, and while streaming
    // when it is not.
    for declare in [true, false] {
        let bytes = vec![7u8; 1_001];
        let request = upload_request(&path, &cookie, bytes.clone(), declare)
            .body(Body::from(bytes))
            .unwrap();
        let reply = env.call(request).await;
        assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE, "{declare}");
        assert_eq!(reply.code(), "request.invalid");
    }
    let bytes = vec![7u8; 1_000];
    let request = upload_request(&path, &cookie, bytes.clone(), false)
        .body(Body::from(bytes))
        .unwrap();
    assert_eq!(env.call(request).await.status, StatusCode::CREATED);
    // Refused uploads leave no temporary files behind.
    let leftovers = walk_files(&env.dir.path().join("blobs"))
        .into_iter()
        .filter(|name| name.starts_with(".tmp"))
        .count();
    assert_eq!(leftovers, 0);
}

fn walk_files(dir: &Path) -> Vec<String> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            names.extend(walk_files(&path));
        } else {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names
}

#[test]
fn only_discovery_routes_log_their_query() {
    assert!(logs_query("/autodiscover/autodiscover.json"));
    assert!(logs_query("/AutoDiscover/AutoDiscover.xml"));
    assert!(logs_query("/.well-known/autoconfig/mail/config-v1.1.xml"));
    assert!(logs_query("/mail/config-v1.1.xml"));
    assert!(!logs_query("/jmap/api"));
    assert!(!logs_query("/api/auth/login"));
    assert!(!logs_query("/dav/calendars/ana"));
}

/// The user's own client, through the JMAP endpoint, teaches the spam
/// classifiers when it moves mail into Junk (docs/spam-engine.md 8); the
/// same request from the server itself (MCP) does not, see rp-mcp.
#[tokio::test(flavor = "multi_thread")]
async fn a_webmail_move_into_junk_queues_spam_feedback() {
    let env = env().await;
    env.mail.enable_spam_learning();
    let cookie = env.session().await;
    let account = env.mail.lookup_recipient(USER).await.unwrap().unwrap();
    env.mail
        .deliver(
            &account,
            Arc::new(b"Subject: offer\r\n\r\ncheap\r\n".to_vec()),
        )
        .await
        .unwrap();
    let inbox = env
        .mail
        .mailbox(account.id, "INBOX")
        .await
        .unwrap()
        .unwrap();
    let junk = env.mail.mailbox(account.id, "Junk").await.unwrap().unwrap();
    let email = env.mail.messages(account.id, inbox.id).await.unwrap()[0].email_id;
    let body = json!({
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [["Email/set", {
            "accountId": account.id.to_string(),
            "update": { rp_jmap::email_jmap_id(email): {
                "mailboxIds": { rp_jmap::mailbox_jmap_id(junk.id): true },
            } },
        }, "0"]],
    });
    let reply = env.post("/jmap/api", body, Some(&cookie)).await.json();
    assert!(
        reply["methodResponses"][0][1]["updated"].is_object(),
        "{reply}"
    );
    let rows = rp_store::Store::spam(env.store.as_ref())
        .open_spam_feedback(10)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!((rows[0].email, rows[0].label.as_str()), (email, "spam"));
}

/// Clients that give up while the database hangs made no wrong guess.
#[tokio::test(flavor = "multi_thread")]
async fn logins_given_up_while_the_database_hangs_are_not_failures() {
    let env = env_with(|c, _| {
        c.access = Access::new(AccessPolicy {
            failed_per_user: 3,
            ..AccessPolicy::default()
        });
    })
    .await;
    let hang = env.store.hang_logins().await;
    for _ in 0..3 {
        let given_up =
            tokio::time::timeout(Duration::from_millis(200), env.login(test_password())).await;
        assert!(given_up.is_err());
    }
    drop(hang);
    assert_eq!(env.login(test_password()).await.status, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_username_with_a_nul_is_a_wrong_one() {
    let env = env().await;
    let body = json!({"username": "ana\0@example.org", "password": test_password()});
    let reply = env.post("/api/auth/login", body, None).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
}
