//! The authorization server and the MCP transport over HTTP, against
//! PostgreSQL (docs/mcp.md 9): the whole flow for each kind of client,
//! every rejection, and what each group of endpoints must ignore.

use super::*;
use axum::body::Body;
use axum::http::{Request as HttpRequest, StatusCode};
use base64::Engine;
use http_body_util::BodyExt;
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use rp_blob::FsBlobStore;
use rp_mail::oauth::{ClientDocuments, DocumentError, pkce_challenge};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

const HOST: &str = "mail.example.org";
const ISSUER: &str = "https://mail.example.org";
const RESOURCE: &str = "https://mail.example.org/mcp";
const REDIRECT: &str = "https://app.example/callback";
const START: i64 = 1_800_000_000;
/// The scope catalogue of docs/mcp.md 5.3, which the 401 of the resource
/// names in full. Written out, so a scope dropped from the catalogue shows.
const EVERY_SCOPE: &str = "mail:read mail:write mail:send folders:write";
const INDEX: &str = "<!doctype html><title>webmail</title>";

fn password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}

/// Client documents served from memory.
#[derive(Default)]
struct Docs {
    pages: Mutex<HashMap<String, Value>>,
    fetches: AtomicUsize,
}

#[async_trait::async_trait]
impl ClientDocuments for Docs {
    async fn fetch(&self, url: &str) -> Result<Vec<u8>, DocumentError> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        match self.pages.lock().unwrap().get(url) {
            Some(document) => Ok(document.to_string().into_bytes()),
            None => Err(DocumentError::Failed("no such host".into())),
        }
    }
}

struct Env {
    dir: tempfile::TempDir,
    mail: Mail,
    /// The store under `mail`, for a test that changes a row directly.
    store: Arc<rp_store_postgres::PostgresStore>,
    router: Router,
    clock: Arc<AtomicI64>,
    docs: Arc<Docs>,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|_| panic!("not JSON: {:?}", String::from_utf8_lossy(&self.body)))
    }

    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .map(|v| v.to_str().unwrap())
            .unwrap_or_default()
    }

    /// The `code` of a problem document.
    fn code(&self) -> String {
        assert_eq!(self.header("content-type"), "application/problem+json");
        self.json()["code"].as_str().unwrap_or("").to_owned()
    }

    /// The `error` of an OAuth error document, which is never cached.
    fn error(&self) -> String {
        assert_eq!(self.header("cache-control"), "no-store");
        self.json()["error"].as_str().unwrap_or("").to_owned()
    }
}

/// A token response.
struct Pair {
    access: String,
    refresh: String,
    scope: String,
}

fn pair(reply: &Reply) -> Pair {
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    assert_eq!(reply.header("cache-control"), "no-store");
    assert_eq!(reply.header("access-control-allow-origin"), "*");
    let body = reply.json();
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["expires_in"], 3600);
    let text = |name: &str| body[name].as_str().unwrap().to_owned();
    let pair = Pair {
        access: text("access_token"),
        refresh: text("refresh_token"),
        scope: text("scope"),
    };
    assert!(pair.access.starts_with("rpat_") && pair.access.len() == 48);
    assert!(pair.refresh.starts_with("rprt_") && pair.refresh.len() == 48);
    pair
}

fn web_root(dir: &std::path::Path) -> PathBuf {
    let root = dir.join("web");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("index.html"), INDEX).unwrap();
    root
}

fn acceptor(dir: &std::path::Path, name: &str) -> (TlsAcceptor, Vec<u8>) {
    let certified = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    let (cert, key) = (
        dir.join(format!("{name}.pem")),
        dir.join(format!("{name}.key")),
    );
    std::fs::write(&cert, certified.cert.pem()).unwrap();
    std::fs::write(&key, certified.signing_key.serialize_pem()).unwrap();
    let acceptor = rp_net::load_tls_alpn(&cert, &key, vec![b"http/1.1".to_vec()]).unwrap();
    (acceptor, certified.cert.der().to_vec())
}

/// MCP on, with documents from memory, a clock the test moves and limits
/// out of the way; `configure` changes what a test is about.
async fn env_with(configure: impl FnOnce(&mut Config)) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = Arc::new(FsBlobStore::new(dir.path().join("blobs")));
    let mail = Mail::new(store.clone(), blobs);
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    for name in ["ana", "eva"] {
        let address = format!("{name}@example.org");
        mail.create_user(org, &address, name, password().into())
            .await
            .unwrap();
    }
    let clock = Arc::new(AtomicI64::new(START));
    let docs = Arc::new(Docs::default());
    let mut config = Config::new();
    config.tls = Some(acceptor(dir.path(), "localhost").0);
    config.web_root = Some(web_root(dir.path()));
    let mut mcp = Mcp::new(ISSUER);
    mcp.documents = Some(docs.clone());
    let time = clock.clone();
    mcp.clock = Some(Arc::new(move || time.load(Ordering::SeqCst)));
    mcp.requests_per_minute = 100_000;
    mcp.registrations_per_hour = 100_000;
    mcp.token_requests_per_minute = 100_000;
    mcp.document_fetches_per_minute = 100_000;
    mcp.node_registrations_per_hour = 100_000;
    config.mcp = Some(mcp);
    configure(&mut config);
    let router = router(mail.clone(), &config).unwrap();
    Env {
        dir,
        mail,
        store,
        router,
        clock,
        docs,
    }
}

async fn env() -> Env {
    env_with(|_| {}).await
}

fn encode(value: &str) -> String {
    utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}

fn form_body(fields: &[(&str, &str)]) -> String {
    let pairs: Vec<String> = fields
        .iter()
        .map(|(name, value)| format!("{name}={}", encode(value)))
        .collect();
    pairs.join("&")
}

fn basic(id: &str, secret: &str) -> String {
    let credentials = format!("{}:{}", encode(id), encode(secret));
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(credentials)
    )
}

/// The query parameters of a redirect, decoded.
fn query_of(redirect: &str, base: &str) -> HashMap<String, String> {
    let query = redirect
        .strip_prefix(base)
        .and_then(|rest| rest.strip_prefix('?'))
        .unwrap_or_else(|| panic!("{redirect} does not go to {base}"));
    query
        .split('&')
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap();
            let value = percent_decode_str(value).decode_utf8().unwrap();
            (name.to_owned(), value.into_owned())
        })
        .collect()
}

fn verifier(tag: &str) -> String {
    format!("{tag:-<50}")
}

/// An authorization request as the consent page sends it.
fn authorization(client: &str, verifier: &str, scope: &str) -> Value {
    json!({
        "response_type": "code",
        "client_id": client,
        "redirect_uri": REDIRECT,
        "code_challenge": pkce_challenge(verifier).unwrap(),
        "code_challenge_method": "S256",
        "scope": scope,
        "state": "st&te=1",
        "resource": RESOURCE,
    })
}

impl Env {
    fn advance(&self, seconds: i64) {
        self.clock.fetch_add(seconds, Ordering::SeqCst);
    }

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

    /// A webmail request: JSON with the CSRF header and the cookie.
    async fn api(&self, method: &str, path: &str, body: Value, cookie: Option<&str>) -> Reply {
        let mut request = HttpRequest::builder()
            .method(method)
            .uri(path)
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("x-rustpost-request", "1");
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        self.call(request.body(Body::from(body.to_string())).unwrap())
            .await
    }

    async fn login(&self, name: &str) -> String {
        let body = json!({"username": format!("{name}@example.org"), "password": password()});
        let reply = self.api("POST", "/api/auth/login", body, None).await;
        assert_eq!(reply.status, StatusCode::OK);
        let cookie = reply.header("set-cookie");
        cookie.split(';').next().unwrap().to_owned()
    }

    /// A public request: a form, no CSRF header, no cookie.
    async fn form(
        &self,
        path: &str,
        fields: &[(&str, &str)],
        authorization: Option<&str>,
    ) -> Reply {
        let mut request = HttpRequest::post(path)
            .header("host", HOST)
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some(authorization) = authorization {
            request = request.header("authorization", authorization);
        }
        self.call(request.body(Body::from(form_body(fields))).unwrap())
            .await
    }

    async fn register_raw(&self, metadata: Value) -> Reply {
        let request = HttpRequest::post("/oauth/register")
            .header("host", HOST)
            .header("content-type", "application/json")
            .body(Body::from(metadata.to_string()))
            .unwrap();
        self.call(request).await
    }

    /// Registers a client and returns its id and secret.
    async fn register(&self, auth_method: &str) -> (String, Option<String>) {
        let metadata = json!({
            "redirect_uris": [REDIRECT],
            "client_name": "Test App",
            "token_endpoint_auth_method": auth_method,
        });
        let reply = self.register_raw(metadata).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.json());
        let body = reply.json();
        let secret = body["client_secret"].as_str().map(str::to_owned);
        (body["client_id"].as_str().unwrap().to_owned(), secret)
    }

    async fn check(&self, cookie: &str, request: &Value) -> Reply {
        let body = json!({"request": request});
        self.api("POST", "/api/oauth/authorize/check", body, Some(cookie))
            .await
    }

    /// `Me.accountId` of the session: what the consent page sends back
    /// with its decision.
    async fn account(&self, cookie: &str) -> String {
        let reply = self.get("/api/auth/me", Some(cookie)).await;
        assert_eq!(reply.status, StatusCode::OK);
        reply.json()["accountId"].as_str().unwrap().to_owned()
    }

    async fn decide(&self, cookie: &str, request: &Value, scopes: &[&str]) -> Reply {
        let account = self.account(cookie).await;
        self.decide_as(cookie, &account, request, scopes).await
    }

    /// An approval from a page that showed `account`.
    async fn decide_as(
        &self,
        cookie: &str,
        account: &str,
        request: &Value,
        scopes: &[&str],
    ) -> Reply {
        let body = json!({
            "request": request,
            "approve": true,
            "scopes": scopes,
            "accountId": account,
        });
        self.api("POST", "/api/oauth/authorize/decide", body, Some(cookie))
            .await
    }

    /// Approves and returns the code of the redirect.
    async fn approve(&self, cookie: &str, request: &Value, scopes: &[&str]) -> String {
        let reply = self.decide(cookie, request, scopes).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
        let redirect = reply.json()["redirect"].as_str().unwrap().to_owned();
        let query = query_of(&redirect, request["redirect_uri"].as_str().unwrap());
        assert_eq!(query["iss"], ISSUER);
        assert_eq!(query["state"], "st&te=1", "state comes back as given");
        assert_eq!(query.len(), 3);
        assert_eq!(query["code"].len(), 43);
        query["code"].clone()
    }

    async fn redeem(&self, client: &str, code: &str, verifier: &str) -> Reply {
        let fields = [
            ("grant_type", "authorization_code"),
            ("client_id", client),
            ("code", code),
            ("code_verifier", verifier),
            ("redirect_uri", REDIRECT),
        ];
        self.form("/oauth/token", &fields, None).await
    }

    async fn refresh(&self, client: &str, token: &str) -> Reply {
        let fields = [
            ("grant_type", "refresh_token"),
            ("client_id", client),
            ("refresh_token", token),
        ];
        self.form("/oauth/token", &fields, None).await
    }

    /// The whole flow for a public client: a registered client, an
    /// approval by `user` and the first token pair.
    async fn connect(&self, user: &str, scope: &str) -> (String, String, Pair) {
        let (client, _) = self.register("none").await;
        let cookie = self.login(user).await;
        let verifier = verifier(user);
        let scopes: Vec<&str> = scope.split(' ').collect();
        let code = self
            .approve(&cookie, &authorization(&client, &verifier, scope), &scopes)
            .await;
        let pair = pair(&self.redeem(&client, &code, &verifier).await);
        (client, cookie, pair)
    }

    async fn mcp_with(&self, authorization: Option<&str>, body: &str) -> Reply {
        let mut request = HttpRequest::post("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json");
        if let Some(authorization) = authorization {
            request = request.header("authorization", authorization);
        }
        self.call(request.body(Body::from(body.to_owned())).unwrap())
            .await
    }

    async fn mcp(&self, token: &str) -> Reply {
        let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        self.mcp_with(Some(&format!("Bearer {token}")), ping).await
    }

    /// Whether `/mcp` lets the token in: `false` only for the 401 of a
    /// refused token, `true` only for a ping that `rp-mcp` answered. Any
    /// other answer fails the test, so that a transport that broke for
    /// good tokens cannot pass for one that refuses bad ones.
    async fn works(&self, token: &str) -> bool {
        let reply = self.mcp(token).await;
        if reply.status == StatusCode::UNAUTHORIZED {
            let challenge = reply.header("www-authenticate");
            assert!(challenge.contains("error=\"invalid_token\""), "{challenge}");
            return false;
        }
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        assert_eq!(
            reply.json(),
            json!({"jsonrpc": "2.0", "id": 1, "result": {}}),
            "a ping answered"
        );
        true
    }

    /// The session's connected apps, listed for the session's account.
    async fn grants(&self, cookie: &str) -> Vec<Value> {
        let reply = self.get("/api/oauth/grants", Some(cookie)).await;
        assert_eq!(reply.status, StatusCode::OK);
        let body = reply.json();
        assert_eq!(body["accountId"], json!(self.account(cookie).await));
        assert_eq!(body.as_object().unwrap().len(), 3, "{body}");
        assert!(body["noteAuthors"].is_array(), "{body}");
        body["grants"].as_array().unwrap().clone()
    }

    /// A removal from a page that listed the grants of the session's
    /// account.
    async fn remove_grant(&self, cookie: &str, id: &str) -> Reply {
        let account = self.account(cookie).await;
        self.remove_grant_as(cookie, Some(&account), id).await
    }

    /// A removal from a page that listed the grants of `account`.
    async fn remove_grant_as(&self, cookie: &str, account: Option<&str>, id: &str) -> Reply {
        let path = match account {
            Some(account) => format!("/api/oauth/grants/{id}?accountId={account}"),
            None => format!("/api/oauth/grants/{id}"),
        };
        self.api("DELETE", &path, Value::Null, Some(cookie)).await
    }
}

const PUBLIC_PATHS: [(&str, &str); 7] = [
    ("GET", "/.well-known/oauth-protected-resource"),
    ("GET", "/.well-known/oauth-protected-resource/mcp"),
    ("GET", "/.well-known/oauth-authorization-server"),
    ("POST", "/oauth/register"),
    ("POST", "/oauth/token"),
    ("POST", "/oauth/revoke"),
    ("POST", "/mcp"),
];

#[tokio::test(flavor = "multi_thread")]
async fn metadata_is_built_from_the_public_url_and_never_from_host() {
    let env = env().await;
    let expected_resource = json!({
        "resource": "https://mail.example.org/mcp",
        "authorization_servers": ["https://mail.example.org"],
        "scopes_supported": ["mail:read", "mail:write", "mail:send", "folders:write"],
        "bearer_methods_supported": ["header"],
        "resource_name": "RustPost",
    });
    let expected_server = json!({
        "issuer": "https://mail.example.org",
        "authorization_endpoint": "https://mail.example.org/oauth/authorize",
        "token_endpoint": "https://mail.example.org/oauth/token",
        "registration_endpoint": "https://mail.example.org/oauth/register",
        "revocation_endpoint": "https://mail.example.org/oauth/revoke",
        "scopes_supported": ["mail:read", "mail:write", "mail:send", "folders:write"],
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "revocation_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "authorization_response_iss_parameter_supported": true,
        "client_id_metadata_document_supported": true,
    });
    let documents = [
        ("/.well-known/oauth-protected-resource", &expected_resource),
        (
            "/.well-known/oauth-protected-resource/mcp",
            &expected_resource,
        ),
        ("/.well-known/oauth-authorization-server", &expected_server),
    ];
    for (path, expected) in documents {
        // Whatever the request claims about where it arrived.
        for host in [HOST, "evil.example", "evil.example:8443", "localhost"] {
            let request = HttpRequest::get(path)
                .header("host", host)
                .header("x-forwarded-host", "evil.example")
                .header("forwarded", "host=evil.example;proto=http")
                .header("origin", "https://evil.example")
                .body(Body::empty())
                .unwrap();
            let reply = env.call(request).await;
            assert_eq!(reply.status, StatusCode::OK, "{path}");
            assert_eq!(&reply.json(), expected, "{path} with Host {host}");
            assert!(!String::from_utf8_lossy(&reply.body).contains("evil"));
            assert_eq!(reply.header("cache-control"), "max-age=3600");
            assert_eq!(reply.header("access-control-allow-origin"), "*");
            assert_eq!(reply.header("content-type"), "application/json");
            assert!(reply.headers.get("set-cookie").is_none());
            assert!(
                reply
                    .headers
                    .get("access-control-allow-credentials")
                    .is_none()
            );
        }
        let post = env.form(path, &[], None).await;
        assert_eq!(post.status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(post.header("allow"), "GET");
    }
    // The 401 of the resource points at the same place.
    let challenge = env.mcp_with(None, "{}").await;
    assert_eq!(
        challenge.header("www-authenticate"),
        "Bearer resource_metadata=\"https://mail.example.org/.well-known/oauth-protected-resource/mcp\", \
         scope=\"mail:read mail:write mail:send folders:write\""
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn public_endpoints_answer_preflights_from_any_origin() {
    let env = env().await;
    for (method, path) in PUBLIC_PATHS {
        let request = HttpRequest::builder()
            .method("OPTIONS")
            .uri(path)
            .header("host", HOST)
            .header("origin", "https://app.example")
            .header("access-control-request-method", method)
            .header(
                "access-control-request-headers",
                "authorization, mcp-protocol-version",
            )
            .body(Body::empty())
            .unwrap();
        let reply = env.call(request).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{path}");
        assert_eq!(reply.header("access-control-allow-origin"), "*");
        assert_eq!(
            reply.header("access-control-allow-methods"),
            format!("{method}, OPTIONS")
        );
        let allowed = reply
            .header("access-control-allow-headers")
            .to_ascii_lowercase();
        for name in [
            "authorization",
            "content-type",
            "mcp-protocol-version",
            "mcp-method",
            "mcp-name",
        ] {
            assert!(allowed.contains(name), "{path}: {name}");
        }
        assert!(
            reply
                .headers
                .get("access-control-allow-credentials")
                .is_none()
        );
    }
}

/// A method each cookie route does not take.
const COOKIE_ROUTES_WRONG_METHODS: [(&str, &str); 6] = [
    ("POST", "/oauth/authorize"),
    ("GET", "/api/oauth/authorize/check"),
    ("PUT", "/api/oauth/authorize/decide"),
    ("POST", "/api/oauth/grants"),
    ("GET", "/api/oauth/grants/abc"),
    ("OPTIONS", "/api/oauth/grants"),
];

/// Paths below `/oauth/` and `/mcp/` that no route takes. The webmail
/// renders the first three as the consent page (it ignores trailing
/// slashes), so they must not reach it; the next three are mistyped
/// endpoints. The last ones hold a segment the file server refuses
/// (`files::segments`) or an encoded first segment: below `/oauth/` and
/// `/mcp/` all the same, so not 400 `Invalid path` nor a CSRF error.
const SERVER_ONLY_STRAYS: [&str; 12] = [
    "/oauth/authorize/",
    "/oauth/authorize/?client_id=x&state=y",
    "/oauth/authorize//",
    "/oauth/authorize/x",
    "/oauth/token/",
    "/oauth/",
    "/mcp/",
    "/mcp/%2e%2e",
    "/mcp/./x",
    "/oauth/token%2F",
    "/oauth/%ff",
    "/%6Dcp/x",
];

/// Every stray path is 404, whatever the session and the method; a webmail
/// path is still the webmail.
async fn strays_are_404(env: &Env, cookie: &str) {
    for path in SERVER_ONLY_STRAYS {
        for session in [Some(cookie), None] {
            let reply = env.get(path, session).await;
            assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path} {session:?}");
            assert_eq!(reply.code(), "not_found", "{path} {session:?}");
        }
        // As an assistant sends it to an endpoint it mistyped: no cookie
        // and no CSRF header. The answer is that the path is wrong, not
        // 403 `csrf.missing_header`, nor `csrf.bad_origin` from a browser
        // client on another origin.
        for method in ["POST", "PUT", "DELETE", "OPTIONS", "HEAD"] {
            for origin in [None, Some("https://app.example")] {
                let mut request = HttpRequest::builder()
                    .method(method)
                    .uri(path)
                    .header("host", HOST);
                if let Some(origin) = origin {
                    request = request.header("origin", origin);
                }
                let reply = env.call(request.body(Body::from("{}")).unwrap()).await;
                assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
                if method != "HEAD" {
                    assert_eq!(reply.code(), "not_found", "{method} {path}");
                }
            }
        }
    }
    let page = env.get("/settings/connected-apps", Some(cookie)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(String::from_utf8_lossy(&page.body), INDEX);
}

#[tokio::test(flavor = "multi_thread")]
async fn everything_answers_404_while_mcp_is_off() {
    let env = env_with(|config| config.mcp = None).await;
    let cookie = env.login("ana").await;
    for (method, path) in PUBLIC_PATHS {
        // The documented method, a preflight and methods the path does not
        // take, which would otherwise be 405.
        for method in [method, "OPTIONS", "GET", "PUT", "DELETE"] {
            let request = HttpRequest::builder()
                .method(method)
                .uri(path)
                .header("host", HOST)
                .header("authorization", "Bearer rpat_x")
                .body(Body::empty())
                .unwrap();
            // A bare 404: these are not the webmail's API, and send no
            // problem document (docs/mcp.md 3).
            let reply = env.call(request).await;
            assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
            assert!(reply.body.is_empty(), "{method} {path}");
            for header in ["content-type", "access-control-allow-origin"] {
                assert!(reply.headers.get(header).is_none(), "{method} {path}");
            }
        }
    }
    let cookie_paths = [
        ("POST", "/api/oauth/authorize/check"),
        ("POST", "/api/oauth/authorize/decide"),
        ("GET", "/api/oauth/grants"),
        ("DELETE", "/api/oauth/grants/abc"),
        ("DELETE", "/api/oauth/notes"),
    ];
    // Signed in, signed out or with a session that ended: the routes are
    // not there, rather than asking for a session first.
    let stale = "__Host-rp_session=nonsense";
    for (method, path) in cookie_paths {
        for session in [Some(cookie.as_str()), None, Some(stale)] {
            let reply = env.api(method, path, json!({"request": {}}), session).await;
            assert_eq!(
                reply.status,
                StatusCode::NOT_FOUND,
                "{method} {path} {session:?}"
            );
            assert_eq!(reply.code(), "not_found", "{method} {path} {session:?}");
        }
    }
    for session in [Some(cookie.as_str()), None] {
        let page = env.get("/oauth/authorize?client_id=x", session).await;
        assert_eq!(page.status, StatusCode::NOT_FOUND);
        assert_eq!(page.code(), "not_found");
    }
    // Nor does a method the route does not take tell that it is there:
    // 404, not 405 with `Allow`.
    for (method, path) in COOKIE_ROUTES_WRONG_METHODS {
        for session in [Some(cookie.as_str()), None] {
            let reply = env.api(method, path, json!({}), session).await;
            assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
            assert_eq!(reply.code(), "not_found", "{method} {path}");
        }
    }
    strays_are_404(&env, &cookie).await;
    // The CSRF check still comes first, as for any path: no header, or the
    // header with a foreign `Origin`, is 403 before the route is looked at.
    for (csrf, origin, code) in [
        (None, None, "csrf.missing_header"),
        (Some("1"), Some("https://evil.example"), "csrf.bad_origin"),
    ] {
        for path in ["/api/oauth/authorize/check", "/oauth/authorize"] {
            let mut request = HttpRequest::post(path)
                .header("host", HOST)
                .header("cookie", &cookie)
                .header("content-type", "application/json");
            if let Some(csrf) = csrf {
                request = request.header("x-rustpost-request", csrf);
            }
            if let Some(origin) = origin {
                request = request.header("origin", origin);
            }
            let reply = env.call(request.body(Body::from("{}")).unwrap()).await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path} {code}");
            assert_eq!(reply.code(), code, "{path}");
        }
    }
    let me = env.get("/api/auth/me", Some(&cookie)).await;
    assert_eq!(me.json()["mcp"], false);

    // On: the consent page is the webmail, and `Me` says so.
    let env = self::env().await;
    let cookie = env.login("ana").await;
    let page = env.get("/oauth/authorize?client_id=x&state=y", None).await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(String::from_utf8_lossy(&page.body), INDEX);
    let me = env.get("/api/auth/me", Some(&cookie)).await;
    assert_eq!(me.json()["mcp"], true);
    // Only at exactly that path.
    strays_are_404(&env, &cookie).await;
    // Those methods are then what they are on any route.
    for (method, path) in COOKIE_ROUTES_WRONG_METHODS {
        let reply = env.api(method, path, json!({}), Some(&cookie)).await;
        assert_eq!(
            reply.status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} {path}"
        );
        assert!(!reply.header("allow").is_empty(), "{method} {path}");
    }
    // The operator's check of docs/mcp.md 3: a client nobody registered is
    // an error the consent page shows, not a redirect.
    let probe = json!({
        "response_type": "code",
        "client_id": "rustpost-check",
        "redirect_uri": "https://example.invalid/cb",
    });
    let reply = env.check(&cookie, &probe).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.code(), "oauth.invalid_client");
}

/// No cache may keep an answer of an OAuth or MCP path, whatever its
/// status, while MCP is off and while it is on: a cached 404 from when it
/// was off would hide the endpoint, or the consent page, once it is on
/// (docs/mcp.md 4). The one exception is a metadata document that was
/// served, which names its own lifetime.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_served_metadata_document_may_be_cached() {
    let cookie_paths = [
        "/oauth/authorize",
        "/oauth/authorize?client_id=x&state=y",
        "/api/oauth/authorize/check",
        "/api/oauth/authorize/decide",
        "/api/oauth/grants",
        "/api/oauth/grants/abc",
        "/api/oauth/notes",
    ];
    let paths: Vec<&str> = PUBLIC_PATHS
        .iter()
        .map(|(_, path)| *path)
        .chain(cookie_paths)
        .chain(SERVER_ONLY_STRAYS)
        .collect();
    for on in [false, true] {
        let env = match on {
            true => env().await,
            false => env_with(|config| config.mcp = None).await,
        };
        let cookie = env.login("ana").await;
        let mut statuses = std::collections::BTreeSet::new();
        let mut cached = 0;
        for path in &paths {
            for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"] {
                // As a browser page of the webmail sends it, as another
                // origin's script does, and as an assistant does.
                for (session, csrf) in [(true, true), (true, false), (false, false)] {
                    let mut request = HttpRequest::builder()
                        .method(method)
                        .uri(*path)
                        .header("host", HOST)
                        .header("content-type", "application/json");
                    if session {
                        request = request.header("cookie", &cookie);
                    }
                    if csrf {
                        request = request.header("x-rustpost-request", "1");
                    }
                    let reply = env.call(request.body(Body::from("{}")).unwrap()).await;
                    let what = format!("mcp on: {on}, {method} {path}, {}", reply.status);
                    statuses.insert(reply.status.as_u16());
                    let metadata = path.starts_with("/.well-known/") && reply.status == 200;
                    let expected = if metadata { "max-age=3600" } else { "no-store" };
                    let sent: Vec<_> = reply.headers.get_all("cache-control").iter().collect();
                    assert_eq!(sent, [expected], "{what}");
                    cached += usize::from(metadata);
                    // Off, nothing says more than that it is not there.
                    assert!(on || reply.status != 200, "{what}");
                }
            }
        }
        // The sweep met what it is about: while off only refusals (404,
        // and 403 from the CSRF check), and while on the documents, the
        // page, preflights, wrong methods and refused requests.
        let met: Vec<u16> = statuses.into_iter().collect();
        match on {
            false => assert_eq!(met, [403, 404], "mcp off"),
            true => {
                for status in [200, 204, 400, 401, 403, 404, 405] {
                    assert!(met.contains(&status), "mcp on: no {status} in {met:?}");
                }
                // Three documents, each to three kinds of caller.
                assert_eq!(cached, 9);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_needs_the_webmail_and_a_public_origin() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let mail = Mail::new(store, Arc::new(FsBlobStore::new(dir.path().join("blobs"))));
    let config = |public_url: &str, web: bool, insecure: bool| {
        let mut config = Config::new();
        if insecure {
            config.allow_insecure_http = true;
        } else {
            config.tls = Some(acceptor(dir.path(), "localhost").0);
        }
        config.web_root = web.then(|| web_root(dir.path()));
        let mut mcp = Mcp::new(public_url);
        mcp.documents = Some(Arc::new(Docs::default()));
        config.mcp = Some(mcp);
        config
    };
    let build = |config: Config| router(mail.clone(), &config).map(|_| ());
    assert!(build(config(ISSUER, true, false)).is_ok());
    let error = build(config(ISSUER, false, false)).unwrap_err().to_string();
    assert!(error.contains("web_root"), "{error}");
    for bad in [
        "https://mail.example.org/",
        "https://mail.example.org/mcp",
        "mail.example.org",
        "",
    ] {
        let error = build(config(bad, true, false)).unwrap_err().to_string();
        assert!(error.contains("public_url"), "{bad}: {error}");
    }
    // Plain HTTP only where the server itself is allowed to be plain.
    assert!(build(config("http://localhost:8080", true, false)).is_err());
    assert!(build(config("http://localhost:8080", true, true)).is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_public_client_goes_through_the_whole_flow() {
    let env = env().await;
    let registered = env
        .register_raw(json!({
            "redirect_uris": [REDIRECT, "http://127.0.0.1/cb"],
            "client_name": "Test App",
            "client_uri": "https://app.example",
            "scope": "mail:read mail:write",
            "unknown_field": {"ignored": true},
        }))
        .await;
    assert_eq!(registered.status, StatusCode::CREATED);
    assert_eq!(registered.header("cache-control"), "no-store");
    assert_eq!(registered.header("access-control-allow-origin"), "*");
    let body = registered.json();
    let client = body["client_id"].as_str().unwrap().to_owned();
    assert!(
        !client.contains(':') && client.len() >= 22,
        "random, never a URL"
    );
    assert_eq!(body["client_id_issued_at"], START);
    assert_eq!(body["client_name"], "Test App");
    assert_eq!(body["client_uri"], "https://app.example");
    assert_eq!(
        body["redirect_uris"],
        json!([REDIRECT, "http://127.0.0.1/cb"])
    );
    assert_eq!(body["token_endpoint_auth_method"], "none");
    assert_eq!(
        body["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(body["response_types"], json!(["code"]));
    assert_eq!(body["scope"], "mail:read mail:write");
    assert!(body.get("client_secret").is_none());
    assert!(body.get("client_secret_expires_at").is_none());

    // The consent page asks what it is about to show.
    let cookie = env.login("ana").await;
    let verifier = verifier("flow");
    let asked = authorization(&client, &verifier, "mail:read mail:write mail:send");
    let shown = env.check(&cookie, &asked).await;
    assert_eq!(shown.status, StatusCode::OK);
    assert_eq!(
        shown.json(),
        json!({
            "client": {
                "id": client, "name": "Test App", "uri": "https://app.example",
                "kind": "registered", "redirectHost": "app.example", "loopback": false,
            },
            "scopes": ["mail:read", "mail:write", "mail:send"],
            "resource": RESOURCE,
        })
    );
    assert!(
        env.grants(&cookie).await.is_empty(),
        "checking creates nothing"
    );

    // The user leaves mail:send unticked.
    let code = env
        .approve(&cookie, &asked, &["mail:read", "mail:write"])
        .await;
    let tokens = pair(&env.redeem(&client, &code, &verifier).await);
    assert_eq!(tokens.scope, "mail:read mail:write");
    assert!(env.works(&tokens.access).await);

    let listed = env.grants(&cookie).await;
    assert_eq!(listed.len(), 1);
    let grant = &listed[0];
    assert_eq!(
        grant["client"],
        json!({"id": client, "name": "Test App", "uri": "https://app.example", "kind": "registered"})
    );
    assert_eq!(grant["scopes"], json!(["mail:read", "mail:write"]));
    assert_eq!(grant["createdAt"], START);
    assert_eq!(grant["lastUsedAt"], START);

    // Rotation: the new pair works, the old access token does not.
    env.advance(120);
    let rotated = pair(&env.refresh(&client, &tokens.refresh).await);
    assert_eq!(rotated.scope, "mail:read mail:write");
    assert_ne!(rotated.access, tokens.access);
    assert_ne!(rotated.refresh, tokens.refresh);
    assert!(env.works(&rotated.access).await);
    assert!(!env.works(&tokens.access).await);
    assert_eq!(env.grants(&cookie).await[0]["lastUsedAt"], START + 120);

    // Revocation, by either kind of token: always 200, and the grant goes.
    let revoke = |token: String| {
        let (env, client) = (&env, client.clone());
        async move {
            let fields = [("client_id", client.as_str()), ("token", token.as_str())];
            env.form("/oauth/revoke", &fields, None).await
        }
    };
    let unknown = revoke(format!("rpat_{}", "A".repeat(43))).await;
    assert_eq!(unknown.status, StatusCode::OK);
    assert!(unknown.body.is_empty());
    assert!(env.works(&rotated.access).await);
    let revoked = revoke(rotated.refresh.clone()).await;
    assert_eq!(revoked.status, StatusCode::OK);
    assert_eq!(revoked.header("cache-control"), "no-store");
    assert!(!env.works(&rotated.access).await);
    assert_eq!(
        env.refresh(&client, &rotated.refresh).await.error(),
        "invalid_grant"
    );
    assert!(env.grants(&cookie).await.is_empty());
    assert_eq!(revoke(rotated.access.clone()).await.status, StatusCode::OK);

    // A grant that was never used says so.
    let code = env.approve(&cookie, &asked, &["mail:read"]).await;
    assert_eq!(env.grants(&cookie).await[0]["lastUsedAt"], Value::Null);
    // And an access token revokes as well as a refresh token.
    let tokens = pair(&env.redeem(&client, &code, &verifier).await);
    assert_eq!(revoke(tokens.access.clone()).await.status, StatusCode::OK);
    assert!(!env.works(&tokens.access).await);
    assert_eq!(
        env.refresh(&client, &tokens.refresh).await.error(),
        "invalid_grant"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_confidential_client_authenticates_the_way_it_registered() {
    let env = env().await;
    let cookie = env.login("ana").await;
    let other = env.register("client_secret_post").await;
    for method in ["client_secret_post", "client_secret_basic"] {
        let reply = env
            .register_raw(
                json!({"redirect_uris": [REDIRECT], "token_endpoint_auth_method": method}),
            )
            .await;
        assert_eq!(reply.status, StatusCode::CREATED);
        let body = reply.json();
        assert_eq!(body["token_endpoint_auth_method"], method);
        assert_eq!(body["client_secret_expires_at"], 0);
        assert_eq!(
            body["client_name"], "app.example",
            "named by where its answer goes"
        );
        let client = body["client_id"].as_str().unwrap().to_owned();
        let secret = body["client_secret"].as_str().unwrap().to_owned();
        assert_eq!(secret.len(), 43);
        // Only the hash is kept.
        let stored = env.mail.oauth_client(&client).await.unwrap().unwrap();
        let hash = stored.secret_hash.unwrap();
        assert!(hash.len() == 64 && hash != secret);

        let verifier = verifier(method);
        let asked = authorization(&client, &verifier, "mail:read");
        let code = env.approve(&cookie, &asked, &["mail:read"]).await;
        let grant = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("code_verifier", verifier.as_str()),
            ("redirect_uri", REDIRECT),
        ];
        let with = |extra: &[(&'static str, &str)]| {
            let mut fields = grant.to_vec();
            fields.extend(extra.iter().map(|(name, value)| (*name, *value)));
            fields
                .into_iter()
                .map(|(n, v)| (n.to_owned(), v.to_owned()))
                .collect::<Vec<_>>()
        };
        let send = |fields: Vec<(String, String)>, authorization: Option<String>| {
            let env = &env;
            async move {
                let fields: Vec<(&str, &str)> = fields
                    .iter()
                    .map(|(n, v)| (n.as_str(), v.as_str()))
                    .collect();
                env.form("/oauth/token", &fields, authorization.as_deref())
                    .await
            }
        };
        let id = ("client_id", client.as_str());
        let wrong_secret = "x".repeat(43);
        let posted = |secret: &str| (with(&[id, ("client_secret", secret)]), None);
        let header = |secret: &str| (with(&[]), Some(basic(&client, secret)));
        let (right, by_the_other_method) = match method {
            "client_secret_post" => (posted(&secret), header(&secret)),
            _ => (header(&secret), posted(&secret)),
        };
        // None of these authenticates, and none of them uses the code up.
        let refused = [
            (with(&[id]), None),
            (with(&[]), None),
            posted(&wrong_secret),
            posted(""),
            header(&wrong_secret),
            header(""),
            by_the_other_method,
            // The stored hash is not a credential.
            posted(&hash),
            // Another client's secret, and another client with its own.
            posted(other.1.as_deref().unwrap()),
            (
                with(&[
                    ("client_id", &other.0),
                    ("client_secret", other.1.as_deref().unwrap()),
                ]),
                None,
            ),
            (
                with(&[("client_id", "no-such-client"), ("client_secret", &secret)]),
                None,
            ),
            (with(&[]), Some("Basic not-base64!".to_owned())),
        ];
        for (index, (fields, authorization)) in refused.into_iter().enumerate() {
            let with_header = authorization.is_some();
            let reply = send(fields, authorization).await;
            let expected = if index == 9 { 400 } else { 401 };
            assert_eq!(reply.status.as_u16(), expected, "{method}: case {index}");
            if index == 9 {
                // It authenticated, as someone the code is not for. The
                // code is spent; the next approval gets a new one.
                assert_eq!(reply.error(), "invalid_grant");
                continue;
            }
            assert_eq!(reply.error(), "invalid_client", "{method}: case {index}");
            assert_eq!(
                reply.headers.contains_key("www-authenticate"),
                with_header,
                "{method}: case {index}"
            );
        }
        // Two kinds of authentication at once, or two different ids.
        let both = send(
            with(&[id, ("client_secret", &secret)]),
            Some(basic(&client, &secret)),
        )
        .await;
        assert_eq!(
            (both.status, both.error()),
            (StatusCode::BAD_REQUEST, "invalid_request".into())
        );
        let two_ids = send(
            with(&[("client_id", &other.0)]),
            Some(basic(&client, &secret)),
        )
        .await;
        assert_eq!(two_ids.error(), "invalid_request");

        // Case 9 presented the code as another client: it is gone, so a
        // new approval, and the right credentials get tokens.
        let code = env.approve(&cookie, &asked, &["mail:read"]).await;
        let (mut fields, authorization) = right;
        for field in &mut fields {
            if field.0 == "code" {
                field.1 = code.clone();
            }
        }
        let tokens = pair(&send(fields, authorization.clone()).await);
        assert!(env.works(&tokens.access).await);

        // Refresh and revocation ask for the same proof.
        let refresh = |authenticated: bool| {
            let mut fields = vec![
                ("grant_type".to_owned(), "refresh_token".to_owned()),
                ("refresh_token".to_owned(), tokens.refresh.clone()),
            ];
            let mut header = None;
            match (authenticated, method) {
                (false, _) => fields.push(("client_id".into(), client.clone())),
                (true, "client_secret_post") => {
                    fields.push(("client_id".into(), client.clone()));
                    fields.push(("client_secret".into(), secret.clone()));
                }
                (true, _) => header = Some(basic(&client, &secret)),
            }
            send(fields, header)
        };
        assert_eq!(refresh(false).await.error(), "invalid_client");
        let rotated = pair(&refresh(true).await);
        let fields = [
            ("client_id", client.as_str()),
            ("token", rotated.access.as_str()),
        ];
        let unauthenticated = env.form("/oauth/revoke", &fields, None).await;
        assert_eq!(unauthenticated.status, StatusCode::UNAUTHORIZED);
        assert_eq!(unauthenticated.error(), "invalid_client");
        assert!(env.works(&rotated.access).await);
    }

    // A secret sent for a public client is an error, not a courtesy.
    let (public, _) = env.register("none").await;
    let verifier = verifier("public");
    let code = env
        .approve(
            &cookie,
            &authorization(&public, &verifier, "mail:read"),
            &["mail:read"],
        )
        .await;
    let fields = [
        ("grant_type", "authorization_code"),
        ("client_id", public.as_str()),
        ("client_secret", "anything"),
        ("code", code.as_str()),
        ("code_verifier", verifier.as_str()),
        ("redirect_uri", REDIRECT),
    ];
    let reply = env.form("/oauth/token", &fields, None).await;
    assert_eq!(
        (reply.status, reply.error()),
        (StatusCode::UNAUTHORIZED, "invalid_client".into())
    );
    let reply = env
        .form("/oauth/token", &fields[..2], Some(&basic(&public, "")))
        .await;
    assert_eq!(reply.error(), "invalid_client");
    // The code was never looked at, so it still works.
    pair(&env.redeem(&public, &code, &verifier).await);
}

/// A TLS server on loopback that answers every request with `body`, and
/// the fetcher that takes it for `client.example`.
async fn document_server(
    dir: &std::path::Path,
    content_type: &'static str,
    body: Arc<Mutex<String>>,
) -> (HttpsClientDocuments, Arc<Mutex<Vec<String>>>) {
    use rp_crypto::fetch::{Fetcher, StaticResolve};
    let (acceptor, certificate) = acceptor(dir, "client.example");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let mut received = Vec::new();
            let mut buffer = [0u8; 2048];
            while !received.windows(4).any(|w| w == b"\r\n\r\n") {
                match tokio::io::AsyncReadExt::read(&mut tls, &mut buffer).await {
                    Ok(n) if n > 0 => received.extend_from_slice(&buffer[..n]),
                    _ => break,
                }
            }
            seen.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&received).into_owned());
            let body = body.lock().unwrap().clone();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tokio::io::AsyncWriteExt::write_all(&mut tls, response.as_bytes()).await;
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut tls).await;
        }
    });
    let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let resolver = StaticResolve(HashMap::from([
        ("client.example".to_owned(), vec![loopback]),
        (
            "internal.example".to_owned(),
            vec!["10.0.0.5".parse().unwrap()],
        ),
    ]));
    let root = rustls_pki_types::CertificateDer::from(certificate);
    let fetcher = Fetcher::new(Arc::new(resolver), &[root], false)
        .unwrap()
        .with_port_override(Some(port))
        .with_exempt_addresses(vec![loopback]);
    (HttpsClientDocuments::new(fetcher), requests)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_metadata_document_client_is_fetched_from_its_own_url() {
    let dir = tempfile::tempdir().unwrap();
    let url = "https://client.example/oauth/client.json";
    let document = json!({
        "client_id": url,
        "client_name": "Document App",
        "client_uri": "https://client.example",
        "redirect_uris": [REDIRECT],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    });
    let body = Arc::new(Mutex::new(document.to_string()));
    let (documents, requests) = document_server(dir.path(), "application/json", body.clone()).await;
    let documents = Arc::new(documents);
    let env = env_with(|config| {
        if let Some(mcp) = config.mcp.as_mut() {
            mcp.documents = Some(documents);
        }
    })
    .await;
    let cookie = env.login("ana").await;
    let verifier = verifier("document");
    let asked = authorization(url, &verifier, "mail:read");

    let shown = env.check(&cookie, &asked).await;
    assert_eq!(shown.status, StatusCode::OK, "{:?}", shown.json());
    assert_eq!(
        shown.json()["client"],
        json!({
            "id": url, "name": "Document App", "uri": "https://client.example",
            "kind": "metadata", "redirectHost": "app.example", "loopback": false,
        })
    );
    {
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let head = requests[0].to_ascii_lowercase();
        assert!(
            head.starts_with("get /oauth/client.json http/1.1\r\n"),
            "{head}"
        );
        assert!(head.contains("\r\nhost: client.example\r\n"));
        assert!(head.contains("\r\nuser-agent: rustpost-oauth/1\r\n"));
        assert!(!head.contains("cookie") && !head.contains("authorization"));
    }

    // The flow of a public client, with the URL as its id; the stored
    // client is reused, not fetched again.
    let code = env.approve(&cookie, &asked, &["mail:read"]).await;
    let tokens = pair(&env.redeem(url, &code, &verifier).await);
    assert!(env.works(&tokens.access).await);
    let rotated = pair(&env.refresh(url, &tokens.refresh).await);
    assert!(env.works(&rotated.access).await);
    assert_eq!(requests.lock().unwrap().len(), 1);
    assert_eq!(env.grants(&cookie).await[0]["client"]["kind"], "metadata");
    // A metadata client has no secret to send.
    let fields = [
        ("grant_type", "refresh_token"),
        ("client_id", url),
        ("client_secret", "x"),
        ("refresh_token", rotated.refresh.as_str()),
    ];
    assert_eq!(
        env.form("/oauth/token", &fields, None).await.error(),
        "invalid_client"
    );

    // An hour later the document is fetched again; a document that no
    // longer names this redirect URI stops new authorizations at once,
    // and the grant keeps pointing at the same client.
    env.advance(3600);
    let mut changed = document.clone();
    changed["redirect_uris"] = json!(["https://client.example/new"]);
    *body.lock().unwrap() = changed.to_string();
    let refused = env.check(&cookie, &asked).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.code(), "oauth.invalid_redirect_uri");
    assert_eq!(requests.lock().unwrap().len(), 2);
    assert_eq!(env.grants(&cookie).await.len(), 1);

    // Documents that are not this client's, and hosts that are not public.
    let mut other = document.clone();
    other["client_id"] = json!("https://client.example/oauth/other.json");
    *body.lock().unwrap() = other.to_string();
    env.advance(3600);
    let wrong = env.check(&cookie, &asked).await;
    assert_eq!(wrong.code(), "oauth.invalid_client");
    for id in [
        "https://internal.example/client.json",
        "https://127.0.0.1/client.json",
        "https://unknown.example/client.json",
        "https://client.example:8443/client.json",
    ] {
        let reply = env
            .check(&cookie, &authorization(id, &verifier, "mail:read"))
            .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{id}");
        assert_eq!(reply.code(), "oauth.client_unreachable", "{id}");
        // The title covers the other cause of this code too, a stored
        // client that kept changing during a decision.
        assert_eq!(
            reply.json()["title"],
            "The client's metadata could not be fetched or kept changing",
            "{id}"
        );
    }
    for id in [
        "https://client.example/",
        "https://client.example/a/../client.json",
        "http://client.example/c.json",
        // This server's own host publishes no client.
        "https://mail.example.org/client.json",
        "https://Mail.Example.org:8443/oauth/client.json",
    ] {
        let reply = env
            .check(&cookie, &authorization(id, &verifier, "mail:read"))
            .await;
        assert_eq!(reply.code(), "oauth.invalid_client", "{id}");
    }
    // Never fetched for the public endpoints: an unknown URL is just an
    // unknown client there.
    let before = requests.lock().unwrap().len();
    let unknown = "https://client.example/oauth/never-seen.json";
    let reply = env.redeem(unknown, &"c".repeat(43), &verifier).await;
    assert_eq!(
        (reply.status, reply.error()),
        (StatusCode::UNAUTHORIZED, "invalid_client".into())
    );
    assert_eq!(requests.lock().unwrap().len(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_document_must_be_json_and_fetches_are_limited_per_account() {
    let dir = tempfile::tempdir().unwrap();
    let url = "https://client.example/client.json";
    let document = json!({"client_id": url, "client_name": "App", "redirect_uris": [REDIRECT]});
    let body = Arc::new(Mutex::new(document.to_string()));
    let (documents, requests) = document_server(dir.path(), "text/html", body).await;
    let documents = Arc::new(documents);
    let env = env_with(|config| {
        if let Some(mcp) = config.mcp.as_mut() {
            mcp.documents = Some(documents);
            mcp.document_fetches_per_minute = 3;
        }
    })
    .await;
    let (ana, eva) = (env.login("ana").await, env.login("eva").await);
    let asked = authorization(url, &verifier("limited"), "mail:read");
    // Not served as JSON: unreachable. The failure stands for a minute,
    // for every account, without a new fetch and without using anyone's
    // allowance up.
    for cookie in [&ana, &ana, &eva, &ana] {
        let reply = env.check(cookie, &asked).await;
        assert_eq!(reply.code(), "oauth.client_unreachable");
    }
    assert_eq!(requests.lock().unwrap().len(), 1);
    // After it, every attempt is a fetch that counts against the account.
    for _ in 0..2 {
        env.advance(60);
        let reply = env.check(&ana, &asked).await;
        assert_eq!(reply.code(), "oauth.client_unreachable");
    }
    assert_eq!(requests.lock().unwrap().len(), 3);
    env.advance(60);
    for decide in [false, true] {
        let reply = match decide {
            false => env.check(&ana, &asked).await,
            true => env.decide(&ana, &asked, &["mail:read"]).await,
        };
        assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(reply.code(), "auth.rate_limited");
        assert_eq!(reply.header("retry-after"), "60");
    }
    assert_eq!(
        requests.lock().unwrap().len(),
        3,
        "a limited fetch is not sent"
    );
    // Another account has its own allowance.
    assert_eq!(
        env.check(&eva, &asked).await.code(),
        "oauth.client_unreachable"
    );
    assert_eq!(requests.lock().unwrap().len(), 4);
}

/// A host that takes `takes` seconds to fail, by the test's clock.
struct SlowlyFailingDocs {
    clock: std::sync::OnceLock<Arc<AtomicI64>>,
    takes: i64,
    fetches: AtomicUsize,
}

#[async_trait::async_trait]
impl ClientDocuments for SlowlyFailingDocs {
    async fn fetch(&self, _: &str) -> Result<Vec<u8>, DocumentError> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        if let Some(clock) = self.clock.get() {
            clock.fetch_add(self.takes, Ordering::SeqCst);
        }
        Err(DocumentError::Failed("timed out".into()))
    }
}

/// A failed fetch stands in for a new one for a minute from when it
/// failed, not from when it was sent: a host that takes long to fail is
/// not asked again sooner for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_fetch_stands_for_a_minute_from_when_it_failed() {
    let slow = Arc::new(SlowlyFailingDocs {
        clock: std::sync::OnceLock::new(),
        takes: 45,
        fetches: AtomicUsize::new(0),
    });
    let documents = slow.clone();
    let env = env_with(|config| {
        if let Some(mcp) = config.mcp.as_mut() {
            mcp.documents = Some(documents);
        }
    })
    .await;
    slow.clock.set(env.clock.clone()).unwrap();
    let cookie = env.login("ana").await;
    let url = "https://client.example/client.json";
    let asked = authorization(url, &verifier("slowly"), "mail:read");
    let fetches = || slow.fetches.load(Ordering::SeqCst);
    // Sent at 0, failed at 45: it stands until 105.
    assert_eq!(
        env.check(&cookie, &asked).await.code(),
        "oauth.client_unreachable"
    );
    assert_eq!(fetches(), 1);
    env.advance(59);
    assert_eq!(
        env.check(&cookie, &asked).await.code(),
        "oauth.client_unreachable"
    );
    assert_eq!(fetches(), 1, "fetched again 59 seconds after a failure");
    env.advance(1);
    assert_eq!(
        env.check(&cookie, &asked).await.code(),
        "oauth.client_unreachable"
    );
    assert_eq!(fetches(), 2);
}

/// Serves one document, until told that the fetcher's allowance for its
/// host is used up.
struct BusyDocs {
    document: Value,
    busy: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl ClientDocuments for BusyDocs {
    async fn fetch(&self, _: &str) -> Result<Vec<u8>, DocumentError> {
        match self.busy.load(Ordering::SeqCst) {
            true => Err(DocumentError::Busy),
            false => Ok(self.document.to_string().into_bytes()),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_busy_fetcher_does_not_block_a_client_that_is_already_known() {
    let url = "https://client.example/client.json";
    let document = json!({"client_id": url, "client_name": "Known", "redirect_uris": [REDIRECT]});
    let docs = Arc::new(BusyDocs {
        document,
        busy: std::sync::atomic::AtomicBool::new(false),
    });
    let documents = docs.clone();
    let env = env_with(|config| {
        if let Some(mcp) = config.mcp.as_mut() {
            mcp.documents = Some(documents);
        }
    })
    .await;
    let cookie = env.login("ana").await;
    let verifier = verifier("busy");
    let asked = authorization(url, &verifier, "mail:read");
    assert_eq!(env.check(&cookie, &asked).await.status, StatusCode::OK);

    // Other accounts used the host's allowance up, and the stored copy is
    // older than an hour: it serves all the same, for the whole flow.
    docs.busy.store(true, Ordering::SeqCst);
    env.advance(2 * 3600);
    let shown = env.check(&cookie, &asked).await;
    assert_eq!(shown.status, StatusCode::OK, "{:?}", shown.json());
    assert_eq!(shown.json()["client"]["name"], "Known");
    let code = env.approve(&cookie, &asked, &["mail:read"]).await;
    pair(&env.redeem(url, &code, &verifier).await);
    // A client never seen has no copy, and waits.
    let unseen = authorization("https://client.example/unseen.json", &verifier, "mail:read");
    let reply = env.check(&cookie, &unseen).await;
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(reply.code(), "auth.rate_limited");
    // When the fetcher has room again, the document is read again.
    docs.busy.store(false, Ordering::SeqCst);
    assert_eq!(
        env.check(&cookie, &unseen).await.code(),
        "oauth.invalid_client"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invalid_authorization_request_never_redirects_to_an_unverified_uri() {
    let env = env().await;
    let cookie = env.login("ana").await;
    let (client, _) = env.register("none").await;
    let verifier = verifier("reject");
    let good = authorization(&client, &verifier, "mail:read");
    let change = |name: &str, value: Value| {
        let mut changed = good.clone();
        match value {
            Value::Null => changed.as_object_mut().unwrap().remove(name),
            value => changed
                .as_object_mut()
                .unwrap()
                .insert(name.to_owned(), value),
        };
        changed
    };

    // Step 1: no verified place to answer to, so an error for the page,
    // from check and from decide alike, and no `redirect` in it.
    let step_one = [
        (change("client_id", Value::Null), "oauth.invalid_client"),
        (
            change("client_id", json!("no-such-client")),
            "oauth.invalid_client",
        ),
        (change("client_id", json!("")), "oauth.invalid_client"),
        (
            change("client_id", json!("a".repeat(3000))),
            "oauth.invalid_client",
        ),
        (
            change("redirect_uri", Value::Null),
            "oauth.invalid_redirect_uri",
        ),
        (
            change("redirect_uri", json!("https://evil.example/callback")),
            "oauth.invalid_redirect_uri",
        ),
        (
            change("redirect_uri", json!("https://app.example/callback/")),
            "oauth.invalid_redirect_uri",
        ),
        (
            change("redirect_uri", json!("https://app.example/callback?x=1")),
            "oauth.invalid_redirect_uri",
        ),
        (
            change("redirect_uri", json!("https://app.example/callback#x")),
            "oauth.invalid_redirect_uri",
        ),
        (
            change(
                "redirect_uri",
                json!("https://app.example.evil.example/callback"),
            ),
            "oauth.invalid_redirect_uri",
        ),
        (
            change(
                "redirect_uri",
                json!("https://app.example@evil.example/callback"),
            ),
            "oauth.invalid_redirect_uri",
        ),
        (
            change("redirect_uri", json!("http://app.example/callback")),
            "oauth.invalid_redirect_uri",
        ),
        (
            change("redirect_uri", json!("HTTPS://app.example/callback")),
            "oauth.invalid_redirect_uri",
        ),
        (
            change("redirect_uri", json!("https://app.example:443/callback")),
            "oauth.invalid_redirect_uri",
        ),
        (
            change("redirect_uri", json!("javascript:alert(1)")),
            "oauth.invalid_redirect_uri",
        ),
        (
            change("redirect_uri", json!("")),
            "oauth.invalid_redirect_uri",
        ),
    ];
    for (asked, code) in &step_one {
        for decide in [false, true] {
            let reply = match decide {
                false => env.check(&cookie, asked).await,
                true => env.decide(&cookie, asked, &["mail:read"]).await,
            };
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{asked}");
            assert_eq!(&reply.code(), code, "{asked}");
            assert!(reply.json().get("redirect").is_none());
            assert!(!String::from_utf8_lossy(&reply.body).contains("evil.example"));
        }
        // Also when the rest of the request is wrong too: the client and
        // the redirect URI are settled first.
        let mut worse = asked.clone();
        worse["response_type"] = json!("token");
        worse["scope"] = json!("nonsense");
        assert_eq!(&env.check(&cookie, &worse).await.code(), code);
    }

    // Step 2: the client hears about it, at its registered URI only.
    let step_two = [
        (
            change("response_type", Value::Null),
            "unsupported_response_type",
        ),
        (
            change("response_type", json!("token")),
            "unsupported_response_type",
        ),
        (change("code_challenge", Value::Null), "invalid_request"),
        (
            change("code_challenge", json!("tooshort")),
            "invalid_request",
        ),
        (
            change("code_challenge_method", Value::Null),
            "invalid_request",
        ),
        (
            change("code_challenge_method", json!("plain")),
            "invalid_request",
        ),
        (
            change("resource", json!("https://mail.example.org")),
            "invalid_target",
        ),
        (
            change("resource", json!("https://other.example/mcp")),
            "invalid_target",
        ),
        (
            change("scope", json!("mail:read mail:everything")),
            "invalid_scope",
        ),
        (change("scope", json!("")), "invalid_scope"),
    ];
    for (asked, error) in &step_two {
        for decide in [false, true] {
            let reply = match decide {
                false => env.check(&cookie, asked).await,
                true => env.decide(&cookie, asked, &["mail:read"]).await,
            };
            assert_eq!(reply.status, StatusCode::OK, "{asked}");
            let body = reply.json();
            assert_eq!(body.as_object().unwrap().len(), 1, "only the redirect");
            let query = query_of(body["redirect"].as_str().unwrap(), REDIRECT);
            assert_eq!(&query["error"], error, "{asked}");
            assert_eq!(query["state"], "st&te=1");
            assert_eq!(query["iss"], ISSUER);
            assert!(!query["error_description"].is_empty());
            assert!(!query.contains_key("code"));
        }
    }
    // A state too long to carry is refused and not echoed.
    let long = env
        .check(&cookie, &change("state", json!("s".repeat(2001))))
        .await;
    let query = query_of(long.json()["redirect"].as_str().unwrap(), REDIRECT);
    assert_eq!(query["error"], "invalid_request");
    assert!(!query.contains_key("state"));
    // Absent scope and resource take their defaults.
    let mut minimal = good.clone();
    for name in ["scope", "resource", "state"] {
        minimal.as_object_mut().unwrap().remove(name);
    }
    let shown = env.check(&cookie, &minimal).await.json();
    assert_eq!(shown["scopes"], json!(["mail:read"]));
    assert_eq!(shown["resource"], RESOURCE);

    assert!(
        env.grants(&cookie).await.is_empty(),
        "none of this created a grant"
    );

    // Malformed bodies of the page itself.
    for body in [
        json!({}),
        json!({"request": "x"}),
        json!({"request": {"client_id": 7}}),
        json!([]),
    ] {
        let reply = env
            .api("POST", "/api/oauth/authorize/check", body, Some(&cookie))
            .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert_eq!(reply.code(), "request.invalid");
    }
    let account = env.account(&cookie).await;
    let no_decision = env
        .api(
            "POST",
            "/api/oauth/authorize/decide",
            json!({"request": good, "accountId": account}),
            Some(&cookie),
        )
        .await;
    assert_eq!(no_decision.code(), "request.invalid");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_decision_is_for_the_account_the_page_showed() {
    let env = env().await;
    let (client, _) = env.register("none").await;
    let asked = authorization(&client, &verifier("tabs"), "mail:read");
    let decide = |cookie: Option<&str>, account: Option<Value>, approve: bool| {
        let mut body = json!({"request": asked, "approve": approve, "scopes": ["mail:read"]});
        if let Some(account) = account {
            body["accountId"] = account;
        }
        let cookie = cookie.map(str::to_owned);
        let env = &env;
        async move {
            env.api(
                "POST",
                "/api/oauth/authorize/decide",
                body,
                cookie.as_deref(),
            )
            .await
        }
    };

    // The page reviewed the request as ana; another tab then signed in as
    // eva, and the browser now sends her cookie. Neither an approval nor a
    // denial goes through, and nobody gets a grant.
    let ana_cookie = env.login("ana").await;
    let ana = env.account(&ana_cookie).await;
    let eva_cookie = env.login("eva").await;
    let eva = env.account(&eva_cookie).await;
    assert_ne!(ana, eva);
    for approve in [true, false] {
        let reply = decide(Some(&eva_cookie), Some(json!(ana)), approve).await;
        assert_eq!(reply.status, StatusCode::CONFLICT, "approve: {approve}");
        assert_eq!(reply.code(), "oauth.account_changed");
        let body = reply.json();
        assert_eq!(body["title"], "The signed-in account changed");
        assert!(body.get("redirect").is_none());
    }
    assert!(env.grants(&eva_cookie).await.is_empty());
    assert!(env.grants(&ana_cookie).await.is_empty());

    // The account is required, as a string.
    let shapes = [
        ("absent", None),
        ("null", Some(Value::Null)),
        ("a number", Some(json!(7))),
        ("a list", Some(json!([eva]))),
    ];
    for (shape, account) in shapes {
        let reply = decide(Some(&eva_cookie), account, true).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "accountId {shape}");
        assert_eq!(reply.code(), "request.invalid", "accountId {shape}");
    }
    // The session comes first.
    let reply = decide(None, Some(json!(eva)), true).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.code(), "auth.required");
    assert!(env.grants(&eva_cookie).await.is_empty());

    // Named as shown, the decision is the session's, as always.
    let reply = decide(Some(&eva_cookie), Some(json!(eva)), true).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    assert!(reply.json()["redirect"].is_string());
    assert_eq!(env.grants(&eva_cookie).await.len(), 1);
    assert!(env.grants(&ana_cookie).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_decision_grants_what_the_user_left_ticked_or_nothing() {
    let env = env().await;
    let cookie = env.login("ana").await;
    let (client, _) = env.register("none").await;
    let verifier = verifier("decide");
    let asked = authorization(&client, &verifier, "mail:read mail:write");
    let account = env.account(&cookie).await;

    // A denial redirects with access_denied and creates nothing.
    let denied = env
        .api(
            "POST",
            "/api/oauth/authorize/decide",
            json!({
                "request": asked,
                "approve": false,
                "scopes": ["mail:read"],
                "accountId": account,
            }),
            Some(&cookie),
        )
        .await;
    assert_eq!(denied.status, StatusCode::OK);
    let query = query_of(denied.json()["redirect"].as_str().unwrap(), REDIRECT);
    assert_eq!(query["error"], "access_denied");
    assert_eq!(
        (query["state"].as_str(), query["iss"].as_str()),
        ("st&te=1", ISSUER)
    );
    assert!(!query.contains_key("code"));
    assert!(env.grants(&cookie).await.is_empty());

    // Scopes: a non-empty subset of the requested ones.
    for scopes in [
        json!([]),
        json!(["mail:send"]),
        json!(["mail:read", "mail:send"]),
        json!(["x"]),
        Value::Null,
    ] {
        let body =
            json!({"request": asked, "approve": true, "scopes": scopes, "accountId": account});
        let reply = env
            .api("POST", "/api/oauth/authorize/decide", body, Some(&cookie))
            .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{scopes}");
        assert_eq!(reply.code(), "request.invalid", "{scopes}");
    }
    let body =
        json!({"request": asked, "approve": true, "scopes": "mail:read", "accountId": account});
    let reply = env
        .api("POST", "/api/oauth/authorize/decide", body, Some(&cookie))
        .await;
    assert_eq!(reply.code(), "request.invalid");
    assert!(env.grants(&cookie).await.is_empty());

    // Each approval is a grant of its own, also for the same client.
    let first = env.approve(&cookie, &asked, &["mail:write"]).await;
    let second = env
        .approve(&cookie, &asked, &["mail:read", "mail:write"])
        .await;
    assert_ne!(first, second);
    let grants = env.grants(&cookie).await;
    assert_eq!(grants.len(), 2);
    let narrow = pair(&env.redeem(&client, &first, &verifier).await);
    assert_eq!(narrow.scope, "mail:write");
    let wide = pair(&env.redeem(&client, &second, &verifier).await);
    // Removing one leaves the other.
    let id = env
        .mail
        .oauth_access(&test_server(&env), &narrow.access)
        .await
        .unwrap()
        .unwrap()
        .grant_id;
    let removed = env.remove_grant(&cookie, &id).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    assert!(!env.works(&narrow.access).await);
    assert!(env.works(&wide.access).await);

    // Loopback and private-use redirects are flagged for the page.
    let native = env
        .register_raw(json!({
            "redirect_uris": ["http://127.0.0.1/cb", "com.example.app:/cb"],
            "client_name": "Native",
        }))
        .await
        .json();
    let native = native["client_id"].as_str().unwrap();
    for (redirect, host) in [
        ("http://127.0.0.1:53124/cb", "127.0.0.1:53124"),
        ("http://127.0.0.1/cb", "127.0.0.1"),
        ("com.example.app:/cb", "com.example.app:"),
    ] {
        let mut asked = authorization(native, &verifier, "mail:read");
        asked["redirect_uri"] = json!(redirect);
        let shown = env.check(&cookie, &asked).await.json();
        assert_eq!(shown["client"]["redirectHost"], host);
        assert_eq!(shown["client"]["loopback"], true);
        // The answer goes to the port the app listens on.
        let reply = env.decide(&cookie, &asked, &["mail:read"]).await;
        let query = query_of(reply.json()["redirect"].as_str().unwrap(), redirect);
        assert_eq!(query["code"].len(), 43);
    }
    let mut elsewhere = authorization(native, &verifier, "mail:read");
    elsewhere["redirect_uri"] = json!("http://localhost:53124/cb");
    assert_eq!(
        env.check(&cookie, &elsewhere).await.code(),
        "oauth.invalid_redirect_uri"
    );
}

/// The authorization server of the test environment, for looking at a
/// token directly.
fn test_server(env: &Env) -> rp_mail::oauth::AuthServer {
    let mut mcp = Mcp::new(ISSUER);
    let time = env.clock.clone();
    mcp.clock = Some(Arc::new(move || time.load(Ordering::SeqCst)));
    oauth::auth_server(ISSUER, &mcp, Config::new().session_idle)
}

#[tokio::test(flavor = "multi_thread")]
async fn every_way_to_misuse_a_code_fails_and_spends_it() {
    let env = env().await;
    let cookie = env.login("ana").await;
    let (client, _) = env.register("none").await;
    let (other, _) = env.register("none").await;
    let right = verifier("right");
    let asked = authorization(&client, &right, "mail:read");
    let fields = |code: &str, change: &[(&'static str, &str)]| {
        let mut fields: Vec<(String, String)> = [
            ("grant_type", "authorization_code"),
            ("client_id", client.as_str()),
            ("code", code),
            ("code_verifier", right.as_str()),
            ("redirect_uri", REDIRECT),
        ]
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect();
        for (name, value) in change {
            fields.retain(|(n, _)| n != name);
            fields.push(((*name).to_owned(), (*value).to_owned()));
        }
        fields
    };
    let send = |fields: Vec<(String, String)>| {
        let env = &env;
        async move {
            let fields: Vec<(&str, &str)> = fields
                .iter()
                .map(|(n, v)| (n.as_str(), v.as_str()))
                .collect();
            env.form("/oauth/token", &fields, None).await
        }
    };

    // Each of these is invalid_grant, and the right request afterwards
    // finds the code used: it revokes the grant instead of getting tokens.
    let wrong_verifier = verifier("wrong");
    let short_verifier = "v".repeat(10);
    let misuses: [&[(&'static str, &str)]; 8] = [
        &[("code_verifier", &wrong_verifier)],
        &[("code_verifier", &short_verifier)],
        &[("code_verifier", "")],
        &[("client_id", &other)],
        &[("redirect_uri", "https://app.example/callback/")],
        &[("redirect_uri", "https://evil.example/callback")],
        &[("resource", "https://mail.example.org/other")],
        &[("resource", "https://other.example/mcp")],
    ];
    for misuse in misuses {
        let code = env.approve(&cookie, &asked, &["mail:read"]).await;
        assert_eq!(env.grants(&cookie).await.len(), 1, "{misuse:?}");
        let reply = send(fields(&code, misuse)).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{misuse:?}");
        assert_eq!(reply.error(), "invalid_grant", "{misuse:?}");
        assert!(reply.json().get("access_token").is_none());
        // The misuse itself ended the grant, not the retry below.
        assert!(env.grants(&cookie).await.is_empty(), "{misuse:?}");
        let late = send(fields(&code, &[])).await;
        assert_eq!(late.error(), "invalid_grant", "{misuse:?}");
        assert!(env.grants(&cookie).await.is_empty(), "{misuse:?}");
    }

    // Expired: 60 seconds.
    let code = env.approve(&cookie, &asked, &["mail:read"]).await;
    assert_eq!(env.grants(&cookie).await.len(), 1);
    env.advance(60);
    assert_eq!(send(fields(&code, &[])).await.error(), "invalid_grant");
    assert!(env.grants(&cookie).await.is_empty());
    let code = env.approve(&cookie, &asked, &["mail:read"]).await;
    env.advance(59);
    let tokens = pair(&send(fields(&code, &[("resource", RESOURCE)])).await);

    // Used twice: the second use revokes what the first one got.
    assert!(env.works(&tokens.access).await);
    let again = send(fields(&code, &[])).await;
    assert_eq!(again.error(), "invalid_grant");
    assert!(!env.works(&tokens.access).await);
    assert_eq!(
        env.refresh(&client, &tokens.refresh).await.error(),
        "invalid_grant"
    );
    assert!(env.grants(&cookie).await.is_empty());

    // Codes that are not codes, and requests that are not token requests:
    // none of them touches a real code.
    let code = env.approve(&cookie, &asked, &["mail:read"]).await;
    for (change, error) in [
        (&[("code", "")][..], "invalid_grant"),
        (&[("code", "short")], "invalid_grant"),
        (&[("code", tokens.access.as_str())], "invalid_grant"),
        (&[("grant_type", "password")], "unsupported_grant_type"),
        (
            &[("grant_type", "client_credentials")],
            "unsupported_grant_type",
        ),
        (&[("grant_type", "")], "unsupported_grant_type"),
    ] {
        let reply = send(fields(&code, change)).await;
        assert_eq!(
            (reply.status, reply.error()),
            (StatusCode::BAD_REQUEST, error.into()),
            "{change:?}"
        );
    }
    for missing in ["grant_type", "code", "code_verifier", "redirect_uri"] {
        let mut fields = fields(&code, &[]);
        fields.retain(|(name, _)| name != missing);
        let reply = send(fields).await;
        assert_eq!(reply.error(), "invalid_request", "{missing}");
    }
    let mut unknown_client = fields(&code, &[]);
    unknown_client.retain(|(name, _)| name != "client_id");
    assert_eq!(send(unknown_client).await.error(), "invalid_client");
    // A parameter named twice, a body that is not a form, a query string.
    let body = format!(
        "{}&code={code}",
        form_body(&[
            ("grant_type", "authorization_code"),
            ("client_id", &client),
            ("code", &code),
            ("code_verifier", &right),
            ("redirect_uri", REDIRECT)
        ])
    );
    let twice = HttpRequest::post("/oauth/token")
        .header("host", HOST)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(body.clone()))
        .unwrap();
    assert_eq!(env.call(twice).await.error(), "invalid_request");
    let as_json = HttpRequest::post("/oauth/token")
        .header("host", HOST)
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"grant_type": "authorization_code", "code": code}).to_string(),
        ))
        .unwrap();
    assert_eq!(env.call(as_json).await.error(), "invalid_request");
    let in_query = HttpRequest::post(format!("/oauth/token?{body}"))
        .header("host", HOST)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::empty())
        .unwrap();
    assert_eq!(env.call(in_query).await.error(), "invalid_client");
    let huge = HttpRequest::post("/oauth/token")
        .header("host", HOST)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!("{body}&pad={}", "x".repeat(20_000))))
        .unwrap();
    assert_eq!(env.call(huge).await.status, StatusCode::PAYLOAD_TOO_LARGE);
    let get = env.get(&format!("/oauth/token?{body}"), None).await;
    assert_eq!(get.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(get.header("allow"), "POST");
    // After all that, the code is still good.
    pair(&send(fields(&code, &[])).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn refresh_tokens_rotate_with_a_grace_period_and_replay_revokes() {
    let env = env().await;
    let (client, cookie, first) = env.connect("ana", "mail:read mail:write").await;
    let (other, _) = env.register("none").await;
    let refresh = |token: &str, extra: &[(&'static str, &str)]| {
        let mut fields = vec![
            ("grant_type".to_owned(), "refresh_token".to_owned()),
            ("client_id".to_owned(), client.clone()),
            ("refresh_token".to_owned(), token.to_owned()),
        ];
        for (name, value) in extra {
            fields.retain(|(n, _)| n != name);
            fields.push(((*name).to_owned(), (*value).to_owned()));
        }
        let env = &env;
        async move {
            let fields: Vec<(&str, &str)> = fields
                .iter()
                .map(|(n, v)| (n.as_str(), v.as_str()))
                .collect();
            env.form("/oauth/token", &fields, None).await
        }
    };

    // Requests that are refused without using the token up.
    let refused = [
        (&[("scope", "mail:read mail:send")][..], "invalid_scope"),
        (&[("scope", "mail:send")], "invalid_scope"),
        (&[("scope", "nonsense")], "invalid_scope"),
        (&[("scope", "")], "invalid_scope"),
        (
            &[("resource", "https://other.example/mcp")],
            "invalid_target",
        ),
        (&[("client_id", other.as_str())], "invalid_grant"),
        (&[("refresh_token", first.access.as_str())], "invalid_grant"),
        (&[("refresh_token", "rprt_short")], "invalid_grant"),
        (&[("refresh_token", "")], "invalid_grant"),
    ];
    for (change, error) in refused {
        let reply = refresh(&first.refresh, change).await;
        assert_eq!(
            (reply.status, reply.error()),
            (StatusCode::BAD_REQUEST, error.into()),
            "{change:?}"
        );
    }
    let no_token = env
        .form(
            "/oauth/token",
            &[("grant_type", "refresh_token"), ("client_id", &client)],
            None,
        )
        .await;
    assert_eq!(no_token.error(), "invalid_request");
    assert!(env.works(&first.access).await);

    // Narrowing applies to the new access token only.
    env.advance(100);
    let narrow = pair(
        &refresh(
            &first.refresh,
            &[("scope", "mail:read"), ("resource", RESOURCE)],
        )
        .await,
    );
    assert_eq!(narrow.scope, "mail:read");
    let access = env
        .mail
        .oauth_access(&test_server(&env), &narrow.access)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(access.scopes, ["mail:read"]);
    assert!(!env.works(&first.access).await);

    // A retry inside the grace period: invalid_grant, and nothing else.
    env.advance(59);
    assert_eq!(refresh(&first.refresh, &[]).await.error(), "invalid_grant");
    assert!(env.works(&narrow.access).await);
    assert_eq!(env.grants(&cookie).await.len(), 1);

    // The next rotation gives the grant's whole scope back.
    let wide = pair(&refresh(&narrow.refresh, &[]).await);
    assert_eq!(wide.scope, "mail:read mail:write");
    assert!(!env.works(&narrow.access).await);

    // A replay after the grace period revokes the grant with every token.
    env.advance(60);
    assert!(env.works(&wide.access).await);
    assert_eq!(refresh(&narrow.refresh, &[]).await.error(), "invalid_grant");
    assert!(!env.works(&wide.access).await);
    assert_eq!(refresh(&wide.refresh, &[]).await.error(), "invalid_grant");
    assert!(env.grants(&cookie).await.is_empty());
}

/// A used code presented again revokes its grant however long ago it was
/// used and whenever the cleanup ran in between (docs/mcp.md 4.5).
#[tokio::test(flavor = "multi_thread")]
async fn a_used_code_replayed_after_the_cleanup_still_revokes() {
    let env = env().await;
    let cookie = env.login("ana").await;
    let (client, _) = env.register("none").await;
    let verifier = verifier("replayed-late");
    let asked = authorization(&client, &verifier, "mail:read");
    let code = env.approve(&cookie, &asked, &["mail:read"]).await;
    let first = pair(&env.redeem(&client, &code, &verifier).await);
    let server = test_server(&env);
    // The code expired after a minute. The cleanup runs then, and again
    // after a refresh a day later.
    env.advance(61);
    env.mail.oauth_purge(&server).await.unwrap();
    env.advance(86_400);
    let second = pair(&env.refresh(&client, &first.refresh).await);
    env.mail.oauth_purge(&server).await.unwrap();
    assert!(env.works(&second.access).await);
    let replay = env.redeem(&client, &code, &verifier).await;
    assert_eq!(replay.status, StatusCode::BAD_REQUEST);
    assert_eq!(replay.error(), "invalid_grant");
    assert!(
        !env.works(&second.access).await,
        "a replayed code left its grant's tokens working"
    );
    assert_eq!(
        env.refresh(&client, &second.refresh).await.error(),
        "invalid_grant"
    );
    assert!(env.grants(&cookie).await.is_empty());
}

/// A rotated refresh token presented again revokes its grant however long
/// ago it was rotated, although it has expired since, and whenever the
/// cleanup ran in between (docs/mcp.md 4.5).
#[tokio::test(flavor = "multi_thread")]
async fn a_rotated_refresh_token_replayed_after_its_expiry_and_the_cleanup_still_revokes() {
    let env = env().await;
    let (client, cookie, first) = env.connect("ana", "mail:read").await;
    let server = test_server(&env);
    // The app refreshes every twenty days, and the cleanup runs after each.
    // After forty the first refresh token, rotated on day twenty, is ten
    // days past its own expiry.
    env.advance(20 * 86_400);
    let second = pair(&env.refresh(&client, &first.refresh).await);
    env.mail.oauth_purge(&server).await.unwrap();
    env.advance(20 * 86_400);
    let third = pair(&env.refresh(&client, &second.refresh).await);
    env.mail.oauth_purge(&server).await.unwrap();
    assert!(env.works(&third.access).await);
    assert_eq!(env.grants(&cookie).await.len(), 1);

    let replay = env.refresh(&client, &first.refresh).await;
    assert_eq!(replay.status, StatusCode::BAD_REQUEST);
    assert_eq!(replay.error(), "invalid_grant");
    assert!(
        !env.works(&third.access).await,
        "a replayed refresh token left its grant's tokens working"
    );
    assert_eq!(
        env.refresh(&client, &third.refresh).await.error(),
        "invalid_grant"
    );
    assert!(env.grants(&cookie).await.is_empty());
}

/// Whether a refresh token was rotated before is decided before anything
/// the request asks for: a scope or a resource the grant does not have
/// does not stand between a replayed token and the end of its grant, and
/// inside the grace period the answer is the retry's.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotated_refresh_token_is_a_replay_whatever_the_request_asks_for() {
    let foreign: [(&str, &str); 2] = [
        ("scope", "mail:send"),
        ("resource", "https://other.example/mcp"),
    ];
    for (name, value) in foreign {
        let env = env().await;
        let (client, cookie, first) = env.connect("ana", "mail:read").await;
        let asking = |token: String| {
            let (env, client) = (&env, client.clone());
            async move {
                let fields = [
                    ("grant_type", "refresh_token"),
                    ("client_id", client.as_str()),
                    ("refresh_token", token.as_str()),
                    (name, value),
                ];
                env.form("/oauth/token", &fields, None).await
            }
        };
        // Of a token nobody used, the request is refused for what it asks.
        let unused = asking(first.refresh.clone()).await.error();
        assert_ne!(unused, "invalid_grant", "{name}");
        let second = pair(&env.refresh(&client, &first.refresh).await);
        // Rotated a moment ago: a retry, and nothing changes.
        assert_eq!(
            asking(first.refresh.clone()).await.error(),
            "invalid_grant",
            "{name}"
        );
        assert!(env.works(&second.access).await, "{name}");
        // A minute later: a replay, and the grant ends.
        env.advance(60);
        assert_eq!(
            asking(first.refresh.clone()).await.error(),
            "invalid_grant",
            "{name}"
        );
        assert!(
            !env.works(&second.access).await,
            "a replayed refresh token asking for a foreign {name} left its grant"
        );
        assert!(env.grants(&cookie).await.is_empty(), "{name}");
    }
}

/// Revocation ends the grant with any token the grant ever had, expired
/// or rotated, whatever the cleanup did meanwhile: the cleanup deletes
/// nothing of a grant that stays (docs/mcp.md 4.6).
#[tokio::test(flavor = "multi_thread")]
async fn an_expired_or_rotated_token_still_revokes_after_the_cleanup() {
    for rotated in [false, true] {
        let env = env().await;
        let (client, cookie, first) = env.connect("ana", "mail:read").await;
        let server = test_server(&env);
        // A day later the first refresh token is rotated, and a day after
        // that the access token of the rotation has expired too.
        env.advance(86_400);
        let second = pair(&env.refresh(&client, &first.refresh).await);
        env.advance(86_400);
        env.mail.oauth_purge(&server).await.unwrap();
        assert!(!env.works(&second.access).await);
        assert_eq!(env.grants(&cookie).await.len(), 1);
        let token = if rotated {
            &first.refresh
        } else {
            &second.access
        };
        let fields = [("client_id", client.as_str()), ("token", token.as_str())];
        let revoked = env.form("/oauth/revoke", &fields, None).await;
        assert_eq!(revoked.status, StatusCode::OK);
        assert!(
            env.grants(&cookie).await.is_empty(),
            "revocation left the grant (with a rotated token: {rotated})"
        );
        assert_eq!(
            env.refresh(&client, &second.refresh).await.error(),
            "invalid_grant"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tokens_expire() {
    let env = env().await;
    let (client, cookie, tokens) = env.connect("ana", "mail:read").await;
    env.advance(3599);
    assert!(env.works(&tokens.access).await);
    env.advance(1);
    assert!(
        !env.works(&tokens.access).await,
        "an access token lives one hour"
    );
    // The refresh token still works, until 30 days after it was issued.
    let rotated = pair(&env.refresh(&client, &tokens.refresh).await);
    assert!(env.works(&rotated.access).await);
    env.advance(30 * 86_400 - 1);
    let last = pair(&env.refresh(&client, &rotated.refresh).await);
    env.advance(30 * 86_400);
    assert_eq!(
        env.refresh(&client, &last.refresh).await.error(),
        "invalid_grant"
    );
    assert!(!env.works(&last.access).await);
    // The cleanup then removes the grant: an idle connection ends.
    assert_eq!(env.grants(&cookie).await.len(), 1);
    env.mail.oauth_purge(&test_server(&env)).await.unwrap();
    assert!(env.grants(&cookie).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn account_changes_end_every_grant() {
    use rp_mail::admin::UserUpdate;
    let env = env().await;
    let ana = env
        .mail
        .lookup_recipient("ana@example.org")
        .await
        .unwrap()
        .unwrap();
    let update = |update: UserUpdate| {
        let (mail, id) = (env.mail.clone(), ana.id);
        async move { mail.update_user(None, id, update).await.unwrap() }
    };

    // Disabled: no token works, and none comes back when it is enabled.
    let (client, _, tokens) = env.connect("ana", "mail:read").await;
    let (_, _, hers) = env.connect("eva", "mail:read").await;
    update(UserUpdate {
        disabled: Some(true),
        ..UserUpdate::default()
    })
    .await;
    assert!(!env.works(&tokens.access).await);
    assert_eq!(
        env.refresh(&client, &tokens.refresh).await.error(),
        "invalid_grant"
    );
    assert!(
        env.works(&hers.access).await,
        "another account is untouched"
    );
    update(UserUpdate {
        disabled: Some(false),
        ..UserUpdate::default()
    })
    .await;
    assert!(!env.works(&tokens.access).await);
    assert_eq!(
        env.refresh(&client, &tokens.refresh).await.error(),
        "invalid_grant"
    );

    // A session that outlived its account's disabling cannot approve.
    let cookie = env.login("ana").await;
    let ana = env.account(&cookie).await;
    let verifier = verifier("late");
    let asked = authorization(&client, &verifier, "mail:read");
    update(UserUpdate {
        disabled: Some(true),
        ..UserUpdate::default()
    })
    .await;
    let late = env.decide_as(&cookie, &ana, &asked, &["mail:read"]).await;
    assert_eq!(late.status, StatusCode::UNAUTHORIZED);
    assert_eq!(late.code(), "auth.required");
    update(UserUpdate {
        disabled: Some(false),
        ..UserUpdate::default()
    })
    .await;

    // A new password ends grants like it ends sessions.
    let (client, cookie, tokens) = env.connect("ana", "mail:read").await;
    let ana = env.account(&cookie).await;
    let new = rp_core::AccountId::generate().to_string();
    update(UserUpdate {
        password: Some(new),
        ..UserUpdate::default()
    })
    .await;
    assert!(!env.works(&tokens.access).await);
    assert_eq!(
        env.refresh(&client, &tokens.refresh).await.error(),
        "invalid_grant"
    );
    assert_eq!(
        env.get("/api/oauth/grants", Some(&cookie)).await.status,
        StatusCode::UNAUTHORIZED
    );
    // And a session ended by it cannot approve either.
    let stale = env
        .decide_as(
            &cookie,
            &ana,
            &authorization(&client, &verifier, "mail:read"),
            &["mail:read"],
        )
        .await;
    assert_eq!(stale.status, StatusCode::UNAUTHORIZED);

    // A deleted account.
    let (_, _, tokens) = env.connect("eva", "mail:read").await;
    let eva = env
        .mail
        .lookup_recipient("eva@example.org")
        .await
        .unwrap()
        .unwrap();
    env.mail.delete_user(None, eva.id).await.unwrap();
    assert!(!env.works(&tokens.access).await);
    assert!(!env.works(&hers.access).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_is_for_one_resource_and_one_kind_of_use() {
    let env = env().await;
    let (client, cookie, tokens) = env.connect("ana", "mail:read").await;

    // A refresh token is not an access token, and the other way round.
    assert!(!env.works(&tokens.refresh).await);
    assert_eq!(
        env.refresh(&client, &tokens.access).await.error(),
        "invalid_grant"
    );
    assert!(env.works(&tokens.access).await);
    // Nor is a code, a client id, a session token or a mangled token.
    let session = cookie.split('=').nth(1).unwrap().to_owned();
    let mangled = format!("{}x", &tokens.access[..tokens.access.len() - 1]);
    let upper = tokens.access.to_uppercase();
    for token in [
        client.as_str(),
        session.as_str(),
        mangled.as_str(),
        upper.as_str(),
        "rpat_",
        "x",
    ] {
        assert!(!env.works(token).await, "{token}");
    }

    // The same database behind another public URL: tokens of this
    // resource mean nothing there, and its tokens nothing here.
    let mut config = Config::new();
    config.tls = Some(acceptor(env.dir.path(), "other").0);
    config.web_root = Some(env.dir.path().join("web"));
    let mut mcp = Mcp::new("https://other.example.org");
    mcp.documents = Some(env.docs.clone());
    let time = env.clock.clone();
    mcp.clock = Some(Arc::new(move || time.load(Ordering::SeqCst)));
    config.mcp = Some(mcp);
    let other = Env {
        dir: tempfile::tempdir().unwrap(),
        mail: env.mail.clone(),
        store: env.store.clone(),
        router: router(env.mail.clone(), &config).unwrap(),
        clock: env.clock.clone(),
        docs: env.docs.clone(),
    };
    assert!(!other.works(&tokens.access).await);
    assert_eq!(
        other.refresh(&client, &tokens.refresh).await.error(),
        "invalid_grant"
    );
    let challenge = other.mcp(&tokens.access).await;
    assert!(challenge.header("www-authenticate").contains(
        "resource_metadata=\"https://other.example.org/.well-known/oauth-protected-resource/mcp\""
    ));
    // A request for this resource is refused there before any consent.
    let verifier = verifier("other");
    let asked = authorization(&client, &verifier, "mail:read");
    let cookie = other.login("ana").await;
    let reply = other.check(&cookie, &asked).await;
    let query = query_of(reply.json()["redirect"].as_str().unwrap(), REDIRECT);
    assert_eq!(query["error"], "invalid_target");
    assert_eq!(query["iss"], "https://other.example.org");
    // Its own grant works there and not here. A code of there is not
    // redeemed here, whether the request leaves resource out or names the
    // code's own resource: the audience is this server's, never the one a
    // request names. A fresh code for each, so that neither is refused
    // only because the other spent it.
    let theirs_resource = "https://other.example.org/mcp";
    let mut asked = asked;
    asked["resource"] = json!(theirs_resource);
    for resource in [None, Some(theirs_resource)] {
        let reply = other.decide(&cookie, &asked, &["mail:read"]).await;
        let code = query_of(reply.json()["redirect"].as_str().unwrap(), REDIRECT)["code"].clone();
        let mut fields = vec![
            ("grant_type", "authorization_code"),
            ("client_id", client.as_str()),
            ("code", code.as_str()),
            ("code_verifier", verifier.as_str()),
            ("redirect_uri", REDIRECT),
        ];
        fields.extend(resource.map(|resource| ("resource", resource)));
        let reply = env.form("/oauth/token", &fields, None).await;
        assert_eq!(
            (reply.status, reply.error()),
            (StatusCode::BAD_REQUEST, "invalid_grant".into()),
            "{resource:?}"
        );
    }
    let reply = other.decide(&cookie, &asked, &["mail:read"]).await;
    let code = query_of(reply.json()["redirect"].as_str().unwrap(), REDIRECT)["code"].clone();
    let theirs = pair(&other.redeem(&client, &code, &verifier).await);
    assert!(other.works(&theirs.access).await);
    assert!(!env.works(&theirs.access).await);
    // Their refresh token is refused here too, named resource or not.
    assert_eq!(
        env.refresh(&client, &theirs.refresh).await.error(),
        "invalid_grant"
    );
    let named = [
        ("grant_type", "refresh_token"),
        ("client_id", client.as_str()),
        ("refresh_token", theirs.refresh.as_str()),
        ("resource", theirs_resource),
    ];
    let reply = env.form("/oauth/token", &named, None).await;
    assert_eq!(
        (reply.status, reply.error()),
        (StatusCode::BAD_REQUEST, "invalid_grant".into())
    );
    assert!(
        other.works(&theirs.access).await,
        "refusals here end nothing there"
    );
    // Still alive where it belongs.
    assert!(env.works(&tokens.access).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn cookies_mean_nothing_to_public_endpoints_and_tokens_nothing_to_the_webmail() {
    let env = env().await;
    let (client, cookie, tokens) = env.connect("ana", "mail:read").await;
    let bearer = format!("Bearer {}", tokens.access);
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

    // A live session does not open /mcp, with or without the CSRF header.
    let with_cookie = HttpRequest::post("/mcp")
        .header("host", HOST)
        .header("cookie", &cookie)
        .header("x-rustpost-request", "1")
        .header("content-type", "application/json")
        .body(Body::from(ping))
        .unwrap();
    let reply = env.call(with_cookie).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert!(
        !reply.header("www-authenticate").contains("invalid_token"),
        "no token was sent"
    );
    // A token in the query string or in a cookie is not a token.
    for path in [
        format!("/mcp?access_token={}", tokens.access),
        "/mcp".to_owned(),
    ] {
        let request = HttpRequest::post(&path)
            .header("host", HOST)
            .header(
                "cookie",
                format!("access_token={}; {cookie}", tokens.access),
            )
            .body(Body::from(ping))
            .unwrap();
        let reply = env.call(request).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{path}");
        assert!(
            !reply.header("www-authenticate").contains("invalid_token"),
            "{path}: no token was sent"
        );
    }
    // A stale or foreign cookie does not get in the way of a good token,
    // an Origin is not compared with anything, and no session is issued.
    let request = HttpRequest::post("/mcp")
        .header("host", "anything.example")
        .header("origin", "https://evil.example")
        .header("cookie", "__Host-rp_session=nonsense")
        .header("authorization", &bearer)
        .header("mcp-session-id", "abc")
        .header("last-event-id", "7")
        .body(Body::from(ping))
        .unwrap();
    let reply = env.call(request).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(
        reply.json(),
        json!({"jsonrpc": "2.0", "id": 1, "result": {}}),
        "the ping was answered"
    );
    assert!(reply.headers.get("mcp-session-id").is_none());
    assert!(reply.headers.get("set-cookie").is_none());
    assert_eq!(reply.header("access-control-allow-origin"), "*");
    assert_eq!(reply.header("content-type"), "application/json");

    // The token endpoint needs no CSRF header and reads no cookie: a
    // session is not client authentication.
    let fields = [
        ("grant_type", "refresh_token"),
        ("refresh_token", tokens.refresh.as_str()),
    ];
    let request = HttpRequest::post("/oauth/token")
        .header("host", HOST)
        .header("cookie", &cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form_body(&fields)))
        .unwrap();
    let reply = env.call(request).await;
    assert_eq!(
        (reply.status, reply.error()),
        (StatusCode::UNAUTHORIZED, "invalid_client".into())
    );
    // Registration creates no session either.
    let registered = env.register_raw(json!({"redirect_uris": [REDIRECT]})).await;
    assert!(registered.headers.get("set-cookie").is_none());

    // The other way round: a bearer token is nobody to the webmail's API.
    let cookie_paths = [
        ("GET", "/api/oauth/grants"),
        ("GET", "/api/auth/me"),
        ("GET", "/jmap/session"),
        ("POST", "/api/oauth/authorize/check"),
        ("POST", "/api/oauth/authorize/decide"),
        ("DELETE", "/api/oauth/grants/anything"),
        ("POST", "/jmap/api"),
    ];
    let asked = authorization(&client, &verifier("bearer"), "mail:read");
    // Even with the right account named, a bearer token is not a session.
    let account = env.account(&cookie).await;
    for (method, path) in cookie_paths {
        let request = HttpRequest::builder()
            .method(method)
            .uri(path)
            .header("host", HOST)
            .header("authorization", &bearer)
            .header("x-rustpost-request", "1")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "request": asked,
                    "approve": true,
                    "scopes": ["mail:read"],
                    "accountId": account,
                })
                .to_string(),
            ))
            .unwrap();
        let reply = env.call(request).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method} {path}");
        assert_eq!(reply.code(), "auth.required", "{method} {path}");
    }
    assert_eq!(
        env.grants(&cookie).await.len(),
        1,
        "the token approved nothing"
    );

    // And the webmail's own endpoints keep their CSRF rules.
    for (method, path) in [
        ("POST", "/api/oauth/authorize/check"),
        ("POST", "/api/oauth/authorize/decide"),
        ("DELETE", "/api/oauth/grants/anything"),
    ] {
        let without_header = HttpRequest::builder()
            .method(method)
            .uri(path)
            .header("host", HOST)
            .header("cookie", &cookie)
            .header("content-type", "application/json")
            .body(Body::from(json!({"request": asked}).to_string()))
            .unwrap();
        let reply = env.call(without_header).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method} {path}");
        assert_eq!(reply.code(), "csrf.missing_header");
        let cross_site = HttpRequest::builder()
            .method(method)
            .uri(path)
            .header("host", HOST)
            .header("origin", "https://evil.example")
            .header("cookie", &cookie)
            .header("x-rustpost-request", "1")
            .header("content-type", "application/json")
            .body(Body::from(json!({"request": asked}).to_string()))
            .unwrap();
        assert_eq!(env.call(cross_site).await.code(), "csrf.bad_origin");
    }
    // Without a session, nothing.
    for (method, path) in cookie_paths {
        let reply = env.api(method, path, json!({"request": asked}), None).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method} {path}");
        assert_eq!(reply.code(), "auth.required", "{method} {path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grant_is_seen_and_removed_by_its_own_user_only() {
    let env = env().await;
    let (_, ana, hers) = env.connect("ana", "mail:read").await;
    let (_, eva, theirs) = env.connect("eva", "mail:read mail:write").await;
    let ana_grants = env.grants(&ana).await;
    let eva_grants = env.grants(&eva).await;
    assert_eq!((ana_grants.len(), eva_grants.len()), (1, 1));
    let ana_grant = ana_grants[0]["id"].as_str().unwrap();
    let eva_grant = eva_grants[0]["id"].as_str().unwrap();
    assert_ne!(ana_grant, eva_grant);
    assert_eq!(eva_grants[0]["scopes"], json!(["mail:read", "mail:write"]));
    // Nothing a holder of the list could use.
    let listed = serde_json::to_string(&ana_grants).unwrap();
    assert!(!listed.contains("rpat_") && !listed.contains("rprt_") && !listed.contains("secret"));

    // Eva removing Ana's: 204 like any grant that is gone, and nothing
    // happens.
    let reply = env.remove_grant(&eva, ana_grant).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(env.works(&hers.access).await);
    assert_eq!(env.grants(&ana).await.len(), 1);
    assert_eq!(env.grants(&eva).await.len(), 1);

    // Ana removing her own, twice.
    for _ in 0..2 {
        let reply = env.remove_grant(&ana, ana_grant).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT);
    }
    assert!(!env.works(&hers.access).await);
    assert!(env.grants(&ana).await.is_empty());
    assert!(env.works(&theirs.access).await);
    // Ids that are nobody's.
    for id in ["none", "%2e%2e", "a%2Fb"] {
        let reply = env.remove_grant(&ana, id).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{id}");
    }
    assert!(env.works(&theirs.access).await);
}

/// The cookie is shared by every tab: a removal names the account whose
/// list the page showed, and one sent with another account's session
/// removes nothing and says so (docs/mcp.md 6.3).
#[tokio::test(flavor = "multi_thread")]
async fn a_removal_is_for_the_account_the_page_listed() {
    let env = env().await;
    let (_, ana, hers) = env.connect("ana", "mail:read").await;
    let (_, eva, theirs) = env.connect("eva", "mail:read").await;
    let ana_account = env.account(&ana).await;
    let eva_account = env.account(&eva).await;
    assert_ne!(ana_account, eva_account);
    let ana_grant = env.grants(&ana).await[0]["id"].as_str().unwrap().to_owned();
    let eva_grant = env.grants(&eva).await[0]["id"].as_str().unwrap().to_owned();

    // The list says whose it is, so a page that shows Ana can tell a list
    // read with Eva's cookie.
    let listed = env.get("/api/oauth/grants", Some(&eva)).await.json();
    assert_eq!(listed["accountId"], json!(eva_account));
    assert_eq!(listed["grants"][0]["id"], json!(eva_grant));

    // Ana's page, after another tab signed in as Eva: whichever grant it
    // names, Ana's or one that happens to be Eva's.
    for id in [&ana_grant, &eva_grant, "none"] {
        let reply = env.remove_grant_as(&eva, Some(&ana_account), id).await;
        assert_eq!(reply.status, StatusCode::CONFLICT, "{id}");
        assert_eq!(reply.code(), "oauth.account_changed", "{id}");
        assert_eq!(reply.json()["title"], "The signed-in account changed");
    }
    // An account that is nobody's is another account too.
    let reply = env.remove_grant_as(&eva, Some("nobody"), &eva_grant).await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert_eq!(reply.code(), "oauth.account_changed");

    // No account named, or an empty one: 400, also for an id that is
    // nobody's.
    for id in [&eva_grant, "none"] {
        for (shape, account) in [("absent", None), ("empty", Some(""))] {
            let reply = env.remove_grant_as(&eva, account, id).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "accountId {shape}");
            assert_eq!(reply.code(), "request.invalid", "accountId {shape}");
        }
        let path = format!("/api/oauth/grants/{id}?account={eva_account}");
        let reply = env.api("DELETE", &path, Value::Null, Some(&eva)).await;
        assert_eq!(reply.code(), "request.invalid", "another parameter");
    }

    // Nothing was removed.
    assert!(env.works(&hers.access).await && env.works(&theirs.access).await);
    assert_eq!(env.grants(&ana).await.len(), 1);
    assert_eq!(env.grants(&eva).await.len(), 1);

    // The session comes first: without one, the account named is not
    // looked at.
    for account in [None, Some(ana_account.as_str())] {
        let path = match account {
            Some(account) => format!("/api/oauth/grants/{ana_grant}?accountId={account}"),
            None => format!("/api/oauth/grants/{ana_grant}"),
        };
        let reply = env.api("DELETE", &path, Value::Null, None).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.code(), "auth.required");
    }

    // The account that is signed in, named: removed.
    let reply = env.remove_grant(&eva, &eva_grant).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(!env.works(&theirs.access).await);
    assert!(env.works(&hers.access).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn registration_is_open_and_bounded() {
    let env = env_with(|config| {
        if let Some(mcp) = config.mcp.as_mut() {
            mcp.registrations_per_hour = 30;
        }
    })
    .await;
    let cases = [
        (json!({}), "invalid_redirect_uri"),
        (json!({"redirect_uris": []}), "invalid_redirect_uri"),
        (
            json!({"redirect_uris": ["http://app.example/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris": ["https://app.example/cb#x"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris": ["javascript:alert(1)"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris": [format!("https://app.example/{}", "a".repeat(2000))]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris": (0..11).map(|i| format!("https://app.example/{i}")).collect::<Vec<_>>()}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris": [REDIRECT], "client_name": "n".repeat(201)}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris": [REDIRECT], "token_endpoint_auth_method": "private_key_jwt"}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris": [REDIRECT], "grant_types": ["implicit"]}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris": [REDIRECT], "response_types": ["token"]}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris": [REDIRECT], "scope": "mail:everything"}),
            "invalid_client_metadata",
        ),
        (json!("text"), "invalid_client_metadata"),
    ];
    for (metadata, error) in cases {
        let reply = env.register_raw(metadata.clone()).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{metadata}");
        assert_eq!(reply.error(), error, "{metadata}");
        assert_eq!(reply.header("access-control-allow-origin"), "*");
    }
    let not_json = HttpRequest::post("/oauth/register")
        .header("host", HOST)
        .header("content-type", "application/json")
        .body(Body::from("{"))
        .unwrap();
    assert_eq!(env.call(not_json).await.error(), "invalid_client_metadata");
    let form = env
        .form("/oauth/register", &[("redirect_uris", REDIRECT)], None)
        .await;
    assert_eq!(form.error(), "invalid_client_metadata");
    let huge = env
        .register_raw(json!({"redirect_uris": [REDIRECT], "pad": "x".repeat(17_000)}))
        .await;
    assert_eq!(huge.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        env.get("/oauth/register", None).await.status,
        StatusCode::METHOD_NOT_ALLOWED
    );

    // A client_uri is the app's website to the user, so it is kept only
    // on the host of one of the client's https redirect URIs; anything
    // else is dropped, not refused.
    let dropped = [
        json!({"redirect_uris": [REDIRECT], "client_uri": "javascript:alert(1)"}),
        json!({"redirect_uris": [REDIRECT], "client_uri": "https://claude.ai"}),
        json!({"redirect_uris": [REDIRECT], "client_uri": "https://www.app.example"}),
        json!({"redirect_uris": [REDIRECT], "client_uri": "http://app.example"}),
        json!({"redirect_uris": ["http://127.0.0.1/cb"], "client_uri": "https://claude.ai"}),
        json!({"redirect_uris": ["http://127.0.0.1/cb"], "client_uri": "https://127.0.0.1"}),
        json!({"redirect_uris": ["http://localhost/cb"], "client_uri": "https://localhost"}),
        json!({"redirect_uris": ["com.example.app:/cb"], "client_uri": "https://com.example.app"}),
    ];
    for metadata in dropped {
        let reply = env.register_raw(metadata.clone()).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{metadata}");
        let body = reply.json();
        assert!(body.get("client_uri").is_none(), "{metadata}");
        let id = body["client_id"].as_str().unwrap();
        let stored = env.mail.oauth_client(id).await.unwrap().unwrap();
        assert_eq!(stored.uri, None, "{metadata}");
    }
    let kept = env
        .register_raw(json!({
            "redirect_uris": ["http://127.0.0.1/cb", "https://other.example/cb", REDIRECT],
            "client_uri": "https://APP.example/about",
        }))
        .await;
    assert_eq!(kept.json()["client_uri"], "https://APP.example/about");

    // 30 an hour per client network: 24 requests reached the limiter so
    // far (the oversized body among them).
    let mut created = 1;
    loop {
        let reply = env.register_raw(json!({"redirect_uris": [REDIRECT]})).await;
        if reply.status == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(reply.header("retry-after"), "180");
            break;
        }
        assert_eq!(reply.status, StatusCode::CREATED);
        created += 1;
        assert!(created <= 30, "the limit never applied");
    }
    assert!(created < 30, "refused registrations count too");
    // Another network is not affected.
    let mut elsewhere = HttpRequest::post("/oauth/register")
        .header("host", HOST)
        .header("content-type", "application/json")
        .body(Body::from(json!({"redirect_uris": [REDIRECT]}).to_string()))
        .unwrap();
    elsewhere
        .extensions_mut()
        .insert(Peer("198.51.100.7:1".parse().unwrap()));
    let response = env.router.clone().oneshot(elsewhere).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
}

#[tokio::test(flavor = "multi_thread")]
async fn registrations_are_bounded_for_the_whole_node() {
    let env = env_with(|config| {
        if let Some(mcp) = config.mcp.as_mut() {
            mcp.node_registrations_per_hour = 4;
        }
    })
    .await;
    // Every request from another network: the per-network limit never
    // applies, the node's does.
    let register = |network: u8, metadata: Value| {
        let mut request = HttpRequest::post("/oauth/register")
            .header("host", HOST)
            .header("content-type", "application/json")
            .body(Body::from(metadata.to_string()))
            .unwrap();
        let peer = format!("198.51.100.{network}:4000").parse().unwrap();
        request.extensions_mut().insert(Peer(peer));
        let router = env.router.clone();
        async move { router.oneshot(request).await.unwrap() }
    };
    let good = json!({"redirect_uris": [REDIRECT]});
    for network in 1..=4 {
        let response = register(network, good.clone()).await;
        assert_eq!(response.status(), StatusCode::CREATED, "network {network}");
    }
    for network in [5, 6, 1] {
        let response = register(network, good.clone()).await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()["retry-after"], "60");
        assert_eq!(response.headers()["access-control-allow-origin"], "*");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_transport_authenticates_limits_and_hands_over() {
    let env = env_with(|config| {
        if let Some(mcp) = config.mcp.as_mut() {
            mcp.requests_per_minute = 12;
        }
    })
    .await;
    let (_, _, tokens) = env.connect("ana", "mail:read").await;
    let (_, _, others) = env.connect("eva", "mail:read").await;
    let bearer = format!("Bearer {}", tokens.access);
    let metadata =
        "resource_metadata=\"https://mail.example.org/.well-known/oauth-protected-resource/mcp\"";

    // No token: 401 that says where to start. A bad one: invalid_token.
    let none = env.mcp_with(None, "{}").await;
    assert_eq!(none.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        none.header("www-authenticate"),
        format!("Bearer {metadata}, scope=\"{EVERY_SCOPE}\"")
    );
    assert_eq!(none.header("access-control-allow-origin"), "*");
    assert_eq!(
        none.header("access-control-expose-headers"),
        "WWW-Authenticate"
    );
    let unknown = format!("Bearer rpat_{}", "A".repeat(43));
    for bad in [
        unknown.as_str(),
        "Bearer x",
        "Bearer",
        "Basic YTpi",
        "rpat_abc",
    ] {
        let reply = env.mcp_with(Some(bad), "{}").await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{bad}");
        assert_eq!(
            reply.header("www-authenticate"),
            format!("Bearer error=\"invalid_token\", {metadata}, scope=\"{EVERY_SCOPE}\""),
            "{bad}"
        );
    }

    // Only POST; whoever asks.
    for method in ["GET", "DELETE", "PUT", "PATCH"] {
        for authorization in [None, Some(bearer.as_str())] {
            let mut request = HttpRequest::builder()
                .method(method)
                .uri("/mcp")
                .header("host", HOST);
            if let Some(authorization) = authorization {
                request = request.header("authorization", authorization);
            }
            let reply = env.call(request.body(Body::empty()).unwrap()).await;
            assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
            assert_eq!(reply.header("allow"), "POST");
        }
    }

    // Too large, declared or not, and only for a caller that is known.
    let big = "x".repeat(crate::mcp::MAX_BODY + 1);
    let reply = env.mcp_with(Some(&bearer), &big).await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(reply.error(), "too_large");
    assert_eq!(
        env.mcp_with(None, &big).await.status,
        StatusCode::UNAUTHORIZED
    );
    // A body of exactly the limit reaches rp-mcp, which answers it.
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let exact = format!("{ping}{}", " ".repeat(crate::mcp::MAX_BODY - ping.len()));
    let reply = env.mcp_with(Some(&bearer), &exact).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.json(),
        json!({"jsonrpc": "2.0", "id": 1, "result": {}})
    );

    // MCP headers that are not text, or are repeated.
    let with_headers = |headers: Vec<(&'static str, Vec<u8>)>| {
        let mut request = HttpRequest::post("/mcp")
            .header("host", HOST)
            .header("authorization", &bearer);
        for (name, value) in headers {
            request = request.header(name, HeaderValue::from_bytes(&value).unwrap());
        }
        env.call(request.body(Body::from("{}")).unwrap())
    };
    let bytes = with_headers(vec![("mcp-name", vec![0xff, 0xfe])]).await;
    assert_eq!(bytes.status, StatusCode::BAD_REQUEST);
    let twice = with_headers(vec![
        ("mcp-method", b"a".to_vec()),
        ("mcp-method", b"b".to_vec()),
    ])
    .await;
    assert_eq!(twice.status, StatusCode::BAD_REQUEST);
    // Headers that are fine reach rp-mcp as they came: it checks them
    // against the body and answers.
    let request = HttpRequest::post("/mcp")
        .header("host", HOST)
        .header("authorization", &bearer)
        .header("mcp-protocol-version", "2026-07-28")
        .header("mcp-method", "tools/list")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": { "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                } },
            })
            .to_string(),
        ))
        .unwrap();
    let fine = env.call(request).await;
    assert_eq!(fine.status, StatusCode::OK);
    assert!(fine.json()["result"]["tools"].is_array());

    // What rp-mcp answers comes back as JSON, uncached, for any origin.
    let reply = env.mcp(&tokens.access).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.header("cache-control"), "no-store");
    assert_eq!(reply.header("access-control-allow-origin"), "*");
    assert_eq!(reply.header("content-type"), "application/json");
    assert_eq!(
        reply.json(),
        json!({"jsonrpc": "2.0", "id": 1, "result": {}})
    );

    // 12 a minute per grant here; the other grant has its own allowance.
    let mut limited = None;
    for _ in 0..20 {
        let reply = env.mcp(&tokens.access).await;
        if reply.status == StatusCode::TOO_MANY_REQUESTS {
            limited = Some(reply);
            break;
        }
    }
    let limited = limited.expect("the per-grant limit never applied");
    assert_eq!(limited.header("retry-after"), "1");
    assert!(env.works(&others.access).await);
    // Requests that do not authenticate do not use the allowance up.
    assert_eq!(
        env.mcp_with(None, "{}").await.status,
        StatusCode::UNAUTHORIZED
    );
}

/// The largest call each tool's schema admits, every character spelled as
/// a `\u` escape, gets through the transport and is answered by the tool:
/// the body limit is not a tighter limit than the schema the client was
/// shown.
#[tokio::test(flavor = "multi_thread")]
async fn the_longest_call_of_every_tool_passes_the_transport() {
    let env = env().await;
    let (_, _, tokens) = env
        .connect("ana", "mail:read mail:write mail:send folders:write")
        .await;
    let bearer = format!("Bearer {}", tokens.access);
    for tool in rp_mcp::tool::all() {
        let call = crate::mcp::tests::longest_call(tool);
        let reply = env.mcp_with(Some(&bearer), &call).await;
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "{}: {:?}",
            tool.name,
            reply.body
        );
        let body = reply.json();
        assert_eq!(body["id"], 7, "{}", tool.name);
        // The tool's handler ran. A result alone does not say so: the
        // protocol layer answers arguments its schema check refuses with
        // an error result too ("Invalid arguments: ..."), without calling
        // the handler. So each tool is held to what its handler says of
        // this call: success, or the handler's own error where the longest
        // arguments name a mailbox, an email or an address that is not
        // there.
        let result = &body["result"];
        let text = result["content"][0]["text"].as_str().unwrap_or_default();
        assert!(
            !text.starts_with("Invalid arguments:"),
            "{}: refused before its handler: {text}",
            tool.name
        );
        let expected = match tool.name {
            "list_mailboxes" => None,
            "search_emails" | "update_emails" => {
                Some("Unknown mailbox_id. Call list_mailboxes for the mailbox ids.")
            }
            "get_email" => Some("No email has this id. Use an id from search_emails."),
            "create_draft" | "send_email" => {
                Some("from is not one of the user's own addresses. Omit it to use the main one.")
            }
            "write_note" => {
                Some("`about` holds something that is no email id. Ids come from search_emails.")
            }
            "list_notes" => None,
            other => panic!("{other}: say what its handler answers to its longest call"),
        };
        match expected {
            None => {
                assert_ne!(result["isError"], true, "{}: {text}", tool.name);
                assert!(result["structuredContent"].is_object(), "{}", tool.name);
            }
            Some(error) => {
                assert_eq!(result["isError"], true, "{}: {result}", tool.name);
                assert_eq!(text, error, "{}", tool.name);
            }
        }
    }

    // A draft of the longest body and subject, escaped, is saved whole.
    let body = "\u{1F600}".repeat(200_000);
    let subject = "\u{f1}".repeat(500);
    let escape = |text: &str| -> String {
        text.encode_utf16()
            .map(|unit| format!("\\u{unit:04x}"))
            .collect()
    };
    let call = format!(
        r#"{{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{{"name":"create_draft","arguments":{{"subject":"{}","body":"{}"}}}}}}"#,
        escape(&subject),
        escape(&body)
    );
    assert!(call.len() > 2_400_000, "{}", call.len());
    let reply = env.mcp_with(Some(&bearer), &call).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    let result = &reply.json()["result"];
    assert_ne!(result["isError"], true, "{result}");
    let id = result["structuredContent"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let get = json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
        "params": {"name": "get_email", "arguments": {"id": id}}});
    let reply = env.mcp_with(Some(&bearer), &get.to_string()).await;
    let email = &reply.json()["result"]["structuredContent"];
    assert_eq!(email["subject"], subject.as_str());
    // get_email cuts what it returns; what it returns is the draft's start.
    let text = email["body_text"].as_str().unwrap();
    assert!(!text.is_empty() && body.starts_with(text), "{}", text.len());

    // The whole of it is stored: the message itself, read from the store,
    // holds every character of the body, not only the start that
    // get_email returns.
    let ana = env
        .mail
        .authenticate("ana@example.org", password().to_owned())
        .await
        .unwrap()
        .unwrap();
    let drafts = env.mail.mailbox(ana.id, "Drafts").await.unwrap().unwrap();
    let rows = env.mail.messages(ana.id, drafts.id).await.unwrap();
    assert_eq!(rows.len(), 1);
    let raw = String::from_utf8(env.mail.raw(ana.org_id, &rows[0]).await.unwrap()).unwrap();
    let (headers, encoded) = raw.split_once("\r\n\r\n").unwrap();
    assert!(
        headers.contains("\r\nContent-Type: text/plain; charset=utf-8\r\n"),
        "{headers}"
    );
    assert!(
        headers.ends_with("\r\nContent-Transfer-Encoding: base64"),
        "{headers}"
    );
    let encoded: String = encoded.split("\r\n").collect();
    let stored = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap(),
    )
    .unwrap();
    // The stored text ends its last line; the draft's did not.
    let stored = stored.strip_suffix("\r\n").unwrap_or(&stored);
    assert_eq!(stored.len(), body.len());
    assert!(stored == body, "the stored body differs from the one sent");
}

/// A request body that arrives in two moments: it says when the server
/// first asks for it, then waits for its bytes.
struct Gated {
    asked: Option<tokio::sync::oneshot::Sender<()>>,
    bytes: Option<tokio::sync::oneshot::Receiver<Vec<u8>>>,
}

impl axum::body::HttpBody for Gated {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        use std::future::Future;
        use std::task::Poll;
        if let Some(asked) = self.asked.take() {
            let _ = asked.send(());
        }
        let Some(bytes) = self.bytes.as_mut() else {
            return Poll::Ready(None);
        };
        match std::pin::Pin::new(bytes).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(bytes) => {
                self.bytes = None;
                let frame = hyper::body::Frame::data(bytes.unwrap_or_default().into());
                Poll::Ready(Some(Ok(frame)))
            }
        }
    }
}

/// A `create_draft` whose token worked when the server began to read the
/// body, and what the server answers when `meanwhile` has happened before
/// the body is complete. A draft is what shows that `rp-mcp` ran the call:
/// a reply alone cannot, since the server could have run it and answered
/// something else.
async fn draft_with_a_late_body(
    env: &Env,
    access: &str,
    meanwhile: impl Future<Output = ()>,
) -> Reply {
    let (asked, asked_rx) = tokio::sync::oneshot::channel();
    let (bytes_tx, bytes) = tokio::sync::oneshot::channel();
    let body = Body::new(Gated {
        asked: Some(asked),
        bytes: Some(bytes),
    });
    let request = HttpRequest::post("/mcp")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {access}"))
        .body(body)
        .unwrap();
    let late = async {
        asked_rx.await.unwrap();
        meanwhile.await;
        let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_draft","arguments":{"subject":"late","body":"late"}}}"#;
        bytes_tx.send(call.as_bytes().to_vec()).unwrap();
    };
    let (reply, ()) = tokio::join!(env.call(request), late);
    reply
}

/// How many drafts ana has, read from the store.
async fn drafts_of_ana(env: &Env) -> usize {
    let ana = env
        .mail
        .authenticate("ana@example.org", password().to_owned())
        .await
        .unwrap()
        .unwrap();
    match env.mail.mailbox(ana.id, "Drafts").await.unwrap() {
        Some(drafts) => env.mail.messages(ana.id, drafts.id).await.unwrap().len(),
        None => 0,
    }
}

/// The answer to a request whose token stopped working while its body
/// arrived: 401 `invalid_token`, nothing of the protocol layer, and no
/// draft stored.
async fn assert_refused_before_dispatch(env: &Env, reply: &Reply) {
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{:?}", reply.body);
    let challenge = reply.header("www-authenticate");
    assert!(challenge.contains("error=\"invalid_token\""), "{challenge}");
    assert!(reply.body.is_empty(), "rp-mcp never answered");
    assert_eq!(drafts_of_ana(env).await, 0, "the refused call was run");
}

/// The other side of the two tests below: with the token still working
/// when the body is complete, the same late call is run and its draft
/// stored.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_whose_body_arrives_late_is_run_while_its_token_works() {
    let env = env().await;
    let (_, _, tokens) = env.connect("ana", "mail:read mail:write").await;
    let reply = draft_with_a_late_body(&env, &tokens.access, async {}).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    let result = &reply.json()["result"];
    assert_ne!(result["isError"], true, "{result}");
    assert_eq!(drafts_of_ana(&env).await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grant_ended_while_the_body_arrives_dispatches_nothing() {
    let env = env().await;
    let (_, cookie, tokens) = env.connect("ana", "mail:read mail:write").await;
    let grant = env.grants(&cookie).await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // The user disconnects the app before the body is complete.
    let disconnect = async {
        let reply = env.remove_grant(&cookie, &grant).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT);
    };
    let reply = draft_with_a_late_body(&env, &tokens.access, disconnect).await;
    assert_refused_before_dispatch(&env, &reply).await;
}

/// The request is authorized by the lookup that follows the body, not by
/// the one that let the body in (docs/mcp.md 4.7): a token that was live
/// when the request arrived and expires before its body is complete is
/// refused. With the body there at once, the same token a second before
/// its end is served.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_that_expires_while_the_body_arrives_dispatches_nothing() {
    let env = env().await;
    let (_, _, tokens) = env.connect("ana", "mail:read mail:write").await;
    env.advance(rp_mail::oauth::ACCESS_TOKEN_TTL - 1);
    assert!(env.works(&tokens.access).await);
    let expire = async { env.advance(1) };
    let reply = draft_with_a_late_body(&env, &tokens.access, expire).await;
    assert_refused_before_dispatch(&env, &reply).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_counts_once_against_its_grant() {
    let env = env_with(|config| {
        if let Some(mcp) = config.mcp.as_mut() {
            mcp.requests_per_minute = 2;
        }
    })
    .await;
    let (_, _, tokens) = env.connect("ana", "mail:read").await;
    // The token is looked up twice per request, but counted once.
    assert!(env.works(&tokens.access).await);
    assert!(env.works(&tokens.access).await);
    let third = env.mcp(&tokens.access).await;
    assert_eq!(third.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reply_of_the_protocol_layer_maps_to_http() {
    let mut mcp = Mcp::new(ISSUER);
    mcp.documents = Some(Arc::new(Docs::default()));
    let state = oauth::McpState::new(&mcp, false, Config::new().session_idle).unwrap();
    let read = |response: Response| async move {
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Reply {
            status,
            headers,
            body: body.to_vec(),
        }
    };

    // Status and JSON body, unchanged.
    for status in [200u16, 400, 404, 500] {
        let body = json!({"jsonrpc": "2.0", "id": 1, "result": {"status": status}});
        let reply = rp_mcp::Reply {
            status,
            body: Some(body.clone()),
            insufficient_scope: None,
        };
        let reply = read(crate::mcp::respond(&state, reply)).await;
        assert_eq!(reply.status.as_u16(), status);
        assert_eq!(reply.json(), body);
        assert_eq!(reply.header("content-type"), "application/json");
        assert_eq!(reply.header("cache-control"), "no-store");
        assert_eq!(reply.header("access-control-allow-origin"), "*");
        assert!(reply.headers.get("www-authenticate").is_none());
        assert!(reply.headers.get("mcp-session-id").is_none());
    }

    // An accepted notification: 202 and no body at all.
    let accepted = rp_mcp::Reply {
        status: 202,
        body: None,
        insufficient_scope: None,
    };
    let reply = read(crate::mcp::respond(&state, accepted)).await;
    assert_eq!(reply.status, StatusCode::ACCEPTED);
    assert!(reply.body.is_empty());
    assert!(reply.headers.get("content-type").is_none());

    // A refused scope: 403 with every scope the call needs.
    let body = json!({"jsonrpc": "2.0", "id": 2, "error": {"code": -32001, "message": "scope"}});
    for status in [403u16, 200] {
        let refused = rp_mcp::Reply {
            status,
            body: Some(body.clone()),
            insufficient_scope: Some(vec!["mail:write", "mail:send"]),
        };
        let reply = read(crate::mcp::respond(&state, refused)).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert_eq!(
            reply.header("www-authenticate"),
            "Bearer error=\"insufficient_scope\", scope=\"mail:write mail:send\", \
             resource_metadata=\"https://mail.example.org/.well-known/oauth-protected-resource/mcp\""
        );
        assert_eq!(reply.json(), body);
        assert_eq!(
            reply.header("access-control-expose-headers"),
            "WWW-Authenticate"
        );
    }
    // A status that is not one is a server error, not a panic.
    let odd = rp_mcp::Reply {
        status: 99,
        body: None,
        insufficient_scope: None,
    };
    assert_eq!(
        read(crate::mcp::respond(&state, odd)).await.status,
        StatusCode::INTERNAL_SERVER_ERROR
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_with_one_code_or_one_refresh_token_have_one_winner() {
    let env = Arc::new(env().await);
    let cookie = env.login("ana").await;
    let (client, _) = env.register("none").await;
    let verifier = verifier("race");
    let asked = authorization(&client, &verifier, "mail:read");
    for round in 0..5 {
        // One code, eight redemptions.
        let code = env.approve(&cookie, &asked, &["mail:read"]).await;
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (env, client, code, verifier) =
                (env.clone(), client.clone(), code.clone(), verifier.clone());
            tasks.push(tokio::spawn(async move {
                env.redeem(&client, &code, &verifier).await
            }));
        }
        let mut winners = Vec::new();
        for task in tasks {
            let reply = task.await.unwrap();
            match reply.status {
                StatusCode::OK => winners.push(pair(&reply)),
                status => {
                    assert_eq!(status, StatusCode::BAD_REQUEST, "round {round}");
                    assert_eq!(reply.error(), "invalid_grant");
                }
            }
        }
        assert_eq!(winners.len(), 1, "round {round}: redemptions of one code");
        // The others presented a used code, which ends the grant.
        assert!(!env.works(&winners[0].access).await);

        // One refresh token, eight rotations.
        let code = env.approve(&cookie, &asked, &["mail:read"]).await;
        let first = pair(&env.redeem(&client, &code, &verifier).await);
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (env, client, token) = (env.clone(), client.clone(), first.refresh.clone());
            tasks.push(tokio::spawn(
                async move { env.refresh(&client, &token).await },
            ));
        }
        let mut winners = Vec::new();
        for task in tasks {
            let reply = task.await.unwrap();
            match reply.status {
                StatusCode::OK => winners.push(pair(&reply)),
                status => {
                    assert_eq!(status, StatusCode::BAD_REQUEST, "round {round}");
                    assert_eq!(reply.error(), "invalid_grant");
                }
            }
        }
        assert_eq!(winners.len(), 1, "round {round}: rotations of one token");
        // The losers were retries inside the grace period: the winner's
        // pair is alive and is the only one.
        assert!(env.works(&winners[0].access).await);
        assert!(!env.works(&first.access).await);
        pair(&env.refresh(&client, &winners[0].refresh).await);
    }
}

/// Client documents from memory that arrive when the test lets them: a
/// fetch says it started, then waits to be released.
#[derive(Default)]
struct GatedDocs {
    docs: Docs,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl ClientDocuments for GatedDocs {
    async fn fetch(&self, url: &str) -> Result<Vec<u8>, DocumentError> {
        self.entered.notify_one();
        self.release.notified().await;
        self.docs.fetch(url).await
    }
}

/// A grant is made only for a session still within the configured idle
/// timeout when the grant is written, not the default one. The approval
/// reaches the client fetch, which only an authenticated request does, so
/// the session was live then; the fetch is released only once the session
/// has sat idle past the timeout. Nothing here depends on how fast the
/// test runs: the timeout is far longer than any run, so the session is
/// live until the fetch is reached however loaded the machine, and it
/// then goes idle because its stored last use is moved back, not because
/// the test waited.
#[tokio::test(flavor = "multi_thread")]
async fn an_approval_needs_the_session_live_by_the_configured_idle_timeout() {
    let url = "https://client.example/oauth/client.json";
    let gated = Arc::new(GatedDocs::default());
    gated.docs.pages.lock().unwrap().insert(
        url.to_owned(),
        json!({
            "client_id": url,
            "client_name": "Slow App",
            "redirect_uris": [REDIRECT],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }),
    );
    // Not the default (twelve hours), and shorter: a session idle for
    // this long is live by the default and not by what is configured.
    let idle = Duration::from_secs(3_600);
    let documents = gated.clone();
    let env = env_with(|config| {
        config.session_idle = idle;
        if let Some(mcp) = config.mcp.as_mut() {
            mcp.documents = Some(documents);
        }
    })
    .await;
    let cookie = env.login("ana").await;
    let account = env.account(&cookie).await;
    let asked = authorization(url, &verifier("slow"), "mail:read");
    let entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gate = async {
        let reached = tokio::time::timeout(Duration::from_secs(30), gated.entered.notified()).await;
        entered.store(reached.is_ok(), Ordering::SeqCst);
        // The request is authenticated and waits for its client document.
        // Its session now sits unused for a second more than the timeout.
        let aged = format!(
            "UPDATE web_session SET last_seen_at = last_seen_at - {}",
            idle.as_secs() + 1
        );
        env.store.execute_sql(&aged).await;
        gated.release.notify_one();
    };
    let decide = env.decide_as(&cookie, &account, &asked, &["mail:read"]);
    let (reply, ()) = tokio::join!(decide, gate);
    assert!(
        entered.load(Ordering::SeqCst),
        "the approval never reached the client fetch: {:?}",
        reply.json()
    );
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{:?}", reply.json());
    assert_eq!(reply.code(), "auth.required");
    assert!(env.grants(&env.login("ana").await).await.is_empty());
}

/// Connected apps and notes (docs/virtual-folders.md 7): the list says how
/// many notes each app has in the notes folder, and removing an app with
/// `removeNotes=true` takes those notes with it.
#[tokio::test(flavor = "multi_thread")]
async fn removing_an_app_can_remove_its_notes() {
    let env = env().await;
    let (client, cookie, tokens) = env.connect("ana", "folders:write").await;
    let (unused, ..) = env.connect("ana", "folders:write").await;
    let bearer = format!("Bearer {}", tokens.access);
    for title in ["one", "two"] {
        let call = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "write_note",
                        "arguments": { "kind": "note", "title": title, "body": "b" } },
        });
        let reply = env.mcp_with(Some(&bearer), &call.to_string()).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(
            reply.json()["result"]["isError"],
            false,
            "{:?}",
            reply.json()
        );
    }
    let grants = env.grants(&cookie).await;
    let of = |client: &str| {
        let grant = grants.iter().find(|g| g["client"]["id"] == client).unwrap();
        (grant["id"].as_str().unwrap().to_owned(), &grant["notes"])
    };
    assert_eq!(of(&client).1, 2, "{grants:?}");
    assert_eq!(of(&unused).1, 0, "{grants:?}");
    let reply = env.get("/api/oauth/grants", Some(&cookie)).await;
    assert_eq!(reply.json()["noteAuthors"], json!([]), "it has its grant");
    let id = of(&client).0;

    let account = env.account(&cookie).await;
    let delete = async |query: &str| {
        let path = format!("/api/oauth/grants/{id}?accountId={account}{query}");
        env.api("DELETE", &path, Value::Null, Some(&cookie))
            .await
            .status
    };
    let named = format!("&clientId={}", encoded(&client));
    for bad in [
        format!("&removeNotes=yes{named}"),
        // The notes of which app? Asked for, not ignored.
        "&removeNotes=true".to_owned(),
        "&removeNotes=true&clientId=".to_owned(),
        "&removeNotes=true&clientId=%00".to_owned(),
    ] {
        assert_eq!(delete(&bad).await, StatusCode::BAD_REQUEST, "{bad}");
    }
    let nul = format!("/api/oauth/grants/%00?accountId={account}");
    let nul = env.api("DELETE", &nul, Value::Null, Some(&cookie)).await;
    assert_eq!(nul.status, StatusCode::BAD_REQUEST);
    assert_eq!(env.grants(&cookie).await.len(), 2);

    // The grant goes some other way (here the plain removal, which leaves
    // the notes), and then the user confirms on a page that still lists
    // it: 204 means the notes went.
    let ana: rp_core::AccountId = account.parse().unwrap();
    let left = async || {
        let folder = env.mail.notes_folder(ana).await.unwrap().unwrap();
        env.mail.messages(ana, folder.id).await.unwrap().len()
    };
    assert_eq!(
        delete(&format!("&removeNotes=false{named}")).await,
        StatusCode::NO_CONTENT
    );
    assert!(!env.works(&tokens.access).await);
    assert_eq!(left().await, 2);
    assert_eq!(
        delete(&format!("&removeNotes=true{named}")).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(left().await, 0);
}

/// Removing an app that is still connected with `removeNotes=true`: the
/// grant, its tokens and its notes go at once.
#[tokio::test(flavor = "multi_thread")]
async fn removing_a_connected_app_takes_its_notes_along() {
    let env = env().await;
    let (client, cookie, tokens) = env.connect("ana", "folders:write").await;
    let call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "write_note",
                    "arguments": { "kind": "note", "title": "t", "body": "b" } },
    });
    let bearer = format!("Bearer {}", tokens.access);
    let reply = env.mcp_with(Some(&bearer), &call.to_string()).await;
    assert_eq!(reply.json()["result"]["isError"], false);
    let account = env.account(&cookie).await;
    let ana: rp_core::AccountId = account.parse().unwrap();
    let mut watch = env.mail.subscribe(ana);
    let id = env.grants(&cookie).await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = format!(
        "/api/oauth/grants/{id}?accountId={account}&removeNotes=true&clientId={}",
        encoded(&client)
    );
    let removed = env.api("DELETE", &path, Value::Null, Some(&cookie)).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    assert!(env.grants(&cookie).await.is_empty());
    assert!(!env.works(&tokens.access).await);
    let folder = env.mail.notes_folder(ana).await.unwrap().unwrap();
    assert_eq!(env.mail.messages(ana, folder.id).await.unwrap().len(), 0);
    // Sessions watching the account look again.
    tokio::time::timeout(Duration::from_secs(5), watch.changed())
        .await
        .expect("no session was woken");
}

fn encoded(client: &str) -> String {
    percent_encoding::utf8_percent_encode(client, percent_encoding::NON_ALPHANUMERIC).to_string()
}

/// An app whose grant went without its notes (removed alone, or expired)
/// is listed under `noteAuthors`, and its notes can still go.
#[tokio::test(flavor = "multi_thread")]
async fn notes_of_an_app_without_a_grant_can_go() {
    let env = env().await;
    let (_, cookie, tokens) = env.connect("ana", "folders:write").await;
    let call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "write_note",
                    "arguments": { "kind": "brief", "title": "t", "body": "b" } },
    });
    let bearer = format!("Bearer {}", tokens.access);
    let reply = env.mcp_with(Some(&bearer), &call.to_string()).await;
    assert_eq!(reply.json()["result"]["isError"], false);
    let id = env.grants(&cookie).await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        env.remove_grant(&cookie, &id).await.status,
        StatusCode::NO_CONTENT
    );

    let reply = env.get("/api/oauth/grants", Some(&cookie)).await;
    let body = reply.json();
    assert_eq!(body["grants"], json!([]));
    let authors = body["noteAuthors"].as_array().unwrap();
    assert_eq!(authors.len(), 1, "{body}");
    assert_eq!(authors[0]["notes"], 1);
    assert_eq!(authors[0]["clientName"], "Test App");
    let client = authors[0]["clientId"].as_str().unwrap().to_owned();

    let account = env.account(&cookie).await;
    let path = |account: &str| {
        format!(
            "/api/oauth/notes?accountId={account}&clientId={}",
            encoded(&client)
        )
    };
    let other = env
        .api("DELETE", &path("someone-else"), Value::Null, Some(&cookie))
        .await;
    assert_eq!(other.status, StatusCode::CONFLICT);
    for client in ["", "&clientId=", "&clientId=%00"] {
        let path = format!("/api/oauth/notes?accountId={account}{client}");
        let bad = env.api("DELETE", &path, Value::Null, Some(&cookie)).await;
        assert_eq!(bad.status, StatusCode::BAD_REQUEST, "{client}");
    }
    let ana: rp_core::AccountId = account.parse().unwrap();
    let mut watch = env.mail.subscribe(ana);
    let removed = env
        .api("DELETE", &path(&account), Value::Null, Some(&cookie))
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    tokio::time::timeout(Duration::from_secs(5), watch.changed())
        .await
        .expect("no session was woken");
    assert_eq!(
        env.get("/api/oauth/grants", Some(&cookie)).await.json()["noteAuthors"],
        json!([])
    );
}
