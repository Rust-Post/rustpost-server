//! Setup mode: the browser wizard that `rustpost serve` runs when there is
//! no configuration yet (docs/setup.md section 2).
//!
//! It serves the admin console's build (whose `/admin/setup` page is the
//! wizard) and `/api/setup/*`, over HTTPS with a certificate made at
//! startup, on the HTTP port only: no mail port is opened. Every API call
//! needs the one-time token the log shows; wrong tokens are counted per
//! client address and refused for a while after ten.

use super::{
    AdminAnswer, Answers, DatabaseAnswer, Defaults, Failure, Layout, ServerAnswer, StorageAnswer,
    Target, TlsAnswer,
};
use anyhow::Context;
use axum::Router;
use axum::body::Bytes;
use axum::extract::DefaultBodyLimit;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Wrong tokens one client address may send per window, and all of them
/// together; then every request is refused until the window ends.
const PER_PEER: u32 = 10;
const OVERALL: u32 = 200;
const WINDOW: Duration = Duration::from_secs(300);

/// Connections the wizard serves at once.
const MAX_CONNECTIONS: usize = 64;

pub struct Options {
    pub target: Target,
    pub listen: String,
    pub admin_root: Option<PathBuf>,
    pub defaults: Defaults,
}

pub(crate) struct Wizard {
    token_hash: [u8; 32],
    attempts: Mutex<Attempts>,
    target: Target,
    defaults: Defaults,
    /// Held through a finish, so two cannot interleave; holds the address
    /// of the administrator this process created, if any.
    finishing: tokio::sync::Mutex<Option<String>>,
    finished: watch::Sender<bool>,
}

impl Wizard {
    pub(crate) fn new(token: &str, target: Target, defaults: Defaults) -> Self {
        Self {
            token_hash: Sha256::digest(token.as_bytes()).into(),
            attempts: Mutex::new(Attempts::default()),
            target,
            defaults,
            finishing: tokio::sync::Mutex::new(None),
            finished: watch::channel(false).0,
        }
    }

    /// Compares hashes, so the time taken says nothing about the token,
    /// not even its length.
    fn token_matches(&self, presented: &str) -> bool {
        let presented: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
        aws_lc_rs::constant_time::verify_slices_are_equal(&presented, &self.token_hash).is_ok()
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<bool> {
        self.finished.subscribe()
    }
}

#[derive(Default)]
struct Attempts {
    peers: HashMap<IpAddr, Window>,
    overall: Window,
}

#[derive(Clone, Copy)]
struct Window {
    started: Instant,
    failures: u32,
}

impl Default for Window {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            failures: 0,
        }
    }
}

impl Window {
    fn current(&mut self, now: Instant) -> &mut Self {
        if now.duration_since(self.started) >= WINDOW {
            *self = Self {
                started: now,
                failures: 0,
            };
        }
        self
    }

    fn retry_after(&self, now: Instant) -> Duration {
        WINDOW.saturating_sub(now.duration_since(self.started))
    }
}

impl Attempts {
    /// How long until `peer` may try again, if it may not now.
    fn blocked(&mut self, peer: Option<IpAddr>, now: Instant) -> Option<Duration> {
        if self.overall.current(now).failures >= OVERALL {
            return Some(self.overall.retry_after(now));
        }
        let window = self.peers.get_mut(&peer?)?.current(now);
        (window.failures >= PER_PEER).then(|| window.retry_after(now))
    }

    fn failed(&mut self, peer: Option<IpAddr>, now: Instant) {
        self.overall.current(now).failures += 1;
        if let Some(peer) = peer {
            // Old entries go once there are many, so the map stays small.
            if self.peers.len() > 10_000 {
                self.peers
                    .retain(|_, window| now.duration_since(window.started) < WINDOW);
            }
            self.peers
                .entry(peer)
                .or_insert(Window {
                    started: now,
                    failures: 0,
                })
                .current(now)
                .failures += 1;
        }
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut body = serde_json::json!({
            "type": "about:blank",
            "title": status.canonical_reason().unwrap_or("Error"),
            "status": self.status,
        });
        if let (Some(body), Ok(serde_json::Value::Object(fields))) =
            (body.as_object_mut(), serde_json::to_value(&self))
        {
            body.extend(fields);
        }
        (
            status,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/problem+json"),
            )],
            body.to_string(),
        )
            .into_response()
    }
}

/// The JSON body, or a 422 that says where it broke (never what it said,
/// which could be a password). The body has passed the token check and is
/// at most [`MAX_BODY`] bytes; it is read as the admin API reads its bodies
/// (`rp-admin-api/src/extract.rs`): the value, then nothing but whitespace.
pub(crate) fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, Failure> {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    T::deserialize(&mut deserializer)
        .and_then(|value| deserializer.end().map(|()| value))
        .map_err(|error| {
            Failure::status(
                422,
                "request.invalid",
                Some(format!(
                    "the request body is not what this step expects (line {}, column {})",
                    error.line(),
                    error.column()
                )),
            )
        })
}

fn json<T: Serialize>(value: &T) -> Response {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        serde_json::to_string(value).unwrap_or_default(),
    )
        .into_response()
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

/// The token, the rate limit, and headers for every API answer.
async fn guard(State(wizard): State<Arc<Wizard>>, request: Request, next: Next) -> Response {
    let peer = request
        .extensions()
        .get::<rp_http::Peer>()
        .map(|rp_http::Peer(addr)| addr.ip());
    let now = Instant::now();
    let blocked = wizard
        .attempts
        .lock()
        .map(|mut attempts| attempts.blocked(peer, now))
        .unwrap_or(Some(WINDOW));
    let mut response = if let Some(retry) = blocked {
        let mut response = Failure::status(
            429,
            "setup.rate_limited",
            Some("too many wrong tokens; wait and try again".into()),
        )
        .into_response();
        let seconds = retry.as_secs().max(1).to_string();
        if let Ok(value) = HeaderValue::from_str(&seconds) {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        response
    } else if !bearer(request.headers()).is_some_and(|token| wizard.token_matches(token)) {
        if let Ok(mut attempts) = wizard.attempts.lock() {
            attempts.failed(peer, now);
        }
        tracing::warn!(
            peer = %peer.map_or_else(|| "-".to_owned(), |ip| ip.to_string()),
            "setup: refused a request without the setup token"
        );
        Failure::status(
            401,
            "setup.token",
            Some("open the link from the server's log; it carries the setup token".into()),
        )
        .into_response()
    } else if *wizard.finished.borrow() {
        Failure::done().into_response()
    } else {
        next.run(request).await
    };
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StateBody<'a> {
    config_path: String,
    config_writable: bool,
    layout: Layout,
    defaults: &'a Defaults,
    /// The TLS step offers a certificate from ACME (docs/acme.md 11).
    acme: bool,
    /// The database URL may leave the password out.
    pg_password_from_env: bool,
    /// S3 keys may be left out.
    s3_credentials_from_env: bool,
    min_password_length: usize,
}

async fn state(State(wizard): State<Arc<Wizard>>) -> Response {
    let env = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
    json(&StateBody {
        config_path: wizard.target.config.display().to_string(),
        config_writable: super::config_writable(&wizard.target),
        layout: wizard.target.layout,
        defaults: &wizard.defaults,
        acme: true,
        pg_password_from_env: env("PGPASSWORD"),
        s3_credentials_from_env: env("RUSTPOST_S3_SECRET_ACCESS_KEY")
            || env("AWS_SECRET_ACCESS_KEY"),
        min_password_length: rp_mail::admin::MIN_PASSWORD_CHARS,
    })
}

async fn database(body: Bytes) -> Result<Response, Failure> {
    let answer: DatabaseAnswer = parse(&body)?;
    let url = super::check_database(&answer)?;
    let (report, _) = super::test_database(&url).await?;
    Ok(json(&report))
}

async fn server(body: Bytes) -> Result<Response, Failure> {
    let answer: ServerAnswer = parse(&body)?;
    let (hostname, domain) = super::check_server(&answer)?;
    Ok(json(
        &serde_json::json!({ "hostname": hostname, "domain": domain }),
    ))
}

async fn storage(body: Bytes) -> Result<Response, Failure> {
    let answer: StorageAnswer = parse(&body)?;
    let (backend, _) = super::check_storage(&answer)?;
    Ok(json(&super::test_storage(&backend).await?))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsStep {
    hostname: String,
    tls: TlsAnswer,
}

async fn tls(body: Bytes) -> Result<Response, Failure> {
    let step: TlsStep = parse(&body)?;
    let plan = super::check_tls(&step.tls)?;
    let hostname = rp_mail::admin::normalize_domain(&step.hostname).unwrap_or(step.hostname);
    let resolver = rp_admin_api::SystemResolver::new();
    Ok(json(&super::test_acme(&plan, &hostname, &resolver).await?))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminStep {
    domain: String,
    admin: AdminAnswer,
}

async fn admin(body: Bytes) -> Result<Response, Failure> {
    let step: AdminStep = parse(&body)?;
    let domain = rp_mail::admin::normalize_domain(&step.domain).unwrap_or(step.domain);
    let (email, name) = super::check_admin(&step.admin, &domain)?;
    Ok(json(&serde_json::json!({ "email": email, "name": name })))
}

async fn finish(State(wizard): State<Arc<Wizard>>, body: Bytes) -> Result<Response, Failure> {
    let answers: Answers = parse(&body)?;
    let plan = super::plan(&answers)?;
    let mut ours = wizard.finishing.lock().await;
    if *wizard.finished.borrow() {
        return Err(Failure::done());
    }
    let done = super::apply(&plan, &wizard.target, &mut ours).await?;
    tracing::info!(
        domain = %plan.domain,
        admin = %plan.admin_email,
        config = %done.config_path,
        backend = plan.storage.name(),
        "setup finished"
    );
    wizard.finished.send_replace(true);
    Ok(json(&done))
}

/// The largest request body a setup step accepts.
pub(crate) const MAX_BODY: usize = 64 * 1024;

/// Everything setup mode answers.
pub(crate) fn router(wizard: Arc<Wizard>, admin_root: Option<&Path>) -> anyhow::Result<Router> {
    let api = Router::new()
        .route("/state", get(state))
        .route("/database", post(database))
        .route("/server", post(server))
        .route("/storage", post(storage))
        .route("/tls", post(tls))
        .route("/admin", post(admin))
        .route("/finish", post(finish))
        // The answers are a few short strings; anything bigger is refused
        // (413) before it is read, instead of axum's 2 MiB default.
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn_with_state(wizard.clone(), guard))
        .with_state(wizard);
    let to_wizard = || async { Redirect::to("/admin/setup") };
    Ok(Router::new()
        .route("/", get(to_wizard))
        .route("/admin", get(to_wizard))
        .route("/admin/", get(to_wizard))
        .nest("/api/setup", api)
        .fallback_service(rp_http::admin_files(admin_root)?))
}

/// 32 random bytes, base64url.
fn new_token() -> anyhow::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// `AB:CD:…`, as browsers show a certificate's SHA-256 fingerprint.
fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// A certificate for this run only, for `names`.
fn ephemeral_tls(names: Vec<String>) -> anyhow::Result<(tokio_rustls::TlsAcceptor, String)> {
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let key = rcgen::KeyPair::generate()?;
    let mut params = rcgen::CertificateParams::new(names)?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "RustPost setup");
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(30);
    let cert = params.self_signed(&key)?;
    let der = cert.der().to_vec();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(der.clone())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok((
        tokio_rustls::TlsAcceptor::from(Arc::new(config)),
        fingerprint(&der),
    ))
}

/// Runs the wizard until it finishes (`Ok`), the listener fails, or the
/// process is interrupted.
pub async fn run(options: Options) -> anyhow::Result<()> {
    let token = new_token()?;
    let host = super::system_hostname();
    let mut names = vec!["localhost".to_owned()];
    names.extend(host.clone());
    let (acceptor, fingerprint) = ephemeral_tls(names)?;
    let listener = tokio::net::TcpListener::bind(&options.listen)
        .await
        .with_context(|| format!("binding the setup wizard on {}", options.listen))?;
    let port = listener.local_addr()?.port();
    let wizard = Arc::new(Wizard::new(&token, options.target, options.defaults));
    let mut finished = wizard.subscribe();
    let router = router(wizard, options.admin_root.as_deref())?;
    if options.admin_root.is_none() {
        tracing::warn!(
            "the admin console build was not found (set RUSTPOST_ADMIN_ROOT): only the \
             setup API answers; `rustpost setup --non-interactive` works without it"
        );
    }

    let url = format!(
        "https://{}:{port}/admin/setup#token={token}",
        host.as_deref().unwrap_or("localhost")
    );
    tracing::warn!("RustPost is not set up yet. Open the setup wizard in a browser:");
    tracing::warn!("    {url}");
    tracing::warn!(
        "The page uses a temporary self-signed certificate. Before typing anything, check \
         that the browser shows this SHA-256 fingerprint for it:"
    );
    tracing::warn!("    {fingerprint}");
    tracing::warn!(
        "With Docker, use the host's address and the port published for {port}. The link \
         works until setup finishes; a restart makes a new one. No mail port is open yet."
    );

    let mut server = tokio::spawn(rp_http::serve_router(
        listener,
        router,
        Some(acceptor.into()),
        MAX_CONNECTIONS,
    ));
    tokio::select! {
        changed = finished.wait_for(|done| *done) => {
            changed.context("the setup wizard stopped")?;
        }
        result = &mut server => {
            result??;
            anyhow::bail!("the setup wizard stopped");
        }
        _ = crate::shutdown_signal() => anyhow::bail!("setup interrupted; nothing was written"),
    }
    // The browser still has to receive the last answer.
    tokio::time::sleep(Duration::from_secs(1)).await;
    server.abort();
    let _ = server.await;
    Ok(())
}
