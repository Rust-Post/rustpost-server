//! HTTPS for the webmail and the admin console: their static files, login
//! sessions, the JMAP transport and the admin API. JMAP semantics live in
//! `rp-jmap` and admin semantics in `rp-admin-api`; this crate owns
//! everything the browser touches directly: cookies, CSRF, headers and
//! paths.
//!
//! The browser never holds a token it can read. Sessions are server-side
//! rows keyed by the hash of an HttpOnly cookie (docs/web-api.md).

mod acme;
#[cfg(test)]
mod acme_tests;
mod ai_node;
mod autoconfig;
#[cfg(test)]
mod autoconfig_tests;
mod branding;
#[cfg(test)]
mod contacts_tests;
mod dav;
#[cfg(test)]
mod dav_tests;
mod files;
mod mcp;
mod oauth;
#[cfg(test)]
mod oauth_tests;
mod problem;
mod routes;
#[cfg(test)]
mod tests;
mod wkd;
#[cfg(test)]
mod wkd_tests;

pub use acme::{acme_http_router, serve_acme_http};
pub use ai_node::ai_node_router;
pub use autoconfig::{Autoconfig, Endpoint, Security};
pub use oauth::{HttpsClientDocuments, parse_public_url, public_url_host};

use anyhow::{Context, bail};
use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use problem::Problem;
use rp_mail::Mail;
use rp_net::access::Access;
use rp_net::{Accepted, HttpsAcceptor, Stream};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const CSRF_HEADER: &str = "x-rustpost-request";

/// What the admin API needs to manage the certificate (docs/acme.md 11).
#[derive(Clone)]
pub struct ManagedTls {
    pub store: Arc<dyn rp_store::TlsStore>,
    pub authorities: Arc<dyn rp_acme::Authorities>,
    /// Called after every change: wakes the controller and the reload.
    pub on_change: Arc<dyn Fn() + Send + Sync>,
}

#[derive(Clone)]
pub struct Config {
    pub tls: Option<TlsAcceptor>,
    /// The webmail build. Without it, `/` says the webmail is not installed.
    pub web_root: Option<PathBuf>,
    /// The admin console build, served under `/admin/`.
    pub admin_root: Option<PathBuf>,
    /// The server's public name, which the admin API's DNS records use.
    pub hostname: String,
    /// Serves plain HTTP with a cookie that lacks `Secure`. Only for local
    /// development: on a network this hands sessions to anyone listening.
    pub allow_insecure_http: bool,
    pub session_idle: Duration,
    pub session_lifetime: Duration,
    /// Largest JMAP request body accepted.
    pub max_request_size: usize,
    /// Largest upload accepted.
    pub max_upload_size: u64,
    pub max_connections: usize,
    /// Failed logins, counted with those of the mail protocols.
    pub access: Access,
    /// How this node was started, for the admin console.
    pub server_info: Option<Arc<rp_admin_api::ServerInfo>>,
    /// The resolver behind the admin API's DNS check. `None` is the
    /// system's; tests and closed networks set their own.
    pub admin_dns: Option<Arc<dyn rp_admin_api::DnsResolver>>,
    /// The inbound filter, so the admin API can test blocklists and look
    /// addresses up through its resolver. `None`: those two answer 409.
    pub antispam: Option<Arc<rp_admin_api::AntispamFilter>>,
    /// The content filter of this node (docs/spam-engine.md).
    pub spam: Option<Arc<rp_mail::spam::SpamRuntime>>,
    /// The bearer token of `GET /metrics`; `None` or empty: no such path.
    pub metrics_token: Option<String>,
    /// The content filter and its local models (docs/classify.md), for
    /// the classify endpoints. `None`: they answer 409.
    pub classify: Option<(
        Arc<rp_mail::spam::SpamRuntime>,
        Arc<rp_mail::classify::ClassifyRuntime>,
    )>,
    /// The content filter's Bayesian classifier, for the admin API's
    /// training endpoints. `None`: those answer 409.
    pub spam_bayes: Option<Arc<rp_mail::spam_bayes::SpamBayes>>,
    /// The statistical model's service, for its admin endpoints.
    pub spam_models: Option<rp_mail::spam_model::Models>,
    /// The buffer behind the admin console's log page, filled by the
    /// process's log layer. `None` leaves the page empty.
    pub admin_logs: Option<rp_admin_api::LogBuffer>,
    /// Calendars. `None` (calendars disabled): CalDAV paths answer 404.
    pub calendars: Option<rp_calendar::Calendars>,
    /// OpenPGP and S/MIME (docs/crypto.md). `None` (`[crypto] enabled =
    /// false`): the session has no crypto capability and its methods are
    /// unknown, WKD answers 404 and so do the admin API's crypto endpoints.
    pub crypto: Option<rp_crypto::Crypto>,
    /// The certificate the server serves, read at each request: its names
    /// (autoconfig, the admin DNS check of WKD, docs/crypto.md 6.2) and its
    /// chain (the TLSA entries of the admin DNS check). `None` without TLS.
    pub certificates: Option<Arc<rp_net::CertStore>>,
    /// The `[tls] cert` file, read again for each DNS check: the TLSA entry
    /// of the next key (docs/dane.md 5). `None` unless `[tls]` names files.
    pub tls_cert_path: Option<std::path::PathBuf>,
    /// This node's ACME challenge answers (docs/acme.md 3). With `tls`,
    /// the listener answers TLS-ALPN-01 from them; `None`: it never does.
    pub acme: Option<rp_net::Challenges>,
    /// `[tls] managed = true`: the console manages the certificate through
    /// these (docs/acme.md 11). `None`: `[tls]` names files, read only.
    pub managed_tls: Option<ManagedTls>,
    /// `[http] acme_listen` is set, so HTTP-01 can be chosen.
    pub acme_http: bool,
    /// WKD requests per minute per client network (docs/crypto.md 2.4).
    pub wkd_per_minute: u32,
    /// Contacts. `None` (contacts disabled): CardDAV paths answer 404.
    pub contacts: Option<rp_contacts::Contacts>,
    /// This node's ManageSieve listen address, for the admin console.
    pub managesieve_listen: Option<String>,
    /// Autodiscover and Mozilla autoconfig (docs/autoconfig.md). `None`:
    /// their paths go on to the router like any other.
    pub autoconfig: Option<Autoconfig>,
    /// Autoconfiguration requests per minute per client network.
    pub autoconfig_per_minute: u32,
    /// The MCP endpoint and its OAuth sign-in (docs/mcp.md). `None`
    /// (`[mcp] enabled = false`): `/mcp`, `/oauth/*`, their well-known
    /// documents and `/api/oauth/*` answer 404.
    pub mcp: Option<Mcp>,
}

/// What `[mcp]` says, and the limits of docs/mcp.md.
#[derive(Clone)]
pub struct Mcp {
    /// The origin users and assistants reach the server at: the OAuth
    /// issuer, from which every metadata URL is built.
    pub public_url: String,
    /// Fetches Client ID Metadata Documents. `None` is the SSRF-safe
    /// fetcher with the system's resolver; tests serve documents themselves.
    pub documents: Option<Arc<dyn rp_mail::oauth::ClientDocuments>>,
    /// Requests to `/mcp` per minute per grant.
    pub requests_per_minute: u32,
    /// Client registrations per hour per client network.
    pub registrations_per_hour: u32,
    /// Token and revocation requests per minute per client network.
    pub token_requests_per_minute: u32,
    /// Client document fetches per minute per account.
    pub document_fetches_per_minute: u32,
    /// Client registrations per hour on this node, whatever their network.
    pub node_registrations_per_hour: u32,
    /// The server's own addresses, which client documents are never
    /// fetched from.
    pub own_addresses: Vec<std::net::IpAddr>,
    /// Tests only: the authorization server's time, in Unix seconds.
    pub clock: Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
}

impl Mcp {
    pub fn new(public_url: &str) -> Self {
        Self {
            public_url: public_url.to_owned(),
            documents: None,
            requests_per_minute: 120,
            registrations_per_hour: 20,
            token_requests_per_minute: 120,
            document_fetches_per_minute: 10,
            node_registrations_per_hour: 500,
            own_addresses: Vec::new(),
            clock: None,
        }
    }
}

impl Config {
    pub fn new() -> Self {
        Self {
            tls: None,
            web_root: None,
            admin_root: None,
            hostname: "localhost".into(),
            allow_insecure_http: false,
            session_idle: Duration::from_secs(12 * 3600),
            session_lifetime: Duration::from_secs(7 * 24 * 3600),
            max_request_size: 10 * 1024 * 1024,
            max_upload_size: rp_jmap::MAX_SIZE_UPLOAD,
            max_connections: 4096,
            access: Access::default(),
            server_info: None,
            admin_dns: None,
            antispam: None,
            spam: None,
            metrics_token: None,
            classify: None,
            spam_bayes: None,
            spam_models: None,
            admin_logs: None,
            calendars: None,
            crypto: None,
            certificates: None,
            tls_cert_path: None,
            acme: None,
            managed_tls: None,
            acme_http: false,
            wkd_per_minute: 120,
            contacts: None,
            managesieve_listen: None,
            autoconfig: None,
            autoconfig_per_minute: 120,
            mcp: None,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

/// The client's address, attached to each request by the connection that
/// carried it. Requests handed to [`router`] directly must carry one.
#[derive(Clone, Copy, Debug)]
pub struct Peer(pub SocketAddr);

#[derive(Clone)]
pub(crate) struct App {
    pub mail: Mail,
    pub inner: Arc<Inner>,
}

pub(crate) struct Inner {
    /// Over TLS: the cookie gets `Secure` and the `__Host-` prefix.
    pub secure: bool,
    /// Canonical, so a resolved file can be checked against it.
    pub web_root: Option<PathBuf>,
    /// Canonical, like `web_root`.
    pub admin_root: Option<PathBuf>,
    pub session_idle: Duration,
    pub session_lifetime: Duration,
    pub max_request_size: usize,
    pub max_upload_size: u64,
    /// Failed logins, counted with those of the mail protocols.
    pub access: Access,
    /// CalDAV and CardDAV; its `calendars()` and `contacts()` are the
    /// domains, when enabled.
    pub dav: Option<rp_dav::Dav>,
    pub dav_auth: dav::AuthCache,
    pub crypto: Option<rp_crypto::Crypto>,
    /// WKD requests per client network (docs/crypto.md 2.4).
    pub wkd_limiter: rp_mail::MemoryRateLimiter,
    /// What autoconfiguration announces; `None` when it is off.
    pub autoconfig: Option<autoconfig::Settings>,
    pub autoconfig_limiter: rp_mail::MemoryRateLimiter,
    /// The MCP endpoint and its authorization server; `None` when off.
    pub mcp: Option<oauth::McpState>,
    /// The content filter's metrics for `GET /metrics`, with the bearer
    /// token a scraper must send; `None`: the path is not there.
    pub spam_metrics: Option<(Arc<rp_mail::spam::SpamRuntime>, String)>,
}

impl App {
    fn new(mail: Mail, config: &Config) -> anyhow::Result<Self> {
        if config.tls.is_none() && !config.allow_insecure_http {
            bail!("the web server needs a [tls] section (or allow_insecure_http for development)");
        }
        let canonical = |root: &Option<PathBuf>, name: &str| {
            root.as_ref()
                .map(|root| {
                    std::fs::canonicalize(root)
                        .with_context(|| format!("opening {name} {}", root.display()))
                })
                .transpose()
        };
        let web_root = canonical(&config.web_root, "web_root")?;
        let admin_root = canonical(&config.admin_root, "admin_root")?;
        // The consent page is the webmail's (docs/mcp.md 2).
        if config.mcp.is_some() && web_root.is_none() {
            bail!("[mcp] enabled needs the webmail build: set web_root in [http]");
        }
        let mcp = config
            .mcp
            .as_ref()
            .map(|mcp| oauth::McpState::new(mcp, config.allow_insecure_http, config.session_idle))
            .transpose()?;
        Ok(Self {
            mail,
            inner: Arc::new(Inner {
                spam_metrics: config
                    .spam
                    .clone()
                    .zip(config.metrics_token.clone().filter(|t| !t.is_empty())),
                secure: config.tls.is_some(),
                web_root,
                admin_root,
                session_idle: config.session_idle,
                session_lifetime: config.session_lifetime,
                max_request_size: config.max_request_size,
                max_upload_size: config.max_upload_size,
                access: config.access.clone(),
                dav: (config.calendars.is_some() || config.contacts.is_some())
                    .then(|| rp_dav::Dav::new(config.calendars.clone(), config.contacts.clone())),
                dav_auth: dav::AuthCache::new(),
                crypto: config.crypto.clone(),
                wkd_limiter: rp_mail::MemoryRateLimiter::new(
                    config.wkd_per_minute,
                    Duration::from_secs(60),
                ),
                autoconfig: config.autoconfig.as_ref().map(|auto| autoconfig::Settings {
                    hostname: config.hostname.trim_end_matches('.').to_ascii_lowercase(),
                    imap: auto.imap.clone(),
                    smtp: auto.smtp.clone(),
                    https_port: auto.https_port,
                    autodiscover_host: auto.autodiscover_host.clone(),
                    certificates: config.certificates.clone(),
                    calendars: config.calendars.is_some(),
                    contacts: config.contacts.is_some(),
                }),
                autoconfig_limiter: rp_mail::MemoryRateLimiter::new(
                    config.autoconfig_per_minute,
                    Duration::from_secs(60),
                ),
                mcp,
            }),
        })
    }

    /// The calendar domain, when calendars are enabled.
    pub fn calendars(&self) -> Option<&rp_calendar::Calendars> {
        self.inner.dav.as_ref().and_then(rp_dav::Dav::calendars)
    }

    /// The contacts domain, when contacts are enabled.
    pub fn contacts(&self) -> Option<&rp_contacts::Contacts> {
        self.inner.dav.as_ref().and_then(rp_dav::Dav::contacts)
    }

    /// The optional domains, for JMAP.
    pub fn domains(&self) -> rp_jmap::Domains<'_> {
        rp_jmap::Domains {
            calendars: self.calendars(),
            contacts: self.contacts(),
            crypto: self
                .inner
                .crypto
                .as_ref()
                .map(|crypto| crypto as &dyn rp_jmap::CryptoApi),
            origin: rp_jmap::Origin::Internal,
        }
    }

    pub fn cookie_name(&self) -> &'static str {
        if self.inner.secure {
            "__Host-rp_session"
        } else {
            "rp_session"
        }
    }

    fn cookie_attributes(&self) -> &'static str {
        if self.inner.secure {
            "Path=/; HttpOnly; Secure; SameSite=Strict"
        } else {
            "Path=/; HttpOnly; SameSite=Strict"
        }
    }

    /// No `Max-Age`: the contract asks for a browser-session cookie, and
    /// the server enforces both lifetimes anyway.
    pub fn session_cookie(&self, token: &str) -> String {
        format!(
            "{}={token}; {}",
            self.cookie_name(),
            self.cookie_attributes()
        )
    }

    pub fn cleared_cookie(&self) -> String {
        format!(
            "{}=; {}; Max-Age=0",
            self.cookie_name(),
            self.cookie_attributes()
        )
    }

    /// The session token from the request's cookies, if any.
    pub fn session_token(&self, headers: &HeaderMap) -> Option<String> {
        let name = self.cookie_name();
        headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.to_owned())
            .filter(|value| !value.is_empty())
    }
}

/// Every route, without a listener: what [`serve`] runs, for tests and
/// embedding.
pub fn router(mail: Mail, config: &Config) -> anyhow::Result<Router> {
    let app = App::new(mail.clone(), config)?;
    let mut admin = rp_admin_api::Admin::new(mail, &config.hostname);
    if let Some(resolver) = &config.admin_dns {
        admin = admin.with_resolver(resolver.clone());
    }
    if let Some(info) = &config.server_info {
        admin = admin.with_server_info(info.clone());
    }
    if let Some(filter) = &config.antispam {
        admin = admin.with_antispam(filter.clone());
    }
    if let Some(spam) = &config.spam {
        admin = admin.with_spam(spam.clone());
    }
    if let Some((spam, classify)) = &config.classify {
        admin = admin.with_classify(spam.clone(), classify.clone());
    }
    if let Some(models) = &config.spam_models {
        admin = admin.with_spam_models(models.clone());
    }
    if let Some(bayes) = &config.spam_bayes {
        admin = admin.with_spam_bayes(bayes.clone());
    }
    admin = admin.with_sieve_listener(config.managesieve_listen.clone());
    if let Some(logs) = &config.admin_logs {
        admin = admin.with_logs(logs.clone());
    }
    if let Some(crypto) = &config.crypto {
        admin = admin.with_crypto(crypto.clone());
    }
    admin = admin.with_certificates(config.certificates.clone(), config.tls_cert_path.clone());
    if let Some(managed) = &config.managed_tls {
        admin = admin
            .with_tls_mode(rp_admin_api::TlsMode::Managed)
            .with_tls_store(managed.store.clone())
            .with_acme(managed.authorities.clone())
            .on_tls_change(managed.on_change.clone());
    }
    admin = admin.with_http_challenge(config.acme_http);
    let admin = rp_admin_api::router(admin)
        .layer(middleware::from_fn_with_state(app.clone(), admin_session));
    // CalDAV and WKD are merged after the CSRF layer: DAV clients send no
    // CSRF header, the DAV routes check Origin themselves, and WKD has no
    // session and changes nothing. Autoconfiguration, outside it too, is a
    // layer because its paths are matched without regard to case. The
    // OAuth endpoints and `/mcp` are outside as well: their callers hold
    // no session, and those handlers never read the cookie (docs/mcp.md 4).
    // So is the 404 for a path below `/oauth/` or `/mcp/` that is no
    // route, which answers before the CSRF check does.
    Ok(routes::routes()
        .merge(oauth::cookie_routes(&app))
        .nest("/api/admin", admin)
        .layer(middleware::from_fn_with_state(app.clone(), csrf))
        .layer(middleware::from_fn(routes::server_only_strays))
        .merge(dav::routes())
        .merge(wkd::routes())
        .merge(oauth::public_routes())
        .merge(mcp::routes())
        .layer(middleware::from_fn_with_state(
            app.clone(),
            autoconfig::dispatch,
        ))
        .layer(middleware::from_fn(common_headers))
        .layer(middleware::from_fn(log_request))
        .with_state(app))
}

/// Paths whose query string is logged: what mail clients and Microsoft's
/// services ask of autodiscover, autoconfig and the well-known routes. Their
/// queries carry at most an email address, which is not a secret; other
/// queries may carry anything and are left out.
fn logs_query(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("/autodiscover/")
        || lower.starts_with("/.well-known/")
        || lower == "/mail/config-v1.1.xml"
}

/// One DEBUG line per request: method, path, status and time taken, with
/// the client's address and User-Agent. Enabled with
/// `RUST_LOG=info,rp_http=debug`.
async fn log_request(request: Request, next: Next) -> Response {
    if !tracing::enabled!(tracing::Level::DEBUG) {
        return next.run(request).await;
    }
    let started = std::time::Instant::now();
    let method = request.method().clone();
    let uri = request.uri();
    let path = match uri.query() {
        Some(query) if logs_query(uri.path()) => format!("{}?{query}", uri.path()),
        _ => uri.path().to_owned(),
    };
    let path: String = path.chars().take(1024).collect();
    let peer = request
        .extensions()
        .get::<Peer>()
        .map_or_else(|| "-".to_owned(), |Peer(peer)| peer.to_string());
    let agent: String = request
        .headers()
        .get(header::USER_AGENT)
        .map(|value| {
            String::from_utf8_lossy(value.as_bytes())
                .chars()
                .take(200)
                .collect()
        })
        .unwrap_or_default();
    let response = next.run(request).await;
    tracing::debug!(
        %peer,
        %method,
        path = ?path,
        status = response.status().as_u16(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        user_agent = ?agent,
        "http request"
    );
    response
}

/// Accepts connections until the listener fails. HTTP/1.1 and HTTP/2 are
/// both served; over TLS, ALPN picks (see `rp_net::load_tls_alpn`).
pub async fn serve(listener: TcpListener, mail: Mail, config: Config) -> anyhow::Result<()> {
    let router = router(mail, &config)?;
    if config.tls.is_none() {
        tracing::warn!(
            "!!! HTTP WITHOUT TLS: passwords and session cookies cross the network in clear. \
             allow_insecure_http is for local development only !!!"
        );
    }
    let tls = config.tls.map(|normal| match config.acme {
        Some(challenges) => HttpsAcceptor::with_challenges(normal, challenges),
        None => HttpsAcceptor::from(normal),
    });
    serve_router(listener, router, tls, config.max_connections).await
}

/// The admin console's built files under `/admin/`, with the headers and
/// CSP that [`serve`] gives them, and nothing else: what the first-run
/// setup wizard serves (docs/setup.md). Other paths say the webmail is not
/// installed.
pub fn admin_files(admin_root: Option<&std::path::Path>) -> anyhow::Result<Router> {
    let root = admin_root
        .map(|root| {
            std::fs::canonicalize(root)
                .with_context(|| format!("opening the admin console build {}", root.display()))
        })
        .transpose()?
        .map(Arc::new);
    Ok(Router::new()
        .fallback(move |method: Method, uri: axum::http::Uri| {
            let root = root.clone();
            async move {
                let roots = files::Roots {
                    web: None,
                    admin: root.as_deref().map(PathBuf::as_path),
                    mail: None,
                };
                files::serve(roots, &method, &uri).await
            }
        })
        .layer(middleware::from_fn(common_headers)))
}

/// Accepts connections for `router` until the listener fails, over TLS
/// when `tls` is given (answering TLS-ALPN-01 challenges when it holds
/// them). Dropping (or aborting) the future closes the listener and every
/// connection it accepted.
pub async fn serve_router(
    listener: TcpListener,
    router: Router,
    tls: Option<HttpsAcceptor>,
    max_connections: usize,
) -> anyhow::Result<()> {
    serve_connections(listener, router, tls, max_connections, false).await
}

/// As [`serve_router`], but HTTP/1.1 only: a client that speaks HTTP/2
/// (prior knowledge, or over TLS whatever ALPN said) gets no answer. For
/// internal listeners, where one connection must not carry hundreds of
/// concurrent requests (the AI node endpoint, docs/classify.md 1).
pub async fn serve_router_http1(
    listener: TcpListener,
    router: Router,
    tls: Option<HttpsAcceptor>,
    max_connections: usize,
) -> anyhow::Result<()> {
    serve_connections(listener, router, tls, max_connections, true).await
}

async fn serve_connections(
    listener: TcpListener,
    router: Router,
    tls: Option<HttpsAcceptor>,
    max_connections: usize,
    http1_only: bool,
) -> anyhow::Result<()> {
    let slots = Arc::new(Semaphore::new(max_connections));
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let (tcp, peer) = listener.accept().await.context("accepting HTTP")?;
        while connections.try_join_next().is_some() {}
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            drop(tcp);
            continue;
        };
        let (router, tls) = (router.clone(), tls.clone());
        connections.spawn(async move {
            let _permit = permit;
            let stream = match tls {
                None => Stream::Plain(tcp),
                Some(acceptor) => match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                    Ok(Ok(Accepted::Stream(tls))) => Stream::Tls(tls),
                    Ok(Ok(Accepted::Challenge)) => {
                        tracing::info!(%peer, "acme tls-alpn-01 challenge answered");
                        return;
                    }
                    Ok(Err(error)) => {
                        tracing::debug!(%peer, %error, "https handshake failed");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!(%peer, "https handshake timed out");
                        return;
                    }
                },
            };
            let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
                request.extensions_mut().insert(Peer(peer));
                router.clone().oneshot(request)
            });
            let result = if http1_only {
                hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(HEADER_TIMEOUT)
                    .serve_connection(TokioIo::new(stream), service)
                    .await
                    .map_err(|e| e.to_string())
            } else {
                let mut builder = auto::Builder::new(TokioExecutor::new());
                builder
                    .http1()
                    .timer(TokioTimer::new())
                    .header_read_timeout(HEADER_TIMEOUT);
                builder.http2().timer(TokioTimer::new());
                builder
                    .serve_connection(TokioIo::new(stream), service)
                    .await
                    .map_err(|e| e.to_string())
            };
            if let Err(error) = result {
                tracing::debug!(%peer, %error, "http connection ended with error");
            }
        });
    }
}

/// Deletes expired sessions every `every`. Every node may run this: the
/// delete is idempotent.
pub async fn expire_sessions(mail: Mail, config: Config, every: Duration) -> anyhow::Result<()> {
    let mut tick = tokio::time::interval(every);
    loop {
        tick.tick().await;
        match mail.purge_web_sessions(config.session_idle).await {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "expired web sessions deleted"),
            Err(error) => tracing::warn!(%error, "could not delete expired web sessions"),
        }
    }
}

/// Deletes the grants that have ended, with their authorization codes and
/// tokens, and abandoned clients (docs/mcp.md 4.7), every `every`. Any node
/// may run it. Does nothing while MCP is off.
pub async fn expire_oauth(mail: Mail, config: Config, every: Duration) -> anyhow::Result<()> {
    let Some(mcp) = &config.mcp else {
        return std::future::pending().await;
    };
    let issuer = parse_public_url(&mcp.public_url, config.allow_insecure_http)
        .map_err(|why| anyhow::anyhow!("[mcp] public_url {:?}: {why}", mcp.public_url))?;
    let server = oauth::auth_server(&issuer, mcp, config.session_idle);
    let mut tick = tokio::time::interval(every);
    loop {
        tick.tick().await;
        match mail.oauth_purge(&server).await {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "ended oauth grants and unused clients deleted"),
            Err(error) => tracing::warn!(%error, "could not delete ended oauth grants"),
        }
    }
}

/// Deletes uploads that expired without an email built from them, and the
/// marks of sends that never ended them (docs/mcp.md 5.3), every `every`.
/// Like session cleanup, any node may run it.
pub async fn expire_uploads(mail: Mail, every: Duration) -> anyhow::Result<()> {
    let mut tick = tokio::time::interval(every);
    loop {
        tick.tick().await;
        match mail.purge_uploads().await {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "expired uploads deleted"),
            Err(error) => tracing::warn!(%error, "could not delete expired uploads"),
        }
        match mail.purge_sending_marks().await {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "marks of sends that never ended deleted"),
            Err(error) => tracing::warn!(%error, "could not delete the marks of old sends"),
        }
    }
}

/// Hands the admin API the signed-in account, if any. The API itself
/// answers 401 without one, so its error documents stay in one place.
async fn admin_session(State(app): State<App>, mut request: Request, next: Next) -> Response {
    if let Some(token) = app.session_token(request.headers()) {
        match app.mail.web_session(&token, app.inner.session_idle).await {
            Ok(Some(account)) => {
                request.extensions_mut().insert(rp_admin_api::Caller {
                    account,
                    session_token: token,
                });
            }
            Ok(None) => {}
            Err(error) => return Problem::server_error(error).into_response(),
        }
    }
    next.run(request).await
}

/// CSRF defence for every state-changing request: a custom header, which a
/// cross-site form cannot send and a cross-site script cannot send without
/// a CORS preflight we never approve, and a matching `Origin` when present.
async fn csrf(State(app): State<App>, request: Request, next: Next) -> Response {
    let safe = matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    if !safe {
        let headers = request.headers();
        if headers.get(CSRF_HEADER).map(HeaderValue::as_bytes) != Some(b"1") {
            return Problem::missing_csrf_header().into_response();
        }
        if !origin_matches(headers, request.uri(), app.inner.secure) {
            return Problem::bad_origin().into_response();
        }
    }
    next.run(request).await
}

/// Our own origin is the scheme we serve plus the host the browser asked
/// for. A cross-site page cannot choose that `Host`, so comparing against it
/// needs no configured public name.
fn origin_matches(headers: &HeaderMap, uri: &axum::http::Uri, secure: bool) -> bool {
    let Some(origin) = headers.get(header::ORIGIN) else {
        return true;
    };
    let Ok(origin) = origin.to_str() else {
        return false;
    };
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .or_else(|| uri.authority().map(|a| a.as_str()));
    let Some(host) = host else {
        return false;
    };
    let scheme = if secure { "https" } else { "http" };
    normalize_origin(origin) == normalize_origin(&format!("{scheme}://{host}"))
}

fn normalize_origin(origin: &str) -> String {
    let origin = origin.trim().to_ascii_lowercase();
    for default in ["https://", "http://"] {
        let port = if default == "https://" { ":443" } else { ":80" };
        if origin.starts_with(default)
            && let Some(stripped) = origin.strip_suffix(port)
        {
            return stripped.to_owned();
        }
    }
    origin
}

/// Headers every response carries. API answers are personal, so no cache
/// may keep them; nor an answer of an OAuth or MCP path, whether it holds
/// a token or says that MCP is off (`routes::oauth_or_mcp`). A handler
/// that names a lifetime keeps it: only the OAuth metadata documents do.
/// Nothing here belongs in a search index: a crawler that ignores
/// `/robots.txt` still gets `noindex`.
async fn common_headers(request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let personal =
        path.starts_with("/api/") || path.starts_with("/jmap/") || routes::oauth_or_mcp(path);
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    let fixed: [(HeaderName, &'static str); 4] = [
        (HeaderName::from_static("x-robots-tag"), "noindex, nofollow"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"),
    ];
    for (name, value) in fixed {
        headers.insert(name, HeaderValue::from_static(value));
    }
    if personal && !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}
