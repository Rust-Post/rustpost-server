//! The HTTP side of the OAuth authorization server (docs/mcp.md 4 and 6).
//!
//! Two groups of endpoints with opposite rules, kept apart on purpose:
//!
//! - The **public** ones (metadata, registration, token, revocation) are
//!   merged outside the CSRF layer, answer any origin, and never read the
//!   session cookie: a request carries its own code, secret or token or it
//!   gets nothing.
//! - The **cookie** ones under `/api/oauth/` are inside the CSRF layer and
//!   know the user only by the web session. A bearer token means nothing
//!   to them.
//!
//! What a request may do is decided in `rp_mail::oauth`; this module reads
//! and writes the wire formats.

use crate::problem::Problem;
use crate::routes::{Authed, BodyError, read_json};
use crate::{App, Mcp, Peer};
use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{any, delete, get, post};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use percent_encoding::percent_decode_str;
use rp_crypto::fetch::{FetchError, Fetcher, HickoryResolve};
use rp_mail::oauth::{
    AuthServer, AuthorizeError, Checked, ClientAuth, ClientDocuments, Decision, DocumentError,
    OauthClient, OauthGrant, Params, RegisterError, TokenError, Tokens,
};
use rp_mail::{MemoryRateLimiter, RateLimiter};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Registrations are a handful of short fields (docs/mcp.md 4.2).
const MAX_REGISTRATION_BODY: usize = 16 * 1024;
/// A token request is a code or a token and a few names.
const MAX_FORM_BODY: usize = 16 * 1024;
/// The consent page sends its own query string back.
const MAX_CONSENT_BODY: usize = 16 * 1024;

/// The request headers a browser-based client may send across origins.
const ALLOWED_HEADERS: &str =
    "Authorization, Content-Type, MCP-Protocol-Version, Mcp-Method, Mcp-Name, Mcp-Session-Id";

/// How long a failed fetch of a client document stands in for a new one.
const FAILED_FETCH_SECS: i64 = 60;
/// Failed fetches remembered at once.
const MAX_FAILED_FETCHES: usize = 1_000;

/// Everything the endpoints need when MCP is on.
pub(crate) struct McpState {
    pub server: AuthServer,
    documents: Arc<dyn ClientDocuments>,
    /// Client document fetches, per account.
    fetches: MemoryRateLimiter,
    /// Fetches that failed, by client id URL, with the time until which
    /// the failure stands in for a new fetch.
    failed_fetches: Mutex<HashMap<String, (i64, String)>>,
    /// Registrations, per client network.
    registrations: MemoryRateLimiter,
    /// Registrations, on this node: what bounds an attacker with many
    /// networks.
    node_registrations: MemoryRateLimiter,
    /// Token and revocation requests, per client network.
    token_requests: MemoryRateLimiter,
    /// Requests to `/mcp`, per grant.
    pub requests: MemoryRateLimiter,
}

impl McpState {
    pub(crate) fn new(mcp: &Mcp, allow_http: bool, session_idle: Duration) -> anyhow::Result<Self> {
        let issuer = parse_public_url(&mcp.public_url, allow_http)
            .map_err(|why| anyhow::anyhow!("[mcp] public_url {:?}: {why}", mcp.public_url))?;
        let documents = match &mcp.documents {
            Some(documents) => documents.clone(),
            None => Arc::new(HttpsClientDocuments::system(mcp.own_addresses.clone())?),
        };
        let hour = Duration::from_secs(3600);
        let minute = Duration::from_secs(60);
        Ok(Self {
            server: auth_server(&issuer, mcp, session_idle),
            documents,
            fetches: MemoryRateLimiter::new(mcp.document_fetches_per_minute, minute),
            failed_fetches: Mutex::new(HashMap::new()),
            registrations: MemoryRateLimiter::new(mcp.registrations_per_hour, hour),
            node_registrations: MemoryRateLimiter::new(mcp.node_registrations_per_hour, hour),
            token_requests: MemoryRateLimiter::new(mcp.token_requests_per_minute, minute),
            requests: MemoryRateLimiter::new(mcp.requests_per_minute, minute),
        })
    }

    /// The failure of a recent fetch of `url`, if one still stands.
    fn failed_fetch(&self, url: &str, now: i64) -> Option<String> {
        let failed = self.failed_fetches.lock().ok()?;
        failed
            .get(url)
            .filter(|(until, _)| *until > now)
            .map(|(_, error)| error.clone())
    }

    /// Lets the failure stand for [`FAILED_FETCH_SECS`], so that checking
    /// the same client again does not fetch again. Bounded: what expired
    /// goes first, and then everything.
    fn remember_failed_fetch(&self, url: &str, now: i64, error: &str) {
        let Ok(mut failed) = self.failed_fetches.lock() else {
            return;
        };
        if failed.len() >= MAX_FAILED_FETCHES {
            failed.retain(|_, (until, _)| *until > now);
        }
        if failed.len() >= MAX_FAILED_FETCHES {
            failed.clear();
        }
        let until = now.saturating_add(FAILED_FETCH_SECS);
        failed.insert(url.to_owned(), (until, error.to_owned()));
    }

    /// Where the protected resource's metadata lives, for `WWW-Authenticate`.
    pub(crate) fn resource_metadata(&self) -> String {
        format!(
            "{}/.well-known/oauth-protected-resource/mcp",
            self.server.issuer
        )
    }
}

/// The authorization server `[mcp]` describes, with the scope catalogue of
/// `rp-mcp`. `session_idle` is the web sessions' idle timeout, which an
/// approving session must still be within when its grant is made.
pub(crate) fn auth_server(issuer: &str, mcp: &Mcp, session_idle: Duration) -> AuthServer {
    let scopes: Vec<&str> = rp_mcp::SCOPES.iter().map(|scope| scope.name).collect();
    let server =
        AuthServer::new(issuer, &scopes, rp_mcp::DEFAULT_SCOPE).with_session_idle(session_idle);
    match &mcp.clock {
        Some(clock) => server.with_clock(clock.clone()),
        None => server,
    }
}

/// Checks that `url` is an origin (scheme, host, optional port, nothing
/// else) and returns it in lowercase. The issuer and every metadata URL
/// are built from it, so it must be exactly what clients will compare
/// with.
pub fn parse_public_url(url: &str, allow_http: bool) -> Result<String, String> {
    origin_host(url, allow_http).map(|_| url.to_ascii_lowercase())
}

/// The host of a public URL that [`parse_public_url`] accepts, lowercase,
/// without its port or an IPv6 address's brackets: the name to resolve
/// for the addresses the server is reached at.
pub fn public_url_host(url: &str) -> Option<String> {
    origin_host(url, true).ok()
}

/// The host of `url` if it is an origin, as [`parse_public_url`] explains.
fn origin_host(url: &str, allow_http: bool) -> Result<String, String> {
    let lower = url.to_ascii_lowercase();
    let rest = match (
        lower.strip_prefix("https://"),
        lower.strip_prefix("http://"),
    ) {
        (Some(rest), _) => rest,
        (None, Some(rest)) if allow_http => rest,
        (None, Some(_)) => return Err("must be https (http needs allow_insecure_http)".into()),
        (None, None) => return Err("must start with https://".into()),
    };
    if rest.contains(['/', '?', '#']) {
        return Err("must be an origin, without a path, query or trailing slash".into());
    }
    // `port` is what follows the host's colon, if there is one.
    let (host, port) = match rest.strip_prefix('[') {
        Some(inner) => {
            let (address, after) = inner.split_once(']').ok_or("malformed IPv6 host")?;
            if address.parse::<std::net::Ipv6Addr>().is_err() {
                return Err("malformed IPv6 host".into());
            }
            match after.strip_prefix(':') {
                Some(port) => (address, Some(port)),
                None if after.is_empty() => (address, None),
                None => return Err("malformed port".into()),
            }
        }
        None => match rest.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (rest, None),
        },
    };
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.:".contains(&b));
    if !host_ok {
        return Err("malformed host".into());
    }
    if port.is_some_and(|port| !port.parse::<u16>().is_ok_and(|port| port > 0)) {
        return Err("malformed port".into());
    }
    Ok(host.to_owned())
}

/// Client ID Metadata Documents over the SSRF-safe fetcher of `rp-crypto`
/// (docs/mcp.md 4.2): HTTPS only, addresses checked and pinned, no
/// redirects, 64 KiB, its own User-Agent.
pub struct HttpsClientDocuments(Fetcher);

impl HttpsClientDocuments {
    /// With `fetcher`'s resolver, roots and address rules.
    pub fn new(fetcher: Fetcher) -> Self {
        Self(fetcher.with_user_agent(rp_mail::oauth::CLIENT_DOCUMENT_USER_AGENT))
    }

    /// With the system's resolver and the built-in web roots. Loopback,
    /// private and reserved addresses are never fetched from, nor is this
    /// server itself (`own_addresses`).
    pub fn system(own_addresses: Vec<std::net::IpAddr>) -> anyhow::Result<Self> {
        let resolver = Arc::new(HickoryResolve::system()?);
        let fetcher = Fetcher::new(resolver, &[], false)?.with_own_addresses(own_addresses);
        Ok(Self::new(fetcher))
    }
}

#[async_trait]
impl ClientDocuments for HttpsClientDocuments {
    async fn fetch(&self, url: &str) -> Result<Vec<u8>, DocumentError> {
        let request = rp_crypto::fetch::Request {
            url: url.to_owned(),
            post: None,
            accept: "application/json",
            max_size: rp_mail::oauth::MAX_CLIENT_DOCUMENT,
            https_only: true,
            follow_redirects: false,
        };
        let failed = |why: String| DocumentError::Failed(why);
        let response = self.0.fetch(&request).await.map_err(|error| match error {
            // The fetcher's allowance per host, shared by every account.
            FetchError::RateLimited => DocumentError::Busy,
            other => failed(other.to_string()),
        })?;
        if response.status != 200 {
            return Err(failed(format!("HTTP status {}", response.status)));
        }
        let media_type = response
            .content_type
            .as_deref()
            .and_then(|value| value.split(';').next())
            .map(|value| value.trim().to_ascii_lowercase());
        if media_type.as_deref() != Some("application/json") {
            return Err(failed("the document is not application/json".into()));
        }
        Ok(response.body)
    }
}

/// The fetcher as one account may use it: a signed-in user can make the
/// server fetch a URL of their choosing, so each gets a small allowance.
struct AccountDocuments {
    app: App,
    account: String,
}

#[async_trait]
impl ClientDocuments for AccountDocuments {
    async fn fetch(&self, url: &str) -> Result<Vec<u8>, DocumentError> {
        let Some(mcp) = self.app.inner.mcp.as_ref() else {
            return Err(DocumentError::Failed("MCP is off".into()));
        };
        if let Some(error) = mcp.failed_fetch(url, mcp.server.now()) {
            return Err(DocumentError::Failed(error));
        }
        if !mcp.fetches.try_acquire(&self.account, 1) {
            return Err(DocumentError::RateLimited);
        }
        let fetched = mcp.documents.fetch(url).await;
        if let Err(DocumentError::Failed(error)) = &fetched {
            // The failure stands from when it is known, which is now: a
            // host that took its time to fail has not used that time up.
            mcp.remember_failed_fetch(url, mcp.server.now(), error);
        }
        fetched
    }
}

// ---------------------------------------------------------------------
// Public endpoints.

pub(crate) fn public_routes() -> Router<App> {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            any(resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            any(resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            any(server_metadata),
        )
        .route("/oauth/register", any(register))
        .route("/oauth/token", any(token))
        .route("/oauth/revoke", any(revoke))
}

/// Any origin may read the answer, and nothing else: no credentials are
/// allowed, so a browser never attaches the cookie for a cross-origin page.
pub(crate) fn cors(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("WWW-Authenticate"),
    );
    response
}

fn no_store(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

fn preflight(allowed: &Method) -> Response {
    let methods = format!("{allowed}, OPTIONS");
    let mut response = StatusCode::NO_CONTENT.into_response();
    let headers = response.headers_mut();
    if let Ok(methods) = HeaderValue::from_str(&methods) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_METHODS, methods);
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(ALLOWED_HEADERS),
    );
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("86400"),
    );
    cors(response)
}

fn method_not_allowed(allowed: &Method) -> Response {
    let mut response = StatusCode::METHOD_NOT_ALLOWED.into_response();
    if let Ok(allow) = HeaderValue::from_str(allowed.as_str()) {
        response.headers_mut().insert(header::ALLOW, allow);
    }
    cors(response)
}

/// What every public endpoint settles first: 404 while MCP is off, the
/// preflight, and the one method it takes. That 404 is bare, with no body:
/// these endpoints are not the webmail's API and never send its problem
/// documents (docs/mcp.md 3). None of the three names a cache lifetime, so
/// each leaves with `Cache-Control: no-store` (`common_headers`): a cached
/// 404 would hide the endpoint after MCP is turned on.
pub(crate) fn admit<'a>(
    app: &'a App,
    method: &Method,
    allowed: Method,
) -> Result<&'a McpState, Box<Response>> {
    let Some(mcp) = app.inner.mcp.as_ref() else {
        return Err(Box::new(StatusCode::NOT_FOUND.into_response()));
    };
    if method == Method::OPTIONS {
        return Err(Box::new(preflight(&allowed)));
    }
    if *method != allowed {
        return Err(Box::new(method_not_allowed(&allowed)));
    }
    Ok(mcp)
}

fn metadata(document: Value) -> Response {
    let mut response = Json(document).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("max-age=3600"),
    );
    cors(response)
}

/// RFC 9728. Built from the configured public URL, never from `Host`.
async fn resource_metadata(State(app): State<App>, method: Method) -> Response {
    let mcp = match admit(&app, &method, Method::GET) {
        Ok(mcp) => mcp,
        Err(response) => return *response,
    };
    let server = &mcp.server;
    metadata(json!({
        "resource": server.resource,
        "authorization_servers": [server.issuer],
        "scopes_supported": server.scopes,
        "bearer_methods_supported": ["header"],
        "resource_name": "RustPost",
    }))
}

/// RFC 8414.
async fn server_metadata(State(app): State<App>, method: Method) -> Response {
    let mcp = match admit(&app, &method, Method::GET) {
        Ok(mcp) => mcp,
        Err(response) => return *response,
    };
    let server = &mcp.server;
    let issuer = &server.issuer;
    let auth_methods = ["none", "client_secret_post", "client_secret_basic"];
    metadata(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "registration_endpoint": format!("{issuer}/oauth/register"),
        "revocation_endpoint": format!("{issuer}/oauth/revoke"),
        "scopes_supported": server.scopes,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": auth_methods,
        "revocation_endpoint_auth_methods_supported": auth_methods,
        "authorization_response_iss_parameter_supported": true,
        "client_id_metadata_document_supported": true,
    }))
}

/// An OAuth error document (RFC 6749 5.2, RFC 7591 3.2.2).
fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    let body = json!({"error": error, "error_description": description});
    cors(no_store((status, Json(body)).into_response()))
}

fn server_error(error: impl std::fmt::Display) -> Response {
    tracing::error!(%error, "oauth request failed");
    oauth_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "server_error",
        "Internal server error",
    )
}

fn too_many(retry_after: &'static str) -> Response {
    let mut response = oauth_error(
        StatusCode::TOO_MANY_REQUESTS,
        "temporarily_unavailable",
        "Too many requests",
    );
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static(retry_after));
    response
}

/// Whether the client's network still has allowance in `limiter`.
fn network_allowed(limiter: &MemoryRateLimiter, request: &Request) -> bool {
    match request.extensions().get::<Peer>() {
        Some(Peer(peer)) => {
            limiter.try_acquire(&rp_net::access::network_of(peer.ip()).to_string(), 1)
        }
        None => true,
    }
}

fn media_type(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(|value| value.trim().to_ascii_lowercase())
}

/// The body, unless it is longer than `limit`.
async fn body_within(headers: &HeaderMap, body: Body, limit: usize) -> Option<Vec<u8>> {
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if declared.is_some_and(|length| length > limit as u64) {
        return None;
    }
    to_bytes(body, limit).await.ok().map(|bytes| bytes.to_vec())
}

fn too_large() -> Response {
    oauth_error(
        StatusCode::PAYLOAD_TOO_LARGE,
        "invalid_request",
        "The request body is too large",
    )
}

/// What a registration answers: the stored metadata (RFC 7591 3.2.1).
fn registration(client: &OauthClient, secret: Option<&str>, scope: Option<&str>) -> Value {
    let mut body = json!({
        "client_id": client.id,
        "client_id_issued_at": client.created_at,
        "client_name": client.name,
        "redirect_uris": client.redirect_uris,
        "token_endpoint_auth_method": client.auth_method,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    });
    if let Some(uri) = &client.uri {
        body["client_uri"] = json!(uri);
    }
    if let Some(scope) = scope {
        body["scope"] = json!(scope);
    }
    if let Some(secret) = secret {
        body["client_secret"] = json!(secret);
        body["client_secret_expires_at"] = json!(0);
    }
    body
}

/// RFC 7591. Open to anyone, so bounded per client network.
async fn register(State(app): State<App>, request: Request) -> Response {
    let mcp = match admit(&app, request.method(), Method::POST) {
        Ok(mcp) => mcp,
        Err(response) => return *response,
    };
    let bad = |description: &str| {
        oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            description,
        )
    };
    if media_type(request.headers()).as_deref() != Some("application/json") {
        return bad("Expected an application/json body");
    }
    if !network_allowed(&mcp.registrations, &request) {
        return too_many("180");
    }
    // After the network's own limit, so that one network cannot use the
    // node's allowance up with requests that are refused anyway.
    if !mcp.node_registrations.try_acquire("node", 1) {
        return too_many("60");
    }
    let (parts, body) = request.into_parts();
    let Some(bytes) = body_within(&parts.headers, body, MAX_REGISTRATION_BODY).await else {
        return too_large();
    };
    let Ok(metadata) = serde_json::from_slice::<Value>(&bytes) else {
        return bad("The body is not JSON");
    };
    match app.mail.oauth_register(&mcp.server, &metadata).await {
        Ok(registered) => {
            let body = registration(
                &registered.client,
                registered.secret.as_deref(),
                registered.scope.as_deref(),
            );
            cors(no_store((StatusCode::CREATED, Json(body)).into_response()))
        }
        Err(RegisterError::InvalidRedirectUri(why)) => {
            oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", why)
        }
        Err(RegisterError::InvalidMetadata(why)) => bad(why),
        Err(RegisterError::Failed(error)) => server_error(error),
    }
}

/// An `application/x-www-form-urlencoded` body as a map. `None` if it is
/// not text or names a parameter twice (RFC 6749 3.2).
fn parse_form(body: &[u8]) -> Option<HashMap<String, String>> {
    let text = std::str::from_utf8(body).ok()?;
    let decode = |part: &str| {
        let spaced = part.replace('+', " ");
        percent_decode_str(&spaced)
            .decode_utf8()
            .ok()
            .map(|value| value.into_owned())
    };
    let mut form = HashMap::new();
    for pair in text.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if form.insert(decode(name)?, decode(value)?).is_some() {
            return None;
        }
    }
    Some(form)
}

/// The client id and secret of `Authorization: Basic` (RFC 6749 2.3.1:
/// both form-encoded before the base64). `Ok(None)` without such a header.
fn basic_credentials(headers: &HeaderMap) -> Result<Option<(String, String)>, ()> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let value = value.to_str().map_err(|_| ())?;
    let Some((scheme, encoded)) = value.split_once(' ') else {
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return Ok(None);
    }
    if values.next().is_some() {
        return Err(());
    }
    let decoded = STANDARD.decode(encoded.trim()).map_err(|_| ())?;
    let decoded = String::from_utf8(decoded).map_err(|_| ())?;
    let (id, secret) = decoded.split_once(':').ok_or(())?;
    let decode = |part: &str| {
        let spaced = part.replace('+', " ");
        percent_decode_str(&spaced)
            .decode_utf8()
            .map(|value| value.into_owned())
            .map_err(|_| ())
    };
    Ok(Some((decode(id)?, decode(secret)?)))
}

fn invalid_client(basic: bool) -> Response {
    let mut response = oauth_error(
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "Client authentication failed",
    );
    if basic {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"oauth\""),
        );
    }
    response
}

fn invalid_request(description: &str) -> Response {
    oauth_error(StatusCode::BAD_REQUEST, "invalid_request", description)
}

/// The form of a token or revocation request and the client that sent it,
/// authenticated the way it registered (docs/mcp.md 4.5).
/// A refusal, boxed: a response is large next to what a check returns.
fn refuse<T>(response: Response) -> Result<T, Box<Response>> {
    Err(Box::new(response))
}

async fn client_request(
    app: &App,
    mcp: &McpState,
    request: Request,
) -> Result<(HashMap<String, String>, OauthClient), Box<Response>> {
    if media_type(request.headers()).as_deref() != Some("application/x-www-form-urlencoded") {
        return refuse(invalid_request(
            "Expected an application/x-www-form-urlencoded body",
        ));
    }
    if !network_allowed(&mcp.token_requests, &request) {
        return refuse(too_many("1"));
    }
    let (parts, body) = request.into_parts();
    let Some(bytes) = body_within(&parts.headers, body, MAX_FORM_BODY).await else {
        return refuse(too_large());
    };
    let Some(form) = parse_form(&bytes) else {
        return refuse(invalid_request(
            "The body is not a form, or names a parameter twice",
        ));
    };
    let Ok(basic) = basic_credentials(&parts.headers) else {
        return refuse(invalid_client(true));
    };
    let posted = form.get("client_secret");
    let (id, auth) = match (&basic, posted) {
        (Some(_), Some(_)) => {
            return refuse(invalid_request("Two kinds of client authentication"));
        }
        (Some((id, secret)), None) => {
            if form.get("client_id").is_some_and(|other| other != id) {
                return refuse(invalid_request(
                    "client_id differs from the Authorization header",
                ));
            }
            (id.as_str(), ClientAuth::Basic(secret))
        }
        (None, Some(secret)) => match form.get("client_id") {
            Some(id) => (id.as_str(), ClientAuth::Post(secret)),
            None => return refuse(invalid_client(false)),
        },
        (None, None) => match form.get("client_id") {
            Some(id) => (id.as_str(), ClientAuth::None),
            None => return refuse(invalid_client(false)),
        },
    };
    match app.mail.oauth_authenticate(id, auth).await {
        Ok(Some(client)) => Ok((form, client)),
        Ok(None) => refuse(invalid_client(basic.is_some())),
        Err(error) => refuse(server_error(error)),
    }
}

fn token_response(tokens: Tokens) -> Response {
    let body = json!({
        "access_token": tokens.access_token,
        "token_type": "Bearer",
        "expires_in": tokens.expires_in,
        "refresh_token": tokens.refresh_token,
        "scope": tokens.scope,
    });
    cors(no_store(Json(body).into_response()))
}

fn token_error(error: TokenError) -> Response {
    let (code, description) = match error {
        TokenError::InvalidGrant => (
            "invalid_grant",
            "The code or refresh token is invalid, expired, used or not this client's",
        ),
        TokenError::InvalidScope => ("invalid_scope", "scope exceeds what was granted"),
        TokenError::InvalidTarget => ("invalid_target", "resource is not the one the grant is for"),
        TokenError::Failed(error) => return server_error(error),
    };
    oauth_error(StatusCode::BAD_REQUEST, code, description)
}

/// RFC 6749 3.2, with PKCE and rotation (docs/mcp.md 4.5).
async fn token(State(app): State<App>, request: Request) -> Response {
    let mcp = match admit(&app, request.method(), Method::POST) {
        Ok(mcp) => mcp,
        Err(response) => return *response,
    };
    let (form, client) = match client_request(&app, mcp, request).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let field = |name: &str| form.get(name).map(String::as_str);
    let result = match field("grant_type") {
        Some("authorization_code") => {
            let (Some(code), Some(verifier), Some(redirect_uri)) =
                (field("code"), field("code_verifier"), field("redirect_uri"))
            else {
                return invalid_request("code, code_verifier and redirect_uri are required");
            };
            let resource = field("resource");
            app.mail
                .oauth_redeem(&mcp.server, &client, code, verifier, redirect_uri, resource)
                .await
        }
        Some("refresh_token") => {
            let Some(refresh_token) = field("refresh_token") else {
                return invalid_request("refresh_token is required");
            };
            let (scope, resource) = (field("scope"), field("resource"));
            app.mail
                .oauth_refresh(&mcp.server, &client, refresh_token, scope, resource)
                .await
        }
        Some(_) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                "grant_type must be authorization_code or refresh_token",
            );
        }
        None => return invalid_request("grant_type is required"),
    };
    match result {
        Ok(tokens) => token_response(tokens),
        Err(error) => token_error(error),
    }
}

/// RFC 7009: 200 whether or not the token was known.
async fn revoke(State(app): State<App>, request: Request) -> Response {
    let mcp = match admit(&app, request.method(), Method::POST) {
        Ok(mcp) => mcp,
        Err(response) => return *response,
    };
    let (form, client) = match client_request(&app, mcp, request).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let Some(token) = form.get("token") else {
        return invalid_request("token is required");
    };
    match app.mail.oauth_revoke(&client, token).await {
        Ok(()) => cors(no_store(StatusCode::OK.into_response())),
        Err(error) => server_error(error),
    }
}

// ---------------------------------------------------------------------
// Cookie endpoints (docs/mcp.md 6).

/// The consent page: the one cookie route below `/oauth/`.
pub(crate) const AUTHORIZE_PAGE: &str = "/oauth/authorize";

pub(crate) fn cookie_routes(app: &App) -> Router<App> {
    Router::new()
        .route(AUTHORIZE_PAGE, get(authorize_page))
        .route("/api/oauth/authorize/check", post(check))
        .route("/api/oauth/authorize/decide", post(decide))
        .route("/api/oauth/grants", get(grants))
        .route("/api/oauth/grants/{id}", delete(delete_grant))
        .route("/api/oauth/notes", delete(delete_notes))
        .layer(axum::middleware::from_fn_with_state(app.clone(), mcp_on))
}

/// While MCP is off the cookie endpoints do not exist: 404 to every
/// request the CSRF layer lets through, whatever its method and signed in
/// or not, and `no-store` like every answer of these paths, the consent
/// page's included (`common_headers`). A layer around the routes rather than an extractor, so that it
/// answers before the method check (405 with `Allow`) and before `Authed`
/// (401), either of which would tell the caller the route is there.
async fn mcp_on(
    State(app): State<App>,
    request: Request,
    next: axum::middleware::Next,
) -> Response {
    match enabled(&app) {
        Ok(_) => next.run(request).await,
        Err(problem) => problem.into_response(),
    }
}

/// `/oauth/authorize` is the webmail's consent page: `index.html`, like any
/// other webmail path, but only while MCP is on, and only at exactly this
/// path (`routes::server_only_strays` answers 404 for any other below
/// `/oauth/`).
async fn authorize_page(State(app): State<App>, method: Method, uri: axum::http::Uri) -> Response {
    crate::routes::webmail(&app, &method, &uri).await
}

fn enabled(app: &App) -> Result<&McpState, Problem> {
    app.inner.mcp.as_ref().ok_or_else(Problem::not_found)
}

fn authorize_problem(error: AuthorizeError) -> Response {
    let bad = |code, title| Problem::new(StatusCode::BAD_REQUEST, code, title).into_response();
    match error {
        AuthorizeError::InvalidClient => bad("oauth.invalid_client", "Unknown client"),
        AuthorizeError::InvalidRedirectUri => bad(
            "oauth.invalid_redirect_uri",
            "The redirect URI is not one of the client's",
        ),
        // One title for both causes (docs/mcp.md 6.2): a document that
        // could not be fetched, and a stored client that changed in every
        // round of a decision.
        AuthorizeError::ClientUnreachable => bad(
            "oauth.client_unreachable",
            "The client's metadata could not be fetched or kept changing",
        ),
        AuthorizeError::InvalidScopes => {
            Problem::invalid("Approve some of the requested scopes").into_response()
        }
        AuthorizeError::RateLimited => {
            let mut response = Problem::new(
                StatusCode::TOO_MANY_REQUESTS,
                "auth.rate_limited",
                "Too many client lookups",
            )
            .into_response();
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
            response
        }
        AuthorizeError::SignedOut => Problem::auth_required().into_response(),
        AuthorizeError::Failed(error) => Problem::server_error(error).into_response(),
    }
}

/// The JSON body of a consent request and the authorization request in it:
/// the page's query parameters, as strings.
async fn consent_body(headers: &HeaderMap, body: Body) -> Result<(Value, Params), Problem> {
    let value = read_json(headers, body, MAX_CONSENT_BODY)
        .await
        .map_err(|error| match error {
            BodyError::NotJson => Problem::invalid("Expected a JSON body"),
            BodyError::TooLarge => Problem::too_large(),
        })?;
    let invalid = || Problem::invalid("Expected request, an object of strings");
    let request = value.get("request").and_then(Value::as_object);
    let mut params = Params::new();
    for (name, value) in request.ok_or_else(invalid)? {
        let value = value.as_str().ok_or_else(invalid)?;
        params.insert(name.clone(), value.to_owned());
    }
    Ok((value, params))
}

fn documents_for(app: &App, authed: &Authed) -> AccountDocuments {
    AccountDocuments {
        app: app.clone(),
        account: authed.account.id.to_string(),
    }
}

/// The account the page acted for is not the session's any more.
fn account_changed() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "oauth.account_changed",
        "The signed-in account changed",
    )
}

async fn check(
    State(app): State<App>,
    authed: Authed,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Problem> {
    let mcp = enabled(&app)?;
    let (_, params) = consent_body(&headers, body).await?;
    let documents = documents_for(&app, &authed);
    let consent = match app.mail.oauth_check(&mcp.server, &documents, &params).await {
        Ok(Checked::Consent(consent)) => consent,
        Ok(Checked::Redirect(redirect)) => {
            return Ok(Json(json!({"redirect": redirect})).into_response());
        }
        Err(error) => return Ok(authorize_problem(error)),
    };
    let (redirect_host, loopback) = rp_mail::oauth::redirect_target(&consent.redirect_uri);
    Ok(Json(json!({
        "client": {
            "id": consent.client.id,
            "name": consent.client.name,
            "uri": consent.client.uri,
            "kind": consent.client.kind,
            "redirectHost": redirect_host,
            "loopback": loopback,
        },
        "scopes": consent.scopes,
        "resource": consent.resource,
    }))
    .into_response())
}

async fn decide(
    State(app): State<App>,
    authed: Authed,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Problem> {
    let mcp = enabled(&app)?;
    let (value, params) = consent_body(&headers, body).await?;
    // The page showed the account it signed in as, and another tab may
    // have replaced the shared cookie since: the decision is the account's
    // the user reviewed, or nobody's.
    let reviewed = value
        .get("accountId")
        .and_then(Value::as_str)
        .ok_or_else(|| Problem::invalid("Expected accountId, a string"))?;
    if reviewed != authed.account.id.to_string() {
        return Err(account_changed());
    }
    let decision = match value.get("approve").and_then(Value::as_bool) {
        Some(false) => Decision::Deny,
        Some(true) => {
            let scopes = match value.get("scopes") {
                None | Some(Value::Null) => Some(Vec::new()),
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|item| item.as_str().map(str::to_owned))
                    .collect(),
                Some(_) => None,
            };
            Decision::Approve(scopes.ok_or_else(|| Problem::invalid("Expected scopes, a list"))?)
        }
        None => return Err(Problem::invalid("Expected approve, true or false")),
    };
    let documents = documents_for(&app, &authed);
    let decided = app
        .mail
        .oauth_decide(
            &mcp.server,
            &documents,
            &authed.account,
            &authed.session_token,
            &params,
            decision,
        )
        .await;
    Ok(match decided {
        Ok(redirect) => Json(json!({"redirect": redirect})).into_response(),
        Err(error) => authorize_problem(error),
    })
}

/// `notes`: how many notes of the grant's client are in the notes folder,
/// which removing it with `removeNotes=true` takes out (docs/virtual-folders.md
/// 7).
fn grant_json(grant: &OauthGrant, notes: u64) -> Value {
    let scopes: Vec<&str> = grant.scope.split(' ').filter(|s| !s.is_empty()).collect();
    json!({
        "id": grant.id,
        "client": {
            "id": grant.client_id,
            "name": grant.client_name,
            "uri": grant.client_uri,
            "kind": grant.client_kind,
        },
        "scopes": scopes,
        "createdAt": grant.created_at,
        "lastUsedAt": grant.last_used_at,
        "notes": notes,
    })
}

/// The caller's connected apps, with the account they belong to: the
/// cookie is shared by every tab, so the page checks the list against the
/// account it shows.
async fn grants(State(app): State<App>, authed: Authed) -> Result<Json<Value>, Problem> {
    let grants = app
        .mail
        .oauth_grants(&authed.account)
        .await
        .map_err(Problem::server_error)?;
    let authors = app
        .mail
        .note_authors(authed.account.id)
        .await
        .map_err(Problem::server_error)?;
    let notes_of = |client: &str| {
        authors
            .iter()
            .find(|author| author.client_id == client)
            .map_or(0, |author| author.notes)
    };
    // Apps whose notes are in the folder but that have no grant left (it
    // expired, or was removed without them): their notes can still go
    // (`DELETE /api/oauth/notes`).
    let without_grant: Vec<Value> = authors
        .iter()
        .filter(|author| !grants.iter().any(|g| g.client_id == author.client_id))
        .map(|author| {
            json!({
                "clientId": author.client_id,
                "clientName": author.client_name,
                "notes": author.notes,
            })
        })
        .collect();
    Ok(Json(json!({
        "accountId": authed.account.id.to_string(),
        "grants": grants
            .iter()
            .map(|grant| grant_json(grant, notes_of(&grant.client_id)))
            .collect::<Vec<_>>(),
        "noteAuthors": without_grant,
    })))
}

/// The account the page showed, from `accountId`: 400 without it, 409 if
/// another tab signed in as someone else since (see [`delete_grant`]).
fn shown_account(authed: &Authed, query: &mut HashMap<String, String>) -> Result<(), Problem> {
    let shown = query
        .remove("accountId")
        .filter(|shown| !shown.is_empty())
        .ok_or_else(|| Problem::invalid("Expected accountId, a query parameter"))?;
    if shown != authed.account.id.to_string() {
        return Err(account_changed());
    }
    Ok(())
}

/// The app whose notes are to go, from `clientId`. PostgreSQL takes no NUL.
fn named_client(query: &mut HashMap<String, String>) -> Result<String, Problem> {
    query
        .remove("clientId")
        .filter(|client| !client.is_empty() && !client.contains('\0'))
        .ok_or_else(|| Problem::invalid("Expected clientId, a query parameter"))
}

/// Takes the notes of one app out of the notes folder, whether or not it
/// still has a grant (docs/virtual-folders.md 2, rule 6). 204 also when it
/// had none.
async fn delete_notes(
    State(app): State<App>,
    authed: Authed,
    query: Result<Query<HashMap<String, String>>, QueryRejection>,
) -> Result<StatusCode, Problem> {
    let mut query = query.map(|Query(query)| query).unwrap_or_default();
    shown_account(&authed, &mut query)?;
    let client = named_client(&mut query)?;
    app.mail
        .remove_client_notes(&authed.account, &client)
        .await
        .map_err(Problem::server_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// 204 also when the grant was already gone, or was never the caller's.
/// With `removeNotes=true`, the notes of `clientId`, the grant's app, are
/// taken out of the notes folder in the same transaction, also when the
/// grant was gone (docs/virtual-folders.md 2, rules 5 and 6): the page
/// cannot tell that 204 from one that removed it.
async fn delete_grant(
    State(app): State<App>,
    authed: Authed,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<HashMap<String, String>>, QueryRejection>,
) -> Result<StatusCode, Problem> {
    // The page listed the grants of the account it signed in as, and
    // another tab may have replaced the shared cookie since: the grant
    // removed is one of the account's the user was shown, or none.
    let mut query = query.map(|Query(query)| query).unwrap_or_default();
    shown_account(&authed, &mut query)?;
    let remove_notes = match query.remove("removeNotes").as_deref() {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return Err(Problem::invalid("removeNotes is true or false")),
    };
    let Path(id) = path.map_err(|_| Problem::invalid("Invalid path"))?;
    if id.contains('\0') {
        return Err(Problem::invalid("Invalid path"));
    }
    if remove_notes {
        let client = named_client(&mut query)?;
        app.mail
            .oauth_delete_grant_with_notes(&authed.account, &id, &client)
            .await
            .map_err(Problem::server_error)?;
    } else {
        app.mail
            .oauth_delete_grant(&authed.account, &id)
            .await
            .map_err(Problem::server_error)?;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_host_of_a_public_url_is_what_resolves() {
        for (url, host) in [
            ("https://Mail.Example.org", "mail.example.org"),
            ("https://mcp.example.net:8443", "mcp.example.net"),
            ("https://[2001:DB8::1]:8443", "2001:db8::1"),
            ("https://[2001:db8::1]", "2001:db8::1"),
            ("http://203.0.113.9:8080", "203.0.113.9"),
        ] {
            assert_eq!(public_url_host(url).as_deref(), Some(host), "{url}");
        }
        for bad in ["", "mail.example.org", "https://mail.example.org/mcp"] {
            assert_eq!(public_url_host(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_public_url_is_an_origin() {
        let ok = |url: &str| parse_public_url(url, false).unwrap();
        assert_eq!(ok("https://mail.example.org"), "https://mail.example.org");
        assert_eq!(
            ok("https://Mail.Example.org:8443"),
            "https://mail.example.org:8443"
        );
        assert_eq!(
            ok("https://[2001:db8::1]:8443"),
            "https://[2001:db8::1]:8443"
        );
        assert_eq!(ok("https://[2001:db8::1]"), "https://[2001:db8::1]");
        assert_eq!(ok("https://203.0.113.9"), "https://203.0.113.9");
        for bad in [
            "",
            "mail.example.org",
            "https://",
            "https://mail.example.org/",
            "https://mail.example.org/mcp",
            "https://mail.example.org?x",
            "https://mail.example.org#x",
            "https://user@mail.example.org",
            "https://mail.example.org:",
            "https://mail.example.org:0",
            "https://mail.example.org:99999",
            "https://mail.example.org:80:80",
            "https://mail example.org",
            "https://[::1",
            "https://[zz]",
            "ftp://mail.example.org",
            "http://mail.example.org",
        ] {
            assert!(parse_public_url(bad, false).is_err(), "{bad:?}");
        }
        // Plain HTTP only for development.
        assert_eq!(
            parse_public_url("http://localhost:8080", true).unwrap(),
            "http://localhost:8080"
        );
        assert!(parse_public_url("https://localhost:8443", true).is_ok());
    }

    #[test]
    fn forms_decode_and_refuse_repeated_names() {
        let form = parse_form(b"grant_type=authorization_code&code=a%2Bb+c&empty=&flag").unwrap();
        assert_eq!(form["grant_type"], "authorization_code");
        assert_eq!(form["code"], "a+b c");
        assert_eq!(form["empty"], "");
        assert_eq!(form["flag"], "");
        assert!(parse_form(b"").unwrap().is_empty());
        assert!(parse_form(b"a=1&a=2").is_none());
        assert!(parse_form(b"a=1&%61=2").is_none());
        assert!(parse_form(b"a=%ff").is_none());
        assert!(parse_form(&[0xff, b'=', b'1']).is_none());
    }

    #[test]
    fn basic_credentials_are_form_encoded_inside_the_base64() {
        let with = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::AUTHORIZATION, value.parse().unwrap());
            basic_credentials(&headers)
        };
        let encode = |text: &str| format!("Basic {}", STANDARD.encode(text));
        assert_eq!(basic_credentials(&HeaderMap::new()), Ok(None));
        assert_eq!(
            with(&encode("client:secret")),
            Ok(Some(("client".into(), "secret".into())))
        );
        assert_eq!(
            with(&encode("cl%3Aient:se%20cret+x:y")),
            Ok(Some(("cl:ient".into(), "se cret x:y".into())))
        );
        assert_eq!(
            with(&format!("basic {}", STANDARD.encode("a:b"))),
            Ok(Some(("a".into(), "b".into())))
        );
        // A bearer token is not client authentication.
        assert_eq!(with("Bearer rpat_abc"), Ok(None));
        assert_eq!(with("Basic !!!"), Err(()));
        assert_eq!(with(&encode("no-colon")), Err(()));
        assert_eq!(with(&encode("a:%ff")), Err(()));
    }
}
