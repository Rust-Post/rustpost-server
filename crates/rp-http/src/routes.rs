//! Request handlers for docs/web-api.md.

use crate::problem::Problem;
use crate::{App, Peer, files};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Extension, FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use http_body_util::BodyExt;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use rp_mail::Account;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

/// Credentials are short; anything bigger is not a login.
const MAX_LOGIN_BODY: usize = 8 * 1024;
const MAX_USERNAME: usize = 320;
const MAX_PASSWORD: usize = 1024;

pub(crate) fn routes() -> Router<App> {
    Router::new()
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/me", get(me))
        .route("/metrics", get(metrics))
        .route("/api/branding/{slot}/{hash}", get(crate::branding::image))
        .route(
            "/api/spam/preferences",
            get(spam_preferences).put(save_spam_preferences),
        )
        .route("/api/autoconfig/apple.mobileconfig", get(apple_profile))
        .route("/jmap/session", get(session))
        .route("/.well-known/jmap", get(well_known))
        .route("/jmap/api", post(api))
        .route("/jmap/download/{account}/{blob}/{name}", get(download))
        .route("/jmap/upload/{account}/", post(upload))
        .fallback(fallback)
}

/// A request with a live session.
/// The content filter's metrics in the Prometheus text format, for a
/// scraper with `Authorization: Bearer <[antispam] metrics_token>`. Without
/// a token configured the path is the webmail's (a 404).
async fn metrics(State(app): State<App>, method: Method, uri: Uri, headers: HeaderMap) -> Response {
    let Some((runtime, token)) = &app.inner.spam_metrics else {
        return webmail(&app, &method, &uri).await;
    };
    let given = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !same_secret(given.as_bytes(), token.as_bytes()) {
        let mut response = Problem::auth_required().into_response();
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return response;
    }
    runtime.publish();
    (
        [
            (
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        runtime.metrics().prometheus(),
    )
        .into_response()
}

/// Compares two secrets in time that depends only on their lengths.
fn same_secret(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The signed-in user's spam preferences (docs/web-api.md, "Spam
/// preferences"; docs/spam-engine.md 6): how sensitive the filter is for
/// them and whether quarantine applies.
async fn spam_preferences(State(app): State<App>, authed: Authed) -> Result<Json<Value>, Problem> {
    let preference = app
        .mail
        .spam_preference(authed.account.id)
        .await
        .map_err(Problem::server_error)?;
    Ok(Json(preference_json(&authed, preference)))
}

async fn save_spam_preferences(
    State(app): State<App>,
    authed: Authed,
    Json(body): Json<Value>,
) -> Result<Json<Value>, Problem> {
    // `accountId` names whose preferences the page showed; it is not part
    // of them. A page loaded for another sign-in must not write these
    // (409, nothing saved).
    let body = match body {
        Value::Object(mut fields) => {
            match fields.remove("accountId") {
                Some(Value::String(id)) if id != authed.account.id.to_string() => {
                    return Err(Problem::new(
                        StatusCode::CONFLICT,
                        "preferences.account_changed",
                        "The signed-in account changed",
                    ));
                }
                _ => {}
            }
            Value::Object(fields)
        }
        other => other,
    };
    match app.mail.put_spam_preference(authed.account.id, body).await {
        Ok(preference) => Ok(Json(preference_json(&authed, preference))),
        Err(rp_mail::spam::SpamError::Invalid(_)) => Err(Problem::invalid(
            "Spam preferences are { sensitivity: low | normal | high, quarantine: boolean }",
        )),
        Err(error) => Err(Problem::server_error(error)),
    }
}

/// The preferences with the account they belong to, so a page can tell
/// when another sign-in replaced the one it was loaded for.
fn preference_json(authed: &Authed, preference: rp_spam::UserPreference) -> Value {
    let mut value = serde_json::to_value(preference).unwrap_or_default();
    value["accountId"] = Value::String(authed.account.id.to_string());
    value
}

pub(crate) struct Authed {
    pub account: Account,
    /// The session's token, for what must end with the session.
    pub session_token: String,
}

impl FromRequestParts<App> for Authed {
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> Result<Self, Problem> {
        let token = app
            .session_token(&parts.headers)
            .ok_or_else(Problem::auth_required)?;
        match app.mail.web_session(&token, app.inner.session_idle).await {
            Ok(Some(account)) => Ok(Self {
                account,
                session_token: token,
            }),
            Ok(None) => Err(Problem::auth_required()),
            Err(error) => Err(Problem::server_error(error)),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Me {
    account_id: String,
    username: String,
    display_name: String,
    /// The account holds an admin role, so the webmail links to the console.
    admin: bool,
    /// MCP is enabled, so the webmail shows "Connected apps" (docs/mcp.md
    /// 6.1).
    mcp: bool,
    /// Where a phone gets this account's Apple configuration profile
    /// without signing in (docs/autoconfig.md 5); the webmail shows it as a
    /// QR code. Absent when autoconfiguration is off.
    #[serde(skip_serializing_if = "Option::is_none")]
    apple_profile_url: Option<String>,
    /// That profile is signed now, so a device that trusts the server's
    /// certificate shows it as verified. Absent with the link.
    #[serde(skip_serializing_if = "Option::is_none")]
    apple_profile_signed: Option<bool>,
}

impl Me {
    async fn of(app: &App, account: &Account) -> Result<Self, Problem> {
        let grants = app
            .mail
            .grants(account.id)
            .await
            .map_err(Problem::server_error)?;
        let autoconfig = app.inner.autoconfig.as_ref();
        let (apple_profile_url, apple_profile_signed) = autoconfig
            .and_then(|settings| settings.announced_profile(&account.login, &account.display_name))
            .unzip();
        Ok(Self {
            account_id: account.id.to_string(),
            username: account.login.clone(),
            display_name: account.display_name.clone(),
            admin: !grants.is_empty(),
            mcp: app.inner.mcp.is_some(),
            apple_profile_url,
            apple_profile_signed,
        })
    }
}

pub(crate) enum BodyError {
    NotJson,
    TooLarge,
}

fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
}

pub(crate) async fn read_json(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<Value, BodyError> {
    if !is_json(headers) {
        return Err(BodyError::NotJson);
    }
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > limit as u64) {
        return Err(BodyError::TooLarge);
    }
    let bytes = to_bytes(body, limit)
        .await
        .map_err(|_| BodyError::TooLarge)?;
    serde_json::from_slice(&bytes).map_err(|_| BodyError::NotJson)
}

#[derive(Deserialize)]
struct Credentials {
    username: String,
    password: String,
}

/// Runs the check of a password to its end even when the client goes away,
/// which drops the handler: only the end tells whether it was a failed
/// login, and a database that hangs must not turn clients that gave up into
/// failed logins (rule 3 of `rp_net::access`).
pub(crate) fn to_its_end<T: Send + 'static>(
    check: impl Future<Output = T> + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    tokio::spawn(check)
}

async fn login(
    State(app): State<App>,
    Extension(Peer(peer)): Extension<Peer>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Problem> {
    let value = read_json(&headers, body, MAX_LOGIN_BODY)
        .await
        .map_err(|error| match error {
            BodyError::NotJson => Problem::invalid("Expected a JSON body"),
            BodyError::TooLarge => Problem::too_large(),
        })?;
    let Ok(Credentials { username, password }) = serde_json::from_value(value) else {
        return Err(Problem::invalid("Expected username and password"));
    };
    if username.trim().is_empty()
        || password.is_empty()
        || username.len() > MAX_USERNAME
        || password.len() > MAX_PASSWORD
    {
        return Err(Problem::invalid("Expected username and password"));
    }

    let Some(attempt) = app.inner.access.login(peer.ip(), &username).await else {
        tracing::info!(%peer, "web login rate limited");
        return Err(Problem::rate_limited());
    };
    let checked = {
        let (mail, lifetime) = (app.mail.clone(), app.inner.session_lifetime);
        to_its_end(async move {
            let login = match mail.authenticate_web(&username, password).await {
                Ok(Some(login)) => login,
                Ok(None) => {
                    attempt.wrong();
                    tracing::info!(%peer, "web login failed");
                    return Err(Problem::invalid_credentials());
                }
                Err(error) => {
                    attempt.undecided();
                    return Err(Problem::server_error(error));
                }
            };
            // Opened only while the password just verified is still the
            // account's: a reset that committed since could not end a
            // session it never saw, and that session could approve OAuth
            // grants.
            match mail.open_login_session(&login, lifetime).await {
                Ok(Some(token)) => {
                    attempt.right();
                    Ok((login.account, token))
                }
                Ok(None) => {
                    attempt.wrong();
                    tracing::info!(%peer, "web login failed: the password changed meanwhile");
                    Err(Problem::invalid_credentials())
                }
                Err(error) => {
                    attempt.undecided();
                    Err(Problem::server_error(error))
                }
            }
        })
    };
    let (account, token) = checked.await.map_err(Problem::server_error)??;

    // A new login replaces whatever session this browser had.
    if let Some(old) = app.session_token(&headers) {
        app.mail
            .close_web_session(&old)
            .await
            .map_err(Problem::server_error)?;
    }
    let cookie =
        HeaderValue::from_str(&app.session_cookie(&token)).map_err(Problem::server_error)?;
    let mut response = Json(Me::of(&app, &account).await?).into_response();
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    Ok(response)
}

/// Always succeeds: the point is that afterwards there is no session.
async fn logout(State(app): State<App>, headers: HeaderMap) -> Result<Response, Problem> {
    if let Some(token) = app.session_token(&headers) {
        app.mail
            .close_web_session(&token)
            .await
            .map_err(Problem::server_error)?;
    }
    let cookie = HeaderValue::from_str(&app.cleared_cookie()).map_err(Problem::server_error)?;
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, cookie)]).into_response())
}

async fn me(State(app): State<App>, authed: Authed) -> Result<Json<Me>, Problem> {
    Ok(Json(Me::of(&app, &authed.account).await?))
}

/// The signed-in user's Apple configuration profile (docs/autoconfig.md 5).
async fn apple_profile(State(app): State<App>, authed: Authed, method: Method) -> Response {
    crate::autoconfig::apple_profile(&app, &authed.account, method == Method::HEAD).await
}

async fn session(State(app): State<App>, authed: Authed) -> Json<Value> {
    Json(rp_jmap::session_in(&app.mail, app.domains(), &authed.account).await)
}

async fn well_known(_authed: Authed) -> Response {
    (
        StatusCode::TEMPORARY_REDIRECT,
        [(header::LOCATION, HeaderValue::from_static("/jmap/session"))],
    )
        .into_response()
}

async fn api(
    State(app): State<App>,
    authed: Authed,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<Value>, Problem> {
    let request = read_json(&headers, body, app.inner.max_request_size)
        .await
        .map_err(|error| match error {
            BodyError::NotJson => Problem::jmap(
                400,
                "urn:ietf:params:jmap:error:notJSON",
                "The request was not application/json or did not parse",
            ),
            BodyError::TooLarge => Problem::jmap(
                400,
                "urn:ietf:params:jmap:error:limit",
                "The request is larger than maxSizeRequest",
            )
            .with("limit", "maxSizeRequest".into()),
        })?;
    // The signed-in user's own client: its moves into and out of Junk
    // teach the classifiers (docs/spam-engine.md rule 5).
    let domains = rp_jmap::Domains {
        origin: rp_jmap::Origin::Client,
        ..app.domains()
    };
    rp_jmap::api_in(&app.mail, domains, &authed.account, request)
        .await
        .map(Json)
        .map_err(|error| Problem::jmap(error.status, error.kind, &error.detail))
}

async fn download(
    State(app): State<App>,
    authed: Authed,
    path: Result<Path<(String, String, String)>, PathRejection>,
    query: Result<Query<HashMap<String, String>>, QueryRejection>,
) -> Result<Response, Problem> {
    let Path((account_id, blob_id, name)) = path.map_err(|_| Problem::invalid("Invalid path"))?;
    let Query(query) = query.map_err(|_| Problem::invalid("Invalid query"))?;
    // The caller's own account, and the shared and directory accounts it
    // can see for contacts blobs; any other looks missing.
    let blob = rp_jmap::download_in(
        &app.mail,
        app.domains(),
        &authed.account,
        &account_id,
        &blob_id,
    )
    .await
    .map_err(|error| Problem::jmap(error.status, error.kind, &error.detail))?
    .ok_or_else(Problem::not_found)?;

    let content_type = query
        .get("type")
        .map(String::as_str)
        .filter(|t| is_media_type(t))
        .or(Some(blob.content_type.as_str()).filter(|t| is_media_type(t)))
        .unwrap_or("application/octet-stream");
    let headers = [
        (header::CONTENT_TYPE, header_value(content_type)?),
        (
            header::CONTENT_DISPOSITION,
            header_value(&disposition(&name))?,
        ),
        // The blob is whatever a sender wrote. Even if a browser renders it,
        // it gets no origin, no scripts and no plugins.
        (
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("sandbox"),
        ),
        (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
    ];
    Ok((headers, Body::from(blob.bytes)).into_response())
}

/// RFC 8620 §6.1. The body goes to the blob store as it arrives, so a
/// large upload never sits in memory whole.
async fn upload(
    State(app): State<App>,
    authed: Authed,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    mut body: Body,
) -> Result<Response, Problem> {
    let Path(account_id) = path.map_err(|_| Problem::invalid("Invalid path"))?;
    // The caller's own account, or one whose address books it may write
    // (docs/contacts.md 5.8). The upload is always recorded for the caller.
    if !rp_jmap::may_upload(app.domains(), &authed.account, &account_id).await {
        return Err(Problem::not_found());
    }
    let limit = app.inner.max_upload_size;
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > limit) {
        return Err(Problem::too_large());
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|t| is_media_type(t))
        .unwrap_or("application/octet-stream");

    // Returning early drops the writer, which discards what it wrote.
    let mut writer = app
        .mail
        .upload_writer(authed.account.org_id)
        .await
        .map_err(Problem::server_error)?;
    let mut received: u64 = 0;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| Problem::invalid("The upload was interrupted"))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        received = received.saturating_add(data.len() as u64);
        if received > limit {
            return Err(Problem::too_large());
        }
        writer.write(&data).await.map_err(Problem::server_error)?;
    }
    let (hash, size) = writer.finish().await.map_err(Problem::server_error)?;
    let answer = rp_jmap::upload_in(
        &app.mail,
        &authed.account,
        &account_id,
        hash,
        content_type,
        size,
    )
    .await
    .map_err(|error| Problem::jmap(error.status, error.kind, &error.detail))?;
    Ok((StatusCode::CREATED, Json(answer)).into_response())
}

fn header_value(value: &str) -> Result<HeaderValue, Problem> {
    HeaderValue::from_str(value).map_err(Problem::server_error)
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// `type/subtype`, optionally with simple parameters. Anything else would
/// let the request inject header syntax.
fn is_media_type(value: &str) -> bool {
    if value.len() > 255 {
        return false;
    }
    let mut parts = value.split(';');
    let essence_ok = parts
        .next()
        .and_then(|essence| essence.trim().split_once('/'))
        .is_some_and(|(kind, sub)| is_token(kind) && is_token(sub));
    essence_ok
        && parts.all(|param| {
            param
                .trim()
                .split_once('=')
                .is_some_and(|(key, value)| is_token(key) && is_token(value))
        })
}

/// RFC 5987 `attr-char` minus alphanumerics: everything else is escaped.
const ATTR_CHAR: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'!')
    .remove(b'#')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b'-')
    .remove(b'.')
    .remove(b'^')
    .remove(b'_')
    .remove(b'`')
    .remove(b'|')
    .remove(b'~');

/// `attachment` with an ASCII `filename` for old clients and the exact name
/// in `filename*` (RFC 6266). Separators and control characters go, so the
/// name cannot point into another directory when saved.
pub(crate) fn disposition(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| if matches!(c, '/' | '\\') { '_' } else { c })
        .take(200)
        .collect();
    let cleaned = cleaned.trim().trim_start_matches('.').trim();
    let cleaned = if cleaned.is_empty() {
        "download"
    } else {
        cleaned
    };
    let ascii: String = cleaned
        .chars()
        .map(|c| {
            if (c.is_ascii_graphic() && !matches!(c, '"' | '\\' | '%' | ';')) || c == ' ' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let encoded = utf8_percent_encode(cleaned, ATTR_CHAR);
    format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}")
}

/// First path segments that belong to the OAuth and MCP endpoints
/// (docs/mcp.md 3). A path below them that no route took is not a webmail
/// page: `/oauth/authorize/` with a trailing slash is not the consent page
/// (the webmail would still render it as one, even while MCP is off and
/// `/oauth/authorize` itself is 404), and `/oauth/token/` or `/mcp/` would
/// answer HTML to a client that mistyped an endpoint.
const SERVER_ONLY: [&str; 2] = ["oauth", "mcp"];

/// Answers 404 for a path below [`SERVER_ONLY`] that is no route, to any
/// method. A layer outside the CSRF check, around the routes that check
/// wraps and their fallback: a client that mistyped an endpoint it posts to
/// (`/mcp/`, `/oauth/token/`) holds no cookie, and would otherwise hear
/// that it sent no CSRF header instead of that the path is wrong. Of those
/// routes only the consent page is below these segments, and it goes on to
/// the CSRF check like any cookie path; the public endpoints are not
/// behind this layer at all.
pub(crate) async fn server_only_strays(request: Request, next: Next) -> Response {
    let path = request.uri().path();
    if server_only(path) && path != crate::oauth::AUTHORIZE_PAGE {
        return Problem::not_found().into_response();
    }
    next.run(request).await
}

/// Whether `path` is one of [`SERVER_ONLY`] or below one: an OAuth or MCP
/// endpoint, the consent page, or a stray.
fn server_only(path: &str) -> bool {
    // Only the first segment is decoded, not the whole path as
    // `files::segments` does: a path that function refuses further down
    // (`/mcp/%2e%2e`, `/oauth/%ff`) is below these segments all the same.
    path.split('/')
        .find(|segment| !segment.is_empty())
        .and_then(|first| percent_decode_str(first).decode_utf8().ok())
        .is_some_and(|first| SERVER_ONLY.contains(&first.as_ref()))
}

/// Whether no cache may keep an answer for `path` unless its handler says
/// otherwise: every OAuth and MCP path, with the discovery documents
/// (docs/mcp.md 4). Decided by the path and not by each handler, because
/// what a cache must not keep is above all the answers no handler wrote:
/// the 404 of every one of these paths while MCP is off, which a cache
/// would go on serving after MCP is turned on, a preflight, a 405, a
/// stray. The two metadata documents name their own lifetime and keep it.
pub(crate) fn oauth_or_mcp(path: &str) -> bool {
    server_only(path) || path.starts_with("/.well-known/oauth-")
}

/// The webmail, for a path no route took. Paths below [`SERVER_ONLY`]
/// never get here ([`server_only_strays`]).
pub(crate) async fn fallback(State(app): State<App>, method: Method, uri: Uri) -> Response {
    webmail(&app, &method, &uri).await
}

/// The webmail's and the admin console's built files, for a path that is
/// theirs.
pub(crate) async fn webmail(app: &App, method: &Method, uri: &Uri) -> Response {
    let roots = files::Roots {
        web: app.inner.web_root.as_deref(),
        admin: app.inner.admin_root.as_deref(),
        mail: Some(&app.mail),
    };
    files::serve(roots, method, uri).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disposition_encodes_and_sanitizes() {
        assert_eq!(
            disposition("informe final.pdf"),
            "attachment; filename=\"informe final.pdf\"; filename*=UTF-8''informe%20final.pdf"
        );
        assert_eq!(
            disposition("canción \"1\".txt"),
            "attachment; filename=\"canci_n _1_.txt\"; \
             filename*=UTF-8''canci%C3%B3n%20%221%22.txt"
        );
        assert_eq!(
            disposition("../../etc/passwd"),
            "attachment; filename=\"_.._etc_passwd\"; filename*=UTF-8''_.._etc_passwd"
        );
        assert!(
            disposition("a\r\nSet-Cookie: x")
                .starts_with("attachment; filename=\"aSet-Cookie: x\"")
        );
        assert!(disposition("...").contains("filename=\"download\""));
    }

    #[test]
    fn media_types_are_validated() {
        assert!(is_media_type("image/png"));
        assert!(is_media_type("text/plain; charset=utf-8"));
        assert!(!is_media_type("text/html\r\nX: y"));
        assert!(!is_media_type("nonsense"));
        assert!(!is_media_type("a/b; c"));
    }
}
