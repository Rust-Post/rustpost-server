//! The DAV door (docs/calendar.md 4.2, docs/contacts.md 4.2): `/dav/`,
//! `/.well-known/caldav` and `/.well-known/carddav`, outside the CSRF
//! layer, with HTTP Basic authentication.
//!
//! The session cookie is ignored here, and a request whose `Origin` is not
//! ours is refused, so a web page cannot ride on Basic credentials a browser
//! cached. Failed logins count against the same limiter as the web login.
//! Successful password checks are remembered for a minute, because DAV
//! clients send Basic on every request and Argon2 is slow on purpose.

use crate::{App, Peer, origin_matches};
use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rp_mail::Account;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const REALM: &str = "Basic realm=\"RustPost\", charset=\"UTF-8\"";
const CACHE_TTL: Duration = Duration::from_secs(60);
const CACHE_MAX: usize = 10_000;
const RETRY_AFTER: &str = "60";

pub(crate) fn routes() -> Router<App> {
    Router::new()
        .route("/.well-known/caldav", any(well_known))
        .route("/.well-known/carddav", any(well_known))
        .route("/dav", any(dav))
        .route("/dav/", any(dav))
        .route("/dav/{*rest}", any(dav))
}

async fn well_known() -> Response {
    rp_dav::well_known()
}

/// HMAC-SHA256 (RFC 2104).
fn hmac(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(key);
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(message);
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// Recent successful password checks, keyed by an HMAC of login and
/// password under a key that never leaves the process. A cache, not
/// session state: losing it costs one Argon2 check per client.
pub(crate) struct AuthCache {
    key: [u8; 32],
    entries: Mutex<HashMap<[u8; 32], (Account, Instant)>>,
}

impl AuthCache {
    pub(crate) fn new() -> Self {
        let mut key = [0u8; 32];
        if getrandom::fill(&mut key).is_err() {
            // Without randomness the cache must not be keyed predictably:
            // an entry never matches.
            key = *b"no-randomness-no-cache-entries!!";
        }
        Self {
            key,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn tag(&self, login: &str, password: &str) -> [u8; 32] {
        let mut message = login.trim().to_lowercase().into_bytes();
        message.push(0);
        message.extend_from_slice(password.as_bytes());
        hmac(&self.key, &message)
    }

    fn get(&self, tag: &[u8; 32]) -> Option<Account> {
        let entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        entries
            .get(tag)
            .filter(|(_, at)| at.elapsed() < CACHE_TTL)
            .map(|(account, _)| account.clone())
    }

    fn put(&self, tag: [u8; 32], account: Account) {
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        if entries.len() >= CACHE_MAX {
            entries.retain(|_, (_, at)| at.elapsed() < CACHE_TTL);
            if entries.len() >= CACHE_MAX {
                entries.clear();
            }
        }
        entries.insert(tag, (account, Instant::now()));
    }
}

fn unauthorized(header_value: &'static str) -> Response {
    let mut response = (StatusCode::UNAUTHORIZED, "Authentication required\n").into_response();
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static(REALM));
    response
        .headers_mut()
        .insert("dav", HeaderValue::from_static(header_value));
    response
}

/// `(login, password)` from `Authorization: Basic …`.
fn basic(request: &Request) -> Option<(String, String)> {
    let value = request
        .headers()
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let (scheme, encoded) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = STANDARD.decode(encoded.trim()).ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (login, password) = decoded.split_once(':')?;
    if login.trim().is_empty() || login.len() > 320 || password.is_empty() || password.len() > 1024
    {
        return None;
    }
    Some((login.to_owned(), password.to_owned()))
}

async fn dav(State(app): State<App>, request: Request) -> Response {
    let Some(dav) = app.inner.dav.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if request.headers().contains_key(header::ORIGIN)
        && !origin_matches(request.headers(), request.uri(), app.inner.secure)
    {
        return (
            StatusCode::FORBIDDEN,
            "Cross-origin DAV requests are refused\n",
        )
            .into_response();
    }
    if request.method() == Method::OPTIONS {
        return dav.options();
    }
    let Some((login, password)) = basic(&request) else {
        return unauthorized(dav.header());
    };
    let cache = &app.inner.dav_auth;
    let tag = cache.tag(&login, &password);
    let account = match cache.get(&tag) {
        Some(account) => account,
        None => {
            let Some(Peer(peer)) = request.extensions().get::<Peer>().copied() else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            let Some(attempt) = app.inner.access.login(peer.ip(), &login).await else {
                tracing::info!(%peer, "dav login rate limited");
                let mut response =
                    (StatusCode::TOO_MANY_REQUESTS, "Too many failed logins\n").into_response();
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static(RETRY_AFTER));
                return response;
            };
            let mail = app.mail.clone();
            let checked = crate::routes::to_its_end(async move {
                let checked = mail.authenticate(&login, password).await;
                match &checked {
                    Ok(Some(_)) => attempt.right(),
                    Ok(None) => attempt.wrong(),
                    Err(_) => attempt.undecided(),
                }
                checked
            });
            match checked.await {
                Ok(Ok(Some(account))) => {
                    cache.put(tag, account.clone());
                    account
                }
                Ok(Ok(None)) => {
                    tracing::info!(%peer, "dav login failed");
                    return unauthorized(dav.header());
                }
                Ok(Err(error)) => {
                    tracing::warn!(%error, "dav login failed");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                Err(error) => {
                    tracing::error!(%error, "dav login failed");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            }
        }
    };
    dav.handle(&account, request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_rfc_4231() {
        // Test case 2 of RFC 4231 has a 4-byte key; ours are 32 bytes, so
        // the key is zero-padded exactly as HMAC pads it.
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(b"Jefe");
        let tag = hmac(&key, b"what do ya want for nothing?");
        let hex: String = tag.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn cache_expires_and_keys_by_login_and_password() {
        let cache = AuthCache::new();
        let account = Account {
            id: rp_core::AccountId::generate(),
            org_id: rp_core::OrgId::generate(),
            login: "ana@example.org".into(),
            display_name: "Ana".into(),
        };
        let password = format!("{}a", rp_core::AccountId::generate());
        let other_case = password.to_uppercase();
        let tag = cache.tag("Ana@Example.org", &password);
        assert_eq!(tag, cache.tag("ana@example.org", &password));
        assert_ne!(tag, cache.tag("ana@example.org", &other_case));
        assert!(cache.get(&tag).is_none());
        cache.put(tag, account.clone());
        assert_eq!(cache.get(&tag), Some(account));
        assert!(
            AuthCache::new().get(&tag).is_none(),
            "another process, another key"
        );
    }
}
