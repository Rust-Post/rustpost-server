//! The HTTP-01 listener (docs/acme.md 3.2): plain HTTP, off unless
//! `[http] acme_listen` is set. It serves the key authorization of a
//! pending challenge at `/.well-known/acme-challenge/<token>` (RFC 8555,
//! section 8.3) and sends everything else to `https://<hostname>/`.
//!
//! It never touches a session, a file or the database beyond the
//! challenge lookup, which has a time limit of its own
//! (`rp_net::LOOKUP_TIMEOUT`).

use axum::Router;
use axum::extract::Request;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rp_net::Challenges;
use tokio::net::TcpListener;

const PREFIX: &str = "/.well-known/acme-challenge/";

/// A token is base64url without padding (RFC 8555, section 8.1); the
/// authorities use 43 characters.
fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The routes of the HTTP-01 listener, for tests and embedding.
pub fn acme_http_router(hostname: &str, challenges: Challenges) -> Router {
    let redirect = format!("https://{}/", hostname.trim_end_matches('.'));
    Router::new().fallback(move |request: Request| {
        let (challenges, redirect) = (challenges.clone(), redirect.clone());
        let fetch = matches!(*request.method(), Method::GET | Method::HEAD);
        let path = request.uri().path().to_owned();
        async move { answer(&challenges, &redirect, fetch, &path).await }
    })
}

async fn answer(challenges: &Challenges, redirect: &str, fetch: bool, path: &str) -> Response {
    let token = path.strip_prefix(PREFIX);
    let Some(token) = token.filter(|_| fetch) else {
        return moved(redirect);
    };
    if !valid_token(token) {
        return StatusCode::NOT_FOUND.into_response();
    }
    match challenges.http_answer(token).await {
        Some(key_authorization) => (
            [
                (header::CONTENT_TYPE, "text/plain"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            key_authorization,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn moved(location: &str) -> Response {
    let mut response = StatusCode::MOVED_PERMANENTLY.into_response();
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

/// Serves [`acme_http_router`] on `listener`, plain HTTP, until the
/// listener fails.
pub async fn serve_acme_http(
    listener: TcpListener,
    hostname: String,
    challenges: Challenges,
    max_connections: usize,
) -> anyhow::Result<()> {
    let router = acme_http_router(&hostname, challenges);
    crate::serve_router(listener, router, None, max_connections).await
}
