//! The HTTP-01 listener (docs/acme.md 3.2): plain HTTP, off unless
//! `[http] acme_listen` is set. It serves the key authorization of a
//! pending challenge at `/.well-known/acme-challenge/<token>` (RFC 8555,
//! section 8.3) and sends everything else to `https://<hostname>/`.
//!
//! It never touches a session, a file or the database beyond the
//! challenge lookup, which has a time limit of its own
//! (`rp_net::LOOKUP_TIMEOUT`).

use crate::Peer;
use anyhow::Context;
use axum::Router;
use axum::extract::Request;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use rp_net::Challenges;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::AbortHandle;
use tower::ServiceExt;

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

/// How long an HTTP-01 client may take to send its request headers.
pub const ACME_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one HTTP-01 connection may last, whatever it does: an
/// authority asks once and goes, so an idle client cannot keep a slot.
pub const ACME_CONNECTION_LIFETIME: Duration = Duration::from_secs(30);

/// The limits of the HTTP-01 listener.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub max_connections: usize,
    pub header_timeout: Duration,
    pub lifetime: Duration,
}

/// Serves [`acme_http_router`] on `listener`, plain HTTP/1.1 only (no h2c,
/// whose idle connections have no header timeout), until the listener
/// fails. At most `max_connections` at once, each for at most
/// [`ACME_CONNECTION_LIFETIME`]; when they are all taken, the oldest is
/// closed for the newcomer (see [`serve_http1`]).
pub async fn serve_acme_http(
    listener: TcpListener,
    hostname: String,
    challenges: Challenges,
    max_connections: usize,
) -> anyhow::Result<()> {
    let router = acme_http_router(&hostname, challenges);
    let limits = Limits {
        max_connections,
        header_timeout: ACME_HEADER_TIMEOUT,
        lifetime: ACME_CONNECTION_LIFETIME,
    };
    serve_http1(listener, router, limits).await
}

/// How long a newcomer waits for the slot of the connection closed for it.
const EVICTION_WAIT: Duration = Duration::from_secs(1);

/// The accept loop of [`serve_acme_http`], with its limits as arguments
/// (tests).
///
/// When every slot is taken, the oldest connection is closed to admit the
/// new one. A peer that keeps reconnecting then only pushes out its own
/// older connections, and an authority's validator, which asks at once
/// and goes, gets through; no address is singled out, so validators behind
/// the same proxy or NAT as a busy client are not refused either.
pub(crate) async fn serve_http1(
    listener: TcpListener,
    router: Router,
    limits: Limits,
) -> anyhow::Result<()> {
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let mut connections = tokio::task::JoinSet::new();
    // Oldest first: what a newcomer evicts when the slots are all taken.
    let mut by_age: VecDeque<AbortHandle> = VecDeque::new();
    loop {
        let (tcp, peer) = listener.accept().await.context("accepting HTTP")?;
        while connections.try_join_next().is_some() {}
        by_age.retain(|handle| !handle.is_finished());
        let permit = match slots.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                if let Some(oldest) = by_age.pop_front() {
                    oldest.abort();
                }
                match tokio::time::timeout(EVICTION_WAIT, slots.clone().acquire_owned()).await {
                    Ok(Ok(permit)) => permit,
                    _ => {
                        drop(tcp);
                        continue;
                    }
                }
            }
        };
        let router = router.clone();
        let handle = connections.spawn(async move {
            let _permit = permit;
            let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
                request.extensions_mut().insert(Peer(peer));
                router.clone().oneshot(request)
            });
            let mut builder = http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(limits.header_timeout);
            let connection = builder.serve_connection(TokioIo::new(tcp), service);
            match tokio::time::timeout(limits.lifetime, connection).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    tracing::debug!(%peer, %error, "acme http connection ended with error");
                }
                Err(_) => tracing::debug!(%peer, "acme http connection reached its lifetime"),
            }
        });
        by_age.push_back(handle);
    }
}
