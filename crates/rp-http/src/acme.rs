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
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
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

/// Connections one client address may hold at once on the HTTP-01
/// listener, so that one peer reconnecting cannot take every slot.
pub const ACME_CONNECTIONS_PER_PEER: usize = 4;

/// The limits of the HTTP-01 listener.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub max_connections: usize,
    pub per_peer: usize,
    pub header_timeout: Duration,
    pub lifetime: Duration,
}

/// Serves [`acme_http_router`] on `listener`, plain HTTP/1.1 only (no h2c,
/// whose idle connections have no header timeout), until the listener
/// fails. At most `max_connections` at once, [`ACME_CONNECTIONS_PER_PEER`]
/// of them from one address, each for at most
/// [`ACME_CONNECTION_LIFETIME`].
pub async fn serve_acme_http(
    listener: TcpListener,
    hostname: String,
    challenges: Challenges,
    max_connections: usize,
) -> anyhow::Result<()> {
    let router = acme_http_router(&hostname, challenges);
    let limits = Limits {
        max_connections,
        per_peer: ACME_CONNECTIONS_PER_PEER,
        header_timeout: ACME_HEADER_TIMEOUT,
        lifetime: ACME_CONNECTION_LIFETIME,
    };
    serve_http1(listener, router, limits).await
}

/// How many connections each client address holds.
pub(crate) struct PeerSlots {
    limit: usize,
    held: Mutex<HashMap<IpAddr, usize>>,
}

/// One connection's share of [`PeerSlots`], given back when dropped.
pub(crate) struct PeerSlot {
    slots: Arc<PeerSlots>,
    ip: IpAddr,
}

impl PeerSlots {
    pub(crate) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            held: Mutex::new(HashMap::new()),
        })
    }

    /// A slot for `ip`, unless it holds `limit` already.
    pub(crate) fn take(self: &Arc<Self>, ip: IpAddr) -> Option<PeerSlot> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let count = held.entry(ip).or_insert(0);
        if *count >= self.limit {
            return None;
        }
        *count += 1;
        Some(PeerSlot {
            slots: self.clone(),
            ip,
        })
    }
}

impl Drop for PeerSlot {
    fn drop(&mut self) {
        let mut held = self
            .slots
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = held.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.ip);
            }
        }
    }
}

/// The accept loop of [`serve_acme_http`], with its limits as arguments
/// (tests).
pub(crate) async fn serve_http1(
    listener: TcpListener,
    router: Router,
    limits: Limits,
) -> anyhow::Result<()> {
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let peers = PeerSlots::new(limits.per_peer);
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let (tcp, peer) = listener.accept().await.context("accepting HTTP")?;
        while connections.try_join_next().is_some() {}
        // The peer's share first: a peer over it takes no global slot.
        let Some(peer_slot) = peers.take(peer.ip()) else {
            drop(tcp);
            continue;
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            drop(tcp);
            continue;
        };
        let router = router.clone();
        connections.spawn(async move {
            let _slots = (permit, peer_slot);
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
    }
}
