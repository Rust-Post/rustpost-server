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
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpListener;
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
    /// The address group a peer counts in ([`peer_group`]; tests group
    /// otherwise).
    pub group: fn(SocketAddr) -> PeerGroup,
}

/// The address a connection counts against when one must be closed: the
/// IPv4 address, or the /64 of an IPv6 one (an IPv4-mapped IPv6 address is
/// its IPv4 address).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum PeerGroup {
    V4(u32),
    V6(u64),
}

pub(crate) fn peer_group(peer: SocketAddr) -> PeerGroup {
    match peer.ip().to_canonical() {
        IpAddr::V4(v4) => PeerGroup::V4(u32::from(v4)),
        IpAddr::V6(v6) => PeerGroup::V6((u128::from(v6) >> 64) as u64),
    }
}

/// Serves [`acme_http_router`] on `listener`, plain HTTP/1.1 only (no h2c,
/// whose idle connections have no header timeout), until the listener
/// fails. At most `max_connections` at once, each for at most
/// [`ACME_CONNECTION_LIFETIME`]; when they are all taken, one is closed
/// for the newcomer (see [`serve_http1`]).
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
        group: peer_group,
    };
    serve_http1(listener, router, limits).await
}

/// One open connection, oldest first in the list.
pub(crate) struct Open {
    pub group: PeerGroup,
    pub handle: AbortHandle,
}

/// Which open connection makes room for a newcomer: the oldest one of the
/// address group that holds the most connections, the oldest overall on a
/// tie. Finished connections do not count and are not chosen.
pub(crate) fn victim(open: &[(PeerGroup, bool)]) -> Option<usize> {
    let mut counts: HashMap<PeerGroup, usize> = HashMap::new();
    for (group, finished) in open {
        if !finished {
            *counts.entry(*group).or_insert(0) += 1;
        }
    }
    let most = counts.values().copied().max()?;
    open.iter()
        .position(|(group, finished)| !finished && counts.get(group) == Some(&most))
}

/// The accept loop of [`serve_acme_http`], with its limits as arguments
/// (tests).
///
/// When every slot is taken, a connection is closed to admit the new one:
/// the oldest of the address group (an IPv4 address, an IPv6 /64) that
/// holds the most connections. A peer that floods the listener only
/// pushes out its own connections, and an authority's validator from
/// another address is never the one closed while the flooder holds more;
/// nothing is refused, so validators behind the same proxy or NAT as a
/// busy client get in too. The slot is taken over at once: the listener
/// counts its own open connections, so it does not wait for the closed
/// one's task to end.
pub(crate) async fn serve_http1(
    listener: TcpListener,
    router: Router,
    limits: Limits,
) -> anyhow::Result<()> {
    let mut connections = tokio::task::JoinSet::new();
    // Oldest first.
    let mut open: Vec<Open> = Vec::new();
    loop {
        let (tcp, peer) = listener.accept().await.context("accepting HTTP")?;
        while connections.try_join_next().is_some() {}
        open.retain(|connection| !connection.handle.is_finished());
        if open.len() >= limits.max_connections {
            let groups: Vec<(PeerGroup, bool)> = open
                .iter()
                .map(|c| (c.group, c.handle.is_finished()))
                .collect();
            match victim(&groups) {
                Some(index) => open.remove(index).handle.abort(),
                None => {
                    drop(tcp);
                    continue;
                }
            }
        }
        let router = router.clone();
        let handle = connections.spawn(async move {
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
        open.push(Open {
            group: (limits.group)(peer),
            handle,
        });
    }
}
