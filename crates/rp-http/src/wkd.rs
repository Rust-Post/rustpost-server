//! The Web Key Directory (docs/crypto.md 4.2): both methods, outside the
//! CSRF layer and without a session. The data is public; what WKD reveals
//! is whether a guessed address has a published key, so requests are
//! limited per client address.

use crate::{App, Peer};
use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use rp_mail::RateLimiter;

const PREFIX: &str = "/.well-known/openpgpkey/";

pub(crate) fn routes() -> Router<App> {
    Router::new().route("/.well-known/openpgpkey/{*rest}", any(wkd))
}

/// What a WKD path asks for.
#[derive(Debug, PartialEq, Eq)]
enum Ask {
    Key { domain: String, hash: String },
    Policy { domain: String },
}

fn clean_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

/// The domain of a `Host` value: port and trailing dot removed, lowercase.
pub(crate) fn host_domain(headers: &HeaderMap, request: &Request) -> Option<String> {
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .or_else(|| request.uri().authority().map(|a| a.host()))?;
    let host = if host.starts_with('[') {
        host.split(']').next().map(|h| &h[1..])?
    } else {
        host.rsplit_once(':').map_or(host, |(name, _)| name)
    };
    Some(clean_domain(host)).filter(|d| !d.is_empty())
}

fn parse(path: &str, host: Option<String>) -> Option<Ask> {
    let rest = path.strip_prefix(PREFIX)?;
    let parts: Vec<&str> = rest.split('/').collect();
    match parts.as_slice() {
        ["hu", hash] => Some(Ask::Key {
            domain: host?,
            hash: (*hash).to_owned(),
        }),
        ["policy"] => Some(Ask::Policy { domain: host? }),
        [domain, "hu", hash] => Some(Ask::Key {
            domain: clean_domain(domain),
            hash: (*hash).to_owned(),
        }),
        [domain, "policy"] => Some(Ask::Policy {
            domain: clean_domain(domain),
        }),
        _ => None,
    }
}

fn answer(method: &Method, body: Vec<u8>) -> Response {
    let length = body.len();
    let body = if method == Method::HEAD {
        Vec::new()
    } else {
        body
    };
    let mut response = (StatusCode::OK, body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    response
}

fn not_found() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

async fn wkd(State(app): State<App>, request: Request) -> Response {
    let method = request.method().clone();
    if method != Method::GET && method != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some(crypto) = app.inner.crypto.as_ref() else {
        return not_found();
    };
    if let Some(Peer(peer)) = request.extensions().get::<Peer>().copied() {
        let key = rp_net::access::network_of(peer.ip()).to_string();
        if !app.inner.wkd_limiter.try_acquire(&key, 1) {
            return (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, "60")]).into_response();
        }
    }
    let host = host_domain(request.headers(), &request);
    let Some(ask) = parse(request.uri().path(), host) else {
        return not_found();
    };
    let domain = match &ask {
        Ask::Key { domain, .. } | Ask::Policy { domain } => domain.clone(),
    };
    match crypto.wkd_enabled(&domain).await {
        Ok(true) => {}
        Ok(false) => return not_found(),
        Err(error) => {
            tracing::warn!(%error, "wkd lookup failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    match ask {
        // Empty: no submission protocol, and our user IDs carry names.
        Ask::Policy { .. } => answer(&method, Vec::new()),
        Ask::Key { domain, hash } => match crypto.wkd(&domain, &hash).await {
            Ok(Some(body)) => answer(&method, body),
            Ok(None) => not_found(),
            Err(error) => {
                tracing::warn!(%error, "wkd lookup failed");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_of_both_methods() {
        let host = || Some("example.org".to_owned());
        let hash = "iy9q119eutrkn8s1mk4r39qejnbu3n5q";
        assert_eq!(
            parse(&format!("{PREFIX}Example.ORG/hu/{hash}"), None),
            Some(Ask::Key {
                domain: "example.org".into(),
                hash: hash.into()
            })
        );
        assert_eq!(
            parse(&format!("{PREFIX}hu/{hash}"), host()),
            Some(Ask::Key {
                domain: "example.org".into(),
                hash: hash.into()
            })
        );
        assert_eq!(
            parse(&format!("{PREFIX}policy"), host()),
            Some(Ask::Policy {
                domain: "example.org".into()
            })
        );
        assert_eq!(
            parse(&format!("{PREFIX}example.org/policy"), None),
            Some(Ask::Policy {
                domain: "example.org".into()
            })
        );
        for other in [
            "submission-address",
            "example.org/submission-address",
            "a/b/c/d",
        ] {
            assert_eq!(parse(&format!("{PREFIX}{other}"), host()), None, "{other}");
        }
        assert_eq!(parse(&format!("{PREFIX}hu/{hash}"), None), None);
    }
}
