//! The HTTP transport of the MCP endpoint (docs/mcp.md 5.1): `POST /mcp`,
//! outside the CSRF layer, answering any origin. Only a bearer token
//! authenticates; the session cookie is never read. The transport knows
//! nothing about JSON-RPC: it finds out who is calling and hands the body
//! to `rp-mcp`.

use crate::App;
use crate::oauth::{McpState, admit, cors};
use axum::Router;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::any;
use rp_mail::RateLimiter;
use rp_mail::oauth::Access;
use serde_json::json;

/// Largest request body accepted.
const MAX_BODY: usize = 1024 * 1024;

pub(crate) fn routes() -> Router<App> {
    Router::new().route("/mcp", any(mcp))
}

fn with_challenge(mut response: Response, challenge: &str) -> Response {
    if let Ok(value) = HeaderValue::from_str(challenge) {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, value);
    }
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    cors(response)
}

/// 401: where to learn how to get a token, and whether the one sent was
/// refused.
fn unauthorized(mcp: &McpState, token_sent: bool) -> Response {
    let error = if token_sent {
        "error=\"invalid_token\", "
    } else {
        ""
    };
    let challenge = format!(
        "Bearer {error}resource_metadata=\"{}\", scope=\"{}\"",
        mcp.resource_metadata(),
        mcp.server.default_scope
    );
    with_challenge(StatusCode::UNAUTHORIZED.into_response(), &challenge)
}

/// What `rp-mcp` answered, as HTTP. A refused scope is always 403, with
/// the scopes to ask the user for.
pub(crate) fn respond(mcp: &McpState, reply: rp_mcp::Reply) -> Response {
    let status = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let response = |status: StatusCode| match &reply.body {
        Some(body) => (status, Json(body)).into_response(),
        None => status.into_response(),
    };
    match &reply.insufficient_scope {
        Some(scopes) => {
            let challenge = format!(
                "Bearer error=\"insufficient_scope\", scope=\"{}\", resource_metadata=\"{}\"",
                scopes.join(" "),
                mcp.resource_metadata()
            );
            with_challenge(response(StatusCode::FORBIDDEN), &challenge)
        }
        None => {
            let mut response = response(status);
            let headers = response.headers_mut();
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            cors(response)
        }
    }
}

/// The bearer token of the request. `Err` when an `Authorization` header
/// is there but is not one bearer token. Nothing else is looked at: not
/// the query string, not the cookie.
fn bearer(headers: &HeaderMap) -> Result<Option<&str>, ()> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    let value = value.to_str().map_err(|_| ())?;
    let (scheme, token) = value.split_once(' ').ok_or(())?;
    let token = token.trim();
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return Err(());
    }
    Ok(Some(token))
}

/// The value of an MCP request header, as received. `Err` if it is there
/// more than once or is not text.
fn text_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    std::str::from_utf8(value.as_bytes())
        .map(Some)
        .map_err(|_| ())
}

fn problem(status: StatusCode, error: &str, description: &str) -> Response {
    let body = json!({"error": error, "error_description": description});
    let mut response = (status, Json(body)).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    cors(response)
}

/// Whom `token` stands for at this moment, or the answer that it stands
/// for no one: 401 `invalid_token`, like any token that does not work.
async fn authenticate(app: &App, state: &McpState, token: &str) -> Result<Access, Box<Response>> {
    match app.mail.oauth_access(&state.server, token).await {
        Ok(Some(access)) => Ok(access),
        Ok(None) => Err(Box::new(unauthorized(state, true))),
        Err(error) => {
            tracing::error!(%error, "mcp token lookup failed");
            Err(Box::new(problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Internal server error",
            )))
        }
    }
}

async fn mcp(State(app): State<App>, request: Request) -> Response {
    let state = match admit(&app, request.method(), Method::POST) {
        Ok(state) => state,
        Err(response) => return *response,
    };
    let (parts, body) = request.into_parts();
    let token = match bearer(&parts.headers) {
        Ok(Some(token)) => token,
        Ok(None) => return unauthorized(state, false),
        Err(()) => return unauthorized(state, true),
    };
    // No limit on tokens that do not work: an expired token is how every
    // client learns to refresh, and assistants reach us from addresses
    // their users share. An unknown token costs one primary-key miss.
    let access = match authenticate(&app, state, token).await {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if !state.requests.try_acquire(&access.grant_id, 1) {
        let mut response = problem(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many requests for this connection",
        );
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        return response;
    }
    let declared = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let too_large = || {
        problem(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_large",
            "The request body is larger than 1 MiB",
        )
    };
    if declared.is_some_and(|length| length > MAX_BODY as u64) {
        return too_large();
    }
    let Ok(body) = to_bytes(body, MAX_BODY).await else {
        return too_large();
    };
    let header = |name: &str| text_header(&parts.headers, name);
    let (Ok(protocol_version), Ok(method), Ok(name)) = (
        header("mcp-protocol-version"),
        header("mcp-method"),
        header("mcp-name"),
    ) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "An MCP header is repeated or is not text",
        );
    };
    // The body can take a while to arrive, and the user may disconnect the
    // app meanwhile: the check above only kept unknown callers from
    // uploading. Who acts is whoever the token stands for now. The request
    // was already counted against its grant, so it is not counted again.
    let access = match authenticate(&app, state, token).await {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let caller = rp_mcp::Caller {
        account: &access.account,
        client_id: &access.client_id,
        client_name: &access.client_name,
        grant_id: &access.grant_id,
        scopes: &access.scopes,
    };
    let headers = rp_mcp::Headers {
        protocol_version,
        method,
        name,
    };
    let reply = rp_mcp::handle(&app.mail, app.domains(), &caller, &headers, &body).await;
    respond(state, reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &[u8])]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(*name, HeaderValue::from_bytes(value).unwrap());
        }
        headers
    }

    #[test]
    fn only_one_bearer_token_authenticates() {
        assert_eq!(bearer(&HeaderMap::new()), Ok(None));
        let one = |value: &'static [u8]| headers(&[("authorization", value)]);
        assert_eq!(bearer(&one(b"Bearer abc")), Ok(Some("abc")));
        assert_eq!(bearer(&one(b"bearer abc")), Ok(Some("abc")));
        assert_eq!(bearer(&one(b"BEARER  abc ")), Ok(Some("abc")));
        for bad in [
            &b"Bearer"[..],
            b"Bearer ",
            b"Basic YTpi",
            b"abc",
            b"Token abc",
            b"Bearer \xff",
        ] {
            let mut map = HeaderMap::new();
            map.insert("authorization", HeaderValue::from_bytes(bad).unwrap());
            assert_eq!(bearer(&map), Err(()), "{bad:?}");
        }
        let two = headers(&[
            ("authorization", b"Bearer a"),
            ("authorization", b"Bearer b"),
        ]);
        assert_eq!(bearer(&two), Err(()));
    }

    #[test]
    fn mcp_headers_pass_as_received() {
        let map = headers(&[
            ("mcp-method", b"tools/call"),
            ("mcp-name", b"=?base64?c2VuZA==?="),
            ("mcp-protocol-version", "caf\u{e9}".as_bytes()),
        ]);
        assert_eq!(text_header(&map, "mcp-method"), Ok(Some("tools/call")));
        assert_eq!(
            text_header(&map, "mcp-name"),
            Ok(Some("=?base64?c2VuZA==?="))
        );
        assert_eq!(
            text_header(&map, "mcp-protocol-version"),
            Ok(Some("caf\u{e9}"))
        );
        assert_eq!(text_header(&map, "mcp-session-id"), Ok(None));
        let bytes = headers(&[("mcp-name", b"\xff\xfe")]);
        assert_eq!(text_header(&bytes, "mcp-name"), Err(()));
        let twice = headers(&[("mcp-method", b"a"), ("mcp-method", b"b")]);
        assert_eq!(text_header(&twice, "mcp-method"), Err(()));
    }
}
