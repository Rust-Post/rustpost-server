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

/// Largest request body accepted. The tool schemas count characters, and
/// JSON may spell each one as a `\u` escape: six bytes, twelve for a
/// character outside the BMP (a surrogate pair). The largest arguments the
/// schemas admit, all twelve-byte escapes, are about 3.2 MiB (`send_email`:
/// 200,000 body characters and 300 recipients of 254), so a limit below
/// that would refuse calls that are valid by the schema the client was
/// shown. The test `every_tool_call_fits_the_body_limit` rebuilds that
/// worst case from the schemas, so a larger schema fails it.
pub(crate) const MAX_BODY: usize = 4 * 1024 * 1024;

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
///
/// The challenge names every scope of the catalogue. An MCP client asks for
/// the scopes of this challenge before `scopes_supported`, and `tools/list`
/// shows only the tools its token allows, so a scope left out here is one
/// the client never learns to ask for. The consent page lets the user untick
/// any of them, and leaves `mail:send` unticked until the user ticks it.
fn unauthorized(mcp: &McpState, token_sent: bool) -> Response {
    let error = if token_sent {
        "error=\"invalid_token\", "
    } else {
        ""
    };
    let challenge = format!(
        "Bearer {error}resource_metadata=\"{}\", scope=\"{}\"",
        mcp.resource_metadata(),
        mcp.server.scopes.join(" ")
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
            &format!("The request body is larger than {} MiB", MAX_BODY >> 20),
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
pub(crate) mod tests {
    use super::*;
    use serde_json::Value;

    /// What a request needs around a tool's arguments: the JSON-RPC
    /// envelope, the id and, in 2026-07-28, `_meta` with the client's
    /// capabilities.
    const ENVELOPE_ROOM: usize = 64 * 1024;

    /// `text` as a JSON string in which every UTF-16 unit is a `\u` escape:
    /// the longest spelling JSON allows.
    fn escaped(text: &str) -> String {
        let units: String = text
            .encode_utf16()
            .map(|unit| format!("\\u{unit:04x}"))
            .collect();
        format!("\"{units}\"")
    }

    /// The longest JSON text that `schema` admits: every property present,
    /// every array and string at its limit, and every string character one
    /// outside the BMP, escaped as a surrogate pair (twelve bytes).
    /// Whitespace and padded numbers (`20.000`) are left out: they can make
    /// any text as long as anyone likes. `None` wherever the schema admits
    /// values without a bound on their length, which no tool may: a string
    /// or an array without a maximum, an object that takes unknown members
    /// (`additionalProperties` not false), a value of any type, or a
    /// non-integer number, whose digits nothing here bounds.
    pub(crate) fn longest(schema: &Value) -> Option<String> {
        if let Some(values) = schema.get("enum").and_then(Value::as_array) {
            return values
                .iter()
                .map(|value| match value {
                    Value::String(text) => escaped(text),
                    other => other.to_string(),
                })
                .max_by_key(String::len);
        }
        let kinds: Vec<&str> = match schema.get("type")? {
            Value::String(kind) => vec![kind.as_str()],
            Value::Array(kinds) => kinds.iter().filter_map(Value::as_str).collect(),
            _ => return None,
        };
        let mut best: Option<String> = None;
        for kind in kinds {
            let text = match kind {
                "object" => {
                    // The schema checker refuses unknown members only then.
                    if schema.get("additionalProperties") != Some(&Value::Bool(false)) {
                        return None;
                    }
                    let mut members = Vec::new();
                    for (name, property) in schema.get("properties")?.as_object()? {
                        members.push(format!("{}:{}", escaped(name), longest(property)?));
                    }
                    format!("{{{}}}", members.join(","))
                }
                "array" => {
                    let count = usize::try_from(schema.get("maxItems")?.as_u64()?).ok()?;
                    let item = longest(schema.get("items")?)?;
                    format!("[{}]", vec![item; count].join(","))
                }
                "string" => {
                    let count = usize::try_from(schema.get("maxLength")?.as_u64()?).ok()?;
                    format!("\"{}\"", "\\ud83d\\ude00".repeat(count))
                }
                // The schema checker takes any i64 within the bounds, and
                // the longest is one of the two ends.
                "integer" => {
                    let bound = |name, default| match schema.get(name) {
                        Some(bound) => bound.as_i64(),
                        None => Some(default),
                    };
                    let low = bound("minimum", i64::MIN)?.to_string();
                    let high = bound("maximum", i64::MAX)?.to_string();
                    if low.len() > high.len() { low } else { high }
                }
                "boolean" => "false".to_owned(),
                "null" => "null".to_owned(),
                _ => return None,
            };
            if best.as_ref().is_none_or(|best| text.len() > best.len()) {
                best = Some(text);
            }
        }
        best
    }

    /// A handshake-era `tools/call` of `tool` with the longest arguments
    /// its schema admits.
    pub(crate) fn longest_call(tool: &rp_mcp::tool::Tool) -> String {
        let arguments = longest(&(tool.input_schema)())
            .unwrap_or_else(|| panic!("{}: an argument has no upper limit", tool.name));
        format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"{}","arguments":{arguments}}}}}"#,
            tool.name
        )
    }

    #[test]
    fn every_tool_call_fits_the_body_limit() {
        let mut largest = 0;
        for tool in rp_mcp::tool::all() {
            let schema = (tool.input_schema)();
            let arguments = longest(&schema)
                .unwrap_or_else(|| panic!("{}: an argument has no upper limit", tool.name));
            // What was built is a call the tool must take.
            let value: Value = serde_json::from_str(&arguments).unwrap();
            rp_mcp::schema::validate(&schema, &value)
                .unwrap_or_else(|why| panic!("{}: {why}", tool.name));
            assert!(
                arguments.len() + ENVELOPE_ROOM <= MAX_BODY,
                "{}: {} bytes of arguments",
                tool.name,
                arguments.len()
            );
            largest = largest.max(arguments.len());
        }
        // The compose tools are the largest, at about 3.2 MiB.
        assert!(largest > 3 * 1024 * 1024, "{largest}");
    }

    /// Whatever would let a call grow without bound has no longest call,
    /// so a tool that admitted it would fail the test above.
    #[test]
    fn an_unbounded_schema_has_no_longest_call() {
        let bounded = serde_json::json!({
            "type": "object",
            "properties": {
                "text": { "type": "string", "maxLength": 1 },
                "list": { "type": "array", "maxItems": 2, "items": { "type": "boolean" } },
                "count": { "type": ["integer", "null"], "minimum": 0 },
            },
            "additionalProperties": false,
        });
        let text = longest(&bounded).unwrap();
        let value: Value = serde_json::from_str(&text).unwrap();
        rp_mcp::schema::validate(&bounded, &value).unwrap();
        assert_eq!(value["count"], i64::MAX);
        let negative = serde_json::json!({ "type": "integer", "maximum": 5 });
        assert_eq!(longest(&negative).unwrap(), i64::MIN.to_string());
        let unbounded = |path: &str, replacement: Value| {
            let mut schema = bounded.clone();
            *schema.pointer_mut(path).unwrap() = replacement;
            schema
        };
        for schema in [
            unbounded("/additionalProperties", Value::Bool(true)),
            unbounded("/properties/text", serde_json::json!({ "type": "string" })),
            unbounded("/properties/list/maxItems", Value::Null),
            unbounded("/properties/count", serde_json::json!({ "type": "number" })),
            unbounded(
                "/properties/count",
                serde_json::json!({ "description": "any" }),
            ),
        ] {
            assert_eq!(longest(&schema), None, "{schema}");
        }
        let mut open = bounded.clone();
        open.as_object_mut().unwrap().remove("additionalProperties");
        assert_eq!(longest(&open), None);
    }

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
