//! RFC 9457 problem documents. `code` is the stable part the webmail
//! translates; `title` is English for logs.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

#[derive(Debug)]
pub struct Problem {
    status: StatusCode,
    body: Map<String, Value>,
}

impl Problem {
    pub fn new(status: StatusCode, code: &'static str, title: &'static str) -> Self {
        let mut body = Map::new();
        body.insert("type".into(), json!("about:blank"));
        body.insert("title".into(), json!(title));
        body.insert("status".into(), json!(status.as_u16()));
        body.insert("code".into(), json!(code));
        Self { status, body }
    }

    /// A JMAP request-level error (RFC 8620 §3.6.1): its `type` is a URN.
    pub fn jmap(status: u16, kind: &str, detail: &str) -> Self {
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut body = Map::new();
        body.insert("type".into(), json!(kind));
        body.insert("status".into(), json!(status.as_u16()));
        body.insert("detail".into(), json!(detail));
        Self { status, body }
    }

    pub fn with(mut self, key: &str, value: Value) -> Self {
        self.body.insert(key.into(), value);
        self
    }

    pub fn auth_required() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "auth.required",
            "Authentication required",
        )
    }

    pub fn invalid_credentials() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "auth.invalid_credentials",
            "Invalid credentials",
        )
    }

    pub fn rate_limited() -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "auth.rate_limited",
            "Too many failed logins",
        )
    }

    pub fn missing_csrf_header() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "csrf.missing_header",
            "Missing X-RustPost-Request header",
        )
    }

    pub fn bad_origin() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "csrf.bad_origin",
            "Origin does not match",
        )
    }

    pub fn invalid(title: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "request.invalid", title)
    }

    /// The contract has no separate code for size; the status tells them
    /// apart.
    pub fn too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request.invalid",
            "Request body too large",
        )
    }

    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", "Not found")
    }

    pub fn method_not_allowed() -> Self {
        Self::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "request.invalid",
            "Method not allowed",
        )
    }

    /// Logs the cause; the client only learns that something failed.
    pub fn server_error(error: impl std::fmt::Display) -> Self {
        tracing::error!(%error, "http request failed");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server.error",
            "Internal server error",
        )
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let body = Value::Object(self.body).to_string();
        let mut response = (self.status, body).into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        if self.status == StatusCode::METHOD_NOT_ALLOWED {
            headers.insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        }
        response
    }
}
