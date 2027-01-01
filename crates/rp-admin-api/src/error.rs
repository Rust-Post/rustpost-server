//! RFC 9457 problem documents, shaped like the rest of the web API
//! (docs/web-api.md), plus `errors` for field validation.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rp_mail::AdminError;
use serde::Serialize;
use utoipa::ToSchema;

/// An error answer. `code` is stable; `title` is English, for logs.
#[derive(Debug, Serialize, ToSchema)]
#[schema(example = json!({
    "type": "about:blank", "title": "Invalid request", "status": 422,
    "code": "request.invalid",
    "errors": [{"field": "address", "code": "address.taken"}]
}))]
pub struct Problem {
    /// Always `about:blank`.
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub title: &'static str,
    pub status: u16,
    /// `auth.required`, `admin.forbidden`, `request.invalid`, `not_found`,
    /// `domain.not_empty`, `alias.primary`, `admin.last_server_admin`,
    /// `dkim.pending_exists`, `dkim.not_published`, `dkim.not_pending`,
    /// `dkim.active`, `sender.limit`, `antispam.unavailable`,
    /// `csrf.missing_header`, `csrf.bad_origin`, `attachments.changed`,
    /// `branding.changed`, `settings.changed` or `server.error`; for
    /// certificates `tls.managed_by_file`, `tls.not_acme`,
    /// `tls.dane_key_change`, `tls.key_switch_early`, `tls.key_changed`,
    /// `tls.changed`, `tls.settings_changed`, `tls.invalid`,
    /// `tls.dns_failed`, `acme.rate_limited`, `acme.terms` or `acme.unreachable`.
    pub code: &'static str,
    /// Why, in English, where the code alone does not say: `tls.invalid`
    /// and `acme.unreachable`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Only on 422 `request.invalid`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<FieldError>>,
}

/// One rejected field of a request body or query.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
pub struct FieldError {
    /// The field's name in the request, such as `address` or `quotaBytes`.
    pub field: String,
    /// `address.taken`, `address.invalid`, `domain.unknown`, `domain.taken`,
    /// `domain.invalid`, `password.weak`, `user.unknown`, `grant.invalid`,
    /// `value.required` or `value.invalid`; for antispam also
    /// `threshold.range`, `threshold.order`, `signal.unknown`,
    /// `weight.range`, `preset.unknown`, `zone.invalid`, `zone.taken`,
    /// `dqs.unsupported`, `dqs.invalid`, `code.invalid`, `code.order`,
    /// `cidr.invalid`, `sender.duplicate` or `lookup.invalid`; for blocked
    /// attachments `extension.invalid` and `value.range`; for branding
    /// `image.invalid` and `image.too_large`; for the server settings
    /// `network.too_wide`, `network.duplicate` and `network.limit`.
    pub code: String,
}

impl FieldError {
    pub fn new(field: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            code: code.into(),
        }
    }
}

/// A problem, and the `Retry-After` seconds of a 429.
#[derive(Debug)]
pub struct ApiError(Problem, Option<u64>);

impl ApiError {
    /// The stable code, as the answer carries it.
    pub fn code(&self) -> &'static str {
        self.0.code
    }

    /// The code, with the detail when there is one: for the command line.
    pub fn describe(&self) -> String {
        match &self.0.detail {
            Some(detail) => format!("{}: {detail}", self.0.code),
            None => self.0.code.to_owned(),
        }
    }

    pub fn new(status: StatusCode, code: &'static str, title: &'static str) -> Self {
        Self(
            Problem {
                kind: "about:blank",
                title,
                status: status.as_u16(),
                code,
                detail: None,
                errors: None,
            },
            None,
        )
    }

    /// Adds `detail`.
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.0.detail = Some(detail.into());
        self
    }

    /// The certificate and ACME codes (docs/acme.md 11).
    pub fn tls(code: &'static str) -> Self {
        let (status, title) = match code {
            "tls.managed_by_file" => (
                StatusCode::CONFLICT,
                "The configuration file manages the certificate",
            ),
            "tls.not_acme" => (
                StatusCode::CONFLICT,
                "The certificate does not come from ACME",
            ),
            "tls.dane_key_change" => (
                StatusCode::CONFLICT,
                "No published TLSA record accepts the new certificate",
            ),
            "tls.key_switch_early" => (
                StatusCode::CONFLICT,
                "The staged key's TLSA record is not in DNS long enough yet",
            ),
            "tls.key_changed" => (
                StatusCode::CONFLICT,
                "The staged key is not the one the request names",
            ),
            "tls.settings_changed" => (
                StatusCode::CONFLICT,
                "The settings changed since they were read; read them again",
            ),
            "tls.changed" => (
                StatusCode::CONFLICT,
                "The served certificate kept changing; try again",
            ),
            "tls.invalid" => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "The certificate cannot be used",
            ),
            "acme.terms" => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "The authority's terms must be agreed to",
            ),
            "acme.unreachable" => (StatusCode::BAD_GATEWAY, "The ACME directory cannot be read"),
            "tls.dns_failed" => (
                StatusCode::BAD_GATEWAY,
                "The TLSA records cannot be looked up now; try again",
            ),
            _ => (StatusCode::CONFLICT, "Conflict"),
        };
        Self::new(status, code, title)
    }

    /// `acme.rate_limited`, to be tried again in `retry_after` seconds.
    pub fn rate_limited(retry_after: u64) -> Self {
        let mut error = Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "acme.rate_limited",
            "Too many certificate orders; try again later",
        );
        error.1 = Some(retry_after.max(1));
        error
    }

    pub fn auth_required() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "auth.required",
            "Authentication required",
        )
    }

    pub fn forbidden() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "admin.forbidden",
            "Not allowed for this account",
        )
    }

    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", "Not found")
    }

    /// A request the server cannot read at all: not JSON, or a bad query.
    pub fn bad_request(title: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "request.invalid", title)
    }

    pub fn too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request.invalid",
            "Request body too large",
        )
    }

    pub fn method_not_allowed() -> Self {
        Self::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "request.invalid",
            "Method not allowed",
        )
    }

    pub fn invalid(errors: Vec<FieldError>) -> Self {
        let mut error = Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.invalid",
            "Invalid request",
        );
        error.0.errors = Some(errors);
        error
    }

    pub fn field(field: &str, code: &str) -> Self {
        Self::invalid(vec![FieldError::new(field, code)])
    }

    pub fn conflict(code: &'static str) -> Self {
        let title = match code {
            "domain.not_empty" => "The domain still has users or aliases",
            "alias.primary" => "A user's primary address cannot be deleted",
            "admin.last_server_admin" => "The last server_admin grant cannot be removed",
            "dkim.pending_exists" => "That algorithm already has a pending key",
            "dkim.not_published" => "DNS does not show the key's record",
            "dkim.not_pending" => "Only a pending key can be activated",
            "dkim.active" => "The active key cannot be deleted",
            _ => "Conflict",
        };
        Self::new(StatusCode::CONFLICT, code, title)
    }

    /// Logs the cause; the client only learns that something failed.
    pub fn server(error: impl std::fmt::Display) -> Self {
        tracing::error!(%error, "admin request failed");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server.error",
            "Internal server error",
        )
    }

    #[cfg(test)]
    pub fn problem(&self) -> &Problem {
        &self.0
    }
}

impl From<rp_mail::MailError> for ApiError {
    fn from(error: rp_mail::MailError) -> Self {
        Self::server(error)
    }
}

impl From<AdminError> for ApiError {
    fn from(error: AdminError) -> Self {
        match error {
            AdminError::Invalid(errors) => Self::invalid(
                errors
                    .into_iter()
                    .map(|e| FieldError::new(e.field, e.code))
                    .collect(),
            ),
            AdminError::NotFound => Self::not_found(),
            AdminError::Conflict(code) => Self::conflict(code),
            AdminError::Mail(error) => Self::server(error),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.0.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = serde_json::to_string(&self.0).unwrap_or_default();
        let mut response = (status, body).into_response();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        if let Some(seconds) = self.1 {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }
}
