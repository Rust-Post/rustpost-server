//! The "Content filter: Rspamd" section of docs/admin-api.md: the
//! connection test the console runs before and after saving the Rspamd
//! settings. Server admins only.
//!
//! The test reaches the URL the administrator typed, from the server, and
//! answers with what happened. It never sends a message: `GET /ping` on the
//! worker and, when the controller will be used (learning on or a password
//! set), `GET /stat` on the controller, both at once and for at most 10 s.
//! A saved password is sent only to the hosts it was saved for.

use crate::Admin;
use crate::auth::Authz;
use crate::error::{ApiError, FieldError, Problem};
use crate::extract::OptionalJsonBody;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use rp_spam::engine::BoxFuture;
use rp_spam::settings::{self, REDACTED};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

type Result<T> = std::result::Result<T, ApiError>;

/// The longest the test waits for Rspamd, whatever `timeoutMs` says.
const MAX_TEST_MS: u64 = 10_000;

/// Where the content filter's saved settings come from (`rp-mail`'s
/// persistence of `spam_engine_settings`).
pub trait SpamSettingsSource: Send + Sync + 'static {
    /// The saved settings; the defaults when none were ever saved.
    fn load(&self) -> BoxFuture<'_, std::result::Result<rp_spam::Settings, String>>;
}

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "engine.unavailable",
        "This server runs without the content filter engine",
    )
}

/// What to test. Without a body, the saved settings.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RspamdTestRequest {
    /// The whole `rspamd` section of the engine settings, as the console
    /// is about to save it. Fields left out take their defaults; a
    /// `password` of `"********"` keeps the saved password, but only with
    /// the saved `url` and `controllerUrl` (else `rspamd.password`
    /// `value.required`).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub rspamd: Option<serde_json::Value>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RspamdControllerTest {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RspamdTest {
    /// The worker answered `/ping`.
    pub ok: bool,
    /// How long the worker took to answer, in milliseconds.
    pub latency_ms: u64,
    /// Rspamd's version, when it says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The controller's check, when learning is on or a password is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller: Option<RspamdControllerTest>,
    /// Why the worker did not answer. Names the host, never the password.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Reads the `rspamd` section the console sent.
fn candidate(
    value: serde_json::Value,
    saved: &settings::Rspamd,
) -> std::result::Result<settings::Rspamd, ApiError> {
    let mut rspamd: settings::Rspamd =
        serde_path_to_error::deserialize(value).map_err(|error| {
            // The path names the unknown field itself, when that is the
            // error.
            let path = error.path().to_string();
            let field = if path == "." {
                "rspamd".to_owned()
            } else {
                format!("rspamd.{path}")
            };
            let unknown = error.inner().to_string().starts_with("unknown field");
            ApiError::field(
                &field,
                if unknown {
                    "field.unknown"
                } else {
                    "value.invalid"
                },
            )
        })?;
    if rspamd.password == REDACTED {
        // The saved password goes only to the hosts it was saved for.
        if !saved.password.is_empty() && !saved.same_hosts(&rspamd) {
            return Err(ApiError::field("rspamd.password", "value.required"));
        }
        rspamd.password = saved.password.clone();
    }
    Ok(rspamd)
}

/// Tests the connection to Rspamd with the saved settings, or with the
/// `rspamd` section in the body (server_admin).
#[utoipa::path(
    post, path = "/api/admin/antispam/engine/rspamd/test", tag = "antispam",
    params(("X-RustPost-Request" = String, Header,
            description = "Must be `1` on every request that changes state.")),
    request_body(content = RspamdTestRequest, description = "Optional"),
    responses(
        (status = 200, description = "The test ran; `ok` says whether Rspamd answered",
         body = RspamdTest),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`engine.unavailable`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `rspamd.*` fields: \
                                      `value.required`, `url.invalid`, `value.range`, \
                                      `value.invalid` or `field.unknown`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn test_rspamd(
    State(admin): State<Admin>,
    authz: Authz,
    OptionalJsonBody(body): OptionalJsonBody<RspamdTestRequest>,
) -> Result<Json<RspamdTest>> {
    authz.require_server_admin()?;
    let source = admin.spam_settings.clone().ok_or_else(unavailable)?;
    let saved = source.load().await.map_err(ApiError::server)?;
    let rspamd = match body.rspamd {
        Some(value) => candidate(value, &saved.rspamd)?,
        None => saved.rspamd.clone(),
    };
    let mut errors: Vec<FieldError> = Vec::new();
    if rspamd.url.trim().is_empty() {
        errors.push(FieldError::new("rspamd.url", "value.required"));
    }
    let check = rp_spam::Settings {
        rspamd: rspamd.clone(),
        ..saved
    };
    errors.extend(
        check
            .validate()
            .into_iter()
            .filter(|e| e.field.starts_with("rspamd."))
            .filter(|e| !(e.field == "rspamd.url" && rspamd.url.trim().is_empty()))
            .map(|e| FieldError::new(e.field, e.code)),
    );
    if !errors.is_empty() {
        return Err(ApiError::invalid(errors));
    }
    // The console waits for this answer: each request gets at most
    // MAX_TEST_MS, and the worker and the controller are asked at once.
    let mut rspamd = rspamd;
    rspamd.timeout_ms = rspamd.timeout_ms.min(MAX_TEST_MS);
    let ping = rp_spam::rspamd::Client::new().ping(&rspamd).await;
    Ok(Json(RspamdTest {
        ok: ping.ok,
        latency_ms: u64::try_from(ping.latency.as_millis()).unwrap_or(u64::MAX),
        version: ping.version,
        controller: ping.controller.map(|c| RspamdControllerTest {
            ok: c.ok,
            error: c.error,
        }),
        error: ping.error,
    }))
}
