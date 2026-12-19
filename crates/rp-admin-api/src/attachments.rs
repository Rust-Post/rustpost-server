//! The "Blocked attachments" section of docs/admin-api.md
//! (docs/attachments.md 6): a domain's policy, read and saved by
//! compare-and-set on its revision. Validation lives in
//! `rp_mail::attachments`.

use crate::Admin;
use crate::auth::Authz;
use crate::error::{ApiError, FieldError, Problem};
use crate::extract::JsonBody;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use rp_mail::attachments::{
    AttachmentPolicy as PolicyRecord, AttachmentPolicyChange, DEFAULT_BLOCKED, PolicyError,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

type Result<T> = std::result::Result<T, ApiError>;

const CSRF_DESCRIPTION: &str = "Must be `1` on every request that changes state.";

/// A domain's blocked attachment types.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentPolicy {
    pub domain: String,
    /// Off: nothing is refused for its type or for a password.
    pub enabled: bool,
    /// The list is the built-in one, and follows it as it changes.
    pub use_defaults: bool,
    /// The list in force, sorted.
    #[schema(example = json!(["bat", "exe", "js"]))]
    pub extensions: Vec<String>,
    /// Archives protected by a password are refused too.
    pub block_encrypted: bool,
    /// The built-in list, sorted.
    pub defaults: Vec<&'static str>,
    /// 0 until the first save; send it back as `expectedRevision`.
    pub revision: i64,
    /// When it was last saved (RFC 3339); null before the first save.
    #[schema(example = "2026-12-17T09:00:00Z")]
    pub updated_at: Option<String>,
    /// The `saveId` of the save that gave `revision`; null before the
    /// first save, or when that save sent none.
    #[schema(example = "k3J9-save_01")]
    pub save_id: Option<String>,
}

impl From<PolicyRecord> for AttachmentPolicy {
    fn from(r: PolicyRecord) -> Self {
        Self {
            domain: r.domain,
            enabled: r.enabled,
            use_defaults: r.use_defaults,
            extensions: r.extensions,
            block_encrypted: r.block_encrypted,
            defaults: DEFAULT_BLOCKED.to_vec(),
            revision: r.revision,
            updated_at: r.updated_at.map(crate::model::timestamp),
            save_id: r.save_id,
        }
    }
}

/// The whole policy, saved only if it is still at `expectedRevision`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAttachmentPolicy {
    pub enabled: bool,
    pub use_defaults: bool,
    /// Required when `useDefaults` is false (`value.required`; `null` is
    /// as left out), ignored when it is true (but still absent, null or a
    /// list of strings). Trimmed, lower-cased, a leading dot removed,
    /// duplicates dropped; each 1 to 32 ASCII characters of `a-z`, `0-9`,
    /// `-` and `_`; at most 500.
    #[serde(default)]
    #[schema(example = json!(["exe", ".JS"]))]
    pub extensions: Option<Vec<String>>,
    pub block_encrypted: bool,
    /// The `revision` the change was made from: an integer from 0 to
    /// 2^64 - 1 (422 `value.invalid` otherwise); 0 when no policy is
    /// stored, which creates one on the domain as it is now.
    pub expected_revision: u64,
    /// The client's id for this save: 1 to 64 characters of `A-Z`, `a-z`,
    /// `0-9`, `_` and `-` (422 `value.invalid` otherwise). The answer, and
    /// every read until the next save, carry it as `saveId`: a client that
    /// lost the answer reads the policy and knows by it whether the current
    /// revision came from its save. A save without one clears it.
    #[serde(default)]
    #[schema(example = "k3J9-save_01")]
    pub save_id: Option<String>,
}

impl From<PolicyError> for ApiError {
    fn from(error: PolicyError) -> Self {
        match error {
            PolicyError::NotFound => ApiError::not_found(),
            PolicyError::InvalidExtension(i) => ApiError::invalid(vec![FieldError::new(
                format!("extensions[{i}]"),
                "extension.invalid",
            )]),
            PolicyError::TooManyExtensions => ApiError::field("extensions", "value.range"),
            PolicyError::InvalidSaveId => ApiError::field("saveId", "value.invalid"),
            PolicyError::Changed => ApiError::new(
                StatusCode::CONFLICT,
                "attachments.changed",
                "The policy changed since it was read; read it again",
            ),
            PolicyError::Mail(error) => ApiError::server(error),
        }
    }
}

/// A domain's blocked attachment types (server_admin; domain_admin of it).
#[utoipa::path(
    get, path = "/api/admin/domains/{name}/attachments", tag = "attachments",
    params(("name" = String, Path, description = "The domain")),
    responses(
        (status = 200, body = AttachmentPolicy),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn get_policy(
    State(admin): State<Admin>,
    authz: Authz,
    Path(name): Path<String>,
) -> Result<Json<AttachmentPolicy>> {
    let name = domain_of_path(name);
    authz.require_domain(&name)?;
    Ok(Json(admin.mail.attachment_policy(&name).await?.into()))
}

/// Replaces a domain's blocked attachment types (server_admin;
/// domain_admin of it), if nobody saved them since `expectedRevision`.
#[utoipa::path(
    put, path = "/api/admin/domains/{name}/attachments", tag = "attachments",
    params(
        ("name" = String, Path, description = "The domain"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    request_body = UpdateAttachmentPolicy,
    responses(
        (status = 200, body = AttachmentPolicy),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`attachments.changed`: saved by someone else since \
         `expectedRevision`", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `extension.invalid` (on \
         `extensions[i]`, the first bad one), `value.range` (more than 500), \
         `value.required` (no `extensions` with `useDefaults` false, or a missing field), \
         `value.invalid` (on `saveId`, or a field of the wrong type, `extensions` too when \
         `useDefaults` is true)",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn update_policy(
    State(admin): State<Admin>,
    authz: Authz,
    Path(name): Path<String>,
    body: std::result::Result<JsonBody<UpdateAttachmentPolicy>, ApiError>,
) -> Result<Json<AttachmentPolicy>> {
    let name = domain_of_path(name);
    authz.require_domain(&name)?;
    // An unknown domain is 404 whatever the body says: the resource does
    // not exist (docs/attachments.md 6). The save finds it gone too, if
    // it is deleted after this.
    admin.mail.attachment_policy(&name).await?;
    let JsonBody(body) = body?;
    let extensions = match (body.use_defaults, body.extensions) {
        (true, list) => list.unwrap_or_default(),
        (false, Some(list)) => list,
        (false, None) => return Err(ApiError::field("extensions", "value.required")),
    };
    let change = AttachmentPolicyChange {
        enabled: body.enabled,
        use_defaults: body.use_defaults,
        extensions,
        block_encrypted: body.block_encrypted,
        expected_revision: i64::try_from(body.expected_revision).unwrap_or(i64::MAX),
        save_id: body.save_id,
    };
    Ok(Json(
        admin
            .mail
            .update_attachment_policy(&name, change)
            .await?
            .into(),
    ))
}

/// The domain a path names, read the way the lookup reads it (lower case,
/// one trailing dot dropped), so that permission and lookup agree on it.
fn domain_of_path(name: String) -> String {
    rp_mail::admin::normalize_domain(&name).unwrap_or(name)
}
