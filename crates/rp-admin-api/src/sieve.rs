//! The "Mail filters" section of docs/admin-api.md (docs/sieve.md 6.1):
//! server settings, per-domain overrides, and a read-only view of a
//! user's filters with the switch to pause them. Validation lives in
//! `rp_mail::sieve`.

use crate::Admin;
use crate::auth::Authz;
use crate::error::{ApiError, Problem};
use crate::extract::{JsonBody, OptionalJsonBody, double_option};
use crate::model::timestamp;
use axum::Json;
use axum::extract::{Path, State};
use rp_core::AccountId;
use rp_mail::sieve::{
    DomainSieveChange, DomainSieveSettings as DomainRecord, SieveSettings as SettingsRecord,
    SieveSettingsChange, UserFilters as FiltersRecord,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

type Result<T> = std::result::Result<T, ApiError>;

const CSRF_DESCRIPTION: &str = "Must be `1` on every request that changes state.";

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SieveSettings {
    /// Filters run at delivery.
    pub enabled: bool,
    /// The ManageSieve service accepts connections.
    pub manage_sieve: bool,
    /// 1024 to 1048576.
    pub max_script_bytes: u64,
    /// 1 to 100.
    pub max_scripts: u32,
    /// `any`, `local` or `off`.
    #[schema(examples("any", "local", "off"))]
    pub redirect: &'static str,
    /// 0 to 10.
    pub max_redirects_per_message: u32,
    /// 0 to 10000, per account.
    pub max_redirects_per_day: u32,
    /// Out of office and the `vacation` action allowed.
    pub vacation: bool,
    /// Read-only: this node's `[managesieve] listen`, or null.
    pub listener: Option<String>,
}

fn settings(record: SettingsRecord, listener: Option<String>) -> SieveSettings {
    SieveSettings {
        enabled: record.enabled,
        manage_sieve: record.manage_sieve,
        max_script_bytes: record.max_script_bytes,
        max_scripts: record.max_scripts,
        redirect: record.redirect.as_str(),
        max_redirects_per_message: record.max_redirects_per_message,
        max_redirects_per_day: record.max_redirects_per_day,
        vacation: record.vacation,
        listener,
    }
}

/// Fields left out keep their value.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSieveSettings {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub manage_sieve: Option<bool>,
    #[serde(default)]
    pub max_script_bytes: Option<u64>,
    #[serde(default)]
    pub max_scripts: Option<u32>,
    #[serde(default)]
    pub redirect: Option<String>,
    #[serde(default)]
    pub max_redirects_per_message: Option<u32>,
    #[serde(default)]
    pub max_redirects_per_day: Option<u32>,
    #[serde(default)]
    pub vacation: Option<bool>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveDomainSieve {
    pub enabled: bool,
    pub redirect: &'static str,
    pub max_redirects_per_day: u32,
    pub vacation: bool,
}

/// A domain's overrides (null: the server value) and what is in effect.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DomainSieveSettings {
    pub domain: String,
    pub enabled: Option<bool>,
    pub redirect: Option<&'static str>,
    pub max_redirects_per_day: Option<u32>,
    pub vacation: Option<bool>,
    pub effective: EffectiveDomainSieve,
}

impl From<DomainRecord> for DomainSieveSettings {
    fn from(r: DomainRecord) -> Self {
        Self {
            domain: r.domain,
            enabled: r.enabled,
            redirect: r.redirect.map(|p| p.as_str()),
            max_redirects_per_day: r.max_redirects_per_day,
            vacation: r.vacation,
            effective: EffectiveDomainSieve {
                enabled: r.effective.enabled,
                redirect: r.effective.redirect.as_str(),
                max_redirects_per_day: r.effective.max_redirects_per_day,
                vacation: r.effective.vacation,
            },
        }
    }
}

/// Each field may be `null`: use the server value. Left out: unchanged.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDomainSieve {
    #[serde(default, deserialize_with = "double_option")]
    #[schema(value_type = Option<bool>)]
    pub enabled: Option<Option<bool>>,
    #[serde(default, deserialize_with = "double_option")]
    #[schema(value_type = Option<String>)]
    pub redirect: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    #[schema(value_type = Option<u32>)]
    pub max_redirects_per_day: Option<Option<u32>>,
    #[serde(default, deserialize_with = "double_option")]
    #[schema(value_type = Option<bool>)]
    pub vacation: Option<Option<bool>>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveUserFilters {
    pub enabled: bool,
    pub redirect: &'static str,
    pub vacation: bool,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserScript {
    pub name: String,
    pub active: bool,
    pub size: u64,
    /// Written by the webmail's rule editor.
    pub generated: bool,
    pub updated_at: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ActiveScript {
    pub name: String,
    pub content: String,
    pub error_count: u64,
    pub last_error: Option<String>,
    pub last_error_at: Option<String>,
}

/// Out of office, without its body (the user's own text).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserVacation {
    pub enabled: bool,
    pub from_date: Option<String>,
    pub to_date: Option<String>,
    pub subject: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserFilters {
    pub user_id: String,
    pub suspended: bool,
    pub suspended_by: Option<String>,
    pub suspended_at: Option<String>,
    pub suspend_reason: Option<String>,
    pub effective: EffectiveUserFilters,
    pub scripts: Vec<UserScript>,
    /// Null when no script is active.
    pub active: Option<ActiveScript>,
    pub vacation: UserVacation,
}

impl From<FiltersRecord> for UserFilters {
    fn from(f: FiltersRecord) -> Self {
        let suspension = f.suspension.as_ref();
        Self {
            user_id: f.account.to_string(),
            suspended: suspension.is_some(),
            suspended_by: suspension.and_then(|s| s.by.clone()),
            suspended_at: suspension.map(|s| timestamp(s.at)),
            suspend_reason: suspension.and_then(|s| s.reason.clone()),
            effective: EffectiveUserFilters {
                enabled: f.policy.enabled,
                redirect: f.policy.redirect.as_str(),
                vacation: f.policy.vacation,
            },
            scripts: f
                .scripts
                .iter()
                .map(|s| UserScript {
                    name: s.name.clone(),
                    active: s.is_active,
                    size: s.size,
                    generated: s.generated,
                    updated_at: timestamp(s.updated_at),
                })
                .collect(),
            active: f.active.map(|s| ActiveScript {
                name: s.meta.name,
                content: s.content,
                error_count: s.meta.error_count,
                last_error: s.meta.last_error,
                last_error_at: s.meta.last_error_at.map(timestamp),
            }),
            vacation: UserVacation {
                enabled: f.vacation.is_enabled,
                from_date: f.vacation.from_date.map(timestamp),
                to_date: f.vacation.to_date.map(timestamp),
                subject: f.vacation.subject,
            },
        }
    }
}

#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct SuspendFilters {
    /// Shown to the user; up to 200 characters.
    #[serde(default)]
    pub reason: Option<String>,
}

/// The server's mail filter settings (server_admin).
#[utoipa::path(
    get, path = "/api/admin/sieve/settings", tag = "sieve",
    responses(
        (status = 200, body = SieveSettings),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn get_settings(State(admin): State<Admin>, authz: Authz) -> Result<Json<SieveSettings>> {
    authz.require_server_admin()?;
    let record = admin.mail.sieve_settings().await?;
    Ok(Json(settings(record, admin.sieve_listener.clone())))
}

/// Changes the server's mail filter settings (server_admin). Other nodes
/// follow within a minute.
#[utoipa::path(
    patch, path = "/api/admin/sieve/settings", tag = "sieve",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = UpdateSieveSettings,
    responses(
        (status = 200, body = SieveSettings),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `value.invalid` or `value.range`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn update_settings(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<UpdateSieveSettings>,
) -> Result<Json<SieveSettings>> {
    authz.require_server_admin()?;
    let change = SieveSettingsChange {
        enabled: body.enabled,
        manage_sieve: body.manage_sieve,
        max_script_bytes: body.max_script_bytes,
        max_scripts: body.max_scripts,
        redirect: body.redirect,
        max_redirects_per_message: body.max_redirects_per_message,
        max_redirects_per_day: body.max_redirects_per_day,
        vacation: body.vacation,
    };
    let record = admin.mail.update_sieve_settings(change).await?;
    Ok(Json(settings(record, admin.sieve_listener.clone())))
}

/// A domain's mail filter overrides (server_admin; domain_admin of it).
#[utoipa::path(
    get, path = "/api/admin/domains/{name}/sieve", tag = "sieve",
    params(("name" = String, Path, description = "The domain")),
    responses(
        (status = 200, body = DomainSieveSettings),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn get_domain(
    State(admin): State<Admin>,
    authz: Authz,
    Path(name): Path<String>,
) -> Result<Json<DomainSieveSettings>> {
    authz.require_domain(&name)?;
    Ok(Json(admin.mail.domain_sieve_settings(&name).await?.into()))
}

/// Changes a domain's overrides (server_admin).
#[utoipa::path(
    patch, path = "/api/admin/domains/{name}/sieve", tag = "sieve",
    params(
        ("name" = String, Path, description = "The domain"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    request_body = UpdateDomainSieve,
    responses(
        (status = 200, body = DomainSieveSettings),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `value.invalid` or `value.range`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn update_domain(
    State(admin): State<Admin>,
    authz: Authz,
    Path(name): Path<String>,
    JsonBody(body): JsonBody<UpdateDomainSieve>,
) -> Result<Json<DomainSieveSettings>> {
    authz.require_server_admin()?;
    let change = DomainSieveChange {
        enabled: body.enabled,
        redirect: body.redirect,
        max_redirects_per_day: body.max_redirects_per_day,
        vacation: body.vacation,
    };
    Ok(Json(
        admin
            .mail
            .update_domain_sieve_settings(&name, change)
            .await?
            .into(),
    ))
}

async fn checked_user(admin: &Admin, authz: &Authz, id: &str) -> Result<AccountId> {
    let id: AccountId = id.parse().map_err(|_| ApiError::not_found())?;
    let info = admin.mail.user(id).await?.ok_or_else(ApiError::not_found)?;
    if !authz.can_view(&info) {
        return Err(ApiError::forbidden());
    }
    Ok(id)
}

/// A user's filters, read-only (server_admin; domain_admin of the user's
/// domain). The out-of-office body is not shown.
#[utoipa::path(
    get, path = "/api/admin/users/{id}/sieve", tag = "sieve",
    params(("id" = String, Path, description = "The user's id")),
    responses(
        (status = 200, body = UserFilters),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn get_user(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
) -> Result<Json<UserFilters>> {
    let id = checked_user(&admin, &authz, &id).await?;
    Ok(Json(admin.mail.user_filters(id).await?.into()))
}

/// Pauses the user's filters and out of office; everything stays stored
/// and the user sees the reason.
#[utoipa::path(
    put, path = "/api/admin/users/{id}/sieve/suspension", tag = "sieve",
    params(
        ("id" = String, Path, description = "The user's id"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    request_body = SuspendFilters,
    responses(
        (status = 200, body = UserFilters),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `value.invalid` (reason)",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn suspend(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
    OptionalJsonBody(body): OptionalJsonBody<SuspendFilters>,
) -> Result<Json<UserFilters>> {
    let id = checked_user(&admin, &authz, &id).await?;
    let reason = body.reason.unwrap_or_default();
    admin
        .mail
        .suspend_filters(&authz.caller.account, id, Some(reason))
        .await?;
    Ok(Json(admin.mail.user_filters(id).await?.into()))
}

/// Resumes the user's filters.
#[utoipa::path(
    delete, path = "/api/admin/users/{id}/sieve/suspension", tag = "sieve",
    params(
        ("id" = String, Path, description = "The user's id"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    responses(
        (status = 200, body = UserFilters),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn resume(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
) -> Result<Json<UserFilters>> {
    let id = checked_user(&admin, &authz, &id).await?;
    admin
        .mail
        .suspend_filters(&authz.caller.account, id, None)
        .await?;
    Ok(Json(admin.mail.user_filters(id).await?.into()))
}
