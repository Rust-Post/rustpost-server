//! Handlers for docs/admin-api.md. Each checks the caller's grants before it
//! touches anything; `rp_mail::admin` keeps the invariants.

use crate::Admin;
use crate::auth::Authz;
use crate::dns;
use crate::error::{ApiError, Problem};
use crate::extract::{DomainListParams, JsonBody, ListParams, Params, cursor};
use crate::model::{
    Alias, AliasList, CreateAlias, CreateDomain, CreateUser, DnsRecord, Domain, DomainList,
    GrantDto, Me, Overview, UpdateUser, User, UserList,
};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rp_core::{AccountId, normalize_address};
use rp_mail::admin::{AccountInfo, Grant, NewUser, UserUpdate};

type Result<T> = std::result::Result<T, ApiError>;

const CSRF_DESCRIPTION: &str = "Must be `1` on every request that changes state.";

fn created<T: serde::Serialize>(value: T) -> Response {
    (StatusCode::CREATED, Json(value)).into_response()
}

fn parse_id(id: &str) -> Result<AccountId> {
    id.parse().map_err(|_| ApiError::not_found())
}

async fn user_for(admin: &Admin, authz: &Authz, id: &str) -> Result<AccountInfo> {
    let info = admin
        .mail
        .user(parse_id(id)?)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if !authz.can_view(&info) {
        return Err(ApiError::forbidden());
    }
    Ok(info)
}

/// The signed-in admin and their grants.
#[utoipa::path(
    get, path = "/api/admin/me", tag = "session",
    responses(
        (status = 200, body = Me),
        (status = 401, description = "No session (`auth.required`)", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "No admin grant (`admin.forbidden`)", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn me(authz: Authz) -> Json<Me> {
    let account = &authz.caller.account;
    Json(Me {
        account_id: account.id.to_string(),
        username: account.login.clone(),
        display_name: account.display_name.clone(),
        grants: authz.grants.iter().map(GrantDto::from).collect(),
    })
}

/// Server counts; for a domain admin, the counts of their domains.
#[utoipa::path(
    get, path = "/api/admin/overview", tag = "overview",
    responses(
        (status = 200, body = Overview),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn overview(State(admin): State<Admin>, authz: Authz) -> Result<Json<Overview>> {
    let totals = admin.mail.totals(authz.scope()).await?;
    Ok(Json(Overview {
        version: env!("CARGO_PKG_VERSION").into(),
        uptime_seconds: admin.started.elapsed().as_secs(),
        domains: totals.domains,
        users: totals.users,
        messages: totals.messages,
        storage_bytes: totals.storage_bytes,
    }))
}

/// Every domain (server_admin).
#[utoipa::path(
    get, path = "/api/admin/domains", tag = "domains",
    params(ListParams),
    responses(
        (status = 200, body = DomainList),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid`: bad `limit` or `cursor`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn list_domains(
    State(admin): State<Admin>,
    authz: Authz,
    Params(params): Params<ListParams>,
) -> Result<Json<DomainList>> {
    authz.require_server_admin()?;
    let page = admin.mail.domains(params.query()?).await?;
    Ok(Json(DomainList {
        items: page.items.into_iter().map(Domain::from).collect(),
        next_cursor: cursor(page.next),
        total: page.total,
    }))
}

/// Adds a domain (server_admin).
#[utoipa::path(
    post, path = "/api/admin/domains", tag = "domains",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = CreateDomain,
    responses(
        (status = 201, body = Domain),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `domain.taken` or `domain.invalid`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn create_domain(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<CreateDomain>,
) -> Result<Response> {
    authz.require_server_admin()?;
    let info = admin.mail.create_domain(&body.name).await?;
    Ok(created(Domain::from(info)))
}

/// One domain with its counts (server_admin).
#[utoipa::path(
    get, path = "/api/admin/domains/{name}", tag = "domains",
    params(("name" = String, Path, description = "The domain name")),
    responses(
        (status = 200, body = Domain),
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
) -> Result<Json<Domain>> {
    authz.require_server_admin()?;
    let info = admin
        .mail
        .domain(&name)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(info.into()))
}

/// Deletes an empty domain (server_admin). Domain admin grants for it go
/// with it.
#[utoipa::path(
    delete, path = "/api/admin/domains/{name}", tag = "domains",
    params(
        ("name" = String, Path, description = "The domain name"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    responses(
        (status = 204, description = "Deleted"),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`domain.not_empty`: it still has users or aliases",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn delete_domain(
    State(admin): State<Admin>,
    authz: Authz,
    Path(name): Path<String>,
) -> Result<StatusCode> {
    authz.require_server_admin()?;
    admin.mail.delete_domain(&name).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The DNS records the domain needs (server_admin, or domain_admin of it).
#[utoipa::path(
    get, path = "/api/admin/domains/{name}/dns", tag = "domains",
    params(("name" = String, Path, description = "The domain name")),
    responses(
        (status = 200, body = Vec<DnsRecord>),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn domain_dns(
    State(admin): State<Admin>,
    authz: Authz,
    Path(name): Path<String>,
) -> Result<Json<Vec<DnsRecord>>> {
    authz.require_domain(&name)?;
    let info = admin
        .mail
        .domain(&name)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let mut records = dns::records(&info.name, &admin.hostname);
    let dkim = admin.mail.dkim_dns_records(&info.name).await?;
    records.extend(dns::dkim_records(&info.name, dkim));
    Ok(Json(records))
}

/// Users the caller manages, by address.
#[utoipa::path(
    get, path = "/api/admin/users", tag = "users",
    params(DomainListParams),
    responses(
        (status = 200, body = UserList),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`, also for another admin's domain",
         body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid`: bad `limit` or `cursor`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn list_users(
    State(admin): State<Admin>,
    authz: Authz,
    Params(params): Params<DomainListParams>,
) -> Result<Json<UserList>> {
    let (domain, params) = params.split();
    let mut query = params.query()?;
    query.domains = authz.list_domains(domain)?;
    let page = admin.mail.users(query).await?;
    Ok(Json(UserList {
        items: page.items.into_iter().map(User::from).collect(),
        next_cursor: cursor(page.next),
        total: page.total,
    }))
}

/// Creates a user in a domain the caller manages.
#[utoipa::path(
    post, path = "/api/admin/users", tag = "users",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = CreateUser,
    responses(
        (status = 201, body = User),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`: another domain, or grants without \
                                      being server_admin",
         body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `address.taken`, \
                                      `address.invalid`, `domain.unknown`, `password.weak`, \
                                      `grant.invalid`, `value.required` or `value.invalid`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn create_user(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<CreateUser>,
) -> Result<Response> {
    authz.require_address(&body.address)?;
    let grants: Vec<Grant> = body.grants.iter().flatten().map(Grant::from).collect();
    if !grants.is_empty() {
        authz.require_server_admin()?;
    }
    let info = admin
        .mail
        .add_user(NewUser {
            address: body.address,
            display_name: body.display_name,
            password: body.password,
            quota_bytes: body.quota_bytes,
            grants,
        })
        .await?;
    Ok(created(User::from(info)))
}

/// One user.
#[utoipa::path(
    get, path = "/api/admin/users/{id}", tag = "users",
    params(("id" = String, Path, description = "The user's id")),
    responses(
        (status = 200, body = User),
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
) -> Result<Json<User>> {
    Ok(Json(user_for(&admin, &authz, &id).await?.into()))
}

/// Changes a user. Only a server_admin may change grants, and nobody can
/// take away their own server_admin grant.
#[utoipa::path(
    patch, path = "/api/admin/users/{id}", tag = "users",
    params(
        ("id" = String, Path, description = "The user's id"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    request_body = UpdateUser,
    responses(
        (status = 200, body = User),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`: another domain, a more powerful \
                                      user, or grants without being server_admin",
         body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`admin.last_server_admin`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `password.weak`, \
                                      `grant.invalid`, `domain.unknown` or `value.invalid`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn update_user(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
    JsonBody(body): JsonBody<UpdateUser>,
) -> Result<Json<User>> {
    let info = user_for(&admin, &authz, &id).await?;
    if !authz.can_manage(&info) {
        return Err(ApiError::forbidden());
    }
    let grants: Option<Vec<Grant>> = body
        .grants
        .as_ref()
        .map(|grants| grants.iter().map(Grant::from).collect());
    if let Some(grants) = &grants {
        // Sending the grants back unchanged is not a change.
        let mut sorted = grants.clone();
        sorted.sort();
        sorted.dedup();
        if sorted != info.grants {
            authz.require_server_admin()?;
        }
    }
    let actor = authz.actor();
    let info = admin
        .mail
        .update_user(
            Some(&actor),
            info.account.id,
            UserUpdate {
                display_name: body.display_name,
                password: body.password,
                disabled: body.disabled,
                quota_bytes: body.quota_bytes,
                grants: grants.filter(|_| authz.is_server_admin()),
            },
        )
        .await?;
    Ok(Json(info.into()))
}

/// Deletes a user with their aliases, mail and sessions.
#[utoipa::path(
    delete, path = "/api/admin/users/{id}", tag = "users",
    params(
        ("id" = String, Path, description = "The user's id"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    responses(
        (status = 204, description = "Deleted"),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`admin.last_server_admin`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn delete_user(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
) -> Result<StatusCode> {
    let info = user_for(&admin, &authz, &id).await?;
    if !authz.can_manage(&info) {
        return Err(ApiError::forbidden());
    }
    let actor = authz.actor();
    admin
        .mail
        .delete_user(Some(&actor), info.account.id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Aliases in the domains the caller manages, by address.
#[utoipa::path(
    get, path = "/api/admin/aliases", tag = "aliases",
    params(DomainListParams),
    responses(
        (status = 200, body = AliasList),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid`: bad `limit` or `cursor`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn list_aliases(
    State(admin): State<Admin>,
    authz: Authz,
    Params(params): Params<DomainListParams>,
) -> Result<Json<AliasList>> {
    let (domain, params) = params.split();
    let mut query = params.query()?;
    query.domains = authz.list_domains(domain)?;
    let page = admin.mail.aliases(query).await?;
    Ok(Json(AliasList {
        items: page.items.into_iter().map(Alias::from).collect(),
        next_cursor: cursor(page.next),
        total: page.total,
    }))
}

/// Adds an alias for a user. Both the alias's domain and the user must be
/// the caller's to manage.
#[utoipa::path(
    post, path = "/api/admin/aliases", tag = "aliases",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = CreateAlias,
    responses(
        (status = 201, body = Alias),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `address.taken`, \
                                      `address.invalid`, `domain.unknown` or `user.unknown`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn create_alias(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<CreateAlias>,
) -> Result<Response> {
    authz.require_address(&body.address)?;
    let Ok(user) = body.user_id.parse::<AccountId>() else {
        return Err(ApiError::field("userId", "user.unknown"));
    };
    if let Some(owner) = admin.mail.user(user).await?
        && !authz.can_manage(&owner)
    {
        return Err(ApiError::forbidden());
    }
    let alias = admin.mail.add_alias(&body.address, user).await?;
    Ok(created(Alias::from(alias)))
}

/// Deletes an alias. A user's primary address is not an alias.
#[utoipa::path(
    delete, path = "/api/admin/aliases/{address}", tag = "aliases",
    params(
        ("address" = String, Path, description = "The alias"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    responses(
        (status = 204, description = "Deleted"),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`alias.primary`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn delete_alias(
    State(admin): State<Admin>,
    authz: Authz,
    Path(address): Path<String>,
) -> Result<StatusCode> {
    let address = normalize_address(&address);
    if rp_core::domain_of(&address).is_none() {
        return Err(ApiError::not_found());
    }
    authz.require_address(&address)?;
    admin.mail.delete_alias(&address).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// This document.
#[utoipa::path(
    get, path = "/api/admin/openapi.json", tag = "session",
    security(()),
    responses((status = 200, description = "The OpenAPI 3.1 description of this API",
               content_type = "application/json"))
)]
pub async fn openapi_json(State(admin): State<Admin>) -> Response {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/json"),
        )],
        admin.openapi.to_string(),
    )
        .into_response()
}

pub async fn not_found() -> ApiError {
    ApiError::not_found()
}

pub async fn method_not_allowed() -> ApiError {
    ApiError::method_not_allowed()
}
