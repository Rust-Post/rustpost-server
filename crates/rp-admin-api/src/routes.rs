//! Handlers for docs/admin-api.md. Each checks the caller's grants before it
//! touches anything; `rp_mail::admin` keeps the invariants.

use crate::Admin;
use crate::auth::Authz;
use crate::error::{ApiError, Problem};
use crate::extract::{
    DomainListParams, JsonBody, ListParams, OptionalJsonBody, Params, UserListParams, cursor,
};
use crate::model::{
    ActivateDkimKey, Alias, AliasList, CreateAlias, CreateDkimKey, CreateDomain, CreateUser,
    DkimKey, DnsCheck, DnsRecord, Domain, DomainList, GrantDto, Me, Overview, UpdateUser, User,
    UserList, timestamp,
};
use crate::{check, dns};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rp_core::{AccountId, normalize_address};
use rp_mail::DkimState;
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
    let items = page.items.into_iter().map(Domain::from).collect();
    Ok(Json(DomainList {
        items: admin.with_wkd(items).await?,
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
    Ok(created(admin.with_wkd_one(Domain::from(info)).await?))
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
    Ok(Json(admin.with_wkd_one(info.into()).await?))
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
    Ok(Json(dns_records(&admin, &name).await?))
}

/// What `GET .../dns` lists: the fixed records, then the DKIM keys that
/// sign and the pending ones, then DNSSEC. 404 for a domain that is not
/// ours.
pub(crate) async fn dns_records(admin: &Admin, name: &str) -> Result<Vec<DnsRecord>> {
    let info = admin
        .mail
        .domain(name)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let mut records = dns::records(&info.name, &admin.hostname);
    // docs/crypto.md 6.2: after the SRV records, before DKIM.
    if let Some(crypto) = &admin.crypto
        && crypto.domain_wkd(&info.name).await.ok().flatten() == Some(true)
    {
        records.push(dns::wkd_record(&info.name, &admin.hostname));
    }
    let keys = admin.mail.dkim_key_list(&info.name).await?;
    records.extend(dns::dkim_records(&info.name, &keys));
    records.push(dns::dnssec_record(&info.name));
    Ok(records)
}

/// The check of `wanted` and of the server's own name.
pub(crate) async fn run_check(admin: &Admin, wanted: Vec<DnsRecord>) -> DnsCheck {
    let certificates = admin.certificates().await;
    let (records, server) = check::run(
        &admin.resolver,
        &admin.hostname,
        wanted,
        &admin.tls_names(),
        &certificates,
    )
    .await;
    DnsCheck {
        checked_at: timestamp(unix_now()),
        records,
        server,
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Looks the domain's records up now and says how each stands
/// (server_admin, or domain_admin of it). DNS trouble is never an error
/// here: a lookup that fails is a record with status `error`. Lookups run
/// in parallel with a 5 s limit each, and nothing is cached.
#[utoipa::path(
    get, path = "/api/admin/domains/{name}/dns/check", tag = "domains",
    params(("name" = String, Path, description = "The domain name")),
    responses(
        (status = 200, body = DnsCheck),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn domain_dns_check(
    State(admin): State<Admin>,
    authz: Authz,
    Path(name): Path<String>,
) -> Result<Json<DnsCheck>> {
    authz.require_domain(&name)?;
    let wanted = dns_records(&admin, &name).await?;
    Ok(Json(run_check(&admin, wanted).await))
}

/// The domain's name as stored, or 404.
async fn domain_name(admin: &Admin, name: &str) -> Result<String> {
    let info = admin
        .mail
        .domain(name)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(info.name)
}

/// The domain's DKIM keys in every state, newest first (server_admin).
#[utoipa::path(
    get, path = "/api/admin/domains/{name}/dkim", tag = "dkim",
    params(("name" = String, Path, description = "The domain name")),
    responses(
        (status = 200, body = Vec<DkimKey>),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn list_dkim_keys(
    State(admin): State<Admin>,
    authz: Authz,
    Path(name): Path<String>,
) -> Result<Json<Vec<DkimKey>>> {
    authz.require_server_admin()?;
    let domain = domain_name(&admin, &name).await?;
    let keys = admin.mail.dkim_key_list(&domain).await?;
    Ok(Json(
        keys.iter().map(|key| DkimKey::new(&domain, key)).collect(),
    ))
}

/// Creates a `pending` key to rotate in (server_admin). It signs nothing
/// until it is activated.
#[utoipa::path(
    post, path = "/api/admin/domains/{name}/dkim", tag = "dkim",
    params(
        ("name" = String, Path, description = "The domain name"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    request_body = CreateDkimKey,
    responses(
        (status = 201, body = DkimKey),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`dkim.pending_exists`: that algorithm already has a \
                                      pending key",
         body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `value.required` or \
                                      `value.invalid` on `algorithm`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn create_dkim_key(
    State(admin): State<Admin>,
    authz: Authz,
    Path(name): Path<String>,
    JsonBody(body): JsonBody<CreateDkimKey>,
) -> Result<Response> {
    authz.require_server_admin()?;
    let domain = domain_name(&admin, &name).await?;
    let key = admin.mail.create_dkim_key(&domain, &body.algorithm).await?;
    Ok(created(DkimKey::new(&domain, &key)))
}

/// Makes a pending key the one that signs; the active key of its algorithm
/// becomes `retired` (server_admin). Unless `force` is true, the key's TXT
/// record must be in DNS first.
#[utoipa::path(
    post, path = "/api/admin/domains/{name}/dkim/{selector}/activate", tag = "dkim",
    params(
        ("name" = String, Path, description = "The domain name"),
        ("selector" = String, Path, description = "The key's selector"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    request_body(content = Option<ActivateDkimKey>, description = "Optional"),
    responses(
        (status = 200, body = DkimKey),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`dkim.not_pending`: the key is active or retired. \
                                      `dkim.not_published`: the selector's TXT record in DNS \
                                      is missing, has another key, or could not be looked \
                                      up, and `force` is not true",
         body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `value.invalid` on `force`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn activate_dkim_key(
    State(admin): State<Admin>,
    authz: Authz,
    Path((name, selector)): Path<(String, String)>,
    OptionalJsonBody(body): OptionalJsonBody<ActivateDkimKey>,
) -> Result<Json<DkimKey>> {
    authz.require_server_admin()?;
    let domain = domain_name(&admin, &name).await?;
    let selector = selector.to_ascii_lowercase();
    let key = admin.mail.dkim_key(&domain, &selector).await?;
    if key.state != DkimState::Pending {
        return Err(ApiError::conflict("dkim.not_pending"));
    }
    if body.force != Some(true) {
        let record = dns::dkim_record(&domain, &key);
        if !check::dkim_published(&admin.resolver, &record).await {
            return Err(ApiError::conflict("dkim.not_published"));
        }
    }
    let key = admin.mail.activate_dkim_key(&domain, &selector).await?;
    Ok(Json(DkimKey::new(&domain, &key)))
}

/// Deletes a pending or retired key (server_admin). Mail signed with a
/// retired key stops verifying once its record leaves DNS, so give it a
/// week or so first.
#[utoipa::path(
    delete, path = "/api/admin/domains/{name}/dkim/{selector}", tag = "dkim",
    params(
        ("name" = String, Path, description = "The domain name"),
        ("selector" = String, Path, description = "The key's selector"),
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
        (status = 409, description = "`dkim.active`: the key that signs cannot be deleted",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn delete_dkim_key(
    State(admin): State<Admin>,
    authz: Authz,
    Path((name, selector)): Path<(String, String)>,
) -> Result<StatusCode> {
    authz.require_server_admin()?;
    let domain = domain_name(&admin, &name).await?;
    admin
        .mail
        .delete_dkim_key(&domain, &selector.to_ascii_lowercase())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Users the caller manages, by address.
#[utoipa::path(
    get, path = "/api/admin/users", tag = "users",
    params(UserListParams),
    responses(
        (status = 200, body = UserList),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`, also for another admin's domain",
         body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid`: bad `limit`, `cursor` or `directory`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn list_users(
    State(admin): State<Admin>,
    authz: Authz,
    Params(params): Params<UserListParams>,
) -> Result<Json<UserList>> {
    let (domain, mut query) = params.split()?;
    query.domains = authz.list_domains(domain)?;
    let page = admin.mail.users(query).await?;
    let items = page.items.into_iter().map(User::from).collect();
    Ok(Json(UserList {
        items: admin.with_keys(items).await?,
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
                                      `grant.invalid`, `value.required`, `value.invalid` or \
                                      `phone.invalid` (on `directory.*`)",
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
            directory: body.directory.map(Into::into),
        })
        .await?;
    Ok(created(admin.with_keys_one(User::from(info)).await?))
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
    let user = User::from(user_for(&admin, &authz, &id).await?);
    Ok(Json(admin.with_keys_one(user).await?))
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
                                      `grant.invalid`, `domain.unknown`, `value.invalid` or \
                                      `phone.invalid` (on `directory.*`)",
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
                directory: body.directory.map(Into::into),
            },
        )
        .await?;
    Ok(Json(admin.with_keys_one(User::from(info)).await?))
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
