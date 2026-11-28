//! The admin REST API (docs/admin-api.md), mounted by `rp-http` under
//! `/api/admin`.
//!
//! This crate never sees cookies: the web server resolves the session and
//! puts a [`Caller`] in the request's extensions, and its CSRF and header
//! layers wrap these routes like every other. What callers may do is
//! decided here from their grants; what holds regardless is in
//! `rp_mail::admin`.

mod auth;
mod check;
mod dns;
mod error;
mod extract;
mod model;
mod resolve;
mod routes;

pub use auth::Caller;
pub use error::{FieldError, Problem};
pub use resolve::{DnsError, DnsResolver, RecordKind, SystemResolver, reverse_name};

use axum::Router;
use axum::routing::{delete, get, post};
use rp_mail::Mail;
use std::sync::Arc;
use std::time::Instant;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, SecurityScheme};
use utoipa::{Modify, OpenApi};

/// Shared by every admin request.
#[derive(Clone)]
pub struct Admin {
    mail: Mail,
    /// The server's public name, which DNS records point at.
    hostname: Arc<str>,
    started: Instant,
    openapi: Arc<str>,
    /// Looks records up for the DNS check and before a DKIM key signs.
    resolver: Arc<dyn DnsResolver>,
}

impl Admin {
    pub fn new(mail: Mail, hostname: &str) -> Self {
        Self {
            mail,
            hostname: hostname.into(),
            started: Instant::now(),
            openapi: openapi().to_pretty_json().unwrap_or_default().into(),
            resolver: Arc::new(SystemResolver::new()),
        }
    }

    /// Replaces the system resolver, for tests and closed networks.
    pub fn with_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
        self.resolver = resolver;
        self
    }
}

/// The routes, relative to where they are mounted.
pub fn router<S: Clone + Send + Sync + 'static>(admin: Admin) -> Router<S> {
    use routes::*;
    Router::new()
        .route("/me", get(me))
        .route("/overview", get(overview))
        .route("/domains", get(list_domains).post(create_domain))
        .route("/domains/{name}", get(get_domain).delete(delete_domain))
        .route("/domains/{name}/dns", get(domain_dns))
        .route("/domains/{name}/dns/check", get(domain_dns_check))
        .route(
            "/domains/{name}/dkim",
            get(list_dkim_keys).post(create_dkim_key),
        )
        .route(
            "/domains/{name}/dkim/{selector}/activate",
            post(activate_dkim_key),
        )
        .route("/domains/{name}/dkim/{selector}", delete(delete_dkim_key))
        .route("/users", get(list_users).post(create_user))
        .route(
            "/users/{id}",
            get(get_user).patch(update_user).delete(delete_user),
        )
        .route("/aliases", get(list_aliases).post(create_alias))
        .route("/aliases/{address}", delete(delete_alias))
        .route("/openapi.json", get(openapi_json))
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .with_state(admin)
}

struct Security;

impl Modify for Security {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
                "__Host-rp_session",
                "The HttpOnly session cookie set by POST /api/auth/login (`rp_session` \
                 over plain HTTP in development).",
            ))),
        );
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "RustPost admin API",
        description = "Administration of domains, users, aliases and roles. \
            Same origin, cookie session and CSRF rules as the web API: sign in with \
            POST /api/auth/login, and send `X-RustPost-Request: 1` on every request that \
            changes state. Errors are RFC 9457 problem documents with a stable `code`.",
        license(name = "AGPL-3.0-or-later", identifier = "AGPL-3.0-or-later"),
    ),
    paths(
        routes::me,
        routes::overview,
        routes::list_domains,
        routes::create_domain,
        routes::get_domain,
        routes::delete_domain,
        routes::domain_dns,
        routes::domain_dns_check,
        routes::list_dkim_keys,
        routes::create_dkim_key,
        routes::activate_dkim_key,
        routes::delete_dkim_key,
        routes::list_users,
        routes::create_user,
        routes::get_user,
        routes::update_user,
        routes::delete_user,
        routes::list_aliases,
        routes::create_alias,
        routes::delete_alias,
        routes::openapi_json,
    ),
    components(schemas(
        model::GrantDto,
        model::Me,
        model::Overview,
        model::Domain,
        model::DomainList,
        model::DnsRecord,
        model::DnsRecordCheck,
        model::DnsCheck,
        model::DkimKey,
        model::CreateDkimKey,
        model::ActivateDkimKey,
        model::User,
        model::UserList,
        model::Alias,
        model::AliasList,
        model::CreateDomain,
        model::CreateUser,
        model::UpdateUser,
        model::CreateAlias,
        error::Problem,
        error::FieldError,
    )),
    modifiers(&Security),
    security(("session" = [])),
    tags(
        (name = "session", description = "The signed-in admin"),
        (name = "overview", description = "Server counts"),
        (name = "domains", description = "Mail domains and their DNS records"),
        (name = "dkim", description = "DKIM signing keys and their rotation"),
        (name = "users", description = "Accounts, their quotas and roles"),
        (name = "aliases", description = "Extra addresses that deliver to a user"),
    )
)]
struct ApiDoc;

/// The OpenAPI 3.1 description, also served at `/api/admin/openapi.json`.
pub fn openapi() -> utoipa::openapi::OpenApi {
    ApiDoc::openapi()
}
