//! Encryption administration (docs/crypto.md 6.1): the policy switches,
//! the escrow purge, per-domain counts, S/MIME trust roots and the WKD
//! switch of a domain. No endpoint returns key material. Without the crypto
//! feature every one of them answers 404.

use crate::Admin;
use crate::auth::Authz;
use crate::error::{ApiError, Problem};
use crate::extract::JsonBody;
use crate::model::{Domain, User, timestamp};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rp_crypto::{Crypto, CryptoError, KeyError, Refusal};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

type Result<T> = std::result::Result<T, ApiError>;

const CSRF_DESCRIPTION: &str = "Must be `1` on every request that changes state.";
/// What the purge asks the administrator to type.
pub const PURGE_PHRASE: &str = "delete escrowed keys";

fn crypto(admin: &Admin) -> Result<&Crypto> {
    admin.crypto.as_ref().ok_or_else(ApiError::not_found)
}

fn failure(error: CryptoError) -> ApiError {
    match error {
        CryptoError::NotFound => ApiError::not_found(),
        other => ApiError::server(other),
    }
}

/// The server-wide switches.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(example = json!({"allowEscrow": true, "allowExternalLookup": true,
    "allowKeyserver": true, "escrowedKeys": 12, "updatedAt": "2026-11-28T10:00:00Z"}))]
pub struct CryptoPolicy {
    pub allow_escrow: bool,
    pub allow_external_lookup: bool,
    pub allow_keyserver: bool,
    /// Own keys with a server copy, server-wide.
    pub escrowed_keys: u64,
    pub updated_at: String,
}

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateCryptoPolicy {
    pub allow_escrow: Option<bool>,
    pub allow_external_lookup: Option<bool>,
    pub allow_keyserver: Option<bool>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PurgeEscrow {
    /// Exactly `delete escrowed keys`.
    pub confirm: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PurgedEscrow {
    pub deleted: u64,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DomainCryptoStats {
    pub domain: String,
    pub wkd: bool,
    pub users_with_keys: u64,
    pub openpgp_keys: u64,
    pub smime_certificates: u64,
    pub published_openpgp: u64,
    pub escrowed_keys: u64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DomainCryptoStatsList {
    pub items: Vec<DomainCryptoStats>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrustRoot {
    pub id: String,
    /// SHA-256 of the DER, uppercase hex.
    pub fingerprint: String,
    pub subject: String,
    pub not_after: String,
    pub note: String,
    pub created_at: String,
}

impl From<rp_crypto::TrustRoot> for TrustRoot {
    fn from(root: rp_crypto::TrustRoot) -> Self {
        Self {
            id: root.id,
            fingerprint: root.fingerprint,
            subject: root.subject,
            not_after: timestamp(root.not_after),
            note: root.note,
            created_at: timestamp(root.created_at),
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateTrustRoot {
    /// One certificate, PEM.
    pub pem: String,
    pub note: Option<String>,
}

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateDomain {
    /// Publish users' OpenPGP keys through the Web Key Directory.
    pub wkd: Option<bool>,
}

/// A user's keys, as the users list shows them. Counts only.
#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
pub struct UserKeys {
    pub openpgp: u64,
    pub smime: u64,
    /// At least one key has a server copy.
    pub escrowed: bool,
}

impl Admin {
    /// Adds `wkd` to domains when crypto is on.
    pub(crate) async fn with_wkd(&self, mut domains: Vec<Domain>) -> Result<Vec<Domain>> {
        if let Some(crypto) = &self.crypto {
            for domain in &mut domains {
                domain.wkd = crypto.domain_wkd(&domain.name).await.map_err(failure)?;
            }
        }
        Ok(domains)
    }

    pub(crate) async fn with_wkd_one(&self, domain: Domain) -> Result<Domain> {
        Ok(self.with_wkd(vec![domain]).await?.remove(0))
    }

    /// Adds `keys` to users when crypto is on.
    pub(crate) async fn with_keys(&self, mut users: Vec<User>) -> Result<Vec<User>> {
        let Some(crypto) = &self.crypto else {
            return Ok(users);
        };
        let ids: Vec<rp_core::AccountId> = users.iter().filter_map(|u| u.id.parse().ok()).collect();
        let counts = crypto.key_counts(&ids).await.map_err(failure)?;
        for user in &mut users {
            if let Some((_, c)) = counts.iter().find(|(id, _)| id.to_string() == user.id) {
                user.keys = Some(UserKeys {
                    openpgp: c.openpgp,
                    smime: c.smime,
                    escrowed: c.escrowed,
                });
            }
        }
        Ok(users)
    }

    pub(crate) async fn with_keys_one(&self, user: User) -> Result<User> {
        Ok(self.with_keys(vec![user]).await?.remove(0))
    }

    /// Whether the server's certificate names `name` (the DNS check).
    pub(crate) fn tls_names(&self) -> &[String] {
        &self.tls_names
    }
}

async fn policy_of(crypto: &Crypto) -> Result<CryptoPolicy> {
    let policy = crypto.policy().await.map_err(failure)?;
    Ok(CryptoPolicy {
        allow_escrow: policy.allow_escrow,
        allow_external_lookup: policy.allow_external_lookup,
        allow_keyserver: policy.allow_keyserver,
        escrowed_keys: crypto.escrow_count().await.map_err(failure)?,
        updated_at: timestamp(policy.updated_at),
    })
}

/// The encryption policy (server_admin).
#[utoipa::path(
    get, path = "/api/admin/crypto/policy", tag = "crypto",
    responses(
        (status = 200, body = CryptoPolicy),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "Encryption is disabled on this server", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn get_policy(State(admin): State<Admin>, authz: Authz) -> Result<Json<CryptoPolicy>> {
    authz.require_server_admin()?;
    Ok(Json(policy_of(crypto(&admin)?).await?))
}

/// Changes the encryption policy (server_admin). It applies on the next
/// request on this node and within 30 seconds elsewhere.
#[utoipa::path(
    patch, path = "/api/admin/crypto/policy", tag = "crypto",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = UpdateCryptoPolicy,
    responses(
        (status = 200, body = CryptoPolicy),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "Encryption is disabled", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn update_policy(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<UpdateCryptoPolicy>,
) -> Result<Json<CryptoPolicy>> {
    authz.require_server_admin()?;
    let crypto = crypto(&admin)?;
    crypto
        .set_policy(rp_crypto::PolicyChange {
            allow_escrow: body.allow_escrow,
            allow_external_lookup: body.allow_external_lookup,
            allow_keyserver: body.allow_keyserver,
        })
        .await
        .map_err(failure)?;
    Ok(Json(policy_of(crypto).await?))
}

/// Deletes every server copy of a secret key (server_admin). Cannot be
/// undone: users without another copy lose their keys.
#[utoipa::path(
    post, path = "/api/admin/crypto/escrow/purge", tag = "crypto",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = PurgeEscrow,
    responses(
        (status = 200, body = PurgedEscrow),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`value.invalid` on `confirm` unless the exact phrase",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn purge_escrow(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<PurgeEscrow>,
) -> Result<Json<PurgedEscrow>> {
    authz.require_server_admin()?;
    let crypto = crypto(&admin)?;
    if body.confirm != PURGE_PHRASE {
        return Err(ApiError::field("confirm", "value.invalid"));
    }
    let deleted = crypto.purge_escrow().await.map_err(failure)?;
    tracing::warn!(deleted, "escrowed secret keys purged by an administrator");
    Ok(Json(PurgedEscrow { deleted }))
}

/// Key counts per domain: every domain for a server_admin, theirs for a
/// domain_admin.
#[utoipa::path(
    get, path = "/api/admin/crypto/stats", tag = "crypto",
    responses(
        (status = 200, body = DomainCryptoStatsList),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn stats(
    State(admin): State<Admin>,
    authz: Authz,
) -> Result<Json<DomainCryptoStatsList>> {
    let domains = authz.list_domains(None)?;
    let crypto = crypto(&admin)?;
    let stats = crypto.stats(domains.as_deref()).await.map_err(failure)?;
    Ok(Json(DomainCryptoStatsList {
        items: stats
            .into_iter()
            .map(|s| DomainCryptoStats {
                domain: s.domain,
                wkd: s.wkd,
                users_with_keys: s.users_with_keys,
                openpgp_keys: s.openpgp_keys,
                smime_certificates: s.smime_certificates,
                published_openpgp: s.published_openpgp,
                escrowed_keys: s.escrowed_keys,
            })
            .collect(),
    }))
}

/// The S/MIME trust anchors added here, oldest first (server_admin).
#[utoipa::path(
    get, path = "/api/admin/crypto/roots", tag = "crypto",
    responses(
        (status = 200, body = Vec<TrustRoot>),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn list_roots(State(admin): State<Admin>, authz: Authz) -> Result<Json<Vec<TrustRoot>>> {
    authz.require_server_admin()?;
    let roots = crypto(&admin)?.trust_roots().await.map_err(failure)?;
    Ok(Json(roots.into_iter().map(TrustRoot::from).collect()))
}

/// Adds a CA certificate that the webmail trusts for S/MIME, besides the
/// Mozilla roots it ships (server_admin).
#[utoipa::path(
    post, path = "/api/admin/crypto/roots", tag = "crypto",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = CreateTrustRoot,
    responses(
        (status = 201, body = TrustRoot),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`root.invalid` (not a CA certificate), `root.expired` \
                                      or `root.taken` on `pem`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn create_root(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<CreateTrustRoot>,
) -> Result<Response> {
    authz.require_server_admin()?;
    let crypto = crypto(&admin)?;
    let root = crypto
        .add_trust_root(body.pem.into_bytes(), body.note.unwrap_or_default())
        .await
        .map_err(|error| match error {
            CryptoError::Invalid(KeyError::NotCa | KeyError::Malformed(_)) => {
                ApiError::field("pem", "root.invalid")
            }
            CryptoError::Refused(Refusal::RootExpired) => ApiError::field("pem", "root.expired"),
            CryptoError::Refused(Refusal::RootTaken) => ApiError::field("pem", "root.taken"),
            CryptoError::Invalid(_) => ApiError::field("pem", "root.invalid"),
            other => failure(other),
        })?;
    Ok((StatusCode::CREATED, Json(TrustRoot::from(root))).into_response())
}

/// Removes an added trust anchor (server_admin).
#[utoipa::path(
    delete, path = "/api/admin/crypto/roots/{id}", tag = "crypto",
    params(
        ("id" = String, Path, description = "The root's id"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    responses(
        (status = 204, description = "Deleted"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn delete_root(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
) -> Result<StatusCode> {
    authz.require_server_admin()?;
    crypto(&admin)?
        .remove_trust_root(&id)
        .await
        .map_err(failure)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Changes a domain (server_admin, or domain_admin of it): today only
/// whether its users' OpenPGP keys are published through WKD.
#[utoipa::path(
    patch, path = "/api/admin/domains/{name}", tag = "domains",
    params(
        ("name" = String, Path, description = "The domain name"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    request_body = UpdateDomain,
    responses(
        (status = 200, body = Domain),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn update_domain(
    State(admin): State<Admin>,
    authz: Authz,
    Path(name): Path<String>,
    JsonBody(body): JsonBody<UpdateDomain>,
) -> Result<Json<Domain>> {
    authz.require_domain(&name)?;
    let info = admin
        .mail
        .domain(&name)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if let Some(on) = body.wkd {
        crypto(&admin)?
            .set_domain_wkd(&info.name, on)
            .await
            .map_err(failure)?;
    }
    Ok(Json(admin.with_wkd_one(Domain::from(info)).await?))
}
