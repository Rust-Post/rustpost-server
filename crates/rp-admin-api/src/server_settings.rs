//! The "Server settings" section of docs/admin-api.md
//! (docs/server-settings.md): the settings an administrator may change,
//! saved whole by compare-and-set on their revision, and what the
//! configuration file of this node says, to read only. Validation lives in
//! `rp_mail::server_settings`.

use crate::Admin;
use crate::auth::Authz;
use crate::error::{ApiError, FieldError, Problem};
use crate::extract::JsonBody;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use rp_mail::server_settings::{self as domain, SettingsError};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

type Result<T> = std::result::Result<T, ApiError>;

const CSRF_DESCRIPTION: &str = "Must be `1` on every request that changes state.";

/// Failed logins allowed in a window, on every protocol together, before
/// further ones are refused without checking the password.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FailedLogins {
    /// For one username, 3 to 1000. Networks the user has logged in from
    /// are counted apart from the others.
    pub per_user: u32,
    /// From one client network (an IPv4 address or an IPv6 /64), 5 to
    /// 10000. Trusted networks have no such limit.
    pub per_client: u32,
    /// 1 to 240.
    pub window_minutes: u32,
}

/// Connections one client network may hold at a time on this node. Trusted
/// networks have no such limit.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionsPerClient {
    /// 5 to 2048, on each IMAP port.
    pub imap: u32,
    /// Port 25: 2 to 512.
    pub smtp: u32,
    /// 2 to 512, on each submission port.
    pub submission: u32,
    /// 1 to 1024.
    pub managesieve: u32,
}

/// A network many people share.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrustedNetwork {
    /// An address or a network in CIDR notation, at least /8 (IPv4) or /16
    /// (IPv6).
    #[schema(example = "192.0.2.0/24")]
    pub network: String,
    /// At most 200 characters.
    #[serde(default)]
    pub note: String,
}

/// The settings every node applies.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ServerSettings {
    pub failed_logins: FailedLogins,
    pub connections_per_client: ConnectionsPerClient,
    pub trusted_networks: Vec<TrustedNetwork>,
    /// Whether the addresses of Microsoft's mail service are trusted too:
    /// the new Outlook connects from Microsoft's cloud.
    pub trust_microsoft: bool,
    /// Recipients each account may send to per hour, counted on each node.
    pub max_recipients_per_hour: u32,
    /// 0 while the configuration file and the defaults apply; send it back
    /// as `expectedRevision`.
    pub revision: i64,
    /// When they were last saved (RFC 3339); null before the first save.
    pub updated_at: Option<String>,
}

/// Every setting, saved only if the stored ones are still at
/// `expectedRevision`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateServerSettings {
    pub failed_logins: FailedLogins,
    pub connections_per_client: ConnectionsPerClient,
    /// At most 200.
    pub trusted_networks: Vec<TrustedNetwork>,
    pub trust_microsoft: bool,
    /// 1 to 1000000.
    pub max_recipients_per_hour: u32,
    /// The `revision` the change was made from.
    pub expected_revision: u64,
}

impl From<domain::CurrentSettings> for ServerSettings {
    fn from(current: domain::CurrentSettings) -> Self {
        let s = current.settings;
        Self {
            failed_logins: FailedLogins {
                per_user: s.failed_logins.per_user,
                per_client: s.failed_logins.per_client,
                window_minutes: s.failed_logins.window_minutes,
            },
            connections_per_client: ConnectionsPerClient {
                imap: s.connections_per_client.imap,
                smtp: s.connections_per_client.smtp,
                submission: s.connections_per_client.submission,
                managesieve: s.connections_per_client.managesieve,
            },
            trusted_networks: s
                .trusted_networks
                .into_iter()
                .map(|t| TrustedNetwork {
                    network: t.network,
                    note: t.note,
                })
                .collect(),
            trust_microsoft: s.trust_microsoft,
            max_recipients_per_hour: s.max_recipients_per_hour,
            revision: current.revision,
            updated_at: (current.revision > 0).then(|| crate::model::timestamp(current.updated_at)),
        }
    }
}

impl From<UpdateServerSettings> for domain::ServerSettings {
    fn from(body: UpdateServerSettings) -> Self {
        Self {
            failed_logins: domain::FailedLogins {
                per_user: body.failed_logins.per_user,
                per_client: body.failed_logins.per_client,
                window_minutes: body.failed_logins.window_minutes,
            },
            connections_per_client: domain::ConnectionsPerClient {
                imap: body.connections_per_client.imap,
                smtp: body.connections_per_client.smtp,
                submission: body.connections_per_client.submission,
                managesieve: body.connections_per_client.managesieve,
            },
            trusted_networks: body
                .trusted_networks
                .into_iter()
                .map(|t| domain::TrustedNetwork {
                    network: t.network,
                    note: t.note,
                })
                .collect(),
            trust_microsoft: body.trust_microsoft,
            max_recipients_per_hour: body.max_recipients_per_hour,
        }
    }
}

impl From<SettingsError> for ApiError {
    fn from(error: SettingsError) -> Self {
        match error {
            SettingsError::Invalid(errors) => ApiError::invalid(
                errors
                    .into_iter()
                    .map(|e| FieldError::new(e.field, e.code))
                    .collect(),
            ),
            SettingsError::Changed => ApiError::new(
                StatusCode::CONFLICT,
                "settings.changed",
                "The settings changed since they were read; read them again",
            ),
            SettingsError::Mail(error) => ApiError::server(error),
        }
    }
}

/// What the node that answers was started with: its configuration file,
/// which the console cannot change. Never a credential.
#[derive(Clone, Debug, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ServerInfo {
    pub hostname: String,
    pub version: String,
    pub listeners: Vec<ListenerInfo>,
    pub database: DatabaseInfo,
    pub blobs: BlobsInfo,
    /// Where the certificate comes from: `none`, `files` or `managed`.
    pub tls: String,
    /// Whether this node delivers outgoing mail.
    pub queue_worker: bool,
    /// The parts that can be switched off in the configuration file.
    pub features: Vec<FeatureInfo>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ListenerInfo {
    /// `smtp`, `submission`, `submissions`, `imap`, `imaps`, `managesieve`,
    /// `http` or `acme`.
    pub service: String,
    /// The address as configured. Clients may reach it on another port (a
    /// container's port mapping).
    #[schema(example = "0.0.0.0:993")]
    pub address: String,
}

#[derive(Clone, Debug, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseInfo {
    pub host: String,
    pub name: String,
}

#[derive(Clone, Debug, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BlobsInfo {
    /// `fs` or `s3`.
    pub backend: String,
    pub location: String,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FeatureInfo {
    /// `tracking`, `calendar`, `contacts`, `crypto`, `autoconfig` or
    /// `mcp`: the section of the configuration file.
    pub name: String,
    pub enabled: bool,
}

/// The server-wide settings (server_admin).
#[utoipa::path(
    get, path = "/api/admin/settings", tag = "settings",
    responses(
        (status = 200, body = ServerSettings),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn get_settings(
    State(admin): State<Admin>,
    authz: Authz,
) -> Result<Json<ServerSettings>> {
    authz.require_server_admin()?;
    let current = admin
        .mail
        .server_settings()
        .await
        .map_err(ApiError::server)?;
    Ok(Json(current.into()))
}

/// Replaces the server-wide settings (server_admin), if nobody saved them
/// since `expectedRevision`. This node applies them at once, the others
/// the next time they look, 30 seconds after their last look.
#[utoipa::path(
    put, path = "/api/admin/settings", tag = "settings",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = UpdateServerSettings,
    responses(
        (status = 200, body = ServerSettings),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`settings.changed`: saved by someone else since \
         `expectedRevision`", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `value.range`, `value.invalid` \
         (a note), `cidr.invalid`, `network.too_wide`, `network.duplicate` or `network.limit`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn update_settings(
    State(admin): State<Admin>,
    authz: Authz,
    body: std::result::Result<JsonBody<UpdateServerSettings>, ApiError>,
) -> Result<Json<ServerSettings>> {
    authz.require_server_admin()?;
    let JsonBody(body) = body?;
    let expected = i64::try_from(body.expected_revision).unwrap_or(i64::MAX);
    let saved = admin
        .mail
        .update_server_settings(body.into(), expected)
        .await?;
    Ok(Json(saved.into()))
}

/// How the node that answers was started (server_admin).
#[utoipa::path(
    get, path = "/api/admin/server", tag = "settings",
    responses(
        (status = 200, body = ServerInfo),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn get_server(State(admin): State<Admin>, authz: Authz) -> Result<Json<ServerInfo>> {
    authz.require_server_admin()?;
    Ok(Json((*admin.server_info).clone()))
}
