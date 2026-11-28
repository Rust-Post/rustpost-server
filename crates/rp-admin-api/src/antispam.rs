//! The "Antispam" section of docs/admin-api.md: general settings,
//! blocklists with their test and the lookup tool, and allowed and blocked
//! senders. Server admins only. What is valid is decided by
//! `rp_mail::antispam`; DNS is asked through the inbound filter, so the
//! tools see what mail sees.

use crate::Admin;
use crate::auth::Authz;
use crate::error::{ApiError, FieldError, Problem};
use crate::extract::{JsonBody, Params, double_option};
use crate::model::timestamp;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rp_antispam::policy::{self, within};
use rp_antispam::{Action, Filter, ListAction, ListKind, Matcher, Reply, Signal, Target};
use rp_mail::admin::{normalize_domain, normalize_mail_address};
use rp_mail::antispam::{
    AntispamError, BlocklistInfo, BlocklistUpdate, CodeInput, NewBlocklist, NewSender, SenderInfo,
    SenderKind, Settings, SettingsUpdate,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use utoipa::{IntoParams, ToSchema};

type Result<T> = std::result::Result<T, ApiError>;

const CSRF_DESCRIPTION: &str = "Must be `1` on every request that changes state.";

impl From<AntispamError> for ApiError {
    fn from(error: AntispamError) -> Self {
        match error {
            AntispamError::Invalid(errors) => Self::invalid(
                errors
                    .into_iter()
                    .map(|e| FieldError::new(e.field, e.code))
                    .collect(),
            ),
            AntispamError::NotFound => Self::not_found(),
            AntispamError::Conflict(code) => {
                Self::new(StatusCode::CONFLICT, code, "The list of senders is full")
            }
            AntispamError::Mail(error) => Self::server(error),
        }
    }
}

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "antispam.unavailable",
        "This server runs without the inbound filter",
    )
}

fn filter(admin: &Admin) -> Result<Arc<Filter>> {
    admin.antispam.clone().ok_or_else(unavailable)
}

/// The request enums are read from a string, so a value of another type
/// or an unknown word is an ordinary field error (`value.invalid`).
macro_rules! from_word {
    ($name:ident { $($word:literal => $variant:ident),+ }) => {
        impl TryFrom<String> for $name {
            type Error = &'static str;

            fn try_from(word: String) -> std::result::Result<Self, Self::Error> {
                match word.as_str() {
                    $($word => Ok(Self::$variant),)+
                    _ => Err("unknown value"),
                }
            }
        }
    };
}

from_word!(BlocklistKind { "ip" => Ip, "domain" => Domain });
from_word!(BlocklistAction { "reject" => Reject, "junk" => Junk, "score" => Score });
from_word!(SenderList { "allow" => Allow, "block" => Block });
from_word!(SenderEntryKind { "address" => Address, "domain" => Domain, "ip" => Ip });
from_word!(SenderAction { "reject" => Reject, "junk" => Junk });

#[derive(Debug, Serialize, ToSchema)]
pub struct SignalWeight {
    /// The name `X-Spam-Status` uses, such as `NO_DKIM`.
    pub name: &'static str,
    pub weight: f64,
    /// The built-in weight.
    pub default: f64,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ThresholdDefaults {
    pub junk_threshold: f64,
    pub reject_threshold: f64,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AntispamSettings {
    pub enabled: bool,
    /// At this score a message goes to Junk.
    pub junk_threshold: f64,
    /// At this score a message is refused.
    pub reject_threshold: f64,
    /// `file` until an administrator saves antispam settings, then
    /// `database`.
    #[schema(examples("file", "database"))]
    pub source: &'static str,
    pub defaults: ThresholdDefaults,
    /// Every signal, in a fixed order.
    pub signals: Vec<SignalWeight>,
}

impl From<Settings> for AntispamSettings {
    fn from(settings: Settings) -> Self {
        Self {
            enabled: settings.enabled,
            junk_threshold: settings.scoring.junk_threshold,
            reject_threshold: settings.scoring.reject_threshold,
            source: if settings.saved { "database" } else { "file" },
            defaults: ThresholdDefaults {
                junk_threshold: rp_antispam::DEFAULT_JUNK_THRESHOLD,
                reject_threshold: rp_antispam::DEFAULT_REJECT_THRESHOLD,
            },
            signals: Signal::ALL
                .iter()
                .map(|signal| SignalWeight {
                    name: signal.name(),
                    weight: settings.scoring.weights.get(*signal),
                    default: signal.default_weight(),
                })
                .collect(),
        }
    }
}

/// Fields left out keep their value.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAntispamSettings {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub junk_threshold: Option<f64>,
    #[serde(default)]
    pub reject_threshold: Option<f64>,
    /// By signal name: a weight from 0 to 100, or `null` for the default.
    #[serde(default)]
    #[schema(value_type = Option<BTreeMap<String, Option<f64>>>)]
    pub weights: Option<BTreeMap<String, Option<f64>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum BlocklistKind {
    /// Asked about the client address.
    Ip,
    /// Asked about the sender's domain and the HELO name.
    Domain,
}

impl From<ListKind> for BlocklistKind {
    fn from(kind: ListKind) -> Self {
        match kind {
            ListKind::Ip => Self::Ip,
            ListKind::Domain => Self::Domain,
        }
    }
}

impl From<BlocklistKind> for ListKind {
    fn from(kind: BlocklistKind) -> Self {
        match kind {
            BlocklistKind::Ip => Self::Ip,
            BlocklistKind::Domain => Self::Domain,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum BlocklistAction {
    Reject,
    Junk,
    Score,
}

impl From<ListAction> for BlocklistAction {
    fn from(action: ListAction) -> Self {
        match action {
            ListAction::Reject => Self::Reject,
            ListAction::Junk => Self::Junk,
            ListAction::Score => Self::Score,
        }
    }
}

impl From<BlocklistAction> for ListAction {
    fn from(action: BlocklistAction) -> Self {
        match action {
            BlocklistAction::Reject => Self::Reject,
            BlocklistAction::Junk => Self::Junk,
            BlocklistAction::Score => Self::Score,
        }
    }
}

/// Answers from `first` to `last` (inclusive) are listings with this
/// meaning.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[schema(example = json!({"first": "127.0.0.4", "last": "127.0.0.7", "meaning": "XBL"}))]
pub struct ReturnCode {
    pub first: String,
    /// Left out: the same as `first`.
    #[serde(default)]
    #[schema(required = false)]
    pub last: Option<String>,
    #[serde(default)]
    #[schema(required = false)]
    pub meaning: Option<String>,
}

impl ReturnCode {
    fn of(rule: &policy::CodeRule) -> Self {
        Self {
            first: rule.first.to_string(),
            last: Some(rule.last.to_string()),
            meaning: Some(rule.meaning.clone()),
        }
    }

    fn input(self) -> CodeInput {
        CodeInput {
            first: self.first,
            last: self.last,
            meaning: self.meaning,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BlocklistPreset {
    pub id: &'static str,
    pub name: &'static str,
    pub kind: BlocklistKind,
    pub zone: &'static str,
    /// With a Data Query Service key the zone asked is `<key>.<dqsZone>`;
    /// `null` when the list has no such service.
    #[schema(required = true)]
    pub dqs_zone: Option<&'static str>,
    pub ipv6: bool,
    pub action: BlocklistAction,
    pub weight: f64,
    pub codes: Vec<ReturnCode>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BlocklistPresetList {
    pub items: Vec<BlocklistPreset>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BlocklistHealth {
    /// `untested`, `ok`, `refused`, `timeout`, `not_found`,
    /// `lists_everything` or `no_ipv6`.
    pub status: String,
    /// The 127.255.255.x address of a refusal.
    #[schema(required = true)]
    pub answer: Option<String>,
    #[schema(required = true)]
    pub checked_at: Option<String>,
    /// `test` or `traffic`.
    #[schema(required = true)]
    pub source: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Blocklist {
    pub id: String,
    pub name: String,
    pub kind: BlocklistKind,
    #[schema(required = true)]
    pub preset: Option<String>,
    pub zone: String,
    #[schema(required = true)]
    pub dqs_key: Option<String>,
    /// What is really asked: `<dqsKey>.<dqsZone>` with a key.
    pub query_zone: String,
    pub enabled: bool,
    /// Also look IPv6 clients up (kind `ip` only).
    pub ipv6: bool,
    pub action: BlocklistAction,
    /// Added to the score when the action is `score`.
    pub weight: f64,
    pub codes: Vec<ReturnCode>,
    pub health: BlocklistHealth,
    pub created_at: String,
}

impl From<BlocklistInfo> for Blocklist {
    fn from(list: BlocklistInfo) -> Self {
        let health = match &list.health {
            Some(health) => BlocklistHealth {
                status: health.status.clone(),
                answer: health.answer.clone(),
                checked_at: Some(timestamp(health.at)),
                source: Some(health.source.clone()),
            },
            None => BlocklistHealth {
                status: "untested".to_owned(),
                answer: None,
                checked_at: None,
                source: None,
            },
        };
        Self {
            query_zone: list.query_zone(),
            kind: list.kind.into(),
            action: list.action.into(),
            codes: list.codes.iter().map(ReturnCode::of).collect(),
            health,
            created_at: timestamp(list.created_at),
            id: list.id,
            name: list.name,
            preset: list.preset,
            zone: list.zone,
            dqs_key: list.dqs_key,
            enabled: list.enabled,
            ipv6: list.ipv6,
            weight: list.weight,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BlocklistList {
    pub items: Vec<Blocklist>,
    /// Always `null`: this list is not paginated.
    #[schema(required = true)]
    pub next_cursor: Option<String>,
    pub total: u64,
}

/// With `preset`, fields left out take the preset's values; without one,
/// `name` and `zone` are required.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateBlocklist {
    #[serde(default)]
    #[schema(examples("spamhaus-zen"))]
    pub preset: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub kind: Option<BlocklistKind>,
    #[serde(default)]
    pub zone: Option<String>,
    #[serde(default)]
    pub dqs_key: Option<String>,
    /// Default false: a new blocklist does nothing until it is enabled.
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub ipv6: Option<bool>,
    #[serde(default)]
    pub action: Option<BlocklistAction>,
    #[serde(default)]
    pub weight: Option<f64>,
    #[serde(default)]
    pub codes: Option<Vec<ReturnCode>>,
}

/// Fields left out keep their value.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateBlocklist {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub zone: Option<String>,
    /// `null` or `""` removes the key.
    #[serde(default, deserialize_with = "double_option")]
    #[schema(value_type = Option<String>)]
    pub dqs_key: Option<Option<String>>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub ipv6: Option<bool>,
    #[serde(default)]
    pub action: Option<BlocklistAction>,
    #[serde(default)]
    pub weight: Option<f64>,
    #[serde(default)]
    pub codes: Option<Vec<ReturnCode>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BlocklistProbe {
    /// The test entry.
    pub subject: String,
    /// The DNS name that was asked.
    pub query: String,
    /// `listed` or `not_listed`.
    pub expect: &'static str,
    /// `listed`, `not_listed`, `refused` or `timeout`.
    pub outcome: &'static str,
    pub answers: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BlocklistTest {
    /// `ok`, `refused`, `timeout`, `not_found`, `lists_everything` or
    /// `no_ipv6`.
    pub status: &'static str,
    #[schema(required = true)]
    pub answer: Option<String>,
    pub checked_at: String,
    pub probes: Vec<BlocklistProbe>,
    /// The blocklist with its new health.
    pub blocklist: Blocklist,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct LookupRequest {
    /// An IP address, a domain or an e-mail address.
    #[schema(example = "192.0.2.1")]
    pub value: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LookupResult {
    pub id: String,
    pub name: String,
    pub query_zone: String,
    pub action: BlocklistAction,
    /// `listed`, `not_listed`, `ignored`, `refused` or `timeout`.
    pub outcome: &'static str,
    pub answers: Vec<String>,
    pub meanings: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Lookup {
    pub value: String,
    /// `ip`, `domain` or `address`.
    pub kind: &'static str,
    pub results: Vec<LookupResult>,
    /// Allowed and blocked sender entries that match the value.
    pub senders: Vec<SenderEntry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum SenderList {
    Allow,
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum SenderEntryKind {
    Address,
    Domain,
    Ip,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum SenderAction {
    Reject,
    Junk,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SenderEntry {
    pub id: String,
    pub list: SenderList,
    pub kind: SenderEntryKind,
    /// An address, a domain, an IP address or a CIDR network.
    pub value: String,
    /// `null` for an allowed sender.
    #[schema(required = true)]
    pub action: Option<SenderAction>,
    pub note: String,
    pub created_at: String,
}

impl From<SenderInfo> for SenderEntry {
    fn from(sender: SenderInfo) -> Self {
        Self {
            list: if sender.allowed() {
                SenderList::Allow
            } else {
                SenderList::Block
            },
            kind: match sender.matcher {
                Matcher::Address(_) => SenderEntryKind::Address,
                Matcher::Domain(_) => SenderEntryKind::Domain,
                Matcher::Net(_) => SenderEntryKind::Ip,
            },
            value: sender.matcher.value(),
            action: match sender.action {
                Action::Accept => None,
                Action::Junk => Some(SenderAction::Junk),
                Action::Reject => Some(SenderAction::Reject),
            },
            note: sender.note,
            created_at: timestamp(sender.created_at),
            id: sender.id,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SenderEntryList {
    pub items: Vec<SenderEntry>,
    /// Always `null`: this list is not paginated.
    #[schema(required = true)]
    pub next_cursor: Option<String>,
    pub total: u64,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateSenderEntry {
    pub list: SenderList,
    pub kind: SenderEntryKind,
    #[schema(example = "example.org")]
    pub value: String,
    /// Block entries only; default `reject`.
    #[serde(default)]
    pub action: Option<SenderAction>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SenderListParams {
    /// `allow` or `block`; left out: both.
    pub list: Option<String>,
    /// Case-insensitive substring of the value or the note.
    pub q: Option<String>,
}

/// The settings of the inbound filter (server_admin).
#[utoipa::path(
    get, path = "/api/admin/antispam/settings", tag = "antispam",
    responses(
        (status = 200, body = AntispamSettings),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn get_settings(
    State(admin): State<Admin>,
    authz: Authz,
) -> Result<Json<AntispamSettings>> {
    authz.require_server_admin()?;
    Ok(Json(admin.mail.antispam_settings().await?.into()))
}

/// Changes the switch, the thresholds or signal weights (server_admin).
#[utoipa::path(
    patch, path = "/api/admin/antispam/settings", tag = "antispam",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = UpdateAntispamSettings,
    responses(
        (status = 200, body = AntispamSettings),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `threshold.range`, \
                                      `threshold.order`, `signal.unknown`, `weight.range` \
                                      or `value.invalid`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn update_settings(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<UpdateAntispamSettings>,
) -> Result<Json<AntispamSettings>> {
    authz.require_server_admin()?;
    let update = SettingsUpdate {
        enabled: body.enabled,
        junk_threshold: body.junk_threshold,
        reject_threshold: body.reject_threshold,
        weights: body.weights.unwrap_or_default().into_iter().collect(),
    };
    let settings = admin.mail.update_antispam_settings(update).await?;
    Ok(Json(settings.into()))
}

/// The blocklists that can be added without typing their details
/// (server_admin).
#[utoipa::path(
    get, path = "/api/admin/antispam/blocklist-presets", tag = "antispam",
    responses(
        (status = 200, body = BlocklistPresetList),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn list_presets(authz: Authz) -> Result<Json<BlocklistPresetList>> {
    authz.require_server_admin()?;
    let items = policy::presets()
        .iter()
        .map(|preset| BlocklistPreset {
            id: preset.id,
            name: preset.name,
            kind: preset.kind.into(),
            zone: preset.zone,
            dqs_zone: preset.dqs_zone,
            ipv6: preset.ipv6,
            action: preset.action.into(),
            weight: preset.weight,
            codes: preset.code_rules().iter().map(ReturnCode::of).collect(),
        })
        .collect();
    Ok(Json(BlocklistPresetList { items }))
}

/// Every blocklist, oldest first (server_admin).
#[utoipa::path(
    get, path = "/api/admin/antispam/blocklists", tag = "antispam",
    responses(
        (status = 200, body = BlocklistList),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn list_blocklists(
    State(admin): State<Admin>,
    authz: Authz,
) -> Result<Json<BlocklistList>> {
    authz.require_server_admin()?;
    let lists = admin.mail.antispam_blocklists().await?;
    Ok(Json(BlocklistList {
        total: lists.len() as u64,
        items: lists.into_iter().map(Blocklist::from).collect(),
        next_cursor: None,
    }))
}

/// Adds a blocklist, from a preset or by hand (server_admin).
#[utoipa::path(
    post, path = "/api/admin/antispam/blocklists", tag = "antispam",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = CreateBlocklist,
    responses(
        (status = 201, body = Blocklist),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `preset.unknown`, \
                                      `zone.invalid`, `zone.taken`, `dqs.unsupported`, \
                                      `dqs.invalid`, `weight.range`, `code.invalid`, \
                                      `code.order`, `value.required` or `value.invalid`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn create_blocklist(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<CreateBlocklist>,
) -> Result<Response> {
    authz.require_server_admin()?;
    let new = NewBlocklist {
        preset: body.preset,
        name: body.name,
        kind: body.kind.map(ListKind::from),
        zone: body.zone,
        dqs_key: body.dqs_key,
        enabled: body.enabled,
        ipv6: body.ipv6,
        action: body.action.map(ListAction::from),
        weight: body.weight,
        codes: body
            .codes
            .map(|codes| codes.into_iter().map(ReturnCode::input).collect()),
    };
    let list = admin.mail.add_antispam_blocklist(new).await?;
    Ok((StatusCode::CREATED, Json(Blocklist::from(list))).into_response())
}

async fn blocklist(admin: &Admin, id: &str) -> Result<BlocklistInfo> {
    admin
        .mail
        .antispam_blocklist(id)
        .await?
        .ok_or_else(ApiError::not_found)
}

/// One blocklist (server_admin).
#[utoipa::path(
    get, path = "/api/admin/antispam/blocklists/{id}", tag = "antispam",
    params(("id" = String, Path, description = "The blocklist's id")),
    responses(
        (status = 200, body = Blocklist),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn get_blocklist(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
) -> Result<Json<Blocklist>> {
    authz.require_server_admin()?;
    Ok(Json(blocklist(&admin, &id).await?.into()))
}

/// Changes a blocklist (server_admin).
#[utoipa::path(
    patch, path = "/api/admin/antispam/blocklists/{id}", tag = "antispam",
    params(
        ("id" = String, Path, description = "The blocklist's id"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    request_body = UpdateBlocklist,
    responses(
        (status = 200, body = Blocklist),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid`, with the codes of creating one",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn update_blocklist(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
    JsonBody(body): JsonBody<UpdateBlocklist>,
) -> Result<Json<Blocklist>> {
    authz.require_server_admin()?;
    let update = BlocklistUpdate {
        name: body.name,
        zone: body.zone,
        dqs_key: body.dqs_key,
        enabled: body.enabled,
        ipv6: body.ipv6,
        action: body.action.map(ListAction::from),
        weight: body.weight,
        codes: body
            .codes
            .map(|codes| codes.into_iter().map(ReturnCode::input).collect()),
    };
    let list = admin.mail.update_antispam_blocklist(&id, update).await?;
    Ok(Json(list.into()))
}

/// Removes a blocklist (server_admin).
#[utoipa::path(
    delete, path = "/api/admin/antispam/blocklists/{id}", tag = "antispam",
    params(
        ("id" = String, Path, description = "The blocklist's id"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    responses(
        (status = 204, description = "Removed"),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn delete_blocklist(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
) -> Result<StatusCode> {
    authz.require_server_admin()?;
    admin.mail.delete_antispam_blocklist(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn addresses(answers: &[std::net::Ipv4Addr]) -> Vec<String> {
    answers.iter().map(ToString::to_string).collect()
}

/// `(outcome, answers, meanings)` as the API spells a blocklist's reply.
fn spell(reply: &Reply) -> (&'static str, Vec<String>, Vec<String>) {
    match reply {
        Reply::Listed { answers, meanings } => ("listed", addresses(answers), meanings.clone()),
        Reply::NotListed => ("not_listed", Vec::new(), Vec::new()),
        Reply::Ignored { answers } => ("ignored", addresses(answers), Vec::new()),
        Reply::Refused(answer) => ("refused", vec![answer.to_string()], Vec::new()),
        Reply::Timeout => ("timeout", Vec::new(), Vec::new()),
    }
}

/// Asks the blocklist about its test entries and keeps the result as its
/// health (server_admin).
#[utoipa::path(
    post, path = "/api/admin/antispam/blocklists/{id}/test", tag = "antispam",
    params(
        ("id" = String, Path, description = "The blocklist's id"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    responses(
        (status = 200, body = BlocklistTest),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`antispam.unavailable`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn test_blocklist(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
) -> Result<Json<BlocklistTest>> {
    authz.require_server_admin()?;
    let list = blocklist(&admin, &id).await?;
    let report = filter(&admin)?.test(&list.engine()).await;
    let list = admin
        .mail
        .record_antispam_test(&id, report.health, report.answer)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let checked_at = list.health.as_ref().map_or(0, |health| health.at);
    Ok(Json(BlocklistTest {
        status: report.health.as_str(),
        answer: report.answer.map(|answer| answer.to_string()),
        checked_at: timestamp(checked_at),
        probes: report
            .probes
            .iter()
            .map(|probe| {
                let (outcome, answers, _) = spell(&probe.reply);
                BlocklistProbe {
                    subject: probe.subject.clone(),
                    query: probe.query.clone(),
                    expect: if probe.expect_listed {
                        "listed"
                    } else {
                        "not_listed"
                    },
                    outcome,
                    answers,
                }
            })
            .collect(),
        blocklist: list.into(),
    }))
}

/// Checks an IP address, a domain or an e-mail address against every
/// enabled blocklist and the sender entries (server_admin).
#[utoipa::path(
    post, path = "/api/admin/antispam/lookup", tag = "antispam",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = LookupRequest,
    responses(
        (status = 200, body = Lookup),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`antispam.unavailable`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `lookup.invalid` or \
                                      `value.required`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn lookup(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<LookupRequest>,
) -> Result<Json<Lookup>> {
    authz.require_server_admin()?;
    let text = body.value.trim();
    if text.is_empty() {
        return Err(ApiError::field("value", "value.required"));
    }
    let senders = admin.mail.antispam_senders().await?;
    let matching = |covers: &dyn Fn(&Matcher) -> bool| -> Vec<SenderEntry> {
        senders
            .iter()
            .filter(|sender| covers(&sender.matcher))
            .cloned()
            .map(SenderEntry::from)
            .collect()
    };
    let (value, kind, target, senders) = if let Ok(ip) = text.parse::<IpAddr>() {
        let ip = ip.to_canonical();
        let senders = matching(&|matcher| matcher.covers_ip(ip));
        (ip.to_string(), "ip", Target::Ip(ip), senders)
    } else if text.contains('@') {
        let address = normalize_mail_address(text)
            .ok_or_else(|| ApiError::field("value", "lookup.invalid"))?;
        let domain = address.rsplit_once('@').map_or("", |(_, domain)| domain);
        let target = Target::Domain(domain.to_owned());
        let senders = matching(&|matcher| matcher.covers_address(&address));
        (address, "address", target, senders)
    } else {
        let domain =
            normalize_domain(text).ok_or_else(|| ApiError::field("value", "lookup.invalid"))?;
        let senders = matching(
            &|matcher| matches!(matcher, Matcher::Domain(entry) if within(&domain, entry)),
        );
        (domain.clone(), "domain", Target::Domain(domain), senders)
    };

    let filter = filter(&admin)?;
    let lists: Vec<rp_antispam::Blocklist> = admin
        .mail
        .antispam_blocklists()
        .await?
        .iter()
        .filter(|list| list.enabled)
        .map(BlocklistInfo::engine)
        .collect();
    let results = filter
        .lookup(&lists, &target)
        .await
        .into_iter()
        .map(|(list, reply)| {
            let (outcome, answers, meanings) = spell(&reply);
            LookupResult {
                id: list.id,
                name: list.name,
                query_zone: list.query_zone,
                action: list.action.into(),
                outcome,
                answers,
                meanings,
            }
        })
        .collect();
    Ok(Json(Lookup {
        value,
        kind,
        results,
        senders,
    }))
}

/// Allowed and blocked senders, newest first (server_admin).
#[utoipa::path(
    get, path = "/api/admin/antispam/senders", tag = "antispam",
    params(SenderListParams),
    responses(
        (status = 200, body = SenderEntryList),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid`: `list` is neither `allow` nor \
                                      `block`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn list_senders(
    State(admin): State<Admin>,
    authz: Authz,
    Params(params): Params<SenderListParams>,
) -> Result<Json<SenderEntryList>> {
    authz.require_server_admin()?;
    let allow = match params.list.as_deref().map(str::trim) {
        None | Some("") => None,
        Some("allow") => Some(true),
        Some("block") => Some(false),
        Some(_) => return Err(ApiError::field("list", "value.invalid")),
    };
    let q = params.q.unwrap_or_default().trim().to_lowercase();
    let items: Vec<SenderEntry> = admin
        .mail
        .antispam_senders()
        .await?
        .into_iter()
        .filter(|sender| allow.is_none_or(|allow| sender.allowed() == allow))
        .filter(|sender| {
            q.is_empty()
                || sender.matcher.value().contains(&q)
                || sender.note.to_lowercase().contains(&q)
        })
        .map(SenderEntry::from)
        .collect();
    Ok(Json(SenderEntryList {
        total: items.len() as u64,
        items,
        next_cursor: None,
    }))
}

/// Allows or blocks a sender (server_admin).
#[utoipa::path(
    post, path = "/api/admin/antispam/senders", tag = "antispam",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = CreateSenderEntry,
    responses(
        (status = 201, body = SenderEntry),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`sender.limit`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `address.invalid`, \
                                      `domain.invalid`, `cidr.invalid`, `sender.duplicate`, \
                                      `value.required` or `value.invalid`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn create_sender(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<CreateSenderEntry>,
) -> Result<Response> {
    authz.require_server_admin()?;
    let new = NewSender {
        allow: body.list == SenderList::Allow,
        kind: match body.kind {
            SenderEntryKind::Address => SenderKind::Address,
            SenderEntryKind::Domain => SenderKind::Domain,
            SenderEntryKind::Ip => SenderKind::Ip,
        },
        value: body.value,
        action: body.action.map(|action| match action {
            SenderAction::Reject => Action::Reject,
            SenderAction::Junk => Action::Junk,
        }),
        note: body.note,
    };
    let sender = admin.mail.add_antispam_sender(new).await?;
    Ok((StatusCode::CREATED, Json(SenderEntry::from(sender))).into_response())
}

/// Removes an allowed or blocked sender (server_admin).
#[utoipa::path(
    delete, path = "/api/admin/antispam/senders/{id}", tag = "antispam",
    params(
        ("id" = String, Path, description = "The entry's id"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    responses(
        (status = 204, description = "Removed"),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn delete_sender(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
) -> Result<StatusCode> {
    authz.require_server_admin()?;
    admin.mail.delete_antispam_sender(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}
