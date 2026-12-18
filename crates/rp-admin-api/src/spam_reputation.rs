//! The "Content filter: reputation and campaigns" section of
//! docs/admin-api.md: look a sender key up, reset it, and list the
//! campaigns seen most. Server admins only. Nothing here shows message
//! content: counters, fingerprints and times.

use crate::Admin;
use crate::auth::Authz;
use crate::error::{ApiError, FieldError, Problem};
use crate::extract::{JsonBody, Params};
use crate::model::timestamp;
use axum::Json;
use axum::extract::State;
use rp_mail::spam_campaign::{CampaignOrder, CampaignSummary};
use rp_mail::spam_reputation::{Key, ReputationEntry, parse_key};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

type Result<T> = std::result::Result<T, ApiError>;

const CSRF_DESCRIPTION: &str = "Must be `1` on every request that changes state.";
const DEFAULT_CAMPAIGNS: i64 = 50;
const MAX_CAMPAIGNS: i64 = 500;

#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ReputationParams {
    /// `address`, `domain` or `ip`.
    pub kind: Option<String>,
    /// An address, a domain, or an IP address or network (judged by its
    /// `/24` or `/64`).
    pub key: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResetSenderReputation {
    /// `address`, `domain` or `ip`.
    pub kind: String,
    pub key: String,
}

/// One organization's counters of a key, decayed to now.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SenderReputationCounters {
    /// The organization's id; `null` for the global counters that only
    /// administrator training writes.
    #[schema(required = true)]
    pub org: Option<String>,
    /// Messages delivered, decayed.
    pub messages: f64,
    pub spam_reports: f64,
    pub ham_reports: f64,
    /// Messages delivered, decayed with a one-day half-life.
    pub recent_messages: f64,
    /// Spam reports per message seen.
    pub spam_ratio: f64,
    /// Whether the counters make the sender bad (`REP_BAD`, `REP_IP_BAD`).
    pub bad: bool,
    /// Whether they make it good (`REP_GOOD`, unless a free mail domain).
    pub good: bool,
    pub first_seen: String,
    pub updated_at: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SenderReputation {
    pub kind: String,
    /// The key as the engine normalises it (an IP address becomes its
    /// network).
    pub key: String,
    /// One entry per organization with counters; empty when the server
    /// never saw the key.
    pub items: Vec<SenderReputationCounters>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SenderReputationReset {
    /// Counter rows removed (one per organization).
    pub removed: u64,
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CampaignParams {
    /// 1 to 500, default 50.
    pub limit: Option<String>,
    /// `sightings` (default) or `reports`.
    pub order: Option<String>,
}

/// A campaign: near-identical messages with one fingerprint.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SpamCampaign {
    /// The 64-bit SimHash, 16 hexadecimal digits.
    pub fingerprint: String,
    pub first_seen: String,
    pub last_seen: String,
    pub sightings: u64,
    /// Estimated distinct senders.
    pub senders: u64,
    /// Estimated distinct unauthenticated senders on `burstDay`.
    pub burst_senders: u64,
    /// The latest day with unauthenticated sightings (`YYYY-MM-DD`).
    #[schema(required = true)]
    pub burst_day: Option<String>,
    /// Reports of every organization.
    pub spam_reports: u64,
    pub ham_reports: u64,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SpamCampaignList {
    pub items: Vec<SpamCampaign>,
}

fn round(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

impl From<&ReputationEntry> for SenderReputationCounters {
    fn from(entry: &ReputationEntry) -> Self {
        let c = &entry.counters;
        Self {
            org: (!entry.org.is_empty()).then(|| entry.org.clone()),
            messages: round(c.messages),
            spam_reports: round(c.spam),
            ham_reports: round(c.ham),
            recent_messages: round(c.short),
            spam_ratio: round(entry.spam_ratio),
            bad: entry.bad,
            good: entry.good,
            first_seen: timestamp(c.first_seen),
            updated_at: timestamp(c.updated_at),
        }
    }
}

impl From<CampaignSummary> for SpamCampaign {
    fn from(c: CampaignSummary) -> Self {
        Self {
            fingerprint: c.fingerprint,
            first_seen: timestamp(c.first_seen),
            last_seen: timestamp(c.last_seen),
            sightings: c.sightings,
            senders: c.senders,
            burst_senders: c.burst_senders,
            burst_day: c
                .burst_day
                .map(|day| timestamp(day.saturating_mul(86_400))[..10].to_owned()),
            spam_reports: c.spam_reports,
            ham_reports: c.ham_reports,
        }
    }
}

/// The key of a request, normalised, or the request's field errors.
fn key_of(kind: Option<&str>, key: Option<&str>) -> Result<Key> {
    let kind = kind.map(str::trim).unwrap_or_default();
    let key = key.map(str::trim).unwrap_or_default();
    let mut errors = Vec::new();
    if !matches!(kind, "address" | "domain" | "ip") {
        errors.push(FieldError::new("kind", "value.invalid"));
    } else if key.is_empty() {
        errors.push(FieldError::new("key", "value.required"));
    }
    if !errors.is_empty() {
        return Err(ApiError::invalid(errors));
    }
    parse_key(kind, key).ok_or_else(|| ApiError::field("key", "value.invalid"))
}

/// A sender key's reputation in every organization (server_admin).
#[utoipa::path(
    get, path = "/api/admin/antispam/engine/reputation", tag = "antispam",
    params(ReputationParams),
    responses(
        (status = 200, body = SenderReputation),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid`: `kind` is not one of the three, \
                                      or `key` is missing or not of that kind",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn get_reputation(
    State(admin): State<Admin>,
    authz: Authz,
    Params(params): Params<ReputationParams>,
) -> Result<Json<SenderReputation>> {
    authz.require_server_admin()?;
    let key = key_of(params.kind.as_deref(), params.key.as_deref())?;
    let entries = admin.mail.spam_reputation(&key).await?;
    Ok(Json(SenderReputation {
        kind: key.kind.as_str().to_owned(),
        key: key.value.clone(),
        items: entries.iter().map(SenderReputationCounters::from).collect(),
    }))
}

/// Forgets a sender key's reputation in every organization (server_admin).
/// Its next message is judged as a first-time sender's.
#[utoipa::path(
    delete, path = "/api/admin/antispam/engine/reputation", tag = "antispam",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = ResetSenderReputation,
    responses(
        (status = 200, body = SenderReputationReset),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn reset_reputation(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<ResetSenderReputation>,
) -> Result<Json<SenderReputationReset>> {
    authz.require_server_admin()?;
    let key = key_of(Some(&body.kind), Some(&body.key))?;
    let removed = admin.mail.reset_spam_reputation(&key).await?;
    tracing::info!(kind = key.kind.as_str(), removed, "sender reputation reset");
    Ok(Json(SenderReputationReset { removed }))
}

/// The campaigns seen most, or reported most (server_admin). Counts and
/// times only: no message content is stored.
#[utoipa::path(
    get, path = "/api/admin/antispam/engine/campaigns", tag = "antispam",
    params(CampaignParams),
    responses(
        (status = 200, body = SpamCampaignList),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid`: `limit` or `order`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn list_campaigns(
    State(admin): State<Admin>,
    authz: Authz,
    Params(params): Params<CampaignParams>,
) -> Result<Json<SpamCampaignList>> {
    authz.require_server_admin()?;
    let mut errors = Vec::new();
    let limit = match params.limit.as_deref().map(str::trim) {
        None | Some("") => DEFAULT_CAMPAIGNS,
        Some(raw) => match raw.parse::<i64>() {
            Ok(n) if (1..=MAX_CAMPAIGNS).contains(&n) => n,
            _ => {
                errors.push(FieldError::new("limit", "value.invalid"));
                DEFAULT_CAMPAIGNS
            }
        },
    };
    let order = match params.order.as_deref().map(str::trim) {
        None | Some("") | Some("sightings") => CampaignOrder::Sightings,
        Some("reports") => CampaignOrder::Reports,
        Some(_) => {
            errors.push(FieldError::new("order", "value.invalid"));
            CampaignOrder::Sightings
        }
    };
    if !errors.is_empty() {
        return Err(ApiError::invalid(errors));
    }
    let items = admin
        .mail
        .spam_campaigns(order, limit)
        .await?
        .into_iter()
        .map(SpamCampaign::from)
        .collect();
    Ok(Json(SpamCampaignList { items }))
}
