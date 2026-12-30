//! The tracking center: search the message trace and read one trace with
//! its timeline (docs/admin-api.md, "Tracking center and logs").
//!
//! Server admins see everything. A domain admin sees traces whose sender
//! or a recipient is in their domains, and of a message that someone else
//! sent, only the recipients in their domains.

use crate::Admin;
use crate::auth::Authz;
use crate::error::{ApiError, FieldError, Problem};
use crate::extract::Params;
use crate::model::timestamp;
use axum::Json;
use axum::extract::{Path, State};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rp_core::domain_of;
use rp_mail::trace::{Trace as StoredTrace, TraceQuery, TraceSummary as StoredSummary};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use utoipa::{IntoParams, ToSchema};

const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 500;
const MAX_FILTER_CHARS: usize = 256;
const DIRECTIONS: [&str; 2] = ["inbound", "outbound"];
const STATUSES: [&str; 6] = [
    "delivered",
    "junk",
    "rejected",
    "deferred",
    "queued",
    "bounced",
];

/// The query of the trace search. Filters combine with AND.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct TraceParams {
    /// RFC 3339; only traces at or after this time.
    pub from: Option<String>,
    /// RFC 3339; only traces before this time.
    pub until: Option<String>,
    /// Case-insensitive substring of the envelope sender.
    pub sender: Option<String>,
    /// Case-insensitive substring of any envelope recipient.
    pub recipient: Option<String>,
    /// `inbound` or `outbound`.
    pub direction: Option<String>,
    /// `delivered`, `junk`, `rejected`, `deferred`, `queued` or `bounced`.
    pub status: Option<String>,
    /// The whole Message-ID, with or without angle brackets.
    pub message_id: Option<String>,
    /// Case-insensitive substring of the subject.
    pub q: Option<String>,
    /// Page size, 1 to 500 (larger values count as 500). Default 50.
    #[param(value_type = Option<u32>, minimum = 1, maximum = 500)]
    pub limit: Option<String>,
    /// `nextCursor` of the previous page.
    pub cursor: Option<String>,
}

fn is_trace_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn encode_cursor(next: Option<(i64, String)>) -> Option<String> {
    next.map(|(at, id)| URL_SAFE_NO_PAD.encode(format!("{at}:{id}")))
}

fn decode_cursor(cursor: &str) -> Option<(i64, String)> {
    let bytes = URL_SAFE_NO_PAD.decode(cursor).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let (at, id) = text.split_once(':')?;
    is_trace_id(id).then(|| Some((at.parse().ok()?, id.to_owned())))?
}

impl TraceParams {
    /// The store query, with `domains` still to fill in.
    fn query(self) -> Result<TraceQuery, ApiError> {
        let mut errors = Vec::new();
        let mut invalid = |field: &str| errors.push(FieldError::new(field, "value.invalid"));
        let clean =
            |value: Option<String>| value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());

        let mut time = |field: &str, value: Option<String>| {
            let value = clean(value)?;
            match OffsetDateTime::parse(&value, &Rfc3339) {
                Ok(time) => Some(time.unix_timestamp()),
                Err(_) => {
                    invalid(field);
                    None
                }
            }
        };
        let from = time("from", self.from);
        let until = time("until", self.until);

        let mut text = |field: &str, value: Option<String>| {
            let value = clean(value)?;
            if value.chars().count() > MAX_FILTER_CHARS {
                invalid(field);
                return None;
            }
            Some(value)
        };
        let sender = text("sender", self.sender);
        let recipient = text("recipient", self.recipient);
        let subject = text("q", self.q);
        let message_id = text("messageId", self.message_id).map(|id| {
            let id = id.strip_prefix('<').unwrap_or(&id);
            id.strip_suffix('>').unwrap_or(id).to_owned()
        });

        let mut one_of = |field: &str, value: Option<String>, known: &[&str]| {
            let value = clean(value)?;
            if known.contains(&value.as_str()) {
                Some(value)
            } else {
                invalid(field);
                None
            }
        };
        let direction = one_of("direction", self.direction, &DIRECTIONS);
        let status = one_of("status", self.status, &STATUSES);

        let limit = match clean(self.limit) {
            None => DEFAULT_LIMIT,
            Some(raw) => match raw.parse::<u64>() {
                Ok(0) | Err(_) => {
                    invalid("limit");
                    DEFAULT_LIMIT
                }
                Ok(n) => n.min(u64::from(MAX_LIMIT)) as u32,
            },
        };
        let after = match clean(self.cursor) {
            None => None,
            Some(cursor) => {
                let decoded = decode_cursor(&cursor);
                if decoded.is_none() {
                    invalid("cursor");
                }
                decoded
            }
        };
        if !errors.is_empty() {
            return Err(ApiError::invalid(errors));
        }
        Ok(TraceQuery {
            domains: None,
            from,
            until,
            sender,
            recipient,
            subject,
            direction,
            status,
            message_id,
            after,
            limit,
        })
    }
}

/// One message in the trace search.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(example = json!({
    "id": "0193a1b2c3d4e5f60718293a4b5c6d7e", "time": "2026-11-27T10:00:00Z",
    "direction": "inbound", "status": "junk", "sender": "eva@remote.test",
    "recipients": ["ana@example.org"], "subject": "Hello", "messageId": "abc@remote.test",
    "size": 2048, "spamScore": 6.5, "queueId": null
}))]
pub struct TraceSummary {
    /// 32 hex digits.
    pub id: String,
    /// When the message arrived or was submitted.
    pub time: String,
    #[schema(examples("inbound", "outbound"))]
    pub direction: String,
    #[schema(examples("delivered", "junk", "rejected", "deferred", "queued", "bounced"))]
    pub status: String,
    /// The envelope sender, lowercase; empty for a bounce.
    pub sender: String,
    /// The envelope recipients, lowercase.
    pub recipients: Vec<String>,
    /// The first 200 characters; null without one.
    #[schema(required = true)]
    pub subject: Option<String>,
    /// Without angle brackets; null without one.
    #[schema(required = true)]
    pub message_id: Option<String>,
    /// Bytes; null when no message was received.
    #[schema(required = true)]
    pub size: Option<u64>,
    /// Inbound mail the filter scored, else null.
    #[schema(required = true)]
    pub spam_score: Option<f64>,
    /// Outbound: the id the client got in `250 queued as`.
    #[schema(required = true)]
    pub queue_id: Option<String>,
}

/// A page of the trace search, newest first. There is no `total`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TraceList {
    pub items: Vec<TraceSummary>,
    #[schema(required = true)]
    pub next_cursor: Option<String>,
}

/// The SMTP session a message came in on.
#[derive(Debug, Serialize, ToSchema)]
pub struct TraceClient {
    pub ip: String,
    pub helo: String,
    pub tls: bool,
}

/// One recipient of a traced message and where it stands.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Delivery {
    pub recipient: String,
    /// Inbound: `delivered`, `junk`, `rejected`, `deferred`. Outbound:
    /// `queued`, `delivered`, `deferred`, `bounced`.
    pub status: String,
    /// The last SMTP reply about this recipient; null while queued.
    #[schema(required = true)]
    pub reply: Option<String>,
    /// Outbound and deferred: when the queue tries again.
    #[schema(required = true)]
    pub next_attempt_at: Option<String>,
}

/// One authentication result of a [`Verdict`]. `selector` only for DKIM,
/// `policy` (`none`, `quarantine`, `reject`) only for DMARC.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuthResult {
    #[schema(examples(
        "pass",
        "fail",
        "softfail",
        "neutral",
        "none",
        "temperror",
        "permerror"
    ))]
    pub result: String,
    pub domain: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
}

/// A filter signal that fired, with its weight.
#[derive(Debug, Serialize, ToSchema)]
pub struct VerdictTest {
    #[schema(example = "SPF_FAIL")]
    pub name: String,
    pub score: f64,
}

/// What the inbound filter decided about a message, and why.
#[derive(Debug, Serialize, ToSchema)]
pub struct Verdict {
    #[schema(examples("accept", "junk", "reject"))]
    pub action: String,
    /// `dmarc-reject`, `dmarc-quarantine`, `spf-fail`, `dnsbl` or `score`;
    /// null for `accept`.
    #[schema(required = true)]
    pub reason: Option<String>,
    pub score: f64,
    pub tests: Vec<VerdictTest>,
    pub spf: AuthResult,
    /// One per signature.
    pub dkim: Vec<AuthResult>,
    pub dmarc: AuthResult,
    /// The blocklist zone that lists the client.
    #[schema(required = true)]
    pub dnsbl: Option<String>,
}

/// One line of a trace's timeline. `time`, `kind` and `recipient` are
/// always there; the other fields depend on `kind` and are absent where
/// they do not belong (see docs/admin-api.md for the table).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct TraceEvent {
    pub time: String,
    #[schema(examples(
        "received",
        "filtered",
        "delivered",
        "rejected",
        "deferred",
        "submitted",
        "queued",
        "attempt",
        "dsn"
    ))]
    pub kind: String,
    /// Null when the event is about the whole message.
    #[schema(required = true)]
    pub recipient: Option<String>,
    pub client_ip: Option<String>,
    pub helo: Option<String>,
    /// A boolean, or for `attempt` null, `false` or
    /// `{ "version", "verified" }`.
    #[schema(value_type = Option<Object>)]
    pub tls: Option<Value>,
    pub action: Option<String>,
    pub score: Option<f64>,
    /// `inbox` or `junk`.
    pub mailbox: Option<String>,
    /// `rcpt` or `data`.
    pub stage: Option<String>,
    /// `unknown_recipient`, `relay_denied`, `dnsbl`, `blocked` (stage
    /// `rcpt`); `attachment` (a blocked type, a password-protected archive,
    /// or a message that could not be checked), `structure`
    /// (parts nested too deeply), `spam`, `dmarc`, `dnsbl`, `blocked` or
    /// `sieve` (stage `data`).
    pub reason: Option<String>,
    pub reply: Option<String>,
    pub account: Option<String>,
    /// `smtp` or `web`.
    pub source: Option<String>,
    pub queue_id: Option<String>,
    /// `delivered`, `deferred` or `bounced`.
    pub result: Option<String>,
    pub local: Option<bool>,
    pub remote_host: Option<String>,
    pub remote_ip: Option<String>,
    pub next_attempt_at: Option<String>,
    /// `failure` or `delay`.
    pub notice: Option<String>,
    pub to: Option<String>,
}

/// One message with everything the trace knows about it.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Trace {
    #[serde(flatten)]
    pub summary: TraceSummary,
    /// How it reached the server.
    #[schema(examples("smtp", "web"))]
    pub source: String,
    /// Null for web submissions.
    #[schema(required = true)]
    pub client: Option<TraceClient>,
    /// Outbound: the login that submitted it.
    #[schema(required = true)]
    pub account: Option<String>,
    /// Null unless the inbound filter ran.
    #[schema(required = true, value_type = Option<Verdict>)]
    pub verdict: Option<Value>,
    /// One per recipient, in `recipients` order.
    pub deliveries: Vec<Delivery>,
    /// Oldest first.
    #[schema(value_type = Vec<TraceEvent>)]
    pub events: Vec<Value>,
}

/// Whether `address` is in one of `domains`.
fn in_domains(address: &str, domains: &[String]) -> bool {
    domain_of(address).is_some_and(|domain| domains.iter().any(|d| d == domain))
}

/// Leaves out what a domain admin may not see: the recipients of other
/// domains, unless the message was sent from one of theirs.
fn scoped(mut summary: StoredSummary, scope: Option<&[String]>) -> StoredSummary {
    if let Some(domains) = scope
        && !in_domains(&summary.sender, domains)
    {
        summary.recipients.retain(|r| in_domains(&r.rcpt, domains));
    }
    summary
}

fn summary_dto(summary: &StoredSummary) -> TraceSummary {
    TraceSummary {
        id: summary.id.clone(),
        time: timestamp(summary.at),
        direction: summary.direction.clone(),
        status: summary.status.clone(),
        sender: summary.sender.clone(),
        recipients: summary.recipients.iter().map(|r| r.rcpt.clone()).collect(),
        subject: summary.subject.clone(),
        message_id: summary.message_id.clone(),
        size: summary.size,
        spam_score: summary.spam_score,
        queue_id: (summary.direction == "outbound").then(|| summary.id.clone()),
    }
}

/// An event as the API shows it: the stored fields of its kind behind
/// `time`, `kind` and `recipient`, with times as RFC 3339.
fn event_dto(event: &rp_mail::trace::StoredEvent) -> Value {
    let mut out = Map::new();
    out.insert("time".into(), timestamp(event.at).into());
    out.insert("kind".into(), event.kind.clone().into());
    let recipient = (!event.rcpt.is_empty()).then(|| event.rcpt.clone());
    out.insert("recipient".into(), recipient.into());
    if let Ok(Value::Object(detail)) = serde_json::from_str(&event.detail) {
        for (name, mut value) in detail {
            if name == "nextAttemptAt"
                && let Some(at) = value.as_i64()
            {
                value = timestamp(at).into();
            }
            out.entry(name).or_insert(value);
        }
    }
    Value::Object(out)
}

fn trace_dto(trace: StoredTrace, scope: Option<&[String]>) -> Trace {
    let StoredTrace {
        summary,
        source,
        client_ip,
        helo,
        tls,
        account,
        verdict,
        events,
    } = trace;
    let summary = scoped(summary, scope);
    let shown = |rcpt: &str| rcpt.is_empty() || summary.recipients.iter().any(|r| r.rcpt == rcpt);
    Trace {
        source,
        client: client_ip.map(|ip| TraceClient {
            ip,
            helo: helo.unwrap_or_default(),
            tls: tls.unwrap_or(false),
        }),
        account,
        verdict: verdict.and_then(|json| serde_json::from_str(&json).ok()),
        deliveries: summary
            .recipients
            .iter()
            .map(|r| Delivery {
                recipient: r.rcpt.clone(),
                status: r.status.clone(),
                reply: r.reply.clone(),
                next_attempt_at: r.next_attempt_at.map(timestamp),
            })
            .collect(),
        events: events
            .iter()
            .filter(|event| shown(&event.rcpt))
            .map(event_dto)
            .collect(),
        summary: summary_dto(&summary),
    }
}

/// Searches the message trace, newest first. A domain admin gets the
/// traces that involve their domains.
#[utoipa::path(
    get, path = "/api/admin/tracking/messages", tag = "tracking",
    params(TraceParams),
    responses(
        (status = 200, body = TraceList),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `value.invalid` on the parameter",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn search_traces(
    State(admin): State<Admin>,
    authz: Authz,
    Params(params): Params<TraceParams>,
) -> Result<Json<TraceList>, ApiError> {
    let scope = authz.scope();
    let mut query = params.query()?;
    query.domains = scope.clone();
    let page = admin.mail.search_traces(query).await?;
    Ok(Json(TraceList {
        items: page
            .items
            .into_iter()
            .map(|summary| summary_dto(&scoped(summary, scope.as_deref())))
            .collect(),
        next_cursor: encode_cursor(page.next),
    }))
}

/// One trace with its timeline.
#[utoipa::path(
    get, path = "/api/admin/tracking/messages/{id}", tag = "tracking",
    params(("id" = String, Path, description = "The trace's id")),
    responses(
        (status = 200, body = Trace),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`: none of the caller's domains is involved",
         body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn get_trace(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
) -> Result<Json<Trace>, ApiError> {
    if !is_trace_id(&id) {
        return Err(ApiError::not_found());
    }
    let trace = admin
        .mail
        .message_trace(&id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let scope = authz.scope();
    if let Some(domains) = &scope {
        let summary = &trace.summary;
        let involved = in_domains(&summary.sender, domains)
            || summary
                .recipients
                .iter()
                .any(|r| in_domains(&r.rcpt, domains));
        if !involved {
            return Err(ApiError::forbidden());
        }
    }
    Ok(Json(trace_dto(trace, scope.as_deref())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_become_a_query() {
        let id = "0193a1b2c3d4e5f60718293a4b5c6d7e";
        let query = TraceParams {
            from: Some("2026-11-27T10:00:00Z".into()),
            until: Some("2026-11-27T12:00:00+01:00".into()),
            sender: Some(" Eva@ ".into()),
            recipient: Some("ana".into()),
            direction: Some("inbound".into()),
            status: Some("junk".into()),
            message_id: Some("<abc@remote.test>".into()),
            q: Some("offer".into()),
            limit: Some("9999".into()),
            cursor: encode_cursor(Some((1_795_000_000, id.into()))),
        }
        .query()
        .unwrap();
        assert_eq!(query.from, Some(1_795_773_600));
        assert_eq!(query.until, Some(1_795_777_200));
        assert_eq!(query.sender.as_deref(), Some("Eva@"));
        assert_eq!(query.message_id.as_deref(), Some("abc@remote.test"));
        assert_eq!(query.subject.as_deref(), Some("offer"));
        assert_eq!(query.limit, 500);
        assert_eq!(query.after, Some((1_795_000_000, id.to_owned())));

        let defaults = TraceParams {
            sender: Some("  ".into()),
            ..TraceParams::default()
        }
        .query()
        .unwrap();
        assert_eq!(
            defaults,
            TraceQuery {
                limit: 50,
                ..TraceQuery::default()
            }
        );
    }

    #[test]
    fn bad_parameters_are_named() {
        let error = TraceParams {
            from: Some("yesterday".into()),
            until: Some("2026-11-27".into()),
            sender: Some("x".repeat(257)),
            recipient: None,
            direction: Some("sideways".into()),
            status: Some("lost".into()),
            message_id: None,
            q: None,
            limit: Some("0".into()),
            cursor: Some(URL_SAFE_NO_PAD.encode("1:nothex")),
        }
        .query()
        .unwrap_err();
        let fields: Vec<String> = error
            .problem()
            .errors
            .clone()
            .unwrap()
            .into_iter()
            .map(|e| {
                assert_eq!(e.code, "value.invalid");
                e.field
            })
            .collect();
        assert_eq!(
            fields,
            [
                "from",
                "until",
                "sender",
                "direction",
                "status",
                "limit",
                "cursor"
            ]
        );
    }
}
