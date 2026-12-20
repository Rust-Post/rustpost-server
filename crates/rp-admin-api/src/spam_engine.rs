//! The "Content filter" section of docs/admin-api.md: the engine's
//! settings and rule catalog, export and import, the test of a message,
//! statistics and metrics, domain policies, quarantine and shadow-mode
//! disagreements. Server admins only, except domain policies and the
//! quarantine of their own domains, which domain admins may use.

use crate::Admin;
use crate::auth::Authz;
use crate::error::{ApiError, FieldError, Problem};
use crate::extract::{JsonBody, Params};
use crate::model::timestamp;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use rp_mail::spam::{EngineSettings, SpamError, SpamRuntime};
use rp_spam::catalog::{self, RULES};
use rp_spam::settings::{Mode, Primary, Settings};
use rp_store::spam::QuarantineQuery;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use utoipa::{IntoParams, ToSchema};

type Result<T> = std::result::Result<T, ApiError>;

const CSRF_DESCRIPTION: &str = "Must be `1` on every request that changes state.";
/// The largest message the test accepts.
const MAX_TEST_MESSAGE: usize = 10 * 1024 * 1024;

impl From<SpamError> for ApiError {
    fn from(error: SpamError) -> Self {
        match error {
            SpamError::Invalid(errors) => Self::invalid(
                errors
                    .into_iter()
                    .map(|e| FieldError::new(e.field, e.code))
                    .collect(),
            ),
            SpamError::NotFound => Self::not_found(),
            SpamError::Conflict("engine.settings_changed") => Self::new(
                StatusCode::CONFLICT,
                "engine.settings_changed",
                "Someone else changed the settings; reload them",
            ),
            SpamError::Conflict(_) => Self::new(
                StatusCode::CONFLICT,
                "quarantine.busy",
                "The message is being released or is gone",
            ),
            SpamError::Mail(error) => Self::server(error),
        }
    }
}

fn runtime(admin: &Admin) -> Result<Arc<SpamRuntime>> {
    admin.spam.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "engine.unavailable",
            "This server runs without the content filter",
        )
    })
}

/// The engine settings document (docs/spam-engine.md 9). The Rspamd
/// password reads as `********` when one is saved.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngineSettingsView {
    #[schema(value_type = Object)]
    pub settings: Value,
    /// Pass back as `expectedVersion` when saving; 0 before the first save.
    pub version: i64,
    /// `default` until an administrator saved anything, then `database`.
    pub source: String,
    #[schema(required = true)]
    pub updated_at: Option<String>,
    /// What the console needs to know about this node.
    pub analyzers: Vec<String>,
}

fn view(saved: EngineSettings, runtime: &SpamRuntime) -> EngineSettingsView {
    EngineSettingsView {
        settings: saved.settings.to_json(true),
        version: saved.version,
        source: if saved.saved { "database" } else { "default" }.into(),
        updated_at: saved.saved.then(|| timestamp(saved.updated_at)),
        analyzers: runtime
            .engine
            .analyzers()
            .iter()
            .map(|a| a.name().to_owned())
            .collect(),
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveEngineSettings {
    /// The whole document; missing fields take their defaults.
    #[schema(value_type = Object)]
    pub settings: Value,
    pub expected_version: i64,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectedVersion {
    pub expected_version: i64,
}

/// The content filter's settings (server_admin).
#[utoipa::path(
    get, path = "/api/admin/antispam/engine/settings", tag = "antispam",
    responses(
        (status = 200, body = EngineSettingsView),
        (status = 403, description = "`admin.forbidden`", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "`engine.unavailable`", body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn get_settings(
    State(admin): State<Admin>,
    authz: Authz,
) -> Result<Json<EngineSettingsView>> {
    authz.require_server_admin()?;
    let runtime = runtime(&admin)?;
    let saved = admin.mail.spam_settings().await.map_err(ApiError::server)?;
    Ok(Json(view(saved, &runtime)))
}

/// Replaces the settings document (server_admin). Applies on every node
/// within a minute, at once on this one.
#[utoipa::path(
    put, path = "/api/admin/antispam/engine/settings", tag = "antispam",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = SaveEngineSettings,
    responses(
        (status = 200, body = EngineSettingsView),
        (status = 409, description = "`engine.settings_changed` or `engine.unavailable`", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with the field errors", body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn save_settings(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<SaveEngineSettings>,
) -> Result<Json<EngineSettingsView>> {
    authz.require_server_admin()?;
    let runtime = runtime(&admin)?;
    let saved = admin
        .mail
        .save_spam_settings(body.settings, body.expected_version)
        .await?;
    reload(&admin, &runtime).await;
    Ok(Json(view(saved, &runtime)))
}

/// Puts every rule weight, analyzer multiplier and category cap back to
/// its default; rules switched off stay off (server_admin).
#[utoipa::path(
    post, path = "/api/admin/antispam/engine/settings/reset-weights", tag = "antispam",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = ExpectedVersion,
    responses((status = 200, body = EngineSettingsView),
        (status = 409, description = "`engine.settings_changed`", body = Problem, content_type = "application/problem+json"))
)]
pub async fn reset_weights(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<ExpectedVersion>,
) -> Result<Json<EngineSettingsView>> {
    authz.require_server_admin()?;
    let runtime = runtime(&admin)?;
    let saved = admin.mail.reset_spam_weights(body.expected_version).await?;
    reload(&admin, &runtime).await;
    Ok(Json(view(saved, &runtime)))
}

async fn reload(admin: &Admin, runtime: &SpamRuntime) {
    if let Err(error) = admin.mail.load_spam(runtime).await {
        tracing::warn!(%error, "could not reload content filter settings");
    }
}

/// One rule of the catalog with its effective weight.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngineRule {
    pub id: String,
    pub analyzer: String,
    pub category: String,
    pub description: String,
    pub default_weight: f64,
    pub weight: f64,
    pub enabled: bool,
    #[schema(required = true)]
    pub group: Option<String>,
    /// The weight or the switch differs from the default.
    pub customized: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EngineRuleList {
    pub items: Vec<EngineRule>,
}

/// Every rule the engine can report (server_admin).
#[utoipa::path(
    get, path = "/api/admin/antispam/engine/rules", tag = "antispam",
    responses((status = 200, body = EngineRuleList))
)]
pub async fn list_rules(State(admin): State<Admin>, authz: Authz) -> Result<Json<EngineRuleList>> {
    authz.require_server_admin()?;
    let saved = admin.mail.spam_settings().await.map_err(ApiError::server)?;
    let items = RULES
        .iter()
        .filter(|r| r.id != catalog::TRUNCATED)
        .map(|rule| {
            let (enabled, weight) = saved.settings.rule(rule.id);
            EngineRule {
                id: rule.id.into(),
                analyzer: rule.analyzer.into(),
                category: rule.category.as_str().into(),
                description: rule.description.into(),
                default_weight: rule.weight,
                weight,
                enabled,
                group: rule.group.map(str::to_owned),
                customized: !enabled || weight != rule.weight,
            }
        })
        .collect();
    Ok(Json(EngineRuleList { items }))
}

/// The configuration as one document, for another server or a backup
/// (server_admin). The Rspamd password is left out.
#[utoipa::path(
    get, path = "/api/admin/antispam/engine/export", tag = "antispam",
    responses((status = 200, body = Object))
)]
pub async fn export(State(admin): State<Admin>, authz: Authz) -> Result<Response> {
    authz.require_server_admin()?;
    let document = admin
        .mail
        .export_spam_configuration()
        .await
        .map_err(ApiError::server)?;
    Ok((
        [(
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"rustpost-spam-config.json\"",
        )],
        Json(document),
    )
        .into_response())
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportConfiguration {
    /// A document from `GET /export`.
    #[schema(value_type = Object)]
    pub document: Value,
    pub expected_version: i64,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    pub version: i64,
    /// The imported Rspamd is another host's: its password must be set
    /// again (a saved password never goes to another host).
    pub rspamd_password_cleared: bool,
    pub domain_policies: usize,
    /// Domains of the document this server does not host, not imported.
    pub skipped_domains: Vec<String>,
    /// Allowed and blocked senders in the document, to add through
    /// `POST /api/admin/antispam/senders`.
    #[schema(value_type = Vec<Object>)]
    pub senders: Vec<Value>,
}

/// Applies an exported configuration (server_admin): settings and domain
/// policies, all validated before anything is written.
#[utoipa::path(
    post, path = "/api/admin/antispam/engine/import", tag = "antispam",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = ImportConfiguration,
    responses((status = 200, body = ImportResult),
        (status = 409, description = "`engine.settings_changed`", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid`: `format.unknown`, field errors under `settings.` and `domainPolicies[i]`", body = Problem, content_type = "application/problem+json"))
)]
pub async fn import(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<ImportConfiguration>,
) -> Result<Json<ImportResult>> {
    authz.require_server_admin()?;
    let runtime = runtime(&admin)?;
    let senders = body
        .document
        .get("senders")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let summary = admin
        .mail
        .import_spam_configuration(body.document, body.expected_version)
        .await?;
    reload(&admin, &runtime).await;
    Ok(Json(ImportResult {
        rspamd_password_cleared: summary.rspamd_password_cleared,
        version: summary.version,
        domain_policies: summary.domain_policies,
        skipped_domains: summary.skipped_domains,
        senders,
    }))
}

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnalyzeEnvelope {
    /// The client address; default 127.0.0.1.
    pub client_ip: Option<String>,
    pub helo: Option<String>,
    pub mail_from: Option<String>,
    /// Local recipients, for their domain policies and preferences.
    #[serde(default)]
    pub rcpt: Vec<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnalyzeMessage {
    /// The message, RFC 5322, as text.
    pub raw: String,
    #[serde(default)]
    pub envelope: AnalyzeEnvelope,
    /// Verify SPF, DKIM and DMARC with live DNS, as for delivery. Off: the
    /// sender counts as not verified and no blocklist is asked.
    #[serde(default)]
    pub verify_sender: bool,
    /// Ask Rspamd too and show both engines side by side.
    #[serde(default)]
    pub compare: bool,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Analysis {
    /// The inbound filter's verdict on the sender.
    #[schema(value_type = Object)]
    pub auth: Value,
    /// The engine's analysis and each recipient's decision, as the
    /// message trace keeps it.
    #[schema(value_type = Object)]
    pub engine: Value,
    #[schema(value_type = Object)]
    pub message: Value,
}

/// Analyzes a message as delivery would, without delivering it or
/// learning from it (server_admin).
#[utoipa::path(
    post, path = "/api/admin/antispam/engine/analyze", tag = "antispam",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = AnalyzeMessage,
    responses((status = 200, body = Analysis),
        (status = 422, description = "`request.invalid`: `raw.too_large`, `raw.empty`, `ip.invalid`, `rcpt.unknown`", body = Problem, content_type = "application/problem+json"))
)]
pub async fn analyze(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<AnalyzeMessage>,
) -> Result<Json<Analysis>> {
    authz.require_server_admin()?;
    let runtime = runtime(&admin)?;
    let raw = body
        .raw
        .replace("\r\n", "\n")
        .replace('\n', "\r\n")
        .into_bytes();
    if raw.is_empty() || body.raw.trim().is_empty() {
        return Err(ApiError::invalid(vec![FieldError::new("raw", "raw.empty")]));
    }
    if raw.len() > MAX_TEST_MESSAGE {
        return Err(ApiError::invalid(vec![FieldError::new(
            "raw",
            "raw.too_large",
        )]));
    }
    let envelope = body.envelope;
    let ip: std::net::IpAddr = match envelope.client_ip.as_deref() {
        Some(text) => text.trim().parse().map_err(|_| {
            ApiError::invalid(vec![FieldError::new("envelope.clientIp", "ip.invalid")])
        })?,
        None => std::net::IpAddr::from([127, 0, 0, 1]),
    };
    let helo = envelope.helo.unwrap_or_else(|| "localhost".into());
    let mail_from = envelope.mail_from.unwrap_or_default();
    let filter = admin.antispam.clone();
    let checked = match (&filter, body.verify_sender) {
        (Some(filter), true) => {
            let client = rp_antispam::Client {
                ip,
                helo: &helo,
                mail_from: &mail_from,
                screening: None,
            };
            Some(filter.check(&client, &raw).await)
        }
        _ => None,
    };
    let verdict = match &checked {
        Some(checked) => checked.verdict.clone(),
        None => rp_antispam::decide(
            &rp_antispam::Scoring::default(),
            rp_antispam::Facts {
                auth: rp_antispam::AuthResults::temp_error(),
                listings: Vec::new(),
                rule: None,
                helo: rp_antispam::Helo::Unknown,
                has_date: true,
                has_message_id: true,
                has_from: true,
            },
        ),
    };
    let scoring = filter
        .as_ref()
        .map(|f| f.policy().scoring.clone())
        .unwrap_or_default();
    let mut recipients = Vec::new();
    let mut policy_for = Vec::new();
    for (i, rcpt) in envelope.rcpt.iter().enumerate().take(50) {
        let address = rp_core::normalize_address(rcpt);
        let account = admin
            .mail
            .lookup_recipient(&address)
            .await
            .map_err(ApiError::server)?
            .ok_or_else(|| {
                ApiError::invalid(vec![FieldError::new(
                    format!("envelope.rcpt[{i}]"),
                    "rcpt.unknown",
                )])
            })?;
        let domain = rp_core::domain_of(&address)
            .unwrap_or_default()
            .to_ascii_lowercase();
        recipients.push(rp_spam::Recipient {
            address: address.clone(),
            domain: domain.clone(),
            account: Some(account.id.to_string()),
            org: Some(account.org_id.to_string()),
        });
        policy_for.push(rp_mail::spam::PolicyFor {
            account: Some(account.id),
            domain,
        });
    }
    if recipients.is_empty() {
        recipients.push(rp_spam::Recipient::default());
        policy_for.push(rp_mail::spam::PolicyFor {
            account: None,
            domain: String::new(),
        });
    }
    let (current, _) = runtime.engine.settings();
    let settings = body.compare.then(|| {
        let mut settings: Settings = (*current).clone();
        if settings.mode == Mode::Native {
            settings.mode = Mode::Shadow;
            settings.primary = Primary::Native;
        }
        settings
    });
    let request = rp_spam::Request {
        raw: Arc::new(raw.clone()),
        envelope: rp_spam::Envelope {
            client_ip: Some(ip),
            helo: helo.clone(),
            mail_from: mail_from.clone(),
            recipients: recipients.clone(),
            queue_id: "test".into(),
            hostname: admin.hostname.to_string(),
        },
        auth: verdict.auth.clone(),
        authenticated_domain: None,
        local_domains: runtime.local_domains(),
        purpose: rp_spam::Purpose::Test,
    };
    let analysis = runtime.engine.analyze_with(request, settings).await;
    let policies = admin
        .mail
        .spam_policies(
            &runtime,
            &analysis.settings,
            scoring.junk_threshold,
            scoring.reject_threshold,
            &policy_for,
        )
        .await;
    let evaluation = rp_spam::evaluate(&analysis, &verdict, &policies);
    let addresses: Vec<String> = recipients.iter().map(|r| r.address.clone()).collect();
    let view = &analysis.view;
    Ok(Json(Analysis {
        auth: serde_json::json!({
            "verified": checked.is_some(),
            "action": verdict.action.as_str(),
            "reason": verdict.reason.map(|r| r.as_str()),
            "score": verdict.score,
            "tests": verdict.tests.iter().map(|t| t.name()).collect::<Vec<_>>(),
            "spf": verdict.auth.spf.result.as_str(),
            "dmarc": verdict.auth.dmarc.result.as_str(),
            "dkimPass": verdict.auth.dkim_pass(),
        }),
        engine: evaluation.trace(&analysis, &addresses),
        message: serde_json::json!({
            "size": view.size,
            "truncated": view.truncated,
            "subject": view.subject.chars().take(200).collect::<String>(),
            "parts": view.structure.parts,
            "links": view.links.iter().take(50).map(|l| l.redacted()).collect::<Vec<_>>(),
            "attachments": view.attachments.iter().map(|a| serde_json::json!({
                "name": a.name, "type": a.content_type, "size": a.size, "sniffed": a.sniffed.as_str(),
            })).collect::<Vec<_>>(),
            "authenticatedDomain": rp_spam::engine::authenticated_domain(&verdict.auth, view),
        }),
    }))
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AnalyzerStats {
    pub analyzer: String,
    pub runs: u64,
    pub errors: u64,
    pub timeouts: u64,
    pub skipped: u64,
    #[schema(required = true)]
    pub p50_ms: Option<f64>,
    #[schema(required = true)]
    pub p95_ms: Option<f64>,
    #[schema(required = true)]
    pub p99_ms: Option<f64>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngineStats {
    /// This node only, since it started.
    pub node: String,
    #[schema(value_type = Object)]
    pub messages: Value,
    pub analyzers: Vec<AnalyzerStats>,
    #[schema(required = true)]
    pub analysis_p50_ms: Option<f64>,
    #[schema(required = true)]
    pub analysis_p95_ms: Option<f64>,
    #[schema(required = true)]
    pub analysis_p99_ms: Option<f64>,
    #[schema(value_type = Object)]
    pub feedback: Value,
    #[schema(value_type = Object)]
    pub training: Value,
    pub disagreements: u64,
    /// 0 closed, 1 half-open, 2 open.
    pub rspamd_breaker: u8,
    #[schema(value_type = Object)]
    pub caches: Value,
    pub model_version: i64,
}

fn ms(seconds: Option<f64>) -> Option<f64> {
    seconds.map(|s| (s * 100_000.0).round() / 100.0)
}

/// What this node's content filter has done since it started
/// (server_admin).
#[utoipa::path(
    get, path = "/api/admin/antispam/engine/stats", tag = "antispam",
    responses((status = 200, body = EngineStats))
)]
pub async fn stats(State(admin): State<Admin>, authz: Authz) -> Result<Json<EngineStats>> {
    authz.require_server_admin()?;
    let runtime = runtime(&admin)?;
    runtime.publish();
    let s = runtime.metrics().snapshot();
    let to_value = |v: &dyn erased::Ser| v.value();
    Ok(Json(EngineStats {
        node: admin.hostname.to_string(),
        messages: to_value(&s.messages),
        analyzers: s
            .analyzers
            .iter()
            .map(|(name, a)| AnalyzerStats {
                analyzer: name.clone(),
                runs: a.runs,
                errors: a.errors,
                timeouts: a.timeouts,
                skipped: a.skipped,
                p50_ms: ms(a.latency.quantile(0.5)),
                p95_ms: ms(a.latency.quantile(0.95)),
                p99_ms: ms(a.latency.quantile(0.99)),
            })
            .collect(),
        analysis_p50_ms: ms(s.analysis.quantile(0.5)),
        analysis_p95_ms: ms(s.analysis.quantile(0.95)),
        analysis_p99_ms: ms(s.analysis.quantile(0.99)),
        feedback: to_value(&s.feedback),
        training: to_value(&s.training),
        disagreements: s.disagreements,
        rspamd_breaker: s.breaker_state,
        caches: to_value(&s.caches),
        model_version: s.model_version,
    }))
}

mod erased {
    pub trait Ser {
        fn value(&self) -> serde_json::Value;
    }
    impl<T: serde::Serialize> Ser for T {
        fn value(&self) -> serde_json::Value {
            serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
        }
    }
}

/// This node's metrics in the Prometheus text format (server_admin).
#[utoipa::path(
    get, path = "/api/admin/antispam/engine/metrics", tag = "antispam",
    responses((status = 200, description = "Prometheus text format 0.0.4", content_type = "text/plain"))
)]
pub async fn metrics(State(admin): State<Admin>, authz: Authz) -> Result<Response> {
    authz.require_server_admin()?;
    let runtime = runtime(&admin)?;
    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        runtime.metrics().prometheus(),
    )
        .into_response())
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DomainPolicyView {
    pub domain: String,
    #[schema(value_type = Object)]
    pub policy: Value,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DomainPolicyList {
    pub items: Vec<DomainPolicyView>,
}

/// Domains with a policy of their own; a domain admin sees only theirs.
#[utoipa::path(
    get, path = "/api/admin/antispam/engine/domains", tag = "antispam",
    responses((status = 200, body = DomainPolicyList))
)]
pub async fn list_domain_policies(
    State(admin): State<Admin>,
    authz: Authz,
) -> Result<Json<DomainPolicyList>> {
    let items = admin
        .mail
        .spam_domain_policies()
        .await
        .map_err(ApiError::server)?
        .into_iter()
        .filter(|(domain, _)| authz.covers_domain(domain))
        .map(|(domain, policy)| DomainPolicyView {
            domain,
            policy: serde_json::to_value(policy).unwrap_or_default(),
        })
        .collect();
    Ok(Json(DomainPolicyList { items }))
}

/// A domain's policy; `{}` when it follows the server's settings.
#[utoipa::path(
    get, path = "/api/admin/antispam/engine/domains/{domain}", tag = "antispam",
    params(("domain" = String, Path)),
    responses((status = 200, body = DomainPolicyView), (status = 404, body = Problem, content_type = "application/problem+json"))
)]
pub async fn get_domain_policy(
    State(admin): State<Admin>,
    authz: Authz,
    Path(domain): Path<String>,
) -> Result<Json<DomainPolicyView>> {
    authz.require_domain(&domain)?;
    let policy = admin.mail.spam_domain_policy(&domain).await?;
    Ok(Json(DomainPolicyView {
        domain: domain.to_ascii_lowercase(),
        policy: serde_json::to_value(policy).unwrap_or_default(),
    }))
}

/// Replaces a domain's policy (server_admin or that domain's admin).
#[utoipa::path(
    put, path = "/api/admin/antispam/engine/domains/{domain}", tag = "antispam",
    params(("domain" = String, Path), ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = Object,
    responses((status = 200, body = DomainPolicyView),
        (status = 422, description = "`threshold.range`, `threshold.order`, `value.invalid`", body = Problem, content_type = "application/problem+json"))
)]
pub async fn put_domain_policy(
    State(admin): State<Admin>,
    authz: Authz,
    Path(domain): Path<String>,
    JsonBody(body): JsonBody<Value>,
) -> Result<Json<DomainPolicyView>> {
    authz.require_domain(&domain)?;
    let policy = admin.mail.put_spam_domain_policy(&domain, body).await?;
    if let Some(runtime) = &admin.spam {
        reload(&admin, runtime).await;
    }
    Ok(Json(DomainPolicyView {
        domain: domain.to_ascii_lowercase(),
        policy: serde_json::to_value(policy).unwrap_or_default(),
    }))
}

/// Puts a domain back on the server's settings.
#[utoipa::path(
    delete, path = "/api/admin/antispam/engine/domains/{domain}", tag = "antispam",
    params(("domain" = String, Path), ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    responses((status = 204))
)]
pub async fn delete_domain_policy(
    State(admin): State<Admin>,
    authz: Authz,
    Path(domain): Path<String>,
) -> Result<StatusCode> {
    authz.require_domain(&domain)?;
    admin.mail.delete_spam_domain_policy(&domain).await?;
    if let Some(runtime) = &admin.spam {
        reload(&admin, runtime).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PageParams {
    /// Only this recipient domain.
    pub domain: Option<String>,
    /// The `next` of the previous page.
    pub after: Option<String>,
    pub limit: Option<i64>,
}

fn cursor(after: Option<&str>) -> Option<(i64, String)> {
    let (at, id) = after?.split_once('.')?;
    Some((at.parse().ok()?, id.to_owned()))
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct QuarantineEntry {
    pub id: String,
    pub rcpt: String,
    pub sender: String,
    #[schema(required = true)]
    pub subject: Option<String>,
    pub score: f64,
    pub reason: String,
    #[schema(required = true)]
    pub trace_id: Option<String>,
    pub size: i64,
    pub created_at: String,
    pub expires_at: String,
    /// `held`, or `releasing` while a release delivers it.
    pub state: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct QuarantineList {
    pub items: Vec<QuarantineEntry>,
    #[schema(required = true)]
    pub next: Option<String>,
}

fn entry(record: rp_store::QuarantineRecord) -> QuarantineEntry {
    QuarantineEntry {
        id: record.id,
        rcpt: record.rcpt,
        sender: record.sender,
        subject: record.subject,
        score: record.score,
        reason: record.reason,
        trace_id: record.trace_id,
        size: record.size,
        created_at: timestamp(record.created_at),
        expires_at: timestamp(record.expires_at),
        state: record.state,
    }
}

/// Held messages, newest first; a domain admin sees their domains only.
#[utoipa::path(
    get, path = "/api/admin/antispam/engine/quarantine", tag = "antispam",
    params(PageParams),
    responses((status = 200, body = QuarantineList))
)]
pub async fn list_quarantine(
    State(admin): State<Admin>,
    authz: Authz,
    Params(params): Params<PageParams>,
) -> Result<Json<QuarantineList>> {
    let domains = authz.list_domains(params.domain.map(|d| d.to_ascii_lowercase()))?;
    let limit = params.limit.unwrap_or(50).clamp(1, 500);
    let records = admin
        .mail
        .quarantined(QuarantineQuery {
            domains,
            account: None,
            before: cursor(params.after.as_deref()),
            limit,
        })
        .await
        .map_err(ApiError::server)?;
    let next = (records.len() as i64 == limit)
        .then(|| records.last().map(|r| format!("{}.{}", r.created_at, r.id)))
        .flatten();
    Ok(Json(QuarantineList {
        items: records.into_iter().map(entry).collect(),
        next,
    }))
}

async fn quarantine_of(
    admin: &Admin,
    authz: &Authz,
    id: &str,
) -> Result<rp_store::QuarantineRecord> {
    let (record, _) = admin.mail.quarantined_message(id).await?;
    if !authz.covers_domain(&record.rcpt_domain) {
        return Err(ApiError::not_found());
    }
    Ok(record)
}

/// The held message itself, as `message/rfc822`, to inspect safely.
#[utoipa::path(
    get, path = "/api/admin/antispam/engine/quarantine/{id}/raw", tag = "antispam",
    params(("id" = String, Path)),
    responses((status = 200, content_type = "message/rfc822"), (status = 404, body = Problem, content_type = "application/problem+json"))
)]
pub async fn quarantine_raw(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
) -> Result<Response> {
    let (record, raw) = admin.mail.quarantined_message(&id).await?;
    if !authz.covers_domain(&record.rcpt_domain) {
        return Err(ApiError::not_found());
    }
    Ok((
        [
            (header::CONTENT_TYPE, "message/rfc822"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"quarantined.eml\"",
            ),
        ],
        raw,
    )
        .into_response())
}

/// Delivers a held message to its recipient's inbox.
#[utoipa::path(
    post, path = "/api/admin/antispam/engine/quarantine/{id}/release", tag = "antispam",
    params(("id" = String, Path), ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    responses((status = 200, body = QuarantineEntry),
        (status = 409, description = "`quarantine.busy`", body = Problem, content_type = "application/problem+json"))
)]
pub async fn release_quarantine(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
) -> Result<Json<QuarantineEntry>> {
    quarantine_of(&admin, &authz, &id).await?;
    Ok(Json(entry(admin.mail.release_quarantined(&id).await?)))
}

/// Deletes a held message.
#[utoipa::path(
    delete, path = "/api/admin/antispam/engine/quarantine/{id}", tag = "antispam",
    params(("id" = String, Path), ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    responses((status = 204))
)]
pub async fn delete_quarantine(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
) -> Result<StatusCode> {
    quarantine_of(&admin, &authz, &id).await?;
    admin.mail.delete_quarantined(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Disagreement {
    pub id: String,
    #[schema(required = true)]
    pub trace_id: Option<String>,
    pub at: String,
    pub sender: String,
    #[schema(required = true)]
    pub subject: Option<String>,
    pub native: String,
    pub rspamd: String,
    pub native_score: f64,
    pub rspamd_score: f64,
    pub primary: String,
    #[schema(value_type = Object)]
    pub detail: Value,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DisagreementList {
    pub items: Vec<Disagreement>,
    #[schema(required = true)]
    pub next: Option<String>,
}

/// Messages the two engines decided differently in shadow mode
/// (server_admin).
#[utoipa::path(
    get, path = "/api/admin/antispam/engine/disagreements", tag = "antispam",
    params(PageParams),
    responses((status = 200, body = DisagreementList))
)]
pub async fn list_disagreements(
    State(admin): State<Admin>,
    authz: Authz,
    Params(params): Params<PageParams>,
) -> Result<Json<DisagreementList>> {
    authz.require_server_admin()?;
    let limit = params.limit.unwrap_or(50).clamp(1, 500);
    let records = admin
        .mail
        .disagreements(cursor(params.after.as_deref()), limit)
        .await
        .map_err(ApiError::server)?;
    let next = (records.len() as i64 == limit)
        .then(|| {
            records
                .last()
                .map(|r| format!("{}.{}", r.occurred_at, r.id))
        })
        .flatten();
    Ok(Json(DisagreementList {
        items: records
            .into_iter()
            .map(|r| Disagreement {
                id: r.id,
                trace_id: r.trace_id,
                at: timestamp(r.occurred_at),
                sender: r.sender,
                subject: r.subject,
                native: r.native,
                rspamd: r.rspamd,
                native_score: r.native_score,
                rspamd_score: r.rspamd_score,
                primary: r.primary,
                detail: serde_json::from_str(&r.detail).unwrap_or_default(),
            })
            .collect(),
        next,
    }))
}

/// The saved settings, for endpoints that test with them.
pub struct MailSettings(pub rp_mail::Mail);

impl crate::SpamSettingsSource for MailSettings {
    fn load(&self) -> rp_spam::BoxFuture<'_, std::result::Result<rp_spam::Settings, String>> {
        Box::pin(async move {
            self.0
                .spam_settings()
                .await
                .map(|s| s.settings)
                .map_err(|e| e.to_string())
        })
    }
}
