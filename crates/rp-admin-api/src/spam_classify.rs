//! The local models of the content filter (docs/classify.md, docs/admin-api.md
//! "Local models"): their status and a test run. Server admins only.

use crate::Admin;
use crate::auth::Authz;
use crate::error::{ApiError, Problem};
use crate::extract::JsonBody;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use rp_mail::classify::ClassifyRuntime;
use rp_mail::spam::SpamRuntime;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;

type Result<T> = std::result::Result<T, ApiError>;

/// The largest message the test takes.
const MAX_RAW: usize = 2 * 1024 * 1024;

fn runtimes(admin: &Admin) -> Result<(Arc<SpamRuntime>, Arc<ClassifyRuntime>)> {
    admin.classify.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "classify.unavailable",
            "This server runs without the content filter's local models",
        )
    })
}

/// One model slot.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ModelStatus {
    /// `phishing` or `zeroShot`.
    pub model: String,
    /// The settings want it loaded.
    pub wanted: bool,
    pub loaded: bool,
    pub loading: bool,
    pub name: Option<String>,
    /// The ONNX file, relative to the model's directory.
    pub file: Option<String>,
    /// Its size in bytes.
    pub bytes: Option<u64>,
    /// The model's classes.
    pub labels: Vec<String>,
    /// Why the last load failed.
    pub error: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WorkerError {
    pub at: String,
    pub error: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClassifyStatus {
    /// Whether this server was built with model support (cargo feature
    /// `onnx`).
    pub available: bool,
    /// Categories for delivered mail (`classify.enabled`).
    pub enabled: bool,
    /// The `llm` analyzer.
    pub analyzer_enabled: bool,
    pub models: Vec<ModelStatus>,
    /// The configured category keywords, as configured (stored lower case).
    pub labels: Vec<String>,
    pub queue: QueueStatus,
    /// Recent errors of this node's worker, oldest first.
    pub errors: Vec<WorkerError>,
    /// Whether the node answering holds the models (`[classify] models =
    /// true`: an AI node). Its `models` and `errors` are its own.
    pub holds_models: bool,
    /// A node without models: the AI nodes it asks, as it sees them.
    pub ai_nodes: Vec<AiNodeStatus>,
    /// Every node running the content filter, seen in the last two
    /// minutes.
    pub nodes: Vec<ClusterNodeStatus>,
}

/// One AI node as a node without models sees it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AiNodeStatus {
    /// As configured in `[classify] ai_nodes`.
    pub url: String,
    /// The circuit breaker: `closed` (reachable), `halfOpen` (its probe is
    /// due or out) or `open` (failing: not asked; its mail goes on
    /// without the phishing model).
    pub breaker: String,
}

/// One node of the cluster.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClusterNodeStatus {
    /// The process's name: host, process and a random part.
    pub node: String,
    pub hostname: String,
    pub holds_models: bool,
    /// When it last reported.
    pub seen_at: String,
    /// An AI node's model slots.
    pub models: Vec<ModelStatus>,
    /// A node without models: the AI nodes it asks.
    pub ai_nodes: Vec<AiNodeStatus>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct QueueStatus {
    pub pending: i64,
    pub done: i64,
    pub skipped: i64,
    pub failed: i64,
    pub oldest_pending: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClassifyTestRequest {
    /// The message as received (RFC 5322).
    pub raw: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CategoryScore {
    pub keyword: String,
    pub probability: f32,
    /// Whether the worker would set it.
    pub chosen: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PhishingScore {
    pub fraud: f32,
    pub spam: f32,
    pub legitimate: f32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClassifyTest {
    pub categories: Vec<CategoryScore>,
    /// What would be set, lower case, most probable first.
    pub keywords: Vec<String>,
    pub phishing: Option<PhishingScore>,
    /// Why a part is missing: a model not loaded, an inference error.
    pub errors: Vec<String>,
    pub duration_ms: f64,
}

fn time(unix: i64) -> String {
    crate::model::timestamp(unix)
}

/// The models of this node, the category queue, and where the models live
/// in the cluster (server_admin).
#[utoipa::path(
    get, path = "/api/admin/antispam/engine/classify", tag = "antispam",
    responses(
        (status = 200, body = ClassifyStatus),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`classify.unavailable`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn status(State(admin): State<Admin>, authz: Authz) -> Result<Json<ClassifyStatus>> {
    authz.require_server_admin()?;
    let (spam, classify) = runtimes(&admin)?;
    let status = admin
        .mail
        .classify_status(&spam, &classify)
        .await
        .map_err(ApiError::server)?;
    Ok(Json(ClassifyStatus {
        available: status.available,
        enabled: status.enabled,
        analyzer_enabled: status.analyzer_enabled,
        models: status.models.into_iter().map(model_status).collect(),
        labels: status.labels,
        queue: QueueStatus {
            pending: status.pending,
            done: status.done,
            skipped: status.skipped,
            failed: status.failed,
            oldest_pending: status.oldest_pending.map(time),
        },
        errors: status
            .errors
            .into_iter()
            .map(|(at, error)| WorkerError {
                at: time(at),
                error,
            })
            .collect(),
        holds_models: status.holds_models,
        ai_nodes: status.ai_nodes.into_iter().map(ai_node_status).collect(),
        nodes: status
            .nodes
            .into_iter()
            .map(|node| ClusterNodeStatus {
                node: node.node,
                hostname: node.hostname,
                holds_models: node.holds_models,
                seen_at: time(node.seen_at),
                models: node.report.models.into_iter().map(model_status).collect(),
                ai_nodes: node
                    .report
                    .ai_nodes
                    .into_iter()
                    .map(ai_node_status)
                    .collect(),
            })
            .collect(),
    }))
}

fn model_status(m: rp_spam::classify::SlotStatus) -> ModelStatus {
    ModelStatus {
        model: serde_json::to_value(m.model)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default(),
        wanted: m.wanted,
        loaded: m.loaded,
        loading: m.loading,
        name: m.name,
        file: m.file,
        bytes: m.bytes,
        labels: m.labels,
        error: m.error,
    }
}

fn ai_node_status(node: rp_spam::remote::NodeState) -> AiNodeStatus {
    AiNodeStatus {
        url: node.url,
        breaker: node.breaker,
    }
}

/// Runs the loaded models over a message: categories with their
/// probabilities and the phishing score. On a node without models, the
/// phishing score comes from an AI node and categories are not run.
/// Nothing is stored or learned (server_admin).
#[utoipa::path(
    post, path = "/api/admin/antispam/engine/classify/test", tag = "antispam",
    params(("X-RustPost-Request" = String, Header,
            description = "Must be `1` on every request that changes state.")),
    request_body = ClassifyTestRequest,
    responses(
        (status = 200, body = ClassifyTest),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`classify.unavailable`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `value.required` or \
                                      `value.too_long` on `raw`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn test(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<ClassifyTestRequest>,
) -> Result<Json<ClassifyTest>> {
    authz.require_server_admin()?;
    let (spam, classify) = runtimes(&admin)?;
    if body.raw.trim().is_empty() {
        return Err(ApiError::field("raw", "value.required"));
    }
    if body.raw.len() > MAX_RAW {
        return Err(ApiError::field("raw", "value.too_long"));
    }
    let result = admin
        .mail
        .classify_test(&spam, &classify, body.raw.into_bytes())
        .await;
    Ok(Json(ClassifyTest {
        categories: result
            .categories
            .into_iter()
            .map(|c| CategoryScore {
                keyword: c.keyword,
                probability: c.probability,
                chosen: c.chosen,
            })
            .collect(),
        keywords: result.keywords,
        phishing: result.phishing.map(|p| PhishingScore {
            fraud: p.fraud,
            spam: p.spam,
            legitimate: p.legitimate,
        }),
        errors: result.errors,
        duration_ms: result.duration_ms,
    }))
}
