//! "Content filter: statistical model" in docs/admin-api.md: the model
//! versions with their validation metrics and the corpus, training on
//! request, and activation of any version (rollback or roll forward).
//! Server admins only. The rules are `rp_mail::spam_model`'s.

use crate::Admin;
use crate::auth::Authz;
use crate::error::{ApiError, Problem};
use crate::model::timestamp;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rp_mail::spam_model::{ModelError, ModelRecord, Models};
use serde::Serialize;
use utoipa::ToSchema;

type Result<T> = std::result::Result<T, ApiError>;

const CSRF_DESCRIPTION: &str = "Must be `1` on every request that changes state.";

impl From<ModelError> for ApiError {
    fn from(error: ModelError) -> Self {
        match error {
            ModelError::NotFound => ApiError::not_found(),
            ModelError::DimensionBits { .. } => ApiError::new(
                StatusCode::CONFLICT,
                "model.dimension_bits",
                "The version's dimension bits differ from the settings'",
            ),
            ModelError::Unusable(_) => ApiError::new(
                StatusCode::CONFLICT,
                "model.unusable",
                "The version cannot be loaded by this server",
            ),
            ModelError::Backend(error) => ApiError::server(error),
        }
    }
}

fn models(admin: &Admin) -> Result<&Models> {
    admin.spam_models.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "antispam.engine_unavailable",
            "This server runs without the content filter engine",
        )
    })
}

/// One trained version.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ModelVersion {
    pub id: String,
    /// Grows with every training.
    pub version: i64,
    pub created_at: String,
    /// The administrator who asked for it, or `scheduler`.
    pub created_by: String,
    /// log2 of the number of weights.
    pub dimension_bits: i64,
    pub extractor_version: i64,
    /// Corpus samples it was trained and validated on.
    pub samples: i64,
    pub active: bool,
    pub activated_at: Option<String>,
    /// Validation metrics, the active version's on the same split
    /// (`activeValidation`), and why it was or was not activated
    /// (`judgement`).
    #[schema(value_type = Object)]
    pub metrics: serde_json::Value,
}

impl From<ModelRecord> for ModelVersion {
    fn from(record: ModelRecord) -> Self {
        Self {
            metrics: serde_json::from_str(&record.metrics).unwrap_or(serde_json::Value::Null),
            id: record.id,
            version: record.version,
            created_at: timestamp(record.created_at),
            created_by: record.created_by,
            dimension_bits: record.dimension_bits,
            // The high half of the feature space; the low half names the
            // key, which the console has no use for.
            extractor_version: record.feature_space >> 32,
            samples: record.samples,
            active: record.active,
            activated_at: record.activated_at.map(timestamp),
        }
    }
}

/// Samples in the corpus, of the current feature extractor.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Corpus {
    pub spam: i64,
    pub ham: i64,
    /// When the newest sample was labelled.
    pub newest: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ModelList {
    /// Newest first.
    pub items: Vec<ModelVersion>,
    pub corpus: Corpus,
    /// Samples of each class a training needs (`ml.minSamples`).
    pub min_samples: u64,
    /// What a version must have to be activated (`ml.dimensionBits`).
    pub dimension_bits: u8,
    /// The version the node that answered uses; `null` for none.
    pub installed_version: Option<i64>,
}

/// A queued training.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ModelJob {
    pub id: String,
    /// `train-model`.
    pub kind: String,
    /// queued, running, done, failed or cancelled.
    pub state: String,
    pub created_by: String,
    pub created_at: String,
}

/// Versions with their metrics and the corpus counts (server_admin).
#[utoipa::path(
    get, path = "/api/admin/antispam/engine/models", tag = "antispam",
    responses(
        (status = 200, body = ModelList),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`antispam.engine_unavailable`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn list_models(State(admin): State<Admin>, authz: Authz) -> Result<Json<ModelList>> {
    authz.require_server_admin()?;
    let overview = models(&admin)?.overview().await?;
    Ok(Json(ModelList {
        items: overview
            .versions
            .into_iter()
            .map(ModelVersion::from)
            .collect(),
        corpus: Corpus {
            spam: overview.corpus.spam,
            ham: overview.corpus.ham,
            newest: overview.corpus.newest.map(timestamp),
        },
        min_samples: overview.min_samples,
        dimension_bits: overview.dimension_bits,
        installed_version: overview.installed,
    }))
}

/// Queues a training of a new version (server_admin). It is activated
/// when it is not worse than the active one on the same validation split,
/// or when none is active; the job's progress says what happened.
#[utoipa::path(
    post, path = "/api/admin/antispam/engine/models/train", tag = "antispam",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    responses(
        (status = 202, body = ModelJob),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`antispam.engine_unavailable`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn train_model(State(admin): State<Admin>, authz: Authz) -> Result<Response> {
    authz.require_server_admin()?;
    let job = models(&admin)?
        .request_training(&authz.caller.account.login)
        .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(ModelJob {
            id: job.id,
            kind: job.kind,
            state: job.state,
            created_by: job.created_by,
            created_at: timestamp(job.created_at),
        }),
    )
        .into_response())
}

/// Makes a version the active one, older or newer (server_admin). Every
/// node loads it within the antispam poll; the one that answers, at once.
#[utoipa::path(
    post, path = "/api/admin/antispam/engine/models/{id}/activate", tag = "antispam",
    params(
        ("id" = String, Path, description = "The version's id"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    responses(
        (status = 200, body = ModelVersion),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`model.dimension_bits`: its dimension bits are not the \
                                      settings'; `model.unusable`: it does not load; \
                                      `antispam.engine_unavailable`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn activate_model(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
) -> Result<Json<ModelVersion>> {
    authz.require_server_admin()?;
    let models = models(&admin)?;
    models.activate(&id).await?;
    let version = models
        .overview()
        .await?
        .versions
        .into_iter()
        .find(|v| v.id == id)
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(version.into()))
}
