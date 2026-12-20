//! "Content filter: Bayes and training" of docs/admin-api.md: the
//! classifier's statistics and resets, training from files and mailboxes,
//! and the training jobs. Server admins only. What a training does is
//! decided by `rp_mail::spam_bayes`.

use crate::Admin;
use crate::auth::Authz;
use crate::error::{ApiError, Problem};
use crate::extract::JsonBody;
use crate::model::timestamp;
use axum::body::to_bytes;
use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rp_mail::spam_bayes::{BayesError, FileFormat, Label, ResetTarget, SpamBayes};
use rp_store::spam::SpamJobRecord;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use utoipa::{IntoParams, OpenApi, ToSchema};

type Result<T> = std::result::Result<T, ApiError>;

const CSRF_DESCRIPTION: &str = "Must be `1` on every request that changes state.";
/// The largest file one training request may send.
pub const MAX_TRAIN_FILE: usize = 100 * 1024 * 1024;
/// Scopes shown with their token counts.
const TOP_SCOPES: i64 = 20;

/// The routes of this file, relative to `/api/admin`.
pub(crate) fn routes() -> Router<Admin> {
    Router::new()
        .route("/antispam/engine/bayes", get(stats))
        .route("/antispam/engine/bayes/reset", post(reset))
        .route("/antispam/engine/train", post(train_file))
        .route("/antispam/engine/train/mailbox", post(train_mailbox))
        .route("/antispam/engine/jobs", get(list_jobs))
        .route("/antispam/engine/jobs/{id}", get(get_job))
        .route("/antispam/engine/jobs/{id}/cancel", post(cancel_job))
}

#[derive(OpenApi)]
#[openapi(
    paths(
        stats,
        reset,
        train_file,
        train_mailbox,
        list_jobs,
        get_job,
        cancel_job
    ),
    components(schemas(
        BayesStats,
        BayesKind,
        BayesScope,
        LearnerStatus,
        ResetBayes,
        TrainMailbox,
        Job,
        JobList
    ))
)]
pub(crate) struct BayesApi;

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "bayes.unavailable",
        "This server runs without the content filter's classifier",
    )
}

fn bayes(admin: &Admin) -> Result<Arc<SpamBayes>> {
    admin.spam_bayes.clone().ok_or_else(unavailable)
}

impl From<BayesError> for ApiError {
    fn from(error: BayesError) -> Self {
        match error {
            BayesError::Invalid { field, code } => ApiError::field(field, code),
            BayesError::NotFound("user") => ApiError::field("scope", "user.unknown"),
            BayesError::NotFound("account") => ApiError::field("account", "account.unknown"),
            BayesError::NotFound("mailbox") => ApiError::field("mailbox", "mailbox.unknown"),
            BayesError::NotFound(_) => ApiError::not_found(),
            BayesError::Busy => ApiError::new(
                StatusCode::CONFLICT,
                "train.busy",
                "Too many files are being learned on this node; try again later",
            ),
            BayesError::Mail(error) => ApiError::server(error),
        }
    }
}

/// One kind of scope.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BayesKind {
    /// `global`, `domain` or `user`.
    pub kind: String,
    pub scopes: u64,
    /// Messages learned as spam, in all scopes of this kind.
    pub spam: u64,
    pub ham: u64,
    pub last_trained: Option<String>,
}

/// One scope.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BayesScope {
    pub kind: String,
    /// The domain name or account id; empty for the global scope.
    pub id: String,
    /// For a user scope, the user's address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    pub spam: u64,
    pub ham: u64,
    /// Token rows.
    pub tokens: u64,
    pub last_trained: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BayesStats {
    pub kinds: Vec<BayesKind>,
    /// The scopes with the most messages learned.
    pub top: Vec<BayesScope>,
    /// Token rows in every scope.
    pub tokens: u64,
    /// Feedback rows waiting for the worker.
    pub pending_feedback: u64,
    /// The learners told of feedback (Rspamd, the model corpus,
    /// reputation, campaigns), cluster-wide: what each is still to be told
    /// again after failing, and what it was told again and given up for.
    /// `null` when they cannot be read (then `learnersUnavailable` is
    /// `true` and the error is logged); empty when none has anything to
    /// show.
    #[schema(required = true)]
    pub learners: Option<Vec<LearnerStatus>>,
    /// The learners' counts could not be read: unknown, not "all is well".
    pub learners_unavailable: bool,
}

/// One learner's retellings (docs/spam-engine.md 8, queue rule 6).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LearnerStatus {
    /// Its name: `rspamd`, `ml-corpus`, `reputation`, `campaign`.
    pub learner: String,
    /// Events still to tell it again.
    pub retrying: u64,
    /// Of those, ones whose message could not be read at their last try.
    pub stalled: u64,
    /// Events it took after failing them, ever.
    pub retold: u64,
    /// Events it was given up for (12 failures, or its message unreadable
    /// for about a day), ever.
    pub given_up: u64,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResetBayes {
    /// `all`, `global`, `domain:<name>` or `user:<address>`.
    pub scope: String,
    /// Must be `RESET`.
    #[serde(default)]
    pub confirm: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrainMailbox {
    /// The account's address.
    pub account: String,
    /// The mailbox's full name, such as `Junk` or `Archive/2026`.
    pub mailbox: String,
    /// `spam` or `ham`.
    pub label: String,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TrainParams {
    /// `spam` or `ham`; a multipart form may send it as a field instead.
    pub label: Option<String>,
    /// `eml` or `mbox`; a multipart form may send it as a field instead.
    pub format: Option<String>,
}

/// A training job.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Job {
    pub id: String,
    /// `train-mailbox` or `train-file`.
    pub kind: String,
    /// `queued`, `running`, `done`, `failed` or `cancelled`.
    pub state: String,
    /// What was asked: account, mailbox and label, or format, label and
    /// size of the file.
    #[schema(value_type = Object)]
    pub params: Value,
    /// `processed`, `trained`, `unchanged`, `corrected`, `skipped`, and
    /// `lastUid` (mailbox) or `total` (file).
    #[schema(value_type = Object)]
    pub progress: Value,
    pub error: Option<String>,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
}

impl From<SpamJobRecord> for Job {
    fn from(job: SpamJobRecord) -> Self {
        let json = |text: &str| serde_json::from_str(text).unwrap_or(Value::Null);
        Self {
            params: json(&job.params),
            progress: json(&job.progress),
            id: job.id,
            kind: job.kind,
            state: job.state,
            error: job.error,
            created_by: job.created_by,
            created_at: timestamp(job.created_at),
            updated_at: timestamp(job.updated_at),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct JobList {
    /// Newest first.
    pub items: Vec<Job>,
}

fn label(text: Option<&str>, field: &str) -> Result<Label> {
    match text {
        None => Err(ApiError::field(field, "value.required")),
        Some(text) => Label::parse(text).ok_or_else(|| ApiError::field(field, "value.invalid")),
    }
}

fn accepted(job: SpamJobRecord) -> Response {
    (StatusCode::ACCEPTED, Json(Job::from(job))).into_response()
}

/// The classifier's numbers: per kind of scope, and the scopes with the
/// most messages learned (server_admin).
#[utoipa::path(
    get, path = "/api/admin/antispam/engine/bayes", tag = "antispam",
    responses(
        (status = 200, body = BayesStats),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`bayes.unavailable`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn stats(State(admin): State<Admin>, authz: Authz) -> Result<Json<BayesStats>> {
    authz.require_server_admin()?;
    let bayes = bayes(&admin)?;
    let stats = bayes.stats(TOP_SCOPES).await?;
    let mut top = Vec::with_capacity(stats.top.len());
    for scope in stats.top {
        let address = match scope.scope.kind.as_str() {
            "user" => match scope.scope.id.parse() {
                Ok(id) => admin.mail.user(id).await?.map(|u| u.account.login),
                Err(_) => None,
            },
            _ => None,
        };
        top.push(BayesScope {
            kind: scope.scope.kind,
            id: scope.scope.id,
            address,
            spam: scope.spam,
            ham: scope.ham,
            tokens: scope.tokens,
            last_trained: scope.last_trained.map(timestamp),
        });
    }
    // Secondary: when the learners cannot be read, the Bayes numbers are
    // still shown, and the answer says the learners are unknown.
    let learners = match bayes.learner_stats().await {
        Ok(learners) => Some(
            learners
                .into_iter()
                .map(|l| LearnerStatus {
                    learner: l.listener,
                    retrying: l.retrying,
                    stalled: l.stalled,
                    retold: l.retold,
                    given_up: l.given_up,
                })
                .collect(),
        ),
        Err(error) => {
            tracing::warn!(%error, "reading the learners' retellings failed");
            None
        }
    };
    Ok(Json(BayesStats {
        kinds: stats
            .kinds
            .into_iter()
            .map(|k| BayesKind {
                kind: k.kind,
                scopes: k.scopes,
                spam: k.spam,
                ham: k.ham,
                last_trained: k.last_trained.map(timestamp),
            })
            .collect(),
        top,
        tokens: stats.tokens,
        pending_feedback: stats.pending_feedback,
        learners_unavailable: learners.is_none(),
        learners,
    }))
}

/// Forgets what a scope learned, or everything (server_admin).
#[utoipa::path(
    post, path = "/api/admin/antispam/engine/bayes/reset", tag = "antispam",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = ResetBayes,
    responses(
        (status = 204, description = "Forgotten"),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`bayes.unavailable`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `confirm.required`, \
         `scope.invalid` or `user.unknown`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn reset(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<ResetBayes>,
) -> Result<StatusCode> {
    authz.require_server_admin()?;
    let bayes = bayes(&admin)?;
    if body.confirm.as_deref() != Some("RESET") {
        return Err(ApiError::field("confirm", "confirm.required"));
    }
    let target =
        ResetTarget::parse(&body.scope).ok_or_else(|| ApiError::field("scope", "scope.invalid"))?;
    let forgotten = bayes.reset(&target).await?;
    tracing::info!(admin = %authz.caller.account.login, scope = %body.scope, forgotten,
        "Bayes statistics reset");
    Ok(StatusCode::NO_CONTENT)
}

/// The value of a `name="…"` parameter of a Content-Disposition.
fn disposition_name(value: &str) -> Option<&str> {
    value.split(';').find_map(|part| {
        let (key, value) = part.trim().split_once('=')?;
        key.trim()
            .eq_ignore_ascii_case("name")
            .then(|| value.trim().trim_matches('"'))
    })
}

/// The fields of a `multipart/form-data` body, by name. Enough for a
/// browser's form: no nested multiparts, no transfer encodings.
fn form_fields<'a>(body: &'a [u8], boundary: &str) -> Vec<(String, &'a [u8])> {
    let delimiter = format!("--{boundary}");
    let delimiter = delimiter.as_bytes();
    let mut fields = Vec::new();
    let mut rest = body;
    let find =
        |haystack: &[u8], needle: &[u8]| haystack.windows(needle.len()).position(|w| w == needle);
    while let Some(at) = find(rest, delimiter) {
        rest = &rest[at + delimiter.len()..];
        if rest.starts_with(b"--") {
            break;
        }
        let Some(head_end) = find(rest, b"\r\n\r\n") else {
            break;
        };
        let head = String::from_utf8_lossy(&rest[..head_end]);
        let content = &rest[head_end + 4..];
        let end = find(content, delimiter).unwrap_or(content.len());
        let mut value = &content[..end];
        if value.ends_with(b"\r\n") {
            value = &value[..value.len() - 2];
        }
        let name = head.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case("content-disposition")
                .then(|| disposition_name(value).map(str::to_owned))
                .flatten()
        });
        if let Some(name) = name {
            fields.push((name, value));
        }
        rest = &content[end..];
    }
    fields
}

/// Learns an uploaded EML or MBOX file in the background, on the node that
/// received it (server_admin). The body is either the file itself, with
/// `label` and `format` in the query, or a `multipart/form-data` form with
/// a `file` field and `label` and `format` as fields or in the query.
#[utoipa::path(
    post, path = "/api/admin/antispam/engine/train", tag = "antispam",
    params(
        TrainParams,
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    request_body(content = Vec<u8>, content_type = "application/octet-stream",
        description = "The file, or a multipart form with `file`, `label`, `format`. At most 100 MiB."),
    responses(
        (status = 202, body = Job),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`bayes.unavailable` or `train.busy`", body = Problem,
         content_type = "application/problem+json"),
        (status = 413, description = "Larger than 100 MiB", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `value.required`, \
         `value.invalid` or `file.empty`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn train_file(
    State(admin): State<Admin>,
    authz: Authz,
    Query(params): Query<TrainParams>,
    request: Request,
) -> Result<Response> {
    authz.require_server_admin()?;
    let bayes = bayes(&admin)?;
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    // Refused before it is read when the size it announces does not fit.
    let announced = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if let Some(length) = announced {
        if length > MAX_TRAIN_FILE + 64 * 1024 {
            return Err(ApiError::too_large());
        }
        if !bayes.has_room(length) {
            return Err(BayesError::Busy.into());
        }
    }
    let body = to_bytes(request.into_body(), MAX_TRAIN_FILE + 64 * 1024)
        .await
        .map_err(|_| ApiError::too_large())?;
    let (mut label_text, mut format_text) = (params.label, params.format);
    let boundary = content_type
        .split(';')
        .next()
        .filter(|kind| kind.trim().eq_ignore_ascii_case("multipart/form-data"))
        .and_then(|_| {
            content_type.split(';').skip(1).find_map(|p| {
                let (k, v) = p.trim().split_once('=')?;
                k.eq_ignore_ascii_case("boundary")
                    .then(|| v.trim_matches('"').to_owned())
            })
        });
    let file: Vec<u8> = match boundary {
        Some(boundary) => {
            let mut file = None;
            for (name, value) in form_fields(&body, &boundary) {
                match name.as_str() {
                    "file" => file = Some(value.to_vec()),
                    "label" => label_text = Some(String::from_utf8_lossy(value).into_owned()),
                    "format" => format_text = Some(String::from_utf8_lossy(value).into_owned()),
                    _ => {}
                }
            }
            file.ok_or_else(|| ApiError::field("file", "value.required"))?
        }
        None => Vec::from(body),
    };
    if file.len() > MAX_TRAIN_FILE {
        return Err(ApiError::too_large());
    }
    let label = label(label_text.as_deref(), "label")?;
    let format = match format_text.as_deref() {
        None => FileFormat::Eml,
        Some(text) => {
            FileFormat::parse(text).ok_or_else(|| ApiError::field("format", "value.invalid"))?
        }
    };
    let job = bayes
        .start_file_training(file, format, label, &authz.caller.account.login)
        .await?;
    Ok(accepted(job))
}

/// Queues learning every message of a mailbox of an account, as spam or
/// ham: the global scope and the account's domain learn it (server_admin).
#[utoipa::path(
    post, path = "/api/admin/antispam/engine/train/mailbox", tag = "antispam",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = TrainMailbox,
    responses(
        (status = 202, body = Job),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`bayes.unavailable`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `account.unknown`, \
         `mailbox.unknown` or `value.invalid`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn train_mailbox(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<TrainMailbox>,
) -> Result<Response> {
    authz.require_server_admin()?;
    let bayes = bayes(&admin)?;
    let label = label(Some(&body.label), "label")?;
    let job = bayes
        .start_mailbox_training(
            &body.account,
            &body.mailbox,
            label,
            &authz.caller.account.login,
        )
        .await?;
    Ok(accepted(job))
}

/// Training jobs, newest first (server_admin).
#[utoipa::path(
    get, path = "/api/admin/antispam/engine/jobs", tag = "antispam",
    responses(
        (status = 200, body = JobList),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`bayes.unavailable`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn list_jobs(State(admin): State<Admin>, authz: Authz) -> Result<Json<JobList>> {
    authz.require_server_admin()?;
    let jobs = bayes(&admin)?.jobs(100).await?;
    Ok(Json(JobList {
        items: jobs.into_iter().map(Job::from).collect(),
    }))
}

/// One training job (server_admin).
#[utoipa::path(
    get, path = "/api/admin/antispam/engine/jobs/{id}", tag = "antispam",
    params(("id" = String, Path, description = "The job's id")),
    responses(
        (status = 200, body = Job),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`bayes.unavailable`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn get_job(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
) -> Result<Json<Job>> {
    authz.require_server_admin()?;
    let job = bayes(&admin)?
        .job(&id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(Job::from(job)))
}

/// Cancels a queued or running training job; it stops at its next batch
/// (server_admin).
#[utoipa::path(
    post, path = "/api/admin/antispam/engine/jobs/{id}/cancel", tag = "antispam",
    params(
        ("id" = String, Path, description = "The job's id"),
        ("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION),
    ),
    responses(
        (status = 200, body = Job),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_found`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`bayes.unavailable` or `job.ended`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn cancel_job(
    State(admin): State<Admin>,
    authz: Authz,
    Path(id): Path<String>,
) -> Result<Json<Job>> {
    authz.require_server_admin()?;
    let bayes = bayes(&admin)?;
    if bayes.job(&id).await?.is_none() {
        return Err(ApiError::not_found());
    }
    if !bayes.cancel_job(&id).await? {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "job.ended",
            "The job has ended already",
        ));
    }
    let job = bayes.job(&id).await?.ok_or_else(ApiError::not_found)?;
    Ok(Json(Job::from(job)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_fields_are_read_by_name() {
        let body = b"--XyZ\r\nContent-Disposition: form-data; name=\"label\"\r\n\r\nspam\r\n\
            --XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.eml\"\r\n\
            Content-Type: message/rfc822\r\n\r\nSubject: x\r\n\r\nbody\r\n--XyZ--\r\n";
        let fields = form_fields(body, "XyZ");
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0], ("label".to_owned(), &b"spam"[..]));
        assert_eq!(
            fields[1],
            ("file".to_owned(), &b"Subject: x\r\n\r\nbody"[..])
        );
        assert!(form_fields(b"garbage", "XyZ").is_empty());
    }
}
