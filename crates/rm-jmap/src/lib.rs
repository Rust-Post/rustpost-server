//! JMAP (RFC 8620/8621) for the webmail: the subset in docs/web-api.md.
//!
//! The HTTP layer owns transport, authentication and CSRF. This crate gets
//! an already authenticated account and answers JMAP requests for it.
//!
//! Every read and change goes through [`Mail`]; ids are described in
//! `ids.rs`. `state` strings are the account's change sequence, so they
//! move whenever mail changes.

mod body;
mod compose;
mod email;
mod identity;
mod ids;
mod mailbox;
mod request;
mod submission;

use request::{Args, Ctx, MethodError, MethodResult, Request, Using, resolve_references};
use rm_core::BlobHash;
use rm_mail::{Account, Mail, MailError};
use serde_json::{Map, Value, json};

pub use email::MAX_QUERY_LIMIT;

pub const CORE: &str = "urn:ietf:params:jmap:core";
pub const MAIL: &str = "urn:ietf:params:jmap:mail";
pub const SUBMISSION: &str = "urn:ietf:params:jmap:submission";

/// Limits announced in the session. The HTTP layer enforces the request
/// size and concurrency ones; this crate enforces the others.
pub const MAX_SIZE_UPLOAD: u64 = 50_000_000;
pub const MAX_CONCURRENT_UPLOAD: u64 = 4;
pub const MAX_SIZE_REQUEST: u64 = 10_000_000;
pub const MAX_CONCURRENT_REQUESTS: u64 = 4;
pub const MAX_CALLS_IN_REQUEST: usize = 32;
pub const MAX_OBJECTS_IN_GET: usize = 500;
pub const MAX_OBJECTS_IN_SET: usize = 500;

/// Request-level error types (RFC 8620 §3.6.1).
pub const NOT_JSON: &str = "urn:ietf:params:jmap:error:notJSON";
pub const NOT_REQUEST: &str = "urn:ietf:params:jmap:error:notRequest";
pub const UNKNOWN_CAPABILITY: &str = "urn:ietf:params:jmap:error:unknownCapability";
pub const LIMIT: &str = "urn:ietf:params:jmap:error:limit";
/// Not an RFC type: an internal failure outside any method call.
pub const SERVER_FAIL: &str = "urn:ietf:params:jmap:error:serverFail";

/// The session never changes shape for a given server version.
const SESSION_STATE: &str = "1";

/// A downloadable blob.
pub struct Download {
    pub bytes: Vec<u8>,
    pub content_type: String,
}

/// A request-level failure (RFC 8620 §3.6.1), sent as a problem document.
#[derive(Debug)]
pub struct RequestError {
    pub status: u16,
    pub kind: &'static str,
    pub detail: String,
}

impl RequestError {
    /// For the HTTP layer, when the body is not JSON at all.
    pub fn not_json(detail: impl Into<String>) -> Self {
        Self {
            status: 400,
            kind: NOT_JSON,
            detail: detail.into(),
        }
    }

    /// For the HTTP layer, when the body is over [`MAX_SIZE_REQUEST`].
    pub fn request_too_large() -> Self {
        Self {
            status: 400,
            kind: LIMIT,
            detail: format!("maxSizeRequest: at most {MAX_SIZE_REQUEST} bytes"),
        }
    }

    /// The RFC 7807 problem document. A `limit` error names the limit, which
    /// is the first word of its detail.
    pub fn to_problem(&self) -> Value {
        let mut problem = json!({
            "type": self.kind,
            "status": self.status,
            "detail": self.detail,
        });
        if self.kind == LIMIT {
            let limit = self.detail.split(':').next().unwrap_or_default();
            problem["limit"] = json!(limit);
        }
        problem
    }
}

fn server_fail(error: MailError) -> RequestError {
    tracing::error!(%error, "jmap blob request failed");
    RequestError {
        status: 500,
        kind: SERVER_FAIL,
        detail: "internal server error".into(),
    }
}

pub(crate) fn check_get_limit(ids: Option<&[String]>) -> Result<(), MethodError> {
    match ids {
        Some(ids) if ids.len() > MAX_OBJECTS_IN_GET => Err(MethodError::new(
            "requestTooLarge",
            format!("at most {MAX_OBJECTS_IN_GET} ids per get"),
        )),
        _ => Ok(()),
    }
}

/// The JMAP Session resource for `account`.
pub async fn session(_mail: &Mail, account: &Account) -> Value {
    let id = account.id.to_string();
    json!({
        "capabilities": {
            CORE: {
                "maxSizeUpload": MAX_SIZE_UPLOAD,
                "maxConcurrentUpload": MAX_CONCURRENT_UPLOAD,
                "maxSizeRequest": MAX_SIZE_REQUEST,
                "maxConcurrentRequests": MAX_CONCURRENT_REQUESTS,
                "maxCallsInRequest": MAX_CALLS_IN_REQUEST,
                "maxObjectsInGet": MAX_OBJECTS_IN_GET,
                "maxObjectsInSet": MAX_OBJECTS_IN_SET,
                // Nothing sorts by a string, so no collation is offered.
                "collationAlgorithms": [],
            },
            MAIL: {},
            SUBMISSION: {},
        },
        "accounts": {
            &id: {
                "name": account.login,
                "isPersonal": true,
                "isReadOnly": false,
                "accountCapabilities": {
                    MAIL: {
                        "maxMailboxesPerEmail": null,
                        "maxMailboxDepth": null,
                        "maxSizeMailboxName": rm_mail::MAX_MAILBOX_NAME,
                        "maxSizeAttachmentsPerEmail": MAX_SIZE_UPLOAD,
                        "emailQuerySortOptions": ["receivedAt"],
                        "mayCreateTopLevelMailbox": true,
                    },
                    // Sending is immediate: nothing waits to be undone.
                    SUBMISSION: {
                        "maxDelayedSend": 0,
                        "submissionExtensions": {},
                    },
                },
            },
        },
        "primaryAccounts": { CORE: &id, MAIL: &id, SUBMISSION: &id },
        "username": account.login,
        "apiUrl": "/jmap/api",
        "downloadUrl": "/jmap/download/{accountId}/{blobId}/{name}?type={type}",
        "uploadUrl": "/jmap/upload/{accountId}/",
        "eventSourceUrl": "/jmap/eventsource?types={types}&closeafter={closeafter}&ping={ping}",
        "state": SESSION_STATE,
    })
}

/// Handles one JMAP API request body.
pub async fn api(mail: &Mail, account: &Account, request: Value) -> Result<Value, RequestError> {
    let request = Request::parse(request)?;
    let echo_created = request.created_ids.is_some();
    let created = match request.created_ids {
        Some(Value::Object(map)) => map,
        _ => Map::new(),
    };
    let ctx = Ctx {
        mail,
        account,
        created: std::sync::Mutex::new(created),
    };
    let using = request.using;
    let mut responses: Vec<Value> = Vec::with_capacity(request.calls.len());
    for call in request.calls {
        let answers = match resolve_references(call.args, &responses) {
            Ok(args) => dispatch(&ctx, using, &call.name, args).await,
            Err(error) => vec![(call.name.clone(), Err(error))],
        };
        for (name, result) in answers {
            responses.push(match result {
                Ok(arguments) => json!([name, arguments, call.id]),
                Err(error) => json!(["error", error.to_value(), call.id]),
            });
        }
    }
    let mut response = json!({
        "methodResponses": responses,
        "sessionState": SESSION_STATE,
    });
    // RFC 8620 §3.4: only when the request sent the map, which then also
    // holds whatever this request created.
    if echo_created {
        let created = ctx.created.into_inner().unwrap_or_default();
        response["createdIds"] = Value::Object(created);
    }
    Ok(response)
}

fn unknown_method(name: &str) -> MethodError {
    MethodError::new("unknownMethod", format!("{name} is not supported"))
}

/// Answers one method call. Most answer once; `EmailSubmission/set` may
/// add the implicit `Email/set` of RFC 8621 §7.5, under the same call id.
async fn dispatch(
    ctx: &Ctx<'_>,
    using: Using,
    name: &str,
    mut args: Args,
) -> Vec<(String, MethodResult)> {
    let one = |result: MethodResult| vec![(name.to_owned(), result)];
    if name == "Core/echo" {
        return one(if using.core {
            Ok(Value::Object(args))
        } else {
            Err(unknown_method(name))
        });
    }
    // Without its capability in `using`, a method does not exist for this
    // request (RFC 8620 §3.6.2).
    if name.starts_with("Identity/") || name.starts_with("EmailSubmission/") {
        if !using.submission {
            return one(Err(unknown_method(name)));
        }
        return match name {
            "Identity/get" => one(identity::get(ctx, &args).await),
            "Identity/set" => one(identity::set(ctx, &args).await),
            "EmailSubmission/get" => one(submission::get(ctx, &args).await),
            "EmailSubmission/set" => match submission::set(ctx, &args).await {
                Ok((response, Some(email_set))) => vec![
                    (name.to_owned(), Ok(response)),
                    ("Email/set".to_owned(), email::set(ctx, &email_set).await),
                ],
                Ok((response, None)) => one(Ok(response)),
                Err(error) => one(Err(error)),
            },
            "Identity/changes" | "EmailSubmission/changes" => one(cannot_calculate(ctx, &args)),
            _ => one(Err(unknown_method(name))),
        };
    }
    if !using.mail {
        return one(Err(unknown_method(name)));
    }
    let args = &mut args;
    one(match name {
        "Mailbox/get" => mailbox::get(ctx, args).await,
        "Mailbox/set" => mailbox::set(ctx, args).await,
        "Thread/get" => mailbox::thread_get(ctx, args).await,
        "Email/get" => email::get(ctx, args).await,
        "Email/query" => email::query(ctx, args).await,
        "Email/set" => {
            compose::resolve_set_references(ctx, args);
            email::set(ctx, args).await
        }
        "Mailbox/changes" | "Email/changes" | "Email/queryChanges" => cannot_calculate(ctx, args),
        _ => Err(unknown_method(name)),
    })
}

fn cannot_calculate(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    Err(MethodError::new(
        "cannotCalculateChanges",
        "changes are not tracked in v1: refetch and compare states",
    ))
}

/// Returns a blob of `account`, or `None` if it does not exist there.
pub async fn download(
    mail: &Mail,
    account: &Account,
    blob_id: &str,
) -> Result<Option<Download>, RequestError> {
    blob(mail, account, blob_id).await.map_err(server_fail)
}

/// Records bytes the HTTP layer streamed into
/// [`Mail::upload_writer`] as an upload, and answers RFC 8620 §6.1.
pub async fn upload(
    mail: &Mail,
    account: &Account,
    hash: BlobHash,
    content_type: &str,
    size: u64,
) -> Result<Value, RequestError> {
    let upload = mail
        .record_upload(account, hash, content_type, size)
        .await
        .map_err(server_fail)?;
    Ok(json!({
        "accountId": account.id.to_string(),
        "blobId": ids::upload_blob(&upload.blob_hash),
        "type": upload.media_type,
        "size": upload.size,
    }))
}

/// Any blob id this crate hands out: an upload, a whole message or one of
/// its body parts.
pub(crate) async fn blob(
    mail: &Mail,
    account: &Account,
    blob_id: &str,
) -> Result<Option<Download>, MailError> {
    if let Some(hash) = ids::parse_upload_blob(blob_id) {
        let Some(upload) = mail.upload(account.id, &hash).await? else {
            return Ok(None);
        };
        return Ok(Some(Download {
            bytes: mail.upload_bytes(account, &upload).await?,
            content_type: upload.media_type,
        }));
    }
    let Some((email, path)) = ids::parse_blob(blob_id) else {
        return Ok(None);
    };
    let Some(record) = mail.email(account.id, email).await? else {
        return Ok(None);
    };
    let raw = mail.email_raw(account.org_id, &record).await?;
    if path.is_empty() {
        return Ok(Some(Download {
            bytes: raw,
            content_type: "message/rfc822".into(),
        }));
    }
    let meta = mail.email_meta(account.id, email).await?;
    let Some(node) = meta.part(&path).filter(|node| !node.is_multipart()) else {
        return Ok(None);
    };
    let media = format!("{}/{}", node.media_type, node.media_subtype);
    // Both come from the message and end up in a header, so anything that
    // is not a plain token is dropped.
    let mut content_type = if is_token(&node.media_type) && is_token(&node.media_subtype) {
        media
    } else {
        "application/octet-stream".to_owned()
    };
    if node.is_text() {
        // The bytes keep their charset; say which, or browsers guess.
        let charset = rm_mime::charset(node)
            .filter(|c| is_token(c))
            .unwrap_or("us-ascii");
        content_type.push_str("; charset=");
        content_type.push_str(charset);
    }
    Ok(Some(Download {
        bytes: rm_mime::part_bytes(&raw, node),
        content_type,
    }))
}

fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
}

#[cfg(test)]
mod compose_tests;
#[cfg(test)]
mod tests;
