//! JMAP (RFC 8620/8621) for the webmail: the subset in docs/web-api.md.
//!
//! The HTTP layer owns transport, authentication and CSRF. This crate gets
//! an already authenticated account and answers JMAP requests for it.
//!
//! Every read and change goes through [`Mail`]; ids are described in
//! `ids.rs`. `state` strings are the account's change sequence, so they
//! move whenever mail changes.

mod body;
mod email;
mod ids;
mod mailbox;
mod request;

use request::{Args, Ctx, MethodError, MethodResult, Request, Using, resolve_references};
use rm_mail::{Account, Mail};
use serde_json::{Value, json};

pub use email::MAX_QUERY_LIMIT;

pub const CORE: &str = "urn:ietf:params:jmap:core";
pub const MAIL: &str = "urn:ietf:params:jmap:mail";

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

fn server_fail(error: rm_mail::MailError) -> RequestError {
    tracing::error!(%error, "jmap download failed");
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
                },
            },
        },
        "primaryAccounts": { CORE: &id, MAIL: &id },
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
    let ctx = Ctx { mail, account };
    let using = request.using;
    let mut responses: Vec<Value> = Vec::with_capacity(request.calls.len());
    for call in request.calls {
        let result = match resolve_references(call.args, &responses) {
            Ok(args) => dispatch(&ctx, using, &call.name, &args).await,
            Err(error) => Err(error),
        };
        responses.push(match result {
            Ok(arguments) => json!([call.name, arguments, call.id]),
            Err(error) => json!(["error", error.to_value(), call.id]),
        });
    }
    let mut response = json!({
        "methodResponses": responses,
        "sessionState": SESSION_STATE,
    });
    // Nothing is ever created in v1, so the map comes back as it was sent.
    if let Some(created) = request.created_ids {
        response["createdIds"] = created;
    }
    Ok(response)
}

fn unknown_method(name: &str) -> MethodError {
    MethodError::new("unknownMethod", format!("{name} is not supported"))
}

async fn dispatch(ctx: &Ctx<'_>, using: Using, name: &str, args: &Args) -> MethodResult {
    if name == "Core/echo" {
        return if using.core {
            Ok(Value::Object(args.clone()))
        } else {
            Err(unknown_method(name))
        };
    }
    // Every other method is a mail method; without the capability in
    // `using` it does not exist for this request (RFC 8620 §3.6.2).
    if !using.mail {
        return Err(unknown_method(name));
    }
    match name {
        "Mailbox/get" => mailbox::get(ctx, args).await,
        "Mailbox/set" => mailbox::set(ctx, args).await,
        "Thread/get" => mailbox::thread_get(ctx, args).await,
        "Identity/get" => mailbox::identity_get(ctx, args).await,
        "Email/get" => email::get(ctx, args).await,
        "Email/query" => email::query(ctx, args).await,
        "Email/set" => email::set(ctx, args).await,
        "Mailbox/changes" | "Email/changes" | "Email/queryChanges" => {
            ctx.check_account(args)?;
            Err(MethodError::new(
                "cannotCalculateChanges",
                "changes are not tracked in v1: refetch and compare states",
            ))
        }
        _ => Err(unknown_method(name)),
    }
}

/// Returns a blob of `account`, or `None` if it does not exist there.
pub async fn download(
    mail: &Mail,
    account: &Account,
    blob_id: &str,
) -> Result<Option<Download>, RequestError> {
    let Some((email, path)) = ids::parse_blob(blob_id) else {
        return Ok(None);
    };
    let Some(record) = mail.email(account.id, email).await.map_err(server_fail)? else {
        return Ok(None);
    };
    let raw = mail
        .email_raw(account.org_id, &record)
        .await
        .map_err(server_fail)?;
    if path.is_empty() {
        return Ok(Some(Download {
            bytes: raw,
            content_type: "message/rfc822".into(),
        }));
    }
    let meta = mail
        .email_meta(account.id, email)
        .await
        .map_err(server_fail)?;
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
mod tests;
