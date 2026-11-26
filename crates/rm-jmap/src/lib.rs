//! JMAP (RFC 8620/8621) for the webmail: the subset in docs/web-api.md.
//!
//! The HTTP layer owns transport, authentication and CSRF. This crate gets
//! an already authenticated account and answers JMAP requests for it.

use rm_mail::{Account, Mail};
use serde_json::Value;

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

/// The JMAP Session resource for `account`.
pub async fn session(_mail: &Mail, _account: &Account) -> Value {
    serde_json::json!({})
}

/// Handles one JMAP API request body.
pub async fn api(_mail: &Mail, _account: &Account, _request: Value) -> Result<Value, RequestError> {
    Err(RequestError {
        status: 501,
        kind: "urn:ietf:params:jmap:error:notRequest",
        detail: "not implemented yet".into(),
    })
}

/// Returns a blob of `account`, or `None` if it does not exist there.
pub async fn download(
    _mail: &Mail,
    _account: &Account,
    _blob_id: &str,
) -> Result<Option<Download>, RequestError> {
    Ok(None)
}
