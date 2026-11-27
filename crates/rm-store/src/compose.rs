//! Rows for composing and sending: uploads, identities and submissions.

use rm_core::{AccountId, BlobHash, EmailId, OrgId, Seq};

/// An uploaded blob (RFC 8620 §6.1). The bytes are in the blob store under
/// `blob_hash`; this row is what makes them the account's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewUpload {
    pub org_id: OrgId,
    pub account_id: AccountId,
    pub blob_hash: BlobHash,
    pub media_type: String,
    pub size: u64,
    /// Unix seconds.
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upload {
    pub blob_hash: BlobHash,
    pub media_type: String,
    pub size: u64,
    pub created_at: i64,
    pub expires_at: i64,
    /// The last email built from this upload. While it exists, the upload
    /// does not expire.
    pub email_id: Option<EmailId>,
}

/// One address of an account and how it presents itself when sending.
/// `name: None` means the account's display name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityRecord {
    pub address: String,
    pub name: Option<String>,
    pub text_signature: String,
    pub html_signature: String,
}

/// A sent message, as `EmailSubmission/get` shows it. `envelope` and
/// `delivery` are opaque to the store, like an email's `meta`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSubmission {
    pub account_id: AccountId,
    pub email_id: EmailId,
    /// The identity's address.
    pub identity: String,
    pub envelope: String,
    pub send_at: i64,
    pub delivery: String,
    /// The outbound engine's id for the message (`Submitted::id`).
    pub outbound_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submission {
    pub id: Seq,
    pub email_id: EmailId,
    pub identity: String,
    pub envelope: String,
    pub send_at: i64,
    pub delivery: String,
    pub outbound_id: String,
}
