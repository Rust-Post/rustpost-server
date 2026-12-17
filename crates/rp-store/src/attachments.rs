//! A domain's blocked attachment types (docs/attachments.md 5).

/// The stored policy of one domain. A domain without one has revision 0
/// and uses the defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentPolicyRecord {
    pub domain: String,
    pub enabled: bool,
    /// The custom list, or `None` to use the built-in one.
    pub extensions: Option<Vec<String>>,
    pub block_encrypted: bool,
    /// 1 at the first save, one more at each.
    pub revision: i64,
    pub updated_at: i64,
}
