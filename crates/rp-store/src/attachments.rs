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
    /// A new value at every save, from one sequence for every domain: it
    /// grows, and never repeats, not even for a domain deleted and created
    /// again.
    pub revision: i64,
    pub updated_at: i64,
    /// The id the client gave the save that wrote this row, if any: set
    /// (or cleared) by every save.
    pub save_id: Option<String>,
}
