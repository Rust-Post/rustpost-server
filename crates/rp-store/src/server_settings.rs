//! Server-wide settings (docs/server-settings.md).

/// The saved settings. `document` is JSON that `rp-mail` writes and reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerSettingsRecord {
    pub document: String,
    /// One more at every save.
    pub revision: i64,
    pub updated_at: i64,
}
