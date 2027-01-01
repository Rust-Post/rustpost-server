//! Server-wide settings that an administrator changes while the server
//! runs (docs/server-settings.md).
//!
//! Rules:
//! 1. Until the first save the configuration file and the built-in
//!    defaults apply. A save stores every setting, and from then on only
//!    the database counts, on every node.
//! 2. A save is refused when somebody saved since the revision it was made
//!    from; then nothing changes.
//! 3. One task per node applies what is stored
//!    ([`Mail::sync_server_settings`]), so an older read never replaces a
//!    newer one. Settings that cannot be read, in [`READ_LIMIT`], leave
//!    what applies as it is.

use crate::{Mail, MailError, unix_now};
use rp_core::{AccountId, Cidr};
use rp_store::StoreError;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ops::RangeInclusive;
use std::time::Duration;
use thiserror::Error;

/// The bus channel that says "the server settings changed". Accounts have
/// version 7 ids, so mail notices never collide with it.
const CHANNEL: AccountId = AccountId(uuid::Uuid::from_u128(1));
/// How often a node looks for changes made on other nodes.
pub const SETTINGS_POLL: Duration = Duration::from_secs(30);

/// A database that does not answer by then counts as failed.
const READ_LIMIT: Duration = Duration::from_secs(10);

/// Recipients per hour that can be set.
const RECIPIENTS: RangeInclusive<u32> = 1..=1_000_000;
pub const MAX_NETWORKS: usize = 200;
pub const MAX_NOTE_CHARS: usize = 200;
/// The widest networks that can be trusted: wider ones are a typing
/// mistake that would switch the limits off for much of the Internet.
const MIN_PREFIX_V4: u8 = 8;
const MIN_PREFIX_V6: u8 = 16;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ServerSettings {
    pub failed_logins: FailedLogins,
    pub connections_per_client: ConnectionsPerClient,
    pub trusted_networks: Vec<TrustedNetwork>,
    /// Trust the addresses of Microsoft's mail service as well.
    pub trust_microsoft: bool,
    /// Recipients each account may send to per hour, counted per node.
    pub max_recipients_per_hour: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FailedLogins {
    pub per_user: u32,
    pub per_client: u32,
    pub window_minutes: u32,
}

/// Connections one client network may hold on each kind of listener.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ConnectionsPerClient {
    pub imap: u32,
    pub smtp: u32,
    pub submission: u32,
    pub managesieve: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TrustedNetwork {
    /// An address or a network in CIDR notation.
    pub network: String,
    pub note: String,
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            failed_logins: FailedLogins::default(),
            connections_per_client: ConnectionsPerClient::default(),
            trusted_networks: Vec::new(),
            trust_microsoft: true,
            max_recipients_per_hour: 1000,
        }
    }
}

impl Default for FailedLogins {
    fn default() -> Self {
        Self {
            per_user: 10,
            per_client: 30,
            window_minutes: 15,
        }
    }
}

impl Default for ConnectionsPerClient {
    fn default() -> Self {
        Self {
            imap: 128,
            smtp: 50,
            submission: 50,
            managesieve: 16,
        }
    }
}

/// The settings in effect and where they come from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrentSettings {
    pub settings: ServerSettings,
    /// 0 until the first save.
    pub revision: i64,
    pub updated_at: i64,
}

/// One rejected field, named as in the request, and the stable reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsFieldError {
    pub field: String,
    pub code: &'static str,
}

#[derive(Debug, Error)]
pub enum SettingsError {
    #[error("invalid settings: {0:?}")]
    Invalid(Vec<SettingsFieldError>),
    #[error("the settings changed")]
    Changed,
    #[error(transparent)]
    Mail(#[from] MailError),
}

impl From<StoreError> for SettingsError {
    fn from(error: StoreError) -> Self {
        Self::Mail(error.into())
    }
}

impl ServerSettings {
    /// The trusted networks that parse: all of them, in settings that were
    /// saved.
    pub fn networks(&self) -> Vec<Cidr> {
        self.trusted_networks
            .iter()
            .filter_map(|trusted| Cidr::parse(&trusted.network))
            .collect()
    }

    /// The settings as they are stored (networks and notes normalised), or
    /// every field that is wrong.
    pub fn checked(mut self) -> Result<Self, SettingsError> {
        let mut errors = Vec::new();
        let mut error = |field: String, code| errors.push(SettingsFieldError { field, code });
        let failed = &self.failed_logins;
        let connections = &self.connections_per_client;
        // The low ends still let a person mistype and a mail client open
        // the connections it needs; the high ends are the listeners' totals.
        let ranges: [(&str, u32, RangeInclusive<u32>); 8] = [
            ("failedLogins.perUser", failed.per_user, 3..=1000),
            ("failedLogins.perClient", failed.per_client, 5..=10_000),
            ("failedLogins.windowMinutes", failed.window_minutes, 1..=240),
            ("connectionsPerClient.imap", connections.imap, 5..=2048),
            ("connectionsPerClient.smtp", connections.smtp, 2..=512),
            (
                "connectionsPerClient.submission",
                connections.submission,
                2..=512,
            ),
            (
                "connectionsPerClient.managesieve",
                connections.managesieve,
                1..=1024,
            ),
            (
                "maxRecipientsPerHour",
                self.max_recipients_per_hour,
                RECIPIENTS,
            ),
        ];
        for (field, value, range) in ranges {
            if !range.contains(&value) {
                error(field.to_owned(), "value.range");
            }
        }
        if self.trusted_networks.len() > MAX_NETWORKS {
            error("trustedNetworks".to_owned(), "network.limit");
        } else {
            let mut seen = HashSet::new();
            for (at, trusted) in self.trusted_networks.iter_mut().enumerate() {
                let field = |name: &str| format!("trustedNetworks[{at}].{name}");
                match Cidr::parse(&trusted.network) {
                    None => error(field("network"), "cidr.invalid"),
                    Some(network) if network.prefix() < min_prefix(&network) => {
                        error(field("network"), "network.too_wide");
                    }
                    Some(network) if !seen.insert(network) => {
                        error(field("network"), "network.duplicate");
                    }
                    Some(network) => trusted.network = network.to_string(),
                }
                trusted.note = trusted.note.trim().to_owned();
                if trusted.note.chars().count() > MAX_NOTE_CHARS
                    || trusted.note.chars().any(char::is_control)
                {
                    error(field("note"), "value.invalid");
                }
            }
        }
        if errors.is_empty() {
            Ok(self)
        } else {
            Err(SettingsError::Invalid(errors))
        }
    }
}

fn min_prefix(network: &Cidr) -> u8 {
    if network.is_ipv4() {
        MIN_PREFIX_V4
    } else {
        MIN_PREFIX_V6
    }
}

impl Mail {
    /// What the configuration file and the built-in defaults say, for as
    /// long as nothing is saved. A value the console could not save goes to
    /// the nearest one it can: it would refuse every other change too.
    pub fn with_server_settings_defaults(mut self, mut defaults: ServerSettings) -> Self {
        let configured = defaults.max_recipients_per_hour;
        let used = configured.clamp(*RECIPIENTS.start(), *RECIPIENTS.end());
        if used != configured {
            tracing::warn!(configured, used, "max_recipients_per_hour is out of range");
            defaults.max_recipients_per_hour = used;
        }
        self.server_settings = std::sync::Arc::new(defaults);
        self
    }

    /// The settings that apply until an administrator saves some.
    pub fn server_settings_defaults(&self) -> &ServerSettings {
        &self.server_settings
    }

    pub async fn server_settings(&self) -> crate::Result<CurrentSettings> {
        let read = tokio::time::timeout(READ_LIMIT, self.store.server_settings())
            .await
            .map_err(|_| StoreError::Backend("reading the server settings timed out".into()))?;
        match read? {
            Some(record) => current(record),
            None => Ok(CurrentSettings {
                settings: (*self.server_settings).clone(),
                revision: 0,
                updated_at: 0,
            }),
        }
    }

    /// Saves every setting, if nobody saved since revision `expected`.
    pub async fn update_server_settings(
        &self,
        settings: ServerSettings,
        expected: i64,
    ) -> Result<CurrentSettings, SettingsError> {
        let settings = settings.checked()?;
        let document = serde_json::to_string(&settings)
            .map_err(|error| MailError::from(StoreError::Backend(error.to_string())))?;
        let record = self
            .store
            .save_server_settings(document, unix_now(), expected)
            .await?
            .ok_or(SettingsError::Changed)?;
        self.bus.publish(CHANNEL);
        Ok(current(record)?)
    }

    /// Applies the sending limit of `settings` on this node. What accounts
    /// already sent this hour stays counted.
    pub fn apply_send_limit(&self, settings: &ServerSettings) {
        self.policy
            .limiter
            .set_limit(settings.max_recipients_per_hour);
    }

    /// Keeps this node in step with the database, forever: `apply` runs at
    /// once when this node saves settings, and within `poll` when another
    /// node does. `loaded` is the revision that already applies; `None`
    /// when they could not be read yet.
    pub async fn sync_server_settings(
        self,
        mut loaded: Option<i64>,
        poll: Duration,
        apply: impl Fn(&ServerSettings) + Send,
    ) {
        let mut notices = self.subscribe(CHANNEL);
        loop {
            tokio::select! {
                () = tokio::time::sleep(poll) => {}
                alive = notices.changed() => {
                    if !alive {
                        notices = self.subscribe(CHANNEL);
                    }
                }
            }
            match self.server_settings().await {
                Ok(current) if Some(current.revision) == loaded => {}
                Ok(current) => {
                    apply(&current.settings);
                    loaded = Some(current.revision);
                    tracing::info!(revision = current.revision, "server settings reloaded");
                }
                Err(error) => tracing::warn!(%error, "could not read the server settings"),
            }
        }
    }
}

fn current(record: rp_store::ServerSettingsRecord) -> crate::Result<CurrentSettings> {
    let settings = serde_json::from_str(&record.document)
        .map_err(|error| StoreError::Backend(format!("the saved server settings: {error}")))?;
    Ok(CurrentSettings {
        settings,
        revision: record.revision,
        updated_at: record.updated_at,
    })
}

#[cfg(test)]
#[path = "server_settings_tests.rs"]
mod tests;
