//! Server-wide settings that an administrator changes while the server
//! runs (docs/server-settings.md).
//!
//! Rules:
//! 1. Until the first save the configuration file and the built-in
//!    defaults apply. A save stores every setting, and from then on only
//!    the database counts, on every node.
//! 2. A save is refused when somebody saved since the revision it was made
//!    from; then nothing changes.
//! 3. A node applies what it saves before it says that it saved, and what
//!    the database holds otherwise (a save on another node, a restored
//!    copy) at its next poll.
//! 4. A node saves and reads one at a time, and applies each answer before
//!    it asks again, so an old answer never replaces a newer one. Revisions
//!    decide nothing here: a restored copy brings old ones back.
//! 5. A save or a read that fails, or has no answer in [`ANSWER_LIMIT`],
//!    leaves what applies as it is. Such a save may still have been stored:
//!    then the next poll applies it.

use crate::{Mail, MailError, unix_now};
use rp_core::Cidr;
use rp_store::StoreError;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ops::RangeInclusive;
use std::time::Duration;
use thiserror::Error;

/// How long a node waits after a look at the database before the next one,
/// for changes made on other nodes.
pub const SETTINGS_POLL: Duration = Duration::from_secs(30);

/// A database that does not answer by then counts as failed.
const ANSWER_LIMIT: Duration = Duration::from_secs(10);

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

type Apply = Box<dyn Fn(&ServerSettings) + Send + Sync>;

/// What applies on this node, and how to apply something else: nothing
/// until [`Applied::start`]. The lock is held while the database is asked
/// (rule 4).
#[derive(Default)]
pub(crate) struct Applied(tokio::sync::Mutex<Option<InEffect>>);

struct InEffect {
    settings: ServerSettings,
    apply: Apply,
}

impl Applied {
    async fn start(&self, settings: ServerSettings, apply: Apply) {
        let mut in_effect = self.0.lock().await;
        apply(&settings);
        *in_effect = Some(InEffect { settings, apply });
    }

    /// Asks the database with `ask`, a save or a read that begins when it
    /// is first polled, and applies the answer.
    async fn follow<E>(
        &self,
        ask: impl Future<Output = Result<CurrentSettings, E>>,
    ) -> Result<CurrentSettings, E> {
        let mut in_effect = self.0.lock().await;
        let current = ask.await?;
        if let Some(in_effect) = in_effect.as_mut()
            && in_effect.settings != current.settings
        {
            (in_effect.apply)(&current.settings);
            in_effect.settings = current.settings.clone();
            tracing::info!(revision = current.revision, "server settings applied");
        }
        Ok(current)
    }
}

/// The answer of the database, if it comes in [`ANSWER_LIMIT`].
async fn in_time<T>(answer: impl Future<Output = rp_store::Result<T>>) -> rp_store::Result<T> {
    tokio::time::timeout(ANSWER_LIMIT, answer)
        .await
        .unwrap_or_else(|_| {
            Err(StoreError::Backend(
                "the server settings: no answer in time".into(),
            ))
        })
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
        match in_time(self.store.server_settings()).await? {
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
        let save = async {
            let save = self
                .store
                .save_server_settings(document, unix_now(), expected);
            let record = in_time(save).await?.ok_or(SettingsError::Changed)?;
            Ok(current(record)?)
        };
        self.applied_settings.follow(save).await
    }

    /// Applies the settings in effect, the sending limit here and the rest
    /// with `apply`, now and whenever they change: until they can be read,
    /// the defaults. Changes made on other nodes need
    /// [`Mail::sync_server_settings`]. `apply` is kept as long as this
    /// `Mail`, so it must not hold one. Call it after
    /// [`Mail::with_outbound_policy`], which sets what limits the sending.
    pub async fn apply_server_settings(
        &self,
        apply: impl Fn(&ServerSettings) + Send + Sync + 'static,
    ) {
        let defaults = (*self.server_settings).clone();
        let limiter = self.policy.limiter.clone();
        let apply: Apply = Box::new(move |settings| {
            limiter.set_limit(settings.max_recipients_per_hour);
            apply(settings);
        });
        self.applied_settings.start(defaults, apply).await;
        self.read_server_settings().await;
    }

    /// Keeps this node in step with the changes of other nodes, forever.
    pub async fn sync_server_settings(self, poll: Duration) {
        loop {
            tokio::time::sleep(poll).await;
            self.read_server_settings().await;
        }
    }

    async fn read_server_settings(&self) {
        let read = self.applied_settings.follow(self.server_settings());
        if let Err(error) = read.await {
            tracing::error!(
                %error,
                "could not read the server settings: those in effect stay"
            );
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
