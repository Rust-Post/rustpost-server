//! The content filter engine's runtime on this node (docs/spam-engine.md):
//! its settings, the domain policies and user preferences, quarantine,
//! shadow-mode disagreements, and keeping all of it in step with the
//! database.
//!
//! Rules:
//!
//! 1. The database is the only source of the settings once an
//!    administrator saved any; until then the built-in defaults apply.
//! 2. A save names the version it was based on; a save based on an older
//!    version is refused (`engine.settings_changed`), so two consoles never
//!    overwrite each other unseen.
//! 3. Every change bumps the antispam revision. Each node reloads within
//!    one poll, and at once on the node that made the change.
//! 4. A quarantined message is released at most once: a release claims
//!    the entry, delivers, then deletes it. A release that died midway can
//!    be repeated after [`RELEASE_STALE`].

use crate::antispam::ANTISPAM_CHANNEL;
use crate::{Mail, MailError, unix_now};
use rp_core::{AccountId, OrgId};
use rp_spam::decide::{DomainPolicy, Policy, UserPreference, policy};
use rp_spam::settings::{FieldError, Settings};
use rp_spam::{Engine, Metrics, SpamAnalyzer};
use rp_store::spam::{QUARANTINE_HELD, QuarantineQuery, QuarantineRecord};
use rp_store::{DisagreementRecord, ListQuery, StoreError};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use thiserror::Error;

/// How long a release may take before another one may take it over. A
/// release that delivered but could not remove its entry is repeated only
/// after this: release is at least once, and twice only past an hour.
pub const RELEASE_STALE: i64 = 3600;
/// Disagreements are kept this long.
pub const DISAGREEMENT_RETENTION: i64 = 30 * 86_400;
const HOUSEKEEPING_JOB: &str = "spam-housekeeping";

#[derive(Debug, Error)]
pub enum SpamError {
    #[error("invalid request: {0:?}")]
    Invalid(Vec<FieldError>),
    #[error("not found")]
    NotFound,
    /// Valid, but the state forbids it: `engine.settings_changed`.
    #[error("conflict: {0}")]
    Conflict(&'static str),
    #[error(transparent)]
    Mail(#[from] MailError),
}

impl From<StoreError> for SpamError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound(_) => Self::NotFound,
            other => Self::Mail(MailError::Store(other)),
        }
    }
}

pub type SpamResult<T> = std::result::Result<T, SpamError>;

fn invalid(field: &str, code: &'static str) -> SpamError {
    SpamError::Invalid(vec![FieldError {
        field: field.to_owned(),
        code,
    }])
}

/// Brings a gauge up to date with the settings in effect.
pub type Publisher = Box<dyn Fn(&Settings) + Send + Sync>;

/// The engine of this node with what it needs from the database at hand.
pub struct SpamRuntime {
    pub engine: Arc<Engine>,
    /// The revision the engine, domain policies and hosted domains were
    /// last applied at; they change together and never go back (rule 3).
    applied: std::sync::Mutex<i64>,
    /// Called with the settings whenever they load, and before metrics
    /// are read, for gauges that depend on them (the Rspamd breaker).
    publishers: Vec<Publisher>,
    domains: RwLock<Arc<HashMap<String, DomainPolicy>>>,
    local_domains: RwLock<Arc<Vec<String>>>,
}

impl SpamRuntime {
    pub fn new(analyzers: Vec<Arc<dyn SpamAnalyzer>>) -> Self {
        Self::with_metrics(analyzers, Arc::new(Metrics::default()), Vec::new())
    }

    /// With metrics an analyzer already reports to, and publishers.
    pub fn with_metrics(
        analyzers: Vec<Arc<dyn SpamAnalyzer>>,
        metrics: Arc<Metrics>,
        publishers: Vec<Publisher>,
    ) -> Self {
        Self {
            engine: Arc::new(Engine::new(Settings::default(), 0, analyzers, metrics)),
            applied: std::sync::Mutex::new(i64::MIN),
            publishers,
            domains: RwLock::new(Arc::new(HashMap::new())),
            local_domains: RwLock::new(Arc::new(Vec::new())),
        }
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        self.engine.metrics()
    }

    /// Applies what was read at `revision`, unless something newer was
    /// applied already; returns the revision in effect.
    fn apply(
        &self,
        revision: i64,
        settings: Settings,
        domains: HashMap<String, DomainPolicy>,
        local: Vec<String>,
    ) -> i64 {
        let mut applied = match self.applied.lock() {
            Ok(applied) => applied,
            Err(poisoned) => poisoned.into_inner(),
        };
        if revision < *applied {
            return *applied;
        }
        *applied = revision;
        self.engine.set_settings(settings, revision);
        if let Ok(mut slot) = self.domains.write() {
            *slot = Arc::new(domains);
        }
        if let Ok(mut slot) = self.local_domains.write() {
            *slot = Arc::new(local);
        }
        drop(applied);
        self.publish();
        revision
    }

    #[cfg(test)]
    pub(crate) fn apply_for_test(
        &self,
        revision: i64,
        domains: HashMap<String, DomainPolicy>,
        local: Vec<String>,
    ) -> i64 {
        self.apply(revision, Settings::default(), domains, local)
    }

    /// Brings the gauges up to date with the settings in effect.
    pub fn publish(&self) {
        let (settings, _) = self.engine.settings();
        for publish in &self.publishers {
            publish(&settings);
        }
    }

    pub fn domain_policy(&self, domain: &str) -> Option<DomainPolicy> {
        let domains = self.domains.read().map(|d| d.clone()).unwrap_or_default();
        domains.get(domain).cloned()
    }

    /// Every domain this server hosts, as last loaded.
    pub fn local_domains(&self) -> Arc<Vec<String>> {
        self.local_domains
            .read()
            .map(|d| d.clone())
            .unwrap_or_default()
    }
}

/// The settings as the console shows them.
#[derive(Clone, Debug)]
pub struct EngineSettings {
    pub settings: Settings,
    /// 0 until the first save.
    pub version: i64,
    pub saved: bool,
    pub updated_at: i64,
}

/// A recipient the policy is looked up for.
#[derive(Clone, Debug)]
pub struct PolicyFor {
    pub account: Option<AccountId>,
    pub domain: String,
}

/// What can be quarantined about a message for one recipient.
#[derive(Clone, Debug)]
pub struct QuarantineNew<'a> {
    pub org: OrgId,
    pub account: AccountId,
    pub rcpt: &'a str,
    pub sender: &'a str,
    pub subject: Option<String>,
    pub score: f64,
    pub reason: &'a str,
    pub trace_id: Option<String>,
    pub raw: Arc<Vec<u8>>,
}

fn new_id() -> String {
    uuid::Uuid::now_v7().simple().to_string()
}

impl Mail {
    pub(crate) fn spam_changed(&self) {
        self.bus.publish(ANTISPAM_CHANNEL);
    }

    /// The saved settings, or the defaults (rule 1). A stored document
    /// this version cannot read counts as the defaults, with a warning.
    pub async fn spam_settings(&self) -> crate::Result<EngineSettings> {
        let record = self.store.spam().spam_settings().await?;
        let settings = match &record.document {
            None => Settings::default(),
            Some(text) => match serde_json::from_str::<Value>(text)
                .ok()
                .map(|value| Settings::from_json(value, None))
            {
                Some(Ok(settings)) => settings,
                _ => {
                    tracing::warn!("stored content filter settings are unreadable; using defaults");
                    Settings::default()
                }
            },
        };
        Ok(EngineSettings {
            settings,
            version: record.version,
            saved: record.document.is_some(),
            updated_at: record.updated_at,
        })
    }

    /// Validates and saves a whole settings document (rules 2, 3). A
    /// redacted Rspamd password keeps the saved one.
    pub async fn save_spam_settings(
        &self,
        document: Value,
        expected_version: i64,
    ) -> SpamResult<EngineSettings> {
        let current = self.spam_settings().await?;
        let settings =
            Settings::from_json(document, Some(&current.settings)).map_err(SpamError::Invalid)?;
        self.store_spam_settings(settings, expected_version).await
    }

    async fn store_spam_settings(
        &self,
        settings: Settings,
        expected_version: i64,
    ) -> SpamResult<EngineSettings> {
        let text = settings.to_json(false).to_string();
        let now = unix_now();
        match self
            .store
            .spam()
            .save_spam_settings(&text, expected_version, now)
            .await?
        {
            Some(version) => {
                self.spam_changed();
                Ok(EngineSettings {
                    settings,
                    version,
                    saved: true,
                    updated_at: now,
                })
            }
            None => Err(SpamError::Conflict("engine.settings_changed")),
        }
    }

    /// Forgets every saved weight and cap (rules stay switched off).
    pub async fn reset_spam_weights(&self, expected_version: i64) -> SpamResult<EngineSettings> {
        let mut current = self.spam_settings().await?;
        current.settings.reset_weights();
        self.store_spam_settings(current.settings, expected_version)
            .await
    }

    /// The configuration as one document: settings (password removed),
    /// domain policies, and the inbound filter's allowed and blocked
    /// senders.
    pub async fn export_spam_configuration(&self) -> crate::Result<Value> {
        let settings = self.spam_settings().await?;
        let domains = self.spam_domain_policies().await?;
        let senders = self.antispam_senders().await?;
        let mut settings_json = settings.settings.to_json(false);
        settings_json["rspamd"]["password"] = Value::String(String::new());
        Ok(serde_json::json!({
            "format": "rustpost-spam-config",
            "version": 1,
            "exportedAt": unix_now(),
            "settings": settings_json,
            "domainPolicies": domains
                .into_iter()
                .map(|(domain, policy)| serde_json::json!({ "domain": domain, "policy": policy }))
                .collect::<Vec<_>>(),
            "senders": senders
                .into_iter()
                .map(|s| serde_json::json!({
                    "list": if s.allowed() { "allow" } else { "block" },
                    "kind": s.matcher.kind(),
                    "value": s.matcher.value(),
                    "action": s.action.as_str(),
                    "note": s.note,
                }))
                .collect::<Vec<_>>(),
        }))
    }

    /// Applies an exported document: settings (keeping the saved Rspamd
    /// password when the document has none) and domain policies. Every
    /// part is validated before anything is written. Sender lists are not
    /// imported here: the console adds them one by one through the
    /// existing endpoints, which report duplicates.
    pub async fn import_spam_configuration(
        &self,
        document: Value,
        expected_version: i64,
    ) -> SpamResult<ImportSummary> {
        if document.get("format").and_then(Value::as_str) != Some("rustpost-spam-config") {
            return Err(invalid("format", "format.unknown"));
        }
        let current = self.spam_settings().await?;
        let mut settings_value = document.get("settings").cloned().unwrap_or(Value::Null);
        // An export carries no password. Keep the saved one when the
        // document's Rspamd is this server's; otherwise there is none to
        // keep (a saved password never goes to another host), and the
        // administrator sets it again.
        let mut password_cleared = false;
        if settings_value["rspamd"]["password"].as_str() == Some("") {
            let incoming: Option<rp_spam::settings::Rspamd> =
                serde_json::from_value(settings_value["rspamd"].clone()).ok();
            let same = incoming.is_some_and(|r| r.same_hosts(&current.settings.rspamd));
            if same || current.settings.rspamd.password.is_empty() {
                settings_value["rspamd"]["password"] =
                    Value::String(rp_spam::settings::REDACTED.into());
            } else {
                password_cleared = true;
            }
        }
        let settings =
            Settings::from_json(settings_value, Some(&current.settings)).map_err(|errors| {
                SpamError::Invalid(
                    errors
                        .into_iter()
                        .map(|e| FieldError {
                            field: format!("settings.{}", e.field),
                            code: e.code,
                        })
                        .collect(),
                )
            })?;
        let mut policies = Vec::new();
        let mut errors = Vec::new();
        for (i, entry) in document
            .get("domainPolicies")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            let domain = entry.get("domain").and_then(Value::as_str).unwrap_or("");
            let Some(domain) = rp_spam::url::normalize_domain(domain) else {
                errors.push(FieldError {
                    field: format!("domainPolicies[{i}].domain"),
                    code: "domain.invalid",
                });
                continue;
            };
            match serde_json::from_value::<DomainPolicy>(
                entry.get("policy").cloned().unwrap_or_default(),
            ) {
                Ok(policy) if policy.validate().is_empty() => policies.push((domain, policy)),
                _ => errors.push(FieldError {
                    field: format!("domainPolicies[{i}].policy"),
                    code: "value.invalid",
                }),
            }
        }
        if !errors.is_empty() {
            return Err(SpamError::Invalid(errors));
        }
        let saved = self.store_spam_settings(settings, expected_version).await?;
        let mut skipped = Vec::new();
        let mut applied = 0;
        for (domain, policy) in policies {
            if !self.store.domain_exists(&domain).await? {
                skipped.push(domain);
                continue;
            }
            let text = serde_json::to_string(&policy).unwrap_or_default();
            self.store
                .spam()
                .put_spam_domain_policy(&domain, &text, unix_now())
                .await?;
            applied += 1;
        }
        self.spam_changed();
        Ok(ImportSummary {
            rspamd_password_cleared: password_cleared,
            version: saved.version,
            domain_policies: applied,
            skipped_domains: skipped,
        })
    }

    pub async fn spam_domain_policies(&self) -> crate::Result<Vec<(String, DomainPolicy)>> {
        Ok(self
            .store
            .spam()
            .spam_domain_policies()
            .await?
            .into_iter()
            .filter_map(|r| {
                serde_json::from_str::<DomainPolicy>(&r.document)
                    .ok()
                    .map(|p| (r.key, p))
            })
            .collect())
    }

    pub async fn spam_domain_policy(&self, domain: &str) -> SpamResult<DomainPolicy> {
        let domain = rp_spam::url::normalize_domain(domain).ok_or(SpamError::NotFound)?;
        if !self.store.domain_exists(&domain).await? {
            return Err(SpamError::NotFound);
        }
        Ok(self
            .store
            .spam()
            .spam_domain_policy(&domain)
            .await?
            .and_then(|r| serde_json::from_str(&r.document).ok())
            .unwrap_or_default())
    }

    pub async fn put_spam_domain_policy(
        &self,
        domain: &str,
        document: Value,
    ) -> SpamResult<DomainPolicy> {
        let domain = rp_spam::url::normalize_domain(domain).ok_or(SpamError::NotFound)?;
        if !self.store.domain_exists(&domain).await? {
            return Err(SpamError::NotFound);
        }
        // Typed, then validated below; read as the admin API reads bodies.
        let policy = <DomainPolicy as serde::Deserialize>::deserialize(document)
            .map_err(|_| invalid("", "value.invalid"))?;
        let errors = policy.validate();
        if !errors.is_empty() {
            return Err(SpamError::Invalid(errors));
        }
        let text = serde_json::to_string(&policy).unwrap_or_default();
        self.store
            .spam()
            .put_spam_domain_policy(&domain, &text, unix_now())
            .await?;
        self.spam_changed();
        Ok(policy)
    }

    pub async fn delete_spam_domain_policy(&self, domain: &str) -> SpamResult<()> {
        let domain = rp_spam::url::normalize_domain(domain).ok_or(SpamError::NotFound)?;
        self.store.spam().delete_spam_domain_policy(&domain).await?;
        self.spam_changed();
        Ok(())
    }

    pub async fn spam_preference(&self, account: AccountId) -> crate::Result<UserPreference> {
        Ok(self
            .store
            .spam()
            .spam_user_preferences(&[account])
            .await?
            .into_iter()
            .next()
            .and_then(|r| serde_json::from_str(&r.document).ok())
            .unwrap_or_default())
    }

    pub async fn put_spam_preference(
        &self,
        account: AccountId,
        document: Value,
    ) -> SpamResult<UserPreference> {
        // Typed: an enum and a flag, nothing left to validate.
        let preference = <UserPreference as serde::Deserialize>::deserialize(document)
            .map_err(|_| invalid("", "value.invalid"))?;
        let text = serde_json::to_string(&preference).unwrap_or_default();
        self.store
            .spam()
            .put_spam_user_preference(account, &text, unix_now())
            .await?;
        Ok(preference)
    }

    /// The policy of each recipient: global thresholds, the domain's
    /// policy from the runtime's cache, and the users' preferences read in
    /// one query. A preference that cannot be read counts as none.
    pub async fn spam_policies(
        &self,
        runtime: &SpamRuntime,
        settings: &Settings,
        junk_threshold: f64,
        reject_threshold: f64,
        recipients: &[PolicyFor],
    ) -> Vec<Policy> {
        let accounts: Vec<AccountId> = recipients.iter().filter_map(|r| r.account).collect();
        let preferences: HashMap<String, UserPreference> = if accounts.is_empty() {
            HashMap::new()
        } else {
            match self.store.spam().spam_user_preferences(&accounts).await {
                Ok(rows) => rows
                    .into_iter()
                    .filter_map(|r| serde_json::from_str(&r.document).ok().map(|p| (r.key, p)))
                    .collect(),
                Err(error) => {
                    tracing::warn!(%error, "could not read spam preferences");
                    HashMap::new()
                }
            }
        };
        recipients
            .iter()
            .map(|r| {
                let domain = runtime.domain_policy(&r.domain);
                let user = r.account.and_then(|a| preferences.get(&a.to_string()));
                policy(
                    junk_threshold,
                    reject_threshold,
                    settings,
                    domain.as_ref(),
                    user,
                )
            })
            .collect()
    }

    /// Loads settings, domain policies and the hosted domains into the
    /// runtime; returns the antispam revision in effect after it (a reload
    /// that finishes after a newer one changes nothing).
    pub async fn load_spam(&self, runtime: &SpamRuntime) -> crate::Result<i64> {
        // The revision first: a change in between reloads again next time.
        let revision = self.store.antispam_revision().await?;
        let settings = self.spam_settings().await?;
        let domains: HashMap<String, DomainPolicy> =
            self.spam_domain_policies().await?.into_iter().collect();
        let mut local = Vec::new();
        let mut after = None;
        loop {
            let page = self
                .store
                .list_domains(ListQuery {
                    after: after.clone(),
                    limit: 500,
                    ..ListQuery::default()
                })
                .await?;
            local.extend(page.items.into_iter().map(|d| d.name));
            match page.next {
                Some(next) if local.len() < 100_000 => after = Some(next),
                _ => break,
            }
        }
        Ok(runtime.apply(revision, settings.settings, domains, local))
    }

    /// Keeps the runtime in step with the database, forever (rule 3).
    pub async fn sync_spam(self, runtime: Arc<SpamRuntime>, loaded: i64, poll: Duration) {
        let mut loaded = Some(loaded);
        let mut notices = self.subscribe(ANTISPAM_CHANNEL);
        loop {
            tokio::select! {
                () = tokio::time::sleep(poll) => {}
                alive = notices.changed() => {
                    if !alive {
                        notices = self.subscribe(ANTISPAM_CHANNEL);
                    }
                }
            }
            match self.store.antispam_revision().await {
                Ok(revision) if Some(revision) == loaded => {}
                Ok(_) => match self.load_spam(&runtime).await {
                    Ok(revision) => {
                        loaded = Some(revision);
                        tracing::info!(
                            revision,
                            mode = runtime.engine.settings().0.mode.as_str(),
                            "content filter settings reloaded"
                        );
                    }
                    Err(error) => {
                        tracing::warn!(%error, "could not reload content filter settings")
                    }
                },
                Err(error) => tracing::warn!(%error, "could not check content filter settings"),
            }
        }
    }

    /// Holds a message for an administrator instead of delivering it.
    pub async fn quarantine_message(
        &self,
        settings: &Settings,
        new: QuarantineNew<'_>,
    ) -> crate::Result<String> {
        let hash = self.blobs.put(new.org, new.raw.clone()).await?;
        let now = unix_now();
        let id = new_id();
        let rcpt = rp_core::normalize_address(new.rcpt);
        let rcpt_domain = rcpt
            .rsplit_once('@')
            .map(|(_, d)| d.to_owned())
            .unwrap_or_default();
        self.store
            .spam()
            .add_quarantine(QuarantineRecord {
                id: id.clone(),
                org: new.org,
                account: new.account,
                rcpt,
                rcpt_domain,
                sender: rp_core::normalize_address(new.sender),
                subject: new.subject.map(|s| crate::trace::cut(&s, 200)),
                score: new.score,
                reason: new.reason.to_owned(),
                trace_id: new.trace_id,
                blob_hash: hash,
                size: new.raw.len() as i64,
                created_at: now,
                expires_at: now + (settings.quarantine_days as i64) * 86_400,
                state: QUARANTINE_HELD.to_owned(),
            })
            .await?;
        Ok(id)
    }

    pub async fn quarantined(
        &self,
        query: QuarantineQuery,
    ) -> crate::Result<Vec<QuarantineRecord>> {
        Ok(self.store.spam().quarantine(query).await?)
    }

    pub async fn quarantined_message(&self, id: &str) -> SpamResult<(QuarantineRecord, Vec<u8>)> {
        let entry = self
            .store
            .spam()
            .quarantine_entry(id)
            .await?
            .ok_or(SpamError::NotFound)?;
        let raw = self
            .blobs
            .get(entry.org, &entry.blob_hash)
            .await
            .map_err(MailError::from)?;
        Ok((entry, raw))
    }

    /// Delivers a quarantined message to its recipient's INBOX and removes
    /// it from quarantine (rule 4).
    pub async fn release_quarantined(&self, id: &str) -> SpamResult<QuarantineRecord> {
        let now = unix_now();
        let entry = match self
            .store
            .spam()
            .claim_quarantine_release(id, now, now - RELEASE_STALE)
            .await?
        {
            Some(entry) => entry,
            None if self.store.spam().quarantine_entry(id).await?.is_some() => {
                return Err(SpamError::Conflict("quarantine.busy"));
            }
            None => return Err(SpamError::NotFound),
        };
        let account = self
            .store
            .account_info(entry.account)
            .await?
            .ok_or(SpamError::NotFound)?
            .account;
        let raw = self
            .blobs
            .get(entry.org, &entry.blob_hash)
            .await
            .map_err(MailError::from)?;
        self.store_accepted(&account, Arc::new(raw)).await?;
        // Only this release's claim: nobody else removed or reclaimed it.
        self.store
            .spam()
            .take_quarantine(id, Some(now), now - RELEASE_STALE, unix_now())
            .await?;
        Ok(entry)
    }

    /// Deletes a held message; one being released is left to its release
    /// (`quarantine.busy`).
    pub async fn delete_quarantined(&self, id: &str) -> SpamResult<()> {
        let now = unix_now();
        match self
            .store
            .spam()
            .take_quarantine(id, None, now - RELEASE_STALE, now)
            .await?
        {
            Some(_) => Ok(()),
            None if self.store.spam().quarantine_entry(id).await?.is_some() => {
                Err(SpamError::Conflict("quarantine.busy"))
            }
            None => Err(SpamError::NotFound),
        }
    }

    pub async fn record_disagreement(&self, record: DisagreementRecord) {
        if let Err(error) = self.store.spam().add_disagreement(record).await {
            tracing::warn!(%error, "could not record a classification disagreement");
        }
    }

    pub async fn disagreements(
        &self,
        before: Option<(i64, String)>,
        limit: i64,
    ) -> crate::Result<Vec<DisagreementRecord>> {
        Ok(self.store.spam().disagreements(before, limit).await?)
    }

    /// Deletes expired quarantine entries and old disagreements, on one
    /// node at a time. Returns how many entries went.
    pub async fn spam_housekeeping(&self, node: &str) -> crate::Result<u64> {
        let now = unix_now();
        if !self
            .store
            .claim_job(HOUSEKEEPING_JOB, node, now, now + 600)
            .await?
        {
            return Ok(0);
        }
        let mut removed = 0;
        loop {
            let ids = self
                .store
                .spam()
                .expired_quarantine(now, now - RELEASE_STALE, 500)
                .await?;
            if ids.is_empty() {
                break;
            }
            for id in &ids {
                if self
                    .store
                    .spam()
                    .take_quarantine(id, None, now - RELEASE_STALE, now)
                    .await?
                    .is_some()
                {
                    removed += 1;
                }
            }
            if ids.len() < 500 {
                break;
            }
        }
        removed += self
            .store
            .spam()
            .purge_disagreements(now - DISAGREEMENT_RETENTION)
            .await?;
        Ok(removed)
    }
}

/// What an import changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportSummary {
    pub version: i64,
    /// The document's Rspamd is another host's, so the saved password was
    /// not kept for it: set it again.
    pub rspamd_password_cleared: bool,
    pub domain_policies: usize,
    /// Domains of the document this server does not host.
    pub skipped_domains: Vec<String>,
}
