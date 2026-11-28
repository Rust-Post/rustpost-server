//! The inbound filter's configuration (docs/admin-api.md, "Antispam"):
//! general settings, blocklists, and allowed and blocked senders.
//!
//! The configuration file's `[antispam]` section is what a server starts
//! with ([`Defaults`]). It applies until an administrator saves anything
//! here; that first save copies the file's values into the database in the
//! same step, and from then on only the database counts. Every node reads
//! it from there: [`Mail::sync_antispam`] reloads a running
//! [`rp_antispam::Filter`] when this node changes something (a bus notice)
//! and every [`ANTISPAM_POLL`] otherwise, which is how other nodes follow.

use crate::admin::{normalize_domain, normalize_mail_address};
use crate::{Mail, MailError, unix_now};
use rp_antispam::policy::{self, valid_code, valid_dqs_key};
use rp_antispam::{
    Action, Blocklist, Cidr, CodeRule, Filter, Health, ListAction, ListKind, Matcher, Policy,
    Scoring, SenderRule, Signal, Weights, dnsbl,
};
use rp_core::AccountId;
use rp_store::{
    AntispamBlocklistRecord, AntispamCodeRecord, AntispamHealthRecord, AntispamSeed,
    AntispamSenderRecord, AntispamSettingsRecord, AntispamSettingsUpdate, CONFLICT_ANTISPAM_SENDER,
    CONFLICT_ANTISPAM_ZONE, StoreError,
};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};
use thiserror::Error;

/// The bus channel that says "the antispam configuration changed". No
/// account has the nil id, so mail notices never collide with it.
pub const ANTISPAM_CHANNEL: AccountId = AccountId(uuid::Uuid::nil());
/// How often a node looks for changes made on other nodes.
pub const ANTISPAM_POLL: Duration = Duration::from_secs(30);

pub const MAX_THRESHOLD: f64 = 1000.0;
pub const MAX_WEIGHT: f64 = 100.0;
pub const MAX_NAME_CHARS: usize = 100;
pub const MAX_CODES: usize = 32;
pub const MAX_NOTE_CHARS: usize = 200;
pub const MAX_SENDERS: usize = 5000;
/// What a blocklist made by hand weighs unless told otherwise.
pub const DEFAULT_BLOCKLIST_WEIGHT: f64 = 5.0;

/// What `[antispam]` in the configuration file says.
#[derive(Clone, Debug, PartialEq)]
pub struct Defaults {
    pub enabled: bool,
    pub scoring: Scoring,
    /// The file's `dnsbl` zones with its `dnsbl_action`.
    pub blocklists: Vec<(String, ListAction)>,
}

impl Default for Defaults {
    fn default() -> Self {
        Self {
            enabled: true,
            scoring: Scoring::default(),
            blocklists: Vec::new(),
        }
    }
}

/// One rejected field: `field` as the request names it (`weights.NO_DKIM`,
/// `codes[1].last`) and the stable reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AntispamFieldError {
    pub field: String,
    pub code: &'static str,
}

#[derive(Debug, Error)]
pub enum AntispamError {
    #[error("invalid request: {0:?}")]
    Invalid(Vec<AntispamFieldError>),
    #[error("not found")]
    NotFound,
    /// Valid, but the state forbids it: `sender.limit`.
    #[error("conflict: {0}")]
    Conflict(&'static str),
    #[error(transparent)]
    Mail(#[from] MailError),
}

impl From<StoreError> for AntispamError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound(_) => Self::NotFound,
            StoreError::Conflict(CONFLICT_ANTISPAM_ZONE) => invalid("zone", "zone.taken"),
            StoreError::Conflict(CONFLICT_ANTISPAM_SENDER) => invalid("value", "sender.duplicate"),
            other => Self::Mail(MailError::Store(other)),
        }
    }
}

pub type AntispamResult<T> = std::result::Result<T, AntispamError>;

fn invalid(field: &str, code: &'static str) -> AntispamError {
    AntispamError::Invalid(vec![AntispamFieldError {
        field: field.to_owned(),
        code,
    }])
}

#[derive(Default)]
struct Errors(Vec<AntispamFieldError>);

impl Errors {
    fn push(&mut self, field: impl Into<String>, code: &'static str) {
        self.0.push(AntispamFieldError {
            field: field.into(),
            code,
        });
    }

    fn finish(self) -> AntispamResult<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(AntispamError::Invalid(self.0))
        }
    }
}

/// The general settings in effect.
#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    pub enabled: bool,
    pub scoring: Scoring,
    /// Whether they come from the database; otherwise from the file.
    pub saved: bool,
}

/// Fields left `None` keep their value.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SettingsUpdate {
    pub enabled: Option<bool>,
    pub junk_threshold: Option<f64>,
    pub reject_threshold: Option<f64>,
    /// By signal name: a weight, or `None` for the signal's default.
    pub weights: Vec<(String, Option<f64>)>,
}

/// How a blocklist stood when last tested or seen refusing a query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlocklistHealth {
    /// A [`Health`] name.
    pub status: String,
    pub answer: Option<String>,
    /// `test` or `traffic`.
    pub source: String,
    pub at: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct BlocklistInfo {
    pub id: String,
    pub name: String,
    pub kind: ListKind,
    pub preset: Option<String>,
    pub zone: String,
    pub dqs_key: Option<String>,
    pub enabled: bool,
    pub ipv6: bool,
    pub action: ListAction,
    pub weight: f64,
    pub codes: Vec<CodeRule>,
    pub created_at: i64,
    pub health: Option<BlocklistHealth>,
}

impl BlocklistInfo {
    fn preset(&self) -> Option<&'static policy::Preset> {
        self.preset.as_deref().and_then(policy::preset)
    }

    /// The zone that is really asked: with a key, the preset's Data Query
    /// Service zone under it.
    pub fn query_zone(&self) -> String {
        match self.preset() {
            Some(preset) => preset.query_zone(&self.zone, self.dqs_key.as_deref()),
            None => self.zone.clone(),
        }
    }

    /// The blocklist as the filter uses it.
    pub fn engine(&self) -> Blocklist {
        Blocklist {
            id: self.id.clone(),
            name: self.name.clone(),
            kind: self.kind,
            zone: self.zone.clone(),
            query_zone: self.query_zone(),
            enabled: self.enabled,
            ipv6: self.ipv6,
            action: self.action,
            weight: self.weight,
            codes: self.codes.clone(),
            test_entry: self
                .preset()
                .and_then(|preset| preset.test_entry)
                .map(str::to_owned),
        }
    }

    fn record(&self) -> AntispamBlocklistRecord {
        AntispamBlocklistRecord {
            id: self.id.clone(),
            name: self.name.clone(),
            kind: self.kind.as_str().to_owned(),
            preset: self.preset.clone(),
            zone: self.zone.clone(),
            dqs_key: self.dqs_key.clone(),
            enabled: self.enabled,
            ipv6: self.ipv6,
            action: self.action.as_str().to_owned(),
            weight: self.weight,
            codes: self
                .codes
                .iter()
                .map(|code| AntispamCodeRecord {
                    first: code.first.to_string(),
                    last: code.last.to_string(),
                    meaning: code.meaning.clone(),
                })
                .collect(),
            created_at: self.created_at,
            health: self.health.as_ref().map(|health| AntispamHealthRecord {
                status: health.status.clone(),
                answer: health.answer.clone(),
                source: health.source.clone(),
                at: health.at,
            }),
        }
    }

    /// Rows this version cannot read (a kind or action from a newer one)
    /// are skipped by the caller rather than guessed at.
    fn from_record(record: AntispamBlocklistRecord) -> Option<Self> {
        let codes = record
            .codes
            .iter()
            .map(|code| {
                Some(CodeRule {
                    first: code.first.parse().ok()?,
                    last: code.last.parse().ok()?,
                    meaning: code.meaning.clone(),
                })
            })
            .collect::<Option<Vec<CodeRule>>>()?;
        Some(Self {
            kind: ListKind::parse(&record.kind)?,
            action: ListAction::parse(&record.action)?,
            id: record.id,
            name: record.name,
            preset: record.preset,
            zone: record.zone,
            dqs_key: record.dqs_key,
            enabled: record.enabled,
            ipv6: record.ipv6,
            weight: record.weight,
            codes,
            created_at: record.created_at,
            health: record.health.map(|health| BlocklistHealth {
                status: health.status,
                answer: health.answer,
                source: health.source,
                at: health.at,
            }),
        })
    }
}

/// One return-code rule as a request carries it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CodeInput {
    pub first: String,
    /// Left out: the same as `first`.
    pub last: Option<String>,
    pub meaning: Option<String>,
}

/// A blocklist to add. With `preset`, fields left `None` take its values.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NewBlocklist {
    pub preset: Option<String>,
    pub name: Option<String>,
    pub kind: Option<ListKind>,
    pub zone: Option<String>,
    pub dqs_key: Option<String>,
    pub enabled: Option<bool>,
    pub ipv6: Option<bool>,
    pub action: Option<ListAction>,
    pub weight: Option<f64>,
    pub codes: Option<Vec<CodeInput>>,
}

/// Fields left `None` keep their value; `dqs_key: Some(None)` removes the
/// key.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BlocklistUpdate {
    pub name: Option<String>,
    pub zone: Option<String>,
    pub dqs_key: Option<Option<String>>,
    pub enabled: Option<bool>,
    pub ipv6: Option<bool>,
    pub action: Option<ListAction>,
    pub weight: Option<f64>,
    pub codes: Option<Vec<CodeInput>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderKind {
    Address,
    Domain,
    Ip,
}

/// One allowed or blocked sender.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderInfo {
    pub id: String,
    pub matcher: Matcher,
    /// `Accept` for an allowed sender, `Reject` or `Junk` for a blocked
    /// one.
    pub action: Action,
    pub note: String,
    pub created_at: i64,
}

impl SenderInfo {
    pub fn allowed(&self) -> bool {
        self.action == Action::Accept
    }

    fn from_record(record: AntispamSenderRecord) -> Option<Self> {
        let matcher = match record.kind.as_str() {
            "address" => Matcher::Address(record.value),
            "domain" => Matcher::Domain(record.value),
            "ip" => Matcher::Net(Cidr::parse(&record.value)?),
            _ => return None,
        };
        let action = match (record.list.as_str(), record.action.as_deref()) {
            ("allow", _) => Action::Accept,
            ("block", Some("junk")) => Action::Junk,
            ("block", _) => Action::Reject,
            _ => return None,
        };
        Some(Self {
            id: record.id,
            matcher,
            action,
            note: record.note,
            created_at: record.created_at,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSender {
    pub allow: bool,
    pub kind: SenderKind,
    pub value: String,
    /// For a blocked sender: `Reject` (the default) or `Junk`.
    pub action: Option<Action>,
    pub note: Option<String>,
}

/// A host name usable as a blocklist zone, lowercase without the dot.
pub fn normalize_zone(zone: &str) -> Option<String> {
    let zone = zone.trim().trim_end_matches('.').to_ascii_lowercase();
    dnsbl::valid_zone(&zone).then_some(zone)
}

fn check_name(name: &str, errors: &mut Errors) -> String {
    let name = name.trim();
    if name.is_empty() {
        errors.push("name", "value.required");
    } else if name.chars().count() > MAX_NAME_CHARS || name.chars().any(char::is_control) {
        errors.push("name", "value.invalid");
    }
    name.to_owned()
}

fn check_zone(zone: &str, errors: &mut Errors) -> String {
    if zone.trim().is_empty() {
        errors.push("zone", "value.required");
        return String::new();
    }
    normalize_zone(zone).unwrap_or_else(|| {
        errors.push("zone", "zone.invalid");
        String::new()
    })
}

fn check_weight(weight: f64, field: &str, errors: &mut Errors) {
    if !(weight.is_finite() && (0.0..=MAX_WEIGHT).contains(&weight)) {
        errors.push(field, "weight.range");
    }
}

fn check_codes(codes: &[CodeInput], errors: &mut Errors) -> Vec<CodeRule> {
    if codes.len() > MAX_CODES {
        errors.push("codes", "value.invalid");
        return Vec::new();
    }
    let mut rules = Vec::with_capacity(codes.len());
    for (index, code) in codes.iter().enumerate() {
        let parse = |text: &str| {
            text.trim()
                .parse::<Ipv4Addr>()
                .ok()
                .filter(|c| valid_code(*c))
        };
        let first = parse(&code.first);
        if first.is_none() {
            errors.push(format!("codes[{index}].first"), "code.invalid");
        }
        let last = match &code.last {
            Some(last) => {
                let last = parse(last);
                if last.is_none() {
                    errors.push(format!("codes[{index}].last"), "code.invalid");
                }
                last
            }
            None => first,
        };
        let meaning = code.meaning.as_deref().unwrap_or("").trim().to_owned();
        if meaning.chars().count() > MAX_NAME_CHARS || meaning.chars().any(char::is_control) {
            errors.push(format!("codes[{index}].meaning"), "value.invalid");
        }
        if let (Some(first), Some(last)) = (first, last) {
            if last < first {
                errors.push(format!("codes[{index}].last"), "code.order");
            }
            rules.push(CodeRule {
                first,
                last,
                meaning,
            });
        }
    }
    rules
}

/// `Ok(None)` removes the key.
fn check_dqs_key(
    key: Option<&str>,
    preset: Option<&policy::Preset>,
    errors: &mut Errors,
) -> Option<String> {
    let key = key.map(str::trim).filter(|key| !key.is_empty())?;
    if preset.is_none_or(|preset| preset.dqs_zone.is_none()) {
        errors.push("dqsKey", "dqs.unsupported");
        None
    } else if !valid_dqs_key(key) {
        errors.push("dqsKey", "dqs.invalid");
        None
    } else {
        Some(key.to_ascii_lowercase())
    }
}

fn scoring_of(record: &AntispamSettingsRecord) -> Scoring {
    let mut weights = Weights::default();
    for (name, weight) in &record.weights {
        if let Some(signal) = Signal::parse(name) {
            weights.set(signal, *weight);
        }
    }
    Scoring {
        junk_threshold: record.junk_threshold,
        reject_threshold: record.reject_threshold,
        weights,
    }
}

/// Every weight by name, so a later change of a built-in default does not
/// move what the administrator saw when saving.
fn weight_rows(weights: &Weights) -> Vec<(String, f64)> {
    Signal::ALL
        .iter()
        .map(|signal| (signal.name().to_owned(), weights.get(*signal)))
        .collect()
}

impl Defaults {
    /// The id of a blocklist that comes from the file. It stays the same
    /// when the first save copies the list into the database.
    fn blocklist_id(zone: &str) -> String {
        format!("file-{zone}")
    }

    fn blocklists(&self) -> Vec<BlocklistInfo> {
        let mut seen: Vec<&str> = Vec::new();
        let mut lists = Vec::new();
        for (zone, action) in &self.blocklists {
            if seen.contains(&zone.as_str()) {
                continue;
            }
            seen.push(zone);
            lists.push(BlocklistInfo {
                id: Self::blocklist_id(zone),
                name: zone.clone(),
                kind: ListKind::Ip,
                preset: None,
                zone: zone.clone(),
                dqs_key: None,
                enabled: true,
                ipv6: true,
                action: *action,
                weight: self.scoring.weights.get(Signal::DnsblListed),
                codes: Vec::new(),
                created_at: 0,
                health: None,
            });
        }
        lists
    }
}

impl Mail {
    /// Sets what the configuration file says about the inbound filter.
    pub fn with_antispam_defaults(mut self, defaults: Defaults) -> Self {
        self.antispam = Arc::new(defaults);
        self
    }

    fn antispam_changed(&self) {
        self.bus.publish(ANTISPAM_CHANNEL);
    }

    /// Makes the database the source of the configuration, starting from
    /// the file's values. Every change calls this first.
    async fn save_antispam_defaults(&self) -> crate::Result<()> {
        if self.store.antispam_settings().await?.saved {
            return Ok(());
        }
        let defaults = &self.antispam;
        let now = unix_now();
        let seed = AntispamSeed {
            settings: AntispamSettingsUpdate {
                enabled: defaults.enabled,
                junk_threshold: defaults.scoring.junk_threshold,
                reject_threshold: defaults.scoring.reject_threshold,
                weights: weight_rows(&defaults.scoring.weights),
                now,
            },
            blocklists: defaults
                .blocklists()
                .into_iter()
                .map(|mut list| {
                    list.created_at = now;
                    list.record()
                })
                .collect(),
        };
        if self.store.seed_antispam(seed).await? {
            tracing::info!(
                "antispam settings now live in the database; [antispam] in the \
                 configuration file no longer applies"
            );
        }
        Ok(())
    }

    pub async fn antispam_settings(&self) -> crate::Result<Settings> {
        let record = self.store.antispam_settings().await?;
        Ok(if record.saved {
            Settings {
                enabled: record.enabled,
                scoring: scoring_of(&record),
                saved: true,
            }
        } else {
            Settings {
                enabled: self.antispam.enabled,
                scoring: self.antispam.scoring.clone(),
                saved: false,
            }
        })
    }

    pub async fn update_antispam_settings(
        &self,
        update: SettingsUpdate,
    ) -> AntispamResult<Settings> {
        let mut settings = self.antispam_settings().await?;
        let mut errors = Errors::default();
        if let Some(enabled) = update.enabled {
            settings.enabled = enabled;
        }
        let scoring = &mut settings.scoring;
        let in_range = |value: f64| value.is_finite() && value > 0.0 && value <= MAX_THRESHOLD;
        if let Some(junk) = update.junk_threshold {
            if !in_range(junk) {
                errors.push("junkThreshold", "threshold.range");
            }
            scoring.junk_threshold = junk;
        }
        if let Some(reject) = update.reject_threshold {
            if !in_range(reject) {
                errors.push("rejectThreshold", "threshold.range");
            }
            scoring.reject_threshold = reject;
        }
        if errors.0.is_empty() && scoring.junk_threshold > scoring.reject_threshold {
            errors.push("rejectThreshold", "threshold.order");
        }
        for (name, weight) in &update.weights {
            let field = format!("weights.{name}");
            let Some(signal) = Signal::parse(name) else {
                errors.push(field, "signal.unknown");
                continue;
            };
            let weight = weight.unwrap_or_else(|| signal.default_weight());
            check_weight(weight, &field, &mut errors);
            scoring.weights.set(signal, weight);
        }
        errors.finish()?;

        self.save_antispam_defaults().await?;
        self.store
            .update_antispam_settings(AntispamSettingsUpdate {
                enabled: settings.enabled,
                junk_threshold: settings.scoring.junk_threshold,
                reject_threshold: settings.scoring.reject_threshold,
                weights: weight_rows(&settings.scoring.weights),
                now: unix_now(),
            })
            .await?;
        self.antispam_changed();
        settings.saved = true;
        Ok(settings)
    }

    /// Every blocklist, oldest first: the database's once something was
    /// saved, else the file's.
    pub async fn antispam_blocklists(&self) -> crate::Result<Vec<BlocklistInfo>> {
        if !self.store.antispam_settings().await?.saved {
            return Ok(self.antispam.blocklists());
        }
        let records = self.store.antispam_blocklists().await?;
        Ok(records
            .into_iter()
            .filter_map(|record| {
                let id = record.id.clone();
                let list = BlocklistInfo::from_record(record);
                if list.is_none() {
                    tracing::warn!(%id, "skipping a blocklist this version cannot read");
                }
                list
            })
            .collect())
    }

    pub async fn antispam_blocklist(&self, id: &str) -> crate::Result<Option<BlocklistInfo>> {
        let lists = self.antispam_blocklists().await?;
        Ok(lists.into_iter().find(|list| list.id == id))
    }

    pub async fn add_antispam_blocklist(&self, new: NewBlocklist) -> AntispamResult<BlocklistInfo> {
        let mut errors = Errors::default();
        let preset = match new.preset.as_deref().map(str::trim) {
            Some(id) => {
                let preset = policy::preset(id);
                if preset.is_none() {
                    errors.push("preset", "preset.unknown");
                }
                preset
            }
            None => None,
        };
        let name = match (&new.name, preset) {
            (Some(name), _) => check_name(name, &mut errors),
            (None, Some(preset)) => preset.name.to_owned(),
            (None, None) => check_name("", &mut errors),
        };
        let zone = match (&new.zone, preset) {
            (Some(zone), _) => check_zone(zone, &mut errors),
            (None, Some(preset)) => preset.zone.to_owned(),
            (None, None) => check_zone("", &mut errors),
        };
        let kind = match (new.kind, preset) {
            // A preset is of one kind; asking for the other is a mistake.
            (Some(kind), Some(preset)) if kind != preset.kind => {
                errors.push("kind", "value.invalid");
                kind
            }
            (Some(kind), _) => kind,
            (None, Some(preset)) => preset.kind,
            (None, None) => ListKind::Ip,
        };
        let weight = new
            .weight
            .or(preset.map(|preset| preset.weight))
            .unwrap_or(DEFAULT_BLOCKLIST_WEIGHT);
        check_weight(weight, "weight", &mut errors);
        let codes = match (&new.codes, preset) {
            (Some(codes), _) => check_codes(codes, &mut errors),
            (None, Some(preset)) => preset.code_rules(),
            (None, None) => Vec::new(),
        };
        let dqs_key = check_dqs_key(new.dqs_key.as_deref(), preset, &mut errors);
        errors.finish()?;

        let list = BlocklistInfo {
            id: uuid::Uuid::now_v7().to_string(),
            name,
            kind,
            preset: preset.map(|preset| preset.id.to_owned()),
            zone,
            dqs_key,
            enabled: new.enabled.unwrap_or(false),
            ipv6: kind == ListKind::Ip
                && new
                    .ipv6
                    .or(preset.map(|preset| preset.ipv6))
                    .unwrap_or(false),
            action: new
                .action
                .or(preset.map(|preset| preset.action))
                .unwrap_or(ListAction::Reject),
            weight,
            codes,
            created_at: unix_now(),
            health: None,
        };
        self.save_antispam_defaults().await?;
        self.store.add_antispam_blocklist(list.record()).await?;
        self.antispam_changed();
        Ok(list)
    }

    pub async fn update_antispam_blocklist(
        &self,
        id: &str,
        update: BlocklistUpdate,
    ) -> AntispamResult<BlocklistInfo> {
        // First, so a blocklist from the file exists in the database
        // under the id the caller holds.
        self.save_antispam_defaults().await?;
        let mut list = self
            .antispam_blocklist(id)
            .await?
            .ok_or(AntispamError::NotFound)?;
        let asked = list.query_zone();
        let mut errors = Errors::default();
        if let Some(name) = &update.name {
            list.name = check_name(name, &mut errors);
        }
        if let Some(zone) = &update.zone {
            list.zone = check_zone(zone, &mut errors);
        }
        if let Some(key) = &update.dqs_key {
            list.dqs_key = check_dqs_key(key.as_deref(), list.preset(), &mut errors);
        }
        if let Some(enabled) = update.enabled {
            list.enabled = enabled;
        }
        if let Some(ipv6) = update.ipv6 {
            list.ipv6 = ipv6 && list.kind == ListKind::Ip;
        }
        if let Some(action) = update.action {
            list.action = action;
        }
        if let Some(weight) = update.weight {
            check_weight(weight, "weight", &mut errors);
            list.weight = weight;
        }
        if let Some(codes) = &update.codes {
            list.codes = check_codes(codes, &mut errors);
        }
        errors.finish()?;
        // A test of another zone says nothing about this one.
        if list.query_zone() != asked {
            list.health = None;
        }
        self.store.update_antispam_blocklist(list.record()).await?;
        self.antispam_changed();
        Ok(list)
    }

    pub async fn delete_antispam_blocklist(&self, id: &str) -> AntispamResult<()> {
        self.save_antispam_defaults().await?;
        self.store.delete_antispam_blocklist(id).await?;
        self.antispam_changed();
        Ok(())
    }

    /// Keeps the result of a blocklist's test as its health and returns
    /// the blocklist with it; `None` if the blocklist is gone. For a
    /// blocklist that still comes from the file the health is returned but
    /// not kept: a test is not a change of configuration.
    pub async fn record_antispam_test(
        &self,
        id: &str,
        health: Health,
        answer: Option<Ipv4Addr>,
    ) -> crate::Result<Option<BlocklistInfo>> {
        let Some(mut list) = self.antispam_blocklist(id).await? else {
            return Ok(None);
        };
        let health = AntispamHealthRecord {
            status: health.as_str().to_owned(),
            answer: answer.map(|answer| answer.to_string()),
            source: "test".to_owned(),
            at: unix_now(),
        };
        self.store
            .set_antispam_blocklist_health(id, health.clone())
            .await?;
        list.health = Some(BlocklistHealth {
            status: health.status,
            answer: health.answer,
            source: health.source,
            at: health.at,
        });
        Ok(Some(list))
    }

    /// Every allowed and blocked sender, newest first.
    pub async fn antispam_senders(&self) -> crate::Result<Vec<SenderInfo>> {
        let records = self.store.antispam_senders().await?;
        Ok(records
            .into_iter()
            .filter_map(SenderInfo::from_record)
            .collect())
    }

    pub async fn add_antispam_sender(&self, new: NewSender) -> AntispamResult<SenderInfo> {
        let mut errors = Errors::default();
        let value = new.value.trim();
        let matcher = if value.is_empty() {
            errors.push("value", "value.required");
            None
        } else {
            let (matcher, code) = match new.kind {
                SenderKind::Address => (
                    normalize_mail_address(value).map(Matcher::Address),
                    "address.invalid",
                ),
                SenderKind::Domain => (
                    normalize_domain(value).map(Matcher::Domain),
                    "domain.invalid",
                ),
                SenderKind::Ip => (Cidr::parse(value).map(Matcher::Net), "cidr.invalid"),
            };
            if matcher.is_none() {
                errors.push("value", code);
            }
            matcher
        };
        let action = match (new.allow, new.action) {
            (true, None) => Action::Accept,
            (false, None) => Action::Reject,
            (false, Some(action @ (Action::Reject | Action::Junk))) => action,
            _ => {
                errors.push("action", "value.invalid");
                Action::Reject
            }
        };
        let note = new.note.as_deref().unwrap_or("").trim().to_owned();
        if note.chars().count() > MAX_NOTE_CHARS || note.chars().any(char::is_control) {
            errors.push("note", "value.invalid");
        }
        errors.finish()?;
        let Some(matcher) = matcher else {
            return Err(invalid("value", "value.invalid"));
        };

        if self.store.antispam_senders().await?.len() >= MAX_SENDERS {
            return Err(AntispamError::Conflict("sender.limit"));
        }
        let sender = SenderInfo {
            id: uuid::Uuid::now_v7().to_string(),
            matcher,
            action,
            note,
            created_at: unix_now(),
        };
        self.save_antispam_defaults().await?;
        self.store
            .add_antispam_sender(AntispamSenderRecord {
                id: sender.id.clone(),
                list: if new.allow { "allow" } else { "block" }.to_owned(),
                kind: sender.matcher.kind().to_owned(),
                value: sender.matcher.value(),
                action: match action {
                    Action::Accept => None,
                    action => Some(action.as_str().to_owned()),
                },
                note: sender.note.clone(),
                created_at: sender.created_at,
            })
            .await?;
        self.antispam_changed();
        Ok(sender)
    }

    pub async fn delete_antispam_sender(&self, id: &str) -> AntispamResult<()> {
        self.store.delete_antispam_sender(id).await?;
        self.antispam_changed();
        Ok(())
    }

    /// The whole configuration as the filter takes it, with the revision
    /// it was read at.
    pub async fn antispam_policy(&self) -> crate::Result<(Policy, i64)> {
        // The revision first: a change that lands in between gives a
        // policy newer than its number, and the next poll reloads again.
        let revision = self.store.antispam_revision().await?;
        let settings = self.antispam_settings().await?;
        let blocklists = self.antispam_blocklists().await?;
        let senders = self.antispam_senders().await?;
        let policy = Policy {
            enabled: settings.enabled,
            scoring: settings.scoring,
            blocklists: blocklists.iter().map(BlocklistInfo::engine).collect(),
            senders: senders
                .into_iter()
                .map(|sender| SenderRule {
                    matcher: sender.matcher,
                    action: sender.action,
                })
                .collect(),
        };
        Ok((policy, revision))
    }

    /// Loads the configuration into `filter` and returns its revision.
    pub async fn load_antispam(&self, filter: &Filter) -> crate::Result<i64> {
        let (policy, revision) = self.antispam_policy().await?;
        filter.set_policy(policy);
        Ok(revision)
    }

    /// Writes down the blocklists `filter` saw refusing its queries.
    async fn record_antispam_refusals(&self, filter: &Filter) {
        for (id, refusal) in filter.take_refusals() {
            let at = refusal
                .at
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs() as i64);
            let health = AntispamHealthRecord {
                status: Health::Refused.as_str().to_owned(),
                answer: Some(refusal.answer.to_string()),
                source: "traffic".to_owned(),
                at,
            };
            if let Err(error) = self.store.set_antispam_blocklist_health(&id, health).await {
                tracing::warn!(%error, blocklist = %id, "could not record blocklist health");
            }
        }
    }

    /// Keeps `filter` in step with the database, forever: at once when
    /// this node changes the configuration, and within `poll` when another
    /// node does. `loaded` is the revision the filter already has. A
    /// database that cannot be read leaves the filter as it is.
    pub async fn sync_antispam(self, filter: Arc<Filter>, loaded: i64, poll: Duration) {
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
                Ok(_) => match self.load_antispam(&filter).await {
                    Ok(revision) => {
                        loaded = Some(revision);
                        let policy = filter.policy();
                        tracing::info!(
                            revision,
                            enabled = policy.enabled,
                            blocklists = policy.blocklists.iter().filter(|l| l.enabled).count(),
                            senders = policy.senders.len(),
                            "antispam settings reloaded"
                        );
                    }
                    Err(error) => tracing::warn!(%error, "could not reload antispam settings"),
                },
                Err(error) => tracing::warn!(%error, "could not check antispam settings"),
            }
            self.record_antispam_refusals(&filter).await;
        }
    }
}
