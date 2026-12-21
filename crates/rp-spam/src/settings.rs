//! The engine's settings: one JSON document the administrator edits from
//! the console, stored in `spam_engine_settings` and reloaded on every node
//! without a restart (docs/spam-engine.md 9, 10).
//!
//! Every field has a default, so a document saved by an older version, or
//! an empty one, reads as a complete configuration. [`Settings::validate`]
//! returns every invalid field at once, named as the request names it.

use crate::catalog::{self, ANALYZERS, Category};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// How the native engine and Rspamd share the work (docs/spam-engine.md 7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Native,
    Rspamd,
    Hybrid,
    Shadow,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Native => "native",
            Mode::Rspamd => "rspamd",
            Mode::Hybrid => "hybrid",
            Mode::Shadow => "shadow",
        }
    }

    /// Whether Rspamd is contacted at all.
    pub fn uses_rspamd(self) -> bool {
        self != Mode::Native
    }
}

/// Which engine decides delivery in shadow mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Primary {
    #[default]
    Native,
    Rspamd,
}

/// What happens to a message when Rspamd cannot give an answer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FailurePolicy {
    /// Use the native engine's content score.
    #[default]
    Native,
    /// No content score at all.
    Accept,
    /// 451 at DATA: the sender tries again later.
    Tempfail,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Headers {
    pub status: bool,
    pub score: bool,
    pub flag: bool,
    pub report: bool,
    /// Remove incoming `X-Spam-*` and `X-Rspamd-*` fields.
    pub strip_incoming: bool,
}

impl Default for Headers {
    fn default() -> Self {
        Self {
            status: true,
            score: true,
            flag: true,
            report: false,
            strip_incoming: true,
        }
    }
}

/// Resource bounds (docs/spam-engine.md 4).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Limits {
    pub max_message_bytes: usize,
    pub max_mime_parts: usize,
    pub max_mime_depth: usize,
    pub max_urls: usize,
    pub max_text_bytes: usize,
    pub max_html_bytes: usize,
    pub max_attachments: usize,
    pub analyzer_timeout_ms: u64,
    pub total_timeout_ms: u64,
    /// Messages analyzed on the blocking pool at once.
    pub max_concurrent: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_message_bytes: 2 * 1024 * 1024,
            max_mime_parts: 200,
            max_mime_depth: 12,
            max_urls: 200,
            max_text_bytes: 512 * 1024,
            max_html_bytes: 1024 * 1024,
            max_attachments: 50,
            analyzer_timeout_ms: 3_000,
            total_timeout_ms: 8_000,
            max_concurrent: 8,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct AnalyzerSettings {
    pub enabled: bool,
    /// Multiplies the weight of every rule of the analyzer.
    pub multiplier: f64,
    /// Computed and traced, but not counted.
    pub observe: bool,
}

impl Default for AnalyzerSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            multiplier: 1.0,
            observe: false,
        }
    }
}

/// A rule's saved difference from the catalog.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleOverride {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weight: Option<f64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Cap {
    pub max_positive: f64,
    pub max_negative: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Brand {
    pub name: String,
    /// The registrable domains that belong to the brand.
    pub domains: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Phishing {
    /// Registrable domains nobody else may imitate.
    pub protected_domains: Vec<String>,
    pub brands: Vec<Brand>,
    /// Protect every domain this server hosts as well.
    pub include_local_domains: bool,
    /// Free mail providers, for the Reply-To and display name rules.
    pub free_mail_domains: Vec<String>,
}

impl Default for Phishing {
    fn default() -> Self {
        Self {
            protected_domains: Vec::new(),
            brands: crate::lexicon::default_brands(),
            include_local_domains: true,
            free_mail_domains: crate::lexicon::FREE_MAIL
                .iter()
                .map(|d| (*d).to_owned())
                .collect(),
        }
    }
}

/// A DNS list of domains or addresses found in links (`dbl.spamhaus.org`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UrlList {
    pub zone: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Ask about IP addresses of links too (for lists that list addresses).
    #[serde(default)]
    pub ips: bool,
}

/// What a link on a downloaded list does to a message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FeedAction {
    /// Junk at least, whatever the score (`URL_FEED_JUNK`).
    #[default]
    Junk,
    /// Only the rule's weight (`URL_FEED`).
    Score,
}

/// A list of dangerous host names the server downloads over HTTPS and
/// matches links against (crate::url_feeds).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UrlFeed {
    /// Shown in traces and logs.
    pub name: String,
    /// `https://` only: an entry injected on the way would send someone's
    /// mail to Junk.
    pub url: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub action: FeedAction,
    /// How often it is downloaded again.
    #[serde(default = "default_refresh_minutes")]
    pub refresh_minutes: u32,
}

fn default_refresh_minutes() -> u32 {
    60
}

/// The feed every installation starts with: CERT Polska's list of
/// phishing and scam domains, curated by a national CERT.
pub const CERT_POLSKA_FEED: &str = "https://hole.cert.pl/domains/v2/domains.txt";

/// The most feeds the settings may name.
pub const MAX_FEEDS: usize = 10;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Urls {
    pub dnsbl: Vec<UrlList>,
    /// Downloaded lists of dangerous host names.
    pub feeds: Vec<UrlFeed>,
    /// Registrable domains whose links always count against a message.
    pub blocklist: Vec<String>,
    /// Registrable domains whose links never count against it.
    pub allowlist: Vec<String>,
    pub shorteners: Vec<String>,
    /// DNS questions per message, over all lists.
    pub max_lookups: usize,
    pub cache_size: usize,
    pub cache_ttl_seconds: u64,
}

impl Default for Urls {
    fn default() -> Self {
        Self {
            dnsbl: Vec::new(),
            feeds: vec![UrlFeed {
                name: "CERT Polska".into(),
                url: CERT_POLSKA_FEED.into(),
                enabled: true,
                action: FeedAction::Junk,
                refresh_minutes: default_refresh_minutes(),
            }],
            blocklist: Vec::new(),
            allowlist: Vec::new(),
            shorteners: crate::lexicon::SHORTENERS
                .iter()
                .map(|d| (*d).to_owned())
                .collect(),
            max_lookups: 20,
            cache_size: 10_000,
            cache_ttl_seconds: 3_600,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct BayesScopes {
    pub user: bool,
    pub domain: bool,
    pub global: bool,
}

impl Default for BayesScopes {
    fn default() -> Self {
        Self {
            user: true,
            domain: true,
            global: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Bayes {
    pub min_spam: u64,
    pub min_ham: u64,
    pub scopes: BayesScopes,
    /// Let user feedback train the global scope too (docs/spam-engine.md
    /// rule 7). Off: only administrators train it.
    pub global_from_feedback: bool,
    pub spam_threshold: f64,
    pub ham_threshold: f64,
    pub max_tokens: usize,
    pub token_ttl_days: u64,
    pub daily_user_limit: u64,
}

impl Default for Bayes {
    fn default() -> Self {
        Self {
            min_spam: 200,
            min_ham: 200,
            scopes: BayesScopes::default(),
            global_from_feedback: false,
            spam_threshold: 0.9,
            ham_threshold: 0.1,
            max_tokens: 1000,
            token_ttl_days: 180,
            daily_user_limit: 500,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Ml {
    /// log2 of the number of hashed features.
    pub dimension_bits: u8,
    pub min_samples: u64,
    pub learn_from_feedback: bool,
    /// Train a new version this often when there are new samples; 0: only
    /// on request.
    pub retrain_hours: u64,
    /// Corpus samples kept per class, newest first.
    pub max_corpus: u64,
    /// Days a corpus sample is kept after it was labelled.
    pub corpus_days: u64,
    pub spam_threshold: f64,
    pub ham_threshold: f64,
    pub epochs: u32,
    pub learning_rate: f64,
    pub l2: f64,
}

impl Default for Ml {
    fn default() -> Self {
        Self {
            dimension_bits: 18,
            min_samples: 500,
            learn_from_feedback: false,
            retrain_hours: 24,
            max_corpus: 20_000,
            corpus_days: 365,
            spam_threshold: 0.9,
            ham_threshold: 0.1,
            epochs: 8,
            learning_rate: 0.05,
            l2: 1e-6,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Campaign {
    /// Largest Hamming distance between two fingerprints of one campaign.
    pub max_distance: u32,
    pub ttl_days: u64,
    /// Reports needed before a campaign's reputation counts.
    pub min_reports: u64,
    /// Count other organizations' reports too (docs/spam-engine.md rule 7).
    pub share_reports: bool,
    /// Distinct unauthenticated senders within a day for `CAMPAIGN_BURST`.
    pub burst_senders: u64,
}

impl Default for Campaign {
    fn default() -> Self {
        Self {
            max_distance: 3,
            ttl_days: 30,
            min_reports: 3,
            share_reports: false,
            burst_senders: 20,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Reputation {
    pub half_life_days: f64,
    /// Messages a sender needs before its history counts.
    pub min_messages: f64,
    /// Share of spam reports among its messages from which a sender is bad.
    pub bad_ratio: f64,
    /// Messages without reports from which a sender is good.
    pub good_messages: f64,
    pub use_contacts: bool,
    pub use_correspondents: bool,
    /// Today's messages over the daily average from which `REP_SPIKE`
    /// fires.
    pub spike_factor: f64,
}

impl Default for Reputation {
    fn default() -> Self {
        Self {
            half_life_days: 30.0,
            min_messages: 5.0,
            bad_ratio: 0.3,
            good_messages: 20.0,
            use_contacts: true,
            use_correspondents: true,
            spike_factor: 10.0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Breaker {
    pub failures: u32,
    pub open_seconds: u64,
}

impl Default for Breaker {
    fn default() -> Self {
        Self {
            failures: 5,
            open_seconds: 30,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Rspamd {
    /// The normal worker, e.g. `http://127.0.0.1:11333`.
    pub url: String,
    /// The controller, for learning, e.g. `http://127.0.0.1:11334`.
    pub controller_url: String,
    /// Sent as the `Password` header. Never shown back by the API.
    pub password: String,
    pub timeout_ms: u64,
    pub failure_policy: FailurePolicy,
    pub breaker: Breaker,
    /// Multiplies Rspamd's scores (hybrid) or its total (rspamd mode).
    pub weight: f64,
    /// Rspamd symbols dropped in hybrid mode because a native analyzer
    /// covers them.
    pub suppress: Vec<String>,
    /// Pass explicit user feedback to Rspamd's learning endpoints.
    pub learn: bool,
    /// Accept certificates that do not verify (a self-signed local Rspamd).
    pub insecure_tls: bool,
}

impl Default for Rspamd {
    fn default() -> Self {
        Self {
            url: "http://127.0.0.1:11333".into(),
            controller_url: "http://127.0.0.1:11334".into(),
            password: String::new(),
            timeout_ms: 5_000,
            failure_policy: FailurePolicy::Native,
            breaker: Breaker::default(),
            weight: 1.0,
            suppress: DEFAULT_SUPPRESS.iter().map(|s| (*s).to_owned()).collect(),
            learn: false,
            insecure_tls: false,
        }
    }
}

impl Rspamd {
    /// Whether `other` sends to the same worker and controller.
    pub fn same_hosts(&self, other: &Rspamd) -> bool {
        self.url == other.url && self.controller_url == other.controller_url
    }
}

/// Rspamd symbols that duplicate native checks: authentication, DNS
/// blocklists and Bayes. A trailing `*` matches a prefix.
pub const DEFAULT_SUPPRESS: &[&str] = &[
    "R_SPF_*",
    "R_DKIM_*",
    "DMARC_*",
    "ARC_*",
    "RBL_*",
    "RECEIVED_SPAMHAUS_*",
    "RCVD_IN_DNSWL_*",
    "BAYES_*",
];

/// The whole document.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    pub mode: Mode,
    pub primary: Primary,
    /// Compute and record everything; let nothing new change delivery.
    pub observe: bool,
    /// Let content scores refuse messages (docs/spam-engine.md rule 1).
    pub content_reject: bool,
    /// From this total a message is quarantined instead of junked; `None`:
    /// no quarantine.
    pub quarantine_threshold: Option<f64>,
    /// How long quarantined messages are kept.
    pub quarantine_days: u64,
    pub headers: Headers,
    pub limits: Limits,
    pub analyzers: BTreeMap<String, AnalyzerSettings>,
    pub rules: BTreeMap<String, RuleOverride>,
    pub categories: BTreeMap<Category, Cap>,
    pub phishing: Phishing,
    pub urls: Urls,
    pub bayes: Bayes,
    pub ml: Ml,
    pub campaign: Campaign,
    pub reputation: Reputation,
    pub rspamd: Rspamd,
    /// Local models (docs/classify.md).
    pub classify: crate::classify::ClassifySettings,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: Mode::Native,
            primary: Primary::Native,
            observe: false,
            content_reject: false,
            quarantine_threshold: None,
            quarantine_days: 30,
            headers: Headers::default(),
            limits: Limits::default(),
            analyzers: BTreeMap::new(),
            rules: BTreeMap::new(),
            categories: BTreeMap::new(),
            phishing: Phishing::default(),
            urls: Urls::default(),
            bayes: Bayes::default(),
            ml: Ml::default(),
            campaign: Campaign::default(),
            reputation: Reputation::default(),
            rspamd: Rspamd::default(),
            classify: crate::classify::ClassifySettings::default(),
        }
    }
}

fn yes() -> bool {
    true
}

/// One invalid field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FieldError {
    pub field: String,
    pub code: &'static str,
}

pub const MAX_WEIGHT: f64 = 100.0;
pub const MAX_LIST: usize = 5_000;

impl Settings {
    /// An analyzer's settings; analyzers not saved are on with
    /// multiplier 1, except Rspamd, which the mode switches, and the local
    /// model, off and in observation until switched on (docs/classify.md).
    pub fn analyzer(&self, name: &str) -> AnalyzerSettings {
        self.analyzers.get(name).cloned().unwrap_or_else(|| {
            if name == catalog::LLM {
                AnalyzerSettings {
                    enabled: false,
                    observe: true,
                    ..AnalyzerSettings::default()
                }
            } else {
                AnalyzerSettings::default()
            }
        })
    }

    /// Whether the analyzer runs at all.
    pub fn analyzer_enabled(&self, name: &str) -> bool {
        if name == catalog::RSPAMD {
            return self.mode.uses_rspamd();
        }
        self.analyzer(name).enabled
    }

    /// The weight a rule scores with, and whether it is on. Rules not in
    /// the catalog (Rspamd symbols) weigh `rspamd.weight`.
    pub fn rule(&self, id: &str) -> (bool, f64) {
        let saved = self.rules.get(id);
        let default = match catalog::rule_def(id) {
            Some(rule) => rule.weight,
            None if catalog::is_rspamd_symbol(id) => self.rspamd.weight,
            None => 0.0,
        };
        let enabled = saved.and_then(|r| r.enabled).unwrap_or(true);
        let weight = saved.and_then(|r| r.weight).unwrap_or(default);
        (enabled, weight)
    }

    pub fn cap(&self, category: Category) -> Cap {
        self.categories.get(&category).copied().unwrap_or_else(|| {
            let (max_positive, max_negative) = category.default_caps();
            Cap {
                max_positive,
                max_negative,
            }
        })
    }

    /// Forgets every saved weight; keeps rules switched off.
    pub fn reset_weights(&mut self) {
        for rule in self.rules.values_mut() {
            rule.weight = None;
        }
        self.rules.retain(|_, rule| rule.enabled.is_some());
        for analyzer in self.analyzers.values_mut() {
            analyzer.multiplier = 1.0;
        }
        self.categories.clear();
    }

    /// The document as stored and exported, without the Rspamd password
    /// when `redact`.
    pub fn to_json(&self, redact: bool) -> serde_json::Value {
        let mut copy = self.clone();
        if redact && !copy.rspamd.password.is_empty() {
            copy.rspamd.password = REDACTED.to_owned();
        }
        serde_json::to_value(copy).unwrap_or(serde_json::Value::Null)
    }

    /// Reads a stored or submitted document. A redacted password keeps
    /// `previous`'s.
    pub fn from_json(
        value: serde_json::Value,
        previous: Option<&Settings>,
    ) -> Result<Settings, Vec<FieldError>> {
        let mut settings: Settings = serde_path_to_error_free(value)?;
        if settings.rspamd.password == REDACTED {
            settings.rspamd.password = previous
                .map(|p| p.rspamd.password.clone())
                .unwrap_or_default();
            // A saved password goes only where it was saved for: a new
            // host needs it typed again.
            if let Some(previous) = previous
                && !previous.rspamd.password.is_empty()
                && !previous.rspamd.same_hosts(&settings.rspamd)
            {
                return Err(vec![FieldError {
                    field: "rspamd.password".into(),
                    code: "value.required",
                }]);
            }
        }
        let errors = settings.validate();
        if errors.is_empty() {
            Ok(settings)
        } else {
            Err(errors)
        }
    }

    pub fn validate(&self) -> Vec<FieldError> {
        let mut errors = Vec::new();
        let mut bad = |field: String, code: &'static str| errors.push(FieldError { field, code });
        let finite = |v: f64| v.is_finite();
        if let Some(q) = self.quarantine_threshold
            && (!finite(q) || !(0.0..=1000.0).contains(&q))
        {
            bad("quarantineThreshold".into(), "threshold.range");
        }
        if !(1..=3650).contains(&self.quarantine_days) {
            bad("quarantineDays".into(), "value.range");
        }
        let l = &self.limits;
        let ranges: [(&str, usize, usize, usize); 8] = [
            (
                "maxMessageBytes",
                l.max_message_bytes,
                16 * 1024,
                64 * 1024 * 1024,
            ),
            ("maxMimeParts", l.max_mime_parts, 1, 10_000),
            ("maxMimeDepth", l.max_mime_depth, 1, 100),
            ("maxUrls", l.max_urls, 1, 10_000),
            ("maxTextBytes", l.max_text_bytes, 1024, 16 * 1024 * 1024),
            ("maxHtmlBytes", l.max_html_bytes, 1024, 16 * 1024 * 1024),
            ("maxAttachments", l.max_attachments, 1, 1_000),
            ("maxConcurrent", l.max_concurrent, 1, 1_024),
        ];
        for (name, value, low, high) in ranges {
            if !(low..=high).contains(&value) {
                bad(format!("limits.{name}"), "value.range");
            }
        }
        if !(10..=120_000).contains(&l.analyzer_timeout_ms) {
            bad("limits.analyzerTimeoutMs".into(), "value.range");
        }
        if !(10..=300_000).contains(&l.total_timeout_ms) {
            bad("limits.totalTimeoutMs".into(), "value.range");
        }
        for (name, analyzer) in &self.analyzers {
            if !ANALYZERS.contains(&name.as_str()) {
                bad(format!("analyzers.{name}"), "analyzer.unknown");
            }
            if !finite(analyzer.multiplier) || !(0.0..=10.0).contains(&analyzer.multiplier) {
                bad(format!("analyzers.{name}.multiplier"), "value.range");
            }
        }
        for (id, rule) in &self.rules {
            if catalog::rule_def(id).is_none() && !catalog::is_rspamd_symbol(id) {
                bad(format!("rules.{id}"), "rule.unknown");
            }
            if let Some(weight) = rule.weight
                && (!finite(weight) || weight.abs() > MAX_WEIGHT)
            {
                bad(format!("rules.{id}.weight"), "weight.range");
            }
        }
        for (category, cap) in &self.categories {
            let name = category.as_str();
            if !finite(cap.max_positive) || !(0.0..=MAX_WEIGHT).contains(&cap.max_positive) {
                bad(format!("categories.{name}.maxPositive"), "value.range");
            }
            if !finite(cap.max_negative) || !(-MAX_WEIGHT..=0.0).contains(&cap.max_negative) {
                bad(format!("categories.{name}.maxNegative"), "value.range");
            }
        }
        let domains = |list: &[String], field: &str, bad: &mut dyn FnMut(String, &'static str)| {
            if list.len() > MAX_LIST {
                bad(field.to_owned(), "list.too_long");
            }
            for (i, domain) in list.iter().enumerate() {
                if crate::url::normalize_domain(domain).is_none() {
                    bad(format!("{field}[{i}]"), "domain.invalid");
                }
            }
        };
        domains(
            &self.phishing.protected_domains,
            "phishing.protectedDomains",
            &mut bad,
        );
        domains(
            &self.phishing.free_mail_domains,
            "phishing.freeMailDomains",
            &mut bad,
        );
        for (i, brand) in self.phishing.brands.iter().enumerate() {
            let name = brand.name.trim();
            if name.chars().count() < 3 || name.chars().count() > 64 {
                bad(format!("phishing.brands[{i}].name"), "value.invalid");
            }
            domains(
                &brand.domains,
                &format!("phishing.brands[{i}].domains"),
                &mut bad,
            );
        }
        if self.phishing.brands.len() > 500 {
            bad("phishing.brands".into(), "list.too_long");
        }
        domains(&self.urls.blocklist, "urls.blocklist", &mut bad);
        domains(&self.urls.allowlist, "urls.allowlist", &mut bad);
        domains(&self.urls.shorteners, "urls.shorteners", &mut bad);
        for (i, list) in self.urls.dnsbl.iter().enumerate() {
            if !rp_antispam::dnsbl::valid_zone(&list.zone) {
                bad(format!("urls.dnsbl[{i}].zone"), "zone.invalid");
            }
        }
        if self.urls.dnsbl.len() > 20 {
            bad("urls.dnsbl".into(), "list.too_long");
        }
        if self.urls.feeds.len() > MAX_FEEDS {
            bad("urls.feeds".into(), "list.too_long");
        }
        let mut feed_urls: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (i, feed) in self.urls.feeds.iter().enumerate() {
            let name = feed.name.trim();
            if name.is_empty() || name.chars().count() > 64 {
                bad(format!("urls.feeds[{i}].name"), "value.invalid");
            }
            if !valid_feed_url(&feed.url) {
                bad(format!("urls.feeds[{i}].url"), "feed.url_invalid");
            } else if !feed_urls.insert(canonical_url(&feed.url)) {
                bad(format!("urls.feeds[{i}].url"), "feed.duplicate");
            }
            if !(15..=1440).contains(&feed.refresh_minutes) {
                bad(format!("urls.feeds[{i}].refreshMinutes"), "value.range");
            }
        }
        if self.urls.max_lookups > 200 {
            bad("urls.maxLookups".into(), "value.range");
        }
        if !(1..=1_000_000).contains(&self.urls.cache_size) {
            bad("urls.cacheSize".into(), "value.range");
        }
        if !(1..=7 * 86_400).contains(&self.urls.cache_ttl_seconds) {
            bad("urls.cacheTtlSeconds".into(), "value.range");
        }
        let b = &self.bayes;
        let probability = |v: f64| finite(v) && (0.0..=1.0).contains(&v);
        if !probability(b.spam_threshold) || b.spam_threshold <= 0.5 {
            bad("bayes.spamThreshold".into(), "value.range");
        }
        if !probability(b.ham_threshold) || b.ham_threshold >= 0.5 {
            bad("bayes.hamThreshold".into(), "value.range");
        }
        if !(1..=1_000_000).contains(&b.min_spam) {
            bad("bayes.minSpam".into(), "value.range");
        }
        if !(1..=1_000_000).contains(&b.min_ham) {
            bad("bayes.minHam".into(), "value.range");
        }
        if !(50..=10_000).contains(&b.max_tokens) {
            bad("bayes.maxTokens".into(), "value.range");
        }
        if !(1..=3650).contains(&b.token_ttl_days) {
            bad("bayes.tokenTtlDays".into(), "value.range");
        }
        if !(1..=1_000_000).contains(&b.daily_user_limit) {
            bad("bayes.dailyUserLimit".into(), "value.range");
        }
        let m = &self.ml;
        if !(10..=24).contains(&m.dimension_bits) {
            bad("ml.dimensionBits".into(), "value.range");
        }
        if !(10..=10_000_000).contains(&m.min_samples) {
            bad("ml.minSamples".into(), "value.range");
        }
        if !(100..=1_000_000).contains(&m.max_corpus) {
            bad("ml.maxCorpus".into(), "value.range");
        }
        if !(1..=3650).contains(&m.corpus_days) {
            bad("ml.corpusDays".into(), "value.range");
        }
        if m.retrain_hours > 24 * 365 {
            bad("ml.retrainHours".into(), "value.range");
        }
        if !probability(m.spam_threshold) || m.spam_threshold <= 0.5 {
            bad("ml.spamThreshold".into(), "value.range");
        }
        if !probability(m.ham_threshold) || m.ham_threshold >= 0.5 {
            bad("ml.hamThreshold".into(), "value.range");
        }
        if !(1..=100).contains(&m.epochs) {
            bad("ml.epochs".into(), "value.range");
        }
        if !finite(m.learning_rate) || !(1e-6..=1.0).contains(&m.learning_rate) {
            bad("ml.learningRate".into(), "value.range");
        }
        if !finite(m.l2) || !(0.0..=1.0).contains(&m.l2) {
            bad("ml.l2".into(), "value.range");
        }
        let c = &self.campaign;
        if c.max_distance > 12 {
            bad("campaign.maxDistance".into(), "value.range");
        }
        if !(1..=3650).contains(&c.ttl_days) {
            bad("campaign.ttlDays".into(), "value.range");
        }
        if !(1..=1_000_000).contains(&c.min_reports) {
            bad("campaign.minReports".into(), "value.range");
        }
        if !(2..=1_000_000).contains(&c.burst_senders) {
            bad("campaign.burstSenders".into(), "value.range");
        }
        let r = &self.reputation;
        if !finite(r.half_life_days) || !(0.5..=3650.0).contains(&r.half_life_days) {
            bad("reputation.halfLifeDays".into(), "value.range");
        }
        if !finite(r.min_messages) || !(1.0..=1e6).contains(&r.min_messages) {
            bad("reputation.minMessages".into(), "value.range");
        }
        if !probability(r.bad_ratio) || r.bad_ratio == 0.0 {
            bad("reputation.badRatio".into(), "value.range");
        }
        if !finite(r.good_messages) || !(1.0..=1e6).contains(&r.good_messages) {
            bad("reputation.goodMessages".into(), "value.range");
        }
        if !finite(r.spike_factor) || !(2.0..=1000.0).contains(&r.spike_factor) {
            bad("reputation.spikeFactor".into(), "value.range");
        }
        let s = &self.rspamd;
        if (self.mode.uses_rspamd() || !s.url.is_empty()) && !valid_http_url(&s.url) {
            bad("rspamd.url".into(), "url.invalid");
        }
        if !s.controller_url.is_empty() && !valid_http_url(&s.controller_url) {
            bad("rspamd.controllerUrl".into(), "url.invalid");
        }
        if s.learn && s.controller_url.is_empty() {
            bad("rspamd.controllerUrl".into(), "value.required");
        }
        if s.password.len() > 256 || s.password.chars().any(char::is_control) {
            bad("rspamd.password".into(), "value.invalid");
        }
        if !(100..=120_000).contains(&s.timeout_ms) {
            bad("rspamd.timeoutMs".into(), "value.range");
        }
        if !(1..=1000).contains(&s.breaker.failures) {
            bad("rspamd.breaker.failures".into(), "value.range");
        }
        if !(1..=3600).contains(&s.breaker.open_seconds) {
            bad("rspamd.breaker.openSeconds".into(), "value.range");
        }
        if !finite(s.weight) || !(0.0..=10.0).contains(&s.weight) {
            bad("rspamd.weight".into(), "value.range");
        }
        if s.suppress.len() > 500
            || s.suppress.iter().any(|p| {
                p.is_empty()
                    || p.len() > 128
                    || !p
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '*')
            })
        {
            bad("rspamd.suppress".into(), "value.invalid");
        }
        if self.mode == Mode::Rspamd && self.rspamd.url.is_empty() {
            bad("mode".into(), "rspamd.unset");
        }
        self.classify
            .validate(self.analyzer_enabled(catalog::LLM), &mut errors);
        errors
    }
}

/// What the API shows instead of a saved password.
pub const REDACTED: &str = "********";

/// A URL as the fetcher reads it: `HTTPS://Example.org/x` and
/// `https://example.org/x` are one list.
fn canonical_url(text: &str) -> String {
    url::Url::parse(text).map_or_else(|_| text.to_owned(), |u| u.to_string())
}

/// An `https://` URL with a host, no user name or password, at most 2048
/// bytes.
fn valid_feed_url(text: &str) -> bool {
    text.len() <= 2048
        && url::Url::parse(text).is_ok_and(|u| {
            u.scheme() == "https"
                && u.host_str().is_some_and(|h| !h.is_empty())
                && u.username().is_empty()
                && u.password().is_none()
        })
}

fn valid_http_url(text: &str) -> bool {
    url::Url::parse(text).is_ok_and(|u| {
        matches!(u.scheme(), "http" | "https")
            && u.host_str().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none()
    })
}

/// Deserializes, turning serde's error into one field error at the path it
/// names (the first segment serde mentions, or the document).
fn serde_path_to_error_free(value: serde_json::Value) -> Result<Settings, Vec<FieldError>> {
    Settings::deserialize(value).map_err(|error| {
        let text = error.to_string();
        let field = text
            .split('`')
            .nth(1)
            .filter(|_| text.starts_with("unknown field"))
            .unwrap_or("")
            .to_owned();
        vec![FieldError {
            field,
            code: if text.starts_with("unknown field") {
                "field.unknown"
            } else {
                "value.invalid"
            },
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_empty_document_is_the_defaults_and_valid() {
        let settings = Settings::from_json(json!({}), None).unwrap();
        assert_eq!(settings, Settings::default());
        assert!(Settings::default().validate().is_empty());
        assert_eq!(settings.mode, Mode::Native);
        assert!(!settings.content_reject);
        assert!(!settings.analyzer_enabled(catalog::RSPAMD));
        assert!(settings.analyzer_enabled(catalog::HEURISTICS));
    }

    #[test]
    fn documents_round_trip_and_hide_the_password() {
        let mut settings = Settings::default();
        settings.rspamd.password = "s3cret".into();
        settings.rules.insert(
            "HTML_ONLY".into(),
            RuleOverride {
                enabled: Some(false),
                weight: Some(2.0),
            },
        );
        let shown = settings.to_json(true);
        assert_eq!(shown["rspamd"]["password"], REDACTED);
        let back = Settings::from_json(shown, Some(&settings)).unwrap();
        assert_eq!(back, settings);
        assert_eq!(back.rule("HTML_ONLY"), (false, 2.0));
        assert_eq!(back.rule("URL_IP"), (true, 1.5));
    }

    #[test]
    fn a_saved_password_is_kept_only_for_the_same_hosts() {
        let mut saved = Settings::default();
        saved.rspamd.password = "s3cret".into();
        let mut shown = saved.to_json(true);
        assert_eq!(
            Settings::from_json(shown.clone(), Some(&saved))
                .unwrap()
                .rspamd
                .password,
            "s3cret"
        );
        shown["rspamd"]["url"] = json!("http://elsewhere.example:11333");
        let errors = Settings::from_json(shown.clone(), Some(&saved)).unwrap_err();
        assert_eq!(errors[0].field, "rspamd.password");
        assert_eq!(errors[0].code, "value.required");
        shown["rspamd"]["password"] = json!("typed again");
        let back = Settings::from_json(shown, Some(&saved)).unwrap();
        assert_eq!(back.rspamd.password, "typed again");
    }

    #[test]
    fn learning_needs_a_controller() {
        let errors = Settings::from_json(
            json!({ "rspamd": { "learn": true, "controllerUrl": "" } }),
            None,
        )
        .unwrap_err();
        assert_eq!(errors[0].field, "rspamd.controllerUrl");
        assert_eq!(errors[0].code, "value.required");
    }

    #[test]
    fn invalid_fields_are_all_named() {
        let value = json!({
            "limits": { "maxUrls": 0 },
            "rules": { "NO_SUCH_RULE": { "weight": 1.0 }, "URL_IP": { "weight": 1000.0 } },
            "analyzers": { "bayes": { "multiplier": -1.0 } },
            "phishing": { "protectedDomains": ["not a domain"] },
            "mode": "rspamd",
            "rspamd": { "url": "ftp://x" }
        });
        let errors = Settings::from_json(value, None).unwrap_err();
        let fields: Vec<&str> = errors.iter().map(|e| e.field.as_str()).collect();
        for expected in [
            "limits.maxUrls",
            "rules.NO_SUCH_RULE",
            "rules.URL_IP.weight",
            "analyzers.bayes.multiplier",
            "phishing.protectedDomains[0]",
            "rspamd.url",
        ] {
            assert!(
                fields.contains(&expected),
                "{expected} missing from {fields:?}"
            );
        }
        let unknown = Settings::from_json(json!({ "bogus": 1 }), None).unwrap_err();
        assert_eq!(unknown[0].code, "field.unknown");
        assert_eq!(unknown[0].field, "bogus");
    }

    #[test]
    fn reset_weights_keeps_switched_off_rules() {
        let mut settings = Settings::default();
        settings.rules.insert(
            "HTML_ONLY".into(),
            RuleOverride {
                enabled: Some(false),
                weight: Some(2.0),
            },
        );
        settings.rules.insert(
            "URL_IP".into(),
            RuleOverride {
                enabled: None,
                weight: Some(2.0),
            },
        );
        settings.categories.insert(
            Category::Url,
            Cap {
                max_positive: 1.0,
                max_negative: 0.0,
            },
        );
        settings.reset_weights();
        assert_eq!(settings.rule("HTML_ONLY"), (false, 0.5));
        assert_eq!(settings.rule("URL_IP"), (true, 1.5));
        assert!(!settings.rules.contains_key("URL_IP"));
        assert_eq!(settings.cap(Category::Url).max_positive, 5.0);
    }
}
