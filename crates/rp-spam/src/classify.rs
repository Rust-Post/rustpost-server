//! Local transformer models (docs/classify.md): a phishing and scam
//! detector that is one more content signal (the `llm` analyzer), and a
//! zero-shot classifier that files delivered mail into categories shown as
//! IMAP keywords (the category worker in `rp-mail`).
//!
//! Rules this module keeps:
//!
//! 1. Nothing is on by default, and nothing needs the models: without
//!    them the analyzer reports itself skipped and the worker waits.
//! 2. A model is in memory only while the settings want it: the phishing
//!    model while the `llm` analyzer is enabled, the zero-shot model while
//!    `classify.enabled`. One no longer wanted is dropped.
//! 3. Models load on the blocking pool, one load at a time, never on the
//!    delivery path. A load publishes its model only if the settings still
//!    want exactly that model (path, file, threads) when it ends; a load
//!    the settings moved past is discarded.
//! 4. A load that failed is not tried again for the same settings until
//!    [`RETRY_LOAD`] has passed, so a missing 600 MB file is not read in a
//!    loop.
//! 5. The analyzer never waits: when `maxConcurrent` inferences already
//!    run it reports itself skipped (busy) for that message.
//! 6. Text sent to a model is bounded (subject and visible body text,
//!    whitespace collapsed, links reduced to their host, at most
//!    `maxTokens` tokens). It leaves the process only from a node without
//!    models to one of the cluster's AI nodes (`remote.rs`).

use crate::catalog;
use crate::engine::{BoxFuture, Failure, Hit, Input, Kind, Output, SpamAnalyzer};
use crate::settings::{FieldError, Settings};
use rp_classify::{LoadOptions, ModelError, TextModel};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a failed load waits before the same settings try again.
pub const RETRY_LOAD: Duration = Duration::from_secs(300);

/// One category: the keyword it sets and the hypothesis the zero-shot
/// model checks the message against.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabelSettings {
    /// As shown; stored lower case, as every keyword (`RP-Finance` is
    /// `rp-finance` in IMAP and JMAP).
    pub keyword: String,
    pub hypothesis_en: String,
    pub hypothesis_es: String,
    /// The entailment probability from which the keyword is set.
    #[serde(default = "default_threshold")]
    pub threshold: f64,
}

fn default_threshold() -> f64 {
    0.8
}

/// Which hypotheses the zero-shot model reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HypothesisLanguage {
    /// English for every message (the model was trained mostly so).
    #[default]
    En,
    /// Spanish for messages detected as Spanish, English otherwise.
    Auto,
}

/// The `classify` section of the engine settings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ClassifySettings {
    /// Categories for delivered mail (the background worker).
    pub enabled: bool,
    /// The directory holding one subdirectory per model, the same on
    /// every node. Absolute.
    pub model_dir: String,
    pub zero_shot_model: String,
    pub phishing_model: String,
    /// `onnx/model_quantized.onnx` rather than `onnx/model.onnx`: about
    /// half the memory, the same answers within 1%.
    pub quantized: bool,
    /// Threads one inference may use.
    pub threads: usize,
    /// Inferences of the `llm` analyzer at once; more messages skip it.
    pub max_concurrent: usize,
    /// Tokens of a message the zero-shot model reads.
    pub max_tokens: usize,
    /// Tokens of a message the phishing model reads (it was trained with
    /// 384).
    pub phishing_max_tokens: usize,
    /// `P(fraud)` from which `LLM_PHISHING` fires, and `P(spam)` from
    /// which `LLM_SPAM` does.
    pub phishing_threshold: f64,
    pub hypothesis_language: HypothesisLanguage,
    pub labels: Vec<LabelSettings>,
    /// Keywords set on one message at most.
    pub max_per_message: usize,
    /// Messages the worker takes at a time.
    pub batch_size: usize,
}

impl Default for ClassifySettings {
    fn default() -> Self {
        Self {
            enabled: false,
            model_dir: "/var/lib/rustpost/models".into(),
            zero_shot_model: "multilingual-zeroshot-small".into(),
            phishing_model: "phishing-scam-detector-base".into(),
            quantized: true,
            threads: 1,
            max_concurrent: 2,
            max_tokens: 256,
            phishing_max_tokens: 256,
            phishing_threshold: 0.9,
            hypothesis_language: HypothesisLanguage::En,
            labels: default_labels(),
            max_per_message: 3,
            batch_size: 20,
        }
    }
}

/// The categories of docs/classify.md 5, tuned on the samples there.
pub fn default_labels() -> Vec<LabelSettings> {
    let label = |keyword: &str, en: &str, es: &str, threshold: f64| LabelSettings {
        keyword: keyword.into(),
        hypothesis_en: en.into(),
        hypothesis_es: es.into(),
        threshold,
    };
    vec![
        label(
            "RP-Finance",
            "This email is about banking, payments or personal finances.",
            "Este correo trata de banca, pagos o finanzas personales.",
            0.8,
        ),
        label(
            "RP-Shopping",
            "This email is about an online order, a purchase or a delivery.",
            "Este correo trata de un pedido, una compra o un envío.",
            0.8,
        ),
        label(
            "RP-Personal",
            "This email is a personal message from a friend or a relative.",
            "Este correo es un mensaje personal de un amigo o un familiar.",
            0.8,
        ),
        label(
            "RP-Work",
            "This email is about a business meeting or a project at work.",
            "Este correo trata de una reunión de negocios o de un proyecto de trabajo.",
            0.8,
        ),
        label(
            "RP-Development",
            "This email is about writing or fixing software.",
            "Este correo trata de escribir o corregir software.",
            0.8,
        ),
        label(
            "RP-Promotions",
            "This email is an advertisement, a promotion or a newsletter.",
            "Este correo es un anuncio, una promoción o un boletín.",
            0.8,
        ),
        label(
            "RP-Travel",
            "This email is about travel, flights or hotel bookings.",
            "Este correo trata de viajes, vuelos o reservas de hotel.",
            0.8,
        ),
        label(
            "RP-Invoices",
            "This email is an invoice or a bill to pay.",
            "Este correo es una factura o un recibo que pagar.",
            0.8,
        ),
        label(
            "RP-ActionRequired",
            "This email asks the reader to do something by a deadline.",
            "Este correo pide al lector que haga algo antes de una fecha límite.",
            0.8,
        ),
    ]
}

fn valid_model_name(name: &str) -> bool {
    (1..=100).contains(&name.len())
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_dir(dir: &str) -> bool {
    let path = Path::new(dir);
    dir.len() <= 1024
        && path.is_absolute()
        && !dir.chars().any(char::is_control)
        && path
            .components()
            .all(|c| !matches!(c, std::path::Component::ParentDir))
}

/// What the IMAP and JMAP layers accept as a keyword (rp-mail's
/// `keyword::normalize`), without `$`: those are the clients' own.
fn valid_keyword(keyword: &str) -> bool {
    (1..=64).contains(&keyword.len())
        && !keyword.starts_with('$')
        && keyword
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !b"(){]%*\"\\".contains(&b))
}

fn valid_text(text: &str) -> bool {
    let length = text.chars().count();
    (3..=300).contains(&length) && !text.chars().any(char::is_control)
}

impl ClassifySettings {
    /// Whether any model is wanted, and the directory is needed.
    fn needs_models(&self, llm: bool) -> bool {
        self.enabled || llm
    }

    pub fn validate(&self, llm_enabled: bool, errors: &mut Vec<FieldError>) {
        let mut bad = |field: &str, code: &'static str| {
            errors.push(FieldError {
                field: format!("classify.{field}"),
                code,
            })
        };
        if (self.needs_models(llm_enabled) || !self.model_dir.is_empty())
            && !valid_dir(&self.model_dir)
        {
            bad("modelDir", "path.invalid");
        }
        if !valid_model_name(&self.zero_shot_model) {
            bad("zeroShotModel", "value.invalid");
        }
        if !valid_model_name(&self.phishing_model) {
            bad("phishingModel", "value.invalid");
        }
        let ranges: [(&str, usize, usize, usize); 6] = [
            ("threads", self.threads, 1, 16),
            ("maxConcurrent", self.max_concurrent, 1, 16),
            ("maxTokens", self.max_tokens, 32, 1024),
            ("phishingMaxTokens", self.phishing_max_tokens, 32, 384),
            ("maxPerMessage", self.max_per_message, 1, 5),
            ("batchSize", self.batch_size, 1, 200),
        ];
        for (name, value, low, high) in ranges {
            if !(low..=high).contains(&value) {
                bad(name, "value.range");
            }
        }
        let t = self.phishing_threshold;
        if !t.is_finite() || !(0.5..=0.999).contains(&t) {
            bad("phishingThreshold", "value.range");
        }
        if self.labels.is_empty() && self.enabled {
            bad("labels", "list.empty");
        }
        if self.labels.len() > 20 {
            bad("labels", "list.too_long");
        }
        let mut seen = std::collections::HashSet::new();
        for (i, label) in self.labels.iter().enumerate() {
            if !valid_keyword(&label.keyword) {
                bad(&format!("labels[{i}].keyword"), "keyword.invalid");
            } else if !seen.insert(label.keyword.to_ascii_lowercase()) {
                bad(&format!("labels[{i}].keyword"), "keyword.duplicate");
            }
            if !valid_text(&label.hypothesis_en) {
                bad(&format!("labels[{i}].hypothesisEn"), "value.invalid");
            }
            if !valid_text(&label.hypothesis_es) {
                bad(&format!("labels[{i}].hypothesisEs"), "value.invalid");
            }
            let t = label.threshold;
            if !t.is_finite() || !(0.5..=0.999).contains(&t) {
                bad(&format!("labels[{i}].threshold"), "value.range");
            }
        }
    }

    pub fn load_options(&self) -> LoadOptions {
        LoadOptions {
            quantized: self.quantized,
            threads: self.threads,
        }
    }

    fn key(&self, model: &str) -> LoadKey {
        LoadKey {
            path: Path::new(&self.model_dir).join(model),
            options: self.load_options(),
        }
    }
}

/// The two models.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Which {
    Phishing,
    ZeroShot,
}

impl Which {
    pub const BOTH: [Which; 2] = [Which::Phishing, Which::ZeroShot];

    fn index(self) -> usize {
        self as usize
    }

    /// The model the settings want in this slot, if any.
    fn wanted(self, settings: &Settings) -> Option<LoadKey> {
        let c = &settings.classify;
        match self {
            Which::Phishing => settings
                .analyzer_enabled(catalog::LLM)
                .then(|| c.key(&c.phishing_model)),
            Which::ZeroShot => c.enabled.then(|| c.key(&c.zero_shot_model)),
        }
    }
}

/// Exactly which model a slot holds or should hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadKey {
    pub path: PathBuf,
    pub options: LoadOptions,
}

/// Reads a model from disk; [`rp_classify::load`] outside tests.
pub type Loader =
    dyn Fn(&Path, &LoadOptions) -> Result<Arc<dyn TextModel>, ModelError> + Send + Sync;

#[derive(Default)]
struct Slot {
    /// What the latest settings want.
    wanted: Option<LoadKey>,
    loaded: Option<(LoadKey, Arc<dyn TextModel>)>,
    /// The last failed load, its key and when.
    failed: Option<(LoadKey, String, Instant)>,
    loading: bool,
}

/// What a slot looks like, for the status endpoint.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlotStatus {
    pub model: Which,
    pub wanted: bool,
    pub loaded: bool,
    pub loading: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The models this node holds (module rules 2-4).
pub struct Models {
    slots: Mutex<[Slot; 2]>,
    loader: Arc<Loader>,
    /// One load at a time.
    loading: tokio::sync::Mutex<()>,
}

impl Models {
    pub fn new() -> Self {
        Self::with_loader(Arc::new(|path: &Path, options: &LoadOptions| {
            rp_classify::load(path, options)
        }))
    }

    pub fn with_loader(loader: Arc<Loader>) -> Self {
        Self {
            slots: Mutex::new(Default::default()),
            loader,
            loading: tokio::sync::Mutex::new(()),
        }
    }

    fn slots(&self) -> std::sync::MutexGuard<'_, [Slot; 2]> {
        match self.slots.lock() {
            Ok(slots) => slots,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// The model in a slot, if it is loaded and still wanted.
    pub fn get(&self, which: Which) -> Option<Arc<dyn TextModel>> {
        let slots = self.slots();
        let slot = &slots[which.index()];
        match (&slot.wanted, &slot.loaded) {
            (Some(wanted), Some((key, model))) if wanted == key => Some(model.clone()),
            _ => None,
        }
    }

    pub fn status(&self) -> Vec<SlotStatus> {
        let slots = self.slots();
        Which::BOTH
            .iter()
            .map(|which| {
                let slot = &slots[which.index()];
                let model = slot
                    .loaded
                    .as_ref()
                    .filter(|(key, _)| slot.wanted.as_ref() == Some(key))
                    .map(|(_, m)| m.info().clone());
                let error = slot
                    .failed
                    .as_ref()
                    .filter(|(key, _, _)| slot.wanted.as_ref() == Some(key))
                    .map(|(_, e, _)| e.clone());
                SlotStatus {
                    model: *which,
                    wanted: slot.wanted.is_some(),
                    loaded: model.is_some(),
                    loading: slot.loading,
                    name: model.as_ref().map(|m| m.name.clone()),
                    file: model.as_ref().map(|m| m.file.clone()),
                    bytes: model.as_ref().map(|m| m.bytes),
                    labels: model.map(|m| m.labels).unwrap_or_default(),
                    error,
                }
            })
            .collect()
    }

    /// Records what `settings` want and drops what they no longer want.
    /// Returns the slots that need a load. Never blocks.
    pub fn want(&self, settings: &Settings) -> Vec<Which> {
        let mut slots = self.slots();
        let mut load = Vec::new();
        for which in Which::BOTH {
            let slot = &mut slots[which.index()];
            slot.wanted = which.wanted(settings);
            if slot.loaded.as_ref().map(|(k, _)| k) != slot.wanted.as_ref() {
                // Rule 2: the old model goes now, not when the new one is in.
                slot.loaded = None;
            }
            let retry = match (&slot.failed, &slot.wanted) {
                (Some((key, _, at)), Some(wanted)) => key != wanted || at.elapsed() >= RETRY_LOAD,
                _ => true,
            };
            if slot.wanted.is_some() && slot.loaded.is_none() && retry {
                load.push(which);
            }
        }
        load
    }

    /// Brings the slots in line with `settings` (rules 2-4): records what
    /// they want, then loads what is missing on the blocking pool, one at
    /// a time.
    pub async fn sync(&self, settings: &Settings) {
        for which in self.want(settings) {
            let _one = self.loading.lock().await;
            // Settings may have moved on while this waited (rule 3).
            let key = {
                let mut slots = self.slots();
                let slot = &mut slots[which.index()];
                match (&slot.wanted, &slot.loaded) {
                    (Some(wanted), None) => {
                        slot.loading = true;
                        wanted.clone()
                    }
                    _ => continue,
                }
            };
            let loader = self.loader.clone();
            let target = key.clone();
            let result =
                tokio::task::spawn_blocking(move || loader(&target.path, &target.options)).await;
            let result = match result {
                Ok(result) => result.map_err(|e| e.to_string()),
                Err(error) => Err(format!("the load stopped: {error}")),
            };
            let mut slots = self.slots();
            let slot = &mut slots[which.index()];
            slot.loading = false;
            // Rule 3: publish only what the latest settings still want.
            if slot.wanted.as_ref() != Some(&key) {
                continue;
            }
            match result {
                Ok(model) => {
                    tracing::info!(model = %key.path.display(), "model loaded");
                    slot.loaded = Some((key, model));
                    slot.failed = None;
                }
                Err(error) => {
                    tracing::warn!(model = %key.path.display(), %error, "model not loaded");
                    slot.failed = Some((key, error, Instant::now()));
                }
            }
        }
    }
}

impl Default for Models {
    fn default() -> Self {
        Self::new()
    }
}

/// The text a model reads from a message.
pub fn message_text(subject: &str, body: &str, max_tokens: usize) -> String {
    // A token is rarely more than 8 characters; the tokenizer cuts the
    // rest exactly.
    rp_classify::text::prepare(subject, body, max_tokens.saturating_mul(8))
}

/// What the phishing model says about a message.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PhishingScore {
    pub fraud: f32,
    pub spam: f32,
    pub legitimate: f32,
}

/// Asks the phishing model about `text`. Blocks.
pub fn phishing_score(
    model: &dyn TextModel,
    text: &str,
    max_tokens: usize,
) -> Result<PhishingScore, ModelError> {
    let info = model.info();
    let index = |label: &str| {
        info.label(label)
            .ok_or_else(|| ModelError::Invalid(format!("the model has no {label} class")))
    };
    let (fraud, spam, legitimate) = (index("fraud")?, index("spam")?, index("legitimate")?);
    let p = model.classify(text, None, max_tokens)?;
    let at = |i: usize| p.get(i).copied().unwrap_or(0.0);
    Ok(PhishingScore {
        fraud: at(fraud),
        spam: at(spam),
        legitimate: at(legitimate),
    })
}

/// A probability above `threshold` as a hit factor: one half at the
/// threshold, one at certainty.
fn graded(probability: f32, threshold: f64) -> Option<f64> {
    let p = f64::from(probability);
    (p >= threshold).then(|| 0.5 + 0.5 * ((p - threshold) / (1.0 - threshold)).clamp(0.0, 1.0))
}

/// The hits a phishing score gives.
pub fn phishing_hits(score: &PhishingScore, threshold: f64) -> Vec<Hit> {
    let mut hits = Vec::new();
    if let Some(factor) = graded(score.fraud, threshold) {
        hits.push(
            Hit::new(
                "LLM_PHISHING",
                format!(
                    "the phishing model rates the message fraud at {:.0}%",
                    score.fraud * 100.0
                ),
            )
            .factor(factor),
        );
    }
    if let Some(factor) = graded(score.spam, threshold) {
        hits.push(
            Hit::new(
                "LLM_SPAM",
                format!(
                    "the phishing model rates the message unwanted advertising at {:.0}%",
                    score.spam * 100.0
                ),
            )
            .factor(factor),
        );
    }
    hits
}

/// The `llm` analyzer (module rules 1, 5, 6).
pub struct LlmAnalyzer {
    models: Arc<Models>,
    running: AtomicUsize,
}

impl LlmAnalyzer {
    pub fn new(models: Arc<Models>) -> Self {
        Self {
            models,
            running: AtomicUsize::new(0),
        }
    }

    fn run(&self, input: &Input) -> Result<Output, Failure> {
        if self.models.get(Which::Phishing).is_none() {
            return Err(Failure::Skipped("the phishing model is not loaded".into()));
        }
        let c = &input.settings.classify;
        let text = message_text(
            &input.view.subject,
            input.view.body_text(),
            c.phishing_max_tokens,
        );
        if text.is_empty() {
            return Ok(Output::default());
        }
        let score = self.score_text(&text, c.phishing_max_tokens, c.max_concurrent)?;
        Ok(Output {
            hits: phishing_hits(&score, c.phishing_threshold),
            scoped: Vec::new(),
            facts: serde_json::to_value(score).ok(),
        })
    }

    /// Runs the phishing model over prepared `text` (rules 1, 5), under the
    /// same bound for this node's messages and the requests of nodes
    /// without models. Blocks: call it on the blocking pool.
    pub fn score_text(
        &self,
        text: &str,
        max_tokens: usize,
        max_concurrent: usize,
    ) -> Result<PhishingScore, Failure> {
        let Some(model) = self.models.get(Which::Phishing) else {
            return Err(Failure::Skipped("the phishing model is not loaded".into()));
        };
        // Rule 5: take a place or skip, never wait.
        let taken = self
            .running
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < max_concurrent).then_some(n + 1)
            });
        if taken.is_err() {
            return Err(Failure::Skipped("busy".into()));
        }
        struct Place<'a>(&'a AtomicUsize);
        impl Drop for Place<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let _place = Place(&self.running);
        phishing_score(&*model, text, max_tokens).map_err(|e| Failure::Error(e.to_string()))
    }
}

impl SpamAnalyzer for LlmAnalyzer {
    fn name(&self) -> &'static str {
        catalog::LLM
    }

    fn kind(&self) -> Kind {
        Kind::Cpu
    }

    fn analyze<'a>(&'a self, input: &'a Input) -> BoxFuture<'a, Result<Output, Failure>> {
        Box::pin(std::future::ready(self.run(input)))
    }
}

/// One category's result for a message.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CategoryScore {
    /// As configured.
    pub keyword: String,
    pub probability: f32,
    /// Whether the keyword is set: at or above its threshold, and among
    /// the `maxPerMessage` most probable.
    pub chosen: bool,
}

/// The hypothesis read for a label.
pub fn hypothesis<'a>(label: &'a LabelSettings, language: Option<&str>) -> &'a str {
    match language {
        Some("es") => &label.hypothesis_es,
        _ => &label.hypothesis_en,
    }
}

/// Runs the zero-shot model once per label over `text` and picks the
/// keywords (docs/classify.md 5): every label at or above its threshold,
/// most probable first, at most `maxPerMessage`. Blocks; one inference
/// per label.
pub fn categorize(
    model: &dyn TextModel,
    text: &str,
    settings: &ClassifySettings,
) -> Result<Vec<CategoryScore>, ModelError> {
    let entailment = model
        .info()
        .label("entailment")
        .ok_or_else(|| ModelError::Invalid("the model has no entailment class".into()))?;
    let language = match settings.hypothesis_language {
        HypothesisLanguage::En => None,
        HypothesisLanguage::Auto => rp_classify::text::language(text),
    };
    let mut scores = Vec::with_capacity(settings.labels.len());
    for label in &settings.labels {
        let p = model.classify(text, Some(hypothesis(label, language)), settings.max_tokens)?;
        scores.push(CategoryScore {
            keyword: label.keyword.clone(),
            probability: p.get(entailment).copied().unwrap_or(0.0),
            chosen: false,
        });
    }
    let mut order: Vec<usize> = (0..scores.len()).collect();
    order.sort_by(|a, b| scores[*b].probability.total_cmp(&scores[*a].probability));
    let mut chosen = 0;
    for i in order {
        let threshold = settings.labels[i].threshold;
        if chosen < settings.max_per_message && f64::from(scores[i].probability) >= threshold {
            scores[i].chosen = true;
            chosen += 1;
        }
    }
    Ok(scores)
}

/// The keywords to set for a result, normalized as stored.
pub fn chosen_keywords(scores: &[CategoryScore]) -> Vec<String> {
    let mut keywords: Vec<String> = scores
        .iter()
        .filter(|s| s.chosen)
        .map(|s| s.keyword.to_ascii_lowercase())
        .collect();
    keywords.sort();
    keywords.dedup();
    keywords
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::AnalyzerSettings;
    use rp_classify::fake::FakeModel;

    fn llm_on(settings: &mut Settings) {
        settings.analyzers.insert(
            catalog::LLM.into(),
            AnalyzerSettings {
                enabled: true,
                observe: true,
                ..AnalyzerSettings::default()
            },
        );
    }

    fn phishing_model(fraud: f32, spam: f32) -> Arc<dyn TextModel> {
        Arc::new(FakeModel::new(
            "phishing-scam-detector-base",
            &["legitimate", "spam", "fraud"],
            move |_, _| Ok(vec![1.0 - fraud - spam, spam, fraud]),
        ))
    }

    #[test]
    fn the_defaults_are_off_and_valid() {
        let settings = Settings::default();
        assert!(!settings.classify.enabled);
        assert!(!settings.analyzer_enabled(catalog::LLM));
        assert!(settings.analyzer(catalog::LLM).observe);
        let mut errors = Vec::new();
        settings.classify.validate(false, &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(settings.classify.labels.len(), 9);
    }

    #[test]
    fn invalid_fields_are_named() {
        let mut c = ClassifySettings {
            enabled: true,
            model_dir: "relative/../x".into(),
            zero_shot_model: "../etc".into(),
            phishing_model: ".hidden".into(),
            threads: 0,
            phishing_threshold: 0.2,
            ..ClassifySettings::default()
        };
        c.labels[0].keyword = "$junk".into();
        c.labels[1].keyword = "rp-finance".into();
        c.labels[2].hypothesis_en = "x".into();
        c.labels[3].threshold = f64::NAN;
        let mut errors = Vec::new();
        c.validate(false, &mut errors);
        let fields: Vec<&str> = errors.iter().map(|e| e.field.as_str()).collect();
        for field in [
            "classify.modelDir",
            "classify.zeroShotModel",
            "classify.phishingModel",
            "classify.threads",
            "classify.phishingThreshold",
            "classify.labels[0].keyword",
            "classify.labels[2].hypothesisEn",
            "classify.labels[3].threshold",
        ] {
            assert!(fields.contains(&field), "{field} missing from {fields:?}");
        }
        // RP-Finance (label 0) is now $junk, so rp-finance is not a
        // duplicate; make it one.
        c.labels[0].keyword = "RP-FINANCE".into();
        let mut errors = Vec::new();
        c.validate(false, &mut errors);
        assert!(
            errors
                .iter()
                .any(|e| e.field == "classify.labels[1].keyword" && e.code == "keyword.duplicate")
        );
        // An empty directory is fine while nothing needs it.
        let mut errors = Vec::new();
        ClassifySettings {
            model_dir: String::new(),
            ..ClassifySettings::default()
        }
        .validate(false, &mut errors);
        assert!(errors.is_empty());
        let mut errors = Vec::new();
        ClassifySettings {
            model_dir: String::new(),
            ..ClassifySettings::default()
        }
        .validate(true, &mut errors);
        assert_eq!(errors[0].field, "classify.modelDir");
    }

    #[test]
    fn the_settings_document_carries_the_section() {
        let mut value = Settings::default().to_json(false);
        value["classify"]["labels"][0]["threshold"] = serde_json::json!(0.95);
        value["analyzers"] = serde_json::json!({ "llm": { "enabled": true, "observe": true } });
        let settings = Settings::from_json(value, None).unwrap();
        assert_eq!(settings.classify.labels[0].threshold, 0.95);
        assert!(settings.analyzer_enabled(catalog::LLM));
        let errors =
            Settings::from_json(serde_json::json!({ "classify": { "maxTokens": 5 } }), None)
                .unwrap_err();
        assert_eq!(errors[0].field, "classify.maxTokens");
    }

    #[test]
    fn categories_pass_their_threshold_and_at_most_max_are_chosen() {
        let model = FakeModel::nli(|_, hypothesis| {
            if hypothesis.contains("invoice") {
                0.97
            } else if hypothesis.contains("banking") {
                0.9
            } else if hypothesis.contains("order") {
                0.85
            } else if hypothesis.contains("deadline") {
                0.82
            } else if hypothesis.contains("travel") {
                0.79
            } else {
                0.1
            }
        });
        let settings = ClassifySettings::default();
        let scores = categorize(&model, "text", &settings).unwrap();
        assert_eq!(model.calls(), 9);
        assert_eq!(
            chosen_keywords(&scores),
            vec!["rp-finance", "rp-invoices", "rp-shopping"]
        );
        let travel = scores.iter().find(|s| s.keyword == "RP-Travel").unwrap();
        assert!(!travel.chosen);
        let mut one = settings.clone();
        one.max_per_message = 1;
        assert_eq!(
            chosen_keywords(&categorize(&model, "text", &one).unwrap()),
            vec!["rp-invoices"]
        );
        // A label with a lower threshold passes on its own terms.
        let mut low = settings.clone();
        low.labels[6].threshold = 0.75;
        low.max_per_message = 5;
        assert!(
            chosen_keywords(&categorize(&model, "text", &low).unwrap())
                .contains(&"rp-travel".to_owned())
        );
    }

    #[test]
    fn spanish_messages_read_spanish_hypotheses_when_asked() {
        let model = FakeModel::nli(|_, hypothesis| {
            if hypothesis.starts_with("Este correo") {
                0.9
            } else {
                0.0
            }
        });
        let text = "Hola, te envío la factura del mes de noviembre para que la revises.";
        let mut settings = ClassifySettings::default();
        assert!(chosen_keywords(&categorize(&model, text, &settings).unwrap()).is_empty());
        settings.hypothesis_language = HypothesisLanguage::Auto;
        assert_eq!(
            chosen_keywords(&categorize(&model, text, &settings).unwrap()).len(),
            3
        );
    }

    #[test]
    fn phishing_scores_become_graded_hits() {
        let hits = phishing_hits(
            &PhishingScore {
                fraud: 0.95,
                spam: 0.03,
                legitimate: 0.02,
            },
            0.9,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, "LLM_PHISHING");
        assert!((hits[0].factor - 0.75).abs() < 1e-6);
        let hits = phishing_hits(
            &PhishingScore {
                fraud: 0.0,
                spam: 1.0,
                legitimate: 0.0,
            },
            0.9,
        );
        assert_eq!(hits[0].rule, "LLM_SPAM");
        assert!((hits[0].factor - 1.0).abs() < 1e-6);
        assert!(
            phishing_hits(
                &PhishingScore {
                    fraud: 0.89,
                    spam: 0.1,
                    legitimate: 0.01
                },
                0.9
            )
            .is_empty()
        );
    }

    fn input(settings: Settings, raw: &str) -> Input {
        let view = crate::message::MessageView::parse(raw.as_bytes(), &settings.limits);
        Input {
            view: Arc::new(view),
            raw: Arc::new(raw.as_bytes().to_vec()),
            envelope: Default::default(),
            auth: rp_antispam::AuthResults::temp_error(),
            authenticated_domain: None,
            settings: Arc::new(settings),
            revision: 1,
            local_domains: Arc::new(Vec::new()),
            purpose: crate::engine::Purpose::Test,
        }
    }

    #[tokio::test]
    async fn the_analyzer_skips_without_a_model_and_scores_with_one() {
        let mut settings = Settings::default();
        llm_on(&mut settings);
        let model = phishing_model(0.99, 0.0);
        let loads = Arc::new(AtomicUsize::new(0));
        let counter = loads.clone();
        let models = Arc::new(Models::with_loader(Arc::new(
            move |_: &Path, _: &LoadOptions| {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(model.clone())
            },
        )));
        let analyzer = LlmAnalyzer::new(models.clone());
        let raw = "Subject: Your account is locked\r\n\r\nVerify your password now.";
        let skipped = analyzer.run(&input(settings.clone(), raw));
        assert!(matches!(skipped, Err(Failure::Skipped(_))));
        models.sync(&settings).await;
        assert_eq!(loads.load(Ordering::SeqCst), 1);
        let output = analyzer.run(&input(settings.clone(), raw)).unwrap();
        assert_eq!(output.hits[0].rule, "LLM_PHISHING");
        assert!(output.facts.is_some());
        // Enough places taken: skipped, not waiting.
        analyzer.running.store(2, Ordering::SeqCst);
        assert_eq!(
            analyzer.run(&input(settings.clone(), raw)),
            Err(Failure::Skipped("busy".into()))
        );
        analyzer.running.store(0, Ordering::SeqCst);
        // Switched off: the model goes.
        models.sync(&Settings::default()).await;
        assert!(models.get(Which::Phishing).is_none());
        assert!(matches!(
            analyzer.run(&input(settings, raw)),
            Err(Failure::Skipped(_))
        ));
    }

    #[tokio::test]
    async fn a_failed_load_waits_and_a_stale_load_is_discarded() {
        let loads = Arc::new(AtomicUsize::new(0));
        let counter = loads.clone();
        let models = Models::with_loader(Arc::new(move |path: &Path, _: &LoadOptions| {
            counter.fetch_add(1, Ordering::SeqCst);
            if path.ends_with("missing") {
                Err(ModelError::Invalid("no such model".into()))
            } else {
                Ok(phishing_model(0.0, 0.0))
            }
        }));
        let mut settings = Settings::default();
        settings.classify.enabled = true;
        settings.classify.zero_shot_model = "missing".into();
        models.sync(&settings).await;
        models.sync(&settings).await;
        assert_eq!(loads.load(Ordering::SeqCst), 1, "rule 4: no second try");
        let status = models.status();
        assert_eq!(status[1].error.as_deref(), Some("no such model"));
        assert!(!status[1].loaded);
        // Other settings try at once.
        settings.classify.zero_shot_model = "other".into();
        models.sync(&settings).await;
        assert_eq!(loads.load(Ordering::SeqCst), 2);
        assert!(models.get(Which::ZeroShot).is_some());
        assert!(models.get(Which::Phishing).is_none());

        // Rule 3: a load whose settings were replaced while it ran is not
        // published.
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let go_rx = Mutex::new(go_rx);
        let started_tx = Mutex::new(started_tx);
        let slow = Arc::new(Models::with_loader(Arc::new(
            move |_: &Path, _: &LoadOptions| {
                let _ = started_tx.lock().unwrap().send(());
                let _ = go_rx.lock().unwrap().recv();
                Ok(phishing_model(0.0, 0.0))
            },
        )));
        let mut first = Settings::default();
        first.classify.enabled = true;
        let task = {
            let slow = slow.clone();
            let first = first.clone();
            tokio::spawn(async move { slow.sync(&first).await })
        };
        tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
            .await
            .unwrap();
        assert!(slow.status()[1].loading);
        let mut second = first.clone();
        second.classify.zero_shot_model = "another".into();
        slow.want(&second);
        go_tx.send(()).unwrap();
        task.await.unwrap();
        assert!(slow.get(Which::ZeroShot).is_none(), "the stale load");
    }
}
