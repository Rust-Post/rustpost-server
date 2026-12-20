//! The statistical model (docs/spam-engine.md 5, "ml"): a [`Model`]
//! interface, a logistic regression over hashed features with a strict,
//! versioned binary form, its trainer ([`train`]) and its analyzer
//! ([`MlAnalyzer`]).
//!
//! Nothing here does I/O: `rp-mail` stores the corpus and the versions,
//! runs the trainer on the blocking pool and puts the active version into
//! the analyzer with [`MlAnalyzer::set_model`].

pub mod eval;
pub mod train;

#[cfg(test)]
mod quality_tests;

pub use eval::Evaluation;
pub use train::{Sample, TrainConfig, TrainError, Trained, evaluate, is_validation, train};

use crate::catalog;
use crate::engine::{BoxFuture, Failure, Hit, Input, Kind, Output, SpamAnalyzer};
use crate::features::{self, AuthFacts, EXTRACTOR_VERSION, FeatureKey, Features};
use crate::message::MessageView;
use crate::settings::Ml;
use sha2::{Digest, Sha256};
use std::fmt;
use std::sync::{Arc, RwLock};

/// Something that tells spam from ham. A later ONNX model implements this
/// too; the analyzer does not know which one it holds.
pub trait Model: Send + Sync + 'static {
    /// What kind of model it is, for the trace: `logistic`.
    fn name(&self) -> &'static str;
    /// The stored version it was loaded from.
    fn version(&self) -> i64;
    /// The feature extractor it was trained with.
    fn extractor_version(&self) -> u32;
    /// The message's features as this model reads them (with its key).
    fn features(&self, view: &MessageView, auth: Option<&AuthFacts>) -> Features;
    /// The probability that the message is spam, in `[0, 1]`.
    fn predict(&self, features: &Features) -> f64;
}

/// `1 / (1 + e^-z)` without overflow for any finite `z`.
pub fn sigmoid(z: f64) -> f64 {
    if z >= 0.0 {
        1.0 / (1.0 + (-z).exp())
    } else {
        let e = z.exp();
        e / (1.0 + e)
    }
}

/// `ln(1 + e^x)` without overflow.
fn softplus(x: f64) -> f64 {
    if x > 0.0 {
        x + (-x).exp().ln_1p()
    } else {
        x.exp().ln_1p()
    }
}

/// The log loss of a prediction given as a logit: `-ln p` for spam,
/// `-ln (1 - p)` for ham, computed without forming `p`.
pub fn log_loss(logit: f64, spam: bool) -> f64 {
    softplus(if spam { -logit } else { logit })
}

/// Why stored model bytes were refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadError {
    Magic,
    Format(u16),
    DimensionBits(u8),
    Extractor(u32),
    /// Trained with features hashed under another key.
    Key(u32),
    Size {
        expected: usize,
        actual: usize,
    },
    Checksum,
    NotFinite,
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadError::Magic => write!(f, "not a model"),
            LoadError::Format(v) => write!(f, "unknown model format {v}"),
            LoadError::DimensionBits(b) => write!(f, "unsupported dimension bits {b}"),
            LoadError::Extractor(v) => write!(
                f,
                "trained with feature extractor {v}, this server has {EXTRACTOR_VERSION}"
            ),
            LoadError::Key(id) => write!(
                f,
                "trained with features of another key ({id:08x}): the installation secret changed"
            ),
            LoadError::Size { expected, actual } => {
                write!(f, "{actual} bytes where {expected} were expected")
            }
            LoadError::Checksum => write!(f, "checksum mismatch"),
            LoadError::NotFinite => write!(f, "a weight is not a finite number"),
        }
    }
}

impl std::error::Error for LoadError {}

/// The dimension bits a model may have (as `ml.dimensionBits`).
pub const MIN_BITS: u8 = 10;
pub const MAX_BITS: u8 = 24;

/// Logistic regression: `p = sigmoid(bias + w · x)` over the folded
/// features.
#[derive(Clone, PartialEq)]
pub struct LogisticModel {
    version: i64,
    bits: u8,
    extractor_version: u32,
    /// What its features are hashed with; its id is in the binary form.
    key: FeatureKey,
    bias: f32,
    weights: Box<[f32]>,
}

impl fmt::Debug for LogisticModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogisticModel")
            .field("version", &self.version)
            .field("bits", &self.bits)
            .field("extractor_version", &self.extractor_version)
            .field("key", &self.key)
            .field("bias", &self.bias)
            .finish_non_exhaustive()
    }
}

/// The binary form:
///
/// | bytes | content |
/// |---|---|
/// | 4 | `RPLR` |
/// | 2 | format version, 2 (LE) |
/// | 1 | dimension bits |
/// | 1 | 0 |
/// | 4 | feature extractor version (LE) |
/// | 4 | feature key id (LE) |
/// | 4 | bias, f32 LE |
/// | 4 × 2^bits | weights, f32 LE |
/// | 32 | SHA-256 of everything before |
const MAGIC: [u8; 4] = *b"RPLR";
const FORMAT: u16 = 2;
const HEADER: usize = 4 + 2 + 1 + 1 + 4 + 4 + 4;
const CHECKSUM: usize = 32;

impl LogisticModel {
    /// All weights zero: predicts 0.5 for everything.
    pub fn zeros(bits: u8, key: &FeatureKey) -> Self {
        let bits = bits.clamp(MIN_BITS, MAX_BITS);
        Self {
            version: 0,
            bits,
            extractor_version: EXTRACTOR_VERSION,
            key: key.clone(),
            bias: 0.0,
            weights: vec![0.0; 1usize << bits].into_boxed_slice(),
        }
    }

    pub(crate) fn from_parts(bits: u8, bias: f32, weights: Vec<f32>, key: &FeatureKey) -> Self {
        debug_assert_eq!(weights.len(), 1usize << bits);
        Self {
            version: 0,
            bits,
            extractor_version: EXTRACTOR_VERSION,
            key: key.clone(),
            bias,
            weights: weights.into_boxed_slice(),
        }
    }

    pub fn with_version(mut self, version: i64) -> Self {
        self.version = version;
        self
    }

    /// Marks the model as trained by another extractor, for tests of the
    /// loading rules.
    #[doc(hidden)]
    pub fn with_extractor_version(mut self, version: u32) -> Self {
        self.extractor_version = version;
        self
    }

    pub fn bits(&self) -> u8 {
        self.bits
    }

    pub fn bias(&self) -> f32 {
        self.bias
    }

    pub fn weights(&self) -> &[f32] {
        &self.weights
    }

    /// Bytes held: the weights and the struct.
    pub fn memory_bytes(&self) -> usize {
        self.weights.len() * 4 + std::mem::size_of::<Self>()
    }

    /// `bias + w · x` over features already folded to this model's size.
    pub fn logit_folded(&self, folded: &[(u32, f32)]) -> f64 {
        let mut z = f64::from(self.bias);
        for (index, value) in folded {
            if let Some(w) = self.weights.get(*index as usize) {
                z += f64::from(*w) * f64::from(*value);
            }
        }
        z
    }

    pub fn logit(&self, features: &Features) -> f64 {
        self.logit_folded(&features.fold(self.bits))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER + self.weights.len() * 4 + CHECKSUM);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&FORMAT.to_le_bytes());
        out.push(self.bits);
        out.push(0);
        out.extend_from_slice(&self.extractor_version.to_le_bytes());
        out.extend_from_slice(&self.key.id().to_le_bytes());
        out.extend_from_slice(&self.bias.to_le_bytes());
        for w in self.weights.iter() {
            out.extend_from_slice(&w.to_le_bytes());
        }
        let checksum = Sha256::digest(&out);
        out.extend_from_slice(&checksum);
        out
    }

    /// Reads [`LogisticModel::to_bytes`]'s output, refusing anything else:
    /// another magic or format, unsupported bits, a size that does not
    /// match the bits, a bad checksum, a weight that is not finite, or
    /// another feature extractor than this server's, or features hashed
    /// under another key than `key`.
    pub fn from_bytes(bytes: &[u8], version: i64, key: &FeatureKey) -> Result<Self, LoadError> {
        if bytes.len() < HEADER + CHECKSUM || bytes[..4] != MAGIC {
            return Err(LoadError::Magic);
        }
        let format = u16::from_le_bytes([bytes[4], bytes[5]]);
        if format != FORMAT {
            return Err(LoadError::Format(format));
        }
        let bits = bytes[6];
        if !(MIN_BITS..=MAX_BITS).contains(&bits) || bytes[7] != 0 {
            return Err(LoadError::DimensionBits(bits));
        }
        let expected = HEADER + (4usize << bits) + CHECKSUM;
        if bytes.len() != expected {
            return Err(LoadError::Size {
                expected,
                actual: bytes.len(),
            });
        }
        let (body, checksum) = bytes.split_at(bytes.len() - CHECKSUM);
        if Sha256::digest(body)[..] != *checksum {
            return Err(LoadError::Checksum);
        }
        let extractor_version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if extractor_version != EXTRACTOR_VERSION {
            return Err(LoadError::Extractor(extractor_version));
        }
        let f32_at =
            |at: usize| f32::from_le_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]]);
        let key_id = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if key_id != key.id() {
            return Err(LoadError::Key(key_id));
        }
        let bias = f32_at(16);
        let weights: Box<[f32]> = body[HEADER..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes(*c))
            .collect();
        if !bias.is_finite() || weights.iter().any(|w| !w.is_finite()) {
            return Err(LoadError::NotFinite);
        }
        Ok(Self {
            version,
            bits,
            extractor_version,
            key: key.clone(),
            bias,
            weights,
        })
    }
}

impl Model for LogisticModel {
    fn name(&self) -> &'static str {
        "logistic"
    }

    fn version(&self) -> i64 {
        self.version
    }

    fn extractor_version(&self) -> u32 {
        self.extractor_version
    }

    fn features(&self, view: &MessageView, auth: Option<&AuthFacts>) -> Features {
        features::extract(view, auth, &self.key)
    }

    fn predict(&self, features: &Features) -> f64 {
        sigmoid(self.logit(features))
    }
}

/// The `ml` analyzer. Cold start is neutral: without a model it reports
/// "skipped" and scores nothing (docs/spam-engine.md rule 8).
///
/// The model is swapped whole: a message being analyzed keeps the model it
/// started with, the next one gets the new one.
#[derive(Default)]
pub struct MlAnalyzer {
    model: RwLock<Option<Arc<dyn Model>>>,
}

impl MlAnalyzer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Installs `model`, or none.
    pub fn set_model(&self, model: Option<Arc<dyn Model>>) {
        let mut slot = match self.model.write() {
            Ok(slot) => slot,
            Err(poisoned) => poisoned.into_inner(),
        };
        *slot = model;
    }

    pub fn model(&self) -> Option<Arc<dyn Model>> {
        match self.model.read() {
            Ok(slot) => slot.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// The installed model's version.
    pub fn version(&self) -> Option<i64> {
        self.model().map(|m| m.version())
    }

    /// The analysis, without the engine around it.
    pub fn score(
        &self,
        view: &MessageView,
        auth: Option<&AuthFacts>,
        settings: &Ml,
    ) -> Result<Output, Failure> {
        let Some(model) = self.model() else {
            return Err(Failure::Skipped("no model".into()));
        };
        if model.extractor_version() != EXTRACTOR_VERSION {
            return Err(Failure::Skipped(
                "the model was trained with another feature extractor".into(),
            ));
        }
        let features = model.features(view, auth);
        let p = model.predict(&features);
        if !p.is_finite() {
            return Err(Failure::Error("the model gave no probability".into()));
        }
        let mut output = Output {
            facts: Some(serde_json::json!({
                "probability": p,
                "model": model.name(),
                "modelVersion": model.version(),
                "features": features.len(),
            })),
            ..Output::default()
        };
        // Strength is the confidence, |p - 0.5| × 2, as for Bayes.
        if p >= settings.spam_threshold {
            output.hits.push(
                Hit::new(
                    "ML_SPAM",
                    format!("the model gives a spam probability of {:.3}", p),
                )
                .factor((p - 0.5) * 2.0),
            );
        } else if p <= settings.ham_threshold {
            output.hits.push(
                Hit::new(
                    "ML_HAM",
                    format!("the model gives a spam probability of {:.3}", p),
                )
                .factor((0.5 - p) * 2.0),
            );
        }
        Ok(output)
    }
}

impl SpamAnalyzer for MlAnalyzer {
    fn name(&self) -> &'static str {
        catalog::ML
    }

    fn kind(&self) -> Kind {
        Kind::Cpu
    }

    fn analyze<'a>(&'a self, input: &'a Input) -> BoxFuture<'a, Result<Output, Failure>> {
        let auth = AuthFacts::from_results(&input.auth);
        let result = self.score(&input.view, Some(&auth), &input.settings.ml);
        Box::pin(std::future::ready(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Limits;

    fn key() -> FeatureKey {
        FeatureKey::new([7; 32])
    }

    fn trained_like(bits: u8) -> LogisticModel {
        let mut state = 0x1234_5678_9abc_def0u64;
        let weights = (0..1usize << bits)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state as i64 as f64 / i64::MAX as f64) as f32
            })
            .collect();
        LogisticModel::from_parts(bits, -0.25, weights, &key())
    }

    #[test]
    fn sigmoid_and_log_loss_are_stable_at_the_extremes() {
        assert_eq!(sigmoid(0.0), 0.5);
        assert_eq!(sigmoid(1000.0), 1.0);
        assert_eq!(sigmoid(-1000.0), 0.0);
        assert!((sigmoid(2.0) + sigmoid(-2.0) - 1.0).abs() < 1e-12);
        assert!((log_loss(0.0, true) - std::f64::consts::LN_2).abs() < 1e-12);
        assert!(log_loss(1000.0, true) < 1e-300);
        assert!((log_loss(-1000.0, true) - 1000.0).abs() < 1e-9);
        assert!((log_loss(1000.0, false) - 1000.0).abs() < 1e-9);
        assert!(log_loss(-1000.0, false).is_finite());
    }

    #[test]
    fn serialization_round_trips_bit_exactly() {
        let model = trained_like(12).with_version(7);
        let bytes = model.to_bytes();
        assert_eq!(bytes.len(), HEADER + 4 * 4096 + CHECKSUM);
        let loaded = LogisticModel::from_bytes(&bytes, 7, &key()).unwrap();
        assert_eq!(loaded, model);
        assert_eq!(loaded.to_bytes(), bytes);
    }

    #[test]
    fn loading_is_strict() {
        let bytes = trained_like(10).to_bytes();
        assert_eq!(
            LogisticModel::from_bytes(&bytes[..bytes.len() - 1], 1, &key()),
            Err(LoadError::Size {
                expected: bytes.len(),
                actual: bytes.len() - 1
            })
        );
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(matches!(
            LogisticModel::from_bytes(&extra, 1, &key()),
            Err(LoadError::Size { .. })
        ));
        let mut flipped = bytes.clone();
        flipped[HEADER + 10] ^= 1;
        assert_eq!(
            LogisticModel::from_bytes(&flipped, 1, &key()),
            Err(LoadError::Checksum)
        );
        let mut magic = bytes.clone();
        magic[0] = b'X';
        assert_eq!(
            LogisticModel::from_bytes(&magic, 1, &key()),
            Err(LoadError::Magic)
        );
        let mut format = bytes.clone();
        format[4] = 3;
        assert_eq!(
            LogisticModel::from_bytes(&format, 1, &key()),
            Err(LoadError::Format(3))
        );
        let other_key = FeatureKey::new([8; 32]);
        assert_eq!(
            LogisticModel::from_bytes(&bytes, 1, &other_key),
            Err(LoadError::Key(key().id()))
        );
        let mut bits = bytes.clone();
        bits[6] = 30;
        assert_eq!(
            LogisticModel::from_bytes(&bits, 1, &key()),
            Err(LoadError::DimensionBits(30))
        );
        let other = trained_like(10).with_extractor_version(EXTRACTOR_VERSION + 1);
        assert_eq!(
            LogisticModel::from_bytes(&other.to_bytes(), 1, &key()),
            Err(LoadError::Extractor(EXTRACTOR_VERSION + 1))
        );
        let mut nan = trained_like(10);
        nan.weights[3] = f32::NAN;
        assert_eq!(
            LogisticModel::from_bytes(&nan.to_bytes(), 1, &key()),
            Err(LoadError::NotFinite)
        );
        assert_eq!(
            LogisticModel::from_bytes(&[], 1, &key()),
            Err(LoadError::Magic)
        );
    }

    fn input(raw: &str) -> MessageView {
        MessageView::parse(raw.as_bytes(), &Limits::default())
    }

    #[test]
    fn without_a_model_the_analyzer_is_neutral() {
        let analyzer = MlAnalyzer::new();
        let view = input("Subject: x\r\n\r\nhello\r\n");
        assert_eq!(
            analyzer.score(&view, None, &Ml::default()),
            Err(Failure::Skipped("no model".into()))
        );
        assert_eq!(analyzer.version(), None);
    }

    #[test]
    fn the_analyzer_grades_its_hits_by_confidence() {
        let analyzer = MlAnalyzer::new();
        let view = input("Subject: x\r\n\r\nhello\r\n");
        let settings = Ml::default();
        for (bias, rule) in [
            (5.0f32, Some("ML_SPAM")),
            (-5.0, Some("ML_HAM")),
            (0.0, None),
        ] {
            let model =
                LogisticModel::from_parts(10, bias, vec![0.0; 1024], &key()).with_version(3);
            analyzer.set_model(Some(Arc::new(model)));
            let output = analyzer.score(&view, None, &settings).unwrap();
            let facts = output.facts.as_ref().unwrap();
            assert_eq!(facts["modelVersion"], 3);
            assert!(facts["features"].as_u64().unwrap() > 0);
            match rule {
                Some(rule) => {
                    assert_eq!(output.hits.len(), 1);
                    assert_eq!(output.hits[0].rule, rule);
                    let p = sigmoid(f64::from(bias));
                    assert!((output.hits[0].factor - (p - 0.5).abs() * 2.0).abs() < 1e-9);
                }
                None => assert!(output.hits.is_empty()),
            }
        }
        analyzer.set_model(None);
        assert_eq!(analyzer.version(), None);
    }

    #[test]
    fn a_model_of_another_extractor_is_skipped() {
        let analyzer = MlAnalyzer::new();
        let model = LogisticModel::zeros(10, &key()).with_extractor_version(EXTRACTOR_VERSION + 1);
        analyzer.set_model(Some(Arc::new(model)));
        let view = input("Subject: x\r\n\r\nhello\r\n");
        assert!(matches!(
            analyzer.score(&view, None, &Ml::default()),
            Err(Failure::Skipped(_))
        ));
    }
}
