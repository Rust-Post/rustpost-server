//! Local text classification models (docs/classify.md): a sequence
//! classifier read from a directory with `config.json`, `tokenizer.json`
//! and an ONNX graph, run on the CPU in this process.
//!
//! Nothing here downloads anything or sends text anywhere: a model is
//! files the administrator put on disk (`rustpost models fetch` helps).
//! Inference needs the `onnx` feature (tract, pure Rust); without it
//! [`load`] says so and everything that uses a model stays off.
//!
//! [`TextModel`] is the seam: the content filter and the category worker
//! are written against it, and their tests use [`fake::FakeModel`].

pub mod fake;
#[cfg(feature = "onnx")]
mod onnx;
pub mod text;
pub mod tokenizer;

use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, thiserror::Error)]
pub enum ModelError {
    #[error("this server was built without model support (cargo feature `onnx`)")]
    NotBuilt,
    #[error("cannot read {path}: {error}")]
    Read { path: PathBuf, error: String },
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Tokenizer(#[from] tokenizer::TokenizerError),
    #[error("inference failed: {0}")]
    Inference(String),
}

/// What a loaded model is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelInfo {
    /// The directory's name, e.g. `phishing-scam-detector-base`.
    pub name: String,
    /// The class names, by output index (`config.json` `id2label`).
    pub labels: Vec<String>,
    /// The longest input the model was trained with, in tokens.
    pub trained_tokens: usize,
    /// The ONNX file, relative to the model's directory.
    pub file: String,
    /// Bytes of the ONNX file.
    pub bytes: u64,
}

impl ModelInfo {
    /// The output index of a class.
    pub fn label(&self, name: &str) -> Option<usize> {
        self.labels.iter().position(|l| l == name)
    }
}

/// A sequence classifier.
pub trait TextModel: Send + Sync + 'static {
    fn info(&self) -> &ModelInfo;
    /// Class probabilities (softmax of the logits) for `text`, or for the
    /// pair `text`, `pair` (natural language inference: premise and
    /// hypothesis). `text` is cut to fit `max_tokens` tokens in all.
    /// Blocks: call it on the blocking pool.
    fn classify(
        &self,
        text: &str,
        pair: Option<&str>,
        max_tokens: usize,
    ) -> Result<Vec<f32>, ModelError>;
}

/// How to load a model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadOptions {
    /// `onnx/model_quantized.onnx` (int8 embeddings, about half the
    /// memory) rather than `onnx/model.onnx`.
    pub quantized: bool,
    /// Threads one inference may use.
    pub threads: usize,
}

impl Default for LoadOptions {
    fn default() -> Self {
        Self {
            quantized: true,
            threads: 1,
        }
    }
}

/// The ONNX file `options` select, relative to the model's directory.
pub fn onnx_file(options: &LoadOptions) -> &'static str {
    if options.quantized {
        "onnx/model_quantized.onnx"
    } else {
        "onnx/model.onnx"
    }
}

#[derive(Deserialize)]
struct Config {
    model_type: String,
    id2label: std::collections::BTreeMap<String, String>,
}

/// The class names of a `config.json`, in index order.
pub fn read_labels(dir: &Path) -> Result<Vec<String>, ModelError> {
    let path = dir.join("config.json");
    let bytes = read(&path, 1 << 20)?;
    let config: Config = serde_json::from_slice(&bytes)
        .map_err(|e| ModelError::Invalid(format!("config.json: {e}")))?;
    if config.model_type != "modernbert" {
        return Err(ModelError::Invalid(format!(
            "config.json: model type {} is not supported",
            config.model_type
        )));
    }
    let mut labels: Vec<(usize, String)> = Vec::new();
    for (index, label) in config.id2label {
        let index = index
            .parse::<usize>()
            .map_err(|_| ModelError::Invalid("config.json: id2label".into()))?;
        labels.push((index, label));
    }
    labels.sort();
    if labels.is_empty() || labels.iter().enumerate().any(|(i, (index, _))| i != *index) {
        return Err(ModelError::Invalid("config.json: id2label".into()));
    }
    Ok(labels.into_iter().map(|(_, label)| label).collect())
}

/// Reads a file of at most `limit` bytes.
pub(crate) fn read(path: &Path, limit: u64) -> Result<Vec<u8>, ModelError> {
    let error = |error: String| ModelError::Read {
        path: path.to_owned(),
        error,
    };
    let size = std::fs::metadata(path)
        .map_err(|e| error(e.to_string()))?
        .len();
    if size > limit {
        return Err(error(format!("larger than {limit} bytes")));
    }
    std::fs::read(path).map_err(|e| error(e.to_string()))
}

/// Loads the model in `dir`. Slow (seconds) and large (hundreds of MB):
/// call it on the blocking pool, once.
pub fn load(dir: &Path, options: &LoadOptions) -> Result<Arc<dyn TextModel>, ModelError> {
    #[cfg(feature = "onnx")]
    {
        Ok(Arc::new(onnx::OnnxModel::load(dir, options)?))
    }
    #[cfg(not(feature = "onnx"))]
    {
        let _ = (dir, options);
        Err(ModelError::NotBuilt)
    }
}

/// Whether this build can run models.
pub const fn available() -> bool {
    cfg!(feature = "onnx")
}

/// Softmax, stable for large logits.
pub fn softmax(logits: &[f32]) -> Vec<f32> {
    let max = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let exp: Vec<f32> = logits.iter().map(|l| (l - max).exp()).collect();
    let sum: f32 = exp.iter().sum();
    if !sum.is_finite() || sum <= 0.0 {
        return vec![0.0; logits.len()];
    }
    exp.into_iter().map(|e| e / sum).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn softmax_sums_to_one_and_survives_large_logits() {
        let p = softmax(&[1000.0, 1000.0]);
        assert!((p[0] - 0.5).abs() < 1e-6);
        let p = softmax(&[-3.82, 3.11]);
        assert!((p.iter().sum::<f32>() - 1.0).abs() < 1e-6);
        assert!(p[1] > 0.99);
        assert_eq!(softmax(&[f32::NAN]), vec![0.0]);
    }

    #[test]
    fn labels_come_in_index_order() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.json"),
            r#"{"model_type":"modernbert","id2label":{"2":"fraud","0":"legitimate","1":"spam"}}"#,
        )
        .unwrap();
        assert_eq!(
            read_labels(dir.path()).unwrap(),
            vec!["legitimate", "spam", "fraud"]
        );
        std::fs::write(
            dir.path().join("config.json"),
            r#"{"model_type":"bert","id2label":{"0":"a"}}"#,
        )
        .unwrap();
        assert!(read_labels(dir.path()).is_err());
        std::fs::write(
            dir.path().join("config.json"),
            r#"{"model_type":"modernbert","id2label":{"0":"a","2":"b"}}"#,
        )
        .unwrap();
        assert!(read_labels(dir.path()).is_err());
    }

    #[test]
    fn without_the_feature_loading_says_why() {
        if !available() {
            let error = load(Path::new("/nonexistent"), &LoadOptions::default())
                .err()
                .unwrap();
            assert!(matches!(error, ModelError::NotBuilt));
        }
    }
}
