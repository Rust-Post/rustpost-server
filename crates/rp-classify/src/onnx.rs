//! Inference with tract (pure Rust ONNX), docs/classify.md 3.

use crate::tokenizer::Tokenizer;
use crate::{LoadOptions, ModelError, ModelInfo, TextModel, onnx_file, read, read_labels, softmax};
use std::path::Path;
use tract_linalg::multithread::{Executor, multithread_tract_scope};
use tract_onnx::prelude::*;

/// The largest ONNX file read.
const MAX_ONNX_BYTES: u64 = 4 << 30;
/// The largest tokenizer.json read.
const MAX_TOKENIZER_BYTES: u64 = 128 << 20;

pub(crate) struct OnnxModel {
    info: ModelInfo,
    tokenizer: Tokenizer,
    plan: std::sync::Arc<TypedRunnableModel>,
    executor: Executor,
}

fn invalid(what: &str, error: impl std::fmt::Display) -> ModelError {
    ModelError::Invalid(format!("{what}: {error}"))
}

impl OnnxModel {
    pub(crate) fn load(dir: &Path, options: &LoadOptions) -> Result<OnnxModel, ModelError> {
        let labels = read_labels(dir)?;
        let tokenizer =
            Tokenizer::from_json(&read(&dir.join("tokenizer.json"), MAX_TOKENIZER_BYTES)?)?;
        let file = onnx_file(options);
        let path = dir.join(file);
        let bytes = std::fs::metadata(&path)
            .map_err(|e| ModelError::Read {
                path: path.clone(),
                error: e.to_string(),
            })?
            .len();
        if bytes > MAX_ONNX_BYTES {
            return Err(invalid(file, "too large"));
        }
        // The files' shape annotations name the batch and sequence
        // dimensions in ways tract cannot unify; the facts set here are
        // the ones that count.
        let mut model = tract_onnx::onnx()
            .with_ignore_value_info(true)
            .with_ignore_output_shapes(true)
            .model_for_path(&path)
            .map_err(|e| invalid(file, e))?;
        let names: Vec<String> = model
            .input_outlets()
            .map_err(|e| invalid(file, e))?
            .iter()
            .map(|o| model.node(o.node).name.clone())
            .collect();
        if names != ["input_ids", "attention_mask"] {
            return Err(invalid(file, format!("unexpected inputs {names:?}")));
        }
        let sequence = model.symbols.sym("S");
        for input in 0..2 {
            model
                .set_input_fact(
                    input,
                    i64::fact([1.to_dim(), sequence.clone().into()]).into(),
                )
                .map_err(|e| invalid(file, e))?;
        }
        let plan = model
            .into_optimized()
            .and_then(|m| m.into_runnable())
            .map_err(|e| invalid(file, e))?;
        let executor = if options.threads > 1 {
            Executor::multithread_with_name(options.threads, "rp-classify")
        } else {
            Executor::SingleThread
        };
        let name = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let trained_tokens = tokenizer.max_length().unwrap_or(512);
        let model = OnnxModel {
            info: ModelInfo {
                name,
                labels,
                trained_tokens,
                file: file.to_owned(),
                bytes,
            },
            tokenizer,
            plan,
            executor,
        };
        // One inference now: a graph that loads but cannot run, or answers
        // with the wrong number of classes, fails here and not on mail.
        model.classify("Hello.", Some("This is a test."), 16)?;
        Ok(model)
    }
}

impl TextModel for OnnxModel {
    fn info(&self) -> &ModelInfo {
        &self.info
    }

    fn classify(
        &self,
        text: &str,
        pair: Option<&str>,
        max_tokens: usize,
    ) -> Result<Vec<f32>, ModelError> {
        let max = max_tokens.clamp(8, self.info.trained_tokens.max(8));
        let ids = match pair {
            Some(pair) => self.tokenizer.encode_pair(text, pair, max),
            None => self.tokenizer.encode_single(text, max),
        };
        let n = ids.len();
        let ids: Vec<i64> = ids.into_iter().map(i64::from).collect();
        let ids = tract_ndarray::Array2::from_shape_vec((1, n), ids)
            .map_err(|e| ModelError::Inference(e.to_string()))?;
        let mask = tract_ndarray::Array2::<i64>::ones((1, n));
        let outputs = multithread_tract_scope(self.executor.clone(), || {
            self.plan
                .run(tvec!(ids.into_tensor().into(), mask.into_tensor().into()))
        })
        .map_err(|e| ModelError::Inference(e.to_string()))?;
        let logits = outputs
            .first()
            .ok_or_else(|| ModelError::Inference("no output".into()))?
            .to_plain_array_view::<f32>()
            .map_err(|e| ModelError::Inference(e.to_string()))?
            .iter()
            .copied()
            .collect::<Vec<f32>>();
        if logits.len() != self.info.labels.len() {
            return Err(ModelError::Inference(format!(
                "{} outputs for {} classes",
                logits.len(),
                self.info.labels.len()
            )));
        }
        Ok(softmax(&logits))
    }
}
