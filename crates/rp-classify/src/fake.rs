//! A model that answers what it is told, for tests of the code that uses
//! models: no files, no inference.

use crate::{ModelError, ModelInfo, TextModel};
use std::sync::atomic::{AtomicUsize, Ordering};

type Answer = dyn Fn(&str, Option<&str>) -> Result<Vec<f32>, ModelError> + Send + Sync;

pub struct FakeModel {
    info: ModelInfo,
    answer: Box<Answer>,
    calls: AtomicUsize,
}

impl FakeModel {
    /// A model with `labels` whose answer for `(text, pair)` is `answer`.
    pub fn new(
        name: &str,
        labels: &[&str],
        answer: impl Fn(&str, Option<&str>) -> Result<Vec<f32>, ModelError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            info: ModelInfo {
                name: name.to_owned(),
                labels: labels.iter().map(|l| (*l).to_owned()).collect(),
                trained_tokens: 512,
                file: "onnx/model_quantized.onnx".into(),
                bytes: 0,
            },
            answer: Box::new(answer),
            calls: AtomicUsize::new(0),
        }
    }

    /// An NLI model (`not_entailment`, `entailment`) that entails a
    /// hypothesis with probability `entails(text, hypothesis)`.
    pub fn nli(entails: impl Fn(&str, &str) -> f32 + Send + Sync + 'static) -> Self {
        Self::new(
            "multilingual-zeroshot-small",
            &["not_entailment", "entailment"],
            move |text, pair| {
                let p = entails(text, pair.unwrap_or_default()).clamp(0.0, 1.0);
                Ok(vec![1.0 - p, p])
            },
        )
    }

    /// How many times it was asked.
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl TextModel for FakeModel {
    fn info(&self) -> &ModelInfo {
        &self.info
    }

    fn classify(
        &self,
        text: &str,
        pair: Option<&str>,
        _max_tokens: usize,
    ) -> Result<Vec<f32>, ModelError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        (self.answer)(text, pair)
    }
}
