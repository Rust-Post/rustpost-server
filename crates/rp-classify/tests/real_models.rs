//! Checks against the real model files. Ignored by default: they need the
//! models on disk (`rustpost models fetch`), in the directory that
//! `RUSTPOST_MODEL_DIR` names, with the two models as subdirectories:
//!
//! ```text
//! RUSTPOST_MODEL_DIR=/var/lib/rustpost/models \
//!     cargo test -p rp-classify --features onnx --release -- --ignored --nocapture
//! ```

use rp_classify::tokenizer::Tokenizer;
use std::path::PathBuf;

fn model_dir(name: &str) -> PathBuf {
    let root = std::env::var("RUSTPOST_MODEL_DIR")
        .expect("RUSTPOST_MODEL_DIR names the directory with the models");
    PathBuf::from(root).join(name)
}

fn tokenizer(name: &str) -> Tokenizer {
    let bytes = std::fs::read(model_dir(name).join("tokenizer.json")).unwrap();
    Tokenizer::from_json(&bytes).unwrap()
}

/// Ids the Hugging Face `tokenizers` library gives for these texts.
#[test]
#[ignore = "needs the model files"]
fn the_tokenizer_matches_the_reference_library() {
    for name in ["multilingual-zeroshot-small", "phishing-scam-detector-base"] {
        let t = tokenizer(name);
        assert_eq!(t.vocab_size(), 256_000);
        assert_eq!(
            t.encode_pair(
                "Your invoice INV-2026-118 for December is attached. Total due: 120.50 EUR by January 10.",
                "This example is an invoice or bill.",
                1024
            ),
            vec![
                2, 3883, 42529, 100845, 235290, 235284, 235276, 235284, 235318, 235290, 235274,
                235274, 235321, 604, 5824, 603, 12412, 235265, 8856, 3402, 235292, 235248,
                235274, 235284, 235276, 235265, 235308, 235276, 34228, 731, 5468, 235248, 235274,
                235276, 235265, 1, 1417, 3287, 603, 671, 42529, 689, 9350, 235265, 1
            ]
        );
        assert_eq!(
            t.encode_pair(
                "Hola Ana, ¿quedamos el sábado para cenar? Un abrazo.",
                "This example is a personal message.",
                1024
            ),
            vec![
                2, 98270, 15769, 235269, 6742, 70405, 5264, 822, 48095, 1301, 232022, 235336, 2132,
                61559, 235265, 1, 1417, 3287, 603, 476, 3749, 3969, 235265, 1
            ]
        );
    }
    // More texts, when a reference file made with the library is given:
    // [{"text": ..., "ids": [...]}] without special tokens.
    if let Ok(path) = std::env::var("RUSTPOST_TOKENIZER_REFERENCE") {
        let t = tokenizer("multilingual-zeroshot-small");
        let cases: Vec<serde_json::Value> =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let mut differ = 0;
        for case in &cases {
            let text = case["text"].as_str().unwrap();
            let want: Vec<u32> = case["ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_u64().unwrap() as u32)
                .collect();
            let long_word = text
                .split(' ')
                .any(|w| w.chars().count() > rp_classify::tokenizer::MAX_WORD_CHARS);
            let got = t.encode(text, usize::MAX);
            if got != want && !long_word {
                differ += 1;
                eprintln!("{text:?}\n  library {want:?}\n  ours    {got:?}");
            }
        }
        eprintln!("{} texts, {differ} differ", cases.len());
        assert_eq!(differ, 0);
    }
}

/// The probabilities ONNX Runtime 1.32 gives for the same inputs.
#[cfg(feature = "onnx")]
#[test]
#[ignore = "needs the model files"]
fn inference_agrees_with_onnx_runtime() {
    use rp_classify::{LoadOptions, load, softmax};
    let close = |got: &[f32], logits: &[f32]| {
        let want = softmax(logits);
        assert!(
            got.iter().zip(&want).all(|(g, w)| (g - w).abs() < 1e-3),
            "{got:?} != {want:?}"
        );
    };
    let options = LoadOptions::default();
    let started = std::time::Instant::now();
    let nli = load(&model_dir("multilingual-zeroshot-small"), &options).unwrap();
    eprintln!("zero-shot model loaded in {:?}", started.elapsed());
    assert_eq!(nli.info().labels, ["not_entailment", "entailment"]);
    assert_eq!(nli.info().trained_tokens, 1024);
    let got = nli
        .classify(
            "Your invoice INV-2026-118 for December is attached. Total due: 120.50 EUR by January 10.",
            Some("This example is an invoice or bill."),
            512,
        )
        .unwrap();
    close(&got, &[-3.820_968_6, 3.105_855_5]);

    let started = std::time::Instant::now();
    let scam = load(&model_dir("phishing-scam-detector-base"), &options).unwrap();
    eprintln!("phishing model loaded in {:?}", started.elapsed());
    assert_eq!(scam.info().labels, ["legitimate", "spam", "fraud"]);
    assert_eq!(scam.info().trained_tokens, 384);
    let got = scam
        .classify(
            "Dear customer, your account statement for November is ready. Please review the \
             transactions and contact us if you notice anything unusual. ",
            None,
            384,
        )
        .unwrap();
    close(&got, &[3.655_490_6, -3.158_761, -2.261_166]);
}
