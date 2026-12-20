//! A byte-pair encoding tokenizer for the `tokenizer.json` files of the
//! mmBERT models (docs/classify.md 3): a Gemma-style BPE with byte
//! fallback, `▁` for spaces and a Metaspace pre-tokenizer.
//!
//! It reads exactly the configuration those files have and refuses any
//! other, so a model whose tokenizer works differently fails to load
//! instead of being fed ids it was not trained on. Differences from the
//! Hugging Face `tokenizers` library, on purpose:
//!
//! - Special tokens (`<bos>`, `<eos>`, `<mask>`, ...) written in a
//!   message are ordinary text here. The library would turn them into
//!   their ids, which lets a sender inject separators into the pair the
//!   model sees. The other added tokens (runs of newlines and tabs, HTML
//!   table tags, `<unused0>`) are matched as the library matches them.
//! - A word longer than [`MAX_WORD_CHARS`] characters is cut there; such
//!   words are base64 or garbage, and BPE on them is quadratic.

use serde::Deserialize;
use std::collections::HashMap;

/// Characters of one pre-token that are encoded; the rest is dropped.
pub const MAX_WORD_CHARS: usize = 256;

const SPACE: char = '\u{2581}';

#[derive(Debug, thiserror::Error)]
pub enum TokenizerError {
    #[error("tokenizer.json is not valid: {0}")]
    Json(String),
    #[error("tokenizer.json uses something this tokenizer does not implement: {0}")]
    Unsupported(String),
}

/// A loaded tokenizer.
pub struct Tokenizer {
    vocab: HashMap<String, u32>,
    /// `(left, right)` → `(rank, merged)`.
    merges: HashMap<(u32, u32), (u32, u32)>,
    /// `<0x00>` .. `<0xFF>`, those the vocabulary has.
    bytes: [Option<u32>; 256],
    unk: u32,
    bos: u32,
    eos: u32,
    /// The length the file truncates to: what the model was trained with.
    max_length: Option<usize>,
    /// Added tokens that are not special, by first character, longest
    /// first: they split the text before anything else happens.
    added: HashMap<char, Vec<(String, u32)>>,
}

#[derive(Deserialize)]
struct File {
    #[serde(default)]
    added_tokens: Vec<AddedToken>,
    #[serde(default)]
    truncation: Option<Truncation>,
    normalizer: Option<serde_json::Value>,
    pre_tokenizer: Option<serde_json::Value>,
    post_processor: Option<serde_json::Value>,
    model: Model,
}

#[derive(Deserialize)]
struct AddedToken {
    id: u32,
    content: String,
    special: bool,
    #[serde(default)]
    normalized: bool,
    #[serde(default)]
    lstrip: bool,
    #[serde(default)]
    rstrip: bool,
    #[serde(default)]
    single_word: bool,
}

#[derive(Deserialize)]
struct Truncation {
    max_length: usize,
}

#[derive(Deserialize)]
struct Model {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    dropout: Option<f64>,
    unk_token: Option<String>,
    #[serde(default)]
    continuing_subword_prefix: Option<String>,
    #[serde(default)]
    end_of_word_suffix: Option<String>,
    #[serde(default)]
    byte_fallback: bool,
    #[serde(default)]
    ignore_merges: bool,
    vocab: HashMap<String, u32>,
    merges: Vec<Merge>,
}

/// A merge, as `["a", "b"]` (current files) or `"a b"` (older ones).
#[derive(Deserialize)]
#[serde(untagged)]
enum Merge {
    Pair(String, String),
    Joined(String),
}

impl Tokenizer {
    /// Reads a `tokenizer.json`.
    pub fn from_json(bytes: &[u8]) -> Result<Tokenizer, TokenizerError> {
        let file: File =
            serde_json::from_slice(bytes).map_err(|e| TokenizerError::Json(e.to_string()))?;
        check_configuration(&file)?;
        let max_length = file.truncation.map(|t| t.max_length);
        let mut added: HashMap<char, Vec<(String, u32)>> = HashMap::new();
        for token in file.added_tokens.into_iter().filter(|t| !t.special) {
            if token.normalized || token.lstrip || token.rstrip || token.single_word {
                return Err(TokenizerError::Unsupported(format!(
                    "options of the added token {:?}",
                    token.content
                )));
            }
            if let Some(first) = token.content.chars().next() {
                added
                    .entry(first)
                    .or_default()
                    .push((token.content, token.id));
            }
        }
        for tokens in added.values_mut() {
            tokens.sort_by_key(|(content, _)| std::cmp::Reverse(content.len()));
        }
        let model = file.model;
        let unsupported = |what: &str| Err(TokenizerError::Unsupported(what.to_owned()));
        if model.kind != "BPE" {
            return unsupported(&format!("model type {}", model.kind));
        }
        if model.dropout.is_some_and(|d| d > 0.0)
            || model.continuing_subword_prefix.is_some()
            || model.end_of_word_suffix.is_some()
            || model.ignore_merges
            || !model.byte_fallback
        {
            return unsupported("BPE options other than byte fallback");
        }
        let vocab = model.vocab;
        let id = |token: &str| {
            vocab
                .get(token)
                .copied()
                .ok_or_else(|| TokenizerError::Unsupported(format!("no {token} token")))
        };
        let unk = id(model.unk_token.as_deref().unwrap_or("<unk>"))?;
        let bos = id("<bos>")?;
        let eos = id("<eos>")?;
        let mut bytes = [None; 256];
        for (byte, slot) in bytes.iter_mut().enumerate() {
            *slot = vocab.get(&format!("<0x{byte:02X}>")).copied();
        }
        let mut merges = HashMap::with_capacity(model.merges.len());
        for (rank, merge) in model.merges.into_iter().enumerate() {
            let (left, right) = match merge {
                Merge::Pair(left, right) => (left, right),
                Merge::Joined(text) => match text.split_once(' ') {
                    Some((l, r)) => (l.to_owned(), r.to_owned()),
                    None => return Err(TokenizerError::Json(format!("merge {text:?}"))),
                },
            };
            let (Some(&l), Some(&r), Some(&merged)) = (
                vocab.get(&left),
                vocab.get(&right),
                vocab.get(&format!("{left}{right}")),
            ) else {
                // The library refuses such a file too.
                return Err(TokenizerError::Json(format!(
                    "merge {left:?} {right:?} is not in the vocabulary"
                )));
            };
            let rank = u32::try_from(rank).unwrap_or(u32::MAX);
            merges.entry((l, r)).or_insert((rank, merged));
        }
        Ok(Tokenizer {
            vocab,
            merges,
            bytes,
            unk,
            bos,
            eos,
            max_length,
            added,
        })
    }

    /// The length the file truncates to, if it says.
    pub fn max_length(&self) -> Option<usize> {
        self.max_length
    }

    pub fn vocab_size(&self) -> usize {
        self.vocab.len()
    }

    /// The ids of `text` without special tokens, at most `max` of them.
    pub fn encode(&self, text: &str, max: usize) -> Vec<u32> {
        let mut ids = Vec::new();
        if max == 0 {
            return ids;
        }
        // Added tokens split the text into sections first, leftmost and
        // longest first; each section is then encoded on its own.
        let mut section = 0;
        let mut at = 0;
        while at < text.len() {
            let rest = &text[at..];
            let Some(first) = rest.chars().next() else {
                break;
            };
            let found = self.added.get(&first).and_then(|tokens| {
                tokens
                    .iter()
                    .find(|(content, _)| rest.starts_with(content.as_str()))
            });
            match found {
                Some((content, id)) => {
                    self.encode_section(&text[section..at], &mut ids, max);
                    ids.push(*id);
                    at += content.len();
                    section = at;
                    if ids.len() >= max {
                        break;
                    }
                }
                None => at += first.len_utf8(),
            }
        }
        if ids.len() < max {
            self.encode_section(&text[section..], &mut ids, max);
        }
        ids.truncate(max);
        ids
    }

    fn encode_section(&self, text: &str, ids: &mut Vec<u32>, max: usize) {
        if text.is_empty() || ids.len() >= max {
            return;
        }
        // Normalizer: spaces become `▁`. Pre-tokenizer: one `▁` in front
        // unless there is one, then split before every `▁`.
        let mut normalized = String::with_capacity(text.len() + 3);
        if !text.starts_with([' ', SPACE]) {
            normalized.push(SPACE);
        }
        normalized.extend(text.chars().map(|c| if c == ' ' { SPACE } else { c }));
        let mut start = 0;
        for (at, c) in normalized.char_indices() {
            if c == SPACE && at > start {
                self.encode_word(&normalized[start..at], ids);
                if ids.len() >= max {
                    return;
                }
                start = at;
            }
        }
        self.encode_word(&normalized[start..], ids);
    }

    /// `<bos> text <eos>`, `text` cut to fit `max` ids in all.
    pub fn encode_single(&self, text: &str, max: usize) -> Vec<u32> {
        let mut ids = vec![self.bos];
        ids.extend(self.encode(text, max.saturating_sub(2)));
        ids.push(self.eos);
        ids
    }

    /// `<bos> text <eos> pair <eos>`; `text` is cut so that the whole fits
    /// `max` ids (`pair`, the hypothesis, is never cut).
    pub fn encode_pair(&self, text: &str, pair: &str, max: usize) -> Vec<u32> {
        let second = self.encode(pair, usize::MAX);
        let room = max.saturating_sub(3 + second.len());
        let mut ids = vec![self.bos];
        ids.extend(self.encode(text, room));
        ids.push(self.eos);
        ids.extend(second);
        ids.push(self.eos);
        ids
    }

    fn encode_word(&self, word: &str, out: &mut Vec<u32>) {
        let mut symbols: Vec<u32> = Vec::with_capacity(word.len());
        let mut buffer = [0u8; 4];
        let mut last_unknown = false;
        for c in word.chars().take(MAX_WORD_CHARS) {
            let text = c.encode_utf8(&mut buffer);
            if let Some(&id) = self.vocab.get(&*text) {
                symbols.push(id);
                last_unknown = false;
            } else if let Some(bytes) = text
                .bytes()
                .map(|b| self.bytes[usize::from(b)])
                .collect::<Option<Vec<u32>>>()
            {
                symbols.extend(bytes);
                last_unknown = false;
            } else if !last_unknown {
                // A byte without a token: one `<unk>` for the run (fuse_unk).
                symbols.push(self.unk);
                last_unknown = true;
            }
        }
        // Merge the adjacent pair of the lowest rank, leftmost first, until
        // no pair merges: what the library's priority queue does.
        loop {
            let mut best: Option<(u32, usize, u32)> = None;
            for (i, pair) in symbols.windows(2).enumerate() {
                if let Some(&(rank, merged)) = self.merges.get(&(pair[0], pair[1]))
                    && best.is_none_or(|(r, _, _)| rank < r)
                {
                    best = Some((rank, i, merged));
                }
            }
            let Some((_, i, merged)) = best else {
                break;
            };
            symbols[i] = merged;
            symbols.remove(i + 1);
        }
        out.extend(symbols);
    }
}

/// Accepts only the normalizer, pre-tokenizer and post-processor this
/// tokenizer implements.
fn check_configuration(file: &File) -> Result<(), TokenizerError> {
    use serde_json::json;
    let unsupported = |what: &str| Err(TokenizerError::Unsupported(what.to_owned()));
    let replace = json!({ "type": "Replace", "pattern": { "String": " " }, "content": "\u{2581}" });
    if file.normalizer.as_ref() != Some(&replace) {
        return unsupported("the normalizer");
    }
    let pre = file.pre_tokenizer.as_ref();
    let pre_ok = pre.is_some_and(|p| {
        p["type"] == "Metaspace"
            && p["replacement"] == "\u{2581}"
            && p["prepend_scheme"] == "always"
            && p["split"] == true
    });
    if !pre_ok {
        return unsupported("the pre-tokenizer");
    }
    let post = file.post_processor.as_ref();
    let post_ok = post.is_some_and(|p| {
        p["type"] == "TemplateProcessing"
            && p["single"]
                == json!([
                    { "SpecialToken": { "id": "<bos>", "type_id": 0 } },
                    { "Sequence": { "id": "A", "type_id": 0 } },
                    { "SpecialToken": { "id": "<eos>", "type_id": 0 } }
                ])
            && p["pair"]
                == json!([
                    { "SpecialToken": { "id": "<bos>", "type_id": 0 } },
                    { "Sequence": { "id": "A", "type_id": 0 } },
                    { "SpecialToken": { "id": "<eos>", "type_id": 0 } },
                    { "Sequence": { "id": "B", "type_id": 0 } },
                    { "SpecialToken": { "id": "<eos>", "type_id": 0 } }
                ])
    });
    if !post_ok {
        return unsupported("the post-processor");
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    /// A tokenizer.json with the real structure and a tiny vocabulary.
    pub(crate) fn tiny() -> Tokenizer {
        let mut vocab = serde_json::Map::new();
        let tokens = [
            "<pad>",
            "<eos>",
            "<bos>",
            "<unk>",
            "\u{2581}",
            "h",
            "e",
            "l",
            "o",
            "w",
            "r",
            "d",
            "\u{2581}h",
            "\u{2581}he",
            "ll",
            "\u{2581}hell",
            "\u{2581}hello",
            "a",
            "aa",
        ];
        for (i, t) in tokens.iter().enumerate() {
            vocab.insert((*t).into(), json!(i));
        }
        for b in 0..=255u32 {
            vocab.insert(format!("<0x{b:02X}>"), json!(100 + b));
        }
        let file = json!({
            "normalizer": { "type": "Replace", "pattern": { "String": " " }, "content": "\u{2581}" },
            "pre_tokenizer": { "type": "Metaspace", "replacement": "\u{2581}", "prepend_scheme": "always", "split": true },
            "post_processor": {
                "type": "TemplateProcessing",
                "single": [
                    { "SpecialToken": { "id": "<bos>", "type_id": 0 } },
                    { "Sequence": { "id": "A", "type_id": 0 } },
                    { "SpecialToken": { "id": "<eos>", "type_id": 0 } }
                ],
                "pair": [
                    { "SpecialToken": { "id": "<bos>", "type_id": 0 } },
                    { "Sequence": { "id": "A", "type_id": 0 } },
                    { "SpecialToken": { "id": "<eos>", "type_id": 0 } },
                    { "Sequence": { "id": "B", "type_id": 0 } },
                    { "SpecialToken": { "id": "<eos>", "type_id": 0 } }
                ]
            },
            "model": {
                "type": "BPE", "dropout": null, "unk_token": "<unk>", "byte_fallback": true,
                "ignore_merges": false, "fuse_unk": true,
                "vocab": vocab,
                "merges": [["\u{2581}", "h"], ["\u{2581}h", "e"], ["l", "l"], "\u{2581}he ll", ["\u{2581}hell", "o"], ["a", "a"]]
            }
        });
        Tokenizer::from_json(file.to_string().as_bytes()).unwrap()
    }

    #[test]
    fn merges_by_rank_and_falls_back_to_bytes() {
        let t = tiny();
        // "▁hello" merges all the way; "▁world" has no merges after "▁".
        assert_eq!(t.encode("hello", 100), vec![16]);
        assert_eq!(t.encode("hello world", 100), vec![16, 4, 9, 8, 10, 7, 11]);
        // "ñ" is not in the vocabulary: its two UTF-8 bytes.
        assert_eq!(t.encode("ñ", 100), vec![4, 100 + 0xC3, 100 + 0xB1]);
        // Leftmost first among equal ranks: "aaa" is "aa" + "a".
        assert_eq!(t.encode("aaa", 100), vec![4, 18, 17]);
    }

    #[test]
    fn spaces_split_words_and_a_leading_space_is_not_doubled() {
        let t = tiny();
        assert_eq!(t.encode(" hello", 100), t.encode("hello", 100));
        // Two spaces: a lone "▁", then the word.
        assert_eq!(t.encode("hello  hello", 100), vec![16, 4, 16]);
    }

    #[test]
    fn pairs_keep_the_hypothesis_and_cut_the_text() {
        let t = tiny();
        let ids = t.encode_pair("hello hello hello", "hello", 6);
        assert_eq!(ids, vec![2, 16, 16, 1, 16, 1]);
        assert_eq!(t.encode_single("hello hello", 3), vec![2, 16, 1]);
        assert_eq!(t.encode("hello", 0), Vec::<u32>::new());
    }

    #[test]
    fn other_configurations_are_refused() {
        let mut file: serde_json::Value = json!({
            "normalizer": { "type": "NFKC" },
            "pre_tokenizer": null, "post_processor": null,
            "model": { "type": "BPE", "byte_fallback": true, "vocab": {}, "merges": [] }
        });
        assert!(matches!(
            Tokenizer::from_json(file.to_string().as_bytes()),
            Err(TokenizerError::Unsupported(_))
        ));
        file["normalizer"] = json!(null);
        assert!(Tokenizer::from_json(b"{").is_err());
    }
}
