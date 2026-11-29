//! Binary placeholders (docs/contacts.md 2.6): large `PHOTO`, `LOGO`,
//! `SOUND` and `KEY` lines are kept in the blob store, and the stored text
//! holds `X-RUSTPOST-BLOB:<n>` in their place.

use crate::{Card, Line, PLACEHOLDER};

/// The properties whose lines may move to the blob store.
const BINARY_PROPS: [&str; 4] = ["PHOTO", "LOGO", "SOUND", "KEY"];

/// Lines longer than this (as written, folds included) move to the blob
/// store.
pub const BLOB_THRESHOLD: usize = 8 * 1024;

impl Card {
    /// Moves binary lines whose written text (folded as received) is
    /// longer than `threshold` octets out of the card. Each becomes a
    /// placeholder line `X-RUSTPOST-BLOB:<n>`, and its exact text (without
    /// the final CRLF) is returned at index `n`.
    pub fn extract_binaries(&mut self, threshold: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for line in &mut self.lines {
            if !BINARY_PROPS.iter().any(|p| line.is(p)) {
                continue;
            }
            let text = line.written();
            if text.len() <= threshold {
                continue;
            }
            let n = out.len();
            out.push(text.into_bytes());
            *line = Line::new(PLACEHOLDER, n.to_string());
        }
        out
    }

    /// Puts the lines back: each placeholder line of `text` (as
    /// [`Card::to_text`] writes it) is replaced by `blobs[n]`. Placeholders
    /// without a blob are left as they are.
    pub fn expand_binaries(text: &str, blobs: &[Vec<u8>]) -> String {
        let extra: usize = blobs.iter().map(Vec::len).sum();
        let mut out = String::with_capacity(text.len() + extra);
        for piece in text.split_inclusive("\r\n") {
            let body = piece.strip_suffix("\r\n").unwrap_or(piece);
            if let Some(n) = placeholder_index(body)
                && let Some(blob) = blobs.get(n)
            {
                out.push_str(&String::from_utf8_lossy(blob));
                out.push_str("\r\n");
                continue;
            }
            out.push_str(piece);
        }
        out
    }
}

/// `n` when `line` is a placeholder line `X-RUSTPOST-BLOB:<n>`.
pub fn placeholder_index(line: &str) -> Option<usize> {
    let rest = line.strip_prefix(PLACEHOLDER)?.strip_prefix(':')?;
    rest.parse().ok()
}

/// How many placeholder lines `text` has.
pub fn placeholder_count(text: &str) -> usize {
    text.split("\r\n")
        .filter(|l| placeholder_index(l).is_some())
        .count()
}
