//! Tokens for the Bayesian classifier (docs/spam-engine.md 5 bayes).
//!
//! What a message is made of, as the classifier counts it:
//!
//! - body words: runs of letters, digits and combining marks, read by hand
//!   (no regular expression), NFKC-normalised and lower-cased, 2 to 40
//!   characters; digit runs collapse to `#` (`win1000` → `win#`) and a
//!   number on its own to its length class (`#n4`). Zero-width characters
//!   and soft hyphens inside a word are dropped, so `vi\u{200b}agra` is one
//!   word. Han, Hiragana and Katakana, written without spaces, give
//!   overlapping character pairs instead;
//! - bigrams of neighbouring body words (`free money`);
//! - subject words, prefixed `s:`;
//! - URL hosts and their registrable domains, prefixed `u:`;
//! - a few header tokens: `h:fromdom:`, `h:listid:`, `h:mailer:`,
//!   `h:ctype:`.
//!
//! At most `max_tokens` distinct tokens per message, headers first, then
//! subject, links and body in reading order. Each token is hashed to 64
//! bits with SipHash-2-4 under the installation's secret key, so the
//! database never holds a word. Everything is deterministic, linear in the
//! text and bounded: the message view is bounded already, a run longer
//! than [`MAX_RUN`] characters is skipped without being normalised, and
//! the set of tokens never grows past `max_tokens`.

use crate::message::MessageView;
use siphasher::sip::SipHasher24;
use std::collections::HashSet;
use std::hash::Hasher;
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

/// Shortest and longest word kept, in characters.
pub const MIN_WORD: usize = 2;
pub const MAX_WORD: usize = 40;
/// A run of word characters longer than this is no word (base64, hashes,
/// padding) and is skipped without being looked at further.
pub const MAX_RUN: usize = 160;
/// Header values are cut to this many bytes before they become tokens.
const MAX_HEADER_TOKEN: usize = 100;

/// The length of the installation secret every learner derives its key
/// from (`SpamEngineStore::spam_token_key`).
pub const SECRET_LEN: usize = 32;

/// A key for one purpose ("bayes", "reputation", "ml-features"…) derived
/// from the installation secret: SHA-256 of a label, the purpose and the
/// secret. Learners never share a key, and never depend on the secret's
/// length.
pub fn derive_key(secret: &[u8], purpose: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"rustpost-spam-key\0");
    hash.update(purpose.as_bytes());
    hash.update([0]);
    hash.update(secret);
    hash.finalize().into()
}

/// The Bayes classifier's 16-byte SipHash key, derived from the
/// installation secret; `None` for a secret too short to be one.
pub fn key(secret: &[u8]) -> Option<[u8; 16]> {
    if secret.len() < 16 {
        return None;
    }
    let derived = derive_key(secret, "bayes");
    derived[..16].try_into().ok()
}

/// One token's hash under `key`.
pub fn hash(key: &[u8; 16], token: &str) -> u64 {
    let mut hasher = SipHasher24::new_with_key(key);
    hasher.write(token.as_bytes());
    hasher.finish()
}

/// The distinct hashes of the message's tokens, sorted.
pub fn hashes(view: &MessageView, max_tokens: usize, key: &[u8; 16]) -> Vec<u64> {
    let mut out: Vec<u64> = tokens(view, max_tokens)
        .iter()
        .map(|t| hash(key, t))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The distinct tokens of the message, in the order they were found.
pub fn tokens(view: &MessageView, max_tokens: usize) -> Vec<String> {
    let mut set = Tokens::new(max_tokens);
    header_tokens(view, &mut set);
    if !set.full() {
        words(&view.subject, |word| set.push(format!("s:{word}")));
    }
    for link in &view.links {
        if set.full() {
            break;
        }
        if !link.host.is_empty() {
            set.push(format!("u:{}", link.host));
        }
        if let Some(registrable) = &link.registrable
            && *registrable != link.host
        {
            set.push(format!("u:{registrable}"));
        }
    }
    if !set.full() {
        let mut previous: Option<String> = None;
        words(view.body_text(), |word| {
            if let Some(before) = previous.take()
                && !set.push(format!("{before} {word}"))
            {
                return false;
            }
            let more = set.push(word.clone());
            previous = Some(word);
            more
        });
    }
    set.order
}

/// A bounded set that remembers the order of insertion.
struct Tokens {
    seen: HashSet<String>,
    order: Vec<String>,
    max: usize,
}

impl Tokens {
    fn new(max: usize) -> Self {
        Self {
            seen: HashSet::new(),
            order: Vec::new(),
            max,
        }
    }

    fn full(&self) -> bool {
        self.order.len() >= self.max
    }

    /// Adds `token`; `false` once the set is full (stop looking).
    fn push(&mut self, token: String) -> bool {
        if self.full() {
            return false;
        }
        if self.seen.insert(token.clone()) {
            self.order.push(token);
        }
        !self.full()
    }
}

fn header_tokens(view: &MessageView, set: &mut Tokens) {
    let author = view.author().or(view.from.first());
    if let Some(domain) = author.and_then(|a| a.domain()) {
        set.push(format!("h:fromdom:{}", header_value(domain)));
    }
    if let Some(list) = view.field("list-id") {
        // `Name <id.example.org>`: the id is what identifies the list.
        let id = match (list.rfind('<'), list.rfind('>')) {
            (Some(open), Some(close)) if open < close => &list[open + 1..close],
            _ => list,
        };
        let id = header_value(id);
        if !id.is_empty() {
            set.push(format!("h:listid:{id}"));
        }
    }
    let mailer = view.field("x-mailer").or(view.field("user-agent"));
    if let Some(mailer) = mailer {
        // The product, without its version: `Microsoft Outlook 16.0` →
        // `microsoft`, `outlook`.
        let mut product = String::new();
        words(mailer, |word| {
            if word.contains('#') {
                return false;
            }
            if !product.is_empty() {
                product.push(' ');
            }
            product.push_str(&word);
            product.len() < 40
        });
        if !product.is_empty() {
            set.push(format!("h:mailer:{product}"));
        }
    }
    if let Some(content_type) = view.field("content-type") {
        let kind = content_type.split(';').next().unwrap_or("");
        let kind = header_value(kind);
        if !kind.is_empty() {
            set.push(format!("h:ctype:{kind}"));
        }
    }
}

/// A header value as a token: trimmed, lower case, cut.
fn header_value(value: &str) -> String {
    crate::url::cut(value.trim(), MAX_HEADER_TOKEN).to_lowercase()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Word,
    Cjk,
    /// Inside a word but not part of it: zero-width characters, soft
    /// hyphens.
    Ignorable,
    Other,
}

fn class(c: char) -> Class {
    if is_cjk(c) {
        Class::Cjk
    } else if c.is_alphanumeric() || is_combining_mark(c) {
        Class::Word
    } else if matches!(
        c,
        '\u{00ad}' | '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{2060}' | '\u{feff}'
    ) {
        Class::Ignorable
    } else {
        Class::Other
    }
}

/// Han, Hiragana, Katakana: written without spaces between words.
fn is_cjk(c: char) -> bool {
    matches!(c as u32,
        0x3040..=0x30ff      // Hiragana, Katakana
        | 0x3400..=0x4dbf    // CJK Extension A
        | 0x4e00..=0x9fff    // CJK Unified Ideographs
        | 0xf900..=0xfaff    // Compatibility Ideographs
        | 0x20000..=0x2fa1f  // Extensions B-F, compatibility supplement
    )
}

/// Calls `emit` with each word of `text`, in order, until it returns
/// `false`. Linear in `text`; every word it builds is at most
/// [`MAX_RUN`] characters before normalisation.
pub fn words(text: &str, mut emit: impl FnMut(String) -> bool) {
    let mut run = String::new();
    let mut run_chars = 0usize;
    let mut too_long = false;
    let mut cjk_previous: Option<char> = None;
    for c in text.chars() {
        let kind = class(c);
        if kind != Class::Cjk {
            cjk_previous = None;
        }
        match kind {
            Class::Word => {
                run_chars += 1;
                if run_chars > MAX_RUN {
                    too_long = true;
                    run.clear();
                } else if !too_long {
                    run.push(c);
                }
            }
            Class::Ignorable => {}
            Class::Cjk => {
                if !finish(&mut run, &mut run_chars, &mut too_long, &mut emit) {
                    return;
                }
                if let Some(before) = cjk_previous {
                    let pair: String = [before, c].iter().collect::<String>().nfkc().collect();
                    if !emit(pair) {
                        return;
                    }
                }
                cjk_previous = Some(c);
            }
            Class::Other => {
                if !finish(&mut run, &mut run_chars, &mut too_long, &mut emit) {
                    return;
                }
            }
        }
    }
    finish(&mut run, &mut run_chars, &mut too_long, &mut emit);
}

/// Ends the current run: normalises it and emits it if it is a word.
fn finish(
    run: &mut String,
    run_chars: &mut usize,
    too_long: &mut bool,
    emit: &mut impl FnMut(String) -> bool,
) -> bool {
    let skip = *too_long || run.is_empty();
    *run_chars = 0;
    *too_long = false;
    if skip {
        run.clear();
        return true;
    }
    let word = normalize(run);
    run.clear();
    match word {
        Some(word) => emit(word),
        None => true,
    }
}

/// NFKC, lower case, digits collapsed; `None` if the result is too short
/// or too long to be a word.
fn normalize(run: &str) -> Option<String> {
    let folded: String = run.nfkc().flat_map(char::to_lowercase).collect();
    let chars = folded.chars().filter(|c| !is_combining_mark(*c)).count();
    if !(MIN_WORD..=MAX_WORD).contains(&chars) {
        return None;
    }
    if folded.chars().all(|c| c.is_numeric()) {
        return Some(format!("#n{}", chars.min(10)));
    }
    let mut out = String::with_capacity(folded.len());
    let mut in_digits = false;
    for c in folded.chars() {
        if c.is_numeric() {
            if !in_digits {
                out.push('#');
            }
            in_digits = true;
        } else if c.is_alphanumeric() || is_combining_mark(c) {
            out.push(c);
            in_digits = false;
        } else if !c.is_whitespace() {
            // NFKC turned one character into punctuation (`½` → `1⁄2`):
            // keep it, it is still one word. Spaces it made (`ﷺ`) go, so
            // a word never holds one.
            out.push(c);
            in_digits = false;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Limits;

    fn all_words(text: &str) -> Vec<String> {
        let mut out = Vec::new();
        words(text, |w| {
            out.push(w);
            true
        });
        out
    }

    fn view(raw: &str) -> MessageView {
        MessageView::parse(raw.as_bytes(), &Limits::default())
    }

    #[test]
    fn words_are_folded_and_numbers_collapse() {
        assert_eq!(
            all_words("FREE Money!! Win 1000 dollars at win1000.example, a x"),
            [
                "free", "money", "win", "#n4", "dollars", "at", "win#", "example"
            ]
        );
        // NFKC: full-width letters and ligatures become plain ones.
        assert_eq!(all_words("ＦＲＥＥ ﬁnance"), ["free", "finance"]);
        // Accents are kept; decomposed and composed forms agree.
        assert_eq!(all_words("Café cafe\u{301}"), ["café", "café"]);
        // Zero-width characters do not split a word.
        assert_eq!(all_words("vi\u{200b}ag\u{ad}ra"), ["viagra"]);
        assert_eq!(all_words("Größe ΑΘΗΝΑ"), ["größe", "αθηνα"]);
    }

    #[test]
    fn long_runs_and_short_words_are_skipped() {
        let long = "a".repeat(41);
        assert!(all_words(&long).is_empty());
        let huge = format!("{} ok", "b".repeat(1_000_000));
        assert_eq!(all_words(&huge), ["ok"]);
        assert!(all_words("a b c 1 2").is_empty());
        assert_eq!(all_words(&"x".repeat(40)).len(), 1);
    }

    #[test]
    fn han_and_kana_give_character_pairs() {
        assert_eq!(all_words("無料で"), ["無料", "料で"]);
        assert_eq!(all_words("abc無料"), ["abc", "無料"]);
    }

    #[test]
    fn a_message_gives_every_kind_of_token() {
        let v = view(
            "From: Shop <deals@Shop.Example>\r\nSubject: Cheap pills\r\n\
             List-Id: Deals <deals.shop.example>\r\nX-Mailer: MassMailer 3.2\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\r\n\
             Buy cheap pills at http://www.pills.example.co.uk/buy now\r\n",
        );
        let tokens = tokens(&v, 1000);
        for want in [
            "h:fromdom:shop.example",
            "h:listid:deals.shop.example",
            "h:mailer:massmailer",
            "h:ctype:text/plain",
            "s:cheap",
            "s:pills",
            "u:www.pills.example.co.uk",
            "u:example.co.uk",
            "buy",
            "buy cheap",
            "cheap pills",
            "now",
        ] {
            assert!(tokens.iter().any(|t| t == want), "{want} in {tokens:?}");
        }
    }

    #[test]
    fn tokens_are_bounded_distinct_and_deterministic() {
        let mut body = String::new();
        for i in 0..5000 {
            body.push_str(&format!(
                "w{} ",
                ["a", "b", "c", "d", "e"][i % 5].repeat(1 + i % 30)
            ));
            body.push_str(&format!("x{i:x}y "));
        }
        let raw = format!("Subject: s\r\n\r\n{body}");
        let v = view(&raw);
        let tokens = tokens(&v, 300);
        assert_eq!(tokens.len(), 300);
        let distinct: HashSet<_> = tokens.iter().collect();
        assert_eq!(distinct.len(), 300);
        let key = [7u8; 16];
        let a = hashes(&v, 300, &key);
        assert_eq!(a, hashes(&v, 300, &key));
        assert!(a.windows(2).all(|w| w[0] < w[1]));
        assert_ne!(a, hashes(&v, 300, &[8u8; 16]), "the key changes every hash");
    }

    #[test]
    fn hashing_is_siphash_2_4() {
        // Reference vector: SipHash-2-4 with key 00..0f of the empty
        // message (the paper's appendix).
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        assert_eq!(hash(&key, ""), 0x726f_db47_dd0e_0e31);
        // The key is derived from the installation secret, never the
        // secret itself, and the same secret always gives the same key.
        assert_eq!(super::key(&[1; 15]), None);
        let derived = super::key(&[1; 32]).unwrap();
        assert_ne!(derived, [1; 16]);
        assert_eq!(super::key(&[1; 32]), Some(derived));
        assert_ne!(super::key(&[2; 32]), Some(derived));
    }

    #[test]
    fn adversarial_text_stays_linear_and_bounded() {
        // Many combining marks, expanding NFKC characters, zero-width runs.
        let mut text = String::new();
        for _ in 0..20_000 {
            text.push_str("e\u{301}\u{301}\u{301} ﷺ \u{200b}\u{200b} ");
        }
        let started = std::time::Instant::now();
        let mut count = 0;
        words(&text, |_| {
            count += 1;
            true
        });
        assert!(count > 0);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
}
