//! Features for the statistical model (docs/spam-engine.md 5, "ml"): a
//! message becomes a sparse vector of hashed, signed, sublinearly counted
//! and L2-normalised features.
//!
//! The vector keeps the full 32-bit hash of each feature, so it does not
//! depend on the model's size: [`Features::fold`] maps it onto
//! `2^dimension_bits` weights. That lets the corpus outlive a change of
//! `ml.dimensionBits`. A change to what is extracted, or how, changes
//! [`EXTRACTOR_VERSION`]; samples and models of another version are not
//! mixed with this one's.
//!
//! What is extracted, in this order (the order decides what is dropped when
//! a message has more than [`MAX_FEATURES`] distinct features):
//!
//! 1. structure: HTML only, images and their share of the text, link and
//!    host counts, forms and password fields, hidden, tiny and same-colour
//!    text, scripts, attachments by sniffed kind, bulk and automation
//!    header fields, subject shape, MIME problems;
//! 2. authentication outcomes (SPF, DKIM, DMARC), when known;
//! 3. URL hosts, registrable domains and top-level domains;
//! 4. subject words, word bigrams and character 3-5-grams;
//! 5. body words and word bigrams (the first 64 KiB of the body text);
//! 6. character 3-5-grams of the first 2 KiB of the body text.
//!
//! Every feature is hashed with a secret [`FeatureKey`] (SipHash-1-3), so
//! what is stored (the corpus, the weights) holds no words: without the
//! key, a dictionary cannot tell which hash is which word or n-gram. The
//! key is derived from the installation secret with
//! [`crate::tokenize::derive_key`] and the purpose [`KEY_PURPOSE`]; a
//! model and the samples it learns from carry the key's
//! [`FeatureKey::id`], and nothing of another key is used.
//!
//! Extraction is deterministic: the same message and key give the same
//! bytes on every platform. It is bounded: at most `MAX_BODY_WORDS` body
//! words, 64 links, 2 KiB of text for character n-grams and
//! `MAX_FEATURES` features.

use crate::message::MessageView;
use rp_antispam::{AuthResults, Outcome};
use sha2::{Digest, Sha256};
use siphasher::sip::SipHasher13;
use std::collections::HashMap;
use std::hash::Hasher;

/// Bumped whenever a change to this module would give a stored message
/// other features. 2: hashes keyed with the installation secret.
pub const EXTRACTOR_VERSION: u32 = 2;
/// What the feature key is derived for.
pub const KEY_PURPOSE: &str = "ml-features";

/// The secret that features are hashed with.
#[derive(Clone, PartialEq, Eq)]
pub struct FeatureKey {
    k0: u64,
    k1: u64,
    id: u32,
}

impl std::fmt::Debug for FeatureKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FeatureKey(id {:08x})", self.id)
    }
}

impl FeatureKey {
    pub fn new(key: [u8; 32]) -> Self {
        let word = |at: usize| {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&key[at..at + 8]);
            u64::from_le_bytes(bytes)
        };
        // The id says which key, without telling anything about it.
        let mut hasher = Sha256::new();
        hasher.update(b"rustpost ml key id\0");
        hasher.update(key);
        let digest = hasher.finalize();
        Self {
            k0: word(0),
            k1: word(8),
            id: u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]),
        }
    }

    /// The model's key from the installation secret
    /// ([`crate::tokenize::derive_key`] with [`KEY_PURPOSE`]).
    pub fn from_secret(secret: &[u8]) -> Self {
        Self::new(crate::tokenize::derive_key(secret, KEY_PURPOSE))
    }

    /// Names the key in stored models and samples.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// The feature space of this extractor under this key: the extractor
    /// version in the high 32 bits, the key's id in the low ones. Stored
    /// samples and models of another space are not used.
    pub fn space(&self) -> i64 {
        (i64::from(EXTRACTOR_VERSION) << 32) | i64::from(self.id)
    }
}

/// What the corpus key is derived for.
pub const CORPUS_KEY_PURPOSE: &str = "ml-corpus";

/// The secret the corpus names messages with: a stored row says which
/// message it is only to whoever has the key, so a dump cannot confirm
/// that a known message was learned.
#[derive(Clone, PartialEq, Eq)]
pub struct CorpusKey([u8; 32]);

impl std::fmt::Debug for CorpusKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CorpusKey(..)")
    }
}

impl CorpusKey {
    /// From the installation secret ([`crate::tokenize::derive_key`] with
    /// [`CORPUS_KEY_PURPOSE`]).
    pub fn from_secret(secret: &[u8]) -> Self {
        Self(crate::tokenize::derive_key(secret, CORPUS_KEY_PURPOSE))
    }

    /// The corpus's name for a message: SHA-256 of a label, the key and
    /// the message digest (`MessageView::digest`).
    pub fn digest(&self, message_digest: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"rustpost ml corpus digest\0");
        hasher.update(self.0);
        hasher.update(message_digest);
        hasher.finalize().into()
    }
}

/// The extractor version of a feature space.
pub fn space_extractor(space: i64) -> i64 {
    space >> 32
}
/// Distinct features per message; later ones are dropped.
pub const MAX_FEATURES: usize = 4000;
/// Body text read for words, from its start.
const BODY_WORD_BYTES: usize = 64 * 1024;
const MAX_BODY_WORDS: usize = 4000;
/// Text read for character n-grams, from its start.
const CHAR_GRAM_BYTES: usize = 2048;
const MAX_LINKS: usize = 64;
const MIN_WORD_CHARS: usize = 2;
const MAX_WORD_CHARS: usize = 30;

// How much each kind of feature weighs before normalisation. Character
// n-grams are many and individually weak.
const W_STRUCTURE: f32 = 1.0;
const W_AUTH: f32 = 1.0;
const W_URL: f32 = 1.0;
const W_WORD: f32 = 1.0;
const W_BIGRAM: f32 = 0.7;
const W_CHARS: f32 = 0.35;

// One namespace byte per kind, so the same text in two places is two
// features.
const NS_STRUCTURE: u8 = b's';
const NS_AUTH: u8 = b'a';
const NS_HOST: u8 = b'h';
const NS_DOMAIN: u8 = b'd';
const NS_TLD: u8 = b't';
const NS_SUBJECT_WORD: u8 = b'W';
const NS_SUBJECT_BIGRAM: u8 = b'B';
const NS_SUBJECT_CHARS: u8 = b'C';
const NS_BODY_WORD: u8 = b'w';
const NS_BODY_BIGRAM: u8 = b'b';
const NS_BODY_CHARS: u8 = b'c';

/// The authentication outcomes the model looks at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuthFacts {
    pub spf: Option<Outcome>,
    /// The best DKIM outcome among the signatures.
    pub dkim: Option<Outcome>,
    pub dmarc: Option<Outcome>,
}

impl AuthFacts {
    /// From the verification of a message being received.
    pub fn from_results(auth: &AuthResults) -> Self {
        let dkim = auth
            .dkim
            .iter()
            .map(|d| d.result)
            .min_by_key(|o| outcome_rank(*o));
        Self {
            spf: Some(auth.spf.result),
            dkim: Some(dkim.unwrap_or(Outcome::None)),
            dmarc: Some(auth.dmarc.result),
        }
    }

    /// From a stored message: the topmost `Authentication-Results` field,
    /// which is the one this server added at delivery (forged ones are
    /// removed before it is added).
    pub fn from_view(view: &MessageView) -> Self {
        let Some(value) = view.field("authentication-results") else {
            return Self::default();
        };
        let mut facts = Self::default();
        for clause in value.split(';').skip(1) {
            let clause = clause.trim();
            let Some((method, rest)) = clause.split_once('=') else {
                continue;
            };
            let result = rest
                .split(|c: char| c.is_whitespace() || c == '(')
                .next()
                .unwrap_or("");
            let Some(outcome) = parse_outcome(result) else {
                continue;
            };
            match method.trim().to_ascii_lowercase().as_str() {
                "spf" if facts.spf.is_none() => facts.spf = Some(outcome),
                "dkim" => {
                    facts.dkim = Some(match facts.dkim {
                        Some(seen) if outcome_rank(seen) <= outcome_rank(outcome) => seen,
                        _ => outcome,
                    })
                }
                "dmarc" if facts.dmarc.is_none() => facts.dmarc = Some(outcome),
                _ => {}
            }
        }
        facts
    }
}

/// Lower is better, for picking the best of several DKIM signatures.
fn outcome_rank(outcome: Outcome) -> u8 {
    match outcome {
        Outcome::Pass => 0,
        Outcome::Neutral => 1,
        Outcome::None => 2,
        Outcome::TempError => 3,
        Outcome::SoftFail => 4,
        Outcome::PermError => 5,
        Outcome::Fail => 6,
    }
}

fn parse_outcome(text: &str) -> Option<Outcome> {
    Some(match text.to_ascii_lowercase().as_str() {
        "pass" => Outcome::Pass,
        "fail" => Outcome::Fail,
        "softfail" => Outcome::SoftFail,
        "neutral" => Outcome::Neutral,
        "none" => Outcome::None,
        "temperror" => Outcome::TempError,
        "permerror" => Outcome::PermError,
        _ => return None,
    })
}

/// A message's features: `(hash, value)` sorted by hash, each hash once,
/// values signed, finite and of unit L2 norm overall (or empty).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Features {
    entries: Vec<(u32, f32)>,
}

impl Features {
    pub fn entries(&self) -> &[(u32, f32)] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Checks what a stored sample holds: sorted, unique, finite.
    pub fn from_entries(entries: Vec<(u32, f32)>) -> Option<Self> {
        let sorted = entries.windows(2).all(|w| w[0].0 < w[1].0);
        let finite = entries.iter().all(|(_, v)| v.is_finite());
        (sorted && finite && entries.len() <= MAX_FEATURES).then_some(Self { entries })
    }

    /// The vector on `2^bits` dimensions: indices are the hashes' low bits,
    /// values of colliding features add up. Sorted by index.
    pub fn fold(&self, bits: u8) -> Vec<(u32, f32)> {
        let mask = mask(bits);
        let mut folded: Vec<(u32, f32)> =
            self.entries.iter().map(|(h, v)| (h & mask, *v)).collect();
        folded.sort_by_key(|(i, _)| *i);
        let mut out: Vec<(u32, f32)> = Vec::with_capacity(folded.len());
        for (index, value) in folded {
            match out.last_mut() {
                Some((last, sum)) if *last == index => *sum += value,
                _ => out.push((index, value)),
            }
        }
        out
    }

    /// `u32` hash and `f32` value pairs, little-endian.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.entries.len() * 8);
        for (hash, value) in &self.entries {
            out.extend_from_slice(&hash.to_le_bytes());
            out.extend_from_slice(&value.to_le_bytes());
        }
        out
    }

    /// The inverse of [`Features::to_bytes`]; `None` for anything it would
    /// not have written.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (chunks, rest) = bytes.as_chunks::<8>();
        if !rest.is_empty() {
            return None;
        }
        let entries = chunks
            .iter()
            .map(|c| {
                (
                    u32::from_le_bytes([c[0], c[1], c[2], c[3]]),
                    f32::from_le_bytes([c[4], c[5], c[6], c[7]]),
                )
            })
            .collect();
        Self::from_entries(entries)
    }
}

/// The index mask of a model with `2^bits` weights.
pub fn mask(bits: u8) -> u32 {
    if bits >= 32 {
        u32::MAX
    } else {
        (1u32 << bits) - 1
    }
}

/// A feature's 64-bit hash under `key`: SipHash-1-3 of the namespace and
/// the feature's text.
fn hash(key: &FeatureKey, namespace: u8, text: &[u8]) -> u64 {
    let mut hasher = SipHasher13::new_with_keys(key.k0, key.k1);
    hasher.write_u8(namespace);
    hasher.write(text);
    hasher.finish()
}

/// Counts features in the order they are added, up to the cap.
struct Counter<'k> {
    key: &'k FeatureKey,
    /// hash → (count, weight)
    counts: HashMap<u64, (u32, f32)>,
}

impl<'k> Counter<'k> {
    fn new(key: &'k FeatureKey) -> Self {
        Self {
            key,
            counts: HashMap::with_capacity(1024),
        }
    }

    fn add(&mut self, namespace: u8, text: &[u8], weight: f32) {
        let h = hash(self.key, namespace, text);
        if let Some((count, _)) = self.counts.get_mut(&h) {
            *count = count.saturating_add(1);
        } else if self.counts.len() < MAX_FEATURES {
            self.counts.insert(h, (1, weight));
        }
    }

    fn flag(&mut self, name: &str) {
        self.add(NS_STRUCTURE, name.as_bytes(), W_STRUCTURE);
    }

    fn flag_if(&mut self, on: bool, name: &str) {
        if on {
            self.flag(name);
        }
    }

    fn finish(self) -> Features {
        // Sublinear counts, signed by the hash's top bit; sorted by the
        // full hash first so that colliding low halves add up in a fixed
        // order.
        let mut values: Vec<(u32, u64, f32)> = self
            .counts
            .into_iter()
            .map(|(h, (count, weight))| {
                let magnitude = weight * (1.0 + (count as f32).ln());
                let sign = if h >> 63 == 1 { -1.0 } else { 1.0 };
                (h as u32, h, sign * magnitude)
            })
            .collect();
        values.sort_by_key(|(index, h, _)| (*index, *h));
        let mut entries: Vec<(u32, f32)> = Vec::with_capacity(values.len());
        for (index, _, value) in values {
            match entries.last_mut() {
                Some((last, sum)) if *last == index => *sum += value,
                _ => entries.push((index, value)),
            }
        }
        let norm = entries
            .iter()
            .map(|(_, v)| f64::from(*v) * f64::from(*v))
            .sum::<f64>()
            .sqrt();
        if norm > 0.0 {
            for (_, value) in &mut entries {
                *value = (f64::from(*value) / norm) as f32;
            }
        }
        entries.retain(|(_, v)| *v != 0.0);
        Features { entries }
    }
}

/// `n` in powers of two: 0, 1, 2, 4, 8, … 128+.
fn bucket(n: usize) -> u32 {
    if n == 0 {
        0
    } else {
        (usize::BITS - n.leading_zeros()).min(8)
    }
}

/// The longest prefix of `text` of at most `max` bytes that ends on a
/// character boundary.
fn prefix(text: &str, max: usize) -> &str {
    crate::url::cut(text, max)
}

/// Lower-case words of 2 to 30 letters or digits, digits written as `0`,
/// at most `max`.
fn words(text: &str, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut chars = 0usize;
    let flush = |word: &mut String, chars: &mut usize, out: &mut Vec<String>| {
        if (MIN_WORD_CHARS..=MAX_WORD_CHARS).contains(chars) {
            out.push(std::mem::take(word));
        } else {
            word.clear();
        }
        *chars = 0;
    };
    for c in text.chars() {
        if out.len() >= max {
            return out;
        }
        if c.is_alphanumeric() {
            if c.is_numeric() {
                word.push('0');
            } else {
                word.extend(c.to_lowercase());
            }
            chars += 1;
        } else if !word.is_empty() {
            flush(&mut word, &mut chars, &mut out);
        }
    }
    if !word.is_empty() && out.len() < max {
        flush(&mut word, &mut chars, &mut out);
    }
    out
}

/// The text for character n-grams: lower case, digits as `0`, runs of
/// white space as one space.
fn squeeze(text: &str) -> Vec<char> {
    let mut out = Vec::with_capacity(text.len());
    let mut space = true;
    for c in text.chars() {
        if c.is_whitespace() {
            if !space {
                out.push(' ');
                space = true;
            }
        } else if c.is_numeric() {
            out.push('0');
            space = false;
        } else {
            out.extend(c.to_lowercase());
            space = false;
        }
    }
    if out.last() == Some(&' ') {
        out.pop();
    }
    out
}

fn char_grams(counter: &mut Counter, namespace: u8, chars: &[char]) {
    let mut key = String::with_capacity(20);
    for start in 0..chars.len() {
        for n in 3..=5 {
            let Some(gram) = chars.get(start..start + n) else {
                break;
            };
            key.clear();
            key.extend(gram.iter());
            counter.add(namespace, key.as_bytes(), W_CHARS);
        }
    }
}

fn word_features(counter: &mut Counter, words: &[String], word_ns: u8, bigram_ns: u8) {
    for word in words {
        counter.add(word_ns, word.as_bytes(), W_WORD);
    }
    let mut key = String::with_capacity(64);
    for pair in words.windows(2) {
        key.clear();
        key.push_str(&pair[0]);
        key.push(' ');
        key.push_str(&pair[1]);
        counter.add(bigram_ns, key.as_bytes(), W_BIGRAM);
    }
}

fn structure(counter: &mut Counter, view: &MessageView, body_words: usize) {
    let html = view.html.as_ref();
    let has_text = !view.text.trim().is_empty();
    counter.flag_if(html.is_some(), "html");
    counter.flag_if(html.is_some() && !has_text, "html-only");
    counter.flag_if(html.is_none() && has_text, "text-only");
    counter.flag_if(html.is_none() && !has_text, "no-text");
    counter.flag(&format!("words:{}", bucket(body_words)));
    if let Some(h) = html {
        counter.flag(&format!("images:{}", bucket(h.images)));
        if let Some(ratio) = body_words.checked_div(h.images) {
            // Words of text per image.
            let share = match ratio {
                0..=9 => "low",
                10..=49 => "mid",
                _ => "high",
            };
            counter.flag(&format!("image-text:{share}"));
        }
        counter.flag_if(h.pixel_images > 0, "pixel");
        counter.flag_if(h.forms > 0, "form");
        counter.flag_if(h.password_fields > 0, "password");
        counter.flag_if(h.input_fields > 0, "inputs");
        counter.flag_if(!h.hidden_text.trim().is_empty(), "hidden-text");
        counter.flag_if(!h.tiny_text.trim().is_empty(), "tiny-text");
        counter.flag_if(!h.same_color_text.trim().is_empty(), "same-color");
        counter.flag_if(h.scripts > 0, "script");
        counter.flag_if(h.iframes > 0, "iframe");
        counter.flag_if(h.objects > 0, "object");
        counter.flag_if(h.meta_refresh, "meta-refresh");
        counter.flag_if(h.encoded_letters > 0, "encoded-letters");
        counter.flag_if(h.split_words > 0, "split-words");
    }
    let links = &view.links;
    counter.flag(&format!("links:{}", bucket(links.len())));
    let mut hosts: Vec<&str> = links.iter().map(|l| l.host.as_str()).collect();
    hosts.sort_unstable();
    hosts.dedup();
    counter.flag(&format!("hosts:{}", bucket(hosts.len())));
    counter.flag_if(links.iter().any(|l| l.ip.is_some()), "link-ip");
    counter.flag_if(links.iter().any(|l| l.disguised_host), "link-disguised");
    counter.flag_if(links.iter().any(|l| l.has_userinfo), "link-userinfo");
    counter.flag_if(
        links.iter().any(|l| l.scheme == "http") && !links.iter().any(|l| l.scheme == "https"),
        "http-only",
    );

    counter.flag(&format!("attachments:{}", bucket(view.attachments.len())));
    for attachment in &view.attachments {
        if attachment.inline {
            continue;
        }
        counter.flag(&format!("attachment:{}", attachment.sniffed.as_str()));
        counter.flag_if(attachment.macros, "attachment-macros");
        counter.flag_if(attachment.sniffed.is_executable(), "attachment-executable");
        counter.flag_if(attachment.sniffed.is_archive(), "attachment-archive");
    }

    counter.flag_if(view.is_bulk(), "bulk");
    counter.flag_if(view.has_field("list-unsubscribe"), "list-unsubscribe");
    counter.flag_if(view.is_automated(), "automated");
    counter.flag_if(view.message_id.is_none(), "no-message-id");
    counter.flag_if(!view.has_date, "no-date");
    counter.flag(&format!("recipients:{}", bucket(view.to_count)));
    let from_domain = view.author().and_then(|a| a.domain());
    let reply_domain = view.reply_to.first().and_then(|a| a.domain());
    counter.flag_if(
        matches!((from_domain, reply_domain), (Some(f), Some(r)) if f != r),
        "reply-to-elsewhere",
    );

    let subject = view.subject.trim();
    counter.flag_if(subject.is_empty(), "subject-empty");
    let letters: Vec<char> = subject.chars().filter(|c| c.is_alphabetic()).collect();
    let upper = letters.iter().filter(|c| c.is_uppercase()).count();
    counter.flag_if(
        letters.len() >= 5 && upper * 10 >= letters.len() * 7,
        "subject-caps",
    );
    counter.flag_if(subject.contains('!'), "subject-exclamation");
    counter.flag(&format!(
        "subject-length:{}",
        bucket(subject.chars().count())
    ));

    counter.flag_if(view.truncated, "truncated");
    let s = &view.structure;
    counter.flag(&format!("parts:{}", bucket(s.parts)));
    counter.flag(&format!("depth:{}", bucket(s.depth)));
    counter.flag_if(s.over_limit, "mime-over-limit");
    counter.flag_if(s.empty_alternative, "empty-alternative");
    for problem in &s.problems {
        counter.flag(&format!("mime-problem:{problem}"));
    }
}

fn authentication(counter: &mut Counter, auth: &AuthFacts) {
    for (method, outcome) in [
        ("spf", auth.spf),
        ("dkim", auth.dkim),
        ("dmarc", auth.dmarc),
    ] {
        let value = outcome.map_or("unknown", Outcome::as_str);
        counter.add(NS_AUTH, format!("{method}={value}").as_bytes(), W_AUTH);
    }
}

fn urls(counter: &mut Counter, view: &MessageView) {
    for link in view.links.iter().take(MAX_LINKS) {
        if link.host.is_empty() {
            continue;
        }
        counter.add(NS_HOST, link.host.as_bytes(), W_URL);
        if link.ip.is_some() {
            counter.add(NS_TLD, b"(ip)", W_URL);
            continue;
        }
        if let Some(domain) = &link.registrable {
            counter.add(NS_DOMAIN, domain.as_bytes(), W_URL);
        }
        if let Some(tld) = link.host.rsplit('.').next() {
            counter.add(NS_TLD, tld.as_bytes(), W_URL);
        }
    }
}

/// The features of a message. `auth` is what verification found, when
/// known: [`AuthFacts::from_results`] at delivery,
/// [`AuthFacts::from_view`] for a stored message.
pub fn extract(view: &MessageView, auth: Option<&AuthFacts>, key: &FeatureKey) -> Features {
    let mut counter = Counter::new(key);
    let body = view.body_text();
    let body_words = words(prefix(body, BODY_WORD_BYTES), MAX_BODY_WORDS);

    structure(&mut counter, view, body_words.len());
    authentication(&mut counter, auth.unwrap_or(&AuthFacts::default()));
    urls(&mut counter, view);

    let subject_words = words(&view.subject, 64);
    word_features(
        &mut counter,
        &subject_words,
        NS_SUBJECT_WORD,
        NS_SUBJECT_BIGRAM,
    );
    let subject: Vec<char> = squeeze(prefix(&view.subject, 1024))
        .into_iter()
        .take(256)
        .collect();
    char_grams(&mut counter, NS_SUBJECT_CHARS, &subject);

    word_features(&mut counter, &body_words, NS_BODY_WORD, NS_BODY_BIGRAM);
    char_grams(
        &mut counter,
        NS_BODY_CHARS,
        &squeeze(prefix(body, CHAR_GRAM_BYTES)),
    );
    counter.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Limits;

    fn view(raw: &str) -> MessageView {
        MessageView::parse(raw.as_bytes(), &Limits::default())
    }

    fn key() -> FeatureKey {
        FeatureKey::from_secret(&[3; 32])
    }

    #[test]
    fn corpus_digests_are_keyed() {
        let digest = view(PLAIN).digest;
        let a = CorpusKey::from_secret(&[3; 32]);
        assert_eq!(
            a.digest(&digest),
            CorpusKey::from_secret(&[3; 32]).digest(&digest)
        );
        assert_ne!(
            a.digest(&digest),
            CorpusKey::from_secret(&[4; 32]).digest(&digest)
        );
        assert_ne!(a.digest(&digest), digest);
        assert_eq!(format!("{a:?}"), "CorpusKey(..)");
    }

    #[test]
    fn features_depend_on_the_key_and_are_reproducible_under_one() {
        let message = view(PLAIN);
        let a = extract(&message, None, &FeatureKey::from_secret(&[3; 32]));
        let again = extract(&message, None, &FeatureKey::from_secret(&[3; 32]));
        assert_eq!(a.to_bytes(), again.to_bytes());
        let b = extract(&message, None, &FeatureKey::from_secret(&[4; 32]));
        assert_eq!(a.len(), b.len());
        // Under another key, no hash is the same: the stored vector says
        // nothing to whoever lacks the key.
        let shared = b
            .entries()
            .iter()
            .filter(|(h, _)| a.entries().binary_search_by_key(h, |e| e.0).is_ok())
            .count();
        assert!(shared <= 1, "{shared}");
        // Keys are named apart, and the name is not the key.
        let (k3, k4) = (
            FeatureKey::from_secret(&[3; 32]),
            FeatureKey::from_secret(&[4; 32]),
        );
        assert_ne!(k3.id(), k4.id());
        assert_ne!(k3.space(), k4.space());
        assert_eq!(space_extractor(k3.space()), i64::from(EXTRACTOR_VERSION));
        assert!(!format!("{k3:?}").contains("030303"));
        // The key is the derived one, not the secret itself.
        assert_ne!(FeatureKey::from_secret(&[3; 32]), FeatureKey::new([3; 32]));
    }

    const PLAIN: &str = "From: Ana <ana@example.org>\r\nTo: b@example.net\r\n\
        Subject: Lunch on Friday?\r\nMessage-ID: <1@example.org>\r\n\
        Date: Mon, 1 Dec 2025 10:00:00 +0000\r\n\r\n\
        Shall we meet at noon? The place near https://maps.example.com/x is fine.\r\n";

    #[test]
    fn extraction_is_deterministic_normalised_and_sorted() {
        let message = view(PLAIN);
        let a = extract(&message, None, &key());
        let b = extract(&message, None, &key());
        assert_eq!(a.to_bytes(), b.to_bytes());
        assert!(!a.is_empty());
        assert!(a.entries().windows(2).all(|w| w[0].0 < w[1].0));
        let norm: f64 = a.entries().iter().map(|(_, v)| f64::from(*v).powi(2)).sum();
        assert!((norm - 1.0).abs() < 1e-4, "{norm}");
        assert_eq!(Features::from_bytes(&a.to_bytes()), Some(a));
    }

    #[test]
    fn the_same_text_in_subject_and_body_gives_different_features() {
        let subject = view("Subject: winner prize\r\n\r\n");
        let body = view("Subject: \r\n\r\nwinner prize\r\n");
        let s: Vec<u32> = extract(&subject, None, &key())
            .entries()
            .iter()
            .map(|e| e.0)
            .collect();
        let b = extract(&body, None, &key());
        let shared = b.entries().iter().filter(|e| s.contains(&e.0)).count();
        // Only the structural and authentication features are common.
        assert!(shared < 12, "{shared}");
    }

    #[test]
    fn features_are_capped() {
        let mut body = String::new();
        for i in 0..20_000u32 {
            let word: String = [i % 26, i / 26 % 26, i / 676 % 26, 7]
                .iter()
                .map(|n| char::from(b'a' + *n as u8))
                .collect();
            body.push_str(&word);
            body.push(' ');
        }
        let message = view(&format!("Subject: s\r\n\r\n{body}"));
        let features = extract(&message, None, &key());
        assert!(features.len() <= MAX_FEATURES);
        assert!(features.len() > MAX_FEATURES - 100);
    }

    #[test]
    fn folding_adds_collisions_and_keeps_indices_in_range() {
        let features = Features::from_entries(vec![(1, 0.5), (7, -0.5), (1025, 0.25)]).unwrap();
        assert_eq!(features.fold(10), vec![(1, 0.75), (7, -0.5)]);
        assert!(features.fold(10).iter().all(|(i, _)| *i < 1024));
        assert_eq!(features.fold(32).len(), 3);
    }

    #[test]
    fn stored_samples_are_checked() {
        assert!(Features::from_entries(vec![(2, 0.1), (1, 0.1)]).is_none());
        assert!(Features::from_entries(vec![(1, 0.1), (1, 0.1)]).is_none());
        assert!(Features::from_entries(vec![(1, f32::NAN)]).is_none());
        assert!(Features::from_bytes(&[0; 7]).is_none());
        assert_eq!(Features::from_bytes(&[]), Some(Features::default()));
    }

    #[test]
    fn authentication_reads_the_same_from_results_and_from_our_header() {
        let mut auth = AuthResults::temp_error();
        auth.spf.result = Outcome::Pass;
        auth.dkim[0].result = Outcome::Fail;
        auth.dkim.push(rp_antispam::Dkim {
            result: Outcome::Pass,
            domain: "example.org".into(),
            selector: "s".into(),
        });
        auth.dmarc.result = Outcome::Pass;
        let header = rp_antispam::authentication_results(
            "mx.example.net",
            &rp_antispam::Origin {
                ip: "192.0.2.1".parse().unwrap(),
                helo: "h",
                mail_from: "a@example.org",
            },
            &auth,
        );
        let stored = view(&format!("{header}Subject: x\r\n\r\nhello\r\n"));
        assert_eq!(
            AuthFacts::from_view(&stored),
            AuthFacts::from_results(&auth)
        );
        assert_eq!(
            AuthFacts::from_results(&auth),
            AuthFacts {
                spf: Some(Outcome::Pass),
                dkim: Some(Outcome::Pass),
                dmarc: Some(Outcome::Pass),
            }
        );
        let plain = view(PLAIN);
        assert_eq!(AuthFacts::from_view(&plain), AuthFacts::default());
        assert_ne!(
            extract(&plain, Some(&AuthFacts::from_results(&auth)), &key()),
            extract(&plain, None, &key())
        );
    }

    #[test]
    fn words_collapse_digits_and_drop_short_and_long_runs() {
        assert_eq!(
            words("Win $1000 NOW a ÉTÉ xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 10),
            vec!["win", "0000", "now", "été"]
        );
        assert_eq!(words("a b c dd ee ff", 2), vec!["dd", "ee"]);
    }
}
