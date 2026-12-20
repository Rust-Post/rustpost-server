//! Near-duplicate fingerprints of message text (docs/spam-engine.md 5,
//! "campaign").
//!
//! The text a reader sees is normalised (quoted reply lines dropped, URLs
//! reduced to their host, numbers collapsed, lower case, whitespace
//! collapsed), cut into overlapping three-word shingles, and the distinct
//! shingles are folded into a 64-bit SimHash. Two texts that differ in a
//! few words have fingerprints a few bits apart. Lookups use four 16-bit
//! bands: two fingerprints within Hamming distance 3 share at least one
//! band exactly (pigeonhole), so an index per band finds every such pair.
//!
//! The hash function is SipHash-1-3 with a fixed key: fingerprints must be
//! the same on every node and across restarts, and they are compared, not
//! kept secret (a fingerprint does not reveal the text).

use crate::message::MessageView;
use siphasher::sip::SipHasher13;
use std::hash::Hasher;

/// Messages with fewer distinct shingles are not fingerprinted: short texts
/// collide too easily ("thanks, see you tomorrow").
pub const MIN_SHINGLES: usize = 20;
/// Words read from one message; the text itself is already bounded by
/// `limits.maxTextBytes`.
const MAX_WORDS: usize = 20_000;
/// Longest word kept, in characters; longer runs are cut.
const MAX_WORD: usize = 64;
const KEY: (u64, u64) = (0x7270_2d73_7061_6d2d, 0x6361_6d70_6169_676e);
/// Bits per LSH band.
pub const BAND_BITS: u32 = 16;
pub const BANDS: usize = 4;

/// A message's fingerprint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    pub hash: u64,
    /// Distinct shingles it was computed from.
    pub shingles: usize,
}

impl Fingerprint {
    pub fn bands(&self) -> [u16; BANDS] {
        bands(self.hash)
    }

    pub fn hex(&self) -> String {
        hex(self.hash)
    }
}

/// The fingerprint of what a reader of `view` sees, `None` when the text is
/// too short to say anything.
pub fn fingerprint(view: &MessageView) -> Option<Fingerprint> {
    fingerprint_text(view.body_text())
}

pub fn fingerprint_text(text: &str) -> Option<Fingerprint> {
    let words = words(text);
    let mut hashes = shingles(&words);
    hashes.sort_unstable();
    hashes.dedup();
    if hashes.len() < MIN_SHINGLES {
        return None;
    }
    Some(Fingerprint {
        hash: simhash(&hashes),
        shingles: hashes.len(),
    })
}

/// The normalised words of `text`. URLs become `u:<host>`, every run of
/// digits becomes `#`, quoted reply lines (`>` first) are skipped.
pub fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim_start().starts_with('>') {
            continue;
        }
        for token in line.split_whitespace() {
            if out.len() >= MAX_WORDS {
                return out;
            }
            if let Some(host) = url_host(token) {
                out.push(format!("u:{host}"));
                continue;
            }
            split_words(token, &mut out);
        }
    }
    out.truncate(MAX_WORDS);
    out
}

/// The host of a token that is a URL (`http://`, `https://`, `www.`), lower
/// case, without user, port, path or trailing punctuation.
fn url_host(token: &str) -> Option<String> {
    let token = token.trim_start_matches(|c: char| !c.is_alphanumeric());
    let lower = token.to_lowercase();
    let rest = if let Some((scheme, rest)) = lower.split_once("://") {
        if scheme.is_empty()
            || !scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+')
        {
            return None;
        }
        rest
    } else if lower.starts_with("www.") {
        lower.as_str()
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => host.split(':').next().unwrap_or(""),
    };
    let host = host.trim_end_matches(|c: char| !c.is_alphanumeric());
    if host.is_empty() {
        None
    } else {
        Some(host.chars().take(MAX_WORD * 4).collect())
    }
}

/// Splits a token at everything that is not a letter or a digit, lower
/// case, digit runs collapsed to `#`.
fn split_words(token: &str, out: &mut Vec<String>) {
    let mut word = String::new();
    let mut chars = 0;
    let mut in_digits = false;
    let flush = |word: &mut String, chars: &mut usize, out: &mut Vec<String>| {
        if !word.is_empty() {
            out.push(std::mem::take(word));
        }
        *chars = 0;
    };
    for c in token.chars() {
        if c.is_numeric() {
            if !in_digits {
                word.push('#');
                chars += 1;
                in_digits = true;
            }
        } else if c.is_alphanumeric() {
            in_digits = false;
            if chars < MAX_WORD {
                word.extend(c.to_lowercase());
                chars += 1;
            }
        } else {
            in_digits = false;
            flush(&mut word, &mut chars, out);
        }
    }
    flush(&mut word, &mut chars, out);
}

/// The hashes of the three-word shingles, in text order, with repeats.
pub fn shingles(words: &[String]) -> Vec<u64> {
    words
        .windows(3)
        .map(|w| {
            let mut hasher = SipHasher13::new_with_keys(KEY.0, KEY.1);
            for (i, word) in w.iter().enumerate() {
                if i > 0 {
                    hasher.write_u8(0x1f);
                }
                hasher.write(word.as_bytes());
            }
            hasher.finish()
        })
        .collect()
}

/// SimHash of a set of feature hashes: bit `i` is set when more features
/// have it set than clear.
pub fn simhash(hashes: &[u64]) -> u64 {
    let mut votes = [0i64; 64];
    for hash in hashes {
        for (bit, vote) in votes.iter_mut().enumerate() {
            if hash >> bit & 1 == 1 {
                *vote += 1;
            } else {
                *vote -= 1;
            }
        }
    }
    votes
        .iter()
        .enumerate()
        .filter(|(_, vote)| **vote > 0)
        .fold(0u64, |acc, (bit, _)| acc | 1 << bit)
}

/// The four 16-bit bands, low bits first.
pub fn bands(hash: u64) -> [u16; BANDS] {
    [0, 1, 2, 3].map(|i| (hash >> (i * BAND_BITS)) as u16)
}

pub fn distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

pub fn hex(hash: u64) -> String {
    format!("{hash:016x}")
}

pub fn parse_hex(text: &str) -> Option<u64> {
    if text.len() != 16 {
        return None;
    }
    u64::from_str_radix(text, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LETTER: &str = "Dear customer, your parcel 48213 could not be delivered because \
        the address was incomplete. Please confirm your details within two days at \
        https://track.parcel-example.test/confirm?id=48213 or the parcel will be returned \
        to the sender. We apologise for the inconvenience and thank you for choosing our \
        delivery service for your shipments this season.";

    #[test]
    fn normalisation_drops_quotes_reduces_urls_and_collapses_numbers() {
        let words = words(
            "Order 12345 READY!\n> quoted line here\n  see https://user@Shop.Example.TEST:8443/a?b=c, now",
        );
        assert_eq!(
            words,
            ["order", "#", "ready", "see", "u:shop.example.test", "now"]
        );
        assert_eq!(words_of("abc123def 1,234"), ["abc#def", "#", "#"]);
        assert_eq!(words_of("(www.example.org)."), ["u:www.example.org"]);
        assert_eq!(words_of("Ünïcode ÇAFÉ"), ["ünïcode", "çafé"]);
    }

    fn words_of(text: &str) -> Vec<String> {
        words(text)
    }

    #[test]
    fn near_duplicates_are_close_and_different_texts_are_far() {
        let a = fingerprint_text(LETTER).unwrap();
        // Another tracking number, another link, another case: the same text
        // once normalised.
        let b = fingerprint_text(
            &LETTER
                .replace("48213", "99107")
                .replace("/confirm?id=", "/c/")
                .to_uppercase(),
        )
        .unwrap();
        assert_eq!(a.hash, b.hash);
        // One sentence changed: a few bits.
        let c = fingerprint_text(&LETTER.replace(
            "We apologise for the inconvenience",
            "Sorry for the trouble",
        ))
        .unwrap();
        assert!(
            distance(a.hash, c.hash) <= 12,
            "{}",
            distance(a.hash, c.hash)
        );
        let other = fingerprint_text(
            "The quarterly report is attached. Revenue grew in every region except the \
             north, where two large customers delayed their orders until next year. The \
             board meets on Thursday to discuss the hiring plan and the new office lease, \
             please send your comments before then.",
        )
        .unwrap();
        assert!(
            distance(a.hash, other.hash) > 12,
            "{}",
            distance(a.hash, other.hash)
        );
    }

    #[test]
    fn short_texts_and_quoted_replies_are_not_fingerprinted() {
        assert_eq!(fingerprint_text("thanks, see you tomorrow at 10"), None);
        let quoted: String = LETTER.split(". ").map(|s| format!("> {s}\n")).collect();
        assert_eq!(fingerprint_text(&format!("Agreed.\n{quoted}")), None);
    }

    #[test]
    fn repetition_does_not_move_the_fingerprint() {
        let a = fingerprint_text(LETTER).unwrap();
        let twice = fingerprint_text(&format!("{LETTER}\n{LETTER}")).unwrap();
        assert!(distance(a.hash, twice.hash) <= 3);
    }

    #[test]
    fn close_fingerprints_share_a_band() {
        let mut seed = 0x1234_5678_9abc_def0u64;
        for _ in 0..2000 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let a = seed;
            let mut b = a;
            for k in 0..3 {
                b ^= 1 << ((seed >> (8 * k + 3)) % 64);
            }
            assert!(distance(a, b) <= 3);
            let (x, y) = (bands(a), bands(b));
            assert!((0..BANDS).any(|i| x[i] == y[i]));
        }
    }

    #[test]
    fn hex_round_trips() {
        for hash in [0, 1, u64::MAX, 0x0123_4567_89ab_cdef] {
            assert_eq!(parse_hex(&hex(hash)), Some(hash));
        }
        assert_eq!(parse_hex("xyz"), None);
    }
}
