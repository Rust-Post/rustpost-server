//! Folding, search tokens and sort keys (docs/contacts.md 2.9), and image
//! type sniffing (2.6).

use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

/// The longest token, in characters.
pub const MAX_TOKEN: usize = 64;
/// The most tokens one card or directory entry gets.
pub const MAX_TOKENS: usize = 200;
/// Marks a token that starts the display name, the given name, the surname
/// or an email address. A query of one or two characters only matches
/// those (the ranking cut of section 2.9).
pub const START: char = '\u{1}';

/// Folds text for search and sorting: NFKD, combining marks removed,
/// lowercase, `ß` as `ss`. `García`, `GARCIA` and `garcia` fold alike.
pub fn fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.nfkd() {
        if is_combining_mark(c) || c.is_control() {
            continue;
        }
        for lower in c.to_lowercase() {
            if lower == 'ß' {
                out.push_str("ss");
            } else {
                out.push(lower);
            }
        }
    }
    out
}

fn is_separator(c: char) -> bool {
    c.is_whitespace() || matches!(c, '-' | '\'' | '.' | ',' | '’' | ';')
}

fn cut(token: &str) -> String {
    token.chars().take(MAX_TOKEN).collect()
}

fn words_of(text: &str) -> impl Iterator<Item = String> {
    fold(text)
        .split(is_separator)
        .filter(|w| !w.is_empty())
        .map(cut)
        .collect::<Vec<_>>()
        .into_iter()
}

/// The folded words of each text, split at blanks and `-` `'` `.` `,`,
/// each cut at 64 characters, without repeats. This is how a query is
/// split.
pub fn tokens(words: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for text in words {
        for word in words_of(text) {
            if !out.contains(&word) {
                out.push(word);
            }
        }
    }
    out
}

/// The prefixes a query looks up in the token index: every word must be a
/// prefix of some token. A query of one or two characters looks only at
/// start tokens (marked with [`START`]).
pub fn query_terms(text: &str) -> Vec<String> {
    let words = tokens(&[text]);
    let length: usize = fold(text).trim().chars().count();
    if length <= 2 {
        words.into_iter().map(|w| format!("{START}{w}")).collect()
    } else {
        words
    }
}

/// Collects the tokens of one card or directory entry.
#[derive(Clone, Debug, Default)]
pub struct Tokens {
    list: Vec<String>,
}

impl Tokens {
    pub fn new() -> Self {
        Self::default()
    }

    fn add(&mut self, token: String) {
        if !token.is_empty() && token != START.to_string() && !self.list.contains(&token) {
            self.list.push(token);
        }
    }

    /// Every word of `text`. With `starts`, its first word is also a start
    /// token.
    pub fn words(&mut self, text: &str, starts: bool) {
        for (i, word) in words_of(text).enumerate() {
            if i == 0 && starts {
                self.add(format!("{START}{word}"));
            }
            self.add(word);
        }
    }

    /// The display name: its words, its first word and the whole folded
    /// name (cut at 64 characters) as start tokens, and the whole name as
    /// a token too (for scripts written without spaces).
    pub fn display_name(&mut self, text: &str) {
        self.words(text, true);
        let whole = cut(fold(text).trim());
        if !whole.is_empty() {
            self.add(format!("{START}{}", cut(&whole)));
            self.add(whole);
        }
    }

    /// An address: whole (also a start token), its local part, and the
    /// local part's pieces split at `.` `_` `-` `+`.
    pub fn email(&mut self, address: &str) {
        let address = fold(address.trim());
        if address.is_empty() {
            return;
        }
        self.add(format!("{START}{}", cut(&address)));
        self.add(cut(&address));
        let local = address.split('@').next().unwrap_or("");
        self.add(cut(local));
        for piece in local.split(['.', '_', '-', '+']) {
            self.add(cut(piece));
        }
    }

    /// A phone number's digits, as one token.
    pub fn phone(&mut self, number: &str) {
        let digits: String = number.chars().filter(char::is_ascii_digit).collect();
        self.add(cut(&digits));
    }

    /// The tokens, at most 200; later ones are dropped.
    pub fn finish(mut self) -> Vec<String> {
        self.list.truncate(MAX_TOKENS);
        self.list
    }
}

/// The folded sort keys `(given first, surname first)`: "given surname"
/// and "surname given", each falling back to the display name.
pub fn sort_keys(given: Option<&str>, surname: Option<&str>, display: &str) -> (String, String) {
    let given = given.map(str::trim).filter(|s| !s.is_empty());
    let surname = surname.map(str::trim).filter(|s| !s.is_empty());
    let join = |a: Option<&str>, b: Option<&str>| {
        let text = [a, b].into_iter().flatten().collect::<Vec<_>>().join(" ");
        fold(&text).trim().to_owned()
    };
    let fallback = fold(display).trim().to_owned();
    let pick = |key: String| {
        if key.is_empty() {
            fallback.clone()
        } else {
            key
        }
    };
    (pick(join(given, surname)), pick(join(surname, given)))
}

/// JPEG, PNG, GIF or WebP by magic bytes.
pub fn image_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}
