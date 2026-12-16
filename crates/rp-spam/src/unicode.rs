//! Unicode tricks in text a reader sees (docs/spam-engine.md 5): characters
//! that take no room hidden inside words, bidirectional overrides, and
//! words that mix Latin letters with Cyrillic or Greek ones that look the
//! same.
//!
//! Every scan is one pass over the text. Ordinary text in any script must
//! not count: Persian uses joiners inside words, Thai separates words with
//! zero-width spaces, Hebrew and Arabic mail embeds directions, Russian and
//! Greek words are written in their own letters.

use crate::lexicon::is_invisible;

/// What the scans found, summed over every text given.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnicodeFacts {
    /// Words with an invisible character between Latin, Greek or Cyrillic
    /// letters, or with a soft hyphen after most of their letters.
    pub zero_width_words: usize,
    /// Bidirectional overrides anywhere, and embeddings or isolates in text
    /// without right-to-left letters.
    pub bidi: usize,
    /// Words of Latin letters with Cyrillic or Greek look-alikes mixed in.
    pub mixed_words: usize,
}

impl UnicodeFacts {
    /// Scans `text` and adds what it finds.
    pub fn scan(&mut self, text: &str) {
        self.bidi += bidi(text);
        let mut word = Word::default();
        let mut previous_letter: Option<char> = None;
        let mut pending_invisible: Option<char> = None;
        for c in text.chars() {
            if c.is_alphabetic() {
                if let (Some(before), Some(invisible)) = (previous_letter, pending_invisible) {
                    if invisible == '\u{00AD}' {
                        word.soft_hyphens += 1;
                    } else if near_latin(before) && near_latin(c) {
                        word.zero_width += 1;
                    }
                }
                pending_invisible = None;
                word.letter(c);
                previous_letter = Some(c);
            } else if is_invisible(c) {
                if previous_letter.is_some() {
                    pending_invisible = Some(c);
                }
            } else if is_combining(c) {
                // An accent belongs to its letter.
            } else {
                self.end(&mut word);
                previous_letter = None;
                pending_invisible = None;
            }
        }
        self.end(&mut word);
    }

    fn end(&mut self, word: &mut Word) {
        if word.zero_width > 0 || (word.soft_hyphens >= 2 && word.soft_hyphens * 2 >= word.letters)
        {
            self.zero_width_words += 1;
        }
        if word.mixed_confusable() {
            self.mixed_words += 1;
        }
        *word = Word::default();
    }
}

#[derive(Default)]
struct Word {
    letters: usize,
    latin: usize,
    /// Cyrillic or Greek letters, and how many of them look Latin.
    other: usize,
    other_confusable: usize,
    /// Letters of any other script.
    foreign: usize,
    zero_width: usize,
    soft_hyphens: usize,
}

impl Word {
    fn letter(&mut self, c: char) {
        self.letters += 1;
        if self.letters > 64 {
            // Not a word anyone reads; do not spend time on it.
            return;
        }
        if is_latin(c) {
            self.latin += 1;
        } else if is_cyrillic_or_greek(c) {
            self.other += 1;
            if looks_latin(c) {
                self.other_confusable += 1;
            }
        } else {
            self.foreign += 1;
        }
    }

    /// "Pаypal" with a Cyrillic "а": Latin letters, and Cyrillic or Greek
    /// letters that all look Latin. A word with a Cyrillic letter that
    /// looks like nothing Latin ("ж") is a typing slip, not a disguise.
    fn mixed_confusable(&self) -> bool {
        self.letters <= 64
            && self.latin >= 2
            && self.other >= 1
            && self.other == self.other_confusable
            && self.foreign == 0
    }
}

fn is_combining(c: char) -> bool {
    unicode_normalization::char::is_combining_mark(c)
}

fn is_latin(c: char) -> bool {
    c.is_ascii_alphabetic()
        || matches!(c, '\u{00C0}'..='\u{024F}' | '\u{1E00}'..='\u{1EFF}')
            && c != '\u{00D7}'
            && c != '\u{00F7}'
}

fn is_cyrillic_or_greek(c: char) -> bool {
    matches!(c, '\u{0370}'..='\u{03FF}' | '\u{0400}'..='\u{052F}' | '\u{1F00}'..='\u{1FFF}')
}

/// Latin, Greek or Cyrillic: the scripts where an invisible character
/// inside a word has no business.
fn near_latin(c: char) -> bool {
    is_latin(c) || is_cyrillic_or_greek(c)
}

/// Whether the character's TR39 skeleton is an ASCII letter: Cyrillic
/// "а", "о", "р", "с", Greek "ο", "ν".
pub fn looks_latin(c: char) -> bool {
    let mut buffer = [0u8; 4];
    let mut skeleton = unicode_security::skeleton(c.encode_utf8(&mut buffer));
    matches!((skeleton.next(), skeleton.next()), (Some(s), None) if s.is_ascii_alphabetic())
}

fn is_rtl_letter(c: char) -> bool {
    matches!(c,
        '\u{0590}'..='\u{08FF}' | '\u{FB1D}'..='\u{FDFF}' | '\u{FE70}'..='\u{FEFC}')
}

/// Overrides count always; embeddings and isolates only in text without
/// right-to-left letters, where they have nothing to do.
fn bidi(text: &str) -> usize {
    let mut overrides = 0;
    let mut embeddings = 0;
    let mut rtl = false;
    for c in text.chars() {
        match c {
            '\u{202D}' | '\u{202E}' => overrides += 1,
            '\u{202A}' | '\u{202B}' | '\u{202C}' | '\u{2066}'..='\u{2069}' => embeddings += 1,
            c if is_rtl_letter(c) => rtl = true,
            _ => {}
        }
    }
    overrides + if rtl { 0 } else { embeddings }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(text: &str) -> UnicodeFacts {
        let mut facts = UnicodeFacts::default();
        facts.scan(text);
        facts
    }

    #[test]
    fn invisible_characters_inside_words_count() {
        assert_eq!(facts("Pay\u{200B}Pal acc\u{200C}ount").zero_width_words, 2);
        assert_eq!(facts("f\u{AD}r\u{AD}e\u{AD}e").zero_width_words, 1);
        // Between words, at the edges, or in a byte order mark: nothing.
        let f = facts("\u{FEFF}Hello\u{200B} world \u{200D}x");
        assert_eq!(f.zero_width_words, 0);
        // German hyphenation points, Persian joiners, Thai word breaks,
        // emoji sequences: ordinary.
        assert_eq!(
            facts("Versicherungs\u{AD}bedingungen Ver\u{AD}trag").zero_width_words,
            0
        );
        assert_eq!(facts("می\u{200C}خواهم").zero_width_words, 0);
        assert_eq!(facts("สวัสดี\u{200B}ครับ").zero_width_words, 0);
        assert_eq!(facts("👨\u{200D}👩\u{200D}👧").zero_width_words, 0);
    }

    #[test]
    fn bidirectional_overrides_count_unless_the_text_is_right_to_left() {
        assert_eq!(facts("invoice\u{202E}fdp.exe").bidi, 1);
        assert_eq!(facts("hello \u{2067}world\u{2069}").bidi, 2);
        assert_eq!(facts("שלום \u{202B}abc\u{202C} עולם").bidi, 0);
        assert_eq!(facts("مرحبا \u{2066}abc\u{2069}").bidi, 0);
        assert_eq!(facts("plain text").bidi, 0);
    }

    #[test]
    fn latin_words_with_look_alike_letters_count() {
        // Cyrillic а, Cyrillic о and Greek ο inside Latin words.
        assert_eq!(facts("Your P\u{0430}yPal account").mixed_words, 1);
        assert_eq!(facts("Micr\u{043E}soft and G\u{03BF}ogle").mixed_words, 2);
        // Plain Russian, Greek, Arabic, Chinese, Spanish: nothing.
        for text in [
            "Привет, это обычное письмо о встрече в среду.",
            "Καλημέρα, η συνάντηση είναι την Τετάρτη.",
            "مرحبا بك في الاجتماع",
            "你好，会议在星期三。",
            "Mañana a las diez, señor Pérez.",
            "10 μm and 5 μg",
            "iPhone и MacBook",
        ] {
            assert_eq!(facts(text).mixed_words, 0, "{text}");
        }
        // A Cyrillic letter that looks like nothing Latin: a slip.
        assert_eq!(facts("helloж").mixed_words, 0);
    }

    #[test]
    fn huge_inputs_stay_fast() {
        let text = "P\u{0430}y\u{200B}Pal \u{202E} ".repeat(100_000);
        let started = std::time::Instant::now();
        let f = facts(&text);
        assert_eq!(f.mixed_words, 100_000);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let long_word = "a\u{0430}".repeat(500_000);
        assert_eq!(facts(&long_word).mixed_words, 0);
    }
}
