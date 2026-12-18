//! The text a model reads from a message (docs/classify.md 4).

/// Subject and body as one text: whitespace runs become one space, links
/// keep only their scheme and host (`https://example.com/…`: the host is
/// the signal, a tracking path only spends tokens), invisible and
/// direction-changing characters go, and at most `max_chars` characters
/// are kept.
pub fn prepare(subject: &str, body: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(max_chars.min(subject.len() + body.len() + 2));
    let mut count = 0;
    for (index, part) in [subject, body].into_iter().enumerate() {
        for word in part.split_whitespace() {
            let word = clean(word);
            if word.is_empty() {
                continue;
            }
            let word = shorten_link(&word);
            let length = word.chars().count();
            if count > 0 {
                if count + 1 >= max_chars {
                    return out;
                }
                out.push(' ');
                count += 1;
            }
            if count + length > max_chars {
                out.extend(word.chars().take(max_chars - count));
                return out;
            }
            out.push_str(&word);
            count += length;
        }
        // The subject ends a sentence of its own.
        if count > 0 && index == 0 && !out.ends_with(['.', '!', '?', ':']) {
            out.push('.');
            count += 1;
        }
    }
    out
}

fn invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    ) || c.is_control()
}

fn clean(word: &str) -> String {
    word.chars().filter(|c| !invisible(*c)).collect()
}

fn shorten_link(word: &str) -> String {
    let lower = word.to_ascii_lowercase();
    for scheme in ["https://", "http://"] {
        if lower.starts_with(scheme) {
            let rest = &word[scheme.len()..];
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let host = rest[..end].rsplit('@').next().unwrap_or("");
            let more = end < rest.len() && !rest[end..].trim_end_matches('/').is_empty();
            return format!("{scheme}{host}{}", if more { "/…" } else { "" });
        }
    }
    word.to_owned()
}

/// The language of a text when it is clearly English or Spanish, from
/// their most frequent words; `None` otherwise.
pub fn language(text: &str) -> Option<&'static str> {
    const EN: &[&str] = &[
        "the", "and", "to", "of", "you", "your", "is", "for", "in", "on", "this", "with", "we",
        "please", "are", "be", "it", "have", "will", "our",
    ];
    const ES: &[&str] = &[
        "el", "la", "de", "que", "y", "en", "los", "las", "por", "para", "su", "tu", "con", "una",
        "un", "es", "del", "se", "le", "al", "su", "usted", "gracias",
    ];
    let (mut en, mut es) = (0usize, 0usize);
    for word in text.split(|c: char| !c.is_alphabetic()).take(400) {
        let word = word.to_lowercase();
        en += usize::from(EN.contains(&word.as_str()));
        es += usize::from(ES.contains(&word.as_str()));
    }
    if es >= 3 && es > en * 2 {
        Some("es")
    } else if en >= 3 && en > es * 2 {
        Some("en")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collapses_shortens_and_bounds() {
        let text = prepare(
            "Your  order",
            "Hi\u{200B} there,\n\n  track it at https://shop.example.com/t/123?u=9 or http://x.example\nbye",
            1000,
        );
        assert_eq!(
            text,
            "Your order. Hi there, track it at https://shop.example.com/… or http://x.example bye"
        );
        assert_eq!(prepare("", "a b c d", 3), "a b");
        assert_eq!(prepare("Hello!", "", 100), "Hello!");
        assert_eq!(prepare("abcdef", "", 4), "abcd");
        assert_eq!(prepare("", "", 10), "");
        // Credentials in a link never reach the model.
        assert_eq!(
            prepare("", "https://user:pw@evil.example/login", 100),
            "https://evil.example/…"
        );
    }

    #[test]
    fn tells_english_from_spanish() {
        assert_eq!(
            language("Your invoice for the month is attached, please pay it on time."),
            Some("en")
        );
        assert_eq!(
            language("Hola, te envío la factura del mes de noviembre para que la revises."),
            Some("es")
        );
        assert_eq!(language("Bonjour"), None);
    }
}
