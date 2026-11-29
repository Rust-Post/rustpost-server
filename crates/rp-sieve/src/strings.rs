//! String values: `encoded-character` (RFC 5228 §2.4.2.4) and variable
//! references (RFC 5229 §3), both resolved at compile time into a
//! template.

/// One piece of a string with variable references.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Part {
    Lit(String),
    /// A variable, by lowercased name.
    Var(String),
    /// A match variable `${N}`.
    Match(usize),
}

/// Highest match variable a script may reference (RFC 5229 §6 asks for
/// at least 9).
pub(crate) const MAX_MATCH_VARIABLE: usize = 9;

/// Why `${hex:…}` or `${unicode:…}` could not be decoded.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BadEncoding {
    /// Offset in characters from the start of the string.
    pub offset: usize,
    pub message: String,
}

/// Replaces encoded characters. Only well-formed sequences are
/// replaced; a well-formed `${unicode:…}` with a value outside Unicode is
/// an error. Octets that do not form UTF-8 become U+FFFD.
pub(crate) fn decode_encoded(s: &str) -> Result<String, BadEncoding> {
    if !s.contains("${") {
        return Ok(s.to_owned());
    }
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$'
            && bytes.get(i + 1) == Some(&b'{')
            && let Some((decoded, end)) = encoded_at(s, i)?
        {
            out.extend_from_slice(&decoded);
            i = end;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    Ok(String::from_utf8(out)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// Tries one encoded sequence starting at byte `i` (`${`). Returns the
/// octets and the byte offset after the closing brace.
fn encoded_at(s: &str, i: usize) -> Result<Option<(Vec<u8>, usize)>, BadEncoding> {
    let rest = &s[i + 2..];
    let (unicode, name_len) = if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case("hex:") {
        (false, 4)
    } else if rest.len() >= 8 && rest[..8].eq_ignore_ascii_case("unicode:") {
        (true, 8)
    } else {
        return Ok(None);
    };
    let body_start = i + 2 + name_len;
    let Some(close) = s[body_start..].find('}') else {
        return Ok(None);
    };
    let body = &s[body_start..body_start + close];
    // hex-pair-seq / unicode-hex-seq: items separated by blanks (WSP or
    // CRLF), at least one item, nothing else.
    let mut items = Vec::new();
    let mut rest = body;
    loop {
        let trimmed = trim_blanks(rest);
        let separated = trimmed.len() < rest.len() || items.is_empty();
        rest = trimmed;
        if rest.is_empty() {
            break;
        }
        if !separated {
            return Ok(None);
        }
        let len = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
        if len == 0 {
            return Ok(None);
        }
        items.push(&rest[..len]);
        rest = &rest[len..];
    }
    if items.is_empty() {
        return Ok(None);
    }
    let mut out = Vec::new();
    for item in items {
        if unicode {
            let digits = item.trim_start_matches('0');
            let value = if digits.len() > 6 {
                u32::MAX
            } else {
                u32::from_str_radix(digits, 16).unwrap_or(0)
            };
            match char::from_u32(value) {
                Some(c) => {
                    let mut buf = [0; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
                None => {
                    return Err(BadEncoding {
                        offset: s[..i].chars().count(),
                        message: format!("\"{item}\" is not a Unicode character number"),
                    });
                }
            }
        } else {
            if item.len() > 2 {
                return Ok(None);
            }
            out.push(u8::from_str_radix(item, 16).unwrap_or(0));
        }
    }
    Ok(Some((out, body_start + close + 1)))
}

fn trim_blanks(s: &str) -> &str {
    let mut rest = s;
    loop {
        if let Some(r) = rest.strip_prefix([' ', '\t']) {
            rest = r;
        } else if let Some(r) = rest.strip_prefix("\r\n") {
            rest = r;
        } else if let Some(r) = rest.strip_prefix('\n') {
            rest = r;
        } else {
            return rest;
        }
    }
}

/// A variable reference that a script may not use.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BadReference {
    /// `${a.b}`: no extension of ours defines a namespace.
    Namespace { offset: usize, name: String },
    /// `${10}` and above.
    MatchIndex { offset: usize, name: String },
}

/// Splits a string into literal text and variable references. Returns
/// `None` when there is no reference (a constant string).
pub(crate) fn template(s: &str) -> Result<Option<Vec<Part>>, BadReference> {
    if !s.contains("${") {
        return Ok(None);
    }
    let mut parts = Vec::new();
    let mut lit = String::new();
    let mut found = false;
    let mut i = 0;
    while i < s.len() {
        let rest = &s[i..];
        if rest.starts_with("${")
            && let Some(close) = rest[2..].find('}')
        {
            let inner = &rest[2..2 + close];
            match reference(inner) {
                Some(Reference::Name(name)) => {
                    push_lit(&mut parts, &mut lit);
                    parts.push(Part::Var(name.to_ascii_lowercase()));
                    found = true;
                    i += close + 3;
                    continue;
                }
                Some(Reference::Match(digits)) => {
                    let index = digits.trim_start_matches('0');
                    let index = if index.is_empty() {
                        Some(0)
                    } else if index.len() > 2 {
                        None
                    } else {
                        index.parse::<usize>().ok()
                    };
                    match index {
                        Some(n) if n <= MAX_MATCH_VARIABLE => {
                            push_lit(&mut parts, &mut lit);
                            parts.push(Part::Match(n));
                            found = true;
                            i += close + 3;
                            continue;
                        }
                        _ => {
                            return Err(BadReference::MatchIndex {
                                offset: s[..i].chars().count(),
                                name: digits.to_owned(),
                            });
                        }
                    }
                }
                Some(Reference::Namespaced) => {
                    return Err(BadReference::Namespace {
                        offset: s[..i].chars().count(),
                        name: inner.to_owned(),
                    });
                }
                None => {}
            }
        }
        let c = rest.chars().next().unwrap_or('\0');
        lit.push(c);
        i += c.len_utf8();
    }
    if !found {
        return Ok(None);
    }
    push_lit(&mut parts, &mut lit);
    Ok(Some(parts))
}

fn push_lit(parts: &mut Vec<Part>, lit: &mut String) {
    if !lit.is_empty() {
        parts.push(Part::Lit(std::mem::take(lit)));
    }
}

enum Reference<'a> {
    Name(&'a str),
    Match(&'a str),
    Namespaced,
}

/// The inside of `${…}` by RFC 5229 §3, or None when it is not a
/// reference (then the text is literal).
fn reference(inner: &str) -> Option<Reference<'_>> {
    let mut components = inner.split('.');
    let first = components.next()?;
    let rest: Vec<&str> = components.collect();
    if rest.is_empty() {
        if is_identifier(first) {
            return Some(Reference::Name(first));
        }
        if !first.is_empty() && first.bytes().all(|b| b.is_ascii_digit()) {
            return Some(Reference::Match(first));
        }
        return None;
    }
    let valid = is_identifier(first)
        && rest
            .iter()
            .all(|c| is_identifier(c) || (!c.is_empty() && c.bytes().all(|b| b.is_ascii_digit())));
    valid.then_some(Reference::Namespaced)
}

/// `identifier` of RFC 5228 §8.1.
pub(crate) fn is_identifier(s: &str) -> bool {
    let mut bytes = s.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every example of RFC 5228 §2.4.2.4.
    #[test]
    fn rfc5228_encoded_character_examples() {
        let cases = [
            ("$${hex:24 24}", Ok("$$$")),
            ("$${hex:40}", Ok("$@")),
            ("${hex: 40 }", Ok("@")),
            ("${HEX: 40}", Ok("@")),
            ("${hex:40", Ok("${hex:40")),
            ("${hex:400}", Ok("${hex:400}")),
            ("${hex:4${hex:30}}", Ok("${hex:40}")),
            ("${unicode:40}", Ok("@")),
            ("${ unicode:40}", Ok("${ unicode:40}")),
            ("${UNICODE:40}", Ok("@")),
            ("${UnICoDE:0000040}", Ok("@")),
            ("${Unicode:40}", Ok("@")),
            ("${Unicode:Cool}", Ok("${Unicode:Cool}")),
            ("${unicode:200000}", Err(())),
            ("${Unicode:DF01}", Err(())),
        ];
        for (input, want) in cases {
            let got = decode_encoded(input).map_err(|_| ());
            assert_eq!(got.as_deref().map_err(|_| ()), want, "{input}");
        }
    }

    #[test]
    fn encoded_character_edge_cases() {
        assert_eq!(decode_encoded("${hex:}").unwrap(), "${hex:}");
        assert_eq!(decode_encoded("${hex:4040}").unwrap(), "${hex:4040}");
        assert_eq!(decode_encoded("${hex:\r\n41\r\n 42 }").unwrap(), "AB");
        assert_eq!(decode_encoded("${unicode:1F600 e9}").unwrap(), "😀é");
        assert_eq!(decode_encoded("${hex:c3 a9}").unwrap(), "é");
        assert_eq!(decode_encoded("${hex:ff}").unwrap(), "\u{fffd}");
        // A malformed sequence is never an error, even when out of range.
        assert_eq!(
            decode_encoded("${unicode:110000 x}").unwrap(),
            "${unicode:110000 x}"
        );
        assert_eq!(decode_encoded("${unicode:110000}").unwrap_err().offset, 0);
        assert_eq!(decode_encoded("ñ${unicode:d800}").unwrap_err().offset, 1);
    }

    fn lit(s: &str) -> Part {
        Part::Lit(s.to_owned())
    }

    fn var(s: &str) -> Part {
        Part::Var(s.to_owned())
    }

    /// The examples of RFC 5229 §3 (the expansion itself is tested in
    /// the interpreter).
    #[test]
    fn rfc5229_reference_examples() {
        assert_eq!(template("&%${}!").unwrap(), None);
        assert_eq!(template("${doh!}").unwrap(), None);
        assert_eq!(template("${full}").unwrap(), Some(vec![var("full")]));
        assert_eq!(
            template("${BAD${Company}").unwrap(),
            Some(vec![lit("${BAD"), var("company")])
        );
        assert_eq!(
            template("${President, ${Company} Inc.}").unwrap(),
            Some(vec![lit("${President, "), var("company"), lit(" Inc.}")])
        );
        assert_eq!(
            template("x${0}${01}${9}").unwrap(),
            Some(vec![
                lit("x"),
                Part::Match(0),
                Part::Match(1),
                Part::Match(9)
            ])
        );
        assert!(matches!(
            template("a${10}"),
            Err(BadReference::MatchIndex { offset: 1, .. })
        ));
        assert!(matches!(
            template("${imap.mailbox}"),
            Err(BadReference::Namespace { offset: 0, .. })
        ));
        assert_eq!(template("${a..b}").unwrap(), None);
        assert_eq!(template("${1a}").unwrap(), None);
    }
}
