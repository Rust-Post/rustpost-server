//! vCard 2.1 to 3.0, for imports only (docs/contacts.md 2.2). 2.1 differs
//! from 3.0 in its parameters (bare `TYPE` values, `ENCODING`, `CHARSET`),
//! in quoted-printable values, and in escaping: only `;` is escaped, and
//! commas are plain text.

use crate::{Card, Line, Param, value};

/// Structured properties whose components are separated by `;`.
const STRUCTURED: &[&str] = &["N", "ADR", "ORG"];
/// Properties whose value is TEXT and must be escaped for 3.0.
const TEXT: &[&str] = &["FN", "NOTE", "TITLE", "ROLE", "LABEL", "NICKNAME", "MAILER"];

/// Converts a card parsed from 2.1 text to vCard 3.0.
pub(crate) fn to_v3(mut card: Card) -> Card {
    card.raw = None;
    for line in &mut card.lines {
        convert_line(line);
    }
    card
}

fn convert_line(line: &mut Line) {
    line.detach();
    if line.is("VERSION") {
        line.value = "3.0".to_owned();
        line.params.clear();
        return;
    }
    let mut types: Vec<String> = Vec::new();
    let mut quoted_printable = false;
    let mut base64 = false;
    let mut charset: Option<String> = None;
    let mut kept: Vec<Param> = Vec::new();
    for param in std::mem::take(&mut line.params) {
        match param.name.as_str() {
            "TYPE" => {
                for v in param.values {
                    match v.to_ascii_uppercase().as_str() {
                        "QUOTED-PRINTABLE" => quoted_printable = true,
                        "BASE64" | "B" => base64 = true,
                        "8BIT" | "7BIT" => {}
                        _ => types.push(v),
                    }
                }
            }
            "ENCODING" => match param.value().to_ascii_uppercase().as_str() {
                "QUOTED-PRINTABLE" => quoted_printable = true,
                "BASE64" | "B" => base64 = true,
                _ => {}
            },
            "CHARSET" => charset = Some(param.value().to_ascii_uppercase()),
            _ => kept.push(param),
        }
    }
    let mut params = Vec::new();
    if base64 {
        params.push(Param::new("ENCODING", "b"));
    }
    if !types.is_empty() {
        params.push(Param {
            name: "TYPE".to_owned(),
            values: types,
        });
    }
    params.extend(kept);
    line.params = params;
    if base64 {
        line.value.retain(|c| !c.is_whitespace());
        return;
    }
    let raw = if quoted_printable {
        decode_quoted_printable(&line.value, charset.as_deref())
    } else {
        line.value.clone()
    };
    let name = line.name.as_str();
    line.value = if STRUCTURED.contains(&name) {
        split_21(&raw)
            .iter()
            .map(|c| value::escape(c))
            .collect::<Vec<_>>()
            .join(";")
    } else if TEXT.contains(&name) {
        value::escape(&unescape_21(&raw))
    } else {
        raw.replace("\r\n", "\\n").replace('\n', "\\n")
    };
}

/// 2.1 components: split at `;` not preceded by a backslash, `\;` read as
/// `;`.
fn split_21(raw: &str) -> Vec<String> {
    let mut parts = vec![String::new()];
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&';') => {
                parts.last_mut().expect("one part").push(';');
                chars.next();
            }
            ';' => parts.push(String::new()),
            c => parts.last_mut().expect("one part").push(c),
        }
    }
    parts
}

fn unescape_21(raw: &str) -> String {
    raw.replace("\\;", ";")
}

/// `=XX` escapes to bytes, read in `charset` (UTF-8 unless Latin-1 or
/// Windows-1252 is named). Soft line breaks were removed by the parser.
fn decode_quoted_printable(text: &str, charset: Option<&str>) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'='
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    let latin = matches!(
        charset,
        Some("ISO-8859-1" | "ISO-8859-15" | "WINDOWS-1252" | "LATIN1" | "CP1252")
    );
    if latin {
        out.iter().map(|&b| b as char).collect()
    } else {
        match String::from_utf8(out) {
            Ok(s) => s,
            Err(e) => e.into_bytes().iter().map(|&b| b as char).collect(),
        }
    }
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
