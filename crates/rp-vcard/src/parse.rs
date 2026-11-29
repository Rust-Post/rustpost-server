//! The parser: physical lines to logical lines to one card.

use crate::{Card, Limits, Line, Param, RawCard, RawLine, VCardError, Version, v21, value};
use std::sync::Arc;

fn syntax(line: usize, reason: &'static str) -> VCardError {
    VCardError::Syntax { line, reason }
}

/// Parses one card (a CardDAV PUT body) within `limits`. Line ends may be
/// CRLF, LF or CR; folded lines are unfolded; empty lines are skipped.
/// vCard 2.1 is refused with [`VCardError::UnsupportedVersion`].
pub fn parse(text: &str, limits: &Limits) -> Result<Card, VCardError> {
    let card = parse_one(text, limits, false)?;
    let version = card.value("VERSION").ok_or(VCardError::MissingVersion)?;
    if Version::parse(version).is_none() {
        return Err(VCardError::UnsupportedVersion(version.trim().to_owned()));
    }
    Ok(card)
}

/// Parses a `.vcf` file with any number of cards (an import). Each card is
/// parsed on its own within `limits`, and vCard 2.1 cards are converted to
/// 3.0. Text that is not UTF-8 is read as Latin-1. Text outside cards is
/// ignored. The outer error is [`VCardError::TooManyCards`] when the file
/// has more than `max_cards` cards.
pub fn parse_many(
    text: &[u8],
    limits: &Limits,
    max_cards: usize,
) -> Result<Vec<Result<Card, VCardError>>, VCardError> {
    let text = text.strip_prefix(b"\xef\xbb\xbf").unwrap_or(text);
    let text: std::borrow::Cow<'_, str> = match std::str::from_utf8(text) {
        Ok(s) => s.into(),
        Err(_) => text.iter().map(|&b| b as char).collect::<String>().into(),
    };
    let mut out = Vec::new();
    for segment in segments(&text) {
        if out.len() >= max_cards {
            return Err(VCardError::TooManyCards);
        }
        out.push(parse_import(segment, limits));
    }
    Ok(out)
}

fn parse_import(segment: &str, limits: &Limits) -> Result<Card, VCardError> {
    let card = parse_one(segment, limits, true)?;
    let version = card.value("VERSION").ok_or(VCardError::MissingVersion)?;
    if version.trim() == "2.1" {
        return Ok(v21::to_v3(card));
    }
    if Version::parse(version).is_none() {
        return Err(VCardError::UnsupportedVersion(version.trim().to_owned()));
    }
    Ok(card)
}

/// The text of each card of a file, from its `BEGIN:VCARD` line to its
/// `END:VCARD` line (or the end of the text).
fn segments(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut offset = 0usize;
    for line in text.split_inclusive(['\n']) {
        let here = offset;
        offset += line.len();
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("BEGIN:VCARD") {
            if depth == 0 {
                start = here;
            }
            depth += 1;
        } else if trimmed.eq_ignore_ascii_case("END:VCARD") && depth > 0 {
            depth -= 1;
            if depth == 0 {
                out.push(&text[start..offset]);
            }
        }
    }
    if depth > 0 {
        out.push(&text[start..]);
    }
    out
}

/// One card. `lenient` (imports) skips nested cards (2.1 `AGENT`) instead
/// of refusing them.
fn parse_one(text: &str, limits: &Limits, lenient: bool) -> Result<Card, VCardError> {
    if text.len() > limits.max_size {
        return Err(VCardError::TooLarge);
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut begin: Option<String> = None;
    let mut end: Option<String> = None;
    let mut lines: Vec<Line> = Vec::new();
    let mut nested = 0usize;
    let mut count = 0usize;
    let mut members = 0usize;
    for (unfolded, raw) in logical_lines(text) {
        if unfolded.trim().is_empty() {
            continue;
        }
        count += 1;
        if count > limits.max_lines {
            return Err(VCardError::TooManyLines);
        }
        if end.is_some() {
            return Err(VCardError::NotOneCard);
        }
        let line = content_line(&unfolded, count)?;
        let is_card = line.value.trim().eq_ignore_ascii_case("VCARD") && line.group.is_none();
        if line.name == "BEGIN" && is_card {
            if begin.is_none() {
                begin = Some(raw);
                continue;
            }
            if !lenient {
                return Err(syntax(count, "a nested vCard"));
            }
            nested += 1;
            continue;
        }
        if begin.is_none() {
            return Err(VCardError::NotOneCard);
        }
        if line.name == "END" && is_card {
            if nested > 0 {
                nested -= 1;
            } else {
                end = Some(raw);
            }
            continue;
        }
        if nested > 0 {
            continue;
        }
        if line.is("MEMBER") || line.is("X-ADDRESSBOOKSERVER-MEMBER") {
            members += 1;
            if members > limits.max_members {
                return Err(VCardError::TooManyMembers);
            }
        }
        let mut line = line;
        let spelled = spelled_name(&raw);
        line.raw = Some(Arc::new(RawLine {
            text: raw,
            group: line.group.clone(),
            name: line.name.clone(),
            spelled,
            params: line.params.clone(),
            value: line.value.clone(),
        }));
        lines.push(line);
    }
    let (Some(begin), Some(end)) = (begin, end) else {
        return Err(VCardError::NotOneCard);
    };
    Ok(Card {
        lines,
        raw: Some(Arc::new(RawCard { begin, end })),
    })
}

/// Splits into logical lines: `(unfolded, raw)` where `raw` keeps the
/// folds, joined with CRLF. A quoted-printable value that ends in `=` (a
/// soft line break) continues on the next physical line.
fn logical_lines(text: &str) -> impl Iterator<Item = (String, String)> + '_ {
    let mut physical = physical_lines(text).peekable();
    std::iter::from_fn(move || {
        let first = physical.next()?;
        let mut unfolded = first.to_owned();
        let mut raw = first.to_owned();
        while let Some(next) = physical.peek() {
            if unfolded.ends_with('=') && is_quoted_printable(&unfolded) {
                // A soft line break: the next line continues the value
                // as it is, leading blanks included.
                unfolded.pop();
                unfolded.push_str(next);
            } else if let Some(rest) = next.strip_prefix([' ', '\t']) {
                // A fold right after an empty line is not a continuation.
                if raw.is_empty() {
                    break;
                }
                unfolded.push_str(rest);
            } else {
                break;
            }
            raw.push_str("\r\n");
            raw.push_str(next);
            physical.next();
        }
        Some((unfolded, raw))
    })
}

/// Whether the parameters (the text before the first `:`) say the value
/// is quoted-printable.
fn is_quoted_printable(line: &str) -> bool {
    let head = line.split(':').next().unwrap_or("");
    head.to_ascii_uppercase().contains("QUOTED-PRINTABLE")
}

fn physical_lines(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        match rest.find(['\r', '\n']) {
            Some(at) => {
                let line = &rest[..at];
                let skip = if rest[at..].starts_with("\r\n") { 2 } else { 1 };
                rest = &rest[at + skip..];
                Some(line)
            }
            None => {
                let line = rest;
                rest = "";
                Some(line)
            }
        }
    })
}

/// The property name as written at the start of a raw line.
fn spelled_name(raw: &str) -> String {
    let end = raw.find([';', ':']).unwrap_or(raw.len());
    let full = &raw[..end];
    full.split_once('.').map_or(full, |(_, n)| n).to_owned()
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `[group "."] name *(";" param) ":" value`.
fn content_line(text: &str, number: usize) -> Result<Line, VCardError> {
    let end = text
        .find([';', ':'])
        .ok_or(syntax(number, "a line without ':'"))?;
    let full = &text[..end];
    let (group, name) = match full.split_once('.') {
        Some((g, n)) => (Some(g), n),
        None => (None, full),
    };
    if !valid_name(name) {
        return Err(syntax(number, "invalid property name"));
    }
    if let Some(g) = group
        && !valid_name(g)
    {
        return Err(syntax(number, "invalid group name"));
    }
    let mut line = Line::new(name, "");
    line.group = group.map(str::to_owned);
    let mut rest = &text[end..];
    while let Some(after) = rest.strip_prefix(';') {
        let stop = after
            .find(['=', ':', ';'])
            .ok_or(syntax(number, "a line without ':'"))?;
        if after.as_bytes()[stop] != b'=' {
            // A bare parameter (`TEL;WORK:…`): a TYPE value.
            let token = after[..stop].trim();
            if !token.is_empty() {
                if !valid_name(token) {
                    return Err(syntax(number, "invalid parameter"));
                }
                line.params.push(Param {
                    name: "TYPE".to_owned(),
                    values: vec![token.to_owned()],
                });
            }
            rest = &after[stop..];
            continue;
        }
        let pname = after[..stop].trim();
        if !valid_name(pname) {
            return Err(syntax(number, "invalid parameter name"));
        }
        let mut param = Param {
            name: pname.to_ascii_uppercase(),
            values: Vec::new(),
        };
        let mut cursor = &after[stop + 1..];
        loop {
            let (value, next) = if let Some(quoted) = cursor.strip_prefix('"') {
                let close = quoted
                    .find('"')
                    .ok_or(syntax(number, "an unterminated quoted parameter"))?;
                (&quoted[..close], &quoted[close + 1..])
            } else {
                let stop = cursor.find([',', ';', ':']).unwrap_or(cursor.len());
                (&cursor[..stop], &cursor[stop..])
            };
            param.values.push(value::decode_carets(value));
            match next.strip_prefix(',') {
                Some(more) => cursor = more,
                None => {
                    cursor = next;
                    break;
                }
            }
        }
        line.params.push(param);
        rest = cursor;
    }
    let value = rest
        .strip_prefix(':')
        .ok_or(syntax(number, "a parameter value is followed by junk"))?;
    line.value = value.to_owned();
    Ok(line)
}
