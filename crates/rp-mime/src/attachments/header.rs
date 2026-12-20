//! Every name a part's header block can give a reader (docs/attachments.md
//! rule 2), read lexically from the raw bytes rather than through one
//! parser's idea of the syntax: clients disagree on fields split by a
//! bare CR, on folds inside a value, on parameters after a comma or
//! without a `;`, on RFC 2231 sections out of order or with gaps, on
//! encoded words where RFC 2047 does not allow them, and on fields other
//! than `Content-Type` and `Content-Disposition`. Every reading is
//! returned; checking more names can only refuse more.
//!
//! Read: every `name` and `filename` parameter of any field, in its plain,
//! RFC 2231 (`name*`) and continued (`name*0`, `name*0*`, ...) forms,
//! quoted or not; `Content-Name`, `X-Sun-Data-Name`, and the last path
//! segment of `Content-Location`. Not read: `Content-Description`, which
//! is prose.

use super::cost;
use super::{Budget, Fail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use std::collections::{BTreeMap, HashSet};

/// A field: its name and its value, as two readings of the folds: line
/// breaks removed (the white space after them kept, as RFC 5322 unfolds)
/// and with that white space removed too.
struct Field {
    name: String,
    values: [String; 2],
}

/// The fields of a header block, with lines split at CRLF and LF, or also
/// at a bare CR.
fn fields(
    header: &[u8],
    bare_cr: bool,
    budget: &mut Budget,
) -> Result<(Vec<Field>, cost::Held), Fail> {
    budget.search(header.len())?;
    let text = String::from_utf8_lossy(header);
    let mut lines: Vec<&str> = Vec::new();
    let mut rest: &str = &text;
    while !rest.is_empty() {
        let end = rest
            .char_indices()
            // CRLF ends a line in both readings: a CR kept at the end of a
            // line would stay inside a folded value (`evil.` CRLF ` exe`
            // read `evil.\rexe`), and the bare CR reading does not mend
            // that when another bare CR in the field misleads it.
            .find(|&(i, c)| {
                c == '\n' || (c == '\r' && (bare_cr || rest[i + 1..].starts_with('\n')))
            })
            .map(|(i, _)| i);
        match end {
            Some(i) => {
                lines.push(&rest[..i]);
                let skip = if rest[i..].starts_with("\r\n") { 2 } else { 1 };
                rest = &rest[i + skip..];
            }
            None => {
                lines.push(rest);
                rest = "";
            }
        }
    }
    // The lines, and the fields made of them, held while they are read:
    // each field is a record and three strings, which a header of short
    // fields (`a:b`) makes 50 times its size (review of #42).
    let mut held = cost::Held::new(16 * lines.len() + 2 * header.len());
    let mut out: Vec<Field> = Vec::new();
    for line in lines {
        let folded = line.starts_with([' ', '\t']);
        match out.last_mut() {
            Some(Field {
                values: [kept, removed],
                ..
            }) if folded => {
                kept.push_str(line);
                removed.push_str(line.trim_start_matches([' ', '\t']));
            }
            _ => {
                let Some((name, value)) = line.split_once(':') else {
                    continue;
                };
                held.add(FIELD_BYTES);
                out.push(Field {
                    name: name.trim().to_ascii_lowercase(),
                    values: [value.into(), value.into()],
                });
            }
        }
    }
    Ok((out, held))
}

/// What a [`Field`] holds besides its text: the record, twice over for
/// its list's spare room, and its three strings' allocations.
pub(super) const FIELD_BYTES: usize = 2 * std::mem::size_of::<Field>() + 3 * cost::ALLOCATION;

/// The names of the fields, lower case, with lines split at CRLF and LF
/// or also at a bare CR.
pub fn field_names(header: &[u8], bare_cr: bool, budget: &mut Budget) -> Result<Vec<String>, Fail> {
    let (fields, _held) = fields(header, bare_cr, budget)?;
    Ok(fields.into_iter().map(|f| f.name).collect())
}

/// The names a part's header block gives, in every reading, each once.
pub struct Swept {
    /// From the part's own MIME fields that name a file: the `name` and
    /// `filename` parameters of `Content-Type` and `Content-Disposition`,
    /// `Content-Name` and `X-Sun-Data-Name`.
    pub names: Vec<String>,
    /// From `Content-Location`: a name to check, never a claim of what the
    /// file is (a web page's resources are named by it too).
    pub location: Vec<String>,
}

/// Every name the header block gives (docs/attachments.md rule 2), in
/// every reading, each once. Only the part's own MIME fields are read:
/// a `Subject` or any other field names no file. Every pass over the
/// header is charged as searched, and every name found (before
/// duplicates are dropped) as kept.
pub fn sweep(header: &[u8], budget: &mut Budget) -> Result<Swept, Fail> {
    let mut found = Vec::new();
    let mut located = Vec::new();
    let mut held = cost::Held::default();
    for bare_cr in [false, true] {
        let (fields, _fields) = fields(header, bare_cr, budget)?;
        for field in fields {
            for value in &field.values {
                // The parameters' names are charged as they are made; the
                // other fields' names here.
                let (more, into_location, charged) = match field.name.as_str() {
                    "content-type" | "content-disposition" => {
                        (parameters(value, budget)?, false, true)
                    }
                    "content-name" | "x-sun-data-name" => {
                        (words(unquote(value.trim()), budget)?, false, false)
                    }
                    "content-location" => match location_name(&unquote(value.trim())) {
                        Some(last) => (words(last, budget)?, true, false),
                        None => continue,
                    },
                    _ => continue,
                };
                for name in &more {
                    if !charged {
                        budget.names(name.len())?;
                    }
                    held.add(super::NAME_OVERHEAD + name.len());
                }
                if into_location {
                    located.extend(more);
                } else {
                    found.extend(more);
                }
            }
        }
    }
    Ok(Swept {
        names: unique(found),
        location: unique(located),
    })
}

/// Every name [`sweep`] gives, from `Content-Location` too.
#[cfg(test)]
pub fn names(header: &[u8], budget: &mut Budget) -> Result<Vec<String>, Fail> {
    let swept = sweep(header, budget)?;
    Ok(unique(
        swept.names.into_iter().chain(swept.location).collect(),
    ))
}

/// Each name once, in the order found, without empty ones. The set that
/// finds the ones seen borrows them, and is held.
pub(super) fn unique(names: Vec<String>) -> Vec<String> {
    let _set = cost::Held::new(cost::SET_ENTRY * names.len());
    let mut seen = HashSet::new();
    let first: Vec<bool> = names
        .iter()
        .map(|name| !name.is_empty() && seen.insert(name.as_str()))
        .collect();
    drop(seen);
    names
        .into_iter()
        .zip(first)
        .filter_map(|(name, first)| first.then_some(name))
        .collect()
}

/// The name a `Content-Location` gives: the last segment of its path,
/// without query or fragment. A URL without a path (`https://example.com`)
/// gives none, as does a path that ends with `/`.
fn location_name(value: &str) -> Option<String> {
    let value = value.split(['?', '#']).next().unwrap_or(value);
    let path = match value.split_once("://") {
        // After the authority: what follows the first `/`.
        Some((_, rest)) => rest.split_once('/').map(|(_, path)| path)?,
        None => value,
    };
    let last = path.rsplit(['/', '\\']).next().unwrap_or(path);
    (!last.is_empty()).then(|| last.to_owned())
}

fn unquote(value: &str) -> String {
    let value = value.trim();
    match value.strip_prefix('"') {
        Some(inner) => quoted(inner).0,
        None => value.to_owned(),
    }
}

/// A quoted string's content after its opening quote, with `\` escapes
/// removed, up to the closing quote or the end; and the bytes it took.
fn quoted(text: &str) -> (String, usize) {
    let mut out = String::new();
    let mut escaped = false;
    for (i, c) in text.char_indices() {
        match c {
            _ if escaped => {
                out.push(c);
                escaped = false;
            }
            '\\' => escaped = true,
            '"' => return (out, i + 1),
            _ => out.push(c),
        }
    }
    (out, text.len())
}

/// One `name` or `filename` parameter found in a value.
struct Parameter {
    base: &'static str,
    /// The RFC 2231 section, for `name*0`, `name*1`, ...
    section: Option<u32>,
    /// `*` at the end: the value is RFC 2231 encoded.
    extended: bool,
    value: String,
}

/// What a [`Parameter`] holds besides its value: the record, twice over
/// for its list's spare room, and its value's allocation.
pub(super) const PARAMETER_BYTES: usize = 2 * std::mem::size_of::<Parameter>() + cost::ALLOCATION;

/// Every `name` and `filename` parameter in a field value, wherever it is
/// (after `;`, `,`, white space or anything else that is not part of a
/// longer parameter name), and the names they make. Each name made is
/// charged as a name before it is kept, so the name limits bound what is
/// made, not only what is returned; the values found, at most a few per
/// byte searched, are held.
pub(super) fn parameters(value: &str, budget: &mut Budget) -> Result<Vec<String>, Fail> {
    budget.search(value.len())?;
    let lower = value.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut found = Vec::new();
    let mut held = cost::Held::default();
    let mut keep = |found: &mut Vec<Parameter>, p: Parameter, _: &mut Budget| {
        held.add(PARAMETER_BYTES + p.value.len());
        found.push(p);
        Ok::<(), Fail>(())
    };
    let mut at = 0;
    while at < bytes.len() {
        let rest = &lower[at..];
        let base = if rest.starts_with("filename") {
            "filename"
        } else if rest.starts_with("name") {
            "name"
        } else {
            at += rest.chars().next().map_or(1, char::len_utf8);
            continue;
        };
        let before = lower[..at].chars().next_back();
        if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            at += base.len();
            continue;
        }
        let mut pos = at + base.len();
        let mut section = None;
        let mut extended = false;
        if bytes.get(pos) == Some(&b'*') {
            pos += 1;
            let digits = lower[pos..].bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 {
                section = lower[pos..pos + digits].parse().ok();
                pos += digits;
                if bytes.get(pos) == Some(&b'*') {
                    extended = true;
                    pos += 1;
                }
            } else {
                extended = true;
            }
        }
        while bytes.get(pos).is_some_and(|b| b.is_ascii_whitespace()) {
            pos += 1;
        }
        if bytes.get(pos) != Some(&b'=') {
            at += base.len();
            continue;
        }
        pos += 1;
        while bytes.get(pos).is_some_and(|b| b.is_ascii_whitespace()) {
            pos += 1;
        }
        // From the original value, which the lower-case copy mirrors byte
        // for byte (ASCII lower-casing keeps every length).
        let quoted_value = value[pos..].starts_with('"');
        let (text, used) = if quoted_value {
            let (text, used) = quoted(&value[pos + 1..]);
            (text, used + 1)
        } else {
            let end = value[pos..].find(';').unwrap_or(value.len() - pos);
            (value[pos..pos + end].trim().to_owned(), end)
        };
        // An unquoted value read to `;`, and also to white space (a comment
        // or another parameter after it) and to a `,` before it; a quoted
        // one holds its commas (`"Example.com, LLC.pdf"`).
        if !quoted_value && let Some(cut) = text.split_whitespace().next().filter(|c| *c != text) {
            let value = cut.to_owned();
            keep(
                &mut found,
                Parameter {
                    base,
                    section,
                    extended,
                    value,
                },
                budget,
            )?;
        }
        if !quoted_value && let Some((cut, _)) = text.split_once(',') {
            let value = cut.trim().to_owned();
            keep(
                &mut found,
                Parameter {
                    base,
                    section,
                    extended,
                    value,
                },
                budget,
            )?;
        }
        keep(
            &mut found,
            Parameter {
                base,
                section,
                extended,
                value: text,
            },
            budget,
        )?;
        at = pos + used.max(1);
    }
    names_of(found, budget)
}

/// A parameter's sections by number, each with every value given for it
/// (extended or not).
type Sections = BTreeMap<u32, Vec<(bool, String)>>;

/// The names the parameters make: each value alone, decoded, and each
/// parameter's sections joined in order.
fn names_of(parameters: Vec<Parameter>, budget: &mut Budget) -> Result<Vec<String>, Fail> {
    let mut names = Vec::new();
    // The names made, held while the parameters still are.
    let mut held = cost::Held::default();
    // Every value of a section given twice is kept: readers take the
    // first or the last.
    let mut sections: BTreeMap<&str, Sections> = BTreeMap::new();
    for p in parameters {
        match p.section {
            Some(n) => {
                sections
                    .entry(p.base)
                    .or_default()
                    .entry(n)
                    .or_default()
                    .push((p.extended, p.value));
            }
            None if p.extended => {
                kept(&mut names, extended(&p.value, budget)?, budget, &mut held)?;
            }
            None => kept(&mut names, words(p.value, budget)?, budget, &mut held)?,
        }
    }
    for parts in sections.values() {
        for (pick, strict) in [(0, false), (0, true), (1, false), (1, true)] {
            let mut joined = Vec::new();
            let mut charset = None;
            let chosen = parts.values().map(|values| match pick {
                0 => &values[0],
                _ => &values[values.len() - 1],
            });
            for (i, (extended, value)) in chosen.enumerate() {
                if *extended {
                    let value = if i == 0 {
                        let (cs, rest) = charset_of(value);
                        charset = cs;
                        rest
                    } else {
                        value.as_str()
                    };
                    joined.extend(percent_decoded(value, strict));
                } else {
                    joined.extend_from_slice(value.as_bytes());
                }
            }
            budget.search(joined.len())?;
            let text = decode_charset(charset.as_deref(), &joined);
            kept(&mut names, words(text, budget)?, budget, &mut held)?;
        }
    }
    Ok(names)
}

/// `more` kept in `names`, each charged as a name first.
fn kept(
    names: &mut Vec<String>,
    more: Vec<String>,
    budget: &mut Budget,
    held: &mut cost::Held,
) -> Result<(), Fail> {
    for name in more {
        budget.names(name.len())?;
        held.add(super::NAME_OVERHEAD + name.len());
        names.push(name);
    }
    Ok(())
}

/// `charset'language'rest`: the charset, and the rest; a value without
/// the two quotes has no charset.
fn charset_of(value: &str) -> (Option<String>, &str) {
    let mut parts = value.splitn(3, '\'');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(charset), Some(_), Some(rest)) => (Some(charset.to_ascii_lowercase()), rest),
        _ => (None, value),
    }
}

/// An RFC 2231 value: charset, language, then percent-encoded bytes;
/// read with a `%` that starts no escape kept, and dropped, as readers do
/// either.
fn extended(value: &str, budget: &mut Budget) -> Result<Vec<String>, Fail> {
    let (charset, rest) = charset_of(value);
    budget.search(2 * value.len())?;
    Ok([false, true]
        .map(|strict| decode_charset(charset.as_deref(), &percent_decoded(rest, strict)))
        .into())
}

/// `%XX` escapes decoded; with `strict`, a `%` that starts none dropped.
fn percent_decoded(value: &str, strict: bool) -> Vec<u8> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (bytes[i], hex) {
            (b'%', Some(byte)) => {
                out.push(byte);
                i += 3;
            }
            (b'%', None) if strict => i += 1,
            (byte, _) => {
                out.push(byte);
                i += 1;
            }
        }
    }
    out
}

/// A value with its encoded words decoded, read both ways readers do:
/// white space between two encoded words dropped (RFC 2047 6.2) and kept.
fn words(value: String, budget: &mut Budget) -> Result<Vec<String>, Fail> {
    Ok(vec![
        decode_words(value.clone(), true, budget)?,
        decode_words(value, false, budget)?,
    ])
}

/// Bytes in a charset: UTF-16 in either order and Latin-1 as such,
/// anything else as UTF-8 with replacement characters.
fn decode_charset(charset: Option<&str>, bytes: &[u8]) -> String {
    let units = |le: bool| -> String {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| {
                if le {
                    u16::from_le_bytes(pair)
                } else {
                    u16::from_be_bytes(pair)
                }
            })
            .collect();
        String::from_utf16_lossy(&units)
    };
    match charset.map(str::to_ascii_lowercase).as_deref() {
        Some("utf-16le") => units(true),
        Some("utf-16" | "utf-16be") => units(false),
        Some("iso-8859-1" | "latin1" | "latin-1" | "windows-1252" | "cp1252") => {
            bytes.iter().map(|&b| char::from(b)).collect()
        }
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// The value with every RFC 2047 encoded word decoded, wherever it is
/// (inside quotes and parameters too, which RFC 2047 does not allow but
/// clients read); with `drop_space`, white space between two encoded words
/// goes.
fn decode_words(value: String, drop_space: bool, budget: &mut Budget) -> Result<String, Fail> {
    budget.search(value.len())?;
    // No word can close past the last `?=`: once a word starts after it,
    // none later can, and the rest is copied as it is. So each word is
    // looked at no further than that `?=`, and what that costs is charged
    // before it is looked at.
    let Some(last_close) = value.rfind("?=") else {
        return Ok(value);
    };
    let mut out = String::new();
    let mut rest = value.as_str();
    let mut offset = 0;
    let mut after_word = false;
    while let Some(start) = rest.find("=?") {
        let (before, word) = rest.split_at(start);
        let begins = offset + start;
        if begins + 2 > last_close {
            break;
        }
        let reach = last_close + 2 - begins;
        budget.search(reach)?;
        match encoded_word(&word[..reach]) {
            Some((text, used)) => {
                if !(drop_space && after_word && before.trim().is_empty()) {
                    out.push_str(before);
                }
                out.push_str(&text);
                rest = &word[used..];
                offset = begins + used;
                after_word = true;
            }
            None => {
                out.push_str(before);
                out.push_str("=?");
                rest = &word[2..];
                offset = begins + 2;
                after_word = false;
            }
        }
    }
    out.push_str(rest);
    Ok(out)
}

/// Base64 as lax decoders read it: characters outside the alphabet
/// skipped, and each run between `=` decoded on its own (`ZXY=aWwu` is
/// `ev` then `il.`).
fn lax_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for run in text.split('=') {
        let clean: String = run
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/')
            .collect();
        let usable = clean.len() - clean.len() % 4
            + if clean.len() % 4 >= 2 {
                clean.len() % 4
            } else {
                0
            };
        out.extend(STANDARD_NO_PAD.decode(&clean[..usable]).ok()?);
    }
    Some(out)
}

/// `=?charset?B|Q?text?=` at the start of `word`: its text, and its length.
fn encoded_word(word: &str) -> Option<(String, usize)> {
    let inner = word.strip_prefix("=?")?;
    let (charset, inner) = inner.split_once('?')?;
    let (encoding, inner) = inner.split_once('?')?;
    let end = inner.find("?=")?;
    let text = &inner[..end];
    let bytes = match encoding.to_ascii_lowercase().as_str() {
        "b" => match STANDARD_NO_PAD.decode(text.trim_end_matches('=')) {
            Ok(bytes) => bytes,
            Err(_) => lax_base64(text)?,
        },
        "q" => {
            let replaced = text.replace('_', " ");
            let mut out = Vec::new();
            let raw = replaced.as_bytes();
            let mut i = 0;
            while i < raw.len() {
                let hex = raw
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                match (raw[i], hex) {
                    (b'=', Some(byte)) => {
                        out.push(byte);
                        i += 3;
                    }
                    (byte, _) => {
                        out.push(byte);
                        i += 1;
                    }
                }
            }
            out
        }
        _ => return None,
    };
    let used = 2 + charset.len() + 1 + encoding.len() + 1 + end + 2;
    // `charset*language` (RFC 2231 section 5).
    let charset = charset.split('*').next().unwrap_or(charset);
    Some((decode_charset(Some(charset), &bytes), used))
}
