//! vCard 3.0 ↔ 4.0 (docs/contacts.md 4.7). Only lines whose syntax differs
//! between the versions change; every other line keeps its bytes.

use crate::props::{
    binary_of, is_base64_encoding, media_type_of_token, parse_partial_date, token_of_media_type,
};
use crate::{Card, Line, Param, Version, value};

/// 3.0 properties that 4.0 lacks, carried as `X-RUSTPOST-V3-<name>`.
const V3_ONLY: [&str; 7] = [
    "LABEL",
    "MAILER",
    "CLASS",
    "NAME",
    "SORT-STRING",
    "AGENT",
    "PROFILE",
];
const V3_PREFIX: &str = "X-RUSTPOST-V3-";
const BINARY: [&str; 4] = ["PHOTO", "LOGO", "SOUND", "KEY"];
const APPLE_NO_YEAR: &str = "1604";

impl Card {
    /// The card in the other version. Unchanged lines that mean the same in
    /// both versions are kept verbatim. A card converted and converted back
    /// equals the original for the forms clients write (see the tests).
    pub fn converted(&self, to: Version) -> Card {
        if self.version() == to {
            return self.clone();
        }
        let mut card = self.clone();
        for line in &mut card.lines {
            match to {
                Version::V4 => to_v4(line),
                Version::V3 => to_v3(line),
            }
        }
        if to == Version::V4
            && let Some(at) = card.lines.iter().position(|l| l.is("VERSION"))
            && at != 0
        {
            let version = card.lines.remove(at);
            card.lines.insert(0, version);
        }
        card
    }
}

fn is_binary(line: &Line) -> bool {
    BINARY.iter().any(|b| line.is(b))
}

fn to_v4(line: &mut Line) {
    if line.is("VERSION") {
        line.value = "4.0".to_owned();
        return;
    }
    if let Some(name) = V3_ONLY.iter().find(|n| line.is(n)) {
        line.name = format!("{V3_PREFIX}{name}");
        return;
    }
    if line.is("X-ADDRESSBOOKSERVER-KIND") {
        line.name = "KIND".to_owned();
        return;
    }
    if line.is("X-ADDRESSBOOKSERVER-MEMBER") {
        line.name = "MEMBER".to_owned();
        return;
    }
    if is_binary(line) {
        if is_base64_encoding(line) {
            let media_type = binary_of(line)
                .and_then(|b| b.media_type)
                .unwrap_or_else(|| "application/octet-stream".to_owned());
            let data: String = line.value.chars().filter(|c| !c.is_whitespace()).collect();
            line.remove_param("ENCODING");
            remove_media_tokens(line);
            line.value = format!("data:{media_type};base64,{data}");
        } else if line
            .param("VALUE")
            .is_some_and(|v| v.eq_ignore_ascii_case("uri"))
        {
            line.remove_param("VALUE");
        }
    } else if line.is("TEL")
        && line.param("VALUE").is_none()
        && value::is_tel_uri_number(line.value.trim())
    {
        line.params.insert(0, Param::new("VALUE", "uri"));
        line.value = format!("tel:{}", line.value.trim());
    } else if line.is("BDAY")
        && let Some(omit) = line.param("X-APPLE-OMIT-YEAR").map(str::to_owned)
        && let Some(date) = parse_partial_date(&line.value)
        && date.year.map(|y| y.to_string()) == Some(omit.trim().to_owned())
        && let (Some(m), Some(d)) = (date.month, date.day)
    {
        line.remove_param("X-APPLE-OMIT-YEAR");
        line.value = format!("--{m:02}{d:02}");
    }
    pref_to_v4(line);
}

fn to_v3(line: &mut Line) {
    if line.is("VERSION") {
        line.value = "3.0".to_owned();
        return;
    }
    if let Some(rest) = line.name.strip_prefix(V3_PREFIX)
        && V3_ONLY.contains(&rest)
    {
        line.name = rest.to_owned();
        return;
    }
    if line.is("KIND") && line.value.trim().eq_ignore_ascii_case("group") {
        line.name = "X-ADDRESSBOOKSERVER-KIND".to_owned();
        return;
    }
    if line.is("MEMBER") {
        line.name = "X-ADDRESSBOOKSERVER-MEMBER".to_owned();
        return;
    }
    if is_binary(line) {
        let raw = line.value.trim().to_owned();
        if raw.len() >= 5 && raw[..5].eq_ignore_ascii_case("data:") {
            if let Some((meta, data)) = raw[5..].split_once(',') {
                let mut parts = meta.split(';');
                let media_type = parts.next().map(str::trim).filter(|m| !m.is_empty());
                let base64 = parts.any(|p| p.trim().eq_ignore_ascii_case("base64"));
                let encoded = if base64 {
                    data.to_owned()
                } else {
                    use base64::Engine;
                    let bytes = binary_of(line)
                        .and_then(|b| match b.data {
                            crate::BinaryData::Inline(bytes) => Some(bytes),
                            crate::BinaryData::Uri(_) => None,
                        })
                        .unwrap_or_default();
                    base64::engine::general_purpose::STANDARD.encode(bytes)
                };
                let mut front = vec![Param::new("ENCODING", "b")];
                if let Some(mt) = media_type {
                    front.push(Param::new("TYPE", token_of_media_type(mt)));
                }
                line.remove_param("MEDIATYPE");
                line.params.splice(0..0, front);
                line.value = encoded;
            }
        } else if line.param("VALUE").is_none() && raw.contains(':') {
            line.params.insert(0, Param::new("VALUE", "uri"));
        }
    } else if line.is("TEL")
        && line
            .param("VALUE")
            .is_some_and(|v| v.eq_ignore_ascii_case("uri"))
        && line.value.trim().len() > 4
        && line.value.trim()[..4].eq_ignore_ascii_case("tel:")
    {
        line.remove_param("VALUE");
        line.value = line.value.trim()[4..].to_owned();
    } else if line.is("BDAY")
        && line.value.trim().starts_with("--")
        && let Some(date) = parse_partial_date(&line.value)
        && let (None, Some(m), Some(d)) = (date.year, date.month, date.day)
    {
        line.params
            .insert(0, Param::new("X-APPLE-OMIT-YEAR", APPLE_NO_YEAR));
        line.value = format!("{APPLE_NO_YEAR}-{m:02}-{d:02}");
    }
    pref_to_v3(line);
}

/// Removes the `TYPE` values that name a media type (`JPEG`, `PGP-KEYS`).
fn remove_media_tokens(line: &mut Line) {
    let name = line.name.clone();
    for param in line.params.iter_mut().filter(|p| p.name == "TYPE") {
        param
            .values
            .retain(|v| media_type_of_token(&name, v).is_none());
    }
    line.params
        .retain(|p| p.name != "TYPE" || !p.values.is_empty());
}

/// `TYPE=pref` becomes `PREF=1`. When `pref` had a `TYPE` parameter of
/// its own (Apple's `type=WORK;type=pref`), `PREF=1` takes its place; when
/// it shared one with other values (`TYPE=WORK,PREF`), `PREF=1` goes
/// right before that parameter. [`pref_to_v3`] reads the position back.
fn pref_to_v4(line: &mut Line) {
    let Some(at) = line.params.iter().position(|p| {
        p.name == "TYPE"
            && p.values
                .iter()
                .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("pref")))
    }) else {
        return;
    };
    let param = &mut line.params[at];
    let mut values = Vec::new();
    for v in &param.values {
        let rest: Vec<&str> = v
            .split(',')
            .filter(|t| !t.trim().eq_ignore_ascii_case("pref"))
            .collect();
        if !rest.is_empty() {
            values.push(rest.join(","));
        }
    }
    param.values = values;
    if param.values.is_empty() {
        line.params[at] = Param::new("PREF", "1");
    } else if line.param("PREF").is_none() {
        line.params.insert(at, Param::new("PREF", "1"));
    }
}

/// `PREF=1` becomes `TYPE=pref`: merged into the `TYPE` parameter right
/// after it (in its case: `PREF` among uppercase values), else a `TYPE`
/// parameter of its own in its place. Other `PREF` values are kept.
fn pref_to_v3(line: &mut Line) {
    let Some(at) = line
        .params
        .iter()
        .position(|p| p.name == "PREF" && p.value().trim() == "1")
    else {
        return;
    };
    if line.params.get(at + 1).is_some_and(|p| p.name == "TYPE") {
        let values = &mut line.params[at + 1].values;
        let upper = values
            .iter()
            .all(|v| !v.chars().any(|c| c.is_ascii_lowercase()));
        values.push(if upper { "PREF" } else { "pref" }.to_owned());
        line.params.remove(at);
    } else {
        line.params[at] = Param::new("TYPE", "pref");
    }
}
