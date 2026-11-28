//! Building messages for composers such as JMAP `Email/set`: header
//! encoding (RFC 2047, RFC 2231), transfer encodings and the multipart
//! layout. Everything written here is plain 7-bit, so it survives any relay.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use mail_parser::DateTime;

/// Longest line we write, short of the 78 RFC 5322 recommends.
const LINE: usize = 76;
/// Raw bytes per RFC 2047 `B` encoded word: 39 bytes are 52 base64
/// characters, 64 with `=?utf-8?B?` and `?=`, so even the first word fits
/// on the line after a long field name.
const WORD_BYTES: usize = 39;

/// An address with an optional display name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mailbox {
    pub name: Option<String>,
    pub email: String,
}

/// A leaf part whose bytes are sent as they are, base64 encoded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attachment {
    /// `type/subtype`, already validated by the caller.
    pub media_type: String,
    pub charset: Option<String>,
    pub name: Option<String>,
    /// `Content-Disposition: inline` rather than `attachment`.
    pub inline: bool,
    /// Without angle brackets.
    pub cid: Option<String>,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// `text/plain` or, with `html`, `text/html`, in UTF-8.
    Text {
        html: bool,
        text: String,
    },
    Attachment(Attachment),
    /// An iCalendar object as a `text/calendar` part with a `method`
    /// parameter (RFC 6047 §2.4), such as the alternative of an iMIP
    /// invitation. `text` is iCalendar with CRLF line endings, sent as it
    /// is in base64; `method` is the object's `METHOD`.
    Calendar {
        method: String,
        text: String,
    },
    Multipart {
        subtype: &'static str,
        parts: Vec<Body>,
    },
}

impl Body {
    /// The usual layout of a composed message: the plain and HTML versions
    /// as `multipart/alternative`, images the HTML shows (`inline`, with a
    /// Content-ID) beside it in `multipart/related`, and everything in
    /// `multipart/mixed` with the attachments. Inline images without an
    /// HTML body to show them are ordinary attachments.
    pub fn standard(
        text: Option<String>,
        html: Option<String>,
        inline: Vec<Attachment>,
        mut attachments: Vec<Attachment>,
    ) -> Self {
        let text = text.map(|text| Body::Text { html: false, text });
        let html = match html {
            Some(html) => {
                let html = Body::Text {
                    html: true,
                    text: html,
                };
                if inline.is_empty() {
                    Some(html)
                } else {
                    let mut parts = vec![html];
                    parts.extend(inline.into_iter().map(Body::Attachment));
                    Some(Body::Multipart {
                        subtype: "related",
                        parts,
                    })
                }
            }
            None => {
                attachments.splice(0..0, inline);
                None
            }
        };
        let main = match (text, html) {
            (Some(text), Some(html)) => Body::Multipart {
                subtype: "alternative",
                parts: vec![text, html],
            },
            (Some(body), None) | (None, Some(body)) => body,
            (None, None) => Body::Text {
                html: false,
                text: String::new(),
            },
        };
        if attachments.is_empty() {
            return main;
        }
        let mut parts = vec![main];
        parts.extend(attachments.into_iter().map(Body::Attachment));
        Body::Multipart {
            subtype: "mixed",
            parts,
        }
    }
}

/// A message to build. Ids are without angle brackets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub from: Vec<Mailbox>,
    pub sender: Option<Mailbox>,
    pub to: Vec<Mailbox>,
    pub cc: Vec<Mailbox>,
    pub bcc: Vec<Mailbox>,
    pub reply_to: Vec<Mailbox>,
    pub subject: Option<String>,
    /// An RFC 5322 date, as [`date_rfc5322`] or [`parse_rfc3339`] give.
    pub date: String,
    pub message_id: String,
    pub in_reply_to: Vec<String>,
    pub references: Vec<String>,
    pub body: Body,
    /// Random text that makes the multipart boundaries unique, so they
    /// cannot occur in an attached message.
    pub boundary_seed: String,
}

/// A Unix timestamp as an RFC 5322 date in UTC.
pub fn date_rfc5322(seconds: i64) -> String {
    DateTime::from_timestamp(seconds).to_rfc822()
}

/// An RFC 3339 date (JMAP `Date`) as an RFC 5322 date with the same offset,
/// and its Unix timestamp.
pub fn parse_rfc3339(value: &str) -> Option<(String, i64)> {
    // The parser is lenient, so the shape is checked first:
    // `YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)`.
    let b = value.as_bytes();
    let digits = |range: std::ops::Range<usize>| {
        b.get(range)
            .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
    };
    let mut rest = 19;
    let shaped = digits(0..4)
        && b.get(4) == Some(&b'-')
        && digits(5..7)
        && b.get(7) == Some(&b'-')
        && digits(8..10)
        && matches!(b.get(10), Some(b'T' | b't'))
        && digits(11..13)
        && b.get(13) == Some(&b':')
        && digits(14..16)
        && b.get(16) == Some(&b':')
        && digits(17..19);
    if !shaped {
        return None;
    }
    if b.get(rest) == Some(&b'.') {
        rest += 1;
        let start = rest;
        while b.get(rest).is_some_and(u8::is_ascii_digit) {
            rest += 1;
        }
        if rest == start {
            return None;
        }
    }
    let zone_ok = match &b[rest..] {
        [b'Z' | b'z'] => true,
        [b'+' | b'-', h1, h2, b':', m1, m2] => [h1, h2, m1, m2].iter().all(|d| d.is_ascii_digit()),
        _ => false,
    };
    if !zone_ok {
        return None;
    }
    let date = DateTime::parse_rfc3339(value).filter(DateTime::is_valid)?;
    Some((date.to_rfc822(), date.to_timestamp()))
}

/// Builds the message. The result uses CRLF line endings throughout.
pub fn build(message: &Message) -> Vec<u8> {
    let mut out = Vec::new();
    let addresses = [
        ("From", &message.from),
        ("To", &message.to),
        ("Cc", &message.cc),
        ("Bcc", &message.bcc),
        ("Reply-To", &message.reply_to),
    ];
    header_tokens(&mut out, "Date", message.date.split(' ').map(str::to_owned));
    for (name, list) in &addresses[..1] {
        address_header(&mut out, name, list);
    }
    if let Some(sender) = &message.sender {
        address_header(&mut out, "Sender", std::slice::from_ref(sender));
    }
    for (name, list) in &addresses[1..] {
        address_header(&mut out, name, list);
    }
    if let Some(subject) = &message.subject {
        unstructured(&mut out, "Subject", subject);
    }
    id_header(
        &mut out,
        "Message-ID",
        std::slice::from_ref(&message.message_id),
    );
    id_header(&mut out, "In-Reply-To", &message.in_reply_to);
    id_header(&mut out, "References", &message.references);
    out.extend_from_slice(b"MIME-Version: 1.0\r\n");
    let mut counter = 0;
    write_body(
        &mut out,
        &message.body,
        &message.boundary_seed,
        &mut counter,
    );
    out
}

/// Removes every field called `name` (with its continuation lines) from the
/// message's top-level header block, such as `Bcc` from the copy that is
/// sent.
pub fn remove_header(raw: &[u8], name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut skipping = false;
    let mut offset = 0;
    for line in raw.split_inclusive(|&b| b == b'\n') {
        offset += line.len();
        if line == b"\r\n" || line == b"\n" {
            out.extend_from_slice(line);
            break;
        }
        if !matches!(line.first(), Some(b' ' | b'\t')) {
            let field = line.split(|&b| b == b':').next().unwrap_or_default();
            skipping = field.trim_ascii().eq_ignore_ascii_case(name.as_bytes());
        }
        if !skipping {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(raw.get(offset..).unwrap_or_default());
    out
}

/// Control characters would end the header line; they become spaces.
fn clean(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Writes `Name: token token ...`, folding before a token that would make
/// the line longer than [`LINE`].
fn header_tokens(out: &mut Vec<u8>, name: &str, tokens: impl IntoIterator<Item = String>) {
    out.extend_from_slice(name.as_bytes());
    out.push(b':');
    let mut line = name.len() + 1;
    for token in tokens {
        if line + 1 + token.len() > LINE && line > name.len() + 1 {
            out.extend_from_slice(b"\r\n");
            line = 0;
        }
        out.push(b' ');
        out.extend_from_slice(token.as_bytes());
        line += 1 + token.len();
    }
    out.extend_from_slice(b"\r\n");
}

/// RFC 2047 `B` encoded words for `text`, never splitting a character.
fn encoded_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut chunk = String::new();
    for c in text.chars() {
        if chunk.len() + c.len_utf8() > WORD_BYTES {
            words.push(format!("=?utf-8?B?{}?=", STANDARD.encode(&chunk)));
            chunk.clear();
        }
        chunk.push(c);
    }
    if !chunk.is_empty() {
        words.push(format!("=?utf-8?B?{}?=", STANDARD.encode(&chunk)));
    }
    words
}

/// Text that can go into a header as it is: printable ASCII that a decoder
/// would not mistake for an encoded word.
fn is_plain(text: &str) -> bool {
    text.bytes().all(|b| (b' '..=b'~').contains(&b)) && !text.contains("=?")
}

fn unstructured(out: &mut Vec<u8>, name: &str, value: &str) {
    let value = clean(value);
    if is_plain(&value) {
        header_tokens(out, name, value.split(' ').map(str::to_owned));
    } else {
        header_tokens(out, name, encoded_words(&value));
    }
}

fn is_atext(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b)
}

/// A display name as RFC 5322 `phrase` tokens: atoms, a quoted string, or
/// encoded words for anything beyond ASCII.
fn phrase(name: &str) -> Vec<String> {
    let name = clean(name);
    let name = name.trim();
    if !is_plain(name) {
        return encoded_words(name);
    }
    if name
        .split(' ')
        .all(|word| !word.is_empty() && word.bytes().all(is_atext))
    {
        return name.split(' ').map(str::to_owned).collect();
    }
    let mut quoted = String::with_capacity(name.len() + 2);
    quoted.push('"');
    for c in name.chars() {
        if c == '"' || c == '\\' {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    quoted.push('"');
    vec![quoted]
}

fn address_header(out: &mut Vec<u8>, name: &str, list: &[Mailbox]) {
    if list.is_empty() {
        return;
    }
    let mut tokens = Vec::new();
    for (i, mailbox) in list.iter().enumerate() {
        let comma = if i + 1 < list.len() { "," } else { "" };
        match mailbox.name.as_deref().map(str::trim) {
            Some(display) if !display.is_empty() => {
                tokens.extend(phrase(display));
                tokens.push(format!("<{}>{comma}", mailbox.email));
            }
            _ => tokens.push(format!("{}{comma}", mailbox.email)),
        }
    }
    header_tokens(out, name, tokens);
}

fn id_header(out: &mut Vec<u8>, name: &str, ids: &[String]) {
    if !ids.is_empty() {
        header_tokens(out, name, ids.iter().map(|id| format!("<{id}>")));
    }
}

/// Characters of an RFC 2231 extended value per continuation.
const PARAM_CHUNK: usize = 50;

/// A `key=value` parameter. Short ASCII values are quoted strings. Others
/// use RFC 2231 (charset and continuations), except a short Content-Type
/// `name`, which by long practice carries an RFC 2047 encoded word instead;
/// the Content-Disposition `filename` next to it is the standard one.
fn parameter(key: &str, value: &str) -> Vec<String> {
    let value = clean(value);
    let quoted = |v: &str| {
        let mut out = String::with_capacity(v.len() + 2);
        out.push('"');
        for c in v.chars() {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
        out.push('"');
        out
    };
    if is_plain(&value) && value.len() <= PARAM_CHUNK {
        return vec![format!("{key}={}", quoted(&value))];
    }
    if key == "name" && value.len() <= WORD_BYTES {
        return vec![format!(
            "{key}={}",
            quoted(&encoded_words(&value).join(" "))
        )];
    }
    let mut pieces = vec![String::new()];
    for b in value.bytes() {
        let piece = if b.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&b) {
            (b as char).to_string()
        } else {
            format!("%{b:02X}")
        };
        if pieces
            .last()
            .is_some_and(|last| last.len() + piece.len() > PARAM_CHUNK)
        {
            pieces.push(String::new());
        }
        if let Some(last) = pieces.last_mut() {
            last.push_str(&piece);
        }
    }
    pieces
        .iter()
        .enumerate()
        .map(|(i, piece)| {
            let charset = if i == 0 { "utf-8''" } else { "" };
            format!("{key}*{i}*={charset}{piece}")
        })
        .collect()
}

fn line_lengths_ok(bytes: &[u8]) -> bool {
    bytes.split(|&b| b == b'\n').all(|line| line.len() <= 998)
}

/// CRLF line endings, whatever the client sent, ending with one.
fn crlf(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for line in text.replace("\r\n", "\n").replace('\r', "\n").split('\n') {
        out.push_str(line);
        out.push_str("\r\n");
    }
    if text.ends_with('\n') || text.ends_with('\r') {
        out.truncate(out.len() - 2);
    }
    out
}

/// Quoted-printable (RFC 2045 §6.7) of text with CRLF line endings.
fn quoted_printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 3 / 2);
    for line in text.split("\r\n") {
        let bytes = line.as_bytes();
        let mut width = 0;
        for (i, &b) in bytes.iter().enumerate() {
            let last = i + 1 == bytes.len();
            let printable = (b'!'..=b'~').contains(&b) && b != b'=';
            let blank = (b == b' ' || b == b'\t') && !last;
            let literal = printable || blank;
            let piece = if literal {
                (b as char).to_string()
            } else {
                format!("={b:02X}")
            };
            // Leave room for the `=` of a soft break.
            if width + piece.len() > LINE - 1 {
                out.push_str("=\r\n");
                width = 0;
            }
            out.push_str(&piece);
            width += piece.len();
        }
        out.push_str("\r\n");
    }
    out.truncate(out.len().saturating_sub(2));
    out
}

fn base64_lines(bytes: &[u8]) -> String {
    let encoded = STANDARD.encode(bytes);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / LINE * 2 + 2);
    for chunk in encoded.as_bytes().chunks(LINE) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push_str("\r\n");
    }
    out
}

fn write_text(out: &mut Vec<u8>, html: bool, text: &str) {
    let subtype = if html { "html" } else { "plain" };
    let text = crlf(text);
    let ascii = text.is_ascii() && line_lengths_ok(text.as_bytes());
    let mostly_8bit = text.bytes().filter(|b| !b.is_ascii()).count() * 3 > text.len();
    let (encoding, body) = if ascii {
        ("7bit", text)
    } else if mostly_8bit {
        ("base64", base64_lines(text.as_bytes()))
    } else {
        ("quoted-printable", quoted_printable(&text))
    };
    let charset = if ascii { "us-ascii" } else { "utf-8" };
    out.extend_from_slice(
        format!(
            "Content-Type: text/{subtype}; charset={charset}\r\n\
             Content-Transfer-Encoding: {encoding}\r\n\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(body.as_bytes());
    if !body.ends_with("\r\n") {
        out.extend_from_slice(b"\r\n");
    }
}

fn write_attachment(out: &mut Vec<u8>, part: &Attachment) {
    let mut content_type = vec![format!("{};", part.media_type)];
    if let Some(charset) = &part.charset {
        content_type.extend(parameter("charset", charset));
    }
    if let Some(name) = &part.name {
        content_type.extend(parameter("name", name));
    }
    trim_semicolon(&mut content_type);
    header_tokens(out, "Content-Type", content_type);

    let kind = if part.inline { "inline" } else { "attachment" };
    let mut disposition = vec![format!("{kind};")];
    if let Some(name) = &part.name {
        disposition.extend(parameter("filename", name));
    }
    trim_semicolon(&mut disposition);
    header_tokens(out, "Content-Disposition", disposition);
    if let Some(cid) = &part.cid {
        header_tokens(out, "Content-ID", [format!("<{cid}>")]);
    }

    // A message keeps its own encodings; RFC 2046 §5.2.1 forbids base64
    // around it, so it is sent as it is when its lines allow that.
    let rfc822 = part.media_type.eq_ignore_ascii_case("message/rfc822")
        && line_lengths_ok(&part.bytes)
        && !part.bytes.contains(&0);
    if rfc822 {
        let encoding = if part.bytes.is_ascii() {
            "7bit"
        } else {
            "8bit"
        };
        out.extend_from_slice(format!("Content-Transfer-Encoding: {encoding}\r\n\r\n").as_bytes());
        out.extend_from_slice(&part.bytes);
        // The line break before a boundary belongs to the boundary, so this
        // one keeps the message's own last line break.
        out.extend_from_slice(b"\r\n");
    } else {
        out.extend_from_slice(b"Content-Transfer-Encoding: base64\r\n\r\n");
        out.extend_from_slice(base64_lines(&part.bytes).as_bytes());
    }
}

fn write_calendar(out: &mut Vec<u8>, method: &str, text: &str) {
    // Only token characters can stand unquoted in the parameter.
    let method: String = method
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect::<String>()
        .to_ascii_uppercase();
    let method = if method.is_empty() {
        "PUBLISH"
    } else {
        &method
    };
    out.extend_from_slice(
        format!(
            "Content-Type: text/calendar; charset=utf-8; method={method}\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(base64_lines(text.as_bytes()).as_bytes());
}

/// `value;` `param;` ... `param`: every token but the last ends in `;`.
fn trim_semicolon(tokens: &mut [String]) {
    let count = tokens.len();
    for (i, token) in tokens.iter_mut().enumerate() {
        let last = i + 1 == count;
        if last {
            while token.ends_with(';') {
                token.pop();
            }
        } else if !token.ends_with(';') {
            token.push(';');
        }
    }
}

fn write_body(out: &mut Vec<u8>, body: &Body, seed: &str, counter: &mut u32) {
    match body {
        Body::Text { html, text } => write_text(out, *html, text),
        Body::Attachment(part) => write_attachment(out, part),
        Body::Calendar { method, text } => write_calendar(out, method, text),
        Body::Multipart { subtype, parts } => {
            *counter += 1;
            // `=_` cannot occur in quoted-printable or base64 text.
            let boundary = format!("=_{seed}_{counter}");
            out.extend_from_slice(
                format!("Content-Type: multipart/{subtype}; boundary=\"{boundary}\"\r\n\r\n")
                    .as_bytes(),
            );
            for part in parts {
                out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
                write_body(out, part, seed, counter);
            }
            out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse, part_bytes, part_name, part_text};

    fn mailbox(name: Option<&str>, email: &str) -> Mailbox {
        Mailbox {
            name: name.map(str::to_owned),
            email: email.to_owned(),
        }
    }

    fn message(body: Body) -> Message {
        Message {
            from: vec![mailbox(Some("José Pérez"), "jose@example.org")],
            sender: None,
            to: vec![
                mailbox(Some("Ana \"La Jefa\" Ruiz"), "ana@example.org"),
                mailbox(None, "bob@example.net"),
            ],
            cc: vec![],
            bcc: vec![mailbox(None, "secret@example.org")],
            reply_to: vec![],
            subject: Some("Reunión de mañana: ¿a las diez?".into()),
            date: date_rfc5322(1_800_000_000),
            message_id: "abc@example.org".into(),
            in_reply_to: vec!["x@example.net".into()],
            references: vec!["w@example.net".into(), "x@example.net".into()],
            body,
            boundary_seed: "seed".into(),
        }
    }

    fn lines_are_short(raw: &[u8]) {
        for line in raw.split(|&b| b == b'\n') {
            assert!(line.len() <= 78, "{}", String::from_utf8_lossy(line));
            assert!(line.is_ascii());
        }
    }

    #[test]
    fn headers_encode_non_ascii_and_parse_back() {
        let raw = build(&message(Body::Text {
            html: false,
            text: "hola".into(),
        }));
        lines_are_short(&raw);
        let meta = parse(&raw);
        let envelope = &meta.envelope;
        assert_eq!(
            envelope.subject.as_deref(),
            Some("Reunión de mañana: ¿a las diez?")
        );
        assert_eq!(envelope.from[0].name.as_deref(), Some("José Pérez"));
        assert_eq!(envelope.to[0].name.as_deref(), Some("Ana \"La Jefa\" Ruiz"));
        assert_eq!(envelope.to[1].address.as_deref(), Some("bob@example.net"));
        assert_eq!(
            envelope.bcc[0].address.as_deref(),
            Some("secret@example.org")
        );
        assert_eq!(envelope.message_id.as_deref(), Some("<abc@example.org>"));
        assert_eq!(envelope.in_reply_to.as_deref(), Some("<x@example.net>"));
        assert_eq!(
            crate::references(&raw),
            vec!["w@example.net", "x@example.net"]
        );
        assert_eq!(
            crate::date_rfc3339(envelope.date.as_deref().unwrap()).as_deref(),
            Some("2027-01-15T08:00:00Z")
        );
    }

    #[test]
    fn long_subjects_fold_into_several_words() {
        let mut m = message(Body::Text {
            html: false,
            text: String::new(),
        });
        let subject = "ñ".repeat(100) + " and a long ASCII tail that keeps going";
        m.subject = Some(subject.clone());
        let raw = build(&m);
        lines_are_short(&raw);
        assert_eq!(parse(&raw).envelope.subject, Some(subject));

        let ascii = "word ".repeat(40).trim_end().to_owned();
        m.subject = Some(ascii.clone());
        let raw = build(&m);
        lines_are_short(&raw);
        assert_eq!(parse(&raw).envelope.subject, Some(ascii));
    }

    #[test]
    fn header_injection_is_neutralized() {
        let mut m = message(Body::Text {
            html: false,
            text: String::new(),
        });
        m.subject = Some("hi\r\nBcc: victim@example.net".into());
        let raw = build(&m);
        let meta = parse(&raw);
        assert_eq!(meta.envelope.bcc.len(), 1);
        assert_eq!(
            meta.envelope.subject.as_deref(),
            Some("hi  Bcc: victim@example.net")
        );
    }

    #[test]
    fn text_bodies_pick_an_encoding_that_round_trips() {
        for text in [
            "plain ascii\nsecond line\n",
            "Mañana a las diez = bien. Línea muy larga que sigue y sigue y sigue y sigue sin parar nunca jamás.\n",
            "日本語のテキストです。日本語のテキストです。",
            "trailing space \nand tab\t",
            &"x".repeat(2000),
        ] {
            let raw = build(&message(Body::Text {
                html: false,
                text: text.to_owned(),
            }));
            lines_are_short(&raw);
            let meta = parse(&raw);
            let decoded = part_text(&raw, &meta.body);
            assert!(!decoded.problem);
            assert_eq!(decoded.text.trim_end(), crlf(text).trim_end(), "{text}");
        }
    }

    #[test]
    fn full_layout_parses_back_with_exact_bytes() {
        let png = Attachment {
            media_type: "image/png".into(),
            name: Some("logo.png".into()),
            inline: true,
            cid: Some("logo@x".into()),
            bytes: vec![0x89, b'P', b'N', b'G', 0, 1, 2, 255],
            ..Attachment::default()
        };
        let pdf = Attachment {
            media_type: "application/pdf".into(),
            name: Some("factura ñ.pdf".into()),
            bytes: (0..=255u8).cycle().take(5000).collect(),
            ..Attachment::default()
        };
        let body = Body::standard(
            Some("plain".into()),
            Some("<p>html <img src=\"cid:logo@x\"></p>".into()),
            vec![png.clone()],
            vec![pdf.clone()],
        );
        let raw = build(&message(body));
        lines_are_short(&raw);
        let meta = parse(&raw);
        assert_eq!(meta.body.media_subtype, "mixed");
        let alternative = meta.part(&[1]).unwrap();
        assert_eq!(alternative.media_subtype, "alternative");
        assert_eq!(meta.part(&[1, 1]).unwrap().media_subtype, "plain");
        assert_eq!(meta.part(&[1, 2]).unwrap().media_subtype, "related");
        assert_eq!(meta.part(&[1, 2, 1]).unwrap().media_subtype, "html");
        let image = meta.part(&[1, 2, 2]).unwrap();
        assert_eq!(image.content_id.as_deref(), Some("logo@x"));
        assert_eq!(image.disposition.as_ref().unwrap().0, "inline");
        assert_eq!(part_bytes(&raw, image), png.bytes);
        let attachment = meta.part(&[2]).unwrap();
        assert_eq!(part_name(attachment), Some("factura ñ.pdf"));
        assert_eq!(attachment.disposition.as_ref().unwrap().0, "attachment");
        assert_eq!(part_bytes(&raw, attachment), pdf.bytes);
    }

    #[test]
    fn layouts_for_each_combination() {
        let file = || Attachment {
            media_type: "text/csv".into(),
            charset: Some("utf-8".into()),
            name: Some("a.csv".into()),
            bytes: b"a,b\n1,2\n".to_vec(),
            ..Attachment::default()
        };
        let image = || Attachment {
            media_type: "image/gif".into(),
            inline: true,
            cid: Some("g".into()),
            bytes: b"GIF89a".to_vec(),
            ..Attachment::default()
        };
        let s = |v: &str| Some(v.to_owned());
        let cases: Vec<(Body, &str)> = vec![
            (Body::standard(None, None, vec![], vec![]), "text/plain"),
            (Body::standard(s("t"), None, vec![], vec![]), "text/plain"),
            (
                Body::standard(None, s("<b>h</b>"), vec![], vec![]),
                "text/html",
            ),
            (
                Body::standard(s("t"), s("h"), vec![], vec![]),
                "multipart/alternative",
            ),
            (
                Body::standard(None, s("h"), vec![image()], vec![]),
                "multipart/related",
            ),
            (
                Body::standard(s("t"), None, vec![image()], vec![]),
                "multipart/mixed",
            ),
            (
                Body::standard(s("t"), None, vec![], vec![file()]),
                "multipart/mixed",
            ),
        ];
        for (body, expected) in cases {
            let raw = build(&message(body));
            let meta = parse(&raw);
            let media = format!("{}/{}", meta.body.media_type, meta.body.media_subtype);
            assert_eq!(media, expected);
        }
        let raw = build(&message(Body::standard(s("t"), None, vec![], vec![file()])));
        let meta = parse(&raw);
        assert_eq!(part_bytes(&raw, meta.part(&[2]).unwrap()), file().bytes);

        // Long names, plain or not, are split into RFC 2231 continuations.
        for name in [
            "informe trimestral de ventas por región y por producto, versión final (2).xlsx",
            &"a".repeat(150),
        ] {
            let attachment = Attachment {
                name: Some(name.to_owned()),
                ..file()
            };
            let raw = build(&message(Body::standard(
                None,
                None,
                vec![],
                vec![attachment],
            )));
            lines_are_short(&raw);
            let meta = parse(&raw);
            assert_eq!(part_name(meta.part(&[2]).unwrap()), Some(name));
        }
    }

    #[test]
    fn attached_messages_keep_their_bytes() {
        let inner = build(&message(Body::standard(
            Some("inner".into()),
            Some("<p>inner</p>".into()),
            vec![],
            vec![],
        )));
        let mut outer = message(Body::standard(
            Some("see attached".into()),
            None,
            vec![],
            vec![Attachment {
                media_type: "message/rfc822".into(),
                bytes: inner.clone(),
                ..Attachment::default()
            }],
        ));
        outer.boundary_seed = "other".into();
        let raw = build(&outer);
        let meta = parse(&raw);
        let part = meta.part(&[2]).unwrap();
        assert!(part.is_rfc822());
        assert_eq!(part_bytes(&raw, part), inner);
    }

    #[test]
    fn bcc_is_removed_with_its_continuation() {
        let raw = b"From: a@x\r\nBcc: b@x,\r\n c@x\r\nTo: d@x\r\n\r\nBcc: body\r\n";
        assert_eq!(
            remove_header(raw, "bcc"),
            b"From: a@x\r\nTo: d@x\r\n\r\nBcc: body\r\n"
        );
        assert_eq!(remove_header(b"To: d@x\r\n", "Bcc"), b"To: d@x\r\n");
    }

    #[test]
    fn rfc3339_dates() {
        assert_eq!(
            parse_rfc3339("2026-11-06T10:00:00+01:00"),
            Some(("Fri, 6 Nov 2026 10:00:00 +0100".into(), 1_793_955_600))
        );
        assert_eq!(
            parse_rfc3339("2026-11-06T09:00:00Z").map(|d| d.1),
            Some(1_793_955_600)
        );
        assert_eq!(parse_rfc3339("yesterday"), None);
        assert_eq!(parse_rfc3339("2026-13-06T09:00:00Z"), None);
    }

    const ITIP: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\n\
        PRODID:-//RustPost//Calendar//EN\r\nBEGIN:VEVENT\r\nUID:abc\r\n\
        SUMMARY:Planificaci\u{f3}n\\, semanal\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    #[test]
    fn calendar_parts_carry_the_method_and_the_exact_text() {
        let invitation = Body::Multipart {
            subtype: "mixed",
            parts: vec![
                Body::Multipart {
                    subtype: "alternative",
                    parts: vec![
                        Body::Text {
                            html: false,
                            text: "Invitation".into(),
                        },
                        Body::Text {
                            html: true,
                            text: "<p>Invitation</p>".into(),
                        },
                        Body::Calendar {
                            method: "REQUEST".into(),
                            text: ITIP.into(),
                        },
                    ],
                },
                Body::Attachment(Attachment {
                    media_type: "application/ics".into(),
                    name: Some("invite.ics".into()),
                    bytes: ITIP.as_bytes().to_vec(),
                    ..Attachment::default()
                }),
            ],
        };
        let raw = build(&message(invitation));
        lines_are_short(&raw);
        let meta = parse(&raw);
        let calendar = meta.part(&[1, 3]).unwrap();
        assert_eq!(
            (
                calendar.media_type.as_str(),
                calendar.media_subtype.as_str()
            ),
            ("text", "calendar")
        );
        assert!(
            calendar
                .params
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("method") && v == "REQUEST")
        );
        assert_eq!(calendar.encoding.as_deref(), Some("base64"));
        assert_eq!(part_text(&raw, calendar).text, ITIP);
        let attachment = meta.part(&[2]).unwrap();
        assert_eq!(attachment.media_subtype, "ics");
        assert_eq!(part_name(attachment), Some("invite.ics"));
        assert_eq!(part_bytes(&raw, attachment), ITIP.as_bytes());
    }

    #[test]
    fn calendar_method_is_a_token() {
        let body = Body::Calendar {
            method: "re\r\nquest; x=\"y\"".into(),
            text: ITIP.into(),
        };
        let raw = String::from_utf8(build(&message(body))).unwrap();
        assert!(raw.contains("Content-Type: text/calendar; charset=utf-8; method=REQUESTXY\r\n"));
        let empty = Body::Calendar {
            method: ";".into(),
            text: ITIP.into(),
        };
        let raw = String::from_utf8(build(&message(empty))).unwrap();
        assert!(raw.contains("method=PUBLISH\r\n"));
    }
}
