//! Decoding for readers that show mail to people, such as JMAP: transfer
//! encodings, charsets, previews, names and dates.

use crate::BodyNode;
use mail_parser::{Charset, DateTime, Encoding, MessageParser};
use std::borrow::Cow;

/// A body converted to UTF-8 text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodedText {
    pub text: String,
    /// The transfer encoding or the charset was malformed or unknown, so
    /// some of the text was replaced.
    pub problem: bool,
}

fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// The part's charset, if it declares one.
pub fn charset(node: &BodyNode) -> Option<&str> {
    param(&node.params, "charset").filter(|value| !value.is_empty())
}

/// The part's file name: the disposition's `filename`, else the content
/// type's `name`, as many clients still send only the latter.
pub fn part_name(node: &BodyNode) -> Option<&str> {
    node.disposition
        .as_ref()
        .and_then(|(_, params)| param(params, "filename"))
        .or_else(|| param(&node.params, "name"))
        .filter(|value| !value.is_empty())
}

fn encoding(node: &BodyNode) -> Encoding {
    match node.encoding.as_deref() {
        Some("base64") => Encoding::Base64,
        Some("quoted-printable") => Encoding::QuotedPrintable,
        _ => Encoding::None,
    }
}

fn body<'a>(raw: &'a [u8], node: &BodyNode) -> &'a [u8] {
    raw.get(node.offset_body as usize..node.offset_end as usize)
        .unwrap_or_default()
}

/// The part's body with its transfer encoding removed: the real bytes of an
/// attachment.
pub fn part_bytes(raw: &[u8], node: &BodyNode) -> Vec<u8> {
    encoding(node).decode(body(raw, node)).into_owned()
}

/// The size of the part's body after transfer decoding.
pub fn decoded_size(raw: &[u8], node: &BodyNode) -> usize {
    encoding(node).decoded_len(body(raw, node))
}

/// The bytes the offsets of `node.nested` count in, given `raw`, the bytes
/// `node`'s own offsets count in. The message inside a part is read in
/// place and shares them, unless the part is base64 or quoted-printable:
/// RFC 6532 3.5 allows that for `message/global` on a 7-bit path (and some
/// senders do it to `message/rfc822`, which RFC 2046 5.2.1 forbids). Such
/// a message is read from the decoded body, and its offsets count from the
/// start of that. Only what was decoded is owned.
pub fn nested_source<'a>(raw: &'a [u8], node: &BodyNode) -> Cow<'a, [u8]> {
    decoded_message(raw, node).map_or(Cow::Borrowed(raw), Cow::Owned)
}

#[cfg(test)]
thread_local! {
    /// How many times this thread decoded a message part's body, so tests
    /// can tell that a reader did not.
    pub(crate) static MESSAGES_DECODED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The decoded body that `node`'s nested message was read from, if it was
/// read from one. It is decoded with the call the parser made
/// (`decode_append`), so that the offsets match even where the encoded
/// data is malformed.
///
/// Whether the parser decoded is read from the offsets, not from the
/// field as stored: a message read in place starts at the part's body, one
/// read from the decoded body at 0. The stored field is the parser's text
/// form, which can name a mechanism the parser did not use: it decodes
/// encoded words, so `=?us-ascii?q?base64?=` (which RFC 2047 5 does not
/// allow there) is stored as `base64`, while the parser took the value as
/// written, did not know it and read the message in place.
pub(crate) fn decoded_message(raw: &[u8], node: &BodyNode) -> Option<Vec<u8>> {
    let nested = node.nested.as_ref()?;
    if nested.body.offset_header >= node.offset_body {
        return None;
    }
    let encoding = mechanism(node.encoding.as_deref()?)?;
    #[cfg(test)]
    MESSAGES_DECODED.set(MESSAGES_DECODED.get() + 1);
    let mut decoded = Vec::new();
    encoding.decode_append(body(raw, node), &mut decoded);
    Some(decoded)
}

/// The mechanism a Content-Transfer-Encoding value names, read as the
/// parser reads it to decide whether to decode a message part: up to any
/// RFC 822 comment, which RFC 2045 3 says has "no semantic content",
/// trimmed and in any case. So `base64 (7-bit hop)` is base64. `None` for
/// a value the parser does not decode.
fn mechanism(value: &str) -> Option<Encoding> {
    let token = value.split('(').next().unwrap_or_default().trim();
    if token.eq_ignore_ascii_case("base64") {
        Some(Encoding::Base64)
    } else if token.eq_ignore_ascii_case("quoted-printable") {
        Some(Encoding::QuotedPrintable)
    } else {
        None
    }
}

/// The part's body as UTF-8 text. An unknown charset is read as UTF-8,
/// which is right far more often than any other guess.
pub fn part_text(raw: &[u8], node: &BodyNode) -> DecodedText {
    let (bytes, bad_encoding) = encoding(node).decode_checked(body(raw, node));
    let label = charset(node);
    let known = label.map(|label| Charset::from_label(label.as_bytes()));
    let (text, bad_charset) = known.flatten().unwrap_or_default().decode_checked(&bytes);
    DecodedText {
        text: text.into_owned(),
        problem: bad_encoding || bad_charset || matches!(known, Some(None)),
    }
}

/// Plain text of an HTML document: tags dropped, entities decoded.
pub fn html_to_text(html: &str) -> String {
    mail_parser::html_to_text(html)
}

/// At most `max_chars` characters of `text` on one line, with runs of white
/// space collapsed, for message lists.
pub fn preview(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    for word in text.split_whitespace() {
        let space = usize::from(count > 0);
        if count + space >= max_chars {
            break;
        }
        if space == 1 {
            out.push(' ');
            count += 1;
        }
        for ch in word.chars() {
            if count == max_chars {
                return out;
            }
            out.push(ch);
            count += 1;
        }
    }
    out
}

/// A `Date:` header value as RFC 3339 with its original offset, or `None`
/// if it is not a valid RFC 5322 date.
pub fn date_rfc3339(value: &str) -> Option<String> {
    DateTime::parse_rfc822(value)
        .filter(DateTime::is_valid)
        .map(|date| date.to_rfc3339())
}

/// A Unix timestamp as RFC 3339 in UTC.
pub fn timestamp_rfc3339(seconds: i64) -> String {
    DateTime::from_timestamp(seconds).to_rfc3339()
}

/// The message ids in a header value such as `In-Reply-To`, without angle
/// brackets.
pub fn message_ids(value: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut rest = value;
    while let Some(start) = rest.find('<') {
        let Some(len) = rest[start + 1..].find('>') else {
            break;
        };
        let id = rest[start + 1..start + 1 + len].trim();
        if !id.is_empty() {
            ids.push(id.to_owned());
        }
        rest = &rest[start + 2 + len..];
    }
    if ids.is_empty() {
        ids = value.split_whitespace().map(str::to_owned).collect();
    }
    ids
}

/// The ids in the message's `References:` header, which the cached envelope
/// does not keep. Only the header block is parsed.
pub fn references(header_block: &[u8]) -> Vec<String> {
    MessageParser::new()
        .parse(header_block)
        .and_then(|message| {
            message
                .root_part()
                .message()
                .references()
                .map(|list| list.iter().map(str::to_owned).collect())
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse;

    #[test]
    fn decodes_transfer_encoding_and_charset() {
        let raw = b"Content-Type: text/plain; charset=iso-8859-1\r\n\
            Content-Transfer-Encoding: quoted-printable\r\n\
            \r\n\
            Ma=F1ana =\r\nsin falta\r\n";
        let meta = parse(raw);
        let text = part_text(raw, &meta.body);
        assert_eq!(text.text.trim_end(), "Mañana sin falta");
        assert!(!text.problem);
    }

    #[test]
    fn unknown_charset_is_a_problem_but_still_text() {
        let raw = b"Content-Type: text/plain; charset=x-nope\r\n\r\nhola\r\n";
        let text = part_text(raw, &parse(raw).body);
        assert_eq!(text.text.trim_end(), "hola");
        assert!(text.problem);
    }

    #[test]
    fn base64_parts_decode_to_their_bytes() {
        let raw = b"Content-Type: application/pdf; name=a.pdf\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            JVBERi0x\r\nLjQK\r\n";
        let meta = parse(raw);
        assert_eq!(part_bytes(raw, &meta.body), b"%PDF-1.4\n");
        assert_eq!(decoded_size(raw, &meta.body), 9);
        assert_eq!(part_name(&meta.body), Some("a.pdf"));
    }

    #[test]
    fn previews_collapse_space_and_count_characters() {
        assert_eq!(preview("  a\r\n\r\n b\tc ", 10), "a b c");
        assert_eq!(preview("ñandú ñandú", 7), "ñandú ñ");
        assert_eq!(preview("abc def", 4), "abc");
        assert_eq!(preview(&"x".repeat(300), 256).chars().count(), 256);
    }

    #[test]
    fn dates_and_ids() {
        assert_eq!(
            date_rfc3339("Fri, 6 Nov 2026 10:00:00 +0100").as_deref(),
            Some("2026-11-06T10:00:00+01:00")
        );
        assert_eq!(date_rfc3339("not a date"), None);
        assert_eq!(timestamp_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(message_ids("<a@b> <c@d>"), vec!["a@b", "c@d"]);
        assert_eq!(
            references(b"References: <a@b>\r\n <c@d>\r\n\r\n"),
            vec!["a@b", "c@d"]
        );
    }
}
