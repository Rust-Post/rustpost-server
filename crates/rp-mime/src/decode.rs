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

/// Whether `label` names a charset whose code units are wider than an
/// octet: UTF-16 or UTF-32 in any byte order, by those names, their older
/// ones (UCS-2, UCS-4, `unicode`) or the aliases of the IANA registry and
/// WHATWG's Encoding Standard (`csUnicode`, `unicodeFFFE`, ...), compared
/// without case or punctuation. In such text CR and LF are not the octets
/// 0x0D and 0x0A, and those octets occur inside other characters, so it
/// is not text the way MIME needs: RFC 2046 section 4.1.2 says "a
/// character set whose definition does not conform to these rules cannot
/// be used in a MIME "text" subtype", and RFC 2781 Appendix A that UTF-16
/// is "NOT suitable for use in media types under the "text" top-level
/// type". `UNICODE-1-1-UTF-7` and the like are not wide.
pub fn wide_charset(label: &str) -> bool {
    let name: String = label
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let has = |part: &str| name.contains(part);
    ["utf16", "utf32", "ucs2", "ucs4"].into_iter().any(has)
        || (has("unicode") && !has("utf7") && !has("utf8"))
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

/// The part's Content-Transfer-Encoding for readers that want to see
/// something: one [`transfer_encoding`] does not know is read as none.
fn encoding(node: &BodyNode) -> Encoding {
    transfer_encoding(node).unwrap_or(Encoding::None)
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

/// The part's body with its Content-Transfer-Encoding removed, or `None`
/// when the part names a mechanism other than the five of RFC 2045 section
/// 6.1 (`7bit`, `8bit`, `binary`, `quoted-printable`, `base64`; no field
/// means `7bit`). Unlike [`part_bytes`], which reads an unknown encoding as
/// none for people who want to see something, this is for IMAP's BINARY,
/// which must refuse such a part (RFC 9051 section 7.5.2) rather than send
/// bytes that may still be encoded.
///
/// Malformed data under a known mechanism is decoded the way RFC 2045 asks
/// of a robust decoder: characters outside the base64 alphabet are ignored
/// (section 6.8), and a quoted-printable `=` that starts no valid escape is
/// kept with the character after it (section 6.7). The mechanism is read
/// without case and without comments (RFC 2045 sections 3 and 6.1), as it
/// is everywhere in this crate, [`nested_source`] included.
pub fn transfer_decoded(raw: &[u8], node: &BodyNode) -> Option<Vec<u8>> {
    let encoding = transfer_encoding(node)?;
    Some(encoding.decode(body(raw, node)).into_owned())
}

/// The first `n` bytes of what [`transfer_decoded`] gives, decoding only
/// the start of the body; empty for an unknown mechanism. The decoders
/// read the body in order, so the start of the whole and the whole of the
/// start agree once the start holds enough input: four base64 characters
/// per three bytes, three quoted-printable octets per byte, with room for
/// line breaks and ignored characters.
pub(crate) fn decoded_prefix(raw: &[u8], node: &BodyNode, n: usize) -> Vec<u8> {
    let Some(encoding) = transfer_encoding(node) else {
        return Vec::new();
    };
    let body = body(raw, node);
    let input = match encoding {
        Encoding::None => &body[..body.len().min(n)],
        Encoding::QuotedPrintable => &body[..body.len().min(n * 3 + 256)],
        Encoding::Base64 => {
            // Through the character that completes the group holding byte
            // `n`, plus a whole group more.
            let wanted = n.div_ceil(3) * 4 + 4;
            let mut seen = 0;
            let end = body
                .iter()
                .position(|&b| {
                    if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=') {
                        seen += 1;
                    }
                    seen >= wanted
                })
                .map_or(body.len(), |i| i + 1);
            &body[..end]
        }
    };
    let mut decoded = encoding.decode(input).into_owned();
    decoded.truncate(n);
    decoded
}

/// The decoder for the part's Content-Transfer-Encoding: no field is 7bit,
/// which leaves the body as it is; otherwise see [`mechanism`].
fn transfer_encoding(node: &BodyNode) -> Option<Encoding> {
    node.encoding
        .as_deref()
        .map_or(Some(Encoding::None), mechanism)
}

/// The mechanism a Content-Transfer-Encoding value names, or `None` for
/// one that is not among the five of RFC 2045 section 6.1. The value is
/// read without case (6.1: "these values are not case sensitive") and
/// without comments, which header fields may carry and which "have no
/// semantic content and should be ignored during MIME processing" (RFC
/// 2045 section 3): so `BASE64 (7-bit hop)` is base64. The mechanism is
/// the first token left; an empty field names none, and a quoted string is
/// no token.
///
/// This is the one reading of the field, for BINARY, for the other readers
/// of a part's body, and for finding the bytes an attached message was
/// parsed from ([`decoded_message`]). It agrees with the parser on every
/// field the parser decodes: the parser takes the value up to its first
/// comment, trimmed, which then is that same first token. So
/// `base64 (x) junk`, which is no valid field, is base64 to both.
fn mechanism(value: &str) -> Option<Encoding> {
    let token = uncommented(value);
    let token = token.split_ascii_whitespace().next()?;
    match token.to_ascii_lowercase().as_str() {
        "7bit" | "8bit" | "binary" => Some(Encoding::None),
        "base64" => Some(Encoding::Base64),
        "quoted-printable" => Some(Encoding::QuotedPrintable),
        _ => None,
    }
}

/// A structured field's value with each comment (RFC 5322 section 3.2.2:
/// nested parentheses, with `\` quoting the next character) replaced by a
/// space, as comments separate what is around them.
fn uncommented(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let (mut depth, mut quoted) = (0_usize, false);
    for c in value.chars() {
        match (depth, c) {
            (0, '(') => {
                depth = 1;
                out.push(' ');
            }
            (0, c) => out.push(c),
            _ if quoted => quoted = false,
            (_, '\\') => quoted = true,
            (_, '(') => depth += 1,
            (_, ')') => depth -= 1,
            _ => {}
        }
    }
    out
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
///
/// Which mechanism it used is read by [`mechanism`], which agrees with the
/// parser on every field it decodes. Were they ever to disagree, an empty
/// body is given rather than the part's encoded bytes, where the offsets
/// would point at other text.
pub(crate) fn decoded_message(raw: &[u8], node: &BodyNode) -> Option<Vec<u8>> {
    let nested = node.nested.as_ref()?;
    if nested.body.offset_header >= node.offset_body {
        return None;
    }
    let mut decoded = Vec::new();
    let encoding = transfer_encoding(node).filter(|encoding| *encoding != Encoding::None);
    if let Some(encoding) = encoding {
        #[cfg(test)]
        MESSAGES_DECODED.set(MESSAGES_DECODED.get() + 1);
        encoding.decode_append(body(raw, node), &mut decoded);
    }
    Some(decoded)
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

    /// `body` transfer-decoded as a one-part message whose header is
    /// `fields` (CRLF-terminated lines, or nothing).
    fn transfer(fields: &str, body: &[u8]) -> Option<Vec<u8>> {
        let mut raw = format!("{fields}\r\n").into_bytes();
        raw.extend_from_slice(body);
        transfer_decoded(&raw, &parse(&raw).body)
    }

    fn cte(mechanism: &str, body: &[u8]) -> Option<Vec<u8>> {
        transfer(&format!("Content-Transfer-Encoding: {mechanism}\r\n"), body)
    }

    #[test]
    fn transfer_decoding_removes_the_five_mechanisms() {
        let binary = b"\x00\x01\x02\x03\x7f\x80\xff";
        // No field is 7bit; 7bit, 8bit and binary are the identity, NUL and
        // bare line ends included.
        assert_eq!(transfer("", b"uno\r\ndos").unwrap(), b"uno\r\ndos");
        assert_eq!(cte("7bit", b"uno\ndos").unwrap(), b"uno\ndos");
        assert_eq!(cte("8bit", b"caf\xc3\xa9").unwrap(), b"caf\xc3\xa9");
        assert_eq!(cte("binary", binary).unwrap(), binary);
        assert_eq!(cte("base64", b"AAECA3+A/w==").unwrap(), binary);
        // Base64 lines are joined; quoted-printable soft breaks too, and
        // escapes become bytes, NUL among them.
        assert_eq!(cte("base64", b"aG9s\r\nYQ==").unwrap(), b"hola");
        assert_eq!(
            cte("quoted-printable", b"Caf=C3=A9 con le=\r\nche=00.").unwrap(),
            "Café con leche\0.".as_bytes()
        );
    }

    #[test]
    fn transfer_mechanisms_ignore_case_and_comments() {
        for mechanism in [
            "BASE64",
            "bAsE64",
            "base64 (as sent)",
            "(why) base64",
            "(a (nested \\) one)) base64 (end",
        ] {
            assert_eq!(
                cte(mechanism, b"aG9sYQ==").as_deref(),
                Some(&b"hola"[..]),
                "{mechanism}"
            );
        }
        let folded = transfer(
            "Content-Transfer-Encoding:\r\n Quoted-Printable\r\n",
            b"a=3Db",
        );
        assert_eq!(folded.as_deref(), Some(&b"a=b"[..]));
    }

    #[test]
    fn transfer_decoding_refuses_mechanisms_it_does_not_know() {
        // RFC 2045 6.4: an unknown mechanism cannot be undone; the bytes
        // would still be encoded. An empty field names no mechanism, and a
        // quoted one is not a token.
        for mechanism in ["x-uuencode", "uuencode", "gzip", "", "  ", "\"base64\""] {
            assert_eq!(cte(mechanism, b"begin 644 a\r\n"), None, "{mechanism:?}");
        }
        // The lenient reader keeps such a body as it is, and reads the
        // mechanisms it knows as BINARY does.
        let raw = b"Content-Transfer-Encoding: x-uuencode\r\n\r\nbegin";
        assert_eq!(part_bytes(raw, &parse(raw).body), b"begin");
        let raw = b"Content-Transfer-Encoding: BASE64 (7-bit hop)\r\n\r\naG9sYQ==";
        assert_eq!(part_bytes(raw, &parse(raw).body), b"hola");
        assert_eq!(decoded_size(raw, &parse(raw).body), 4);
        assert_eq!(part_text(raw, &parse(raw).body).text, "hola");
    }

    #[test]
    fn transfer_mechanisms_are_read_as_one_token() {
        // (mechanism, decoder; `None` for one transfer_decoded refuses)
        for (mechanism, decoder) in [
            (None, Some(Encoding::None)),
            (Some("7BIT"), Some(Encoding::None)),
            (Some("binary (sic)"), Some(Encoding::None)),
            (Some("base64"), Some(Encoding::Base64)),
            (Some("base64(no space)"), Some(Encoding::Base64)),
            (Some("Quoted-Printable"), Some(Encoding::QuotedPrintable)),
            (Some("x-uuencode"), None),
            (Some(""), None),
            (Some("(only a comment)"), None),
            // A comment separates words, and the mechanism is the first, as
            // the parser reads it (up to the first comment).
            (Some("base64 (x) quoted-printable"), Some(Encoding::Base64)),
            (Some("base64(x)y"), Some(Encoding::Base64)),
            (Some("base64 (a))"), Some(Encoding::Base64)),
            (Some("7bit base64"), Some(Encoding::None)),
            (Some("x-gzip base64"), None),
        ] {
            let fields = mechanism
                .map(|m| format!("Content-Transfer-Encoding: {m}\r\n"))
                .unwrap_or_default();
            let node = parse(format!("{fields}\r\nx").as_bytes()).body;
            assert_eq!(transfer_encoding(&node), decoder, "{mechanism:?}");
        }
    }

    #[test]
    fn wide_charsets_are_told_by_name() {
        for label in [
            "utf-16",
            "UTF-16LE",
            "utf_16be",
            "UTF16",
            "x-UTF-16LE-BOM",
            "utf-32",
            "UTF-32BE",
            "ucs-2",
            "UCS-4",
            "ISO-10646-UCS-2",
            "csUnicode",
            "unicode",
            "unicodeFFFE",
            "UNICODE-1-1",
        ] {
            assert!(wide_charset(label), "{label}");
        }
        for label in [
            "utf-8",
            "UTF8",
            "us-ascii",
            "iso-8859-1",
            "windows-1252",
            "utf-7",
            "UNICODE-1-1-UTF-7",
            "unicode-1-1-utf-8",
            "x-unicode20utf8",
            "shift_jis",
            "iso-2022-jp",
            "gb18030",
            "",
        ] {
            assert!(!wide_charset(label), "{label}");
        }
    }

    #[test]
    fn malformed_transfer_encodings_decode_as_rfc2045_asks() {
        // 6.8: characters outside the base64 alphabet are ignored.
        assert_eq!(cte("base64", b"aG9s!*YQ==").unwrap(), b"hola");
        assert_eq!(cte("base64", b"aG9sYQ").unwrap(), b"hola");
        // 6.7, the note on illegal substrings, cases (2) and (3): an `=`
        // that starts no escape is kept with what follows it.
        assert_eq!(cte("quoted-printable", b"a=ZZb=4").unwrap(), b"a=ZZb=4");
        // 6.7, rule (3): white space that ends a line was added in transit
        // and is deleted.
        assert_eq!(
            cte("quoted-printable", b"hola  \r\nmundo").unwrap(),
            b"hola\r\nmundo"
        );
        // Nothing but garbage still decodes, to nothing.
        assert_eq!(cte("base64", b"!!!!").unwrap(), b"");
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
