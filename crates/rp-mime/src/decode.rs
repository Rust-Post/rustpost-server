//! Decoding for readers that show mail to people, such as JMAP: transfer
//! encodings, charsets, previews, names and dates.

use crate::BodyNode;
use mail_parser::{Charset, DateTime, Encoding, MessageParser};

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
/// kept with the character after it (section 6.7). The mechanism is
/// matched without case and without comments, which the field may carry
/// (RFC 2045 sections 5.1 and 6.1); an empty field names no mechanism and
/// is refused too.
pub fn transfer_decoded(raw: &[u8], node: &BodyNode) -> Option<Vec<u8>> {
    let encoding = transfer_encoding(node)?;
    Some(encoding.decode(body(raw, node)).into_owned())
}

/// Whether [`transfer_decoded`] can remove the part's
/// Content-Transfer-Encoding, found without decoding anything.
pub fn transfer_encoding_known(node: &BodyNode) -> bool {
    transfer_encoding(node).is_some()
}

/// Whether the part's body is transfer-encoded: its
/// Content-Transfer-Encoding names a mechanism, known or not, other than
/// 7bit, 8bit and binary, which leave the body as it is (RFC 2045 section
/// 6.2).
pub(crate) fn transfer_encoded(node: &BodyNode) -> bool {
    node.encoding.is_some() && transfer_encoding(node) != Some(Encoding::None)
}

/// The decoder for the mechanism the part's Content-Transfer-Encoding
/// names, as [`transfer_decoded`] reads it, or `None` for one it refuses.
fn transfer_encoding(node: &BodyNode) -> Option<Encoding> {
    let Some(mechanism) = node.encoding.as_deref().map(uncommented) else {
        return Some(Encoding::None);
    };
    match mechanism.to_ascii_lowercase().as_str() {
        "7bit" | "8bit" | "binary" => Some(Encoding::None),
        "base64" => Some(Encoding::Base64),
        "quoted-printable" => Some(Encoding::QuotedPrintable),
        _ => None,
    }
}

/// A structured field's value without its comments (RFC 5322 section
/// 3.2.2: nested parentheses, with `\` quoting the next character), trimmed.
fn uncommented(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let (mut depth, mut quoted) = (0_usize, false);
    for c in value.chars() {
        match (depth, c) {
            (0, '(') => depth = 1,
            (0, c) => out.push(c),
            _ if quoted => quoted = false,
            (_, '\\') => quoted = true,
            (_, '(') => depth += 1,
            (_, ')') => depth -= 1,
            _ => {}
        }
    }
    out.trim().to_owned()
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
        // The lenient reader keeps such a body as it is.
        let raw = b"Content-Transfer-Encoding: x-uuencode\r\n\r\nbegin";
        assert_eq!(part_bytes(raw, &parse(raw).body), b"begin");
    }

    #[test]
    fn transfer_mechanisms_known_and_encoding() {
        // (mechanism, known to transfer_decoded, body transfer-encoded)
        for (mechanism, known, encoded) in [
            (None, true, false),
            (Some("7BIT"), true, false),
            (Some("binary (sic)"), true, false),
            (Some("base64"), true, true),
            (Some("Quoted-Printable"), true, true),
            (Some("x-uuencode"), false, true),
            (Some(""), false, true),
        ] {
            let fields = mechanism
                .map(|m| format!("Content-Transfer-Encoding: {m}\r\n"))
                .unwrap_or_default();
            let node = parse(format!("{fields}\r\nx").as_bytes()).body;
            assert_eq!(transfer_encoding_known(&node), known, "{mechanism:?}");
            assert_eq!(transfer_encoded(&node), encoded, "{mechanism:?}");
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
