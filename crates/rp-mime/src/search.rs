//! What a text search (IMAP SEARCH, RFC 3501 section 6.4.4) looks at:
//! the day a `Date:` header names, the header fields as text, and the
//! decoded text of the body.

use crate::{BodyNode, MessageMeta, html_to_text, part_text};
use mail_parser::{DateTime, HeaderForm, MessageParser};

/// The Julian day number of 1970-01-01.
const UNIX_EPOCH_JULIAN_DAY: i64 = 2_440_588;

/// The calendar day an RFC 5322 date names, as days since 1970-01-01, in
/// the date's own zone: `Mon, 2 Mar 2026 23:30:00 -0800` is 2 March even
/// though it is already 3 March in UTC. This is what SENTBEFORE, SENTON
/// and SENTSINCE compare ("disregarding time and timezone"). `None` when
/// the value is not a valid date.
pub fn date_day(value: &str) -> Option<i64> {
    let date = DateTime::parse_rfc822(value).filter(DateTime::is_valid)?;
    Some(date.julian_day() - UNIX_EPOCH_JULIAN_DAY)
}

/// The top-level header fields of `raw` as text, one `Name: value` per
/// line: unfolded, with RFC 2047 encoded words decoded. Fields inside body
/// parts are not included.
pub fn header_text(raw: &[u8]) -> String {
    let Some(message) = MessageParser::new().parse(crate::top_header(raw)) else {
        return String::new();
    };
    let mut out = String::new();
    for header in message.headers().iter() {
        let parsed = header.parse_as(HeaderForm::Text);
        let value = parsed.value().as_text().unwrap_or_default();
        out.push_str(header.raw_name());
        out.push_str(": ");
        out.push_str(&crate::unfold(value));
        out.push('\n');
    }
    out
}

/// The decoded text of every `text/*` part of the message, attached
/// messages included, in message order, one part per paragraph. Transfer
/// encodings and charsets are decoded and HTML is reduced to its text.
/// Parts of other types (images, PDF, ...) are skipped.
///
/// At most `limit` bytes of the parts' bodies, counted before decoding,
/// are looked at: a part that crosses the limit is cut there and later
/// parts are skipped. That bounds the work one message can cost.
pub fn body_text(raw: &[u8], meta: &MessageMeta, limit: usize) -> String {
    let mut out = String::new();
    let mut budget = limit;
    collect(raw, &meta.body, &mut budget, &mut out);
    out
}

fn collect(raw: &[u8], node: &BodyNode, budget: &mut usize, out: &mut String) {
    if *budget == 0 {
        return;
    }
    if let Some(nested) = &node.nested {
        // Only text is read, and the cached structure says whether the
        // message has any: one holding a PDF alone is not decoded below.
        if !has_text(&nested.body) {
            return;
        }
        // A base64 or quoted-printable message part was read from its
        // decoded body, which the inner offsets count in.
        let inside = crate::nested_source(raw, node);
        collect(&inside, &nested.body, budget, out);
        return;
    }
    if node.is_multipart() {
        for child in &node.children {
            collect(raw, child, budget, out);
        }
        return;
    }
    if !node.is_text() {
        return;
    }
    let length = node.offset_end.saturating_sub(node.offset_body) as usize;
    let taken = length.min(*budget);
    *budget -= taken;
    let clipped = BodyNode {
        offset_end: node.offset_body.saturating_add(taken as u32),
        children: Vec::new(),
        nested: None,
        ..node.clone()
    };
    let text = part_text(raw, &clipped).text;
    if node.media_subtype.eq_ignore_ascii_case("html") {
        out.push_str(&html_to_text(&text));
    } else {
        out.push_str(&text);
    }
    out.push_str("\n\n");
}

/// Whether `collect` would read any part under `node`: a `text/*` part,
/// inside attached messages too.
fn has_text(node: &BodyNode) -> bool {
    match &node.nested {
        Some(nested) => has_text(&nested.body),
        None if node.is_multipart() => node.children.iter().any(has_text),
        None => node.is_text(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse;

    #[test]
    fn date_day_keeps_the_date_zone() {
        assert_eq!(date_day("Thu, 1 Jan 1970 00:00:00 +0000"), Some(0));
        // 23:30 west of UTC is the next day in UTC; the header's day counts.
        assert_eq!(date_day("Mon, 2 Mar 2026 23:30:00 -0800"), Some(20_514));
        assert_eq!(date_day("Tue, 3 Mar 2026 00:10:00 +0900"), Some(20_515));
        assert_eq!(date_day("yesterday"), None);
        assert_eq!(date_day(""), None);
    }

    #[test]
    fn header_text_decodes_encoded_words() {
        let raw = b"Subject: =?utf-8?B?Q2FuY2nDs24=?=\r\n\
            From: =?iso-8859-1?Q?Jos=E9?= <jose@example.net>\r\n\
            X-Long: one\r\n two\r\n\
            \r\n\
            X-Body: not a header\r\n";
        let text = header_text(raw);
        assert!(text.contains("Subject: Canción\n"), "{text}");
        assert!(text.contains("José"), "{text}");
        assert!(text.contains("X-Long: one two\n"), "{text}");
        assert!(!text.contains("X-Body"), "{text}");
    }

    #[test]
    fn body_text_decodes_parts_and_skips_binaries() {
        let raw = b"Content-Type: multipart/mixed; boundary=b\r\n\
            \r\n\
            --b\r\n\
            Content-Type: text/plain; charset=iso-8859-1\r\n\
            Content-Transfer-Encoding: quoted-printable\r\n\
            \r\n\
            caf=E9 con le=\r\nche\r\n\
            --b\r\n\
            Content-Type: text/html; charset=utf-8\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            PGI+bmnDsW88L2I+\r\n\
            --b\r\n\
            Content-Type: image/png\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            c2VjcmV0bw==\r\n\
            --b--\r\n";
        let meta = parse(raw);
        let text = body_text(raw, &meta, 1 << 20);
        assert!(text.contains("café con leche"), "{text}");
        assert!(text.contains("niño"), "{text}");
        assert!(!text.contains("<b>"), "{text}");
        assert!(!text.contains("secreto"), "{text}");

        // The limit cuts the first part and skips the rest.
        let text = body_text(raw, &meta, 4);
        assert!(text.starts_with("caf"), "{text}");
        assert!(!text.contains("niño"), "{text}");
    }

    #[test]
    fn body_text_reads_attached_messages() {
        let raw = b"Content-Type: multipart/mixed; boundary=b\r\n\
            \r\n\
            --b\r\n\
            Content-Type: text/plain\r\n\
            \r\n\
            outer\r\n\
            --b\r\n\
            Content-Type: message/rfc822\r\n\
            \r\n\
            Subject: inner\r\n\
            \r\n\
            forwarded words\r\n\
            --b--\r\n";
        let meta = parse(raw);
        let text = body_text(raw, &meta, 1 << 20);
        assert!(text.contains("outer"), "{text}");
        assert!(text.contains("forwarded words"), "{text}");
    }

    #[test]
    fn body_text_reads_encoded_attached_messages() {
        // RFC 6532 3.5 lets a 7-bit hop encode a message/global part, and
        // the parser reads the message inside from the decoded body.
        use base64::Engine;
        let inner = "Subject: inner\r\n\r\nFeliz cumple\r\n";
        let qp = "Subject: inner\r\n\r\nFeliz cumple=\r\n a=C3=B1os\r\n";
        for (encoding, body, words) in [
            (
                "base64",
                base64::engine::general_purpose::STANDARD.encode(inner),
                "Feliz cumple",
            ),
            ("quoted-printable", qp.to_owned(), "Feliz cumple a\u{f1}os"),
        ] {
            let raw = format!(
                "Content-Type: multipart/mixed; boundary=b\r\n\
                 \r\n\
                 --b\r\n\
                 Content-Type: text/plain\r\n\
                 \r\n\
                 outer\r\n\
                 --b\r\n\
                 Content-Type: message/global\r\n\
                 Content-Transfer-Encoding: {encoding}\r\n\
                 \r\n\
                 {body}\r\n\
                 --b--\r\n"
            );
            let meta = parse(raw.as_bytes());
            let text = body_text(raw.as_bytes(), &meta, 1 << 20);
            assert!(text.contains("outer"), "{encoding}: {text}");
            assert!(text.contains(words), "{encoding}: {text}");
            assert!(!text.contains("Content-Type"), "{encoding}: {text}");
        }
    }

    #[test]
    fn body_text_does_not_decode_attached_messages_without_text() {
        // The body of a base64 message part is only decoded when the
        // message inside has a text part to read: one holding a PDF alone
        // is skipped from its cached structure.
        use crate::decode::MESSAGES_DECODED;
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        let pdf = engine.encode("%PDF-1.7 hidden words");
        let pdf_only = format!(
            "Content-Type: application/pdf\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             {pdf}\r\n"
        );
        let with_text = "Content-Type: multipart/mixed; boundary=i\r\n\
             \r\n\
             --i\r\n\
             Content-Type: application/pdf\r\n\
             \r\n\
             %PDF-1.7\r\n\
             --i\r\n\
             Content-Type: text/plain\r\n\
             \r\n\
             inner words\r\n\
             --i--\r\n"
            .to_owned();
        for (inside, decodes, words) in [(pdf_only, 0, None), (with_text, 1, Some("inner words"))] {
            let raw = format!(
                "Content-Type: multipart/mixed; boundary=b\r\n\
                 \r\n\
                 --b\r\n\
                 Content-Type: text/plain\r\n\
                 \r\n\
                 outer\r\n\
                 --b\r\n\
                 Content-Type: message/global\r\n\
                 Content-Transfer-Encoding: base64\r\n\
                 \r\n\
                 {}\r\n\
                 --b--\r\n",
                engine.encode(&inside)
            );
            let meta = parse(raw.as_bytes());
            let nested = meta.part(&[2]).and_then(|part| part.nested.as_ref());
            assert!(nested.is_some(), "{inside}");
            MESSAGES_DECODED.set(0);
            let text = body_text(raw.as_bytes(), &meta, 1 << 20);
            assert_eq!(MESSAGES_DECODED.get(), decodes, "{inside}");
            assert!(text.contains("outer"), "{text}");
            assert!(!text.contains("hidden"), "{text}");
            if let Some(words) = words {
                assert!(text.contains(words), "{text}");
            }
        }
    }
}
