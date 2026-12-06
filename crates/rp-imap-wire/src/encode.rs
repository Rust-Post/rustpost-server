//! Server-to-client encoding.

use crate::{Flags, Section, SectionKind};
use base64::Engine;
use rp_core::flags;
use rp_mime::{Addr, AddrGroup, BodyNode, Envelope, MessageMeta};
use std::borrow::Cow;
use std::fmt::Write;
use time::OffsetDateTime;

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Whether a quoted string can carry `value`: no NUL, CR or LF, and short
/// enough. Only 7-bit text, unless `utf8`: IMAP4rev2's quoted strings also
/// carry UTF-8 (RFC 9051 4.3 and 9, `QUOTED-CHAR`), RFC 3501's do not.
fn is_quotable(value: &str, utf8: bool) -> bool {
    value.len() < 1024
        && value
            .bytes()
            .all(|b| (utf8 || b.is_ascii()) && !matches!(b, 0 | b'\r' | b'\n'))
}

/// Encodes a string as quoted, or as a literal when quoting cannot carry it.
pub fn string(out: &mut Vec<u8>, value: &str) {
    quoted_or_literal(out, value, false);
}

fn quoted_or_literal(out: &mut Vec<u8>, value: &str, utf8: bool) {
    if is_quotable(value, utf8) {
        out.push(b'"');
        for byte in value.bytes() {
            if matches!(byte, b'"' | b'\\') {
                out.push(b'\\');
            }
            out.push(byte);
        }
        out.push(b'"');
    } else {
        literal(out, value.as_bytes());
    }
}

pub fn literal(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(format!("{{{}}}\r\n", value.len()).as_bytes());
    out.extend_from_slice(value);
}

/// A literal8 (RFC 9051 section 4.3.1): the one form that may carry NUL,
/// allowed only in the data of a BINARY FETCH item.
pub fn literal8(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(format!("~{{{}}}\r\n", value.len()).as_bytes());
    out.extend_from_slice(value);
}

/// The data of a BINARY FETCH item: a literal8 only when it holds NUL,
/// which a literal cannot carry (its octets are `CHAR8`, %x01-ff), and a
/// literal otherwise, bare CR and LF included. RFC 9051 section 7.5.2 asks
/// for the literal when it will do, so the form alone tells a client
/// whether to expect NUL.
pub fn binary(out: &mut Vec<u8>, value: &[u8]) {
    if value.contains(&0) {
        literal8(out, value);
    } else {
        literal(out, value);
    }
}

pub fn nstring(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(value) => string(out, value),
        None => out.extend_from_slice(b"NIL"),
    }
}

/// ENVELOPE strings must be ASCII: non-ASCII text becomes an encoded word.
fn header_text(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(value) if !value.is_ascii() => {
            let encoded = base64::engine::general_purpose::STANDARD.encode(value);
            string(out, &format!("=?UTF-8?B?{encoded}?="));
        }
        other => nstring(out, other),
    }
}

fn address(out: &mut Vec<u8>, addr: &Addr) {
    let (mailbox, host) = match addr.address.as_deref().and_then(|a| a.rsplit_once('@')) {
        Some((mailbox, host)) => (Some(mailbox), Some(host)),
        None => (addr.address.as_deref(), None),
    };
    // An obsolete source route (RFC 5322 4.4), `<@a,@b:user@host>`, is the
    // address's second field.
    let (route, mailbox) = match mailbox.and_then(|m| m.split_once(':')) {
        Some((route, rest)) if route.starts_with('@') => (Some(route), Some(rest)),
        _ => (None, mailbox),
    };
    out.push(b'(');
    header_text(out, addr.name.as_deref());
    out.push(b' ');
    nstring(out, route);
    out.push(b' ');
    nstring(out, mailbox);
    out.push(b' ');
    nstring(out, host);
    out.push(b')');
}

/// An ENVELOPE address list. A group is its name as a mailbox without a
/// host, its members, then an address that is all NIL (RFC 3501 7.4.2).
fn addresses(out: &mut Vec<u8>, list: &[Addr], groups: Option<&[AddrGroup]>) {
    if list.is_empty() && groups.is_none() {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    match groups {
        None => list.iter().for_each(|addr| address(out, addr)),
        Some(groups) => {
            for group in groups {
                if let Some(name) = &group.name {
                    out.extend_from_slice(b"(NIL NIL ");
                    header_text(out, Some(name));
                    out.extend_from_slice(b" NIL)");
                }
                group.members.iter().for_each(|addr| address(out, addr));
                if group.name.is_some() {
                    out.extend_from_slice(b"(NIL NIL NIL NIL)");
                }
            }
        }
    }
    out.push(b')');
}

pub fn envelope(out: &mut Vec<u8>, value: &Envelope) {
    out.push(b'(');
    nstring(out, value.date.as_deref());
    out.push(b' ');
    header_text(out, value.subject.as_deref());
    out.push(b' ');
    let from = (&value.from, value.groups_of("from"));
    addresses(out, from.0, from.1);
    // Per RFC 3501, sender and reply-to default to from.
    for (list, field) in [(&value.sender, "sender"), (&value.reply_to, "reply_to")] {
        let (list, groups) = match value.groups_of(field) {
            None if list.is_empty() => from,
            groups => (list, groups),
        };
        out.push(b' ');
        addresses(out, list, groups);
    }
    for (list, field) in [(&value.to, "to"), (&value.cc, "cc"), (&value.bcc, "bcc")] {
        out.push(b' ');
        addresses(out, list, value.groups_of(field));
    }
    out.push(b' ');
    nstring(out, value.in_reply_to.as_deref());
    out.push(b' ');
    nstring(out, value.message_id.as_deref());
    out.push(b')');
}

fn params(out: &mut Vec<u8>, list: &[(String, String)]) {
    if list.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    for (i, (name, value)) in list.iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        string(out, name);
        out.push(b' ');
        string(out, value);
    }
    out.push(b')');
}

fn extension_fields(out: &mut Vec<u8>, node: &BodyNode) {
    out.push(b' ');
    match &node.disposition {
        Some((kind, list)) => {
            out.push(b'(');
            string(out, kind);
            out.push(b' ');
            params(out, list);
            out.push(b')');
        }
        None => out.extend_from_slice(b"NIL"),
    }
    out.push(b' ');
    match node.language.as_slice() {
        [] => out.extend_from_slice(b"NIL"),
        [one] => string(out, one),
        many => {
            out.push(b'(');
            for (i, language) in many.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                string(out, language);
            }
            out.push(b')');
        }
    }
    out.push(b' ');
    nstring(out, node.location.as_deref());
}

/// Encodes `BODY` or, with `extended`, `BODYSTRUCTURE`, in RFC 3501's
/// grammar or, with `rev2`, in RFC 9051's.
///
/// A message part carries the envelope, body structure and line count of
/// the message inside (`body-type-msg`). RFC 3501's `media-message` is
/// `message/rfc822` alone, so there a `message/global` part (RFC 6532 3.7)
/// is a basic part, and a parser that follows that grammar rejects the
/// whole response if it is written as a message. RFC 9051's names both
/// and its `body-type-basic` allows neither, so with `rev2` a message part
/// is always written as one; if the parser could not read the message
/// inside (an empty part, an unknown transfer encoding, past its limits),
/// with an empty envelope and body. RFC 9755 6 notes that the answer
/// depends on the revision in use, and RFC 9051 7.2.2 has a server that
/// also speaks IMAP4rev1 use RFC 3501's forms until IMAP4rev2 is enabled.
pub fn body_structure(out: &mut Vec<u8>, node: &BodyNode, extended: bool, rev2: bool) {
    out.push(b'(');
    if node.is_multipart() && !node.children.is_empty() {
        for child in &node.children {
            body_structure(out, child, extended, rev2);
        }
        out.push(b' ');
        string(out, &node.media_subtype);
        if extended {
            out.push(b' ');
            params(out, &node.params);
            extension_fields(out, node);
        }
    } else {
        string(out, &node.media_type);
        out.push(b' ');
        string(out, &node.media_subtype);
        out.push(b' ');
        params(out, &node.params);
        out.push(b' ');
        nstring(out, node.content_id.as_deref());
        out.push(b' ');
        nstring(out, node.description.as_deref());
        out.push(b' ');
        string(out, node.encoding.as_deref().unwrap_or("7bit"));
        write_num(out, node.size);
        let nested = node.nested.as_deref();
        let message = if rev2 {
            node.is_message()
        } else {
            node.is_rfc822() && nested.is_some()
        };
        if message {
            let inner = nested.map_or_else(|| Cow::Owned(empty_message()), Cow::Borrowed);
            out.push(b' ');
            envelope(out, &inner.envelope);
            out.push(b' ');
            body_structure(out, &inner.body, extended, rev2);
            write_num(out, node.lines);
        } else if node.is_text() {
            write_num(out, node.lines);
        }
        if extended {
            out.extend_from_slice(b" NIL");
            extension_fields(out, node);
        }
    }
    out.push(b')');
}

/// What a message part holds when the parser could not read a message in
/// it: no envelope fields and an empty `text/plain` body, which is what
/// Dovecot writes where a structure must have a body and has none.
fn empty_message() -> MessageMeta {
    MessageMeta {
        body: BodyNode {
            media_type: "text".into(),
            media_subtype: "plain".into(),
            params: vec![("charset".into(), "us-ascii".into())],
            ..BodyNode::default()
        },
        ..MessageMeta::default()
    }
}

fn write_num(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(format!(" {value}").as_bytes());
}

/// A mailbox name: in modified UTF-7 as IMAP4rev1 clients expect it (RFC
/// 3501 5.1.3), or, with `utf8`, once the client has enabled IMAP4rev2, as
/// it is, in UTF-8 (RFC 9051 5.1), quoted when it can be.
pub fn mailbox(out: &mut Vec<u8>, name: &str, utf8: bool) {
    if utf8 {
        quoted_or_literal(out, name, true);
    } else {
        string(out, &crate::mutf7::encode(name));
    }
}

pub fn flag_list(value: &Flags) -> String {
    flag_list_with(value, false)
}

/// A message's flags in a FETCH response. `\\Recent` is the session's, not
/// the message's (RFC 3501 2.3.2), so it is passed separately.
pub fn flag_list_with(value: &Flags, recent: bool) -> String {
    let names = [
        (flags::ANSWERED, "\\Answered"),
        (flags::FLAGGED, "\\Flagged"),
        (flags::DRAFT, "\\Draft"),
        (flags::SEEN, "\\Seen"),
    ];
    let mut list: Vec<&str> = names
        .iter()
        .filter(|(bit, _)| value.sys & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    if value.deleted {
        list.push("\\Deleted");
    }
    if recent {
        list.push("\\Recent");
    }
    list.extend(value.keywords.iter().map(String::as_str));
    format!("({})", list.join(" "))
}

/// Formats an INTERNALDATE, such as `"06-Nov-2026 10:00:00 +0000"`.
pub fn internal_date(timestamp: i64) -> String {
    let date = OffsetDateTime::from_unix_timestamp(timestamp).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    format!(
        "\"{:02}-{}-{} {:02}:{:02}:{:02} +0000\"",
        date.day(),
        MONTHS[usize::from(u8::from(date.month())) - 1],
        date.year(),
        date.hour(),
        date.minute(),
        date.second(),
    )
}

/// A part number such as `1.2`, as FETCH responses echo it.
pub fn part_number(path: &[u32]) -> String {
    path.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// Renders a section as the client should see it echoed back.
pub fn section_name(section: &Section) -> String {
    let mut name = part_number(&section.path);
    let suffix = match &section.kind {
        SectionKind::Full => String::new(),
        SectionKind::Header => "HEADER".to_owned(),
        SectionKind::Text => "TEXT".to_owned(),
        SectionKind::Mime => "MIME".to_owned(),
        SectionKind::HeaderFields(fields) => format!("HEADER.FIELDS ({})", fields.join(" ")),
        SectionKind::HeaderFieldsNot(fields) => {
            format!("HEADER.FIELDS.NOT ({})", fields.join(" "))
        }
    };
    if !name.is_empty() && !suffix.is_empty() {
        name.push('.');
    }
    let _ = write!(name, "{suffix}");
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(value: Vec<u8>) -> String {
        String::from_utf8(value).unwrap()
    }

    #[test]
    fn quotes_and_escapes() {
        let mut out = Vec::new();
        string(&mut out, "a\"b\\c");
        assert_eq!(text(out), r#""a\"b\\c""#);
    }

    #[test]
    fn switches_to_literal_when_needed() {
        let mut out = Vec::new();
        string(&mut out, "línea\r\n");
        assert_eq!(text(out), "{8}\r\nlínea\r\n");
    }

    #[test]
    fn binary_data_takes_a_literal8_only_for_nul() {
        let encoded = |value: &[u8]| {
            let mut out = Vec::new();
            binary(&mut out, value);
            out
        };
        assert_eq!(encoded(b"a\x00b"), b"~{3}\r\na\x00b");
        // A literal carries any octet but NUL: 8-bit, bare CR and LF.
        assert_eq!(encoded(b"a\rb\n\xff"), b"{5}\r\na\rb\n\xff");
        assert_eq!(encoded(b""), b"{0}\r\n");
        assert_eq!(part_number(&[2, 10, 1]), "2.10.1");
        assert_eq!(part_number(&[]), "");
    }

    #[test]
    fn envelope_encodes_non_ascii_and_defaults_sender() {
        let value = Envelope {
            subject: Some("Año".into()),
            from: vec![Addr {
                name: Some("José".into()),
                address: Some("j@e.org".into()),
            }],
            ..Envelope::default()
        };
        let mut out = Vec::new();
        envelope(&mut out, &value);
        let rendered = text(out);
        assert!(rendered.contains("=?UTF-8?B?QcOxbw==?="), "{rendered}");
        assert_eq!(rendered.matches("\"j\" \"e.org\"").count(), 3, "{rendered}");
    }

    #[test]
    fn envelope_shows_groups_and_source_routes() {
        let raw = b"From: <@relay.org:user@host.org>\r\n\
            To: team: a@d1.org;, c@d2.org\r\n\r\nx";
        let mut out = Vec::new();
        envelope(&mut out, &rp_mime::parse(raw).envelope);
        let rendered = text(out);
        assert!(
            rendered.contains("((NIL \"@relay.org\" \"user\" \"host.org\"))"),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                "((NIL NIL \"team\" NIL)(NIL NIL \"a\" \"d1.org\")(NIL NIL NIL NIL)\
                 (NIL NIL \"c\" \"d2.org\"))"
            ),
            "{rendered}"
        );
    }

    #[test]
    fn real_messages_render_balanced_structures() {
        let raw = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n\
            --b\r\nContent-Type: text/plain\r\n\r\nhola\r\n\
            --b\r\nContent-Type: application/pdf\r\n\r\nx\r\n--b--\r\n";
        let meta = rp_mime::parse(raw);
        let mut out = Vec::new();
        body_structure(&mut out, &meta.body, true, false);
        let rendered = text(out);
        assert!(rendered.starts_with("((\"text\" \"plain\""), "{rendered}");
        assert_eq!(rendered.matches('(').count(), rendered.matches(')').count());
        assert!(
            rendered.contains(" \"mixed\" (\"boundary\" \"b\")"),
            "{rendered}"
        );
    }

    fn structure(node: &BodyNode, extended: bool, rev2: bool) -> String {
        let mut out = Vec::new();
        body_structure(&mut out, node, extended, rev2);
        text(out)
    }

    /// Whether a FETCH response with the IMAP4rev1 `BODY` and
    /// `BODYSTRUCTURE` of `node` parses with imap-codec's response decoder,
    /// which follows RFC 3501's grammar.
    fn parses_as_rfc3501(node: &BodyNode) -> bool {
        use imap_codec::ResponseCodec;
        use imap_codec::decode::Decoder;
        let response = format!(
            "* 1 FETCH (BODY {} BODYSTRUCTURE {})\r\n",
            structure(node, false, false),
            structure(node, true, false)
        );
        matches!(
            ResponseCodec::default().decode(response.as_bytes()),
            Ok((rest, _)) if rest.is_empty()
        )
    }

    /// `part` attached as the second part of a message.
    fn attached(part: &str) -> MessageMeta {
        rp_mime::parse(
            format!(
                "Content-Type: multipart/mixed; boundary=b\r\n\r\n\
                 --b\r\nContent-Type: text/plain\r\n\r\nhola\r\n\
                 --b\r\n{part}\r\n--b--\r\n"
            )
            .as_bytes(),
        )
    }

    #[test]
    fn message_global_parts_follow_the_revision() {
        // RFC 9051: `media-message` is "MESSAGE" "RFC822" or "MESSAGE"
        // "GLOBAL", and `body-type-basic` must not be either. RFC 3501:
        // `media-message` is only "MESSAGE" "RFC822", so a message/global
        // part is a basic one. The message inside has a UTF-8 header, as
        // RFC 6532 3.7 lets message/global.
        let from = "((\"=?UTF-8?B?Sm9zw6k=?=\" NIL \"jose\" \"example.org\"))";
        let envelope =
            format!("(NIL \"=?UTF-8?B?QcOxbw==?=\" {from} {from} {from} NIL NIL NIL NIL NIL)");
        for subtype in ["global", "rfc822"] {
            let meta = attached(&format!(
                "Content-Type: message/{subtype}\r\n\
                 Content-Transfer-Encoding: 8bit\r\n\r\n\
                 From: Jos\u{e9} <jose@example.org>\r\nSubject: A\u{f1}o\r\n\r\ncuerpo"
            ));
            let part = meta.part(&[2]).unwrap();
            let head = format!("(\"message\" \"{subtype}\" NIL NIL NIL \"8bit\" 55");
            let message =
                format!("{head} {envelope} (\"text\" \"plain\" NIL NIL NIL \"7bit\" 6 0) 3)");
            let message_extended = format!(
                "{head} {envelope} (\"text\" \"plain\" NIL NIL NIL \"7bit\" 6 0 NIL NIL NIL NIL) 3 \
                 NIL NIL NIL NIL)"
            );
            assert_eq!(structure(part, false, true), message);
            assert_eq!(structure(part, true, true), message_extended);

            // IMAP4rev1 writes message/rfc822 as it always did, and
            // message/global as a basic part.
            let (basic, basic_extended) = match subtype {
                "rfc822" => (message, message_extended),
                _ => (format!("{head})"), format!("{head} NIL NIL NIL NIL)")),
            };
            assert_eq!(structure(part, false, false), basic);
            assert_eq!(structure(part, true, false), basic_extended);
            assert!(parses_as_rfc3501(&meta.body), "{subtype}");
        }
    }

    #[test]
    fn message_parts_without_a_message_are_still_messages_in_rev2() {
        // The parser reads no message in an empty part or in a transfer
        // encoding it does not know. RFC 9051's `body-type-basic` allows
        // neither message subtype, so the part gets an empty envelope and
        // body; in RFC 3501's grammar a message/global part is a basic one.
        let empty_message = "(NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL) \
                             (\"text\" \"plain\" (\"charset\" \"us-ascii\") NIL NIL \"7bit\" 0 0";
        let parts = [
            ("", "\"7bit\" 0", 0),
            (
                "Content-Transfer-Encoding: x-uuencode\r\n\r\nbegin 644 m\r\n`\r\nend",
                "\"x-uuencode\" 19",
                2,
            ),
        ];
        for subtype in ["global", "rfc822"] {
            for (rest, fields, lines) in parts {
                let meta = attached(&format!("Content-Type: message/{subtype}\r\n{rest}"));
                let part = meta.part(&[2]).unwrap();
                assert!(part.nested.is_none(), "{subtype} {fields}");
                let head = format!("(\"message\" \"{subtype}\" NIL NIL NIL {fields}");
                assert_eq!(
                    structure(part, false, true),
                    format!("{head} {empty_message}) {lines})")
                );
                assert_eq!(
                    structure(part, true, true),
                    format!("{head} {empty_message} NIL NIL NIL NIL) {lines} NIL NIL NIL NIL)")
                );

                // IMAP4rev1 writes either as a basic part, as before.
                assert_eq!(structure(part, false, false), format!("{head})"));
                assert_eq!(
                    structure(part, true, false),
                    format!("{head} NIL NIL NIL NIL)")
                );
                if subtype == "global" {
                    assert!(parses_as_rfc3501(&meta.body), "{fields}");
                }
            }
        }
    }

    #[test]
    fn formats_flags_and_dates() {
        let value = Flags {
            sys: flags::SEEN | flags::FLAGGED,
            deleted: true,
            keywords: vec!["$junk".into()],
        };
        assert_eq!(flag_list(&value), "(\\Flagged \\Seen \\Deleted $junk)");
        assert_eq!(flag_list(&Flags::default()), "()");
        assert_eq!(
            flag_list_with(&value, true),
            "(\\Flagged \\Seen \\Deleted \\Recent $junk)"
        );
        let mut out = Vec::new();
        mailbox(&mut out, "Año", false);
        assert_eq!(text(out), "\"A&APE-o\"");
        // IMAP4rev2: UTF-8 as it is, `&` too; a literal only for what a
        // quoted string cannot carry.
        let rev2 = |name: &str| {
            let mut out = Vec::new();
            mailbox(&mut out, name, true);
            text(out)
        };
        assert_eq!(rev2("Año & \"más\""), "\"Año & \\\"más\\\"\"");
        assert_eq!(rev2("A&APE-o"), "\"A&APE-o\"");
        assert_eq!(rev2("a\nb"), "{3}\r\na\nb");
        let long = "ñ".repeat(512);
        assert_eq!(rev2(&long), format!("{{1024}}\r\n{long}"));
        assert_eq!(rev2(&long[2..]), format!("\"{}\"", &long[2..]));
        assert_eq!(internal_date(0), "\"01-Jan-1970 00:00:00 +0000\"");
    }

    #[test]
    fn names_sections_for_echo() {
        let section = Section {
            path: vec![1, 2],
            kind: SectionKind::Mime,
        };
        assert_eq!(section_name(&section), "1.2.MIME");
        let section = Section {
            path: vec![],
            kind: SectionKind::Full,
        };
        assert_eq!(section_name(&section), "");
    }
}
