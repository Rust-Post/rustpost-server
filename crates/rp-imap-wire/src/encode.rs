//! Server-to-client encoding.

use crate::{Flags, Section, SectionKind};
use base64::Engine;
use rp_core::flags;
use rp_mime::{Addr, AddrGroup, BodyNode, Envelope};
use std::fmt::Write;
use time::OffsetDateTime;

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn is_quotable(value: &str) -> bool {
    value.len() < 1024
        && value
            .bytes()
            .all(|b| b.is_ascii() && !matches!(b, 0 | b'\r' | b'\n'))
}

/// Encodes a string as quoted, or as a literal when quoting cannot carry it.
pub fn string(out: &mut Vec<u8>, value: &str) {
    if is_quotable(value) {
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

/// Encodes `BODY` or, with `extended`, `BODYSTRUCTURE`. A `message/rfc822`
/// or `message/global` part carries the envelope, body structure and line
/// count of the message inside (RFC 9051 `body-type-msg`, whose
/// `media-message` names both subtypes; RFC 3501 named only `RFC822`).
pub fn body_structure(out: &mut Vec<u8>, node: &BodyNode, extended: bool) {
    out.push(b'(');
    if node.is_multipart() && !node.children.is_empty() {
        for child in &node.children {
            body_structure(out, child, extended);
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
        if let (true, Some(nested)) = (node.is_message(), &node.nested) {
            out.push(b' ');
            envelope(out, &nested.envelope);
            out.push(b' ');
            body_structure(out, &nested.body, extended);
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

fn write_num(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(format!(" {value}").as_bytes());
}

/// A mailbox name, in modified UTF-7 as IMAP4rev1 clients expect.
pub fn mailbox(out: &mut Vec<u8>, name: &str) {
    string(out, &crate::mutf7::encode(name));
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

/// Renders a section as the client should see it echoed back.
pub fn section_name(section: &Section) -> String {
    let mut name = section
        .path
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".");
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
        body_structure(&mut out, &meta.body, true);
        let rendered = text(out);
        assert!(rendered.starts_with("((\"text\" \"plain\""), "{rendered}");
        assert_eq!(rendered.matches('(').count(), rendered.matches(')').count());
        assert!(
            rendered.contains(" \"mixed\" (\"boundary\" \"b\")"),
            "{rendered}"
        );
    }

    #[test]
    fn message_global_parts_carry_envelope_body_and_lines() {
        // RFC 9051: `media-message` is "MESSAGE" "RFC822" or "MESSAGE"
        // "GLOBAL", and `body-type-basic` must not be either. The message
        // inside has a UTF-8 header, as RFC 6532 3.7 lets message/global.
        let attached = |subtype: &str| {
            format!(
                "Content-Type: multipart/mixed; boundary=b\r\n\r\n\
                 --b\r\nContent-Type: text/plain\r\n\r\nhola\r\n\
                 --b\r\nContent-Type: message/{subtype}\r\n\
                 Content-Transfer-Encoding: 8bit\r\n\r\n\
                 From: Jos\u{e9} <jose@example.org>\r\nSubject: A\u{f1}o\r\n\r\ncuerpo\r\n\
                 --b--\r\n"
            )
        };
        let from = "((\"=?UTF-8?B?Sm9zw6k=?=\" NIL \"jose\" \"example.org\"))";
        let envelope =
            format!("(NIL \"=?UTF-8?B?QcOxbw==?=\" {from} {from} {from} NIL NIL NIL NIL NIL)");
        // message/rfc822 is written as it always was.
        for subtype in ["global", "rfc822"] {
            let meta = rp_mime::parse(attached(subtype).as_bytes());
            let part = meta.part(&[2]).unwrap();
            let head = format!("(\"message\" \"{subtype}\" NIL NIL NIL \"8bit\" 55 {envelope}");
            let mut out = Vec::new();
            body_structure(&mut out, part, false);
            assert_eq!(
                text(out),
                format!("{head} (\"text\" \"plain\" NIL NIL NIL \"7bit\" 6 0) 3)")
            );
            let mut out = Vec::new();
            body_structure(&mut out, part, true);
            assert_eq!(
                text(out),
                format!(
                    "{head} (\"text\" \"plain\" NIL NIL NIL \"7bit\" 6 0 NIL NIL NIL NIL) 3 \
                     NIL NIL NIL NIL)"
                )
            );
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
        mailbox(&mut out, "Año");
        assert_eq!(text(out), "\"A&APE-o\"");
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
