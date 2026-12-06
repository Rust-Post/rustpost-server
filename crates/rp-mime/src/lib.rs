//! Message parsing and building, wrapped so no other crate depends on
//! `mail-parser` or knows MIME.
//!
//! [`parse`] produces [`MessageMeta`], the cached form of a message that both
//! IMAP and JMAP read without touching the blob.

mod as_text;
mod build;
mod decode;
mod protection;
mod search;
mod structure;

pub use as_text::header_as_text;

pub use build::{
    Attachment, Body, Mailbox, Message, build, date_rfc5322, parse_rfc3339, remove_header,
};
pub use decode::{
    DecodedText, charset, date_rfc3339, decoded_size, html_to_text, message_ids, part_bytes,
    part_name, part_text, preview, references, timestamp_rfc3339, transfer_decoded,
    transfer_encoding_known, wide_charset,
};
pub use protection::{Protection, protection};
pub use search::{body_text, date_day, header_text};

pub use structure::{Part, Structure, has_attachment};

use mail_parser::{AddressList, HeaderForm, HeaderName, MessageParser, MessagePart, MessageRef};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Addr {
    pub name: Option<String>,
    pub address: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub date: Option<String>,
    pub subject: Option<String>,
    pub from: Vec<Addr>,
    pub sender: Vec<Addr>,
    pub reply_to: Vec<Addr>,
    pub to: Vec<Addr>,
    pub cc: Vec<Addr>,
    pub bcc: Vec<Addr>,
    pub in_reply_to: Option<String>,
    pub message_id: Option<String>,
    /// The address fields written with group syntax (RFC 5322 3.4), by
    /// field (`from`, `sender`, `reply_to`, `to`, `cc`, `bcc`). The lists
    /// above flatten groups, which is what most readers want; IMAP's
    /// ENVELOPE shows them. A field without a group is not listed, and
    /// metadata cached before this existed lists none.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, Vec<AddrGroup>>,
}

/// One group of an address field, or with no name a run of mailboxes
/// outside any group.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddrGroup {
    pub name: Option<String>,
    pub members: Vec<Addr>,
}

impl Envelope {
    /// The groups of `field`, if it was written with group syntax.
    pub fn groups_of(&self, field: &str) -> Option<&[AddrGroup]> {
        self.groups.get(field).map(Vec::as_slice)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodyNode {
    pub media_type: String,
    pub media_subtype: String,
    pub params: Vec<(String, String)>,
    pub content_id: Option<String>,
    pub description: Option<String>,
    pub encoding: Option<String>,
    pub disposition: Option<(String, Vec<(String, String)>)>,
    pub language: Vec<String>,
    pub location: Option<String>,
    /// Byte length of the undecoded body.
    pub size: u32,
    pub lines: u32,
    pub offset_header: u32,
    pub offset_body: u32,
    pub offset_end: u32,
    pub children: Vec<BodyNode>,
    /// For `message/rfc822` parts.
    pub nested: Option<Box<MessageMeta>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageMeta {
    pub envelope: Envelope,
    pub body: BodyNode,
    /// Whether the message is signed or encrypted (docs/crypto.md section
    /// 4.1). Metadata cached before this field existed reads as `None`.
    /// Only the top-level message carries it; attached messages say `None`.
    #[serde(default, skip_serializing_if = "is_plain")]
    pub protection: Protection,
}

fn is_plain(protection: &Protection) -> bool {
    !protection.is_protected()
}

impl BodyNode {
    pub fn is_multipart(&self) -> bool {
        self.media_type.eq_ignore_ascii_case("multipart")
    }

    pub fn is_rfc822(&self) -> bool {
        self.media_type.eq_ignore_ascii_case("message")
            && self.media_subtype.eq_ignore_ascii_case("rfc822")
    }

    pub fn is_text(&self) -> bool {
        self.media_type.eq_ignore_ascii_case("text")
    }
}

impl MessageMeta {
    /// Finds a part by IMAP section path, such as `[2, 1]`. A message that is
    /// not multipart has a single part, numbered 1.
    pub fn part(&self, path: &[u32]) -> Option<&BodyNode> {
        self.find(path, &mut |_| {})
    }

    /// Whether the path to a part goes into an attached message whose body
    /// is transfer-encoded. mail-parser decodes a base64 or
    /// quoted-printable one and parses the decoded bytes, so the offsets of
    /// the parts inside count in those bytes, not in the raw message, where
    /// they point at some other section; one in any other mechanism it
    /// parses still encoded. RFC 2046 section 5.2.1 allows a message/rfc822
    /// body no such encoding, but RFC 6532 section 3.7 allows any on
    /// message/global, and stored mail can have anything.
    pub fn in_encoded_message(&self, path: &[u32]) -> bool {
        let mut encoded = false;
        self.find(path, &mut |message| {
            encoded |= decode::transfer_encoded(message);
        });
        encoded
    }

    /// [`MessageMeta::part`], calling `enter` with each part whose attached
    /// message the path goes into.
    fn find(&self, path: &[u32], enter: &mut dyn FnMut(&BodyNode)) -> Option<&BodyNode> {
        let (&first, rest) = path.split_first()?;
        let node = if self.body.is_multipart() {
            self.body.children.get(first.checked_sub(1)? as usize)?
        } else if first == 1 {
            &self.body
        } else {
            return None;
        };
        if rest.is_empty() {
            Some(node)
        } else if let Some(nested) = &node.nested {
            enter(node);
            nested.find(rest, enter)
        } else if node.is_multipart() {
            let child = node.children.get(rest[0].checked_sub(1)? as usize)?;
            descend(child, &rest[1..], enter)
        } else {
            None
        }
    }
}

fn descend<'a>(
    node: &'a BodyNode,
    path: &[u32],
    enter: &mut dyn FnMut(&BodyNode),
) -> Option<&'a BodyNode> {
    let Some((&first, rest)) = path.split_first() else {
        return Some(node);
    };
    if let Some(nested) = &node.nested {
        enter(node);
        return nested.find(path, enter);
    }
    descend(
        node.children.get(first.checked_sub(1)? as usize)?,
        rest,
        enter,
    )
}

fn addresses(list: Option<AddressList<'_>>) -> Vec<Addr> {
    list.map(|list| {
        list.mailboxes()
            .map(|m| Addr {
                name: m.name().map(str::to_owned),
                address: m.address().map(str::to_owned),
            })
            .collect()
    })
    .unwrap_or_default()
}

/// The address fields that use group syntax, as [`Envelope::groups`] keeps
/// them. A group member without an address (a stray comment) is dropped.
fn groups(message: MessageRef<'_>) -> BTreeMap<String, Vec<AddrGroup>> {
    let fields = [
        ("from", message.from()),
        ("sender", message.sender()),
        ("reply_to", message.reply_to()),
        ("to", message.to()),
        ("cc", message.cc()),
        ("bcc", message.bcc()),
    ];
    let mut out = BTreeMap::new();
    for (field, list) in fields {
        let Some(list) = list else { continue };
        let found: Vec<AddrGroup> = list
            .groups()
            .map(|(name, run)| AddrGroup {
                name: name.map(str::to_owned),
                members: run
                    .map(|m| Addr {
                        name: m.name().map(str::to_owned),
                        address: m.address().map(str::to_owned),
                    })
                    .filter(|addr| name.is_none() || addr.address.is_some())
                    .collect(),
            })
            .collect();
        if found.iter().any(|group| group.name.is_some()) {
            out.insert(field.to_owned(), found);
        }
    }
    out
}

fn raw_header(message: MessageRef<'_>, name: HeaderName<'_>) -> Option<String> {
    let header = message.headers().get(name)?;
    let raw = String::from_utf8_lossy(header.raw_value());
    let unfolded: Vec<&str> = raw.split_whitespace().collect();
    Some(unfolded.join(" ")).filter(|value| !value.is_empty())
}

fn node_of(part: MessagePart<'_>) -> BodyNode {
    let content_type = part.content_type();
    let (media_type, media_subtype) = match &content_type {
        Some(ct) => (
            ct.ctype().to_ascii_lowercase(),
            ct.subtype().unwrap_or("plain").to_ascii_lowercase(),
        ),
        None if part.is_multipart() => ("multipart".to_owned(), "mixed".to_owned()),
        None => ("text".to_owned(), "plain".to_owned()),
    };
    let params = content_type
        .map(|ct| {
            ct.attributes()
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect()
        })
        .unwrap_or_default();
    let disposition = part.content_disposition().map(|cd| {
        (
            cd.ctype().to_ascii_lowercase(),
            cd.attributes()
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
        )
    });

    let raw = part.raw_body();
    let mut children: Vec<BodyNode> = Vec::new();
    if part.is_multipart() {
        children = part.children().map(node_of).collect();
    }
    BodyNode {
        media_type,
        media_subtype,
        params,
        content_id: part.content_id().map(str::to_owned),
        description: part.content_description().map(str::to_owned),
        encoding: part
            .content_transfer_encoding()
            .map(|value| value.to_ascii_lowercase()),
        disposition,
        language: part
            .content_language()
            .map(|list| list.iter().map(str::to_owned).collect())
            .unwrap_or_default(),
        location: part.content_location().map(str::to_owned),
        size: raw.len() as u32,
        lines: raw.iter().filter(|&&b| b == b'\n').count() as u32,
        offset_header: part.offset_header(),
        offset_body: part.offset_body(),
        offset_end: part.offset_end(),
        children,
        nested: part.nested().map(|m| Box::new(meta_of(m))),
    }
}

fn meta_of(message: MessageRef<'_>) -> MessageMeta {
    MessageMeta {
        envelope: Envelope {
            date: raw_header(message, HeaderName::Date),
            subject: message.subject().map(str::to_owned),
            from: addresses(message.from()),
            sender: addresses(message.sender()),
            reply_to: addresses(message.reply_to()),
            to: addresses(message.to()),
            cc: addresses(message.cc()),
            bcc: addresses(message.bcc()),
            groups: groups(message),
            in_reply_to: raw_header(message, HeaderName::InReplyTo),
            message_id: raw_header(message, HeaderName::MessageId),
        },
        body: node_of(message.root_part()),
        protection: Protection::None,
    }
}

/// Parses a message. Parsing never fails on hostile input: if the bytes are
/// not a message at all, the result describes them as one plain text body.
pub fn parse(raw: &[u8]) -> MessageMeta {
    match MessageParser::new().parse(raw) {
        Some(message) => {
            let mut meta = meta_of(message.root_part().message());
            meta.protection = protection(raw, &meta);
            meta
        }
        None => MessageMeta {
            envelope: Envelope::default(),
            body: BodyNode {
                media_type: "text".into(),
                media_subtype: "plain".into(),
                size: raw.len() as u32,
                lines: raw.iter().filter(|&&b| b == b'\n').count() as u32,
                offset_end: raw.len() as u32,
                ..BodyNode::default()
            },
            protection: Protection::None,
        },
    }
}

pub fn encode_meta(meta: &MessageMeta) -> String {
    serde_json::to_string(meta).unwrap_or_else(|_| "{}".to_owned())
}

pub fn decode_meta(json: &str) -> Option<MessageMeta> {
    serde_json::from_str(json).ok()
}

/// Returns the header block of `raw`, including the blank separator line.
pub fn header_block(raw: &[u8], meta: &MessageMeta) -> Vec<u8> {
    raw.get(..meta.body.offset_body as usize)
        .unwrap_or(raw)
        .to_vec()
}

/// Filters a header block, keeping or dropping fields by case-insensitive
/// name, and always ending with the blank line IMAP requires.
pub fn filter_headers(block: &[u8], names: &[String], keep: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut include = false;
    for line in block.split_inclusive(|&b| b == b'\n') {
        if line == b"\r\n" || line == b"\n" {
            break;
        }
        if !matches!(line.first(), Some(b' ' | b'\t')) {
            let name = line.split(|&b| b == b':').next().unwrap_or_default();
            let listed = names
                .iter()
                .any(|n| n.as_bytes().eq_ignore_ascii_case(name));
            include = listed == keep;
        }
        if include {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Every value of the top-level header field `name` (case-insensitive), in
/// order: unfolded, decoded as UTF-8 where it is not, and trimmed. Fields
/// inside body parts are not looked at.
pub fn header_values(raw: &[u8], name: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut current: Option<Vec<u8>> = None;
    for line in raw.split_inclusive(|&b| b == b'\n') {
        let continues = matches!(line.first(), Some(b' ' | b'\t'));
        if !continues && let Some(value) = current.take() {
            values.push(String::from_utf8_lossy(&value).trim().to_owned());
        }
        if line == b"\r\n" || line == b"\n" {
            break;
        }
        let content = line
            .strip_suffix(b"\n")
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
            .unwrap_or(line);
        if continues {
            if let Some(value) = current.as_mut() {
                value.extend_from_slice(content);
            }
            continue;
        }
        let Some(colon) = content.iter().position(|&b| b == b':') else {
            continue;
        };
        if content[..colon]
            .trim_ascii_end()
            .eq_ignore_ascii_case(name.as_bytes())
        {
            current = Some(content[colon + 1..].to_vec());
        }
    }
    if let Some(value) = current {
        values.push(String::from_utf8_lossy(&value).trim().to_owned());
    }
    values
}

/// The top-level header block of `raw`, up to and including the blank
/// line (or everything, if there is none).
fn top_header(raw: &[u8]) -> &[u8] {
    let crlf = raw.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4);
    let lf = raw.windows(2).position(|w| w == b"\n\n").map(|i| i + 2);
    let end = match (crlf, lf) {
        (Some(a), Some(b)) => a.min(b),
        (a, b) => a.or(b).unwrap_or(raw.len()),
    };
    &raw[..end]
}

/// Every value of the top-level header field `name` (case-insensitive), in
/// order, as text: unfolded, RFC 2047 encoded words decoded, trimmed.
/// This is what a Sieve `header` test compares (RFC 5228 §5.7).
pub fn decoded_header_values(raw: &[u8], name: &str) -> Vec<String> {
    let Some(message) = MessageParser::new().parse(top_header(raw)) else {
        return Vec::new();
    };
    let headers = message.headers();
    headers
        .all(name)
        .map(|header| {
            let parsed = header.parse_as(HeaderForm::Text);
            let text = parsed.value().as_text().unwrap_or_default().to_owned();
            unfold(&text)
        })
        .collect()
}

fn unfold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' || c == '\n' {
            // A fold is the line break; the whitespace after it stays.
            while matches!(chars.peek(), Some('\r' | '\n')) {
                chars.next();
            }
            continue;
        }
        out.push(c);
    }
    out.trim().to_owned()
}

/// The mailboxes in every top-level field `name`, parsed as an address
/// list whatever the field is (RFC 5228 §5.1 lets a script name any
/// field), groups flattened. Mailboxes without an address are skipped.
pub fn header_addresses(raw: &[u8], name: &str) -> Vec<Addr> {
    let Some(message) = MessageParser::new().parse(top_header(raw)) else {
        return Vec::new();
    };
    let headers = message.headers();
    let mut out = Vec::new();
    for header in headers.all(name) {
        let parsed = header.parse_as(HeaderForm::Addresses);
        if let Some(list) = parsed.value().as_address() {
            out.extend(
                addresses(Some(list))
                    .into_iter()
                    .filter(|a| a.address.is_some()),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_addresses_reads_names_from_to_and_cc() {
        let raw = b"From: Ana <ana@example.org>\r\n\
            To: =?utf-8?Q?Jos=C3=A9?= <jose@example.net>, bob@example.net\r\n\
            Subject: x\r\n\
            cc: Team: Eva <eva@example.net>;, \"\" <z@example.net>\r\n\
            Bcc: hidden@example.net\r\n\
            \r\n\
            To: body@example.net\r\n";
        let mut found = header_addresses(raw, "To");
        found.extend(header_addresses(raw, "cc"));
        let pairs: Vec<(Option<&str>, Option<&str>)> = found
            .iter()
            .map(|a| (a.name.as_deref(), a.address.as_deref()))
            .collect();
        assert_eq!(
            pairs,
            [
                (Some("José"), Some("jose@example.net")),
                (None, Some("bob@example.net")),
                (Some("Eva"), Some("eva@example.net")),
                (None, Some("z@example.net")),
            ]
        );
        assert!(header_addresses(b"no headers", "To").is_empty());
        assert!(header_addresses(b"Subject: x\r\n\r\n", "To").is_empty());
    }

    const SIMPLE: &[u8] = b"From: =?utf-8?Q?Jos=C3=A9?= <jose@example.org>\r\n\
        To: Ana <ana@example.net>, bob@example.net\r\n\
        Subject: Hola\r\n\
        Date: Fri, 6 Nov 2026 10:00:00 +0000\r\n\
        Message-ID: <1@example.org>\r\n\
        \r\n\
        Cuerpo\r\n";

    const MULTIPART: &[u8] = b"From: a@example.org\r\n\
        Subject: Adjunto\r\n\
        Content-Type: multipart/mixed; boundary=\"b1\"\r\n\
        \r\n\
        --b1\r\n\
        Content-Type: text/plain; charset=utf-8\r\n\
        \r\n\
        hola\r\n\
        --b1\r\n\
        Content-Type: application/pdf; name=\"a.pdf\"\r\n\
        Content-Disposition: attachment; filename=\"a.pdf\"\r\n\
        Content-Transfer-Encoding: base64\r\n\
        \r\n\
        JVBERi0=\r\n\
        --b1--\r\n";

    #[test]
    fn extracts_envelope() {
        let meta = parse(SIMPLE);
        assert_eq!(meta.envelope.subject.as_deref(), Some("Hola"));
        assert_eq!(meta.envelope.from[0].name.as_deref(), Some("José"));
        assert_eq!(meta.envelope.to.len(), 2);
        assert_eq!(meta.envelope.message_id.as_deref(), Some("<1@example.org>"));
        assert_eq!(
            (meta.body.media_type.as_str(), meta.body.children.len()),
            ("text", 0)
        );
    }

    #[test]
    fn multipart_parts_point_at_their_bytes() {
        let meta = parse(MULTIPART);
        assert!(meta.body.is_multipart());
        assert_eq!(meta.body.children.len(), 2);

        let text = meta.part(&[1]).unwrap();
        let body = &MULTIPART[text.offset_body as usize..text.offset_end as usize];
        assert!(body.starts_with(b"hola"));

        let pdf = meta.part(&[2]).unwrap();
        assert_eq!(pdf.media_subtype, "pdf");
        assert_eq!(pdf.encoding.as_deref(), Some("base64"));
        assert_eq!(pdf.disposition.as_ref().unwrap().0, "attachment");
        assert!(meta.part(&[3]).is_none());
        assert!(meta.part(&[0]).is_none());
    }

    #[test]
    fn single_part_message_is_part_one() {
        let meta = parse(SIMPLE);
        assert!(meta.part(&[1]).is_some());
        assert!(meta.part(&[2]).is_none());
    }

    #[test]
    fn parts_of_a_transfer_encoded_message_are_told_apart() {
        use base64::Engine;
        let inner = b"Subject: dentro\r\nContent-Type: text/plain\r\n\r\nINNER BODY TEXT\r\n";
        let encoded = base64::engine::general_purpose::STANDARD.encode(inner);
        let raw = format!(
            "From: a@example.org\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
             --b\r\nContent-Type: message/rfc822\r\n\r\nSubject: plano\r\n\r\nplain body\r\n\
             --b\r\nContent-Type: message/global\r\n\
             Content-Transfer-Encoding: BASE64 (sent so)\r\n\r\n{encoded}\r\n--b--\r\n"
        )
        .into_bytes();
        let meta = parse(&raw);
        let body = |bytes: &[u8], node: &BodyNode| {
            bytes[node.offset_body as usize..node.offset_end as usize].to_vec()
        };
        // An attached message stored as it is: its parts count in `raw`.
        assert_eq!(body(&raw, meta.part(&[1, 1]).unwrap()), b"plain body");
        assert!(!meta.in_encoded_message(&[1, 1]));
        // One in base64 was decoded and parsed: its parts count in what
        // was decoded.
        let leaf = meta.part(&[2, 1]).unwrap();
        assert_eq!(body(inner, leaf), b"INNER BODY TEXT\r\n");
        assert!(meta.in_encoded_message(&[2, 1]));
        // The attached messages themselves are not inside one, and neither
        // is a path that leads nowhere.
        for path in [&[1][..], &[2], &[], &[3, 1]] {
            assert!(!meta.in_encoded_message(path), "{path:?}");
        }
    }

    #[test]
    fn meta_round_trips_as_json() {
        let meta = parse(MULTIPART);
        assert_eq!(decode_meta(&encode_meta(&meta)).unwrap(), meta);
    }

    #[test]
    fn hostile_input_still_gives_meta() {
        for raw in [
            &b""[..],
            b"\x00\xff\xfe",
            b"Content-Type: multipart/mixed\r\n\r\n",
        ] {
            let meta = parse(raw);
            assert!(meta.body.offset_end as usize <= raw.len());
        }
    }

    #[test]
    fn filters_headers_with_folding() {
        let block = b"Subject: a\r\n b\r\nFrom: x\r\nTo: y\r\n\r\n";
        let names = vec!["subject".to_owned(), "TO".to_owned()];
        assert_eq!(
            filter_headers(block, &names, true),
            b"Subject: a\r\n b\r\nTo: y\r\n\r\n"
        );
        assert_eq!(filter_headers(block, &names, false), b"From: x\r\n\r\n");
    }

    #[test]
    fn header_values_are_unfolded_and_in_order() {
        let raw = b"Authentication-Results: mail.example.org;\r\n\tspf=pass\r\n\
            Subject: x\r\n\
            authentication-results:  other.example;\r\n dkim=none \r\n\
            Auto-Submitted: auto-replied\r\n\
            \r\n\
            Authentication-Results: body.example; spf=pass\r\n";
        assert_eq!(
            header_values(raw, "Authentication-Results"),
            ["mail.example.org;\tspf=pass", "other.example; dkim=none"]
        );
        assert_eq!(header_values(raw, "auto-submitted"), ["auto-replied"]);
        assert!(header_values(raw, "From").is_empty());
        // LF only, no body, and bytes that are not UTF-8.
        assert_eq!(
            header_values(b"X-A: caf\xe9\n continued", "x-a"),
            ["caf\u{fffd} continued"]
        );
    }

    #[test]
    fn decoded_headers_and_any_field_as_addresses() {
        let raw = b"Subject: =?utf-8?q?Caf=C3=A9?=\r\n =?utf-8?q?_au_lait?=\r\n\
            X-Owner: Ana <ana@example.org>, team: bo@example.org, luis@example.org;\r\n\
            Subject: second\r\n\
            Delivered-To: ana@example.org\r\n\
            \r\n\
            Subject: body\r\n";
        assert_eq!(
            decoded_header_values(raw, "subject"),
            ["Caf\u{e9} au lait", "second"]
        );
        let owners: Vec<_> = header_addresses(raw, "x-owner")
            .into_iter()
            .map(|a| (a.name, a.address.unwrap()))
            .collect();
        assert_eq!(
            owners,
            [
                (Some("Ana".to_owned()), "ana@example.org".to_owned()),
                (None, "bo@example.org".to_owned()),
                (None, "luis@example.org".to_owned()),
            ]
        );
        assert_eq!(header_addresses(raw, "delivered-to").len(), 1);
        assert!(decoded_header_values(raw, "from").is_empty());
        assert!(decoded_header_values(b"", "x").is_empty());
    }

    #[test]
    fn groups_are_kept_beside_the_flat_lists() {
        let raw = b"From: a@x.org\r\n\
            To: team: a@d1.org, Be <b@d2.org>;, c@d3.org\r\n\
            Cc: none:;, other: (just a comment) ;\r\n\r\nx";
        let envelope = parse(raw).envelope;
        assert_eq!(envelope.to.len(), 3, "the flat list has every mailbox");
        assert!(envelope.groups_of("from").is_none());
        let to = envelope.groups_of("to").unwrap();
        let shape: Vec<_> = to
            .iter()
            .map(|group| (group.name.as_deref(), group.members.len()))
            .collect();
        assert_eq!(shape, vec![(Some("team"), 2), (None, 1)]);
        let cc = envelope.groups_of("cc").unwrap();
        let shape: Vec<_> = cc
            .iter()
            .map(|group| (group.name.as_deref(), group.members.len()))
            .collect();
        assert_eq!(shape, vec![(Some("none"), 0), (Some("other"), 0)]);

        // Metadata cached before groups were kept still reads.
        let mut json = serde_json::to_value(&envelope).unwrap();
        json.as_object_mut().unwrap().remove("groups");
        let old: Envelope = serde_json::from_value(json).unwrap();
        assert!(old.groups.is_empty());
        let plain = parse(b"To: a@x.org\r\n\r\nx").envelope;
        assert!(!serde_json::to_string(&plain).unwrap().contains("groups"));
    }
}
