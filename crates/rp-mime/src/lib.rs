//! Message parsing and building, wrapped so no other crate depends on
//! `mail-parser` or knows MIME.
//!
//! [`parse`] produces [`MessageMeta`], the cached form of a message that both
//! IMAP and JMAP read without touching the blob.

mod build;
mod decode;
mod protection;

pub use build::{
    Attachment, Body, Mailbox, Message, build, date_rfc5322, parse_rfc3339, remove_header,
};
pub use decode::{
    DecodedText, charset, date_rfc3339, decoded_size, html_to_text, message_ids, part_bytes,
    part_name, part_text, preview, references, timestamp_rfc3339,
};
pub use protection::{Protection, protection};

use mail_parser::{AddressList, HeaderName, MessageParser, MessagePart, MessageRef};
use serde::{Deserialize, Serialize};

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
            nested.part(rest)
        } else if node.is_multipart() {
            let child = node.children.get(rest[0].checked_sub(1)? as usize)?;
            descend(child, &rest[1..])
        } else {
            None
        }
    }
}

fn descend<'a>(node: &'a BodyNode, path: &[u32]) -> Option<&'a BodyNode> {
    let Some((&first, rest)) = path.split_first() else {
        return Some(node);
    };
    if let Some(nested) = &node.nested {
        return nested.part(path);
    }
    descend(node.children.get(first.checked_sub(1)? as usize)?, rest)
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

/// The mailboxes of the top-level address fields `names` (such as `To` and
/// `Cc`), in field order and in order within each field, with display
/// names decoded. Groups give their members. Fields that do not parse as
/// addresses give nothing.
pub fn header_addresses(raw: &[u8], names: &[&str]) -> Vec<Addr> {
    let Some(message) = MessageParser::new().parse_headers(raw) else {
        return Vec::new();
    };
    let headers = message.root_part().message().headers();
    let mut out = Vec::new();
    for header in headers.iter() {
        let listed = names
            .iter()
            .any(|n| n.eq_ignore_ascii_case(header.raw_name().trim()));
        if !listed {
            continue;
        }
        let parsed = header.parse_as(mail_parser::HeaderForm::Addresses);
        if let Some(list) = parsed.value().as_address() {
            out.extend(list.mailboxes().map(|m| Addr {
                name: m.name().map(str::to_owned).filter(|n| !n.trim().is_empty()),
                address: m.address().map(str::to_owned),
            }));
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
        let found = header_addresses(raw, &["To", "Cc"]);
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
        assert!(header_addresses(b"no headers", &["To"]).is_empty());
        assert!(header_addresses(b"Subject: x\r\n\r\n", &["To"]).is_empty());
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
}
