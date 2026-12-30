//! Message parsing and building, wrapped so no other crate depends on
//! `mail-parser` or knows MIME.
//!
//! [`parse`] produces [`MessageMeta`], the cached form of a message that both
//! IMAP and JMAP read without touching the blob.

mod as_text;
pub mod attachments;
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
    DecodedText, charset, date_rfc3339, decoded_size, html_to_text, message_ids, nested_source,
    part_bytes, part_name, part_text, preview, references, timestamp_rfc3339, transfer_decoded,
    wide_charset,
};
pub use protection::{Protection, protection};
pub use search::{body_text, date_day, header_text};

pub use structure::{Part, Structure, has_attachment};

use mail_parser::{
    AddressList, HeaderForm, HeaderName, MessageParser, MessagePart, MessageRef, PartFlags,
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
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
    /// The message inside a `message/rfc822` or `message/global` part. Its
    /// offsets count in the bytes [`nested_source`] gives for this part.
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

    /// Whether the part holds a message: `message/rfc822`, or
    /// `message/global` (RFC 6532 3.7), which is the same but for a header
    /// that may be UTF-8. RFC 9051 treats the two alike (its
    /// `media-message`): in BODYSTRUCTURE both carry the envelope and body
    /// structure of the message inside, and its parts are numbered under
    /// them. RFC 3501's `media-message` is `message/rfc822` alone
    /// ([`BodyNode::is_rfc822`]), so an IMAP4rev1 BODYSTRUCTURE writes a
    /// `message/global` part as a basic one.
    pub fn is_message(&self) -> bool {
        self.media_type.eq_ignore_ascii_case("message")
            && (self.media_subtype.eq_ignore_ascii_case("rfc822")
                || self.media_subtype.eq_ignore_ascii_case("global"))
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
        descend(node, rest)
    }

    /// Finds a part as [`MessageMeta::part`] does, with the bytes its
    /// offsets count in, given `raw`, the message's own. Those are `raw`
    /// unless the path goes into a message part that was base64 or
    /// quoted-printable: the message inside was read from the decoded body
    /// (see [`nested_source`]). A reader that cuts many sections from one
    /// message decodes each such part once with [`MessageMeta::decode_into`].
    pub fn part_in<'r>(&self, raw: &'r [u8], path: &[u32]) -> Option<(Cow<'r, [u8]>, &BodyNode)> {
        let node = self.part(path)?;
        let mut decoded = DecodedParts::default();
        self.decode_into(raw, path, false, &mut decoded);
        let innermost = (1..path.len())
            .rev()
            .find_map(|end| decoded.0.remove(&path[..end]));
        Some((innermost.map_or(Cow::Borrowed(raw), Cow::Owned), node))
    }

    /// Adds to `decoded` the decoded body of each message part on the way to
    /// the part at `path`, and with `inside` of that part too, whose message
    /// the parser read from it ([`nested_source`]). A part already there is
    /// not decoded again. The parts on the way to a part are those its path
    /// begins with: the message inside a part is numbered under it.
    pub fn decode_into(&self, raw: &[u8], path: &[u32], inside: bool, decoded: &mut DecodedParts) {
        let last = if inside {
            path.len()
        } else {
            path.len().saturating_sub(1)
        };
        for end in 1..=last {
            let at = &path[..end];
            if decoded.0.contains_key(at) {
                continue;
            }
            let Some(node) = self.part(at) else {
                return;
            };
            if node.nested.is_none() {
                continue;
            }
            let source = decoded.get(at, false).unwrap_or(raw);
            if let Some(body) = decode::decoded_message(source, node) {
                decoded.0.insert(at.to_vec(), body);
            }
        }
    }
}

/// The decoded bodies the messages inside base64 or quoted-printable
/// message parts were read from, by the path of the part, so that a reader
/// that cuts many sections from one message decodes each part once. Filled
/// by [`MessageMeta::decode_into`].
#[derive(Clone, Debug, Default)]
pub struct DecodedParts(BTreeMap<Vec<u32>, Vec<u8>>);

impl DecodedParts {
    /// The bytes the offsets of the part at `path` count in, or with
    /// `inside` those of the message inside it, if they are a decoded body:
    /// that of the innermost decoded message part on the way. `None` means
    /// the message's own bytes. [`MessageMeta::decode_into`] must have
    /// decoded the way first.
    pub fn get(&self, path: &[u32], inside: bool) -> Option<&[u8]> {
        let last = if inside {
            path.len()
        } else {
            path.len().saturating_sub(1)
        };
        (1..=last)
            .rev()
            .find_map(|end| self.0.get(&path[..end]))
            .map(Vec::as_slice)
    }
}

fn descend<'m>(node: &'m BodyNode, path: &[u32]) -> Option<&'m BodyNode> {
    let Some((&first, rest)) = path.split_first() else {
        return Some(node);
    };
    if let Some(nested) = &node.nested {
        return nested.part(path);
    }
    let child = node.children.get(first.checked_sub(1)? as usize)?;
    descend(child, rest)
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

/// [`parse`], and whether the message's structure is in doubt for the
/// attachment scan (docs/attachments.md rule 4): the parser stopped at one
/// of its limits (depth, part count, nesting of encoded messages), or a
/// part's end depends on the reader: a delimiter found in the middle of a
/// line, or a missing delimiter or close delimiter where the part does not
/// run to the end of its message as an RFC 2046 reader would read it.
///
/// Also how many parts and header fields the parser recorded, of every
/// message in `raw`: what it held, for the attachment scan's count.
pub(crate) fn parse_checked(raw: &[u8]) -> (MessageMeta, bool, (usize, usize)) {
    match MessageParser::new().parse(raw) {
        Some(message) => {
            let mut meta = meta_of(message.root_part().message());
            meta.protection = protection(raw, &meta);
            let root = message.root_part();
            let end = root.offset_end();
            let records = (message.parts().len(), message.header_count());
            (meta, doubtful(root, end), records)
        }
        None => (parse(raw), false, (0, 0)),
    }
}

/// Whether `part` or a part under it is in doubt; `end` is where its
/// message ends, in the bytes its offsets count in.
fn doubtful(part: MessagePart<'_>, end: u32) -> bool {
    let flags = part.flags();
    let open =
        flags.contains(PartFlags::MISSING_DELIMITER) || flags.contains(PartFlags::UNTERMINATED);
    flags.contains(PartFlags::LIMIT_REACHED)
        || flags.contains(PartFlags::NESTING_LIMIT)
        || flags.contains(PartFlags::FALLBACK_DELIMITER)
        || (open && part.offset_end() < end)
        || part.children().any(|child| doubtful(child, end))
        || part.nested().is_some_and(|message| {
            let root = message.root_part();
            let end = root.offset_end();
            doubtful(root, end)
        })
}

/// How many containers (multiparts and attached messages) are nested at the
/// deepest point of a message; 0 for one that holds neither. `None` if the
/// parser stopped at one of its own limits (64 containers, 10,000 parts, 3
/// transfer-encoded messages one inside another): what lies past it was not
/// read, so any count could be too low.
pub fn container_depth(raw: &[u8]) -> Option<usize> {
    fn depth(part: MessagePart<'_>) -> Option<usize> {
        let flags = part.flags();
        if flags.contains(PartFlags::LIMIT_REACHED) || flags.contains(PartFlags::NESTING_LIMIT) {
            return None;
        }
        if let Some(message) = part.nested() {
            return Some(1 + depth(message.root_part())?);
        }
        if !part.is_multipart() {
            return Some(0);
        }
        let mut deepest = 0;
        for child in part.children() {
            deepest = deepest.max(depth(child)?);
        }
        Some(1 + deepest)
    }
    match MessageParser::new().parse(raw) {
        Some(message) => depth(message.root_part()),
        None => Some(0),
    }
}

pub fn encode_meta(meta: &MessageMeta) -> String {
    serde_json::to_string(meta).unwrap_or_else(|_| "{}".to_owned())
}

/// The deepest JSON [`decode_meta`] reads. The parser stops at 64 nested
/// containers, each of which is two levels here (the part and its list of
/// children, or the message inside and its body), and what a part holds
/// besides adds a few: 133 at most. serde_json's own limit of 128 is below
/// that, so it refused metadata [`encode_meta`] had written. Reading a value
/// this deep takes most of a 2 MiB thread stack in a debug build: measure
/// before raising it.
const MAX_META_DEPTH: usize = 140;

/// Reads what [`encode_meta`] wrote. The depth is checked first, so that no
/// stored value can exhaust the stack.
pub fn decode_meta(json: &str) -> Option<MessageMeta> {
    if json_depth(json) > MAX_META_DEPTH {
        return None;
    }
    let mut deserializer = serde_json::Deserializer::from_str(json);
    deserializer.disable_recursion_limit();
    let meta = MessageMeta::deserialize(&mut deserializer).ok()?;
    deserializer.end().ok()?;
    Some(meta)
}

/// How deep the arrays and objects of `json` nest.
fn json_depth(json: &str) -> usize {
    let (mut depth, mut deepest) = (0usize, 0);
    let (mut quoted, mut escaped) = (false, false);
    for byte in json.bytes() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'{' | b'[' if !quoted => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            b'}' | b']' if !quoted => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    deepest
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
    fn parts_of_a_transfer_encoded_message_count_in_its_decoded_body() {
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
        let (source, plain) = meta.part_in(&raw, &[1, 1]).unwrap();
        assert!(matches!(source, Cow::Borrowed(_)));
        assert_eq!(body(&source, plain), b"plain body");
        // One in base64, the mechanism in capitals and with a comment, was
        // decoded and parsed: its parts count in what was decoded.
        let (source, leaf) = meta.part_in(&raw, &[2, 1]).unwrap();
        assert_eq!(&source[..], inner);
        assert_eq!(body(&source, leaf), b"INNER BODY TEXT\r\n");
        // The attached messages themselves are cut from the message, and a
        // path that leads nowhere finds nothing.
        for path in [&[1][..], &[2]] {
            let (source, _) = meta.part_in(&raw, path).unwrap();
            assert!(matches!(source, Cow::Borrowed(_)), "{path:?}");
        }
        for path in [&[][..], &[3, 1], &[2, 2]] {
            assert!(meta.part_in(&raw, path).is_none(), "{path:?}");
        }
    }

    #[test]
    fn rfc822_and_global_parts_are_messages() {
        for (media, message) in [
            ("message/rfc822", true),
            ("MESSAGE/Global", true),
            ("message/global-headers", false),
            ("message/partial", false),
            ("text/rfc822-headers", false),
        ] {
            let (media_type, media_subtype) = media.split_once('/').unwrap();
            let node = BodyNode {
                media_type: media_type.into(),
                media_subtype: media_subtype.into(),
                ..BodyNode::default()
            };
            assert_eq!(node.is_message(), message, "{media}");
        }
    }

    /// A message whose header is UTF-8, which RFC 6532 3.7 attaches as
    /// `message/global`.
    const GLOBAL: &str = "From: Jos\u{e9} <jose@example.org>\r\n\
        Subject: A\u{f1}o nuevo\r\n\
        Content-Type: multipart/mixed; boundary=i\r\n\
        \r\n\
        --i\r\n\
        Content-Type: text/plain; charset=utf-8\r\n\
        \r\n\
        Feliz a\u{f1}o\r\n\
        --i--\r\n";

    const GLOBAL_QP: &str = "From: Jos=C3=A9 <jose@example.org>\r\n\
        Subject: A=C3=B1o nuevo\r\n\
        Content-Type: multipart/mixed; boundary=i\r\n\
        \r\n\
        --i\r\n\
        Content-Type: text/plain; charset=utf-8\r\n\
        \r\n\
        Feliz a=C3=B1o\r\n\
        --i--\r\n";

    fn base64_lines(text: &str) -> String {
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(text);
        let lines: Vec<&str> = encoded
            .as_bytes()
            .chunks(76)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        lines.join("\r\n")
    }

    /// `message` attached as the second part, `message/{subtype}` in
    /// `encoding`.
    fn attach(subtype: &str, encoding: &str, message: &str) -> Vec<u8> {
        format!(
            "Content-Type: multipart/mixed; boundary=o\r\n\
             \r\n\
             --o\r\n\
             Content-Type: text/plain\r\n\
             \r\n\
             see attached\r\n\
             --o\r\n\
             Content-Type: message/{subtype}\r\n\
             Content-Transfer-Encoding: {encoding}\r\n\
             \r\n\
             {message}\r\n\
             --o--\r\n"
        )
        .into_bytes()
    }

    #[test]
    fn parts_inside_an_encoded_message_count_in_its_decoded_body() {
        // RFC 6532 3.5: a 7-bit hop may encode a `message/global` part, and
        // more than one hop may encode it again.
        let twice = format!(
            "Subject: wrapper\r\n\
             Content-Type: message/global\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             {}\r\n",
            base64_lines(GLOBAL)
        );
        let cases = [
            (attach("global", "8bit", GLOBAL), vec![2]),
            (attach("global", "base64", &base64_lines(GLOBAL)), vec![2]),
            (attach("global", "quoted-printable", GLOBAL_QP), vec![2]),
            (
                attach("global", "base64", &base64_lines(&twice)),
                vec![2, 1],
            ),
            // RFC 2045 3: a comment in the field has no meaning; the parser
            // decodes these.
            (
                attach("global", "base64 (7-bit hop)", &base64_lines(GLOBAL)),
                vec![2],
            ),
            (
                attach("rfc822", "Quoted-Printable(gateway)", GLOBAL_QP),
                vec![2],
            ),
        ];
        let header_end = GLOBAL.find("\r\n\r\n").unwrap() + 4;
        for (raw, at) in cases {
            let meta = parse(&raw);
            let (source, part) = meta.part_in(&raw, &at).unwrap();
            assert!(part.is_message(), "{at:?}");
            let nested = part.nested.as_ref().unwrap();
            assert_eq!(nested.envelope.subject.as_deref(), Some("A\u{f1}o nuevo"));

            let inside = nested_source(&source, part);
            let header = nested.body.offset_header as usize..nested.body.offset_body as usize;
            assert_eq!(&inside[header], &GLOBAL.as_bytes()[..header_end], "{at:?}");

            let path = [at.as_slice(), &[1]].concat();
            let (source, text) = meta.part_in(&raw, &path).unwrap();
            assert!(std::ptr::eq(text, meta.part(&path).unwrap()));
            let body = &source[text.offset_body as usize..text.offset_end as usize];
            assert_eq!(body, "Feliz a\u{f1}o".as_bytes(), "{path:?}");
        }

        // Read in place, the bytes are the message's own.
        let raw = attach("global", "8bit", GLOBAL);
        let (source, _) = parse(&raw).part_in(&raw, &[2, 1]).unwrap();
        assert!(matches!(source, Cow::Borrowed(_)));
    }

    #[test]
    fn a_message_read_in_place_is_cut_from_the_message_itself() {
        // The field is stored with its encoded word decoded, `base64`, but
        // the parser took `=?us-ascii?q?base64?=` as written (RFC 2047 5
        // allows no encoded word there), did not know it and read the
        // message in place: there is nothing to decode.
        for subtype in ["rfc822", "global"] {
            let raw = attach(subtype, "=?us-ascii?q?base64?=", GLOBAL);
            let meta = parse(&raw);
            let part = meta.part(&[2]).unwrap();
            assert_eq!(part.encoding.as_deref(), Some("base64"));

            let inside = nested_source(&raw, part);
            assert!(matches!(inside, Cow::Borrowed(_)), "{subtype}");
            let nested = &part.nested.as_ref().unwrap().body;
            let header = &inside[nested.offset_header as usize..nested.offset_body as usize];
            let header_end = GLOBAL.find("\r\n\r\n").unwrap() + 4;
            assert_eq!(header, &GLOBAL.as_bytes()[..header_end], "{subtype}");

            let (source, text) = meta.part_in(&raw, &[2, 1]).unwrap();
            assert!(matches!(source, Cow::Borrowed(_)), "{subtype}");
            let body = &source[text.offset_body as usize..text.offset_end as usize];
            assert_eq!(body, "Feliz a\u{f1}o".as_bytes(), "{subtype}");
        }
    }

    #[test]
    fn a_message_is_read_as_the_parser_read_a_field_with_more_after_a_comment() {
        // The parser reads the field up to its first comment, and decoded
        // these as base64, though what follows makes them no valid field.
        // The mechanism is read the same way, so the sections inside are
        // cut from the same decoded body.
        for field in ["base64 (hop) junk", "base64(x)y", "BASE64 (a))"] {
            let raw = attach("global", field, &base64_lines(GLOBAL));
            let meta = parse(&raw);
            let part = meta.part(&[2]).unwrap();
            let nested = &part.nested.as_ref().unwrap().body;
            assert_eq!(nested.offset_header, 0, "{field}: the parser decoded");
            assert_eq!(&nested_source(&raw, part)[..], GLOBAL.as_bytes(), "{field}");
            let (source, text) = meta.part_in(&raw, &[2, 1]).unwrap();
            let body = &source[text.offset_body as usize..text.offset_end as usize];
            assert_eq!(body, "Feliz a\u{f1}o".as_bytes(), "{field}");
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

    /// `depth` containers, each inside the one before, around a leaf whose
    /// own metadata is as deep as a leaf's gets.
    fn nested_in(depth: usize, container: &str) -> Vec<u8> {
        let mut raw = Vec::new();
        for level in 0..depth {
            raw.extend_from_slice(container.replace('#', &level.to_string()).as_bytes());
        }
        raw.extend_from_slice(
            b"Content-Type: text/plain; charset=utf-8\r\n\
              Content-Disposition: attachment; filename=a.txt\r\n\r\nx\r\n",
        );
        raw
    }

    const MULTIPARTS: &str = "Content-Type: multipart/mixed; boundary=b#\r\n\r\n--b#\r\n";
    const MESSAGES: &str = "From: g: a@x, b@x;\r\nContent-Type: message/rfc822\r\n\r\n";

    /// Whatever the parser accepts, its metadata reads back: a message whose
    /// stored metadata does not is one no client can open.
    #[test]
    fn metadata_reads_back_at_every_depth() {
        let mixed = format!("{MULTIPARTS}{MESSAGES}");
        // The reported message: no leaf, and one boundary at every level.
        let reported = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n";
        let mut deepest = 0;
        let mut lost = Vec::new();
        for (name, container) in [
            ("multiparts", MULTIPARTS),
            ("messages", MESSAGES),
            ("mixed", mixed.as_str()),
            ("reported", reported),
        ] {
            for depth in 0..=200 {
                let meta = parse(&nested_in(depth, container));
                let json = encode_meta(&meta);
                deepest = deepest.max(json_depth(&json));
                if decode_meta(&json).as_ref() != Some(&meta) {
                    lost.push((name, depth));
                }
            }
        }
        assert!(lost.is_empty(), "lost: {lost:?}");
        // The bound documented at MAX_META_DEPTH. If a new parser version or
        // field raises it, check that the limit still leaves room.
        assert_eq!(deepest, 133);
    }

    #[test]
    fn metadata_deeper_than_any_message_is_refused_not_followed() {
        let nest = |levels: usize| {
            let node = encode_meta(&parse(b"\r\nx"));
            let (before, after) = node.split_once(r#""children":[]"#).unwrap();
            let body = before.split_once(r#""body":"#).unwrap().1;
            let end = after.strip_suffix('}').unwrap();
            let open = format!(r#"{body}"children":["#).repeat(levels);
            let close = format!("]{end}").repeat(levels);
            let leaf = format!(r#"{body}"children":[]{end}"#);
            let head = before.split_once(r#""body":"#).unwrap().0;
            format!(r#"{head}"body":{open}{leaf}{close}}}"#)
        };
        // The JSON is well formed: it reads back while within the limit.
        assert!(decode_meta(&nest(60)).is_some());
        assert!(decode_meta(&nest(100)).is_none());
        // Deep enough to overflow the stack if it were followed.
        let deep = nest(50_000);
        assert!(decode_meta(&deep).is_none());
        // Closing brackets in text must not hide it.
        let hidden = deep.replace(r#""media_type":"text""#, r#""media_type":"}]}]}]}]""#);
        assert_ne!(hidden, deep);
        assert!(decode_meta(&hidden).is_none());
        // Brackets in text are not depth, and nothing may follow the value.
        let subject = format!("Subject: \\\"{}\r\n\r\nx", "[{".repeat(200));
        let json = encode_meta(&parse(subject.as_bytes()));
        assert!(decode_meta(&json).is_some());
        assert!(decode_meta(&format!("{json}x")).is_none());
    }

    /// Attached messages take the most stack per level. The deepest value
    /// the limit lets through is read on a stack as small as the server's.
    #[test]
    fn the_deepest_metadata_allowed_fits_the_stack_of_a_server_thread() {
        let nest = |levels: usize| {
            let mut meta = parse(b"\r\nx");
            for _ in 0..levels {
                let body = BodyNode {
                    nested: Some(Box::new(meta)),
                    ..BodyNode::default()
                };
                meta = MessageMeta {
                    body,
                    ..MessageMeta::default()
                };
            }
            encode_meta(&meta)
        };
        let (allowed, refused) = (nest(68), nest(69));
        assert_eq!((json_depth(&allowed), json_depth(&refused)), (139, 141));
        let read = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                (
                    decode_meta(&allowed).is_some(),
                    decode_meta(&refused).is_some(),
                )
            });
        assert_eq!(read.unwrap().join().unwrap(), (true, false));
    }

    #[test]
    fn container_depth_counts_multiparts_and_messages() {
        let depth = |raw: &str| container_depth(raw.as_bytes());
        let multipart = |level: usize| {
            format!("Content-Type: multipart/mixed; boundary=b{level}\r\n\r\n--b{level}\r\n")
        };
        let message = "Content-Type: message/rfc822\r\n\r\n";
        let leaf = "Content-Type: text/plain\r\n\r\nx\r\n";
        assert_eq!(depth(""), Some(0));
        assert_eq!(depth("Subject: x\r\n\r\nhola\r\n"), Some(0));
        for n in [1, 2, 10, 32, 33, 60] {
            let raw = (0..n).map(multipart).collect::<String>() + leaf;
            assert_eq!(depth(&raw), Some(n), "multiparts");
            assert_eq!(depth(&(message.repeat(n) + leaf)), Some(n), "messages");
        }
        // Side by side is not depth: the deepest part counts, wherever it is.
        let small = format!("--b0\r\n{}{leaf}--b1--\r\n", multipart(1));
        let deep = format!("--b0\r\n{}{}{leaf}--b1--\r\n", multipart(1), multipart(2));
        let side = small.repeat(40);
        let raw = format!("{}{leaf}{side}{deep}{side}--b0--\r\n", multipart(0));
        assert_eq!(depth(&raw), Some(3));
    }

    /// `inner` as a message attached in base64.
    fn encoded(inner: &str) -> String {
        let body = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, inner);
        format!(
            "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n{body}\r\n"
        )
    }

    #[test]
    fn container_depth_is_not_guessed_past_what_the_parser_reads() {
        let depth = |raw: &str| container_depth(raw.as_bytes());
        let leaf = "Content-Type: text/plain\r\n\r\nx\r\n";
        let layers = |n: usize| (0..n).fold(leaf.to_owned(), |inner, _| encoded(&inner));
        assert_eq!(depth(&layers(3)), Some(3));
        assert_eq!(depth(&layers(4)), None);
        // Too many parts, and then the depth.
        let part = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n";
        let many = format!("{part}{}{part}", "\r\n\r\n--b\r\n".repeat(10_001));
        assert_eq!(depth(&many), None);
        // Neither the time nor the stack grows with the nesting.
        assert_eq!(depth(&part.repeat(20_000)), None);
        assert_eq!(
            depth(&"Content-Type: message/rfc822\r\n\r\n".repeat(20_000)),
            None
        );
    }
}
