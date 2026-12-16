//! The message as every analyzer sees it (docs/spam-engine.md 4): parsed
//! once, bounded, and shared.

use crate::html::{self, HtmlFacts};
use crate::settings::Limits;
use crate::url::{Link, extract_from_text};
use rp_mime::BodyNode;
use sha2::{Digest, Sha256};

/// One header field, unfolded, its value as text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// Lower case.
    pub name: String,
    pub value: String,
}

/// An address of From, Reply-To or Sender.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mailbox {
    /// The display name, decoded.
    pub name: Option<String>,
    /// Lower case.
    pub address: Option<String>,
}

impl Mailbox {
    /// The domain of the address, lower case.
    pub fn domain(&self) -> Option<&str> {
        self.address
            .as_deref()
            .and_then(|a| a.rsplit_once('@'))
            .map(|(_, d)| d.trim_end_matches('.'))
            .filter(|d| !d.is_empty())
    }
}

/// What an attachment really is, from its first bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sniffed {
    Unknown,
    Text,
    Html,
    Pdf,
    Zip,
    Rar,
    SevenZip,
    Gzip,
    Ole,
    WindowsExe,
    Elf,
    MachO,
    Png,
    Jpeg,
    Gif,
    Iso,
    Shortcut,
}

impl Sniffed {
    pub fn as_str(self) -> &'static str {
        match self {
            Sniffed::Unknown => "unknown",
            Sniffed::Text => "text",
            Sniffed::Html => "html",
            Sniffed::Pdf => "pdf",
            Sniffed::Zip => "zip",
            Sniffed::Rar => "rar",
            Sniffed::SevenZip => "7z",
            Sniffed::Gzip => "gzip",
            Sniffed::Ole => "ole",
            Sniffed::WindowsExe => "exe",
            Sniffed::Elf => "elf",
            Sniffed::MachO => "macho",
            Sniffed::Png => "png",
            Sniffed::Jpeg => "jpeg",
            Sniffed::Gif => "gif",
            Sniffed::Iso => "iso",
            Sniffed::Shortcut => "lnk",
        }
    }

    pub fn is_executable(self) -> bool {
        matches!(
            self,
            Sniffed::WindowsExe | Sniffed::Elf | Sniffed::MachO | Sniffed::Shortcut
        )
    }

    pub fn is_archive(self) -> bool {
        matches!(
            self,
            Sniffed::Zip | Sniffed::Rar | Sniffed::SevenZip | Sniffed::Gzip | Sniffed::Iso
        )
    }

    pub fn is_image(self) -> bool {
        matches!(self, Sniffed::Png | Sniffed::Jpeg | Sniffed::Gif)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Attachment {
    /// The file name as given, decoded; empty when none.
    pub name: String,
    /// `type/subtype`, lower case.
    pub content_type: String,
    pub size: usize,
    pub sniffed: Sniffed,
    /// Entry names of a ZIP archive, from its central directory (never
    /// decompressed), at most 1000.
    pub entries: Vec<String>,
    /// An OOXML document with a VBA project, or an OLE document that
    /// mentions one.
    pub macros: bool,
    /// Inline (`Content-Disposition: inline` or referenced by Content-ID).
    pub inline: bool,
}

/// Facts about the MIME structure.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Structure {
    pub parts: usize,
    pub depth: usize,
    pub text_parts: usize,
    pub html_parts: usize,
    pub image_parts: usize,
    /// The walk stopped at `maxMimeParts` or `maxMimeDepth`.
    pub over_limit: bool,
    /// What is wrong, by short name: `boundary`, `encoding`, `charset`,
    /// `empty-multipart`, `no-body`.
    pub problems: Vec<&'static str>,
    /// A multipart/alternative with HTML whose text alternative is empty.
    pub empty_alternative: bool,
}

/// The parsed message.
#[derive(Clone, Debug, Default)]
pub struct MessageView {
    /// Size of the message as received.
    pub size: usize,
    /// Only the first `maxMessageBytes` were analyzed.
    pub truncated: bool,
    /// At most 500 fields.
    pub fields: Vec<Field>,
    pub subject: String,
    pub from: Vec<Mailbox>,
    pub reply_to: Vec<Mailbox>,
    pub sender: Option<Mailbox>,
    pub to_count: usize,
    pub message_id: Option<String>,
    pub has_date: bool,
    /// Plain text parts, decoded, joined; bounded by `maxTextBytes`.
    pub text: String,
    /// What the HTML parts say, when there are any.
    pub html: Option<HtmlFacts>,
    /// Every link, from text and HTML, at most `maxUrls`.
    pub links: Vec<Link>,
    pub attachments: Vec<Attachment>,
    pub structure: Structure,
    /// SHA-256 of the Message-ID and the body (docs/spam-engine.md 8).
    pub digest: [u8; 32],
}

impl MessageView {
    /// The first field named `name` (lower case).
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|f| f.name == name)
            .map(|f| f.value.as_str())
    }

    pub fn has_field(&self, name: &str) -> bool {
        self.fields.iter().any(|f| f.name == name)
    }

    /// The single author, when From names exactly one.
    pub fn author(&self) -> Option<&Mailbox> {
        match self.from.as_slice() {
            [one] => Some(one),
            _ => None,
        }
    }

    /// Whether the message says it comes from a list or a bulk sender:
    /// List-Id, List-Unsubscribe, `Precedence: bulk|list`.
    pub fn is_bulk(&self) -> bool {
        self.has_field("list-id")
            || self.has_field("list-unsubscribe")
            || self
                .field("precedence")
                .is_some_and(|p| matches!(p.trim().to_ascii_lowercase().as_str(), "bulk" | "list"))
    }

    /// Whether a machine wrote it (`Auto-Submitted` other than `no`).
    pub fn is_automated(&self) -> bool {
        self.field("auto-submitted")
            .is_some_and(|v| !v.trim().eq_ignore_ascii_case("no"))
    }

    /// All text a reader sees: plain text, then the HTML's visible text.
    pub fn visible_text(&self) -> String {
        let mut out = self.text.clone();
        if let Some(html) = &self.html {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&html.visible_text);
        }
        out
    }

    /// The text the classifiers read: plain text when there is some,
    /// else the HTML's visible text. Not both: they usually say the same.
    pub fn body_text(&self) -> &str {
        if !self.text.trim().is_empty() {
            &self.text
        } else {
            self.html.as_ref().map_or("", |h| h.visible_text.as_str())
        }
    }

    /// Parses `raw` within `limits`. Never fails.
    pub fn parse(raw: &[u8], limits: &Limits) -> MessageView {
        let size = raw.len();
        let whole = raw;
        let truncated = size > limits.max_message_bytes;
        let raw = if truncated {
            &raw[..limits.max_message_bytes]
        } else {
            raw
        };
        let meta = rp_mime::parse(raw);
        let header_end = meta.body.offset_body as usize;
        let fields = header_fields(raw.get(..header_end).unwrap_or(raw));
        let mut view = MessageView {
            size,
            truncated,
            subject: meta.envelope.subject.clone().unwrap_or_default(),
            from: mailboxes(&meta.envelope.from),
            reply_to: mailboxes(&meta.envelope.reply_to),
            sender: mailboxes(&meta.envelope.sender).into_iter().next(),
            to_count: meta.envelope.to.len() + meta.envelope.cc.len(),
            message_id: meta
                .envelope
                .message_id
                .as_deref()
                .map(|id| id.trim().trim_matches(['<', '>']).to_owned()),
            has_date: fields.iter().any(|f| f.name == "date"),
            fields,
            ..MessageView::default()
        };
        let mut digest = Sha256::new();
        digest.update(view.message_id.as_deref().unwrap_or("").as_bytes());
        digest.update([0]);
        // The whole body, not the analysed start: fields added in front of
        // the message (our trace fields) must not change where it is cut,
        // or the same message would digest differently once stored.
        digest.update(whole.get(header_end..).unwrap_or_default());
        view.digest = digest.finalize().into();

        let mut walk = Walk {
            raw,
            limits,
            html: Vec::new(),
            html_bytes: 0,
            view: &mut view,
        };
        walk.node(&meta.body, 1);
        let html_parts = std::mem::take(&mut walk.html);
        if !html_parts.is_empty() {
            let mut facts = html::analyze_parts(
                html_parts.iter().map(String::as_str),
                limits.max_html_bytes,
                limits.max_urls,
            );
            html::text_links(&mut facts, limits.max_urls);
            view.html = Some(facts);
        }
        // Links: HTML first (they carry anchor text), then text.
        let mut links: Vec<Link> = view
            .html
            .as_ref()
            .map(|h| h.links.clone())
            .unwrap_or_default();
        let mut from_text = Vec::new();
        extract_from_text(&view.text, limits.max_urls, &mut from_text);
        for link in from_text {
            if links.len() >= limits.max_urls {
                break;
            }
            if !links
                .iter()
                .any(|l| l.host == link.host && l.path == link.path)
            {
                links.push(link);
            }
        }
        links.truncate(limits.max_urls);
        view.links = links;
        view
    }
}

struct Walk<'a, 'v> {
    raw: &'a [u8],
    limits: &'a Limits,
    html: Vec<String>,
    html_bytes: usize,
    view: &'v mut MessageView,
}

impl Walk<'_, '_> {
    fn node(&mut self, node: &BodyNode, depth: usize) {
        let s = &mut self.view.structure;
        if s.parts >= self.limits.max_mime_parts || depth > self.limits.max_mime_depth {
            s.over_limit = true;
            return;
        }
        s.parts += 1;
        s.depth = s.depth.max(depth);
        if node.is_multipart() {
            if node.children.is_empty() {
                note(s, "empty-multipart");
            }
            let boundary = node
                .params
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("boundary") && !v.is_empty());
            if !boundary {
                note(s, "boundary");
            }
            if node.media_subtype.eq_ignore_ascii_case("alternative") {
                self.alternative(node);
            }
            for child in &node.children {
                self.node(child, depth + 1);
            }
            return;
        }
        if node.is_message() {
            // An attached message: analyzed as an attachment, and its own
            // text counts too (forwarded phishing is still phishing).
            if let Some(nested) = &node.nested {
                let source = rp_mime::nested_source(self.raw, node);
                let mut inner = Walk {
                    raw: &source,
                    limits: self.limits,
                    html: Vec::new(),
                    html_bytes: self.html_bytes,
                    view: self.view,
                };
                inner.node(&nested.body, depth + 1);
                self.html_bytes = inner.html_bytes;
                let html = std::mem::take(&mut inner.html);
                self.html.extend(html);
            }
            return;
        }
        let name = rp_mime::part_name(node).unwrap_or("").to_owned();
        let disposition = node
            .disposition
            .as_ref()
            .map(|(d, _)| d.to_ascii_lowercase());
        let attached = disposition.as_deref() == Some("attachment") || !name.is_empty();
        let content_type = format!(
            "{}/{}",
            node.media_type.to_ascii_lowercase(),
            node.media_subtype.to_ascii_lowercase()
        );
        if node.offset_end < node.offset_body {
            note(&mut self.view.structure, "no-body");
        }
        if node.is_text() && !attached {
            let decoded = rp_mime::part_text(self.raw, node);
            if decoded.problem {
                note(&mut self.view.structure, "encoding");
            }
            if node.media_subtype.eq_ignore_ascii_case("html") {
                self.view.structure.html_parts += 1;
                let room = self.limits.max_html_bytes.saturating_sub(self.html_bytes);
                let text = crate::url::cut(&decoded.text, room).to_owned();
                self.html_bytes += text.len();
                if text.len() < decoded.text.len() {
                    self.view.truncated = true;
                }
                self.html.push(text);
            } else {
                self.view.structure.text_parts += 1;
                let room = self
                    .limits
                    .max_text_bytes
                    .saturating_sub(self.view.text.len());
                if decoded.text.len() > room {
                    self.view.truncated = true;
                }
                if !self.view.text.is_empty() && room > 0 {
                    self.view.text.push('\n');
                }
                self.view
                    .text
                    .push_str(crate::url::cut(&decoded.text, room));
            }
            return;
        }
        if node.media_type.eq_ignore_ascii_case("image") {
            self.view.structure.image_parts += 1;
        }
        if self.view.attachments.len() >= self.limits.max_attachments {
            self.view.structure.over_limit = true;
            return;
        }
        let bytes = rp_mime::part_bytes(self.raw, node);
        let sniffed = sniff(&bytes);
        let entries = if sniffed == Sniffed::Zip {
            zip_entries(&bytes, 1000)
        } else {
            Vec::new()
        };
        let macros = match sniffed {
            Sniffed::Zip => entries
                .iter()
                .any(|e| e.to_ascii_lowercase().ends_with("vbaproject.bin")),
            Sniffed::Ole => {
                contains(&bytes[..bytes.len().min(4 << 20)], b"_VBA_PROJECT")
                    || contains(&bytes[..bytes.len().min(4 << 20)], b"V\0B\0A\0")
            }
            _ => false,
        };
        self.view.attachments.push(Attachment {
            name,
            content_type,
            size: bytes.len(),
            sniffed,
            entries,
            macros,
            inline: disposition.as_deref() == Some("inline") || node.content_id.is_some(),
        });
    }

    /// A text alternative that is empty while an HTML one is not.
    fn alternative(&mut self, node: &BodyNode) {
        let text = node
            .children
            .iter()
            .find(|c| c.is_text() && c.media_subtype.eq_ignore_ascii_case("plain"));
        let html = node
            .children
            .iter()
            .any(|c| c.is_text() && c.media_subtype.eq_ignore_ascii_case("html"));
        if let Some(text) = text
            && html
            && rp_mime::part_text(self.raw, text).text.trim().is_empty()
        {
            self.view.structure.empty_alternative = true;
        }
    }
}

fn note(structure: &mut Structure, problem: &'static str) {
    if !structure.problems.contains(&problem) {
        structure.problems.push(problem);
    }
}

fn mailboxes(list: &[rp_mime::Addr]) -> Vec<Mailbox> {
    list.iter()
        .take(100)
        .map(|a| Mailbox {
            name: a
                .name
                .as_deref()
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .map(str::to_owned),
            address: a.address.as_deref().map(|a| a.trim().to_ascii_lowercase()),
        })
        .collect()
}

/// The header block's fields, unfolded; values read as UTF-8 (lossy).
pub fn header_fields(block: &[u8]) -> Vec<Field> {
    let mut fields: Vec<Field> = Vec::new();
    for line in block.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            if let Some(last) = fields.last_mut()
                && last.value.len() < 16 * 1024
            {
                last.value.push(' ');
                last.value.push_str(String::from_utf8_lossy(line).trim());
            }
            continue;
        }
        if fields.len() >= 500 {
            break;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = String::from_utf8_lossy(&line[..colon])
                .trim()
                .to_ascii_lowercase();
            let value = String::from_utf8_lossy(&line[colon + 1..])
                .trim()
                .to_owned();
            fields.push(Field { name, value });
        }
    }
    fields
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// What the first bytes say a file is.
pub fn sniff(bytes: &[u8]) -> Sniffed {
    let starts = |magic: &[u8]| bytes.starts_with(magic);
    if starts(b"MZ") {
        Sniffed::WindowsExe
    } else if starts(b"\x7fELF") {
        Sniffed::Elf
    } else if starts(&[0xcf, 0xfa, 0xed, 0xfe])
        || starts(&[0xfe, 0xed, 0xfa, 0xce])
        || starts(&[0xca, 0xfe, 0xba, 0xbe])
    {
        Sniffed::MachO
    } else if starts(b"PK\x03\x04") || starts(b"PK\x05\x06") {
        Sniffed::Zip
    } else if starts(b"Rar!") {
        Sniffed::Rar
    } else if starts(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) {
        Sniffed::SevenZip
    } else if starts(&[0x1f, 0x8b]) {
        Sniffed::Gzip
    } else if starts(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) {
        Sniffed::Ole
    } else if starts(b"%PDF") {
        Sniffed::Pdf
    } else if starts(b"\x89PNG") {
        Sniffed::Png
    } else if starts(&[0xff, 0xd8, 0xff]) {
        Sniffed::Jpeg
    } else if starts(b"GIF8") {
        Sniffed::Gif
    } else if starts(&[0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]) {
        Sniffed::Shortcut
    } else if bytes.len() > 0x8006 && &bytes[0x8001..0x8006] == b"CD001" {
        Sniffed::Iso
    } else {
        let head = &bytes[..bytes.len().min(512)];
        let lower = String::from_utf8_lossy(head).to_ascii_lowercase();
        let trimmed = lower.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
        if trimmed.starts_with("<!doctype html")
            || trimmed.starts_with("<html")
            || trimmed.contains("<script")
        {
            Sniffed::Html
        } else if !head.is_empty() && std::str::from_utf8(head).is_ok() {
            Sniffed::Text
        } else {
            Sniffed::Unknown
        }
    }
}

/// The entry names of a ZIP archive, read from its central directory,
/// without decompressing anything. At most `max`.
pub fn zip_entries(bytes: &[u8], max: usize) -> Vec<String> {
    // The end-of-central-directory record is in the last 64 KiB + 22 bytes.
    let tail_start = bytes.len().saturating_sub(65_557);
    let Some(eocd) = bytes[tail_start..]
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .map(|at| tail_start + at)
    else {
        return Vec::new();
    };
    let u16_at = |at: usize| {
        bytes
            .get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
    };
    let u32_at = |at: usize| {
        bytes
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    let (Some(count), Some(mut at)) = (u16_at(eocd + 10), u32_at(eocd + 16)) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for _ in 0..count.min(max) {
        if bytes.get(at..at + 4) != Some(b"PK\x01\x02") {
            break;
        }
        let (Some(name_len), Some(extra_len), Some(comment_len)) =
            (u16_at(at + 28), u16_at(at + 30), u16_at(at + 32))
        else {
            break;
        };
        let Some(name) = bytes.get(at + 46..at + 46 + name_len) else {
            break;
        };
        names.push(String::from_utf8_lossy(name).into_owned());
        at += 46 + name_len + extra_len + comment_len;
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn view(raw: &str) -> MessageView {
        MessageView::parse(raw.replace('\n', "\r\n").as_bytes(), &Limits::default())
    }

    #[test]
    fn a_plain_message_is_read() {
        let v = view(
            "From: \"Ana\" <Ana@Example.COM>\nReply-To: x@other.example\nTo: b@example.org\n\
             Subject: =?utf-8?q?Hola_se=C3=B1or?=\nMessage-ID: <abc@example.com>\nDate: Mon, 1 Jan 2024 00:00:00 +0000\n\
             List-Id: <list.example.com>\n\nHello https://example.com/x there\n",
        );
        assert_eq!(v.subject, "Hola señor");
        assert_eq!(v.from[0].name.as_deref(), Some("Ana"));
        assert_eq!(v.from[0].address.as_deref(), Some("ana@example.com"));
        assert_eq!(v.author().unwrap().domain(), Some("example.com"));
        assert_eq!(v.reply_to[0].domain(), Some("other.example"));
        assert_eq!(v.message_id.as_deref(), Some("abc@example.com"));
        assert!(v.has_date && v.is_bulk() && !v.is_automated());
        assert!(v.text.contains("Hello"));
        assert_eq!(v.links.len(), 1);
        assert_eq!(v.links[0].host, "example.com");
        assert!(v.html.is_none());
        assert_eq!(v.structure.text_parts, 1);
    }

    #[test]
    fn html_alternatives_and_attachments_are_read() {
        let zip = {
            // A minimal archive with one entry, "invoice.pdf.exe".
            let name = b"invoice.pdf.exe";
            let mut z = Vec::new();
            z.extend_from_slice(b"PK\x03\x04");
            z.extend_from_slice(&[0; 26]);
            z.extend_from_slice(name);
            let cd = z.len();
            z.extend_from_slice(b"PK\x01\x02");
            z.extend_from_slice(&[0; 24]);
            z.extend_from_slice(&(name.len() as u16).to_le_bytes());
            z.extend_from_slice(&[0; 16]);
            z.extend_from_slice(name);
            let cd_size = z.len() - cd;
            z.extend_from_slice(b"PK\x05\x06");
            z.extend_from_slice(&[0; 4]);
            z.extend_from_slice(&1u16.to_le_bytes());
            z.extend_from_slice(&1u16.to_le_bytes());
            z.extend_from_slice(&(cd_size as u32).to_le_bytes());
            z.extend_from_slice(&(cd as u32).to_le_bytes());
            z.extend_from_slice(&[0; 2]);
            z
        };
        let encoded = base64::engine::general_purpose::STANDARD.encode(&zip);
        let raw = format!(
            "From: a@example.com\nSubject: s\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b1\n\n\
             --b1\nContent-Type: multipart/alternative; boundary=b2\n\n\
             --b2\nContent-Type: text/plain\n\n \n\
             --b2\nContent-Type: text/html\n\n<p>Pay <a href=\"https://evil.example/\">www.bank.example</a></p>\n\
             --b2--\n\
             --b1\nContent-Type: application/pdf; name=\"invoice.pdf\"\nContent-Transfer-Encoding: base64\n\
             Content-Disposition: attachment; filename=\"invoice.pdf\"\n\n{encoded}\n--b1--\n"
        );
        let v = view(&raw);
        assert!(v.structure.empty_alternative);
        assert_eq!(v.structure.html_parts, 1);
        let html = v.html.as_ref().unwrap();
        assert!(html.visible_text.contains("Pay"));
        assert_eq!(v.links[0].host, "evil.example");
        assert_eq!(v.links[0].text.as_deref(), Some("www.bank.example"));
        assert_eq!(v.attachments.len(), 1);
        let a = &v.attachments[0];
        assert_eq!(a.name, "invoice.pdf");
        assert_eq!(a.sniffed, Sniffed::Zip);
        assert_eq!(a.entries, ["invoice.pdf.exe"]);
        assert_eq!(a.content_type, "application/pdf");
    }

    #[test]
    fn limits_bound_the_work() {
        let limits = Limits {
            max_message_bytes: 16 * 1024,
            max_urls: 3,
            ..Limits::default()
        };
        let body = "http://a.example/x ".repeat(5000);
        let raw = format!("Subject: big\r\n\r\n{body}");
        let v = MessageView::parse(raw.as_bytes(), &limits);
        assert!(v.truncated);
        assert_eq!(v.size, raw.len());
        assert!(v.links.len() <= 3);
        // Deep nesting stops at the depth limit.
        let mut deep = String::from("Content-Type: multipart/mixed; boundary=b0\r\n\r\n");
        for i in 1..40 {
            deep.push_str(&format!(
                "--b{}\r\nContent-Type: multipart/mixed; boundary=b{i}\r\n\r\n",
                i - 1
            ));
        }
        let v = MessageView::parse(deep.as_bytes(), &Limits::default());
        assert!(v.structure.depth <= Limits::default().max_mime_depth);
    }

    #[test]
    fn garbage_never_fails() {
        for raw in [
            &b""[..],
            b"\0\0\0",
            b"Subject",
            b"\xff\xfe\r\n\r\n\xff",
            b"Content-Type: multipart/mixed\r\n\r\n--",
        ] {
            let _ = MessageView::parse(raw, &Limits::default());
        }
    }

    #[test]
    fn sniffing_tells_kinds_apart() {
        assert_eq!(sniff(b"MZ\x90\0"), Sniffed::WindowsExe);
        assert_eq!(sniff(b"%PDF-1.7"), Sniffed::Pdf);
        assert_eq!(sniff(b"  <!DOCTYPE html><html>"), Sniffed::Html);
        assert_eq!(sniff(b"hello"), Sniffed::Text);
        assert_eq!(
            sniff(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0]),
            Sniffed::Ole
        );
        assert!(zip_entries(b"PK\x05\x06garbage", 10).is_empty());
    }
}
