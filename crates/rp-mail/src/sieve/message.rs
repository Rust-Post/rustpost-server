//! What the interpreter may ask about a message and the account's
//! mailboxes, answered from `rp-mime` and the mailbox list.

use rp_mime::{BodyNode, MessageMeta};
use rp_sieve::{Address, BodyTransform};
use rp_store::Mailbox;
use std::sync::OnceLock;

/// A message as filters see it. Parsing is lazy: the structure is only
/// worked out if a test needs it.
pub(crate) struct MessageView<'a> {
    raw: &'a [u8],
    meta: OnceLock<MessageMeta>,
}

impl<'a> MessageView<'a> {
    pub fn new(raw: &'a [u8]) -> Self {
        Self {
            raw,
            meta: OnceLock::new(),
        }
    }

    pub fn with_meta(raw: &'a [u8], meta: MessageMeta) -> Self {
        let cell = OnceLock::new();
        let _ = cell.set(meta);
        Self { raw, meta: cell }
    }

    fn meta(&self) -> &MessageMeta {
        self.meta.get_or_init(|| rp_mime::parse(self.raw))
    }
}

fn split_address(address: &str) -> (String, String) {
    match address.rsplit_once('@') {
        Some((local, domain)) => (local.to_owned(), domain.to_owned()),
        None => (address.to_owned(), String::new()),
    }
}

fn cut(text: String, cap: usize) -> String {
    if text.len() <= cap {
        return text;
    }
    let mut end = cap;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

fn matches_type(node: &BodyNode, types: &[String]) -> bool {
    // RFC 5173 §5.2: "" is every part; "type" and "type/subtype".
    types.iter().any(|wanted| {
        let wanted = wanted.to_ascii_lowercase();
        match wanted.split_once('/') {
            _ if wanted.is_empty() => true,
            Some((kind, sub)) => node.media_type == kind && node.media_subtype == sub,
            None => node.media_type == wanted,
        }
    })
}

/// Calls `visit` with each leaf part in order, inside attached messages
/// too, and the bytes its offsets count in: those of a message inside a
/// base64 or quoted-printable part are the part's decoded body, which the
/// parser read it from (`rp_mime::nested_source`).
fn each_leaf(raw: &[u8], node: &BodyNode, visit: &mut dyn FnMut(&[u8], &BodyNode)) {
    if node.is_multipart() {
        for child in &node.children {
            each_leaf(raw, child, visit);
        }
    } else {
        visit(raw, node);
        if let Some(nested) = &node.nested {
            each_leaf(&rp_mime::nested_source(raw, node), &nested.body, visit);
        }
    }
}

impl rp_sieve::Message for MessageView<'_> {
    fn header(&self, name: &str) -> Vec<String> {
        rp_mime::decoded_header_values(self.raw, name)
    }

    fn addresses(&self, name: &str) -> Vec<Address> {
        rp_mime::header_addresses(self.raw, name)
            .into_iter()
            .filter_map(|addr| {
                let (local, domain) = split_address(&addr.address?);
                Some(Address {
                    local,
                    domain,
                    display: addr.name,
                })
            })
            .collect()
    }

    fn size(&self) -> u64 {
        self.raw.len() as u64
    }

    fn body(&self, transform: BodyTransform, types: &[String], cap: usize) -> Vec<String> {
        let meta = self.meta();
        match transform {
            BodyTransform::Raw => {
                let start = (meta.body.offset_body as usize).min(self.raw.len());
                let end = self.raw.len().min(start.saturating_add(cap));
                vec![String::from_utf8_lossy(&self.raw[start..end]).into_owned()]
            }
            BodyTransform::Content => {
                let mut parts = Vec::new();
                each_leaf(self.raw, &meta.body, &mut |raw, node| {
                    if !matches_type(node, types) {
                        return;
                    }
                    parts.push(if node.is_text() {
                        cut(rp_mime::part_text(raw, node).text, cap)
                    } else {
                        let bytes = rp_mime::part_bytes(raw, node);
                        let bytes = &bytes[..bytes.len().min(cap)];
                        String::from_utf8_lossy(bytes).into_owned()
                    });
                });
                parts
            }
            BodyTransform::Text => {
                // RFC 5173 §5.3: the text the user reads; HTML as text.
                let structure = rp_mime::Structure::of(meta);
                let mut out = Vec::new();
                for part in &structure.text {
                    let text = rp_mime::part_text(self.raw, part.node).text;
                    let text = if part.node.media_subtype == "html" {
                        rp_mime::html_to_text(&text)
                    } else {
                        text
                    };
                    out.push(cut(text, cap));
                }
                out
            }
        }
    }

    fn has_attachment(&self) -> bool {
        rp_mime::has_attachment(self.meta())
    }
}

/// The special-use attributes of RFC 8579 and the roles they stand for.
pub(crate) fn role_of_attribute(attribute: &str) -> Option<&'static str> {
    const ROLES: [(&str, &str); 5] = [
        ("\\archive", "archive"),
        ("\\drafts", "drafts"),
        ("\\junk", "junk"),
        ("\\sent", "sent"),
        ("\\trash", "trash"),
    ];
    let attribute = attribute.to_ascii_lowercase();
    ROLES
        .iter()
        .find(|(name, _)| *name == attribute)
        .map(|(_, role)| *role)
}

/// The JMAP mailbox id (`M12`) as a number.
pub(crate) fn parse_mailbox_id(id: &str) -> Option<i64> {
    let digits = id.strip_prefix('M')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Finds a mailbox by full path; `INBOX` in any case is the INBOX.
pub(crate) fn by_path<'m>(mailboxes: &'m [Mailbox], path: &str) -> Option<&'m Mailbox> {
    if path.eq_ignore_ascii_case("INBOX") {
        return mailboxes
            .iter()
            .find(|m| m.role.as_deref() == Some("inbox"));
    }
    mailboxes.iter().find(|m| m.name == path)
}

pub(crate) fn by_role<'m>(mailboxes: &'m [Mailbox], role: &str) -> Option<&'m Mailbox> {
    mailboxes.iter().find(|m| m.role.as_deref() == Some(role))
}

/// The account's mailboxes as filters see them.
pub(crate) struct MailboxView<'a>(pub &'a [Mailbox]);

impl rp_sieve::Mailboxes for MailboxView<'_> {
    fn exists(&self, path: &str) -> bool {
        by_path(self.0, path).is_some()
    }

    fn id_exists(&self, id: &str) -> bool {
        parse_mailbox_id(id).is_some_and(|id| self.0.iter().any(|m| m.id == id))
    }

    fn special_use_exists(&self, mailbox: Option<&str>, attributes: &[String]) -> bool {
        let roles: Option<Vec<&str>> = attributes.iter().map(|a| role_of_attribute(a)).collect();
        let Some(roles) = roles else { return false };
        match mailbox {
            // RFC 8579 §4: that mailbox has every attribute.
            Some(path) => by_path(self.0, path)
                .is_some_and(|m| roles.iter().all(|role| m.role.as_deref() == Some(*role))),
            // Some mailbox has each attribute.
            None => roles.iter().all(|role| by_role(self.0, role).is_some()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rp_sieve::{Mailboxes, Message};

    const MAIL: &[u8] = b"From: Ana <ana@example.org>\r\n\
        Subject: =?utf-8?q?Caf=C3=A9?=\r\n\
        Content-Type: multipart/mixed; boundary=m\r\n\
        \r\n\
        --m\r\n\
        Content-Type: text/html; charset=utf-8\r\n\
        \r\n\
        <p>Hola <b>mundo</b></p>\r\n\
        --m\r\n\
        Content-Type: application/pdf; name=a.pdf\r\n\
        Content-Disposition: attachment; filename=a.pdf\r\n\
        \r\n\
        PDF\r\n\
        --m--\r\n";

    #[test]
    fn the_message_answers_from_rp_mime() {
        let view = MessageView::new(MAIL);
        assert_eq!(view.header("SUBJECT"), ["Caf\u{e9}"]);
        let from = view.addresses("from");
        assert_eq!(
            (from[0].local.as_str(), from[0].domain.as_str()),
            ("ana", "example.org")
        );
        assert_eq!(from[0].display.as_deref(), Some("Ana"));
        assert!(view.has_attachment());
        assert_eq!(view.size(), MAIL.len() as u64);
        let text = view.body(BodyTransform::Text, &[], 1 << 20);
        assert!(text[0].contains("Hola mundo"), "{text:?}");
        let pdf = view.body(BodyTransform::Content, &["application".into()], 1 << 20);
        assert_eq!(pdf, ["PDF"]);
        let raw = view.body(BodyTransform::Raw, &[], 4);
        assert_eq!(raw, ["--m\r"]);
    }

    #[test]
    fn content_reads_an_encoded_attached_message() {
        // RFC 6532 3.5 lets a 7-bit hop encode a message/global part; the
        // parser reads the message inside from the decoded body.
        use base64::Engine;
        let inner = "Subject: s\r\nContent-Type: text/plain\r\n\r\nFeliz cumple\r\n";
        let raw = format!(
            "Content-Type: multipart/mixed; boundary=m\r\n\
             \r\n\
             --m\r\n\
             Content-Type: text/plain\r\n\
             \r\n\
             outer\r\n\
             --m\r\n\
             Content-Type: message/global\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             {}\r\n\
             --m--\r\n",
            base64::engine::general_purpose::STANDARD.encode(inner)
        );
        let view = MessageView::new(raw.as_bytes());
        let text = view.body(BodyTransform::Content, &["text".into()], 1 << 20);
        assert_eq!(text, ["outer", "Feliz cumple\r\n"]);
    }

    #[test]
    fn mailboxes_by_path_id_and_role() {
        let mailbox = |id, name: &str, role: Option<&str>| Mailbox {
            id,
            parent_id: None,
            name: name.into(),
            role: role.map(str::to_owned),
            uidvalidity: 1,
            uid_next: 1,
            highest_modseq: 1,
            total: 0,
            unseen: 0,
            subscribed: true,
        };
        let list = [
            mailbox(1, "INBOX", Some("inbox")),
            mailbox(2, "Trash", Some("trash")),
            mailbox(3, "Work/Clients", None),
        ];
        let view = MailboxView(&list);
        assert!(view.exists("inbox") && view.exists("Work/Clients") && !view.exists("work"));
        assert!(view.id_exists("M3") && !view.id_exists("M4") && !view.id_exists("3"));
        assert!(view.special_use_exists(None, &["\\Trash".into()]));
        assert!(view.special_use_exists(Some("Trash"), &["\\trash".into()]));
        assert!(!view.special_use_exists(None, &["\\Sent".into()]));
        assert!(!view.special_use_exists(None, &["\\Bogus".into()]));
    }
}
