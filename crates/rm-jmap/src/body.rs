//! `textBody`, `htmlBody` and `attachments` (RFC 8621 §4.1.4), and the
//! `EmailBodyPart` objects that describe them.

use crate::ids;
use rm_core::EmailId;
use rm_mail::{BodyNode, MessageMeta};
use serde_json::{Map, Value, json};

pub(crate) const BODY_PROPERTIES: &[&str] = &[
    "partId",
    "blobId",
    "size",
    "name",
    "type",
    "charset",
    "disposition",
    "cid",
    "language",
    "location",
];

/// A leaf body part and its IMAP section path.
#[derive(Clone, Debug)]
pub(crate) struct Part<'a> {
    pub path: Vec<u32>,
    pub node: &'a BodyNode,
}

impl Part<'_> {
    pub fn media(&self) -> String {
        format!("{}/{}", self.node.media_type, self.node.media_subtype)
    }

    pub fn is_text(&self) -> bool {
        self.node.is_text()
    }

    fn disposition(&self) -> Option<&str> {
        self.node
            .disposition
            .as_ref()
            .map(|(kind, _)| kind.as_str())
    }

    fn cid(&self) -> Option<&str> {
        self.node
            .content_id
            .as_deref()
            .map(|cid| cid.trim().trim_start_matches('<').trim_end_matches('>'))
            .filter(|cid| !cid.is_empty())
    }

    /// Whether the part is something the user would call an attachment. An
    /// inline part with a Content-ID is an image that the HTML shows, so it
    /// does not count.
    pub fn is_real_attachment(&self) -> bool {
        self.disposition() == Some("attachment") || self.cid().is_none()
    }
}

#[derive(Debug, Default)]
pub(crate) struct Structure<'a> {
    pub text: Vec<Part<'a>>,
    pub html: Vec<Part<'a>>,
    pub attachments: Vec<Part<'a>>,
}

impl<'a> Structure<'a> {
    pub fn of(meta: &'a MessageMeta) -> Self {
        let mut structure = Structure::default();
        // A single-part message is section 1; a multipart root has none.
        let root = if meta.body.is_multipart() {
            vec![]
        } else {
            vec![1]
        };
        walk(
            vec![Part {
                path: root,
                node: &meta.body,
            }],
            "mixed",
            false,
            Some(&mut structure.html),
            Some(&mut structure.text),
            &mut structure.attachments,
        );
        structure
    }

    pub fn has_attachment(&self) -> bool {
        self.attachments.iter().any(Part::is_real_attachment)
    }
}

fn is_inline_media(node: &BodyNode) -> bool {
    matches!(node.media_type.as_str(), "image" | "audio" | "video")
}

fn children<'a>(part: &Part<'a>) -> Vec<Part<'a>> {
    part.node
        .children
        .iter()
        .enumerate()
        .map(|(i, node)| {
            let mut path = part.path.clone();
            path.push(i as u32 + 1);
            Part { path, node }
        })
        .collect()
}

/// The `parseStructure` algorithm of RFC 8621 §4.1.4. A list set to `None`
/// stops receiving parts for the rest of this multipart, which is how an
/// alternative keeps its plain and HTML versions apart.
fn walk<'a>(
    parts: Vec<Part<'a>>,
    multipart: &str,
    in_alternative: bool,
    mut html: Option<&mut Vec<Part<'a>>>,
    mut text: Option<&mut Vec<Part<'a>>>,
    attachments: &mut Vec<Part<'a>>,
) {
    let text_len = text.as_ref().map(|list| list.len());
    let html_len = html.as_ref().map(|list| list.len());

    for (i, part) in parts.into_iter().enumerate() {
        let media = part.media();
        let inline_media = is_inline_media(part.node);
        let is_inline = part.disposition() != Some("attachment")
            && (media == "text/plain" || media == "text/html" || inline_media)
            && (i == 0
                || (multipart != "related"
                    && (inline_media || rm_mime::part_name(part.node).is_none())));

        if part.node.is_multipart() {
            let sub = part.node.media_subtype.clone();
            walk(
                children(&part),
                &sub,
                in_alternative || sub == "alternative",
                html.as_deref_mut(),
                text.as_deref_mut(),
                attachments,
            );
        } else if is_inline {
            if multipart == "alternative" {
                let list = match media.as_str() {
                    "text/plain" => text.as_deref_mut(),
                    "text/html" => html.as_deref_mut(),
                    _ => Some(&mut *attachments),
                };
                if let Some(list) = list {
                    list.push(part);
                }
                continue;
            } else if in_alternative {
                if media == "text/plain" {
                    html = None;
                }
                if media == "text/html" {
                    text = None;
                }
            }
            if let Some(list) = text.as_deref_mut() {
                list.push(part.clone());
            }
            if let Some(list) = html.as_deref_mut() {
                list.push(part.clone());
            }
            if (text.is_none() || html.is_none()) && inline_media {
                attachments.push(part);
            }
        } else {
            attachments.push(part);
        }
    }

    if multipart == "alternative"
        && let (Some(text), Some(html)) = (text, html)
    {
        // Only an HTML version was found: plain-text readers get it too.
        if text_len == Some(text.len()) && html_len != Some(html.len()) {
            text.extend(html[html_len.unwrap_or(0)..].iter().cloned());
        }
        // Only a plain version was found: HTML readers get it too.
        if html_len == Some(html.len()) && text_len != Some(text.len()) {
            html.extend(text[text_len.unwrap_or(0)..].iter().cloned());
        }
    }
}

/// An `EmailBodyPart` with the requested properties.
pub(crate) fn part_object(email: EmailId, part: &Part<'_>, raw: &[u8], wanted: &[String]) -> Value {
    let node = part.node;
    let charset = rm_mime::charset(node)
        .map(str::to_owned)
        .or_else(|| part.is_text().then(|| "us-ascii".to_owned()));
    let mut object = Map::new();
    for property in wanted {
        let value = match property.as_str() {
            "partId" => json!(ids::part_id(&part.path)),
            "blobId" => json!(ids::part_blob(email, &part.path)),
            "size" => json!(rm_mime::decoded_size(raw, node)),
            "name" => json!(rm_mime::part_name(node)),
            "type" => json!(part.media()),
            "charset" => json!(charset),
            "disposition" => json!(part.disposition()),
            "cid" => json!(part.cid()),
            "language" => {
                if node.language.is_empty() {
                    Value::Null
                } else {
                    json!(node.language)
                }
            }
            "location" => json!(node.location),
            _ => continue,
        };
        object.insert(property.clone(), value);
    }
    Value::Object(object)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(parts: &[Part<'_>]) -> Vec<String> {
        parts.iter().map(|p| ids::part_id(&p.path)).collect()
    }

    #[test]
    fn single_part_is_both_bodies() {
        let meta = rm_mime::parse(b"Subject: x\r\n\r\nhola\r\n");
        let s = Structure::of(&meta);
        assert_eq!(paths(&s.text), ["1"]);
        assert_eq!(paths(&s.html), ["1"]);
        assert!(s.attachments.is_empty());
    }

    #[test]
    fn alternative_inside_mixed_with_attachment() {
        let raw = b"Content-Type: multipart/mixed; boundary=m\r\n\r\n\
            --m\r\nContent-Type: multipart/alternative; boundary=a\r\n\r\n\
            --a\r\nContent-Type: text/plain\r\n\r\nplain\r\n\
            --a\r\nContent-Type: text/html\r\n\r\n<p>html</p>\r\n\
            --a--\r\n\
            --m\r\nContent-Type: application/pdf; name=a.pdf\r\n\r\nx\r\n\
            --m--\r\n";
        let meta = rm_mime::parse(raw);
        let s = Structure::of(&meta);
        assert_eq!(paths(&s.text), ["1.1"]);
        assert_eq!(paths(&s.html), ["1.2"]);
        assert_eq!(paths(&s.attachments), ["2"]);
        assert!(s.has_attachment());
    }

    #[test]
    fn html_only_alternative_serves_text_readers_too() {
        let raw = b"Content-Type: multipart/alternative; boundary=a\r\n\r\n\
            --a\r\nContent-Type: text/html\r\n\r\n<p>html</p>\r\n\
            --a--\r\n";
        let meta = rm_mime::parse(raw);
        let s = Structure::of(&meta);
        assert_eq!(paths(&s.text), ["1"]);
        assert_eq!(paths(&s.html), ["1"]);
    }

    #[test]
    fn related_images_are_attachments_but_not_real_ones() {
        let raw = b"Content-Type: multipart/related; boundary=r\r\n\r\n\
            --r\r\nContent-Type: text/html\r\n\r\n<img src=cid:i1>\r\n\
            --r\r\nContent-Type: image/png\r\nContent-ID: <i1>\r\n\
            Content-Disposition: inline\r\n\r\nx\r\n\
            --r--\r\n";
        let meta = rm_mime::parse(raw);
        let s = Structure::of(&meta);
        assert_eq!(paths(&s.html), ["1"]);
        assert_eq!(paths(&s.attachments), ["2"]);
        assert!(!s.has_attachment());
    }
}
