//! `textBody`, `htmlBody` and `attachments` (RFC 8621 §4.1.4), and the
//! `EmailBodyPart` objects that describe them.

use crate::ids;
use rp_core::EmailId;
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

pub(crate) use rp_mime::{Part, Structure};

/// An `EmailBodyPart` with the requested properties.
pub(crate) fn part_object(email: EmailId, part: &Part<'_>, raw: &[u8], wanted: &[String]) -> Value {
    let node = part.node;
    let charset = rp_mime::charset(node)
        .map(str::to_owned)
        .or_else(|| part.is_text().then(|| "us-ascii".to_owned()));
    let mut object = Map::new();
    for property in wanted {
        let value = match property.as_str() {
            "partId" => json!(ids::part_id(&part.path)),
            "blobId" => json!(ids::part_blob(email, &part.path)),
            "size" => json!(rp_mime::decoded_size(raw, node)),
            "name" => json!(rp_mime::part_name(node)),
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
