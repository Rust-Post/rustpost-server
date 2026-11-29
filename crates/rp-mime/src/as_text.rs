//! The RFC 8621 §4.1.2.2 Text form of a header field, for JMAP's
//! `header:<name>:asText` properties.

use crate::header_values;
use mail_parser::MessageParser;

/// The last top-level `name` field (case-insensitive) as text: unfolded,
/// RFC 2047 encoded words decoded, surrounding white space trimmed.
/// `None` when the message has no such field.
pub fn header_as_text(raw: &[u8], name: &str) -> Option<String> {
    let value = header_values(raw, name).pop()?;
    // mail-parser decodes encoded words in unstructured fields; Subject is
    // one, so the value is parsed as if it were a subject.
    let synthetic = format!("Subject: {value}\r\n\r\n");
    let decoded = MessageParser::new()
        .parse(synthetic.as_bytes())
        .and_then(|message| message.subject().map(str::to_owned))
        .unwrap_or(value);
    Some(decoded.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_instance_unfolded_and_decoded() {
        let raw = b"List-Id: first <a.example.org>\r\n\
            Subject: x\r\n\
            list-id: =?utf-8?Q?Bolet=C3=ADn?=\r\n <news.example.org>\r\n\
            \r\n\
            List-Id: in the body <b.example.org>\r\n";
        assert_eq!(
            header_as_text(raw, "List-Id").as_deref(),
            Some("Boletín <news.example.org>")
        );
        assert_eq!(header_as_text(raw, "X-Missing"), None);
        assert_eq!(
            header_as_text(b"List-Id:   \r\n\r\n", "list-id").as_deref(),
            Some("")
        );
    }
}
