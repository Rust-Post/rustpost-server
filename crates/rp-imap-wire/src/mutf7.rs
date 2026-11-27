//! Modified UTF-7 for mailbox names (RFC 3501 §5.1.3).
//!
//! IMAP4rev1 clients send and expect non-ASCII mailbox names in this form,
//! while the store and JMAP use plain Unicode. Printable ASCII stands for
//! itself, `&` is `&-`, and anything else is UTF-16 in base64 (with `,` for
//! `/`) between `&` and `-`.

use base64::Engine;
use base64::alphabet::IMAP_MUTF7;
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD};

const ENGINE: GeneralPurpose =
    GeneralPurpose::new(&IMAP_MUTF7, NO_PAD.with_decode_allow_trailing_bits(true));

fn is_direct(c: char) -> bool {
    (' '..='~').contains(&c) && c != '&'
}

fn flush(out: &mut String, pending: &mut Vec<u16>) {
    if pending.is_empty() {
        return;
    }
    let bytes: Vec<u8> = pending.iter().flat_map(|unit| unit.to_be_bytes()).collect();
    out.push('&');
    out.push_str(&ENGINE.encode(bytes));
    out.push('-');
    pending.clear();
}

pub fn encode(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut pending = Vec::new();
    for c in name.chars() {
        if is_direct(c) {
            flush(&mut out, &mut pending);
            out.push(c);
        } else if c == '&' {
            flush(&mut out, &mut pending);
            out.push_str("&-");
        } else {
            let mut units = [0u16; 2];
            pending.extend_from_slice(c.encode_utf16(&mut units));
        }
    }
    flush(&mut out, &mut pending);
    out
}

/// Decodes a name from a client. Text that is not valid modified UTF-7
/// comes back unchanged: some clients send raw UTF-8, and a name the client
/// can type back is better than a refusal.
pub fn decode(name: &str) -> String {
    strict_decode(name).unwrap_or_else(|| name.to_owned())
}

fn strict_decode(name: &str) -> Option<String> {
    let mut out = String::with_capacity(name.len());
    let mut rest = name;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let end = after.find('-')?;
        let encoded = &after[..end];
        if encoded.is_empty() {
            out.push('&');
        } else {
            let bytes = ENGINE.decode(encoded).ok()?;
            let (pairs, odd) = bytes.as_chunks::<2>();
            if !odd.is_empty() {
                return None;
            }
            let units = pairs.iter().map(|pair| u16::from_be_bytes(*pair));
            for c in char::decode_utf16(units) {
                out.push(c.ok()?);
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_names_round_trip() {
        // The example from RFC 3501 §5.1.3.
        let name = "~peter/mail/台北/日本語";
        assert_eq!(encode(name), "~peter/mail/&U,BTFw-/&ZeVnLIqe-");
        assert_eq!(decode("~peter/mail/&U,BTFw-/&ZeVnLIqe-"), name);
        assert_eq!(encode("Año & más"), "A&APE-o &- m&AOE-s");
        assert_eq!(decode("A&APE-o &- m&AOE-s"), "Año & más");
        assert_eq!(encode("😀"), "&2D3eAA-");
        assert_eq!(decode("&2D3eAA-"), "😀");
        assert_eq!(encode("INBOX"), "INBOX");
    }

    #[test]
    fn invalid_input_is_kept_as_sent() {
        assert_eq!(decode("A&B"), "A&B");
        assert_eq!(decode("Año"), "Año");
        assert_eq!(decode("&2D0-"), "&2D0-");
    }
}
