//! Autocrypt Level 1 (docs/crypto.md 4.6): reading the header of an
//! incoming message and the peer-state update, both pure.

use crate::types::{AutocryptState, PreferEncrypt};
use base64::Engine;
use rp_mime::MessageMeta;

/// Larger header values are ignored (docs/crypto.md 2.4).
pub const MAX_HEADER: usize = 32 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// Lowercase.
    pub addr: String,
    pub prefer_encrypt: PreferEncrypt,
    /// The binary key.
    pub keydata: Vec<u8>,
}

/// One field value, if it is valid (Level 1 §2.1): `addr` and `keydata`
/// present, `keydata` base64, no unknown critical attribute (one not
/// starting with `_`).
pub fn parse_value(value: &str) -> Option<Header> {
    if value.len() > MAX_HEADER {
        return None;
    }
    let (mut addr, mut keydata, mut prefer) = (None, None, PreferEncrypt::NoPreference);
    for attribute in value.split(';') {
        let attribute = attribute.trim();
        if attribute.is_empty() {
            continue;
        }
        let (name, content) = attribute.split_once('=')?;
        let (name, content) = (name.trim(), content.trim());
        match name.to_ascii_lowercase().as_str() {
            "addr" => addr = Some(rp_core::normalize_address(content)),
            "prefer-encrypt" => prefer = PreferEncrypt::parse(content),
            "keydata" => {
                let clean: String = content.chars().filter(|c| !c.is_whitespace()).collect();
                keydata = Some(
                    base64::engine::general_purpose::STANDARD
                        .decode(clean)
                        .ok()?,
                );
            }
            other if other.starts_with('_') => {}
            _ => return None,
        }
    }
    let (addr, keydata) = (addr?, keydata?);
    if !addr.contains('@') || keydata.is_empty() {
        return None;
    }
    Some(Header {
        addr,
        prefer_encrypt: prefer,
        keydata,
    })
}

/// The single `From` address of a message, lowercase.
pub fn from_address(meta: &MessageMeta) -> Option<String> {
    let senders: Vec<&str> = meta
        .envelope
        .from
        .iter()
        .filter_map(|a| a.address.as_deref())
        .collect();
    match senders.as_slice() {
        [one] => Some(rp_core::normalize_address(one)),
        _ => None,
    }
}

/// The message's Autocrypt header per Level 1 §2.1: of the valid top-level
/// fields, the one whose `addr` is the `From` address; none when there are
/// several such fields or none.
pub fn header(raw: &[u8], meta: &MessageMeta) -> Option<Header> {
    let from = from_address(meta)?;
    let values = rp_mime::header_values(raw, "Autocrypt");
    let mut matching = values
        .iter()
        .filter_map(|value| parse_value(value))
        .filter(|header| header.addr == from);
    let first = matching.next()?;
    matching.next().is_none().then_some(first)
}

/// Whether the message is a `multipart/report`, which Level 1 §2.3 skips.
pub fn is_report(meta: &MessageMeta) -> bool {
    meta.body.media_type.eq_ignore_ascii_case("multipart")
        && meta.body.media_subtype.eq_ignore_ascii_case("report")
}

/// What the peer state becomes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Update {
    /// Nothing changes.
    None,
    /// Only `last_seen` moves forward.
    LastSeen(i64),
    /// The header wins: new key, timestamp and preference.
    Replace {
        state: AutocryptState,
        keydata: Vec<u8>,
    },
}

/// The peer-state update of Level 1 §2.3. A message older than the last
/// header changes nothing; otherwise `last_seen` moves forward, and a
/// header replaces the key, the timestamp and the preference.
pub fn update(
    state: Option<&AutocryptState>,
    header: Option<&Header>,
    effective_date: i64,
) -> Update {
    match (state, header) {
        (None, None) => Update::None,
        (None, Some(header)) => Update::Replace {
            state: AutocryptState {
                last_seen: effective_date,
                autocrypt_timestamp: effective_date,
                prefer_encrypt: header.prefer_encrypt,
            },
            keydata: header.keydata.clone(),
        },
        (Some(state), _) if effective_date < state.autocrypt_timestamp => Update::None,
        (Some(state), None) => {
            if effective_date > state.last_seen {
                Update::LastSeen(effective_date)
            } else {
                Update::None
            }
        }
        (Some(state), Some(header)) => Update::Replace {
            state: AutocryptState {
                last_seen: state.last_seen.max(effective_date),
                autocrypt_timestamp: effective_date,
                prefer_encrypt: header.prefer_encrypt,
            },
            keydata: header.keydata.clone(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "mDMEZ0aBcBYJKwYBBAHaRw8BAQdA";

    fn meta(raw: &[u8]) -> MessageMeta {
        rp_mime::parse(raw)
    }

    fn header_of(text: &str) -> Option<Header> {
        let raw = text.replace('\n', "\r\n");
        header(raw.as_bytes(), &meta(raw.as_bytes()))
    }

    #[test]
    fn reads_the_header_of_the_from_address() {
        let found = header_of(&format!(
            "From: Bo <Bo@Remote.test>\nAutocrypt: addr=bo@remote.test; prefer-encrypt=mutual;\n keydata={}\n {}\n\nbody\n",
            &KEY[..10],
            &KEY[10..]
        ))
        .unwrap();
        assert_eq!(found.addr, "bo@remote.test");
        assert_eq!(found.prefer_encrypt, PreferEncrypt::Mutual);
        assert_eq!(
            found.keydata,
            base64::engine::general_purpose::STANDARD
                .decode(KEY)
                .unwrap()
        );
    }

    #[test]
    fn invalid_or_ambiguous_headers_are_ignored() {
        let cases = [
            // addr is not the From address.
            format!("From: bo@remote.test\nAutocrypt: addr=eva@remote.test; keydata={KEY}\n\n"),
            // Two headers for the From address.
            format!(
                "From: bo@remote.test\nAutocrypt: addr=bo@remote.test; keydata={KEY}\n\
                 Autocrypt: addr=bo@remote.test; keydata={KEY}\n\n"
            ),
            // An unknown critical attribute.
            format!(
                "From: bo@remote.test\nAutocrypt: addr=bo@remote.test; color=red; keydata={KEY}\n\n"
            ),
            // No keydata, broken keydata.
            "From: bo@remote.test\nAutocrypt: addr=bo@remote.test\n\n".to_owned(),
            "From: bo@remote.test\nAutocrypt: addr=bo@remote.test; keydata=!!!\n\n".to_owned(),
            // Two From addresses.
            format!(
                "From: bo@remote.test, eva@remote.test\nAutocrypt: addr=bo@remote.test; keydata={KEY}\n\n"
            ),
            // Only inside the body.
            format!("From: bo@remote.test\n\nAutocrypt: addr=bo@remote.test; keydata={KEY}\n"),
        ];
        for case in cases {
            assert_eq!(header_of(&case), None, "{case}");
        }
        // Non-critical unknown attributes are fine; one invalid copy next to
        // a valid one leaves the valid one.
        let ok = format!(
            "From: bo@remote.test\nAutocrypt: addr=bo@remote.test; _extra=1; keydata={KEY}\n\
             Autocrypt: addr=bo@remote.test; keydata=\n\n"
        );
        assert!(header_of(&ok).is_some());
        let huge = format!("addr=bo@remote.test; keydata={}", "A".repeat(MAX_HEADER));
        assert_eq!(parse_value(&huge), None);
    }

    #[test]
    fn reports_are_recognised() {
        let raw = b"From: x@y.test\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=b\r\n\r\n--b--\r\n";
        assert!(is_report(&meta(raw)));
        assert!(!is_report(&meta(b"From: x@y.test\r\n\r\nhi\r\n")));
    }

    fn state(last_seen: i64, timestamp: i64) -> AutocryptState {
        AutocryptState {
            last_seen,
            autocrypt_timestamp: timestamp,
            prefer_encrypt: PreferEncrypt::NoPreference,
        }
    }

    #[test]
    fn the_update_rules_of_section_2_3() {
        let header = Header {
            addr: "bo@remote.test".into(),
            prefer_encrypt: PreferEncrypt::Mutual,
            keydata: vec![1, 2, 3],
        };
        let replace = |last_seen, timestamp| Update::Replace {
            state: AutocryptState {
                last_seen,
                autocrypt_timestamp: timestamp,
                prefer_encrypt: PreferEncrypt::Mutual,
            },
            keydata: vec![1, 2, 3],
        };
        let cases: &[(Option<AutocryptState>, bool, i64, Update)] = &[
            // No state: a header creates it, nothing else does.
            (None, true, 100, replace(100, 100)),
            (None, false, 100, Update::None),
            // Newer message with a header replaces.
            (Some(state(100, 100)), true, 200, replace(200, 200)),
            // Equal date with a header replaces too (it is not older).
            (Some(state(100, 100)), true, 100, replace(100, 100)),
            // Older than the last header: nothing at all.
            (Some(state(300, 200)), true, 150, Update::None),
            (Some(state(300, 200)), false, 150, Update::None),
            // A newer message without a header only moves last_seen.
            (Some(state(100, 100)), false, 200, Update::LastSeen(200)),
            // Between the header and last_seen: newer header, old last_seen kept.
            (Some(state(300, 100)), true, 200, replace(300, 200)),
            (Some(state(300, 100)), false, 200, Update::None),
        ];
        for (before, with_header, date, expected) in cases {
            let header = with_header.then_some(&header);
            assert_eq!(
                update(before.as_ref(), header, *date),
                *expected,
                "{before:?} {with_header} {date}"
            );
        }
    }
}
