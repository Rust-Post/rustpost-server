//! The Web Key Directory hash (draft-koch-openpgp-webkey-service §3.1):
//! SHA-1 of the local part with ASCII letters lowercased, in z-base-32.

use sha1::{Digest, Sha1};

/// z-base-32's alphabet (RFC 6189 §5.1.6).
const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";

/// The WKD hash of a local part: 32 characters. Only ASCII is lowercased,
/// as the draft says; other characters stay as they are.
pub fn hash(local_part: &str) -> String {
    let lowered = local_part.to_ascii_lowercase();
    zbase32(&Sha1::digest(lowered.as_bytes()))
}

/// z-base-32 of `bytes`, five bits per character, most significant first,
/// without padding.
pub fn zbase32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// Whether `text` could be a WKD hash: 32 z-base-32 characters.
pub fn is_hash(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| ALPHABET.contains(&b))
}

/// The local part and domain of an address, split at the last `@`.
pub fn split(address: &str) -> Option<(&str, &str)> {
    address
        .rsplit_once('@')
        .filter(|(local, domain)| !local.is_empty() && !domain.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_draft_test_vector() {
        assert_eq!(hash("Joe.Doe"), "iy9q119eutrkn8s1mk4r39qejnbu3n5q");
        assert!(is_hash(&hash("Joe.Doe")));
    }

    #[test]
    fn only_ascii_is_lowercased() {
        assert_eq!(hash("JOE.DOE"), hash("joe.doe"));
        assert_ne!(hash("ÁNA"), hash("ána"));
    }

    #[test]
    fn zbase32_of_short_inputs() {
        // RFC 6189's alphabet over a few bit patterns.
        assert_eq!(zbase32(&[]), "");
        assert_eq!(zbase32(&[0]), "yy");
        assert_eq!(zbase32(&[0xff]), "9h");
        assert_eq!(zbase32(&[0, 0, 0, 0, 0]), "yyyyyyyy");
        assert_eq!(zbase32(&[0xff; 5]), "99999999");
        assert!(!is_hash("iy9q119eutrkn8s1mk4r39qejnbu3n5l"));
        assert!(!is_hash("short"));
    }

    #[test]
    fn splits_at_the_last_at_sign() {
        assert_eq!(split("a@b@example.org"), Some(("a@b", "example.org")));
        assert_eq!(split("@example.org"), None);
        assert_eq!(split("nobody"), None);
    }
}
