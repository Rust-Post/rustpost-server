//! The generated-script marker of docs/sieve.md 5.7:
//!
//! ```text
//! # rustpost-rules v1 sha256=<64 lowercase hex digits>
//! # <one line of JSON: the rule set>
//! ```
//!
//! `sha256` is over every byte after the second line's CRLF.

use sha2::{Digest, Sha256};

const PREFIX: &str = "# rustpost-rules v1 sha256=";

/// True when the first two lines are a valid v1 marker whose hash
/// matches the rest (section 5.7).
pub fn is_generated(text: &str) -> bool {
    let Some(rest) = text.strip_prefix(PREFIX) else {
        return false;
    };
    let Some((hash, rest)) = rest.split_once("\r\n") else {
        return false;
    };
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    let Some((json, body)) = rest.split_once("\r\n") else {
        return false;
    };
    let Some(json) = json.strip_prefix("# ") else {
        return false;
    };
    if !json.starts_with('{') || !json.ends_with('}') || json.contains('\r') || json.contains('\n')
    {
        return false;
    }
    hex(&Sha256::digest(body.as_bytes())) == hash
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make(json: &str, body: &str) -> String {
        format!(
            "{PREFIX}{}\r\n# {json}\r\n{body}",
            hex(&Sha256::digest(body.as_bytes()))
        )
    }

    #[test]
    fn checks_the_hash_of_the_rest() {
        let body =
            "\r\nrequire [\"fileinto\"];\r\n\r\n# Rule 1: x\r\nif true {\r\n    stop;\r\n}\r\n";
        let text = make("{\"rules\":[]}", body);
        assert!(is_generated(&text));
        assert!(!is_generated(&text.replace("stop", "keep")));
        assert!(!is_generated(&text.replacen("v1", "v2", 1)));
        assert!(!is_generated(&text.replacen("\r\n", "\n", 1)));
        assert!(!is_generated(&make("not json", body)));
        assert!(!is_generated(&text.to_uppercase()));
        assert!(!is_generated(""));
        assert!(!is_generated("# rustpost-rules v1 sha256=00\r\n# {}\r\n"));
        assert!(is_generated(&make("{}", "")));
    }
}
