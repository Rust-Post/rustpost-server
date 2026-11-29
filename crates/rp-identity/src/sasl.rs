//! SASL message decoding shared by the protocol servers. Only the PLAIN
//! mechanism (RFC 4616) exists: passwords are stored as Argon2 hashes, from
//! which challenge-response mechanisms such as SCRAM cannot be served.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use std::fmt;

/// A decoded PLAIN message: `authzid NUL authcid NUL passwd`.
#[derive(Clone, PartialEq, Eq)]
pub struct Plain {
    /// Who to act as; empty when the client did not ask for anyone else.
    pub authzid: String,
    /// Who the password belongs to: the login.
    pub authcid: String,
    pub password: String,
}

impl fmt::Debug for Plain {
    /// Never prints the password.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plain")
            .field("authzid", &self.authzid)
            .field("authcid", &self.authcid)
            .finish_non_exhaustive()
    }
}

impl Plain {
    /// The login, when the message does not ask to act as someone else.
    /// Proxy logins are not supported, so an `authzid` must be empty or
    /// the same as the `authcid`.
    pub fn login(&self) -> Option<&str> {
        (self.authzid.is_empty() || self.authzid == self.authcid).then_some(self.authcid.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaslError {
    /// The response is not base64.
    Base64,
    /// Not three NUL-separated UTF-8 fields, or an empty login or password.
    Malformed,
}

impl fmt::Display for SaslError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SaslError::Base64 => "the SASL response is not base64",
            SaslError::Malformed => "the SASL PLAIN message is malformed",
        })
    }
}

impl std::error::Error for SaslError {}

/// Decodes a base64 PLAIN response (surrounding whitespace is ignored).
pub fn plain(base64: &str) -> Result<Plain, SaslError> {
    let bytes = STANDARD
        .decode(base64.trim().as_bytes())
        .map_err(|_| SaslError::Base64)?;
    plain_bytes(&bytes)
}

/// Splits an already decoded PLAIN message.
pub fn plain_bytes(message: &[u8]) -> Result<Plain, SaslError> {
    let parts: Vec<&[u8]> = message.split(|&b| b == 0).collect();
    let [authzid, authcid, password] = parts.as_slice() else {
        return Err(SaslError::Malformed);
    };
    let text = |bytes: &[u8]| {
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| SaslError::Malformed)
    };
    let plain = Plain {
        authzid: text(authzid)?,
        authcid: text(authcid)?,
        password: text(password)?,
    };
    if plain.authcid.is_empty() || plain.password.is_empty() {
        return Err(SaslError::Malformed);
    }
    Ok(plain)
}

/// Encodes a PLAIN response without an authzid; for clients and tests.
pub fn encode_plain(login: &str, password: &str) -> String {
    STANDARD.encode(format!("\0{login}\0{password}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_the_three_fields() {
        let password = std::process::id().to_string();
        let message = STANDARD.encode(format!("admin\0ana@example.org\0{password}"));
        let plain = plain(&message).unwrap();
        assert_eq!(plain.authzid, "admin");
        assert_eq!(plain.authcid, "ana@example.org");
        assert_eq!(plain.password, password);
        assert_eq!(plain.login(), None, "acting as someone else is refused");
    }

    #[test]
    fn empty_or_equal_authzid_logs_in_as_the_authcid() {
        let password = std::process::id().to_string();
        let plain = super::plain(&encode_plain("ana@example.org", &password)).unwrap();
        assert_eq!(plain.login(), Some("ana@example.org"));
        let same = STANDARD.encode(format!("ana\0ana\0{password}"));
        assert_eq!(super::plain(&same).unwrap().login(), Some("ana"));
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(plain("***").unwrap_err(), SaslError::Base64);
        for message in [
            "no-nuls".as_bytes(),
            b"\0only-two",
            b"a\0b\0c\0d",
            b"\0\0password",
            b"\0login\0",
            b"\0\xff\xfe\0pw",
        ] {
            assert_eq!(
                plain(&STANDARD.encode(message)).unwrap_err(),
                SaslError::Malformed,
                "{message:?}"
            );
        }
    }

    #[test]
    fn whitespace_around_the_response_is_ignored() {
        let password = std::process::id().to_string();
        let message = format!("  {}\r\n", encode_plain("a", &password));
        assert_eq!(plain(&message).unwrap().authcid, "a");
    }

    #[test]
    fn debug_hides_the_password() {
        let password = std::process::id().to_string();
        let plain = plain(&encode_plain("ana", &password)).unwrap();
        assert!(!format!("{plain:?}").contains(&password));
    }
}
