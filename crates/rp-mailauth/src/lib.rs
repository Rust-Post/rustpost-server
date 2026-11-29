//! DKIM signing and the verification of inbound mail, wrapped so no other
//! crate depends on `mail-auth`.
//!
//! Keys are PKCS #8 DER documents. Generation and public-key encoding use
//! `aws-lc-rs` directly; `mail-auth` only canonicalizes and signs.
//! Verification (SPF, DKIM, DMARC, ARC) lives in [`verify`].

pub mod trust;
pub mod verify;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use mail_auth::crypto::{Ed25519Key, RsaKey, Sha256};
use mail_auth::dkim::DkimSigner;
use mail_auth::headers::HeaderWriter;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DkimError {
    #[error("unknown DKIM algorithm: {0}")]
    UnknownAlgorithm(String),
    #[error("invalid DKIM key")]
    InvalidKey,
    #[error("key generation failed")]
    Generation,
    #[error("signing failed: {0}")]
    Signing(String),
}

pub type Result<T> = std::result::Result<T, DkimError>;

/// The signing algorithms RustPost generates keys for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// `rsa-sha256` with a 2048-bit key, which every verifier accepts.
    Rsa,
    /// `ed25519-sha256` (RFC 8463). Not every verifier knows it yet, so it is
    /// only useful next to an RSA signature.
    Ed25519,
}

impl Algorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rsa => "rsa",
            Self::Ed25519 => "ed25519",
        }
    }

    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "rsa" => Ok(Self::Rsa),
            "ed25519" => Ok(Self::Ed25519),
            other => Err(DkimError::UnknownAlgorithm(other.to_owned())),
        }
    }
}

/// Header fields covered by our signatures. Absent fields are signed as
/// empty, so nobody can add them later without breaking the signature.
pub const SIGNED_HEADERS: [&str; 12] = [
    "From",
    "To",
    "Cc",
    "Subject",
    "Date",
    "Message-ID",
    "Reply-To",
    "In-Reply-To",
    "References",
    "MIME-Version",
    "Content-Type",
    "Content-Transfer-Encoding",
];

/// A private signing key.
#[derive(Clone)]
pub struct DkimKey {
    algorithm: Algorithm,
    pkcs8: Vec<u8>,
}

impl std::fmt::Debug for DkimKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DkimKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl DkimKey {
    /// Generates a fresh key. RSA generation takes a noticeable fraction of
    /// a second, so async callers should run this off the executor.
    pub fn generate(algorithm: Algorithm) -> Result<Self> {
        let pkcs8 = match algorithm {
            Algorithm::Rsa => RsaKeyPair::generate(KeySize::Rsa2048)
                .and_then(|pair| pair.as_der())
                .map_err(|_| DkimError::Generation)?
                .as_ref()
                .to_vec(),
            Algorithm::Ed25519 => Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .map_err(|_| DkimError::Generation)?
                .as_ref()
                .to_vec(),
        };
        Ok(Self { algorithm, pkcs8 })
    }

    /// Loads a key stored earlier, checking that it parses.
    pub fn from_pkcs8(algorithm: Algorithm, pkcs8: Vec<u8>) -> Result<Self> {
        let key = Self { algorithm, pkcs8 };
        key.public_key()?;
        Ok(key)
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The private key as PKCS #8 DER, for storage.
    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// The public key as published in `p=`: SubjectPublicKeyInfo for RSA
    /// (what `opendkim-genkey` and every verifier expect), the raw 32 bytes
    /// for Ed25519 (RFC 8463, section 4.2).
    fn public_key(&self) -> Result<Vec<u8>> {
        match self.algorithm {
            Algorithm::Rsa => {
                let pair =
                    RsaKeyPair::from_pkcs8(&self.pkcs8).map_err(|_| DkimError::InvalidKey)?;
                let der = pair
                    .public_key()
                    .as_der()
                    .map_err(|_| DkimError::InvalidKey)?;
                Ok(der.as_ref().to_vec())
            }
            Algorithm::Ed25519 => {
                let pair =
                    Ed25519KeyPair::from_pkcs8(&self.pkcs8).map_err(|_| DkimError::InvalidKey)?;
                Ok(pair.public_key().as_ref().to_vec())
            }
        }
    }

    /// The TXT record value to publish at `<selector>._domainkey.<domain>`.
    pub fn dns_record(&self) -> Result<String> {
        Ok(format!(
            "v=DKIM1; k={}; p={}",
            self.algorithm.as_str(),
            STANDARD.encode(self.public_key()?)
        ))
    }

    /// Signs `message` and returns the complete `DKIM-Signature` header
    /// field, ending in CRLF, to put in front of it.
    pub fn sign(&self, domain: &str, selector: &str, message: &[u8]) -> Result<String> {
        let der = || PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8.clone()));
        let signature = match self.algorithm {
            Algorithm::Rsa => {
                let key = RsaKey::<Sha256>::from_key_der(der())
                    .map_err(|e| DkimError::Signing(e.to_string()))?;
                DkimSigner::from_key(key)
                    .domain(domain)
                    .selector(selector)
                    .headers(SIGNED_HEADERS)
                    .sign(message)
            }
            Algorithm::Ed25519 => {
                let key = Ed25519Key::from_pkcs8_der(&self.pkcs8)
                    .map_err(|e| DkimError::Signing(e.to_string()))?;
                DkimSigner::from_key(key)
                    .domain(domain)
                    .selector(selector)
                    .headers(SIGNED_HEADERS)
                    .sign(message)
            }
        }
        .map_err(|e| DkimError::Signing(e.to_string()))?;
        Ok(signature.to_header())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mail_auth::dkim::DomainKey;
    use mail_auth::dns::TxtRecordParser;
    use mail_auth::{
        AuthenticatedMessage, DkimResult, DnsCache, MessageAuthenticator, Mx, Negative, RecordSet,
        ResolverCache, TxtRecord,
    };
    use std::borrow::Borrow;
    use std::collections::HashMap;
    use std::hash::Hash;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Mutex;
    use std::time::Instant;

    const MESSAGE: &[u8] = b"From: Ana <ana@example.org>\r\nTo: bob@example.net\r\n\
        Subject: Hola\r\nDate: Fri, 27 Nov 2026 10:00:00 +0000\r\n\
        Message-ID: <1@example.org>\r\n\r\nCuerpo\r\n";

    /// A DNS cache that already holds the records a test needs, so
    /// verification never reaches the network.
    struct Preloaded<K, V>(Mutex<HashMap<K, V>>);

    impl<K: Hash + Eq, V: Clone> ResolverCache<K, V> for Preloaded<K, V> {
        fn get<Q>(&self, key: &Q) -> Option<V>
        where
            K: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            self.0.lock().unwrap().get(key).cloned()
        }

        fn remove<Q>(&self, key: &Q) -> Option<V>
        where
            K: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            self.0.lock().unwrap().remove(key)
        }

        fn insert(&self, key: K, value: V, _: Instant) {
            self.0.lock().unwrap().insert(key, value);
        }
    }

    type Answer<T> = std::result::Result<RecordSet<T>, Negative>;

    struct Caches {
        txt: Preloaded<Box<str>, TxtRecord>,
        mx: Preloaded<Box<str>, Answer<Mx>>,
        ipv4: Preloaded<Box<str>, Answer<Ipv4Addr>>,
        ipv6: Preloaded<Box<str>, Answer<Ipv6Addr>>,
        ptr: Preloaded<IpAddr, Answer<Box<str>>>,
    }

    impl DnsCache for Caches {
        type Txt = Preloaded<Box<str>, TxtRecord>;
        type Mx = Preloaded<Box<str>, Answer<Mx>>;
        type Ipv4 = Preloaded<Box<str>, Answer<Ipv4Addr>>;
        type Ipv6 = Preloaded<Box<str>, Answer<Ipv6Addr>>;
        type Ptr = Preloaded<IpAddr, Answer<Box<str>>>;

        fn txt(&self) -> Option<&Self::Txt> {
            Some(&self.txt)
        }
        fn mx(&self) -> Option<&Self::Mx> {
            Some(&self.mx)
        }
        fn ipv4(&self) -> Option<&Self::Ipv4> {
            Some(&self.ipv4)
        }
        fn ipv6(&self) -> Option<&Self::Ipv6> {
            Some(&self.ipv6)
        }
        fn ptr(&self) -> Option<&Self::Ptr> {
            Some(&self.ptr)
        }
    }

    fn empty<K, V>() -> Preloaded<K, V> {
        Preloaded(Mutex::new(HashMap::new()))
    }

    async fn verifies(algorithm: Algorithm) {
        let key = DkimKey::generate(algorithm).unwrap();
        let header = key.sign("example.org", "sel", MESSAGE).unwrap();
        assert!(header.starts_with("DKIM-Signature: "), "{header}");
        assert!(header.ends_with("\r\n"));
        assert!(header.contains("d=example.org"));

        let record = key.dns_record().unwrap();
        assert!(record.starts_with(&format!("v=DKIM1; k={}; p=", algorithm.as_str())));
        let caches = Caches {
            txt: empty(),
            mx: empty(),
            ipv4: empty(),
            ipv6: empty(),
            ptr: empty(),
        };
        let parsed = DomainKey::parse(record.as_bytes()).unwrap();
        caches.txt.insert(
            "sel._domainkey.example.org.".into(),
            TxtRecord::from(parsed),
            Instant::now(),
        );

        let mut signed = header.into_bytes();
        signed.extend_from_slice(MESSAGE);
        let message = AuthenticatedMessage::parse(&signed).unwrap();
        let authenticator = MessageAuthenticator::new_system_conf().unwrap();
        let params = mail_auth::Parameters::new(&message).with_cache(&caches);
        let results = authenticator.verify_dkim(params).await;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].result(), &DkimResult::Pass);

        // Changing a signed header must break the signature.
        let tampered = String::from_utf8(signed.clone())
            .unwrap()
            .replace("Subject: Hola", "Subject: Adios");
        let message = AuthenticatedMessage::parse(tampered.as_bytes()).unwrap();
        let params = mail_auth::Parameters::new(&message).with_cache(&caches);
        let results = authenticator.verify_dkim(params).await;
        assert_ne!(results[0].result(), &DkimResult::Pass);
    }

    #[tokio::test]
    async fn rsa_signature_verifies_against_published_record() {
        verifies(Algorithm::Rsa).await;
    }

    #[tokio::test]
    async fn ed25519_signature_verifies_against_published_record() {
        verifies(Algorithm::Ed25519).await;
    }

    #[test]
    fn stored_key_round_trips() {
        let key = DkimKey::generate(Algorithm::Ed25519).unwrap();
        let again = DkimKey::from_pkcs8(Algorithm::Ed25519, key.pkcs8().to_vec()).unwrap();
        assert_eq!(key.dns_record().unwrap(), again.dns_record().unwrap());
        assert!(DkimKey::from_pkcs8(Algorithm::Rsa, vec![1, 2, 3]).is_err());
        assert_eq!(Algorithm::parse("rsa").unwrap(), Algorithm::Rsa);
        assert!(Algorithm::parse("dsa").is_err());
    }
}
