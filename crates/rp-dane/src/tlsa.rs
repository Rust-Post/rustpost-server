//! TLSA records (RFC 6698) as DANE for SMTP reads them (RFC 7672,
//! section 3): which ones count, and whether a certificate matches one.

use sha2::{Digest, Sha256, Sha512};
use std::fmt;

/// Certificate usages. Only the DANE ones are usable for SMTP (RFC 7672,
/// section 3.1.3): the PKIX ones would need a CA list both ends agree on.
pub const PKIX_TA: u8 = 0;
pub const PKIX_EE: u8 = 1;
pub const DANE_TA: u8 = 2;
pub const DANE_EE: u8 = 3;

/// Selectors: the whole certificate or its SubjectPublicKeyInfo.
pub const CERT: u8 = 0;
pub const SPKI: u8 = 1;

/// Matching types: the selected bytes themselves, or a digest of them.
pub const FULL: u8 = 0;
pub const SHA2_256: u8 = 1;
pub const SHA2_512: u8 = 2;

/// One TLSA record.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Tlsa {
    pub usage: u8,
    pub selector: u8,
    pub matching: u8,
    pub data: Vec<u8>,
}

impl Tlsa {
    /// Whether an SMTP client can use the record: DANE-TA(2) or DANE-EE(3),
    /// a known selector and matching type, and data of the right length
    /// (RFC 7671, section 4; RFC 7672, section 3.1.3). Anything else is
    /// "unusable" and ignored.
    pub fn usable(&self) -> bool {
        let usage = matches!(self.usage, DANE_TA | DANE_EE);
        let selector = matches!(self.selector, CERT | SPKI);
        let data = match self.matching {
            FULL => !self.data.is_empty(),
            SHA2_256 => self.data.len() == 32,
            SHA2_512 => self.data.len() == 64,
            _ => false,
        };
        usage && selector && data
    }

    /// The record RFC 7672 (section 3.1) recommends publishing for a
    /// certificate: `3 1 1`, DANE-EE with the SHA-256 of its public key, so
    /// renewals that keep the key keep matching. `None` if the certificate
    /// cannot be parsed.
    pub fn dane_ee(cert: &[u8]) -> Option<Self> {
        Some(Self {
            usage: DANE_EE,
            selector: SPKI,
            matching: SHA2_256,
            data: Sha256::digest(spki(cert)?).to_vec(),
        })
    }

    /// Whether `cert` (DER) is what the record describes. Says nothing
    /// about the usage: the caller decides which certificate of the chain
    /// to compare.
    pub fn matches(&self, cert: &[u8]) -> bool {
        let selected = match self.selector {
            CERT => cert,
            SPKI => match spki(cert) {
                Some(spki) => spki,
                None => return false,
            },
            _ => return false,
        };
        match self.matching {
            FULL => selected == self.data.as_slice(),
            SHA2_256 => Sha256::digest(selected)[..] == self.data[..],
            SHA2_512 => Sha512::digest(selected)[..] == self.data[..],
            _ => false,
        }
    }

    /// Whether the record, if usable, describes the chain a server
    /// presents (server certificate first): DANE-EE its certificate,
    /// DANE-TA one of the others. Names, dates and signatures are not
    /// looked at; this is what a publisher checks, not a client.
    pub fn matches_chain(&self, chain: &[Vec<u8>]) -> bool {
        if !self.usable() {
            return false;
        }
        match (self.usage, chain.split_first()) {
            (DANE_EE, Some((end_entity, _))) => self.matches(end_entity),
            (DANE_TA, Some((_, rest))) => rest.iter().any(|cert| self.matches(cert)),
            _ => false,
        }
    }

    /// Presentation format, `3 1 1 <hex>`; the hex may have spaces in it.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut words = text.split_whitespace();
        let mut number = |what: &str| -> Result<u8, String> {
            words
                .next()
                .ok_or_else(|| format!("no {what}"))?
                .parse()
                .map_err(|_| format!("{what} is not a number from 0 to 255"))
        };
        let usage = number("usage")?;
        let selector = number("selector")?;
        let matching = number("matching type")?;
        let hex: String = words.collect();
        if hex.is_empty() || !hex.len().is_multiple_of(2) {
            return Err("the data is not hexadecimal bytes".into());
        }
        let data = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(hex.get(at..at + 2).unwrap_or("x"), 16))
            .collect::<Result<Vec<u8>, _>>()
            .map_err(|_| "the data is not hexadecimal bytes".to_owned())?;
        Ok(Self {
            usage,
            selector,
            matching,
            data,
        })
    }
}

impl fmt::Display for Tlsa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {} ", self.usage, self.selector, self.matching)?;
        for byte in &self.data {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// One DER element: `(tag, the whole element, its contents, what follows)`.
type Element<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

fn element(input: &[u8]) -> Option<Element<'_>> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (bytes, rest) = rest.split_at(count);
        let length = bytes
            .iter()
            .fold(0usize, |length, &byte| (length << 8) | usize::from(byte));
        (length, rest)
    };
    if rest.len() < length {
        return None;
    }
    let header = input.len() - rest.len();
    let (contents, after) = rest.split_at(length);
    Some((tag, &input[..header + length], contents, after))
}

const SEQUENCE: u8 = 0x30;
/// `[0] EXPLICIT Version` at the start of a TBSCertificate.
const VERSION: u8 = 0xa0;

/// The DER SubjectPublicKeyInfo of an X.509 certificate (RFC 5280,
/// section 4.1), the bytes selector 1 matches. `None` if the certificate
/// does not have the shape of one.
pub fn spki(cert: &[u8]) -> Option<&[u8]> {
    let (tag, _, certificate, _) = element(cert)?;
    if tag != SEQUENCE {
        return None;
    }
    let (tag, _, mut tbs, _) = element(certificate)?;
    if tag != SEQUENCE {
        return None;
    }
    if tbs.first() == Some(&VERSION) {
        tbs = element(tbs)?.3;
    }
    // serialNumber, signature, issuer, validity, subject; then the key.
    for _ in 0..5 {
        tbs = element(tbs)?.3;
    }
    let (tag, whole, _, _) = element(tbs)?;
    (tag == SEQUENCE).then_some(whole)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::PublicKeyData;

    fn certificate() -> (Vec<u8>, Vec<u8>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["mx.example.test".into()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.der().to_vec(), key.subject_public_key_info())
    }

    #[test]
    fn finds_the_public_key_of_a_certificate() {
        let (cert, public_key) = certificate();
        assert_eq!(spki(&cert), Some(public_key.as_slice()));
        assert_eq!(spki(b"\x30\x03\x02\x01\x01"), None);
        assert_eq!(spki(&cert[..cert.len() / 2]), None);
        assert_eq!(spki(b""), None);
    }

    #[test]
    fn every_selector_and_matching_type_matches() {
        let (cert, public_key) = certificate();
        let (other, _) = certificate();
        for usage in [DANE_TA, DANE_EE] {
            for (selector, selected) in [(CERT, &cert), (SPKI, &public_key)] {
                for (matching, data) in [
                    (FULL, selected.clone()),
                    (SHA2_256, Sha256::digest(selected).to_vec()),
                    (SHA2_512, Sha512::digest(selected).to_vec()),
                ] {
                    let record = Tlsa {
                        usage,
                        selector,
                        matching,
                        data,
                    };
                    assert!(record.usable(), "{record}");
                    assert!(record.matches(&cert), "{record}");
                    assert!(!record.matches(&other), "{record}");
                }
            }
        }
    }

    #[test]
    fn unusable_records_are_told_apart() {
        let digest = vec![0u8; 32];
        let record = |usage, selector, matching, data: &[u8]| Tlsa {
            usage,
            selector,
            matching,
            data: data.to_vec(),
        };
        assert!(record(DANE_EE, SPKI, SHA2_256, &digest).usable());
        assert!(record(DANE_TA, CERT, SHA2_256, &digest).usable());
        // PKIX usages mean nothing to SMTP (RFC 7672, section 3.1.3).
        assert!(!record(PKIX_TA, SPKI, SHA2_256, &digest).usable());
        assert!(!record(PKIX_EE, SPKI, SHA2_256, &digest).usable());
        assert!(!record(4, SPKI, SHA2_256, &digest).usable());
        assert!(!record(DANE_EE, 2, SHA2_256, &digest).usable());
        assert!(!record(DANE_EE, SPKI, 3, &digest).usable());
        // A digest of the wrong length can never match.
        assert!(!record(DANE_EE, SPKI, SHA2_256, &digest[..31]).usable());
        assert!(!record(DANE_EE, SPKI, SHA2_512, &digest).usable());
        assert!(!record(DANE_EE, SPKI, FULL, &[]).usable());
    }

    #[test]
    fn presentation_format_round_trips() {
        let record = Tlsa::parse("3 1 1 0A0b 0c").unwrap();
        assert_eq!(
            record,
            Tlsa {
                usage: 3,
                selector: 1,
                matching: 1,
                data: vec![10, 11, 12]
            }
        );
        assert_eq!(record.to_string(), "3 1 1 0a0b0c");
        assert!(Tlsa::parse("3 1 1").is_err());
        assert!(Tlsa::parse("3 1 1 abc").is_err());
        assert!(Tlsa::parse("3 1 1 zz").is_err());
        assert!(Tlsa::parse("300 1 1 aa").is_err());
        assert!(Tlsa::parse("3 x 1 aa").is_err());
    }

    #[test]
    fn chains_match_by_usage() {
        let (leaf, _) = certificate();
        let (ca, _) = certificate();
        let chain = vec![leaf.clone(), ca.clone()];
        let ee = Tlsa::dane_ee(&leaf).unwrap();
        assert!(ee.matches_chain(&chain));
        let ta = Tlsa {
            usage: DANE_TA,
            ..Tlsa::dane_ee(&ca).unwrap()
        };
        assert!(ta.matches_chain(&chain));
        // DANE-EE never matches below the server certificate, DANE-TA
        // never matches the server certificate, PKIX never counts.
        assert!(!Tlsa::dane_ee(&ca).unwrap().matches_chain(&chain));
        assert!(
            !Tlsa {
                usage: DANE_TA,
                ..ee.clone()
            }
            .matches_chain(&chain)
        );
        assert!(
            !Tlsa {
                usage: PKIX_EE,
                ..ee.clone()
            }
            .matches_chain(&chain)
        );
        assert!(!ee.matches_chain(&[]));
    }

    #[test]
    fn the_recommended_record_is_dane_ee_spki_sha256() {
        let (cert, public_key) = certificate();
        let record = Tlsa::dane_ee(&cert).unwrap();
        assert_eq!((record.usage, record.selector, record.matching), (3, 1, 1));
        assert_eq!(record.data, Sha256::digest(&public_key).to_vec());
        assert!(record.matches(&cert));
        assert_eq!(Tlsa::dane_ee(b"not a certificate"), None);
    }
}
