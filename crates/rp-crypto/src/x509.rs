//! S/MIME certificate inspection (docs/crypto.md 3.2), with `x509-cert`.
//! No chain validation happens on the server: the browser does it.

use crate::asn1;
use crate::types::{KeyError, KeyInfo};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAltName};

const OID_RSA: &str = "1.2.840.113549.1.1.1";
const OID_EC: &str = "1.2.840.10045.2.1";
const OID_ED25519: &str = "1.3.101.112";
const OID_ED448: &str = "1.3.101.113";
const OID_P256: &str = "1.2.840.10045.3.1.7";
const OID_P384: &str = "1.3.132.0.34";
const OID_P521: &str = "1.3.132.0.35";
const OID_EMAIL_PROTECTION: &str = "1.3.6.1.5.5.7.3.4";
const OID_ANY_EKU: &str = "2.5.29.37.0";

fn malformed(error: impl std::fmt::Display) -> KeyError {
    KeyError::Malformed(error.to_string())
}

/// DER from DER or PEM input (the first certificate of a PEM file).
pub fn to_der(data: &[u8]) -> Result<Vec<u8>, KeyError> {
    let start = data
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(0);
    if data[start..].starts_with(b"-----BEGIN") {
        let chain = Certificate::load_pem_chain(&data[start..]).map_err(malformed)?;
        let first = chain
            .into_iter()
            .next()
            .ok_or_else(|| malformed("no certificate"))?;
        first.to_der().map_err(malformed)
    } else {
        Ok(data.to_vec())
    }
}

/// Every certificate of a PEM file, as DER.
pub fn pem_chain(pem: &[u8]) -> Result<Vec<Vec<u8>>, KeyError> {
    Certificate::load_pem_chain(pem)
        .map_err(malformed)?
        .iter()
        .map(|c| c.to_der().map_err(malformed))
        .collect()
}

fn parse(der: &[u8]) -> Result<Certificate, KeyError> {
    Certificate::from_der(der).map_err(malformed)
}

/// SHA-256 of the DER, uppercase hex: the fingerprint of docs/crypto.md 2.3.
pub fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}

fn unix(time: x509_cert::time::Time) -> i64 {
    i64::try_from(time.to_unix_duration().as_secs()).unwrap_or(i64::MAX)
}

/// The certificate's addresses: SAN rfc822Name and, as RFC 8550 asks
/// receivers to accept, the PKCS #9 emailAddress of the subject. Lowercase.
fn emails(cert: &Certificate) -> Vec<String> {
    let tbs = cert.tbs_certificate();
    let mut out: Vec<String> = Vec::new();
    let mut add = |address: &str| {
        let address = rp_core::normalize_address(address);
        if address.contains('@') && !out.contains(&address) {
            out.push(address);
        }
    };
    if let Ok(Some((_, san))) = tbs.get_extension::<SubjectAltName>() {
        for name in &san.0 {
            if let GeneralName::Rfc822Name(address) = name {
                add(address.as_str());
            }
        }
    }
    if let Ok(Some(address)) = tbs.subject().email_address() {
        add(address.as_str());
    }
    out
}

fn algorithm(cert: &Certificate) -> String {
    let spki = cert.tbs_certificate().subject_public_key_info();
    let oid = spki.algorithm.oid.to_string();
    match oid.as_str() {
        OID_RSA => {
            let bits = asn1::next(spki.subject_public_key.raw_bytes())
                .and_then(|(seq, _)| asn1::children(seq.contents))
                .and_then(|parts| parts.first().copied())
                .filter(|n| n.tag == asn1::INTEGER)
                .map(|n| asn1::integer_bits(n.contents));
            match bits {
                Some(bits) => format!("rsa{}", bits.div_ceil(8) * 8),
                None => "rsa".into(),
            }
        }
        OID_EC => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.decode_as::<x509_cert::der::asn1::ObjectIdentifier>().ok())
                .map(|oid| oid.to_string());
            match curve.as_deref() {
                Some(OID_P256) => "ecdsa-p256".into(),
                Some(OID_P384) => "ecdsa-p384".into(),
                Some(OID_P521) => "ecdsa-p521".into(),
                _ => "ecdsa".into(),
            }
        }
        OID_ED25519 => "ed25519".into(),
        OID_ED448 => "ed448".into(),
        _ => "unknown".into(),
    }
}

/// Certificate DER (or PEM). Reads the addresses, validity dates, key usage
/// (digitalSignature for signing, keyEncipherment or keyAgreement for
/// encryption) and, when an EKU is present, requires emailProtection.
pub fn inspect(der: &[u8], now: i64) -> Result<KeyInfo, KeyError> {
    let der = to_der(der)?;
    let cert = parse(&der)?;
    let tbs = cert.tbs_certificate();
    if let Ok(Some((_, eku))) = tbs.get_extension::<ExtendedKeyUsage>() {
        let email = eku.0.iter().any(|oid| {
            let oid = oid.to_string();
            oid == OID_EMAIL_PROTECTION || oid == OID_ANY_EKU
        });
        if !email {
            return Err(KeyError::NotEmailCert);
        }
    }
    let usage = tbs
        .get_extension::<KeyUsage>()
        .map_err(malformed)?
        .map(|(_, usage)| usage);
    let algorithm = algorithm(&cert);
    let (can_sign, can_encrypt) = match &usage {
        Some(usage) => (
            usage.digital_signature() || usage.non_repudiation(),
            if algorithm.starts_with("rsa") {
                usage.key_encipherment()
            } else {
                usage.key_agreement()
            },
        ),
        None => (true, !algorithm.starts_with("ed")),
    };
    let validity = tbs.validity();
    let expires_at = unix(validity.not_after);
    let mut user_ids = vec![tbs.subject().to_string()];
    let emails = emails(&cert);
    user_ids.extend(emails.iter().cloned());
    let alive = expires_at > now;
    Ok(KeyInfo {
        algorithm,
        user_ids,
        emails,
        created_at: unix(validity.not_before),
        expires_at: Some(expires_at),
        revoked_at: None,
        can_encrypt: can_encrypt && alive,
        can_sign: can_sign && alive,
        version: 3,
    })
}

/// The subject, validity end and whether it is a CA (basicConstraints
/// cA), for the administrator's trust roots.
pub fn ca_facts(der: &[u8]) -> Result<(String, i64, bool), KeyError> {
    let cert = parse(der)?;
    let tbs = cert.tbs_certificate();
    let ca = tbs
        .get_extension::<BasicConstraints>()
        .ok()
        .flatten()
        .is_some_and(|(_, bc)| bc.ca);
    Ok((
        tbs.subject().to_string(),
        unix(tbs.validity().not_after),
        ca,
    ))
}

/// DNS names in a certificate's SAN (for the admin DNS check), lowercase.
pub fn dns_names(der: &[u8]) -> Vec<String> {
    let Ok(der) = to_der(der) else {
        return Vec::new();
    };
    let Ok(cert) = parse(&der) else {
        return Vec::new();
    };
    let Ok(Some((_, san))) = cert.tbs_certificate().get_extension::<SubjectAltName>() else {
        return Vec::new();
    };
    san.0
        .iter()
        .filter_map(|name| match name {
            GeneralName::DnsName(dns) => Some(dns.as_str().to_ascii_lowercase()),
            _ => None,
        })
        .collect()
}

/// Whether `name` is covered by one of `names` (a `*.` wildcard covers one
/// label).
pub fn names_cover(names: &[String], name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    names.iter().any(|candidate| {
        let candidate = candidate.trim_end_matches('.').to_ascii_lowercase();
        match candidate.strip_prefix("*.") {
            Some(parent) => name
                .split_once('.')
                .is_some_and(|(label, rest)| !label.is_empty() && rest == parent),
            None => candidate == name,
        }
    })
}

const OID_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
const OID_ENCRYPTED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x06];
const OID_ENVELOPED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x03];
const BAG: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01];
const KEY_BAG: u8 = 1;
const SHROUDED_KEY_BAG: u8 = 2;
const SAFE_CONTENTS_BAG: u8 = 6;

fn pfx_error() -> KeyError {
    KeyError::Malformed("not a PKCS #12 file".into())
}

/// The PFX parses and every key bag that can be seen without the
/// passphrase is a pkcs8ShroudedKeyBag (RFC 7292 §4.2.2). Key bags inside
/// encrypted contents are protected by that encryption. Nothing else can
/// be checked without the passphrase.
pub fn check_protected_pkcs12(pfx: &[u8]) -> Result<(), KeyError> {
    let (outer, _) = asn1::next(pfx).ok_or_else(pfx_error)?;
    if outer.tag != asn1::SEQUENCE {
        return Err(pfx_error());
    }
    let parts = asn1::children(outer.contents).ok_or_else(pfx_error)?;
    let auth_safe = parts.get(1).ok_or_else(pfx_error)?;
    let (kind, content) = content_info(auth_safe)?;
    if kind != OID_DATA {
        // Public-key integrity mode: not something browsers or OpenSSL write.
        return Err(pfx_error());
    }
    let safe = asn1::octets(&content).ok_or_else(pfx_error)?;
    let (safe, _) = asn1::next(&safe).ok_or_else(pfx_error)?;
    let mut keys = Keys::default();
    for info in asn1::children(safe.contents).ok_or_else(pfx_error)? {
        let (kind, content) = content_info(&info)?;
        if kind == OID_DATA {
            let bags = asn1::octets(&content).ok_or_else(pfx_error)?;
            let (bags, _) = asn1::next(&bags).ok_or_else(pfx_error)?;
            walk_bags(bags.contents, &mut keys, 0)?;
        } else if kind == OID_ENCRYPTED_DATA || kind == OID_ENVELOPED_DATA {
            keys.encrypted_contents = true;
        }
    }
    if keys.plain > 0 {
        return Err(KeyError::UnprotectedSecret);
    }
    if keys.shrouded == 0 && !keys.encrypted_contents {
        return Err(KeyError::Malformed(
            "no private key in the PKCS #12 file".into(),
        ));
    }
    Ok(())
}

#[derive(Default)]
struct Keys {
    plain: usize,
    shrouded: usize,
    encrypted_contents: bool,
}

/// `ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT }`.
fn content_info<'a>(tlv: &asn1::Tlv<'a>) -> Result<(&'a [u8], asn1::Tlv<'a>), KeyError> {
    let parts = asn1::children(tlv.contents).ok_or_else(pfx_error)?;
    match parts.as_slice() {
        [oid, content, ..] if oid.tag == asn1::OID => Ok((
            oid.contents,
            asn1::explicit0(content).ok_or_else(pfx_error)?,
        )),
        _ => Err(pfx_error()),
    }
}

fn walk_bags(contents: &[u8], keys: &mut Keys, depth: usize) -> Result<(), KeyError> {
    if depth > 4 {
        return Err(pfx_error());
    }
    for bag in asn1::children(contents).ok_or_else(pfx_error)? {
        let parts = asn1::children(bag.contents).ok_or_else(pfx_error)?;
        let (Some(id), Some(value)) = (parts.first(), parts.get(1)) else {
            return Err(pfx_error());
        };
        let Some(kind) = id.contents.strip_prefix(BAG).and_then(|k| k.first()) else {
            continue;
        };
        match *kind {
            KEY_BAG => keys.plain += 1,
            SHROUDED_KEY_BAG => keys.shrouded += 1,
            SAFE_CONTENTS_BAG => {
                let inner = asn1::explicit0(value).ok_or_else(pfx_error)?;
                walk_bags(inner.contents, keys, depth + 1)?;
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! fixture {
        ($name:literal) => {
            include_bytes!(concat!("../../../interop/fixtures/crypto/", $name)).as_slice()
        };
    }

    const NOW: i64 = 1_795_824_000;

    #[test]
    fn san_address_usage_and_algorithm() {
        let info = inspect(fixture!("smime-ana.pem"), NOW).unwrap();
        assert_eq!(info.algorithm, "rsa2048");
        assert_eq!(info.emails, ["ana@example.test"]);
        assert_eq!(info.user_ids[1], "ana@example.test");
        assert!(info.user_ids[0].contains("Ana"));
        assert!(info.can_encrypt && info.can_sign);
        assert_eq!(info.version, 3);
        assert!(info.expires_at.unwrap() > NOW);
        // DER reads the same as PEM.
        let der = to_der(fixture!("smime-ana.pem")).unwrap();
        assert_eq!(inspect(&der, NOW).unwrap(), info);
        assert_eq!(fingerprint(&der).len(), 64);
        // Expired: neither use counts.
        let late = inspect(&der, info.expires_at.unwrap() + 1).unwrap();
        assert!(!late.can_encrypt && !late.can_sign);
    }

    #[test]
    fn ec_certificates_encrypt_by_key_agreement() {
        let info = inspect(fixture!("smime-ana-ec.pem"), NOW).unwrap();
        assert_eq!(info.algorithm, "ecdsa-p256");
        assert_eq!(info.emails, ["ana@example.test"], "lowercased");
        assert!(info.can_encrypt && info.can_sign);
    }

    #[test]
    fn subject_email_address_counts() {
        let info = inspect(fixture!("smime-subject-email.pem"), NOW).unwrap();
        assert_eq!(info.emails, ["bo@remote.test"]);
    }

    #[test]
    fn eku_and_key_usage_rules() {
        assert_eq!(
            inspect(fixture!("smime-server-eku.pem"), NOW).unwrap_err(),
            KeyError::NotEmailCert
        );
        let sign_only = inspect(fixture!("smime-sign-only.pem"), NOW).unwrap();
        assert!(sign_only.can_sign && !sign_only.can_encrypt);
        assert!(matches!(
            inspect(b"garbage", NOW),
            Err(KeyError::Malformed(_))
        ));
    }

    #[test]
    fn pkcs12_key_bags_must_be_encrypted() {
        check_protected_pkcs12(fixture!("smime-ana.p12")).unwrap();
        assert_eq!(
            check_protected_pkcs12(fixture!("smime-plain-keybag.p12")).unwrap_err(),
            KeyError::UnprotectedSecret
        );
        assert!(check_protected_pkcs12(b"\x30\x00").is_err());
        assert!(check_protected_pkcs12(fixture!("smime-ana.pem")).is_err());
    }

    #[test]
    fn dns_names_and_wildcards() {
        let names = dns_names(fixture!("tls-server.pem"));
        assert_eq!(
            names,
            [
                "mail.example.test",
                "openpgpkey.example.test",
                "*.wild.test"
            ]
        );
        assert!(names_cover(&names, "openpgpkey.example.test."));
        assert!(names_cover(&names, "OpenPGPKey.wild.test"));
        assert!(!names_cover(&names, "a.b.wild.test"));
        assert!(!names_cover(&names, "openpgpkey.other.test"));
        let (subject, not_after, ca) =
            ca_facts(&to_der(fixture!("smime-ca.pem")).unwrap()).unwrap();
        assert!(subject.contains("Fixture CA") && ca && not_after > NOW);
        let leaf = to_der(fixture!("smime-ana.pem")).unwrap();
        assert!(!ca_facts(&leaf).unwrap().2);
    }
}
