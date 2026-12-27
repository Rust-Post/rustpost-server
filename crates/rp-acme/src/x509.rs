//! Keys, CSRs and certificate chains, without I/O. Used by the
//! controller, the admin API (uploads, staged keys) and the certificate
//! loader.
//!
//! Keys are PKCS #8 DER everywhere. Two key types exist (docs/acme.md 6):
//! ECDSA P-256 and RSA 2048. The crypto is aws-lc-rs, through rcgen for
//! signing and x509-cert for parsing.

use rcgen::{
    CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
    PKCS_RSA_SHA256,
};
use rp_store::tls::KeyType;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct X509Error(pub String);

fn error(context: &str, e: impl std::fmt::Display) -> X509Error {
    X509Error(format!("{context}: {e}"))
}

/// What a chain says about its server certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainInfo {
    /// DER, server certificate first.
    pub chain: Vec<Vec<u8>>,
    /// dNSName entries of the server certificate, lowercase.
    pub names: Vec<String>,
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
    /// SHA-256 of the server certificate's SubjectPublicKeyInfo, hex: the
    /// `3 1 1` TLSA value.
    pub spki_sha256: String,
    pub key_type: Option<KeyType>,
    /// The server certificate's issuer is its own subject.
    pub self_signed: bool,
}

const OID_RSA: &str = "1.2.840.113549.1.1.1";
const OID_EC: &str = "1.2.840.10045.2.1";
const OID_P256: &str = "1.2.840.10045.3.1.7";
const OID_P384: &str = "1.3.132.0.34";

/// The type of an RSA key of `bits`, if it is one the server knows.
fn rsa_type(bits: usize) -> Option<KeyType> {
    match bits {
        2048 => Some(KeyType::Rsa2048),
        3072 => Some(KeyType::Rsa3072),
        4096 => Some(KeyType::Rsa4096),
        _ => None,
    }
}

/// A new private key, PKCS #8 DER.
pub fn generate_key(key_type: KeyType) -> Result<Vec<u8>, X509Error> {
    let key = match key_type {
        KeyType::EcdsaP256 => KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256),
        KeyType::Rsa2048 => KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048),
        KeyType::EcdsaP384 => KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384),
        KeyType::Rsa3072 => KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, rcgen::RsaKeySize::_3072),
        KeyType::Rsa4096 => KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, rcgen::RsaKeySize::_4096),
    }
    .map_err(|e| error("generating a key", e))?;
    Ok(key.serialize_der())
}

/// The key pair of a PKCS #8 key, P-256, P-384 or RSA.
fn key_pair(pkcs8: &[u8]) -> Result<KeyPair, X509Error> {
    let der = PrivatePkcs8KeyDer::from(pkcs8);
    KeyPair::from_pkcs8_der_and_sign_algo(&der, &PKCS_ECDSA_P256_SHA256)
        .or_else(|_| KeyPair::from_pkcs8_der_and_sign_algo(&der, &PKCS_ECDSA_P384_SHA384))
        .or_else(|_| KeyPair::from_pkcs8_der_and_sign_algo(&der, &PKCS_RSA_SHA256))
        .map_err(|e| error("reading the key", e))
}

/// The type of a PKCS #8 key, if it is one of [`KeyType`].
pub fn key_type(pkcs8: &[u8]) -> Option<KeyType> {
    let key = key_pair(pkcs8).ok()?;
    if key.algorithm() == &PKCS_ECDSA_P256_SHA256 {
        Some(KeyType::EcdsaP256)
    } else if key.algorithm() == &PKCS_ECDSA_P384_SHA384 {
        Some(KeyType::EcdsaP384)
    } else {
        use aws_lc_rs::signature::KeyPair as _;
        let rsa = aws_lc_rs::rsa::KeyPair::from_pkcs8(pkcs8).ok()?;
        rsa_modulus_bits(rsa.public_key().as_ref()).and_then(rsa_type)
    }
}

/// A CSR (DER) for `names` signed with `pkcs8`; the first name is the
/// subject's common name.
pub fn csr(pkcs8: &[u8], names: &[String]) -> Result<Vec<u8>, X509Error> {
    let first = names
        .first()
        .ok_or_else(|| X509Error("a CSR needs a name".into()))?;
    let key = key_pair(pkcs8)?;
    let mut params = CertificateParams::new(names.to_vec()).map_err(|e| error("the names", e))?;
    params
        .distinguished_name
        .push(DnType::CommonName, first.as_str());
    let request = params
        .serialize_request(&key)
        .map_err(|e| error("signing the CSR", e))?;
    Ok(request.der().to_vec())
}

fn unix(time: x509_cert::time::Time) -> i64 {
    i64::try_from(time.to_unix_duration().as_secs()).unwrap_or(i64::MAX)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What one certificate says about itself (`rp-net` reads served chains
/// through this, so X.509 parsing stays in this crate and `rp-crypto`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertFacts {
    /// dNSName entries, lowercase, in order.
    pub names: Vec<String>,
    /// Every subjectAltName entry, of any kind.
    pub san_entries: usize,
    pub not_before: i64,
    pub not_after: i64,
    /// The RFC 8737 `acmeIdentifier` extension: (critical, digest).
    pub acme_identifier: Option<(bool, Vec<u8>)>,
    /// The issuer's name and the serial number, both DER: how a CMS
    /// signature names its signer (RFC 5652 10.2.4).
    pub issuer_der: Vec<u8>,
    pub serial_der: Vec<u8>,
    /// The issuer's name is the certificate's own subject. The signature is
    /// not checked.
    pub self_signed: bool,
}

const OID_ACME_IDENTIFIER: &str = "1.3.6.1.5.5.7.1.31";

/// Reads one DER certificate. A subjectAltName that does not decode is an
/// error, not an empty list.
pub fn certificate_facts(der: &[u8]) -> Result<CertFacts, X509Error> {
    let cert = Certificate::from_der(der).map_err(|e| error("reading the certificate", e))?;
    let tbs = cert.tbs_certificate();
    let (names, san_entries) = match tbs.get_extension::<SubjectAltName>() {
        Ok(Some((_, san))) => (
            san.0
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DnsName(dns) => Some(dns.as_str().to_ascii_lowercase()),
                    _ => None,
                })
                .collect(),
            san.0.len(),
        ),
        Ok(None) => (Vec::new(), 0),
        Err(e) => return Err(error("reading subjectAltName", e)),
    };
    let acme_identifier = tbs.extensions().and_then(|extensions| {
        let found = extensions
            .iter()
            .find(|ext| ext.extn_id.to_string() == OID_ACME_IDENTIFIER)?;
        let inner =
            x509_cert::der::asn1::OctetString::from_der(found.extn_value.as_bytes()).ok()?;
        Some((found.critical, inner.as_bytes().to_vec()))
    });
    Ok(CertFacts {
        names,
        san_entries,
        not_before: unix(tbs.validity().not_before),
        not_after: unix(tbs.validity().not_after),
        acme_identifier,
        issuer_der: tbs
            .issuer()
            .to_der()
            .map_err(|e| error("encoding the issuer", e))?,
        serial_der: tbs
            .serial_number()
            .to_der()
            .map_err(|e| error("encoding the serial number", e))?,
        self_signed: tbs.issuer() == tbs.subject(),
    })
}

/// Parses a PEM chain, server certificate first.
pub fn parse_chain(pem: &str) -> Result<ChainInfo, X509Error> {
    let certs =
        Certificate::load_pem_chain(pem.as_bytes()).map_err(|e| error("reading the chain", e))?;
    let server = certs
        .first()
        .ok_or_else(|| X509Error("the chain holds no certificate".into()))?;
    let chain = certs
        .iter()
        .map(|c| c.to_der().map_err(|e| error("encoding the chain", e)))
        .collect::<Result<Vec<_>, _>>()?;
    let tbs = server.tbs_certificate();

    let mut names = Vec::new();
    if let Ok(Some((_, san))) = tbs.get_extension::<SubjectAltName>() {
        for name in san.0 {
            if let GeneralName::DnsName(dns) = name {
                let dns = dns.as_str().to_ascii_lowercase();
                if !names.contains(&dns) {
                    names.push(dns);
                }
            }
        }
    }

    let issuer = tbs
        .issuer()
        .iter_rdn()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|rdn| rdn.to_string())
        .collect::<Vec<_>>()
        .join(", ");

    let spki = tbs.subject_public_key_info();
    let spki_der = spki.to_der().map_err(|e| error("encoding the key", e))?;
    let algorithm = spki.algorithm.oid.to_string();
    let key_type = if algorithm == OID_EC {
        let curve = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.decode_as::<x509_cert::der::asn1::ObjectIdentifier>().ok())
            .map(|oid| oid.to_string());
        match curve.as_deref() {
            Some(OID_P256) => Some(KeyType::EcdsaP256),
            Some(OID_P384) => Some(KeyType::EcdsaP384),
            _ => None,
        }
    } else if algorithm == OID_RSA {
        rsa_modulus_bits(spki.subject_public_key.raw_bytes()).and_then(rsa_type)
    } else {
        None
    };

    Ok(ChainInfo {
        chain,
        names,
        issuer,
        not_before: unix(tbs.validity().not_before),
        not_after: unix(tbs.validity().not_after),
        spki_sha256: hex(&Sha256::digest(&spki_der)),
        key_type,
        self_signed: tbs.issuer() == tbs.subject(),
    })
}

/// The size of an RSAPublicKey's modulus (DER), in significant bits: a
/// 3071-bit modulus takes 384 bytes, as a 3072-bit one does. Both the key
/// and the certificate are typed through it.
fn rsa_modulus_bits(der: &[u8]) -> Option<usize> {
    use x509_cert::der::asn1::UintRef;
    use x509_cert::der::{Reader, SliceReader};
    let mut reader = SliceReader::new(der).ok()?;
    let bits = reader
        .sequence(|seq: &mut SliceReader<'_>| {
            let n: UintRef<'_> = seq.decode()?;
            let _e: UintRef<'_> = seq.decode()?;
            // Without its leading zero bytes.
            let bytes = n.as_bytes();
            let first = bytes.first().copied().unwrap_or(0);
            Ok::<_, x509_cert::der::Error>(
                (bytes.len() * 8).saturating_sub(first.leading_zeros() as usize),
            )
        })
        .ok()?;
    Some(bits)
}

/// The SubjectPublicKeyInfo of a chain's server certificate, as algorithm
/// OID and key bits.
fn server_key(chain: &ChainInfo) -> Option<(String, Vec<u8>)> {
    let cert = Certificate::from_der(chain.chain.first()?).ok()?;
    let spki = cert.tbs_certificate().subject_public_key_info();
    Some((
        spki.algorithm.oid.to_string(),
        spki.subject_public_key.raw_bytes().to_vec(),
    ))
}

/// Whether `pkcs8` is the private key of the chain's server certificate.
pub fn key_matches(chain: &ChainInfo, pkcs8: &[u8]) -> bool {
    let (Some((algorithm, bits)), Ok(key)) = (server_key(chain), key_pair(pkcs8)) else {
        return false;
    };
    let expected = if key.algorithm() == &PKCS_ECDSA_P256_SHA256
        || key.algorithm() == &PKCS_ECDSA_P384_SHA384
    {
        OID_EC
    } else {
        OID_RSA
    };
    algorithm == expected && bits == key.public_key_raw()
}

/// A private key from PEM (PKCS #8, PKCS #1 or SEC1), as PKCS #8 DER.
pub fn key_from_pem(pem: &str) -> Result<Vec<u8>, X509Error> {
    let key =
        PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|e| error("reading the key", e))?;
    let pkcs8 = match key {
        PrivateKeyDer::Pkcs8(der) => der.secret_pkcs8_der().to_vec(),
        PrivateKeyDer::Pkcs1(der) => {
            use aws_lc_rs::encoding::AsDer;
            let rsa = aws_lc_rs::rsa::KeyPair::from_der(der.secret_pkcs1_der())
                .map_err(|e| error("reading the RSA key", e))?;
            let encoded: aws_lc_rs::encoding::Pkcs8V1Der<'_> =
                rsa.as_der().map_err(|e| error("encoding the RSA key", e))?;
            encoded.as_ref().to_vec()
        }
        PrivateKeyDer::Sec1(der) => {
            let ec = [
                &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                &aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1_SIGNING,
            ]
            .into_iter()
            .find_map(|curve| {
                aws_lc_rs::signature::EcdsaKeyPair::from_private_key_der(
                    curve,
                    der.secret_sec1_der(),
                )
                .ok()
            })
            .ok_or_else(|| {
                X509Error("reading the EC key: only P-256 and P-384 are supported".into())
            })?;
            ec.to_pkcs8v1()
                .map_err(|e| error("encoding the EC key", e))?
                .as_ref()
                .to_vec()
        }
        _ => return Err(X509Error("unsupported key format".into())),
    };
    key_pair(&pkcs8)?;
    Ok(pkcs8)
}

fn offset(unix: i64) -> Result<time::OffsetDateTime, X509Error> {
    time::OffsetDateTime::from_unix_timestamp(unix).map_err(|e| error("the time", e))
}

/// A self-signed certificate for `names` with `pkcs8`, valid `days` from
/// `now`, as a PEM chain.
pub fn self_signed(
    pkcs8: &[u8],
    names: &[String],
    now: i64,
    days: i64,
) -> Result<String, X509Error> {
    let first = names
        .first()
        .ok_or_else(|| X509Error("a certificate needs a name".into()))?;
    let key = key_pair(pkcs8)?;
    let mut params = CertificateParams::new(names.to_vec()).map_err(|e| error("the names", e))?;
    params
        .distinguished_name
        .push(DnType::CommonName, first.as_str());
    params.not_before = offset(now)?;
    params.not_after = offset(now.saturating_add(days.saturating_mul(86_400)))?;
    let cert = params
        .self_signed(&key)
        .map_err(|e| error("signing the certificate", e))?;
    Ok(cert.pem())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::PublicKeyData;
    use std::sync::OnceLock;

    const NOW: i64 = 1_796_083_200; // 2026-12-01

    fn names() -> Vec<String> {
        vec!["mail.example.org".into(), "autoconfig.example.org".into()]
    }

    fn ec() -> Vec<u8> {
        generate_key(KeyType::EcdsaP256).unwrap()
    }

    fn rsa() -> &'static [u8] {
        static KEY: OnceLock<Vec<u8>> = OnceLock::new();
        KEY.get_or_init(|| generate_key(KeyType::Rsa2048).unwrap())
    }

    fn pem(label: &str, der: &[u8]) -> String {
        use base64::Engine;
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        )
    }

    #[test]
    fn generates_both_key_types() {
        let p256 = ec();
        assert_eq!(key_type(&p256), Some(KeyType::EcdsaP256));
        assert_eq!(key_type(rsa()), Some(KeyType::Rsa2048));
        assert_ne!(ec(), p256, "every key is new");
    }

    #[test]
    fn csr_names_the_key_and_the_names() {
        for key in [ec(), rsa().to_vec()] {
            let der = csr(&key, &names()).unwrap();
            let request = x509_cert::request::CertReq::from_der(&der).unwrap();
            let spki = &request.info.public_key;
            let (algorithm, bits) = (
                spki.algorithm.oid.to_string(),
                spki.subject_public_key.raw_bytes().to_vec(),
            );
            let pair = key_pair(&key).unwrap();
            assert_eq!(bits, pair.public_key_raw());
            assert!(algorithm == OID_EC || algorithm == OID_RSA);
            let subject = request.info.subject.to_string();
            assert_eq!(subject, "CN=mail.example.org");
        }
        assert!(csr(&ec(), &[]).is_err());
        assert!(csr(b"not a key", &names()).is_err());
    }

    #[test]
    fn self_signed_parses_back() {
        let key = ec();
        let pem = self_signed(&key, &names(), NOW, 365).unwrap();
        let info = parse_chain(&pem).unwrap();
        assert_eq!(info.names, names());
        assert_eq!(info.not_before, NOW);
        assert_eq!(info.not_after, NOW + 365 * 86_400);
        assert_eq!(info.issuer, "CN=mail.example.org");
        assert_eq!(info.key_type, Some(KeyType::EcdsaP256));
        assert_eq!(info.chain.len(), 1);
        assert_eq!(info.spki_sha256.len(), 64);
        assert!(key_matches(&info, &key));
        assert!(!key_matches(&info, &ec()));
        assert!(!key_matches(&info, rsa()));
        assert!(!key_matches(&info, b"junk"));
    }

    #[test]
    fn parses_a_chain_with_an_issuer() {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name.push(DnType::CountryName, "US");
        ca.distinguished_name
            .push(DnType::OrganizationName, "Let's Encrypt");
        ca.distinguished_name.push(DnType::CommonName, "E7");
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca, ca_key);

        let key = rsa();
        let pair = key_pair(key).unwrap();
        let mut leaf = CertificateParams::new(vec!["MAIL.Example.org".to_string()]).unwrap();
        leaf.not_before = offset(NOW).unwrap();
        leaf.not_after = offset(NOW + 90 * 86_400).unwrap();
        let leaf = leaf.signed_by(&pair, &issuer).unwrap();

        let chain = format!("{}{}", leaf.pem(), ca_cert.pem());
        let info = parse_chain(&chain).unwrap();
        assert_eq!(info.chain.len(), 2);
        assert_eq!(info.chain[0], leaf.der().to_vec());
        assert_eq!(info.names, vec!["mail.example.org".to_string()]);
        // rcgen orders the attributes itself; the parts and the separator
        // are what matter.
        let mut parts: Vec<&str> = info.issuer.split(", ").collect();
        parts.sort_unstable();
        assert_eq!(parts, ["C=US", "CN=E7", "O=Let's Encrypt"]);
        assert_eq!(info.key_type, Some(KeyType::Rsa2048));
        assert_eq!(
            info.spki_sha256,
            hex(&Sha256::digest(pair.subject_public_key_info()))
        );
        assert!(key_matches(&info, key));
        assert!(!key_matches(&info, &ec()));
    }

    #[test]
    fn refuses_what_is_not_a_chain() {
        assert!(parse_chain("").is_err());
        assert!(parse_chain("hello").is_err());
        assert!(parse_chain(&pem("CERTIFICATE", b"\x30\x03\x02\x01\x01")).is_err());
    }

    #[test]
    fn reads_keys_in_three_formats() {
        // PKCS #8.
        let key = ec();
        assert_eq!(key_from_pem(&pem("PRIVATE KEY", &key)).unwrap(), key);
        assert_eq!(
            key_from_pem(&pem("PRIVATE KEY", rsa())).unwrap(),
            rsa().to_vec()
        );

        // PKCS #1: the RSA key as RSAPrivateKey.
        // PrivateKeyInfo { version, algorithm, privateKey OCTET STRING }:
        // the OCTET STRING holds the RSAPrivateKey.
        let pkcs1 = pkcs8_inner(rsa());
        let from_pkcs1 = key_from_pem(&pem("RSA PRIVATE KEY", &pkcs1)).unwrap();
        let info = parse_chain(&self_signed(rsa(), &names(), NOW, 1).unwrap()).unwrap();
        assert!(key_matches(&info, &from_pkcs1));

        // SEC1: the EC key as ECPrivateKey.
        let sec1 = {
            use aws_lc_rs::encoding::AsDer;
            let pair = aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(
                &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                &key,
            )
            .unwrap();
            let der: aws_lc_rs::encoding::EcPrivateKeyRfc5915Der<'_> =
                pair.private_key().as_der().unwrap();
            der.as_ref().to_vec()
        };
        let from_sec1 = key_from_pem(&pem("EC PRIVATE KEY", &sec1)).unwrap();
        let info = parse_chain(&self_signed(&key, &names(), NOW, 1).unwrap()).unwrap();
        assert!(key_matches(&info, &from_sec1));

        assert!(key_from_pem("").is_err());
        assert!(key_from_pem(&pem("PRIVATE KEY", b"junk")).is_err());
    }

    /// P-384 and RSA 3072/4096 keys, as certbot makes them, read from PEM
    /// (PKCS #8 and, for P-384, SEC1), typed, and matched with their
    /// certificates.
    #[test]
    fn p384_and_larger_rsa_keys_are_read() {
        let p384 = generate_key(KeyType::EcdsaP384).unwrap();
        assert_eq!(key_type(&p384), Some(KeyType::EcdsaP384));
        let info = parse_chain(&self_signed(&p384, &names(), NOW, 1).unwrap()).unwrap();
        assert_eq!(info.key_type, Some(KeyType::EcdsaP384));
        assert!(key_matches(&info, &p384));
        let sec1 = {
            use aws_lc_rs::encoding::AsDer;
            let pair = aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(
                &aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1_SIGNING,
                &p384,
            )
            .unwrap();
            let der: aws_lc_rs::encoding::EcPrivateKeyRfc5915Der<'_> =
                pair.private_key().as_der().unwrap();
            der.as_ref().to_vec()
        };
        let from_sec1 = key_from_pem(&pem("EC PRIVATE KEY", &sec1)).unwrap();
        assert_eq!(key_type(&from_sec1), Some(KeyType::EcdsaP384));
        assert!(key_matches(&info, &from_sec1));
        for (key_type_wanted, _bits) in [(KeyType::Rsa3072, 3072), (KeyType::Rsa4096, 4096)] {
            let rsa = generate_key(key_type_wanted).unwrap();
            assert_eq!(key_type(&rsa), Some(key_type_wanted));
            let info = parse_chain(&self_signed(&rsa, &names(), NOW, 1).unwrap()).unwrap();
            assert_eq!(info.key_type, Some(key_type_wanted));
            assert!(key_matches(&info, &rsa));
        }
    }

    /// An RSAPublicKey (DER) whose modulus has exactly `bits` bits: a test
    /// value, not a key.
    fn public_key_of_bits(bits: usize) -> Vec<u8> {
        use x509_cert::der::Encode;
        use x509_cert::der::asn1::UintRef;
        let mut modulus = vec![0xff_u8; bits.div_ceil(8)];
        modulus[0] = 0xff >> ((8 - bits % 8) % 8);
        let n = UintRef::new(&modulus).unwrap();
        let e = UintRef::new(&[1, 0, 1]).unwrap();
        let mut body = n.to_der().unwrap();
        body.extend(e.to_der().unwrap());
        let mut der = vec![0x30, 0x82, (body.len() >> 8) as u8, body.len() as u8];
        der.extend(body);
        der
    }

    /// CodeRabbit 4934783099: RSA sizes count the modulus's significant
    /// bits, not its bytes: one bit short of a known size is no known
    /// size.
    #[test]
    fn rsa_sizes_count_significant_bits() {
        for (bits, wanted) in [
            (2047, None),
            (2048, Some(KeyType::Rsa2048)),
            (3071, None),
            (3072, Some(KeyType::Rsa3072)),
            (4095, None),
            (4096, Some(KeyType::Rsa4096)),
        ] {
            let der = public_key_of_bits(bits);
            assert_eq!(rsa_modulus_bits(&der), Some(bits));
            assert_eq!(
                rsa_modulus_bits(&der).and_then(rsa_type),
                wanted,
                "{bits} bits"
            );
        }
        // A generated key, typed through its public key.
        let rsa = generate_key(KeyType::Rsa2048).unwrap();
        assert_eq!(key_type(&rsa), Some(KeyType::Rsa2048));
    }

    /// The privateKey OCTET STRING of a PKCS #8 PrivateKeyInfo.
    fn pkcs8_inner(der: &[u8]) -> Vec<u8> {
        use x509_cert::der::asn1::{AnyRef, OctetStringRef};
        use x509_cert::der::{Reader, SliceReader};
        let mut outer = SliceReader::new(der).unwrap();
        outer
            .sequence(|seq: &mut SliceReader<'_>| {
                let _version: u8 = seq.decode()?;
                let _algorithm: AnyRef<'_> = seq.decode()?;
                let key: &OctetStringRef = seq.decode()?;
                Ok::<_, x509_cert::der::Error>(key.as_bytes().to_vec())
            })
            .unwrap()
    }
}
