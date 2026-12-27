//! CMS signatures (RFC 5652) with the served certificate, for Apple
//! configuration profiles (docs/autoconfig.md 5).
//!
//! The key never leaves this crate: a caller hands over the content and
//! gets back a `SignedData` that holds it. The rules:
//!
//! 1. One signature comes from one certificate. The key, the chain and the
//!    signer's name are read from the same [`Served`], so a certificate
//!    installed meanwhile cannot mix with it.
//! 2. Nothing is signed that a device is bound to distrust: a self-signed
//!    certificate, or one that is not valid now, signs nothing
//!    (`Ok(None)`), and so does a key of a kind this module has no
//!    identifier for.
//! 3. The key signs only `SignedAttributes`, never the content itself. The
//!    content reaches the signed bytes as a digest behind a fixed prefix,
//!    so whoever chooses the content (the profile by link is public)
//!    cannot make the key sign bytes that mean something in TLS.

use crate::certs::{CertError, Served};
use rustls::SignatureScheme;
use sha2::{Digest, Sha256, Sha384};
use time::OffsetDateTime;

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
/// `[0]`, constructed: `content`, `certificates` and `signedAttrs`.
const CONTEXT_0: u8 = 0xa0;

// Object identifiers, encoded.
const ID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const ID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const ID_CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const ID_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const ID_SIGNING_TIME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05];
const ID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const ID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

const NULL: &[u8] = &[0x05, 0x00];
const VERSION_1: &[u8] = &[0x02, 0x01, 0x01];

/// The schemes used, one per key kind; a P-256 key takes only the first,
/// a P-384 key only the second.
const SCHEMES: [SignatureScheme; 3] = [
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

/// One DER value: tag, length, the parts in order.
fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let mut out = Vec::with_capacity(length + 6);
    out.push(tag);
    if length < 0x80 {
        out.push(length as u8);
    } else {
        let bytes = length.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn attribute(id: &[u8], value: &[u8]) -> Vec<u8> {
    der(SEQUENCE, &[&der(OID, &[id]), &der(SET, &[value])])
}

/// `Time` (RFC 5652 11.3): UTCTime through 2049, GeneralizedTime after.
fn signing_time(now: i64) -> Result<Vec<u8>, CertError> {
    let at = OffsetDateTime::from_unix_timestamp(now).map_err(|e| CertError(e.to_string()))?;
    let year = at.year();
    let rest = format!(
        "{:02}{:02}{:02}{:02}{:02}Z",
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    );
    Ok(if (1950..2050).contains(&year) {
        der(0x17, &[format!("{:02}{rest}", year % 100).as_bytes()])
    } else {
        der(0x18, &[format!("{year:04}{rest}").as_bytes()])
    })
}

/// The content of the `SignedAttributes` SET. DER orders a SET OF by its
/// members' encodings: here by their lengths, which only grow.
fn signed_attributes(digest: &[u8], now: i64) -> Result<Vec<u8>, CertError> {
    Ok([
        attribute(ID_CONTENT_TYPE, &der(OID, &[ID_DATA])),
        attribute(ID_SIGNING_TIME, &signing_time(now)?),
        attribute(ID_MESSAGE_DIGEST, &der(OCTET_STRING, &[digest])),
    ]
    .concat())
}

/// Whether [`sign`] would sign with this certificate at `now` (rule 2).
pub(crate) fn can_sign(served: &Served, now: i64) -> bool {
    served
        .signer
        .as_ref()
        .is_some_and(|signer| !signer.self_signed)
        && (served.not_before..=served.not_after).contains(&now)
        && served.key.key.choose_scheme(&SCHEMES).is_some()
}

/// `content` in a CMS `SignedData` with the served chain, or `None` when
/// this certificate should not sign (rule 2).
pub(crate) fn sign(
    served: &Served,
    content: &[u8],
    now: i64,
) -> Result<Option<Vec<u8>>, CertError> {
    if !can_sign(served, now) {
        return Ok(None);
    }
    let (Some(id), Some(signer)) = (&served.signer, served.key.key.choose_scheme(&SCHEMES)) else {
        return Ok(None);
    };
    let (digest_id, digest, signature_algorithm) = match signer.scheme() {
        SignatureScheme::ECDSA_NISTP256_SHA256 => (
            ID_SHA256,
            Sha256::digest(content).to_vec(),
            der(SEQUENCE, &[&der(OID, &[ECDSA_SHA256])]),
        ),
        SignatureScheme::ECDSA_NISTP384_SHA384 => (
            ID_SHA384,
            Sha384::digest(content).to_vec(),
            der(SEQUENCE, &[&der(OID, &[ECDSA_SHA384])]),
        ),
        SignatureScheme::RSA_PKCS1_SHA256 => (
            ID_SHA256,
            Sha256::digest(content).to_vec(),
            der(SEQUENCE, &[&der(OID, &[RSA_ENCRYPTION]), NULL]),
        ),
        _ => return Ok(None),
    };
    let attributes = signed_attributes(&digest, now)?;
    // Signed as a SET, sent under the tag [0] (RFC 5652 5.4).
    let signature = signer
        .sign(&der(SET, &[&attributes]))
        .map_err(|e| CertError(format!("signing: {e}")))?;
    let digest_algorithm = der(SEQUENCE, &[&der(OID, &[digest_id])]);
    let signer_info = der(
        SEQUENCE,
        &[
            VERSION_1,
            &der(SEQUENCE, &[&id.issuer, &id.serial]),
            &digest_algorithm,
            &der(CONTEXT_0, &[&attributes]),
            &signature_algorithm,
            &der(OCTET_STRING, &[&signature]),
        ],
    );
    // A SET OF too, so in the order of the encodings.
    let mut certificates: Vec<&[u8]> = served.chain.iter().map(Vec::as_slice).collect();
    certificates.sort_unstable();
    certificates.dedup();
    let signed_data = der(
        SEQUENCE,
        &[
            VERSION_1,
            &der(SET, &[&digest_algorithm]),
            &der(
                SEQUENCE,
                &[
                    &der(OID, &[ID_DATA]),
                    &der(CONTEXT_0, &[&der(OCTET_STRING, &[content])]),
                ],
            ),
            &der(CONTEXT_0, &certificates),
            &der(SET, &[&signer_info]),
        ],
    );
    Ok(Some(der(
        SEQUENCE,
        &[
            &der(OID, &[ID_SIGNED_DATA]),
            &der(CONTEXT_0, &[&signed_data]),
        ],
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CertStore;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::process::Command;
    use std::sync::Arc;

    const NOW: i64 = 1_798_000_000; // 2026-12-23
    const DAY: i64 = 86_400;

    fn at(unix: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(unix).unwrap()
    }

    struct Ca {
        pem: String,
        /// The authority that signs, then its root.
        chain: Vec<CertificateDer<'static>>,
        issuer: Issuer<'static, KeyPair>,
    }

    fn authority(name: &str) -> CertificateParams {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.not_before = at(NOW - 100 * DAY);
        params.not_after = at(NOW + 1000 * DAY);
        params
    }

    /// A root, the only certificate openssl is given, and an intermediate,
    /// which it can only get from the signature.
    fn ca() -> Ca {
        let root_key = KeyPair::generate().unwrap();
        let root = authority("Test root");
        let root_cert = root.self_signed(&root_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let params = authority("Test intermediate");
        let cert = params
            .signed_by(&key, &Issuer::new(root, root_key))
            .unwrap();
        Ca {
            pem: root_cert.pem(),
            chain: vec![cert.der().clone(), root_cert.der().clone()],
            issuer: Issuer::new(params, key),
        }
    }

    fn leaf(ca: &Ca, key: &[u8]) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let pair = rp_key(key);
        let mut params = CertificateParams::new(vec!["mail.example.test".to_owned()]).unwrap();
        params.not_before = at(NOW - DAY);
        params.not_after = at(NOW + 90 * DAY);
        let cert = params.signed_by(&pair, &ca.issuer).unwrap();
        (
            [vec![cert.der().clone()], ca.chain.clone()].concat(),
            PrivatePkcs8KeyDer::from(key.to_vec()).into(),
        )
    }

    fn rp_key(pkcs8: &[u8]) -> KeyPair {
        let der = PrivatePkcs8KeyDer::from(pkcs8);
        [
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_RSA_SHA256,
            &rcgen::PKCS_ED25519,
        ]
        .into_iter()
        .find_map(|algorithm| KeyPair::from_pkcs8_der_and_sign_algo(&der, algorithm).ok())
        .unwrap()
    }

    fn store_at(ca: &Ca, key: &[u8], now: i64) -> CertStore {
        let (chain, key) = leaf(ca, key);
        CertStore::new(1, chain, key)
            .unwrap()
            .with_clock(Arc::new(move || now))
    }

    /// What `openssl cms -verify` makes of `signed`: the content, or `None`
    /// when it refuses it.
    fn openssl(signed: &[u8], ca_pem: &str) -> Option<Vec<u8>> {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        std::fs::write(path("in"), signed).unwrap();
        std::fs::write(path("ca"), ca_pem).unwrap();
        let output = Command::new("openssl")
            .args(["cms", "-verify", "-binary", "-inform", "DER"])
            .args(["-purpose", "any", "-attime", &NOW.to_string()])
            .arg("-in")
            .arg(path("in"))
            .arg("-CAfile")
            .arg(path("ca"))
            .arg("-out")
            .arg(path("out"))
            .output()
            .expect("openssl is installed");
        output
            .status
            .success()
            .then(|| std::fs::read(path("out")).unwrap())
    }

    fn keys() -> Vec<Vec<u8>> {
        use rp_store::tls::KeyType;
        [KeyType::EcdsaP256, KeyType::EcdsaP384, KeyType::Rsa2048]
            .map(|kind| rp_acme::x509::generate_key(kind).unwrap())
            .to_vec()
    }

    #[test]
    fn openssl_accepts_every_key_kind() {
        let ca = ca();
        for key in keys() {
            let store = store_at(&ca, &key, NOW);
            assert!(store.can_sign_cms());
            // Long enough for lengths of three bytes.
            for content in [&b"<plist/>\n"[..], &vec![b'x'; 70_000]] {
                let signed = store.sign_cms(content).unwrap().unwrap();
                assert_eq!(openssl(&signed, &ca.pem).as_deref(), Some(content));
                let mut altered = signed.clone();
                let start = altered
                    .windows(8)
                    .position(|window| window == &content[..8])
                    .unwrap();
                altered[start] ^= 1;
                assert_eq!(openssl(&altered, &ca.pem), None);
            }
        }
    }

    #[test]
    fn signs_only_with_a_certificate_a_device_may_trust() {
        let ca = ca();
        let key = &keys()[0];
        for (now, signs) in [
            (NOW - DAY - 1, false),
            (NOW - DAY, true),
            (NOW + 90 * DAY, true),
            (NOW + 90 * DAY + 1, false),
        ] {
            let store = store_at(&ca, key, now);
            assert_eq!(store.can_sign_cms(), signs, "{now}");
            assert_eq!(store.sign_cms(b"x").unwrap().is_some(), signs, "{now}");
        }
        let own = CertStore::self_signed(&["mail.example.test".to_owned()], NOW, 30)
            .unwrap()
            .with_clock(Arc::new(|| NOW));
        assert!(!own.can_sign_cms());
        assert_eq!(own.sign_cms(b"x").unwrap(), None);
    }

    #[test]
    fn a_new_certificate_signs_from_then_on() {
        let (old, new) = (ca(), ca());
        let keys = keys();
        let store = store_at(&old, &keys[0], NOW);
        let (chain, key) = leaf(&new, &keys[2]);
        store.install(2, chain, key).unwrap();
        let signed = store.sign_cms(b"content").unwrap().unwrap();
        assert!(openssl(&signed, &new.pem).is_some());
        assert_eq!(openssl(&signed, &old.pem), None);
    }

    #[test]
    fn a_key_of_another_kind_signs_nothing() {
        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let store = store_at(&ca(), &key.serialize_der(), NOW);
        assert!(!store.can_sign_cms());
        assert_eq!(store.sign_cms(b"x").unwrap(), None);
    }

    /// What openssl lets pass and RFC 5652 (and 3370 for RSA) fixes.
    #[test]
    fn the_parts_openssl_does_not_check() {
        let ca = ca();
        let (mut chain, key) = leaf(&ca, &keys()[2]);
        chain.push(chain[1].clone()); // sent twice by a careless [tls] file
        let store = CertStore::new(1, chain.clone(), key)
            .unwrap()
            .with_clock(Arc::new(|| NOW));
        let signed = store.sign_cms(b"content").unwrap().unwrap();
        let holds = |part: &[u8]| signed.windows(part.len()).any(|window| window == part);

        let served = store.current();
        let signer = served.signer.as_ref().unwrap();
        let name = der(SEQUENCE, &[&signer.issuer, &signer.serial]);
        assert!(holds(&[VERSION_1, &name].concat()), "SignerInfo version");
        let digests = der(SET, &[&der(SEQUENCE, &[&der(OID, &[ID_SHA256])])]);
        assert!(holds(&[VERSION_1, &digests].concat()), "SignedData version");
        assert!(holds(
            &[&der(OID, &[RSA_ENCRYPTION])[..], NULL, &[0x04]].concat()
        ));
        // 2026-12-23 04:26:40 UTC
        assert!(holds(&attribute(ID_SIGNING_TIME, b"\x17\x0d261223042640Z")));

        let mut sorted: Vec<&[u8]> = chain[..3].iter().map(|cert| cert.as_ref()).collect();
        sorted.sort_unstable();
        assert!(holds(&der(CONTEXT_0, &sorted)), "sorted, each once");
    }

    /// Rule 3. A TLS 1.2 server signs two 32-byte randoms and then its key
    /// exchange parameters, so byte 64 on would have to be chosen by the
    /// caller; it is a constant here. TLS 1.3 starts with 64 spaces.
    #[test]
    fn the_signed_bytes_have_a_fixed_prefix() {
        let prefix = |digest: &[u8]| {
            let signed = der(SET, &[&signed_attributes(digest, NOW).unwrap()]);
            signed[..signed.len() - digest.len()].to_vec()
        };
        for length in [32, 48] {
            let one = prefix(&vec![0; length]);
            assert_eq!(one, prefix(&vec![0xff; length]));
            assert_eq!(one[0], SET);
            assert_eq!(one[60..71], [&[0x06, 0x09][..], ID_MESSAGE_DIGEST].concat());
        }
    }

    #[test]
    fn times_and_lengths() {
        assert_eq!(signing_time(0).unwrap(), b"\x17\x0d700101000000Z");
        assert_eq!(
            signing_time(2_524_607_999).unwrap(),
            b"\x17\x0d491231235959Z"
        );
        assert_eq!(
            signing_time(2_524_608_000).unwrap(),
            b"\x18\x0f20500101000000Z"
        );
        for (length, header) in [
            (127, &[0x04, 0x7f][..]),
            (128, &[0x04, 0x81, 0x80]),
            (256, &[0x04, 0x82, 0x01, 0x00]),
        ] {
            let encoded = der(OCTET_STRING, &[&vec![0; length]]);
            assert_eq!(&encoded[..header.len()], header);
            assert_eq!(encoded.len(), header.len() + length);
        }
    }
}
