//! Authenticating an SMTP server by its TLSA records (RFC 7672, sections
//! 3.1 and 3.2), as a rustls certificate verifier.
//!
//! - DANE-EE(3): the server's own certificate must match. Its names and
//!   its validity dates are not looked at (section 3.1.1): the DNSSEC
//!   signature on the TLSA record is what makes it current.
//! - DANE-TA(2): a certificate of the chain the server sent must match;
//!   the server certificate must chain to it, be within its dates and
//!   carry one of the reference identifiers (section 3.2.2). The trust
//!   anchor has to be in the chain the server sends (section 3.1.2);
//!   one that is only published in DNS is not looked for elsewhere.
//!
//! Handshake signatures are always checked against the server
//! certificate, so the session is bound to the key that matched.

use crate::tlsa::{DANE_EE, DANE_TA, Tlsa};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, OtherError, RootCertStore, SignatureScheme};
use std::sync::Arc;

/// How a certificate was authenticated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Matched {
    /// By a DANE-EE record.
    EndEntity(Tlsa),
    /// By a DANE-TA record, for this reference identifier.
    TrustAnchor(Tlsa, String),
}

/// The TLSA records of one SMTP server and the names a DANE-TA
/// certificate may carry.
#[derive(Debug)]
pub struct DaneVerifier {
    records: Vec<Tlsa>,
    names: Vec<String>,
    provider: Arc<CryptoProvider>,
}

#[derive(Debug)]
struct Mismatch(String);

impl std::fmt::Display for Mismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Mismatch {}

impl DaneVerifier {
    /// `records` may hold unusable ones; they are left out. `names` are the
    /// reference identifiers for DANE-TA, best first.
    pub fn new(records: &[Tlsa], names: Vec<String>, provider: Arc<CryptoProvider>) -> Self {
        Self {
            records: records.iter().filter(|r| r.usable()).cloned().collect(),
            names,
            provider,
        }
    }

    /// The check itself: which record authenticated the chain, or why none
    /// did, in words for the delivery trace.
    pub fn check(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<Matched, String> {
        if let Some(record) = self
            .records
            .iter()
            .find(|r| r.usage == DANE_EE && r.matches(end_entity))
        {
            return Ok(Matched::EndEntity(record.clone()));
        }
        let mut why = None;
        for record in self.records.iter().filter(|r| r.usage == DANE_TA) {
            for (at, anchor) in intermediates.iter().enumerate() {
                if !record.matches(anchor) {
                    continue;
                }
                match self.chains_to(end_entity, &intermediates[..at], anchor, now) {
                    Ok(name) => return Ok(Matched::TrustAnchor(record.clone(), name)),
                    Err(error) => why = Some(error),
                }
            }
        }
        Err(why.unwrap_or_else(|| "the certificate matches no TLSA record".into()))
    }

    /// Whether `end_entity` chains to `anchor` and names one of the
    /// reference identifiers; the identifier if so.
    fn chains_to(
        &self,
        end_entity: &CertificateDer<'_>,
        between: &[CertificateDer<'_>],
        anchor: &CertificateDer<'_>,
        now: UnixTime,
    ) -> Result<String, String> {
        let mut roots = RootCertStore::empty();
        roots
            .add(anchor.clone().into_owned())
            .map_err(|e| format!("the DANE-TA certificate is unusable as an anchor: {e}"))?;
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
                .build()
                .map_err(|e| e.to_string())?;
        let mut why = "no reference identifier to check the certificate against".to_owned();
        for name in &self.names {
            let Ok(server_name) = ServerName::try_from(name.clone()) else {
                continue;
            };
            match verifier.verify_server_cert(end_entity, between, &server_name, &[], now) {
                Ok(_) => return Ok(name.clone()),
                Err(error) => {
                    why = format!(
                        "the certificate does not chain to the DANE-TA anchor for {name}: {error}"
                    );
                }
            }
        }
        Err(why)
    }
}

/// Whether a DANE sender accepts `chain` (DER, server certificate first)
/// under `records` at `now` (Unix seconds), with `names` as the reference
/// identifiers: [`DaneVerifier::check`], for a server that wants to know
/// before it serves the chain. A DANE-TA record counts only when the
/// server certificate chains to the certificate it matched, as senders
/// check it.
pub fn accepts(records: &[Tlsa], names: &[String], chain: &[Vec<u8>], now: i64) -> bool {
    static PROVIDER: std::sync::OnceLock<Arc<CryptoProvider>> = std::sync::OnceLock::new();
    let Some((end_entity, rest)) = chain.split_first() else {
        return false;
    };
    let provider = PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .clone();
    let verifier = DaneVerifier::new(records, names.to_vec(), provider);
    let end_entity = CertificateDer::from(end_entity.as_slice());
    let rest: Vec<CertificateDer<'_>> = rest
        .iter()
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();
    let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(
        u64::try_from(now).unwrap_or(0),
    ));
    verifier.check(&end_entity, &rest, now).is_ok()
}

impl ServerCertVerifier for DaneVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self.check(end_entity, intermediates, now) {
            Ok(_) => Ok(ServerCertVerified::assertion()),
            Err(why) => Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(Mismatch(why))),
            ))),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tlsa::{CERT, SHA2_256, SPKI};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use sha2::{Digest, Sha256};

    fn provider() -> Arc<CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    fn now() -> UnixTime {
        UnixTime::now()
    }

    struct Pki {
        root: CertificateDer<'static>,
        intermediate: CertificateDer<'static>,
        leaf: CertificateDer<'static>,
        /// Self-signed, with no name of the MX host, long expired.
        stale: CertificateDer<'static>,
        /// Issued by the intermediate for the MX host, long expired.
        expired: CertificateDer<'static>,
    }

    fn ca(name: &str) -> CertificateParams {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
    }

    fn pki(leaf_names: &[&str]) -> Pki {
        let root_key = KeyPair::generate().unwrap();
        let root_params = ca("Test Root");
        let root = root_params.self_signed(&root_key).unwrap();
        let root_issuer = Issuer::new(root_params, root_key);
        let mid_key = KeyPair::generate().unwrap();
        let mid_params = ca("Test Intermediate");
        let intermediate = mid_params.signed_by(&mid_key, &root_issuer).unwrap();
        let mid_issuer = Issuer::new(mid_params, mid_key);
        let leaf_key = KeyPair::generate().unwrap();
        let names = leaf_names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let leaf = CertificateParams::new(names)
            .unwrap()
            .signed_by(&leaf_key, &mid_issuer)
            .unwrap();
        let stale_key = KeyPair::generate().unwrap();
        let mut stale_params = CertificateParams::new(vec!["elsewhere.test".into()]).unwrap();
        stale_params.not_before = rcgen::date_time_ymd(2001, 1, 1);
        stale_params.not_after = rcgen::date_time_ymd(2002, 1, 1);
        let stale = stale_params.self_signed(&stale_key).unwrap();
        let mut expired_params = CertificateParams::new(vec!["mx.example.test".into()]).unwrap();
        expired_params.not_before = rcgen::date_time_ymd(2001, 1, 1);
        expired_params.not_after = rcgen::date_time_ymd(2002, 1, 1);
        let expired_key = KeyPair::generate().unwrap();
        let expired = expired_params.signed_by(&expired_key, &mid_issuer).unwrap();
        Pki {
            root: root.der().clone(),
            intermediate: intermediate.der().clone(),
            leaf: leaf.der().clone(),
            stale: stale.der().clone(),
            expired: expired.der().clone(),
        }
    }

    fn record(usage: u8, selector: u8, cert: &[u8]) -> Tlsa {
        let selected = if selector == SPKI {
            crate::tlsa::spki(cert).unwrap()
        } else {
            cert
        };
        Tlsa {
            usage,
            selector,
            matching: SHA2_256,
            data: Sha256::digest(selected).to_vec(),
        }
    }

    fn verifier(records: &[Tlsa], names: &[&str]) -> DaneVerifier {
        DaneVerifier::new(
            records,
            names.iter().map(|n| n.to_string()).collect(),
            provider(),
        )
    }

    #[test]
    fn dane_ee_ignores_names_and_expiry() {
        let pki = pki(&["mx.example.test"]);
        let ee = record(DANE_EE, SPKI, &pki.stale);
        let check =
            verifier(std::slice::from_ref(&ee), &["mx.example.test"]).check(&pki.stale, &[], now());
        assert_eq!(check, Ok(Matched::EndEntity(ee)));
        // A full-certificate record works the same way.
        let full = record(DANE_EE, CERT, &pki.stale);
        assert!(verifier(&[full], &[]).check(&pki.stale, &[], now()).is_ok());
        // The key is what counts: another certificate fails.
        let other = record(DANE_EE, SPKI, &pki.leaf);
        let check = verifier(&[other], &["mx.example.test"]).check(&pki.stale, &[], now());
        assert_eq!(check, Err("the certificate matches no TLSA record".into()));
    }

    #[test]
    fn dane_ta_chains_to_the_anchor_and_checks_the_name() {
        let pki = pki(&["mx.example.test"]);
        let chain = [pki.intermediate.clone(), pki.root.clone()];
        for anchor in [&pki.intermediate, &pki.root] {
            for selector in [CERT, SPKI] {
                let ta = record(DANE_TA, selector, anchor);
                let names = ["mx.example.test", "example.test"];
                assert_eq!(
                    verifier(std::slice::from_ref(&ta), &names).check(&pki.leaf, &chain, now()),
                    Ok(Matched::TrustAnchor(ta.clone(), "mx.example.test".into()))
                );
                // The second reference identifier is enough.
                let names = ["other.example.test", "mx.example.test"];
                assert!(
                    verifier(std::slice::from_ref(&ta), &names)
                        .check(&pki.leaf, &chain, now())
                        .is_ok()
                );
                // A name the certificate does not carry fails.
                let names = ["other.example.test"];
                let check = verifier(&[ta], &names).check(&pki.leaf, &chain, now());
                assert!(
                    check
                        .as_ref()
                        .is_err_and(|e| e.contains("other.example.test")),
                    "{check:?}"
                );
            }
        }
    }

    #[test]
    fn dane_ta_needs_the_anchor_in_the_chain_and_a_matching_record() {
        let pki = pki(&["mx.example.test"]);
        let ta = record(DANE_TA, SPKI, &pki.root);
        let names = ["mx.example.test"];
        // The server left the anchor out of its chain.
        let check = verifier(std::slice::from_ref(&ta), &names).check(
            &pki.leaf,
            std::slice::from_ref(&pki.intermediate),
            now(),
        );
        assert_eq!(check, Err("the certificate matches no TLSA record".into()));
        // A DANE-TA record never matches the server certificate itself.
        let leaf_as_ta = record(DANE_TA, SPKI, &pki.leaf);
        assert!(
            verifier(&[leaf_as_ta], &names)
                .check(
                    &pki.leaf,
                    &[pki.intermediate.clone(), pki.root.clone()],
                    now()
                )
                .is_err()
        );
        // An expired server certificate fails under DANE-TA, and passes
        // under DANE-EE.
        let chain = [pki.intermediate.clone(), pki.root.clone()];
        let check = verifier(std::slice::from_ref(&ta), &names).check(&pki.expired, &chain, now());
        assert!(check.is_err(), "{check:?}");
        let ee = record(DANE_EE, SPKI, &pki.expired);
        assert!(
            verifier(&[ta, ee], &names)
                .check(&pki.expired, &chain, now())
                .is_ok()
        );
    }

    #[test]
    fn accepts_needs_the_server_certificate_to_chain_to_a_dane_ta_match() {
        let other = pki(&["mx.example.test"]);
        let pki = pki(&["mx.example.test"]);
        let names = ["mx.example.test".to_owned()];
        let at = i64::try_from(now().as_secs()).unwrap();
        let ta = record(DANE_TA, SPKI, &pki.intermediate);
        let good = [pki.leaf.to_vec(), pki.intermediate.to_vec()];
        assert!(accepts(std::slice::from_ref(&ta), &names, &good, at));
        // The matching certificate is there, but the server certificate
        // was issued by another CA: a sender refuses it.
        let mixed = [other.leaf.to_vec(), pki.intermediate.to_vec()];
        assert!(ta.matches_chain(&mixed));
        assert!(!accepts(std::slice::from_ref(&ta), &names, &mixed, at));
        // DANE-EE matches the server certificate alone.
        let ee = record(DANE_EE, CERT, &other.leaf);
        assert!(accepts(&[ee], &names, &mixed, at));
        assert!(!accepts(&[ta], &names, &[], at));
    }

    #[test]
    fn unusable_records_never_authenticate() {
        let pki = pki(&["mx.example.test"]);
        let mut pkix = record(DANE_EE, SPKI, &pki.leaf);
        pkix.usage = crate::tlsa::PKIX_EE;
        let check = verifier(&[pkix], &["mx.example.test"]).check(&pki.leaf, &[], now());
        assert!(check.is_err());
    }
}
