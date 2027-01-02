//! TLS for outgoing connections.
//!
//! Policy for MX delivery is opportunistic (RFC 7435, like Postfix's
//! `smtp_tls_security_level = may`): use STARTTLS whenever it is offered,
//! check the certificate against the web PKI and trace the result, but
//! deliver over unverified TLS when the check fails. Most MX hosts present
//! certificates that do not name them, and refusing those would only push
//! the mail to plaintext. A handshake that fails outright is retried once
//! without post-quantum groups ([`crate::client`]), then once without TLS. An attacker on the path can always strip STARTTLS; only an
//! authenticated policy can stop that, which is what MTA-STS (RFC 8461) and
//! DANE (RFC 7672) provide.
//!
//! DANE is decided per MX host from DNSSEC-signed TLSA records
//! ([`crate::dane`]) and takes precedence. MTA-STS ([`crate::sts`]) is per
//! destination domain: it comes in through [`TlsPolicySource`] as
//! [`TlsPolicy::Sts`] and decides for the hosts DANE does not cover.
//!
//! Smarthosts carry credentials, so they always require TLS with a
//! verified certificate.

use async_trait::async_trait;
use rp_dane::DaneVerifier;
use rp_tls::Groups;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::sync::{Arc, Mutex};
use tokio_rustls::TlsConnector;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsPolicy {
    /// STARTTLS when offered; certificate checked and traced, not enforced.
    Opportunistic,
    /// TLS with a certificate valid for the host name, or no delivery.
    Required,
    /// The domain's MTA-STS policy, in `enforce` or `testing` mode (RFC
    /// 8461). Enforced: only the MX hosts it names, and as `Required`.
    /// Testing: as `Opportunistic`, and what would have failed is logged.
    Sts(Arc<crate::sts::Policy>),
}

/// Decides the TLS policy for a destination domain: [`crate::sts::MtaSts`]
/// in production, [`OpportunisticForAll`] where MTA-STS is switched off.
#[async_trait]
pub trait TlsPolicySource: Send + Sync + 'static {
    async fn policy(&self, domain: &str) -> TlsPolicy;
}

pub struct OpportunisticForAll;

#[async_trait]
impl TlsPolicySource for OpportunisticForAll {
    async fn policy(&self, _: &str) -> TlsPolicy {
        TlsPolicy::Opportunistic
    }
}

/// The web PKI roots shipped with the binary, so delivery does not depend
/// on the host's certificate store.
pub fn default_roots() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// The certificate check's result for one connection: `None` until the
/// handshake gets there, then `Ok` or the reason it failed.
pub(crate) type Verification = Arc<Mutex<Option<Result<(), String>>>>;

/// Runs the real check, records its result and, unless enforcing, accepts
/// the certificate anyway. Handshake signatures are always checked, so the
/// session is bound to the presented key either way.
#[derive(Debug)]
struct Recording {
    inner: Arc<dyn ServerCertVerifier>,
    enforce: bool,
    result: Verification,
}

/// A failed check in words: rustls shows errors of its own kind well, and
/// those of other verifiers (DANE's) only as a debug dump.
fn describe(error: &rustls::Error) -> String {
    match error {
        rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other)) => {
            other.0.to_string()
        }
        other => other.to_string(),
    }
}

impl ServerCertVerifier for Recording {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let checked = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        if let Ok(mut slot) = self.result.lock() {
            *slot = Some(checked.as_ref().map(|_| ()).map_err(describe));
        }
        match checked {
            Ok(verified) => Ok(verified),
            Err(error) if self.enforce => Err(error),
            Err(_) => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// How one connection checks the server's certificate.
pub(crate) enum Check<'a> {
    /// Against the web PKI roots for the host name; enforced or only
    /// recorded.
    WebPki {
        roots: Arc<RootCertStore>,
        enforce: bool,
    },
    /// Against TLSA records, always enforced.
    Dane(&'a crate::dane::DaneTarget),
}

impl Check<'_> {
    /// Whether a certificate that fails the check ends the handshake.
    pub(crate) fn enforced(&self) -> bool {
        match self {
            Self::WebPki { enforce, .. } => *enforce,
            Self::Dane(_) => true,
        }
    }
}

/// A connector for one connection, and where its certificate check lands.
pub(crate) fn connector(
    check: Check<'_>,
    groups: Groups,
) -> anyhow::Result<(TlsConnector, Verification)> {
    let provider = rp_tls::provider();
    let (inner, enforce): (Arc<dyn ServerCertVerifier>, bool) = match check {
        Check::WebPki { roots, enforce } => (
            WebPkiServerVerifier::builder_with_provider(roots, provider.clone()).build()?,
            enforce,
        ),
        Check::Dane(target) => (
            Arc::new(DaneVerifier::new(
                &target.records,
                target.names.clone(),
                provider.clone(),
            )),
            true,
        ),
    };
    let result = Verification::default();
    let verifier = Recording {
        inner,
        enforce,
        result: result.clone(),
    };
    let config = rp_tls::client_builder_offering(groups)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok((TlsConnector::from(Arc::new(config)), result))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deliveries offer the post-quantum group of `rp-tls` first.
    #[test]
    fn deliveries_offer_the_hybrid_group_first() {
        let roots = Arc::new(RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        });
        let check = Check::WebPki {
            roots,
            enforce: false,
        };
        let (connector, _) = connector(check, Groups::PostQuantum).unwrap();
        let groups = &connector.config().crypto_provider().kx_groups;
        assert_eq!(groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
        assert!(
            groups
                .iter()
                .any(|group| group.name() == rustls::NamedGroup::MLKEM1024)
        );
    }
}
