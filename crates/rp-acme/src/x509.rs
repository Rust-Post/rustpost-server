//! Keys, CSRs and certificate chains, without I/O. Used by the
//! controller, the admin API (uploads, staged keys) and the certificate
//! loader. Work package A fills these in; the signatures are fixed.

use rp_store::tls::KeyType;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct X509Error(pub String);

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
}

/// A new private key, PKCS #8 DER.
pub fn generate_key(key_type: KeyType) -> Result<Vec<u8>, X509Error> {
    let _ = key_type;
    Err(X509Error("not built yet".into()))
}

/// A CSR (DER) for `names` signed with `pkcs8`; the first name is the
/// subject's common name.
pub fn csr(pkcs8: &[u8], names: &[String]) -> Result<Vec<u8>, X509Error> {
    let _ = (pkcs8, names);
    Err(X509Error("not built yet".into()))
}

/// Parses a PEM chain, server certificate first.
pub fn parse_chain(pem: &str) -> Result<ChainInfo, X509Error> {
    let _ = pem;
    Err(X509Error("not built yet".into()))
}

/// Whether `pkcs8` is the private key of the chain's server certificate.
pub fn key_matches(chain: &ChainInfo, pkcs8: &[u8]) -> bool {
    let _ = (chain, pkcs8);
    false
}

/// A private key from PEM (PKCS #8, PKCS #1 or SEC1), as PKCS #8 DER.
pub fn key_from_pem(pem: &str) -> Result<Vec<u8>, X509Error> {
    let _ = pem;
    Err(X509Error("not built yet".into()))
}

/// A self-signed certificate for `names` with `pkcs8`, valid `days` from
/// `now`, as a PEM chain.
pub fn self_signed(
    pkcs8: &[u8],
    names: &[String],
    now: i64,
    days: i64,
) -> Result<String, X509Error> {
    let _ = (pkcs8, names, now, days);
    Err(X509Error("not built yet".into()))
}
