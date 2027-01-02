//! The TLS policy of the process (docs/tls.md): every listener and every
//! client of ours builds its configuration here.
//!
//! The rules:
//!
//! 1. Only TLS 1.3 and 1.2, and only suites with an ephemeral key exchange
//!    and an AEAD cipher: no CBC, RC4, 3DES, static RSA or SHA-1 suites.
//! 2. Post-quantum first. Our clients send a key share for the hybrid
//!    X25519MLKEM768, so a server that knows it needs no second round trip.
//!    This also holds for the clients that libraries build for themselves
//!    (reqwest, `object_store`, sqlx), through rustls's
//!    `prefer-post-quantum` feature.
//! 3. A peer that only speaks ML-KEM-1024, as CNSA 2.0 asks, can connect.
//! 4. Our servers choose AES-256 whenever the client offers it, whatever
//!    order the client lists its suites in.
//! 5. A peer without post-quantum key exchange still connects, over an
//!    elliptic curve: mail that cannot use TLS would go in plaintext.
//! 6. [`Groups::Classical`] offers no post-quantum group at all. It is only
//!    for a second try with a peer that failed the first handshake: the
//!    hybrid key share makes the ClientHello larger than one TCP segment,
//!    and some old servers and middleboxes cannot take that.
//!
//! A server takes the first group of the client's list that it supports
//! (rustls has no setting for it), so a client that lists a curve first gets
//! the curve. `clippy.toml` keeps other code from building configurations.

// The one place that may (clippy.toml).
#![allow(clippy::disallowed_methods)]

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::server::ResolvesServerCert;
use rustls::{ClientConfig, ConfigBuilder, ServerConfig, WantsVerifier};
use std::sync::{Arc, OnceLock};

/// What a client offers for the key exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Groups {
    /// Everything we support, post-quantum first.
    PostQuantum,
    /// Elliptic curves only (rule 6).
    Classical,
}

/// The key exchange groups, most wanted first. A client sends its key share
/// for the first one.
static KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::SECP256R1MLKEM768,
    kx_group::MLKEM1024,
    kx_group::X25519,
    kx_group::SECP256R1,
    kx_group::SECP384R1,
];

/// The groups of [`Groups::Classical`].
static CLASSICAL_KX_GROUPS: &[&dyn SupportedKxGroup] =
    &[kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];

/// The one crypto provider of the process (`aws-lc-rs`).
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            Arc::new(CryptoProvider {
                kx_groups: KX_GROUPS.to_vec(),
                // rustls's defaults keep rule 1, AES-256 first.
                ..aws_lc_rs::default_provider()
            })
        })
        .clone()
}

/// A server configuration without client certificates that serves what
/// `certificates` resolves.
pub fn server_config(
    certificates: Arc<dyn ResolvesServerCert>,
) -> Result<ServerConfig, rustls::Error> {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(certificates);
    // Rule 4: browsers list AES-128 first.
    config.ignore_client_order = true;
    Ok(config)
}

/// The start of a client configuration; the caller says how to check the
/// server's certificate.
pub fn client_builder() -> Result<ConfigBuilder<ClientConfig, WantsVerifier>, rustls::Error> {
    client_builder_offering(Groups::PostQuantum)
}

/// [`client_builder`] with a choice of key exchange groups.
pub fn client_builder_offering(
    groups: Groups,
) -> Result<ConfigBuilder<ClientConfig, WantsVerifier>, rustls::Error> {
    let provider = match groups {
        Groups::PostQuantum => provider(),
        Groups::Classical => Arc::new(CryptoProvider {
            kx_groups: CLASSICAL_KX_GROUPS.to_vec(),
            ..(*provider()).clone()
        }),
    };
    ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions()
}

#[cfg(test)]
mod tests;
