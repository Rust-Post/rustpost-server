use super::*;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    CipherSuite, ClientConnection, HandshakeKind, NamedGroup, ProtocolVersion, RootCertStore,
    ServerConnection, SupportedCipherSuite, SupportedProtocolVersion,
};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

const HOST: &str = "mail.example.org";

/// Our server configuration with a fresh certificate, and who trusts it.
fn server() -> (ServerConfig, RootCertStore) {
    let made = rcgen::generate_simple_self_signed(vec![HOST.to_owned()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
    let chain = vec![made.cert.der().clone()];
    let mut roots = RootCertStore::empty();
    roots.add(chain[0].clone()).unwrap();
    let certified = CertifiedKey::from_der(chain, key, &provider()).unwrap();
    let config = server_config(Arc::new(SingleCertAndKey::from(certified))).unwrap();
    (config, roots)
}

/// A peer that speaks only these groups, suites and versions.
fn peer_provider(
    groups: &[&'static dyn SupportedKxGroup],
    suites: &[SupportedCipherSuite],
) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: groups.to_vec(),
        cipher_suites: suites.to_vec(),
        ..aws_lc_rs::default_provider()
    })
}

fn peer(
    groups: &[&'static dyn SupportedKxGroup],
    suites: &[SupportedCipherSuite],
    versions: &[&'static SupportedProtocolVersion],
    roots: RootCertStore,
) -> ClientConfig {
    ClientConfig::builder_with_provider(peer_provider(groups, suites))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

#[derive(Debug, PartialEq)]
struct Agreed {
    version: ProtocolVersion,
    suite: CipherSuite,
    group: NamedGroup,
    kind: HandshakeKind,
}

fn handshake(client: ClientConfig, server: ServerConfig) -> Result<Agreed, rustls::Error> {
    let name = ServerName::try_from(HOST).unwrap();
    let mut client = ClientConnection::new(Arc::new(client), name)?;
    let mut server = ServerConnection::new(Arc::new(server))?;
    while client.is_handshaking() || server.is_handshaking() {
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).unwrap();
        }
        let mut wire = wire.as_slice();
        while !wire.is_empty() {
            server.read_tls(&mut wire).unwrap();
            server.process_new_packets()?;
        }
        let mut wire = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut wire).unwrap();
        }
        let mut wire = wire.as_slice();
        while !wire.is_empty() {
            client.read_tls(&mut wire).unwrap();
            client.process_new_packets()?;
        }
    }
    Ok(Agreed {
        version: server.protocol_version().unwrap(),
        suite: server.negotiated_cipher_suite().unwrap().suite(),
        group: server.negotiated_key_exchange_group().unwrap().name(),
        kind: server.handshake_kind().unwrap(),
    })
}

fn ours(roots: RootCertStore) -> ClientConfig {
    client_builder()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// Rule 1. The list is spelled out so that a rustls update that adds a
/// suite is looked at.
#[test]
fn only_ephemeral_aead_suites() {
    let suites: Vec<_> = provider().cipher_suites.iter().map(|s| s.suite()).collect();
    assert_eq!(
        suites,
        [
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ]
    );
}

/// Rules 2, 3 and 5: the whole list, in order. A server that follows the
/// client's order must meet every post-quantum group before the curves.
#[test]
fn post_quantum_groups_come_before_the_curves() {
    let names = |groups| {
        let config = client_builder_offering(groups)
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let groups = &config.crypto_provider().kx_groups;
        groups.iter().map(|g| g.name()).collect::<Vec<_>>()
    };
    let curves = [
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
    ];
    let all = names(Groups::PostQuantum);
    assert_eq!(
        all[..3],
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::MLKEM1024,
        ]
    );
    assert_eq!(all[3..], curves);
    assert_eq!(names(Groups::Classical), curves);
}

/// Rule 2, in one round trip: `Full`, not `FullWithHelloRetryRequest`.
#[test]
fn our_client_and_server_agree_on_the_hybrid_group_at_once() {
    let (server, roots) = server();
    assert_eq!(
        handshake(ours(roots), server).unwrap(),
        Agreed {
            version: ProtocolVersion::TLSv1_3,
            suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
            group: NamedGroup::X25519MLKEM768,
            kind: HandshakeKind::Full,
        }
    );
}

/// Rule 2 for reqwest, `object_store` and sqlx, which take rustls's default
/// provider: needs the `prefer-post-quantum` feature in the workspace.
#[test]
fn library_clients_offer_the_hybrid_group_first() {
    let first = aws_lc_rs::default_provider().kx_groups[0].name();
    assert_eq!(first, NamedGroup::X25519MLKEM768);
}

/// Rule 3, and the P-256 hybrid that FIPS clients use.
#[test]
fn a_peer_with_one_post_quantum_group_connects() {
    for group in [kx_group::MLKEM1024, kx_group::SECP256R1MLKEM768] {
        let (server, roots) = server();
        let client = peer(
            &[group],
            &[aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
            &[&rustls::version::TLS13],
            roots,
        );
        let agreed = handshake(client, server).unwrap();
        assert_eq!(agreed.group, group.name());
        assert_eq!(agreed.suite, CipherSuite::TLS13_AES_256_GCM_SHA384);
    }
}

/// Rule 3 in the other direction: our client, a CNSA 2.0 server.
#[test]
fn our_client_reaches_a_server_with_only_mlkem1024() {
    let made = rcgen::generate_simple_self_signed(vec![HOST.to_owned()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
    let mut roots = RootCertStore::empty();
    roots.add(made.cert.der().clone()).unwrap();
    let strict = peer_provider(
        &[kx_group::MLKEM1024],
        &[aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
    );
    let server = ServerConfig::builder_with_provider(strict)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key)
        .unwrap();
    let agreed = handshake(ours(roots), server).unwrap();
    assert_eq!(agreed.group, NamedGroup::MLKEM1024);
}

/// Rule 4, in TLS 1.3 and 1.2, against a client that lists AES-256 last.
#[test]
fn the_server_chooses_aes_256() {
    let mut suites = aws_lc_rs::ALL_CIPHER_SUITES.to_vec();
    suites.reverse();
    for (version, suite) in [
        (
            &rustls::version::TLS13,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
        ),
        (
            &rustls::version::TLS12,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        ),
    ] {
        let (server, roots) = server();
        let client = peer(&[kx_group::X25519], &suites, &[version], roots);
        assert_eq!(handshake(client, server).unwrap().suite, suite);
    }
}

/// Rule 5: each classical curve alone, in TLS 1.3 and 1.2, and a client
/// without AES-256.
#[test]
fn a_classical_peer_still_connects() {
    for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
        for group in [kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1] {
            let (server, roots) = server();
            let client = peer(
                &[group],
                &[
                    aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
                    aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                ],
                &[version],
                roots,
            );
            let agreed = handshake(client, server).unwrap();
            assert_eq!(agreed.group, group.name());
            assert_eq!(agreed.version, version.version);
        }
    }
}
