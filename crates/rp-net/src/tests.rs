//! The certificate store and the challenge answers, with real rustls
//! handshakes over in-memory pipes.

#![allow(clippy::disallowed_methods)] // plays the peer

use super::*;
use async_trait::async_trait;
use rp_acme::Responder;
use rp_store::tls::ChallengeKind;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

const HOST: &str = "mail.example.org";
const DAY: i64 = 86_400;
/// The tests' "now": 2026-12-11.
const NOW: i64 = 1_797_000_000;

// ---------------------------------------------------------------------------
// Helpers.

/// SplitMix64: a small seeded generator, so a failing run can be repeated.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.below(i as u64 + 1) as usize;
            items.swap(i, j);
        }
    }
}

/// The seeds a model test runs: `RP_NET_SEED` alone when set, so a
/// printed seed can be run again.
fn seeds(count: u64) -> Vec<u64> {
    match std::env::var("RP_NET_SEED") {
        Ok(seed) => vec![seed.parse().expect("RP_NET_SEED is a number")],
        Err(_) => (1..=count)
            .map(|i| i.wrapping_mul(0x5851_F42D_4C95_7F2D))
            .collect(),
    }
}

struct Issued {
    der: CertificateDer<'static>,
    pem: String,
}

/// A certificate for `names` with `key`, valid from `not_before` to
/// `not_after` (Unix seconds), with serial `serial`.
fn issue(
    key: &rcgen::KeyPair,
    names: &[&str],
    not_before: i64,
    not_after: i64,
    serial: u64,
) -> Issued {
    let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    let mut params = rcgen::CertificateParams::new(names).unwrap();
    params.serial_number = Some(rcgen::SerialNumber::from(serial));
    params.not_before = time::OffsetDateTime::from_unix_timestamp(not_before).unwrap();
    params.not_after = time::OffsetDateTime::from_unix_timestamp(not_after).unwrap();
    let cert = params.self_signed(key).unwrap();
    Issued {
        der: cert.der().clone(),
        pem: cert.pem(),
    }
}

fn key_der(key: &rcgen::KeyPair) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))
}

fn fixed_clock(now: i64) -> Clock {
    Arc::new(move || now)
}

/// Accepts any server certificate and signature: the tests look at which
/// certificate was sent.
#[derive(Debug)]
struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // Not checked: webpki refuses the challenge certificate's critical
        // extension, and the tests look at which certificate came.
        let _ = (message, cert, dss);
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // Not checked: webpki refuses the challenge certificate's critical
        // extension, and the tests look at which certificate came.
        let _ = (message, cert, dss);
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn connector(alpn: &[&[u8]], sni: bool) -> TlsConnector {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config.enable_sni = sni;
    TlsConnector::from(Arc::new(config))
}

/// What the client saw of a finished handshake.
#[derive(Debug)]
struct Seen {
    leaf: Vec<u8>,
    alpn: Option<Vec<u8>>,
    /// The server ended the connection with close_notify and sent nothing.
    closed_cleanly: bool,
}

/// A client handshake against `server`, which gets the other end of the
/// pipe. Returns what the client saw, or the client's error.
async fn client_handshake<F, Fut, T>(
    name: &str,
    alpn: &[&[u8]],
    sni: bool,
    server: F,
) -> (Result<Seen, String>, T)
where
    F: FnOnce(tokio::io::DuplexStream) -> Fut,
    Fut: Future<Output = T>,
{
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server = server(server_io);
    let client = async {
        let name = ServerName::try_from(name.to_owned()).unwrap();
        let mut tls = connector(alpn, sni)
            .connect(name, client_io)
            .await
            .map_err(|error| error.to_string())?;
        let (_, connection) = tls.get_ref();
        let seen = Seen {
            leaf: connection.peer_certificates().unwrap()[0].to_vec(),
            alpn: connection.alpn_protocol().map(<[u8]>::to_vec),
            closed_cleanly: false,
        };
        // Whatever the server does next: a challenge connection ends here.
        let mut rest = Vec::new();
        let read = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            tls.read_to_end(&mut rest),
        )
        .await;
        Ok(Seen {
            closed_cleanly: matches!(read, Ok(Ok(0))),
            ..seen
        })
    };
    tokio::join!(client, server)
}

/// A handshake against a plain acceptor; the leaf the client saw.
async fn leaf_of(acceptor: &TlsAcceptor) -> Result<Vec<u8>, String> {
    let (seen, _) = client_handshake(HOST, &[], true, |io| {
        let acceptor = acceptor.clone();
        async move { acceptor.accept(io).await.map(drop) }
    })
    .await;
    seen.map(|seen| seen.leaf)
}

// ---------------------------------------------------------------------------
// The store.

/// A store for HOST, generation 1, and its key, at NOW.
fn store_at(now: i64) -> (Arc<CertStore>, rcgen::KeyPair, Issued) {
    let key = rcgen::KeyPair::generate().unwrap();
    let first = issue(&key, &[HOST], now - DAY, now + 90 * DAY, 1);
    let store = CertStore::new(1, vec![first.der.clone()], key_der(&key))
        .unwrap()
        .with_hostname(HOST)
        .with_clock(fixed_clock(now));
    (Arc::new(store), key, first)
}

#[test]
fn files_are_read_as_before() {
    let dir = tempfile_dir();
    let key = rcgen::KeyPair::generate().unwrap();
    let leaf = issue(
        &key,
        &[HOST, "Autoconfig.Example.org"],
        NOW - DAY,
        NOW + DAY,
        7,
    );
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_path, &leaf.pem).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    let store = CertStore::from_files(&cert_path, &key_path).unwrap();
    assert_eq!(store.generation(), 0);
    assert_eq!(store.chain(), vec![leaf.der.to_vec()]);
    assert_eq!(store.names(), [HOST, "autoconfig.example.org"]);

    // An expired file still starts the server, as with_single_cert did.
    let old = issue(&key, &[HOST], NOW - 9 * DAY, NOW - 8 * DAY, 8);
    std::fs::write(&cert_path, &old.pem).unwrap();
    assert!(CertStore::from_files(&cert_path, &key_path).is_ok());

    // A key that is not the certificate's does not.
    let other = rcgen::KeyPair::generate().unwrap();
    std::fs::write(&key_path, other.serialize_pem()).unwrap();
    assert!(CertStore::from_files(&cert_path, &key_path).is_err());
    assert!(load_tls(&cert_path, &key_path).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

fn tempfile_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rp-net-{}-{}",
        std::process::id(),
        Rng(NOW as u64 ^ std::process::id() as u64).next()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn generations_only_grow() {
    let (store, key, first) = store_at(NOW);
    let second = issue(&key, &[HOST], NOW - DAY, NOW + DAY, 2);
    for stale in [0, 1] {
        assert_eq!(
            store.install(stale, vec![second.der.clone()], key_der(&key)),
            Err(InstallError::Stale {
                offered: stale,
                served: 1
            })
        );
    }
    assert_eq!(store.chain(), vec![first.der.to_vec()]);
    store
        .install(5, vec![second.der.clone()], key_der(&key))
        .unwrap();
    assert_eq!(store.generation(), 5);
    assert_eq!(store.chain(), vec![second.der.to_vec()]);
    let third = issue(&key, &[HOST], NOW - DAY, NOW + DAY, 3);
    assert!(matches!(
        store.install(4, vec![third.der.clone()], key_der(&key)),
        Err(InstallError::Stale { .. })
    ));
    assert_eq!(store.chain(), vec![second.der.to_vec()]);
}

/// The validity bounds are inclusive (RFC 5280, section 4.1.2.5).
#[test]
fn validity_bounds_are_inclusive() {
    let (store, key, _) = store_at(NOW);
    let starts_now = issue(&key, &[HOST], NOW, NOW + DAY, 2);
    store
        .install(2, vec![starts_now.der.clone()], key_der(&key))
        .unwrap();
    let ends_now = issue(&key, &[HOST], NOW - DAY, NOW, 3);
    store
        .install(3, vec![ends_now.der.clone()], key_der(&key))
        .unwrap();
    assert_eq!(store.chain(), vec![ends_now.der.to_vec()]);
}

#[test]
fn names_cover_exact_names_and_one_label_wildcards() {
    let names = |list: &[&str]| list.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
    assert!(names_cover(
        &names(&["mail.example.org"]),
        "MAIL.example.org."
    ));
    assert!(names_cover(
        &names(&["Mail.Example.org."]),
        "mail.example.org"
    ));
    assert!(names_cover(&names(&["*.example.org"]), "mail.example.org"));
    for (list, name) in [
        (&["*.example.org"][..], "mail.notexample.org"),
        (&["*.example.org"][..], "a.mail.example.org"),
        (&["*.example.org"][..], "example.org"),
        (&["*.example.org"][..], ".example.org"),
        (&["mail.example.org"][..], "example.org"),
        (&[][..], "mail.example.org"),
    ] {
        assert!(!names_cover(&names(list), name), "{list:?} {name}");
    }
}

#[test]
fn invalid_chains_are_refused_and_the_old_one_stays() {
    let (store, key, first) = store_at(NOW);
    let other_key = rcgen::KeyPair::generate().unwrap();
    type Case = (
        &'static str,
        Vec<CertificateDer<'static>>,
        PrivateKeyDer<'static>,
    );
    let cases: Vec<Case> = vec![
        (
            "another key",
            vec![issue(&other_key, &[HOST], NOW - DAY, NOW + DAY, 2).der],
            key_der(&key),
        ),
        (
            "expired",
            vec![issue(&key, &[HOST], NOW - 9 * DAY, NOW - 1, 3).der],
            key_der(&key),
        ),
        (
            "not valid yet",
            vec![issue(&key, &[HOST], NOW + 1, NOW + 9 * DAY, 4).der],
            key_der(&key),
        ),
        (
            "another name",
            vec![issue(&key, &["other.example.org"], NOW - DAY, NOW + DAY, 5).der],
            key_der(&key),
        ),
        ("empty", vec![], key_der(&key)),
        (
            "garbage",
            vec![CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x01])],
            key_der(&key),
        ),
        (
            "garbage intermediate",
            vec![
                issue(&key, &[HOST], NOW - DAY, NOW + DAY, 8).der,
                CertificateDer::from(vec![0xde, 0xad, 0xbe, 0xef]),
            ],
            key_der(&key),
        ),
        (
            "garbage key",
            vec![issue(&key, &[HOST], NOW - DAY, NOW + DAY, 6).der],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(vec![1, 2, 3])),
        ),
    ];
    for (generation, (why, chain, key)) in (10..).zip(cases) {
        let result = store.install(generation, chain, key);
        assert!(
            matches!(result, Err(InstallError::Invalid(_))),
            "{why}: {result:?}"
        );
        assert_eq!(store.generation(), 1, "{why}");
        assert_eq!(store.chain(), vec![first.der.to_vec()], "{why}");
    }
    // A wildcard that covers the hostname is fine.
    let wildcard = issue(&key, &["*.example.org"], NOW - DAY, NOW + DAY, 7);
    store
        .install_pem(20, &wildcard.pem, &key.serialize_der())
        .unwrap();
    assert_eq!(store.names(), ["*.example.org"]);
}

#[tokio::test]
async fn a_swap_reaches_new_handshakes_and_spares_open_connections() {
    let (store, key, first) = store_at(NOW);
    let acceptor = store.acceptor().unwrap();
    let alpn = store
        .acceptor_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        .unwrap();
    assert_eq!(leaf_of(&acceptor).await.unwrap(), first.der.to_vec());

    // An open connection, echoing.
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server = {
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let mut tls = acceptor.accept(server_io).await.unwrap();
            let mut buf = [0u8; 4];
            while tls.read_exact(&mut buf).await.is_ok() {
                tls.write_all(&buf).await.unwrap();
                tls.flush().await.unwrap();
            }
        })
    };
    let name = ServerName::try_from(HOST).unwrap();
    let mut open = connector(&[], true).connect(name, client_io).await.unwrap();
    let mut buf = [0u8; 4];
    open.write_all(b"ping").await.unwrap();
    open.read_exact(&mut buf).await.unwrap();

    let second = issue(&key, &[HOST], NOW - DAY, NOW + DAY, 2);
    store
        .install(2, vec![second.der.clone()], key_der(&key))
        .unwrap();

    // New handshakes, on every acceptor, get the new certificate.
    assert_eq!(leaf_of(&acceptor).await.unwrap(), second.der.to_vec());
    let (seen, _) = client_handshake(HOST, &[b"h2"], true, |io| async move {
        alpn.accept(io).await.map(drop)
    })
    .await;
    let seen = seen.unwrap();
    assert_eq!(seen.leaf, second.der.to_vec());
    assert_eq!(seen.alpn.as_deref(), Some(&b"h2"[..]));

    // The open one keeps its certificate and still works.
    assert_eq!(
        open.get_ref().1.peer_certificates().unwrap()[0].to_vec(),
        first.der.to_vec()
    );
    open.write_all(b"pong").await.unwrap();
    open.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
    drop(open);
    server.await.unwrap();
}

/// A client that resumes a session after an install still gets the new
/// certificate: nothing is resumed (rule 3), in TLS 1.3 and 1.2.
#[tokio::test]
async fn no_session_outlives_a_swap() {
    for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
        let (store, key, first) = store_at(NOW);
        let acceptor = store.acceptor().unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[version])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        // A connection that lives long enough for the client to take any
        // ticket the server sends.
        let connect = |acceptor: TlsAcceptor, connector: TlsConnector| async move {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(async move {
                let mut tls = acceptor.accept(server_io).await.unwrap();
                tls.write_all(b"x").await.unwrap();
                tls.flush().await.unwrap();
                let mut rest = Vec::new();
                let _ = tls.read_to_end(&mut rest).await;
            });
            let name = ServerName::try_from(HOST).unwrap();
            let mut tls = connector.connect(name, client_io).await.unwrap();
            let mut byte = [0u8; 1];
            tls.read_exact(&mut byte).await.unwrap();
            let (_, connection) = tls.get_ref();
            let seen = (
                connection.peer_certificates().unwrap()[0].to_vec(),
                connection.handshake_kind(),
            );
            drop(tls);
            server.await.unwrap();
            seen
        };
        let (leaf, _) = connect(acceptor.clone(), connector.clone()).await;
        assert_eq!(leaf, first.der.to_vec());
        let second = issue(&key, &[HOST], NOW - DAY, NOW + DAY, 2);
        store
            .install(2, vec![second.der.clone()], key_der(&key))
            .unwrap();
        let (leaf, kind) = connect(acceptor, connector).await;
        assert_eq!(kind, Some(rustls::HandshakeKind::Full), "{version:?}");
        assert_eq!(leaf, second.der.to_vec(), "{version:?}");
    }
}

/// The store against a model of it, under a seeded random sequence of
/// offers and clock moves. Rules 1 and 2 are checked after every step.
#[tokio::test]
async fn model_rules_hold_after_every_step() {
    for seed in seeds(6) {
        let mut rng = Rng(seed);
        let now = Arc::new(AtomicI64::new(NOW));
        let key = rcgen::KeyPair::generate().unwrap();
        let other_key = rcgen::KeyPair::generate().unwrap();
        let first = issue(&key, &[HOST], NOW - DAY, NOW + 90 * DAY, 0);
        let clock = now.clone();
        let store = Arc::new(
            CertStore::new(3, vec![first.der.clone()], key_der(&key))
                .unwrap()
                .with_hostname(HOST)
                .with_clock(Arc::new(move || clock.load(Ordering::SeqCst))),
        );
        let acceptor = store.acceptor().unwrap();
        let (mut served_generation, mut served_leaf) = (3, first.der.to_vec());
        let mut trace = Vec::new();
        for step in 0..120u64 {
            let at = now.load(Ordering::SeqCst);
            if rng.below(8) == 0 {
                let jump = rng.below(20) as i64 * DAY - 10 * DAY;
                now.fetch_add(jump, Ordering::SeqCst);
                trace.push(format!("{step}: clock {jump:+}"));
                continue;
            }
            let generation = rng.below(40) as i64;
            let kind = rng.below(6);
            let (signer, names, not_before, not_after, valid) = match kind {
                0 => (&other_key, vec![HOST], at - DAY, at + DAY, false),
                1 => (&key, vec![HOST], at - 5 * DAY, at - 1, false),
                2 => (&key, vec![HOST], at + 1, at + 5 * DAY, false),
                3 => (&key, vec!["other.example.org"], at - DAY, at + DAY, false),
                _ => (&key, vec![HOST], at - DAY, at + DAY, true),
            };
            let offer = issue(signer, &names, not_before, not_after, 100 + step);
            let accepted = valid && generation > served_generation;
            let result = store.install(generation, vec![offer.der.clone()], key_der(&key));
            trace.push(format!(
                "{step}: offer generation {generation} kind {kind} -> {result:?}"
            ));
            if accepted {
                served_generation = generation;
                served_leaf = offer.der.to_vec();
            }
            let fail = |why: String| {
                panic!(
                    "seed {seed}: {why}\ntrace:\n{}\n(run again with RP_NET_SEED={seed})",
                    trace.join("\n")
                )
            };
            if result.is_ok() != accepted {
                fail(format!(
                    "install answered {result:?}, the model says {accepted}"
                ));
            }
            if store.generation() != served_generation || store.chain() != vec![served_leaf.clone()]
            {
                fail(format!(
                    "serves generation {}, the model {served_generation}",
                    store.generation()
                ));
            }
            if step % 10 == 0 && leaf_of(&acceptor).await.ok() != Some(served_leaf.clone()) {
                fail("a handshake got another certificate".into());
            }
        }
    }
}

/// Installs in random order from several tasks while handshakes run: no
/// handshake sees a lower generation than one already installed, none sees
/// a refused certificate, and the highest valid generation ends up served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_installs_and_handshakes_converge_on_the_highest() {
    const VALID: i64 = 24;
    for seed in seeds(4) {
        let mut rng = Rng(seed);
        let (store, key, first) = store_at(NOW);
        let other_key = rcgen::KeyPair::generate().unwrap();
        let mut generation_of: HashMap<Vec<u8>, i64> = HashMap::new();
        generation_of.insert(first.der.to_vec(), 1);
        let mut offers = Vec::new();
        for generation in 2..=VALID {
            let cert = issue(&key, &[HOST], NOW - DAY, NOW + DAY, generation as u64);
            generation_of.insert(cert.der.to_vec(), generation);
            offers.push((generation, cert.der));
        }
        // Higher generations that must never be served.
        for generation in VALID + 1..VALID + 5 {
            let cert = if generation % 2 == 0 {
                issue(&other_key, &[HOST], NOW - DAY, NOW + DAY, generation as u64)
            } else {
                issue(&key, &[HOST], NOW - 9 * DAY, NOW - DAY, generation as u64)
            };
            offers.push((generation, cert.der));
        }
        rng.shuffle(&mut offers);

        let installed = Arc::new(AtomicI64::new(1));
        let failures = Arc::new(Mutex::new(Vec::<String>::new()));
        let trace = Arc::new(Mutex::new(Vec::<String>::new()));
        let generation_of = Arc::new(generation_of);
        let acceptor = store.acceptor().unwrap();
        let handshakes = Arc::new(AtomicUsize::new(0));
        let mut tasks = tokio::task::JoinSet::new();
        for (index, chunk) in offers.chunks(offers.len().div_ceil(4)).enumerate() {
            let (store, installed, trace, handshakes) = (
                store.clone(),
                installed.clone(),
                trace.clone(),
                handshakes.clone(),
            );
            // Each install waits for a random number of handshakes, so the
            // installs spread over the whole run.
            let mut starts: Vec<usize> = chunk.iter().map(|_| rng.below(90) as usize).collect();
            starts.sort_unstable();
            let chunk: Vec<_> = chunk.iter().cloned().zip(starts).collect();
            let key = key.serialize_der();
            tasks.spawn(async move {
                for ((generation, der), start) in chunk {
                    while handshakes.load(Ordering::SeqCst) < start {
                        tokio::task::yield_now().await;
                    }
                    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.clone()));
                    let result = store.install(generation, vec![der], key);
                    if result.is_ok() {
                        installed.fetch_max(generation, Ordering::SeqCst);
                    }
                    trace
                        .lock()
                        .unwrap()
                        .push(format!("installer {index}: {generation} -> {result:?}"));
                }
            });
        }
        for index in 0..4 {
            let (acceptor, installed, failures, generation_of, handshakes, trace) = (
                acceptor.clone(),
                installed.clone(),
                failures.clone(),
                generation_of.clone(),
                handshakes.clone(),
                trace.clone(),
            );
            tasks.spawn(async move {
                for _ in 0..25 {
                    let before = installed.load(Ordering::SeqCst);
                    let seen = leaf_of(&acceptor).await;
                    handshakes.fetch_add(1, Ordering::SeqCst);
                    let seen = seen.ok().and_then(|leaf| generation_of.get(&leaf).copied());
                    trace
                        .lock()
                        .unwrap()
                        .push(format!("handshake {index}: before {before}, saw {seen:?}"));
                    match seen {
                        Some(generation) if generation >= before => {}
                        other => failures.lock().unwrap().push(format!(
                            "handshake {index} saw {other:?} after {before} was installed"
                        )),
                    }
                }
            });
        }
        while let Some(joined) = tasks.join_next().await {
            joined.unwrap();
        }
        let failures = failures.lock().unwrap().clone();
        let report = |why: &str| {
            format!(
                "seed {seed}: {why}\ntrace:\n{}\n(run again with RP_NET_SEED={seed})",
                trace.lock().unwrap().join("\n")
            )
        };
        assert!(failures.is_empty(), "{}", report(&failures.join("\n")));
        assert_eq!(handshakes.load(Ordering::SeqCst), 100);
        assert_eq!(store.generation(), VALID, "{}", report("final generation"));
        let last = leaf_of(&acceptor).await.unwrap();
        assert_eq!(generation_of.get(&last), Some(&VALID), "{}", report("last"));
    }
}

// ---------------------------------------------------------------------------
// TLS-ALPN-01.

const KEY_AUTH: &str = "token-1.thumbprint";

/// The `acmeIdentifier` extension of a certificate: (critical, digest).
fn acme_identifier(der: &[u8]) -> Option<(bool, Vec<u8>)> {
    rp_acme::x509::certificate_facts(der)
        .unwrap()
        .acme_identifier
}

fn https(store: &Arc<CertStore>, challenges: &Challenges) -> HttpsAcceptor {
    let normal = store
        .acceptor_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        .unwrap();
    HttpsAcceptor::with_challenges(normal, challenges.clone())
}

/// A handshake against `acceptor`: what the client saw, and whether the
/// server answered a challenge (`Ok(true)`), served normally (`Ok(false)`)
/// or failed.
async fn https_handshake(
    acceptor: &HttpsAcceptor,
    name: &str,
    alpn: &[&[u8]],
    sni: bool,
) -> (Result<Seen, String>, Result<bool, String>) {
    client_handshake(name, alpn, sni, |io| {
        let acceptor = acceptor.clone();
        async move {
            match acceptor.accept(io).await {
                Ok(Accepted::Challenge) => Ok(true),
                Ok(Accepted::Stream(_)) => Ok(false),
                Err(error) => Err(error.to_string()),
            }
        }
    })
    .await
}

#[tokio::test]
async fn exactly_acme_tls_gets_the_challenge_certificate() {
    let (store, _, _) = store_at(NOW);
    let challenges = Challenges::new();
    challenges.publish(
        ChallengeKind::TlsAlpn01,
        "Mail.Example.org.",
        "token-1",
        KEY_AUTH,
    );
    let acceptor = https(&store, &challenges);
    let (seen, server) = https_handshake(&acceptor, HOST, &[ACME_TLS_ALPN], true).await;
    assert_eq!(server, Ok(true));
    let seen = seen.unwrap();
    assert_eq!(seen.alpn.as_deref(), Some(ACME_TLS_ALPN));
    assert!(seen.closed_cleanly, "close_notify, and nothing else");
    let digest = Sha256::digest(KEY_AUTH.as_bytes()).to_vec();
    assert_eq!(acme_identifier(&seen.leaf), Some((true, digest)));
    let facts = rp_acme::x509::certificate_facts(&seen.leaf).unwrap();
    assert_eq!(facts.san_entries, 1);
    assert_eq!(facts.names, [HOST]);

    // Names are compared without case, whatever the client sends.
    let (seen, server) =
        https_handshake(&acceptor, "MAIL.Example.ORG", &[ACME_TLS_ALPN], true).await;
    assert_eq!(server, Ok(true));
    let digest = Sha256::digest(KEY_AUTH.as_bytes()).to_vec();
    assert_eq!(acme_identifier(&seen.unwrap().leaf), Some((true, digest)));
}

#[tokio::test]
async fn acme_tls_with_other_protocols_gets_the_normal_certificate() {
    let (store, _, first) = store_at(NOW);
    let challenges = Challenges::new();
    challenges.publish(ChallengeKind::TlsAlpn01, HOST, "token-1", KEY_AUTH);
    let acceptor = https(&store, &challenges);
    for alpn in [
        &[ACME_TLS_ALPN, b"h2"][..],
        &[b"h2", ACME_TLS_ALPN][..],
        &[&b"http/1.1"[..]][..],
        &[][..],
    ] {
        let (seen, server) = https_handshake(&acceptor, HOST, alpn, true).await;
        let seen = seen.unwrap();
        assert_eq!(server, Ok(false), "{alpn:?}");
        assert_eq!(seen.leaf, first.der.to_vec(), "{alpn:?}");
        assert_eq!(acme_identifier(&seen.leaf), None);
    }
}

#[tokio::test]
async fn acme_tls_without_a_pending_challenge_fails() {
    let (store, _, _) = store_at(NOW);
    let challenges = Challenges::new();
    let acceptor = https(&store, &challenges);
    let (seen, server) = https_handshake(&acceptor, HOST, &[ACME_TLS_ALPN], true).await;
    assert!(seen.is_err() && server.is_err(), "{seen:?} {server:?}");

    // Another name's challenge does not answer for this one.
    challenges.publish(ChallengeKind::TlsAlpn01, "other.example.org", "t", KEY_AUTH);
    let (seen, server) = https_handshake(&acceptor, HOST, &[ACME_TLS_ALPN], true).await;
    assert!(seen.is_err() && server.is_err(), "{seen:?} {server:?}");

    // Nor does an HTTP-01 answer for the name.
    challenges.publish(ChallengeKind::Http01, HOST, "t", KEY_AUTH);
    let (seen, server) = https_handshake(&acceptor, HOST, &[ACME_TLS_ALPN], true).await;
    assert!(seen.is_err() && server.is_err(), "{seen:?} {server:?}");

    // Published, then withdrawn.
    challenges.publish(ChallengeKind::TlsAlpn01, HOST, "token-1", KEY_AUTH);
    challenges.withdraw(ChallengeKind::TlsAlpn01, HOST, "token-1");
    let (seen, server) = https_handshake(&acceptor, HOST, &[ACME_TLS_ALPN], true).await;
    assert!(seen.is_err() && server.is_err(), "{seen:?} {server:?}");

    // Without a server name there is nothing to look up.
    challenges.publish(ChallengeKind::TlsAlpn01, HOST, "token-1", KEY_AUTH);
    let (seen, server) = https_handshake(&acceptor, HOST, &[ACME_TLS_ALPN], false).await;
    assert!(seen.is_err() && server.is_err(), "{seen:?} {server:?}");
}

#[tokio::test]
async fn the_last_published_answer_wins() {
    let (store, _, _) = store_at(NOW);
    let challenges = Challenges::new();
    challenges.publish(ChallengeKind::TlsAlpn01, HOST, "token-1", "first.key");
    challenges.publish(ChallengeKind::TlsAlpn01, HOST, "token-2", "second.key");
    let acceptor = https(&store, &challenges);
    let (seen, _) = https_handshake(&acceptor, HOST, &[ACME_TLS_ALPN], true).await;
    let digest = Sha256::digest(b"second.key").to_vec();
    assert_eq!(acme_identifier(&seen.unwrap().leaf), Some((true, digest)));
    assert_eq!(
        challenges
            .tls_alpn_answer("MAIL.example.org.")
            .await
            .as_deref(),
        Some("second.key")
    );
    // Publishing the same answer again replaces it.
    challenges.publish(ChallengeKind::TlsAlpn01, HOST, "token-2", "second.key");
    assert_eq!(challenges.pending_count(), 2);
    // Withdrawn under another spelling of the name.
    challenges.withdraw(ChallengeKind::TlsAlpn01, "Mail.Example.ORG.", "token-2");
    let (seen, _) = https_handshake(&acceptor, HOST, &[ACME_TLS_ALPN], true).await;
    let digest = Sha256::digest(b"first.key").to_vec();
    assert_eq!(acme_identifier(&seen.unwrap().leaf), Some((true, digest)));
}

#[derive(Default)]
struct FakeLookup {
    names: HashMap<String, String>,
    tokens: HashMap<String, String>,
    calls: AtomicUsize,
}

#[async_trait]
impl ChallengeLookup for FakeLookup {
    async fn tls_alpn(&self, name: &str) -> Option<String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.names.get(name).cloned()
    }

    async fn http(&self, token: &str) -> Option<String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.tokens.get(token).cloned()
    }
}

#[tokio::test]
async fn a_miss_in_memory_asks_the_fallback_lookup() {
    let (store, _, _) = store_at(NOW);
    let mut lookup = FakeLookup::default();
    lookup.names.insert(HOST.into(), "stored.key".into());
    lookup
        .tokens
        .insert("stored-token".into(), "stored-token.key".into());
    let lookup = Arc::new(lookup);
    let challenges = Challenges::with_lookup(lookup.clone());
    let acceptor = https(&store, &challenges);

    let (seen, server) = https_handshake(&acceptor, HOST, &[ACME_TLS_ALPN], true).await;
    assert_eq!(server, Ok(true));
    let digest = Sha256::digest(b"stored.key").to_vec();
    assert_eq!(acme_identifier(&seen.unwrap().leaf), Some((true, digest)));
    assert_eq!(lookup.calls.load(Ordering::SeqCst), 1);

    // Memory answers first.
    challenges.publish(ChallengeKind::TlsAlpn01, HOST, "token-1", KEY_AUTH);
    let (seen, _) = https_handshake(&acceptor, HOST, &[ACME_TLS_ALPN], true).await;
    let digest = Sha256::digest(KEY_AUTH.as_bytes()).to_vec();
    assert_eq!(acme_identifier(&seen.unwrap().leaf), Some((true, digest)));
    assert_eq!(lookup.calls.load(Ordering::SeqCst), 1);

    // A name neither knows fails.
    let (seen, server) =
        https_handshake(&acceptor, "other.example.org", &[ACME_TLS_ALPN], true).await;
    assert!(seen.is_err() && server.is_err());

    assert_eq!(
        challenges.http_answer("stored-token").await.as_deref(),
        Some("stored-token.key")
    );
    challenges.publish(ChallengeKind::Http01, HOST, "memory-token", "memory.key");
    assert_eq!(
        challenges.http_answer("memory-token").await.as_deref(),
        Some("memory.key")
    );
    assert_eq!(challenges.http_answer("unknown").await, None);
}

/// A lookup that never answers.
struct Stuck;

#[async_trait]
impl ChallengeLookup for Stuck {
    async fn tls_alpn(&self, _name: &str) -> Option<String> {
        std::future::pending().await
    }

    async fn http(&self, _token: &str) -> Option<String> {
        std::future::pending().await
    }
}

#[tokio::test]
async fn a_lookup_that_does_not_answer_ends() {
    let (store, _, _) = store_at(NOW);
    let limit = std::time::Duration::from_millis(100);
    let challenges = Challenges::with_lookup_limit(Arc::new(Stuck), limit);
    let acceptor = https(&store, &challenges);
    let started = std::time::Instant::now();
    let (seen, server) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        https_handshake(&acceptor, HOST, &[ACME_TLS_ALPN], true),
    )
    .await
    .expect("the lookup's limit ends the handshake");
    assert!(seen.is_err() && server.is_err(), "{seen:?} {server:?}");
    assert_eq!(
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            challenges.http_answer("t")
        )
        .await,
        Ok(None)
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(4));
}

#[tokio::test]
async fn mail_acceptors_never_answer_challenges() {
    let (store, _, first) = store_at(NOW);
    let challenges = Challenges::new();
    challenges.publish(ChallengeKind::TlsAlpn01, HOST, "token-1", KEY_AUTH);
    // The mail listeners' acceptor offers no ALPN and knows no challenges.
    let acceptor = store.acceptor().unwrap();
    let (seen, _) = client_handshake(HOST, &[ACME_TLS_ALPN], true, |io| async move {
        acceptor.accept(io).await.map(drop)
    })
    .await;
    let seen = seen.unwrap();
    assert_eq!(seen.leaf, first.der.to_vec());
    assert_eq!(seen.alpn, None);
}

#[tokio::test]
async fn without_challenges_the_https_acceptor_is_the_plain_one() {
    let (store, _, first) = store_at(NOW);
    let normal = store.acceptor_alpn(vec![b"h2".to_vec()]).unwrap();
    let acceptor = HttpsAcceptor::from(normal);
    let (seen, server) = https_handshake(&acceptor, HOST, &[b"h2"], true).await;
    assert_eq!(server, Ok(false));
    assert_eq!(seen.unwrap().leaf, first.der.to_vec());
    let (seen, server) = https_handshake(&acceptor, HOST, &[ACME_TLS_ALPN], true).await;
    assert!(seen.is_err() && server.is_err(), "{seen:?} {server:?}");
}

// ---------------------------------------------------------------------------
// The store's challenges as the fallback lookup.

/// A `TlsStore` that only knows challenges; anything else is a test bug.
#[derive(Default)]
struct ChallengeStore {
    challenges: Vec<rp_store::tls::StoredChallenge>,
    fail: bool,
}

#[async_trait]
impl rp_store::TlsStore for ChallengeStore {
    async fn tls_settings(&self) -> rp_store::Result<Option<rp_store::tls::TlsSettings>> {
        unimplemented!()
    }
    async fn put_tls_settings(
        &self,
        _: rp_store::tls::TlsSettingsUpdate,
        _: i64,
    ) -> rp_store::Result<rp_store::tls::SettingsWritten> {
        unimplemented!()
    }
    async fn request_renewal(&self, _: i64) -> rp_store::Result<()> {
        unimplemented!()
    }
    async fn clear_renewal_request(&self, _: i64) -> rp_store::Result<()> {
        unimplemented!()
    }
    async fn acme_account(&self, _: &str) -> rp_store::Result<Option<String>> {
        unimplemented!()
    }
    async fn put_acme_account(&self, _: &str, _: &str, _: i64) -> rp_store::Result<String> {
        unimplemented!()
    }
    async fn tls_keys(&self) -> rp_store::Result<Vec<rp_store::tls::TlsKey>> {
        unimplemented!()
    }
    async fn add_tls_key(
        &self,
        _: rp_store::tls::KeyType,
        _: &[u8],
        _: rp_store::tls::KeyState,
        _: i64,
    ) -> rp_store::Result<rp_store::tls::TlsKey> {
        unimplemented!()
    }
    async fn stage_tls_key(
        &self,
        _: rp_store::tls::KeyType,
        _: &[u8],
        _: Option<i64>,
        _: i64,
    ) -> rp_store::Result<rp_store::tls::TlsKey> {
        unimplemented!()
    }
    async fn switch_tls_key(
        &self,
        _: i64,
        _: Option<i64>,
        _: i64,
    ) -> rp_store::Result<rp_store::tls::TlsSettings> {
        unimplemented!()
    }
    async fn drop_next_tls_key(&self, _: i64) -> rp_store::Result<()> {
        unimplemented!()
    }
    async fn forget_tls_key_seen(&self, _: i64, _: i64) -> rp_store::Result<()> {
        unimplemented!()
    }
    async fn mark_tls_key_seen(&self, _: i64, _: i64) -> rp_store::Result<Option<i64>> {
        unimplemented!()
    }
    async fn current_certificate(
        &self,
    ) -> rp_store::Result<Option<rp_store::tls::StoredCertificate>> {
        unimplemented!()
    }
    async fn certificate_generation(&self) -> rp_store::Result<Option<i64>> {
        unimplemented!()
    }
    async fn install_acme_certificate(
        &self,
        _: &rp_store::tls::LeaseGuard,
        _: rp_store::tls::NewCertificate,
    ) -> rp_store::Result<Option<i64>> {
        unimplemented!()
    }
    async fn install_certificate(
        &self,
        _: rp_store::tls::NewCertificate,
        _: i64,
    ) -> rp_store::Result<i64> {
        unimplemented!()
    }
    async fn acme_state(&self) -> rp_store::Result<Option<String>> {
        unimplemented!()
    }
    async fn save_acme_state(
        &self,
        _: &rp_store::tls::LeaseGuard,
        _: &str,
    ) -> rp_store::Result<bool> {
        unimplemented!()
    }
    async fn put_challenge(
        &self,
        _: &rp_store::tls::LeaseGuard,
        _: rp_store::tls::StoredChallenge,
    ) -> rp_store::Result<bool> {
        unimplemented!()
    }
    async fn remove_challenge(&self, _: &str, _: ChallengeKind, _: &str) -> rp_store::Result<()> {
        unimplemented!()
    }
    async fn challenges_for(
        &self,
        name: &str,
        kind: ChallengeKind,
        _now: i64,
    ) -> rp_store::Result<Vec<rp_store::tls::StoredChallenge>> {
        if self.fail {
            return Err(rp_store::StoreError::Backend("down".into()));
        }
        Ok(self
            .challenges
            .iter()
            .filter(|c| c.name == name && c.kind == kind)
            .cloned()
            .collect())
    }
    async fn http_challenge(
        &self,
        token: &str,
        _now: i64,
    ) -> rp_store::Result<Option<rp_store::tls::StoredChallenge>> {
        if self.fail {
            return Err(rp_store::StoreError::Backend("down".into()));
        }
        Ok(self
            .challenges
            .iter()
            .find(|c| c.token == token && c.kind == ChallengeKind::Http01)
            .cloned())
    }
    async fn purge_challenges(&self, _: i64) -> rp_store::Result<u64> {
        unimplemented!()
    }
}

fn stored(
    kind: ChallengeKind,
    token: &str,
    epoch: i64,
    expires_at: i64,
) -> rp_store::tls::StoredChallenge {
    rp_store::tls::StoredChallenge {
        name: HOST.into(),
        kind,
        token: token.into(),
        key_authorization: format!("{token}.key"),
        epoch,
        expires_at,
    }
}

#[tokio::test]
async fn the_store_lookup_prefers_the_newest_epoch() {
    let store = ChallengeStore {
        challenges: vec![
            stored(ChallengeKind::TlsAlpn01, "old-epoch", 1, NOW + 2 * DAY),
            stored(ChallengeKind::TlsAlpn01, "newest", 2, NOW + DAY),
            stored(ChallengeKind::TlsAlpn01, "shorter", 2, NOW + 1),
            stored(ChallengeKind::Http01, "web", 2, NOW + DAY),
        ],
        fail: false,
    };
    let lookup = StoreChallenges::new(Arc::new(store));
    assert_eq!(lookup.tls_alpn(HOST).await.as_deref(), Some("newest.key"));
    assert_eq!(lookup.tls_alpn("other.example.org").await, None);
    assert_eq!(lookup.http("web").await.as_deref(), Some("web.key"));
    assert_eq!(lookup.http("newest").await, None);

    let failing = StoreChallenges::new(Arc::new(ChallengeStore {
        challenges: Vec::new(),
        fail: true,
    }));
    assert_eq!(failing.tls_alpn(HOST).await, None);
    assert_eq!(failing.http("web").await, None);
}

/// HTTP-01 serves only HTTP-01 answers: a TLS-ALPN-01 token is never
/// answered over plain HTTP (the kinds of answer do not mix).
#[tokio::test]
async fn http_answers_only_http_challenges() {
    let challenges = Challenges::new();
    challenges.publish(ChallengeKind::TlsAlpn01, HOST, "alpn-token", KEY_AUTH);
    assert_eq!(challenges.http_answer("alpn-token").await, None);
    challenges.publish(ChallengeKind::Http01, HOST, "http-token", "http.key");
    assert_eq!(
        challenges.http_answer("http-token").await.as_deref(),
        Some("http.key")
    );
}

/// The mail and HTTP listeners keep the policy of `rp-tls`: a client that
/// lists AES-128 first gets AES-256, over the post-quantum group.
#[tokio::test]
async fn listeners_serve_the_tls_policy() {
    let (store, _, _) = store_at(NOW);
    for acceptor in [
        store.acceptor().unwrap(),
        store.acceptor_alpn(vec![b"h2".to_vec()]).unwrap(),
    ] {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.cipher_suites.reverse();
        let provider = Arc::new(provider);
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
            .with_no_client_auth();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let name = ServerName::try_from(HOST).unwrap();
        let (server, client) = tokio::join!(
            acceptor.accept(server_io),
            TlsConnector::from(Arc::new(config)).connect(name, client_io)
        );
        client.unwrap();
        let server = server.unwrap();
        let (_, connection) = server.get_ref();
        assert_eq!(
            connection.negotiated_cipher_suite().unwrap().suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        );
        assert_eq!(
            connection.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }
}
