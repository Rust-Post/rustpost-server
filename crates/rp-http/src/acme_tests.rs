//! HTTP-01 answers, and TLS-ALPN-01 on the real HTTPS listener.

#![allow(clippy::disallowed_methods)] // plays the peer

use super::*;
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request as HttpRequest, StatusCode};
use http_body_util::BodyExt;
use rp_acme::Responder;
use rp_net::{ACME_TLS_ALPN, ChallengeLookup, Challenges};
use rp_store::tls::ChallengeKind;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HOST: &str = "mail.example.org";
const TOKEN: &str = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";

/// The store's answers, and the tokens it was asked for.
#[derive(Default)]
struct Stored(std::sync::Mutex<Vec<String>>);

#[async_trait]
impl ChallengeLookup for Stored {
    async fn tls_alpn(&self, _name: &str) -> Option<String> {
        None
    }

    async fn http(&self, token: &str) -> Option<String> {
        self.0.lock().unwrap().push(token.to_owned());
        (token == "stored").then(|| "stored.thumbprint".to_owned())
    }
}

async fn get(router: &Router, method: Method, path: &str) -> (StatusCode, HeaderMap, String) {
    let mut request = HttpRequest::builder()
        .method(method)
        .uri(path)
        .header("host", HOST)
        .body(Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(Peer("192.0.2.1:50000".parse().unwrap()));
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn http_01_answers_pending_tokens_only() {
    let stored = Arc::new(Stored::default());
    let challenges = Challenges::with_lookup(stored.clone());
    let key_authorization = format!("{TOKEN}.thumbprint");
    challenges.publish(ChallengeKind::Http01, HOST, TOKEN, &key_authorization);
    let router = acme_http_router("mail.example.org.", challenges.clone());

    let path = format!("/.well-known/acme-challenge/{TOKEN}");
    let (status, headers, body) = get(&router, Method::GET, &path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "text/plain");
    assert_eq!(body, key_authorization);
    let (status, headers, _) = get(&router, Method::HEAD, &path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "text/plain");

    // From the fallback lookup.
    let (status, _, body) = get(&router, Method::GET, "/.well-known/acme-challenge/stored").await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, "stored.thumbprint")
    );

    // Unknown, withdrawn, malformed, too long, or a TLS-ALPN-01 token.
    challenges.publish(ChallengeKind::TlsAlpn01, HOST, "alpn", "alpn.thumbprint");
    let long = format!("/.well-known/acme-challenge/{}", "a".repeat(129));
    for path in [
        long.as_str(),
        "/.well-known/acme-challenge/unknown",
        "/.well-known/acme-challenge/alpn",
        "/.well-known/acme-challenge/a.b",
        "/.well-known/acme-challenge/",
        "/.well-known/acme-challenge/a/b",
    ] {
        let (status, _, _) = get(&router, Method::GET, path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    // Malformed tokens never reach the store.
    assert_eq!(*stored.0.lock().unwrap(), ["stored", "unknown", "alpn"]);
    challenges.withdraw(ChallengeKind::Http01, HOST, TOKEN);
    let (status, _, _) = get(&router, Method::GET, &path).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn http_01_sends_everything_else_to_https() {
    let challenges = Challenges::new();
    challenges.publish(ChallengeKind::Http01, HOST, TOKEN, "x");
    let router = acme_http_router(HOST, challenges);
    let challenge = format!("/.well-known/acme-challenge/{TOKEN}");
    for (method, path) in [
        (Method::GET, "/"),
        (Method::GET, "/admin/"),
        (Method::GET, "/.well-known/acme-challenge"),
        (Method::POST, "/api/auth/login"),
        (Method::POST, challenge.as_str()),
    ] {
        let (status, headers, _) = get(&router, method.clone(), path).await;
        assert_eq!(status, StatusCode::MOVED_PERMANENTLY, "{method} {path}");
        assert_eq!(headers[header::LOCATION], "https://mail.example.org/");
    }
}

#[derive(Debug)]
struct AnyCertificate;

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A handshake offering `alpn`: the server's certificate and the
/// negotiated protocol, and what an HTTP/1.1 request got, if one was sent.
async fn connect(
    port: u16,
    alpn: &[&[u8]],
    request: Option<&str>,
) -> Result<(Vec<u8>, Option<Vec<u8>>, String), String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate))
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(HOST).unwrap(), tcp)
        .await
        .map_err(|error| error.to_string())?;
    let (_, connection) = tls.get_ref();
    let leaf = connection.peer_certificates().unwrap()[0].to_vec();
    let negotiated = connection.alpn_protocol().map(<[u8]>::to_vec);
    let mut response = Vec::new();
    if let Some(request) = request {
        tls.write_all(request.as_bytes()).await.unwrap();
    }
    let _ = tls.read_to_end(&mut response).await;
    Ok((
        leaf,
        negotiated,
        String::from_utf8_lossy(&response).into_owned(),
    ))
}

/// The HTTPS listener answers TLS-ALPN-01 from the challenges in its
/// configuration, and serves HTTP on every other handshake.
#[tokio::test(flavor = "multi_thread")]
async fn the_https_listener_answers_tls_alpn_01() {
    let store =
        Arc::new(rp_net::CertStore::self_signed(&[HOST.to_owned()], 1_797_000_000, 30).unwrap());
    let challenges = Challenges::new();
    challenges.publish(ChallengeKind::TlsAlpn01, HOST, TOKEN, "key.authorization");
    let router = Router::new().fallback(|| async { "hello" });
    let tls = rp_net::HttpsAcceptor::with_challenges(
        store
            .acceptor_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
            .unwrap(),
        challenges.clone(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(serve_router(listener, router, Some(tls), 16));

    // The challenge: its certificate, and the connection closed at once.
    let (leaf, negotiated, rest) = connect(port, &[ACME_TLS_ALPN], None).await.unwrap();
    assert_eq!(negotiated.as_deref(), Some(ACME_TLS_ALPN));
    assert_ne!(leaf, store.chain()[0]);
    let digest = Sha256::digest(b"key.authorization");
    assert!(leaf.windows(digest.len()).any(|w| w == &digest[..]));
    assert_eq!(rest, "");

    // Anything else is the web server.
    let request = format!("GET / HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n");
    let (leaf, negotiated, response) = connect(port, &[ACME_TLS_ALPN, b"http/1.1"], Some(&request))
        .await
        .unwrap();
    assert_eq!(leaf, store.chain()[0]);
    assert_eq!(negotiated.as_deref(), Some(&b"http/1.1"[..]));
    assert!(
        response.starts_with("HTTP/1.1 200") && response.ends_with("hello"),
        "{response}"
    );

    // No pending challenge: no certificate at all.
    challenges.withdraw(ChallengeKind::TlsAlpn01, HOST, TOKEN);
    assert!(connect(port, &[ACME_TLS_ALPN], None).await.is_err());
    server.abort();
}

/// `serve` hands the configuration's challenges to its listener.
#[tokio::test(flavor = "multi_thread")]
async fn serve_answers_tls_alpn_01_from_the_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let mail = Mail::new(
        store,
        Arc::new(rp_blob::FsBlobStore::new(dir.path().join("blobs"))),
    );
    let certificates =
        Arc::new(rp_net::CertStore::self_signed(&[HOST.to_owned()], 1_797_000_000, 30).unwrap());
    let challenges = Challenges::new();
    challenges.publish(ChallengeKind::TlsAlpn01, HOST, TOKEN, "key.authorization");
    let mut config = Config::new();
    config.tls = Some(
        certificates
            .acceptor_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
            .unwrap(),
    );
    config.certificates = Some(certificates.clone());
    config.acme = Some(challenges);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(serve(listener, mail, config));

    let (leaf, negotiated, _) = connect(port, &[ACME_TLS_ALPN], None).await.unwrap();
    assert_eq!(negotiated.as_deref(), Some(ACME_TLS_ALPN));
    let digest = Sha256::digest(b"key.authorization");
    assert!(leaf.windows(digest.len()).any(|w| w == &digest[..]));
    server.abort();
}

/// The HTTP-01 listener on a port of its own, with short limits.
async fn http1_listener(max: usize) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    http1_listener_with(crate::acme::Limits {
        max_connections: max,
        header_timeout: Duration::from_millis(200),
        lifetime: Duration::from_millis(600),
        group: crate::acme::peer_group,
    })
    .await
}

async fn http1_listener_with(
    limits: crate::acme::Limits,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let challenges = Challenges::new();
    challenges.publish(
        ChallengeKind::Http01,
        HOST,
        TOKEN,
        &format!("{TOKEN}.thumbprint"),
    );
    let router = acme_http_router(HOST, challenges);
    let task = tokio::spawn(async move {
        let _ = crate::acme::serve_http1(listener, router, limits).await;
    });
    (address, task)
}

/// Reads until the server closes, for at most five seconds.
async fn read_to_close(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut read = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut read))
        .await
        .expect("the server closed the connection")
        .ok();
    read
}

/// A client that connects and sends nothing loses its connection, and the
/// slot it held serves the next client (CodeRabbit 4897628057).
#[tokio::test]
async fn an_idle_http_01_connection_is_closed() {
    let (address, server) = http1_listener(1).await;
    let mut idle = tokio::net::TcpStream::connect(address).await.unwrap();
    assert!(read_to_close(&mut idle).await.is_empty());
    let mut next = tokio::net::TcpStream::connect(address).await.unwrap();
    next.write_all(b"GET / HTTP/1.1\r\nHost: mail.example.org\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let answer = String::from_utf8(read_to_close(&mut next).await).unwrap();
    assert!(answer.starts_with("HTTP/1.1 301"), "{answer}");
    server.abort();
}

/// HTTP/2 with prior knowledge (h2c) is not spoken: no SETTINGS frame
/// comes back, at most an HTTP/1.1 error, and the connection closes.
#[tokio::test]
async fn the_http_01_listener_refuses_h2c() {
    let (address, server) = http1_listener(4).await;
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    client
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    let answer = read_to_close(&mut client).await;
    assert!(
        answer.is_empty() || answer.starts_with(b"HTTP/1.1 "),
        "{answer:?}"
    );
    server.abort();
}

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: mail.example.org\r\n\r\n";

/// A client that sends half its request headers is closed at the header
/// timeout, well before the connection's lifetime.
#[tokio::test]
async fn half_sent_headers_end_at_the_header_timeout() {
    let (address, server) = http1_listener_with(crate::acme::Limits {
        max_connections: 4,
        header_timeout: Duration::from_millis(300),
        lifetime: Duration::from_secs(20),
        group: crate::acme::peer_group,
    })
    .await;
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: mail.example.org\r\n")
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let answer = read_to_close(&mut client).await;
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "closed after {:?}",
        started.elapsed()
    );
    assert!(
        answer.is_empty() || answer.starts_with(b"HTTP/1.1 408"),
        "{answer:?}"
    );
    server.abort();
}

/// A connection that keeps asking (keep-alive) still ends at its
/// lifetime.
#[tokio::test]
async fn a_busy_http_01_connection_ends_at_its_lifetime() {
    let (address, server) = http1_listener_with(crate::acme::Limits {
        max_connections: 4,
        header_timeout: Duration::from_secs(5),
        lifetime: Duration::from_millis(800),
        group: crate::acme::peer_group,
    })
    .await;
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    let started = std::time::Instant::now();
    let mut answered = 0;
    loop {
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "the connection outlived its lifetime ({answered} answers)"
        );
        if client.write_all(REQUEST).await.is_err() {
            break;
        }
        let mut buffer = [0u8; 512];
        match tokio::time::timeout(Duration::from_secs(1), client.read(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(_)) => answered += 1,
            Err(_) => {}
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(answered >= 2, "it was served while it lasted");
    assert!(started.elapsed() >= Duration::from_millis(700));
    server.abort();
}

/// What an authority's validator does: one request for the token.
async fn validate(address: std::net::SocketAddr) -> String {
    let mut validator = tokio::net::TcpStream::connect(address).await.unwrap();
    validator
        .write_all(
            format!(
                "GET /.well-known/acme-challenge/{TOKEN} HTTP/1.1\r\n\
                 Host: mail.example.org\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    String::from_utf8_lossy(&read_to_close(&mut validator).await).into_owned()
}

/// A peer that holds every slot and keeps reconnecting does not keep a
/// validator out: the newcomer pushes out the oldest connection.
#[tokio::test]
async fn a_validator_gets_through_a_peer_that_holds_every_slot() {
    let (address, server) = http1_listener_with(crate::acme::Limits {
        max_connections: 4,
        header_timeout: Duration::from_secs(10),
        lifetime: Duration::from_secs(20),
        group: crate::acme::peer_group,
    })
    .await;
    let hog = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            if let Ok(stream) = tokio::net::TcpStream::connect(address).await {
                held.push(stream);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    let answer = validate(address).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer:?}");
    hog.abort();
    server.abort();
}

/// Connections are not counted per address: a validator behind the same
/// address (a proxy, a NAT) as four kept-alive connections gets its
/// answer.
#[tokio::test]
async fn a_validator_behind_a_busy_address_gets_its_answer() {
    let (address, server) = http1_listener_with(crate::acme::Limits {
        max_connections: 4,
        header_timeout: Duration::from_secs(10),
        lifetime: Duration::from_secs(20),
        group: crate::acme::peer_group,
    })
    .await;
    let mut kept = Vec::new();
    for _ in 0..4 {
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client.write_all(REQUEST).await.unwrap();
        let mut answer = [0u8; 12];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"HTTP/1.1 301");
        kept.push(client);
    }
    let answer = validate(address).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer:?}");
    server.abort();
}

#[test]
fn the_busiest_address_makes_room() {
    use crate::acme::{PeerGroup, victim};
    let (a, b) = (PeerGroup::V4(1), PeerGroup::V4(2));
    // The group with the most connections, its oldest one.
    assert_eq!(victim(&[(b, false), (a, false), (a, false)]), Some(1));
    assert_eq!(victim(&[(a, false), (b, false), (a, false)]), Some(0));
    // A tie: the oldest overall.
    assert_eq!(victim(&[(b, false), (a, false)]), Some(0));
    // Finished connections neither count nor are chosen.
    assert_eq!(
        victim(&[(a, true), (a, true), (b, false), (a, false)]),
        Some(2)
    );
    assert_eq!(victim(&[(a, true)]), None);
    assert_eq!(victim(&[]), None);
}

#[test]
fn peers_are_grouped_by_address_and_ipv6_prefix() {
    use crate::acme::peer_group;
    let group = |text: &str| peer_group(text.parse().unwrap());
    assert_eq!(group("192.0.2.1:1"), group("192.0.2.1:2"));
    assert_ne!(group("192.0.2.1:1"), group("192.0.2.2:1"));
    assert_eq!(group("[::ffff:192.0.2.1]:1"), group("192.0.2.1:1"));
    assert_eq!(
        group("[2001:db8:0:1::1]:1"),
        group("[2001:db8:0:1:ffff::9]:1")
    );
    assert_ne!(group("[2001:db8:0:1::1]:1"), group("[2001:db8:0:2::1]:1"));
}

/// The client port of the validator in the flood test: its address group
/// apart from everyone else's (all tests connect from one address).
static VALIDATOR_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

fn validator_apart(peer: std::net::SocketAddr) -> crate::acme::PeerGroup {
    let validator = VALIDATOR_PORT.load(std::sync::atomic::Ordering::SeqCst);
    crate::acme::PeerGroup::V4(u32::from(peer.port() == validator))
}

/// One address flooding the listener at a high rate never closes the
/// connection of a validator from another address: the validator asks
/// 100 ms after it connected and gets its answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_from_one_address_never_closes_another_addresss_validator() {
    let (address, server) = http1_listener_with(crate::acme::Limits {
        max_connections: 4,
        header_timeout: Duration::from_secs(10),
        lifetime: Duration::from_secs(20),
        group: validator_apart,
    })
    .await;
    let hog = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            if let Ok(stream) = tokio::net::TcpStream::connect(address).await {
                held.push(stream);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    for _ in 0..3 {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        VALIDATOR_PORT.store(
            socket.local_addr().unwrap().port(),
            std::sync::atomic::Ordering::SeqCst,
        );
        let mut validator = socket.connect(address).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        validator
            .write_all(
                format!(
                    "GET /.well-known/acme-challenge/{TOKEN} HTTP/1.1\r\n\
                     Host: mail.example.org\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let answer = String::from_utf8_lossy(&read_to_close(&mut validator).await).into_owned();
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer:?}");
    }
    hog.abort();
    server.abort();
}
