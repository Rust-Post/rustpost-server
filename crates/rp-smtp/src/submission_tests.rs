//! Submission on 587 (STARTTLS) and 465 (implicit TLS).

use super::*;
use rp_blob::FsBlobStore;
use rp_mail::{MemoryRateLimiter, OutboundPolicy, RcptStatus};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}

struct Server {
    _dir: tempfile::TempDir,
    mail: Mail,
    addr: SocketAddr,
    connector: TlsConnector,
}

fn tls_pair() -> (TlsAcceptor, TlsConnector) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let der = CertificateDer::from(certified.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(der).unwrap();
    let client = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (
        TlsAcceptor::from(Arc::new(server)),
        TlsConnector::from(Arc::new(client)),
    )
}

async fn server_with(implicit_tls: bool, policy: OutboundPolicy) -> Server {
    server_filtered(implicit_tls, policy, None).await
}

async fn server_filtered(
    implicit_tls: bool,
    policy: OutboundPolicy,
    filter: Option<Arc<Filter>>,
) -> Server {
    server_configured(implicit_tls, policy, filter, |_| {}).await
}

/// Implicit TLS, unless `configure` says otherwise.
async fn server_limited(configure: impl FnOnce(&mut Config)) -> Server {
    server_configured(true, OutboundPolicy::default(), None, configure).await
}

async fn server_configured(
    implicit_tls: bool,
    policy: OutboundPolicy,
    filter: Option<Arc<Filter>>,
    configure: impl FnOnce(&mut Config),
) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs)).with_outbound_policy(policy);
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    for user in ["ana", "bob"] {
        let address = format!("{user}@example.org");
        mail.create_user(org, &address, user, test_password().into())
            .await
            .unwrap();
    }
    let (acceptor, connector) = tls_pair();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = Config::submission("mail.example.org", acceptor);
    config.implicit_tls = implicit_tls;
    config.filter = filter;
    configure(&mut config);
    tokio::spawn(serve(listener, mail.clone(), config));
    Server {
        _dir: dir,
        mail,
        addr,
        connector,
    }
}

async fn server(implicit_tls: bool) -> Server {
    server_with(implicit_tls, OutboundPolicy::default()).await
}

trait Rw: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Rw for T {}

enum Io {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

struct Client {
    io: Option<Io>,
    buf: Vec<u8>,
}

impl Client {
    async fn connect(server: &Server, implicit_tls: bool) -> Self {
        let tcp = TcpStream::connect(server.addr).await.unwrap();
        let io = if implicit_tls {
            let name = ServerName::try_from("localhost").unwrap();
            Io::Tls(Box::new(server.connector.connect(name, tcp).await.unwrap()))
        } else {
            Io::Plain(tcp)
        };
        let mut client = Self {
            io: Some(io),
            buf: Vec::new(),
        };
        assert!(client.response().await.starts_with("220"));
        client
    }

    fn rw(&mut self) -> &mut dyn Rw {
        match self.io.as_mut().unwrap() {
            Io::Plain(s) => s,
            Io::Tls(s) => &mut **s,
        }
    }

    async fn line(&mut self) -> String {
        loop {
            if let Some(end) = self.buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=end).collect();
                return String::from_utf8(line).unwrap();
            }
            let mut chunk = [0u8; 4096];
            let n = self.rw().read(&mut chunk).await.unwrap();
            assert!(n > 0, "server closed the connection");
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    async fn response(&mut self) -> String {
        let mut all = String::new();
        loop {
            let line = self.line().await;
            all.push_str(&line);
            if line.as_bytes().get(3) != Some(&b'-') {
                return all;
            }
        }
    }

    async fn send(&mut self, text: &str) -> String {
        self.rw().write_all(text.as_bytes()).await.unwrap();
        self.response().await
    }

    async fn starttls(&mut self, server: &Server) {
        assert!(self.send("STARTTLS\r\n").await.starts_with("220"));
        let Some(Io::Plain(tcp)) = self.io.take() else {
            panic!("already TLS");
        };
        let name = ServerName::try_from("localhost").unwrap();
        let tls = server.connector.connect(name, tcp).await.unwrap();
        self.io = Some(Io::Tls(Box::new(tls)));
    }

    async fn login(&mut self, user: &str) -> String {
        let token = STANDARD.encode(format!("\0{user}\0{}", test_password()));
        self.send(&format!("AUTH PLAIN {token}\r\n")).await
    }
}

/// The id in a `250 2.0.0 queued as <id>` reply.
fn queued_id(reply: &str) -> String {
    assert!(reply.starts_with("250 2.0.0 queued as "), "{reply}");
    reply.trim_end()["250 2.0.0 queued as ".len()..].to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn starttls_then_auth_then_submit() {
    let server = server(false).await;
    let mut c = Client::connect(&server, false).await;

    let ehlo = c.send("EHLO laptop\r\n").await;
    assert!(ehlo.contains("STARTTLS"), "{ehlo}");
    assert!(!ehlo.contains("AUTH"), "no AUTH before TLS: {ehlo}");
    let token = STANDARD.encode(format!("\0ana@example.org\0{}", test_password()));
    let reply = c.send(&format!("AUTH PLAIN {token}\r\n")).await;
    assert!(reply.starts_with("538 5.7.11"), "{reply}");
    let reply = c.send("MAIL FROM:<ana@example.org>\r\n").await;
    assert!(reply.starts_with("530 5.7.0"), "{reply}");

    c.starttls(&server).await;
    let ehlo = c.send("EHLO laptop\r\n").await;
    assert!(ehlo.contains("AUTH PLAIN LOGIN"), "{ehlo}");
    assert!(!ehlo.contains("STARTTLS"));
    let reply = c.send("MAIL FROM:<ana@example.org>\r\n").await;
    assert!(reply.starts_with("530"), "still not logged in: {reply}");
    let bad = STANDARD.encode("\0ana@example.org\0wrong");
    let reply = c.send(&format!("AUTH PLAIN {bad}\r\n")).await;
    assert!(reply.starts_with("535 5.7.8"), "{reply}");
    assert!(c.login("ana@example.org").await.starts_with("235"));

    // Only the user's own addresses may send.
    let reply = c.send("MAIL FROM:<bob@example.org>\r\n").await;
    assert!(reply.starts_with("553 5.7.1"), "{reply}");
    let reply = c.send("MAIL FROM:<>\r\n").await;
    assert!(reply.starts_with("553 5.7.1"), "{reply}");
    assert!(
        c.send("MAIL FROM:<ANA@example.org>\r\n")
            .await
            .starts_with("250")
    );
    // Remote recipients are fine once authenticated; unknown local ones not.
    assert!(
        c.send("RCPT TO:<eva@remote.test>\r\n")
            .await
            .starts_with("250")
    );
    let reply = c.send("RCPT TO:<nadie@example.org>\r\n").await;
    assert!(reply.starts_with("550 5.1.1"), "{reply}");
    assert!(
        c.send("RCPT TO:<bob@example.org>\r\n")
            .await
            .starts_with("250")
    );
    assert!(c.send("DATA\r\n").await.starts_with("354"));
    let reply = c
        .send(
            "From: Ana <ana@example.org>\r\nTo: eva@remote.test\r\n\
             Bcc: bob@example.org,\r\n secret@example.org\r\nSubject: Hola\r\n\r\n\
             ..punto\r\n.\r\n",
        )
        .await;
    let id = queued_id(&reply);

    let queued = server.mail.queued_message(&id).await.unwrap().unwrap();
    assert_eq!(queued.mail_from, "ana@example.org");
    let raw = server.mail.queued_message_raw(&queued).await.unwrap();
    let raw = String::from_utf8(raw).unwrap();
    assert!(raw.starts_with("DKIM-Signature: "), "{raw}");
    assert!(raw.contains("Received: from laptop\r\n\tby mail.example.org with ESMTPSA; "));
    assert!(raw.contains("\r\nDate: "));
    assert!(raw.contains("\r\nMessage-ID: <"));
    assert!(!raw.contains("Bcc") && !raw.contains("secret@"), "{raw}");
    assert!(raw.ends_with("Subject: Hola\r\n\r\n.punto\r\n"), "{raw}");

    let ana = server.mail.lookup_recipient("ana@example.org").await;
    let rcpts = server
        .mail
        .submission_status(ana.unwrap().unwrap().id, &id)
        .await
        .unwrap()
        .unwrap();
    let mut got: Vec<_> = rcpts.iter().map(|r| (r.rcpt.as_str(), r.status)).collect();
    got.sort_by_key(|r| r.0);
    assert_eq!(
        got,
        [
            ("bob@example.org", RcptStatus::Pending),
            ("eva@remote.test", RcptStatus::Pending)
        ]
    );
    assert!(c.send("QUIT\r\n").await.starts_with("221"));
}

#[tokio::test(flavor = "multi_thread")]
async fn auth_login_over_implicit_tls() {
    let server = server(true).await;
    let mut c = Client::connect(&server, true).await;
    let ehlo = c.send("EHLO laptop\r\n").await;
    assert!(ehlo.contains("AUTH PLAIN LOGIN") && !ehlo.contains("STARTTLS"));
    assert!(
        c.send("AUTH LOGIN\r\n")
            .await
            .starts_with("334 VXNlcm5hbWU6")
    );
    let user = STANDARD.encode("bob@example.org");
    assert!(
        c.send(&format!("{user}\r\n"))
            .await
            .starts_with("334 UGFzc3dvcmQ6")
    );
    let pass = STANDARD.encode(test_password());
    assert!(c.send(&format!("{pass}\r\n")).await.starts_with("235"));
    assert!(
        c.send("MAIL FROM:<bob@example.org>\r\n")
            .await
            .starts_with("250")
    );
    assert!(
        c.send("RCPT TO:<ana@example.org>\r\n")
            .await
            .starts_with("250")
    );
    assert!(c.send("DATA\r\n").await.starts_with("354"));
    let reply = c.send("Subject: x\r\n\r\nhi\r\n.\r\n").await;
    queued_id(&reply);
}

#[tokio::test(flavor = "multi_thread")]
async fn repeated_login_failures_close_the_session() {
    let server = server(true).await;
    let mut c = Client::connect(&server, true).await;
    c.send("EHLO laptop\r\n").await;
    let bad = STANDARD.encode("\0ana@example.org\0nope");
    for _ in 0..2 {
        let reply = c.send(&format!("AUTH PLAIN {bad}\r\n")).await;
        assert!(reply.starts_with("535"), "{reply}");
    }
    let reply = c.send(&format!("AUTH PLAIN {bad}\r\n")).await;
    assert!(reply.starts_with("421"), "{reply}");
    // Cancelling and acting for another user are refused too.
    let mut c = Client::connect(&server, true).await;
    c.send("EHLO laptop\r\n").await;
    assert!(c.send("AUTH PLAIN\r\n").await.starts_with("334"));
    assert!(c.send("*\r\n").await.starts_with("501"));
    let proxy = STANDARD.encode(format!(
        "bob@example.org\0ana@example.org\0{}",
        test_password()
    ));
    let reply = c.send(&format!("AUTH PLAIN {proxy}\r\n")).await;
    assert!(reply.starts_with("535"), "{reply}");
    let reply = c.send("AUTH CRAM-MD5\r\n").await;
    assert!(reply.starts_with("504"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn submission_is_never_filtered() {
    // A filter that would refuse this client at RCPT (it is blocklisted)
    // and this message after DATA (its domain asks for rejection, and
    // nothing here is signed yet).
    let dns = rp_antispam::StaticDns::new()
        .address("1.0.0.127.bl.test", "127.0.0.2".parse().unwrap())
        .txt("example.org", "v=spf1 -all")
        .txt("_dmarc.example.org", "v=DMARC1; p=reject");
    let mut config = rp_antispam::Config::new("mail.example.org");
    config.dnsbl = vec!["bl.test".into()];
    let resolver = rp_antispam::Resolver::fixed(dns).unwrap();
    let filter = Arc::new(Filter::new(config, resolver));
    let server = server_filtered(true, OutboundPolicy::default(), Some(filter)).await;

    let mut c = Client::connect(&server, true).await;
    c.send("EHLO [127.0.0.1]\r\n").await;
    assert!(c.login("ana@example.org").await.starts_with("235"));
    c.send("MAIL FROM:<ana@example.org>\r\n").await;
    let reply = c.send("RCPT TO:<bob@example.org>\r\n").await;
    assert!(reply.starts_with("250"), "{reply}");
    c.send("DATA\r\n").await;
    let reply = c
        .send("From: ana@example.org\r\nSubject: x\r\n\r\nhi\r\n.\r\n")
        .await;
    let id = queued_id(&reply);
    let message = server.mail.queued_message(&id).await.unwrap().unwrap();
    let raw = server.mail.queued_message_raw(&message).await.unwrap();
    let raw = String::from_utf8(raw).unwrap();
    assert!(!raw.contains("Authentication-Results"), "{raw}");
    assert!(!raw.contains("X-Spam-Status"), "{raw}");
}

#[tokio::test(flavor = "multi_thread")]
async fn sending_rate_is_limited_per_account() {
    let policy = OutboundPolicy {
        limiter: Arc::new(MemoryRateLimiter::new(1, Duration::from_secs(3600))),
        ..OutboundPolicy::default()
    };
    let server = server_with(true, policy).await;
    let mut c = Client::connect(&server, true).await;
    c.send("EHLO laptop\r\n").await;
    assert!(c.login("ana@example.org").await.starts_with("235"));
    for expected in ["250", "450 4.7.0"] {
        c.send("MAIL FROM:<ana@example.org>\r\n").await;
        c.send("RCPT TO:<eva@remote.test>\r\n").await;
        c.send("DATA\r\n").await;
        let reply = c.send("Subject: x\r\n\r\nhi\r\n.\r\n").await;
        assert!(reply.starts_with(expected), "{reply}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_logins_count_across_connections() {
    let server = server_limited(|config| {
        config.limiter = Arc::new(MemoryLimiter::new(LoginLimits {
            per_ip: 100,
            per_user: 2,
            window: Duration::from_secs(60),
        }));
    })
    .await;
    let bad = STANDARD.encode("\0ana@example.org\0nope");
    for _ in 0..2 {
        let mut c = Client::connect(&server, true).await;
        c.send("EHLO laptop\r\n").await;
        let reply = c.send(&format!("AUTH PLAIN {bad}\r\n")).await;
        assert!(reply.starts_with("535"), "{reply}");
    }
    // Now even the right password is not checked.
    let mut c = Client::connect(&server, true).await;
    c.send("EHLO laptop\r\n").await;
    let reply = c.login("ana@example.org").await;
    assert!(
        reply.starts_with("421 4.7.0 too many login attempts"),
        "{reply}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn one_client_holds_only_its_share_of_connections() {
    let server = server_limited(|config| {
        config.implicit_tls = false;
        config.max_connections_per_client = 1;
    })
    .await;
    let _held = Client::connect(&server, false).await;
    let mut tcp = TcpStream::connect(server.addr).await.unwrap();
    let mut refused = String::new();
    tcp.read_to_string(&mut refused).await.unwrap();
    assert_eq!(refused, "421 4.3.2 too many connections\r\n");
}
