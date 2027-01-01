use super::*;
use rp_blob::{BlobStore, FsBlobStore};
use rp_net::access::AccessPolicy;
use rp_store::Store;
use rp_store_postgres::PostgresStore;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;

fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}

const MESSAGE: &[u8] = b"From: Eva <eva@example.net>\r\n\
    To: ana@example.org\r\n\
    Subject: Hola\r\n\
    Content-Type: multipart/mixed; boundary=b\r\n\
    \r\n\
    --b\r\n\
    Content-Type: text/plain\r\n\
    \r\n\
    primero\r\n\
    --b\r\n\
    Content-Type: text/html\r\n\
    \r\n\
    <b>segundo</b>\r\n\
    --b--\r\n";

struct Server {
    _dir: tempfile::TempDir,
    mail: Mail,
    store: Arc<dyn Store>,
    /// The same store, for what only a test may do to it.
    pg: Arc<PostgresStore>,
    blobs: Arc<dyn BlobStore>,
    addr: SocketAddr,
    account: Account,
}

async fn start(plaintext: bool) -> Server {
    start_with(plaintext, |_| {}).await
}

async fn start_with(plaintext: bool, configure: impl FnOnce(&mut Config)) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let pg = Arc::new(rp_store_postgres::testing::store().await);
    let store: Arc<dyn Store> = pg.clone();
    let blobs: Arc<dyn BlobStore> = Arc::new(FsBlobStore::new(dir.path().join("blobs")));
    let mail = Mail::new(store.clone(), blobs.clone());
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    let account = mail
        .create_user(org, "ana@example.org", "Ana", test_password().into())
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = Config::new();
    config.allow_plaintext_auth = plaintext;
    configure(&mut config);
    tokio::spawn(serve(listener, mail.clone(), config, false));
    Server {
        _dir: dir,
        mail,
        store,
        pg,
        blobs,
        addr,
        account,
    }
}

struct Client {
    io: BufReader<TcpStream>,
    next: u32,
}

impl Client {
    async fn connect(addr: SocketAddr) -> (Self, String) {
        let mut io = BufReader::new(TcpStream::connect(addr).await.unwrap());
        let mut greeting = String::new();
        io.read_line(&mut greeting).await.unwrap();
        (Self { io, next: 1 }, greeting)
    }

    async fn login(addr: SocketAddr) -> Self {
        let (mut client, _) = Self::connect(addr).await;
        let reply = client
            .run(&format!("LOGIN ana@example.org {}", test_password()))
            .await;
        assert!(reply.contains(" OK "), "{reply}");
        client
    }

    /// Sends a command and collects everything up to its tagged reply.
    async fn run(&mut self, command: &str) -> String {
        let tag = format!("t{}", self.next);
        self.next += 1;
        let line = format!("{tag} {command}\r\n");
        self.io.get_mut().write_all(line.as_bytes()).await.unwrap();
        let mut all = String::new();
        loop {
            let mut line = Vec::new();
            let n = self.io.read_until(b'\n', &mut line).await.unwrap();
            assert!(n > 0, "connection closed; so far: {all}");
            let text = String::from_utf8_lossy(&line).into_owned();
            all.push_str(&text);
            if text.starts_with(&format!("{tag} ")) {
                return all;
            }
        }
    }
}

async fn select_with_message(server: &Server) -> Client {
    server
        .mail
        .deliver(&server.account, Arc::new(MESSAGE.to_vec()))
        .await
        .unwrap();
    let mut client = Client::login(server.addr).await;
    let reply = client.run("SELECT INBOX").await;
    assert!(reply.contains("* 1 EXISTS"), "{reply}");
    client
}

#[tokio::test(flavor = "multi_thread")]
async fn plaintext_login_is_refused_without_tls() {
    let server = start(false).await;
    let (mut client, greeting) = Client::connect(server.addr).await;
    assert!(greeting.contains("LOGINDISABLED"), "{greeting}");
    assert!(!greeting.contains("AUTH=PLAIN"), "{greeting}");
    let reply = client
        .run(&format!("LOGIN ana@example.org {}", test_password()))
        .await;
    assert!(reply.contains("NO [PRIVACYREQUIRED]"), "{reply}");
    let reply = client
        .run(&format!(
            "AUTHENTICATE PLAIN {}",
            sasl_plain("a", test_password())
        ))
        .await;
    assert!(reply.contains("NO [PRIVACYREQUIRED]"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn commands_need_authentication() {
    let server = start(true).await;
    let (mut client, _) = Client::connect(server.addr).await;
    for command in ["SELECT INBOX", "LIST \"\" \"*\"", "FETCH 1 FLAGS"] {
        let reply = client.run(command).await;
        assert!(reply.contains("NO authenticate first"), "{reply}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_password_fails_and_three_strikes_disconnect() {
    let server = start(true).await;
    let (mut client, _) = Client::connect(server.addr).await;
    for _ in 0..2 {
        let reply = client.run("LOGIN ana@example.org mala").await;
        assert!(reply.contains("NO [AUTHENTICATIONFAILED]"), "{reply}");
    }
    let tag_line = "t9 LOGIN ana@example.org mala\r\n";
    client
        .io
        .get_mut()
        .write_all(tag_line.as_bytes())
        .await
        .unwrap();
    let mut all = String::new();
    client.io.read_to_string(&mut all).await.unwrap();
    assert!(all.contains("* BYE"), "{all}");
}

#[tokio::test(flavor = "multi_thread")]
async fn sasl_plain_login_works_inline_and_after_continuation() {
    let server = start(true).await;
    let credentials = sasl_plain("ana@example.org", test_password());

    let (mut client, _) = Client::connect(server.addr).await;
    let reply = client
        .run(&format!("AUTHENTICATE PLAIN {credentials}"))
        .await;
    assert!(reply.contains("OK [CAPABILITY"), "{reply}");

    let (mut client, _) = Client::connect(server.addr).await;
    client
        .io
        .get_mut()
        .write_all(b"a AUTHENTICATE PLAIN\r\n")
        .await
        .unwrap();
    let mut line = String::new();
    client.io.read_line(&mut line).await.unwrap();
    assert!(line.starts_with('+'), "{line}");
    let data = format!("{credentials}\r\n");
    client
        .io
        .get_mut()
        .write_all(data.as_bytes())
        .await
        .unwrap();
    line.clear();
    client.io.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("a OK"), "{line}");
}

/// A SASL PLAIN response that asks to act as `authzid`.
fn sasl_plain_as(authzid: &str, user: &str, password: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("{authzid}\0{user}\0{password}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn sasl_plain_refuses_to_act_as_another_user() {
    let server = start(true).await;
    let ana = "ana@example.org";
    let (mut client, _) = Client::connect(server.addr).await;

    // The right password for ana, asking to act as eva: authentication
    // succeeded, authorization did not (RFC 9051 7.1). Nobody logs in.
    let as_eva = sasl_plain_as("eva@example.org", ana, test_password());
    let reply = client.run(&format!("AUTHENTICATE PLAIN {as_eva}")).await;
    assert!(reply.contains("NO [AUTHORIZATIONFAILED]"), "{reply}");
    let reply = client.run("SELECT INBOX").await;
    assert!(reply.contains("NO authenticate first"), "{reply}");

    // A wrong password or an unknown user gets what LOGIN gets, so the
    // authzid does not tell a right password from a wrong one for free:
    // these failures count, and the third ends the session.
    let wrong_password = rp_core::AccountId::generate().to_string();
    let wrong = sasl_plain_as("eva@example.org", ana, &wrong_password);
    let reply = client.run(&format!("AUTHENTICATE PLAIN {wrong}")).await;
    assert!(reply.contains("NO [AUTHENTICATIONFAILED]"), "{reply}");
    let unknown = sasl_plain_as("eva@example.org", "nadie@example.org", &wrong_password);
    let reply = client.run(&format!("AUTHENTICATE PLAIN {unknown}")).await;
    assert!(reply.contains("NO [AUTHENTICATIONFAILED]"), "{reply}");
    client.expect("* BYE", Duration::from_secs(5)).await;
    // And the server closes the connection after it.
    let mut rest = String::new();
    let closed = timeout(Duration::from_secs(5), client.io.read_to_string(&mut rest)).await;
    assert!(
        matches!(closed, Ok(Ok(_))),
        "no clean close after BYE: {closed:?}; got: {rest}"
    );

    // An authzid that is the authcid itself is no other user, and neither
    // is one that names the same account in another case: logins ignore
    // case, so both identities are ana's (RFC 9051 7.1: AUTHORIZATIONFAILED
    // "is only applicable when the authentication and authorization
    // identities are different").
    for (authzid, authcid) in [
        (ana, ana),
        (ana, "Ana@Example.ORG"),
        ("ANA@example.org", ana),
    ] {
        let (mut client, _) = Client::connect(server.addr).await;
        let as_self = sasl_plain_as(authzid, authcid, test_password());
        let reply = client.run(&format!("AUTHENTICATE PLAIN {as_self}")).await;
        assert!(
            reply.contains("OK [CAPABILITY"),
            "{authzid}/{authcid}: {reply}"
        );
    }

    // A disabled account's right password is not confirmed either.
    let disable = rp_mail::admin::UserUpdate {
        disabled: Some(true),
        ..Default::default()
    };
    server
        .mail
        .update_user(None, server.account.id, disable)
        .await
        .unwrap();
    let (mut client, _) = Client::connect(server.addr).await;
    let reply = client.run(&format!("AUTHENTICATE PLAIN {as_eva}")).await;
    assert!(reply.contains("NO [AUTHENTICATIONFAILED]"), "{reply}");
}

/// A server certificate for STARTTLS. The tests that use it never finish
/// a handshake: they look at what the server answers in the clear.
fn tls_acceptor() -> TlsAcceptor {
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::crypto::aws_lc_rs;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = CertificateDer::from(certified.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

/// Whether the capability list in `reply` (untagged or a response code)
/// names `capability`.
fn announces(reply: &str, capability: &str) -> bool {
    let start = reply.find("CAPABILITY ").expect(reply) + "CAPABILITY ".len();
    let end = reply[start..].find([']', '\r']).unwrap() + start;
    reply[start..end].split(' ').any(|c| c == capability)
}

/// STARTTLS is valid only in the not authenticated state (RFC 9051 3 and
/// 6.2, RFC 3501 3 and 6.2): once logged in it is BAD, in the authenticated
/// and in the selected state, and the session goes on in the clear just as
/// it was. Before login it is still taken.
#[tokio::test(flavor = "multi_thread")]
async fn starttls_after_login_is_bad_and_changes_nothing() {
    let server = start_with(true, |config| config.tls = Some(tls_acceptor())).await;
    let (mut client, _) = Client::connect(server.addr).await;
    let reply = client.run("STARTTLS").await;
    assert!(reply.starts_with("t1 OK "), "{reply}");
    drop(client);

    server
        .mail
        .deliver(&server.account, Arc::new(MESSAGE.to_vec()))
        .await
        .unwrap();
    let mut client = Client::login(server.addr).await;
    let reply = client.run("STARTTLS").await;
    assert_eq!(
        reply,
        "t2 BAD STARTTLS is only valid before authentication\r\n"
    );
    let reply = client.run("SELECT INBOX").await;
    assert!(reply.contains("* 1 EXISTS"), "{reply}");
    let reply = client.run("STARTTLS").await;
    assert_eq!(
        reply,
        "t4 BAD STARTTLS is only valid before authentication\r\n"
    );
    // Still logged in, the mailbox still selected, and the next commands,
    // pipelined behind a refused STARTTLS too, read in the clear.
    let reply = client.run("FETCH 1 FLAGS").await;
    assert!(reply.contains("* 1 FETCH (FLAGS ("), "{reply}");
    assert!(reply.contains("t5 OK "), "{reply}");
    client
        .io
        .get_mut()
        .write_all(b"p1 STARTTLS\r\np2 NOOP\r\n")
        .await
        .unwrap();
    let reply = client.run("LOGOUT").await;
    assert!(
        reply.starts_with("p1 BAD STARTTLS is only valid before authentication\r\np2 OK "),
        "{reply}"
    );
    assert!(reply.ends_with("t6 OK LOGOUT completed\r\n"), "{reply}");
}

/// STARTTLS is offered before login only (RFC 9051 6.2): not in the
/// capabilities of the login's OK, nor in CAPABILITY after it.
#[tokio::test(flavor = "multi_thread")]
async fn capability_after_login_does_not_offer_starttls() {
    let server = start_with(true, |config| config.tls = Some(tls_acceptor())).await;
    let (mut client, greeting) = Client::connect(server.addr).await;
    assert!(announces(&greeting, "STARTTLS"), "{greeting}");
    let reply = client.run("CAPABILITY").await;
    assert!(announces(&reply, "STARTTLS"), "{reply}");
    let reply = client
        .run(&format!("LOGIN ana@example.org {}", test_password()))
        .await;
    assert!(reply.contains(" OK [CAPABILITY "), "{reply}");
    assert!(!announces(&reply, "STARTTLS"), "{reply}");
    let reply = client.run("CAPABILITY").await;
    assert!(!announces(&reply, "STARTTLS"), "{reply}");
    let reply = client.run("SELECT INBOX").await;
    assert!(reply.contains(" OK "), "{reply}");
    let reply = client.run("CAPABILITY").await;
    assert!(!announces(&reply, "STARTTLS"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn list_reports_special_use() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    let reply = client.run("LIST \"\" \"*\"").await;
    assert!(reply.contains("\"INBOX\""), "{reply}");
    assert!(reply.contains("\\Sent"), "{reply}");
    assert!(reply.contains("\\Trash"), "{reply}");

    let reply = client.run("LIST \"\" \"\"").await;
    assert!(reply.contains("(\\Noselect) \"/\" \"\""), "{reply}");
    let reply = client.run("LSUB \"\" \"S%\"").await;
    assert!(
        reply.contains("LSUB") && reply.contains("\"Sent\""),
        "{reply}"
    );
    assert!(!reply.contains("INBOX"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn fetch_returns_what_thunderbird_asks_for() {
    let server = start(true).await;
    let mut client = select_with_message(&server).await;

    let reply = client
        .run("UID FETCH 1:* (UID RFC822.SIZE FLAGS BODY.PEEK[HEADER.FIELDS (Subject From)])")
        .await;
    assert!(
        reply.contains(&format!("RFC822.SIZE {}", MESSAGE.len())),
        "{reply}"
    );
    assert!(
        reply.contains("BODY[HEADER.FIELDS (Subject From)]"),
        "{reply}"
    );
    assert!(reply.contains("Subject: Hola\r\n"), "{reply}");
    assert!(!reply.contains("To: ana"), "{reply}");
    assert!(
        reply.contains("FLAGS (\\Recent)"),
        "peek must not set \\Seen: {reply}"
    );

    let reply = client.run("FETCH 1 (ENVELOPE BODYSTRUCTURE)").await;
    assert!(reply.contains("\"Hola\""), "{reply}");
    assert!(reply.contains("\"eva\" \"example.net\""), "{reply}");
    assert!(reply.contains("\"html\""), "{reply}");
    assert!(reply.contains("\"mixed\""), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn fetch_full_message_is_byte_exact_and_sets_seen() {
    let server = start(true).await;
    let mut client = select_with_message(&server).await;
    let reply = client.run("FETCH 1 BODY[]").await;
    let expected = String::from_utf8_lossy(MESSAGE);
    assert!(
        reply.contains(&format!("{{{}}}\r\n{expected}", MESSAGE.len())),
        "{reply}"
    );
    assert!(reply.contains("\\Seen"), "{reply}");

    let reply = client.run("STATUS INBOX (UNSEEN MESSAGES)").await;
    assert!(reply.contains("MESSAGES 1"), "{reply}");
    assert!(reply.contains("UNSEEN 0"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn fetch_parts_and_partial() {
    let server = start(true).await;
    let mut client = select_with_message(&server).await;

    let reply = client.run("FETCH 1 BODY.PEEK[1]").await;
    assert!(reply.contains("{7}\r\nprimero"), "{reply}");
    let reply = client.run("FETCH 1 BODY.PEEK[2.MIME]").await;
    assert!(reply.contains("Content-Type: text/html"), "{reply}");
    let reply = client.run("FETCH 1 BODY.PEEK[]<0.4>").await;
    assert!(reply.contains("BODY[]<0> {4}\r\nFrom"), "{reply}");
    let reply = client.run("FETCH 1 BODY.PEEK[TEXT]").await;
    assert!(reply.contains("--b\r\n"), "{reply}");
    assert!(!reply.contains("Subject: Hola"), "{reply}");
    let reply = client.run("FETCH 1 BODY.PEEK[9]").await;
    assert!(reply.contains("{0}\r\n"), "{reply}");
}

/// A message for BINARY (RFC 9051 6.4.5): text in quoted-printable, octets
/// with NUL in base64, text with LF line breaks in base64, then an attached
/// message and a nested multipart, which are not leaf parts.
const BINARY_MESSAGE: &[u8] = b"From: Eva <eva@example.net>\r\n\
    To: ana@example.org\r\n\
    Subject: Adjuntos\r\n\
    Content-Type: multipart/mixed; boundary=b\r\n\
    \r\n\
    --b\r\n\
    Content-Type: text/plain; charset=utf-8\r\n\
    Content-Transfer-Encoding: quoted-printable\r\n\
    \r\n\
    Caf=C3=A9 con le=\r\n\
    che\r\n\
    --b\r\n\
    Content-Type: application/octet-stream\r\n\
    Content-Transfer-Encoding: base64\r\n\
    \r\n\
    AAECA3+A/w==\r\n\
    --b\r\n\
    Content-Type: text/plain\r\n\
    Content-Transfer-Encoding: base64\r\n\
    \r\n\
    dW5vCmRvcw0KdHJlcw==\r\n\
    --b\r\n\
    Content-Type: message/rfc822\r\n\
    \r\n\
    Subject: dentro\r\n\
    \r\n\
    hola\r\n\
    --b\r\n\
    Content-Type: multipart/alternative; boundary=c\r\n\
    \r\n\
    --c\r\n\
    Content-Type: text/plain\r\n\
    \r\n\
    alt\r\n\
    --c--\r\n\
    --b--\r\n";

/// A part in a transfer encoding the server cannot remove.
const UUENCODED: &[u8] = b"From: Eva <eva@example.net>\r\n\
    To: ana@example.org\r\n\
    Subject: Viejo\r\n\
    Content-Type: application/octet-stream\r\n\
    Content-Transfer-Encoding: x-uuencode\r\n\
    \r\n\
    begin 644 a.bin\r\n\
    end\r\n";

impl Client {
    /// Like `run`, but the reply as bytes, with each literal read by its
    /// length, so binary data (NUL, bare CR or LF) arrives exactly.
    async fn run_bytes(&mut self, command: &str) -> Vec<u8> {
        let tag = format!("t{}", self.next);
        self.next += 1;
        self.run_bytes_as(&tag, command).await
    }

    /// `run_bytes` with the tag given.
    async fn run_bytes_as(&mut self, tag: &str, command: &str) -> Vec<u8> {
        self.send_line(&format!("{tag} {command}")).await;
        let mut all = Vec::new();
        loop {
            let mut line = Vec::new();
            let n = self.io.read_until(b'\n', &mut line).await.unwrap();
            assert!(n > 0, "connection closed; so far: {}", shown(&all));
            all.extend_from_slice(&line);
            if line.starts_with(format!("{tag} ").as_bytes()) {
                return all;
            }
            if let Some(length) = literal_length(&line) {
                let mut data = vec![0; length];
                self.io.read_exact(&mut data).await.unwrap();
                all.extend_from_slice(&data);
            }
        }
    }
}

/// The length of the literal, `{n}` or `~{n}`, that ends `line`, if any.
fn literal_length(line: &[u8]) -> Option<usize> {
    let line = line.strip_suffix(b"}\r\n")?;
    let open = line.iter().rposition(|&b| b == b'{')?;
    std::str::from_utf8(&line[open + 1..]).ok()?.parse().ok()
}

fn has(reply: &[u8], needle: &[u8]) -> bool {
    reply.windows(needle.len()).any(|w| w == needle)
}

fn shown(reply: &[u8]) -> String {
    String::from_utf8_lossy(reply).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn binary_fetch_sends_parts_decoded() {
    let server = start(true).await;
    server
        .mail
        .deliver(&server.account, Arc::new(BINARY_MESSAGE.to_vec()))
        .await
        .unwrap();
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;

    let cases: [(&str, &[u8]); 11] = [
        // Quoted-printable text, decoded: 8-bit but no NUL, so a literal.
        (
            "BINARY.PEEK[1]",
            b"BINARY[1] {15}\r\nCaf\xc3\xa9 con leche)",
        ),
        // NUL needs a literal8 (RFC 9051 4.3.1); a window without one does
        // not. Offsets count decoded octets.
        (
            "BINARY.PEEK[2]",
            b"BINARY[2] ~{7}\r\n\x00\x01\x02\x03\x7f\x80\xff)",
        ),
        ("BINARY.PEEK[2]<1.3>", b"BINARY[2]<1> {3}\r\n\x01\x02\x03)"),
        (
            "BINARY.PEEK[2]<4.100>",
            b"BINARY[2]<4> {3}\r\n\x7f\x80\xff)",
        ),
        ("BINARY.PEEK[2]<0.1>", b"BINARY[2]<0> ~{1}\r\n\x00)"),
        ("BINARY.PEEK[1]<10.100>", b"BINARY[1]<10> {5}\r\nleche)"),
        ("BINARY.PEEK[1]<15.1>", b"BINARY[1]<15> {0}\r\n)"),
        // Text whose line breaks were LF before base64: sent with CRLF
        // (RFC 9051 7.5.2).
        ("BINARY.PEEK[3]", b"BINARY[3] {14}\r\nuno\r\ndos\r\ntres)"),
        // The leaves of an attached message and of a nested multipart.
        ("BINARY.PEEK[4.1]", b"BINARY[4.1] {4}\r\nhola)"),
        ("BINARY.PEEK[5.1]", b"BINARY[5.1] {3}\r\nalt)"),
        // A part that does not exist is NIL (RFC 9051 4.5 and 7.5.2), not
        // an empty part.
        ("BINARY.PEEK[9]", b"BINARY[9] NIL)"),
    ];
    for (item, expected) in cases {
        let reply = client.run_bytes(&format!("FETCH 1 ({item})")).await;
        assert!(has(&reply, expected), "{item}: {}", shown(&reply));
        assert!(has(&reply, b" OK FETCH completed"), "{}", shown(&reply));
    }

    // BINARY.SIZE is the length of what BINARY sends (RFC 9051 7.5.2).
    for (part, size) in [("1", 15), ("2", 7), ("3", 14), ("4.1", 4), ("5.1", 3)] {
        let reply = client
            .run_bytes(&format!(
                "FETCH 1 (BINARY.SIZE[{part}] BINARY.PEEK[{part}])"
            ))
            .await;
        let literal = format!("BINARY.SIZE[{part}] {size} BINARY[{part}] {{{size}}}\r\n");
        let literal8 = format!("BINARY.SIZE[{part}] {size} BINARY[{part}] ~{{{size}}}\r\n");
        assert!(
            has(&reply, literal.as_bytes()) || has(&reply, literal8.as_bytes()),
            "{part}: {}",
            shown(&reply)
        );
    }
    // A part that does not exist: BINARY is NIL and its size 0.
    let reply = client
        .run_bytes("FETCH 1 (BINARY.SIZE[9] BINARY.PEEK[9]<0.5>)")
        .await;
    assert!(
        has(&reply, b"BINARY.SIZE[9] 0 BINARY[9]<0> NIL)"),
        "{}",
        shown(&reply)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn binary_fetch_sets_seen_unless_peek_or_read_only() {
    let server = start(true).await;
    for _ in 0..2 {
        server
            .mail
            .deliver(&server.account, Arc::new(BINARY_MESSAGE.to_vec()))
            .await
            .unwrap();
    }
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;

    // BINARY.PEEK and BINARY.SIZE leave `\Seen` alone.
    let reply = client.run("FETCH 1 (BINARY.PEEK[1] BINARY.SIZE[2])").await;
    assert!(reply.contains("BINARY.SIZE[2] 7"), "{reply}");
    assert!(!reply.contains("FLAGS"), "{reply}");
    let reply = client.run("FETCH 1 (FLAGS)").await;
    assert!(!reply.contains("\\Seen"), "{reply}");

    // BINARY sets it, and the response says so.
    let reply = client.run("FETCH 1 (BINARY[2]<1.2>)").await;
    assert!(reply.contains("FLAGS (\\Seen"), "{reply}");
    let reply = client.run("STATUS INBOX (UNSEEN)").await;
    assert!(reply.contains("UNSEEN 1"), "{reply}");

    // A mailbox opened read-only changes nothing.
    let mut reader = Client::login(server.addr).await;
    reader.run("EXAMINE INBOX").await;
    let reply = reader.run("FETCH 2 (BINARY[1])").await;
    assert!(reply.contains("BINARY[1] {15}"), "{reply}");
    assert!(!reply.contains("\\Seen"), "{reply}");
    let reply = reader.run("FETCH 2 (FLAGS)").await;
    assert!(!reply.contains("\\Seen"), "{reply}");
    let reply = client.run("STATUS INBOX (UNSEEN)").await;
    assert!(reply.contains("UNSEEN 1"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn binary_fetch_refuses_unknown_encodings_and_parts_that_are_not_leaves() {
    let server = start(true).await;
    for raw in [BINARY_MESSAGE, UUENCODED] {
        server
            .mail
            .deliver(&server.account, Arc::new(raw.to_vec()))
            .await
            .unwrap();
    }
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;

    // RFC 9051 7.5.2: an encoding the server cannot remove fails the
    // request with UNKNOWN-CTE, for BINARY.SIZE too; nothing of the
    // message is sent and it is not marked `\Seen`.
    for item in ["BINARY.PEEK[1]", "BINARY.SIZE[1]", "BINARY[1]<0.4>"] {
        let reply = client.run(&format!("FETCH 2 (FLAGS {item})")).await;
        assert!(reply.contains(" NO [UNKNOWN-CTE] "), "{item}: {reply}");
        assert!(!reply.contains("* 2 FETCH"), "{item}: {reply}");
    }

    // RFC 9051 6.4.5: leaf parts only. The empty section is the whole
    // message.
    for item in [
        "BINARY.PEEK[4]",
        "BINARY[5]",
        "BINARY.SIZE[4]",
        "BINARY.PEEK[]",
        "BINARY.SIZE[]",
    ] {
        let reply = client.run(&format!("FETCH 1 (UID {item})")).await;
        assert!(
            reply.contains(" NO BINARY needs a body part"),
            "{item}: {reply}"
        );
        assert!(!reply.contains("* 1 FETCH"), "{item}: {reply}");
    }
    // An unknown encoding is the one reported when both happen.
    let reply = client
        .run("FETCH 1:2 (BINARY.PEEK[4] BINARY.PEEK[1])")
        .await;
    assert!(reply.contains(" NO [UNKNOWN-CTE] "), "{reply}");
    assert!(!reply.contains(" FETCH ("), "{reply}");

    // The other messages are answered; the one refused stays unseen.
    let reply = client.run("FETCH 1:2 (BINARY[1])").await;
    assert!(reply.contains("* 1 FETCH (BINARY[1] {15}"), "{reply}");
    assert!(reply.contains("FLAGS (\\Seen"), "{reply}");
    assert!(!reply.contains("* 2 FETCH"), "{reply}");
    assert!(reply.contains(" NO [UNKNOWN-CTE] "), "{reply}");
    let reply = client.run("FETCH 1:2 (FLAGS)").await;
    assert!(reply.contains("* 1 FETCH (FLAGS (\\Seen"), "{reply}");
    assert!(reply.contains("* 2 FETCH (FLAGS (\\Recent))"), "{reply}");

    // BODY still sends the part as stored.
    let reply = client.run("FETCH 2 (BODY.PEEK[1])").await;
    assert!(reply.contains("begin 644 a.bin"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn binary_of_the_whole_message_does_not_hide_an_unknown_encoding() {
    let server = start(true).await;
    for raw in [BINARY_MESSAGE, UUENCODED] {
        server
            .mail
            .deliver(&server.account, Arc::new(raw.to_vec()))
            .await
            .unwrap();
    }
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;

    // The empty section is refused for every message, but a part named
    // beside it whose encoding the server cannot remove still makes the
    // NO an UNKNOWN-CTE (RFC 9051 7.5.2, MUST).
    for command in [
        "FETCH 2 (BINARY.PEEK[] BINARY.PEEK[1])",
        "FETCH 2 (BINARY.SIZE[1] BINARY.SIZE[])",
        "FETCH 1:2 (BINARY[] BINARY[1])",
    ] {
        let reply = client.run(command).await;
        assert!(reply.contains(" NO [UNKNOWN-CTE] "), "{command}: {reply}");
        assert!(!reply.contains(" FETCH ("), "{command}: {reply}");
    }
    // Without one, the empty section is the reason, also when no message
    // matches.
    for command in [
        "FETCH 1 (BINARY.PEEK[] BINARY.PEEK[1])",
        "UID FETCH 99 (BINARY[] BINARY[1])",
    ] {
        let reply = client.run(command).await;
        assert!(
            reply.contains(" NO BINARY needs a body part"),
            "{command}: {reply}"
        );
        assert!(!reply.contains(" FETCH ("), "{command}: {reply}");
    }
    let reply = client.run("FETCH 1:2 (FLAGS)").await;
    assert!(!reply.contains("\\Seen"), "{reply}");
}

/// A FETCH with MODSEQ enables CONDSTORE (RFC 7162 3.1) even when BINARY
/// of the empty section refuses it: later flag answers carry the UID and
/// MODSEQ.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_binary_fetch_with_modseq_still_enables_condstore() {
    let server = start(true).await;
    server
        .mail
        .deliver(&server.account, Arc::new(BINARY_MESSAGE.to_vec()))
        .await
        .unwrap();
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    let reply = client.run("FETCH 1 (MODSEQ BINARY.PEEK[])").await;
    assert!(reply.contains(" NO BINARY needs a body part"), "{reply}");
    assert!(reply.contains("* OK [HIGHESTMODSEQ "), "{reply}");
    let reply = client.run("STORE 1 +FLAGS (\\Flagged)").await;
    assert!(reply.contains("UID 1"), "{reply}");
    assert!(reply.contains("MODSEQ ("), "{reply}");
}

/// Parts BINARY sends as stored or cannot reach: text in UTF-16LE, whose
/// line breaks are not the octets CR LF, and an attached message in
/// base64, whose parts are not among the stored octets.
const ODD_PARTS: &[u8] = b"From: Eva <eva@example.net>\r\n\
    To: ana@example.org\r\n\
    Subject: Raros\r\n\
    Content-Type: multipart/mixed; boundary=b\r\n\
    \r\n\
    --b\r\n\
    Content-Type: text/plain; charset=utf-16le; name=a.txt\r\n\
    Content-Transfer-Encoding: base64\r\n\
    \r\n\
    CgEgAG8AawANAAoAbABpAG4AZQAyAA0ACgA=\r\n\
    --b\r\n\
    Content-Type: message/rfc822\r\n\
    Content-Transfer-Encoding: base64\r\n\
    \r\n\
    U3ViamVjdDogZGVudHJvDQoNCmhvbGENCg==\r\n\
    --b--\r\n";

#[tokio::test(flavor = "multi_thread")]
async fn binary_sends_wide_text_as_stored_and_reads_parts_of_an_encoded_message() {
    let server = start(true).await;
    server
        .mail
        .deliver(&server.account, Arc::new(ODD_PARTS.to_vec()))
        .await
        .unwrap();
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;

    // "\u{10a} ok\r\nline2\r\n" in UTF-16LE: 26 octets, 0x0A and 0x0D among
    // them, which are not line breaks of their own.
    let utf16: Vec<u8> = "\u{10a} ok\r\nline2\r\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let reply = client
        .run_bytes("FETCH 1 (BINARY.SIZE[1] BINARY.PEEK[1])")
        .await;
    let mut expected = b"BINARY.SIZE[1] 26 BINARY[1] ~{26}\r\n".to_vec();
    expected.extend_from_slice(&utf16);
    expected.push(b')');
    assert!(has(&reply, &expected), "{}", shown(&reply));

    // Part 2.1 is inside part 2's base64. The message there was parsed
    // from the decoded body, and RFC 9051 6.4.5.1 numbers its parts, so
    // BINARY reads 2.1 from there, as BODY does.
    let reply = client
        .run("FETCH 1 (BINARY.SIZE[2.1] BINARY.PEEK[2.1] BODY.PEEK[2.1])")
        .await;
    assert!(
        reply.contains("BINARY.SIZE[2.1] 6 BINARY[2.1] {6}\r\nhola\r\n BODY[2.1] {6}\r\nhola\r\n)"),
        "{reply}"
    );
    let reply = client.run("FETCH 1 (FLAGS)").await;
    assert!(!reply.contains("\\Seen"), "{reply}");
    let reply = client.run("FETCH 1 (BINARY[2.1])").await;
    assert!(reply.contains("FLAGS (\\Seen"), "{reply}");
    assert!(reply.contains("BINARY[2.1] {6}\r\nhola\r\n"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn append_refuses_a_literal8_without_the_binary_capability() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    let reply = client.run("CAPABILITY").await;
    assert!(!reply.contains("BINARY"), "{reply}");

    // RFC 9051 Appendix B: IMAP4rev2 has BINARY's FETCH items but not its
    // APPEND, which comes with the BINARY capability.
    client.send_line("a APPEND INBOX ~{5}").await;
    client.expect("+", Duration::from_secs(5)).await;
    client.send_line("h\0llo").await;
    let reply = client.expect("a ", Duration::from_secs(5)).await;
    assert!(reply.contains("a BAD"), "{reply}");
    let reply = client.run("STATUS INBOX (MESSAGES)").await;
    assert!(reply.contains("MESSAGES 0"), "{reply}");

    let reply = client.run_literal("APPEND INBOX", "hello").await;
    assert!(reply.contains(" OK [APPENDUID"), "{reply}");
}

/// `body` attached as the second part of a forwarded message, as
/// `message/{subtype}` with `encoding` in its Content-Transfer-Encoding.
fn attached_message(subtype: &str, encoding: &str, body: &str) -> Vec<u8> {
    format!(
        "From: Eva <eva@example.net>\r\n\
         To: ana@example.org\r\n\
         Subject: Fwd\r\n\
         Content-Type: multipart/mixed; boundary=b\r\n\
         \r\n\
         --b\r\n\
         Content-Type: text/plain\r\n\
         \r\n\
         see attached\r\n\
         --b\r\n\
         Content-Type: message/{subtype}\r\n\
         Content-Transfer-Encoding: {encoding}\r\n\
         \r\n\
         {body}\r\n\
         --b--\r\n"
    )
    .into_bytes()
}

/// `data` in base64, in lines of 76 characters.
fn base64_wrapped(data: &[u8]) -> String {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(data);
    let lines: Vec<&str> = encoded
        .as_bytes()
        .chunks(76)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    lines.join("\r\n")
}

/// A forwarded message whose header is UTF-8 is attached as
/// `message/global` (RFC 6532 3.7): 8-bit as it crosses 8BITMIME hops, or
/// base64 after a 7-bit hop (RFC 6532 3.5). This session speaks IMAP4rev1,
/// whose BODYSTRUCTURE has such a part as a basic one (RFC 3501's
/// `media-message` is `message/rfc822` alone), but the parts of the
/// message inside are numbered under it, as RFC 9051 6.4.5.1 has them, and
/// cut from the decoded body when the part was encoded. A comment in the
/// field means nothing (RFC 2045 3). An encoded word there, which RFC 2047
/// 5 does not allow, left the message as written; that one is attached as
/// `message/rfc822`, whose BODYSTRUCTURE carries the message as it always
/// did.
#[tokio::test(flavor = "multi_thread")]
async fn message_global_parts_show_the_message_inside() {
    let server = start(true).await;
    let header = "From: Jos\u{e9} <jose@example.org>\r\n\
        To: ana@example.org\r\n\
        Subject: A\u{f1}o nuevo\r\n\
        Message-ID: <g1@example.org>\r\n\
        Content-Type: text/plain; charset=utf-8\r\n\
        \r\n";
    let text = "Feliz a\u{f1}o\r\n";
    let inner = format!("{header}{text}");
    let encoded = base64_wrapped(inner.as_bytes());
    // The subtype, the field, the field as BODYSTRUCTURE shows it, the body.
    let parts = [
        ("global", "8bit", "8bit", inner.as_str()),
        ("global", "base64", "base64", encoded.as_str()),
        (
            "global",
            "base64 (7-bit hop)",
            "base64 (7-bit hop)",
            encoded.as_str(),
        ),
        ("rfc822", "=?us-ascii?q?base64?=", "base64", inner.as_str()),
    ];
    for (subtype, field, _, body) in parts {
        let raw = attached_message(subtype, field, body);
        server
            .mail
            .deliver(&server.account, Arc::new(raw))
            .await
            .unwrap();
    }
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;

    let from = "((\"=?UTF-8?B?Sm9zw6k=?=\" NIL \"jose\" \"example.org\"))";
    let envelope = format!(
        "(NIL \"=?UTF-8?B?QcOxbyBudWV2bw==?=\" {from} {from} {from} \
         ((NIL NIL \"ana\" \"example.org\")) NIL NIL NIL \"<g1@example.org>\")"
    );
    let inside = format!(
        "(\"text\" \"plain\" (\"charset\" \"utf-8\") NIL NIL \"7bit\" {} 1",
        text.len()
    );
    for (n, (subtype, field, shown, body)) in (1..).zip(parts) {
        // Size and lines are those of the part as written.
        let (size, lines) = (body.len(), body.matches('\n').count());
        let head = format!("(\"message\" \"{subtype}\" NIL NIL NIL \"{shown}\" {size}");
        let (basic, extended) = match subtype {
            "global" => (format!("{head})"), format!("{head} NIL NIL NIL NIL)")),
            _ => (
                format!("{head} {envelope} {inside}) {lines})"),
                format!("{head} {envelope} {inside} NIL NIL NIL NIL) {lines} NIL NIL NIL NIL)"),
            ),
        };
        let reply = client.run(&format!("FETCH {n} (BODY BODYSTRUCTURE)")).await;
        assert!(reply.contains(&basic), "{field}: {reply}");
        assert!(reply.contains(&extended), "{field}: {reply}");
        if subtype == "global" {
            assert!(!reply.contains("<g1@example.org>"), "{field}: {reply}");
        }

        // The sections inside come from the decoded body when the part was
        // encoded; the part itself is sent as written.
        let mime = format!(
            "Content-Type: message/{subtype}\r\nContent-Transfer-Encoding: {field}\r\n\r\n"
        );
        for (section, expected) in [
            ("2.HEADER", header),
            (
                "2.HEADER.FIELDS (Subject)",
                "Subject: A\u{f1}o nuevo\r\n\r\n",
            ),
            ("2.TEXT", text),
            ("2.1", text),
            ("2.MIME", &mime),
            ("2", body),
        ] {
            let reply = client.run(&format!("FETCH {n} BODY.PEEK[{section}]")).await;
            let literal = format!("BODY[{section}] {{{}}}\r\n{expected})", expected.len());
            assert!(reply.contains(&literal), "{field} {section}: {reply}");
        }
    }

    // A client that enabled IMAP4rev2 gets RFC 9051's form, where a
    // message/global part is a message like message/rfc822 (its
    // body-type-basic may not be one).
    let mut rev2 = Client::login_rev2(server.addr).await;
    rev2.run("SELECT INBOX").await;
    for (n, (subtype, field, shown, body)) in (1..).zip(parts) {
        let (size, lines) = (body.len(), body.matches('\n').count());
        let head = format!("(\"message\" \"{subtype}\" NIL NIL NIL \"{shown}\" {size}");
        let basic = format!("{head} {envelope} {inside}) {lines})");
        let extended =
            format!("{head} {envelope} {inside} NIL NIL NIL NIL) {lines} NIL NIL NIL NIL)");
        let reply = rev2.run(&format!("FETCH {n} (BODY BODYSTRUCTURE)")).await;
        assert!(reply.contains(&basic), "{field}: {reply}");
        assert!(reply.contains(&extended), "{field}: {reply}");
    }
}

/// A literal cannot carry a NUL (RFC 9051 4.3), and a base64 message part
/// can hide one, which shows only once the sections inside are cut from the
/// decoded body. It is sent as 0x80, as Dovecot sends a NUL.
#[tokio::test(flavor = "multi_thread")]
async fn a_nul_decoded_from_a_message_part_is_sent_as_0x80() {
    let server = start(true).await;
    let inner = b"From: a@example.org\r\nSubject: n\r\n\r\nx\0y\r\n";
    let raw = attached_message("global", "base64", &base64_wrapped(inner));
    server
        .mail
        .deliver(&server.account, Arc::new(raw))
        .await
        .unwrap();
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    // `run` reads the reply as UTF-8, in which a lone 0x80 is U+FFFD.
    let sent = String::from_utf8_lossy(b"x\x80y\r\n");
    for section in ["2.TEXT", "2.1"] {
        let reply = client.run(&format!("FETCH 1 BODY.PEEK[{section}]")).await;
        assert!(!reply.contains('\0'), "{section}: {reply:?}");
        let literal = format!("BODY[{section}] {{5}}\r\n{sent})");
        assert!(reply.contains(&literal), "{section}: {reply:?}");
    }
}

/// SEARCH BODY reads the text of an attached message from the decoded
/// body when the part was base64 (RFC 6532 3.5), as FETCH does.
#[tokio::test(flavor = "multi_thread")]
async fn search_body_reads_an_encoded_attached_message() {
    let server = start(true).await;
    let inner = "From: a@example.org\r\nSubject: s\r\n\r\nFeliz cumple\r\n";
    for (encoding, body) in [
        ("8bit", inner.to_owned()),
        ("base64", base64_wrapped(inner.as_bytes())),
    ] {
        let raw = attached_message("global", encoding, &body);
        server
            .mail
            .deliver(&server.account, Arc::new(raw))
            .await
            .unwrap();
    }
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    let reply = client.run("SEARCH BODY \"Feliz cumple\"").await;
    assert!(reply.contains("* SEARCH 1 2\r\n"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn store_search_and_expunge() {
    let server = start(true).await;
    for _ in 0..3 {
        server
            .mail
            .deliver(&server.account, Arc::new(MESSAGE.to_vec()))
            .await
            .unwrap();
    }
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;

    let reply = client.run("UID STORE 2 +FLAGS (\\Flagged \\Deleted)").await;
    assert!(
        reply.contains("* 2 FETCH (UID 2 FLAGS (\\Flagged \\Deleted \\Recent))"),
        "{reply}"
    );
    let reply = client.run("STORE 1 +FLAGS.SILENT (\\Seen)").await;
    assert!(!reply.contains("FETCH"), "{reply}");

    assert!(
        client
            .run("SEARCH UNSEEN")
            .await
            .contains("* SEARCH 2 3\r\n")
    );
    assert!(
        client
            .run("UID SEARCH FLAGGED")
            .await
            .contains("* SEARCH 2\r\n")
    );
    assert!(
        client
            .run("SEARCH NOT DELETED")
            .await
            .contains("* SEARCH 1 3\r\n")
    );
    let reply = client.run("SEARCH SUBJECT hola").await;
    assert!(reply.contains("* SEARCH 1 2 3\r\n"), "{reply}");

    // Mobile clients sync "the last N days" with SINCE; all three arrived
    // today, so SINCE yesterday finds them and BEFORE yesterday finds none.
    let today = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        / 86_400;
    let yesterday = imap_date(today - 1);
    let reply = client.run(&format!("UID SEARCH SINCE {yesterday}")).await;
    assert!(reply.contains("* SEARCH 1 2 3\r\n"), "{reply}");
    let reply = client.run(&format!("SEARCH BEFORE {yesterday}")).await;
    assert!(reply.contains("* SEARCH\r\n"), "{reply}");
    let reply = client.run(&format!("SEARCH ON {}", imap_date(today))).await;
    assert!(reply.contains("* SEARCH 1 2 3\r\n"), "{reply}");
    // This session was the first to see all three, so they are recent to
    // it; NEW leaves out the one it has seen.
    let reply = client.run("SEARCH NEW").await;
    assert!(reply.contains("* SEARCH 2 3\r\n"), "{reply}");
    let reply = client.run("SEARCH RECENT UNDELETED").await;
    assert!(reply.contains("* SEARCH 1 3\r\n"), "{reply}");
    let reply = client.run("SEARCH OLD").await;
    assert!(reply.contains("* SEARCH\r\n"), "{reply}");

    let reply = client.run("EXPUNGE").await;
    assert!(reply.contains("* 2 EXPUNGE"), "{reply}");
    let reply = client.run("UID SEARCH ALL").await;
    assert!(reply.contains("* SEARCH 1 3\r\n"), "{reply}");
}

/// `SAVE` and `$` (SEARCHRES) need a login, as any SEARCH, FETCH, STORE,
/// COPY, MOVE or EXPUNGE does, and a selected mailbox; before one, `$` is
/// empty and nothing runs. LARGER and SMALLER take RFC 9051's 63-bit sizes.
#[tokio::test(flavor = "multi_thread")]
async fn the_saved_result_needs_a_login_and_a_selected_mailbox() {
    let server = start(true).await;
    let commands = [
        "SEARCH RETURN (MIN SAVE) ALL",
        "UID SEARCH RETURN (save) ALL",
        "SEARCH RETURN (SAVE) DELETED",
        "SEARCH $",
        "UID SEARCH UID $ SMALLER 4096",
        "SEARCH CHARSET UTF-8 (OR $ 1) TEXT x",
        "FETCH $ FLAGS",
        "UID FETCH $ (FLAGS) (CHANGEDSINCE 1)",
        "STORE $ +FLAGS (\\Deleted)",
        "UID STORE $ +FLAGS.SILENT (\\Deleted)",
        "COPY $ INBOX",
        "UID MOVE $ Trash",
        "UID EXPUNGE $",
    ];
    let (mut anonymous, _) = Client::connect(server.addr).await;
    for command in commands {
        let reply = anonymous.run(command).await;
        assert!(
            reply.ends_with(" NO authenticate first\r\n") && reply.lines().count() == 1,
            "{command}: {reply}"
        );
    }
    server
        .mail
        .deliver(&server.account, Arc::new(MESSAGE.to_vec()))
        .await
        .unwrap();
    let mut client = Client::login(server.addr).await;
    for command in commands {
        let reply = client.run(command).await;
        assert!(
            reply.lines().count() == 1 && (reply.contains(" BAD ") || reply.contains(" NO ")),
            "{command}: {reply}"
        );
    }
    let reply = client.run("SELECT INBOX").await;
    assert!(reply.contains("* 1 EXISTS"), "{reply}");
    // Nothing ran: the message is still there, still only in INBOX.
    let reply = client.run("FETCH 1 FLAGS").await;
    assert!(reply.contains("* 1 FETCH (FLAGS (\\Recent))"), "{reply}");
    let reply = client.run("STATUS Trash (MESSAGES)").await;
    assert!(reply.contains("(MESSAGES 0)"), "{reply}");

    // RFC 9051's number64.
    let reply = client.run("SEARCH LARGER 5000000000").await;
    assert!(
        reply.starts_with("* SEARCH\r\n") && reply.contains(" OK "),
        "{reply}"
    );
    let reply = client.run("UID SEARCH SMALLER 5000000000").await;
    assert!(reply.starts_with("* SEARCH 1\r\n"), "{reply}");
    let reply = client
        .run("SEARCH OR LARGER 9223372036854775807 SMALLER 2")
        .await;
    assert!(reply.starts_with("* SEARCH\r\n"), "{reply}");
    let reply = client.run("SEARCH LARGER 9223372036854775808").await;
    assert!(reply.contains(" BAD "), "{reply}");
}

/// Three messages for the search tests, with distinct envelopes and
/// bodies: an RFC 2047 subject and a quoted-printable body; a base64 UTF-8
/// body next to an image; and one without a Date header.
const SEARCH_MESSAGES: [&[u8]; 3] = [
    b"From: =?utf-8?Q?Eva_P=C3=A9rez?= <eva@example.net>\r\n\
    To: ana@example.org\r\n\
    Cc: Bob Builder <bob@example.com>\r\n\
    Subject: =?utf-8?Q?Reuni=C3=B3n?= de equipo\r\n\
    Date: Mon, 2 Mar 2026 23:30:00 -0800\r\n\
    X-Project: apollo\r\n\
    Content-Type: text/plain; charset=utf-8\r\n\
    Content-Transfer-Encoding: quoted-printable\r\n\
    \r\n\
    Traigan caf=C3=A9 con le=\r\n\
    che.\r\n",
    b"From: Bob Builder <bob@example.com>\r\n\
    To: Eva <eva@example.net>, ana@example.org\r\n\
    Bcc: secret@example.org\r\n\
    Subject: Factura\r\n\
    Date: Tue, 10 Mar 2026 09:00:00 +0100\r\n\
    Content-Type: multipart/mixed; boundary=b\r\n\
    \r\n\
    --b\r\n\
    Content-Type: text/plain; charset=utf-8\r\n\
    Content-Transfer-Encoding: base64\r\n\
    \r\n\
    UGFnbyByZWNpYmlkbzogMTAwIOKCrCwgZ3JhY2lhcw==\r\n\
    --b\r\n\
    Content-Type: image/png\r\n\
    Content-Transfer-Encoding: base64\r\n\
    \r\n\
    aGlkZGVu\r\n\
    --b--\r\n",
    b"From: carol@example.net\r\n\
    To: dave@example.org\r\n\
    Subject: Hola\r\n\
    \r\n\
    plain words\r\n",
];

impl Client {
    /// Runs a command whose last argument is a synchronizing literal.
    async fn run_literal(&mut self, head: &str, literal: &str) -> String {
        let tag = format!("t{}", self.next);
        self.next += 1;
        self.send_line(&format!("{tag} {head} {{{}}}", literal.len()))
            .await;
        self.expect("+", Duration::from_secs(5)).await;
        self.send_line(literal).await;
        self.expect(&format!("{tag} "), Duration::from_secs(5))
            .await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn search_looks_at_headers_dates_and_bodies() {
    let server = start(true).await;
    for raw in SEARCH_MESSAGES {
        server
            .mail
            .deliver(&server.account, Arc::new(raw.to_vec()))
            .await
            .unwrap();
    }
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    client.run("STORE 2 +FLAGS (\\Seen)").await;

    let cases = [
        // Addresses: display names, addresses, any case.
        ("FROM eva", "1"),
        ("FROM \"EVA@EXAMPLE.NET\"", "1"),
        ("FROM builder", "2"),
        ("TO eva", "2"),
        ("TO ana@example.org", "1 2"),
        ("CC bob", "1"),
        ("CC nobody", ""),
        ("BCC secret", "2"),
        // The subject is decoded; plain ones too.
        ("SUBJECT \"DE EQUIPO\"", "1"),
        ("SUBJECT hola", "3"),
        // The Date header's own day: 2 March at 23:30 -0800 is 3 March in
        // UTC, but SENTON 2-Mar-2026 is what the sender wrote. The third
        // message has no Date and matches no SENT* key.
        ("SENTON 2-Mar-2026", "1"),
        ("SENTON 3-Mar-2026", ""),
        ("SENTBEFORE 3-Mar-2026", "1"),
        ("SENTSINCE 3-Mar-2026", "2"),
        ("SENTSINCE 1-Jan-1970", "1 2"),
        ("NOT SENTON 2-Mar-2026", "2 3"),
        // Any header field, by name in any case; "" only asks for it.
        ("HEADER X-Project apollo", "1"),
        ("HEADER x-project \"\"", "1"),
        ("HEADER Bcc \"\"", "2"),
        ("HEADER X-Project zeus", ""),
        // Bodies are decoded: a quoted-printable soft break joins "leche";
        // base64 is read; the image part is not text and is skipped.
        ("BODY LECHE", "1"),
        ("BODY recibido", "2"),
        ("BODY hidden", ""),
        ("BODY factura", ""),
        // TEXT is the header fields and the body.
        ("TEXT factura", "2"),
        ("TEXT apollo", "1"),
        ("TEXT words", "3"),
        // Combinations, flags first or last.
        ("OR FROM carol SUBJECT factura", "2 3"),
        ("NOT BODY leche", "2 3"),
        ("SEEN OR BODY leche BODY recibido", "2"),
        ("OR BODY leche BODY recibido UNSEEN", "1"),
        ("UNSEEN NOT (FROM eva)", "3"),
        ("FROM bob TO eva SENTSINCE 1-Mar-2026", "2"),
        ("CHARSET UTF-8 ALL", "1 2 3"),
        ("CHARSET us-ascii FROM eva", "1"),
    ];
    for (criteria, expected) in cases {
        let reply = client.run(&format!("SEARCH {criteria}")).await;
        let line = format!(
            "* SEARCH{}{expected}\r\n",
            if expected.is_empty() { "" } else { " " }
        );
        assert!(reply.contains(&line), "{criteria}: {reply}");
    }
    let reply = client.run("UID SEARCH TEXT apollo").await;
    assert!(reply.contains("* SEARCH 1\r\n"), "{reply}");

    // Non-ASCII strings arrive as UTF-8 literals.
    for (head, literal, expected) in [
        ("SEARCH CHARSET UTF-8 SUBJECT", "reunión", "1"),
        ("SEARCH CHARSET UTF-8 FROM", "pérez", "1"),
        ("SEARCH CHARSET UTF-8 BODY", "CAFÉ", "1"),
        ("SEARCH CHARSET UTF-8 BODY", "100 €", "2"),
        ("SEARCH CHARSET UTF-8 HEADER Subject", "Reunión de", "1"),
        ("SEARCH CHARSET UTF-8 TEXT", "pérez", "1"),
    ] {
        let reply = client.run_literal(head, literal).await;
        assert!(
            reply.contains(&format!("* SEARCH {expected}\r\n")),
            "{head} {literal}: {reply}"
        );
    }

    let reply = client.run("SEARCH CHARSET ISO-8859-1 FROM eva").await;
    assert!(
        reply.contains("NO [BADCHARSET (US-ASCII UTF-8)]"),
        "{reply}"
    );
    assert!(!reply.contains("* SEARCH"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn new_mail_and_other_sessions_show_up_on_noop() {
    let server = start(true).await;
    let mut first = select_with_message(&server).await;
    let mut second = Client::login(server.addr).await;
    second.run("SELECT INBOX").await;

    server
        .mail
        .deliver(&server.account, Arc::new(MESSAGE.to_vec()))
        .await
        .unwrap();
    assert!(first.run("NOOP").await.contains("* 2 EXISTS"));

    second.run("NOOP").await;
    second.run("STORE 1 +FLAGS (\\Deleted)").await;
    second.run("EXPUNGE").await;
    let reply = first.run("NOOP").await;
    // EXPUNGE alone tells the client the count dropped; no EXISTS follows.
    assert!(reply.contains("* 1 EXPUNGE"), "{reply}");
    let reply = first.run("UID SEARCH ALL").await;
    assert!(reply.contains("* SEARCH 2\r\n"), "{reply}");

    // A flag change carries the message's UID, here not its number
    // (RFC 9051 7.5.2).
    second.run("STORE 1 +FLAGS (\\Flagged)").await;
    let reply = first.run("NOOP").await;
    assert!(
        reply.contains("* 1 FETCH (UID 2 FLAGS (\\Flagged \\Recent))\r\n"),
        "{reply}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn read_only_select_changes_nothing() {
    let server = start(true).await;
    server
        .mail
        .deliver(&server.account, Arc::new(MESSAGE.to_vec()))
        .await
        .unwrap();
    let mut client = Client::login(server.addr).await;
    assert!(client.run("EXAMINE INBOX").await.contains("[READ-ONLY]"));
    let reply = client.run("FETCH 1 BODY[]").await;
    assert!(!reply.contains("\\Seen"), "{reply}");
    assert!(client.run("STORE 1 +FLAGS (\\Seen)").await.contains("NO"));
    assert!(client.run("EXPUNGE").await.contains("NO"));
}

#[tokio::test(flavor = "multi_thread")]
async fn append_stores_with_flags() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    let body = "Subject: Enviado\r\n\r\nhola\r\n";
    let command = format!("a APPEND Sent (\\Seen) {{{}}}\r\n", body.len());
    client
        .io
        .get_mut()
        .write_all(command.as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    client.io.read_line(&mut line).await.unwrap();
    assert!(line.starts_with('+'), "{line}");
    client
        .io
        .get_mut()
        .write_all(format!("{body}\r\n").as_bytes())
        .await
        .unwrap();
    line.clear();
    client.io.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("a OK"), "{line}");

    let reply = client.run("STATUS Sent (MESSAGES UNSEEN)").await;
    assert!(reply.contains("MESSAGES 1"), "{reply}");
    assert!(reply.contains("UNSEEN 0"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn accounts_cannot_see_each_other() {
    let server = start(true).await;
    server
        .mail
        .deliver(&server.account, Arc::new(MESSAGE.to_vec()))
        .await
        .unwrap();
    let password = rp_core::AccountId::generate().to_string();
    server
        .mail
        .create_user(
            server.account.org_id,
            "eva@example.org",
            "Eva",
            password.clone(),
        )
        .await
        .unwrap();
    let (mut client, _) = Client::connect(server.addr).await;
    client
        .run(&format!("LOGIN eva@example.org {password}"))
        .await;
    let reply = client.run("SELECT INBOX").await;
    assert!(reply.contains("* 0 EXISTS"), "{reply}");
}

impl Client {
    /// Sends a line without waiting for a reply.
    async fn send_line(&mut self, line: &str) {
        let line = format!("{line}\r\n");
        self.io.get_mut().write_all(line.as_bytes()).await.unwrap();
    }

    /// Reads lines until one contains `needle`, failing after `wait`.
    async fn expect(&mut self, needle: &str, wait: Duration) -> String {
        let mut all = String::new();
        let found = timeout(wait, async {
            loop {
                let mut line = String::new();
                let n = self.io.read_line(&mut line).await.unwrap();
                assert!(n > 0, "connection closed; so far: {all}");
                all.push_str(&line);
                if line.contains(needle) {
                    return;
                }
            }
        })
        .await;
        assert!(found.is_ok(), "no {needle:?} within {wait:?}; got: {all}");
        all
    }
}

async fn deliver(server: &Server, n: usize) {
    for _ in 0..n {
        server
            .mail
            .deliver(&server.account, Arc::new(MESSAGE.to_vec()))
            .await
            .unwrap();
    }
}

async fn uidvalidity(server: &Server, name: &str) -> u32 {
    let mailbox = server.mail.mailbox(server.account.id, name).await.unwrap();
    mailbox.unwrap().uidvalidity
}

#[tokio::test(flavor = "multi_thread")]
async fn capabilities_list_the_organizing_extensions() {
    let server = start(true).await;
    let (_, greeting) = Client::connect(server.addr).await;
    for capability in [" CHILDREN", " IDLE", " MOVE", " UIDPLUS", " SPECIAL-USE"] {
        assert!(greeting.contains(capability), "{greeting}");
    }
}

/// IMAP4rev2 is announced beside IMAP4rev1 by default, with every
/// extension it folds in also announced by name, for IMAP4rev1 clients
/// (RFC 9051 Appendix A). BINARY is not: IMAP4rev2 has only its FETCH
/// items, and the capability would promise APPEND's literal8 too. With the
/// switch off, everything but IMAP4rev2 stays.
#[tokio::test(flavor = "multi_thread")]
async fn capabilities_list_imap4rev2_and_the_extensions_it_includes() {
    let limit = Config::new().max_message_size;
    let list = |text: &str| -> Vec<String> {
        let start = text.find("CAPABILITY ").unwrap() + "CAPABILITY ".len();
        let end = text[start..].find([']', '\r']).unwrap() + start;
        text[start..end].split(' ').map(str::to_owned).collect()
    };
    for imap4rev2 in [true, false] {
        let server = start_with(true, |config| {
            if !imap4rev2 {
                config.imap4rev2 = false;
            }
        })
        .await;
        let (mut client, greeting) = Client::connect(server.addr).await;
        let announced = list(&greeting);
        let mut expected = vec!["IMAP4rev1"];
        if imap4rev2 {
            expected.push("IMAP4rev2");
        }
        let append_limit = format!("APPENDLIMIT={limit}");
        expected.extend([
            append_limit.as_str(),
            "CHILDREN",
            "CONDSTORE",
            "ENABLE",
            "ESEARCH",
            "ID",
            "IDLE",
            "LIST-EXTENDED",
            "LIST-STATUS",
            "LITERAL-",
            "MOVE",
            "NAMESPACE",
            "QRESYNC",
            "QUOTA",
            "QUOTA=RES-STORAGE",
            "SEARCHRES",
            "SPECIAL-USE",
            "STATUS=SIZE",
            "UIDPLUS",
            "UNSELECT",
            "AUTH=PLAIN",
            "SASL-IR",
        ]);
        assert_eq!(announced, expected, "{greeting}");
        // Where no password may be sent, the same with LOGINDISABLED.
        let refusing = start_with(false, |config| config.imap4rev2 = imap4rev2).await;
        let (_, refused) = Client::connect(refusing.addr).await;
        let mut without = expected[..expected.len() - 2].to_vec();
        without.push("LOGINDISABLED");
        assert_eq!(list(&refused), without, "{refused}");
        // RFC 7888 5: never both LITERAL+ and LITERAL-.
        assert!(!announced.iter().any(|c| c == "LITERAL+"), "{greeting}");
        assert_eq!(list(&client.run("CAPABILITY").await), announced);
        // After login, and after ENABLE IMAP4rev2 (6.3.1), the same.
        let mut client = Client::login(server.addr).await;
        assert_eq!(list(&client.run("CAPABILITY").await), announced);
        client.run("ENABLE IMAP4rev2").await;
        assert_eq!(list(&client.run("CAPABILITY").await), announced);
    }
}

/// `ENABLE IMAP4rev2` (RFC 9051 Appendix A) turns IMAP4rev2 on only when
/// it is announced; CAPABILITY stays as it was (RFC 9051 6.3.1).
#[tokio::test(flavor = "multi_thread")]
async fn enable_imap4rev2_only_when_it_is_announced() {
    let server = start_with(true, |config| config.imap4rev2 = false).await;
    let mut client = Client::login(server.addr).await;
    let reply = client.run("ENABLE IMAP4rev2").await;
    assert!(reply.starts_with("* ENABLED\r\n"), "{reply}");

    let server = start_with(true, |config| config.imap4rev2 = true).await;
    let (_, greeting) = Client::connect(server.addr).await;
    assert!(greeting.contains("IMAP4rev1 IMAP4rev2 "), "{greeting}");
    let mut client = Client::login(server.addr).await;
    let before = client.run("CAPABILITY").await;
    assert!(before.contains(" IMAP4rev2 "), "{before}");
    let reply = client.run("ENABLE imap4rev2 CONDSTORE X-UNKNOWN").await;
    assert!(
        reply.starts_with("* ENABLED IMAP4rev2 CONDSTORE\r\n"),
        "{reply}"
    );
    // Already on: ENABLED lists what this command turned on, nothing.
    let reply = client.run("ENABLE IMAP4REV2").await;
    assert!(reply.starts_with("* ENABLED\r\n"), "{reply}");
    let after = client.run("CAPABILITY").await;
    let untagged = |reply: &str| reply.lines().next().unwrap().to_owned();
    assert_eq!(untagged(&after), untagged(&before));
    // Answered as IMAP4rev2 asks from here on (more in the tests below).
    let reply = client.run("SELECT INBOX").await;
    assert!(!reply.contains("RECENT"), "{reply}");
    assert!(reply.contains("* LIST ("), "{reply}");
}

/// RFC 9051 6.4.2 (and RFC 3691): UNSELECT with no mailbox selected is BAD.
#[tokio::test(flavor = "multi_thread")]
async fn unselect_needs_a_selected_mailbox() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    let reply = client.run("UNSELECT").await;
    assert_eq!(reply, "t2 BAD no mailbox selected\r\n");
    client.run("SELECT INBOX").await;
    let reply = client.run("UNSELECT").await;
    assert_eq!(reply, "t4 OK UNSELECT completed\r\n");
    let reply = client.run("UNSELECT").await;
    assert_eq!(reply, "t5 BAD no mailbox selected\r\n");
}

/// STATUS DELETED (RFC 9051 6.3.11) and SIZE (RFC 8438), alone and in
/// LIST-STATUS; SIZE is at least the sum of the messages' RFC822.SIZE
/// (MUST). An item not known here is BAD, not left out.
#[tokio::test(flavor = "multi_thread")]
async fn status_counts_deleted_messages_and_the_size() {
    let server = start(true).await;
    deliver(&server, 3).await;
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    let reply = client.run("FETCH 1:* RFC822.SIZE").await;
    let sizes: Vec<u64> = reply
        .lines()
        .filter_map(|line| line.split("RFC822.SIZE ").nth(1))
        .map(|size| size.trim_end_matches(')').parse().unwrap())
        .collect();
    assert_eq!(sizes.len(), 3, "{reply}");
    let total: u64 = sizes.iter().sum();
    let reply = client.run("STATUS INBOX (MESSAGES DELETED SIZE)").await;
    assert!(
        reply.contains(&format!(
            "* STATUS \"INBOX\" (MESSAGES 3 DELETED 0 SIZE {total})\r\n"
        )),
        "{reply}"
    );

    client.run("STORE 1,3 +FLAGS (\\Deleted)").await;
    let reply = client.run("STATUS INBOX (DELETED size deleted)").await;
    assert!(
        reply.contains(&format!("* STATUS \"INBOX\" (DELETED 2 SIZE {total})\r\n")),
        "{reply}"
    );
    let reply = client
        .run("LIST \"\" * RETURN (STATUS (DELETED SIZE RECENT))")
        .await;
    assert!(
        reply.contains(&format!(
            "* STATUS \"INBOX\" (DELETED 2 SIZE {total} RECENT 0)\r\n"
        )),
        "{reply}"
    );
    assert!(
        reply.contains("* STATUS \"Archive\" (DELETED 0 SIZE 0 RECENT 0)\r\n"),
        "{reply}"
    );
    client.run("EXPUNGE").await;
    let reply = client.run("STATUS INBOX (DELETED SIZE)").await;
    assert!(
        reply.contains(&format!(
            "* STATUS \"INBOX\" (DELETED 0 SIZE {})\r\n",
            sizes[1]
        )),
        "{reply}"
    );

    for items in ["DELETED-STORAGES", "MESSAGES X-FOO"] {
        let reply = client.run(&format!("STATUS INBOX ({items})")).await;
        assert!(reply.contains(" BAD "), "{items}: {reply}");
        assert!(!reply.contains("* STATUS"), "{items}: {reply}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn copy_and_move_answer_with_copyuid() {
    let server = start(true).await;
    deliver(&server, 3).await;
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;

    let archive = uidvalidity(&server, "Archive").await;
    let reply = client.run("UID COPY 1:2 Archive").await;
    assert!(
        reply.contains(&format!("OK [COPYUID {archive} 1:2 1:2] COPY completed")),
        "{reply}"
    );
    let reply = client.run("STATUS Archive (MESSAGES UNSEEN)").await;
    assert!(reply.contains("MESSAGES 2 UNSEEN 2"), "{reply}");

    // Flags are shared: reading the copy marks the original too.
    client.run("SELECT Archive").await;
    client.run("STORE 1 +FLAGS (\\Seen)").await;
    client.run("SELECT INBOX").await;
    let reply = client.run("FETCH 1 FLAGS").await;
    assert!(reply.contains("FLAGS (\\Seen)"), "{reply}");

    let trash = uidvalidity(&server, "Trash").await;
    let reply = client.run("UID MOVE 3 Trash").await;
    let copyuid = reply.find(&format!("* OK [COPYUID {trash} 3 1]")).unwrap();
    let expunge = reply.find("* 3 EXPUNGE").unwrap();
    assert!(copyuid < expunge, "COPYUID comes first: {reply}");
    assert!(reply.contains("OK MOVE completed"), "{reply}");

    let reply = client.run("MOVE 1 Archive").await;
    assert!(
        reply.contains(&format!("COPYUID {archive} 1 1]")),
        "{reply}"
    );
    assert!(reply.contains("* 1 EXPUNGE"), "{reply}");
    let reply = client.run("STATUS Archive (MESSAGES)").await;
    assert!(reply.contains("MESSAGES 2"), "already there: {reply}");

    let reply = client.run("COPY 1 Nowhere").await;
    assert!(reply.contains("NO [TRYCREATE]"), "{reply}");
    let reply = client.run("UID COPY 99 Archive").await;
    assert!(reply.contains("OK COPY completed"), "{reply}");
    let reply = client.run("UID SEARCH ALL").await;
    assert!(reply.contains("* SEARCH 2\r\n"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn append_answers_with_appenduid_and_keeps_keywords() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    let body = "Subject: x\r\n\r\nhola\r\n";
    client
        .send_line(&format!(
            "a APPEND Drafts (\\Draft $Forwarded) {{{}}}",
            body.len()
        ))
        .await;
    client.expect("+", Duration::from_secs(5)).await;
    client.send_line(body).await;
    let reply = client.expect("a OK", Duration::from_secs(5)).await;
    let drafts = uidvalidity(&server, "Drafts").await;
    assert!(
        reply.contains(&format!("[APPENDUID {drafts} 1]")),
        "{reply}"
    );

    client.run("SELECT Drafts").await;
    let reply = client.run("FETCH 1 FLAGS").await;
    assert!(
        reply.contains("FLAGS (\\Draft \\Recent $forwarded)"),
        "{reply}"
    );
}

impl Client {
    /// Everything the server sends until it closes the connection, which
    /// it must do within `wait`.
    async fn until_closed(&mut self, wait: Duration) -> String {
        let mut all = Vec::new();
        let read = timeout(wait, self.io.read_to_end(&mut all)).await;
        let all = String::from_utf8_lossy(&all).into_owned();
        assert!(read.is_ok(), "still open after {wait:?}; got: {all}");
        all
    }
}

/// A message's content is often someone else's choice. Appended as a
/// non-synchronizing literal over the limit, the commands in it must not
/// run as the user's: the server says BYE and reads nothing further.
#[tokio::test(flavor = "multi_thread")]
async fn commands_hidden_in_an_oversized_literal_never_run() {
    let server = start_with(true, |config| config.max_message_size = 256).await;
    let mut client = Client::login(server.addr).await;
    let mut message = b"Subject: x\r\n\r\nb CREATE Injected\r\n".to_vec();
    message.resize(300, b'.');

    // Synchronizing, it is refused before the client sends it, and the
    // session goes on.
    client
        .send_line(&format!("s APPEND INBOX {{{}}}", message.len()))
        .await;
    let reply = client.expect("s NO", Duration::from_secs(5)).await;
    assert_eq!(
        reply, "s NO [TOOBIG] message too large\r\n",
        "no continuation"
    );
    let reply = client.run("CREATE Before").await;
    assert!(reply.contains("OK CREATE"), "{reply}");

    // Non-synchronizing, its octets come right behind the announcement.
    let mut input = format!("a APPEND INBOX {{{}+}}\r\n", message.len()).into_bytes();
    input.extend_from_slice(&message);
    input.extend_from_slice(b"\r\nc CREATE After\r\n");
    client.io.get_mut().write_all(&input).await.unwrap();
    let rest = client.until_closed(Duration::from_secs(5)).await;
    assert_eq!(rest, "* BYE [TOOBIG] message too large\r\n");

    let names = mailbox_names(&server).await;
    assert!(names.contains(&"Before".to_owned()), "{names:?}");
    assert!(!names.contains(&"Injected".to_owned()), "{names:?}");
    assert!(!names.contains(&"After".to_owned()), "{names:?}");
    let inbox = server.mail.mailbox(server.account.id, "INBOX").await;
    assert_eq!(inbox.unwrap().unwrap().total, 0);
}

/// Before login too: the literal hides a LOGIN that would let the commands
/// after it run as the user.
#[tokio::test(flavor = "multi_thread")]
async fn an_oversized_literal_before_login_runs_nothing() {
    let server = start_with(true, |config| config.max_message_size = 256).await;
    let (mut client, _) = Client::connect(server.addr).await;
    let hidden = format!(
        "b LOGIN ana@example.org {}\r\nc CREATE Injected\r\n",
        test_password()
    );
    let mut literal = hidden.into_bytes();
    literal.resize(300, b'.');
    let mut input = format!("a LOGIN ana@example.org {{{}+}}\r\n", literal.len()).into_bytes();
    input.extend_from_slice(&literal);
    input.extend_from_slice(b"\r\n");
    client.io.get_mut().write_all(&input).await.unwrap();
    let rest = client.until_closed(Duration::from_secs(5)).await;
    assert_eq!(rest, "* BYE [TOOBIG] message too large\r\n");
    let names = mailbox_names(&server).await;
    assert!(!names.contains(&"Injected".to_owned()), "{names:?}");
}

/// APPENDLIMIT (RFC 7889) is the largest message APPEND takes: one of
/// exactly the limit is taken, with flags and a date around it, and one
/// octet more gets TOOBIG as it is announced (RFC 7889 4), before the
/// client sends it.
#[tokio::test(flavor = "multi_thread")]
async fn appendlimit_is_the_largest_message_taken() {
    let server = start_with(true, |config| config.max_message_size = 256).await;
    let (_, greeting) = Client::connect(server.addr).await;
    assert!(greeting.contains(" APPENDLIMIT=256 "), "{greeting}");
    let mut client = Client::login(server.addr).await;
    client.send_line("s APPEND INBOX {257}").await;
    let reply = client.expect("s ", Duration::from_secs(5)).await;
    assert_eq!(
        reply, "s NO [TOOBIG] message too large\r\n",
        "no continuation"
    );

    // The session goes on.
    let mut message = b"Subject: x\r\n\r\n".to_vec();
    message.resize(256, b'.');
    client
        .send_line("t APPEND INBOX (\\Seen $Forwarded) \"01-Jan-2026 10:00:00 +0000\" {256}")
        .await;
    client.expect("+", Duration::from_secs(5)).await;
    client.io.get_mut().write_all(&message).await.unwrap();
    client.send_line("").await;
    let reply = client.expect("t ", Duration::from_secs(5)).await;
    assert!(reply.starts_with("t OK [APPENDUID "), "{reply}");
    let inbox = server.mail.mailbox(server.account.id, "INBOX").await;
    assert_eq!(inbox.unwrap().unwrap().total, 1);
}

/// LITERAL- (RFC 7888 5): a non-synchronizing literal over 4096 octets is
/// refused. Its octets are read to the end of the command and thrown
/// away, so the commands a message hides never run, and the session goes
/// on with the client's next command (RFC 7888 4, first choice).
#[tokio::test(flavor = "multi_thread")]
async fn a_nonsync_literal_over_4096_octets_is_refused_and_runs_nothing() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    let mut message = b"Subject: x\r\n\r\nb CREATE Injected\r\n".repeat(200);
    message.truncate(4097);
    let mut input = b"a APPEND INBOX {4097+}\r\n".to_vec();
    input.extend_from_slice(&message);
    input.extend_from_slice(b"\r\nc CREATE After\r\n");
    client.io.get_mut().write_all(&input).await.unwrap();
    let reply = client.expect("c ", Duration::from_secs(5)).await;
    assert_eq!(
        reply,
        "a BAD [TOOBIG] non-synchronizing literal over 4096 octets\r\nc OK CREATE completed\r\n"
    );
    let names = mailbox_names(&server).await;
    assert!(names.contains(&"After".to_owned()), "{names:?}");
    assert!(!names.contains(&"Injected".to_owned()), "{names:?}");
    let inbox = server.mail.mailbox(server.account.id, "INBOX").await;
    assert_eq!(inbox.unwrap().unwrap().total, 0);

    // 4096 octets are taken.
    message.truncate(4096);
    let mut input = b"d APPEND INBOX {4096+}\r\n".to_vec();
    input.extend_from_slice(&message);
    input.extend_from_slice(b"\r\n");
    client.io.get_mut().write_all(&input).await.unwrap();
    let reply = client.expect("d ", Duration::from_secs(5)).await;
    assert!(reply.starts_with("d OK [APPENDUID "), "{reply}");
    let names = mailbox_names(&server).await;
    assert!(!names.contains(&"Injected".to_owned()), "{names:?}");

    // Before login too: the literal hides a LOGIN.
    let (mut client, _) = Client::connect(server.addr).await;
    let hidden = format!("b LOGIN ana@example.org {}\r\n", test_password());
    let mut literal = hidden.repeat(4097 / hidden.len() + 1).into_bytes();
    literal.truncate(4097);
    let mut input = b"a LOGIN ana@example.org {4097+}\r\n".to_vec();
    input.extend_from_slice(&literal);
    input.extend_from_slice(b"\r\nc SELECT INBOX\r\n");
    client.io.get_mut().write_all(&input).await.unwrap();
    let reply = client.expect("c ", Duration::from_secs(5)).await;
    assert_eq!(
        reply,
        "a BAD [TOOBIG] non-synchronizing literal over 4096 octets\r\nc NO authenticate first\r\n"
    );
}

/// A synchronizing literal refused on a line without a tag gets an
/// untagged BAD and no continuation. The client sends none of the literal
/// after that, so its next line is its next command, not octets to pass
/// over.
#[tokio::test(flavor = "multi_thread")]
async fn a_literal_refused_on_a_line_without_a_tag_leaves_the_session_usable() {
    let server = start_with(true, |config| config.max_message_size = 256).await;
    let mut client = Client::login(server.addr).await;
    client.send_line("{300}").await;
    let reply = client.expect("BAD", Duration::from_secs(5)).await;
    assert_eq!(reply, "* BAD invalid command\r\n", "no continuation");
    client.send_line("b NOOP").await;
    let reply = client.expect("b ", Duration::from_secs(5)).await;
    assert!(reply.starts_with("b OK"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn folders_nest_rename_and_delete() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    let reply = client.run("CREATE Work/2026/Q1").await;
    assert!(reply.contains("OK CREATE"), "{reply}");
    let reply = client.run("LIST \"\" \"*\"").await;
    assert!(reply.contains("(\\HasChildren) \"/\" \"Work\""), "{reply}");
    assert!(
        reply.contains("(\\HasChildren) \"/\" \"Work/2026\""),
        "{reply}"
    );
    assert!(
        reply.contains("(\\HasNoChildren) \"/\" \"Work/2026/Q1\""),
        "{reply}"
    );
    let reply = client.run("LIST \"\" \"Work/%\"").await;
    assert!(reply.contains("\"Work/2026\""), "{reply}");
    assert!(!reply.contains("Q1"), "{reply}");
    let reply = client.run("LIST Work/ %").await;
    assert!(reply.contains("\"Work/2026\""), "{reply}");

    let reply = client.run("CREATE Work").await;
    assert!(reply.contains("NO [ALREADYEXISTS]"), "{reply}");
    let reply = client.run("CREATE inbox").await;
    assert!(reply.contains("NO [ALREADYEXISTS]"), "{reply}");

    deliver(&server, 1).await;
    client.run("SELECT INBOX").await;
    client.run("COPY 1 Work/2026/Q1").await;
    let reply = client.run("RENAME Work Job").await;
    assert!(reply.contains("OK RENAME"), "{reply}");
    let reply = client.run("STATUS Job/2026/Q1 (MESSAGES)").await;
    assert!(reply.contains("\"Job/2026/Q1\" (MESSAGES 1)"), "{reply}");
    let reply = client.run("LIST \"\" Work*").await;
    assert!(!reply.contains("* LIST"), "{reply}");
    // Renaming into a new parent creates it.
    let reply = client.run("RENAME Job/2026 Archive2/2026").await;
    assert!(reply.contains("OK RENAME"), "{reply}");
    let reply = client.run("LIST \"\" \"*\"").await;
    assert!(reply.contains("\"Archive2/2026/Q1\""), "{reply}");
    assert!(reply.contains("(\\HasNoChildren) \"/\" \"Job\""), "{reply}");

    // A role mailbox cannot go even without its children, so it is not
    // HASCHILDREN, which tells the client to delete those first.
    let reply = client.run("CREATE Trash/Old").await;
    assert!(reply.contains("OK CREATE"), "{reply}");
    for (command, code) in [
        ("RENAME INBOX Sent", "NO [ALREADYEXISTS]"),
        ("RENAME Trash Bin", "NO [CANNOT]"),
        ("RENAME Job Job/Sub", "NO [CANNOT]"),
        ("RENAME Nope Other", "NO [NONEXISTENT]"),
        ("RENAME Job Sent", "NO [ALREADYEXISTS]"),
        ("DELETE Trash", "NO [CANNOT]"),
        ("DELETE Archive2", "NO [HASCHILDREN]"),
        ("DELETE Archive2/2026", "NO [HASCHILDREN]"),
        ("DELETE Nope", "NO [NONEXISTENT]"),
    ] {
        let reply = client.run(command).await;
        assert!(reply.contains(code), "{command}: {reply}");
    }

    // Deleting a folder deletes what only it held; the inbox keeps its copy.
    let reply = client.run("DELETE Archive2/2026/Q1").await;
    assert!(reply.contains("OK DELETE"), "{reply}");
    let reply = client.run("STATUS INBOX (MESSAGES)").await;
    assert!(reply.contains("MESSAGES 1"), "{reply}");
    // With the children gone, the parents can go too.
    for name in ["Archive2/2026", "Archive2"] {
        let reply = client.run(&format!("DELETE {name}")).await;
        assert!(reply.contains("OK DELETE"), "{name}: {reply}");
    }

    // Non-ASCII names travel as modified UTF-7 and are stored as Unicode.
    let reply = client.run("CREATE \"A&APE-o\"").await;
    assert!(reply.contains("OK CREATE"), "{reply}");
    let reply = client.run("LIST \"\" \"A*\"").await;
    assert!(reply.contains("\"A&APE-o\""), "{reply}");
    let names: Vec<String> = server
        .mail
        .mailboxes(server.account.id)
        .await
        .unwrap()
        .into_iter()
        .map(|m| m.name)
        .collect();
    assert!(names.contains(&"Año".to_owned()), "{names:?}");
}

/// Sends `command`, with `literal` for an APPEND, and has another session
/// delete the mailbox `name` once the command has looked it up and waits
/// to change the account. Returns the command's tagged reply.
async fn run_racing_a_delete(
    server: &Server,
    client: &mut Client,
    command: &str,
    literal: Option<&str>,
    name: &str,
) -> String {
    let account = server.account.id;
    let mailbox = server.mail.mailbox_by_path(account, name).await.unwrap();
    let mailbox = mailbox.unwrap_or_else(|| panic!("no mailbox {name}"));
    let mut held = server.pg.hold_account(account).await;
    let tag = format!("t{}", client.next);
    client.next += 1;
    match literal {
        Some(literal) => {
            client
                .send_line(&format!("{tag} {command} {{{}}}", literal.len()))
                .await;
            client.expect("+", Duration::from_secs(5)).await;
            client.send_line(literal).await;
        }
        None => client.send_line(&format!("{tag} {command}")).await,
    }
    held.wait_for_waiter().await;
    held.destroy_mailbox(mailbox.id).await;
    client
        .expect(&format!("{tag} "), Duration::from_secs(5))
        .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_target_deleted_meanwhile_is_trycreate() {
    // APPEND, COPY and MOVE look their target up, then change the account.
    // A target that another session deletes in between is a target that
    // does not exist all the same: TRYCREATE (RFC 9051 6.3.12, 6.4.7,
    // 6.4.8), and the session goes on.
    let server = start(true).await;
    deliver(&server, 1).await;
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    for (command, literal) in [
        ("APPEND Gone", Some("Subject: x\r\n\r\ny")),
        ("COPY 1 Gone", None),
        ("MOVE 1 Gone", None),
    ] {
        let reply = client.run("CREATE Gone").await;
        assert!(reply.contains("OK CREATE"), "{reply}");
        let reply = run_racing_a_delete(&server, &mut client, command, literal, "Gone").await;
        assert!(reply.contains(" NO [TRYCREATE]"), "{command}: {reply}");
    }
    // The message did not move, and nothing made the target again: the
    // server "MUST NOT automatically create the mailbox" (6.3.12). INBOX is
    // selected afresh, so the search reads what is stored and not the
    // session's view.
    let reply = client.run("SELECT INBOX").await;
    assert!(reply.contains("* 1 EXISTS"), "{reply}");
    let reply = client.run("UID SEARCH ALL").await;
    assert!(reply.contains("* SEARCH 1\r\n"), "{reply}");
    let reply = client.run("LIST \"\" Gone").await;
    assert!(!reply.contains("* LIST"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mailbox_deleted_meanwhile_is_nonexistent() {
    // DELETE looks its name up under the account's lock. Another session
    // deletes the mailbox while holding that lock, so the lookup finds
    // nothing: NONEXISTENT (RFC 9051 7.1), and the session goes on.
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    let reply = client.run("CREATE Gone").await;
    assert!(reply.contains("OK CREATE"), "{reply}");
    let reply = run_racing_a_delete(&server, &mut client, "DELETE Gone", None, "Gone").await;
    assert!(reply.contains(" NO [NONEXISTENT]"), "{reply}");
    let reply = client.run("NOOP").await;
    assert!(reply.contains(" OK "), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn subscriptions_persist_and_lsub_honours_them() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    let reply = client.run("UNSUBSCRIBE Sent").await;
    assert!(reply.contains("OK UNSUBSCRIBE"), "{reply}");
    let reply = client.run("LSUB \"\" \"*\"").await;
    assert!(!reply.contains("\"Sent\""), "{reply}");
    assert!(reply.contains("\"INBOX\""), "{reply}");
    // LIST still shows it.
    let reply = client.run("LIST \"\" \"*\"").await;
    assert!(reply.contains("\"Sent\""), "{reply}");

    let mut other = Client::login(server.addr).await;
    let reply = other.run("LSUB \"\" \"*\"").await;
    assert!(!reply.contains("\"Sent\""), "persisted: {reply}");
    other.run("SUBSCRIBE Sent").await;
    let reply = client.run("LSUB \"\" \"*\"").await;
    assert!(reply.contains("\"Sent\""), "{reply}");
    let reply = client.run("SUBSCRIBE Nope").await;
    assert!(reply.contains("NO [NONEXISTENT]"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn keywords_show_in_flags_store_and_search() {
    let server = start(true).await;
    deliver(&server, 2).await;
    let mut client = Client::login(server.addr).await;
    let reply = client.run("SELECT INBOX").await;
    assert!(reply.contains("[PERMANENTFLAGS ("), "{reply}");
    assert!(reply.contains("\\*)]"), "{reply}");
    let mut watcher = Client::login(server.addr).await;
    watcher.run("SELECT INBOX").await;

    let reply = client.run("STORE 1 +FLAGS ($Forwarded Work)").await;
    assert!(
        reply.contains("* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft $forwarded work)"),
        "new keywords are announced: {reply}"
    );
    assert!(
        reply.contains("* 1 FETCH (FLAGS (\\Recent $forwarded work))"),
        "{reply}"
    );
    let reply = client.run("SEARCH KEYWORD WORK").await;
    assert!(reply.contains("* SEARCH 1\r\n"), "{reply}");
    let reply = client.run("SEARCH UNKEYWORD work").await;
    assert!(reply.contains("* SEARCH 2\r\n"), "{reply}");
    // The four system names are the system flags.
    client.run("STORE 2 +FLAGS ($seen)").await;
    let reply = client.run("FETCH 2 FLAGS").await;
    assert!(reply.contains("FLAGS (\\Seen \\Recent)"), "{reply}");
    let reply = client.run("SEARCH KEYWORD $Seen").await;
    assert!(reply.contains("* SEARCH 2\r\n"), "{reply}");

    let reply = watcher.run("NOOP").await;
    assert!(reply.contains("* FLAGS ("), "{reply}");
    assert!(
        reply.contains("* 1 FETCH (UID 1 FLAGS ($forwarded work))"),
        "{reply}"
    );

    let reply = client.run("STORE 1 FLAGS (\\Flagged)").await;
    assert!(
        reply.contains("* 1 FETCH (FLAGS (\\Flagged \\Recent))"),
        "{reply}"
    );
    let many: Vec<String> = (0..=rp_mail::MAX_KEYWORDS)
        .map(|i| format!("k{i}"))
        .collect();
    let reply = client
        .run(&format!("STORE 1 +FLAGS ({})", many.join(" ")))
        .await;
    assert!(reply.contains("NO [LIMIT]"), "{reply}");

    // So is a keyword longer than the 255 characters kept: the command is
    // valid IMAP, so this is no BAD (RFC 9051 7.1.3), in STORE or APPEND.
    let longest = "k".repeat(255);
    let reply = client.run(&format!("STORE 2 +FLAGS ({longest})")).await;
    assert!(reply.contains(" OK "), "{reply}");
    let long = "k".repeat(256);
    let reply = client.run(&format!("STORE 2 +FLAGS ({long})")).await;
    assert!(reply.contains("NO [LIMIT]"), "{reply}");
    let reply = client
        .run_literal(&format!("APPEND INBOX ({long})"), "Subject: x\r\n\r\ny")
        .await;
    assert!(reply.contains("NO [LIMIT]"), "{reply}");
    let reply = client.run("STATUS INBOX (MESSAGES)").await;
    assert!(reply.contains("MESSAGES 2"), "nothing appended: {reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_pushes_changes_from_other_sessions() {
    let server = start(true).await;
    deliver(&server, 1).await;
    let mut idler = Client::login(server.addr).await;
    idler.run("SELECT INBOX").await;
    let mut other = Client::login(server.addr).await;
    other.run("SELECT INBOX").await;

    idler.send_line("i1 IDLE").await;
    idler.expect("+ idling", Duration::from_secs(5)).await;
    let soon = Duration::from_secs(1);

    deliver(&server, 1).await;
    idler.expect("* 2 EXISTS", soon).await;
    // A pushed FETCH carries the UID (RFC 9051 6.3.13).
    other.run("STORE 1 +FLAGS (\\Flagged)").await;
    idler
        .expect("* 1 FETCH (UID 1 FLAGS (\\Flagged \\Recent))", soon)
        .await;
    other.run("MOVE 1 Trash").await;
    idler.expect("* 1 EXPUNGE", soon).await;
    // UID 2 is now message 1.
    other.run("STORE 1 +FLAGS (\\Seen)").await;
    idler
        .expect("* 1 FETCH (UID 2 FLAGS (\\Seen \\Recent))", soon)
        .await;

    idler.send_line("DONE").await;
    idler.expect("i1 OK IDLE completed", soon).await;
    let reply = idler.run("UID SEARCH ALL").await;
    assert!(reply.contains("* SEARCH 2\r\n"), "{reply}");

    // A change made before the IDLE is found by its first look.
    other.run("STORE 1 -FLAGS (\\Seen)").await;
    idler.send_line("i2 IDLE").await;
    let pushed = idler
        .expect("* 1 FETCH (UID 2 FLAGS (\\Recent))", soon)
        .await;
    assert!(pushed.starts_with("+ idling\r\n"), "{pushed}");
    idler.send_line("DONE").await;
    idler.expect("i2 OK IDLE completed", soon).await;

    // Anything but DONE ends the IDLE as a client error.
    idler.send_line("i3 IDLE").await;
    idler.expect("+ idling", soon).await;
    idler.send_line("i4 NOOP").await;
    idler.expect("i3 BAD", soon).await;
    let reply = idler.run("NOOP").await;
    assert!(reply.contains("OK"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_polls_when_no_notice_comes() {
    // A store without a bus shared with the sessions: only polling sees it.
    let server = start_with(true, |config| {
        config.idle_poll = Duration::from_millis(200);
        config.idle_keepalive = Duration::from_millis(50);
    })
    .await;
    let mut idler = Client::login(server.addr).await;
    idler.run("SELECT INBOX").await;
    idler.send_line("i IDLE").await;
    idler.expect("+ idling", Duration::from_secs(5)).await;
    // A keepalive comes only once IDLE's own first look is over, so what
    // follows can only be found by the poll.
    idler
        .expect("* OK Still here", Duration::from_secs(2))
        .await;
    let detached = Mail::new(server.store.clone(), server.blobs.clone());
    detached
        .deliver(&server.account, Arc::new(MESSAGE.to_vec()))
        .await
        .unwrap();
    idler.expect("* 1 EXISTS", Duration::from_secs(2)).await;
    // A flag change too, with the UID as every pushed FETCH has.
    let flagged = FlagUpdate {
        op: FlagOp::Add,
        sys_flags: flags::FLAGGED,
        deleted: false,
        keywords: Vec::new(),
    };
    detached
        .update_flags(server.account.id, inbox(&server).await, vec![1], flagged)
        .await
        .unwrap();
    idler
        .expect(
            "* 1 FETCH (UID 1 FLAGS (\\Flagged \\Recent))",
            Duration::from_secs(2),
        )
        .await;
    idler.send_line("DONE").await;
    idler.expect("i OK", Duration::from_secs(1)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_keeps_a_quiet_connection_alive() {
    // A mobile network forgets a connection that stays silent; the
    // session speaks up on its own, then still pushes changes and ends
    // on DONE.
    let server = start_with(true, |config| {
        config.idle_keepalive = Duration::from_millis(300);
    })
    .await;
    let mut idler = Client::login(server.addr).await;
    idler.run("SELECT INBOX").await;
    idler.send_line("i IDLE").await;
    idler.expect("+ idling", Duration::from_secs(5)).await;
    idler
        .expect("* OK Still here", Duration::from_secs(2))
        .await;
    idler
        .expect("* OK Still here", Duration::from_secs(2))
        .await;
    deliver(&server, 1).await;
    idler.expect("* 1 EXISTS", Duration::from_secs(2)).await;
    idler.send_line("DONE").await;
    idler
        .expect("i OK IDLE completed", Duration::from_secs(1))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_keepalive_does_not_read_the_mailbox() {
    // Only the poll looks at the mailbox: a keepalive due far more often
    // must not make the session read it more often.
    let server = start_with(true, |config| {
        config.idle_poll = Duration::from_secs(3600);
        config.idle_keepalive = Duration::from_millis(200);
    })
    .await;
    let mut idler = Client::login(server.addr).await;
    idler.run("SELECT INBOX").await;
    idler.send_line("i IDLE").await;
    idler.expect("+ idling", Duration::from_secs(5)).await;
    // Past IDLE's own first look, so only a later read could find it.
    idler
        .expect("* OK Still here", Duration::from_secs(2))
        .await;
    // Delivered without a notice on the session's bus.
    let detached = Mail::new(server.store.clone(), server.blobs.clone());
    detached
        .deliver(&server.account, Arc::new(MESSAGE.to_vec()))
        .await
        .unwrap();
    let mut seen = String::new();
    for _ in 0..3 {
        seen += &idler
            .expect("* OK Still here", Duration::from_secs(2))
            .await;
    }
    assert!(!seen.contains("EXISTS"), "{seen}");
    idler.send_line("DONE").await;
    idler.expect("i OK", Duration::from_secs(1)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_keepalive_does_not_hold_back_the_poll() {
    // A keepalive due more often than the poll must not keep putting the
    // poll off: a change without a notice still shows up.
    let server = start_with(true, |config| {
        config.idle_poll = Duration::from_millis(600);
        config.idle_keepalive = Duration::from_millis(100);
    })
    .await;
    let mut idler = Client::login(server.addr).await;
    idler.run("SELECT INBOX").await;
    idler.send_line("i IDLE").await;
    idler.expect("+ idling", Duration::from_secs(5)).await;
    // Past IDLE's own first look, so only the poll can find it.
    idler
        .expect("* OK Still here", Duration::from_secs(2))
        .await;
    let detached = Mail::new(server.store.clone(), server.blobs.clone());
    detached
        .deliver(&server.account, Arc::new(MESSAGE.to_vec()))
        .await
        .unwrap();
    idler.expect("* 1 EXISTS", Duration::from_secs(3)).await;
    idler.send_line("DONE").await;
    idler.expect("i OK", Duration::from_secs(1)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_ends_after_the_idle_timeout_without_a_poll() {
    // The client never ends its IDLE: the session still logs it out once
    // the idle timeout has passed, even with no poll due.
    let server = start_with(true, |config| {
        config.idle_timeout = Duration::from_millis(800);
        config.idle_poll = Duration::from_secs(3600);
        config.idle_keepalive = Duration::from_millis(200);
    })
    .await;
    let mut idler = Client::login(server.addr).await;
    idler.run("SELECT INBOX").await;
    idler.send_line("i IDLE").await;
    idler.expect("+ idling", Duration::from_secs(5)).await;
    idler
        .expect("* BYE idle timeout", Duration::from_secs(3))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn read_only_mailboxes_allow_copy_but_not_move() {
    let server = start(true).await;
    deliver(&server, 1).await;
    let mut client = Client::login(server.addr).await;
    let reply = client.run("EXAMINE INBOX").await;
    assert!(reply.contains("[PERMANENTFLAGS ()]"), "{reply}");
    let reply = client.run("MOVE 1 Trash").await;
    assert!(reply.contains("NO mailbox is read-only"), "{reply}");
    let reply = client.run("COPY 1 Trash").await;
    assert!(reply.contains("OK [COPYUID"), "{reply}");
    let reply = client.run("STATUS INBOX (MESSAGES)").await;
    assert!(reply.contains("MESSAGES 1"), "{reply}");
}

/// Everything the process logs, for checking what DEBUG lines show.
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn debug_log_shows_commands_and_statuses_but_no_secrets() {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter("rp_imap=debug")
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    // The only test that installs one; the sessions run on other threads.
    tracing::subscriber::set_global_default(subscriber).unwrap();

    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    let body = "Subject: privado\r\n\r\ncuerpo-secreto\r\n";
    client
        .send_line(&format!("a APPEND INBOX {{{}}}", body.len()))
        .await;
    client.expect("+", Duration::from_secs(5)).await;
    client.send_line(body).await;
    client.expect("a OK", Duration::from_secs(5)).await;
    client.run("SELECT INBOX").await;
    let reply = client.run("FETCH 1 BODY[]").await;
    assert!(reply.contains("cuerpo-secreto"), "{reply}");
    client.run("SEARCH CHARSET KOI8-R ALL").await;
    let (mut other, _) = Client::connect(server.addr).await;
    other
        .run(&format!(
            "AUTHENTICATE PLAIN {}",
            sasl_plain("ana@example.org", test_password())
        ))
        .await;

    let log = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    for expected in [
        "imap command peer=",
        "tag=t1 command=\"LOGIN\" args=<redacted>",
        "command=\"AUTHENTICATE\" args=<redacted>",
        "command=\"APPEND\" args=\"INBOX\" Flags",
        "{36 bytes}",
        "command=\"FETCH\" args=1",
        "imap response peer=",
        "tag=a status=OK code=APPENDUID",
        "status=NO code=BADCHARSET (US-ASCII UTF-8) text=charset not supported",
    ] {
        assert!(log.contains(expected), "expected IMAP log entry missing");
    }
    for secret in [test_password(), "cuerpo-secreto", "privado"] {
        assert!(!log.contains(secret), "sensitive value found in IMAP logs");
    }
}

#[test]
fn wildcards() {
    assert!(wildcard_match(b"*", b"a/b"));
    assert!(wildcard_match(b"a/%", b"a/b"));
    assert!(!wildcard_match(b"%", b"a/b"));
    assert!(wildcard_match(b"S%t", b"Sent"));
    assert!(!wildcard_match(b"Sent", b"Sent2"));
}

/// The matcher this server used before: tries every split of the name at
/// each wildcard. Right, but exponential; kept here as the reference.
fn reference_match(pattern: &[u8], name: &[u8]) -> bool {
    match pattern.split_first() {
        None => name.is_empty(),
        Some((b'*', rest)) => (0..=name.len()).any(|i| reference_match(rest, &name[i..])),
        Some((b'%', rest)) => {
            let stop = name
                .iter()
                .position(|&b| b == DELIMITER as u8)
                .unwrap_or(name.len());
            (0..=stop).any(|i| reference_match(rest, &name[i..]))
        }
        Some((c, rest)) => name.first() == Some(c) && reference_match(rest, &name[1..]),
    }
}

#[test]
fn wildcards_agree_with_the_reference_on_random_input() {
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let pick = |alphabet: &[u8], len: u64, next: &mut dyn FnMut(u64) -> u64| -> Vec<u8> {
        (0..len)
            .map(|_| alphabet[next(alphabet.len() as u64) as usize])
            .collect()
    };
    for _ in 0..20_000 {
        let plen = next(9);
        let nlen = next(12);
        let pattern = pick(b"ab/*%", plen, &mut next);
        let name = pick(b"ab/", nlen, &mut next);
        assert_eq!(
            wildcard_match(&pattern, &name),
            reference_match(&pattern, &name),
            "{:?} against {:?}",
            String::from_utf8_lossy(&pattern),
            String::from_utf8_lossy(&name)
        );
    }
    // Patterns longer than one 64-bit word of positions.
    let long: Vec<u8> = b"a*".repeat(40);
    assert!(wildcard_match(&long, &b"a".repeat(40)));
    assert!(!wildcard_match(&long, &b"a".repeat(39)));
    assert!(wildcard_match(&b"%a".repeat(70), &b"xa".repeat(70)));
    assert!(!wildcard_match(&b"%a".repeat(70), &b"x/a".repeat(70)));
}

#[test]
fn wildcards_take_linear_time() {
    // Exponential for the old matcher: minutes or hours.
    let name = b"a".repeat(255);
    let pattern = [
        b"*".repeat(30),
        b"%".repeat(30),
        b"*%".repeat(30),
        b"x".to_vec(),
    ]
    .concat();
    let started = std::time::Instant::now();
    for _ in 0..100 {
        assert!(!wildcard_match(&pattern, &name));
        assert!(!wildcard_match(&b"*a".repeat(200), &name[..199]));
        // Separate wildcard runs, matched for real: enough name for the
        // literals, so only the automaton can say no.
        assert!(!wildcard_match(
            &[b"*a".repeat(100), b"x".to_vec()].concat(),
            &name
        ));
    }
    // Too long to keep: matches nothing, and costs nothing to hold.
    let huge = [b"a".repeat(Wildcard::MAX_LEN), b"*".to_vec()].concat();
    assert!(wildcard_match(
        &b"a".repeat(Wildcard::MAX_LEN),
        &b"a".repeat(Wildcard::MAX_LEN)
    ));
    assert!(!wildcard_match(&huge, &b"a".repeat(Wildcard::MAX_LEN + 1)));
    assert!(!wildcard_match(&b"ab".repeat(10_000_000), b"ab"));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

/// A day number (days since 1970-01-01) as an IMAP search date.
fn imap_date(day: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let date = time::OffsetDateTime::from_unix_timestamp(day * 86_400).unwrap();
    format!(
        "{}-{}-{}",
        date.day(),
        MONTHS[usize::from(u8::from(date.month())) - 1],
        date.year()
    )
}

/// The number after `marker` in `text`, such as a HIGHESTMODSEQ value.
fn number_after(text: &str, marker: &str) -> i64 {
    let start = text
        .find(marker)
        .unwrap_or_else(|| panic!("{marker} missing: {text}"))
        + marker.len();
    text[start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap()
}

async fn deliver_n(server: &Server, n: usize) {
    for _ in 0..n {
        server
            .mail
            .deliver(&server.account, Arc::new(MESSAGE.to_vec()))
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn condstore_reports_mod_sequences() {
    let server = start(true).await;
    deliver_n(&server, 3).await;
    let mut client = Client::login(server.addr).await;
    let caps = client.run("CAPABILITY").await;
    for cap in ["CONDSTORE", "QRESYNC", "ENABLE"] {
        assert!(caps.contains(cap), "{caps}");
    }

    let reply = client.run("SELECT INBOX (CONDSTORE)").await;
    let highest = number_after(&reply, "[HIGHESTMODSEQ ");
    assert!(highest > 0, "{reply}");

    let reply = client.run("FETCH 1:* (FLAGS)").await;
    assert_eq!(reply.matches("MODSEQ (").count(), 3, "{reply}");

    // STORE's answers carry the UID too once CONDSTORE is on (RFC 7162
    // 3.2.4).
    let reply = client.run("STORE 2 +FLAGS (\\Flagged)").await;
    let after = number_after(&reply, "MODSEQ (");
    assert!(after > highest, "{reply}");
    assert!(
        reply.contains("* 2 FETCH (UID 2 FLAGS (\\Flagged \\Recent) MODSEQ ("),
        "{reply}"
    );

    // .SILENT still reports the new mod-sequence under CONDSTORE.
    let reply = client.run("STORE 3 +FLAGS.SILENT (\\Seen)").await;
    assert!(reply.contains("* 3 FETCH (UID 3 MODSEQ ("), "{reply}");
    assert!(!reply.contains("FLAGS ("), "{reply}");

    let reply = client
        .run(
            "FETCH 1:* (FLAGS) (CHANGEDSINCE {highest})"
                .replace("{highest}", &highest.to_string())
                .as_str(),
        )
        .await;
    assert!(
        reply.contains("* 2 FETCH") && reply.contains("* 3 FETCH"),
        "{reply}"
    );
    assert!(!reply.contains("* 1 FETCH"), "{reply}");

    let reply = client.run(&format!("SEARCH MODSEQ {}", highest + 1)).await;
    assert!(reply.contains("* SEARCH 2 3 (MODSEQ "), "{reply}");
    let reply = client.run(&format!("SEARCH MODSEQ {}", i64::MAX - 1)).await;
    assert!(reply.contains("* SEARCH\r\n"), "{reply}");

    let reply = client.run("STATUS INBOX (HIGHESTMODSEQ MESSAGES)").await;
    assert!(number_after(&reply, "HIGHESTMODSEQ ") >= after, "{reply}");

    // Another session's change carries both UID and MODSEQ under
    // CONDSTORE alone (RFC 7162 3.2.4).
    let mut other = Client::login(server.addr).await;
    other.run("SELECT INBOX").await;
    other.run("STORE 1 +FLAGS (\\Answered)").await;
    let reply = client.run("NOOP").await;
    assert!(
        reply.contains("* 1 FETCH (UID 1 FLAGS (\\Answered \\Recent) MODSEQ ("),
        "{reply}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn conditional_store_refuses_messages_changed_since() {
    let server = start(true).await;
    deliver_n(&server, 2).await;
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    let reply = client.run("FETCH 1:2 (MODSEQ)").await;
    // The newer of the two: neither message changed after it.
    let since = number_after(&reply, "* 2 FETCH (MODSEQ (");

    // Another session changes message 1.
    let mut other = Client::login(server.addr).await;
    other.run("SELECT INBOX").await;
    other.run("STORE 1 +FLAGS (\\Answered)").await;

    let reply = client
        .run(&format!(
            "STORE 1:2 (UNCHANGEDSINCE {since}) +FLAGS (\\Flagged)"
        ))
        .await;
    assert!(reply.contains("OK [MODIFIED 1]"), "{reply}");
    // FETCH MODSEQ turned CONDSTORE on, so STORE answers with the UID
    // (RFC 7162 3.2.4).
    assert!(
        reply.contains("* 2 FETCH (UID 2 FLAGS (\\Flagged \\Recent) MODSEQ ("),
        "{reply}"
    );
    // The message that failed the test is sent as the other session left
    // it (RFC 7162 3.1.3 recommends it). Unsolicited, so with its UID.
    assert!(
        reply.contains("* 1 FETCH (UID 1 FLAGS (\\Answered \\Recent) MODSEQ ("),
        "{reply}"
    );
    let rows = server
        .mail
        .messages(server.account.id, inbox(&server).await)
        .await
        .unwrap();
    assert_eq!(rows[0].sys_flags & flags::FLAGGED, 0, "message 1 untouched");
    assert_ne!(rows[1].sys_flags & flags::FLAGGED, 0);

    // UID STORE answers with UIDs; 0 never matches an existing message.
    let reply = client
        .run("UID STORE 1:* (UNCHANGEDSINCE 0) -FLAGS (\\Flagged)")
        .await;
    assert!(reply.contains("OK [MODIFIED 1:2]"), "{reply}");
}

async fn inbox(server: &Server) -> rp_core::MailboxId {
    server
        .mail
        .mailbox_by_path(server.account.id, "INBOX")
        .await
        .unwrap()
        .unwrap()
        .id
}

#[tokio::test(flavor = "multi_thread")]
async fn qresync_reports_what_vanished_and_changed() {
    let server = start(true).await;
    deliver_n(&server, 4).await;
    let mut client = Client::login(server.addr).await;

    // QRESYNC must be enabled first.
    let reply = client.run("SELECT INBOX (QRESYNC (1 1))").await;
    assert!(reply.contains(" BAD "), "{reply}");

    let reply = client.run("ENABLE QRESYNC").await;
    assert!(reply.contains("* ENABLED QRESYNC"), "{reply}");
    let reply = client.run("SELECT INBOX").await;
    let uidvalidity = number_after(&reply, "[UIDVALIDITY ");
    let highest = number_after(&reply, "[HIGHESTMODSEQ ");
    client.run("LOGOUT").await;

    // While the client is away: 2 and 3 are expunged, 4 is flagged.
    let mut other = Client::login(server.addr).await;
    other.run("SELECT INBOX").await;
    other.run("UID STORE 2:3 +FLAGS (\\Deleted)").await;
    let reply = other.run("UID EXPUNGE 2:3").await;
    assert!(
        reply.contains("* 3 EXPUNGE") && reply.contains("* 2 EXPUNGE"),
        "{reply}"
    );
    other.run("UID STORE 4 +FLAGS (\\Flagged)").await;

    let mut client = Client::login(server.addr).await;
    client.run("ENABLE QRESYNC").await;
    let reply = client
        .run(&format!(
            "SELECT INBOX (QRESYNC ({uidvalidity} {highest} 1:4))"
        ))
        .await;
    assert!(reply.contains("* VANISHED (EARLIER) 2:3"), "{reply}");
    assert!(
        reply.contains("* 2 FETCH (UID 4 FLAGS (\\Flagged) MODSEQ ("),
        "{reply}"
    );
    assert!(
        !reply.contains("UID 1 "),
        "unchanged message reported: {reply}"
    );

    // A wrong UIDVALIDITY gets nothing: the client must start over.
    let reply = client
        .run(&format!(
            "EXAMINE INBOX (QRESYNC ({} {highest}))",
            uidvalidity + 1
        ))
        .await;
    assert!(reply.contains("* OK [CLOSED]"), "{reply}");
    assert!(!reply.contains("VANISHED"), "{reply}");

    // UID FETCH ... VANISHED, and expunges as VANISHED.
    client.run("SELECT INBOX").await;
    let reply = client
        .run(&format!(
            "UID FETCH 1:* (FLAGS) (CHANGEDSINCE {highest} VANISHED)"
        ))
        .await;
    assert!(reply.contains("* VANISHED (EARLIER) 2:3"), "{reply}");
    assert!(reply.contains("UID 4"), "{reply}");
    let reply = client
        .run(&format!(
            "FETCH 1 (FLAGS) (CHANGEDSINCE {highest} VANISHED)"
        ))
        .await;
    assert!(reply.contains(" BAD "), "VANISHED needs UID FETCH: {reply}");

    client.run("STORE 1 +FLAGS (\\Deleted)").await;
    let reply = client.run("EXPUNGE").await;
    assert!(reply.contains("* VANISHED 1\r\n"), "{reply}");
    assert!(!reply.contains("EXPUNGE\r\n"), "{reply}");
    assert!(reply.contains("OK [HIGHESTMODSEQ "), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn uid_fetch_vanished_in_a_mailbox_deleted_meanwhile_is_answered() {
    // The selected mailbox's history goes with it when another session
    // deletes it. UID FETCH ... VANISHED then knows no more than when old
    // tombstones were purged, and answers as it does then (RFC 7162 3.2.6:
    // "MUST behave as if it was requested to report all expunged messages
    // from the provided UID set parameter"), with a tagged reply.
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    let reply = client.run("CREATE Folder").await;
    assert!(reply.contains("OK CREATE"), "{reply}");
    for subject in ["a", "b"] {
        let reply = client
            .run_literal("APPEND Folder", &format!("Subject: {subject}\r\n\r\nx"))
            .await;
        assert!(reply.contains(" OK "), "{reply}");
    }
    client.run("ENABLE QRESYNC").await;
    let reply = client.run("SELECT Folder").await;
    assert!(reply.contains("OK [READ-WRITE]"), "{reply}");
    client.run("UID STORE 1 +FLAGS (\\Deleted)").await;
    let reply = client.run("UID EXPUNGE 1").await;
    assert!(reply.contains("* VANISHED 1\r\n"), "{reply}");

    let mut other = Client::login(server.addr).await;
    let reply = other.run("DELETE Folder").await;
    assert!(reply.contains("OK DELETE"), "{reply}");

    let reply = client
        .run("UID FETCH 1:* (FLAGS) (CHANGEDSINCE 1 VANISHED)")
        .await;
    assert!(reply.contains("* VANISHED (EARLIER) 1\r\n"), "{reply}");
    // UID 2 is still in the session's view, so the client is told of it
    // in the same command by the plain VANISHED, which also lowers the
    // message count; VANISHED (EARLIER) must not, so it does not name it
    // (RFC 7162 3.2.10).
    assert!(reply.contains("* VANISHED 2\r\n"), "{reply}");
    assert!(!reply.contains("* VANISHED (EARLIER) 1:2"), "{reply}");
    assert!(reply.contains(" OK "), "{reply}");
    let reply = client.run("NOOP").await;
    assert!(reply.contains(" OK "), "{reply}");
    assert!(!reply.contains("VANISHED"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn uid_fetch_vanished_in_a_deleted_mailbox_names_uids_past_the_view() {
    // A message given UID 3 after this session's SELECT, expunged, and
    // gone with its mailbox is still one of the expunged messages the
    // client asked about by UID (RFC 7162 3.2.6), though the session never
    // saw it and its UIDNEXT said 3.
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    let reply = client.run("CREATE Folder").await;
    assert!(reply.contains("OK CREATE"), "{reply}");
    for subject in ["a", "b"] {
        let reply = client
            .run_literal("APPEND Folder", &format!("Subject: {subject}\r\n\r\nx"))
            .await;
        assert!(reply.contains(" OK "), "{reply}");
    }
    client.run("ENABLE QRESYNC").await;
    let reply = client.run("SELECT Folder").await;
    assert!(reply.contains("OK [UIDNEXT 3]"), "{reply}");

    let mut other = Client::login(server.addr).await;
    let reply = other
        .run_literal("APPEND Folder", "Subject: c\r\n\r\nx")
        .await;
    assert!(
        reply.contains("[APPENDUID ") && reply.contains(" 3]"),
        "{reply}"
    );
    let reply = other.run("SELECT Folder").await;
    assert!(reply.contains("* 3 EXISTS"), "{reply}");
    other.run("UID STORE 3 +FLAGS (\\Deleted)").await;
    let reply = other.run("UID EXPUNGE 3").await;
    assert!(reply.contains("OK"), "{reply}");
    other.run("UNSELECT").await;
    let reply = other.run("DELETE Folder").await;
    assert!(reply.contains("OK DELETE"), "{reply}");

    let reply = client
        .run("UID FETCH 1:3,7,10:12 (FLAGS) (CHANGEDSINCE 1 VANISHED)")
        .await;
    assert!(
        reply.contains("* VANISHED (EARLIER) 3,7,10:12\r\n"),
        "{reply}"
    );
    assert!(reply.contains("* VANISHED 1:2\r\n"), "{reply}");
    // `*` is the largest UID in the session's view, as for a mailbox that
    // still exists, and the largest explicit UID bounds nothing else.
    let reply = client
        .run("UID FETCH 1:*,4294967295 (FLAGS) (CHANGEDSINCE 1 VANISHED)")
        .await;
    assert!(
        reply.contains("* VANISHED (EARLIER) 1:2,4294967295\r\n"),
        "{reply}"
    );
    assert!(reply.contains(" OK "), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn other_sessions_changes_carry_uid_and_modseq_under_qresync() {
    let server = start(true).await;
    deliver_n(&server, 1).await;
    let mut client = Client::login(server.addr).await;
    client.run("ENABLE QRESYNC").await;
    client.run("SELECT INBOX").await;
    let mut other = Client::login(server.addr).await;
    other.run("SELECT INBOX").await;
    other.run("STORE 1 +FLAGS (\\Seen)").await;
    let reply = client.run("NOOP").await;
    assert!(
        reply.contains("* 1 FETCH (UID 1 FLAGS (\\Seen \\Recent) MODSEQ ("),
        "{reply}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn store_and_fetches_that_set_seen_answer_with_the_uid_under_condstore() {
    let server = start(true).await;
    deliver_n(&server, 4).await;
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    // With UID 1 gone, message n has UID n + 1, so a sequence number cannot
    // pass for a UID.
    client.run("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    assert!(client.run("EXPUNGE").await.contains("* 1 EXPUNGE"));

    // Without CONDSTORE the answers are as IMAP4rev1 has them.
    let reply = client.run("STORE 1 +FLAGS (\\Flagged)").await;
    assert!(
        reply.contains("* 1 FETCH (FLAGS (\\Flagged \\Recent))\r\n"),
        "{reply}"
    );
    let reply = client.run("FETCH 1 BODY[HEADER.FIELDS (SUBJECT)]").await;
    assert!(
        reply.contains("* 1 FETCH (BODY[HEADER.FIELDS (SUBJECT)] {"),
        "{reply}"
    );
    assert!(!reply.contains("UID"), "{reply}");

    // Any CONDSTORE enabling command turns the UID on (RFC 7162 3.1 and
    // 3.2.4), here a STATUS of another mailbox.
    client.run("STATUS Archive (HIGHESTMODSEQ)").await;
    let reply = client.run("STORE 1 -FLAGS (\\Flagged)").await;
    assert!(
        reply.contains("* 1 FETCH (UID 2 FLAGS (\\Seen \\Recent) MODSEQ ("),
        "{reply}"
    );
    let reply = client.run("STORE 2 +FLAGS.SILENT (\\Answered)").await;
    assert!(reply.contains("* 2 FETCH (UID 3 MODSEQ ("), "{reply}");
    let reply = client.run("FETCH 3 BODY[HEADER.FIELDS (SUBJECT)]").await;
    assert!(
        reply.contains("* 3 FETCH (UID 4 BODY[HEADER.FIELDS (SUBJECT)] {"),
        "{reply}"
    );
    assert!(
        reply.contains(" FLAGS (\\Seen \\Recent) MODSEQ ("),
        "{reply}"
    );
    // A FETCH that sets no flag is answered as asked: 3.2.4 leaves it out.
    let reply = client
        .run("FETCH 2:3 (FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
        .await;
    assert!(
        reply.contains("* 2 FETCH (FLAGS (\\Answered \\Recent) BODY["),
        "{reply}"
    );
    assert!(!reply.contains("UID"), "{reply}");

    // QRESYNC, which implies CONDSTORE, the same.
    let mut resyncing = Client::login(server.addr).await;
    resyncing.run("ENABLE QRESYNC").await;
    resyncing.run("SELECT INBOX").await;
    let reply = resyncing.run("FETCH 2 BODY[HEADER.FIELDS (SUBJECT)]").await;
    assert!(
        reply.contains("* 2 FETCH (UID 3 BODY[HEADER.FIELDS (SUBJECT)] {"),
        "{reply}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn every_unsolicited_fetch_carries_the_uid() {
    let server = start(true).await;
    deliver_n(&server, 5).await;
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    let mut other = Client::login(server.addr).await;
    other.run("SELECT INBOX").await;
    // With UID 1 gone, the message watched, UID 2, is number 1, so a
    // sequence number cannot pass for its UID.
    other.run("UID STORE 1 +FLAGS (\\Deleted)").await;
    other.run("UID EXPUNGE 1").await;
    assert!(client.run("NOOP").await.contains("* 1 EXPUNGE"));

    // Before each command another session changes UID 2, and the command
    // reports that with the UID (RFC 9051 7.5.2). The reply also holds
    // `also`: the command's own FETCH, which has a UID only in the UID
    // forms, or the EXPUNGE of a move, which leaves number 1 alone.
    let cases = [
        ("NOOP", None),
        ("CHECK", None),
        ("FETCH 2 FLAGS", Some("* 2 FETCH (FLAGS (\\Recent))")),
        (
            "UID FETCH 3 FLAGS",
            Some("* 2 FETCH (UID 3 FLAGS (\\Recent))"),
        ),
        (
            "STORE 2 +FLAGS (\\Seen)",
            Some("* 2 FETCH (FLAGS (\\Seen \\Recent))"),
        ),
        (
            "UID STORE 3 -FLAGS (\\Seen)",
            Some("* 2 FETCH (UID 3 FLAGS (\\Recent))"),
        ),
        ("EXPUNGE", None),
        ("UID EXPUNGE 1:*", None),
        ("COPY 2 Archive", None),
        ("UID COPY 4 Archive", None),
        ("MOVE 4 Trash", Some("* 4 EXPUNGE")),
        ("UID MOVE 4 Trash", Some("* 3 EXPUNGE")),
    ];
    for (step, (command, also)) in cases.into_iter().enumerate() {
        other.run(&format!("UID STORE 2 FLAGS (step{step})")).await;
        let reply = client.run(command).await;
        let pushed = format!("* 1 FETCH (UID 2 FLAGS (\\Recent step{step}))\r\n");
        assert!(reply.contains(&pushed), "{command}: {reply}");
        if let Some(also) = also {
            assert!(reply.contains(&format!("{also}\r\n")), "{command}: {reply}");
        }
    }
    other.run("UID STORE 2 FLAGS (append)").await;
    let reply = client
        .run_literal("APPEND Drafts", "Subject: x\r\n\r\ny")
        .await;
    assert!(
        reply.contains("* 1 FETCH (UID 2 FLAGS (\\Recent append))\r\n"),
        "{reply}"
    );

    // RENAME INBOX reports on the selected mailbox, whichever it is.
    client.run("SELECT Archive").await;
    other.run("SELECT Archive").await;
    other.run("UID STORE 1 FLAGS (rename)").await;
    let reply = client.run("RENAME INBOX Old").await;
    assert!(
        reply.contains("* 1 FETCH (UID 1 FLAGS (\\Recent rename))\r\n"),
        "{reply}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn silent_store_reports_what_another_session_changed() {
    let server = start(true).await;
    deliver_n(&server, 2).await;
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    let mut other = Client::login(server.addr).await;
    other.run("SELECT INBOX").await;

    // RFC 9051 6.4.6 asks for a FETCH even with .SILENT when another
    // session changed the flags. Nothing asked for it, so it carries the
    // UID. It is the last chance: the NOOP after it has nothing to say.
    other.run("STORE 1 +FLAGS (\\Flagged)").await;
    let reply = client.run("STORE 1 +FLAGS.SILENT (\\Seen)").await;
    assert!(
        reply.contains("* 1 FETCH (UID 1 FLAGS (\\Flagged \\Seen \\Recent))\r\n"),
        "{reply}"
    );
    let reply = client.run("NOOP").await;
    assert!(!reply.contains("FETCH"), "{reply}");

    // UID STORE, and keywords.
    other.run("STORE 2 +FLAGS (work)").await;
    let reply = client.run("UID STORE 2 +FLAGS.SILENT (urgent)").await;
    assert!(
        reply.contains("* 2 FETCH (UID 2 FLAGS (\\Recent urgent work))\r\n"),
        "{reply}"
    );

    // What the client can work out for itself is not sent: its own change,
    // or one that replaces whatever the other session did.
    let reply = client.run("STORE 2 -FLAGS.SILENT (urgent)").await;
    assert!(!reply.contains("FETCH"), "{reply}");
    other.run("STORE 1 +FLAGS (\\Answered)").await;
    let reply = client.run("STORE 1 FLAGS.SILENT (\\Draft)").await;
    assert!(!reply.contains("FETCH"), "{reply}");

    // Under CONDSTORE the flags come with the MODSEQ, in place of the
    // MODSEQ alone that .SILENT gets otherwise.
    client.run("SELECT INBOX (CONDSTORE)").await;
    other.run("STORE 2 +FLAGS (\\Flagged)").await;
    let reply = client.run("STORE 2 +FLAGS.SILENT (\\Seen)").await;
    assert!(
        reply.contains("* 2 FETCH (UID 2 FLAGS (\\Flagged \\Seen work) MODSEQ ("),
        "{reply}"
    );
    assert_eq!(reply.matches("FETCH").count(), 1, "{reply}");
    let reply = client.run("NOOP").await;
    assert!(!reply.contains("FETCH"), "{reply}");

    // Another session made the very change the client then asks for: the
    // flags come out as the client works them out, but the message has a
    // MODSEQ the client has not seen. Under CONDSTORE that MODSEQ comes,
    // alone (RFC 7162 3.1, 6). A STORE that changes nothing at all stays
    // silent.
    other.run("STORE 1 +FLAGS (later)").await;
    let reply = client.run("STORE 1 +FLAGS.SILENT (later)").await;
    let modseq = server
        .mail
        .messages(server.account.id, inbox(&server).await)
        .await
        .unwrap()[0]
        .modseq;
    assert!(
        reply.contains(&format!("* 1 FETCH (UID 1 MODSEQ ({modseq}))\r\n")),
        "{reply}"
    );
    assert_eq!(reply.matches("FETCH").count(), 1, "{reply}");
    let reply = client.run("STORE 1 +FLAGS.SILENT (later)").await;
    assert!(!reply.contains("FETCH"), "{reply}");
}

/// A xorshift generator, so that a failing seed can be run again.
struct Dice(u64);

impl Dice {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn roll(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below
    }
}

/// A message's flags as a client keeps them: system flags, `\Deleted` and
/// keywords. `\Recent` is the session's, not the message's.
type Known = (i64, bool, BTreeSet<String>);

fn known_from(list: &str) -> Known {
    let mut known = Known::default();
    for name in list.split_whitespace() {
        match name {
            "\\Seen" => known.0 |= flags::SEEN,
            "\\Answered" => known.0 |= flags::ANSWERED,
            "\\Flagged" => known.0 |= flags::FLAGGED,
            "\\Draft" => known.0 |= flags::DRAFT,
            "\\Deleted" => known.1 = true,
            "\\Recent" => {}
            keyword => {
                known.2.insert(keyword.to_lowercase());
            }
        }
    }
    known
}

/// The flags each FETCH in `reply` gives, by sequence number.
fn fetched_flags(reply: &str) -> Vec<(usize, Known)> {
    reply
        .lines()
        .filter_map(|line| {
            let (number, rest) = line.strip_prefix("* ")?.split_once(" FETCH (")?;
            let list = rest.split_once("FLAGS (")?.1.split_once(')')?.0;
            Some((number.parse().ok()?, known_from(list)))
        })
        .collect()
}

/// The MODSEQ each FETCH in `reply` gives, by sequence number.
fn fetched_modseqs(reply: &str) -> Vec<(usize, i64)> {
    reply
        .lines()
        .filter_map(|line| {
            let (number, rest) = line.strip_prefix("* ")?.split_once(" FETCH (")?;
            let modseq = rest.split_once("MODSEQ (")?.1.split_once(')')?.0;
            Some((number.parse().ok()?, modseq.parse().ok()?))
        })
        .collect()
}

/// Random STOREs by two sessions, plain, under CONDSTORE and under
/// QRESYNC. After each command of the first, which works out its own
/// .SILENT changes as RFC 9051 6.4.6 lets it, what it was told must be
/// what the store holds: a change of the other's that it never hears of
/// stays wrong in its cache.
#[tokio::test(flavor = "multi_thread")]
async fn random_stores_by_two_sessions_never_leave_a_client_behind() {
    const NAMES: [&str; 7] = [
        "\\Seen",
        "\\Answered",
        "\\Flagged",
        "\\Draft",
        "\\Deleted",
        "work",
        "urgent",
    ];
    // Few messages and mostly .SILENT, so that the other session's change
    // and the client's STORE often meet on one message.
    const MESSAGES: u64 = 3;
    let server = start(true).await;
    deliver_n(&server, MESSAGES as usize).await;
    let mailbox = inbox(&server).await;
    // One seed per mode: a login costs a password hash, so each pair of
    // sessions takes many steps instead.
    for (seed, enable) in [(1u64, None), (2, Some("CONDSTORE")), (3, Some("QRESYNC"))] {
        let mut dice = Dice::new(seed);
        let mut client = Client::login(server.addr).await;
        if let Some(extension) = enable {
            client.run(&format!("ENABLE {extension}")).await;
        }
        client.run("SELECT INBOX").await;
        let mut other = Client::login(server.addr).await;
        other.run("SELECT INBOX").await;
        let mut known = vec![Known::default(); MESSAGES as usize];
        // Under CONDSTORE the client also keeps each message's MODSEQ, for
        // UNCHANGEDSINCE and for its checkpoint: it must hear of every one.
        let mut modseqs = vec![0; MESSAGES as usize];
        let reply = client.run("FETCH 1:* FLAGS").await;
        for (number, flags) in fetched_flags(&reply) {
            known[number - 1] = flags;
        }
        for (number, modseq) in fetched_modseqs(&reply) {
            modseqs[number - 1] = modseq;
        }
        for step in 0..80 {
            let actor = dice.roll(5);
            let first = dice.roll(MESSAGES) + 1;
            let last = (first + dice.roll(3)).min(MESSAGES);
            let op = ["+FLAGS", "-FLAGS", "FLAGS"][dice.roll(3) as usize];
            let names: Vec<&str> = NAMES.into_iter().filter(|_| dice.roll(3) == 0).collect();
            let silent = if dice.roll(3) == 0 { "" } else { ".SILENT" };
            // No message is ever expunged, so UIDs and numbers agree.
            let by_uid = if dice.roll(2) == 0 { "UID " } else { "" };
            let command = format!(
                "{by_uid}STORE {first}:{last} {op}{silent} ({})",
                names.join(" ")
            );
            // Failures name the seed and the step, not the command: the
            // seed replays every command, and the replies say the rest.
            let (ran, reply) = match actor {
                0 | 1 => {
                    let reply = other.run(&command).await;
                    assert!(reply.contains(" OK "), "seed {seed}, step {step}: {reply}");
                    continue;
                }
                2 => ("its NOOP", client.run("NOOP").await),
                _ => {
                    let reply = client.run(&command).await;
                    assert!(reply.contains(" OK "), "seed {seed}, step {step}: {reply}");
                    if !silent.is_empty() {
                        let given = known_from(&names.join(" "));
                        for flags in &mut known[first as usize - 1..last as usize] {
                            match op {
                                "+FLAGS" => {
                                    flags.0 |= given.0;
                                    flags.1 |= given.1;
                                    flags.2.extend(given.2.iter().cloned());
                                }
                                "-FLAGS" => {
                                    flags.0 &= !given.0;
                                    flags.1 &= !given.1;
                                    flags.2.retain(|keyword| !given.2.contains(keyword));
                                }
                                _ => *flags = given.clone(),
                            }
                        }
                    }
                    ("its STORE", reply)
                }
            };
            for (number, flags) in fetched_flags(&reply) {
                known[number - 1] = flags;
            }
            for (number, modseq) in fetched_modseqs(&reply) {
                modseqs[number - 1] = modseq;
            }
            let rows = server
                .mail
                .messages(server.account.id, mailbox)
                .await
                .unwrap();
            for (index, row) in rows.iter().enumerate() {
                let stored = (
                    row.sys_flags,
                    row.deleted,
                    row.keywords.iter().cloned().collect(),
                );
                assert_eq!(
                    known[index],
                    stored,
                    "seed {seed}, step {step}, message {}, after {ran}: {reply}",
                    index + 1
                );
                if enable.is_some() {
                    assert_eq!(
                        modseqs[index],
                        row.modseq,
                        "seed {seed}, step {step}, MODSEQ of message {}, after {ran}: {reply}",
                        index + 1
                    );
                }
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn fetch_and_store_hold_expunges_back_but_uid_forms_do_not() {
    let server = start(true).await;
    deliver_n(&server, 3).await;
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    let mut other = Client::login(server.addr).await;
    other.run("SELECT INBOX").await;
    other.run("STORE 1 +FLAGS (\\Deleted)").await;
    other.run("EXPUNGE").await;

    // RFC 3501 7.4.1: no EXPUNGE while answering FETCH, STORE or SEARCH.
    let reply = client.run("FETCH 1:3 (FLAGS)").await;
    assert!(!reply.contains("EXPUNGE"), "{reply}");
    assert!(
        reply.contains("* 3 FETCH"),
        "sequence numbers hold: {reply}"
    );
    let reply = client.run("STORE 2 +FLAGS (\\Seen)").await;
    assert!(!reply.contains("EXPUNGE"), "{reply}");
    // A command that may report it does.
    let reply = client.run("NOOP").await;
    assert!(reply.contains("* 1 EXPUNGE"), "{reply}");

    other.run("STORE 1 +FLAGS (\\Deleted)").await;
    other.run("EXPUNGE").await;
    let reply = client.run("UID FETCH 1:* (FLAGS)").await;
    assert!(reply.contains("* 1 EXPUNGE"), "UID FETCH may: {reply}");
}

/// The HIGHESTMODSEQ a client keeps after a tagged reply, worked out as
/// RFC 7162 6 tells it to: a HIGHESTMODSEQ response code if one came, even
/// below MODSEQs it has seen, or else the highest MODSEQ of the FETCH
/// responses since the last tagged reply, if above what it had.
fn checkpoint_after(known: i64, reply: &str) -> i64 {
    let mut code = None;
    let mut highest = known;
    for line in reply.lines() {
        if line.contains("[HIGHESTMODSEQ ") {
            code = Some(number_after(line, "[HIGHESTMODSEQ "));
        } else if line.starts_with("* ") && line.contains(" FETCH (") && line.contains("MODSEQ (") {
            highest = highest.max(number_after(line, "MODSEQ ("));
        }
    }
    code.unwrap_or(highest)
}

/// RFC 7162 3.2 and 6: while a FETCH or STORE by sequence number holds
/// back a removal (RFC 9051 7.4.1), the MODSEQ of a FETCH in its answer may
/// pass the removal, so the answer must carry a HIGHESTMODSEQ below it. A
/// client that keeps the checkpoint RFC 7162 6 gives it, is cut off, and
/// resynchronizes from it must still hear of the removal.
#[tokio::test(flavor = "multi_thread")]
async fn a_checkpoint_taken_while_a_removal_is_held_back_still_reports_it() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    client.run("ENABLE QRESYNC").await;
    let mut other = Client::login(server.addr).await;
    let mailbox = inbox(&server).await;
    let commands = [
        "STORE {} +FLAGS.SILENT (\\Seen)",
        "STORE {} +FLAGS (\\Seen)",
        "FETCH {} (FLAGS)",
    ];
    for (round, command) in commands.into_iter().enumerate() {
        // Each round adds two messages; only the second of each stays.
        deliver_n(&server, 2).await;
        let (number, gone, kept) = (round + 2, 2 * round + 1, 2 * round + 2);
        let reply = client.run("SELECT INBOX").await;
        let uidvalidity = number_after(&reply, "[UIDVALIDITY ");
        let known = number_after(&reply, "[HIGHESTMODSEQ ");
        other.run("SELECT INBOX").await;
        other
            .run(&format!("UID STORE {gone} +FLAGS.SILENT (\\Deleted)"))
            .await;
        other.run(&format!("UID EXPUNGE {gone}")).await;
        other
            .run(&format!("UID STORE {kept} +FLAGS.SILENT (\\Flagged)"))
            .await;

        let reply = client
            .run(&command.replace("{}", &number.to_string()))
            .await;
        // The other session's change comes with a MODSEQ above the removal.
        assert!(
            reply.contains("FLAGS (\\Flagged") && reply.contains("MODSEQ ("),
            "round {round}: {reply}"
        );
        assert!(!reply.contains("VANISHED"), "round {round}: {reply}");
        let checkpoint = checkpoint_after(known, &reply);
        // Just below the removal: lower would only cost a longer resync.
        let left = server
            .mail
            .first_removal(server.account.id, mailbox, vec![gone as u32])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(checkpoint, left - 1, "round {round}: {reply}");

        // Cut off here, the client resynchronizes from its checkpoint.
        let mut again = Client::login(server.addr).await;
        again.run("ENABLE QRESYNC").await;
        let reply = again
            .run(&format!(
                "SELECT INBOX (QRESYNC ({uidvalidity} {checkpoint} {gone}:{kept}))"
            ))
            .await;
        assert!(
            reply.contains(&format!("* VANISHED (EARLIER) {gone}\r\n")),
            "round {round}, from {checkpoint}: {reply}"
        );
        again.run("LOGOUT").await;

        // Still connected, it hears of the removal at the next command.
        let reply = client.run("NOOP").await;
        assert!(
            reply.contains(&format!("* VANISHED {gone}\r\n")),
            "round {round}: {reply}"
        );
    }
}

/// The HIGHESTMODSEQ in EXPUNGE's tagged OK must not cover a removal that
/// another session makes while the EXPUNGE reports what left (RFC 7162
/// 3.2): a client resynchronizing from it would never hear of that removal.
/// Removals by another session race many EXPUNGEs; after each, every
/// message that left at or below the value given must have been reported.
#[tokio::test(flavor = "multi_thread")]
async fn expunge_never_gives_a_highestmodseq_past_an_unreported_removal() {
    const ROUNDS: usize = 40;
    let server = start(true).await;
    // The client's messages are the first ROUNDS; the rest are destroyed
    // meanwhile, as JMAP does, while the client expunges its own.
    deliver_n(&server, 4 * ROUNDS).await;
    let mailbox = inbox(&server).await;
    let mut client = Client::login(server.addr).await;
    client.run("ENABLE QRESYNC").await;
    client.run("SELECT INBOX").await;
    let rows = server
        .mail
        .messages(server.account.id, mailbox)
        .await
        .unwrap();
    let account = server.account.id;
    // Several racers, so that removals follow each other closely.
    let racers: Vec<_> = rows[ROUNDS..]
        .chunks(ROUNDS)
        .map(|chunk| {
            let theirs: Vec<rp_core::EmailId> = chunk.iter().map(|row| row.email_id).collect();
            let store = server.store.clone();
            tokio::spawn(async move {
                for email in theirs {
                    store.destroy_emails(account, vec![email]).await.unwrap();
                }
            })
        })
        .collect();

    let mut told = BTreeSet::new();
    for uid in 1..=ROUNDS {
        // UID STORE reports removals too.
        let stored = client
            .run(&format!("UID STORE {uid} +FLAGS.SILENT (\\Deleted)"))
            .await;
        let reply = client.run(&format!("UID EXPUNGE {uid}")).await;
        for line in stored.lines().chain(reply.lines()) {
            if let Some(set) = line.strip_prefix("* VANISHED ") {
                for range in set.split(',') {
                    let (low, high) = range.split_once(':').unwrap_or((range, range));
                    let (low, high): (u32, u32) = (low.parse().unwrap(), high.parse().unwrap());
                    told.extend(low..=high);
                }
            }
        }
        let highest = number_after(&reply, "OK [HIGHESTMODSEQ ");
        let all = server
            .mail
            .vanished(account, mailbox, 0)
            .await
            .unwrap()
            .unwrap();
        let after: BTreeSet<u32> = server
            .mail
            .vanished(account, mailbox, highest)
            .await
            .unwrap()
            .unwrap()
            .into_iter()
            .collect();
        for gone in all.into_iter().filter(|uid| !after.contains(uid)) {
            assert!(
                told.contains(&gone),
                "UID {gone} left at or below {highest} but was never reported: {reply}"
            );
        }
    }
    for racer in racers {
        racer.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn fetching_a_message_another_session_destroyed_says_so() {
    let server = start(true).await;
    deliver_n(&server, 2).await;
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    // Destroyed elsewhere (as JMAP Email/set destroy does): row and blob go.
    let rows = server
        .mail
        .messages(server.account.id, inbox(&server).await)
        .await
        .unwrap();
    server
        .store
        .destroy_emails(server.account.id, vec![rows[0].email_id])
        .await
        .unwrap();

    let reply = client.run("FETCH 1:2 (UID BODY.PEEK[HEADER])").await;
    assert!(
        reply.contains("* 2 FETCH"),
        "the other message is sent: {reply}"
    );
    assert!(reply.contains("NO [EXPUNGEISSUED]"), "{reply}");
    let reply = client.run("SEARCH BODY primero").await;
    assert!(reply.contains("* SEARCH 2\r\n"), "{reply}");
    let reply = client.run("NOOP").await;
    assert!(
        reply.contains("* 1 EXPUNGE"),
        "the session lives on: {reply}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_expunges_of_one_message_both_succeed() {
    let server = start(true).await;
    deliver_n(&server, 1).await;
    let mut first = Client::login(server.addr).await;
    first.run("SELECT INBOX").await;
    first.run("STORE 1 +FLAGS (\\Deleted)").await;
    let mut clients = Vec::new();
    for _ in 0..4 {
        let mut client = Client::login(server.addr).await;
        client.run("SELECT INBOX").await;
        clients.push(client);
    }
    let [a, b, c, d] = &mut clients[..] else {
        panic!()
    };
    let (ra, rb, rc, rd) = tokio::join!(
        a.run("EXPUNGE"),
        b.run("EXPUNGE"),
        c.run("EXPUNGE"),
        d.run("EXPUNGE")
    );
    let replies = [ra, rb, rc, rd];
    for reply in &replies {
        assert!(reply.contains(" OK "), "{reply}");
    }
    assert_eq!(
        replies.iter().filter(|r| r.contains("* 1 EXPUNGE")).count(),
        4,
        "each session hears of it once: {replies:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn recent_goes_to_the_first_session_that_sees_a_message() {
    let server = start(true).await;
    deliver(&server, 2).await;
    let mut first = Client::login(server.addr).await;

    // Nobody has selected the mailbox yet, and STATUS does not claim.
    let reply = first.run("STATUS INBOX (MESSAGES RECENT)").await;
    assert!(reply.contains("(MESSAGES 2 RECENT 2)"), "{reply}");
    let reply = first.run("STATUS INBOX (RECENT)").await;
    assert!(reply.contains("(RECENT 2)"), "{reply}");

    // Nor does EXAMINE, though it shows them.
    let reply = first.run("EXAMINE INBOX").await;
    assert!(reply.contains("* 2 RECENT"), "{reply}");
    let reply = first.run("FETCH 1 FLAGS").await;
    assert!(reply.contains("FLAGS (\\Recent)"), "{reply}");

    // SELECT claims them: this session keeps seeing them as recent.
    let reply = first.run("SELECT INBOX").await;
    assert!(reply.contains("* 2 RECENT"), "{reply}");
    let reply = first.run("FETCH 1:2 FLAGS").await;
    assert_eq!(reply.matches("\\Recent").count(), 2, "{reply}");
    assert!(
        first
            .run("SEARCH RECENT")
            .await
            .contains("* SEARCH 1 2\r\n")
    );
    assert!(first.run("SEARCH NEW").await.contains("* SEARCH 1 2\r\n"));
    assert!(first.run("SEARCH OLD").await.contains("* SEARCH\r\n"));
    // NEW is RECENT and UNSEEN; \Recent itself is not the client's to change.
    first.run("STORE 1 FLAGS (\\Seen)").await;
    assert!(first.run("SEARCH NEW").await.contains("* SEARCH 2\r\n"));
    let reply = first.run("FETCH 1 FLAGS").await;
    assert!(reply.contains("FLAGS (\\Seen \\Recent)"), "{reply}");

    // A later session is not shown them as recent.
    let mut second = Client::login(server.addr).await;
    let reply = second.run("SELECT INBOX").await;
    assert!(reply.contains("* 0 RECENT"), "{reply}");
    let reply = second.run("FETCH 1:2 FLAGS").await;
    assert!(!reply.contains("\\Recent"), "{reply}");
    assert!(second.run("SEARCH RECENT").await.contains("* SEARCH\r\n"));
    assert!(second.run("SEARCH OLD").await.contains("* SEARCH 1 2\r\n"));
    let reply = second.run("STATUS Drafts (RECENT)").await;
    assert!(reply.contains("(RECENT 0)"), "{reply}");

    // A message that arrives is recent for exactly one of the two.
    deliver(&server, 1).await;
    let reply = second.run("NOOP").await;
    assert!(reply.contains("* 3 EXISTS\r\n* 1 RECENT"), "{reply}");
    let reply = first.run("NOOP").await;
    assert!(reply.contains("* 3 EXISTS\r\n* 2 RECENT"), "{reply}");
    assert!(second.run("SEARCH RECENT").await.contains("* SEARCH 3\r\n"));
    assert!(
        first
            .run("SEARCH RECENT")
            .await
            .contains("* SEARCH 1 2\r\n")
    );

    // Expunging a recent message lowers the count of the session it was
    // recent in.
    second.run("STORE 1 +FLAGS (\\Deleted)").await;
    second.run("EXPUNGE").await;
    let reply = first.run("NOOP").await;
    assert!(reply.contains("* 1 EXPUNGE\r\n* 1 RECENT"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn copied_and_appended_messages_are_recent_where_they_land() {
    let server = start(true).await;
    let mut client = select_with_message(&server).await;
    client.run("COPY 1 Archive").await;
    let reply = client.run("STATUS Archive (RECENT)").await;
    assert!(reply.contains("(RECENT 1)"), "{reply}");
    let reply = client
        .run_literal("APPEND INBOX", "Subject: x\r\n\r\ny")
        .await;
    assert!(reply.contains("* 2 EXISTS\r\n* 2 RECENT"), "{reply}");
    let reply = client.run("SELECT Archive").await;
    assert!(reply.contains("* 1 RECENT"), "{reply}");
    let reply = client.run("STATUS Archive (RECENT)").await;
    assert!(reply.contains("(RECENT 0)"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn renaming_inbox_moves_its_messages_and_keeps_it() {
    let server = start(true).await;
    deliver(&server, 2).await;
    let mut client = Client::login(server.addr).await;
    client.run("CREATE INBOX/sub").await;
    client.run("SELECT INBOX").await;

    let reply = client.run("RENAME inbox Old/2026").await;
    assert!(reply.contains("* 2 EXPUNGE\r\n* 1 EXPUNGE"), "{reply}");
    assert!(reply.contains("OK RENAME"), "{reply}");
    let reply = client
        .run("STATUS INBOX (MESSAGES UIDNEXT UIDVALIDITY)")
        .await;
    let validity = uidvalidity(&server, "INBOX").await;
    assert!(
        reply.contains(&format!("(MESSAGES 0 UIDNEXT 3 UIDVALIDITY {validity})")),
        "INBOX is the same mailbox, now empty: {reply}"
    );
    let reply = client.run("STATUS Old/2026 (MESSAGES)").await;
    assert!(reply.contains("(MESSAGES 2)"), "{reply}");
    let reply = client.run("LIST \"\" \"*\"").await;
    assert!(reply.contains("\"INBOX/sub\""), "{reply}");
    assert!(!reply.contains("Old/2026/sub"), "{reply}");

    // New mail still lands in INBOX.
    deliver(&server, 1).await;
    assert!(client.run("NOOP").await.contains("* 1 EXISTS"));
    let reply = client.run("RENAME INBOX Old/2026").await;
    assert!(reply.contains("NO [ALREADYEXISTS]"), "{reply}");
    assert!(client.run("SEARCH ALL").await.contains("* SEARCH 1\r\n"));

    // A name may end in the delimiter, here and in CREATE.
    let reply = client.run("RENAME INBOX Old/2026/").await;
    assert!(reply.contains("NO [ALREADYEXISTS]"), "{reply}");
    let reply = client.run("RENAME INBOX Older/2027/").await;
    assert!(reply.contains("OK RENAME"), "{reply}");
    let reply = client.run("STATUS Older/2027 (MESSAGES)").await;
    assert!(reply.contains("(MESSAGES 1)"), "{reply}");
}

/// A mailbox name as an IMAP4rev1 client sends it: modified UTF-7, quoted.
fn quoted(name: &str) -> String {
    format!("\"{}\"", rp_imap_wire::mutf7::encode(name))
}

async fn mailbox_names(server: &Server) -> Vec<String> {
    let mut names: Vec<String> = server
        .mail
        .mailboxes(server.account.id)
        .await
        .unwrap()
        .into_iter()
        .map(|m| m.name)
        .collect();
    names.sort();
    names
}

/// RFC 9051 5.1: the server prohibits creating names that are not
/// Net-Unicode (RFC 5198). They get the code of any invalid name, and
/// nothing is made, parents included.
#[tokio::test(flavor = "multi_thread")]
async fn names_that_are_not_net_unicode_are_refused() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    assert!(client.run("CREATE Old").await.contains("OK CREATE"));
    let before = mailbox_names(&server).await;
    for name in [
        // "é" as "e" and a combining acute accent (NFD), alone, under a new
        // parent and as one.
        "Cafe\u{301}",
        "New/Cafe\u{301}",
        "Cafe\u{301}/New",
        // C0, DEL, C1 and a byte order mark in front.
        "x\u{1}",
        "x\u{7f}",
        "x\u{85}",
        "\u{feff}x",
        // The line and paragraph separators, a code point not assigned
        // yet and a noncharacter.
        "x\u{2028}",
        "x\u{2029}",
        "u\u{378}",
        "x\u{ffff}",
    ] {
        for command in ["CREATE", "RENAME Old", "RENAME INBOX"] {
            let reply = client.run(&format!("{command} {}", quoted(name))).await;
            assert!(
                reply.contains(" NO [CANNOT] "),
                "{command} {name:?}: {reply}"
            );
        }
        // Raw UTF-8 in a literal, which some clients send, meets the same
        // rule.
        let reply = client.run_literal("CREATE", name).await;
        assert!(reply.contains(" NO [CANNOT] "), "literal {name:?}: {reply}");
    }
    let reply = client.run("CREATE a//b").await;
    assert!(reply.contains(" NO [CANNOT] "), "{reply}");
    assert_eq!(mailbox_names(&server).await, before);
}

/// Random names, some Net-Unicode and some not: CREATE takes exactly those
/// in NFC without a line separator or an unassigned code point, LIST shows
/// each as it was sent and SELECT opens it; the others are refused and
/// never listed.
#[tokio::test(flavor = "multi_thread")]
async fn nfc_names_round_trip_and_others_are_refused() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    // Letters that compose with the marks after them, marks that reorder,
    // Hangul letters and a syllable, the ohm sign (whose NFC is omega),
    // CJK, an emoji outside the BMP, ASCII that modified UTF-7 escapes, a
    // private-use character, and the refused line separator and unassigned
    // U+0378.
    let refused_chars = ['\u{2028}', '\u{378}'];
    let pool: Vec<char> = "aeZ &-\u{e9}\u{f1}\u{c5}\u{301}\u{303}\u{327}\u{30a}\
        \u{1112}\u{1161}\u{11ab}\u{d55c}\u{2126}\u{3a9}\u{65e5}\u{1f600}\u{e000}"
        .chars()
        .chain(refused_chars)
        .collect();
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    let (mut taken, mut refused) = (0, 0);
    for round in 0..60 {
        // The round number keeps names apart; the pool has no digits.
        let tail: String = (0..1 + next(6)).map(|_| pool[next(pool.len())]).collect();
        let name = format!("r{round}{tail}");
        let wire = quoted(&name);
        let reply = client.run(&format!("CREATE {wire}")).await;
        let listed = client.run(&format!("LIST \"\" {wire}")).await;
        if unicode_normalization::is_nfc(&name) && !name.contains(refused_chars) {
            taken += 1;
            assert!(reply.contains("OK CREATE"), "{name:?}: {reply}");
            let line = format!("* LIST (\\HasNoChildren) \"/\" {wire}\r\n");
            assert!(listed.contains(&line), "{name:?}: {listed}");
            let reply = client.run(&format!("SELECT {wire}")).await;
            assert!(reply.contains(" OK [READ-WRITE] "), "{name:?}: {reply}");
        } else {
            refused += 1;
            assert!(reply.contains(" NO [CANNOT] "), "{name:?}: {reply}");
            assert!(!listed.contains("* LIST"), "{name:?}: {listed}");
        }
    }
    assert!(
        taken >= 10 && refused >= 10,
        "{taken} taken, {refused} refused"
    );
}

/// A name stored before the rule stays as it is and is found by that exact
/// name, not by its NFC form. It gets no new mailboxes under it until it is
/// renamed to its NFC form.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_stored_before_the_rule_can_be_renamed_to_nfc() {
    let server = start(true).await;
    // Straight into the store, as CREATE could make it before.
    server
        .store
        .create_mailbox_path(server.account.id, vec!["Cafe\u{301}".into()], false)
        .await
        .unwrap();
    let mut client = Client::login(server.addr).await;
    let (nfd, nfc) = (quoted("Cafe\u{301}"), quoted("Caf\u{e9}"));
    let reply = client.run("LIST \"\" \"Caf*\"").await;
    assert!(reply.contains(&format!("\"/\" {nfd}\r\n")), "{reply}");
    let reply = client.run(&format!("SELECT {nfd}")).await;
    assert!(reply.contains(" OK [READ-WRITE] "), "{reply}");
    let reply = client.run(&format!("SELECT {nfc}")).await;
    assert!(reply.contains(" NO [NONEXISTENT] "), "{reply}");
    let below = quoted("Cafe\u{301}/Sub");
    let reply = client.run(&format!("CREATE {below}")).await;
    assert!(reply.contains(" NO [CANNOT] "), "{reply}");

    let reply = client.run(&format!("RENAME {nfd} {nfc}")).await;
    assert!(reply.contains("OK RENAME"), "{reply}");
    let reply = client.run("LIST \"\" \"Caf*\"").await;
    assert!(reply.contains(&format!("\"/\" {nfc}\r\n")), "{reply}");
    assert!(!reply.contains(&nfd), "{reply}");
    let below = quoted("Caf\u{e9}/Sub");
    let reply = client.run(&format!("CREATE {below}")).await;
    assert!(reply.contains("OK CREATE"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn address_groups_show_in_envelope_and_search() {
    let server = start(true).await;
    let raw = b"From: Eva <eva@example.net>\r\n\
        To: team: a@d1.org, Be <b@d2.org>;, c@d3.org, empty:;\r\n\
        Cc: undisclosed-recipients:;\r\n\
        \r\n\
        x\r\n";
    server
        .mail
        .deliver(&server.account, Arc::new(raw.to_vec()))
        .await
        .unwrap();
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;

    let reply = client.run("FETCH 1 ENVELOPE").await;
    let to = "((NIL NIL \"team\" NIL)(NIL NIL \"a\" \"d1.org\")(\"Be\" NIL \"b\" \"d2.org\")\
        (NIL NIL NIL NIL)(NIL NIL \"c\" \"d3.org\")(NIL NIL \"empty\" NIL)(NIL NIL NIL NIL))";
    let cc = "((NIL NIL \"undisclosed-recipients\" NIL)(NIL NIL NIL NIL))";
    assert!(reply.contains(&format!("{to} {cc} NIL")), "{reply}");

    for (query, found) in [
        ("TO team", true),
        ("TO empty", true),
        ("TO b@d2", true),
        ("TO c@d3.org", true),
        ("CC undisclosed", true),
        ("CC team", false),
        ("FROM team", false),
    ] {
        let reply = client.run(&format!("SEARCH {query}")).await;
        let expected = if found {
            "* SEARCH 1\r\n"
        } else {
            "* SEARCH\r\n"
        };
        assert!(reply.contains(expected), "{query}: {reply}");
    }
}

/// The `* LIST` lines of a reply, in order.
fn list_lines(reply: &str) -> Vec<&str> {
    reply
        .split("\r\n")
        .filter(|line| line.starts_with("* LIST "))
        .collect()
}

/// The 24 commands of an interoperability script run against the test
/// server: every one completes, and no mailbox shows twice.
#[tokio::test(flavor = "multi_thread")]
async fn list_answers_basic_and_extended_forms() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    let reply = client.run("CAPABILITY").await;
    assert!(
        reply.contains(" LIST-EXTENDED ") && reply.contains(" LIST-STATUS "),
        "{reply}"
    );
    // A folder nobody subscribed to, next to the six standard ones.
    client.run("CREATE imaptest").await;

    let all = [
        "* LIST (\\HasNoChildren) \"/\" \"INBOX\"",
        "* LIST (\\HasNoChildren \\Archive) \"/\" \"Archive\"",
        "* LIST (\\HasNoChildren \\Drafts) \"/\" \"Drafts\"",
        "* LIST (\\HasNoChildren \\Junk) \"/\" \"Junk\"",
        "* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent\"",
        "* LIST (\\HasNoChildren \\Trash) \"/\" \"Trash\"",
        "* LIST (\\HasNoChildren) \"/\" \"imaptest\"",
    ];
    let subscribed: Vec<String> = all[..6]
        .iter()
        .map(|line| line.replacen(") \"/\"", " \\Subscribed) \"/\"", 1))
        .collect();
    let all_marked: Vec<String> = subscribed
        .iter()
        .cloned()
        .chain([all[6].to_owned()])
        .collect();
    let special: Vec<&str> = all[1..6].to_vec();
    let special_subscribed: Vec<&str> = subscribed[1..6].iter().map(String::as_str).collect();
    let cases: Vec<(&str, Vec<&str>)> = vec![
        ("LIST \"\" \"*\"", all.to_vec()),
        ("LIST \"\" \"%\"", all.to_vec()),
        ("LIST \"\" \"INBOX\"", vec![all[0]]),
        ("LIST \"\" \"inbox\"", vec![all[0]]),
        ("LIST \"\" \"imaptest\"", vec![all[6]]),
        ("LIST \"\" \"nonexistent\"", vec![]),
        ("LIST \"INBOX/\" \"*\"", vec![]),
        ("LIST \"\" \"INBOX/*\"", vec![]),
        ("LIST \"\" \"INBOX/%\"", vec![]),
        ("LIST (SPECIAL-USE) \"\" \"*\"", special.clone()),
        ("LIST \"\" \"*\" RETURN (SPECIAL-USE)", all.to_vec()),
        ("LIST () \"\" \"*\"", all.to_vec()),
        (
            "LIST (SUBSCRIBED) \"\" \"*\"",
            subscribed.iter().map(String::as_str).collect(),
        ),
        (
            "LIST \"\" \"*\" RETURN (SUBSCRIBED)",
            all_marked.iter().map(String::as_str).collect(),
        ),
        ("LIST \"\" \"*\" RETURN (CHILDREN)", all.to_vec()),
        (
            "LIST (SUBSCRIBED RECURSIVEMATCH) \"\" \"*\"",
            subscribed.iter().map(String::as_str).collect(),
        ),
        ("LIST \"\" (\"INBOX\" \"*\")", all.to_vec()),
        (
            "LIST \"\" \"*\" RETURN (SUBSCRIBED CHILDREN SPECIAL-USE)",
            all_marked.iter().map(String::as_str).collect(),
        ),
        (
            "LIST (SUBSCRIBED SPECIAL-USE) \"\" \"*\"",
            special_subscribed.clone(),
        ),
        (
            "LIST (SPECIAL-USE) \"\" \"*\" RETURN (CHILDREN SUBSCRIBED)",
            special_subscribed.clone(),
        ),
        // Extended: an empty pattern matches nothing, instead of asking
        // for the delimiter.
        ("LIST () \"\" \"\"", vec![]),
    ];
    for (command, expected) in cases {
        let reply = client.run(command).await;
        assert!(reply.contains(" OK LIST completed"), "{command}: {reply}");
        assert_eq!(list_lines(&reply), expected, "{command}: {reply}");
    }

    let reply = client.run("LIST \"\" \"\"").await;
    assert_eq!(list_lines(&reply), ["* LIST (\\Noselect) \"/\" \"\""]);
    let reply = client.run("LSUB \"\" \"*\"").await;
    assert_eq!(reply.matches("* LSUB ").count(), 6, "{reply}");
    assert!(!reply.contains("imaptest"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn list_refuses_options_it_does_not_know() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    for command in [
        "LIST (RECURSIVEMATCH) \"\" \"*\"",
        "LIST (REMOTE RECURSIVEMATCH) \"\" \"*\"",
        "LIST (X-UNKNOWN) \"\" \"*\"",
        "LIST \"\" \"*\" RETURN (X-UNKNOWN)",
        "LIST \"\" \"*\" RETURN (STATUS (X-UNKNOWN))",
    ] {
        let reply = client.run(command).await;
        assert!(reply.contains(" BAD "), "{command}: {reply}");
        assert!(list_lines(&reply).is_empty(), "{command}: {reply}");
    }
    // The session goes on.
    let reply = client.run("NOOP").await;
    assert!(reply.contains(" OK "), "{reply}");
}

/// RFC 5258 section 5, example 9, on this server's hierarchy, where a
/// parent always exists.
#[tokio::test(flavor = "multi_thread")]
async fn list_recursivematch_reports_childinfo() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    for name in [
        "foo2/bar1",
        "foo2/bar2",
        "baz2/bar2",
        "baz2/bar22",
        "baz2/bar222",
        "eps2/mamba",
        "qux2/bar2",
    ] {
        client.run(&format!("CREATE {name}")).await;
    }
    for name in [
        "foo2/bar1",
        "foo2/bar2",
        "baz2/bar2",
        "baz2/bar22",
        "baz2/bar222",
        "eps2",
        "eps2/mamba",
        "qux2/bar2",
    ] {
        let reply = client.run(&format!("SUBSCRIBE {name}")).await;
        assert!(reply.contains(" OK "), "{reply}");
    }
    let reply = client
        .run("LIST (RECURSIVEMATCH SUBSCRIBED) \"\" \"*2\"")
        .await;
    let mut lines = list_lines(&reply);
    lines.sort_unstable();
    let mut expected = vec![
        // foo2/bar1 is subscribed and "*2" does not reach it.
        "* LIST (\\HasChildren) \"/\" \"foo2\" (\"CHILDINFO\" (\"SUBSCRIBED\"))",
        "* LIST (\\HasNoChildren \\Subscribed) \"/\" \"foo2/bar2\"",
        "* LIST (\\HasNoChildren \\Subscribed) \"/\" \"baz2/bar2\"",
        "* LIST (\\HasNoChildren \\Subscribed) \"/\" \"baz2/bar22\"",
        "* LIST (\\HasNoChildren \\Subscribed) \"/\" \"baz2/bar222\"",
        "* LIST (\\HasChildren \\Subscribed) \"/\" \"eps2\" (\"CHILDINFO\" (\"SUBSCRIBED\"))",
        "* LIST (\\HasNoChildren \\Subscribed) \"/\" \"qux2/bar2\"",
    ];
    expected.sort_unstable();
    // baz2 and qux2 are left out: every subscribed child is listed.
    assert_eq!(lines, expected, "{reply}");

    // A name that meets the selection carries CHILDINFO for any
    // subscribed descendant, listed or not (RFC 5258 3.5, example 9 with
    // "*"); one that does not is left out when they are all listed.
    let reply = client
        .run("LIST (RECURSIVEMATCH SUBSCRIBED) \"\" \"*\"")
        .await;
    let lines = list_lines(&reply);
    assert!(
        lines.contains(
            &"* LIST (\\HasChildren \\Subscribed) \"/\" \"eps2\" (\"CHILDINFO\" (\"SUBSCRIBED\"))"
        ),
        "{reply}"
    );
    assert!(lines.contains(&"* LIST (\\HasNoChildren \\Subscribed) \"/\" \"eps2/mamba\""));
    assert!(
        !lines
            .iter()
            .any(|line| line.ends_with("\"foo2\" (\"CHILDINFO\" (\"SUBSCRIBED\"))"))
    );
    assert!(
        !lines.iter().any(|line| line.contains("\"baz2\"")),
        "{reply}"
    );

    // Without RECURSIVEMATCH, only what is subscribed, and no CHILDINFO.
    let reply = client.run("LIST (SUBSCRIBED) \"\" \"%2\"").await;
    assert_eq!(
        list_lines(&reply),
        ["* LIST (\\HasChildren \\Subscribed) \"/\" \"eps2\""],
        "{reply}"
    );
}

/// IMAP subscribes to names: deleting a mailbox keeps its name
/// subscribed (RFC 9051 6.3.7), which LIST (SUBSCRIBED) shows as
/// `\NonExistent` (RFC 5258 3).
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_mailbox_stays_subscribed_by_name() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    client.run("CREATE a/b").await;
    client.run("SUBSCRIBE a/b").await;
    let reply = client.run("DELETE a/b").await;
    assert!(reply.contains(" OK "), "{reply}");
    let reply = client.run("DELETE a").await;
    assert!(reply.contains(" OK "), "{reply}");

    let reply = client.run("LIST (SUBSCRIBED) \"\" \"a*\"").await;
    assert_eq!(
        list_lines(&reply),
        ["* LIST (\\NonExistent \\HasNoChildren \\Subscribed) \"/\" \"a/b\""],
        "{reply}"
    );
    // Neither "a" nor "a/b" exists: RECURSIVEMATCH names "a" for its
    // subscribed child.
    let reply = client
        .run("LIST (SUBSCRIBED RECURSIVEMATCH) \"\" \"a\"")
        .await;
    assert_eq!(
        list_lines(&reply),
        ["* LIST (\\NonExistent \\HasNoChildren) \"/\" \"a\" (\"CHILDINFO\" (\"SUBSCRIBED\"))"],
        "{reply}"
    );
    // A name that does not exist is not a mailbox to LIST without
    // SUBSCRIBED, nor to RETURN (SUBSCRIBED).
    for command in [
        "LIST \"\" \"a*\"",
        "LIST () \"\" \"a*\" RETURN (SUBSCRIBED)",
    ] {
        let reply = client.run(command).await;
        assert!(list_lines(&reply).is_empty(), "{command}: {reply}");
    }
    let reply = client.run("LSUB \"\" \"a*\"").await;
    assert!(reply.contains("* LSUB () \"/\" \"a/b\"\r\n"), "{reply}");
    let reply = client.run("LSUB \"\" \"%\"").await;
    assert!(
        reply.contains("* LSUB (\\Noselect) \"/\" \"a\"\r\n"),
        "{reply}"
    );

    // Made again, it is subscribed again.
    client.run("CREATE a/b").await;
    let reply = client.run("LIST \"\" \"a/b\" RETURN (SUBSCRIBED)").await;
    assert_eq!(
        list_lines(&reply),
        ["* LIST (\\HasNoChildren \\Subscribed) \"/\" \"a/b\""],
        "{reply}"
    );

    // A lost name can be unsubscribed; UNSUBSCRIBE of a name that is not
    // subscribed is OK too (RFC 9051 6.3.8). SUBSCRIBE still wants a
    // mailbox or a name that is subscribed already.
    client.run("DELETE a/b").await;
    let reply = client.run("SUBSCRIBE a/b").await;
    assert!(reply.contains(" OK "), "{reply}");
    let reply = client.run("UNSUBSCRIBE a/b").await;
    assert!(reply.contains(" OK "), "{reply}");
    let reply = client.run("UNSUBSCRIBE a/b").await;
    assert!(reply.contains(" OK "), "{reply}");
    let reply = client.run("UNSUBSCRIBE never/there").await;
    assert!(reply.contains(" OK "), "{reply}");
    let reply = client.run("SUBSCRIBE a/b").await;
    assert!(reply.contains(" NO [NONEXISTENT]"), "{reply}");
    let reply = client.run("LSUB \"\" \"a*\"").await;
    assert!(!reply.contains("* LSUB"), "{reply}");
}

/// RFC 9051 6.3.6: RENAME does not change the subscription of the old
/// name; this server also subscribes the new one, which 6.3.6 allows, so
/// a client that does nothing about subscriptions keeps the folder.
#[tokio::test(flavor = "multi_thread")]
async fn rename_keeps_the_old_name_subscribed() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    client.run("CREATE X/kid").await;
    client.run("SUBSCRIBE X").await;
    client.run("SUBSCRIBE X/kid").await;
    let reply = client.run("RENAME X Y").await;
    assert!(reply.contains(" OK "), "{reply}");
    let reply = client.run("LIST (SUBSCRIBED) \"\" \"*\"").await;
    let mut lines: Vec<&str> = list_lines(&reply)
        .into_iter()
        .filter(|line| line.contains("\"X") || line.contains("\"Y"))
        .collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            "* LIST (\\HasChildren \\Subscribed) \"/\" \"Y\"",
            "* LIST (\\HasNoChildren \\Subscribed) \"/\" \"Y/kid\"",
            "* LIST (\\NonExistent \\HasNoChildren \\Subscribed) \"/\" \"X\"",
            "* LIST (\\NonExistent \\HasNoChildren \\Subscribed) \"/\" \"X/kid\"",
        ],
        "{reply}"
    );
    // The sequence RFC 9051 6.3.6 gives clients to keep things in step.
    for command in ["SUBSCRIBE Y", "UNSUBSCRIBE X", "UNSUBSCRIBE X/kid"] {
        let reply = client.run(command).await;
        assert!(reply.contains(" OK "), "{command}: {reply}");
    }
    let reply = client.run("LSUB \"\" \"*\"").await;
    assert!(!reply.contains("\"X"), "{reply}");
    assert!(reply.contains("\"Y\""), "{reply}");
}

/// Two sessions: one deletes and makes a subscribed mailbox again and
/// again, the other lists subscriptions. No answer may name it twice
/// (RFC 5258 3.3) or call it both a mailbox and `\NonExistent`.
#[tokio::test(flavor = "multi_thread")]
async fn subscription_lists_never_show_a_name_twice() {
    let server = start(true).await;
    let mut lister = Client::login(server.addr).await;
    // Subscribed from here on: as a mailbox, or as a name kept by DELETE
    // until CREATE takes it back. Every answer must show it exactly once.
    lister.run("CREATE zz").await;
    lister.run("SUBSCRIBE zz").await;
    let addr = server.addr;
    let churn = tokio::spawn(async move {
        let mut client = Client::login(addr).await;
        for _ in 0..150 {
            client.run("CREATE zz").await;
            client.run("SUBSCRIBE zz").await;
            client.run("DELETE zz").await;
        }
    });
    let mut seen = 0;
    while !churn.is_finished() {
        for command in [
            "LSUB \"\" \"z*\"",
            "LIST (SUBSCRIBED) \"\" \"z*\"",
            "LIST (SUBSCRIBED RECURSIVEMATCH) \"\" \"z*\" RETURN (CHILDREN)",
        ] {
            let reply = lister.run(command).await;
            assert_eq!(reply.matches("\"zz\"").count(), 1, "{command}: {reply}");
            seen += 1;
        }
    }
    churn.await.unwrap();
    assert!(seen > 0);
}

/// Runs `first` and `second` in two sessions at the same moment, `rounds`
/// times, each round on fresh names given by `setup`, and hands each
/// outcome to `check` with a third session to look at the result.
async fn race(
    server: &Server,
    rounds: usize,
    setup: impl Fn(usize) -> Vec<String>,
    first: impl Fn(usize) -> String,
    second: impl Fn(usize) -> String,
    check: impl AsyncFn(usize, &str, &str, &mut Client),
) {
    let mut a = Client::login(server.addr).await;
    let mut b = Client::login(server.addr).await;
    let mut look = Client::login(server.addr).await;
    for round in 0..rounds {
        for command in setup(round) {
            let reply = look.run(&command).await;
            assert!(reply.contains(" OK "), "{command}: {reply}");
        }
        let (first, second) = (first(round), second(round));
        let (one, two) = tokio::join!(a.run(&first), b.run(&second));
        check(round, &one, &two, &mut look).await;
    }
}

fn subscribed_names(lsub: &str) -> Vec<String> {
    lsub.split("\r\n")
        .filter(|line| line.starts_with("* LSUB"))
        .filter_map(|line| line.rsplit_once(" \"/\" "))
        .map(|(_, name)| name.trim_matches('"').to_owned())
        .collect()
}

/// SUBSCRIBE and UNSUBSCRIBE go by name under the account's lock: racing
/// a RENAME, the end state is one that running them in some order gives.
#[tokio::test(flavor = "multi_thread")]
async fn subscription_changes_and_renames_serialize() {
    let server = start(true).await;
    race(
        &server,
        40,
        |r| vec![format!("CREATE uf{r}"), format!("SUBSCRIBE uf{r}")],
        |r| format!("UNSUBSCRIBE uf{r}"),
        |r| format!("RENAME uf{r} ug{r}"),
        async |r, unsub, rename, look| {
            assert!(unsub.contains(" OK "), "{unsub}");
            assert!(rename.contains(" OK "), "{rename}");
            let (f, g) = (format!("uf{r}"), format!("ug{r}"));
            let names: Vec<String> = subscribed_names(&look.run("LSUB \"\" \"u*\"").await)
                .into_iter()
                .filter(|name| *name == f || *name == g)
                .collect();
            // UNSUBSCRIBE first: neither; RENAME first: g only.
            assert!(
                names.is_empty() || names == [g.clone()],
                "round {r}: {names:?} (f={f})"
            );
        },
    )
    .await;
    race(
        &server,
        40,
        |r| vec![format!("CREATE sf{r}")],
        |r| format!("SUBSCRIBE sf{r}"),
        |r| format!("RENAME sf{r} sg{r}"),
        async |r, sub, rename, look| {
            assert!(rename.contains(" OK "), "{rename}");
            let (f, g) = (format!("sf{r}"), format!("sg{r}"));
            let mut names: Vec<String> = subscribed_names(&look.run("LSUB \"\" \"s*\"").await)
                .into_iter()
                .filter(|name| *name == f || *name == g)
                .collect();
            names.sort();
            if sub.contains(" OK ") {
                // SUBSCRIBE first: f stays subscribed and g gets it too.
                assert_eq!(names, [format!("sf{r}"), format!("sg{r}")], "round {r}");
            } else {
                // RENAME first: no f to subscribe.
                assert!(sub.contains(" NO [NONEXISTENT]"), "{sub}");
                assert!(names.is_empty(), "round {r}: {names:?}");
            }
        },
    )
    .await;
}

/// DELETE goes by name under the account's lock: racing a RENAME, it
/// deletes the mailbox under its old name or answers NO, and never
/// deletes the mailbox under its new name.
#[tokio::test(flavor = "multi_thread")]
async fn delete_never_deletes_a_renamed_mailbox() {
    let server = start(true).await;
    race(
        &server,
        40,
        |r| vec![format!("CREATE df{r}")],
        |r| format!("DELETE df{r}"),
        |r| format!("RENAME df{r} dg{r}"),
        async |r, delete, rename, look| {
            let listed = look.run("LIST \"\" \"d*\"").await;
            let (f, g) = (format!("\"df{r}\""), format!("\"dg{r}\""));
            assert!(!listed.contains(&f), "{listed}");
            if delete.contains(" OK ") {
                // DELETE first: nothing left, and RENAME found nothing.
                assert!(rename.contains(" NO [NONEXISTENT]"), "{rename}");
                assert!(!listed.contains(&g), "{listed}");
            } else {
                assert!(delete.contains(" NO [NONEXISTENT]"), "{delete}");
                assert!(rename.contains(" OK "), "{rename}");
                assert!(listed.contains(&g), "{listed}");
            }
        },
    )
    .await;
    // UNSUBSCRIBE racing DELETE answers, whichever runs first.
    race(
        &server,
        40,
        |r| vec![format!("CREATE xf{r}"), format!("SUBSCRIBE xf{r}")],
        |r| format!("UNSUBSCRIBE xf{r}"),
        |r| format!("DELETE xf{r}"),
        async |_, unsub, delete, _| {
            assert!(unsub.contains(" OK "), "{unsub}");
            assert!(delete.contains(" OK "), "{delete}");
        },
    )
    .await;
}

/// RENAME to the name a mailbox has is a rename to a name that exists
/// (RFC 9051 6.3.6).
#[tokio::test(flavor = "multi_thread")]
async fn rename_to_its_own_name_is_refused() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    client.run("CREATE same").await;
    let reply = client.run("RENAME same same").await;
    assert!(reply.contains(" NO [ALREADYEXISTS]"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn list_status_follows_each_selected_mailbox() {
    let server = start(true).await;
    deliver(&server, 2).await;
    let mut client = Client::login(server.addr).await;
    client.run("CREATE Work/Reports").await;
    client.run("SUBSCRIBE Work/Reports").await;

    let reply = client
        .run("LIST \"\" \"%\" RETURN (STATUS (MESSAGES UNSEEN))")
        .await;
    assert!(
        reply.contains(
            "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n* STATUS \"INBOX\" (MESSAGES 2 UNSEEN 2)\r\n"
        ),
        "{reply}"
    );
    assert!(
        reply.contains(
            "* LIST (\\HasChildren) \"/\" \"Work\"\r\n* STATUS \"Work\" (MESSAGES 0 UNSEEN 0)\r\n"
        ),
        "{reply}"
    );
    assert_eq!(reply.matches("* STATUS ").count(), 7, "{reply}");

    // RECENT comes with the rest, read at the same moment.
    let reply = client
        .run("LIST \"\" \"INBOX\" RETURN (STATUS (MESSAGES RECENT))")
        .await;
    assert!(
        reply.contains("* STATUS \"INBOX\" (MESSAGES 2 RECENT 2)\r\n"),
        "{reply}"
    );

    // Work is listed only for its subscribed child: no STATUS for it
    // (RFC 5819 section 3).
    let reply = client
        .run("LIST (SUBSCRIBED RECURSIVEMATCH) \"\" \"W%\" RETURN (STATUS (MESSAGES))")
        .await;
    assert_eq!(
        reply
            .split("\r\n")
            .filter(|line| line.starts_with('*'))
            .collect::<Vec<_>>(),
        ["* LIST (\\HasChildren) \"/\" \"Work\" (\"CHILDINFO\" (\"SUBSCRIBED\"))"],
        "{reply}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn lsub_lists_unsubscribed_parents_that_a_percent_stops_at() {
    let server = start(true).await;
    let mut client = Client::login(server.addr).await;
    // CREATE subscribes to nothing; that is the client's to ask for.
    client.run("CREATE news/comp/mail").await;
    let reply = client.run("LSUB \"\" \"news*\"").await;
    assert!(!reply.contains("news"), "{reply}");
    client.run("SUBSCRIBE news/comp/mail").await;

    // RFC 3501 6.3.9: `%` does not reach news/comp/mail, so its parent
    // stands in for it.
    let reply = client.run("LSUB \"\" \"news/%\"").await;
    assert!(
        reply.contains("* LSUB (\\Noselect) \"/\" \"news/comp\"\r\n"),
        "{reply}"
    );
    assert!(!reply.contains("news/comp/mail"), "{reply}");
    // The rule is for `%`: an exact name lists only what is subscribed.
    let reply = client.run("LSUB \"\" \"news/comp\"").await;
    assert!(!reply.contains("* LSUB"), "{reply}");
    // `*` reaches the mailbox itself, so nothing stands in.
    let reply = client.run("LSUB \"\" \"news/*\"").await;
    assert!(reply.contains("\"news/comp/mail\""), "{reply}");
    assert!(!reply.contains("\\Noselect"), "{reply}");
    // LIST is about mailboxes, not subscriptions.
    let reply = client.run("LIST \"\" \"news/%\"").await;
    assert!(
        reply.contains("(\\HasChildren) \"/\" \"news/comp\""),
        "{reply}"
    );

    client.run("UNSUBSCRIBE news/comp/mail").await;
    let reply = client.run("LSUB \"\" \"news/%\"").await;
    assert!(!reply.contains("news/comp"), "{reply}");
}

async fn start_rev2() -> Server {
    start_with(true, |config| config.imap4rev2 = true).await
}

impl Client {
    /// Logs in and enables IMAP4rev2.
    async fn login_rev2(addr: SocketAddr) -> Self {
        let mut client = Self::login(addr).await;
        let reply = client.run("ENABLE IMAP4rev2").await;
        assert!(reply.starts_with("* ENABLED IMAP4rev2\r\n"), "{reply}");
        client
    }
}

/// RFC 9051 4.3.1: a quoted string may carry UTF-8 whatever the mode, and
/// with the switch off too. An IMAP4rev1 client still gets names in
/// modified UTF-7.
#[tokio::test(flavor = "multi_thread")]
async fn imap4rev1_clients_may_send_utf8_names_and_get_modified_utf7() {
    for rev2_announced in [false, true] {
        let server = start_with(true, |config| config.imap4rev2 = rev2_announced).await;
        let mut client = Client::login(server.addr).await;
        let reply = client.run("CREATE \"Año/Mañana\"").await;
        assert!(reply.contains("OK CREATE"), "{reply}");
        let reply = client.run("SELECT \"Año\"").await;
        assert!(reply.contains(" OK [READ-WRITE] "), "{reply}");
        let reply = client.run("LIST \"\" \"Año*\"").await;
        assert_eq!(
            reply,
            "* LIST (\\HasChildren) \"/\" \"A&APE-o\"\r\n\
             * LIST (\\HasNoChildren) \"/\" \"A&APE-o/Ma&APE-ana\"\r\n\
             t4 OK LIST completed\r\n"
        );
        let reply = client.run("STATUS \"Año/Mañana\" (MESSAGES)").await;
        assert!(
            reply.starts_with("* STATUS \"A&APE-o/Ma&APE-ana\" (MESSAGES 0)\r\n"),
            "{reply}"
        );
    }
}

/// One mailbox, as each kind of client names it: modified UTF-7 for
/// IMAP4rev1 (`&` is `&-`), UTF-8 as it is for IMAP4rev2 (`&` is itself),
/// in every response that carries a name (LIST, LSUB, STATUS, LIST-STATUS
/// and SELECT's LIST).
#[tokio::test(flavor = "multi_thread")]
async fn one_mailbox_is_modified_utf7_to_imap4rev1_and_utf8_to_imap4rev2() {
    let server = start_rev2().await;
    let mut rev1 = Client::login(server.addr).await;
    let mut rev2 = Client::login_rev2(server.addr).await;

    // The same bytes name two mailboxes, one per mode.
    let reply = rev1.run("CREATE \"A&APE-o\"").await;
    assert!(reply.contains("OK CREATE"), "{reply}");
    let reply = rev2.run("CREATE \"A&APE-o\"").await;
    assert!(reply.contains("OK CREATE"), "{reply}");
    let mut names = mailbox_names(&server).await;
    names.retain(|name| name.ends_with('o'));
    assert_eq!(names, ["A&APE-o", "Año"]);
    let reply = rev2.run("SUBSCRIBE \"Año\"").await;
    assert!(reply.contains("OK SUBSCRIBE"), "{reply}");

    // In the order they were made: "Año", then "A&APE-o".
    let reply = rev1.run("LIST \"\" *o").await;
    assert_eq!(
        reply,
        "* LIST (\\HasNoChildren) \"/\" \"A&APE-o\"\r\n\
         * LIST (\\HasNoChildren) \"/\" \"A&-APE-o\"\r\n\
         t3 OK LIST completed\r\n"
    );
    let reply = rev2.run("LIST \"\" *o").await;
    assert_eq!(
        reply,
        "* LIST (\\HasNoChildren) \"/\" \"Año\"\r\n\
         * LIST (\\HasNoChildren) \"/\" \"A&APE-o\"\r\n\
         t5 OK LIST completed\r\n"
    );
    let reply = rev1.run("LSUB \"\" *o").await;
    assert!(
        reply.starts_with("* LSUB (\\HasNoChildren) \"/\" \"A&APE-o\"\r\n"),
        "{reply}"
    );
    let reply = rev2.run("LSUB \"\" *o").await;
    assert!(
        reply.starts_with("* LSUB (\\HasNoChildren) \"/\" \"Año\"\r\n"),
        "{reply}"
    );

    let reply = rev1.run("STATUS \"A&APE-o\" (MESSAGES)").await;
    assert!(
        reply.starts_with("* STATUS \"A&APE-o\" (MESSAGES 0)\r\n"),
        "{reply}"
    );
    let reply = rev2.run("STATUS \"Año\" (MESSAGES)").await;
    assert!(
        reply.starts_with("* STATUS \"Año\" (MESSAGES 0)\r\n"),
        "{reply}"
    );
    let reply = rev2.run("STATUS \"A&APE-o\" (MESSAGES)").await;
    assert!(
        reply.starts_with("* STATUS \"A&APE-o\" (MESSAGES 0)\r\n"),
        "{reply}"
    );

    let reply = rev1
        .run("LIST (SUBSCRIBED) \"\" *o RETURN (STATUS (MESSAGES))")
        .await;
    assert_eq!(
        reply,
        "* LIST (\\HasNoChildren \\Subscribed) \"/\" \"A&APE-o\"\r\n\
         * STATUS \"A&APE-o\" (MESSAGES 0)\r\n\
         t6 OK LIST completed\r\n"
    );
    let reply = rev2
        .run("LIST (SUBSCRIBED) \"\" (*o) RETURN (STATUS (MESSAGES))")
        .await;
    assert_eq!(
        reply,
        "* LIST (\\HasNoChildren \\Subscribed) \"/\" \"Año\"\r\n\
         * STATUS \"Año\" (MESSAGES 0)\r\n\
         t9 OK LIST completed\r\n"
    );

    let reply = rev2.run("SELECT \"Año\"").await;
    assert!(
        reply.contains("* LIST (\\HasNoChildren \\Subscribed) \"/\" \"Año\"\r\n"),
        "{reply}"
    );
    let reply = rev2.run("EXAMINE \"A&APE-o\"").await;
    assert!(
        reply.contains("* LIST (\\HasNoChildren) \"/\" \"A&APE-o\"\r\n"),
        "{reply}"
    );
}

/// LSUB in both modes: a subscribed mailbox, a subscription whose mailbox
/// is gone, and, for `%`, the unsubscribed parent that stands in for them,
/// each named as the client's mode names it.
#[tokio::test(flavor = "multi_thread")]
async fn lsub_names_follow_the_session_mode() {
    let server = start_rev2().await;
    let mut rev1 = Client::login(server.addr).await;
    let mut rev2 = Client::login_rev2(server.addr).await;
    for command in [
        "CREATE \"Año/Mañana\"",
        "CREATE \"Año/x\"",
        "SUBSCRIBE \"Año/Mañana\"",
        "SUBSCRIBE \"Año/x\"",
        "DELETE \"Año/x\"",
    ] {
        let reply = rev2.run(command).await;
        assert!(reply.contains(" OK "), "{command}: {reply}");
    }
    let lsub_lines = |reply: &str| -> Vec<String> {
        reply
            .split("\r\n")
            .filter(|line| {
                line.starts_with("* LSUB ") && (line.contains("A&") || line.contains("Añ"))
            })
            .map(str::to_owned)
            .collect()
    };
    for (client, utf8) in [(&mut rev1, false), (&mut rev2, true)] {
        let name = |name: &str| {
            let mut out = Vec::new();
            encode::mailbox(&mut out, name, utf8);
            String::from_utf8(out).unwrap()
        };
        let pattern = name("Año*");
        let reply = client.run(&format!("LSUB \"\" {pattern}")).await;
        assert_eq!(
            lsub_lines(&reply),
            [
                format!("* LSUB (\\HasNoChildren) \"/\" {}", name("Año/Mañana")),
                format!("* LSUB () \"/\" {}", name("Año/x")),
            ],
            "utf8 {utf8}: {reply}"
        );
        let reply = client.run("LSUB \"\" %").await;
        assert_eq!(
            lsub_lines(&reply),
            [format!("* LSUB (\\Noselect) \"/\" {}", name("Año"))],
            "utf8 {utf8}: {reply}"
        );
    }
}

/// The session reads names in the new mode from the command after `ENABLE
/// IMAP4rev2`, also when the client sent it before the ENABLE's answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_pipelined_after_enable_reads_utf8_names() {
    let server = start_rev2().await;
    let mut client = Client::login(server.addr).await;
    client
        .io
        .get_mut()
        .write_all(
            b"a CREATE A&APE-o\r\nb ENABLE IMAP4rev2\r\nc CREATE A&APE-o\r\nd LIST \"\" *o\r\n",
        )
        .await
        .unwrap();
    let reply = client.expect("d OK", Duration::from_secs(5)).await;
    assert!(
        reply.ends_with(
            "* LIST (\\HasNoChildren) \"/\" \"Año\"\r\n\
             * LIST (\\HasNoChildren) \"/\" \"A&APE-o\"\r\n\
             d OK LIST completed\r\n"
        ),
        "{reply}"
    );
}

/// Random Net-Unicode names created by an IMAP4rev2 client: it lists and
/// selects each by its UTF-8, and an IMAP4rev1 client by its modified
/// UTF-7.
#[tokio::test(flavor = "multi_thread")]
async fn random_names_round_trip_between_both_modes() {
    let server = start_rev2().await;
    let mut rev1 = Client::login(server.addr).await;
    let mut rev2 = Client::login_rev2(server.addr).await;
    // ASCII that modified UTF-7 escapes or that needs quoting, Latin with
    // its precomposed letters, CJK, Hangul, an emoji outside the BMP and a
    // private-use character.
    let pool: Vec<char> = "aZ &-+,~%\\\"\u{e9}\u{f1}\u{c5}\u{3a9}\u{65e5}\u{d55c}\u{1f600}\u{e000}"
        .chars()
        .collect();
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut below = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    // Quoted as each mode writes it.
    let wire = |name: &str, utf8: bool| {
        let mut out = Vec::new();
        encode::mailbox(&mut out, name, utf8);
        String::from_utf8(out).unwrap()
    };
    for round in 0..40 {
        let tail: String = (0..1 + below(6)).map(|_| pool[below(pool.len())]).collect();
        // `%` is a wildcard; the round number keeps names apart.
        let name = format!("r{round}{tail}");
        let (wire2, wire1) = (wire(&name, true), wire(&name, false));
        let reply = rev2.run(&format!("CREATE {wire2}")).await;
        assert!(reply.contains("OK CREATE"), "{name:?}: {reply}");
        assert!(
            mailbox_names(&server).await.contains(&name),
            "{name:?} stored as sent"
        );
        for (client, wire) in [(&mut rev2, &wire2), (&mut rev1, &wire1)] {
            let listed = client.run(&format!("LIST \"\" {wire}")).await;
            let line = format!("* LIST (\\HasNoChildren) \"/\" {wire}\r\n");
            assert!(listed.starts_with(&line), "{name:?}: {listed}");
            let reply = client.run(&format!("STATUS {wire} (MESSAGES)")).await;
            assert!(
                reply.starts_with(&format!("* STATUS {wire} (MESSAGES 0)\r\n")),
                "{name:?}: {reply}"
            );
        }
        let reply = rev2.run(&format!("SELECT {wire2}")).await;
        assert!(
            reply.contains(&format!("* LIST (\\HasNoChildren) \"/\" {wire2}\r\n")),
            "{name:?}: {reply}"
        );
        assert!(reply.contains(" OK [READ-WRITE] "), "{name:?}: {reply}");
        let reply = rev1.run(&format!("SELECT {wire1}")).await;
        assert!(reply.contains(" OK [READ-WRITE] "), "{name:?}: {reply}");
    }
}

/// The SELECT of an IMAP4rev1 client, whole: unchanged by IMAP4rev2,
/// whether the server announces it or not.
#[tokio::test(flavor = "multi_thread")]
async fn imap4rev1_select_keeps_recent_and_unseen() {
    for rev2_announced in [false, true] {
        let server = start_with(true, |config| config.imap4rev2 = rev2_announced).await;
        let mut client = Client::login(server.addr).await;
        // The first message seen and the second not: `[UNSEEN 2]`.
        let reply = client
            .run_literal("APPEND INBOX (\\Seen)", "Subject: x\r\n\r\ny")
            .await;
        assert!(reply.contains("OK [APPENDUID"), "{reply}");
        deliver(&server, 1).await;
        let validity = uidvalidity(&server, "INBOX").await;
        let reply = client.run("SELECT INBOX").await;
        let highest = number_after(&reply, "[HIGHESTMODSEQ ");
        assert_eq!(
            reply,
            format!(
                "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n\
                 * OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)] stored\r\n\
                 * 2 EXISTS\r\n\
                 * 2 RECENT\r\n\
                 * OK [UNSEEN 2] first unseen\r\n\
                 * OK [UIDVALIDITY {validity}] stable\r\n\
                 * OK [UIDNEXT 3] next\r\n\
                 * OK [HIGHESTMODSEQ {highest}] highest\r\n\
                 t3 OK [READ-WRITE] SELECT completed\r\n"
            )
        );
        let reply = client.run("FETCH 1:2 FLAGS").await;
        assert_eq!(
            reply,
            "* 1 FETCH (FLAGS (\\Seen \\Recent))\r\n\
             * 2 FETCH (FLAGS (\\Recent))\r\n\
             t4 OK FETCH completed\r\n"
        );
        deliver(&server, 1).await;
        let reply = client.run("NOOP").await;
        assert_eq!(
            reply,
            "* 3 EXISTS\r\n* 3 RECENT\r\nt5 OK done completed\r\n"
        );
    }
}

/// RFC 9051 6.3.2 and Appendix E (10 to 12): an IMAP4rev2 SELECT or
/// EXAMINE sends the mailbox's LIST, and no RECENT or `[UNSEEN]`; nor does
/// anything later carry RECENT or `\Recent`.
#[tokio::test(flavor = "multi_thread")]
async fn imap4rev2_select_lists_the_mailbox_without_recent_or_unseen() {
    let server = start_rev2().await;
    deliver(&server, 2).await;
    let mut client = Client::login_rev2(server.addr).await;
    client.run("CREATE INBOX/sub").await;
    let validity = uidvalidity(&server, "INBOX").await;
    let reply = client.run("SELECT INBOX").await;
    let highest = number_after(&reply, "[HIGHESTMODSEQ ");
    assert_eq!(
        reply,
        format!(
            "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n\
             * OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)] stored\r\n\
             * 2 EXISTS\r\n\
             * LIST (\\HasChildren \\Subscribed) \"/\" \"INBOX\"\r\n\
             * OK [UIDVALIDITY {validity}] stable\r\n\
             * OK [UIDNEXT 3] next\r\n\
             * OK [HIGHESTMODSEQ {highest}] highest\r\n\
             t4 OK [READ-WRITE] SELECT completed\r\n"
        )
    );
    let reply = client.run("FETCH 1:2 FLAGS").await;
    assert_eq!(
        reply,
        "* 1 FETCH (FLAGS ())\r\n* 2 FETCH (FLAGS ())\r\nt5 OK FETCH completed\r\n"
    );
    deliver(&server, 1).await;
    let reply = client.run("NOOP").await;
    assert_eq!(reply, "* 3 EXISTS\r\nt6 OK done completed\r\n");
    // IMAP4rev2 answers SEARCH with ESEARCH (RFC 9051 6.4.4).
    let reply = client.run("SEARCH RECENT").await;
    assert_eq!(
        reply,
        "* ESEARCH (TAG \"t7\")\r\nt7 OK SEARCH completed\r\n"
    );
    // A mailbox with a parent: its full name.
    let reply = client.run("EXAMINE INBOX/sub").await;
    assert!(
        reply.contains("* LIST (\\HasNoChildren) \"/\" \"INBOX/sub\"\r\n"),
        "{reply}"
    );

    // EXAMINE of a special-use mailbox; the old one is closed first.
    let validity = uidvalidity(&server, "Sent").await;
    let reply = client.run("EXAMINE Sent").await;
    let highest = number_after(&reply, "[HIGHESTMODSEQ ");
    let subscribed = if server
        .mail
        .mailbox(server.account.id, "Sent")
        .await
        .unwrap()
        .unwrap()
        .subscribed
    {
        " \\Subscribed"
    } else {
        ""
    };
    assert_eq!(
        reply,
        format!(
            "* OK [CLOSED] previous mailbox closed\r\n\
             * FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n\
             * OK [PERMANENTFLAGS ()] read-only\r\n\
             * 0 EXISTS\r\n\
             * LIST (\\HasNoChildren \\Sent{subscribed}) \"/\" \"Sent\"\r\n\
             * OK [UIDVALIDITY {validity}] stable\r\n\
             * OK [UIDNEXT 1] next\r\n\
             * OK [HIGHESTMODSEQ {highest}] highest\r\n\
             t9 OK [READ-ONLY] SELECT completed\r\n"
        )
    );
}

/// IMAP4rev2 sessions claim no `\Recent` (RFC 9051 Appendix E 12): mail
/// they see first stays recent for the next IMAP4rev1 session, and a
/// session that enables IMAP4rev2 while it has a mailbox selected stops
/// showing what it had as recent.
#[tokio::test(flavor = "multi_thread")]
async fn imap4rev2_sessions_leave_recent_to_imap4rev1_sessions() {
    let server = start_rev2().await;
    deliver(&server, 2).await;
    let mut rev2 = Client::login_rev2(server.addr).await;
    let reply = rev2.run("SELECT INBOX").await;
    assert!(!reply.contains("RECENT"), "{reply}");

    let mut first = Client::login(server.addr).await;
    let reply = first.run("SELECT INBOX").await;
    assert!(reply.contains("* 2 EXISTS\r\n* 2 RECENT\r\n"), "{reply}");

    deliver(&server, 1).await;
    assert_eq!(
        rev2.run("NOOP").await,
        "* 3 EXISTS\r\nt4 OK done completed\r\n"
    );
    assert_eq!(
        first.run("NOOP").await,
        "* 3 EXISTS\r\n* 3 RECENT\r\nt3 OK done completed\r\n"
    );

    deliver(&server, 1).await;
    let mut second = Client::login(server.addr).await;
    let reply = second.run("SELECT INBOX").await;
    assert!(reply.contains("* 4 EXISTS\r\n* 1 RECENT\r\n"), "{reply}");
    assert_eq!(
        first.run("NOOP").await,
        "* 4 EXISTS\r\n* 3 RECENT\r\nt4 OK done completed\r\n"
    );

    // `first` turns IMAP4rev2 on: its three recent messages are no longer
    // shown as such, and it claims nothing more.
    let reply = first.run("ENABLE IMAP4rev2").await;
    assert!(reply.starts_with("* ENABLED IMAP4rev2\r\n"), "{reply}");
    let reply = first.run("FETCH 1:4 FLAGS").await;
    assert!(!reply.contains("Recent"), "{reply}");
    assert_eq!(
        first.run("SEARCH RECENT").await,
        "* ESEARCH (TAG \"t7\")\r\nt7 OK SEARCH completed\r\n"
    );
    deliver(&server, 1).await;
    assert_eq!(
        first.run("NOOP").await,
        "* 5 EXISTS\r\nt8 OK done completed\r\n"
    );
    assert_eq!(
        second.run("NOOP").await,
        "* 5 EXISTS\r\n* 2 RECENT\r\nt3 OK done completed\r\n"
    );
    let reply = rev2.run("STATUS INBOX (RECENT)").await;
    assert!(reply.contains("(RECENT 0)"), "{reply}");
}

/// A seeded random mix of IMAP4rev1 and IMAP4rev2 sessions selecting,
/// examining, polling and enabling IMAP4rev2, while mail arrives. A model
/// of the mailbox's recent mark says what each session must be shown: an
/// IMAP4rev1 session that reads the mailbox read-write claims what is past
/// the mark, one that examines it only looks, and an IMAP4rev2 session
/// neither claims nor shows anything. Each session's RECENT counts,
/// `\Recent` flags and `[UNSEEN]` codes, and STATUS RECENT from a session
/// with nothing selected, must match the model at every step.
#[tokio::test(flavor = "multi_thread")]
async fn random_imap4rev1_and_imap4rev2_sessions_agree_on_recent() {
    struct Session {
        client: Client,
        rev2: bool,
        /// `Some(read_only)` once a mailbox is selected.
        selected: Option<bool>,
        /// Messages in the session's view: UIDs 1 to `view`.
        view: u32,
        recent: BTreeSet<u32>,
    }
    /// What a session that reads the mailbox again, with `count`
    /// messages, must say: the model updated, and the untagged lines.
    fn catch_up(s: &mut Session, count: u32, mark: &mut u32) -> String {
        let mut expected = String::new();
        if count > s.view {
            if !s.rev2 {
                s.recent.extend((*mark).max(s.view + 1)..=count);
                if s.selected == Some(false) {
                    *mark = count + 1;
                }
            }
            s.view = count;
            expected.push_str(&format!("* {count} EXISTS\r\n"));
            if !s.rev2 {
                expected.push_str(&format!("* {} RECENT\r\n", s.recent.len()));
            }
        }
        expected
    }
    let untagged = |reply: &str| reply[..reply.rfind("\r\nt").map_or(0, |at| at + 2)].to_owned();
    // Steps where an IMAP4rev2 session read mail that no session had
    // claimed, and where an IMAP4rev1 session claimed some.
    let (mut rev2_read_unclaimed, mut rev1_claimed, mut enabled) = (0, 0, 0);
    for seed in [1u64, 2, 3] {
        let server = start_rev2().await;
        let mut sessions = Vec::new();
        for rev2 in [false, false, true, true] {
            let client = if rev2 {
                Client::login_rev2(server.addr).await
            } else {
                Client::login(server.addr).await
            };
            sessions.push(Session {
                client,
                rev2,
                selected: None,
                view: 0,
                recent: BTreeSet::new(),
            });
        }
        let mut observer = Client::login(server.addr).await;
        // Messages delivered (UIDs 1 to `count`; none is expunged) and the
        // lowest UID no IMAP4rev1 session has claimed.
        let (mut count, mut mark) = (0u32, 1u32);
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut below = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        for step in 0..60 {
            let at = format!("seed {seed} step {step}");
            let i = below(sessions.len() as u64) as usize;
            let s = &mut sessions[i];
            let claimable = mark <= count;
            match below(7) {
                0 | 1 => {
                    deliver(&server, 1).await;
                    count += 1;
                }
                2 | 3 => {
                    let read_only = below(3) == 0;
                    let command = if read_only { "EXAMINE" } else { "SELECT" };
                    let reply = s.client.run(&format!("{command} INBOX")).await;
                    s.selected = Some(read_only);
                    s.view = count;
                    s.recent = if s.rev2 {
                        BTreeSet::new()
                    } else {
                        (mark..=count).collect()
                    };
                    if s.rev2 && claimable {
                        rev2_read_unclaimed += 1;
                    }
                    if !s.rev2 && !read_only && claimable {
                        mark = count + 1;
                        rev1_claimed += 1;
                    }
                    assert!(
                        reply.contains(&format!("* {count} EXISTS\r\n")),
                        "{at}: {reply}"
                    );
                    if s.rev2 {
                        assert!(!reply.contains("RECENT"), "{at}: {reply}");
                        assert!(!reply.contains("UNSEEN"), "{at}: {reply}");
                        assert!(
                            reply.contains(
                                "* LIST (\\HasNoChildren \\Subscribed) \"/\" \"INBOX\"\r\n"
                            ),
                            "{at}: {reply}"
                        );
                    } else {
                        let recent = format!("* {} RECENT\r\n", s.recent.len());
                        assert!(reply.contains(&recent), "{at}: {reply}");
                        // Nothing is ever marked seen.
                        assert_eq!(reply.contains("[UNSEEN 1]"), count > 0, "{at}: {reply}");
                        assert!(!reply.contains("* LIST"), "{at}: {reply}");
                    }
                }
                4 if s.selected.is_some() => {
                    if s.rev2 && claimable && count > s.view {
                        rev2_read_unclaimed += 1;
                    }
                    if !s.rev2 && s.selected == Some(false) && claimable && count > s.view {
                        rev1_claimed += 1;
                    }
                    let reply = s.client.run("NOOP").await;
                    let expected = catch_up(s, count, &mut mark);
                    assert_eq!(untagged(&reply), expected, "{at}: {reply}");
                }
                5 if !s.rev2 => {
                    let reply = s.client.run("ENABLE IMAP4rev2").await;
                    assert!(
                        reply.starts_with("* ENABLED IMAP4rev2\r\n"),
                        "{at}: {reply}"
                    );
                    s.rev2 = true;
                    s.recent.clear();
                    enabled += 1;
                }
                _ => {
                    let reply = observer.run("STATUS INBOX (RECENT)").await;
                    let recent = (count + 1).saturating_sub(mark);
                    assert!(
                        reply.contains(&format!("(RECENT {recent})")),
                        "{at}: {reply}"
                    );
                }
            }
            // What every session with messages in view shows as `\Recent`.
            // FETCH ends by reading the mailbox again, as NOOP does.
            for (j, s) in sessions.iter_mut().enumerate() {
                if s.view == 0 {
                    continue;
                }
                let view = s.view;
                let reply = s.client.run(&format!("FETCH 1:{view} FLAGS")).await;
                let mut expected = String::new();
                for seq in 1..=view {
                    let flags = if s.recent.contains(&seq) {
                        "\\Recent"
                    } else {
                        ""
                    };
                    expected.push_str(&format!("* {seq} FETCH (FLAGS ({flags}))\r\n"));
                }
                expected.push_str(&catch_up(s, count, &mut mark));
                assert_eq!(untagged(&reply), expected, "{at}, session {j}: {reply}");
            }
        }
    }
    assert!(
        rev2_read_unclaimed >= 3 && rev1_claimed >= 3 && enabled >= 1,
        "{rev2_read_unclaimed} {rev1_claimed} {enabled}"
    );
}

impl Client {
    /// Like `run`, with the tag given, for transcripts that quote theirs.
    async fn run_as(&mut self, tag: &str, command: &str) -> String {
        self.send_line(&format!("{tag} {command}")).await;
        let mut all = String::new();
        loop {
            let mut line = String::new();
            let n = self.io.read_line(&mut line).await.unwrap();
            assert!(n > 0, "connection closed; so far: {all}");
            all.push_str(&line);
            if line.starts_with(&format!("{tag} ")) {
                return all;
            }
        }
    }
}

/// A message from `from` whose body holds `body`.
async fn deliver_from(server: &Server, from: &str, body: &str) {
    let message = format!("From: {from}\r\nTo: ana@example.org\r\nSubject: s\r\n\r\n{body}\r\n");
    server
        .mail
        .deliver(&server.account, Arc::new(message.into_bytes()))
        .await
        .unwrap();
}

/// The numbers of a sequence set such as `2,10:11`, in its order.
fn expand(set: &str) -> Vec<u32> {
    let mut numbers = Vec::new();
    for part in set.split(',') {
        let (a, b) = part.split_once(':').unwrap_or((part, part));
        let (a, b): (u32, u32) = (a.parse().unwrap(), b.parse().unwrap());
        assert!(a < b || part == a.to_string(), "not ascending: {set}");
        numbers.extend(a..=b);
    }
    numbers
}

/// The untagged lines of a reply.
fn untagged(reply: &str) -> Vec<&str> {
    reply
        .lines()
        .filter(|line| line.starts_with("* "))
        .collect()
}

/// The ESEARCH examples of RFC 9051 6.4.4 and RFC 4731 3.1, on a mailbox
/// laid out to give their answers: messages 2, 10 and 11 flagged (and 5,
/// from Smith), 4 the first unseen, three deleted, one with "отпуск". UIDs
/// start at 7, so the UID example is the RFC's but for its MAX.
#[tokio::test(flavor = "multi_thread")]
async fn esearch_answers_the_rfc_examples() {
    let server = start_rev2().await;
    for _ in 0..6 {
        deliver_from(&server, "eva@example.net", "x").await;
    }
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    client.run("STORE 1:* +FLAGS.SILENT (\\Deleted)").await;
    client.run("EXPUNGE").await;
    for i in 1..=11 {
        let from = if i == 5 {
            "Smith <smith@example.net>"
        } else {
            "eva@example.net"
        };
        let body = if i == 9 { "pedir отпуск" } else { "nada" };
        deliver_from(&server, from, body).await;
    }
    let reply = client.run("NOOP").await;
    assert!(reply.contains("* 11 EXISTS"), "{reply}");
    for command in [
        "STORE 2,5,10:11 +FLAGS.SILENT (\\Flagged)",
        "STORE 1:3,5 +FLAGS.SILENT (\\Seen)",
        "STORE 3,6,8 +FLAGS.SILENT (\\Deleted)",
    ] {
        assert!(client.run(command).await.contains(" OK "), "{command}");
    }

    let transcript = [
        (
            "A282",
            "SEARCH RETURN (MIN COUNT) FLAGGED SINCE 1-Feb-1994 NOT FROM \"Smith\"",
            "* ESEARCH (TAG \"A282\") MIN 2 COUNT 3",
        ),
        (
            "A283",
            "SEARCH RETURN () FLAGGED SINCE 1-Feb-1994 NOT FROM \"Smith\"",
            "* ESEARCH (TAG \"A283\") ALL 2,10:11",
        ),
        (
            "A284",
            "SEARCH RETURN (MIN) UNSEEN",
            "* ESEARCH (TAG \"A284\") MIN 4",
        ),
        (
            "A285",
            "UID SEARCH RETURN (MIN MAX) 1:5000",
            "* ESEARCH (TAG \"A285\") UID MIN 7 MAX 17",
        ),
        (
            "A286",
            "SEARCH RETURN (COUNT) DELETED",
            "* ESEARCH (TAG \"A286\") COUNT 3",
        ),
        // Result options in any case and order, ALL among them.
        (
            "A287",
            "search return (count all max min) flagged",
            "* ESEARCH (TAG \"A287\") MIN 2 MAX 11 ALL 2,5,10:11 COUNT 4",
        ),
    ];
    // An IMAP4rev1 client that asks for result options gets ESEARCH too.
    for (tag, command, answer) in transcript {
        let reply = client.run_as(tag, command).await;
        assert_eq!(
            reply,
            format!("{answer}\r\n{tag} OK SEARCH completed\r\n"),
            "{command}"
        );
    }
    // Without them, IMAP4rev1's SEARCH, as before.
    let reply = client
        .run_as("A284", "SEARCH TEXT \"string not in mailbox\"")
        .await;
    assert_eq!(reply, "* SEARCH\r\nA284 OK SEARCH completed\r\n");

    // IMAP4rev2's examples: a SEARCH without result options is ALL.
    let mut rev2 = Client::login_rev2(server.addr).await;
    rev2.run("SELECT INBOX").await;
    for (tag, command, answer) in transcript {
        let reply = rev2.run_as(tag, command).await;
        assert_eq!(
            reply,
            format!("{answer}\r\n{tag} OK SEARCH completed\r\n"),
            "{command}"
        );
    }
    let reply = rev2
        .run_as("A284", "SEARCH TEXT \"string not in mailbox\"")
        .await;
    assert_eq!(
        reply,
        "* ESEARCH (TAG \"A284\")\r\nA284 OK SEARCH completed\r\n"
    );
    rev2.send_line("A285 SEARCH CHARSET UTF-8 TEXT {12}").await;
    rev2.expect("+ ", Duration::from_secs(5)).await;
    rev2.send_line("отпуск").await;
    let reply = rev2.expect("A285 ", Duration::from_secs(5)).await;
    assert_eq!(
        reply,
        "* ESEARCH (TAG \"A285\") ALL 9\r\nA285 OK SEARCH completed\r\n"
    );

    // A SEARCH that fails sends no ESEARCH, in either mode.
    for session in [&mut client, &mut rev2] {
        let reply = session
            .run_as("f1", "SEARCH RETURN (COUNT) CHARSET KOI8-R ALL")
            .await;
        assert_eq!(
            reply,
            "f1 NO [BADCHARSET (US-ASCII UTF-8)] charset not supported\r\n"
        );
        let reply = session.run_as("f2", "SEARCH CHARSET KOI8-R ALL").await;
        assert!(reply.starts_with("f2 NO [BADCHARSET "), "{reply}");
    }

    // ALL joins only numbers that were all found: after the EXPUNGE, UIDs
    // 9, 12 and 14 are gone, and the sequence numbers close up.
    let reply = client.run("EXPUNGE").await;
    assert!(reply.contains(" OK "), "{reply}");
    rev2.run("NOOP").await;
    let reply = rev2.run_as("u1", "UID SEARCH ALL").await;
    assert_eq!(
        untagged(&reply),
        ["* ESEARCH (TAG \"u1\") UID ALL 7:8,10:11,13,15:17"]
    );
    let reply = rev2.run_as("u2", "SEARCH ALL").await;
    assert_eq!(untagged(&reply), ["* ESEARCH (TAG \"u2\") ALL 1:8"]);
    // Nothing found: no MIN, MAX or ALL, but COUNT if asked, and the UID
    // indicator still.
    for (command, answer) in [
        ("SEARCH RETURN (MIN MAX ALL) 100", "* ESEARCH (TAG \"n\")"),
        (
            "SEARCH RETURN (COUNT MIN) 100",
            "* ESEARCH (TAG \"n\") COUNT 0",
        ),
        (
            "UID SEARCH RETURN (MAX) UID 100",
            "* ESEARCH (TAG \"n\") UID",
        ),
        (
            "UID SEARCH RETURN (COUNT) DELETED",
            "* ESEARCH (TAG \"n\") UID COUNT 0",
        ),
    ] {
        let reply = client.run_as("n", command).await;
        assert_eq!(untagged(&reply), [answer], "{command}");
        let reply = rev2.run_as("n", command).await;
        assert_eq!(untagged(&reply), [answer], "{command}");
    }
}

/// MODSEQ in ESEARCH (RFC 4731 3.2, RFC 7162 3.1.10): the MIN or MAX
/// message's mod-sequence when only that was asked for, the higher of the
/// two for both, the highest of all found with ALL or COUNT, and none when
/// nothing was found. IMAP4rev1's SEARCH keeps `(MODSEQ n)`.
#[tokio::test(flavor = "multi_thread")]
async fn esearch_reports_the_mod_sequence_the_result_options_ask_for() {
    let server = start_rev2().await;
    deliver_n(&server, 4).await;
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX (CONDSTORE)").await;
    // \Draft on 2, then 4, then 3: their mod-sequences rise in that order.
    let mut modseqs = std::collections::BTreeMap::new();
    for seq in [2, 4, 3] {
        let reply = client.run(&format!("STORE {seq} +FLAGS (\\Draft)")).await;
        modseqs.insert(seq, number_after(&reply, "MODSEQ ("));
    }
    let (m2, m3, m4) = (modseqs[&2], modseqs[&3], modseqs[&4]);
    assert!(m2 < m4 && m4 < m3, "{modseqs:?}");
    let query = format!("MODSEQ \"/flags/\\\\draft\" all {m2}");
    for (ret, answer) in [
        ("(MIN)", format!("MIN 2 MODSEQ {m2}")),
        ("(MAX)", format!("MAX 4 MODSEQ {m4}")),
        ("(MIN MAX)", format!("MIN 2 MAX 4 MODSEQ {m4}")),
        ("(MIN COUNT)", format!("MIN 2 COUNT 3 MODSEQ {m3}")),
        ("(ALL)", format!("ALL 2:4 MODSEQ {m3}")),
        ("()", format!("ALL 2:4 MODSEQ {m3}")),
        ("(MAX COUNT)", format!("MAX 4 COUNT 3 MODSEQ {m3}")),
    ] {
        let reply = client
            .run_as("a1", &format!("SEARCH RETURN {ret} {query}"))
            .await;
        assert_eq!(
            untagged(&reply),
            [format!("* ESEARCH (TAG \"a1\") {answer}")],
            "{ret}"
        );
    }
    let reply = client
        .run_as("a2", &format!("UID SEARCH RETURN (MAX) {query}"))
        .await;
    assert_eq!(
        untagged(&reply),
        [format!("* ESEARCH (TAG \"a2\") UID MAX 4 MODSEQ {m4}")]
    );
    // Nothing found: no MODSEQ.
    let none = format!("MODSEQ {}", m3 + 1);
    let reply = client
        .run_as("a3", &format!("SEARCH RETURN (COUNT) {none}"))
        .await;
    assert_eq!(untagged(&reply), ["* ESEARCH (TAG \"a3\") COUNT 0"]);
    let reply = client
        .run_as("a4", &format!("SEARCH RETURN () {none}"))
        .await;
    assert_eq!(untagged(&reply), ["* ESEARCH (TAG \"a4\")"]);

    // IMAP4rev1 without result options: RFC 7162 3.1.5's SEARCH.
    let reply = client.run(&format!("SEARCH {query}")).await;
    assert_eq!(untagged(&reply), [format!("* SEARCH 2 3 4 (MODSEQ {m3})")]);
    let reply = client.run(&format!("SEARCH {none}")).await;
    assert_eq!(untagged(&reply), ["* SEARCH"]);
    // IMAP4rev2 without them: ALL, with MODSEQ.
    let mut rev2 = Client::login_rev2(server.addr).await;
    rev2.run("SELECT INBOX (CONDSTORE)").await;
    let reply = rev2.run_as("a5", &format!("SEARCH {query}")).await;
    assert_eq!(
        untagged(&reply),
        [format!("* ESEARCH (TAG \"a5\") ALL 2:4 MODSEQ {m3}")]
    );
    let reply = rev2.run_as("a6", &format!("UID SEARCH {none}")).await;
    assert_eq!(untagged(&reply), ["* ESEARCH (TAG \"a6\") UID"]);
}

/// IMAP4rev1 sessions keep RFC 3501's SEARCH response, with the switch on
/// or off, before ENABLE IMAP4rev2; ESEARCH is announced either way.
#[tokio::test(flavor = "multi_thread")]
async fn imap4rev1_search_without_result_options_is_unchanged() {
    for rev2_allowed in [false, true] {
        let server = start_with(true, |config| config.imap4rev2 = rev2_allowed).await;
        deliver_n(&server, 3).await;
        let mut client = Client::login(server.addr).await;
        let reply = client.run("CAPABILITY").await;
        assert!(reply.contains(" ESEARCH "), "{reply}");
        client.run("SELECT INBOX").await;
        client.run("STORE 2 +FLAGS.SILENT (\\Seen)").await;
        for (command, answer) in [
            ("SEARCH ALL", "* SEARCH 1 2 3"),
            ("UID SEARCH UNSEEN", "* SEARCH 1 3"),
            ("SEARCH 5", "* SEARCH"),
            ("SEARCH CHARSET UTF-8 SUBJECT hola", "* SEARCH 1 2 3"),
        ] {
            let reply = client.run(command).await;
            assert_eq!(untagged(&reply), [answer], "{command}");
        }
        let reply = client.run_as("e", "ENABLE IMAP4rev2").await;
        let enabled = if rev2_allowed {
            "* ENABLED IMAP4rev2"
        } else {
            "* ENABLED"
        };
        assert_eq!(untagged(&reply), [enabled]);
        let reply = client.run_as("s", "SEARCH ALL").await;
        let answer = if rev2_allowed {
            "* ESEARCH (TAG \"s\") ALL 1:3"
        } else {
            "* SEARCH 1 2 3"
        };
        assert_eq!(untagged(&reply), [answer]);
    }
}

/// For random mailboxes and queries, ESEARCH's ALL names exactly what
/// IMAP4rev1's SEARCH lists, and MIN, MAX and COUNT agree with it, by
/// sequence number and by UID; an IMAP4rev2 SEARCH without result options
/// answers as `RETURN (ALL)`.
#[tokio::test(flavor = "multi_thread")]
async fn esearch_agrees_with_search_on_random_mailboxes() {
    fn set(dice: &mut Dice, largest: u64) -> String {
        let bound = |dice: &mut Dice| match dice.roll(6) {
            0 => "*".to_owned(),
            _ => (1 + dice.roll(largest + 2)).to_string(),
        };
        let mut parts = Vec::new();
        for _ in 0..1 + dice.roll(3) {
            if dice.roll(2) == 0 {
                parts.push(bound(dice));
            } else {
                parts.push(format!("{}:{}", bound(dice), bound(dice)));
            }
        }
        parts.join(",")
    }
    fn key(dice: &mut Dice, depth: u32, largest: u64) -> String {
        let flags = [
            "ALL",
            "SEEN",
            "UNSEEN",
            "FLAGGED",
            "UNFLAGGED",
            "DELETED",
            "ANSWERED",
            "UNDELETED",
            "DRAFT",
            "SMALLER 1",
            "LARGER 1",
        ];
        match dice.roll(if depth > 2 { 3 } else { 6 }) {
            0 => flags[dice.roll(flags.len() as u64) as usize].to_owned(),
            1 => set(dice, largest),
            2 => format!("UID {}", set(dice, largest + 6)),
            3 => format!("NOT {}", key(dice, depth + 1, largest)),
            4 => format!(
                "OR {} {}",
                key(dice, depth + 1, largest),
                key(dice, depth + 1, largest)
            ),
            _ => format!(
                "({} {})",
                key(dice, depth + 1, largest),
                key(dice, depth + 1, largest)
            ),
        }
    }
    fn numbers(reply: &str) -> Vec<u32> {
        let line = untagged(reply)[0];
        let line = line.strip_prefix("* SEARCH").unwrap();
        line.split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect()
    }
    /// The return data of an ESEARCH line, by name.
    fn data(reply: &str, tag: &str, uid: bool) -> std::collections::BTreeMap<String, String> {
        let lines = untagged(reply);
        assert_eq!(lines.len(), 1, "{reply}");
        let head = format!("* ESEARCH (TAG \"{tag}\"){}", if uid { " UID" } else { "" });
        let rest = lines[0]
            .strip_prefix(&head)
            .unwrap_or_else(|| panic!("{reply}"));
        let words: Vec<&str> = rest.split_whitespace().collect();
        assert!(words.len().is_multiple_of(2), "{reply}");
        let pairs = words.chunks(2).map(|p| (p[0].to_owned(), p[1].to_owned()));
        let map: std::collections::BTreeMap<_, _> = pairs.collect();
        assert_eq!(map.len(), words.len() / 2, "a name twice: {reply}");
        map
    }

    for seed in 1..=3u64 {
        let server = start_rev2().await;
        let mut dice = Dice::new(seed);
        let mut client = Client::login(server.addr).await;
        let mut rev2 = Client::login_rev2(server.addr).await;
        client.run("SELECT INBOX").await;
        for round in 0..5 {
            // Grow, change flags, expunge some: UIDs get gaps.
            deliver_n(&server, 1 + dice.roll(6) as usize).await;
            client.run("NOOP").await;
            let total = numbers(&client.run("SEARCH ALL").await).len() as u64;
            for flag in ["\\Seen", "\\Flagged", "\\Answered", "\\Draft", "\\Deleted"] {
                let set = set(&mut dice, total);
                client
                    .run(&format!("STORE {set} +FLAGS.SILENT ({flag})"))
                    .await;
            }
            if dice.roll(2) == 0 {
                client.run("EXPUNGE").await;
            }
            rev2.run("SELECT INBOX").await;
            let total = numbers(&client.run("SEARCH ALL").await).len() as u64;
            for query in 0..25 {
                let program = key(&mut dice, 0, total);
                for uid in [false, true] {
                    let prefix = if uid { "UID " } else { "" };
                    let context = format!(
                        "seed {seed} round {round} query {query}: {prefix}SEARCH {program}"
                    );
                    let expected = numbers(&client.run(&format!("{prefix}SEARCH {program}")).await);
                    let reply = client
                        .run_as(
                            "e",
                            &format!("{prefix}SEARCH RETURN (MIN MAX ALL COUNT) {program}"),
                        )
                        .await;
                    assert!(
                        reply.ends_with("e OK SEARCH completed\r\n"),
                        "{context}: {reply}"
                    );
                    let got = data(&reply, "e", uid);
                    assert_eq!(
                        got["COUNT"],
                        expected.len().to_string(),
                        "{context}: {reply}"
                    );
                    match (expected.first(), expected.last()) {
                        (Some(min), Some(max)) => {
                            assert_eq!(expand(&got["ALL"]), expected, "{context}: {reply}");
                            assert_eq!(got["MIN"], min.to_string(), "{context}: {reply}");
                            assert_eq!(got["MAX"], max.to_string(), "{context}: {reply}");
                            assert_eq!(got.len(), 4, "{context}: {reply}");
                        }
                        _ => assert_eq!(got.len(), 1, "{context}: {reply}"),
                    }
                    let reply = rev2.run_as("r", &format!("{prefix}SEARCH {program}")).await;
                    let got = data(&reply, "r", uid);
                    match expected.is_empty() {
                        false => assert_eq!(expand(&got["ALL"]), expected, "{context}: {reply}"),
                        true => assert!(got.is_empty(), "{context}: {reply}"),
                    }
                    // A random mix of result options gives what was asked
                    // for and nothing else; none at all means ALL.
                    let mask = dice.roll(16);
                    let names = ["MIN", "MAX", "ALL", "COUNT"];
                    let asked: Vec<&str> = (0..4)
                        .filter(|bit| mask & (1 << bit) != 0)
                        .map(|bit| names[bit])
                        .collect();
                    let reply = client
                        .run_as(
                            "m",
                            &format!("{prefix}SEARCH RETURN ({}) {program}", asked.join(" ")),
                        )
                        .await;
                    let got = data(&reply, "m", uid);
                    let mut want = std::collections::BTreeMap::new();
                    let all = asked.is_empty() || asked.contains(&"ALL");
                    if let (Some(min), Some(max)) = (expected.first(), expected.last()) {
                        if asked.contains(&"MIN") {
                            want.insert("MIN".to_owned(), min.to_string());
                        }
                        if asked.contains(&"MAX") {
                            want.insert("MAX".to_owned(), max.to_string());
                        }
                        if all {
                            want.insert(
                                "ALL".to_owned(),
                                got.get("ALL").cloned().unwrap_or_default(),
                            );
                            assert_eq!(expand(&got["ALL"]), expected, "{context}: {reply}");
                        }
                    }
                    if asked.contains(&"COUNT") {
                        want.insert("COUNT".to_owned(), expected.len().to_string());
                    }
                    assert_eq!(
                        got,
                        want,
                        "{context}: RETURN ({}): {reply}",
                        asked.join(" ")
                    );
                }
            }
        }
    }
}

impl Client {
    /// Sends `lines` at once, without waiting, and reads up to the tagged
    /// reply of `last`.
    async fn pipeline(&mut self, lines: &[&str], last: &str) -> String {
        let mut bytes = String::new();
        for line in lines {
            bytes.push_str(line);
            bytes.push_str("\r\n");
        }
        self.io.get_mut().write_all(bytes.as_bytes()).await.unwrap();
        let mut all = String::new();
        loop {
            let mut line = String::new();
            let n = self.io.read_line(&mut line).await.unwrap();
            assert!(n > 0, "connection closed; so far: {all}");
            all.push_str(&line);
            if line.starts_with(&format!("{last} ")) {
                return all;
            }
        }
    }

    /// What `$` names now, as UIDs, without changing it.
    async fn saved_uids(&mut self) -> Vec<u32> {
        let reply = self.run_as("sv", "UID SEARCH RETURN (ALL) $").await;
        let line = untagged(&reply)
            .into_iter()
            .find(|line| line.starts_with("* ESEARCH"))
            .unwrap_or_else(|| panic!("{reply}"))
            .to_owned();
        match line.split_once(" ALL ") {
            Some((_, set)) => expand(set),
            None => Vec::new(),
        }
    }
}

/// Every example of RFC 9051 6.4.4.4 (RFC 5182 2.4), pipelined as there,
/// on a mailbox laid out for them: ten messages, 2, 5 and 8 flagged, 5 from
/// Smith, 4 from Eric, 3 and 7 with `$Junk`, "мать" in 1, 5 and 9. Dates
/// are today's, so Example 6's empty `$` comes from BEFORE instead.
#[tokio::test(flavor = "multi_thread")]
async fn searchres_runs_the_rfc_examples() {
    let server = start_rev2().await;
    for i in 1..=10 {
        let from = match i {
            4 => "Eric <eric@example.net>",
            5 => "Smith <smith@example.net>",
            _ => "eva@example.net",
        };
        let body = if [1, 5, 9].contains(&i) {
            "мать"
        } else {
            "nada"
        };
        deliver_from(&server, from, body).await;
    }
    // Another session claims `\Recent`, so FETCH answers stay short.
    let mut first = Client::login(server.addr).await;
    first.run("SELECT INBOX").await;
    first.run("STORE 2,5,8 +FLAGS.SILENT (\\Flagged)").await;
    first.run("STORE 3,7 +FLAGS.SILENT ($Junk)").await;
    first.run("CREATE \"Other Messages\"").await;
    let mut client = Client::login_rev2(server.addr).await;
    client.run("SELECT INBOX").await;
    let ok = |tag: &str, what: &str| format!("{tag} OK {what} completed\r\n");

    // Examples 1 and 2: FETCH $, after the SEARCH and pipelined with it.
    let reply = client
        .run_as(
            "A282",
            "SEARCH RETURN (SAVE) FLAGGED SINCE 1-Feb-1994 NOT FROM \"Smith\"",
        )
        .await;
    assert_eq!(reply, ok("A282", "SEARCH"));
    let fetched = "* 2 FETCH (UID 2 FLAGS (\\Flagged))\r\n\
                   * 8 FETCH (UID 8 FLAGS (\\Flagged))\r\n";
    let reply = client.run_as("A283", "FETCH $ (UID FLAGS)").await;
    assert_eq!(reply, format!("{fetched}{}", ok("A283", "FETCH")));
    client.run("SELECT INBOX").await;
    let reply = client
        .pipeline(
            &[
                "A282 SEARCH RETURN (SAVE) FLAGGED SINCE 1-Feb-1994 NOT FROM \"Smith\"",
                "A283 FETCH $ (UID FLAGS)",
            ],
            "A283",
        )
        .await;
    assert_eq!(
        reply,
        format!("{}{fetched}{}", ok("A282", "SEARCH"), ok("A283", "FETCH"))
    );

    // Example 3: `UID $` and `$` as SEARCH keys.
    for key in ["UID $", "$"] {
        let reply = client
            .pipeline(
                &[
                    "A300 SEARCH RETURN (SAVE) SINCE 1-Jan-2004 NOT FROM \"Smith\"",
                    &format!("A301 UID SEARCH {key} SMALLER 4096"),
                ],
                "A301",
            )
            .await;
        assert_eq!(
            reply,
            format!(
                "{}* ESEARCH (TAG \"A301\") UID ALL 1:4,6:10\r\n{}",
                ok("A300", "SEARCH"),
                ok("A301", "SEARCH")
            )
        );
    }

    // Example 4: `$` with other numbers under OR, and a LITERAL- string.
    let reply = client
        .pipeline(
            &[
                "P282 SEARCH RETURN (SAVE) SINCE 1-Feb-1994 NOT FROM \"Smith\"",
                "P283 SEARCH CHARSET UTF-8 (OR $ 1,3000:3021) TEXT {8+}",
                "мать",
            ],
            "P283",
        )
        .await;
    assert_eq!(
        reply,
        format!(
            "{}* ESEARCH (TAG \"P283\") ALL 1,9\r\n{}",
            ok("P282", "SEARCH"),
            ok("P283", "SEARCH")
        )
    );

    // Example 5: a SAVE that fails with NO leaves `$` empty.
    let reply = client
        .run_as(
            "B282",
            "SEARCH RETURN (SAVE) SINCE 1-Feb-1994 NOT FROM \"Smith\"",
        )
        .await;
    assert_eq!(reply, ok("B282", "SEARCH"));
    assert_eq!(client.saved_uids().await, [1, 2, 3, 4, 6, 7, 8, 9, 10]);
    client
        .send_line("B283 SEARCH RETURN (SAVE) CHARSET KOI8-R (OR $ 1,3000:3021) TEXT {4}")
        .await;
    client.expect("+ ", Duration::from_secs(5)).await;
    client.send_line("XXXX").await;
    let reply = client.expect("B283 ", Duration::from_secs(5)).await;
    assert_eq!(
        reply,
        "B283 NO [BADCHARSET (US-ASCII UTF-8)] charset not supported\r\n"
    );
    assert_eq!(client.saved_uids().await, Vec::<u32>::new());
    let reply = client.run_as("B284", "FETCH $ (UID)").await;
    assert_eq!(reply, ok("B284", "FETCH"));

    // Example 6: an empty `$` is a valid set that names nothing.
    let reply = client
        .pipeline(
            &[
                "E282 SEARCH RETURN (SAVE) BEFORE 28-Oct-2006 NOT FROM \"Eric\"",
                "E283 COPY $ \"Other Messages\"",
            ],
            "E283",
        )
        .await;
    assert_eq!(
        reply,
        format!("{}{}", ok("E282", "SEARCH"), ok("E283", "COPY"))
    );

    // Example 7: COPY and STORE on `$`, pipelined.
    let reply = client
        .pipeline(
            &[
                "F282 SEARCH RETURN (SAVE) KEYWORD $Junk",
                "F283 COPY $ \"Junk\"",
                "F284 STORE $ +FLAGS.Silent (\\Deleted)",
            ],
            "F284",
        )
        .await;
    let lines: Vec<&str> = reply.lines().collect();
    assert_eq!(lines.len(), 3, "{reply}");
    assert_eq!(lines[0], "F282 OK SEARCH completed");
    assert!(lines[1].starts_with("F283 OK [COPYUID "), "{reply}");
    assert!(lines[1].ends_with(" 3,7 1,2] COPY completed"), "{reply}");
    assert_eq!(lines[2], "F284 OK STORE completed");
    let reply = client.run_as("F285", "SEARCH DELETED").await;
    assert_eq!(untagged(&reply), ["* ESEARCH (TAG \"F285\") ALL 3,7"]);
    let reply = client.run("STATUS Junk (MESSAGES)").await;
    assert!(reply.contains("(MESSAGES 2)"), "{reply}");

    // Example 8: a SEARCH without SAVE in between.
    let reply = client
        .pipeline(
            &[
                "G282 SEARCH RETURN (SAVE) KEYWORD $Junk",
                "G283 SEARCH RETURN (ALL) SINCE 28-Oct-2006 FROM \"Eric\"",
            ],
            "G283",
        )
        .await;
    assert_eq!(
        reply,
        format!(
            "{}* ESEARCH (TAG \"G283\") ALL 4\r\n{}",
            ok("G282", "SEARCH"),
            ok("G283", "SEARCH")
        )
    );
    assert_eq!(client.saved_uids().await, [3, 7]);

    // Example 9: the later SAVE wins.
    let reply = client
        .pipeline(
            &[
                "H282 SEARCH RETURN (SAVE) KEYWORD $Junk",
                "H283 SEARCH RETURN (SAVE) SINCE 28-Oct-2006 FROM \"Eric\"",
            ],
            "H283",
        )
        .await;
    assert_eq!(
        reply,
        format!("{}{}", ok("H282", "SEARCH"), ok("H283", "SEARCH"))
    );
    assert_eq!(client.saved_uids().await, [4]);
    // Example 10: what `$` holds for each mix of result options (Table 4).
    let query = "SINCE 12-Feb-2006 NOT FROM \"Smith\"";
    let all = vec![1, 2, 3, 4, 6, 7, 8, 9, 10];
    for (tag, ret, answer, saved) in [
        ("C282", "(ALL)", "ALL 1:4,6:10", vec![4]),
        ("C283", "(ALL SAVE)", "ALL 1:4,6:10", all.clone()),
        ("C284", "(SAVE MIN)", "MIN 1", vec![1]),
        ("C285", "(MAX SAVE MIN)", "MIN 1 MAX 10", vec![1, 10]),
        (
            "C286",
            "(MAX SAVE MIN COUNT)",
            "MIN 1 MAX 10 COUNT 9",
            all.clone(),
        ),
        ("C287", "(SAVE MAX)", "MAX 10", vec![10]),
        ("C288", "(ALL SAVE MIN)", "MIN 1 ALL 1:4,6:10", all.clone()),
    ] {
        let reply = client
            .run_as(tag, &format!("SEARCH RETURN {ret} {query}"))
            .await;
        assert_eq!(
            reply,
            format!(
                "* ESEARCH (TAG \"{tag}\") {answer}\r\n{}",
                ok(tag, "SEARCH")
            ),
            "{ret}"
        );
        assert_eq!(client.saved_uids().await, saved, "{ret}");
    }
    // SAVE with MIN or MAX and nothing found: `$` is empty.
    let reply = client
        .run_as("C289", "SEARCH RETURN (SAVE MIN MAX) FROM nobody")
        .await;
    assert_eq!(
        reply,
        format!("* ESEARCH (TAG \"C289\")\r\n{}", ok("C289", "SEARCH"))
    );
    assert_eq!(client.saved_uids().await, Vec::<u32>::new());

    // A SAVE whose query reads `$` reads the one before it.
    client.run("SEARCH RETURN (SAVE) KEYWORD $Junk").await;
    assert_eq!(client.saved_uids().await, [3, 7]);
    let reply = client
        .run_as("H284", "UID SEARCH RETURN (SAVE) $ UID 7")
        .await;
    assert_eq!(reply, ok("H284", "SEARCH"));
    assert_eq!(client.saved_uids().await, [7]);
}

/// `$` is reset by SELECT, EXAMINE, UNSELECT and CLOSE, a BAD SEARCH leaves
/// it as it was, and it maps to UIDs or sequence numbers as each command
/// needs, whichever kind of SEARCH saved it. An empty `$` makes every
/// command that takes a set answer OK with nothing done.
#[tokio::test(flavor = "multi_thread")]
async fn the_saved_result_follows_the_selection_and_the_command() {
    let server = start(true).await;
    deliver_n(&server, 5).await;
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    // UIDs 2 and 4 leave: sequence numbers and UIDs part ways.
    client.run("STORE 2,4 +FLAGS.SILENT (\\Deleted)").await;
    client.run("EXPUNGE").await;
    let reply = client.run("CAPABILITY").await;
    assert!(reply.contains(" SEARCHRES "), "{reply}");

    // A UID SEARCH saved, used by number: UIDs 3 and 5 are messages 2, 3.
    let reply = client.run("UID SEARCH RETURN (SAVE) UID 3:5").await;
    assert_eq!(untagged(&reply), Vec::<&str>::new(), "{reply}");
    let reply = client.run("FETCH $ (UID)").await;
    assert_eq!(untagged(&reply), ["* 2 FETCH (UID 3)", "* 3 FETCH (UID 5)"]);
    let reply = client.run_as("s1", "SEARCH RETURN (ALL) $").await;
    assert_eq!(untagged(&reply), ["* ESEARCH (TAG \"s1\") ALL 2:3"]);
    // A SEARCH by number saved, used by UID.
    let reply = client.run("SEARCH RETURN (SAVE) 1:2").await;
    assert_eq!(untagged(&reply), Vec::<&str>::new(), "{reply}");
    let reply = client.run("UID FETCH $ (FLAGS)").await;
    assert_eq!(
        untagged(&reply),
        [
            "* 1 FETCH (UID 1 FLAGS (\\Recent))",
            "* 2 FETCH (UID 3 FLAGS (\\Recent))"
        ]
    );
    let reply = client.run("UID SEARCH $").await;
    assert_eq!(untagged(&reply), ["* SEARCH 1 3"]);
    let reply = client.run("SEARCH NOT $").await;
    assert_eq!(untagged(&reply), ["* SEARCH 3"]);
    let reply = client.run("STORE $ +FLAGS (\\Flagged)").await;
    assert_eq!(
        untagged(&reply),
        [
            "* 1 FETCH (FLAGS (\\Flagged \\Recent))",
            "* 2 FETCH (FLAGS (\\Flagged \\Recent))"
        ]
    );

    // BAD changes nothing: an unknown option, a broken key.
    for bad in [
        "SEARCH RETURN (SAVE PARTIAL) ALL",
        "SEARCH RETURN (SAVE) FOO",
    ] {
        let reply = client.run(bad).await;
        assert!(reply.contains(" BAD "), "{bad}: {reply}");
        assert_eq!(client.saved_uids().await, [1, 3], "{bad}");
    }

    // Each of these leaves `$` empty: SELECT and EXAMINE at once, UNSELECT
    // and CLOSE with the selection.
    for reset in ["SELECT INBOX", "EXAMINE INBOX", "UNSELECT", "CLOSE"] {
        client.run("SELECT INBOX").await;
        client.run("SEARCH RETURN (SAVE) ALL").await;
        assert_eq!(client.saved_uids().await, [1, 3, 5], "{reset}");
        client.run(reset).await;
        if reset.ends_with("INBOX") {
            assert_eq!(client.saved_uids().await, Vec::<u32>::new(), "{reset}");
        } else {
            let reply = client.run("FETCH $ (UID)").await;
            assert!(reply.contains(" BAD "), "{reset}: {reply}");
            client.run("SELECT INBOX").await;
            assert_eq!(client.saved_uids().await, Vec::<u32>::new(), "{reset}");
        }
    }
    // A read-only mailbox saves too, and refuses STORE on `$` as on any set.
    client.run("EXAMINE INBOX").await;
    client.run("SEARCH RETURN (SAVE) 2").await;
    let reply = client.run("FETCH $ (UID)").await;
    assert_eq!(untagged(&reply), ["* 2 FETCH (UID 3)"]);
    let reply = client.run("STORE $ +FLAGS (\\Seen)").await;
    assert!(reply.contains(" NO "), "{reply}");
    client.run("SELECT INBOX").await;

    // Empty: OK, nothing sent, nothing done, for every command.
    for command in [
        "FETCH $ (FLAGS)",
        "UID FETCH $ (FLAGS)",
        "STORE $ +FLAGS (\\Deleted)",
        "UID STORE $ +FLAGS (\\Deleted)",
        "COPY $ Trash",
        "UID COPY $ Trash",
        "MOVE $ Trash",
        "UID MOVE $ Trash",
        "UID EXPUNGE $",
        "SEARCH $",
    ] {
        let reply = client.run(command).await;
        assert_eq!(
            reply.lines().count(),
            if command == "SEARCH $" { 2 } else { 1 },
            "{command}: {reply}"
        );
        assert!(reply.contains(" OK "), "{command}: {reply}");
    }
    let reply = client.run("UID SEARCH ALL").await;
    assert_eq!(untagged(&reply), ["* SEARCH 1 3 5"]);
    // An empty `$` is not "no set": UID EXPUNGE $ leaves a \Deleted
    // message that is not in it.
    client.run("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    let reply = client.run("UID EXPUNGE $").await;
    assert_eq!(untagged(&reply), Vec::<&str>::new(), "{reply}");
    client.run("STORE 1 -FLAGS.SILENT (\\Deleted)").await;
    let reply = client.run("UID SEARCH ALL").await;
    assert_eq!(untagged(&reply), ["* SEARCH 1 3 5"]);
    let reply = client.run("STATUS Trash (MESSAGES)").await;
    assert!(reply.contains("(MESSAGES 0)"), "{reply}");
    let reply = client.run("SEARCH DELETED").await;
    assert_eq!(untagged(&reply), ["* SEARCH"]);

    // MOVE and UID EXPUNGE on `$`.
    client.run("SEARCH RETURN (SAVE) 3").await;
    let reply = client.run("MOVE $ Trash").await;
    assert!(reply.contains("* 3 EXPUNGE"), "{reply}");
    client.run("UID SEARCH RETURN (SAVE) UID 1").await;
    client.run("STORE 1:* +FLAGS.SILENT (\\Deleted)").await;
    let reply = client.run("UID EXPUNGE $").await;
    assert_eq!(untagged(&reply), ["* 1 EXPUNGE"]);
    let reply = client.run("UID SEARCH ALL").await;
    assert_eq!(untagged(&reply), ["* SEARCH 3"]);
}

/// A message another session expunges leaves `$` once this session has
/// been told of it: until then it is in the session's view, and `$` names
/// it as an explicit set would (the UID forms answer from the view, then
/// report the removal).
#[tokio::test(flavor = "multi_thread")]
async fn the_saved_result_loses_what_another_session_expunged() {
    let server = start(true).await;
    deliver_n(&server, 4).await;
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    let mut other = Client::login(server.addr).await;
    other.run("SELECT INBOX").await;
    client.run("SEARCH RETURN (SAVE) 1:3").await;

    other.run("STORE 2 +FLAGS.SILENT (\\Deleted)").await;
    other.run("EXPUNGE").await;
    // Not told yet: a FETCH by number holds the removal back.
    let reply = client.run("FETCH $ (UID)").await;
    assert_eq!(
        untagged(&reply),
        [
            "* 1 FETCH (UID 1)",
            "* 2 FETCH (UID 2)",
            "* 3 FETCH (UID 3)"
        ]
    );
    let reply = client.run("UID FETCH $ (UID)").await;
    assert_eq!(
        untagged(&reply),
        [
            "* 1 FETCH (UID 1)",
            "* 2 FETCH (UID 2)",
            "* 3 FETCH (UID 3)",
            "* 2 EXPUNGE",
            "* 3 RECENT"
        ]
    );
    let reply = client.run("FETCH $ (UID)").await;
    assert_eq!(untagged(&reply), ["* 1 FETCH (UID 1)", "* 2 FETCH (UID 3)"]);
    let reply = client.run_as("c", "SEARCH RETURN (COUNT) $").await;
    assert_eq!(untagged(&reply), ["* ESEARCH (TAG \"c\") COUNT 2"]);
    // A message delivered later is not in `$`.
    deliver_n(&server, 1).await;
    let reply = client.run("STORE $ +FLAGS (\\Seen)").await;
    assert_eq!(
        untagged(&reply),
        [
            "* 1 FETCH (FLAGS (\\Seen \\Recent))",
            "* 2 FETCH (FLAGS (\\Seen \\Recent))",
            "* 4 EXISTS",
            "* 4 RECENT"
        ]
    );
    // The other session expunges the rest of `$`: UID STORE changes
    // nothing, and reports the removals.
    other.run("NOOP").await;
    other.run("STORE 1,2 +FLAGS.SILENT (\\Deleted)").await;
    other.run("EXPUNGE").await;
    let reply = client.run("UID STORE $ +FLAGS (\\Flagged)").await;
    assert_eq!(
        untagged(&reply),
        ["* 2 EXPUNGE", "* 1 EXPUNGE", "* 2 RECENT"],
        "{reply}"
    );
    assert_eq!(client.saved_uids().await, Vec::<u32>::new());
}

/// The numbers a SEARCH answer lists, from `* SEARCH` or ESEARCH's ALL.
fn searched(reply: &str) -> Vec<u32> {
    for line in untagged(reply) {
        if let Some(rest) = line.strip_prefix("* SEARCH") {
            return rest
                .split_whitespace()
                .map(|n| n.parse().unwrap())
                .collect();
        }
        if line.starts_with("* ESEARCH") {
            return line
                .split_once(" ALL ")
                .map_or(Vec::new(), |(_, set)| expand(set));
        }
    }
    panic!("no SEARCH answer: {reply}");
}

/// The (number, UID) of each `* n FETCH (UID u ...)` line.
fn fetched_uids(reply: &str) -> Vec<(u32, u32)> {
    untagged(reply)
        .into_iter()
        .filter_map(|line| {
            let (n, rest) = line.strip_prefix("* ")?.split_once(" FETCH (UID ")?;
            let uid = rest.split([' ', ')']).next()?;
            Some((n.parse().ok()?, uid.parse().ok()?))
        })
        .collect()
}

/// The UIDs of `uids` that `saved` holds, in their order.
fn in_saved(saved: &BTreeSet<u32>, uids: &[u32]) -> Vec<u32> {
    uids.iter().copied().filter(|u| saved.contains(u)).collect()
}

/// A seeded random mix of SEARCH with SAVE (every mix of result options,
/// failing and refused ones too), FETCH, STORE, SEARCH and UID EXPUNGE on
/// `$`, SELECT, and another session's deliveries and expunges, checked
/// against a model: `$` is the UIDs a SAVE kept, by RFC 9051 Table 4,
/// emptied by SELECT and by a SAVE that ends in NO, kept by a BAD; a command
/// names the messages of the session's view whose UID `$` holds, by
/// sequence number or UID as it takes them.
#[tokio::test(flavor = "multi_thread")]
async fn random_saved_results_follow_a_model() {
    for seed in 1..=4u64 {
        let rev2 = seed % 2 == 0;
        let server = start_rev2().await;
        deliver_n(&server, 6).await;
        let mut dice = Dice::new(seed);
        let mut client = if rev2 {
            Client::login_rev2(server.addr).await
        } else {
            Client::login(server.addr).await
        };
        client.run("SELECT INBOX").await;
        let mut other = Client::login(server.addr).await;
        other.run("SELECT INBOX").await;
        // The model: the client's view, `$`, and what the other session
        // expunged (still in the client's view until it is told).
        let mut view = searched(&client.run("UID SEARCH ALL").await);
        let mut saved: BTreeSet<u32> = BTreeSet::new();
        let mut gone: BTreeSet<u32> = BTreeSet::new();
        let combos = [
            "(SAVE)",
            "(SAVE MIN)",
            "(SAVE MAX)",
            "(MIN SAVE MAX)",
            "(SAVE ALL)",
            "(COUNT SAVE)",
            "(SAVE MIN COUNT)",
            "(MAX ALL SAVE)",
        ];
        for step in 0..60 {
            let context = format!("seed {seed} step {step}");
            let largest = view.len() as u64 + 2;
            let set = |dice: &mut Dice| {
                let a = 1 + dice.roll(largest);
                let b = 1 + dice.roll(largest);
                if a == b {
                    a.to_string()
                } else {
                    format!("{a}:{b}")
                }
            };
            let key = match dice.roll(5) {
                0 => set(&mut dice),
                1 => format!("UID {}", set(&mut dice)),
                2 => format!("NOT {}", set(&mut dice)),
                3 => "FLAGGED".to_owned(),
                _ => "ALL".to_owned(),
            };
            let kind = dice.roll(12);
            let before = view.clone();
            match kind {
                0 => {
                    deliver_n(&server, 1 + dice.roll(2) as usize).await;
                }
                1 => {
                    let theirs = searched(&other.run("UID SEARCH ALL").await);
                    let n = theirs.len() as u64;
                    if n > 0 {
                        let seq = 1 + dice.roll(n);
                        other
                            .run(&format!("STORE {seq} +FLAGS.SILENT (\\Deleted)"))
                            .await;
                        other.run("EXPUNGE").await;
                        let after = searched(&other.run("UID SEARCH ALL").await);
                        gone.extend(theirs.iter().filter(|u| !after.contains(u)));
                    }
                }
                2 | 3 => {
                    // What the key finds, then the same SEARCH saved.
                    let reply = client.run(&format!("UID SEARCH RETURN (ALL) {key}")).await;
                    let found = searched(&reply);
                    let ret = combos[dice.roll(combos.len() as u64) as usize];
                    let reply = client.run(&format!("SEARCH RETURN {ret} {key}")).await;
                    assert!(reply.contains(" OK "), "{context}: {reply}");
                    let (min, max) = (ret.contains("MIN"), ret.contains("MAX"));
                    let whole = ret.contains("ALL") || ret.contains("COUNT");
                    saved = if !whole && (min || max) {
                        let ends = [min.then(|| found.first()), max.then(|| found.last())];
                        ends.into_iter().flatten().flatten().copied().collect()
                    } else {
                        found.into_iter().collect()
                    };
                    if ret == "(SAVE)" {
                        assert_eq!(untagged(&reply), Vec::<&str>::new(), "{context}: {reply}");
                    }
                }
                4 => {
                    let reply = client.run("FETCH $ (UID)").await;
                    let expected: Vec<(u32, u32)> = before
                        .iter()
                        .enumerate()
                        .filter(|(_, u)| saved.contains(u))
                        .map(|(i, &u)| (i as u32 + 1, u))
                        .collect();
                    assert_eq!(fetched_uids(&reply), expected, "{context}: {reply}");
                }
                5 => {
                    let reply = client.run("UID FETCH $ (UID)").await;
                    let uids: Vec<u32> = fetched_uids(&reply).into_iter().map(|(_, u)| u).collect();
                    assert_eq!(uids, in_saved(&saved, &before), "{context}: {reply}");
                }
                6 => {
                    let keyword = format!("k{step}");
                    let reply = client.run(&format!("STORE $ +FLAGS ({keyword})")).await;
                    let stored: Vec<u32> = untagged(&reply)
                        .into_iter()
                        .filter(|line| {
                            line.contains(" FETCH (")
                                && line.split([' ', '(', ')']).any(|word| word == keyword)
                        })
                        .map(|line| line[2..].split(' ').next().unwrap().parse().unwrap())
                        .collect();
                    let expected: Vec<u32> = before
                        .iter()
                        .enumerate()
                        .filter(|(_, u)| saved.contains(u) && !gone.contains(u))
                        .map(|(i, _)| i as u32 + 1)
                        .collect();
                    assert_eq!(stored, expected, "{context}: {reply}");
                }
                7 => {
                    let reply = client.run("SEARCH RETURN (ALL) $").await;
                    let expected: Vec<u32> = before
                        .iter()
                        .enumerate()
                        .filter(|(_, u)| saved.contains(u))
                        .map(|(i, _)| i as u32 + 1)
                        .collect();
                    assert_eq!(searched(&reply), expected, "{context}: {reply}");
                }
                8 => {
                    client.run("UID STORE $ +FLAGS.SILENT (\\Deleted)").await;
                    let reply = client.run("UID EXPUNGE $").await;
                    assert!(reply.contains(" OK "), "{context}: {reply}");
                    let after = searched(&client.run("UID SEARCH ALL").await);
                    let kept: Vec<u32> = before
                        .iter()
                        .copied()
                        .filter(|u| after.contains(u))
                        .collect();
                    let should: Vec<u32> = before
                        .iter()
                        .copied()
                        .filter(|u| !saved.contains(u) && !gone.contains(u))
                        .collect();
                    assert_eq!(kept, should, "{context}: {reply}");
                }
                9 => {
                    let command = ["SELECT INBOX", "EXAMINE INBOX"][dice.roll(2) as usize];
                    client.run(command).await;
                    if command == "EXAMINE INBOX" {
                        client.run("SELECT INBOX").await;
                    }
                    saved.clear();
                }
                10 => {
                    let reply = client.run("SEARCH RETURN (SAVE) CHARSET KOI8-R ALL").await;
                    assert!(reply.contains(" NO [BADCHARSET"), "{context}: {reply}");
                    saved.clear();
                }
                _ => {
                    let reply = client.run("SEARCH RETURN (SAVE MINIMUM) ALL").await;
                    assert!(reply.contains(" BAD "), "{context}: {reply}");
                }
            }
            if !matches!(kind, 0 | 1) {
                view = searched(&client.run("UID SEARCH ALL").await);
                gone.retain(|uid| view.contains(uid));
            }
            // What `$` names, by UID, against the model, without changing it.
            let reply = client.run("UID SEARCH RETURN (ALL) $").await;
            assert_eq!(
                searched(&reply),
                in_saved(&saved, &view),
                "{context}: {reply}"
            );
        }
    }
}

/// The set matcher agrees with `NumSet::contains` on random ascending
/// values and random sets, `*`, reversed and overlapping ranges included.
#[test]
fn set_matching_agrees_with_contains_on_random_input() {
    let mut dice = Dice::new(7);
    for _ in 0..3000 {
        let mut values = Vec::new();
        let mut value = 0u32;
        for _ in 0..dice.roll(30) {
            value += 1 + dice.roll(4) as u32;
            values.push(value);
        }
        let largest = values.last().copied().unwrap_or(0);
        let bound = |dice: &mut Dice| match dice.roll(8) {
            0 => Bound::Star,
            _ => Bound::Value(1 + dice.roll(u64::from(largest) + 5) as u32),
        };
        let set = NumSet(
            (0..dice.roll(6))
                .map(|_| (bound(&mut dice), bound(&mut dice)))
                .collect(),
        );
        let expected: Vec<usize> = values
            .iter()
            .enumerate()
            .filter(|(_, v)| set.contains(**v, largest))
            .map(|(i, _)| i)
            .collect();
        let got = ascending_matches(values.iter().copied(), &set, largest);
        assert_eq!(got, expected, "{values:?} {set:?}");
    }
}

/// A set of one range per other message (as `$` gets after a scattered
/// SEARCH) costs a sort and a pass, not messages times ranges.
#[test]
fn a_scattered_set_matches_in_linear_time() {
    let values = (1..=400_000u32).map(|v| v * 2);
    let set = NumSet(
        (1..=200_000u32)
            .rev()
            .map(|v| (Bound::Value(v * 4), Bound::Value(v * 4)))
            .collect(),
    );
    let started = Instant::now();
    let found = ascending_matches(values, &set, 800_000);
    assert_eq!(found.len(), 200_000);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
}

/// The header of RFC 9051 section 8's message, 342 octets as there.
const RFC9051_HEADER: &str = "Date: Wed, 17 Jul 1996 02:23:25 -0700 (PDT)\r\n\
    From: Terry Gray <gray@cac.washington.edu>\r\n\
    Subject: IMAP4rev2 WG mtg summary and minutes\r\n\
    To: imap@cac.washington.edu\r\n\
    cc: minutes@CNRI.Reston.VA.US, John Klensin <KLENSIN@MIT.EDU>\r\n\
    Message-Id: <B27397-0100000@cac.washington.edu>\r\n\
    MIME-Version: 1.0\r\n\
    Content-Type: TEXT/PLAIN; CHARSET=US-ASCII\r\n\
    \r\n";

/// RFC 9051 section 8's sample IMAP4rev2 connection, with the server on
/// by default: the greeting announces IMAP4rev2, ENABLE turns it on, and
/// SELECT, FETCH FULL, FETCH BODY[HEADER], STORE and LOGOUT answer as
/// there. Adapted where the sample cannot be met as written: LOGIN on a
/// loopback test server instead of STARTTLS and SCRAM, the server's own
/// UIDVALIDITY and its extra SELECT data, the internal date in UTC (the
/// server's zone), no OLDNAME (the server never renames INBOX), and a
/// body of the 3028 octets and 92 lines the BODY there gives, so
/// RFC822.SIZE is 342 + 3028 (the sample's 4286 matches neither).
#[tokio::test(flavor = "multi_thread")]
async fn imap4rev2_sample_connection_of_rfc9051_section_8() {
    let server = start(true).await;
    // 92 lines, 3028 octets with their CRLFs.
    let mut body = String::new();
    for line in 0..92 {
        let width = if line < 84 { 31 } else { 30 };
        body.push_str(&format!(
            "{:<width$}\r\n",
            format!("minutes, line {}", line + 1)
        ));
    }
    assert_eq!((RFC9051_HEADER.len(), body.len()), (342, 3028));
    let message = format!("{RFC9051_HEADER}{body}");
    let mut setup = Client::login(server.addr).await;
    for i in 1..=18 {
        let (flags, date, text) = if i == 12 {
            (
                "(\\Seen)",
                "\"17-Jul-1996 02:44:25 -0700\"",
                message.clone(),
            )
        } else {
            (
                "()",
                "\"01-Jan-2026 00:00:00 +0000\"",
                format!("Subject: {i}\r\n\r\nx\r\n"),
            )
        };
        let reply = setup
            .run_literal(&format!("APPEND INBOX {flags} {date}"), &text)
            .await;
        assert!(reply.contains(" OK "), "{reply}");
    }

    let (mut client, greeting) = Client::connect(server.addr).await;
    assert!(
        greeting.starts_with("* OK [CAPABILITY IMAP4rev1 IMAP4rev2 "),
        "{greeting}"
    );
    let reply = client
        .run_as(
            "A001",
            &format!("LOGIN ana@example.org {}", test_password()),
        )
        .await;
    assert!(reply.contains("A001 OK "), "{reply}");
    let reply = client.run_as("babc", "ENABLE IMAP4rev2").await;
    assert_eq!(reply, "* ENABLED IMAP4rev2\r\nbabc OK ENABLE completed\r\n");
    let reply = client.run_as("a002", "select inbox").await;
    let uidvalidity = uidvalidity(&server, "INBOX").await;
    let highest = number_after(&reply, "[HIGHESTMODSEQ ");
    assert_eq!(
        reply,
        format!(
            "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n\
             * OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)] stored\r\n\
             * 18 EXISTS\r\n\
             * LIST (\\HasNoChildren \\Subscribed) \"/\" \"INBOX\"\r\n\
             * OK [UIDVALIDITY {uidvalidity}] stable\r\n\
             * OK [UIDNEXT 19] next\r\n\
             * OK [HIGHESTMODSEQ {highest}] highest\r\n\
             a002 OK [READ-WRITE] SELECT completed\r\n"
        )
    );
    let reply = client.run_as("a003", "fetch 12 full").await;
    assert_eq!(
        reply,
        "* 12 FETCH (FLAGS (\\Seen) INTERNALDATE \"17-Jul-1996 09:44:25 +0000\" \
         RFC822.SIZE 3370 ENVELOPE (\"Wed, 17 Jul 1996 02:23:25 -0700 (PDT)\" \
         \"IMAP4rev2 WG mtg summary and minutes\" \
         ((\"Terry Gray\" NIL \"gray\" \"cac.washington.edu\")) \
         ((\"Terry Gray\" NIL \"gray\" \"cac.washington.edu\")) \
         ((\"Terry Gray\" NIL \"gray\" \"cac.washington.edu\")) \
         ((NIL NIL \"imap\" \"cac.washington.edu\")) \
         ((NIL NIL \"minutes\" \"CNRI.Reston.VA.US\")\
         (\"John Klensin\" NIL \"KLENSIN\" \"MIT.EDU\")) NIL NIL \
         \"<B27397-0100000@cac.washington.edu>\") \
         BODY (\"text\" \"plain\" (\"charset\" \"US-ASCII\") NIL NIL \"7bit\" 3028 92))\r\n\
         a003 OK FETCH completed\r\n"
    );
    // The message is already \\Seen; the FLAGS a non-PEEK BODY[] brings
    // along (6.4.5) says so.
    let reply = client.run_bytes_as("a004", "fetch 12 body[header]").await;
    assert_eq!(
        shown(&reply),
        format!(
            "* 12 FETCH (BODY[HEADER] {{342}}\r\n{RFC9051_HEADER} FLAGS (\\Seen))\r\n\
             a004 OK FETCH completed\r\n"
        )
    );
    let reply = client.run_as("a005", "store 12 +flags \\deleted").await;
    assert_eq!(
        reply,
        "* 12 FETCH (FLAGS (\\Seen \\Deleted))\r\na005 OK STORE completed\r\n"
    );
    // Beyond the sample: IMAP4rev2's SEARCH answer is ESEARCH.
    let reply = client.run_as("a0051", "search deleted").await;
    assert_eq!(
        reply,
        "* ESEARCH (TAG \"a0051\") ALL 12\r\na0051 OK SEARCH completed\r\n"
    );
    let reply = client.run_as("a006", "logout").await;
    assert_eq!(reply, "* BYE logging out\r\na006 OK LOGOUT completed\r\n");
}

/// The notes folder (docs/virtual-folders.md): IMAP clients read, flag,
/// move out of and delete notes, and put nothing in it or under it.
#[tokio::test(flavor = "multi_thread")]
async fn the_notes_folder_takes_nothing_over_imap() {
    let server = start(true).await;
    server
        .pg
        .insert_grant(server.account.id, "https://c.example/c.json", "Claude", "g")
        .await;
    let author = rp_mail::note::NoteAuthor {
        grant_id: "g",
        client_id: "https://c.example/c.json",
        client_name: "Claude",
    };
    let input = rp_mail::note::NoteInput {
        kind: "brief".into(),
        title: "Meeting with Acme".into(),
        body: "What to know".into(),
        ..Default::default()
    };
    let written = server
        .mail
        .write_note(&server.account, author, input, 1_796_000_000)
        .await
        .unwrap();
    assert!(matches!(
        written,
        rp_mail::note::NoteWritten::Written { .. }
    ));
    let mut client = select_with_message(&server).await;

    client.run("CREATE Work").await;
    let list = client.run("LIST \"\" \"IA*\"").await;
    assert!(list.contains("\"IA\""), "{list}");
    let cannot = "NO [CANNOT] only an assistant's notes go in the notes folder";
    for command in [
        "APPEND IA {5+}\r\nhello".to_owned(),
        "COPY 1 IA".to_owned(),
        "MOVE 1 IA".to_owned(),
        "CREATE IA/Sub".to_owned(),
        "RENAME Work IA/Work".to_owned(),
    ] {
        let reply = client.run(&command).await;
        assert!(reply.contains(cannot), "{command}: {reply}");
    }
    let reply = client.run("RENAME IA Other").await;
    assert!(reply.contains("NO [CANNOT]"), "{reply}");

    // Reading, flagging and moving out work as anywhere.
    let reply = client.run("SELECT IA").await;
    assert!(reply.contains("* 1 EXISTS"), "{reply}");
    let reply = client.run("FETCH 1 (FLAGS ENVELOPE)").await;
    assert!(reply.contains("$brief"), "{reply}");
    assert!(reply.contains("[Brief] Meeting with Acme"), "{reply}");
    assert!(reply.contains("assistant"), "{reply}");
    let reply = client.run("STORE 1 +FLAGS (\\Flagged)").await;
    assert!(reply.contains(" OK "), "{reply}");
    let reply = client.run("MOVE 1 Archive").await;
    assert!(reply.contains(" OK "), "{reply}");
    // The folder may go; the next note makes it again.
    client.run("SELECT INBOX").await;
    let reply = client.run("DELETE IA").await;
    assert!(reply.contains(" OK "), "{reply}");
}

/// The labels of the spam feedback rows queued so far, with the role of
/// the mailbox each came from.
async fn feedback_rows(server: &Server) -> Vec<(String, Option<String>)> {
    server
        .store
        .spam()
        .open_spam_feedback(100)
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.label, r.mailbox_role))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn moving_into_and_out_of_junk_queues_spam_feedback() {
    let server = start(true).await;
    server.mail.enable_spam_learning();
    deliver(&server, 3).await;
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    // Flags alone teach nothing: a client's own filter sets $Junk.
    let reply = client.run("STORE 1 +FLAGS ($Junk)").await;
    assert!(reply.contains(" OK "), "{reply}");
    assert!(feedback_rows(&server).await.is_empty());

    let reply = client.run("UID MOVE 1 Junk").await;
    assert!(reply.contains("OK MOVE completed"), "{reply}");
    assert_eq!(
        feedback_rows(&server).await,
        [("spam".to_owned(), Some("inbox".to_owned()))]
    );
    // COPY into Junk is the same lesson.
    let reply = client.run("COPY 1 Junk").await;
    assert!(reply.contains("OK [COPYUID"), "{reply}");
    assert_eq!(feedback_rows(&server).await.len(), 2);

    // Out of Junk into the INBOX: ham. Into Trash: nothing.
    client.run("SELECT Junk").await;
    let reply = client.run("UID MOVE 1 INBOX").await;
    assert!(reply.contains("OK MOVE completed"), "{reply}");
    let rows = feedback_rows(&server).await;
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[2], ("ham".to_owned(), Some("junk".to_owned())));
    let reply = client.run("MOVE 1 Trash").await;
    assert!(reply.contains("OK MOVE completed"), "{reply}");
    assert_eq!(feedback_rows(&server).await.len(), 3);

    // From Trash into Junk: nothing either; and moves elsewhere neither.
    client.run("SELECT Trash").await;
    let reply = client.run("MOVE 1 Junk").await;
    assert!(reply.contains("OK MOVE completed"), "{reply}");
    client.run("SELECT INBOX").await;
    let reply = client.run("MOVE 1 Archive").await;
    assert!(reply.contains("OK MOVE completed"), "{reply}");
    assert_eq!(feedback_rows(&server).await.len(), 3);

    // The rows name the emails that moved.
    let rows = server.store.spam().open_spam_feedback(100).await.unwrap();
    let junk = server
        .mail
        .mailbox(server.account.id, "Junk")
        .await
        .unwrap()
        .unwrap();
    let in_junk = server
        .mail
        .messages(server.account.id, junk.id)
        .await
        .unwrap();
    assert!(in_junk.iter().any(|m| m.email_id == rows[1].email));
}

/// No node runs the classifiers' worker: nothing is queued, so nothing
/// piles up (docs/spam-engine.md 8).
#[tokio::test(flavor = "multi_thread")]
async fn moving_into_junk_queues_nothing_while_learning_is_off() {
    let server = start(true).await;
    deliver(&server, 2).await;
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    let reply = client.run("UID MOVE 1 Junk").await;
    assert!(reply.contains("OK MOVE completed"), "{reply}");
    let reply = client.run("UID COPY 2 Junk").await;
    assert!(reply.contains("OK [COPYUID"), "{reply}");
    assert!(feedback_rows(&server).await.is_empty());
}

// QUOTA (RFC 9208; docs/quota.md 4).

/// Sets the account's limit, as an administrator does.
async fn set_limit(server: &Server, limit: Option<u64>) {
    let update = rp_store::AccountUpdate {
        quota_bytes: Some(limit),
        ..Default::default()
    };
    server
        .store
        .update_account(server.account.id, update)
        .await
        .unwrap();
}

async fn quota_of(server: &Server) -> rp_mail::Quota {
    server.mail.quota(server.account.id).await.unwrap()
}

/// What RFC 9208 8 asks: nothing about quotas before authentication.
#[tokio::test(flavor = "multi_thread")]
async fn quota_commands_need_authentication() {
    let server = start(true).await;
    set_limit(&server, Some(10 * 1024)).await;
    let (mut client, _) = Client::connect(server.addr).await;
    for command in [
        "GETQUOTA \"\"",
        "GETQUOTAROOT INBOX",
        "SETQUOTA \"\" (STORAGE 1)",
    ] {
        let reply = client.run(command).await;
        assert!(reply.starts_with("t"), "{command}: {reply}");
        assert!(
            reply.contains(" NO authenticate first"),
            "{command}: {reply}"
        );
        assert!(!reply.contains("QUOTA"), "{command}: {reply}");
    }
    assert_eq!(quota_of(&server).await.limit, Some(10 * 1024));
}

/// One root, `""`, for every mailbox of a limited account, existing or
/// not, with the name echoed as the session writes names.
#[tokio::test(flavor = "multi_thread")]
async fn getquotaroot_names_the_root_of_a_limited_account() {
    let server = start(true).await;
    deliver(&server, 1).await;
    let used = quota_of(&server).await.used;
    assert_eq!(used, MESSAGE.len() as u64);
    // 10 KiB and one octet: the limit rounds down to 10.
    set_limit(&server, Some(10 * 1024 + 1)).await;
    let line = format!("* QUOTA \"\" (STORAGE {} 10)\r\n", used.div_ceil(1024));
    let mut client = Client::login(server.addr).await;
    let reply = client.run("GETQUOTAROOT inbox").await;
    assert_eq!(
        reply,
        format!("* QUOTAROOT \"INBOX\" \"\"\r\n{line}t2 OK GETQUOTAROOT completed\r\n")
    );
    // A mailbox that does not exist, named in modified UTF-7 by an
    // IMAP4rev1 client and echoed the same way.
    let reply = client.run("GETQUOTAROOT \"Nada/Aqu&AO0-\"").await;
    assert_eq!(
        reply,
        format!("* QUOTAROOT \"Nada/Aqu&AO0-\" \"\"\r\n{line}t3 OK GETQUOTAROOT completed\r\n")
    );
    assert!(
        server
            .mail
            .mailbox(server.account.id, "Nada/Aquí")
            .await
            .unwrap()
            .is_none()
    );
    // In UTF-8 once the client enables IMAP4rev2.
    client.run("ENABLE IMAP4rev2").await;
    let reply = client.run("GETQUOTAROOT \"Nada/Aquí\"").await;
    assert_eq!(
        reply,
        format!("* QUOTAROOT \"Nada/Aquí\" \"\"\r\n{line}t5 OK GETQUOTAROOT completed\r\n")
    );
    let reply = client.run("GETQUOTAROOT \"A&B\"").await;
    assert!(reply.starts_with("* QUOTAROOT \"A&B\" \"\"\r\n"), "{reply}");
}

/// An unlimited account has no root: GETQUOTAROOT names none and GETQUOTA
/// finds none.
#[tokio::test(flavor = "multi_thread")]
async fn an_unlimited_account_has_no_quota_root() {
    let server = start(true).await;
    deliver(&server, 1).await;
    assert_eq!(quota_of(&server).await.limit, None);
    let mut client = Client::login(server.addr).await;
    let reply = client.run("GETQUOTAROOT INBOX").await;
    assert_eq!(
        reply,
        "* QUOTAROOT \"INBOX\"\r\nt2 OK GETQUOTAROOT completed\r\n"
    );
    let reply = client.run("GETQUOTA \"\"").await;
    assert_eq!(reply, "t3 NO [NONEXISTENT] no such quota root\r\n");
    // A limit set while the session is open is seen at once, and taking
    // it away again leaves no root.
    set_limit(&server, Some(1 << 20)).await;
    let reply = client.run("GETQUOTA \"\"").await;
    assert!(
        reply.starts_with("* QUOTA \"\" (STORAGE 1 1024)\r\n"),
        "{reply}"
    );
    set_limit(&server, None).await;
    let reply = client.run("GETQUOTAROOT INBOX").await;
    assert!(!reply.contains("* QUOTA "), "{reply}");
}

/// GETQUOTA answers only for `""`; usage rounds up and the limit down,
/// in 1024-octet units.
#[tokio::test(flavor = "multi_thread")]
async fn getquota_answers_the_one_root_rounded() {
    let server = start(true).await;
    set_limit(&server, Some(1023)).await;
    let mut client = Client::login(server.addr).await;
    let reply = client.run("GETQUOTA \"\"").await;
    assert_eq!(
        reply,
        "* QUOTA \"\" (STORAGE 0 0)\r\nt2 OK GETQUOTA completed\r\n"
    );
    // One octet is one unit of usage; 1023 octets of limit are none.
    let reply = client.run_literal("APPEND INBOX", "x").await;
    assert!(reply.contains(" OK [APPENDUID"), "{reply}");
    assert_eq!(
        quota_of(&server).await,
        rp_mail::Quota {
            used: 1,
            limit: Some(1023)
        }
    );
    let reply = client.run("GETQUOTA \"\"").await;
    assert!(
        reply.starts_with("* QUOTA \"\" (STORAGE 1 0)\r\n"),
        "{reply}"
    );
    set_limit(&server, Some(2048)).await;
    let reply = client.run("GETQUOTA \"\"").await;
    assert!(
        reply.starts_with("* QUOTA \"\" (STORAGE 1 2)\r\n"),
        "{reply}"
    );
    for root in ["x", "INBOX", "\"#user/ana\"", "\" \""] {
        let reply = client.run(&format!("GETQUOTA {root}")).await;
        assert!(
            reply.starts_with("t") && reply.contains(" NO [NONEXISTENT] "),
            "{root}: {reply}"
        );
        assert!(!reply.contains("* QUOTA"), "{root}: {reply}");
    }
}

/// No QUOTASET: limits are an administrator's.
#[tokio::test(flavor = "multi_thread")]
async fn setquota_is_refused() {
    let server = start(true).await;
    set_limit(&server, Some(4096)).await;
    let mut client = Client::login(server.addr).await;
    for command in [
        "SETQUOTA \"\" (STORAGE 999999)",
        "SETQUOTA \"\" ()",
        "SETQUOTA x (STORAGE 1)",
    ] {
        let reply = client.run(command).await;
        assert!(reply.contains(" NO [NOPERM] "), "{command}: {reply}");
        assert!(!reply.contains("* QUOTA"), "{command}: {reply}");
    }
    assert_eq!(quota_of(&server).await.limit, Some(4096));
}

/// STATUS DELETED-STORAGE (RFC 9208 5.1): the sizes of the messages with
/// `\Deleted` in that mailbox, alone and in LIST-STATUS. `\Deleted` is
/// per mailbox, so a message in two mailboxes counts only where it has
/// the flag.
#[tokio::test(flavor = "multi_thread")]
async fn status_deleted_storage_sums_the_deleted_messages() {
    let server = start(true).await;
    for body in ["a", "bb", "cccc"] {
        deliver_from(&server, "eva@example.net", body).await;
    }
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    let reply = client.run("FETCH 1:* RFC822.SIZE").await;
    let sizes: Vec<u64> = reply
        .lines()
        .filter_map(|line| line.split("RFC822.SIZE ").nth(1))
        .map(|size| size.trim_end_matches(')').parse().unwrap())
        .collect();
    assert_eq!(sizes.len(), 3, "{reply}");
    let reply = client.run("STATUS INBOX (DELETED-STORAGE)").await;
    assert!(
        reply.contains("* STATUS \"INBOX\" (DELETED-STORAGE 0)\r\n"),
        "{reply}"
    );
    client.run("STORE 1,3 +FLAGS.SILENT (\\Deleted)").await;
    let reply = client
        .run("STATUS INBOX (DELETED DELETED-STORAGE MESSAGES)")
        .await;
    assert!(
        reply.contains(&format!(
            "* STATUS \"INBOX\" (DELETED 2 DELETED-STORAGE {} MESSAGES 3)\r\n",
            sizes[0] + sizes[2]
        )),
        "{reply}"
    );
    // Message 2 goes to Archive too, then gets `\Deleted` in INBOX only.
    client.run("COPY 2 Archive").await;
    client.run("STORE 2 +FLAGS.SILENT (\\Deleted)").await;
    let total = sizes.iter().sum::<u64>();
    let reply = client
        .run("LIST \"\" * RETURN (STATUS (DELETED-STORAGE SIZE))")
        .await;
    assert!(
        reply.contains(&format!(
            "* STATUS \"INBOX\" (DELETED-STORAGE {total} SIZE {total})\r\n"
        )),
        "{reply}"
    );
    assert!(
        reply.contains(&format!(
            "* STATUS \"Archive\" (DELETED-STORAGE 0 SIZE {})\r\n",
            sizes[1]
        )),
        "{reply}"
    );
    client.run("EXPUNGE").await;
    let reply = client.run("STATUS INBOX (DELETED-STORAGE)").await;
    assert!(
        reply.contains("* STATUS \"INBOX\" (DELETED-STORAGE 0)\r\n"),
        "{reply}"
    );
    // And for an IMAP4rev2 client.
    client.run("ENABLE IMAP4rev2").await;
    client.run("SELECT Archive").await;
    client.run("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    let reply = client.run("STATUS Archive (DELETED-STORAGE)").await;
    assert!(
        reply.contains(&format!(
            "* STATUS \"Archive\" (DELETED-STORAGE {})\r\n",
            sizes[1]
        )),
        "{reply}"
    );
}

/// The counters a refused write must leave as they were.
async fn mailbox_state(client: &mut Client, mailbox: &str) -> String {
    let reply = client
        .run(&format!("STATUS {mailbox} (MESSAGES UIDNEXT SIZE)"))
        .await;
    reply.lines().next().unwrap().to_owned()
}

/// APPEND over the quota is NO [OVERQUOTA] and changes nothing: no
/// message, no UID, no usage, nothing for a session that has the mailbox
/// selected. With flags and keywords too, which are set after the message
/// exists.
#[tokio::test(flavor = "multi_thread")]
async fn append_over_quota_is_refused_and_changes_nothing() {
    let server = start(true).await;
    deliver(&server, 1).await;
    let used = quota_of(&server).await.used;
    // Room for 9 octets: a 10-octet message does not fit, a 9-octet one
    // does, exactly.
    set_limit(&server, Some(used + 9)).await;
    let mut watcher = Client::login(server.addr).await;
    watcher.run("SELECT INBOX").await;
    let mut client = Client::login(server.addr).await;
    let before = mailbox_state(&mut client, "INBOX").await;
    for head in [
        "APPEND INBOX",
        "APPEND INBOX (\\Seen \\Deleted $Label)",
        "APPEND INBOX () \"01-Jan-2026 00:00:00 +0000\"",
    ] {
        let reply = client.run_literal(head, "0123456789").await;
        assert!(
            reply.ends_with(" NO [OVERQUOTA] mailbox full\r\n"),
            "{head}: {reply}"
        );
        assert_eq!(mailbox_state(&mut client, "INBOX").await, before);
        assert_eq!(quota_of(&server).await.used, used);
    }
    let reply = watcher.run("NOOP").await;
    assert_eq!(reply, "t3 OK done completed\r\n");
    // What fits still goes in.
    let reply = client.run_literal("APPEND INBOX", "012345678").await;
    assert!(reply.contains(" OK [APPENDUID"), "{reply}");
    assert_eq!(quota_of(&server).await.used, used + 9);
    // A limit of 0 refuses everything; a limit below usage is allowed.
    set_limit(&server, Some(0)).await;
    let reply = client.run_literal("APPEND Archive", "x").await;
    assert!(
        reply.ends_with(" NO [OVERQUOTA] mailbox full\r\n"),
        "{reply}"
    );
}

/// COPY that has to make new emails (into a mailbox that holds them
/// already) is refused whole when they do not all fit, even if some
/// would. COPY into another mailbox adds no usage (rule 1), so it works
/// over the quota.
#[tokio::test(flavor = "multi_thread")]
async fn copy_over_quota_is_refused_whole() {
    let server = start(true).await;
    deliver(&server, 2).await;
    let used = quota_of(&server).await.used;
    let size = MESSAGE.len() as u64;
    // Room for one more copy, not two.
    set_limit(&server, Some(used + size)).await;
    let mut watcher = Client::login(server.addr).await;
    watcher.run("SELECT INBOX").await;
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    let before = mailbox_state(&mut client, "INBOX").await;
    for command in ["COPY 1:2 INBOX", "UID COPY 1:* INBOX"] {
        let reply = client.run(command).await;
        assert!(
            reply.ends_with(" NO [OVERQUOTA] mailbox full\r\n"),
            "{command}: {reply}"
        );
        assert!(!reply.contains("EXISTS"), "{command}: {reply}");
        assert_eq!(mailbox_state(&mut client, "INBOX").await, before);
        assert_eq!(quota_of(&server).await.used, used);
    }
    let reply = watcher.run("NOOP").await;
    assert_eq!(reply, "t3 OK done completed\r\n");
    // One fits, exactly.
    let reply = client.run("COPY 2 INBOX").await;
    assert!(reply.contains(" OK [COPYUID "), "{reply}");
    assert!(reply.contains("* 3 EXISTS"), "{reply}");
    assert_eq!(quota_of(&server).await.used, used + size);
    // Far over the quota, a copy into another mailbox is still one email.
    set_limit(&server, Some(0)).await;
    let reply = client.run("COPY 1:3 Archive").await;
    assert!(reply.contains(" OK [COPYUID "), "{reply}");
    assert_eq!(quota_of(&server).await.used, used + size);
    // But not a second one into the same mailbox.
    let reply = client.run("COPY 1 Archive").await;
    assert!(
        reply.ends_with(" NO [OVERQUOTA] mailbox full\r\n"),
        "{reply}"
    );
}

/// Taking things away always works, however far over the quota the
/// account is (docs/quota.md 1, rule 7): STORE, MOVE, EXPUNGE, and the
/// mailbox's deletion.
#[tokio::test(flavor = "multi_thread")]
async fn store_move_and_expunge_work_over_quota() {
    let server = start(true).await;
    deliver(&server, 3).await;
    let used = quota_of(&server).await.used;
    set_limit(&server, Some(0)).await;
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    let reply = client.run("STORE 1 +FLAGS (\\Seen \\Flagged $Label)").await;
    assert!(reply.contains(" OK "), "{reply}");
    let reply = client.run("UID MOVE 2 Archive").await;
    assert!(reply.contains("* OK [COPYUID "), "{reply}");
    assert!(reply.contains(" OK MOVE completed"), "{reply}");
    // A message moved into a mailbox that holds it already.
    client.run("SELECT Archive").await;
    client.run("COPY 1 INBOX").await;
    let reply = client.run("MOVE 1 INBOX").await;
    assert!(reply.contains(" OK MOVE completed"), "{reply}");
    client.run("SELECT INBOX").await;
    let reply = client.run("STORE 1:* +FLAGS.SILENT (\\Deleted)").await;
    assert!(reply.contains(" OK "), "{reply}");
    let reply = client.run("EXPUNGE").await;
    assert!(reply.contains(" OK "), "{reply}");
    assert!(reply.contains(" EXPUNGE\r\n"), "{reply}");
    assert_eq!(quota_of(&server).await.used, 0, "was {used}");
    let reply = client.run("GETQUOTA \"\"").await;
    assert!(
        reply.starts_with("* QUOTA \"\" (STORAGE 0 0)\r\n"),
        "{reply}"
    );
}

/// `depth` multiparts, each inside the one before, as in the report of a
/// message that ended every session that fetched it.
fn deep(depth: usize) -> Vec<u8> {
    let part = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n";
    format!("Subject: hondo\r\n{}", part.repeat(depth)).into_bytes()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deeply_nested_message_is_fetched_and_searched() {
    let server = start(true).await;
    let depths = [61, 62, 63, 64, 65, 500];
    for depth in depths {
        server
            .mail
            .deliver(&server.account, Arc::new(deep(depth)))
            .await
            .unwrap();
    }
    let mut client = Client::login(server.addr).await;
    client.run("SELECT INBOX").await;
    let reply = client.run("UID FETCH 1:* (ENVELOPE BODYSTRUCTURE)").await;
    assert!(
        reply.contains(" OK UID FETCH") || reply.contains(" OK FETCH"),
        "{reply}"
    );
    assert_eq!(reply.matches("\"hondo\"").count(), depths.len(), "{reply}");
    let reply = client.run("SEARCH TEXT hondo").await;
    assert!(reply.contains("* SEARCH 1 2 3 4 5 6\r\n"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_that_cannot_be_read_does_not_end_the_session() {
    let server = start(true).await;
    let mut client = select_with_message(&server).await;
    server
        .mail
        .deliver(&server.account, Arc::new(deep(1)))
        .await
        .unwrap();
    server
        .pg
        .execute_sql("UPDATE email SET meta = '{' WHERE meta LIKE '%hondo%'")
        .await;
    client.run("NOOP").await;
    // The other message is answered, and the client hears of the failure.
    let reply = client.run("FETCH 1:2 (ENVELOPE)").await;
    assert!(reply.contains("* 1 FETCH (ENVELOPE"), "{reply}");
    assert!(!reply.contains("* 2 FETCH"), "{reply}");
    assert!(reply.contains(" NO [SERVERBUG]"), "{reply}");
    // What does not need the metadata still works.
    let reply = client.run("FETCH 2 (UID FLAGS RFC822.SIZE)").await;
    assert!(reply.contains("* 2 FETCH"), "{reply}");
    assert!(reply.contains(" OK "), "{reply}");
    // No result that leaves it out in silence, and nothing saved from it.
    client.run("SEARCH RETURN (SAVE) ALL").await;
    let reply = client.run("SEARCH RETURN (SAVE) SUBJECT Hola").await;
    assert!(reply.contains(" NO [SERVERBUG]"), "{reply}");
    let reply = client.run("FETCH $ (UID)").await;
    assert!(!reply.contains("* 1 FETCH"), "{reply}");
    assert!(client.run("NOOP").await.contains(" OK "));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_whose_blob_is_damaged_does_not_end_the_session() {
    fn files(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files(&path, found);
            } else {
                found.push(path);
            }
        }
    }
    let server = start(true).await;
    let mut client = select_with_message(&server).await;
    let mut before = Vec::new();
    files(server._dir.path(), &mut before);
    server
        .mail
        .deliver(&server.account, Arc::new(deep(1)))
        .await
        .unwrap();
    let mut after = Vec::new();
    files(server._dir.path(), &mut after);
    after.retain(|path| !before.contains(path));
    assert_eq!(after.len(), 1);
    std::fs::write(&after[0], b"damaged").unwrap();
    client.run("NOOP").await;
    let reply = client.run("FETCH 1:2 (BODY.PEEK[])").await;
    assert!(reply.contains("* 1 FETCH (BODY[]"), "{reply}");
    assert!(!reply.contains("* 2 FETCH"), "{reply}");
    assert!(reply.contains(" NO [SERVERBUG]"), "{reply}");
    let reply = client.run("SEARCH BODY primero").await;
    assert!(!reply.contains("* SEARCH"), "{reply}");
    assert!(reply.contains(" NO [SERVERBUG]"), "{reply}");
    // Its metadata is whole.
    let reply = client.run("FETCH 2 (ENVELOPE)").await;
    assert!(reply.contains("hondo"), "{reply}");
}

fn strict_access(per_user: u32) -> Access {
    Access::new(AccessPolicy {
        failed_per_user: per_user,
        ..AccessPolicy::default()
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_logins_count_across_connections() {
    let server = start_with(true, |config| config.access = strict_access(2)).await;
    // One wrong password on each of two connections: neither reaches the
    // three a single connection is allowed.
    for _ in 0..2 {
        let (mut client, _) = Client::connect(server.addr).await;
        let reply = client.run("LOGIN ana@example.org mala").await;
        assert!(reply.contains("NO [AUTHENTICATIONFAILED]"), "{reply}");
    }
    // Now even the right password is not checked, and the connection ends.
    let (mut client, _) = Client::connect(server.addr).await;
    let reply = client
        .run(&format!("LOGIN ana@example.org {}", test_password()))
        .await;
    assert!(reply.contains("NO [LIMIT]"), "{reply}");
    let mut rest = String::new();
    client.io.read_to_string(&mut rest).await.unwrap();
    assert!(rest.contains("* BYE"), "{rest}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_right_password_forgives_earlier_failures() {
    let server = start_with(true, |config| config.access = strict_access(2)).await;
    for _ in 0..3 {
        let (mut client, _) = Client::connect(server.addr).await;
        let reply = client.run("LOGIN ana@example.org mala").await;
        assert!(reply.contains("NO [AUTHENTICATIONFAILED]"), "{reply}");
        Client::login(server.addr).await;
    }
    // Many logins at the same moment are all let in.
    let logins: Vec<_> = (0..8)
        .map(|_| tokio::spawn(Client::login(server.addr)))
        .collect();
    for login in logins {
        login.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn one_client_holds_only_its_share_of_connections() {
    let server = start_with(true, |config| {
        let mut policy = AccessPolicy::default();
        policy.connections.imap = 2;
        config.access = Access::new(policy);
    })
    .await;
    let (first, greeting) = Client::connect(server.addr).await;
    assert!(greeting.starts_with("* OK"), "{greeting}");
    let (_second, _) = Client::connect(server.addr).await;
    let (_, refused) = Client::connect(server.addr).await;
    assert_eq!(refused, "* BYE too many connections\r\n");
    // A connection that ends gives its place back.
    drop(first);
    let mut greeting = String::new();
    for _ in 0..50 {
        (_, greeting) = Client::connect(server.addr).await;
        if greeting.starts_with("* OK") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(greeting.starts_with("* OK"), "{greeting}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_does_not_log_in_is_closed_soon() {
    let server = start_with(true, |config| {
        config.login_timeout = Duration::from_millis(200);
    })
    .await;
    let (mut idle, _) = Client::connect(server.addr).await;
    let mut logged_in = Client::login(server.addr).await;
    let mut rest = String::new();
    idle.io.read_to_string(&mut rest).await.unwrap();
    assert_eq!(rest, "* BYE idle timeout\r\n");
    // Logged in, the usual idle timeout applies instead.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(logged_in.run("NOOP").await.contains(" OK "));
}

#[tokio::test(flavor = "multi_thread")]
async fn logins_that_could_not_be_checked_are_not_failures() {
    let server = start_with(true, |config| config.access = strict_access(2)).await;
    server.pg.break_logins(true).await;
    for _ in 0..4 {
        let (mut client, _) = Client::connect(server.addr).await;
        let reply = client.run("LOGIN ana@example.org mala").await;
        assert!(reply.contains(" NO "), "{reply}");
    }
    server.pg.break_logins(false).await;
    Client::login(server.addr).await;
}

/// Ends the test when the server should have closed the connection.
async fn rest(io: &mut (impl AsyncReadExt + Unpin)) -> String {
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(10), io.read_to_end(&mut rest));
    read.await.expect("the connection is still open").unwrap();
    String::from_utf8(rest).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_time_before_login_is_for_each_whole_command() {
    let server = start_with(true, |config| config.login_timeout = Duration::from_secs(1)).await;
    // Commands in time keep the connection, for longer than one may take.
    let (mut client, _) = Client::connect(server.addr).await;
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(client.run("NOOP").await.contains(" OK "));
    }
    // One that comes a byte at a time does not.
    let (read, mut write) = client.io.into_inner().into_split();
    let mut read = BufReader::new(read);
    let trickle = async {
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = write.write_all(b"a").await;
        }
        panic!("the command may take for ever");
    };
    let mut line = String::new();
    tokio::select! {
        read = read.read_line(&mut line) => { read.unwrap(); }
        () = trickle => {}
    }
    assert_eq!(line, "* BYE idle timeout\r\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_reads_nothing_gives_its_slot_back() {
    let server = start_with(true, |config| {
        let mut policy = AccessPolicy::default();
        policy.connections.imap = 1;
        config.access = Access::new(policy);
        config.login_timeout = Duration::from_millis(300);
    })
    .await;
    let (client, _) = Client::connect(server.addr).await;
    let (_unread, mut write) = client.io.into_inner().into_split();
    let commands = "a CAPABILITY\r\n".repeat(400_000);
    let flood = tokio::spawn(async move {
        let _ = write.write_all(commands.as_bytes()).await;
        // Neither reading nor closing.
        std::future::pending::<()>().await;
    });
    let mut greeting = String::new();
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        (_, greeting) = Client::connect(server.addr).await;
        if greeting.starts_with("* OK") {
            break;
        }
    }
    assert!(greeting.starts_with("* OK"), "{greeting}");
    flood.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_silent_in_the_tls_handshake_is_closed() {
    let quick = |config: &mut Config| {
        config.tls = Some(tls_acceptor());
        config.login_timeout = Duration::from_millis(300);
    };
    let server = start_with(true, quick).await;
    let (mut client, _) = Client::connect(server.addr).await;
    assert!(client.run("STARTTLS").await.contains(" OK "));
    rest(&mut client.io).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = Config::new();
    quick(&mut config);
    tokio::spawn(serve(listener, server.mail.clone(), config, true));
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    assert_eq!(rest(&mut tcp).await, "");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_continuation_gives_its_command_no_more_time() {
    for command in ["a LOGIN {15}\r\n", "a AUTHENTICATE PLAIN\r\n"] {
        let limit = Duration::from_secs(4);
        let server = start_with(true, |config| config.login_timeout = limit).await;
        let (mut client, _) = Client::connect(server.addr).await;
        let started = Instant::now();
        tokio::time::sleep(Duration::from_secs(2)).await;
        let io = client.io.get_mut();
        io.write_all(command.as_bytes()).await.unwrap();
        let mut line = String::new();
        client.io.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("+ "), "{line}");
        assert_eq!(rest(&mut client.io).await, "* BYE idle timeout\r\n");
        let took = started.elapsed();
        assert!(took < Duration::from_millis(5900), "{command}: {took:?}");
    }
}
