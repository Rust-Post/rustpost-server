use super::*;
use rm_blob::FsBlobStore;
use rm_store_sqlite::SqliteStore;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;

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
    addr: SocketAddr,
    account: Account,
}

async fn start(plaintext: bool) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(&dir.path().join("t.db")).await.unwrap();
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    let account = mail
        .create_user(org, "ana@example.org", "Ana", "s3creta".into())
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = Config::new();
    config.allow_plaintext_auth = plaintext;
    tokio::spawn(serve(listener, mail.clone(), config, false));
    Server {
        _dir: dir,
        mail,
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
        let reply = client.run("LOGIN ana@example.org s3creta").await;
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
    let reply = client.run("LOGIN ana@example.org s3creta").await;
    assert!(reply.contains("NO [PRIVACYREQUIRED]"), "{reply}");
    let reply = client
        .run(&format!("AUTHENTICATE PLAIN {}", sasl_plain("a", "b")))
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
    let credentials = sasl_plain("ana@example.org", "s3creta");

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
        reply.contains("FLAGS ()"),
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
        reply.contains("* 2 FETCH (FLAGS (\\Flagged \\Deleted) UID 2)"),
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
    assert!(reply.contains("NO [CANNOT]"), "{reply}");

    let reply = client.run("EXPUNGE").await;
    assert!(reply.contains("* 2 EXPUNGE"), "{reply}");
    let reply = client.run("UID SEARCH ALL").await;
    assert!(reply.contains("* SEARCH 1 3\r\n"), "{reply}");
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
    server
        .mail
        .create_user(
            server.account.org_id,
            "eva@example.org",
            "Eva",
            "otra".into(),
        )
        .await
        .unwrap();
    let (mut client, _) = Client::connect(server.addr).await;
    client.run("LOGIN eva@example.org otra").await;
    let reply = client.run("SELECT INBOX").await;
    assert!(reply.contains("* 0 EXISTS"), "{reply}");
}

#[test]
fn wildcards() {
    assert!(wildcard_match(b"*", b"a/b"));
    assert!(wildcard_match(b"a/%", b"a/b"));
    assert!(!wildcard_match(b"%", b"a/b"));
    assert!(wildcard_match(b"S%t", b"Sent"));
    assert!(!wildcard_match(b"Sent", b"Sent2"));
}
