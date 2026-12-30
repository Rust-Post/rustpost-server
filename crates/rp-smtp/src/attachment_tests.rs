//! Blocked attachment types on port 25 (docs/attachments.md rule 5): the
//! refusal at the end of DATA, and the split of recipients whose domains'
//! policies differ.

use super::*;
use base64::engine::general_purpose::STANDARD;
use rp_blob::FsBlobStore;
use rp_mail::attachments::AttachmentPolicyChange;
use rp_mail::trace::{Trace, TraceQuery};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;

struct Server {
    _dir: tempfile::TempDir,
    store: Arc<rp_store_postgres::PostgresStore>,
    mail: Mail,
    addr: SocketAddr,
}

/// `example.org` with ana, `other.org` with luis and an alias of ana,
/// `third.org` with eva; one organization.
async fn server() -> Server {
    server_with(Config::new("mx.example.org")).await
}

async fn server_with(config: Config) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(store.clone(), Arc::new(blobs));
    let org = mail.create_org("o").await.unwrap();
    for domain in ["example.org", "other.org", "third.org"] {
        mail.add_domain(org, domain).await.unwrap();
    }
    let mut ana = None;
    for address in ["ana@example.org", "luis@other.org", "eva@third.org"] {
        let account = mail
            .create_user(
                org,
                address,
                "x",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();
        ana.get_or_insert(account);
    }
    mail.add_alias("ana@other.org", ana.unwrap().id)
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, mail.clone(), config));
    Server {
        _dir: dir,
        store,
        mail,
        addr,
    }
}

struct Client(BufReader<TcpStream>);

impl Client {
    async fn connect(server: &Server) -> Self {
        let mut client = Self(BufReader::new(
            TcpStream::connect(server.addr).await.unwrap(),
        ));
        assert!(client.response().await.starts_with("220"));
        assert!(client.send("EHLO client.test\r\n").await.starts_with("250"));
        client
    }

    async fn response(&mut self) -> String {
        let mut all = String::new();
        loop {
            let mut line = String::new();
            self.0.read_line(&mut line).await.unwrap();
            all.push_str(&line);
            if line.as_bytes().get(3) != Some(&b'-') {
                return all;
            }
        }
    }

    async fn send(&mut self, text: &str) -> String {
        self.0.get_mut().write_all(text.as_bytes()).await.unwrap();
        self.response().await
    }

    /// RCPT TO, and the reply's code.
    async fn rcpt(&mut self, to: &str) -> String {
        let reply = self.send(&format!("RCPT TO:<{to}>\r\n")).await;
        reply.trim_end().to_owned()
    }

    async fn data(&mut self, message: &str) -> String {
        assert!(self.send("DATA\r\n").await.starts_with("354"));
        self.send(&format!("{message}.\r\n"))
            .await
            .trim_end()
            .to_owned()
    }
}

fn with_attachment(name: &str) -> String {
    with_body(name, b"MZ")
}

fn with_body(name: &str, body: &[u8]) -> String {
    format!(
        "From: x@remote.test\r\nTo: ana@example.org\r\nSubject: Invoice\r\n\
         MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
         --b\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n\
         --b\r\nContent-Type: application/octet-stream\r\n\
         Content-Disposition: attachment; filename=\"{name}\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--b--\r\n",
        STANDARD.encode(body)
    )
}

async fn set(mail: &Mail, domain: &str, extensions: &[&str]) {
    let revision = mail.attachment_policy(domain).await.unwrap().revision;
    mail.update_attachment_policy(
        domain,
        AttachmentPolicyChange {
            enabled: true,
            use_defaults: false,
            extensions: extensions.iter().map(|e| (*e).to_owned()).collect(),
            block_encrypted: false,
            expected_revision: revision,
            save_id: None,
        },
    )
    .await
    .unwrap();
}

async fn inbox_len(mail: &Mail, address: &str) -> usize {
    let account = mail.lookup_recipient(address).await.unwrap().unwrap();
    let inbox = mail.mailbox(account.id, "INBOX").await.unwrap().unwrap();
    mail.messages(account.id, inbox.id).await.unwrap().len()
}

async fn traces(mail: &Mail) -> Vec<Trace> {
    mail.flush_traces().await;
    let query = TraceQuery {
        limit: 100,
        ..Default::default()
    };
    let mut found = Vec::new();
    for summary in mail.search_traces(query).await.unwrap().items {
        found.push(mail.message_trace(&summary.id).await.unwrap().unwrap());
    }
    found
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_type_is_refused_at_data_and_nothing_is_stored() {
    let server = server().await;
    let mut c = Client::connect(&server).await;
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    assert!(c.rcpt("ana@example.org").await.starts_with("250"));
    let reply = c.data(&with_attachment("factura.pdf.exe")).await;
    assert_eq!(
        reply,
        "550 5.7.1 attachment type not allowed: factura.pdf.exe"
    );
    assert_eq!(inbox_len(&server.mail, "ana@example.org").await, 0);

    let all = traces(&server.mail).await;
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].summary.status, "rejected");
    let last = all[0].events.last().unwrap();
    let detail: serde_json::Value = serde_json::from_str(&last.detail).unwrap();
    assert_eq!(
        (last.kind.as_str(), detail),
        (
            "rejected",
            json!({ "stage": "data", "reason": "attachment",
                "reply": "550 5.7.1 attachment type not allowed: factura.pdf.exe" })
        )
    );

    // The session goes on; a clean message is accepted.
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    assert!(c.rcpt("ana@example.org").await.starts_with("250"));
    assert!(
        c.data(&with_attachment("factura.pdf"))
            .await
            .starts_with("250")
    );
    assert_eq!(inbox_len(&server.mail, "ana@example.org").await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn recipients_with_another_policy_wait_for_another_transaction() {
    let server = server().await;
    set(&server.mail, "other.org", &["pdf"]).await;
    let mut c = Client::connect(&server).await;
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    assert!(c.rcpt("ana@example.org").await.starts_with("250"));
    assert_eq!(
        c.rcpt("luis@other.org").await,
        "452 4.5.3 send this recipient in another message"
    );
    // The alias's domain counts, not its account's.
    assert!(c.rcpt("ana@other.org").await.starts_with("452 4.5.3"));
    // Same policy as the first: in.
    assert!(c.rcpt("eva@third.org").await.starts_with("250"));
    assert!(
        c.data(&with_attachment("factura.pdf"))
            .await
            .starts_with("250")
    );
    assert_eq!(inbox_len(&server.mail, "ana@example.org").await, 1);
    assert_eq!(inbox_len(&server.mail, "luis@other.org").await, 0);

    // The client sends the deferred one on its own: other.org's policy.
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    assert!(c.rcpt("luis@other.org").await.starts_with("250"));
    assert!(c.rcpt("ana@example.org").await.starts_with("452 4.5.3"));
    let reply = c.data(&with_attachment("factura.pdf")).await;
    assert_eq!(reply, "550 5.7.1 attachment type not allowed: factura.pdf");
    // RSET starts over: the first recipient decides again.
    c.send("RSET\r\n").await;
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    assert!(c.rcpt("ana@example.org").await.starts_with("250"));
    assert!(c.rcpt("ana@other.org").await.starts_with("452"));
}

#[tokio::test(flavor = "multi_thread")]
async fn policies_with_the_same_effect_share_a_transaction() {
    let server = server().await;
    // Stored as a custom list equal to the defaults, and as the defaults.
    set(
        &server.mail,
        "other.org",
        rp_mail::attachments::DEFAULT_BLOCKED,
    )
    .await;
    let mut c = Client::connect(&server).await;
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    for to in [
        "ana@example.org",
        "luis@other.org",
        "ana@other.org",
        "eva@third.org",
    ] {
        assert!(c.rcpt(to).await.starts_with("250"), "{to}");
    }
    // One copy for ana, whose two addresses were both named.
    assert!(c.data(&with_attachment("a.pdf")).await.starts_with("250"));
    assert_eq!(inbox_len(&server.mail, "ana@example.org").await, 1);
    assert_eq!(inbox_len(&server.mail, "luis@other.org").await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_policies_are_read_again_at_the_end_of_data() {
    let server = server().await;
    set(&server.mail, "example.org", &[]).await;
    let mut c = Client::connect(&server).await;
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    assert!(c.rcpt("ana@example.org").await.starts_with("250"));
    // Changed after RCPT: the end of DATA sees it.
    set(&server.mail, "example.org", &["exe"]).await;
    let reply = c.data(&with_attachment("run.exe")).await;
    assert_eq!(reply, "550 5.7.1 attachment type not allowed: run.exe");

    // And the other way round.
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    assert!(c.rcpt("ana@example.org").await.starts_with("250"));
    set(&server.mail, "example.org", &[]).await;
    assert!(c.data(&with_attachment("run.exe")).await.starts_with("250"));

    // An alias admitted after its account still has its domain read: a
    // change of other.org's policy alone refuses the message.
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    assert!(c.rcpt("ana@example.org").await.starts_with("250"));
    set(&server.mail, "other.org", &[]).await;
    assert!(c.rcpt("ana@other.org").await.starts_with("250"));
    set(&server.mail, "other.org", &["exe"]).await;
    let reply = c.data(&with_attachment("run.exe")).await;
    assert_eq!(reply, "550 5.7.1 attachment type not allowed: run.exe");
    assert_eq!(inbox_len(&server.mail, "ana@example.org").await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_attachment_that_cannot_be_checked_is_refused() {
    let server = server().await;
    let mut c = Client::connect(&server).await;
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    assert!(c.rcpt("ana@example.org").await.starts_with("250"));
    let reply = c.data(&with_body("a.zip", b"not a zip")).await;
    assert_eq!(reply, "550 5.7.1 attachment could not be checked: a.zip");
    assert_eq!(inbox_len(&server.mail, "ana@example.org").await, 0);
    // A domain whose policy refuses nothing does not look.
    set(&server.mail, "example.org", &[]).await;
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    assert!(c.rcpt("ana@example.org").await.starts_with("250"));
    assert!(
        c.data(&with_body("a.zip", b"not a zip"))
            .await
            .starts_with("250")
    );
}

/// The policies cannot be read: every answer is a temporary failure, and
/// nothing is stored.
#[tokio::test(flavor = "multi_thread")]
async fn a_policy_that_cannot_be_read_is_a_temporary_failure() {
    let server = server().await;
    let mut c = Client::connect(&server).await;
    // At the end of DATA.
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    assert!(c.rcpt("ana@example.org").await.starts_with("250"));
    server.store.break_attachment_policies().await;
    let reply = c.data(&with_attachment("factura.pdf")).await;
    assert_eq!(reply, "451 4.3.0 temporary failure");
    assert_eq!(inbox_len(&server.mail, "ana@example.org").await, 0);
    // The trace says why.
    let all = traces(&server.mail).await;
    let last = all[0].events.last().unwrap();
    let detail: serde_json::Value = serde_json::from_str(&last.detail).unwrap();
    assert_eq!(
        (last.kind.as_str(), detail),
        (
            "deferred",
            json!({ "reply": "451 4.3.0 temporary failure", "cause": "attachment_check_failed" })
        )
    );
    // At RCPT TO.
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    assert_eq!(
        c.rcpt("ana@example.org").await,
        "451 4.3.0 temporary failure"
    );
}

/// The reply is US-ASCII: a name's other characters are `?`.
#[tokio::test(flavor = "multi_thread")]
async fn the_reply_names_the_file_in_us_ascii() {
    let server = server().await;
    let mut c = Client::connect(&server).await;
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    assert!(c.rcpt("ana@example.org").await.starts_with("250"));
    let reply = c
        .data(&with_attachment("=?utf-8?q?R=C3=A9sum=C3=A9.exe?="))
        .await;
    assert_eq!(reply, "550 5.7.1 attachment type not allowed: R?sum?.exe");
}

/// With the spam filter on, the check reads the bytes stored (rule 12):
/// the filter strips a forged `Authentication-Results` of ours,
/// continuation and all, and the message, which names no file in its MIME
/// fields, is accepted and stored without the field.
#[tokio::test(flavor = "multi_thread")]
async fn the_filters_changes_are_in_the_bytes_checked() {
    let mut config = Config::new("mx.example.org");
    let filter = rp_antispam::Config::new("mx.example.org");
    let dns = rp_antispam::StaticDns::new();
    config.filter = Some(Arc::new(rp_antispam::Filter::new(
        filter,
        rp_antispam::Resolver::fixed(dns).unwrap(),
    )));
    let server = server_with(config).await;
    let message = "Authentication-Results: mx.example.org; spf=pass\r\n name=evil.exe\r\n\
                   From: x@remote.test\r\nTo: ana@example.org\r\nSubject: s\r\n\r\nhi\r\n";
    let mut c = Client::connect(&server).await;
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    assert!(c.rcpt("ana@example.org").await.starts_with("250"));
    let reply = c.data(message).await;
    assert!(reply.starts_with("250"), "{reply}");
    // Stored (in Junk, for the forged field), without the field.
    let ana = server
        .mail
        .lookup_recipient("ana@example.org")
        .await
        .unwrap()
        .unwrap();
    let mut stored = Vec::new();
    for mailbox in server.mail.mailboxes(ana.id).await.unwrap() {
        for row in server.mail.messages(ana.id, mailbox.id).await.unwrap() {
            stored.push(server.mail.raw(ana.org_id, &row).await.unwrap());
        }
    }
    assert_eq!(stored.len(), 1);
    let stored = String::from_utf8_lossy(&stored[0]);
    assert!(!stored.contains("name=evil.exe"), "{stored}");
}

/// The quota of `address`'s account, in octets (None: unlimited).
async fn quota(server: &Server, address: &str, bytes: Option<u64>) {
    let account = server
        .mail
        .lookup_recipient(address)
        .await
        .unwrap()
        .unwrap();
    let update = rp_mail::admin::UserUpdate {
        quota_bytes: Some(bytes),
        ..Default::default()
    };
    server
        .mail
        .update_user(None, account.id, update)
        .await
        .unwrap();
}

/// At RCPT the quota is asked before the policy is recorded: a recipient
/// refused for room (452 4.2.2) does not set the policy the others must
/// share (docs/attachments.md rule 5, docs/quota.md rule 4).
#[tokio::test(flavor = "multi_thread")]
async fn a_recipient_refused_for_room_does_not_set_the_transactions_policy() {
    let server = server().await;
    set(&server.mail, "other.org", &["pdf"]).await;
    quota(&server, "luis@other.org", Some(0)).await;
    let mut c = Client::connect(&server).await;
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    // First: full, refused; other.org's policy is not the transaction's.
    assert!(c.rcpt("luis@other.org").await.starts_with("452 4.2.2"));
    // So example.org's recipient is the first admitted, and decides.
    assert!(c.rcpt("ana@example.org").await.starts_with("250"));
    assert!(c.rcpt("eva@third.org").await.starts_with("250"));
}

/// At DATA a blocked attachment is decided before room: a message no
/// policy lets in is refused for good (550 5.7.1), not deferred for a
/// mailbox now full (452 4.2.2), which the sender would retry for days.
#[tokio::test(flavor = "multi_thread")]
async fn at_data_a_blocked_attachment_wins_over_a_full_mailbox() {
    let server = server().await;
    let mut c = Client::connect(&server).await;
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    assert!(c.rcpt("ana@example.org").await.starts_with("250"));
    // The mailbox fills between RCPT and DATA.
    quota(&server, "ana@example.org", Some(1)).await;
    let reply = c.data(&with_attachment("factura.pdf.exe")).await;
    assert_eq!(
        reply,
        "550 5.7.1 attachment type not allowed: factura.pdf.exe"
    );
    // A message no policy refuses meets the quota.
    c.send("MAIL FROM:<x@remote.test>\r\n").await;
    quota(&server, "ana@example.org", None).await;
    assert!(c.rcpt("ana@example.org").await.starts_with("250"));
    quota(&server, "ana@example.org", Some(1)).await;
    let reply = c.data(&with_attachment("factura.pdf")).await;
    assert!(reply.starts_with("452 4.2.2"), "{reply}");
}

fn nested(depth: usize) -> String {
    let open: String = (0..depth)
        .map(|n| format!("Content-Type: multipart/mixed; boundary=b{n}\r\n\r\n--b{n}\r\n"))
        .collect();
    let close: String = (0..depth).rev().map(|n| format!("--b{n}--\r\n")).collect();
    format!("Subject: deep\r\n{open}Content-Type: text/plain\r\n\r\nx\r\n{close}")
}

/// The limit on nesting holds whatever the attachment policy is.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_nested_too_deeply_is_refused_with_any_policy() {
    // The number is in the documentation: written out, not the constant.
    const LIMIT: usize = 32;
    let server = server().await;
    let mut c = Client::connect(&server).await;
    let quoted = "Content-Type: message/rfc822\r\n\
        Content-Transfer-Encoding: quoted-printable\r\n\r\n";
    let refused = [
        nested(LIMIT + 1),
        nested(62),
        nested(5000),
        // A first line of blanks: the end of the header as received, but a
        // continuation of our own field as stored.
        format!(" \r\n{}", nested(LIMIT + 1)),
        format!("\t\r\n{}", nested(63)),
        // Past what the parser opens, the depth is not known.
        quoted.repeat(40) + "\r\nx\r\n",
    ];
    let mut accepted = 0;
    for policy in [&["exe"][..], &[]] {
        set(&server.mail, "example.org", policy).await;
        for message in &refused {
            c.send("MAIL FROM:<x@remote.test>\r\n").await;
            assert!(c.rcpt("ana@example.org").await.starts_with("250"));
            let reply = c.data(message).await;
            let start = &message[..message.len().min(80)];
            assert_eq!(
                reply, "550 5.6.0 message nested too deeply",
                "{policy:?} {start:?}"
            );
        }
        c.send("MAIL FROM:<x@remote.test>\r\n").await;
        assert!(c.rcpt("ana@example.org").await.starts_with("250"));
        let reply = c.data(&nested(LIMIT)).await;
        assert!(reply.starts_with("250"), "{policy:?}: {reply}");
        accepted += 1;
        // Only that one arrived.
        assert_eq!(inbox_len(&server.mail, "ana@example.org").await, accepted);
    }
    // The administrator can see why.
    let found = traces(&server.mail).await;
    let seen = found
        .iter()
        .flat_map(|t| &t.events)
        .filter(|e| e.kind == "rejected" && e.detail.contains("\"structure\""))
        .count();
    assert_eq!(seen, 2 * refused.len());
}
