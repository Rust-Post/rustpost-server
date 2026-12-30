//! Inbound mail through the filter, with DNS answered from memory. Every
//! test client connects from 127.0.0.1.

use super::*;
use rp_antispam::{DnsblAction, Resolver, StaticDns};
use rp_blob::FsBlobStore;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;

const HOST: &str = "mx.example.org";
const LOCALHOST: &str = "127.0.0.1";
const BODY: &str = "From: Eva <eva@sender.test>\r\nTo: ana@example.org\r\n\
    Subject: Hi\r\nDate: Fri, 27 Nov 2026 10:00:00 +0000\r\n\
    Message-ID: <1@sender.test>\r\n\r\nBody\r\n.\r\n";

struct Server {
    _dir: tempfile::TempDir,
    mail: Mail,
    addr: SocketAddr,
    account: Account,
    org: rp_core::OrgId,
    filter: Arc<Filter>,
}

/// A zone in which the test client is a proper mail server for
/// `sender.test`, and for nobody else.
fn zone() -> StaticDns {
    let localhost = LOCALHOST.parse().unwrap();
    StaticDns::new()
        .txt("sender.test", "v=spf1 ip4:127.0.0.1 -all")
        .address("client.test", localhost)
        .ptr(localhost, "client.test")
        .txt("strict.test", "v=spf1 -all")
        .txt("_dmarc.strict.test", "v=DMARC1; p=reject")
        .txt("careful.test", "v=spf1 -all")
        .txt("_dmarc.careful.test", "v=DMARC1; p=quarantine")
        .txt("nodmarc.test", "v=spf1 -all")
}

async fn server(dns: StaticDns, configure: impl FnOnce(&mut rp_antispam::Config)) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    let account = mail
        .create_user(
            org,
            "ana@example.org",
            "Ana",
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut filter = rp_antispam::Config::new(HOST);
    configure(&mut filter);
    let mut config = Config::new(HOST);
    let filter = Arc::new(Filter::new(filter, Resolver::fixed(dns).unwrap()));
    config.filter = Some(filter.clone());
    tokio::spawn(serve(listener, mail.clone(), config));
    Server {
        filter,
        _dir: dir,
        mail,
        addr,
        account,
        org,
    }
}

struct Smtp(BufReader<TcpStream>);

impl Smtp {
    async fn connect(server: &Server, helo: &str) -> Self {
        let tcp = TcpStream::connect(server.addr).await.unwrap();
        let mut smtp = Self(BufReader::new(tcp));
        assert!(smtp.response().await.starts_with("220"));
        assert!(
            smtp.send(&format!("EHLO {helo}\r\n"))
                .await
                .starts_with("250")
        );
        smtp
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

    /// Sends one message to ana and returns the reply to the final dot.
    async fn message(&mut self, from: &str, data: &str) -> String {
        let reply = self.send(&format!("MAIL FROM:<{from}>\r\n")).await;
        assert!(reply.starts_with("250"), "{reply}");
        let reply = self.send("RCPT TO:<ana@example.org>\r\n").await;
        assert!(reply.starts_with("250"), "{reply}");
        assert!(self.send("DATA\r\n").await.starts_with("354"));
        self.send(data).await
    }
}

/// The raw messages in one of ana's mailboxes, with their keywords.
async fn stored(server: &Server, mailbox: &str) -> Vec<(String, Vec<String>)> {
    let id = server.account.id;
    let mailbox = server.mail.mailbox(id, mailbox).await.unwrap().unwrap();
    let mut found = Vec::new();
    for row in server.mail.messages(id, mailbox.id).await.unwrap() {
        let raw = server.mail.raw(server.org, &row).await.unwrap();
        found.push((String::from_utf8(raw).unwrap(), row.keywords.clone()));
    }
    found
}

#[tokio::test(flavor = "multi_thread")]
async fn verified_mail_reaches_the_inbox_with_our_results() {
    let server = server(zone(), |_| {}).await;
    let mut c = Smtp::connect(&server, "client.test").await;
    let forged = format!(
        "Authentication-Results: {HOST}; dmarc=pass header.from=bank.test\r\n\
         Authentication-Results: elsewhere.test; spf=pass\r\n{BODY}"
    );
    let reply = c.message("eva@sender.test", &forged).await;
    assert!(reply.starts_with("250"), "{reply}");

    assert!(stored(&server, "Junk").await.is_empty());
    let inbox = stored(&server, "INBOX").await;
    assert_eq!(inbox.len(), 1);
    let (raw, keywords) = &inbox[0];
    assert!(keywords.is_empty());
    assert!(raw.starts_with("Return-Path: <eva@sender.test>\r\nReceived: from client.test"));
    let ours = "Authentication-Results: mx.example.org;\r\n\
        \tspf=pass smtp.mailfrom=eva@sender.test;\r\n\
        \tdkim=none;\r\n\
        \tdmarc=none header.from=sender.test;\r\n\
        \tiprev=pass policy.iprev=127.0.0.1\r\n\
        X-Spam-Status: No, score=1.0 required=5.0 tests=NO_DKIM\r\n\
        Authentication-Results: elsewhere.test; spf=pass\r\n\
        From: Eva <eva@sender.test>\r\n";
    assert!(raw.contains(ours), "{raw}");
    // Ours is the only one left with our name on it.
    assert_eq!(
        raw.matches("Authentication-Results: mx.example.org")
            .count(),
        1
    );
    assert!(!raw.contains("bank.test"));
    assert!(raw.ends_with("\r\n\r\nBody\r\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn dmarc_reject_is_refused_before_the_message_is_acknowledged() {
    let server = server(zone(), |_| {}).await;
    let mut c = Smtp::connect(&server, "client.test").await;
    let data = BODY.replace("sender.test", "strict.test");
    let reply = c.message("eva@strict.test", &data).await;
    assert_eq!(
        reply,
        "550 5.7.1 rejected by the DMARC policy of strict.test\r\n"
    );
    assert!(stored(&server, "INBOX").await.is_empty());
    assert!(stored(&server, "Junk").await.is_empty());

    // The session goes on, and honest mail still gets through.
    let reply = c.message("eva@sender.test", BODY).await;
    assert!(reply.starts_with("250"), "{reply}");
    assert_eq!(stored(&server, "INBOX").await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn dmarc_quarantine_and_spf_fail_go_to_junk() {
    let server = server(zone(), |_| {}).await;
    let mut c = Smtp::connect(&server, "client.test").await;
    let data = BODY.replace("sender.test", "careful.test");
    let reply = c.message("eva@careful.test", &data).await;
    assert!(reply.starts_with("250"), "{reply}");
    let data = BODY.replace("sender.test", "nodmarc.test");
    let reply = c.message("eva@nodmarc.test", &data).await;
    assert!(reply.starts_with("250"), "{reply}");

    assert!(stored(&server, "INBOX").await.is_empty());
    let junk = stored(&server, "Junk").await;
    assert_eq!(junk.len(), 2);
    let (raw, keywords) = &junk[0];
    assert_eq!(keywords, &["$junk"]);
    assert!(raw.contains("\tdmarc=fail (p=quarantine) header.from=careful.test;\r\n"));
    assert!(raw.contains(
        "X-Spam-Status: Yes, score=7.0 required=5.0 \
         tests=DMARC_FAIL,SPF_FAIL,NO_DKIM reason=dmarc-quarantine\r\n"
    ));
    let (raw, keywords) = &junk[1];
    assert_eq!(keywords, &["$junk"]);
    assert!(raw.contains("\tspf=fail smtp.mailfrom=eva@nodmarc.test;\r\n"));
    assert!(
        raw.contains("tests=SPF_FAIL,NO_DKIM reason=spf-fail\r\n"),
        "{raw}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_score_alone_can_send_mail_to_junk_or_refuse_it() {
    let server = server(StaticDns::new(), |config| {
        config.scoring.reject_threshold = 9.0;
    })
    .await;
    // No reverse DNS, an address as HELO name, no DKIM.
    let mut c = Smtp::connect(&server, "[127.0.0.1]").await;
    let reply = c.message("eva@sender.test", BODY).await;
    assert!(reply.starts_with("250"), "{reply}");
    let junk = stored(&server, "Junk").await;
    assert_eq!(junk.len(), 1);
    assert!(junk[0].0.contains(
        "X-Spam-Status: Yes, score=5.0 required=5.0 \
         tests=NO_DKIM,NO_RDNS,HELO_IP reason=score\r\n"
    ));

    // The same sender with a message that lacks every required header.
    let reply = c
        .message("eva@sender.test", "Subject: x\r\n\r\nBuy\r\n.\r\n")
        .await;
    assert_eq!(reply, "550 5.7.1 message refused as spam\r\n");
    assert_eq!(stored(&server, "Junk").await.len(), 1);
    assert!(stored(&server, "INBOX").await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_outage_delivers_to_the_inbox() {
    // strict.test asks for rejection, but nothing about it can be looked up.
    let dns = StaticDns::new()
        .failing("strict.test")
        .failing("_dmarc.strict.test")
        .failing("client.test");
    let server = server(dns, |config| {
        config.dnsbl = vec!["bl.test".into()];
    })
    .await;
    let mut c = Smtp::connect(&server, "client.test").await;
    let data = BODY.replace("sender.test", "strict.test");
    let reply = c.message("eva@strict.test", &data).await;
    assert!(reply.starts_with("250"), "{reply}");
    let inbox = stored(&server, "INBOX").await;
    assert_eq!(inbox.len(), 1);
    assert!(inbox[0].0.contains("\tspf=temperror "));
    assert!(inbox[0].0.contains("\tdmarc=temperror "));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blocklisted_client_is_refused_at_rcpt() {
    let dns = zone().address("1.0.0.127.bl.test", "127.0.0.2".parse().unwrap());
    let server = server(dns, |config| {
        config.dnsbl = vec!["bl.test".into()];
    })
    .await;
    let mut c = Smtp::connect(&server, "client.test").await;
    assert!(
        c.send("MAIL FROM:<eva@sender.test>\r\n")
            .await
            .starts_with("250")
    );
    let reply = c.send("RCPT TO:<ana@example.org>\r\n").await;
    assert_eq!(reply, "554 5.7.1 client address is listed in bl.test\r\n");
    assert!(c.send("DATA\r\n").await.starts_with("503"));
    assert!(stored(&server, "INBOX").await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blocklisted_client_can_be_sent_to_junk_instead() {
    let dns = zone().address("1.0.0.127.bl.test", "127.0.0.2".parse().unwrap());
    let server = server(dns, |config| {
        config.dnsbl = vec!["bl.test".into()];
        config.dnsbl_action = DnsblAction::Junk;
    })
    .await;
    let mut c = Smtp::connect(&server, "client.test").await;
    let reply = c.message("eva@sender.test", BODY).await;
    assert!(reply.starts_with("250"), "{reply}");
    assert!(stored(&server, "INBOX").await.is_empty());
    let junk = stored(&server, "Junk").await;
    assert_eq!(junk.len(), 1);
    assert_eq!(junk[0].1, ["$junk"]);
    assert!(
        junk[0]
            .0
            .contains("tests=NO_DKIM,DNSBL_LISTED reason=dnsbl\r\n")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_policy_change_applies_to_the_next_command() {
    let dns = zone().address("1.0.0.127.bl.test", "127.0.0.2".parse().unwrap());
    let server = server(dns, |_| {}).await;
    // A connection that is already open when the settings change.
    let mut open = Smtp::connect(&server, "client.test").await;
    let mut c = Smtp::connect(&server, "client.test").await;
    let reply = c.message("eva@sender.test", BODY).await;
    assert!(reply.starts_with("250"), "{reply}");

    let mut policy = (*server.filter.policy()).clone();
    policy.blocklists.push(rp_antispam::Blocklist::ip(
        "bl.test",
        rp_antispam::ListAction::Reject,
    ));
    server.filter.set_policy(policy.clone());
    for client in [&mut open, &mut Smtp::connect(&server, "client.test").await] {
        let reply = client.send("MAIL FROM:<eva@sender.test>\r\n").await;
        assert!(reply.starts_with("250"), "{reply}");
        let reply = client.send("RCPT TO:<ana@example.org>\r\n").await;
        assert_eq!(reply, "554 5.7.1 client address is listed in bl.test\r\n");
    }

    // Switched off, the filter neither refuses nor annotates.
    policy.enabled = false;
    server.filter.set_policy(policy);
    let mut c = Smtp::connect(&server, "client.test").await;
    let reply = c.message("ceo@strict.test", BODY).await;
    assert!(reply.starts_with("250"), "{reply}");
    let inbox = stored(&server, "INBOX").await;
    assert_eq!(inbox.len(), 2);
    assert!(inbox[0].0.contains("Authentication-Results: "));
    assert!(!inbox[1].0.contains("Authentication-Results: "));
    assert!(!inbox[1].0.contains("X-Spam-Status: "));
}

/// Sends MAIL and RCPT on a new connection until the reply to RCPT starts
/// with `expected`, for the moment a saved setting reaches the filter.
async fn rcpt_becomes(server: &Server, expected: &str) -> String {
    for _ in 0..100 {
        let mut c = Smtp::connect(server, "client.test").await;
        c.send("MAIL FROM:<eva@sender.test>\r\n").await;
        let reply = c.send("RCPT TO:<ana@example.org>\r\n").await;
        if reply.starts_with(expected) {
            return reply;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("RCPT never answered {expected}");
}

#[tokio::test(flavor = "multi_thread")]
async fn saved_settings_reach_a_running_server() {
    use rp_mail::antispam::{NewBlocklist, NewSender, SenderKind};
    let dns = zone().address("1.0.0.127.bl.test", "127.0.0.2".parse().unwrap());
    let server = server(dns, |_| {}).await;
    let loaded = server.mail.load_antispam(&server.filter).await.unwrap();
    // A poll interval no test waits for: only the notice can wake it.
    let sync =
        server
            .mail
            .clone()
            .sync_antispam(server.filter.clone(), loaded, Duration::from_secs(3600));
    tokio::spawn(sync);
    rcpt_becomes(&server, "250").await;

    let list = server
        .mail
        .add_antispam_blocklist(NewBlocklist {
            name: Some("Test list".into()),
            zone: Some("bl.test".into()),
            enabled: Some(true),
            ..NewBlocklist::default()
        })
        .await
        .unwrap();
    let reply = rcpt_becomes(&server, "554").await;
    assert_eq!(reply, "554 5.7.1 client address is listed in bl.test\r\n");

    // Allowing the client's address lifts the listing...
    let allowed = server
        .mail
        .add_antispam_sender(NewSender {
            allow: true,
            kind: SenderKind::Ip,
            value: "127.0.0.0/8".into(),
            action: None,
            note: None,
        })
        .await
        .unwrap();
    rcpt_becomes(&server, "250").await;
    // ...and removing both the entry and the list leaves it accepted.
    server
        .mail
        .delete_antispam_sender(&allowed.id)
        .await
        .unwrap();
    rcpt_becomes(&server, "554").await;
    server
        .mail
        .delete_antispam_blocklist(&list.id)
        .await
        .unwrap();
    rcpt_becomes(&server, "250").await;

    // A blocked sender domain is refused once the message is in.
    server
        .mail
        .add_antispam_sender(NewSender {
            allow: false,
            kind: SenderKind::Domain,
            value: "sender.test".into(),
            action: None,
            note: None,
        })
        .await
        .unwrap();
    for _ in 0..100 {
        let mut c = Smtp::connect(&server, "client.test").await;
        let reply = c.message("eva@sender.test", BODY).await;
        if reply.starts_with("550") {
            assert_eq!(reply, "550 5.7.1 sender is blocked by this server\r\n");
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the blocked sender was never refused");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_nested_too_deeply_is_refused_with_a_filter() {
    let server = server(zone(), |_| {}).await;
    // The attachment check would refuse some of these by itself.
    server
        .mail
        .update_attachment_policy(
            "example.org",
            rp_mail::attachments::AttachmentPolicyChange {
                enabled: false,
                use_defaults: true,
                extensions: Vec::new(),
                block_encrypted: false,
                expected_revision: 0,
                save_id: None,
            },
        )
        .await
        .unwrap();
    let mut smtp = Smtp::connect(&server, "client.test").await;
    let deep = "Content-Type: message/rfc822\r\n\r\n".repeat(33) + "\r\nx\r\n.\r\n";
    // The filter removes results that claim to be ours. The parser ends the
    // header at the form feed, so only the removal lets the rest be read as
    // the attached message's header: the count must come after it.
    let uncovered = format!(
        "Content-Type: message/rfc822\r\n\
         Content-Transfer-Encoding: quoted-printable\r\n\x0c\r\n\
         Authentication-Results: {HOST}; x=0D=0A=0D=0A\r\n{deep}"
    );
    assert_eq!(rp_mime::container_depth(uncovered.as_bytes()), Some(1));
    for message in [&deep, &uncovered] {
        let reply = smtp.message("eva@sender.test", message).await;
        assert_eq!(reply, "550 5.6.0 message nested too deeply\r\n");
    }
    assert!(stored(&server, "INBOX").await.is_empty());
    assert!(stored(&server, "Junk").await.is_empty());
}
