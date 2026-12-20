//! Mail filters at DATA (docs/sieve.md 3.3, 3.7): one, mixed and
//! all-refusing recipients, with the replies and the refusal notice only
//! for verified senders.

use super::*;
use rp_antispam::{Resolver, StaticDns};
use rp_blob::FsBlobStore;
use rp_mail::sieve::PutScript;
use rp_mail::trace::{Trace, TraceQuery};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;

fn body(from: &str) -> String {
    format!(
        "From: Eva <{from}>\r\nTo: ana@example.org, luis@example.org\r\n\
         Subject: Offer\r\nDate: Fri, 27 Nov 2026 10:00:00 +0000\r\n\
         Message-ID: <1@sender.test>\r\n\r\nBody\r\n.\r\n"
    )
}

struct Smtp {
    io: BufReader<TcpStream>,
    _dir: tempfile::TempDir,
}

impl Smtp {
    async fn response(&mut self) -> String {
        let mut all = String::new();
        loop {
            let mut line = String::new();
            self.io.read_line(&mut line).await.unwrap();
            all.push_str(&line);
            if line.as_bytes().get(3) != Some(&b'-') {
                return all;
            }
        }
    }

    async fn send(&mut self, text: &str) -> String {
        self.io.get_mut().write_all(text.as_bytes()).await.unwrap();
        self.response().await
    }

    async fn deliver(&mut self, from: &str, to: &[&str]) -> String {
        self.send("EHLO client.test\r\n").await;
        self.send(&format!("MAIL FROM:<{from}>\r\n")).await;
        for rcpt in to {
            let reply = self.send(&format!("RCPT TO:<{rcpt}>\r\n")).await;
            assert!(reply.starts_with("250"), "{reply}");
        }
        self.send("DATA\r\n").await;
        self.send(&body(from)).await
    }
}

/// Ana's filter refuses with `ereject`; Luis has none.
async fn server() -> (Mail, Smtp) {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    for user in ["ana", "luis", "otto"] {
        mail.create_user(
            org,
            &format!("{user}@example.org"),
            user,
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();
    }
    for (user, script) in [
        (
            "ana",
            "require \"ereject\";\r\nereject \"Ana does not want offers\";\r\n",
        ),
        ("otto", "require \"reject\";\r\nreject \"Not here\";\r\n"),
    ] {
        let account = mail
            .lookup_recipient(&format!("{user}@example.org"))
            .await
            .unwrap()
            .unwrap();
        let put = PutScript {
            id: None,
            name: Some("rules".into()),
            content: Some(script.into()),
            activate: true,
        };
        mail.put_script(&account, put).await.unwrap().unwrap();
    }
    let localhost = "127.0.0.1".parse().unwrap();
    let dns = StaticDns::new()
        .txt("sender.test", "v=spf1 ip4:127.0.0.1 -all")
        .address("client.test", localhost)
        .ptr(localhost, "client.test");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = Config::new("mx.example.org");
    let filter = rp_antispam::Config::new("mx.example.org");
    config.filter = Some(Arc::new(Filter::new(filter, Resolver::fixed(dns).unwrap())));
    tokio::spawn(serve(listener, mail.clone(), config));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut smtp = Smtp {
        io: BufReader::new(tcp),
        _dir: dir,
    };
    assert!(smtp.response().await.starts_with("220"));
    (mail, smtp)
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
    found.reverse();
    found
}

async fn inbox(mail: &Mail, user: &str) -> u32 {
    let account = mail.lookup_recipient(user).await.unwrap().unwrap();
    mail.mailbox(account.id, "INBOX")
        .await
        .unwrap()
        .unwrap()
        .total
}

#[tokio::test(flavor = "multi_thread")]
async fn one_refusing_recipient_gets_550() {
    let (mail, mut c) = server().await;
    let reply = c.deliver("eva@sender.test", &["ana@example.org"]).await;
    assert_eq!(reply, "550 5.7.1 Ana does not want offers\r\n");
    let all = traces(&mail).await;
    assert_eq!(all.len(), 1, "no notice for a refusal at DATA");
    let trace = &all[0];
    assert_eq!(trace.summary.status, "rejected");
    let kinds: Vec<_> = trace.events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["received", "filtered", "sieve", "rejected"]);
    let rejected: serde_json::Value = serde_json::from_str(&trace.events[3].detail).unwrap();
    assert_eq!(rejected["reason"], "sieve");
    assert_eq!(inbox(&mail, "ana@example.org").await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn every_recipient_refusing_gets_the_first_reason() {
    let (mail, mut c) = server().await;
    let reply = c
        .deliver("eva@sender.test", &["otto@example.org", "ana@example.org"])
        .await;
    assert_eq!(reply, "550 5.7.1 Not here\r\n");
    assert_eq!(traces(&mail).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn mixed_recipients_accept_and_notify_a_verified_sender() {
    let (mail, mut c) = server().await;
    let reply = c
        .deliver("eva@sender.test", &["ana@example.org", "luis@example.org"])
        .await;
    assert!(reply.starts_with("250"), "{reply}");
    assert_eq!(inbox(&mail, "luis@example.org").await, 1);
    assert_eq!(inbox(&mail, "ana@example.org").await, 0);
    let all = traces(&mail).await;
    let inbound = all
        .iter()
        .find(|t| t.summary.direction == "inbound")
        .unwrap();
    let states: Vec<_> = inbound
        .summary
        .recipients
        .iter()
        .map(|r| (r.rcpt.as_str(), r.status.as_str()))
        .collect();
    assert_eq!(
        states,
        [
            ("ana@example.org", "discarded"),
            ("luis@example.org", "delivered")
        ]
    );
    assert_eq!(inbound.summary.status, "delivered");
    let dsn = inbound.events.iter().find(|e| e.kind == "dsn").unwrap();
    assert_eq!(dsn.detail, r#"{"notice":"ereject","to":"eva@sender.test"}"#);
    // The DSN is its own outbound message, with a null sender.
    let notice = all
        .iter()
        .find(|t| t.summary.direction == "outbound")
        .unwrap();
    assert_eq!(notice.summary.sender, "");
    assert_eq!(notice.source, "filter");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unverified_sender_gets_no_notice() {
    let (mail, mut c) = server().await;
    let reply = c
        .deliver(
            "eva@unverified.test",
            &["otto@example.org", "luis@example.org"],
        )
        .await;
    assert!(reply.starts_with("250"), "{reply}");
    let all = traces(&mail).await;
    assert_eq!(all.len(), 1, "only the inbound trace");
    assert!(all[0].events.iter().all(|e| e.kind != "dsn"));
}

async fn limit(mail: &Mail, user: &str, bytes: u64) {
    let account = mail.lookup_recipient(user).await.unwrap().unwrap();
    let update = rp_mail::admin::UserUpdate {
        quota_bytes: Some(Some(bytes)),
        ..Default::default()
    };
    mail.update_user(None, account.id, update).await.unwrap();
}

/// docs/quota.md 1, rule 4: Otto's filter refuses and Luis has no room
/// left for the message: nobody takes it, so the sender tries later.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusing_recipient_and_a_full_one_get_452() {
    let (mail, mut c) = server().await;
    limit(&mail, "luis@example.org", 50).await;
    let reply = c
        .deliver("eva@sender.test", &["otto@example.org", "luis@example.org"])
        .await;
    assert!(reply.starts_with("452 4.2.2"), "{reply}");
    assert_eq!(inbox(&mail, "luis@example.org").await, 0);
}

/// A recipient whose filter discards the message needs no room: it takes
/// the message, so a full recipient beside it gets it too (rules 4, 6).
#[tokio::test(flavor = "multi_thread")]
async fn a_discarding_recipient_takes_the_message() {
    let (mail, mut c) = server().await;
    let luis = mail
        .lookup_recipient("luis@example.org")
        .await
        .unwrap()
        .unwrap();
    let put = PutScript {
        id: None,
        name: Some("rules".into()),
        content: Some("discard;\r\n".into()),
        activate: true,
    };
    mail.put_script(&luis, put).await.unwrap().unwrap();
    let password = rp_core::AccountId::generate().to_string();
    mail.create_user(luis.org_id, "pia@example.org", "Pia", password)
        .await
        .unwrap();
    // Both full for the message, not for one octet at RCPT.
    limit(&mail, "luis@example.org", 50).await;
    limit(&mail, "pia@example.org", 50).await;
    let reply = c
        .deliver("eva@sender.test", &["luis@example.org", "pia@example.org"])
        .await;
    assert!(reply.starts_with("250"), "{reply}");
    assert_eq!(inbox(&mail, "luis@example.org").await, 0);
    assert_eq!(inbox(&mail, "pia@example.org").await, 1);
}
