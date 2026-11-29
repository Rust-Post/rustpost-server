//! What port 25 reports to the message trace. Every test client connects
//! from 127.0.0.1, with DNS answered from memory.

use super::*;
use rp_antispam::{Resolver, StaticDns};
use rp_blob::FsBlobStore;
use rp_mail::trace::{Trace, TraceQuery};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;

const BODY: &str = "From: Eva <eva@sender.test>\r\nTo: ana@example.org\r\n\
    Subject: Hi there\r\nDate: Fri, 27 Nov 2026 10:00:00 +0000\r\n\
    Message-ID: <1@sender.test>\r\n\r\nBody\r\n.\r\n";

async fn server(dns: StaticDns, configure: impl FnOnce(&mut rp_antispam::Config)) -> (Mail, Smtp) {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    for user in ["ana", "luis"] {
        mail.create_user(
            org,
            &format!("{user}@example.org"),
            user,
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut filter = rp_antispam::Config::new("mx.example.org");
    configure(&mut filter);
    let mut config = Config::new("mx.example.org");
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

/// A client; it keeps the server's directory alive.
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
}

/// Every trace, oldest first, complete.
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

fn events(trace: &Trace) -> Vec<(String, String, Value)> {
    trace
        .events
        .iter()
        .map(|e| {
            let detail = serde_json::from_str(&e.detail).unwrap();
            (e.kind.clone(), e.rcpt.clone(), detail)
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn accepted_mail_is_traced_with_its_verdict() {
    let localhost = "127.0.0.1".parse().unwrap();
    let dns = StaticDns::new()
        .txt("sender.test", "v=spf1 ip4:127.0.0.1 -all")
        .address("client.test", localhost)
        .ptr(localhost, "client.test");
    let (mail, mut c) = server(dns, |_| {}).await;
    c.send("EHLO client.test\r\n").await;
    c.send("MAIL FROM:<Eva@sender.test>\r\n").await;
    c.send("RCPT TO:<ANA@example.org>\r\n").await;
    c.send("RCPT TO:<luis@example.org>\r\n").await;
    c.send("DATA\r\n").await;
    let reply = c.send(BODY).await;
    assert!(reply.starts_with("250"), "{reply}");

    let all = traces(&mail).await;
    assert_eq!(all.len(), 1);
    let trace = &all[0];
    let summary = &trace.summary;
    assert_eq!(
        (summary.direction.as_str(), summary.status.as_str()),
        ("inbound", "delivered")
    );
    assert_eq!(summary.sender, "eva@sender.test");
    let rcpts: Vec<_> = summary
        .recipients
        .iter()
        .map(|r| (r.rcpt.as_str(), r.status.as_str(), r.reply.as_deref()))
        .collect();
    let accepted = Some("250 2.0.0 message accepted");
    assert_eq!(
        rcpts,
        [
            ("ana@example.org", "delivered", accepted),
            ("luis@example.org", "delivered", accepted)
        ]
    );
    assert_eq!(summary.subject.as_deref(), Some("Hi there"));
    assert_eq!(summary.message_id.as_deref(), Some("1@sender.test"));
    // The size is that of the message as it was sent.
    assert_eq!(summary.size, Some(BODY.len() as u64 - 3));
    assert_eq!(summary.spam_score, Some(1.0));
    assert_eq!(trace.source, "smtp");
    assert_eq!(trace.client_ip.as_deref(), Some("127.0.0.1"));
    assert_eq!(trace.helo.as_deref(), Some("client.test"));
    assert_eq!(trace.tls, Some(false));
    assert_eq!(trace.account, None);

    let verdict: Value = serde_json::from_str(trace.verdict.as_deref().unwrap()).unwrap();
    assert_eq!(
        verdict,
        json!({
            "action": "accept", "reason": null, "score": 1.0,
            "tests": [{ "name": "NO_DKIM", "score": 1.0 }],
            "spf": { "result": "pass", "domain": "sender.test" },
            "dkim": [],
            "dmarc": { "result": "none", "domain": "sender.test", "policy": "none" },
            "dnsbl": null,
        })
    );
    assert_eq!(
        events(trace),
        [
            (
                "received".into(),
                String::new(),
                json!({ "clientIp": "127.0.0.1", "helo": "client.test", "tls": false })
            ),
            (
                "filtered".into(),
                String::new(),
                json!({ "action": "accept", "score": 1.0 })
            ),
            (
                "sieve".into(),
                "ana@example.org".into(),
                json!({ "recipient": "ana@example.org", "script": null, "result": "skipped",
                    "mailboxes": [{ "path": "INBOX", "role": "inbox" }], "notes": [],
                    "error": null, "steps": 0 })
            ),
            (
                "delivered".into(),
                "ana@example.org".into(),
                json!({ "mailbox": "inbox", "path": "INBOX" })
            ),
            (
                "sieve".into(),
                "luis@example.org".into(),
                json!({ "recipient": "luis@example.org", "script": null, "result": "skipped",
                    "mailboxes": [{ "path": "INBOX", "role": "inbox" }], "notes": [],
                    "error": null, "steps": 0 })
            ),
            (
                "delivered".into(),
                "luis@example.org".into(),
                json!({ "mailbox": "inbox", "path": "INBOX" })
            ),
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn junk_and_refused_mail_are_traced() {
    let (mail, mut c) = server(StaticDns::new(), |config| {
        config.scoring.reject_threshold = 9.0;
    })
    .await;
    // No reverse DNS, an address as HELO name, no DKIM: Junk.
    c.send("EHLO [127.0.0.1]\r\n").await;
    c.send("MAIL FROM:<eva@sender.test>\r\n").await;
    c.send("RCPT TO:<ana@example.org>\r\n").await;
    c.send("DATA\r\n").await;
    assert!(c.send(BODY).await.starts_with("250"));
    // The same without the headers a real message has: refused.
    c.send("MAIL FROM:<eva@sender.test>\r\n").await;
    c.send("RCPT TO:<ana@example.org>\r\n").await;
    c.send("DATA\r\n").await;
    let reply = c.send("Subject: Buy now\r\n\r\nBuy\r\n.\r\n").await;
    assert!(reply.starts_with("550"), "{reply}");

    let all = traces(&mail).await;
    assert_eq!(all.len(), 2);
    let junk = &all[0];
    assert_eq!(junk.summary.status, "junk");
    assert_eq!(junk.summary.recipients[0].status, "junk");
    assert_eq!(junk.summary.spam_score, Some(5.0));
    let verdict: Value = serde_json::from_str(junk.verdict.as_deref().unwrap()).unwrap();
    assert_eq!(
        (&verdict["action"], &verdict["reason"]),
        (&json!("junk"), &json!("score"))
    );
    assert_eq!(
        verdict["tests"],
        json!([
            { "name": "NO_DKIM", "score": 1.0 },
            { "name": "NO_RDNS", "score": 2.0 },
            { "name": "HELO_IP", "score": 2.0 },
        ])
    );
    assert_eq!(events(junk)[2].0, "sieve");
    assert_eq!(
        events(junk)[3],
        (
            "delivered".into(),
            "ana@example.org".into(),
            json!({ "mailbox": "junk", "path": "Junk" })
        )
    );

    let refused = &all[1];
    assert_eq!(refused.summary.status, "rejected");
    assert_eq!(refused.summary.subject.as_deref(), Some("Buy now"));
    assert_eq!(refused.summary.recipients[0].status, "rejected");
    let last = events(refused).pop().unwrap();
    assert_eq!(
        last,
        (
            "rejected".into(),
            String::new(),
            json!({ "stage": "data", "reason": "spam",
                "reply": "550 5.7.1 message refused as spam" })
        )
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn recipients_refused_before_data_are_traced() {
    let (mail, mut c) = server(StaticDns::new(), |_| {}).await;
    c.send("EHLO client.test\r\n").await;
    c.send("MAIL FROM:<eva@sender.test>\r\n").await;
    assert!(
        c.send("RCPT TO:<Nadie@example.org>\r\n")
            .await
            .starts_with("550 5.1.1")
    );
    assert!(
        c.send("RCPT TO:<x@elsewhere.test>\r\n")
            .await
            .starts_with("550 5.7.1")
    );

    let all = traces(&mail).await;
    let seen: Vec<_> = all
        .iter()
        .map(|t| {
            let (kind, rcpt, detail) = events(t).pop().unwrap();
            assert_eq!(
                (kind.as_str(), detail["stage"].as_str()),
                ("rejected", Some("rcpt"))
            );
            assert_eq!(t.summary.status, "rejected");
            assert_eq!(t.summary.sender, "eva@sender.test");
            assert_eq!((t.summary.size, &t.summary.subject), (None, &None));
            assert_eq!(t.summary.recipients[0].rcpt, rcpt);
            (
                rcpt,
                detail["reason"].as_str().unwrap().to_owned(),
                detail["reply"].clone(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (
                "nadie@example.org".to_owned(),
                "unknown_recipient".to_owned(),
                json!("550 5.1.1 unknown recipient")
            ),
            (
                "x@elsewhere.test".to_owned(),
                "relay_denied".to_owned(),
                json!("550 5.7.1 relaying denied")
            ),
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blocklisted_client_is_traced() {
    let dns = StaticDns::new().address("1.0.0.127.bl.test", "127.0.0.2".parse().unwrap());
    let (mail, mut c) = server(dns, |config| config.dnsbl = vec!["bl.test".into()]).await;
    c.send("EHLO client.test\r\n").await;
    c.send("MAIL FROM:<eva@sender.test>\r\n").await;
    let reply = c.send("RCPT TO:<ana@example.org>\r\n").await;
    assert!(reply.starts_with("554"), "{reply}");

    let all = traces(&mail).await;
    assert_eq!(all.len(), 1);
    let (_, rcpt, detail) = events(&all[0]).pop().unwrap();
    assert_eq!(rcpt, "ana@example.org");
    assert_eq!(
        detail,
        json!({ "stage": "rcpt", "reason": "dnsbl",
            "reply": "554 5.7.1 client address is listed in bl.test" })
    );
}
