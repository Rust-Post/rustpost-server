//! Inbound mail through the content filter (docs/spam-engine.md 6): one
//! decision per recipient, header fields, quarantine, refusal only when
//! every recipient refuses, and the failure policy. A fake analyzer reads
//! the score it should give from the subject: `S=<n>` for everybody,
//! `B=<n>` for ben only.

use super::*;
use rp_antispam::{Resolver, StaticDns};
use rp_blob::FsBlobStore;
use rp_spam::{BoxFuture, Failure, Hit, Input, Kind, Output, SpamAnalyzer};
use rp_store::QuarantineQuery;
use rp_store::{Trace, TraceQuery};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;

const HOST: &str = "mx.example.org";

struct Fake;

fn number_after(subject: &str, key: &str) -> Option<f64> {
    subject
        .split_whitespace()
        .find_map(|word| word.strip_prefix(key))
        .and_then(|n| n.parse().ok())
}

impl SpamAnalyzer for Fake {
    fn name(&self) -> &'static str {
        rp_spam::catalog::HEURISTICS
    }
    fn kind(&self) -> Kind {
        Kind::Cpu
    }
    fn analyze<'a>(&'a self, input: &'a Input) -> BoxFuture<'a, Result<Output, Failure>> {
        Box::pin(async move {
            let subject = &input.view.subject;
            let mut output = Output::default();
            if let Some(n) = number_after(subject, "S=") {
                output
                    .hits
                    .push(Hit::new("OBFUSCATED_WORDS", "fake").factor(n));
            }
            if let Some(n) = number_after(subject, "B=") {
                for (at, r) in input.envelope.recipients.iter().enumerate() {
                    if r.address.starts_with("ben@") {
                        output
                            .scoped
                            .push((at, Hit::new("BAYES_SPAM", "fake").factor(n / 4.0)));
                    }
                }
            }
            Ok(output)
        })
    }
}

/// An Rspamd that is never there.
struct Down;

impl SpamAnalyzer for Down {
    fn name(&self) -> &'static str {
        rp_spam::catalog::RSPAMD
    }
    fn kind(&self) -> Kind {
        Kind::Io
    }
    fn analyze<'a>(&'a self, _: &'a Input) -> BoxFuture<'a, Result<Output, Failure>> {
        Box::pin(async { Err(Failure::Error("connection refused".into())) })
    }
}

struct Server {
    _dir: tempfile::TempDir,
    mail: Mail,
    addr: SocketAddr,
    ana: Account,
    ben: Account,
    org: rp_core::OrgId,
    runtime: Arc<SpamRuntime>,
}

async fn server(settings: Value) -> Server {
    server_with(settings, false).await
}

/// `broken_blobs`: every blob write fails (a full or unwritable disk).
async fn server_with(settings: Value, broken_blobs: bool) -> Server {
    server_with_analyzers(settings, broken_blobs, vec![Arc::new(Fake), Arc::new(Down)]).await
}

async fn server_with_analyzers(
    settings: Value,
    broken_blobs: bool,
    analyzers: Vec<Arc<dyn SpamAnalyzer>>,
) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    if broken_blobs {
        std::fs::write(dir.path().join("blobs"), b"not a directory").unwrap();
    }
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    let mut accounts = Vec::new();
    for (login, name) in [("ana@example.org", "Ana"), ("ben@example.org", "Ben")] {
        accounts.push(
            mail.create_user(org, login, name, rp_core::AccountId::generate().to_string())
                .await
                .unwrap(),
        );
    }
    let mut document = json!({ "categories": {
        "content": { "maxPositive": 100.0, "maxNegative": 0.0 },
        "bayes": { "maxPositive": 100.0, "maxNegative": 0.0 } } });
    if let (Some(base), Some(extra)) = (document.as_object_mut(), settings.as_object()) {
        base.extend(extra.clone());
    }
    mail.save_spam_settings(document, 0).await.unwrap();
    let runtime = Arc::new(SpamRuntime::new(analyzers));
    mail.load_spam(&runtime).await.unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dns = StaticDns::new()
        .txt("sender.test", "v=spf1 ip4:127.0.0.1 -all")
        .address("client.test", "127.0.0.1".parse().unwrap())
        .ptr("127.0.0.1".parse().unwrap(), "client.test");
    let mut config = Config::new(HOST);
    config.filter = Some(Arc::new(Filter::new(
        rp_antispam::Config::new(HOST),
        Resolver::fixed(dns).unwrap(),
    )));
    config.spam = Some(runtime.clone());
    tokio::spawn(serve(listener, mail.clone(), config));
    let ben = accounts.pop().unwrap();
    let ana = accounts.pop().unwrap();
    Server {
        _dir: dir,
        mail,
        addr,
        ana,
        ben,
        org,
        runtime,
    }
}

struct Smtp(BufReader<TcpStream>);

impl Smtp {
    async fn connect(server: &Server) -> Self {
        let tcp = TcpStream::connect(server.addr).await.unwrap();
        let mut smtp = Self(BufReader::new(tcp));
        assert!(smtp.response().await.starts_with("220"));
        assert!(smtp.send("EHLO client.test\r\n").await.starts_with("250"));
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

    /// Sends one message with `subject` to `rcpts`; the reply to the dot.
    async fn message(&mut self, rcpts: &[&str], subject: &str, extra: &str) -> String {
        assert!(
            self.send("MAIL FROM:<eva@sender.test>\r\n")
                .await
                .starts_with("250")
        );
        for rcpt in rcpts {
            let reply = self.send(&format!("RCPT TO:<{rcpt}>\r\n")).await;
            assert!(reply.starts_with("250"), "{reply}");
        }
        assert!(self.send("DATA\r\n").await.starts_with("354"));
        let data = format!(
            "From: Eva <eva@sender.test>\r\nTo: ana@example.org\r\nSubject: {subject}\r\n\
             Date: Fri, 27 Nov 2026 10:00:00 +0000\r\nMessage-ID: <{}@sender.test>\r\n{extra}\r\n\
             Body text here\r\n.\r\n",
            rp_core::AccountId::generate()
        );
        self.send(&data).await
    }
}

async fn stored(server: &Server, account: &Account, mailbox: &str) -> Vec<String> {
    let mailbox = server
        .mail
        .mailbox(account.id, mailbox)
        .await
        .unwrap()
        .unwrap();
    let mut found = Vec::new();
    for row in server.mail.messages(account.id, mailbox.id).await.unwrap() {
        let raw = server.mail.raw(server.org, &row).await.unwrap();
        found.push(String::from_utf8(raw).unwrap());
    }
    found
}

async fn last_trace(mail: &Mail) -> Trace {
    mail.flush_traces().await;
    let page = mail
        .search_traces(TraceQuery {
            limit: 1,
            ..Default::default()
        })
        .await
        .unwrap();
    mail.message_trace(&page.items[0].id)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn clean_mail_gets_our_fields_and_loses_forged_ones() {
    let server = server(json!({})).await;
    let mut c = Smtp::connect(&server).await;
    let reply = c
        .message(
            &["ana@example.org"],
            "Hello",
            "X-Spam-Flag: NO\r\nX-Spam-Score: -100\r\n",
        )
        .await;
    assert!(reply.starts_with("250"), "{reply}");
    let inbox = stored(&server, &server.ana, "INBOX").await;
    assert_eq!(inbox.len(), 1);
    let raw = &inbox[0];
    assert!(raw.contains("X-Spam-Status: No, score="), "{raw}");
    assert!(raw.contains("X-Spam-Score: "), "{raw}");
    assert!(!raw.contains("X-Spam-Score: -100"), "{raw}");
    assert!(!raw.contains("X-Spam-Flag"));
    let trace = last_trace(&server.mail).await;
    let verdict: Value = serde_json::from_str(trace.verdict.as_deref().unwrap()).unwrap();
    assert_eq!(verdict["engine"]["mode"], "native");
    assert_eq!(verdict["engine"]["recipients"][0]["disposition"], "inbox");
    assert_eq!(verdict["engine"]["analyzers"][0]["analyzer"], "heuristics");
    assert_eq!(trace.summary.status, "delivered");
}

#[tokio::test(flavor = "multi_thread")]
async fn content_junks_but_never_refuses_by_default() {
    let server = server(json!({})).await;
    let mut c = Smtp::connect(&server).await;
    let reply = c.message(&["ana@example.org"], "Offer S=6", "").await;
    assert!(reply.starts_with("250"), "{reply}");
    let reply = c.message(&["ana@example.org"], "Offer S=40", "").await;
    assert!(reply.starts_with("250"), "{reply}");
    let junk = stored(&server, &server.ana, "Junk").await;
    assert_eq!(junk.len(), 2);
    assert!(junk.iter().all(|raw| raw.contains("X-Spam-Flag: YES")));
    assert!(
        junk[1].contains("reason=content-reject-disabled"),
        "{}",
        junk[1]
    );
    assert!(stored(&server, &server.ana, "INBOX").await.is_empty());
    let snapshot = server.runtime.metrics().snapshot();
    assert_eq!(snapshot.messages.get("junk"), Some(&2));
    // The trace shows the decision's total, not the inbound filter's alone.
    let trace = last_trace(&server.mail).await;
    let score = trace.summary.spam_score.unwrap();
    assert!(score >= 40.0, "{score}");
    let verdict: Value = serde_json::from_str(trace.verdict.as_deref().unwrap()).unwrap();
    assert_eq!(verdict["action"], "junk");
}

#[tokio::test(flavor = "multi_thread")]
async fn one_recipients_verdict_never_refuses_the_other() {
    let server = server(json!({ "contentReject": true })).await;
    let mut c = Smtp::connect(&server).await;
    // Only ben's scope says spam, far past the reject threshold.
    let reply = c
        .message(&["ana@example.org", "ben@example.org"], "Hi B=40", "")
        .await;
    assert!(reply.starts_with("250"), "{reply}");
    assert_eq!(stored(&server, &server.ana, "INBOX").await.len(), 1);
    let ben = stored(&server, &server.ben, "Junk").await;
    assert_eq!(ben.len(), 1);
    assert!(ben[0].contains("reason=recipients-differ"), "{}", ben[0]);
    let trace = last_trace(&server.mail).await;
    let statuses: Vec<&str> = trace
        .summary
        .recipients
        .iter()
        .map(|r| r.status.as_str())
        .collect();
    assert_eq!(statuses, ["delivered", "junk"]);
    // Everyone over the threshold: refused at DATA.
    let reply = c
        .message(&["ana@example.org", "ben@example.org"], "Spam S=40", "")
        .await;
    assert_eq!(reply, "550 5.7.1 message refused as spam\r\n");
    assert_eq!(last_trace(&server.mail).await.summary.status, "rejected");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_users_sensitivity_changes_only_their_mail() {
    let server = server(json!({})).await;
    server
        .mail
        .put_spam_preference(server.ben.id, json!({ "sensitivity": "high" }))
        .await
        .unwrap();
    let mut c = Smtp::connect(&server).await;
    let reply = c
        .message(&["ana@example.org", "ben@example.org"], "Meh S=3", "")
        .await;
    assert!(reply.starts_with("250"), "{reply}");
    assert_eq!(stored(&server, &server.ana, "INBOX").await.len(), 1);
    let ben = stored(&server, &server.ben, "Junk").await;
    assert_eq!(ben.len(), 1);
    assert!(ben[0].contains("required=3.5"), "{}", ben[0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn quarantined_mail_is_held_and_released_once() {
    let server = server(json!({ "quarantineThreshold": 8.0 })).await;
    let mut c = Smtp::connect(&server).await;
    let reply = c.message(&["ana@example.org"], "Bad S=9", "").await;
    assert!(reply.starts_with("250"), "{reply}");
    assert!(stored(&server, &server.ana, "INBOX").await.is_empty());
    assert!(stored(&server, &server.ana, "Junk").await.is_empty());
    let held = server
        .mail
        .quarantined(QuarantineQuery {
            limit: 10,
            ..QuarantineQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].rcpt, "ana@example.org");
    assert_eq!(held[0].subject.as_deref(), Some("Bad S=9"));
    let trace = last_trace(&server.mail).await;
    assert_eq!(trace.summary.status, "quarantined");
    assert_eq!(held[0].trace_id.as_deref(), Some(trace.summary.id.as_str()));
    let (released, second) = tokio::join!(
        server.mail.release_quarantined(&held[0].id),
        server.mail.release_quarantined(&held[0].id)
    );
    assert_eq!(released.is_ok() as u8 + second.is_ok() as u8, 1);
    let inbox = stored(&server, &server.ana, "INBOX").await;
    assert_eq!(inbox.len(), 1);
    assert!(inbox[0].contains("X-Spam-Flag: YES"));
    assert!(server.mail.quarantined_message(&held[0].id).await.is_err());
}

/// docs/quota.md 1, rules 4 and 6, with the content filter: a copy held
/// in quarantine is not in a mailbox, so its recipient takes the message,
/// and a full mailbox of another recipient gets its copy past the limit
/// instead of making the sender try again.
#[tokio::test(flavor = "multi_thread")]
async fn a_quarantined_copy_takes_the_message_for_a_full_mailbox() {
    let server = server(json!({ "quarantineThreshold": 8.0 })).await;
    server
        .mail
        .put_spam_preference(server.ben.id, json!({ "quarantine": false }))
        .await
        .unwrap();
    let update = rp_mail::admin::UserUpdate {
        quota_bytes: Some(Some(10)),
        ..Default::default()
    };
    server
        .mail
        .update_user(None, server.ben.id, update)
        .await
        .unwrap();
    let mut c = Smtp::connect(&server).await;
    let reply = c
        .message(&["ana@example.org", "ben@example.org"], "Bad S=9", "")
        .await;
    assert!(reply.starts_with("250"), "{reply}");
    let held = server
        .mail
        .quarantined(QuarantineQuery {
            limit: 10,
            ..QuarantineQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].rcpt, "ana@example.org");
    assert_eq!(stored(&server, &server.ben, "Junk").await.len(), 1);
    assert!(server.mail.quota(server.ben.id).await.unwrap().used > 10);
}

/// docs/attachments.md rule 12 with the content filter: the attachment
/// check runs on the copy that would be stored, after the filter and
/// before quarantine, so a message no recipient may get is refused, not
/// held for an administrator to release.
#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_attachment_is_refused_before_quarantine() {
    let server = server(json!({ "quarantineThreshold": 8.0 })).await;
    let revision = server
        .mail
        .attachment_policy("example.org")
        .await
        .unwrap()
        .revision;
    server
        .mail
        .update_attachment_policy(
            "example.org",
            rp_mail::attachments::AttachmentPolicyChange {
                enabled: true,
                use_defaults: false,
                extensions: vec!["exe".to_owned()],
                block_encrypted: false,
                expected_revision: revision,
                save_id: None,
            },
        )
        .await
        .unwrap();
    let mut c = Smtp::connect(&server).await;
    assert!(
        c.send("MAIL FROM:<eva@sender.test>\r\n")
            .await
            .starts_with("250")
    );
    let reply = c.send("RCPT TO:<ana@example.org>\r\n").await;
    assert!(reply.starts_with("250"), "{reply}");
    assert!(c.send("DATA\r\n").await.starts_with("354"));
    let reply = c
        .send(
            "From: Eva <eva@sender.test>\r\nTo: ana@example.org\r\nSubject: Bad S=9\r\n\
             Date: Fri, 27 Nov 2026 10:00:00 +0000\r\nMessage-ID: <exe@sender.test>\r\n\
             MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
             --b\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n\
             --b\r\nContent-Type: application/octet-stream\r\n\
             Content-Disposition: attachment; filename=\"factura.pdf.exe\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\nTVo=\r\n--b--\r\n.\r\n",
        )
        .await;
    assert_eq!(
        reply,
        "550 5.7.1 attachment type not allowed: factura.pdf.exe\r\n"
    );
    let held = server
        .mail
        .quarantined(QuarantineQuery {
            limit: 10,
            ..QuarantineQuery::default()
        })
        .await
        .unwrap();
    assert!(held.is_empty(), "{held:?}");
    assert!(stored(&server, &server.ana, "INBOX").await.is_empty());
    assert!(stored(&server, &server.ana, "Junk").await.is_empty());
    assert_eq!(last_trace(&server.mail).await.summary.status, "rejected");
}

#[tokio::test(flavor = "multi_thread")]
async fn rspamd_failures_follow_the_failure_policy() {
    let server =
        server(json!({ "mode": "rspamd", "rspamd": { "failurePolicy": "tempfail" } })).await;
    let mut c = Smtp::connect(&server).await;
    let reply = c.message(&["ana@example.org"], "S=9", "").await;
    assert_eq!(
        reply,
        "451 4.7.1 content filter unavailable, try again later\r\n"
    );
    assert_eq!(last_trace(&server.mail).await.summary.status, "deferred");
    // With the native fallback the native score decides.
    let settings = server.mail.spam_settings().await.unwrap();
    let mut document = settings.settings.to_json(false);
    document["rspamd"]["failurePolicy"] = json!("native");
    server
        .mail
        .save_spam_settings(document, settings.version)
        .await
        .unwrap();
    server.mail.load_spam(&server.runtime).await.unwrap();
    let reply = c.message(&["ana@example.org"], "S=9", "").await;
    assert!(reply.starts_with("250"), "{reply}");
    assert_eq!(stored(&server, &server.ana, "Junk").await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_domain_policy_decides_for_its_recipients() {
    let server = server(json!({})).await;
    server
        .mail
        .put_spam_domain_policy("example.org", json!({ "junkThreshold": 2.5 }))
        .await
        .unwrap();
    server.mail.load_spam(&server.runtime).await.unwrap();
    let mut c = Smtp::connect(&server).await;
    // 1 (no DKIM) + 2 = 3: Junk under the domain's 2.5, not the server's 5.
    let reply = c.message(&["ana@example.org"], "Hm S=2", "").await;
    assert!(reply.starts_with("250"), "{reply}");
    let junk = stored(&server, &server.ana, "Junk").await;
    assert_eq!(junk.len(), 1);
    assert!(junk[0].contains("required=2.5"), "{}", junk[0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_quarantine_is_a_temporary_failure() {
    let server = server_with(json!({ "quarantineThreshold": 8.0 }), true).await;
    let mut c = Smtp::connect(&server).await;
    let reply = c.message(&["ana@example.org"], "Bad S=9", "").await;
    assert_eq!(reply, "451 4.3.0 temporary failure\r\n");
    let held = server
        .mail
        .quarantined(QuarantineQuery {
            limit: 10,
            ..QuarantineQuery::default()
        })
        .await
        .unwrap();
    assert!(held.is_empty());
    assert_eq!(last_trace(&server.mail).await.summary.status, "deferred");
    // Not counted: the sender will try again.
    assert!(server.runtime.metrics().snapshot().messages.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn only_mail_kept_out_of_junk_is_queued_for_categories() {
    let server = server(json!({ "classify": { "enabled": true, "modelDir": "/models" } })).await;
    let classify = rp_mail::classify::ClassifyRuntime::new();
    let mut c = Smtp::connect(&server).await;
    assert!(
        c.message(&["ana@example.org"], "Hello", "")
            .await
            .starts_with("250")
    );
    let status = server
        .mail
        .classify_status(&server.runtime, &classify)
        .await
        .unwrap();
    assert_eq!(status.pending, 1);
    assert!(
        c.message(&["ana@example.org"], "Junky S=6", "")
            .await
            .starts_with("250")
    );
    assert_eq!(stored(&server, &server.ana, "Junk").await.len(), 1);
    let status = server
        .mail
        .classify_status(&server.runtime, &classify)
        .await
        .unwrap();
    assert_eq!(status.pending, 1);
}

/// A reputation analyzer that hands out a copy token per recipient's
/// organization, as the real one does on delivery: `org.<organization>`.
struct Copies;

impl SpamAnalyzer for Copies {
    fn name(&self) -> &'static str {
        rp_spam::catalog::REPUTATION
    }
    fn kind(&self) -> Kind {
        Kind::Io
    }
    fn analyze<'a>(&'a self, input: &'a Input) -> BoxFuture<'a, Result<Output, Failure>> {
        Box::pin(async move {
            let fields: Vec<String> = input
                .envelope
                .recipients
                .iter()
                .map(|r| format!("org.{}", r.org.clone().unwrap_or_default()))
                .collect();
            Ok(Output {
                facts: Some(json!({ "copyFields": fields })),
                ..Output::default()
            })
        })
    }
}

/// Each recipient's stored copy names the copy its organization received,
/// and an incoming `X-Spam-Copy` field never reaches a mailbox
/// (docs/spam-engine.md 5, "reputation"). Recipients of one organization
/// with the same disposition share one stored copy; a recipient of
/// another organization gets its own.
#[tokio::test(flavor = "multi_thread")]
async fn one_copy_field_per_organization_and_shared_copies() {
    let server = server_with_analyzers(json!({}), false, vec![Arc::new(Copies)]).await;
    let other = server.mail.create_org("p").await.unwrap();
    server.mail.add_domain(other, "other.test").await.unwrap();
    let cid = server
        .mail
        .create_user(
            other,
            "cid@other.test",
            "Cid",
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();
    let mut c = Smtp::connect(&server).await;
    let reply = c
        .message(
            &["ana@example.org", "ben@example.org", "cid@other.test"],
            "Hello",
            "X-Spam-Copy: forged.token\r\n",
        )
        .await;
    assert!(reply.starts_with("250"), "{reply}");
    let mut blobs = Vec::new();
    for account in [&server.ana, &server.ben, &cid] {
        let mailbox = server
            .mail
            .mailbox(account.id, "INBOX")
            .await
            .unwrap()
            .unwrap();
        let rows = server.mail.messages(account.id, mailbox.id).await.unwrap();
        assert_eq!(rows.len(), 1);
        let raw = server.mail.raw(account.org_id, &rows[0]).await.unwrap();
        let raw = String::from_utf8(raw).unwrap();
        let fields: Vec<&str> = raw
            .lines()
            .filter(|l| l.starts_with("X-Spam-Copy:"))
            .collect();
        assert_eq!(fields, [format!("X-Spam-Copy: org.{}", account.org_id)]);
        blobs.push(rows[0].blob_hash.clone());
    }
    assert_eq!(blobs[0], blobs[1], "one organization shares one copy");
    assert_ne!(blobs[0], blobs[2], "another organization has its own");
}

/// A node without models whose AI nodes are all down (docs/classify.md 1):
/// mail is delivered as usual, the `llm` analyzer reports itself skipped
/// without a signal, and the outage is logged as one warning, not one per
/// message.
#[tokio::test(flavor = "multi_thread")]
async fn with_every_ai_node_down_mail_is_delivered_without_the_llm_signal() {
    use rp_spam::remote::{Dispatcher, RemoteLlmAnalyzer, http::HttpTransport};
    // Two addresses nothing listens on.
    let mut nodes = Vec::new();
    for _ in 0..2 {
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        nodes.push(format!("http://{}", closed.local_addr().unwrap()));
    }
    let transport = HttpTransport::new(&nodes, [9; 32]).unwrap();
    let warnings = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = warnings.clone();
    let dispatcher = Arc::new(
        Dispatcher::new(
            nodes,
            Arc::new(transport),
            Arc::new(rp_spam::breaker::SystemClock::default()),
            None,
        )
        .with_warn(move |text| sink.lock().unwrap().push(text)),
    );
    let server = server_with_analyzers(
        json!({ "analyzers": { "llm": { "enabled": true, "observe": false } } }),
        false,
        vec![
            Arc::new(Fake),
            Arc::new(RemoteLlmAnalyzer::new(dispatcher.clone())),
        ],
    )
    .await;
    let mut c = Smtp::connect(&server).await;
    for n in 0..5 {
        let reply = c
            .message(
                &["ana@example.org"],
                &format!("Verify your account {n}"),
                "",
            )
            .await;
        assert!(reply.starts_with("250"), "{reply}");
        let trace = last_trace(&server.mail).await;
        let verdict: Value = serde_json::from_str(trace.verdict.as_deref().unwrap()).unwrap();
        let llm = verdict["engine"]["analyzers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["analyzer"] == "llm")
            .cloned()
            .unwrap_or_else(|| panic!("no llm report in {verdict}"));
        assert_eq!(llm["status"]["status"], "skipped", "{llm}");
        assert!(!verdict.to_string().contains("LLM_"), "{verdict}");
        assert_eq!(verdict["engine"]["recipients"][0]["disposition"], "inbox");
        assert_eq!(trace.summary.status, "delivered");
    }
    assert_eq!(stored(&server, &server.ana, "INBOX").await.len(), 5);
    let warnings = warnings.lock().unwrap().clone();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("cannot connect"), "{warnings:?}");
    // Three failures each opened both breakers: no more requests.
    assert!(dispatcher.status().iter().all(|n| n.breaker == "open"));
}
