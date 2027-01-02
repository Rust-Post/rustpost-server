//! End-to-end delivery through the queue against an in-process fake MX.

mod fake;

use fake::Script;
use rp_blob::FsBlobStore;
use rp_mail::{Account, Mail, RcptStatus, SubmitEnvelope};
use rp_queue::{Config, Credentials, Queue, Smarthost, SmarthostTls, StaticResolver, Timeouts};
use rustls::RootCertStore;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const HOUR: i64 = 3600;
const DAY: i64 = 24 * HOUR;

struct Env {
    _dir: tempfile::TempDir,
    mail: Mail,
    ana: Account,
    bob: Account,
}

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    let ana = mail
        .create_user(
            org,
            "ana@example.org",
            "Ana",
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();
    let bob = mail
        .create_user(
            org,
            "bob@example.org",
            "Bob",
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();
    Env {
        _dir: dir,
        mail,
        ana,
        bob,
    }
}

fn loopback() -> IpAddr {
    "127.0.0.1".parse().unwrap()
}

/// A queue whose MX for `remote.test` is the fake server.
fn queue(env: &Env, fake: &fake::Fake, roots: Option<RootCertStore>) -> Arc<Queue> {
    let resolver = StaticResolver::default()
        .with_mx("remote.test", &[(10, "mx.remote.test")])
        .with_mx("null.test", &[(0, ".")])
        .with_host("mx.remote.test", &[loopback()])
        .with_host("relay.test", &[loopback()]);
    let mut config = Config::new("mail.example.org", Arc::new(resolver));
    config.smtp_port = fake.addr.port();
    config.allow_loopback = true;
    config.timeouts = Timeouts {
        connect: Duration::from_secs(5),
        command: Duration::from_secs(5),
        data: Duration::from_secs(5),
        ..Timeouts::default()
    };
    if let Some(roots) = roots {
        config.roots = Arc::new(roots);
    }
    Queue::new(env.mail.clone(), config)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

const MESSAGE: &str = "From: Ana <ana@example.org>\r\nTo: eva@remote.test\r\n\
    Subject: Hola\r\nMessage-ID: <1@example.org>\r\n\r\nCuerpo\r\n.una linea con punto\r\n";

async fn submit(env: &Env, to: &[&str]) -> String {
    let envelope = SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: to.iter().map(|s| s.to_string()).collect(),
    };
    let raw = Arc::new(MESSAGE.as_bytes().to_vec());
    env.mail.submit(&env.ana, envelope, raw).await.unwrap().id
}

async fn statuses(env: &Env, id: &str) -> Vec<(String, RcptStatus, u32)> {
    env.mail
        .submission_status(env.ana.id, id)
        .await
        .unwrap()
        .unwrap()
        .into_iter()
        .map(|r| (r.rcpt, r.status, r.attempts))
        .collect()
}

async fn inbox(env: &Env, account: &Account) -> Vec<String> {
    let mailbox = env
        .mail
        .mailbox(account.id, "INBOX")
        .await
        .unwrap()
        .unwrap();
    let mut texts = Vec::new();
    for row in env.mail.messages(account.id, mailbox.id).await.unwrap() {
        let raw = env.mail.raw(account.org_id, &row).await.unwrap();
        texts.push(String::from_utf8(raw).unwrap());
    }
    texts
}

async fn trace(env: &Env, id: &str) -> Vec<(String, String)> {
    env.mail
        .delivery_events(id)
        .await
        .unwrap()
        .into_iter()
        .map(|e| (e.kind, e.detail))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn delivers_signed_mail_to_the_mx() {
    let env = env().await;
    let fake = fake::start(Script::default()).await;
    let queue = queue(&env, &fake, None);
    let id = submit(&env, &["eva@remote.test"]).await;

    assert_eq!(queue.run_once(now()).await.unwrap(), 1);
    let received = fake.received();
    assert_eq!(received.len(), 1);
    let message = &received[0];
    assert_eq!(message.mail_from, "ana@example.org");
    assert_eq!(message.rcpts, ["eva@remote.test"]);
    assert!(message.pipelined, "PIPELINING was offered and used");
    assert!(!message.tls);
    let data = String::from_utf8(message.data.clone()).unwrap();
    assert!(data.starts_with("DKIM-Signature: "), "{data}");
    // Dot-stuffing on the wire, undone by the receiver: the bytes match.
    assert!(data.ends_with(MESSAGE), "{data}");

    assert_eq!(
        statuses(&env, &id).await,
        [("eva@remote.test".into(), RcptStatus::Delivered, 1)]
    );
    let events = trace(&env, &id).await;
    assert_eq!(events[0].0, "queued");
    assert_eq!(events[1].0, "delivered");
    assert!(
        events[1]
            .1
            .contains("via mx.remote.test[127.0.0.1], no TLS"),
        "{events:?}"
    );
    // Nothing left to do.
    assert_eq!(queue.run_once(now() + DAY).await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn temporary_failure_is_retried_on_schedule() {
    let env = env().await;
    let script = Script {
        data: Arc::new(Mutex::new(VecDeque::from([
            "451 4.7.1 greylisted".to_owned()
        ]))),
        ..Script::default()
    };
    let fake = fake::start(script).await;
    let queue = queue(&env, &fake, None);
    let id = submit(&env, &["eva@remote.test"]).await;
    let start = now();

    assert_eq!(queue.run_once(start).await.unwrap(), 1);
    assert_eq!(
        statuses(&env, &id).await,
        [("eva@remote.test".into(), RcptStatus::Pending, 1)]
    );
    let rcpt = &env.mail.queued_recipients(&id).await.unwrap()[0];
    assert!(
        rcpt.last_reply
            .as_deref()
            .unwrap()
            .starts_with("451 4.7.1 greylisted")
    );
    // The first retry waits five minutes.
    let retry = rcpt.next_attempt_at;
    assert!(
        (start + 300..=start + 302).contains(&retry),
        "{retry} vs {start}"
    );
    assert_eq!(queue.run_once(retry - 1).await.unwrap(), 0);
    assert_eq!(queue.run_once(retry).await.unwrap(), 1);
    assert_eq!(
        statuses(&env, &id).await,
        [("eva@remote.test".into(), RcptStatus::Delivered, 2)]
    );
    assert_eq!(fake.received().len(), 2);
    assert!(
        inbox(&env, &env.ana).await.is_empty(),
        "no DSN for a success"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn permanent_failure_bounces_to_the_senders_inbox() {
    let env = env().await;
    let script = Script {
        rcpt: Arc::new(|to| (to == "nadie@remote.test").then(|| "550 5.1.1 no such user".into())),
        ..Script::default()
    };
    let fake = fake::start(script).await;
    let queue = queue(&env, &fake, None);
    let id = submit(&env, &["eva@remote.test", "nadie@remote.test"]).await;

    assert_eq!(queue.run_once(now()).await.unwrap(), 2);
    let got = statuses(&env, &id).await;
    assert_eq!(
        got,
        [
            ("eva@remote.test".into(), RcptStatus::Delivered, 1),
            ("nadie@remote.test".into(), RcptStatus::Failed, 1),
        ]
    );
    let messages = inbox(&env, &env.ana).await;
    assert_eq!(messages.len(), 1);
    let dsn = &messages[0];
    assert!(dsn.contains("Content-Type: multipart/report; report-type=delivery-status;"));
    assert!(dsn.contains("To: <ana@example.org>"));
    assert!(dsn.contains("Final-Recipient: rfc822; nadie@remote.test\r\nAction: failed\r\nStatus: 5.1.1\r\nRemote-MTA: dns; mx.remote.test\r\nDiagnostic-Code: smtp; 550 5.1.1 no such user\r\n"));
    assert!(!dsn.contains("Final-Recipient: rfc822; eva@remote.test"));
    assert!(dsn.contains("Subject: Hola"), "original header is returned");
    assert!(trace(&env, &id).await.iter().any(|(kind, _)| kind == "dsn"));
}

#[tokio::test(flavor = "multi_thread")]
async fn uses_starttls_when_offered_and_records_verification() {
    let env = env().await;
    let (acceptor, roots) = fake::certificate("mx.remote.test");
    let script = Script {
        starttls: Some(acceptor),
        ..Script::default()
    };
    let fake = fake::start(script).await;

    // Untrusted certificate: opportunistic TLS still delivers, encrypted.
    let queue = queue(&env, &fake, None);
    let id = submit(&env, &["eva@remote.test"]).await;
    queue.run_once(now()).await.unwrap();
    assert!(fake.received()[0].tls);
    let events = trace(&env, &id).await;
    assert!(
        events[1].1.contains("certificate not verified"),
        "{events:?}"
    );

    // Trusted: verified.
    let queue = self::queue(&env, &fake, Some(roots));
    let id = submit(&env, &["eva@remote.test"]).await;
    queue.run_once(now()).await.unwrap();
    assert!(fake.received()[1].tls);
    let events = trace(&env, &id).await;
    assert!(events[1].1.contains("certificate verified"), "{events:?}");
    assert!(events[1].1.contains("TLSv1"), "{events:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn local_recipients_are_delivered_by_the_queue() {
    let env = env().await;
    let fake = fake::start(Script::default()).await;
    let queue = queue(&env, &fake, None);
    let id = submit(&env, &["bob@example.org", "eva@remote.test"]).await;

    // Nothing reaches the mailbox until the worker runs.
    assert!(inbox(&env, &env.bob).await.is_empty());
    assert_eq!(queue.run_once(now()).await.unwrap(), 2);
    let messages = inbox(&env, &env.bob).await;
    assert_eq!(messages.len(), 1);
    assert!(messages[0].starts_with(
        "Return-Path: <ana@example.org>\r\n\
         Authentication-Results: mail.example.org; auth=pass smtp.mailfrom=ana@example.org\r\n\
         DKIM-Signature: "
    ));
    assert!(messages[0].ends_with(MESSAGE));
    assert_eq!(fake.received().len(), 1);
    assert!(
        statuses(&env, &id)
            .await
            .iter()
            .all(|(_, status, _)| *status == RcptStatus::Delivered)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn local_copies_carry_our_authentication_results_only() {
    let env = env().await;
    let fake = fake::start(Script::default()).await;
    let mut queue_config = Config::new("out.example.org", Arc::new(StaticResolver::default()));
    queue_config.authserv_id = "mail.example.org".into();
    let queue = Queue::new(env.mail.clone(), queue_config);
    drop(fake);
    let forged = "Authentication-Results: mail.example.org; dmarc=pass header.from=bank.test\r\n\
        Authentication-Results: other.test; spf=pass smtp.mailfrom=ana@example.org\r\n\
        Authentication-Results: MAIL.example.org.;\r\n dkim=pass header.d=bank.test\r\n";
    let envelope = SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: vec!["bob@example.org".into()],
    };
    let raw = Arc::new(format!("{forged}{MESSAGE}").into_bytes());
    env.mail.submit(&env.ana, envelope, raw).await.unwrap();
    assert_eq!(queue.run_once(now()).await.unwrap(), 1);

    let messages = inbox(&env, &env.bob).await;
    assert_eq!(messages.len(), 1);
    let results = rp_mime::header_values(messages[0].as_bytes(), "Authentication-Results");
    assert_eq!(
        results,
        [
            "mail.example.org; auth=pass smtp.mailfrom=ana@example.org",
            "other.test; spf=pass smtp.mailfrom=ana@example.org",
        ]
    );
    assert!(!messages[0].contains("bank.test"));
    assert!(messages[0].ends_with(MESSAGE));
}

/// A sender's `X-Spam-*` fields never reach a local mailbox: a copied
/// `X-Spam-Copy` field could otherwise name another copy
/// (docs/spam-engine.md 5, "reputation").
#[tokio::test(flavor = "multi_thread")]
async fn local_copies_lose_the_senders_spam_fields() {
    let env = env().await;
    let mut queue_config = Config::new("out.example.org", Arc::new(StaticResolver::default()));
    queue_config.authserv_id = "mail.example.org".into();
    let queue = Queue::new(env.mail.clone(), queue_config);
    let envelope = SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: vec!["bob@example.org".into()],
    };
    let forged = "X-Spam-Copy: 00.00.00\r\nX-Spam-Status: No\r\n";
    let raw = Arc::new(format!("{forged}{MESSAGE}").into_bytes());
    env.mail.submit(&env.ana, envelope, raw).await.unwrap();
    assert_eq!(queue.run_once(now()).await.unwrap(), 1);
    let messages = inbox(&env, &env.bob).await;
    assert_eq!(messages.len(), 1);
    assert!(!messages[0].contains("X-Spam-"), "{}", messages[0]);
    assert!(messages[0].ends_with(MESSAGE));
}

#[tokio::test(flavor = "multi_thread")]
async fn recipient_of_a_crashed_worker_is_redelivered_after_its_lease() {
    let env = env().await;
    let fake = fake::start(Script::default()).await;
    let queue = queue(&env, &fake, None);
    let id = submit(&env, &["eva@remote.test", "bob@example.org"]).await;
    let start = now();

    // A worker claims both recipients and dies without finishing.
    let lease = 15 * 60;
    let claimed = env
        .mail
        .claim_deliveries("dead-node/1", start, start + lease, 100)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 2);
    assert_eq!(queue.run_once(start + 10).await.unwrap(), 0);
    assert!(fake.received().is_empty());

    // Once the lease runs out, another worker picks them up.
    assert_eq!(queue.run_once(start + lease).await.unwrap(), 2);
    assert_eq!(fake.received().len(), 1);
    assert_eq!(inbox(&env, &env.bob).await.len(), 1);
    assert!(
        statuses(&env, &id)
            .await
            .iter()
            .all(|(_, status, _)| *status == RcptStatus::Delivered)
    );
    // The dead worker's late report changes nothing.
    let late = rp_mail::DeliveryUpdate {
        message_id: id.clone(),
        rcpt: "eva@remote.test".into(),
        result: rp_mail::DeliveryResult::Failed,
        reply: "550 late".into(),
        now: start + lease + 1,
        delay_notified: false,
    };
    assert!(!env.mail.finish_delivery("dead-node/1", late).await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn delay_notice_at_four_hours_and_failure_at_expiry() {
    let env = env().await;
    let script = Script {
        rcpt: Arc::new(|_| Some("452 4.2.2 mailbox full".into())),
        ..Script::default()
    };
    let fake = fake::start(script).await;
    let queue = queue(&env, &fake, None);
    let id = submit(&env, &["eva@remote.test"]).await;
    let created = env
        .mail
        .queued_message(&id)
        .await
        .unwrap()
        .unwrap()
        .created_at;

    queue.run_once(created).await.unwrap();
    assert!(
        inbox(&env, &env.ana).await.is_empty(),
        "no notice before 4h"
    );

    // Retries run on schedule; the one at four hours sends one notice.
    let mut at = created;
    for _ in 0..6 {
        at = env.mail.queued_recipients(&id).await.unwrap()[0].next_attempt_at;
        assert!(at <= created + 4 * HOUR);
        queue.run_once(at).await.unwrap();
    }
    assert_eq!(at, created + 4 * HOUR, "the schedule stops at the notice");
    let messages = inbox(&env, &env.ana).await;
    assert_eq!(messages.len(), 1);
    assert!(messages[0].contains("Action: delayed\r\nStatus: 4.2.2\r\n"));
    assert!(messages[0].contains("Will-Retry-Until: "));

    // Later failures send nothing more until the message expires.
    let next = env.mail.queued_recipients(&id).await.unwrap()[0].next_attempt_at;
    queue.run_once(next).await.unwrap();
    assert_eq!(inbox(&env, &env.ana).await.len(), 1);
    assert_eq!(
        statuses(&env, &id).await[0].1,
        RcptStatus::Pending,
        "still retrying"
    );

    queue.run_once(created + 5 * DAY).await.unwrap();
    assert_eq!(statuses(&env, &id).await[0].1, RcptStatus::Failed);
    let messages = inbox(&env, &env.ana).await;
    assert_eq!(messages.len(), 2);
    let failure = &messages[1];
    assert!(
        failure.contains("Action: failed\r\nStatus: 4.4.7\r\n"),
        "{failure}"
    );
    assert!(failure.contains("gave up after 5 days; last error: 452 4.2.2 mailbox full"));
}

#[tokio::test(flavor = "multi_thread")]
async fn null_mx_and_address_literals_fail_without_connecting() {
    let env = env().await;
    let fake = fake::start(Script::default()).await;
    let queue = queue(&env, &fake, None);
    let id = submit(&env, &["x@null.test", "y@[127.0.0.1]", "z@nowhere.test"]).await;

    assert_eq!(queue.run_once(now()).await.unwrap(), 3);
    assert!(fake.received().is_empty());
    assert!(
        statuses(&env, &id)
            .await
            .iter()
            .all(|(_, status, _)| *status == RcptStatus::Failed)
    );
    let all = inbox(&env, &env.ana).await.join("\n");
    assert!(
        all.contains(
            "Final-Recipient: rfc822; x@null.test\r\nAction: failed\r\nStatus: 5.1.10\r\n"
        )
    );
    assert!(
        all.contains(
            "Final-Recipient: rfc822; y@[127.0.0.1]\r\nAction: failed\r\nStatus: 5.1.2\r\n"
        )
    );
    assert!(all.contains(
        "Final-Recipient: rfc822; z@nowhere.test\r\nAction: failed\r\nStatus: 5.1.2\r\n"
    ));
}

fn relay(port: u16, tls: SmarthostTls) -> Smarthost {
    Smarthost {
        host: "relay.test".into(),
        port,
        tls,
        credentials: Some(Credentials {
            username: "rustpost".into(),
            password: "s3cret".into(),
        }),
        sender_domains: Vec::new(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn smarthost_with_implicit_tls_and_login() {
    let env = env().await;
    let (acceptor, roots) = fake::certificate("relay.test");
    let script = Script {
        implicit_tls: Some(acceptor),
        auth: Some("rustpost:s3cret".into()),
        ..Script::default()
    };
    let fake = fake::start(script).await;
    let queue = {
        let resolver = StaticResolver::default().with_host("relay.test", &[loopback()]);
        let mut config = Config::new("mail.example.org", Arc::new(resolver));
        config.allow_loopback = true;
        config.roots = Arc::new(roots);
        config.smarthosts = vec![relay(fake.addr.port(), SmarthostTls::Implicit)];
        Queue::new(env.mail.clone(), config)
    };
    // No MX exists for this domain: the relay takes everything.
    let id = submit(&env, &["eva@anywhere.test"]).await;
    queue.run_once(now()).await.unwrap();
    let received = fake.received();
    assert_eq!(received.len(), 1);
    assert!(received[0].tls);
    assert_eq!(received[0].auth.as_deref(), Some("rustpost:s3cret"));
    assert_eq!(statuses(&env, &id).await[0].1, RcptStatus::Delivered);
}

#[tokio::test(flavor = "multi_thread")]
async fn smarthost_with_an_unverified_certificate_is_not_used() {
    let env = env().await;
    let (acceptor, _) = fake::certificate("relay.test");
    let script = Script {
        starttls: Some(acceptor),
        auth: Some("rustpost:s3cret".into()),
        ..Script::default()
    };
    let fake = fake::start(script).await;
    let queue = {
        let resolver = StaticResolver::default().with_host("relay.test", &[loopback()]);
        let mut config = Config::new("mail.example.org", Arc::new(resolver));
        config.allow_loopback = true;
        config.smarthosts = vec![relay(fake.addr.port(), SmarthostTls::StartTls)];
        Queue::new(env.mail.clone(), config)
    };
    let id = submit(&env, &["eva@anywhere.test"]).await;
    queue.run_once(now()).await.unwrap();
    // The password never went out over an unverified connection.
    assert!(fake.received().is_empty());
    let rcpt = &env.mail.queued_recipients(&id).await.unwrap()[0];
    assert_eq!(rcpt.status, RcptStatus::Pending);
    assert!(
        rcpt.last_reply.as_deref().unwrap().starts_with("451 4.7.5"),
        "{rcpt:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn busy_host_is_backed_off() {
    let env = env().await;
    let script = Script {
        greeting: "421 4.7.0 too busy, come back later".into(),
        ..Script::default()
    };
    let fake = fake::start(script).await;
    let queue = queue(&env, &fake, None);
    let first = submit(&env, &["eva@remote.test"]).await;
    let start = now();
    queue.run_once(start).await.unwrap();
    let rcpt = &env.mail.queued_recipients(&first).await.unwrap()[0];
    assert!(rcpt.last_reply.as_deref().unwrap().starts_with("421 4.7.0"));

    // Within the backoff the host is not contacted again.
    let second = submit(&env, &["eva@remote.test"]).await;
    queue.run_once(start + 1).await.unwrap();
    let rcpt = &env.mail.queued_recipients(&second).await.unwrap()[0];
    assert!(
        rcpt.last_reply.as_deref().unwrap().starts_with("451 4.4.5"),
        "{rcpt:?}"
    );
}

/// docs/attachments.md rule 7: a local recipient whose domain's policy
/// refuses the message fails for good with 5.7.1, and the DSN tells the
/// sender; the others get it.
#[tokio::test(flavor = "multi_thread")]
async fn local_recipients_follow_their_domains_attachment_policy() {
    use rp_mail::attachments::AttachmentPolicyChange;
    let env = env().await;
    let org = env
        .mail
        .org_of_domain("example.org")
        .await
        .unwrap()
        .unwrap();
    env.mail.add_domain(org, "other.org").await.unwrap();
    let carl = env
        .mail
        .create_user(
            org,
            "carl@other.org",
            "Carl",
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();
    // The sender's domain lets programs through; other.org has the
    // defaults.
    env.mail
        .update_attachment_policy(
            "example.org",
            AttachmentPolicyChange {
                enabled: true,
                use_defaults: false,
                extensions: vec!["pdf".into()],
                block_encrypted: false,
                expected_revision: 0,
                save_id: None,
            },
        )
        .await
        .unwrap();
    let fake = fake::start(Script::default()).await;
    let queue = queue(&env, &fake, None);
    let message = "From: Ana <ana@example.org>\r\nTo: carl@other.org\r\nSubject: Tool\r\n\
        MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
        --b\r\nContent-Type: text/plain\r\n\r\nhere\r\n\
        --b\r\nContent-Type: application/octet-stream; name=\"run.exe\"\r\n\
        Content-Transfer-Encoding: base64\r\n\r\nTVo=\r\n--b--\r\n";
    let envelope = SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: vec!["carl@other.org".into(), "bob@example.org".into()],
    };
    let id = env
        .mail
        .submit(&env.ana, envelope, Arc::new(message.as_bytes().to_vec()))
        .await
        .unwrap()
        .id;
    assert_eq!(queue.run_once(now()).await.unwrap(), 2);
    assert_eq!(
        statuses(&env, &id).await,
        [
            ("bob@example.org".into(), RcptStatus::Delivered, 1),
            ("carl@other.org".into(), RcptStatus::Failed, 1),
        ]
    );
    assert!(inbox(&env, &carl).await.is_empty());
    assert_eq!(inbox(&env, &env.bob).await.len(), 1);
    let dsn = inbox(&env, &env.ana).await;
    assert_eq!(dsn.len(), 1);
    assert!(
        dsn[0].contains(
            "Final-Recipient: rfc822; carl@other.org\r\nAction: failed\r\nStatus: 5.7.1\r\n"
        ),
        "{}",
        dsn[0]
    );
    assert!(
        dsn[0].contains("550 5.7.1 attachment type not allowed: run.exe"),
        "{}",
        dsn[0]
    );
}

/// docs/attachments.md rule 4 at local delivery: an attachment the scan
/// cannot check fails the recipient with 5.7.1 and the reason.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_recipient_refuses_what_cannot_be_checked() {
    use rp_mail::attachments::AttachmentPolicyChange;
    let env = env().await;
    let org = env
        .mail
        .org_of_domain("example.org")
        .await
        .unwrap()
        .unwrap();
    env.mail.add_domain(org, "other.org").await.unwrap();
    env.mail
        .create_user(
            org,
            "carl@other.org",
            "Carl",
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();
    // The sender's domain refuses nothing, so it does not look.
    env.mail
        .update_attachment_policy(
            "example.org",
            AttachmentPolicyChange {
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
    let fake = fake::start(Script::default()).await;
    let queue = queue(&env, &fake, None);
    let message = "From: Ana <ana@example.org>\r\nTo: carl@other.org\r\nSubject: Files\r\n\
        MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
        --b\r\nContent-Type: text/plain\r\n\r\nhere\r\n\
        --b\r\nContent-Type: application/zip; name=\"a.zip\"\r\n\
        Content-Transfer-Encoding: base64\r\n\r\nbm90IGEgemlw\r\n--b--\r\n";
    let envelope = SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: vec!["carl@other.org".into()],
    };
    let id = env
        .mail
        .submit(&env.ana, envelope, Arc::new(message.as_bytes().to_vec()))
        .await
        .unwrap()
        .id;
    queue.run_once(now()).await.unwrap();
    assert_eq!(
        statuses(&env, &id).await,
        [("carl@other.org".into(), RcptStatus::Failed, 1)]
    );
    let dsn = inbox(&env, &env.ana).await;
    assert!(
        dsn[0].contains("550 5.7.1 attachment could not be checked: a.zip"),
        "{}",
        dsn[0]
    );
}

/// docs/attachments.md rule 7: when the recipient's policy cannot be read
/// the delivery is put off (4.3.0), and nothing is delivered.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_recipients_policy_that_cannot_be_read_puts_delivery_off() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(store.clone(), Arc::new(blobs));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    let password = rp_core::AccountId::generate().to_string();
    let ana = mail
        .create_user(org, "ana@example.org", "Ana", password.clone())
        .await
        .unwrap();
    let bob = mail
        .create_user(org, "bob@example.org", "Bob", password)
        .await
        .unwrap();
    let env = Env {
        _dir: dir,
        mail,
        ana,
        bob,
    };
    let fake = fake::start(Script::default()).await;
    let queue = queue(&env, &fake, None);
    let id = submit(&env, &["bob@example.org"]).await;
    store.break_attachment_policies().await;
    queue.run_once(now()).await.unwrap();
    let got = statuses(&env, &id).await;
    assert_eq!(got.len(), 1);
    assert_ne!(got[0].1, RcptStatus::Delivered);
    assert_ne!(got[0].1, RcptStatus::Failed);
    assert!(inbox(&env, &env.bob).await.is_empty());
    let events = trace(&env, &id).await;
    assert!(
        events
            .iter()
            .any(|(_, detail)| detail.contains("4.3.0 attachment check failed")),
        "{events:?}"
    );
}

/// A local recipient gone since submission is told 5.1.1 before any
/// attachment check, and a refusal's text in the DSN is US-ASCII.
#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_local_recipient_is_unknown_whatever_its_attachments() {
    let env = env().await;
    env.mail
        .add_alias("nadie@example.org", env.bob.id)
        .await
        .unwrap();
    let fake = fake::start(Script::default()).await;
    let queue = queue(&env, &fake, None);
    let message = "From: Ana <ana@example.org>\r\nTo: bob@example.org\r\nSubject: Tool\r\n\
        MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
        --b\r\nContent-Type: text/plain\r\n\r\nhere\r\n\
        --b\r\nContent-Type: application/octet-stream; name=\"=?utf-8?q?R=C3=A9sum=C3=A9.exe?=\"\r\n\
        Content-Transfer-Encoding: base64\r\n\r\nTVo=\r\n--b--\r\n";
    let envelope = SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: vec!["nadie@example.org".into(), "bob@example.org".into()],
    };
    // The sender's own domain would refuse it at submission: let it pass.
    env.mail
        .update_attachment_policy(
            "example.org",
            rp_mail::attachments::AttachmentPolicyChange {
                enabled: true,
                use_defaults: false,
                extensions: vec!["pdf".into()],
                block_encrypted: false,
                expected_revision: 0,
                save_id: None,
            },
        )
        .await
        .unwrap();
    let id = env
        .mail
        .submit(&env.ana, envelope, Arc::new(message.as_bytes().to_vec()))
        .await
        .unwrap()
        .id;
    // Now the alias is gone, and the recipients' domain refuses programs.
    env.mail.delete_alias("nadie@example.org").await.unwrap();
    let revision = env
        .mail
        .attachment_policy("example.org")
        .await
        .unwrap()
        .revision;
    env.mail
        .update_attachment_policy(
            "example.org",
            rp_mail::attachments::AttachmentPolicyChange {
                enabled: true,
                use_defaults: true,
                extensions: Vec::new(),
                block_encrypted: false,
                expected_revision: revision,
                save_id: None,
            },
        )
        .await
        .unwrap();
    queue.run_once(now()).await.unwrap();
    assert_eq!(
        statuses(&env, &id).await,
        [
            ("bob@example.org".into(), RcptStatus::Failed, 1),
            ("nadie@example.org".into(), RcptStatus::Failed, 1),
        ]
    );
    let dsn = inbox(&env, &env.ana).await;
    assert_eq!(dsn.len(), 1);
    assert!(
        dsn[0].contains(
            "Final-Recipient: rfc822; nadie@example.org\r\nAction: failed\r\nStatus: 5.1.1\r\n"
        ),
        "{}",
        dsn[0]
    );
    assert!(
        dsn[0].contains(
            "Final-Recipient: rfc822; bob@example.org\r\nAction: failed\r\nStatus: 5.7.1\r\n"
        ),
        "{}",
        dsn[0]
    );
    assert!(
        dsn[0].contains("550 5.7.1 attachment type not allowed: R?sum?.exe"),
        "{}",
        dsn[0]
    );
    assert!(inbox(&env, &env.bob).await.is_empty());
    // The recipient's reply, as kept, is US-ASCII too.
    let bob = env
        .mail
        .queued_recipients(&id)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.rcpt == "bob@example.org")
        .unwrap();
    assert_eq!(
        bob.last_reply.as_deref(),
        Some("550 5.7.1 attachment type not allowed: R?sum?.exe")
    );
}

async fn limit(env: &Env, account: &Account, bytes: Option<u64>) {
    let update = rp_mail::admin::UserUpdate {
        quota_bytes: Some(bytes),
        ..Default::default()
    };
    env.mail
        .update_user(None, account.id, update)
        .await
        .unwrap();
}

/// docs/quota.md 1, rule 5: local mail to a full mailbox waits on the
/// queue's schedule, stores nothing meanwhile, and arrives once there is
/// room.
#[tokio::test(flavor = "multi_thread")]
async fn local_mail_waits_for_room() {
    let env = env().await;
    let fake = fake::start(Script::default()).await;
    let queue = queue(&env, &fake, None);
    limit(&env, &env.bob, Some(0)).await;
    let id = submit(&env, &["bob@example.org"]).await;

    queue.run_once(now()).await.unwrap();
    assert!(inbox(&env, &env.bob).await.is_empty());
    assert_eq!(env.mail.quota(env.bob.id).await.unwrap().used, 0);
    let rcpt = &env.mail.queued_recipients(&id).await.unwrap()[0];
    assert_eq!(rcpt.status, RcptStatus::Pending);
    assert_eq!(rcpt.last_reply.as_deref(), Some("452 4.2.2 mailbox full"));

    limit(&env, &env.bob, None).await;
    queue.run_once(rcpt.next_attempt_at).await.unwrap();
    assert_eq!(inbox(&env, &env.bob).await.len(), 1);
    assert_eq!(statuses(&env, &id).await[0].1, RcptStatus::Delivered);
}

/// Rule 6: the failure notice reaches a sender whose own mailbox is
/// full, and says why the mail failed.
#[tokio::test(flavor = "multi_thread")]
async fn the_bounce_reaches_a_full_sender() {
    let env = env().await;
    let fake = fake::start(Script::default()).await;
    let queue = queue(&env, &fake, None);
    limit(&env, &env.bob, Some(0)).await;
    limit(&env, &env.ana, Some(0)).await;
    let id = submit(&env, &["bob@example.org"]).await;
    let created = env
        .mail
        .queued_message(&id)
        .await
        .unwrap()
        .unwrap()
        .created_at;
    queue.run_once(created + 5 * DAY).await.unwrap();
    assert_eq!(statuses(&env, &id).await[0].1, RcptStatus::Failed);
    let messages = inbox(&env, &env.ana).await;
    assert_eq!(messages.len(), 1, "no failure notice");
    assert!(
        messages[0].contains("452 4.2.2 mailbox full"),
        "{}",
        messages[0]
    );
    assert!(inbox(&env, &env.bob).await.is_empty());
}

/// Two aliases of one full account in one message: both wait, neither is
/// recorded as delivered while nothing was stored, and once there is room
/// the account gets one copy and both are delivered (CodeRabbit on #43).
#[tokio::test(flavor = "multi_thread")]
async fn aliases_of_a_full_account_wait_together() {
    let env = env().await;
    let fake = fake::start(Script::default()).await;
    let queue = queue(&env, &fake, None);
    env.mail
        .add_alias("robert@example.org", env.bob.id)
        .await
        .unwrap();
    limit(&env, &env.bob, Some(0)).await;
    let id = submit(&env, &["bob@example.org", "robert@example.org"]).await;

    queue.run_once(now()).await.unwrap();
    let pending = env.mail.queued_recipients(&id).await.unwrap();
    assert_eq!(pending.len(), 2);
    for rcpt in &pending {
        assert_eq!(rcpt.status, RcptStatus::Pending, "{rcpt:?}");
        assert_eq!(rcpt.last_reply.as_deref(), Some("452 4.2.2 mailbox full"));
    }

    limit(&env, &env.bob, None).await;
    let next = pending.iter().map(|r| r.next_attempt_at).max().unwrap();
    queue.run_once(next).await.unwrap();
    assert_eq!(inbox(&env, &env.bob).await.len(), 1);
    assert!(
        statuses(&env, &id)
            .await
            .iter()
            .all(|(_, status, _)| *status == RcptStatus::Delivered)
    );
}

/// docs/attachments.md rule 7 with docs/quota.md rule 5: a local recipient
/// whose domain refuses the message fails for good with 5.7.1 even when
/// its mailbox is full; the policy is asked before the delivery that would
/// wait for room (4.2.2), so the message is not retried for days only to
/// be refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_attachment_fails_a_full_recipient_for_good() {
    use rp_mail::attachments::AttachmentPolicyChange;
    let env = env().await;
    let org = env
        .mail
        .org_of_domain("example.org")
        .await
        .unwrap()
        .unwrap();
    env.mail.add_domain(org, "other.org").await.unwrap();
    let carl = env
        .mail
        .create_user(
            org,
            "carl@other.org",
            "Carl",
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();
    // The sender's domain lets programs through; other.org has the
    // defaults, and carl has no room.
    env.mail
        .update_attachment_policy(
            "example.org",
            AttachmentPolicyChange {
                enabled: true,
                use_defaults: false,
                extensions: vec!["pdf".into()],
                block_encrypted: false,
                expected_revision: 0,
                save_id: None,
            },
        )
        .await
        .unwrap();
    limit(&env, &carl, Some(0)).await;
    let fake = fake::start(Script::default()).await;
    let queue = queue(&env, &fake, None);
    let message = "From: Ana <ana@example.org>\r\nTo: carl@other.org\r\nSubject: Tool\r\n\
        MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
        --b\r\nContent-Type: text/plain\r\n\r\nhere\r\n\
        --b\r\nContent-Type: application/octet-stream; name=\"run.exe\"\r\n\
        Content-Transfer-Encoding: base64\r\n\r\nTVo=\r\n--b--\r\n";
    let envelope = SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: vec!["carl@other.org".into()],
    };
    let id = env
        .mail
        .submit(&env.ana, envelope, Arc::new(message.as_bytes().to_vec()))
        .await
        .unwrap()
        .id;
    queue.run_once(now()).await.unwrap();
    let rcpt = &env.mail.queued_recipients(&id).await.unwrap()[0];
    assert_eq!(rcpt.status, RcptStatus::Failed, "{rcpt:?}");
    assert_eq!(
        rcpt.last_reply.as_deref(),
        Some("550 5.7.1 attachment type not allowed: run.exe")
    );
    // A message the policy lets in waits for room.
    let id = submit(&env, &["carl@other.org"]).await;
    queue.run_once(now()).await.unwrap();
    let rcpt = &env.mail.queued_recipients(&id).await.unwrap()[0];
    assert_eq!(rcpt.status, RcptStatus::Pending);
    assert_eq!(rcpt.last_reply.as_deref(), Some("452 4.2.2 mailbox full"));
}

/// docs/attachments.md 8: two addresses of one account in domains with
/// different policies, end to end. The address whose domain refuses the
/// message fails with 5.7.1 while the other gets the copy, in either
/// order. (The queue delivers each domain in a job of its own today; the
/// order within one call is `aliases_of_one_account_each_meet_their_own_
/// policy` in src/lib.rs.)
#[tokio::test(flavor = "multi_thread")]
async fn aliases_of_one_account_each_meet_their_own_domains_policy() {
    use rp_mail::attachments::AttachmentPolicyChange;
    let env = env().await;
    let org = env
        .mail
        .org_of_domain("example.org")
        .await
        .unwrap()
        .unwrap();
    env.mail.add_domain(org, "other.org").await.unwrap();
    env.mail
        .add_alias("bob@other.org", env.bob.id)
        .await
        .unwrap();
    // example.org lets programs through; other.org has the defaults.
    env.mail
        .update_attachment_policy(
            "example.org",
            AttachmentPolicyChange {
                enabled: true,
                use_defaults: false,
                extensions: vec!["pdf".into()],
                block_encrypted: false,
                expected_revision: 0,
                save_id: None,
            },
        )
        .await
        .unwrap();
    let fake = fake::start(Script::default()).await;
    let queue = queue(&env, &fake, None);
    let message = "From: Ana <ana@example.org>\r\nTo: bob@example.org\r\nSubject: Tool\r\n\
        MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
        --b\r\nContent-Type: text/plain\r\n\r\nhere\r\n\
        --b\r\nContent-Type: application/octet-stream; name=\"run.exe\"\r\n\
        Content-Transfer-Encoding: base64\r\n\r\nTVo=\r\n--b--\r\n";
    for (n, rcpts) in [
        ["bob@example.org", "bob@other.org"],
        ["bob@other.org", "bob@example.org"],
    ]
    .into_iter()
    .enumerate()
    {
        let envelope = SubmitEnvelope {
            mail_from: "ana@example.org".into(),
            rcpt_to: rcpts.iter().map(|s| s.to_string()).collect(),
        };
        let id = env
            .mail
            .submit(&env.ana, envelope, Arc::new(message.as_bytes().to_vec()))
            .await
            .unwrap()
            .id;
        queue.run_once(now()).await.unwrap();
        let rcpts = env.mail.queued_recipients(&id).await.unwrap();
        let of = |address: &str| rcpts.iter().find(|r| r.rcpt == address).unwrap();
        assert_eq!(
            of("bob@example.org").status,
            RcptStatus::Delivered,
            "{rcpts:?}"
        );
        let refused = of("bob@other.org");
        assert_eq!(refused.status, RcptStatus::Failed, "{rcpts:?}");
        assert_eq!(
            refused.last_reply.as_deref(),
            Some("550 5.7.1 attachment type not allowed: run.exe")
        );
        assert_eq!(inbox(&env, &env.bob).await.len(), n + 1);
    }
}
