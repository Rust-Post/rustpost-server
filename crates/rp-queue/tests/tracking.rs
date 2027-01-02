//! What the queue reports to the message trace, against the fake MX.

// The fake MX serves the delivery tests too; not all of it is used here.
#[allow(dead_code)]
mod fake;

use fake::Script;
use rp_blob::FsBlobStore;
use rp_mail::trace::Trace;
use rp_mail::{Account, Mail, SubmitEnvelope, SubmitOrigin};
use rp_queue::{Config, Queue, StaticResolver, Timeouts};
use rustls::RootCertStore;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MESSAGE: &str = "From: Ana <ana@example.org>\r\nTo: eva@remote.test\r\n\
    Subject: Hola\r\nMessage-ID: <1@example.org>\r\n\r\nCuerpo\r\n";

struct Env {
    _dir: tempfile::TempDir,
    mail: Mail,
    ana: Account,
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
    mail.create_user(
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
    }
}

fn queue(env: &Env, fake: &fake::Fake, roots: Option<RootCertStore>) -> Arc<Queue> {
    let resolver = StaticResolver::default()
        .with_mx("remote.test", &[(10, "mx.remote.test")])
        .with_mx("null.test", &[(0, ".")])
        .with_host("mx.remote.test", &["127.0.0.1".parse().unwrap()]);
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

async fn submit(env: &Env, to: &[&str]) -> String {
    let envelope = SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: to.iter().map(|s| s.to_string()).collect(),
    };
    let raw = Arc::new(MESSAGE.as_bytes().to_vec());
    let origin = SubmitOrigin {
        source: "smtp",
        client: Some(("192.0.2.9".parse().unwrap(), "laptop.test".into())),
        tls: true,
    };
    env.mail
        .submit_from(&env.ana, envelope, raw, origin)
        .await
        .unwrap()
        .id
}

async fn trace(env: &Env, id: &str) -> Trace {
    env.mail.flush_traces().await;
    env.mail.message_trace(id).await.unwrap().unwrap()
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

fn states(trace: &Trace) -> Vec<(&str, &str)> {
    trace
        .summary
        .recipients
        .iter()
        .map(|r| (r.rcpt.as_str(), r.status.as_str()))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_submission_is_traced_from_queue_to_delivery() {
    let env = env().await;
    let (acceptor, roots) = fake::certificate("mx.remote.test");
    let script = Script {
        starttls: Some(acceptor),
        ..Script::default()
    };
    let fake = fake::start(script).await;
    let queue = queue(&env, &fake, Some(roots));
    let id = submit(&env, &["Bob@example.org", "eva@remote.test"]).await;

    let queued = trace(&env, &id).await;
    let summary = &queued.summary;
    assert_eq!(
        (summary.direction.as_str(), summary.status.as_str()),
        ("outbound", "queued")
    );
    assert_eq!(summary.sender, "ana@example.org");
    assert_eq!(summary.subject.as_deref(), Some("Hola"));
    assert_eq!(summary.message_id.as_deref(), Some("1@example.org"));
    assert!(summary.size.unwrap() > MESSAGE.len() as u64, "signed size");
    assert_eq!(
        states(&queued),
        [("bob@example.org", "queued"), ("eva@remote.test", "queued")]
    );
    assert_eq!(queued.account.as_deref(), Some("ana@example.org"));
    assert_eq!(queued.source, "smtp");
    assert_eq!(queued.client_ip.as_deref(), Some("192.0.2.9"));
    assert_eq!(
        events(&queued),
        [
            (
                "submitted".into(),
                String::new(),
                json!({ "account": "ana@example.org", "source": "smtp",
                    "clientIp": "192.0.2.9", "tls": true })
            ),
            ("queued".into(), String::new(), json!({ "queueId": id })),
        ]
    );

    assert_eq!(queue.run_once(now()).await.unwrap(), 2);
    let done = trace(&env, &id).await;
    assert_eq!(done.summary.status, "delivered");
    assert_eq!(
        states(&done),
        [
            ("bob@example.org", "delivered"),
            ("eva@remote.test", "delivered")
        ]
    );
    let after: Vec<_> = events(&done).into_iter().skip(2).collect();
    // The local recipient's filter events, then the attempts.
    let filter: Vec<_> = after.iter().filter(|e| e.0 != "attempt").collect();
    let kinds: Vec<_> = filter
        .iter()
        .map(|e| (e.0.as_str(), e.1.as_str()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("sieve", "bob@example.org"),
            ("delivered", "bob@example.org")
        ]
    );
    assert_eq!(filter[0].2["result"], "skipped");
    assert_eq!(
        filter[1].2,
        json!({ "mailbox": "inbox", "path": "INBOX", "local": true })
    );
    let attempts: Vec<_> = after.into_iter().filter(|e| e.0 == "attempt").collect();
    assert_eq!(attempts.len(), 2);
    let of = |rcpt: &str| {
        let found = attempts.iter().find(|(_, r, _)| r == rcpt).unwrap();
        assert_eq!(found.0, "attempt");
        found.2.clone()
    };
    assert_eq!(
        of("bob@example.org"),
        json!({ "result": "delivered", "local": true, "remoteHost": null, "remoteIp": null,
            "tls": null, "tlsPolicy": null, "reply": "250 2.0.0 delivered to mailbox",
            "nextAttemptAt": null })
    );
    let remote = of("eva@remote.test");
    assert_eq!(remote["result"], "delivered");
    assert_eq!(remote["local"], false);
    assert_eq!(remote["remoteHost"], "mx.remote.test");
    assert_eq!(remote["remoteIp"], "127.0.0.1");
    assert_eq!(remote["tls"]["verified"], true);
    assert_eq!(remote["tlsPolicy"], "opportunistic");
    assert!(
        remote["tls"]["version"]
            .as_str()
            .unwrap()
            .starts_with("TLSv1")
    );
    assert!(remote["reply"].as_str().unwrap().starts_with("250"));
    // The reply is the server's own, without our note about the route.
    assert!(!remote["reply"].as_str().unwrap().contains("via "));
}

#[tokio::test(flavor = "multi_thread")]
async fn retries_and_bounces_are_traced() {
    let env = env().await;
    let script = Script {
        rcpt: Arc::new(|to| (to == "nadie@remote.test").then(|| "550 5.1.1 no such user".into())),
        data: Arc::new(Mutex::new(VecDeque::from([
            "451 4.7.1 greylisted".to_owned()
        ]))),
        ..Script::default()
    };
    let fake = fake::start(script).await;
    let queue = queue(&env, &fake, None);
    let id = submit(&env, &["eva@remote.test", "nadie@remote.test"]).await;
    let start = now();

    assert_eq!(queue.run_once(start).await.unwrap(), 2);
    let first = trace(&env, &id).await;
    // One recipient failed for good, but the other still waits.
    assert_eq!(first.summary.status, "deferred");
    assert_eq!(
        states(&first),
        [
            ("eva@remote.test", "deferred"),
            ("nadie@remote.test", "bounced")
        ]
    );
    let waiting = &first.summary.recipients[0];
    let retry = waiting.next_attempt_at.unwrap();
    assert!((start + 300..=start + 302).contains(&retry));
    assert!(waiting.reply.as_deref().unwrap().starts_with("451 4.7.1"));
    let seen = events(&first);
    let kinds: Vec<(&str, &str)> = seen
        .iter()
        .skip(2)
        .map(|(kind, rcpt, _)| (kind.as_str(), rcpt.as_str()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("attempt", "eva@remote.test"),
            ("attempt", "nadie@remote.test"),
            ("dsn", "nadie@remote.test"),
        ]
    );
    assert_eq!(seen[2].2["result"], "deferred");
    assert_eq!(seen[2].2["nextAttemptAt"], retry);
    assert_eq!(seen[2].2["tls"], false, "the fake offered no STARTTLS");
    assert_eq!(seen[3].2["result"], "bounced");
    assert_eq!(seen[3].2["reply"], "550 5.1.1 no such user");
    assert_eq!(seen[3].2["remoteHost"], "mx.remote.test");
    assert_eq!(
        seen[4].2,
        json!({ "notice": "failure", "to": "ana@example.org" })
    );

    assert_eq!(queue.run_once(retry).await.unwrap(), 1);
    let done = trace(&env, &id).await;
    assert_eq!(done.summary.status, "bounced");
    assert_eq!(done.summary.recipients[0].status, "delivered");
    assert_eq!(done.summary.recipients[0].next_attempt_at, None);
    assert_eq!(done.events.len(), 6);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_destination_that_cannot_be_reached_is_traced_without_a_host() {
    let env = env().await;
    let fake = fake::start(Script::default()).await;
    let queue = queue(&env, &fake, None);
    let id = submit(&env, &["x@null.test"]).await;

    queue.run_once(now()).await.unwrap();
    let done = trace(&env, &id).await;
    assert_eq!(done.summary.status, "bounced");
    let attempt = &events(&done)[2].2;
    assert_eq!(attempt["result"], "bounced");
    assert_eq!(attempt["local"], false);
    assert_eq!(attempt["remoteHost"], Value::Null);
    assert_eq!(attempt["tls"], Value::Null);
    assert_eq!(attempt["tlsPolicy"], Value::Null, "no host was tried");
    assert!(attempt["reply"].as_str().unwrap().contains("null MX"));
}
