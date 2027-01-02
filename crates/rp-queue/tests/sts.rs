//! MTA-STS end to end (RFC 8461, docs/mta-sts.md): the queue learns a
//! domain's policy from a TXT record and a policy file, and delivers to
//! the fake MX only as the policy allows.

// The fake MX serves the delivery tests too; not all of it is used here.
#[allow(dead_code)]
mod fake;

use async_trait::async_trait;
use fake::Script;
use rp_blob::FsBlobStore;
use rp_mail::{Account, Mail, QueuedRcpt, RcptStatus, SubmitEnvelope};
use rp_queue::{Config, MtaSts, PolicyFetch, Queue, StaticResolver, Timeouts};
use rustls::RootCertStore;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    Env {
        _dir: dir,
        mail,
        ana,
    }
}

/// The policy host of `remote.test`: it serves this file.
struct File(&'static str);

#[async_trait]
impl PolicyFetch for File {
    async fn fetch(&self, domain: &str) -> Result<String, String> {
        assert_eq!(domain, "remote.test");
        Ok(self.0.to_owned())
    }
}

const ENFORCE: &str = "version: STSv1\nmode: enforce\nmx: mx.remote.test\nmax_age: 86400\n";
const TESTING: &str = "version: STSv1\nmode: testing\nmx: mx.remote.test\nmax_age: 86400\n";

/// A queue for `remote.test`, whose MX hosts are `mx`, all of them the
/// fake server, and whose MTA-STS policy is `policy`.
fn queue(
    env: &Env,
    fake: &fake::Fake,
    mx: &[(u16, &str)],
    policy: &'static str,
    roots: Option<RootCertStore>,
) -> Arc<Queue> {
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    let mut resolver = StaticResolver::default()
        .with_mx("remote.test", mx)
        .with_txt("_mta-sts.remote.test", &["v=STSv1; id=20261204"]);
    for (_, host) in mx {
        resolver = resolver.with_host(host, &[loopback]);
    }
    let resolver = Arc::new(resolver);
    let mut config = Config::new("mail.example.org", resolver.clone());
    config.tls_policy = Arc::new(MtaSts::new(resolver, Arc::new(File(policy))));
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
    Subject: Hola\r\nMessage-ID: <1@example.org>\r\n\r\nCuerpo\r\n";

/// Submits one message, runs the queue once and returns its recipient.
async fn send(env: &Env, queue: &Arc<Queue>) -> QueuedRcpt {
    let envelope = SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: vec!["eva@remote.test".into()],
    };
    let raw = Arc::new(MESSAGE.as_bytes().to_vec());
    let id = env.mail.submit(&env.ana, envelope, raw).await.unwrap().id;
    assert_eq!(queue.run_once(now()).await.unwrap(), 1);
    env.mail.queued_recipients(&id).await.unwrap().remove(0)
}

/// [`send`], and the TLS policy its attempt recorded in the trace.
async fn send_traced(env: &Env, queue: &Arc<Queue>) -> (QueuedRcpt, String) {
    let envelope = SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: vec!["eva@remote.test".into()],
    };
    let raw = Arc::new(MESSAGE.as_bytes().to_vec());
    let id = env.mail.submit(&env.ana, envelope, raw).await.unwrap().id;
    assert_eq!(queue.run_once(now()).await.unwrap(), 1);
    env.mail.flush_traces().await;
    let trace = env.mail.message_trace(&id).await.unwrap().unwrap();
    let attempt: serde_json::Value = trace
        .events
        .iter()
        .filter(|e| e.kind == "attempt")
        .map(|e| serde_json::from_str(&e.detail).unwrap())
        .next_back()
        .unwrap();
    let policy = attempt["tlsPolicy"].as_str().unwrap_or_default().to_owned();
    let rcpt = env.mail.queued_recipients(&id).await.unwrap().remove(0);
    (rcpt, policy)
}

fn reply(rcpt: &QueuedRcpt) -> &str {
    rcpt.last_reply.as_deref().unwrap_or_default()
}

fn tls_fake(name: &str) -> (Script, RootCertStore) {
    let (acceptor, roots) = fake::certificate(name);
    let script = Script {
        starttls: Some(acceptor),
        ..Script::default()
    };
    (script, roots)
}

#[tokio::test(flavor = "multi_thread")]
async fn enforced_policy_delivers_to_a_named_host_with_a_valid_certificate() {
    let env = env().await;
    let (script, roots) = tls_fake("mx.remote.test");
    let fake = fake::start(script).await;
    let mx = [(10, "mx.remote.test")];
    let queue = queue(&env, &fake, &mx, ENFORCE, Some(roots));

    let rcpt = send(&env, &queue).await;
    assert_eq!(rcpt.status, RcptStatus::Delivered, "{rcpt:?}");
    assert!(fake.received()[0].tls);
    let reply = reply(&rcpt);
    assert!(reply.contains("certificate verified (MTA-STS)"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn enforced_policy_refuses_a_certificate_nobody_vouches_for() {
    let env = env().await;
    // The right name, from an issuer we do not trust: what someone who
    // took over the connection would present.
    let (script, _) = tls_fake("mx.remote.test");
    let fake = fake::start(script).await;
    let mx = [(10, "mx.remote.test")];
    let queue = queue(&env, &fake, &mx, ENFORCE, None);

    let rcpt = send(&env, &queue).await;
    assert!(fake.received().is_empty(), "nothing was sent");
    assert_eq!(rcpt.status, RcptStatus::Pending, "retried, not bounced");
    assert!(reply(&rcpt).starts_with("451 4.7.5"), "{rcpt:?}");

    // A trusted certificate for another name is no better.
    let (script, roots) = tls_fake("mx.elsewhere.test");
    let fake = fake::start(script).await;
    let queue = self::queue(&env, &fake, &mx, ENFORCE, Some(roots));
    let rcpt = send(&env, &queue).await;
    assert!(fake.received().is_empty());
    assert!(reply(&rcpt).starts_with("451 4.7.5"), "{rcpt:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn enforced_policy_never_falls_back_to_plaintext() {
    let env = env().await;
    // STARTTLS stripped on the way: the host seems not to offer it.
    let fake = fake::start(Script::default()).await;
    let mx = [(10, "mx.remote.test")];
    let queue = queue(&env, &fake, &mx, ENFORCE, None);

    let rcpt = send(&env, &queue).await;
    assert!(fake.received().is_empty(), "nothing was sent");
    assert_eq!(rcpt.status, RcptStatus::Pending);
    assert!(reply(&rcpt).starts_with("451 4.7.10"), "{rcpt:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_tls_failure_is_an_mta_sts_failure() {
    let env = env().await;
    let mx = [(10, "mx.remote.test")];
    // No STARTTLS under an enforced policy: the policy's failure.
    let fake = fake::start(Script::default()).await;
    let queue = queue(&env, &fake, &mx, ENFORCE, None);
    let (rcpt, policy) = send_traced(&env, &queue).await;
    assert_eq!(rcpt.status, RcptStatus::Pending);
    assert!(policy.starts_with("mta-sts-fail: "), "{policy}");
    assert!(policy.contains("does not offer STARTTLS"), "{policy}");

    // A busy server, even with a 4.7 code, has not failed the policy.
    let (mut script, roots) = tls_fake("mx.remote.test");
    script.greeting = "421 4.7.0 mx.remote.test busy".into();
    let fake = fake::start(script).await;
    let queue = self::queue(&env, &fake, &mx, ENFORCE, Some(roots));
    let (rcpt, policy) = send_traced(&env, &queue).await;
    assert_eq!(rcpt.status, RcptStatus::Pending);
    assert!(fake.received().is_empty());
    assert_eq!(policy, "required");

    // A certificate nobody vouches for, and STARTTLS refused: the policy's.
    let (script, _) = tls_fake("mx.remote.test");
    let fake = fake::start(script).await;
    let queue = self::queue(&env, &fake, &mx, ENFORCE, None);
    let (_, policy) = send_traced(&env, &queue).await;
    assert!(policy.starts_with("mta-sts-fail: "), "{policy}");
    let refused = Script {
        starttls_reply: Some("454 4.7.0 TLS not available".into()),
        ..Script::default()
    };
    let fake = fake::start(refused).await;
    let queue = self::queue(&env, &fake, &mx, ENFORCE, None);
    let (_, policy) = send_traced(&env, &queue).await;
    assert!(policy.starts_with("mta-sts-fail: 454"), "{policy}");

    // A 421 to STARTTLS and a handshake that never starts are not.
    let busy = Script {
        starttls_reply: Some("421 4.7.0 too many TLS sessions".into()),
        ..Script::default()
    };
    let stalled = Script {
        starttls_stall: true,
        ..Script::default()
    };
    for script in [busy, stalled] {
        let fake = fake::start(script).await;
        let queue = self::queue(&env, &fake, &mx, ENFORCE, None);
        let (rcpt, policy) = send_traced(&env, &queue).await;
        assert_eq!(rcpt.status, RcptStatus::Pending);
        assert!(fake.received().is_empty());
        assert_eq!(policy, "required");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn enforced_policy_skips_mx_hosts_it_does_not_name() {
    let env = env().await;
    let (script, roots) = tls_fake("mx.remote.test");
    let fake = fake::start(script).await;

    // A forged MX record is the only host: nothing goes out.
    let forged = [(10, "mx.attacker.test")];
    let queue = queue(&env, &fake, &forged, ENFORCE, Some(roots.clone()));
    let rcpt = send(&env, &queue).await;
    assert!(fake.received().is_empty(), "nothing was sent");
    assert_eq!(rcpt.status, RcptStatus::Pending);
    let reply = reply(&rcpt);
    assert!(
        reply.starts_with("451 4.7.5 mx.attacker.test is not"),
        "{reply}"
    );

    // Preferred over the real one: skipped, and the real one gets the mail.
    let both = [(5, "mx.attacker.test"), (10, "mx.remote.test")];
    let queue = self::queue(&env, &fake, &both, ENFORCE, Some(roots));
    let rcpt = send(&env, &queue).await;
    assert_eq!(rcpt.status, RcptStatus::Delivered, "{rcpt:?}");
    assert!(
        self::reply(&rcpt).contains("via mx.remote.test["),
        "{rcpt:?}"
    );
    assert_eq!(fake.received().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn testing_policy_delivers_what_enforcing_would_refuse() {
    let env = env().await;
    // Not in the policy, and with a certificate nobody vouches for.
    let (script, _) = tls_fake("mx.other.test");
    let fake = fake::start(script).await;
    let mx = [(10, "mx.other.test")];
    let queue = queue(&env, &fake, &mx, TESTING, None);

    let rcpt = send(&env, &queue).await;
    assert_eq!(rcpt.status, RcptStatus::Delivered, "{rcpt:?}");
    assert!(fake.received()[0].tls);
    let reply = reply(&rcpt);
    assert!(reply.contains("certificate not verified"), "{reply}");
    assert!(reply.contains("(MTA-STS, testing)"), "{reply}");
}
