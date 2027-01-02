//! DANE end to end: the queue resolves through a validating resolver
//! against a signed tree on loopback (rp_dane::testzone) and delivers to
//! the fake MX, over every branch of RFC 7672's decision.

#![allow(clippy::disallowed_methods)] // plays the peer

// The fake MX serves the delivery tests too; not all of it is used here.
#[allow(dead_code)]
mod fake;

use fake::Script;
use rp_blob::FsBlobStore;
use rp_dane::RecordType;
use rp_dane::testzone::{Running, Signing, TestDns};
use rp_mail::trace::Trace;
use rp_mail::{Account, Mail, SubmitEnvelope};
use rp_queue::{Config, HickoryResolver, Queue, Timeouts};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::Value;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_rustls::TlsAcceptor;

struct Env {
    _dir: tempfile::TempDir,
    mail: Mail,
    ana: Account,
    dns: Running,
    /// What the fake MX presents when it offers STARTTLS.
    acceptor: TlsAcceptor,
}

/// A self-signed certificate for `mx.match.secure.test`; nothing trusts it
/// but its TLSA record.
fn certificate() -> (TlsAcceptor, Vec<u8>) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["mx.match.secure.test".into()]).unwrap();
    let der = certified.cert.der().to_vec();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(der.clone())], key)
        .unwrap();
    (TlsAcceptor::from(Arc::new(config)), der)
}

const OTHER: &str = "3 1 1 0101010101010101010101010101010101010101010101010101010101010101";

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

    let (acceptor, der) = certificate();
    let ours = rp_dane::Tlsa::dane_ee(&der).unwrap().to_string();
    let mut tree = TestDns::new();
    tree.zone("test", Signing::Signed)
        .zone("secure.test", Signing::Signed)
        .zone("plain.test", Signing::Unsigned)
        .zone("broken.test", Signing::WrongKey);
    let mx = |tree: &mut TestDns, domain: &str, hosts: &[(u16, &str)]| {
        for (preference, host) in hosts {
            tree.record(domain, RecordType::MX, &format!("{preference} {host}."));
            tree.record(host, RecordType::A, "127.0.0.1");
        }
    };
    mx(
        &mut tree,
        "match.secure.test",
        &[(10, "mx.match.secure.test")],
    );
    tree.record("_25._tcp.mx.match.secure.test", RecordType::TLSA, &ours);
    mx(
        &mut tree,
        "mismatch.secure.test",
        &[(10, "mx.mismatch.secure.test")],
    );
    tree.record("_25._tcp.mx.mismatch.secure.test", RecordType::TLSA, OTHER);
    mx(
        &mut tree,
        "absent.secure.test",
        &[(10, "mx.absent.secure.test")],
    );
    mx(
        &mut tree,
        "unusable.secure.test",
        &[(10, "mx.unusable.secure.test")],
    );
    let pkix = ours.replacen("3 1 1", "1 1 1", 1);
    tree.record("_25._tcp.mx.unusable.secure.test", RecordType::TLSA, &pkix);
    mx(
        &mut tree,
        "tabogus.secure.test",
        &[(10, "mx.tabogus.secure.test")],
    );
    tree.record("_25._tcp.mx.tabogus.secure.test", RecordType::TLSA, &ours);
    tree.corrupt("_25._tcp.mx.tabogus.secure.test", RecordType::TLSA);
    // The better MX fails DANE, the next one passes.
    tree.record(
        "twomx.secure.test",
        RecordType::MX,
        "10 mx.mismatch.secure.test.",
    );
    tree.record(
        "twomx.secure.test",
        RecordType::MX,
        "20 mx.match.secure.test.",
    );
    // A secure CNAME to the matching host: its TLSA record still counts.
    tree.record(
        "alias.secure.test",
        RecordType::MX,
        "10 mx.alias.secure.test.",
    );
    tree.record(
        "mx.alias.secure.test",
        RecordType::CNAME,
        "mx.match.secure.test.",
    );
    // Unsigned: TLSA records that do not match are ignored.
    mx(&mut tree, "plain.test", &[(10, "mx.plain.test")]);
    tree.record("_25._tcp.mx.plain.test", RecordType::TLSA, OTHER);
    // Signed with keys the parent's DS does not describe.
    mx(&mut tree, "broken.test", &[(10, "mx.broken.test")]);
    let dns = tree.start().await;
    Env {
        _dir: dir,
        mail,
        ana,
        dns,
        acceptor,
    }
}

fn queue(env: &Env, fake: &fake::Fake, dane: bool) -> Arc<Queue> {
    let resolver = HickoryResolver::new(&rp_dane::Settings {
        nameservers: vec![env.dns.addr],
        mode: rp_dane::Mode::Validate,
        trust_anchor: Some(env.dns.trust_anchor.clone()),
        cache: false,
        timeout: Some(Duration::from_secs(2)),
        attempts: Some(1),
    })
    .unwrap();
    let mut config = Config::new("mail.example.org", Arc::new(resolver));
    config.smtp_port = fake.addr.port();
    config.allow_loopback = true;
    config.dane = dane;
    config.timeouts = Timeouts {
        connect: Duration::from_secs(5),
        command: Duration::from_secs(5),
        data: Duration::from_secs(5),
        ..Timeouts::default()
    };
    Queue::new(env.mail.clone(), config)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// How one delivery to `rcpt` went: the recipient's state, whether the
/// fake got the message and over TLS, and the attempt event.
struct Outcome {
    state: String,
    received: Option<bool>,
    attempt: Value,
}

async fn deliver(env: &Env, rcpt: &str, starttls: bool, dane: bool) -> Outcome {
    let script = Script {
        starttls: starttls.then(|| env.acceptor.clone()),
        ..Script::default()
    };
    deliver_to(env, rcpt, script, dane).await
}

/// [`deliver`] to a fake MX that follows `script`.
async fn deliver_to(env: &Env, rcpt: &str, script: Script, dane: bool) -> Outcome {
    let fake = fake::start(script).await;
    let queue = queue(env, &fake, dane);
    let envelope = SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: vec![rcpt.into()],
    };
    let raw = Arc::new(b"From: ana@example.org\r\nSubject: dane\r\n\r\nhola\r\n".to_vec());
    let id = env.mail.submit(&env.ana, envelope, raw).await.unwrap().id;
    queue.run_once(now()).await.unwrap();
    env.mail.flush_traces().await;
    let trace: Trace = env.mail.message_trace(&id).await.unwrap().unwrap();
    let attempt = trace
        .events
        .iter()
        .filter(|e| e.kind == "attempt")
        .map(|e| serde_json::from_str(&e.detail).unwrap())
        .next_back()
        .unwrap();
    Outcome {
        state: trace.summary.recipients[0].status.clone(),
        received: fake.received().first().map(|r| r.tls),
        attempt,
    }
}

fn policy(outcome: &Outcome) -> &str {
    outcome.attempt["tlsPolicy"].as_str().unwrap_or("")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_matching_tlsa_record_authenticates_the_mx() {
    let env = env().await;
    let done = deliver(&env, "eva@match.secure.test", true, true).await;
    assert_eq!(done.state, "delivered");
    assert_eq!(done.received, Some(true));
    assert_eq!(policy(&done), "dane");
    assert_eq!(done.attempt["tls"]["verified"], true);
    let reply = done.attempt["reply"].as_str().unwrap();
    assert!(reply.starts_with("250"), "{reply}");

    // Through a secure CNAME, the expanded name's record applies.
    let done = deliver(&env, "eva@alias.secure.test", true, true).await;
    assert_eq!((done.state.as_str(), policy(&done)), ("delivered", "dane"));
}

#[tokio::test(flavor = "multi_thread")]
async fn dane_never_falls_back_to_plaintext_or_a_wrong_certificate() {
    let env = env().await;
    // STARTTLS not offered: deferred, nothing sent.
    let done = deliver(&env, "eva@match.secure.test", false, true).await;
    assert_eq!((done.state.as_str(), done.received), ("deferred", None));
    assert!(
        policy(&done).starts_with("dane-fail: "),
        "{}",
        policy(&done)
    );
    assert!(
        policy(&done).contains("does not offer STARTTLS"),
        "{}",
        policy(&done)
    );

    // A certificate the TLSA record does not describe: deferred, and no
    // plaintext retry after the failed handshake.
    let done = deliver(&env, "eva@mismatch.secure.test", true, true).await;
    assert_eq!((done.state.as_str(), done.received), ("deferred", None));
    assert!(
        policy(&done).contains("matches no TLSA record"),
        "{}",
        policy(&done)
    );

    // A TLSA RRset that fails validation rules the host out.
    let done = deliver(&env, "eva@tabogus.secure.test", true, true).await;
    assert_eq!((done.state.as_str(), done.received), ("deferred", None));
    assert!(policy(&done).contains("TLSA lookup"), "{}", policy(&done));
    assert!(
        policy(&done).contains("DNSSEC validation failed"),
        "{}",
        policy(&done)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_that_fails_for_another_reason_is_not_a_dane_failure() {
    let env = env().await;
    // A busy server, even one that answers with a 4.7 code, has not failed
    // DANE: the policy stays what DANE asked for.
    let greetings = [
        ("421 4.7.0 mx.match.secure.test busy", "deferred"),
        ("554 5.3.2 no service", "bounced"),
    ];
    for (greeting, state) in greetings {
        let script = Script {
            greeting: greeting.into(),
            starttls: Some(env.acceptor.clone()),
            ..Script::default()
        };
        let done = deliver_to(&env, "eva@match.secure.test", script, true).await;
        assert_eq!((done.state.as_str(), done.received), (state, None));
        assert_eq!(policy(&done), "dane", "{greeting}");
    }
    let script = Script {
        greeting: "421 4.7.0 busy".into(),
        starttls: Some(env.acceptor.clone()),
        ..Script::default()
    };
    let done = deliver_to(&env, "eva@unusable.secure.test", script, true).await;
    assert_eq!(done.state, "deferred");
    assert_eq!(policy(&done), "dane-encrypt-only");

    // A 421 to STARTTLS is the server closing or busy, not refusing TLS,
    // and a handshake that never starts is a timeout.
    let busy = Script {
        starttls_reply: Some("421 4.7.0 too many TLS sessions".into()),
        ..Script::default()
    };
    let stalled = Script {
        starttls_stall: true,
        ..Script::default()
    };
    for script in [busy, stalled] {
        let done = deliver_to(&env, "eva@match.secure.test", script, true).await;
        assert_eq!((done.state.as_str(), done.received), ("deferred", None));
        assert_eq!(policy(&done), "dane");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_starttls_is_a_dane_failure() {
    let env = env().await;
    for rcpt in ["eva@match.secure.test", "eva@unusable.secure.test"] {
        let script = Script {
            starttls_reply: Some("454 4.7.0 TLS not available".into()),
            ..Script::default()
        };
        let done = deliver_to(&env, rcpt, script, true).await;
        assert_eq!((done.state.as_str(), done.received), ("deferred", None));
        assert!(
            policy(&done).starts_with("dane-fail: "),
            "{}",
            policy(&done)
        );
        assert!(
            policy(&done).contains("refused STARTTLS"),
            "{}",
            policy(&done)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_next_mx_is_tried_when_one_fails_dane() {
    let env = env().await;
    let done = deliver(&env, "eva@twomx.secure.test", true, true).await;
    assert_eq!(
        (done.state.as_str(), done.received),
        ("delivered", Some(true))
    );
    assert_eq!(policy(&done), "dane");
    assert_eq!(done.attempt["remoteHost"], "mx.match.secure.test");
}

#[tokio::test(flavor = "multi_thread")]
async fn unusable_records_still_require_encryption() {
    let env = env().await;
    let done = deliver(&env, "eva@unusable.secure.test", true, true).await;
    assert_eq!(
        (done.state.as_str(), done.received),
        ("delivered", Some(true))
    );
    assert_eq!(policy(&done), "dane-encrypt-only");
    let done = deliver(&env, "eva@unusable.secure.test", false, true).await;
    assert_eq!((done.state.as_str(), done.received), ("deferred", None));
    assert!(
        policy(&done).starts_with("dane-fail: "),
        "{}",
        policy(&done)
    );
    assert!(
        policy(&done).contains("does not offer STARTTLS"),
        "{}",
        policy(&done)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn without_secure_tlsa_records_delivery_is_opportunistic() {
    let env = env().await;
    // A secure denial of the TLSA RRset.
    for starttls in [true, false] {
        let done = deliver(&env, "eva@absent.secure.test", starttls, true).await;
        assert_eq!(
            (done.state.as_str(), done.received),
            ("delivered", Some(starttls))
        );
        assert_eq!(policy(&done), "opportunistic");
    }
    // An unsigned zone: its TLSA records mean nothing.
    let done = deliver(&env, "eva@plain.test", true, true).await;
    assert_eq!(
        (done.state.as_str(), done.received),
        ("delivered", Some(true))
    );
    assert_eq!(policy(&done), "opportunistic");
    // With DANE switched off a mismatching record is not even looked up.
    let done = deliver(&env, "eva@mismatch.secure.test", true, false).await;
    assert_eq!(
        (done.state.as_str(), done.received),
        ("delivered", Some(true))
    );
    assert_eq!(policy(&done), "opportunistic");
}

#[tokio::test(flavor = "multi_thread")]
async fn bogus_mx_records_defer_the_message() {
    let env = env().await;
    let done = deliver(&env, "eva@broken.test", true, true).await;
    assert_eq!((done.state.as_str(), done.received), ("deferred", None));
    assert!(
        policy(&done).starts_with("dane-fail: DNSSEC validation of the MX records"),
        "{}",
        policy(&done)
    );
}
