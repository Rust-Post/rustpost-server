//! The Rspamd client against a real Rspamd. Ignored by default; run by
//! `interop/rspamd.py`, which starts Rspamd and Redis in Docker and sets
//! `RUSTPOST_TEST_RSPAMD_URL`, `RUSTPOST_TEST_RSPAMD_CONTROLLER_URL` and
//! `RUSTPOST_TEST_RSPAMD_PASSWORD`.

use rp_antispam::AuthResults;
use rp_spam::engine::{Engine, Envelope, Purpose, Recipient, Request, Status};
use rp_spam::feedback::Label;
use rp_spam::rspamd::{Client, Learned, RspamdAnalyzer, analyzer};
use rp_spam::score::{self, Side};
use rp_spam::settings::{self, Mode, Settings};
use rp_spam::{Metrics, catalog};
use std::sync::Arc;

const LIMIT: std::time::Duration = std::time::Duration::from_secs(20);
const GTUBE: &str = "XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X";

fn rspamd() -> settings::Rspamd {
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    settings::Rspamd {
        url: var("RUSTPOST_TEST_RSPAMD_URL"),
        controller_url: var("RUSTPOST_TEST_RSPAMD_CONTROLLER_URL"),
        password: var("RUSTPOST_TEST_RSPAMD_PASSWORD"),
        timeout_ms: 20_000,
        learn: true,
        ..settings::Rspamd::default()
    }
}

fn message(id: &str, body: &str) -> Arc<Vec<u8>> {
    Arc::new(
        format!(
            "From: Alice <alice@example.com>\r\nTo: bob@example.org\r\nSubject: interop {id}\r\n\
             Message-ID: <{id}@example.com>\r\nDate: Tue, 15 Dec 2026 10:00:00 +0000\r\n\
             MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
        )
        .into_bytes(),
    )
}

fn envelope() -> Envelope {
    Envelope {
        client_ip: Some("192.0.2.10".parse().unwrap()),
        helo: "mx.example.com".into(),
        mail_from: "alice@example.com".into(),
        recipients: vec![Recipient {
            address: "bob@example.org".into(),
            domain: "example.org".into(),
            ..Recipient::default()
        }],
        queue_id: "interop".into(),
        hostname: "mail.example.org".into(),
    }
}

fn unique() -> String {
    format!(
        "{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

#[tokio::test]
#[ignore = "needs a real Rspamd: interop/rspamd.py"]
async fn ping_reports_the_version_and_the_controller() {
    let ping = Client::new().ping(&rspamd()).await;
    assert!(ping.ok, "{ping:?}");
    assert!(
        ping.version.as_deref().is_some_and(|v| v.starts_with('3')),
        "{ping:?}"
    );
    assert_eq!(
        ping.controller.as_ref().map(|c| c.ok),
        Some(true),
        "{ping:?}"
    );

    let mut wrong = rspamd();
    wrong.password = "wrong".into();
    let ping = Client::new().ping(&wrong).await;
    let controller = ping.controller.unwrap();
    assert!(!controller.ok);
    assert!(controller.error.unwrap().contains("401"));
}

#[tokio::test]
#[ignore = "needs a real Rspamd: interop/rspamd.py"]
async fn gtube_is_rejected_and_scored_by_its_total() {
    let reply = Client::new()
        .check(&rspamd(), LIMIT, message("gtube", GTUBE), &envelope())
        .await
        .unwrap();
    assert_eq!(reply.action, "reject");
    assert!(reply.score >= reply.required_score.unwrap(), "{reply:?}");
    assert_eq!(reply.passthrough.as_deref(), Some("GTUBE"));
    let settings = Settings {
        mode: Mode::Hybrid,
        rspamd: rspamd(),
        ..Settings::default()
    };
    let output = analyzer::output(&settings, &reply);
    assert_eq!(output.hits.len(), 1);
    assert_eq!(output.hits[0].rule, "RSPAMD_SCORE");
    assert_eq!(output.hits[0].factor, reply.score);
}

#[tokio::test]
#[ignore = "needs a real Rspamd: interop/rspamd.py"]
async fn an_ordinary_message_is_parsed_with_its_symbols() {
    let reply = Client::new()
        .check(
            &rspamd(),
            LIMIT,
            message(&unique(), "Shall we meet for lunch tomorrow at noon?"),
            &envelope(),
        )
        .await
        .unwrap();
    assert!(reply.score < 15.0, "{reply:?}");
    assert!(!reply.symbols.is_empty());
    assert!(
        reply.symbols.iter().any(|s| s.name == "MIME_GOOD"),
        "{reply:?}"
    );
    // Hybrid mode drops the default suppressed groups.
    let settings = Settings {
        mode: Mode::Hybrid,
        rspamd: rspamd(),
        ..Settings::default()
    };
    for hit in analyzer::output(&settings, &reply).hits {
        let symbol = hit.rule.strip_prefix("RSPAMD:").unwrap();
        assert!(!analyzer::suppressed(&settings.rspamd.suppress, symbol));
        assert_ne!(hit.factor, 0.0);
    }
}

#[tokio::test]
#[ignore = "needs a real Rspamd: interop/rspamd.py"]
async fn learning_is_idempotent() {
    let client = Client::new();
    let settings = rspamd();
    let body = "Cheap watches and pills, best offer of the year, click now to buy \
                discount replica luxury items, limited time only, act fast, \
                exclusive deal for valued customers, free shipping worldwide.";
    let raw = message(&format!("learn-{}", unique()), body);
    assert_eq!(
        client.learn(&settings, &raw, Label::Spam).await,
        Ok(Learned::Done)
    );
    assert_eq!(
        client.learn(&settings, &raw, Label::Spam).await,
        Ok(Learned::Already)
    );
    // A correction: Rspamd relearns the message as the other class.
    let corrected = client.learn(&settings, &raw, Label::Ham).await;
    assert_eq!(corrected, Ok(Learned::Done));
    let mut wrong = settings.clone();
    wrong.password = "wrong".into();
    let error = client.learn(&wrong, &raw, Label::Ham).await.unwrap_err();
    assert!(error.to_string().contains("401"), "{error}");
}

#[tokio::test]
#[ignore = "needs a real Rspamd: interop/rspamd.py"]
async fn rspamd_mode_decides_with_rspamds_score_through_the_engine() {
    let settings = Settings {
        mode: Mode::Rspamd,
        rspamd: rspamd(),
        limits: settings::Limits {
            analyzer_timeout_ms: 20_000,
            total_timeout_ms: 25_000,
            ..settings::Limits::default()
        },
        ..Settings::default()
    };
    let metrics = Arc::new(Metrics::default());
    let engine = Engine::new(
        settings.clone(),
        1,
        vec![Arc::new(RspamdAnalyzer::new(
            Arc::new(Client::new()),
            metrics.clone(),
        ))],
        metrics,
    );
    let analysis = engine
        .analyze(Request {
            raw: message("engine-gtube", GTUBE),
            envelope: envelope(),
            auth: AuthResults::temp_error(),
            authenticated_domain: None,
            local_domains: Arc::new(vec!["example.org".into()]),
            purpose: Purpose::Delivery,
        })
        .await;
    let report = analysis.report(catalog::RSPAMD).unwrap();
    assert_eq!(report.status, Status::Ok, "{report:?}");
    let plan = score::plan(&settings, &analysis);
    assert_eq!(plan.primary, Side::Rspamd);
    let content = score::content(&settings, &analysis.reports, 0, plan.primary);
    assert_eq!(content.score, 15.0, "{content:?}");
}
