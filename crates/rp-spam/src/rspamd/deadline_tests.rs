//! Rule 4 of the analyzer when the whole analysis's limit
//! (`limits.totalTimeoutMs`) ends before the analyzer's own: the check's
//! time limit follows the engine's deadline, so a slow Rspamd still ends in
//! the client's timeout, which the breaker counts, rather than in the
//! engine dropping the request, which it does not.

use super::analyzer::{check_timeout, request_timeout, settled_timeout};
use super::fake::{Answer, FakeRspamd, ham_reply};
use super::*;
use crate::breaker::State;
use crate::engine::{Engine, Purpose, Request, Status};
use crate::metrics::Metrics;
use crate::settings::{Mode, Settings};
use rp_antispam::AuthResults;

fn settings(url: &str) -> Settings {
    let mut settings = Settings {
        mode: Mode::Rspamd,
        rspamd: settings::Rspamd {
            url: url.to_owned(),
            controller_url: url.to_owned(),
            timeout_ms: 2_000,
            ..settings::Rspamd::default()
        },
        ..Settings::default()
    };
    settings.rspamd.breaker.failures = 2;
    settings.limits.analyzer_timeout_ms = 2_000;
    // Ends before the analyzer's limit, and leaves the check 1,350 ms: a
    // timeout counts when the check had at least half of that, so a
    // runner may take up to about 700 ms to start it. With 300 ms (135 ms
    // of slack) a slow CI runner left one timeout uncounted.
    settings.limits.total_timeout_ms = 1_500;
    settings
}

fn delivery() -> Request {
    Request {
        raw: Arc::new(
            b"From: a@example.com\r\nTo: b@example.org\r\nSubject: hi\r\n\r\nLunch?\r\n".to_vec(),
        ),
        envelope: Envelope {
            client_ip: Some("192.0.2.10".parse().unwrap()),
            mail_from: "a@example.com".into(),
            ..Envelope::default()
        },
        auth: AuthResults::temp_error(),
        authenticated_domain: None,
        local_domains: Arc::new(vec!["example.org".into()]),
        purpose: Purpose::Delivery,
    }
}

#[tokio::test]
async fn a_short_total_limit_still_ends_in_a_counted_timeout() {
    let fake = FakeRspamd::start().await;
    fake.set(
        "/checkv2",
        Answer::Slow(Duration::from_secs(5), Box::new(Answer::ok(ham_reply()))),
    );
    let metrics = Arc::new(Metrics::default());
    let analyzer = Arc::new(RspamdAnalyzer::new(
        Arc::new(Client::new()),
        metrics.clone(),
    ));
    let settings = settings(&fake.url());
    let engine = Engine::new(settings, 1, vec![analyzer.clone()], metrics);
    for _ in 0..2 {
        let analysis = engine.analyze(delivery()).await;
        assert_eq!(
            analysis.report(crate::catalog::RSPAMD).unwrap().status,
            Status::Timeout
        );
    }
    // Both timeouts were the client's own, so both counted.
    assert_eq!(analyzer.breaker().state(), State::Open);
}

#[test]
fn outside_an_analysis_the_settings_alone_decide() {
    let settings = settings("http://127.0.0.1:1");
    assert_eq!(check_timeout(&settings), request_timeout(&settings));
}

#[test]
fn the_settled_limit_is_within_the_total() {
    let mut settings = settings("http://127.0.0.1:1");
    assert_eq!(settled_timeout(&settings), Duration::from_millis(1_350));
    settings.limits.total_timeout_ms = 8_000;
    assert_eq!(settled_timeout(&settings), request_timeout(&settings));
}
