//! The Rspamd client, analyzer and learner against the scripted fake, and
//! the modes end to end through the engine and `score::plan`.

use super::fake::{Answer, FakeRspamd, ham_reply, refused_url, spam_reply};
use super::*;
use crate::breaker::{self, Breaker, Clock, State};
use crate::engine::tests::Fake;
use crate::engine::{
    Engine, Failure, Input, Kind, Purpose, Recipient, Request, SpamAnalyzer, Status,
};
use crate::feedback::{Source, Trained, TrainingListener};
use crate::message::MessageView;
use crate::metrics::Metrics;
use crate::score::{self, Side};
use crate::settings::{FailurePolicy, Mode, Primary, Settings};
use rp_antispam::AuthResults;
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};

const RAW: &str = "From: Alice <alice@example.com>\r\nTo: bob@example.org\r\nSubject: hello\r\nMessage-ID: <m1@example.com>\r\n\r\nShall we meet for lunch?\r\n";

fn rspamd_settings(url: &str) -> settings::Rspamd {
    settings::Rspamd {
        url: url.to_owned(),
        controller_url: url.to_owned(),
        timeout_ms: 2_000,
        ..settings::Rspamd::default()
    }
}

fn settings_for(mode: Mode, url: &str) -> Settings {
    Settings {
        mode,
        rspamd: rspamd_settings(url),
        ..Settings::default()
    }
}

fn envelope() -> Envelope {
    Envelope {
        client_ip: Some("192.0.2.10".parse().unwrap()),
        helo: "mx.example.com".into(),
        mail_from: "alice@example.com".into(),
        recipients: vec![
            Recipient {
                address: "bob@example.org".into(),
                domain: "example.org".into(),
                ..Recipient::default()
            },
            Recipient {
                address: "carol@example.org".into(),
                domain: "example.org".into(),
                ..Recipient::default()
            },
        ],
        queue_id: "trace-1".into(),
        hostname: "mail.example.org".into(),
    }
}

fn input(settings: Settings, revision: i64, purpose: Purpose) -> Input {
    let raw = Arc::new(RAW.as_bytes().to_vec());
    Input {
        view: Arc::new(MessageView::parse(&raw, &settings.limits)),
        raw,
        envelope: envelope(),
        auth: AuthResults::temp_error(),
        authenticated_domain: None,
        settings: Arc::new(settings),
        revision,
        local_domains: Arc::new(vec!["example.org".into()]),
        purpose,
    }
}

struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now(&self) -> Duration {
        Duration::from_millis(self.0.load(Ordering::SeqCst))
    }
}

fn analyzer_with_clock() -> (RspamdAnalyzer, Arc<TestClock>, Arc<Metrics>) {
    let clock = Arc::new(TestClock(AtomicU64::new(0)));
    let metrics = Arc::new(Metrics::default());
    let breaker = Breaker::with_clock(
        breaker::Config::default(),
        clock.clone(),
        Some(metrics.clone()),
    );
    (
        RspamdAnalyzer::with_breaker(Arc::new(Client::new()), breaker),
        clock,
        metrics,
    )
}

// --- the client --------------------------------------------------------

#[tokio::test]
async fn check_sends_the_message_and_the_envelope() {
    let fake = FakeRspamd::start().await;
    let mut settings = rspamd_settings(&fake.url());
    settings.password = "s3cret".into();
    let reply = Client::new()
        .check(&settings, Arc::new(RAW.as_bytes().to_vec()), &envelope())
        .await
        .unwrap();
    assert_eq!(reply.score, -0.5);
    let requests = fake.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/checkv2");
    assert_eq!(request.body, RAW.as_bytes());
    assert_eq!(request.header("IP"), Some("192.0.2.10"));
    assert_eq!(request.header("Helo"), Some("mx.example.com"));
    assert_eq!(request.header("From"), Some("alice@example.com"));
    assert_eq!(
        request.all("Rcpt"),
        ["bob@example.org", "carol@example.org"]
    );
    assert_eq!(request.header("Queue-Id"), Some("trace-1"));
    assert_eq!(request.header("MTA-Name"), Some("mail.example.org"));
    assert_eq!(request.header("Pass"), Some("all"));
    assert_eq!(request.header("Password"), Some("s3cret"));
    // `Hostname` is the client's name in Rspamd's protocol, not ours.
    assert_eq!(request.header("Hostname"), None);
}

#[test]
fn header_fields_skip_what_cannot_be_sent() {
    let mut envelope = envelope();
    envelope.mail_from.clear();
    envelope.helo = "bad\r\nInjected: yes".into();
    envelope.client_ip = None;
    envelope.recipients[0].address = "josé@example.org".into();
    let headers = check_headers(&settings::Rspamd::default(), &envelope);
    let names: Vec<&str> = headers.iter().map(|(n, _)| *n).collect();
    assert_eq!(
        names,
        ["From", "Rcpt", "Rcpt", "Queue-Id", "MTA-Name", "Pass"]
    );
    assert_eq!(headers[0].1, "<>");
    assert_eq!(headers[1].1.as_bytes(), "josé@example.org".as_bytes());
}

#[test]
fn endpoints_keep_a_path_prefix_and_refuse_credentials() {
    let url = |base: &str| endpoint(base, "checkv2").map(|u| u.to_string());
    assert_eq!(
        url("http://127.0.0.1:11333").unwrap(),
        "http://127.0.0.1:11333/checkv2"
    );
    assert_eq!(
        url("https://filter.example/rspamd").unwrap(),
        "https://filter.example/rspamd/checkv2"
    );
    assert_eq!(
        url("https://filter.example/rspamd/").unwrap(),
        "https://filter.example/rspamd/checkv2"
    );
    assert!(matches!(
        url("http://u:p@filter.example"),
        Err(Error::Url(_))
    ));
    assert!(matches!(url("ftp://filter.example"), Err(Error::Url(_))));
    assert!(matches!(url(""), Err(Error::Url(_))));
}

#[test]
fn replies_are_parsed_strictly() {
    let reply = parse_reply(spam_reply().to_string().as_bytes(), "h", Duration::ZERO).unwrap();
    assert_eq!(reply.score, 12.5);
    assert_eq!(reply.required_score, Some(15.0));
    assert_eq!(reply.action, "add header");
    assert_eq!(reply.symbols[0].name, "BAYES_SPAM");
    assert_eq!(reply.symbols[1].name, "FUZZY_DENIED");
    assert_eq!(reply.symbols[1].options, ["1:abc:0.99:txt"]);
    assert_eq!(reply.messages["smtp_message"], "Spam detected");

    let malformed = |body: &str| {
        matches!(
            parse_reply(body.as_bytes(), "h", Duration::ZERO),
            Err(Error::Malformed { .. })
        )
    };
    assert!(malformed("{\"score\": 1.0"));
    assert!(malformed("{\"action\": \"no action\"}"));
    assert!(malformed("{\"score\": \"high\", \"action\": \"x\"}"));
    assert!(malformed(
        "{\"score\": 1, \"action\": \"x\", \"symbols\": {\"A\": {}}}"
    ));
    assert!(malformed("[]"));
    assert_eq!(
        parse_reply(br#"{"error":"bad request"}"#, "h", Duration::ZERO),
        Err(Error::Status {
            host: "h".into(),
            status: 200,
            error: Some("bad request".into())
        })
    );
}

#[test]
fn odd_symbol_names_are_dropped_and_symbols_are_bounded() {
    let mut symbols = serde_json::Map::new();
    for i in 0..(MAX_SYMBOLS + 50) {
        symbols.insert(format!("S{i}"), json!({"score": i as f64 / 100.0}));
    }
    symbols.insert("BAD NAME".into(), json!({"score": 100.0}));
    symbols.insert("X-Evil\r\n".into(), json!({"score": 100.0}));
    let body = json!({"score": 1.0, "action": "no action", "symbols": symbols});
    let reply = parse_reply(body.to_string().as_bytes(), "h", Duration::ZERO).unwrap();
    assert_eq!(reply.symbols.len(), MAX_SYMBOLS);
    assert_eq!(reply.symbols[0].name, format!("S{}", MAX_SYMBOLS + 49));
    assert!(reply.symbols.iter().all(|s| valid_symbol(&s.name)));
}

#[tokio::test]
async fn failures_are_told_apart_and_name_only_the_host() {
    let fake = FakeRspamd::start().await;
    let mut settings = rspamd_settings(&fake.url());
    settings.timeout_ms = 300;
    settings.password = "s3cret".into();
    let client = Client::new();
    let raw = Arc::new(RAW.as_bytes().to_vec());
    let envelope = envelope();
    let check = || client.check(&settings, raw.clone(), &envelope);
    let host = fake.url().trim_start_matches("http://").to_owned();

    fake.push(
        "/checkv2",
        Answer::Json(500, r#"{"error":"internal error"}"#.into()),
    );
    assert_eq!(
        check().await,
        Err(Error::Status {
            host: host.clone(),
            status: 500,
            error: Some("internal error".into())
        })
    );
    fake.push("/checkv2", Answer::Malformed);
    assert!(matches!(check().await, Err(Error::Malformed { .. })));
    fake.push(
        "/checkv2",
        Answer::Slow(Duration::from_secs(5), Box::new(Answer::ok(ham_reply()))),
    );
    let started = Instant::now();
    assert_eq!(check().await, Err(Error::Timeout { host: host.clone() }));
    assert!(started.elapsed() < Duration::from_secs(2));
    fake.push(
        "/checkv2",
        Answer::Huge {
            bytes: MAX_RESPONSE_BYTES + 1,
            declared: true,
        },
    );
    assert_eq!(check().await, Err(Error::TooLarge { host: host.clone() }));
    fake.push(
        "/checkv2",
        Answer::Huge {
            bytes: MAX_RESPONSE_BYTES + 1,
            declared: false,
        },
    );
    assert_eq!(check().await, Err(Error::TooLarge { host: host.clone() }));
    fake.push("/checkv2", Answer::Close);
    assert!(matches!(check().await, Err(Error::Request { .. })));
    // And it still works after all that.
    assert!(check().await.is_ok());

    let refused = rspamd_settings(&refused_url().await);
    let error = client
        .check(&refused, raw.clone(), &envelope)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Connect { .. }), "{error:?}");
    for error in [error, Error::Timeout { host }] {
        let text = error.to_string();
        assert!(
            !text.contains("s3cret") && !text.contains("lunch"),
            "{text}"
        );
    }
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let fake = FakeRspamd::start().await;
    let elsewhere = FakeRspamd::start().await;
    fake.set(
        "/checkv2",
        Answer::Redirect(format!("{}/checkv2", elsewhere.url())),
    );
    let error = Client::new()
        .check(
            &rspamd_settings(&fake.url()),
            Arc::new(RAW.as_bytes().to_vec()),
            &envelope(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::Status { status: 307, .. }),
        "{error:?}"
    );
    assert!(
        elsewhere.requests().is_empty(),
        "the message went elsewhere"
    );
}

#[tokio::test]
async fn learning_uses_the_controller_and_treats_already_learned_as_success() {
    let fake = FakeRspamd::start().await;
    let mut settings = rspamd_settings("http://127.0.0.1:9");
    settings.controller_url = fake.url();
    settings.password = "s3cret".into();
    let client = Client::new();
    assert_eq!(
        client.learn(&settings, RAW.as_bytes(), Label::Spam).await,
        Ok(Learned::Done)
    );
    assert_eq!(
        client.learn(&settings, RAW.as_bytes(), Label::Ham).await,
        Ok(Learned::Done)
    );
    let requests = fake.requests();
    assert_eq!(requests[0].path, "/learnspam");
    assert_eq!(requests[1].path, "/learnham");
    assert_eq!(requests[0].body, RAW.as_bytes());
    assert_eq!(requests[0].header("Password"), Some("s3cret"));

    fake.push("/learnspam", Answer::Json(208, "{}".into()));
    assert_eq!(
        client.learn(&settings, RAW.as_bytes(), Label::Spam).await,
        Ok(Learned::Already)
    );
    fake.push(
        "/learnspam",
        Answer::Json(
            404,
            r#"{"error":"<m1@example.com> has been already learned as spam, ignore it"}"#.into(),
        ),
    );
    assert_eq!(
        client.learn(&settings, RAW.as_bytes(), Label::Spam).await,
        Ok(Learned::Already)
    );
    fake.push(
        "/learnspam",
        Answer::Json(401, r#"{"error":"Unauthorized"}"#.into()),
    );
    let error = client
        .learn(&settings, RAW.as_bytes(), Label::Spam)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Status { status: 401, .. }));
    fake.push("/learnspam", Answer::ok(json!({"success": false})));
    assert!(
        client
            .learn(&settings, RAW.as_bytes(), Label::Spam)
            .await
            .is_err()
    );
    settings.controller_url.clear();
    assert!(matches!(
        client.learn(&settings, RAW.as_bytes(), Label::Spam).await,
        Err(Error::Url(_))
    ));
}

#[tokio::test]
async fn ping_reports_latency_version_and_the_controller() {
    let fake = FakeRspamd::start().await;
    let mut settings = rspamd_settings(&fake.url());
    let client = Client::new();
    let ping = client.ping(&settings).await;
    assert!(ping.ok, "{ping:?}");
    assert_eq!(ping.version.as_deref(), Some("3.13.2"));
    assert_eq!(ping.controller, None, "no password, no learning");
    assert_eq!(fake.count("/stat"), 0);

    settings.password = "s3cret".into();
    let ping = client.ping(&settings).await;
    assert_eq!(
        ping.controller,
        Some(ControllerPing {
            ok: true,
            error: None
        })
    );
    let stat = fake
        .requests()
        .into_iter()
        .find(|r| r.path == "/stat")
        .unwrap();
    assert_eq!(stat.header("Password"), Some("s3cret"));

    fake.push(
        "/stat",
        Answer::Json(401, r#"{"error":"Unauthorized"}"#.into()),
    );
    let ping = client.ping(&settings).await;
    assert!(ping.ok);
    let controller = ping.controller.unwrap();
    assert!(!controller.ok);
    assert!(controller.error.unwrap().contains("401"));

    fake.push("/ping", Answer::Text("hello".into()));
    let ping = client.ping(&settings).await;
    assert!(!ping.ok);
    assert!(ping.error.unwrap().contains("pong"));

    let down = client.ping(&rspamd_settings(&refused_url().await)).await;
    assert!(!down.ok);
    assert!(down.error.unwrap().contains("cannot connect"));
}

#[test]
fn the_pool_is_rebuilt_only_when_the_tls_policy_changes() {
    let client = Client::new();
    let mut settings = rspamd_settings("http://127.0.0.1:1");
    client.http(&settings, "h").unwrap();
    settings.timeout_ms = 9_000;
    settings.url = "http://127.0.0.1:2".into();
    client.http(&settings, "h").unwrap();
    assert!(!client.http.lock().unwrap().as_ref().unwrap().0);
    settings.insecure_tls = true;
    client.http(&settings, "h").unwrap();
    assert!(client.http.lock().unwrap().as_ref().unwrap().0);
}

// --- the analyzer ------------------------------------------------------

#[tokio::test]
async fn hybrid_mode_turns_symbols_into_hits_except_suppressed_ones() {
    let fake = FakeRspamd::start().await;
    fake.set("/checkv2", Answer::ok(spam_reply()));
    let (analyzer, _, _) = analyzer_with_clock();
    let output = analyzer
        .analyze(&input(
            settings_for(Mode::Hybrid, &fake.url()),
            1,
            Purpose::Delivery,
        ))
        .await
        .unwrap();
    let hits: Vec<(&str, f64, &str)> = output
        .hits
        .iter()
        .map(|h| (h.rule.as_ref(), h.factor, h.explanation.as_str()))
        .collect();
    // BAYES_* and R_SPF_* are suppressed by default, ZERO scores nothing.
    assert_eq!(
        hits,
        [
            ("RSPAMD:FUZZY_DENIED", 4.0, "Denied fuzzy hash"),
            ("RSPAMD:PHISHING", 2.5, "PHISHING"),
            ("RSPAMD:MIME_GOOD", -0.1, "MIME_GOOD"),
        ]
    );
    assert!(output.hits.iter().all(|h| h.evidence.is_empty()));
    let facts = output.facts.unwrap();
    assert_eq!(facts["score"], 12.5);
    assert_eq!(facts["requiredScore"], 15.0);
    assert_eq!(facts["action"], "add header");
    assert_eq!(facts["symbols"]["BAYES_SPAM"], 5.1);
    assert!(facts["latencyMs"].as_f64().unwrap() >= 0.0);
    // Options may quote the message: they stay out of the trace.
    assert!(!facts.to_string().contains("evil.example"));
}

#[test]
fn suppress_patterns_match_exactly_or_by_prefix() {
    let patterns = vec!["R_SPF_*".to_owned(), "PHISHING".to_owned()];
    assert!(analyzer::suppressed(&patterns, "R_SPF_ALLOW"));
    assert!(analyzer::suppressed(&patterns, "PHISHING"));
    assert!(!analyzer::suppressed(&patterns, "PHISHING_X"));
    assert!(!analyzer::suppressed(&patterns, "R_SPF"));
}

#[tokio::test]
async fn other_modes_score_with_rspamds_total_times_its_weight() {
    let fake = FakeRspamd::start().await;
    fake.set("/checkv2", Answer::ok(spam_reply()));
    let (analyzer, _, _) = analyzer_with_clock();
    for mode in [Mode::Rspamd, Mode::Shadow] {
        let mut settings = settings_for(mode, &fake.url());
        settings.rspamd.weight = 0.5;
        let output = analyzer
            .analyze(&input(settings, 1, Purpose::Delivery))
            .await
            .unwrap();
        assert_eq!(output.hits.len(), 1);
        assert_eq!(output.hits[0].rule, "RSPAMD_SCORE");
        assert_eq!(output.hits[0].factor, 6.25);
    }
}

#[tokio::test]
async fn a_pre_result_in_hybrid_mode_scores_with_the_total() {
    let fake = FakeRspamd::start().await;
    fake.set(
        "/checkv2",
        Answer::ok(json!({
            "passthrough_module": "GTUBE", "is_skipped": true, "score": 15.0,
            "required_score": 15.0, "action": "reject",
            "symbols": {"GTUBE": {"name": "GTUBE", "score": 0.0}},
            "messages": {"smtp_message": "Gtube pattern"}
        })),
    );
    let (analyzer, _, _) = analyzer_with_clock();
    let output = analyzer
        .analyze(&input(
            settings_for(Mode::Hybrid, &fake.url()),
            1,
            Purpose::Delivery,
        ))
        .await
        .unwrap();
    assert_eq!(output.hits.len(), 1);
    assert_eq!(output.hits[0].rule, "RSPAMD_SCORE");
    assert_eq!(output.hits[0].factor, 15.0);
    let facts = output.facts.unwrap();
    assert_eq!(facts["passthrough"], "GTUBE");
    assert_eq!(facts["skipped"], true);
}

#[tokio::test]
async fn native_mode_never_contacts_rspamd() {
    let fake = FakeRspamd::start().await;
    let (analyzer, _, _) = analyzer_with_clock();
    let result = analyzer
        .analyze(&input(
            settings_for(Mode::Native, &fake.url()),
            1,
            Purpose::Delivery,
        ))
        .await;
    assert_eq!(result, Err(Failure::Skipped("native mode".into())));
    // Through the engine it is not even called.
    let metrics = Arc::new(Metrics::default());
    let engine = Engine::new(
        settings_for(Mode::Native, &fake.url()),
        1,
        vec![Arc::new(RspamdAnalyzer::new(
            Arc::new(Client::new()),
            metrics.clone(),
        ))],
        metrics,
    );
    let analysis = engine.analyze(delivery()).await;
    assert_eq!(
        analysis.report(catalog_rspamd()).unwrap().status,
        Status::Skipped("switched off".into())
    );
    assert!(fake.requests().is_empty());
}

fn catalog_rspamd() -> &'static str {
    crate::catalog::RSPAMD
}

#[tokio::test]
async fn the_breaker_opens_skips_rspamd_and_recovers_with_one_probe() {
    let fake = FakeRspamd::start().await;
    fake.set(
        "/checkv2",
        Answer::Json(500, r#"{"error":"overloaded"}"#.into()),
    );
    let (analyzer, clock, metrics) = analyzer_with_clock();
    let mut settings = settings_for(Mode::Rspamd, &fake.url());
    settings.rspamd.breaker.failures = 2;
    settings.rspamd.breaker.open_seconds = 10;
    let run = |purpose| {
        let input = input(settings.clone(), 1, purpose);
        let analyzer = &analyzer;
        async move { analyzer.analyze(&input).await }
    };
    assert!(matches!(
        run(Purpose::Delivery).await,
        Err(Failure::Error(_))
    ));
    assert!(matches!(
        run(Purpose::Delivery).await,
        Err(Failure::Error(_))
    ));
    assert_eq!(analyzer.breaker().state(), State::Open);
    assert_eq!(metrics.snapshot().breaker_state, 2);
    assert_eq!(
        run(Purpose::Delivery).await,
        Err(Failure::Skipped("circuit open".into()))
    );
    assert_eq!(fake.count("/checkv2"), 2, "an open breaker sends nothing");

    // A console test still asks Rspamd and changes nothing.
    fake.set("/checkv2", Answer::ok(ham_reply()));
    assert!(run(Purpose::Test).await.is_ok());
    assert_eq!(analyzer.breaker().state(), State::Open);

    clock.0.fetch_add(10_000, Ordering::SeqCst);
    assert!(run(Purpose::Delivery).await.is_ok(), "the probe");
    assert_eq!(analyzer.breaker().state(), State::Closed);
    assert_eq!(metrics.snapshot().breaker_state, 0);
}

#[tokio::test]
async fn console_tests_do_not_count_for_the_breaker() {
    let fake = FakeRspamd::start().await;
    fake.set("/checkv2", Answer::Json(500, "{}".into()));
    let (analyzer, _, _) = analyzer_with_clock();
    let mut settings = settings_for(Mode::Rspamd, &fake.url());
    settings.rspamd.breaker.failures = 2;
    let delivery = analyzer
        .analyze(&input(settings.clone(), 1, Purpose::Delivery))
        .await;
    assert!(delivery.is_err());
    for _ in 0..3 {
        let test = analyzer
            .analyze(&input(settings.clone(), 1, Purpose::Test))
            .await;
        assert!(test.is_err());
    }
    assert_eq!(analyzer.breaker().state(), State::Closed);
}

#[tokio::test]
async fn only_one_probe_goes_out_while_half_open() {
    let fake = FakeRspamd::start().await;
    let (analyzer, clock, _) = analyzer_with_clock();
    let analyzer = Arc::new(analyzer);
    let mut settings = settings_for(Mode::Rspamd, &fake.url());
    settings.rspamd.breaker.failures = 1;
    fake.push("/checkv2", Answer::Json(500, "{}".into()));
    let first = analyzer
        .analyze(&input(settings.clone(), 1, Purpose::Delivery))
        .await;
    assert!(first.is_err());
    clock.0.fetch_add(30_000, Ordering::SeqCst);
    fake.push(
        "/checkv2",
        Answer::Slow(
            Duration::from_millis(300),
            Box::new(Answer::ok(ham_reply())),
        ),
    );
    let probe = {
        let analyzer = analyzer.clone();
        let input = input(settings.clone(), 1, Purpose::Delivery);
        tokio::spawn(async move { analyzer.analyze(&input).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    let other = analyzer
        .analyze(&input(settings.clone(), 1, Purpose::Delivery))
        .await;
    assert_eq!(other, Err(Failure::Skipped("circuit open".into())));
    assert!(probe.await.unwrap().is_ok());
    assert_eq!(analyzer.breaker().state(), State::Closed);
    assert_eq!(fake.count("/checkv2"), 2);
}

#[tokio::test]
async fn a_failure_about_the_old_url_does_not_count_after_a_change() {
    let old = FakeRspamd::start().await;
    let new = FakeRspamd::start().await;
    let (analyzer, _, _) = analyzer_with_clock();
    let analyzer = Arc::new(analyzer);
    let mut before = settings_for(Mode::Rspamd, &old.url());
    before.rspamd.breaker.failures = 1;
    old.push(
        "/checkv2",
        Answer::Slow(
            Duration::from_millis(300),
            Box::new(Answer::Json(500, "{}".into())),
        ),
    );
    let slow = {
        let analyzer = analyzer.clone();
        let input = input(before.clone(), 1, Purpose::Delivery);
        tokio::spawn(async move { analyzer.analyze(&input).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut after = before.clone();
    after.rspamd.url = new.url();
    assert!(
        analyzer
            .analyze(&input(after.clone(), 2, Purpose::Delivery))
            .await
            .is_ok()
    );
    // The old request fails now; the breaker for the new URL stays closed.
    assert!(slow.await.unwrap().is_err());
    assert_eq!(analyzer.breaker().state(), State::Closed);

    // A message still analyzed with revision 1 does not take the old URL
    // back: a failure about the new URL that is under way still counts.
    new.push(
        "/checkv2",
        Answer::Slow(
            Duration::from_millis(300),
            Box::new(Answer::Json(500, "{}".into())),
        ),
    );
    let failing = {
        let analyzer = analyzer.clone();
        let input = input(after.clone(), 2, Purpose::Delivery);
        tokio::spawn(async move { analyzer.analyze(&input).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        analyzer
            .analyze(&input(before, 1, Purpose::Delivery))
            .await
            .is_ok()
    );
    assert!(failing.await.unwrap().is_err());
    assert_eq!(analyzer.breaker().state(), State::Open);
}

fn delivery() -> Request {
    Request {
        raw: Arc::new(RAW.as_bytes().to_vec()),
        envelope: envelope(),
        auth: AuthResults::temp_error(),
        authenticated_domain: None,
        local_domains: Arc::new(vec!["example.org".into()]),
        purpose: Purpose::Delivery,
    }
}

#[tokio::test]
async fn the_engines_time_limit_counts_as_a_failure() {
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
    let mut settings = settings_for(Mode::Rspamd, &fake.url());
    settings.rspamd.breaker.failures = 2;
    settings.limits.analyzer_timeout_ms = 100;
    let engine = Engine::new(settings, 1, vec![analyzer.clone()], metrics.clone());
    for _ in 0..2 {
        let analysis = engine.analyze(delivery()).await;
        assert_eq!(
            analysis.report(catalog_rspamd()).unwrap().status,
            Status::Timeout
        );
    }
    assert_eq!(analyzer.breaker().state(), State::Open);
    assert_eq!(metrics.snapshot().breaker_state, 2);
}

// --- learning ----------------------------------------------------------

#[tokio::test]
async fn the_learner_follows_the_settings_and_counts_trainings() {
    let fake = FakeRspamd::start().await;
    let metrics = Arc::new(Metrics::default());
    let current = Arc::new(std::sync::Mutex::new(Arc::new(settings_for(
        Mode::Native,
        &fake.url(),
    ))));
    let source = current.clone();
    let learner = RspamdLearner::new(Arc::new(Client::new()), metrics.clone(), move || {
        source.lock().unwrap().clone()
    });
    assert_eq!(learner.name(), "rspamd");
    let view = MessageView::default();
    let event = Trained {
        view: &view,
        raw: RAW.as_bytes(),
        label: Label::Spam,
        previous: None,
        source: Source::User,
        account: Some("acc"),
        org: None,
        domain: Some("example.org"),
    };
    let set = |mode: Mode, learn: bool| {
        let mut settings = settings_for(mode, &fake.url());
        settings.rspamd.learn = learn;
        *current.lock().unwrap() = Arc::new(settings);
    };
    set(Mode::Native, true);
    learner.trained(&event).await.unwrap();
    set(Mode::Hybrid, false);
    learner.trained(&event).await.unwrap();
    assert!(fake.requests().is_empty(), "off: nothing sent");

    set(Mode::Hybrid, true);
    learner.trained(&event).await.unwrap();
    assert_eq!(fake.count("/learnspam"), 1);
    assert_eq!(metrics.snapshot().training["rspamd"], 1);
    fake.push("/learnspam", Answer::Json(208, "{}".into()));
    learner.trained(&event).await.unwrap();
    assert_eq!(metrics.snapshot().training["rspamd"], 1, "already learned");
    fake.push("/learnspam", Answer::Json(500, "{}".into()));
    let error = learner.trained(&event).await.unwrap_err();
    assert!(error.contains("500"), "{error}");
}

// --- the modes end to end ----------------------------------------------

struct Modes {
    fake: FakeRspamd,
}

impl Modes {
    async fn new() -> Self {
        let fake = FakeRspamd::start().await;
        fake.set("/checkv2", Answer::ok(spam_reply()));
        Self { fake }
    }

    async fn run(&self, settings: Settings) -> (score::Plan, f64, Option<f64>) {
        let metrics = Arc::new(Metrics::default());
        let native: Arc<dyn SpamAnalyzer> = Arc::new(Fake::new("bayes", Kind::Io, "BAYES_SPAM"));
        let rspamd: Arc<dyn SpamAnalyzer> = Arc::new(RspamdAnalyzer::new(
            Arc::new(Client::new()),
            metrics.clone(),
        ));
        let engine = Engine::new(settings.clone(), 1, vec![native, rspamd], metrics);
        let analysis = engine.analyze(delivery()).await;
        let plan = score::plan(&settings, &analysis);
        let primary = score::content(&settings, &analysis.reports, 0, plan.primary).score;
        let shadow = plan
            .shadow
            .map(|side| score::content(&settings, &analysis.reports, 0, side).score);
        (plan, primary, shadow)
    }
}

#[tokio::test]
async fn rspamd_mode_scores_with_rspamd() {
    let modes = Modes::new().await;
    let (plan, primary, _) = modes
        .run(settings_for(Mode::Rspamd, &modes.fake.url()))
        .await;
    assert_eq!(plan.primary, Side::Rspamd);
    assert!(!plan.rspamd_failed && !plan.tempfail);
    assert_eq!(primary, 12.5);
}

#[tokio::test]
async fn with_rspamd_down_the_native_policy_lets_the_native_side_decide() {
    let modes = Modes::new().await;
    let settings = settings_for(Mode::Rspamd, &refused_url().await);
    let (plan, primary, _) = modes.run(settings).await;
    assert_eq!(plan.primary, Side::Native);
    assert!(plan.rspamd_failed);
    assert!(!plan.tempfail);
    assert_eq!(primary, 4.0, "BAYES_SPAM of the native side");
}

#[tokio::test]
async fn with_rspamd_down_the_tempfail_policy_asks_for_a_451() {
    let modes = Modes::new().await;
    let mut settings = settings_for(Mode::Hybrid, &refused_url().await);
    settings.rspamd.failure_policy = FailurePolicy::Tempfail;
    let (plan, _, _) = modes.run(settings).await;
    assert!(plan.tempfail);
    let mut settings = settings_for(Mode::Rspamd, &refused_url().await);
    settings.rspamd.failure_policy = FailurePolicy::Accept;
    let (plan, primary, _) = modes.run(settings).await;
    assert_eq!(plan.primary, Side::Nothing);
    assert_eq!(primary, 0.0);
}

#[tokio::test]
async fn shadow_mode_keeps_the_native_decision_and_records_rspamds() {
    let modes = Modes::new().await;
    let mut settings = settings_for(Mode::Shadow, &modes.fake.url());
    settings.primary = Primary::Native;
    let (plan, primary, shadow) = modes.run(settings).await;
    assert_eq!(plan.primary, Side::Native);
    assert_eq!(plan.shadow, Some(Side::Rspamd));
    assert_eq!(primary, 4.0);
    assert_eq!(shadow, Some(12.5));
}

#[tokio::test]
async fn hybrid_mode_adds_rspamds_symbols_to_the_native_score() {
    let modes = Modes::new().await;
    let (plan, primary, _) = modes
        .run(settings_for(Mode::Hybrid, &modes.fake.url()))
        .await;
    assert_eq!(plan.primary, Side::Both);
    // 4.0 native + FUZZY_DENIED 4.0 + PHISHING 2.5 − MIME_GOOD 0.1.
    assert!((primary - 10.4).abs() < 1e-9, "{primary}");
}
