//! Direct tests of the dispatcher's rules and of the protocol.

use super::serve::{Refusal, sign, verify};
use super::*;
use std::sync::atomic::AtomicU64;

/// A node's scripted behaviour.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Node {
    Score(f32),
    Busy,
    Refuse,
    /// Never answers.
    Hole,
    /// A score after this many milliseconds.
    Slow(u64, f32),
}

struct Scripted {
    nodes: Mutex<Vec<Node>>,
    calls: Mutex<Vec<usize>>,
}

impl Scripted {
    fn new(nodes: Vec<Node>) -> Arc<Self> {
        Arc::new(Self {
            nodes: Mutex::new(nodes),
            calls: Mutex::new(Vec::new()),
        })
    }
    fn calls(&self) -> Vec<usize> {
        self.calls.lock().unwrap().clone()
    }
    fn set(&self, node: usize, behaviour: Node) {
        self.nodes.lock().unwrap()[node] = behaviour;
    }
}

impl Transport for Scripted {
    fn call<'a>(
        &'a self,
        node: usize,
        _question: &'a Question,
        _limit: Duration,
    ) -> BoxFuture<'a, Result<Answer, CallError>> {
        self.calls.lock().unwrap().push(node);
        let behaviour = self.nodes.lock().unwrap()[node];
        Box::pin(async move {
            match behaviour {
                Node::Score(fraud) => Ok(Answer::Score(PhishingScore {
                    fraud,
                    spam: 0.0,
                    legitimate: 1.0 - fraud,
                })),
                Node::Busy => Ok(Answer::Skipped("busy".into())),
                Node::Refuse => Err(CallError::Connect(String::new())),
                Node::Slow(ms, fraud) => {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    Ok(Answer::Score(PhishingScore {
                        fraud,
                        spam: 0.0,
                        legitimate: 1.0 - fraud,
                    }))
                }
                Node::Hole => std::future::pending().await,
            }
        })
    }
}

/// Time the tests move by hand.
struct ManualClock(AtomicU64);

impl Clock for ManualClock {
    fn now(&self) -> Duration {
        Duration::from_millis(self.0.load(Ordering::SeqCst))
    }
}

struct PausedClock(tokio::time::Instant);

impl Clock for PausedClock {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

fn dispatcher(net: Arc<Scripted>, count: usize, clock: Arc<dyn Clock>) -> Dispatcher {
    Dispatcher::new(
        (0..count).map(|i| format!("https://ai{i}.test")).collect(),
        net,
        clock,
        Some(Arc::new(Metrics::default())),
    )
}

fn question() -> Question {
    Question {
        text: "Your account is locked".into(),
        max_tokens: 256,
    }
}

const BUDGET: Duration = Duration::from_millis(1_000);

#[tokio::test]
async fn analyses_take_turns_among_the_nodes() {
    let net = Scripted::new(vec![Node::Score(0.1); 3]);
    let clock = Arc::new(ManualClock(AtomicU64::new(0)));
    let d = dispatcher(net.clone(), 3, clock);
    for _ in 0..30 {
        d.score(&question(), BUDGET, BUDGET, Purpose::Delivery, 1)
            .await
            .unwrap();
    }
    let calls = net.calls();
    for node in 0..3 {
        assert_eq!(
            calls.iter().filter(|c| **c == node).count(),
            10,
            "{calls:?}"
        );
    }
}

#[tokio::test]
async fn a_failing_node_is_passed_over_and_its_breaker_opens() {
    let net = Scripted::new(vec![Node::Refuse, Node::Score(0.95)]);
    let clock = Arc::new(ManualClock(AtomicU64::new(0)));
    let d = dispatcher(net.clone(), 2, clock.clone());
    for _ in 0..20 {
        let score = d
            .score(&question(), BUDGET, BUDGET, Purpose::Delivery, 1)
            .await
            .unwrap();
        assert_eq!(score.fraud, 0.95);
    }
    let to_failing = net.calls().iter().filter(|c| **c == 0).count();
    assert_eq!(to_failing as u32, BREAKER_FAILURES, "{:?}", net.calls());
    assert_eq!(d.status()[0].breaker, "open");
    assert_eq!(d.status()[1].breaker, "closed");
    // After the open period, one probe; it succeeds and the node is back.
    net.set(0, Node::Score(0.2));
    clock
        .0
        .fetch_add(BREAKER_OPEN.as_millis() as u64, Ordering::SeqCst);
    for _ in 0..4 {
        d.score(&question(), BUDGET, BUDGET, Purpose::Delivery, 1)
            .await
            .unwrap();
    }
    assert_eq!(d.status()[0].breaker, "closed");
}

#[tokio::test]
async fn with_every_node_down_mail_goes_on_without_a_storm() {
    let net = Scripted::new(vec![Node::Refuse, Node::Refuse]);
    let clock = Arc::new(ManualClock(AtomicU64::new(0)));
    let warnings = Arc::new(Mutex::new(Vec::new()));
    let sink = warnings.clone();
    let metrics = Arc::new(Metrics::default());
    let d = Dispatcher::new(
        vec!["https://a.test".into(), "https://b.test".into()],
        net.clone(),
        clock.clone(),
        Some(metrics.clone()),
    )
    .with_warn(move |text| sink.lock().unwrap().push(text));
    for _ in 0..100 {
        let error = d
            .score(&question(), BUDGET, BUDGET, Purpose::Delivery, 1)
            .await
            .unwrap_err();
        assert!(error.starts_with("no AI node answered"), "{error}");
    }
    // Each breaker opened after its failures; nothing since.
    assert_eq!(net.calls().len() as u32, 2 * BREAKER_FAILURES);
    let first = warnings.lock().unwrap().clone();
    assert_eq!(first.len(), 1, "{first:?}");
    assert!(first[0].contains("mail goes on without it"));
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot.ai_unavailable, 100);
    assert_eq!(
        snapshot.ai_nodes["https://a.test"].failed as u32,
        BREAKER_FAILURES
    );
    // A minute later one more warning, counting what was skipped.
    clock
        .0
        .fetch_add(WARN_EVERY.as_millis() as u64, Ordering::SeqCst);
    d.score(&question(), BUDGET, BUDGET, Purpose::Delivery, 1)
        .await
        .unwrap_err();
    let all = warnings.lock().unwrap().clone();
    assert_eq!(all.len(), 2, "{all:?}");
    assert!(all[1].contains("for 100 message(s)"), "{all:?}");
    // The probes failed: open again.
    d.publish();
    assert_eq!(metrics.snapshot().ai_nodes["https://a.test"].breaker, 2);
    assert!(
        metrics
            .prometheus()
            .contains("rustpost_spam_ai_unavailable_total 101")
    );
}

#[tokio::test(start_paused = true)]
async fn a_silent_node_costs_its_share_of_the_budget_and_no_more() {
    let net = Scripted::new(vec![Node::Hole, Node::Score(0.5)]);
    let clock = Arc::new(PausedClock(tokio::time::Instant::now()));
    let d = dispatcher(net.clone(), 2, clock.clone());
    let started = tokio::time::Instant::now();
    let score = d
        .score(&question(), BUDGET, BUDGET, Purpose::Delivery, 1)
        .await
        .unwrap();
    assert_eq!(score.fraud, 0.5);
    // Half the budget for the first of two attempts.
    assert_eq!(started.elapsed(), BUDGET / 2);
    // Only silent nodes: the whole budget, then no signal.
    let net = Scripted::new(vec![Node::Hole, Node::Hole]);
    let d = dispatcher(net.clone(), 2, clock);
    let started = tokio::time::Instant::now();
    assert!(
        d.score(&question(), BUDGET, BUDGET, Purpose::Delivery, 1)
            .await
            .is_err()
    );
    assert!(started.elapsed() <= BUDGET);
    assert_eq!(net.calls().len(), 2);
    // A single node gets the whole budget, not a share.
    let clock = Arc::new(PausedClock(tokio::time::Instant::now()));
    let net = Scripted::new(vec![Node::Slow(700, 0.4)]);
    let d = dispatcher(net, 1, clock.clone());
    assert!(
        d.score(&question(), BUDGET, BUDGET, Purpose::Delivery, 1)
            .await
            .is_ok()
    );
    // With no time left for even a millisecond, nothing is asked.
    let net = Scripted::new(vec![Node::Hole, Node::Hole]);
    let d = dispatcher(net.clone(), 2, clock);
    assert!(
        d.score(
            &question(),
            Duration::from_millis(1),
            BUDGET,
            Purpose::Delivery,
            1
        )
        .await
        .is_err()
    );
    assert!(net.calls().is_empty());
}

#[tokio::test(start_paused = true)]
async fn with_one_node_open_the_other_gets_the_whole_budget() {
    let clock = Arc::new(PausedClock(tokio::time::Instant::now()));
    let net = Scripted::new(vec![Node::Refuse, Node::Score(0.2)]);
    let d = dispatcher(net.clone(), 2, clock);
    // Open node 0's breaker.
    for _ in 0..2 * BREAKER_FAILURES {
        d.score(&question(), BUDGET, BUDGET, Purpose::Delivery, 1)
            .await
            .unwrap();
    }
    assert_eq!(d.status()[0].breaker, "open");
    // Node 1 now answers in 700 ms: more than half the budget.
    net.set(1, Node::Slow(700, 0.4));
    for _ in 0..4 {
        let score = d
            .score(&question(), BUDGET, BUDGET, Purpose::Delivery, 1)
            .await
            .unwrap();
        assert_eq!(score.fraud, 0.4);
    }
}

/// Rule 10: a probe that answers within its share closes the breaker,
/// even when another message with a shorter budget came in between.
#[tokio::test(start_paused = true)]
async fn a_slow_probe_that_answers_in_time_closes_the_breaker() {
    let clock = Arc::new(PausedClock(tokio::time::Instant::now()));
    let net = Scripted::new(vec![Node::Refuse]);
    let d = dispatcher(net.clone(), 1, clock);
    let longest = Duration::from_secs(9);
    for _ in 0..BREAKER_FAILURES {
        d.score(&question(), longest, longest, Purpose::Delivery, 1)
            .await
            .unwrap_err();
    }
    assert_eq!(d.status()[0].breaker, "open");
    tokio::time::advance(BREAKER_OPEN).await;
    net.set(0, Node::Slow(5_000, 0.6));
    let score = d
        .score(&question(), longest, longest, Purpose::Delivery, 1)
        .await
        .unwrap();
    assert_eq!(score.fraud, 0.6);
    assert_eq!(d.status()[0].breaker, "closed");
}

/// Rule 2: the engine's own deadline, shorter than the analyzer's limit
/// (a short `totalTimeoutMs`), is the budget, so a silent AI node ends in
/// the dispatcher's failure, which opens the breaker and warns, rather
/// than in the engine dropping the analysis uncounted.
#[tokio::test(flavor = "multi_thread")]
async fn a_short_total_limit_is_the_budget_and_failures_still_count() {
    let net = Scripted::new(vec![Node::Hole]);
    let warnings = Arc::new(Mutex::new(Vec::new()));
    let sink = warnings.clone();
    let dispatcher = Arc::new(
        Dispatcher::new(
            vec!["https://ai0.test".into()],
            net.clone(),
            Arc::new(breaker::SystemClock::default()),
            None,
        )
        .with_warn(move |text| sink.lock().unwrap().push(text)),
    );
    let mut settings = Settings::default();
    settings.limits.analyzer_timeout_ms = 1_000;
    settings.limits.total_timeout_ms = 100;
    settings.analyzers.insert(
        catalog::LLM.into(),
        crate::settings::AnalyzerSettings {
            enabled: true,
            observe: true,
            ..Default::default()
        },
    );
    let engine = crate::engine::Engine::new(
        settings,
        1,
        vec![Arc::new(RemoteLlmAnalyzer::new(dispatcher.clone()))],
        Arc::new(Metrics::default()),
    );
    for _ in 0..6 {
        let analysis = engine
            .analyze(crate::engine::tests::request(
                "Subject: Verify your account\r\n\r\nNow.",
            ))
            .await;
        let report = analysis.report(catalog::LLM).unwrap();
        assert!(
            matches!(report.status, crate::engine::Status::Skipped(_)),
            "{:?}",
            report.status
        );
    }
    assert_eq!(net.calls().len() as u32, BREAKER_FAILURES);
    assert_eq!(dispatcher.status()[0].breaker, "open");
    assert_eq!(warnings.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn without_nodes_deliveries_are_counted_and_warned() {
    let net = Scripted::new(vec![]);
    let clock = Arc::new(ManualClock(AtomicU64::new(0)));
    let metrics = Arc::new(Metrics::default());
    let warnings = Arc::new(Mutex::new(Vec::new()));
    let sink = warnings.clone();
    let d = Dispatcher::new(Vec::new(), net, clock, Some(metrics.clone()))
        .with_warn(move |text| sink.lock().unwrap().push(text));
    let analyzer = RemoteLlmAnalyzer::new(Arc::new(d));
    for _ in 0..3 {
        assert!(matches!(
            analyzer.analyze(&input(Purpose::Delivery)).await,
            Err(Failure::Skipped(_))
        ));
    }
    analyzer.analyze(&input(Purpose::Test)).await.unwrap_err();
    assert_eq!(metrics.snapshot().ai_unavailable, 3);
    let warnings = warnings.lock().unwrap().clone();
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("[classify]"), "{warnings:?}");
}

#[test]
fn answers_must_be_probabilities() {
    let score = |fraud: f32| {
        Answer::Score(PhishingScore {
            fraud,
            spam: 0.0,
            legitimate: 0.0,
        })
    };
    assert!(score(0.5).valid());
    assert!(!score(f32::NAN).valid());
    assert!(!score(1.5).valid());
    assert!(!score(-0.1).valid());
    assert!(!Answer::Skipped("x".repeat(201)).valid());
}

#[tokio::test]
async fn a_busy_node_sends_the_analysis_on_and_still_counts_as_up() {
    let net = Scripted::new(vec![Node::Busy, Node::Score(0.7)]);
    let clock = Arc::new(ManualClock(AtomicU64::new(0)));
    let d = dispatcher(net.clone(), 2, clock);
    for _ in 0..10 {
        d.score(&question(), BUDGET, BUDGET, Purpose::Delivery, 1)
            .await
            .unwrap();
    }
    assert_eq!(d.status()[0].breaker, "closed");
    // Busy everywhere: no signal, at most two nodes asked per message.
    net.set(1, Node::Busy);
    let before = net.calls().len();
    let error = d
        .score(&question(), BUDGET, BUDGET, Purpose::Delivery, 1)
        .await
        .unwrap_err();
    assert!(error.contains("skipped (busy)"), "{error}");
    assert_eq!(net.calls().len() - before, 2);
}

#[tokio::test]
async fn at_most_two_nodes_are_asked_for_one_message() {
    let net = Scripted::new(vec![Node::Refuse; 4]);
    let clock = Arc::new(ManualClock(AtomicU64::new(0)));
    let d = dispatcher(net.clone(), 4, clock);
    d.score(&question(), BUDGET, BUDGET, Purpose::Delivery, 1)
        .await
        .unwrap_err();
    assert_eq!(net.calls(), vec![0, 1]);
}

#[tokio::test]
async fn console_tests_neither_wait_for_nor_change_the_breakers() {
    let net = Scripted::new(vec![Node::Refuse]);
    let clock = Arc::new(ManualClock(AtomicU64::new(0)));
    let metrics = Arc::new(Metrics::default());
    let warnings = Arc::new(Mutex::new(Vec::new()));
    let sink = warnings.clone();
    let d = Dispatcher::new(
        vec!["https://ai0.test".into()],
        net.clone(),
        clock,
        Some(metrics.clone()),
    )
    .with_warn(move |text| sink.lock().unwrap().push(text));
    for _ in 0..10 {
        d.score(&question(), BUDGET, BUDGET, Purpose::Test, 1)
            .await
            .unwrap_err();
    }
    assert_eq!(net.calls().len(), 10);
    assert_eq!(d.status()[0].breaker, "closed");
    // Not counted, not warned.
    assert!(warnings.lock().unwrap().is_empty());
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot.ai_unavailable, 0);
    assert!(snapshot.ai_nodes.is_empty(), "{:?}", snapshot.ai_nodes);
    // Open it with deliveries; a test still asks.
    for _ in 0..BREAKER_FAILURES {
        d.score(&question(), BUDGET, BUDGET, Purpose::Delivery, 1)
            .await
            .unwrap_err();
    }
    assert_eq!(d.status()[0].breaker, "open");
    net.set(0, Node::Score(0.3));
    assert!(
        d.score(&question(), BUDGET, BUDGET, Purpose::Test, 1)
            .await
            .is_ok()
    );
    assert_eq!(d.status()[0].breaker, "open");
}

#[tokio::test]
async fn an_abandoned_analysis_does_not_count_against_the_node() {
    let net = Scripted::new(vec![Node::Hole]);
    let clock = Arc::new(ManualClock(AtomicU64::new(0)));
    let d = dispatcher(net.clone(), 1, clock);
    let q = question();
    for _ in 0..10 {
        let analysis = d.score(&q, BUDGET, BUDGET, Purpose::Delivery, 1);
        // The engine gives up first: the future is dropped.
        assert!(
            tokio::time::timeout(Duration::from_millis(1), analysis)
                .await
                .is_err()
        );
    }
    assert_eq!(net.calls().len(), 10);
    assert_eq!(d.status()[0].breaker, "closed");
}

#[tokio::test]
async fn without_nodes_the_analyzer_reports_itself_skipped() {
    let net = Scripted::new(vec![]);
    let clock = Arc::new(ManualClock(AtomicU64::new(0)));
    let analyzer = RemoteLlmAnalyzer::new(Arc::new(dispatcher(net, 0, clock)));
    let input = input(Purpose::Delivery);
    assert!(matches!(
        analyzer.analyze(&input).await,
        Err(Failure::Skipped(_))
    ));
}

#[tokio::test]
async fn the_analyzer_turns_a_remote_score_into_hits() {
    let net = Scripted::new(vec![Node::Score(0.99)]);
    let clock = Arc::new(ManualClock(AtomicU64::new(0)));
    let analyzer = RemoteLlmAnalyzer::new(Arc::new(dispatcher(net.clone(), 1, clock)));
    let output = analyzer.analyze(&input(Purpose::Delivery)).await.unwrap();
    assert_eq!(output.hits[0].rule, "LLM_PHISHING");
    assert_eq!(analyzer.kind(), Kind::Io);
    // Down: no hit, skipped, and the message goes on.
    net.set(0, Node::Refuse);
    assert!(matches!(
        analyzer.analyze(&input(Purpose::Delivery)).await,
        Err(Failure::Skipped(_))
    ));
}

fn input(purpose: Purpose) -> Input {
    let settings = Settings::default();
    let raw = b"Subject: Your account is locked\r\n\r\nVerify your password now.".to_vec();
    let view = crate::message::MessageView::parse(&raw, &settings.limits);
    Input {
        view: Arc::new(view),
        raw: Arc::new(raw),
        envelope: Default::default(),
        auth: rp_antispam::AuthResults::temp_error(),
        authenticated_domain: None,
        settings: Arc::new(settings),
        revision: 1,
        local_domains: Arc::new(Vec::new()),
        purpose,
    }
}

#[test]
fn the_budget_stays_inside_the_engines_limit() {
    let mut settings = Settings::default();
    assert_eq!(request_timeout(&settings), Duration::from_millis(2_800));
    settings.limits.analyzer_timeout_ms = 100;
    assert_eq!(request_timeout(&settings), Duration::from_millis(90));
}

#[test]
fn requests_and_answers_are_signed_with_the_derived_key() {
    let key = key(&[7u8; 32]);
    assert_ne!(key, crate::tokenize::derive_key(&[7u8; 32], "bayes"));
    let body = serde_json::to_vec(&question()).unwrap();
    let now = 1_700_000_000;
    let mac = request_mac(&key, now, PATH, &body);
    let header = hex(&mac);
    let time = now.to_string();
    let ok = verify(&key, now + 30, Some(&time), Some(&header), &body).unwrap();
    assert_eq!(ok.question, question());
    // Wrong key, no headers, an old time, a changed body.
    let other = super::key(&[8u8; 32]);
    let refused = |r: Result<serve::Verified, Refusal>| r.err();
    assert_eq!(
        refused(verify(&other, now, Some(&time), Some(&header), &body)),
        Some(Refusal::Unauthenticated)
    );
    assert_eq!(
        refused(verify(&key, now, None, None, &body)),
        Some(Refusal::Unauthenticated)
    );
    assert_eq!(
        refused(verify(&key, now, Some(&time), Some("zz"), &body)),
        Some(Refusal::Unauthenticated)
    );
    assert_eq!(
        refused(verify(
            &key,
            now + MAX_SKEW_SECS + 1,
            Some(&time),
            Some(&header),
            &body
        )),
        Some(Refusal::Unauthenticated)
    );
    let mut changed = body.clone();
    changed[10] ^= 1;
    assert_eq!(
        refused(verify(&key, now, Some(&time), Some(&header), &changed)),
        Some(Refusal::Unauthenticated)
    );
    // Too large, before anything else.
    let large = vec![b' '; MAX_REQUEST_BYTES + 1];
    assert_eq!(
        refused(verify(&key, now, Some(&time), Some(&header), &large)),
        Some(Refusal::TooLarge)
    );
    // The edge of the allowed skew is still in.
    assert!(verify(&key, now + MAX_SKEW_SECS, Some(&time), Some(&header), &body).is_ok());
    // Authenticated but asking for nothing.
    let zero = br#"{"text":"x","maxTokens":0}"#;
    let zero_mac = hex(&request_mac(&key, now, PATH, zero));
    assert_eq!(
        refused(verify(&key, now, Some(&time), Some(&zero_mac), zero)),
        Some(Refusal::Malformed)
    );
    // Authenticated but not a question, or asking too much.
    let bad = br#"{"text":"x","maxTokens":4000}"#;
    let bad_mac = hex(&request_mac(&key, now, PATH, bad));
    assert_eq!(
        refused(verify(&key, now, Some(&time), Some(&bad_mac), bad)),
        Some(Refusal::Malformed)
    );
    // The answer is bound to the request.
    let answer = Answer::Skipped("busy".into());
    let (body, answer_header) = sign(&key, &mac, &answer);
    assert_eq!(unhex(&answer_header), Some(answer_mac(&key, &mac, &body)));
    let other_request = request_mac(&key, now + 1, PATH, b"{}");
    assert_ne!(
        unhex(&answer_header),
        Some(answer_mac(&key, &other_request, &body))
    );
}

#[test]
fn endpoints_keep_a_path_prefix_and_refuse_odd_urls() {
    assert_eq!(
        http::endpoint("https://ai1.example.net:8091")
            .unwrap()
            .as_str(),
        "https://ai1.example.net:8091/v1/phishing"
    );
    assert_eq!(
        http::endpoint("https://ai1.example.net/proxy")
            .unwrap()
            .as_str(),
        "https://ai1.example.net/proxy/v1/phishing"
    );
    assert!(http::endpoint("ftp://ai1.example.net").is_err());
    assert!(http::endpoint("https://user:pw@ai1.example.net").is_err());
}

/// Rule 6: when this node's own load left an analysis less than half the
/// budget the settings give, its timeouts are not the AI node's failures.
#[tokio::test(start_paused = true)]
async fn timeouts_of_analyses_our_load_cut_short_do_not_count() {
    let clock = Arc::new(PausedClock(tokio::time::Instant::now()));
    let net = Scripted::new(vec![Node::Hole]);
    let d = dispatcher(net.clone(), 1, clock);
    let longest = Duration::from_millis(1_000);
    for _ in 0..5 {
        d.score(&question(), longest / 3, longest, Purpose::Delivery, 1)
            .await
            .unwrap_err();
    }
    assert_eq!(d.status()[0].breaker, "closed");
    for _ in 0..BREAKER_FAILURES {
        d.score(&question(), longest / 2, longest, Purpose::Delivery, 1)
            .await
            .unwrap_err();
    }
    assert_eq!(d.status()[0].breaker, "open");
}

/// Rule 2: when waiting for the engine's gate (another message's CPU work)
/// ate most of the analysis's time, the dispatcher still ends before the
/// engine stops waiting: the analyzer reports itself skipped rather than
/// being cut off, and the short attempt does not count against the node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_engines_remaining_time_is_the_budget() {
    use crate::engine::tests::Fake;
    let net = Scripted::new(vec![Node::Hole]);
    let metrics = Arc::new(Metrics::default());
    let warnings = Arc::new(Mutex::new(Vec::new()));
    let sink = warnings.clone();
    let dispatcher = Arc::new(
        Dispatcher::new(
            vec!["https://ai0.test".into()],
            net.clone(),
            Arc::new(breaker::SystemClock::default()),
            Some(metrics.clone()),
        )
        .with_warn(move |text| sink.lock().unwrap().push(text)),
    );
    let mut cpu = Fake::new("heuristics", Kind::Cpu, "HTML_ONLY");
    cpu.sleep = Duration::from_millis(700);
    let mut settings = Settings::default();
    settings.limits.max_concurrent = 1;
    settings.limits.analyzer_timeout_ms = 1_000;
    settings.limits.total_timeout_ms = 1_000;
    settings.analyzers.insert(
        catalog::LLM.into(),
        crate::settings::AnalyzerSettings {
            enabled: true,
            observe: true,
            ..Default::default()
        },
    );
    let engine = Arc::new(crate::engine::Engine::new(
        settings,
        1,
        vec![
            Arc::new(cpu),
            Arc::new(RemoteLlmAnalyzer::new(dispatcher.clone())),
        ],
        Arc::new(Metrics::default()),
    ));
    let raw = "Subject: Verify your account\r\n\r\nNow.";
    let first = {
        let engine = engine.clone();
        tokio::spawn(async move { engine.analyze(crate::engine::tests::request(raw)).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    // This one waits about 650 ms for the gate before it can even parse.
    let second = engine.analyze(crate::engine::tests::request(raw)).await;
    first.await.unwrap();
    let report = second.report(catalog::LLM).unwrap();
    assert!(
        matches!(report.status, crate::engine::Status::Skipped(_)),
        "the engine cut the analysis: {:?}",
        report.status
    );
    assert_eq!(dispatcher.status()[0].breaker, "closed");
    // Review D3: left without the signal, so counted and warned (rule 9),
    // though no AI node is to blame.
    assert_eq!(
        report.status,
        crate::engine::Status::Skipped("this node was too busy to prepare the text in time".into())
    );
    // Both messages went without it: the first because the silent node
    // used up its time, the second for this node's load.
    assert_eq!(metrics.snapshot().ai_unavailable, 2);
    // One warning a minute at most.
    let warnings = warnings.lock().unwrap().clone();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
}

/// Review: a node whose probe is out refuses every request, so it must not
/// take half of the healthy node's time.
#[tokio::test(start_paused = true)]
async fn review_a_probing_node_halves_the_healthy_nodes_share() {
    let net = Scripted::new(vec![Node::Slow(600, 0.9), Node::Hole]);
    let d = dispatcher(
        net.clone(),
        2,
        Arc::new(PausedClock(tokio::time::Instant::now())),
    );
    let t1 = target("https://ai1.test");
    for _ in 0..BREAKER_FAILURES {
        d.breaker(1).ask(t1).unwrap().failed();
    }
    tokio::time::advance(BREAKER_OPEN + Duration::from_secs(1)).await;
    let _probe = d.breaker(1).ask(t1).unwrap();
    let mut results = Vec::new();
    for _ in 0..6 {
        results.push(
            d.score(&question(), BUDGET, BUDGET, Purpose::Delivery, 1)
                .await
                .map(|s| s.fraud),
        );
    }
    assert!(results.iter().all(|r| r.is_ok()), "{results:?}");
}
