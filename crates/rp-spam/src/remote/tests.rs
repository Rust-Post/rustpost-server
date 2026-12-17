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
                Node::Refuse => Err(CallError::Connect),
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
        d.score(&question(), BUDGET, Purpose::Delivery, 1)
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
            .score(&question(), BUDGET, Purpose::Delivery, 1)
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
        d.score(&question(), BUDGET, Purpose::Delivery, 1)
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
            .score(&question(), BUDGET, Purpose::Delivery, 1)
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
    d.score(&question(), BUDGET, Purpose::Delivery, 1)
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
        .score(&question(), BUDGET, Purpose::Delivery, 1)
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
        d.score(&question(), BUDGET, Purpose::Delivery, 1)
            .await
            .is_err()
    );
    assert!(started.elapsed() <= BUDGET);
    assert_eq!(net.calls().len(), 2);
}

#[tokio::test]
async fn a_busy_node_sends_the_analysis_on_and_still_counts_as_up() {
    let net = Scripted::new(vec![Node::Busy, Node::Score(0.7)]);
    let clock = Arc::new(ManualClock(AtomicU64::new(0)));
    let d = dispatcher(net.clone(), 2, clock);
    for _ in 0..10 {
        d.score(&question(), BUDGET, Purpose::Delivery, 1)
            .await
            .unwrap();
    }
    assert_eq!(d.status()[0].breaker, "closed");
    // Busy everywhere: no signal, at most two nodes asked per message.
    net.set(1, Node::Busy);
    let before = net.calls().len();
    let error = d
        .score(&question(), BUDGET, Purpose::Delivery, 1)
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
    d.score(&question(), BUDGET, Purpose::Delivery, 1)
        .await
        .unwrap_err();
    assert_eq!(net.calls(), vec![0, 1]);
}

#[tokio::test]
async fn console_tests_neither_wait_for_nor_change_the_breakers() {
    let net = Scripted::new(vec![Node::Refuse]);
    let clock = Arc::new(ManualClock(AtomicU64::new(0)));
    let d = dispatcher(net.clone(), 1, clock);
    for _ in 0..10 {
        d.score(&question(), BUDGET, Purpose::Test, 1)
            .await
            .unwrap_err();
    }
    assert_eq!(net.calls().len(), 10);
    assert_eq!(d.status()[0].breaker, "closed");
    // Open it with deliveries; a test still asks.
    for _ in 0..BREAKER_FAILURES {
        d.score(&question(), BUDGET, Purpose::Delivery, 1)
            .await
            .unwrap_err();
    }
    assert_eq!(d.status()[0].breaker, "open");
    net.set(0, Node::Score(0.3));
    assert!(d.score(&question(), BUDGET, Purpose::Test, 1).await.is_ok());
    assert_eq!(d.status()[0].breaker, "open");
}

#[tokio::test]
async fn an_abandoned_analysis_does_not_count_against_the_node() {
    let net = Scripted::new(vec![Node::Hole]);
    let clock = Arc::new(ManualClock(AtomicU64::new(0)));
    let d = dispatcher(net.clone(), 1, clock);
    let q = question();
    for _ in 0..10 {
        let analysis = d.score(&q, BUDGET, Purpose::Delivery, 1);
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
