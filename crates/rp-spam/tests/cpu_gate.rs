//! The CPU work of an Io analyzer waits for the engine's gate (engine
//! rule 7): found by review, Bayes tokenized outside it.
use rp_antispam::AuthResults;
use rp_spam::bayes::{BayesAnalyzer, BayesData, Counts, Scope, Totals};
use rp_spam::engine::{
    BoxFuture, Envelope, Failure, Input, Kind, Output, Purpose, Recipient, Request, SpamAnalyzer,
};
use rp_spam::{Engine, Metrics, Settings};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Data(Mutex<Option<Instant>>);
impl BayesData for Data {
    fn token_key(&self) -> BoxFuture<'_, Result<Option<[u8; 16]>, String>> {
        Box::pin(async { Ok(Some([7; 16])) })
    }
    fn totals<'a>(&'a self, scopes: &'a [Scope]) -> BoxFuture<'a, Result<Vec<Totals>, String>> {
        Box::pin(async move {
            Ok(scopes
                .iter()
                .map(|_| Totals {
                    spam: 10_000,
                    ham: 10_000,
                })
                .collect())
        })
    }
    fn counts<'a>(
        &'a self,
        scopes: &'a [Scope],
        _: &'a [u64],
    ) -> BoxFuture<'a, Result<Vec<HashMap<u64, Counts>>, String>> {
        // Called right after the tokenization on the blocking pool ended.
        *self.0.lock().unwrap() = Some(Instant::now());
        Box::pin(async move { Ok(scopes.iter().map(|_| HashMap::new()).collect()) })
    }
}

/// A CPU analyzer that holds the engine's only permit for 600 ms.
struct Busy(Mutex<Option<(Instant, Instant)>>);
impl SpamAnalyzer for Busy {
    fn name(&self) -> &'static str {
        "heuristics"
    }
    fn kind(&self) -> Kind {
        Kind::Cpu
    }
    fn analyze<'a>(&'a self, _: &'a Input) -> BoxFuture<'a, Result<Output, Failure>> {
        let start = Instant::now();
        std::thread::sleep(Duration::from_millis(600));
        *self.0.lock().unwrap() = Some((start, Instant::now()));
        Box::pin(async { Ok(Output::default()) })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn bayes_tokenizing_waits_for_the_gate() {
    let mut settings = Settings::default();
    settings.limits.max_concurrent = 1;
    settings.limits.analyzer_timeout_ms = 5_000;
    settings.limits.total_timeout_ms = 5_000;
    let data = Arc::new(Data(Mutex::new(None)));
    let busy = Arc::new(Busy(Mutex::new(None)));
    let engine = Engine::new(
        settings,
        1,
        vec![busy.clone(), Arc::new(BayesAnalyzer::new(data.clone()))],
        Arc::new(Metrics::default()),
    );
    let raw = "Subject: x\r\n\r\nbuy cheap pills now viagra casino winner\r\n";
    let analysis = engine
        .analyze(Request {
            raw: Arc::new(raw.as_bytes().to_vec()),
            envelope: Envelope {
                recipients: vec![Recipient {
                    address: "a@example.org".into(),
                    domain: "example.org".into(),
                    ..Recipient::default()
                }],
                ..Envelope::default()
            },
            auth: AuthResults::temp_error(),
            authenticated_domain: None,
            local_domains: Arc::new(vec![]),
            purpose: Purpose::Test,
        })
        .await;
    eprintln!(
        "{:?}",
        analysis
            .reports
            .iter()
            .map(|r| (r.analyzer, r.status.clone()))
            .collect::<Vec<_>>()
    );
    let (cpu_start, cpu_end) = busy.0.lock().unwrap().unwrap();
    let tokenized = data.0.lock().unwrap().expect("bayes tokenized");
    // maxConcurrent = 1: no second blocking job may run while the CPU
    // analyzers hold the permit.
    assert!(
        tokenized >= cpu_end || tokenized <= cpu_start,
        "bayes tokenized on the blocking pool {:?} into the CPU analyzers' 600 ms, with maxConcurrent = 1",
        tokenized - cpu_start
    );
}
