//! Runs the analyzers over one message (docs/spam-engine.md 3).
//!
//! Rules this module keeps:
//!
//! 1. The message is parsed once, on the blocking pool, and shared.
//! 2. CPU analyzers run on the blocking pool, at most
//!    `limits.maxConcurrent` messages at a time; the permit travels into
//!    the blocking task, so a task that outlives its time limit still
//!    counts against the bound until it really ends.
//! 3. Every analyzer has `limits.analyzerTimeoutMs`, the whole analysis
//!    `limits.totalTimeoutMs`; when time runs out, the analyzers that have
//!    not answered are reported as timed out and the analysis returns.
//! 4. A failing analyzer reports its failure and contributes nothing; it
//!    never fails the analysis (docs/spam-engine.md rule 4).
//! 5. A disabled analyzer is not called.
//! 6. Settings never go back: an older revision never replaces a newer one.
//! 7. CPU work of an `Io` analyzer goes through [`cpu`], under the same
//!    gate as the `Cpu` analyzers (rule 2).

use crate::catalog;
use crate::message::MessageView;
use crate::metrics::Metrics;
use crate::settings::Settings;
use rp_antispam::AuthResults;
use serde::Serialize;
use std::borrow::Cow;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Where an analyzer's work runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Pure computation over the message: the blocking pool.
    Cpu,
    /// Waits for the database, DNS or the network: the runtime.
    Io,
}

/// One envelope recipient that is ours.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recipient {
    /// Lower case.
    pub address: String,
    /// The recipient's domain, lower case.
    pub domain: String,
    /// The account the address delivers to.
    pub account: Option<String>,
    /// The account's organization.
    pub org: Option<String>,
}

/// The SMTP transaction.
#[derive(Clone, Debug, Default)]
pub struct Envelope {
    pub client_ip: Option<IpAddr>,
    pub helo: String,
    /// "" for a bounce.
    pub mail_from: String,
    pub recipients: Vec<Recipient>,
    /// The trace id, for Rspamd's `Queue-Id`.
    pub queue_id: String,
    /// Our host name.
    pub hostname: String,
}

/// Why the analysis runs. A test from the console must not change any
/// state: no reputation counted, nothing learned (docs/spam-engine.md 10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Purpose {
    Delivery,
    Test,
}

/// Everything an analyzer may read.
pub struct Input {
    pub view: Arc<MessageView>,
    /// The message as received, for Rspamd.
    pub raw: Arc<Vec<u8>>,
    pub envelope: Envelope,
    pub auth: AuthResults,
    /// The From domain when the message is authenticated for it: DMARC
    /// passed, or SPF or DKIM passed aligned with it (docs/spam-engine.md
    /// rule 9).
    pub authenticated_domain: Option<String>,
    pub settings: Arc<Settings>,
    /// The settings' revision, for analyzers that cache what they derive
    /// from them.
    pub revision: i64,
    /// Domains this server hosts, lower case.
    pub local_domains: Arc<Vec<String>>,
    pub purpose: Purpose,
}

impl Input {
    /// Whether the message is authenticated for its From domain.
    pub fn authenticated(&self) -> bool {
        self.authenticated_domain.is_some()
    }
}

/// One rule that fired.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Hit {
    pub rule: Cow<'static, str>,
    /// Multiplies the rule's weight: 1 for a rule that simply fired, the
    /// confidence for a classifier, Rspamd's own score for its symbols.
    pub factor: f64,
    pub explanation: String,
    /// Short, sanitized: rule ids, host names, attachment names. Never
    /// body text or full URLs (docs/spam-engine.md rule 13).
    pub evidence: Vec<String>,
}

impl Hit {
    pub fn new(rule: &'static str, explanation: impl Into<String>) -> Self {
        Self {
            rule: Cow::Borrowed(rule),
            factor: 1.0,
            explanation: explanation.into(),
            evidence: Vec::new(),
        }
    }

    pub fn factor(mut self, factor: f64) -> Self {
        self.factor = if factor.is_finite() { factor } else { 0.0 };
        self
    }

    pub fn evidence(mut self, evidence: impl IntoIterator<Item = String>) -> Self {
        self.evidence = evidence
            .into_iter()
            .take(10)
            .map(|e| crate::url::cut(&e, 200).to_owned())
            .collect();
        self
    }
}

/// What an analyzer found.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Output {
    /// Hits that apply to every recipient.
    pub hits: Vec<Hit>,
    /// Hits for one recipient, by index into `Envelope::recipients`.
    pub scoped: Vec<(usize, Hit)>,
    /// Structured results for the trace (probabilities, counts).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub facts: Option<serde_json::Value>,
}

impl Output {
    pub fn hit(mut self, hit: Hit) -> Self {
        self.hits.push(hit);
        self
    }
}

/// Why an analyzer gave no output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    Timeout,
    Error(String),
    /// Not asked: switched off, not configured, circuit open, cold start.
    Skipped(String),
}

pub trait SpamAnalyzer: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    fn kind(&self) -> Kind;
    /// Runs the analysis. `Cpu` analyzers are called on the blocking pool
    /// and must not wait on anything; their future must be ready at once.
    fn analyze<'a>(&'a self, input: &'a Input) -> BoxFuture<'a, Result<Output, Failure>>;
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "lowercase", tag = "status", content = "detail")]
pub enum Status {
    Ok,
    Timeout,
    Error(String),
    Skipped(String),
}

/// One analyzer's part of an analysis.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Report {
    pub analyzer: &'static str,
    #[serde(flatten)]
    pub status: Status,
    #[serde(rename = "durationMs")]
    pub duration_ms: f64,
    pub output: Output,
}

/// The whole analysis of one message.
#[derive(Clone)]
pub struct Analysis {
    pub view: Arc<MessageView>,
    pub reports: Vec<Report>,
    pub settings: Arc<Settings>,
    pub revision: i64,
    pub elapsed: Duration,
}

impl Analysis {
    pub fn report(&self, analyzer: &str) -> Option<&Report> {
        self.reports.iter().find(|r| r.analyzer == analyzer)
    }
}

/// What a caller gives the engine about one message.
pub struct Request {
    pub raw: Arc<Vec<u8>>,
    pub envelope: Envelope,
    pub auth: AuthResults,
    pub authenticated_domain: Option<String>,
    pub local_domains: Arc<Vec<String>>,
    pub purpose: Purpose,
}

struct Current {
    settings: Arc<Settings>,
    revision: i64,
}

pub struct Engine {
    analyzers: Vec<Arc<dyn SpamAnalyzer>>,
    current: RwLock<Current>,
    gate: Arc<Semaphore>,
    /// Permits the gate was built or grown with.
    gate_size: std::sync::Mutex<usize>,
    metrics: Arc<Metrics>,
}

impl Engine {
    pub fn new(
        settings: Settings,
        revision: i64,
        analyzers: Vec<Arc<dyn SpamAnalyzer>>,
        metrics: Arc<Metrics>,
    ) -> Self {
        let size = settings.limits.max_concurrent;
        Self {
            analyzers,
            current: RwLock::new(Current {
                settings: Arc::new(settings),
                revision,
            }),
            gate: Arc::new(Semaphore::new(size)),
            gate_size: std::sync::Mutex::new(size),
            metrics,
        }
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    pub fn analyzers(&self) -> &[Arc<dyn SpamAnalyzer>] {
        &self.analyzers
    }

    /// The settings in effect and their revision.
    pub fn settings(&self) -> (Arc<Settings>, i64) {
        let current = match self.current.read() {
            Ok(c) => c,
            Err(poisoned) => poisoned.into_inner(),
        };
        (current.settings.clone(), current.revision)
    }

    /// Replaces the settings; messages already being analyzed keep theirs.
    /// Settings of an older revision than the current ones never replace
    /// them (rule 6); returns whether these were taken.
    pub fn set_settings(&self, settings: Settings, revision: i64) -> bool {
        let wanted = settings.limits.max_concurrent;
        {
            let mut current = match self.current.write() {
                Ok(c) => c,
                Err(poisoned) => poisoned.into_inner(),
            };
            if revision < current.revision {
                return false;
            }
            current.settings = Arc::new(settings);
            current.revision = revision;
        }
        let Ok(mut size) = self.gate_size.lock() else {
            return true;
        };
        if wanted > *size {
            self.gate.add_permits(wanted - *size);
            *size = wanted;
        } else if wanted < *size {
            // Take the surplus out as messages finish with it.
            let surplus = (*size - wanted) as u32;
            *size = wanted;
            let gate = self.gate.clone();
            tokio::spawn(async move {
                if let Ok(permits) = gate.acquire_many(surplus).await {
                    permits.forget();
                }
            });
        }
        true
    }

    /// Analyzes one message. Never fails; see the module's rules.
    pub async fn analyze(&self, request: Request) -> Analysis {
        self.analyze_with(request, None).await
    }

    /// Analyzes one message with other settings than the current ones:
    /// the console's test compares engines this way. Nothing is saved.
    pub async fn analyze_with(&self, request: Request, settings: Option<Settings>) -> Analysis {
        let started = Instant::now();
        let (current, revision) = self.settings();
        let settings = settings.map(Arc::new).unwrap_or(current);
        let limits = settings.limits.clone();
        let deadline = started + Duration::from_millis(limits.total_timeout_ms);
        let per_analyzer = Duration::from_millis(limits.analyzer_timeout_ms);

        let request_purpose = request.purpose;
        // Rule 1: parse once, on the blocking pool, within the bound.
        let raw = request.raw.clone();
        let parse_limits = limits.clone();
        let view = self
            .blocking(deadline, move || MessageView::parse(&raw, &parse_limits))
            .await;
        let Some(view) = view else {
            if request_purpose == Purpose::Delivery {
                self.metrics.parse_timeout();
            }
            return Analysis {
                view: Arc::new(MessageView::default()),
                reports: self
                    .analyzers
                    .iter()
                    .map(|a| skipped(a.name(), "the message could not be parsed in time"))
                    .collect(),
                settings,
                revision,
                elapsed: started.elapsed(),
            };
        };
        let authenticated_domain = request
            .authenticated_domain
            .or_else(|| authenticated_domain(&request.auth, &view));
        let input = Arc::new(Input {
            view: Arc::new(view),
            raw: request.raw,
            envelope: request.envelope,
            auth: request.auth,
            authenticated_domain,
            settings: settings.clone(),
            revision,
            local_domains: request.local_domains,
            purpose: request.purpose,
        });

        let counted = input.purpose == Purpose::Delivery;
        let enabled: Vec<&Arc<dyn SpamAnalyzer>> = self
            .analyzers
            .iter()
            .filter(|a| settings.analyzer_enabled(a.name()))
            .collect();
        let cpu: Vec<Arc<dyn SpamAnalyzer>> = enabled
            .iter()
            .filter(|a| a.kind() == Kind::Cpu)
            .map(|a| (*a).clone())
            .collect();
        let io: Vec<Arc<dyn SpamAnalyzer>> = enabled
            .iter()
            .filter(|a| a.kind() == Kind::Io)
            .map(|a| (*a).clone())
            .collect();

        // Rule 2: the CPU analyzers of one message run in one blocking task.
        let cpu_names: Vec<&'static str> = cpu.iter().map(|a| a.name()).collect();
        let cpu_input = input.clone();
        let cpu_task = self.blocking(deadline, move || {
            cpu.iter()
                .map(|analyzer| {
                    let started = Instant::now();
                    let result = now_or_never(analyzer.analyze(&cpu_input));
                    (analyzer.name(), result, started.elapsed())
                })
                .collect::<Vec<_>>()
        });
        let io_tasks = io.iter().map(|analyzer| {
            let input = input.clone();
            let analyzer = analyzer.clone();
            let gate = self.gate.clone();
            async move {
                let started = Instant::now();
                let limit = per_analyzer.min(deadline.saturating_duration_since(started));
                let work = CPU_GATE.scope(
                    gate,
                    ANALYZER_DEADLINE.scope(started + limit, analyzer.analyze(&input)),
                );
                let result = match tokio::time::timeout(limit, work).await {
                    Ok(result) => result,
                    Err(_) => Err(Failure::Timeout),
                };
                (analyzer.name(), result, started.elapsed())
            }
        });
        let (cpu_results, io_results) =
            tokio::join!(cpu_task, join_all(io_tasks.collect::<Vec<_>>()));

        let mut reports = Vec::new();
        match cpu_results {
            Some(results) => {
                for (name, result, elapsed) in results {
                    // A CPU analyzer is not interrupted; one that took longer
                    // than its own limit is reported as timed out all the same.
                    let result = if elapsed > per_analyzer {
                        Err(Failure::Timeout)
                    } else {
                        result
                    };
                    reports.push(self.report(name, result, elapsed, counted));
                }
            }
            None => {
                for name in cpu_names {
                    reports.push(self.report(
                        name,
                        Err(Failure::Timeout),
                        started.elapsed(),
                        counted,
                    ));
                }
            }
        }
        for (name, result, elapsed) in io_results {
            reports.push(self.report(name, result, elapsed, counted));
        }
        for analyzer in &self.analyzers {
            if !settings.analyzer_enabled(analyzer.name()) {
                reports.push(skipped(analyzer.name(), "switched off"));
            }
        }
        reports.sort_by_key(|r| {
            catalog::ANALYZERS
                .iter()
                .position(|a| *a == r.analyzer)
                .unwrap_or(usize::MAX)
        });
        let view = input.view.clone();
        Analysis {
            view,
            reports,
            settings,
            revision,
            elapsed: started.elapsed(),
        }
    }

    fn report(
        &self,
        name: &'static str,
        result: Result<Output, Failure>,
        elapsed: Duration,
        counted: bool,
    ) -> Report {
        let (status, output) = match result {
            Ok(output) => (Status::Ok, output),
            Err(Failure::Timeout) => (Status::Timeout, Output::default()),
            Err(Failure::Error(error)) => (Status::Error(error), Output::default()),
            Err(Failure::Skipped(why)) => (Status::Skipped(why), Output::default()),
        };
        // The console's tests leave the node's numbers alone.
        if counted {
            self.metrics.analyzer(name, &status, elapsed);
        }
        if let Status::Error(error) = &status {
            tracing::warn!(analyzer = name, %error, "content analyzer failed");
        }
        Report {
            analyzer: name,
            status,
            duration_ms: elapsed.as_secs_f64() * 1000.0,
            output,
        }
    }

    /// Runs `work` on the blocking pool under the gate (rule 2). `None` if
    /// the deadline passed first.
    async fn blocking<T: Send + 'static>(
        &self,
        deadline: Instant,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let gate = self.gate.clone();
        let task = async move {
            let permit = gate.acquire_owned().await.ok()?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                work()
            })
            .await
            .ok()
        };
        tokio::time::timeout(deadline.saturating_duration_since(Instant::now()), task)
            .await
            .ok()
            .flatten()
    }
}

/// The From domain when the message is authenticated for it: DMARC passed
/// for it, or SPF or DKIM passed for a domain with the same registrable
/// domain (relaxed alignment, RFC 7489 3.1). `None` without a single
/// author.
pub fn authenticated_domain(auth: &AuthResults, view: &MessageView) -> Option<String> {
    use rp_antispam::Outcome;
    let from = view.author()?.domain()?.to_ascii_lowercase();
    let same = |domain: &str| domain.trim_end_matches('.').eq_ignore_ascii_case(&from);
    if auth.dmarc.result == Outcome::Pass && same(&auth.dmarc.domain) {
        return Some(from);
    }
    let org = |domain: &str| {
        crate::url::registrable_domain(&domain.trim_end_matches('.').to_ascii_lowercase())
    };
    let from_org = org(&from)?;
    let aligned = |domain: &str| org(domain).is_some_and(|o| o == from_org);
    let spf = auth.spf.result == Outcome::Pass && aligned(&auth.spf.domain);
    let dkim = auth
        .dkim
        .iter()
        .any(|d| d.result == Outcome::Pass && aligned(&d.domain));
    (spf || dkim).then_some(from)
}

fn skipped(name: &'static str, why: &str) -> Report {
    Report {
        analyzer: name,
        status: Status::Skipped(why.to_owned()),
        duration_ms: 0.0,
        output: Output::default(),
    }
}

tokio::task_local! {
    /// The gate of the engine running the current analysis (rule 7).
    static CPU_GATE: Arc<Semaphore>;
    /// When the engine stops waiting for the current `Io` analyzer (rule 3).
    static ANALYZER_DEADLINE: Instant;
}

/// When the engine stops waiting for the `Io` analyzer that asks (rule 3):
/// its own limit or the whole analysis's, whichever comes first. `None`
/// outside an analysis. An analyzer that must end on its own terms (count a
/// failure, log) budgets from this rather than from the settings alone.
pub fn analyzer_deadline() -> Option<Instant> {
    ANALYZER_DEADLINE.try_with(|deadline| *deadline).ok()
}

/// Runs CPU-heavy `work` of an `Io` analyzer on the blocking pool, under
/// the engine's gate when called inside an analysis (rule 7); outside one
/// (a test, a training job) on the blocking pool alone. `None` if the work
/// panicked or the gate closed.
pub async fn cpu<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let permit = match CPU_GATE.try_with(Arc::clone) {
        Ok(gate) => Some(gate.acquire_owned().await.ok()?),
        Err(_) => None,
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .ok()
}

/// Polls a future that must be ready at once (a CPU analyzer's).
fn now_or_never<T>(future: BoxFuture<'_, Result<T, Failure>>) -> Result<T, Failure> {
    let waker = std::task::Waker::noop();
    let mut context = std::task::Context::from_waker(waker);
    let mut future = future;
    match future.as_mut().poll(&mut context) {
        std::task::Poll::Ready(result) => result,
        std::task::Poll::Pending => Err(Failure::Error(
            "a CPU analyzer tried to wait for something".into(),
        )),
    }
}

/// Runs the futures side by side and returns their outputs in order.
pub async fn join_all<F: Future>(futures: Vec<F>) -> Vec<F::Output> {
    let mut futures: Vec<Pin<Box<F>>> = futures.into_iter().map(Box::pin).collect();
    let mut outputs: Vec<Option<F::Output>> = futures.iter().map(|_| None).collect();
    std::future::poll_fn(|context| {
        let mut pending = false;
        for (future, output) in futures.iter_mut().zip(outputs.iter_mut()) {
            if output.is_none() {
                match future.as_mut().poll(context) {
                    std::task::Poll::Ready(value) => *output = Some(value),
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    outputs.into_iter().flatten().collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::settings::AnalyzerSettings;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// An analyzer that does what it is told, for engine tests.
    pub(crate) struct Fake {
        pub name: &'static str,
        pub kind: Kind,
        pub hits: Vec<Hit>,
        pub sleep: Duration,
        pub fail: bool,
        pub calls: AtomicUsize,
    }

    impl Fake {
        pub(crate) fn new(name: &'static str, kind: Kind, rule: &'static str) -> Self {
            Self {
                name,
                kind,
                hits: vec![Hit::new(rule, "fake")],
                sleep: Duration::ZERO,
                fail: false,
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl SpamAnalyzer for Fake {
        fn name(&self) -> &'static str {
            self.name
        }
        fn kind(&self) -> Kind {
            self.kind
        }
        fn analyze<'a>(&'a self, _: &'a Input) -> BoxFuture<'a, Result<Output, Failure>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                if self.kind == Kind::Cpu {
                    std::thread::sleep(self.sleep);
                } else {
                    tokio::time::sleep(self.sleep).await;
                }
                if self.fail {
                    return Err(Failure::Error("boom".into()));
                }
                Ok(Output {
                    hits: self.hits.clone(),
                    ..Output::default()
                })
            })
        }
    }

    pub(crate) fn request(raw: &str) -> Request {
        Request {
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
            local_domains: Arc::new(vec!["example.org".into()]),
            purpose: Purpose::Delivery,
        }
    }

    #[tokio::test]
    async fn tests_from_the_console_leave_the_metrics_alone() {
        let engine = engine(
            Settings::default(),
            vec![Arc::new(Fake::new("urls", Kind::Cpu, "URL_IP"))],
        );
        let mut test = request("Subject: x\r\n\r\nhi");
        test.purpose = Purpose::Test;
        let analysis = engine.analyze(test).await;
        assert_eq!(analysis.reports[0].status, Status::Ok);
        assert_eq!(engine.metrics().snapshot().analyzer("urls").runs, 0);
        engine.analyze(request("Subject: x\r\n\r\nhi")).await;
        assert_eq!(engine.metrics().snapshot().analyzer("urls").runs, 1);
    }

    fn engine(settings: Settings, analyzers: Vec<Arc<dyn SpamAnalyzer>>) -> Engine {
        Engine::new(settings, 1, analyzers, Arc::new(Metrics::default()))
    }

    #[tokio::test]
    async fn analyzers_report_in_catalog_order_and_failures_are_contained() {
        let mut failing = Fake::new("bayes", Kind::Io, "BAYES_SPAM");
        failing.fail = true;
        let engine = engine(
            Settings::default(),
            vec![
                Arc::new(failing),
                Arc::new(Fake::new("urls", Kind::Cpu, "URL_IP")),
                Arc::new(Fake::new("heuristics", Kind::Cpu, "HTML_ONLY")),
            ],
        );
        let analysis = engine.analyze(request("Subject: x\r\n\r\nhi")).await;
        let names: Vec<_> = analysis.reports.iter().map(|r| r.analyzer).collect();
        assert_eq!(names, ["heuristics", "urls", "bayes"]);
        assert_eq!(analysis.reports[0].status, Status::Ok);
        assert_eq!(analysis.reports[2].status, Status::Error("boom".into()));
        assert!(analysis.reports[2].output.hits.is_empty());
        assert_eq!(engine.metrics().snapshot().analyzer("bayes").errors, 1);
    }

    #[tokio::test]
    async fn slow_analyzers_time_out_without_holding_the_message() {
        let mut slow_io = Fake::new("bayes", Kind::Io, "BAYES_SPAM");
        slow_io.sleep = Duration::from_secs(60);
        let mut slow_cpu = Fake::new("heuristics", Kind::Cpu, "HTML_ONLY");
        slow_cpu.sleep = Duration::from_millis(300);
        let mut settings = Settings::default();
        settings.limits.analyzer_timeout_ms = 100;
        settings.limits.total_timeout_ms = 200;
        let engine = engine(settings, vec![Arc::new(slow_io), Arc::new(slow_cpu)]);
        let started = Instant::now();
        let analysis = engine.analyze(request("Subject: x\r\n\r\nhi")).await;
        assert!(
            started.elapsed() < Duration::from_millis(290),
            "{:?}",
            started.elapsed()
        );
        for report in &analysis.reports {
            assert_eq!(report.status, Status::Timeout, "{}", report.analyzer);
        }
    }

    #[tokio::test]
    async fn a_cpu_analyzer_past_its_own_limit_times_out_within_the_total() {
        let mut slow = Fake::new("heuristics", Kind::Cpu, "HTML_ONLY");
        slow.sleep = Duration::from_millis(150);
        let mut settings = Settings::default();
        settings.limits.analyzer_timeout_ms = 50;
        settings.limits.total_timeout_ms = 5_000;
        let engine = engine(settings, vec![Arc::new(slow)]);
        let analysis = engine.analyze(request("Subject: x\r\n\r\nhi")).await;
        assert_eq!(analysis.reports[0].status, Status::Timeout);
        assert!(analysis.reports[0].output.hits.is_empty());
    }

    #[test]
    fn only_aligned_authentication_vouches_for_the_from_domain() {
        use rp_antispam::{Dkim, Outcome};
        let view = MessageView::parse(
            b"From: a@mail.example.com\r\n\r\nx",
            &Settings::default().limits,
        );
        let mut auth = AuthResults::temp_error();
        auth.dkim.clear();
        assert_eq!(authenticated_domain(&auth, &view), None);
        // DMARC passing for another domain says nothing about this one.
        auth.dmarc.result = Outcome::Pass;
        auth.dmarc.domain = "other.example".into();
        assert_eq!(authenticated_domain(&auth, &view), None);
        auth.dmarc.domain = "mail.example.com".into();
        assert_eq!(
            authenticated_domain(&auth, &view).as_deref(),
            Some("mail.example.com")
        );
        auth.dmarc.result = Outcome::Fail;
        // SPF: only for the same registrable domain.
        auth.spf.result = Outcome::Pass;
        auth.spf.domain = "bounces.other.example".into();
        assert_eq!(authenticated_domain(&auth, &view), None);
        auth.spf.domain = "bounces.example.com".into();
        assert_eq!(
            authenticated_domain(&auth, &view).as_deref(),
            Some("mail.example.com")
        );
        auth.spf.result = Outcome::Fail;
        // DKIM likewise, and only a passing signature.
        auth.dkim.push(Dkim {
            result: Outcome::Fail,
            domain: "example.com".into(),
            selector: "s".into(),
        });
        assert_eq!(authenticated_domain(&auth, &view), None);
        auth.dkim.push(Dkim {
            result: Outcome::Pass,
            domain: "example.com".into(),
            selector: "s".into(),
        });
        assert_eq!(
            authenticated_domain(&auth, &view).as_deref(),
            Some("mail.example.com")
        );
    }

    #[tokio::test]
    async fn disabled_analyzers_are_not_called() {
        let fake = Arc::new(Fake::new("bayes", Kind::Io, "BAYES_SPAM"));
        let mut settings = Settings::default();
        settings.analyzers.insert(
            "bayes".into(),
            AnalyzerSettings {
                enabled: false,
                ..AnalyzerSettings::default()
            },
        );
        let engine = engine(settings, vec![fake.clone()]);
        let analysis = engine.analyze(request("Subject: x\r\n\r\nhi")).await;
        assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            analysis.reports[0].status,
            Status::Skipped("switched off".into())
        );
    }

    #[tokio::test]
    async fn the_gate_bounds_blocking_work_even_after_timeouts() {
        let mut slow = Fake::new("heuristics", Kind::Cpu, "HTML_ONLY");
        slow.sleep = Duration::from_millis(150);
        let mut settings = Settings::default();
        settings.limits.max_concurrent = 1;
        settings.limits.total_timeout_ms = 50;
        let engine = Arc::new(engine(settings, vec![Arc::new(slow)]));
        // The first message's blocking task holds the only permit after its
        // analysis gave up; the second cannot even parse until it ends.
        let first = engine.analyze(request("Subject: 1\r\n\r\nx")).await;
        assert_eq!(first.reports[0].status, Status::Timeout);
        assert_eq!(engine.gate.available_permits(), 0);
        let second = engine.analyze(request("Subject: 2\r\n\r\nx")).await;
        assert!(second.reports.iter().all(|r| r.status != Status::Ok));
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(engine.gate.available_permits(), 1);
    }

    #[tokio::test]
    async fn settings_never_go_back_to_an_older_revision() {
        let engine = engine(Settings::default(), vec![]);
        let newer = Settings {
            quarantine_days: 9,
            ..Settings::default()
        };
        assert!(engine.set_settings(newer, 3));
        assert!(!engine.set_settings(Settings::default(), 2));
        assert_eq!(
            (engine.settings().0.quarantine_days, engine.settings().1),
            (9, 3)
        );
        assert!(engine.set_settings(Settings::default(), 3));
    }

    #[tokio::test]
    async fn the_gate_follows_the_settings() {
        let engine = engine(Settings::default(), vec![]);
        let mut settings = Settings::default();
        settings.limits.max_concurrent = 12;
        engine.set_settings(settings.clone(), 2);
        assert_eq!(engine.gate.available_permits(), 12);
        settings.limits.max_concurrent = 3;
        engine.set_settings(settings, 3);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(engine.gate.available_permits(), 3);
        assert_eq!(engine.settings().1, 3);
    }
}
