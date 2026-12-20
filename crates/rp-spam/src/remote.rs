//! The `llm` analyzer of a node without models (docs/classify.md 1): it
//! asks one of the cluster's AI nodes, the nodes whose bootstrap config
//! holds the models (`[classify] models = true`), over their internal
//! endpoint, and adds no signal when none of them answers in time.
//!
//! The state and every decision live in [`Dispatcher`], which takes its
//! network ([`Transport`]) and its clock ([`Clock`]) as given, so its
//! ordering can be tested against a fake of both
//! (`remote/model_tests.rs`). [`http::HttpTransport`] is the real network;
//! [`serve`] is the AI node's side of the protocol.
//!
//! Rules the dispatcher keeps:
//!
//! 1. A node without models never loads or runs one: its `llm` analyzer
//!    asks the AI nodes of its bootstrap config, or reports itself
//!    skipped when it has none (counted and warned as in rule 9).
//! 2. An analysis never waits past its budget: what the engine gives the
//!    analyzer ([`crate::engine::analyzer_deadline`], its own limit or the
//!    whole analysis's, whichever ends first) less a margin, so the engine
//!    never has to cut it, and never more than [`settled_budget`]. The
//!    clock is read again after every await, and every attempt gets an
//!    equal share of what remains for the attempts that may still follow
//!    (nodes whose breaker would grant a request now), in whole
//!    milliseconds. Waiting
//!    for the engine's CPU gate to prepare the text spends the same
//!    budget.
//! 3. When no AI node answers with a score in time, the signal is absent:
//!    the analyzer reports itself skipped and adds no hit, and the rest of
//!    the content filter goes on. Mail is never held up or refused for it.
//! 4. Each AI node has its own circuit breaker (`breaker.rs`). A node
//!    whose breaker refuses is not called. An analysis asks at most
//!    [`MAX_ATTEMPTS`] nodes, each at most once, so with every AI node down
//!    a message costs at most that many requests until the breakers open,
//!    and none while they are open but each breaker's probe.
//! 5. Load is spread: each analysis starts at the next node in turn and
//!    goes on to the following ones, passing over those whose breaker
//!    refuses.
//! 6. What counts for a breaker: an authenticated answer (a score, or
//!    "skipped" from a node that is busy or has no model loaded) proves
//!    the node is up and is a success. No connection, no answer within the
//!    attempt's share, an HTTP error, an answer too large, unreadable or
//!    whose MAC does not verify, is a failure. An attempt abandoned because
//!    the analysis itself was dropped (the engine's deadline, a closed
//!    session) is a cancellation and does not count (breaker rule 8). So
//!    is an attempt that ran out of time when the analysis had less than
//!    half the longest budget the settings give: this node's own load
//!    (waiting for the engine's gate) shortened it, not the AI node.
//! 7. A score is taken only from the answer to this attempt's own request
//!    (the answer's MAC covers the request's), and only while the attempt
//!    is still waiting for it: an answer arriving after its share is never
//!    read, because the request was dropped with it.
//! 8. A test from the console (`Purpose::Test`) asks without the breakers:
//!    it neither waits for them nor changes them, and is not counted.
//! 9. A delivery analysis left without the signal is counted and logged as
//!    a warning at most once per [`WARN_EVERY`], with the count of
//!    analyses since the last warning, so an outage does not flood the
//!    log.
//! 10. A breaker's probe may take as long as any attempt can
//!     ([`settled_budget`] of the settings, not one message's remaining
//!     budget), so a probe that answers within its share is never settled
//!     as failed first.
//!
//! The protocol ([`serve`]): requests are authenticated with a key
//! derived from the installation secret for this purpose alone
//! ([`KEY_PURPOSE`]), an HMAC-SHA-256 over the time, the path and the body;
//! answers carry an HMAC over the request's MAC and the answer, so neither
//! side reads what a third party wrote. The text is the subject and body
//! text the model would read locally, bounded by `phishingMaxTokens`, and
//! goes only to the AI nodes of the configuration.

pub mod http;
#[cfg(test)]
mod model_tests;
pub mod serve;
#[cfg(test)]
mod tests;

use crate::breaker::{self, Breaker, Clock, State};
use crate::catalog;
use crate::classify::{PhishingScore, message_text, phishing_hits};
use crate::engine::{BoxFuture, Failure, Input, Kind, Output, Purpose, SpamAnalyzer};
use crate::metrics::Metrics;
use crate::settings::Settings;
use serde::{Deserialize, Serialize};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Nodes one analysis asks at most (rule 4).
pub const MAX_ATTEMPTS: usize = 2;
/// The fewest milliseconds an attempt is worth starting with.
pub const MIN_ATTEMPT: Duration = Duration::from_millis(1);
/// At most one warning per this long (rule 9).
pub const WARN_EVERY: Duration = Duration::from_secs(60);
/// Consecutive failures that open an AI node's breaker.
pub const BREAKER_FAILURES: u32 = 3;
/// How long an open breaker refuses before its probe.
pub const BREAKER_OPEN: Duration = Duration::from_secs(30);
/// The purpose of the key requests are signed with
/// ([`crate::tokenize::derive_key`]).
pub const KEY_PURPOSE: &str = "ai-node requests";
/// The AI node's endpoint.
pub const PATH: &str = "/v1/phishing";
/// The largest request body an AI node reads: 384 tokens of text are a
/// few kilobytes.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// The largest answer a client reads.
pub const MAX_ANSWER_BYTES: usize = 4 * 1024;
/// How far a request's time may be from the AI node's clock.
pub const MAX_SKEW_SECS: i64 = 60;
/// The most tokens a request may ask for: what the model was trained with.
pub const MAX_TOKENS: usize = 384;

/// What a node without models sends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Question {
    /// Prepared as for the local model ([`message_text`]).
    pub text: String,
    pub max_tokens: usize,
}

/// What an AI node answers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum Answer {
    Score(PhishingScore),
    /// The node is up but did not run the model: busy (`maxConcurrent`)
    /// or no model loaded.
    Skipped(String),
}

impl Answer {
    /// Probabilities are numbers between 0 and 1.
    pub fn valid(&self) -> bool {
        match self {
            Answer::Score(s) => [s.fraud, s.spam, s.legitimate]
                .iter()
                .all(|p| p.is_finite() && (0.0..=1.0).contains(p)),
            Answer::Skipped(why) => why.len() <= 200,
        }
    }
}

/// Why one attempt gave no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallError {
    /// No connection: refused, unreachable, or the TLS handshake failed
    /// (a certificate for another name, an unknown authority). The text
    /// says which, without the message.
    Connect(String),
    Timeout,
    /// Any HTTP status but 200. 401: the MAC or the time was refused.
    Status(u16),
    TooLarge,
    Malformed,
    /// The answer's MAC did not verify.
    Unverified,
    /// Anything else on the way (a reset connection), with the cause.
    Request(String),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Connect(why) if why.is_empty() => f.write_str("cannot connect"),
            CallError::Connect(why) => write!(f, "cannot connect: {why}"),
            CallError::Timeout => f.write_str("no answer in time"),
            CallError::Status(401) => f.write_str(
                "the request's signature was refused (do the nodes share the database, \
                 and are their clocks right?)",
            ),
            CallError::Status(status) => write!(f, "HTTP {status}"),
            CallError::TooLarge => f.write_str("the answer is too large"),
            CallError::Malformed => f.write_str("the answer cannot be read"),
            CallError::Unverified => f.write_str("the answer's signature does not verify"),
            CallError::Request(why) if why.is_empty() => f.write_str("the request failed"),
            CallError::Request(why) => write!(f, "the request failed: {why}"),
        }
    }
}

/// The network as the dispatcher sees it: one request to node `node`.
/// The dispatcher enforces `limit` itself; the transport may use it too.
pub trait Transport: Send + Sync + 'static {
    fn call<'a>(
        &'a self,
        node: usize,
        question: &'a Question,
        limit: Duration,
    ) -> BoxFuture<'a, Result<Answer, CallError>>;
}

/// The time one remote analysis may take (rule 2): the engine's limit for
/// an analyzer less a tenth of it, at most 200 ms, as Rspamd's.
pub fn request_timeout(settings: &Settings) -> Duration {
    with_margin(Duration::from_millis(settings.limits.analyzer_timeout_ms))
}

/// The budget of an analysis that nothing on this node holds up:
/// [`request_timeout`], within the whole analysis's limit less its margin.
pub fn settled_budget(settings: &Settings) -> Duration {
    request_timeout(settings).min(with_margin(Duration::from_millis(
        settings.limits.total_timeout_ms,
    )))
}

/// `given` less a tenth of it, at most 200 ms, at least 1 ms.
fn with_margin(given: Duration) -> Duration {
    let margin = (given / 10).min(Duration::from_millis(200));
    given.saturating_sub(margin).max(Duration::from_millis(1))
}

/// One AI node.
struct Node {
    /// The URL as configured, for status, logs and metrics.
    name: String,
    breaker: Arc<Breaker>,
    target: u64,
}

/// What the status shows of one AI node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeState {
    pub url: String,
    /// `closed` (reachable), `halfOpen` (its probe is due or out) or
    /// `open` (failing: not asked).
    pub breaker: String,
}

#[derive(Default)]
struct Warnings {
    last: Option<Duration>,
    since: u64,
}

type Warn = dyn Fn(String) + Send + Sync;

/// The choice among the AI nodes and its breakers (module rules 1-9).
pub struct Dispatcher {
    nodes: Vec<Node>,
    next: AtomicUsize,
    transport: Arc<dyn Transport>,
    clock: Arc<dyn Clock>,
    warnings: Mutex<Warnings>,
    warn: Box<Warn>,
    metrics: Option<Arc<Metrics>>,
}

fn breaker_config(longest: Duration, target: u64) -> breaker::Config {
    breaker::Config {
        failures: BREAKER_FAILURES,
        open: BREAKER_OPEN,
        // Rule 10: at least as long as any attempt may take (breaker
        // rule 4).
        probe_limit: longest,
        target,
    }
}

fn target(name: &str) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    name.hash(&mut hasher);
    hasher.finish()
}

fn state_name(state: State) -> &'static str {
    match state {
        State::Closed => "closed",
        State::HalfOpen => "halfOpen",
        State::Open => "open",
    }
}

impl Dispatcher {
    /// `names` identify the nodes in the order `transport` numbers them.
    pub fn new(
        names: Vec<String>,
        transport: Arc<dyn Transport>,
        clock: Arc<dyn Clock>,
        metrics: Option<Arc<Metrics>>,
    ) -> Self {
        let longest = request_timeout(&Settings::default());
        let nodes = names
            .into_iter()
            .map(|name| {
                let target = target(&name);
                Node {
                    breaker: Breaker::with_clock(
                        breaker_config(longest, target),
                        clock.clone(),
                        None,
                    ),
                    name,
                    target,
                }
            })
            .collect();
        Self {
            nodes,
            next: AtomicUsize::new(0),
            transport,
            clock,
            warnings: Mutex::new(Warnings::default()),
            warn: Box::new(|text| tracing::warn!("{text}")),
            metrics,
        }
    }

    /// Sends the warnings of rule 9 to `warn` instead of the log.
    pub fn with_warn(mut self, warn: impl Fn(String) + Send + Sync + 'static) -> Self {
        self.warn = Box::new(warn);
        self
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Each AI node and its breaker.
    pub fn status(&self) -> Vec<NodeState> {
        self.nodes
            .iter()
            .map(|node| NodeState {
                url: node.name.clone(),
                breaker: state_name(node.breaker.state()).to_owned(),
            })
            .collect()
    }

    /// Shows each breaker's state to the metrics.
    pub fn publish(&self) {
        if let Some(metrics) = &self.metrics {
            for node in &self.nodes {
                metrics.ai_node_breaker(&node.name, node.breaker.state().gauge());
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn breaker(&self, node: usize) -> &Arc<Breaker> {
        &self.nodes[node].breaker
    }

    /// Asks the AI nodes about `question` within `budget` (rules 2-8).
    /// `longest` is the longest budget the settings of `revision` give an
    /// analysis ([`request_timeout`], rule 10). The error is why there is
    /// no score.
    pub async fn score(
        &self,
        question: &Question,
        budget: Duration,
        longest: Duration,
        purpose: Purpose,
        revision: i64,
    ) -> Result<PhishingScore, String> {
        let counted = purpose == Purpose::Delivery;
        let budget = budget.min(longest);
        let result = self.ask(question, budget, longest, counted, revision).await;
        if counted && let Err(why) = &result {
            self.unavailable(why);
        }
        result
    }

    async fn ask(
        &self,
        question: &Question,
        budget: Duration,
        longest: Duration,
        counted: bool,
        revision: i64,
    ) -> Result<PhishingScore, String> {
        let count = self.nodes.len();
        if count == 0 {
            return Err("no AI node is configured".into());
        }
        let deadline = self.clock.now() + budget;
        // Rule 6: less than half of what the settings give.
        let short = budget < longest / 2;
        // Rule 5: every analysis starts at the next node.
        let first = self.next.fetch_add(1, Ordering::Relaxed) % count;
        let mut attempts = 0;
        let mut reasons: Vec<String> = Vec::new();
        for step in 0..count {
            if attempts == MAX_ATTEMPTS {
                break;
            }
            let index = (first + step) % count;
            let node = &self.nodes[index];
            // Rule 2: what is left, read after the last await.
            let remaining = deadline.saturating_sub(self.clock.now());
            // The nodes that may still be asked: this one and the later
            // ones whose breaker would grant a request now (not open, and
            // no probe of theirs out).
            let refuses = |i: usize| {
                let node = &self.nodes[i];
                counted && !node.breaker.would_grant(node.target)
            };
            let candidates = (step..count)
                .filter(|s| *s == step || !refuses((first + s) % count))
                .count();
            let share = (MAX_ATTEMPTS - attempts).min(candidates).max(1) as u32;
            let limit = Duration::from_millis((remaining / share).as_millis() as u64);
            if limit < MIN_ATTEMPT {
                reasons.push("no time left".into());
                break;
            }
            // Rules 4 and 8: a refusing breaker means no request.
            let permit = if counted {
                node.breaker
                    .configure(revision, breaker_config(longest, node.target));
                match node.breaker.ask(node.target) {
                    Some(permit) => Some(permit),
                    None => {
                        reasons.push(format!("{}: circuit open", node.name));
                        continue;
                    }
                }
            } else {
                None
            };
            attempts += 1;
            let call = self.transport.call(index, question, limit);
            let result = match tokio::time::timeout(limit, call).await {
                Ok(result) => result,
                // Rule 7: the request is dropped with its share.
                Err(_) => Err(CallError::Timeout),
            };
            // Rule 6: an answer proves the node is up; dropping the permit
            // (this future dropped) is a cancellation, and so is a timeout
            // of an analysis our own load left short.
            let permit = match (&result, permit) {
                (Err(CallError::Timeout), Some(permit)) if short => {
                    drop(permit);
                    None
                }
                (_, permit) => permit,
            };
            let outcome = match &result {
                Ok(Answer::Score(_)) => "ok",
                Ok(Answer::Skipped(_)) => "skipped",
                Err(_) => "failed",
            };
            if counted && let Some(metrics) = &self.metrics {
                metrics.ai_node_request(&node.name, outcome);
            }
            match result {
                Ok(answer) => {
                    if let Some(permit) = permit {
                        permit.succeeded();
                    }
                    match answer {
                        Answer::Score(score) => return Ok(score),
                        Answer::Skipped(why) => {
                            reasons.push(format!("{}: skipped ({why})", node.name))
                        }
                    }
                }
                Err(error) => {
                    if let Some(permit) = permit {
                        permit.failed();
                    }
                    reasons.push(format!("{}: {error}", node.name));
                }
            }
        }
        if reasons.is_empty() {
            reasons.push("no AI node asked".into());
        }
        Err(format!("no AI node answered: {}", reasons.join("; ")))
    }

    /// Rule 9: a delivery analysis without the signal.
    pub(crate) fn unavailable(&self, why: &str) {
        if let Some(metrics) = &self.metrics {
            metrics.ai_node_unavailable();
        }
        let now = self.clock.now();
        let mut warnings = match self.warnings.lock() {
            Ok(w) => w,
            Err(poisoned) => poisoned.into_inner(),
        };
        warnings.since += 1;
        if warnings.last.is_none_or(|last| now >= last + WARN_EVERY) {
            let since = std::mem::take(&mut warnings.since);
            warnings.last = Some(now);
            drop(warnings);
            (self.warn)(format!(
                "the phishing model was skipped for {since} message(s) since the last warning; \
                 mail goes on without it: {why}"
            ));
        }
    }
}

/// The `llm` analyzer of a node without models (module rules 1-3).
pub struct RemoteLlmAnalyzer {
    dispatcher: Arc<Dispatcher>,
}

impl RemoteLlmAnalyzer {
    pub fn new(dispatcher: Arc<Dispatcher>) -> Self {
        Self { dispatcher }
    }

    pub fn dispatcher(&self) -> &Arc<Dispatcher> {
        &self.dispatcher
    }
}

impl SpamAnalyzer for RemoteLlmAnalyzer {
    fn name(&self) -> &'static str {
        catalog::LLM
    }

    fn kind(&self) -> Kind {
        Kind::Io
    }

    fn analyze<'a>(&'a self, input: &'a Input) -> BoxFuture<'a, Result<Output, Failure>> {
        Box::pin(async move {
            let settings = &input.settings;
            let c = &settings.classify;
            // Rule 2: end before the engine stops waiting.
            let longest = settled_budget(settings);
            let end = match crate::engine::analyzer_deadline() {
                Some(deadline) => {
                    let given = deadline.saturating_duration_since(Instant::now());
                    Instant::now() + with_margin(given).min(longest)
                }
                None => Instant::now() + longest,
            };
            if self.dispatcher.is_empty() {
                let why = "this node has models = false and no ai_nodes \
                           ([classify] in rustpost.toml)";
                if input.purpose == Purpose::Delivery {
                    self.dispatcher.unavailable(why);
                }
                return Err(Failure::Skipped(why.into()));
            }
            let view = input.view.clone();
            let max_tokens = c.phishing_max_tokens;
            // Preparing the text reads the body: CPU work under the
            // engine's gate (engine rule 7), and waiting for the gate
            // spends the same budget (rule 2).
            let prepare = crate::engine::cpu(move || {
                message_text(&view.subject, view.body_text(), max_tokens)
            });
            let wait = end.saturating_duration_since(Instant::now());
            let prepared = tokio::time::timeout(wait, prepare).await;
            let text = match prepared {
                Ok(Some(text)) => text,
                // Rule 9: a delivery left without the signal is counted and
                // warned, whatever the reason. Neither is an AI node's
                // failure: no breaker hears of it.
                Ok(None) | Err(_) => {
                    let why = match prepared {
                        Ok(None) => "preparing the text failed",
                        _ => "this node was too busy to prepare the text in time",
                    };
                    if input.purpose == Purpose::Delivery {
                        self.dispatcher.unavailable(why);
                    }
                    return Err(Failure::Skipped(why.into()));
                }
            };
            if text.is_empty() {
                return Ok(Output::default());
            }
            let question = Question { text, max_tokens };
            let budget = end.saturating_duration_since(Instant::now());
            match self
                .dispatcher
                .score(&question, budget, longest, input.purpose, input.revision)
                .await
            {
                Ok(score) => Ok(Output {
                    hits: phishing_hits(&score, c.phishing_threshold),
                    scoped: Vec::new(),
                    facts: serde_json::to_value(score).ok(),
                }),
                Err(why) => Err(Failure::Skipped(why)),
            }
        })
    }
}

/// Compares two MACs in time that depends only on their lengths.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The key requests and answers are signed with, from the installation
/// secret.
pub fn key(secret: &[u8]) -> [u8; 32] {
    crate::tokenize::derive_key(secret, KEY_PURPOSE)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// The MAC of a request sent at `time` (Unix seconds) to `path`.
pub fn request_mac(key: &[u8; 32], time: i64, path: &str, body: &[u8]) -> [u8; 32] {
    let time = time.to_string();
    crate::reputation::token::hmac(
        key,
        &[
            b"rustpost ai request v1\0",
            time.as_bytes(),
            b"\0",
            path.as_bytes(),
            b"\0",
            &sha256(body),
        ],
    )
}

/// The MAC of the answer to the request whose MAC is `request`.
pub fn answer_mac(key: &[u8; 32], request: &[u8; 32], body: &[u8]) -> [u8; 32] {
    crate::reputation::token::hmac(key, &[b"rustpost ai answer v1\0", request, &sha256(body)])
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 32 bytes from 64 hex digits.
pub fn unhex(text: &str) -> Option<[u8; 32]> {
    let text = text.as_bytes();
    if text.len() != 64 {
        return None;
    }
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = [0u8; 32];
    for (i, pair) in text.chunks(2).enumerate() {
        out[i] = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}
