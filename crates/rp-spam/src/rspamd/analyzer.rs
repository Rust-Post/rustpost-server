//! The Rspamd analyzer (docs/spam-engine.md 7).
//!
//! 1. It runs only when the mode uses Rspamd; the engine does not even
//!    call it in `native` mode (`Settings::analyzer_enabled`).
//! 2. A delivery asks the circuit breaker first; when the breaker refuses,
//!    the analyzer reports `Skipped("circuit open")` without contacting
//!    Rspamd, and `score::plan` applies the failure policy.
//! 3. Only an outage counts as a failure for the breaker: no connection,
//!    no answer in time, a broken connection, HTTP 5xx. Anything else
//!    Rspamd sent (a 4xx, an answer too large or unreadable) proves it is
//!    up, so one odd message cannot open the breaker for all mail.
//! 4. The request's own time limit is shorter than the engine's limit for
//!    an analyzer (`limits.analyzerTimeoutMs`), so a slow Rspamd ends in
//!    the client's timeout, which counts. When the engine drops the
//!    request earlier (its total deadline after waiting for parsing, or a
//!    closed session), that is our cancellation and does not count.
//! 5. A test from the console (`Purpose::Test`) asks Rspamd without the
//!    breaker: it neither waits for it nor changes it.
//! 6. In `hybrid` mode each symbol with a score, except those matching
//!    `rspamd.suppress` (`*` matches any run of characters), is one hit
//!    `RSPAMD:<SYMBOL>` whose factor is the symbol's score
//!    (`Settings::rule` weighs it with `rspamd.weight`). When a pre-result
//!    decided (GTUBE, a settings rule), the symbols do not add up to the
//!    score, so Rspamd's total is used as in the other modes.
//! 7. In the other modes one hit `RSPAMD_SCORE` carries Rspamd's total
//!    times `rspamd.weight`.
//! 8. The trace gets the score, required score, action and each symbol's
//!    score; never Rspamd's options, which may quote the message.

use super::{Client, Error, Reply};
use crate::breaker::{self, Breaker};
use crate::catalog;
use crate::engine::{BoxFuture, Failure, Hit, Input, Kind, Output, Purpose, SpamAnalyzer};
use crate::metrics::Metrics;
use crate::settings::{Mode, Settings};
use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

pub struct RspamdAnalyzer {
    client: Arc<Client>,
    breaker: Arc<Breaker>,
}

impl RspamdAnalyzer {
    /// The breaker shows its state in `metrics`
    /// (`rustpost_spam_rspamd_breaker_state`).
    pub fn new(client: Arc<Client>, metrics: Arc<Metrics>) -> Self {
        Self::with_breaker(
            client,
            Breaker::new(breaker::Config::default(), Some(metrics)),
        )
    }

    pub fn with_breaker(client: Arc<Client>, breaker: Arc<Breaker>) -> Self {
        Self { client, breaker }
    }

    pub fn breaker(&self) -> &Arc<Breaker> {
        &self.breaker
    }

    pub fn client(&self) -> &Arc<Client> {
        &self.client
    }

    /// Shows the breaker's state to the metrics again; closed when the
    /// mode does not use Rspamd. Call it before the metrics are read and
    /// when the settings change.
    pub fn publish(&self, settings: &Settings) {
        self.breaker.publish(settings.mode.uses_rspamd());
    }
}

/// The time limit of one check (rule 4): `rspamd.timeoutMs`, but always
/// shorter than the engine's limit for an analyzer, by a tenth of it (at
/// most 200 ms).
pub fn request_timeout(settings: &Settings) -> Duration {
    let engine = settings.limits.analyzer_timeout_ms;
    let margin = (engine / 10).min(200);
    Duration::from_millis(settings.rspamd.timeout_ms.min(engine - margin).max(1))
}

impl Error {
    /// Whether this says Rspamd is unavailable (rule 3).
    pub fn is_outage(&self) -> bool {
        match self {
            Error::Timeout { .. } | Error::Connect { .. } | Error::Request { .. } => true,
            Error::Status { status, .. } => *status >= 500,
            Error::Url(_) | Error::TooLarge { .. } | Error::Malformed { .. } => false,
        }
    }
}

impl SpamAnalyzer for RspamdAnalyzer {
    fn name(&self) -> &'static str {
        catalog::RSPAMD
    }

    fn kind(&self) -> Kind {
        Kind::Io
    }

    fn analyze<'a>(&'a self, input: &'a Input) -> BoxFuture<'a, Result<Output, Failure>> {
        Box::pin(async move {
            let settings = &input.settings;
            if !settings.mode.uses_rspamd() {
                return Err(Failure::Skipped("native mode".into()));
            }
            let permit = match input.purpose {
                Purpose::Delivery => {
                    let config = breaker::Config::from_settings(settings);
                    let target = config.target;
                    self.breaker.configure(input.revision, config);
                    match self.breaker.ask(target) {
                        Some(permit) => Some(permit),
                        None => return Err(Failure::Skipped("circuit open".into())),
                    }
                }
                Purpose::Test => None,
            };
            let result = self
                .client
                .check(
                    &settings.rspamd,
                    request_timeout(settings),
                    input.raw.clone(),
                    &input.envelope,
                )
                .await;
            match result {
                Ok(reply) => {
                    if let Some(permit) = permit {
                        permit.succeeded();
                    }
                    Ok(output(settings, &reply))
                }
                Err(error) => {
                    if let Some(permit) = permit {
                        if error.is_outage() {
                            permit.failed();
                        } else {
                            permit.succeeded();
                        }
                    }
                    Err(match error {
                        Error::Timeout { .. } => Failure::Timeout,
                        error => Failure::Error(error.to_string()),
                    })
                }
            }
        })
    }
}

/// Whether `symbol` matches one of `patterns`, where `*` matches any run
/// of characters (`R_SPF_*`, `*_FAIL`, `R_*_ALLOW`), as the settings
/// validation accepts it anywhere.
pub fn suppressed(patterns: &[String], symbol: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| glob(pattern.as_bytes(), symbol.as_bytes()))
}

/// Wildcard match with `*` only; linear backtracking on the last star.
fn glob(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            star = Some((p, t));
            p += 1;
        } else if p < pattern.len() && pattern[p] == text[t] {
            p += 1;
            t += 1;
        } else if let Some((at, from)) = star {
            p = at + 1;
            t = from + 1;
            star = Some((at, from + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}

/// The hits and facts of one answer (rules 6 to 8).
pub fn output(settings: &Settings, reply: &Reply) -> Output {
    let symbols: serde_json::Map<String, serde_json::Value> = reply
        .symbols
        .iter()
        .map(|s| (s.name.clone(), serde_json::json!(s.score)))
        .collect();
    let mut facts = serde_json::json!({
        "score": reply.score,
        "requiredScore": reply.required_score,
        "action": reply.action,
        "symbols": symbols,
        "latencyMs": reply.latency.as_secs_f64() * 1000.0,
    });
    if reply.skipped {
        facts["skipped"] = serde_json::json!(true);
    }
    if let Some(module) = &reply.passthrough {
        facts["passthrough"] = serde_json::json!(module);
    }
    let mut output = Output {
        facts: Some(facts),
        ..Output::default()
    };
    if settings.mode == Mode::Hybrid && reply.passthrough.is_none() {
        for symbol in &reply.symbols {
            if symbol.score == 0.0 || suppressed(&settings.rspamd.suppress, &symbol.name) {
                continue;
            }
            let explanation = symbol
                .description
                .clone()
                .filter(|d| !d.is_empty())
                .unwrap_or_else(|| symbol.name.clone());
            output.hits.push(Hit {
                rule: Cow::Owned(format!("RSPAMD:{}", symbol.name)),
                factor: symbol.score,
                explanation,
                evidence: Vec::new(),
            });
        }
    } else {
        let mut explanation = format!("Rspamd scored {:.2} ({})", reply.score, reply.action);
        if let Some(module) = &reply.passthrough {
            explanation.push_str(&format!(", decided by {module}"));
        }
        output.hits.push(
            Hit::new("RSPAMD_SCORE", explanation).factor(reply.score * settings.rspamd.weight),
        );
    }
    output
}
