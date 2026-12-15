//! The Rspamd analyzer (docs/spam-engine.md 7).
//!
//! 1. It runs only when the mode uses Rspamd; the engine does not even
//!    call it in `native` mode (`Settings::analyzer_enabled`).
//! 2. A delivery asks the circuit breaker first; when the breaker refuses,
//!    the analyzer reports `Skipped("circuit open")` without contacting
//!    Rspamd, and `score::plan` applies the failure policy. Every answer,
//!    failure and time limit is reported to the breaker on the permit.
//! 3. A test from the console (`Purpose::Test`) asks Rspamd without the
//!    breaker: it neither waits for it nor changes it.
//! 4. In `hybrid` mode each symbol with a score, except those matching
//!    `rspamd.suppress`, is one hit `RSPAMD:<SYMBOL>` whose factor is the
//!    symbol's score (`Settings::rule` weighs it with `rspamd.weight`).
//!    When a pre-result decided (GTUBE, a settings rule), the symbols do
//!    not add up to the score, so Rspamd's total is used as in the other
//!    modes.
//! 5. In the other modes one hit `RSPAMD_SCORE` carries Rspamd's total
//!    times `rspamd.weight`.
//! 6. The trace gets the score, required score, action and each symbol's
//!    score; never Rspamd's options, which may quote the message.

use super::{Client, Error, Reply};
use crate::breaker::{self, Breaker};
use crate::catalog;
use crate::engine::{BoxFuture, Failure, Hit, Input, Kind, Output, Purpose, SpamAnalyzer};
use crate::metrics::Metrics;
use crate::settings::{Mode, Settings};
use std::borrow::Cow;
use std::sync::Arc;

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
                    self.breaker.configure(
                        input.revision,
                        breaker::Config::from_settings(&settings.rspamd),
                    );
                    match self.breaker.ask() {
                        Some(permit) => Some(permit),
                        None => return Err(Failure::Skipped("circuit open".into())),
                    }
                }
                Purpose::Test => None,
            };
            let result = self
                .client
                .check(&settings.rspamd, input.raw.clone(), &input.envelope)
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
                        permit.failed();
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

/// Whether `symbol` matches one of `patterns` (a trailing `*` matches a
/// prefix).
pub fn suppressed(patterns: &[String], symbol: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| match pattern.strip_suffix('*') {
            Some(prefix) => symbol.starts_with(prefix),
            None => symbol == pattern,
        })
}

/// The hits and facts of one answer (rules 4 to 6).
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
