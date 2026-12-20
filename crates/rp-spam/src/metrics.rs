//! Counters and latency histograms of one node (docs/spam-engine.md 11),
//! in Prometheus text format and as JSON for the console.
//!
//! Everything is a counter or a fixed-bucket histogram behind one mutex,
//! touched a few times per message: cheap enough, and easy to read
//! consistently.

use crate::engine::Status;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::Duration;

/// Histogram bucket upper bounds, in seconds.
pub const BUCKETS: [f64; 14] = [
    0.000_5, 0.001, 0.002_5, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Histogram {
    /// Count per bucket of [`BUCKETS`], plus one for larger values.
    pub counts: Vec<u64>,
    pub sum: f64,
    pub count: u64,
}

impl Histogram {
    fn observe(&mut self, seconds: f64) {
        if self.counts.is_empty() {
            self.counts = vec![0; BUCKETS.len() + 1];
        }
        let at = BUCKETS
            .iter()
            .position(|b| seconds <= *b)
            .unwrap_or(BUCKETS.len());
        self.counts[at] += 1;
        self.sum += seconds;
        self.count += 1;
    }

    /// The `q` quantile (0..1), interpolated inside its bucket; `None`
    /// without observations.
    pub fn quantile(&self, q: f64) -> Option<f64> {
        if self.count == 0 {
            return None;
        }
        let rank = q.clamp(0.0, 1.0) * self.count as f64;
        let mut seen = 0.0;
        for (at, count) in self.counts.iter().enumerate() {
            let count = *count as f64;
            if count > 0.0 && seen + count >= rank {
                let low = if at == 0 { 0.0 } else { BUCKETS[at - 1] };
                let high = BUCKETS
                    .get(at)
                    .copied()
                    .unwrap_or(BUCKETS[BUCKETS.len() - 1] * 2.0);
                let within = ((rank - seen) / count).clamp(0.0, 1.0);
                return Some(low + (high - low) * within);
            }
            seen += count;
        }
        Some(BUCKETS[BUCKETS.len() - 1])
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct AnalyzerStats {
    pub runs: u64,
    pub errors: u64,
    pub timeouts: u64,
    pub skipped: u64,
    pub latency: Histogram,
}

/// A copy of every number.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    /// By disposition: inbox, junk, quarantine, reject, tempfail.
    pub messages: BTreeMap<String, u64>,
    pub analyzers: BTreeMap<String, AnalyzerStats>,
    pub analysis: Histogram,
    pub parse_timeouts: u64,
    /// `fp` (ham out of Junk), `fn` (spam out of elsewhere), by label.
    pub feedback: BTreeMap<String, u64>,
    /// Trainings by classifier (`bayes`, `ml`, `rspamd`).
    pub training: BTreeMap<String, u64>,
    /// Learners told again after a failure, and given up, by learner
    /// (docs/spam-engine.md 8, queue rule 6).
    pub learner_retold: BTreeMap<String, u64>,
    pub learner_given_up: BTreeMap<String, u64>,
    pub disagreements: u64,
    /// 0 closed, 1 half-open, 2 open.
    pub breaker_state: u8,
    /// Gauges set by their owners: entries, hits, misses per cache.
    pub caches: BTreeMap<String, CacheStats>,
    pub model_version: i64,
    /// Requests to each AI node by a node without models, and its
    /// breaker (docs/classify.md 1).
    pub ai_nodes: BTreeMap<String, AiNodeStats>,
    /// Delivery analyses left without the phishing model because no AI
    /// node answered.
    pub ai_unavailable: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct AiNodeStats {
    /// Answered with a score.
    pub ok: u64,
    /// Answered that it did not run the model (busy, no model loaded).
    pub skipped: u64,
    /// No answer: no connection, too late, an error.
    pub failed: u64,
    /// 0 closed, 1 half-open, 2 open.
    pub breaker: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct CacheStats {
    pub entries: u64,
    pub hits: u64,
    pub misses: u64,
}

impl Snapshot {
    pub fn analyzer(&self, name: &str) -> AnalyzerStats {
        self.analyzers.get(name).cloned().unwrap_or_default()
    }
}

#[derive(Default)]
pub struct Metrics(Mutex<Snapshot>);

impl Metrics {
    fn with(&self, change: impl FnOnce(&mut Snapshot)) {
        if let Ok(mut snapshot) = self.0.lock() {
            change(&mut snapshot);
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        self.0.lock().map(|s| s.clone()).unwrap_or_default()
    }

    pub fn analyzer(&self, name: &str, status: &Status, elapsed: Duration) {
        self.with(|s| {
            let stats = s.analyzers.entry(name.to_owned()).or_default();
            match status {
                Status::Ok => {
                    stats.runs += 1;
                    stats.latency.observe(elapsed.as_secs_f64());
                }
                Status::Timeout => {
                    stats.runs += 1;
                    stats.timeouts += 1;
                    stats.latency.observe(elapsed.as_secs_f64());
                }
                Status::Error(_) => {
                    stats.runs += 1;
                    stats.errors += 1;
                }
                Status::Skipped(_) => stats.skipped += 1,
            }
        });
    }

    pub fn parse_timeout(&self) {
        self.with(|s| s.parse_timeouts += 1);
    }

    /// One message decided: its dispositions (one per recipient group) and
    /// how long the analysis took.
    pub fn message(&self, disposition: &str, elapsed: Duration) {
        self.with(|s| {
            *s.messages.entry(disposition.to_owned()).or_default() += 1;
            s.analysis.observe(elapsed.as_secs_f64());
        });
    }

    pub fn feedback(&self, kind: &str) {
        self.with(|s| *s.feedback.entry(kind.to_owned()).or_default() += 1);
    }

    /// A learner took an event it had failed before.
    pub fn learner_retold(&self, learner: &str) {
        self.with(|s| *s.learner_retold.entry(learner.to_owned()).or_default() += 1);
    }

    /// A learner failed an event too often and was given up for it.
    pub fn learner_given_up(&self, learner: &str) {
        self.with(|s| *s.learner_given_up.entry(learner.to_owned()).or_default() += 1);
    }

    pub fn training(&self, classifier: &str, count: u64) {
        self.with(|s| *s.training.entry(classifier.to_owned()).or_default() += count);
    }

    pub fn disagreement(&self) {
        self.with(|s| s.disagreements += 1);
    }

    pub fn breaker(&self, state: u8) {
        self.with(|s| s.breaker_state = state);
    }

    pub fn cache(&self, name: &str, stats: CacheStats) {
        self.with(|s| {
            s.caches.insert(name.to_owned(), stats);
        });
    }

    pub fn model_version(&self, version: i64) {
        self.with(|s| s.model_version = version);
    }

    /// One request to an AI node: `ok`, `skipped` or `failed`.
    pub fn ai_node_request(&self, node: &str, outcome: &str) {
        self.with(|s| {
            let stats = s.ai_nodes.entry(node.to_owned()).or_default();
            match outcome {
                "ok" => stats.ok += 1,
                "skipped" => stats.skipped += 1,
                _ => stats.failed += 1,
            }
        });
    }

    pub fn ai_node_breaker(&self, node: &str, state: u8) {
        self.with(|s| s.ai_nodes.entry(node.to_owned()).or_default().breaker = state);
    }

    pub fn ai_node_unavailable(&self) {
        self.with(|s| s.ai_unavailable += 1);
    }

    /// Prometheus text exposition format 0.0.4.
    pub fn prometheus(&self) -> String {
        let s = self.snapshot();
        let mut out = String::new();
        let label = |v: &str| v.replace(['\\', '"', '\n'], "_");
        out.push_str("# HELP rustpost_spam_messages_total Messages decided, by disposition.\n# TYPE rustpost_spam_messages_total counter\n");
        for (d, n) in &s.messages {
            let _ = writeln!(
                out,
                "rustpost_spam_messages_total{{disposition=\"{}\"}} {n}",
                label(d)
            );
        }
        out.push_str("# HELP rustpost_spam_analyzer_seconds Time each analyzer took.\n# TYPE rustpost_spam_analyzer_seconds histogram\n");
        for (name, stats) in &s.analyzers {
            histogram(
                &mut out,
                "rustpost_spam_analyzer_seconds",
                &format!("analyzer=\"{}\"", label(name)),
                &stats.latency,
            );
        }
        out.push_str("# HELP rustpost_spam_analysis_seconds Time a whole analysis took.\n# TYPE rustpost_spam_analysis_seconds histogram\n");
        histogram(&mut out, "rustpost_spam_analysis_seconds", "", &s.analysis);
        out.push_str("# HELP rustpost_spam_analyzer_failures_total Analyzer errors and timeouts.\n# TYPE rustpost_spam_analyzer_failures_total counter\n");
        for (name, stats) in &s.analyzers {
            let name = label(name);
            let _ = writeln!(
                out,
                "rustpost_spam_analyzer_failures_total{{analyzer=\"{name}\",kind=\"error\"}} {}",
                stats.errors
            );
            let _ = writeln!(
                out,
                "rustpost_spam_analyzer_failures_total{{analyzer=\"{name}\",kind=\"timeout\"}} {}",
                stats.timeouts
            );
        }
        out.push_str("# HELP rustpost_spam_feedback_total User feedback, by kind.\n# TYPE rustpost_spam_feedback_total counter\n");
        for (k, n) in &s.feedback {
            let _ = writeln!(
                out,
                "rustpost_spam_feedback_total{{kind=\"{}\"}} {n}",
                label(k)
            );
        }
        out.push_str("# HELP rustpost_spam_training_total Trainings, by classifier.\n# TYPE rustpost_spam_training_total counter\n");
        for (k, n) in &s.training {
            let _ = writeln!(
                out,
                "rustpost_spam_training_total{{classifier=\"{}\"}} {n}",
                label(k)
            );
        }
        out.push_str("# HELP rustpost_spam_learner_retold_total Events a learner took after failing them before.\n# TYPE rustpost_spam_learner_retold_total counter\n");
        for (k, n) in &s.learner_retold {
            let _ = writeln!(
                out,
                "rustpost_spam_learner_retold_total{{learner=\"{}\"}} {n}",
                label(k)
            );
        }
        out.push_str("# HELP rustpost_spam_learner_given_up_total Events a learner failed too often and was given up for.\n# TYPE rustpost_spam_learner_given_up_total counter\n");
        for (k, n) in &s.learner_given_up {
            let _ = writeln!(
                out,
                "rustpost_spam_learner_given_up_total{{learner=\"{}\"}} {n}",
                label(k)
            );
        }
        let _ = writeln!(
            out,
            "# HELP rustpost_spam_disagreements_total Shadow-mode disagreements.\n# TYPE rustpost_spam_disagreements_total counter\nrustpost_spam_disagreements_total {}",
            s.disagreements
        );
        let _ = writeln!(
            out,
            "# HELP rustpost_spam_parse_timeouts_total Messages not parsed in time.\n# TYPE rustpost_spam_parse_timeouts_total counter\nrustpost_spam_parse_timeouts_total {}",
            s.parse_timeouts
        );
        let _ = writeln!(
            out,
            "# HELP rustpost_spam_rspamd_breaker_state 0 closed, 1 half-open, 2 open.\n# TYPE rustpost_spam_rspamd_breaker_state gauge\nrustpost_spam_rspamd_breaker_state {}",
            s.breaker_state
        );
        out.push_str("# HELP rustpost_spam_cache_entries Entries per cache.\n# TYPE rustpost_spam_cache_entries gauge\n");
        for (name, c) in &s.caches {
            let _ = writeln!(
                out,
                "rustpost_spam_cache_entries{{cache=\"{}\"}} {}",
                label(name),
                c.entries
            );
        }
        out.push_str("# HELP rustpost_spam_cache_lookups_total Cache lookups, by result.\n# TYPE rustpost_spam_cache_lookups_total counter\n");
        for (name, c) in &s.caches {
            let name = label(name);
            let _ = writeln!(
                out,
                "rustpost_spam_cache_lookups_total{{cache=\"{name}\",result=\"hit\"}} {}",
                c.hits
            );
            let _ = writeln!(
                out,
                "rustpost_spam_cache_lookups_total{{cache=\"{name}\",result=\"miss\"}} {}",
                c.misses
            );
        }
        out.push_str("# HELP rustpost_spam_ai_node_requests_total Requests to AI nodes, by result.\n# TYPE rustpost_spam_ai_node_requests_total counter\n");
        for (node, a) in &s.ai_nodes {
            let node = label(node);
            for (result, n) in [("ok", a.ok), ("skipped", a.skipped), ("failed", a.failed)] {
                let _ = writeln!(
                    out,
                    "rustpost_spam_ai_node_requests_total{{node=\"{node}\",result=\"{result}\"}} {n}"
                );
            }
        }
        out.push_str("# HELP rustpost_spam_ai_node_breaker_state 0 closed, 1 half-open, 2 open.\n# TYPE rustpost_spam_ai_node_breaker_state gauge\n");
        for (node, a) in &s.ai_nodes {
            let _ = writeln!(
                out,
                "rustpost_spam_ai_node_breaker_state{{node=\"{}\"}} {}",
                label(node),
                a.breaker
            );
        }
        let _ = writeln!(
            out,
            "# HELP rustpost_spam_ai_unavailable_total Messages analyzed without the phishing model because no AI node answered.\n# TYPE rustpost_spam_ai_unavailable_total counter\nrustpost_spam_ai_unavailable_total {}",
            s.ai_unavailable
        );
        let _ = writeln!(
            out,
            "# HELP rustpost_spam_model_version Active statistical model version.\n# TYPE rustpost_spam_model_version gauge\nrustpost_spam_model_version {}",
            s.model_version
        );
        out
    }
}

fn histogram(out: &mut String, name: &str, labels: &str, h: &Histogram) {
    let sep = if labels.is_empty() { "" } else { "," };
    let mut cumulative = 0;
    for (at, bound) in BUCKETS.iter().enumerate() {
        cumulative += h.counts.get(at).copied().unwrap_or(0);
        let _ = writeln!(
            out,
            "{name}_bucket{{{labels}{sep}le=\"{bound}\"}} {cumulative}"
        );
    }
    let _ = writeln!(out, "{name}_bucket{{{labels}{sep}le=\"+Inf\"}} {}", h.count);
    let braces = if labels.is_empty() {
        String::new()
    } else {
        format!("{{{labels}}}")
    };
    let _ = writeln!(out, "{name}_sum{braces} {}", h.sum);
    let _ = writeln!(out, "{name}_count{braces} {}", h.count);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantiles_come_from_the_buckets() {
        let mut h = Histogram::default();
        assert_eq!(h.quantile(0.5), None);
        for _ in 0..90 {
            h.observe(0.003);
        }
        for _ in 0..10 {
            h.observe(0.2);
        }
        let p50 = h.quantile(0.5).unwrap();
        assert!((0.0025..=0.005).contains(&p50), "{p50}");
        let p99 = h.quantile(0.99).unwrap();
        assert!((0.1..=0.25).contains(&p99), "{p99}");
    }

    #[test]
    fn prometheus_text_has_every_family() {
        let m = Metrics::default();
        m.analyzer("bayes", &Status::Ok, Duration::from_millis(3));
        m.analyzer("bayes", &Status::Timeout, Duration::from_millis(3000));
        m.message("junk", Duration::from_millis(12));
        m.feedback("fp");
        let text = m.prometheus();
        for needle in [
            "rustpost_spam_messages_total{disposition=\"junk\"} 1",
            "rustpost_spam_analyzer_seconds_bucket{analyzer=\"bayes\",le=\"+Inf\"} 2",
            "rustpost_spam_analyzer_failures_total{analyzer=\"bayes\",kind=\"timeout\"} 1",
            "rustpost_spam_feedback_total{kind=\"fp\"} 1",
            "rustpost_spam_analysis_seconds_count 1",
        ] {
            assert!(text.contains(needle), "{needle}\n{text}");
        }
    }
}
