//! From analyzer hits to a content score (docs/spam-engine.md 3,
//! "Scoring").
//!
//! 1. `score = weight(rule) × factor × multiplier(analyzer)`; a rule or
//!    analyzer that is off scores nothing.
//! 2. Within a correlation group only the signal with the largest absolute
//!    score counts.
//! 3. Each category's positive and negative sums are capped.
//! 4. Signals in observation (global or per analyzer) are listed but not
//!    counted.

use crate::catalog::{self, Category};
use crate::engine::{Analysis, Report, Status};
use crate::settings::{FailurePolicy, Mode, Primary, Settings};
use serde::Serialize;
use std::collections::BTreeMap;

/// Why a signal does not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Suppressed {
    /// A stronger signal of its correlation group counts instead.
    Group,
    /// Its analyzer, or the whole engine, is in observation.
    Observe,
}

/// One weighted signal (docs/spam-engine.md 3).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Signal {
    pub rule: String,
    pub analyzer: &'static str,
    pub category: Category,
    pub score: f64,
    pub explanation: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    pub duration_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppressed: Option<Suppressed>,
}

/// The content score of one recipient.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContentScore {
    pub score: f64,
    /// Every signal, counted or not, strongest first.
    pub signals: Vec<Signal>,
    /// What each category contributed after its cap.
    pub categories: BTreeMap<Category, f64>,
    /// How much each capped category lost to its cap.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub capped: BTreeMap<Category, f64>,
}

impl ContentScore {
    pub fn counted(&self) -> impl Iterator<Item = &Signal> {
        self.signals.iter().filter(|s| s.suppressed.is_none())
    }

    pub fn positive(&self) -> f64 {
        self.categories.values().filter(|v| **v > 0.0).sum()
    }

    pub fn negative(&self) -> f64 {
        self.categories.values().filter(|v| **v < 0.0).sum()
    }
}

/// Which analyzers a score is computed from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    /// Every analyzer but Rspamd.
    Native,
    /// Rspamd alone.
    Rspamd,
    /// Everything (hybrid).
    Both,
    /// Nothing: Rspamd failed and the failure policy says accept.
    Nothing,
}

/// How an analysis is scored under the mode (docs/spam-engine.md 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Plan {
    /// What decides delivery.
    pub primary: Side,
    /// What is only recorded, in shadow mode.
    pub shadow: Option<Side>,
    /// Rspamd failed and the policy asks for a 451.
    pub tempfail: bool,
    /// Rspamd was wanted and gave no answer.
    pub rspamd_failed: bool,
}

pub fn plan(settings: &Settings, analysis: &Analysis) -> Plan {
    let rspamd_ok = analysis
        .report(catalog::RSPAMD)
        .is_some_and(|r| r.status == Status::Ok);
    let wanted = settings.mode.uses_rspamd();
    let rspamd_failed = wanted && !rspamd_ok;
    let fallback = match settings.rspamd.failure_policy {
        FailurePolicy::Native | FailurePolicy::Tempfail => Side::Native,
        FailurePolicy::Accept => Side::Nothing,
    };
    let tempfail = rspamd_failed && settings.rspamd.failure_policy == FailurePolicy::Tempfail;
    let rspamd_side = if rspamd_ok { Side::Rspamd } else { fallback };
    match settings.mode {
        Mode::Native => Plan {
            primary: Side::Native,
            shadow: None,
            tempfail: false,
            rspamd_failed: false,
        },
        Mode::Rspamd => Plan {
            primary: rspamd_side,
            shadow: None,
            tempfail,
            rspamd_failed,
        },
        Mode::Hybrid => Plan {
            primary: if rspamd_ok { Side::Both } else { fallback },
            shadow: None,
            tempfail,
            rspamd_failed,
        },
        Mode::Shadow => match settings.primary {
            Primary::Native => Plan {
                primary: Side::Native,
                shadow: Some(Side::Rspamd).filter(|_| rspamd_ok),
                tempfail: false,
                rspamd_failed,
            },
            Primary::Rspamd => Plan {
                primary: rspamd_side,
                shadow: Some(Side::Native),
                tempfail,
                rspamd_failed,
            },
        },
    }
}

fn included(side: Side, analyzer: &str) -> bool {
    match side {
        Side::Native => analyzer != catalog::RSPAMD,
        Side::Rspamd => analyzer == catalog::RSPAMD,
        Side::Both => true,
        Side::Nothing => false,
    }
}

/// The content score of recipient `recipient` from the analyzers of
/// `side`.
pub fn content(
    settings: &Settings,
    reports: &[Report],
    recipient: usize,
    side: Side,
) -> ContentScore {
    let mut signals: Vec<Signal> = Vec::new();
    for report in reports.iter().filter(|r| included(side, r.analyzer)) {
        let analyzer = settings.analyzer(report.analyzer);
        let observe = settings.observe || analyzer.observe;
        let hits = report.output.hits.iter().chain(
            report
                .output
                .scoped
                .iter()
                .filter(|(at, _)| *at == recipient)
                .map(|(_, hit)| hit),
        );
        for hit in hits {
            let (enabled, weight) = settings.rule(&hit.rule);
            if !enabled {
                continue;
            }
            let category = catalog::rule_def(&hit.rule).map_or(Category::Rspamd, |r| r.category);
            let score = weight * hit.factor * analyzer.multiplier;
            let score = if score.is_finite() { score } else { 0.0 };
            signals.push(Signal {
                rule: hit.rule.to_string(),
                analyzer: report.analyzer,
                category,
                score,
                explanation: hit.explanation.clone(),
                evidence: hit.evidence.clone(),
                duration_ms: report.duration_ms,
                suppressed: observe.then_some(Suppressed::Observe),
            });
        }
    }
    // Rule 2: correlation groups.
    let mut best: BTreeMap<&'static str, (usize, f64)> = BTreeMap::new();
    for (at, signal) in signals.iter().enumerate() {
        if signal.suppressed.is_some() {
            continue;
        }
        if let Some(group) = catalog::rule_def(&signal.rule).and_then(|r| r.group) {
            let entry = best.entry(group).or_insert((at, signal.score));
            if signal.score.abs() > entry.1.abs() {
                *entry = (at, signal.score);
            }
        }
    }
    for (at, signal) in signals.iter_mut().enumerate() {
        if signal.suppressed.is_some() {
            continue;
        }
        if let Some(group) = catalog::rule_def(&signal.rule).and_then(|r| r.group)
            && best.get(group).is_some_and(|(winner, _)| *winner != at)
        {
            signal.suppressed = Some(Suppressed::Group);
        }
    }
    // Rule 3: category caps.
    let mut sums: BTreeMap<Category, (f64, f64)> = BTreeMap::new();
    for signal in signals.iter().filter(|s| s.suppressed.is_none()) {
        let entry = sums.entry(signal.category).or_insert((0.0, 0.0));
        if signal.score > 0.0 {
            entry.0 += signal.score;
        } else {
            entry.1 += signal.score;
        }
    }
    let mut categories = BTreeMap::new();
    let mut capped = BTreeMap::new();
    let mut total = 0.0;
    for (category, (positive, negative)) in sums {
        let cap = settings.cap(category);
        let p = positive.min(cap.max_positive);
        let n = negative.max(cap.max_negative);
        let lost = (positive - p) + (n - negative);
        if lost > 1e-9 {
            capped.insert(category, lost);
        }
        categories.insert(category, p + n);
        total += p + n;
    }
    signals.sort_by(|a, b| {
        b.score
            .abs()
            .partial_cmp(&a.score.abs())
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.rule.cmp(&b.rule))
    });
    ContentScore {
        score: if total == 0.0 { 0.0 } else { total },
        signals,
        categories,
        capped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Hit, Output};
    use crate::settings::{AnalyzerSettings, Cap, RuleOverride};

    fn report(analyzer: &'static str, hits: Vec<Hit>) -> Report {
        Report {
            analyzer,
            status: Status::Ok,
            duration_ms: 1.5,
            output: Output {
                hits,
                ..Output::default()
            },
        }
    }

    fn rules(score: &ContentScore) -> Vec<(&str, Option<Suppressed>)> {
        score
            .signals
            .iter()
            .map(|s| (s.rule.as_str(), s.suppressed))
            .collect()
    }

    #[test]
    fn weights_factors_and_multipliers_multiply() {
        let mut settings = Settings::default();
        settings.analyzers.insert(
            "bayes".into(),
            AnalyzerSettings {
                multiplier: 0.5,
                ..AnalyzerSettings::default()
            },
        );
        let reports = [
            report("heuristics", vec![Hit::new("HTML_ONLY", "x")]),
            report("bayes", vec![Hit::new("BAYES_SPAM", "x").factor(0.5)]),
        ];
        let score = content(&settings, &reports, 0, Side::Native);
        assert_eq!(score.score, 0.5 + 4.0 * 0.5 * 0.5);
        assert_eq!(score.signals[0].rule, "BAYES_SPAM");
        assert_eq!(score.signals[0].duration_ms, 1.5);
    }

    #[test]
    fn only_the_strongest_of_a_group_counts() {
        let reports = [report(
            "heuristics",
            vec![
                Hit::new("HTML_HIDDEN_TEXT", "x"),
                Hit::new("HTML_TINY_FONT", "x"),
                Hit::new("HTML_COLOR_MATCH", "x").factor(0.5),
            ],
        )];
        let score = content(&Settings::default(), &reports, 0, Side::Native);
        assert_eq!(score.score, 1.5);
        assert_eq!(
            rules(&score),
            [
                ("HTML_HIDDEN_TEXT", None),
                ("HTML_TINY_FONT", Some(Suppressed::Group)),
                ("HTML_COLOR_MATCH", Some(Suppressed::Group)),
            ]
        );
    }

    #[test]
    fn categories_are_capped_both_ways() {
        let mut settings = Settings::default();
        settings.categories.insert(
            Category::Reputation,
            Cap {
                max_positive: 1.0,
                max_negative: -0.5,
            },
        );
        let reports = [report(
            "reputation",
            vec![
                Hit::new("REP_BAD", "x"),
                Hit::new("CORRESPONDENT", "x"),
                Hit::new("FIRST_TIME_SENDER", "x"),
            ],
        )];
        let score = content(&settings, &reports, 0, Side::Native);
        assert_eq!(score.categories[&Category::Reputation], 0.5);
        assert!((score.capped[&Category::Reputation] - (2.3 + 1.5)).abs() < 1e-9);
        assert_eq!(score.positive(), 0.5);
    }

    #[test]
    fn disabled_rules_vanish_and_observed_ones_do_not_count() {
        let mut settings = Settings::default();
        settings.rules.insert(
            "URL_IP".into(),
            RuleOverride {
                enabled: Some(false),
                weight: None,
            },
        );
        settings.analyzers.insert(
            "bayes".into(),
            AnalyzerSettings {
                observe: true,
                ..AnalyzerSettings::default()
            },
        );
        let reports = [
            report(
                "urls",
                vec![Hit::new("URL_IP", "x"), Hit::new("URL_SHORTENER", "x")],
            ),
            report("bayes", vec![Hit::new("BAYES_SPAM", "x")]),
        ];
        let score = content(&settings, &reports, 0, Side::Native);
        assert_eq!(score.score, 0.5);
        assert_eq!(
            rules(&score),
            [
                ("BAYES_SPAM", Some(Suppressed::Observe)),
                ("URL_SHORTENER", None)
            ]
        );
        settings.observe = true;
        assert_eq!(content(&settings, &reports, 0, Side::Native).score, 0.0);
    }

    #[test]
    fn scoped_hits_reach_only_their_recipient_and_sides_select_analyzers() {
        let mut bayes = report("bayes", vec![]);
        bayes.output.scoped = vec![(1, Hit::new("BAYES_SPAM", "x"))];
        let mut rspamd = report("rspamd", vec![]);
        rspamd.output.hits = vec![Hit {
            rule: "RSPAMD:FAKE_SYMBOL".into(),
            factor: 2.0,
            explanation: "x".into(),
            evidence: vec![],
        }];
        let reports = [bayes, rspamd];
        let settings = Settings::default();
        assert_eq!(content(&settings, &reports, 0, Side::Native).score, 0.0);
        assert_eq!(content(&settings, &reports, 1, Side::Native).score, 4.0);
        assert_eq!(content(&settings, &reports, 0, Side::Rspamd).score, 2.0);
        assert_eq!(content(&settings, &reports, 1, Side::Both).score, 6.0);
        assert_eq!(content(&settings, &reports, 1, Side::Nothing).score, 0.0);
    }
}
