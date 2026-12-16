//! From an analysis to a decision per recipient, the same for SMTP and for
//! the console's test (docs/spam-engine.md 6, 7).
//!
//! 1. The mode's [`Plan`] says which analyzers decide and which are only
//!    recorded (shadow).
//! 2. Each recipient gets its content score from the deciding side and
//!    its own [`Policy`], then a [`Decision`].
//! 3. The transaction is refused only when every recipient's decision is
//!    "reject" (docs/spam-engine.md rule 2). Otherwise a recipient whose
//!    decision was "reject" gets quarantine (when its policy has one) or
//!    Junk: SMTP cannot refuse one recipient after DATA.
//! 4. In shadow mode a recipient whose shadow disposition differs from the
//!    real one is a disagreement.

use crate::decide::{Decision, Disposition, Policy, decide};
use crate::engine::{Analysis, Status};
use crate::score::{ContentScore, Plan, Side, content, plan};
use rp_antispam::Verdict;
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Shadow {
    pub side: Side,
    pub decision: Decision,
    pub content: ContentScore,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientResult {
    pub decision: Decision,
    pub content: ContentScore,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadow: Option<Shadow>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Evaluation {
    pub plan: Plan,
    pub recipients: Vec<RecipientResult>,
}

pub fn evaluate(analysis: &Analysis, auth: &Verdict, policies: &[Policy]) -> Evaluation {
    let settings = &analysis.settings;
    let plan = plan(settings, analysis);
    let recipients = policies
        .iter()
        .enumerate()
        .map(|(at, policy)| {
            let primary = content(settings, &analysis.reports, at, plan.primary);
            let decision = decide(auth, Some(&primary), policy);
            let shadow = plan.shadow.map(|side| {
                let content = content(settings, &analysis.reports, at, side);
                Shadow {
                    side,
                    decision: decide(auth, Some(&content), policy),
                    content,
                }
            });
            RecipientResult {
                decision,
                content: primary,
                shadow,
            }
        })
        .collect();
    Evaluation { plan, recipients }
}

impl Evaluation {
    /// Every recipient's decision is "reject" (rule 3).
    pub fn refused(&self) -> bool {
        !self.recipients.is_empty()
            && self
                .recipients
                .iter()
                .all(|r| r.decision.disposition == Disposition::Reject)
    }

    /// What really happens to recipient `at` when the transaction is not
    /// refused (rule 3).
    pub fn disposition(&self, at: usize) -> Disposition {
        let Some(result) = self.recipients.get(at) else {
            return Disposition::Inbox;
        };
        match result.decision.disposition {
            Disposition::Reject if self.refused() => Disposition::Reject,
            Disposition::Reject if result.decision.policy.quarantine_threshold.is_some() => {
                Disposition::Quarantine
            }
            Disposition::Reject => Disposition::Junk,
            other => other,
        }
    }

    /// The decision of recipient `at` with its real disposition, for the
    /// header fields.
    pub fn effective(&self, at: usize) -> Option<Decision> {
        let mut decision = self.recipients.get(at)?.decision.clone();
        let real = self.disposition(at);
        if real != decision.disposition {
            decision.disposition = real;
            decision.reason = "recipients-differ";
        }
        Some(decision)
    }

    /// Recipients whose shadow disposition differs (rule 4).
    pub fn disagreements(&self) -> Vec<usize> {
        self.recipients
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                r.shadow
                    .as_ref()
                    .is_some_and(|s| s.decision.disposition != r.decision.disposition)
            })
            .map(|(at, _)| at)
            .collect()
    }

    /// The score Rspamd gave, if it answered.
    pub fn rspamd_score(analysis: &Analysis) -> Option<f64> {
        analysis
            .report(crate::catalog::RSPAMD)
            .filter(|r| r.status == Status::Ok)
            .and_then(|r| r.output.facts.as_ref())
            .and_then(|f| f.get("score"))
            .and_then(Value::as_f64)
    }

    /// The engine's part of the message trace: analyzers with their
    /// status, time and facts, and each recipient's result. Signals are
    /// listed once when every recipient has the same.
    pub fn trace(&self, analysis: &Analysis, recipients: &[String]) -> Value {
        const MAX_SIGNALS: usize = 100;
        let analyzers: Vec<Value> = analysis
            .reports
            .iter()
            .map(|r| {
                json!({
                    "analyzer": r.analyzer,
                    "status": r.status,
                    "durationMs": round(r.duration_ms),
                    "facts": r.output.facts,
                })
            })
            .collect();
        let first = self.recipients.first().map(|r| &r.content.signals);
        let same = self
            .recipients
            .iter()
            .all(|r| Some(&r.content.signals) == first);
        let signals = |content: &ContentScore| -> Vec<Value> {
            content
                .signals
                .iter()
                .take(MAX_SIGNALS)
                .map(|s| serde_json::to_value(s).unwrap_or(Value::Null))
                .collect()
        };
        let per_recipient: Vec<Value> = self
            .recipients
            .iter()
            .enumerate()
            .map(|(at, r)| {
                let mut value = json!({
                    "rcpt": recipients.get(at).map_or("", String::as_str),
                    "disposition": self.disposition(at),
                    "decision": r.decision,
                    "contentScore": round(r.content.score),
                    "positive": round(r.content.positive()),
                    "negative": round(r.content.negative()),
                    "categories": r.content.categories,
                    "capped": r.content.capped,
                });
                if !same {
                    value["signals"] = Value::Array(signals(&r.content));
                }
                if let Some(shadow) = &r.shadow {
                    value["shadow"] = json!({
                        "side": shadow.side,
                        "disposition": shadow.decision.disposition,
                        "total": round(shadow.decision.total),
                        "contentScore": round(shadow.content.score),
                        "signals": signals(&shadow.content).into_iter().take(20).collect::<Vec<_>>(),
                    });
                }
                value
            })
            .collect();
        json!({
            "mode": analysis.settings.mode,
            "observe": analysis.settings.observe,
            "plan": self.plan,
            "elapsedMs": round(analysis.elapsed.as_secs_f64() * 1000.0),
            "truncated": analysis.view.truncated,
            "rspamdScore": Self::rspamd_score(analysis),
            "analyzers": analyzers,
            "signals": if same { first.map(|s| signals(&ContentScore { signals: s.clone(), ..ContentScore::default() })) } else { None },
            "recipients": per_recipient,
            "disagreements": self.disagreements(),
        })
    }
}

fn round(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decide::policy;
    use crate::engine::{Hit, Output, Report};
    use crate::message::MessageView;
    use crate::settings::{Mode, Primary, Settings};
    use rp_antispam::{Facts, Helo, Scoring};
    use std::sync::Arc;
    use std::time::Duration;

    fn auth() -> Verdict {
        rp_antispam::decide(
            &Scoring::default(),
            Facts {
                auth: rp_antispam::AuthResults::temp_error(),
                listings: Vec::new(),
                rule: None,
                helo: Helo::Resolves,
                has_date: true,
                has_message_id: true,
                has_from: true,
            },
        )
    }

    fn analysis(settings: Settings, reports: Vec<Report>) -> Analysis {
        Analysis {
            view: Arc::new(MessageView::default()),
            reports,
            settings: Arc::new(settings),
            revision: 1,
            elapsed: Duration::from_millis(3),
        }
    }

    fn report(
        analyzer: &'static str,
        status: Status,
        hits: Vec<Hit>,
        facts: Option<Value>,
    ) -> Report {
        Report {
            analyzer,
            status,
            duration_ms: 1.0,
            output: Output {
                hits,
                scoped: Vec::new(),
                facts,
            },
        }
    }

    #[test]
    fn one_strict_recipient_never_refuses_the_others() {
        let settings = Settings {
            content_reject: true,
            ..Settings::default()
        };
        let mut bayes = report("bayes", Status::Ok, vec![], None);
        // Only the second recipient's scope says spam, strongly.
        bayes.output.scoped = vec![(1, Hit::new("BAYES_SPAM", "x"))];
        let heuristics = report(
            "heuristics",
            Status::Ok,
            vec![Hit::new("ATTACH_EXECUTABLE", "x")],
            None,
        );
        let analysis = analysis(settings.clone(), vec![heuristics, bayes]);
        let lenient = policy(5.0, 12.0, &settings, None, None);
        let strict = policy(3.0, 7.0, &settings, None, None);
        let eval = evaluate(&analysis, &auth(), &[lenient, strict]);
        assert_eq!(eval.recipients[1].decision.disposition, Disposition::Reject);
        assert!(!eval.refused());
        assert_eq!(eval.disposition(0), Disposition::Inbox);
        assert_eq!(eval.disposition(1), Disposition::Junk);
        assert_eq!(eval.effective(1).unwrap().reason, "recipients-differ");
        // Both strict and both scopes say spam: the transaction is refused.
        let mut bayes = report("bayes", Status::Ok, vec![], None);
        bayes.output.scoped = vec![
            (0, Hit::new("BAYES_SPAM", "x")),
            (1, Hit::new("BAYES_SPAM", "x")),
        ];
        let heuristics = report(
            "heuristics",
            Status::Ok,
            vec![Hit::new("ATTACH_EXECUTABLE", "x")],
            None,
        );
        let analysis = super::tests::analysis(settings, vec![heuristics, bayes]);
        let eval = evaluate(&analysis, &auth(), &[strict, strict]);
        assert!(eval.refused());
        assert_eq!(eval.disposition(0), Disposition::Reject);
    }

    #[test]
    fn a_lone_reject_goes_to_quarantine_when_the_policy_has_one() {
        let settings = Settings {
            content_reject: true,
            quarantine_threshold: Some(6.0),
            ..Settings::default()
        };
        let mut bayes = report("bayes", Status::Ok, vec![], None);
        bayes.output.scoped = vec![(1, Hit::new("BAYES_SPAM", "x"))];
        let heuristics = report(
            "heuristics",
            Status::Ok,
            vec![Hit::new("ATTACH_EXECUTABLE", "x")],
            None,
        );
        let analysis = analysis(settings.clone(), vec![heuristics, bayes]);
        let strict = policy(3.0, 7.0, &settings, None, None);
        let lenient = policy(5.0, 12.0, &Settings::default(), None, None);
        let eval = evaluate(&analysis, &auth(), &[lenient, strict]);
        assert_eq!(eval.recipients[1].decision.disposition, Disposition::Reject);
        assert_eq!(eval.disposition(1), Disposition::Quarantine);
        assert!(!eval.refused() && !evaluate(&analysis, &auth(), &[]).refused());
    }

    #[test]
    fn shadow_mode_decides_with_the_primary_and_records_disagreements() {
        let settings = Settings {
            mode: Mode::Shadow,
            primary: Primary::Native,
            ..Settings::default()
        };
        let rspamd = report(
            "rspamd",
            Status::Ok,
            vec![Hit::new("RSPAMD_SCORE", "x").factor(9.0)],
            Some(json!({ "score": 9.0 })),
        );
        let analysis = analysis(settings.clone(), vec![rspamd]);
        let p = policy(5.0, 12.0, &settings, None, None);
        let eval = evaluate(&analysis, &auth(), &[p]);
        assert_eq!(eval.disposition(0), Disposition::Inbox);
        let shadow = eval.recipients[0].shadow.as_ref().unwrap();
        assert_eq!(shadow.decision.disposition, Disposition::Junk);
        assert_eq!(eval.disagreements(), [0]);
        assert_eq!(Evaluation::rspamd_score(&analysis), Some(9.0));
        let trace = eval.trace(&analysis, &["a@example.org".into()]);
        assert_eq!(trace["recipients"][0]["shadow"]["disposition"], "junk");
        assert_eq!(trace["rspamdScore"], 9.0);
    }

    #[test]
    fn rspamd_mode_falls_back_by_policy() {
        let mut settings = Settings {
            mode: Mode::Rspamd,
            ..Settings::default()
        };
        let down = report("rspamd", Status::Error("refused".into()), vec![], None);
        let native = report(
            "heuristics",
            Status::Ok,
            vec![
                Hit::new("ATTACH_EXECUTABLE", "x"),
                Hit::new("HTML_FORM", "x"),
            ],
            None,
        );
        let a = analysis(settings.clone(), vec![native.clone(), down.clone()]);
        let p = policy(5.0, 12.0, &settings, None, None);
        let eval = evaluate(&a, &auth(), &[p]);
        assert!(eval.plan.rspamd_failed && !eval.plan.tempfail);
        assert_eq!(eval.recipients[0].content.score, 5.5);
        settings.rspamd.failure_policy = crate::settings::FailurePolicy::Accept;
        let a = analysis(settings.clone(), vec![native.clone(), down.clone()]);
        assert_eq!(evaluate(&a, &auth(), &[p]).recipients[0].content.score, 0.0);
        settings.rspamd.failure_policy = crate::settings::FailurePolicy::Tempfail;
        let a = analysis(settings, vec![native, down]);
        assert!(evaluate(&a, &auth(), &[p]).plan.tempfail);
    }

    #[test]
    fn traces_list_shared_signals_once() {
        let settings = Settings::default();
        let heuristics = report(
            "heuristics",
            Status::Ok,
            vec![Hit::new("HTML_ONLY", "x")],
            None,
        );
        let analysis = analysis(settings.clone(), vec![heuristics]);
        let p = policy(5.0, 12.0, &settings, None, None);
        let eval = evaluate(&analysis, &auth(), &[p, p]);
        let trace = eval.trace(&analysis, &["a@x.example".into(), "b@x.example".into()]);
        assert_eq!(trace["signals"][0]["rule"], "HTML_ONLY");
        assert!(trace["recipients"][1].get("signals").is_none());
        assert_eq!(trace["recipients"][1]["rcpt"], "b@x.example");
        assert_eq!(trace["analyzers"][0]["status"]["status"], "ok");
    }
}
