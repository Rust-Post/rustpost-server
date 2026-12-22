//! What happens to a message for one recipient (docs/spam-engine.md 6).
//!
//! Rules:
//!
//! 1. An allowed sender is delivered to the inbox with score 0.
//! 2. A refusal by the authentication policy (`rp_antispam::decide`) is
//!    final; a Junk decision of that policy for a reason other than the
//!    score is the least a recipient gets.
//! 3. Content never refuses unless `content_reject` is on: a total at or
//!    above the reject threshold then means quarantine (if configured) or
//!    Junk.
//! 4. A user's preference only moves that user's thresholds within what
//!    the domain allows, and never produces a refusal.
//! 5. A counted `URL_FEED_JUNK` signal (a link on a downloaded list whose
//!    action is Junk, crate::url_feeds) means Junk at least, with reason
//!    `url-feed`, whatever the thresholds. An observed-only signal does
//!    not; one that lost to its correlation group still does.

use crate::score::{ContentScore, Suppressed};
use crate::settings::Settings;
use rp_antispam::{Action, Reason, Verdict};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Disposition {
    Inbox,
    Junk,
    Quarantine,
    Reject,
}

impl Disposition {
    pub fn as_str(self) -> &'static str {
        match self {
            Disposition::Inbox => "inbox",
            Disposition::Junk => "junk",
            Disposition::Quarantine => "quarantine",
            Disposition::Reject => "reject",
        }
    }

    /// Junk, quarantine or reject.
    pub fn is_spam(self) -> bool {
        self != Disposition::Inbox
    }
}

/// A domain's own policy; unset fields follow the global settings.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct DomainPolicy {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub junk_threshold: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reject_threshold: Option<f64>,
    /// `Some(None)` turns quarantine off for the domain.
    #[serde(skip_serializing_if = "Option::is_none", with = "double_option")]
    pub quarantine_threshold: Option<Option<f64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_reject: Option<bool>,
    /// Let users choose a sensitivity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_user_preferences: Option<bool>,
}

mod double_option {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(value: &Option<Option<f64>>, s: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(inner) => inner.serialize(s),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<f64>>, D::Error> {
        Option::<f64>::deserialize(d).map(Some)
    }
}

impl DomainPolicy {
    pub fn validate(&self) -> Vec<crate::settings::FieldError> {
        let mut errors = Vec::new();
        let range = |v: Option<f64>| v.is_none_or(|v| v.is_finite() && (0.0..=1000.0).contains(&v));
        for (field, value) in [
            ("junkThreshold", self.junk_threshold),
            ("rejectThreshold", self.reject_threshold),
            ("quarantineThreshold", self.quarantine_threshold.flatten()),
        ] {
            if !range(value) {
                errors.push(crate::settings::FieldError {
                    field: field.into(),
                    code: "threshold.range",
                });
            }
        }
        if let (Some(junk), Some(reject)) = (self.junk_threshold, self.reject_threshold)
            && junk >= reject
        {
            errors.push(crate::settings::FieldError {
                field: "rejectThreshold".into(),
                code: "threshold.order",
            });
        }
        errors
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Sensitivity {
    /// Fewer messages in Junk.
    Low,
    #[default]
    Normal,
    /// More messages in Junk.
    High,
}

impl Sensitivity {
    /// How much the junk threshold moves.
    pub fn shift(self) -> f64 {
        match self {
            Sensitivity::Low => 2.0,
            Sensitivity::Normal => 0.0,
            Sensitivity::High => -1.5,
        }
    }
}

/// What a user chose in the webmail.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct UserPreference {
    pub sensitivity: Sensitivity,
    /// Accept quarantine for this user; off sends to Junk instead.
    pub quarantine: bool,
}

impl Default for UserPreference {
    fn default() -> Self {
        Self {
            sensitivity: Sensitivity::Normal,
            quarantine: true,
        }
    }
}

/// The thresholds that apply to one recipient.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Policy {
    pub junk_threshold: f64,
    pub reject_threshold: f64,
    pub quarantine_threshold: Option<f64>,
    pub content_reject: bool,
}

/// The policy for a recipient: global thresholds (the inbound filter's
/// junk and reject thresholds and the engine's settings), the domain's,
/// then the user's preference (rule 4).
pub fn policy(
    junk_threshold: f64,
    reject_threshold: f64,
    settings: &Settings,
    domain: Option<&DomainPolicy>,
    user: Option<&UserPreference>,
) -> Policy {
    let mut policy = Policy {
        junk_threshold,
        reject_threshold,
        quarantine_threshold: settings.quarantine_threshold,
        content_reject: settings.content_reject,
    };
    if let Some(domain) = domain {
        if let Some(v) = domain.junk_threshold {
            policy.junk_threshold = v;
        }
        if let Some(v) = domain.reject_threshold {
            policy.reject_threshold = v;
        }
        if let Some(v) = domain.quarantine_threshold {
            policy.quarantine_threshold = v;
        }
        if let Some(v) = domain.content_reject {
            policy.content_reject = v;
        }
    }
    let users_allowed = domain
        .and_then(|d| d.allow_user_preferences)
        .unwrap_or(true);
    if let Some(user) = user.filter(|_| users_allowed) {
        let shifted = policy.junk_threshold + user.sensitivity.shift();
        // Never below 1, never at or above the reject threshold.
        policy.junk_threshold = shifted.max(1.0).min(policy.reject_threshold - 0.1);
        if !user.quarantine {
            policy.quarantine_threshold = None;
        }
    }
    policy
}

/// The decision for one recipient.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Decision {
    pub disposition: Disposition,
    /// `allowed`, the authentication policy's reason (`dmarc-reject`,
    /// `dnsbl`...), `score`, `content-reject-disabled`, or `none`.
    pub reason: &'static str,
    pub auth_score: f64,
    pub content_score: f64,
    pub total: f64,
    pub policy: Policy,
}

/// The reason of a Junk decision made by a downloaded list (rule 5).
pub const URL_FEED_REASON: &str = "url-feed";

/// Rule 5: a `URL_FEED_JUNK` signal that is not only observed.
fn feed_junk(content: &ContentScore) -> bool {
    content
        .signals
        .iter()
        .any(|s| s.rule == "URL_FEED_JUNK" && s.suppressed != Some(Suppressed::Observe))
}

pub fn decide(auth: &Verdict, content: Option<&ContentScore>, policy: &Policy) -> Decision {
    let content_score = content.map_or(0.0, |c| c.score);
    let decision = |disposition, reason, total| Decision {
        disposition,
        reason,
        auth_score: auth.score,
        content_score,
        total,
        policy: *policy,
    };
    // Rule 1.
    if auth
        .sender_rule
        .as_ref()
        .is_some_and(|rule| rule.action == Action::Accept)
    {
        return decision(Disposition::Inbox, "allowed", 0.0);
    }
    let total = auth.score + content_score;
    // Rule 2.
    if auth.action == Action::Reject {
        return decision(
            Disposition::Reject,
            auth.reason.map_or("score", Reason::as_str),
            total,
        );
    }
    let floor = match (auth.action, auth.reason) {
        (Action::Junk, Some(reason)) if reason != Reason::Score => Some(reason.as_str()),
        // Rule 5.
        _ if content.is_some_and(feed_junk) => Some(URL_FEED_REASON),
        _ => None,
    };
    let quarantine = policy.quarantine_threshold.filter(|q| total >= *q);
    let (disposition, reason) = if total >= policy.reject_threshold {
        // Rule 3.
        if policy.content_reject {
            (Disposition::Reject, "score")
        } else if policy.quarantine_threshold.is_some() {
            (Disposition::Quarantine, "content-reject-disabled")
        } else {
            (Disposition::Junk, "content-reject-disabled")
        }
    } else if quarantine.is_some() {
        (Disposition::Quarantine, "score")
    } else if total >= policy.junk_threshold {
        (Disposition::Junk, "score")
    } else {
        (Disposition::Inbox, "none")
    };
    // The policy's Junk stands, with its reason, unless the content asks
    // for more (quarantine or, with contentReject, refusal).
    match floor {
        Some(reason) if disposition <= Disposition::Junk => {
            decision(Disposition::Junk, reason, total)
        }
        _ => decision(disposition, reason, total),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rp_antispam::{Facts, Helo, RuleMatch, Scoring};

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

    fn content(score: f64) -> ContentScore {
        ContentScore {
            score,
            ..ContentScore::default()
        }
    }

    fn global() -> Policy {
        policy(5.0, 12.0, &Settings::default(), None, None)
    }

    #[test]
    fn content_moves_mail_to_junk_but_never_refuses_by_default() {
        let auth = auth();
        assert_eq!(
            decide(&auth, Some(&content(4.9)), &global()).disposition,
            Disposition::Inbox
        );
        assert_eq!(
            decide(&auth, Some(&content(5.0)), &global()).disposition,
            Disposition::Junk
        );
        let high = decide(&auth, Some(&content(40.0)), &global());
        assert_eq!(high.disposition, Disposition::Junk);
        assert_eq!(high.reason, "content-reject-disabled");
        let mut policy = global();
        policy.content_reject = true;
        assert_eq!(
            decide(&auth, Some(&content(40.0)), &policy).disposition,
            Disposition::Reject
        );
    }

    #[test]
    fn quarantine_sits_between_junk_and_reject() {
        let settings = Settings {
            quarantine_threshold: Some(9.0),
            ..Settings::default()
        };
        let policy = policy(5.0, 12.0, &settings, None, None);
        let auth = auth();
        assert_eq!(
            decide(&auth, Some(&content(8.0)), &policy).disposition,
            Disposition::Junk
        );
        assert_eq!(
            decide(&auth, Some(&content(9.0)), &policy).disposition,
            Disposition::Quarantine
        );
        assert_eq!(
            decide(&auth, Some(&content(30.0)), &policy).disposition,
            Disposition::Quarantine
        );
    }

    #[test]
    fn negative_content_can_rescue_a_score_junk_but_not_a_policy_junk() {
        let mut auth = auth();
        auth.score = 6.0;
        auth.action = Action::Junk;
        auth.reason = Some(Reason::Score);
        assert_eq!(
            decide(&auth, Some(&content(-3.0)), &global()).disposition,
            Disposition::Inbox
        );
        auth.reason = Some(Reason::DmarcQuarantine);
        let d = decide(&auth, Some(&content(-3.0)), &global());
        assert_eq!(
            (d.disposition, d.reason),
            (Disposition::Junk, "dmarc-quarantine")
        );
    }

    #[test]
    fn a_policy_junk_keeps_its_reason_when_the_score_agrees() {
        let mut auth = auth();
        auth.score = 3.0;
        auth.action = Action::Junk;
        auth.reason = Some(Reason::DmarcQuarantine);
        let d = decide(&auth, Some(&content(4.0)), &global());
        assert_eq!(
            (d.disposition, d.reason),
            (Disposition::Junk, "dmarc-quarantine")
        );
        // Content asking for more than Junk still gets it.
        let settings = Settings {
            quarantine_threshold: Some(6.0),
            ..Settings::default()
        };
        let p = policy(5.0, 12.0, &settings, None, None);
        let d = decide(&auth, Some(&content(4.0)), &p);
        assert_eq!(
            (d.disposition, d.reason),
            (Disposition::Quarantine, "score")
        );
    }

    #[test]
    fn allowed_senders_and_policy_refusals_stand() {
        let mut auth = auth();
        auth.sender_rule = Some(RuleMatch {
            action: Action::Accept,
            kind: "domain",
            value: "x.example".into(),
        });
        assert_eq!(
            decide(&auth, Some(&content(50.0)), &global()).disposition,
            Disposition::Inbox
        );
        let mut auth = super::tests::auth();
        auth.action = Action::Reject;
        auth.reason = Some(Reason::DmarcReject);
        let d = decide(&auth, Some(&content(-50.0)), &global());
        assert_eq!(
            (d.disposition, d.reason),
            (Disposition::Reject, "dmarc-reject")
        );
    }

    #[test]
    fn domains_and_users_adjust_thresholds() {
        let domain = DomainPolicy {
            junk_threshold: Some(4.0),
            quarantine_threshold: Some(Some(8.0)),
            ..DomainPolicy::default()
        };
        let high = UserPreference {
            sensitivity: Sensitivity::High,
            quarantine: false,
        };
        let p = policy(5.0, 12.0, &Settings::default(), Some(&domain), Some(&high));
        assert_eq!(p.junk_threshold, 2.5);
        assert_eq!(p.quarantine_threshold, None);
        let low = UserPreference {
            sensitivity: Sensitivity::Low,
            quarantine: true,
        };
        let p = policy(5.0, 6.0, &Settings::default(), None, Some(&low));
        assert_eq!(p.junk_threshold, 5.9);
        let locked = DomainPolicy {
            allow_user_preferences: Some(false),
            ..DomainPolicy::default()
        };
        let p = policy(5.0, 12.0, &Settings::default(), Some(&locked), Some(&high));
        assert_eq!(p.junk_threshold, 5.0);
        let off = DomainPolicy {
            quarantine_threshold: Some(None),
            ..DomainPolicy::default()
        };
        let settings = Settings {
            quarantine_threshold: Some(9.0),
            ..Settings::default()
        };
        assert_eq!(
            policy(5.0, 12.0, &settings, Some(&off), None).quarantine_threshold,
            None
        );
    }

    #[test]
    fn domain_policies_round_trip_and_validate() {
        let off: DomainPolicy = serde_json::from_str(r#"{"quarantineThreshold": null}"#).unwrap();
        assert_eq!(off.quarantine_threshold, Some(None));
        let unset: DomainPolicy = serde_json::from_str("{}").unwrap();
        assert_eq!(unset.quarantine_threshold, None);
        let bad = DomainPolicy {
            junk_threshold: Some(9.0),
            reject_threshold: Some(8.0),
            ..DomainPolicy::default()
        };
        assert_eq!(bad.validate()[0].code, "threshold.order");
    }
}
