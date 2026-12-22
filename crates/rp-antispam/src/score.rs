//! The verdict: a few fixed policy rules, then a score anyone can read.
//!
//! Every signal has a name and a weight. The score is the sum of the
//! weights of the signals that fired, and the names go into
//! `X-Spam-Status`, so "why is this in Junk" always has a short answer.

use crate::policy::{ListAction, RuleMatch};
use rp_mailauth::verify::{AuthResults, DmarcPolicy, Outcome};
use std::net::Ipv4Addr;

/// Something about a message or its sender that counts against it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Signal {
    DmarcFail,
    SpfFail,
    SpfSoftfail,
    NoDkim,
    DnsblListed,
    MissingDate,
    MissingMessageId,
    MissingFrom,
    NoRdns,
    HeloIp,
    HeloUnresolved,
}

impl Signal {
    pub const ALL: [Signal; 11] = [
        Signal::DmarcFail,
        Signal::SpfFail,
        Signal::SpfSoftfail,
        Signal::NoDkim,
        Signal::DnsblListed,
        Signal::MissingDate,
        Signal::MissingMessageId,
        Signal::MissingFrom,
        Signal::NoRdns,
        Signal::HeloIp,
        Signal::HeloUnresolved,
    ];

    /// The name used in `X-Spam-Status` and in `[antispam.weights]`.
    pub fn name(self) -> &'static str {
        match self {
            Signal::DmarcFail => "DMARC_FAIL",
            Signal::SpfFail => "SPF_FAIL",
            Signal::SpfSoftfail => "SPF_SOFTFAIL",
            Signal::NoDkim => "NO_DKIM",
            Signal::DnsblListed => "DNSBL_LISTED",
            Signal::MissingDate => "MISSING_DATE",
            Signal::MissingMessageId => "MISSING_MESSAGE_ID",
            Signal::MissingFrom => "MISSING_FROM",
            Signal::NoRdns => "NO_RDNS",
            Signal::HeloIp => "HELO_IP",
            Signal::HeloUnresolved => "HELO_UNRESOLVED",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|signal| signal.name() == name)
    }

    pub fn describe(self) -> &'static str {
        match self {
            Signal::DmarcFail => "the message fails the DMARC check of its From domain",
            Signal::SpfFail => "the sender's SPF record forbids the client address",
            Signal::SpfSoftfail => "the sender's SPF record discourages the client address",
            Signal::NoDkim => "no DKIM signature verifies",
            Signal::DnsblListed => "the client or its domain is on a blocklist",
            Signal::MissingDate => "there is no Date header",
            Signal::MissingMessageId => "there is no Message-ID header",
            Signal::MissingFrom => "there is no From header",
            Signal::NoRdns => "the client has no reverse DNS name that points back to it",
            Signal::HeloIp => "the client introduced itself with an IP address",
            Signal::HeloUnresolved => "the client's HELO name does not resolve",
        }
    }

    pub fn default_weight(self) -> f64 {
        match self {
            Signal::DmarcFail => 3.0,
            Signal::SpfFail => 3.0,
            Signal::SpfSoftfail => 1.5,
            Signal::NoDkim => 1.0,
            Signal::DnsblListed => 5.0,
            Signal::MissingDate => 1.0,
            Signal::MissingMessageId => 1.0,
            Signal::MissingFrom => 2.5,
            Signal::NoRdns => 2.0,
            Signal::HeloIp => 2.0,
            Signal::HeloUnresolved => 1.5,
        }
    }

    fn index(self) -> usize {
        Self::ALL.iter().position(|s| *s == self).unwrap_or(0)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Weights([f64; Signal::ALL.len()]);

impl Default for Weights {
    fn default() -> Self {
        Self(Signal::ALL.map(Signal::default_weight))
    }
}

impl Weights {
    pub fn get(&self, signal: Signal) -> f64 {
        self.0[signal.index()]
    }

    pub fn set(&mut self, signal: Signal, weight: f64) {
        self.0[signal.index()] = weight;
    }
}

pub const DEFAULT_JUNK_THRESHOLD: f64 = 5.0;
pub const DEFAULT_REJECT_THRESHOLD: f64 = 12.0;

/// The numbers a verdict is computed with.
#[derive(Clone, Debug, PartialEq)]
pub struct Scoring {
    /// At this score a message goes to Junk.
    pub junk_threshold: f64,
    /// At this score a message is refused.
    pub reject_threshold: f64,
    pub weights: Weights,
}

impl Default for Scoring {
    fn default() -> Self {
        Self {
            junk_threshold: DEFAULT_JUNK_THRESHOLD,
            reject_threshold: DEFAULT_REJECT_THRESHOLD,
            weights: Weights::default(),
        }
    }
}

/// What the HELO name turned out to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Helo {
    /// A host name with an address.
    Resolves,
    /// An IP address, bare or as an address literal.
    Ip,
    /// A name without any address.
    Unresolved,
    /// DNS did not answer.
    Unknown,
}

/// One blocklist that lists the client, its HELO name or its sender
/// domain.
#[derive(Clone, Debug, PartialEq)]
pub struct Listing {
    /// The blocklist's display name.
    pub blocklist: String,
    /// Its public zone. Never the queried zone, which may hold a key.
    pub zone: String,
    /// What was looked up: the client address or a domain.
    pub subject: String,
    pub answers: Vec<Ipv4Addr>,
    /// What the answers mean by the blocklist's return-code rules.
    pub meanings: Vec<String>,
    pub action: ListAction,
    /// What the listing adds to the score when the action is `Score`.
    pub weight: f64,
}

/// Everything the verdict depends on.
#[derive(Clone, Debug, PartialEq)]
pub struct Facts {
    pub auth: AuthResults,
    /// The blocklists the client or its domains are on.
    pub listings: Vec<Listing>,
    /// The allowed or blocked sender entry that applies, if any.
    pub rule: Option<RuleMatch>,
    pub helo: Helo,
    pub has_date: bool,
    pub has_message_id: bool,
    /// Whether a `From` field names an author that can be read.
    pub has_from: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Deliver to the INBOX.
    Accept,
    /// Deliver to Junk with the `$junk` keyword.
    Junk,
    /// Refuse with a 5xx reply before the message is acknowledged.
    Reject,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Accept => "accept",
            Action::Junk => "junk",
            Action::Reject => "reject",
        }
    }
}

/// Which rule chose an action other than [`Action::Accept`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// DMARC failed and the domain's policy is `reject`.
    DmarcReject,
    /// DMARC failed and the domain's policy is `quarantine`.
    DmarcQuarantine,
    /// SPF hard fail from a domain without a DMARC record.
    SpfFail,
    /// The client address is on a blocklist.
    Dnsbl,
    /// The score reached a threshold.
    Score,
    /// The administrator's list of blocked senders.
    Blocked,
    /// The content filter found a link on a downloaded list of dangerous
    /// hosts (`rp_spam::url_feeds`). Never the inbound filter's own reason.
    UrlFeed,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::DmarcReject => "dmarc-reject",
            Reason::DmarcQuarantine => "dmarc-quarantine",
            Reason::SpfFail => "spf-fail",
            Reason::Dnsbl => "dnsbl",
            Reason::Score => "score",
            Reason::Blocked => "blocked",
            Reason::UrlFeed => "url-feed",
        }
    }
}

/// The outcome of filtering one message, complete enough to explain it
/// later without looking at the message again.
#[derive(Clone, Debug, PartialEq)]
pub struct Verdict {
    pub action: Action,
    /// `None` exactly when the action is [`Action::Accept`].
    pub reason: Option<Reason>,
    pub score: f64,
    /// The signals that fired, in a fixed order.
    pub tests: Vec<Signal>,
    /// Results per mechanism.
    pub auth: AuthResults,
    /// The zone of the first blocklist the client is on, if any.
    pub dnsbl: Option<String>,
    /// Every listing, with what it means and does.
    pub listings: Vec<Listing>,
    /// The allowed or blocked sender entry that decided, if one did. An
    /// allowed sender has no score and no tests.
    pub sender_rule: Option<RuleMatch>,
}

impl Verdict {
    pub fn test_names(&self) -> String {
        let names: Vec<&str> = self.tests.iter().map(|test| test.name()).collect();
        names.join(",")
    }

    /// The verdict as the Sieve `spamtest` value 1 to 10 (RFC 5235) and
    /// its text, `score=<s> required=<junk threshold>` as in
    /// `X-Spam-Status` (docs/sieve.md 3.4). The value is 6 or more exactly
    /// when the verdict is junk. 0, "not tested", is the caller's to give
    /// when no filter ran.
    pub fn spamtest(&self, junk_threshold: f64, reject_threshold: f64) -> (u8, String) {
        let text = format!("score={:.1} required={junk_threshold:.1}", self.score);
        let scaled = |value: f64, low: u8, high: u8| {
            let value = if value.is_finite() {
                value.floor()
            } else {
                0.0
            };
            (value.max(0.0).min(f64::from(high - low)) as u8) + low
        };
        let value = match (self.action, self.reason) {
            (Action::Accept, _) if self.sender_rule.is_some() => 1,
            (Action::Accept, _) if junk_threshold > 0.0 => {
                scaled(4.0 * self.score / junk_threshold, 1, 5)
            }
            (Action::Accept, _) => 1,
            (Action::Junk, Some(Reason::Score)) if reject_threshold > junk_threshold => scaled(
                4.0 * (self.score - junk_threshold) / (reject_threshold - junk_threshold),
                6,
                9,
            ),
            (Action::Junk, Some(Reason::Score)) => 6,
            (Action::Junk | Action::Reject, _) => 10,
        };
        (value, text)
    }
}

fn signals(facts: &Facts) -> Vec<Signal> {
    let auth = &facts.auth;
    // A key that could not be fetched may belong to a good signature.
    let dkim_unknown = auth.dkim.iter().any(|d| d.result == Outcome::TempError);
    let checks = [
        (Signal::DmarcFail, auth.dmarc.result == Outcome::Fail),
        (Signal::SpfFail, auth.spf.result == Outcome::Fail),
        (Signal::SpfSoftfail, auth.spf.result == Outcome::SoftFail),
        (Signal::NoDkim, !auth.dkim_pass() && !dkim_unknown),
        (Signal::DnsblListed, !facts.listings.is_empty()),
        (Signal::MissingDate, !facts.has_date),
        (Signal::MissingMessageId, !facts.has_message_id),
        (Signal::MissingFrom, !facts.has_from),
        (Signal::NoRdns, auth.iprev == Outcome::Fail),
        (Signal::HeloIp, facts.helo == Helo::Ip),
        (Signal::HeloUnresolved, facts.helo == Helo::Unresolved),
    ];
    checks
        .into_iter()
        .filter_map(|(signal, fired)| fired.then_some(signal))
        .collect()
}

/// What the listings add to the score: each `Score` blocklist its own
/// weight, and the `DNSBL_LISTED` weight once if any other one lists.
fn listing_score(scoring: &Scoring, listings: &[Listing]) -> f64 {
    let own = listings
        .iter()
        .filter(|listing| listing.action == ListAction::Score)
        .fold(0.0, |total, listing| total + listing.weight);
    if listings.iter().any(|l| l.action != ListAction::Score) {
        own + scoring.weights.get(Signal::DnsblListed)
    } else {
        own
    }
}

/// Decides what happens to a message. Temporary errors never count: a
/// method whose DNS lookups failed neither fires a signal nor a rule.
pub fn decide(scoring: &Scoring, facts: Facts) -> Verdict {
    let dnsbl = facts.listings.first().map(|listing| listing.zone.clone());
    if let Some(rule) = facts
        .rule
        .as_ref()
        .filter(|rule| rule.action == Action::Accept)
    {
        return Verdict {
            action: Action::Accept,
            reason: None,
            score: 0.0,
            tests: Vec::new(),
            auth: facts.auth,
            dnsbl,
            listings: facts.listings,
            sender_rule: Some(rule.clone()),
        };
    }
    let tests = signals(&facts);
    // Not `sum()`: an empty sum of floats is -0.0, which prints as such.
    let score = tests.iter().fold(0.0, |total, test| match test {
        Signal::DnsblListed => total + listing_score(scoring, &facts.listings),
        test => total + scoring.weights.get(*test),
    });
    let dmarc = &facts.auth.dmarc;
    let dmarc_failed = dmarc.result == Outcome::Fail;
    let spf_failed = facts.auth.spf.result == Outcome::Fail;
    let listed = |action| facts.listings.iter().any(|l| l.action == action);

    let (action, reason) = if let Some(rule) = &facts.rule {
        (rule.action, Some(Reason::Blocked))
    } else if dmarc_failed && dmarc.policy == DmarcPolicy::Reject {
        (Action::Reject, Some(Reason::DmarcReject))
    } else if listed(ListAction::Reject) {
        (Action::Reject, Some(Reason::Dnsbl))
    } else if score >= scoring.reject_threshold {
        (Action::Reject, Some(Reason::Score))
    } else if dmarc_failed && dmarc.policy == DmarcPolicy::Quarantine {
        (Action::Junk, Some(Reason::DmarcQuarantine))
    } else if spf_failed && dmarc.result == Outcome::None {
        (Action::Junk, Some(Reason::SpfFail))
    } else if listed(ListAction::Junk) {
        (Action::Junk, Some(Reason::Dnsbl))
    } else if score >= scoring.junk_threshold {
        (Action::Junk, Some(Reason::Score))
    } else {
        (Action::Accept, None)
    };
    Verdict {
        action,
        reason,
        score,
        tests,
        auth: facts.auth,
        dnsbl,
        listings: facts.listings,
        sender_rule: facts.rule,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rp_mailauth::verify::{Dkim, Dmarc, Spf};

    #[test]
    fn spamtest_values_follow_the_verdict() {
        let verdict = |action, reason, score| Verdict {
            action,
            reason,
            score,
            ..decide(&Scoring::default(), clean())
        };
        let (junk, reject) = (5.0, 10.0);
        let value = |v: Verdict| v.spamtest(junk, reject).0;
        assert_eq!(value(verdict(Action::Accept, None, 0.0)), 1);
        assert_eq!(value(verdict(Action::Accept, None, 1.3)), 2);
        assert_eq!(value(verdict(Action::Accept, None, 4.9)), 4);
        assert_eq!(value(verdict(Action::Junk, Some(Reason::Score), 5.0)), 6);
        // A link on a downloaded list is as definite as a DMARC failure.
        assert_eq!(value(verdict(Action::Junk, Some(Reason::UrlFeed), 4.5)), 10);
        assert_eq!(value(verdict(Action::Junk, Some(Reason::Score), 7.6)), 8);
        assert_eq!(value(verdict(Action::Junk, Some(Reason::Score), 50.0)), 9);
        assert_eq!(
            value(verdict(Action::Junk, Some(Reason::DmarcQuarantine), 0.0)),
            10
        );
        assert_eq!(value(verdict(Action::Junk, Some(Reason::Dnsbl), 1.0)), 10);
        let text = verdict(Action::Accept, None, 1.25).spamtest(junk, reject).1;
        assert_eq!(text, "score=1.2 required=5.0");
    }

    /// A message nothing is wrong with.
    pub(crate) fn clean() -> Facts {
        Facts {
            auth: AuthResults {
                spf: Spf {
                    result: Outcome::Pass,
                    domain: "sender.test".into(),
                },
                dkim: vec![Dkim {
                    result: Outcome::Pass,
                    domain: "sender.test".into(),
                    selector: "sel".into(),
                }],
                dmarc: Dmarc {
                    result: Outcome::Pass,
                    domain: "sender.test".into(),
                    policy: DmarcPolicy::Reject,
                },
                arc: Outcome::None,
                iprev: Outcome::Pass,
            },
            listings: Vec::new(),
            rule: None,
            helo: Helo::Resolves,
            has_date: true,
            has_message_id: true,
            has_from: true,
        }
    }

    pub(crate) fn listing(action: ListAction, weight: f64) -> Listing {
        Listing {
            blocklist: "Example".into(),
            zone: "bl.example".into(),
            subject: "192.0.2.10".into(),
            answers: vec![Ipv4Addr::new(127, 0, 0, 2)],
            meanings: Vec::new(),
            action,
            weight,
        }
    }

    fn dmarc_fail(policy: DmarcPolicy) -> Facts {
        let mut facts = clean();
        facts.auth.dmarc.result = Outcome::Fail;
        facts.auth.dmarc.policy = policy;
        facts
    }

    fn verdict(facts: Facts) -> Verdict {
        decide(&Scoring::default(), facts)
    }

    #[test]
    fn clean_mail_is_accepted_with_a_zero_score() {
        let verdict = verdict(clean());
        assert_eq!(verdict.action, Action::Accept);
        assert_eq!(verdict.reason, None);
        assert_eq!(verdict.score, 0.0);
        assert!(verdict.tests.is_empty());
    }

    #[test]
    fn dmarc_reject_policy_rejects() {
        let verdict = verdict(dmarc_fail(DmarcPolicy::Reject));
        assert_eq!(verdict.action, Action::Reject);
        assert_eq!(verdict.reason, Some(Reason::DmarcReject));
        assert_eq!(verdict.tests, vec![Signal::DmarcFail]);
    }

    #[test]
    fn dmarc_quarantine_policy_goes_to_junk() {
        let verdict = verdict(dmarc_fail(DmarcPolicy::Quarantine));
        assert_eq!(verdict.action, Action::Junk);
        assert_eq!(verdict.reason, Some(Reason::DmarcQuarantine));
        // Below the junk threshold: the policy decided, not the score.
        assert_eq!(verdict.score, 3.0);
    }

    #[test]
    fn dmarc_none_policy_only_scores() {
        let verdict = verdict(dmarc_fail(DmarcPolicy::None));
        assert_eq!(verdict.action, Action::Accept);
        assert_eq!(verdict.score, 3.0);
        assert_eq!(verdict.test_names(), "DMARC_FAIL");
    }

    #[test]
    fn spf_hard_fail_without_dmarc_goes_to_junk() {
        let mut facts = clean();
        facts.auth.spf.result = Outcome::Fail;
        facts.auth.dmarc.result = Outcome::None;
        facts.auth.dmarc.policy = DmarcPolicy::None;
        let verdict = verdict(facts);
        assert_eq!(verdict.action, Action::Junk);
        assert_eq!(verdict.reason, Some(Reason::SpfFail));
    }

    #[test]
    fn spf_fail_is_forgiven_when_dmarc_passes() {
        // A forwarded message: SPF breaks, the DKIM signature survives.
        let mut facts = clean();
        facts.auth.spf.result = Outcome::Fail;
        let verdict = verdict(facts);
        assert_eq!(verdict.action, Action::Accept);
        assert_eq!(verdict.tests, vec![Signal::SpfFail]);
    }

    #[test]
    fn temporary_errors_never_count_against_a_message() {
        let mut facts = clean();
        facts.auth = AuthResults::temp_error();
        facts.helo = Helo::Unknown;
        let verdict = verdict(facts);
        assert_eq!(verdict.action, Action::Accept);
        assert!(verdict.tests.is_empty());

        let mut facts = dmarc_fail(DmarcPolicy::Reject);
        facts.auth.dmarc.result = Outcome::TempError;
        facts.auth.dkim[0].result = Outcome::TempError;
        let verdict = decide(&Scoring::default(), facts);
        assert_eq!(verdict.action, Action::Accept);
        assert!(verdict.tests.is_empty());
    }

    #[test]
    fn a_listed_client_goes_to_junk() {
        let mut facts = clean();
        facts.listings = vec![listing(ListAction::Junk, 9.0)];
        let mut scoring = Scoring::default();
        // Even when its weight alone would not reach the threshold.
        scoring.weights.set(Signal::DnsblListed, 1.0);
        let verdict = decide(&scoring, facts);
        assert_eq!(verdict.action, Action::Junk);
        assert_eq!(verdict.reason, Some(Reason::Dnsbl));
        assert_eq!(verdict.dnsbl.as_deref(), Some("bl.example"));
        // The DNSBL_LISTED weight counts, not the blocklist's own.
        assert_eq!(verdict.score, 1.0);
    }

    #[test]
    fn listings_reject_or_add_their_own_weight() {
        let mut facts = clean();
        facts.listings = vec![listing(ListAction::Reject, 5.0)];
        let verdict = decide(&Scoring::default(), facts);
        assert_eq!(verdict.action, Action::Reject);
        assert_eq!(verdict.reason, Some(Reason::Dnsbl));

        // Two scoring lists: 2.0 + 2.5, below the Junk threshold.
        let mut facts = clean();
        facts.listings = vec![
            listing(ListAction::Score, 2.0),
            listing(ListAction::Score, 2.5),
        ];
        let verdict = decide(&Scoring::default(), facts.clone());
        assert_eq!(verdict.action, Action::Accept);
        assert_eq!(verdict.score, 4.5);
        assert_eq!(verdict.test_names(), "DNSBL_LISTED");
        assert_eq!(verdict.listings.len(), 2);
        // A third one tips it over.
        facts.listings.push(listing(ListAction::Score, 0.5));
        let verdict = decide(&Scoring::default(), facts.clone());
        assert_eq!(verdict.action, Action::Junk);
        assert_eq!(verdict.reason, Some(Reason::Score));
        // A Junk list next to them adds DNSBL_LISTED once.
        facts.listings.push(listing(ListAction::Junk, 99.0));
        facts.listings.push(listing(ListAction::Junk, 99.0));
        let verdict = decide(&Scoring::default(), facts);
        assert_eq!(verdict.score, 10.0);
        assert_eq!(verdict.reason, Some(Reason::Dnsbl));
    }

    fn rule(action: Action) -> RuleMatch {
        RuleMatch {
            action,
            kind: "domain",
            value: "sender.test".into(),
        }
    }

    #[test]
    fn an_allowed_sender_passes_whatever_else_is_true() {
        let mut facts = dmarc_fail(DmarcPolicy::Reject);
        facts.listings = vec![listing(ListAction::Reject, 5.0)];
        facts.has_from = false;
        facts.rule = Some(rule(Action::Accept));
        let verdict = decide(&Scoring::default(), facts);
        assert_eq!(verdict.action, Action::Accept);
        assert_eq!(verdict.reason, None);
        assert_eq!(verdict.score, 0.0);
        assert!(verdict.tests.is_empty());
        assert_eq!(verdict.sender_rule, Some(rule(Action::Accept)));
        // What was found is still on record.
        assert_eq!(verdict.auth.dmarc.result, Outcome::Fail);
        assert_eq!(verdict.listings.len(), 1);
    }

    #[test]
    fn a_blocked_sender_is_refused_or_junked_however_clean() {
        for action in [Action::Reject, Action::Junk] {
            let mut facts = clean();
            facts.rule = Some(rule(action));
            let verdict = decide(&Scoring::default(), facts);
            assert_eq!(verdict.action, action);
            assert_eq!(verdict.reason, Some(Reason::Blocked));
            assert_eq!(verdict.score, 0.0);
        }
    }

    #[test]
    fn signals_add_up_to_the_thresholds() {
        // An unauthenticated message from a host that looks like a bot.
        let mut facts = clean();
        facts.auth.spf.result = Outcome::None;
        facts.auth.dkim.clear();
        facts.auth.dmarc.result = Outcome::None;
        facts.auth.iprev = Outcome::Fail;
        facts.helo = Helo::Ip;
        let verdict = verdict(facts.clone());
        assert_eq!(verdict.test_names(), "NO_DKIM,NO_RDNS,HELO_IP");
        assert_eq!(verdict.score, 5.0);
        assert_eq!(verdict.action, Action::Junk);
        assert_eq!(verdict.reason, Some(Reason::Score));

        // One signal less stays in the INBOX.
        facts.helo = Helo::Unresolved;
        let below = decide(&Scoring::default(), facts.clone());
        assert_eq!(below.score, 4.5);
        assert_eq!(below.action, Action::Accept);

        // Everything at once is refused.
        facts.helo = Helo::Ip;
        facts.auth.spf.result = Outcome::SoftFail;
        facts.listings = vec![listing(ListAction::Junk, 5.0)];
        facts.has_date = false;
        facts.has_message_id = false;
        facts.has_from = false;
        let all = decide(&Scoring::default(), facts);
        assert_eq!(all.score, 16.0);
        assert_eq!(all.action, Action::Reject);
        assert_eq!(all.reason, Some(Reason::Score));
    }

    #[test]
    fn weights_and_thresholds_can_be_changed() {
        let mut facts = clean();
        facts.has_date = false;
        let mut scoring = Scoring::default();
        assert_eq!(decide(&scoring, facts.clone()).action, Action::Accept);
        scoring.weights.set(Signal::MissingDate, 6.0);
        assert_eq!(decide(&scoring, facts.clone()).action, Action::Junk);
        scoring.junk_threshold = 7.0;
        assert_eq!(decide(&scoring, facts.clone()).action, Action::Accept);
        scoring.reject_threshold = 6.0;
        assert_eq!(decide(&scoring, facts).action, Action::Reject);
    }

    #[test]
    fn signal_names_round_trip() {
        for signal in Signal::ALL {
            assert_eq!(Signal::parse(signal.name()), Some(signal));
            assert!(signal.default_weight() > 0.0);
            assert!(!signal.describe().is_empty());
        }
        assert_eq!(Signal::parse("BAYES_99"), None);
    }
}
