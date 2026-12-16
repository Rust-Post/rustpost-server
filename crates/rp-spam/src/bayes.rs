//! The Bayesian classifier (docs/spam-engine.md 5 bayes): its
//! mathematics, the choice of scope, and the `bayes` analyzer.
//!
//! Rules the analyzer keeps:
//!
//! 1. Each recipient is classified in the most specific scope (user, then
//!    domain, then global; each only if the settings use it) whose totals
//!    reach both `minSpam` and `minHam`. With none, the recipient gets no
//!    hit at all (cold start, docs/spam-engine.md rule 8).
//! 2. One message looks at no more than [`MAX_SCOPES`] distinct scopes:
//!    the global one, then domains, then users, in recipient order.
//!    Recipients whose own scope did not fit fall back to the next one
//!    that did.
//! 3. A recipient's result reads only its own scopes: another user's or
//!    another domain's counts never reach it (rule 7).
//! 4. Analysis only reads. It does not even make the hashing key: no key
//!    means nothing was ever learned, which is a cold start.
//! 5. The probability is finite and in `[0, 1]` for any counts.

use crate::catalog;
use crate::engine::{BoxFuture, Failure, Hit, Input, Kind, Output, SpamAnalyzer};
use crate::tokenize;
use serde::Serialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;

/// Robinson's strength of the prior and the probability of an unknown
/// token.
pub const ROBINSON_S: f64 = 1.0;
pub const ROBINSON_X: f64 = 0.5;
/// Tokens closer than this to 0.5 say nothing and are left out.
pub const MIN_DEVIATION: f64 = 0.1;
/// The strongest tokens used.
pub const MAX_DISCRIMINATORS: usize = 150;
/// Distinct scopes one message reads (rule 2).
pub const MAX_SCOPES: usize = 8;

/// Where counts are kept (docs/spam-engine.md rule 7).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", content = "id", rename_all = "lowercase")]
pub enum Scope {
    Global,
    /// A domain name, lower case.
    Domain(String),
    /// An account id.
    User(String),
}

impl Scope {
    pub fn kind(&self) -> &'static str {
        match self {
            Scope::Global => "global",
            Scope::Domain(_) => "domain",
            Scope::User(_) => "user",
        }
    }

    /// The domain name or account id; "" for the global scope.
    pub fn id(&self) -> &str {
        match self {
            Scope::Global => "",
            Scope::Domain(id) | Scope::User(id) => id,
        }
    }

    pub fn from_parts(kind: &str, id: &str) -> Option<Scope> {
        match kind {
            "global" => Some(Scope::Global),
            "domain" if !id.is_empty() => Some(Scope::Domain(id.to_owned())),
            "user" if !id.is_empty() => Some(Scope::User(id.to_owned())),
            _ => None,
        }
    }
}

/// Messages learned in a scope.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Totals {
    pub spam: u64,
    pub ham: u64,
}

impl Totals {
    pub fn enough(&self, min_spam: u64, min_ham: u64) -> bool {
        self.spam >= min_spam && self.ham >= min_ham
    }
}

/// Messages of each class a token was seen in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub spam: u32,
    pub ham: u32,
}

/// The classifier's stored statistics, implemented by `rp-mail` over the
/// store. Every method is one batched read.
pub trait BayesData: Send + Sync + 'static {
    /// The hashing key, `None` while nothing was ever learned.
    fn token_key(&self) -> BoxFuture<'_, Result<Option<[u8; 16]>, String>>;
    /// The totals of each scope, in order; zero for a scope never trained.
    fn totals<'a>(&'a self, scopes: &'a [Scope]) -> BoxFuture<'a, Result<Vec<Totals>, String>>;
    /// The counts of `hashes` in each scope, in the order of `scopes`;
    /// tokens never seen are left out.
    fn counts<'a>(
        &'a self,
        scopes: &'a [Scope],
        hashes: &'a [u64],
    ) -> BoxFuture<'a, Result<Vec<HashMap<u64, Counts>>, String>>;
}

/// Robinson's `f(w)`: the token's spam probability, pulled toward
/// [`ROBINSON_X`] when it was seen rarely. Always in `(0, 1)`.
pub fn token_probability(counts: Counts, totals: Totals) -> f64 {
    let n = f64::from(counts.spam) + f64::from(counts.ham);
    if n == 0.0 {
        return ROBINSON_X;
    }
    let ratio = |count: u32, total: u64| {
        if total == 0 {
            0.0
        } else {
            (f64::from(count) / total as f64).min(1.0)
        }
    };
    let b = ratio(counts.spam, totals.spam);
    let g = ratio(counts.ham, totals.ham);
    let p = if b + g == 0.0 {
        ROBINSON_X
    } else {
        b / (b + g)
    };
    (ROBINSON_S * ROBINSON_X + n * p) / (ROBINSON_S + n)
}

/// `Q(x2 | v)`: the probability that a χ² variable with `v` (even)
/// degrees of freedom exceeds `x2`, summed in log space so that no term
/// underflows or overflows.
pub fn chi2_survival(x2: f64, v: usize) -> f64 {
    if !x2.is_finite() || x2 <= 0.0 || v == 0 {
        return 1.0;
    }
    let m = x2 / 2.0;
    let ln_m = m.ln();
    // ln of e^-m m^i / i! for i in 0..v/2; the largest term first.
    let mut terms = Vec::with_capacity(v / 2);
    let mut ln_factorial = 0.0;
    for i in 0..v / 2 {
        if i > 0 {
            ln_factorial += (i as f64).ln();
        }
        terms.push(-m + i as f64 * ln_m - ln_factorial);
    }
    let top = terms.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let sum: f64 = terms.iter().map(|t| (t - top).exp()).sum();
    (top + sum.ln()).exp().clamp(0.0, 1.0)
}

/// Fisher's combination as SpamBayes computes it: the message's spam
/// probability from its tokens' `f(w)`. 0.5 without tokens.
pub fn combine(probabilities: &[f64]) -> f64 {
    if probabilities.is_empty() {
        return 0.5;
    }
    let (mut ln_spam, mut ln_ham) = (0.0, 0.0);
    for &f in probabilities {
        // f(w) is never 0 or 1, but a caller's might be.
        let f = f.clamp(1e-300, 1.0 - 1e-16);
        ln_ham += f.ln();
        ln_spam += (1.0 - f).ln();
    }
    let v = 2 * probabilities.len();
    let spam = 1.0 - chi2_survival(-2.0 * ln_spam, v);
    let ham = 1.0 - chi2_survival(-2.0 * ln_ham, v);
    let p = (spam - ham + 1.0) / 2.0;
    if p.is_finite() {
        p.clamp(0.0, 1.0)
    } else {
        0.5
    }
}

/// One classification.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct Classification {
    pub probability: f64,
    /// `|P - 0.5| × 2`.
    pub confidence: f64,
    /// Tokens that took part.
    pub tokens: usize,
}

/// Classifies a message from its tokens' counts in one scope: tokens with
/// `|f − 0.5| ≥ 0.1`, the 150 strongest, combined.
pub fn classify(counts: impl IntoIterator<Item = Counts>, totals: Totals) -> Classification {
    let mut useful: Vec<f64> = counts
        .into_iter()
        .map(|c| token_probability(c, totals))
        .filter(|f| (f - 0.5).abs() >= MIN_DEVIATION)
        .collect();
    if useful.len() > MAX_DISCRIMINATORS {
        useful.select_nth_unstable_by(MAX_DISCRIMINATORS - 1, |a, b| {
            (b - 0.5).abs().total_cmp(&(a - 0.5).abs())
        });
        useful.truncate(MAX_DISCRIMINATORS);
    }
    let probability = combine(&useful);
    Classification {
        probability,
        confidence: ((probability - 0.5).abs() * 2.0).clamp(0.0, 1.0),
        tokens: useful.len(),
    }
}

/// The hit a classification earns, if any.
pub fn hit(result: &Classification, spam_threshold: f64, ham_threshold: f64) -> Option<Hit> {
    let p = result.probability;
    let percent = format!("{:.1}%", p * 100.0);
    if p >= spam_threshold {
        Some(
            Hit::new(
                "BAYES_SPAM",
                format!("spam probability {percent} over {} tokens", result.tokens),
            )
            .factor(result.confidence),
        )
    } else if p <= ham_threshold {
        Some(
            Hit::new(
                "BAYES_HAM",
                format!("spam probability {percent} over {} tokens", result.tokens),
            )
            .factor(result.confidence),
        )
    } else {
        None
    }
}

/// The scopes each recipient may be classified in, most specific first,
/// and the distinct scopes to read (rules 1-3).
pub fn plan_scopes(input: &Input) -> (Vec<Scope>, Vec<Vec<usize>>) {
    let settings = &input.settings.bayes.scopes;
    let recipients = &input.envelope.recipients;
    let mut scopes: Vec<Scope> = Vec::new();
    let add = |scope: Scope, scopes: &mut Vec<Scope>| {
        if !scopes.contains(&scope) && scopes.len() < MAX_SCOPES {
            scopes.push(scope);
        }
    };
    if settings.global {
        add(Scope::Global, &mut scopes);
    }
    if settings.domain {
        for r in recipients {
            if !r.domain.is_empty() {
                add(Scope::Domain(r.domain.to_lowercase()), &mut scopes);
            }
        }
    }
    if settings.user {
        for r in recipients {
            if let Some(account) = &r.account {
                add(Scope::User(account.clone()), &mut scopes);
            }
        }
    }
    let chains = recipients
        .iter()
        .map(|r| {
            let mut chain = Vec::new();
            let mut push = |scope: Scope| {
                if let Some(at) = scopes.iter().position(|s| *s == scope) {
                    chain.push(at);
                }
            };
            if let Some(account) = &r.account {
                push(Scope::User(account.clone()));
            }
            if !r.domain.is_empty() {
                push(Scope::Domain(r.domain.to_lowercase()));
            }
            push(Scope::Global);
            chain
        })
        .collect();
    (scopes, chains)
}

/// The `bayes` analyzer.
pub struct BayesAnalyzer {
    data: Arc<dyn BayesData>,
}

impl BayesAnalyzer {
    pub fn new(data: Arc<dyn BayesData>) -> Self {
        Self { data }
    }

    async fn run(&self, input: &Input) -> Result<Output, Failure> {
        let settings = &input.settings.bayes;
        let (scopes, chains) = plan_scopes(input);
        let recipients = &input.envelope.recipients;
        let cold = |why: &str| {
            Ok(Output {
                facts: Some(json!({
                    "recipients": recipients.iter().map(|r| json!({
                        "address": r.address,
                        "scope": null,
                        "reason": why,
                    })).collect::<Vec<_>>(),
                })),
                ..Output::default()
            })
        };
        if scopes.is_empty() {
            return cold("no scope in use");
        }
        let totals = self.data.totals(&scopes).await.map_err(Failure::Error)?;
        if totals.len() != scopes.len() {
            return Err(Failure::Error("totals do not match the scopes".into()));
        }
        // Rule 1: the most specific scope with enough samples.
        let chosen: Vec<Option<usize>> = chains
            .iter()
            .map(|chain| {
                chain
                    .iter()
                    .copied()
                    .find(|&at| totals[at].enough(settings.min_spam, settings.min_ham))
            })
            .collect();
        let mut used: Vec<usize> = chosen.iter().flatten().copied().collect();
        used.sort_unstable();
        used.dedup();
        if used.is_empty() {
            return cold("not enough samples");
        }
        // Rule 4: no key means nothing was learned.
        let Some(key) = self.data.token_key().await.map_err(Failure::Error)? else {
            return cold("nothing learned yet");
        };
        let view = input.view.clone();
        let max_tokens = settings.max_tokens;
        let hashes = tokio::task::spawn_blocking(move || tokenize::hashes(&view, max_tokens, &key))
            .await
            .map_err(|e| Failure::Error(format!("tokenizing failed: {e}")))?;
        let read: Vec<Scope> = used.iter().map(|&at| scopes[at].clone()).collect();
        let counts = self
            .data
            .counts(&read, &hashes)
            .await
            .map_err(Failure::Error)?;
        if counts.len() != read.len() {
            return Err(Failure::Error("counts do not match the scopes".into()));
        }
        let mut results: HashMap<usize, Classification> = HashMap::new();
        for (slot, &at) in used.iter().enumerate() {
            let found = &counts[slot];
            let result = classify(
                hashes
                    .iter()
                    .map(|h| found.get(h).copied().unwrap_or_default()),
                totals[at],
            );
            results.insert(at, result);
        }
        let mut output = Output::default();
        let mut facts = Vec::new();
        for (index, recipient) in recipients.iter().enumerate() {
            let Some(at) = chosen[index] else {
                facts.push(json!({
                    "address": recipient.address,
                    "scope": null,
                    "reason": "not enough samples",
                }));
                continue;
            };
            let result = results[&at];
            if let Some(hit) = hit(&result, settings.spam_threshold, settings.ham_threshold) {
                output.scoped.push((index, hit));
            }
            facts.push(json!({
                "address": recipient.address,
                "scope": scopes[at].kind(),
                "probability": result.probability,
                "confidence": result.confidence,
                "tokens": result.tokens,
                "spam": totals[at].spam,
                "ham": totals[at].ham,
            }));
        }
        output.facts = Some(json!({ "tokens": hashes.len(), "recipients": facts }));
        Ok(output)
    }
}

impl SpamAnalyzer for BayesAnalyzer {
    fn name(&self) -> &'static str {
        catalog::BAYES
    }

    fn kind(&self) -> Kind {
        Kind::Io
    }

    fn analyze<'a>(&'a self, input: &'a Input) -> BoxFuture<'a, Result<Output, Failure>> {
        Box::pin(self.run(input))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Envelope, Purpose, Recipient};
    use crate::message::MessageView;
    use crate::settings::{Limits, Settings};
    use std::sync::Mutex;

    #[test]
    fn robinson_pulls_rare_tokens_to_the_middle() {
        let totals = Totals {
            spam: 100,
            ham: 100,
        };
        assert_eq!(token_probability(Counts::default(), totals), 0.5);
        let once = token_probability(Counts { spam: 1, ham: 0 }, totals);
        let often = token_probability(Counts { spam: 50, ham: 0 }, totals);
        assert!((once - 0.75).abs() < 1e-12, "{once}");
        assert!(often > once && often < 1.0);
        let hammy = token_probability(Counts { spam: 0, ham: 50 }, totals);
        assert!(hammy < 0.05 && hammy > 0.0);
    }

    #[test]
    fn extreme_counts_stay_finite() {
        let big = Totals {
            spam: u64::MAX,
            ham: 1,
        };
        for counts in [
            Counts {
                spam: u32::MAX,
                ham: u32::MAX,
            },
            Counts {
                spam: u32::MAX,
                ham: 0,
            },
            Counts {
                spam: 0,
                ham: u32::MAX,
            },
        ] {
            for totals in [big, Totals { spam: 1, ham: 1 }, Totals::default()] {
                let f = token_probability(counts, totals);
                assert!(f.is_finite() && f > 0.0 && f < 1.0, "{f}");
            }
        }
        let all_spam = vec![1.0 - 1e-12; 150];
        let all_ham = vec![1e-12; 150];
        let p = combine(&all_spam);
        assert!(p.is_finite() && p > 0.99, "{p}");
        let p = combine(&all_ham);
        assert!(p.is_finite() && p < 0.01, "{p}");
        let mixed: Vec<f64> = (0..150)
            .map(|i| if i % 2 == 0 { 1e-12 } else { 1.0 - 1e-12 })
            .collect();
        let p = combine(&mixed);
        assert!((p - 0.5).abs() < 0.01, "{p}");
        assert_eq!(combine(&[]), 0.5);
        assert!(combine(&[0.0, 1.0, f64::NAN]).is_finite());
        for (x2, v) in [(1e308, 300), (0.0, 2), (1e-300, 300), (f64::INFINITY, 2)] {
            let q = chi2_survival(x2, v);
            assert!(q.is_finite() && (0.0..=1.0).contains(&q), "{x2} {v} {q}");
        }
    }

    #[test]
    fn chi2_matches_the_closed_form() {
        // v = 2: Q = e^(-x/2).
        for x in [0.5, 2.0, 10.0, 100.0] {
            assert!((chi2_survival(x, 2) - (-x / 2.0f64).exp()).abs() < 1e-12);
        }
        // v = 4: Q = e^(-m) (1 + m).
        let m = 3.0f64;
        assert!((chi2_survival(2.0 * m, 4) - (-m).exp() * (1.0 + m)).abs() < 1e-12);
    }

    #[test]
    fn classification_uses_strong_tokens_only() {
        let totals = Totals {
            spam: 1000,
            ham: 1000,
        };
        let spammy = Counts { spam: 300, ham: 1 };
        let neutral = Counts {
            spam: 100,
            ham: 100,
        };
        let r = classify(vec![neutral; 500], totals);
        assert_eq!(r.tokens, 0);
        assert_eq!(r.probability, 0.5);
        let r = classify(
            std::iter::repeat_n(spammy, 400).chain(std::iter::repeat_n(neutral, 10)),
            totals,
        );
        assert_eq!(r.tokens, MAX_DISCRIMINATORS);
        assert!(r.probability > 0.99, "{r:?}");
        assert!(r.confidence > 0.98);
        let hit = hit(&r, 0.9, 0.1).unwrap();
        assert_eq!(hit.rule, "BAYES_SPAM");
        assert!((hit.factor - r.confidence).abs() < 1e-12);
        let weak = Classification {
            probability: 0.6,
            confidence: 0.2,
            tokens: 3,
        };
        assert!(super::hit(&weak, 0.9, 0.1).is_none());
        let hammy = Classification {
            probability: 0.02,
            confidence: 0.96,
            tokens: 3,
        };
        assert_eq!(super::hit(&hammy, 0.9, 0.1).unwrap().rule, "BAYES_HAM");
    }

    /// Counts in memory; records what was asked.
    #[derive(Default)]
    struct Memory {
        key: Option<[u8; 16]>,
        totals: HashMap<Scope, Totals>,
        tokens: HashMap<Scope, HashMap<u64, Counts>>,
        asked: Mutex<Vec<Vec<Scope>>>,
    }

    impl BayesData for Memory {
        fn token_key(&self) -> BoxFuture<'_, Result<Option<[u8; 16]>, String>> {
            Box::pin(async move { Ok(self.key) })
        }
        fn totals<'a>(&'a self, scopes: &'a [Scope]) -> BoxFuture<'a, Result<Vec<Totals>, String>> {
            self.asked.lock().unwrap().push(scopes.to_vec());
            Box::pin(async move {
                Ok(scopes
                    .iter()
                    .map(|s| self.totals.get(s).copied().unwrap_or_default())
                    .collect())
            })
        }
        fn counts<'a>(
            &'a self,
            scopes: &'a [Scope],
            hashes: &'a [u64],
        ) -> BoxFuture<'a, Result<Vec<HashMap<u64, Counts>>, String>> {
            Box::pin(async move {
                Ok(scopes
                    .iter()
                    .map(|s| {
                        let known = self.tokens.get(s).cloned().unwrap_or_default();
                        hashes
                            .iter()
                            .filter_map(|h| known.get(h).map(|c| (*h, *c)))
                            .collect()
                    })
                    .collect())
            })
        }
    }

    const SPAM: &str = "Subject: cheap pills\r\n\r\nbuy cheap pills now viagra casino winner\r\n";

    fn input(recipients: Vec<Recipient>, settings: Settings) -> Input {
        Input {
            view: Arc::new(MessageView::parse(SPAM.as_bytes(), &Limits::default())),
            raw: Arc::new(SPAM.as_bytes().to_vec()),
            envelope: Envelope {
                recipients,
                ..Envelope::default()
            },
            auth: rp_antispam::AuthResults::temp_error(),
            authenticated_domain: None,
            settings: Arc::new(settings),
            revision: 1,
            local_domains: Arc::new(vec![]),
            purpose: Purpose::Test,
        }
    }

    fn recipient(user: &str, domain: &str) -> Recipient {
        Recipient {
            address: format!("{user}@{domain}"),
            domain: domain.into(),
            account: Some(format!("id-{user}")),
            org: None,
        }
    }

    /// Every token of SPAM is spammy in `scope`.
    fn learned(memory: &mut Memory, scope: Scope, spam_side: bool) {
        let key = memory.key.unwrap();
        let view = MessageView::parse(SPAM.as_bytes(), &Limits::default());
        let counts = if spam_side {
            Counts { spam: 150, ham: 0 }
        } else {
            Counts { spam: 0, ham: 150 }
        };
        let tokens = tokenize::hashes(&view, 1000, &key)
            .into_iter()
            .map(|h| (h, counts))
            .collect();
        memory.tokens.insert(scope.clone(), tokens);
        memory.totals.insert(
            scope,
            Totals {
                spam: 300,
                ham: 300,
            },
        );
    }

    #[tokio::test]
    async fn each_recipient_uses_its_most_specific_scope() {
        let mut memory = Memory {
            key: Some([3; 16]),
            ..Memory::default()
        };
        learned(&mut memory, Scope::Global, true);
        learned(&mut memory, Scope::User("id-ana".into()), false);
        // Too few samples in the domain: skipped over.
        memory
            .totals
            .insert(Scope::Domain("a.test".into()), Totals { spam: 5, ham: 500 });
        let analyzer = BayesAnalyzer::new(Arc::new(memory));
        let input = input(
            vec![recipient("ana", "a.test"), recipient("bob", "a.test")],
            Settings::default(),
        );
        let output = analyzer.analyze(&input).await.unwrap();
        assert!(output.hits.is_empty());
        let rules: Vec<(usize, &str)> = output
            .scoped
            .iter()
            .map(|(i, h)| (*i, h.rule.as_ref()))
            .collect();
        assert_eq!(rules, [(0, "BAYES_HAM"), (1, "BAYES_SPAM")]);
        let facts = output.facts.unwrap();
        assert_eq!(facts["recipients"][0]["scope"], "user");
        assert_eq!(facts["recipients"][1]["scope"], "global");
        assert_eq!(facts["recipients"][1]["spam"], 300);
    }

    #[tokio::test]
    async fn cold_start_is_neutral() {
        let mut memory = Memory {
            key: Some([3; 16]),
            ..Memory::default()
        };
        learned(&mut memory, Scope::Global, true);
        memory.totals.insert(
            Scope::Global,
            Totals {
                spam: 199,
                ham: 5000,
            },
        );
        let analyzer = BayesAnalyzer::new(Arc::new(memory));
        let output = analyzer
            .analyze(&input(
                vec![recipient("ana", "a.test")],
                Settings::default(),
            ))
            .await
            .unwrap();
        assert!(output.hits.is_empty() && output.scoped.is_empty());
        assert_eq!(
            output.facts.unwrap()["recipients"][0]["scope"],
            serde_json::Value::Null
        );

        // Without a key nothing was learned, whatever the totals say.
        let mut memory = Memory {
            key: Some([3; 16]),
            ..Memory::default()
        };
        learned(&mut memory, Scope::Global, true);
        memory.key = None;
        let output = BayesAnalyzer::new(Arc::new(memory))
            .analyze(&input(
                vec![recipient("ana", "a.test")],
                Settings::default(),
            ))
            .await
            .unwrap();
        assert!(output.scoped.is_empty());
    }

    #[tokio::test]
    async fn scopes_are_bounded_and_switched_off_scopes_are_not_read() {
        let memory = Arc::new(Memory {
            key: Some([3; 16]),
            ..Memory::default()
        });
        let analyzer = BayesAnalyzer::new(memory.clone());
        let recipients: Vec<Recipient> = (0..20)
            .map(|i| recipient(&format!("u{i}"), &format!("d{}.test", i % 3)))
            .collect();
        analyzer
            .analyze(&input(recipients.clone(), Settings::default()))
            .await
            .unwrap();
        let asked = memory.asked.lock().unwrap().pop().unwrap();
        assert_eq!(asked.len(), MAX_SCOPES);
        assert_eq!(asked[0], Scope::Global);
        assert_eq!(asked[1], Scope::Domain("d0.test".into()));
        assert_eq!(asked[4], Scope::User("id-u0".into()));

        let mut settings = Settings::default();
        settings.bayes.scopes.global = false;
        settings.bayes.scopes.user = false;
        analyzer
            .analyze(&input(recipients, settings))
            .await
            .unwrap();
        let asked = memory.asked.lock().unwrap().pop().unwrap();
        assert!(
            asked.iter().all(|s| matches!(s, Scope::Domain(_))),
            "{asked:?}"
        );
    }

    #[test]
    fn another_tenants_scope_is_never_in_a_recipients_chain() {
        let i = input(
            vec![recipient("ana", "a.test"), recipient("eva", "b.test")],
            Settings::default(),
        );
        let (scopes, chains) = plan_scopes(&i);
        let names = |chain: &Vec<usize>| -> Vec<Scope> {
            chain.iter().map(|&at| scopes[at].clone()).collect()
        };
        assert_eq!(
            names(&chains[0]),
            [
                Scope::User("id-ana".into()),
                Scope::Domain("a.test".into()),
                Scope::Global
            ]
        );
        assert_eq!(
            names(&chains[1]),
            [
                Scope::User("id-eva".into()),
                Scope::Domain("b.test".into()),
                Scope::Global
            ]
        );
    }
}
