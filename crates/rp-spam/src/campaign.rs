//! Campaign detection (docs/spam-engine.md 5, "campaign"): near-identical
//! messages recognised by their SimHash ([`crate::simhash`]), and what
//! users said about them.
//!
//! Rules this module keeps:
//!
//! 1. Repetition alone is not spam (docs/spam-engine.md rule 10):
//!    `CAMPAIGN_SPAM` and `CAMPAIGN_HAM` come only from reports, at least
//!    `minReports` of them and more of one kind than the other.
//! 2. Reports count for the recipient's organization, plus the global
//!    ones only administrator training writes; other organizations'
//!    reports only when `campaign.shareReports` is on (rule 7).
//! 3. `CAMPAIGN_BURST` needs `burstSenders` distinct unauthenticated
//!    senders of the campaign in the latest day with sightings (that day or
//!    the one before), and fires only for an unauthenticated message: the
//!    copies' senders are claims anybody can make, so they never count
//!    against mail authenticated for its sender, bulk or not (rule 10).
//! 4. Messages with fewer than [`crate::simhash::MIN_SHINGLES`] shingles
//!    are not fingerprinted, looked up or recorded.
//! 5. Analysing a message for a test records nothing. A delivered message
//!    is recorded as a sighting of the nearest matching fingerprint (or of
//!    its own), through a buffer.
//! 6. Nothing of the message is stored but its fingerprint; senders are
//!    kept as keyed 32-bit hashes in bounded sketches.

use crate::buffer::Merge;
use crate::catalog;
use crate::engine::{BoxFuture, Failure, Hit, Input, Kind, Output, Purpose, SpamAnalyzer};
use crate::reputation::{Clock, DAY, GLOBAL, system_clock};
use crate::simhash::{self, Fingerprint};
use serde_json::json;
use std::collections::BTreeSet;
use std::sync::Arc;

/// Hashes a sender sketch keeps: the smallest ones (a bottom-k sketch),
/// which estimates any number of distinct senders within about 13%.
pub const SKETCH: usize = 64;

/// The union of two sketches, bounded: the [`SKETCH`] smallest distinct
/// hashes. Commutative and associative; the SQL of migration 0032 does the
/// same.
pub fn sketch_merge(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut all: Vec<u32> = a.iter().chain(b).copied().collect();
    all.sort_unstable();
    all.dedup();
    all.truncate(SKETCH);
    all
}

/// How many distinct hashes went into a sketch.
pub fn sketch_estimate(sketch: &[u32]) -> u64 {
    if sketch.len() < SKETCH {
        return sketch.len() as u64;
    }
    let largest = sketch.iter().copied().max().unwrap_or(u32::MAX) as f64 + 1.0;
    ((SKETCH as f64 - 1.0) * 4_294_967_296.0 / largest).round() as u64
}

/// The day number of a time, for the burst window (0 means none).
pub fn day(at: i64) -> i64 {
    at.div_euclid(DAY)
}

/// A stored fingerprint near the message's, with its counters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Candidate {
    pub hash: u64,
    pub first_seen: i64,
    pub last_seen: i64,
    pub sightings: u64,
    pub senders: Vec<u32>,
    /// The latest day with unauthenticated sightings, and their senders.
    pub burst_day: i64,
    pub burst: Vec<u32>,
    /// `(organization, spam, ham)` for the organizations asked about and
    /// [`GLOBAL`].
    pub reports: Vec<(String, u64, u64)>,
    /// Reports of every organization.
    pub all_spam: u64,
    pub all_ham: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    pub hash: u64,
    pub bands: [u16; simhash::BANDS],
    /// The recipients' organizations and [`GLOBAL`].
    pub orgs: Vec<String>,
}

/// One delivered message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sighting {
    /// Which sender's copy of which message this is
    /// ([`crate::reputation::copy_id`]): a copy presented again (a retry
    /// after a temporary failure) counts once; other senders' copies of
    /// the same text count each.
    pub copy: [u8; 32],
    /// The fingerprint it counts for: the nearest match, or its own.
    pub target: u64,
    /// Who sent it (From address, else the envelope sender, else the IP),
    /// for the sender sketches; the data source hashes it.
    pub sender: String,
    pub authenticated: bool,
    pub at: i64,
}

/// Sightings of one fingerprint, waiting in the buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delta {
    pub sightings: u64,
    pub first_seen: i64,
    pub last_seen: i64,
    pub senders: Vec<u32>,
    pub burst_day: i64,
    pub burst: Vec<u32>,
}

impl Delta {
    pub fn one(sender: u32, authenticated: bool, at: i64) -> Self {
        Self {
            sightings: 1,
            first_seen: at,
            last_seen: at,
            senders: vec![sender],
            burst_day: if authenticated { 0 } else { day(at) },
            burst: if authenticated { vec![] } else { vec![sender] },
        }
    }
}

/// The burst window of two values: the later day's senders, or both when
/// they are of the same day.
pub fn burst_merge(a_day: i64, a: &[u32], b_day: i64, b: &[u32]) -> (i64, Vec<u32>) {
    match a_day.cmp(&b_day) {
        std::cmp::Ordering::Greater => (a_day, a.to_vec()),
        std::cmp::Ordering::Less => (b_day, b.to_vec()),
        std::cmp::Ordering::Equal => (a_day, sketch_merge(a, b)),
    }
}

impl Merge for Delta {
    fn merge(&mut self, other: Self) {
        self.sightings += other.sightings;
        self.first_seen = self.first_seen.min(other.first_seen);
        self.last_seen = self.last_seen.max(other.last_seen);
        self.senders = sketch_merge(&self.senders, &other.senders);
        let (day, burst) = burst_merge(self.burst_day, &self.burst, other.burst_day, &other.burst);
        self.burst_day = day;
        self.burst = burst;
    }

    fn updates(&self) -> u64 {
        self.sightings
    }
}

/// Where fingerprints live (`rp-mail` over the store).
pub trait CampaignData: Send + Sync + 'static {
    /// Fingerprints that share a band with the query's; one query.
    fn candidates<'a>(&'a self, query: &'a Query) -> BoxFuture<'a, Result<Vec<Candidate>, String>>;
    /// Counts a delivered message; buffered, never waits.
    fn sighting(&self, sighting: Sighting);
}

/// Who sent the message, for the sender sketches.
pub fn sender_of(input: &Input) -> String {
    if let Some(address) = input
        .view
        .author()
        .and_then(|a| a.address.as_deref())
        .filter(|a| !a.is_empty())
    {
        return address.to_lowercase();
    }
    if !input.envelope.mail_from.is_empty() {
        return input.envelope.mail_from.to_lowercase();
    }
    input
        .envelope
        .client_ip
        .map(|ip| ip.to_string())
        .unwrap_or_default()
}

/// The question for the store.
pub fn query(input: &Input, fingerprint: &Fingerprint) -> Query {
    let mut orgs: BTreeSet<String> = input
        .envelope
        .recipients
        .iter()
        .map(|r| r.org.clone().unwrap_or_default())
        .collect();
    orgs.insert(GLOBAL.to_owned());
    Query {
        hash: fingerprint.hash,
        bands: fingerprint.bands(),
        orgs: orgs.into_iter().collect(),
    }
}

/// The candidates that match, nearest first.
pub fn matches(
    fingerprint: &Fingerprint,
    candidates: &[Candidate],
    max_distance: u32,
) -> Vec<Candidate> {
    let mut found: Vec<(u32, &Candidate)> = candidates
        .iter()
        .map(|c| (simhash::distance(c.hash, fingerprint.hash), c))
        .filter(|(d, _)| *d <= max_distance)
        .collect();
    found.sort_by_key(|(d, c)| (*d, c.hash));
    found.into_iter().map(|(_, c)| c.clone()).collect()
}

/// The hits, from the matching fingerprints.
pub fn judge(input: &Input, fingerprint: &Fingerprint, matched: &[Candidate], now: i64) -> Output {
    let settings = &input.settings.campaign;
    let mut output = Output::default();
    let sightings: u64 = matched.iter().map(|c| c.sightings).sum();
    let senders = matched
        .iter()
        .fold(Vec::new(), |acc, c| sketch_merge(&acc, &c.senders));
    let today = day(now);
    let latest = matched
        .iter()
        .map(|c| c.burst_day)
        .filter(|d| *d >= today - 1)
        .max();
    let burst = matched
        .iter()
        .filter(|c| Some(c.burst_day) == latest)
        .fold(Vec::new(), |acc, c| sketch_merge(&acc, &c.burst));
    let burst_senders = sketch_estimate(&burst);

    let mut decisions = Vec::new();
    for (index, recipient) in input.envelope.recipients.iter().enumerate() {
        let org = recipient.org.clone().unwrap_or_default();
        let (spam, ham) = if settings.share_reports {
            matched
                .iter()
                .fold((0, 0), |(s, h), c| (s + c.all_spam, h + c.all_ham))
        } else {
            matched
                .iter()
                .flat_map(|c| c.reports.iter())
                .filter(|(o, _, _)| *o == org || o == GLOBAL)
                .fold((0, 0), |(s, h), (_, rs, rh)| (s + rs, h + rh))
        };
        let total = (spam + ham).max(1) as f64;
        let hit = if spam >= settings.min_reports && spam > ham {
            Some(
                Hit::new(
                    "CAMPAIGN_SPAM",
                    "users reported near-identical messages as spam",
                )
                .factor(spam as f64 / total),
            )
        } else if ham >= settings.min_reports && ham > spam {
            Some(
                Hit::new(
                    "CAMPAIGN_HAM",
                    "users marked near-identical messages as not spam",
                )
                .factor(ham as f64 / total),
            )
        } else {
            None
        };
        decisions.push(json!({"recipient": index, "org": org, "spam": spam, "ham": ham}));
        if let Some(hit) = hit {
            output.scoped.push((
                index,
                hit.evidence([format!("{spam} spam, {ham} ham reports")]),
            ));
        }
    }

    if !input.authenticated() && burst_senders >= settings.burst_senders {
        output.hits.push(
            Hit::new(
                "CAMPAIGN_BURST",
                "near-identical unauthenticated messages arrive from many senders",
            )
            .evidence([format!("{burst_senders} unauthenticated senders")]),
        );
    }
    output.facts = Some(json!({
        "fingerprint": fingerprint.hex(),
        "shingles": fingerprint.shingles,
        "matches": matched.len(),
        "distance": matched.first().map(|c| simhash::distance(c.hash, fingerprint.hash)),
        "sightings": sightings,
        "senders": sketch_estimate(&senders),
        "burstSenders": burst_senders,
        "firstSeen": matched.iter().map(|c| c.first_seen).min(),
        "reports": decisions,
    }));
    output
}

/// The campaign analyzer (Io).
pub struct CampaignAnalyzer {
    data: Arc<dyn CampaignData>,
    clock: Clock,
}

impl CampaignAnalyzer {
    pub fn new(data: Arc<dyn CampaignData>) -> Self {
        Self::with_clock(data, system_clock())
    }

    pub fn with_clock(data: Arc<dyn CampaignData>, clock: Clock) -> Self {
        Self { data, clock }
    }
}

impl SpamAnalyzer for CampaignAnalyzer {
    fn name(&self) -> &'static str {
        catalog::CAMPAIGN
    }

    fn kind(&self) -> Kind {
        Kind::Io
    }

    fn analyze<'a>(&'a self, input: &'a Input) -> BoxFuture<'a, Result<Output, Failure>> {
        Box::pin(async move {
            let view = input.view.clone();
            let fingerprint = crate::engine::cpu(move || simhash::fingerprint(&view))
                .await
                .ok_or_else(|| Failure::Error("fingerprinting failed".into()))?;
            let Some(fingerprint) = fingerprint else {
                return Ok(Output {
                    facts: Some(json!({"fingerprint": null, "reason": "too little text"})),
                    ..Output::default()
                });
            };
            let now = (self.clock)();
            let query = query(input, &fingerprint);
            let candidates = self.data.candidates(&query).await.map_err(Failure::Error)?;
            let matched = matches(
                &fingerprint,
                &candidates,
                input.settings.campaign.max_distance,
            );
            let output = judge(input, &fingerprint, &matched, now);
            if input.purpose == Purpose::Delivery {
                self.data.sighting(Sighting {
                    copy: crate::reputation::copy_of(input),
                    target: matched.first().map_or(fingerprint.hash, |c| c.hash),
                    sender: sender_of(input),
                    authenticated: input.authenticated(),
                    at: now,
                });
            }
            Ok(output)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Envelope, Recipient};
    use crate::message::MessageView;
    use crate::settings::{Limits, Settings};
    use rp_antispam::AuthResults;
    use std::sync::Mutex;

    const NOW: i64 = 1_800_000_000;
    const TEXT: &str = "Congratulations, you have been selected to receive an exclusive \
        reward from our partners. To claim your prize simply reply with your full name, \
        your postal address and a phone number where our agents can reach you during \
        office hours. This offer is valid for a limited time only and cannot be combined \
        with other promotions.";

    #[test]
    fn sketches_merge_in_any_order_and_estimate_counts() {
        let a = [5, 1, 9];
        let b = [9, 2];
        assert_eq!(sketch_merge(&a, &b), [1, 2, 5, 9]);
        assert_eq!(sketch_merge(&b, &a), sketch_merge(&a, &b));
        // Many distinct hashes spread over the range: about right.
        let mut sketch = Vec::new();
        let mut x = 7u64;
        for _ in 0..10_000 {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            sketch = sketch_merge(&sketch, &[(x >> 32) as u32]);
        }
        let estimate = sketch_estimate(&sketch);
        assert!((7_000..13_000).contains(&estimate), "{estimate}");
        assert_eq!(sketch_estimate(&[1, 2, 3]), 3);
    }

    #[test]
    fn deltas_merge_in_any_order() {
        let one = Delta::one(10, false, NOW);
        let two = Delta::one(20, false, NOW + DAY);
        let three = Delta::one(30, true, NOW - DAY);
        let mut a = one.clone();
        a.merge(two.clone());
        a.merge(three.clone());
        let mut b = three;
        b.merge(two);
        b.merge(one);
        assert_eq!(a, b);
        assert_eq!(a.sightings, 3);
        assert_eq!(
            (a.burst_day, a.burst.as_slice()),
            (day(NOW + DAY), &[20][..])
        );
        assert_eq!(a.senders, [10, 20, 30]);
    }

    #[derive(Default)]
    struct FakeData {
        candidates: Vec<Candidate>,
        sightings: Mutex<Vec<Sighting>>,
    }

    impl CampaignData for FakeData {
        fn candidates<'a>(&'a self, _: &'a Query) -> BoxFuture<'a, Result<Vec<Candidate>, String>> {
            Box::pin(async move { Ok(self.candidates.clone()) })
        }
        fn sighting(&self, sighting: Sighting) {
            self.sightings.lock().unwrap().push(sighting);
        }
    }

    fn input(body: &str, authenticated: bool, extra: &str, settings: Settings) -> Input {
        let raw = format!("From: x@sender.test\r\nSubject: hi\r\n{extra}\r\n{body}\r\n");
        let recipient = |org: &str| Recipient {
            address: "u@ours.test".into(),
            domain: "ours.test".into(),
            account: Some("acct".into()),
            org: Some(org.into()),
        };
        Input {
            view: Arc::new(MessageView::parse(raw.as_bytes(), &Limits::default())),
            raw: Arc::new(raw.into_bytes()),
            envelope: Envelope {
                client_ip: Some("198.51.100.20".parse().unwrap()),
                recipients: vec![recipient("orgA"), recipient("orgB")],
                ..Envelope::default()
            },
            auth: AuthResults::temp_error(),
            authenticated_domain: authenticated.then(|| "sender.test".to_owned()),
            settings: Arc::new(settings),
            revision: 1,
            local_domains: Arc::new(vec![]),
            purpose: Purpose::Delivery,
        }
    }

    fn candidate(hash: u64, reports: Vec<(&str, u64, u64)>) -> Candidate {
        Candidate {
            hash,
            first_seen: NOW - DAY,
            last_seen: NOW,
            sightings: 40,
            senders: vec![1, 2],
            burst_day: 0,
            burst: vec![],
            all_spam: reports.iter().map(|r| r.1).sum(),
            all_ham: reports.iter().map(|r| r.2).sum(),
            reports: reports
                .into_iter()
                .map(|(o, s, h)| (o.to_owned(), s, h))
                .collect(),
        }
    }

    async fn run(candidates: Vec<Candidate>, input: &Input) -> (Output, Vec<Sighting>) {
        let data = Arc::new(FakeData {
            candidates,
            ..FakeData::default()
        });
        let analyzer = CampaignAnalyzer::with_clock(data.clone(), Arc::new(|| NOW));
        let output = analyzer.analyze(input).await.unwrap();
        let sightings = data.sightings.lock().unwrap().clone();
        (output, sightings)
    }

    fn scoped(output: &Output) -> Vec<(usize, &str)> {
        output
            .scoped
            .iter()
            .map(|(i, h)| (*i, h.rule.as_ref()))
            .collect()
    }

    #[tokio::test]
    async fn reports_count_for_their_own_organization_unless_shared() {
        let fp = simhash::fingerprint_text(TEXT).unwrap();
        let near = fp.hash ^ 0b101;
        let far = fp.hash ^ 0xffff_0000;
        let candidates = vec![
            candidate(near, vec![("orgA", 2, 0), ("", 1, 0), ("orgC", 9, 0)]),
            candidate(far, vec![("orgB", 50, 0)]),
        ];
        let input = input(TEXT, false, "", Settings::default());
        let (output, sightings) = run(candidates.clone(), &input).await;
        assert_eq!(scoped(&output), [(0, "CAMPAIGN_SPAM")]);
        assert_eq!(output.hits, []);
        assert_eq!(sightings.len(), 1);
        assert_eq!(sightings[0].target, near, "the nearest match is counted");
        assert!(!sightings[0].authenticated);
        assert_eq!(output.facts.as_ref().unwrap()["matches"], 1);

        let mut settings = Settings::default();
        settings.campaign.share_reports = true;
        let input = self::input(TEXT, false, "", settings);
        let (output, _) = run(candidates, &input).await;
        assert_eq!(
            scoped(&output),
            [(0, "CAMPAIGN_SPAM"), (1, "CAMPAIGN_SPAM")]
        );
    }

    #[tokio::test]
    async fn ham_reports_and_ties() {
        let fp = simhash::fingerprint_text(TEXT).unwrap();
        let input = input(TEXT, true, "", Settings::default());
        let (output, _) = run(
            vec![candidate(fp.hash, vec![("orgA", 3, 5), ("orgB", 4, 4)])],
            &input,
        )
        .await;
        assert_eq!(scoped(&output), [(0, "CAMPAIGN_HAM")]);
        let hit = &output.scoped[0].1;
        assert!((hit.factor - 5.0 / 8.0).abs() < 1e-9);
    }

    #[tokio::test]
    async fn repetition_alone_scores_nothing_and_bursts_spare_authenticated_lists() {
        let fp = simhash::fingerprint_text(TEXT).unwrap();
        let mut seen = candidate(fp.hash, vec![]);
        seen.sightings = 100_000;
        seen.senders = (0..64).collect();
        seen.burst_day = day(NOW) - 1;
        seen.burst = (0..30).collect();
        let unauthenticated = input(TEXT, false, "", Settings::default());
        let (output, _) = run(vec![seen.clone()], &unauthenticated).await;
        assert_eq!(scoped(&output), []);
        assert_eq!(output.hits.len(), 1);
        assert_eq!(output.hits[0].rule, "CAMPAIGN_BURST");
        let list = input(
            TEXT,
            true,
            "List-Id: <news.sender.test>\r\n",
            Settings::default(),
        );
        let (output, _) = run(vec![seen.clone()], &list).await;
        assert_eq!(output.hits, []);
        // Authenticated and personal: the copies' senders are claims.
        let personal = input(TEXT, true, "", Settings::default());
        let (output, _) = run(vec![seen.clone()], &personal).await;
        assert_eq!(output.hits, []);
        // A list header proves nothing without authentication.
        let unauthenticated_list = input(
            TEXT,
            false,
            "List-Id: <news.sender.test>\r\n",
            Settings::default(),
        );
        let (output, _) = run(vec![seen.clone()], &unauthenticated_list).await;
        assert_eq!(output.hits.len(), 1);
        // A burst two days old is over.
        seen.burst_day = day(NOW) - 2;
        let (output, _) = run(vec![seen], &unauthenticated).await;
        assert_eq!(output.hits, []);
    }

    #[tokio::test]
    async fn short_messages_and_tests_are_not_recorded() {
        let short = input("see you at 10", false, "", Settings::default());
        let (output, sightings) = run(vec![], &short).await;
        assert_eq!(
            output.facts.unwrap()["fingerprint"],
            serde_json::Value::Null
        );
        assert!(sightings.is_empty());
        let mut test = input(TEXT, false, "", Settings::default());
        test.purpose = Purpose::Test;
        let (_, sightings) = run(vec![], &test).await;
        assert!(sightings.is_empty());
    }
}
