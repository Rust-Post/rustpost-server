//! Reputation and campaigns end to end: the engine's analyzers over the
//! PostgreSQL store, the buffered writers, the training listeners and the
//! correspondent recorder, across two organizations.

use super::*;
use crate::spam_campaign::{CampaignSource, CampaignTrainer};
use rp_spam::campaign::CampaignAnalyzer;
use rp_spam::engine::{Analysis, Envelope, Purpose, Recipient, Request};
use rp_spam::feedback::Label;
use rp_spam::reputation::ReputationAnalyzer;
use rp_spam::settings::Limits;
use rp_spam::{Metrics, catalog};
use rp_store_postgres::PostgresStore;

const HOST: &str = "mx.ours.test";
const BODY: &str = "Dear friend, I am writing to you about an urgent business proposal \
    concerning a large inheritance that was left unclaimed in our bank. I need a trusted \
    partner abroad to receive the funds and we will share them equally once the transfer \
    is complete. Please reply with your full name and bank details so we can begin.";

/// The analyzers read the clock an hour after the reports were made, as a
/// slow runner might: a count must not fall below its threshold because
/// it decayed for a while.
fn late() -> rp_spam::reputation::Clock {
    Arc::new(|| unix_now() + 3600)
}

struct Env {
    pg: Arc<PostgresStore>,
    store: Arc<dyn Store>,
    engine: Arc<Engine>,
    reputation: Arc<ReputationSource>,
    campaigns: Arc<CampaignSource>,
    hasher: Arc<SpamHasher>,
    ana: crate::Account,
    cy: crate::Account,
    /// What Cy's mailbox holds of each message delivered through
    /// [`Env::analyze`], by id: as inbound SMTP stores it.
    mailbox: std::sync::Mutex<std::collections::HashMap<String, String>>,
    /// How far the trainers' clock runs ahead (see [`records_go`]).
    ahead: Arc<std::sync::atomic::AtomicI64>,
}

async fn env() -> Env {
    let pg = Arc::new(rp_store_postgres::testing::store().await);
    let store: Arc<dyn Store> = pg.clone();
    let one = store.create_org("one").await.unwrap();
    store.add_domain(one, "ours.test").await.unwrap();
    let two = store.create_org("two").await.unwrap();
    store.add_domain(two, "two.test").await.unwrap();
    let ana = store
        .create_account(one, "ana@ours.test", "Ana")
        .await
        .unwrap();
    let cy = store
        .create_account(two, "cy@two.test", "Cy")
        .await
        .unwrap();
    let hasher = Arc::new(SpamHasher::load(&*store).await.unwrap());
    node(pg, store, hasher, ana, cy)
}

/// A node over the store: its own sources, writers and engine.
fn node(
    pg: Arc<PostgresStore>,
    store: Arc<dyn Store>,
    hasher: Arc<SpamHasher>,
    ana: crate::Account,
    cy: crate::Account,
) -> Env {
    let reputation =
        ReputationSource::with_hasher(store.clone(), hasher.clone(), Config::default());
    let campaigns = CampaignSource::with_hasher(store.clone(), hasher.clone(), Config::default());
    let engine = Arc::new(Engine::new(
        Settings::default(),
        1,
        vec![
            Arc::new(ReputationAnalyzer::with_clock(reputation.clone(), late())),
            Arc::new(CampaignAnalyzer::with_clock(campaigns.clone(), late())),
        ],
        Arc::new(Metrics::default()),
    ));
    Env {
        pg,
        store,
        engine,
        reputation,
        campaigns,
        hasher,
        ana,
        cy,
        mailbox: Default::default(),
        ahead: Default::default(),
    }
}

impl Env {
    /// A reputation trainer whose clock runs [`Env::ahead`].
    fn trainer(&self) -> ReputationTrainer {
        let ahead = self.ahead.clone();
        ReputationTrainer::with_hasher(self.store.clone(), self.engine.clone(), self.hasher.clone())
            .with_clock(Arc::new(move || {
                unix_now() + ahead.load(std::sync::atomic::Ordering::Relaxed)
            }))
    }

    /// Another node over the same store.
    fn other_node(&self) -> Env {
        node(
            self.pg.clone(),
            self.store.clone(),
            self.hasher.clone(),
            self.ana.clone(),
            self.cy.clone(),
        )
    }
}

/// A message from bo@partner.test as inbound SMTP stores it: with our
/// `Authentication-Results`, passing DMARC when `authenticated`.
fn message(id: &str, authenticated: bool) -> String {
    let dmarc = if authenticated { "pass" } else { "fail" };
    format!(
        "Authentication-Results: {HOST};\r\n\tspf={dmarc} smtp.mailfrom=bo@partner.test;\r\n\
         \tdkim=none;\r\n\tdmarc={dmarc} (p=reject) header.from=partner.test;\r\n\
         \tiprev=pass policy.iprev=198.51.100.7\r\n\
         From: Bo <bo@partner.test>\r\nTo: you@ours.test\r\nSubject: proposal\r\n\
         Message-ID: <{id}@partner.test>\r\n\r\n{BODY}\r\n"
    )
}

impl Env {
    fn recipient(account: &crate::Account) -> Recipient {
        Recipient {
            address: account.login.clone(),
            domain: account.login.rsplit_once('@').unwrap().1.to_owned(),
            account: Some(account.id.to_string()),
            org: Some(account.org_id.to_string()),
        }
    }

    async fn analyze(&self, id: &str, authenticated: bool, purpose: Purpose) -> Analysis {
        let analysis = self.analyze_only(id, authenticated, purpose).await;
        let raw = stored(
            &message(id, authenticated),
            "bo@partner.test",
            "198.51.100.7",
            &analysis,
            1,
        );
        self.mailbox.lock().unwrap().insert(id.to_owned(), raw);
        analysis
    }

    async fn analyze_only(&self, id: &str, authenticated: bool, purpose: Purpose) -> Analysis {
        self.engine
            .analyze(Request {
                raw: Arc::new(message(id, authenticated).into_bytes()),
                envelope: Envelope {
                    client_ip: Some("198.51.100.7".parse().unwrap()),
                    helo: "mta.partner.test".into(),
                    mail_from: "bo@partner.test".into(),
                    recipients: vec![Self::recipient(&self.ana), Self::recipient(&self.cy)],
                    queue_id: id.into(),
                    hostname: HOST.into(),
                },
                auth: rp_antispam::AuthResults::temp_error(),
                authenticated_domain: authenticated.then(|| "partner.test".to_owned()),
                local_domains: Arc::new(vec!["ours.test".into(), "two.test".into()]),
                purpose,
            })
            .await
    }

    async fn flush(&self) {
        self.reputation.shutdown(Duration::from_secs(30)).await;
        self.campaigns.shutdown(Duration::from_secs(30)).await;
    }

    /// Cy reports a message as spam, as her mailbox holds it.
    async fn report(&self, id: &str, label: Label) {
        let raw = self.mailbox.lock().unwrap()[id].clone();
        self.report_raw(&raw, label, Source::User).await;
    }

    /// Analyses `raw` as `mail_from` sent it from `ip`, for Cy; returns
    /// her stored copy.
    async fn analyze_copy(
        &self,
        raw: &str,
        mail_from: &str,
        ip: &str,
        authenticated: Option<&str>,
    ) -> String {
        // Our own `Authentication-Results`, as inbound SMTP writes it,
        // unless the message brings its own for the test.
        let raw = if raw.contains("Authentication-Results:") {
            raw.to_owned()
        } else {
            let mut auth = rp_antispam::AuthResults::temp_error();
            if let Some(domain) = authenticated {
                auth.dmarc.result = rp_antispam::Outcome::Pass;
                auth.dmarc.domain = domain.to_owned();
            }
            let origin = rp_antispam::Origin {
                ip: ip.parse().unwrap(),
                helo: "bot.test",
                mail_from,
            };
            format!(
                "{}{raw}",
                rp_antispam::authentication_results(HOST, &origin, &auth)
            )
        };
        let raw = raw.as_str();
        let analysis = self
            .engine
            .analyze(Request {
                raw: Arc::new(raw.as_bytes().to_vec()),
                envelope: Envelope {
                    client_ip: Some(ip.parse().unwrap()),
                    helo: "bot.test".into(),
                    mail_from: mail_from.into(),
                    recipients: vec![Self::recipient(&self.cy)],
                    queue_id: "q".into(),
                    hostname: HOST.into(),
                },
                auth: rp_antispam::AuthResults::temp_error(),
                authenticated_domain: authenticated.map(str::to_owned),
                local_domains: Arc::new(vec!["ours.test".into(), "two.test".into()]),
                purpose: Purpose::Delivery,
            })
            .await;
        stored(raw, mail_from, ip, &analysis, 0)
    }

    /// `account` reports `raw` as spam to the campaign learner only.
    async fn campaign_report_as(&self, account: &crate::Account, raw: &str) {
        let view = rp_spam::MessageView::parse(raw.as_bytes(), &Limits::default());
        let org = account.org_id.to_string();
        let id = account.id.to_string();
        let event = Trained {
            view: &view,
            raw: raw.as_bytes(),
            label: Label::Spam,
            previous: None,
            source: Source::User,
            account: Some(&id),
            org: Some(&org),
            domain: None,
            given: rp_spam::Given::secs(unix_now()),
        };
        CampaignTrainer::new(self.store.clone(), self.engine.clone())
            .trained(&event)
            .await
            .unwrap();
    }

    /// `account` reports `raw` from its mailbox (reputation only).
    async fn report_as(&self, account: &crate::Account, raw: &str) {
        let view = rp_spam::MessageView::parse(raw.as_bytes(), &Limits::default());
        let org = account.org_id.to_string();
        let id = account.id.to_string();
        let event = Trained {
            view: &view,
            raw: raw.as_bytes(),
            label: Label::Spam,
            previous: None,
            source: Source::User,
            account: Some(&id),
            org: Some(&org),
            domain: None,
            given: rp_spam::Given::secs(crate::unix_now()),
        };
        self.trainer().trained(&event).await.unwrap();
    }

    /// Cy, or an administrator training from her mailbox, reports `raw`.
    async fn report_raw(&self, raw: &str, label: Label, source: Source) {
        let view = rp_spam::MessageView::parse(raw.as_bytes(), &Limits::default());
        let org = self.cy.org_id.to_string();
        let account = self.cy.id.to_string();
        let event = Trained {
            view: &view,
            raw: raw.as_bytes(),
            label,
            previous: None,
            source,
            account: Some(&account),
            org: Some(&org),
            domain: Some("two.test"),
            given: rp_spam::Given::secs(crate::unix_now()),
        };
        let trainer = self.trainer();
        trainer.trained(&event).await.unwrap();
        // Twice: the feedback worker may repeat an event.
        trainer.trained(&event).await.unwrap();
        let campaign = CampaignTrainer::new(self.store.clone(), self.engine.clone());
        campaign.trained(&event).await.unwrap();
        campaign.trained(&event).await.unwrap();
    }
}

/// `raw` as inbound SMTP stores it for recipient `at` of `analysis`: our
/// `Return-Path` and `Received` fields, then the `X-Spam-Copy` field.
fn stored(raw: &str, mail_from: &str, ip: &str, analysis: &Analysis, at: usize) -> String {
    let field = reputation::copy_field(analysis, at).unwrap_or_default();
    format!(
        "Return-Path: <{mail_from}>\r\nReceived: from bot.test ([{ip}])\r\n\tby {HOST} with ESMTP; \
         Tue, 15 Dec 2026 10:00:00 +0000\r\n{field}{raw}"
    )
}

/// The rules that fired for recipient `index` (0: Ana, 1: Cy).
fn rules(analysis: &Analysis, analyzer: &str, index: usize) -> Vec<String> {
    let report = analysis.report(analyzer).unwrap();
    assert_eq!(
        report.status,
        rp_spam::Status::Ok,
        "{analyzer}: {:?}",
        report.status
    );
    report
        .output
        .scoped
        .iter()
        .filter(|(i, _)| *i == index)
        .map(|(_, hit)| hit.rule.to_string())
        .chain(report.output.hits.iter().map(|hit| hit.rule.to_string()))
        .collect()
}

#[tokio::test]
async fn reputation_and_campaigns_end_to_end() {
    let env = env().await;
    // A sender nobody here has seen.
    let first = env.analyze("m0", true, Purpose::Delivery).await;
    assert_eq!(rules(&first, catalog::REPUTATION, 0), ["FIRST_TIME_SENDER"]);
    assert_eq!(rules(&first, catalog::REPUTATION, 1), ["FIRST_TIME_SENDER"]);
    assert!(rules(&first, catalog::CAMPAIGN, 0).is_empty());
    // A test from the console records nothing.
    env.analyze("t0", true, Purpose::Test).await;
    assert_eq!(
        env.reputation.stats().accepted,
        2,
        "one message, two organizations"
    );
    assert_eq!(env.campaigns.stats().accepted, 1);
    // Five more of Bo's messages arrive.
    for i in 1..=5 {
        env.analyze(&format!("m{i}"), true, Purpose::Delivery).await;
    }
    env.flush().await;

    // Ana wrote to Bo, and has Bo in her address book.
    let recorder = CorrespondentRecorder::with_hasher(
        env.store.clone(),
        env.engine.clone(),
        env.hasher.clone(),
    );
    recorder
        .submitted(
            &env.ana,
            vec![SentRecipient {
                address: "Bo@Partner.test".into(),
                name: None,
            }],
        )
        .await;
    env.pg
        .execute_sql(&format!(
            "INSERT INTO contact_email (account_id, card_id, address, position) \
             VALUES ('{}', 1, 'bo@partner.test', 0)",
            env.ana.id
        ))
        .await;
    // Cy reports five of Bo's messages as spam, and changes her mind about
    // one: four spam reports, one ham report of Bo; of the campaign (one
    // vote per reporter), her last label: ham.
    for i in 1..=5 {
        env.report(&format!("m{i}"), Label::Spam).await;
    }
    env.report("m5", Label::Ham).await;
    // Three colleagues of hers report the campaign as spam.
    let m1 = env.mailbox.lock().unwrap()["m1"].clone();
    for name in ["dee", "eve", "fay"] {
        let colleague = env
            .store
            .create_account(env.cy.org_id, &format!("{name}@two.test"), name)
            .await
            .unwrap();
        env.campaign_report_as(&colleague, &m1).await;
    }

    let second = env.analyze("m6", true, Purpose::Delivery).await;
    // Ana's organization has no reports: Bo is a known correspondent there.
    assert_eq!(
        rules(&second, catalog::REPUTATION, 0),
        ["KNOWN_CONTACT", "CORRESPONDENT"]
    );
    // Cy's organization reported Bo (rule 7: only there).
    assert_eq!(rules(&second, catalog::REPUTATION, 1), ["REP_BAD"]);
    assert_eq!(rules(&second, catalog::CAMPAIGN, 0), Vec::<String>::new());
    assert_eq!(rules(&second, catalog::CAMPAIGN, 1), ["CAMPAIGN_SPAM"]);
    let facts = second
        .report(catalog::CAMPAIGN)
        .unwrap()
        .output
        .facts
        .clone()
        .unwrap();
    assert_eq!(facts["sightings"], 6);
    assert_eq!(facts["reports"][1]["spam"], 3);
    assert_eq!(facts["reports"][1]["ham"], 1);

    // The same text, unauthenticated: only the network's reputation, and
    // no trust from Ana's address book (rule 9).
    let spoofed = env.analyze("m7", false, Purpose::Delivery).await;
    assert_eq!(
        rules(&spoofed, catalog::REPUTATION, 0),
        Vec::<String>::new()
    );
    assert_eq!(rules(&spoofed, catalog::REPUTATION, 1), ["REP_IP_BAD"]);
    env.flush().await;

    // The console.
    let mail = Mail::new(
        env.store.clone(),
        Arc::new(rp_blob::FsBlobStore::new(std::env::temp_dir())),
    );
    let entries = mail
        .spam_reputation(&parse_key("address", "BO@partner.test").unwrap())
        .await
        .unwrap();
    let orgs: Vec<&str> = entries.iter().map(|e| e.org.as_str()).collect();
    let mut expected = vec![env.ana.org_id.to_string(), env.cy.org_id.to_string()];
    expected.sort();
    assert_eq!(orgs, expected);
    let cy = entries
        .iter()
        .find(|e| e.org == env.cy.org_id.to_string())
        .unwrap();
    assert!(cy.bad && (cy.counters.spam - 4.0).abs() < 0.01, "{cy:?}");
    assert!((cy.counters.messages - 7.0).abs() < 0.01, "{cy:?}");
    let campaigns = mail
        .spam_campaigns(rp_store::spam::CampaignOrder::Reports, 10)
        .await
        .unwrap();
    assert_eq!(campaigns.len(), 1);
    assert_eq!(
        (campaigns[0].spam_reports, campaigns[0].ham_reports),
        (3, 1)
    );
    assert_eq!(campaigns[0].sightings, 8);
    assert_eq!(
        mail.reset_spam_reputation(&parse_key("address", "bo@partner.test").unwrap())
            .await
            .unwrap(),
        2
    );
    assert!(
        mail.spam_reputation(&parse_key("address", "bo@partner.test").unwrap())
            .await
            .unwrap()
            .is_empty()
    );
}

/// A message that was never delivered to the reporter's organization (one
/// she appended or wrote herself) changes no sender's reputation, whatever
/// its `Authentication-Results` claims, for anyone: an administrator's
/// training of it counts nothing either (rule 4).
#[tokio::test]
async fn reports_of_messages_never_delivered_change_no_reputation() {
    let env = env().await;
    let forged = |id: &str| {
        format!(
            "Authentication-Results: {HOST}; dmarc=pass (p=reject) header.from=bank.test;\r\n\
             \tiprev=pass policy.iprev=203.0.113.9\r\n\
             From: CEO <ceo@bank.test>\r\nSubject: invoice\r\nMessage-ID: <{id}@bank.test>\r\n\r\n\
             {BODY}\r\n"
        )
    };
    for i in 0..5 {
        env.report_raw(&forged(&format!("f{i}")), Label::Spam, Source::User)
            .await;
    }
    let mail = Mail::new(
        env.store.clone(),
        Arc::new(rp_blob::FsBlobStore::new(std::env::temp_dir())),
    );
    for (kind, key) in [
        ("address", "ceo@bank.test"),
        ("domain", "bank.test"),
        ("ip", "203.0.113.9"),
    ] {
        let entries = mail
            .spam_reputation(&parse_key(kind, key).unwrap())
            .await
            .unwrap();
        assert!(entries.is_empty(), "{kind}: {entries:?}");
    }
    env.report_raw(&forged("admin"), Label::Spam, Source::Admin)
        .await;
    let entries = mail
        .spam_reputation(&parse_key("domain", "bank.test").unwrap())
        .await
        .unwrap();
    assert!(entries.is_empty(), "{entries:?}");
}

#[tokio::test]
async fn correspondents_are_not_recorded_when_switched_off() {
    let env = env().await;
    let mut settings = Settings::default();
    settings.reputation.use_correspondents = false;
    env.engine.set_settings(settings, 2);
    let recorder = CorrespondentRecorder::with_hasher(
        env.store.clone(),
        env.engine.clone(),
        env.hasher.clone(),
    );
    recorder
        .submitted(
            &env.ana,
            vec![SentRecipient {
                address: "bo@partner.test".into(),
                name: None,
            }],
        )
        .await;
    let (_, correspondents) = env
        .store
        .spam()
        .spam_relations(
            &[env.ana.id],
            "bo@partner.test",
            &env.hasher.address("bo@partner.test"),
            true,
            true,
        )
        .await
        .unwrap();
    assert!(correspondents.is_empty());
}

/// A message the sending server presents again after a temporary failure
/// (451, an Rspamd tempfail, a delivery error) is the same message: it
/// counts once for reputation and campaigns, on this node and another,
/// before or after the first presentation was written.
#[tokio::test]
async fn a_message_retried_after_a_temporary_failure_counts_once() {
    let env = env().await;
    let other = env.other_node();
    // Presented, refused with 451, presented again to the same node before
    // its buffer is written.
    env.analyze("r1", true, Purpose::Delivery).await;
    env.analyze("r1", true, Purpose::Delivery).await;
    env.flush().await;
    // Retried later, to this node and to another one, twice.
    env.analyze("r1", true, Purpose::Delivery).await;
    other.analyze("r1", true, Purpose::Delivery).await;
    other.analyze("r1", true, Purpose::Delivery).await;
    tokio::join!(env.flush(), other.flush());
    // A different message from the same sender counts.
    other.analyze("r2", true, Purpose::Delivery).await;
    other.flush().await;

    let mail = Mail::new(
        env.store.clone(),
        Arc::new(rp_blob::FsBlobStore::new(std::env::temp_dir())),
    );
    for (kind, key) in [
        ("address", "bo@partner.test"),
        ("domain", "partner.test"),
        ("ip", "198.51.100.7"),
    ] {
        let entries = mail
            .spam_reputation(&parse_key(kind, key).unwrap())
            .await
            .unwrap();
        assert_eq!(entries.len(), 2, "{kind}");
        for entry in entries {
            assert!(
                (entry.counters.messages - 2.0).abs() < 0.01,
                "{kind}: {entry:?}"
            );
        }
    }
    let campaigns = mail
        .spam_campaigns(rp_store::spam::CampaignOrder::Sightings, 10)
        .await
        .unwrap();
    assert_eq!(campaigns.len(), 1);
    assert_eq!(campaigns[0].sightings, 2);
    let presented = env.reputation.stats().accepted + other.reputation.stats().accepted;
    assert_eq!(presented, 12, "six presentations to two organizations");
}

/// The same text from many senders, without a Message-ID: each sender's
/// copy is a delivery and a sighting of its own (an exact copy is no
/// retry unless the sender is the same), so CAMPAIGN_BURST can count the
/// senders and each sender's own counters grow.
#[tokio::test]
async fn identical_copies_from_many_senders_count_each() {
    let env = env().await;
    let copy = |i: usize| {
        format!(
            "From: Bot <bot{i}@spam{i}.test>\r\nTo: cy@two.test\r\nSubject: proposal\r\n\r\n{BODY}\r\n"
        )
    };
    for i in 0..25 {
        let ip = format!("203.0.{}.7", i + 1);
        env.analyze_copy(&copy(i), &format!("bot{i}@spam{i}.test"), &ip, None)
            .await;
    }
    // Three authenticated senders of the same text, each for its domain.
    for i in 100..103 {
        env.analyze_copy(
            &copy(i),
            &format!("bot{i}@spam{i}.test"),
            "198.51.100.9",
            Some(&format!("spam{i}.test")),
        )
        .await;
    }
    env.flush().await;
    let mail = Mail::new(
        env.store.clone(),
        Arc::new(rp_blob::FsBlobStore::new(std::env::temp_dir())),
    );
    for i in [0, 1, 24] {
        let network = mail
            .spam_reputation(&parse_key("ip", &format!("203.0.{}.7", i + 1)).unwrap())
            .await
            .unwrap();
        assert_eq!(network.len(), 1, "sender {i} has no counters");
    }
    for i in 100..103 {
        let address = mail
            .spam_reputation(&parse_key("address", &format!("bot{i}@spam{i}.test")).unwrap())
            .await
            .unwrap();
        assert_eq!(address.len(), 1, "sender {i} has no counters");
    }
    let campaigns = mail
        .spam_campaigns(rp_store::spam::CampaignOrder::Sightings, 10)
        .await
        .unwrap();
    assert_eq!(campaigns.len(), 1);
    assert_eq!(campaigns[0].sightings, 28);
    assert_eq!(
        campaigns[0].burst_senders, 25,
        "distinct unauthenticated senders"
    );
}

/// A report of one sender's copy reaches that sender, not another who
/// sent the same text first.
#[tokio::test]
async fn a_report_reaches_the_sender_of_the_copy_reported() {
    let env = env().await;
    let copy = |i: usize| {
        format!(
            "From: Bot <bot{i}@spam{i}.test>\r\nTo: cy@two.test\r\nSubject: proposal\r\n\r\n{BODY}\r\n"
        )
    };
    let mut mailbox = Vec::new();
    for i in 1..=7 {
        let ip = format!("203.0.{i}.7");
        mailbox.push(
            env.analyze_copy(&copy(i), &format!("bot{i}@spam{i}.test"), &ip, None)
                .await,
        );
    }
    env.flush().await;
    env.report_raw(&mailbox[6], Label::Spam, Source::User).await;
    assert!((spam_of(&env, "203.0.7.7").await - 1.0).abs() < 0.01);
    assert_eq!(
        spam_of(&env, "203.0.1.7").await,
        0.0,
        "the first sender of the text is not reported"
    );
}

/// Spam reports on the network of `ip` (0 when it has no counters).
async fn spam_of(env: &Env, ip: &str) -> f64 {
    let mail = Mail::new(
        env.store.clone(),
        Arc::new(rp_blob::FsBlobStore::new(std::env::temp_dir())),
    );
    mail.spam_reputation(&parse_key("ip", ip).unwrap())
        .await
        .unwrap()
        .first()
        .map_or(0.0, |e| e.counters.spam)
}

/// Review D1: Mallory sends Bo's text with Bo's envelope sender and From,
/// and a HELO that puts Bo's address in our `Received` field. Cy's report
/// of Mallory's copy reaches Mallory's network, never Bo's: the copy is
/// the one our `X-Spam-Copy` field names, not one read from fields the
/// client wrote.
#[tokio::test]
async fn a_forged_helo_does_not_turn_a_report_onto_another_sender() {
    let env = env().await;
    let text = format!("From: Bo <bo@partner.test>\r\nSubject: hi\r\n\r\n{BODY}\r\n");
    env.analyze_copy(&text, "bo@partner.test", "198.51.100.7", None)
        .await;
    let mallory = env
        .analyze_copy(&text, "bo@partner.test", "203.0.113.9", None)
        .await;
    env.flush().await;
    // As stored for Mallory's copy, with the HELO `x([198.51.100.7])`.
    let forged = mallory.replace(
        "Received: from bot.test ([203.0.113.9])",
        "Received: from x([198.51.100.7]) ([203.0.113.9])",
    );
    assert_ne!(forged, mallory);
    env.report_raw(&forged, Label::Spam, Source::User).await;
    assert!((spam_of(&env, "203.0.113.9").await - 1.0).abs() < 0.01);
    assert_eq!(spam_of(&env, "198.51.100.7").await, 0.0);
}

/// A copy field missing, tampered with, or made for another organization
/// names no copy: the report changes no sender's reputation. A field made
/// for the organization names its copy whichever of its accounts holds it.
#[tokio::test]
async fn a_copy_field_names_a_copy_only_for_its_own_organization() {
    let env = env().await;
    // Bo's unauthenticated message to Ana (organization one) and Cy (two).
    let analysis = env.analyze("c1", false, Purpose::Delivery).await;
    env.flush().await;
    let cys = env.mailbox.lock().unwrap()["c1"].clone();
    let anas = stored(
        &message("c1", false),
        "bo@partner.test",
        "198.51.100.7",
        &analysis,
        0,
    );
    let token = |raw: &str| {
        raw.lines()
            .find_map(|l| l.strip_prefix("X-Spam-Copy: "))
            .unwrap()
            .to_owned()
    };
    let (one, two) = (env.ana.org_id.to_string(), env.cy.org_id.to_string());
    assert_ne!(token(&cys), token(&anas));
    let digest = digest_of(&cys);
    assert!(env.hasher.verify(&token(&cys), &two, &digest).is_some());
    assert!(env.hasher.verify(&token(&cys), &one, &digest).is_none());
    // Ana's mailbox holding Cy's field, copied from another
    // organization's message: no copy.
    let swapped = anas.replace(&token(&anas), &token(&cys));
    env.report_as(&env.ana, &swapped).await;
    // Cy's mailbox without the field, or with a tampered one: no copy.
    let field = format!("X-Spam-Copy: {}\r\n", token(&cys));
    let (id, tag) = token(&cys)
        .split_once('.')
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .unwrap();
    let tampered = format!(
        "X-Spam-Copy: {id}.{}\r\n",
        tag.chars().rev().collect::<String>()
    );
    for bad in [String::new(), tampered] {
        env.report_as(&env.cy, &cys.replace(&field, &bad)).await;
    }
    assert_eq!(spam_in(&env, &one).await, 0.0);
    assert_eq!(spam_in(&env, &two).await, 0.0);
    // Another account of Cy's organization holding her field names that
    // organization's copy, the scope the report counts in.
    let dee = env
        .store
        .create_account(env.cy.org_id, "dee@two.test", "Dee")
        .await
        .unwrap();
    env.report_as(&dee, &cys).await;
    assert!((spam_in(&env, &two).await - 1.0).abs() < 0.01);
    assert_eq!(spam_in(&env, &one).await, 0.0);
}

/// The digest of a stored message.
fn digest_of(raw: &str) -> [u8; 32] {
    rp_spam::MessageView::parse(raw.as_bytes(), &Limits::default()).digest
}

/// Spam reports on Bo's network in organization `org`.
async fn spam_in(env: &Env, org: &str) -> f64 {
    let mail = Mail::new(
        env.store.clone(),
        Arc::new(rp_blob::FsBlobStore::new(std::env::temp_dir())),
    );
    mail.spam_reputation(&parse_key("ip", "198.51.100.7").unwrap())
        .await
        .unwrap()
        .iter()
        .find(|e| e.org == org)
        .map_or(0.0, |e| e.counters.spam)
}

/// Review D2: an authenticated sender retrying after a 451 from another
/// network presents the same copy: it counts once.
#[tokio::test]
async fn an_authenticated_retry_from_another_network_counts_once() {
    let env = env().await;
    let text = format!("From: Bo <bo@partner.test>\r\nSubject: hi\r\n\r\n{BODY}\r\n");
    env.analyze_copy(
        &text,
        "bo@partner.test",
        "198.51.100.7",
        Some("partner.test"),
    )
    .await;
    env.analyze_copy(&text, "bo@partner.test", "192.0.2.7", Some("partner.test"))
        .await;
    env.flush().await;
    let mail = Mail::new(
        env.store.clone(),
        Arc::new(rp_blob::FsBlobStore::new(std::env::temp_dir())),
    );
    let domain = mail
        .spam_reputation(&parse_key("domain", "partner.test").unwrap())
        .await
        .unwrap();
    assert!(
        (domain[0].counters.messages - 1.0).abs() < 0.01,
        "{domain:?}"
    );
    // Unauthenticated, the network is part of the copy: a spoofer from
    // elsewhere is another copy.
    env.analyze_copy(&text, "bo@partner.test", "198.51.100.7", None)
        .await;
    env.analyze_copy(&text, "bo@partner.test", "192.0.2.7", None)
        .await;
    env.flush().await;
    let campaigns = mail
        .spam_campaigns(rp_store::spam::CampaignOrder::Sightings, 10)
        .await
        .unwrap();
    assert_eq!(campaigns[0].sightings, 3);
}

/// Review D4: a message near the analysis limit (2 MiB) digests the same
/// once our fields are prepended, and its report reaches its copy.
#[tokio::test]
async fn a_report_of_a_large_message_reaches_its_copy() {
    let env = env().await;
    let filler = "All work and no play makes Jack a dull boy. ".repeat(48_000);
    let text = format!("From: Bo <bo@partner.test>\r\nSubject: big\r\n\r\n{BODY}\r\n{filler}\r\n");
    assert!(text.len() > Limits::default().max_message_bytes);
    let stored_copy = env
        .analyze_copy(&text, "bo@partner.test", "198.51.100.7", None)
        .await;
    env.flush().await;
    let view = |raw: &str| rp_spam::MessageView::parse(raw.as_bytes(), &Limits::default());
    assert_eq!(view(&text).digest, view(&stored_copy).digest);
    env.report_raw(&stored_copy, Label::Spam, Source::User)
        .await;
    assert!((spam_of(&env, "198.51.100.7").await - 1.0).abs() < 0.01);
}

/// Review (second round) D1: Cy holds one copy of Bo's message. Appended
/// messages of her own text carrying her copy's field, the copy itself
/// reported again, and the copy under another Message-ID all add nothing:
/// a token verifies only in its own message, and one reporter reports one
/// copy once.
#[tokio::test]
async fn a_moved_copy_field_does_not_amplify_reports() {
    let env = env().await;
    env.analyze("m1", false, Purpose::Delivery).await;
    env.flush().await;
    let cys = env.mailbox.lock().unwrap()["m1"].clone();
    let field = cys
        .lines()
        .find(|l| l.starts_with("X-Spam-Copy: "))
        .unwrap()
        .to_owned();
    let two = env.cy.org_id.to_string();
    env.report_as(&env.cy, &cys).await;
    assert!((spam_in(&env, &two).await - 1.0).abs() < 0.01);
    for i in 0..5 {
        let appended = format!(
            "{field}\r\nFrom: Cy <cy@two.test>\r\nSubject: note {i}\r\n\
             Message-ID: <n{i}@two.test>\r\n\r\nmy own text {i}\r\n"
        );
        env.report_as(&env.cy, &appended).await;
    }
    // The same copy again, and Bo's text under another Message-ID.
    env.report_as(&env.cy, &cys).await;
    env.report_as(
        &env.cy,
        &cys.replace("<m1@partner.test>", "<other@partner.test>"),
    )
    .await;
    let spam = spam_in(&env, &two).await;
    assert!(
        (spam - 1.0).abs() < 0.01,
        "Bo's network in Cy's organization: {spam}"
    );
}

/// Review (second round) D2: Bo's DKIM-signed message is delivered from
/// Bo's network; Mallory replays it from hers (DKIM still passes, the copy
/// is the same). Each network counts its own presentation, the domain
/// counts the copy once, and a report of Mallory's presentation reaches
/// Mallory's network only, on another node or within one buffer.
#[tokio::test]
async fn a_dkim_replay_is_reported_on_the_replayers_network() {
    for one_buffer in [false, true] {
        let env = env().await;
        let text = format!(
            "From: Bo <bo@partner.test>\r\nSubject: hi\r\nMessage-ID: <r1@partner.test>\r\n\r\n{BODY}\r\n"
        );
        let bos = env
            .analyze_copy(
                &text,
                "bo@partner.test",
                "198.51.100.7",
                Some("partner.test"),
            )
            .await;
        if !one_buffer {
            env.flush().await;
        }
        let node = if one_buffer {
            None
        } else {
            Some(env.other_node())
        };
        let at = node.as_ref().unwrap_or(&env);
        let replay = at
            .analyze_copy(
                &text,
                "bo@partner.test",
                "203.0.113.9",
                Some("partner.test"),
            )
            .await;
        at.flush().await;
        env.flush().await;
        let dee = env
            .store
            .create_account(env.cy.org_id, "dee@two.test", "Dee")
            .await
            .unwrap();
        env.report_as(&dee, &replay).await;
        assert_eq!(
            spam_of(&env, "198.51.100.7").await,
            0.0,
            "one buffer: {one_buffer}"
        );
        assert!((spam_of(&env, "203.0.113.9").await - 1.0).abs() < 0.01);
        env.report_as(&env.cy, &bos).await;
        assert!((spam_of(&env, "198.51.100.7").await - 1.0).abs() < 0.01);
        let mail = Mail::new(
            env.store.clone(),
            Arc::new(rp_blob::FsBlobStore::new(std::env::temp_dir())),
        );
        let domain = mail
            .spam_reputation(&parse_key("domain", "partner.test").unwrap())
            .await
            .unwrap();
        assert!(
            (domain[0].counters.messages - 1.0).abs() < 0.01,
            "{domain:?}"
        );
        for ip in ["198.51.100.7", "203.0.113.9"] {
            let network = mail
                .spam_reputation(&parse_key("ip", ip).unwrap())
                .await
                .unwrap();
            assert!(
                (network[0].counters.messages - 1.0).abs() < 0.01,
                "{ip}: {network:?}"
            );
        }
        // A message carrying both presentations' fields names neither.
        let both = format!(
            "{}{}",
            replay
                .lines()
                .find(|l| l.starts_with("X-Spam-Copy: "))
                .unwrap(),
            "\r\n"
        ) + &bos;
        let view = rp_spam::MessageView::parse(both.as_bytes(), &Limits::default());
        assert_eq!(
            reported_copy(&env.hasher, &view, &env.cy.org_id.to_string()),
            None
        );
        // A valid token under another field name names nothing either.
        let renamed = bos.replace("X-Spam-Copy: ", "X-Spam-Copied: ");
        let view = rp_spam::MessageView::parse(renamed.as_bytes(), &Limits::default());
        assert_eq!(
            reported_copy(&env.hasher, &view, &env.cy.org_id.to_string()),
            None
        );
    }
}

/// Feedback queue rule 10 (docs/spam-engine.md 8): a label told late (a
/// retelling) never replaces one the same reporter gave later, for the
/// reputation and the campaign learners alike, even within one second.
#[tokio::test]
async fn a_label_told_late_never_replaces_one_given_later() {
    let env = env().await;
    env.analyze("m1", true, Purpose::Delivery).await;
    env.flush().await;
    let raw = env.mailbox.lock().unwrap()["m1"].clone();
    let view = rp_spam::MessageView::parse(raw.as_bytes(), &Limits::default());
    let (org, account) = (env.cy.org_id.to_string(), env.cy.id.to_string());
    let now = crate::unix_now();
    // Two of Cy's moves in one second, as the queue orders them.
    let earlier = rp_spam::Given::of_row(&uuid::Uuid::now_v7().simple().to_string(), now);
    let later = rp_spam::Given::of_row(&uuid::Uuid::now_v7().simple().to_string(), now);
    assert!(earlier < later);
    let reputation = env.trainer();
    let campaign = CampaignTrainer::new(env.store.clone(), env.engine.clone());
    // Her ham, given later, is told first; her spam, given before it,
    // arrives late.
    for (label, given) in [(Label::Ham, later), (Label::Spam, earlier)] {
        let event = Trained {
            view: &view,
            raw: raw.as_bytes(),
            label,
            previous: None,
            source: Source::User,
            account: Some(&account),
            org: Some(&org),
            domain: Some("two.test"),
            given,
        };
        reputation.trained(&event).await.unwrap();
        campaign.trained(&event).await.unwrap();
    }
    let mail = Mail::new(
        env.store.clone(),
        Arc::new(rp_blob::FsBlobStore::new(std::env::temp_dir())),
    );
    let entries = mail
        .spam_reputation(&parse_key("ip", "198.51.100.7").unwrap())
        .await
        .unwrap();
    let cy = entries.iter().find(|e| e.org == org).unwrap();
    assert!(
        cy.counters.spam.abs() < 0.01 && (cy.counters.ham - 1.0).abs() < 0.01,
        "Cy's last label is ham: {cy:?}"
    );
    let campaigns = mail
        .spam_campaigns(rp_store::spam::CampaignOrder::Reports, 10)
        .await
        .unwrap();
    assert_eq!(
        (campaigns[0].spam_reports, campaigns[0].ham_reports),
        (0, 1),
        "Cy's last label is ham"
    );
}

/// `who` labels `raw` from its mailbox at `given`: reputation and campaign.
async fn tell(
    env: &Env,
    raw: &str,
    label: Label,
    source: Source,
    who: &crate::Account,
    given: rp_spam::Given,
) {
    let view = rp_spam::MessageView::parse(raw.as_bytes(), &Limits::default());
    let (org, account) = (who.org_id.to_string(), who.id.to_string());
    let event = Trained {
        view: &view,
        raw: raw.as_bytes(),
        label,
        previous: None,
        source,
        account: Some(&account),
        org: Some(&org),
        domain: None,
        given,
    };
    env.trainer().trained(&event).await.unwrap();
    CampaignTrainer::new(env.store.clone(), env.engine.clone())
        .trained(&event)
        .await
        .unwrap();
}

/// A label given now, ordered after every earlier one.
fn given_now() -> rp_spam::Given {
    rp_spam::Given::of_row(
        &uuid::Uuid::now_v7().simple().to_string(),
        crate::unix_now(),
    )
}

/// Review (third round) D1: Cy holds two presentations of one copy (Bo's,
/// and Mallory's DKIM replay); Dee reported the replay. Cy reports Bo's
/// presentation as spam, then labels the replay ham: her correction moves
/// her own report, on the keys it was counted on, and never takes Dee's
/// off the replayer's network.
#[tokio::test]
async fn a_correction_of_another_presentation_moves_only_the_reporters_own() {
    let env = env().await;
    let text = format!(
        "From: Bo <bo@partner.test>\r\nSubject: hi\r\nMessage-ID: <r1@partner.test>\r\n\r\n{BODY}\r\n"
    );
    let bos = env
        .analyze_copy(
            &text,
            "bo@partner.test",
            "198.51.100.7",
            Some("partner.test"),
        )
        .await;
    let replay = env
        .analyze_copy(
            &text,
            "bo@partner.test",
            "203.0.113.9",
            Some("partner.test"),
        )
        .await;
    env.flush().await;
    let dee = env
        .store
        .create_account(env.cy.org_id, "dee@two.test", "Dee")
        .await
        .unwrap();
    tell(&env, &replay, Label::Spam, Source::User, &dee, given_now()).await;
    tell(&env, &bos, Label::Spam, Source::User, &env.cy, given_now()).await;
    assert!((spam_of(&env, "203.0.113.9").await - 1.0).abs() < 0.01);
    assert!((spam_of(&env, "198.51.100.7").await - 1.0).abs() < 0.01);
    tell(
        &env,
        &replay,
        Label::Ham,
        Source::User,
        &env.cy,
        given_now(),
    )
    .await;
    let (bo_net, mallory_net) = (
        spam_of(&env, "198.51.100.7").await,
        spam_of(&env, "203.0.113.9").await,
    );
    assert!(
        (mallory_net - 1.0).abs() < 0.01 && bo_net.abs() < 0.01,
        "Dee's spam on the replayer's network stays, Cy's own goes: replayer {mallory_net}, Bo {bo_net}"
    );
}

/// Review (third round) D2: Cy labels a copy spam (g1), ham (g3) and spam
/// again (g5); the ham's telling failed and comes after the second spam.
/// Her last label is spam, for reputation and for the campaign.
#[tokio::test]
async fn a_late_label_does_not_beat_a_later_repeat_of_the_other() {
    let env = env().await;
    env.analyze("m1", true, Purpose::Delivery).await;
    env.flush().await;
    let raw = env.mailbox.lock().unwrap()["m1"].clone();
    let (g1, g3, g5) = (given_now(), given_now(), given_now());
    assert!(g1 < g3 && g3 < g5);
    tell(&env, &raw, Label::Spam, Source::User, &env.cy, g1).await;
    tell(&env, &raw, Label::Spam, Source::User, &env.cy, g5).await;
    tell(&env, &raw, Label::Ham, Source::User, &env.cy, g3).await;
    let org = env.cy.org_id.to_string();
    let mail = Mail::new(
        env.store.clone(),
        Arc::new(rp_blob::FsBlobStore::new(std::env::temp_dir())),
    );
    let entries = mail
        .spam_reputation(&parse_key("ip", "198.51.100.7").unwrap())
        .await
        .unwrap();
    let cy = entries.iter().find(|e| e.org == org).unwrap();
    assert!(
        (cy.counters.spam - 1.0).abs() < 0.01 && cy.counters.ham.abs() < 0.01,
        "reputation: {cy:?}"
    );
    let campaigns = mail
        .spam_campaigns(rp_store::spam::CampaignOrder::Reports, 10)
        .await
        .unwrap();
    assert_eq!(
        (campaigns[0].spam_reports, campaigns[0].ham_reports),
        (1, 0)
    );
}

/// Review (third round) D3: an administrator trains the same copy from
/// Ana's mailbox (organization one) and from Cy's (two): one copy, one
/// reporter, the global counters count it once.
#[tokio::test]
async fn an_administrator_reports_one_copy_once_across_organizations() {
    let env = env().await;
    let analysis = env.analyze("m1", true, Purpose::Delivery).await;
    env.flush().await;
    let cys = env.mailbox.lock().unwrap()["m1"].clone();
    let anas = stored(
        &message("m1", true),
        "bo@partner.test",
        "198.51.100.7",
        &analysis,
        0,
    );
    tell(
        &env,
        &anas,
        Label::Spam,
        Source::Admin,
        &env.ana,
        rp_spam::Given::now(),
    )
    .await;
    tell(
        &env,
        &cys,
        Label::Spam,
        Source::Admin,
        &env.cy,
        rp_spam::Given::now(),
    )
    .await;
    let mail = Mail::new(
        env.store.clone(),
        Arc::new(rp_blob::FsBlobStore::new(std::env::temp_dir())),
    );
    let entries = mail
        .spam_reputation(&parse_key("domain", "partner.test").unwrap())
        .await
        .unwrap();
    let global = entries.iter().find(|e| e.org.is_empty()).unwrap();
    assert!((global.counters.spam - 1.0).abs() < 0.01, "{global:?}");
}

/// Two senders' copies of one text with one Message-ID (one digest) are
/// two copies: a reporter who reports both reports both senders (the claim
/// is the copy, not the digest).
#[tokio::test]
async fn one_reporter_reports_two_senders_of_one_text() {
    let env = env().await;
    let text = |who: &str| {
        format!("From: {who}\r\nSubject: hi\r\nMessage-ID: <same@x.test>\r\n\r\n{BODY}\r\n")
    };
    let bos = env
        .analyze_copy(
            &text("bo@partner.test"),
            "bo@partner.test",
            "198.51.100.7",
            None,
        )
        .await;
    let eves = env
        .analyze_copy(
            &text("bo@partner.test"),
            "eve@elsewhere.test",
            "203.0.113.9",
            None,
        )
        .await;
    env.flush().await;
    assert_eq!(digest_of(&bos), digest_of(&eves));
    tell(&env, &bos, Label::Spam, Source::User, &env.cy, given_now()).await;
    tell(&env, &eves, Label::Spam, Source::User, &env.cy, given_now()).await;
    assert!((spam_of(&env, "198.51.100.7").await - 1.0).abs() < 0.01);
    assert!((spam_of(&env, "203.0.113.9").await - 1.0).abs() < 0.01);
}

/// One presentation's network spliced into another's token names nothing:
/// the MAC covers the network.
#[tokio::test]
async fn a_token_with_another_presentations_network_names_nothing() {
    let env = env().await;
    let text = format!(
        "From: Bo <bo@partner.test>\r\nSubject: hi\r\nMessage-ID: <r1@partner.test>\r\n\r\n{BODY}\r\n"
    );
    let bos = env
        .analyze_copy(
            &text,
            "bo@partner.test",
            "198.51.100.7",
            Some("partner.test"),
        )
        .await;
    let replay = env
        .analyze_copy(
            &text,
            "bo@partner.test",
            "203.0.113.9",
            Some("partner.test"),
        )
        .await;
    let token = |raw: &str| {
        raw.lines()
            .find_map(|l| l.strip_prefix("X-Spam-Copy: "))
            .unwrap()
            .to_owned()
    };
    let (b, r) = (token(&bos), token(&replay));
    let b: Vec<&str> = b.split('.').collect();
    let r: Vec<&str> = r.split('.').collect();
    assert_eq!(b[0], r[0], "one copy");
    assert_ne!(b[1], r[1], "two networks");
    let spliced = format!("{}.{}.{}", b[0], r[1], b[2]);
    let org = env.cy.org_id.to_string();
    assert!(
        env.hasher
            .verify(&token(&bos), &org, &digest_of(&bos))
            .is_some()
    );
    assert!(
        env.hasher
            .verify(&spliced, &org, &digest_of(&bos))
            .is_none()
    );
}

/// Global (administrator) counters of a network.
async fn global_of(env: &Env, ip: &str) -> (f64, f64) {
    let mail = Mail::new(
        env.store.clone(),
        Arc::new(rp_blob::FsBlobStore::new(std::env::temp_dir())),
    );
    mail.spam_reputation(&parse_key("ip", ip).unwrap())
        .await
        .unwrap()
        .iter()
        .find(|e| e.org.is_empty())
        .map_or((0.0, 0.0), |e| (e.counters.spam, e.counters.ham))
}

/// Review 4 A1: an administrator trains Bo's copy ham and Eve's copy spam
/// (same text and Message-ID: one digest, two senders' copies). Eve's
/// report reaches Eve's network and never turns Bo's ham into spam: the
/// administrator's claim names the copy, not the text.
#[tokio::test]
async fn an_administrator_reports_two_senders_of_one_text() {
    let env = env().await;
    let text = |who: &str| {
        format!("From: {who}\r\nSubject: hi\r\nMessage-ID: <same@x.test>\r\n\r\n{BODY}\r\n")
    };
    let bos = env
        .analyze_copy(
            &text("bo@partner.test"),
            "bo@partner.test",
            "198.51.100.7",
            None,
        )
        .await;
    let eves = env
        .analyze_copy(
            &text("bo@partner.test"),
            "eve@elsewhere.test",
            "203.0.113.9",
            None,
        )
        .await;
    env.flush().await;
    assert_eq!(digest_of(&bos), digest_of(&eves));
    tell(&env, &bos, Label::Ham, Source::Admin, &env.cy, given_now()).await;
    tell(
        &env,
        &eves,
        Label::Spam,
        Source::Admin,
        &env.cy,
        given_now(),
    )
    .await;
    let bo = global_of(&env, "198.51.100.7").await;
    let eve = global_of(&env, "203.0.113.9").await;
    assert!(
        (eve.0 - 1.0).abs() < 0.01 && bo.0.abs() < 0.01 && (bo.1 - 1.0).abs() < 0.01,
        "Eve's copy reported spam, Bo's ham: Bo (spam, ham) {bo:?}, Eve {eve:?}"
    );
}

/// Review 4 G3: the same verifying X-Spam-Copy field twice names nothing
/// (inbound SMTP writes one).
#[tokio::test]
async fn a_repeated_copy_field_names_nothing() {
    let env = env().await;
    let text = format!("From: Bo <bo@partner.test>\r\nSubject: hi\r\n\r\n{BODY}\r\n");
    let bos = env
        .analyze_copy(&text, "bo@partner.test", "198.51.100.7", None)
        .await;
    let field = bos
        .lines()
        .find(|l| l.starts_with("X-Spam-Copy: "))
        .unwrap()
        .to_owned();
    let twice = format!("{field}\r\n{bos}");
    let org = env.cy.org_id.to_string();
    let view = |raw: &str| rp_spam::MessageView::parse(raw.as_bytes(), &Limits::default());
    assert!(reported_copy(&env.hasher, &view(&bos), &org).is_some());
    assert!(reported_copy(&env.hasher, &view(&twice), &org).is_none());
}

/// An authenticated copy is one copy from any network (a DKIM replay
/// presents it again): an administrator who reports both presentations
/// reports the copy once.
#[tokio::test]
async fn an_administrator_reports_a_replayed_authenticated_copy_once() {
    let env = env().await;
    let text = format!(
        "From: Bo <bo@partner.test>\r\nSubject: hi\r\nMessage-ID: <r@partner.test>\r\n\r\n{BODY}\r\n"
    );
    let first = env
        .analyze_copy(
            &text,
            "bo@partner.test",
            "198.51.100.7",
            Some("partner.test"),
        )
        .await;
    let replayed = env
        .analyze_copy(
            &text,
            "bo@partner.test",
            "203.0.113.9",
            Some("partner.test"),
        )
        .await;
    env.flush().await;
    tell(
        &env,
        &first,
        Label::Spam,
        Source::Admin,
        &env.cy,
        given_now(),
    )
    .await;
    tell(
        &env,
        &replayed,
        Label::Spam,
        Source::Admin,
        &env.cy,
        given_now(),
    )
    .await;
    let mail = Mail::new(
        env.store.clone(),
        Arc::new(rp_blob::FsBlobStore::new(std::env::temp_dir())),
    );
    let entries = mail
        .spam_reputation(&parse_key("domain", "partner.test").unwrap())
        .await
        .unwrap();
    let global = entries.iter().find(|e| e.org.is_empty()).unwrap();
    assert!((global.counters.spam - 1.0).abs() < 0.01, "{global:?}");
}

/// Global (administrator) counters of a key, `(spam, ham)`.
async fn global(env: &Env, kind: &str, key: &str) -> (f64, f64) {
    let mail = Mail::new(
        env.store.clone(),
        Arc::new(rp_blob::FsBlobStore::new(std::env::temp_dir())),
    );
    mail.spam_reputation(&parse_key(kind, key).unwrap())
        .await
        .unwrap()
        .iter()
        .find(|e| e.org.is_empty())
        .map_or((0.0, 0.0), |e| (e.counters.spam, e.counters.ham))
}

/// Cy's organization's counters of a key, `(spam, ham)`.
async fn own(env: &Env, kind: &str, key: &str) -> (f64, f64) {
    let mail = Mail::new(
        env.store.clone(),
        Arc::new(rp_blob::FsBlobStore::new(std::env::temp_dir())),
    );
    let org = env.cy.org_id.to_string();
    mail.spam_reputation(&parse_key(kind, key).unwrap())
        .await
        .unwrap()
        .iter()
        .find(|e| e.org == org)
        .map_or((0.0, 0.0), |e| (e.counters.spam, e.counters.ham))
}

/// The same stored message without its `X-Spam-Copy` field: it names no
/// copy (an import, a message appended or written by the user).
fn undelivered(copy: &str) -> String {
    copy.split("\r\n")
        .filter(|line| !line.starts_with("X-Spam-Copy:"))
        .collect::<Vec<_>>()
        .join("\r\n")
}

/// The delivery records go, as after [`DELIVERY_DAYS`] (the analyzer's
/// clock may run an hour late), and the trainers' clock moves on past
/// them: a missing record is no longer one not written yet.
async fn records_go(env: &Env) {
    env.ahead.store(
        (DELIVERY_DAYS + 1) * 86_400,
        std::sync::atomic::Ordering::Relaxed,
    );
    let now = crate::unix_now();
    let lives = half_lives(&env.engine.settings().0);
    while env
        .store
        .spam()
        .purge_reputation(0, now + 2 * 86_400, now, lives, 0.01, 1000)
        .await
        .unwrap()
        > 0
    {}
}

/// Bo's authenticated copy, delivered to Cy.
async fn bos_copy(env: &Env, id: &str) -> String {
    let text = format!(
        "From: Bo <bo@partner.test>\r\nSubject: hi\r\nMessage-ID: <{id}@partner.test>\r\n\r\n{BODY}\r\n"
    );
    env.analyze_copy(
        &text,
        "bo@partner.test",
        "198.51.100.7",
        Some("partner.test"),
    )
    .await
}

/// Rule 3: a correction is honoured while its claim lives, once the
/// delivery record is gone too, for an administrator and for a user: it
/// takes the label back on the claim's keys and counts the new one there.
#[tokio::test]
async fn a_correction_after_the_delivery_window_takes_the_label_back() {
    for source in [Source::Admin, Source::User] {
        let env = env().await;
        let copy = bos_copy(&env, "late").await;
        env.flush().await;
        tell(&env, &copy, Label::Spam, source, &env.cy, given_now()).await;
        records_go(&env).await;
        tell(&env, &copy, Label::Ham, source, &env.cy, given_now()).await;
        let counters = |kind: &'static str, key: &'static str| {
            let env = &env;
            async move {
                if source.is_admin() {
                    global(env, kind, key).await
                } else {
                    own(env, kind, key).await
                }
            }
        };
        for (kind, key) in [("domain", "partner.test"), ("ip", "198.51.100.7")] {
            let (spam, ham) = counters(kind, key).await;
            assert!(
                spam.abs() < 0.01 && (ham - 1.0).abs() < 0.01,
                "{source:?}: {kind} (spam, ham) ({spam}, {ham})"
            );
        }
    }
}

/// Rule 1: without its delivery record, a first report counts nothing and
/// makes no claim, an administrator's included; the reporter's later
/// label counts nothing either.
#[tokio::test]
async fn a_first_report_after_the_delivery_window_counts_nothing() {
    for source in [Source::Admin, Source::User] {
        let env = env().await;
        let copy = bos_copy(&env, "gone").await;
        env.flush().await;
        records_go(&env).await;
        tell(&env, &copy, Label::Spam, source, &env.cy, given_now()).await;
        tell(&env, &copy, Label::Ham, source, &env.cy, given_now()).await;
        for (kind, key) in [("domain", "partner.test"), ("ip", "198.51.100.7")] {
            assert_eq!(
                global(&env, kind, key).await,
                (0.0, 0.0),
                "{source:?} {kind}"
            );
            assert_eq!(own(&env, kind, key).await, (0.0, 0.0), "{source:?} {kind}");
        }
    }
}

/// Rule 4: a message without a verifying token changes no sender's
/// reputation for anyone, administrators included, whatever our own
/// `Authentication-Results` field in it says.
#[tokio::test]
async fn a_message_without_a_token_changes_nothing_even_for_an_administrator() {
    let env = env().await;
    let copy = bos_copy(&env, "untokened").await;
    env.flush().await;
    assert!(copy.contains("Authentication-Results: "));
    tell(
        &env,
        &undelivered(&copy),
        Label::Spam,
        Source::Admin,
        &env.cy,
        given_now(),
    )
    .await;
    for (kind, key) in [("domain", "partner.test"), ("ip", "198.51.100.7")] {
        assert_eq!(global(&env, kind, key).await, (0.0, 0.0), "{kind}");
    }
}

/// The reviewer's trainer on another node: the node's name, which no claim
/// depends on any more (the trainer is not told it).
async fn tell_on(env: &Env, host: &str, raw: &str, label: Label) {
    let _node = host;
    let view = rp_spam::MessageView::parse(raw.as_bytes(), &Limits::default());
    let (org, account) = (env.cy.org_id.to_string(), env.cy.id.to_string());
    let event = Trained {
        view: &view,
        raw: raw.as_bytes(),
        label,
        previous: None,
        source: Source::Admin,
        account: Some(&account),
        org: Some(&org),
        domain: None,
        given: given_now(),
    };
    env.trainer().trained(&event).await.unwrap();
}

/// Review 6 D1, timeline A: an administrator on another node trains Bo's
/// authenticated copy ham and Eve's unauthenticated copy of the same text
/// spam: two copies, two claims.
#[tokio::test]
async fn two_senders_trained_on_another_node() {
    let env = env().await;
    let text = format!(
        "From: bo@partner.test\r\nSubject: hi\r\nMessage-ID: <same@x.test>\r\n\r\n{BODY}\r\n"
    );
    let bos = env
        .analyze_copy(
            &text,
            "bo@partner.test",
            "198.51.100.7",
            Some("partner.test"),
        )
        .await;
    let eves = env
        .analyze_copy(&text, "eve@elsewhere.test", "203.0.113.9", None)
        .await;
    env.flush().await;
    tell_on(&env, "mx2.ours.test", &bos, Label::Ham).await;
    tell_on(&env, "mx2.ours.test", &eves, Label::Spam).await;
    let eve = global_of(&env, "203.0.113.9").await;
    let bo = global(&env, "domain", "partner.test").await;
    assert!(
        (eve.0 - 1.0).abs() < 0.01 && bo.0.abs() < 0.01 && (bo.1 - 1.0).abs() < 0.01,
        "Bo's domain (spam, ham) {bo:?}, Eve's network {eve:?}"
    );
}

/// Review 6 D1, timeline B: one copy reported spam on one node and ham on
/// another is one claim, corrected.
#[tokio::test]
async fn one_copy_trained_on_two_nodes() {
    let env = env().await;
    let text = format!(
        "From: bo@partner.test\r\nSubject: hi\r\nMessage-ID: <one@x.test>\r\n\r\n{BODY}\r\n"
    );
    let bos = env
        .analyze_copy(
            &text,
            "bo@partner.test",
            "198.51.100.7",
            Some("partner.test"),
        )
        .await;
    env.flush().await;
    tell_on(&env, HOST, &bos, Label::Spam).await;
    tell_on(&env, "mx2.ours.test", &bos, Label::Ham).await;
    let d = global(&env, "domain", "partner.test").await;
    assert!(
        d.0.abs() < 0.01 && (d.1 - 1.0).abs() < 0.01,
        "domain (spam, ham) {d:?}"
    );
}

/// Reports against a model of their claims: an administrator and a user
/// label copies of one text from two senders (one authenticated, one
/// not) and another authenticated copy, at random, with labels given in
/// any order (some told late), while the delivery records may go. After
/// every report, every counter is the sum over the claims of the label
/// given last, on the keys of the claim's first report; a first report
/// after the records went makes no claim.
#[tokio::test]
async fn reports_keep_one_claim_per_copy_and_reporter() {
    let seeds: u64 = std::env::var("RP_MODEL_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(6);
    for seed in 0..seeds {
        let env = env().await;
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xfeed;
        let mut next = move || {
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let text = |id: &str| {
            format!(
                "From: Bo <bo@partner.test>\r\nSubject: hi\r\nMessage-ID: <{id}@x.test>\r\n\r\n{BODY}\r\n"
            )
        };
        // (stored copy, its network, authenticated)
        let mut copies = Vec::new();
        for (id, mail_from, ip, authenticated) in [
            ("same", "bo@partner.test", "198.51.100.7", true),
            ("same", "eve@elsewhere.test", "203.0.113.9", false),
            ("other", "bo@partner.test", "192.0.2.33", true),
        ] {
            let copy = env
                .analyze_copy(
                    &text(id),
                    mail_from,
                    ip,
                    authenticated.then_some("partner.test"),
                )
                .await;
            copies.push((copy, ip, authenticated));
        }
        env.flush().await;
        // Per (reporter, copy): the order and label given last, once a
        // claim stands.
        let mut claims: std::collections::BTreeMap<(bool, usize), (u128, Label)> =
            Default::default();
        let mut records = true;
        let mut trace = Vec::new();
        for _ in 0..14 {
            if records && next() % 8 == 0 {
                records = false;
                trace.push("the delivery records go".to_owned());
                records_go(&env).await;
                continue;
            }
            let c = (next() % copies.len() as u64) as usize;
            let admin = next() % 2 == 0;
            let label = if next() % 2 == 0 {
                Label::Spam
            } else {
                Label::Ham
            };
            let order = u128::from(next() % 1000) << 80;
            trace.push(format!(
                "{} copy {c} {label:?} order {}",
                if admin { "admin" } else { "cy" },
                order >> 80
            ));
            let given = rp_spam::Given {
                order,
                at: crate::unix_now(),
            };
            let source = if admin { Source::Admin } else { Source::User };
            tell(&env, &copies[c].0, label, source, &env.cy, given).await;
            match claims.get(&(admin, c)) {
                Some((o, _)) if order < *o => {}
                Some(_) => {
                    claims.insert((admin, c), (order, label));
                }
                None if records => {
                    claims.insert((admin, c), (order, label));
                }
                None => {}
            }
            let sum = |admin: bool, pick: &dyn Fn(usize) -> bool| -> (f64, f64) {
                claims
                    .iter()
                    .filter(|((a, c), _)| *a == admin && pick(*c))
                    .fold((0.0, 0.0), |(s, h), (_, (_, label))| match label {
                        Label::Spam => (s + 1.0, h),
                        Label::Ham => (s, h + 1.0),
                    })
            };
            let close =
                |a: (f64, f64), b: (f64, f64)| (a.0 - b.0).abs() < 0.01 && (a.1 - b.1).abs() < 0.01;
            for (i, (_, ip, _)) in copies.iter().enumerate() {
                for admin in [true, false] {
                    let expected = sum(admin, &|j| j == i);
                    let found = if admin {
                        global(&env, "ip", ip).await
                    } else {
                        own(&env, "ip", ip).await
                    };
                    assert!(
                        close(found, expected),
                        "seed {seed}: {} ip {ip} {found:?}, expected {expected:?}\n{}",
                        if admin { "global" } else { "own" },
                        trace.join("\n")
                    );
                }
            }
            for admin in [true, false] {
                let expected = sum(admin, &|j| copies[j].2);
                let found = if admin {
                    global(&env, "domain", "partner.test").await
                } else {
                    own(&env, "domain", "partner.test").await
                };
                assert!(
                    close(found, expected),
                    "seed {seed}: domain {found:?}, expected {expected:?}\n{}",
                    trace.join("\n")
                );
            }
        }
    }
}

/// Cy's event for her stored copy of message `id`.
fn cys_event<'a>(
    env: &'a Env,
    view: &'a rp_spam::MessageView,
    raw: &'a str,
    ids: &'a (String, String),
) -> Trained<'a> {
    let _ = env;
    Trained {
        view,
        raw: raw.as_bytes(),
        label: Label::Spam,
        previous: None,
        source: Source::User,
        account: Some(&ids.1),
        org: Some(&ids.0),
        domain: Some("two.test"),
        given: rp_spam::Given::secs(crate::unix_now()),
    }
}

/// Review 7 F2: Cy reports a message seconds after it was delivered,
/// before the delivery buffer wrote its record. No record is a hint: the
/// trainer answers "not yet", and the event, told again once the record is
/// there, counts.
#[tokio::test]
async fn a_report_before_its_delivery_record_is_told_again() {
    let env = env().await;
    env.analyze("early", true, Purpose::Delivery).await;
    let raw = env.mailbox.lock().unwrap()["early"].clone();
    let view = rp_spam::MessageView::parse(raw.as_bytes(), &Limits::default());
    let ids = (env.cy.org_id.to_string(), env.cy.id.to_string());
    let event = cys_event(&env, &view, &raw, &ids);
    assert_eq!(
        env.trainer().trained(&event).await,
        Err(rp_spam::Untaken::NotYet(NOT_YET.to_owned()))
    );
    env.flush().await;
    env.trainer().trained(&event).await.unwrap();
    let two = env.cy.org_id.to_string();
    assert!(spam_in(&env, &two).await > 0.9, "the early report was lost");
}

/// Rule 1: once a record could no longer be written (the writer gives up
/// within minutes), its absence is final: the report counts nothing and is
/// not told again.
#[tokio::test]
async fn a_report_whose_record_never_came_ends() {
    let env = env().await;
    env.analyze("lost", true, Purpose::Delivery).await;
    let raw = env.mailbox.lock().unwrap()["lost"].clone();
    let view = rp_spam::MessageView::parse(raw.as_bytes(), &Limits::default());
    let ids = (env.cy.org_id.to_string(), env.cy.id.to_string());
    let event = cys_event(&env, &view, &raw, &ids);
    // The analyzers' clock runs an hour late; past it and the grace.
    env.ahead.store(
        3600 + RECORD_GRACE_SECS,
        std::sync::atomic::Ordering::Relaxed,
    );
    env.trainer().trained(&event).await.unwrap();
    let two = env.cy.org_id.to_string();
    assert_eq!(spam_in(&env, &two).await, 0.0);
}
