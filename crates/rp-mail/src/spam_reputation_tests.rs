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
    }
}

impl Env {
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

    /// Cy reports a message as spam.
    async fn report(&self, id: &str, label: Label) {
        self.report_raw(&message(id, true), label, Source::User)
            .await;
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
        };
        let trainer = ReputationTrainer::with_hasher(
            self.store.clone(),
            self.engine.clone(),
            self.hasher.clone(),
            HOST,
        );
        trainer.trained(&event).await.unwrap();
        // Twice: the feedback worker may repeat an event.
        trainer.trained(&event).await.unwrap();
        let campaign = CampaignTrainer::new(self.store.clone(), self.engine.clone());
        campaign.trained(&event).await.unwrap();
        campaign.trained(&event).await.unwrap();
    }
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
    // one: four spam reports, one ham report.
    for i in 1..=5 {
        env.report(&format!("m{i}"), Label::Spam).await;
    }
    env.report("m5", Label::Ham).await;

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
    assert_eq!(facts["reports"][1]["spam"], 4);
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
        (4, 1)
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
/// its `Authentication-Results` claims; an administrator's training of it
/// falls back to that field.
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
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].org, "", "administrator training is global");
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
