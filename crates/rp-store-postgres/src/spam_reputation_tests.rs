//! Reputation counters, reports, correspondents and campaign fingerprints
//! against PostgreSQL: the SQL arithmetic agrees with `rp_spam`'s, a
//! message counts once however often it is presented, reports apply once,
//! and two nodes flushing at once lose nothing.

use crate::testing;
use rp_spam::campaign::{self, sketch_merge};
use rp_spam::reputation::{combine, decay, half_life_secs};
use rp_store::Store;
use rp_store::spam::{
    CampaignOrder, DeliveryRecord, HalfLives, ReportChange, SightingRecord, SpamReport,
};
use sqlx::AssertSqlSafe;
use std::sync::Arc;

const NOW: i64 = 1_800_000_000;
const DAY: i64 = 86_400;

fn half_lives() -> HalfLives {
    HalfLives {
        long: half_life_secs(30.0),
        short: half_life_secs(1.0),
    }
}

/// Message `message` delivered to `org` at `at`, counting for one address
/// key.
fn delivery(org: &str, key: &[u8], message: u32, at: i64) -> DeliveryRecord {
    DeliveryRecord {
        org: org.into(),
        copy: message.to_be_bytes().to_vec(),
        kind: "address".into(),
        key: key.to_vec(),
        at,
    }
}

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() <= 1e-9 * (1.0 + a.abs().max(b.abs()))
}

fn report(reporter: &str, digest: u8, org: &str, label: &str, at: i64) -> SpamReport {
    SpamReport {
        reporter: reporter.into(),
        digest: vec![digest; 32],
        org: org.into(),
        label: label.into(),
        at,
        // As rp_spam::Given::secs(at).key().
        order: ((u128::from(at as u64) * 1000) << 80)
            .to_be_bytes()
            .to_vec(),
    }
}

async fn counters(store: &dyn Store, org: &str, key: &[u8]) -> rp_store::spam::ReputationRecord {
    store
        .spam()
        .reputation(&[org.into()], &[("address".into(), key.to_vec())])
        .await
        .unwrap()
        .remove(0)
}

#[tokio::test]
async fn deliveries_decay_like_the_engine_and_count_once() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    // Out of order: the later message first.
    let one = [delivery("o", b"k", 1, NOW)];
    assert_eq!(spam.apply_deliveries(&one, hl).await.unwrap(), 1);
    let two = [delivery("o", b"k", 2, NOW - 10 * DAY)];
    assert_eq!(spam.apply_deliveries(&two, hl).await.unwrap(), 1);
    // The first message again: the sending server retried it after a
    // temporary failure, a day later, or a batch was sent again.
    assert_eq!(spam.apply_deliveries(&one, hl).await.unwrap(), 0);
    let again = [delivery("o", b"k", 1, NOW + DAY)];
    assert_eq!(spam.apply_deliveries(&again, hl).await.unwrap(), 0);
    let row = counters(&store as &dyn Store, "o", b"k").await;
    let expect = combine(1.0, NOW, 1.0, NOW - 10 * DAY, hl.long);
    assert!(close(row.messages, expect), "{} {expect}", row.messages);
    let expect_short = combine(1.0, NOW, 1.0, NOW - 10 * DAY, hl.short);
    assert!(
        close(row.short, expect_short),
        "{} {expect_short}",
        row.short
    );
    assert_eq!((row.first_seen, row.updated_at), (NOW - 10 * DAY, NOW));
    // The same message counts in another organization; another key is
    // another row.
    assert_eq!(
        spam.apply_deliveries(&[delivery("p", b"k", 1, NOW)], hl)
            .await
            .unwrap(),
        1
    );
    assert!(
        spam.reputation(&["o".into()], &[("address".into(), b"j".to_vec())])
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn the_sql_decay_is_the_engines() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    // Gaps around the edges; very old messages are 0. Several messages of
    // one key in one call add as they would one by one.
    let gaps = [0, 1, 3 * DAY, 30 * DAY, 61 * 30 * DAY];
    for (i, gap) in gaps.into_iter().enumerate() {
        let key = [i as u8];
        // Messages of their own: one already counted would not count again.
        let m = 10 * i as u32;
        let rows = [
            delivery("o", &key, m + 1, NOW + gap),
            delivery("o", &key, m + 2, NOW),
            delivery("o", &key, m + 3, NOW + gap / 2),
        ];
        spam.apply_deliveries(&rows, hl).await.unwrap();
        let row = counters(&store as &dyn Store, "o", &key).await;
        for (half_life, value) in [(hl.long, row.messages), (hl.short, row.short)] {
            let expect = 1.0 + decay(1.0, gap, half_life) + decay(1.0, gap - gap / 2, half_life);
            assert!(close(value, expect), "gap {gap}: {value} {expect}");
        }
        // And added to a row as of a later time.
        spam.apply_deliveries(&[delivery("o", &key, m + 4, NOW - gap)], hl)
            .await
            .unwrap();
        let later = counters(&store as &dyn Store, "o", &key).await;
        let expect = combine(row.messages, row.updated_at, 1.0, NOW - gap, hl.long);
        assert!(
            close(later.messages, expect),
            "gap {gap}: {} {expect}",
            later.messages
        );
        // And a newer one added to it.
        spam.apply_deliveries(&[delivery("o", &key, m + 5, NOW + 2 * gap)], hl)
            .await
            .unwrap();
        let newer = counters(&store as &dyn Store, "o", &key).await;
        for (half_life, before, after) in [
            (hl.long, later.messages, newer.messages),
            (hl.short, later.short, newer.short),
        ] {
            let expect = combine(before, later.updated_at, 1.0, NOW + 2 * gap, half_life);
            assert!(close(after, expect), "gap {gap}: {after} {expect}");
        }
    }
}

#[tokio::test]
async fn two_nodes_presenting_the_same_messages_count_each_once() {
    let store = testing::store().await;
    let other = store.reopen().await.unwrap();
    let nodes: [Arc<dyn Store>; 2] = [Arc::new(store), Arc::new(other)];
    let hl = half_lives();
    // 60 messages over five keys and two months, in batches of 6; both
    // nodes are presented every message (in opposite orders, so their
    // batches overlap differently) and flush at once.
    let messages: Vec<DeliveryRecord> = (0..60u32)
        .map(|m| {
            let at = NOW - i64::from((m * 7) % 60) * DAY;
            delivery("o", &[(m % 5) as u8], m, at)
        })
        .collect();
    let messages = Arc::new(messages);
    let mut tasks = Vec::new();
    for (n, node) in nodes.iter().enumerate() {
        let node = node.clone();
        let messages = messages.clone();
        tasks.push(tokio::spawn(async move {
            let mut order: Vec<DeliveryRecord> = messages.to_vec();
            if n == 1 {
                order.reverse();
            }
            let mut counted = 0;
            for batch in order.chunks(6) {
                // Two nodes updating the same rows may deadlock; the loser
                // sends the same batch again, as the writer does.
                loop {
                    match node.spam().apply_deliveries(batch, hl).await {
                        Ok(n) => {
                            counted += n;
                            break;
                        }
                        Err(_) => tokio::task::yield_now().await,
                    }
                }
            }
            counted
        }));
    }
    let mut counted = 0;
    for task in tasks {
        counted += task.await.unwrap();
    }
    assert_eq!(counted, 60, "each message counted by exactly one node");
    for k in 0..5u8 {
        let mut value = 0.0;
        let mut at = i64::MIN / 2;
        for m in messages.iter().filter(|m| m.key == [k]) {
            value = combine(value, at, 1.0, m.at, hl.long);
            at = at.max(m.at);
        }
        let stored = counters(&*nodes[0], "o", &[k]).await;
        assert!(
            close(stored.messages, value),
            "key {k}: {} {value}",
            stored.messages
        );
        assert_eq!(stored.updated_at, at);
    }
}

#[tokio::test]
async fn reports_apply_once_and_corrections_move_the_count() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    let keys = [
        ("address".to_owned(), b"a".to_vec()),
        ("ip".to_owned(), b"n".to_vec()),
    ];
    let first = report("acct1", 1, "o", "spam", NOW);
    assert_eq!(
        spam.report_reputation(&first, &keys, hl).await.unwrap(),
        Some(ReportChange::Added)
    );
    assert_eq!(
        spam.report_reputation(&first, &keys, hl).await.unwrap(),
        None
    );
    // Another user's report of the same message counts too.
    let second = report("acct2", 1, "o", "spam", NOW);
    assert_eq!(
        spam.report_reputation(&second, &keys, hl).await.unwrap(),
        Some(ReportChange::Added)
    );
    // The first user changes their mind.
    let undo = report("acct1", 1, "o", "ham", NOW);
    assert_eq!(
        spam.report_reputation(&undo, &keys, hl).await.unwrap(),
        Some(ReportChange::Corrected)
    );
    assert_eq!(
        spam.report_reputation(&undo, &keys, hl).await.unwrap(),
        None
    );
    let rows = spam
        .reputation(&["o".into(), "".into()], &keys)
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert!(close(row.spam, 1.0) && close(row.ham, 1.0), "{row:?}");
        assert_eq!(row.messages, 0.0);
    }
}

#[tokio::test]
async fn concurrent_identical_reports_count_once() {
    let store = Arc::new(testing::store().await);
    let keys = vec![("domain".to_owned(), b"d".to_vec())];
    let tasks: Vec<_> = (0..6)
        .map(|_| {
            let store = store.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                store
                    .spam()
                    .report_reputation(&report("acct", 9, "o", "spam", NOW), &keys, half_lives())
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut added = 0;
    for task in tasks {
        if task.await.unwrap().is_some() {
            added += 1;
        }
    }
    assert_eq!(added, 1);
    let row = &store.spam().reputation(&["o".into()], &keys).await.unwrap()[0];
    assert!(close(row.spam, 1.0));
}

#[tokio::test]
async fn relations_come_from_contacts_and_correspondents() {
    let store = testing::store().await;
    let org = store.create_org("o").await.unwrap();
    store.add_domain(org, "example.org").await.unwrap();
    let ana = store
        .create_account(org, "ana@example.org", "Ana")
        .await
        .unwrap();
    let bo = store
        .create_account(org, "bo@example.org", "Bo")
        .await
        .unwrap();
    let cy = store
        .create_account(org, "cy@example.org", "Cy")
        .await
        .unwrap();
    store
        .execute_sql(&format!(
            "INSERT INTO contact_email (account_id, card_id, address, position) \
             VALUES ('{}', 1, 'friend@partner.test', 0)",
            ana.id
        ))
        .await;
    let spam = store.spam();
    spam.record_correspondents(bo.id, &[b"friend".to_vec(), b"friend".to_vec()], NOW)
        .await
        .unwrap();
    spam.record_correspondents(bo.id, &[b"friend".to_vec()], NOW + 5)
        .await
        .unwrap();
    let accounts = [ana.id, bo.id, cy.id];
    let (contacts, correspondents) = spam
        .spam_relations(&accounts, "Friend@Partner.test", b"friend", true, true)
        .await
        .unwrap();
    assert_eq!(contacts, [ana.id]);
    assert_eq!(correspondents, [bo.id]);
    let (contacts, correspondents) = spam
        .spam_relations(&accounts, "friend@partner.test", b"friend", false, true)
        .await
        .unwrap();
    assert!(contacts.is_empty());
    assert_eq!(correspondents, [bo.id]);
    // Old correspondents go with the purge.
    let purged = spam
        .purge_reputation(NOW + 10, 0, NOW + 10, half_lives(), 1e-3, 100)
        .await
        .unwrap();
    assert_eq!(purged, 1);
    let (_, correspondents) = spam
        .spam_relations(&accounts, "friend@partner.test", b"friend", true, true)
        .await
        .unwrap();
    assert!(correspondents.is_empty());
}

#[tokio::test]
async fn lookups_resets_and_purges() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    spam.apply_deliveries(
        &[
            delivery("o1", b"k", 1, NOW - 400 * DAY),
            delivery("o2", b"k", 2, NOW),
            delivery("o1", b"j", 3, NOW),
        ],
        hl,
    )
    .await
    .unwrap();
    let entries = spam.reputation_entries("address", b"k").await.unwrap();
    assert_eq!(
        entries.iter().map(|e| e.org.as_str()).collect::<Vec<_>>(),
        ["o1", "o2"]
    );
    // The old, decayed row goes; the recent ones stay, and so do the
    // deliveries, which keep a message from counting twice.
    let purged = spam
        .purge_reputation(NOW - 30 * DAY, 0, NOW + 400 * DAY, hl, 0.01, 100)
        .await
        .unwrap();
    assert_eq!(purged, 1, "the counter row not updated since before");
    assert_eq!(
        spam.apply_deliveries(&[delivery("o2", b"k", 2, NOW)], hl)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        spam.reputation_entries("address", b"k")
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(spam.reset_reputation("address", b"k").await.unwrap(), 1);
    assert!(
        spam.reputation_entries("address", b"k")
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        spam.reputation_entries("address", b"j")
            .await
            .unwrap()
            .len(),
        1
    );
}

// --- campaigns ---------------------------------------------------------------

/// Message `message` of the campaign `hash`.
fn sighting(message: u32, hash: i64, sender: i64, authenticated: bool, at: i64) -> SightingRecord {
    SightingRecord {
        copy: message.to_be_bytes().to_vec(),
        hash,
        sender,
        authenticated,
        at,
    }
}

#[tokio::test]
async fn fingerprints_merge_like_the_engine() {
    let store = testing::store().await;
    let spam = store.spam();
    let hash = 0x1234_5678_9abc_def0u64 as i64;
    let negative = -0x0f0f_0000_0000_0001i64;
    let k = campaign::SKETCH as i64;
    // 100 messages from 80 senders over three days, a few per call, in
    // shuffled order; each presented twice.
    let mut expected = campaign::Delta::one(0, true, NOW);
    expected.sightings = 0;
    expected.senders.clear();
    let mut order: Vec<i64> = (0..100).collect();
    order.sort_by_key(|i| (i * 37) % 101);
    for i in order {
        let sender = (i % 80) * 1_000_003;
        let at = NOW + (i % 3) * DAY;
        let authenticated = i % 4 == 0;
        let one = campaign::Delta::one(sender as u32, authenticated, at);
        if expected.sightings == 0 {
            expected = one.clone();
        } else {
            rp_spam::buffer::Merge::merge(&mut expected, one);
        }
        let rows = [
            sighting(i as u32, hash, sender, authenticated, at),
            sighting(1000 + i as u32, negative, sender, true, at),
        ];
        assert_eq!(spam.apply_sightings(&rows, k).await.unwrap(), 2);
        assert_eq!(spam.apply_sightings(&rows, k).await.unwrap(), 0);
    }
    let found = spam.fingerprint_candidates(hash, &[], 10).await.unwrap();
    assert_eq!(found.len(), 1);
    let row = &found[0];
    assert_eq!(row.hash, hash);
    assert_eq!(row.sightings, 100);
    assert_eq!((row.first_seen, row.last_seen), (NOW, NOW + 2 * DAY));
    let senders: Vec<i64> = expected.senders.iter().map(|s| i64::from(*s)).collect();
    assert_eq!(row.senders, senders);
    assert_eq!(row.senders.len(), campaign::SKETCH);
    assert_eq!(row.burst_day, expected.burst_day);
    let burst: Vec<i64> = expected.burst.iter().map(|s| i64::from(*s)).collect();
    assert_eq!(row.burst, burst);
    assert_eq!(sketch_merge(&expected.senders, &[]).len(), campaign::SKETCH);
    // A negative BIGINT keeps its 64 bits.
    let found = spam
        .fingerprint_candidates(negative, &[], 10)
        .await
        .unwrap();
    assert_eq!(found[0].hash, negative);
    // A message presented again, at another time, changes nothing.
    let again = [sighting(1, hash, 1, false, NOW + 9 * DAY)];
    assert_eq!(spam.apply_sightings(&again, k).await.unwrap(), 0);
    let found = spam.fingerprint_candidates(hash, &[], 10).await.unwrap();
    assert_eq!(
        (found[0].sightings, found[0].last_seen),
        (100, NOW + 2 * DAY)
    );
    // Several messages of one campaign in one call merge as they would
    // one by one, the same message twice in one call counts once.
    let rows: Vec<SightingRecord> = (0..10)
        .map(|i| {
            sighting(
                2000 + i,
                99,
                i64::from(i % 3),
                i % 2 == 0,
                NOW + i64::from(i) * DAY,
            )
        })
        .chain([sighting(2000, 99, 7, false, NOW)])
        // Another campaign in the same call, with its own latest day.
        .chain([
            sighting(3000, 98, 5, false, NOW),
            sighting(3001, 98, 6, false, NOW),
        ])
        .collect();
    assert_eq!(spam.apply_sightings(&rows, k).await.unwrap(), 12);
    let other = &spam.fingerprint_candidates(98, &[], 1).await.unwrap()[0];
    assert_eq!(
        (other.burst_day, other.burst.clone()),
        (campaign::day(NOW), vec![5, 6])
    );
    let mut expected = campaign::Delta::one(0, true, NOW);
    for (i, row) in rows[..10].iter().enumerate() {
        let one = campaign::Delta::one(row.sender as u32, row.authenticated, row.at);
        if i == 0 {
            expected = one;
        } else {
            rp_spam::buffer::Merge::merge(&mut expected, one);
        }
    }
    let found = &spam.fingerprint_candidates(99, &[], 1).await.unwrap()[0];
    let as_i64 = |v: &[u32]| v.iter().map(|s| i64::from(*s)).collect::<Vec<_>>();
    assert_eq!(found.sightings, 10);
    assert_eq!(found.senders, as_i64(&expected.senders));
    assert_eq!(
        (found.burst_day, found.burst.clone()),
        (expected.burst_day, as_i64(&expected.burst))
    );
}

#[tokio::test]
async fn candidates_share_a_band_and_carry_their_organizations_reports() {
    let store = testing::store().await;
    let spam = store.spam();
    let hash = 0x0000_1111_2222_3333i64;
    let near = hash ^ 0b1011; // three bits off, in band 0
    let stranger = 0x7777_6666_5555_4444i64;
    spam.apply_sightings(
        &[
            sighting(1, hash, 1, false, NOW),
            sighting(2, stranger, 2, false, NOW),
        ],
        64,
    )
    .await
    .unwrap();
    // Reports of a near-identical message go to the stored fingerprint.
    for (reporter, org) in [("a1", "orgA"), ("a2", "orgA"), ("b1", "orgB")] {
        let change = spam
            .report_fingerprint(&report(reporter, 1, org, "spam", NOW), near, 3)
            .await
            .unwrap();
        assert_eq!(change, Some(ReportChange::Added));
    }
    assert_eq!(
        spam.report_fingerprint(&report("a1", 1, "orgA", "spam", NOW), near, 3)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        spam.report_fingerprint(&report("admin", 1, "", "spam", NOW), near, 3)
            .await
            .unwrap(),
        Some(ReportChange::Added)
    );
    // A correction goes where the first report went, even when a nearer
    // fingerprint exists by now.
    spam.apply_sightings(&[sighting(3, near, 1, false, NOW)], 64)
        .await
        .unwrap();
    assert_eq!(
        spam.report_fingerprint(&report("b1", 1, "orgB", "ham", NOW), near, 3)
            .await
            .unwrap(),
        Some(ReportChange::Corrected)
    );
    let found = spam
        .fingerprint_candidates(near, &["orgA".into(), "".into()], 10)
        .await
        .unwrap();
    let mut hashes: Vec<i64> = found.iter().map(|f| f.hash).collect();
    hashes.sort();
    assert_eq!(hashes, [hash, near]);
    let stored = found.iter().find(|f| f.hash == hash).unwrap();
    assert_eq!(
        stored.reports,
        [("".to_owned(), 1, 0), ("orgA".to_owned(), 2, 0)]
    );
    assert_eq!((stored.all_spam, stored.all_ham), (3, 1));
    let top = spam
        .top_fingerprints(CampaignOrder::Reports, 1)
        .await
        .unwrap();
    assert_eq!(top[0].hash, hash);
    assert!(top[0].reports.is_empty());
    let top = spam
        .top_fingerprints(CampaignOrder::Sightings, 5)
        .await
        .unwrap();
    assert_eq!(top.len(), 3);
    // A report of a campaign never seen makes its fingerprint.
    let fresh = 0x0123_0000_0000_0000i64;
    spam.report_fingerprint(&report("a1", 2, "orgA", "spam", NOW), fresh, 3)
        .await
        .unwrap();
    let found = spam
        .fingerprint_candidates(fresh, &["orgA".into()], 10)
        .await
        .unwrap();
    assert_eq!(found[0].reports, [("orgA".to_owned(), 1, 0)]);
    assert_eq!(found[0].sightings, 0);
    // Fingerprints not seen since go, with their reports.
    assert_eq!(spam.purge_fingerprints(NOW + 1, 100).await.unwrap(), 4);
    assert!(
        spam.top_fingerprints(CampaignOrder::Reports, 10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_correction_takes_back_the_first_label_as_it_decayed() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    let keys = [("address".to_owned(), b"a".to_vec())];
    // r1 and r2 report spam; two months (two half-lives) later r1 corrects
    // hers: what is taken back is her report as it decayed, a quarter.
    for reporter in ["r1", "r2"] {
        spam.report_reputation(&report(reporter, 1, "o", "spam", NOW), &keys, hl)
            .await
            .unwrap();
    }
    let later = NOW + 60 * DAY;
    // Mail arrived since: taking back an older label leaves it alone.
    let mail: Vec<DeliveryRecord> = (0..4)
        .map(|m| delivery("o", b"a", 900 + m, later))
        .collect();
    spam.apply_deliveries(&mail, hl).await.unwrap();
    spam.report_reputation(&report("r1", 1, "o", "ham", later), &keys, hl)
        .await
        .unwrap();
    let row = &spam.reputation(&["o".into()], &keys).await.unwrap()[0];
    assert!(close(row.messages, 4.0), "{row:?}");
    assert!(close(row.spam, 0.25), "{row:?}");
    assert!(close(row.ham, 1.0), "{row:?}");
    // A reset removes the key from the claims counted on it, and a claim
    // left with no key goes: r2's report after it is a first one, and
    // nothing negative is left behind to swallow later reports.
    spam.reset_reputation("address", b"a").await.unwrap();
    spam.report_reputation(&report("r3", 3, "o", "ham", later), &keys, hl)
        .await
        .unwrap();
    spam.report_reputation(&report("r2", 1, "o", "ham", later), &keys, hl)
        .await
        .unwrap();
    spam.report_reputation(&report("r4", 4, "o", "spam", later), &keys, hl)
        .await
        .unwrap();
    let row = &spam.reputation(&["o".into()], &keys).await.unwrap()[0];
    assert!(close(row.spam, 1.0) && close(row.ham, 2.0), "{row:?}");
}

#[tokio::test]
async fn concurrent_corrections_move_one_count() {
    let store = Arc::new(testing::store().await);
    let keys = vec![("address".to_owned(), b"c".to_vec())];
    store
        .spam()
        .report_reputation(&report("r", 4, "o", "spam", NOW), &keys, half_lives())
        .await
        .unwrap();
    // The same user flips the label from several sessions at once.
    let tasks: Vec<_> = (0..8)
        .map(|i| {
            let store = store.clone();
            let keys = keys.clone();
            let label = if i % 2 == 0 { "ham" } else { "spam" };
            tokio::spawn(async move {
                store
                    .spam()
                    .report_reputation(&report("r", 4, "o", label, NOW), &keys, half_lives())
                    .await
                    .unwrap()
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
    let row = &store.spam().reputation(&["o".into()], &keys).await.unwrap()[0];
    assert!(close(row.spam + row.ham, 1.0), "{row:?}");
    assert!(close(row.spam, 0.0) || close(row.spam, 1.0), "{row:?}");
}

#[tokio::test]
async fn deliveries_remember_their_keys_once_per_organization() {
    let store = testing::store().await;
    let spam = store.spam();
    let row = |org: &str, digest: u8, kind: &str, key: u8, at: i64| DeliveryRecord {
        org: org.into(),
        copy: vec![digest; 16],
        kind: kind.into(),
        key: vec![key; 16],
        at,
    };
    let hl = half_lives();
    let first = [
        row("o", 1, "address", 1, NOW),
        row("o", 1, "ip", 2, NOW),
        row("p", 1, "ip", 2, NOW),
    ];
    assert_eq!(spam.apply_deliveries(&first, hl).await.unwrap(), 3);
    assert_eq!(spam.apply_deliveries(&first, hl).await.unwrap(), 0);
    // The copy presented again later, from the same network: nothing.
    // From another network (a DKIM-signed copy replayed): its address
    // counts nothing, the new network counts for itself.
    let again = [
        row("o", 1, "address", 1, NOW + 5),
        row("o", 1, "ip", 2, NOW + 5),
    ];
    assert_eq!(spam.apply_deliveries(&again, hl).await.unwrap(), 0);
    let replay = [
        row("o", 1, "address", 1, NOW + 9),
        row("o", 1, "ip", 3, NOW + 9),
    ];
    assert_eq!(spam.apply_deliveries(&replay, hl).await.unwrap(), 1);
    assert_eq!(
        spam.delivery_keys("o", &[1; 16]).await.unwrap(),
        Some(vec![
            ("address".to_owned(), vec![1; 16]),
            ("ip".to_owned(), vec![2; 16]),
            ("ip".to_owned(), vec![3; 16]),
        ])
    );
    assert_eq!(
        spam.delivery_keys("p", &[1; 16]).await.unwrap(),
        Some(vec![("ip".to_owned(), vec![2; 16])])
    );
    assert_eq!(spam.delivery_keys("q", &[1; 16]).await.unwrap(), None);
    assert_eq!(spam.delivery_keys("o", &[2; 16]).await.unwrap(), None);
    spam.apply_sightings(&[sighting(5, 42, 1, false, NOW)], 64)
        .await
        .unwrap();
    let purged = spam
        .purge_reputation(0, NOW + 1, NOW, hl, 0.01, 100)
        .await
        .unwrap();
    assert_eq!(purged, 2, "p's delivery, one campaign sighting");
    // The replay came after the cut-off: the copy's records stay together.
    assert_eq!(
        spam.delivery_keys("o", &[1; 16]).await.unwrap(),
        Some(vec![
            ("address".to_owned(), vec![1; 16]),
            ("ip".to_owned(), vec![2; 16]),
            ("ip".to_owned(), vec![3; 16]),
        ])
    );
    assert_eq!(spam.delivery_keys("p", &[1; 16]).await.unwrap(), None);
    // Past the window, the message would count again.
    assert_eq!(
        spam.apply_sightings(&[sighting(5, 42, 1, false, NOW)], 64)
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn candidates_come_nearest_first_and_reports_choose_as_lookups_do() {
    let store = testing::store().await;
    let spam = store.spam();
    let h = 0x0123_4567_89ab_cdefu64 as i64;
    // Two fingerprints at distance 1: the smaller as an unsigned number
    // is the one both the analyzer and a report choose.
    let a = h ^ 1;
    let b = h ^ i64::MIN;
    spam.apply_sightings(
        &[
            sighting(10, b, 1, true, NOW + 10),
            sighting(11, a, 1, true, NOW),
        ],
        64,
    )
    .await
    .unwrap();
    // A flood of newer fingerprints sharing a band, farther away.
    let decoys: Vec<SightingRecord> = (0..300i64)
        .map(|i| {
            sighting(
                100 + i as u32,
                (h & 0xffff) | ((i + 1) << 20),
                1,
                false,
                NOW + 100,
            )
        })
        .collect();
    spam.apply_sightings(&decoys, 64).await.unwrap();
    let found = spam
        .fingerprint_candidates(h, &[], rp_store::spam::FINGERPRINT_CANDIDATES)
        .await
        .unwrap();
    assert_eq!(found.len(), rp_store::spam::FINGERPRINT_CANDIDATES as usize);
    assert_eq!((found[0].hash, found[1].hash), (a, b));
    spam.report_fingerprint(&report("u", 1, "o", "spam", NOW), h, 3)
        .await
        .unwrap();
    let found = spam
        .fingerprint_candidates(h, &["o".into()], 2)
        .await
        .unwrap();
    assert_eq!(found[0].reports, [("o".to_owned(), 1, 0)]);
    assert!(found[1].reports.is_empty());
}

#[tokio::test]
async fn a_first_insert_keeps_the_sketch_bounded_and_sorted() {
    let store = testing::store().await;
    let spam = store.spam();
    let rows: Vec<SightingRecord> = (0..100)
        .rev()
        .map(|i| sighting(200 + i as u32, 77, i, false, NOW))
        .collect();
    spam.apply_sightings(&rows, 64).await.unwrap();
    let found = spam.fingerprint_candidates(77, &[], 1).await.unwrap();
    let expected: Vec<i64> = (0..64).collect();
    assert_eq!(found[0].senders, expected);
    assert_eq!(found[0].burst, expected);
}

#[tokio::test]
async fn a_report_decays_the_counters_it_finds() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    spam.apply_deliveries(&[delivery("o", b"r", 1, NOW)], hl)
        .await
        .unwrap();
    let keys = [("address".to_owned(), b"r".to_vec())];
    spam.report_reputation(&report("u", 1, "o", "spam", NOW + DAY), &keys, hl)
        .await
        .unwrap();
    let row = counters(&store as &dyn Store, "o", b"r").await;
    assert_eq!(row.updated_at, NOW + DAY);
    assert!(close(row.short, 0.5), "{row:?}");
    assert!(close(row.messages, decay(1.0, DAY, hl.long)), "{row:?}");
    assert!(close(row.spam, 1.0), "{row:?}");
}

#[tokio::test]
async fn one_reporter_reports_one_campaign_once() {
    let store = testing::store().await;
    let spam = store.spam();
    let hash = 0x0000_4444_5555_6666i64;
    spam.apply_sightings(&[sighting(1, hash, 1, false, NOW)], 64)
        .await
        .unwrap();
    // Five messages of the campaign (five digests), one reporter.
    for digest in 1..=5 {
        let change = spam
            .report_fingerprint(&report("u", digest, "o", "spam", NOW), hash ^ 1, 3)
            .await
            .unwrap();
        assert_eq!(change.is_some(), digest == 1, "message {digest}");
    }
    // Another reporter counts; the first changes their mind once.
    spam.report_fingerprint(&report("v", 9, "o", "spam", NOW), hash, 3)
        .await
        .unwrap();
    assert_eq!(
        spam.report_fingerprint(&report("u", 3, "o", "ham", NOW + 1), hash, 3)
            .await
            .unwrap(),
        Some(ReportChange::Corrected)
    );
    let found = &spam
        .fingerprint_candidates(hash, &["o".into()], 1)
        .await
        .unwrap()[0];
    assert_eq!(found.reports, [("o".to_owned(), 1, 1)]);
}

/// A correction is applied to the keys the claim was counted on, never to
/// the keys of the report that corrects it (another presentation of the
/// copy, another network).
#[tokio::test]
async fn a_correction_moves_the_claim_on_its_stored_keys() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    let first = [("ip".to_owned(), b"n1".to_vec())];
    let other = [("ip".to_owned(), b"n2".to_vec())];
    // Another reporter's spam on the second network.
    spam.report_reputation(&report("dee", 1, "o", "spam", NOW), &other, hl)
        .await
        .unwrap();
    spam.report_reputation(&report("cy", 1, "o", "spam", NOW), &first, hl)
        .await
        .unwrap();
    let ham = report("cy", 1, "o", "ham", NOW + 1);
    assert_eq!(
        spam.report_reputation(&ham, &other, hl).await.unwrap(),
        Some(ReportChange::Corrected)
    );
    let n1 = &spam.reputation(&["o".into()], &first).await.unwrap()[0];
    let n2 = &spam.reputation(&["o".into()], &other).await.unwrap()[0];
    assert!(close(n1.spam, 0.0) && close(n1.ham, 1.0), "{n1:?}");
    assert!(close(n2.spam, 1.0) && close(n2.ham, 0.0), "{n2:?}");
}

/// Review 4 E1: a campaign's fingerprint is purged with its report counts
/// and the claims that counted them. When the campaign comes back, its
/// reporter's spam is a first report again: the counts equal the sum over
/// the claims (1 spam).
#[tokio::test]
async fn a_purged_fingerprint_takes_its_claims() {
    let store = testing::store().await;
    let spam = store.spam();
    let hash = 0x0000_4444_5555_6666i64;
    spam.apply_sightings(&[sighting(1, hash, 1, false, NOW)], 64)
        .await
        .unwrap();
    spam.report_fingerprint(&report("u", 1, "o", "spam", NOW), hash, 3)
        .await
        .unwrap();
    assert_eq!(
        spam.purge_fingerprints(NOW + 31 * DAY, 100).await.unwrap(),
        1
    );
    let back = NOW + 40 * DAY;
    spam.apply_sightings(&[sighting(2, hash, 1, false, back)], 64)
        .await
        .unwrap();
    let change = spam
        .report_fingerprint(&report("u", 2, "o", "spam", back), hash, 3)
        .await
        .unwrap();
    let found = &spam
        .fingerprint_candidates(hash, &["o".into()], 1)
        .await
        .unwrap()[0];
    assert_eq!(
        found.reports,
        [("o".to_owned(), 1, 0)],
        "u's claim is spam, the campaign shows {:?} (change {change:?})",
        found.reports
    );
}

/// Review 4 E2: a campaign claim never goes by age while its fingerprint
/// exists (campaign counts do not decay). Its reporter's ham after the
/// daily purge is a correction: one reporter, ham 1, never spam 1 and
/// ham 1.
#[tokio::test]
async fn campaign_claims_never_go_by_age() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    let hash = 0x0000_4444_5555_6666i64;
    spam.apply_sightings(&[sighting(1, hash, 1, false, NOW)], 64)
        .await
        .unwrap();
    spam.report_fingerprint(&report("u", 1, "o", "spam", NOW), hash, 3)
        .await
        .unwrap();
    // Repeated later: rule 2, only the order moves.
    spam.report_fingerprint(&report("u", 2, "o", "spam", NOW + 300 * DAY), hash, 3)
        .await
        .unwrap();
    let late = NOW + 401 * DAY;
    spam.apply_sightings(&[sighting(2, hash, 1, false, late)], 64)
        .await
        .unwrap();
    spam.purge_reputation(late - 400 * DAY, late - 30 * DAY, late, hl, 0.01, 100)
        .await
        .unwrap();
    spam.report_fingerprint(&report("u", 3, "o", "ham", late + 1), hash, 3)
        .await
        .unwrap();
    let found = &spam
        .fingerprint_candidates(hash, &["o".into()], 1)
        .await
        .unwrap()[0];
    assert_eq!(
        found.reports,
        [("o".to_owned(), 0, 1)],
        "one reporter, last label ham"
    );
}

/// A reputation claim stays while what it counted is not negligible, and
/// goes with it: a correction within that time takes the label back, one
/// after it counts alone.
#[tokio::test]
async fn a_reputation_claim_lives_as_long_as_what_it_counted() {
    let store = testing::store().await;
    let spam = store.spam();
    // A long half-life: after 400 days a third of the spam is left.
    let hl = HalfLives {
        long: half_life_secs(250.0),
        short: half_life_secs(2.0),
    };
    let keys = [("address".to_owned(), b"l".to_vec())];
    spam.report_reputation(&report("r", 1, "o", "spam", NOW), &keys, hl)
        .await
        .unwrap();
    let late = NOW + 401 * DAY;
    spam.purge_reputation(late - 400 * DAY, late - 30 * DAY, late, hl, 0.01, 100)
        .await
        .unwrap();
    assert_eq!(
        spam.report_reputation(&report("r", 1, "o", "ham", late), &keys, hl)
            .await
            .unwrap(),
        Some(ReportChange::Corrected),
        "the claim still stands for a third of a message"
    );
    let row = &spam.reputation(&["o".into()], &keys).await.unwrap()[0];
    assert!(close(row.spam, 0.0) && close(row.ham, 1.0), "{row:?}");
    // With the default half-life, 400 days leave nothing of it: the claim
    // goes, and so would the counters.
    let short = half_lives();
    let other = [("address".to_owned(), b"m".to_vec())];
    spam.report_reputation(&report("r", 2, "o", "spam", NOW), &other, short)
        .await
        .unwrap();
    spam.purge_reputation(late - 400 * DAY, late - 30 * DAY, late, short, 0.01, 100)
        .await
        .unwrap();
    assert_eq!(
        spam.report_reputation(&report("r", 2, "o", "ham", late), &other, short)
            .await
            .unwrap(),
        Some(ReportChange::Added)
    );
}

/// A reset of a key removes it from the claims counted on it: a later
/// correction takes nothing back from the fresh counters of that key, and
/// still moves the claim's other keys.
#[tokio::test]
async fn a_reset_key_leaves_the_claims_counted_on_it() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    let keys = [
        ("address".to_owned(), b"a".to_vec()),
        ("ip".to_owned(), b"n".to_vec()),
    ];
    spam.report_reputation(&report("r", 1, "o", "spam", NOW), &keys, hl)
        .await
        .unwrap();
    assert_eq!(spam.reset_reputation("ip", b"n").await.unwrap(), 1);
    // Another reporter's spam on the network after the reset.
    spam.report_reputation(&report("s", 1, "o", "spam", NOW), &keys[1..], hl)
        .await
        .unwrap();
    spam.report_reputation(&report("r", 1, "o", "ham", NOW + 1), &keys, hl)
        .await
        .unwrap();
    let address = &spam.reputation(&["o".into()], &keys[..1]).await.unwrap()[0];
    let network = &spam.reputation(&["o".into()], &keys[1..]).await.unwrap()[0];
    assert!(
        close(address.spam, 0.0) && close(address.ham, 1.0),
        "{address:?}"
    );
    assert!(
        close(network.spam, 1.0) && close(network.ham, 0.0),
        "{network:?}"
    );
}

/// A reset waits for a first report in progress (its claim is not visible
/// until it commits), then removes the key from that claim too.
#[tokio::test]
async fn a_reset_waits_for_a_first_report_in_progress() {
    let store = Arc::new(testing::store().await);
    let hl = half_lives();
    let keys = vec![("ip".to_owned(), b"w".to_vec())];
    let mut held = store.pool.acquire().await.unwrap();
    // A report between its claim and its counts.
    sqlx::raw_sql(AssertSqlSafe(format!(
        "BEGIN; SELECT pg_advisory_xact_lock_shared({}); \
         INSERT INTO spam_report (area, reporter, digest, org_id, label, kinds, keys, at, label_order) \
         VALUES ('reputation', 'r', decode(repeat('07', 32), 'hex'), 'o', 'spam', \
           ARRAY['ip'], ARRAY['w'::bytea], 1800000000, \
           decode('00000000000000000000000000000000', 'hex')); \
         INSERT INTO spam_reputation (org_id, kind, key, spam, first_seen, updated_at) \
         VALUES ('o', 'ip', 'w'::bytea, 1, 1800000000, 1800000000)",
        crate::spam_reputation::REPORTS_LOCK
    )))
    .execute(&mut *held)
    .await
    .unwrap();
    let reset = {
        let store = store.clone();
        tokio::spawn(async move { store.spam().reset_reputation("ip", b"w").await.unwrap() })
    };
    testing::wait_for_waiter(&mut held, "the reset never waited for the report").await;
    sqlx::raw_sql("COMMIT").execute(&mut *held).await.unwrap();
    drop(held);
    assert_eq!(reset.await.unwrap(), 1);
    // The claim had no other key: it stays, with no key and its order
    // (decide_claim rule 6), and the reporter's later ham is a first
    // report on fresh counters.
    let mut conn = store.pool.acquire().await.unwrap();
    let emptied: i64 =
        sqlx::query_scalar("SELECT count(*) FROM spam_report WHERE cardinality(keys) = 0")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert_eq!(emptied, 1);
    store
        .spam()
        .report_reputation(&report("r", 7, "o", "ham", NOW + 1), &keys, hl)
        .await
        .unwrap();
    let row = &store.spam().reputation(&["o".into()], &keys).await.unwrap()[0];
    assert!(close(row.spam, 0.0) && close(row.ham, 1.0), "{row:?}");
}

/// A purge never waits for a writer: a fingerprint a sighting holds is
/// skipped (a purge takes part in no lock cycle), one seen meanwhile
/// stays, and a free one goes on the next run.
#[tokio::test]
async fn a_purge_skips_a_fingerprint_a_writer_holds() {
    let store = Arc::new(testing::store().await);
    let spam = store.spam();
    let (kept, held_hash) = (0x0000_4444_5555_6667i64, 0x0000_7777_5555_6667i64);
    spam.apply_sightings(
        &[
            sighting(1, kept, 1, false, NOW),
            sighting(2, held_hash, 1, false, NOW),
        ],
        64,
    )
    .await
    .unwrap();
    let mut held = store.pool.acquire().await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(format!(
        "BEGIN; UPDATE spam_fingerprint SET last_seen = {} WHERE hash = {kept}; \
         SELECT 1 FROM spam_fingerprint WHERE hash = {held_hash} FOR UPDATE",
        NOW + 40 * DAY
    )))
    .execute(&mut *held)
    .await
    .unwrap();
    let purged = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        spam.purge_fingerprints(NOW + 31 * DAY, 100),
    )
    .await
    .expect("the purge waited for a writer")
    .unwrap();
    assert_eq!(purged, 0);
    sqlx::raw_sql("COMMIT").execute(&mut *held).await.unwrap();
    drop(held);
    // Seen meanwhile: stays; the other, free now, goes.
    assert_eq!(
        spam.purge_fingerprints(NOW + 31 * DAY, 100).await.unwrap(),
        1
    );
    assert_eq!(
        spam.fingerprint_candidates(kept, &[], 4)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// A purge never waits for a writer: a counter a report holds is skipped,
/// one written meanwhile stays, and a free one goes on the next run.
#[tokio::test]
async fn a_purge_skips_a_counter_a_writer_holds() {
    let store = Arc::new(testing::store().await);
    let hl = half_lives();
    store
        .execute_sql(
            "INSERT INTO spam_reputation (org_id, kind, key, spam, first_seen, updated_at) \
             VALUES ('o', 'ip', 'p'::bytea, 0, 1700000000, 1700000000), \
                    ('o', 'ip', 'q'::bytea, 0, 1700000000, 1700000000)",
        )
        .await;
    let mut held = store.pool.acquire().await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(format!(
        "BEGIN; UPDATE spam_reputation SET spam = 1, updated_at = {NOW} WHERE key = 'p'::bytea; \
         SELECT 1 FROM spam_reputation WHERE key = 'q'::bytea FOR UPDATE"
    )))
    .execute(&mut *held)
    .await
    .unwrap();
    let purge = || {
        store
            .spam()
            .purge_reputation(NOW - DAY, NOW - DAY, NOW, hl, 0.01, 100)
    };
    let purged = tokio::time::timeout(std::time::Duration::from_secs(5), purge())
        .await
        .expect("the purge waited for a writer")
        .unwrap();
    assert_eq!(purged, 0);
    sqlx::raw_sql("COMMIT").execute(&mut *held).await.unwrap();
    drop(held);
    assert_eq!(purge().await.unwrap(), 1);
    let keys = [("ip".to_owned(), b"p".to_vec())];
    let row = &store.spam().reputation(&["o".into()], &keys).await.unwrap()[0];
    assert!(close(row.spam, 1.0), "{row:?}");
}

/// Review 4 G1: a first report of a claim waits on a concurrent first
/// report's uncommitted insert; once that commits, ours decides against
/// the stored claim (a repeat: nothing), never as a second first report.
#[tokio::test]
async fn a_first_report_that_lost_the_insert_race_decides_on_the_winner() {
    let store = Arc::new(testing::store().await);
    let hl = half_lives();
    let keys = vec![("address".to_owned(), b"g".to_vec())];
    let mut held = store.pool.acquire().await.unwrap();
    sqlx::raw_sql(
        "BEGIN; INSERT INTO spam_reputation (org_id, kind, key, spam, first_seen, updated_at) \
         VALUES ('o', 'address', 'g'::bytea, 1, 1800000000, 1800000000); \
         INSERT INTO spam_report (area, reporter, digest, org_id, label, kinds, keys, at, label_order) \
         VALUES ('reputation', 'acct', decode(repeat('09', 32), 'hex'), 'o', 'spam', \
           ARRAY['address'], ARRAY['g'::bytea], 1800000000, \
           decode('00000000000000000000000000000000', 'hex'))",
    )
    .execute(&mut *held)
    .await
    .unwrap();
    let racing = {
        let store = store.clone();
        let keys = keys.clone();
        tokio::spawn(async move {
            store
                .spam()
                .report_reputation(&report("acct", 9, "o", "spam", NOW), &keys, hl)
                .await
                .unwrap()
        })
    };
    testing::wait_for_waiter(&mut held, "the report never waited on the insert").await;
    sqlx::raw_sql("COMMIT").execute(&mut *held).await.unwrap();
    drop(held);
    let change = racing.await.unwrap();
    let row = &store.spam().reputation(&["o".into()], &keys).await.unwrap()[0];
    assert!(
        change.is_none() && close(row.spam, 1.0),
        "a repeat of the winner's spam counts nothing: change {change:?}, {row:?}"
    );
}

/// Review 4 G2: a claim corrected twice takes back each label as of when
/// it was given. Spam at t0, ham at t0+30d, spam at t0+60d: the ham taken
/// back is the one given at t0+30d, so nothing of it is left.
#[tokio::test]
async fn a_second_correction_takes_back_the_first_correction_as_given() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    let keys = [("address".to_owned(), b"t".to_vec())];
    spam.report_reputation(&report("r", 1, "o", "spam", NOW), &keys, hl)
        .await
        .unwrap();
    spam.report_reputation(&report("r", 1, "o", "ham", NOW + 30 * DAY), &keys, hl)
        .await
        .unwrap();
    spam.report_reputation(&report("r", 1, "o", "spam", NOW + 60 * DAY), &keys, hl)
        .await
        .unwrap();
    let row = &spam.reputation(&["o".into()], &keys).await.unwrap()[0];
    assert!(close(row.ham, 0.0) && close(row.spam, 1.0), "{row:?}");
}

/// The claims and the counts they stand for, against the store itself:
/// reports of several reporters (labels, orders and keys at random, so
/// repeats, corrections and labels told late), sightings, time passing,
/// fingerprint and reputation purges and resets of keys, in any order.
/// After every step, every campaign count is the number of claims of its
/// fingerprint and organization with that label, and every reputation
/// counter is the sum over the claims counted on its key of their label
/// decayed since given (up to what the purges drop as negligible).
#[tokio::test]
async fn counts_are_the_sum_of_the_claims_through_purges_and_resets() {
    use sqlx::Row;
    let seeds: u64 = std::env::var("RP_MODEL_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(12);
    let hl = half_lives();
    let negligible = 0.01;
    let hashes = [
        0x0101_0101_0101_0101i64,
        0x2323_2323_2323_2323,
        0x4545_4545_4545_4545,
    ];
    let pool_keys = [
        ("address".to_owned(), b"a".to_vec()),
        ("domain".to_owned(), b"d".to_vec()),
        ("ip".to_owned(), b"n1".to_vec()),
        ("ip".to_owned(), b"n2".to_vec()),
    ];
    for seed in 0..seeds {
        let store = testing::store().await;
        let spam = store.spam();
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x1234_5678;
        let mut next = move || {
            // SplitMix64.
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let mut now = NOW;
        let mut trace = Vec::new();
        let mut message = 0u32;
        for _ in 0..40 {
            let reporter = ["r1", "r2", "r3"][(next() % 3) as usize];
            let label = if next() % 2 == 0 { "spam" } else { "ham" };
            let mut r = report(
                reporter,
                (next() % 2) as u8,
                "o",
                label,
                now - (next() % 5) as i64 * DAY,
            );
            r.order = (next() % 1000).to_be_bytes().to_vec();
            let step = next() % 9;
            match step {
                0..=2 => {
                    let keys: Vec<_> = pool_keys
                        .iter()
                        .filter(|_| next() % 2 == 0)
                        .cloned()
                        .collect();
                    if keys.is_empty() {
                        continue;
                    }
                    trace.push(format!(
                        "reputation {reporter} {:?} {label} {:?} at {} {keys:?}",
                        r.digest[0], r.order, r.at
                    ));
                    spam.report_reputation(&r, &keys, hl).await.unwrap();
                }
                3..=4 => {
                    let hash = hashes[(next() % 3) as usize];
                    trace.push(format!(
                        "campaign {reporter} {hash:x} {label} {:?}",
                        r.order
                    ));
                    spam.report_fingerprint(&r, hash, 3).await.unwrap();
                }
                5 => {
                    let hash = hashes[(next() % 3) as usize];
                    message += 1;
                    trace.push(format!("sighting {hash:x} at {now}"));
                    spam.apply_sightings(&[sighting(message, hash, 1, false, now)], 64)
                        .await
                        .unwrap();
                }
                6 => {
                    now += (next() % 120) as i64 * DAY;
                    trace.push(format!("now {now}"));
                }
                7 => {
                    trace.push(format!("purge at {now}"));
                    spam.purge_fingerprints(now - 30 * DAY, 100).await.unwrap();
                    spam.purge_reputation(now - 10 * DAY, now - 30 * DAY, now, hl, negligible, 100)
                        .await
                        .unwrap();
                }
                _ => {
                    let (kind, key) = &pool_keys[(next() % 4) as usize];
                    trace.push(format!("reset {kind} {key:?}"));
                    spam.reset_reputation(kind, key).await.unwrap();
                }
            }
            let mut conn = store.pool.acquire().await.unwrap();
            // Campaigns: the counts and the claims, both ways.
            let differ: Vec<String> = sqlx::query_scalar(
                "WITH counts AS (SELECT fingerprint, org_id, spam, ham FROM spam_fingerprint_report \
                   WHERE spam <> 0 OR ham <> 0), \
                 claims AS (SELECT target AS fingerprint, org_id, \
                   count(*) FILTER (WHERE label = 'spam') AS spam, \
                   count(*) FILTER (WHERE label = 'ham') AS ham \
                   FROM spam_report WHERE area = 'campaign' GROUP BY 1, 2) \
                 SELECT format('counted %s, claimed %s', c, k) FROM counts c \
                   FULL JOIN claims k USING (fingerprint, org_id) \
                 WHERE c.spam IS DISTINCT FROM k.spam OR c.ham IS DISTINCT FROM k.ham",
            )
            .fetch_all(&mut *conn)
            .await
            .unwrap();
            assert!(
                differ.is_empty(),
                "seed {seed}: {differ:?}\n{}",
                trace.join("\n")
            );
            // Reputation: every counter and every key a claim names, now
            // (every label was given before). A purge drops less than
            // `negligible` per claim and counter it deletes; a key has at
            // most six claims (three reporters, two copies).
            let at = now;
            let tolerance = 7.0 * negligible;
            let mut sums: std::collections::BTreeMap<(String, Vec<u8>), (f64, f64)> =
                Default::default();
            for row in sqlx::query("SELECT kind, key, spam, ham, updated_at FROM spam_reputation")
                .fetch_all(&mut *conn)
                .await
                .unwrap()
            {
                let elapsed = at - row.get::<i64, _>("updated_at");
                let entry = sums.entry((row.get("kind"), row.get("key"))).or_default();
                entry.0 += decay(row.get("spam"), elapsed, hl.long);
                entry.1 += decay(row.get("ham"), elapsed, hl.long);
            }
            for row in sqlx::query(
                "SELECT label, at, kinds, keys FROM spam_report WHERE area = 'reputation'",
            )
            .fetch_all(&mut *conn)
            .await
            .unwrap()
            {
                let one = decay(1.0, at - row.get::<i64, _>("at"), hl.long);
                let spam_label = row.get::<String, _>("label") == "spam";
                let kinds: Vec<String> = row.get("kinds");
                let keys: Vec<Vec<u8>> = row.get("keys");
                for key in kinds.into_iter().zip(keys) {
                    let entry = sums.entry(key).or_default();
                    if spam_label {
                        entry.0 -= one;
                    } else {
                        entry.1 -= one;
                    }
                }
            }
            for (key, (spam_left, ham_left)) in &sums {
                assert!(
                    spam_left.abs() < tolerance && ham_left.abs() < tolerance,
                    "seed {seed}: {key:?} counts minus claims ({spam_left}, {ham_left})\n{}",
                    trace.join("\n")
                );
            }
        }
    }
}

/// Backends of this test store waiting for any lock.
async fn waiting_backends(conn: &mut sqlx::PgConnection) -> i64 {
    sqlx::query("SELECT pg_stat_clear_snapshot()")
        .execute(&mut *conn)
        .await
        .unwrap();
    sqlx::query_scalar(
        "SELECT COUNT(DISTINCT l.pid) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid \
         WHERE NOT l.granted AND a.application_name = current_setting('application_name')",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap()
}

/// A report holds its fingerprint from before it claims until it commits:
/// a purge that comes meanwhile skips it, without waiting (never a
/// deadlock, never a claim of a deleted fingerprint), and deletes it with
/// that claim and count on the next run.
#[tokio::test]
async fn a_purge_skips_a_fingerprint_a_report_holds() {
    let store = Arc::new(testing::store().await);
    let hash = 0x0000_4444_5555_6668i64;
    store
        .spam()
        .apply_sightings(&[sighting(1, hash, 1, false, NOW)], 64)
        .await
        .unwrap();
    store
        .spam()
        .report_fingerprint(&report("u", 1, "o", "spam", NOW), hash, 3)
        .await
        .unwrap();
    // Hold u's claim, so u's next report stops after the fingerprint.
    let mut held = store.pool.acquire().await.unwrap();
    sqlx::raw_sql("BEGIN; SELECT 1 FROM spam_report WHERE area = 'campaign' FOR UPDATE")
        .execute(&mut *held)
        .await
        .unwrap();
    let reporting = {
        let store = store.clone();
        tokio::spawn(async move {
            store
                .spam()
                .report_fingerprint(&report("u", 2, "o", "ham", NOW + 1), hash, 3)
                .await
        })
    };
    testing::wait_for_waiter(&mut held, "the report never waited for its claim").await;
    let purged = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        store.spam().purge_fingerprints(NOW + 31 * DAY, 100),
    )
    .await
    .expect("the purge waited for the report");
    sqlx::raw_sql("COMMIT").execute(&mut *held).await.unwrap();
    drop(held);
    assert_eq!(purged.unwrap(), 0);
    let reported = reporting.await.unwrap();
    assert!(reported.is_ok(), "{reported:?}");
    assert_eq!(
        store
            .spam()
            .purge_fingerprints(NOW + 31 * DAY, 100)
            .await
            .unwrap(),
        1
    );
    let mut conn = store.pool.acquire().await.unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM spam_report")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(left, 0, "the claim went with its fingerprint");
}

/// A purge never waits for a writer: a claim a correction holds is
/// skipped, and once corrected (given anew) it stays with what it counts.
#[tokio::test]
async fn a_purge_skips_a_claim_a_correction_holds() {
    let store = Arc::new(testing::store().await);
    let hl = half_lives();
    let keys = [("address".to_owned(), b"q".to_vec())];
    store
        .spam()
        .report_reputation(&report("r", 1, "o", "spam", NOW - 400 * DAY), &keys, hl)
        .await
        .unwrap();
    // A correction, between its claim and its commit.
    let mut held = store.pool.acquire().await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(format!(
        "BEGIN; UPDATE spam_report SET label = 'ham', at = {NOW}, \
           label_order = decode('ff', 'hex') WHERE reporter = 'r'"
    )))
    .execute(&mut *held)
    .await
    .unwrap();
    let purge = || {
        store
            .spam()
            .purge_reputation(NOW - DAY, NOW - DAY, NOW, hl, 0.01, 100)
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), purge())
        .await
        .expect("the purge waited for the correction")
        .unwrap();
    sqlx::raw_sql("COMMIT").execute(&mut *held).await.unwrap();
    drop(held);
    purge().await.unwrap();
    let mut conn = store.pool.acquire().await.unwrap();
    let claims: i64 = sqlx::query_scalar("SELECT count(*) FROM spam_report")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(claims, 1, "the corrected claim counts a ham given now");
}

/// A reset that comes while a first report is between its claim and its
/// counts waits for it: afterwards the claim names the key exactly when
/// the key has counters.
#[tokio::test]
async fn a_reset_and_a_first_report_leave_claims_and_counters_agreeing() {
    let store = Arc::new(testing::store().await);
    let hl = half_lives();
    let keys = vec![("ip".to_owned(), b"z".to_vec())];
    store
        .execute_sql(
            "INSERT INTO spam_reputation (org_id, kind, key, messages, first_seen, updated_at) \
             VALUES ('o', 'ip', 'z'::bytea, 1, 1800000000, 1800000000)",
        )
        .await;
    // Hold the counters, so the report stops after its claim.
    let mut held = store.pool.acquire().await.unwrap();
    sqlx::raw_sql("BEGIN; SELECT 1 FROM spam_reputation FOR UPDATE")
        .execute(&mut *held)
        .await
        .unwrap();
    let reporting = {
        let store = store.clone();
        let keys = keys.clone();
        tokio::spawn(async move {
            store
                .spam()
                .report_reputation(&report("r", 5, "o", "spam", NOW), &keys, hl)
                .await
                .unwrap()
        })
    };
    testing::wait_for_waiter(&mut held, "the report never waited for its counters").await;
    let resetting = {
        let store = store.clone();
        tokio::spawn(async move { store.spam().reset_reputation("ip", b"z").await.unwrap() })
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while waiting_backends(&mut held).await < 2 {
        assert!(
            std::time::Instant::now() < deadline,
            "the reset never waited"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    sqlx::raw_sql("COMMIT").execute(&mut *held).await.unwrap();
    drop(held);
    reporting.await.unwrap();
    resetting.await.unwrap();
    let mut conn = store.pool.acquire().await.unwrap();
    let named: i64 =
        sqlx::query_scalar("SELECT count(*) FROM spam_report WHERE keys @> ARRAY['z'::bytea]")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    let counters: i64 = sqlx::query_scalar("SELECT count(*) FROM spam_reputation")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!((named, counters), (0, 0), "the reset came after the report");
}

/// A correction never takes a counter below zero. The purge deletes a
/// counter and the claims counted on it separately, a bounded number of
/// each per run, so a claim whose label decayed to almost nothing can
/// outlive its counter by a run; another reporter's ham then writes the
/// counter anew with no spam, and the late claim's correction takes its
/// spam back from there.
#[tokio::test]
async fn a_correction_never_takes_a_counter_below_zero() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    let keys = [("address".to_owned(), b"z".to_vec())];
    spam.report_reputation(&report("r1", 1, "o", "spam", NOW), &keys, hl)
        .await
        .unwrap();
    // 190 days on, the spam is 2^-6.3 of a message (under 0.013): its
    // counter purged, its claim still to go.
    let late = NOW + 190 * DAY;
    store
        .execute_sql("DELETE FROM spam_reputation WHERE key = 'z'::bytea")
        .await;
    spam.report_reputation(&report("r2", 2, "o", "ham", late), &keys, hl)
        .await
        .unwrap();
    spam.report_reputation(&report("r1", 1, "o", "ham", late), &keys, hl)
        .await
        .unwrap();
    let row = &spam.reputation(&["o".into()], &keys).await.unwrap()[0];
    assert!(row.spam >= 0.0 && close(row.ham, 2.0), "{row:?}");
}

/// Review 5 D2: a claim a reset leaves with no key does not block its
/// reporter: it keeps only its order, so the reporter's next report, given
/// later, is a first one (decide_claim rule 6).
#[tokio::test]
async fn a_claim_a_reset_emptied_does_not_block_its_reporter() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    let keys = [("ip".to_owned(), b"n".to_vec())];
    spam.report_reputation(&report("r", 1, "o", "spam", NOW), &keys, hl)
        .await
        .unwrap();
    assert_eq!(spam.reset_reputation("ip", b"n").await.unwrap(), 1);
    spam.report_reputation(&report("r", 1, "o", "ham", NOW + DAY), &keys, hl)
        .await
        .unwrap();
    spam.report_reputation(&report("r", 1, "o", "spam", NOW + 2 * DAY), &keys, hl)
        .await
        .unwrap();
    let mut conn = store.pool.acquire().await.unwrap();
    let empty: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM spam_report WHERE area = 'reputation' AND keys = '{}'",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_eq!(empty, 0);
    let row = &spam.reputation(&["o".into()], &keys).await.unwrap()[0];
    assert!(row.spam > 0.9 && close(row.ham, 0.0), "{row:?}");
}

/// Review 6 D2: a claim a reset emptied keeps its order, so a label told
/// late that an earlier one superseded counts nothing after the reset.
#[tokio::test]
async fn a_superseded_label_counts_nothing_after_a_reset() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    let keys = [("address".to_owned(), b"z".to_vec())];
    let first = report("r1", 9, "o", "spam", NOW);
    spam.report_reputation(&first, &keys, hl).await.unwrap();
    spam.report_reputation(&report("r1", 9, "o", "ham", NOW + 10), &keys, hl)
        .await
        .unwrap();
    spam.reset_reputation("address", b"z").await.unwrap();
    spam.report_reputation(&first, &keys, hl).await.unwrap();
    let rows = spam.reputation(&["o".into()], &keys).await.unwrap();
    assert!(
        rows.iter().all(|r| close(r.spam, 0.0)),
        "the reporter's last label is ham, yet spam counts: {rows:?}"
    );
}

/// A purge that deletes a report's fingerprint between the report's
/// insert of it and its hold on it: the report makes it again and holds
/// that one, so its claim and count stand on a fingerprint that exists.
#[tokio::test]
async fn a_report_makes_its_fingerprint_again_when_a_purge_takes_it() {
    let store = Arc::new(testing::store().await);
    let hash = 0x0000_4444_5555_6669i64;
    store
        .spam()
        .apply_sightings(&[sighting(1, hash, 1, false, NOW)], 64)
        .await
        .unwrap();
    // A purge holds the fingerprint: the report's insert finds it there,
    // its hold waits.
    let mut purge = store.pool.acquire().await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(format!(
        "BEGIN; SELECT 1 FROM spam_fingerprint WHERE hash = {hash} FOR UPDATE"
    )))
    .execute(&mut *purge)
    .await
    .unwrap();
    let reporting = {
        let store = store.clone();
        tokio::spawn(async move {
            store
                .spam()
                .report_fingerprint(&report("u", 1, "o", "spam", NOW), hash, 3)
                .await
        })
    };
    testing::wait_for_waiter(
        &mut purge,
        "the report never waited to hold its fingerprint",
    )
    .await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "DELETE FROM spam_fingerprint WHERE hash = {hash}; COMMIT"
    )))
    .execute(&mut *purge)
    .await
    .unwrap();
    drop(purge);
    let reported = reporting.await.unwrap();
    assert_eq!(reported.unwrap(), Some(ReportChange::Added));
    let found = &store
        .spam()
        .fingerprint_candidates(hash, &["o".into()], 1)
        .await
        .unwrap()[0];
    assert_eq!(found.reports, [("o".to_owned(), 1, 0)]);
}

/// A report holds its fingerprint so that no purge takes it, not so that
/// sightings wait: a sighting of a fingerprint a report holds goes on.
#[tokio::test]
async fn a_sighting_does_not_wait_for_a_report() {
    let store = Arc::new(testing::store().await);
    let hash = 0x0000_4444_5555_666ai64;
    store
        .spam()
        .apply_sightings(&[sighting(1, hash, 1, false, NOW)], 64)
        .await
        .unwrap();
    store
        .spam()
        .report_fingerprint(&report("u", 1, "o", "spam", NOW), hash, 3)
        .await
        .unwrap();
    // Hold u's claim, so u's next report stops after its fingerprint.
    let mut held = store.pool.acquire().await.unwrap();
    sqlx::raw_sql("BEGIN; SELECT 1 FROM spam_report WHERE area = 'campaign' FOR UPDATE")
        .execute(&mut *held)
        .await
        .unwrap();
    let reporting = {
        let store = store.clone();
        tokio::spawn(async move {
            store
                .spam()
                .report_fingerprint(&report("u", 2, "o", "ham", NOW + 1), hash, 3)
                .await
        })
    };
    testing::wait_for_waiter(&mut held, "the report never waited for its claim").await;
    let seen = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        store
            .spam()
            .apply_sightings(&[sighting(2, hash, 1, false, NOW + 2)], 64),
    )
    .await;
    sqlx::raw_sql("COMMIT").execute(&mut *held).await.unwrap();
    drop(held);
    assert!(seen.is_ok(), "the sighting waited for the report");
    seen.unwrap().unwrap();
    reporting.await.unwrap().unwrap();
}

/// The other purges never wait for a writer either: a correspondent, a
/// delivery and a sighting someone holds are skipped until the next run.
#[tokio::test]
async fn purges_skip_correspondents_deliveries_and_sightings_a_writer_holds() {
    let store = Arc::new(testing::store().await);
    let org = store.create_org("o").await.unwrap();
    store.add_domain(org, "example.org").await.unwrap();
    let bo = store
        .create_account(org, "bo@example.org", "Bo")
        .await
        .unwrap();
    let spam = store.spam();
    let hl = half_lives();
    spam.record_correspondents(bo.id, &[b"friend".to_vec()], NOW)
        .await
        .unwrap();
    spam.apply_deliveries(&[delivery("o", b"d", 1, NOW)], hl)
        .await
        .unwrap();
    spam.apply_sightings(&[sighting(1, 0x0000_4444_5555_666b, 1, false, NOW)], 64)
        .await
        .unwrap();
    let tables = [
        "spam_correspondent",
        "spam_delivery",
        "spam_campaign_sighting",
    ];
    let mut held = store.pool.acquire().await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(format!(
        "BEGIN; {}",
        tables
            .iter()
            .map(|t| format!("SELECT 1 FROM {t} FOR UPDATE;"))
            .collect::<String>()
    )))
    .execute(&mut *held)
    .await
    .unwrap();
    let purged = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        spam.purge_reputation(NOW + DAY, NOW + DAY, NOW + DAY, hl, 0.01, 100),
    )
    .await;
    sqlx::raw_sql("COMMIT").execute(&mut *held).await.unwrap();
    drop(held);
    assert!(purged.is_ok(), "the purge waited for a writer");
    purged.unwrap().unwrap();
    let mut conn = store.pool.acquire().await.unwrap();
    for table in tables {
        let left: i64 = sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        assert_eq!(left, 1, "{table}: the held row stays until the next run");
    }
    spam.purge_reputation(NOW + DAY, NOW + DAY, NOW + DAY, hl, 0.01, 100)
        .await
        .unwrap();
    for table in tables {
        let left: i64 = sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        assert_eq!(left, 0, "{table}: free, it goes");
    }
}

/// decide_claim rule 7, in the store: a first report with no keys (its
/// delivery record is gone) writes no claim, so it holds no order that a
/// later first report with keys would have to beat.
#[tokio::test]
async fn a_first_report_without_keys_makes_no_claim() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    let keys = [("address".to_owned(), b"k".to_vec())];
    assert_eq!(
        spam.report_reputation(&report("r", 4, "o", "spam", NOW + 10), &[], hl)
            .await
            .unwrap(),
        None
    );
    let mut conn = store.pool.acquire().await.unwrap();
    let claims: i64 = sqlx::query_scalar("SELECT count(*) FROM spam_report")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(claims, 0);
    // An earlier label, told later with its keys, is a first report.
    assert_eq!(
        spam.report_reputation(&report("r", 4, "o", "ham", NOW), &keys, hl)
            .await
            .unwrap(),
        Some(ReportChange::Added)
    );
}

/// A copy's delivery records go together, once its last presentation is
/// older than the window: a report of a later presentation never finds
/// only part of the keys (the address and domain recorded once, by the
/// first presentation, gone; the later network still there).
#[tokio::test]
async fn a_copys_delivery_records_go_together() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    let record = |kind: &str, key: &[u8], at: i64| DeliveryRecord {
        org: "o".into(),
        copy: b"copy".to_vec(),
        kind: kind.into(),
        key: key.to_vec(),
        at,
    };
    spam.apply_deliveries(
        &[
            record("address", b"a", NOW),
            record("domain", b"d", NOW),
            record("ip", b"n1", NOW),
        ],
        hl,
    )
    .await
    .unwrap();
    // Presented again 20 days later, from another network.
    spam.apply_deliveries(&[record("ip", b"n2", NOW + 20 * DAY)], hl)
        .await
        .unwrap();
    spam.purge_reputation(NOW - 400 * DAY, NOW + 10 * DAY, NOW + 10 * DAY, hl, 0.01, 1)
        .await
        .unwrap();
    let mut keys = spam.delivery_keys("o", b"copy").await.unwrap().unwrap();
    keys.sort();
    assert_eq!(keys.len(), 4, "{keys:?}");
    spam.purge_reputation(NOW - 400 * DAY, NOW + 30 * DAY, NOW + 30 * DAY, hl, 0.01, 1)
        .await
        .unwrap();
    assert_eq!(spam.delivery_keys("o", b"copy").await.unwrap(), None);
}

/// Review 7 F1: the feedback worker tells an event again that the trainer
/// already committed (a timeout after the commit). A reset between the two
/// does not let the retelling count again: the same label at the same
/// order is the same event (decide_claim rule 6).
#[tokio::test]
async fn a_retold_report_does_not_count_again_after_a_reset() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    let keys = [("address".to_owned(), b"q".to_vec())];
    let r = report("r", 3, "o", "spam", NOW);
    assert_eq!(
        spam.report_reputation(&r, &keys, hl).await.unwrap(),
        Some(ReportChange::Added)
    );
    spam.reset_reputation("address", b"q").await.unwrap();
    let again = spam.report_reputation(&r, &keys, hl).await.unwrap();
    let rows = spam.reputation(&["o".into()], &keys).await.unwrap();
    assert!(
        again.is_none() && rows.iter().all(|row| close(row.spam, 0.0)),
        "a retold report counted again after the reset: {again:?} {rows:?}"
    );
}

/// Review 7 F3: a repeat of the same label moves a claim's order but not
/// its `at` (rule 2). The purge keeps the claim while the label at its
/// latest order is within the window, so a label given before that order,
/// told late, still changes nothing (rule 1).
#[tokio::test]
async fn a_purge_keeps_a_claim_whose_order_a_repeat_advanced() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    let keys = [("address".to_owned(), b"p".to_vec())];
    spam.report_reputation(&report("r", 7, "o", "spam", NOW), &keys, hl)
        .await
        .unwrap();
    spam.report_reputation(&report("r", 7, "o", "spam", NOW + 395 * DAY), &keys, hl)
        .await
        .unwrap();
    let late = NOW + 401 * DAY;
    spam.purge_reputation(late - 400 * DAY, late - 30 * DAY, late, hl, 0.01, 100)
        .await
        .unwrap();
    let change = spam
        .report_reputation(&report("r", 7, "o", "ham", NOW + 390 * DAY), &keys, hl)
        .await
        .unwrap();
    assert_eq!(change, None, "a label given before the last one counted");
}
