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
    // After a reset, a correction takes back nothing it cannot find and
    // leaves nothing negative behind to swallow later reports.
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
    assert_eq!(purged, 4, "three deliveries, one campaign sighting");
    // The replay came after the cut-off: its row stays.
    assert_eq!(
        spam.delivery_keys("o", &[1; 16]).await.unwrap(),
        Some(vec![("ip".to_owned(), vec![3; 16])])
    );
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
