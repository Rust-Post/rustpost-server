//! Reputation counters, reports, correspondents and campaign fingerprints
//! against PostgreSQL: the SQL arithmetic agrees with `rp_spam`'s, batches
//! and reports apply once, and two nodes flushing at once lose nothing.

use crate::testing;
use rp_spam::campaign::{self, sketch_merge};
use rp_spam::reputation::{combine, decay, half_life_secs};
use rp_store::Store;
use rp_store::spam::{
    CampaignOrder, DeliveryRecord, FingerprintDelta, HalfLives, ReportChange, ReputationDelta,
    SpamReport,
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

fn delta(org: &str, key: &[u8], messages: f64, at: i64) -> ReputationDelta {
    ReputationDelta {
        org: org.into(),
        kind: "address".into(),
        key: key.to_vec(),
        messages,
        short: messages,
        first_seen: at,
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
    }
}

#[tokio::test]
async fn batches_decay_like_the_engine_and_apply_once() {
    let store = testing::store().await;
    let spam = store.spam();
    let hl = half_lives();
    // Out of order: the later update first.
    assert!(
        spam.apply_reputation_batch("n1-1", &[delta("o", b"k", 2.0, NOW)], hl)
            .await
            .unwrap()
    );
    assert!(
        spam.apply_reputation_batch("n2-1", &[delta("o", b"k", 3.0, NOW - 10 * DAY)], hl)
            .await
            .unwrap()
    );
    // A retry of a batch that was applied changes nothing.
    assert!(
        !spam
            .apply_reputation_batch("n1-1", &[delta("o", b"k", 2.0, NOW)], hl)
            .await
            .unwrap()
    );
    let rows = spam
        .reputation(&["o".into()], &[("address".into(), b"k".to_vec())])
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    let expect = combine(2.0, NOW, 3.0, NOW - 10 * DAY, hl.long);
    assert!(close(row.messages, expect), "{} {expect}", row.messages);
    let expect_short = combine(2.0, NOW, 3.0, NOW - 10 * DAY, hl.short);
    assert!(
        close(row.short, expect_short),
        "{} {expect_short}",
        row.short
    );
    assert_eq!((row.first_seen, row.updated_at), (NOW - 10 * DAY, NOW));
    // Another organization and another key are other rows.
    assert!(
        spam.reputation(&["p".into()], &[("address".into(), b"k".to_vec())])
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
    // Values and gaps around the edges: tiny values and very old ones are 0.
    let cases = [
        (1.0, 1),
        (5.0, 30 * DAY),
        (1e-10, DAY),
        (1e6, 61 * 30 * DAY),
        (-2.0, 3 * DAY),
        (7.0, 0),
    ];
    for (i, (value, gap)) in cases.into_iter().enumerate() {
        let key = [i as u8];
        spam.apply_reputation_batch(&format!("a{i}"), &[delta("o", &key, value, NOW)], hl)
            .await
            .unwrap();
        spam.apply_reputation_batch(&format!("b{i}"), &[delta("o", &key, 1.0, NOW + gap)], hl)
            .await
            .unwrap();
        let row = &spam
            .reputation(&["o".into()], &[("address".into(), key.to_vec())])
            .await
            .unwrap()[0];
        let expect = decay(value, gap, hl.long) + 1.0;
        assert!(
            close(row.messages, expect),
            "case {i}: {} {expect}",
            row.messages
        );
        let expect = decay(value, gap, hl.short) + 1.0;
        assert!(
            close(row.short, expect),
            "case {i}: short {} {expect}",
            row.short
        );
    }
}

#[tokio::test]
async fn two_nodes_flushing_at_once_lose_and_double_nothing() {
    let store = testing::store().await;
    let other = store.reopen().await.unwrap();
    let nodes: [Arc<dyn Store>; 2] = [Arc::new(store), Arc::new(other)];
    let hl = half_lives();
    // Each node flushes 20 batches over the same five keys, with times
    // spread over two months; every batch is sent twice (a retry after a
    // lost answer), once by each node.
    let mut batches = Vec::new();
    for b in 0..20 {
        let rows: Vec<ReputationDelta> = (0..5u8)
            .map(|k| {
                let at = NOW - ((b * 7 + i64::from(k) * 3) % 60) * DAY;
                delta("o", &[k], 1.0 + f64::from(k), at)
            })
            .collect();
        batches.push((format!("batch-{b}"), rows));
    }
    let batches = Arc::new(batches);
    let mut tasks = Vec::new();
    for (n, node) in nodes.iter().enumerate() {
        let node = node.clone();
        let batches = batches.clone();
        tasks.push(tokio::spawn(async move {
            let mut applied = 0;
            let order: Vec<usize> = if n == 0 {
                (0..20).collect()
            } else {
                (0..20).rev().collect()
            };
            for i in order {
                let (id, rows) = &batches[i];
                // Two nodes updating the same rows may deadlock; the loser
                // retries the same batch, as the writer does.
                loop {
                    match node.spam().apply_reputation_batch(id, rows, hl).await {
                        Ok(true) => {
                            applied += 1;
                            break;
                        }
                        Ok(false) => break,
                        Err(_) => tokio::task::yield_now().await,
                    }
                }
            }
            applied
        }));
    }
    let mut applied = 0;
    for task in tasks {
        applied += task.await.unwrap();
    }
    assert_eq!(applied, 20, "each batch applied by exactly one node");
    for k in 0..5u8 {
        let mut value = 0.0;
        let mut at = i64::MIN / 2;
        for (_, rows) in batches.iter() {
            let row = &rows[usize::from(k)];
            value = combine(value, at, row.messages, row.at, hl.long);
            at = at.max(row.at);
        }
        let stored = &nodes[0]
            .spam()
            .reputation(&["o".into()], &[("address".into(), vec![k])])
            .await
            .unwrap()[0];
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
    spam.apply_reputation_batch(
        "b1",
        &[
            delta("o1", b"k", 4.0, NOW - 400 * DAY),
            delta("o2", b"k", 4.0, NOW),
            delta("o1", b"j", 4.0, NOW),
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
    // The old, decayed row goes; the recent ones stay; so does the batch
    // id, kept a day by the database's clock whatever `now` says.
    let purged = spam
        .purge_reputation(NOW - 30 * DAY, 0, NOW + 400 * DAY, hl, 0.01, 100)
        .await
        .unwrap();
    assert_eq!(purged, 1, "the counter row not updated since before");
    assert!(
        !spam
            .apply_reputation_batch("b1", &[delta("o1", b"z", 1.0, NOW)], hl)
            .await
            .unwrap(),
        "the batch id is still known"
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

fn sighting(hash: i64, sender: i64, authenticated: bool, at: i64) -> FingerprintDelta {
    let delta = campaign::Delta::one(sender as u32, authenticated, at);
    FingerprintDelta {
        hash,
        sightings: delta.sightings as i64,
        first_seen: delta.first_seen,
        last_seen: delta.last_seen,
        senders: delta.senders.iter().map(|s| i64::from(*s)).collect(),
        burst_day: delta.burst_day,
        burst: delta.burst.iter().map(|s| i64::from(*s)).collect(),
    }
}

#[tokio::test]
async fn fingerprints_merge_like_the_engine() {
    let store = testing::store().await;
    let spam = store.spam();
    let hash = 0x1234_5678_9abc_def0u64 as i64;
    let negative = -0x0f0f_0000_0000_0001i64;
    let k = campaign::SKETCH as i64;
    // 100 sightings from 80 senders over three days, one batch each, in
    // shuffled order.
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
        spam.apply_fingerprint_batch(
            &format!("f{i}"),
            &[
                sighting(hash, sender, authenticated, at),
                sighting(negative, sender, true, at),
            ],
            k,
        )
        .await
        .unwrap();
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
    // A batch id applied before changes nothing.
    assert!(
        !spam
            .apply_fingerprint_batch("f1", &[sighting(hash, 1, false, NOW)], k)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn candidates_share_a_band_and_carry_their_organizations_reports() {
    let store = testing::store().await;
    let spam = store.spam();
    let hash = 0x0000_1111_2222_3333i64;
    let near = hash ^ 0b1011; // three bits off, in band 0
    let stranger = 0x7777_6666_5555_4444i64;
    spam.apply_fingerprint_batch(
        "b",
        &[
            sighting(hash, 1, false, NOW),
            sighting(stranger, 2, false, NOW),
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
    spam.apply_fingerprint_batch("c", &[sighting(near, 1, false, NOW)], 64)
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
    spam.apply_reputation_batch("m", &[delta("o", b"a", 4.0, later)], hl)
        .await
        .unwrap();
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
        digest: vec![digest; 16],
        kind: kind.into(),
        key: vec![key; 16],
        at,
    };
    assert!(
        spam.record_deliveries(
            "d1",
            &[
                row("o", 1, "address", 1, NOW),
                row("o", 1, "ip", 2, NOW),
                row("p", 1, "ip", 2, NOW),
            ],
        )
        .await
        .unwrap()
    );
    assert!(!spam.record_deliveries("d1", &[]).await.unwrap());
    // The first record of a message stays.
    spam.record_deliveries("d2", &[row("o", 1, "address", 9, NOW + 5)])
        .await
        .unwrap();
    assert_eq!(
        spam.delivery_keys("o", &[1; 16]).await.unwrap(),
        Some(vec![
            ("address".to_owned(), vec![1; 16]),
            ("ip".to_owned(), vec![2; 16]),
        ])
    );
    assert_eq!(
        spam.delivery_keys("p", &[1; 16]).await.unwrap(),
        Some(vec![("ip".to_owned(), vec![2; 16])])
    );
    assert_eq!(spam.delivery_keys("q", &[1; 16]).await.unwrap(), None);
    assert_eq!(spam.delivery_keys("o", &[2; 16]).await.unwrap(), None);
    let purged = spam
        .purge_reputation(0, NOW + 1, NOW, half_lives(), 0.01, 100)
        .await
        .unwrap();
    assert_eq!(purged, 3);
    assert_eq!(spam.delivery_keys("o", &[1; 16]).await.unwrap(), None);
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
    spam.apply_fingerprint_batch(
        "ab",
        &[sighting(b, 1, true, NOW + 10), sighting(a, 1, true, NOW)],
        64,
    )
    .await
    .unwrap();
    // A flood of newer fingerprints sharing a band, farther away.
    let decoys: Vec<FingerprintDelta> = (0..300i64)
        .map(|i| sighting((h & 0xffff) | ((i + 1) << 20), 1, false, NOW + 100))
        .collect();
    spam.apply_fingerprint_batch("decoys", &decoys, 64)
        .await
        .unwrap();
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
    let mut delta = sighting(77, 1, false, NOW);
    delta.senders = (0..100).rev().collect();
    delta.burst = (0..100).rev().collect();
    spam.apply_fingerprint_batch("s", &[delta], 64)
        .await
        .unwrap();
    let found = spam.fingerprint_candidates(77, &[], 1).await.unwrap();
    let expected: Vec<i64> = (0..64).collect();
    assert_eq!(found[0].senders, expected);
    assert_eq!(found[0].burst, expected);
}
