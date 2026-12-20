//! The quota rules of docs/quota.md 1 in the store: a seeded model test
//! under concurrency, and direct tests of the edges.
//!
//! The model test runs random batches of operations at once against one
//! store: deliveries that enforce the quota and deliveries exempt from it,
//! refused deliveries (a missing mailbox, too many keywords), COPY into
//! another mailbox (no new email) and into the same one (a new email each),
//! MOVE, \Deleted and EXPUNGE, destroys, and limit changes, some below the
//! usage. After every batch, with nothing run in between, it checks:
//!
//! - rule 1: `quota_used` is the sum of the sizes of the account's emails;
//! - rule 2: usage is at most `max(U0, L) + E`, where `U0` is the usage
//!   before the batch, `L` the highest limit in force during it and `E`
//!   what exempt deliveries added in it: an enforced write never left the
//!   account past a limit, whatever ran beside it;
//! - rule 2, the other way: an enforced write refused for the quota could
//!   not have fit, even with every other write of the batch undone;
//! - rule 3: blob references, placements and mailbox totals agree with the
//!   emails, so a refused write left nothing;
//! - rule 6: an exempt write is never refused for the quota.
//!
//! A failure prints the seed and the trace. `RUSTPOST_QUOTA_SEED` starts
//! from a seed again (PostgreSQL's interleaving may still differ);
//! `RUSTPOST_QUOTA_BATCHES` sets the length.

use crate::PostgresStore;
use crate::testing;
use rp_core::{BlobHash, EmailId, MailboxId, flags};
use rp_store::{
    Account, AccountUpdate, FlagChange, FlagOp, KeywordSet, MAX_KEYWORDS, NewEmail, NewMailbox,
    QuotaCheck, Refusal, Store, StoreError,
};
use sqlx::Row;
use std::fmt::Write as _;
use std::sync::Arc;

const SEED_VAR: &str = "RUSTPOST_QUOTA_SEED";
const BATCHES_VAR: &str = "RUSTPOST_QUOTA_BATCHES";
const DEFAULT_BATCHES: usize = 150;
/// Sizes and limits are multiples of this, so writes often fit exactly.
const UNIT: u64 = 100;

/// xorshift64, as the other randomized tests: no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

fn seed() -> u64 {
    match std::env::var(SEED_VAR) {
        Ok(value) => value
            .parse::<u64>()
            .unwrap_or_else(|_| panic!("{SEED_VAR} is not a number: {value}")),
        Err(_) => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1, |t| t.as_nanos() as u64),
    }
    .max(1)
}

#[derive(Clone)]
struct Acct {
    account: Account,
    inbox: MailboxId,
    archive: MailboxId,
}

fn email(acct: &Acct, mailbox: MailboxId, size: u64, tag: u64, check: QuotaCheck) -> NewEmail {
    NewEmail {
        org_id: acct.account.org_id,
        account_id: acct.account.id,
        mailbox_id: mailbox,
        extra_mailboxes: Vec::new(),
        keywords: KeywordSet::default(),
        blob_hash: BlobHash(format!("{tag:0>64}")),
        size,
        internal_date: 1_700_000_000,
        sys_flags: 0,
        meta: "{}".into(),
        imip: false,
        crypto_inbox: false,
        autocrypt_from: None,
        quota: check,
    }
}

/// One operation, with everything it names resolved before the batch.
#[derive(Clone, Debug)]
enum Op {
    Deliver {
        account: usize,
        size: u64,
        check: QuotaCheck,
        /// Into the archive too: one email, counted once.
        both: bool,
        /// Into a mailbox that does not exist: refused, not for quota.
        nowhere: bool,
        /// Over the keyword limit: refused after the quota was charged.
        keywords: bool,
    },
    /// COPY of `uids` from `from` to `to`; into `from` itself each one
    /// becomes a new email. `bytes` is the most it can add.
    Copy {
        account: usize,
        from: MailboxId,
        to: MailboxId,
        uids: Vec<u32>,
        bytes: u64,
    },
    Move {
        account: usize,
        from: MailboxId,
        to: MailboxId,
        uids: Vec<u32>,
    },
    Expunge {
        account: usize,
        mailbox: MailboxId,
        uids: Vec<u32>,
    },
    Destroy {
        account: usize,
        emails: Vec<EmailId>,
    },
    Limit {
        account: usize,
        limit: Option<u64>,
    },
}

impl Op {
    fn account(&self) -> usize {
        match self {
            Op::Deliver { account, .. }
            | Op::Copy { account, .. }
            | Op::Move { account, .. }
            | Op::Expunge { account, .. }
            | Op::Destroy { account, .. }
            | Op::Limit { account, .. } => *account,
        }
    }

    /// The most this operation can add to its account's usage.
    fn adds_at_most(&self) -> u64 {
        match self {
            Op::Deliver { size, .. } => *size,
            Op::Copy { bytes, .. } => *bytes,
            _ => 0,
        }
    }

    fn enforced(&self) -> bool {
        match self {
            Op::Deliver { check, .. } => *check == QuotaCheck::Enforce,
            Op::Copy { .. } => true,
            _ => false,
        }
    }
}

#[derive(Debug)]
enum Done {
    Ok,
    OverQuota,
    /// Read through `Debug`, in the trace.
    Refused(#[allow(dead_code)] Refusal),
    Failed(String),
}

fn done<T>(result: Result<T, StoreError>) -> Done {
    match result {
        Ok(_) => Done::Ok,
        Err(StoreError::Refused(Refusal::OverQuota)) => Done::OverQuota,
        Err(StoreError::Refused(why)) => Done::Refused(why),
        Err(other) => Done::Failed(other.to_string()),
    }
}

async fn run(store: Arc<PostgresStore>, accts: Arc<Vec<Acct>>, op: Op, tag: u64) -> Done {
    let acct = &accts[op.account()];
    let id = acct.account.id;
    match op {
        Op::Deliver {
            size,
            check,
            both,
            nowhere,
            keywords,
            ..
        } => {
            let mailbox = if nowhere { i64::MAX } else { acct.inbox };
            let mut new = email(acct, mailbox, size, tag % 7, check);
            if both {
                new.extra_mailboxes = vec![acct.archive];
            }
            if keywords {
                new.keywords.keywords = (0..=MAX_KEYWORDS).map(|i| format!("k{i}")).collect();
            }
            done(store.deliver(new).await)
        }
        Op::Copy { from, to, uids, .. } => done(store.copy_messages(id, from, uids, to).await),
        Op::Move { from, to, uids, .. } => done(store.move_messages(id, from, uids, to).await),
        Op::Expunge { mailbox, uids, .. } => {
            let change = FlagChange {
                op: FlagOp::Add,
                sys_flags: 0,
                deleted: true,
            };
            if let Err(error) = store.store_flags(id, mailbox, uids.clone(), change).await {
                return done::<()>(Err(error));
            }
            done(store.expunge(id, mailbox, Some(uids)).await)
        }
        Op::Destroy { emails, .. } => done(store.destroy_emails(id, emails).await),
        Op::Limit { limit, .. } => {
            let update = AccountUpdate {
                quota_bytes: Some(limit),
                ..AccountUpdate::default()
            };
            done(store.update_account(id, update).await)
        }
    }
}

async fn setup() -> (Arc<PostgresStore>, Arc<Vec<Acct>>) {
    let store = Arc::new(testing::store().await);
    let org = store.create_org("o").await.unwrap();
    store.add_domain(org, "example.org").await.unwrap();
    let mut accts = Vec::new();
    for name in ["ana", "bea"] {
        let account = store
            .create_account(org, &format!("{name}@example.org"), name)
            .await
            .unwrap();
        let inbox = store.mailbox_by_name(account.id, "INBOX").await.unwrap();
        let archive = NewMailbox {
            parent_id: None,
            name: "Keep".into(),
            subscribed: true,
        };
        let archive = store.create_mailbox(account.id, archive).await.unwrap();
        accts.push(Acct {
            account,
            inbox: inbox.unwrap().id,
            archive: archive.id,
        });
    }
    (store, Arc::new(accts))
}

/// Usage and limit, as the row holds them.
async fn row(store: &PostgresStore, acct: &Acct) -> (u64, Option<u64>) {
    let quota = store.quota(acct.account.id).await.unwrap();
    (quota.used, quota.limit)
}

/// Rules 1 and 3 against the database, as one list of broken things.
async fn consistency(store: &PostgresStore, accts: &[Acct]) -> Vec<String> {
    let mut broken = Vec::new();
    let mut conn = store.pool.acquire().await.unwrap();
    for acct in accts {
        let id = acct.account.id.to_string();
        let r = sqlx::query(
            "SELECT a.quota_used, CAST(COALESCE((SELECT SUM(size) FROM email e \
             WHERE e.account_id = a.id), 0) AS BIGINT) AS sum FROM account a WHERE a.id = $1",
        )
        .bind(&id)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        let used: i64 = r.get("quota_used");
        let sum: i64 = r.get("sum");
        if used != sum {
            broken.push(format!("rule 1: {id} quota_used {used}, emails sum {sum}"));
        }
        let orphans: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM email e WHERE e.account_id = $1 AND NOT EXISTS \
             (SELECT 1 FROM mailbox_message m WHERE m.account_id = e.account_id \
              AND m.email_id = e.id)",
        )
        .bind(&id)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        if orphans != 0 {
            broken.push(format!("rule 3: {id} has {orphans} emails in no mailbox"));
        }
        let dangling: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM mailbox_message m WHERE m.account_id = $1 AND NOT EXISTS \
             (SELECT 1 FROM email e WHERE e.account_id = m.account_id AND e.id = m.email_id)",
        )
        .bind(&id)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        if dangling != 0 {
            broken.push(format!(
                "rule 3: {id} has {dangling} placements without email"
            ));
        }
        let totals: Vec<(i64, i64, i64)> = sqlx::query_as(
            "SELECT b.id, b.total, (SELECT COUNT(*) FROM mailbox_message m \
             WHERE m.account_id = b.account_id AND m.mailbox_id = b.id) \
             FROM mailbox b WHERE b.account_id = $1",
        )
        .bind(&id)
        .fetch_all(&mut *conn)
        .await
        .unwrap();
        for (mailbox, total, count) in totals {
            if total != count {
                broken.push(format!(
                    "rule 3: {id} mailbox {mailbox} total {total}, holds {count}"
                ));
            }
        }
    }
    let refs: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT b.hash, b.refs, (SELECT COUNT(*) FROM email e WHERE e.org_id = b.org_id \
         AND e.blob_hash = b.hash) FROM blob b",
    )
    .fetch_all(&mut *conn)
    .await
    .unwrap();
    for (hash, refs, count) in refs {
        if refs != count {
            broken.push(format!(
                "rule 3: blob {} has {refs} references, {count} emails",
                &hash[hash.len() - 4..]
            ));
        }
    }
    broken
}

/// One random operation, from what the database holds now.
async fn pick(rng: &mut Rng, store: &PostgresStore, accts: &[Acct], used: &[u64]) -> Op {
    let account = rng.below(accts.len());
    let acct = &accts[account];
    let mailbox = if rng.chance(50) {
        acct.inbox
    } else {
        acct.archive
    };
    let other = if mailbox == acct.inbox {
        acct.archive
    } else {
        acct.inbox
    };
    let rows = store.messages(acct.account.id, mailbox).await.unwrap();
    let some = |rng: &mut Rng| -> Vec<&rp_store::MessageRow> {
        let mut picked: Vec<_> = rows.iter().filter(|_| rng.chance(40)).collect();
        if picked.is_empty()
            && let Some(row) = rows.get(rng.below(rows.len()))
        {
            picked.push(row);
        }
        picked
    };
    match rng.below(100) {
        0..=34 => Op::Deliver {
            account,
            size: UNIT * (1 + rng.below(4) as u64),
            check: if rng.chance(25) {
                QuotaCheck::Exempt
            } else {
                QuotaCheck::Enforce
            },
            both: rng.chance(20),
            nowhere: rng.chance(5),
            keywords: rng.chance(5),
        },
        35..=49 => {
            let picked = some(rng);
            let to = if rng.chance(50) { mailbox } else { other };
            Op::Copy {
                account,
                from: mailbox,
                to,
                uids: picked.iter().map(|r| r.uid).collect(),
                // Into another mailbox a message may already be there too.
                bytes: picked.iter().map(|r| r.size).sum(),
            }
        }
        50..=59 => Op::Move {
            account,
            from: mailbox,
            to: other,
            uids: some(rng).iter().map(|r| r.uid).collect(),
        },
        60..=71 => Op::Expunge {
            account,
            mailbox,
            uids: some(rng).iter().map(|r| r.uid).collect(),
        },
        72..=81 => Op::Destroy {
            account,
            emails: some(rng).iter().map(|r| r.email_id).collect(),
        },
        _ => {
            // Around the usage, below it too, and sometimes none.
            let around = used[account] / UNIT;
            let limit = if rng.chance(15) {
                None
            } else {
                let low = around.saturating_sub(3);
                Some(UNIT * (low + rng.below(7) as u64))
            };
            Op::Limit { account, limit }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quota_model() {
    let seed = seed();
    let batches = std::env::var(BATCHES_VAR)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_BATCHES);
    let mut rng = Rng(seed);
    let (store, accts) = setup().await;
    // Start limited, so enforcement is met from the first batch.
    for acct in accts.iter() {
        let update = AccountUpdate {
            quota_bytes: Some(Some(6 * UNIT)),
            ..AccountUpdate::default()
        };
        store.update_account(acct.account.id, update).await.unwrap();
    }
    let mut trace = String::new();
    let mut tag = 0u64;
    let mut refusals = 0usize;
    let mut fits = 0usize;
    for batch in 0..batches {
        let mut before = Vec::new();
        for acct in accts.iter() {
            before.push(row(&store, acct).await);
        }
        let used: Vec<u64> = before.iter().map(|(u, _)| *u).collect();
        let count = 2 + rng.below(5);
        let mut ops = Vec::with_capacity(count);
        for _ in 0..count {
            ops.push(pick(&mut rng, &store, &accts, &used).await);
        }
        let mut tasks = Vec::new();
        for op in &ops {
            tag += 1;
            let task = tokio::spawn(run(store.clone(), accts.clone(), op.clone(), tag));
            tasks.push(task);
        }
        let mut results = Vec::with_capacity(count);
        for task in tasks {
            results.push(task.await.expect("an operation panicked"));
        }

        let mut broken = consistency(&store, &accts).await;
        for (i, acct) in accts.iter().enumerate() {
            let (u0, l0) = before[i];
            let (u1, _) = row(&store, acct).await;
            let mine: Vec<(&Op, &Done)> = ops
                .iter()
                .zip(&results)
                .filter(|(op, _)| op.account() == i)
                .collect();
            // Every limit in force during the batch: the one before, and
            // each one set in it.
            let mut limits = vec![l0];
            for (op, result) in &mine {
                if let (Op::Limit { limit, .. }, Done::Ok) = (op, result) {
                    limits.push(*limit);
                }
            }
            let exempt_added: u64 = mine
                .iter()
                .filter(|(op, r)| matches!(r, Done::Ok) && !op.enforced())
                .map(|(op, _)| op.adds_at_most())
                .sum();
            if limits.iter().all(Option::is_some) {
                let highest = limits.iter().flatten().max().copied().unwrap_or(0);
                let bound = u0.max(highest) + exempt_added;
                if u1 > bound {
                    broken.push(format!(
                        "rule 2: account {i} used {u1} > max({u0}, {highest}) + {exempt_added}"
                    ));
                }
            }
            let lowest = limits.iter().flatten().min().copied();
            for (n, (op, result)) in mine.iter().enumerate() {
                match result {
                    Done::OverQuota if !op.enforced() => {
                        broken.push(format!("rule 6: exempt {op:?} refused for quota"));
                    }
                    Done::OverQuota => {
                        refusals += 1;
                        let others: u64 = mine
                            .iter()
                            .enumerate()
                            .filter(|(m, (_, r))| *m != n && matches!(r, Done::Ok))
                            .map(|(_, (o, _))| o.adds_at_most())
                            .sum();
                        let could_fit = match lowest {
                            None => true,
                            Some(limit) => u0 + others + op.adds_at_most() <= limit,
                        };
                        if could_fit {
                            broken.push(format!(
                                "rule 2: {op:?} refused, but {u0} + {others} + its bytes \
                                 fit under {lowest:?}"
                            ));
                        }
                    }
                    Done::Ok if op.enforced() && op.adds_at_most() > 0 => fits += 1,
                    Done::Failed(error) => broken.push(format!("{op:?} failed: {error}")),
                    _ => {}
                }
            }
        }
        let _ = writeln!(trace, "batch {batch}: before {before:?}");
        for (op, result) in ops.iter().zip(&results) {
            let _ = writeln!(trace, "  {op:?} -> {result:?}");
        }
        if !broken.is_empty() {
            panic!(
                "seed {seed} ({SEED_VAR}={seed}), batch {batch}:\n{}\ntrace:\n{trace}",
                broken.join("\n")
            );
        }
    }
    // The run met both sides of the rule, or it proved little.
    assert!(
        refusals > 0 && fits > 0,
        "seed {seed}: {refusals} refusals, {fits} enforced writes that fit"
    );
}

async fn limit(store: &PostgresStore, acct: &Acct, limit: Option<u64>) {
    let update = AccountUpdate {
        quota_bytes: Some(limit),
        ..AccountUpdate::default()
    };
    store.update_account(acct.account.id, update).await.unwrap();
}

fn over_quota<T: std::fmt::Debug>(result: Result<T, StoreError>) {
    match result {
        Err(StoreError::Refused(Refusal::OverQuota)) => {}
        other => panic!("not refused for quota: {other:?}"),
    }
}

#[tokio::test]
async fn an_exact_fit_is_stored_and_one_octet_more_is_not() {
    let (store, accts) = setup().await;
    let ana = &accts[0];
    limit(&store, ana, Some(300)).await;
    store
        .deliver(email(ana, ana.inbox, 200, 1, QuotaCheck::Enforce))
        .await
        .unwrap();
    over_quota(
        store
            .deliver(email(ana, ana.inbox, 101, 2, QuotaCheck::Enforce))
            .await,
    );
    store
        .deliver(email(ana, ana.inbox, 100, 3, QuotaCheck::Enforce))
        .await
        .unwrap();
    assert_eq!(row(&store, ana).await, (300, Some(300)));
}

#[tokio::test]
async fn exempt_mail_passes_the_limit_and_then_enforced_mail_waits() {
    let (store, accts) = setup().await;
    let ana = &accts[0];
    limit(&store, ana, Some(100)).await;
    store
        .deliver(email(ana, ana.inbox, 250, 1, QuotaCheck::Exempt))
        .await
        .unwrap();
    assert_eq!(row(&store, ana).await.0, 250);
    over_quota(
        store
            .deliver(email(ana, ana.inbox, 1, 2, QuotaCheck::Enforce))
            .await,
    );
    // A limit of 0 refuses everything enforced, and nothing else.
    limit(&store, ana, Some(0)).await;
    store
        .deliver(email(ana, ana.inbox, 10, 3, QuotaCheck::Exempt))
        .await
        .unwrap();
    over_quota(
        store
            .deliver(email(ana, ana.inbox, 1, 4, QuotaCheck::Enforce))
            .await,
    );
}

#[tokio::test]
async fn a_refused_delivery_leaves_nothing() {
    let (store, accts) = setup().await;
    let ana = &accts[0];
    limit(&store, ana, Some(100)).await;
    let state = store.state(ana.account.id, "email").await.unwrap();
    let mut over = email(ana, ana.inbox, 101, 1, QuotaCheck::Enforce);
    over.extra_mailboxes = vec![ana.archive];
    over_quota(store.deliver(over).await);
    assert_eq!(store.state(ana.account.id, "email").await.unwrap(), state);
    assert!(
        store
            .messages(ana.account.id, ana.inbox)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(row(&store, ana).await.0, 0);
    assert!(consistency(&store, &accts).await.is_empty());
    let blobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM blob")
        .fetch_one(&store.pool)
        .await
        .unwrap();
    assert_eq!(blobs, 0, "a refused delivery referenced its blob");
}

#[tokio::test]
async fn a_copy_counts_only_when_it_makes_a_new_email() {
    let (store, accts) = setup().await;
    let ana = &accts[0];
    let id = ana.account.id;
    let first = store
        .deliver(email(ana, ana.inbox, 100, 1, QuotaCheck::Exempt))
        .await
        .unwrap();
    limit(&store, ana, Some(50)).await;
    // Into another mailbox: the same email, no new usage, over quota or not.
    let pairs = store
        .copy_messages(id, ana.inbox, vec![first.uid], ana.archive)
        .await
        .unwrap();
    assert_eq!(pairs.len(), 1);
    assert_eq!(row(&store, ana).await.0, 100);
    // Into the same mailbox: a new email, refused whole.
    let before = store.messages(id, ana.inbox).await.unwrap();
    over_quota(
        store
            .copy_messages(id, ana.inbox, vec![first.uid], ana.inbox)
            .await,
    );
    assert_eq!(store.messages(id, ana.inbox).await.unwrap(), before);
    limit(&store, ana, Some(200)).await;
    store
        .copy_messages(id, ana.inbox, vec![first.uid], ana.inbox)
        .await
        .unwrap();
    assert_eq!(row(&store, ana).await.0, 200);
    assert!(consistency(&store, &accts).await.is_empty());
}

#[tokio::test]
async fn taking_things_away_works_far_over_quota() {
    let (store, accts) = setup().await;
    let ana = &accts[0];
    let id = ana.account.id;
    let mut uids = Vec::new();
    for tag in 0..3 {
        let new = email(ana, ana.inbox, 1_000, tag, QuotaCheck::Exempt);
        uids.push(store.deliver(new).await.unwrap());
    }
    limit(&store, ana, Some(0)).await;
    store
        .move_messages(id, ana.inbox, vec![uids[0].uid], ana.archive)
        .await
        .unwrap();
    let seen = FlagChange {
        op: FlagOp::Add,
        sys_flags: flags::SEEN,
        deleted: true,
    };
    store
        .store_flags(id, ana.inbox, vec![uids[1].uid], seen)
        .await
        .unwrap();
    store.expunge(id, ana.inbox, None).await.unwrap();
    store
        .destroy_emails(id, vec![uids[2].email_id])
        .await
        .unwrap();
    assert_eq!(row(&store, ana).await, (1_000, Some(0)));
    assert!(consistency(&store, &accts).await.is_empty());
}

/// Two enforced writes that each fit, but not both: exactly one commits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_writes_cannot_share_the_last_room() {
    let (store, accts) = setup().await;
    let ana = accts[0].clone();
    limit(&store, &ana, Some(150)).await;
    for round in 0..20u64 {
        let mut tasks = Vec::new();
        for n in 0..2 {
            let store = store.clone();
            let new = email(&ana, ana.inbox, 100, round * 2 + n, QuotaCheck::Enforce);
            tasks.push(tokio::spawn(async move { store.deliver(new).await }));
        }
        let mut stored = 0;
        for task in tasks {
            match task.await.unwrap() {
                Ok(_) => stored += 1,
                Err(StoreError::Refused(Refusal::OverQuota)) => {}
                Err(other) => panic!("{other}"),
            }
        }
        assert_eq!(stored, 1, "round {round}");
        assert_eq!(row(&store, &ana).await.0, 100);
        let rows = store.messages(ana.account.id, ana.inbox).await.unwrap();
        let ids: Vec<EmailId> = rows.iter().map(|r| r.email_id).collect();
        store.destroy_emails(ana.account.id, ids).await.unwrap();
    }
}
