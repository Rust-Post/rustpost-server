//! Behaviour every `Store` backend must have. Each backend crate runs this
//! whole suite, so SQLite and PostgreSQL cannot silently diverge.

use crate::{Account, FlagChange, FlagOp, Mailbox, NewEmail, Store, StoreError};
use rm_core::{BlobHash, MailboxId, flags};
use std::sync::Arc;

async fn fixture(store: &dyn Store) -> (Account, Mailbox) {
    let org = store.create_org("Org").await.unwrap();
    let domain = format!("{}.test", uuid::Uuid::now_v7().simple());
    store.add_domain(org, &domain).await.unwrap();
    let account = store
        .create_account(org, &format!("Ana@{domain}"), "Ana")
        .await
        .unwrap();
    let inbox = store
        .mailbox_by_name(account.id, "INBOX")
        .await
        .unwrap()
        .unwrap();
    (account, inbox)
}

fn email(account: &Account, mailbox: MailboxId, tag: &str) -> NewEmail {
    NewEmail {
        org_id: account.org_id,
        account_id: account.id,
        mailbox_id: mailbox,
        blob_hash: BlobHash(format!("{tag:0>64}")),
        size: 100,
        internal_date: 1_700_000_000,
        sys_flags: 0,
        meta: "{}".into(),
    }
}

fn seen(op: FlagOp) -> FlagChange {
    FlagChange {
        op,
        sys_flags: flags::SEEN,
        deleted: false,
    }
}

fn deleted() -> FlagChange {
    FlagChange {
        op: FlagOp::Add,
        sys_flags: 0,
        deleted: true,
    }
}

/// Runs every check. `make` returns a fresh, empty store each time.
pub async fn run_all<F, Fut>(make: F)
where
    F: Fn() -> Fut,
    Fut: Future<Output = Arc<dyn Store>>,
{
    lookups_ignore_case(make().await).await;
    account_gets_default_mailboxes(make().await).await;
    duplicate_login_conflicts(make().await).await;
    uids_and_modseqs_increase(make().await).await;
    concurrent_delivery_is_serialized(make().await).await;
    flags_bump_modseq_and_counters(make().await).await;
    noop_flag_change_consumes_nothing(make().await).await;
    uids_are_never_reused_after_expunge(make().await).await;
    expunge_respects_uid_filter(make().await).await;
    shared_blob_keeps_refs_until_last_email(make().await).await;
    change_log_is_gapless_for_consumers(make().await).await;
    credentials_upsert(make().await).await;
    web_session_expires_absolutely(make().await).await;
    web_session_idle_timeout(make().await).await;
    web_session_touch_extends_idle(make().await).await;
    web_session_delete(make().await).await;
    web_session_unknown_token(make().await).await;
    web_session_purge_expired(make().await).await;
    email_record_lists_its_mailboxes(make().await).await;
    state_follows_the_change_log(make().await).await;
    queue_claims_are_exclusive_under_concurrency(make().await).await;
    queue_reclaims_expired_leases(make().await).await;
    queue_retries_on_schedule(make().await).await;
    queue_completes_after_every_recipient(make().await).await;
    dkim_first_key_wins(make().await).await;
}

async fn lookups_ignore_case(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    let upper = account.login.to_uppercase();
    assert_eq!(
        store.account_by_login(&upper).await.unwrap().unwrap().id,
        account.id
    );
    assert_eq!(
        store.account_by_address(&upper).await.unwrap().unwrap().id,
        account.id
    );
    let (_, domain) = account.login.rsplit_once('@').unwrap();
    assert!(store.domain_exists(&domain.to_uppercase()).await.unwrap());
    assert!(!store.domain_exists("nope.invalid").await.unwrap());
    assert_eq!(
        store.org_of_domain(domain).await.unwrap(),
        Some(account.org_id)
    );
}

async fn account_gets_default_mailboxes(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    assert_eq!(inbox.role.as_deref(), Some("inbox"));
    assert_eq!((inbox.uid_next, inbox.total), (1, 0));
    assert!(inbox.uidvalidity > 0);
    let roles: Vec<_> = store
        .mailboxes(account.id)
        .await
        .unwrap()
        .into_iter()
        .filter_map(|m| m.role)
        .collect();
    for role in ["inbox", "sent", "drafts", "trash", "junk", "archive"] {
        assert!(roles.iter().any(|r| r == role), "missing role {role}");
    }
}

async fn duplicate_login_conflicts(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    let result = store
        .create_account(account.org_id, &account.login, "Again")
        .await;
    assert!(matches!(result, Err(StoreError::Conflict(_))), "{result:?}");
}

async fn uids_and_modseqs_increase(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let a = store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    let b = store.deliver(email(&account, inbox.id, "b")).await.unwrap();
    assert_eq!((a.uid, b.uid), (1, 2));
    assert!(b.modseq > a.modseq);

    let after = store
        .mailbox_by_name(account.id, "INBOX")
        .await
        .unwrap()
        .unwrap();
    assert_eq!((after.uid_next, after.total, after.unseen), (3, 2, 2));
    assert_eq!(after.highest_modseq, b.modseq);
}

async fn concurrent_delivery_is_serialized(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let mut tasks = Vec::new();
    for i in 0..40 {
        let store = store.clone();
        let new = email(&account, inbox.id, &format!("{i:x}"));
        tasks.push(tokio::spawn(async move { store.deliver(new).await }));
    }
    let mut delivered = Vec::new();
    for task in tasks {
        delivered.push(task.await.unwrap().unwrap());
    }

    let mut uids: Vec<_> = delivered.iter().map(|d| d.uid).collect();
    uids.sort_unstable();
    assert_eq!(uids, (1..=40).collect::<Vec<_>>());

    // Modseq must follow UID order: this is what makes "fetch since" safe.
    delivered.sort_by_key(|d| d.uid);
    assert!(delivered.windows(2).all(|w| w[0].modseq < w[1].modseq));
}

async fn flags_bump_modseq_and_counters(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let d = store.deliver(email(&account, inbox.id, "a")).await.unwrap();

    let changed = store
        .store_flags(account.id, inbox.id, vec![d.uid], seen(FlagOp::Add))
        .await
        .unwrap();
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].sys_flags, flags::SEEN);
    assert!(changed[0].modseq > d.modseq);

    let after = store
        .mailbox_by_name(account.id, "INBOX")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.unseen, 0);
    assert_eq!(after.highest_modseq, changed[0].modseq);

    store
        .store_flags(account.id, inbox.id, vec![d.uid], seen(FlagOp::Remove))
        .await
        .unwrap();
    let after = store
        .mailbox_by_name(account.id, "INBOX")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.unseen, 1);

    let replaced = store
        .store_flags(
            account.id,
            inbox.id,
            vec![d.uid],
            FlagChange {
                op: FlagOp::Replace,
                sys_flags: flags::FLAGGED,
                deleted: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(replaced[0].sys_flags, flags::FLAGGED);
    assert!(replaced[0].deleted);
}

async fn noop_flag_change_consumes_nothing(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let d = store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    let changed = store
        .store_flags(account.id, inbox.id, vec![d.uid, 999], seen(FlagOp::Remove))
        .await
        .unwrap();
    assert!(changed.is_empty());
    let row = store.messages(account.id, inbox.id).await.unwrap();
    assert_eq!(row[0].modseq, d.modseq);
}

async fn uids_are_never_reused_after_expunge(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let a = store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    store
        .store_flags(account.id, inbox.id, vec![a.uid], deleted())
        .await
        .unwrap();
    assert_eq!(
        store.expunge(account.id, inbox.id, None).await.unwrap(),
        vec![a.uid]
    );
    assert!(
        store
            .messages(account.id, inbox.id)
            .await
            .unwrap()
            .is_empty()
    );

    let b = store.deliver(email(&account, inbox.id, "b")).await.unwrap();
    assert_eq!(b.uid, a.uid + 1);
    let after = store
        .mailbox_by_name(account.id, "INBOX")
        .await
        .unwrap()
        .unwrap();
    assert_eq!((after.total, after.unseen), (1, 1));
}

async fn expunge_respects_uid_filter(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let a = store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    let b = store.deliver(email(&account, inbox.id, "b")).await.unwrap();
    store
        .store_flags(account.id, inbox.id, vec![a.uid, b.uid], deleted())
        .await
        .unwrap();
    let gone = store
        .expunge(account.id, inbox.id, Some(vec![b.uid]))
        .await
        .unwrap();
    assert_eq!(gone, vec![b.uid]);
    let left = store.messages(account.id, inbox.id).await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].uid, a.uid);
    assert!(left[0].deleted);
}

async fn shared_blob_keeps_refs_until_last_email(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let a = store
        .deliver(email(&account, inbox.id, "same"))
        .await
        .unwrap();
    let b = store
        .deliver(email(&account, inbox.id, "same"))
        .await
        .unwrap();
    let hash = email(&account, inbox.id, "same").blob_hash;
    assert_eq!(store.blob_refs(account.org_id, &hash).await.unwrap(), 2);

    store
        .store_flags(account.id, inbox.id, vec![a.uid], deleted())
        .await
        .unwrap();
    store.expunge(account.id, inbox.id, None).await.unwrap();
    assert_eq!(store.blob_refs(account.org_id, &hash).await.unwrap(), 1);

    store
        .store_flags(account.id, inbox.id, vec![b.uid], deleted())
        .await
        .unwrap();
    store.expunge(account.id, inbox.id, None).await.unwrap();
    assert_eq!(store.blob_refs(account.org_id, &hash).await.unwrap(), 0);
}

async fn change_log_is_gapless_for_consumers(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let start = store
        .changes_since(account.id, 0, 1000)
        .await
        .unwrap()
        .last()
        .unwrap()
        .seq;

    let a = store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    store
        .store_flags(account.id, inbox.id, vec![a.uid], seen(FlagOp::Add))
        .await
        .unwrap();

    let changes = store.changes_since(account.id, start, 1000).await.unwrap();
    assert!(changes.windows(2).all(|w| w[0].seq < w[1].seq));
    assert!(
        changes
            .iter()
            .any(|c| c.kind == "email" && c.object_id == a.email_id && c.op == "c")
    );
    assert!(
        changes
            .iter()
            .any(|c| c.kind == "email" && c.object_id == a.email_id && c.op == "u")
    );

    let limited = store.changes_since(account.id, start, 1).await.unwrap();
    assert_eq!(limited.len(), 1);
}

async fn credentials_upsert(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    assert!(
        store
            .credential(account.id, "password")
            .await
            .unwrap()
            .is_none()
    );
    store
        .set_credential(account.id, "password", "one")
        .await
        .unwrap();
    store
        .set_credential(account.id, "password", "two")
        .await
        .unwrap();
    assert_eq!(
        store
            .credential(account.id, "password")
            .await
            .unwrap()
            .as_deref(),
        Some("two")
    );
}

/// PostgreSQL runs every check against one database, so hashes must not
/// collide between runs.
fn token_hash() -> String {
    format!("{:0>64}", uuid::Uuid::now_v7().simple())
}

const DAY: i64 = 86_400;

async fn web_session_expires_absolutely(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    let hash = token_hash();
    store
        .create_web_session(&hash, account.id, 1_000, 2_000)
        .await
        .unwrap();
    let found = store.web_session(&hash, 1_999, 0).await.unwrap();
    assert_eq!(found, Some(account));
    assert_eq!(store.web_session(&hash, 2_000, 0).await.unwrap(), None);
}

async fn web_session_idle_timeout(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    let hash = token_hash();
    store
        .create_web_session(&hash, account.id, 1_000, 1_000 + DAY)
        .await
        .unwrap();
    // Within the touch interval, so this lookup does not move last use.
    assert!(
        store
            .web_session(&hash, 1_050, 950)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .web_session(&hash, 1_101, 1_001)
            .await
            .unwrap()
            .is_none()
    );
}

async fn web_session_touch_extends_idle(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    let hash = token_hash();
    store
        .create_web_session(&hash, account.id, 1_000, 1_000 + DAY)
        .await
        .unwrap();
    let touch = 1_000 + crate::WEB_SESSION_TOUCH_SECS + 20;
    assert!(
        store
            .web_session(&hash, touch, touch - 100)
            .await
            .unwrap()
            .is_some()
    );
    // Idle since creation, but not since the touch.
    let later = touch + 70;
    assert!(
        store
            .web_session(&hash, later, later - 100)
            .await
            .unwrap()
            .is_some()
    );
}

async fn web_session_delete(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    let (kept, gone) = (token_hash(), token_hash());
    for hash in [&kept, &gone] {
        store
            .create_web_session(hash, account.id, 1_000, 1_000 + DAY)
            .await
            .unwrap();
    }
    store.delete_web_session(&gone).await.unwrap();
    assert!(store.web_session(&gone, 1_001, 0).await.unwrap().is_none());
    assert!(store.web_session(&kept, 1_001, 0).await.unwrap().is_some());
    store.delete_web_session(&gone).await.unwrap();
}

async fn web_session_unknown_token(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    store
        .create_web_session(&token_hash(), account.id, 1_000, 1_000 + DAY)
        .await
        .unwrap();
    assert!(
        store
            .web_session(&token_hash(), 1_001, 0)
            .await
            .unwrap()
            .is_none()
    );
    let hash = token_hash();
    store
        .create_web_session(&hash, account.id, 1_000, 1_000 + DAY)
        .await
        .unwrap();
    let again = store
        .create_web_session(&hash, account.id, 1_000, 1_000 + DAY)
        .await;
    assert!(matches!(again, Err(StoreError::Conflict(_))), "{again:?}");
}

async fn web_session_purge_expired(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    let (absolute, idle, live) = (token_hash(), token_hash(), token_hash());
    let now = 10 * DAY;
    store
        .create_web_session(&absolute, account.id, now - 100, now)
        .await
        .unwrap();
    store
        .create_web_session(&idle, account.id, now - DAY, now + DAY)
        .await
        .unwrap();
    store
        .create_web_session(&live, account.id, now - 100, now + DAY)
        .await
        .unwrap();
    let removed = store
        .delete_expired_web_sessions(now, now - 1_000)
        .await
        .unwrap();
    // Other checks may share the database, so only a lower bound holds.
    assert!(removed >= 2, "removed {removed}");
    let cutoff = now - 10 * DAY;
    for hash in [&absolute, &idle] {
        assert!(
            store
                .web_session(hash, now - 200, cutoff)
                .await
                .unwrap()
                .is_none()
        );
    }
    assert!(
        store
            .web_session(&live, now, cutoff)
            .await
            .unwrap()
            .is_some()
    );
}

async fn email_record_lists_its_mailboxes(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let d = store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    store
        .store_flags(account.id, inbox.id, vec![d.uid], seen(FlagOp::Add))
        .await
        .unwrap();

    let record = store.email(account.id, d.email_id).await.unwrap().unwrap();
    assert_eq!(record.id, d.email_id);
    assert_eq!(record.blob_hash, email(&account, inbox.id, "a").blob_hash);
    assert_eq!((record.size, record.internal_date), (100, 1_700_000_000));
    assert_eq!(record.sys_flags, flags::SEEN);
    assert_eq!(
        record.mailboxes,
        vec![crate::InMailbox {
            mailbox_id: inbox.id,
            uid: d.uid,
            deleted: false,
        }]
    );
    assert!(store.email(account.id, 999_999).await.unwrap().is_none());

    // Ids are per account, so another account must not see this one's email.
    let (other, _) = fixture(&*store).await;
    assert!(store.email(other.id, d.email_id).await.unwrap().is_none());
}

async fn state_follows_the_change_log(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    assert_eq!(store.state(account.id, "nothing").await.unwrap(), 0);
    assert!(store.state(account.id, "mailbox").await.unwrap() > 0);

    let d = store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    assert_eq!(store.state(account.id, "email").await.unwrap(), d.email_id);
    assert_eq!(store.state(account.id, "mailbox").await.unwrap(), d.modseq);

    let changed = store
        .store_flags(account.id, inbox.id, vec![d.uid], seen(FlagOp::Add))
        .await
        .unwrap();
    assert_eq!(
        store.state(account.id, "email").await.unwrap(),
        changed[0].modseq
    );
}

// Queue checks. Claims see every due row in the database, and PostgreSQL
// shares one database between checks and runs. So each check uses its own
// clock, earlier than the previous check's, finishes what it enqueues, and
// only asserts on its own message's rows.

fn queued(account: &Account, created_at: i64, count: usize) -> crate::NewQueuedMessage {
    let id = uuid::Uuid::now_v7().simple().to_string();
    crate::NewQueuedMessage {
        id: id.clone(),
        org_id: account.org_id,
        account_id: account.id,
        blob_hash: BlobHash(format!("{id:0>64}")),
        size: 10,
        mail_from: account.login.clone(),
        created_at,
        expires_at: created_at + 5 * DAY,
        recipients: (0..count)
            .map(|i| (format!("r{i}@remote.test"), "remote.test".to_owned()))
            .collect(),
    }
}

/// Claims until nothing is due, keeping only `message`'s rows.
async fn claim_own(
    store: &dyn Store,
    owner: &str,
    now: i64,
    lease: i64,
    message: &str,
) -> Vec<crate::QueuedRcpt> {
    let mut own = Vec::new();
    loop {
        let got = store
            .claim_deliveries(owner, now, now + lease, 10)
            .await
            .unwrap();
        if got.is_empty() {
            return own;
        }
        own.extend(got.into_iter().filter(|r| r.message_id == message));
    }
}

fn update(
    rcpt: &crate::QueuedRcpt,
    result: crate::DeliveryResult,
    reply: &str,
    now: i64,
) -> crate::DeliveryUpdate {
    crate::DeliveryUpdate {
        message_id: rcpt.message_id.clone(),
        rcpt: rcpt.rcpt.clone(),
        result,
        reply: reply.into(),
        now,
        delay_notified: false,
    }
}

async fn queue_claims_are_exclusive_under_concurrency(store: Arc<dyn Store>) {
    const T: i64 = 4_000_000;
    let (account, _) = fixture(&*store).await;
    let message = queued(&account, T, 40);
    store.enqueue(message.clone()).await.unwrap();
    assert_eq!(
        store
            .blob_refs(account.org_id, &message.blob_hash)
            .await
            .unwrap(),
        1
    );

    let mut tasks = Vec::new();
    for worker in 0..8 {
        let (store, id) = (store.clone(), message.id.clone());
        tasks.push(tokio::spawn(async move {
            let owner = format!("w{worker}-{}", uuid::Uuid::now_v7().simple());
            let mut mine = Vec::new();
            loop {
                let got = store.claim_deliveries(&owner, T, T + 60, 3).await.unwrap();
                if got.is_empty() {
                    return (owner, mine);
                }
                mine.extend(got.into_iter().filter(|r| r.message_id == id));
            }
        }));
    }
    let mut claimed = Vec::new();
    for task in tasks {
        let (owner, mine) = task.await.unwrap();
        for rcpt in mine {
            assert_eq!(rcpt.lease_owner.as_deref(), Some(owner.as_str()));
            assert_eq!(rcpt.lease_expires_at, Some(T + 60));
            claimed.push((owner.clone(), rcpt));
        }
    }
    let mut addresses: Vec<_> = claimed.iter().map(|(_, r)| r.rcpt.clone()).collect();
    addresses.sort();
    addresses.dedup();
    assert_eq!(addresses.len(), 40, "every recipient claimed exactly once");
    assert_eq!(claimed.len(), 40);
    assert!(
        claim_own(&*store, "late", T, 60, &message.id)
            .await
            .is_empty()
    );

    for (owner, rcpt) in &claimed {
        let done = update(rcpt, crate::DeliveryResult::Delivered, "250 ok", T + 1);
        assert!(store.finish_delivery(owner, done).await.unwrap());
    }
    let stored = store.queued_message(&message.id).await.unwrap().unwrap();
    assert_eq!(stored.done_at, Some(T + 1));
    assert_eq!(stored.mail_from, account.login);
    assert_eq!(
        store
            .blob_refs(account.org_id, &message.blob_hash)
            .await
            .unwrap(),
        0
    );
    let rcpts = store.queued_recipients(&message.id).await.unwrap();
    assert!(
        rcpts
            .iter()
            .all(|r| r.status == crate::RcptStatus::Delivered
                && r.attempts == 1
                && r.lease_owner.is_none())
    );
}

async fn queue_reclaims_expired_leases(store: Arc<dyn Store>) {
    const T: i64 = 3_000_000;
    let (account, _) = fixture(&*store).await;
    let message = queued(&account, T, 1);
    store.enqueue(message.clone()).await.unwrap();

    let first = claim_own(&*store, "a", T, 60, &message.id).await;
    assert_eq!(first.len(), 1);
    // Still leased: nobody else may take it.
    assert!(
        claim_own(&*store, "b", T + 59, 60, &message.id)
            .await
            .is_empty()
    );
    // The holder died; once the lease runs out, another worker gets it.
    let second = claim_own(&*store, "b", T + 60, 60, &message.id).await;
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].lease_owner.as_deref(), Some("b"));

    // The first worker's late result is dropped; the new holder's counts.
    let late = update(&first[0], crate::DeliveryResult::Delivered, "250", T + 61);
    assert!(!store.finish_delivery("a", late).await.unwrap());
    let done = update(&second[0], crate::DeliveryResult::Delivered, "250", T + 62);
    assert!(store.finish_delivery("b", done.clone()).await.unwrap());
    assert!(!store.finish_delivery("b", done).await.unwrap());
    let rcpts = store.queued_recipients(&message.id).await.unwrap();
    assert_eq!(rcpts[0].status, crate::RcptStatus::Delivered);
    assert_eq!(rcpts[0].attempts, 1);
}

async fn queue_retries_on_schedule(store: Arc<dyn Store>) {
    const T: i64 = 2_000_000;
    let (account, _) = fixture(&*store).await;
    let message = queued(&account, T, 1);
    store.enqueue(message.clone()).await.unwrap();

    let claimed = claim_own(&*store, "a", T, 60, &message.id).await;
    let deferred = crate::DeliveryResult::Deferred {
        next_attempt_at: T + 300,
    };
    let retry = update(&claimed[0], deferred, "451 4.7.1 try later", T + 5);
    assert!(store.finish_delivery("a", retry).await.unwrap());
    let rcpt = &store.queued_recipients(&message.id).await.unwrap()[0];
    assert_eq!(rcpt.status, crate::RcptStatus::Pending);
    assert_eq!((rcpt.attempts, rcpt.next_attempt_at), (1, T + 300));
    assert_eq!(rcpt.last_reply.as_deref(), Some("451 4.7.1 try later"));
    assert!(rcpt.lease_owner.is_none() && !rcpt.delay_notified);
    assert!(
        store
            .queued_message(&message.id)
            .await
            .unwrap()
            .unwrap()
            .done_at
            .is_none()
    );

    assert!(
        claim_own(&*store, "b", T + 299, 60, &message.id)
            .await
            .is_empty()
    );
    let again = claim_own(&*store, "b", T + 300, 60, &message.id).await;
    assert_eq!(again.len(), 1);
    let mut failed = update(&again[0], crate::DeliveryResult::Failed, "550 no", T + 301);
    failed.delay_notified = true;
    assert!(store.finish_delivery("b", failed).await.unwrap());
    let rcpt = &store.queued_recipients(&message.id).await.unwrap()[0];
    assert_eq!((rcpt.status, rcpt.attempts), (crate::RcptStatus::Failed, 2));
    assert!(rcpt.delay_notified);

    store
        .add_delivery_event(crate::DeliveryEvent {
            message_id: message.id.clone(),
            rcpt: String::new(),
            at: T + 302,
            kind: "dsn".into(),
            detail: "failure".into(),
        })
        .await
        .unwrap();
    let kinds: Vec<_> = store
        .delivery_events(&message.id)
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.kind)
        .collect();
    assert_eq!(kinds, ["queued", "deferred", "failed", "dsn"]);

    // Only messages finished strictly before the cutoff go.
    store.purge_queue(T + 301).await.unwrap();
    assert!(store.queued_message(&message.id).await.unwrap().is_some());
    assert!(store.purge_queue(T + 302).await.unwrap() >= 1);
    assert!(store.queued_message(&message.id).await.unwrap().is_none());
    assert!(
        store
            .queued_recipients(&message.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(store.delivery_events(&message.id).await.unwrap().is_empty());
}

async fn queue_completes_after_every_recipient(store: Arc<dyn Store>) {
    const T: i64 = 1_000_000;
    let (account, _) = fixture(&*store).await;
    let message = queued(&account, T, 2);
    store.enqueue(message.clone()).await.unwrap();
    let refs = || store.blob_refs(account.org_id, &message.blob_hash);

    let claimed = claim_own(&*store, "a", T, 60, &message.id).await;
    assert_eq!(claimed.len(), 2);
    let first = update(&claimed[0], crate::DeliveryResult::Delivered, "250", T + 1);
    assert!(store.finish_delivery("a", first).await.unwrap());
    assert!(
        store
            .queued_message(&message.id)
            .await
            .unwrap()
            .unwrap()
            .done_at
            .is_none()
    );
    assert_eq!(refs().await.unwrap(), 1);

    let second = update(&claimed[1], crate::DeliveryResult::Failed, "550", T + 2);
    assert!(store.finish_delivery("a", second).await.unwrap());
    assert_eq!(
        store
            .queued_message(&message.id)
            .await
            .unwrap()
            .unwrap()
            .done_at,
        Some(T + 2)
    );
    assert_eq!(refs().await.unwrap(), 0);
    assert!(
        store
            .queued_message("no-such-message")
            .await
            .unwrap()
            .is_none()
    );
}

async fn dkim_first_key_wins(store: Arc<dyn Store>) {
    let domain = format!("{}.test", uuid::Uuid::now_v7().simple());
    let key = |algorithm: &str, secret: &str| crate::DkimKeyRecord {
        domain: domain.clone(),
        algorithm: algorithm.into(),
        selector: format!("{algorithm}-1"),
        private_key: secret.into(),
        created_at: 1,
    };
    assert!(store.dkim_keys(&domain).await.unwrap().is_empty());
    store.add_dkim_key(key("rsa", "first")).await.unwrap();
    store.add_dkim_key(key("rsa", "second")).await.unwrap();
    store.add_dkim_key(key("ed25519", "ed")).await.unwrap();
    let keys = store.dkim_keys(&domain.to_uppercase()).await.unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0], key("rsa", "first"));
    assert_eq!(keys[1].algorithm, "ed25519");
}
