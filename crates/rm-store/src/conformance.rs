//! Behaviour every `Store` backend must have. Each backend crate runs this
//! whole suite, so SQLite and PostgreSQL cannot silently diverge.

use crate::{
    Account, EmailChange, FlagChange, FlagOp, FlagUpdate, KeywordSet, Mailbox, MailboxChange,
    NewEmail, NewMailbox, Refusal, Store, StoreError,
};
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
    copy_shares_the_email_under_new_uids(make().await).await;
    move_keeps_the_email_and_leaves_a_tombstone(make().await).await;
    keywords_change_like_flags(make().await).await;
    email_mailboxes_follow_the_given_set(make().await).await;
    destroyed_emails_release_their_blobs(make().await).await;
    mailbox_tree_renames_and_moves(make().await).await;
    mailbox_rules_are_enforced(make().await).await;
    destroying_a_mailbox_removes_only_its_own_emails(make().await).await;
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

async fn mailbox(store: &dyn Store, account: &Account, name: &str) -> Mailbox {
    store
        .mailbox_by_name(account.id, name)
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("no mailbox {name}"))
}

fn refusal<T: std::fmt::Debug>(result: crate::Result<T>) -> Refusal {
    match result {
        Err(StoreError::Refused(why)) => why,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn keywords(op: FlagOp, list: &[&str]) -> FlagUpdate {
    FlagUpdate {
        op,
        sys_flags: 0,
        deleted: false,
        keywords: list.iter().map(|k| (*k).to_owned()).collect(),
    }
}

async fn copy_shares_the_email_under_new_uids(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let archive = mailbox(&*store, &account, "Archive").await;
    let a = store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    let b = store.deliver(email(&account, inbox.id, "b")).await.unwrap();
    store
        .store_flags(account.id, inbox.id, vec![a.uid], seen(FlagOp::Add))
        .await
        .unwrap();
    let before = store.state(account.id, "email").await.unwrap();

    let pairs = store
        .copy_messages(account.id, inbox.id, vec![b.uid, a.uid, 99], archive.id)
        .await
        .unwrap();
    assert_eq!(pairs, vec![(b.uid, 1), (a.uid, 2)]);
    let copied = store.messages(account.id, archive.id).await.unwrap();
    assert_eq!(copied[0].email_id, b.email_id);
    assert_eq!(copied[1].email_id, a.email_id);
    assert!(copied[1].modseq > before);
    let after = mailbox(&*store, &account, "Archive").await;
    assert_eq!((after.total, after.unseen, after.uid_next), (2, 1, 3));
    assert_eq!(after.highest_modseq, copied[1].modseq);
    assert!(store.state(account.id, "email").await.unwrap() > before);
    let record = store.email(account.id, a.email_id).await.unwrap().unwrap();
    assert_eq!(record.mailboxes.len(), 2);

    // The email is shared, so a flag set through one mailbox shows in both.
    store
        .store_flags(account.id, archive.id, vec![1], seen(FlagOp::Add))
        .await
        .unwrap();
    let inbox_rows = store.messages(account.id, inbox.id).await.unwrap();
    assert_eq!(inbox_rows[1].sys_flags, flags::SEEN);
    assert_eq!(mailbox(&*store, &account, "INBOX").await.unseen, 0);

    // Copying into a mailbox that already holds the email makes a new one.
    let hash = email(&account, inbox.id, "a").blob_hash;
    let again = store
        .copy_messages(account.id, inbox.id, vec![a.uid], archive.id)
        .await
        .unwrap();
    assert_eq!(again, vec![(a.uid, 3)]);
    let rows = store.messages(account.id, archive.id).await.unwrap();
    assert_ne!(rows[2].email_id, a.email_id);
    assert_eq!(rows[2].sys_flags, flags::SEEN);
    assert_eq!(store.blob_refs(account.org_id, &hash).await.unwrap(), 2);

    let missing = store
        .copy_messages(account.id, inbox.id, vec![a.uid], 999_999)
        .await;
    assert_eq!(refusal(missing), Refusal::NoMailbox);
}

async fn move_keeps_the_email_and_leaves_a_tombstone(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let trash = mailbox(&*store, &account, "Trash").await;
    let a = store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    let b = store.deliver(email(&account, inbox.id, "b")).await.unwrap();
    store
        .store_flags(account.id, inbox.id, vec![a.uid], deleted())
        .await
        .unwrap();

    let pairs = store
        .move_messages(account.id, inbox.id, vec![a.uid], trash.id)
        .await
        .unwrap();
    assert_eq!(pairs, vec![(a.uid, 1)]);
    let left = store.messages(account.id, inbox.id).await.unwrap();
    assert_eq!(left.iter().map(|r| r.uid).collect::<Vec<_>>(), vec![b.uid]);
    let moved = store.messages(account.id, trash.id).await.unwrap();
    assert_eq!(moved[0].email_id, a.email_id);
    assert!(moved[0].deleted, "IMAP flags travel with the message");
    let record = store.email(account.id, a.email_id).await.unwrap().unwrap();
    assert_eq!(record.mailboxes.len(), 1);
    assert_eq!(record.mailboxes[0].mailbox_id, trash.id);

    let inbox_after = mailbox(&*store, &account, "INBOX").await;
    assert_eq!((inbox_after.total, inbox_after.unseen), (1, 1));
    assert!(inbox_after.highest_modseq >= moved[0].modseq);
    // UIDs are never reused after a move either.
    let c = store.deliver(email(&account, inbox.id, "c")).await.unwrap();
    assert_eq!(c.uid, b.uid + 1);

    // Moving to a mailbox that already holds the email just leaves the source.
    store
        .copy_messages(account.id, inbox.id, vec![b.uid], trash.id)
        .await
        .unwrap();
    let pairs = store
        .move_messages(account.id, inbox.id, vec![b.uid], trash.id)
        .await
        .unwrap();
    assert_eq!(pairs, vec![(b.uid, 2)]);
    assert_eq!(mailbox(&*store, &account, "Trash").await.total, 2);
}

async fn keywords_change_like_flags(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let archive = mailbox(&*store, &account, "Archive").await;
    let d = store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    store
        .copy_messages(account.id, inbox.id, vec![d.uid], archive.id)
        .await
        .unwrap();

    let changed = store
        .update_flags(
            account.id,
            inbox.id,
            vec![d.uid],
            keywords(FlagOp::Add, &["work", "$label1"]),
        )
        .await
        .unwrap();
    assert_eq!(changed[0].keywords, vec!["$label1", "work"]);
    let rows = store.messages(account.id, archive.id).await.unwrap();
    assert_eq!(rows[0].keywords, vec!["$label1", "work"]);
    assert_eq!(rows[0].modseq, changed[0].modseq, "every mailbox sees it");
    assert_eq!(
        mailbox(&*store, &account, "Archive").await.highest_modseq,
        changed[0].modseq
    );
    let record = store.email(account.id, d.email_id).await.unwrap().unwrap();
    assert_eq!(record.keywords, vec!["$label1", "work"]);

    // Adding what is there already changes nothing.
    let none = store
        .update_flags(
            account.id,
            inbox.id,
            vec![d.uid],
            keywords(FlagOp::Add, &["work"]),
        )
        .await
        .unwrap();
    assert!(none.is_empty());

    let removed = store
        .update_flags(
            account.id,
            inbox.id,
            vec![d.uid],
            keywords(FlagOp::Remove, &["work"]),
        )
        .await
        .unwrap();
    assert_eq!(removed[0].keywords, vec!["$label1"]);
    assert!(removed[0].modseq > changed[0].modseq);

    // Plain flag stores leave keywords alone, even when replacing.
    store
        .store_flags(
            account.id,
            inbox.id,
            vec![d.uid],
            FlagChange {
                op: FlagOp::Replace,
                sys_flags: flags::FLAGGED,
                deleted: false,
            },
        )
        .await
        .unwrap();
    let rows = store.messages(account.id, inbox.id).await.unwrap();
    assert_eq!(rows[0].keywords, vec!["$label1"]);

    let mut many = FlagUpdate {
        op: FlagOp::Replace,
        sys_flags: flags::SEEN,
        deleted: false,
        keywords: (0..=crate::MAX_KEYWORDS).map(|i| format!("k{i}")).collect(),
    };
    let result = store
        .update_flags(account.id, inbox.id, vec![d.uid], many.clone())
        .await;
    assert_eq!(refusal(result), Refusal::TooManyKeywords);
    let rows = store.messages(account.id, inbox.id).await.unwrap();
    assert_eq!(
        rows[0].keywords,
        vec!["$label1"],
        "a refused store changes nothing"
    );
    assert_eq!(rows[0].sys_flags, flags::FLAGGED);

    many.keywords.pop();
    let replaced = store
        .update_flags(account.id, inbox.id, vec![d.uid], many)
        .await
        .unwrap();
    assert_eq!(replaced[0].keywords.len(), crate::MAX_KEYWORDS);
    assert_eq!(replaced[0].sys_flags, flags::SEEN);
    assert_eq!(mailbox(&*store, &account, "Archive").await.unseen, 0);
}

async fn email_mailboxes_follow_the_given_set(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let archive = mailbox(&*store, &account, "Archive").await;
    let trash = mailbox(&*store, &account, "Trash").await;
    let d = store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    let before = store.state(account.id, "email").await.unwrap();

    let change = |mailboxes: Vec<MailboxId>, keywords: Option<KeywordSet>| EmailChange {
        keywords,
        mailboxes: Some(mailboxes),
    };
    let changed = store
        .update_email(
            account.id,
            d.email_id,
            change(vec![trash.id, archive.id, trash.id], None),
        )
        .await
        .unwrap();
    assert!(changed);
    let record = store.email(account.id, d.email_id).await.unwrap().unwrap();
    let mut held: Vec<_> = record.mailboxes.iter().map(|m| m.mailbox_id).collect();
    held.sort_unstable();
    assert_eq!(held, vec![archive.id, trash.id]);
    assert!(
        store
            .messages(account.id, inbox.id)
            .await
            .unwrap()
            .is_empty()
    );
    let inbox_after = mailbox(&*store, &account, "INBOX").await;
    assert_eq!((inbox_after.total, inbox_after.unseen), (0, 0));
    assert_eq!(mailbox(&*store, &account, "Trash").await.unseen, 1);
    assert!(store.state(account.id, "email").await.unwrap() > before);

    // The same set again is no change at all.
    let same = store
        .update_email(
            account.id,
            d.email_id,
            change(vec![archive.id, trash.id], None),
        )
        .await
        .unwrap();
    assert!(!same);

    let keywords = KeywordSet {
        sys_flags: flags::SEEN | flags::FLAGGED,
        keywords: vec!["$junk".into(), "work".into(), "work".into()],
    };
    store
        .update_email(
            account.id,
            d.email_id,
            change(vec![archive.id], Some(keywords)),
        )
        .await
        .unwrap();
    let record = store.email(account.id, d.email_id).await.unwrap().unwrap();
    assert_eq!(record.sys_flags, flags::SEEN | flags::FLAGGED);
    assert_eq!(record.keywords, vec!["$junk", "work"]);
    assert_eq!(record.mailboxes.len(), 1);
    let archive_after = mailbox(&*store, &account, "Archive").await;
    assert_eq!((archive_after.total, archive_after.unseen), (1, 0));
    assert_eq!(mailbox(&*store, &account, "Trash").await.total, 0);

    let empty = store
        .update_email(account.id, d.email_id, change(vec![], None))
        .await;
    assert_eq!(refusal(empty), Refusal::NoMailboxes);
    let unknown = store
        .update_email(account.id, d.email_id, change(vec![999_999], None))
        .await;
    assert_eq!(refusal(unknown), Refusal::NoMailbox);
    let record = store.email(account.id, d.email_id).await.unwrap().unwrap();
    assert_eq!(record.mailboxes[0].mailbox_id, archive.id);
    let missing = store
        .update_email(account.id, 999_999, change(vec![archive.id], None))
        .await;
    assert!(
        matches!(missing, Err(StoreError::NotFound(_))),
        "{missing:?}"
    );
}

async fn destroyed_emails_release_their_blobs(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let archive = mailbox(&*store, &account, "Archive").await;
    let a = store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    let b = store.deliver(email(&account, inbox.id, "b")).await.unwrap();
    store
        .copy_messages(account.id, inbox.id, vec![a.uid], archive.id)
        .await
        .unwrap();
    store
        .update_flags(
            account.id,
            inbox.id,
            vec![a.uid],
            keywords(FlagOp::Add, &["x"]),
        )
        .await
        .unwrap();

    let destroyed = store
        .destroy_emails(account.id, vec![a.email_id, 999_999])
        .await
        .unwrap();
    assert_eq!(destroyed, vec![a.email_id]);
    assert!(store.email(account.id, a.email_id).await.unwrap().is_none());
    let hash = email(&account, inbox.id, "a").blob_hash;
    assert_eq!(store.blob_refs(account.org_id, &hash).await.unwrap(), 0);
    assert_eq!(mailbox(&*store, &account, "Archive").await.total, 0);
    let inbox_after = mailbox(&*store, &account, "INBOX").await;
    assert_eq!((inbox_after.total, inbox_after.unseen), (1, 1));
    let rows = store.messages(account.id, inbox.id).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].uid, b.uid);
    let changes = store.changes_since(account.id, 0, 10_000).await.unwrap();
    assert!(
        changes
            .iter()
            .any(|c| c.kind == "email" && c.object_id == a.email_id && c.op == "d")
    );
}

async fn mailbox_tree_renames_and_moves(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    let before = store.state(account.id, "mailbox").await.unwrap();
    let new = |parent_id, name: &str| NewMailbox {
        parent_id,
        name: name.into(),
        subscribed: true,
    };
    let work = store
        .create_mailbox(account.id, new(None, "Work"))
        .await
        .unwrap();
    assert_eq!((work.name.as_str(), work.parent_id), ("Work", None));
    assert!(work.subscribed && work.role.is_none());
    assert_eq!((work.uid_next, work.total), (1, 0));
    let year = store
        .create_mailbox(account.id, new(Some(work.id), "2026"))
        .await
        .unwrap();
    assert_eq!(year.name, "Work/2026");
    assert_eq!(year.leaf(), "2026");
    assert_eq!(year.parent_id, Some(work.id));
    let q1 = store
        .create_mailbox(account.id, new(Some(year.id), "Q1"))
        .await
        .unwrap();
    assert_eq!(q1.name, "Work/2026/Q1");
    assert!(store.state(account.id, "mailbox").await.unwrap() > before);

    // Renaming carries the whole subtree.
    let renamed = store
        .update_mailbox(
            account.id,
            work.id,
            MailboxChange {
                name: Some("Job".into()),
                ..MailboxChange::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(renamed.name, "Job");
    assert_eq!(mailbox(&*store, &account, "Job/2026/Q1").await.id, q1.id);
    assert!(
        store
            .mailbox_by_name(account.id, "Work/2026")
            .await
            .unwrap()
            .is_none()
    );

    // Moving to the top level, then under another parent.
    let moved = store
        .update_mailbox(
            account.id,
            year.id,
            MailboxChange {
                parent_id: Some(None),
                ..MailboxChange::default()
            },
        )
        .await
        .unwrap();
    assert_eq!((moved.name.as_str(), moved.parent_id), ("2026", None));
    assert_eq!(mailbox(&*store, &account, "2026/Q1").await.id, q1.id);
    let moved = store
        .update_mailbox(
            account.id,
            year.id,
            MailboxChange {
                parent_id: Some(Some(work.id)),
                name: Some("Old".into()),
                subscribed: Some(false),
            },
        )
        .await
        .unwrap();
    assert_eq!(moved.name, "Job/Old");
    assert!(!moved.subscribed);
    let q1_now = mailbox(&*store, &account, "Job/Old/Q1").await;
    assert_eq!(q1_now.parent_id, Some(year.id));

    // A subscription change alone moves the state too.
    let state = store.state(account.id, "mailbox").await.unwrap();
    store
        .update_mailbox(
            account.id,
            year.id,
            MailboxChange {
                subscribed: Some(true),
                ..MailboxChange::default()
            },
        )
        .await
        .unwrap();
    assert!(store.state(account.id, "mailbox").await.unwrap() > state);
    // The inbox can have children.
    let inbox = mailbox(&*store, &account, "INBOX").await;
    let child = store
        .create_mailbox(account.id, new(Some(inbox.id), "Lists"))
        .await
        .unwrap();
    assert_eq!(child.name, "INBOX/Lists");
}

async fn mailbox_rules_are_enforced(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let new = |parent_id, name: &str| NewMailbox {
        parent_id,
        name: name.into(),
        subscribed: false,
    };
    let rename = |name: &str| MailboxChange {
        name: Some(name.into()),
        ..MailboxChange::default()
    };
    let a = store
        .create_mailbox(account.id, new(None, "A"))
        .await
        .unwrap();
    assert!(!a.subscribed);
    let child = store
        .create_mailbox(account.id, new(Some(a.id), "B"))
        .await
        .unwrap();

    for name in ["", "x/y", "bad\u{7}"] {
        let result = store.create_mailbox(account.id, new(None, name)).await;
        assert_eq!(refusal(result), Refusal::InvalidName, "{name:?}");
    }
    for name in ["A", "inbox", "Trash"] {
        let result = store.create_mailbox(account.id, new(None, name)).await;
        assert_eq!(refusal(result), Refusal::NameTaken, "{name}");
    }
    let result = store.create_mailbox(account.id, new(Some(a.id), "B")).await;
    assert_eq!(refusal(result), Refusal::NameTaken);
    // The same name under another parent is fine.
    store
        .create_mailbox(account.id, new(Some(child.id), "B"))
        .await
        .unwrap();
    let result = store
        .create_mailbox(account.id, new(Some(999_999), "C"))
        .await;
    assert_eq!(refusal(result), Refusal::NoMailbox);

    let result = store.update_mailbox(account.id, a.id, rename("Sent")).await;
    assert_eq!(refusal(result), Refusal::NameTaken);
    let under_itself = MailboxChange {
        parent_id: Some(Some(child.id)),
        ..MailboxChange::default()
    };
    let result = store.update_mailbox(account.id, a.id, under_itself).await;
    assert_eq!(refusal(result), Refusal::ParentCycle);
    let result = store
        .update_mailbox(account.id, inbox.id, rename("Mail"))
        .await;
    assert_eq!(refusal(result), Refusal::RoleMailbox);
    let to_child = MailboxChange {
        parent_id: Some(Some(a.id)),
        ..MailboxChange::default()
    };
    let trash = mailbox(&*store, &account, "Trash").await;
    let result = store.update_mailbox(account.id, trash.id, to_child).await;
    assert_eq!(refusal(result), Refusal::RoleMailbox);
    // A role mailbox may still change its subscription.
    let unsubscribed = store
        .update_mailbox(
            account.id,
            trash.id,
            MailboxChange {
                subscribed: Some(false),
                ..MailboxChange::default()
            },
        )
        .await
        .unwrap();
    assert!(!unsubscribed.subscribed);
    let missing = store.update_mailbox(account.id, 999_999, rename("x")).await;
    assert!(
        matches!(missing, Err(StoreError::NotFound(_))),
        "{missing:?}"
    );

    let result = store.destroy_mailbox(account.id, a.id, true).await;
    assert_eq!(refusal(result), Refusal::HasChild);
    let result = store.destroy_mailbox(account.id, inbox.id, true).await;
    assert_eq!(refusal(result), Refusal::RoleMailbox);
    let missing = store.destroy_mailbox(account.id, 999_999, false).await;
    assert!(
        matches!(missing, Err(StoreError::NotFound(_))),
        "{missing:?}"
    );

    // A new mailbox reusing a deleted one's name gets a new UIDVALIDITY.
    let first = store
        .create_mailbox(account.id, new(None, "Again"))
        .await
        .unwrap();
    store
        .destroy_mailbox(account.id, first.id, false)
        .await
        .unwrap();
    let second = store
        .create_mailbox(account.id, new(None, "Again"))
        .await
        .unwrap();
    assert_ne!(first.id, second.id);
    assert_ne!(first.uidvalidity, second.uidvalidity);
}

async fn destroying_a_mailbox_removes_only_its_own_emails(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let folder = store
        .create_mailbox(
            account.id,
            NewMailbox {
                parent_id: None,
                name: "Folder".into(),
                subscribed: true,
            },
        )
        .await
        .unwrap();
    let only = store
        .deliver(email(&account, folder.id, "only"))
        .await
        .unwrap();
    let shared = store
        .deliver(email(&account, inbox.id, "shared"))
        .await
        .unwrap();
    store
        .copy_messages(account.id, inbox.id, vec![shared.uid], folder.id)
        .await
        .unwrap();

    let result = store.destroy_mailbox(account.id, folder.id, false).await;
    assert_eq!(refusal(result), Refusal::HasEmail);
    assert_eq!(mailbox(&*store, &account, "Folder").await.total, 2);

    let state = store.state(account.id, "mailbox").await.unwrap();
    store
        .destroy_mailbox(account.id, folder.id, true)
        .await
        .unwrap();
    assert!(
        store
            .mailbox_by_name(account.id, "Folder")
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.state(account.id, "mailbox").await.unwrap() > state);
    assert!(
        store
            .email(account.id, only.email_id)
            .await
            .unwrap()
            .is_none()
    );
    let hash = email(&account, folder.id, "only").blob_hash;
    assert_eq!(store.blob_refs(account.org_id, &hash).await.unwrap(), 0);
    let kept = store
        .email(account.id, shared.email_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept.mailboxes.len(), 1);
    assert_eq!(kept.mailboxes[0].mailbox_id, inbox.id);
}
