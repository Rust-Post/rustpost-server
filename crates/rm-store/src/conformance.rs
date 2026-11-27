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
    uploads_belong_to_their_account_until_they_expire(make().await).await;
    expired_uploads_are_purged_unless_an_email_keeps_them(make().await).await;
    identities_list_every_address_with_its_settings(make().await).await;
    submissions_round_trip(make().await).await;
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

/// A hash no other check uses, even on a shared database.
fn unique_hash() -> BlobHash {
    BlobHash(format!("{:0>64}", uuid::Uuid::now_v7().simple()))
}

fn upload(account: &Account, hash: &BlobHash, expires_at: i64) -> crate::NewUpload {
    crate::NewUpload {
        org_id: account.org_id,
        account_id: account.id,
        blob_hash: hash.clone(),
        media_type: "image/png".into(),
        size: 42,
        created_at: 1_000,
        expires_at,
    }
}

async fn uploads_belong_to_their_account_until_they_expire(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    let (other, _) = fixture(&*store).await;
    let hash = unique_hash();
    store
        .create_upload(upload(&account, &hash, 2_000))
        .await
        .unwrap();
    let found = store
        .upload(account.id, &hash, 1_500)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (found.media_type.as_str(), found.size, found.expires_at),
        ("image/png", 42, 2_000)
    );
    assert_eq!(found.email_id, None);
    assert!(
        store
            .upload(other.id, &hash, 1_500)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .upload(account.id, &hash, 2_000)
            .await
            .unwrap()
            .is_none()
    );

    // Uploading the same bytes again renews the row instead of failing.
    let mut again = upload(&account, &hash, 3_000);
    again.media_type = "image/x-png".into();
    store.create_upload(again).await.unwrap();
    let found = store
        .upload(account.id, &hash, 2_500)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (found.media_type.as_str(), found.expires_at),
        ("image/x-png", 3_000)
    );
}

async fn expired_uploads_are_purged_unless_an_email_keeps_them(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let (loose, kept, dropped) = (unique_hash(), unique_hash(), unique_hash());
    for hash in [&loose, &kept, &dropped] {
        store
            .create_upload(upload(&account, hash, 100))
            .await
            .unwrap();
    }
    let d = store.deliver(email(&account, inbox.id, "k")).await.unwrap();
    store
        .reference_upload(account.id, &kept, d.email_id)
        .await
        .unwrap();
    // The email named here does not exist (any more).
    store
        .reference_upload(account.id, &dropped, 999_999)
        .await
        .unwrap();
    // Not expired yet: nothing of ours goes.
    store.delete_expired_uploads(50).await.unwrap();
    assert!(
        store
            .upload(account.id, &loose, 50)
            .await
            .unwrap()
            .is_some()
    );

    let removed = store.delete_expired_uploads(200).await.unwrap();
    // Other checks may share the database, so only a lower bound holds.
    assert!(removed >= 2, "removed {removed}");
    assert!(
        store
            .upload(account.id, &loose, 200)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .upload(account.id, &dropped, 200)
            .await
            .unwrap()
            .is_none()
    );
    let found = store.upload(account.id, &kept, 200).await.unwrap().unwrap();
    assert_eq!(found.email_id, Some(d.email_id));
    // Purged bytes are left for collection, referenced by nothing.
    assert_eq!(store.blob_refs(account.org_id, &loose).await.unwrap(), 0);
}

async fn identities_list_every_address_with_its_settings(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    let domain = account.login.split_once('@').unwrap().1.to_owned();
    let alias = format!("alias@{domain}");
    store.add_address(account.id, &alias).await.unwrap();
    let before = store.state(account.id, "identity").await.unwrap();

    let list = store.identities(account.id).await.unwrap();
    let mut addresses: Vec<&str> = list.iter().map(|i| i.address.as_str()).collect();
    addresses.sort_unstable();
    let mut expected = vec![alias.as_str(), account.login.as_str()];
    expected.sort_unstable();
    assert_eq!(addresses, expected);
    assert!(
        list.iter()
            .all(|i| i.name.is_none() && i.text_signature.is_empty())
    );

    let saved = crate::IdentityRecord {
        address: alias.to_uppercase(),
        name: Some("Ana Ruiz".into()),
        text_signature: "-- \nAna".into(),
        html_signature: "<p>Ana</p>".into(),
    };
    store.set_identity(account.id, saved.clone()).await.unwrap();
    store.set_identity(account.id, saved).await.unwrap();
    let list = store.identities(account.id).await.unwrap();
    let alias_row = list.iter().find(|i| i.address == alias).unwrap();
    assert_eq!(alias_row.name.as_deref(), Some("Ana Ruiz"));
    assert_eq!(alias_row.text_signature, "-- \nAna");
    assert_eq!(alias_row.html_signature, "<p>Ana</p>");
    let primary = list.iter().find(|i| i.address == account.login).unwrap();
    assert_eq!(primary.name, None);
    assert!(store.state(account.id, "identity").await.unwrap() > before);

    let (other, _) = fixture(&*store).await;
    let foreign = crate::IdentityRecord {
        address: alias.clone(),
        ..Default::default()
    };
    assert!(matches!(
        store.set_identity(other.id, foreign).await,
        Err(StoreError::NotFound(_))
    ));
}

async fn submissions_round_trip(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let d = store.deliver(email(&account, inbox.id, "s")).await.unwrap();
    let new = |send_at| crate::NewSubmission {
        account_id: account.id,
        email_id: d.email_id,
        identity: account.login.clone(),
        envelope: "{\"mailFrom\":{}}".into(),
        send_at,
        delivery: "{}".into(),
        outbound_id: "q-1".into(),
    };
    let first = store.create_submission(new(10)).await.unwrap();
    let second = store.create_submission(new(20)).await.unwrap();
    assert!(second > first);
    assert_eq!(store.state(account.id, "submission").await.unwrap(), second);

    let found = store.submission(account.id, first).await.unwrap().unwrap();
    assert_eq!(found.id, first);
    assert_eq!(found.email_id, d.email_id);
    assert_eq!(found.envelope, "{\"mailFrom\":{}}");
    assert_eq!((found.send_at, found.outbound_id.as_str()), (10, "q-1"));
    let all = store.submissions(account.id).await.unwrap();
    assert_eq!(
        all.iter().map(|s| s.id).collect::<Vec<_>>(),
        [first, second]
    );

    let (other, _) = fixture(&*store).await;
    assert!(store.submission(other.id, first).await.unwrap().is_none());
    assert!(store.submissions(other.id).await.unwrap().is_empty());
}
