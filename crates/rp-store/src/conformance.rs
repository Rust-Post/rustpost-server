//! Behaviour the `Store` must have. `rp-store-postgres` runs this whole
//! suite, each check on a fresh, empty store.

use crate::{
    Account, AccountUpdate, CountsWanted, EmailChange, FlagChange, FlagOp, FlagUpdate, Grant,
    KeywordSet, ListQuery, Mailbox, MailboxChange, MailboxCounts, NewAccount, NewEmail, NewMailbox,
    Refusal, Store, StoreError, UnsentDestroy, UnsentEmail,
};
use rp_core::{AccountId, BlobHash, MailboxId, Uid, flags};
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
        extra_mailboxes: Vec::new(),
        keywords: Default::default(),
        blob_hash: BlobHash(format!("{tag:0>64}")),
        size: 100,
        internal_date: 1_700_000_000,
        sys_flags: 0,
        meta: "{}".into(),
        imip: false,
        crypto_inbox: false,
        autocrypt_from: None,
        quota: crate::QuotaCheck::Enforce,
    }
}

const RECENT: CountsWanted = CountsWanted {
    recent: true,
    deleted: false,
    size: false,
    deleted_storage: false,
};

async fn recent_count(store: &dyn Store, account: AccountId, mailbox: MailboxId) -> (Mailbox, u32) {
    let (mailbox, counts) = store
        .mailbox_counts(account, mailbox, RECENT)
        .await
        .unwrap();
    (mailbox, counts.recent)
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
    credentials_are_set_once(make().await).await;
    web_session_expires_absolutely(make().await).await;
    web_session_idle_timeout(make().await).await;
    web_session_touch_extends_idle(make().await).await;
    web_session_delete(make().await).await;
    web_session_of_a_login_needs_the_password_it_verified(make().await).await;
    web_session_unknown_token(make().await).await;
    web_session_purge_expired(make().await).await;
    email_record_lists_its_mailboxes(make().await).await;
    state_follows_the_change_log(make().await).await;
    copy_shares_the_email_under_new_uids(make().await).await;
    move_keeps_the_email_and_leaves_a_tombstone(make().await).await;
    conditional_flags_skip_messages_changed_since(make().await).await;
    vanished_lists_tombstones_after_a_modseq(make().await).await;
    recent_messages_are_claimed_once(make().await).await;
    a_mailbox_made_from_another_takes_its_messages_or_is_not_made(make().await).await;
    mailbox_paths_are_made_whole_or_not_at_all(make().await).await;
    deleted_mailboxes_stay_subscribed_by_name(make().await).await;
    lost_subscriptions_are_bounded(make().await).await;
    mailbox_listing_counts_recent_messages(make().await).await;
    mailbox_counts_follow_deleted_flags_and_sizes(make().await).await;
    keywords_change_like_flags(make().await).await;
    email_mailboxes_follow_the_given_set(make().await).await;
    email_deltas_apply_to_the_email_as_it_is(make().await).await;
    concurrent_email_deltas_all_survive(make().await).await;
    destroyed_emails_release_their_blobs(make().await).await;
    unsent_emails_are_destroyed_only_as_they_were_stored(make().await).await;
    unsent_destroy_and_concurrent_changes_never_both_win(make().await).await;
    unsent_emails_being_sent_are_kept(make().await).await;
    sending_marks_go_by_age(make().await).await;
    unsent_destroy_and_concurrent_sends_never_both_win(make().await).await;
    mailbox_tree_renames_and_moves(make().await).await;
    mailbox_rules_are_enforced(make().await).await;
    destroying_a_mailbox_removes_only_its_own_emails(make().await).await;
    uploads_belong_to_their_account_until_they_expire(make().await).await;
    expired_uploads_are_purged_unless_an_email_keeps_them(make().await).await;
    identities_list_every_address_with_its_settings(make().await).await;
    submissions_round_trip(make().await).await;
    admin_domains_count_and_delete(make().await).await;
    admin_accounts_page_and_search(make().await).await;
    admin_account_info_and_update(make().await).await;
    admin_password_change_and_disable_end_sessions(make().await).await;
    admin_delete_account_removes_everything(make().await).await;
    admin_aliases_list_and_primary_is_protected(make().await).await;
    admin_record_login_refuses_disabled(make().await).await;
    admin_totals_by_domain(make().await).await;
    admin_last_server_admin_is_kept(make().await).await;
    deleting_an_account_removes_its_compose_data(make().await).await;
    queue_claims_are_exclusive_under_concurrency(make().await).await;
    queue_reclaims_expired_leases(make().await).await;
    queue_retries_on_schedule(make().await).await;
    queue_completes_after_every_recipient(make().await).await;
    dkim_first_key_wins(make().await).await;
    dkim_keys_rotate(make().await).await;
    deleting_a_domain_drops_its_dkim_keys(make().await).await;
    crate::antispam::conformance::settings_are_seeded_once_and_updated(make().await).await;
    crate::antispam::conformance::blocklists_round_trip(make().await).await;
    crate::antispam::conformance::senders_are_unique_by_kind_and_value(make().await).await;
    deleting_an_account_drops_its_queued_mail(make().await).await;
    traces_are_searched_newest_first(make().await).await;
    trace_state_follows_its_recipients(make().await).await;
    traces_are_purged_oldest_first(make().await).await;
    job_lease_has_one_holder(make().await).await;
    use crate::oauth::conformance as oauth;
    oauth::clients_are_stored_and_metadata_clients_refreshed(make().await).await;
    oauth::a_grant_needs_a_session_an_enabled_account_and_a_client(make().await).await;
    oauth::a_grant_is_made_only_for_the_client_copy_it_was_checked_against(make().await).await;
    oauth::a_code_is_redeemed_once(make().await).await;
    oauth::a_code_that_does_not_match_is_used_up(make().await).await;
    oauth::concurrent_redemptions_have_one_winner(make().await).await;
    oauth::a_refresh_token_rotates_once(make().await).await;
    oauth::a_rotated_refresh_token_ends_its_grant_whenever_it_comes_back(make().await).await;
    oauth::a_grant_rotates_only_so_often(make().await).await;
    oauth::concurrent_rotations_have_one_winner(make().await).await;
    oauth::grants_are_listed_touched_and_deleted_per_account(make().await).await;
    oauth::account_changes_end_grants(make().await).await;
    oauth::purge_removes_what_expired_and_was_abandoned(make().await).await;
    run_tls(&make).await;
}

/// The checks of the TLS store (`crate::tls`), part of [`run_all`].
pub async fn run_tls<F, Fut>(make: &F)
where
    F: Fn() -> Fut,
    Fut: Future<Output = Arc<dyn Store>>,
{
    use crate::tls_conformance as tls;
    tls::settings_changes_bump_the_epoch(make().await).await;
    tls::a_key_switch_needs_a_staged_key(make().await).await;
    tls::guarded_writes_need_the_epoch_and_the_lease(make().await).await;
    tls::guarded_writes_need_settings(make().await).await;
    tls::guarded_writes_need_a_lease(make().await).await;
    tls::generations_only_grow(make().await).await;
    tls::concurrent_installs_get_distinct_generations(make().await).await;
    tls::a_settings_change_racing_guarded_writes_wins_for_good(make().await).await;
    tls::a_lease_takeover_racing_a_save_wins_for_good(make().await).await;
    tls::the_first_account_credentials_win(make().await).await;
    tls::one_current_key_and_one_next_key(make().await).await;
    tls::a_dropped_key_in_use_is_retired(make().await).await;
    tls::admin_changes_commit_only_against_their_baseline(make().await).await;
    tls::a_kept_binding_is_the_stored_one(make().await).await;
    tls::keys_are_staged_and_switched_only_under_acme(make().await).await;
    tls::a_settings_save_is_compare_and_set(make().await).await;
    tls::a_switch_needs_its_sighting_and_asks_for_renewal(make().await).await;
    tls::a_forgotten_sighting_starts_again(make().await).await;
    tls::uploads_and_saves_write_all_or_nothing(make().await).await;
    tls::challenge_answers_follow_epoch_and_expiry(make().await).await;
    tls::a_renewal_request_needs_settings(make().await).await;
    tls::the_placeholder_goes_only_into_an_empty_store(make().await).await;
    tls::guarded_withdrawals_need_the_lease(make().await).await;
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
    assert!(matches!(result, Err(StoreError::Conflict(_))));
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

/// `set_credential` sets a first credential only: replacing one is
/// `update_account`'s, which ends the sessions the old one opened.
async fn credentials_are_set_once(store: Arc<dyn Store>) {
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
    let again = store.set_credential(account.id, "password", "two").await;
    assert!(matches!(again, Err(StoreError::Conflict(_))), "{again:?}");
    let stored = |store: Arc<dyn Store>| async move {
        store.credential(account.id, "password").await.unwrap()
    };
    assert_eq!(stored(store.clone()).await.as_deref(), Some("one"));
    let session = token_hash();
    store
        .create_web_session(&session, account.id, 1_000, 1_000 + DAY)
        .await
        .unwrap();
    let change = AccountUpdate {
        password_hash: Some("two".into()),
        ..AccountUpdate::default()
    };
    store.update_account(account.id, change).await.unwrap();
    assert_eq!(stored(store.clone()).await.as_deref(), Some("two"));
    assert!(
        store
            .web_session(&session, 1_001, 0)
            .await
            .unwrap()
            .is_none()
    );
}

/// Unique on every call, so no check depends on starting empty.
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

async fn web_session_of_a_login_needs_the_password_it_verified(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    store
        .set_credential(account.id, "password", "old")
        .await
        .unwrap();
    let open = |hash: &str, account: AccountId, password: &str| {
        let (store, hash, password) = (store.clone(), hash.to_owned(), password.to_owned());
        async move {
            store
                .create_login_web_session(&hash, account, &password, 1_000, 1_000 + DAY)
                .await
                .unwrap()
        }
    };
    let first = token_hash();
    assert!(open(&first, account.id, "old").await);
    assert!(store.web_session(&first, 1_001, 0).await.unwrap().is_some());

    // The password changed after the login checked it: no session, and
    // the one opened before is gone with the change.
    let change = AccountUpdate {
        password_hash: Some("new".into()),
        ..AccountUpdate::default()
    };
    store.update_account(account.id, change).await.unwrap();
    let stale = token_hash();
    assert!(!open(&stale, account.id, "old").await);
    assert!(store.web_session(&stale, 1_001, 0).await.unwrap().is_none());
    assert!(store.web_session(&first, 1_001, 0).await.unwrap().is_none());
    let fresh = token_hash();
    assert!(open(&fresh, account.id, "new").await);
    assert!(store.web_session(&fresh, 1_001, 0).await.unwrap().is_some());

    // A disabled account, or none, opens nothing.
    let disable = AccountUpdate {
        disabled: Some(true),
        ..AccountUpdate::default()
    };
    store.update_account(account.id, disable).await.unwrap();
    assert!(!open(&token_hash(), account.id, "new").await);
    assert!(!open(&token_hash(), AccountId::generate(), "new").await);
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

fn flag_update(sys_flags: i64) -> crate::FlagUpdate {
    crate::FlagUpdate {
        op: FlagOp::Add,
        sys_flags,
        deleted: false,
        keywords: Vec::new(),
    }
}

async fn conditional_flags_skip_messages_changed_since(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let a = store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    let b = store.deliver(email(&account, inbox.id, "b")).await.unwrap();
    let rows = store.messages(account.id, inbox.id).await.unwrap();
    let since = rows.iter().map(|r| r.modseq).max().unwrap();
    // `a` changes after `since`.
    store
        .store_flags(account.id, inbox.id, vec![a.uid], seen(FlagOp::Add))
        .await
        .unwrap();

    let result = store
        .update_flags_unchanged_since(
            account.id,
            inbox.id,
            vec![b.uid, a.uid, 999],
            flag_update(flags::FLAGGED),
            since,
        )
        .await
        .unwrap();
    assert_eq!(result.modified, vec![a.uid]);
    assert_eq!(result.changed.len(), 1);
    assert_eq!(result.changed[0].uid, b.uid);
    assert!(result.changed[0].modseq > since);
    let rows = store.messages(account.id, inbox.id).await.unwrap();
    assert_eq!(rows[0].sys_flags & flags::FLAGGED, 0, "a untouched");
    assert_ne!(rows[1].sys_flags & flags::FLAGGED, 0);

    // A limit of 0 is below every message's modseq.
    let result = store
        .update_flags_unchanged_since(
            account.id,
            inbox.id,
            vec![a.uid, b.uid],
            flag_update(flags::DRAFT),
            0,
        )
        .await
        .unwrap();
    assert_eq!(result.modified, vec![a.uid, b.uid]);
    assert!(result.changed.is_empty());
}

async fn a_mailbox_made_from_another_takes_its_messages_or_is_not_made(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    store.deliver(email(&account, inbox.id, "b")).await.unwrap();
    let path = |parts: &[&str]| parts.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>();
    let names = |store: Arc<dyn Store>| async move {
        let all = store.mailboxes(account.id).await.unwrap();
        all.into_iter().map(|m| m.name).collect::<Vec<_>>()
    };
    let before = names(store.clone()).await;

    // A source that does not exist fails after the mailbox and its parent
    // were created in the transaction, which must take both back.
    let failed = store
        .create_mailbox_from(account.id, path(&["Was", "Old"]), MailboxId::MAX)
        .await;
    assert!(matches!(
        failed,
        Err(StoreError::Refused(Refusal::NoMailbox))
    ));
    assert_eq!(names(store.clone()).await, before);
    assert_eq!(mailbox(&*store, &account, "INBOX").await.total, 2);

    let old = store
        .create_mailbox_from(account.id, path(&["Was", "Old"]), inbox.id)
        .await
        .unwrap();
    assert_eq!(old.name, "Was/Old");
    assert_eq!((old.total, old.subscribed), (2, false));
    let parent = mailbox(&*store, &account, "Was").await;
    assert_eq!((Some(parent.id), parent.subscribed), (old.parent_id, false));
    let inbox_after = mailbox(&*store, &account, "INBOX").await;
    assert_eq!(inbox_after.total, 0);
    assert_eq!(inbox_after.uidvalidity, inbox.uidvalidity);
    // The messages are recent where they landed, and counted with it.
    let (seen, recent) = recent_count(&*store, account.id, old.id).await;
    assert_eq!((seen.total, recent), (2, 2));

    let taken = store
        .create_mailbox_from(account.id, path(&["Was", "Old"]), inbox.id)
        .await;
    assert!(matches!(
        taken,
        Err(StoreError::Refused(Refusal::NameTaken))
    ));
    // An empty source still makes the mailbox.
    let empty = store
        .create_mailbox_from(account.id, path(&["Older"]), inbox.id)
        .await
        .unwrap();
    assert_eq!(empty.total, 0);
}

/// IMAP subscribes to names (RFC 9051 6.3.6, 6.3.7): DELETE and RENAME
/// leave the old names subscribed, and a mailbox made or renamed to such a
/// name takes the subscription. JMAP's `isSubscribed` belongs to the
/// mailbox: its writes do what they are asked and leave nothing behind.
async fn deleted_mailboxes_stay_subscribed_by_name(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    let path = |parts: &[&str]| parts.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>();
    let lost =
        |store: Arc<dyn Store>| async move { store.lost_subscriptions(account.id).await.unwrap() };
    let named = |store: Arc<dyn Store>, name: &'static str| async move {
        store
            .mailbox_by_name(account.id, name)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("no mailbox {name}"))
    };
    assert!(lost(store.clone()).await.is_empty());

    // IMAP DELETE keeps the name of a subscribed mailbox only.
    let kept = store
        .create_mailbox_path(account.id, path(&["w", "kept"]), true)
        .await
        .unwrap();
    let dropped = store
        .create_mailbox_path(account.id, path(&["w", "dropped"]), false)
        .await
        .unwrap();
    store
        .destroy_mailbox_path(account.id, kept.name.clone())
        .await
        .unwrap();
    store
        .destroy_mailbox_path(account.id, dropped.name.clone())
        .await
        .unwrap();
    assert_eq!(lost(store.clone()).await, ["w/kept"]);
    let listing = store
        .mailbox_listing(account.id, CountsWanted::default(), &|_| true)
        .await
        .unwrap();
    assert_eq!(listing.lost_subscriptions, ["w/kept"]);
    assert!(!listing.mailboxes.iter().any(|m| m.name == "w/kept"));
    assert!(listing.counts.is_empty());
    // IMAP DELETE names the mailbox; a name that is not there is refused.
    assert_eq!(
        refusal(
            store
                .destroy_mailbox_path(account.id, "w/kept".into())
                .await
        ),
        Refusal::NoMailbox
    );

    // IMAP CREATE at that name takes the subscription back, whatever it
    // was asked.
    let again = store
        .create_mailbox_path(account.id, path(&["w", "kept"]), false)
        .await
        .unwrap();
    assert!(again.subscribed);
    assert!(lost(store.clone()).await.is_empty());

    // JMAP destroy takes the subscription with the mailbox.
    store
        .destroy_mailbox(account.id, again.id, true)
        .await
        .unwrap();
    assert!(lost(store.clone()).await.is_empty());

    // JMAP create at a lost name does what it is asked and drops it.
    let lone = store
        .create_mailbox_path(account.id, path(&["lone"]), true)
        .await
        .unwrap();
    store
        .destroy_mailbox_path(account.id, lone.name.clone())
        .await
        .unwrap();
    assert_eq!(lost(store.clone()).await, ["lone"]);
    let made = store
        .create_mailbox(
            account.id,
            NewMailbox {
                parent_id: None,
                name: "lone".into(),
                subscribed: false,
            },
        )
        .await
        .unwrap();
    assert!(!made.subscribed);
    assert!(lost(store.clone()).await.is_empty());

    // IMAP RENAME: the old names stay subscribed, the subscription goes
    // to the new names too, and a child renamed onto a lost name takes it.
    let x = store
        .create_mailbox_path(account.id, path(&["x", "c"]), true)
        .await
        .unwrap();
    store
        .create_mailbox_path(account.id, path(&["x", "plain"]), false)
        .await
        .unwrap();
    let ghost = store
        .create_mailbox_path(account.id, path(&["y", "plain"]), true)
        .await
        .unwrap();
    store
        .destroy_mailbox_path(account.id, ghost.name.clone())
        .await
        .unwrap();
    let y = named(store.clone(), "y").await;
    store
        .destroy_mailbox_path(account.id, y.name.clone())
        .await
        .unwrap();
    assert_eq!(lost(store.clone()).await, ["y", "y/plain"]);
    let before = store.state(account.id, "mailbox").await.unwrap();
    store
        .rename_mailbox_path(account.id, "x".into(), path(&["y"]))
        .await
        .unwrap();
    assert!(named(store.clone(), "y").await.subscribed);
    assert!(named(store.clone(), "y/c").await.subscribed);
    let plain = named(store.clone(), "y/plain").await;
    assert!(plain.subscribed);
    assert_eq!(lost(store.clone()).await, ["x", "x/c"]);
    // y/plain changed (now subscribed): logged after the rename itself, so
    // the state is the last change and nothing is left out.
    let changes = store.changes_since(account.id, before, 100).await.unwrap();
    let after = store.state(account.id, "mailbox").await.unwrap();
    assert_eq!(changes.last().map(|c| c.seq), Some(after));
    assert!(changes.windows(2).all(|w| w[0].seq < w[1].seq));
    assert!(changes.iter().any(|c| c.object_id == plain.id));
    assert!(changes.iter().any(|c| c.object_id == x.parent_id.unwrap()));

    // JMAP rename onto lost names: nothing changes but the names, and the
    // lost subscriptions there are dropped.
    let y = named(store.clone(), "y").await;
    store
        .update_mailbox(
            account.id,
            y.id,
            MailboxChange {
                subscribed: Some(false),
                ..MailboxChange::default()
            },
        )
        .await
        .unwrap();
    store
        .update_mailbox(
            account.id,
            y.id,
            MailboxChange {
                name: Some("x".into()),
                ..MailboxChange::default()
            },
        )
        .await
        .unwrap();
    assert!(!named(store.clone(), "x").await.subscribed);
    assert!(named(store.clone(), "x/c").await.subscribed);
    assert!(lost(store.clone()).await.is_empty());

    // IMAP SUBSCRIBE and UNSUBSCRIBE go by name: a mailbox, a lost name,
    // or (UNSUBSCRIBE only) any name at all.
    let c = named(store.clone(), "x/c").await;
    store
        .destroy_mailbox_path(account.id, c.name.clone())
        .await
        .unwrap();
    assert_eq!(lost(store.clone()).await, ["x/c"]);
    let set = |name: &'static str, on: bool| {
        let store = store.clone();
        async move {
            store
                .set_subscription(account.id, name.into(), on)
                .await
                .unwrap()
        }
    };
    assert!(set("x/c", true).await);
    assert!(set("x/c", false).await);
    assert!(lost(store.clone()).await.is_empty());
    assert!(!set("x/c", true).await);
    assert!(set("never", false).await);
    assert!(set("x", true).await);
    assert!(named(store.clone(), "x").await.subscribed);
    assert!(set("x", false).await);
    assert!(!named(store.clone(), "x").await.subscribed);

    // RENAME to the name it has is a rename to a name that exists.
    assert_eq!(
        refusal(
            store
                .rename_mailbox_path(account.id, "x".into(), path(&["x"]))
                .await
        ),
        Refusal::NameTaken
    );
}

/// The lost subscriptions an account keeps are bounded: past the limit, a
/// deleted mailbox's name is not kept.
async fn lost_subscriptions_are_bounded(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    for i in 0..=crate::MAX_LOST_SUBSCRIPTIONS {
        let name = format!("gone{i}");
        store
            .create_mailbox_path(account.id, vec![name.clone()], true)
            .await
            .unwrap();
        store.destroy_mailbox_path(account.id, name).await.unwrap();
    }
    let lost = store.lost_subscriptions(account.id).await.unwrap();
    assert_eq!(lost.len(), crate::MAX_LOST_SUBSCRIPTIONS);
    let last = format!("gone{}", crate::MAX_LOST_SUBSCRIPTIONS);
    assert!(!lost.contains(&last));
}

/// LIST-STATUS counts recent messages for every mailbox at once.
async fn mailbox_listing_counts_recent_messages(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    for tag in ["one", "two"] {
        store.deliver(email(&account, inbox.id, tag)).await.unwrap();
    }
    let listing = store
        .mailbox_listing(account.id, RECENT, &|_| true)
        .await
        .unwrap();
    let recent = |id| listing.counts.get(&id).map(|counts| counts.recent);
    assert_eq!(recent(inbox.id), Some(2));
    let (_, alone) = recent_count(&*store, account.id, inbox.id).await;
    assert_eq!(alone, 2);
    let trash = listing
        .mailboxes
        .iter()
        .find(|m| m.name == "Trash")
        .unwrap();
    assert_eq!(recent(trash.id), Some(0));
}

async fn mailbox_paths_are_made_whole_or_not_at_all(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    let path = |parts: &[&str]| parts.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>();
    let names = |store: Arc<dyn Store>| async move {
        let all = store.mailboxes(account.id).await.unwrap();
        all.into_iter().map(|m| m.name).collect::<Vec<_>>()
    };
    let before = names(store.clone()).await;

    let c = store
        .create_mailbox_path(account.id, path(&["a", "b", "c"]), true)
        .await
        .unwrap();
    let b = mailbox(&*store, &account, "a/b").await;
    assert_eq!((c.name.as_str(), c.parent_id), ("a/b/c", Some(b.id)));
    assert!(c.subscribed && b.subscribed);
    // Existing parents are used as they are; the mailbox itself must be new.
    let d = store
        .create_mailbox_path(account.id, path(&["a", "b", "d"]), false)
        .await
        .unwrap();
    assert_eq!((d.parent_id, d.subscribed), (Some(b.id), false));
    let taken = store
        .create_mailbox_path(account.id, path(&["a", "b"]), false)
        .await;
    assert!(matches!(
        taken,
        Err(StoreError::Refused(Refusal::NameTaken))
    ));
    let with_parents = names(store.clone()).await;

    // A refusal at the last name takes back the parents made before it,
    // and a name holding the delimiter is one name too many, not a path.
    for bad in [path(&["x", "y", ""]), path(&["x", "a/b"]), path(&[])] {
        let refused = store.create_mailbox_path(account.id, bad, false).await;
        assert!(matches!(
            refused,
            Err(StoreError::Refused(Refusal::InvalidName))
        ));
    }
    assert_eq!(names(store.clone()).await, with_parents);

    // A rename makes the parents of the new path and carries the children.
    let moved = store
        .rename_mailbox_path(account.id, "a/b".into(), path(&["p", "q", "r"]))
        .await
        .unwrap();
    assert_eq!((moved.id, moved.name.as_str()), (b.id, "p/q/r"));
    assert_eq!(mailbox(&*store, &account, "p/q/r/c").await.id, c.id);
    assert!(!mailbox(&*store, &account, "p/q").await.subscribed);
    let renamed = names(store.clone()).await;

    // Refused renames leave no parents: into itself, onto a taken name,
    // from a name that is not there.
    let cycle = store
        .rename_mailbox_path(account.id, "p".into(), path(&["p", "q", "new", "p"]))
        .await;
    assert!(matches!(
        cycle,
        Err(StoreError::Refused(Refusal::ParentCycle))
    ));
    let taken = store
        .rename_mailbox_path(account.id, "a".into(), path(&["p", "q"]))
        .await;
    assert!(matches!(
        taken,
        Err(StoreError::Refused(Refusal::NameTaken))
    ));
    let missing = store
        .rename_mailbox_path(account.id, "nope".into(), path(&["new", "nope"]))
        .await;
    assert!(matches!(
        missing,
        Err(StoreError::Refused(Refusal::NoMailbox))
    ));
    assert_eq!(names(store.clone()).await, renamed);

    store.destroy_mailbox(account.id, c.id, true).await.unwrap();
    store.destroy_mailbox(account.id, d.id, true).await.unwrap();
    for name in ["p/q/r", "p/q", "p", "a"] {
        let id = mailbox(&*store, &account, name).await.id;
        store.destroy_mailbox(account.id, id, true).await.unwrap();
    }
    assert_eq!(names(store.clone()).await, before);
}

/// IMAP's STATUS DELETED and SIZE (RFC 9051 6.3.11, RFC 8438) and
/// DELETED-STORAGE (RFC 9208 5.1) are counted from the messages, through
/// every change that adds a message, flags it or takes it away, and are
/// the same for one mailbox as in a listing of all of them.
async fn mailbox_counts_follow_deleted_flags_and_sizes(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let archive = mailbox(&*store, &account, "Archive").await;
    let all = CountsWanted {
        recent: true,
        deleted: true,
        size: true,
        deleted_storage: true,
    };
    let owner = account.id;
    let counts = |store: Arc<dyn Store>, id: MailboxId| async move {
        let (_, alone) = store.mailbox_counts(owner, id, all).await.unwrap();
        let listing = store.mailbox_listing(owner, all, &|_| true).await.unwrap();
        assert_eq!(listing.counts.get(&id), Some(&alone), "as in a listing");
        (alone.deleted, alone.size, alone.deleted_storage)
    };
    assert_eq!(counts(store.clone(), inbox.id).await, (0, 0, 0));
    let sized = |tag: &str, size: u64| NewEmail {
        size,
        ..email(&account, inbox.id, tag)
    };
    let a = store.deliver(sized("a", 100)).await.unwrap();
    let b = store.deliver(sized("b", 2_500)).await.unwrap();
    let c = store.deliver(sized("c", 7)).await.unwrap();
    // Sizes add up past 32 bits (RFC 8438: 63-bit values).
    let big = 5_000_000_000;
    let d = store.deliver(sized("d", big)).await.unwrap();
    assert_eq!(counts(store.clone(), inbox.id).await, (0, 2_607 + big, 0));

    let deleted = |op| FlagChange {
        op,
        sys_flags: 0,
        deleted: true,
    };
    store
        .store_flags(
            account.id,
            inbox.id,
            vec![a.uid, b.uid],
            deleted(FlagOp::Add),
        )
        .await
        .unwrap();
    assert_eq!(
        counts(store.clone(), inbox.id).await,
        (2, 2_607 + big, 2_600)
    );
    store
        .store_flags(account.id, inbox.id, vec![b.uid], deleted(FlagOp::Remove))
        .await
        .unwrap();
    assert_eq!(counts(store.clone(), inbox.id).await, (1, 2_607 + big, 100));

    // A copy takes the flags along, `\Deleted` included.
    let copied = store
        .copy_messages(account.id, inbox.id, vec![a.uid, c.uid], archive.id)
        .await
        .unwrap();
    assert_eq!(counts(store.clone(), archive.id).await, (1, 107, 100));
    assert_eq!(counts(store.clone(), inbox.id).await, (1, 2_607 + big, 100));
    // A move takes the message out of the source.
    store
        .move_messages(account.id, inbox.id, vec![b.uid], archive.id)
        .await
        .unwrap();
    assert_eq!(counts(store.clone(), archive.id).await, (1, 2_607, 100));
    assert_eq!(counts(store.clone(), inbox.id).await, (1, 107 + big, 100));
    // `\Deleted` on c in Archive only: c counts there, not in INBOX,
    // though it is one email in both.
    let c_in_archive = copied
        .iter()
        .find(|(from, _)| *from == c.uid)
        .map(|&(_, to)| to)
        .unwrap();
    store
        .store_flags(
            account.id,
            archive.id,
            vec![c_in_archive],
            deleted(FlagOp::Add),
        )
        .await
        .unwrap();
    assert_eq!(counts(store.clone(), archive.id).await, (2, 2_607, 107));
    assert_eq!(counts(store.clone(), inbox.id).await, (1, 107 + big, 100));
    // EXPUNGE removes what has `\Deleted` here, and only here.
    store.expunge(account.id, inbox.id, None).await.unwrap();
    assert_eq!(counts(store.clone(), inbox.id).await, (0, 7 + big, 0));
    assert_eq!(counts(store.clone(), archive.id).await, (2, 2_607, 107));
    // JMAP's destroy takes an email out of every mailbox.
    store
        .destroy_emails(account.id, vec![c.email_id])
        .await
        .unwrap();
    assert_eq!(counts(store.clone(), inbox.id).await, (0, big, 0));
    assert_eq!(counts(store.clone(), archive.id).await, (1, 2_600, 100));
    // DELETED-STORAGE past 32 bits too.
    store
        .store_flags(account.id, inbox.id, vec![d.uid], deleted(FlagOp::Add))
        .await
        .unwrap();
    assert_eq!(counts(store.clone(), inbox.id).await, (1, big, big));

    // What was not asked for is not counted.
    let (_, none) = store
        .mailbox_counts(account.id, archive.id, CountsWanted::default())
        .await
        .unwrap();
    assert_eq!(none, MailboxCounts::default());
    let only_size = CountsWanted {
        size: true,
        ..CountsWanted::default()
    };
    let (_, size) = store
        .mailbox_counts(account.id, archive.id, only_size)
        .await
        .unwrap();
    assert_eq!(
        size,
        MailboxCounts {
            size: 2_600,
            ..MailboxCounts::default()
        }
    );
    let listing = store
        .mailbox_listing(account.id, only_size, &|_| true)
        .await
        .unwrap();
    assert_eq!(listing.counts.get(&archive.id), Some(&size));
    // Only the mailboxes asked for are counted; the listing has them all.
    let picked = archive.id;
    let listing = store
        .mailbox_listing(account.id, all, &|mailbox| mailbox.id == picked)
        .await
        .unwrap();
    assert_eq!(listing.counts.keys().collect::<Vec<_>>(), [&archive.id]);
    assert!(listing.mailboxes.iter().any(|m| m.id == inbox.id));
    let listing = store
        .mailbox_listing(account.id, all, &|_| false)
        .await
        .unwrap();
    assert!(listing.counts.is_empty());
    assert!(!listing.mailboxes.is_empty());
    // With nothing to count, which mailboxes would be is not asked.
    let listing = store
        .mailbox_listing(account.id, CountsWanted::default(), &|_| {
            panic!("asked which mailboxes to count, with nothing to count")
        })
        .await
        .unwrap();
    assert!(listing.counts.is_empty());
    let missing = store.mailbox_counts(account.id, 999_999, all).await;
    assert!(
        matches!(missing, Err(StoreError::NotFound(_))),
        "{missing:?}"
    );
}

async fn recent_messages_are_claimed_once(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let recent = |store: Arc<dyn Store>| async move {
        (
            store.recent_from(account.id, inbox.id).await.unwrap(),
            recent_count(&*store, account.id, inbox.id).await.1,
        )
    };
    assert_eq!(recent(store.clone()).await, (1, 0));
    assert_eq!(
        store.claim_recent(account.id, inbox.id, 0).await.unwrap(),
        None,
        "an empty mailbox has nothing to claim"
    );
    let a = store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    let b = store.deliver(email(&account, inbox.id, "b")).await.unwrap();
    assert_eq!(recent(store.clone()).await, (a.uid, 2));

    // A session that has read only `a` claims only `a`.
    let first = store.claim_recent(account.id, inbox.id, a.uid).await;
    assert_eq!(first.unwrap(), Some(a.uid));
    assert_eq!(recent(store.clone()).await, (b.uid, 1));
    let again = store.claim_recent(account.id, inbox.id, a.uid).await;
    assert_eq!(again.unwrap(), None, "claimed once");

    // Of sessions asking at once, one gets the message.
    let asks = (0..8).map(|_| {
        let store = store.clone();
        tokio::spawn(async move { store.claim_recent(account.id, inbox.id, b.uid).await })
    });
    let mut won = Vec::new();
    for ask in asks.collect::<Vec<_>>() {
        won.extend(ask.await.unwrap().unwrap());
    }
    assert_eq!(won, vec![b.uid]);
    assert_eq!(recent(store.clone()).await, (b.uid + 1, 0));

    let c = store.deliver(email(&account, inbox.id, "c")).await.unwrap();
    assert_eq!(recent(store.clone()).await, (c.uid, 1));
    let missing = store.recent_from(account.id, MailboxId::MAX).await;
    assert!(matches!(missing, Err(StoreError::NotFound(_))));
}

async fn vanished_lists_tombstones_after_a_modseq(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let trash = mailbox(&*store, &account, "Trash").await;
    let a = store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    let b = store.deliver(email(&account, inbox.id, "b")).await.unwrap();
    let c = store.deliver(email(&account, inbox.id, "c")).await.unwrap();
    store
        .store_flags(account.id, inbox.id, vec![a.uid], deleted())
        .await
        .unwrap();
    store.expunge(account.id, inbox.id, None).await.unwrap();
    let after_a = mailbox(&*store, &account, "INBOX").await.highest_modseq;
    store
        .move_messages(account.id, inbox.id, vec![c.uid], trash.id)
        .await
        .unwrap();

    let all = store.vanished(account.id, inbox.id, 0).await.unwrap();
    assert_eq!(all, Some(vec![a.uid, c.uid]));
    let recent = store.vanished(account.id, inbox.id, after_a).await.unwrap();
    assert_eq!(recent, Some(vec![c.uid]), "only what left after the modseq");
    let highest = mailbox(&*store, &account, "INBOX").await.highest_modseq;
    let none = store.vanished(account.id, inbox.id, highest).await.unwrap();
    assert_eq!(none, Some(Vec::new()));
    assert!(store.vanished(account.id, trash.id, 0).await.unwrap() == Some(Vec::new()));

    // The lowest removal among some UIDs, known only if all have left.
    let first = |uids: Vec<Uid>| store.first_removal(account.id, inbox.id, uids);
    let a_left = first(vec![a.uid]).await.unwrap().unwrap();
    assert_eq!(a_left, after_a, "a left with the expunge");
    let c_left = first(vec![c.uid]).await.unwrap().unwrap();
    assert!(c_left > after_a, "{c_left} <= {after_a}");
    assert_eq!(first(vec![c.uid, a.uid]).await.unwrap(), Some(a_left));
    assert_eq!(first(vec![a.uid, a.uid]).await.unwrap(), Some(a_left));
    assert_eq!(
        first(vec![a.uid, b.uid]).await.unwrap(),
        None,
        "b is still there"
    );
    assert_eq!(first(Vec::new()).await.unwrap(), None);
    let in_trash = store.first_removal(account.id, trash.id, vec![a.uid]).await;
    assert_eq!(in_trash.unwrap(), None);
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
        ..EmailChange::default()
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

/// What one keyword or mailbox delta does, alone.
async fn email_deltas_apply_to_the_email_as_it_is(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let archive = mailbox(&*store, &account, "Archive").await;
    let mut new = email(&account, inbox.id, "a");
    new.keywords = KeywordSet {
        sys_flags: flags::FLAGGED,
        keywords: vec!["work".into()],
    };
    let d = store.deliver(new).await.unwrap();

    let changed = store
        .update_email(
            account.id,
            d.email_id,
            EmailChange {
                add_keywords: KeywordSet {
                    sys_flags: flags::SEEN,
                    keywords: vec!["$junk".into(), "home".into()],
                },
                // In both: removed.
                remove_keywords: KeywordSet {
                    sys_flags: 0,
                    keywords: vec!["work".into(), "home".into()],
                },
                add_mailboxes: vec![archive.id],
                ..EmailChange::default()
            },
        )
        .await
        .unwrap();
    assert!(changed);
    let record = store.email(account.id, d.email_id).await.unwrap().unwrap();
    // What the change did not name is kept.
    assert_eq!(record.sys_flags, flags::SEEN | flags::FLAGGED);
    assert_eq!(record.keywords, vec!["$junk"]);
    let mut held: Vec<_> = record.mailboxes.iter().map(|m| m.mailbox_id).collect();
    held.sort_unstable();
    assert_eq!(held, vec![inbox.id, archive.id]);
    assert_eq!(mailbox(&*store, &account, "Archive").await.unseen, 0);

    // A delta that changes nothing is no change.
    let same = store
        .update_email(
            account.id,
            d.email_id,
            EmailChange {
                add_keywords: KeywordSet {
                    sys_flags: flags::SEEN,
                    keywords: Vec::new(),
                },
                remove_mailboxes: vec![999_999],
                ..EmailChange::default()
            },
        )
        .await
        .unwrap();
    assert!(!same);

    // Taking away every mailbox the email is in now is refused, and
    // nothing changes.
    let none_left = store
        .update_email(
            account.id,
            d.email_id,
            EmailChange {
                remove_mailboxes: vec![inbox.id, archive.id],
                remove_keywords: KeywordSet {
                    sys_flags: flags::SEEN,
                    keywords: Vec::new(),
                },
                ..EmailChange::default()
            },
        )
        .await;
    assert_eq!(refusal(none_left), Refusal::NoMailboxes);
    // Too many keywords only together with those already there.
    let many: Vec<String> = (1..crate::MAX_KEYWORDS).map(|i| format!("k{i}")).collect();
    store
        .update_email(
            account.id,
            d.email_id,
            EmailChange {
                add_keywords: KeywordSet {
                    sys_flags: 0,
                    keywords: many,
                },
                ..EmailChange::default()
            },
        )
        .await
        .unwrap();
    let over = store
        .update_email(
            account.id,
            d.email_id,
            EmailChange {
                add_keywords: KeywordSet {
                    sys_flags: 0,
                    keywords: vec!["one-more".into()],
                },
                ..EmailChange::default()
            },
        )
        .await;
    assert_eq!(refusal(over), Refusal::TooManyKeywords);
    let record = store.email(account.id, d.email_id).await.unwrap().unwrap();
    assert_eq!(record.sys_flags, flags::SEEN | flags::FLAGGED);
    assert_eq!(record.keywords.len(), crate::MAX_KEYWORDS);
    assert_eq!(record.mailboxes.len(), 2);
}

/// Names the seed of a randomized test, so that a seed printed by a
/// failure can be run again.
const SEED_VAR: &str = "RUSTPOST_TEST_SEED";

/// The seed of a randomized test: [`SEED_VAR`] when it is set, a new one
/// from the clock otherwise. The same seed gives the same random steps;
/// how the store interleaves concurrent sessions is not replayed.
fn random_seed() -> u64 {
    seed_from(std::env::var(SEED_VAR).ok())
}

/// A seed given as text, or a new one when there is none. Never zero,
/// which xorshift cannot leave, and a seed this returns comes back
/// unchanged when it is given again.
fn seed_from(given: Option<String>) -> u64 {
    let seed = match given {
        Some(value) => value
            .parse::<u64>()
            .unwrap_or_else(|_| panic!("{SEED_VAR} is not a number: {value}")),
        None => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1, |t| t.as_nanos() as u64),
    };
    seed | 1
}

/// Many sessions change one email at once, each its own keyword or
/// mailbox, in a random order of random sets and clears. Each delta is
/// applied under the account's lock, so every keyword and mailbox ends as
/// the last change of the one session that owns it, and the counters agree.
async fn concurrent_email_deltas_all_survive(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let d = store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    let mut others = Vec::new();
    for name in ["Archive", "Trash", "Junk", "Sent", "Drafts"] {
        others.push(mailbox(&*store, &account, name).await.id);
    }
    let seed = random_seed();
    // xorshift64: enough randomness for an order, no dependency.
    let mut state = seed;
    let mut random = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    /// What one session owns.
    #[derive(Clone, Copy, Debug)]
    enum Owned {
        Flag(i64),
        Keyword(usize),
        Mailbox(MailboxId),
    }
    let mut owners: Vec<Owned> = vec![Owned::Flag(flags::SEEN), Owned::Flag(flags::FLAGGED)];
    owners.extend((0..6).map(Owned::Keyword));
    owners.extend(others.iter().copied().map(Owned::Mailbox));

    let mut tasks = Vec::new();
    for owned in owners {
        let steps: Vec<bool> = (0..1 + random() % 6).map(|_| random() % 2 == 0).collect();
        let store = store.clone();
        let account = account.id;
        tasks.push(tokio::spawn(async move {
            for &on in &steps {
                let mut change = EmailChange::default();
                let (add, remove) = (&mut change.add_keywords, &mut change.remove_keywords);
                let target = if on { add } else { remove };
                match owned {
                    Owned::Flag(flag) => target.sys_flags = flag,
                    Owned::Keyword(n) => target.keywords = vec![format!("k{n}")],
                    Owned::Mailbox(id) if on => change.add_mailboxes = vec![id],
                    Owned::Mailbox(id) => change.remove_mailboxes = vec![id],
                }
                store
                    .update_email(account, d.email_id, change)
                    .await
                    .unwrap();
            }
            (owned, steps.last().copied().unwrap_or_default())
        }));
    }
    let mut sys_flags = 0;
    let mut keywords = Vec::new();
    let mut held = vec![inbox.id];
    for task in tasks {
        match task.await.unwrap() {
            (Owned::Flag(flag), true) => sys_flags |= flag,
            (Owned::Keyword(n), true) => keywords.push(format!("k{n}")),
            (Owned::Mailbox(id), true) => held.push(id),
            (_, false) => {}
        }
    }
    keywords.sort();
    held.sort_unstable();

    let record = store.email(account.id, d.email_id).await.unwrap().unwrap();
    let mut got: Vec<_> = record.mailboxes.iter().map(|m| m.mailbox_id).collect();
    got.sort_unstable();
    let replay = format!("seed {seed}, replay with {SEED_VAR}={seed}");
    assert_eq!(record.sys_flags, sys_flags, "{replay}");
    assert_eq!(record.keywords, keywords, "{replay}");
    assert_eq!(got, held, "{replay}");
    let unseen = u32::from(sys_flags & flags::SEEN == 0);
    for name in ["INBOX", "Archive", "Trash", "Junk", "Sent", "Drafts"] {
        let after = mailbox(&*store, &account, name).await;
        let total = u32::from(held.contains(&after.id));
        assert_eq!(
            (after.total, after.unseen),
            (total, total * unseen),
            "{name}, {replay}"
        );
    }
}

/// A draft as a send that was then refused stored it: in Drafts, with
/// `$draft` and `$seen`.
fn unsent_draft(account: &Account, drafts: MailboxId, tag: &str) -> (NewEmail, UnsentEmail) {
    let keywords = KeywordSet {
        sys_flags: flags::DRAFT | flags::SEEN,
        keywords: Vec::new(),
    };
    let new = NewEmail {
        keywords: keywords.clone(),
        ..email(account, drafts, tag)
    };
    let expected = UnsentEmail {
        mailboxes: vec![drafts],
        keywords,
    };
    (new, expected)
}

/// `destroy_unsent_email` destroys a draft only as its creator stored it.
/// Whatever another session did to it since (moved it, filed it in a
/// second mailbox, flagged it, gave it a keyword, marked it `\Deleted`,
/// sent it) keeps it, and the outcome tells a recorded send from a change.
async fn unsent_emails_are_destroyed_only_as_they_were_stored(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let drafts = mailbox(&*store, &account, "Drafts").await.id;
    let sent = mailbox(&*store, &account, "Sent").await.id;

    // As stored: destroyed, with the counters.
    let (new, expected) = unsent_draft(&account, drafts, "u0");
    let d = store.deliver(new).await.unwrap();
    let outcome = store
        .destroy_unsent_email(account.id, d.email_id, expected.clone())
        .await
        .unwrap();
    assert_eq!(outcome, UnsentDestroy::Destroyed);
    assert!(store.email(account.id, d.email_id).await.unwrap().is_none());
    assert_eq!(mailbox(&*store, &account, "Drafts").await.total, 0);
    // Gone, and never there: missing.
    for id in [d.email_id, d.email_id + 1_000_000] {
        let outcome = store
            .destroy_unsent_email(account.id, id, expected.clone())
            .await
            .unwrap();
        assert_eq!(outcome, UnsentDestroy::Missing);
    }

    let change = |f: fn(&mut EmailChange)| {
        let mut change = EmailChange::default();
        f(&mut change);
        change
    };
    let cases: Vec<(&str, EmailChange)> = vec![
        (
            "sent",
            change(|c| {
                c.remove_keywords.sys_flags = flags::DRAFT;
            }),
        ),
        (
            "flagged",
            change(|c| c.add_keywords.sys_flags = flags::FLAGGED),
        ),
        (
            "unread",
            change(|c| c.remove_keywords.sys_flags = flags::SEEN),
        ),
        (
            "keyword",
            change(|c| c.add_keywords.keywords = vec!["work".into()]),
        ),
    ];
    for (tag, mut change) in cases.into_iter().chain([
        ("moved", EmailChange::default()),
        ("filed", EmailChange::default()),
    ]) {
        let (new, expected) = unsent_draft(&account, drafts, tag);
        let d = store.deliver(new).await.unwrap();
        match tag {
            "sent" => change.mailboxes = Some(vec![sent]),
            "moved" => change.mailboxes = Some(vec![inbox.id]),
            "filed" => change.add_mailboxes = vec![sent],
            _ => {}
        }
        store
            .update_email(account.id, d.email_id, change)
            .await
            .unwrap();
        let before = store.email(account.id, d.email_id).await.unwrap().unwrap();
        let outcome = store
            .destroy_unsent_email(account.id, d.email_id, expected)
            .await
            .unwrap();
        assert_eq!(outcome, UnsentDestroy::Changed, "{tag}");
        let after = store.email(account.id, d.email_id).await.unwrap().unwrap();
        assert_eq!(after.mailboxes, before.mailboxes, "{tag}");
        assert_eq!(after.sys_flags, before.sys_flags, "{tag}");
    }

    // Marked \Deleted in Drafts, though nothing else changed.
    let (new, expected) = unsent_draft(&account, drafts, "deleted");
    let d = store.deliver(new).await.unwrap();
    store
        .update_flags(account.id, drafts, vec![d.uid], {
            let mut update = keywords(FlagOp::Add, &[]);
            update.deleted = true;
            update
        })
        .await
        .unwrap();
    let outcome = store
        .destroy_unsent_email(account.id, d.email_id, expected)
        .await
        .unwrap();
    assert_eq!(outcome, UnsentDestroy::Changed);

    // Unchanged, but submitted by someone: a message that left.
    let (new, expected) = unsent_draft(&account, drafts, "submitted");
    let d = store.deliver(new).await.unwrap();
    store
        .create_submission(crate::NewSubmission {
            account_id: account.id,
            email_id: d.email_id,
            identity: account.login.clone(),
            envelope: "{}".into(),
            send_at: 10,
            delivery: "{}".into(),
            outbound_id: "q-1".into(),
        })
        .await
        .unwrap();
    let outcome = store
        .destroy_unsent_email(account.id, d.email_id, expected.clone())
        .await
        .unwrap();
    assert_eq!(outcome, UnsentDestroy::Submitted);
    assert!(store.email(account.id, d.email_id).await.unwrap().is_some());
    // Submitted and then moved to Sent, as a JMAP send does: the send is
    // what is reported, not the change it made.
    store
        .update_email(
            account.id,
            d.email_id,
            EmailChange {
                mailboxes: Some(vec![sent]),
                remove_keywords: KeywordSet {
                    sys_flags: flags::DRAFT,
                    keywords: Vec::new(),
                },
                ..EmailChange::default()
            },
        )
        .await
        .unwrap();
    let outcome = store
        .destroy_unsent_email(account.id, d.email_id, expected.clone())
        .await
        .unwrap();
    assert_eq!(outcome, UnsentDestroy::Submitted);
    assert!(store.email(account.id, d.email_id).await.unwrap().is_some());

    // Another account's email of the same id is not this one.
    let (other, _) = fixture(&*store).await;
    let outcome = store
        .destroy_unsent_email(other.id, d.email_id, expected)
        .await
        .unwrap();
    assert_eq!(outcome, UnsentDestroy::Missing);
    assert!(store.email(account.id, d.email_id).await.unwrap().is_some());
}

/// A conditional destroy races a change from another session, in a random
/// order, many times. Under the account's lock one of them comes first:
/// either the draft was destroyed and the change found nothing, or the
/// change was made and the draft kept. Never both, which would mean the
/// destroy removed what the change had just made.
async fn unsent_destroy_and_concurrent_changes_never_both_win(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let drafts = mailbox(&*store, &account, "Drafts").await.id;
    let sent = mailbox(&*store, &account, "Sent").await.id;
    let seed = random_seed();
    let replay = format!("seed {seed}, replay with {SEED_VAR}={seed}");
    let mut state = seed;
    let mut random = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..40 {
        let (new, expected) = unsent_draft(&account, drafts, &format!("r{round}"));
        let d = store.deliver(new).await.unwrap();
        let change = match random() % 3 {
            0 => EmailChange {
                mailboxes: Some(vec![sent]),
                remove_keywords: KeywordSet {
                    sys_flags: flags::DRAFT,
                    keywords: Vec::new(),
                },
                ..EmailChange::default()
            },
            1 => EmailChange {
                add_mailboxes: vec![inbox.id],
                ..EmailChange::default()
            },
            _ => EmailChange {
                add_keywords: KeywordSet {
                    sys_flags: flags::FLAGGED,
                    keywords: Vec::new(),
                },
                ..EmailChange::default()
            },
        };
        let destroy_first = random() % 2 == 0;
        let (a, b) = (store.clone(), store.clone());
        let destroy = async move {
            a.destroy_unsent_email(account.id, d.email_id, expected)
                .await
                .unwrap()
        };
        let update = async move { b.update_email(account.id, d.email_id, change).await };
        let (destroyed, updated) = if destroy_first {
            let destroy = tokio::spawn(destroy);
            let update = tokio::spawn(update);
            (destroy.await.unwrap(), update.await.unwrap())
        } else {
            let update = tokio::spawn(update);
            let destroy = tokio::spawn(destroy);
            (destroy.await.unwrap(), update.await.unwrap())
        };
        let exists = store.email(account.id, d.email_id).await.unwrap().is_some();
        match destroyed {
            UnsentDestroy::Destroyed => {
                assert!(
                    matches!(updated, Err(StoreError::NotFound(_))),
                    "round {round}: {updated:?}, {replay}"
                );
                assert!(!exists, "round {round}, {replay}");
            }
            UnsentDestroy::Changed => {
                assert!(matches!(updated, Ok(true)), "round {round}, {replay}");
                assert!(exists, "round {round}, {replay}");
            }
            UnsentDestroy::Missing | UnsentDestroy::Submitted | UnsentDestroy::Sending => {
                panic!("round {round}: {destroyed:?}, {replay}")
            }
        }
    }
}

/// A send in progress (`begin_sending`, not yet ended) keeps the email
/// from `destroy_unsent_email`, though nothing about the email changed:
/// its message may be in the outbound queue with no submission recorded.
/// Once the send ends without a submission, the email goes as before.
async fn unsent_emails_being_sent_are_kept(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    let drafts = mailbox(&*store, &account, "Drafts").await.id;
    let (new, expected) = unsent_draft(&account, drafts, "sending");
    let d = store.deliver(new).await.unwrap();

    // Two sends of the same email at once each hold a mark of their own.
    let first = store.begin_sending(account.id, d.email_id).await.unwrap();
    let second = store.begin_sending(account.id, d.email_id).await.unwrap();
    let (Some(first), Some(second)) = (first, second) else {
        panic!("the email exists, so both sends begin");
    };
    assert_ne!(first, second);
    for mark in [first, second] {
        let outcome = store
            .destroy_unsent_email(account.id, d.email_id, expected.clone())
            .await
            .unwrap();
        assert_eq!(outcome, UnsentDestroy::Sending);
        assert!(store.email(account.id, d.email_id).await.unwrap().is_some());
        store.end_sending(account.id, mark).await.unwrap();
    }
    // Ending twice, or another account's mark, is no error and no change.
    store.end_sending(account.id, first).await.unwrap();
    let (other, _) = fixture(&*store).await;
    let third = store
        .begin_sending(account.id, d.email_id)
        .await
        .unwrap()
        .unwrap();
    store.end_sending(other.id, third).await.unwrap();
    let outcome = store
        .destroy_unsent_email(account.id, d.email_id, expected.clone())
        .await
        .unwrap();
    assert_eq!(outcome, UnsentDestroy::Sending);
    store.end_sending(account.id, third).await.unwrap();

    // Every send ended without a submission: destroyed.
    let outcome = store
        .destroy_unsent_email(account.id, d.email_id, expected)
        .await
        .unwrap();
    assert_eq!(outcome, UnsentDestroy::Destroyed);
    // No email, no send: nothing to mark.
    assert_eq!(
        store.begin_sending(account.id, d.email_id).await.unwrap(),
        None
    );
    assert_eq!(
        store.begin_sending(other.id, d.email_id).await.unwrap(),
        None
    );
}

/// A mark no send ended goes by age (`delete_sending_marks`), and until
/// then keeps its email from `destroy_unsent_email` and from nothing else.
async fn sending_marks_go_by_age(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    let drafts = mailbox(&*store, &account, "Drafts").await.id;
    let (new, expected) = unsent_draft(&account, drafts, "stale");
    let kept = store.deliver(new).await.unwrap();
    let (new, _) = unsent_draft(&account, drafts, "stale too");
    let plain = store.deliver(new).await.unwrap();
    for email in [kept.email_id, plain.email_id] {
        assert!(
            store
                .begin_sending(account.id, email)
                .await
                .unwrap()
                .is_some()
        );
    }
    let destroy = || async {
        store
            .destroy_unsent_email(account.id, kept.email_id, expected.clone())
            .await
            .unwrap()
    };
    // Marks made after the bound stay.
    assert_eq!(store.delete_sending_marks(1).await.unwrap(), 0);
    assert_eq!(destroy().await, UnsentDestroy::Sending);
    // A marked email is the user's to destroy as any other.
    let destroyed = store
        .destroy_emails(account.id, vec![plain.email_id])
        .await
        .unwrap();
    assert_eq!(destroyed, vec![plain.email_id]);
    // Both marks go, that of the email that no longer exists too.
    assert_eq!(store.delete_sending_marks(i64::MAX).await.unwrap(), 2);
    assert_eq!(destroy().await, UnsentDestroy::Destroyed);
}

/// A send (mark, read the email, record the submission, end) races a
/// conditional destroy, in a random order, many times. Under the account's
/// lock one of them comes first: either the destroy removed the email and
/// the send found nothing to send, or the send began and the email was
/// kept. Never both: a send that read the email and a destroy that removed
/// it would be a message leaving with no email and no Sent copy.
async fn unsent_destroy_and_concurrent_sends_never_both_win(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    let drafts = mailbox(&*store, &account, "Drafts").await.id;
    let seed = random_seed();
    let replay = format!("seed {seed}, replay with {SEED_VAR}={seed}");
    let mut state = seed;
    let mut random = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..40 {
        let (new, expected) = unsent_draft(&account, drafts, &format!("s{round}"));
        let d = store.deliver(new).await.unwrap();
        let (a, b) = (store.clone(), store.clone());
        let login = account.login.clone();
        let destroy = async move {
            a.destroy_unsent_email(account.id, d.email_id, expected)
                .await
                .unwrap()
        };
        let send = async move {
            let mark = b.begin_sending(account.id, d.email_id).await.unwrap()?;
            let read = b.email(account.id, d.email_id).await.unwrap();
            // The message is queued here, before the record.
            tokio::task::yield_now().await;
            b.create_submission(crate::NewSubmission {
                account_id: account.id,
                email_id: d.email_id,
                identity: login,
                envelope: "{}".into(),
                send_at: 10,
                delivery: "{}".into(),
                outbound_id: format!("q-{round}"),
            })
            .await
            .unwrap();
            b.end_sending(account.id, mark).await.unwrap();
            Some(read.is_some())
        };
        let (destroyed, sent) = if random() % 2 == 0 {
            let destroy = tokio::spawn(destroy);
            let send = tokio::spawn(send);
            (destroy.await.unwrap(), send.await.unwrap())
        } else {
            let send = tokio::spawn(send);
            let destroy = tokio::spawn(destroy);
            (destroy.await.unwrap(), send.await.unwrap())
        };
        let exists = store.email(account.id, d.email_id).await.unwrap().is_some();
        match destroyed {
            UnsentDestroy::Destroyed => {
                assert_eq!(sent, None, "round {round}, {replay}");
                assert!(!exists, "round {round}, {replay}");
            }
            UnsentDestroy::Sending | UnsentDestroy::Submitted => {
                assert_eq!(sent, Some(true), "round {round}, {replay}");
                assert!(exists, "round {round}, {replay}");
            }
            UnsentDestroy::Missing | UnsentDestroy::Changed => {
                panic!("round {round}: {destroyed:?}, {replay}")
            }
        }
    }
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

    // A delivery that names the mailbox after it went, as an IMAP APPEND
    // that looked it up just before does, is refused as a copy into it
    // is, whether it is the email's mailbox or one of the others, and
    // stores nothing.
    let state = store.state(account.id, "email").await.unwrap();
    let late = store.deliver(email(&account, folder.id, "late")).await;
    assert_eq!(refusal(late), Refusal::NoMailbox);
    let mut along = email(&account, inbox.id, "late");
    along.extra_mailboxes = vec![folder.id];
    assert_eq!(refusal(store.deliver(along).await), Refusal::NoMailbox);
    assert_eq!(store.state(account.id, "email").await.unwrap(), state);
    assert_eq!(mailbox(&*store, &account, "INBOX").await.total, 1);
    let hash = email(&account, inbox.id, "late").blob_hash;
    assert_eq!(store.blob_refs(account.org_id, &hash).await.unwrap(), 0);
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

// Administration. PostgreSQL shares one database between checks, so these
// work inside domains of their own.

fn unique_domain() -> String {
    format!("{}.test", uuid::Uuid::now_v7().simple())
}

fn new_account(org: rp_core::OrgId, address: &str, grants: Vec<Grant>) -> NewAccount {
    NewAccount {
        org,
        address: address.into(),
        display_name: address.split('@').next().unwrap_or("").into(),
        password_hash: "hash".into(),
        quota_bytes: None,
        grants,
        directory: None,
    }
}

fn in_domain(domain: &str) -> ListQuery {
    ListQuery {
        domains: Some(vec![domain.to_owned()]),
        limit: 50,
        ..ListQuery::default()
    }
}

async fn admin_domains_count_and_delete(store: Arc<dyn Store>) {
    let name = unique_domain();
    let created = store.create_domain(&name.to_uppercase()).await.unwrap();
    assert_eq!(created.name, name);
    assert_eq!((created.users, created.aliases), (0, 0));
    assert!(created.created_at > 0);
    assert_eq!(
        store.org_of_domain(&name).await.unwrap(),
        Some(created.org_id)
    );
    let again = store.create_domain(&name).await;
    assert!(matches!(again, Err(StoreError::Conflict(_))), "{again:?}");

    // A login in a domain whose name ends like this one must not count.
    let lookalike = format!("x{name}");
    let other = store.create_domain(&lookalike).await.unwrap();
    store
        .create_account_with(new_account(other.org_id, &format!("a@{lookalike}"), vec![]))
        .await
        .unwrap();

    let ana = store
        .create_account_with(new_account(created.org_id, &format!("ana@{name}"), vec![]))
        .await
        .unwrap();
    store
        .add_address(ana.id, &format!("sales@{name}"))
        .await
        .unwrap();
    store
        .add_address(ana.id, &format!("ana@{lookalike}"))
        .await
        .unwrap();
    let info = store.domain_info(&name).await.unwrap().unwrap();
    assert_eq!((info.users, info.aliases), (1, 1));

    // Both names contain these random digits, and nothing else does.
    let page = store
        .list_domains(ListQuery {
            q: Some(name[20..32].to_uppercase()),
            limit: 10,
            ..ListQuery::default()
        })
        .await
        .unwrap();
    let names: Vec<_> = page.items.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, [name.as_str(), lookalike.as_str()]);
    assert_eq!(page.total, 2);
    let only = store
        .list_domains(ListQuery {
            domains: Some(vec![lookalike.clone()]),
            limit: 10,
            ..ListQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(only.items.len(), 1);
    assert_eq!((only.items[0].users, only.items[0].aliases), (1, 1));

    let busy = store.delete_domain(&name).await;
    assert!(
        matches!(
            busy,
            Err(StoreError::Conflict(crate::CONFLICT_DOMAIN_NOT_EMPTY))
        ),
        "{busy:?}"
    );
    let empty = unique_domain();
    store.create_domain(&empty).await.unwrap();
    store
        .update_account(
            ana.id,
            AccountUpdate {
                grants: Some(vec![Grant::domain_admin(&empty)]),
                ..AccountUpdate::default()
            },
        )
        .await
        .unwrap();
    store.delete_domain(&empty).await.unwrap();
    assert!(store.domain_info(&empty).await.unwrap().is_none());
    assert!(store.grants(ana.id).await.unwrap().is_empty());
    let gone = store.delete_domain(&empty).await;
    assert!(matches!(gone, Err(StoreError::NotFound(_))), "{gone:?}");
}

async fn admin_accounts_page_and_search(store: Arc<dyn Store>) {
    let domain = store.create_domain(&unique_domain()).await.unwrap();
    for local in ["carla", "ana", "bea", "dora", "eva"] {
        let mut new = new_account(domain.org_id, &format!("{local}@{}", domain.name), vec![]);
        new.display_name = format!("{} Zapata", local.to_uppercase());
        store.create_account_with(new).await.unwrap();
    }

    let mut query = in_domain(&domain.name);
    query.limit = 2;
    let mut seen = Vec::new();
    let mut pages = 0;
    loop {
        let page = store.list_accounts(query.clone()).await.unwrap();
        assert_eq!(page.total, 5);
        pages += 1;
        seen.extend(page.items.iter().map(|i| i.account.login.clone()));
        match page.next {
            Some(next) => query.after = Some(next),
            None => break,
        }
    }
    assert_eq!(pages, 3);
    let locals: Vec<_> = seen.iter().map(|l| l.split('@').next().unwrap()).collect();
    assert_eq!(locals, ["ana", "bea", "carla", "dora", "eva"]);

    // Case-insensitive, on the login and on the display name.
    let mut query = in_domain(&domain.name);
    query.q = Some("DOR".into());
    let page = store.list_accounts(query.clone()).await.unwrap();
    assert_eq!(page.total, 1);
    assert!(page.items[0].account.login.starts_with("dora@"));
    query.q = Some("zapata".into());
    assert_eq!(store.list_accounts(query.clone()).await.unwrap().total, 5);
    // LIKE wildcards match only themselves.
    query.q = Some("%".into());
    assert_eq!(store.list_accounts(query.clone()).await.unwrap().total, 0);
    query.q = Some("_".into());
    assert_eq!(store.list_accounts(query).await.unwrap().total, 0);

    let none = store
        .list_accounts(ListQuery {
            domains: Some(vec![]),
            limit: 10,
            ..ListQuery::default()
        })
        .await
        .unwrap();
    assert_eq!((none.items.len(), none.total), (0, 0));
}

async fn admin_account_info_and_update(store: Arc<dyn Store>) {
    let domain = store.create_domain(&unique_domain()).await.unwrap();
    let mut new = new_account(
        domain.org_id,
        &format!("Ana@{}", domain.name),
        vec![Grant::domain_admin(&domain.name)],
    );
    new.quota_bytes = Some(1_000_000);
    let account = store.create_account_with(new).await.unwrap();
    assert_eq!(
        store
            .credential(account.id, "password")
            .await
            .unwrap()
            .as_deref(),
        Some("hash")
    );
    for local in ["b", "a"] {
        store
            .add_address(account.id, &format!("{local}@{}", domain.name))
            .await
            .unwrap();
    }
    let inbox = store
        .mailbox_by_name(account.id, "INBOX")
        .await
        .unwrap()
        .unwrap();
    store.deliver(email(&account, inbox.id, "a")).await.unwrap();

    let info = store.account_info(account.id).await.unwrap().unwrap();
    assert_eq!(info.account, account);
    assert!(!info.disabled);
    assert_eq!(info.quota_bytes, Some(1_000_000));
    assert_eq!(info.used_bytes, 100);
    assert_eq!(
        info.aliases,
        [format!("a@{}", domain.name), format!("b@{}", domain.name)]
    );
    assert_eq!(info.grants, [Grant::domain_admin(&domain.name)]);
    assert!(info.created_at > 0);
    assert_eq!(info.last_login_at, None);

    store
        .update_account(
            account.id,
            AccountUpdate {
                display_name: Some("Ana María".into()),
                disabled: Some(true),
                quota_bytes: Some(None),
                grants: Some(vec![]),
                ..AccountUpdate::default()
            },
        )
        .await
        .unwrap();
    let info = store.account_info(account.id).await.unwrap().unwrap();
    assert_eq!(info.account.display_name, "Ana María");
    assert!(info.disabled);
    assert_eq!(info.quota_bytes, None);
    assert!(info.grants.is_empty());
    // Fields left out stay as they are.
    store
        .update_account(account.id, AccountUpdate::default())
        .await
        .unwrap();
    let same = store.account_info(account.id).await.unwrap().unwrap();
    assert_eq!(same, info);

    let listed = store.list_accounts(in_domain(&domain.name)).await.unwrap();
    assert_eq!(listed.items, [info]);

    let missing = rp_core::AccountId::generate();
    assert!(store.account_info(missing).await.unwrap().is_none());
    let result = store
        .update_account(missing, AccountUpdate::default())
        .await;
    assert!(matches!(result, Err(StoreError::NotFound(_))));
}

async fn admin_password_change_and_disable_end_sessions(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    let (kept, other) = (token_hash(), token_hash());
    for hash in [&kept, &other] {
        store
            .create_web_session(hash, account.id, 1_000, 1_000 + DAY)
            .await
            .unwrap();
    }
    store
        .update_account(
            account.id,
            AccountUpdate {
                password_hash: Some("new".into()),
                keep_session: Some(kept.clone()),
                ..AccountUpdate::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .credential(account.id, "password")
            .await
            .unwrap()
            .as_deref(),
        Some("new")
    );
    assert!(store.web_session(&kept, 1_001, 0).await.unwrap().is_some());
    assert!(store.web_session(&other, 1_001, 0).await.unwrap().is_none());

    // Disabling ends every session, the kept one too.
    store
        .update_account(
            account.id,
            AccountUpdate {
                disabled: Some(true),
                keep_session: Some(kept.clone()),
                ..AccountUpdate::default()
            },
        )
        .await
        .unwrap();
    assert!(store.web_session(&kept, 1_001, 0).await.unwrap().is_none());
    // A session opened by a login that raced with disabling is dead too.
    let late = token_hash();
    store
        .create_web_session(&late, account.id, 1_000, 1_000 + DAY)
        .await
        .unwrap();
    assert!(store.web_session(&late, 1_001, 0).await.unwrap().is_none());
}

async fn admin_delete_account_removes_everything(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let (_, domain) = account.login.rsplit_once('@').unwrap();
    let domain = domain.to_owned();
    let colleague = store
        .create_account_with(new_account(
            account.org_id,
            &format!("eva@{domain}"),
            vec![],
        ))
        .await
        .unwrap();
    let colleague_inbox = store
        .mailbox_by_name(colleague.id, "INBOX")
        .await
        .unwrap()
        .unwrap();
    // One blob twice here and once in the colleague's account.
    for tag in ["shared", "shared", "own"] {
        store.deliver(email(&account, inbox.id, tag)).await.unwrap();
    }
    store
        .deliver(email(&colleague, colleague_inbox.id, "shared"))
        .await
        .unwrap();
    store
        .add_address(account.id, &format!("sales@{domain}"))
        .await
        .unwrap();
    store
        .create_web_session(&token_hash(), account.id, 1_000, 1_000 + DAY)
        .await
        .unwrap();
    store
        .set_credential(account.id, "password", "x")
        .await
        .unwrap();
    store
        .update_account(
            account.id,
            AccountUpdate {
                grants: Some(vec![Grant::domain_admin(&domain)]),
                ..AccountUpdate::default()
            },
        )
        .await
        .unwrap();
    // A subscribed name without its mailbox.
    let gone = store
        .create_mailbox_path(account.id, vec!["gone".into()], true)
        .await
        .unwrap();
    store
        .destroy_mailbox_path(account.id, gone.name.clone())
        .await
        .unwrap();
    assert_eq!(
        store.lost_subscriptions(account.id).await.unwrap(),
        ["gone"]
    );
    let shared = email(&account, inbox.id, "shared").blob_hash;
    let own = email(&account, inbox.id, "own").blob_hash;
    assert_eq!(store.blob_refs(account.org_id, &shared).await.unwrap(), 3);

    store.delete_account(account.id).await.unwrap();
    assert!(store.account_info(account.id).await.unwrap().is_none());
    assert!(
        store
            .lost_subscriptions(account.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .account_by_login(&account.login)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .account_by_address(&format!("sales@{domain}"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.mailboxes(account.id).await.unwrap().is_empty());
    assert!(store.grants(account.id).await.unwrap().is_empty());
    assert!(
        store
            .credential(account.id, "password")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(store.blob_refs(account.org_id, &shared).await.unwrap(), 1);
    assert_eq!(store.blob_refs(account.org_id, &own).await.unwrap(), 0);
    assert_eq!(
        store
            .messages(colleague.id, colleague_inbox.id)
            .await
            .unwrap()
            .len(),
        1
    );
    let info = store.domain_info(&domain).await.unwrap().unwrap();
    assert_eq!((info.users, info.aliases), (1, 0));

    let again = store.delete_account(account.id).await;
    assert!(matches!(again, Err(StoreError::NotFound(_))));
}

async fn admin_aliases_list_and_primary_is_protected(store: Arc<dyn Store>) {
    let domain = store.create_domain(&unique_domain()).await.unwrap();
    let ana = store
        .create_account_with(new_account(
            domain.org_id,
            &format!("ana@{}", domain.name),
            vec![],
        ))
        .await
        .unwrap();
    for local in ["sales", "info", "help"] {
        store
            .add_address(ana.id, &format!("{local}@{}", domain.name))
            .await
            .unwrap();
    }
    let taken = store
        .add_address(ana.id, &format!("INFO@{}", domain.name))
        .await;
    assert!(matches!(taken, Err(StoreError::Conflict(_))), "{taken:?}");

    let mut query = in_domain(&domain.name);
    query.limit = 2;
    let first = store.list_aliases(query.clone()).await.unwrap();
    assert_eq!(first.total, 3);
    let addresses: Vec<_> = first.items.iter().map(|a| a.address.clone()).collect();
    assert_eq!(
        addresses,
        [
            format!("help@{}", domain.name),
            format!("info@{}", domain.name)
        ]
    );
    assert_eq!(first.items[0].account_id, ana.id);
    assert_eq!(first.items[0].account_login, ana.login);
    query.after = first.next;
    let second = store.list_aliases(query).await.unwrap();
    assert_eq!(second.items.len(), 1);
    assert_eq!(second.next, None);

    let mut query = in_domain(&domain.name);
    query.q = Some("SAL".into());
    assert_eq!(store.list_aliases(query.clone()).await.unwrap().total, 1);
    // The owner's login finds all of its aliases, but never the login.
    query.q = Some("ana@".into());
    assert_eq!(store.list_aliases(query).await.unwrap().total, 3);

    let primary = store.delete_alias(&ana.login).await;
    assert!(
        matches!(
            primary,
            Err(StoreError::Conflict(crate::CONFLICT_PRIMARY_ADDRESS))
        ),
        "{primary:?}"
    );
    store
        .delete_alias(&format!("SALES@{}", domain.name))
        .await
        .unwrap();
    assert_eq!(
        store.account_info(ana.id).await.unwrap().unwrap().aliases,
        [
            format!("help@{}", domain.name),
            format!("info@{}", domain.name)
        ]
    );
    let missing = store.delete_alias(&format!("sales@{}", domain.name)).await;
    assert!(
        matches!(missing, Err(StoreError::NotFound(_))),
        "{missing:?}"
    );
}

async fn admin_record_login_refuses_disabled(store: Arc<dyn Store>) {
    let (account, _) = fixture(&*store).await;
    let last_login = |store: Arc<dyn Store>| async move {
        let info = store.account_info(account.id).await.unwrap().unwrap();
        info.last_login_at
    };
    assert!(store.record_login(account.id, 5_000).await.unwrap());
    assert_eq!(last_login(store.clone()).await, Some(5_000));
    // Within the touch interval nothing is written.
    assert!(store.record_login(account.id, 5_010).await.unwrap());
    assert_eq!(last_login(store.clone()).await, Some(5_000));
    let later = 5_000 + crate::LOGIN_TOUCH_SECS;
    assert!(store.record_login(account.id, later).await.unwrap());
    assert_eq!(last_login(store.clone()).await, Some(later));

    store
        .update_account(
            account.id,
            AccountUpdate {
                disabled: Some(true),
                ..AccountUpdate::default()
            },
        )
        .await
        .unwrap();
    assert!(!store.record_login(account.id, later + 1_000).await.unwrap());
    assert_eq!(last_login(store.clone()).await, Some(later));
    let unknown = rp_core::AccountId::generate();
    assert!(!store.record_login(unknown, 1).await.unwrap());
}

async fn admin_totals_by_domain(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let (_, domain) = account.login.rsplit_once('@').unwrap();
    store.deliver(email(&account, inbox.id, "a")).await.unwrap();
    store.deliver(email(&account, inbox.id, "b")).await.unwrap();
    let (other, _) = fixture(&*store).await;
    let (_, other_domain) = other.login.rsplit_once('@').unwrap();

    let totals = store
        .totals(Some(vec![domain.to_owned(), other_domain.to_owned()]))
        .await
        .unwrap();
    assert_eq!(
        totals,
        crate::Totals {
            domains: 2,
            users: 2,
            messages: 2,
            storage_bytes: 200,
        }
    );
    let none = store.totals(Some(vec![])).await.unwrap();
    assert_eq!(none, crate::Totals::default());
    let all = store.totals(None).await.unwrap();
    assert!(all.domains >= 2 && all.users >= 2 && all.messages >= 2);
    assert!(all.storage_bytes >= 200);
}

/// Needs a store without other server admins, which a fresh one is.
async fn admin_last_server_admin_is_kept(store: Arc<dyn Store>) {
    let domain = store.create_domain(&unique_domain()).await.unwrap();
    let create = |local: &str| {
        let store = store.clone();
        let new = new_account(
            domain.org_id,
            &format!("{local}@{}", domain.name),
            vec![Grant::server_admin()],
        );
        async move { store.create_account_with(new).await.unwrap() }
    };
    let revoke = || AccountUpdate {
        grants: Some(vec![]),
        ..AccountUpdate::default()
    };
    let disable = || AccountUpdate {
        disabled: Some(true),
        ..AccountUpdate::default()
    };
    let is_last = |result: crate::Result<()>| {
        matches!(
            result,
            Err(StoreError::Conflict(crate::CONFLICT_LAST_SERVER_ADMIN))
        )
    };

    let ana = create("ana").await;
    assert!(
        is_last(store.update_account(ana.id, revoke()).await),
        "the store is not fresh: another server_admin exists"
    );
    let bea = create("bea").await;
    store.update_account(ana.id, revoke()).await.unwrap();
    assert!(is_last(store.update_account(bea.id, revoke()).await));
    assert!(is_last(store.update_account(bea.id, disable()).await));
    assert!(is_last(store.delete_account(bea.id).await));
    // A refused change leaves nothing behind.
    let info = store.account_info(bea.id).await.unwrap().unwrap();
    assert!(!info.disabled);
    assert_eq!(info.grants, [Grant::server_admin()]);

    // A disabled admin does not count.
    store
        .update_account(
            ana.id,
            AccountUpdate {
                grants: Some(vec![Grant::server_admin()]),
                disabled: Some(true),
                ..AccountUpdate::default()
            },
        )
        .await
        .unwrap();
    assert!(is_last(store.update_account(bea.id, revoke()).await));
    store.delete_account(ana.id).await.unwrap();
    let carla = create("carla").await;
    store.delete_account(bea.id).await.unwrap();
    assert!(is_last(store.update_account(carla.id, disable()).await));
}

/// Uploads, identities and submissions point at the account, so deleting
/// it must take them along instead of failing on their foreign keys.
async fn deleting_an_account_removes_its_compose_data(store: Arc<dyn Store>) {
    let (account, inbox) = fixture(&*store).await;
    let d = store.deliver(email(&account, inbox.id, "c")).await.unwrap();
    let hash = unique_hash();
    store
        .create_upload(crate::NewUpload {
            org_id: account.org_id,
            account_id: account.id,
            blob_hash: hash.clone(),
            media_type: "text/plain".into(),
            size: 3,
            created_at: 100,
            expires_at: 200,
        })
        .await
        .unwrap();
    store
        .set_identity(
            account.id,
            crate::IdentityRecord {
                address: account.login.clone(),
                name: Some("Ana".into()),
                text_signature: "--".into(),
                html_signature: String::new(),
            },
        )
        .await
        .unwrap();
    store
        .create_submission(crate::NewSubmission {
            account_id: account.id,
            email_id: d.email_id,
            identity: account.login.clone(),
            envelope: "{}".into(),
            send_at: 100,
            delivery: "{}".into(),
            outbound_id: "o1".into(),
        })
        .await
        .unwrap();

    store.delete_account(account.id).await.unwrap();
    assert!(
        store
            .account_by_login(&account.login)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .upload(account.id, &hash, 150)
            .await
            .unwrap()
            .is_none()
    );
}

// Queue checks. Claims see every due row in the database, and PostgreSQL
// shares one database between checks and runs. So each check uses its own
// clock, earlier than the previous check's, finishes what it enqueues, and
// only asserts on its own message's rows.

fn queued(account: &Account, created_at: i64, count: usize) -> crate::NewQueuedMessage {
    let id = uuid::Uuid::now_v7().simple().to_string();
    let checked =
        rp_mime::attachments::checked(id.as_bytes(), &rp_mime::attachments::Policy::off()).unwrap();
    let row = crate::QueueRow {
        id: id.clone(),
        org_id: account.org_id,
        account_id: account.id,
        blob_hash: BlobHash(checked.sha256().to_owned()),
        size: 10,
        mail_from: account.login.clone(),
        created_at,
        expires_at: created_at + 5 * DAY,
        recipients: (0..count)
            .map(|i| (format!("r{i}@remote.test"), "remote.test".to_owned()))
            .collect(),
    };
    crate::NewQueuedMessage::new(row, &checked).unwrap()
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

fn dkim_key(domain: &str, algorithm: &str, selector: &str, state: &str) -> crate::DkimKeyRecord {
    crate::DkimKeyRecord {
        domain: domain.into(),
        algorithm: algorithm.into(),
        selector: selector.into(),
        private_key: format!("secret of {selector}"),
        created_at: 1,
        state: state.into(),
        activated_at: (state != crate::DKIM_PENDING).then_some(1),
    }
}

async fn dkim_first_key_wins(store: Arc<dyn Store>) {
    use crate::{DKIM_ACTIVE, DKIM_PENDING};
    let domain = unique_domain();
    let key = |algorithm: &str, selector: &str, state: &str| {
        dkim_key(&domain, algorithm, selector, state)
    };
    assert!(store.dkim_keys(&domain).await.unwrap().is_empty());
    assert!(
        store
            .add_dkim_key(key("rsa", "rsa-1", DKIM_ACTIVE))
            .await
            .unwrap()
    );
    // A second active key of the algorithm loses, under any selector.
    for selector in ["rsa-1", "rsa-2"] {
        assert!(
            !store
                .add_dkim_key(key("rsa", selector, DKIM_ACTIVE))
                .await
                .unwrap()
        );
    }
    assert!(
        store
            .add_dkim_key(key("ed25519", "ed-1", DKIM_ACTIVE))
            .await
            .unwrap()
    );
    let mut keys = store.dkim_keys(&domain.to_uppercase()).await.unwrap();
    keys.sort_by(|a, b| b.algorithm.cmp(&a.algorithm));
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0], key("rsa", "rsa-1", DKIM_ACTIVE));
    assert_eq!(keys[1].algorithm, "ed25519");

    // One pending key per algorithm, and a selector is never reused.
    assert!(
        store
            .add_dkim_key(key("rsa", "rsa-2", DKIM_PENDING))
            .await
            .unwrap()
    );
    assert!(
        !store
            .add_dkim_key(key("rsa", "rsa-3", DKIM_PENDING))
            .await
            .unwrap()
    );
    assert!(
        !store
            .add_dkim_key(key("ed25519", "rsa-2", DKIM_PENDING))
            .await
            .unwrap()
    );
    assert_eq!(store.dkim_keys(&domain).await.unwrap().len(), 3);
}

async fn dkim_keys_rotate(store: Arc<dyn Store>) {
    use crate::{
        CONFLICT_DKIM_ACTIVE, CONFLICT_DKIM_NOT_PENDING, DKIM_ACTIVE, DKIM_PENDING, DKIM_RETIRED,
    };
    let domain = unique_domain();
    let other = unique_domain();
    let add = |domain: &str, algorithm: &str, selector: &str, state: &str, at: i64| {
        let mut key = dkim_key(domain, algorithm, selector, state);
        key.created_at = at;
        let store = store.clone();
        async move { assert!(store.add_dkim_key(key).await.unwrap()) }
    };
    add(&domain, "rsa", "rsa-1", DKIM_ACTIVE, 10).await;
    add(&domain, "ed25519", "ed-1", DKIM_ACTIVE, 10).await;
    add(&domain, "rsa", "rsa-2", DKIM_PENDING, 20).await;
    // The same selector in another domain is another key.
    add(&other, "rsa", "rsa-1", DKIM_ACTIVE, 10).await;
    let states = || async {
        let keys = store.dkim_keys(&domain).await.unwrap();
        keys.into_iter()
            .map(|k| (k.selector, k.state, k.activated_at))
            .collect::<Vec<_>>()
    };
    let row =
        |selector: &str, state: &str, at: Option<i64>| (selector.to_owned(), state.to_owned(), at);

    // Newest first; equal times by selector, descending.
    assert_eq!(
        states().await,
        [
            row("rsa-2", DKIM_PENDING, None),
            row("rsa-1", DKIM_ACTIVE, Some(1)),
            row("ed-1", DKIM_ACTIVE, Some(1)),
        ]
    );

    let conflict = |result: crate::Result<()>, reason: &str| match result {
        Err(StoreError::Conflict(found)) => assert_eq!(found, reason),
        other => panic!("expected conflict {reason}, got {other:?}"),
    };
    conflict(
        store.delete_dkim_key(&domain, "rsa-1").await,
        CONFLICT_DKIM_ACTIVE,
    );
    conflict(
        store
            .activate_dkim_key(&domain, "rsa-1", 30)
            .await
            .map(|_| ()),
        CONFLICT_DKIM_NOT_PENDING,
    );
    for missing in [
        store.delete_dkim_key(&domain, "rsa-9").await,
        store
            .activate_dkim_key(&domain, "rsa-9", 30)
            .await
            .map(|_| ()),
        store.delete_dkim_key(&other, "rsa-2").await,
    ] {
        assert!(
            matches!(missing, Err(StoreError::NotFound(_))),
            "{missing:?}"
        );
    }

    let activated = store
        .activate_dkim_key(&domain.to_uppercase(), "rsa-2", 30)
        .await
        .unwrap();
    assert_eq!(
        (activated.state.as_str(), activated.activated_at),
        (DKIM_ACTIVE, Some(30))
    );
    // The key it replaces is retired; the other algorithm and the other
    // domain are untouched.
    assert_eq!(
        states().await,
        [
            row("rsa-2", DKIM_ACTIVE, Some(30)),
            row("rsa-1", DKIM_RETIRED, Some(1)),
            row("ed-1", DKIM_ACTIVE, Some(1)),
        ]
    );
    assert_eq!(store.dkim_keys(&other).await.unwrap()[0].state, DKIM_ACTIVE);
    conflict(
        store
            .activate_dkim_key(&domain, "rsa-2", 40)
            .await
            .map(|_| ()),
        CONFLICT_DKIM_NOT_PENDING,
    );
    conflict(
        store
            .activate_dkim_key(&domain, "rsa-1", 40)
            .await
            .map(|_| ()),
        CONFLICT_DKIM_NOT_PENDING,
    );

    // Retired and pending keys can go.
    store.delete_dkim_key(&domain, "rsa-1").await.unwrap();
    add(&domain, "rsa", "rsa-3", DKIM_PENDING, 50).await;
    store.delete_dkim_key(&domain, "rsa-3").await.unwrap();
    assert_eq!(
        states().await,
        [
            row("rsa-2", DKIM_ACTIVE, Some(30)),
            row("ed-1", DKIM_ACTIVE, Some(1)),
        ]
    );
}

async fn deleting_a_domain_drops_its_dkim_keys(store: Arc<dyn Store>) {
    use crate::{DKIM_ACTIVE, DKIM_PENDING};
    let name = unique_domain();
    let kept = unique_domain();
    store.create_domain(&name).await.unwrap();
    for (domain, selector, state) in [
        (&name, "rsa-1", DKIM_ACTIVE),
        (&name, "rsa-2", DKIM_PENDING),
        (&kept, "rsa-1", DKIM_ACTIVE),
    ] {
        assert!(
            store
                .add_dkim_key(dkim_key(domain, "rsa", selector, state))
                .await
                .unwrap()
        );
    }
    store.delete_domain(&name).await.unwrap();
    assert!(store.dkim_keys(&name).await.unwrap().is_empty());
    assert_eq!(store.dkim_keys(&kept).await.unwrap().len(), 1);
    // A domain added again under the same name starts with fresh keys.
    store.create_domain(&name).await.unwrap();
    assert!(store.dkim_keys(&name).await.unwrap().is_empty());
}

async fn deleting_an_account_drops_its_queued_mail(store: Arc<dyn Store>) {
    const T: i64 = 500_000;
    let (account, _) = fixture(&*store).await;
    let pending = queued(&account, T, 2);
    store.enqueue(pending.clone()).await.unwrap();
    // The same bytes queued twice hold two references.
    let again = pending.with_id(format!("{}-again", pending.id));
    store.enqueue(again.clone()).await.unwrap();
    let refs = || store.blob_refs(account.org_id, &pending.blob_hash);
    assert_eq!(refs().await.unwrap(), 2);

    store.delete_account(account.id).await.unwrap();
    assert_eq!(refs().await.unwrap(), 0);
    for id in [&pending.id, &again.id] {
        assert!(store.queued_message(id).await.unwrap().is_none());
        assert!(store.queued_recipients(id).await.unwrap().is_empty());
        assert!(store.delivery_events(id).await.unwrap().is_empty());
    }
}

fn trace_rcpt(rcpt: &str, status: &str) -> crate::TraceRcpt {
    crate::TraceRcpt {
        rcpt: rcpt.into(),
        status: status.into(),
        reply: None,
        next_attempt_at: None,
    }
}

fn trace_event(at: i64, kind: &str, rcpt: &str) -> crate::TraceEvent {
    crate::TraceEvent {
        at,
        kind: kind.into(),
        rcpt: rcpt.into(),
        detail: "{}".into(),
    }
}

fn new_trace(
    direction: &str,
    at: i64,
    status: &str,
    sender: &str,
    rcpts: &[&str],
) -> crate::NewTrace {
    let rcpt_status = if direction == crate::TRACE_OUTBOUND {
        crate::TRACE_QUEUED
    } else {
        status
    };
    crate::NewTrace {
        id: uuid::Uuid::now_v7().simple().to_string(),
        org_id: None,
        direction: direction.into(),
        at,
        status: status.into(),
        sender: sender.into(),
        size: Some(1234),
        message_id: None,
        subject: None,
        source: "smtp".into(),
        client_ip: None,
        helo: None,
        tls: None,
        account: None,
        spam_score: None,
        verdict: None,
        recipients: rcpts.iter().map(|r| trace_rcpt(r, rcpt_status)).collect(),
        events: vec![trace_event(at, "received", "")],
    }
}

async fn traces_are_searched_newest_first(store: Arc<dyn Store>) {
    use crate::{TRACE_DELIVERED, TRACE_INBOUND, TRACE_JUNK, TRACE_OUTBOUND, TRACE_QUEUED};
    let (ours, theirs) = (unique_domain(), unique_domain());
    let ana = format!("ana@{ours}");
    let luis = format!("luis@{ours}");
    let otto = format!("otto@{theirs}");

    let mut first = new_trace(
        TRACE_INBOUND,
        1000,
        TRACE_JUNK,
        "eva@remote.test",
        &[&ana, &otto],
    );
    first.subject = Some("Ofertas INCREÍBLES 100%".into());
    first.message_id = Some("one@remote.test".into());
    first.client_ip = Some("192.0.2.7".into());
    first.helo = Some("mx.remote.test".into());
    first.tls = Some(true);
    first.spam_score = Some(6.5);
    first.verdict = Some(r#"{"action":"junk"}"#.into());
    let mut second = new_trace(TRACE_OUTBOUND, 2000, TRACE_QUEUED, &luis, &["x@far.test"]);
    second.account = Some(luis.clone());
    second.subject = Some("Informe".into());
    let third = new_trace(
        TRACE_INBOUND,
        2000,
        TRACE_DELIVERED,
        "eva@remote.test",
        &[&otto],
    );
    let fourth = new_trace(
        TRACE_INBOUND,
        3000,
        TRACE_DELIVERED,
        "bob@remote.test",
        &[&luis],
    );
    let writes: Vec<_> = [&first, &second, &third, &fourth]
        .into_iter()
        .map(|t| crate::TraceWrite::New(Box::new(t.clone())))
        .collect();
    store.write_traces(writes.clone()).await.unwrap();
    // Writing a batch again changes nothing.
    store.write_traces(writes).await.unwrap();

    let both = Some(vec![ours.clone(), theirs.clone()]);
    let query = |domains: &Option<Vec<String>>| crate::TraceQuery {
        domains: domains.clone(),
        limit: 50,
        ..Default::default()
    };
    let ids = |page: &crate::TracePage| page.items.iter().map(|t| t.id.clone()).collect::<Vec<_>>();

    // Newest first; equal times fall back to the id, newest first too.
    let all = store.search_traces(query(&both)).await.unwrap();
    assert_eq!(
        ids(&all),
        [&fourth.id, &third.id, &second.id, &first.id].map(Clone::clone)
    );
    assert_eq!(all.next, None);
    let found = &all.items[3];
    assert_eq!(found.spam_score, Some(6.5));
    assert_eq!(found.size, Some(1234));
    assert_eq!(found.message_id.as_deref(), Some("one@remote.test"));
    let rcpts: Vec<&str> = found.recipients.iter().map(|r| r.rcpt.as_str()).collect();
    assert_eq!(rcpts, [ana.as_str(), otto.as_str()], "envelope order");

    // A domain sees the mail it sent or received, and nothing else.
    let mine = store
        .search_traces(query(&Some(vec![ours.clone()])))
        .await
        .unwrap();
    assert_eq!(
        ids(&mine),
        [&fourth.id, &second.id, &first.id].map(Clone::clone)
    );
    let nobody = store.search_traces(query(&Some(Vec::new()))).await.unwrap();
    assert!(nobody.items.is_empty());

    // Pages of two, following the cursor through traces of the same second.
    let mut paged = Vec::new();
    let mut after = None;
    loop {
        let page = store
            .search_traces(crate::TraceQuery {
                after: after.clone(),
                limit: 2,
                ..query(&both)
            })
            .await
            .unwrap();
        assert!(page.items.len() <= 2);
        paged.extend(ids(&page));
        match page.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    assert_eq!(paged, ids(&all));

    let search = |change: fn(&mut crate::TraceQuery)| {
        let mut q = query(&both);
        change(&mut q);
        let store = store.clone();
        async move { store.search_traces(q).await.unwrap() }
    };
    let page = search(|q| (q.from, q.until) = (Some(2000), Some(3000))).await;
    assert_eq!(ids(&page), [&third.id, &second.id].map(Clone::clone));
    let page = search(|q| q.sender = Some("EVA@".into())).await;
    assert_eq!(ids(&page), [&third.id, &first.id].map(Clone::clone));
    let page = search(|q| q.recipient = Some("FAR.test".into())).await;
    assert_eq!(ids(&page), [second.id.clone()]);
    let page = search(|q| q.direction = Some("outbound".into())).await;
    assert_eq!(ids(&page), [second.id.clone()]);
    let page = search(|q| q.status = Some("junk".into())).await;
    assert_eq!(ids(&page), [first.id.clone()]);
    let page = search(|q| q.message_id = Some("one@remote.test".into())).await;
    assert_eq!(ids(&page), [first.id.clone()]);
    // Case-insensitive beyond ASCII, and LIKE wildcards are literal.
    let page = search(|q| q.subject = Some("increíbles 100%".into())).await;
    assert_eq!(ids(&page), [first.id.clone()]);
    let page = search(|q| q.subject = Some("1_0%".into())).await;
    assert!(page.items.is_empty());

    let full = store.trace(&first.id).await.unwrap().unwrap();
    assert_eq!(full.summary, all.items[3]);
    assert_eq!(full.client_ip.as_deref(), Some("192.0.2.7"));
    assert_eq!(full.helo.as_deref(), Some("mx.remote.test"));
    assert_eq!(full.tls, Some(true));
    assert_eq!(full.verdict.as_deref(), Some(r#"{"action":"junk"}"#));
    assert_eq!(full.events, first.events);
    let sent = store.trace(&second.id).await.unwrap().unwrap();
    assert_eq!(sent.account.as_deref(), Some(luis.as_str()));
    assert_eq!(sent.tls, None);
    assert_eq!(store.trace("0000").await.unwrap(), None);
}

async fn trace_state_follows_its_recipients(store: Arc<dyn Store>) {
    use crate::{TRACE_BOUNCED, TRACE_DEFERRED, TRACE_DELIVERED, TRACE_OUTBOUND, TRACE_QUEUED};
    let domain = unique_domain();
    let sender = format!("ana@{domain}");
    let trace = new_trace(
        TRACE_OUTBOUND,
        1000,
        TRACE_QUEUED,
        &sender,
        &["a@far.test", "b@far.test"],
    );
    store
        .write_traces(vec![crate::TraceWrite::New(Box::new(trace.clone()))])
        .await
        .unwrap();

    let update = |rcpt: &str, status: &str, reply: &str, next: Option<i64>, at: i64| {
        crate::TraceWrite::Update(crate::TraceUpdate {
            trace_id: trace.id.clone(),
            at,
            rcpt: Some(crate::TraceRcpt {
                rcpt: rcpt.into(),
                status: status.into(),
                reply: Some(reply.into()),
                next_attempt_at: next,
            }),
            events: vec![trace_event(at, "attempt", rcpt)],
        })
    };
    let status = || {
        let store = store.clone();
        let id = trace.id.clone();
        async move { store.trace(&id).await.unwrap().unwrap() }
    };

    store
        .write_traces(vec![update(
            "a@far.test",
            TRACE_DELIVERED,
            "250 ok",
            None,
            1001,
        )])
        .await
        .unwrap();
    assert_eq!(status().await.summary.status, TRACE_QUEUED);
    store
        .write_traces(vec![update(
            "b@far.test",
            TRACE_DEFERRED,
            "451 later",
            Some(2000),
            1002,
        )])
        .await
        .unwrap();
    let now = status().await;
    assert_eq!(now.summary.status, TRACE_DEFERRED);
    assert_eq!(
        now.summary.recipients[1].reply.as_deref(),
        Some("451 later")
    );
    assert_eq!(now.summary.recipients[1].next_attempt_at, Some(2000));
    // Two updates in one batch, plus one for a trace that does not exist.
    let ghost = crate::TraceWrite::Update(crate::TraceUpdate {
        trace_id: uuid::Uuid::now_v7().simple().to_string(),
        at: 1003,
        rcpt: Some(trace_rcpt("a@far.test", TRACE_BOUNCED)),
        events: vec![trace_event(1003, "attempt", "a@far.test")],
    });
    let notice = crate::TraceWrite::Update(crate::TraceUpdate {
        trace_id: trace.id.clone(),
        at: 1003,
        rcpt: None,
        events: vec![trace_event(1003, "dsn", "b@far.test")],
    });
    store
        .write_traces(vec![
            ghost,
            update("b@far.test", TRACE_BOUNCED, "550 no", None, 1003),
            notice,
        ])
        .await
        .unwrap();
    let done = status().await;
    assert_eq!(done.summary.status, TRACE_BOUNCED);
    assert_eq!(done.summary.recipients[1].next_attempt_at, None);
    let kinds: Vec<(&str, &str)> = done
        .events
        .iter()
        .map(|e| (e.kind.as_str(), e.rcpt.as_str()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("received", ""),
            ("attempt", "a@far.test"),
            ("attempt", "b@far.test"),
            ("attempt", "b@far.test"),
            ("dsn", "b@far.test"),
        ],
        "events come back in the order they were written"
    );
    let found = store
        .search_traces(crate::TraceQuery {
            domains: Some(vec![domain]),
            status: Some(TRACE_BOUNCED.into()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(found.items.len(), 1);
}

async fn traces_are_purged_oldest_first(store: Arc<dyn Store>) {
    use crate::{TRACE_DELIVERED, TRACE_INBOUND};
    let domain = unique_domain();
    let rcpt = format!("ana@{domain}");
    // Far in the past, so only these traces are older than the cutoff even
    // on a database that other checks have written to.
    let traces: Vec<_> = [-5000, -4000, -3000, 9_000_000_000]
        .into_iter()
        .map(|at| {
            new_trace(
                TRACE_INBOUND,
                at,
                TRACE_DELIVERED,
                "eva@remote.test",
                &[&rcpt],
            )
        })
        .collect();
    store
        .write_traces(
            traces
                .iter()
                .map(|t| crate::TraceWrite::New(Box::new(t.clone())))
                .collect(),
        )
        .await
        .unwrap();
    let left = || {
        let store = store.clone();
        let domain = domain.clone();
        async move {
            let page = store
                .search_traces(crate::TraceQuery {
                    domains: Some(vec![domain]),
                    limit: 10,
                    ..Default::default()
                })
                .await
                .unwrap();
            page.items.iter().map(|t| t.at).collect::<Vec<_>>()
        }
    };

    assert_eq!(store.purge_traces(-2000, 2).await.unwrap(), 2);
    assert_eq!(left().await, [9_000_000_000, -3000]);
    assert_eq!(store.trace(&traces[0].id).await.unwrap(), None);
    assert_eq!(store.purge_traces(-2000, 2).await.unwrap(), 1);
    assert_eq!(store.purge_traces(-2000, 2).await.unwrap(), 0);
    assert_eq!(left().await, [9_000_000_000]);
    // An event that arrives for a purged trace does not come back as an
    // orphan row.
    store
        .write_traces(vec![crate::TraceWrite::Update(crate::TraceUpdate {
            trace_id: traces[0].id.clone(),
            at: 1,
            rcpt: None,
            events: vec![trace_event(1, "attempt", &rcpt)],
        })])
        .await
        .unwrap();
    assert_eq!(store.trace(&traces[0].id).await.unwrap(), None);
    let kept = store.trace(&traces[3].id).await.unwrap().unwrap();
    assert_eq!(kept.events.len(), 1);
    assert_eq!(kept.summary.recipients.len(), 1);
}

async fn job_lease_has_one_holder(store: Arc<dyn Store>) {
    let job = format!("job-{}", uuid::Uuid::now_v7().simple());
    assert!(store.claim_job(&job, "node-a", 100, 200).await.unwrap());
    assert!(!store.claim_job(&job, "node-b", 150, 250).await.unwrap());
    // The holder renews; the other node gets it once the lease ran out.
    assert!(store.claim_job(&job, "node-a", 150, 300).await.unwrap());
    assert!(!store.claim_job(&job, "node-b", 250, 350).await.unwrap());
    assert!(store.claim_job(&job, "node-b", 300, 400).await.unwrap());
    assert!(!store.claim_job(&job, "node-a", 300, 400).await.unwrap());

    // Of many nodes asking at once, exactly one gets a free lease.
    let job = format!("job-{}", uuid::Uuid::now_v7().simple());
    let mut asking = Vec::new();
    for node in 0..8 {
        let (store, job) = (store.clone(), job.clone());
        asking.push(tokio::spawn(async move {
            store
                .claim_job(&job, &format!("node-{node}"), 100, 200)
                .await
                .unwrap()
        }));
    }
    let mut winners = 0;
    for task in asking {
        winners += usize::from(task.await.unwrap());
    }
    assert_eq!(winners, 1);
}

#[cfg(test)]
mod seed_tests {
    use super::seed_from;

    #[test]
    fn a_printed_seed_replays() {
        let fresh = seed_from(None);
        assert_ne!(fresh, 0);
        assert_eq!(seed_from(Some(fresh.to_string())), fresh);
        assert_eq!(seed_from(Some("12345".into())), 12345);
        // An even seed becomes odd, and that one replays.
        let odd = seed_from(Some("10".into()));
        assert_eq!(odd, 11);
        assert_eq!(seed_from(Some(odd.to_string())), odd);
    }
}
