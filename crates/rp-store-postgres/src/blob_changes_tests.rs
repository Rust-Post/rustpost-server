//! The rules of `blob_changes`, one operation at a time and without luck:
//! another transaction holds one row, the operation runs into it, and while
//! it waits it must not hold a row that comes later in the order. An
//! operation that does could be waited for in turn, which is a deadlock.
//! `quota_tests` covers the same with random operations.

use crate::blob_changes::BlobChanges;
use crate::{PostgresStore, ops, testing};
use rp_core::{AccountId, BlobHash, EmailId, MailboxId, OrgId};
use rp_mime::attachments;
use rp_store::contacts::{ContactStore, Expect, NewAddressBook, NewCard, NewCardBlob};
use rp_store::note::{NewNote, NoteStore, NoteWritten};
use rp_store::sieve::{NewDelivery, ReplyClaim, SieveStore};
use rp_store::spam::QuarantineRecord;
use rp_store::{
    Account, DeliveryResult, DeliveryUpdate, FlagChange, FlagOp, KeywordSet, NewEmail, NewMailbox,
    NewQueuedMessage, NewUpload, QueueRow, QuotaCheck, Store, StoreError,
};
use sqlx::{AssertSqlSafe, Row};
use std::fmt::Debug;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

/// The SHA-256 of "b" and of "a": a queued message needs real ones.
const LOW: &str = "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d";
const HIGH: &str = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb";
const NOW: i64 = 1_700_000_000;

struct World {
    store: Arc<PostgresStore>,
    org: OrgId,
    ana: Account,
    inbox: MailboxId,
    bea: Account,
    bea_inbox: MailboxId,
}

/// Two accounts of one organization; bea holds an email of each blob, so
/// the rows exist and stay in use.
async fn world() -> World {
    let store = Arc::new(testing::store().await);
    let org = store.create_org("o").await.unwrap();
    store.add_domain(org, "example.org").await.unwrap();
    let ana = store
        .create_account(org, "ana@example.org", "ana")
        .await
        .unwrap();
    let bea = store
        .create_account(org, "bea@example.org", "bea")
        .await
        .unwrap();
    let inbox = store.mailbox_by_name(ana.id, "INBOX").await.unwrap();
    let bea_inbox = store.mailbox_by_name(bea.id, "INBOX").await.unwrap();
    let w = World {
        store,
        org,
        inbox: inbox.unwrap().id,
        bea_inbox: bea_inbox.unwrap().id,
        ana,
        bea,
    };
    for hash in [LOW, HIGH] {
        let email = w.email(w.bea.id, w.bea_inbox, hash);
        w.store.deliver(email).await.unwrap();
    }
    w
}

impl World {
    fn email(&self, account: AccountId, mailbox: MailboxId, hash: &str) -> NewEmail {
        NewEmail {
            org_id: self.org,
            account_id: account,
            mailbox_id: mailbox,
            extra_mailboxes: Vec::new(),
            keywords: KeywordSet::default(),
            blob_hash: BlobHash(hash.into()),
            size: 10,
            internal_date: NOW,
            sys_flags: 0,
            meta: "{}".into(),
            imip: false,
            crypto_inbox: false,
            autocrypt_from: None,
            quota: QuotaCheck::Enforce,
        }
    }

    async fn deliver(&self, mailbox: MailboxId, hash: &str) -> (EmailId, u32) {
        let email = self.email(self.ana.id, mailbox, hash);
        let delivered = self.store.deliver(email).await.unwrap();
        (delivered.email_id, delivered.uid)
    }

    async fn emails_of(&self, account: AccountId, hash: &str) -> Vec<EmailId> {
        sqlx::query_scalar("SELECT id FROM email WHERE account_id = $1 AND blob_hash = $2")
            .bind(account.to_string())
            .bind(hash)
            .fetch_all(&self.store.pool)
            .await
            .unwrap()
    }

    fn queued(&self, id: &str, hash: &str) -> NewQueuedMessage {
        let bytes: &[u8] = if hash == LOW { b"b" } else { b"a" };
        let checked = attachments::checked(bytes, &attachments::Policy::off()).unwrap();
        let row = QueueRow {
            id: id.into(),
            org_id: self.org,
            account_id: self.ana.id,
            blob_hash: BlobHash(hash.into()),
            size: 1,
            mail_from: "ana@example.org".into(),
            created_at: NOW,
            expires_at: NOW + 1000,
            recipients: vec![("x@remote.example".into(), "remote.example".into())],
        };
        NewQueuedMessage::new(row, &checked).unwrap()
    }

    fn held(&self, id: &str, hash: &str) -> QuarantineRecord {
        QuarantineRecord {
            id: id.into(),
            org: self.org,
            account: self.ana.id,
            rcpt: "ana@example.org".into(),
            rcpt_domain: "example.org".into(),
            sender: "spam@bad.example".into(),
            subject: None,
            score: 9.5,
            reason: "score".into(),
            trace_id: None,
            blob_hash: BlobHash(hash.into()),
            size: 10,
            created_at: NOW,
            expires_at: NOW + 1000,
            state: "held".into(),
        }
    }

    async fn upload(&self, account: AccountId, hash: &str, expires_at: i64) {
        let upload = NewUpload {
            org_id: self.org,
            account_id: account,
            blob_hash: BlobHash(hash.into()),
            media_type: "text/plain".into(),
            size: 10,
            created_at: NOW,
            expires_at,
        };
        self.store.create_upload(upload).await.unwrap();
    }

    fn delivery(&self, hash: &str) -> NewDelivery {
        NewDelivery {
            account_id: self.ana.id,
            now: NOW,
            emails: vec![self.email(self.ana.id, self.inbox, hash)],
            redirect: None,
            redirect_count: 0,
            redirect_fallback: None,
            max_redirects_per_day: 100,
            reply: None,
            max_replies_per_day: 100,
            notices: Vec::new(),
            script_error: None,
        }
    }

    async fn put_card(&self, name: &str, hashes: &[&str]) {
        let book = self.store.books(self.ana.id).await.unwrap()[0].id;
        put_card(&self.store, self.ana.id, book, name, hashes).await;
    }

    /// Every count is what refers to the blob, and a blob is marked for
    /// collection when, and only when, nothing does (rule 4).
    async fn check_counts(&self) {
        let rows: Vec<(String, i64, i64, Option<i64>)> = sqlx::query_as(
            "SELECT b.hash, b.refs, \
             (SELECT COUNT(*) FROM email x WHERE x.org_id = b.org_id AND x.blob_hash = b.hash) \
             + (SELECT COUNT(*) FROM contact_blob x WHERE x.org_id = b.org_id \
                AND x.blob_hash = b.hash) \
             + (SELECT COUNT(*) FROM queue_message x WHERE x.org_id = b.org_id \
                AND x.blob_hash = b.hash AND x.done_at IS NULL) \
             + (SELECT COUNT(*) FROM spam_quarantine x WHERE x.org_id = b.org_id \
                AND x.blob_hash = b.hash), b.gc_after FROM blob b",
        )
        .fetch_all(&self.store.pool)
        .await
        .unwrap();
        for (hash, refs, used, gc_after) in rows {
            assert_eq!(refs, used, "references of {hash}");
            assert_eq!(gc_after.is_some(), used == 0, "collection mark of {hash}");
        }
        let missing: Vec<String> = sqlx::query_scalar(
            "SELECT blob_hash FROM (SELECT org_id, blob_hash FROM email \
             UNION SELECT org_id, blob_hash FROM contact_blob \
             UNION SELECT org_id, blob_hash FROM queue_message WHERE done_at IS NULL \
             UNION SELECT org_id, blob_hash FROM spam_quarantine) x WHERE NOT EXISTS \
             (SELECT 1 FROM blob b WHERE b.org_id = x.org_id AND b.hash = x.blob_hash)",
        )
        .fetch_all(&self.store.pool)
        .await
        .unwrap();
        assert!(missing.is_empty(), "used, but without a row: {missing:?}");
    }

    /// Runs `op` while another transaction holds the rows `held` selects,
    /// and checks that `op` waits for them with the rows `free` selects
    /// still free. Then lets it finish.
    async fn blocked<T, F>(&self, held: &str, free: &str, op: F) -> T
    where
        T: Debug + Send + 'static,
        F: Future<Output = T> + Send + 'static,
    {
        let mut holder = self.store.pool.begin().await.unwrap();
        let locked = sqlx::query(AssertSqlSafe(format!("{held} FOR UPDATE")))
            .fetch_all(&mut *holder)
            .await
            .unwrap();
        assert!(!locked.is_empty(), "nothing to hold: {held}");
        let pid: i32 = sqlx::query("SELECT pg_backend_pid()")
            .fetch_one(&mut *holder)
            .await
            .unwrap()
            .get(0);
        let task = tokio::spawn(op);
        self.wait_until_blocked_by(pid).await;
        let probe = sqlx::query(AssertSqlSafe(format!("{free} FOR UPDATE NOWAIT")))
            .fetch_all(&self.store.pool)
            .await;
        holder.rollback().await.unwrap();
        let result = task.await.unwrap();
        match probe {
            Ok(rows) => assert!(!rows.is_empty(), "nothing to probe: {free}"),
            Err(error) => panic!("holds [{free}] while it waits for [{held}]: {error}"),
        }
        self.check_counts().await;
        result
    }

    async fn wait_until_blocked_by(&self, pid: i32) {
        for _ in 0..1000 {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                 WHERE $1 = ANY(pg_blocking_pids(pid)))",
            )
            .bind(pid)
            .fetch_one(&self.store.pool)
            .await
            .unwrap();
            if blocked {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the operation never waited for the held row");
    }

    /// [`World::blocked`] for the two blob rows.
    async fn in_order<T, F>(&self, op: F) -> T
    where
        T: Debug + Send + 'static,
        F: Future<Output = T> + Send + 'static,
    {
        self.blocked(&blob(LOW), &blob(HIGH), op).await
    }
}

fn blob(hash: &str) -> String {
    format!("SELECT 1 FROM blob WHERE hash = '{hash}'")
}

async fn put_card(store: &PostgresStore, owner: AccountId, book: i64, name: &str, hashes: &[&str]) {
    let card = NewCard {
        book_id: book,
        resource_name: name.into(),
        uid: name.into(),
        version: "3.0".into(),
        vcard: "BEGIN:VCARD\r\nEND:VCARD\r\n".into(),
        size: 24,
        kind: "individual".into(),
        display_name: name.into(),
        sort_given: name.into(),
        sort_surname: name.into(),
        organization: None,
        emails: vec![],
        tokens: vec![],
        members: vec![],
        has_photo: false,
        has_key: false,
        blobs: hashes
            .iter()
            .map(|hash| NewCardBlob {
                hash: BlobHash((*hash).into()),
                size: 10,
            })
            .collect(),
        now: NOW,
    };
    store.put_card(owner, card, Expect::Any).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn destroying_emails_takes_blobs_in_order() {
    let w = world().await;
    let high = w.deliver(w.inbox, HIGH).await.0;
    let low = w.deliver(w.inbox, LOW).await.0;
    let (store, id) = (w.store.clone(), w.ana.id);
    let gone = w
        .in_order(async move { store.destroy_emails(id, vec![high, low]).await })
        .await;
    assert_eq!(gone.unwrap(), [high, low]);
}

#[tokio::test(flavor = "multi_thread")]
async fn expunging_takes_blobs_in_order() {
    let w = world().await;
    let high = w.deliver(w.inbox, HIGH).await.1;
    let low = w.deliver(w.inbox, LOW).await.1;
    let (store, id, inbox) = (w.store.clone(), w.ana.id, w.inbox);
    let change = FlagChange {
        op: FlagOp::Add,
        sys_flags: 0,
        deleted: true,
    };
    store
        .store_flags(id, inbox, vec![high, low], change)
        .await
        .unwrap();
    let gone = w
        .in_order(async move { store.expunge(id, inbox, None).await })
        .await;
    assert_eq!(gone.unwrap(), [high, low]);
}

#[tokio::test(flavor = "multi_thread")]
async fn copying_takes_blobs_in_order() {
    let w = world().await;
    let high = w.deliver(w.inbox, HIGH).await.1;
    let low = w.deliver(w.inbox, LOW).await.1;
    let (store, id, inbox) = (w.store.clone(), w.ana.id, w.inbox);
    // Into the mailbox they are in: each copy is an email of its own.
    let pairs = w
        .in_order(async move { store.copy_messages(id, inbox, vec![high, low], inbox).await })
        .await;
    assert_eq!(pairs.unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn destroying_a_mailbox_takes_blobs_in_order() {
    let w = world().await;
    let (store, id) = (w.store.clone(), w.ana.id);
    let mailbox = NewMailbox {
        parent_id: None,
        name: "Old".into(),
        subscribed: true,
    };
    let mailbox = store.create_mailbox(id, mailbox).await.unwrap().id;
    w.deliver(mailbox, HIGH).await;
    w.deliver(mailbox, LOW).await;
    w.in_order(async move { store.destroy_mailbox(id, mailbox, true).await })
        .await
        .unwrap();
}

/// A delivery with rules writes mail, a redirect, a reply and notices, each
/// with bytes of its own. Whichever part comes later in the order, nothing
/// is taken before its turn.
#[tokio::test(flavor = "multi_thread")]
async fn a_delivery_with_rules_takes_blobs_in_order() {
    let w = world().await;
    for (n, mail, other) in [(1, HIGH, LOW), (2, LOW, HIGH)] {
        let claim = ReplyClaim {
            tracking_key: format!("k{n}"),
            recipient: "x@remote.example".into(),
            expires_at: NOW + 1000,
        };
        let queued = |id: &str| w.queued(&format!("{id}{n}"), other);
        let mut two = w.delivery(mail);
        two.emails.push(w.email(w.ana.id, w.inbox, other));
        let mut redirect = w.delivery(mail);
        redirect.redirect = Some(queued("redirect"));
        redirect.redirect_count = 1;
        let mut fallback = w.delivery(mail);
        fallback.redirect = Some(queued("over"));
        fallback.redirect_count = 1000;
        fallback.redirect_fallback = Some(w.email(w.ana.id, w.inbox, other));
        let mut reply = w.delivery(mail);
        reply.reply = Some((queued("reply"), claim));
        let mut notice = w.delivery(mail);
        notice.notices = vec![queued("notice")];
        for delivery in [two, redirect, fallback, reply, notice] {
            let store = w.store.clone();
            w.in_order(async move { store.deliver_planned(delivery).await })
                .await
                .unwrap();
        }
    }
}

/// The same bytes twice in one transaction, then none left, then in use
/// again (rule 4).
#[tokio::test(flavor = "multi_thread")]
async fn counts_add_up_and_mark_what_nothing_uses() {
    let w = world().await;
    let mut twice = w.delivery("cc");
    twice.emails.push(w.email(w.ana.id, w.inbox, "cc"));
    let blob = || async {
        sqlx::query_as::<_, (i64, bool)>(
            "SELECT refs, gc_after IS NOT NULL FROM blob WHERE hash = 'cc'",
        )
        .fetch_one(&w.store.pool)
        .await
        .unwrap()
    };
    w.store.deliver_planned(twice).await.unwrap();
    assert_eq!(blob().await, (2, false));
    let both = w.emails_of(w.ana.id, "cc").await;
    w.store.destroy_emails(w.ana.id, both).await.unwrap();
    assert_eq!(blob().await, (0, true));
    w.deliver(w.inbox, "cc").await;
    assert_eq!(blob().await, (1, false));
}

#[tokio::test(flavor = "multi_thread")]
async fn notes_take_blobs_in_order() {
    let w = world().await;
    let id = w.ana.id;
    sqlx::query(
        "INSERT INTO oauth_client (id, kind, name, redirect_uris, auth_method, created_at) \
         VALUES ('c', 'registered', 'App', '[]', 'none', 1)",
    )
    .execute(&w.store.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO oauth_grant (id, account_id, client_id, scope, resource, created_at, \
         expires_at) VALUES ('g', $1, 'c', 'mail', 'r', 1, 9999999999)",
    )
    .bind(id.to_string())
    .execute(&w.store.pool)
    .await
    .unwrap();
    let note = |hash: &str| NewNote {
        org_id: w.org,
        account_id: id,
        grant_id: "g".into(),
        client_id: "c".into(),
        client_name: "App".into(),
        kind: "note".into(),
        key: Some("k".into()),
        about: vec![],
        sources: vec![],
        folder_name: "AI".into(),
        blob_hash: BlobHash(hash.into()),
        size: 10,
        internal_date: NOW,
        meta: "{}".into(),
        created_at: NOW,
    };
    w.store.write_note(note(HIGH)).await.unwrap();
    let (store, next) = (w.store.clone(), note(LOW));
    let written = w
        .in_order(async move { store.write_note(next).await })
        .await
        .unwrap();
    assert!(matches!(
        written,
        NoteWritten::Written {
            replaced: Some(_),
            ..
        }
    ));
    // The same bytes again: one reference goes and one comes, in one row.
    w.store.write_note(note(LOW)).await.unwrap();
    w.check_counts().await;
    // All the notes of the app, the one that comes later in the order first.
    w.store.remove_client_notes(id, "c").await.unwrap();
    w.check_counts().await;
    w.store.write_note(note(HIGH)).await.unwrap();
    let mut second = note(LOW);
    second.key = None;
    w.store.write_note(second).await.unwrap();
    let store = w.store.clone();
    let gone = w
        .in_order(async move { store.remove_client_notes(id, "c").await })
        .await;
    assert_eq!(gone.unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn writing_contacts_takes_blobs_in_order() {
    let w = world().await;
    let id = w.ana.id;
    let book = w.store.books(id).await.unwrap()[0].id;
    // A new card with two blobs, then one blob replaced by another.
    let store = w.store.clone();
    w.in_order(async move { put_card(&store, id, book, "two", &[HIGH, LOW]).await })
        .await;
    w.put_card("one", &[HIGH]).await;
    let store = w.store.clone();
    w.in_order(async move { put_card(&store, id, book, "one", &[LOW]).await })
        .await;
    let store = w.store.clone();
    w.in_order(async move { store.delete_card(id, book, "two", Expect::Any, NOW).await })
        .await
        .unwrap();
    // A whole book.
    let second = NewAddressBook {
        slug: "second".into(),
        name: "Second".into(),
        description: None,
        sort_order: 0,
        now: NOW,
    };
    let second = w.store.create_book(id, second).await.unwrap().id;
    put_card(&w.store, id, second, "x", &[HIGH]).await;
    put_card(&w.store, id, second, "y", &[LOW]).await;
    let store = w.store.clone();
    w.in_order(async move { store.destroy_book(id, second, true).await })
        .await
        .unwrap();
}

/// Everything of an account that refers to a blob, whichever table it is in.
#[tokio::test(flavor = "multi_thread")]
async fn deleting_an_account_takes_blobs_in_order() {
    for low_in in ["email", "queue", "quarantine", "contact", "upload"] {
        let w = world().await;
        let id = w.ana.id;
        for (table, hash) in ["email", "queue", "quarantine", "contact", "upload"]
            .map(|table| (table, if table == low_in { LOW } else { HIGH }))
        {
            match table {
                "email" => drop(w.deliver(w.inbox, hash).await),
                "queue" => w.store.enqueue(w.queued("m", hash)).await.unwrap(),
                "quarantine" => w
                    .store
                    .spam()
                    .add_quarantine(w.held("q", hash))
                    .await
                    .unwrap(),
                "contact" => w.put_card("c", &[hash]).await,
                _ => {
                    w.upload(id, hash, NOW + 1000).await;
                    if low_in == "upload" {
                        // An upload marks a blob only when nothing uses it.
                        let gone = w.emails_of(w.bea.id, LOW).await;
                        w.store.destroy_emails(w.bea.id, gone).await.unwrap();
                        sqlx::query("UPDATE blob SET gc_after = NULL WHERE hash = $1")
                            .bind(LOW)
                            .execute(&w.store.pool)
                            .await
                            .unwrap();
                    }
                }
            }
        }
        let store = w.store.clone();
        w.in_order(async move { store.delete_account(id).await })
            .await
            .unwrap();
    }
}

/// Rule 3: the rows other transactions hold while they wait for a blob
/// (a finished delivery, a message taken from quarantine, an upload) come
/// before any blob.
#[tokio::test(flavor = "multi_thread")]
async fn deleting_an_account_takes_blobs_last() {
    for held in [
        "SELECT 1 FROM queue_message",
        "SELECT 1 FROM spam_quarantine",
        "SELECT 1 FROM upload",
        "SELECT 1 FROM address_book_share",
    ] {
        let w = world().await;
        let id = w.ana.id;
        w.deliver(w.inbox, LOW).await;
        w.store.enqueue(w.queued("m", LOW)).await.unwrap();
        w.store
            .spam()
            .add_quarantine(w.held("q", LOW))
            .await
            .unwrap();
        w.upload(id, LOW, NOW + 1000).await;
        let book = w.store.books(w.bea.id).await.unwrap()[0].id;
        w.store
            .share_book(w.bea.id, book, id, rp_store::contacts::ACCESS_READ, NOW)
            .await
            .unwrap();
        let store = w.store.clone();
        w.blocked(
            held,
            &blob(LOW),
            async move { store.delete_account(id).await },
        )
        .await
        .unwrap();
    }
}

/// A message that finishes, or leaves the quarantine, while its account is
/// deleted releases its blob once.
#[tokio::test(flavor = "multi_thread")]
async fn deleting_an_account_releases_nothing_twice() {
    for (table, gone) in [
        ("queue_message", "UPDATE queue_message SET done_at = 1"),
        ("spam_quarantine", "DELETE FROM spam_quarantine"),
    ] {
        let w = world().await;
        if table == "queue_message" {
            w.store.enqueue(w.queued("m", LOW)).await.unwrap();
        } else {
            let held = w.held("q", LOW);
            w.store.spam().add_quarantine(held).await.unwrap();
        }
        let mut other = w.store.pool.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *other)
            .await
            .unwrap();
        sqlx::query(gone).execute(&mut *other).await.unwrap();
        sqlx::query("UPDATE blob SET refs = refs - 1 WHERE hash = $1")
            .bind(LOW)
            .execute(&mut *other)
            .await
            .unwrap();
        let (store, id) = (w.store.clone(), w.ana.id);
        let task = tokio::spawn(async move { store.delete_account(id).await });
        w.wait_until_blocked_by(pid).await;
        other.commit().await.unwrap();
        task.await.unwrap().unwrap();
        w.check_counts().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_uploads_take_blobs_in_order() {
    let w = world().await;
    // By expiry the high one comes first.
    w.upload(w.ana.id, HIGH, NOW + 1).await;
    w.upload(w.bea.id, LOW, NOW + 2).await;
    let store = w.store.clone();
    let gone = w
        .in_order(async move { store.delete_expired_uploads(NOW + 5).await })
        .await;
    assert_eq!(gone.unwrap(), 2);
}

/// Two nodes expire uploads, or one does while an account is deleted: the
/// upload rows have an order too.
#[tokio::test(flavor = "multi_thread")]
async fn upload_rows_are_taken_in_order() {
    let row = |hash: &str| format!("SELECT 1 FROM upload WHERE blob_hash = '{hash}'");
    for delete_account in [false, true] {
        let w = world().await;
        let id = w.ana.id;
        w.upload(id, HIGH, NOW + 1).await;
        w.upload(id, LOW, NOW + 2).await;
        let store = w.store.clone();
        w.blocked(&row(LOW), &row(HIGH), async move {
            if delete_account {
                store.delete_account(id).await.unwrap();
            } else {
                store.delete_expired_uploads(NOW + 5).await.unwrap();
            }
        })
        .await;
    }
}

/// The same bytes uploaded again while the old upload expires: it stays.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_renewed_meanwhile_stays() {
    let w = world().await;
    w.upload(w.ana.id, "cc", NOW + 1).await;
    let mut other = w.store.pool.begin().await.unwrap();
    let pid = backend(&mut other).await;
    sqlx::query("UPDATE upload SET expires_at = $1")
        .bind(NOW + 1000)
        .execute(&mut *other)
        .await
        .unwrap();
    let store = w.store.clone();
    let task = tokio::spawn(async move { store.delete_expired_uploads(NOW + 5).await });
    w.wait_until_blocked_by(pid).await;
    other.commit().await.unwrap();
    assert_eq!(task.await.unwrap().unwrap(), 0);
    let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM upload")
        .fetch_one(&w.store.pool)
        .await
        .unwrap();
    assert_eq!(kept, 1);
}

/// An upload nothing used has no blob row until it expires; one whose bytes
/// an email uses is not marked.
#[tokio::test(flavor = "multi_thread")]
async fn an_expired_upload_marks_only_unused_bytes() {
    let w = world().await;
    w.upload(w.ana.id, "cc", NOW + 1).await;
    w.upload(w.ana.id, LOW, NOW + 1).await;
    // Still named by another upload.
    w.upload(w.ana.id, "dd", NOW + 1).await;
    w.upload(w.bea.id, "dd", NOW + 1000).await;
    assert_eq!(w.store.delete_expired_uploads(NOW + 5).await.unwrap(), 3);
    w.check_counts().await;
    let marked: Vec<String> =
        sqlx::query_scalar("SELECT hash FROM blob WHERE gc_after IS NOT NULL")
            .fetch_all(&w.store.pool)
            .await
            .unwrap();
    assert_eq!(marked, ["cc"]);
}

/// Queues a message of ana's and delivers it.
async fn finish_one(w: &World) {
    w.store.enqueue(w.queued("m", LOW)).await.unwrap();
    let claimed = w.store.claim_deliveries("me", NOW, NOW + 60, 10).await;
    assert_eq!(claimed.unwrap().len(), 1);
    let update = DeliveryUpdate {
        message_id: "m".into(),
        rcpt: "x@remote.example".into(),
        now: NOW,
        result: DeliveryResult::Delivered,
        reply: "250 ok".into(),
        delay_notified: false,
    };
    assert!(w.store.finish_delivery("me", update).await.unwrap());
}

/// The process of this connection in the server.
async fn backend(conn: &mut sqlx::PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(conn)
        .await
        .unwrap()
}

/// A finished message released its blob: the deletion of its account does
/// not again.
#[tokio::test(flavor = "multi_thread")]
async fn a_finished_message_releases_once() {
    let w = world().await;
    finish_one(&w).await;
    w.check_counts().await;
    w.store.delete_account(w.ana.id).await.unwrap();
    w.check_counts().await;
}

/// Whoever adds a reference for an account takes its row first, without a
/// blob in hand, and finds out when it is gone (rule 5).
#[tokio::test(flavor = "multi_thread")]
async fn a_reference_for_an_account_waits_for_its_row() {
    let w = world().await;
    let ana_row = "SELECT 1 FROM account WHERE login = 'ana@example.org'";
    let (store, message) = (w.store.clone(), w.queued("m", LOW));
    w.blocked(
        ana_row,
        &blob(LOW),
        async move { store.enqueue(message).await },
    )
    .await
    .unwrap();
    let (store, held) = (w.store.clone(), w.held("q", LOW));
    w.blocked(ana_row, &blob(LOW), async move {
        store.spam().add_quarantine(held).await
    })
    .await
    .unwrap();
    w.store.delete_account(w.ana.id).await.unwrap();
    let gone = w.store.enqueue(w.queued("late", LOW)).await;
    assert!(matches!(gone, Err(StoreError::NotFound("account"))));
    let gone = w.store.spam().add_quarantine(w.held("late", LOW)).await;
    assert!(matches!(gone, Err(StoreError::NotFound("account"))));
    w.check_counts().await;
}

/// A message being queued while its account is deleted goes with it.
#[tokio::test(flavor = "multi_thread")]
async fn deleting_an_account_takes_a_message_being_queued() {
    for with_email in [true, false] {
        let w = world().await;
        if with_email {
            w.deliver(w.inbox, LOW).await;
        } else {
            w.store.enqueue(w.queued("before", LOW)).await.unwrap();
        }
        let mut other = w.store.pool.begin().await.unwrap();
        let pid = backend(&mut other).await;
        ops::enqueue(&mut other, w.queued("m", LOW)).await.unwrap();
        let (store, id) = (w.store.clone(), w.ana.id);
        let task = tokio::spawn(async move { store.delete_account(id).await });
        w.wait_until_blocked_by(pid).await;
        other.commit().await.unwrap();
        task.await.unwrap().unwrap();
        w.check_counts().await;
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM queue_message")
            .fetch_one(&w.store.pool)
            .await
            .unwrap();
        assert_eq!(left, 0);
    }
}

/// The hourly purge of finished messages takes the queue's tables in the
/// same order as the deletion of their account.
#[tokio::test(flavor = "multi_thread")]
async fn deleting_an_account_does_not_deadlock_with_the_purge() {
    let w = world().await;
    finish_one(&w).await;
    // Holds the purge between two tables.
    let mut gate = w.store.pool.begin().await.unwrap();
    let pid = backend(&mut gate).await;
    sqlx::query("SELECT 1 FROM queue_rcpt FOR UPDATE")
        .fetch_all(&mut *gate)
        .await
        .unwrap();
    let store = w.store.clone();
    let purge = tokio::spawn(async move { store.purge_queue(NOW + 100).await });
    w.wait_until_blocked_by(pid).await;
    let (store, id) = (w.store.clone(), w.ana.id);
    let delete = tokio::spawn(async move { store.delete_account(id).await });
    // On the gate's connection: the pool has no other left.
    let mut waits = false;
    for _ in 0..1000 {
        // Within a transaction the list of processes is read only once.
        sqlx::query("SELECT pg_stat_clear_snapshot()")
            .execute(&mut *gate)
            .await
            .unwrap();
        waits = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity d, pg_stat_activity p \
             WHERE p.pid = ANY(pg_blocking_pids(d.pid)) AND $1 = ANY(pg_blocking_pids(p.pid)) \
             AND p.pid <> $1)",
        )
        .bind(pid)
        .fetch_one(&mut *gate)
        .await
        .unwrap();
        if waits {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(waits, "the deletion never waited for the purge");
    gate.rollback().await.unwrap();
    assert_eq!(purge.await.unwrap().unwrap(), 1);
    delete.await.unwrap().unwrap();
}

/// Both take the messages in one order, and nothing of a message without it.
#[tokio::test(flavor = "multi_thread")]
async fn finished_messages_are_taken_in_order() {
    let first = "SELECT 1 FROM queue_message WHERE id = 'm1'";
    for free in [
        "SELECT 1 FROM queue_message WHERE id = 'm2'",
        "SELECT 1 FROM queue_rcpt",
        "SELECT 1 FROM delivery_event",
    ] {
        for delete_account in [false, true] {
            let w = world().await;
            for id in ["m2", "m1"] {
                w.store.enqueue(w.queued(id, LOW)).await.unwrap();
            }
            sqlx::query("UPDATE queue_message SET done_at = 1")
                .execute(&w.store.pool)
                .await
                .unwrap();
            sqlx::query("UPDATE blob SET refs = 1 WHERE hash = $1")
                .bind(LOW)
                .execute(&w.store.pool)
                .await
                .unwrap();
            let (store, id) = (w.store.clone(), w.ana.id);
            w.blocked(first, free, async move {
                if delete_account {
                    store.delete_account(id).await.unwrap();
                } else {
                    assert_eq!(store.purge_queue(NOW).await.unwrap(), 2);
                }
            })
            .await;
        }
    }
}

/// A message that finishes while the purge runs is left to the next one.
#[tokio::test(flavor = "multi_thread")]
async fn the_purge_takes_only_what_it_locked() {
    let w = world().await;
    finish_one(&w).await;
    w.store.enqueue(w.queued("late", LOW)).await.unwrap();
    let mut gate = w.store.pool.begin().await.unwrap();
    let pid = backend(&mut gate).await;
    sqlx::query("SELECT 1 FROM queue_rcpt WHERE message_id = 'm' FOR UPDATE")
        .fetch_all(&mut *gate)
        .await
        .unwrap();
    let store = w.store.clone();
    let purge = tokio::spawn(async move { store.purge_queue(NOW + 100).await });
    w.wait_until_blocked_by(pid).await;
    sqlx::query("UPDATE queue_message SET done_at = $1 WHERE id = 'late'")
        .bind(NOW)
        .execute(&w.store.pool)
        .await
        .unwrap();
    gate.rollback().await.unwrap();
    assert_eq!(purge.await.unwrap().unwrap(), 1);
    assert_eq!(w.store.purge_queue(NOW + 100).await.unwrap(), 1);
}

/// The directory row comes after the blobs (docs/contacts.md 2.8).
#[tokio::test(flavor = "multi_thread")]
async fn deleting_an_account_takes_the_directory_last() {
    let w = world().await;
    w.deliver(w.inbox, LOW).await;
    let (store, id) = (w.store.clone(), w.ana.id);
    w.blocked(&blob(LOW), "SELECT 1 FROM directory", async move {
        store.delete_account(id).await
    })
    .await
    .unwrap();
}

/// An email built from an upload while it expires: the upload stays.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_used_meanwhile_stays() {
    let w = world().await;
    w.upload(w.ana.id, "cc", NOW + 1).await;
    let mut other = w.store.pool.begin().await.unwrap();
    let pid = backend(&mut other).await;
    sqlx::query("SELECT 1 FROM upload FOR UPDATE")
        .fetch_all(&mut *other)
        .await
        .unwrap();
    let store = w.store.clone();
    let task = tokio::spawn(async move { store.delete_expired_uploads(NOW + 5).await });
    w.wait_until_blocked_by(pid).await;
    // After the expiry began to look.
    let email = w.deliver(w.inbox, HIGH).await.0;
    sqlx::query("UPDATE upload SET email_id = $1")
        .bind(email)
        .execute(&mut *other)
        .await
        .unwrap();
    other.commit().await.unwrap();
    assert_eq!(task.await.unwrap().unwrap(), 0);
}

/// What `apply` writes, value by value.
#[tokio::test(flavor = "multi_thread")]
async fn apply_writes_counts_sizes_and_marks() {
    let w = world().await;
    let org = w.org.to_string();
    let run = |change: fn(&mut BlobChanges, String), now: i64| {
        let (store, org) = (w.store.clone(), org.clone());
        async move {
            let mut blobs = BlobChanges::default();
            change(&mut blobs, org);
            let mut conn = store.pool.acquire().await.unwrap();
            blobs.apply(&mut conn, now).await.unwrap();
            sqlx::query_as::<_, (i64, i64, Option<i64>)>(
                "SELECT refs, size, gc_after FROM blob WHERE hash = 'cc'",
            )
            .fetch_optional(&mut *conn)
            .await
            .unwrap()
        }
    };
    // Nothing to give back, and an upload without a size: no row is made.
    assert_eq!(run(|b, org| b.release(org, "cc".into(), 1), 1).await, None);
    assert_eq!(
        run(|b, org| b.upload_gone(org, "cc".into(), None), 2).await,
        None
    );
    // Bytes that go and come where the row is missing: the one that comes counts.
    let swap = |b: &mut BlobChanges, org: String| {
        b.release(org.clone(), "cc".into(), 1);
        b.take(org, "cc".into(), 7);
    };
    assert_eq!(run(swap, 3).await, Some((1, 7, None)));
    assert_eq!(run(swap, 4).await, Some((1, 7, None)));
    // The last reference goes: marked with the time given.
    assert_eq!(
        run(|b, org| b.release(org, "cc".into(), 1), 5).await,
        Some((0, 7, Some(5)))
    );
    // An upload that goes later does not restart the grace period.
    assert_eq!(
        run(|b, org| b.upload_gone(org, "cc".into(), Some(7)), 6).await,
        Some((0, 7, Some(5)))
    );
    assert_eq!(
        run(|b, org| b.upload_gone(org, "cc".into(), None), 7).await,
        Some((0, 7, Some(5)))
    );
    // In use again: no mark.
    assert_eq!(
        run(|b, org| b.take(org, "cc".into(), 7), 8).await,
        Some((1, 7, None))
    );
    // Unused and unmarked, as `create_upload` leaves it.
    sqlx::query("UPDATE blob SET refs = 0 WHERE hash = 'cc'")
        .execute(&w.store.pool)
        .await
        .unwrap();
    assert_eq!(
        run(|b, org| b.upload_gone(org, "cc".into(), None), 9).await,
        Some((0, 7, Some(9)))
    );
}
