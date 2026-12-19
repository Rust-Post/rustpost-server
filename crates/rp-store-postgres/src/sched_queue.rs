//! The scheduling queues on PostgreSQL (docs/calendar.md section 6), work
//! package B: `calendar_sched_outbox` (written by `put_object` with the
//! change that caused the messages) and `calendar_imip_inbox` (written by
//! `deliver`). [`CalendarStore`]'s scheduling block calls these.

use crate::{PostgresStore, map_err};
use rp_core::{AccountId, EmailId};
use rp_store::calendar::{
    ImipRow, ImipState, ImipStatus, OutboxMessage, SchedFinish, SchedOutboxRow,
};
use rp_store::{Result, StoreError};
use sqlx::Row;

type Conn = sqlx::PgConnection;

fn account_id(text: &str) -> Result<AccountId> {
    text.parse()
        .map_err(|_| StoreError::Backend("malformed id in database".into()))
}

/// Writes outbox rows that no object change carries.
async fn enqueue_sched_messages(
    conn: &mut Conn,
    account: AccountId,
    messages: Vec<OutboxMessage>,
    now: i64,
) -> Result<()> {
    for message in messages {
        sqlx::query(
            "INSERT INTO calendar_sched_outbox (account_id, uid, method, sender, recipient, \
             itip, send_email, created_at, next_attempt_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)",
        )
        .bind(account.to_string())
        .bind(&message.uid)
        .bind(&message.method)
        .bind(&message.sender)
        .bind(&message.recipient)
        .bind(&message.itip)
        .bind(message.send_email)
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    }
    Ok(())
}

/// Leases due outbox rows. As with the mail queue, `FOR UPDATE SKIP LOCKED`
/// lets concurrent claims pass over each other's rows, and the outer
/// conditions repeat the inner ones for a row re-checked after a lock wait.
/// A row waits while an older pending row exists for the same sender
/// account, UID and recipient, so one conversation's messages leave in
/// order. The claim moves `next_attempt_at` to the lease end, so a lease
/// that runs out makes the row due again by itself.
const CLAIM_SCHED_OUTBOX: &str = "UPDATE calendar_sched_outbox \
     SET lease_owner = $1, lease_expires_at = $2, next_attempt_at = $2 \
     WHERE state = 'pending' AND next_attempt_at <= $3 \
     AND (lease_expires_at IS NULL OR lease_expires_at <= $3) \
     AND id IN (SELECT o.id FROM calendar_sched_outbox o \
     WHERE o.state = 'pending' AND o.next_attempt_at <= $3 \
     AND (o.lease_expires_at IS NULL OR o.lease_expires_at <= $3) \
     AND NOT EXISTS (SELECT 1 FROM calendar_sched_outbox p \
     WHERE p.state = 'pending' AND p.account_id = o.account_id AND p.uid = o.uid \
     AND p.recipient = o.recipient AND p.id < o.id) \
     ORDER BY o.id LIMIT $4 FOR UPDATE SKIP LOCKED) \
     RETURNING id, account_id, uid, method, sender, recipient, itip, send_email, \
     created_at, attempts, delivered_locally";

async fn claim_sched_outbox(
    conn: &mut Conn,
    lease_owner: String,
    now: i64,
    lease_until: i64,
    limit: i64,
) -> Result<Vec<SchedOutboxRow>> {
    let rows = sqlx::query(CLAIM_SCHED_OUTBOX)
        .bind(lease_owner)
        .bind(lease_until)
        .bind(now)
        .bind(limit)
        .fetch_all(&mut *conn)
        .await
        .map_err(map_err)?;
    let mut claimed = rows
        .iter()
        .map(|row| {
            Ok(SchedOutboxRow {
                id: row.try_get("id").map_err(map_err)?,
                account_id: account_id(&row.try_get::<String, _>("account_id").map_err(map_err)?)?,
                message: OutboxMessage {
                    uid: row.try_get("uid").map_err(map_err)?,
                    method: row.try_get("method").map_err(map_err)?,
                    sender: row.try_get("sender").map_err(map_err)?,
                    recipient: row.try_get("recipient").map_err(map_err)?,
                    itip: row.try_get("itip").map_err(map_err)?,
                    send_email: row.try_get("send_email").map_err(map_err)?,
                },
                created_at: row.try_get("created_at").map_err(map_err)?,
                attempts: row.try_get("attempts").map_err(map_err)?,
                delivered_locally: row.try_get("delivered_locally").map_err(map_err)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    // RETURNING has no order; work goes oldest first.
    claimed.sort_by_key(|row| row.id);
    Ok(claimed)
}

async fn mark_sched_delivered_locally(
    conn: &mut Conn,
    lease_owner: String,
    id: i64,
) -> Result<bool> {
    let changed = sqlx::query(
        "UPDATE calendar_sched_outbox SET delivered_locally = TRUE \
         WHERE id = $1 AND lease_owner = $2 AND state = 'pending'",
    )
    .bind(id)
    .bind(lease_owner)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?
    .rows_affected();
    Ok(changed > 0)
}

async fn finish_sched_outbox(
    conn: &mut Conn,
    lease_owner: String,
    id: i64,
    finish: SchedFinish,
) -> Result<bool> {
    let (state, next, error) = match finish {
        SchedFinish::Done => ("done", None, None),
        SchedFinish::Failed { error } => ("failed", None, Some(error)),
        SchedFinish::Retry {
            next_attempt_at,
            error,
        } => ("pending", Some(next_attempt_at), Some(error)),
    };
    let changed = sqlx::query(
        "UPDATE calendar_sched_outbox SET state = $1, attempts = attempts + 1, \
         next_attempt_at = COALESCE($2, next_attempt_at), \
         last_error = COALESCE($3, last_error), \
         lease_owner = NULL, lease_expires_at = NULL \
         WHERE id = $4 AND lease_owner = $5 AND state = 'pending'",
    )
    .bind(state)
    .bind(next)
    .bind(error)
    .bind(id)
    .bind(lease_owner)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?
    .rows_affected();
    Ok(changed > 0)
}

/// Leases pending iMIP rows, oldest first. `lease_expires_at` is the end of
/// a lease while `lease_owner` is set, and "not before" for a row given back
/// with [`retry_imip_inbox`]; either way the row is due once it has passed.
const CLAIM_IMIP_INBOX: &str = "UPDATE calendar_imip_inbox \
     SET lease_owner = $1, lease_expires_at = $2 \
     WHERE state = 'pending' AND (lease_expires_at IS NULL OR lease_expires_at <= $3) \
     AND (account_id, email_id) IN (SELECT account_id, email_id FROM calendar_imip_inbox \
     WHERE state = 'pending' AND (lease_expires_at IS NULL OR lease_expires_at <= $3) \
     ORDER BY created_at, email_id LIMIT $4 FOR UPDATE SKIP LOCKED) \
     RETURNING account_id, email_id, created_at, attempts";

async fn claim_imip_inbox(
    conn: &mut Conn,
    lease_owner: String,
    now: i64,
    lease_until: i64,
    limit: i64,
) -> Result<Vec<ImipRow>> {
    let rows = sqlx::query(CLAIM_IMIP_INBOX)
        .bind(lease_owner)
        .bind(lease_until)
        .bind(now)
        .bind(limit)
        .fetch_all(&mut *conn)
        .await
        .map_err(map_err)?;
    let mut claimed = rows
        .iter()
        .map(|row| {
            Ok(ImipRow {
                account_id: account_id(&row.try_get::<String, _>("account_id").map_err(map_err)?)?,
                email_id: row.try_get("email_id").map_err(map_err)?,
                created_at: row.try_get("created_at").map_err(map_err)?,
                attempts: row.try_get("attempts").map_err(map_err)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    claimed.sort_by_key(|row| (row.created_at, row.email_id));
    Ok(claimed)
}

async fn finish_imip_inbox(
    conn: &mut Conn,
    lease_owner: String,
    account: AccountId,
    email: EmailId,
    state: ImipState,
    outcome: String,
) -> Result<bool> {
    let changed = sqlx::query(
        "UPDATE calendar_imip_inbox SET state = $1, outcome = $2, attempts = attempts + 1, \
         lease_owner = NULL, lease_expires_at = NULL \
         WHERE account_id = $3 AND email_id = $4 AND lease_owner = $5 AND state = 'pending'",
    )
    .bind(state.as_str())
    .bind(outcome)
    .bind(account.to_string())
    .bind(email)
    .bind(lease_owner)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?
    .rows_affected();
    Ok(changed > 0)
}

async fn retry_imip_inbox(
    conn: &mut Conn,
    lease_owner: String,
    account: AccountId,
    email: EmailId,
    next_attempt_at: i64,
) -> Result<bool> {
    let changed = sqlx::query(
        "UPDATE calendar_imip_inbox SET attempts = attempts + 1, \
         lease_owner = NULL, lease_expires_at = $1 \
         WHERE account_id = $2 AND email_id = $3 AND lease_owner = $4 AND state = 'pending'",
    )
    .bind(next_attempt_at)
    .bind(account.to_string())
    .bind(email)
    .bind(lease_owner)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?
    .rows_affected();
    Ok(changed > 0)
}

async fn imip_status(
    conn: &mut Conn,
    account: AccountId,
    email: EmailId,
) -> Result<Option<ImipStatus>> {
    let row = sqlx::query(
        "SELECT state, outcome FROM calendar_imip_inbox WHERE account_id = $1 AND email_id = $2",
    )
    .bind(account.to_string())
    .bind(email)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    row.map(|row| {
        Ok(ImipStatus {
            state: row.try_get("state").map_err(map_err)?,
            outcome: row.try_get("outcome").map_err(map_err)?,
        })
    })
    .transpose()
}

async fn purge_sched_queues(conn: &mut Conn, before: i64) -> Result<u64> {
    let outbox = sqlx::query(
        "DELETE FROM calendar_sched_outbox \
         WHERE state IN ('done', 'failed') AND created_at < $1",
    )
    .bind(before)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?
    .rows_affected();
    let inbox = sqlx::query(
        "DELETE FROM calendar_imip_inbox \
         WHERE state IN ('applied', 'ignored', 'failed') AND created_at < $1",
    )
    .bind(before)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?
    .rows_affected();
    Ok(outbox + inbox)
}

/// The queue operations, which [`CalendarStore`]'s scheduling block calls.
impl PostgresStore {
    pub(crate) async fn queue_enqueue_sched_messages(
        &self,
        account: AccountId,
        messages: Vec<OutboxMessage>,
        now: i64,
    ) -> Result<()> {
        write!(self, |c| enqueue_sched_messages(c, account, messages, now))
    }

    pub(crate) async fn queue_claim_sched_outbox(
        &self,
        lease_owner: &str,
        now: i64,
        lease_until: i64,
        limit: i64,
    ) -> Result<Vec<SchedOutboxRow>> {
        let lease_owner = lease_owner.to_owned();
        write!(self, |c| claim_sched_outbox(
            c,
            lease_owner,
            now,
            lease_until,
            limit
        ))
    }

    pub(crate) async fn queue_mark_sched_delivered_locally(
        &self,
        lease_owner: &str,
        id: i64,
    ) -> Result<bool> {
        let lease_owner = lease_owner.to_owned();
        write!(self, |c| mark_sched_delivered_locally(c, lease_owner, id))
    }

    pub(crate) async fn queue_finish_sched_outbox(
        &self,
        lease_owner: &str,
        id: i64,
        finish: SchedFinish,
    ) -> Result<bool> {
        let lease_owner = lease_owner.to_owned();
        write!(self, |c| finish_sched_outbox(c, lease_owner, id, finish))
    }

    pub(crate) async fn queue_claim_imip_inbox(
        &self,
        lease_owner: &str,
        now: i64,
        lease_until: i64,
        limit: i64,
    ) -> Result<Vec<ImipRow>> {
        let lease_owner = lease_owner.to_owned();
        write!(self, |c| claim_imip_inbox(
            c,
            lease_owner,
            now,
            lease_until,
            limit
        ))
    }

    pub(crate) async fn queue_finish_imip_inbox(
        &self,
        lease_owner: &str,
        account: AccountId,
        email: EmailId,
        state: ImipState,
        outcome: &str,
    ) -> Result<bool> {
        let (lease_owner, outcome) = (lease_owner.to_owned(), outcome.to_owned());
        write!(self, |c| finish_imip_inbox(
            c,
            lease_owner,
            account,
            email,
            state,
            outcome
        ))
    }

    pub(crate) async fn queue_retry_imip_inbox(
        &self,
        lease_owner: &str,
        account: AccountId,
        email: EmailId,
        next_attempt_at: i64,
    ) -> Result<bool> {
        let lease_owner = lease_owner.to_owned();
        write!(self, |c| retry_imip_inbox(
            c,
            lease_owner,
            account,
            email,
            next_attempt_at
        ))
    }

    pub(crate) async fn queue_imip_status(
        &self,
        account: AccountId,
        email: EmailId,
    ) -> Result<Option<ImipStatus>> {
        read!(self, |c| imip_status(c, account, email))
    }

    pub(crate) async fn queue_purge_sched_queues(&self, before: i64) -> Result<u64> {
        write!(self, |c| purge_sched_queues(c, before))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;
    use rp_core::BlobHash;
    use rp_store::calendar::CalendarStore;
    use rp_store::{Account, NewEmail, Store};
    use std::sync::Arc;

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    async fn account(store: &PostgresStore, login: &str) -> Account {
        let org = store.create_org("o").await.unwrap();
        let domain = login.split('@').nth(1).unwrap();
        store.add_domain(org, domain).await.unwrap();
        store.create_account(org, login, "User").await.unwrap()
    }

    fn message(uid: &str, recipient: &str, method: &str) -> OutboxMessage {
        OutboxMessage {
            uid: uid.into(),
            method: method.into(),
            sender: "ana@example.org".into(),
            recipient: recipient.into(),
            itip: format!("BEGIN:VCALENDAR\r\nMETHOD:{method}\r\nEND:VCALENDAR\r\n"),
            send_email: true,
        }
    }

    fn methods(rows: &[SchedOutboxRow]) -> Vec<(&str, &str, &str)> {
        rows.iter()
            .map(|row| {
                let m = &row.message;
                (m.uid.as_str(), m.recipient.as_str(), m.method.as_str())
            })
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn outbox_rows_leave_in_order_per_conversation() {
        let store = testing::store().await;
        let ana = account(&store, "ana@example.org").await;
        let messages = vec![
            message("u1", "bo@example.net", "REQUEST"),
            message("u1", "eva@example.net", "REQUEST"),
            message("u1", "bo@example.net", "CANCEL"),
            message("u2", "bo@example.net", "REQUEST"),
        ];
        store
            .enqueue_sched_messages(ana.id, messages, 100)
            .await
            .unwrap();

        // Not due before its time.
        assert!(
            store
                .claim_sched_outbox("n", 99, 200, 10)
                .await
                .unwrap()
                .is_empty()
        );
        let first = store.claim_sched_outbox("n", 100, 200, 10).await.unwrap();
        assert_eq!(
            methods(&first),
            [
                ("u1", "bo@example.net", "REQUEST"),
                ("u1", "eva@example.net", "REQUEST"),
                ("u2", "bo@example.net", "REQUEST"),
            ]
        );
        let row = &first[0];
        assert_eq!(row.account_id, ana.id);
        assert_eq!(
            (row.created_at, row.attempts, row.delivered_locally),
            (100, 0, false)
        );
        assert!(row.message.send_email);
        // The CANCEL waits for the REQUEST before it, leased or not.
        assert!(
            store
                .claim_sched_outbox("n", 150, 300, 10)
                .await
                .unwrap()
                .is_empty()
        );

        for other in &first[1..] {
            let done = store.finish_sched_outbox("n", other.id, SchedFinish::Done);
            assert!(done.await.unwrap());
        }
        let retry = SchedFinish::Retry {
            next_attempt_at: 400,
            error: "rate limited".into(),
        };
        assert!(store.finish_sched_outbox("n", row.id, retry).await.unwrap());
        // Still pending, so the CANCEL still waits.
        assert!(
            store
                .claim_sched_outbox("n", 300, 500, 10)
                .await
                .unwrap()
                .is_empty()
        );
        let again = store.claim_sched_outbox("n", 400, 500, 10).await.unwrap();
        assert_eq!(methods(&again), [("u1", "bo@example.net", "REQUEST")]);
        assert_eq!(again[0].attempts, 1);
        assert!(
            store
                .finish_sched_outbox("n", again[0].id, SchedFinish::Done)
                .await
                .unwrap()
        );
        let cancel = store.claim_sched_outbox("n", 401, 500, 10).await.unwrap();
        assert_eq!(methods(&cancel), [("u1", "bo@example.net", "CANCEL")]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn leases_expire_and_lost_leases_are_refused() {
        let store = testing::store().await;
        let ana = account(&store, "ana@example.org").await;
        store
            .enqueue_sched_messages(ana.id, vec![message("u", "bo@example.net", "REQUEST")], 10)
            .await
            .unwrap();
        let claimed = store.claim_sched_outbox("a", 10, 100, 10).await.unwrap();
        let id = claimed[0].id;
        assert!(
            store
                .claim_sched_outbox("b", 99, 200, 10)
                .await
                .unwrap()
                .is_empty()
        );
        // The lease ran out: another node takes the row over.
        let taken = store.claim_sched_outbox("b", 100, 200, 10).await.unwrap();
        assert_eq!(taken[0].id, id);
        assert!(!store.mark_sched_delivered_locally("a", id).await.unwrap());
        assert!(
            !store
                .finish_sched_outbox("a", id, SchedFinish::Done)
                .await
                .unwrap()
        );
        assert!(store.mark_sched_delivered_locally("b", id).await.unwrap());
        let failed = SchedFinish::Failed {
            error: "gave up".into(),
        };
        assert!(store.finish_sched_outbox("b", id, failed).await.unwrap());
        // Final: nothing to claim, nothing to finish twice.
        assert!(
            store
                .claim_sched_outbox("b", 10_000, 20_000, 10)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            !store
                .finish_sched_outbox("b", id, SchedFinish::Done)
                .await
                .unwrap()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_retry_keeps_the_local_delivery() {
        let store = testing::store().await;
        let ana = account(&store, "ana@example.org").await;
        store
            .enqueue_sched_messages(ana.id, vec![message("u", "bo@example.net", "REQUEST")], 10)
            .await
            .unwrap();
        let id = store.claim_sched_outbox("n", 10, 100, 1).await.unwrap()[0].id;
        assert!(store.mark_sched_delivered_locally("n", id).await.unwrap());
        let retry = SchedFinish::Retry {
            next_attempt_at: 50,
            error: "smtp".into(),
        };
        assert!(store.finish_sched_outbox("n", id, retry).await.unwrap());
        let again = store.claim_sched_outbox("n", 50, 100, 1).await.unwrap();
        assert!(again[0].delivered_locally);
        assert_eq!(again[0].attempts, 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_claimers_never_share_a_row() {
        let store = Arc::new(testing::store().await);
        let ana = account(&store, "ana@example.org").await;
        let messages = (0..40)
            .map(|i| message(&format!("u{i}"), "bo@example.net", "REQUEST"))
            .collect();
        store
            .enqueue_sched_messages(ana.id, messages, 1)
            .await
            .unwrap();
        let mut tasks = Vec::new();
        for node in 0..4 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                let owner = format!("node{node}");
                let mut ids = Vec::new();
                loop {
                    let rows = store.claim_sched_outbox(&owner, 1, 1000, 3).await.unwrap();
                    if rows.is_empty() {
                        break ids;
                    }
                    ids.extend(rows.iter().map(|row| row.id));
                }
            }));
        }
        let mut all = Vec::new();
        for task in tasks {
            all.extend(task.await.unwrap());
        }
        let count = all.len();
        all.sort();
        all.dedup();
        assert_eq!((count, all.len()), (40, 40));
    }

    fn email(account: &Account, mailbox: i64, imip: bool) -> NewEmail {
        NewEmail {
            org_id: account.org_id,
            account_id: account.id,
            mailbox_id: mailbox,
            extra_mailboxes: Vec::new(),
            keywords: Default::default(),
            blob_hash: BlobHash("a".repeat(64)),
            size: 10,
            internal_date: 1,
            sys_flags: 0,
            meta: "{}".into(),
            imip,
            crypto_inbox: false,
            autocrypt_from: None,
            quota: rp_store::QuotaCheck::Enforce,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn imip_rows_come_from_delivery() {
        let store = testing::store().await;
        let ana = account(&store, "ana@example.org").await;
        let inbox = store
            .mailbox_by_name(ana.id, "INBOX")
            .await
            .unwrap()
            .unwrap();
        let plain = store.deliver(email(&ana, inbox.id, false)).await.unwrap();
        let first = store.deliver(email(&ana, inbox.id, true)).await.unwrap();
        let second = store.deliver(email(&ana, inbox.id, true)).await.unwrap();
        assert_eq!(
            store.imip_status(ana.id, plain.email_id).await.unwrap(),
            None
        );
        let pending = ImipStatus {
            state: "pending".into(),
            outcome: None,
        };
        assert_eq!(
            store.imip_status(ana.id, first.email_id).await.unwrap(),
            Some(pending)
        );

        let now = now();
        let claimed = store
            .claim_imip_inbox("a", now, now + 60, 10)
            .await
            .unwrap();
        let ids: Vec<_> = claimed.iter().map(|row| row.email_id).collect();
        assert_eq!(ids, [first.email_id, second.email_id]);
        assert_eq!((claimed[0].account_id, claimed[0].attempts), (ana.id, 0));
        assert!(
            store
                .claim_imip_inbox("b", now, now + 60, 10)
                .await
                .unwrap()
                .is_empty()
        );

        let applied = store
            .finish_imip_inbox("a", ana.id, first.email_id, ImipState::Applied, "applied")
            .await
            .unwrap();
        assert!(applied);
        let lost = store
            .finish_imip_inbox("b", ana.id, second.email_id, ImipState::Ignored, "new")
            .await
            .unwrap();
        assert!(!lost);
        assert!(
            store
                .retry_imip_inbox("a", ana.id, second.email_id, now + 30)
                .await
                .unwrap()
        );
        // Given back, but not before its time.
        assert!(
            store
                .claim_imip_inbox("b", now + 29, now + 90, 10)
                .await
                .unwrap()
                .is_empty()
        );
        let again = store
            .claim_imip_inbox("b", now + 30, now + 90, 10)
            .await
            .unwrap();
        assert_eq!((again[0].email_id, again[0].attempts), (second.email_id, 1));
        let ignored = store
            .finish_imip_inbox("b", ana.id, second.email_id, ImipState::Ignored, "new")
            .await
            .unwrap();
        assert!(ignored);
        assert_eq!(
            store.imip_status(ana.id, first.email_id).await.unwrap(),
            Some(ImipStatus {
                state: "applied".into(),
                outcome: Some("applied".into()),
            })
        );
        assert_eq!(
            store
                .imip_status(ana.id, second.email_id)
                .await
                .unwrap()
                .map(|s| s.state),
            Some("ignored".into())
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn purge_removes_finished_rows_only() {
        let store = testing::store().await;
        let ana = account(&store, "ana@example.org").await;
        let messages = vec![
            message("u1", "bo@example.net", "REQUEST"),
            message("u2", "bo@example.net", "REQUEST"),
        ];
        store
            .enqueue_sched_messages(ana.id, messages, 10)
            .await
            .unwrap();
        let rows = store.claim_sched_outbox("n", 10, 20, 1).await.unwrap();
        store
            .finish_sched_outbox("n", rows[0].id, SchedFinish::Done)
            .await
            .unwrap();
        let inbox = store
            .mailbox_by_name(ana.id, "INBOX")
            .await
            .unwrap()
            .unwrap();
        let done = store.deliver(email(&ana, inbox.id, true)).await.unwrap();
        let waiting = store.deliver(email(&ana, inbox.id, true)).await.unwrap();
        let now = now();
        let claimed = store.claim_imip_inbox("n", now, now + 60, 1).await.unwrap();
        assert_eq!(claimed[0].email_id, done.email_id);
        store
            .finish_imip_inbox("n", ana.id, done.email_id, ImipState::Failed, "unparsable")
            .await
            .unwrap();

        assert_eq!(store.purge_sched_queues(10).await.unwrap(), 0);
        assert_eq!(store.purge_sched_queues(now + 1).await.unwrap(), 2);
        assert_eq!(
            store.imip_status(ana.id, done.email_id).await.unwrap(),
            None
        );
        assert!(
            store
                .imip_status(ana.id, waiting.email_id)
                .await
                .unwrap()
                .is_some()
        );
        let left = store.claim_sched_outbox("n", 100, 200, 10).await.unwrap();
        assert_eq!(methods(&left), [("u2", "bo@example.net", "REQUEST")]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn deleting_an_account_takes_its_queue_rows() {
        let store = testing::store().await;
        let ana = account(&store, "ana@example.org").await;
        store
            .enqueue_sched_messages(ana.id, vec![message("u", "bo@example.net", "REQUEST")], 1)
            .await
            .unwrap();
        let inbox = store
            .mailbox_by_name(ana.id, "INBOX")
            .await
            .unwrap()
            .unwrap();
        let delivered = store.deliver(email(&ana, inbox.id, true)).await.unwrap();
        store.delete_account(ana.id).await.unwrap();
        assert_eq!(
            store.imip_status(ana.id, delivered.email_id).await.unwrap(),
            None
        );
        assert!(
            store
                .claim_sched_outbox("n", 10, 20, 10)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
