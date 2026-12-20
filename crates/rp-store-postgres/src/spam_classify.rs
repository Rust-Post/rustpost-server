//! The SQL behind [`rp_store::ClassifyStore`] (docs/classify.md 6).

use crate::{PostgresStore, map_err};
use async_trait::async_trait;
use rp_core::{AccountId, EmailId};
use rp_store::spam_classify::{
    ApplyPlan, CLASSIFY_DONE, CLASSIFY_NODE_KEPT, CLASSIFY_SKIPPED, ClassifyApplied,
    ClassifyNodeRecord, ClassifyQueueStats, ClassifyRecord, ClassifyRow, EmailState, RowState,
    plan_apply,
};
use rp_store::{ClassifyStore, EmailChange, KeywordSet, Result, StoreError};
use sqlx::Row;

type Conn = sqlx::PgConnection;

fn account_id(text: &str) -> Result<AccountId> {
    text.parse()
        .map_err(|_| StoreError::Backend("malformed id in database".into()))
}

async fn enqueue(conn: &mut Conn, account: AccountId, email: EmailId, now: i64) -> Result<bool> {
    // Through the email row: an email deleted meanwhile queues nothing.
    let inserted = sqlx::query(
        "INSERT INTO spam_classify_queue (account_id, email_id, created_at) \
         SELECT account_id, id, $3 FROM email WHERE account_id = $1 AND id = $2 \
         ON CONFLICT (account_id, email_id) DO NOTHING",
    )
    .bind(account.to_string())
    .bind(email)
    .bind(now)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?
    .rows_affected();
    Ok(inserted > 0)
}

/// Due: pending and not leased, or its lease (or "not before") passed.
const DUE: &str = "state = 'pending' AND (lease_until IS NULL OR lease_until <= $1)";

async fn claim(
    conn: &mut Conn,
    token: String,
    now: i64,
    lease_until: i64,
    limit: i64,
    max_attempts: i64,
) -> Result<Vec<ClassifyRow>> {
    // A row claimed that often crashed or timed out every time: give up.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE spam_classify_queue SET state = 'failed', lease_owner = NULL, \
         lease_until = NULL, finished_at = $1, \
         error = COALESCE(error, 'claimed too often without an answer') \
         WHERE {DUE} AND attempts >= $2"
    )))
    .bind(now)
    .bind(max_attempts)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    // SKIP LOCKED lets concurrent claims pass over each other's rows; the
    // outer condition repeats the inner one for a row re-checked after a
    // lock wait.
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE spam_classify_queue SET lease_owner = $2, lease_until = $3, \
         attempts = attempts + 1 \
         WHERE {DUE} AND (account_id, email_id) IN (SELECT account_id, email_id \
         FROM spam_classify_queue WHERE {DUE} ORDER BY created_at, email_id \
         LIMIT $4 FOR UPDATE SKIP LOCKED) \
         RETURNING account_id, email_id, attempts, created_at"
    )))
    .bind(now)
    .bind(token)
    .bind(lease_until)
    .bind(limit)
    .fetch_all(&mut *conn)
    .await
    .map_err(map_err)?;
    let mut claimed = rows
        .iter()
        .map(|row| {
            Ok((
                row.try_get::<i64, _>("created_at").map_err(map_err)?,
                ClassifyRow {
                    account: account_id(&row.try_get::<String, _>("account_id").map_err(map_err)?)?,
                    email: row.try_get("email_id").map_err(map_err)?,
                    attempts: row.try_get("attempts").map_err(map_err)?,
                },
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    claimed.sort_by_key(|(created, row)| (*created, row.email));
    Ok(claimed.into_iter().map(|(_, row)| row).collect())
}

async fn apply(
    conn: &mut Conn,
    token: String,
    account: AccountId,
    email: EmailId,
    keywords: Vec<String>,
    now: i64,
) -> Result<ClassifyApplied> {
    // The account first, as every change of its mail does, then the row.
    crate::ops::lock_account(conn, account).await?;
    let row = sqlx::query(
        "SELECT state, lease_owner FROM spam_classify_queue \
         WHERE account_id = $1 AND email_id = $2 FOR UPDATE",
    )
    .bind(account.to_string())
    .bind(email)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?
    .map(|row| {
        Ok::<_, StoreError>(RowState {
            state: row.try_get("state").map_err(map_err)?,
            lease: row.try_get("lease_owner").map_err(map_err)?,
        })
    })
    .transpose()?;
    let record = crate::ops::email(conn, account, email).await?;
    let state = match &record {
        Some(record) => {
            let held: Vec<i64> = record
                .mailboxes
                .iter()
                .filter(|m| !m.deleted)
                .map(|m| m.mailbox_id)
                .collect();
            let roles: Vec<Option<String>> = sqlx::query_scalar(
                "SELECT role FROM mailbox WHERE account_id = $1 AND id = ANY($2)",
            )
            .bind(account.to_string())
            .bind(&held)
            .fetch_all(&mut *conn)
            .await
            .map_err(map_err)?;
            Some(EmailState {
                keywords: record.keywords.clone(),
                roles,
            })
        }
        None => None,
    };
    let finish = |state: &'static str, added: Option<String>| {
        sqlx::query(
            "UPDATE spam_classify_queue SET state = $1, added = $2, lease_owner = NULL, \
             lease_until = NULL, finished_at = $3 WHERE account_id = $4 AND email_id = $5",
        )
        .bind(state)
        .bind(added)
        .bind(now)
        .bind(account.to_string())
        .bind(email)
    };
    match plan_apply(row.as_ref(), &token, state.as_ref(), &keywords) {
        ApplyPlan::Gone => Ok(ClassifyApplied::Gone),
        ApplyPlan::LeaseLost => Ok(ClassifyApplied::LeaseLost),
        ApplyPlan::Skip(why) => {
            finish(CLASSIFY_SKIPPED, None)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
            Ok(ClassifyApplied::Skipped(why))
        }
        ApplyPlan::Add(add) => {
            if !add.is_empty() {
                // As a change of the email: modseq, change log, counts.
                let change = EmailChange {
                    add_keywords: KeywordSet {
                        sys_flags: 0,
                        keywords: add.clone(),
                    },
                    ..EmailChange::default()
                };
                crate::ops::update_email(conn, account, email, change).await?;
            }
            let added =
                serde_json::to_string(&add).map_err(|e| StoreError::Backend(e.to_string()))?;
            finish(CLASSIFY_DONE, Some(added))
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
            Ok(ClassifyApplied::Added(add))
        }
    }
}

async fn retry(
    conn: &mut Conn,
    token: String,
    account: AccountId,
    email: EmailId,
    retry_at: i64,
    error: String,
) -> Result<bool> {
    let changed = sqlx::query(
        "UPDATE spam_classify_queue SET lease_owner = NULL, lease_until = $1, error = $2 \
         WHERE account_id = $3 AND email_id = $4 AND lease_owner = $5 AND state = 'pending'",
    )
    .bind(retry_at)
    .bind(error)
    .bind(account.to_string())
    .bind(email)
    .bind(token)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?
    .rows_affected();
    Ok(changed > 0)
}

async fn release(conn: &mut Conn, token: String) -> Result<u64> {
    let changed = sqlx::query(
        "UPDATE spam_classify_queue SET lease_owner = NULL, lease_until = NULL, \
         attempts = GREATEST(attempts - 1, 0) \
         WHERE lease_owner = $1 AND state = 'pending'",
    )
    .bind(token)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?
    .rows_affected();
    Ok(changed)
}

async fn stats(conn: &mut Conn) -> Result<ClassifyQueueStats> {
    let rows = sqlx::query(
        "SELECT state, COUNT(*) AS n, MIN(created_at) AS oldest \
         FROM spam_classify_queue GROUP BY state",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(map_err)?;
    let mut stats = ClassifyQueueStats::default();
    for row in rows {
        let state: String = row.try_get("state").map_err(map_err)?;
        let n: i64 = row.try_get("n").map_err(map_err)?;
        match state.as_str() {
            "pending" => {
                stats.pending = n;
                stats.oldest_pending = row.try_get("oldest").map_err(map_err)?;
            }
            "done" => stats.done = n,
            "skipped" => stats.skipped = n,
            "failed" => stats.failed = n,
            _ => {}
        }
    }
    Ok(stats)
}

async fn record(
    conn: &mut Conn,
    account: AccountId,
    email: EmailId,
) -> Result<Option<ClassifyRecord>> {
    let row = sqlx::query(
        "SELECT state, attempts, added, error FROM spam_classify_queue \
         WHERE account_id = $1 AND email_id = $2",
    )
    .bind(account.to_string())
    .bind(email)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    row.map(|row| {
        let added: Option<String> = row.try_get("added").map_err(map_err)?;
        Ok(ClassifyRecord {
            state: row.try_get("state").map_err(map_err)?,
            attempts: row.try_get("attempts").map_err(map_err)?,
            added: added
                .and_then(|a| serde_json::from_str(&a).ok())
                .unwrap_or_default(),
            error: row.try_get("error").map_err(map_err)?,
        })
    })
    .transpose()
}

async fn put_node(conn: &mut Conn, record: ClassifyNodeRecord) -> Result<()> {
    sqlx::query(
        "INSERT INTO spam_classify_nodes (node, hostname, models, status, seen_at) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (node) DO UPDATE SET hostname = EXCLUDED.hostname, \
         models = EXCLUDED.models, status = EXCLUDED.status, seen_at = EXCLUDED.seen_at \
         WHERE spam_classify_nodes.seen_at <= EXCLUDED.seen_at",
    )
    .bind(&record.node)
    .bind(&record.hostname)
    .bind(record.models)
    .bind(&record.status)
    .bind(record.seen_at)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    sqlx::query("DELETE FROM spam_classify_nodes WHERE seen_at < $1")
        .bind(record.seen_at - CLASSIFY_NODE_KEPT)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    Ok(())
}

async fn nodes(conn: &mut Conn, since: i64) -> Result<Vec<ClassifyNodeRecord>> {
    let rows = sqlx::query(
        "SELECT node, hostname, models, status, seen_at FROM spam_classify_nodes \
         WHERE seen_at >= $1 ORDER BY hostname, node",
    )
    .bind(since)
    .fetch_all(&mut *conn)
    .await
    .map_err(map_err)?;
    rows.into_iter()
        .map(|row| {
            Ok(ClassifyNodeRecord {
                node: row.try_get("node").map_err(map_err)?,
                hostname: row.try_get("hostname").map_err(map_err)?,
                models: row.try_get("models").map_err(map_err)?,
                status: row.try_get("status").map_err(map_err)?,
                seen_at: row.try_get("seen_at").map_err(map_err)?,
            })
        })
        .collect()
}

#[async_trait]
impl ClassifyStore for PostgresStore {
    async fn put_classify_node(&self, record: &ClassifyNodeRecord) -> Result<()> {
        let record = record.clone();
        write!(self, |c| put_node(c, record))
    }

    async fn classify_nodes(&self, since: i64) -> Result<Vec<ClassifyNodeRecord>> {
        read!(self, |c| nodes(c, since))
    }

    async fn enqueue_classify(&self, account: AccountId, email: EmailId, now: i64) -> Result<bool> {
        write!(self, |c| enqueue(c, account, email, now))
    }

    async fn claim_classify(
        &self,
        token: &str,
        now: i64,
        lease_until: i64,
        limit: i64,
        max_attempts: i64,
    ) -> Result<Vec<ClassifyRow>> {
        let token = token.to_owned();
        write!(self, |c| claim(
            c,
            token,
            now,
            lease_until,
            limit,
            max_attempts
        ))
    }

    async fn apply_classify(
        &self,
        token: &str,
        account: AccountId,
        email: EmailId,
        keywords: Vec<String>,
        now: i64,
    ) -> Result<ClassifyApplied> {
        let token = token.to_owned();
        write!(self, |c| apply(c, token, account, email, keywords, now))
    }

    async fn retry_classify(
        &self,
        token: &str,
        account: AccountId,
        email: EmailId,
        retry_at: i64,
        error: &str,
    ) -> Result<bool> {
        let (token, error) = (token.to_owned(), error.to_owned());
        write!(self, |c| retry(c, token, account, email, retry_at, error))
    }

    async fn release_classify(&self, token: &str) -> Result<u64> {
        let token = token.to_owned();
        write!(self, |c| release(c, token))
    }

    async fn classify_queue_stats(&self) -> Result<ClassifyQueueStats> {
        read!(self, |c| stats(c))
    }

    async fn classify_record(
        &self,
        account: AccountId,
        email: EmailId,
    ) -> Result<Option<ClassifyRecord>> {
        read!(self, |c| record(c, account, email))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;
    use rp_core::BlobHash;
    use rp_store::spam_classify::CLASSIFY_FAILED;
    use rp_store::{Account, NewEmail, Store};

    const NOW: i64 = 1_800_000_000;

    async fn setup() -> (PostgresStore, Account, i64, i64) {
        let store = testing::store().await;
        let org = store.create_org("o").await.unwrap();
        store.add_domain(org, "example.org").await.unwrap();
        let ana = store
            .create_account(org, "ana@example.org", "Ana")
            .await
            .unwrap();
        let mailboxes = store.mailboxes(ana.id).await.unwrap();
        let role = |r: &str| {
            mailboxes
                .iter()
                .find(|m| m.role.as_deref() == Some(r))
                .map(|m| m.id)
                .unwrap()
        };
        let (inbox, junk) = (role("inbox"), role("junk"));
        (store, ana, inbox, junk)
    }

    async fn deliver(store: &PostgresStore, account: &Account, mailbox: i64) -> EmailId {
        store
            .deliver(NewEmail {
                org_id: account.org_id,
                account_id: account.id,
                mailbox_id: mailbox,
                extra_mailboxes: Vec::new(),
                keywords: KeywordSet::default(),
                blob_hash: BlobHash(format!("{:064x}", rand_id())),
                size: 10,
                internal_date: NOW,
                sys_flags: 0,
                meta: "{}".into(),
                imip: false,
                crypto_inbox: false,
                autocrypt_from: None,
                quota: rp_store::QuotaCheck::Exempt,
            })
            .await
            .unwrap()
            .email_id
    }

    fn rand_id() -> u128 {
        uuid::Uuid::now_v7().as_u128()
    }

    fn kw(list: &[&str]) -> Vec<String> {
        list.iter().map(|k| (*k).to_owned()).collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_claim_applies_once_and_a_late_claim_is_refused() {
        let (store, ana, inbox, _) = setup().await;
        let email = deliver(&store, &ana, inbox).await;
        assert!(store.enqueue_classify(ana.id, email, NOW).await.unwrap());
        assert!(!store.enqueue_classify(ana.id, email, NOW).await.unwrap());
        let first = store
            .claim_classify("a", NOW, NOW + 60, 10, 5)
            .await
            .unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].attempts, 1);
        // Leased: nobody else gets it until the lease ends.
        assert!(
            store
                .claim_classify("b", NOW + 10, NOW + 70, 10, 5)
                .await
                .unwrap()
                .is_empty()
        );
        let second = store
            .claim_classify("b", NOW + 60, NOW + 120, 10, 5)
            .await
            .unwrap();
        assert_eq!(second[0].attempts, 2);
        // The first claim's late answer changes nothing.
        assert_eq!(
            store
                .apply_classify("a", ana.id, email, kw(&["rp-finance"]), NOW)
                .await
                .unwrap(),
            ClassifyApplied::LeaseLost
        );
        assert!(
            !store
                .retry_classify("a", ana.id, email, NOW, "x")
                .await
                .unwrap()
        );
        let changes_before = store.state(ana.id, "email").await.unwrap();
        assert_eq!(
            store
                .apply_classify("b", ana.id, email, kw(&["rp-finance", "rp-work"]), NOW)
                .await
                .unwrap(),
            ClassifyApplied::Added(kw(&["rp-finance", "rp-work"]))
        );
        assert!(store.state(ana.id, "email").await.unwrap() > changes_before);
        let record = store.email(ana.id, email).await.unwrap().unwrap();
        assert_eq!(record.keywords, kw(&["rp-finance", "rp-work"]));
        // Done: never again, even for the same token.
        assert_eq!(
            store
                .apply_classify("b", ana.id, email, kw(&["rp-travel"]), NOW)
                .await
                .unwrap(),
            ClassifyApplied::LeaseLost
        );
        let row = store.classify_record(ana.id, email).await.unwrap().unwrap();
        assert_eq!(
            (row.state.as_str(), row.added),
            ("done", kw(&["rp-finance", "rp-work"]))
        );
        assert!(!store.enqueue_classify(ana.id, email, NOW).await.unwrap());
        let stats = store.classify_queue_stats().await.unwrap();
        assert_eq!((stats.pending, stats.done), (0, 1));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn junk_deleted_and_crashing_mail_end_without_keywords() {
        let (store, ana, inbox, junk) = setup().await;
        let in_junk = deliver(&store, &ana, junk).await;
        let deleted = deliver(&store, &ana, inbox).await;
        let crashing = deliver(&store, &ana, inbox).await;
        for email in [in_junk, deleted, crashing] {
            assert!(store.enqueue_classify(ana.id, email, NOW).await.unwrap());
        }
        // The email goes with its row.
        let uid = store
            .email(ana.id, deleted)
            .await
            .unwrap()
            .unwrap()
            .mailboxes[0]
            .uid;
        store
            .store_flags(
                ana.id,
                inbox,
                vec![uid],
                rp_store::FlagChange {
                    op: rp_store::FlagOp::Add,
                    sys_flags: 0,
                    deleted: true,
                },
            )
            .await
            .unwrap();
        store.expunge(ana.id, inbox, None).await.unwrap();
        assert_eq!(store.classify_record(ana.id, deleted).await.unwrap(), None);
        // A deleted email queues nothing.
        assert!(!store.enqueue_classify(ana.id, deleted, NOW).await.unwrap());

        let claimed = store
            .claim_classify("t", NOW, NOW + 60, 10, 2)
            .await
            .unwrap();
        assert_eq!(claimed.len(), 2);
        assert_eq!(
            store
                .apply_classify("t", ana.id, in_junk, kw(&["rp-finance"]), NOW)
                .await
                .unwrap(),
            ClassifyApplied::Skipped("junk")
        );
        assert!(
            store
                .email(ana.id, in_junk)
                .await
                .unwrap()
                .unwrap()
                .keywords
                .is_empty()
        );
        // Given back after an error, then claimed again until the limit.
        assert!(
            store
                .retry_classify("t", ana.id, crashing, NOW + 30, "timeout")
                .await
                .unwrap()
        );
        assert!(
            store
                .claim_classify("u", NOW + 10, NOW + 70, 10, 2)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .claim_classify("u", NOW + 30, NOW + 90, 10, 2)
                .await
                .unwrap()
                .len(),
            1
        );
        // A release does not count the claim.
        assert_eq!(store.release_classify("u").await.unwrap(), 1);
        assert_eq!(
            store
                .claim_classify("v", NOW + 30, NOW + 90, 10, 2)
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            store
                .claim_classify("w", NOW + 90, NOW + 150, 10, 2)
                .await
                .unwrap()
                .is_empty()
        );
        let row = store
            .classify_record(ana.id, crashing)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.state, CLASSIFY_FAILED);
        assert_eq!(row.error.as_deref(), Some("timeout"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_claims_never_share_a_row_and_accounts_can_be_deleted() {
        let (store, ana, inbox, _) = setup().await;
        for _ in 0..12 {
            let email = deliver(&store, &ana, inbox).await;
            store.enqueue_classify(ana.id, email, NOW).await.unwrap();
        }
        let store = std::sync::Arc::new(store);
        let mut tasks = Vec::new();
        for i in 0..4 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                store
                    .claim_classify(&format!("n{i}"), NOW, NOW + 60, 5, 5)
                    .await
                    .unwrap()
            }));
        }
        let mut seen = std::collections::HashSet::new();
        for task in tasks {
            for row in task.await.unwrap() {
                assert!(seen.insert(row.email), "claimed twice");
            }
        }
        assert_eq!(seen.len(), 12);
        store.delete_account(ana.id).await.unwrap();
        assert_eq!(store.classify_queue_stats().await.unwrap().pending, 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn node_rows_are_replaced_listed_and_forgotten() {
        let store = testing::store().await;
        let record = |node: &str, models: bool, seen_at: i64| ClassifyNodeRecord {
            node: node.into(),
            hostname: format!("{node}.example"),
            models,
            status: "{}".into(),
            seen_at,
        };
        store
            .put_classify_node(&record("old", false, NOW - CLASSIFY_NODE_KEPT - 10))
            .await
            .unwrap();
        store
            .put_classify_node(&record("ai", true, NOW - 5))
            .await
            .unwrap();
        store
            .put_classify_node(&record("mx", false, NOW))
            .await
            .unwrap();
        // A late write moves neither the row's time nor its report back.
        store
            .put_classify_node(&record("ai", true, NOW))
            .await
            .unwrap();
        let mut late = record("ai", false, NOW - 100);
        late.status = "late".into();
        store.put_classify_node(&late).await.unwrap();
        let rows = store.classify_nodes(NOW - 60).await.unwrap();
        let names: Vec<_> = rows
            .iter()
            .map(|r| (r.node.as_str(), r.models, r.seen_at))
            .collect();
        assert_eq!(names, vec![("ai", true, NOW), ("mx", false, NOW)]);
        assert_eq!(rows[0].status, "{}");
        // The row of a node gone for a day was deleted.
        assert_eq!(store.classify_nodes(0).await.unwrap().len(), 2);
    }
}
