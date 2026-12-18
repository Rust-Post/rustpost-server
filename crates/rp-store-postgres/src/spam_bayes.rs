//! The SQL behind [`rp_store::BayesStore`] (docs/spam-engine.md 9): token
//! counts, trainings, the feedback queue and the classifier's jobs.
//!
//! Rules this file keeps:
//!
//! 1. Every write to a scope (training, expiry, reset) locks the scope's
//!    row first; one training locks its scopes in sorted order. So the
//!    work on one scope is serial and no two transactions deadlock.
//! 2. A training of a digest that a scope already holds with the same
//!    label changes nothing; with the other label, the stored token hashes
//!    leave the old class and the new ones join the new class, and the
//!    totals move by one each way.
//! 3. A training that answers a feedback row happens only while that row
//!    is `pending`, and only if no later row of the same email exists,
//!    checked after the scopes are locked: a worker that lost its lease
//!    and a newer action that came first can never be overwritten by an
//!    older action.
//! 4. Counts never go below zero; a token row left with none is deleted.

use crate::{PostgresStore, map_err};
use async_trait::async_trait;
use rp_core::{AccountId, BlobHash, MailboxId, Uid};
use rp_store::spam::{
    BayesKindStats, BayesMailboxMessage, BayesScopeKey, BayesScopeOutcome, BayesScopeStats,
    BayesStats, BayesTokenCount, BayesTrainOutcome, BayesTraining, FEEDBACK_DONE, FEEDBACK_FAILED,
    FEEDBACK_PENDING, FEEDBACK_SUPERSEDED, FEEDBACK_TRAINED, JOB_FAILED, JOB_QUEUED, JOB_RUNNING,
    SpamFeedbackRecord, SpamJobRecord, SpamLearnerStats, SpamTellDue, SpamTellOutcome,
    SpamTellRetry,
};
use rp_store::{Result, StoreError};
use sqlx::Row;
use sqlx::postgres::PgRow;

type Conn = sqlx::PgConnection;

/// Token rows deleted per statement by the expiry.
const EXPIRE_CHUNK: i64 = 10_000;

fn signed(hash: u64) -> i64 {
    hash as i64
}

fn unsigned(hash: i64) -> u64 {
    hash as u64
}

/// Token hashes as stored in `spam_training.tokens`.
pub(crate) fn pack(hashes: &[u64]) -> Vec<u8> {
    hashes.iter().flat_map(|h| h.to_le_bytes()).collect()
}

pub(crate) fn unpack(bytes: &[u8]) -> Vec<u64> {
    bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_le_bytes(*c))
        .collect()
}

fn split(scopes: &[BayesScopeKey]) -> (Vec<String>, Vec<String>) {
    scopes
        .iter()
        .map(|s| (s.kind.clone(), s.id.clone()))
        .unzip()
}

fn feedback_row(row: &PgRow) -> Result<SpamFeedbackRecord> {
    let account: String = row.try_get("account_id").map_err(map_err)?;
    Ok(SpamFeedbackRecord {
        id: row.try_get("id").map_err(map_err)?,
        account: account
            .parse()
            .map_err(|_| StoreError::Backend("malformed account id".into()))?,
        email: row.try_get("email_id").map_err(map_err)?,
        label: row.try_get("label").map_err(map_err)?,
        source: row.try_get("source").map_err(map_err)?,
        mailbox_role: row.try_get("mailbox_role").map_err(map_err)?,
        created_at: row.try_get("created_at").map_err(map_err)?,
        state: row.try_get("state").map_err(map_err)?,
        attempts: row.try_get("attempts").map_err(map_err)?,
        error: row.try_get("error").map_err(map_err)?,
        previous: row.try_get("previous").map_err(map_err)?,
        processed_at: row.try_get("processed_at").map_err(map_err)?,
    })
}

const FEEDBACK_COLUMNS: &str = "id, account_id, email_id, label, source, mailbox_role, \
     created_at, state, attempts, error, previous, processed_at";

fn job_row(row: &PgRow) -> Result<SpamJobRecord> {
    Ok(SpamJobRecord {
        id: row.try_get("id").map_err(map_err)?,
        kind: row.try_get("kind").map_err(map_err)?,
        state: row.try_get("state").map_err(map_err)?,
        params: row.try_get("params").map_err(map_err)?,
        progress: row.try_get("progress").map_err(map_err)?,
        error: row.try_get("error").map_err(map_err)?,
        created_by: row.try_get("created_by").map_err(map_err)?,
        created_at: row.try_get("created_at").map_err(map_err)?,
        updated_at: row.try_get("updated_at").map_err(map_err)?,
        owner: row.try_get("owner").map_err(map_err)?,
        lease_until: row.try_get("lease_until").map_err(map_err)?,
    })
}

const JOB_COLUMNS: &str = "id, kind, state, params, progress, error, created_by, created_at, \
     updated_at, owner, lease_until";

/// Locks a scope's row, making it if needed (rule 1). Returns its id.
async fn lock_scope(conn: &mut Conn, scope: &BayesScopeKey, now: i64) -> Result<i64> {
    sqlx::query_scalar(
        "INSERT INTO spam_bayes_scope (kind, scope_id, updated_at) VALUES ($1, $2, $3) \
         ON CONFLICT (kind, scope_id) DO UPDATE SET updated_at = EXCLUDED.updated_at \
         RETURNING id",
    )
    .bind(&scope.kind)
    .bind(&scope.id)
    .bind(now)
    .fetch_one(&mut *conn)
    .await
    .map_err(map_err)
}

/// Adds one to `class` of every token in `hashes`.
async fn add_tokens(
    conn: &mut Conn,
    scope: i64,
    hashes: &[i64],
    class: &str,
    now: i64,
) -> Result<()> {
    if hashes.is_empty() {
        return Ok(());
    }
    let (spam, ham) = if class == "spam" { (1, 0) } else { (0, 1) };
    sqlx::query(
        "INSERT INTO spam_token (scope, hash, spam, ham, last_seen) \
         SELECT $1, h, $3, $4, $5 FROM UNNEST($2::BIGINT[]) AS h ORDER BY h \
         ON CONFLICT (scope, hash) DO UPDATE SET spam = spam_token.spam + EXCLUDED.spam, \
         ham = spam_token.ham + EXCLUDED.ham, last_seen = EXCLUDED.last_seen",
    )
    .bind(scope)
    .bind(hashes)
    .bind(spam)
    .bind(ham)
    .bind(now)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(())
}

/// Takes one from `class` of every token in `hashes` (rule 4).
async fn remove_tokens(conn: &mut Conn, scope: i64, hashes: &[i64], class: &str) -> Result<()> {
    if hashes.is_empty() {
        return Ok(());
    }
    let sql = if class == "spam" {
        "UPDATE spam_token SET spam = GREATEST(spam - 1, 0) WHERE scope = $1 AND hash = ANY($2)"
    } else {
        "UPDATE spam_token SET ham = GREATEST(ham - 1, 0) WHERE scope = $1 AND hash = ANY($2)"
    };
    sqlx::query(sql)
        .bind(scope)
        .bind(hashes)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    sqlx::query(
        "DELETE FROM spam_token WHERE scope = $1 AND hash = ANY($2) AND spam = 0 AND ham = 0",
    )
    .bind(scope)
    .bind(hashes)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(())
}

/// Learns the message in one locked scope (rule 2).
async fn train_scope(
    conn: &mut Conn,
    scope: i64,
    training: &BayesTraining,
    hashes: &[i64],
    packed: &[u8],
) -> Result<BayesScopeOutcome> {
    let now = training.now;
    let stored = sqlx::query(
        "SELECT label, tokens FROM spam_training WHERE scope = $1 AND digest = $2 FOR UPDATE",
    )
    .bind(scope)
    .bind(&training.digest)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    let label = training.label.as_str();
    let other = if label == "spam" { "ham" } else { "spam" };
    let outcome = match stored {
        Some(row) => {
            let old: String = row.try_get("label").map_err(map_err)?;
            if old == label {
                return Ok(BayesScopeOutcome::Unchanged);
            }
            let tokens: Vec<u8> = row.try_get("tokens").map_err(map_err)?;
            let old_hashes: Vec<i64> = unpack(&tokens).into_iter().map(signed).collect();
            remove_tokens(conn, scope, &old_hashes, &old).await?;
            sqlx::query(
                "UPDATE spam_training SET label = $3, source = $4, tokens = $5, updated_at = $6 \
                 WHERE scope = $1 AND digest = $2",
            )
            .bind(scope)
            .bind(&training.digest)
            .bind(label)
            .bind(&training.source)
            .bind(packed)
            .bind(now)
            .execute(&mut *conn)
            .await
            .map_err(map_err)?;
            BayesScopeOutcome::Corrected
        }
        None => {
            sqlx::query(
                "INSERT INTO spam_training (scope, digest, label, source, tokens, created_at, \
                 updated_at) VALUES ($1, $2, $3, $4, $5, $6, $6)",
            )
            .bind(scope)
            .bind(&training.digest)
            .bind(label)
            .bind(&training.source)
            .bind(packed)
            .bind(now)
            .execute(&mut *conn)
            .await
            .map_err(map_err)?;
            BayesScopeOutcome::Added
        }
    };
    add_tokens(conn, scope, hashes, label, now).await?;
    let (add_spam, add_ham) = if label == "spam" {
        (1i64, 0i64)
    } else {
        (0, 1)
    };
    let (take_spam, take_ham) = match (&outcome, other) {
        (BayesScopeOutcome::Corrected, "spam") => (1i64, 0i64),
        (BayesScopeOutcome::Corrected, _) => (0, 1),
        _ => (0, 0),
    };
    sqlx::query(
        "UPDATE spam_bayes_scope SET spam = GREATEST(spam + $2 - $3, 0), \
         ham = GREATEST(ham + $4 - $5, 0), last_trained = $6 WHERE id = $1",
    )
    .bind(scope)
    .bind(add_spam)
    .bind(take_spam)
    .bind(add_ham)
    .bind(take_ham)
    .bind(now)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(outcome)
}

async fn train(conn: &mut Conn, training: &BayesTraining) -> Result<BayesTrainOutcome> {
    if training.label != "spam" && training.label != "ham" {
        return Err(StoreError::Backend("a label is spam or ham".into()));
    }
    // Rule 3, first half: the row must still be pending.
    let feedback = match &training.feedback {
        Some(id) => {
            let row = sqlx::query(
                "SELECT account_id, email_id, state FROM spam_feedback WHERE id = $1 FOR UPDATE",
            )
            .bind(id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
            let Some(row) = row else {
                return Ok(BayesTrainOutcome::Stale);
            };
            let state: String = row.try_get("state").map_err(map_err)?;
            if state != FEEDBACK_PENDING {
                return Ok(BayesTrainOutcome::Stale);
            }
            let account: String = row.try_get("account_id").map_err(map_err)?;
            let email: i64 = row.try_get("email_id").map_err(map_err)?;
            Some((id.clone(), account, email))
        }
        None => None,
    };
    // Rule 1: the scopes, locked in sorted order.
    let mut order: Vec<usize> = (0..training.scopes.len()).collect();
    order.sort_by(|a, b| training.scopes[*a].cmp(&training.scopes[*b]));
    order.dedup_by(|a, b| training.scopes[*a] == training.scopes[*b]);
    let mut ids = vec![0i64; training.scopes.len()];
    for &at in &order {
        ids[at] = lock_scope(conn, &training.scopes[at], training.now).await?;
    }
    // Rule 3, second half: checked under the scope locks, so a later row
    // that another worker trained first is seen here.
    if let Some((id, account, email)) = &feedback {
        let later: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM spam_feedback \
             WHERE account_id = $1 AND email_id = $2 AND id > $3)",
        )
        .bind(account)
        .bind(email)
        .bind(id)
        .fetch_one(&mut *conn)
        .await
        .map_err(map_err)?;
        if later {
            sqlx::query("UPDATE spam_feedback SET state = $2, processed_at = $3 WHERE id = $1")
                .bind(id)
                .bind(FEEDBACK_SUPERSEDED)
                .bind(training.now)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
            return Ok(BayesTrainOutcome::Superseded);
        }
    }
    let mut hashes: Vec<i64> = training.hashes.iter().copied().map(signed).collect();
    hashes.sort_unstable();
    hashes.dedup();
    let packed = pack(&hashes.iter().copied().map(unsigned).collect::<Vec<_>>());
    let mut outcomes = vec![BayesScopeOutcome::Unchanged; training.scopes.len()];
    for &at in &order {
        outcomes[at] = train_scope(conn, ids[at], training, &hashes, &packed).await?;
    }
    // Scopes named twice share the first one's outcome.
    for at in 0..training.scopes.len() {
        if !order.contains(&at)
            && let Some(first) = order
                .iter()
                .find(|&&o| training.scopes[o] == training.scopes[at])
        {
            outcomes[at] = outcomes[*first].clone();
        }
    }
    if let Some((id, _, _)) = &feedback {
        // What the first scope (the user's) held before, for the listeners.
        let previous = match outcomes.first() {
            Some(BayesScopeOutcome::Corrected) => Some(if training.label == "spam" {
                "ham"
            } else {
                "spam"
            }),
            Some(BayesScopeOutcome::Unchanged) => Some(training.label.as_str()),
            _ => None,
        };
        sqlx::query(
            "UPDATE spam_feedback SET state = $2, previous = $3, processed_at = $4 WHERE id = $1",
        )
        .bind(id)
        .bind(FEEDBACK_TRAINED)
        .bind(previous)
        .bind(training.now)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    }
    Ok(BayesTrainOutcome::Trained(outcomes))
}

fn scope_stats(row: &PgRow) -> Result<BayesScopeStats> {
    let get_u = |name: &str| -> Result<u64> {
        Ok(row.try_get::<i64, _>(name).map_err(map_err)?.max(0) as u64)
    };
    Ok(BayesScopeStats {
        scope: BayesScopeKey {
            kind: row.try_get("kind").map_err(map_err)?,
            id: row.try_get("scope_id").map_err(map_err)?,
        },
        spam: get_u("spam")?,
        ham: get_u("ham")?,
        tokens: get_u("tokens")?,
        last_trained: row.try_get("last_trained").map_err(map_err)?,
    })
}

/// Is the error a deadlock or serialization failure worth one more try?
fn transient(error: &StoreError) -> bool {
    matches!(error, StoreError::Backend(text)
        if text.contains("deadlock detected") || text.contains("could not serialize"))
}

#[async_trait]
impl rp_store::BayesStore for PostgresStore {
    async fn bayes_token_key(&self) -> Result<Option<Vec<u8>>> {
        sqlx::query_scalar("SELECT token_key FROM spam_engine_settings WHERE id = 1")
            .fetch_optional(&self.pool)
            .await
            .map_err(map_err)
            .map(Option::flatten)
    }

    async fn bayes_totals(&self, scopes: &[BayesScopeKey]) -> Result<Vec<(u64, u64)>> {
        let (kinds, ids) = split(scopes);
        let rows = sqlx::query(
            "SELECT kind, scope_id, spam, ham FROM spam_bayes_scope \
             WHERE (kind, scope_id) IN (SELECT * FROM UNNEST($1::TEXT[], $2::TEXT[]))",
        )
        .bind(&kinds)
        .bind(&ids)
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)?;
        let mut out = vec![(0, 0); scopes.len()];
        for row in rows {
            let kind: String = row.try_get("kind").map_err(map_err)?;
            let id: String = row.try_get("scope_id").map_err(map_err)?;
            let spam: i64 = row.try_get("spam").map_err(map_err)?;
            let ham: i64 = row.try_get("ham").map_err(map_err)?;
            for (at, scope) in scopes.iter().enumerate() {
                if scope.kind == kind && scope.id == id {
                    out[at] = (spam.max(0) as u64, ham.max(0) as u64);
                }
            }
        }
        Ok(out)
    }

    async fn bayes_counts(
        &self,
        scopes: &[BayesScopeKey],
        hashes: &[u64],
    ) -> Result<Vec<BayesTokenCount>> {
        if scopes.is_empty() || hashes.is_empty() {
            return Ok(Vec::new());
        }
        let (kinds, ids) = split(scopes);
        let hashes: Vec<i64> = hashes.iter().copied().map(signed).collect();
        let rows = sqlx::query(
            "SELECT s.kind, s.scope_id, t.hash, t.spam, t.ham FROM spam_bayes_scope s \
             JOIN spam_token t ON t.scope = s.id \
             WHERE (s.kind, s.scope_id) IN (SELECT * FROM UNNEST($1::TEXT[], $2::TEXT[])) \
             AND t.hash = ANY($3)",
        )
        .bind(&kinds)
        .bind(&ids)
        .bind(&hashes)
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let kind: String = row.try_get("kind").map_err(map_err)?;
            let id: String = row.try_get("scope_id").map_err(map_err)?;
            let hash: i64 = row.try_get("hash").map_err(map_err)?;
            let spam: i32 = row.try_get("spam").map_err(map_err)?;
            let ham: i32 = row.try_get("ham").map_err(map_err)?;
            for (at, scope) in scopes.iter().enumerate() {
                if scope.kind == kind && scope.id == id {
                    out.push(BayesTokenCount {
                        scope: at,
                        hash: unsigned(hash),
                        spam: spam.max(0) as u32,
                        ham: ham.max(0) as u32,
                    });
                }
            }
        }
        Ok(out)
    }

    async fn bayes_train(&self, training: BayesTraining) -> Result<BayesTrainOutcome> {
        let mut attempt = 0;
        loop {
            let mut tx = self.pool.begin().await.map_err(map_err)?;
            match train(&mut tx, &training).await {
                Ok(outcome) => {
                    tx.commit().await.map_err(map_err)?;
                    return Ok(outcome);
                }
                Err(error) if transient(&error) && attempt < 3 => {
                    attempt += 1;
                    let _ = tx.rollback().await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn bayes_expire(&self, before: i64) -> Result<u64> {
        let scopes: Vec<i64> = sqlx::query_scalar("SELECT id FROM spam_bayes_scope ORDER BY id")
            .fetch_all(&self.pool)
            .await
            .map_err(map_err)?;
        let mut deleted = 0;
        for scope in scopes {
            loop {
                let mut tx = self.pool.begin().await.map_err(map_err)?;
                // Rule 1: the scope's lock, as a training takes it.
                let exists: Option<i64> =
                    sqlx::query_scalar("SELECT id FROM spam_bayes_scope WHERE id = $1 FOR UPDATE")
                        .bind(scope)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(map_err)?;
                if exists.is_none() {
                    break;
                }
                let n = sqlx::query(
                    "DELETE FROM spam_token WHERE scope = $1 AND hash IN \
                     (SELECT hash FROM spam_token WHERE scope = $1 AND last_seen < $2 LIMIT $3)",
                )
                .bind(scope)
                .bind(before)
                .bind(EXPIRE_CHUNK)
                .execute(&mut *tx)
                .await
                .map_err(map_err)?
                .rows_affected();
                sqlx::query("DELETE FROM spam_training WHERE scope = $1 AND updated_at < $2")
                    .bind(scope)
                    .bind(before)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_err)?;
                tx.commit().await.map_err(map_err)?;
                deleted += n;
                if n < EXPIRE_CHUNK as u64 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        }
        Ok(deleted)
    }

    async fn bayes_drop_orphans(&self) -> Result<u64> {
        Ok(sqlx::query(
            "DELETE FROM spam_bayes_scope s WHERE \
             (s.kind = 'user' AND NOT EXISTS (SELECT 1 FROM account a WHERE a.id = s.scope_id)) \
             OR (s.kind = 'domain' \
                 AND NOT EXISTS (SELECT 1 FROM domain d WHERE d.name = s.scope_id))",
        )
        .execute(&self.pool)
        .await
        .map_err(map_err)?
        .rows_affected())
    }

    async fn bayes_reset(&self, scope: Option<&BayesScopeKey>) -> Result<u64> {
        let mut tx = self.pool.begin().await.map_err(map_err)?;
        // Rule 1: the scopes' locks first, in the order a training takes
        // them (kind, then id), then the rows they own go with them (ON
        // DELETE CASCADE).
        let ids: Vec<i64> = match scope {
            Some(scope) => sqlx::query_scalar(
                "SELECT id FROM spam_bayes_scope WHERE kind = $1 AND scope_id = $2 FOR UPDATE",
            )
            .bind(&scope.kind)
            .bind(&scope.id)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_err)?,
            None => sqlx::query_scalar(
                "SELECT id FROM spam_bayes_scope ORDER BY kind, scope_id FOR UPDATE",
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(map_err)?,
        };
        let n = sqlx::query("DELETE FROM spam_bayes_scope WHERE id = ANY($1)")
            .bind(&ids)
            .execute(&mut *tx)
            .await
            .map_err(map_err)?
            .rows_affected();
        tx.commit().await.map_err(map_err)?;
        Ok(n)
    }

    async fn bayes_stats(&self, top: i64) -> Result<BayesStats> {
        let kinds = sqlx::query(
            "SELECT kind, COUNT(*) AS scopes, COALESCE(SUM(spam), 0)::BIGINT AS spam, \
             COALESCE(SUM(ham), 0)::BIGINT AS ham, MAX(last_trained) AS last_trained \
             FROM spam_bayes_scope GROUP BY kind ORDER BY kind",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)?
        .iter()
        .map(|row| {
            Ok(BayesKindStats {
                kind: row.try_get("kind").map_err(map_err)?,
                scopes: row.try_get::<i64, _>("scopes").map_err(map_err)?.max(0) as u64,
                spam: row.try_get::<i64, _>("spam").map_err(map_err)?.max(0) as u64,
                ham: row.try_get::<i64, _>("ham").map_err(map_err)?.max(0) as u64,
                last_trained: row.try_get("last_trained").map_err(map_err)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
        let top = sqlx::query(
            "SELECT s.kind, s.scope_id, s.spam, s.ham, s.last_trained, \
             (SELECT COUNT(*) FROM spam_token t WHERE t.scope = s.id) AS tokens \
             FROM spam_bayes_scope s ORDER BY s.spam + s.ham DESC, s.kind, s.scope_id LIMIT $1",
        )
        .bind(top.clamp(1, 1000))
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)?
        .iter()
        .map(scope_stats)
        .collect::<Result<Vec<_>>>()?;
        let tokens: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM spam_token")
            .fetch_one(&self.pool)
            .await
            .map_err(map_err)?;
        let pending: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM spam_feedback WHERE state IN ('pending', 'trained')",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(map_err)?;
        Ok(BayesStats {
            kinds,
            top,
            tokens: tokens.max(0) as u64,
            pending_feedback: pending.max(0) as u64,
        })
    }

    async fn bayes_scope_stats(&self, scope: &BayesScopeKey) -> Result<Option<BayesScopeStats>> {
        sqlx::query(
            "SELECT s.kind, s.scope_id, s.spam, s.ham, s.last_trained, \
             (SELECT COUNT(*) FROM spam_token t WHERE t.scope = s.id) AS tokens \
             FROM spam_bayes_scope s WHERE s.kind = $1 AND s.scope_id = $2",
        )
        .bind(&scope.kind)
        .bind(&scope.id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_err)?
        .map(|row| scope_stats(&row))
        .transpose()
    }

    async fn add_spam_feedback(&self, rows: Vec<SpamFeedbackRecord>) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
        let accounts: Vec<String> = rows.iter().map(|r| r.account.to_string()).collect();
        let emails: Vec<i64> = rows.iter().map(|r| r.email).collect();
        let labels: Vec<String> = rows.iter().map(|r| r.label.clone()).collect();
        let sources: Vec<String> = rows.iter().map(|r| r.source.clone()).collect();
        let roles: Vec<Option<String>> = rows.iter().map(|r| r.mailbox_role.clone()).collect();
        let created: Vec<i64> = rows.iter().map(|r| r.created_at).collect();
        sqlx::query(
            "INSERT INTO spam_feedback (id, account_id, email_id, label, source, mailbox_role, \
             created_at, state) \
             SELECT id, account_id, email_id, label, source, mailbox_role, created_at, $8 \
             FROM UNNEST($1::TEXT[], $2::TEXT[], $3::BIGINT[], $4::TEXT[], $5::TEXT[], \
             $6::TEXT[], $7::BIGINT[]) \
             AS r(id, account_id, email_id, label, source, mailbox_role, created_at)",
        )
        .bind(&ids)
        .bind(&accounts)
        .bind(&emails)
        .bind(&labels)
        .bind(&sources)
        .bind(&roles)
        .bind(&created)
        .bind(FEEDBACK_PENDING)
        .execute(&self.pool)
        .await
        .map_err(map_err)?;
        Ok(())
    }

    async fn open_spam_feedback(&self, limit: i64) -> Result<Vec<SpamFeedbackRecord>> {
        let sql = format!(
            "SELECT {FEEDBACK_COLUMNS} FROM spam_feedback \
             WHERE state IN ('{FEEDBACK_PENDING}', '{FEEDBACK_TRAINED}') ORDER BY id LIMIT $1"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(limit.clamp(1, 10_000))
            .fetch_all(&self.pool)
            .await
            .map_err(map_err)?
            .iter()
            .map(feedback_row)
            .collect()
    }

    async fn spam_feedback_row(&self, id: &str) -> Result<Option<SpamFeedbackRecord>> {
        let sql = format!("SELECT {FEEDBACK_COLUMNS} FROM spam_feedback WHERE id = $1");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_err)?
            .map(|row| feedback_row(&row))
            .transpose()
    }

    async fn set_spam_feedback_state(
        &self,
        id: &str,
        from: &str,
        to: &str,
        error: Option<&str>,
        now: i64,
    ) -> Result<bool> {
        Ok(sqlx::query(
            "UPDATE spam_feedback SET state = $3, error = COALESCE($4, error), \
             processed_at = COALESCE(processed_at, $5) WHERE id = $1 AND state = $2",
        )
        .bind(id)
        .bind(from)
        .bind(to)
        .bind(error)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(map_err)?
        .rows_affected()
            > 0)
    }

    async fn spam_feedback_failed(
        &self,
        id: &str,
        error: &str,
        max_attempts: i32,
        now: i64,
    ) -> Result<bool> {
        Ok(sqlx::query(
            "UPDATE spam_feedback SET attempts = attempts + 1, error = $2, \
             state = CASE WHEN attempts + 1 >= $3 THEN $4 ELSE state END, \
             processed_at = CASE WHEN attempts + 1 >= $3 THEN $5 ELSE processed_at END \
             WHERE id = $1 AND state IN ($6, $7)",
        )
        .bind(id)
        .bind(error)
        .bind(max_attempts)
        .bind(FEEDBACK_FAILED)
        .bind(now)
        .bind(FEEDBACK_PENDING)
        .bind(FEEDBACK_TRAINED)
        .execute(&self.pool)
        .await
        .map_err(map_err)?
        .rows_affected()
            > 0)
    }

    async fn finish_spam_feedback(
        &self,
        id: &str,
        retries: Vec<SpamTellRetry>,
        now: i64,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await.map_err(map_err)?;
        let row = sqlx::query(
            "UPDATE spam_feedback SET state = $2, processed_at = COALESCE(processed_at, $4) \
             WHERE id = $1 AND state = $3 RETURNING account_id, email_id",
        )
        .bind(id)
        .bind(FEEDBACK_DONE)
        .bind(FEEDBACK_TRAINED)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_err)?;
        let Some(row) = row else {
            return Ok(false);
        };
        let account: String = row.try_get("account_id").map_err(map_err)?;
        let email: i64 = row.try_get("email_id").map_err(map_err)?;
        // This row supersedes what earlier rows of the email had still to
        // tell.
        sqlx::query(
            "DELETE FROM spam_feedback_tell t USING spam_feedback f \
             WHERE t.feedback_id = f.id AND f.account_id = $1 AND f.email_id = $2 AND f.id < $3",
        )
        .bind(&account)
        .bind(email)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(map_err)?;
        // A row is finished once (it was `trained` until now), so it has
        // no records yet.
        if !retries.is_empty() {
            let listeners: Vec<String> = retries.iter().map(|r| r.listener.clone()).collect();
            let errors: Vec<String> = retries.iter().map(|r| r.error.clone()).collect();
            let next: Vec<i64> = retries.iter().map(|r| r.next_try).collect();
            let stalled: Vec<bool> = retries.iter().map(|r| r.stalled).collect();
            // A listener that answered "not yet" spent no try: its record
            // starts as one stall.
            sqlx::query(
                "INSERT INTO spam_feedback_tell \
                   (feedback_id, listener, attempts, stalls, next_try, error) \
                 SELECT $1, l, CASE WHEN s THEN 0 ELSE 1 END, CASE WHEN s THEN 1 ELSE 0 END, n, e \
                 FROM UNNEST($2::TEXT[], $3::BIGINT[], $4::TEXT[], $5::BOOL[]) AS r(l, n, e, s)",
            )
            .bind(id)
            .bind(&listeners)
            .bind(&next)
            .bind(&errors)
            .bind(&stalled)
            .execute(&mut *tx)
            .await
            .map_err(map_err)?;
        }
        tx.commit().await.map_err(map_err)?;
        Ok(true)
    }

    async fn due_spam_tells(&self, now: i64, limit: i64) -> Result<Vec<SpamTellDue>> {
        let columns: String = FEEDBACK_COLUMNS
            .split(", ")
            .map(|c| format!("f.{}", c.trim()))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT {columns}, t.listener, t.attempts AS tell_attempts, t.stalls, t.next_try FROM spam_feedback_tell t \
             JOIN spam_feedback f ON f.id = t.feedback_id \
             WHERE t.next_try <= $1 ORDER BY t.next_try, t.feedback_id, t.listener LIMIT $2"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(now)
            .bind(limit.clamp(1, 1000))
            .fetch_all(&self.pool)
            .await
            .map_err(map_err)?
            .iter()
            .map(|row| {
                Ok(SpamTellDue {
                    feedback: feedback_row(row)?,
                    listener: row.try_get("listener").map_err(map_err)?,
                    attempts: row.try_get("tell_attempts").map_err(map_err)?,
                    stalls: row.try_get("stalls").map_err(map_err)?,
                    next_try: row.try_get("next_try").map_err(map_err)?,
                })
            })
            .collect()
    }

    async fn settle_spam_tell(
        &self,
        id: &str,
        listener: &str,
        outcome: SpamTellOutcome,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(map_err)?;
        let (retold, given_up) = match &outcome {
            SpamTellOutcome::Again {
                attempts,
                stalls,
                next_try,
                error,
            } => {
                sqlx::query(
                    "UPDATE spam_feedback_tell SET attempts = $3, stalls = $4, next_try = $5, \
                     error = $6 WHERE feedback_id = $1 AND listener = $2",
                )
                .bind(id)
                .bind(listener)
                .bind(attempts)
                .bind(stalls)
                .bind(next_try)
                .bind(error)
                .execute(&mut *tx)
                .await
                .map_err(map_err)?;
                (0, 0)
            }
            other => {
                let gone = sqlx::query(
                    "DELETE FROM spam_feedback_tell WHERE feedback_id = $1 AND listener = $2",
                )
                .bind(id)
                .bind(listener)
                .execute(&mut *tx)
                .await
                .map_err(map_err)?
                .rows_affected();
                match (other, gone > 0) {
                    (SpamTellOutcome::Told, true) => (1i64, 0i64),
                    (SpamTellOutcome::GivenUp, true) => (0, 1),
                    _ => (0, 0),
                }
            }
        };
        if retold + given_up > 0 {
            sqlx::query(
                "INSERT INTO spam_learner_count (listener, retold, given_up) VALUES ($1, $2, $3) \
                 ON CONFLICT (listener) DO UPDATE SET \
                 retold = spam_learner_count.retold + EXCLUDED.retold, \
                 given_up = spam_learner_count.given_up + EXCLUDED.given_up",
            )
            .bind(listener)
            .bind(retold)
            .bind(given_up)
            .execute(&mut *tx)
            .await
            .map_err(map_err)?;
        }
        tx.commit().await.map_err(map_err)?;
        Ok(())
    }

    async fn spam_learner_stats(&self) -> Result<Vec<SpamLearnerStats>> {
        sqlx::query(
            "SELECT COALESCE(c.listener, t.listener) AS listener, \
             COALESCE(t.retrying, 0) AS retrying, COALESCE(t.stalled, 0) AS stalled, \
             COALESCE(c.retold, 0) AS retold, COALESCE(c.given_up, 0) AS given_up \
             FROM spam_learner_count c FULL JOIN \
             (SELECT listener, COUNT(*) AS retrying, COUNT(*) FILTER (WHERE stalls > 0) AS stalled \
              FROM spam_feedback_tell GROUP BY listener) t ON t.listener = c.listener \
             ORDER BY 1",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)?
        .iter()
        .map(|row| {
            let n = |name: &str| -> Result<u64> {
                Ok(row.try_get::<i64, _>(name).map_err(map_err)?.max(0) as u64)
            };
            Ok(SpamLearnerStats {
                listener: row.try_get("listener").map_err(map_err)?,
                retrying: n("retrying")?,
                stalled: n("stalled")?,
                retold: n("retold")?,
                given_up: n("given_up")?,
            })
        })
        .collect()
    }

    async fn spam_feedback_learned_since(&self, account: AccountId, since: i64) -> Result<u64> {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM spam_feedback WHERE account_id = $1 \
             AND state IN ($2, $3) AND processed_at >= $4",
        )
        .bind(account.to_string())
        .bind(FEEDBACK_TRAINED)
        .bind(FEEDBACK_DONE)
        .bind(since)
        .fetch_one(&self.pool)
        .await
        .map_err(map_err)?;
        Ok(n.max(0) as u64)
    }

    async fn purge_spam_feedback(&self, before: i64) -> Result<u64> {
        Ok(sqlx::query(
            "DELETE FROM spam_feedback WHERE created_at < $1 \
             AND state NOT IN ('pending', 'trained')",
        )
        .bind(before)
        .execute(&self.pool)
        .await
        .map_err(map_err)?
        .rows_affected())
    }

    async fn claim_spam_job_of(
        &self,
        kinds: &[&str],
        owner: &str,
        now: i64,
        lease_until: i64,
    ) -> Result<Option<SpamJobRecord>> {
        let kinds: Vec<String> = kinds.iter().map(|k| (*k).to_owned()).collect();
        let sql = format!(
            "UPDATE spam_job SET state = '{JOB_RUNNING}', owner = $1, lease_until = $2, \
             updated_at = $3 \
             WHERE id = (SELECT id FROM spam_job WHERE kind = ANY($4) \
                 AND (state = '{JOB_QUEUED}' OR (state = '{JOB_RUNNING}' AND lease_until < $3)) \
                 ORDER BY created_at, id LIMIT 1 FOR UPDATE SKIP LOCKED) \
             RETURNING {JOB_COLUMNS}"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(owner)
            .bind(lease_until)
            .bind(now)
            .bind(&kinds)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_err)?
            .map(|row| job_row(&row))
            .transpose()
    }

    async fn fail_abandoned_spam_jobs(&self, kinds: &[&str], now: i64, error: &str) -> Result<u64> {
        let kinds: Vec<String> = kinds.iter().map(|k| (*k).to_owned()).collect();
        let sql = format!(
            "UPDATE spam_job SET state = '{JOB_FAILED}', error = $1, updated_at = $2, \
             lease_until = NULL \
             WHERE kind = ANY($3) AND state = '{JOB_RUNNING}' AND lease_until < $2"
        );
        Ok(sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(error)
            .bind(now)
            .bind(&kinds)
            .execute(&self.pool)
            .await
            .map_err(map_err)?
            .rows_affected())
    }

    async fn bayes_mailbox_page(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        after: Uid,
        limit: i64,
    ) -> Result<Vec<BayesMailboxMessage>> {
        sqlx::query(
            "SELECT m.uid, m.email_id, e.blob_hash FROM mailbox_message m JOIN email e \
             ON e.account_id = m.account_id AND e.id = m.email_id \
             WHERE m.account_id = $1 AND m.mailbox_id = $2 AND m.uid > $3 \
             ORDER BY m.uid LIMIT $4",
        )
        .bind(account.to_string())
        .bind(mailbox)
        .bind(i64::from(after))
        .bind(limit.clamp(1, 10_000))
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)?
        .iter()
        .map(|row| {
            let uid: i64 = row.try_get("uid").map_err(map_err)?;
            Ok(BayesMailboxMessage {
                uid: Uid::try_from(uid).unwrap_or(Uid::MAX),
                email: row.try_get("email_id").map_err(map_err)?,
                blob_hash: BlobHash(row.try_get("blob_hash").map_err(map_err)?),
            })
        })
        .collect()
    }
}
