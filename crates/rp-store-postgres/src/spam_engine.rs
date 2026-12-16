//! The SQL behind [`rp_store::SpamEngineStore`] (docs/spam-engine.md 9):
//! settings, policies, quarantine, disagreements and jobs.

use crate::{PostgresStore, map_err};
use async_trait::async_trait;
use rp_core::{AccountId, BlobHash};
use rp_store::spam::{JOB_CANCELLED, JOB_QUEUED, JOB_RUNNING, JOB_TRAIN_MODEL};
use rp_store::{
    DisagreementRecord, QuarantineQuery, QuarantineRecord, Result, SpamEngineStore, SpamJobRecord,
    SpamPolicyRecord, SpamSettingsRecord, StoreError,
};
use sqlx::Row;
use sqlx::postgres::PgRow;

type Conn = sqlx::PgConnection;

async fn bump(conn: &mut Conn) -> Result<()> {
    sqlx::query("UPDATE antispam_settings SET revision = revision + 1 WHERE id = 1")
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    Ok(())
}

fn parse_uuid<T: std::str::FromStr>(text: &str) -> Result<T> {
    text.parse()
        .map_err(|_| StoreError::Backend("malformed id".into()))
}

fn quarantine_row(row: &PgRow) -> Result<QuarantineRecord> {
    let get_s = |name: &str| row.try_get::<String, _>(name).map_err(map_err);
    Ok(QuarantineRecord {
        id: get_s("id")?,
        org: parse_uuid(&get_s("org_id")?)?,
        account: parse_uuid(&get_s("account_id")?)?,
        rcpt: get_s("rcpt")?,
        rcpt_domain: get_s("rcpt_domain")?,
        sender: get_s("sender")?,
        subject: row.try_get("subject").map_err(map_err)?,
        score: row.try_get("score").map_err(map_err)?,
        reason: get_s("reason")?,
        trace_id: row.try_get("trace_id").map_err(map_err)?,
        blob_hash: BlobHash(get_s("blob_hash")?),
        size: row.try_get("size").map_err(map_err)?,
        created_at: row.try_get("created_at").map_err(map_err)?,
        expires_at: row.try_get("expires_at").map_err(map_err)?,
        state: get_s("state")?,
    })
}

const QUARANTINE_COLUMNS: &str = "id, org_id, account_id, rcpt, rcpt_domain, sender, subject, \
     score, reason, trace_id, blob_hash, size, created_at, expires_at, state";

fn disagreement_row(row: &PgRow) -> Result<DisagreementRecord> {
    Ok(DisagreementRecord {
        id: row.try_get("id").map_err(map_err)?,
        trace_id: row.try_get("trace_id").map_err(map_err)?,
        occurred_at: row.try_get("occurred_at").map_err(map_err)?,
        sender: row.try_get("sender").map_err(map_err)?,
        subject: row.try_get("subject").map_err(map_err)?,
        native: row.try_get("native").map_err(map_err)?,
        rspamd: row.try_get("rspamd").map_err(map_err)?,
        native_score: row.try_get("native_score").map_err(map_err)?,
        rspamd_score: row.try_get("rspamd_score").map_err(map_err)?,
        primary: row.try_get("primary_engine").map_err(map_err)?,
        detail: row.try_get("detail").map_err(map_err)?,
    })
}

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

fn policy_row(row: &PgRow, key: &str) -> Result<SpamPolicyRecord> {
    Ok(SpamPolicyRecord {
        key: row.try_get(key).map_err(map_err)?,
        document: row.try_get("document").map_err(map_err)?,
        updated_at: row.try_get("updated_at").map_err(map_err)?,
    })
}

#[async_trait]
impl SpamEngineStore for PostgresStore {
    async fn spam_settings(&self) -> Result<SpamSettingsRecord> {
        let row = sqlx::query(
            "SELECT document, version, updated_at FROM spam_engine_settings WHERE id = 1",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(map_err)?;
        Ok(SpamSettingsRecord {
            document: row.try_get("document").map_err(map_err)?,
            version: row.try_get("version").map_err(map_err)?,
            updated_at: row.try_get("updated_at").map_err(map_err)?,
        })
    }

    async fn save_spam_settings(
        &self,
        document: &str,
        expected_version: i64,
        now: i64,
    ) -> Result<Option<i64>> {
        let document = document.to_owned();
        write!(self, |c| async move {
            let version: Option<i64> = sqlx::query_scalar(
                "UPDATE spam_engine_settings SET document = $1, version = version + 1, \
                 updated_at = $2 WHERE id = 1 AND version = $3 RETURNING version",
            )
            .bind(&document)
            .bind(now)
            .bind(expected_version)
            .fetch_optional(&mut *c)
            .await
            .map_err(map_err)?;
            if version.is_some() {
                bump(c).await?;
            }
            Ok::<_, StoreError>(version)
        })
    }

    async fn spam_token_key(&self, candidate: &[u8]) -> Result<Vec<u8>> {
        let key: Vec<u8> = sqlx::query_scalar(
            "UPDATE spam_engine_settings SET token_key = COALESCE(token_key, $1) \
             WHERE id = 1 RETURNING token_key",
        )
        .bind(candidate)
        .fetch_one(&self.pool)
        .await
        .map_err(map_err)?;
        Ok(key)
    }

    async fn spam_domain_policies(&self) -> Result<Vec<SpamPolicyRecord>> {
        sqlx::query("SELECT domain, document, updated_at FROM spam_domain_policy ORDER BY domain")
            .fetch_all(&self.pool)
            .await
            .map_err(map_err)?
            .iter()
            .map(|row| policy_row(row, "domain"))
            .collect()
    }

    async fn spam_domain_policy(&self, domain: &str) -> Result<Option<SpamPolicyRecord>> {
        sqlx::query("SELECT domain, document, updated_at FROM spam_domain_policy WHERE domain = $1")
            .bind(domain)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_err)?
            .map(|row| policy_row(&row, "domain"))
            .transpose()
    }

    async fn put_spam_domain_policy(&self, domain: &str, document: &str, now: i64) -> Result<()> {
        let (domain, document) = (domain.to_owned(), document.to_owned());
        write!(self, |c| async move {
            sqlx::query(
                "INSERT INTO spam_domain_policy (domain, document, updated_at) VALUES ($1, $2, $3) \
                 ON CONFLICT (domain) DO UPDATE SET document = $2, updated_at = $3",
            )
            .bind(&domain)
            .bind(&document)
            .bind(now)
            .execute(&mut *c)
            .await
            .map_err(map_err)?;
            bump(c).await
        })
    }

    async fn delete_spam_domain_policy(&self, domain: &str) -> Result<bool> {
        let domain = domain.to_owned();
        write!(self, |c| async move {
            let deleted = sqlx::query("DELETE FROM spam_domain_policy WHERE domain = $1")
                .bind(&domain)
                .execute(&mut *c)
                .await
                .map_err(map_err)?
                .rows_affected()
                > 0;
            if deleted {
                bump(c).await?;
            }
            Ok::<_, StoreError>(deleted)
        })
    }

    async fn spam_user_preferences(&self, accounts: &[AccountId]) -> Result<Vec<SpamPolicyRecord>> {
        let ids: Vec<String> = accounts.iter().map(ToString::to_string).collect();
        sqlx::query(
            "SELECT account_id, document, updated_at FROM spam_user_pref \
             WHERE account_id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)?
        .iter()
        .map(|row| policy_row(row, "account_id"))
        .collect()
    }

    async fn put_spam_user_preference(
        &self,
        account: AccountId,
        document: &str,
        now: i64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO spam_user_pref (account_id, document, updated_at) \
             SELECT $1, $2, $3 WHERE EXISTS (SELECT 1 FROM account WHERE id = $1) \
             ON CONFLICT (account_id) DO UPDATE SET document = $2, updated_at = $3",
        )
        .bind(account.to_string())
        .bind(document)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(map_err)
        .and_then(|done| {
            if done.rows_affected() == 0 {
                Err(StoreError::NotFound("account"))
            } else {
                Ok(())
            }
        })
    }

    async fn add_quarantine(&self, entry: QuarantineRecord) -> Result<()> {
        write!(self, |c| async move {
            sqlx::query(
                "INSERT INTO blob (org_id, hash, size, refs, codec, gc_after) \
                 VALUES ($1, $2, $3, 1, 'raw', NULL) ON CONFLICT (org_id, hash) \
                 DO UPDATE SET refs = blob.refs + 1, gc_after = NULL",
            )
            .bind(entry.org.to_string())
            .bind(&entry.blob_hash.0)
            .bind(entry.size)
            .execute(&mut *c)
            .await
            .map_err(map_err)?;
            sqlx::query(
                "INSERT INTO spam_quarantine (id, org_id, account_id, rcpt, rcpt_domain, sender, \
                 subject, score, reason, trace_id, blob_hash, size, created_at, expires_at, state) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
            )
            .bind(&entry.id)
            .bind(entry.org.to_string())
            .bind(entry.account.to_string())
            .bind(&entry.rcpt)
            .bind(&entry.rcpt_domain)
            .bind(&entry.sender)
            .bind(&entry.subject)
            .bind(entry.score)
            .bind(&entry.reason)
            .bind(&entry.trace_id)
            .bind(&entry.blob_hash.0)
            .bind(entry.size)
            .bind(entry.created_at)
            .bind(entry.expires_at)
            .bind(&entry.state)
            .execute(&mut *c)
            .await
            .map_err(map_err)?;
            Ok::<_, StoreError>(())
        })
    }

    async fn quarantine(&self, query: QuarantineQuery) -> Result<Vec<QuarantineRecord>> {
        let (before_at, before_id) = query.before.unwrap_or((i64::MAX, String::new()));
        let sql = format!(
            "SELECT {QUARANTINE_COLUMNS} FROM spam_quarantine \
             WHERE ($1::TEXT[] IS NULL OR rcpt_domain = ANY($1)) \
             AND ($2::TEXT IS NULL OR account_id = $2) \
             AND (created_at < $3 OR (created_at = $3 AND ($4 = '' OR id < $4))) \
             ORDER BY created_at DESC, id DESC LIMIT $5"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(query.domains)
            .bind(query.account.map(|a| a.to_string()))
            .bind(before_at)
            .bind(before_id)
            .bind(query.limit.clamp(1, 1000))
            .fetch_all(&self.pool)
            .await
            .map_err(map_err)?
            .iter()
            .map(quarantine_row)
            .collect()
    }

    async fn quarantine_entry(&self, id: &str) -> Result<Option<QuarantineRecord>> {
        let sql = format!("SELECT {QUARANTINE_COLUMNS} FROM spam_quarantine WHERE id = $1");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_err)?
            .map(|row| quarantine_row(&row))
            .transpose()
    }

    async fn claim_quarantine_release(
        &self,
        id: &str,
        now: i64,
        stale_before: i64,
    ) -> Result<Option<QuarantineRecord>> {
        let sql = format!(
            "UPDATE spam_quarantine SET state = 'releasing', released_at = $2 \
             WHERE id = $1 AND (state = 'held' OR (state = 'releasing' AND released_at < $3)) \
             RETURNING {QUARANTINE_COLUMNS}"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .bind(now)
            .bind(stale_before)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_err)?
            .map(|row| quarantine_row(&row))
            .transpose()
    }

    async fn take_quarantine(
        &self,
        id: &str,
        claimed_at: Option<i64>,
        stale_before: i64,
        now: i64,
    ) -> Result<Option<QuarantineRecord>> {
        let id = id.to_owned();
        write!(self, |c| async move {
            let sql = format!(
                "DELETE FROM spam_quarantine WHERE id = $1 AND CASE WHEN $2::BIGINT IS NULL \
                 THEN state = 'held' OR (state = 'releasing' AND released_at < $3) \
                 ELSE state = 'releasing' AND released_at = $2 END \
                 RETURNING {QUARANTINE_COLUMNS}"
            );
            let Some(row) = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(&id)
                .bind(claimed_at)
                .bind(stale_before)
                .fetch_optional(&mut *c)
                .await
                .map_err(map_err)?
            else {
                return Ok(None);
            };
            let entry = quarantine_row(&row)?;
            // As for an expunged email: the blob is only marked.
            sqlx::query(
                "UPDATE blob SET refs = refs - 1, gc_after = CASE \
                 WHEN refs - 1 <= 0 THEN $1 ELSE gc_after END \
                 WHERE org_id = $2 AND hash = $3",
            )
            .bind(now)
            .bind(entry.org.to_string())
            .bind(&entry.blob_hash.0)
            .execute(&mut *c)
            .await
            .map_err(map_err)?;
            Ok::<_, StoreError>(Some(entry))
        })
    }

    async fn expired_quarantine(&self, now: i64, limit: i64) -> Result<Vec<String>> {
        sqlx::query_scalar(
            "SELECT id FROM spam_quarantine WHERE expires_at <= $1 ORDER BY expires_at LIMIT $2",
        )
        .bind(now)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)
    }

    async fn add_disagreement(&self, record: DisagreementRecord) -> Result<()> {
        sqlx::query(
            "INSERT INTO spam_disagreement (id, trace_id, occurred_at, sender, subject, native, \
             rspamd, native_score, rspamd_score, primary_engine, detail) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&record.id)
        .bind(&record.trace_id)
        .bind(record.occurred_at)
        .bind(&record.sender)
        .bind(&record.subject)
        .bind(&record.native)
        .bind(&record.rspamd)
        .bind(record.native_score)
        .bind(record.rspamd_score)
        .bind(&record.primary)
        .bind(&record.detail)
        .execute(&self.pool)
        .await
        .map_err(map_err)?;
        Ok(())
    }

    async fn disagreements(
        &self,
        before: Option<(i64, String)>,
        limit: i64,
    ) -> Result<Vec<DisagreementRecord>> {
        let (at, id) = before.unwrap_or((i64::MAX, String::new()));
        sqlx::query(
            "SELECT id, trace_id, occurred_at, sender, subject, native, rspamd, native_score, \
             rspamd_score, primary_engine, detail FROM spam_disagreement \
             WHERE occurred_at < $1 OR (occurred_at = $1 AND ($2 = '' OR id < $2)) \
             ORDER BY occurred_at DESC, id DESC LIMIT $3",
        )
        .bind(at)
        .bind(id)
        .bind(limit.clamp(1, 1000))
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)?
        .iter()
        .map(disagreement_row)
        .collect()
    }

    async fn purge_disagreements(&self, before: i64) -> Result<u64> {
        Ok(
            sqlx::query("DELETE FROM spam_disagreement WHERE occurred_at < $1")
                .bind(before)
                .execute(&self.pool)
                .await
                .map_err(map_err)?
                .rows_affected(),
        )
    }

    async fn create_spam_job(&self, job: SpamJobRecord) -> Result<()> {
        sqlx::query(
            "INSERT INTO spam_job (id, kind, state, params, progress, error, created_by, \
             created_at, updated_at, owner, lease_until) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&job.id)
        .bind(&job.kind)
        .bind(&job.state)
        .bind(&job.params)
        .bind(&job.progress)
        .bind(&job.error)
        .bind(&job.created_by)
        .bind(job.created_at)
        .bind(job.updated_at)
        .bind(&job.owner)
        .bind(job.lease_until)
        .execute(&self.pool)
        .await
        .map_err(map_err)?;
        Ok(())
    }

    async fn spam_job(&self, id: &str) -> Result<Option<SpamJobRecord>> {
        let sql = format!("SELECT {JOB_COLUMNS} FROM spam_job WHERE id = $1");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_err)?
            .map(|row| job_row(&row))
            .transpose()
    }

    async fn spam_jobs(&self, limit: i64) -> Result<Vec<SpamJobRecord>> {
        let sql = format!(
            "SELECT {JOB_COLUMNS} FROM spam_job ORDER BY created_at DESC, id DESC LIMIT $1"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(limit.clamp(1, 1000))
            .fetch_all(&self.pool)
            .await
            .map_err(map_err)?
            .iter()
            .map(job_row)
            .collect()
    }

    async fn claim_spam_job(
        &self,
        owner: &str,
        now: i64,
        lease_until: i64,
    ) -> Result<Option<SpamJobRecord>> {
        let sql = format!(
            "UPDATE spam_job SET state = '{JOB_RUNNING}', owner = $1, lease_until = $2, updated_at = $3 \
             WHERE id = (SELECT id FROM spam_job WHERE kind <> '{JOB_TRAIN_MODEL}' AND \
                 (state = '{JOB_QUEUED}' OR (state = '{JOB_RUNNING}' AND lease_until < $3)) \
                 ORDER BY created_at, id LIMIT 1 FOR UPDATE SKIP LOCKED) \
             RETURNING {JOB_COLUMNS}"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(owner)
            .bind(lease_until)
            .bind(now)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_err)?
            .map(|row| job_row(&row))
            .transpose()
    }

    async fn update_spam_job(
        &self,
        id: &str,
        owner: &str,
        progress: &str,
        lease_until: i64,
        now: i64,
    ) -> Result<bool> {
        let sql = format!(
            "UPDATE spam_job SET progress = $1, lease_until = $2, updated_at = $3 \
             WHERE id = $4 AND owner = $5 AND state = '{JOB_RUNNING}'"
        );
        Ok(sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(progress)
            .bind(lease_until)
            .bind(now)
            .bind(id)
            .bind(owner)
            .execute(&self.pool)
            .await
            .map_err(map_err)?
            .rows_affected()
            > 0)
    }

    async fn finish_spam_job(
        &self,
        id: &str,
        owner: &str,
        state: &str,
        progress: &str,
        error: Option<&str>,
        now: i64,
    ) -> Result<bool> {
        let sql = format!(
            "UPDATE spam_job SET state = $1, progress = $2, error = $3, updated_at = $4, \
             lease_until = NULL WHERE id = $5 AND owner = $6 AND state = '{JOB_RUNNING}'"
        );
        Ok(sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(state)
            .bind(progress)
            .bind(error)
            .bind(now)
            .bind(id)
            .bind(owner)
            .execute(&self.pool)
            .await
            .map_err(map_err)?
            .rows_affected()
            > 0)
    }

    async fn cancel_spam_job(&self, id: &str, now: i64) -> Result<bool> {
        let sql = format!(
            "UPDATE spam_job SET state = '{JOB_CANCELLED}', updated_at = $1, lease_until = NULL \
             WHERE id = $2 AND state IN ('{JOB_QUEUED}', '{JOB_RUNNING}')"
        );
        Ok(sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(now)
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_err)?
            .rows_affected()
            > 0)
    }
}
