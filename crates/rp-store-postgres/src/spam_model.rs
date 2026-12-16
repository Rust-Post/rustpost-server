//! The SQL behind [`rp_store::ModelStore`] (docs/spam-engine.md 9): model
//! versions, their activation, the corpus and training jobs. Lane E.
//!
//! Activations are serialized by the lock on the `antispam_settings` row,
//! the row whose revision they bump: an activation reads the active
//! version only after it holds that lock, so a guard it checks cannot be
//! changed under it.

use crate::{PostgresStore, map_err};
use async_trait::async_trait;
use rp_store::spam::{
    Activation, ActiveGuard, CorpusCounts, CorpusCursor, CorpusSample, JOB_DONE, JOB_FAILED,
    JOB_QUEUED, JOB_RUNNING, JOB_TRAIN_MODEL, JobFence, ModelRecord, NewModel,
};
use rp_store::{Result, SpamJobRecord, StoreError};
use sqlx::Row;
use sqlx::postgres::PgRow;

type Conn = sqlx::PgConnection;

const MODEL_COLUMNS: &str = "id, version, created_at, dimension_bits, feature_space, \
     metrics, samples, active, activated_at, activation, created_by";

const JOB_COLUMNS: &str = "id, kind, state, params, progress, error, created_by, created_at, \
     updated_at, owner, lease_until";

fn model_row(row: &PgRow) -> Result<ModelRecord> {
    Ok(ModelRecord {
        id: row.try_get("id").map_err(map_err)?,
        version: row.try_get("version").map_err(map_err)?,
        created_at: row.try_get("created_at").map_err(map_err)?,
        dimension_bits: i64::from(row.try_get::<i16, _>("dimension_bits").map_err(map_err)?),
        feature_space: row.try_get("feature_space").map_err(map_err)?,
        metrics: row.try_get("metrics").map_err(map_err)?,
        samples: row.try_get("samples").map_err(map_err)?,
        active: row.try_get("active").map_err(map_err)?,
        activated_at: row.try_get("activated_at").map_err(map_err)?,
        activation: row.try_get("activation").map_err(map_err)?,
        created_by: row.try_get("created_by").map_err(map_err)?,
    })
}

fn sample_row(row: &PgRow) -> Result<CorpusSample> {
    let org: Option<String> = row.try_get("org_id").map_err(map_err)?;
    let account: Option<String> = row.try_get("account_id").map_err(map_err)?;
    Ok(CorpusSample {
        digest: row.try_get("digest").map_err(map_err)?,
        label: row.try_get("label").map_err(map_err)?,
        source: row.try_get("source").map_err(map_err)?,
        feature_space: row.try_get("feature_space").map_err(map_err)?,
        features: row.try_get("features").map_err(map_err)?,
        org: org
            .map(|o| {
                o.parse()
                    .map_err(|_| StoreError::Backend("malformed org id".into()))
            })
            .transpose()?,
        account: account
            .map(|a| {
                a.parse()
                    .map_err(|_| StoreError::Backend("malformed account id".into()))
            })
            .transpose()?,
        created_at: row.try_get("created_at").map_err(map_err)?,
        label_order: row.try_get("label_order").map_err(map_err)?,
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

/// Whether `fence`'s job is no longer running for its owner. Locks the
/// job's row until the transaction ends, so a cancellation or a takeover
/// lands either before the write (which is then refused) or after it.
async fn fenced(conn: &mut Conn, fence: &Option<JobFence>) -> Result<bool> {
    let Some(fence) = fence else {
        return Ok(false);
    };
    let sql = format!(
        "SELECT id FROM spam_job WHERE id = $1 AND owner = $2 AND state = '{JOB_RUNNING}' \
         FOR UPDATE"
    );
    let held: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(&fence.job)
        .bind(&fence.owner)
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?;
    Ok(held.is_none())
}

async fn insert(
    conn: &mut Conn,
    model: NewModel,
    fence: Option<JobFence>,
) -> Result<Option<ModelRecord>> {
    if fenced(conn, &fence).await? {
        return Ok(None);
    }
    let bits = i16::try_from(model.dimension_bits)
        .map_err(|_| StoreError::Backend("dimension bits out of range".into()))?;
    let sql = format!(
        "INSERT INTO spam_model (id, created_at, dimension_bits, feature_space, weights, \
         metrics, samples, created_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
         RETURNING {MODEL_COLUMNS}"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&model.id)
        .bind(model.created_at)
        .bind(bits)
        .bind(model.feature_space)
        .bind(&model.weights)
        .bind(&model.metrics)
        .bind(model.samples)
        .bind(&model.created_by)
        .fetch_one(&mut *conn)
        .await
        .map_err(map_err)?;
    model_row(&row).map(Some)
}

async fn activate(
    conn: &mut Conn,
    id: String,
    guard: ActiveGuard,
    fence: Option<JobFence>,
    now: i64,
) -> Result<Activation> {
    // The lock every activation takes first (see the module comment).
    sqlx::query("SELECT revision FROM antispam_settings WHERE id = 1 FOR UPDATE")
        .fetch_one(&mut *conn)
        .await
        .map_err(map_err)?;
    if fenced(conn, &fence).await? {
        return Ok(Activation::Fenced);
    }
    // Locks the version too, so a deletion of old versions either comes
    // first (not found) or waits and then finds it active.
    let exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM spam_model WHERE id = $1 FOR UPDATE")
            .bind(&id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    if exists.is_none() {
        return Ok(Activation::NotFound);
    }
    let active: Option<(String, Option<i64>)> =
        sqlx::query_as("SELECT id, activation FROM spam_model WHERE active")
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    if let ActiveGuard::Expect(expected) = &guard
        && *expected != active.as_ref().and_then(|a| a.1)
    {
        return Ok(Activation::Changed {
            active: active.map(|a| a.0),
        });
    }
    if active.as_ref().map(|a| a.0.as_str()) == Some(id.as_str()) {
        return Ok(Activation::Activated);
    }
    sqlx::query("UPDATE spam_model SET active = FALSE WHERE active")
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    // The version's row is locked above, so it is still there.
    sqlx::query(
        "UPDATE spam_model SET active = TRUE, activated_at = $2, \
         activation = nextval('spam_model_activation') WHERE id = $1",
    )
    .bind(&id)
    .bind(now)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    sqlx::query("UPDATE antispam_settings SET revision = revision + 1 WHERE id = 1")
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    Ok(Activation::Activated)
}

/// The activation inside a caller's transaction, for race tests.
#[cfg(test)]
pub(crate) async fn activate_for_test(
    conn: &mut Conn,
    id: String,
    guard: ActiveGuard,
    now: i64,
) -> Activation {
    activate(conn, id, guard, None, now).await.unwrap()
}

#[async_trait]
impl rp_store::ModelStore for PostgresStore {
    async fn put_corpus_sample(&self, sample: CorpusSample) -> Result<()> {
        sqlx::query(
            "INSERT INTO spam_corpus (org_key, digest, label, source, feature_space, features, \
             org_id, account_id, created_at, label_order) \
             VALUES ($9, $1, $2, $3, $4, $5, $6, $7, $8, $10) \
             ON CONFLICT (org_key, digest) DO UPDATE SET label = $2, source = $3, \
             feature_space = $4, features = $5, account_id = $7, created_at = $8, \
             label_order = $10 WHERE spam_corpus.label_order <= EXCLUDED.label_order",
        )
        .bind(&sample.digest)
        .bind(&sample.label)
        .bind(&sample.source)
        .bind(sample.feature_space)
        .bind(&sample.features)
        .bind(sample.org.map(|o| o.to_string()))
        .bind(sample.account.map(|a| a.to_string()))
        .bind(sample.created_at)
        .bind(sample.org_key())
        .bind(&sample.label_order)
        .execute(&self.pool)
        .await
        .map_err(map_err)?;
        Ok(())
    }

    async fn corpus_counts(&self, feature_space: i64) -> Result<CorpusCounts> {
        let row = sqlx::query(
            "SELECT COUNT(*) FILTER (WHERE label = 'spam') AS spam, \
             COUNT(*) FILTER (WHERE label = 'ham') AS ham, MAX(created_at) AS newest \
             FROM spam_corpus WHERE feature_space = $1",
        )
        .bind(feature_space)
        .fetch_one(&self.pool)
        .await
        .map_err(map_err)?;
        Ok(CorpusCounts {
            spam: row.try_get("spam").map_err(map_err)?,
            ham: row.try_get("ham").map_err(map_err)?,
            newest: row.try_get("newest").map_err(map_err)?,
        })
    }

    async fn corpus_page(
        &self,
        label: &str,
        feature_space: i64,
        after: Option<CorpusCursor>,
        limit: i64,
    ) -> Result<Vec<CorpusSample>> {
        let (time, digest, org) = match after {
            Some((time, digest, org)) => (Some(time), Some(digest), Some(org)),
            None => (None, None, None),
        };
        sqlx::query(
            "SELECT digest, label, source, feature_space, features, org_id, account_id, created_at, label_order \
             FROM spam_corpus WHERE label = $1 AND feature_space = $2 \
             AND ($3::BIGINT IS NULL OR (created_at, digest, org_key) < ($3, $4, $6)) \
             ORDER BY created_at DESC, digest DESC, org_key DESC LIMIT $5",
        )
        .bind(label)
        .bind(feature_space)
        .bind(time)
        .bind(digest)
        .bind(limit.clamp(1, 10_000))
        .bind(org)
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)?
        .iter()
        .map(sample_row)
        .collect()
    }

    async fn trim_corpus(&self, label: &str, keep: i64, feature_space: i64) -> Result<u64> {
        Ok(sqlx::query(
            "DELETE FROM spam_corpus WHERE label = $1 AND (feature_space <> $3 OR \
             (org_key, digest) IN (SELECT org_key, digest FROM spam_corpus \
              WHERE label = $1 AND feature_space = $3 \
              ORDER BY created_at DESC, digest DESC, org_key DESC OFFSET $2))",
        )
        .bind(label)
        .bind(keep.max(0))
        .bind(feature_space)
        .execute(&self.pool)
        .await
        .map_err(map_err)?
        .rows_affected())
    }

    async fn expire_corpus(&self, before: i64) -> Result<u64> {
        Ok(sqlx::query("DELETE FROM spam_corpus WHERE created_at < $1")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(map_err)?
            .rows_affected())
    }

    async fn insert_model(
        &self,
        model: NewModel,
        fence: Option<JobFence>,
    ) -> Result<Option<ModelRecord>> {
        write!(self, |c| insert(c, model, fence))
    }

    async fn models(&self) -> Result<Vec<ModelRecord>> {
        let sql = format!("SELECT {MODEL_COLUMNS} FROM spam_model ORDER BY version DESC");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .fetch_all(&self.pool)
            .await
            .map_err(map_err)?
            .iter()
            .map(model_row)
            .collect()
    }

    async fn model(&self, id: &str) -> Result<Option<ModelRecord>> {
        let sql = format!("SELECT {MODEL_COLUMNS} FROM spam_model WHERE id = $1");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_err)?
            .map(|row| model_row(&row))
            .transpose()
    }

    async fn active_model(&self) -> Result<Option<ModelRecord>> {
        let sql = format!("SELECT {MODEL_COLUMNS} FROM spam_model WHERE active");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .fetch_optional(&self.pool)
            .await
            .map_err(map_err)?
            .map(|row| model_row(&row))
            .transpose()
    }

    async fn model_weights(&self, id: &str) -> Result<Option<Vec<u8>>> {
        sqlx::query_scalar("SELECT weights FROM spam_model WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_err)
    }

    async fn activate_model(
        &self,
        id: &str,
        guard: ActiveGuard,
        fence: Option<JobFence>,
        now: i64,
    ) -> Result<Activation> {
        let id = id.to_owned();
        write!(self, |c| activate(c, id, guard, fence, now))
    }

    async fn prune_models(&self, keep: i64) -> Result<u64> {
        Ok(sqlx::query(
            "DELETE FROM spam_model WHERE NOT active AND id NOT IN \
             (SELECT id FROM spam_model ORDER BY version DESC LIMIT $1)",
        )
        .bind(keep.max(0))
        .execute(&self.pool)
        .await
        .map_err(map_err)?
        .rows_affected())
    }

    async fn claim_model_job(
        &self,
        owner: &str,
        now: i64,
        lease_until: i64,
    ) -> Result<Option<SpamJobRecord>> {
        let sql = format!(
            "UPDATE spam_job SET state = '{JOB_RUNNING}', owner = $1, lease_until = $2, updated_at = $3 \
             WHERE id = (SELECT id FROM spam_job WHERE kind = '{JOB_TRAIN_MODEL}' AND \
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

    async fn model_job_pending(&self, now: i64) -> Result<bool> {
        let sql = format!(
            "SELECT EXISTS (SELECT 1 FROM spam_job WHERE kind = '{JOB_TRAIN_MODEL}' AND \
             (state = '{JOB_QUEUED}' OR (state = '{JOB_RUNNING}' AND lease_until >= $1)))"
        );
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(now)
            .fetch_one(&self.pool)
            .await
            .map_err(map_err)
    }

    async fn last_model_job_end(&self) -> Result<Option<i64>> {
        let sql = format!(
            "SELECT MAX(updated_at) FROM spam_job WHERE kind = '{JOB_TRAIN_MODEL}' AND \
             state IN ('{JOB_DONE}', '{JOB_FAILED}')"
        );
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_one(&self.pool)
            .await
            .map_err(map_err)
    }
}
