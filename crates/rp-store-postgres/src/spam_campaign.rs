//! The SQL behind [`rp_store::CampaignStore`] (docs/spam-engine.md 5
//! "campaign", 9).
//!
//! Sightings merge as `rp_spam::campaign::Delta` merges in memory: counts
//! add up, sketches keep the smallest distinct hashes (`spam_sketch`), the
//! burst sketch is the latest day's. All of it commutes, so batches of
//! several nodes may be applied in any order.

use crate::spam_reputation::{claim_batch, claim_report, report_counts};
use crate::{PostgresStore, map_err};
use async_trait::async_trait;
use rp_store::spam::{
    CampaignOrder, CampaignStore, FINGERPRINT_CANDIDATES, FingerprintDelta, FingerprintRecord,
    ReportChange, SpamReport,
};
use rp_store::{Result, StoreError};
use sqlx::postgres::PgRow;
use sqlx::{AssertSqlSafe, Row};

type Conn = sqlx::PgConnection;

/// The four 16-bit bands of a fingerprint, low bits first, as the
/// columns `band0`..`band3` hold them.
pub(crate) fn bands(hash: i64) -> [i32; 4] {
    let hash = hash as u64;
    [0, 1, 2, 3].map(|i| i32::from((hash >> (16 * i)) as u16))
}

const COLUMNS: &str = "f.hash, f.first_seen, f.last_seen, f.sightings, f.senders, \
     f.burst_day, f.burst";

fn record(row: &PgRow) -> Result<FingerprintRecord> {
    let orgs: Option<Vec<String>> = row.try_get("orgs").map_err(map_err)?;
    let spams: Option<Vec<i64>> = row.try_get("spams").map_err(map_err)?;
    let hams: Option<Vec<i64>> = row.try_get("hams").map_err(map_err)?;
    let reports = orgs
        .unwrap_or_default()
        .into_iter()
        .zip(spams.unwrap_or_default())
        .zip(hams.unwrap_or_default())
        .map(|((org, spam), ham)| (org, spam, ham))
        .collect();
    Ok(FingerprintRecord {
        hash: row.try_get("hash").map_err(map_err)?,
        first_seen: row.try_get("first_seen").map_err(map_err)?,
        last_seen: row.try_get("last_seen").map_err(map_err)?,
        sightings: row.try_get("sightings").map_err(map_err)?,
        senders: row.try_get("senders").map_err(map_err)?,
        burst_day: row.try_get("burst_day").map_err(map_err)?,
        burst: row.try_get("burst").map_err(map_err)?,
        reports,
        all_spam: row.try_get("all_spam").map_err(map_err)?,
        all_ham: row.try_get("all_ham").map_err(map_err)?,
    })
}

/// The reports of a fingerprint `f`: of the organizations `$orgs` one by
/// one, and of all of them summed.
fn reports_of(orgs: &str) -> String {
    format!(
        "LEFT JOIN LATERAL (SELECT \
           array_agg(r.org_id ORDER BY r.org_id) FILTER (WHERE r.org_id = ANY({orgs})) AS orgs, \
           array_agg(r.spam ORDER BY r.org_id) FILTER (WHERE r.org_id = ANY({orgs})) AS spams, \
           array_agg(r.ham ORDER BY r.org_id) FILTER (WHERE r.org_id = ANY({orgs})) AS hams, \
           coalesce(sum(r.spam), 0)::int8 AS all_spam, coalesce(sum(r.ham), 0)::int8 AS all_ham \
         FROM spam_fingerprint_report r WHERE r.fingerprint = f.hash) rep ON true"
    )
}

/// Creates the fingerprint if there is none (a report of a message whose
/// campaign was never seen, or was purged).
async fn ensure(conn: &mut Conn, hash: i64, at: i64) -> Result<()> {
    let [b0, b1, b2, b3] = bands(hash);
    sqlx::query(
        "INSERT INTO spam_fingerprint (hash, band0, band1, band2, band3, first_seen, last_seen) \
         VALUES ($1, $2, $3, $4, $5, $6, $6) ON CONFLICT (hash) DO NOTHING",
    )
    .bind(hash)
    .bind(b0)
    .bind(b1)
    .bind(b2)
    .bind(b3)
    .bind(at)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(())
}

/// Which fingerprints a lookup reads, and in what order: those sharing a
/// band with `$1`, nearest first, then by the hash as an unsigned number
/// (the sign bit flipped makes signed order unsigned), at most `$2`. The
/// analyzer and the reports choose among the same rows the same way.
const CANDIDATES: &str = "(f.band0 = spam_band($1, 0) OR f.band1 = spam_band($1, 1) \
       OR f.band2 = spam_band($1, 2) OR f.band3 = spam_band($1, 3)) \
     ORDER BY bit_count((f.hash # $1)::bit(64)), f.hash # (-9223372036854775807 - 1) \
     LIMIT $2";

/// The stored fingerprint nearest `hash` within `max_distance`: the first
/// candidate, as the analyzer would match it.
async fn nearest(conn: &mut Conn, hash: i64, max_distance: u32) -> Result<Option<i64>> {
    let hashes: Vec<i64> = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT f.hash FROM spam_fingerprint f WHERE {CANDIDATES}"
    )))
    .bind(hash)
    .bind(FINGERPRINT_CANDIDATES)
    .fetch_all(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(hashes
        .into_iter()
        .find(|h| ((h ^ hash) as u64).count_ones() <= max_distance))
}

#[async_trait]
impl CampaignStore for PostgresStore {
    async fn fingerprint_candidates(
        &self,
        hash: i64,
        orgs: &[String],
        limit: i64,
    ) -> Result<Vec<FingerprintRecord>> {
        let rows = sqlx::query(AssertSqlSafe(format!(
            "SELECT {COLUMNS}, rep.* FROM spam_fingerprint f {} WHERE {CANDIDATES}",
            reports_of("$3")
        )))
        .bind(hash)
        .bind(limit)
        .bind(orgs)
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)?;
        rows.iter().map(record).collect()
    }

    async fn apply_fingerprint_batch(
        &self,
        batch: &str,
        rows: &[FingerprintDelta],
        sketch: i64,
    ) -> Result<bool> {
        let mut rows = rows.to_vec();
        rows.sort_by_key(|r| r.hash);
        let document = serde_json::Value::Array(
            rows.iter()
                .map(|r| {
                    let [b0, b1, b2, b3] = bands(r.hash);
                    serde_json::json!({
                        "hash": r.hash,
                        "band0": b0, "band1": b1, "band2": b2, "band3": b3,
                        "first_seen": r.first_seen,
                        "last_seen": r.last_seen,
                        "sightings": r.sightings,
                        "senders": r.senders,
                        "burst_day": r.burst_day,
                        "burst": r.burst,
                    })
                })
                .collect(),
        );
        let batch = batch.to_owned();
        write!(self, |c| async move {
            if !claim_batch(c, &batch).await? {
                return Ok::<_, StoreError>(false);
            }
            if rows.is_empty() {
                return Ok(true);
            }
            sqlx::query(
                "INSERT INTO spam_fingerprint AS f (hash, band0, band1, band2, band3, \
                   first_seen, last_seen, sightings, senders, burst_day, burst) \
                 SELECT x.hash, x.band0, x.band1, x.band2, x.band3, x.first_seen, x.last_seen, \
                   x.sightings, spam_sketch(x.senders, '{}', $2), x.burst_day, \
                   spam_sketch(x.burst, '{}', $2) \
                 FROM jsonb_to_recordset($1::text::jsonb) AS x(hash int8, band0 int4, band1 int4, \
                   band2 int4, band3 int4, first_seen int8, last_seen int8, sightings int8, \
                   senders int8[], burst_day int8, burst int8[]) \
                 ORDER BY x.hash \
                 ON CONFLICT (hash) DO UPDATE SET \
                   first_seen = LEAST(f.first_seen, EXCLUDED.first_seen), \
                   last_seen = GREATEST(f.last_seen, EXCLUDED.last_seen), \
                   sightings = f.sightings + EXCLUDED.sightings, \
                   senders = spam_sketch(f.senders, EXCLUDED.senders, $2), \
                   burst = CASE WHEN EXCLUDED.burst_day > f.burst_day THEN EXCLUDED.burst \
                     WHEN EXCLUDED.burst_day < f.burst_day THEN f.burst \
                     ELSE spam_sketch(f.burst, EXCLUDED.burst, $2) END, \
                   burst_day = GREATEST(f.burst_day, EXCLUDED.burst_day)",
            )
            .bind(document.to_string())
            .bind(sketch)
            .execute(&mut *c)
            .await
            .map_err(map_err)?;
            Ok(true)
        })
    }

    async fn report_fingerprint(
        &self,
        report: &SpamReport,
        hash: i64,
        max_distance: u32,
    ) -> Result<Option<ReportChange>> {
        let report = report.clone();
        write!(self, |c| async move {
            let target = nearest(c, hash, max_distance).await?.unwrap_or(hash);
            let Some(claim) = claim_report(c, "campaign", &report, Some(target)).await? else {
                return Ok::<_, StoreError>(None);
            };
            let (change, target) = (claim.change, claim.target.unwrap_or(hash));
            ensure(c, target, report.at).await?;
            let (spam, ham) = report_counts(&report.label, change);
            sqlx::query(
                "INSERT INTO spam_fingerprint_report AS r (fingerprint, org_id, spam, ham) \
                 VALUES ($1, $2, GREATEST($3, 0), GREATEST($4, 0)) \
                 ON CONFLICT (fingerprint, org_id) DO UPDATE SET \
                   spam = GREATEST(r.spam + $3, 0), ham = GREATEST(r.ham + $4, 0)",
            )
            .bind(target)
            .bind(&report.org)
            .bind(spam)
            .bind(ham)
            .execute(&mut *c)
            .await
            .map_err(map_err)?;
            Ok(Some(change))
        })
    }

    async fn top_fingerprints(
        &self,
        order: CampaignOrder,
        limit: i64,
    ) -> Result<Vec<FingerprintRecord>> {
        let order = match order {
            CampaignOrder::Sightings => "f.sightings DESC, rep.all_spam + rep.all_ham DESC",
            CampaignOrder::Reports => "rep.all_spam + rep.all_ham DESC, f.sightings DESC",
        };
        let rows = sqlx::query(AssertSqlSafe(format!(
            "SELECT {COLUMNS}, rep.* FROM spam_fingerprint f {} \
             ORDER BY {order}, f.hash LIMIT $2",
            reports_of("$1")
        )))
        .bind(Vec::<String>::new())
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)?;
        rows.iter().map(record).collect()
    }

    async fn purge_fingerprints(&self, before: i64, limit: i64) -> Result<u64> {
        Ok(sqlx::query(
            "DELETE FROM spam_fingerprint WHERE hash IN ( \
               SELECT hash FROM spam_fingerprint WHERE last_seen < $1 LIMIT $2)",
        )
        .bind(before)
        .bind(limit)
        .execute(&self.pool)
        .await
        .map_err(map_err)?
        .rows_affected())
    }
}
