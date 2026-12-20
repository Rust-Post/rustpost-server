//! The SQL behind [`rp_store::CampaignStore`] (docs/spam-engine.md 5
//! "campaign", 9).
//!
//! A message counts once, however often it is presented
//! (`spam_campaign_sighting`). Sightings merge as `rp_spam::campaign::Delta`
//! merges in memory: counts add up, sketches keep the smallest distinct
//! hashes (`spam_sketch`), the burst sketch is the latest day's. All of it
//! commutes, so batches of several nodes may be applied in any order.

use crate::spam_reputation::{claim_report, decision_counts};
use crate::{PostgresStore, map_err};
use async_trait::async_trait;
use rp_store::spam::{
    CampaignOrder, CampaignStore, FINGERPRINT_CANDIDATES, FingerprintRecord, ReportChange,
    ReportClaim, SightingRecord, SpamReport,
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

/// Counts delivered messages once (see [`CampaignStore::apply_sightings`]):
/// the messages not recorded yet are inserted, and only those are added
/// to their fingerprints, merged as `rp_spam::campaign::Delta` merges. A
/// message a concurrent transaction inserted first waits for it and then
/// counts nothing. Returns how many messages counted.
const SIGHT: &str = "WITH input AS ( \
       SELECT DISTINCT ON (copy) * FROM unnest($1::bytea[], $2::int8[], $3::int8[], \
         $4::bool[], $5::int8[]) AS u(copy, hash, sender, authenticated, at) \
       ORDER BY copy, at, hash), \
     new AS ( \
       INSERT INTO spam_campaign_sighting (copy, at) \
       SELECT copy, at FROM input ORDER BY copy \
       ON CONFLICT (copy) DO NOTHING RETURNING copy), \
     fresh AS ( \
       SELECT i.hash, i.sender, i.authenticated, i.at, \
         CASE WHEN i.authenticated THEN 0 ELSE floor(i.at::numeric / 86400)::int8 END AS day \
       FROM input i JOIN new USING (copy)), \
     days AS ( \
       SELECT fresh.*, max(day) OVER (PARTITION BY hash) AS bday FROM fresh), \
     agg AS ( \
       SELECT hash, count(*)::int8 AS n, min(at) AS f, max(at) AS l, \
         spam_sketch(array_agg(sender), '{}', $6) AS senders, max(bday) AS bday, \
         spam_sketch(coalesce(array_agg(sender) \
           FILTER (WHERE NOT authenticated AND day = bday), '{}'), '{}', $6) AS burst \
       FROM days GROUP BY hash), \
     counted AS ( \
       INSERT INTO spam_fingerprint AS f (hash, band0, band1, band2, band3, \
         first_seen, last_seen, sightings, senders, burst_day, burst) \
       SELECT hash, spam_band(hash, 0), spam_band(hash, 1), spam_band(hash, 2), \
         spam_band(hash, 3), f, l, n, senders, bday, burst FROM agg ORDER BY hash \
       ON CONFLICT (hash) DO UPDATE SET \
         first_seen = LEAST(f.first_seen, EXCLUDED.first_seen), \
         last_seen = GREATEST(f.last_seen, EXCLUDED.last_seen), \
         sightings = f.sightings + EXCLUDED.sightings, \
         senders = spam_sketch(f.senders, EXCLUDED.senders, $6), \
         burst = CASE WHEN EXCLUDED.burst_day > f.burst_day THEN EXCLUDED.burst \
           WHEN EXCLUDED.burst_day < f.burst_day THEN f.burst \
           ELSE spam_sketch(f.burst, EXCLUDED.burst, $6) END, \
         burst_day = GREATEST(f.burst_day, EXCLUDED.burst_day) \
       RETURNING 1) \
     SELECT count(*) FROM new";

/// Creates the fingerprint if there is none (a report of a message whose
/// campaign was never seen, or was purged), and holds it (`FOR KEY SHARE`,
/// which sightings do not wait for) until the transaction ends: a purge
/// skips it while the report runs, so the fingerprint goes with every
/// claim and count of it, or none of them. No write when it exists.
async fn ensure(conn: &mut Conn, hash: i64, at: i64) -> Result<()> {
    let [b0, b1, b2, b3] = bands(hash);
    // A purge may delete it between the two statements: then again.
    for _ in 0..3 {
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
        let held: Option<i64> =
            sqlx::query_scalar("SELECT hash FROM spam_fingerprint WHERE hash = $1 FOR KEY SHARE")
                .bind(hash)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?;
        if held.is_some() {
            return Ok(());
        }
    }
    Err(StoreError::Backend(
        "the fingerprint kept being purged".into(),
    ))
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

    async fn apply_sightings(&self, rows: &[SightingRecord], sketch: i64) -> Result<u64> {
        if rows.is_empty() {
            return Ok(0);
        }
        let mut columns = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for row in rows {
            columns.0.push(row.copy.clone());
            columns.1.push(row.hash);
            columns.2.push(row.sender);
            columns.3.push(row.authenticated);
            columns.4.push(row.at);
        }
        write!(self, |c| async move {
            let counted: i64 = sqlx::query_scalar(SIGHT)
                .bind(columns.0)
                .bind(columns.1)
                .bind(columns.2)
                .bind(columns.3)
                .bind(columns.4)
                .bind(sketch)
                .fetch_one(&mut *c)
                .await
                .map_err(map_err)?;
            Ok::<_, StoreError>(u64::try_from(counted).unwrap_or(0))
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
            // One reporter reports one campaign once, whatever messages of
            // it they report: the claim is the campaign's fingerprint, the
            // one their earlier claim of it went to if there is one (found
            // by the fingerprint's bands, indexed), else the nearest.
            let claimed: Vec<i64> = sqlx::query_scalar(
                "SELECT target FROM spam_report \
                 WHERE area = 'campaign' AND reporter = $1 AND target IS NOT NULL \
                   AND (spam_band(target, 0) = spam_band($2, 0) \
                     OR spam_band(target, 1) = spam_band($2, 1) \
                     OR spam_band(target, 2) = spam_band($2, 2) \
                     OR spam_band(target, 3) = spam_band($2, 3))",
            )
            .bind(&report.reporter)
            .bind(hash)
            .fetch_all(&mut *c)
            .await
            .map_err(map_err)?;
            let earlier = claimed
                .into_iter()
                .map(|t| (((t ^ hash) as u64).count_ones(), (t as u64), t))
                .filter(|(d, _, _)| *d <= max_distance)
                .min()
                .map(|(_, _, t)| t);
            let target = match earlier {
                Some(target) => target,
                None => nearest(c, hash, max_distance).await?.unwrap_or(hash),
            };
            // The fingerprint first: a campaign claim lives as long as its
            // fingerprint (deleted with it), so it must exist, locked.
            ensure(c, target, report.at).await?;
            let mut report = report;
            report.digest = target.to_be_bytes().to_vec();
            let incoming = ReportClaim {
                label: report.label.clone(),
                order: report.order.clone(),
                at: report.at,
                ordered_at: report.at,
                keys: Vec::new(),
                target: Some(target),
            };
            let Some(decision) = claim_report(c, "campaign", &report, incoming).await? else {
                return Ok::<_, StoreError>(None);
            };
            // Exactly the decision's counts, on the claim's stored target.
            // The claim key is the target, so the stored target is it.
            let target = decision.claim.target.unwrap_or(target);
            let (spam, ham) = decision_counts(&decision);
            if (spam, ham) != (0, 0) {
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
            }
            Ok(decision.change)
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
            // With its reports and its claims, by the foreign keys: a
            // claim lives as long as the counts it stands for. A
            // fingerprint a report or a sighting holds is skipped until
            // the next run (housekeeping never waits for a writer, so it
            // takes part in no lock cycle); locking a row checks its age
            // again on its latest version.
            "DELETE FROM spam_fingerprint WHERE hash IN ( \
               SELECT hash FROM spam_fingerprint WHERE last_seen < $1 LIMIT $2 \
                 FOR UPDATE SKIP LOCKED)",
        )
        .bind(before)
        .bind(limit)
        .execute(&self.pool)
        .await
        .map_err(map_err)?
        .rows_affected())
    }
}
