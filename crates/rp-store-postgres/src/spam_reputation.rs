//! The SQL behind [`rp_store::ReputationStore`] (docs/spam-engine.md 5
//! "reputation", 9), and the report bookkeeping campaigns share.
//!
//! Counters combine with the SQL function `spam_decay` (migration 0032)
//! exactly as `rp_spam::reputation::combine` does in memory: an update
//! made at `t` added to a row as of `T` gives the row as of `max(t, T)`,
//! whatever the order, so batches of several nodes commute. Rows of one
//! statement are sorted by key, so two batches lock shared rows in the
//! same order.

use crate::{PostgresStore, map_err};
use async_trait::async_trait;
use rp_core::AccountId;
use rp_store::spam::{
    ClaimDecision, DeliveryRecord, HalfLives, ReportChange, ReportClaim, ReputationRecord,
    ReputationStore, SpamReport, decide_claim,
};
use rp_store::{Result, StoreError};
use sqlx::postgres::PgRow;
use sqlx::{AssertSqlSafe, Row};

type Conn = sqlx::PgConnection;

/// Adds `rows` to the counters (see the module's comment). Only [`UNDO`]
/// subtracts, so only it needs to stop at zero.
const UPSERT: &str = "INSERT INTO spam_reputation AS r \
       (org_id, kind, key, messages, spam, ham, short, first_seen, updated_at) \
     SELECT * FROM unnest($1::text[], $2::text[], $3::bytea[], $4::float8[], $5::float8[], \
       $6::float8[], $7::float8[], $8::int8[], $9::int8[]) \
     ORDER BY 1, 2, 3 \
     ON CONFLICT (org_id, kind, key) DO UPDATE SET \
       messages = CASE WHEN EXCLUDED.updated_at >= r.updated_at \
         THEN spam_decay(r.messages, (EXCLUDED.updated_at - r.updated_at)::float8, $10) + EXCLUDED.messages \
         ELSE r.messages + spam_decay(EXCLUDED.messages, (r.updated_at - EXCLUDED.updated_at)::float8, $10) END, \
       spam = CASE WHEN EXCLUDED.updated_at >= r.updated_at \
         THEN spam_decay(r.spam, (EXCLUDED.updated_at - r.updated_at)::float8, $10) + EXCLUDED.spam \
         ELSE r.spam + spam_decay(EXCLUDED.spam, (r.updated_at - EXCLUDED.updated_at)::float8, $10) END, \
       ham = CASE WHEN EXCLUDED.updated_at >= r.updated_at \
         THEN spam_decay(r.ham, (EXCLUDED.updated_at - r.updated_at)::float8, $10) + EXCLUDED.ham \
         ELSE r.ham + spam_decay(EXCLUDED.ham, (r.updated_at - EXCLUDED.updated_at)::float8, $10) END, \
       short = CASE WHEN EXCLUDED.updated_at >= r.updated_at \
         THEN spam_decay(r.short, (EXCLUDED.updated_at - r.updated_at)::float8, $11) + EXCLUDED.short \
         ELSE r.short + spam_decay(EXCLUDED.short, (r.updated_at - EXCLUDED.updated_at)::float8, $11) END, \
       first_seen = LEAST(r.first_seen, EXCLUDED.first_seen), \
       updated_at = GREATEST(r.updated_at, EXCLUDED.updated_at)";

/// Counts delivered messages once (see
/// [`ReputationStore::apply_deliveries`]): the deliveries not recorded yet
/// are inserted, and only those are added to the counters, one message per
/// delivery as of its time, summed per key as `combine` would add them one
/// by one. A delivery a concurrent transaction inserted first waits for
/// it and then counts nothing. Returns how many deliveries counted.
const DELIVER: &str = "WITH new AS ( \
       INSERT INTO spam_delivery (org_id, copy, kind, key, at) \
       SELECT * FROM unnest($1::text[], $2::bytea[], $3::text[], $4::bytea[], $5::int8[]) \
       ON CONFLICT (org_id, copy, kind, key) DO NOTHING \
       RETURNING org_id, kind, key, at), \
     latest AS ( \
       SELECT org_id, kind, key, max(at) AS t, min(at) AS f FROM new \
       GROUP BY org_id, kind, key), \
     sums AS ( \
       SELECT l.org_id, l.kind, l.key, \
         sum(spam_decay(1, (l.t - n.at)::float8, $6)) AS messages, \
         sum(spam_decay(1, (l.t - n.at)::float8, $7)) AS short, l.f, l.t \
       FROM latest l JOIN new n \
         ON n.org_id = l.org_id AND n.kind = l.kind AND n.key = l.key \
       GROUP BY l.org_id, l.kind, l.key, l.f, l.t), \
     counted AS ( \
       INSERT INTO spam_reputation AS r \
         (org_id, kind, key, messages, spam, ham, short, first_seen, updated_at) \
       SELECT org_id, kind, key, messages, 0, 0, short, f, t FROM sums \
       ORDER BY org_id, kind, key \
       ON CONFLICT (org_id, kind, key) DO UPDATE SET \
         messages = CASE WHEN EXCLUDED.updated_at >= r.updated_at \
           THEN spam_decay(r.messages, (EXCLUDED.updated_at - r.updated_at)::float8, $6) + EXCLUDED.messages \
           ELSE r.messages + spam_decay(EXCLUDED.messages, (r.updated_at - EXCLUDED.updated_at)::float8, $6) END, \
         spam = spam_decay(r.spam, (EXCLUDED.updated_at - r.updated_at)::float8, $6), \
         ham = spam_decay(r.ham, (EXCLUDED.updated_at - r.updated_at)::float8, $6), \
         short = CASE WHEN EXCLUDED.updated_at >= r.updated_at \
           THEN spam_decay(r.short, (EXCLUDED.updated_at - r.updated_at)::float8, $7) + EXCLUDED.short \
           ELSE r.short + spam_decay(EXCLUDED.short, (r.updated_at - EXCLUDED.updated_at)::float8, $7) END, \
         first_seen = LEAST(r.first_seen, EXCLUDED.first_seen), \
         updated_at = GREATEST(r.updated_at, EXCLUDED.updated_at) \
       RETURNING 1) \
     SELECT count(*) FROM new";

/// Takes back a report's label as of when it was given: one `label`
/// (decayed since `at`) less on the keys' rows that exist, never below 0.
const UNDO: &str = "UPDATE spam_reputation AS r SET \
       spam = greatest(0, CASE WHEN $4 >= r.updated_at \
         THEN spam_decay(r.spam, ($4 - r.updated_at)::float8, $7) - $5 \
         ELSE r.spam - spam_decay($5, (r.updated_at - $4)::float8, $7) END), \
       ham = greatest(0, CASE WHEN $4 >= r.updated_at \
         THEN spam_decay(r.ham, ($4 - r.updated_at)::float8, $7) - $6 \
         ELSE r.ham - spam_decay($6, (r.updated_at - $4)::float8, $7) END), \
       messages = spam_decay(r.messages, ($4 - r.updated_at)::float8, $7), \
       short = spam_decay(r.short, ($4 - r.updated_at)::float8, $8), \
       updated_at = GREATEST(r.updated_at, $4) \
     FROM unnest($2::text[], $3::bytea[]) AS k(kind, key) \
     WHERE r.org_id = $1 AND r.kind = k.kind AND r.key = k.key";

/// One counter update: `(org, kind, key, messages, spam, ham, short,
/// first_seen, at)`.
pub(crate) struct Update {
    pub org: String,
    pub kind: String,
    pub key: Vec<u8>,
    pub messages: f64,
    pub spam: f64,
    pub ham: f64,
    pub short: f64,
    pub first_seen: i64,
    pub at: i64,
}

async fn upsert(conn: &mut Conn, mut updates: Vec<Update>, half_lives: HalfLives) -> Result<()> {
    if updates.is_empty() {
        return Ok(());
    }
    // Callers give each key once (a batch is a map); sorted, two batches
    // lock the rows they share in the same order.
    updates.sort_by(|a, b| (&a.org, &a.kind, &a.key).cmp(&(&b.org, &b.kind, &b.key)));
    let mut columns = (
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    for u in updates {
        columns.0.push(u.org);
        columns.1.push(u.kind);
        columns.2.push(u.key);
        columns.3.push(u.messages);
        columns.4.push(u.spam);
        columns.5.push(u.ham);
        columns.6.push(u.short);
        columns.7.push(u.first_seen);
        columns.8.push(u.at);
    }
    sqlx::query(UPSERT)
        .bind(columns.0)
        .bind(columns.1)
        .bind(columns.2)
        .bind(columns.3)
        .bind(columns.4)
        .bind(columns.5)
        .bind(columns.6)
        .bind(columns.7)
        .bind(columns.8)
        .bind(half_lives.long)
        .bind(half_lives.short)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    Ok(())
}

/// Held shared by every reputation report and alone by a reset of a key
/// ("rpspamrp"), so a reset never runs between a first report's claim,
/// which it cannot see until it commits, and that report's counts.
pub(crate) const REPORTS_LOCK: i64 = 0x7270_7370_616d_7270;

/// The claim stored for `(area, reporter, claim key)`, locked until the
/// transaction ends.
async fn locked_claim(
    conn: &mut Conn,
    area: &str,
    report: &SpamReport,
) -> Result<Option<ReportClaim>> {
    let row = sqlx::query(
        "SELECT label, label_order, at, ordered_at, kinds, keys, target FROM spam_report \
         WHERE area = $1 AND reporter = $2 AND digest = $3 FOR UPDATE",
    )
    .bind(area)
    .bind(&report.reporter)
    .bind(&report.digest)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let kinds: Vec<String> = row.try_get("kinds").map_err(map_err)?;
    let keys: Vec<Vec<u8>> = row.try_get("keys").map_err(map_err)?;
    Ok(Some(ReportClaim {
        label: row.try_get("label").map_err(map_err)?,
        order: row.try_get("label_order").map_err(map_err)?,
        at: row.try_get("at").map_err(map_err)?,
        ordered_at: row.try_get("ordered_at").map_err(map_err)?,
        keys: kinds.into_iter().zip(keys).collect(),
        target: row.try_get("target").map_err(map_err)?,
    }))
}

/// Decides a report against its stored claim ([`decide_claim`], which
/// holds every rule), with the claim row locked, and stores the claim it
/// decides. The caller applies the decision's counts in the same
/// transaction. `incoming` carries the report's label, order, time and,
/// for a first report, the keys or target the claim is counted on.
pub(crate) async fn claim_report(
    conn: &mut Conn,
    area: &str,
    report: &SpamReport,
    incoming: ReportClaim,
) -> Result<Option<ClaimDecision>> {
    if incoming.label != "spam" && incoming.label != "ham" {
        return Err(StoreError::Backend("a report is spam or ham".into()));
    }
    let mut stored = locked_claim(conn, area, report).await?;
    if stored.is_none() {
        // A first report with nothing to count on makes no claim
        // (decide_claim rule 7).
        if decide_claim(None, &incoming).is_none() {
            return Ok(None);
        }
        let (kinds, keys): (Vec<String>, Vec<Vec<u8>>) = incoming.keys.iter().cloned().unzip();
        let inserted = sqlx::query(
            "INSERT INTO spam_report (area, reporter, digest, org_id, label, target, kinds, \
               keys, at, label_order, ordered_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
             ON CONFLICT (area, reporter, digest) DO NOTHING",
        )
        .bind(area)
        .bind(&report.reporter)
        .bind(&report.digest)
        .bind(&report.org)
        .bind(&incoming.label)
        .bind(incoming.target)
        .bind(kinds)
        .bind(keys)
        .bind(incoming.at)
        .bind(&incoming.order)
        .bind(incoming.ordered_at)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?
        .rows_affected();
        if inserted == 1 {
            return Ok(decide_claim(None, &incoming));
        }
        // A concurrent first report of the same claim made ours wait; it
        // is committed now.
        stored = locked_claim(conn, area, report).await?;
    }
    let Some(decision) = decide_claim(stored.as_ref(), &incoming) else {
        return Ok(None);
    };
    // The keys change only for a claim a reset emptied (rule 6).
    let (kinds, keys): (Vec<String>, Vec<Vec<u8>>) = decision.claim.keys.iter().cloned().unzip();
    sqlx::query(
        "UPDATE spam_report SET label = $4, label_order = $5, at = $6, kinds = $7, keys = $8, \
           ordered_at = $9 \
         WHERE area = $1 AND reporter = $2 AND digest = $3",
    )
    .bind(area)
    .bind(&report.reporter)
    .bind(&report.digest)
    .bind(&decision.claim.label)
    .bind(&decision.claim.order)
    .bind(decision.claim.at)
    .bind(kinds)
    .bind(keys)
    .bind(decision.claim.ordered_at)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(Some(decision))
}

/// `(spam, ham)` a decision changes a count by.
pub(crate) fn decision_counts(decision: &ClaimDecision) -> (i64, i64) {
    let mut counts = (0, 0);
    for (label, by) in [(&decision.undo, -1), (&decision.apply, 1)] {
        match label.as_ref().map(|(l, _)| l.as_str()) {
            Some("spam") => counts.0 += by,
            Some(_) => counts.1 += by,
            None => {}
        }
    }
    counts
}

fn record(row: &PgRow) -> Result<ReputationRecord> {
    Ok(ReputationRecord {
        org: row.try_get("org_id").map_err(map_err)?,
        kind: row.try_get("kind").map_err(map_err)?,
        key: row.try_get("key").map_err(map_err)?,
        messages: row.try_get("messages").map_err(map_err)?,
        spam: row.try_get("spam").map_err(map_err)?,
        ham: row.try_get("ham").map_err(map_err)?,
        short: row.try_get("short").map_err(map_err)?,
        first_seen: row.try_get("first_seen").map_err(map_err)?,
        updated_at: row.try_get("updated_at").map_err(map_err)?,
    })
}

const COLUMNS: &str = "r.org_id, r.kind, r.key, r.messages, r.spam, r.ham, r.short, \
     r.first_seen, r.updated_at";

#[async_trait]
impl ReputationStore for PostgresStore {
    async fn apply_deliveries(
        &self,
        rows: &[DeliveryRecord],
        half_lives: HalfLives,
    ) -> Result<u64> {
        if rows.is_empty() {
            return Ok(0);
        }
        let mut rows = rows.to_vec();
        // Sorted, two nodes lock the rows they share in the same order.
        rows.sort_by(|a, b| {
            (&a.org, &a.copy, &a.kind, &a.key).cmp(&(&b.org, &b.copy, &b.kind, &b.key))
        });
        let mut columns = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for row in rows {
            columns.0.push(row.org);
            columns.1.push(row.copy);
            columns.2.push(row.kind);
            columns.3.push(row.key);
            columns.4.push(row.at);
        }
        write!(self, |c| async move {
            let counted: i64 = sqlx::query_scalar(DELIVER)
                .bind(columns.0)
                .bind(columns.1)
                .bind(columns.2)
                .bind(columns.3)
                .bind(columns.4)
                .bind(half_lives.long)
                .bind(half_lives.short)
                .fetch_one(&mut *c)
                .await
                .map_err(map_err)?;
            Ok::<_, StoreError>(u64::try_from(counted).unwrap_or(0))
        })
    }

    async fn reputation(
        &self,
        orgs: &[String],
        keys: &[(String, Vec<u8>)],
    ) -> Result<Vec<ReputationRecord>> {
        if orgs.is_empty() || keys.is_empty() {
            return Ok(Vec::new());
        }
        let (kinds, hashes): (Vec<String>, Vec<Vec<u8>>) = keys.iter().cloned().unzip();
        let rows = sqlx::query(AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM spam_reputation r \
             JOIN unnest($2::text[], $3::bytea[]) AS k(kind, key) \
               ON r.kind = k.kind AND r.key = k.key \
             WHERE r.org_id = ANY($1)"
        )))
        .bind(orgs)
        .bind(kinds)
        .bind(hashes)
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)?;
        rows.iter().map(record).collect()
    }

    async fn delivery_keys(
        &self,
        org: &str,
        copy: &[u8],
    ) -> Result<Option<Vec<(String, Vec<u8>)>>> {
        let rows = sqlx::query(
            "SELECT kind, key FROM spam_delivery WHERE org_id = $1 AND copy = $2 ORDER BY kind, key",
        )
        .bind(org)
        .bind(copy)
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)?;
        if rows.is_empty() {
            return Ok(None);
        }
        let mut keys = Vec::new();
        for row in rows {
            keys.push((
                row.try_get("kind").map_err(map_err)?,
                row.try_get("key").map_err(map_err)?,
            ));
        }
        Ok(Some(keys))
    }

    async fn report_reputation(
        &self,
        report: &SpamReport,
        keys: &[(String, Vec<u8>)],
        half_lives: HalfLives,
    ) -> Result<Option<ReportChange>> {
        let report = report.clone();
        let incoming = ReportClaim {
            label: report.label.clone(),
            order: report.order.clone(),
            at: report.at,
            ordered_at: report.at,
            keys: keys.to_vec(),
            target: None,
        };
        write!(self, |c| async move {
            sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
                .bind(REPORTS_LOCK)
                .execute(&mut *c)
                .await
                .map_err(map_err)?;
            let Some(decision) = claim_report(c, "reputation", &report, incoming).await? else {
                return Ok::<_, StoreError>(None);
            };
            // Exactly the decision's counts, on the claim's stored keys.
            let (kinds, hashes): (Vec<String>, Vec<Vec<u8>>) =
                decision.claim.keys.iter().cloned().unzip();
            if let Some((label, at)) = &decision.undo {
                let spam = label == "spam";
                sqlx::query(UNDO)
                    .bind(&report.org)
                    .bind(&kinds)
                    .bind(&hashes)
                    .bind(at)
                    .bind(if spam { 1.0 } else { 0.0 })
                    .bind(if spam { 0.0 } else { 1.0 })
                    .bind(half_lives.long)
                    .bind(half_lives.short)
                    .execute(&mut *c)
                    .await
                    .map_err(map_err)?;
            }
            if let Some((label, at)) = &decision.apply {
                let spam = label == "spam";
                let updates = decision
                    .claim
                    .keys
                    .iter()
                    .map(|(kind, key)| Update {
                        org: report.org.clone(),
                        kind: kind.clone(),
                        key: key.clone(),
                        messages: 0.0,
                        spam: if spam { 1.0 } else { 0.0 },
                        ham: if spam { 0.0 } else { 1.0 },
                        short: 0.0,
                        first_seen: *at,
                        at: *at,
                    })
                    .collect();
                upsert(c, updates, half_lives).await?;
            }
            Ok(decision.change)
        })
    }

    async fn spam_relations(
        &self,
        accounts: &[AccountId],
        address: &str,
        address_hash: &[u8],
        contacts: bool,
        correspondents: bool,
    ) -> Result<(Vec<AccountId>, Vec<AccountId>)> {
        if accounts.is_empty() || !(contacts || correspondents) {
            return Ok((Vec::new(), Vec::new()));
        }
        let ids: Vec<String> = accounts.iter().map(|a| a.to_string()).collect();
        let rows = sqlx::query(
            "SELECT a.account_id, \
               ($4 AND EXISTS (SELECT 1 FROM contact_email c \
                 WHERE c.account_id = a.account_id AND c.address = $2)) AS contact, \
               ($5 AND EXISTS (SELECT 1 FROM spam_correspondent s \
                 WHERE s.account_id = a.account_id AND s.address_hash = $3)) AS correspondent \
             FROM unnest($1::text[]) AS a(account_id)",
        )
        .bind(ids)
        .bind(rp_core::normalize_address(address))
        .bind(address_hash)
        .bind(contacts)
        .bind(correspondents)
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)?;
        let (mut known, mut wrote) = (Vec::new(), Vec::new());
        for row in rows {
            let id: String = row.try_get("account_id").map_err(map_err)?;
            let id: AccountId = id
                .parse()
                .map_err(|_| StoreError::Backend("malformed account id".into()))?;
            if row.try_get::<bool, _>("contact").map_err(map_err)? {
                known.push(id);
            }
            if row.try_get::<bool, _>("correspondent").map_err(map_err)? {
                wrote.push(id);
            }
        }
        Ok((known, wrote))
    }

    async fn record_correspondents(
        &self,
        account: AccountId,
        hashes: &[Vec<u8>],
        now: i64,
    ) -> Result<()> {
        let mut hashes = hashes.to_vec();
        hashes.sort();
        hashes.dedup();
        if hashes.is_empty() {
            return Ok(());
        }
        sqlx::query(
            "INSERT INTO spam_correspondent AS s (account_id, address_hash, last_at, count) \
             SELECT $1, h, $3, 1 FROM unnest($2::bytea[]) AS u(h) ORDER BY h \
             ON CONFLICT (account_id, address_hash) DO UPDATE SET \
               last_at = GREATEST(s.last_at, EXCLUDED.last_at), count = s.count + 1",
        )
        .bind(account.to_string())
        .bind(hashes)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(map_err)?;
        Ok(())
    }

    async fn reputation_entries(&self, kind: &str, key: &[u8]) -> Result<Vec<ReputationRecord>> {
        let rows = sqlx::query(AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM spam_reputation r WHERE r.kind = $1 AND r.key = $2 \
             ORDER BY r.org_id"
        )))
        .bind(kind)
        .bind(key)
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)?;
        rows.iter().map(record).collect()
    }

    async fn reset_reputation(&self, kind: &str, key: &[u8]) -> Result<u64> {
        let (kind, key) = (kind.to_owned(), key.to_vec());
        write!(self, |c| async move {
            // No report is between its claim and its counts meanwhile: a
            // first report's claim is not visible until it commits.
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(REPORTS_LOCK)
                .execute(&mut *c)
                .await
                .map_err(map_err)?;
            // Claims first, as reports lock them first. A claim left with
            // no key stays: it keeps its order (decide_claim rule 6).
            sqlx::query(
                "UPDATE spam_report SET (kinds, keys) = ( \
                   SELECT coalesce(array_agg(k ORDER BY i), '{}'), \
                     coalesce(array_agg(v ORDER BY i), '{}') \
                   FROM unnest(kinds, keys) WITH ORDINALITY AS u (k, v, i) \
                   WHERE NOT (k = $1 AND v = $2)) \
                 WHERE area = 'reputation' AND keys @> ARRAY[$2::bytea]",
            )
            .bind(&kind)
            .bind(&key)
            .execute(&mut *c)
            .await
            .map_err(map_err)?;
            Ok::<_, StoreError>(
                sqlx::query("DELETE FROM spam_reputation WHERE kind = $1 AND key = $2")
                    .bind(&kind)
                    .bind(&key)
                    .execute(&mut *c)
                    .await
                    .map_err(map_err)?
                    .rows_affected(),
            )
        })
    }

    async fn purge_reputation(
        &self,
        before: i64,
        deliveries_before: i64,
        now: i64,
        half_lives: HalfLives,
        negligible: f64,
        limit: i64,
    ) -> Result<u64> {
        // Housekeeping never waits for a writer: a row a report, a
        // delivery or a reset holds is skipped until the next run (so a
        // purge takes part in no lock cycle). Locking a row checks its
        // conditions again on its latest version: one written meanwhile
        // stays.
        const NEGLIGIBLE: &str = "updated_at < $1 \
             AND abs(spam_decay(messages, ($2 - updated_at)::float8, $3)) < $5 \
             AND abs(spam_decay(spam, ($2 - updated_at)::float8, $3)) < $5 \
             AND abs(spam_decay(ham, ($2 - updated_at)::float8, $3)) < $5 \
             AND abs(spam_decay(short, ($2 - updated_at)::float8, $4)) < $5";
        let mut purged = sqlx::query(AssertSqlSafe(format!(
            "DELETE FROM spam_reputation WHERE (org_id, kind, key) IN ( \
               SELECT org_id, kind, key FROM spam_reputation WHERE {NEGLIGIBLE} LIMIT $6 \
                 FOR UPDATE SKIP LOCKED)"
        )))
        .bind(before)
        .bind(now)
        .bind(half_lives.long)
        .bind(half_lives.short)
        .bind(negligible)
        .bind(limit)
        .execute(&self.pool)
        .await
        .map_err(map_err)?
        .rows_affected();
        // A reputation claim goes once what it counted is negligible, as
        // the counters do (a repeat of its label keeps `at`, rule 2, and
        // what it counted decays from there), and the label at its latest
        // order is older than the window too (a repeat moves that, so a
        // label told late never outlives the claim that would refuse it);
        // a campaign claim only with its fingerprint (purge_fingerprints).
        const SPENT: &str = "area = 'reputation' AND at < $1 AND ordered_at < $1 \
             AND spam_decay(1, ($2 - at)::float8, $3) < $4";
        purged += sqlx::query(AssertSqlSafe(format!(
            "DELETE FROM spam_report WHERE (area, reporter, digest) IN ( \
               SELECT area, reporter, digest FROM spam_report WHERE {SPENT} LIMIT $5 \
                 FOR UPDATE SKIP LOCKED)"
        )))
        .bind(before)
        .bind(now)
        .bind(half_lives.long)
        .bind(negligible)
        .bind(limit)
        .execute(&self.pool)
        .await
        .map_err(map_err)?
        .rows_affected();
        purged += sqlx::query(
            "DELETE FROM spam_correspondent WHERE (account_id, address_hash) IN ( \
               SELECT account_id, address_hash FROM spam_correspondent WHERE last_at < $1 LIMIT $2 \
                 FOR UPDATE SKIP LOCKED)",
        )
        .bind(before)
        .bind(limit)
        .execute(&self.pool)
        .await
        .map_err(map_err)?
        .rows_affected();
        purged += sqlx::query(
            // A copy's records go together, once its last presentation is
            // older than the window: a report never finds only some keys
            // (the address and domain stay with the first presentation's
            // time, a later network with its own).
            "DELETE FROM spam_delivery d WHERE (d.org_id, d.copy) IN ( \
               SELECT org_id, copy FROM spam_delivery WHERE at < $1 LIMIT $2 \
                 FOR UPDATE SKIP LOCKED) \
               AND NOT EXISTS (SELECT 1 FROM spam_delivery n \
                 WHERE n.org_id = d.org_id AND n.copy = d.copy AND n.at >= $1)",
        )
        .bind(deliveries_before)
        .bind(limit)
        .execute(&self.pool)
        .await
        .map_err(map_err)?
        .rows_affected();
        purged += sqlx::query(
            "DELETE FROM spam_campaign_sighting WHERE copy IN ( \
               SELECT copy FROM spam_campaign_sighting WHERE at < $1 LIMIT $2 \
                 FOR UPDATE SKIP LOCKED)",
        )
        .bind(deliveries_before)
        .bind(limit)
        .execute(&self.pool)
        .await
        .map_err(map_err)?
        .rows_affected();
        Ok(purged)
    }
}
