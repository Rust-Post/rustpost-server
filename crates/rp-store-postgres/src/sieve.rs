//! [`SieveStore`] on PostgreSQL. Plain SQL, written for PostgreSQL.
//!
//! Every write locks the account row first (`lock_account`, or the
//! `change_seq` reservation, which takes the same lock), so writes to one
//! account's filters, and its deliveries, are serialised: the one-active
//! rule, name uniqueness, the script count, reply claims and daily caps are
//! all checked under that lock. The partial unique index and the
//! `ON CONFLICT … WHERE` claims back the same rules on their own.

use crate::blob_changes::BlobChanges;
use crate::ops::{self, log_change, reserve};
use crate::{PostgresStore, map_err};
use async_trait::async_trait;
use rp_core::{AccountId, Seq};
use rp_store::sieve::*;
use rp_store::{Delivered, NewEmail, StoreError};
use sqlx::Row;
use sqlx::postgres::PgRow;

type Conn = sqlx::PgConnection;

fn e(error: sqlx::Error) -> SieveStoreError {
    SieveStoreError::Store(map_err(error))
}

fn refused(why: SieveRefusal) -> SieveStoreError {
    SieveStoreError::Refused(why)
}

macro_rules! tx {
    ($self:ident, |$c:ident| $op:expr) => {{
        let mut tx = $self.pool.begin().await.map_err(e)?;
        let result = {
            let $c = &mut *tx;
            $op.await?
        };
        tx.commit().await.map_err(e)?;
        Ok(result)
    }};
}

macro_rules! rd {
    ($self:ident, |$c:ident| $op:expr) => {{
        let mut guard = $self.pool.acquire().await.map_err(e)?;
        let $c = &mut *guard;
        $op.await
    }};
}

const META_COLUMNS: &str = "id, name, size, is_active, modseq, created_at, updated_at, \
    error_count, last_error, last_error_at, last_notice_at";

const RUN_COLUMNS: &str = "id, mailbox_id, name, script, state, total, processed, matched, \
    cursor_uid, error, created_at, finished_at, modseq";

const SETTINGS_COLUMNS: &str = "revision, enabled, managesieve, max_script_bytes, max_scripts, \
    redirect, max_redirects_per_message, max_redirects_per_day, vacation, updated_at";

const VACATION_COLUMNS: &str =
    "is_enabled, from_date, to_date, subject, text_body, interval_days, modseq, updated_at";

fn u64_of(row: &PgRow, column: &str) -> SieveResult<u64> {
    Ok(row.try_get::<i64, _>(column).map_err(e)?.max(0) as u64)
}

fn u32_of(row: &PgRow, column: &str) -> SieveResult<u32> {
    Ok(u32::try_from(row.try_get::<i64, _>(column).map_err(e)?.max(0)).unwrap_or(u32::MAX))
}

fn meta_from(row: &PgRow) -> SieveResult<ScriptMetaRecord> {
    Ok(ScriptMetaRecord {
        id: row.try_get("id").map_err(e)?,
        name: row.try_get("name").map_err(e)?,
        size: u64_of(row, "size")?,
        is_active: row.try_get("is_active").map_err(e)?,
        modseq: row.try_get("modseq").map_err(e)?,
        created_at: row.try_get("created_at").map_err(e)?,
        updated_at: row.try_get("updated_at").map_err(e)?,
        error_count: u64_of(row, "error_count")?,
        last_error: row.try_get("last_error").map_err(e)?,
        last_error_at: row.try_get("last_error_at").map_err(e)?,
        last_notice_at: row.try_get("last_notice_at").map_err(e)?,
    })
}

fn script_from(row: &PgRow) -> SieveResult<ScriptRecord> {
    Ok(ScriptRecord {
        meta: meta_from(row)?,
        content: row.try_get("content").map_err(e)?,
    })
}

fn run_from(row: &PgRow) -> SieveResult<RunRecord> {
    Ok(RunRecord {
        id: row.try_get("id").map_err(e)?,
        mailbox_id: row.try_get("mailbox_id").map_err(e)?,
        name: row.try_get("name").map_err(e)?,
        script: row.try_get("script").map_err(e)?,
        state: row.try_get("state").map_err(e)?,
        total: u64_of(row, "total")?,
        processed: u64_of(row, "processed")?,
        matched: u64_of(row, "matched")?,
        cursor_uid: u32_of(row, "cursor_uid")?,
        error: row.try_get("error").map_err(e)?,
        created_at: row.try_get("created_at").map_err(e)?,
        finished_at: row.try_get("finished_at").map_err(e)?,
        modseq: row.try_get("modseq").map_err(e)?,
    })
}

fn settings_from(row: &PgRow) -> SieveResult<SieveSettingsRecord> {
    Ok(SieveSettingsRecord {
        revision: row.try_get("revision").map_err(e)?,
        enabled: row.try_get("enabled").map_err(e)?,
        managesieve: row.try_get("managesieve").map_err(e)?,
        max_script_bytes: u64_of(row, "max_script_bytes")?,
        max_scripts: u32_of(row, "max_scripts")?,
        redirect: row.try_get("redirect").map_err(e)?,
        max_redirects_per_message: u32_of(row, "max_redirects_per_message")?,
        max_redirects_per_day: u32_of(row, "max_redirects_per_day")?,
        vacation: row.try_get("vacation").map_err(e)?,
        updated_at: row.try_get("updated_at").map_err(e)?,
    })
}

fn domain_from(row: &PgRow) -> SieveResult<DomainSieveRecord> {
    let per_day: Option<i64> = row.try_get("max_redirects_per_day").map_err(e)?;
    Ok(DomainSieveRecord {
        enabled: row.try_get("enabled").map_err(e)?,
        redirect: row.try_get("redirect").map_err(e)?,
        max_redirects_per_day: per_day.map(|n| u32::try_from(n.max(0)).unwrap_or(u32::MAX)),
        vacation: row.try_get("vacation").map_err(e)?,
        updated_at: row.try_get("updated_at").map_err(e)?,
    })
}

fn vacation_from(row: &PgRow) -> SieveResult<VacationRecord> {
    Ok(VacationRecord {
        is_enabled: row.try_get("is_enabled").map_err(e)?,
        from_date: row.try_get("from_date").map_err(e)?,
        to_date: row.try_get("to_date").map_err(e)?,
        subject: row.try_get("subject").map_err(e)?,
        text_body: row.try_get("text_body").map_err(e)?,
        interval_days: u32_of(row, "interval_days")?,
        modseq: row.try_get("modseq").map_err(e)?,
        updated_at: row.try_get("updated_at").map_err(e)?,
    })
}

/// Takes the account row lock without using a sequence number, so a
/// change that turns out to change nothing leaves no trace.
async fn lock_account(conn: &mut Conn, account: AccountId) -> SieveResult<()> {
    let found: Option<i64> =
        sqlx::query_scalar("SELECT change_seq FROM account WHERE id = $1 FOR UPDATE")
            .bind(account.to_string())
            .fetch_optional(&mut *conn)
            .await
            .map_err(e)?;
    found
        .map(|_| ())
        .ok_or(SieveStoreError::Store(StoreError::NotFound("account")))
}

/// Reserves one sequence number and logs one change with it.
async fn log(
    conn: &mut Conn,
    account: AccountId,
    kind: &str,
    object: i64,
    op: &str,
) -> SieveResult<Seq> {
    let seq = reserve(conn, account, 1).await?;
    log_change(conn, account, seq, kind, object, op).await?;
    Ok(seq)
}

async fn scripts(conn: &mut Conn, account: AccountId) -> SieveResult<Vec<ScriptRecord>> {
    let sql = format!(
        "SELECT {META_COLUMNS}, content FROM sieve_script WHERE account_id = $1 \
         ORDER BY created_at, id"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(account.to_string())
        .fetch_all(&mut *conn)
        .await
        .map_err(e)?;
    rows.iter().map(script_from).collect()
}

async fn script(
    conn: &mut Conn,
    account: AccountId,
    id: ScriptId,
) -> SieveResult<Option<ScriptRecord>> {
    let sql = format!(
        "SELECT {META_COLUMNS}, content FROM sieve_script WHERE account_id = $1 AND id = $2"
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(account.to_string())
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)?
        .map(|row| script_from(&row))
        .transpose()
}

async fn script_by_name(
    conn: &mut Conn,
    account: AccountId,
    name: String,
) -> SieveResult<Option<ScriptRecord>> {
    let sql = format!(
        "SELECT {META_COLUMNS}, content FROM sieve_script WHERE account_id = $1 AND name = $2"
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(account.to_string())
        .bind(name)
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)?
        .map(|row| script_from(&row))
        .transpose()
}

async fn name_owner(
    conn: &mut Conn,
    account: AccountId,
    name: &str,
) -> SieveResult<Option<ScriptId>> {
    sqlx::query_scalar("SELECT id FROM sieve_script WHERE account_id = $1 AND name = $2")
        .bind(account.to_string())
        .bind(name)
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)
}

/// Makes `id` the only active script (or none). Logs every script whose
/// state changed except `quiet`, which the caller logged already.
async fn activate(
    conn: &mut Conn,
    account: AccountId,
    id: Option<ScriptId>,
    quiet: Option<ScriptId>,
    now: i64,
) -> SieveResult<Vec<ScriptId>> {
    let active: Option<ScriptId> =
        sqlx::query_scalar("SELECT id FROM sieve_script WHERE account_id = $1 AND is_active")
            .bind(account.to_string())
            .fetch_optional(&mut *conn)
            .await
            .map_err(e)?;
    if active == id {
        return Ok(Vec::new());
    }
    let mut changed = Vec::new();
    // Deactivation first, so the partial unique index never sees two.
    if let Some(old) = active {
        sqlx::query(
            "UPDATE sieve_script SET is_active = FALSE, updated_at = $3 \
             WHERE account_id = $1 AND id = $2",
        )
        .bind(account.to_string())
        .bind(old)
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
        changed.push(old);
    }
    if let Some(new) = id {
        sqlx::query(
            "UPDATE sieve_script SET is_active = TRUE, updated_at = $3 \
             WHERE account_id = $1 AND id = $2",
        )
        .bind(account.to_string())
        .bind(new)
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
        changed.push(new);
    }
    for script in &changed {
        if Some(*script) != quiet {
            log(conn, account, KIND_SIEVE_SCRIPT, *script, "u").await?;
        }
    }
    Ok(changed)
}

async fn put_script(
    conn: &mut Conn,
    account: AccountId,
    write: ScriptWrite,
) -> SieveResult<ScriptWritten> {
    lock_account(conn, account).await?;
    let id = match write.id {
        None => {
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM sieve_script WHERE account_id = $1")
                    .bind(account.to_string())
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(e)?;
            if count >= i64::from(write.max_scripts) {
                return Err(refused(SieveRefusal::TooManyScripts));
            }
            let content = write
                .content
                .ok_or(SieveStoreError::Store(StoreError::Backend(
                    "a new script needs content".into(),
                )))?;
            if let Some(name) = &write.name
                && let Some(existing) = name_owner(conn, account, name).await?
            {
                return Err(refused(SieveRefusal::NameTaken { existing }));
            }
            let seq = reserve(conn, account, 1).await?;
            let name = write.name.unwrap_or_else(|| format!("script-{seq}"));
            if let Some(existing) = name_owner(conn, account, &name).await? {
                return Err(refused(SieveRefusal::NameTaken { existing }));
            }
            sqlx::query(
                "INSERT INTO sieve_script (account_id, id, name, content, size, is_active, \
                 modseq, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, FALSE, $2, $6, $6)",
            )
            .bind(account.to_string())
            .bind(seq)
            .bind(&name)
            .bind(&content)
            .bind(content.len() as i64)
            .bind(write.now)
            .execute(&mut *conn)
            .await
            .map_err(e)?;
            log_change(conn, account, seq, KIND_SIEVE_SCRIPT, seq, "c").await?;
            seq
        }
        Some(id) => {
            let current = script(conn, account, id)
                .await?
                .ok_or(refused(SieveRefusal::NotFound))?;
            if let Some(name) = &write.name
                && *name != current.meta.name
                && let Some(existing) = name_owner(conn, account, name).await?
            {
                return Err(refused(SieveRefusal::NameTaken { existing }));
            }
            let renamed = write
                .name
                .as_ref()
                .is_some_and(|name| *name != current.meta.name);
            let rewritten = write
                .content
                .as_ref()
                .is_some_and(|content| *content != current.content);
            if renamed || rewritten {
                let seq = log(conn, account, KIND_SIEVE_SCRIPT, id, "u").await?;
                let name = write.name.unwrap_or(current.meta.name);
                if rewritten {
                    let content = write.content.unwrap_or_default();
                    // New content starts with a clean error record.
                    sqlx::query(
                        "UPDATE sieve_script SET name = $3, content = $4, size = $5, modseq = $6, \
                         updated_at = $7, error_count = 0, last_error = NULL, \
                         last_error_at = NULL, last_notice_at = NULL \
                         WHERE account_id = $1 AND id = $2",
                    )
                    .bind(account.to_string())
                    .bind(id)
                    .bind(&name)
                    .bind(&content)
                    .bind(content.len() as i64)
                    .bind(seq)
                    .bind(write.now)
                    .execute(&mut *conn)
                    .await
                    .map_err(e)?;
                } else {
                    sqlx::query(
                        "UPDATE sieve_script SET name = $3, updated_at = $4 \
                         WHERE account_id = $1 AND id = $2",
                    )
                    .bind(account.to_string())
                    .bind(id)
                    .bind(&name)
                    .bind(write.now)
                    .execute(&mut *conn)
                    .await
                    .map_err(e)?;
                }
                // Logged above: activation need not log it again.
                if write.activate {
                    let changed = activate(conn, account, Some(id), Some(id), write.now).await?;
                    return finish(conn, account, id, changed).await;
                }
            }
            id
        }
    };
    let changed = if write.activate {
        let quiet = (write.id.is_none()).then_some(id);
        activate(conn, account, Some(id), quiet, write.now).await?
    } else {
        Vec::new()
    };
    finish(conn, account, id, changed).await
}

async fn finish(
    conn: &mut Conn,
    account: AccountId,
    id: ScriptId,
    activation_changed: Vec<ScriptId>,
) -> SieveResult<ScriptWritten> {
    let meta = script(conn, account, id)
        .await?
        .ok_or(refused(SieveRefusal::NotFound))?
        .meta;
    Ok(ScriptWritten {
        meta,
        activation_changed,
    })
}

async fn delete_script(conn: &mut Conn, account: AccountId, id: ScriptId) -> SieveResult<()> {
    lock_account(conn, account).await?;
    let active: Option<bool> =
        sqlx::query_scalar("SELECT is_active FROM sieve_script WHERE account_id = $1 AND id = $2")
            .bind(account.to_string())
            .bind(id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(e)?;
    match active {
        None => return Err(refused(SieveRefusal::NotFound)),
        Some(true) => return Err(refused(SieveRefusal::IsActive)),
        Some(false) => {}
    }
    sqlx::query("DELETE FROM sieve_script WHERE account_id = $1 AND id = $2")
        .bind(account.to_string())
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    log(conn, account, KIND_SIEVE_SCRIPT, id, "d").await?;
    Ok(())
}

async fn activate_script(
    conn: &mut Conn,
    account: AccountId,
    id: Option<ScriptId>,
    now: i64,
) -> SieveResult<Vec<ScriptId>> {
    lock_account(conn, account).await?;
    if let Some(id) = id
        && script(conn, account, id).await?.is_none()
    {
        return Err(refused(SieveRefusal::NotFound));
    }
    activate(conn, account, id, None, now).await
}

async fn suspension(conn: &mut Conn, account: AccountId) -> SieveResult<Option<SuspensionRecord>> {
    let row = sqlx::query(
        "SELECT suspended, suspended_by, suspended_at, suspend_reason FROM sieve_account \
         WHERE account_id = $1",
    )
    .bind(account.to_string())
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?;
    let Some(row) = row else { return Ok(None) };
    if !row.try_get::<bool, _>("suspended").map_err(e)? {
        return Ok(None);
    }
    Ok(Some(SuspensionRecord {
        by: row.try_get("suspended_by").map_err(e)?,
        at: row
            .try_get::<Option<i64>, _>("suspended_at")
            .map_err(e)?
            .unwrap_or(0),
        reason: row.try_get("suspend_reason").map_err(e)?,
    }))
}

async fn set_suspension(
    conn: &mut Conn,
    account: AccountId,
    record: Option<SuspensionRecord>,
) -> SieveResult<()> {
    lock_account(conn, account).await?;
    let (suspended, by, at, reason) = match record {
        Some(r) => (true, r.by, Some(r.at), r.reason),
        None => (false, None, None, None),
    };
    sqlx::query(
        "INSERT INTO sieve_account (account_id, suspended, suspended_by, suspended_at, \
         suspend_reason) VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (account_id) DO UPDATE SET suspended = $2, suspended_by = $3, \
         suspended_at = $4, suspend_reason = $5",
    )
    .bind(account.to_string())
    .bind(suspended)
    .bind(by)
    .bind(at)
    .bind(reason)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    // The webmail's banners follow the script state.
    log(conn, account, KIND_SIEVE_SCRIPT, 0, "u").await?;
    Ok(())
}

async fn settings(conn: &mut Conn) -> SieveResult<SieveSettingsRecord> {
    let sql = format!("SELECT {SETTINGS_COLUMNS} FROM sieve_settings WHERE id = 1");
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .fetch_one(&mut *conn)
        .await
        .map_err(e)?;
    settings_from(&row)
}

async fn update_settings(
    conn: &mut Conn,
    s: SieveSettingsRecord,
) -> SieveResult<SieveSettingsRecord> {
    let sql = format!(
        "UPDATE sieve_settings SET revision = revision + 1, enabled = $1, managesieve = $2, \
         max_script_bytes = $3, max_scripts = $4, redirect = $5, \
         max_redirects_per_message = $6, max_redirects_per_day = $7, vacation = $8, \
         updated_at = $9 WHERE id = 1 RETURNING {SETTINGS_COLUMNS}"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(s.enabled)
        .bind(s.managesieve)
        .bind(s.max_script_bytes as i64)
        .bind(i64::from(s.max_scripts))
        .bind(&s.redirect)
        .bind(i64::from(s.max_redirects_per_message))
        .bind(i64::from(s.max_redirects_per_day))
        .bind(s.vacation)
        .bind(s.updated_at)
        .fetch_one(&mut *conn)
        .await
        .map_err(e)?;
    settings_from(&row)
}

async fn domain_settings(
    conn: &mut Conn,
    domain: String,
) -> SieveResult<Option<DomainSieveRecord>> {
    sqlx::query(
        "SELECT enabled, redirect, max_redirects_per_day, vacation, updated_at \
         FROM sieve_domain_settings WHERE domain = $1",
    )
    .bind(domain)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?
    .map(|row| domain_from(&row))
    .transpose()
}

async fn set_domain_settings(
    conn: &mut Conn,
    domain: String,
    r: DomainSieveRecord,
) -> SieveResult<()> {
    if !ops::domain_exists(conn, &domain).await? {
        return Err(SieveStoreError::Store(StoreError::NotFound("domain")));
    }
    sqlx::query(
        "INSERT INTO sieve_domain_settings (domain, enabled, redirect, \
         max_redirects_per_day, vacation, updated_at) VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (domain) DO UPDATE SET enabled = $2, redirect = $3, \
         max_redirects_per_day = $4, vacation = $5, updated_at = $6",
    )
    .bind(&domain)
    .bind(r.enabled)
    .bind(r.redirect)
    .bind(r.max_redirects_per_day.map(i64::from))
    .bind(r.vacation)
    .bind(r.updated_at)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    sqlx::query("UPDATE sieve_settings SET revision = revision + 1 WHERE id = 1")
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    Ok(())
}

async fn vacation(conn: &mut Conn, account: AccountId) -> SieveResult<VacationRecord> {
    let sql = format!("SELECT {VACATION_COLUMNS} FROM vacation_response WHERE account_id = $1");
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(account.to_string())
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)?;
    match row {
        Some(row) => vacation_from(&row),
        None => Ok(VacationRecord::default()),
    }
}

async fn set_vacation(
    conn: &mut Conn,
    account: AccountId,
    r: VacationRecord,
) -> SieveResult<VacationRecord> {
    let seq = log(conn, account, KIND_VACATION_RESPONSE, 0, "u").await?;
    sqlx::query(
        "INSERT INTO vacation_response (account_id, is_enabled, from_date, to_date, subject, \
         text_body, interval_days, modseq, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (account_id) DO UPDATE SET is_enabled = $2, from_date = $3, to_date = $4, \
         subject = $5, text_body = $6, interval_days = $7, modseq = $8, updated_at = $9",
    )
    .bind(account.to_string())
    .bind(r.is_enabled)
    .bind(r.from_date)
    .bind(r.to_date)
    .bind(&r.subject)
    .bind(&r.text_body)
    .bind(i64::from(r.interval_days))
    .bind(seq)
    .bind(r.updated_at)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    vacation(conn, account).await
}

async fn delivery_context(
    conn: &mut Conn,
    account: AccountId,
) -> SieveResult<SieveDeliveryContext> {
    let login: Option<String> = sqlx::query_scalar("SELECT login FROM account WHERE id = $1")
        .bind(account.to_string())
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)?;
    let login = login.ok_or(SieveStoreError::Store(StoreError::NotFound("account")))?;
    let domain = match rp_core::domain_of(&login) {
        Some(domain) => domain_settings(conn, domain.to_owned()).await?,
        None => None,
    };
    let sql = format!(
        "SELECT {META_COLUMNS}, content FROM sieve_script WHERE account_id = $1 AND is_active"
    );
    let active = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(account.to_string())
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)?
        .map(|row| script_from(&row))
        .transpose()?;
    let mut addresses: Vec<String> =
        sqlx::query_scalar("SELECT address FROM address WHERE account_id = $1 ORDER BY address")
            .bind(account.to_string())
            .fetch_all(&mut *conn)
            .await
            .map_err(e)?;
    let login = rp_core::normalize_address(&login);
    addresses.retain(|a| *a != login);
    addresses.insert(0, login);
    Ok(SieveDeliveryContext {
        settings: settings(conn).await?,
        domain,
        suspension: suspension(conn, account).await?,
        active,
        vacation: vacation(conn, account).await?,
        addresses,
    })
}

/// Adds `n` to a daily counter unless that passes `cap`, and says
/// whether it did (docs/sieve.md 2.7).
async fn count(
    conn: &mut Conn,
    account: AccountId,
    day: i64,
    column: &'static str,
    n: u32,
    cap: u32,
) -> SieveResult<bool> {
    if n > cap {
        return Ok(false);
    }
    let sql = format!(
        "INSERT INTO sieve_counter (account_id, day, {column}) VALUES ($1, $2, $3) \
         ON CONFLICT (account_id, day) DO UPDATE SET {column} = sieve_counter.{column} + $3 \
         WHERE sieve_counter.{column} + $3 <= $4 RETURNING 1"
    );
    let row: Option<i32> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(account.to_string())
        .bind(day)
        .bind(i64::from(n))
        .bind(i64::from(cap))
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)?;
    Ok(row.is_some())
}

/// The claim of section 2.7: only one delivery gets the row back.
async fn claim_reply(
    conn: &mut Conn,
    account: AccountId,
    claim: &ReplyClaim,
    now: i64,
) -> SieveResult<bool> {
    let row: Option<i32> = sqlx::query_scalar(
        "INSERT INTO sieve_vacation_sent (account_id, tracking_key, recipient, sent_at, \
         expires_at) VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (account_id, tracking_key, recipient) DO UPDATE \
         SET sent_at = EXCLUDED.sent_at, expires_at = EXCLUDED.expires_at \
         WHERE sieve_vacation_sent.expires_at <= $4 RETURNING 1",
    )
    .bind(account.to_string())
    .bind(&claim.tracking_key)
    .bind(&claim.recipient)
    .bind(now)
    .bind(claim.expires_at)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?;
    Ok(row.is_some())
}

async fn deliver_planned(conn: &mut Conn, d: NewDelivery) -> SieveResult<DeliveryWritten> {
    let account = d.account_id;
    lock_account(conn, account).await?;
    // The parts can have different bytes: all their blob rows at the end.
    let mut blobs = BlobChanges::default();
    let mut delivered = Vec::with_capacity(d.emails.len());
    for email in d.emails {
        delivered.push(ops::deliver_to(conn, email, false, &mut blobs).await?);
    }
    let day = d.now.div_euclid(86_400);
    let mut redirect_queued = true;
    if let Some(message) = d.redirect {
        if count(
            conn,
            account,
            day,
            "redirects",
            d.redirect_count,
            d.max_redirects_per_day,
        )
        .await?
        {
            ops::enqueue_with(conn, message, &mut blobs).await?;
        } else {
            redirect_queued = false;
            if let Some(email) = d.redirect_fallback {
                delivered.push(ops::deliver_to(conn, email, false, &mut blobs).await?);
            }
        }
    }
    let reply = match d.reply {
        None => ReplyWritten::None,
        Some((message, claim)) => {
            if !claim_reply(conn, account, &claim, d.now).await? {
                ReplyWritten::Recent
            } else if !count(conn, account, day, "replies", 1, d.max_replies_per_day).await? {
                // The claim must not stand for a reply that was not sent.
                sqlx::query(
                    "DELETE FROM sieve_vacation_sent WHERE account_id = $1 AND \
                     tracking_key = $2 AND recipient = $3",
                )
                .bind(account.to_string())
                .bind(&claim.tracking_key)
                .bind(&claim.recipient)
                .execute(&mut *conn)
                .await
                .map_err(e)?;
                ReplyWritten::Limit
            } else {
                ops::enqueue_with(conn, message, &mut blobs).await?;
                trim_reply_records(conn, account).await?;
                ReplyWritten::Queued
            }
        }
    };
    for notice in d.notices {
        ops::enqueue_with(conn, notice, &mut blobs).await?;
    }
    let mut error_count = None;
    if let Some(error) = d.script_error {
        let n: Option<i64> = sqlx::query_scalar(
            "UPDATE sieve_script SET error_count = error_count + 1, last_error = $4, \
             last_error_at = $5 WHERE account_id = $1 AND id = $2 AND modseq = $3 \
             RETURNING error_count",
        )
        .bind(account.to_string())
        .bind(error.script)
        .bind(error.modseq)
        .bind(&error.message)
        .bind(d.now)
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)?;
        if let Some(n) = n {
            log(conn, account, KIND_SIEVE_SCRIPT, error.script, "u").await?;
            error_count = Some(n.max(0) as u64);
        }
    }
    blobs.apply(conn, ops::now()).await?;
    Ok(DeliveryWritten {
        delivered,
        redirect_queued,
        reply,
        error_count,
    })
}

/// Keeps the newest [`MAX_REPLY_RECORDS`] reply records of the account.
async fn trim_reply_records(conn: &mut Conn, account: AccountId) -> SieveResult<()> {
    sqlx::query(
        "DELETE FROM sieve_vacation_sent WHERE account_id = $1 AND (tracking_key, recipient) IN \
         (SELECT tracking_key, recipient FROM sieve_vacation_sent WHERE account_id = $1 \
          ORDER BY sent_at DESC, tracking_key, recipient OFFSET $2)",
    )
    .bind(account.to_string())
    .bind(MAX_REPLY_RECORDS)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    Ok(())
}

async fn store_notice(
    conn: &mut Conn,
    id: ScriptId,
    email: NewEmail,
    now: i64,
) -> SieveResult<Option<Delivered>> {
    let account = email.account_id;
    lock_account(conn, account).await?;
    let claimed: Option<i32> = sqlx::query_scalar(
        "UPDATE sieve_script SET last_notice_at = $3 WHERE account_id = $1 AND id = $2 \
         AND (last_notice_at IS NULL OR last_notice_at <= $3 - 86400) RETURNING 1",
    )
    .bind(account.to_string())
    .bind(id)
    .bind(now)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?;
    if claimed.is_none() {
        return Ok(None);
    }
    Ok(Some(ops::deliver(conn, email).await?))
}

async fn create_run(conn: &mut Conn, account: AccountId, run: NewRun) -> SieveResult<RunRecord> {
    lock_account(conn, account).await?;
    let busy: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM sieve_run WHERE account_id = $1 AND state IN ('queued', 'running') \
         LIMIT 1",
    )
    .bind(account.to_string())
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?;
    if busy.is_some() {
        return Err(refused(SieveRefusal::RunBusy));
    }
    let seq = reserve(conn, account, 1).await?;
    sqlx::query(
        "INSERT INTO sieve_run (account_id, id, mailbox_id, name, script, state, created_at, \
         modseq) VALUES ($1, $2, $3, $4, $5, 'queued', $6, $2)",
    )
    .bind(account.to_string())
    .bind(seq)
    .bind(run.mailbox_id)
    .bind(&run.name)
    .bind(&run.script)
    .bind(run.now)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    log_change(conn, account, seq, KIND_SIEVE_RUN, seq, "c").await?;
    load_run(conn, account, seq)
        .await?
        .ok_or(refused(SieveRefusal::NotFound))
}

async fn load_run(
    conn: &mut Conn,
    account: AccountId,
    id: RunId,
) -> SieveResult<Option<RunRecord>> {
    let sql = format!("SELECT {RUN_COLUMNS} FROM sieve_run WHERE account_id = $1 AND id = $2");
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(account.to_string())
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)?
        .map(|row| run_from(&row))
        .transpose()
}

async fn runs(conn: &mut Conn, account: AccountId, since: i64) -> SieveResult<Vec<RunRecord>> {
    let sql = format!(
        "SELECT {RUN_COLUMNS} FROM sieve_run WHERE account_id = $1 AND created_at >= $2 \
         ORDER BY created_at DESC, id DESC"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(account.to_string())
        .bind(since)
        .fetch_all(&mut *conn)
        .await
        .map_err(e)?;
    rows.iter().map(run_from).collect()
}

async fn cancel_run(conn: &mut Conn, account: AccountId, id: RunId, now: i64) -> SieveResult<bool> {
    lock_account(conn, account).await?;
    let Some(run) = load_run(conn, account, id).await? else {
        return Ok(false);
    };
    if run.state == RUN_QUEUED || run.state == RUN_RUNNING {
        let seq = log(conn, account, KIND_SIEVE_RUN, id, "u").await?;
        sqlx::query(
            "UPDATE sieve_run SET state = 'cancelled', finished_at = $3, lease_owner = NULL, \
             lease_expires_at = NULL, modseq = $4 WHERE account_id = $1 AND id = $2",
        )
        .bind(account.to_string())
        .bind(id)
        .bind(now)
        .bind(seq)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    } else {
        sqlx::query("DELETE FROM sieve_run WHERE account_id = $1 AND id = $2")
            .bind(account.to_string())
            .bind(id)
            .execute(&mut *conn)
            .await
            .map_err(e)?;
        log(conn, account, KIND_SIEVE_RUN, id, "d").await?;
    }
    Ok(true)
}

/// As the calendar queues: `FOR UPDATE SKIP LOCKED` in the subquery, the
/// conditions repeated outside for a row re-checked after a lock wait.
async fn claim_run(
    conn: &mut Conn,
    owner: String,
    now: i64,
    until: i64,
) -> SieveResult<Option<ClaimedRun>> {
    let due = "(state = 'queued' OR (state = 'running' AND \
               (lease_expires_at IS NULL OR lease_expires_at <= $3)))";
    let sql = format!(
        "UPDATE sieve_run SET state = 'running', lease_owner = $1, lease_expires_at = $2 \
         WHERE {due} AND (account_id, id) IN (SELECT account_id, id FROM sieve_run \
         WHERE {due} ORDER BY created_at, id LIMIT 1 FOR UPDATE SKIP LOCKED) \
         RETURNING account_id, {RUN_COLUMNS}"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(owner)
        .bind(until)
        .bind(now)
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)?;
    let Some(row) = row else { return Ok(None) };
    let account: AccountId = row
        .try_get::<String, _>("account_id")
        .map_err(e)?
        .parse()
        .map_err(|_| SieveStoreError::Store(StoreError::Backend("malformed id".into())))?;
    Ok(Some(ClaimedRun {
        account_id: account,
        run: run_from(&row)?,
    }))
}

async fn record_run(
    conn: &mut Conn,
    account: AccountId,
    id: RunId,
    owner: String,
    p: RunProgress,
) -> SieveResult<bool> {
    let finished = p.state != RUN_RUNNING;
    let updated = sqlx::query(
        "UPDATE sieve_run SET state = $4, total = $5, processed = $6, matched = $7, \
         cursor_uid = $8, error = $9, finished_at = $10, \
         lease_owner = CASE WHEN $11 THEN NULL ELSE lease_owner END, \
         lease_expires_at = CASE WHEN $11 THEN NULL ELSE $12 END \
         WHERE account_id = $1 AND id = $2 AND lease_owner = $3 AND state = 'running'",
    )
    .bind(account.to_string())
    .bind(id)
    .bind(owner)
    .bind(&p.state)
    .bind(p.total as i64)
    .bind(p.processed as i64)
    .bind(p.matched as i64)
    .bind(i64::from(p.cursor_uid))
    .bind(&p.error)
    .bind(p.finished_at)
    .bind(finished)
    .bind(p.lease_until)
    .execute(&mut *conn)
    .await
    .map_err(e)?
    .rows_affected();
    if updated == 0 {
        return Ok(false);
    }
    if p.log || finished {
        let seq = log(conn, account, KIND_SIEVE_RUN, id, "u").await?;
        sqlx::query("UPDATE sieve_run SET modseq = $3 WHERE account_id = $1 AND id = $2")
            .bind(account.to_string())
            .bind(id)
            .bind(seq)
            .execute(&mut *conn)
            .await
            .map_err(e)?;
    }
    Ok(true)
}

async fn purge(conn: &mut Conn, now: i64, runs_before: i64) -> SieveResult<u64> {
    let mut removed = 0;
    removed += sqlx::query("DELETE FROM sieve_vacation_sent WHERE expires_at <= $1")
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(e)?
        .rows_affected();
    removed += sqlx::query("DELETE FROM sieve_counter WHERE day < $1")
        .bind(now.div_euclid(86_400) - 1)
        .execute(&mut *conn)
        .await
        .map_err(e)?
        .rows_affected();
    removed += sqlx::query(
        "DELETE FROM sieve_run WHERE state IN ('done', 'failed', 'cancelled') \
         AND finished_at < $1",
    )
    .bind(runs_before)
    .execute(&mut *conn)
    .await
    .map_err(e)?
    .rows_affected();
    Ok(removed)
}

#[async_trait]
impl SieveStore for PostgresStore {
    async fn sieve_scripts(&self, account: AccountId) -> SieveResult<Vec<ScriptRecord>> {
        rd!(self, |c| scripts(c, account))
    }

    async fn sieve_script(
        &self,
        account: AccountId,
        id: ScriptId,
    ) -> SieveResult<Option<ScriptRecord>> {
        rd!(self, |c| script(c, account, id))
    }

    async fn sieve_script_by_name(
        &self,
        account: AccountId,
        name: &str,
    ) -> SieveResult<Option<ScriptRecord>> {
        let name = name.to_owned();
        rd!(self, |c| script_by_name(c, account, name))
    }

    async fn put_sieve_script(
        &self,
        account: AccountId,
        write: ScriptWrite,
    ) -> SieveResult<ScriptWritten> {
        tx!(self, |c| put_script(c, account, write))
    }

    async fn delete_sieve_script(&self, account: AccountId, id: ScriptId) -> SieveResult<()> {
        tx!(self, |c| delete_script(c, account, id))
    }

    async fn activate_sieve_script(
        &self,
        account: AccountId,
        id: Option<ScriptId>,
        now: i64,
    ) -> SieveResult<Vec<ScriptId>> {
        tx!(self, |c| activate_script(c, account, id, now))
    }

    async fn sieve_state(&self, account: AccountId, kind: &str) -> SieveResult<Seq> {
        let kind = kind.to_owned();
        let mut guard = self.pool.acquire().await.map_err(e)?;
        Ok(ops::state(&mut guard, account, &kind).await?)
    }

    async fn sieve_suspension(&self, account: AccountId) -> SieveResult<Option<SuspensionRecord>> {
        rd!(self, |c| suspension(c, account))
    }

    async fn set_sieve_suspension(
        &self,
        account: AccountId,
        record: Option<SuspensionRecord>,
    ) -> SieveResult<()> {
        tx!(self, |c| set_suspension(c, account, record))
    }

    async fn sieve_settings(&self) -> SieveResult<SieveSettingsRecord> {
        rd!(self, |c| settings(c))
    }

    async fn update_sieve_settings(
        &self,
        record: SieveSettingsRecord,
    ) -> SieveResult<SieveSettingsRecord> {
        tx!(self, |c| update_settings(c, record))
    }

    async fn domain_sieve_settings(&self, domain: &str) -> SieveResult<Option<DomainSieveRecord>> {
        let domain = domain.to_owned();
        rd!(self, |c| domain_settings(c, domain))
    }

    async fn set_domain_sieve_settings(
        &self,
        domain: &str,
        record: DomainSieveRecord,
    ) -> SieveResult<()> {
        let domain = domain.to_owned();
        tx!(self, |c| set_domain_settings(c, domain, record))
    }

    async fn vacation_response(&self, account: AccountId) -> SieveResult<VacationRecord> {
        rd!(self, |c| vacation(c, account))
    }

    async fn set_vacation_response(
        &self,
        account: AccountId,
        record: VacationRecord,
    ) -> SieveResult<VacationRecord> {
        tx!(self, |c| set_vacation(c, account, record))
    }

    async fn sieve_delivery_context(
        &self,
        account: AccountId,
    ) -> SieveResult<SieveDeliveryContext> {
        rd!(self, |c| delivery_context(c, account))
    }

    async fn deliver_planned(&self, delivery: NewDelivery) -> SieveResult<DeliveryWritten> {
        tx!(self, |c| deliver_planned(c, delivery))
    }

    async fn store_sieve_notice(
        &self,
        script: ScriptId,
        email: NewEmail,
        now: i64,
    ) -> SieveResult<Option<Delivered>> {
        tx!(self, |c| store_notice(c, script, email, now))
    }

    async fn create_sieve_run(&self, account: AccountId, run: NewRun) -> SieveResult<RunRecord> {
        tx!(self, |c| create_run(c, account, run))
    }

    async fn sieve_runs(&self, account: AccountId, since: i64) -> SieveResult<Vec<RunRecord>> {
        rd!(self, |c| runs(c, account, since))
    }

    async fn sieve_run(&self, account: AccountId, id: RunId) -> SieveResult<Option<RunRecord>> {
        rd!(self, |c| load_run(c, account, id))
    }

    async fn cancel_sieve_run(&self, account: AccountId, id: RunId, now: i64) -> SieveResult<bool> {
        tx!(self, |c| cancel_run(c, account, id, now))
    }

    async fn claim_sieve_run(
        &self,
        owner: &str,
        now: i64,
        until: i64,
    ) -> SieveResult<Option<ClaimedRun>> {
        let owner = owner.to_owned();
        tx!(self, |c| claim_run(c, owner, now, until))
    }

    async fn record_sieve_run(
        &self,
        account: AccountId,
        id: RunId,
        owner: &str,
        progress: RunProgress,
    ) -> SieveResult<bool> {
        let owner = owner.to_owned();
        tx!(self, |c| record_run(c, account, id, owner, progress))
    }

    async fn purge_sieve(&self, now: i64, runs_before: i64) -> SieveResult<u64> {
        tx!(self, |c| purge(c, now, runs_before))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;
    use rp_core::BlobHash;
    use rp_store::{Account, KeywordSet, NewQueuedMessage, Store};
    use std::sync::Arc;

    async fn setup() -> (Arc<PostgresStore>, Account) {
        let store = Arc::new(testing::store().await);
        let org = store.create_org("o").await.unwrap();
        store.add_domain(org, "example.org").await.unwrap();
        let ana = store
            .create_account(org, "ana@example.org", "Ana")
            .await
            .unwrap();
        (store, ana)
    }

    fn new_script(name: &str, activate: bool) -> ScriptWrite {
        ScriptWrite {
            id: None,
            name: Some(name.into()),
            content: Some(format!("# {name}\r\nkeep;\r\n")),
            activate,
            max_scripts: 3,
            now: 100,
        }
    }

    fn refusal(result: SieveResult<impl std::fmt::Debug>) -> SieveRefusal {
        match result {
            Err(SieveStoreError::Refused(why)) => why,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    fn email(account: &Account, mailbox: i64, tag: &str) -> NewEmail {
        NewEmail {
            org_id: account.org_id,
            account_id: account.id,
            mailbox_id: mailbox,
            extra_mailboxes: Vec::new(),
            keywords: KeywordSet::default(),
            blob_hash: BlobHash(format!("{tag:0>64}")),
            size: 10,
            internal_date: 100,
            sys_flags: 0,
            meta: "{}".into(),
            imip: false,
            crypto_inbox: false,
            autocrypt_from: None,
            quota: rp_store::QuotaCheck::Enforce,
        }
    }

    fn queued(account: &Account, id: &str, from: &str) -> NewQueuedMessage {
        let checked =
            rp_mime::attachments::checked(id.as_bytes(), &rp_mime::attachments::Policy::off())
                .unwrap();
        let row = rp_store::QueueRow {
            id: id.into(),
            org_id: account.org_id,
            account_id: account.id,
            blob_hash: BlobHash(checked.sha256().to_owned()),
            size: 10,
            mail_from: from.into(),
            created_at: 100,
            expires_at: 1000,
            recipients: vec![("eva@remote.test".into(), "remote.test".into())],
        };
        NewQueuedMessage::new(row, &checked).unwrap()
    }

    fn delivery(account: &Account) -> NewDelivery {
        NewDelivery {
            account_id: account.id,
            now: 86_400 * 10 + 5,
            emails: Vec::new(),
            redirect: None,
            redirect_count: 0,
            redirect_fallback: None,
            max_redirects_per_day: 100,
            reply: None,
            max_replies_per_day: 1000,
            notices: Vec::new(),
            script_error: None,
        }
    }

    async fn count_rows(store: &PostgresStore, table: &str, account: &Account) -> i64 {
        let sql = format!("SELECT COUNT(*) FROM {table} WHERE account_id = $1");
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(account.id.to_string())
            .fetch_one(&store.pool)
            .await
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scripts_round_trip_with_one_active() {
        let (store, ana) = setup().await;
        let a = store
            .put_sieve_script(ana.id, new_script("a", true))
            .await
            .unwrap();
        assert!(a.meta.is_active);
        assert_eq!(a.activation_changed, vec![a.meta.id]);
        assert_eq!(a.meta.modseq, a.meta.id);
        let b = store
            .put_sieve_script(ana.id, new_script("b", true))
            .await
            .unwrap();
        assert_eq!(b.activation_changed, vec![a.meta.id, b.meta.id]);
        let listed = store.sieve_scripts(ana.id).await.unwrap();
        let active: Vec<_> = listed
            .iter()
            .map(|s| (s.meta.name.as_str(), s.meta.is_active))
            .collect();
        assert_eq!(active, [("a", false), ("b", true)]);
        let state = store.sieve_state(ana.id, KIND_SIEVE_SCRIPT).await.unwrap();
        assert!(state > b.meta.id, "the deactivation of a is logged after b");

        // A name is taken, compared octet by octet.
        let taken = store.put_sieve_script(ana.id, new_script("a", false)).await;
        assert_eq!(
            refusal(taken),
            SieveRefusal::NameTaken {
                existing: a.meta.id
            }
        );
        store
            .put_sieve_script(ana.id, new_script("A", false))
            .await
            .unwrap();
        let full = store.put_sieve_script(ana.id, new_script("d", false)).await;
        assert_eq!(refusal(full), SieveRefusal::TooManyScripts);

        // Renaming keeps the blob id; new content gets a new one and a clean
        // error record.
        let rename = ScriptWrite {
            id: Some(b.meta.id),
            name: Some("b2".into()),
            content: None,
            activate: false,
            max_scripts: 3,
            now: 200,
        };
        let renamed = store.put_sieve_script(ana.id, rename).await.unwrap();
        assert_eq!(
            (renamed.meta.name.as_str(), renamed.meta.modseq),
            ("b2", b.meta.modseq)
        );
        assert!(renamed.meta.is_active);
        let rewrite = ScriptWrite {
            id: Some(b.meta.id),
            name: None,
            content: Some("stop;\r\n".into()),
            activate: false,
            max_scripts: 3,
            now: 300,
        };
        let rewritten = store.put_sieve_script(ana.id, rewrite).await.unwrap();
        assert!(rewritten.meta.modseq > b.meta.modseq);
        assert_eq!(rewritten.meta.size, 7);
        let rename_onto = ScriptWrite {
            id: Some(b.meta.id),
            name: Some("a".into()),
            ..new_script("x", false)
        };
        let onto = store.put_sieve_script(ana.id, rename_onto).await;
        assert_eq!(
            refusal(onto),
            SieveRefusal::NameTaken {
                existing: a.meta.id
            }
        );

        let by_name = store
            .sieve_script_by_name(ana.id, "b2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_name.content, "stop;\r\n");
        assert_eq!(
            refusal(store.delete_sieve_script(ana.id, b.meta.id).await),
            SieveRefusal::IsActive
        );
        assert_eq!(
            store
                .activate_sieve_script(ana.id, None, 400)
                .await
                .unwrap(),
            vec![b.meta.id]
        );
        assert!(
            store
                .activate_sieve_script(ana.id, None, 400)
                .await
                .unwrap()
                .is_empty()
        );
        store.delete_sieve_script(ana.id, b.meta.id).await.unwrap();
        assert_eq!(
            refusal(store.delete_sieve_script(ana.id, b.meta.id).await),
            SieveRefusal::NotFound
        );
        assert_eq!(
            refusal(
                store
                    .activate_sieve_script(ana.id, Some(b.meta.id), 400)
                    .await
            ),
            SieveRefusal::NotFound
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_activations_leave_one_active() {
        let (store, ana) = setup().await;
        let mut ids = Vec::new();
        for name in ["a", "b", "c"] {
            ids.push(
                store
                    .put_sieve_script(ana.id, new_script(name, false))
                    .await
                    .unwrap()
                    .meta
                    .id,
            );
        }
        for _ in 0..5 {
            let tasks: Vec<_> = ids
                .iter()
                .map(|id| {
                    let (store, id) = (store.clone(), *id);
                    tokio::spawn(
                        async move { store.activate_sieve_script(ana.id, Some(id), 1).await },
                    )
                })
                .collect();
            for task in tasks {
                task.await.unwrap().unwrap();
            }
            let scripts = store.sieve_scripts(ana.id).await.unwrap();
            assert_eq!(scripts.iter().filter(|s| s.meta.is_active).count(), 1);
        }
        // The index holds on its own.
        let both = sqlx::query("UPDATE sieve_script SET is_active = TRUE WHERE account_id = $1")
            .bind(ana.id.to_string())
            .execute(&store.pool)
            .await;
        assert!(both.is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn one_of_two_concurrent_reply_claims_wins() {
        let (store, ana) = setup().await;
        let claim = ReplyClaim {
            tracking_key: "k".repeat(64),
            recipient: "eva@remote.test".into(),
            expires_at: 86_400 * 17,
        };
        let tasks: Vec<_> = (0..2)
            .map(|i| {
                let (store, ana, claim) = (store.clone(), ana.clone(), claim.clone());
                tokio::spawn(async move {
                    let mut d = delivery(&ana);
                    d.reply = Some((queued(&ana, &format!("r{i}"), ""), claim));
                    store.deliver_planned(d).await.unwrap().reply
                })
            })
            .collect();
        let mut results = Vec::new();
        for task in tasks {
            results.push(task.await.unwrap());
        }
        results.sort_by_key(|r| format!("{r:?}"));
        assert_eq!(results, [ReplyWritten::Queued, ReplyWritten::Recent]);
        assert_eq!(count_rows(&store, "queue_message", &ana).await, 1);

        // After the interval the same sender is answered again.
        let mut later = delivery(&ana);
        later.now = claim.expires_at;
        later.reply = Some((queued(&ana, "r3", ""), claim.clone()));
        assert_eq!(
            store.deliver_planned(later).await.unwrap().reply,
            ReplyWritten::Queued
        );

        // The daily cap: the claim does not stand for a reply not sent.
        let other = ReplyClaim {
            recipient: "luis@remote.test".into(),
            ..claim.clone()
        };
        let mut capped = delivery(&ana);
        capped.max_replies_per_day = 0;
        capped.reply = Some((queued(&ana, "r4", ""), other.clone()));
        assert_eq!(
            store.deliver_planned(capped).await.unwrap().reply,
            ReplyWritten::Limit
        );
        let mut retry = delivery(&ana);
        retry.reply = Some((queued(&ana, "r5", ""), other));
        assert_eq!(
            store.deliver_planned(retry).await.unwrap().reply,
            ReplyWritten::Queued
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn redirect_counter_caps_under_concurrency() {
        let (store, ana) = setup().await;
        let inbox = store
            .mailbox_by_name(ana.id, "INBOX")
            .await
            .unwrap()
            .unwrap()
            .id;
        let tasks: Vec<_> = (0..10)
            .map(|i| {
                let (store, ana) = (store.clone(), ana.clone());
                tokio::spawn(async move {
                    let mut d = delivery(&ana);
                    d.redirect = Some(queued(&ana, &format!("f{i}"), "ana@example.org"));
                    d.redirect_count = 2;
                    d.max_redirects_per_day = 7;
                    d.redirect_fallback = Some(email(&ana, inbox, "k"));
                    let written = store.deliver_planned(d).await.unwrap();
                    // Kept exactly when not redirected.
                    assert_eq!(
                        written.delivered.len(),
                        usize::from(!written.redirect_queued)
                    );
                    written.redirect_queued
                })
            })
            .collect();
        let mut queued_count = 0;
        for task in tasks {
            queued_count += usize::from(task.await.unwrap());
        }
        assert_eq!(queued_count, 3);
        assert_eq!(count_rows(&store, "queue_message", &ana).await, 3);
        let used: i64 =
            sqlx::query_scalar("SELECT redirects FROM sieve_counter WHERE account_id = $1")
                .bind(ana.id.to_string())
                .fetch_one(&store.pool)
                .await
                .unwrap();
        assert_eq!(used, 6);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn planned_delivery_is_all_or_nothing() {
        let (store, ana) = setup().await;
        let mailboxes = store.mailboxes(ana.id).await.unwrap();
        let id = |name: &str| mailboxes.iter().find(|m| m.name == name).unwrap().id;
        let mut one = email(&ana, id("INBOX"), "a");
        one.extra_mailboxes = vec![id("Archive"), id("INBOX")];
        one.keywords = KeywordSet {
            sys_flags: rp_core::flags::SEEN,
            keywords: vec!["work".into(), "$junk".into()],
        };
        let mut d = delivery(&ana);
        d.emails = vec![one, email(&ana, id("Junk"), "b")];
        d.notices = vec![queued(&ana, "n1", "")];
        let written = store.deliver_planned(d.clone()).await.unwrap();
        assert_eq!(written.delivered.len(), 2);
        let record = store
            .email(ana.id, written.delivered[0].email_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.mailboxes.len(), 2);
        assert_eq!(record.keywords, ["$junk", "work"]);
        assert_eq!(record.sys_flags, rp_core::flags::SEEN);
        let archive = store
            .mailbox_by_name(ana.id, "Archive")
            .await
            .unwrap()
            .unwrap();
        assert_eq!((archive.total, archive.unseen), (1, 0));

        // The same notice id again fails after the emails: nothing stays.
        let before = count_rows(&store, "email", &ana).await;
        let state = store.state(ana.id, "email").await.unwrap();
        assert!(store.deliver_planned(d).await.is_err());
        assert_eq!(count_rows(&store, "email", &ana).await, before);
        assert_eq!(store.state(ana.id, "email").await.unwrap(), state);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn errors_and_notices_are_recorded_per_script_version() {
        let (store, ana) = setup().await;
        let script = store
            .put_sieve_script(ana.id, new_script("a", true))
            .await
            .unwrap()
            .meta;
        let inbox = store
            .mailbox_by_name(ana.id, "INBOX")
            .await
            .unwrap()
            .unwrap();
        let mut d = delivery(&ana);
        d.script_error = Some(ScriptErrorRecord {
            script: script.id,
            modseq: script.modseq,
            message: "line 1, column 1: budget".into(),
        });
        assert_eq!(
            store.deliver_planned(d.clone()).await.unwrap().error_count,
            Some(1)
        );
        assert_eq!(
            store.deliver_planned(d.clone()).await.unwrap().error_count,
            Some(2)
        );
        let stale = ScriptErrorRecord {
            modseq: script.modseq - 1,
            ..d.script_error.clone().unwrap()
        };
        d.script_error = Some(stale);
        assert_eq!(store.deliver_planned(d).await.unwrap().error_count, None);
        let meta = store
            .sieve_script(ana.id, script.id)
            .await
            .unwrap()
            .unwrap()
            .meta;
        assert_eq!(meta.last_error.as_deref(), Some("line 1, column 1: budget"));

        let now = 1_000_000;
        let notice = || email(&ana, inbox.id, "n");
        assert!(
            store
                .store_sieve_notice(script.id, notice(), now)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .store_sieve_notice(script.id, notice(), now + 3600)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .store_sieve_notice(script.id, notice(), now + 86_400)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn settings_suspension_and_vacation_round_trip() {
        let (store, ana) = setup().await;
        let mut settings = store.sieve_settings().await.unwrap();
        assert_eq!(
            (settings.max_scripts, settings.redirect.as_str()),
            (20, REDIRECT_ANY)
        );
        settings.redirect = REDIRECT_LOCAL.into();
        let saved = store.update_sieve_settings(settings.clone()).await.unwrap();
        assert_eq!(saved.revision, settings.revision + 1);
        assert_eq!(saved.redirect, REDIRECT_LOCAL);

        assert_eq!(
            store.domain_sieve_settings("example.org").await.unwrap(),
            None
        );
        let domain = DomainSieveRecord {
            vacation: Some(false),
            updated_at: 5,
            ..Default::default()
        };
        store
            .set_domain_sieve_settings("example.org", domain.clone())
            .await
            .unwrap();
        assert!(
            store
                .set_domain_sieve_settings("nope.test", domain.clone())
                .await
                .is_err()
        );
        assert_eq!(
            store.sieve_settings().await.unwrap().revision,
            saved.revision + 1
        );

        let suspended = SuspensionRecord {
            by: Some("root@example.org".into()),
            at: 7,
            reason: Some("loop".into()),
        };
        store
            .set_sieve_suspension(ana.id, Some(suspended.clone()))
            .await
            .unwrap();
        let context = store.sieve_delivery_context(ana.id).await.unwrap();
        assert_eq!(context.suspension, Some(suspended));
        assert_eq!(context.domain, Some(domain));
        assert_eq!(context.addresses, ["ana@example.org"]);
        assert_eq!(context.vacation, VacationRecord::default());
        store.set_sieve_suspension(ana.id, None).await.unwrap();
        assert_eq!(store.sieve_suspension(ana.id).await.unwrap(), None);

        let vacation = VacationRecord {
            is_enabled: true,
            subject: Some("Away".into()),
            interval_days: 3,
            updated_at: 9,
            ..Default::default()
        };
        let saved = store
            .set_vacation_response(ana.id, vacation.clone())
            .await
            .unwrap();
        assert!(saved.modseq > 0);
        assert_eq!(saved.subject.as_deref(), Some("Away"));
        assert_eq!(
            store
                .sieve_state(ana.id, KIND_VACATION_RESPONSE)
                .await
                .unwrap(),
            saved.modseq
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn runs_are_leased_cancelled_and_purged() {
        let (store, ana) = setup().await;
        let new = || NewRun {
            mailbox_id: 1,
            name: "News".into(),
            script: "keep;".into(),
            now: 100,
        };
        let run = store.create_sieve_run(ana.id, new()).await.unwrap();
        assert_eq!(run.state, RUN_QUEUED);
        assert_eq!(
            refusal(store.create_sieve_run(ana.id, new()).await),
            SieveRefusal::RunBusy
        );

        let claimed = store.claim_sieve_run("a", 200, 260).await.unwrap().unwrap();
        assert_eq!((claimed.account_id, claimed.run.id), (ana.id, run.id));
        assert!(
            store
                .claim_sieve_run("b", 200, 260)
                .await
                .unwrap()
                .is_none()
        );
        let progress = |state: &str, owner_lease: i64| RunProgress {
            state: state.into(),
            total: 10,
            processed: 5,
            matched: 2,
            cursor_uid: 7,
            error: None,
            finished_at: (state != RUN_RUNNING).then_some(300),
            lease_until: owner_lease,
            log: true,
        };
        assert!(
            store
                .record_sieve_run(ana.id, run.id, "a", progress(RUN_RUNNING, 320))
                .await
                .unwrap()
        );
        assert!(
            !store
                .record_sieve_run(ana.id, run.id, "b", progress(RUN_RUNNING, 320))
                .await
                .unwrap()
        );
        // An expired lease goes to another worker, which resumes at the cursor.
        let again = store.claim_sieve_run("b", 400, 460).await.unwrap().unwrap();
        assert_eq!(again.run.cursor_uid, 7);
        assert!(
            !store
                .record_sieve_run(ana.id, run.id, "a", progress(RUN_DONE, 0))
                .await
                .unwrap()
        );
        assert!(store.cancel_sieve_run(ana.id, run.id, 410).await.unwrap());
        assert!(
            !store
                .record_sieve_run(ana.id, run.id, "b", progress(RUN_DONE, 0))
                .await
                .unwrap()
        );
        let cancelled = store.sieve_run(ana.id, run.id).await.unwrap().unwrap();
        assert_eq!(
            (cancelled.state.as_str(), cancelled.finished_at),
            (RUN_CANCELLED, Some(410))
        );
        assert_eq!(store.sieve_runs(ana.id, 0).await.unwrap().len(), 1);

        assert_eq!(store.purge_sieve(500, 400).await.unwrap(), 0);
        assert_eq!(store.purge_sieve(500, 411).await.unwrap(), 1);
        assert!(!store.cancel_sieve_run(ana.id, run.id, 500).await.unwrap());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn deleting_an_account_or_domain_leaves_no_rows() {
        let (store, ana) = setup().await;
        store
            .put_sieve_script(ana.id, new_script("a", true))
            .await
            .unwrap();
        store
            .set_vacation_response(ana.id, VacationRecord::default())
            .await
            .unwrap();
        store
            .set_sieve_suspension(
                ana.id,
                Some(SuspensionRecord {
                    by: None,
                    at: 1,
                    reason: None,
                }),
            )
            .await
            .unwrap();
        let mut d = delivery(&ana);
        d.redirect = Some(queued(&ana, "f", "ana@example.org"));
        d.redirect_count = 1;
        d.reply = Some((
            queued(&ana, "r", ""),
            ReplyClaim {
                tracking_key: "k".into(),
                recipient: "eva@remote.test".into(),
                expires_at: i64::MAX,
            },
        ));
        store.deliver_planned(d).await.unwrap();
        store
            .create_sieve_run(
                ana.id,
                NewRun {
                    mailbox_id: 1,
                    name: "x".into(),
                    script: "keep;".into(),
                    now: 1,
                },
            )
            .await
            .unwrap();
        store.delete_account(ana.id).await.unwrap();
        for table in [
            "sieve_script",
            "sieve_account",
            "vacation_response",
            "sieve_vacation_sent",
            "sieve_counter",
            "sieve_run",
            "queue_message",
        ] {
            assert_eq!(count_rows(&store, table, &ana).await, 0, "{table}");
        }
        store
            .set_domain_sieve_settings("example.org", DomainSieveRecord::default())
            .await
            .unwrap();
        store.delete_domain("example.org").await.unwrap();
        assert_eq!(
            store.domain_sieve_settings("example.org").await.unwrap(),
            None
        );
    }
}
