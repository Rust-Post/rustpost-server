//! [`CalendarStore`] on PostgreSQL. Plain SQL, written for PostgreSQL.
//!
//! Each change reserves from the owner's `change_seq` first, which takes
//! the account row lock: preconditions, UID uniqueness and limits are then
//! checked under that lock. Changes that log in a second account (a share
//! starts or ends) take the account locks in id order, so two of them can
//! never wait for each other.

use crate::ops::{account_from, like_pattern, log_change, reserve};
use crate::{PostgresStore, map_err};
use async_trait::async_trait;
use rp_core::{AccountId, CalendarId, CalendarObjectId, Seq, normalize_address};
use rp_store::StoreError;
use rp_store::calendar::*;
use sqlx::Row;
use sqlx::postgres::PgRow;
use std::collections::HashMap;

type Conn = sqlx::PgConnection;

fn e(error: sqlx::Error) -> CalendarStoreError {
    CalendarStoreError::Store(map_err(error))
}

fn refused(why: CalendarRefusal) -> CalendarStoreError {
    CalendarStoreError::Refused(why)
}

fn not_found(what: &'static str) -> CalendarStoreError {
    CalendarStoreError::Store(StoreError::NotFound(what))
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

const CALENDAR_COLUMNS: &str = "id, slug, name, description, color, sort_order, is_default, \
    is_visible, availability, time_zone, created_at, modseq, tombstone_floor";

const META_COLUMNS: &str = "id, calendar_id, resource_name, uid, size, modseq, schedule_seq, \
    created_at, updated_at, organizer";

fn calendar_from(row: &PgRow, prefix: &str) -> CalendarResult<CalendarRecord> {
    let col = |name: &str| format!("{prefix}{name}");
    Ok(CalendarRecord {
        id: row.try_get(col("id").as_str()).map_err(e)?,
        slug: row.try_get(col("slug").as_str()).map_err(e)?,
        name: row.try_get(col("name").as_str()).map_err(e)?,
        description: row.try_get(col("description").as_str()).map_err(e)?,
        color: row.try_get(col("color").as_str()).map_err(e)?,
        sort_order: row.try_get(col("sort_order").as_str()).map_err(e)?,
        is_default: row.try_get(col("is_default").as_str()).map_err(e)?,
        is_visible: row.try_get(col("is_visible").as_str()).map_err(e)?,
        availability: row.try_get(col("availability").as_str()).map_err(e)?,
        time_zone: row.try_get(col("time_zone").as_str()).map_err(e)?,
        created_at: row.try_get(col("created_at").as_str()).map_err(e)?,
        modseq: row.try_get(col("modseq").as_str()).map_err(e)?,
        tombstone_floor: row.try_get(col("tombstone_floor").as_str()).map_err(e)?,
    })
}

fn meta_from(row: &PgRow) -> CalendarResult<ObjectMetaRecord> {
    Ok(ObjectMetaRecord {
        id: row.try_get("id").map_err(e)?,
        calendar_id: row.try_get("calendar_id").map_err(e)?,
        resource_name: row.try_get("resource_name").map_err(e)?,
        uid: row.try_get("uid").map_err(e)?,
        size: row.try_get::<i64, _>("size").map_err(e)? as u64,
        modseq: row.try_get("modseq").map_err(e)?,
        schedule_seq: row.try_get("schedule_seq").map_err(e)?,
        created_at: row.try_get("created_at").map_err(e)?,
        updated_at: row.try_get("updated_at").map_err(e)?,
        organizer: row.try_get("organizer").map_err(e)?,
    })
}

fn object_from(row: &PgRow) -> CalendarResult<ObjectRecord> {
    Ok(ObjectRecord {
        meta: meta_from(row)?,
        ical: row.try_get("ical").map_err(e)?,
    })
}

fn calendar_account_from(row: &PgRow) -> CalendarResult<CalendarAccount> {
    Ok(CalendarAccount {
        account: account_from(row)?,
        disabled: row.try_get::<i64, _>("disabled").map_err(e)? != 0,
    })
}

fn share_from(row: &PgRow) -> CalendarResult<ShareRecord> {
    let id = |name: &str| -> CalendarResult<AccountId> {
        row.try_get::<String, _>(name)
            .map_err(e)?
            .parse()
            .map_err(|_| CalendarStoreError::Store(StoreError::Backend("malformed id".into())))
    };
    Ok(ShareRecord {
        owner: id("account_id")?,
        calendar_id: row.try_get("calendar_id").map_err(e)?,
        grantee: id("grantee_id")?,
        grantee_login: row.try_get("grantee_login").map_err(e)?,
        grantee_name: row.try_get("grantee_name").map_err(e)?,
        access: row.try_get("access").map_err(e)?,
        created_at: row.try_get("created_at").map_err(e)?,
        name: row.try_get("share_name").map_err(e)?,
        color: row.try_get("share_color").map_err(e)?,
        sort_order: row.try_get("share_sort_order").map_err(e)?,
        is_subscribed: row.try_get("is_subscribed").map_err(e)?,
        is_visible: row.try_get("share_is_visible").map_err(e)?,
    })
}

const SHARE_COLUMNS: &str = "s.account_id, s.calendar_id, s.grantee_id, g.login AS grantee_login, \
    g.display_name AS grantee_name, s.access, s.created_at, s.name AS share_name, \
    s.color AS share_color, s.sort_order AS share_sort_order, s.is_subscribed, \
    s.is_visible AS share_is_visible";

/// Reserves one sequence number in each account, locking them in id order.
async fn reserve_each(
    conn: &mut Conn,
    accounts: &[AccountId],
) -> CalendarResult<HashMap<AccountId, Seq>> {
    let mut sorted: Vec<AccountId> = accounts.to_vec();
    sorted.sort_by_key(|a| a.to_string());
    sorted.dedup();
    let mut seqs = HashMap::new();
    for account in sorted {
        seqs.insert(account, reserve(conn, account, 1).await?);
    }
    Ok(seqs)
}

async fn calendar_row(
    conn: &mut Conn,
    owner: AccountId,
    id: CalendarId,
) -> CalendarResult<Option<CalendarRecord>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {CALENDAR_COLUMNS} FROM calendar WHERE account_id = $1 AND id = $2"
    )))
    .bind(owner.to_string())
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?
    .map(|row| calendar_from(&row, ""))
    .transpose()
}

async fn touch_calendar(
    conn: &mut Conn,
    owner: AccountId,
    id: CalendarId,
    seq: Seq,
) -> CalendarResult<()> {
    sqlx::query("UPDATE calendar SET modseq = $3 WHERE account_id = $1 AND id = $2")
        .bind(owner.to_string())
        .bind(id)
        .bind(seq)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    Ok(())
}

async fn object_meta_by_name(
    conn: &mut Conn,
    owner: AccountId,
    calendar: CalendarId,
    name: &str,
) -> CalendarResult<Option<ObjectMetaRecord>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {META_COLUMNS} FROM calendar_object \
         WHERE account_id = $1 AND calendar_id = $2 AND resource_name = $3"
    )))
    .bind(owner.to_string())
    .bind(calendar)
    .bind(name)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?
    .map(|row| meta_from(&row))
    .transpose()
}

async fn object_meta(
    conn: &mut Conn,
    owner: AccountId,
    id: CalendarObjectId,
) -> CalendarResult<ObjectMetaRecord> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {META_COLUMNS} FROM calendar_object WHERE account_id = $1 AND id = $2"
    )))
    .bind(owner.to_string())
    .bind(id)
    .fetch_one(&mut *conn)
    .await
    .map_err(e)?;
    meta_from(&row)
}

fn check_expect(expect: Expect, existing: Option<&ObjectMetaRecord>) -> CalendarResult<()> {
    let ok = match (expect, existing) {
        (Expect::Any, _) => true,
        (Expect::Absent, existing) => existing.is_none(),
        (Expect::Version { id, modseq }, Some(meta)) => meta.id == id && meta.modseq == modseq,
        (Expect::Version { .. }, None) => false,
    };
    if ok {
        Ok(())
    } else {
        Err(refused(CalendarRefusal::PreconditionFailed))
    }
}

async fn count_objects(
    conn: &mut Conn,
    owner: AccountId,
    calendar: CalendarId,
) -> CalendarResult<i64> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM calendar_object WHERE account_id = $1 AND calendar_id = $2",
    )
    .bind(owner.to_string())
    .bind(calendar)
    .fetch_one(&mut *conn)
    .await
    .map_err(e)
}

async fn tombstone(
    conn: &mut Conn,
    owner: AccountId,
    calendar: CalendarId,
    name: &str,
    seq: Seq,
    now: i64,
) -> CalendarResult<()> {
    sqlx::query(
        "INSERT INTO calendar_tombstone (account_id, calendar_id, resource_name, modseq, deleted_at) \
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT (account_id, calendar_id, resource_name) \
         DO UPDATE SET modseq = $4, deleted_at = $5",
    )
    .bind(owner.to_string())
    .bind(calendar)
    .bind(name)
    .bind(seq)
    .bind(now)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    Ok(())
}

async fn untombstone(
    conn: &mut Conn,
    owner: AccountId,
    calendar: CalendarId,
    name: &str,
) -> CalendarResult<()> {
    sqlx::query(
        "DELETE FROM calendar_tombstone WHERE account_id = $1 AND calendar_id = $2 \
         AND resource_name = $3",
    )
    .bind(owner.to_string())
    .bind(calendar)
    .bind(name)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    Ok(())
}

async fn write_outbox(
    conn: &mut Conn,
    owner: AccountId,
    outbox: Vec<OutboxMessage>,
    now: i64,
) -> CalendarResult<()> {
    for message in outbox {
        sqlx::query(
            "INSERT INTO calendar_sched_outbox (account_id, uid, method, sender, recipient, \
             itip, send_email, created_at, next_attempt_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)",
        )
        .bind(owner.to_string())
        .bind(message.uid)
        .bind(message.method)
        .bind(message.sender)
        .bind(message.recipient)
        .bind(message.itip)
        .bind(message.send_email)
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    }
    Ok(())
}

/// Creates the default calendar of a new account, in its transaction.
pub(crate) async fn create_default_calendar(
    conn: &mut Conn,
    owner: AccountId,
    now: i64,
) -> rp_store::Result<()> {
    let seq = reserve(conn, owner, 1).await?;
    sqlx::query(
        "INSERT INTO calendar (account_id, id, slug, name, is_default, created_at, modseq) \
         VALUES ($1, $2, 'default', 'Calendar', TRUE, $3, $2)",
    )
    .bind(owner.to_string())
    .bind(seq)
    .bind(now)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    log_change(conn, owner, seq, KIND_CALENDAR, seq, "c").await
}

/// Calendar rows of an account that is being deleted: shares it received
/// end (each owner logs a `calendar` change), shares it granted end (each
/// sharee logs `calendar_share`), then its own rows go.
pub(crate) async fn delete_account_calendars(
    conn: &mut Conn,
    account: AccountId,
) -> rp_store::Result<()> {
    let received = sqlx::query(
        "DELETE FROM calendar_share WHERE grantee_id = $1 RETURNING account_id, calendar_id",
    )
    .bind(account.to_string())
    .fetch_all(&mut *conn)
    .await
    .map_err(map_err)?;
    let granted: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT grantee_id FROM calendar_share WHERE account_id = $1")
            .bind(account.to_string())
            .fetch_all(&mut *conn)
            .await
            .map_err(map_err)?;
    let mut touched: Vec<(AccountId, Option<CalendarId>)> = Vec::new();
    for row in &received {
        let owner: String = row.try_get("account_id").map_err(map_err)?;
        let calendar: CalendarId = row.try_get("calendar_id").map_err(map_err)?;
        let owner = owner
            .parse()
            .map_err(|_| StoreError::Backend("malformed id".into()))?;
        touched.push((owner, Some(calendar)));
    }
    for grantee in granted {
        let grantee = grantee
            .parse()
            .map_err(|_| StoreError::Backend("malformed id".into()))?;
        touched.push((grantee, None));
    }
    touched.sort_by_key(|(a, c)| (a.to_string(), *c));
    for (other, calendar) in touched {
        let seq = reserve(conn, other, 1).await?;
        match calendar {
            Some(calendar) => {
                sqlx::query("UPDATE calendar SET modseq = $3 WHERE account_id = $1 AND id = $2")
                    .bind(other.to_string())
                    .bind(calendar)
                    .bind(seq)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                log_change(conn, other, seq, KIND_CALENDAR, calendar, "u").await?;
            }
            None => log_change(conn, other, seq, KIND_CALENDAR_SHARE, 0, "u").await?,
        }
    }
    for table in [
        "calendar_sched_outbox",
        "calendar_imip_inbox",
        "calendar_share",
        "calendar_tombstone",
        "calendar_object",
        "calendar",
    ] {
        let sql = format!("DELETE FROM {table} WHERE account_id = $1");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(account.to_string())
            .execute(&mut *conn)
            .await
            .map_err(map_err)?;
    }
    Ok(())
}

async fn calendar_account(
    conn: &mut Conn,
    id: AccountId,
) -> CalendarResult<Option<CalendarAccount>> {
    sqlx::query("SELECT id, org_id, login, display_name, disabled FROM account WHERE id = $1")
        .bind(id.to_string())
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)?
        .map(|row| calendar_account_from(&row))
        .transpose()
}

async fn calendar_account_by_address(
    conn: &mut Conn,
    address: String,
) -> CalendarResult<Option<CalendarAccount>> {
    sqlx::query(
        "SELECT a.id, a.org_id, a.login, a.display_name, a.disabled FROM address d \
         JOIN account a ON a.id = d.account_id WHERE d.address = $1",
    )
    .bind(normalize_address(&address))
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?
    .map(|row| calendar_account_from(&row))
    .transpose()
}

async fn account_addresses(conn: &mut Conn, id: AccountId) -> CalendarResult<Vec<String>> {
    let login: Option<String> = sqlx::query_scalar("SELECT login FROM account WHERE id = $1")
        .bind(id.to_string())
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)?;
    let Some(login) = login else {
        return Ok(Vec::new());
    };
    let others: Vec<String> = sqlx::query_scalar(
        "SELECT address FROM address WHERE account_id = $1 AND address <> $2 ORDER BY address",
    )
    .bind(id.to_string())
    .bind(&login)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    Ok(std::iter::once(login).chain(others).collect())
}

async fn search_accounts(
    conn: &mut Conn,
    text: String,
    limit: u32,
) -> CalendarResult<Vec<CalendarAccount>> {
    let pattern = like_pattern(&text);
    sqlx::query(
        "SELECT a.id, a.org_id, a.login, a.display_name, a.disabled FROM account a \
         WHERE a.disabled = 0 AND (lower(a.display_name) LIKE $1 ESCAPE '\\' \
         OR EXISTS (SELECT 1 FROM address d WHERE d.account_id = a.id \
         AND d.address LIKE $1 ESCAPE '\\')) \
         ORDER BY lower(a.display_name), a.login LIMIT $2",
    )
    .bind(pattern)
    .bind(i64::from(limit))
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?
    .iter()
    .map(calendar_account_from)
    .collect()
}

async fn calendars(conn: &mut Conn, owner: AccountId) -> CalendarResult<Vec<CalendarRecord>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {CALENDAR_COLUMNS} FROM calendar WHERE account_id = $1 ORDER BY sort_order, id"
    )))
    .bind(owner.to_string())
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?
    .iter()
    .map(|row| calendar_from(row, ""))
    .collect()
}

async fn calendar_by_slug(
    conn: &mut Conn,
    owner: AccountId,
    slug: String,
) -> CalendarResult<Option<CalendarRecord>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {CALENDAR_COLUMNS} FROM calendar WHERE account_id = $1 AND slug = $2"
    )))
    .bind(owner.to_string())
    .bind(slug)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?
    .map(|row| calendar_from(&row, ""))
    .transpose()
}

async fn create_calendar(
    conn: &mut Conn,
    owner: AccountId,
    new: NewCalendarRecord,
) -> CalendarResult<CalendarRecord> {
    let seq = reserve(conn, owner, 1).await?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM calendar WHERE account_id = $1")
        .bind(owner.to_string())
        .fetch_one(&mut *conn)
        .await
        .map_err(e)?;
    if count >= MAX_CALENDARS {
        return Err(refused(CalendarRefusal::TooManyCalendars));
    }
    if calendar_by_slug(conn, owner, new.slug.clone())
        .await?
        .is_some()
    {
        return Err(refused(CalendarRefusal::SlugTaken));
    }
    sqlx::query(
        "INSERT INTO calendar (account_id, id, slug, name, description, color, sort_order, \
         is_default, is_visible, availability, time_zone, created_at, modseq) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, FALSE, $8, $9, $10, $11, $2)",
    )
    .bind(owner.to_string())
    .bind(seq)
    .bind(&new.slug)
    .bind(&new.name)
    .bind(&new.description)
    .bind(&new.color)
    .bind(new.sort_order)
    .bind(new.is_visible)
    .bind(&new.availability)
    .bind(&new.time_zone)
    .bind(new.now)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    log_change(conn, owner, seq, KIND_CALENDAR, seq, "c").await?;
    calendar_row(conn, owner, seq)
        .await?
        .ok_or(not_found("calendar"))
}

async fn update_calendar(
    conn: &mut Conn,
    owner: AccountId,
    id: CalendarId,
    change: CalendarUpdate,
) -> CalendarResult<CalendarRecord> {
    let seq = reserve(conn, owner, 1).await?;
    let mut record = calendar_row(conn, owner, id)
        .await?
        .ok_or(not_found("calendar"))?;
    if let Some(name) = change.name {
        record.name = name;
    }
    if let Some(description) = change.description {
        record.description = description;
    }
    if let Some(color) = change.color {
        record.color = color;
    }
    if let Some(order) = change.sort_order {
        record.sort_order = order;
    }
    if let Some(visible) = change.is_visible {
        record.is_visible = visible;
    }
    if let Some(availability) = change.availability {
        record.availability = availability;
    }
    if let Some(zone) = change.time_zone {
        record.time_zone = zone;
    }
    sqlx::query(
        "UPDATE calendar SET name = $3, description = $4, color = $5, sort_order = $6, \
         is_visible = $7, availability = $8, time_zone = $9, modseq = $10 \
         WHERE account_id = $1 AND id = $2",
    )
    .bind(owner.to_string())
    .bind(id)
    .bind(&record.name)
    .bind(&record.description)
    .bind(&record.color)
    .bind(record.sort_order)
    .bind(record.is_visible)
    .bind(&record.availability)
    .bind(&record.time_zone)
    .bind(seq)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    record.modseq = seq;
    log_change(conn, owner, seq, KIND_CALENDAR, id, "u").await?;
    Ok(record)
}

async fn destroy_calendar(
    conn: &mut Conn,
    owner: AccountId,
    id: CalendarId,
    remove_events: bool,
) -> CalendarResult<()> {
    let grantees: Vec<String> = sqlx::query_scalar(
        "SELECT grantee_id FROM calendar_share WHERE account_id = $1 AND calendar_id = $2",
    )
    .bind(owner.to_string())
    .bind(id)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    let mut accounts = vec![owner];
    for grantee in &grantees {
        accounts.push(grantee.parse().map_err(|_| not_found("account"))?);
    }
    let seqs = reserve_each(conn, &accounts).await?;
    let record = calendar_row(conn, owner, id)
        .await?
        .ok_or(not_found("calendar"))?;
    if record.is_default {
        return Err(refused(CalendarRefusal::DefaultCalendar));
    }
    let objects: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM calendar_object WHERE account_id = $1 AND calendar_id = $2 ORDER BY id",
    )
    .bind(owner.to_string())
    .bind(id)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    if !objects.is_empty() && !remove_events {
        return Err(refused(CalendarRefusal::CalendarHasEvents));
    }
    for object in &objects {
        let seq = reserve(conn, owner, 1).await?;
        log_change(conn, owner, seq, KIND_CALENDAR_EVENT, *object, "d").await?;
    }
    for table in ["calendar_object", "calendar_tombstone", "calendar_share"] {
        let sql = format!("DELETE FROM {table} WHERE account_id = $1 AND calendar_id = $2");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(owner.to_string())
            .bind(id)
            .execute(&mut *conn)
            .await
            .map_err(e)?;
    }
    sqlx::query("DELETE FROM calendar WHERE account_id = $1 AND id = $2")
        .bind(owner.to_string())
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    // The owner's last reservation is the newest; the calendar's own entry
    // takes a fresh one so the kinds' states only move forward.
    let seq = reserve(conn, owner, 1).await?;
    log_change(conn, owner, seq, KIND_CALENDAR, id, "d").await?;
    for (account, seq) in seqs {
        if account != owner {
            log_change(conn, account, seq, KIND_CALENDAR_SHARE, 0, "u").await?;
        }
    }
    Ok(())
}

async fn set_default_calendar(
    conn: &mut Conn,
    owner: AccountId,
    id: CalendarId,
) -> CalendarResult<()> {
    let first = reserve(conn, owner, 2).await?;
    let record = calendar_row(conn, owner, id)
        .await?
        .ok_or(not_found("calendar"))?;
    if record.is_default {
        return Ok(());
    }
    let old: Option<i64> = sqlx::query_scalar(
        "UPDATE calendar SET is_default = FALSE, modseq = $2 \
         WHERE account_id = $1 AND is_default RETURNING id",
    )
    .bind(owner.to_string())
    .bind(first)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?;
    if let Some(old) = old {
        log_change(conn, owner, first, KIND_CALENDAR, old, "u").await?;
    }
    sqlx::query(
        "UPDATE calendar SET is_default = TRUE, modseq = $3 WHERE account_id = $1 AND id = $2",
    )
    .bind(owner.to_string())
    .bind(id)
    .bind(first + 1)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    log_change(conn, owner, first + 1, KIND_CALENDAR, id, "u").await?;
    Ok(())
}

async fn shares_by_owner(conn: &mut Conn, owner: AccountId) -> CalendarResult<Vec<ShareRecord>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {SHARE_COLUMNS} FROM calendar_share s JOIN account g ON g.id = s.grantee_id \
         WHERE s.account_id = $1 ORDER BY s.calendar_id, g.login"
    )))
    .bind(owner.to_string())
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?
    .iter()
    .map(share_from)
    .collect()
}

async fn shared_with(conn: &mut Conn, grantee: AccountId) -> CalendarResult<Vec<SharedCalendar>> {
    let calendar_columns: String = CALENDAR_COLUMNS
        .split(", ")
        .map(|c| format!("c.{c} AS c_{c}"))
        .collect::<Vec<_>>()
        .join(", ");
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {SHARE_COLUMNS}, {calendar_columns}, o.id, o.org_id, o.login, o.display_name, \
         o.disabled FROM calendar_share s \
         JOIN calendar c ON c.account_id = s.account_id AND c.id = s.calendar_id \
         JOIN account o ON o.id = s.account_id JOIN account g ON g.id = s.grantee_id \
         WHERE s.grantee_id = $1 ORDER BY o.login, c.sort_order, c.id"
    )))
    .bind(grantee.to_string())
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    rows.iter()
        .map(|row| {
            Ok(SharedCalendar {
                owner: calendar_account_from(row)?,
                calendar: calendar_from(row, "c_")?,
                share: share_from(row)?,
            })
        })
        .collect()
}

async fn share(
    conn: &mut Conn,
    owner: AccountId,
    calendar: CalendarId,
    grantee: AccountId,
    access: String,
    now: i64,
) -> CalendarResult<()> {
    let seqs = reserve_each(conn, &[owner, grantee]).await?;
    calendar_row(conn, owner, calendar)
        .await?
        .ok_or(not_found("calendar"))?;
    let updated = sqlx::query(
        "UPDATE calendar_share SET access = $4 WHERE account_id = $1 AND calendar_id = $2 \
         AND grantee_id = $3",
    )
    .bind(owner.to_string())
    .bind(calendar)
    .bind(grantee.to_string())
    .bind(&access)
    .execute(&mut *conn)
    .await
    .map_err(e)?
    .rows_affected();
    let op = if updated == 0 {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM calendar_share WHERE account_id = $1 AND calendar_id = $2",
        )
        .bind(owner.to_string())
        .bind(calendar)
        .fetch_one(&mut *conn)
        .await
        .map_err(e)?;
        if count >= MAX_SHARES {
            return Err(refused(CalendarRefusal::TooManyShares));
        }
        sqlx::query(
            "INSERT INTO calendar_share (account_id, calendar_id, grantee_id, access, created_at) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(owner.to_string())
        .bind(calendar)
        .bind(grantee.to_string())
        .bind(&access)
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
        "c"
    } else {
        "u"
    };
    let seq = seqs[&owner];
    touch_calendar(conn, owner, calendar, seq).await?;
    log_change(conn, owner, seq, KIND_CALENDAR, calendar, "u").await?;
    log_change(conn, grantee, seqs[&grantee], KIND_CALENDAR_SHARE, 0, op).await?;
    Ok(())
}

async fn unshare(
    conn: &mut Conn,
    owner: AccountId,
    calendar: CalendarId,
    grantee: AccountId,
) -> CalendarResult<bool> {
    let seqs = reserve_each(conn, &[owner, grantee]).await?;
    let removed = sqlx::query(
        "DELETE FROM calendar_share WHERE account_id = $1 AND calendar_id = $2 AND grantee_id = $3",
    )
    .bind(owner.to_string())
    .bind(calendar)
    .bind(grantee.to_string())
    .execute(&mut *conn)
    .await
    .map_err(e)?
    .rows_affected();
    if removed == 0 {
        return Ok(false);
    }
    let seq = seqs[&owner];
    touch_calendar(conn, owner, calendar, seq).await?;
    log_change(conn, owner, seq, KIND_CALENDAR, calendar, "u").await?;
    log_change(conn, grantee, seqs[&grantee], KIND_CALENDAR_SHARE, 0, "d").await?;
    Ok(true)
}

async fn update_share_view(
    conn: &mut Conn,
    owner: AccountId,
    calendar: CalendarId,
    grantee: AccountId,
    change: ShareViewUpdate,
) -> CalendarResult<()> {
    let seq = reserve(conn, owner, 1).await?;
    let row = sqlx::query(
        "SELECT name, color, sort_order, is_subscribed, is_visible FROM calendar_share \
         WHERE account_id = $1 AND calendar_id = $2 AND grantee_id = $3",
    )
    .bind(owner.to_string())
    .bind(calendar)
    .bind(grantee.to_string())
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?
    .ok_or(not_found("share"))?;
    let mut name: Option<String> = row.try_get("name").map_err(e)?;
    let mut color: Option<String> = row.try_get("color").map_err(e)?;
    let mut order: i64 = row.try_get("sort_order").map_err(e)?;
    let mut subscribed: bool = row.try_get("is_subscribed").map_err(e)?;
    let mut visible: bool = row.try_get("is_visible").map_err(e)?;
    if let Some(v) = change.name {
        name = v;
    }
    if let Some(v) = change.color {
        color = v;
    }
    if let Some(v) = change.sort_order {
        order = v;
    }
    if let Some(v) = change.is_subscribed {
        subscribed = v;
    }
    if let Some(v) = change.is_visible {
        visible = v;
    }
    sqlx::query(
        "UPDATE calendar_share SET name = $4, color = $5, sort_order = $6, is_subscribed = $7, \
         is_visible = $8 WHERE account_id = $1 AND calendar_id = $2 AND grantee_id = $3",
    )
    .bind(owner.to_string())
    .bind(calendar)
    .bind(grantee.to_string())
    .bind(name)
    .bind(color)
    .bind(order)
    .bind(subscribed)
    .bind(visible)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    touch_calendar(conn, owner, calendar, seq).await?;
    log_change(conn, owner, seq, KIND_CALENDAR, calendar, "u").await?;
    Ok(())
}

async fn objects(
    conn: &mut Conn,
    owner: AccountId,
    calendar: CalendarId,
) -> CalendarResult<Vec<ObjectMetaRecord>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {META_COLUMNS} FROM calendar_object WHERE account_id = $1 AND calendar_id = $2 \
         ORDER BY resource_name"
    )))
    .bind(owner.to_string())
    .bind(calendar)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?
    .iter()
    .map(meta_from)
    .collect()
}

async fn object_where(
    conn: &mut Conn,
    condition: &str,
    owner: AccountId,
    a: Option<i64>,
    b: Option<String>,
) -> CalendarResult<Option<ObjectRecord>> {
    let mut query = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {META_COLUMNS}, ical FROM calendar_object WHERE account_id = $1 AND {condition}"
    )))
    .bind(owner.to_string());
    if let Some(a) = a {
        query = query.bind(a);
    }
    if let Some(b) = b {
        query = query.bind(b);
    }
    query
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)?
        .map(|row| object_from(&row))
        .transpose()
}

async fn objects_by_names(
    conn: &mut Conn,
    owner: AccountId,
    calendar: CalendarId,
    names: Vec<String>,
) -> CalendarResult<Vec<ObjectRecord>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {META_COLUMNS}, ical FROM calendar_object WHERE account_id = $1 \
         AND calendar_id = $2 AND resource_name = ANY($3)"
    )))
    .bind(owner.to_string())
    .bind(calendar)
    .bind(names)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?
    .iter()
    .map(object_from)
    .collect()
}

/// The pre-filter of docs/calendar.md 2.2, widened by a day each way so
/// zone-rule changes since the object was indexed cannot hide it.
const RANGE_SLACK: i64 = 86_400;

async fn objects_in_range(
    conn: &mut Conn,
    owner: AccountId,
    calendars: Vec<CalendarId>,
    from: i64,
    to: i64,
) -> CalendarResult<Vec<ObjectRecord>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {META_COLUMNS}, ical FROM calendar_object WHERE account_id = $1 \
         AND calendar_id = ANY($2) AND first_start < $4 \
         AND (last_end IS NULL OR last_end > $3) ORDER BY first_start, id"
    )))
    .bind(owner.to_string())
    .bind(calendars)
    .bind(from.saturating_sub(RANGE_SLACK))
    .bind(to.saturating_add(RANGE_SLACK))
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?
    .iter()
    .map(object_from)
    .collect()
}

async fn changes(
    conn: &mut Conn,
    owner: AccountId,
    calendar: CalendarId,
    since: Seq,
    limit: usize,
) -> CalendarResult<ChangesPage> {
    // The calendar's modseq first: every change up to it has committed (the
    // account lock orders commits), so nothing below it can appear later.
    let current: Seq =
        sqlx::query_scalar("SELECT modseq FROM calendar WHERE account_id = $1 AND id = $2")
            .bind(owner.to_string())
            .bind(calendar)
            .fetch_optional(&mut *conn)
            .await
            .map_err(e)?
            .ok_or(not_found("calendar"))?;
    let limit = limit.max(1);
    let rows = sqlx::query(
        "SELECT removed, resource_name, modseq FROM ( \
           SELECT FALSE AS removed, resource_name, modseq FROM calendar_object \
           WHERE account_id = $1 AND calendar_id = $2 AND modseq > $3 AND modseq <= $4 \
           UNION ALL \
           SELECT TRUE AS removed, resource_name, modseq FROM calendar_tombstone \
           WHERE account_id = $1 AND calendar_id = $2 AND modseq > $3 AND modseq <= $4 \
         ) t ORDER BY modseq, resource_name LIMIT $5",
    )
    .bind(owner.to_string())
    .bind(calendar)
    .bind(since)
    .bind(current)
    .bind(limit as i64 + 1)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    let more = rows.len() > limit;
    let mut page = ChangesPage {
        token: current,
        more,
        ..ChangesPage::default()
    };
    let mut changed_names = Vec::new();
    for row in rows.iter().take(limit) {
        let removed: bool = row.try_get("removed").map_err(e)?;
        let name: String = row.try_get("resource_name").map_err(e)?;
        let modseq: Seq = row.try_get("modseq").map_err(e)?;
        if more {
            page.token = modseq;
        }
        if removed {
            page.removed.push(name);
        } else {
            changed_names.push(name);
        }
    }
    if !changed_names.is_empty() {
        let mut metas: Vec<ObjectMetaRecord> = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {META_COLUMNS} FROM calendar_object WHERE account_id = $1 \
             AND calendar_id = $2 AND resource_name = ANY($3)"
        )))
        .bind(owner.to_string())
        .bind(calendar)
        .bind(&changed_names)
        .fetch_all(&mut *conn)
        .await
        .map_err(e)?
        .iter()
        .map(meta_from)
        .collect::<CalendarResult<_>>()?;
        metas.sort_by_key(|m| (m.modseq, m.resource_name.clone()));
        page.changed = metas;
    }
    Ok(page)
}

async fn put_object(
    conn: &mut Conn,
    owner: AccountId,
    object: NewObject,
    expect: Expect,
    outbox: Vec<OutboxMessage>,
) -> CalendarResult<PutOutcome> {
    let seq = reserve(conn, owner, 1).await?;
    calendar_row(conn, owner, object.calendar_id)
        .await?
        .ok_or(not_found("calendar"))?;
    let existing =
        object_meta_by_name(conn, owner, object.calendar_id, &object.resource_name).await?;
    check_expect(expect, existing.as_ref())?;
    if let Some(existing) = &existing
        && existing.uid != object.uid
    {
        return Err(refused(CalendarRefusal::UidChanged));
    }
    let holder = sqlx::query(
        "SELECT id, calendar_id, resource_name FROM calendar_object WHERE account_id = $1 AND uid = $2",
    )
    .bind(owner.to_string())
    .bind(&object.uid)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?;
    if let Some(holder) = holder {
        let id: i64 = holder.try_get("id").map_err(e)?;
        if existing.as_ref().map(|m| m.id) != Some(id) {
            let calendar_id: CalendarId = holder.try_get("calendar_id").map_err(e)?;
            let resource_name: String = holder.try_get("resource_name").map_err(e)?;
            return Err(refused(if calendar_id == object.calendar_id {
                CalendarRefusal::UidConflict { id, resource_name }
            } else {
                CalendarRefusal::UidInOtherCalendar {
                    id,
                    calendar_id,
                    resource_name,
                }
            }));
        }
    }
    let size = object.ical.len() as i64;
    let (id, created) = match &existing {
        None => {
            if count_objects(conn, owner, object.calendar_id).await? >= MAX_OBJECTS {
                return Err(refused(CalendarRefusal::TooManyObjects));
            }
            sqlx::query(
                "INSERT INTO calendar_object (account_id, id, calendar_id, resource_name, uid, \
                 ical, size, modseq, schedule_seq, created_at, updated_at, first_start, last_end, \
                 is_recurring, organizer) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $2, $2, $8, $8, $9, $10, $11, $12)",
            )
            .bind(owner.to_string())
            .bind(seq)
            .bind(object.calendar_id)
            .bind(&object.resource_name)
            .bind(&object.uid)
            .bind(&object.ical)
            .bind(size)
            .bind(object.now)
            .bind(object.first_start)
            .bind(object.last_end)
            .bind(object.is_recurring)
            .bind(&object.organizer)
            .execute(&mut *conn)
            .await
            .map_err(e)?;
            (seq, true)
        }
        Some(existing) => {
            sqlx::query(
                "UPDATE calendar_object SET ical = $3, size = $4, modseq = $5, \
                 schedule_seq = CASE WHEN $6 THEN $5 ELSE schedule_seq END, updated_at = $7, \
                 first_start = $8, last_end = $9, is_recurring = $10, organizer = $11 \
                 WHERE account_id = $1 AND id = $2",
            )
            .bind(owner.to_string())
            .bind(existing.id)
            .bind(&object.ical)
            .bind(size)
            .bind(seq)
            .bind(object.schedule_changed)
            .bind(object.now)
            .bind(object.first_start)
            .bind(object.last_end)
            .bind(object.is_recurring)
            .bind(&object.organizer)
            .execute(&mut *conn)
            .await
            .map_err(e)?;
            (existing.id, false)
        }
    };
    untombstone(conn, owner, object.calendar_id, &object.resource_name).await?;
    touch_calendar(conn, owner, object.calendar_id, seq).await?;
    log_change(
        conn,
        owner,
        seq,
        KIND_CALENDAR_EVENT,
        id,
        if created { "c" } else { "u" },
    )
    .await?;
    write_outbox(conn, owner, outbox, object.now).await?;
    Ok(PutOutcome {
        meta: object_meta(conn, owner, id).await?,
        created,
    })
}

#[allow(clippy::too_many_arguments)]
async fn delete_object(
    conn: &mut Conn,
    owner: AccountId,
    calendar: CalendarId,
    name: String,
    expect: Expect,
    outbox: Vec<OutboxMessage>,
    now: i64,
) -> CalendarResult<ObjectMetaRecord> {
    let seq = reserve(conn, owner, 1).await?;
    let existing = object_meta_by_name(conn, owner, calendar, &name)
        .await?
        .ok_or(not_found("object"))?;
    check_expect(expect, Some(&existing))?;
    sqlx::query("DELETE FROM calendar_object WHERE account_id = $1 AND id = $2")
        .bind(owner.to_string())
        .bind(existing.id)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    tombstone(conn, owner, calendar, &name, seq, now).await?;
    touch_calendar(conn, owner, calendar, seq).await?;
    log_change(conn, owner, seq, KIND_CALENDAR_EVENT, existing.id, "d").await?;
    write_outbox(conn, owner, outbox, now).await?;
    Ok(existing)
}

#[allow(clippy::too_many_arguments)]
async fn move_object(
    conn: &mut Conn,
    owner: AccountId,
    from: CalendarId,
    name: String,
    to: CalendarId,
    new_name: String,
    expect: Expect,
    now: i64,
) -> CalendarResult<ObjectMetaRecord> {
    let seq = reserve(conn, owner, 1).await?;
    let existing = object_meta_by_name(conn, owner, from, &name)
        .await?
        .ok_or(not_found("object"))?;
    check_expect(expect, Some(&existing))?;
    calendar_row(conn, owner, to)
        .await?
        .ok_or(not_found("calendar"))?;
    if object_meta_by_name(conn, owner, to, &new_name)
        .await?
        .is_some()
    {
        return Err(refused(CalendarRefusal::DestinationExists));
    }
    if from != to && count_objects(conn, owner, to).await? >= MAX_OBJECTS {
        return Err(refused(CalendarRefusal::TooManyObjects));
    }
    sqlx::query(
        "UPDATE calendar_object SET calendar_id = $3, resource_name = $4, modseq = $5, \
         updated_at = $6 WHERE account_id = $1 AND id = $2",
    )
    .bind(owner.to_string())
    .bind(existing.id)
    .bind(to)
    .bind(&new_name)
    .bind(seq)
    .bind(now)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    tombstone(conn, owner, from, &name, seq, now).await?;
    untombstone(conn, owner, to, &new_name).await?;
    touch_calendar(conn, owner, from, seq).await?;
    touch_calendar(conn, owner, to, seq).await?;
    log_change(conn, owner, seq, KIND_CALENDAR_EVENT, existing.id, "u").await?;
    object_meta(conn, owner, existing.id).await
}

async fn purge_tombstones(conn: &mut Conn, before: i64) -> CalendarResult<u64> {
    let removed: Option<i64> = sqlx::query_scalar(
        "WITH gone AS ( \
           DELETE FROM calendar_tombstone WHERE deleted_at < $1 \
           RETURNING account_id, calendar_id, modseq), \
         top AS ( \
           SELECT account_id, calendar_id, MAX(modseq) AS m, COUNT(*) AS n FROM gone \
           GROUP BY account_id, calendar_id), \
         raised AS ( \
           UPDATE calendar c SET tombstone_floor = GREATEST(c.tombstone_floor, top.m) \
           FROM top WHERE c.account_id = top.account_id AND c.id = top.calendar_id \
           RETURNING c.id) \
         SELECT CAST(COALESCE(SUM(n), 0) AS BIGINT) FROM top",
    )
    .bind(before)
    .fetch_one(&mut *conn)
    .await
    .map_err(e)?;
    Ok(removed.unwrap_or(0) as u64)
}

#[async_trait]
impl CalendarStore for PostgresStore {
    async fn calendar_account(&self, id: AccountId) -> CalendarResult<Option<CalendarAccount>> {
        rd!(self, |c| calendar_account(c, id))
    }

    async fn calendar_account_by_address(
        &self,
        address: &str,
    ) -> CalendarResult<Option<CalendarAccount>> {
        let address = address.to_owned();
        rd!(self, |c| calendar_account_by_address(c, address))
    }

    async fn account_addresses(&self, id: AccountId) -> CalendarResult<Vec<String>> {
        rd!(self, |c| account_addresses(c, id))
    }

    async fn search_accounts(
        &self,
        text: &str,
        limit: u32,
    ) -> CalendarResult<Vec<CalendarAccount>> {
        let text = text.to_owned();
        rd!(self, |c| search_accounts(c, text, limit))
    }

    async fn calendars(&self, owner: AccountId) -> CalendarResult<Vec<CalendarRecord>> {
        rd!(self, |c| calendars(c, owner))
    }

    async fn calendar(
        &self,
        owner: AccountId,
        id: CalendarId,
    ) -> CalendarResult<Option<CalendarRecord>> {
        rd!(self, |c| calendar_row(c, owner, id))
    }

    async fn calendar_by_slug(
        &self,
        owner: AccountId,
        slug: &str,
    ) -> CalendarResult<Option<CalendarRecord>> {
        let slug = slug.to_owned();
        rd!(self, |c| calendar_by_slug(c, owner, slug))
    }

    async fn create_calendar(
        &self,
        owner: AccountId,
        new: NewCalendarRecord,
    ) -> CalendarResult<CalendarRecord> {
        tx!(self, |c| create_calendar(c, owner, new))
    }

    async fn update_calendar(
        &self,
        owner: AccountId,
        id: CalendarId,
        change: CalendarUpdate,
    ) -> CalendarResult<CalendarRecord> {
        tx!(self, |c| update_calendar(c, owner, id, change))
    }

    async fn destroy_calendar(
        &self,
        owner: AccountId,
        id: CalendarId,
        remove_events: bool,
    ) -> CalendarResult<()> {
        tx!(self, |c| destroy_calendar(c, owner, id, remove_events))
    }

    async fn set_default_calendar(&self, owner: AccountId, id: CalendarId) -> CalendarResult<()> {
        tx!(self, |c| set_default_calendar(c, owner, id))
    }

    async fn shares_by_owner(&self, owner: AccountId) -> CalendarResult<Vec<ShareRecord>> {
        rd!(self, |c| shares_by_owner(c, owner))
    }

    async fn shared_with(&self, grantee: AccountId) -> CalendarResult<Vec<SharedCalendar>> {
        rd!(self, |c| shared_with(c, grantee))
    }

    async fn share(
        &self,
        owner: AccountId,
        calendar: CalendarId,
        grantee: AccountId,
        access: &str,
        now: i64,
    ) -> CalendarResult<()> {
        let access = access.to_owned();
        tx!(self, |c| share(c, owner, calendar, grantee, access, now))
    }

    async fn unshare(
        &self,
        owner: AccountId,
        calendar: CalendarId,
        grantee: AccountId,
    ) -> CalendarResult<bool> {
        tx!(self, |c| unshare(c, owner, calendar, grantee))
    }

    async fn update_share_view(
        &self,
        owner: AccountId,
        calendar: CalendarId,
        grantee: AccountId,
        change: ShareViewUpdate,
    ) -> CalendarResult<()> {
        tx!(self, |c| update_share_view(
            c, owner, calendar, grantee, change
        ))
    }

    async fn objects(
        &self,
        owner: AccountId,
        calendar: CalendarId,
    ) -> CalendarResult<Vec<ObjectMetaRecord>> {
        rd!(self, |c| objects(c, owner, calendar))
    }

    async fn object(
        &self,
        owner: AccountId,
        id: CalendarObjectId,
    ) -> CalendarResult<Option<ObjectRecord>> {
        rd!(self, |c| object_where(c, "id = $2", owner, Some(id), None))
    }

    async fn object_by_name(
        &self,
        owner: AccountId,
        calendar: CalendarId,
        resource_name: &str,
    ) -> CalendarResult<Option<ObjectRecord>> {
        let name = resource_name.to_owned();
        rd!(self, |c| object_where(
            c,
            "calendar_id = $2 AND resource_name = $3",
            owner,
            Some(calendar),
            Some(name)
        ))
    }

    async fn objects_by_names(
        &self,
        owner: AccountId,
        calendar: CalendarId,
        names: &[String],
    ) -> CalendarResult<Vec<ObjectRecord>> {
        let names = names.to_vec();
        rd!(self, |c| objects_by_names(c, owner, calendar, names))
    }

    async fn object_by_uid(
        &self,
        owner: AccountId,
        uid: &str,
    ) -> CalendarResult<Option<ObjectRecord>> {
        let uid = uid.to_owned();
        rd!(self, |c| object_where(
            c,
            "uid = $2",
            owner,
            None,
            Some(uid)
        ))
    }

    async fn objects_in_range(
        &self,
        owner: AccountId,
        calendars: &[CalendarId],
        from: i64,
        to: i64,
    ) -> CalendarResult<Vec<ObjectRecord>> {
        let calendars = calendars.to_vec();
        rd!(self, |c| objects_in_range(c, owner, calendars, from, to))
    }

    async fn changes(
        &self,
        owner: AccountId,
        calendar: CalendarId,
        since: Seq,
        limit: usize,
    ) -> CalendarResult<ChangesPage> {
        rd!(self, |c| changes(c, owner, calendar, since, limit))
    }

    async fn put_object(
        &self,
        owner: AccountId,
        object: NewObject,
        expect: Expect,
        outbox: Vec<OutboxMessage>,
    ) -> CalendarResult<PutOutcome> {
        tx!(self, |c| put_object(c, owner, object, expect, outbox))
    }

    async fn delete_object(
        &self,
        owner: AccountId,
        calendar: CalendarId,
        resource_name: &str,
        expect: Expect,
        outbox: Vec<OutboxMessage>,
        now: i64,
    ) -> CalendarResult<ObjectMetaRecord> {
        let name = resource_name.to_owned();
        tx!(self, |c| delete_object(
            c, owner, calendar, name, expect, outbox, now
        ))
    }

    async fn move_object(
        &self,
        owner: AccountId,
        from: CalendarId,
        resource_name: &str,
        to: CalendarId,
        new_name: &str,
        expect: Expect,
        now: i64,
    ) -> CalendarResult<ObjectMetaRecord> {
        let (name, new_name) = (resource_name.to_owned(), new_name.to_owned());
        tx!(self, |c| move_object(
            c, owner, from, name, to, new_name, expect, now
        ))
    }

    async fn purge_calendar_tombstones(&self, before: i64) -> CalendarResult<u64> {
        tx!(self, |c| purge_tombstones(c, before))
    }

    // --- scheduling queues (work package B; SQL in sched_queue.rs) -------

    async fn enqueue_sched_messages(
        &self,
        account: AccountId,
        messages: Vec<OutboxMessage>,
        now: i64,
    ) -> CalendarResult<()> {
        Ok(self
            .queue_enqueue_sched_messages(account, messages, now)
            .await?)
    }

    async fn claim_sched_outbox(
        &self,
        lease_owner: &str,
        now: i64,
        lease_until: i64,
        limit: i64,
    ) -> CalendarResult<Vec<SchedOutboxRow>> {
        Ok(self
            .queue_claim_sched_outbox(lease_owner, now, lease_until, limit)
            .await?)
    }

    async fn mark_sched_delivered_locally(
        &self,
        lease_owner: &str,
        id: i64,
    ) -> CalendarResult<bool> {
        Ok(self
            .queue_mark_sched_delivered_locally(lease_owner, id)
            .await?)
    }

    async fn finish_sched_outbox(
        &self,
        lease_owner: &str,
        id: i64,
        finish: SchedFinish,
    ) -> CalendarResult<bool> {
        Ok(self
            .queue_finish_sched_outbox(lease_owner, id, finish)
            .await?)
    }

    async fn claim_imip_inbox(
        &self,
        lease_owner: &str,
        now: i64,
        lease_until: i64,
        limit: i64,
    ) -> CalendarResult<Vec<ImipRow>> {
        Ok(self
            .queue_claim_imip_inbox(lease_owner, now, lease_until, limit)
            .await?)
    }

    async fn finish_imip_inbox(
        &self,
        lease_owner: &str,
        account: AccountId,
        email: rp_core::EmailId,
        state: ImipState,
        outcome: &str,
    ) -> CalendarResult<bool> {
        Ok(self
            .queue_finish_imip_inbox(lease_owner, account, email, state, outcome)
            .await?)
    }

    async fn retry_imip_inbox(
        &self,
        lease_owner: &str,
        account: AccountId,
        email: rp_core::EmailId,
        next_attempt_at: i64,
    ) -> CalendarResult<bool> {
        Ok(self
            .queue_retry_imip_inbox(lease_owner, account, email, next_attempt_at)
            .await?)
    }

    async fn imip_status(
        &self,
        account: AccountId,
        email: rp_core::EmailId,
    ) -> CalendarResult<Option<ImipStatus>> {
        Ok(self.queue_imip_status(account, email).await?)
    }

    async fn purge_sched_queues(&self, before: i64) -> CalendarResult<u64> {
        Ok(self.queue_purge_sched_queues(before).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;
    use rp_store::Store;
    use std::sync::Arc;

    async fn setup() -> (Arc<PostgresStore>, AccountId, AccountId) {
        let store = Arc::new(testing::store().await);
        let org = store.create_org("o").await.unwrap();
        store.add_domain(org, "example.org").await.unwrap();
        let ana = store
            .create_account(org, "ana@example.org", "Ana")
            .await
            .unwrap();
        let bo = store
            .create_account(org, "bo@example.org", "Bo")
            .await
            .unwrap();
        (store, ana.id, bo.id)
    }

    fn new_object(calendar: CalendarId, name: &str, uid: &str) -> NewObject {
        NewObject {
            calendar_id: calendar,
            resource_name: name.into(),
            uid: uid.into(),
            ical: format!("BEGIN:VCALENDAR\r\nUID:{uid}\r\nEND:VCALENDAR\r\n"),
            first_start: 1_000,
            last_end: Some(2_000),
            is_recurring: false,
            organizer: None,
            schedule_changed: true,
            now: 100,
        }
    }

    fn new_calendar(slug: &str) -> NewCalendarRecord {
        NewCalendarRecord {
            slug: slug.into(),
            name: slug.into(),
            description: None,
            color: Some("#112233".into()),
            sort_order: 1,
            is_visible: true,
            availability: AVAILABILITY_ALL.into(),
            time_zone: None,
            now: 100,
        }
    }

    fn refusal<T: std::fmt::Debug>(result: CalendarResult<T>) -> CalendarRefusal {
        match result {
            Err(CalendarStoreError::Refused(why)) => why,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    async fn default_calendar(store: &PostgresStore, owner: AccountId) -> CalendarRecord {
        let all = store.calendars(owner).await.unwrap();
        all.into_iter().find(|c| c.is_default).unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn new_accounts_get_a_default_calendar() {
        let (store, ana, _) = setup().await;
        let calendars = store.calendars(ana).await.unwrap();
        assert_eq!(calendars.len(), 1);
        let default = &calendars[0];
        assert_eq!(
            (default.slug.as_str(), default.name.as_str()),
            ("default", "Calendar")
        );
        assert!(default.is_default && default.is_visible);
        assert_eq!(default.availability, AVAILABILITY_ALL);
        assert_eq!(store.state(ana, KIND_CALENDAR).await.unwrap(), default.id);
        assert_eq!(
            store
                .calendar_by_slug(ana, "default")
                .await
                .unwrap()
                .as_ref(),
            Some(default)
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn accounts_addresses_and_search() {
        let (store, ana, bo) = setup().await;
        store
            .add_address(ana, "Ana.Garcia@example.org")
            .await
            .unwrap();
        assert_eq!(
            store.account_addresses(ana).await.unwrap(),
            ["ana@example.org", "ana.garcia@example.org"]
        );
        let found = store
            .calendar_account_by_address("ANA.GARCIA@example.org")
            .await
            .unwrap();
        assert_eq!(found.unwrap().account.id, ana);
        assert!(!store.calendar_account(bo).await.unwrap().unwrap().disabled);
        let hits = store.search_accounts("garc", 20).await.unwrap();
        assert_eq!(hits.len(), 1);
        let hits = store.search_accounts("example", 20).await.unwrap();
        let names: Vec<&str> = hits
            .iter()
            .map(|a| a.account.display_name.as_str())
            .collect();
        assert_eq!(names, ["Ana", "Bo"]);
        assert_eq!(store.search_accounts("example", 1).await.unwrap().len(), 1);
        store
            .update_account(
                bo,
                rp_store::AccountUpdate {
                    disabled: Some(true),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(store.search_accounts("bo@", 20).await.unwrap().len(), 0);
        assert!(store.calendar_account(bo).await.unwrap().unwrap().disabled);
        assert!(store.search_accounts("100%_", 20).await.unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn calendar_lifecycle_and_limits() {
        let (store, ana, _) = setup().await;
        let work = store
            .create_calendar(ana, new_calendar("work"))
            .await
            .unwrap();
        assert!(!work.is_default);
        assert_eq!(work.color.as_deref(), Some("#112233"));
        assert_eq!(
            refusal(store.create_calendar(ana, new_calendar("work")).await),
            CalendarRefusal::SlugTaken
        );

        let changed = store
            .update_calendar(
                ana,
                work.id,
                CalendarUpdate {
                    name: Some("Work".into()),
                    color: Some(None),
                    time_zone: Some(Some("Europe/Madrid".into())),
                    availability: Some(AVAILABILITY_NONE.into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(changed.name, "Work");
        assert_eq!(changed.color, None);
        assert!(changed.modseq > work.modseq);
        assert_eq!(
            store.calendar(ana, work.id).await.unwrap().unwrap(),
            changed
        );

        let old_default = default_calendar(&store, ana).await;
        store.set_default_calendar(ana, work.id).await.unwrap();
        assert_eq!(default_calendar(&store, ana).await.id, work.id);
        assert_eq!(
            refusal(store.destroy_calendar(ana, work.id, true).await),
            CalendarRefusal::DefaultCalendar
        );
        store
            .set_default_calendar(ana, old_default.id)
            .await
            .unwrap();

        store
            .put_object(
                ana,
                new_object(work.id, "a.ics", "a"),
                Expect::Absent,
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(
            refusal(store.destroy_calendar(ana, work.id, false).await),
            CalendarRefusal::CalendarHasEvents
        );
        store.destroy_calendar(ana, work.id, true).await.unwrap();
        assert!(store.calendar(ana, work.id).await.unwrap().is_none());
        assert!(store.object_by_uid(ana, "a").await.unwrap().is_none());
        assert!(matches!(
            store.destroy_calendar(ana, work.id, true).await,
            Err(CalendarStoreError::Store(StoreError::NotFound(_)))
        ));

        for i in 0..(MAX_CALENDARS - 1) {
            store
                .create_calendar(ana, new_calendar(&format!("c{i}")))
                .await
                .unwrap();
        }
        assert_eq!(
            refusal(
                store
                    .create_calendar(ana, new_calendar("one-too-many"))
                    .await
            ),
            CalendarRefusal::TooManyCalendars
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn objects_preconditions_and_uid_rules() {
        let (store, ana, _) = setup().await;
        let home = default_calendar(&store, ana).await;
        let other = store
            .create_calendar(ana, new_calendar("other"))
            .await
            .unwrap();

        let created = store
            .put_object(
                ana,
                new_object(home.id, "a.ics", "uid-a"),
                Expect::Absent,
                vec![],
            )
            .await
            .unwrap();
        assert!(created.created);
        let meta = created.meta.clone();
        assert_eq!(
            (meta.id, meta.modseq, meta.schedule_seq),
            (meta.id, meta.id, meta.id)
        );
        assert_eq!(
            store.calendar(ana, home.id).await.unwrap().unwrap().modseq,
            meta.modseq
        );
        assert_eq!(
            store.state(ana, KIND_CALENDAR_EVENT).await.unwrap(),
            meta.modseq
        );

        assert_eq!(
            refusal(
                store
                    .put_object(
                        ana,
                        new_object(home.id, "a.ics", "uid-a"),
                        Expect::Absent,
                        vec![]
                    )
                    .await
            ),
            CalendarRefusal::PreconditionFailed
        );
        let stale = Expect::Version {
            id: meta.id,
            modseq: meta.modseq - 1,
        };
        assert_eq!(
            refusal(
                store
                    .put_object(ana, new_object(home.id, "a.ics", "uid-a"), stale, vec![])
                    .await
            ),
            CalendarRefusal::PreconditionFailed
        );
        assert_eq!(
            refusal(
                store
                    .put_object(
                        ana,
                        new_object(home.id, "new.ics", "x"),
                        Expect::Version { id: 1, modseq: 1 },
                        vec![]
                    )
                    .await
            ),
            CalendarRefusal::PreconditionFailed
        );
        let mut replace = new_object(home.id, "a.ics", "uid-a");
        replace.schedule_changed = false;
        replace.ical = "changed".into();
        let replaced = store
            .put_object(
                ana,
                replace,
                Expect::Version {
                    id: meta.id,
                    modseq: meta.modseq,
                },
                vec![],
            )
            .await
            .unwrap();
        assert!(!replaced.created);
        assert_eq!(replaced.meta.id, meta.id);
        assert!(replaced.meta.modseq > meta.modseq);
        assert_eq!(
            replaced.meta.schedule_seq, meta.schedule_seq,
            "only per-attendee data"
        );
        assert_eq!(replaced.meta.size, 7);

        assert_eq!(
            refusal(
                store
                    .put_object(
                        ana,
                        new_object(home.id, "b.ics", "uid-a"),
                        Expect::Any,
                        vec![]
                    )
                    .await
            ),
            CalendarRefusal::UidConflict {
                id: meta.id,
                resource_name: "a.ics".into()
            }
        );
        assert_eq!(
            refusal(
                store
                    .put_object(
                        ana,
                        new_object(other.id, "b.ics", "uid-a"),
                        Expect::Any,
                        vec![]
                    )
                    .await
            ),
            CalendarRefusal::UidInOtherCalendar {
                id: meta.id,
                calendar_id: home.id,
                resource_name: "a.ics".into()
            }
        );
        assert_eq!(
            refusal(
                store
                    .put_object(
                        ana,
                        new_object(home.id, "a.ics", "uid-z"),
                        Expect::Any,
                        vec![]
                    )
                    .await
            ),
            CalendarRefusal::UidChanged
        );
        assert!(matches!(
            store
                .put_object(ana, new_object(999, "a.ics", "q"), Expect::Any, vec![])
                .await,
            Err(CalendarStoreError::Store(StoreError::NotFound(_)))
        ));

        let by_uid = store.object_by_uid(ana, "uid-a").await.unwrap().unwrap();
        assert_eq!(by_uid.ical, "changed");
        assert_eq!(store.object(ana, meta.id).await.unwrap().unwrap(), by_uid);
        assert_eq!(
            store
                .object_by_name(ana, home.id, "a.ics")
                .await
                .unwrap()
                .unwrap(),
            by_uid
        );
        assert!(
            store
                .object_by_name(ana, other.id, "a.ics")
                .await
                .unwrap()
                .is_none()
        );
        let names = ["a.ics".to_owned(), "missing.ics".to_owned()];
        assert_eq!(
            store
                .objects_by_names(ana, home.id, &names)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(store.objects(ana, home.id).await.unwrap().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_if_match_puts_have_one_winner() {
        let (store, ana, _) = setup().await;
        let home = default_calendar(&store, ana).await;
        let meta = store
            .put_object(
                ana,
                new_object(home.id, "a.ics", "a"),
                Expect::Absent,
                vec![],
            )
            .await
            .unwrap()
            .meta;
        for _ in 0..5 {
            let current = store
                .object_by_name(ana, home.id, "a.ics")
                .await
                .unwrap()
                .unwrap()
                .meta;
            let expect = Expect::Version {
                id: meta.id,
                modseq: current.modseq,
            };
            let tasks: Vec<_> = (0..2)
                .map(|i| {
                    let store = store.clone();
                    tokio::spawn(async move {
                        let mut object = new_object(home.id, "a.ics", "a");
                        object.ical = format!("writer {i}");
                        store.put_object(ana, object, expect, vec![]).await
                    })
                })
                .collect();
            let mut wins = 0;
            for task in tasks {
                match task.await.unwrap() {
                    Ok(_) => wins += 1,
                    Err(CalendarStoreError::Refused(CalendarRefusal::PreconditionFailed)) => {}
                    Err(other) => panic!("{other:?}"),
                }
            }
            assert_eq!(wins, 1);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_puts_of_one_uid_create_one_object() {
        let (store, ana, _) = setup().await;
        let home = default_calendar(&store, ana).await;
        let tasks: Vec<_> = (0..6)
            .map(|i| {
                let store = store.clone();
                tokio::spawn(async move {
                    store
                        .put_object(
                            ana,
                            new_object(home.id, &format!("{i}.ics"), "same"),
                            Expect::Absent,
                            vec![],
                        )
                        .await
                })
            })
            .collect();
        let mut created = 0;
        for task in tasks {
            match task.await.unwrap() {
                Ok(_) => created += 1,
                Err(CalendarStoreError::Refused(CalendarRefusal::UidConflict { .. })) => {}
                Err(other) => panic!("{other:?}"),
            }
        }
        assert_eq!(created, 1);
        assert_eq!(store.objects(ana, home.id).await.unwrap().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ranges_select_candidates() {
        let (store, ana, _) = setup().await;
        let home = default_calendar(&store, ana).await;
        let day = 86_400;
        let put = |name: &'static str, first: i64, last: Option<i64>| {
            let store = store.clone();
            async move {
                let mut object = new_object(home.id, name, name);
                object.first_start = first;
                object.last_end = last;
                store
                    .put_object(ana, object, Expect::Absent, vec![])
                    .await
                    .unwrap();
            }
        };
        put("early", 0, Some(day)).await;
        put("inside", 10 * day, Some(10 * day + 3600)).await;
        put("forever", 5 * day, None).await;
        put("late", 30 * day, Some(31 * day)).await;
        let names = |records: Vec<ObjectRecord>| {
            let mut names: Vec<String> =
                records.into_iter().map(|r| r.meta.resource_name).collect();
            names.sort();
            names
        };
        let found = store
            .objects_in_range(ana, &[home.id], 9 * day, 12 * day)
            .await
            .unwrap();
        assert_eq!(names(found), ["forever", "inside"]);
        // The day of slack on each side.
        let found = store
            .objects_in_range(ana, &[home.id], 2 * day - 10, 4 * day)
            .await
            .unwrap();
        assert_eq!(names(found), ["early"]);
        let found = store
            .objects_in_range(ana, &[home.id], 2 * day - 10, 4 * day + 10)
            .await
            .unwrap();
        assert_eq!(names(found), ["early", "forever"]);
        assert!(
            store
                .objects_in_range(ana, &[], 0, 40 * day)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn changes_tombstones_and_floor() {
        let (store, ana, _) = setup().await;
        let home = default_calendar(&store, ana).await;
        let other = store
            .create_calendar(ana, new_calendar("other"))
            .await
            .unwrap();
        let initial = store.changes(ana, home.id, 0, 100).await.unwrap();
        assert!(initial.changed.is_empty() && initial.removed.is_empty() && !initial.more);
        let start = initial.token;

        for name in ["a.ics", "b.ics", "c.ics"] {
            store
                .put_object(ana, new_object(home.id, name, name), Expect::Absent, vec![])
                .await
                .unwrap();
        }
        let all = store.changes(ana, home.id, start, 100).await.unwrap();
        let names: Vec<&str> = all
            .changed
            .iter()
            .map(|m| m.resource_name.as_str())
            .collect();
        assert_eq!(names, ["a.ics", "b.ics", "c.ics"]);
        assert!(!all.more);

        let first_page = store.changes(ana, home.id, start, 2).await.unwrap();
        assert!(first_page.more);
        assert_eq!(first_page.changed.len(), 2);
        let second = store
            .changes(ana, home.id, first_page.token, 2)
            .await
            .unwrap();
        assert!(!second.more);
        assert_eq!(second.changed[0].resource_name, "c.ics");
        assert_eq!(second.token, all.token);

        store
            .delete_object(ana, home.id, "a.ics", Expect::Any, vec![], 500)
            .await
            .unwrap();
        let moved = store
            .move_object(
                ana,
                home.id,
                "b.ics",
                other.id,
                "moved.ics",
                Expect::Any,
                500,
            )
            .await
            .unwrap();
        assert_eq!(moved.calendar_id, other.id);
        let after = store.changes(ana, home.id, all.token, 100).await.unwrap();
        assert!(after.changed.is_empty());
        assert_eq!(after.removed, ["a.ics", "b.ics"]);
        let there = store.changes(ana, other.id, 0, 100).await.unwrap();
        assert_eq!(there.changed[0].resource_name, "moved.ics");
        assert_eq!(there.changed[0].id, moved.id);

        assert_eq!(
            refusal(
                store
                    .move_object(
                        ana,
                        home.id,
                        "c.ics",
                        other.id,
                        "moved.ics",
                        Expect::Any,
                        500
                    )
                    .await
            ),
            CalendarRefusal::DestinationExists
        );
        assert!(matches!(
            store
                .delete_object(ana, home.id, "a.ics", Expect::Any, vec![], 500)
                .await,
            Err(CalendarStoreError::Store(StoreError::NotFound(_)))
        ));

        // A name used again is a change, not a removal.
        store
            .put_object(
                ana,
                new_object(home.id, "a.ics", "a2"),
                Expect::Absent,
                vec![],
            )
            .await
            .unwrap();
        let again = store.changes(ana, home.id, after.token, 100).await.unwrap();
        assert_eq!(again.changed[0].resource_name, "a.ics");
        assert!(again.removed.is_empty());

        let floor_before = store
            .calendar(ana, home.id)
            .await
            .unwrap()
            .unwrap()
            .tombstone_floor;
        assert_eq!(floor_before, 0);
        assert_eq!(store.purge_calendar_tombstones(400).await.unwrap(), 0);
        assert_eq!(store.purge_calendar_tombstones(600).await.unwrap(), 1);
        let floor = store
            .calendar(ana, home.id)
            .await
            .unwrap()
            .unwrap()
            .tombstone_floor;
        assert!(
            floor > all.token,
            "raised to the removed tombstone's modseq"
        );
        let gone = store.changes(ana, home.id, all.token, 100).await.unwrap();
        assert!(gone.removed.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn outbox_rows_are_written_with_the_change() {
        let (store, ana, _) = setup().await;
        let home = default_calendar(&store, ana).await;
        let message = OutboxMessage {
            uid: "m".into(),
            method: "REQUEST".into(),
            sender: "ana@example.org".into(),
            recipient: "bo@example.org".into(),
            itip: "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n".into(),
            send_email: true,
        };
        store
            .put_object(
                ana,
                new_object(home.id, "m.ics", "m"),
                Expect::Absent,
                vec![message.clone()],
            )
            .await
            .unwrap();
        // A refused change writes none.
        let _ = store
            .put_object(
                ana,
                new_object(home.id, "m.ics", "m"),
                Expect::Absent,
                vec![message.clone()],
            )
            .await;
        store
            .delete_object(ana, home.id, "m.ics", Expect::Any, vec![message], 200)
            .await
            .unwrap();
        let rows: Vec<(String, String, String, i64)> = sqlx::query_as(
            "SELECT method, recipient, state, next_attempt_at FROM calendar_sched_outbox ORDER BY id",
        )
        .fetch_all(&store.pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0],
            (
                "REQUEST".into(),
                "bo@example.org".into(),
                "pending".into(),
                100
            )
        );
        assert_eq!(rows[1].3, 200);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sharing_and_the_sharees_view() {
        let (store, ana, bo) = setup().await;
        let home = default_calendar(&store, ana).await;
        let bo_state = store.state(bo, KIND_CALENDAR_SHARE).await.unwrap();
        store
            .share(ana, home.id, bo, ACCESS_READ, 300)
            .await
            .unwrap();
        assert!(store.state(bo, KIND_CALENDAR_SHARE).await.unwrap() > bo_state);
        let shared = store.shared_with(bo).await.unwrap();
        assert_eq!(shared.len(), 1);
        assert_eq!(shared[0].owner.account.id, ana);
        assert_eq!(shared[0].calendar.id, home.id);
        assert_eq!(shared[0].share.access, ACCESS_READ);
        assert_eq!(shared[0].share.grantee_login, "bo@example.org");
        assert!(shared[0].share.is_subscribed);
        assert!(shared[0].calendar.modseq > home.modseq, "the ctag moves");

        store
            .share(ana, home.id, bo, ACCESS_WRITE, 300)
            .await
            .unwrap();
        let shares = store.shares_by_owner(ana).await.unwrap();
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].access, ACCESS_WRITE);
        assert_eq!(shares[0].created_at, 300);

        store
            .update_share_view(
                ana,
                home.id,
                bo,
                ShareViewUpdate {
                    name: Some(Some("Ana's".into())),
                    color: Some(Some("#ABCDEF".into())),
                    sort_order: Some(7),
                    is_subscribed: Some(false),
                    is_visible: Some(false),
                },
            )
            .await
            .unwrap();
        let view = &store.shared_with(bo).await.unwrap()[0].share;
        assert_eq!(view.name.as_deref(), Some("Ana's"));
        assert_eq!(view.color.as_deref(), Some("#ABCDEF"));
        assert_eq!(
            (view.sort_order, view.is_subscribed, view.is_visible),
            (7, false, false)
        );
        assert!(matches!(
            store
                .update_share_view(ana, home.id, ana, ShareViewUpdate::default())
                .await,
            Err(CalendarStoreError::Store(StoreError::NotFound(_)))
        ));

        assert!(store.unshare(ana, home.id, bo).await.unwrap());
        assert!(!store.unshare(ana, home.id, bo).await.unwrap());
        assert!(store.shared_with(bo).await.unwrap().is_empty());

        // Destroying a shared calendar ends its shares.
        let team = store
            .create_calendar(ana, new_calendar("team"))
            .await
            .unwrap();
        store
            .share(ana, team.id, bo, ACCESS_READ, 300)
            .await
            .unwrap();
        let before = store.state(bo, KIND_CALENDAR_SHARE).await.unwrap();
        store.destroy_calendar(ana, team.id, false).await.unwrap();
        assert!(store.shared_with(bo).await.unwrap().is_empty());
        assert!(store.state(bo, KIND_CALENDAR_SHARE).await.unwrap() > before);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn crossed_shares_do_not_deadlock() {
        let (store, ana, bo) = setup().await;
        let ana_home = default_calendar(&store, ana).await.id;
        let bo_home = default_calendar(&store, bo).await.id;
        let mut tasks = Vec::new();
        for i in 0..20 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                let access = if i % 4 < 2 { ACCESS_READ } else { ACCESS_WRITE };
                if i % 2 == 0 {
                    store.share(ana, ana_home, bo, access, 1).await
                } else {
                    store.share(bo, bo_home, ana, access, 1).await
                }
            }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn deleting_an_account_leaves_no_calendar_rows() {
        let (store, ana, bo) = setup().await;
        let home = default_calendar(&store, ana).await;
        let bo_home = default_calendar(&store, bo).await;
        store
            .put_object(
                ana,
                new_object(home.id, "a.ics", "a"),
                Expect::Absent,
                vec![],
            )
            .await
            .unwrap();
        store
            .put_object(
                ana,
                new_object(home.id, "b.ics", "b"),
                Expect::Absent,
                vec![],
            )
            .await
            .unwrap();
        store
            .delete_object(ana, home.id, "b.ics", Expect::Any, vec![], 1)
            .await
            .unwrap();
        store.share(ana, home.id, bo, ACCESS_READ, 1).await.unwrap();
        store
            .share(bo, bo_home.id, ana, ACCESS_WRITE, 1)
            .await
            .unwrap();
        let message = OutboxMessage {
            uid: "a".into(),
            method: "CANCEL".into(),
            sender: "ana@example.org".into(),
            recipient: "x@else.net".into(),
            itip: String::new(),
            send_email: false,
        };
        store
            .put_object(
                ana,
                new_object(home.id, "c.ics", "c"),
                Expect::Absent,
                vec![message],
            )
            .await
            .unwrap();
        let bo_ctag = store
            .calendar(bo, bo_home.id)
            .await
            .unwrap()
            .unwrap()
            .modseq;
        let bo_share_state = store.state(bo, KIND_CALENDAR_SHARE).await.unwrap();

        store.delete_account(ana).await.unwrap();
        for table in [
            "calendar",
            "calendar_object",
            "calendar_tombstone",
            "calendar_sched_outbox",
        ] {
            let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT COUNT(*) FROM {table} WHERE account_id = $1"
            )))
            .bind(ana.to_string())
            .fetch_one(&store.pool)
            .await
            .unwrap();
            assert_eq!(count, 0, "{table}");
        }
        let shares: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM calendar_share WHERE account_id = $1 OR grantee_id = $1",
        )
        .bind(ana.to_string())
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(shares, 0);
        assert!(
            store
                .calendar(bo, bo_home.id)
                .await
                .unwrap()
                .unwrap()
                .modseq
                > bo_ctag
        );
        assert!(store.state(bo, KIND_CALENDAR_SHARE).await.unwrap() > bo_share_state);
        assert!(store.shared_with(bo).await.unwrap().is_empty());
    }
}
