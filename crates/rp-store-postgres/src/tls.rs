//! The SQL behind [`rp_store::TlsStore`] (docs/acme.md 8). The rules are
//! listed in `rp_store::tls`; this is how each is kept.
//!
//! - Rule 1: the epoch is bumped by the same statement that writes the
//!   settings (`epoch = tls_settings.epoch + 1` in the upsert).
//! - Rule 2: a guarded write first reads the settings row `FOR SHARE` and
//!   then the `acme` row of `job_lease` `FOR SHARE`, in its own
//!   transaction, and writes only if both still say what the guard says.
//!   `FOR SHARE` conflicts with the row lock every writer of those rows
//!   takes (`put_tls_settings`, `switch_tls_key` and uploads update the
//!   settings row; `claim_job` upserts the lease row), so neither can
//!   commit between the check and the write: a settings change or a lease
//!   takeover either committed before the check, which then sees it, or
//!   waits until the write committed, and comes after it. `FOR KEY SHARE`
//!   would not do: it lets an update of non-key columns, which both are,
//!   through. `FOR SHARE` rather than `FOR UPDATE` because the controller's
//!   own guarded writes need not wait for each other.
//! - Rule 3: every install takes [`INSTALL_LOCK`] (a transaction-level
//!   advisory lock) and then numbers its certificate one above the highest,
//!   so generations follow commit order. A guarded install checks its
//!   guard as every guarded write does (`FOR SHARE`); the advisory lock
//!   alone orders installs. Every path takes its locks in the order
//!   settings lock ([`SETTINGS_LOCK`], saves and epoch bumps), settings, lease,
//!   install lock, keys, so none waits for another in a circle.
//! - Rule 4: a partial unique index on `tls_key (state)`; a concurrent
//!   second key in the same state fails at its insert.
//! - Rule 5: `INSERT .. ON CONFLICT DO NOTHING`, then a read of what is
//!   stored, which is the winner's after the insert waited for it.

use crate::{PostgresStore, map_err};
use async_trait::async_trait;
use rp_store::tls::{
    ACME_LEASE, CertSource, ChallengeKind, Eab, EabUpdate, ExpectedEpoch, KeyState, KeyType,
    LeaseGuard, NewCertificate, SettingsWritten, StoredCertificate, StoredChallenge, TlsKey,
    TlsSettings, TlsSettingsUpdate, TlsStore, UploadKey,
};
use rp_store::{Result, StoreError};
use sqlx::Row;
use sqlx::postgres::PgRow;

type Conn = sqlx::PgConnection;

/// The advisory lock every certificate install holds (rule 3). Constants
/// of their own: no other code takes advisory locks.
pub(crate) const INSTALL_LOCK: i64 = 0x7470_6c73_6365_7274;
/// The advisory lock every writer that can make or change the settings row
/// takes first (rule 8: saves, epoch bumps): the row lock cannot order
/// them while there is no row yet.
pub(crate) const SETTINGS_LOCK: i64 = 0x7470_6c73_7365_7474;

const SETTINGS_COLUMNS: &str = "source, epoch, directory_url, contact, eab_key_id, \
     eab_hmac_key, challenge, key_type, names, renew_requested_at, updated_at";
const KEY_COLUMNS: &str = "id, key_type, private_key, state, created_at, first_seen_in_dns, \
     rrset_ttl_at_staging, last_absent_at";
const CERTIFICATE_COLUMNS: &str =
    "generation, source, key_id, chain_pem, names, not_before, not_after, installed_at";
const CHALLENGE_COLUMNS: &str = "c.name, c.kind, c.token, c.key_auth, c.epoch, c.expires_at";

fn corrupt(what: &str, value: &str) -> StoreError {
    StoreError::Backend(format!("unknown {what} {value:?} in the database"))
}

fn source_from(value: &str) -> Result<CertSource> {
    CertSource::parse(value).ok_or_else(|| corrupt("certificate source", value))
}

fn key_type_from(value: &str) -> Result<KeyType> {
    KeyType::parse(value).ok_or_else(|| corrupt("key type", value))
}

fn challenge_from(value: &str) -> Result<ChallengeKind> {
    ChallengeKind::parse(value).ok_or_else(|| corrupt("challenge kind", value))
}

fn key_state_str(state: KeyState) -> &'static str {
    match state {
        KeyState::Current => "current",
        KeyState::Next => "next",
        KeyState::Retired => "retired",
    }
}

fn key_state_from(value: &str) -> Result<KeyState> {
    match value {
        "current" => Ok(KeyState::Current),
        "next" => Ok(KeyState::Next),
        "retired" => Ok(KeyState::Retired),
        other => Err(corrupt("key state", other)),
    }
}

fn settings_from(row: &PgRow) -> Result<TlsSettings> {
    let get_str = |name: &str| -> Result<String> { row.try_get(name).map_err(map_err) };
    let key_id: Option<String> = row.try_get("eab_key_id").map_err(map_err)?;
    let hmac_key: Option<String> = row.try_get("eab_hmac_key").map_err(map_err)?;
    Ok(TlsSettings {
        source: source_from(&get_str("source")?)?,
        epoch: row.try_get("epoch").map_err(map_err)?,
        directory_url: row.try_get("directory_url").map_err(map_err)?,
        contact: row.try_get("contact").map_err(map_err)?,
        eab: match (key_id, hmac_key) {
            (Some(key_id), Some(hmac_key)) => Some(Eab { key_id, hmac_key }),
            _ => None,
        },
        challenge: challenge_from(&get_str("challenge")?)?,
        key_type: key_type_from(&get_str("key_type")?)?,
        names: row.try_get("names").map_err(map_err)?,
        renew_requested_at: row.try_get("renew_requested_at").map_err(map_err)?,
        updated_at: row.try_get("updated_at").map_err(map_err)?,
    })
}

fn key_from(row: &PgRow) -> Result<TlsKey> {
    let key_type: String = row.try_get("key_type").map_err(map_err)?;
    let state: String = row.try_get("state").map_err(map_err)?;
    Ok(TlsKey {
        id: row.try_get("id").map_err(map_err)?,
        key_type: key_type_from(&key_type)?,
        pkcs8: row.try_get("private_key").map_err(map_err)?,
        state: key_state_from(&state)?,
        created_at: row.try_get("created_at").map_err(map_err)?,
        first_seen_in_dns: row.try_get("first_seen_in_dns").map_err(map_err)?,
        rrset_ttl_at_staging: row.try_get("rrset_ttl_at_staging").map_err(map_err)?,
        last_absent_at: row.try_get("last_absent_at").map_err(map_err)?,
    })
}

fn certificate_from(row: &PgRow) -> Result<StoredCertificate> {
    let source: String = row.try_get("source").map_err(map_err)?;
    Ok(StoredCertificate {
        generation: row.try_get("generation").map_err(map_err)?,
        source: source_from(&source)?,
        key_id: row.try_get("key_id").map_err(map_err)?,
        chain_pem: row.try_get("chain_pem").map_err(map_err)?,
        names: row.try_get("names").map_err(map_err)?,
        not_before: row.try_get("not_before").map_err(map_err)?,
        not_after: row.try_get("not_after").map_err(map_err)?,
        installed_at: row.try_get("installed_at").map_err(map_err)?,
    })
}

fn challenge_row(row: &PgRow) -> Result<StoredChallenge> {
    let kind: String = row.try_get("kind").map_err(map_err)?;
    Ok(StoredChallenge {
        name: row.try_get("name").map_err(map_err)?,
        kind: challenge_from(&kind)?,
        token: row.try_get("token").map_err(map_err)?,
        key_authorization: row.try_get("key_auth").map_err(map_err)?,
        epoch: row.try_get("epoch").map_err(map_err)?,
        expires_at: row.try_get("expires_at").map_err(map_err)?,
    })
}

async fn tls_settings(conn: &mut Conn) -> Result<Option<TlsSettings>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {SETTINGS_COLUMNS} FROM tls_settings WHERE id = 1"
    )))
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?
    .map(|row| settings_from(&row))
    .transpose()
}

pub(crate) async fn put_tls_settings(
    conn: &mut Conn,
    update: TlsSettingsUpdate,
    now: i64,
) -> Result<SettingsWritten> {
    // Rule 8: the binding to keep and whether anything changes are decided
    // against the row as it is now, locked until the commit. Saves and
    // epoch bumps are ordered by SETTINGS_LOCK first, which also holds when
    // there is no row yet for FOR UPDATE to lock.
    lock_settings(conn).await?;
    let stored = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {SETTINGS_COLUMNS} FROM tls_settings WHERE id = 1 FOR UPDATE"
    )))
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?
    .map(|row| settings_from(&row))
    .transpose()?;
    // Rule 8, compare and set: the settings the caller read are still
    // the stored ones.
    let found = stored.as_ref().map(|s| s.epoch);
    let expected = match update.expected_epoch {
        ExpectedEpoch::Any => found,
        ExpectedEpoch::NoSettings => None,
        ExpectedEpoch::Epoch(epoch) => Some(epoch),
    };
    if found != expected {
        return Err(StoreError::Conflict("tls_settings"));
    }
    // Rule 8: the new account's credentials go in with the settings that
    // passed the check above, or not at all (first wins, rule 5).
    if let (Some(credentials), Some(directory)) =
        (&update.account_credentials, &update.directory_url)
    {
        put_acme_account(conn, directory.clone(), credentials.clone(), now).await?;
    }
    let eab = match update.eab {
        EabUpdate::Set(eab) => Some(eab),
        EabUpdate::Clear => None,
        EabUpdate::Keep => stored
            .as_ref()
            .filter(|s| s.directory_url == update.directory_url)
            .and_then(|s| s.eab.clone()),
    };
    if let Some(stored) = stored.filter(|s| {
        s.source == update.source
            && s.directory_url == update.directory_url
            && s.contact == update.contact
            && s.eab == eab
            && s.challenge == update.challenge
            && s.key_type == update.key_type
            && s.names == update.names
    }) {
        return Ok(SettingsWritten {
            settings: stored,
            changed: false,
        });
    }
    let (eab_key_id, eab_hmac_key) = match eab {
        Some(eab) => (Some(eab.key_id), Some(eab.hmac_key)),
        None => (None, None),
    };
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO tls_settings (id, source, epoch, directory_url, contact, eab_key_id, \
         eab_hmac_key, challenge, key_type, names, updated_at) \
         VALUES (1, $1, 1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (id) DO UPDATE SET source = EXCLUDED.source, \
         epoch = tls_settings.epoch + 1, directory_url = EXCLUDED.directory_url, \
         contact = EXCLUDED.contact, eab_key_id = EXCLUDED.eab_key_id, \
         eab_hmac_key = EXCLUDED.eab_hmac_key, challenge = EXCLUDED.challenge, \
         key_type = EXCLUDED.key_type, names = EXCLUDED.names, \
         updated_at = EXCLUDED.updated_at \
         RETURNING {SETTINGS_COLUMNS}"
    )))
    .bind(update.source.as_str())
    .bind(update.directory_url)
    .bind(update.contact)
    .bind(eab_key_id)
    .bind(eab_hmac_key)
    .bind(update.challenge.as_str())
    .bind(update.key_type.as_str())
    .bind(update.names)
    .bind(now)
    .fetch_one(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(SettingsWritten {
        settings: settings_from(&row)?,
        changed: true,
    })
}

/// Bumps the epoch (rule 1), making the settings row with `source` and the
/// defaults when there is none; with `source`, also sets it. Locks the row.
async fn bump_epoch(
    conn: &mut Conn,
    source: Option<CertSource>,
    default_key_type: KeyType,
    now: i64,
) -> Result<TlsSettings> {
    // Every writer that can make the row takes the settings save lock
    // first, as put_tls_settings does: a save that found no row waits for
    // an insert under way here instead of writing over it (rule 8).
    lock_settings(conn).await?;
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO tls_settings (id, source, epoch, challenge, key_type, names, updated_at) \
         VALUES (1, COALESCE($1, $2), 1, $3, $4, '{{}}', $5) \
         ON CONFLICT (id) DO UPDATE SET epoch = tls_settings.epoch + 1, \
         source = COALESCE($1, tls_settings.source), updated_at = EXCLUDED.updated_at \
         RETURNING {SETTINGS_COLUMNS}"
    )))
    .bind(source.map(CertSource::as_str))
    .bind(CertSource::SelfSigned.as_str())
    .bind(ChallengeKind::TlsAlpn01.as_str())
    .bind(default_key_type.as_str())
    .bind(now)
    .fetch_one(&mut *conn)
    .await
    .map_err(map_err)?;
    settings_from(&row)
}

/// The settings change of an upload, without its certificate: for tests
/// that hold it open ([`crate::testing`]).
#[cfg(any(test, feature = "test-support"))]
pub(crate) async fn hold_upload(conn: &mut Conn) -> Result<TlsSettings> {
    bump_epoch(conn, Some(CertSource::Uploaded), KeyType::EcdsaP256, 0).await
}

async fn request_renewal(conn: &mut Conn, now: i64) -> Result<()> {
    let updated = sqlx::query("UPDATE tls_settings SET renew_requested_at = $1 WHERE id = 1")
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?
        .rows_affected();
    if updated == 0 {
        return Err(StoreError::NotFound("tls_settings"));
    }
    Ok(())
}

async fn clear_renewal_request(conn: &mut Conn, requested_at: i64) -> Result<()> {
    sqlx::query(
        "UPDATE tls_settings SET renew_requested_at = NULL \
         WHERE id = 1 AND renew_requested_at = $1",
    )
    .bind(requested_at)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(())
}

async fn acme_account(conn: &mut Conn, directory_url: &str) -> Result<Option<String>> {
    sqlx::query_scalar("SELECT credentials FROM acme_account WHERE directory_url = $1")
        .bind(directory_url)
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)
}

async fn put_acme_account(
    conn: &mut Conn,
    directory_url: String,
    credentials: String,
    now: i64,
) -> Result<String> {
    // A concurrent insert of the same directory makes this one wait for
    // its commit and then do nothing; the read that follows is a new
    // statement and sees the winner's row.
    sqlx::query(
        "INSERT INTO acme_account (directory_url, credentials, created_at) \
         VALUES ($1, $2, $3) ON CONFLICT (directory_url) DO NOTHING",
    )
    .bind(&directory_url)
    .bind(&credentials)
    .bind(now)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    acme_account(conn, &directory_url)
        .await?
        .ok_or(StoreError::NotFound("acme_account"))
}

async fn tls_keys(conn: &mut Conn) -> Result<Vec<TlsKey>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {KEY_COLUMNS} FROM tls_key ORDER BY id"
    )))
    .fetch_all(&mut *conn)
    .await
    .map_err(map_err)?
    .iter()
    .map(key_from)
    .collect()
}

async fn add_tls_key(
    conn: &mut Conn,
    key_type: KeyType,
    pkcs8: Vec<u8>,
    state: KeyState,
    now: i64,
) -> Result<TlsKey> {
    if state != KeyState::Current {
        return Err(StoreError::Backend(
            "a key is added as the current one; the next one is staged".into(),
        ));
    }
    insert_key(conn, key_type, pkcs8, state, None, now).await
}

async fn stage_tls_key(
    conn: &mut Conn,
    key_type: KeyType,
    pkcs8: Vec<u8>,
    rrset_ttl: Option<i64>,
    now: i64,
) -> Result<TlsKey> {
    // Rule 8: a key is staged only for ACME. The settings row is read under
    // a lock that an upload (which makes the source `uploaded`) waits for.
    if !source_is_acme(conn, "FOR SHARE").await? {
        return Err(StoreError::Conflict("tls_source"));
    }
    // Rule 8: the key and the TTL measured before it, in one statement.
    insert_key(conn, key_type, pkcs8, KeyState::Next, rrset_ttl, now).await
}

async fn insert_key(
    conn: &mut Conn,
    key_type: KeyType,
    pkcs8: Vec<u8>,
    state: KeyState,
    rrset_ttl: Option<i64>,
    now: i64,
) -> Result<TlsKey> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO tls_key (key_type, private_key, state, created_at, rrset_ttl_at_staging) \
         VALUES ($1, $2, $3, $4, $5) RETURNING {KEY_COLUMNS}"
    )))
    .bind(key_type.as_str())
    .bind(pkcs8)
    .bind(key_state_str(state))
    .bind(now)
    .bind(rrset_ttl)
    .fetch_one(&mut *conn)
    .await
    .map_err(|error| match map_err(error) {
        // Rule 4: the partial unique index on the state.
        StoreError::Conflict(_) => StoreError::Conflict("tls_key"),
        other => other,
    })?;
    key_from(&row)
}

async fn switch_tls_key(
    conn: &mut Conn,
    expected_next: i64,
    expected_seen: Option<i64>,
    now: i64,
) -> Result<TlsSettings> {
    // The settings row first, as every other path takes it.
    let next: Option<(i64, String)> =
        sqlx::query_as("SELECT id, key_type FROM tls_key WHERE state = 'next'")
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    let default_type = next
        .as_ref()
        .and_then(|(_, kind)| KeyType::parse(kind))
        .unwrap_or(KeyType::EcdsaP256);
    let bumped = bump_epoch(conn, None, default_type, now).await?;
    // Rule 8, under the row lock the bump took.
    if bumped.source != CertSource::Acme {
        return Err(StoreError::Conflict("tls_source"));
    }
    // Read again under the lock: a concurrent switch or drop that came
    // first is visible now.
    let next: Option<(i64, Option<i64>)> =
        sqlx::query_as("SELECT id, first_seen_in_dns FROM tls_key WHERE state = 'next' FOR UPDATE")
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    let Some((next, seen)) = next else {
        // The caller's transaction is rolled back, and the epoch with it.
        return Err(StoreError::NotFound("tls_key"));
    };
    // Rule 7: the key the administrator's checks were made for.
    if next != expected_next {
        return Err(StoreError::Conflict("tls_key"));
    }
    // Rule 8: the sighting the wait was decided on; a record forgotten and
    // seen again meanwhile starts the wait again.
    if seen != expected_seen {
        return Err(StoreError::Conflict("tls_key_seen"));
    }
    // Retire first: the index allows one current key at any moment.
    sqlx::query("UPDATE tls_key SET state = 'retired' WHERE state = 'current'")
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    sqlx::query("UPDATE tls_key SET state = 'current' WHERE id = $1")
        .bind(next)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    // The next renewal uses the new key at once (docs/acme.md 6), in the
    // same transaction as the switch.
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE tls_settings SET renew_requested_at = $1 WHERE id = 1 \
         RETURNING {SETTINGS_COLUMNS}"
    )))
    .bind(now)
    .fetch_one(&mut *conn)
    .await
    .map_err(map_err)?;
    settings_from(&row)
}

/// Drops the staged key `expected_next` (rule 7).
async fn drop_next_tls_key(conn: &mut Conn, expected_next: i64) -> Result<()> {
    match staged_key(conn).await? {
        None => Err(StoreError::NotFound("tls_key")),
        Some(next) if next != expected_next => Err(StoreError::Conflict("tls_key")),
        Some(next) => drop_key(conn, next).await,
    }
}

/// The staged key, locked: an install that names it either committed
/// before (and the key is then only retired, as its certificate needs it)
/// or fails its reference after the caller commits.
async fn staged_key(conn: &mut Conn) -> Result<Option<i64>> {
    sqlx::query_scalar("SELECT id FROM tls_key WHERE state = 'next' FOR UPDATE")
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)
}

/// Drops whatever key is staged (an upload replaces it).
async fn drop_any_staged_key(conn: &mut Conn) -> Result<()> {
    match staged_key(conn).await? {
        Some(next) => drop_key(conn, next).await,
        None => Ok(()),
    }
}

/// Deletes the locked key `next`, or retires it when a certificate names it.
async fn drop_key(conn: &mut Conn, next: i64) -> Result<()> {
    let used: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM tls_certificate WHERE key_id = $1)")
            .bind(next)
            .fetch_one(&mut *conn)
            .await
            .map_err(map_err)?;
    let sql = if used {
        "UPDATE tls_key SET state = 'retired' WHERE id = $1"
    } else {
        "DELETE FROM tls_key WHERE id = $1"
    };
    sqlx::query(sql)
        .bind(next)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    Ok(())
}

/// Whether the settings say ACME, read under `lock`.
async fn source_is_acme(conn: &mut Conn, lock: &str) -> Result<bool> {
    let source: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT source FROM tls_settings WHERE id = 1 {lock}"
    )))
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(source.as_deref() == Some(CertSource::Acme.as_str()))
}

async fn forget_tls_key_seen(conn: &mut Conn, key_id: i64, absent_at: i64) -> Result<()> {
    // Rule 8: an absence is kept, as the latest one, and clears what was
    // seen before it, not a sighting another request made after it.
    sqlx::query(
        "UPDATE tls_key SET last_absent_at = GREATEST(last_absent_at, $2), \
         first_seen_in_dns = CASE WHEN first_seen_in_dns <= $2 THEN NULL \
         ELSE first_seen_in_dns END \
         WHERE id = $1",
    )
    .bind(key_id)
    .bind(absent_at)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(())
}

async fn mark_tls_key_seen(conn: &mut Conn, key_id: i64, at: i64) -> Result<Option<i64>> {
    // One statement: a competing mark waits for the row and then keeps,
    // and returns, the sighting stored first; one observed at or before
    // the latest absence stores nothing, however late it comes (rule 8).
    let seen: Option<Option<i64>> = sqlx::query_scalar(
        "UPDATE tls_key SET first_seen_in_dns = CASE \
         WHEN first_seen_in_dns IS NOT NULL THEN first_seen_in_dns \
         WHEN $2 <= last_absent_at THEN NULL \
         ELSE $2 END \
         WHERE id = $1 RETURNING first_seen_in_dns",
    )
    .bind(key_id)
    .bind(at)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(seen.flatten())
}

async fn current_certificate(conn: &mut Conn) -> Result<Option<StoredCertificate>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {CERTIFICATE_COLUMNS} FROM tls_certificate ORDER BY generation DESC LIMIT 1"
    )))
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?
    .map(|row| certificate_from(&row))
    .transpose()
}

async fn certificate_generation(conn: &mut Conn) -> Result<Option<i64>> {
    sqlx::query_scalar("SELECT MAX(generation) FROM tls_certificate")
        .fetch_one(&mut *conn)
        .await
        .map_err(map_err)
}

/// Rule 2's check, in the caller's transaction.
async fn guard_holds(conn: &mut Conn, guard: &LeaseGuard) -> Result<bool> {
    let epoch: Option<i64> =
        sqlx::query_scalar("SELECT epoch FROM tls_settings WHERE id = 1 FOR SHARE")
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    if epoch != Some(guard.epoch) {
        return Ok(false);
    }
    let lease: Option<(String, i64)> =
        sqlx::query_as("SELECT owner, expires_at FROM job_lease WHERE name = $1 FOR SHARE")
            .bind(ACME_LEASE)
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    Ok(lease.is_some_and(|(owner, expires_at)| owner == guard.owner && expires_at > guard.now))
}

/// Takes [`SETTINGS_LOCK`] until the transaction ends; first in the lock
/// order, so only at the start of a transaction (or after reads alone).
async fn lock_settings(conn: &mut Conn) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(SETTINGS_LOCK)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    Ok(())
}

/// Takes [`INSTALL_LOCK`] until the transaction ends; taking it again in
/// the same transaction is free.
async fn lock_installs(conn: &mut Conn) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(INSTALL_LOCK)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    Ok(())
}

/// Numbers and writes a certificate; the caller holds what rule 3 needs.
async fn insert_certificate(conn: &mut Conn, certificate: NewCertificate, now: i64) -> Result<i64> {
    lock_installs(conn).await?;
    sqlx::query_scalar(
        "INSERT INTO tls_certificate (generation, source, key_id, chain_pem, names, \
         not_before, not_after, installed_at) \
         SELECT COALESCE(MAX(generation), 0) + 1, $1, $2, $3, $4, $5, $6, $7 \
         FROM tls_certificate RETURNING generation",
    )
    .bind(certificate.source.as_str())
    .bind(certificate.key_id)
    .bind(certificate.chain_pem)
    .bind(certificate.names)
    .bind(certificate.not_before)
    .bind(certificate.not_after)
    .bind(now)
    .fetch_one(&mut *conn)
    .await
    .map_err(map_err)
}

pub(crate) async fn install_acme_certificate(
    conn: &mut Conn,
    guard: LeaseGuard,
    certificate: NewCertificate,
) -> Result<Option<i64>> {
    if certificate.source != CertSource::Acme {
        return Err(StoreError::Backend(
            "a guarded install is for ACME certificates".into(),
        ));
    }
    if !guard_holds(conn, &guard).await? {
        return Ok(None);
    }
    insert_certificate(conn, certificate, guard.now)
        .await
        .map(Some)
}

async fn upload_certificate(
    conn: &mut Conn,
    key: UploadKey,
    mut certificate: NewCertificate,
    expected_generation: Option<i64>,
    clock: &(dyn Fn() -> i64 + Send + Sync),
) -> Result<i64> {
    let now = clock();
    // The settings row first, as every other path takes it.
    let key_type = match &key {
        UploadKey::New { key_type, .. } => *key_type,
        UploadKey::Current(_) => KeyType::EcdsaP256,
    };
    bump_epoch(conn, Some(CertSource::Uploaded), key_type, now).await?;
    // Rule 7: the certificate the upload was decided against is still the
    // newest. Generations only change under the install lock, held from
    // here to the commit (insert_certificate takes it again).
    lock_installs(conn).await?;
    if certificate_generation(conn).await? != expected_generation {
        return Err(StoreError::Conflict("tls_certificate"));
    }
    // Rule 8: still valid now that the locks are held, at a time read
    // after waiting for them.
    let now = clock();
    if now < certificate.not_before || now >= certificate.not_after {
        return Err(StoreError::Conflict("tls_validity"));
    }
    let current: Option<i64> =
        sqlx::query_scalar("SELECT id FROM tls_key WHERE state = 'current' FOR UPDATE")
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    certificate.key_id = match key {
        UploadKey::Current(id) if current == Some(id) => {
            // The upload brings its key: a staged one is for ACME.
            drop_any_staged_key(conn).await?;
            id
        }
        UploadKey::Current(_) => return Err(StoreError::Conflict("tls_key")),
        UploadKey::New { key_type, pkcs8 } => {
            drop_any_staged_key(conn).await?;
            sqlx::query("UPDATE tls_key SET state = 'retired' WHERE state = 'current'")
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
            insert_key(conn, key_type, pkcs8, KeyState::Current, None, now)
                .await?
                .id
        }
    };
    certificate.source = CertSource::Uploaded;
    insert_certificate(conn, certificate, now).await
}

/// The placeholder, only into a store without a certificate: checked
/// under the lock that numbers generations.
pub(crate) async fn install_placeholder(
    conn: &mut Conn,
    certificate: NewCertificate,
    now: i64,
) -> Result<Option<i64>> {
    if certificate.source != CertSource::SelfSigned {
        return Err(StoreError::Backend(
            "the placeholder is a self-signed certificate".into(),
        ));
    }
    lock_installs(conn).await?;
    let exists: Option<i64> = sqlx::query_scalar("SELECT generation FROM tls_certificate LIMIT 1")
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?;
    if exists.is_some() {
        return Ok(None);
    }
    insert_certificate(conn, certificate, now).await.map(Some)
}

pub(crate) async fn install_certificate(
    conn: &mut Conn,
    certificate: NewCertificate,
    now: i64,
) -> Result<i64> {
    match certificate.source {
        // The upload becomes the source, and a running order is stale.
        CertSource::Uploaded => {
            let key_type: Option<String> =
                sqlx::query_scalar("SELECT key_type FROM tls_key WHERE id = $1")
                    .bind(certificate.key_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(map_err)?;
            let key_type = key_type
                .as_deref()
                .and_then(KeyType::parse)
                .unwrap_or(KeyType::EcdsaP256);
            bump_epoch(conn, Some(CertSource::Uploaded), key_type, now).await?;
        }
        // The certificate served until ACME's first arrives: the settings
        // stay as they are.
        CertSource::SelfSigned => {}
        CertSource::Acme => {
            return Err(StoreError::Backend(
                "an ACME certificate is installed under a lease guard".into(),
            ));
        }
    }
    insert_certificate(conn, certificate, now).await
}

async fn acme_state(conn: &mut Conn) -> Result<Option<String>> {
    sqlx::query_scalar("SELECT state::TEXT FROM acme_state WHERE id = 1")
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)
}

pub(crate) async fn save_acme_state(
    conn: &mut Conn,
    guard: LeaseGuard,
    state: String,
) -> Result<bool> {
    if !guard_holds(conn, &guard).await? {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO acme_state (id, epoch, state, updated_at) VALUES (1, $1, $2::JSONB, $3) \
         ON CONFLICT (id) DO UPDATE SET epoch = EXCLUDED.epoch, state = EXCLUDED.state, \
         updated_at = EXCLUDED.updated_at",
    )
    .bind(guard.epoch)
    .bind(state)
    .bind(guard.now)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(true)
}

pub(crate) async fn put_challenge(
    conn: &mut Conn,
    guard: LeaseGuard,
    challenge: StoredChallenge,
) -> Result<bool> {
    if !guard_holds(conn, &guard).await? {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO acme_challenge (name, kind, token, key_auth, epoch, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (name, kind, token) DO UPDATE SET \
         key_auth = EXCLUDED.key_auth, epoch = EXCLUDED.epoch, \
         expires_at = EXCLUDED.expires_at",
    )
    .bind(challenge.name.to_ascii_lowercase())
    .bind(challenge.kind.as_str())
    .bind(challenge.token)
    .bind(challenge.key_authorization)
    .bind(challenge.epoch)
    .bind(challenge.expires_at)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(true)
}

/// The lease part of a guard (owner and expiry), without the epoch.
async fn lease_holds(conn: &mut Conn, guard: &LeaseGuard) -> Result<bool> {
    let lease: Option<(String, i64)> =
        sqlx::query_as("SELECT owner, expires_at FROM job_lease WHERE name = $1 FOR SHARE")
            .bind(ACME_LEASE)
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    Ok(lease.is_some_and(|(owner, expires_at)| owner == guard.owner && expires_at > guard.now))
}

pub(crate) async fn withdraw_challenge(
    conn: &mut Conn,
    guard: LeaseGuard,
    name: String,
    kind: ChallengeKind,
    token: String,
) -> Result<bool> {
    if !lease_holds(conn, &guard).await? {
        return Ok(false);
    }
    remove_challenge(conn, name, kind, token).await?;
    Ok(true)
}

async fn remove_challenge(
    conn: &mut Conn,
    name: String,
    kind: ChallengeKind,
    token: String,
) -> Result<()> {
    sqlx::query("DELETE FROM acme_challenge WHERE name = $1 AND kind = $2 AND token = $3")
        .bind(name.to_ascii_lowercase())
        .bind(kind.as_str())
        .bind(token)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    Ok(())
}

/// The answers that count: unexpired, of the settings' epoch.
const LIVE: &str = "c.expires_at > $1 AND EXISTS \
     (SELECT 1 FROM tls_settings s WHERE s.id = 1 AND s.epoch = c.epoch)";

async fn challenges_for(
    conn: &mut Conn,
    name: String,
    kind: ChallengeKind,
    now: i64,
) -> Result<Vec<StoredChallenge>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {CHALLENGE_COLUMNS} FROM acme_challenge c \
         WHERE {LIVE} AND c.name = $2 AND c.kind = $3 ORDER BY c.token"
    )))
    .bind(now)
    .bind(name.to_ascii_lowercase())
    .bind(kind.as_str())
    .fetch_all(&mut *conn)
    .await
    .map_err(map_err)?
    .iter()
    .map(challenge_row)
    .collect()
}

async fn http_challenge(
    conn: &mut Conn,
    token: String,
    now: i64,
) -> Result<Option<StoredChallenge>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {CHALLENGE_COLUMNS} FROM acme_challenge c \
         WHERE {LIVE} AND c.token = $2 AND c.kind = $3 ORDER BY c.name LIMIT 1"
    )))
    .bind(now)
    .bind(token)
    .bind(ChallengeKind::Http01.as_str())
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?
    .map(|row| challenge_row(&row))
    .transpose()
}

async fn purge_challenges(conn: &mut Conn, now: i64) -> Result<u64> {
    Ok(sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM acme_challenge c WHERE NOT ({LIVE})"
    )))
    .bind(now)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?
    .rows_affected())
}

#[async_trait]
impl TlsStore for PostgresStore {
    async fn tls_settings(&self) -> Result<Option<TlsSettings>> {
        read!(self, |c| tls_settings(c))
    }

    async fn put_tls_settings(
        &self,
        update: TlsSettingsUpdate,
        now: i64,
    ) -> Result<SettingsWritten> {
        write!(self, |c| put_tls_settings(c, update, now))
    }

    async fn request_renewal(&self, now: i64) -> Result<()> {
        write!(self, |c| request_renewal(c, now))
    }

    async fn clear_renewal_request(&self, requested_at: i64) -> Result<()> {
        write!(self, |c| clear_renewal_request(c, requested_at))
    }

    async fn acme_account(&self, directory_url: &str) -> Result<Option<String>> {
        read!(self, |c| acme_account(c, directory_url))
    }

    async fn put_acme_account(
        &self,
        directory_url: &str,
        credentials: &str,
        now: i64,
    ) -> Result<String> {
        let (directory_url, credentials) = (directory_url.to_owned(), credentials.to_owned());
        write!(self, |c| put_acme_account(
            c,
            directory_url,
            credentials,
            now
        ))
    }

    async fn tls_keys(&self) -> Result<Vec<TlsKey>> {
        read!(self, |c| tls_keys(c))
    }

    async fn add_tls_key(
        &self,
        key_type: KeyType,
        pkcs8: &[u8],
        state: KeyState,
        now: i64,
    ) -> Result<TlsKey> {
        let pkcs8 = pkcs8.to_vec();
        write!(self, |c| add_tls_key(c, key_type, pkcs8, state, now))
    }

    async fn stage_tls_key(
        &self,
        key_type: KeyType,
        pkcs8: &[u8],
        rrset_ttl: Option<i64>,
        now: i64,
    ) -> Result<TlsKey> {
        let pkcs8 = pkcs8.to_vec();
        write!(self, |c| stage_tls_key(c, key_type, pkcs8, rrset_ttl, now))
    }

    async fn switch_tls_key(
        &self,
        expected_next: i64,
        expected_seen: Option<i64>,
        now: i64,
    ) -> Result<TlsSettings> {
        write!(self, |c| switch_tls_key(
            c,
            expected_next,
            expected_seen,
            now
        ))
    }

    async fn drop_next_tls_key(&self, expected_next: i64) -> Result<()> {
        write!(self, |c| drop_next_tls_key(c, expected_next))
    }

    async fn forget_tls_key_seen(&self, key_id: i64, absent_at: i64) -> Result<()> {
        write!(self, |c| forget_tls_key_seen(c, key_id, absent_at))
    }

    async fn mark_tls_key_seen(&self, key_id: i64, at: i64) -> Result<Option<i64>> {
        write!(self, |c| mark_tls_key_seen(c, key_id, at))
    }

    async fn current_certificate(&self) -> Result<Option<StoredCertificate>> {
        read!(self, |c| current_certificate(c))
    }

    async fn certificate_generation(&self) -> Result<Option<i64>> {
        read!(self, |c| certificate_generation(c))
    }

    async fn install_acme_certificate(
        &self,
        guard: &LeaseGuard,
        certificate: NewCertificate,
    ) -> Result<Option<i64>> {
        let guard = guard.clone();
        write!(self, |c| install_acme_certificate(c, guard, certificate))
    }

    async fn install_certificate(&self, certificate: NewCertificate, now: i64) -> Result<i64> {
        write!(self, |c| install_certificate(c, certificate, now))
    }

    async fn install_placeholder(
        &self,
        certificate: NewCertificate,
        now: i64,
    ) -> Result<Option<i64>> {
        write!(self, |c| install_placeholder(c, certificate, now))
    }

    async fn upload_certificate(
        &self,
        key: UploadKey,
        certificate: NewCertificate,
        expected_generation: Option<i64>,
        clock: &(dyn Fn() -> i64 + Send + Sync),
    ) -> Result<i64> {
        write!(self, |c| upload_certificate(
            c,
            key,
            certificate,
            expected_generation,
            clock
        ))
    }

    async fn acme_state(&self) -> Result<Option<String>> {
        read!(self, |c| acme_state(c))
    }

    async fn save_acme_state(&self, guard: &LeaseGuard, state: &str) -> Result<bool> {
        let (guard, state) = (guard.clone(), state.to_owned());
        write!(self, |c| save_acme_state(c, guard, state))
    }

    async fn put_challenge(&self, guard: &LeaseGuard, challenge: StoredChallenge) -> Result<bool> {
        let guard = guard.clone();
        write!(self, |c| put_challenge(c, guard, challenge))
    }

    async fn remove_challenge(&self, name: &str, kind: ChallengeKind, token: &str) -> Result<()> {
        let (name, token) = (name.to_owned(), token.to_owned());
        write!(self, |c| remove_challenge(c, name, kind, token))
    }

    async fn withdraw_challenge(
        &self,
        guard: &LeaseGuard,
        name: &str,
        kind: ChallengeKind,
        token: &str,
    ) -> Result<bool> {
        let (guard, name, token) = (guard.clone(), name.to_owned(), token.to_owned());
        write!(self, |c| withdraw_challenge(c, guard, name, kind, token))
    }

    async fn challenges_for(
        &self,
        name: &str,
        kind: ChallengeKind,
        now: i64,
    ) -> Result<Vec<StoredChallenge>> {
        let name = name.to_owned();
        read!(self, |c| challenges_for(c, name, kind, now))
    }

    async fn http_challenge(&self, token: &str, now: i64) -> Result<Option<StoredChallenge>> {
        let token = token.to_owned();
        read!(self, |c| http_challenge(c, token, now))
    }

    async fn purge_challenges(&self, now: i64) -> Result<u64> {
        write!(self, |c| purge_challenges(c, now))
    }
}
