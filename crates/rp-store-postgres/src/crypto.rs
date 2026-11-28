//! [`CryptoStore`] on PostgreSQL (docs/crypto.md, sections 2.3 to 2.6).
//!
//! Each per-account change reserves from the account's `change_seq` first,
//! which takes the account row lock: the limits and the one-default rule are
//! then checked under that lock. Every logged change gets a sequence number
//! of its own (`change_log` is keyed by it). Changes spanning accounts (the
//! escrow purge) take the account locks in id order.

use crate::ops::{self, log_change, reserve};
use crate::{PostgresStore, map_err};
use async_trait::async_trait;
use rp_core::{AccountId, EmailId, OrgId, Seq, normalize_address};
use rp_store::crypto::*;
use rp_store::{Account, StoreError};
use sqlx::Row;
use sqlx::postgres::PgRow;

type Conn = sqlx::PgConnection;

fn e(error: sqlx::Error) -> CryptoStoreError {
    CryptoStoreError::Store(map_err(error))
}

fn refused(why: CryptoRefusal) -> CryptoStoreError {
    CryptoStoreError::Refused(why)
}

fn not_found(what: &'static str) -> CryptoStoreError {
    CryptoStoreError::Store(StoreError::NotFound(what))
}

fn malformed(what: &str) -> CryptoStoreError {
    CryptoStoreError::Store(StoreError::Backend(format!("malformed {what}")))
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

async fn seq(conn: &mut Conn, account: AccountId) -> CryptoResult<Seq> {
    Ok(reserve(conn, account, 1).await?)
}

async fn log(
    conn: &mut Conn,
    account: AccountId,
    seq: Seq,
    kind: &str,
    object: i64,
    op: &str,
) -> CryptoResult<()> {
    Ok(log_change(conn, account, seq, kind, object, op).await?)
}

fn account_id(row: &PgRow, column: &str) -> CryptoResult<AccountId> {
    row.try_get::<String, _>(column)
        .map_err(e)?
        .parse()
        .map_err(|_| malformed("account id"))
}

// ---------------------------------------------------------------------------
// Own keys
// ---------------------------------------------------------------------------

const KEY_COLUMNS: &str = "k.account_id, k.id, k.kind, k.fingerprint, k.public_data, \
    k.chain_data, k.secret_format, k.algorithm, k.user_ids, k.key_created_at, k.expires_at, \
    k.revoked_at, k.is_default, k.publish, k.label, k.directory_synced, k.added_at, \
    k.updated_at, k.modseq";

fn key_from(row: &PgRow) -> CryptoResult<CryptoKeyRecord> {
    let user_ids: String = row.try_get("user_ids").map_err(e)?;
    Ok(CryptoKeyRecord {
        account_id: account_id(row, "account_id")?,
        id: row.try_get("id").map_err(e)?,
        kind: row.try_get("kind").map_err(e)?,
        fingerprint: row.try_get("fingerprint").map_err(e)?,
        public_data: row.try_get("public_data").map_err(e)?,
        chain_data: row.try_get("chain_data").map_err(e)?,
        secret_format: row.try_get("secret_format").map_err(e)?,
        algorithm: row.try_get("algorithm").map_err(e)?,
        user_ids: serde_json::from_str(&user_ids).map_err(|_| malformed("user_ids"))?,
        key_created_at: row.try_get("key_created_at").map_err(e)?,
        expires_at: row.try_get("expires_at").map_err(e)?,
        revoked_at: row.try_get("revoked_at").map_err(e)?,
        is_default: row.try_get("is_default").map_err(e)?,
        publish: row.try_get("publish").map_err(e)?,
        label: row.try_get("label").map_err(e)?,
        directory_synced: row.try_get("directory_synced").map_err(e)?,
        added_at: row.try_get("added_at").map_err(e)?,
        updated_at: row.try_get("updated_at").map_err(e)?,
        modseq: row.try_get("modseq").map_err(e)?,
        addresses: Vec::new(),
    })
}

/// Fills in the address rows of keys of one account.
async fn with_addresses(
    conn: &mut Conn,
    account: AccountId,
    mut keys: Vec<CryptoKeyRecord>,
) -> CryptoResult<Vec<CryptoKeyRecord>> {
    if keys.is_empty() {
        return Ok(keys);
    }
    let ids: Vec<i64> = keys.iter().map(|k| k.id).collect();
    let rows = sqlx::query(
        "SELECT key_id, address, domain, wkd_hash, wkd_data FROM crypto_key_address \
         WHERE account_id = $1 AND key_id = ANY($2) ORDER BY key_id, address",
    )
    .bind(account.to_string())
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    for row in rows {
        let key_id: i64 = row.try_get("key_id").map_err(e)?;
        if let Some(key) = keys.iter_mut().find(|k| k.id == key_id) {
            key.addresses.push(KeyAddressRecord {
                address: row.try_get("address").map_err(e)?,
                domain: row.try_get("domain").map_err(e)?,
                wkd_hash: row.try_get("wkd_hash").map_err(e)?,
                wkd_data: row.try_get("wkd_data").map_err(e)?,
            });
        }
    }
    Ok(keys)
}

async fn keys_of(conn: &mut Conn, account: AccountId) -> CryptoResult<Vec<CryptoKeyRecord>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {KEY_COLUMNS} FROM crypto_key k WHERE k.account_id = $1 ORDER BY k.id"
    )))
    .bind(account.to_string())
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    let keys = rows
        .iter()
        .map(key_from)
        .collect::<CryptoResult<Vec<_>>>()?;
    with_addresses(conn, account, keys).await
}

async fn key_of(
    conn: &mut Conn,
    account: AccountId,
    id: i64,
) -> CryptoResult<Option<CryptoKeyRecord>> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {KEY_COLUMNS} FROM crypto_key k WHERE k.account_id = $1 AND k.id = $2"
    )))
    .bind(account.to_string())
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let key = key_from(&row)?;
    Ok(with_addresses(conn, account, vec![key]).await?.pop())
}

async fn write_addresses(
    conn: &mut Conn,
    account: AccountId,
    key: i64,
    addresses: &[KeyAddressRecord],
) -> CryptoResult<()> {
    sqlx::query("DELETE FROM crypto_key_address WHERE account_id = $1 AND key_id = $2")
        .bind(account.to_string())
        .bind(key)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    for address in addresses {
        sqlx::query(
            "INSERT INTO crypto_key_address (account_id, key_id, address, domain, wkd_hash, \
             wkd_data) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
        )
        .bind(account.to_string())
        .bind(key)
        .bind(normalize_address(&address.address))
        .bind(address.domain.to_ascii_lowercase())
        .bind(&address.wkd_hash)
        .bind(&address.wkd_data)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    }
    Ok(())
}

/// The account's keys must reach the directory again (docs/crypto.md 3.4).
async fn unsync(conn: &mut Conn, account: AccountId) -> CryptoResult<()> {
    sqlx::query("UPDATE crypto_key SET directory_synced = FALSE WHERE account_id = $1")
        .bind(account.to_string())
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    Ok(())
}

/// Takes the default of `kind` away from every key but `keep`, logging each.
async fn clear_default(
    conn: &mut Conn,
    account: AccountId,
    kind: &str,
    keep: i64,
    now: i64,
) -> CryptoResult<()> {
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM crypto_key WHERE account_id = $1 AND kind = $2 AND is_default \
         AND id <> $3",
    )
    .bind(account.to_string())
    .bind(kind)
    .bind(keep)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    for id in ids {
        let seq = seq(conn, account).await?;
        sqlx::query(
            "UPDATE crypto_key SET is_default = FALSE, modseq = $3, updated_at = $4 \
             WHERE account_id = $1 AND id = $2",
        )
        .bind(account.to_string())
        .bind(id)
        .bind(seq)
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
        log(conn, account, seq, KIND_CRYPTO_KEY, id, "u").await?;
    }
    Ok(())
}

fn user_ids_json(user_ids: &[String]) -> String {
    serde_json::to_string(user_ids).unwrap_or_else(|_| "[]".into())
}

async fn add_key(
    conn: &mut Conn,
    account: AccountId,
    new: NewCryptoKeyRecord,
) -> CryptoResult<CryptoKeyRecord> {
    let id = seq(conn, account).await?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM crypto_key WHERE account_id = $1")
        .bind(account.to_string())
        .fetch_one(&mut *conn)
        .await
        .map_err(e)?;
    let existing: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM crypto_key WHERE account_id = $1 AND kind = $2 AND fingerprint = $3",
    )
    .bind(account.to_string())
    .bind(&new.kind)
    .bind(&new.fingerprint)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?;
    if let Some(existing) = existing {
        return Err(refused(CryptoRefusal::AlreadyExists { existing }));
    }
    if count >= new.max_keys {
        return Err(refused(CryptoRefusal::TooManyKeys));
    }
    let has_default: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM crypto_key WHERE account_id = $1 AND kind = $2 AND is_default",
    )
    .bind(account.to_string())
    .bind(&new.kind)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?;
    let is_default = new.is_default || has_default.is_none();
    if is_default && has_default.is_some() {
        clear_default(conn, account, &new.kind, id, new.now).await?;
    }
    let public = &new.public;
    let (secret_format, secret_data) = match &new.secret {
        Some(secret) => (Some(secret.format.clone()), Some(secret.data.clone())),
        None => (None, None),
    };
    sqlx::query(
        "INSERT INTO crypto_key (account_id, id, kind, fingerprint, public_data, chain_data, \
         secret_data, secret_format, algorithm, user_ids, key_created_at, expires_at, \
         revoked_at, is_default, publish, label, directory_synced, added_at, updated_at, modseq) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, FALSE, \
         $17, $17, $2)",
    )
    .bind(account.to_string())
    .bind(id)
    .bind(&new.kind)
    .bind(&new.fingerprint)
    .bind(&public.public_data)
    .bind(&public.chain_data)
    .bind(secret_data)
    .bind(secret_format)
    .bind(&public.algorithm)
    .bind(user_ids_json(&public.user_ids))
    .bind(public.key_created_at)
    .bind(public.expires_at)
    .bind(public.revoked_at)
    .bind(is_default)
    .bind(new.publish)
    .bind(&new.label)
    .bind(new.now)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    write_addresses(conn, account, id, &public.addresses).await?;
    unsync(conn, account).await?;
    log(conn, account, id, KIND_CRYPTO_KEY, id, "c").await?;
    key_of(conn, account, id)
        .await?
        .ok_or(not_found("crypto key"))
}

async fn update_key(
    conn: &mut Conn,
    account: AccountId,
    id: i64,
    update: CryptoKeyUpdate,
) -> CryptoResult<CryptoKeyRecord> {
    let seq = seq(conn, account).await?;
    let current = key_of(conn, account, id)
        .await?
        .ok_or(not_found("crypto key"))?;
    if let Some(public) = &update.public {
        sqlx::query(
            "UPDATE crypto_key SET public_data = $3, chain_data = $4, algorithm = $5, \
             user_ids = $6, key_created_at = $7, expires_at = $8, revoked_at = $9 \
             WHERE account_id = $1 AND id = $2",
        )
        .bind(account.to_string())
        .bind(id)
        .bind(&public.public_data)
        .bind(&public.chain_data)
        .bind(&public.algorithm)
        .bind(user_ids_json(&public.user_ids))
        .bind(public.key_created_at)
        .bind(public.expires_at)
        .bind(public.revoked_at)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
        write_addresses(conn, account, id, &public.addresses).await?;
    }
    if let Some(secret) = &update.secret {
        let (format, data) = match secret {
            Some(secret) => (Some(secret.format.clone()), Some(secret.data.clone())),
            None => (None, None),
        };
        sqlx::query(
            "UPDATE crypto_key SET secret_format = $3, secret_data = $4 \
             WHERE account_id = $1 AND id = $2",
        )
        .bind(account.to_string())
        .bind(id)
        .bind(format)
        .bind(data)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    }
    if update.is_default == Some(true) && !current.is_default {
        clear_default(conn, account, &current.kind, id, update.now).await?;
        sqlx::query("UPDATE crypto_key SET is_default = TRUE WHERE account_id = $1 AND id = $2")
            .bind(account.to_string())
            .bind(id)
            .execute(&mut *conn)
            .await
            .map_err(e)?;
    }
    sqlx::query(
        "UPDATE crypto_key SET publish = COALESCE($3, publish), label = COALESCE($4, label), \
         modseq = $5, updated_at = $6 WHERE account_id = $1 AND id = $2",
    )
    .bind(account.to_string())
    .bind(id)
    .bind(update.publish)
    .bind(&update.label)
    .bind(seq)
    .bind(update.now)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    unsync(conn, account).await?;
    log(conn, account, seq, KIND_CRYPTO_KEY, id, "u").await?;
    key_of(conn, account, id)
        .await?
        .ok_or(not_found("crypto key"))
}

async fn remove_key(conn: &mut Conn, account: AccountId, id: i64, now: i64) -> CryptoResult<()> {
    let seq = seq(conn, account).await?;
    let current = key_of(conn, account, id)
        .await?
        .ok_or(not_found("crypto key"))?;
    sqlx::query("DELETE FROM crypto_key_address WHERE account_id = $1 AND key_id = $2")
        .bind(account.to_string())
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    sqlx::query("DELETE FROM crypto_key WHERE account_id = $1 AND id = $2")
        .bind(account.to_string())
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    log(conn, account, seq, KIND_CRYPTO_KEY, id, "d").await?;
    if current.is_default {
        let next: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM crypto_key WHERE account_id = $1 AND kind = $2 \
             AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $3) \
             ORDER BY key_created_at DESC, id DESC LIMIT 1",
        )
        .bind(account.to_string())
        .bind(&current.kind)
        .bind(now)
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)?;
        if let Some(next) = next {
            let seq = self::seq(conn, account).await?;
            sqlx::query(
                "UPDATE crypto_key SET is_default = TRUE, modseq = $3, updated_at = $4 \
                 WHERE account_id = $1 AND id = $2",
            )
            .bind(account.to_string())
            .bind(next)
            .bind(seq)
            .bind(now)
            .execute(&mut *conn)
            .await
            .map_err(e)?;
            log(conn, account, seq, KIND_CRYPTO_KEY, next, "u").await?;
        }
    }
    unsync(conn, account).await
}

async fn key_secret(
    conn: &mut Conn,
    account: AccountId,
    id: i64,
) -> CryptoResult<Option<SecretRecord>> {
    let row = sqlx::query(
        "SELECT secret_format, secret_data FROM crypto_key WHERE account_id = $1 AND id = $2",
    )
    .bind(account.to_string())
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?
    .ok_or(not_found("crypto key"))?;
    let format: Option<String> = row.try_get("secret_format").map_err(e)?;
    let data: Option<Vec<u8>> = row.try_get("secret_data").map_err(e)?;
    Ok(format
        .zip(data)
        .map(|(format, data)| SecretRecord { format, data }))
}

// ---------------------------------------------------------------------------
// Publication
// ---------------------------------------------------------------------------

async fn wkd_records(
    conn: &mut Conn,
    domain: String,
    hash: String,
    revoked_after: i64,
) -> CryptoResult<Vec<WkdRecord>> {
    // docs/crypto.md 4.2. Joining `address` on both columns makes a removed
    // or reassigned alias stop serving the old owner's key at once.
    let rows = sqlx::query(
        "SELECT ka.key_id, ka.wkd_data, k.revoked_at, k.is_default, k.key_created_at, \
         k.expires_at \
         FROM crypto_key_address ka \
         JOIN crypto_key k ON k.account_id = ka.account_id AND k.id = ka.key_id \
         JOIN address a ON a.address = ka.address AND a.account_id = ka.account_id \
         JOIN domain d ON d.name = ka.domain AND d.wkd \
         WHERE ka.domain = $1 AND ka.wkd_hash = $2 AND k.kind = 'openpgp' AND k.publish \
         AND ka.wkd_data IS NOT NULL \
         AND (k.revoked_at IS NULL OR k.revoked_at > $3)",
    )
    .bind(domain.to_ascii_lowercase())
    .bind(hash)
    .bind(revoked_after)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    rows.iter()
        .map(|row| {
            Ok(WkdRecord {
                key_id: row.try_get("key_id").map_err(e)?,
                wkd_data: row.try_get("wkd_data").map_err(e)?,
                is_default: row.try_get("is_default").map_err(e)?,
                key_created_at: row.try_get("key_created_at").map_err(e)?,
                expires_at: row.try_get("expires_at").map_err(e)?,
                revoked_at: row.try_get("revoked_at").map_err(e)?,
            })
        })
        .collect()
}

async fn domain_wkd(conn: &mut Conn, domain: String) -> CryptoResult<Option<bool>> {
    sqlx::query_scalar("SELECT wkd FROM domain WHERE name = $1")
        .bind(domain.trim_end_matches('.').to_ascii_lowercase())
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)
}

async fn set_domain_wkd(conn: &mut Conn, domain: String, on: bool) -> CryptoResult<()> {
    let done = sqlx::query("UPDATE domain SET wkd = $2 WHERE name = $1")
        .bind(domain.trim_end_matches('.').to_ascii_lowercase())
        .bind(on)
        .execute(&mut *conn)
        .await
        .map_err(e)?
        .rows_affected();
    if done == 0 {
        return Err(not_found("domain"));
    }
    Ok(())
}

async fn account_wkd_domains(conn: &mut Conn, account: AccountId) -> CryptoResult<Vec<String>> {
    sqlx::query_scalar(
        "SELECT DISTINCT d.name FROM address a \
         JOIN domain d ON d.name = regexp_replace(a.address, '^.*@', '') \
         WHERE a.account_id = $1 AND d.wkd ORDER BY d.name",
    )
    .bind(account.to_string())
    .fetch_all(&mut *conn)
    .await
    .map_err(e)
}

async fn local_keys(conn: &mut Conn, address: String) -> CryptoResult<Option<LocalKeys>> {
    let address = normalize_address(&address);
    let Some(account) = ops::account_by_address(conn, &address).await? else {
        return Ok(None);
    };
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {KEY_COLUMNS} FROM crypto_key k \
         JOIN crypto_key_address ka ON ka.account_id = k.account_id AND ka.key_id = k.id \
         WHERE k.account_id = $1 AND ka.address = $2 AND k.publish ORDER BY k.id"
    )))
    .bind(account.id.to_string())
    .bind(&address)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    let keys = rows
        .iter()
        .map(key_from)
        .collect::<CryptoResult<Vec<_>>>()?;
    let keys = with_addresses(conn, account.id, keys).await?;
    Ok(Some(LocalKeys { account, keys }))
}

async fn unsynced_accounts(conn: &mut Conn, limit: i64) -> CryptoResult<Vec<AccountId>> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT account_id FROM crypto_key WHERE NOT directory_synced \
         ORDER BY account_id LIMIT $1",
    )
    .bind(limit)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    ids.iter()
        .map(|id| id.parse().map_err(|_| malformed("account id")))
        .collect()
}

async fn mark_synced(conn: &mut Conn, account: AccountId, up_to: Seq) -> CryptoResult<()> {
    // Only when no key change was logged after `up_to`: a later change
    // publishes again, and until it has, the account stays unsynced.
    sqlx::query(
        "UPDATE crypto_key SET directory_synced = TRUE WHERE account_id = $1 \
         AND COALESCE((SELECT state_seq FROM account_state \
                       WHERE account_id = $1 AND kind = $3), 0) <= $2",
    )
    .bind(account.to_string())
    .bind(up_to)
    .bind(KIND_CRYPTO_KEY)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Peer keys and Autocrypt
// ---------------------------------------------------------------------------

const PEER_COLUMNS: &str = "p.account_id, p.id, p.kind, p.address, p.fingerprint, \
    p.public_data, p.chain_data, p.source, p.verified, p.expires_at, p.revoked_at, \
    p.first_seen_at, p.last_seen_at, p.modseq, a.last_seen AS ac_last_seen, \
    a.autocrypt_timestamp AS ac_timestamp, a.prefer_encrypt AS ac_prefer_encrypt";

const PEER_FROM: &str = "crypto_peer_key p LEFT JOIN crypto_autocrypt_peer a \
    ON a.account_id = p.account_id AND a.peer_key_id = p.id";

fn peer_from(row: &PgRow) -> CryptoResult<PeerKeyRecord> {
    let id: i64 = row.try_get("id").map_err(e)?;
    let address: String = row.try_get("address").map_err(e)?;
    let last_seen: Option<i64> = row.try_get("ac_last_seen").map_err(e)?;
    let autocrypt = match last_seen {
        Some(last_seen) => Some(AutocryptRecord {
            address: address.clone(),
            last_seen,
            autocrypt_timestamp: row.try_get("ac_timestamp").map_err(e)?,
            peer_key_id: id,
            prefer_encrypt: row.try_get("ac_prefer_encrypt").map_err(e)?,
        }),
        None => None,
    };
    Ok(PeerKeyRecord {
        account_id: account_id(row, "account_id")?,
        id,
        kind: row.try_get("kind").map_err(e)?,
        address,
        fingerprint: row.try_get("fingerprint").map_err(e)?,
        public_data: row.try_get("public_data").map_err(e)?,
        chain_data: row.try_get("chain_data").map_err(e)?,
        source: row.try_get("source").map_err(e)?,
        verified: row.try_get("verified").map_err(e)?,
        expires_at: row.try_get("expires_at").map_err(e)?,
        revoked_at: row.try_get("revoked_at").map_err(e)?,
        first_seen_at: row.try_get("first_seen_at").map_err(e)?,
        last_seen_at: row.try_get("last_seen_at").map_err(e)?,
        modseq: row.try_get("modseq").map_err(e)?,
        autocrypt,
    })
}

async fn peer_keys(
    conn: &mut Conn,
    account: AccountId,
    address: Option<String>,
) -> CryptoResult<Vec<PeerKeyRecord>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {PEER_COLUMNS} FROM {PEER_FROM} WHERE p.account_id = $1 \
         AND ($2::TEXT IS NULL OR p.address = $2) ORDER BY p.id"
    )))
    .bind(account.to_string())
    .bind(address.map(|a| normalize_address(&a)))
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    rows.iter().map(peer_from).collect()
}

async fn peer_key(
    conn: &mut Conn,
    account: AccountId,
    id: i64,
) -> CryptoResult<Option<PeerKeyRecord>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {PEER_COLUMNS} FROM {PEER_FROM} WHERE p.account_id = $1 AND p.id = $2"
    )))
    .bind(account.to_string())
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?
    .map(|row| peer_from(&row))
    .transpose()
}

/// Deletes a peer key and the Autocrypt state that holds it, logging `d`.
async fn delete_peer(conn: &mut Conn, account: AccountId, id: i64) -> CryptoResult<bool> {
    sqlx::query("DELETE FROM crypto_autocrypt_peer WHERE account_id = $1 AND peer_key_id = $2")
        .bind(account.to_string())
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    let gone = sqlx::query("DELETE FROM crypto_peer_key WHERE account_id = $1 AND id = $2")
        .bind(account.to_string())
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(e)?
        .rows_affected();
    if gone > 0 {
        let seq = seq(conn, account).await?;
        log(conn, account, seq, KIND_CRYPTO_PEER_KEY, id, "d").await?;
    }
    Ok(gone > 0)
}

/// The account lock must be held (a sequence number reserved).
async fn upsert_peer(
    conn: &mut Conn,
    account: AccountId,
    new: NewPeerKeyRecord,
) -> CryptoResult<i64> {
    let address = normalize_address(&new.address);
    let existing: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM crypto_peer_key WHERE account_id = $1 AND kind = $2 AND address = $3 \
         AND fingerprint = $4",
    )
    .bind(account.to_string())
    .bind(&new.kind)
    .bind(&address)
    .bind(&new.fingerprint)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?;
    if let Some(id) = existing {
        let seq = seq(conn, account).await?;
        sqlx::query(
            "UPDATE crypto_peer_key SET public_data = $3, chain_data = $4, \
             verified = verified OR $5, expires_at = $6, revoked_at = $7, \
             last_seen_at = GREATEST(last_seen_at, $8), modseq = $9, \
             source = CASE WHEN $10 = 'import' THEN 'import' ELSE source END \
             WHERE account_id = $1 AND id = $2",
        )
        .bind(account.to_string())
        .bind(id)
        .bind(&new.public_data)
        .bind(&new.chain_data)
        .bind(new.verified)
        .bind(new.expires_at)
        .bind(new.revoked_at)
        .bind(new.now)
        .bind(seq)
        .bind(&new.source)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
        log(conn, account, seq, KIND_CRYPTO_PEER_KEY, id, "u").await?;
        return Ok(id);
    }
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM crypto_peer_key WHERE account_id = $1")
            .bind(account.to_string())
            .fetch_one(&mut *conn)
            .await
            .map_err(e)?;
    let over = count + 1 - new.max_peer_keys;
    if over > 0 {
        // docs/crypto.md 2.4: collected rows go first, oldest seen first;
        // imported and verified ones never.
        let evict: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM crypto_peer_key WHERE account_id = $1 AND NOT verified \
             AND source IN ('autocrypt', 'lookup') ORDER BY last_seen_at, id LIMIT $2",
        )
        .bind(account.to_string())
        .bind(over)
        .fetch_all(&mut *conn)
        .await
        .map_err(e)?;
        if (evict.len() as i64) < over {
            return Err(refused(CryptoRefusal::TooManyPeerKeys));
        }
        for id in evict {
            delete_peer(conn, account, id).await?;
        }
    }
    let id = seq(conn, account).await?;
    sqlx::query(
        "INSERT INTO crypto_peer_key (account_id, id, kind, address, fingerprint, public_data, \
         chain_data, source, verified, expires_at, revoked_at, first_seen_at, last_seen_at, \
         modseq) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12, $2)",
    )
    .bind(account.to_string())
    .bind(id)
    .bind(&new.kind)
    .bind(&address)
    .bind(&new.fingerprint)
    .bind(&new.public_data)
    .bind(&new.chain_data)
    .bind(&new.source)
    .bind(new.verified)
    .bind(new.expires_at)
    .bind(new.revoked_at)
    .bind(new.now)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    log(conn, account, id, KIND_CRYPTO_PEER_KEY, id, "c").await?;
    Ok(id)
}

async fn upsert_peer_key(
    conn: &mut Conn,
    account: AccountId,
    new: NewPeerKeyRecord,
) -> CryptoResult<PeerKeyRecord> {
    // Takes the account lock before anything is read.
    seq(conn, account).await?;
    let id = upsert_peer(conn, account, new).await?;
    peer_key(conn, account, id)
        .await?
        .ok_or(not_found("peer key"))
}

async fn set_peer_verified(
    conn: &mut Conn,
    account: AccountId,
    id: i64,
    verified: bool,
    now: i64,
) -> CryptoResult<PeerKeyRecord> {
    let seq = seq(conn, account).await?;
    let done = sqlx::query(
        "UPDATE crypto_peer_key SET verified = $3, modseq = $4, \
         last_seen_at = GREATEST(last_seen_at, $5) WHERE account_id = $1 AND id = $2",
    )
    .bind(account.to_string())
    .bind(id)
    .bind(verified)
    .bind(seq)
    .bind(now)
    .execute(&mut *conn)
    .await
    .map_err(e)?
    .rows_affected();
    if done == 0 {
        return Err(not_found("peer key"));
    }
    log(conn, account, seq, KIND_CRYPTO_PEER_KEY, id, "u").await?;
    peer_key(conn, account, id)
        .await?
        .ok_or(not_found("peer key"))
}

async fn remove_peer_key(conn: &mut Conn, account: AccountId, id: i64) -> CryptoResult<()> {
    seq(conn, account).await?;
    if delete_peer(conn, account, id).await? {
        Ok(())
    } else {
        Err(not_found("peer key"))
    }
}

async fn autocrypt_peer(
    conn: &mut Conn,
    account: AccountId,
    address: String,
) -> CryptoResult<Option<AutocryptRecord>> {
    let row = sqlx::query(
        "SELECT address, last_seen, autocrypt_timestamp, peer_key_id, prefer_encrypt \
         FROM crypto_autocrypt_peer WHERE account_id = $1 AND address = $2",
    )
    .bind(account.to_string())
    .bind(normalize_address(&address))
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?;
    row.map(|row| {
        Ok(AutocryptRecord {
            address: row.try_get("address").map_err(e)?,
            last_seen: row.try_get("last_seen").map_err(e)?,
            autocrypt_timestamp: row.try_get("autocrypt_timestamp").map_err(e)?,
            peer_key_id: row.try_get("peer_key_id").map_err(e)?,
            prefer_encrypt: row.try_get("prefer_encrypt").map_err(e)?,
        })
    })
    .transpose()
}

async fn touch_peer(conn: &mut Conn, account: AccountId, id: i64) -> CryptoResult<()> {
    let seq = seq(conn, account).await?;
    sqlx::query("UPDATE crypto_peer_key SET modseq = $3 WHERE account_id = $1 AND id = $2")
        .bind(account.to_string())
        .bind(id)
        .bind(seq)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    log(conn, account, seq, KIND_CRYPTO_PEER_KEY, id, "u").await
}

async fn write_autocrypt(
    conn: &mut Conn,
    account: AccountId,
    write: AutocryptWrite,
) -> CryptoResult<()> {
    // The account lock first, as every other writer takes it.
    seq(conn, account).await?;
    match write {
        AutocryptWrite::LastSeen { address, last_seen } => {
            let touched: Option<i64> = sqlx::query_scalar(
                "UPDATE crypto_autocrypt_peer SET last_seen = $3 \
                 WHERE account_id = $1 AND address = $2 AND last_seen < $3 \
                 RETURNING peer_key_id",
            )
            .bind(account.to_string())
            .bind(normalize_address(&address))
            .bind(last_seen)
            .fetch_optional(&mut *conn)
            .await
            .map_err(e)?;
            if let Some(id) = touched {
                touch_peer(conn, account, id).await?;
            }
        }
        AutocryptWrite::Replace {
            last_seen,
            autocrypt_timestamp,
            prefer_encrypt,
            key,
        } => {
            let address = normalize_address(&key.address);
            let previous = autocrypt_peer(conn, account, address.clone()).await?;
            let id = upsert_peer(conn, account, *key).await?;
            sqlx::query(
                "INSERT INTO crypto_autocrypt_peer (account_id, address, last_seen, \
                 autocrypt_timestamp, peer_key_id, prefer_encrypt) \
                 VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (account_id, address) DO UPDATE \
                 SET last_seen = GREATEST(crypto_autocrypt_peer.last_seen, $3), \
                 autocrypt_timestamp = $4, peer_key_id = $5, prefer_encrypt = $6",
            )
            .bind(account.to_string())
            .bind(&address)
            .bind(last_seen)
            .bind(autocrypt_timestamp)
            .bind(id)
            .bind(prefer_encrypt)
            .execute(&mut *conn)
            .await
            .map_err(e)?;
            // The key that held the state before lost it.
            if let Some(previous) = previous
                && previous.peer_key_id != id
            {
                touch_peer(conn, account, previous.peer_key_id).await?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Settings, policy, escrow, roots
// ---------------------------------------------------------------------------

const SETTINGS_COLUMNS: &str = "default_kind, sign_by_default, encrypt_by_default, \
    autocrypt_send, autocrypt_collect, lookup_wkd, lookup_keyserver, unlock_minutes, \
    smime_hide_subject, updated_at, modseq";

fn settings_from(row: &PgRow) -> CryptoResult<CryptoSettingsRecord> {
    Ok(CryptoSettingsRecord {
        default_kind: row.try_get("default_kind").map_err(e)?,
        sign_by_default: row.try_get("sign_by_default").map_err(e)?,
        encrypt_by_default: row.try_get("encrypt_by_default").map_err(e)?,
        autocrypt_send: row.try_get("autocrypt_send").map_err(e)?,
        autocrypt_collect: row.try_get("autocrypt_collect").map_err(e)?,
        lookup_wkd: row.try_get("lookup_wkd").map_err(e)?,
        lookup_keyserver: row.try_get("lookup_keyserver").map_err(e)?,
        unlock_minutes: row.try_get("unlock_minutes").map_err(e)?,
        smime_hide_subject: row.try_get("smime_hide_subject").map_err(e)?,
        updated_at: row.try_get("updated_at").map_err(e)?,
        modseq: row.try_get("modseq").map_err(e)?,
    })
}

async fn settings(conn: &mut Conn, account: AccountId) -> CryptoResult<CryptoSettingsRecord> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {SETTINGS_COLUMNS} FROM crypto_settings WHERE account_id = $1"
    )))
    .bind(account.to_string())
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?;
    match row {
        Some(row) => settings_from(&row),
        None => Ok(CryptoSettingsRecord::default()),
    }
}

async fn set_settings(
    conn: &mut Conn,
    account: AccountId,
    s: CryptoSettingsRecord,
    now: i64,
) -> CryptoResult<CryptoSettingsRecord> {
    let seq = seq(conn, account).await?;
    sqlx::query(
        "INSERT INTO crypto_settings (account_id, default_kind, sign_by_default, \
         encrypt_by_default, autocrypt_send, autocrypt_collect, lookup_wkd, lookup_keyserver, \
         unlock_minutes, smime_hide_subject, updated_at, modseq) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
         ON CONFLICT (account_id) DO UPDATE SET default_kind = $2, sign_by_default = $3, \
         encrypt_by_default = $4, autocrypt_send = $5, autocrypt_collect = $6, \
         lookup_wkd = $7, lookup_keyserver = $8, unlock_minutes = $9, \
         smime_hide_subject = $10, updated_at = $11, modseq = $12",
    )
    .bind(account.to_string())
    .bind(&s.default_kind)
    .bind(s.sign_by_default)
    .bind(s.encrypt_by_default)
    .bind(s.autocrypt_send)
    .bind(s.autocrypt_collect)
    .bind(s.lookup_wkd)
    .bind(s.lookup_keyserver)
    .bind(s.unlock_minutes)
    .bind(s.smime_hide_subject)
    .bind(now)
    .bind(seq)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    log(conn, account, seq, KIND_CRYPTO_SETTINGS, 0, "u").await?;
    settings(conn, account).await
}

fn policy_from(row: &PgRow) -> CryptoResult<CryptoPolicyRecord> {
    Ok(CryptoPolicyRecord {
        allow_escrow: row.try_get("allow_escrow").map_err(e)?,
        allow_external_lookup: row.try_get("allow_external_lookup").map_err(e)?,
        allow_keyserver: row.try_get("allow_keyserver").map_err(e)?,
        revision: row.try_get("revision").map_err(e)?,
        updated_at: row.try_get("updated_at").map_err(e)?,
    })
}

const POLICY_COLUMNS: &str =
    "allow_escrow, allow_external_lookup, allow_keyserver, revision, updated_at";

async fn policy(conn: &mut Conn) -> CryptoResult<CryptoPolicyRecord> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {POLICY_COLUMNS} FROM crypto_policy WHERE id = 1"
    )))
    .fetch_one(&mut *conn)
    .await
    .map_err(e)?;
    policy_from(&row)
}

async fn update_policy(
    conn: &mut Conn,
    update: CryptoPolicyUpdate,
) -> CryptoResult<CryptoPolicyRecord> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE crypto_policy SET allow_escrow = COALESCE($1, allow_escrow), \
         allow_external_lookup = COALESCE($2, allow_external_lookup), \
         allow_keyserver = COALESCE($3, allow_keyserver), revision = revision + 1, \
         updated_at = $4 WHERE id = 1 RETURNING {POLICY_COLUMNS}"
    )))
    .bind(update.allow_escrow)
    .bind(update.allow_external_lookup)
    .bind(update.allow_keyserver)
    .bind(update.now)
    .fetch_one(&mut *conn)
    .await
    .map_err(e)?;
    policy_from(&row)
}

async fn bump_revision(conn: &mut Conn) -> CryptoResult<()> {
    sqlx::query("UPDATE crypto_policy SET revision = revision + 1 WHERE id = 1")
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    Ok(())
}

async fn escrow_count(conn: &mut Conn) -> CryptoResult<u64> {
    let n: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM crypto_key WHERE secret_data IS NOT NULL")
            .fetch_one(&mut *conn)
            .await
            .map_err(e)?;
    Ok(n as u64)
}

async fn purge_escrow(conn: &mut Conn, now: i64) -> CryptoResult<u64> {
    let rows = sqlx::query(
        "SELECT account_id, id FROM crypto_key WHERE secret_data IS NOT NULL \
         ORDER BY account_id, id",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    let mut purged = 0;
    for row in rows {
        let account = account_id(&row, "account_id")?;
        let id: i64 = row.try_get("id").map_err(e)?;
        let seq = seq(conn, account).await?;
        sqlx::query(
            "UPDATE crypto_key SET secret_data = NULL, secret_format = NULL, modseq = $3, \
             updated_at = $4 WHERE account_id = $1 AND id = $2",
        )
        .bind(account.to_string())
        .bind(id)
        .bind(seq)
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
        log(conn, account, seq, KIND_CRYPTO_KEY, id, "u").await?;
        purged += 1;
    }
    Ok(purged)
}

async fn trust_roots(conn: &mut Conn) -> CryptoResult<Vec<TrustRootRecord>> {
    let rows = sqlx::query(
        "SELECT id, fingerprint, subject, der, not_after, note, created_at \
         FROM crypto_trust_root ORDER BY created_at, id",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    rows.iter()
        .map(|row| {
            Ok(TrustRootRecord {
                id: row.try_get("id").map_err(e)?,
                fingerprint: row.try_get("fingerprint").map_err(e)?,
                subject: row.try_get("subject").map_err(e)?,
                der: row.try_get("der").map_err(e)?,
                not_after: row.try_get("not_after").map_err(e)?,
                note: row.try_get("note").map_err(e)?,
                created_at: row.try_get("created_at").map_err(e)?,
            })
        })
        .collect()
}

async fn add_trust_root(conn: &mut Conn, root: TrustRootRecord) -> CryptoResult<()> {
    sqlx::query(
        "INSERT INTO crypto_trust_root (id, fingerprint, subject, der, not_after, note, \
         created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&root.id)
    .bind(&root.fingerprint)
    .bind(&root.subject)
    .bind(&root.der)
    .bind(root.not_after)
    .bind(&root.note)
    .bind(root.created_at)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    bump_revision(conn).await
}

async fn remove_trust_root(conn: &mut Conn, id: String) -> CryptoResult<()> {
    let gone = sqlx::query("DELETE FROM crypto_trust_root WHERE id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(e)?
        .rows_affected();
    if gone == 0 {
        return Err(not_found("trust root"));
    }
    bump_revision(conn).await
}

// ---------------------------------------------------------------------------
// Caches
// ---------------------------------------------------------------------------

async fn lookup_cache(
    conn: &mut Conn,
    org: OrgId,
    source: String,
    address: String,
    now: i64,
) -> CryptoResult<Option<LookupCacheRecord>> {
    let row = sqlx::query(
        "SELECT source, address, status, data, method, fetched_at, expires_at \
         FROM crypto_lookup_cache WHERE org_id = $1 AND source = $2 AND address = $3 \
         AND expires_at > $4",
    )
    .bind(org.to_string())
    .bind(source)
    .bind(address)
    .bind(now)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?;
    row.map(|row| {
        Ok(LookupCacheRecord {
            source: row.try_get("source").map_err(e)?,
            address: row.try_get("address").map_err(e)?,
            status: row.try_get("status").map_err(e)?,
            data: row.try_get("data").map_err(e)?,
            method: row.try_get("method").map_err(e)?,
            fetched_at: row.try_get("fetched_at").map_err(e)?,
            expires_at: row.try_get("expires_at").map_err(e)?,
        })
    })
    .transpose()
}

async fn put_lookup_cache(
    conn: &mut Conn,
    org: OrgId,
    record: LookupCacheRecord,
) -> CryptoResult<()> {
    sqlx::query(
        "INSERT INTO crypto_lookup_cache (org_id, source, address, status, data, method, \
         fetched_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
         ON CONFLICT (org_id, source, address) DO UPDATE SET status = $4, data = $5, \
         method = $6, fetched_at = $7, expires_at = $8",
    )
    .bind(org.to_string())
    .bind(&record.source)
    .bind(&record.address)
    .bind(&record.status)
    .bind(&record.data)
    .bind(&record.method)
    .bind(record.fetched_at)
    .bind(record.expires_at)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    Ok(())
}

async fn pki_cache(conn: &mut Conn, key: String, now: i64) -> CryptoResult<Option<PkiCacheRecord>> {
    let row = sqlx::query(
        "SELECT key, kind, status, data, fetched_at, expires_at FROM crypto_pki_cache \
         WHERE key = $1 AND expires_at > $2",
    )
    .bind(key)
    .bind(now)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?;
    row.map(|row| {
        Ok(PkiCacheRecord {
            key: row.try_get("key").map_err(e)?,
            kind: row.try_get("kind").map_err(e)?,
            status: row.try_get("status").map_err(e)?,
            data: row.try_get("data").map_err(e)?,
            fetched_at: row.try_get("fetched_at").map_err(e)?,
            expires_at: row.try_get("expires_at").map_err(e)?,
        })
    })
    .transpose()
}

async fn put_pki_cache(conn: &mut Conn, record: PkiCacheRecord) -> CryptoResult<()> {
    sqlx::query(
        "INSERT INTO crypto_pki_cache (key, kind, status, data, fetched_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (key) DO UPDATE SET kind = $2, \
         status = $3, data = $4, fetched_at = $5, expires_at = $6",
    )
    .bind(&record.key)
    .bind(&record.kind)
    .bind(&record.status)
    .bind(&record.data)
    .bind(record.fetched_at)
    .bind(record.expires_at)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// The Autocrypt inbox
// ---------------------------------------------------------------------------

async fn claim_inbox(
    conn: &mut Conn,
    owner: String,
    now: i64,
    until: i64,
    limit: i64,
) -> CryptoResult<Vec<CryptoInboxRow>> {
    let rows = sqlx::query(
        "UPDATE crypto_inbox SET lease_owner = $1, lease_expires_at = $3 \
         WHERE (account_id, email_id) IN ( \
             SELECT account_id, email_id FROM crypto_inbox WHERE state = 'pending' \
             AND (lease_expires_at IS NULL OR lease_expires_at <= $2) \
             ORDER BY created_at, email_id LIMIT $4 FOR UPDATE SKIP LOCKED) \
         RETURNING account_id, email_id, created_at, attempts",
    )
    .bind(owner)
    .bind(now)
    .bind(until)
    .bind(limit)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    let mut claimed = rows
        .iter()
        .map(|row| {
            Ok(CryptoInboxRow {
                account_id: account_id(row, "account_id")?,
                email_id: row.try_get("email_id").map_err(e)?,
                created_at: row.try_get("created_at").map_err(e)?,
                attempts: row.try_get("attempts").map_err(e)?,
            })
        })
        .collect::<CryptoResult<Vec<_>>>()?;
    claimed.sort_by_key(|row| (row.created_at, row.email_id));
    Ok(claimed)
}

async fn finish_inbox(
    conn: &mut Conn,
    owner: String,
    account: AccountId,
    email: EmailId,
    state: String,
) -> CryptoResult<bool> {
    let done = sqlx::query(
        "UPDATE crypto_inbox SET state = $4, lease_owner = NULL, lease_expires_at = NULL, \
         attempts = attempts + 1 WHERE account_id = $1 AND email_id = $2 \
         AND lease_owner = $3 AND state = 'pending'",
    )
    .bind(account.to_string())
    .bind(email)
    .bind(owner)
    .bind(state)
    .execute(&mut *conn)
    .await
    .map_err(e)?
    .rows_affected();
    Ok(done > 0)
}

async fn retry_inbox(
    conn: &mut Conn,
    owner: String,
    account: AccountId,
    email: EmailId,
    next: i64,
) -> CryptoResult<bool> {
    let done = sqlx::query(
        "UPDATE crypto_inbox SET lease_owner = NULL, lease_expires_at = $4, \
         attempts = attempts + 1 WHERE account_id = $1 AND email_id = $2 \
         AND lease_owner = $3 AND state = 'pending'",
    )
    .bind(account.to_string())
    .bind(email)
    .bind(owner)
    .bind(next)
    .execute(&mut *conn)
    .await
    .map_err(e)?
    .rows_affected();
    Ok(done > 0)
}

async fn inbox_state(
    conn: &mut Conn,
    account: AccountId,
    email: EmailId,
) -> CryptoResult<Option<String>> {
    sqlx::query_scalar("SELECT state FROM crypto_inbox WHERE account_id = $1 AND email_id = $2")
        .bind(account.to_string())
        .bind(email)
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)
}

// ---------------------------------------------------------------------------
// Administration and maintenance
// ---------------------------------------------------------------------------

async fn stats(
    conn: &mut Conn,
    domains: Option<Vec<String>>,
) -> CryptoResult<Vec<CryptoDomainStatsRecord>> {
    let domains = domains.map(|list| {
        list.iter()
            .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
            .collect::<Vec<_>>()
    });
    let rows = sqlx::query(
        "SELECT d.name, d.wkd, \
         COUNT(DISTINCT k.account_id) AS users_with_keys, \
         COUNT(k.id) FILTER (WHERE k.kind = 'openpgp') AS openpgp, \
         COUNT(k.id) FILTER (WHERE k.kind = 'smime') AS smime, \
         COUNT(k.id) FILTER (WHERE k.kind = 'openpgp' AND k.publish) AS published, \
         COUNT(k.id) FILTER (WHERE k.secret_data IS NOT NULL) AS escrowed \
         FROM domain d \
         LEFT JOIN account a ON regexp_replace(a.login, '^.*@', '') = d.name \
         LEFT JOIN crypto_key k ON k.account_id = a.id \
         WHERE $1::TEXT[] IS NULL OR d.name = ANY($1) \
         GROUP BY d.name, d.wkd ORDER BY d.name",
    )
    .bind(domains)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    let count = |row: &PgRow, name: &str| -> CryptoResult<u64> {
        Ok(row.try_get::<i64, _>(name).map_err(e)? as u64)
    };
    rows.iter()
        .map(|row| {
            Ok(CryptoDomainStatsRecord {
                domain: row.try_get("name").map_err(e)?,
                wkd: row.try_get("wkd").map_err(e)?,
                users_with_keys: count(row, "users_with_keys")?,
                openpgp_keys: count(row, "openpgp")?,
                smime_certificates: count(row, "smime")?,
                published_openpgp: count(row, "published")?,
                escrowed_keys: count(row, "escrowed")?,
            })
        })
        .collect()
}

async fn key_counts(
    conn: &mut Conn,
    accounts: Vec<AccountId>,
) -> CryptoResult<Vec<(AccountId, CryptoKeyCountsRecord)>> {
    let ids: Vec<String> = accounts.iter().map(|a| a.to_string()).collect();
    let rows = sqlx::query(
        "SELECT account_id, \
         COUNT(*) FILTER (WHERE kind = 'openpgp') AS openpgp, \
         COUNT(*) FILTER (WHERE kind = 'smime') AS smime, \
         COUNT(*) FILTER (WHERE secret_data IS NOT NULL) AS escrowed \
         FROM crypto_key WHERE account_id = ANY($1) GROUP BY account_id",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    let mut found = std::collections::HashMap::new();
    for row in &rows {
        let n = |name: &str| -> CryptoResult<u64> {
            Ok(row.try_get::<i64, _>(name).map_err(e)? as u64)
        };
        found.insert(
            account_id(row, "account_id")?,
            CryptoKeyCountsRecord {
                openpgp: n("openpgp")?,
                smime: n("smime")?,
                escrowed: n("escrowed")?,
            },
        );
    }
    Ok(accounts
        .into_iter()
        .map(|id| (id, found.get(&id).copied().unwrap_or_default()))
        .collect())
}

async fn purge(conn: &mut Conn, now: i64) -> CryptoResult<u64> {
    let mut removed = 0;
    for sql in [
        "DELETE FROM crypto_lookup_cache WHERE expires_at <= $1",
        "DELETE FROM crypto_pki_cache WHERE expires_at <= $1",
        "DELETE FROM crypto_inbox WHERE state <> 'pending' AND created_at < $1 - 86400",
    ] {
        removed += sqlx::query(sql)
            .bind(now)
            .execute(&mut *conn)
            .await
            .map_err(e)?
            .rows_affected();
    }
    // Addresses that left the account (a removed or reassigned alias).
    removed += sqlx::query(
        "DELETE FROM crypto_key_address ka WHERE NOT EXISTS \
         (SELECT 1 FROM address a WHERE a.address = ka.address \
          AND a.account_id = ka.account_id)",
    )
    .execute(&mut *conn)
    .await
    .map_err(e)?
    .rows_affected();
    Ok(removed)
}

async fn account_addresses(conn: &mut Conn, account: AccountId) -> CryptoResult<Vec<String>> {
    let login: Option<String> = sqlx::query_scalar("SELECT login FROM account WHERE id = $1")
        .bind(account.to_string())
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)?;
    let Some(login) = login else {
        return Ok(Vec::new());
    };
    let others: Vec<String> = sqlx::query_scalar(
        "SELECT address FROM address WHERE account_id = $1 AND address <> $2 ORDER BY address",
    )
    .bind(account.to_string())
    .bind(&login)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    let mut all = vec![normalize_address(&login)];
    all.extend(others.iter().map(|a| normalize_address(a)));
    Ok(all)
}

async fn account_by_address(conn: &mut Conn, address: String) -> CryptoResult<Option<Account>> {
    Ok(ops::account_by_address(conn, &normalize_address(&address)).await?)
}

async fn state(conn: &mut Conn, account: AccountId, kind: String) -> CryptoResult<Seq> {
    Ok(ops::state(conn, account, &kind).await?)
}

async fn claim_job(
    conn: &mut Conn,
    name: String,
    owner: String,
    now: i64,
    until: i64,
) -> CryptoResult<bool> {
    Ok(ops::claim_job(conn, name, owner, now, until).await?)
}

#[async_trait]
impl CryptoStore for PostgresStore {
    async fn crypto_account_addresses(&self, account: AccountId) -> CryptoResult<Vec<String>> {
        rd!(self, |c| account_addresses(c, account))
    }

    async fn crypto_account_by_address(&self, address: &str) -> CryptoResult<Option<Account>> {
        let address = address.to_owned();
        rd!(self, |c| account_by_address(c, address))
    }

    async fn crypto_state(&self, account: AccountId, kind: &str) -> CryptoResult<Seq> {
        let kind = kind.to_owned();
        rd!(self, |c| state(c, account, kind))
    }

    async fn crypto_keys(&self, account: AccountId) -> CryptoResult<Vec<CryptoKeyRecord>> {
        rd!(self, |c| keys_of(c, account))
    }

    async fn crypto_key(
        &self,
        account: AccountId,
        id: i64,
    ) -> CryptoResult<Option<CryptoKeyRecord>> {
        rd!(self, |c| key_of(c, account, id))
    }

    async fn add_crypto_key(
        &self,
        account: AccountId,
        new: NewCryptoKeyRecord,
    ) -> CryptoResult<CryptoKeyRecord> {
        tx!(self, |c| add_key(c, account, new))
    }

    async fn update_crypto_key(
        &self,
        account: AccountId,
        id: i64,
        update: CryptoKeyUpdate,
    ) -> CryptoResult<CryptoKeyRecord> {
        tx!(self, |c| update_key(c, account, id, update))
    }

    async fn remove_crypto_key(&self, account: AccountId, id: i64, now: i64) -> CryptoResult<()> {
        tx!(self, |c| remove_key(c, account, id, now))
    }

    async fn crypto_key_secret(
        &self,
        account: AccountId,
        id: i64,
    ) -> CryptoResult<Option<SecretRecord>> {
        rd!(self, |c| key_secret(c, account, id))
    }

    async fn wkd_records(
        &self,
        domain: &str,
        hash: &str,
        revoked_after: i64,
    ) -> CryptoResult<Vec<WkdRecord>> {
        let (domain, hash) = (domain.to_owned(), hash.to_owned());
        rd!(self, |c| wkd_records(c, domain, hash, revoked_after))
    }

    async fn domain_wkd(&self, domain: &str) -> CryptoResult<Option<bool>> {
        let domain = domain.to_owned();
        rd!(self, |c| domain_wkd(c, domain))
    }

    async fn set_domain_wkd(&self, domain: &str, on: bool) -> CryptoResult<()> {
        let domain = domain.to_owned();
        tx!(self, |c| set_domain_wkd(c, domain, on))
    }

    async fn account_wkd_domains(&self, account: AccountId) -> CryptoResult<Vec<String>> {
        rd!(self, |c| account_wkd_domains(c, account))
    }

    async fn local_keys(&self, address: &str) -> CryptoResult<Option<LocalKeys>> {
        let address = address.to_owned();
        rd!(self, |c| local_keys(c, address))
    }

    async fn unsynced_directory_accounts(&self, limit: i64) -> CryptoResult<Vec<AccountId>> {
        rd!(self, |c| unsynced_accounts(c, limit))
    }

    async fn mark_directory_synced(&self, account: AccountId, up_to: Seq) -> CryptoResult<()> {
        tx!(self, |c| mark_synced(c, account, up_to))
    }

    async fn peer_keys(
        &self,
        account: AccountId,
        address: Option<&str>,
    ) -> CryptoResult<Vec<PeerKeyRecord>> {
        let address = address.map(str::to_owned);
        rd!(self, |c| peer_keys(c, account, address))
    }

    async fn peer_key(&self, account: AccountId, id: i64) -> CryptoResult<Option<PeerKeyRecord>> {
        rd!(self, |c| peer_key(c, account, id))
    }

    async fn upsert_peer_key(
        &self,
        account: AccountId,
        new: NewPeerKeyRecord,
    ) -> CryptoResult<PeerKeyRecord> {
        tx!(self, |c| upsert_peer_key(c, account, new))
    }

    async fn set_peer_verified(
        &self,
        account: AccountId,
        id: i64,
        verified: bool,
        now: i64,
    ) -> CryptoResult<PeerKeyRecord> {
        tx!(self, |c| set_peer_verified(c, account, id, verified, now))
    }

    async fn remove_peer_key(&self, account: AccountId, id: i64) -> CryptoResult<()> {
        tx!(self, |c| remove_peer_key(c, account, id))
    }

    async fn autocrypt_peer(
        &self,
        account: AccountId,
        address: &str,
    ) -> CryptoResult<Option<AutocryptRecord>> {
        let address = address.to_owned();
        rd!(self, |c| autocrypt_peer(c, account, address))
    }

    async fn write_autocrypt(&self, account: AccountId, write: AutocryptWrite) -> CryptoResult<()> {
        tx!(self, |c| write_autocrypt(c, account, write))
    }

    async fn crypto_settings(&self, account: AccountId) -> CryptoResult<CryptoSettingsRecord> {
        rd!(self, |c| settings(c, account))
    }

    async fn set_crypto_settings(
        &self,
        account: AccountId,
        settings: CryptoSettingsRecord,
        now: i64,
    ) -> CryptoResult<CryptoSettingsRecord> {
        tx!(self, |c| set_settings(c, account, settings, now))
    }

    async fn crypto_policy(&self) -> CryptoResult<CryptoPolicyRecord> {
        rd!(self, |c| policy(c))
    }

    async fn update_crypto_policy(
        &self,
        update: CryptoPolicyUpdate,
    ) -> CryptoResult<CryptoPolicyRecord> {
        tx!(self, |c| update_policy(c, update))
    }

    async fn escrow_count(&self) -> CryptoResult<u64> {
        rd!(self, |c| escrow_count(c))
    }

    async fn purge_escrow(&self, now: i64) -> CryptoResult<u64> {
        tx!(self, |c| purge_escrow(c, now))
    }

    async fn trust_roots(&self) -> CryptoResult<Vec<TrustRootRecord>> {
        rd!(self, |c| trust_roots(c))
    }

    async fn add_trust_root(&self, root: TrustRootRecord) -> CryptoResult<()> {
        tx!(self, |c| add_trust_root(c, root))
    }

    async fn remove_trust_root(&self, id: &str) -> CryptoResult<()> {
        let id = id.to_owned();
        tx!(self, |c| remove_trust_root(c, id))
    }

    async fn lookup_cache(
        &self,
        org: OrgId,
        source: &str,
        address: &str,
        now: i64,
    ) -> CryptoResult<Option<LookupCacheRecord>> {
        let (source, address) = (source.to_owned(), address.to_owned());
        rd!(self, |c| lookup_cache(c, org, source, address, now))
    }

    async fn put_lookup_cache(&self, org: OrgId, record: LookupCacheRecord) -> CryptoResult<()> {
        tx!(self, |c| put_lookup_cache(c, org, record))
    }

    async fn pki_cache(&self, key: &str, now: i64) -> CryptoResult<Option<PkiCacheRecord>> {
        let key = key.to_owned();
        rd!(self, |c| pki_cache(c, key, now))
    }

    async fn put_pki_cache(&self, record: PkiCacheRecord) -> CryptoResult<()> {
        tx!(self, |c| put_pki_cache(c, record))
    }

    async fn claim_crypto_inbox(
        &self,
        lease_owner: &str,
        now: i64,
        lease_until: i64,
        limit: i64,
    ) -> CryptoResult<Vec<CryptoInboxRow>> {
        let owner = lease_owner.to_owned();
        tx!(self, |c| claim_inbox(c, owner, now, lease_until, limit))
    }

    async fn finish_crypto_inbox(
        &self,
        lease_owner: &str,
        account: AccountId,
        email: EmailId,
        state: &str,
    ) -> CryptoResult<bool> {
        let (owner, state) = (lease_owner.to_owned(), state.to_owned());
        tx!(self, |c| finish_inbox(c, owner, account, email, state))
    }

    async fn retry_crypto_inbox(
        &self,
        lease_owner: &str,
        account: AccountId,
        email: EmailId,
        next_attempt_at: i64,
    ) -> CryptoResult<bool> {
        let owner = lease_owner.to_owned();
        tx!(self, |c| retry_inbox(
            c,
            owner,
            account,
            email,
            next_attempt_at
        ))
    }

    async fn crypto_inbox_state(
        &self,
        account: AccountId,
        email: EmailId,
    ) -> CryptoResult<Option<String>> {
        rd!(self, |c| inbox_state(c, account, email))
    }

    async fn crypto_stats(
        &self,
        domains: Option<Vec<String>>,
    ) -> CryptoResult<Vec<CryptoDomainStatsRecord>> {
        rd!(self, |c| stats(c, domains))
    }

    async fn crypto_key_counts(
        &self,
        accounts: Vec<AccountId>,
    ) -> CryptoResult<Vec<(AccountId, CryptoKeyCountsRecord)>> {
        rd!(self, |c| key_counts(c, accounts))
    }

    async fn purge_crypto(&self, now: i64) -> CryptoResult<u64> {
        tx!(self, |c| purge(c, now))
    }

    async fn claim_crypto_job(
        &self,
        name: &str,
        owner: &str,
        now: i64,
        until: i64,
    ) -> CryptoResult<bool> {
        let (name, owner) = (name.to_owned(), owner.to_owned());
        tx!(self, |c| claim_job(c, name, owner, now, until))
    }
}

#[cfg(test)]
#[path = "crypto_tests.rs"]
mod tests;
