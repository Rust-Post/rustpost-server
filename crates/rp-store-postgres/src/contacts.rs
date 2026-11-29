//! [`ContactStore`] on PostgreSQL, and the directory upkeep the account
//! operations call. Plain SQL, written for PostgreSQL.
//!
//! Each per-account change reserves from the owner's `change_seq` first,
//! which takes the account row lock: preconditions, UID uniqueness and
//! limits are then checked under that lock. Changes that log in a second
//! account take the account locks in id order. Directory changes take the
//! `directory` row of the organization, always as their last lock
//! (docs/contacts.md 2.8).

use crate::ops::{account_from, log_change, reserve};
use crate::{PostgresStore, map_err};
use async_trait::async_trait;
use rp_core::{AccountId, AddressBookId, BlobHash, CardId, OrgId, Seq, normalize_address};
use rp_store::StoreError;
use rp_store::contacts::*;
use sqlx::Row;
use sqlx::postgres::PgRow;
use std::collections::HashMap;

type Conn = sqlx::PgConnection;

fn e(error: sqlx::Error) -> ContactStoreError {
    ContactStoreError::Store(map_err(error))
}

fn refused(why: ContactRefusal) -> ContactStoreError {
    ContactStoreError::Refused(why)
}

fn not_found(what: &'static str) -> ContactStoreError {
    ContactStoreError::Store(StoreError::NotFound(what))
}

fn malformed() -> ContactStoreError {
    ContactStoreError::Store(StoreError::Backend("malformed id in database".into()))
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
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

/// The end of every prefix range: `token >= $p AND token < $p || MAX`.
const MAX_CHAR: &str = "chr(1114111)";

const BOOK_COLUMNS: &str =
    "id, slug, name, description, sort_order, is_default, created_at, modseq, tombstone_floor";

const META_COLUMNS: &str = "c.id, c.address_book_id, c.resource_name, c.uid, c.version, c.size, \
    c.modseq, c.created_at, c.updated_at, c.kind, c.display_name, c.primary_email, \
    c.organization, c.has_photo, c.has_key, c.is_me";

const SHARE_COLUMNS: &str = "s.account_id, s.address_book_id, s.grantee_id, \
    g.login AS grantee_login, g.display_name AS grantee_name, s.access, s.created_at, \
    s.name AS share_name, s.sort_order AS share_sort_order, s.is_subscribed";

const DIRECTORY_COLUMNS: &str = "e.org_id, e.id, e.kind, e.account_id, e.uid, e.display_name, \
    e.emails, e.disabled, e.hidden, e.given_name, e.surname, e.title, e.department, \
    e.work_phone, e.mobile_phone, e.sort_given, e.sort_surname, e.indexed, e.modseq, \
    e.created_at, e.updated_at, \
    EXISTS (SELECT 1 FROM directory_key k WHERE k.org_id = e.org_id AND k.entry_id = e.id) \
    AS has_keys";

fn parse_id<T: std::str::FromStr>(text: String) -> ContactResult<T> {
    text.parse().map_err(|_| malformed())
}

fn book_from(row: &PgRow, prefix: &str) -> ContactResult<AddressBookRecord> {
    let col = |name: &str| format!("{prefix}{name}");
    Ok(AddressBookRecord {
        id: row.try_get(col("id").as_str()).map_err(e)?,
        slug: row.try_get(col("slug").as_str()).map_err(e)?,
        name: row.try_get(col("name").as_str()).map_err(e)?,
        description: row.try_get(col("description").as_str()).map_err(e)?,
        sort_order: row.try_get(col("sort_order").as_str()).map_err(e)?,
        is_default: row.try_get(col("is_default").as_str()).map_err(e)?,
        created_at: row.try_get(col("created_at").as_str()).map_err(e)?,
        modseq: row.try_get(col("modseq").as_str()).map_err(e)?,
        tombstone_floor: row.try_get(col("tombstone_floor").as_str()).map_err(e)?,
    })
}

fn meta_from(row: &PgRow) -> ContactResult<CardMetaRecord> {
    Ok(CardMetaRecord {
        id: row.try_get("id").map_err(e)?,
        book_id: row.try_get("address_book_id").map_err(e)?,
        resource_name: row.try_get("resource_name").map_err(e)?,
        uid: row.try_get("uid").map_err(e)?,
        version: row.try_get("version").map_err(e)?,
        size: row.try_get::<i64, _>("size").map_err(e)?.max(0) as u64,
        modseq: row.try_get("modseq").map_err(e)?,
        created_at: row.try_get("created_at").map_err(e)?,
        updated_at: row.try_get("updated_at").map_err(e)?,
        kind: row.try_get("kind").map_err(e)?,
        display_name: row.try_get("display_name").map_err(e)?,
        primary_email: row.try_get("primary_email").map_err(e)?,
        organization: row.try_get("organization").map_err(e)?,
        has_photo: row.try_get("has_photo").map_err(e)?,
        has_key: row.try_get("has_key").map_err(e)?,
        is_me: row.try_get("is_me").map_err(e)?,
    })
}

fn contact_account_from(row: &PgRow) -> ContactResult<ContactAccount> {
    Ok(ContactAccount {
        account: account_from(row)?,
        disabled: row.try_get::<i64, _>("disabled").map_err(e)? != 0,
    })
}

fn share_from(row: &PgRow) -> ContactResult<BookShareRecord> {
    Ok(BookShareRecord {
        owner: parse_id(row.try_get("account_id").map_err(e)?)?,
        book_id: row.try_get("address_book_id").map_err(e)?,
        grantee: parse_id(row.try_get("grantee_id").map_err(e)?)?,
        grantee_login: row.try_get("grantee_login").map_err(e)?,
        grantee_name: row.try_get("grantee_name").map_err(e)?,
        access: row.try_get("access").map_err(e)?,
        created_at: row.try_get("created_at").map_err(e)?,
        name: row.try_get("share_name").map_err(e)?,
        sort_order: row.try_get("share_sort_order").map_err(e)?,
        is_subscribed: row.try_get("is_subscribed").map_err(e)?,
    })
}

fn entry_from(row: &PgRow) -> ContactResult<DirectoryEntryRecord> {
    let account: Option<String> = row.try_get("account_id").map_err(e)?;
    Ok(DirectoryEntryRecord {
        org_id: parse_id(row.try_get("org_id").map_err(e)?)?,
        id: row.try_get("id").map_err(e)?,
        kind: row.try_get("kind").map_err(e)?,
        account_id: account.map(parse_id).transpose()?,
        uid: row.try_get("uid").map_err(e)?,
        display_name: row.try_get("display_name").map_err(e)?,
        emails: row.try_get("emails").map_err(e)?,
        disabled: row.try_get("disabled").map_err(e)?,
        fields: DirectoryFields {
            hidden: row.try_get("hidden").map_err(e)?,
            given_name: row.try_get("given_name").map_err(e)?,
            surname: row.try_get("surname").map_err(e)?,
            title: row.try_get("title").map_err(e)?,
            department: row.try_get("department").map_err(e)?,
            work_phone: row.try_get("work_phone").map_err(e)?,
            mobile_phone: row.try_get("mobile_phone").map_err(e)?,
        },
        sort_given: row.try_get("sort_given").map_err(e)?,
        sort_surname: row.try_get("sort_surname").map_err(e)?,
        indexed: row.try_get("indexed").map_err(e)?,
        has_keys: row.try_get("has_keys").map_err(e)?,
        modseq: row.try_get("modseq").map_err(e)?,
        created_at: row.try_get("created_at").map_err(e)?,
        updated_at: row.try_get("updated_at").map_err(e)?,
    })
}

/// Reserves one sequence number in each account, locking them in id order.
async fn reserve_each(
    conn: &mut Conn,
    accounts: &[AccountId],
) -> ContactResult<HashMap<AccountId, Seq>> {
    let mut sorted: Vec<AccountId> = accounts.to_vec();
    sorted.sort_by_key(|a| a.to_string());
    sorted.dedup();
    let mut seqs = HashMap::new();
    for account in sorted {
        seqs.insert(account, reserve(conn, account, 1).await?);
    }
    Ok(seqs)
}

async fn org_of(conn: &mut Conn, account: AccountId) -> ContactResult<String> {
    sqlx::query_scalar("SELECT org_id FROM account WHERE id = $1")
        .bind(account.to_string())
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)?
        .ok_or(not_found("account"))
}

// --- blob references -----------------------------------------------------

/// Drops the blob references of a card's placeholders (as on expunge: a
/// blob nothing uses is marked for collection).
async fn release_blobs(conn: &mut Conn, owner: AccountId, cards: &[CardId]) -> ContactResult<()> {
    if cards.is_empty() {
        return Ok(());
    }
    let rows = sqlx::query(
        "SELECT org_id, blob_hash, COUNT(*) AS n FROM contact_blob \
         WHERE account_id = $1 AND card_id = ANY($2) GROUP BY org_id, blob_hash",
    )
    .bind(owner.to_string())
    .bind(cards)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    for row in &rows {
        let org: String = row.try_get("org_id").map_err(e)?;
        let hash: String = row.try_get("blob_hash").map_err(e)?;
        let n: i64 = row.try_get("n").map_err(e)?;
        sqlx::query(
            "UPDATE blob SET refs = refs - $1, gc_after = CASE \
             WHEN refs - $1 <= 0 THEN $2 ELSE gc_after END \
             WHERE org_id = $3 AND hash = $4",
        )
        .bind(n)
        .bind(now())
        .bind(org)
        .bind(hash)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    }
    sqlx::query("DELETE FROM contact_blob WHERE account_id = $1 AND card_id = ANY($2)")
        .bind(owner.to_string())
        .bind(cards)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    Ok(())
}

async fn take_blobs(
    conn: &mut Conn,
    owner: AccountId,
    org: &str,
    card: CardId,
    blobs: &[NewCardBlob],
) -> ContactResult<()> {
    for (n, blob) in blobs.iter().enumerate() {
        sqlx::query(
            "INSERT INTO blob (org_id, hash, size, refs, codec, gc_after) \
             VALUES ($1, $2, $3, 1, 'raw', NULL) \
             ON CONFLICT (org_id, hash) DO UPDATE SET refs = blob.refs + 1, gc_after = NULL",
        )
        .bind(org)
        .bind(&blob.hash.0)
        .bind(blob.size as i64)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
        sqlx::query(
            "INSERT INTO contact_blob (account_id, card_id, n, org_id, blob_hash) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(owner.to_string())
        .bind(card)
        .bind(n as i64)
        .bind(org)
        .bind(&blob.hash.0)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    }
    Ok(())
}

/// The index rows of cards: addresses, tokens and members.
async fn drop_index(conn: &mut Conn, owner: AccountId, cards: &[CardId]) -> ContactResult<()> {
    for table in ["contact_email", "contact_token", "contact_member"] {
        let sql = format!("DELETE FROM {table} WHERE account_id = $1 AND card_id = ANY($2)");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(owner.to_string())
            .bind(cards)
            .execute(&mut *conn)
            .await
            .map_err(e)?;
    }
    Ok(())
}

async fn write_index(
    conn: &mut Conn,
    owner: AccountId,
    card: CardId,
    new: &NewCard,
) -> ContactResult<()> {
    sqlx::query(
        "INSERT INTO contact_email (account_id, card_id, address, position) \
         SELECT $1, $2, u.a, u.p - 1 FROM UNNEST($3::text[]) WITH ORDINALITY AS u(a, p) \
         ON CONFLICT DO NOTHING",
    )
    .bind(owner.to_string())
    .bind(card)
    .bind(&new.emails)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    sqlx::query(
        "INSERT INTO contact_token (account_id, token, card_id) \
         SELECT $1, t, $2 FROM UNNEST($3::text[]) AS t ON CONFLICT DO NOTHING",
    )
    .bind(owner.to_string())
    .bind(card)
    .bind(&new.tokens)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    sqlx::query(
        "INSERT INTO contact_member (account_id, card_id, member) \
         SELECT $1, $2, m FROM UNNEST($3::text[]) AS m ON CONFLICT DO NOTHING",
    )
    .bind(owner.to_string())
    .bind(card)
    .bind(&new.members)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    Ok(())
}

// --- account upkeep (called by ops.rs) ----------------------------------

/// Creates the default address book of a new account, in its transaction.
pub(crate) async fn create_default_book(
    conn: &mut Conn,
    owner: AccountId,
    now: i64,
) -> rp_store::Result<()> {
    let seq = reserve(conn, owner, 1).await?;
    sqlx::query(
        "INSERT INTO address_book (account_id, id, slug, name, is_default, created_at, modseq) \
         VALUES ($1, $2, 'default', 'Contacts', TRUE, $3, $2)",
    )
    .bind(owner.to_string())
    .bind(seq)
    .bind(now)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    log_change(conn, owner, seq, KIND_ADDRESS_BOOK, seq, "c").await
}

fn plain(error: ContactStoreError) -> StoreError {
    match error {
        ContactStoreError::Store(e) => e,
        ContactStoreError::Refused(why) => StoreError::Backend(format!("refused: {why:?}")),
    }
}

/// Takes the directory row of `org` (creating it if missing) and returns
/// the next directory sequence number.
async fn bump_directory(conn: &mut Conn, org: &str) -> ContactResult<Seq> {
    sqlx::query("INSERT INTO directory (org_id, change_seq) VALUES ($1, 0) ON CONFLICT DO NOTHING")
        .bind(org)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    sqlx::query_scalar(
        "UPDATE directory SET change_seq = change_seq + 1 WHERE org_id = $1 RETURNING change_seq",
    )
    .bind(org)
    .fetch_one(&mut *conn)
    .await
    .map_err(e)
}

/// The account's addresses as the directory lists them: the login first,
/// then the others sorted.
const EMAILS_OF: &str = "ARRAY(SELECT x.address FROM address x WHERE x.account_id = a.id \
    ORDER BY x.address <> a.login, x.address)";

/// Creates the directory entry of a new account, last in its transaction.
pub(crate) async fn create_directory_entry(
    conn: &mut Conn,
    account: AccountId,
    fields: Option<&DirectoryUpdate>,
) -> rp_store::Result<()> {
    async {
        let org = org_of(conn, account).await?;
        let seq = bump_directory(conn, &org).await?;
        let at = now();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO directory_entry (org_id, id, kind, account_id, uid, display_name, \
             emails, disabled, sort_given, sort_surname, modseq, created_at, updated_at) \
             SELECT a.org_id, $2, 'individual', a.id, 'urn:uuid:' || a.id, a.display_name, \
             {EMAILS_OF}, a.disabled <> 0, lower(a.display_name), lower(a.display_name), \
             $2, $3, $3 FROM account a WHERE a.id = $1"
        )))
        .bind(account.to_string())
        .bind(seq)
        .bind(at)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
        if let Some(fields) = fields
            && !fields.is_empty()
        {
            apply_fields(conn, &org, seq, fields).await?;
        }
        Ok::<(), ContactStoreError>(())
    }
    .await
    .map_err(plain)
}

async fn apply_fields(
    conn: &mut Conn,
    org: &str,
    id: i64,
    fields: &DirectoryUpdate,
) -> ContactResult<()> {
    let text = |v: &Option<Option<String>>| -> (bool, Option<String>) {
        match v {
            None => (false, None),
            Some(v) => (true, v.clone().filter(|s| !s.trim().is_empty())),
        }
    };
    let cols: [(&str, (bool, Option<String>)); 6] = [
        ("given_name", text(&fields.given_name)),
        ("surname", text(&fields.surname)),
        ("title", text(&fields.title)),
        ("department", text(&fields.department)),
        ("work_phone", text(&fields.work_phone)),
        ("mobile_phone", text(&fields.mobile_phone)),
    ];
    for (col, (set, value)) in cols {
        if !set {
            continue;
        }
        let sql = format!("UPDATE directory_entry SET {col} = $3 WHERE org_id = $1 AND id = $2");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(org)
            .bind(id)
            .bind(value)
            .execute(&mut *conn)
            .await
            .map_err(e)?;
    }
    if let Some(hidden) = fields.hidden {
        sqlx::query("UPDATE directory_entry SET hidden = $3 WHERE org_id = $1 AND id = $2")
            .bind(org)
            .bind(id)
            .bind(hidden)
            .execute(&mut *conn)
            .await
            .map_err(e)?;
    }
    Ok(())
}

/// Brings the account's entry in line with the account (name, disabled,
/// addresses) and applies `fields`, as one directory change. Does nothing
/// for an account without an entry.
pub(crate) async fn refresh_directory_entry(
    conn: &mut Conn,
    account: AccountId,
    fields: Option<&DirectoryUpdate>,
) -> rp_store::Result<()> {
    async {
        let entry: Option<(String, i64)> =
            sqlx::query_as("SELECT org_id, id FROM directory_entry WHERE account_id = $1")
                .bind(account.to_string())
                .fetch_optional(&mut *conn)
                .await
                .map_err(e)?;
        let Some((org, id)) = entry else {
            return Ok(());
        };
        let seq = bump_directory(conn, &org).await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE directory_entry e SET display_name = a.display_name, \
             emails = {EMAILS_OF}, disabled = a.disabled <> 0, indexed = FALSE, \
             modseq = $3, updated_at = $4 FROM account a \
             WHERE a.id = $1 AND e.org_id = $2 AND e.account_id = a.id"
        )))
        .bind(account.to_string())
        .bind(&org)
        .bind(seq)
        .bind(now())
        .execute(&mut *conn)
        .await
        .map_err(e)?;
        if let Some(fields) = fields {
            apply_fields(conn, &org, id, fields).await?;
        }
        Ok::<(), ContactStoreError>(())
    }
    .await
    .map_err(plain)
}

/// The account of an address, for `delete_alias`.
pub(crate) async fn account_of_address(
    conn: &mut Conn,
    address: &str,
) -> rp_store::Result<Option<AccountId>> {
    let id: Option<String> =
        sqlx::query_scalar("SELECT account_id FROM address WHERE address = $1")
            .bind(normalize_address(address))
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    id.map(|id| {
        id.parse()
            .map_err(|_| StoreError::Backend("malformed id".into()))
    })
    .transpose()
}

/// Contact rows of an account that is being deleted (docs/contacts.md
/// 2.12): shares it received and granted end, its blob references go, its
/// rows go, and its directory entry leaves a tombstone. Call it before the
/// account's own tables are emptied; it takes the directory lock last.
pub(crate) async fn delete_account_contacts(
    conn: &mut Conn,
    account: AccountId,
) -> rp_store::Result<()> {
    async {
        let received = sqlx::query(
            "DELETE FROM address_book_share WHERE grantee_id = $1 \
             RETURNING account_id, address_book_id",
        )
        .bind(account.to_string())
        .fetch_all(&mut *conn)
        .await
        .map_err(e)?;
        let granted: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT grantee_id FROM address_book_share WHERE account_id = $1",
        )
        .bind(account.to_string())
        .fetch_all(&mut *conn)
        .await
        .map_err(e)?;
        let mut touched: Vec<(AccountId, Option<AddressBookId>)> = Vec::new();
        for row in &received {
            let owner: AccountId = parse_id(row.try_get("account_id").map_err(e)?)?;
            touched.push((owner, Some(row.try_get("address_book_id").map_err(e)?)));
        }
        for grantee in granted {
            touched.push((parse_id(grantee)?, None));
        }
        touched.sort_by_key(|(a, b)| (a.to_string(), *b));
        for (other, book) in touched {
            let seq = reserve(conn, other, 1).await?;
            match book {
                Some(book) => {
                    touch_book(conn, other, book, seq).await?;
                    log_change(conn, other, seq, KIND_ADDRESS_BOOK, book, "u").await?;
                }
                None => log_change(conn, other, seq, KIND_ADDRESS_BOOK_SHARE, 0, "u").await?,
            }
        }
        let cards: Vec<CardId> =
            sqlx::query_scalar("SELECT id FROM contact_card WHERE account_id = $1")
                .bind(account.to_string())
                .fetch_all(&mut *conn)
                .await
                .map_err(e)?;
        release_blobs(conn, account, &cards).await?;
        for table in [
            "recent_recipient",
            "contact_blob",
            "contact_member",
            "contact_token",
            "contact_email",
            "contact_tombstone",
            "address_book_share",
            "contact_card",
            "address_book",
        ] {
            let sql = format!("DELETE FROM {table} WHERE account_id = $1");
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(account.to_string())
                .execute(&mut *conn)
                .await
                .map_err(e)?;
        }
        let entry: Option<(String, i64)> =
            sqlx::query_as("SELECT org_id, id FROM directory_entry WHERE account_id = $1")
                .bind(account.to_string())
                .fetch_optional(&mut *conn)
                .await
                .map_err(e)?;
        if let Some((org, id)) = entry {
            for table in ["directory_key", "directory_token"] {
                let sql = format!("DELETE FROM {table} WHERE org_id = $1 AND entry_id = $2");
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(&org)
                    .bind(id)
                    .execute(&mut *conn)
                    .await
                    .map_err(e)?;
            }
            sqlx::query("DELETE FROM directory_entry WHERE org_id = $1 AND id = $2")
                .bind(&org)
                .bind(id)
                .execute(&mut *conn)
                .await
                .map_err(e)?;
            let seq = bump_directory(conn, &org).await?;
            sqlx::query(
                "INSERT INTO directory_tombstone (org_id, entry_id, resource_name, modseq, \
                 deleted_at) VALUES ($1, $2, $3, $4, $5) \
                 ON CONFLICT (org_id, entry_id) DO UPDATE SET modseq = $4, deleted_at = $5",
            )
            .bind(&org)
            .bind(id)
            .bind(format!("{account}.vcf"))
            .bind(seq)
            .bind(now())
            .execute(&mut *conn)
            .await
            .map_err(e)?;
        }
        Ok::<(), ContactStoreError>(())
    }
    .await
    .map_err(plain)
}

// --- accounts ------------------------------------------------------------

async fn contact_account(conn: &mut Conn, id: AccountId) -> ContactResult<Option<ContactAccount>> {
    sqlx::query("SELECT id, org_id, login, display_name, disabled FROM account WHERE id = $1")
        .bind(id.to_string())
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)?
        .map(|row| contact_account_from(&row))
        .transpose()
}

async fn contact_account_by_address(
    conn: &mut Conn,
    address: String,
) -> ContactResult<Option<ContactAccount>> {
    sqlx::query(
        "SELECT a.id, a.org_id, a.login, a.display_name, a.disabled FROM address d \
         JOIN account a ON a.id = d.account_id WHERE d.address = $1",
    )
    .bind(normalize_address(&address))
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?
    .map(|row| contact_account_from(&row))
    .transpose()
}

async fn account_addresses(conn: &mut Conn, id: AccountId) -> ContactResult<Vec<String>> {
    sqlx::query_scalar(
        "SELECT x.address FROM address x JOIN account a ON a.id = x.account_id \
         WHERE x.account_id = $1 ORDER BY x.address <> a.login, x.address",
    )
    .bind(id.to_string())
    .fetch_all(&mut *conn)
    .await
    .map_err(e)
}

async fn org_name(conn: &mut Conn, org: OrgId) -> ContactResult<Option<String>> {
    sqlx::query_scalar("SELECT name FROM org WHERE id = $1")
        .bind(org.to_string())
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)
}

async fn contact_states(conn: &mut Conn, account: AccountId) -> ContactResult<ContactStates> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT kind, state_seq FROM account_state WHERE account_id = $1 AND kind = ANY($2)",
    )
    .bind(account.to_string())
    .bind(vec![
        KIND_ADDRESS_BOOK.to_owned(),
        KIND_CONTACT_CARD.to_owned(),
        KIND_ADDRESS_BOOK_SHARE.to_owned(),
    ])
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    let mut states = ContactStates::default();
    for (kind, seq) in rows {
        match kind.as_str() {
            KIND_ADDRESS_BOOK => states.address_book = seq,
            KIND_CONTACT_CARD => states.contact_card = seq,
            _ => states.address_book_share = seq,
        }
    }
    Ok(states)
}

// --- books ---------------------------------------------------------------

async fn book_row(
    conn: &mut Conn,
    owner: AccountId,
    id: AddressBookId,
) -> ContactResult<Option<AddressBookRecord>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {BOOK_COLUMNS} FROM address_book WHERE account_id = $1 AND id = $2"
    )))
    .bind(owner.to_string())
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?
    .map(|row| book_from(&row, ""))
    .transpose()
}

async fn touch_book(
    conn: &mut Conn,
    owner: AccountId,
    id: AddressBookId,
    seq: Seq,
) -> ContactResult<()> {
    sqlx::query("UPDATE address_book SET modseq = $3 WHERE account_id = $1 AND id = $2")
        .bind(owner.to_string())
        .bind(id)
        .bind(seq)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    Ok(())
}

async fn books(conn: &mut Conn, owner: AccountId) -> ContactResult<Vec<AddressBookRecord>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {BOOK_COLUMNS} FROM address_book WHERE account_id = $1 \
         ORDER BY is_default DESC, sort_order, id"
    )))
    .bind(owner.to_string())
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?
    .iter()
    .map(|row| book_from(row, ""))
    .collect()
}

async fn book_by_slug(
    conn: &mut Conn,
    owner: AccountId,
    slug: String,
) -> ContactResult<Option<AddressBookRecord>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {BOOK_COLUMNS} FROM address_book WHERE account_id = $1 AND slug = $2"
    )))
    .bind(owner.to_string())
    .bind(slug)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?
    .map(|row| book_from(&row, ""))
    .transpose()
}

async fn create_book(
    conn: &mut Conn,
    owner: AccountId,
    new: NewAddressBook,
) -> ContactResult<AddressBookRecord> {
    let seq = reserve(conn, owner, 1).await?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM address_book WHERE account_id = $1")
        .bind(owner.to_string())
        .fetch_one(&mut *conn)
        .await
        .map_err(e)?;
    if count >= MAX_BOOKS {
        return Err(refused(ContactRefusal::TooManyBooks));
    }
    if book_by_slug(conn, owner, new.slug.clone()).await?.is_some() {
        return Err(refused(ContactRefusal::SlugTaken));
    }
    sqlx::query(
        "INSERT INTO address_book (account_id, id, slug, name, description, sort_order, \
         is_default, created_at, modseq) VALUES ($1, $2, $3, $4, $5, $6, FALSE, $7, $2)",
    )
    .bind(owner.to_string())
    .bind(seq)
    .bind(&new.slug)
    .bind(&new.name)
    .bind(&new.description)
    .bind(new.sort_order)
    .bind(new.now)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    log_change(conn, owner, seq, KIND_ADDRESS_BOOK, seq, "c").await?;
    book_row(conn, owner, seq)
        .await?
        .ok_or(not_found("address book"))
}

async fn update_book(
    conn: &mut Conn,
    owner: AccountId,
    id: AddressBookId,
    change: AddressBookUpdate,
) -> ContactResult<AddressBookRecord> {
    let seq = reserve(conn, owner, 1).await?;
    let mut record = book_row(conn, owner, id)
        .await?
        .ok_or(not_found("address book"))?;
    if let Some(name) = change.name {
        record.name = name;
    }
    if let Some(description) = change.description {
        record.description = description;
    }
    if let Some(order) = change.sort_order {
        record.sort_order = order;
    }
    sqlx::query(
        "UPDATE address_book SET name = $3, description = $4, sort_order = $5, modseq = $6 \
         WHERE account_id = $1 AND id = $2",
    )
    .bind(owner.to_string())
    .bind(id)
    .bind(&record.name)
    .bind(&record.description)
    .bind(record.sort_order)
    .bind(seq)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    record.modseq = seq;
    log_change(conn, owner, seq, KIND_ADDRESS_BOOK, id, "u").await?;
    Ok(record)
}

async fn destroy_book(
    conn: &mut Conn,
    owner: AccountId,
    id: AddressBookId,
    remove_cards: bool,
) -> ContactResult<()> {
    let grantees: Vec<String> = sqlx::query_scalar(
        "SELECT grantee_id FROM address_book_share WHERE account_id = $1 AND address_book_id = $2",
    )
    .bind(owner.to_string())
    .bind(id)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    let mut accounts = vec![owner];
    for grantee in grantees {
        accounts.push(parse_id(grantee)?);
    }
    let seqs = reserve_each(conn, &accounts).await?;
    let record = book_row(conn, owner, id)
        .await?
        .ok_or(not_found("address book"))?;
    if record.is_default {
        return Err(refused(ContactRefusal::DefaultBook));
    }
    let cards: Vec<CardId> = sqlx::query_scalar(
        "SELECT id FROM contact_card WHERE account_id = $1 AND address_book_id = $2 ORDER BY id",
    )
    .bind(owner.to_string())
    .bind(id)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    if !cards.is_empty() && !remove_cards {
        return Err(refused(ContactRefusal::BookHasCards));
    }
    for card in &cards {
        let seq = reserve(conn, owner, 1).await?;
        log_change(conn, owner, seq, KIND_CONTACT_CARD, *card, "d").await?;
    }
    release_blobs(conn, owner, &cards).await?;
    drop_index(conn, owner, &cards).await?;
    for table in ["contact_card", "contact_tombstone", "address_book_share"] {
        let sql = format!("DELETE FROM {table} WHERE account_id = $1 AND address_book_id = $2");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(owner.to_string())
            .bind(id)
            .execute(&mut *conn)
            .await
            .map_err(e)?;
    }
    sqlx::query("DELETE FROM address_book WHERE account_id = $1 AND id = $2")
        .bind(owner.to_string())
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    let seq = reserve(conn, owner, 1).await?;
    log_change(conn, owner, seq, KIND_ADDRESS_BOOK, id, "d").await?;
    for (account, seq) in seqs {
        if account != owner {
            log_change(conn, account, seq, KIND_ADDRESS_BOOK_SHARE, 0, "u").await?;
        }
    }
    Ok(())
}

async fn set_default_book(
    conn: &mut Conn,
    owner: AccountId,
    id: AddressBookId,
) -> ContactResult<()> {
    let first = reserve(conn, owner, 2).await?;
    let record = book_row(conn, owner, id)
        .await?
        .ok_or(not_found("address book"))?;
    if record.is_default {
        return Ok(());
    }
    let old: Option<i64> = sqlx::query_scalar(
        "UPDATE address_book SET is_default = FALSE, modseq = $2 \
         WHERE account_id = $1 AND is_default RETURNING id",
    )
    .bind(owner.to_string())
    .bind(first)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?;
    if let Some(old) = old {
        log_change(conn, owner, first, KIND_ADDRESS_BOOK, old, "u").await?;
    }
    sqlx::query(
        "UPDATE address_book SET is_default = TRUE, modseq = $3 WHERE account_id = $1 AND id = $2",
    )
    .bind(owner.to_string())
    .bind(id)
    .bind(first + 1)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    log_change(conn, owner, first + 1, KIND_ADDRESS_BOOK, id, "u").await?;
    Ok(())
}

// --- sharing -------------------------------------------------------------

async fn shares_by_owner(conn: &mut Conn, owner: AccountId) -> ContactResult<Vec<BookShareRecord>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {SHARE_COLUMNS} FROM address_book_share s JOIN account g ON g.id = s.grantee_id \
         WHERE s.account_id = $1 ORDER BY s.address_book_id, g.login"
    )))
    .bind(owner.to_string())
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?
    .iter()
    .map(share_from)
    .collect()
}

async fn shared_with(conn: &mut Conn, grantee: AccountId) -> ContactResult<Vec<SharedBook>> {
    let book_columns: String = BOOK_COLUMNS
        .split(", ")
        .map(|c| format!("b.{c} AS b_{c}"))
        .collect::<Vec<_>>()
        .join(", ");
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {SHARE_COLUMNS}, {book_columns}, o.id, o.org_id, o.login, o.display_name, \
         o.disabled FROM address_book_share s \
         JOIN address_book b ON b.account_id = s.account_id AND b.id = s.address_book_id \
         JOIN account o ON o.id = s.account_id JOIN account g ON g.id = s.grantee_id \
         WHERE s.grantee_id = $1 ORDER BY o.login, b.is_default DESC, b.sort_order, b.id"
    )))
    .bind(grantee.to_string())
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    rows.iter()
        .map(|row| {
            Ok(SharedBook {
                owner: contact_account_from(row)?,
                book: book_from(row, "b_")?,
                share: share_from(row)?,
            })
        })
        .collect()
}

async fn share_book(
    conn: &mut Conn,
    owner: AccountId,
    book: AddressBookId,
    grantee: AccountId,
    access: String,
    now: i64,
) -> ContactResult<()> {
    let seqs = reserve_each(conn, &[owner, grantee]).await?;
    book_row(conn, owner, book)
        .await?
        .ok_or(not_found("address book"))?;
    let updated = sqlx::query(
        "UPDATE address_book_share SET access = $4 WHERE account_id = $1 \
         AND address_book_id = $2 AND grantee_id = $3",
    )
    .bind(owner.to_string())
    .bind(book)
    .bind(grantee.to_string())
    .bind(&access)
    .execute(&mut *conn)
    .await
    .map_err(e)?
    .rows_affected();
    let op = if updated == 0 {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM address_book_share WHERE account_id = $1 AND address_book_id = $2",
        )
        .bind(owner.to_string())
        .bind(book)
        .fetch_one(&mut *conn)
        .await
        .map_err(e)?;
        if count >= MAX_SHARES {
            return Err(refused(ContactRefusal::TooManyShares));
        }
        sqlx::query(
            "INSERT INTO address_book_share (account_id, address_book_id, grantee_id, access, \
             created_at) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(owner.to_string())
        .bind(book)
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
    touch_book(conn, owner, book, seq).await?;
    log_change(conn, owner, seq, KIND_ADDRESS_BOOK, book, "u").await?;
    log_change(
        conn,
        grantee,
        seqs[&grantee],
        KIND_ADDRESS_BOOK_SHARE,
        0,
        op,
    )
    .await?;
    Ok(())
}

async fn unshare_book(
    conn: &mut Conn,
    owner: AccountId,
    book: AddressBookId,
    grantee: AccountId,
) -> ContactResult<bool> {
    let seqs = reserve_each(conn, &[owner, grantee]).await?;
    let removed = sqlx::query(
        "DELETE FROM address_book_share WHERE account_id = $1 AND address_book_id = $2 \
         AND grantee_id = $3",
    )
    .bind(owner.to_string())
    .bind(book)
    .bind(grantee.to_string())
    .execute(&mut *conn)
    .await
    .map_err(e)?
    .rows_affected();
    if removed == 0 {
        return Ok(false);
    }
    let seq = seqs[&owner];
    touch_book(conn, owner, book, seq).await?;
    log_change(conn, owner, seq, KIND_ADDRESS_BOOK, book, "u").await?;
    log_change(
        conn,
        grantee,
        seqs[&grantee],
        KIND_ADDRESS_BOOK_SHARE,
        0,
        "d",
    )
    .await?;
    Ok(true)
}

async fn update_share_view(
    conn: &mut Conn,
    owner: AccountId,
    book: AddressBookId,
    grantee: AccountId,
    change: BookShareViewUpdate,
) -> ContactResult<()> {
    let seqs = reserve_each(conn, &[owner, grantee]).await?;
    let row = sqlx::query(
        "SELECT name, sort_order, is_subscribed FROM address_book_share \
         WHERE account_id = $1 AND address_book_id = $2 AND grantee_id = $3",
    )
    .bind(owner.to_string())
    .bind(book)
    .bind(grantee.to_string())
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?
    .ok_or(not_found("share"))?;
    let mut name: Option<String> = row.try_get("name").map_err(e)?;
    let mut order: i64 = row.try_get("sort_order").map_err(e)?;
    let was_subscribed: bool = row.try_get("is_subscribed").map_err(e)?;
    let mut subscribed = was_subscribed;
    if let Some(v) = change.name {
        name = v;
    }
    if let Some(v) = change.sort_order {
        order = v;
    }
    if let Some(v) = change.is_subscribed {
        subscribed = v;
    }
    sqlx::query(
        "UPDATE address_book_share SET name = $4, sort_order = $5, is_subscribed = $6 \
         WHERE account_id = $1 AND address_book_id = $2 AND grantee_id = $3",
    )
    .bind(owner.to_string())
    .bind(book)
    .bind(grantee.to_string())
    .bind(name)
    .bind(order)
    .bind(subscribed)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    let seq = seqs[&owner];
    touch_book(conn, owner, book, seq).await?;
    log_change(conn, owner, seq, KIND_ADDRESS_BOOK, book, "u").await?;
    log_change(
        conn,
        grantee,
        seqs[&grantee],
        KIND_ADDRESS_BOOK_SHARE,
        0,
        "u",
    )
    .await?;
    Ok(())
}

// --- cards ---------------------------------------------------------------

async fn meta_by_name(
    conn: &mut Conn,
    owner: AccountId,
    book: AddressBookId,
    name: &str,
) -> ContactResult<Option<CardMetaRecord>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {META_COLUMNS} FROM contact_card c \
         WHERE c.account_id = $1 AND c.address_book_id = $2 AND c.resource_name = $3"
    )))
    .bind(owner.to_string())
    .bind(book)
    .bind(name)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?
    .map(|row| meta_from(&row))
    .transpose()
}

async fn meta_by_id(
    conn: &mut Conn,
    owner: AccountId,
    id: CardId,
) -> ContactResult<CardMetaRecord> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {META_COLUMNS} FROM contact_card c WHERE c.account_id = $1 AND c.id = $2"
    )))
    .bind(owner.to_string())
    .bind(id)
    .fetch_one(&mut *conn)
    .await
    .map_err(e)?;
    meta_from(&row)
}

fn check_expect(expect: Expect, existing: Option<&CardMetaRecord>) -> ContactResult<()> {
    let ok = match (expect, existing) {
        (Expect::Any, _) => true,
        (Expect::Absent, existing) => existing.is_none(),
        (Expect::Version { id, modseq }, Some(meta)) => meta.id == id && meta.modseq == modseq,
        (Expect::Version { .. }, None) => false,
    };
    if ok {
        Ok(())
    } else {
        Err(refused(ContactRefusal::PreconditionFailed))
    }
}

async fn count_cards(conn: &mut Conn, owner: AccountId, book: AddressBookId) -> ContactResult<i64> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM contact_card WHERE account_id = $1 AND address_book_id = $2",
    )
    .bind(owner.to_string())
    .bind(book)
    .fetch_one(&mut *conn)
    .await
    .map_err(e)
}

async fn tombstone(
    conn: &mut Conn,
    owner: AccountId,
    book: AddressBookId,
    name: &str,
    seq: Seq,
    now: i64,
) -> ContactResult<()> {
    sqlx::query(
        "INSERT INTO contact_tombstone (account_id, address_book_id, resource_name, modseq, \
         deleted_at) VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (account_id, address_book_id, resource_name) \
         DO UPDATE SET modseq = $4, deleted_at = $5",
    )
    .bind(owner.to_string())
    .bind(book)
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
    book: AddressBookId,
    name: &str,
) -> ContactResult<()> {
    sqlx::query(
        "DELETE FROM contact_tombstone WHERE account_id = $1 AND address_book_id = $2 \
         AND resource_name = $3",
    )
    .bind(owner.to_string())
    .bind(book)
    .bind(name)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    Ok(())
}

/// Full records of cards, with their blobs.
async fn records_where(
    conn: &mut Conn,
    owner: AccountId,
    condition: &str,
    bind: impl FnOnce(
        sqlx::query::Query<'_, sqlx::Postgres, sqlx::postgres::PgArguments>,
    ) -> sqlx::query::Query<'_, sqlx::Postgres, sqlx::postgres::PgArguments>,
) -> ContactResult<Vec<CardRecord>> {
    let sql = format!(
        "SELECT {META_COLUMNS}, c.vcard FROM contact_card c WHERE c.account_id = $1 AND {condition}"
    );
    let query = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(owner.to_string());
    let rows = bind(query).fetch_all(&mut *conn).await.map_err(e)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(CardRecord {
            meta: meta_from(row)?,
            vcard: row.try_get("vcard").map_err(e)?,
            blobs: Vec::new(),
        });
    }
    let with_blobs: Vec<CardId> = out
        .iter()
        .filter(|r| rp_vcard_placeholder(&r.vcard))
        .map(|r| r.meta.id)
        .collect();
    if !with_blobs.is_empty() {
        let blobs = sqlx::query(
            "SELECT card_id, blob_hash FROM contact_blob WHERE account_id = $1 \
             AND card_id = ANY($2) ORDER BY card_id, n",
        )
        .bind(owner.to_string())
        .bind(&with_blobs)
        .fetch_all(&mut *conn)
        .await
        .map_err(e)?;
        let mut by_card: HashMap<CardId, Vec<BlobHash>> = HashMap::new();
        for row in &blobs {
            let card: CardId = row.try_get("card_id").map_err(e)?;
            by_card
                .entry(card)
                .or_default()
                .push(BlobHash(row.try_get("blob_hash").map_err(e)?));
        }
        for record in &mut out {
            if let Some(list) = by_card.remove(&record.meta.id) {
                record.blobs = list;
            }
        }
    }
    Ok(out)
}

/// Whether stored text may hold a placeholder (the store does not parse
/// vCard; this only saves a query for cards without one).
fn rp_vcard_placeholder(text: &str) -> bool {
    text.contains("\r\nX-RUSTPOST-BLOB:")
}

async fn cards(
    conn: &mut Conn,
    owner: AccountId,
    book: AddressBookId,
) -> ContactResult<Vec<CardMetaRecord>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {META_COLUMNS} FROM contact_card c WHERE c.account_id = $1 \
         AND c.address_book_id = $2 ORDER BY c.resource_name"
    )))
    .bind(owner.to_string())
    .bind(book)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?
    .iter()
    .map(meta_from)
    .collect()
}

async fn metas_where(
    conn: &mut Conn,
    sql: String,
    owner: AccountId,
    list: Vec<String>,
    extra: Option<Vec<i64>>,
) -> ContactResult<Vec<CardMetaRecord>> {
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(owner.to_string())
        .bind(list);
    if let Some(extra) = extra {
        query = query.bind(extra);
    }
    query
        .fetch_all(&mut *conn)
        .await
        .map_err(e)?
        .iter()
        .map(meta_from)
        .collect()
}

async fn card_emails(
    conn: &mut Conn,
    owner: AccountId,
    ids: Vec<CardId>,
) -> ContactResult<Vec<(CardId, String)>> {
    sqlx::query_as(
        "SELECT card_id, address FROM contact_email WHERE account_id = $1 AND card_id = ANY($2) \
         ORDER BY card_id, position, address",
    )
    .bind(owner.to_string())
    .bind(ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)
}

async fn card_changes(
    conn: &mut Conn,
    owner: AccountId,
    book: AddressBookId,
    since: Seq,
    limit: usize,
) -> ContactResult<CardChangesPage> {
    // The book's modseq first: every change up to it has committed (the
    // account lock orders commits), so nothing below it can appear later.
    let current: Seq =
        sqlx::query_scalar("SELECT modseq FROM address_book WHERE account_id = $1 AND id = $2")
            .bind(owner.to_string())
            .bind(book)
            .fetch_optional(&mut *conn)
            .await
            .map_err(e)?
            .ok_or(not_found("address book"))?;
    let limit = limit.max(1);
    let rows = sqlx::query(
        "SELECT removed, resource_name, modseq FROM ( \
           SELECT FALSE AS removed, resource_name, modseq FROM contact_card \
           WHERE account_id = $1 AND address_book_id = $2 AND modseq > $3 AND modseq <= $4 \
           UNION ALL \
           SELECT TRUE AS removed, resource_name, modseq FROM contact_tombstone \
           WHERE account_id = $1 AND address_book_id = $2 AND modseq > $3 AND modseq <= $4 \
         ) t ORDER BY modseq, resource_name LIMIT $5",
    )
    .bind(owner.to_string())
    .bind(book)
    .bind(since)
    .bind(current)
    .bind(limit as i64 + 1)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    let more = rows.len() > limit;
    let mut page = CardChangesPage {
        token: current,
        more,
        ..CardChangesPage::default()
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
        let mut metas = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {META_COLUMNS} FROM contact_card c WHERE c.account_id = $1 \
             AND c.address_book_id = $2 AND c.resource_name = ANY($3)"
        )))
        .bind(owner.to_string())
        .bind(book)
        .bind(&changed_names)
        .fetch_all(&mut *conn)
        .await
        .map_err(e)?
        .iter()
        .map(meta_from)
        .collect::<ContactResult<Vec<_>>>()?;
        metas.sort_by_key(|m| (m.modseq, m.resource_name.clone()));
        page.changed = metas;
    }
    Ok(page)
}

/// Bind values for a statement built at run time, all as text.
#[derive(Default)]
struct Args(Vec<String>);

impl Args {
    fn push(&mut self, value: String) -> String {
        self.0.push(value);
        format!("${}", self.0.len())
    }
}

fn filter_sql(filter: &CardFilter, args: &mut Args) -> String {
    let card_in = |table: &str, condition: String| {
        format!("c.id IN (SELECT card_id FROM {table} WHERE account_id = $1 AND {condition})")
    };
    match filter {
        CardFilter::All(list) if list.is_empty() => "TRUE".into(),
        CardFilter::All(list) => format!(
            "({})",
            list.iter()
                .map(|f| filter_sql(f, args))
                .collect::<Vec<_>>()
                .join(" AND ")
        ),
        CardFilter::Any(list) if list.is_empty() => "FALSE".into(),
        CardFilter::Any(list) => format!(
            "({})",
            list.iter()
                .map(|f| filter_sql(f, args))
                .collect::<Vec<_>>()
                .join(" OR ")
        ),
        CardFilter::Not(inner) => format!("NOT ({})", filter_sql(inner, args)),
        CardFilter::InBook(id) => format!(
            "c.address_book_id = CAST({} AS BIGINT)",
            args.push(id.to_string())
        ),
        CardFilter::Id(id) => format!("c.id = CAST({} AS BIGINT)", args.push(id.to_string())),
        CardFilter::Uid(uid) => format!("c.uid = {}", args.push(uid.clone())),
        CardFilter::Kind(kind) => format!("c.kind = {}", args.push(kind.clone())),
        CardFilter::HasMember(member) => card_in(
            "contact_member",
            format!("member = {}", args.push(member.clone())),
        ),
        CardFilter::Email(address) => card_in(
            "contact_email",
            format!("address = {}", args.push(address.clone())),
        ),
        CardFilter::EmailPrefix(prefix) => card_in(
            "contact_email",
            format!("starts_with(address, {})", args.push(prefix.clone())),
        ),
        CardFilter::Tokens(prefixes) if prefixes.is_empty() => "TRUE".into(),
        CardFilter::Tokens(prefixes) => format!(
            "({})",
            prefixes
                .iter()
                .map(|p| {
                    let p = args.push(p.clone());
                    card_in(
                        "contact_token",
                        format!("token >= {p} AND token < {p} || {MAX_CHAR}"),
                    )
                })
                .collect::<Vec<_>>()
                .join(" AND ")
        ),
    }
}

fn sort_sql(sort: CardSort, ascending: bool) -> String {
    let dir = if ascending { "ASC" } else { "DESC" };
    let key = match sort {
        CardSort::Given => "c.sort_given COLLATE \"C\"",
        CardSort::Surname => "c.sort_surname COLLATE \"C\"",
        CardSort::Created => "c.created_at",
        CardSort::Updated => "c.updated_at",
    };
    format!("{key} {dir}, c.id {dir}")
}

async fn query_cards(
    conn: &mut Conn,
    owner: AccountId,
    query: CardQueryRecord,
) -> ContactResult<CardQueryPage> {
    let mut args = Args::default();
    args.push(owner.to_string());
    let condition = filter_sql(&query.filter, &mut args);
    let order = sort_sql(query.sort, query.ascending);
    let sql = format!(
        "SELECT c.id FROM contact_card c WHERE c.account_id = $1 AND {condition} \
         ORDER BY {order} LIMIT {} OFFSET {}",
        query.limit.min(i64::MAX as u64),
        query.position.min(i64::MAX as u64)
    );
    let mut q = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql));
    for a in &args.0 {
        q = q.bind(a.clone());
    }
    let ids = q.fetch_all(&mut *conn).await.map_err(e)?;
    let total = if query.calculate_total {
        let sql =
            format!("SELECT COUNT(*) FROM contact_card c WHERE c.account_id = $1 AND {condition}");
        let mut q = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql));
        for a in &args.0 {
            q = q.bind(a.clone());
        }
        Some(q.fetch_one(&mut *conn).await.map_err(e)?.max(0) as u64)
    } else {
        None
    };
    Ok(CardQueryPage { ids, total })
}

async fn card_initials(
    conn: &mut Conn,
    owner: AccountId,
    books: Vec<AddressBookId>,
    sort: CardSort,
) -> ContactResult<Vec<(String, u64)>> {
    let column = match sort {
        CardSort::Given => "sort_given",
        CardSort::Surname => "sort_surname",
        CardSort::Created | CardSort::Updated => return Ok(Vec::new()),
    };
    let sql = format!(
        "SELECT l, COUNT(*) AS n FROM (SELECT left({column}, 1) COLLATE \"C\" AS l \
         FROM contact_card WHERE account_id = $1 AND address_book_id = ANY($2)) t \
         GROUP BY l ORDER BY l"
    );
    let rows: Vec<(String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(owner.to_string())
        .bind(books)
        .fetch_all(&mut *conn)
        .await
        .map_err(e)?;
    Ok(rows
        .into_iter()
        .map(|(l, n)| (l, n.max(0) as u64))
        .collect())
}

async fn put_card(
    conn: &mut Conn,
    owner: AccountId,
    card: NewCard,
    expect: Expect,
) -> ContactResult<CardPutOutcome> {
    let seq = reserve(conn, owner, 1).await?;
    book_row(conn, owner, card.book_id)
        .await?
        .ok_or(not_found("address book"))?;
    let existing = meta_by_name(conn, owner, card.book_id, &card.resource_name).await?;
    check_expect(expect, existing.as_ref())?;
    if let Some(existing) = &existing
        && existing.uid != card.uid
    {
        return Err(refused(ContactRefusal::UidChanged));
    }
    let holder: Option<(CardId, AddressBookId, String)> = sqlx::query_as(
        "SELECT id, address_book_id, resource_name FROM contact_card \
         WHERE account_id = $1 AND uid = $2",
    )
    .bind(owner.to_string())
    .bind(&card.uid)
    .fetch_optional(&mut *conn)
    .await
    .map_err(e)?;
    if let Some((id, book, resource_name)) = holder
        && existing.as_ref().map(|m| m.id) != Some(id)
    {
        return Err(refused(ContactRefusal::UidConflict {
            id,
            book,
            resource_name,
        }));
    }
    let primary = card.emails.first().cloned();
    let (id, created) = match &existing {
        None => {
            if count_cards(conn, owner, card.book_id).await? >= MAX_CARDS {
                return Err(refused(ContactRefusal::TooManyCards));
            }
            sqlx::query(
                "INSERT INTO contact_card (account_id, id, address_book_id, resource_name, uid, \
                 version, vcard, size, modseq, created_at, updated_at, kind, display_name, \
                 sort_given, sort_surname, organization, primary_email, has_photo, has_key) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $2, $9, $9, $10, $11, $12, $13, $14, \
                 $15, $16, $17)",
            )
            .bind(owner.to_string())
            .bind(seq)
            .bind(card.book_id)
            .bind(&card.resource_name)
            .bind(&card.uid)
            .bind(&card.version)
            .bind(&card.vcard)
            .bind(card.size as i64)
            .bind(card.now)
            .bind(&card.kind)
            .bind(&card.display_name)
            .bind(&card.sort_given)
            .bind(&card.sort_surname)
            .bind(&card.organization)
            .bind(&primary)
            .bind(card.has_photo)
            .bind(card.has_key)
            .execute(&mut *conn)
            .await
            .map_err(e)?;
            (seq, true)
        }
        Some(existing) => {
            sqlx::query(
                "UPDATE contact_card SET version = $3, vcard = $4, size = $5, modseq = $6, \
                 updated_at = $7, kind = $8, display_name = $9, sort_given = $10, \
                 sort_surname = $11, organization = $12, primary_email = $13, has_photo = $14, \
                 has_key = $15 WHERE account_id = $1 AND id = $2",
            )
            .bind(owner.to_string())
            .bind(existing.id)
            .bind(&card.version)
            .bind(&card.vcard)
            .bind(card.size as i64)
            .bind(seq)
            .bind(card.now)
            .bind(&card.kind)
            .bind(&card.display_name)
            .bind(&card.sort_given)
            .bind(&card.sort_surname)
            .bind(&card.organization)
            .bind(&primary)
            .bind(card.has_photo)
            .bind(card.has_key)
            .execute(&mut *conn)
            .await
            .map_err(e)?;
            release_blobs(conn, owner, &[existing.id]).await?;
            drop_index(conn, owner, &[existing.id]).await?;
            (existing.id, false)
        }
    };
    write_index(conn, owner, id, &card).await?;
    if !card.blobs.is_empty() {
        let org = org_of(conn, owner).await?;
        take_blobs(conn, owner, &org, id, &card.blobs).await?;
    }
    untombstone(conn, owner, card.book_id, &card.resource_name).await?;
    touch_book(conn, owner, card.book_id, seq).await?;
    log_change(
        conn,
        owner,
        seq,
        KIND_CONTACT_CARD,
        id,
        if created { "c" } else { "u" },
    )
    .await?;
    Ok(CardPutOutcome {
        meta: meta_by_id(conn, owner, id).await?,
        created,
    })
}

async fn delete_card(
    conn: &mut Conn,
    owner: AccountId,
    book: AddressBookId,
    name: String,
    expect: Expect,
    now: i64,
) -> ContactResult<CardMetaRecord> {
    let seq = reserve(conn, owner, 1).await?;
    let existing = meta_by_name(conn, owner, book, &name)
        .await?
        .ok_or(not_found("card"))?;
    check_expect(expect, Some(&existing))?;
    release_blobs(conn, owner, &[existing.id]).await?;
    drop_index(conn, owner, &[existing.id]).await?;
    sqlx::query("DELETE FROM contact_card WHERE account_id = $1 AND id = $2")
        .bind(owner.to_string())
        .bind(existing.id)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    tombstone(conn, owner, book, &name, seq, now).await?;
    touch_book(conn, owner, book, seq).await?;
    log_change(conn, owner, seq, KIND_CONTACT_CARD, existing.id, "d").await?;
    Ok(existing)
}

#[allow(clippy::too_many_arguments)]
async fn move_card(
    conn: &mut Conn,
    owner: AccountId,
    from: AddressBookId,
    name: String,
    to: AddressBookId,
    new_name: String,
    expect: Expect,
    now: i64,
) -> ContactResult<CardMetaRecord> {
    let seq = reserve(conn, owner, 1).await?;
    let existing = meta_by_name(conn, owner, from, &name)
        .await?
        .ok_or(not_found("card"))?;
    check_expect(expect, Some(&existing))?;
    book_row(conn, owner, to)
        .await?
        .ok_or(not_found("address book"))?;
    if meta_by_name(conn, owner, to, &new_name).await?.is_some() {
        return Err(refused(ContactRefusal::DestinationExists));
    }
    if from != to && count_cards(conn, owner, to).await? >= MAX_CARDS {
        return Err(refused(ContactRefusal::TooManyCards));
    }
    sqlx::query(
        "UPDATE contact_card SET address_book_id = $3, resource_name = $4, modseq = $5, \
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
    touch_book(conn, owner, from, seq).await?;
    touch_book(conn, owner, to, seq).await?;
    log_change(conn, owner, seq, KIND_CONTACT_CARD, existing.id, "u").await?;
    meta_by_id(conn, owner, existing.id).await
}

async fn set_me_card(conn: &mut Conn, owner: AccountId, card: Option<CardId>) -> ContactResult<()> {
    sqlx::query("SELECT id FROM account WHERE id = $1 FOR UPDATE")
        .bind(owner.to_string())
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)?
        .ok_or(not_found("account"))?;
    if let Some(card) = card {
        let found: Option<i64> =
            sqlx::query_scalar("SELECT id FROM contact_card WHERE account_id = $1 AND id = $2")
                .bind(owner.to_string())
                .bind(card)
                .fetch_optional(&mut *conn)
                .await
                .map_err(e)?;
        if found.is_none() {
            return Err(not_found("card"));
        }
    }
    sqlx::query("UPDATE contact_card SET is_me = FALSE WHERE account_id = $1 AND is_me")
        .bind(owner.to_string())
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    if let Some(card) = card {
        sqlx::query("UPDATE contact_card SET is_me = TRUE WHERE account_id = $1 AND id = $2")
            .bind(owner.to_string())
            .bind(card)
            .execute(&mut *conn)
            .await
            .map_err(e)?;
    }
    Ok(())
}

// --- recent recipients ---------------------------------------------------

fn recent_from(row: &PgRow) -> ContactResult<RecentRecord> {
    Ok(RecentRecord {
        address: row.try_get("address").map_err(e)?,
        name: row.try_get("name").map_err(e)?,
        send_count: row.try_get("send_count").map_err(e)?,
        first_sent_at: row.try_get("first_sent_at").map_err(e)?,
        last_sent_at: row.try_get("last_sent_at").map_err(e)?,
    })
}

const RECENT_COLUMNS: &str = "address, name, send_count, first_sent_at, last_sent_at";

async fn record_recipients(
    conn: &mut Conn,
    account: AccountId,
    recipients: Vec<(String, Option<String>)>,
    now: i64,
) -> ContactResult<()> {
    for (address, name) in recipients {
        let name = name.filter(|n| !n.trim().is_empty());
        sqlx::query(
            "INSERT INTO recent_recipient (account_id, address, name, send_count, \
             first_sent_at, last_sent_at) VALUES ($1, $2, $3, 1, $4, $4) \
             ON CONFLICT (account_id, address) DO UPDATE SET \
             send_count = recent_recipient.send_count + 1, last_sent_at = $4, \
             name = COALESCE(EXCLUDED.name, recent_recipient.name)",
        )
        .bind(account.to_string())
        .bind(normalize_address(&address))
        .bind(name)
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    }
    sqlx::query(
        "DELETE FROM recent_recipient WHERE account_id = $1 AND address IN ( \
         SELECT address FROM recent_recipient WHERE account_id = $1 \
         ORDER BY last_sent_at DESC, address OFFSET $2)",
    )
    .bind(account.to_string())
    .bind(MAX_RECENT)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    Ok(())
}

async fn recent_recipients(
    conn: &mut Conn,
    account: AccountId,
    prefix: String,
    limit: usize,
) -> ContactResult<Vec<RecentRecord>> {
    let prefix = prefix.to_lowercase();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {RECENT_COLUMNS} FROM recent_recipient WHERE account_id = $1 AND ($2 = '' \
         OR starts_with(address, $2) OR starts_with(lower(COALESCE(name, '')), $2) \
         OR strpos(lower(COALESCE(name, '')), ' ' || $2) > 0) \
         ORDER BY last_sent_at DESC, address LIMIT $3"
    )))
    .bind(account.to_string())
    .bind(prefix)
    .bind(limit as i64)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?
    .iter()
    .map(recent_from)
    .collect()
}

async fn recent_by_addresses(
    conn: &mut Conn,
    account: AccountId,
    addresses: Vec<String>,
) -> ContactResult<Vec<RecentRecord>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {RECENT_COLUMNS} FROM recent_recipient WHERE account_id = $1 \
         AND address = ANY($2)"
    )))
    .bind(account.to_string())
    .bind(addresses)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?
    .iter()
    .map(recent_from)
    .collect()
}

async fn forget_recent(
    conn: &mut Conn,
    account: AccountId,
    addresses: Option<Vec<String>>,
) -> ContactResult<u64> {
    let result = match addresses {
        None => {
            sqlx::query("DELETE FROM recent_recipient WHERE account_id = $1")
                .bind(account.to_string())
                .execute(&mut *conn)
                .await
        }
        Some(list) => {
            sqlx::query("DELETE FROM recent_recipient WHERE account_id = $1 AND address = ANY($2)")
                .bind(account.to_string())
                .bind(list)
                .execute(&mut *conn)
                .await
        }
    };
    Ok(result.map_err(e)?.rows_affected())
}

// --- directory -----------------------------------------------------------

const VISIBLE: &str = "NOT e.disabled AND NOT e.hidden";

fn directory_order(sort: DirectorySort) -> &'static str {
    match sort {
        DirectorySort::Given => "e.sort_given COLLATE \"C\", e.id",
        DirectorySort::Surname => "e.sort_surname COLLATE \"C\", e.id",
    }
}

async fn directory_state(conn: &mut Conn, org: OrgId) -> ContactResult<Option<(Seq, Seq)>> {
    sqlx::query_as("SELECT change_seq, tombstone_floor FROM directory WHERE org_id = $1")
        .bind(org.to_string())
        .fetch_optional(&mut *conn)
        .await
        .map_err(e)
}

async fn directory_count(conn: &mut Conn, org: OrgId) -> ContactResult<u64> {
    let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT COUNT(*) FROM directory_entry e WHERE e.org_id = $1 AND {VISIBLE}"
    )))
    .bind(org.to_string())
    .fetch_one(&mut *conn)
    .await
    .map_err(e)?;
    Ok(n.max(0) as u64)
}

async fn entries_where(
    conn: &mut Conn,
    condition: &str,
    org: Option<String>,
    text: Option<String>,
    ids: Option<Vec<i64>>,
) -> ContactResult<Vec<DirectoryEntryRecord>> {
    let sql = format!("SELECT {DIRECTORY_COLUMNS} FROM directory_entry e WHERE {condition}");
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    if let Some(org) = org {
        query = query.bind(org);
    }
    if let Some(text) = text {
        query = query.bind(text);
    }
    if let Some(ids) = ids {
        query = query.bind(ids);
    }
    query
        .fetch_all(&mut *conn)
        .await
        .map_err(e)?
        .iter()
        .map(entry_from)
        .collect()
}

async fn directory_token_search(
    conn: &mut Conn,
    org: OrgId,
    prefixes: Vec<String>,
    limit: usize,
) -> ContactResult<Vec<i64>> {
    let mut args = Args::default();
    args.push(org.to_string());
    let mut conditions = vec![VISIBLE.to_owned()];
    for p in &prefixes {
        let p = args.push(p.clone());
        conditions.push(format!(
            "e.id IN (SELECT entry_id FROM directory_token WHERE org_id = $1 \
             AND token >= {p} AND token < {p} || {MAX_CHAR})"
        ));
    }
    let sql = format!(
        "SELECT e.id FROM directory_entry e WHERE e.org_id = $1 AND {} \
         ORDER BY e.sort_given COLLATE \"C\", e.id LIMIT {}",
        conditions.join(" AND "),
        limit.min(i64::MAX as usize)
    );
    let mut q = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql));
    for a in &args.0 {
        q = q.bind(a.clone());
    }
    q.fetch_all(&mut *conn).await.map_err(e)
}

async fn directory_by_email(
    conn: &mut Conn,
    org: OrgId,
    address: String,
) -> ContactResult<Vec<i64>> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT e.id FROM directory_entry e WHERE e.org_id = $1 AND {VISIBLE} \
         AND $2 = ANY(e.emails) ORDER BY e.id"
    )))
    .bind(org.to_string())
    .bind(normalize_address(&address))
    .fetch_all(&mut *conn)
    .await
    .map_err(e)
}

async fn directory_window(
    conn: &mut Conn,
    org: OrgId,
    sort: DirectorySort,
    position: u64,
    limit: usize,
) -> ContactResult<(Vec<DirectoryEntryRecord>, u64)> {
    let order = directory_order(sort);
    let entries = entries_where(
        conn,
        &format!(
            "e.org_id = $1 AND {VISIBLE} ORDER BY {order} LIMIT {} OFFSET {}",
            limit.min(i64::MAX as usize),
            position.min(i64::MAX as u64)
        ),
        Some(org.to_string()),
        None,
        None,
    )
    .await?;
    let total = directory_count(conn, org).await?;
    Ok((entries, total))
}

async fn directory_initials(
    conn: &mut Conn,
    org: OrgId,
    sort: DirectorySort,
) -> ContactResult<Vec<(String, u64)>> {
    let column = match sort {
        DirectorySort::Given => "sort_given",
        DirectorySort::Surname => "sort_surname",
    };
    let sql = format!(
        "SELECT l, COUNT(*) AS n FROM (SELECT left(e.{column}, 1) COLLATE \"C\" AS l \
         FROM directory_entry e WHERE e.org_id = $1 AND {VISIBLE}) t GROUP BY l ORDER BY l"
    );
    let rows: Vec<(String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(org.to_string())
        .fetch_all(&mut *conn)
        .await
        .map_err(e)?;
    Ok(rows
        .into_iter()
        .map(|(l, n)| (l, n.max(0) as u64))
        .collect())
}

async fn directory_changes(
    conn: &mut Conn,
    org: OrgId,
    since: Seq,
    limit: usize,
) -> ContactResult<DirectoryChangesPage> {
    let Some((current, _)) = directory_state(conn, org).await? else {
        return Ok(DirectoryChangesPage::default());
    };
    let limit = limit.max(1);
    let rows = sqlx::query(
        "SELECT removed, id, resource_name, modseq FROM ( \
           SELECT FALSE AS removed, id, '' AS resource_name, modseq FROM directory_entry \
           WHERE org_id = $1 AND modseq > $2 AND modseq <= $3 \
           UNION ALL \
           SELECT TRUE AS removed, entry_id AS id, resource_name, modseq FROM directory_tombstone \
           WHERE org_id = $1 AND modseq > $2 AND modseq <= $3 \
         ) t ORDER BY modseq, id LIMIT $4",
    )
    .bind(org.to_string())
    .bind(since)
    .bind(current)
    .bind(limit as i64 + 1)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    let more = rows.len() > limit;
    let mut page = DirectoryChangesPage {
        token: current,
        more,
        ..DirectoryChangesPage::default()
    };
    let mut ids = Vec::new();
    for row in rows.iter().take(limit) {
        let removed: bool = row.try_get("removed").map_err(e)?;
        let modseq: Seq = row.try_get("modseq").map_err(e)?;
        if more {
            page.token = modseq;
        }
        if removed {
            page.removed.push(row.try_get("resource_name").map_err(e)?);
        } else {
            ids.push(row.try_get::<i64, _>("id").map_err(e)?);
        }
    }
    if !ids.is_empty() {
        let mut entries = entries_where(
            conn,
            "e.org_id = $1 AND e.id = ANY($2)",
            Some(org.to_string()),
            None,
            Some(ids),
        )
        .await?;
        entries.sort_by_key(|e| (e.modseq, e.id));
        for entry in entries {
            if entry.visible() {
                page.changed.push(entry);
            } else {
                page.removed.push(entry.resource_name());
            }
        }
    }
    Ok(page)
}

async fn index_directory_entries(
    conn: &mut Conn,
    mut updates: Vec<DirectoryIndexUpdate>,
) -> ContactResult<u64> {
    updates.sort_by_key(|u| (u.org_id.to_string(), u.id));
    let mut written = 0;
    for update in updates {
        let org = update.org_id.to_string();
        let changed = sqlx::query(
            "UPDATE directory_entry SET sort_given = $4, sort_surname = $5, indexed = TRUE \
             WHERE org_id = $1 AND id = $2 AND modseq = $3",
        )
        .bind(&org)
        .bind(update.id)
        .bind(update.modseq)
        .bind(&update.sort_given)
        .bind(&update.sort_surname)
        .execute(&mut *conn)
        .await
        .map_err(e)?
        .rows_affected();
        if changed == 0 {
            continue;
        }
        sqlx::query("DELETE FROM directory_token WHERE org_id = $1 AND entry_id = $2")
            .bind(&org)
            .bind(update.id)
            .execute(&mut *conn)
            .await
            .map_err(e)?;
        sqlx::query(
            "INSERT INTO directory_token (org_id, token, entry_id) \
             SELECT $1, t, $2 FROM UNNEST($3::text[]) AS t ON CONFLICT DO NOTHING",
        )
        .bind(&org)
        .bind(update.id)
        .bind(&update.tokens)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
        written += 1;
    }
    Ok(written)
}

async fn directory_keys(
    conn: &mut Conn,
    org: OrgId,
    entry: i64,
) -> ContactResult<Vec<DirectoryKeyRecord>> {
    let rows: Vec<(i64, String, Vec<u8>, i64)> = sqlx::query_as(
        "SELECT n, media_type, data, created_at FROM directory_key \
         WHERE org_id = $1 AND entry_id = $2 ORDER BY n",
    )
    .bind(org.to_string())
    .bind(entry)
    .fetch_all(&mut *conn)
    .await
    .map_err(e)?;
    Ok(rows
        .into_iter()
        .map(|(n, media_type, data, created_at)| DirectoryKeyRecord {
            n,
            media_type,
            data,
            created_at,
        })
        .collect())
}

async fn set_directory_keys(
    conn: &mut Conn,
    account: AccountId,
    keys: Vec<(String, Vec<u8>)>,
    now: i64,
) -> ContactResult<()> {
    if keys.len() > MAX_DIRECTORY_KEYS {
        return Err(refused(ContactRefusal::TooManyKeys));
    }
    if keys.iter().any(|(_, d)| d.len() > MAX_DIRECTORY_KEY_SIZE) {
        return Err(refused(ContactRefusal::KeyTooLarge));
    }
    let (org, id): (String, i64) =
        sqlx::query_as("SELECT org_id, id FROM directory_entry WHERE account_id = $1")
            .bind(account.to_string())
            .fetch_optional(&mut *conn)
            .await
            .map_err(e)?
            .ok_or(not_found("directory entry"))?;
    let seq = bump_directory(conn, &org).await?;
    sqlx::query("DELETE FROM directory_key WHERE org_id = $1 AND entry_id = $2")
        .bind(&org)
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    for (n, (media_type, data)) in keys.into_iter().enumerate() {
        sqlx::query(
            "INSERT INTO directory_key (org_id, entry_id, n, media_type, data, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&org)
        .bind(id)
        .bind(n as i64)
        .bind(media_type)
        .bind(data)
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(e)?;
    }
    sqlx::query(
        "UPDATE directory_entry SET modseq = $3, updated_at = $4 WHERE org_id = $1 AND id = $2",
    )
    .bind(&org)
    .bind(id)
    .bind(seq)
    .bind(now)
    .execute(&mut *conn)
    .await
    .map_err(e)?;
    Ok(())
}

async fn purge_contacts(conn: &mut Conn, before: i64, recent_before: i64) -> ContactResult<u64> {
    let books: Option<i64> = sqlx::query_scalar(
        "WITH gone AS ( \
           DELETE FROM contact_tombstone WHERE deleted_at < $1 \
           RETURNING account_id, address_book_id, modseq), \
         top AS ( \
           SELECT account_id, address_book_id, MAX(modseq) AS m, COUNT(*) AS n FROM gone \
           GROUP BY account_id, address_book_id), \
         raised AS ( \
           UPDATE address_book b SET tombstone_floor = GREATEST(b.tombstone_floor, top.m) \
           FROM top WHERE b.account_id = top.account_id AND b.id = top.address_book_id \
           RETURNING b.id) \
         SELECT CAST(COALESCE(SUM(n), 0) AS BIGINT) FROM top",
    )
    .bind(before)
    .fetch_one(&mut *conn)
    .await
    .map_err(e)?;
    let directory: Option<i64> = sqlx::query_scalar(
        "WITH gone AS ( \
           DELETE FROM directory_tombstone WHERE deleted_at < $1 RETURNING org_id, modseq), \
         top AS (SELECT org_id, MAX(modseq) AS m, COUNT(*) AS n FROM gone GROUP BY org_id), \
         raised AS ( \
           UPDATE directory d SET tombstone_floor = GREATEST(d.tombstone_floor, top.m) \
           FROM top WHERE d.org_id = top.org_id RETURNING d.org_id) \
         SELECT CAST(COALESCE(SUM(n), 0) AS BIGINT) FROM top",
    )
    .bind(before)
    .fetch_one(&mut *conn)
    .await
    .map_err(e)?;
    let recent = sqlx::query("DELETE FROM recent_recipient WHERE last_sent_at < $1")
        .bind(recent_before)
        .execute(&mut *conn)
        .await
        .map_err(e)?
        .rows_affected();
    Ok(books.unwrap_or(0) as u64 + directory.unwrap_or(0) as u64 + recent)
}

#[async_trait]
impl ContactStore for PostgresStore {
    async fn contact_account(&self, id: AccountId) -> ContactResult<Option<ContactAccount>> {
        rd!(self, |c| contact_account(c, id))
    }

    async fn contact_account_by_address(
        &self,
        address: &str,
    ) -> ContactResult<Option<ContactAccount>> {
        let address = address.to_owned();
        rd!(self, |c| contact_account_by_address(c, address))
    }

    async fn contact_account_addresses(&self, id: AccountId) -> ContactResult<Vec<String>> {
        rd!(self, |c| account_addresses(c, id))
    }

    async fn org_name(&self, org: OrgId) -> ContactResult<Option<String>> {
        rd!(self, |c| org_name(c, org))
    }

    async fn contact_states(&self, account: AccountId) -> ContactResult<ContactStates> {
        rd!(self, |c| contact_states(c, account))
    }

    async fn books(&self, owner: AccountId) -> ContactResult<Vec<AddressBookRecord>> {
        rd!(self, |c| books(c, owner))
    }

    async fn book(
        &self,
        owner: AccountId,
        id: AddressBookId,
    ) -> ContactResult<Option<AddressBookRecord>> {
        rd!(self, |c| book_row(c, owner, id))
    }

    async fn book_by_slug(
        &self,
        owner: AccountId,
        slug: &str,
    ) -> ContactResult<Option<AddressBookRecord>> {
        let slug = slug.to_owned();
        rd!(self, |c| book_by_slug(c, owner, slug))
    }

    async fn create_book(
        &self,
        owner: AccountId,
        new: NewAddressBook,
    ) -> ContactResult<AddressBookRecord> {
        tx!(self, |c| create_book(c, owner, new))
    }

    async fn update_book(
        &self,
        owner: AccountId,
        id: AddressBookId,
        change: AddressBookUpdate,
    ) -> ContactResult<AddressBookRecord> {
        tx!(self, |c| update_book(c, owner, id, change))
    }

    async fn destroy_book(
        &self,
        owner: AccountId,
        id: AddressBookId,
        remove_cards: bool,
    ) -> ContactResult<()> {
        tx!(self, |c| destroy_book(c, owner, id, remove_cards))
    }

    async fn set_default_book(&self, owner: AccountId, id: AddressBookId) -> ContactResult<()> {
        tx!(self, |c| set_default_book(c, owner, id))
    }

    async fn book_shares_by_owner(&self, owner: AccountId) -> ContactResult<Vec<BookShareRecord>> {
        rd!(self, |c| shares_by_owner(c, owner))
    }

    async fn books_shared_with(&self, grantee: AccountId) -> ContactResult<Vec<SharedBook>> {
        rd!(self, |c| shared_with(c, grantee))
    }

    async fn share_book(
        &self,
        owner: AccountId,
        book: AddressBookId,
        grantee: AccountId,
        access: &str,
        now: i64,
    ) -> ContactResult<()> {
        let access = access.to_owned();
        tx!(self, |c| share_book(c, owner, book, grantee, access, now))
    }

    async fn unshare_book(
        &self,
        owner: AccountId,
        book: AddressBookId,
        grantee: AccountId,
    ) -> ContactResult<bool> {
        tx!(self, |c| unshare_book(c, owner, book, grantee))
    }

    async fn update_book_share_view(
        &self,
        owner: AccountId,
        book: AddressBookId,
        grantee: AccountId,
        change: BookShareViewUpdate,
    ) -> ContactResult<()> {
        tx!(self, |c| update_share_view(c, owner, book, grantee, change))
    }

    async fn cards(
        &self,
        owner: AccountId,
        book: AddressBookId,
    ) -> ContactResult<Vec<CardMetaRecord>> {
        rd!(self, |c| cards(c, owner, book))
    }

    async fn card(&self, owner: AccountId, id: CardId) -> ContactResult<Option<CardRecord>> {
        let mut found = rd!(self, |c| records_where(c, owner, "c.id = $2", |q| q
            .bind(id)))?;
        Ok(found.pop())
    }

    async fn cards_by_ids(
        &self,
        owner: AccountId,
        ids: &[CardId],
    ) -> ContactResult<Vec<CardRecord>> {
        let ids = ids.to_vec();
        rd!(self, |c| records_where(c, owner, "c.id = ANY($2)", |q| q
            .bind(ids)))
    }

    async fn card_by_name(
        &self,
        owner: AccountId,
        book: AddressBookId,
        resource_name: &str,
    ) -> ContactResult<Option<CardRecord>> {
        let name = resource_name.to_owned();
        let mut found = rd!(self, |c| records_where(
            c,
            owner,
            "c.address_book_id = $2 AND c.resource_name = $3",
            |q| q.bind(book).bind(name)
        ))?;
        Ok(found.pop())
    }

    async fn cards_by_names(
        &self,
        owner: AccountId,
        book: AddressBookId,
        names: &[String],
    ) -> ContactResult<Vec<CardRecord>> {
        let names = names.to_vec();
        rd!(self, |c| records_where(
            c,
            owner,
            "c.address_book_id = $2 AND c.resource_name = ANY($3)",
            |q| q.bind(book).bind(names)
        ))
    }

    async fn cards_by_uids(
        &self,
        owner: AccountId,
        uids: &[String],
    ) -> ContactResult<Vec<CardMetaRecord>> {
        let sql = format!(
            "SELECT {META_COLUMNS} FROM contact_card c WHERE c.account_id = $1 \
             AND c.uid = ANY($2)"
        );
        let uids = uids.to_vec();
        rd!(self, |c| metas_where(c, sql, owner, uids, None))
    }

    async fn card_emails(
        &self,
        owner: AccountId,
        ids: &[CardId],
    ) -> ContactResult<Vec<(CardId, String)>> {
        let ids = ids.to_vec();
        rd!(self, |c| card_emails(c, owner, ids))
    }

    async fn cards_with_email(
        &self,
        owner: AccountId,
        books: &[AddressBookId],
        address: &str,
    ) -> ContactResult<Vec<CardMetaRecord>> {
        let sql = format!(
            "SELECT {META_COLUMNS} FROM contact_card c WHERE c.account_id = $1 \
             AND c.id IN (SELECT card_id FROM contact_email WHERE account_id = $1 \
             AND address = ANY($2)) AND c.address_book_id = ANY($3) ORDER BY c.id"
        );
        let list = vec![normalize_address(address)];
        let books = books.to_vec();
        rd!(self, |c| metas_where(c, sql, owner, list, Some(books)))
    }

    async fn card_changes(
        &self,
        owner: AccountId,
        book: AddressBookId,
        since: Seq,
        limit: usize,
    ) -> ContactResult<CardChangesPage> {
        rd!(self, |c| card_changes(c, owner, book, since, limit))
    }

    async fn query_cards(
        &self,
        owner: AccountId,
        query: &CardQueryRecord,
    ) -> ContactResult<CardQueryPage> {
        let query = query.clone();
        rd!(self, |c| query_cards(c, owner, query))
    }

    async fn card_initials(
        &self,
        owner: AccountId,
        books: &[AddressBookId],
        sort: CardSort,
    ) -> ContactResult<Vec<(String, u64)>> {
        let books = books.to_vec();
        rd!(self, |c| card_initials(c, owner, books, sort))
    }

    async fn put_card(
        &self,
        owner: AccountId,
        card: NewCard,
        expect: Expect,
    ) -> ContactResult<CardPutOutcome> {
        tx!(self, |c| put_card(c, owner, card, expect))
    }

    async fn delete_card(
        &self,
        owner: AccountId,
        book: AddressBookId,
        resource_name: &str,
        expect: Expect,
        now: i64,
    ) -> ContactResult<CardMetaRecord> {
        let name = resource_name.to_owned();
        tx!(self, |c| delete_card(c, owner, book, name, expect, now))
    }

    async fn move_card(
        &self,
        owner: AccountId,
        from: AddressBookId,
        resource_name: &str,
        to: AddressBookId,
        new_name: &str,
        expect: Expect,
        now: i64,
    ) -> ContactResult<CardMetaRecord> {
        let name = resource_name.to_owned();
        let new_name = new_name.to_owned();
        tx!(self, |c| move_card(
            c, owner, from, name, to, new_name, expect, now
        ))
    }

    async fn set_me_card(&self, owner: AccountId, card: Option<CardId>) -> ContactResult<()> {
        tx!(self, |c| set_me_card(c, owner, card))
    }

    async fn me_card(&self, owner: AccountId) -> ContactResult<Option<CardMetaRecord>> {
        let sql = format!(
            "SELECT {META_COLUMNS} FROM contact_card c WHERE c.account_id = $1 AND c.is_me \
             AND cardinality($2::text[]) = 0"
        );
        let mut found = rd!(self, |c| metas_where(c, sql, owner, Vec::new(), None))?;
        Ok(found.pop())
    }

    async fn record_recipients(
        &self,
        account: AccountId,
        recipients: &[(String, Option<String>)],
        now: i64,
    ) -> ContactResult<()> {
        let recipients = recipients.to_vec();
        tx!(self, |c| record_recipients(c, account, recipients, now))
    }

    async fn recent_recipients(
        &self,
        account: AccountId,
        prefix: &str,
        limit: usize,
    ) -> ContactResult<Vec<RecentRecord>> {
        let prefix = prefix.to_owned();
        rd!(self, |c| recent_recipients(c, account, prefix, limit))
    }

    async fn recent_by_addresses(
        &self,
        account: AccountId,
        addresses: &[String],
    ) -> ContactResult<Vec<RecentRecord>> {
        let addresses = addresses.iter().map(|a| normalize_address(a)).collect();
        rd!(self, |c| recent_by_addresses(c, account, addresses))
    }

    async fn forget_recent(
        &self,
        account: AccountId,
        addresses: Option<&[String]>,
    ) -> ContactResult<u64> {
        let addresses = addresses.map(|list| list.iter().map(|a| normalize_address(a)).collect());
        tx!(self, |c| forget_recent(c, account, addresses))
    }

    async fn directory_state(&self, org: OrgId) -> ContactResult<Option<(Seq, Seq)>> {
        rd!(self, |c| directory_state(c, org))
    }

    async fn directory_count(&self, org: OrgId) -> ContactResult<u64> {
        rd!(self, |c| directory_count(c, org))
    }

    async fn directory_entries(
        &self,
        org: OrgId,
        ids: &[i64],
    ) -> ContactResult<Vec<DirectoryEntryRecord>> {
        let ids = ids.to_vec();
        rd!(self, |c| entries_where(
            c,
            "e.org_id = $1 AND e.id = ANY($2)",
            Some(org.to_string()),
            None,
            Some(ids)
        ))
    }

    async fn directory_entry_by_uid(
        &self,
        org: OrgId,
        uid: &str,
    ) -> ContactResult<Option<DirectoryEntryRecord>> {
        let uid = uid.to_owned();
        let mut found = rd!(self, |c| entries_where(
            c,
            "e.org_id = $1 AND e.uid = $2",
            Some(org.to_string()),
            Some(uid),
            None
        ))?;
        Ok(found.pop())
    }

    async fn directory_entry_by_account(
        &self,
        account: AccountId,
    ) -> ContactResult<Option<DirectoryEntryRecord>> {
        let mut found = rd!(self, |c| entries_where(
            c,
            "e.account_id = $1",
            Some(account.to_string()),
            None,
            None
        ))?;
        Ok(found.pop())
    }

    async fn directory_token_search(
        &self,
        org: OrgId,
        prefixes: &[String],
        limit: usize,
    ) -> ContactResult<Vec<i64>> {
        let prefixes = prefixes.to_vec();
        rd!(self, |c| directory_token_search(c, org, prefixes, limit))
    }

    async fn directory_by_email(&self, org: OrgId, address: &str) -> ContactResult<Vec<i64>> {
        let address = address.to_owned();
        rd!(self, |c| directory_by_email(c, org, address))
    }

    async fn directory_window(
        &self,
        org: OrgId,
        sort: DirectorySort,
        position: u64,
        limit: usize,
    ) -> ContactResult<(Vec<DirectoryEntryRecord>, u64)> {
        rd!(self, |c| directory_window(c, org, sort, position, limit))
    }

    async fn directory_initials(
        &self,
        org: OrgId,
        sort: DirectorySort,
    ) -> ContactResult<Vec<(String, u64)>> {
        rd!(self, |c| directory_initials(c, org, sort))
    }

    async fn directory_changes(
        &self,
        org: OrgId,
        since: Seq,
        limit: usize,
    ) -> ContactResult<DirectoryChangesPage> {
        rd!(self, |c| directory_changes(c, org, since, limit))
    }

    async fn unindexed_directory_entries(
        &self,
        limit: usize,
    ) -> ContactResult<Vec<DirectoryEntryRecord>> {
        rd!(self, |c| entries_where(
            c,
            &format!(
                "NOT e.indexed ORDER BY e.org_id, e.id LIMIT {}",
                limit.min(i64::MAX as usize)
            ),
            None,
            None,
            None
        ))
    }

    async fn index_directory_entries(
        &self,
        updates: Vec<DirectoryIndexUpdate>,
    ) -> ContactResult<u64> {
        tx!(self, |c| index_directory_entries(c, updates))
    }

    async fn directory_keys(
        &self,
        org: OrgId,
        entry: i64,
    ) -> ContactResult<Vec<DirectoryKeyRecord>> {
        rd!(self, |c| directory_keys(c, org, entry))
    }

    async fn set_directory_keys(
        &self,
        account: AccountId,
        keys: Vec<(String, Vec<u8>)>,
        now: i64,
    ) -> ContactResult<()> {
        tx!(self, |c| set_directory_keys(c, account, keys, now))
    }

    async fn purge_contacts(&self, before: i64, recent_before: i64) -> ContactResult<u64> {
        tx!(self, |c| purge_contacts(c, before, recent_before))
    }
}

#[cfg(test)]
#[path = "contacts_tests.rs"]
mod tests;
