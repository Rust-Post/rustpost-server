//! The SQL behind [`rp_store::NoteStore`] (docs/virtual-folders.md). The
//! rules it keeps are listed in `rp_store::note`; each write is one
//! transaction that takes the account's lock first and only then a grant's
//! row, the order every other path that holds both uses.

use crate::blob_changes::BlobChanges;
use crate::ops::{self, Subscriptions, mailbox_from};
use crate::{PostgresStore, map_err};
use async_trait::async_trait;
use rp_core::{AccountId, EmailId};
use rp_store::note::{
    GrantRemoved, NOTES_ROLE, NewNote, NoteClient, NoteQuery, NoteRecord, NoteStore, NoteWritten,
    note_keyword,
};
use rp_store::{EmailChange, KeywordSet, Mailbox, NewEmail, NewMailbox, Result, StoreError};
use sqlx::Row;

type Conn = sqlx::PgConnection;

const NOTE_COLUMNS: &str = "n.email_id, n.kind, n.client_id, n.client_name, n.grant_id, \
     n.note_key, n.created_at, \
     ARRAY(SELECT u.x FROM unnest(n.about) WITH ORDINALITY AS u(x, i) \
           WHERE EXISTS (SELECT 1 FROM email e WHERE e.account_id = n.account_id AND e.id = u.x) \
           ORDER BY u.i) AS about, \
     ARRAY(SELECT u.x FROM unnest(n.sources) WITH ORDINALITY AS u(x, i) \
           WHERE EXISTS (SELECT 1 FROM email e WHERE e.account_id = n.account_id AND e.id = u.x) \
           ORDER BY u.i) AS sources";

/// Whether note `n` is in the notes folder.
const IN_FOLDER: &str = "EXISTS (SELECT 1 FROM mailbox_message m JOIN mailbox b \
     ON b.account_id = m.account_id AND b.id = m.mailbox_id \
     WHERE m.account_id = n.account_id AND m.email_id = n.email_id AND b.role = 'notes')";

/// Whether note `n`'s only mailbox is the notes folder (rules 4 and 6).
const ONLY_IN_FOLDER: &str = "(SELECT array_agg(m.mailbox_id) FROM mailbox_message m \
       WHERE m.account_id = n.account_id AND m.email_id = n.email_id) \
     = ARRAY(SELECT b.id FROM mailbox b WHERE b.account_id = n.account_id AND b.role = 'notes')";

fn note_from(row: &sqlx::postgres::PgRow) -> Result<NoteRecord> {
    Ok(NoteRecord {
        email_id: row.try_get("email_id").map_err(map_err)?,
        kind: row.try_get("kind").map_err(map_err)?,
        client_id: row.try_get("client_id").map_err(map_err)?,
        client_name: row.try_get("client_name").map_err(map_err)?,
        grant_id: row.try_get("grant_id").map_err(map_err)?,
        key: row.try_get("note_key").map_err(map_err)?,
        about: row.try_get("about").map_err(map_err)?,
        sources: row.try_get("sources").map_err(map_err)?,
        created_at: row.try_get("created_at").map_err(map_err)?,
        in_folder: row.try_get("in_folder").map_err(map_err)?,
    })
}

async fn notes_folder(conn: &mut Conn, account: AccountId) -> Result<Option<Mailbox>> {
    sqlx::query(
        "SELECT id, parent_id, name, role, uidvalidity, uid_next, highest_modseq, \
         total, unseen, subscribed FROM mailbox WHERE account_id = $1 AND role = $2",
    )
    .bind(account.to_string())
    .bind(NOTES_ROLE)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?
    .map(|row| mailbox_from(&row))
    .transpose()
}

/// The notes folder, made at the first free name if there is none. The
/// caller holds the account's lock.
async fn folder_or_make(conn: &mut Conn, account: AccountId, base: &str) -> Result<Mailbox> {
    if let Some(folder) = notes_folder(conn, account).await? {
        return Ok(folder);
    }
    // Ends: an account has only so many folders.
    let mut n = 1u32;
    let name = loop {
        let name = match n {
            1 => base.to_owned(),
            n => format!("{base} {n}"),
        };
        if ops::mailbox_by_name(conn, account, &name).await?.is_none() {
            break name;
        }
        n += 1;
    };
    let new = NewMailbox {
        parent_id: None,
        name,
        subscribed: true,
    };
    ops::insert_mailbox_with_role(conn, account, new, Subscriptions::ByName, Some(NOTES_ROLE)).await
}

async fn unknown_emails(
    conn: &mut Conn,
    account: AccountId,
    ids: Vec<EmailId>,
) -> Result<Vec<EmailId>> {
    if ids.is_empty() {
        return Ok(ids);
    }
    let known: Vec<i64> =
        sqlx::query_scalar("SELECT id FROM email WHERE account_id = $1 AND id = ANY($2)")
            .bind(account.to_string())
            .bind(&ids)
            .fetch_all(&mut *conn)
            .await
            .map_err(map_err)?;
    Ok(ids.into_iter().filter(|id| !known.contains(id)).collect())
}

pub(crate) async fn write_note(conn: &mut Conn, note: NewNote) -> Result<NoteWritten> {
    let account = note.account_id;
    let keyword = note_keyword(&note.kind).ok_or(StoreError::Backend(format!(
        "unknown note kind {:?}",
        note.kind
    )))?;
    ops::lock_account(conn, account).await?;
    // Rule 5. Shared, after the account: a deletion of the grant under way
    // makes this wait and then find nothing; one that comes later finds
    // this note, and removes it if it removes notes (it takes the account
    // first, so it waits for this transaction).
    let live: Option<i64> = sqlx::query_scalar(
        "SELECT 1::BIGINT FROM oauth_grant WHERE id = $1 AND account_id = $2 FOR KEY SHARE",
    )
    .bind(&note.grant_id)
    .bind(account.to_string())
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    if live.is_none() {
        return Ok(NoteWritten::GrantGone);
    }

    let mut linked: Vec<EmailId> = note.about.iter().chain(&note.sources).copied().collect();
    linked.sort_unstable();
    linked.dedup();
    let unknown = unknown_emails(conn, account, linked).await?;
    if !unknown.is_empty() {
        return Ok(NoteWritten::UnknownEmails(unknown));
    }

    let folder = folder_or_make(conn, account, &note.folder_name).await?;

    // Rule 4. The note that goes and the one that comes change blob rows.
    let mut blobs = BlobChanges::default();
    let mut replaced = None;
    if let Some(key) = &note.key {
        // Fixed fragments only.
        let holder = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT n.email_id, {ONLY_IN_FOLDER} AS only_in_folder FROM note n \
             WHERE n.account_id = $1 AND n.client_id = $2 AND n.note_key = $3"
        )))
        .bind(account.to_string())
        .bind(&note.client_id)
        .bind(key)
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?;
        if let Some(holder) = holder {
            let old: EmailId = holder.try_get("email_id").map_err(map_err)?;
            let only: Option<bool> = holder.try_get("only_in_folder").map_err(map_err)?;
            if only == Some(true) {
                ops::destroy_emails_with(conn, account, vec![old], &mut blobs).await?;
                replaced = Some(old);
            } else {
                sqlx::query(
                    "UPDATE note SET note_key = NULL WHERE account_id = $1 AND email_id = $2",
                )
                .bind(account.to_string())
                .bind(old)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
            }
        }
    }

    let email = NewEmail {
        org_id: note.org_id,
        account_id: account,
        mailbox_id: folder.id,
        extra_mailboxes: Vec::new(),
        keywords: KeywordSet {
            sys_flags: 0,
            keywords: vec![keyword.to_owned()],
        },
        blob_hash: note.blob_hash,
        size: note.size,
        internal_date: note.internal_date,
        sys_flags: 0,
        meta: note.meta,
        imip: false,
        crypto_inbox: false,
        autocrypt_from: None,
        // After the note it replaces is gone (docs/quota.md 3).
        quota: rp_store::QuotaCheck::Enforce,
    };
    let delivered = ops::deliver_to(conn, email, true, &mut blobs).await?;
    sqlx::query(
        "INSERT INTO note (account_id, email_id, kind, client_id, client_name, grant_id, \
         note_key, about, sources, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(account.to_string())
    .bind(delivered.email_id)
    .bind(&note.kind)
    .bind(&note.client_id)
    .bind(&note.client_name)
    .bind(&note.grant_id)
    .bind(&note.key)
    .bind(&note.about)
    .bind(&note.sources)
    .bind(note.created_at)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    blobs.apply(conn, ops::now()).await?;
    Ok(NoteWritten::Written {
        email_id: delivered.email_id,
        mailbox_id: folder.id,
        replaced,
    })
}

/// The filter of [`list_notes`], over `n`; binds `$1` to `$6`.
const NOTE_FILTER: &str = "n.account_id = $1 \
     AND ($2::BIGINT[] IS NULL OR n.email_id = ANY($2)) \
     AND ($3::TEXT IS NULL OR n.client_id = $3) \
     AND ($4::TEXT IS NULL OR n.kind = $4) \
     AND ($5::BIGINT IS NULL OR n.about @> ARRAY[$5::BIGINT])";

pub(crate) async fn list_notes(
    conn: &mut Conn,
    account: AccountId,
    query: NoteQuery,
) -> Result<(Vec<NoteRecord>, u64)> {
    let where_clause = format!("{NOTE_FILTER} AND ($6::BOOLEAN IS NULL OR {IN_FOLDER} = $6)");
    let bind = |sql: String| {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(account.to_string())
            .bind(query.ids.clone())
            .bind(query.client_id.clone())
            .bind(query.kind.clone())
            .bind(query.about)
            .bind(query.in_folder)
    };
    // Fixed fragments only.
    let total: i64 = bind(format!(
        "SELECT COUNT(*) AS total FROM note n WHERE {where_clause}"
    ))
    .fetch_one(&mut *conn)
    .await
    .map_err(map_err)?
    .try_get("total")
    .map_err(map_err)?;
    let rows = bind(format!(
        "SELECT {NOTE_COLUMNS}, {IN_FOLDER} AS in_folder FROM note n WHERE {where_clause} \
         ORDER BY n.created_at DESC, n.email_id DESC OFFSET $7 LIMIT $8"
    ))
    .bind(i64::try_from(query.position).unwrap_or(i64::MAX))
    .bind(
        query
            .limit
            .map(|limit| i64::try_from(limit).unwrap_or(i64::MAX)),
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(map_err)?;
    let notes = rows.iter().map(note_from).collect::<Result<_>>()?;
    Ok((notes, total as u64))
}

pub(crate) async fn note_authors(conn: &mut Conn, account: AccountId) -> Result<Vec<NoteClient>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT n.client_id, COUNT(*) AS notes, \
           (array_agg(n.client_name ORDER BY n.created_at DESC, n.email_id DESC))[1] AS name \
         FROM note n WHERE n.account_id = $1 AND {IN_FOLDER} \
         GROUP BY n.client_id ORDER BY n.client_id"
    )))
    .bind(account.to_string())
    .fetch_all(&mut *conn)
    .await
    .map_err(map_err)?;
    rows.iter()
        .map(|row| {
            Ok(NoteClient {
                client_id: row.try_get("client_id").map_err(map_err)?,
                client_name: row.try_get("name").map_err(map_err)?,
                notes: row.try_get::<i64, _>("notes").map_err(map_err)? as u64,
            })
        })
        .collect()
}

/// Takes `client`'s notes out of the notes folder (rule 6). The caller
/// holds the account's lock.
async fn take_out_notes(conn: &mut Conn, account: AccountId, client: &str) -> Result<Vec<EmailId>> {
    let Some(folder) = notes_folder(conn, account).await? else {
        return Ok(Vec::new());
    };
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT n.email_id, {ONLY_IN_FOLDER} AS only_in_folder FROM note n \
         WHERE n.account_id = $1 AND n.client_id = $2 AND {IN_FOLDER} ORDER BY n.email_id"
    )))
    .bind(account.to_string())
    .bind(client)
    .fetch_all(&mut *conn)
    .await
    .map_err(map_err)?;
    let mut only = Vec::new();
    let mut filed = Vec::new();
    for row in rows {
        let id: EmailId = row.try_get("email_id").map_err(map_err)?;
        match row
            .try_get::<Option<bool>, _>("only_in_folder")
            .map_err(map_err)?
        {
            Some(true) => only.push(id),
            _ => filed.push(id),
        }
    }
    let mut blobs = BlobChanges::default();
    let mut taken = ops::destroy_emails_with(conn, account, only, &mut blobs).await?;
    for id in filed {
        let change = EmailChange {
            remove_mailboxes: vec![folder.id],
            ..EmailChange::default()
        };
        ops::update_email(conn, account, id, change).await?;
        taken.push(id);
    }
    blobs.apply(conn, ops::now()).await?;
    taken.sort_unstable();
    Ok(taken)
}

pub(crate) async fn delete_grant_with_notes(
    conn: &mut Conn,
    account: AccountId,
    grant: &str,
    client: &str,
) -> Result<GrantRemoved> {
    // The account first, as `write_note` takes it: a note being written
    // under this grant is either committed before, and taken out below, or
    // finds the grant gone (rule 5). The other order deadlocks with it.
    ops::lock_account(conn, account).await?;
    let grant = crate::oauth::delete_grant(conn, grant, Some(account)).await?;
    // Also when the grant was gone: the user asked for an app without its
    // notes, whoever ended the grant.
    let notes = take_out_notes(conn, account, client).await?;
    Ok(GrantRemoved { grant, notes })
}

pub(crate) async fn remove_client_notes(
    conn: &mut Conn,
    account: AccountId,
    client: &str,
) -> Result<Vec<EmailId>> {
    // Before the notes are read: one the user files elsewhere meanwhile
    // must not be taken for one only in the folder, and destroyed.
    ops::lock_account(conn, account).await?;
    take_out_notes(conn, account, client).await
}

#[async_trait]
impl NoteStore for PostgresStore {
    async fn write_note(&self, note: NewNote) -> Result<NoteWritten> {
        write!(self, |c| write_note(c, note))
    }

    async fn unknown_emails(&self, account: AccountId, ids: Vec<EmailId>) -> Result<Vec<EmailId>> {
        read!(self, |c| unknown_emails(c, account, ids))
    }

    async fn list_notes(
        &self,
        account: AccountId,
        query: NoteQuery,
    ) -> Result<(Vec<NoteRecord>, u64)> {
        // The count and the page from one snapshot: with a note written in
        // between, a caller would stop before the last one.
        let mut tx = self.pool.begin().await.map_err(map_err)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(map_err)?;
        let listed = list_notes(&mut tx, account, query).await?;
        tx.commit().await.map_err(map_err)?;
        Ok(listed)
    }

    async fn notes_folder(&self, account: AccountId) -> Result<Option<Mailbox>> {
        read!(self, |c| notes_folder(c, account))
    }

    async fn note_authors(&self, account: AccountId) -> Result<Vec<NoteClient>> {
        read!(self, |c| note_authors(c, account))
    }

    async fn delete_grant_with_notes(
        &self,
        account: AccountId,
        grant: &str,
        client: &str,
    ) -> Result<GrantRemoved> {
        let client = client.to_owned();
        write!(self, |c| delete_grant_with_notes(
            c, account, grant, &client
        ))
    }

    async fn remove_client_notes(&self, account: AccountId, client: &str) -> Result<Vec<EmailId>> {
        let client = client.to_owned();
        write!(self, |c| remove_client_notes(c, account, &client))
    }
}
