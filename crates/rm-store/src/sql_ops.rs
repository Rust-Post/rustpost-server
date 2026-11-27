/// Generates a module of SQL operations for one sqlx backend.
///
/// Every statement here is valid on both SQLite and PostgreSQL, and `$N`
/// placeholders bind by number on both.
///
/// Change tracking rule: a transaction first reserves a range from
/// `account.change_seq`. That UPDATE takes the account row lock, so commit
/// order equals sequence order and a reader can never miss an earlier
/// transaction that commits late, which a global sequence cannot guarantee.
#[macro_export]
macro_rules! define_sql_ops {
    ($conn:ty, $row:ty) => {
        pub(crate) mod ops {
            use super::map_err;
            use rm_core::{
                AccountId, BlobHash, EmailId, MailboxId, OrgId, Seq, Uid, flags, normalize_address,
            };
            use rm_store::{
                Account, Change, Delivered, FlagChange, FlagOp, Mailbox, MessageRow, NewEmail,
                Result, StoreError,
            };
            use sqlx::Row;

            type Conn = $conn;

            const DEFAULT_MAILBOXES: [(&str, Option<&str>); 6] = [
                ("INBOX", Some("inbox")),
                ("Archive", Some("archive")),
                ("Drafts", Some("drafts")),
                ("Junk", Some("junk")),
                ("Sent", Some("sent")),
                ("Trash", Some("trash")),
            ];

            fn id_err(_: uuid::Error) -> StoreError {
                StoreError::Backend("malformed id in database".into())
            }

            fn now() -> i64 {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0)
            }

            /// Reserves `n` sequence numbers and returns the first.
            async fn reserve(conn: &mut Conn, account: AccountId, n: i64) -> Result<Seq> {
                let last: i64 = sqlx::query_scalar(
                    "UPDATE account SET change_seq = change_seq + $1 WHERE id = $2 \
                     RETURNING change_seq",
                )
                .bind(n)
                .bind(account.to_string())
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?
                .ok_or(StoreError::NotFound("account"))?;
                Ok(last - n + 1)
            }

            async fn log_change(
                conn: &mut Conn,
                account: AccountId,
                seq: Seq,
                kind: &str,
                object_id: i64,
                op: &str,
            ) -> Result<()> {
                sqlx::query(
                    "INSERT INTO change_log (account_id, seq, kind, object_id, op) \
                     VALUES ($1, $2, $3, $4, $5)",
                )
                .bind(account.to_string())
                .bind(seq)
                .bind(kind)
                .bind(object_id)
                .bind(op)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                sqlx::query(
                    "INSERT INTO account_state (account_id, kind, state_seq, floor_seq) \
                     VALUES ($1, $2, $3, 0) \
                     ON CONFLICT (account_id, kind) DO UPDATE SET state_seq = $3",
                )
                .bind(account.to_string())
                .bind(kind)
                .bind(seq)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                Ok(())
            }

            fn account_from(row: &$row) -> Result<Account> {
                Ok(Account {
                    id: row
                        .try_get::<String, _>("id")
                        .map_err(map_err)?
                        .parse()
                        .map_err(id_err)?,
                    org_id: row
                        .try_get::<String, _>("org_id")
                        .map_err(map_err)?
                        .parse()
                        .map_err(id_err)?,
                    login: row.try_get("login").map_err(map_err)?,
                    display_name: row.try_get("display_name").map_err(map_err)?,
                })
            }

            fn mailbox_from(row: &$row) -> Result<Mailbox> {
                Ok(Mailbox {
                    id: row.try_get("id").map_err(map_err)?,
                    name: row.try_get("name").map_err(map_err)?,
                    role: row.try_get("role").map_err(map_err)?,
                    uidvalidity: row.try_get::<i64, _>("uidvalidity").map_err(map_err)? as u32,
                    uid_next: row.try_get::<i64, _>("uid_next").map_err(map_err)? as u32,
                    highest_modseq: row.try_get("highest_modseq").map_err(map_err)?,
                    total: row.try_get::<i64, _>("total").map_err(map_err)? as u32,
                    unseen: row.try_get::<i64, _>("unseen").map_err(map_err)? as u32,
                })
            }

            fn message_from(row: &$row) -> Result<MessageRow> {
                Ok(MessageRow {
                    uid: row.try_get::<i64, _>("uid").map_err(map_err)? as u32,
                    email_id: row.try_get("email_id").map_err(map_err)?,
                    modseq: row.try_get("modseq").map_err(map_err)?,
                    sys_flags: row.try_get("sys_flags").map_err(map_err)?,
                    deleted: row.try_get::<i64, _>("deleted").map_err(map_err)? != 0,
                    internal_date: row.try_get("internal_date").map_err(map_err)?,
                    size: row.try_get::<i64, _>("size").map_err(map_err)? as u64,
                    blob_hash: BlobHash(row.try_get("blob_hash").map_err(map_err)?),
                })
            }

            pub async fn create_org(conn: &mut Conn, name: String) -> Result<OrgId> {
                let id = OrgId::generate();
                sqlx::query("INSERT INTO org (id, name, created_at) VALUES ($1, $2, $3)")
                    .bind(id.to_string())
                    .bind(name)
                    .bind(now())
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                Ok(id)
            }

            pub async fn add_domain(conn: &mut Conn, org: OrgId, domain: String) -> Result<()> {
                sqlx::query("INSERT INTO domain (name, org_id) VALUES ($1, $2)")
                    .bind(normalize_address(&domain))
                    .bind(org.to_string())
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                Ok(())
            }

            pub async fn domain_exists(conn: &mut Conn, domain: &str) -> Result<bool> {
                let found: Option<String> =
                    sqlx::query_scalar("SELECT name FROM domain WHERE name = $1")
                        .bind(normalize_address(domain))
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(map_err)?;
                Ok(found.is_some())
            }

            pub async fn org_of_domain(conn: &mut Conn, domain: &str) -> Result<Option<OrgId>> {
                let org: Option<String> =
                    sqlx::query_scalar("SELECT org_id FROM domain WHERE name = $1")
                        .bind(normalize_address(domain))
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(map_err)?;
                org.map(|id| id.parse().map_err(id_err)).transpose()
            }

            pub async fn add_address(
                conn: &mut Conn,
                account: AccountId,
                address: String,
            ) -> Result<()> {
                sqlx::query("INSERT INTO address (address, account_id) VALUES ($1, $2)")
                    .bind(normalize_address(&address))
                    .bind(account.to_string())
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                Ok(())
            }

            pub async fn create_account(
                conn: &mut Conn,
                org: OrgId,
                address: String,
                display_name: String,
            ) -> Result<Account> {
                let id = AccountId::generate();
                let login = normalize_address(&address);
                sqlx::query(
                    "INSERT INTO account (id, org_id, login, display_name, search_shard, \
                     change_seq, quota_used) VALUES ($1, $2, $3, $4, 0, 0, 0)",
                )
                .bind(id.to_string())
                .bind(org.to_string())
                .bind(&login)
                .bind(&display_name)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                add_address(conn, id, login.clone()).await?;

                let first = reserve(conn, id, DEFAULT_MAILBOXES.len() as i64).await?;
                // UIDVALIDITY never changes, so any stable non-zero value works.
                let uidvalidity = (now() as u32).max(1);
                for (i, (name, role)) in DEFAULT_MAILBOXES.into_iter().enumerate() {
                    let seq = first + i as i64;
                    sqlx::query(
                        "INSERT INTO mailbox (account_id, id, name, role, uidvalidity, uid_next, \
                         highest_modseq, tombstone_floor, total, unseen) \
                         VALUES ($1, $2, $3, $4, $5, 1, $6, 0, 0, 0)",
                    )
                    .bind(id.to_string())
                    .bind(seq)
                    .bind(name)
                    .bind(role)
                    .bind(uidvalidity as i64)
                    .bind(seq)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                    log_change(conn, id, seq, "mailbox", seq, "c").await?;
                }
                Ok(Account {
                    id,
                    org_id: org,
                    login,
                    display_name,
                })
            }

            pub async fn account_by_login(conn: &mut Conn, login: &str) -> Result<Option<Account>> {
                sqlx::query("SELECT id, org_id, login, display_name FROM account WHERE login = $1")
                    .bind(normalize_address(login))
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(map_err)?
                    .map(|row| account_from(&row))
                    .transpose()
            }

            pub async fn account_by_address(
                conn: &mut Conn,
                address: &str,
            ) -> Result<Option<Account>> {
                sqlx::query(
                    "SELECT a.id, a.org_id, a.login, a.display_name FROM address d \
                     JOIN account a ON a.id = d.account_id WHERE d.address = $1",
                )
                .bind(normalize_address(address))
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?
                .map(|row| account_from(&row))
                .transpose()
            }

            pub async fn set_credential(
                conn: &mut Conn,
                account: AccountId,
                kind: String,
                secret: String,
            ) -> Result<()> {
                sqlx::query(
                    "INSERT INTO credential (account_id, kind, secret) VALUES ($1, $2, $3) \
                     ON CONFLICT (account_id, kind) DO UPDATE SET secret = $3",
                )
                .bind(account.to_string())
                .bind(kind)
                .bind(secret)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                Ok(())
            }

            pub async fn credential(
                conn: &mut Conn,
                account: AccountId,
                kind: &str,
            ) -> Result<Option<String>> {
                sqlx::query_scalar(
                    "SELECT secret FROM credential WHERE account_id = $1 AND kind = $2",
                )
                .bind(account.to_string())
                .bind(kind)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)
            }

            pub async fn create_web_session(
                conn: &mut Conn,
                token_hash: String,
                account: AccountId,
                now: i64,
                expires_at: i64,
            ) -> Result<()> {
                sqlx::query(
                    "INSERT INTO web_session (token_hash, account_id, created_at, \
                     last_seen_at, expires_at) VALUES ($1, $2, $3, $3, $4)",
                )
                .bind(token_hash)
                .bind(account.to_string())
                .bind(now)
                .bind(expires_at)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                Ok(())
            }

            /// Returns the live session's account and when it was last used.
            pub async fn web_session(
                conn: &mut Conn,
                token_hash: &str,
                now: i64,
                idle_cutoff: i64,
            ) -> Result<Option<(Account, i64)>> {
                sqlx::query(
                    "SELECT a.id, a.org_id, a.login, a.display_name, s.last_seen_at \
                     FROM web_session s JOIN account a ON a.id = s.account_id \
                     WHERE s.token_hash = $1 AND s.expires_at > $2 AND s.last_seen_at > $3",
                )
                .bind(token_hash)
                .bind(now)
                .bind(idle_cutoff)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?
                .map(|row| {
                    let last_seen: i64 = row.try_get("last_seen_at").map_err(map_err)?;
                    Ok((account_from(&row)?, last_seen))
                })
                .transpose()
            }

            /// Never moves `last_seen_at` backwards, so concurrent touches
            /// from several nodes can land in any order.
            pub async fn touch_web_session(
                conn: &mut Conn,
                token_hash: String,
                now: i64,
            ) -> Result<()> {
                sqlx::query(
                    "UPDATE web_session SET last_seen_at = $1 \
                     WHERE token_hash = $2 AND last_seen_at < $1",
                )
                .bind(now)
                .bind(token_hash)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                Ok(())
            }

            pub async fn delete_web_session(conn: &mut Conn, token_hash: String) -> Result<()> {
                sqlx::query("DELETE FROM web_session WHERE token_hash = $1")
                    .bind(token_hash)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                Ok(())
            }

            pub async fn delete_expired_web_sessions(
                conn: &mut Conn,
                now: i64,
                idle_cutoff: i64,
            ) -> Result<u64> {
                Ok(sqlx::query(
                    "DELETE FROM web_session WHERE expires_at <= $1 OR last_seen_at <= $2",
                )
                .bind(now)
                .bind(idle_cutoff)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?
                .rows_affected())
            }

            pub async fn mailboxes(conn: &mut Conn, account: AccountId) -> Result<Vec<Mailbox>> {
                sqlx::query(
                    "SELECT id, name, role, uidvalidity, uid_next, highest_modseq, total, unseen \
                     FROM mailbox WHERE account_id = $1 ORDER BY id",
                )
                .bind(account.to_string())
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?
                .iter()
                .map(mailbox_from)
                .collect()
            }

            pub async fn mailbox_by_name(
                conn: &mut Conn,
                account: AccountId,
                name: &str,
            ) -> Result<Option<Mailbox>> {
                sqlx::query(
                    "SELECT id, name, role, uidvalidity, uid_next, highest_modseq, total, unseen \
                     FROM mailbox WHERE account_id = $1 AND name = $2",
                )
                .bind(account.to_string())
                .bind(name)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?
                .map(|row| mailbox_from(&row))
                .transpose()
            }

            pub async fn messages(
                conn: &mut Conn,
                account: AccountId,
                mailbox: MailboxId,
            ) -> Result<Vec<MessageRow>> {
                sqlx::query(
                    "SELECT m.uid, m.email_id, m.modseq, m.deleted, e.sys_flags, \
                     e.internal_date, e.size, e.blob_hash \
                     FROM mailbox_message m JOIN email e \
                     ON e.account_id = m.account_id AND e.id = m.email_id \
                     WHERE m.account_id = $1 AND m.mailbox_id = $2 ORDER BY m.uid",
                )
                .bind(account.to_string())
                .bind(mailbox)
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?
                .iter()
                .map(message_from)
                .collect()
            }

            pub async fn email_meta(
                conn: &mut Conn,
                account: AccountId,
                email: EmailId,
            ) -> Result<String> {
                sqlx::query_scalar("SELECT meta FROM email WHERE account_id = $1 AND id = $2")
                    .bind(account.to_string())
                    .bind(email)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(map_err)?
                    .ok_or(StoreError::NotFound("email"))
            }

            pub async fn email(
                conn: &mut Conn,
                account: AccountId,
                email: EmailId,
            ) -> Result<Option<rm_store::EmailRecord>> {
                let Some(row) = sqlx::query(
                    "SELECT blob_hash, size, internal_date, sys_flags FROM email \
                     WHERE account_id = $1 AND id = $2",
                )
                .bind(account.to_string())
                .bind(email)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?
                else {
                    return Ok(None);
                };
                let mailboxes = sqlx::query(
                    "SELECT mailbox_id, uid, deleted FROM mailbox_message \
                     WHERE account_id = $1 AND email_id = $2 ORDER BY mailbox_id",
                )
                .bind(account.to_string())
                .bind(email)
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?
                .iter()
                .map(|m| {
                    Ok(rm_store::InMailbox {
                        mailbox_id: m.try_get("mailbox_id").map_err(map_err)?,
                        uid: m.try_get::<i64, _>("uid").map_err(map_err)? as u32,
                        deleted: m.try_get::<i64, _>("deleted").map_err(map_err)? != 0,
                    })
                })
                .collect::<Result<_>>()?;
                Ok(Some(rm_store::EmailRecord {
                    id: email,
                    blob_hash: BlobHash(row.try_get("blob_hash").map_err(map_err)?),
                    size: row.try_get::<i64, _>("size").map_err(map_err)? as u64,
                    internal_date: row.try_get("internal_date").map_err(map_err)?,
                    sys_flags: row.try_get("sys_flags").map_err(map_err)?,
                    mailboxes,
                }))
            }

            pub async fn state(conn: &mut Conn, account: AccountId, kind: &str) -> Result<Seq> {
                let seq: Option<i64> = sqlx::query_scalar(
                    "SELECT state_seq FROM account_state WHERE account_id = $1 AND kind = $2",
                )
                .bind(account.to_string())
                .bind(kind)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?;
                Ok(seq.unwrap_or(0))
            }

            pub async fn deliver(conn: &mut Conn, email: NewEmail) -> Result<Delivered> {
                let account = email.account_id;
                let first = reserve(conn, account, 2).await?;
                let (email_id, modseq) = (first, first + 1);
                let unseen = i64::from(email.sys_flags & flags::SEEN == 0);

                let uid: i64 = sqlx::query_scalar(
                    "UPDATE mailbox SET uid_next = uid_next + 1, highest_modseq = $1, \
                     total = total + 1, unseen = unseen + $2 \
                     WHERE account_id = $3 AND id = $4 RETURNING uid_next - 1",
                )
                .bind(modseq)
                .bind(unseen)
                .bind(account.to_string())
                .bind(email.mailbox_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?
                .ok_or(StoreError::NotFound("mailbox"))?;

                sqlx::query(
                    "INSERT INTO email (account_id, id, org_id, blob_hash, thread_id, \
                     internal_date, size, sys_flags, meta) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                )
                .bind(account.to_string())
                .bind(email_id)
                .bind(email.org_id.to_string())
                .bind(&email.blob_hash.0)
                .bind(email_id)
                .bind(email.internal_date)
                .bind(email.size as i64)
                .bind(email.sys_flags)
                .bind(&email.meta)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;

                sqlx::query(
                    "INSERT INTO mailbox_message (account_id, mailbox_id, uid, email_id, modseq, \
                     deleted) VALUES ($1, $2, $3, $4, $5, 0)",
                )
                .bind(account.to_string())
                .bind(email.mailbox_id)
                .bind(uid)
                .bind(email_id)
                .bind(modseq)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;

                sqlx::query(
                    "INSERT INTO blob (org_id, hash, size, refs, codec, gc_after) \
                     VALUES ($1, $2, $3, 1, 'raw', NULL) \
                     ON CONFLICT (org_id, hash) \
                     DO UPDATE SET refs = blob.refs + 1, gc_after = NULL",
                )
                .bind(email.org_id.to_string())
                .bind(&email.blob_hash.0)
                .bind(email.size as i64)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;

                sqlx::query("UPDATE account SET quota_used = quota_used + $1 WHERE id = $2")
                    .bind(email.size as i64)
                    .bind(account.to_string())
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;

                log_change(conn, account, email_id, "email", email_id, "c").await?;
                log_change(conn, account, modseq, "mailbox", email.mailbox_id, "u").await?;
                Ok(Delivered {
                    email_id,
                    uid: uid as u32,
                    modseq,
                })
            }

            async fn message_by_uid(
                conn: &mut Conn,
                account: AccountId,
                mailbox: MailboxId,
                uid: Uid,
            ) -> Result<Option<MessageRow>> {
                sqlx::query(
                    "SELECT m.uid, m.email_id, m.modseq, m.deleted, e.sys_flags, \
                     e.internal_date, e.size, e.blob_hash \
                     FROM mailbox_message m JOIN email e \
                     ON e.account_id = m.account_id AND e.id = m.email_id \
                     WHERE m.account_id = $1 AND m.mailbox_id = $2 AND m.uid = $3",
                )
                .bind(account.to_string())
                .bind(mailbox)
                .bind(uid as i64)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?
                .map(|row| message_from(&row))
                .transpose()
            }

            pub async fn store_flags(
                conn: &mut Conn,
                account: AccountId,
                mailbox: MailboxId,
                uids: Vec<Uid>,
                change: FlagChange,
            ) -> Result<Vec<MessageRow>> {
                let mut changes = Vec::new();
                for uid in uids {
                    let Some(row) = message_by_uid(conn, account, mailbox, uid).await? else {
                        continue;
                    };
                    let (sys_flags, deleted) = match change.op {
                        FlagOp::Add => (
                            row.sys_flags | change.sys_flags,
                            row.deleted || change.deleted,
                        ),
                        FlagOp::Remove => (
                            row.sys_flags & !change.sys_flags,
                            row.deleted && !change.deleted,
                        ),
                        FlagOp::Replace => (change.sys_flags, change.deleted),
                    };
                    if sys_flags != row.sys_flags || deleted != row.deleted {
                        changes.push((row, sys_flags, deleted));
                    }
                }
                if changes.is_empty() {
                    return Ok(Vec::new());
                }

                let mut seq = reserve(conn, account, changes.len() as i64).await?;
                let mut result = Vec::with_capacity(changes.len());
                for (row, sys_flags, deleted) in changes {
                    let seen_delta = (row.sys_flags & flags::SEEN != 0) as i64
                        - (sys_flags & flags::SEEN != 0) as i64;
                    let flags_changed = sys_flags != row.sys_flags;

                    if flags_changed {
                        sqlx::query(
                            "UPDATE email SET sys_flags = $1 WHERE account_id = $2 AND id = $3",
                        )
                        .bind(sys_flags)
                        .bind(account.to_string())
                        .bind(row.email_id)
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                        // Flags live on the email, so every mailbox holding it
                        // must see a new modseq.
                        sqlx::query(
                            "UPDATE mailbox_message SET modseq = $1 \
                             WHERE account_id = $2 AND email_id = $3",
                        )
                        .bind(seq)
                        .bind(account.to_string())
                        .bind(row.email_id)
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                        sqlx::query(
                            "UPDATE mailbox SET unseen = unseen + $1, highest_modseq = $2 \
                             WHERE account_id = $3 AND id IN (SELECT mailbox_id \
                             FROM mailbox_message WHERE account_id = $3 AND email_id = $4)",
                        )
                        .bind(seen_delta)
                        .bind(seq)
                        .bind(account.to_string())
                        .bind(row.email_id)
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                    }

                    sqlx::query(
                        "UPDATE mailbox_message SET deleted = $1, modseq = $2 \
                         WHERE account_id = $3 AND mailbox_id = $4 AND uid = $5",
                    )
                    .bind(i64::from(deleted))
                    .bind(seq)
                    .bind(account.to_string())
                    .bind(mailbox)
                    .bind(row.uid as i64)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                    sqlx::query(
                        "UPDATE mailbox SET highest_modseq = $1 WHERE account_id = $2 AND id = $3",
                    )
                    .bind(seq)
                    .bind(account.to_string())
                    .bind(mailbox)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;

                    log_change(conn, account, seq, "email", row.email_id, "u").await?;
                    result.push(MessageRow {
                        sys_flags,
                        deleted,
                        modseq: seq,
                        ..row
                    });
                    seq += 1;
                }
                Ok(result)
            }

            pub async fn expunge(
                conn: &mut Conn,
                account: AccountId,
                mailbox: MailboxId,
                only: Option<Vec<Uid>>,
            ) -> Result<Vec<Uid>> {
                let mut targets: Vec<MessageRow> = sqlx::query(
                    "SELECT m.uid, m.email_id, m.modseq, m.deleted, e.sys_flags, \
                     e.internal_date, e.size, e.blob_hash \
                     FROM mailbox_message m JOIN email e \
                     ON e.account_id = m.account_id AND e.id = m.email_id \
                     WHERE m.account_id = $1 AND m.mailbox_id = $2 AND m.deleted = 1 \
                     ORDER BY m.uid",
                )
                .bind(account.to_string())
                .bind(mailbox)
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?
                .iter()
                .map(message_from)
                .collect::<Result<_>>()?;
                if let Some(only) = only {
                    targets.retain(|row| only.contains(&row.uid));
                }
                if targets.is_empty() {
                    return Ok(Vec::new());
                }

                let mut seq = reserve(conn, account, targets.len() as i64).await?;
                let mut expunged = Vec::with_capacity(targets.len());
                for row in targets {
                    sqlx::query(
                        "DELETE FROM mailbox_message \
                         WHERE account_id = $1 AND mailbox_id = $2 AND uid = $3",
                    )
                    .bind(account.to_string())
                    .bind(mailbox)
                    .bind(row.uid as i64)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                    sqlx::query(
                        "INSERT INTO mailbox_tombstone (account_id, mailbox_id, uid, modseq) \
                         VALUES ($1, $2, $3, $4)",
                    )
                    .bind(account.to_string())
                    .bind(mailbox)
                    .bind(row.uid as i64)
                    .bind(seq)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                    sqlx::query(
                        "UPDATE mailbox SET total = total - 1, unseen = unseen - $1, \
                         highest_modseq = $2 WHERE account_id = $3 AND id = $4",
                    )
                    .bind(i64::from(row.sys_flags & flags::SEEN == 0))
                    .bind(seq)
                    .bind(account.to_string())
                    .bind(mailbox)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;

                    let remaining: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM mailbox_message \
                         WHERE account_id = $1 AND email_id = $2",
                    )
                    .bind(account.to_string())
                    .bind(row.email_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(map_err)?;
                    if remaining == 0 {
                        let org: String = sqlx::query_scalar(
                            "DELETE FROM email WHERE account_id = $1 AND id = $2 RETURNING org_id",
                        )
                        .bind(account.to_string())
                        .bind(row.email_id)
                        .fetch_one(&mut *conn)
                        .await
                        .map_err(map_err)?;
                        sqlx::query(
                            "DELETE FROM email_keyword WHERE account_id = $1 AND email_id = $2",
                        )
                        .bind(account.to_string())
                        .bind(row.email_id)
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                        // The blob is only marked: a backup may still need it,
                        // so collection waits out a grace period.
                        sqlx::query(
                            "UPDATE blob SET refs = refs - 1, gc_after = CASE \
                             WHEN refs - 1 <= 0 THEN $1 ELSE gc_after END \
                             WHERE org_id = $2 AND hash = $3",
                        )
                        .bind(now())
                        .bind(org)
                        .bind(&row.blob_hash.0)
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                        sqlx::query(
                            "UPDATE account SET quota_used = quota_used - $1 WHERE id = $2",
                        )
                        .bind(row.size as i64)
                        .bind(account.to_string())
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                        log_change(conn, account, seq, "email", row.email_id, "d").await?;
                    } else {
                        log_change(conn, account, seq, "email", row.email_id, "u").await?;
                    }
                    expunged.push(row.uid);
                    seq += 1;
                }
                Ok(expunged)
            }

            pub async fn changes_since(
                conn: &mut Conn,
                account: AccountId,
                after: Seq,
                limit: i64,
            ) -> Result<Vec<Change>> {
                sqlx::query(
                    "SELECT seq, kind, object_id, op FROM change_log \
                     WHERE account_id = $1 AND seq > $2 ORDER BY seq LIMIT $3",
                )
                .bind(account.to_string())
                .bind(after)
                .bind(limit)
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?
                .iter()
                .map(|row| {
                    Ok(Change {
                        seq: row.try_get("seq").map_err(map_err)?,
                        kind: row.try_get("kind").map_err(map_err)?,
                        object_id: row.try_get("object_id").map_err(map_err)?,
                        op: row.try_get("op").map_err(map_err)?,
                    })
                })
                .collect()
            }

            fn rcpt_from(row: &$row) -> Result<rm_store::QueuedRcpt> {
                let status: String = row.try_get("status").map_err(map_err)?;
                Ok(rm_store::QueuedRcpt {
                    message_id: row.try_get("message_id").map_err(map_err)?,
                    rcpt: row.try_get("rcpt").map_err(map_err)?,
                    domain: row.try_get("domain").map_err(map_err)?,
                    status: rm_store::RcptStatus::parse(&status)
                        .ok_or_else(|| StoreError::Backend("unknown recipient status".into()))?,
                    attempts: row.try_get::<i64, _>("attempts").map_err(map_err)? as u32,
                    next_attempt_at: row.try_get("next_attempt_at").map_err(map_err)?,
                    lease_owner: row.try_get("lease_owner").map_err(map_err)?,
                    lease_expires_at: row.try_get("lease_expires_at").map_err(map_err)?,
                    last_reply: row.try_get("last_reply").map_err(map_err)?,
                    delay_notified: row.try_get::<i64, _>("delay_notified").map_err(map_err)?
                        != 0,
                })
            }

            async fn trace(conn: &mut Conn, event: &rm_store::DeliveryEvent) -> Result<()> {
                // Time-ordered ids keep the trace in order without a
                // backend-specific sequence.
                sqlx::query(
                    "INSERT INTO delivery_event (id, message_id, rcpt, occurred_at, kind, detail) \
                     VALUES ($1, $2, $3, $4, $5, $6)",
                )
                .bind(uuid::Uuid::now_v7().to_string())
                .bind(&event.message_id)
                .bind(&event.rcpt)
                .bind(event.at)
                .bind(&event.kind)
                .bind(&event.detail)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                Ok(())
            }

            pub async fn enqueue(conn: &mut Conn, message: rm_store::NewQueuedMessage) -> Result<()> {
                sqlx::query(
                    "INSERT INTO queue_message (id, org_id, account_id, blob_hash, size, \
                     mail_from, created_at, expires_at, done_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL)",
                )
                .bind(&message.id)
                .bind(message.org_id.to_string())
                .bind(message.account_id.to_string())
                .bind(&message.blob_hash.0)
                .bind(message.size as i64)
                .bind(&message.mail_from)
                .bind(message.created_at)
                .bind(message.expires_at)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                for (rcpt, domain) in &message.recipients {
                    sqlx::query(
                        "INSERT INTO queue_rcpt (message_id, rcpt, domain, status, attempts, \
                         next_attempt_at, lease_owner, lease_expires_at, last_reply, \
                         delay_notified, updated_at) \
                         VALUES ($1, $2, $3, 'pending', 0, $4, NULL, NULL, NULL, 0, $4)",
                    )
                    .bind(&message.id)
                    .bind(rcpt)
                    .bind(domain)
                    .bind(message.created_at)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                    let event = rm_store::DeliveryEvent {
                        message_id: message.id.clone(),
                        rcpt: rcpt.clone(),
                        at: message.created_at,
                        kind: "queued".into(),
                        detail: format!("from <{}>", message.mail_from),
                    };
                    trace(conn, &event).await?;
                }
                sqlx::query(
                    "INSERT INTO blob (org_id, hash, size, refs, codec, gc_after) \
                     VALUES ($1, $2, $3, 1, 'raw', NULL) \
                     ON CONFLICT (org_id, hash) \
                     DO UPDATE SET refs = blob.refs + 1, gc_after = NULL",
                )
                .bind(message.org_id.to_string())
                .bind(&message.blob_hash.0)
                .bind(message.size as i64)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                Ok(())
            }

            /// Leases due recipients. The outer conditions repeat the inner
            /// ones so a backend that re-checks a row after waiting for its
            /// lock sees it is no longer due. This statement is enough where
            /// writers are serialized (SQLite); PostgreSQL passes its own
            /// variant that skips rows another claim has locked.
            pub const CLAIM_DELIVERIES: &str =
                "UPDATE queue_rcpt SET lease_owner = $1, lease_expires_at = $2, \
                 next_attempt_at = $2, updated_at = $3 \
                 WHERE status = 'pending' AND next_attempt_at <= $3 \
                 AND (message_id, rcpt) IN (SELECT message_id, rcpt FROM queue_rcpt \
                 WHERE status = 'pending' AND next_attempt_at <= $3 \
                 ORDER BY next_attempt_at LIMIT $4) \
                 RETURNING message_id, rcpt, domain, status, attempts, next_attempt_at, \
                 lease_owner, lease_expires_at, last_reply, delay_notified";

            pub async fn claim_deliveries(
                conn: &mut Conn,
                statement: &'static str,
                lease_owner: String,
                now: i64,
                lease_until: i64,
                limit: i64,
            ) -> Result<Vec<rm_store::QueuedRcpt>> {
                sqlx::query(statement)
                    .bind(lease_owner)
                    .bind(lease_until)
                    .bind(now)
                    .bind(limit)
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(map_err)?
                    .iter()
                    .map(rcpt_from)
                    .collect()
            }

            pub async fn finish_delivery(
                conn: &mut Conn,
                lease_owner: String,
                update: rm_store::DeliveryUpdate,
            ) -> Result<bool> {
                // Lock the message row first: completions of its recipients
                // then run one at a time, so exactly one of them sees the
                // last pending recipient go and releases the blob.
                let exists = sqlx::query("UPDATE queue_message SET done_at = done_at WHERE id = $1")
                    .bind(&update.message_id)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?
                    .rows_affected();
                if exists == 0 {
                    return Ok(false);
                }
                let (status, next, kind) = match update.result {
                    rm_store::DeliveryResult::Delivered => ("delivered", update.now, "delivered"),
                    rm_store::DeliveryResult::Failed => ("failed", update.now, "failed"),
                    rm_store::DeliveryResult::Deferred { next_attempt_at } => {
                        ("pending", next_attempt_at, "deferred")
                    }
                };
                let changed = sqlx::query(
                    "UPDATE queue_rcpt SET status = $1, attempts = attempts + 1, \
                     next_attempt_at = $2, lease_owner = NULL, lease_expires_at = NULL, \
                     last_reply = $3, updated_at = $4, \
                     delay_notified = CASE WHEN $5 = 1 THEN 1 ELSE delay_notified END \
                     WHERE message_id = $6 AND rcpt = $7 AND lease_owner = $8 \
                     AND status = 'pending'",
                )
                .bind(status)
                .bind(next)
                .bind(&update.reply)
                .bind(update.now)
                .bind(i64::from(update.delay_notified))
                .bind(&update.message_id)
                .bind(&update.rcpt)
                .bind(&lease_owner)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?
                .rows_affected();
                if changed == 0 {
                    return Ok(false);
                }
                let event = rm_store::DeliveryEvent {
                    message_id: update.message_id.clone(),
                    rcpt: update.rcpt.clone(),
                    at: update.now,
                    kind: kind.into(),
                    detail: update.reply.clone(),
                };
                trace(conn, &event).await?;

                let pending: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM queue_rcpt WHERE message_id = $1 AND status = 'pending'",
                )
                .bind(&update.message_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(map_err)?;
                if pending > 0 {
                    return Ok(true);
                }
                let released = sqlx::query(
                    "UPDATE queue_message SET done_at = $1 WHERE id = $2 AND done_at IS NULL \
                     RETURNING org_id, blob_hash",
                )
                .bind(update.now)
                .bind(&update.message_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?;
                if let Some(row) = released {
                    let org: String = row.try_get("org_id").map_err(map_err)?;
                    let hash: String = row.try_get("blob_hash").map_err(map_err)?;
                    sqlx::query(
                        "UPDATE blob SET refs = refs - 1, gc_after = CASE \
                         WHEN refs - 1 <= 0 THEN $1 ELSE gc_after END \
                         WHERE org_id = $2 AND hash = $3",
                    )
                    .bind(update.now)
                    .bind(org)
                    .bind(hash)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                }
                Ok(true)
            }

            pub async fn queued_message(
                conn: &mut Conn,
                id: &str,
            ) -> Result<Option<rm_store::QueuedMessage>> {
                let Some(row) = sqlx::query(
                    "SELECT id, org_id, account_id, blob_hash, size, mail_from, created_at, \
                     expires_at, done_at FROM queue_message WHERE id = $1",
                )
                .bind(id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?
                else {
                    return Ok(None);
                };
                Ok(Some(rm_store::QueuedMessage {
                    id: row.try_get("id").map_err(map_err)?,
                    org_id: row
                        .try_get::<String, _>("org_id")
                        .map_err(map_err)?
                        .parse()
                        .map_err(id_err)?,
                    account_id: row
                        .try_get::<String, _>("account_id")
                        .map_err(map_err)?
                        .parse()
                        .map_err(id_err)?,
                    blob_hash: BlobHash(row.try_get("blob_hash").map_err(map_err)?),
                    size: row.try_get::<i64, _>("size").map_err(map_err)? as u64,
                    mail_from: row.try_get("mail_from").map_err(map_err)?,
                    created_at: row.try_get("created_at").map_err(map_err)?,
                    expires_at: row.try_get("expires_at").map_err(map_err)?,
                    done_at: row.try_get("done_at").map_err(map_err)?,
                }))
            }

            pub async fn queued_recipients(
                conn: &mut Conn,
                message_id: &str,
            ) -> Result<Vec<rm_store::QueuedRcpt>> {
                sqlx::query(
                    "SELECT message_id, rcpt, domain, status, attempts, next_attempt_at, \
                     lease_owner, lease_expires_at, last_reply, delay_notified \
                     FROM queue_rcpt WHERE message_id = $1 ORDER BY rcpt",
                )
                .bind(message_id)
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?
                .iter()
                .map(rcpt_from)
                .collect()
            }

            pub async fn add_delivery_event(
                conn: &mut Conn,
                event: rm_store::DeliveryEvent,
            ) -> Result<()> {
                trace(conn, &event).await
            }

            pub async fn delivery_events(
                conn: &mut Conn,
                message_id: &str,
            ) -> Result<Vec<rm_store::DeliveryEvent>> {
                sqlx::query(
                    "SELECT message_id, rcpt, occurred_at, kind, detail FROM delivery_event \
                     WHERE message_id = $1 ORDER BY occurred_at, id",
                )
                .bind(message_id)
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?
                .iter()
                .map(|row| {
                    Ok(rm_store::DeliveryEvent {
                        message_id: row.try_get("message_id").map_err(map_err)?,
                        rcpt: row.try_get("rcpt").map_err(map_err)?,
                        at: row.try_get("occurred_at").map_err(map_err)?,
                        kind: row.try_get("kind").map_err(map_err)?,
                        detail: row.try_get("detail").map_err(map_err)?,
                    })
                })
                .collect()
            }

            pub async fn purge_queue(conn: &mut Conn, before: i64) -> Result<u64> {
                const FINISHED: &str =
                    "SELECT id FROM queue_message WHERE done_at IS NOT NULL AND done_at < $1";
                for table in ["delivery_event", "queue_rcpt"] {
                    let statement = format!("DELETE FROM {table} WHERE message_id IN ({FINISHED})");
                    sqlx::query(sqlx::AssertSqlSafe(statement))
                        .bind(before)
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                }
                Ok(sqlx::query(
                    "DELETE FROM queue_message WHERE done_at IS NOT NULL AND done_at < $1",
                )
                .bind(before)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?
                .rows_affected())
            }

            pub async fn dkim_keys(
                conn: &mut Conn,
                domain: &str,
            ) -> Result<Vec<rm_store::DkimKeyRecord>> {
                sqlx::query(
                    "SELECT domain, algorithm, selector, private_key, created_at FROM dkim_key \
                     WHERE domain = $1 ORDER BY algorithm DESC",
                )
                .bind(normalize_address(domain))
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?
                .iter()
                .map(|row| {
                    Ok(rm_store::DkimKeyRecord {
                        domain: row.try_get("domain").map_err(map_err)?,
                        algorithm: row.try_get("algorithm").map_err(map_err)?,
                        selector: row.try_get("selector").map_err(map_err)?,
                        private_key: row.try_get("private_key").map_err(map_err)?,
                        created_at: row.try_get("created_at").map_err(map_err)?,
                    })
                })
                .collect()
            }

            pub async fn add_dkim_key(conn: &mut Conn, key: rm_store::DkimKeyRecord) -> Result<()> {
                sqlx::query(
                    "INSERT INTO dkim_key (domain, algorithm, selector, private_key, created_at) \
                     VALUES ($1, $2, $3, $4, $5) ON CONFLICT (domain, algorithm) DO NOTHING",
                )
                .bind(normalize_address(&key.domain))
                .bind(&key.algorithm)
                .bind(&key.selector)
                .bind(&key.private_key)
                .bind(key.created_at)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                Ok(())
            }

            pub async fn blob_refs(conn: &mut Conn, org: OrgId, hash: &BlobHash) -> Result<i64> {
                Ok(
                    sqlx::query_scalar("SELECT refs FROM blob WHERE org_id = $1 AND hash = $2")
                        .bind(org.to_string())
                        .bind(&hash.0)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(map_err)?
                        .unwrap_or(0),
                )
            }
        }
    };
}
