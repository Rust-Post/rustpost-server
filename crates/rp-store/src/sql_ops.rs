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
        $crate::define_antispam_sql_ops!($conn, $row);

        pub(crate) mod ops {
            use super::map_err;
            use rp_core::{
                AccountId, BlobHash, EmailId, MailboxId, OrgId, Seq, Uid, flags, normalize_address,
            };
            use rp_store::{
                Account, Change, DELIMITER, Delivered, EmailChange, FlagChange, FlagOp,
                FlagUpdate, MAX_KEYWORDS, Mailbox, MailboxChange, MessageRow, NewEmail,
                NewMailbox, Refusal, Result, StoreError,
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
                    parent_id: row.try_get("parent_id").map_err(map_err)?,
                    name: row.try_get("name").map_err(map_err)?,
                    role: row.try_get("role").map_err(map_err)?,
                    uidvalidity: row.try_get::<i64, _>("uidvalidity").map_err(map_err)? as u32,
                    uid_next: row.try_get::<i64, _>("uid_next").map_err(map_err)? as u32,
                    highest_modseq: row.try_get("highest_modseq").map_err(map_err)?,
                    total: row.try_get::<i64, _>("total").map_err(map_err)? as u32,
                    unseen: row.try_get::<i64, _>("unseen").map_err(map_err)? as u32,
                    subscribed: row.try_get::<i64, _>("subscribed").map_err(map_err)? != 0,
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
                    keywords: Vec::new(),
                })
            }

            /// The user keywords of one email, sorted.
            async fn email_keywords(
                conn: &mut Conn,
                account: AccountId,
                email: EmailId,
            ) -> Result<Vec<String>> {
                sqlx::query_scalar(
                    "SELECT keyword FROM email_keyword WHERE account_id = $1 AND email_id = $2 \
                     ORDER BY keyword",
                )
                .bind(account.to_string())
                .bind(email)
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)
            }

            /// Fills in the keywords of every row of one mailbox with one query.
            async fn fill_keywords(
                conn: &mut Conn,
                account: AccountId,
                mailbox: MailboxId,
                rows: &mut [MessageRow],
            ) -> Result<()> {
                let pairs = sqlx::query(
                    "SELECT k.email_id, k.keyword FROM email_keyword k JOIN mailbox_message m \
                     ON m.account_id = k.account_id AND m.email_id = k.email_id \
                     WHERE m.account_id = $1 AND m.mailbox_id = $2 ORDER BY k.keyword",
                )
                .bind(account.to_string())
                .bind(mailbox)
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?;
                if pairs.is_empty() {
                    return Ok(());
                }
                let mut by_email: std::collections::HashMap<EmailId, Vec<String>> =
                    std::collections::HashMap::new();
                for pair in &pairs {
                    let email: EmailId = pair.try_get("email_id").map_err(map_err)?;
                    let keyword: String = pair.try_get("keyword").map_err(map_err)?;
                    by_email.entry(email).or_default().push(keyword);
                }
                for row in rows {
                    if let Some(keywords) = by_email.get(&row.email_id) {
                        row.keywords = keywords.clone();
                    }
                }
                Ok(())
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
                sqlx::query("INSERT INTO domain (name, org_id, created_at) VALUES ($1, $2, $3)")
                    .bind(normalize_address(&domain))
                    .bind(org.to_string())
                    .bind(now())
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

            // Administration. Lists filter with SQL built from fixed
            // fragments; every value travels as a bind parameter.

            /// Bind values for a statement built at run time.
            #[derive(Default)]
            struct Args(Vec<String>);

            impl Args {
                /// Adds a value and returns its placeholder.
                fn push(&mut self, value: String) -> String {
                    self.0.push(value);
                    format!("${}", self.0.len())
                }
            }

            fn like_pattern(q: &str) -> String {
                let mut escaped = String::with_capacity(q.len() + 2);
                escaped.push('%');
                for c in q.to_lowercase().chars() {
                    if matches!(c, '\\' | '%' | '_') {
                        escaped.push('\\');
                    }
                    escaped.push(c);
                }
                escaped.push('%');
                escaped
            }

            /// `column` (an address or login) is in one of `domains`.
            /// A suffix comparison, so domain names need no escaping.
            fn in_domains(args: &mut Args, column: &str, domains: &[String]) -> String {
                if domains.is_empty() {
                    return "1 = 0".into();
                }
                let parts: Vec<String> = domains
                    .iter()
                    .map(|domain| {
                        let p = args.push(format!("@{}", normalize_address(domain)));
                        format!("SUBSTR({column}, LENGTH({column}) - LENGTH({p}) + 1) = {p}")
                    })
                    .collect();
                format!("({})", parts.join(" OR "))
            }

            fn where_clause(conditions: &[String]) -> String {
                if conditions.is_empty() {
                    String::new()
                } else {
                    format!(" WHERE {}", conditions.join(" AND "))
                }
            }

            async fn fetch_dynamic(conn: &mut Conn, sql: String, args: &Args) -> Result<Vec<$row>> {
                let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
                for value in &args.0 {
                    query = query.bind(value.clone());
                }
                query.fetch_all(&mut *conn).await.map_err(map_err)
            }

            async fn count_dynamic(conn: &mut Conn, sql: String, args: &Args) -> Result<u64> {
                let mut query = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql));
                for value in &args.0 {
                    query = query.bind(value.clone());
                }
                let n = query.fetch_one(&mut *conn).await.map_err(map_err)?;
                Ok(n.max(0) as u64)
            }

            /// Runs a keyset-paginated list: `select` columns from `from`
            /// with `conditions`, ordered by `key`.
            async fn page_of(
                conn: &mut Conn,
                select: &str,
                from: &str,
                key: &str,
                mut conditions: Vec<String>,
                mut args: Args,
                query: &rp_store::ListQuery,
            ) -> Result<(Vec<$row>, bool, u64)> {
                let total = count_dynamic(
                    conn,
                    format!("SELECT COUNT(*) FROM {from}{}", where_clause(&conditions)),
                    &args,
                )
                .await?;
                if let Some(after) = &query.after {
                    let p = args.push(after.clone());
                    conditions.push(format!("{key} > {p}"));
                }
                let limit = query.limit.max(1);
                let sql = format!(
                    "SELECT {select} FROM {from}{} ORDER BY {key} LIMIT {}",
                    where_clause(&conditions),
                    u64::from(limit) + 1
                );
                let mut rows = fetch_dynamic(conn, sql, &args).await?;
                let more = rows.len() > limit as usize;
                rows.truncate(limit as usize);
                Ok((rows, more, total))
            }

            const DOMAIN_COLUMNS: &str = "d.name, d.org_id, d.created_at, \
                (SELECT COUNT(*) FROM account a \
                 WHERE SUBSTR(a.login, LENGTH(a.login) - LENGTH(d.name)) = '@' || d.name) \
                 AS users, \
                (SELECT COUNT(*) FROM address x JOIN account a ON a.id = x.account_id \
                 WHERE x.address <> a.login \
                 AND SUBSTR(x.address, LENGTH(x.address) - LENGTH(d.name)) = '@' || d.name) \
                 AS aliases";

            fn domain_from(row: &$row) -> Result<rp_store::DomainInfo> {
                Ok(rp_store::DomainInfo {
                    name: row.try_get("name").map_err(map_err)?,
                    org_id: row
                        .try_get::<String, _>("org_id")
                        .map_err(map_err)?
                        .parse()
                        .map_err(id_err)?,
                    users: row.try_get::<i64, _>("users").map_err(map_err)?.max(0) as u64,
                    aliases: row.try_get::<i64, _>("aliases").map_err(map_err)?.max(0) as u64,
                    created_at: row.try_get("created_at").map_err(map_err)?,
                })
            }

            pub async fn create_domain(
                conn: &mut Conn,
                domain: String,
            ) -> Result<rp_store::DomainInfo> {
                let domain = normalize_address(&domain);
                let org = create_org(conn, domain.clone()).await?;
                add_domain(conn, org, domain.clone()).await?;
                domain_info(conn, &domain)
                    .await?
                    .ok_or(StoreError::NotFound("domain"))
            }

            pub async fn domain_info(
                conn: &mut Conn,
                domain: &str,
            ) -> Result<Option<rp_store::DomainInfo>> {
                let sql = format!("SELECT {DOMAIN_COLUMNS} FROM domain d WHERE d.name = $1");
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(normalize_address(domain))
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(map_err)?
                    .map(|row| domain_from(&row))
                    .transpose()
            }

            pub async fn list_domains(
                conn: &mut Conn,
                query: rp_store::ListQuery,
            ) -> Result<rp_store::Page<rp_store::DomainInfo>> {
                let mut args = Args::default();
                let mut conditions = Vec::new();
                if let Some(domains) = &query.domains {
                    let parts: Vec<String> = domains
                        .iter()
                        .map(|d| format!("d.name = {}", args.push(normalize_address(d))))
                        .collect();
                    conditions.push(if parts.is_empty() {
                        "1 = 0".into()
                    } else {
                        format!("({})", parts.join(" OR "))
                    });
                }
                if let Some(q) = query.q.as_deref().filter(|q| !q.is_empty()) {
                    let p = args.push(like_pattern(q));
                    conditions.push(format!("LOWER(d.name) LIKE {p} ESCAPE '\\'"));
                }
                let (rows, more, total) = page_of(
                    conn,
                    DOMAIN_COLUMNS,
                    "domain d",
                    "d.name",
                    conditions,
                    args,
                    &query,
                )
                .await?;
                let items = rows.iter().map(domain_from).collect::<Result<Vec<_>>>()?;
                let next = items.last().filter(|_| more).map(|d| d.name.clone());
                Ok(rp_store::Page { items, next, total })
            }

            pub async fn delete_domain(conn: &mut Conn, domain: String) -> Result<()> {
                let info = domain_info(conn, &domain)
                    .await?
                    .ok_or(StoreError::NotFound("domain"))?;
                if info.users > 0 || info.aliases > 0 {
                    return Err(StoreError::Conflict(rp_store::CONFLICT_DOMAIN_NOT_EMPTY));
                }
                sqlx::query("DELETE FROM role_grant WHERE role = $1 AND scope = $2")
                    .bind(rp_store::ROLE_DOMAIN_ADMIN)
                    .bind(&info.name)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                // The signing keys go with the domain, including the table
                // nodes of the previous version still read.
                for table in ["dkim_signing_key", "dkim_key"] {
                    let sql = format!("DELETE FROM {table} WHERE domain = $1");
                    sqlx::query(sqlx::AssertSqlSafe(sql))
                        .bind(&info.name)
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                }
                sqlx::query("DELETE FROM domain WHERE name = $1")
                    .bind(&info.name)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                Ok(())
            }

            async fn insert_grants(
                conn: &mut Conn,
                account: AccountId,
                grants: &[rp_store::Grant],
            ) -> Result<()> {
                for grant in grants {
                    sqlx::query(
                        "INSERT INTO role_grant (account_id, role, scope, created_at) \
                         VALUES ($1, $2, $3, $4) ON CONFLICT (account_id, role, scope) DO NOTHING",
                    )
                    .bind(account.to_string())
                    .bind(&grant.role)
                    .bind(normalize_address(&grant.scope))
                    .bind(now())
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                }
                Ok(())
            }

            fn quota_value(quota: Option<u64>) -> Option<i64> {
                quota.map(|q| i64::try_from(q).unwrap_or(i64::MAX))
            }

            pub async fn create_account_with(
                conn: &mut Conn,
                new: rp_store::NewAccount,
            ) -> Result<Account> {
                let account = create_account(conn, new.org, new.address, new.display_name).await?;
                set_credential(conn, account.id, "password".into(), new.password_hash).await?;
                if new.quota_bytes.is_some() {
                    sqlx::query("UPDATE account SET quota_bytes = $1 WHERE id = $2")
                        .bind(quota_value(new.quota_bytes))
                        .bind(account.id.to_string())
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                }
                insert_grants(conn, account.id, &new.grants).await?;
                Ok(account)
            }

            const ACCOUNT_COLUMNS: &str = "a.id, a.org_id, a.login, a.display_name, a.disabled, \
                a.quota_bytes, a.quota_used, a.created_at, a.last_login_at";

            fn account_info_from(row: &$row) -> Result<rp_store::AccountInfo> {
                Ok(rp_store::AccountInfo {
                    account: account_from(row)?,
                    disabled: row.try_get::<i64, _>("disabled").map_err(map_err)? != 0,
                    quota_bytes: row
                        .try_get::<Option<i64>, _>("quota_bytes")
                        .map_err(map_err)?
                        .map(|q| q.max(0) as u64),
                    used_bytes: row.try_get::<i64, _>("quota_used").map_err(map_err)?.max(0)
                        as u64,
                    aliases: Vec::new(),
                    grants: Vec::new(),
                    created_at: row.try_get("created_at").map_err(map_err)?,
                    last_login_at: row.try_get("last_login_at").map_err(map_err)?,
                })
            }

            /// Fills in aliases and grants with one query each.
            async fn decorate(conn: &mut Conn, infos: &mut [rp_store::AccountInfo]) -> Result<()> {
                if infos.is_empty() {
                    return Ok(());
                }
                let mut args = Args::default();
                let list: Vec<String> = infos
                    .iter()
                    .map(|i| args.push(i.account.id.to_string()))
                    .collect();
                let list = list.join(", ");
                let addresses = fetch_dynamic(
                    conn,
                    format!(
                        "SELECT account_id, address FROM address \
                         WHERE account_id IN ({list}) ORDER BY address"
                    ),
                    &args,
                )
                .await?;
                let grants = fetch_dynamic(
                    conn,
                    format!(
                        "SELECT account_id, role, scope FROM role_grant \
                         WHERE account_id IN ({list}) ORDER BY role, scope"
                    ),
                    &args,
                )
                .await?;
                let mut by_id = std::collections::HashMap::new();
                for (i, info) in infos.iter().enumerate() {
                    by_id.insert(info.account.id.to_string(), i);
                }
                for row in &addresses {
                    let owner: String = row.try_get("account_id").map_err(map_err)?;
                    let address: String = row.try_get("address").map_err(map_err)?;
                    if let Some(&i) = by_id.get(&owner)
                        && address != infos[i].account.login
                    {
                        infos[i].aliases.push(address);
                    }
                }
                for row in &grants {
                    let owner: String = row.try_get("account_id").map_err(map_err)?;
                    if let Some(&i) = by_id.get(&owner) {
                        infos[i].grants.push(rp_store::Grant {
                            role: row.try_get("role").map_err(map_err)?,
                            scope: row.try_get("scope").map_err(map_err)?,
                        });
                    }
                }
                Ok(())
            }

            pub async fn account_info(
                conn: &mut Conn,
                account: AccountId,
            ) -> Result<Option<rp_store::AccountInfo>> {
                let sql = format!("SELECT {ACCOUNT_COLUMNS} FROM account a WHERE a.id = $1");
                let Some(row) = sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(account.to_string())
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(map_err)?
                else {
                    return Ok(None);
                };
                let mut infos = [account_info_from(&row)?];
                decorate(conn, &mut infos).await?;
                let [info] = infos;
                Ok(Some(info))
            }

            pub async fn list_accounts(
                conn: &mut Conn,
                query: rp_store::ListQuery,
            ) -> Result<rp_store::Page<rp_store::AccountInfo>> {
                let mut args = Args::default();
                let mut conditions = Vec::new();
                if let Some(domains) = &query.domains {
                    conditions.push(in_domains(&mut args, "a.login", domains));
                }
                if let Some(q) = query.q.as_deref().filter(|q| !q.is_empty()) {
                    let p = args.push(like_pattern(q));
                    conditions.push(format!(
                        "(LOWER(a.login) LIKE {p} ESCAPE '\\' \
                         OR LOWER(a.display_name) LIKE {p} ESCAPE '\\')"
                    ));
                }
                let (rows, more, total) = page_of(
                    conn,
                    ACCOUNT_COLUMNS,
                    "account a",
                    "a.login",
                    conditions,
                    args,
                    &query,
                )
                .await?;
                let mut items = rows
                    .iter()
                    .map(account_info_from)
                    .collect::<Result<Vec<_>>>()?;
                decorate(conn, &mut items).await?;
                let next = items.last().filter(|_| more).map(|i| i.account.login.clone());
                Ok(rp_store::Page { items, next, total })
            }

            /// Serializes changes that could remove the last server_admin.
            async fn lock_admins(conn: &mut Conn) -> Result<()> {
                sqlx::query("UPDATE admin_lock SET id = id WHERE id = 1")
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                Ok(())
            }

            async fn is_active_server_admin(conn: &mut Conn, account: AccountId) -> Result<bool> {
                let n: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM role_grant g JOIN account a ON a.id = g.account_id \
                     WHERE g.account_id = $1 AND g.role = $2 AND a.disabled = 0",
                )
                .bind(account.to_string())
                .bind(rp_store::ROLE_SERVER_ADMIN)
                .fetch_one(&mut *conn)
                .await
                .map_err(map_err)?;
                Ok(n > 0)
            }

            /// Fails if the transaction took away the last active
            /// server_admin: `was_admin` is whether `account` was one.
            async fn keep_a_server_admin(
                conn: &mut Conn,
                account: AccountId,
                was_admin: bool,
            ) -> Result<()> {
                if !was_admin || is_active_server_admin(conn, account).await? {
                    return Ok(());
                }
                let left: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM role_grant g JOIN account a ON a.id = g.account_id \
                     WHERE g.role = $1 AND a.disabled = 0",
                )
                .bind(rp_store::ROLE_SERVER_ADMIN)
                .fetch_one(&mut *conn)
                .await
                .map_err(map_err)?;
                if left == 0 {
                    return Err(StoreError::Conflict(rp_store::CONFLICT_LAST_SERVER_ADMIN));
                }
                Ok(())
            }

            pub async fn update_account(
                conn: &mut Conn,
                account: AccountId,
                update: rp_store::AccountUpdate,
            ) -> Result<()> {
                lock_admins(conn).await?;
                let exists: Option<i64> =
                    sqlx::query_scalar("SELECT disabled FROM account WHERE id = $1")
                        .bind(account.to_string())
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(map_err)?;
                if exists.is_none() {
                    return Err(StoreError::NotFound("account"));
                }
                let was_admin = is_active_server_admin(conn, account).await?;

                if let Some(name) = &update.display_name {
                    sqlx::query("UPDATE account SET display_name = $1 WHERE id = $2")
                        .bind(name)
                        .bind(account.to_string())
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                }
                if let Some(disabled) = update.disabled {
                    sqlx::query("UPDATE account SET disabled = $1 WHERE id = $2")
                        .bind(i64::from(disabled))
                        .bind(account.to_string())
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                }
                if let Some(quota) = update.quota_bytes {
                    sqlx::query("UPDATE account SET quota_bytes = $1 WHERE id = $2")
                        .bind(quota_value(quota))
                        .bind(account.to_string())
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                }
                if let Some(hash) = &update.password_hash {
                    set_credential(conn, account, "password".into(), hash.clone()).await?;
                }
                if let Some(grants) = &update.grants {
                    sqlx::query("DELETE FROM role_grant WHERE account_id = $1")
                        .bind(account.to_string())
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                    insert_grants(conn, account, grants).await?;
                }

                if update.disabled == Some(true) {
                    sqlx::query("DELETE FROM web_session WHERE account_id = $1")
                        .bind(account.to_string())
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                } else if update.password_hash.is_some() {
                    sqlx::query(
                        "DELETE FROM web_session WHERE account_id = $1 AND token_hash <> $2",
                    )
                    .bind(account.to_string())
                    .bind(update.keep_session.unwrap_or_default())
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                }
                keep_a_server_admin(conn, account, was_admin).await
            }

            pub async fn delete_account(conn: &mut Conn, account: AccountId) -> Result<()> {
                lock_admins(conn).await?;
                let exists: Option<String> =
                    sqlx::query_scalar("SELECT id FROM account WHERE id = $1")
                        .bind(account.to_string())
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(map_err)?;
                if exists.is_none() {
                    return Err(StoreError::NotFound("account"));
                }
                let was_admin = is_active_server_admin(conn, account).await?;

                // As on expunge, blobs are only marked: a backup may still
                // need them, so collection waits out a grace period.
                let blobs = sqlx::query(
                    "SELECT org_id, blob_hash, COUNT(*) AS n FROM email \
                     WHERE account_id = $1 GROUP BY org_id, blob_hash",
                )
                .bind(account.to_string())
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?;
                for row in &blobs {
                    let org: String = row.try_get("org_id").map_err(map_err)?;
                    let hash: String = row.try_get("blob_hash").map_err(map_err)?;
                    let n: i64 = row.try_get("n").map_err(map_err)?;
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
                    .map_err(map_err)?;
                }

                // Uploads hold no reference count; like upload expiry, mark
                // bytes nothing else uses for collection.
                sqlx::query(
                    "UPDATE blob SET gc_after = $1 WHERE refs <= 0 AND gc_after IS NULL \
                     AND (org_id, hash) IN \
                     (SELECT org_id, blob_hash FROM upload WHERE account_id = $2)",
                )
                .bind(now())
                .bind(account.to_string())
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;

                // Queued outbound mail goes too: a deleted account sends
                // nothing more. Unfinished messages still hold a blob
                // reference each; finished ones released theirs already.
                let queued = sqlx::query(
                    "SELECT org_id, blob_hash, COUNT(*) AS n FROM queue_message \
                     WHERE account_id = $1 AND done_at IS NULL GROUP BY org_id, blob_hash",
                )
                .bind(account.to_string())
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?;
                for row in &queued {
                    let org: String = row.try_get("org_id").map_err(map_err)?;
                    let hash: String = row.try_get("blob_hash").map_err(map_err)?;
                    let n: i64 = row.try_get("n").map_err(map_err)?;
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
                    .map_err(map_err)?;
                }
                for table in ["delivery_event", "queue_rcpt"] {
                    let sql = format!(
                        "DELETE FROM {table} WHERE message_id IN \
                         (SELECT id FROM queue_message WHERE account_id = $1)"
                    );
                    sqlx::query(sqlx::AssertSqlSafe(sql))
                        .bind(account.to_string())
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                }

                // Every table with a foreign key to `account` must be here,
                // and tables keyed by account without one (queue_message).
                for table in [
                    "queue_message",
                    "upload",
                    "mail_identity",
                    "email_submission",
                    "email_keyword",
                    "mailbox_message",
                    "mailbox_tombstone",
                    "email",
                    "mailbox",
                    "change_log",
                    "account_state",
                    "credential",
                    "web_session",
                    "role_grant",
                    "address",
                ] {
                    let sql = format!("DELETE FROM {table} WHERE account_id = $1");
                    sqlx::query(sqlx::AssertSqlSafe(sql))
                        .bind(account.to_string())
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                }
                sqlx::query("DELETE FROM account WHERE id = $1")
                    .bind(account.to_string())
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                keep_a_server_admin(conn, account, was_admin).await
            }

            pub async fn list_aliases(
                conn: &mut Conn,
                query: rp_store::ListQuery,
            ) -> Result<rp_store::Page<rp_store::AliasInfo>> {
                let mut args = Args::default();
                let mut conditions = vec!["x.address <> a.login".to_owned()];
                if let Some(domains) = &query.domains {
                    conditions.push(in_domains(&mut args, "x.address", domains));
                }
                if let Some(q) = query.q.as_deref().filter(|q| !q.is_empty()) {
                    let p = args.push(like_pattern(q));
                    conditions.push(format!(
                        "(LOWER(x.address) LIKE {p} ESCAPE '\\' \
                         OR LOWER(a.login) LIKE {p} ESCAPE '\\')"
                    ));
                }
                let (rows, more, total) = page_of(
                    conn,
                    "x.address, a.id, a.login",
                    "address x JOIN account a ON a.id = x.account_id",
                    "x.address",
                    conditions,
                    args,
                    &query,
                )
                .await?;
                let items = rows
                    .iter()
                    .map(|row| {
                        Ok(rp_store::AliasInfo {
                            address: row.try_get("address").map_err(map_err)?,
                            account_id: row
                                .try_get::<String, _>("id")
                                .map_err(map_err)?
                                .parse()
                                .map_err(id_err)?,
                            account_login: row.try_get("login").map_err(map_err)?,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                let next = items.last().filter(|_| more).map(|i| i.address.clone());
                Ok(rp_store::Page { items, next, total })
            }

            pub async fn delete_alias(conn: &mut Conn, address: String) -> Result<()> {
                let address = normalize_address(&address);
                let login: Option<String> = sqlx::query_scalar(
                    "SELECT a.login FROM address x JOIN account a ON a.id = x.account_id \
                     WHERE x.address = $1",
                )
                .bind(&address)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?;
                match login {
                    None => Err(StoreError::NotFound("address")),
                    Some(login) if login == address => {
                        Err(StoreError::Conflict(rp_store::CONFLICT_PRIMARY_ADDRESS))
                    }
                    Some(_) => {
                        sqlx::query("DELETE FROM address WHERE address = $1")
                            .bind(&address)
                            .execute(&mut *conn)
                            .await
                            .map_err(map_err)?;
                        Ok(())
                    }
                }
            }

            pub async fn grants(
                conn: &mut Conn,
                account: AccountId,
            ) -> Result<Vec<rp_store::Grant>> {
                sqlx::query(
                    "SELECT role, scope FROM role_grant WHERE account_id = $1 \
                     ORDER BY role, scope",
                )
                .bind(account.to_string())
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?
                .iter()
                .map(|row| {
                    Ok(rp_store::Grant {
                        role: row.try_get("role").map_err(map_err)?,
                        scope: row.try_get("scope").map_err(map_err)?,
                    })
                })
                .collect()
            }

            /// Whether the account is disabled, and when it last logged in.
            pub async fn login_status(
                conn: &mut Conn,
                account: AccountId,
            ) -> Result<Option<(bool, Option<i64>)>> {
                sqlx::query("SELECT disabled, last_login_at FROM account WHERE id = $1")
                    .bind(account.to_string())
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(map_err)?
                    .map(|row| {
                        let disabled = row.try_get::<i64, _>("disabled").map_err(map_err)? != 0;
                        Ok((disabled, row.try_get("last_login_at").map_err(map_err)?))
                    })
                    .transpose()
            }

            /// Never moves `last_login_at` backwards.
            pub async fn touch_login(conn: &mut Conn, account: AccountId, now: i64) -> Result<()> {
                sqlx::query(
                    "UPDATE account SET last_login_at = $1 \
                     WHERE id = $2 AND (last_login_at IS NULL OR last_login_at < $1)",
                )
                .bind(now)
                .bind(account.to_string())
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                Ok(())
            }

            pub async fn totals(
                conn: &mut Conn,
                domains: Option<Vec<String>>,
            ) -> Result<rp_store::Totals> {
                // Each statement gets exactly the binds it names.
                let (mut domain_args, mut account_args) = (Args::default(), Args::default());
                let (domain_filter, account_filter) = match &domains {
                    None => (String::new(), String::new()),
                    Some(list) => {
                        let parts: Vec<String> = list
                            .iter()
                            .map(|d| format!("name = {}", domain_args.push(normalize_address(d))))
                            .collect();
                        let domain_filter = if parts.is_empty() {
                            " WHERE 1 = 0".to_owned()
                        } else {
                            format!(" WHERE {}", parts.join(" OR "))
                        };
                        let account_filter =
                            format!(" WHERE {}", in_domains(&mut account_args, "a.login", list));
                        (domain_filter, account_filter)
                    }
                };
                let domains = count_dynamic(
                    conn,
                    format!("SELECT COUNT(*) FROM domain{domain_filter}"),
                    &domain_args,
                )
                .await?;
                let users = count_dynamic(
                    conn,
                    format!("SELECT COUNT(*) FROM account a{account_filter}"),
                    &account_args,
                )
                .await?;
                let storage_bytes = count_dynamic(
                    conn,
                    format!(
                        "SELECT CAST(COALESCE(SUM(a.quota_used), 0) AS BIGINT) \
                         FROM account a{account_filter}"
                    ),
                    &account_args,
                )
                .await?;
                let messages = count_dynamic(
                    conn,
                    format!(
                        "SELECT COUNT(*) FROM email e JOIN account a ON a.id = e.account_id\
                         {account_filter}"
                    ),
                    &account_args,
                )
                .await?;
                Ok(rp_store::Totals {
                    domains,
                    users,
                    messages,
                    storage_bytes,
                })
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
                     change_seq, quota_used, created_at) VALUES ($1, $2, $3, $4, 0, 0, 0, $5)",
                )
                .bind(id.to_string())
                .bind(org.to_string())
                .bind(&login)
                .bind(&display_name)
                .bind(now())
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
                // Disabling deletes sessions; the check covers a login that
                // raced with it.
                sqlx::query(
                    "SELECT a.id, a.org_id, a.login, a.display_name, s.last_seen_at \
                     FROM web_session s JOIN account a ON a.id = s.account_id \
                     WHERE s.token_hash = $1 AND s.expires_at > $2 AND s.last_seen_at > $3 \
                     AND a.disabled = 0",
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
                    "SELECT id, parent_id, name, role, uidvalidity, uid_next, highest_modseq, \
                     total, unseen, subscribed FROM mailbox WHERE account_id = $1 ORDER BY id",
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
                    "SELECT id, parent_id, name, role, uidvalidity, uid_next, highest_modseq, \
                     total, unseen, subscribed FROM mailbox WHERE account_id = $1 AND name = $2",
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
                let mut rows = sqlx::query(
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
                .collect::<Result<Vec<_>>>()?;
                fill_keywords(conn, account, mailbox, &mut rows).await?;
                Ok(rows)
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
            ) -> Result<Option<rp_store::EmailRecord>> {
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
                    Ok(rp_store::InMailbox {
                        mailbox_id: m.try_get("mailbox_id").map_err(map_err)?,
                        uid: m.try_get::<i64, _>("uid").map_err(map_err)? as u32,
                        deleted: m.try_get::<i64, _>("deleted").map_err(map_err)? != 0,
                    })
                })
                .collect::<Result<_>>()?;
                Ok(Some(rp_store::EmailRecord {
                    id: email,
                    blob_hash: BlobHash(row.try_get("blob_hash").map_err(map_err)?),
                    size: row.try_get::<i64, _>("size").map_err(map_err)? as u64,
                    internal_date: row.try_get("internal_date").map_err(map_err)?,
                    sys_flags: row.try_get("sys_flags").map_err(map_err)?,
                    keywords: email_keywords(conn, account, email).await?,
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
                let FlagChange {
                    op,
                    sys_flags,
                    deleted,
                } = change;
                apply_flags(conn, account, mailbox, uids, op, sys_flags, deleted, None).await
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

            fn refused(why: Refusal) -> StoreError {
                StoreError::Refused(why)
            }

            /// One more sequence number, for changes whose size is only known
            /// as they happen. The first reservation already holds the account
            /// row lock, so these stay in commit order too. Logs of one kind
            /// must use increasing numbers, or `account_state` would go back.
            async fn next_seq(conn: &mut Conn, account: AccountId) -> Result<Seq> {
                reserve(conn, account, 1).await
            }

            pub async fn update_flags(
                conn: &mut Conn,
                account: AccountId,
                mailbox: MailboxId,
                uids: Vec<Uid>,
                change: FlagUpdate,
            ) -> Result<Vec<MessageRow>> {
                let FlagUpdate {
                    op,
                    sys_flags,
                    deleted,
                    keywords,
                } = change;
                apply_flags(
                    conn,
                    account,
                    mailbox,
                    uids,
                    op,
                    sys_flags,
                    deleted,
                    Some(keywords),
                )
                .await
            }

            fn merge_keywords(current: &[String], given: &[String], op: FlagOp) -> Vec<String> {
                let mut set: std::collections::BTreeSet<String> = match op {
                    FlagOp::Replace => std::collections::BTreeSet::new(),
                    FlagOp::Add | FlagOp::Remove => current.iter().cloned().collect(),
                };
                for keyword in given {
                    if op == FlagOp::Remove {
                        set.remove(keyword);
                    } else {
                        set.insert(keyword.clone());
                    }
                }
                set.into_iter().collect()
            }

            fn sorted_keywords(mut keywords: Vec<String>) -> Vec<String> {
                keywords.sort();
                keywords.dedup();
                keywords
            }

            async fn write_keywords(
                conn: &mut Conn,
                account: AccountId,
                email: EmailId,
                keywords: &[String],
            ) -> Result<()> {
                sqlx::query("DELETE FROM email_keyword WHERE account_id = $1 AND email_id = $2")
                    .bind(account.to_string())
                    .bind(email)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                for keyword in keywords {
                    sqlx::query(
                        "INSERT INTO email_keyword (account_id, email_id, keyword) \
                         VALUES ($1, $2, $3)",
                    )
                    .bind(account.to_string())
                    .bind(email)
                    .bind(keyword)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                }
                Ok(())
            }

            /// Writes the email's system flags. Flags live on the email, so
            /// every mailbox holding it sees a new modseq; `seen_delta` is
            /// what each of those mailboxes adds to its unseen count.
            async fn set_email_flags(
                conn: &mut Conn,
                account: AccountId,
                email: EmailId,
                sys_flags: i64,
                seen_delta: i64,
                seq: Seq,
            ) -> Result<()> {
                sqlx::query("UPDATE email SET sys_flags = $1 WHERE account_id = $2 AND id = $3")
                    .bind(sys_flags)
                    .bind(account.to_string())
                    .bind(email)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                sqlx::query(
                    "UPDATE mailbox_message SET modseq = $1 \
                     WHERE account_id = $2 AND email_id = $3",
                )
                .bind(seq)
                .bind(account.to_string())
                .bind(email)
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
                .bind(email)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                Ok(())
            }

            fn seen_of(sys_flags: i64) -> i64 {
                i64::from(sys_flags & flags::SEEN != 0)
            }

            /// Applies a flag change to messages of one mailbox. `keywords`
            /// of `None` leaves user keywords alone.
            #[allow(clippy::too_many_arguments)]
            async fn apply_flags(
                conn: &mut Conn,
                account: AccountId,
                mailbox: MailboxId,
                uids: Vec<Uid>,
                op: FlagOp,
                sys: i64,
                deleted_flag: bool,
                keywords: Option<Vec<String>>,
            ) -> Result<Vec<MessageRow>> {
                let mut changes = Vec::new();
                for uid in uids {
                    let Some(mut row) = message_by_uid(conn, account, mailbox, uid).await? else {
                        continue;
                    };
                    row.keywords = email_keywords(conn, account, row.email_id).await?;
                    let (sys_flags, deleted) = match op {
                        FlagOp::Add => (row.sys_flags | sys, row.deleted || deleted_flag),
                        FlagOp::Remove => (row.sys_flags & !sys, row.deleted && !deleted_flag),
                        FlagOp::Replace => (sys, deleted_flag),
                    };
                    let new_keywords = match &keywords {
                        None => row.keywords.clone(),
                        Some(given) => merge_keywords(&row.keywords, given, op),
                    };
                    if new_keywords.len() > MAX_KEYWORDS {
                        return Err(refused(Refusal::TooManyKeywords));
                    }
                    if sys_flags != row.sys_flags
                        || deleted != row.deleted
                        || new_keywords != row.keywords
                    {
                        changes.push((row, sys_flags, deleted, new_keywords));
                    }
                }
                if changes.is_empty() {
                    return Ok(Vec::new());
                }

                let mut seq = reserve(conn, account, changes.len() as i64).await?;
                let mut result = Vec::with_capacity(changes.len());
                for (row, sys_flags, deleted, keywords) in changes {
                    let keywords_changed = keywords != row.keywords;
                    if keywords_changed {
                        write_keywords(conn, account, row.email_id, &keywords).await?;
                    }
                    if sys_flags != row.sys_flags || keywords_changed {
                        let seen_delta = seen_of(row.sys_flags) - seen_of(sys_flags);
                        set_email_flags(conn, account, row.email_id, sys_flags, seen_delta, seq)
                            .await?;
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
                        keywords,
                        ..row
                    });
                    seq += 1;
                }
                Ok(result)
            }

            async fn mailbox_row(
                conn: &mut Conn,
                account: AccountId,
                mailbox: MailboxId,
            ) -> Result<Option<Mailbox>> {
                sqlx::query(
                    "SELECT id, parent_id, name, role, uidvalidity, uid_next, highest_modseq, \
                     total, unseen, subscribed FROM mailbox WHERE account_id = $1 AND id = $2",
                )
                .bind(account.to_string())
                .bind(mailbox)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?
                .map(|row| mailbox_from(&row))
                .transpose()
            }

            /// The UID of `email` in `mailbox`, if it is there.
            async fn uid_in(
                conn: &mut Conn,
                account: AccountId,
                mailbox: MailboxId,
                email: EmailId,
            ) -> Result<Option<Uid>> {
                let uid: Option<i64> = sqlx::query_scalar(
                    "SELECT uid FROM mailbox_message \
                     WHERE account_id = $1 AND mailbox_id = $2 AND email_id = $3",
                )
                .bind(account.to_string())
                .bind(mailbox)
                .bind(email)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?;
                Ok(uid.map(|uid| uid as u32))
            }

            /// Puts an email in a mailbox under the next UID.
            async fn add_placement(
                conn: &mut Conn,
                account: AccountId,
                mailbox: MailboxId,
                email: EmailId,
                deleted: bool,
                seen: i64,
                seq: Seq,
            ) -> Result<Uid> {
                let uid: i64 = sqlx::query_scalar(
                    "UPDATE mailbox SET uid_next = uid_next + 1, highest_modseq = $1, \
                     total = total + 1, unseen = unseen + $2 \
                     WHERE account_id = $3 AND id = $4 RETURNING uid_next - 1",
                )
                .bind(seq)
                .bind(1 - seen)
                .bind(account.to_string())
                .bind(mailbox)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?
                .ok_or(refused(Refusal::NoMailbox))?;
                sqlx::query(
                    "INSERT INTO mailbox_message (account_id, mailbox_id, uid, email_id, modseq, \
                     deleted) VALUES ($1, $2, $3, $4, $5, $6)",
                )
                .bind(account.to_string())
                .bind(mailbox)
                .bind(uid)
                .bind(email)
                .bind(seq)
                .bind(i64::from(deleted))
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                Ok(uid as u32)
            }

            /// Takes a message out of a mailbox, leaving a tombstone. The
            /// email itself is left for [`release_email`].
            async fn remove_placement(
                conn: &mut Conn,
                account: AccountId,
                mailbox: MailboxId,
                uid: Uid,
                seen: i64,
                seq: Seq,
            ) -> Result<()> {
                sqlx::query(
                    "DELETE FROM mailbox_message \
                     WHERE account_id = $1 AND mailbox_id = $2 AND uid = $3",
                )
                .bind(account.to_string())
                .bind(mailbox)
                .bind(uid as i64)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                sqlx::query(
                    "INSERT INTO mailbox_tombstone (account_id, mailbox_id, uid, modseq) \
                     VALUES ($1, $2, $3, $4)",
                )
                .bind(account.to_string())
                .bind(mailbox)
                .bind(uid as i64)
                .bind(seq)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                sqlx::query(
                    "UPDATE mailbox SET total = total - 1, unseen = unseen - $1, \
                     highest_modseq = $2 WHERE account_id = $3 AND id = $4",
                )
                .bind(1 - seen)
                .bind(seq)
                .bind(account.to_string())
                .bind(mailbox)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                Ok(())
            }

            /// Deletes an email and gives back its blob reference and quota.
            async fn drop_email(
                conn: &mut Conn,
                account: AccountId,
                email: EmailId,
                seq: Seq,
            ) -> Result<()> {
                let Some(row) = sqlx::query(
                    "DELETE FROM email WHERE account_id = $1 AND id = $2 \
                     RETURNING org_id, blob_hash, size",
                )
                .bind(account.to_string())
                .bind(email)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?
                else {
                    return Ok(());
                };
                let org: String = row.try_get("org_id").map_err(map_err)?;
                let hash: String = row.try_get("blob_hash").map_err(map_err)?;
                let size: i64 = row.try_get("size").map_err(map_err)?;
                sqlx::query("DELETE FROM email_keyword WHERE account_id = $1 AND email_id = $2")
                    .bind(account.to_string())
                    .bind(email)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                // As in expunge: the blob is only marked, for backups.
                sqlx::query(
                    "UPDATE blob SET refs = refs - 1, gc_after = CASE \
                     WHEN refs - 1 <= 0 THEN $1 ELSE gc_after END \
                     WHERE org_id = $2 AND hash = $3",
                )
                .bind(now())
                .bind(org)
                .bind(hash)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                sqlx::query("UPDATE account SET quota_used = quota_used - $1 WHERE id = $2")
                    .bind(size)
                    .bind(account.to_string())
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                log_change(conn, account, seq, "email", email, "d").await
            }

            /// After an email left a mailbox: deletes it if no mailbox holds it
            /// any more, else logs that its mailboxes changed.
            async fn release_email(
                conn: &mut Conn,
                account: AccountId,
                email: EmailId,
                seq: Seq,
            ) -> Result<()> {
                let remaining: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM mailbox_message WHERE account_id = $1 AND email_id = $2",
                )
                .bind(account.to_string())
                .bind(email)
                .fetch_one(&mut *conn)
                .await
                .map_err(map_err)?;
                if remaining == 0 {
                    drop_email(conn, account, email, seq).await
                } else {
                    log_change(conn, account, seq, "email", email, "u").await
                }
            }

            /// A new email with the content, flags and keywords of `source`.
            async fn clone_email(
                conn: &mut Conn,
                account: AccountId,
                source: EmailId,
                id: EmailId,
            ) -> Result<()> {
                let row = sqlx::query(
                    "SELECT org_id, blob_hash, size FROM email WHERE account_id = $1 AND id = $2",
                )
                .bind(account.to_string())
                .bind(source)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?
                .ok_or(StoreError::NotFound("email"))?;
                let org: String = row.try_get("org_id").map_err(map_err)?;
                let hash: String = row.try_get("blob_hash").map_err(map_err)?;
                let size: i64 = row.try_get("size").map_err(map_err)?;
                sqlx::query(
                    "INSERT INTO email (account_id, id, org_id, blob_hash, thread_id, \
                     internal_date, size, sys_flags, meta) \
                     SELECT account_id, $1, org_id, blob_hash, $1, internal_date, size, \
                     sys_flags, meta FROM email WHERE account_id = $2 AND id = $3",
                )
                .bind(id)
                .bind(account.to_string())
                .bind(source)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                sqlx::query(
                    "INSERT INTO email_keyword (account_id, email_id, keyword) \
                     SELECT account_id, $1, keyword FROM email_keyword \
                     WHERE account_id = $2 AND email_id = $3",
                )
                .bind(id)
                .bind(account.to_string())
                .bind(source)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                sqlx::query("UPDATE blob SET refs = refs + 1 WHERE org_id = $1 AND hash = $2")
                    .bind(org)
                    .bind(hash)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                sqlx::query("UPDATE account SET quota_used = quota_used + $1 WHERE id = $2")
                    .bind(size)
                    .bind(account.to_string())
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                log_change(conn, account, id, "email", id, "c").await
            }

            /// Logs a count change for each mailbox, once, in id order.
            async fn log_mailboxes(
                conn: &mut Conn,
                account: AccountId,
                mut mailboxes: Vec<MailboxId>,
            ) -> Result<()> {
                mailboxes.sort_unstable();
                mailboxes.dedup();
                for mailbox in mailboxes {
                    let seq = next_seq(conn, account).await?;
                    log_change(conn, account, seq, "mailbox", mailbox, "u").await?;
                }
                Ok(())
            }

            pub async fn copy_messages(
                conn: &mut Conn,
                account: AccountId,
                from: MailboxId,
                uids: Vec<Uid>,
                to: MailboxId,
            ) -> Result<Vec<(Uid, Uid)>> {
                if mailbox_row(conn, account, to).await?.is_none() {
                    return Err(refused(Refusal::NoMailbox));
                }
                let mut pairs = Vec::with_capacity(uids.len());
                for uid in uids {
                    let Some(row) = message_by_uid(conn, account, from, uid).await? else {
                        continue;
                    };
                    // An email is in a mailbox at most once, so a second copy
                    // into the same place has to be an email of its own.
                    let email = if uid_in(conn, account, to, row.email_id).await?.is_some() {
                        let id = next_seq(conn, account).await?;
                        clone_email(conn, account, row.email_id, id).await?;
                        id
                    } else {
                        row.email_id
                    };
                    let seq = next_seq(conn, account).await?;
                    let seen = seen_of(row.sys_flags);
                    let new_uid =
                        add_placement(conn, account, to, email, row.deleted, seen, seq).await?;
                    if email == row.email_id {
                        log_change(conn, account, seq, "email", email, "u").await?;
                    }
                    pairs.push((uid, new_uid));
                }
                if !pairs.is_empty() {
                    log_mailboxes(conn, account, vec![to]).await?;
                }
                Ok(pairs)
            }

            pub async fn move_messages(
                conn: &mut Conn,
                account: AccountId,
                from: MailboxId,
                uids: Vec<Uid>,
                to: MailboxId,
            ) -> Result<Vec<(Uid, Uid)>> {
                if mailbox_row(conn, account, to).await?.is_none() {
                    return Err(refused(Refusal::NoMailbox));
                }
                let mut pairs = Vec::with_capacity(uids.len());
                for uid in uids {
                    let Some(row) = message_by_uid(conn, account, from, uid).await? else {
                        continue;
                    };
                    let seq = next_seq(conn, account).await?;
                    let seen = seen_of(row.sys_flags);
                    remove_placement(conn, account, from, uid, seen, seq).await?;
                    let new_uid = match uid_in(conn, account, to, row.email_id).await? {
                        Some(existing) => existing,
                        None => {
                            add_placement(conn, account, to, row.email_id, row.deleted, seen, seq)
                                .await?
                        }
                    };
                    log_change(conn, account, seq, "email", row.email_id, "u").await?;
                    pairs.push((uid, new_uid));
                }
                if !pairs.is_empty() {
                    log_mailboxes(conn, account, vec![from, to]).await?;
                }
                Ok(pairs)
            }

            pub async fn update_email(
                conn: &mut Conn,
                account: AccountId,
                id: EmailId,
                change: EmailChange,
            ) -> Result<bool> {
                let current = self::email(conn, account, id)
                    .await?
                    .ok_or(StoreError::NotFound("email"))?;
                let (sys_flags, keywords) = match change.keywords {
                    Some(set) => (set.sys_flags, sorted_keywords(set.keywords)),
                    None => (current.sys_flags, current.keywords.clone()),
                };
                if keywords.len() > MAX_KEYWORDS {
                    return Err(refused(Refusal::TooManyKeywords));
                }
                let held: Vec<MailboxId> =
                    current.mailboxes.iter().map(|m| m.mailbox_id).collect();
                let wanted = match change.mailboxes {
                    Some(mut ids) => {
                        ids.sort_unstable();
                        ids.dedup();
                        ids
                    }
                    None => held.clone(),
                };
                if wanted.is_empty() {
                    return Err(refused(Refusal::NoMailboxes));
                }
                let flags_changed = sys_flags != current.sys_flags || keywords != current.keywords;
                let removed: Vec<_> = current
                    .mailboxes
                    .iter()
                    .filter(|m| !wanted.contains(&m.mailbox_id))
                    .collect();
                let added: Vec<MailboxId> =
                    wanted.iter().filter(|m| !held.contains(m)).copied().collect();
                if !flags_changed && removed.is_empty() && added.is_empty() {
                    return Ok(false);
                }

                let seq = next_seq(conn, account).await?;
                for mailbox in &added {
                    if mailbox_row(conn, account, *mailbox).await?.is_none() {
                        return Err(refused(Refusal::NoMailbox));
                    }
                }
                let (old_seen, new_seen) = (seen_of(current.sys_flags), seen_of(sys_flags));
                // Removals count the old flags and additions the new ones, so
                // every mailbox's unseen count stays exact.
                for placement in &removed {
                    remove_placement(
                        conn,
                        account,
                        placement.mailbox_id,
                        placement.uid,
                        old_seen,
                        seq,
                    )
                    .await?;
                }
                if keywords != current.keywords {
                    write_keywords(conn, account, id, &keywords).await?;
                }
                if flags_changed {
                    set_email_flags(conn, account, id, sys_flags, old_seen - new_seen, seq)
                        .await?;
                }
                for mailbox in &added {
                    add_placement(conn, account, *mailbox, id, false, new_seen, seq).await?;
                }
                log_change(conn, account, seq, "email", id, "u").await?;

                let mut touched: Vec<MailboxId> = removed.iter().map(|m| m.mailbox_id).collect();
                touched.extend(&added);
                if old_seen != new_seen {
                    touched.extend(&wanted);
                }
                log_mailboxes(conn, account, touched).await?;
                Ok(true)
            }

            pub async fn destroy_emails(
                conn: &mut Conn,
                account: AccountId,
                emails: Vec<EmailId>,
            ) -> Result<Vec<EmailId>> {
                let mut destroyed = Vec::with_capacity(emails.len());
                let mut touched = Vec::new();
                for id in emails {
                    let Some(current) = self::email(conn, account, id).await? else {
                        continue;
                    };
                    let seq = next_seq(conn, account).await?;
                    let seen = seen_of(current.sys_flags);
                    for placement in &current.mailboxes {
                        remove_placement(
                            conn,
                            account,
                            placement.mailbox_id,
                            placement.uid,
                            seen,
                            seq,
                        )
                        .await?;
                        touched.push(placement.mailbox_id);
                    }
                    drop_email(conn, account, id, seq).await?;
                    destroyed.push(id);
                }
                log_mailboxes(conn, account, touched).await?;
                Ok(destroyed)
            }

            fn check_mailbox_name(name: &str) -> Result<()> {
                if name.is_empty() || name.contains(DELIMITER) || name.chars().any(char::is_control)
                {
                    return Err(refused(Refusal::InvalidName));
                }
                Ok(())
            }

            /// UIDVALIDITY must differ between a deleted mailbox and a new one
            /// with the same name. The clock alone repeats within a second;
            /// adding the mailbox id, which is never reused, makes it grow.
            fn uidvalidity_for(id: MailboxId) -> i64 {
                ((now() + id) % i64::from(u32::MAX)).max(1)
            }

            /// The full name of a mailbox `name` under `parent`. INBOX is
            /// case-insensitive in IMAP, so no other top-level name may match it.
            fn full_name(parent: Option<&Mailbox>, name: &str) -> Result<String> {
                match parent {
                    Some(parent) => Ok(format!("{}{DELIMITER}{name}", parent.name)),
                    None if name.eq_ignore_ascii_case("INBOX") => {
                        Err(refused(Refusal::NameTaken))
                    }
                    None => Ok(name.to_owned()),
                }
            }

            pub async fn create_mailbox(
                conn: &mut Conn,
                account: AccountId,
                new: NewMailbox,
            ) -> Result<Mailbox> {
                check_mailbox_name(&new.name)?;
                let id = next_seq(conn, account).await?;
                let parent = match new.parent_id {
                    Some(parent) => Some(
                        mailbox_row(conn, account, parent)
                            .await?
                            .ok_or(refused(Refusal::NoMailbox))?,
                    ),
                    None => None,
                };
                let name = full_name(parent.as_ref(), &new.name)?;
                if mailbox_by_name(conn, account, &name).await?.is_some() {
                    return Err(refused(Refusal::NameTaken));
                }
                sqlx::query(
                    "INSERT INTO mailbox (account_id, id, parent_id, name, role, uidvalidity, \
                     uid_next, highest_modseq, tombstone_floor, total, unseen, subscribed) \
                     VALUES ($1, $2, $3, $4, NULL, $5, 1, $2, 0, 0, 0, $6)",
                )
                .bind(account.to_string())
                .bind(id)
                .bind(new.parent_id)
                .bind(&name)
                .bind(uidvalidity_for(id))
                .bind(i64::from(new.subscribed))
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                log_change(conn, account, id, "mailbox", id, "c").await?;
                mailbox_row(conn, account, id)
                    .await?
                    .ok_or(StoreError::NotFound("mailbox"))
            }

            pub async fn update_mailbox(
                conn: &mut Conn,
                account: AccountId,
                id: MailboxId,
                change: MailboxChange,
            ) -> Result<Mailbox> {
                if let Some(name) = &change.name {
                    check_mailbox_name(name)?;
                }
                let seq = next_seq(conn, account).await?;
                let all = mailboxes(conn, account).await?;
                let current = all
                    .iter()
                    .find(|m| m.id == id)
                    .cloned()
                    .ok_or(StoreError::NotFound("mailbox"))?;
                let leaf = change.name.unwrap_or_else(|| current.leaf().to_owned());
                let parent_id = change.parent_id.unwrap_or(current.parent_id);
                let subscribed = change.subscribed.unwrap_or(current.subscribed);
                let relocated = leaf != current.leaf() || parent_id != current.parent_id;
                if !relocated && subscribed == current.subscribed {
                    return Ok(current);
                }

                let mut name = current.name.clone();
                if relocated {
                    if current.role.is_some() {
                        return Err(refused(Refusal::RoleMailbox));
                    }
                    let prefix = format!("{}{DELIMITER}", current.name);
                    let parent = match parent_id {
                        Some(parent) => {
                            let parent = all
                                .iter()
                                .find(|m| m.id == parent)
                                .ok_or(refused(Refusal::NoMailbox))?;
                            if parent.id == id || parent.name.starts_with(&prefix) {
                                return Err(refused(Refusal::ParentCycle));
                            }
                            Some(parent)
                        }
                        None => None,
                    };
                    name = full_name(parent, &leaf)?;
                    if name != current.name && all.iter().any(|m| m.name == name) {
                        return Err(refused(Refusal::NameTaken));
                    }
                    // Every parent exists, so no name under the new one can be
                    // taken: these renames cannot collide.
                    for child in all.iter().filter(|m| m.name.starts_with(&prefix)) {
                        let renamed = format!("{name}{}", &child.name[current.name.len()..]);
                        sqlx::query("UPDATE mailbox SET name = $1 WHERE account_id = $2 AND id = $3")
                            .bind(renamed)
                            .bind(account.to_string())
                            .bind(child.id)
                            .execute(&mut *conn)
                            .await
                            .map_err(map_err)?;
                    }
                }
                sqlx::query(
                    "UPDATE mailbox SET name = $1, parent_id = $2, subscribed = $3 \
                     WHERE account_id = $4 AND id = $5",
                )
                .bind(&name)
                .bind(parent_id)
                .bind(i64::from(subscribed))
                .bind(account.to_string())
                .bind(id)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                log_change(conn, account, seq, "mailbox", id, "u").await?;
                mailbox_row(conn, account, id)
                    .await?
                    .ok_or(StoreError::NotFound("mailbox"))
            }

            pub async fn destroy_mailbox(
                conn: &mut Conn,
                account: AccountId,
                id: MailboxId,
                remove_emails: bool,
            ) -> Result<()> {
                // Taken first for the account lock; the log below needs a
                // number after those of the emails.
                next_seq(conn, account).await?;
                let current = mailbox_row(conn, account, id)
                    .await?
                    .ok_or(StoreError::NotFound("mailbox"))?;
                if current.role.is_some() {
                    return Err(refused(Refusal::RoleMailbox));
                }
                let children: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM mailbox WHERE account_id = $1 AND parent_id = $2",
                )
                .bind(account.to_string())
                .bind(id)
                .fetch_one(&mut *conn)
                .await
                .map_err(map_err)?;
                if children > 0 {
                    return Err(refused(Refusal::HasChild));
                }
                let held: Vec<i64> = sqlx::query_scalar(
                    "SELECT email_id FROM mailbox_message \
                     WHERE account_id = $1 AND mailbox_id = $2 ORDER BY uid",
                )
                .bind(account.to_string())
                .bind(id)
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?;
                if !held.is_empty() && !remove_emails {
                    return Err(refused(Refusal::HasEmail));
                }
                sqlx::query("DELETE FROM mailbox_message WHERE account_id = $1 AND mailbox_id = $2")
                    .bind(account.to_string())
                    .bind(id)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                for email in held {
                    let seq = next_seq(conn, account).await?;
                    release_email(conn, account, email, seq).await?;
                }
                // The mailbox id is never reused, so its tombstones are dead.
                for table in [
                    "DELETE FROM mailbox_tombstone WHERE account_id = $1 AND mailbox_id = $2",
                    "DELETE FROM mailbox WHERE account_id = $1 AND id = $2",
                ] {
                    sqlx::query(table)
                        .bind(account.to_string())
                        .bind(id)
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                }
                let seq = next_seq(conn, account).await?;
                log_change(conn, account, seq, "mailbox", id, "d").await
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

            fn rcpt_from(row: &$row) -> Result<rp_store::QueuedRcpt> {
                let status: String = row.try_get("status").map_err(map_err)?;
                Ok(rp_store::QueuedRcpt {
                    message_id: row.try_get("message_id").map_err(map_err)?,
                    rcpt: row.try_get("rcpt").map_err(map_err)?,
                    domain: row.try_get("domain").map_err(map_err)?,
                    status: rp_store::RcptStatus::parse(&status)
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

            async fn trace(conn: &mut Conn, event: &rp_store::DeliveryEvent) -> Result<()> {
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

            pub async fn enqueue(conn: &mut Conn, message: rp_store::NewQueuedMessage) -> Result<()> {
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
                    let event = rp_store::DeliveryEvent {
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
            ) -> Result<Vec<rp_store::QueuedRcpt>> {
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
                update: rp_store::DeliveryUpdate,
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
                    rp_store::DeliveryResult::Delivered => ("delivered", update.now, "delivered"),
                    rp_store::DeliveryResult::Failed => ("failed", update.now, "failed"),
                    rp_store::DeliveryResult::Deferred { next_attempt_at } => {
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
                let event = rp_store::DeliveryEvent {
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
            ) -> Result<Option<rp_store::QueuedMessage>> {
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
                Ok(Some(rp_store::QueuedMessage {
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
            ) -> Result<Vec<rp_store::QueuedRcpt>> {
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
                event: rp_store::DeliveryEvent,
            ) -> Result<()> {
                trace(conn, &event).await
            }

            pub async fn delivery_events(
                conn: &mut Conn,
                message_id: &str,
            ) -> Result<Vec<rp_store::DeliveryEvent>> {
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
                    Ok(rp_store::DeliveryEvent {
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

            const DKIM_COLUMNS: &str =
                "domain, algorithm, selector, private_key, created_at, state, activated_at";

            fn dkim_from(row: &$row) -> Result<rp_store::DkimKeyRecord> {
                Ok(rp_store::DkimKeyRecord {
                    domain: row.try_get("domain").map_err(map_err)?,
                    algorithm: row.try_get("algorithm").map_err(map_err)?,
                    selector: row.try_get("selector").map_err(map_err)?,
                    private_key: row.try_get("private_key").map_err(map_err)?,
                    created_at: row.try_get("created_at").map_err(map_err)?,
                    state: row.try_get("state").map_err(map_err)?,
                    activated_at: row.try_get("activated_at").map_err(map_err)?,
                })
            }

            pub async fn dkim_keys(
                conn: &mut Conn,
                domain: &str,
            ) -> Result<Vec<rp_store::DkimKeyRecord>> {
                let sql = format!(
                    "SELECT {DKIM_COLUMNS} FROM dkim_signing_key WHERE domain = $1 \
                     ORDER BY created_at DESC, selector DESC"
                );
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(normalize_address(domain))
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(map_err)?
                    .iter()
                    .map(dkim_from)
                    .collect()
            }

            async fn dkim_key(
                conn: &mut Conn,
                domain: &str,
                selector: &str,
            ) -> Result<rp_store::DkimKeyRecord> {
                let sql = format!(
                    "SELECT {DKIM_COLUMNS} FROM dkim_signing_key \
                     WHERE domain = $1 AND selector = $2"
                );
                let row = sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(domain)
                    .bind(selector)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(map_err)?
                    .ok_or(StoreError::NotFound("dkim key"))?;
                dkim_from(&row)
            }

            pub async fn add_dkim_key(
                conn: &mut Conn,
                key: rp_store::DkimKeyRecord,
            ) -> Result<bool> {
                // No conflict target: the selector, the one active key and
                // the one pending key per algorithm all count.
                let inserted = sqlx::query(
                    "INSERT INTO dkim_signing_key \
                     (domain, algorithm, selector, private_key, created_at, state, activated_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
                )
                .bind(normalize_address(&key.domain))
                .bind(&key.algorithm)
                .bind(&key.selector)
                .bind(&key.private_key)
                .bind(key.created_at)
                .bind(&key.state)
                .bind(key.activated_at)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?
                .rows_affected();
                Ok(inserted > 0)
            }

            pub async fn activate_dkim_key(
                conn: &mut Conn,
                domain: String,
                selector: String,
                now: i64,
            ) -> Result<rp_store::DkimKeyRecord> {
                let domain = normalize_address(&domain);
                // Claiming the pending key first makes two activations of
                // it serialize on the row: the second one no longer finds
                // it pending. The claim's state never leaves the
                // transaction.
                let algorithm: Option<String> = sqlx::query_scalar(
                    "UPDATE dkim_signing_key SET state = $1 \
                     WHERE domain = $2 AND selector = $3 AND state = $4 RETURNING algorithm",
                )
                .bind("activating")
                .bind(&domain)
                .bind(&selector)
                .bind(rp_store::DKIM_PENDING)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?;
                let Some(algorithm) = algorithm else {
                    dkim_key(conn, &domain, &selector).await?;
                    return Err(StoreError::Conflict(rp_store::CONFLICT_DKIM_NOT_PENDING));
                };
                sqlx::query(
                    "UPDATE dkim_signing_key SET state = $1 \
                     WHERE domain = $2 AND algorithm = $3 AND state = $4",
                )
                .bind(rp_store::DKIM_RETIRED)
                .bind(&domain)
                .bind(&algorithm)
                .bind(rp_store::DKIM_ACTIVE)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                sqlx::query(
                    "UPDATE dkim_signing_key SET state = $1, activated_at = $2 \
                     WHERE domain = $3 AND selector = $4",
                )
                .bind(rp_store::DKIM_ACTIVE)
                .bind(now)
                .bind(&domain)
                .bind(&selector)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                dkim_key(conn, &domain, &selector).await
            }

            pub async fn delete_dkim_key(
                conn: &mut Conn,
                domain: String,
                selector: String,
            ) -> Result<()> {
                let domain = normalize_address(&domain);
                // The state is part of the DELETE so a key activated in
                // between is not removed.
                let deleted = sqlx::query(
                    "DELETE FROM dkim_signing_key \
                     WHERE domain = $1 AND selector = $2 AND state <> $3",
                )
                .bind(&domain)
                .bind(&selector)
                .bind(rp_store::DKIM_ACTIVE)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?
                .rows_affected();
                if deleted == 0 {
                    dkim_key(conn, &domain, &selector).await?;
                    return Err(StoreError::Conflict(rp_store::CONFLICT_DKIM_ACTIVE));
                }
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

            pub async fn identities(
                conn: &mut Conn,
                account: AccountId,
            ) -> Result<Vec<rp_store::IdentityRecord>> {
                sqlx::query(
                    "SELECT d.address, i.name, i.text_signature, i.html_signature \
                     FROM address d LEFT JOIN mail_identity i \
                     ON i.account_id = d.account_id AND i.address = d.address \
                     WHERE d.account_id = $1 ORDER BY d.address",
                )
                .bind(account.to_string())
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?
                .iter()
                .map(|row| {
                    let text: Option<String> = row.try_get("text_signature").map_err(map_err)?;
                    let html: Option<String> = row.try_get("html_signature").map_err(map_err)?;
                    Ok(rp_store::IdentityRecord {
                        address: row.try_get("address").map_err(map_err)?,
                        name: row.try_get("name").map_err(map_err)?,
                        text_signature: text.unwrap_or_default(),
                        html_signature: html.unwrap_or_default(),
                    })
                })
                .collect()
            }

            pub async fn set_identity(
                conn: &mut Conn,
                account: AccountId,
                identity: rp_store::IdentityRecord,
            ) -> Result<()> {
                let address = normalize_address(&identity.address);
                let owned: Option<String> = sqlx::query_scalar(
                    "SELECT address FROM address WHERE account_id = $1 AND address = $2",
                )
                .bind(account.to_string())
                .bind(&address)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?;
                if owned.is_none() {
                    return Err(StoreError::NotFound("address"));
                }
                let seq = reserve(conn, account, 1).await?;
                sqlx::query(
                    "INSERT INTO mail_identity (account_id, address, name, text_signature, \
                     html_signature) VALUES ($1, $2, $3, $4, $5) \
                     ON CONFLICT (account_id, address) DO UPDATE \
                     SET name = $3, text_signature = $4, html_signature = $5",
                )
                .bind(account.to_string())
                .bind(&address)
                .bind(identity.name)
                .bind(identity.text_signature)
                .bind(identity.html_signature)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                // Identities are addressed by address, so the log carries no
                // object id; it only moves the state.
                log_change(conn, account, seq, "identity", 0, "u").await
            }

            pub async fn create_upload(conn: &mut Conn, upload: rp_store::NewUpload) -> Result<()> {
                sqlx::query(
                    "INSERT INTO upload (account_id, blob_hash, org_id, media_type, size, \
                     created_at, expires_at, email_id) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, NULL) \
                     ON CONFLICT (account_id, blob_hash) DO UPDATE \
                     SET media_type = $4, created_at = $6, expires_at = $7",
                )
                .bind(upload.account_id.to_string())
                .bind(&upload.blob_hash.0)
                .bind(upload.org_id.to_string())
                .bind(&upload.media_type)
                .bind(upload.size as i64)
                .bind(upload.created_at)
                .bind(upload.expires_at)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                // The bytes may be those of an expunged email waiting for
                // collection: they are in use again.
                sqlx::query(
                    "UPDATE blob SET gc_after = NULL \
                     WHERE org_id = $1 AND hash = $2 AND refs <= 0",
                )
                .bind(upload.org_id.to_string())
                .bind(&upload.blob_hash.0)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                Ok(())
            }

            pub async fn upload(
                conn: &mut Conn,
                account: AccountId,
                hash: &BlobHash,
                now: i64,
            ) -> Result<Option<rp_store::Upload>> {
                sqlx::query(
                    "SELECT blob_hash, media_type, size, created_at, expires_at, email_id \
                     FROM upload WHERE account_id = $1 AND blob_hash = $2 \
                     AND (expires_at > $3 OR email_id IS NOT NULL)",
                )
                .bind(account.to_string())
                .bind(&hash.0)
                .bind(now)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?
                .map(|row| {
                    Ok(rp_store::Upload {
                        blob_hash: BlobHash(row.try_get("blob_hash").map_err(map_err)?),
                        media_type: row.try_get("media_type").map_err(map_err)?,
                        size: row.try_get::<i64, _>("size").map_err(map_err)? as u64,
                        created_at: row.try_get("created_at").map_err(map_err)?,
                        expires_at: row.try_get("expires_at").map_err(map_err)?,
                        email_id: row.try_get("email_id").map_err(map_err)?,
                    })
                })
                .transpose()
            }

            pub async fn reference_upload(
                conn: &mut Conn,
                account: AccountId,
                hash: BlobHash,
                email: EmailId,
            ) -> Result<()> {
                sqlx::query(
                    "UPDATE upload SET email_id = $1 WHERE account_id = $2 AND blob_hash = $3",
                )
                .bind(email)
                .bind(account.to_string())
                .bind(&hash.0)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                Ok(())
            }

            pub async fn delete_expired_uploads(conn: &mut Conn, now: i64) -> Result<u64> {
                let expired = sqlx::query(
                    "SELECT org_id, blob_hash, size FROM upload WHERE expires_at <= $1 \
                     AND (email_id IS NULL OR NOT EXISTS (SELECT 1 FROM email e \
                     WHERE e.account_id = upload.account_id AND e.id = upload.email_id))",
                )
                .bind(now)
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?;
                // An upload is kept while the email built from it exists.
                let removed = sqlx::query(
                    "DELETE FROM upload WHERE expires_at <= $1 \
                     AND (email_id IS NULL OR NOT EXISTS (SELECT 1 FROM email e \
                     WHERE e.account_id = upload.account_id AND e.id = upload.email_id))",
                )
                .bind(now)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?
                .rows_affected();
                for row in expired {
                    let org: String = row.try_get("org_id").map_err(map_err)?;
                    let hash: String = row.try_get("blob_hash").map_err(map_err)?;
                    let size: i64 = row.try_get("size").map_err(map_err)?;
                    // Bytes another upload still names stay. Otherwise they
                    // wait for collection like those of an expunged email,
                    // unless an email has the very same bytes.
                    let other: Option<String> = sqlx::query_scalar(
                        "SELECT blob_hash FROM upload WHERE org_id = $1 AND blob_hash = $2 \
                         LIMIT 1",
                    )
                    .bind(&org)
                    .bind(&hash)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(map_err)?;
                    if other.is_some() {
                        continue;
                    }
                    sqlx::query(
                        "INSERT INTO blob (org_id, hash, size, refs, codec, gc_after) \
                         VALUES ($1, $2, $3, 0, 'raw', $4) \
                         ON CONFLICT (org_id, hash) DO UPDATE SET gc_after = CASE \
                         WHEN blob.refs <= 0 THEN COALESCE(blob.gc_after, $4) \
                         ELSE blob.gc_after END",
                    )
                    .bind(&org)
                    .bind(&hash)
                    .bind(size)
                    .bind(now)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                }
                Ok(removed)
            }

            pub async fn create_submission(
                conn: &mut Conn,
                submission: rp_store::NewSubmission,
            ) -> Result<Seq> {
                let account = submission.account_id;
                let id = reserve(conn, account, 1).await?;
                sqlx::query(
                    "INSERT INTO email_submission (account_id, id, email_id, identity, \
                     envelope, send_at, delivery, outbound_id) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                )
                .bind(account.to_string())
                .bind(id)
                .bind(submission.email_id)
                .bind(&submission.identity)
                .bind(&submission.envelope)
                .bind(submission.send_at)
                .bind(&submission.delivery)
                .bind(&submission.outbound_id)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                log_change(conn, account, id, "submission", id, "c").await?;
                Ok(id)
            }

            fn submission_from(row: &$row) -> Result<rp_store::Submission> {
                Ok(rp_store::Submission {
                    id: row.try_get("id").map_err(map_err)?,
                    email_id: row.try_get("email_id").map_err(map_err)?,
                    identity: row.try_get("identity").map_err(map_err)?,
                    envelope: row.try_get("envelope").map_err(map_err)?,
                    send_at: row.try_get("send_at").map_err(map_err)?,
                    delivery: row.try_get("delivery").map_err(map_err)?,
                    outbound_id: row.try_get("outbound_id").map_err(map_err)?,
                })
            }

            pub async fn submission(
                conn: &mut Conn,
                account: AccountId,
                id: Seq,
            ) -> Result<Option<rp_store::Submission>> {
                sqlx::query(
                    "SELECT id, email_id, identity, envelope, send_at, delivery, outbound_id \
                     FROM email_submission WHERE account_id = $1 AND id = $2",
                )
                .bind(account.to_string())
                .bind(id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_err)?
                .map(|row| submission_from(&row))
                .transpose()
            }

            pub async fn submissions(
                conn: &mut Conn,
                account: AccountId,
            ) -> Result<Vec<rp_store::Submission>> {
                sqlx::query(
                    "SELECT id, email_id, identity, envelope, send_at, delivery, outbound_id \
                     FROM email_submission WHERE account_id = $1 ORDER BY id",
                )
                .bind(account.to_string())
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?
                .iter()
                .map(submission_from)
                .collect()
            }

            // The message trace (tracking center). Numbers are written
            // into the statements built here (they are integers, never
            // text from a request); every string is a bind parameter.

            const TRACE_COLUMNS: &str = "t.id, t.direction, t.occurred_at, t.status, t.sender, \
                t.size, t.message_id, t.subject, t.source, t.client_ip, t.helo, t.tls, \
                t.account, t.spam_score, t.verdict";

            async fn insert_trace_event(
                conn: &mut Conn,
                trace_id: &str,
                event: &rp_store::TraceEvent,
            ) -> Result<()> {
                sqlx::query(
                    "INSERT INTO message_trace_event (id, trace_id, occurred_at, kind, rcpt, detail) \
                     VALUES ($1, $2, $3, $4, $5, $6)",
                )
                .bind(uuid::Uuid::now_v7().simple().to_string())
                .bind(trace_id)
                .bind(event.at)
                .bind(&event.kind)
                .bind(&event.rcpt)
                .bind(&event.detail)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                Ok(())
            }

            async fn insert_trace(conn: &mut Conn, trace: &rp_store::NewTrace) -> Result<()> {
                let sender_domain = rp_core::domain_of(&trace.sender).unwrap_or_default();
                let inserted = sqlx::query(
                    "INSERT INTO message_trace (id, org_id, direction, occurred_at, status, sender, \
                     sender_domain, size, message_id, subject, subject_lc, source, client_ip, helo, \
                     tls, account, spam_score, verdict, updated_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, \
                     $16, $17, $18, $4) ON CONFLICT (id) DO NOTHING",
                )
                .bind(&trace.id)
                .bind(trace.org_id.map(|org| org.to_string()).unwrap_or_default())
                .bind(&trace.direction)
                .bind(trace.at)
                .bind(&trace.status)
                .bind(&trace.sender)
                .bind(sender_domain)
                .bind(trace.size.map(|size| size as i64))
                .bind(&trace.message_id)
                .bind(&trace.subject)
                .bind(trace.subject.as_ref().map(|subject| subject.to_lowercase()))
                .bind(&trace.source)
                .bind(&trace.client_ip)
                .bind(&trace.helo)
                .bind(trace.tls.map(i64::from))
                .bind(&trace.account)
                .bind(trace.spam_score)
                .bind(&trace.verdict)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?
                .rows_affected();
                if inserted == 0 {
                    return Ok(());
                }
                for (position, rcpt) in trace.recipients.iter().enumerate() {
                    sqlx::query(
                        "INSERT INTO message_trace_rcpt (trace_id, rcpt_index, rcpt, domain, \
                         occurred_at, status, reply, next_attempt_at) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                         ON CONFLICT (trace_id, rcpt) DO NOTHING",
                    )
                    .bind(&trace.id)
                    .bind(position as i64)
                    .bind(&rcpt.rcpt)
                    .bind(rp_core::domain_of(&rcpt.rcpt).unwrap_or_default())
                    .bind(trace.at)
                    .bind(&rcpt.status)
                    .bind(&rcpt.reply)
                    .bind(rcpt.next_attempt_at)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                }
                for event in &trace.events {
                    insert_trace_event(conn, &trace.id, event).await?;
                }
                Ok(())
            }

            async fn update_trace(conn: &mut Conn, update: &rp_store::TraceUpdate) -> Result<()> {
                // Taking the trace's row lock first makes updates of its
                // recipients run one at a time, so the state computed below
                // is never based on a stale read.
                let exists = sqlx::query("UPDATE message_trace SET updated_at = $1 WHERE id = $2")
                    .bind(update.at)
                    .bind(&update.trace_id)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?
                    .rows_affected();
                if exists == 0 {
                    return Ok(());
                }
                if let Some(rcpt) = &update.rcpt {
                    sqlx::query(
                        "UPDATE message_trace_rcpt SET status = $1, reply = $2, \
                         next_attempt_at = $3 WHERE trace_id = $4 AND rcpt = $5",
                    )
                    .bind(&rcpt.status)
                    .bind(&rcpt.reply)
                    .bind(rcpt.next_attempt_at)
                    .bind(&update.trace_id)
                    .bind(&rcpt.rcpt)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                    let states: Vec<String> = sqlx::query_scalar(
                        "SELECT status FROM message_trace_rcpt WHERE trace_id = $1",
                    )
                    .bind(&update.trace_id)
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(map_err)?;
                    let status = rp_store::outbound_status(states.iter().map(String::as_str));
                    sqlx::query("UPDATE message_trace SET status = $1 WHERE id = $2")
                        .bind(status)
                        .bind(&update.trace_id)
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                }
                for event in &update.events {
                    insert_trace_event(conn, &update.trace_id, event).await?;
                }
                Ok(())
            }

            pub async fn write_traces(
                conn: &mut Conn,
                writes: Vec<rp_store::TraceWrite>,
            ) -> Result<()> {
                for write in &writes {
                    match write {
                        rp_store::TraceWrite::New(trace) => insert_trace(conn, trace).await?,
                        rp_store::TraceWrite::Update(update) => update_trace(conn, update).await?,
                    }
                }
                Ok(())
            }

            fn trace_summary_from(row: &$row) -> Result<rp_store::TraceSummary> {
                Ok(rp_store::TraceSummary {
                    id: row.try_get("id").map_err(map_err)?,
                    direction: row.try_get("direction").map_err(map_err)?,
                    at: row.try_get("occurred_at").map_err(map_err)?,
                    status: row.try_get("status").map_err(map_err)?,
                    sender: row.try_get("sender").map_err(map_err)?,
                    recipients: Vec::new(),
                    subject: row.try_get("subject").map_err(map_err)?,
                    message_id: row.try_get("message_id").map_err(map_err)?,
                    size: row
                        .try_get::<Option<i64>, _>("size")
                        .map_err(map_err)?
                        .map(|size| size.max(0) as u64),
                    spam_score: row.try_get("spam_score").map_err(map_err)?,
                })
            }

            /// Fills in the recipients of every trace, in envelope order.
            async fn fill_trace_recipients(
                conn: &mut Conn,
                traces: &mut [rp_store::TraceSummary],
            ) -> Result<()> {
                if traces.is_empty() {
                    return Ok(());
                }
                let mut args = Args::default();
                let ids: Vec<String> = traces.iter().map(|t| args.push(t.id.clone())).collect();
                let sql = format!(
                    "SELECT trace_id, rcpt, status, reply, next_attempt_at FROM message_trace_rcpt \
                     WHERE trace_id IN ({}) ORDER BY trace_id, rcpt_index",
                    ids.join(", ")
                );
                for row in fetch_dynamic(conn, sql, &args).await? {
                    let trace_id: String = row.try_get("trace_id").map_err(map_err)?;
                    let rcpt = rp_store::TraceRcpt {
                        rcpt: row.try_get("rcpt").map_err(map_err)?,
                        status: row.try_get("status").map_err(map_err)?,
                        reply: row.try_get("reply").map_err(map_err)?,
                        next_attempt_at: row.try_get("next_attempt_at").map_err(map_err)?,
                    };
                    if let Some(trace) = traces.iter_mut().find(|t| t.id == trace_id) {
                        trace.recipients.push(rcpt);
                    }
                }
                Ok(())
            }

            pub async fn search_traces(
                conn: &mut Conn,
                query: rp_store::TraceQuery,
            ) -> Result<rp_store::TracePage> {
                let mut args = Args::default();
                let mut conditions = Vec::new();
                if let Some(domains) = &query.domains {
                    if domains.is_empty() {
                        conditions.push("1 = 0".to_owned());
                    } else {
                        let list = domains
                            .iter()
                            .map(|domain| args.push(normalize_address(domain)))
                            .collect::<Vec<_>>()
                            .join(", ");
                        conditions.push(format!(
                            "(t.sender_domain IN ({list}) OR EXISTS (SELECT 1 FROM \
                             message_trace_rcpt r WHERE r.trace_id = t.id AND r.domain IN ({list})))"
                        ));
                    }
                }
                if let Some(from) = query.from {
                    conditions.push(format!("t.occurred_at >= {from}"));
                }
                if let Some(until) = query.until {
                    conditions.push(format!("t.occurred_at < {until}"));
                }
                if let Some(sender) = query.sender.as_deref().filter(|s| !s.is_empty()) {
                    let p = args.push(like_pattern(sender));
                    conditions.push(format!("t.sender LIKE {p} ESCAPE '\\'"));
                }
                if let Some(recipient) = query.recipient.as_deref().filter(|s| !s.is_empty()) {
                    let p = args.push(like_pattern(recipient));
                    conditions.push(format!(
                        "EXISTS (SELECT 1 FROM message_trace_rcpt r WHERE r.trace_id = t.id \
                         AND r.rcpt LIKE {p} ESCAPE '\\')"
                    ));
                }
                if let Some(subject) = query.subject.as_deref().filter(|s| !s.is_empty()) {
                    let p = args.push(like_pattern(subject));
                    conditions.push(format!("t.subject_lc LIKE {p} ESCAPE '\\'"));
                }
                if let Some(direction) = &query.direction {
                    let p = args.push(direction.clone());
                    conditions.push(format!("t.direction = {p}"));
                }
                if let Some(status) = &query.status {
                    let p = args.push(status.clone());
                    conditions.push(format!("t.status = {p}"));
                }
                if let Some(message_id) = &query.message_id {
                    let p = args.push(message_id.clone());
                    conditions.push(format!("t.message_id = {p}"));
                }
                if let Some((at, id)) = &query.after {
                    let p = args.push(id.clone());
                    conditions.push(format!(
                        "(t.occurred_at < {at} OR (t.occurred_at = {at} AND t.id < {p}))"
                    ));
                }
                let limit = query.limit.max(1) as usize;
                let sql = format!(
                    "SELECT {TRACE_COLUMNS} FROM message_trace t{} \
                     ORDER BY t.occurred_at DESC, t.id DESC LIMIT {}",
                    where_clause(&conditions),
                    limit + 1
                );
                let rows = fetch_dynamic(conn, sql, &args).await?;
                let more = rows.len() > limit;
                let mut items = rows
                    .iter()
                    .take(limit)
                    .map(trace_summary_from)
                    .collect::<Result<Vec<_>>>()?;
                fill_trace_recipients(conn, &mut items).await?;
                let next = items
                    .last()
                    .filter(|_| more)
                    .map(|last| (last.at, last.id.clone()));
                Ok(rp_store::TracePage { items, next })
            }

            pub async fn load_trace(
                conn: &mut Conn,
                id: &str,
            ) -> Result<Option<rp_store::Trace>> {
                let sql = format!("SELECT {TRACE_COLUMNS} FROM message_trace t WHERE t.id = $1");
                let Some(row) = sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(map_err)?
                else {
                    return Ok(None);
                };
                let mut summary = [trace_summary_from(&row)?];
                fill_trace_recipients(conn, &mut summary).await?;
                let [summary] = summary;
                let events = sqlx::query(
                    "SELECT occurred_at, kind, rcpt, detail FROM message_trace_event \
                     WHERE trace_id = $1 ORDER BY id",
                )
                .bind(id)
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?
                .iter()
                .map(|row| {
                    Ok(rp_store::TraceEvent {
                        at: row.try_get("occurred_at").map_err(map_err)?,
                        kind: row.try_get("kind").map_err(map_err)?,
                        rcpt: row.try_get("rcpt").map_err(map_err)?,
                        detail: row.try_get("detail").map_err(map_err)?,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
                Ok(Some(rp_store::Trace {
                    summary,
                    source: row.try_get("source").map_err(map_err)?,
                    client_ip: row.try_get("client_ip").map_err(map_err)?,
                    helo: row.try_get("helo").map_err(map_err)?,
                    tls: row
                        .try_get::<Option<i64>, _>("tls")
                        .map_err(map_err)?
                        .map(|tls| tls != 0),
                    account: row.try_get("account").map_err(map_err)?,
                    verdict: row.try_get("verdict").map_err(map_err)?,
                    events,
                }))
            }

            pub async fn purge_traces(conn: &mut Conn, before: i64, limit: u32) -> Result<u64> {
                let oldest = format!(
                    "SELECT id FROM message_trace WHERE occurred_at < {before} \
                     ORDER BY occurred_at, id LIMIT {limit}"
                );
                for table in ["message_trace_event", "message_trace_rcpt"] {
                    let statement = format!("DELETE FROM {table} WHERE trace_id IN ({oldest})");
                    sqlx::query(sqlx::AssertSqlSafe(statement))
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                }
                let statement = format!("DELETE FROM message_trace WHERE id IN ({oldest})");
                Ok(sqlx::query(sqlx::AssertSqlSafe(statement))
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?
                    .rows_affected())
            }

            pub async fn claim_job(
                conn: &mut Conn,
                name: String,
                owner: String,
                now: i64,
                until: i64,
            ) -> Result<bool> {
                let claimed = sqlx::query(
                    "INSERT INTO job_lease (name, owner, expires_at) VALUES ($1, $2, $3) \
                     ON CONFLICT (name) DO UPDATE SET owner = $2, expires_at = $3 \
                     WHERE job_lease.expires_at <= $4 OR job_lease.owner = $2",
                )
                .bind(name)
                .bind(owner)
                .bind(until)
                .bind(now)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?
                .rows_affected();
                Ok(claimed > 0)
            }
        }
    };
}
