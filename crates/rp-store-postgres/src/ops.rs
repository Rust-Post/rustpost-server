//! The SQL behind [`PostgresStore`](crate::PostgresStore).
//!
//! Change tracking rule: a transaction first reserves a range from
//! `account.change_seq`. That UPDATE takes the account row lock, so commit
//! order equals sequence order and a reader can never miss an earlier
//! transaction that commits late, which a global sequence cannot guarantee.

use crate::blob_changes::BlobChanges;
use crate::map_err;
use rp_core::{AccountId, BlobHash, EmailId, MailboxId, OrgId, Seq, Uid, flags, normalize_address};
use rp_store::note::NOTES_ROLE;
use rp_store::{
    Account, Change, ConditionalFlags, CountsWanted, DELIMITER, Delivered, EmailChange, FlagChange,
    FlagOp, FlagUpdate, MAX_KEYWORDS, Mailbox, MailboxChange, MailboxCounts, MessageRow, NewEmail,
    NewMailbox, Refusal, Result, StoreError,
};
use sqlx::Row;

type Conn = sqlx::PgConnection;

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

pub(crate) fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Reserves `n` sequence numbers and returns the first.
pub(crate) async fn reserve(conn: &mut Conn, account: AccountId, n: i64) -> Result<Seq> {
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

/// Locks the account row until the transaction ends. Every change to an
/// account's mail reserves its sequence on that row, so taking it first
/// serializes the whole operation, reads included, with every other
/// change: two sessions expunging the same message cannot both see it.
pub(crate) async fn lock_account(conn: &mut Conn, account: AccountId) -> Result<()> {
    sqlx::query("SELECT 1 FROM account WHERE id = $1 FOR UPDATE")
        .bind(account.to_string())
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?
        .ok_or(StoreError::NotFound("account"))?;
    Ok(())
}

/// Holds the account row against its deletion, and nothing else, until the
/// transaction ends: for a row that names the account without a foreign key
/// and refers to a blob (`blob_changes`, rule 5).
pub(crate) async fn keep_account(conn: &mut Conn, account: AccountId) -> Result<()> {
    sqlx::query("SELECT 1 FROM account WHERE id = $1 FOR KEY SHARE")
        .bind(account.to_string())
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?
        .ok_or(StoreError::NotFound("account"))?;
    Ok(())
}

pub(crate) async fn log_change(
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

pub(crate) fn account_from(row: &sqlx::postgres::PgRow) -> Result<Account> {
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

pub(crate) fn mailbox_from(row: &sqlx::postgres::PgRow) -> Result<Mailbox> {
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

fn message_from(row: &sqlx::postgres::PgRow) -> Result<MessageRow> {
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
    bump_antispam_revision(conn).await
}

/// The hosted domains and their policies are part of what the content
/// filter loads on every node (docs/spam-engine.md 9): a domain added or
/// deleted makes the nodes reload.
async fn bump_antispam_revision(conn: &mut Conn) -> Result<()> {
    sqlx::query("UPDATE antispam_settings SET revision = revision + 1 WHERE id = 1")
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    Ok(())
}

pub async fn domain_exists(conn: &mut Conn, domain: &str) -> Result<bool> {
    let found: Option<String> = sqlx::query_scalar("SELECT name FROM domain WHERE name = $1")
        .bind(normalize_address(domain))
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?;
    Ok(found.is_some())
}

pub async fn org_of_domain(conn: &mut Conn, domain: &str) -> Result<Option<OrgId>> {
    let org: Option<String> = sqlx::query_scalar("SELECT org_id FROM domain WHERE name = $1")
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

pub(crate) fn like_pattern(q: &str) -> String {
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

async fn fetch_dynamic(
    conn: &mut Conn,
    sql: String,
    args: &Args,
) -> Result<Vec<sqlx::postgres::PgRow>> {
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
) -> Result<(Vec<sqlx::postgres::PgRow>, bool, u64)> {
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

fn domain_from(row: &sqlx::postgres::PgRow) -> Result<rp_store::DomainInfo> {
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

pub async fn create_domain(conn: &mut Conn, domain: String) -> Result<rp_store::DomainInfo> {
    let domain = normalize_address(&domain);
    let org = create_org(conn, domain.clone()).await?;
    add_domain(conn, org, domain.clone()).await?;
    domain_info(conn, &domain)
        .await?
        .ok_or(StoreError::NotFound("domain"))
}

pub async fn domain_info(conn: &mut Conn, domain: &str) -> Result<Option<rp_store::DomainInfo>> {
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
    // The domain's row first: a write that refers to it (a first save of
    // its attachment policy, of its filter settings) either commits before
    // this and is deleted below, or waits and then finds no domain. Without
    // the lock such a write could commit between the deletes below and
    // the domain's, and make that fail.
    sqlx::query("SELECT name FROM domain WHERE name = $1 FOR UPDATE")
        .bind(normalize_address(&domain))
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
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
    // nodes of the previous version still read, and so do its filter
    // overrides, its content filter policy and its attachment policy (a
    // later owner of the name must not inherit them).
    for table in [
        "dkim_signing_key",
        "dkim_key",
        "sieve_domain_settings",
        "spam_domain_policy",
        "attachment_policy",
    ] {
        let sql = format!("DELETE FROM {table} WHERE domain = $1");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&info.name)
            .execute(&mut *conn)
            .await
            .map_err(map_err)?;
    }
    // What the classifier learned for the domain goes too, tokens and
    // trainings with it (ON DELETE CASCADE): the name's next owner must
    // not inherit it (docs/spam-engine.md rule 7).
    sqlx::query("DELETE FROM spam_bayes_scope WHERE kind = 'domain' AND scope_id = $1")
        .bind(&info.name)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    sqlx::query("DELETE FROM domain WHERE name = $1")
        .bind(&info.name)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    bump_antispam_revision(conn).await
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

pub async fn create_account_with(conn: &mut Conn, new: rp_store::NewAccount) -> Result<Account> {
    let account = create_account(conn, new.org, new.address, new.display_name).await?;
    insert_credential(conn, account.id, "password".into(), new.password_hash).await?;
    if new.quota_bytes.is_some() {
        sqlx::query("UPDATE account SET quota_bytes = $1 WHERE id = $2")
            .bind(quota_value(new.quota_bytes))
            .bind(account.id.to_string())
            .execute(&mut *conn)
            .await
            .map_err(map_err)?;
    }
    insert_grants(conn, account.id, &new.grants).await?;
    if let Some(fields) = new.directory.as_ref().filter(|f| !f.is_empty()) {
        crate::contacts::refresh_directory_entry(conn, account.id, Some(fields)).await?;
    }
    Ok(account)
}

const ACCOUNT_COLUMNS: &str = "a.id, a.org_id, a.login, a.display_name, a.disabled, \
    a.quota_bytes, a.quota_used, a.created_at, a.last_login_at";

fn account_info_from(row: &sqlx::postgres::PgRow) -> Result<rp_store::AccountInfo> {
    Ok(rp_store::AccountInfo {
        account: account_from(row)?,
        disabled: row.try_get::<i64, _>("disabled").map_err(map_err)? != 0,
        quota_bytes: row
            .try_get::<Option<i64>, _>("quota_bytes")
            .map_err(map_err)?
            .map(|q| q.max(0) as u64),
        used_bytes: row.try_get::<i64, _>("quota_used").map_err(map_err)?.max(0) as u64,
        aliases: Vec::new(),
        grants: Vec::new(),
        created_at: row.try_get("created_at").map_err(map_err)?,
        last_login_at: row.try_get("last_login_at").map_err(map_err)?,
        directory: rp_store::DirectoryFields::default(),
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
    let entries = fetch_dynamic(
        conn,
        format!(
            "SELECT account_id, hidden, given_name, surname, title, department, \
             work_phone, mobile_phone FROM directory_entry WHERE account_id IN ({list})"
        ),
        &args,
    )
    .await?;
    let mut by_id = std::collections::HashMap::new();
    for (i, info) in infos.iter().enumerate() {
        by_id.insert(info.account.id.to_string(), i);
    }
    for row in &entries {
        let owner: String = row.try_get("account_id").map_err(map_err)?;
        if let Some(&i) = by_id.get(&owner) {
            infos[i].directory = rp_store::DirectoryFields {
                hidden: row.try_get("hidden").map_err(map_err)?,
                given_name: row.try_get("given_name").map_err(map_err)?,
                surname: row.try_get("surname").map_err(map_err)?,
                title: row.try_get("title").map_err(map_err)?,
                department: row.try_get("department").map_err(map_err)?,
                work_phone: row.try_get("work_phone").map_err(map_err)?,
                mobile_phone: row.try_get("mobile_phone").map_err(map_err)?,
            };
        }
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
    if let Some(hidden) = query.hidden {
        let not = if hidden { "" } else { "NOT " };
        conditions.push(format!(
            "{not}EXISTS (SELECT 1 FROM directory_entry e WHERE e.account_id = a.id AND e.hidden)"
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
    let next = items
        .last()
        .filter(|_| more)
        .map(|i| i.account.login.clone());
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
async fn keep_a_server_admin(conn: &mut Conn, account: AccountId, was_admin: bool) -> Result<()> {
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
    // Locked, so that an OAuth grant being made for the account (which
    // holds the row shared) is either deleted below or made afterwards.
    let exists: Option<i64> =
        sqlx::query_scalar("SELECT disabled FROM account WHERE id = $1 FOR UPDATE")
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
        replace_credential(conn, account, "password".into(), hash.clone()).await?;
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
        sqlx::query("DELETE FROM web_session WHERE account_id = $1 AND token_hash <> $2")
            .bind(account.to_string())
            .bind(update.keep_session.unwrap_or_default())
            .execute(&mut *conn)
            .await
            .map_err(map_err)?;
    }
    // Every OAuth grant ends with the sessions, the kept session's too: an
    // assistant holds a token, not the new password (docs/mcp.md 4.6).
    if update.disabled == Some(true) || update.password_hash.is_some() {
        sqlx::query("DELETE FROM oauth_grant WHERE account_id = $1")
            .bind(account.to_string())
            .execute(&mut *conn)
            .await
            .map_err(map_err)?;
    }
    let directory = update.directory.as_ref().filter(|d| !d.is_empty());
    if update.display_name.is_some() || update.disabled.is_some() || directory.is_some() {
        // Last: the directory row is the last lock (docs/contacts.md 2.8).
        crate::contacts::refresh_directory_entry(conn, account, directory).await?;
    }
    keep_a_server_admin(conn, account, was_admin).await
}

pub async fn delete_account(conn: &mut Conn, account: AccountId) -> Result<()> {
    lock_admins(conn).await?;
    // The account row first, so the directory lock stays the last one
    // this transaction takes (docs/contacts.md 2.8).
    let exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM account WHERE id = $1 FOR UPDATE")
            .bind(account.to_string())
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    if exists.is_none() {
        return Err(StoreError::NotFound("account"));
    }
    let was_admin = is_active_server_admin(conn, account).await?;

    // The blob rows come last (`blob_changes`): first every row another
    // transaction holds while it waits for one of them.
    let mut blobs = BlobChanges::default();
    let emails = sqlx::query(
        "SELECT org_id, blob_hash, COUNT(*) AS n FROM email \
         WHERE account_id = $1 GROUP BY org_id, blob_hash",
    )
    .bind(account.to_string())
    .fetch_all(&mut *conn)
    .await
    .map_err(map_err)?;
    for row in &emails {
        blobs.release(
            row.try_get("org_id").map_err(map_err)?,
            row.try_get("blob_hash").map_err(map_err)?,
            row.try_get("n").map_err(map_err)?,
        );
    }

    // Uploads hold no reference count; like upload expiry, mark
    // bytes nothing else uses for collection. Locked in the order
    // `delete_expired_uploads` takes them.
    let uploads = sqlx::query(
        "SELECT org_id, blob_hash FROM upload WHERE account_id = $1 \
         ORDER BY account_id, blob_hash FOR UPDATE",
    )
    .bind(account.to_string())
    .fetch_all(&mut *conn)
    .await
    .map_err(map_err)?;
    for row in &uploads {
        blobs.upload_gone(
            row.try_get("org_id").map_err(map_err)?,
            row.try_get("blob_hash").map_err(map_err)?,
            None,
        );
    }

    // Queued outbound mail goes too: a deleted account sends
    // nothing more. Unfinished messages still hold a blob
    // reference each; finished ones released theirs already. The rows
    // are locked first, as `finish_delivery` does, so a message it finishes
    // meanwhile is not released twice; and in the order of `purge_queue`,
    // so whoever has a message has its recipients and events.
    let queued = sqlx::query(
        "SELECT org_id, blob_hash, done_at IS NULL AS unfinished FROM queue_message \
         WHERE account_id = $1 ORDER BY id FOR UPDATE",
    )
    .bind(account.to_string())
    .fetch_all(&mut *conn)
    .await
    .map_err(map_err)?;
    for row in &queued {
        if row.try_get("unfinished").map_err(map_err)? {
            blobs.release(
                row.try_get("org_id").map_err(map_err)?,
                row.try_get("blob_hash").map_err(map_err)?,
                1,
            );
        }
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
    sqlx::query("DELETE FROM queue_message WHERE account_id = $1")
        .bind(account.to_string())
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;

    // Held messages of the account go with it, releasing their blob
    // references, and so do its spam preferences (docs/spam-engine.md 9).
    // What this deletes is what it releases: a message taken out meanwhile
    // released its own.
    let held = sqlx::query(
        "DELETE FROM spam_quarantine WHERE account_id = $1 RETURNING org_id, blob_hash",
    )
    .bind(account.to_string())
    .fetch_all(&mut *conn)
    .await
    .map_err(map_err)?;
    for row in &held {
        blobs.release(
            row.try_get("org_id").map_err(map_err)?,
            row.try_get("blob_hash").map_err(map_err)?,
            1,
        );
    }
    sqlx::query("DELETE FROM spam_user_pref WHERE account_id = $1")
        .bind(account.to_string())
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;

    crate::calendar::delete_account_calendars(conn, account).await?;
    // docs/crypto.md 2.5: in this order, and WKD stops answering for the
    // account's addresses with this transaction.
    for table in [
        "crypto_inbox",
        "crypto_autocrypt_peer",
        "crypto_peer_key",
        "crypto_key_address",
        "crypto_key",
        "crypto_settings",
    ] {
        let sql = format!("DELETE FROM {table} WHERE account_id = $1");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(account.to_string())
            .execute(&mut *conn)
            .await
            .map_err(map_err)?;
    }
    // Applies the blob changes too, before the directory lock.
    crate::contacts::delete_account_contacts(conn, account, blobs).await?;

    // Every table with a foreign key to `account` must be here,
    // and tables keyed by account without one (queue_message).
    // A table added since must also let a node from before it delete the
    // account (ON DELETE CASCADE, as email_sending and oauth_grant have):
    // that node's list does not name it.
    // The queue's went above.
    for table in [
        "upload",
        "mail_identity",
        "email_sending",
        "email_submission",
        "email_keyword",
        "mailbox_message",
        "mailbox_tombstone",
        "email",
        "sieve_run",
        "sieve_vacation_sent",
        "sieve_counter",
        "vacation_response",
        "sieve_account",
        "sieve_script",
        "mailbox",
        "lost_subscription",
        "change_log",
        "account_state",
        "credential",
        "web_session",
        "oauth_grant",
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
            let owner = crate::contacts::account_of_address(conn, &address).await?;
            sqlx::query("DELETE FROM address WHERE address = $1")
                .bind(&address)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
            if let Some(owner) = owner {
                crate::contacts::refresh_directory_entry(conn, owner, None).await?;
            }
            Ok(())
        }
    }
}

pub async fn grants(conn: &mut Conn, account: AccountId) -> Result<Vec<rp_store::Grant>> {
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

pub async fn totals(conn: &mut Conn, domains: Option<Vec<String>>) -> Result<rp_store::Totals> {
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

pub async fn add_address(conn: &mut Conn, account: AccountId, address: String) -> Result<()> {
    sqlx::query("INSERT INTO address (address, account_id) VALUES ($1, $2)")
        .bind(normalize_address(&address))
        .bind(account.to_string())
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    // No-op while create_account adds the login: the entry comes after.
    crate::contacts::refresh_directory_entry(conn, account, None).await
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
    crate::calendar::create_default_calendar(conn, id, now()).await?;
    crate::contacts::create_default_book(conn, id, now()).await?;
    // The directory row is the last lock (docs/contacts.md 2.8).
    crate::contacts::create_directory_entry(conn, id, None).await?;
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

pub async fn account_by_address(conn: &mut Conn, address: &str) -> Result<Option<Account>> {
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

/// An account's first credential of a kind: `Conflict` if it has one.
/// Replacing one must end the sessions opened with the old one, under the
/// account lock that a login opening a session waits for, which only
/// `update_account` does ([`replace_credential`]).
pub async fn insert_credential(
    conn: &mut Conn,
    account: AccountId,
    kind: String,
    secret: String,
) -> Result<()> {
    sqlx::query("INSERT INTO credential (account_id, kind, secret) VALUES ($1, $2, $3)")
        .bind(account.to_string())
        .bind(kind)
        .bind(secret)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    Ok(())
}

/// Sets a credential whether or not the account had one. Only for a
/// caller that holds the account's row lock and ends its sessions in the
/// same transaction.
async fn replace_credential(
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

pub async fn credential(conn: &mut Conn, account: AccountId, kind: &str) -> Result<Option<String>> {
    sqlx::query_scalar("SELECT secret FROM credential WHERE account_id = $1 AND kind = $2")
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

/// The account row locked first: a password change holds it `FOR UPDATE`
/// from before it replaces the hash until it has deleted the sessions, so
/// this either sees the new hash and opens nothing, or inserts a session
/// the change then deletes. `FOR KEY SHARE` is the lock the session's
/// reference to the account takes anyway: it waits for exactly what a
/// plain insert did, and not for deliveries, which update the row's
/// counters without `FOR UPDATE`.
pub async fn create_login_web_session(
    conn: &mut Conn,
    token_hash: String,
    account: AccountId,
    password_hash: String,
    now: i64,
    expires_at: i64,
) -> Result<bool> {
    let disabled: Option<i64> =
        sqlx::query_scalar("SELECT disabled FROM account WHERE id = $1 FOR KEY SHARE")
            .bind(account.to_string())
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    if disabled != Some(0) {
        return Ok(false);
    }
    let current = credential(conn, account, "password").await?;
    if current.as_deref() != Some(password_hash.as_str()) {
        return Ok(false);
    }
    create_web_session(conn, token_hash, account, now, expires_at).await?;
    Ok(true)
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
pub async fn touch_web_session(conn: &mut Conn, token_hash: String, now: i64) -> Result<()> {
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
    Ok(
        sqlx::query("DELETE FROM web_session WHERE expires_at <= $1 OR last_seen_at <= $2")
            .bind(now)
            .bind(idle_cutoff)
            .execute(&mut *conn)
            .await
            .map_err(map_err)?
            .rows_affected(),
    )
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

pub async fn email_meta(conn: &mut Conn, account: AccountId, email: EmailId) -> Result<String> {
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

pub async fn quota(conn: &mut Conn, account: AccountId) -> Result<rp_store::Quota> {
    let row = sqlx::query("SELECT quota_used, quota_bytes FROM account WHERE id = $1")
        .bind(account.to_string())
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?
        .ok_or(StoreError::NotFound("account"))?;
    let used: i64 = row.try_get("quota_used").map_err(map_err)?;
    let limit: Option<i64> = row.try_get("quota_bytes").map_err(map_err)?;
    Ok(rp_store::Quota {
        used: used.max(0) as u64,
        limit: limit.map(|l| l.max(0) as u64),
    })
}

/// Adds `size` to the account's usage, first in the transaction of the
/// write it pays for. With `Enforce`, refuses with `OverQuota` when it
/// does not fit; the check and the addition are one statement on the
/// account row, so two writes cannot both pass on the same room
/// (docs/quota.md 1, rule 2).
pub(crate) async fn charge_quota(
    conn: &mut Conn,
    account: AccountId,
    size: i64,
    check: rp_store::QuotaCheck,
) -> Result<()> {
    let exempt = check == rp_store::QuotaCheck::Exempt;
    let charged: Option<i32> = sqlx::query_scalar(
        "UPDATE account SET quota_used = quota_used + $1 WHERE id = $2 \
         AND ($3 OR quota_bytes IS NULL OR quota_used + $1 <= quota_bytes) RETURNING 1",
    )
    .bind(size)
    .bind(account.to_string())
    .bind(exempt)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    match charged {
        Some(_) => Ok(()),
        None => Err(refused(Refusal::OverQuota)),
    }
}

pub async fn deliver(conn: &mut Conn, email: NewEmail) -> Result<Delivered> {
    let mut blobs = BlobChanges::default();
    let delivered = deliver_to(conn, email, false, &mut blobs).await?;
    blobs.apply(conn, now()).await?;
    Ok(delivered)
}

/// [`deliver`] as a part of a larger transaction, which applies `blobs` at
/// its end. With `note`, into the notes folder too: only `write_note` passes
/// it (docs/virtual-folders.md 2, rule 1).
pub(crate) async fn deliver_to(
    conn: &mut Conn,
    email: NewEmail,
    note: bool,
    blobs: &mut BlobChanges,
) -> Result<Delivered> {
    let account = email.account_id;
    let mut extra = email.extra_mailboxes.clone();
    extra.sort_unstable();
    extra.dedup();
    extra.retain(|m| *m != email.mailbox_id);
    let keywords = sorted_keywords(email.keywords.keywords.clone());
    if keywords.len() > MAX_KEYWORDS {
        return Err(refused(Refusal::TooManyKeywords));
    }
    let sys_flags = email.sys_flags | email.keywords.sys_flags;
    // The email, its placements (one modseq), then one log entry per
    // extra mailbox: change_log needs a sequence number per row.
    let first = reserve(conn, account, 2 + extra.len() as i64).await?;
    let (email_id, modseq) = (first, first + 1);
    // After `reserve`, which locks the account row and finds it missing.
    let size = i64::try_from(email.size).unwrap_or(i64::MAX);
    charge_quota(conn, account, size, email.quota).await?;
    let unseen = i64::from(sys_flags & flags::SEEN == 0);

    // A mailbox that is gone is refused, as for the other mailboxes
    // (`add_placement`) and for a copy: the caller named it, maybe after
    // looking it up just before another session deleted it. So is the
    // notes folder, but for a note.
    let uid: Option<i64> = sqlx::query_scalar(
        "UPDATE mailbox SET uid_next = uid_next + 1, highest_modseq = $1, \
         total = total + 1, unseen = unseen + $2 \
         WHERE account_id = $3 AND id = $4 AND (role IS DISTINCT FROM $5 OR $6) \
         RETURNING uid_next - 1",
    )
    .bind(modseq)
    .bind(unseen)
    .bind(account.to_string())
    .bind(email.mailbox_id)
    .bind(NOTES_ROLE)
    .bind(note)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    let Some(uid) = uid else {
        return Err(placement_refusal(conn, account, email.mailbox_id).await);
    };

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
    .bind(sys_flags)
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

    blobs.take(
        email.org_id.to_string(),
        email.blob_hash.0.clone(),
        email.size as i64,
    );

    if email.imip {
        // The iMIP worker picks it up (docs/calendar.md section 6.5).
        sqlx::query(
            "INSERT INTO calendar_imip_inbox (account_id, email_id, created_at) \
             VALUES ($1, $2, $3)",
        )
        .bind(account.to_string())
        .bind(email_id)
        .bind(now())
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    }

    // The Autocrypt worker picks it up when it has the field, or when the
    // account keeps state for its sender (docs/crypto.md 2.3).
    let mut crypto_inbox = email.crypto_inbox;
    if !crypto_inbox && let Some(from) = &email.autocrypt_from {
        let known: Option<i64> = sqlx::query_scalar(
            "SELECT 1::BIGINT FROM crypto_autocrypt_peer WHERE account_id = $1 AND address = $2",
        )
        .bind(account.to_string())
        .bind(from)
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?;
        crypto_inbox = known.is_some();
    }
    if crypto_inbox {
        sqlx::query(
            "INSERT INTO crypto_inbox (account_id, email_id, created_at) VALUES ($1, $2, $3)",
        )
        .bind(account.to_string())
        .bind(email_id)
        .bind(now())
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    }

    for mailbox in &extra {
        add_placement(conn, account, *mailbox, email_id, false, 1 - unseen, modseq).await?;
    }
    if !keywords.is_empty() {
        write_keywords(conn, account, email_id, &keywords).await?;
    }

    log_change(conn, account, email_id, "email", email_id, "c").await?;
    log_change(conn, account, modseq, "mailbox", email.mailbox_id, "u").await?;
    for (i, mailbox) in extra.iter().enumerate() {
        let seq = modseq + 1 + i as i64;
        log_change(conn, account, seq, "mailbox", *mailbox, "u").await?;
    }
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
    lock_account(conn, account).await?;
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
    let mut blobs = BlobChanges::default();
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
            sqlx::query("DELETE FROM email_keyword WHERE account_id = $1 AND email_id = $2")
                .bind(account.to_string())
                .bind(row.email_id)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
            blobs.release(org, row.blob_hash.0.clone(), 1);
            sqlx::query("UPDATE account SET quota_used = quota_used - $1 WHERE id = $2")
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
    blobs.apply(conn, now()).await?;
    Ok(expunged)
}

pub(crate) fn refused(why: Refusal) -> StoreError {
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

/// STORE UNCHANGEDSINCE. The account row is locked before anything is
/// read: every change reserves its sequence on that row, so no other
/// change can commit between the modseq check and this one's update.
pub async fn update_flags_unchanged_since(
    conn: &mut Conn,
    account: AccountId,
    mailbox: MailboxId,
    uids: Vec<Uid>,
    change: FlagUpdate,
    unchanged_since: Seq,
) -> Result<ConditionalFlags> {
    lock_account(conn, account).await?;
    let mut allowed = Vec::with_capacity(uids.len());
    let mut modified = Vec::new();
    for uid in uids {
        match message_by_uid(conn, account, mailbox, uid).await? {
            Some(row) if row.modseq > unchanged_since => modified.push(uid),
            Some(_) => allowed.push(uid),
            None => {}
        }
    }
    modified.sort_unstable();
    modified.dedup();
    let changed = update_flags(conn, account, mailbox, allowed, change).await?;
    Ok(ConditionalFlags { changed, modified })
}

/// One statement, so no account lock is needed: the row lock decides which
/// of two sessions asking at once gets the messages, and the loser's
/// condition is checked again against the winner's mark.
pub async fn claim_recent(
    conn: &mut Conn,
    account: AccountId,
    mailbox: MailboxId,
    through: Uid,
) -> Result<Option<Uid>> {
    let from: Option<i64> = sqlx::query_scalar(
        "WITH old AS (SELECT recent_uid FROM mailbox \
           WHERE account_id = $1 AND id = $2 AND recent_uid <= $3 FOR UPDATE) \
         UPDATE mailbox SET recent_uid = $3 + 1 FROM old \
         WHERE account_id = $1 AND id = $2 RETURNING old.recent_uid",
    )
    .bind(account.to_string())
    .bind(mailbox)
    .bind(i64::from(through))
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(from.map(|uid| uid as Uid))
}

pub async fn recent_from(conn: &mut Conn, account: AccountId, mailbox: MailboxId) -> Result<Uid> {
    let from: Option<i64> =
        sqlx::query_scalar("SELECT recent_uid FROM mailbox WHERE account_id = $1 AND id = $2")
            .bind(account.to_string())
            .bind(mailbox)
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    from.map(|uid| uid as Uid)
        .ok_or(StoreError::NotFound("mailbox"))
}

/// The columns `recent`, `deleted`, `size` and `deleted_storage` for the
/// mailbox `b` of a query, each counted only if wanted and zero otherwise.
/// Only these fixed fragments go into the SQL.
fn count_columns(wanted: CountsWanted) -> String {
    let recent = "(SELECT count(*) FROM mailbox_message m \
         WHERE m.account_id = b.account_id AND m.mailbox_id = b.id \
           AND m.uid >= b.recent_uid)";
    let deleted = "(SELECT count(*) FROM mailbox_message m \
         WHERE m.account_id = b.account_id AND m.mailbox_id = b.id AND m.deleted <> 0)";
    // `sum` of a bigint is a numeric; it fits a bigint for any mailbox
    // the size limit lets through.
    let size = "(SELECT coalesce(sum(e.size), 0)::bigint FROM mailbox_message m \
         JOIN email e ON e.account_id = m.account_id AND e.id = m.email_id \
         WHERE m.account_id = b.account_id AND m.mailbox_id = b.id)";
    // `\Deleted` is per mailbox: a message flagged in another mailbox
    // does not count here.
    let deleted_storage = "(SELECT coalesce(sum(e.size), 0)::bigint FROM mailbox_message m \
         JOIN email e ON e.account_id = m.account_id AND e.id = m.email_id \
         WHERE m.account_id = b.account_id AND m.mailbox_id = b.id AND m.deleted <> 0)";
    let pick = |on: bool, column: &'static str| if on { column } else { "0::bigint" };
    format!(
        "{} AS recent, {} AS deleted, {} AS size, {} AS deleted_storage",
        pick(wanted.recent, recent),
        pick(wanted.deleted, deleted),
        pick(wanted.size, size),
        pick(wanted.deleted_storage, deleted_storage),
    )
}

fn counts_from(row: &sqlx::postgres::PgRow) -> Result<MailboxCounts> {
    let count = |column: &str| -> Result<i64> { row.try_get(column).map_err(map_err) };
    Ok(MailboxCounts {
        recent: count("recent")? as u32,
        deleted: count("deleted")? as u32,
        size: count("size")? as u64,
        deleted_storage: count("deleted_storage")? as u64,
    })
}

/// One statement, so the counts and the mailbox's counters are one state.
pub async fn mailbox_counts(
    conn: &mut Conn,
    account: AccountId,
    mailbox: MailboxId,
    wanted: CountsWanted,
) -> Result<(Mailbox, MailboxCounts)> {
    let sql = format!(
        "SELECT b.id, b.parent_id, b.name, b.role, b.uidvalidity, b.uid_next, \
           b.highest_modseq, b.total, b.unseen, b.subscribed, {} \
         FROM mailbox b WHERE b.account_id = $1 AND b.id = $2",
        count_columns(wanted)
    );
    // Fixed fragments only: see `count_columns`.
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(account.to_string())
        .bind(mailbox)
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?
        .ok_or(StoreError::NotFound("mailbox"))?;
    Ok((mailbox_from(&row)?, counts_from(&row)?))
}

/// The mailbox at `parts`, made with every ancestor that is missing; `None`
/// for no parts. The caller holds the account lock, so the names it finds
/// stay as they are until the transaction ends.
async fn ensure_path(
    conn: &mut Conn,
    account: AccountId,
    parts: &[String],
    subscribed: bool,
) -> Result<Option<Mailbox>> {
    let mut parent: Option<Mailbox> = None;
    for part in parts {
        // Checked here too: a lookup by a name with the delimiter in one
        // part would find a mailbox further down.
        check_mailbox_name(part)?;
        let name = match &parent {
            Some(parent) => format!("{}{DELIMITER}{part}", parent.name),
            None => part.clone(),
        };
        parent = Some(match mailbox_by_name(conn, account, &name).await? {
            Some(existing) => existing,
            None => {
                let new = NewMailbox {
                    parent_id: parent.as_ref().map(|p| p.id),
                    name: part.clone(),
                    subscribed,
                };
                insert_mailbox(conn, account, new, Subscriptions::ByName).await?
            }
        });
    }
    Ok(parent)
}

/// In the caller's transaction: a refusal takes back the parents made.
pub async fn create_mailbox_path(
    conn: &mut Conn,
    account: AccountId,
    path: Vec<String>,
    subscribed: bool,
) -> Result<Mailbox> {
    lock_account(conn, account).await?;
    let (leaf, parents) = path.split_last().ok_or(refused(Refusal::InvalidName))?;
    let parent = ensure_path(conn, account, parents, subscribed).await?;
    let new = NewMailbox {
        parent_id: parent.map(|p| p.id),
        name: leaf.clone(),
        subscribed,
    };
    insert_mailbox(conn, account, new, Subscriptions::ByName).await
}

/// In the caller's transaction, as [`create_mailbox_path`].
pub async fn rename_mailbox_path(
    conn: &mut Conn,
    account: AccountId,
    from: String,
    to: Vec<String>,
) -> Result<Mailbox> {
    lock_account(conn, account).await?;
    let source = mailbox_by_name(conn, account, &from)
        .await?
        .ok_or(refused(Refusal::NoMailbox))?;
    // Renaming to the name it has is renaming to a name that exists
    // (RFC 9051 6.3.6).
    if to.join(&DELIMITER.to_string()) == source.name {
        return Err(refused(Refusal::NameTaken));
    }
    let (leaf, parents) = to.split_last().ok_or(refused(Refusal::InvalidName))?;
    // A parent made under the source is refused by the update as a cycle.
    let parent = ensure_path(conn, account, parents, false).await?;
    let change = MailboxChange {
        name: Some(leaf.clone()),
        parent_id: Some(parent.map(|p| p.id)),
        subscribed: None,
    };
    relocate_mailbox(conn, account, source.id, change, Subscriptions::ByName).await
}

/// In the caller's transaction: neither the mailbox nor the parents made
/// for it are left behind if the move fails.
pub async fn create_mailbox_from(
    conn: &mut Conn,
    account: AccountId,
    path: Vec<String>,
    from: MailboxId,
) -> Result<Mailbox> {
    let created = create_mailbox_path(conn, account, path, false).await?;
    if mailbox_row(conn, account, from).await?.is_none() {
        return Err(refused(Refusal::NoMailbox));
    }
    let uids: Vec<i64> = sqlx::query_scalar(
        "SELECT uid FROM mailbox_message WHERE account_id = $1 AND mailbox_id = $2 ORDER BY uid",
    )
    .bind(account.to_string())
    .bind(from)
    .fetch_all(&mut *conn)
    .await
    .map_err(map_err)?;
    if !uids.is_empty() {
        let uids = uids.into_iter().map(|uid| uid as Uid).collect();
        move_messages(conn, account, from, uids, created.id).await?;
    }
    mailbox_row(conn, account, created.id)
        .await?
        .ok_or(StoreError::NotFound("mailbox"))
}

pub async fn vanished(
    conn: &mut Conn,
    account: AccountId,
    mailbox: MailboxId,
    since: Seq,
) -> Result<Option<Vec<Uid>>> {
    let floor: Option<i64> =
        sqlx::query_scalar("SELECT tombstone_floor FROM mailbox WHERE account_id = $1 AND id = $2")
            .bind(account.to_string())
            .bind(mailbox)
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    let Some(floor) = floor else {
        return Err(StoreError::NotFound("mailbox"));
    };
    // Tombstones at or below the floor may have been purged.
    if since < floor {
        return Ok(None);
    }
    let uids: Vec<i64> = sqlx::query_scalar(
        "SELECT uid FROM mailbox_tombstone \
         WHERE account_id = $1 AND mailbox_id = $2 AND modseq > $3 ORDER BY uid",
    )
    .bind(account.to_string())
    .bind(mailbox)
    .bind(since)
    .fetch_all(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(Some(uids.into_iter().map(|uid| uid as Uid).collect()))
}

pub async fn first_removal(
    conn: &mut Conn,
    account: AccountId,
    mailbox: MailboxId,
    uids: &[Uid],
) -> Result<Option<Seq>> {
    if uids.is_empty() {
        return Ok(None);
    }
    let wanted: Vec<i64> = uids.iter().map(|&uid| i64::from(uid)).collect();
    // A UID has at most one tombstone in a mailbox (the primary key).
    let (found, lowest): (i64, Option<i64>) = sqlx::query_as(
        "SELECT count(*), min(modseq) FROM mailbox_tombstone \
         WHERE account_id = $1 AND mailbox_id = $2 AND uid = ANY($3)",
    )
    .bind(account.to_string())
    .bind(mailbox)
    .bind(&wanted)
    .fetch_one(&mut *conn)
    .await
    .map_err(map_err)?;
    let mut distinct = wanted;
    distinct.sort_unstable();
    distinct.dedup();
    if found < distinct.len() as i64 {
        return Ok(None);
    }
    Ok(lowest)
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
    lock_account(conn, account).await?;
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
        if sys_flags != row.sys_flags || deleted != row.deleted || new_keywords != row.keywords {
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
            set_email_flags(conn, account, row.email_id, sys_flags, seen_delta, seq).await?;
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
        sqlx::query("UPDATE mailbox SET highest_modseq = $1 WHERE account_id = $2 AND id = $3")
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

pub(crate) async fn mailbox_row(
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

/// Why a mailbox took no message: gone, or the notes folder.
async fn placement_refusal(conn: &mut Conn, account: AccountId, mailbox: MailboxId) -> StoreError {
    match mailbox_row(conn, account, mailbox).await {
        Ok(Some(_)) => refused(Refusal::NotesMailbox),
        Ok(None) => refused(Refusal::NoMailbox),
        Err(error) => error,
    }
}

/// Puts an email in a mailbox under the next UID. In the notes folder only
/// a note: one the user moved out and puts back (docs/virtual-folders.md
/// 2, rule 1). A new note goes there as a new email (`deliver_to`).
async fn add_placement(
    conn: &mut Conn,
    account: AccountId,
    mailbox: MailboxId,
    email: EmailId,
    deleted: bool,
    seen: i64,
    seq: Seq,
) -> Result<Uid> {
    let uid: Option<i64> = sqlx::query_scalar(
        "UPDATE mailbox SET uid_next = uid_next + 1, highest_modseq = $1, \
         total = total + 1, unseen = unseen + $2 \
         WHERE account_id = $3 AND id = $4 AND (role IS DISTINCT FROM $5 \
           OR EXISTS (SELECT 1 FROM note n WHERE n.account_id = $3 AND n.email_id = $6)) \
         RETURNING uid_next - 1",
    )
    .bind(seq)
    .bind(1 - seen)
    .bind(account.to_string())
    .bind(mailbox)
    .bind(NOTES_ROLE)
    .bind(email)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    let Some(uid) = uid else {
        return Err(placement_refusal(conn, account, mailbox).await);
    };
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
    blobs: &mut BlobChanges,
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
    blobs.release(org, hash, 1);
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
    blobs: &mut BlobChanges,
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
        drop_email(conn, account, email, seq, blobs).await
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
    blobs: &mut BlobChanges,
) -> Result<()> {
    let row =
        sqlx::query("SELECT org_id, blob_hash, size FROM email WHERE account_id = $1 AND id = $2")
            .bind(account.to_string())
            .bind(source)
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?
            .ok_or(StoreError::NotFound("email"))?;
    let org: String = row.try_get("org_id").map_err(map_err)?;
    let hash: String = row.try_get("blob_hash").map_err(map_err)?;
    let size: i64 = row.try_get("size").map_err(map_err)?;
    // A new email is new usage: a COPY is a write the user asked for
    // (docs/quota.md 1, rules 1 and 2).
    charge_quota(conn, account, size, rp_store::QuotaCheck::Enforce).await?;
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
    blobs.take(org, hash, size);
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
    lock_account(conn, account).await?;
    if mailbox_row(conn, account, to).await?.is_none() {
        return Err(refused(Refusal::NoMailbox));
    }
    let mut pairs = Vec::with_capacity(uids.len());
    let mut blobs = BlobChanges::default();
    for uid in uids {
        let Some(row) = message_by_uid(conn, account, from, uid).await? else {
            continue;
        };
        // An email is in a mailbox at most once, so a second copy
        // into the same place has to be an email of its own.
        let email = if uid_in(conn, account, to, row.email_id).await?.is_some() {
            let id = next_seq(conn, account).await?;
            clone_email(conn, account, row.email_id, id, &mut blobs).await?;
            id
        } else {
            row.email_id
        };
        let seq = next_seq(conn, account).await?;
        let seen = seen_of(row.sys_flags);
        let new_uid = add_placement(conn, account, to, email, row.deleted, seen, seq).await?;
        if email == row.email_id {
            log_change(conn, account, seq, "email", email, "u").await?;
        }
        pairs.push((uid, new_uid));
    }
    if !pairs.is_empty() {
        log_mailboxes(conn, account, vec![to]).await?;
    }
    blobs.apply(conn, now()).await?;
    Ok(pairs)
}

pub async fn move_messages(
    conn: &mut Conn,
    account: AccountId,
    from: MailboxId,
    uids: Vec<Uid>,
    to: MailboxId,
) -> Result<Vec<(Uid, Uid)>> {
    lock_account(conn, account).await?;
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
            None => add_placement(conn, account, to, row.email_id, row.deleted, seen, seq).await?,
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
    lock_account(conn, account).await?;
    let current = self::email(conn, account, id)
        .await?
        .ok_or(StoreError::NotFound("email"))?;
    // The deltas apply to `current`, read under the lock, so a change
    // another session made since the caller's read is kept.
    let (mut sys_flags, mut keywords) = match change.keywords {
        Some(set) => (set.sys_flags, set.keywords),
        None => (current.sys_flags, current.keywords.clone()),
    };
    sys_flags |= change.add_keywords.sys_flags;
    sys_flags &= !change.remove_keywords.sys_flags;
    keywords.extend(change.add_keywords.keywords);
    keywords.retain(|keyword| !change.remove_keywords.keywords.contains(keyword));
    let keywords = sorted_keywords(keywords);
    if keywords.len() > MAX_KEYWORDS {
        return Err(refused(Refusal::TooManyKeywords));
    }
    let held: Vec<MailboxId> = current.mailboxes.iter().map(|m| m.mailbox_id).collect();
    let mut wanted = change.mailboxes.unwrap_or_else(|| held.clone());
    wanted.extend(change.add_mailboxes);
    wanted.retain(|mailbox| !change.remove_mailboxes.contains(mailbox));
    wanted.sort_unstable();
    wanted.dedup();
    if wanted.is_empty() {
        return Err(refused(Refusal::NoMailboxes));
    }
    // Compared in the same order: the database's collation need not sort
    // as Rust does.
    let keywords_changed = keywords != sorted_keywords(current.keywords.clone());
    let flags_changed = sys_flags != current.sys_flags || keywords_changed;
    let removed: Vec<_> = current
        .mailboxes
        .iter()
        .filter(|m| !wanted.contains(&m.mailbox_id))
        .collect();
    let added: Vec<MailboxId> = wanted
        .iter()
        .filter(|m| !held.contains(m))
        .copied()
        .collect();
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
    if keywords_changed {
        write_keywords(conn, account, id, &keywords).await?;
    }
    if flags_changed {
        set_email_flags(conn, account, id, sys_flags, old_seen - new_seen, seq).await?;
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
    let mut blobs = BlobChanges::default();
    let destroyed = destroy_emails_with(conn, account, emails, &mut blobs).await?;
    blobs.apply(conn, now()).await?;
    Ok(destroyed)
}

/// [`destroy_emails`] as a part of a larger transaction, which applies
/// `blobs` at its end.
pub(crate) async fn destroy_emails_with(
    conn: &mut Conn,
    account: AccountId,
    emails: Vec<EmailId>,
    blobs: &mut BlobChanges,
) -> Result<Vec<EmailId>> {
    lock_account(conn, account).await?;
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
        drop_email(conn, account, id, seq, blobs).await?;
        destroyed.push(id);
    }
    log_mailboxes(conn, account, touched).await?;
    Ok(destroyed)
}

pub async fn destroy_unsent_email(
    conn: &mut Conn,
    account: AccountId,
    id: EmailId,
    expected: rp_store::UnsentEmail,
) -> Result<rp_store::UnsentDestroy> {
    use rp_store::UnsentDestroy;
    // Held until the transaction ends, so nothing changes or submits the
    // email between the checks and the destroy. A submission is recorded
    // under the same lock (`reserve`).
    lock_account(conn, account).await?;
    let Some(current) = self::email(conn, account, id).await? else {
        return Ok(UnsentDestroy::Missing);
    };
    // The rare path of a refused send only, so no index for it: the
    // account's submissions are read. Before the comparison, so that a
    // send (which also moves the email to Sent) is told apart from a
    // change.
    let submitted: Option<i64> = sqlx::query_scalar(
        "SELECT 1::BIGINT FROM email_submission \
         WHERE account_id = $1 AND email_id = $2 LIMIT 1",
    )
    .bind(account.to_string())
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    if submitted.is_some() {
        return Ok(UnsentDestroy::Submitted);
    }
    // A send that has read the email may have queued its message and not
    // yet recorded it (`begin_sending`).
    let sending: Option<i64> = sqlx::query_scalar(
        "SELECT 1::BIGINT FROM email_sending \
         WHERE account_id = $1 AND email_id = $2 LIMIT 1",
    )
    .bind(account.to_string())
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    if sending.is_some() {
        return Ok(UnsentDestroy::Sending);
    }
    let mut held: Vec<MailboxId> = current.mailboxes.iter().map(|m| m.mailbox_id).collect();
    held.sort_unstable();
    let mut wanted = expected.mailboxes;
    wanted.sort_unstable();
    wanted.dedup();
    let unchanged = held == wanted
        && current.mailboxes.iter().all(|m| !m.deleted)
        && current.sys_flags == expected.keywords.sys_flags
        && sorted_keywords(current.keywords) == sorted_keywords(expected.keywords.keywords);
    if !unchanged {
        return Ok(UnsentDestroy::Changed);
    }
    destroy_emails(conn, account, vec![id]).await?;
    Ok(UnsentDestroy::Destroyed)
}

fn check_mailbox_name(name: &str) -> Result<()> {
    if name.is_empty() || name.contains(DELIMITER) || name.chars().any(char::is_control) {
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
        None if name.eq_ignore_ascii_case("INBOX") => Err(refused(Refusal::NameTaken)),
        None => Ok(name.to_owned()),
    }
}

/// Who owns a subscription when a mailbox is made, renamed or deleted
/// (see migration 0017).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Subscriptions {
    /// IMAP: subscriptions belong to names (RFC 9051 6.3.7). A mailbox
    /// made at a name that stayed subscribed takes the subscription back;
    /// a rename leaves the old names subscribed (RFC 9051 6.3.6) and
    /// carries the subscription to the new ones, which 6.3.6 allows; a
    /// delete leaves the name subscribed.
    ByName,
    /// JMAP: `isSubscribed` belongs to the mailbox and is what the client
    /// asked for. A subscription left at a name the mailbox now takes is
    /// dropped, and nothing stays behind at an old name.
    ByMailbox,
}

/// JMAP's create: see [`Subscriptions::ByMailbox`].
pub async fn create_mailbox(
    conn: &mut Conn,
    account: AccountId,
    new: NewMailbox,
) -> Result<Mailbox> {
    insert_mailbox(conn, account, new, Subscriptions::ByMailbox).await
}

async fn insert_mailbox(
    conn: &mut Conn,
    account: AccountId,
    new: NewMailbox,
    subscriptions: Subscriptions,
) -> Result<Mailbox> {
    insert_mailbox_with_role(conn, account, new, subscriptions, None).await
}

/// [`insert_mailbox`] with a role: only `write_note` gives one, the notes
/// folder's.
pub(crate) async fn insert_mailbox_with_role(
    conn: &mut Conn,
    account: AccountId,
    new: NewMailbox,
    subscriptions: Subscriptions,
    role: Option<&str>,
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
    // Nothing goes under the notes folder (rule 2).
    if parent.as_ref().and_then(|p| p.role.as_deref()) == Some(NOTES_ROLE) {
        return Err(refused(Refusal::NotesMailbox));
    }
    let name = full_name(parent.as_ref(), &new.name)?;
    if mailbox_by_name(conn, account, &name).await?.is_some() {
        return Err(refused(Refusal::NameTaken));
    }
    let lost = take_lost_subscription(conn, account, &name).await?;
    let subscribed = new.subscribed || (lost && subscriptions == Subscriptions::ByName);
    sqlx::query(
        "INSERT INTO mailbox (account_id, id, parent_id, name, role, uidvalidity, \
         uid_next, highest_modseq, tombstone_floor, total, unseen, subscribed) \
         VALUES ($1, $2, $3, $4, $7, $5, 1, $2, 0, 0, 0, $6)",
    )
    .bind(account.to_string())
    .bind(id)
    .bind(new.parent_id)
    .bind(&name)
    .bind(uidvalidity_for(id))
    .bind(i64::from(subscribed))
    .bind(role)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    log_change(conn, account, id, "mailbox", id, "c").await?;
    mailbox_row(conn, account, id)
        .await?
        .ok_or(StoreError::NotFound("mailbox"))
}

/// Removes `name` from the subscribed names that have no mailbox, because
/// a mailbox is taking it; true if it was there (see migration 0017).
async fn take_lost_subscription(conn: &mut Conn, account: AccountId, name: &str) -> Result<bool> {
    let found = sqlx::query("DELETE FROM lost_subscription WHERE account_id = $1 AND name = $2")
        .bind(account.to_string())
        .bind(name)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    Ok(found.rows_affected() > 0)
}

pub async fn lost_subscriptions(conn: &mut Conn, account: AccountId) -> Result<Vec<String>> {
    sqlx::query_scalar("SELECT name FROM lost_subscription WHERE account_id = $1 ORDER BY name")
        .bind(account.to_string())
        .fetch_all(&mut *conn)
        .await
        .map_err(map_err)
}

/// IMAP's SUBSCRIBE and UNSUBSCRIBE: the name is looked up under the
/// account's lock, so a RENAME or DELETE in another session happens wholly
/// before or after. A mailbox gets its subscription changed; a name without
/// one stays or stops being a lost subscription. False only for SUBSCRIBE
/// of a name that is neither a mailbox nor subscribed already (RFC 9051
/// 6.3.7 lets the server refuse it); UNSUBSCRIBE of any name succeeds
/// (6.3.8).
pub async fn set_subscription(
    conn: &mut Conn,
    account: AccountId,
    name: &str,
    subscribed: bool,
) -> Result<bool> {
    lock_account(conn, account).await?;
    if let Some(mailbox) = mailbox_by_name(conn, account, name).await? {
        if mailbox.subscribed != subscribed {
            let change = MailboxChange {
                subscribed: Some(subscribed),
                ..MailboxChange::default()
            };
            relocate_mailbox(conn, account, mailbox.id, change, Subscriptions::ByName).await?;
        }
        return Ok(true);
    }
    if subscribed {
        let lost: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM lost_subscription WHERE account_id = $1 AND name = $2",
        )
        .bind(account.to_string())
        .bind(name)
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?;
        return Ok(lost.is_some());
    }
    take_lost_subscription(conn, account, name).await?;
    Ok(true)
}

/// Keeps `name` subscribed now that it has no mailbox, up to
/// [`rp_store::MAX_LOST_SUBSCRIPTIONS`] names per account: past that, a
/// name is not kept, so a client cannot grow the table without end.
async fn keep_lost_subscription(conn: &mut Conn, account: AccountId, name: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO lost_subscription (account_id, name) \
         SELECT $1, $2 \
         WHERE (SELECT count(*) FROM lost_subscription WHERE account_id = $1) < $3 \
         ON CONFLICT DO NOTHING",
    )
    .bind(account.to_string())
    .bind(name)
    .bind(rp_store::MAX_LOST_SUBSCRIPTIONS as i64)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(())
}

/// What IMAP's LIST and LSUB read. Run inside one snapshot (see
/// `PostgresStore::mailbox_listing`).
pub async fn mailbox_listing(
    conn: &mut Conn,
    account: AccountId,
    wanted: CountsWanted,
    counted: &(dyn Fn(&Mailbox) -> bool + Sync),
) -> Result<rp_store::MailboxListing> {
    let mailboxes = mailboxes(conn, account).await?;
    let lost_subscriptions = lost_subscriptions(conn, account).await?;
    let mut counts = std::collections::HashMap::new();
    // Picked from the mailboxes read in this snapshot, so the counts are
    // of the mailboxes as listed; not looked at when nothing is counted,
    // to hold the connection no longer than the reads take.
    let ids: Vec<MailboxId> = if wanted.any() {
        mailboxes
            .iter()
            .filter(|mailbox| counted(mailbox))
            .map(|mailbox| mailbox.id)
            .collect()
    } else {
        Vec::new()
    };
    if !ids.is_empty() {
        // One statement for every mailbox, instead of one per mailbox.
        let sql = format!(
            "SELECT b.id, {} FROM mailbox b WHERE b.account_id = $1 AND b.id = ANY($2)",
            count_columns(wanted)
        );
        // Fixed fragments only: see `count_columns`.
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(account.to_string())
            .bind(ids)
            .fetch_all(&mut *conn)
            .await
            .map_err(map_err)?;
        for row in rows {
            let id: i64 = row.try_get("id").map_err(map_err)?;
            counts.insert(id, counts_from(&row)?);
        }
    }
    Ok(rp_store::MailboxListing {
        mailboxes,
        lost_subscriptions,
        counts,
    })
}

/// JMAP's update, and IMAP's SUBSCRIBE: see [`Subscriptions::ByMailbox`].
pub async fn update_mailbox(
    conn: &mut Conn,
    account: AccountId,
    id: MailboxId,
    change: MailboxChange,
) -> Result<Mailbox> {
    relocate_mailbox(conn, account, id, change, Subscriptions::ByMailbox).await
}

async fn relocate_mailbox(
    conn: &mut Conn,
    account: AccountId,
    id: MailboxId,
    change: MailboxChange,
    subscriptions: Subscriptions,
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
    let mut subscribed = change.subscribed.unwrap_or(current.subscribed);
    let relocated = leaf != current.leaf() || parent_id != current.parent_id;
    if !relocated && subscribed == current.subscribed {
        return Ok(current);
    }

    let mut name = current.name.clone();
    // Descendants, with their new names.
    let mut children: Vec<(&Mailbox, String)> = Vec::new();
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
                // Nothing goes under the notes folder (rule 2).
                if parent.role.as_deref() == Some(NOTES_ROLE) {
                    return Err(refused(Refusal::NotesMailbox));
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
            children.push((child, renamed));
        }
    }
    let moved = name != current.name;
    let by_name = subscriptions == Subscriptions::ByName;
    if moved && take_lost_subscription(conn, account, &name).await? && by_name {
        subscribed = true;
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
    // Logged before the descendants' changes, which take later numbers:
    // logs of one kind must use increasing numbers (see `next_seq`).
    log_change(conn, account, seq, "mailbox", id, "u").await?;
    for (child, renamed) in &children {
        let taken = take_lost_subscription(conn, account, renamed).await? && by_name;
        sqlx::query(
            "UPDATE mailbox SET name = $1, subscribed = subscribed | $2 \
             WHERE account_id = $3 AND id = $4",
        )
        .bind(renamed)
        .bind(i64::from(taken))
        .bind(account.to_string())
        .bind(child.id)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
        if taken && !child.subscribed {
            let seq = next_seq(conn, account).await?;
            log_change(conn, account, seq, "mailbox", child.id, "u").await?;
        }
    }
    // RFC 9051 6.3.6: a rename does not change the subscription of the
    // old names, which no longer have a mailbox.
    if moved && by_name {
        let old = std::iter::once(&current).chain(children.iter().map(|(child, _)| *child));
        for mailbox in old.filter(|m| m.subscribed) {
            keep_lost_subscription(conn, account, &mailbox.name).await?;
        }
    }
    mailbox_row(conn, account, id)
        .await?
        .ok_or(StoreError::NotFound("mailbox"))
}

/// IMAP's DELETE: the name is looked up under the account's lock, so a
/// RENAME in another session cannot make it delete the renamed mailbox,
/// and the name of a subscribed mailbox stays subscribed. Returns the id
/// of the mailbox deleted.
pub async fn destroy_mailbox_path(
    conn: &mut Conn,
    account: AccountId,
    name: &str,
) -> Result<MailboxId> {
    lock_account(conn, account).await?;
    let mailbox = mailbox_by_name(conn, account, name)
        .await?
        .ok_or(refused(Refusal::NoMailbox))?;
    destroy_mailbox(conn, account, mailbox.id, true, true).await?;
    Ok(mailbox.id)
}

/// With `keep_subscription` (IMAP's DELETE), a subscribed mailbox leaves
/// its name subscribed; JMAP's destroy does not (see [`Subscriptions`]).
pub async fn destroy_mailbox(
    conn: &mut Conn,
    account: AccountId,
    id: MailboxId,
    remove_emails: bool,
    keep_subscription: bool,
) -> Result<()> {
    // Taken first for the account lock; the log below needs a
    // number after those of the emails.
    next_seq(conn, account).await?;
    let current = mailbox_row(conn, account, id)
        .await?
        .ok_or(StoreError::NotFound("mailbox"))?;
    // The notes folder may go, as a folder of the user's may: the next
    // note makes it again.
    if current.role.is_some() && current.role.as_deref() != Some(NOTES_ROLE) {
        return Err(refused(Refusal::RoleMailbox));
    }
    let children: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM mailbox WHERE account_id = $1 AND parent_id = $2")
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
    let mut blobs = BlobChanges::default();
    for email in held {
        let seq = next_seq(conn, account).await?;
        release_email(conn, account, email, seq, &mut blobs).await?;
    }
    // The name stays subscribed without its mailbox (see migration 0017).
    if keep_subscription && current.subscribed {
        keep_lost_subscription(conn, account, &current.name).await?;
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
    log_change(conn, account, seq, "mailbox", id, "d").await?;
    blobs.apply(conn, now()).await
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

fn rcpt_from(row: &sqlx::postgres::PgRow) -> Result<rp_store::QueuedRcpt> {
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
        delay_notified: row.try_get::<i64, _>("delay_notified").map_err(map_err)? != 0,
    })
}

async fn trace(conn: &mut Conn, event: &rp_store::DeliveryEvent) -> Result<()> {
    // Time-ordered ids keep the trace in order without a sequence.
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
    let mut blobs = BlobChanges::default();
    enqueue_with(conn, message, &mut blobs).await?;
    blobs.apply(conn, now()).await
}

/// [`enqueue`] as a part of a larger transaction, which applies `blobs` at
/// its end.
pub(crate) async fn enqueue_with(
    conn: &mut Conn,
    message: rp_store::NewQueuedMessage,
    blobs: &mut BlobChanges,
) -> Result<()> {
    keep_account(conn, message.account_id).await?;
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
    blobs.take(
        message.org_id.to_string(),
        message.blob_hash.0.clone(),
        message.size as i64,
    );
    Ok(())
}

/// Leases due recipients. Under READ COMMITTED, two claims can pick the
/// same rows in their subqueries; the second then waits for the first's
/// row locks. `FOR UPDATE SKIP LOCKED` makes each claim lock what it picks
/// and pass over rows another claim holds, so nodes neither block each
/// other nor lease one recipient twice. The outer conditions repeat the
/// inner ones so a row re-checked after a lock wait is seen to be no
/// longer due.
const CLAIM_DELIVERIES: &str = "UPDATE queue_rcpt SET lease_owner = $1, lease_expires_at = $2, \
     next_attempt_at = $2, updated_at = $3 \
     WHERE status = 'pending' AND next_attempt_at <= $3 \
     AND (message_id, rcpt) IN (SELECT message_id, rcpt FROM queue_rcpt \
     WHERE status = 'pending' AND next_attempt_at <= $3 \
     ORDER BY next_attempt_at LIMIT $4 FOR UPDATE SKIP LOCKED) \
     RETURNING message_id, rcpt, domain, status, attempts, next_attempt_at, \
     lease_owner, lease_expires_at, last_reply, delay_notified";

pub async fn claim_deliveries(
    conn: &mut Conn,
    lease_owner: String,
    now: i64,
    lease_until: i64,
    limit: i64,
) -> Result<Vec<rp_store::QueuedRcpt>> {
    sqlx::query(CLAIM_DELIVERIES)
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

pub async fn queued_message(conn: &mut Conn, id: &str) -> Result<Option<rp_store::QueuedMessage>> {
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

pub async fn add_delivery_event(conn: &mut Conn, event: rp_store::DeliveryEvent) -> Result<()> {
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
    // The messages first, in the order `delete_account` takes them.
    let sql = format!("{FINISHED} ORDER BY id FOR UPDATE");
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(before)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    for table in ["delivery_event", "queue_rcpt"] {
        let statement = format!("DELETE FROM {table} WHERE message_id IN ({FINISHED})");
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .bind(before)
            .execute(&mut *conn)
            .await
            .map_err(map_err)?;
    }
    Ok(
        sqlx::query("DELETE FROM queue_message WHERE done_at IS NOT NULL AND done_at < $1")
            .bind(before)
            .execute(&mut *conn)
            .await
            .map_err(map_err)?
            .rows_affected(),
    )
}

const DKIM_COLUMNS: &str =
    "domain, algorithm, selector, private_key, created_at, state, activated_at";

fn dkim_from(row: &sqlx::postgres::PgRow) -> Result<rp_store::DkimKeyRecord> {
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

pub async fn dkim_keys(conn: &mut Conn, domain: &str) -> Result<Vec<rp_store::DkimKeyRecord>> {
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

pub async fn add_dkim_key(conn: &mut Conn, key: rp_store::DkimKeyRecord) -> Result<bool> {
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

pub async fn delete_dkim_key(conn: &mut Conn, domain: String, selector: String) -> Result<()> {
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
    let owned: Option<String> =
        sqlx::query_scalar("SELECT address FROM address WHERE account_id = $1 AND address = $2")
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
    sqlx::query("UPDATE upload SET email_id = $1 WHERE account_id = $2 AND blob_hash = $3")
        .bind(email)
        .bind(account.to_string())
        .bind(&hash.0)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    Ok(())
}

pub async fn delete_expired_uploads(conn: &mut Conn, now: i64) -> Result<u64> {
    // An upload is kept while the email built from it exists.
    const EXPIRED: &str = "expires_at <= $1 \
         AND (email_id IS NULL OR NOT EXISTS (SELECT 1 FROM email e \
         WHERE e.account_id = upload.account_id AND e.id = upload.email_id))";
    // Locked in the order `delete_account` takes them, and only then
    // deleted, by a statement that sees what others did to them until now:
    // renewed them, or built an email from them.
    let sql = format!(
        "SELECT account_id, blob_hash FROM upload WHERE {EXPIRED} \
         ORDER BY account_id, blob_hash FOR UPDATE"
    );
    let (accounts, hashes): (Vec<String>, Vec<String>) = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(now)
        .fetch_all(&mut *conn)
        .await
        .map_err(map_err)?
        .into_iter()
        .unzip();
    let sql = format!(
        "DELETE FROM upload WHERE (account_id, blob_hash) IN \
         (SELECT * FROM UNNEST($2::TEXT[], $3::TEXT[])) AND {EXPIRED} \
         RETURNING org_id, blob_hash, size"
    );
    let removed: Vec<(String, String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(now)
        .bind(accounts)
        .bind(hashes)
        .fetch_all(&mut *conn)
        .await
        .map_err(map_err)?;
    let count = removed.len() as u64;
    let mut blobs = BlobChanges::default();
    for (org, hash, size) in removed {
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
        if other.is_none() {
            blobs.upload_gone(org, hash, Some(size));
        }
    }
    blobs.apply(conn, now).await?;
    Ok(count)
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

pub async fn begin_sending(
    conn: &mut Conn,
    account: AccountId,
    email: EmailId,
) -> Result<Option<rp_store::SendingMark>> {
    // The same lock as `destroy_unsent_email`: either the destroy came
    // first and there is no email to send, or it sees this mark.
    lock_account(conn, account).await?;
    if self::email(conn, account, email).await?.is_none() {
        return Ok(None);
    }
    let mark = sqlx::query_scalar(
        "INSERT INTO email_sending (account_id, email_id, started_at) \
         VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(account.to_string())
    .bind(email)
    .bind(now())
    .fetch_one(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(Some(mark))
}

pub async fn end_sending(
    conn: &mut Conn,
    account: AccountId,
    mark: rp_store::SendingMark,
) -> Result<()> {
    sqlx::query("DELETE FROM email_sending WHERE account_id = $1 AND id = $2")
        .bind(account.to_string())
        .bind(mark)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    Ok(())
}

pub async fn delete_sending_marks(conn: &mut Conn, before: i64) -> Result<u64> {
    let removed = sqlx::query("DELETE FROM email_sending WHERE started_at < $1")
        .bind(before)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?
        .rows_affected();
    Ok(removed)
}

fn submission_from(row: &sqlx::postgres::PgRow) -> Result<rp_store::Submission> {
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

pub async fn submissions(conn: &mut Conn, account: AccountId) -> Result<Vec<rp_store::Submission>> {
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
        let states: Vec<String> =
            sqlx::query_scalar("SELECT status FROM message_trace_rcpt WHERE trace_id = $1")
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

pub async fn write_traces(conn: &mut Conn, writes: Vec<rp_store::TraceWrite>) -> Result<()> {
    for write in &writes {
        match write {
            rp_store::TraceWrite::New(trace) => insert_trace(conn, trace).await?,
            rp_store::TraceWrite::Update(update) => update_trace(conn, update).await?,
        }
    }
    Ok(())
}

fn trace_summary_from(row: &sqlx::postgres::PgRow) -> Result<rp_store::TraceSummary> {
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

pub async fn load_trace(conn: &mut Conn, id: &str) -> Result<Option<rp_store::Trace>> {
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
