//! [`OauthStore`] on PostgreSQL (docs/mcp.md 4.7).
//!
//! Lock order, so that no two of these transactions can wait on each
//! other: the account row, then the web session row, then the grant row,
//! then its codes and tokens, then the client row. Redeeming and rotating
//! read the code or token without a lock to learn its grant, lock the
//! grant, and only then look again and write: everything that changes a
//! grant's codes and tokens is serialised on the grant row, and a deleted
//! grant takes them along. Making a grant takes the client row before it
//! inserts the grant and its code: rows nobody else can see, let alone
//! lock, until it commits.
//!
//! Nothing but the end of its grant deletes a code or a refresh token (the
//! rules of `rp_store::oauth`): the cleanup deletes grants, by a column of
//! the grant row alone, so whoever holds a grant's row finds every code
//! and refresh token it ever had.

use crate::ops::account_from;
use crate::{PostgresStore, map_err};
use async_trait::async_trait;
use rp_core::AccountId;
use rp_store::{
    NewOauthGrant, NewOauthToken, OAUTH_CLIENT_METADATA, OAUTH_TOKEN_ACCESS, OAUTH_TOKEN_REFRESH,
    OauthClient, OauthGrant, OauthGranted, OauthRedeemed, OauthRotated, OauthStore, OauthToken,
    RedeemOauthCode, Result, RotateOauthToken, StoreError,
};
use sqlx::Row;
use sqlx::postgres::PgRow;

type Conn = sqlx::PgConnection;

const CLIENT_COLUMNS: &str = "id, kind, name, uri, redirect_uris, auth_method, secret_hash, \
    created_at, fetched_at, last_used_at, version";

/// A grant with its client's name, from `oauth_grant g JOIN oauth_client c`.
const GRANT_COLUMNS: &str = "g.id AS grant_id, g.account_id, g.client_id, c.name AS client_name, \
    c.uri AS client_uri, c.kind AS client_kind, g.scope, g.resource, g.created_at, g.last_used_at";

fn corrupt(what: &'static str) -> StoreError {
    StoreError::Backend(format!("malformed {what} in database"))
}

fn client_from(row: &PgRow) -> Result<OauthClient> {
    let redirect_uris: String = row.try_get("redirect_uris").map_err(map_err)?;
    Ok(OauthClient {
        id: row.try_get("id").map_err(map_err)?,
        kind: row.try_get("kind").map_err(map_err)?,
        name: row.try_get("name").map_err(map_err)?,
        uri: row.try_get("uri").map_err(map_err)?,
        redirect_uris: serde_json::from_str(&redirect_uris)
            .map_err(|_| corrupt("redirect URIs"))?,
        auth_method: row.try_get("auth_method").map_err(map_err)?,
        secret_hash: row.try_get("secret_hash").map_err(map_err)?,
        created_at: row.try_get("created_at").map_err(map_err)?,
        fetched_at: row.try_get("fetched_at").map_err(map_err)?,
        last_used_at: row.try_get("last_used_at").map_err(map_err)?,
        version: row.try_get("version").map_err(map_err)?,
    })
}

fn grant_from(row: &PgRow) -> Result<OauthGrant> {
    Ok(OauthGrant {
        id: row.try_get("grant_id").map_err(map_err)?,
        account_id: row
            .try_get::<String, _>("account_id")
            .map_err(map_err)?
            .parse()
            .map_err(|_| corrupt("id"))?,
        client_id: row.try_get("client_id").map_err(map_err)?,
        client_name: row.try_get("client_name").map_err(map_err)?,
        client_uri: row.try_get("client_uri").map_err(map_err)?,
        client_kind: row.try_get("client_kind").map_err(map_err)?,
        scope: row.try_get("scope").map_err(map_err)?,
        resource: row.try_get("resource").map_err(map_err)?,
        created_at: row.try_get("created_at").map_err(map_err)?,
        last_used_at: row.try_get("last_used_at").map_err(map_err)?,
    })
}

fn redirect_json(client: &OauthClient) -> Result<String> {
    serde_json::to_string(&client.redirect_uris).map_err(|e| StoreError::Backend(e.to_string()))
}

async fn create_client(conn: &mut Conn, client: OauthClient) -> Result<()> {
    sqlx::query(
        "INSERT INTO oauth_client (id, kind, name, uri, redirect_uris, auth_method, \
         secret_hash, created_at, fetched_at, last_used_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(&client.id)
    .bind(&client.kind)
    .bind(&client.name)
    .bind(&client.uri)
    .bind(redirect_json(&client)?)
    .bind(&client.auth_method)
    .bind(&client.secret_hash)
    .bind(client.created_at)
    .bind(client.fetched_at)
    .bind(client.last_used_at)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(())
}

/// The `kind` checks keep a document from replacing a registered client;
/// ids of the two kinds cannot collide (one is a URL), and this holds even
/// if that ever changes. `version` is the stored copy's: every save takes
/// a new one from a sequence, so a copy that changed never matches what
/// was seen, even if it came back to the same fetch time. The update waits
/// for a concurrent save of the same row and then finds it changed, so of
/// fetches that began from one copy the first to finish is saved, and the
/// others get what it saved.
///
/// Only a fetch that began with no stored row may insert one. A fetch that
/// began from a copy which is gone now cannot tell what happened while it
/// waited: another fetch may have saved a newer document over that copy
/// (withdrawing a redirect URI) before the cleanup deleted the row, and
/// inserting this older one would bring the redirect back. It saves
/// nothing and says so (`None`), and the caller fetches again.
pub(crate) async fn save_metadata_client(
    conn: &mut Conn,
    client: OauthClient,
    seen: Option<i64>,
) -> Result<Option<OauthClient>> {
    if let Some(seen) = seen {
        let sql = format!(
            "UPDATE oauth_client SET name = $2, uri = $3, redirect_uris = $4, fetched_at = $5, \
             version = nextval('oauth_client_version') \
             WHERE id = $1 AND kind = $6 AND version = $7 RETURNING {CLIENT_COLUMNS}"
        );
        let updated = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&client.id)
            .bind(&client.name)
            .bind(&client.uri)
            .bind(redirect_json(&client)?)
            .bind(client.fetched_at)
            .bind(OAUTH_CLIENT_METADATA)
            .bind(seen)
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
        if let Some(row) = updated {
            return client_from(&row).map(Some);
        }
        // Changed since, or gone.
        return match self::client(conn, &client.id).await? {
            Some(stored) if stored.kind == OAUTH_CLIENT_METADATA => Ok(Some(stored)),
            Some(_) => Err(StoreError::Conflict("oauth client id")),
            None => Ok(None),
        };
    }
    // No copy was seen: a new row, unless one appeared meanwhile.
    let sql = format!(
        "INSERT INTO oauth_client (id, kind, name, uri, redirect_uris, auth_method, \
         created_at, fetched_at) VALUES ($1, $2, $3, $4, $5, 'none', $6, $7) \
         ON CONFLICT (id) DO NOTHING RETURNING {CLIENT_COLUMNS}"
    );
    let inserted = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&client.id)
        .bind(OAUTH_CLIENT_METADATA)
        .bind(&client.name)
        .bind(&client.uri)
        .bind(redirect_json(&client)?)
        .bind(client.created_at)
        .bind(client.fetched_at)
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?;
    if let Some(row) = inserted {
        return client_from(&row).map(Some);
    }
    // Another fetch saved first: what it saved is the client.
    match self::client(conn, &client.id).await? {
        Some(stored) if stored.kind == OAUTH_CLIENT_METADATA => Ok(Some(stored)),
        _ => Err(StoreError::Conflict("oauth client id")),
    }
}

async fn client(conn: &mut Conn, id: &str) -> Result<Option<OauthClient>> {
    let sql = format!("SELECT {CLIENT_COLUMNS} FROM oauth_client WHERE id = $1");
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?
        .map(|row| client_from(&row))
        .transpose()
}

/// Records a use of the client; never moves the time backwards. Returns
/// whether the client exists.
async fn touch_client(conn: &mut Conn, id: &str, now: i64) -> Result<bool> {
    let touched = sqlx::query(
        "UPDATE oauth_client SET last_used_at = GREATEST(COALESCE(last_used_at, $1), $1) \
         WHERE id = $2",
    )
    .bind(now)
    .bind(id)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?
    .rows_affected();
    Ok(touched > 0)
}

async fn create_grant(conn: &mut Conn, grant: NewOauthGrant) -> Result<OauthGranted> {
    // The account row first: disabling, deleting and a password change
    // take it exclusively before they delete grants, so this grant is
    // either seen by them or made after them, and then only if the
    // approving session survived.
    let disabled: Option<i64> =
        sqlx::query_scalar("SELECT disabled FROM account WHERE id = $1 FOR SHARE")
            .bind(grant.account_id.to_string())
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    if disabled != Some(0) {
        return Ok(OauthGranted::SignedOut);
    }
    // Then the session row, shared: a logout that has not committed makes
    // this wait, so the grant is made before the logout ends or not at
    // all. Logout locks only the session, so the order account, session
    // is safe. Whether it is still live is decided below.
    let session = sqlx::query(
        "SELECT expires_at, last_seen_at FROM web_session \
         WHERE token_hash = $1 AND account_id = $2 FOR SHARE",
    )
    .bind(&grant.session_hash)
    .bind(grant.account_id.to_string())
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    let Some(session) = session else {
        return Ok(OauthGranted::SignedOut);
    };
    let expires_at: i64 = session.try_get("expires_at").map_err(map_err)?;
    let last_seen_at: i64 = session.try_get("last_seen_at").map_err(map_err)?;
    // Then the client row, as a save of its document takes it: a save
    // under way makes this wait and then find a new version, and a save
    // that comes later waits for this grant. So a code is sent only to a
    // redirect URI the stored document allows when the grant is made. The
    // row lock is the one the use recorded below takes anyway, so two
    // approvals of one client cannot deadlock upgrading a shared one.
    let version: Option<i64> =
        sqlx::query_scalar("SELECT version FROM oauth_client WHERE id = $1 FOR NO KEY UPDATE")
            .bind(&grant.client_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    // Every lock is held now, and any of them may have been waited for:
    // the session is judged live or not at this moment (as `web_session`
    // judges it), not at one before the waits.
    let session_now = grant.session_clock.now();
    if expires_at <= session_now || last_seen_at <= session_now.saturating_sub(grant.session_idle) {
        return Ok(OauthGranted::SignedOut);
    }
    if version != Some(grant.client_version) {
        return Ok(OauthGranted::ClientChanged);
    }
    // The grant is made now, and its code lives from now: a time read
    // before the waits would record it earlier than it was made, and would
    // have spent the code's minute, or all of it, waiting.
    let now = grant.clock.now();
    let code_expires = now.saturating_add(grant.code_ttl);
    // Also what keeps cleanup from deleting the client under the grant.
    touch_client(conn, &grant.client_id, now).await?;
    sqlx::query(
        "INSERT INTO oauth_grant \
         (id, account_id, client_id, scope, resource, created_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&grant.id)
    .bind(grant.account_id.to_string())
    .bind(&grant.client_id)
    .bind(&grant.scope)
    .bind(&grant.resource)
    .bind(now)
    // Until its code is redeemed the grant lives as long as the code.
    .bind(code_expires)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    sqlx::query(
        "INSERT INTO oauth_code (code_hash, grant_id, redirect_uri, code_challenge, expires_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&grant.code_hash)
    .bind(&grant.id)
    .bind(&grant.redirect_uri)
    .bind(&grant.code_challenge)
    .bind(code_expires)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(OauthGranted::Created)
}

/// Locks the grant row until the transaction ends and returns the grant.
async fn lock_grant(conn: &mut Conn, id: &str) -> Result<Option<OauthGrant>> {
    let sql = format!(
        "SELECT {GRANT_COLUMNS} FROM oauth_grant g JOIN oauth_client c ON c.id = g.client_id \
         WHERE g.id = $1 FOR UPDATE OF g"
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?
        .map(|row| grant_from(&row))
        .transpose()
}

pub(crate) async fn delete_grant(
    conn: &mut Conn,
    id: &str,
    account: Option<AccountId>,
) -> Result<Option<OauthGrant>> {
    let Some(grant) = lock_grant(conn, id).await? else {
        return Ok(None);
    };
    if account.is_some_and(|account| account != grant.account_id) {
        return Ok(None);
    }
    sqlx::query("DELETE FROM oauth_grant WHERE id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    Ok(Some(grant))
}

async fn insert_token(
    conn: &mut Conn,
    grant: &str,
    kind: &str,
    scope: &str,
    token: &NewOauthToken,
    now: i64,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO oauth_token (token_hash, grant_id, kind, scope, created_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&token.token_hash)
    .bind(grant)
    .bind(kind)
    .bind(scope)
    .bind(now)
    .bind(now.saturating_add(token.ttl))
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(())
}

/// Stores a new token pair, records the use, and lets the grant live as
/// long as the pair does. The caller holds the grant's lock, and read `now`
/// after it got it: the tokens live from then.
///
/// Writing the grant's row is also what keeps a cleanup under way from
/// deleting it: its `DELETE` waits for this transaction and then looks at
/// the row again, which has not ended any more.
async fn issue(
    conn: &mut Conn,
    grant: &mut OauthGrant,
    access_scope: &str,
    access: &NewOauthToken,
    refresh: &NewOauthToken,
    now: i64,
) -> Result<()> {
    insert_token(
        conn,
        &grant.id,
        OAUTH_TOKEN_ACCESS,
        access_scope,
        access,
        now,
    )
    .await?;
    let scope = grant.scope.clone();
    insert_token(conn, &grant.id, OAUTH_TOKEN_REFRESH, &scope, refresh, now).await?;
    // The grant ends with the last of its new tokens, whatever it had
    // before: those are gone or used.
    sqlx::query("UPDATE oauth_grant SET expires_at = $2 WHERE id = $1")
        .bind(&grant.id)
        .bind(now.saturating_add(access.ttl.max(refresh.ttl)))
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    touch_grant(conn, &grant.id, now).await?;
    grant.last_used_at = Some(grant.last_used_at.map_or(now, |last| last.max(now)));
    Ok(())
}

async fn touch_grant(conn: &mut Conn, id: &str, now: i64) -> Result<()> {
    let client: Option<String> = sqlx::query_scalar(
        "UPDATE oauth_grant SET last_used_at = GREATEST(COALESCE(last_used_at, $1), $1) \
         WHERE id = $2 RETURNING client_id",
    )
    .bind(now)
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    if let Some(client) = client {
        touch_client(conn, &client, now).await?;
    }
    Ok(())
}

async fn redeem_code(conn: &mut Conn, redeem: RedeemOauthCode) -> Result<OauthRedeemed> {
    let grant: Option<String> =
        sqlx::query_scalar("SELECT grant_id FROM oauth_code WHERE code_hash = $1")
            .bind(&redeem.code_hash)
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    let Some(grant) = grant else {
        return Ok(OauthRedeemed::Invalid);
    };
    // Whoever holds the grant decides the code's fate; the others wait
    // here and then find it used, or the grant gone.
    let Some(mut grant) = lock_grant(conn, &grant).await? else {
        return Ok(OauthRedeemed::Invalid);
    };
    // After the wait for the grant: a code that expired meanwhile has.
    let now = redeem.clock.now();
    let code = sqlx::query(
        "UPDATE oauth_code SET used_at = $2 WHERE code_hash = $1 AND used_at IS NULL \
         RETURNING redirect_uri, code_challenge, expires_at",
    )
    .bind(&redeem.code_hash)
    .bind(now)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    let Some(code) = code else {
        // Presented before: either the client or a thief is replaying it.
        // The row is there, used: a code goes only with its grant, which
        // this transaction holds, so the code found above cannot have been
        // deleted since. This comes before the code's expiry and before
        // what the request says: a used code ends its grant whenever and
        // however it comes back.
        delete_grant(conn, &grant.id, None).await?;
        return Ok(OauthRedeemed::Replayed(grant));
    };
    let redirect_uri: String = code.try_get("redirect_uri").map_err(map_err)?;
    let challenge: String = code.try_get("code_challenge").map_err(map_err)?;
    let expires_at: i64 = code.try_get("expires_at").map_err(map_err)?;
    let matches = expires_at > now
        && grant.client_id == redeem.client_id
        && redirect_uri == redeem.redirect_uri
        && redeem.code_challenge.as_deref() == Some(challenge.as_str())
        && redeem.resource == grant.resource
        && redeem
            .requested_resource
            .as_ref()
            .is_none_or(|r| *r == grant.resource);
    if !matches {
        // The code is used up and can never give tokens, so its grant has
        // nothing left to stand for. The transaction commits.
        delete_grant(conn, &grant.id, None).await?;
        return Ok(OauthRedeemed::Invalid);
    }
    let scope = grant.scope.clone();
    issue(
        conn,
        &mut grant,
        &scope,
        &redeem.access,
        &redeem.refresh,
        now,
    )
    .await?;
    Ok(OauthRedeemed::Issued(grant))
}

async fn rotate_token(conn: &mut Conn, rotate: RotateOauthToken) -> Result<OauthRotated> {
    let grant: Option<String> =
        sqlx::query_scalar("SELECT grant_id FROM oauth_token WHERE token_hash = $1 AND kind = $2")
            .bind(&rotate.token_hash)
            .bind(OAUTH_TOKEN_REFRESH)
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    let Some(grant) = grant else {
        return Ok(OauthRotated::Invalid);
    };
    let Some(mut grant) = lock_grant(conn, &grant).await? else {
        return Ok(OauthRotated::Invalid);
    };
    // Again, now that no other rotation of this grant can run, and at the
    // time after the wait for it.
    let now = rotate.clock.now();
    let token = sqlx::query("SELECT used_at, expires_at FROM oauth_token WHERE token_hash = $1")
        .bind(&rotate.token_hash)
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?;
    // A refresh token goes only with its grant, which is held.
    let Some(token) = token else {
        return Ok(OauthRotated::Invalid);
    };
    let used_at: Option<i64> = token.try_get("used_at").map_err(map_err)?;
    let expires_at: i64 = token.try_get("expires_at").map_err(map_err)?;
    // First whether it was rotated before, and only then whether it has
    // expired: a used token ends its grant however late it comes back.
    // Its row is still there to say so, since rotated tokens stay for as
    // long as the grant does.
    if let Some(used_at) = used_at {
        if now.saturating_sub(used_at) < rotate.grace {
            return Ok(OauthRotated::Retried);
        }
        delete_grant(conn, &grant.id, None).await?;
        return Ok(OauthRotated::Replayed(grant));
    }
    // Nobody used it, so its expiry only means the client waited too long.
    if expires_at <= now {
        return Ok(OauthRotated::Invalid);
    }
    // Every rotation leaves the used token's row behind for as long as the
    // grant lives, so a grant gets only so many: counted in the same
    // statement that takes one.
    let counted = sqlx::query(
        "UPDATE oauth_grant SET rotations = rotations + 1 WHERE id = $1 AND rotations < $2",
    )
    .bind(&grant.id)
    .bind(rotate.max_rotations)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?
    .rows_affected();
    if counted == 0 {
        delete_grant(conn, &grant.id, None).await?;
        return Ok(OauthRotated::Exhausted(grant));
    }
    sqlx::query("UPDATE oauth_token SET used_at = $2 WHERE token_hash = $1")
        .bind(&rotate.token_hash)
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    // Only the newest access token of a grant works.
    sqlx::query("DELETE FROM oauth_token WHERE grant_id = $1 AND kind = $2")
        .bind(&grant.id)
        .bind(OAUTH_TOKEN_ACCESS)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    let (access, refresh) = (&rotate.access, &rotate.refresh);
    issue(conn, &mut grant, &rotate.access_scope, access, refresh, now).await?;
    Ok(OauthRotated::Rotated(grant))
}

async fn token(conn: &mut Conn, token_hash: &str) -> Result<Option<OauthToken>> {
    // Disabling deletes grants; the check covers whatever raced with it.
    let sql = format!(
        "SELECT t.kind AS token_kind, t.scope AS token_scope, t.expires_at, t.used_at, \
         {GRANT_COLUMNS}, a.id, a.org_id, a.login, a.display_name \
         FROM oauth_token t JOIN oauth_grant g ON g.id = t.grant_id \
         JOIN oauth_client c ON c.id = g.client_id JOIN account a ON a.id = g.account_id \
         WHERE t.token_hash = $1 AND a.disabled = 0"
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(token_hash)
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?
        .map(|row| {
            Ok(OauthToken {
                kind: row.try_get("token_kind").map_err(map_err)?,
                scope: row.try_get("token_scope").map_err(map_err)?,
                expires_at: row.try_get("expires_at").map_err(map_err)?,
                used_at: row.try_get("used_at").map_err(map_err)?,
                grant: grant_from(&row)?,
                account: account_from(&row)?,
            })
        })
        .transpose()
}

async fn grants(conn: &mut Conn, account: AccountId) -> Result<Vec<OauthGrant>> {
    let sql = format!(
        "SELECT {GRANT_COLUMNS} FROM oauth_grant g JOIN oauth_client c ON c.id = g.client_id \
         WHERE g.account_id = $1 ORDER BY g.created_at DESC, g.id"
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(account.to_string())
        .fetch_all(&mut *conn)
        .await
        .map_err(map_err)?
        .iter()
        .map(grant_from)
        .collect()
}

/// Deletes what `sql` selects with the cutoffs it names (`$1`, `$2`, ...).
async fn purge(conn: &mut Conn, sql: &'static str, cutoffs: &[i64]) -> Result<u64> {
    let mut query = sqlx::query(sql);
    for cutoff in cutoffs {
        query = query.bind(*cutoff);
    }
    Ok(query
        .execute(&mut *conn)
        .await
        .map_err(map_err)?
        .rows_affected())
}

/// Whole grants, by the grant's own row: a grant that ended takes its
/// codes and tokens along, and nothing of a grant that stays is deleted.
/// So a used code and a rotated refresh token are there for as long as
/// their grant (docs/mcp.md 4.5): no cleanup, however it is timed, comes
/// between a use and the replay that must end the grant.
///
/// The condition reads only the row that is deleted, and that is what
/// makes it exact under concurrency: a redemption or rotation under way
/// holds the row and moves `expires_at`, and this statement, having waited
/// for it, checks the row as it is then. (A condition on the code or token
/// rows would be checked against what they were when the statement began.)
const PURGE_GRANTS: &str = "DELETE FROM oauth_grant WHERE expires_at <= $1";
/// A client whose document was fetched after the unused cutoff stays: a
/// user is on its consent page, and the decision would otherwise find the
/// row gone and fetch the document again.
const PURGE_CLIENTS: &str = "DELETE FROM oauth_client c \
    WHERE NOT EXISTS (SELECT 1 FROM oauth_grant g WHERE g.client_id = c.id) \
    AND ((c.last_used_at IS NULL AND c.created_at <= $1) OR c.last_used_at <= $2) \
    AND (c.fetched_at IS NULL OR c.fetched_at <= $1)";

#[async_trait]
impl OauthStore for PostgresStore {
    async fn create_oauth_client(&self, client: OauthClient) -> Result<()> {
        write!(self, |c| create_client(c, client))
    }

    async fn save_oauth_metadata_client(
        &self,
        client: OauthClient,
        seen: Option<i64>,
    ) -> Result<Option<OauthClient>> {
        write!(self, |c| save_metadata_client(c, client, seen))
    }

    async fn oauth_client(&self, id: &str) -> Result<Option<OauthClient>> {
        read!(self, |c| client(c, id))
    }

    async fn create_oauth_grant(&self, grant: NewOauthGrant) -> Result<OauthGranted> {
        write!(self, |c| create_grant(c, grant))
    }

    async fn redeem_oauth_code(&self, redeem: RedeemOauthCode) -> Result<OauthRedeemed> {
        write!(self, |c| redeem_code(c, redeem))
    }

    async fn rotate_oauth_token(&self, rotate: RotateOauthToken) -> Result<OauthRotated> {
        write!(self, |c| rotate_token(c, rotate))
    }

    async fn oauth_token(&self, token_hash: &str) -> Result<Option<OauthToken>> {
        read!(self, |c| token(c, token_hash))
    }

    async fn touch_oauth_grant(&self, grant: &str, now: i64) -> Result<()> {
        let grant = grant.to_owned();
        write!(self, |c| touch_grant(c, &grant, now))
    }

    async fn oauth_grants(&self, account: AccountId) -> Result<Vec<OauthGrant>> {
        read!(self, |c| grants(c, account))
    }

    async fn delete_oauth_grant(
        &self,
        grant: &str,
        account: Option<AccountId>,
    ) -> Result<Option<OauthGrant>> {
        let grant = grant.to_owned();
        write!(self, |c| delete_grant(c, &grant, account))
    }

    /// Each statement in a transaction of its own, so the cleanup never
    /// holds a grant's lock while it waits for a client's.
    async fn purge_oauth(&self, now: i64, unused_cutoff: i64, idle_cutoff: i64) -> Result<u64> {
        let steps: [(&str, &[i64]); 2] = [
            (PURGE_GRANTS, &[now]),
            (PURGE_CLIENTS, &[unused_cutoff, idle_cutoff]),
        ];
        let mut removed = 0;
        for (sql, cutoffs) in steps {
            let step: Result<u64> = write!(self, |c| purge(c, sql, cutoffs));
            removed += step?;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;
    use rp_store::{OauthClock, Store};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::time::Duration;

    const REDIRECT: &str = "https://app.example/cb";
    const REFRESH_TTL: i64 = 7_990;

    /// An account with a live session (`"session"`), and a metadata client
    /// as stored.
    async fn approver(store: &PostgresStore) -> (rp_store::Account, OauthClient) {
        let org = store.create_org("o").await.unwrap();
        store.add_domain(org, "example.org").await.unwrap();
        let ana = store
            .create_account(org, "ana@example.org", "Ana")
            .await
            .unwrap();
        store
            .create_web_session("session", ana.id, 1_000, i64::MAX)
            .await
            .unwrap();
        let client = OauthClient {
            id: "https://app.example/client.json".into(),
            kind: OAUTH_CLIENT_METADATA.into(),
            name: "App".into(),
            uri: None,
            redirect_uris: vec![REDIRECT.into()],
            auth_method: "none".into(),
            secret_hash: None,
            created_at: 1_000,
            fetched_at: Some(1_000),
            last_used_at: None,
            version: 0,
        };
        let client = store
            .oauth()
            .save_oauth_metadata_client(client, None)
            .await
            .unwrap()
            .unwrap();
        (ana, client)
    }

    fn grant(account: AccountId, client: &OauthClient) -> NewOauthGrant {
        NewOauthGrant {
            id: "grant".into(),
            account_id: account,
            client_id: client.id.clone(),
            client_version: client.version,
            scope: "mail:read".into(),
            resource: "https://mail.example.org/mcp".into(),
            clock: OauthClock::at(2_000),
            session_hash: "session".into(),
            session_clock: OauthClock::at(2_000),
            session_idle: 1_000_000,
            code_hash: "code".into(),
            redirect_uri: REDIRECT.into(),
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
            code_ttl: 60,
        }
    }

    /// Makes the grant on a task of its own, to be awaited once whatever
    /// it waits for has happened.
    fn spawn_grant(
        store: &Arc<PostgresStore>,
        grant: NewOauthGrant,
    ) -> tokio::task::JoinHandle<OauthGranted> {
        let store = store.clone();
        tokio::spawn(async move { store.oauth().create_oauth_grant(grant).await.unwrap() })
    }

    /// A clock the test moves, and the store reads.
    fn clock(at: i64) -> (Arc<AtomicI64>, OauthClock) {
        let time = Arc::new(AtomicI64::new(at));
        let read = time.clone();
        (time, OauthClock::new(move || read.load(Ordering::SeqCst)))
    }

    /// Holds a grant's row, as a redemption, rotation or revocation of it
    /// under way does.
    async fn hold_grant(
        store: &PostgresStore,
        id: &str,
    ) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let mut held = store.pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM oauth_grant WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_one(&mut *held)
            .await
            .unwrap();
        held
    }

    fn new_token(hash: &str, ttl: i64) -> NewOauthToken {
        NewOauthToken {
            token_hash: hash.into(),
            ttl,
        }
    }

    fn redemption(grant: &NewOauthGrant, clock: OauthClock, refresh: &str) -> RedeemOauthCode {
        RedeemOauthCode {
            code_hash: grant.code_hash.clone(),
            client_id: grant.client_id.clone(),
            redirect_uri: grant.redirect_uri.clone(),
            code_challenge: Some(grant.code_challenge.clone()),
            resource: grant.resource.clone(),
            requested_resource: None,
            clock,
            access: new_token(&format!("access-{refresh}"), 3_600),
            refresh: new_token(refresh, REFRESH_TTL),
        }
    }

    /// A rotation of `token` that would store `next` as the new refresh
    /// token.
    fn rotation(token: &str, clock: OauthClock, next: &str) -> RotateOauthToken {
        RotateOauthToken {
            token_hash: token.into(),
            clock,
            grace: 60,
            max_rotations: 1_000,
            access_scope: "mail:read".into(),
            access: new_token(&format!("access-{next}"), 3_600),
            refresh: new_token(next, REFRESH_TTL),
        }
    }

    /// Runs the cleanup at `now` on a task of its own and returns how many
    /// grants and clients it deleted.
    fn spawn_cleanup(store: &Arc<PostgresStore>, now: i64) -> tokio::task::JoinHandle<u64> {
        let store = store.clone();
        tokio::spawn(async move { store.oauth().purge_oauth(now, 0, 0).await.unwrap() })
    }

    async fn outcome<T>(task: tokio::task::JoinHandle<T>) -> T {
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the task ended")
            .unwrap()
    }

    /// A consent and a logout of its session that overlap: the grant waits
    /// for the logout, then finds no session, rather than reading past an
    /// uncommitted delete and outliving the session.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_grant_waits_for_a_logout_of_its_session() {
        let store = Arc::new(testing::store().await);
        let (ana, client) = approver(&store).await;
        let mut logout = store.pool.begin().await.unwrap();
        crate::ops::delete_web_session(&mut logout, "session".into())
            .await
            .unwrap();
        let consent = spawn_grant(&store, grant(ana.id, &client));
        testing::wait_for_waiter(&mut logout, "the grant did not wait for the logout").await;
        logout.commit().await.unwrap();
        assert_eq!(outcome(consent).await, OauthGranted::SignedOut);
        assert!(store.oauth().oauth_grants(ana.id).await.unwrap().is_empty());
    }

    /// A consent and a save of its client that overlap: the grant waits for
    /// the save, then finds the copy it was checked against replaced and
    /// makes nothing, rather than sending a code to a redirect URI the new
    /// copy may have withdrawn.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_grant_waits_for_a_save_of_its_client() {
        let store = Arc::new(testing::store().await);
        let (ana, client) = approver(&store).await;
        let mut save = store.pool.begin().await.unwrap();
        let withdrawn = OauthClient {
            redirect_uris: vec!["https://app.example/other".into()],
            fetched_at: Some(1_500),
            ..client.clone()
        };
        save_metadata_client(&mut save, withdrawn, Some(client.version))
            .await
            .unwrap()
            .unwrap();
        let consent = spawn_grant(&store, grant(ana.id, &client));
        testing::wait_for_waiter(&mut save, "the grant did not wait for the save").await;
        save.commit().await.unwrap();
        assert_eq!(outcome(consent).await, OauthGranted::ClientChanged);
        assert!(store.oauth().oauth_grants(ana.id).await.unwrap().is_empty());
    }

    /// A session that expires, or passes its idle timeout, while the grant
    /// waits for a lock (here the account's) is not live when the grant is
    /// made: its liveness is judged at the time after the wait.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_session_that_ends_while_its_grant_waits_cannot_approve() {
        let store = Arc::new(testing::store().await);
        let (ana, client) = approver(&store).await;
        store
            .create_web_session("ending", ana.id, 1_000, 3_000)
            .await
            .unwrap();
        // (session, idle timeout, a time it is no longer live at); both are
        // live at 2000, the session last used at 1000.
        for (session, idle, ended) in [("ending", 1_000_000, 3_000), ("session", 1_500, 2_500)] {
            let (time, clock) = self::clock(2_000);
            let mut held = store.hold_account(ana.id).await;
            let approval = NewOauthGrant {
                session_hash: session.into(),
                session_idle: idle,
                session_clock: clock,
                ..grant(ana.id, &client)
            };
            let consent = spawn_grant(&store, approval);
            held.wait_for_waiter().await;
            time.store(ended, Ordering::SeqCst);
            held.release().await;
            assert_eq!(outcome(consent).await, OauthGranted::SignedOut, "{session}");
        }
        assert!(store.oauth().oauth_grants(ana.id).await.unwrap().is_empty());

        // While it stays live, the same wait ends in a grant.
        let mut held = store.hold_account(ana.id).await;
        let consent = spawn_grant(&store, grant(ana.id, &client));
        held.wait_for_waiter().await;
        held.release().await;
        assert_eq!(outcome(consent).await, OauthGranted::Created);
    }

    /// What a transaction creates lives from the time after its waits, not
    /// from one read before them: a grant that waited for a lock longer
    /// than its code lives still hands out a code with its whole minute,
    /// and tokens issued by a redemption that waited for the grant live
    /// their whole lifetime from then.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_code_and_its_tokens_live_from_the_time_after_the_wait() {
        let store = Arc::new(testing::store().await);
        let (ana, client) = approver(&store).await;
        let oauth = store.oauth();

        // The approval begins at 2000 and gets its locks at 2100: later
        // than a code made at 2000 would have lived.
        let (time, clock) = self::clock(2_000);
        let mut held = store.hold_account(ana.id).await;
        let approval = NewOauthGrant {
            clock,
            ..grant(ana.id, &client)
        };
        let consent = spawn_grant(&store, approval.clone());
        held.wait_for_waiter().await;
        time.store(2_100, Ordering::SeqCst);
        held.release().await;
        assert_eq!(outcome(consent).await, OauthGranted::Created);
        let made = oauth.oauth_grants(ana.id).await.unwrap();
        assert_eq!(made[0].created_at, 2_100);
        let stored = oauth.oauth_client(&client.id).await.unwrap().unwrap();
        assert_eq!(stored.last_used_at, Some(2_100));
        let expires: i64 =
            sqlx::query_scalar("SELECT expires_at FROM oauth_code WHERE code_hash = 'code'")
                .fetch_one(&store.pool)
                .await
                .unwrap();
        assert_eq!(expires, 2_160);

        // Its redemption begins at 2150, in time, and gets the grant at
        // 2159, still in time: the tokens count from 2159.
        let (time, clock) = self::clock(2_150);
        let mut held = hold_grant(&store, &approval.id).await;
        let redeem = redemption(&approval, clock, "waited");
        let task = {
            let store = store.clone();
            tokio::spawn(async move { store.oauth().redeem_oauth_code(redeem).await.unwrap() })
        };
        testing::wait_for_waiter(&mut held, "the redemption did not wait for the grant").await;
        time.store(2_159, Ordering::SeqCst);
        held.commit().await.unwrap();
        assert!(matches!(outcome(task).await, OauthRedeemed::Issued(_)));
        let access = oauth.oauth_token("access-waited").await.unwrap().unwrap();
        assert_eq!(access.expires_at, 2_159 + 3_600);
        let refresh = oauth.oauth_token("waited").await.unwrap().unwrap();
        assert_eq!(refresh.expires_at, 2_159 + REFRESH_TTL);

        // A rotation that waits likewise: the new pair counts from 5000.
        let (time, clock) = self::clock(4_000);
        let mut held = hold_grant(&store, &approval.id).await;
        let rotate = RotateOauthToken {
            token_hash: "waited".into(),
            clock,
            grace: 60,
            max_rotations: 1_000,
            access_scope: "mail:read".into(),
            access: new_token("next-access", 3_600),
            refresh: new_token("next-refresh", REFRESH_TTL),
        };
        let task = {
            let store = store.clone();
            tokio::spawn(async move { store.oauth().rotate_oauth_token(rotate).await.unwrap() })
        };
        testing::wait_for_waiter(&mut held, "the rotation did not wait for the grant").await;
        time.store(5_000, Ordering::SeqCst);
        held.commit().await.unwrap();
        assert!(matches!(outcome(task).await, OauthRotated::Rotated(_)));
        let access = oauth.oauth_token("next-access").await.unwrap().unwrap();
        assert_eq!(access.expires_at, 5_000 + 3_600);
        let refresh = oauth.oauth_token("next-refresh").await.unwrap().unwrap();
        assert_eq!(refresh.expires_at, 5_000 + REFRESH_TTL);
    }

    /// A used code presented again ends its grant whenever the cleanup ran:
    /// between the first use and the replay, once or many times, right
    /// after the code expired or weeks later.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cleanup_between_a_codes_use_and_its_replay_changes_nothing() {
        let store = testing::store().await;
        let (ana, client) = approver(&store).await;
        let oauth = store.oauth();
        let first = grant(ana.id, &client);
        assert_eq!(
            oauth.create_oauth_grant(first.clone()).await.unwrap(),
            OauthGranted::Created
        );
        let used = redemption(&first, OauthClock::at(2_010), "refresh");
        let issued = oauth.redeem_oauth_code(used).await.unwrap();
        assert!(matches!(issued, OauthRedeemed::Issued(_)));
        // The code expired at 2060; the access token at 5610.
        for at in [2_060, 2_061, 5_610, 9_000] {
            oauth.purge_oauth(at, 0, 0).await.unwrap();
        }
        assert!(oauth.oauth_token("refresh").await.unwrap().is_some());
        let replay = redemption(&first, OauthClock::at(9_001), "thief");
        let replayed = oauth.redeem_oauth_code(replay).await.unwrap();
        assert!(
            matches!(replayed, OauthRedeemed::Replayed(ref g) if g.id == first.id),
            "a used code replayed after cleanups did not end its grant"
        );
        assert!(oauth.oauth_token("refresh").await.unwrap().is_none());
        assert!(oauth.oauth_token("thief").await.unwrap().is_none());
        assert!(oauth.oauth_grants(ana.id).await.unwrap().is_empty());
    }

    /// A rotated refresh token presented again ends its grant whenever the
    /// cleanup ran in between and although the token itself has expired:
    /// its row stays for as long as the grant does.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cleanup_between_a_rotation_and_its_replay_changes_nothing() {
        let store = testing::store().await;
        let (ana, client) = approver(&store).await;
        let oauth = store.oauth();
        let first = grant(ana.id, &client);
        assert_eq!(
            oauth.create_oauth_grant(first.clone()).await.unwrap(),
            OauthGranted::Created
        );
        let used = redemption(&first, OauthClock::at(2_010), "refresh");
        let issued = oauth.redeem_oauth_code(used).await.unwrap();
        assert!(matches!(issued, OauthRedeemed::Issued(_)));
        // The refresh token expires at 10000. It is rotated at 9000, and
        // the token that follows it lives until 16990.
        let rotate = rotation("refresh", OauthClock::at(9_000), "second");
        let rotated = oauth.rotate_oauth_token(rotate).await.unwrap();
        assert!(matches!(rotated, OauthRotated::Rotated(_)));
        for at in [9_001, 10_000, 10_001, 12_000] {
            oauth.purge_oauth(at, 0, 0).await.unwrap();
        }
        let kept = oauth.oauth_token("refresh").await.unwrap();
        let kept = kept.expect("the cleanup forgot a rotated refresh token of a live grant");
        assert_eq!((kept.used_at, kept.expires_at), (Some(9_000), 10_000));
        assert!(oauth.oauth_token("second").await.unwrap().is_some());
        // Presented again at 12001: used, and expired for 2001 seconds.
        let replay = rotation("refresh", OauthClock::at(12_001), "thief");
        let replayed = oauth.rotate_oauth_token(replay).await.unwrap();
        assert!(
            matches!(replayed, OauthRotated::Replayed(ref g) if g.id == first.id),
            "a rotated refresh token replayed after its expiry did not end its grant"
        );
        for token in ["second", "access-second", "thief", "access-thief"] {
            assert!(oauth.oauth_token(token).await.unwrap().is_none());
        }
        assert!(oauth.oauth_grants(ana.id).await.unwrap().is_empty());
    }

    /// The cleanup and a redemption or rotation of the same grant at once,
    /// by nodes whose clocks differ by a second. The cleanup that waits
    /// for the other finds the grant renewed and leaves it, with the
    /// tokens just issued. The one that comes first takes the grant, and
    /// the other then finds nothing: no tokens, and no replay either.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cleanup_and_a_renewal_of_one_grant_do_not_cross() {
        let store = Arc::new(testing::store().await);
        let (ana, client) = approver(&store).await;
        let oauth = store.oauth();
        let first = grant(ana.id, &client);
        assert_eq!(
            oauth.create_oauth_grant(first.clone()).await.unwrap(),
            OauthGranted::Created
        );

        // The code, and until it is redeemed the grant, ends at 2060. A
        // redemption at 2059 has not committed when the cleanup of 2060
        // runs.
        let mut redeeming = store.pool.begin().await.unwrap();
        let redeem = redemption(&first, OauthClock::at(2_059), "refresh");
        let issued = redeem_code(&mut redeeming, redeem).await.unwrap();
        assert!(matches!(issued, OauthRedeemed::Issued(_)));
        let cleanup = spawn_cleanup(&store, 2_060);
        testing::wait_for_waiter(
            &mut redeeming,
            "the cleanup did not wait for the redemption",
        )
        .await;
        redeeming.commit().await.unwrap();
        assert_eq!(outcome(cleanup).await, 0, "a redeemed grant was cleaned up");
        assert!(oauth.oauth_token("refresh").await.unwrap().is_some());

        // The refresh token, and the grant, now end at 10049. The same
        // with a rotation at 10048 and the cleanup of 10049.
        let mut rotating = store.pool.begin().await.unwrap();
        let rotate = rotation("refresh", OauthClock::at(10_048), "second");
        let rotated = rotate_token(&mut rotating, rotate).await.unwrap();
        assert!(matches!(rotated, OauthRotated::Rotated(_)));
        let cleanup = spawn_cleanup(&store, 10_049);
        testing::wait_for_waiter(&mut rotating, "the cleanup did not wait for the rotation").await;
        rotating.commit().await.unwrap();
        assert_eq!(outcome(cleanup).await, 0, "a rotated grant was cleaned up");
        assert!(oauth.oauth_token("second").await.unwrap().is_some());
        assert_eq!(oauth.oauth_grants(ana.id).await.unwrap().len(), 1);

        // The other order. The grant now ends at 18038; the cleanup of
        // that second has deleted it and not committed when a rotation at
        // 18037 comes.
        let mut cleaning = store.pool.begin().await.unwrap();
        assert_eq!(
            purge(&mut cleaning, PURGE_GRANTS, &[18_038]).await.unwrap(),
            1
        );
        let rotate = rotation("second", OauthClock::at(18_037), "third");
        let task = {
            let store = store.clone();
            tokio::spawn(async move { store.oauth().rotate_oauth_token(rotate).await.unwrap() })
        };
        testing::wait_for_waiter(&mut cleaning, "the rotation did not wait for the cleanup").await;
        cleaning.commit().await.unwrap();
        assert_eq!(outcome(task).await, OauthRotated::Invalid);
        assert!(oauth.oauth_token("third").await.unwrap().is_none());
        assert!(oauth.oauth_grants(ana.id).await.unwrap().is_empty());

        // And a code nobody used, whose grant the cleanup of 2060 takes
        // under a redemption at 2059: gone, not used, so no replay.
        let second = NewOauthGrant {
            id: "second".into(),
            code_hash: "second-code".into(),
            ..grant(ana.id, &client)
        };
        assert_eq!(
            oauth.create_oauth_grant(second.clone()).await.unwrap(),
            OauthGranted::Created
        );
        let mut cleaning = store.pool.begin().await.unwrap();
        assert_eq!(
            purge(&mut cleaning, PURGE_GRANTS, &[2_060]).await.unwrap(),
            1
        );
        let redeem = redemption(&second, OauthClock::at(2_059), "late");
        let task = {
            let store = store.clone();
            tokio::spawn(async move { store.oauth().redeem_oauth_code(redeem).await.unwrap() })
        };
        testing::wait_for_waiter(&mut cleaning, "the redemption did not wait for the cleanup")
            .await;
        cleaning.commit().await.unwrap();
        assert_eq!(outcome(task).await, OauthRedeemed::Invalid);
        assert!(oauth.oauth_token("late").await.unwrap().is_none());
        assert!(oauth.oauth_grants(ana.id).await.unwrap().is_empty());
    }

    /// What migration 0021 gives the grants from before it is what the
    /// code keeps for the grants it makes: when each ends, and how often
    /// it rotated. Grants in every state get their columns from the
    /// migration's own statement and must come out as they were. Then the
    /// states only the cleanup of before left behind: a grant keeps the
    /// end it had, and one with nothing left to use goes with the next
    /// cleanup, as it would have.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_migration_gives_old_grants_what_new_ones_have() {
        let store = testing::store().await;
        let (ana, client) = approver(&store).await;
        let oauth = store.oauth();
        // g0 was never redeemed, g1 was redeemed, g2 rotated once and g3
        // twice, the second time on a node whose clock was behind: its
        // newest tokens end before the rotated one would have.
        let states = [None, Some(0), Some(1), Some(2)];
        for (index, rotations) in states.into_iter().enumerate() {
            let name = format!("g{index}");
            let made = NewOauthGrant {
                id: name.clone(),
                code_hash: format!("{name}-code"),
                ..grant(ana.id, &client)
            };
            assert_eq!(
                oauth.create_oauth_grant(made.clone()).await.unwrap(),
                OauthGranted::Created
            );
            let Some(rotations) = rotations else {
                continue;
            };
            let first = format!("{name}-0");
            let redeem = redemption(&made, OauthClock::at(2_010), &first);
            let issued = oauth.redeem_oauth_code(redeem).await.unwrap();
            assert!(matches!(issued, OauthRedeemed::Issued(_)));
            for round in 0..rotations {
                let (from, to) = (format!("{name}-{round}"), format!("{name}-{}", round + 1));
                let rotate = rotation(&from, OauthClock::at(3_100 - 100 * round), &to);
                let rotated = oauth.rotate_oauth_token(rotate).await.unwrap();
                assert!(matches!(rotated, OauthRotated::Rotated(_)));
            }
        }
        let columns = "SELECT id, expires_at, rotations FROM oauth_grant ORDER BY id";
        let read = || async {
            let rows: Vec<(String, i64, i64)> = sqlx::query_as(columns)
                .fetch_all(&store.pool)
                .await
                .unwrap();
            rows
        };
        let row = |index: usize, expires_at: i64, rotations: i64| {
            (format!("g{index}"), expires_at, rotations)
        };
        let kept = read().await;
        assert_eq!(
            kept,
            [
                row(0, 2_060, 0),
                row(1, 2_010 + REFRESH_TTL, 0),
                row(2, 3_100 + REFRESH_TTL, 1),
                row(3, 3_000 + REFRESH_TTL, 2),
            ]
        );
        let migration = include_str!("../migrations/0021_oauth_grant_expiry.sql");
        let from = migration.find("UPDATE oauth_grant").unwrap();
        let backfill = &migration[from..];
        let backfill = &backfill[..backfill.find(';').unwrap()];
        // The columns as the migration finds them, in effect: with nothing
        // in them that the statement could have left standing.
        let migrate = || async {
            sqlx::raw_sql("UPDATE oauth_grant SET expires_at = -1, rotations = -1")
                .execute(&store.pool)
                .await
                .unwrap();
            sqlx::raw_sql(sqlx::AssertSqlSafe(backfill.to_owned()))
                .execute(&store.pool)
                .await
                .unwrap();
        };
        migrate().await;
        assert_eq!(read().await, kept);

        // What only the cleanup of before did, which deleted every expired
        // token on its own. It took the first refresh token of g3, rotated
        // and expired: the grant ends when it did, and holds one rotated
        // token. And it took every token of g1, all expired, and had yet
        // to take the grant: nothing is left to use it with.
        sqlx::raw_sql(
            "DELETE FROM oauth_token WHERE token_hash = 'g3-0'; \
             DELETE FROM oauth_token WHERE grant_id = 'g1'",
        )
        .execute(&store.pool)
        .await
        .unwrap();
        migrate().await;
        assert_eq!(
            read().await,
            [
                row(0, 2_060, 0),
                row(1, 0, 0),
                row(2, 3_100 + REFRESH_TTL, 1),
                row(3, 3_000 + REFRESH_TTL, 1),
            ]
        );
        // The next cleanup, whenever it runs, takes that grant and no
        // other.
        assert_eq!(oauth.purge_oauth(1, 0, 0).await.unwrap(), 1);
        let left: Vec<String> = read().await.into_iter().map(|row| row.0).collect();
        assert_eq!(left, ["g0", "g2", "g3"]);
    }

    /// A code, or a refresh token, that expires while its redemption or
    /// rotation waits for the grant's lock is expired when it is checked,
    /// and nothing is issued for it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_code_or_token_that_expires_while_waiting_for_its_grant_is_refused() {
        let store = Arc::new(testing::store().await);
        let (ana, client) = approver(&store).await;
        let oauth = store.oauth();

        // The code expires at 2060.
        let first = grant(ana.id, &client);
        assert_eq!(
            oauth.create_oauth_grant(first.clone()).await.unwrap(),
            OauthGranted::Created
        );
        let (time, clock) = self::clock(2_010);
        let mut held = hold_grant(&store, &first.id).await;
        let redeem = redemption(&first, clock, "late");
        let task = {
            let store = store.clone();
            tokio::spawn(async move { store.oauth().redeem_oauth_code(redeem).await.unwrap() })
        };
        testing::wait_for_waiter(&mut held, "the redemption did not wait for the grant").await;
        time.store(2_060, Ordering::SeqCst);
        held.commit().await.unwrap();
        assert_eq!(outcome(task).await, OauthRedeemed::Invalid);
        assert!(oauth.oauth_token("late").await.unwrap().is_none());

        // The refresh token of another grant, issued at 2010, expires at
        // 10000.
        let second = NewOauthGrant {
            id: "second".into(),
            code_hash: "second-code".into(),
            ..grant(ana.id, &client)
        };
        assert_eq!(
            oauth.create_oauth_grant(second.clone()).await.unwrap(),
            OauthGranted::Created
        );
        let issued = redemption(&second, OauthClock::at(2_010), "refresh");
        let redeemed = oauth.redeem_oauth_code(issued).await.unwrap();
        assert!(matches!(redeemed, OauthRedeemed::Issued(_)));
        let (time, clock) = self::clock(9_999);
        let mut held = hold_grant(&store, &second.id).await;
        let rotate = RotateOauthToken {
            token_hash: "refresh".into(),
            clock,
            grace: 60,
            max_rotations: 1_000,
            access_scope: "mail:read".into(),
            access: new_token("rotated-access", 3_600),
            refresh: new_token("rotated-refresh", REFRESH_TTL),
        };
        let task = {
            let store = store.clone();
            tokio::spawn(async move { store.oauth().rotate_oauth_token(rotate).await.unwrap() })
        };
        testing::wait_for_waiter(&mut held, "the rotation did not wait for the grant").await;
        time.store(10_000, Ordering::SeqCst);
        held.commit().await.unwrap();
        assert_eq!(outcome(task).await, OauthRotated::Invalid);
        assert!(
            oauth
                .oauth_token("rotated-refresh")
                .await
                .unwrap()
                .is_none()
        );
        let unused = oauth.oauth_token("refresh").await.unwrap().unwrap();
        assert_eq!(unused.used_at, None);
    }
}
