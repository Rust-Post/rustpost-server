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
    // Then the session row, shared and only if live (as `web_session`
    // decides): a logout that has not committed makes this wait, so the
    // grant is made before the logout ends or not at all. Logout locks
    // only the session, so the order account, session is safe.
    let session: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM web_session WHERE token_hash = $1 AND account_id = $2 \
         AND expires_at > $3 AND last_seen_at > $4 FOR SHARE",
    )
    .bind(&grant.session_hash)
    .bind(grant.account_id.to_string())
    .bind(grant.session_now)
    .bind(grant.session_idle_cutoff)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    if session.is_none() {
        return Ok(OauthGranted::SignedOut);
    }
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
    if version != Some(grant.client_version) {
        return Ok(OauthGranted::ClientChanged);
    }
    // Also what keeps cleanup from deleting the client under the grant.
    touch_client(conn, &grant.client_id, grant.now).await?;
    sqlx::query(
        "INSERT INTO oauth_grant (id, account_id, client_id, scope, resource, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&grant.id)
    .bind(grant.account_id.to_string())
    .bind(&grant.client_id)
    .bind(&grant.scope)
    .bind(&grant.resource)
    .bind(grant.now)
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
    .bind(grant.code_expires_at)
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

async fn delete_grant(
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
    .bind(token.expires_at)
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    Ok(())
}

/// Stores a new token pair and records the use. The caller holds the
/// grant's lock.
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
    let code = sqlx::query(
        "UPDATE oauth_code SET used_at = $2 WHERE code_hash = $1 AND used_at IS NULL \
         RETURNING redirect_uri, code_challenge, expires_at",
    )
    .bind(&redeem.code_hash)
    .bind(redeem.now)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_err)?;
    let Some(code) = code else {
        // Presented before: either the client or a thief is replaying it.
        delete_grant(conn, &grant.id, None).await?;
        return Ok(OauthRedeemed::Replayed(grant));
    };
    let redirect_uri: String = code.try_get("redirect_uri").map_err(map_err)?;
    let challenge: String = code.try_get("code_challenge").map_err(map_err)?;
    let expires_at: i64 = code.try_get("expires_at").map_err(map_err)?;
    let matches = expires_at > redeem.now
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
        redeem.now,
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
    // Again, now that no other rotation of this grant can run.
    let token = sqlx::query("SELECT used_at, expires_at FROM oauth_token WHERE token_hash = $1")
        .bind(&rotate.token_hash)
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?;
    let Some(token) = token else {
        return Ok(OauthRotated::Invalid);
    };
    let used_at: Option<i64> = token.try_get("used_at").map_err(map_err)?;
    let expires_at: i64 = token.try_get("expires_at").map_err(map_err)?;
    if expires_at <= rotate.now {
        return Ok(OauthRotated::Invalid);
    }
    if let Some(used_at) = used_at {
        if rotate.now.saturating_sub(used_at) < rotate.grace {
            return Ok(OauthRotated::Retried);
        }
        delete_grant(conn, &grant.id, None).await?;
        return Ok(OauthRotated::Replayed(grant));
    }
    sqlx::query("UPDATE oauth_token SET used_at = $2 WHERE token_hash = $1")
        .bind(&rotate.token_hash)
        .bind(rotate.now)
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
    issue(
        conn,
        &mut grant,
        &rotate.access_scope,
        access,
        refresh,
        rotate.now,
    )
    .await?;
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

const PURGE_CODES: &str = "DELETE FROM oauth_code WHERE expires_at <= $1";
const PURGE_TOKENS: &str = "DELETE FROM oauth_token WHERE expires_at <= $1";
/// A grant always has a code or a token while it can still be used.
const PURGE_GRANTS: &str = "DELETE FROM oauth_grant g \
    WHERE NOT EXISTS (SELECT 1 FROM oauth_code c WHERE c.grant_id = g.id) \
    AND NOT EXISTS (SELECT 1 FROM oauth_token t WHERE t.grant_id = g.id)";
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
    /// holds a code's or a token's lock while it waits for a grant's.
    async fn purge_oauth(&self, now: i64, unused_cutoff: i64, idle_cutoff: i64) -> Result<u64> {
        let steps: [(&str, &[i64]); 4] = [
            (PURGE_CODES, &[now]),
            (PURGE_TOKENS, &[now]),
            (PURGE_GRANTS, &[]),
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
    use rp_store::Store;
    use std::sync::Arc;
    use std::time::Duration;

    const REDIRECT: &str = "https://app.example/cb";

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
            now: 2_000,
            session_hash: "session".into(),
            session_now: 2_000,
            session_idle_cutoff: 0,
            code_hash: "code".into(),
            redirect_uri: REDIRECT.into(),
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
            code_expires_at: 2_060,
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
}
