-- The OAuth authorization server behind the MCP endpoint (docs/mcp.md 4.7).
-- Times are Unix seconds. Codes, tokens and client secrets are stored as
-- their SHA-256 only, so a copy of the database hands out nothing live.

CREATE TABLE oauth_client (
    id TEXT PRIMARY KEY,            -- random, or the metadata document URL
    kind TEXT NOT NULL,             -- 'registered' | 'metadata'
    name TEXT NOT NULL,
    uri TEXT,                       -- client_uri, shown on the consent page
    redirect_uris TEXT NOT NULL,    -- JSON array
    auth_method TEXT NOT NULL,      -- 'none' | 'client_secret_post' | 'client_secret_basic'
    secret_hash TEXT,
    created_at BIGINT NOT NULL,
    fetched_at BIGINT,              -- metadata documents: last successful fetch
    last_used_at BIGINT
);

-- Deleting an account or a client ends its grants, and a grant takes its
-- codes and tokens with it: revocation is one DELETE.
CREATE TABLE oauth_grant (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES account (id) ON DELETE CASCADE,
    client_id TEXT NOT NULL REFERENCES oauth_client (id) ON DELETE CASCADE,
    scope TEXT NOT NULL,            -- space-separated, as granted
    resource TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    last_used_at BIGINT
);
-- The user's connected apps; disabling a user revokes all of them.
CREATE INDEX oauth_grant_account ON oauth_grant (account_id);
-- Cleanup looks for clients without grants.
CREATE INDEX oauth_grant_client ON oauth_grant (client_id);

CREATE TABLE oauth_code (
    code_hash TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL REFERENCES oauth_grant (id) ON DELETE CASCADE,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    used_at BIGINT                  -- set when redeemed; the row stays until expiry
);
CREATE INDEX oauth_code_grant ON oauth_code (grant_id);
CREATE INDEX oauth_code_expires ON oauth_code (expires_at);

CREATE TABLE oauth_token (
    token_hash TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL REFERENCES oauth_grant (id) ON DELETE CASCADE,
    kind TEXT NOT NULL,             -- 'access' | 'refresh'
    scope TEXT NOT NULL,            -- access: may be narrower than the grant
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    used_at BIGINT                  -- refresh: when it was rotated
);
CREATE INDEX oauth_token_grant ON oauth_token (grant_id);
CREATE INDEX oauth_token_expires ON oauth_token (expires_at);
