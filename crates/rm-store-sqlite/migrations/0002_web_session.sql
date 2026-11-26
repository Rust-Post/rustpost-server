-- Webmail login sessions. Only the SHA-256 of the cookie value is stored, so
-- a copy of the database does not hand out live sessions.
CREATE TABLE web_session (
    token_hash TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES account (id),
    created_at BIGINT NOT NULL,
    last_seen_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
);
-- Cleanup deletes by either expiry.
CREATE INDEX web_session_expires ON web_session (expires_at);
CREATE INDEX web_session_last_seen ON web_session (last_seen_at);
-- Disabling a user revokes all of their sessions.
CREATE INDEX web_session_account ON web_session (account_id);
