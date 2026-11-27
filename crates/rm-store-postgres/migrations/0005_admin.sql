-- Administration: account state, creation times and roles (docs/admin-api.md).
ALTER TABLE account ADD COLUMN disabled BIGINT NOT NULL DEFAULT 0;
-- NULL is unlimited.
ALTER TABLE account ADD COLUMN quota_bytes BIGINT;
ALTER TABLE account ADD COLUMN created_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE account ADD COLUMN last_login_at BIGINT;
ALTER TABLE domain ADD COLUMN created_at BIGINT NOT NULL DEFAULT 0;

-- Rows from before this migration were created at some unknown earlier
-- time; the migration time is the best honest answer.
UPDATE account SET created_at = CAST(EXTRACT(EPOCH FROM now()) AS BIGINT);
UPDATE domain SET created_at = CAST(EXTRACT(EPOCH FROM now()) AS BIGINT);

-- scope is '*' for server_admin and a domain name for domain_admin.
CREATE TABLE role_grant (
    account_id TEXT NOT NULL REFERENCES account (id),
    role TEXT NOT NULL,
    scope TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (account_id, role, scope)
);
CREATE INDEX role_grant_role ON role_grant (role, scope);

-- Aliases are listed and deleted per account.
CREATE INDEX address_account ON address (account_id);

-- One row. Transactions that could remove the last server_admin update it
-- first, which serializes them on PostgreSQL; SQLite has one writer anyway.
CREATE TABLE admin_lock (
    id BIGINT PRIMARY KEY
);
INSERT INTO admin_lock (id) VALUES (1);
