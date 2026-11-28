-- Antispam configuration, managed from the admin console
-- (docs/admin-api.md, "Antispam"). Configuration lives in the database so
-- every node sees it; rustpost.toml only holds what a server starts with.

-- One row, always id 1. `saved` is 0 until an administrator saves
-- something: until then the other columns are placeholders and the
-- [antispam] section of the configuration file applies. `revision` grows
-- with every change to any antispam table, so nodes can poll one number.
CREATE TABLE antispam_settings (
    id BIGINT PRIMARY KEY,
    saved BIGINT NOT NULL DEFAULT 0,
    revision BIGINT NOT NULL DEFAULT 0,
    enabled BIGINT NOT NULL DEFAULT 1,
    junk_threshold DOUBLE PRECISION NOT NULL DEFAULT 5.0,
    reject_threshold DOUBLE PRECISION NOT NULL DEFAULT 12.0,
    updated_at BIGINT NOT NULL DEFAULT 0
);
INSERT INTO antispam_settings (id) VALUES (1);

-- Saved signal weights, by the name X-Spam-Status uses.
CREATE TABLE antispam_weight (
    signal TEXT PRIMARY KEY,
    weight DOUBLE PRECISION NOT NULL
);

CREATE TABLE antispam_blocklist (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    -- ip or domain.
    kind TEXT NOT NULL,
    preset TEXT,
    zone TEXT NOT NULL UNIQUE,
    dqs_key TEXT,
    enabled BIGINT NOT NULL,
    ipv6 BIGINT NOT NULL,
    -- reject, junk or score.
    action TEXT NOT NULL,
    weight DOUBLE PRECISION NOT NULL,
    created_at BIGINT NOT NULL,
    -- How the list stood at its last test, or when it last refused a
    -- query: NULL until then.
    health TEXT,
    health_answer TEXT,
    health_source TEXT,
    health_at BIGINT
);

-- Return-code rules: answers from first_code to last_code are listings.
CREATE TABLE antispam_blocklist_code (
    blocklist_id TEXT NOT NULL,
    seq BIGINT NOT NULL,
    first_code TEXT NOT NULL,
    last_code TEXT NOT NULL,
    meaning TEXT NOT NULL,
    PRIMARY KEY (blocklist_id, seq)
);

-- Allowed and blocked senders. One entry per (kind, value): the same
-- sender cannot be both allowed and blocked.
CREATE TABLE antispam_sender (
    id TEXT PRIMARY KEY,
    -- allow or block.
    list TEXT NOT NULL,
    -- address, domain or ip.
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    -- reject or junk for a blocked sender, NULL for an allowed one.
    action TEXT,
    note TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    UNIQUE (kind, value)
);
