-- The content filter engine (docs/spam-engine.md 9): its settings, the
-- policies of domains and users, quarantine, shadow-mode disagreements and
-- background jobs. Every change to settings or policies also bumps
-- antispam_settings.revision, which every node already polls.

-- One row, always id 1. `document` is the engine's settings as JSON, NULL
-- until an administrator saves them (the defaults apply). `version` grows
-- with every save, for compare-and-set from the console. `token_key` is
-- the secret the classifiers hash tokens with, made once.
CREATE TABLE spam_engine_settings (
    id BIGINT PRIMARY KEY,
    document TEXT,
    version BIGINT NOT NULL DEFAULT 0,
    token_key BYTEA,
    updated_at BIGINT NOT NULL DEFAULT 0
);
INSERT INTO spam_engine_settings (id) VALUES (1);

-- A domain's own thresholds, by domain name (lower case). JSON.
CREATE TABLE spam_domain_policy (
    domain TEXT PRIMARY KEY,
    document TEXT NOT NULL,
    updated_at BIGINT NOT NULL
);

-- A user's spam preferences from the webmail. JSON.
CREATE TABLE spam_user_pref (
    account_id TEXT PRIMARY KEY,
    document TEXT NOT NULL,
    updated_at BIGINT NOT NULL
);

-- Messages held for an administrator instead of being delivered. The
-- message is a blob of the recipient's organization, counted in
-- blob.refs while the row exists.
CREATE TABLE spam_quarantine (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    -- The recipient address as addressed, lower case.
    rcpt TEXT NOT NULL,
    rcpt_domain TEXT NOT NULL,
    sender TEXT NOT NULL,
    subject TEXT,
    score DOUBLE PRECISION NOT NULL,
    reason TEXT NOT NULL,
    -- The message trace, when one was recorded.
    trace_id TEXT,
    blob_hash TEXT NOT NULL,
    size BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    -- held, or releasing since released_at: a release claims the entry,
    -- delivers, then deletes it, so two releases never deliver twice.
    state TEXT NOT NULL DEFAULT 'held',
    released_at BIGINT
);
CREATE INDEX spam_quarantine_time ON spam_quarantine (created_at, id);
CREATE INDEX spam_quarantine_domain ON spam_quarantine (rcpt_domain, created_at, id);
CREATE INDEX spam_quarantine_expiry ON spam_quarantine (expires_at);

-- Shadow mode: messages the native engine and Rspamd decided differently.
CREATE TABLE spam_disagreement (
    id TEXT PRIMARY KEY,
    trace_id TEXT,
    occurred_at BIGINT NOT NULL,
    sender TEXT NOT NULL,
    subject TEXT,
    -- Dispositions: inbox, junk, quarantine or reject.
    native TEXT NOT NULL,
    rspamd TEXT NOT NULL,
    native_score DOUBLE PRECISION NOT NULL,
    rspamd_score DOUBLE PRECISION NOT NULL,
    -- Which engine decided delivery: native or rspamd.
    primary_engine TEXT NOT NULL,
    -- The strongest signals of each side, as JSON.
    detail TEXT NOT NULL
);
CREATE INDEX spam_disagreement_time ON spam_disagreement (occurred_at, id);

-- Background work started from the console or the command line:
-- training from files or mailboxes, model training, resets.
CREATE TABLE spam_job (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    -- queued, running, done, failed or cancelled.
    state TEXT NOT NULL,
    params TEXT NOT NULL,
    progress TEXT NOT NULL,
    error TEXT,
    created_by TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    -- The node running it and until when it holds it.
    owner TEXT,
    lease_until BIGINT
);
CREATE INDEX spam_job_state ON spam_job (state, created_at);
