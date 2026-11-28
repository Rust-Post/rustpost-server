-- Mail filters: Sieve scripts, out of office and their bookkeeping
-- (docs/sieve.md section 2.3).

-- One stored script. Content is UTF-8 with CRLF line ends (bare LF is
-- turned into CRLF when stored, before the script is checked).
CREATE TABLE sieve_script (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    -- 1 to 512 octets, no control characters (RFC 9661 §2, RFC 5804 §1.6).
    -- Compared octet by octet.
    name TEXT NOT NULL,
    content TEXT NOT NULL,
    size BIGINT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT FALSE,
    -- Sequence of the last change: with id, the content's blob id.
    modseq BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    -- Runtime errors at delivery (section 3.8), for the webmail banner
    -- and the admin view. Reset when the content changes.
    error_count BIGINT NOT NULL DEFAULT 0,
    last_error TEXT,
    last_error_at BIGINT,
    -- When the last error notice went to the user's INBOX (one per day).
    last_notice_at BIGINT,
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, name)
);
-- At most one active script per account.
CREATE UNIQUE INDEX sieve_script_active ON sieve_script (account_id) WHERE is_active;

-- Per-account filter state that is not a script. A missing row means
-- "not suspended".
CREATE TABLE sieve_account (
    account_id TEXT PRIMARY KEY REFERENCES account (id),
    -- Paused by an administrator: neither the script nor out of office runs.
    suspended BOOLEAN NOT NULL DEFAULT FALSE,
    suspended_by TEXT,            -- the admin's login, kept as text
    suspended_at BIGINT,
    suspend_reason TEXT           -- up to 200 characters, shown to the user
);

-- The JMAP VacationResponse (RFC 8621 §8). A missing row reads as
-- isEnabled false with everything else null.
CREATE TABLE vacation_response (
    account_id TEXT PRIMARY KEY REFERENCES account (id),
    is_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    from_date BIGINT,
    to_date BIGINT,
    subject TEXT,
    text_body TEXT,
    -- Days between two replies to one sender, 1 to 30.
    interval_days BIGINT NOT NULL DEFAULT 7,
    modseq BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

-- Automatic replies already sent (RFC 5230 §4.2), for every source:
-- out of office and `vacation` actions in scripts.
CREATE TABLE sieve_vacation_sent (
    account_id TEXT NOT NULL REFERENCES account (id),
    -- Hex SHA-256 of the response identity (section 3.6).
    tracking_key TEXT NOT NULL,
    -- The address replied to, lowercase.
    recipient TEXT NOT NULL,
    sent_at BIGINT NOT NULL,
    -- No new reply to this recipient for this response before then.
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (account_id, tracking_key, recipient)
);
CREATE INDEX sieve_vacation_sent_expiry ON sieve_vacation_sent (expires_at);
CREATE INDEX sieve_vacation_sent_age ON sieve_vacation_sent (account_id, sent_at);

-- Daily counters behind the per-day limits (UTC days since the epoch).
CREATE TABLE sieve_counter (
    account_id TEXT NOT NULL REFERENCES account (id),
    day BIGINT NOT NULL,
    redirects BIGINT NOT NULL DEFAULT 0,
    replies BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (account_id, day)
);

-- "Run on a folder" jobs (section 3.10).
CREATE TABLE sieve_run (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    mailbox_id BIGINT NOT NULL,
    -- The rule's name, for display only.
    name TEXT NOT NULL,
    -- The checked one-rule script.
    script TEXT NOT NULL,
    -- 'queued', 'running', 'done', 'failed' or 'cancelled'.
    state TEXT NOT NULL DEFAULT 'queued',
    -- Messages in the folder when the job started; processed so far;
    -- how many matched (had any action other than the implicit keep).
    total BIGINT NOT NULL DEFAULT 0,
    processed BIGINT NOT NULL DEFAULT 0,
    matched BIGINT NOT NULL DEFAULT 0,
    -- Highest UID done: a restarted job continues after it.
    cursor_uid BIGINT NOT NULL DEFAULT 0,
    error TEXT,
    created_at BIGINT NOT NULL,
    finished_at BIGINT,
    lease_owner TEXT,
    lease_expires_at BIGINT,
    modseq BIGINT NOT NULL,
    PRIMARY KEY (account_id, id)
);
CREATE INDEX sieve_run_due ON sieve_run (created_at) WHERE state IN ('queued', 'running');

-- Server defaults (one row) and per-domain overrides (NULL: the server
-- value applies).
CREATE TABLE sieve_settings (
    id BIGINT PRIMARY KEY,
    revision BIGINT NOT NULL DEFAULT 0,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    managesieve BOOLEAN NOT NULL DEFAULT TRUE,
    max_script_bytes BIGINT NOT NULL DEFAULT 65536,
    max_scripts BIGINT NOT NULL DEFAULT 20,
    -- 'any', 'local' (local recipients only) or 'off'.
    redirect TEXT NOT NULL DEFAULT 'any',
    max_redirects_per_message BIGINT NOT NULL DEFAULT 4,
    max_redirects_per_day BIGINT NOT NULL DEFAULT 100,
    vacation BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at BIGINT NOT NULL DEFAULT 0
);
INSERT INTO sieve_settings (id) VALUES (1);

CREATE TABLE sieve_domain_settings (
    domain TEXT PRIMARY KEY REFERENCES domain (name),
    enabled BOOLEAN,
    redirect TEXT,
    max_redirects_per_day BIGINT,
    vacation BOOLEAN,
    updated_at BIGINT NOT NULL
);
