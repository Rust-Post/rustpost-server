-- The Bayesian classifier and the feedback queue (docs/spam-engine.md 5
-- bayes, 8, 9). Tokens are SipHash-2-4 values under the installation's
-- key (spam_engine_settings.token_key): the database holds no words.

-- One row per scope ever trained: kind 'global' (scope_id ''), 'domain'
-- (a domain name, lower case) or 'user' (an account id). `spam` and `ham`
-- count the messages learned. Every training, expiry or reset of a scope
-- locks this row first, so the work on one scope runs one transaction at
-- a time and never deadlocks on token rows.
CREATE TABLE spam_bayes_scope (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    spam BIGINT NOT NULL DEFAULT 0,
    ham BIGINT NOT NULL DEFAULT 0,
    last_trained BIGINT,
    updated_at BIGINT NOT NULL,
    UNIQUE (kind, scope_id)
);

-- Messages of each class a token was seen in, per scope. `last_seen` is
-- when a training last touched the row; rows untouched for
-- bayes.tokenTtlDays are deleted by the daily cleanup.
CREATE TABLE spam_token (
    scope BIGINT NOT NULL REFERENCES spam_bayes_scope (id) ON DELETE CASCADE,
    hash BIGINT NOT NULL,
    spam INTEGER NOT NULL DEFAULT 0,
    ham INTEGER NOT NULL DEFAULT 0,
    last_seen BIGINT NOT NULL,
    PRIMARY KEY (scope, hash)
);
CREATE INDEX spam_token_seen ON spam_token (scope, last_seen);

-- What each scope learned from each message, by digest (SHA-256 of the
-- Message-ID and the body): the same message with the same label counts
-- once, and another label reverses the first training. `tokens` holds the
-- token hashes (u64, little endian, 8 bytes each), so a training can be
-- reversed after the message is gone.
CREATE TABLE spam_training (
    scope BIGINT NOT NULL REFERENCES spam_bayes_scope (id) ON DELETE CASCADE,
    digest BYTEA NOT NULL,
    -- spam or ham.
    label TEXT NOT NULL,
    -- user, admin or import.
    source TEXT NOT NULL,
    tokens BYTEA NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (scope, digest)
);
CREATE INDEX spam_training_age ON spam_training (updated_at);

-- The feedback queue: explicit user moves into and out of Junk, written
-- by IMAP and JMAP, read by one worker at a time. Ids are UUIDv7, so they
-- sort in insertion order.
--
-- state: pending (waiting), trained (learned; the listeners are still to
-- be told), done, superseded (a later row of the same email came first),
-- gone (the message was deleted before it was read), limited (over the
-- user's daily limit), failed (gave up after repeated errors).
CREATE TABLE spam_feedback (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES account (id) ON DELETE CASCADE,
    email_id BIGINT NOT NULL,
    label TEXT NOT NULL,
    source TEXT NOT NULL,
    -- The role of the mailbox the message came from, if it had one.
    mailbox_role TEXT,
    created_at BIGINT NOT NULL,
    state TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    -- The label the user's scope held before, for a correction.
    previous TEXT,
    processed_at BIGINT
);
CREATE INDEX spam_feedback_open ON spam_feedback (id) WHERE state IN ('pending', 'trained');
CREATE INDEX spam_feedback_email ON spam_feedback (account_id, email_id, id);
CREATE INDEX spam_feedback_learned ON spam_feedback (account_id, processed_at)
    WHERE state IN ('trained', 'done');
CREATE INDEX spam_feedback_age ON spam_feedback (created_at);
