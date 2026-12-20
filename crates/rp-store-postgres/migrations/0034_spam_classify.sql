-- The category queue of the local models (docs/classify.md 6): emails
-- delivered to a mailbox other than Junk, waiting for the zero-shot model,
-- and the keywords the worker added to each. A row stays while its email
-- does, so an email is classified at most once; it goes with the email
-- (ON DELETE CASCADE, also when the account is deleted, by any node).
CREATE TABLE spam_classify_queue (
    account_id TEXT NOT NULL,
    email_id BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    -- pending, done, skipped (only in Junk or Trash) or failed.
    state TEXT NOT NULL DEFAULT 'pending',
    -- Claims so far; a row claimed too often fails.
    attempts BIGINT NOT NULL DEFAULT 0,
    -- The token of the claim that holds the row, and until when; for a
    -- row given back after an error, lease_until is "not before".
    lease_owner TEXT,
    lease_until BIGINT,
    -- JSON array of the keywords added, lower case.
    added TEXT,
    error TEXT,
    finished_at BIGINT,
    PRIMARY KEY (account_id, email_id),
    FOREIGN KEY (account_id, email_id) REFERENCES email (account_id, id) ON DELETE CASCADE
);
CREATE INDEX spam_classify_queue_due
    ON spam_classify_queue (created_at, email_id) WHERE state = 'pending';
CREATE INDEX spam_classify_queue_owner
    ON spam_classify_queue (lease_owner) WHERE lease_owner IS NOT NULL;
