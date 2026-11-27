-- Outbound queue. A message is stored once (its bytes in the blob store,
-- refcounted like an email); each recipient is leased, retried and finished
-- on its own row. No foreign keys to account or org: queued mail may outlive
-- its sender's account.
CREATE TABLE queue_message (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    blob_hash TEXT NOT NULL,
    size BIGINT NOT NULL,
    mail_from TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    done_at BIGINT
);
CREATE INDEX queue_message_account ON queue_message (account_id, created_at);
CREATE INDEX queue_message_done ON queue_message (done_at);

-- While a worker holds a lease, next_attempt_at is the lease end, so a
-- recipient whose worker died becomes due again without a separate scan.
CREATE TABLE queue_rcpt (
    message_id TEXT NOT NULL REFERENCES queue_message (id),
    rcpt TEXT NOT NULL,
    domain TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts BIGINT NOT NULL,
    next_attempt_at BIGINT NOT NULL,
    lease_owner TEXT,
    lease_expires_at BIGINT,
    last_reply TEXT,
    delay_notified BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (message_id, rcpt)
);
CREATE INDEX queue_rcpt_due ON queue_rcpt (status, next_attempt_at);

-- Message trace. Ids are UUIDv7, so they sort in insertion order.
CREATE TABLE delivery_event (
    id TEXT PRIMARY KEY,
    message_id TEXT NOT NULL,
    rcpt TEXT NOT NULL,
    occurred_at BIGINT NOT NULL,
    kind TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE INDEX delivery_event_message ON delivery_event (message_id, occurred_at);

-- DKIM keys, one per domain and algorithm. private_key is base64 PKCS #8,
-- not yet encrypted at rest.
CREATE TABLE dkim_key (
    domain TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    selector TEXT NOT NULL,
    private_key TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (domain, algorithm)
);
