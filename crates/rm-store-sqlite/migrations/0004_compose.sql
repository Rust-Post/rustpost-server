-- Composing and sending over JMAP.

-- Uploaded blobs (RFC 8620 §6.1). The bytes live in the blob store; a row
-- makes them usable by its account until expires_at, or for as long as the
-- email built from them (email_id) exists.
CREATE TABLE upload (
    account_id TEXT NOT NULL REFERENCES account (id),
    blob_hash TEXT NOT NULL,
    org_id TEXT NOT NULL,
    media_type TEXT NOT NULL,
    size BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    email_id BIGINT,
    PRIMARY KEY (account_id, blob_hash)
);
-- Cleanup deletes by expiry; it checks other uploads of the same bytes.
CREATE INDEX upload_expires ON upload (expires_at);
CREATE INDEX upload_blob ON upload (org_id, blob_hash);

-- How an address presents itself when sending. The addresses themselves
-- are in address; one without a row here uses the account's display name.
CREATE TABLE mail_identity (
    account_id TEXT NOT NULL REFERENCES account (id),
    address TEXT NOT NULL,
    name TEXT,
    text_signature TEXT NOT NULL,
    html_signature TEXT NOT NULL,
    PRIMARY KEY (account_id, address)
);

-- Sent messages, for EmailSubmission/get. envelope and delivery are JSON
-- written by rm-jmap; outbound_id is the outbound engine's id.
CREATE TABLE email_submission (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    email_id BIGINT NOT NULL,
    identity TEXT NOT NULL,
    envelope TEXT NOT NULL,
    send_at BIGINT NOT NULL,
    delivery TEXT NOT NULL,
    outbound_id TEXT NOT NULL,
    PRIMARY KEY (account_id, id)
);
