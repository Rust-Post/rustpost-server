CREATE TABLE org (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at BIGINT NOT NULL
);

CREATE TABLE domain (
    name TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES org (id)
);

CREATE TABLE account (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES org (id),
    login TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    search_shard BIGINT NOT NULL,
    change_seq BIGINT NOT NULL,
    quota_used BIGINT NOT NULL
);

CREATE TABLE address (
    address TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES account (id)
);

CREATE TABLE credential (
    account_id TEXT NOT NULL REFERENCES account (id),
    kind TEXT NOT NULL,
    secret TEXT NOT NULL,
    PRIMARY KEY (account_id, kind)
);

CREATE TABLE account_state (
    account_id TEXT NOT NULL REFERENCES account (id),
    kind TEXT NOT NULL,
    state_seq BIGINT NOT NULL,
    floor_seq BIGINT NOT NULL,
    PRIMARY KEY (account_id, kind)
);

CREATE TABLE mailbox (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    parent_id BIGINT,
    name TEXT NOT NULL,
    role TEXT,
    uidvalidity BIGINT NOT NULL,
    uid_next BIGINT NOT NULL,
    highest_modseq BIGINT NOT NULL,
    tombstone_floor BIGINT NOT NULL,
    total BIGINT NOT NULL,
    unseen BIGINT NOT NULL,
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, name)
);

CREATE TABLE email (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    org_id TEXT NOT NULL,
    blob_hash TEXT NOT NULL,
    thread_id BIGINT NOT NULL,
    internal_date BIGINT NOT NULL,
    size BIGINT NOT NULL,
    sys_flags BIGINT NOT NULL,
    meta TEXT NOT NULL,
    PRIMARY KEY (account_id, id)
);

CREATE TABLE email_keyword (
    account_id TEXT NOT NULL,
    email_id BIGINT NOT NULL,
    keyword TEXT NOT NULL,
    PRIMARY KEY (account_id, email_id, keyword)
);

CREATE TABLE mailbox_message (
    account_id TEXT NOT NULL,
    mailbox_id BIGINT NOT NULL,
    uid BIGINT NOT NULL,
    email_id BIGINT NOT NULL,
    modseq BIGINT NOT NULL,
    deleted BIGINT NOT NULL,
    PRIMARY KEY (account_id, mailbox_id, uid)
);
CREATE INDEX mailbox_message_email ON mailbox_message (account_id, email_id);
CREATE INDEX mailbox_message_modseq ON mailbox_message (account_id, mailbox_id, modseq);

CREATE TABLE mailbox_tombstone (
    account_id TEXT NOT NULL,
    mailbox_id BIGINT NOT NULL,
    uid BIGINT NOT NULL,
    modseq BIGINT NOT NULL,
    PRIMARY KEY (account_id, mailbox_id, uid)
);

CREATE TABLE change_log (
    account_id TEXT NOT NULL,
    seq BIGINT NOT NULL,
    kind TEXT NOT NULL,
    object_id BIGINT NOT NULL,
    op TEXT NOT NULL,
    PRIMARY KEY (account_id, seq)
);
CREATE INDEX change_log_kind ON change_log (account_id, kind, seq);

CREATE TABLE blob (
    org_id TEXT NOT NULL,
    hash TEXT NOT NULL,
    size BIGINT NOT NULL,
    refs BIGINT NOT NULL,
    codec TEXT NOT NULL,
    gc_after BIGINT,
    PRIMARY KEY (org_id, hash)
);
