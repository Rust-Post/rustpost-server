CREATE TABLE address_book (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    -- The CardDAV path segment. Never changes.
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    sort_order BIGINT NOT NULL DEFAULT 0,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    created_at BIGINT NOT NULL,
    -- Sequence of the last change to the book or anything in it:
    -- the ctag and the sync token.
    modseq BIGINT NOT NULL,
    -- Sync tokens below this are no longer answerable.
    tombstone_floor BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, slug)
);
CREATE UNIQUE INDEX address_book_default ON address_book (account_id) WHERE is_default;

CREATE TABLE contact_card (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    address_book_id BIGINT NOT NULL,
    -- The CardDAV path segment, as the client chose it ('<uid>.vcf').
    resource_name TEXT NOT NULL,
    -- UID as written, compared byte for byte (section 2.4).
    uid TEXT NOT NULL,
    -- '3.0' or '4.0'.
    version TEXT NOT NULL,
    -- The canonical vCard text, with large binary lines replaced by
    -- placeholders (section 2.6).
    vcard TEXT NOT NULL,
    -- Size of the card as served in its stored version, placeholders
    -- expanded: what max-resource-size and getcontentlength mean.
    size BIGINT NOT NULL,
    modseq BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    -- Extracted for lists, sorting and search (section 2.9).
    -- 'individual', 'group', 'org', 'location' or another KIND value.
    kind TEXT NOT NULL,
    -- FN, or a name built from N, ORG or the first email when FN is empty.
    display_name TEXT NOT NULL,
    -- Folded sort keys: given name first, and surname first.
    sort_given TEXT NOT NULL,
    sort_surname TEXT NOT NULL,
    -- The first ORG component, or NULL.
    organization TEXT,
    -- First EMAIL by preference, lowercase, or NULL.
    primary_email TEXT,
    has_photo BOOLEAN NOT NULL DEFAULT FALSE,
    has_key BOOLEAN NOT NULL DEFAULT FALSE,
    -- The owner's "me" card (Apple's CS:me-card); at most one per account.
    is_me BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, address_book_id, resource_name),
    -- One card per UID in the whole account (section 2.4).
    UNIQUE (account_id, uid)
);
CREATE INDEX contact_card_modseq ON contact_card (account_id, address_book_id, modseq);
CREATE INDEX contact_card_sort_given
    ON contact_card (account_id, address_book_id, sort_given COLLATE "C", id);
CREATE INDEX contact_card_sort_surname
    ON contact_card (account_id, address_book_id, sort_surname COLLATE "C", id);
CREATE UNIQUE INDEX contact_card_me ON contact_card (account_id) WHERE is_me;

-- Every address of every card, lowercase: suggestions, "is this a
-- contact", group expansion and keys_for (section 3.5).
CREATE TABLE contact_email (
    account_id TEXT NOT NULL REFERENCES account (id),
    card_id BIGINT NOT NULL,
    address TEXT NOT NULL,
    -- 0 for the preferred address, then 1, 2... in card order.
    position BIGINT NOT NULL,
    PRIMARY KEY (account_id, card_id, address)
);
CREATE INDEX contact_email_address ON contact_email (account_id, address);

-- Search tokens (section 2.9). COLLATE "C" makes LIKE 'abc%' use the index.
CREATE TABLE contact_token (
    account_id TEXT NOT NULL REFERENCES account (id),
    token TEXT COLLATE "C" NOT NULL,
    card_id BIGINT NOT NULL,
    PRIMARY KEY (account_id, token, card_id)
);
CREATE INDEX contact_token_card ON contact_token (account_id, card_id);

-- Members of group cards, as the MEMBER (or X-ADDRESSBOOKSERVER-MEMBER)
-- values say: 'urn:uuid:…', 'mailto:…' or another URI, as written.
CREATE TABLE contact_member (
    account_id TEXT NOT NULL REFERENCES account (id),
    card_id BIGINT NOT NULL,
    member TEXT NOT NULL,
    PRIMARY KEY (account_id, card_id, member)
);
-- hasMember and "groups this card is in".
CREATE INDEX contact_member_member ON contact_member (account_id, member);

-- Binary values kept in the blob store (section 2.6). One row per
-- placeholder; each holds a reference on its blob.
CREATE TABLE contact_blob (
    account_id TEXT NOT NULL REFERENCES account (id),
    card_id BIGINT NOT NULL,
    -- Index of the placeholder in the card, from 0.
    n BIGINT NOT NULL,
    org_id TEXT NOT NULL,
    blob_hash TEXT NOT NULL,
    PRIMARY KEY (account_id, card_id, n)
);

-- Deleted or moved-away resources, for sync-collection.
CREATE TABLE contact_tombstone (
    account_id TEXT NOT NULL REFERENCES account (id),
    address_book_id BIGINT NOT NULL,
    resource_name TEXT NOT NULL,
    modseq BIGINT NOT NULL,
    deleted_at BIGINT NOT NULL,
    PRIMARY KEY (account_id, address_book_id, resource_name)
);
CREATE INDEX contact_tombstone_modseq
    ON contact_tombstone (account_id, address_book_id, modseq);

-- An address book shared with another account, and that account's own
-- view of it (same model as calendar_share).
CREATE TABLE address_book_share (
    account_id TEXT NOT NULL REFERENCES account (id),
    address_book_id BIGINT NOT NULL,
    grantee_id TEXT NOT NULL REFERENCES account (id),
    -- 'read' or 'write'.
    access TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    -- The sharee's overrides; NULL shows the owner's value.
    name TEXT,
    sort_order BIGINT NOT NULL DEFAULT 0,
    is_subscribed BOOLEAN NOT NULL DEFAULT TRUE,
    PRIMARY KEY (account_id, address_book_id, grantee_id)
);
CREATE INDEX address_book_share_grantee ON address_book_share (grantee_id);

-- Addresses the account sent to (section 2.10). Never a contact, never
-- synced, not in the change log.
CREATE TABLE recent_recipient (
    account_id TEXT NOT NULL REFERENCES account (id),
    -- Lowercase.
    address TEXT NOT NULL,
    -- The display name last seen in To or Cc, or NULL.
    name TEXT,
    send_count BIGINT NOT NULL,
    first_sent_at BIGINT NOT NULL,
    last_sent_at BIGINT NOT NULL,
    PRIMARY KEY (account_id, address)
);
CREATE INDEX recent_recipient_age ON recent_recipient (account_id, last_sent_at);

-- The directory of one organization: its own change sequence (section 2.8).
CREATE TABLE directory (
    org_id TEXT PRIMARY KEY REFERENCES org (id),
    change_seq BIGINT NOT NULL,
    tombstone_floor BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE directory_entry (
    org_id TEXT NOT NULL REFERENCES org (id),
    -- From directory.change_seq when the entry is created. Never reused.
    id BIGINT NOT NULL,
    -- 'individual' in v1; 'group' and 'resource' are reserved for later.
    kind TEXT NOT NULL,
    -- The account it shows; NULL is reserved for entries that are not
    -- accounts (later: imported contacts, lists).
    account_id TEXT UNIQUE REFERENCES account (id),
    -- 'urn:uuid:<account id>'. Stable for the life of the account.
    uid TEXT NOT NULL,
    -- Mirrors of the account, kept in step in the account's transactions.
    display_name TEXT NOT NULL,
    -- The login first, then the other addresses sorted, lowercase.
    emails TEXT[] NOT NULL,
    disabled BOOLEAN NOT NULL DEFAULT FALSE,
    -- Set by administrators (section 6).
    hidden BOOLEAN NOT NULL DEFAULT FALSE,
    given_name TEXT,
    surname TEXT,
    title TEXT,
    department TEXT,
    work_phone TEXT,
    mobile_phone TEXT,
    -- Folded sort keys as for contact_card.
    sort_given TEXT NOT NULL,
    sort_surname TEXT NOT NULL,
    -- False until the token index has this version of the entry.
    indexed BOOLEAN NOT NULL DEFAULT FALSE,
    modseq BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (org_id, id)
);
CREATE INDEX directory_entry_modseq ON directory_entry (org_id, modseq);
CREATE INDEX directory_entry_sort_given ON directory_entry (org_id, sort_given COLLATE "C", id);
CREATE INDEX directory_entry_sort_surname ON directory_entry (org_id, sort_surname COLLATE "C", id);
CREATE INDEX directory_entry_unindexed ON directory_entry (org_id) WHERE NOT indexed;

CREATE TABLE directory_token (
    org_id TEXT NOT NULL REFERENCES org (id),
    token TEXT COLLATE "C" NOT NULL,
    entry_id BIGINT NOT NULL,
    PRIMARY KEY (org_id, token, entry_id)
);
CREATE INDEX directory_token_entry ON directory_token (org_id, entry_id);

-- Entries that were deleted (their account was deleted), for sync.
CREATE TABLE directory_tombstone (
    org_id TEXT NOT NULL REFERENCES org (id),
    entry_id BIGINT NOT NULL,
    -- The resource name the entry had: '<account id>.vcf'.
    resource_name TEXT NOT NULL,
    modseq BIGINT NOT NULL,
    deleted_at BIGINT NOT NULL,
    PRIMARY KEY (org_id, entry_id)
);
CREATE INDEX directory_tombstone_modseq ON directory_tombstone (org_id, modseq);

-- Public keys and certificates an account publishes in the directory.
-- Written only through Contacts::publish_directory_keys, which the crypto
-- design calls (section 3.5).
CREATE TABLE directory_key (
    org_id TEXT NOT NULL REFERENCES org (id),
    entry_id BIGINT NOT NULL,
    n BIGINT NOT NULL,
    -- 'application/pgp-keys' or 'application/pkix-cert'.
    media_type TEXT NOT NULL,
    data BYTEA NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (org_id, entry_id, n)
);

-- Every existing account gets its default address book.
UPDATE account SET change_seq = change_seq + 1;
INSERT INTO address_book (account_id, id, slug, name, is_default, created_at, modseq)
SELECT id, change_seq, 'default', 'Contacts', TRUE,
       CAST(EXTRACT(EPOCH FROM now()) AS BIGINT), change_seq
FROM account;
INSERT INTO change_log (account_id, seq, kind, object_id, op)
SELECT id, change_seq, 'address_book', change_seq, 'c' FROM account;
INSERT INTO account_state (account_id, kind, state_seq, floor_seq)
SELECT id, 'address_book', change_seq, 0 FROM account;

-- Every organization gets its directory, and every account its entry.
-- Tokens are filled by the indexing job (section 2.9); sort keys start as
-- the plain lowercase display name and are recomputed by the same job.
INSERT INTO directory (org_id, change_seq) SELECT id, 0 FROM org;
INSERT INTO directory_entry (org_id, id, kind, account_id, uid, display_name, emails,
                             disabled, sort_given, sort_surname, modseq, created_at, updated_at)
SELECT a.org_id,
       ROW_NUMBER() OVER (PARTITION BY a.org_id ORDER BY a.login),
       'individual', a.id, 'urn:uuid:' || a.id, a.display_name,
       ARRAY(SELECT x.address FROM address x WHERE x.account_id = a.id
             ORDER BY x.address <> a.login, x.address),
       a.disabled <> 0, lower(a.display_name), lower(a.display_name),
       ROW_NUMBER() OVER (PARTITION BY a.org_id ORDER BY a.login),
       CAST(EXTRACT(EPOCH FROM now()) AS BIGINT), CAST(EXTRACT(EPOCH FROM now()) AS BIGINT)
FROM account a;
UPDATE directory d SET change_seq =
    (SELECT COUNT(*) FROM directory_entry e WHERE e.org_id = d.org_id);
