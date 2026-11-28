-- OpenPGP and S/MIME (docs/crypto.md section 2.3).

-- Keys whose secret part belongs to the account: OpenPGP certificates and
-- S/MIME certificates. The secret part is only ever stored as the
-- passphrase-protected bundle the browser produced (docs/crypto.md 2.1).
CREATE TABLE crypto_key (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    -- 'openpgp' or 'smime'.
    kind TEXT NOT NULL,
    -- OpenPGP: v4 40 / v6 64 uppercase hex. S/MIME: SHA-256 of the
    -- certificate DER, 64 uppercase hex.
    fingerprint TEXT NOT NULL,
    -- OpenPGP: binary transferable public key, normalised by rp-crypto
    -- (secret packets refused, section 3.2). S/MIME: certificate DER.
    public_data BYTEA NOT NULL,
    -- S/MIME: the intermediate certificates the user supplied, each DER,
    -- concatenated (DER is self-delimiting). NULL for OpenPGP.
    chain_data BYTEA,
    -- The escrow, or NULL. 'openpgp-tsk' (binary transferable secret key,
    -- every secret packet protected) or 'pkcs12'.
    secret_data BYTEA,
    secret_format TEXT,
    -- Facts rp-crypto read from public_data (never from the client).
    algorithm TEXT NOT NULL,            -- 'ed25519+cv25519', 'rsa3072', 'ecdsa-p256' …
    user_ids TEXT NOT NULL,             -- JSON array of strings
    key_created_at BIGINT NOT NULL,
    expires_at BIGINT,                  -- NULL: does not expire
    revoked_at BIGINT,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    -- Published: WKD and GAL for OpenPGP, GAL for S/MIME.
    publish BOOLEAN NOT NULL DEFAULT TRUE,
    label TEXT NOT NULL DEFAULT '',
    -- False until the account's published keys reached the GAL after the
    -- last change (section 3.4).
    directory_synced BOOLEAN NOT NULL DEFAULT FALSE,
    added_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    modseq BIGINT NOT NULL,
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, kind, fingerprint)
);
-- At most one default per kind.
CREATE UNIQUE INDEX crypto_key_default ON crypto_key (account_id, kind) WHERE is_default;

-- The account's addresses a key binds (a verified user ID or a SAN), with
-- what WKD serves for that address. Rebuilt whenever the key changes.
CREATE TABLE crypto_key_address (
    account_id TEXT NOT NULL REFERENCES account (id),
    key_id BIGINT NOT NULL,
    -- Lowercase.
    address TEXT NOT NULL,
    domain TEXT NOT NULL,
    -- z-base-32 of SHA-1 of the local part with ASCII lowercased (WKD).
    wkd_hash TEXT NOT NULL,
    -- OpenPGP only: the certificate cut to this address (section 4.2).
    wkd_data BYTEA,
    PRIMARY KEY (account_id, key_id, address)
);
CREATE INDEX crypto_key_address_wkd ON crypto_key_address (domain, wkd_hash);
CREATE INDEX crypto_key_address_address ON crypto_key_address (address);

-- Public keys of other people that the account keeps: imported by hand,
-- collected from Autocrypt or from verified S/MIME signatures, or pinned
-- when the user first encrypted to a looked-up key.
CREATE TABLE crypto_peer_key (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    kind TEXT NOT NULL,
    -- Lowercase.
    address TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    public_data BYTEA NOT NULL,
    chain_data BYTEA,
    -- 'import', 'autocrypt', 'smime' or 'lookup'.
    source TEXT NOT NULL,
    -- The user compared the fingerprint, or trusted this certificate.
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at BIGINT,
    revoked_at BIGINT,
    first_seen_at BIGINT NOT NULL,
    last_seen_at BIGINT NOT NULL,
    modseq BIGINT NOT NULL,
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, kind, address, fingerprint)
);
CREATE INDEX crypto_peer_key_address ON crypto_peer_key (account_id, address);

-- Autocrypt Level 1 peer state, one row per peer address (section 4.6).
CREATE TABLE crypto_autocrypt_peer (
    account_id TEXT NOT NULL REFERENCES account (id),
    address TEXT NOT NULL,
    last_seen BIGINT NOT NULL,
    autocrypt_timestamp BIGINT NOT NULL,
    -- The crypto_peer_key row holding the key.
    peer_key_id BIGINT NOT NULL,
    -- 'mutual' or 'nopreference'.
    prefer_encrypt TEXT NOT NULL,
    PRIMARY KEY (account_id, address)
);

-- Delivered messages the Autocrypt worker must look at (section 4.6).
-- Written in the transaction that delivers the email.
CREATE TABLE crypto_inbox (
    account_id TEXT NOT NULL REFERENCES account (id),
    email_id BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0,
    lease_owner TEXT,
    lease_expires_at BIGINT,
    -- 'pending', 'done' or 'failed'.
    state TEXT NOT NULL DEFAULT 'pending',
    PRIMARY KEY (account_id, email_id)
);
CREATE INDEX crypto_inbox_due ON crypto_inbox (created_at) WHERE state = 'pending';

-- Per-user settings. No row: every default.
CREATE TABLE crypto_settings (
    account_id TEXT PRIMARY KEY REFERENCES account (id),
    -- 'openpgp' or 'smime': what a new message uses when both exist.
    default_kind TEXT NOT NULL DEFAULT 'openpgp',
    sign_by_default BOOLEAN NOT NULL DEFAULT FALSE,
    encrypt_by_default BOOLEAN NOT NULL DEFAULT FALSE,
    autocrypt_send BOOLEAN NOT NULL DEFAULT TRUE,
    autocrypt_collect BOOLEAN NOT NULL DEFAULT TRUE,
    lookup_wkd BOOLEAN NOT NULL DEFAULT TRUE,
    lookup_keyserver BOOLEAN NOT NULL DEFAULT FALSE,
    -- 5, 15, 60 or 0 (until the session ends).
    unlock_minutes BIGINT NOT NULL DEFAULT 15,
    smime_hide_subject BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at BIGINT NOT NULL,
    modseq BIGINT NOT NULL
);

-- Server-wide policy, one row, always id 1 (like antispam_settings).
CREATE TABLE crypto_policy (
    id BIGINT PRIMARY KEY,
    allow_escrow BOOLEAN NOT NULL DEFAULT TRUE,
    allow_external_lookup BOOLEAN NOT NULL DEFAULT TRUE,
    allow_keyserver BOOLEAN NOT NULL DEFAULT TRUE,
    -- Grows with every change here or to crypto_trust_root, so nodes
    -- poll one number.
    revision BIGINT NOT NULL DEFAULT 0,
    updated_at BIGINT NOT NULL DEFAULT 0
);
INSERT INTO crypto_policy (id) VALUES (1);

-- WKD publication per domain. On by default: nothing is published until a
-- user publishes a key.
ALTER TABLE domain ADD COLUMN wkd BOOLEAN NOT NULL DEFAULT TRUE;

-- S/MIME trust anchors an administrator added (an internal CA), besides
-- the Mozilla email roots the webmail ships.
CREATE TABLE crypto_trust_root (
    id TEXT PRIMARY KEY,                -- UUID v7, 32 hex digits
    fingerprint TEXT NOT NULL UNIQUE,   -- SHA-256 of the DER, uppercase hex
    subject TEXT NOT NULL,
    der BYTEA NOT NULL,
    not_after BIGINT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at BIGINT NOT NULL
);

-- Results of remote key lookups (WKD, keys.openpgp.org), shared by the
-- organisation's users so a recipient is fetched once.
CREATE TABLE crypto_lookup_cache (
    org_id TEXT NOT NULL REFERENCES org (id),
    -- 'wkd' or 'vks'.
    source TEXT NOT NULL,
    address TEXT NOT NULL,
    -- 'found', 'not_found' or 'error'.
    status TEXT NOT NULL,
    data BYTEA,
    -- WKD: 'advanced' or 'direct'.
    method TEXT,
    fetched_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (org_id, source, address)
);
CREATE INDEX crypto_lookup_cache_expires ON crypto_lookup_cache (expires_at);

-- OCSP answers, CRLs and issuer certificates fetched for the webmail.
CREATE TABLE crypto_pki_cache (
    -- SHA-256 hex of kind, URL and (OCSP) request body.
    key TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    data BYTEA,
    fetched_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
);
CREATE INDEX crypto_pki_cache_expires ON crypto_pki_cache (expires_at);
