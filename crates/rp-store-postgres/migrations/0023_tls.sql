-- The server's TLS certificate and its ACME state (docs/acme.md 8). The
-- rules the store keeps are in `rp_store::tls`; times are Unix seconds,
-- as in job_lease.

-- The administrator's choice. One row; the guarded writes below lock it
-- to read the epoch (rule 2).
CREATE TABLE tls_settings (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    source TEXT NOT NULL,                  -- acme, uploaded, selfSigned
    epoch BIGINT NOT NULL,                 -- bumped by every change (rule 1)
    directory_url TEXT,
    contact TEXT,                          -- a mailto: URL
    eab_key_id TEXT,                       -- external account binding
    eab_hmac_key TEXT,
    challenge TEXT NOT NULL,               -- tls-alpn-01, http-01
    key_type TEXT NOT NULL,                -- ecdsa-p256, rsa-2048
    names TEXT[] NOT NULL,                 -- the optional names ticked
    renew_requested_at BIGINT,             -- "Renew now"
    updated_at BIGINT NOT NULL,
    CHECK ((eab_key_id IS NULL) = (eab_hmac_key IS NULL))
);

-- One account per directory; the first credentials stored win (rule 5).
CREATE TABLE acme_account (
    directory_url TEXT PRIMARY KEY,
    credentials TEXT NOT NULL,             -- instant-acme AccountCredentials
    created_at BIGINT NOT NULL
);

CREATE TABLE tls_key (
    id BIGSERIAL PRIMARY KEY,
    key_type TEXT NOT NULL,
    private_key BYTEA NOT NULL,            -- PKCS #8, DER
    state TEXT NOT NULL CHECK (state IN ('current', 'next', 'retired')),
    created_at BIGINT NOT NULL,
    first_seen_in_dns BIGINT
);
-- At most one current key and one next key (rule 4).
CREATE UNIQUE INDEX tls_key_state ON tls_key (state) WHERE state <> 'retired';

-- The generation is not a sequence: it is the highest one plus one, taken
-- while the settings row is locked, so generations grow in commit order
-- (rule 3). A sequence hands out numbers in start order, and an install
-- that started first but committed last would hide behind a later one.
CREATE TABLE tls_certificate (
    generation BIGINT PRIMARY KEY,
    source TEXT NOT NULL,
    key_id BIGINT NOT NULL REFERENCES tls_key (id),
    chain_pem TEXT NOT NULL,
    names TEXT[] NOT NULL,
    not_before BIGINT NOT NULL,
    not_after BIGINT NOT NULL,
    installed_at BIGINT NOT NULL
);

-- The controller's state, `rp_acme::AcmeState` as JSON.
CREATE TABLE acme_state (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    epoch BIGINT NOT NULL,                 -- the guard's epoch when written
    state JSONB NOT NULL,
    updated_at BIGINT NOT NULL
);

CREATE TABLE acme_challenge (
    name TEXT NOT NULL,
    kind TEXT NOT NULL,                    -- tls-alpn-01, http-01
    token TEXT NOT NULL,
    key_auth TEXT NOT NULL,
    epoch BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (name, kind, token)
);
CREATE INDEX acme_challenge_token ON acme_challenge (token, kind);
