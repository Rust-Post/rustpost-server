-- DKIM key rotation: a domain can hold several keys per algorithm, each
-- pending (created, waiting for its DNS record), active (signs mail) or
-- retired (kept so mail already sent keeps verifying).
--
-- dkim_key allows one key per (domain, algorithm) through its primary key,
-- which cannot change in place, so the keys move to a new table. dkim_key
-- stays until a later migration drops it: nodes still running the previous
-- version keep signing with it, which is the same key until the first
-- rotation.
CREATE TABLE dkim_signing_key (
    domain TEXT NOT NULL,
    selector TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    private_key TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    -- 'pending', 'active' or 'retired'.
    state TEXT NOT NULL,
    activated_at BIGINT,
    PRIMARY KEY (domain, selector)
);

-- Existing keys were signing mail, so they are active.
INSERT INTO dkim_signing_key
    (domain, selector, algorithm, private_key, created_at, state, activated_at)
SELECT domain, selector, algorithm, private_key, created_at, 'active', created_at
FROM dkim_key;

-- One signing key and one key waiting to replace it, per algorithm.
CREATE UNIQUE INDEX dkim_signing_key_active ON dkim_signing_key (domain, algorithm)
    WHERE state = 'active';
CREATE UNIQUE INDEX dkim_signing_key_pending ON dkim_signing_key (domain, algorithm)
    WHERE state = 'pending';
