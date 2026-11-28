-- Delivered messages that carry a calendar part and wait for the iMIP
-- worker (section 6.5). Written in the transaction that delivers the email.
CREATE TABLE calendar_imip_inbox (
    account_id TEXT NOT NULL REFERENCES account (id),
    email_id BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0,
    lease_owner TEXT,
    lease_expires_at BIGINT,
    -- 'pending', 'applied', 'ignored' or 'failed'.
    state TEXT NOT NULL DEFAULT 'pending',
    -- Why, as a stable code (section 6.5), for the banner and for support.
    outcome TEXT,
    PRIMARY KEY (account_id, email_id)
);
CREATE INDEX calendar_imip_inbox_due
    ON calendar_imip_inbox (created_at) WHERE state = 'pending';
