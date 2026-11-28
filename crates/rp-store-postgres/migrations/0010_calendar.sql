CREATE TABLE calendar (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    -- The CalDAV path segment. Never changes.
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    -- '#RRGGBB', uppercase, or NULL.
    color TEXT,
    sort_order BIGINT NOT NULL DEFAULT 0,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    -- The owner's own view toggle (JMAP isVisible).
    is_visible BOOLEAN NOT NULL DEFAULT TRUE,
    -- 'all' or 'none': whether events here make the owner busy.
    availability TEXT NOT NULL DEFAULT 'all',
    -- IANA name for floating and all-day events, or NULL (server default).
    time_zone TEXT,
    created_at BIGINT NOT NULL,
    -- Sequence of the last change to the calendar or anything in it:
    -- the ctag and the sync token.
    modseq BIGINT NOT NULL,
    -- Sync tokens below this are no longer answerable.
    tombstone_floor BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, slug)
);
-- At most one default per account.
CREATE UNIQUE INDEX calendar_default ON calendar (account_id) WHERE is_default;

CREATE TABLE calendar_object (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    calendar_id BIGINT NOT NULL,
    -- The CalDAV path segment, as the client chose it ('<uid>.ics').
    resource_name TEXT NOT NULL,
    uid TEXT NOT NULL,
    -- The canonical iCalendar text (section 2.5).
    ical TEXT NOT NULL,
    size BIGINT NOT NULL,
    -- Sequence of the last change: with id, the ETag.
    modseq BIGINT NOT NULL,
    -- Sequence of the last change that matters to scheduling: Schedule-Tag.
    schedule_seq BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    -- Coarse UTC range of all instances. last_end NULL: never ends.
    first_start BIGINT NOT NULL,
    last_end BIGINT,
    is_recurring BOOLEAN NOT NULL,
    -- Lowercase address of ORGANIZER without 'mailto:', or NULL.
    organizer TEXT,
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, calendar_id, resource_name),
    -- One object per UID in the whole account (section 2.4).
    UNIQUE (account_id, uid)
);
CREATE INDEX calendar_object_range
    ON calendar_object (account_id, calendar_id, first_start, last_end);
CREATE INDEX calendar_object_modseq
    ON calendar_object (account_id, calendar_id, modseq);

-- Deleted or moved-away resources, for sync-collection.
CREATE TABLE calendar_tombstone (
    account_id TEXT NOT NULL REFERENCES account (id),
    calendar_id BIGINT NOT NULL,
    resource_name TEXT NOT NULL,
    modseq BIGINT NOT NULL,
    deleted_at BIGINT NOT NULL,
    PRIMARY KEY (account_id, calendar_id, resource_name)
);
CREATE INDEX calendar_tombstone_modseq
    ON calendar_tombstone (account_id, calendar_id, modseq);

-- A calendar shared with another account, and that account's own view of it.
CREATE TABLE calendar_share (
    account_id TEXT NOT NULL REFERENCES account (id),
    calendar_id BIGINT NOT NULL,
    grantee_id TEXT NOT NULL REFERENCES account (id),
    -- 'read' or 'write'.
    access TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    -- The sharee's overrides; NULL shows the owner's value.
    name TEXT,
    color TEXT,
    sort_order BIGINT NOT NULL DEFAULT 0,
    is_subscribed BOOLEAN NOT NULL DEFAULT TRUE,
    is_visible BOOLEAN NOT NULL DEFAULT TRUE,
    PRIMARY KEY (account_id, calendar_id, grantee_id)
);
CREATE INDEX calendar_share_grantee ON calendar_share (grantee_id);

-- Scheduling messages waiting to be delivered (section 6). Written in the
-- transaction of the change that caused them.
CREATE TABLE calendar_sched_outbox (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- The account that made the change and sends the message.
    account_id TEXT NOT NULL REFERENCES account (id),
    uid TEXT NOT NULL,
    -- 'REQUEST', 'CANCEL' or 'REPLY'.
    method TEXT NOT NULL,
    -- The sender's address (organizer or replying attendee), lowercase.
    sender TEXT NOT NULL,
    -- The recipient's address, lowercase.
    recipient TEXT NOT NULL,
    -- The complete iTIP VCALENDAR to deliver.
    itip TEXT NOT NULL,
    -- Send the iMIP email too (false for changes to past events).
    send_email BOOLEAN NOT NULL,
    created_at BIGINT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0,
    next_attempt_at BIGINT NOT NULL,
    lease_owner TEXT,
    lease_expires_at BIGINT,
    -- 'pending', 'done' or 'failed'.
    state TEXT NOT NULL DEFAULT 'pending',
    -- Local delivery already happened (a retry only sends the email).
    delivered_locally BOOLEAN NOT NULL DEFAULT FALSE,
    last_error TEXT
);
CREATE INDEX calendar_sched_outbox_due
    ON calendar_sched_outbox (next_attempt_at) WHERE state = 'pending';
CREATE INDEX calendar_sched_outbox_account ON calendar_sched_outbox (account_id);

-- Every existing account gets its default calendar.
UPDATE account SET change_seq = change_seq + 1;
INSERT INTO calendar (account_id, id, slug, name, is_default, created_at, modseq)
SELECT id, change_seq, 'default', 'Calendar', TRUE,
       CAST(EXTRACT(EPOCH FROM now()) AS BIGINT), change_seq
FROM account;
