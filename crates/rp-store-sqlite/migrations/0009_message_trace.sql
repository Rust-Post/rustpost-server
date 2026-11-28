-- Message trace for the tracking center: what happened to each message
-- that came in on port 25 or was submitted by a user.
--
-- A record for administrators, written in the background and deleted after
-- the retention period. No foreign keys: a trace outlives the accounts,
-- domains and queue entries it mentions. Ids are UUIDv7 (32 hex digits);
-- an outbound trace has the id of its queue message.
CREATE TABLE message_trace (
    id TEXT PRIMARY KEY,
    -- The organization the trace belongs to: the sender's for outbound
    -- mail, the first recipient's for inbound mail, '' for a recipient
    -- refused before DATA.
    org_id TEXT NOT NULL,
    -- 'inbound' or 'outbound'.
    direction TEXT NOT NULL,
    -- Unix seconds: when the message arrived or was submitted.
    occurred_at BIGINT NOT NULL,
    -- delivered, junk, rejected, deferred, queued or bounced.
    status TEXT NOT NULL,
    -- The envelope sender, lowercase; '' for a bounce.
    sender TEXT NOT NULL,
    sender_domain TEXT NOT NULL,
    -- NULL when no message was received (refused before DATA).
    size BIGINT,
    -- The Message-ID header without angle brackets.
    message_id TEXT,
    -- Truncated; subject_lc is its lowercase form, for searching.
    subject TEXT,
    subject_lc TEXT,
    -- 'smtp' or 'web'.
    source TEXT NOT NULL,
    client_ip TEXT,
    helo TEXT,
    -- 1 when the client session was encrypted, 0 when not.
    tls BIGINT,
    -- Outbound: the login that submitted the message.
    account TEXT,
    spam_score DOUBLE PRECISION,
    -- The filter verdict as JSON, opaque to the store.
    verdict TEXT,
    updated_at BIGINT NOT NULL
);
-- The search reads newest first, optionally narrowed by one of these.
CREATE INDEX message_trace_time ON message_trace (occurred_at, id);
CREATE INDEX message_trace_status ON message_trace (status, occurred_at, id);
CREATE INDEX message_trace_sender_domain ON message_trace (sender_domain, occurred_at, id);
CREATE INDEX message_trace_message_id ON message_trace (message_id);

-- One row per envelope recipient, with its own state.
CREATE TABLE message_trace_rcpt (
    trace_id TEXT NOT NULL,
    -- Position in the envelope.
    rcpt_index BIGINT NOT NULL,
    -- Lowercase.
    rcpt TEXT NOT NULL,
    domain TEXT NOT NULL,
    occurred_at BIGINT NOT NULL,
    -- Inbound: delivered, junk, rejected, deferred.
    -- Outbound: queued, delivered, deferred, bounced.
    status TEXT NOT NULL,
    -- The last SMTP reply about this recipient.
    reply TEXT,
    next_attempt_at BIGINT,
    PRIMARY KEY (trace_id, rcpt)
);
-- Domain admins search by the domains they manage.
CREATE INDEX message_trace_rcpt_domain ON message_trace_rcpt (domain, occurred_at, trace_id);

-- The timeline. Ids are UUIDv7, so they sort in insertion order.
CREATE TABLE message_trace_event (
    id TEXT PRIMARY KEY,
    trace_id TEXT NOT NULL,
    occurred_at BIGINT NOT NULL,
    kind TEXT NOT NULL,
    -- '' for events about the whole message.
    rcpt TEXT NOT NULL,
    -- The fields of the kind as JSON, opaque to the store.
    detail TEXT NOT NULL
);
CREATE INDEX message_trace_event_trace ON message_trace_event (trace_id, id);

-- Scheduled jobs that one node at a time should run (docs/plan.md,
-- scaling contract 5). A node takes the lease for a while; a node that
-- dies simply lets it run out.
CREATE TABLE job_lease (
    name TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    expires_at BIGINT NOT NULL
);
