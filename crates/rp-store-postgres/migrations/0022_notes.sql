-- Notes an assistant writes over MCP (docs/virtual-folders.md 3). A note
-- is a message in the account's notes folder, the mailbox with role
-- 'notes'; this row records what the message alone does not.

-- At most one notes folder per account (rule 2).
CREATE UNIQUE INDEX mailbox_notes ON mailbox (account_id) WHERE role = 'notes';

CREATE TABLE note (
    account_id TEXT NOT NULL,
    email_id BIGINT NOT NULL,
    kind TEXT NOT NULL,            -- 'brief' | 'summary' | 'note' | 'tasks'
    -- No foreign keys to OAuth: grants are revoked and clients cleaned up,
    -- and the note keeps saying who wrote it.
    client_id TEXT NOT NULL,
    client_name TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    note_key TEXT,                 -- NULL when none was given, or once replaced
    -- Email ids, not foreign keys: a message may go after a note named it,
    -- and readers leave out the ids that are gone.
    about BIGINT[] NOT NULL,
    sources BIGINT[] NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (account_id, email_id),
    FOREIGN KEY (account_id, email_id) REFERENCES email (account_id, id) ON DELETE CASCADE
);
-- Rule 4: one note per account, client and key.
CREATE UNIQUE INDEX note_key ON note (account_id, client_id, note_key);
CREATE INDEX note_client ON note (account_id, client_id, created_at);
CREATE INDEX note_about ON note USING GIN (about);
