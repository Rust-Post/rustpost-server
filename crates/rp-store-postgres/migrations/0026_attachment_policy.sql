-- Blocked attachment types per domain (docs/attachments.md 5). A domain
-- without a row uses the defaults; the row goes with the domain.
CREATE TABLE attachment_policy (
    domain TEXT PRIMARY KEY REFERENCES domain (name),
    enabled BOOLEAN NOT NULL,
    -- JSON array of extensions, or NULL to use the built-in list.
    extensions TEXT,
    block_encrypted BOOLEAN NOT NULL,
    revision BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    -- The client's id of the save that gave this revision, if it sent one.
    save_id TEXT
);

-- Revisions come from one sequence for every domain, so a revision is
-- never given twice: not after a domain is deleted and created again,
-- whose missing row reads as revision 0 again.
CREATE SEQUENCE attachment_policy_revision;
