-- IMAP's \Recent (RFC 3501 2.3.2, docs/imap.md section 5): the lowest UID
-- of the mailbox that no IMAP session has been shown yet. Messages from it
-- up are recent for the first read-write session that sees them, which
-- raises it. A new mailbox starts at 1: all its mail is still unseen by
-- IMAP.
ALTER TABLE mailbox ADD COLUMN recent_uid BIGINT NOT NULL DEFAULT 1;

-- Mail that was here before this column is not news to anyone.
UPDATE mailbox SET recent_uid = uid_next;
