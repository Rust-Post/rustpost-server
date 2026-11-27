-- Folders and subscriptions.
--
-- mailbox.name stays the full path joined with '/', which is the IMAP name;
-- JMAP shows its last segment and parent_id. A rename rewrites the names of
-- the descendants in the same transaction.

-- IMAP SUBSCRIBE and JMAP isSubscribed. Every mailbox used to be reported as
-- subscribed, so existing ones stay subscribed.
ALTER TABLE mailbox ADD COLUMN subscribed BIGINT NOT NULL DEFAULT 1;

CREATE INDEX mailbox_parent ON mailbox (account_id, parent_id);

-- An email is in a mailbox at most once, which is what JMAP's mailboxIds set
-- means. An IMAP COPY into a mailbox that already holds the email makes a
-- new email instead.
CREATE UNIQUE INDEX mailbox_message_once ON mailbox_message (account_id, mailbox_id, email_id);
