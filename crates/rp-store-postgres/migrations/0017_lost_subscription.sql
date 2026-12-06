-- IMAP subscribes to names, not to mailboxes: deleting or renaming a
-- subscribed mailbox does not unsubscribe its name (RFC 9051 6.3.6 and
-- 6.3.7), and LIST (SUBSCRIBED) shows such a name as \NonExistent (RFC
-- 5258). A mailbox that exists carries its subscription in
-- `mailbox.subscribed`; this table holds the subscribed names that have no
-- mailbox. A mailbox made or renamed to such a name takes the subscription
-- (IMAP) or drops it (JMAP), so a name is never in both places. Nothing
-- here is copied from existing data.
CREATE TABLE lost_subscription (
    account_id TEXT NOT NULL REFERENCES account(id),
    name TEXT NOT NULL,
    PRIMARY KEY (account_id, name)
);
