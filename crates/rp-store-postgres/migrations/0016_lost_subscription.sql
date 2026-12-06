-- IMAP subscribes to names, not to mailboxes: deleting a subscribed mailbox
-- does not unsubscribe its name (RFC 3501 6.3.6, RFC 9051 6.3.9), and
-- LIST (SUBSCRIBED) shows such a name as \NonExistent (RFC 5258). A
-- mailbox that exists carries its subscription in `mailbox.subscribed`;
-- this table holds the subscribed names that have no mailbox. A mailbox
-- made or renamed to such a name takes the subscription back, so a name is
-- never in both places. Nothing here is copied from existing data.
CREATE TABLE lost_subscription (
    account_id TEXT NOT NULL REFERENCES account(id),
    name TEXT NOT NULL,
    PRIMARY KEY (account_id, name)
);
