-- A send mark goes with its account by the foreign key itself. A node of
-- the version before send marks does not know the table: its account
-- deletion removes every row it knows of and then the account, and the key
-- of 0019 refused that while a mark was left (a send that failed after the
-- hand-over to the queue, or whose process stopped). Old and new nodes run
-- side by side during an upgrade, and marks are written whether MCP is on
-- or off.
--
-- Nothing else changes: a mark still stays for an account that stays, until
-- its send ends it or it is a day old (0019). No row is removed or changed
-- here. Both steps are one statement, so the table is never without the
-- key.
ALTER TABLE email_sending
    DROP CONSTRAINT email_sending_account_id_fkey,
    ADD CONSTRAINT email_sending_account_id_fkey
        FOREIGN KEY (account_id) REFERENCES account (id) ON DELETE CASCADE;
