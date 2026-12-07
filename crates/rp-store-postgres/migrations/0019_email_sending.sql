-- The mark of a send of a stored email. EmailSubmission/set writes one under
-- the account's lock before it reads the email, and removes it once the
-- submission is recorded, or the send is refused or fails before it starts
-- handing the message to the outbound queue. Between that read and that
-- record the message may already be in the outbound queue with no
-- submission recorded for it, so Store::destroy_unsent_email keeps an email
-- that has a row here (docs/mcp.md 5.3).
--
-- A send that fails from that hand-over on, other than by a refusal and
-- with no submission recorded, leaves its row: the queue may hold the
-- message, and nothing else says so. So does a send whose process stopped.
-- Only Store::destroy_unsent_email reads this table: a row never keeps the
-- user from changing or destroying the email in any other way (Email/set,
-- IMAP), and is not removed with the email. Rows older than a day are
-- deleted by the upload cleanup job (Store::delete_sending_marks), and the
-- rest go with the account.
CREATE TABLE email_sending (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES account (id),
    email_id BIGINT NOT NULL,
    started_at BIGINT NOT NULL
);
CREATE INDEX email_sending_email ON email_sending (account_id, email_id);
