-- A send of a stored email that has begun and not ended. EmailSubmission/set
-- writes one under the account's lock before it reads the email, and
-- removes it once the submission is recorded or refused. Between that read
-- and that record the message may already be in the outbound queue with no
-- submission recorded for it, so Store::destroy_unsent_email keeps an email
-- that has a row here (docs/mcp.md 5.3). A row left by a send that never
-- ended (the process stopped) only keeps that one email from such a
-- destroy, which is the safe side; it goes with the account.
CREATE TABLE email_sending (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES account (id),
    email_id BIGINT NOT NULL,
    started_at BIGINT NOT NULL
);
CREATE INDEX email_sending_email ON email_sending (account_id, email_id);
