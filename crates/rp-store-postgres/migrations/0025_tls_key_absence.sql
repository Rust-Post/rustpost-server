-- When a secure lookup last found a key's TLSA record gone (docs/acme.md
-- 6): a sighting observed at or before it is refused, however late its
-- write arrives, so the wait never counts time the record was absent.
ALTER TABLE tls_key ADD COLUMN last_absent_at BIGINT;
