-- The TTL of the hostname's TLSA RRset when a key was staged, before its
-- record was added (docs/acme.md 6): caches may hold the RRset without the
-- new record that long, which a TTL lowered later does not show.
ALTER TABLE tls_key ADD COLUMN rrset_ttl_at_staging BIGINT;
