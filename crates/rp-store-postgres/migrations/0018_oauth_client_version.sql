-- The version of a stored OAuth client: every save takes a number no save
-- has had before, so a fetch of a client document can save over exactly
-- the copy it began from (docs/mcp.md 4.2). The fetch time cannot serve:
-- the nodes' clocks differ, and a later save can write the very second an
-- earlier fetch saw. Existing rows each get a number of their own.
CREATE SEQUENCE oauth_client_version;
ALTER TABLE oauth_client
    ADD COLUMN version BIGINT NOT NULL DEFAULT nextval('oauth_client_version');
