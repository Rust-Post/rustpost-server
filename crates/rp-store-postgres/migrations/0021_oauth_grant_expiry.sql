-- A grant knows by itself when it ends and how often it was refreshed
-- (docs/mcp.md 4.7), so that the cleanup deletes whole grants and never a
-- code or a token of a grant that stays: a used code or a rotated refresh
-- token must end its grant whenever it is presented again, and that is
-- read from its row.
--
-- expires_at: when the last thing that can still be used ends. The code's
-- expiry until the code is redeemed, then that of the newest tokens.
-- rotations: how many refresh tokens of the grant were rotated, which is
-- how many used refresh token rows it holds.
ALTER TABLE oauth_grant ADD COLUMN expires_at BIGINT;
ALTER TABLE oauth_grant ADD COLUMN rotations BIGINT NOT NULL DEFAULT 0;

-- Grants from before: what the cleanup went by until now. One with no
-- unused code and no unused token gets 0 and goes with the next cleanup,
-- as it would have.
UPDATE oauth_grant g SET
    expires_at = GREATEST(
        COALESCE((SELECT MAX(c.expires_at) FROM oauth_code c
                  WHERE c.grant_id = g.id AND c.used_at IS NULL), 0),
        COALESCE((SELECT MAX(t.expires_at) FROM oauth_token t
                  WHERE t.grant_id = g.id AND t.used_at IS NULL), 0)),
    rotations = (SELECT COUNT(*) FROM oauth_token t
                 WHERE t.grant_id = g.id AND t.kind = 'refresh' AND t.used_at IS NOT NULL);

ALTER TABLE oauth_grant ALTER COLUMN expires_at SET NOT NULL;
-- The cleanup looks for grants that ended.
CREATE INDEX oauth_grant_expires ON oauth_grant (expires_at);
