-- Server-wide settings an administrator saved in the console
-- (docs/server-settings.md). No row: what the configuration file and the
-- built-in defaults say. One row at most, for every node.
CREATE TABLE server_settings (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    -- The settings as JSON.
    document TEXT NOT NULL,
    revision BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);
