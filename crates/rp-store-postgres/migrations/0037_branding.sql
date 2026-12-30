-- The look of the web apps: name, colours and logos (docs/branding.md).
-- No row: RustPost's own. One row at most, for the whole server.
CREATE TABLE branding (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    name TEXT,
    -- `#rrggbb`, lower case, or NULL for the built-in palette.
    primary_color TEXT,
    accent_color TEXT,
    revision BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

-- The images are small (256 KiB at most) and few, so they live here and
-- are saved in the same transaction as the row above.
CREATE TABLE branding_image (
    slot TEXT PRIMARY KEY CHECK (slot IN ('logo', 'logoDark', 'icon')),
    -- SHA-256 of `png`, hexadecimal: it names the image in its URL.
    hash TEXT NOT NULL,
    width INTEGER NOT NULL,
    height INTEGER NOT NULL,
    png BYTEA NOT NULL
);
