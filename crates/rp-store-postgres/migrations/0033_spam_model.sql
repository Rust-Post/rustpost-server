-- The content filter's statistical model (docs/spam-engine.md 5 "ml", 9):
-- its trained versions and the corpus they are trained from. Activating a
-- version bumps antispam_settings.revision, so every node reloads it.

CREATE SEQUENCE spam_model_version;
-- Numbers each activation, so a version activated away and back again is
-- told apart from one that stayed active.
CREATE SEQUENCE spam_model_activation;

-- One trained model. `weights` is its binary form (rp_spam::ml), checked
-- by a SHA-256 of its own; `metrics` its validation metrics and the
-- training's decision, as JSON. At most one version is active.
CREATE TABLE spam_model (
    id TEXT PRIMARY KEY,
    version BIGINT NOT NULL UNIQUE DEFAULT nextval('spam_model_version'),
    created_at BIGINT NOT NULL,
    dimension_bits SMALLINT NOT NULL,
    -- rp_spam::features::FeatureKey::space: the feature extractor's
    -- version in the high 32 bits, the id of the key its features are
    -- hashed with in the low ones.
    feature_space BIGINT NOT NULL,
    weights BYTEA NOT NULL,
    metrics TEXT NOT NULL,
    samples BIGINT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT FALSE,
    activated_at BIGINT,
    -- From spam_model_activation, set at each activation.
    activation BIGINT,
    -- The administrator who asked for it, or `scheduler`.
    created_by TEXT NOT NULL
);
CREATE UNIQUE INDEX spam_model_one_active ON spam_model ((TRUE)) WHERE active;

-- Labelled messages, as features (u32 hash and f32 value pairs, little
-- endian), never as text: every feature is a keyed hash (SipHash under a
-- key derived from the installation secret), so the rows hold no words.
-- One row per message digest (SHA-256 of Message-ID and body):
-- labelling it again replaces the row, so a correction flips the label.
-- A row goes with the account whose mailbox or action it came from and
-- with its organization, expires after ml.corpusDays, and is bounded per
-- label by deleting the oldest.
CREATE TABLE spam_corpus (
    digest BYTEA PRIMARY KEY,
    label TEXT NOT NULL CHECK (label IN ('spam', 'ham')),
    -- user, admin or import.
    source TEXT NOT NULL,
    -- As spam_model.feature_space.
    feature_space BIGINT NOT NULL,
    features BYTEA NOT NULL,
    -- The organization whose user or administrator labelled it.
    org_id TEXT REFERENCES org (id) ON DELETE CASCADE,
    -- The account it was learned for; none for imported files.
    account_id TEXT REFERENCES account (id) ON DELETE CASCADE,
    created_at BIGINT NOT NULL
);
CREATE INDEX spam_corpus_label_time ON spam_corpus (label, feature_space, created_at DESC, digest DESC);
CREATE INDEX spam_corpus_time ON spam_corpus (created_at);
CREATE INDEX spam_corpus_org ON spam_corpus (org_id);
CREATE INDEX spam_corpus_account ON spam_corpus (account_id);
