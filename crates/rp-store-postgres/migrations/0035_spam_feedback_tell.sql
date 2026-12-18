-- Learners still to be told of a learned feedback row (docs/spam-engine.md
-- 8, queue rule 6). A learner that failed or timed out does not hold its
-- row, nor the rows behind it: the row is learned and done, and the
-- learner is told again from here, with a back-off, a bounded number of
-- times. A later row of the same email, once done, removes the earlier
-- rows' records: what it tells supersedes them.
CREATE TABLE spam_feedback_tell (
    feedback_id TEXT NOT NULL REFERENCES spam_feedback (id) ON DELETE CASCADE,
    -- The learner's name (TrainingListener::name).
    listener TEXT NOT NULL,
    -- Failed tries so far.
    attempts INTEGER NOT NULL,
    -- Rounds the message could not be read to tell it (store, blobs): no
    -- fact about the learner, but bounded too.
    stalls INTEGER NOT NULL DEFAULT 0,
    -- Not before this time (Unix seconds).
    next_try BIGINT NOT NULL,
    error TEXT,
    PRIMARY KEY (feedback_id, listener)
);
CREATE INDEX spam_feedback_tell_due ON spam_feedback_tell (next_try);

-- What each learner was told again and given up, cluster-wide, since the
-- installation began: for the console (any node reads it).
CREATE TABLE spam_learner_count (
    listener TEXT PRIMARY KEY,
    retold BIGINT NOT NULL DEFAULT 0,
    given_up BIGINT NOT NULL DEFAULT 0
);
