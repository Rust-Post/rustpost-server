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
    -- Not before this time (Unix seconds).
    next_try BIGINT NOT NULL,
    error TEXT,
    PRIMARY KEY (feedback_id, listener)
);
CREATE INDEX spam_feedback_tell_due ON spam_feedback_tell (next_try);
