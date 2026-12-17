-- Where the local models live (docs/classify.md 1): every node running the
-- content filter writes its row every few seconds, saying whether it holds
-- the models (an AI node) and, if not, how the AI nodes it asks look from
-- here. The status endpoint reads the rows seen lately; rows of nodes gone
-- for a day are deleted by the next write.
CREATE TABLE spam_classify_nodes (
    -- The process's lease name: host, process and a random part.
    node TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    models BOOLEAN NOT NULL,
    -- JSON: the model slots of an AI node, or the AI nodes a node without
    -- models asks and their breakers.
    status TEXT NOT NULL,
    seen_at BIGINT NOT NULL
);
