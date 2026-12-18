-- Sender reputation, correspondents and campaign fingerprints
-- (docs/spam-engine.md 5 "reputation" and "campaign", 9). Nothing of a
-- message is stored here: keyed hashes of addresses, domains and
-- networks, 64-bit SimHash fingerprints and counters.

-- `v` decayed by `dt` seconds with a half-life of `hl` seconds. The same
-- as rp_spam::reputation::decay: a negative `dt` changes nothing, and a
-- value below 1e-9 or older than 60 half-lives is 0, so nothing underflows.
CREATE FUNCTION spam_decay(v DOUBLE PRECISION, dt DOUBLE PRECISION, hl DOUBLE PRECISION)
RETURNS DOUBLE PRECISION LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT CASE
        WHEN dt <= 0 THEN v
        WHEN abs(v) < 1e-9 OR dt > 60 * hl THEN 0::DOUBLE PRECISION
        ELSE v * power(2::DOUBLE PRECISION, -dt / hl)
    END
$$;

-- The `k` smallest distinct values of two arrays, ascending (a bottom-k
-- sketch of distinct senders). The same as rp_spam::campaign::sketch_merge.
CREATE FUNCTION spam_sketch(a BIGINT[], b BIGINT[], k BIGINT)
RETURNS BIGINT[] LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT coalesce(array_agg(x ORDER BY x), '{}')
    FROM (SELECT DISTINCT x FROM unnest(a || b) AS u(x) ORDER BY x LIMIT k) s
$$;

-- Band `i` (0 to 3, low bits first) of a 64-bit fingerprint stored as a
-- signed BIGINT: the same as rp_spam::simhash::bands.
CREATE FUNCTION spam_band(hash BIGINT, i INT)
RETURNS INT LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT ((hash >> (16 * i)) & 65535)::INT
$$;

-- Decayed counters per sender key and organization. Reputation belongs to
-- an organization (rule 7): a recipient's verdict reads its
-- organization's row plus the global one (org_id ''), which only
-- administrator training writes. `key` is a keyed hash (SHA-256 under the
-- classifiers' secret key, cut to 16 bytes) of the authenticated address,
-- the authenticated domain or the client network (/24, /64). Each value is
-- as of `updated_at`; `short` decays with a one-day half-life, the others
-- with the configured one. Reports may make a value negative for a while
-- (a correction); readers take it as 0.
CREATE TABLE spam_reputation (
    org_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    key BYTEA NOT NULL,
    messages DOUBLE PRECISION NOT NULL DEFAULT 0,
    spam DOUBLE PRECISION NOT NULL DEFAULT 0,
    ham DOUBLE PRECISION NOT NULL DEFAULT 0,
    short DOUBLE PRECISION NOT NULL DEFAULT 0,
    first_seen BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (org_id, kind, key)
);
-- The console looks a key up across organizations.
CREATE INDEX spam_reputation_key ON spam_reputation (kind, key);
CREATE INDEX spam_reputation_updated ON spam_reputation (updated_at);

-- Addresses an account sent mail to, as keyed hashes (recorded at
-- submission), for CORRESPONDENT.
CREATE TABLE spam_correspondent (
    account_id TEXT NOT NULL REFERENCES account (id) ON DELETE CASCADE,
    address_hash BYTEA NOT NULL,
    last_at BIGINT NOT NULL,
    count BIGINT NOT NULL,
    PRIMARY KEY (account_id, address_hash)
);
CREATE INDEX spam_correspondent_last ON spam_correspondent (last_at);

-- Campaign fingerprints: the 64-bit SimHash (bit for bit as a signed
-- BIGINT) is the id. Its four 16-bit bands are indexed one by one: two
-- fingerprints within Hamming distance 3 share a band. Senders are
-- bottom-64 sketches of keyed 32-bit hashes; `burst` holds the
-- unauthenticated senders of `burst_day` (Unix days; 0: none).
CREATE TABLE spam_fingerprint (
    hash BIGINT PRIMARY KEY,
    band0 INT NOT NULL,
    band1 INT NOT NULL,
    band2 INT NOT NULL,
    band3 INT NOT NULL,
    first_seen BIGINT NOT NULL,
    last_seen BIGINT NOT NULL,
    sightings BIGINT NOT NULL DEFAULT 0,
    senders BIGINT[] NOT NULL DEFAULT '{}',
    burst_day BIGINT NOT NULL DEFAULT 0,
    burst BIGINT[] NOT NULL DEFAULT '{}'
);
CREATE INDEX spam_fingerprint_band0 ON spam_fingerprint (band0);
CREATE INDEX spam_fingerprint_band1 ON spam_fingerprint (band1);
CREATE INDEX spam_fingerprint_band2 ON spam_fingerprint (band2);
CREATE INDEX spam_fingerprint_band3 ON spam_fingerprint (band3);
CREATE INDEX spam_fingerprint_last_seen ON spam_fingerprint (last_seen);

-- Spam and ham reports of a fingerprint per organization ('' for
-- administrator training, which counts for everyone).
CREATE TABLE spam_fingerprint_report (
    fingerprint BIGINT NOT NULL REFERENCES spam_fingerprint (hash) ON DELETE CASCADE,
    org_id TEXT NOT NULL,
    spam BIGINT NOT NULL DEFAULT 0,
    ham BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (fingerprint, org_id)
);

-- Report claims: the only record of what a reporter's reports counted
-- (rp_store::spam::decide_claim). Per area (reputation, campaign), reporter
-- (an account, or admin) and claim key (`digest`: the copy's identity
-- without an organization, fixed at delivery and read from the copy's
-- X-Spam-Copy token, for reputation; the fingerprint for a campaign): the
-- label
-- counted, where it falls in the order labels were given (one told late
-- never replaces one given after it), when it was given, and what it was
-- counted on, fixed by the first report: the keys (`kinds`, `keys`, in
-- parallel) for reputation, the fingerprint (`target`) for a campaign. A
-- correction takes the old label back and counts the new one on those, so
-- every counter is the sum over the claims of their stored keys.
--
-- A claim lives exactly as long as the counts it stands for. A campaign
-- claim goes with its fingerprint, in the statement that deletes it (the
-- foreign key below), and never by age while the fingerprint exists:
-- campaign counts do not decay. A reputation claim stays until what it
-- counted has decayed below the amount the counters' own purge drops
-- (spam_decay of one message since `at`) and the label at its latest order
-- (`ordered_at`) is older than the purge window, so no label told late
-- outlives the claim that would refuse it; a reset of a key removes the
-- key from every claim in the transaction that deletes its counters; a
-- claim left with no key stays, counting nothing but keeping its order,
-- and is purged by its `at` like any other. A first report with nothing
-- to count on makes no claim. Purges skip rows a writer holds.
CREATE TABLE spam_report (
    area TEXT NOT NULL,
    reporter TEXT NOT NULL,
    digest BYTEA NOT NULL,
    org_id TEXT NOT NULL,
    label TEXT NOT NULL,
    target BIGINT REFERENCES spam_fingerprint (hash) ON DELETE CASCADE,
    kinds TEXT[] NOT NULL DEFAULT '{}',
    keys BYTEA[] NOT NULL DEFAULT '{}',
    at BIGINT NOT NULL,
    -- Where the label falls in the order labels were given
    -- (rp_spam::Given): one told late never replaces one given after it.
    label_order BYTEA NOT NULL DEFAULT '\x'::BYTEA,
    -- When the label at label_order was given: a repeat moves it, not
    -- `at`; the claim outlives it (rule 6).
    ordered_at BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (area, reporter, digest)
);
-- A reporter's earlier claim of a campaign is found by the fingerprint's
-- bands, not by reading every claim of the reporter: an administrator's
-- imports make many. Two fingerprints within distance 3 always share one
-- of the four 16-bit bands; campaign.maxDistance accepts up to 12, and
-- beyond 3 a claim, like a lookup, nearest() and the analyzer (all limited
-- to the bands alike), is found only when a band agrees.
CREATE INDEX spam_report_campaign_band0 ON spam_report (reporter, spam_band(target, 0))
    WHERE area = 'campaign';
CREATE INDEX spam_report_campaign_band1 ON spam_report (reporter, spam_band(target, 1))
    WHERE area = 'campaign';
CREATE INDEX spam_report_campaign_band2 ON spam_report (reporter, spam_band(target, 2))
    WHERE area = 'campaign';
CREATE INDEX spam_report_campaign_band3 ON spam_report (reporter, spam_band(target, 3))
    WHERE area = 'campaign';
CREATE INDEX spam_report_at ON spam_report (at) WHERE area = 'reputation';
-- The claims of a fingerprint, deleted with it.
CREATE INDEX spam_report_target ON spam_report (target) WHERE target IS NOT NULL;
-- The claims counted on a key, which its reset removes it from.
CREATE INDEX spam_report_keys ON spam_report USING gin (keys) WHERE area = 'reputation';

-- The keys each delivered copy had, per organization and the
-- organization's reference to the copy (rp_spam::reputation::token). A
-- copy is one sender's presentation of one message: a hash of the message
-- digest (SHA-256 of Message-ID and whole body), the envelope sender, the
-- From author and the authenticated domain or, unauthenticated, the client
-- network (rp_spam::reputation::copy_id). A sending server retrying after a
-- temporary failure presents the same copy; other senders sending the same
-- text present copies of their own. The keys are what the analyzer
-- authenticated at delivery (docs/spam-engine.md rule 9): a user's report
-- of a stored copy uses these and nothing its header fields claim. It is
-- also what counts a copy once: the counters grow only by the rows
-- inserted here. The address and domain of a copy are one row each; its
-- network one row per network that presented it (a DKIM-signed copy can be
-- replayed from anywhere), so a retry adds nothing, a replay from another
-- network counts for that network, and a report reaches the network of the
-- presentation reported. Kept 30 days: a copy released from quarantine
-- later than that can no longer be reported.
CREATE TABLE spam_delivery (
    org_id TEXT NOT NULL,
    copy BYTEA NOT NULL,
    kind TEXT NOT NULL,
    key BYTEA NOT NULL,
    at BIGINT NOT NULL,
    PRIMARY KEY (org_id, copy, kind, key)
);
CREATE INDEX spam_delivery_at ON spam_delivery (at);

-- Copies already counted for campaigns, by keyed copy id (see
-- spam_delivery): a copy presented again (a retry after a temporary
-- failure, another node, a batch sent again) counts once; other senders'
-- copies of the same text count each. Kept 30 days, like spam_delivery.
CREATE TABLE spam_campaign_sighting (
    copy BYTEA PRIMARY KEY,
    at BIGINT NOT NULL
);
CREATE INDEX spam_campaign_sighting_at ON spam_campaign_sighting (at);
