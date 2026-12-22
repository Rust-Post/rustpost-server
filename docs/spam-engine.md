# Content filter engine

Status: built, and part of 0.1.0-alpha.1. Its accuracy on real mail has not
been measured yet. What was done, and the known limitations, are in
[spam-engine-progress.md](spam-engine-progress.md).

This document extends the inbound filter of `rp-antispam` (sender
verification, DNS blocklists, allowed and blocked senders) with content
analysis: heuristics, URL and phishing checks, a Bayesian classifier, a
logistic regression model, campaign fingerprints, sender reputation and an
optional Rspamd. Everything runs inside the server process, on the CPU, with
the PostgreSQL store it already has. Nothing here needs Redis, Python, a GPU
or a paid service, and nothing sends message content anywhere unless an
administrator turns Rspamd on.

## 1. Where it sits

```
SMTP DATA ──► rp_antispam::Filter::check      (SPF, DKIM, DMARC, ARC, DNSBL,
     │          unchanged)                     sender rules: the "auth" verdict)
     │
     ├──► rp_spam::Engine::analyze             (this document)
     │      MessageView::parse  (once, bounded, on the blocking pool)
     │      analyzers in parallel, each with a time limit
     │      Rspamd (optional, mode-dependent)
     │      score = auth score + capped content score, per recipient
     │
     └──► per recipient: policy (domain policy, user preference)
            inbox │ junk │ quarantine │ reject (only if every recipient rejects)
```

- `rp-spam` (new crate) holds everything that decides: the analyzer
  interface, the message view, the analyzers, scoring, the classifiers'
  mathematics and the Rspamd client. It does no database I/O itself: the
  analyzers that need stored statistics get them through small traits
  (`TokenSource`, `ReputationData`, `CampaignData`, `ModelSource`) that
  `rp-mail` implements over `rp-store`.
- `rp-store` gains `SpamStore` (`Store::spam()`), split into one trait per
  area so each area's code stays in its own files.
- `rp-mail` holds settings validation and persistence, the feedback queue
  and its worker, training jobs, the stores' adapters and the metrics.
- `rp-smtp` calls the engine after `Filter::check` and before delivery.
- `rp-imap` and `rp-jmap` report explicit user moves into and out of Junk.
- `rp-admin-api` exposes settings, statistics, training and diagnostics.

The existing `Filter`, its 11 signals, its settings and its admin endpoints
keep working exactly as before. With the engine at its defaults the only
visible differences on a fresh install are extra header fields and, once
the classifiers have learned enough, extra score.

## 2. Rules the engine keeps

1. A message is never refused because of content unless the administrator
   turned `contentReject` on. Without it, a content score at or above the
   reject threshold delivers to Junk (or quarantine, when configured).
2. A message is refused at DATA only when every recipient's decision is
   "reject". A stricter policy of one recipient never refuses the
   transaction for the others: that recipient gets Junk or quarantine.
3. The authentication policy rules of `rp_antispam::decide` (DMARC reject
   and quarantine, SPF fail without DMARC, blocked and allowed senders,
   blocklist actions) apply in every mode, Rspamd included.
4. An analyzer that fails, times out or is switched off contributes nothing
   and never delays delivery past `limits.totalTimeoutMs`. Its failure is
   counted and traced.
5. The classifiers never learn from the engine's own decisions, from Sieve,
   from delivery, from synchronisation or from MCP. They learn only from an
   explicit user move into or out of Junk (IMAP MOVE/COPY+EXPUNGE, JMAP
   `Email/set` mailbox changes, the webmail's buttons), from an
   administrator's training action, and from imported files.
6. Training is idempotent: the same message with the same label in the same
   scope counts once. A different label later reverses the first training
   and applies the new one (a correction). The last explicit action wins.
7. One tenant's feedback never changes another tenant's verdicts. User
   feedback trains that user's and that domain's scopes. The global scope
   and the shared model learn from administrator training only, unless the
   administrator opts in (`bayes.globalFromFeedback`, `ml.learnFromFeedback`,
   `campaign.shareReports`, and `rspamd.learn`: Rspamd's statistics are
   one for every tenant).
8. Cold start is neutral: a classifier below its minimum samples
   contributes exactly 0.
9. A sender's address or domain reputation is used only when the message is
   authenticated for it (DMARC pass, or SPF/DKIM pass aligned with the From
   domain). An unauthenticated message gets only its IP's reputation.
10. Repetition alone is not spam: campaign detection adds score only from
    feedback-based reputation of the fingerprint.
11. Nothing visits a URL from a message. DNS reputation lookups send the
    registrable domain or IP only, never the path or query.
12. Header fields from outside named `X-Spam-*` or `X-Rspamd-*` are removed
    (after DKIM verification) before ours are added. The body is never
    changed.
13. Logs and traces never contain body text, credentials or full URLs: URLs
    appear as `scheme://host/…` with path and query removed.

## 3. Analyzer interface

```rust
pub trait SpamAnalyzer: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    fn rules(&self) -> &'static [RuleDef];
    /// Where `analyze` runs: `Cpu` on the blocking pool, `Io` on the runtime.
    fn kind(&self) -> Kind;
    fn analyze<'a>(&'a self, input: &'a Input) -> BoxFuture<'a, Result<Output, Failure>>;
}
```

- `RuleDef { id, analyzer, category, default_weight, group, description }`.
  `id` is a stable upper-case symbol (`HTML_HIDDEN_TEXT`). Ids are unique
  across analyzers; the catalog test checks it.
- An analyzer returns `Output { hits, facts }`. A `Hit` is
  `{ rule, strength (0..=1, default 1), explanation, evidence }`. The
  engine turns it into a `Signal` with `score = weight × strength ×
  analyzer multiplier`, the analyzer name and its duration.
- `facts` carries structured results for the trace (Bayes probability, ML
  probability, reputation, campaign, Rspamd).
- `Cpu` analyzers of one message run together in one `spawn_blocking`
  task, gated by a semaphore of `limits.maxConcurrent` messages; `Io`
  analyzers run concurrently on the runtime. Each analyzer has
  `limits.analyzerTimeoutMs`; the whole analysis `limits.totalTimeoutMs`.
- Scoped analyzers (Bayes, reputation, campaign) return hits per recipient
  scope: `Output::scoped` maps a `ScopeKey` to hits. Unscoped hits apply to
  every recipient.

### Scoring

1. `signal.score = weight(rule) × strength × multiplier(analyzer)`; a
   disabled rule or analyzer produces no signal (recorded as skipped).
2. Correlation groups: among signals with the same `group`, only the one
   with the largest absolute score counts; the others are kept in the trace
   with `suppressed: true`.
3. Category caps: the positive sum of a category is capped at
   `categories.<c>.maxPositive`, the negative sum at `maxNegative`.
4. `content score = Σ capped categories`; `total = auth score + content
   score` (the auth score is `rp_antispam::Verdict::score`).
5. Confidence: classifiers report `strength` from their confidence, so a
   0.55 Bayes probability scores almost nothing.
6. In `observe` mode (global or per analyzer) signals are computed and
   traced but their score does not enter `total`.

Default weights are conservative: no single content rule reaches the Junk
threshold (5.0) alone, except the phishing combinations, Bayes at 99%+
confidence and Rspamd's own verdict.

### Categories (default caps)

| Category | Max + | Max − |
|---|---|---|
| structure (MIME, HTML) | 4 | 0 |
| content (text, Unicode, language) | 4 | 0 |
| url | 5 | 0 |
| phishing | 8 | 0 |
| attachment | 6 | 0 |
| bayes | 5 | −3 |
| ml | 4 | −2 |
| campaign | 4 | −1 |
| reputation | 4 | −4 |
| rspamd | 15 | −10 |

## 4. Message view

`MessageView::parse(raw, &Limits)` runs once per message on the blocking
pool and is shared (`Arc`) by every analyzer, Bayes tokenisation, ML
features and fingerprints. It is built on `rp_mime::parse` and keeps:

- header fields (name, raw value, decoded value), From/Reply-To/Sender with
  display names, Subject, Message-ID, Date, List-Id and friends;
- text parts decoded to UTF-8 (bounded to `limits.maxTextBytes` in all);
- HTML parts tokenised by a linear-time tokenizer (`html.rs`) into visible
  text, hidden text, links (`href`, visible text), images, forms and
  inputs, style facts; bounded to `limits.maxHtmlBytes`;
- URLs from text and HTML, normalised, at most `limits.maxUrls`;
- attachments: filename, declared type, size, sniffed type from magic
  bytes, ZIP entry names read from the central directory (never
  decompressed);
- structure facts: part count, depth, malformed boundaries, missing parts.

Bounds: `maxMessageBytes` (analysis looks at the first bytes only and
records `TRUNCATED`), `maxMimeParts`, `maxMimeDepth`, `maxUrls`,
`maxTextBytes`, `maxHtmlBytes`. Decoding never expands past these limits.
Pattern matching uses hand-written scanners and `aho-corasick` (linear
time); no regular expression is built from configuration.

## 5. Analyzers and their rules

The catalog in code (`rp_spam::catalog()`) is the reference; weights below
are the defaults.

### heuristics (Cpu, Phase 2)

Structure: `HTML_ONLY` 0.5, `IMAGE_ONLY` 1.5, `HTML_IMAGE_RATIO` 1.0,
`HTML_HIDDEN_TEXT` 1.5, `HTML_TINY_FONT` 1.0, `HTML_COLOR_MATCH` 1.5,
`HTML_OBFUSCATED` 1.0, `HTML_FORM` 1.5, `HTML_PASSWORD_FIELD` 3.0,
`MIME_MALFORMED` 1.0, `MIME_TOO_DEEP` 1.0, `MIME_MISSING_TEXT` 0.5.
Content: `UNICODE_ZERO_WIDTH` 1.0, `UNICODE_MIXED_SCRIPT` 1.0,
`UNICODE_BIDI` 1.5, `SUBJECT_CAPS` 0.5, `SUBJECT_PUNCT` 0.5, `BODY_CAPS`
0.5, `BODY_PUNCT` 0.3, `OBFUSCATED_WORDS` 1.0, `FINANCIAL_OFFER` 1.0,
`CREDENTIAL_REQUEST` 1.5, `URGENCY` 0.8, `ACCOUNT_THREAT` 1.2.
Phishing (from headers): `REPLYTO_MISMATCH` 1.0, `DISPLAY_NAME_SPOOF` 2.5,
`DISPLAY_NAME_BRAND` 2.0. Attachments: `ATTACH_EXECUTABLE` 4.0,
`ATTACH_DOUBLE_EXT` 3.0, `ATTACH_TYPE_MISMATCH` 1.5, `ATTACH_ARCHIVE_EXEC`
3.0, `ATTACH_HTML` 1.5, `ATTACH_MACRO` 2.0.

Language lists cover English and Spanish first (`lexicon.rs`), matched on
text that was lower-cased, de-accented, de-leeted and stripped of
zero-width characters, by whole words, with Aho–Corasick. A phrase list
match is a weak signal; the credential/urgency/threat rules need two
independent phrases or one phrase plus a link that does not go to the
authenticated sender's own registrable domain (a genuine "update your
payment method" from a shop linking to itself is not a lure).
`OBFUSCATED_WORDS` fires only for a spam word that appears once the
disguises are undone (`fr33`, `v 1 a g r a`, `c@sh`, zero-width
characters) and not in the plainly lower-cased text.

What keeps the heuristics quiet on ordinary mail (`heuristics.rs`):

- Language rules read prose only: quoted lines (`>`) and the diffstat and
  diff of a patch are skipped.
- `HTML_HIDDEN_TEXT` counts only hidden words that are not shown elsewhere
  (a preheader or a mobile-only copy of the content is not a salad), from
  200 letters; `HTML_COLOR_MATCH` ignores text whose background comes from
  a style sheet class or an image, which the reader cannot see.
- `HTML_OBFUSCATED` needs 20 encoded letters (5% of the text) or 8 words
  split by markup (10% of the words): word processors split a few.
- `REPLYTO_MISMATCH` fires for a Reply-To at a free mail provider other
  than the author's domain; the age of a domain is not known here.
  `DISPLAY_NAME_SPOOF` ignores lists (`List-Id`, "via"); brand names of
  three letters or less (`UPS`, `DHL`) count only in capitals; names are
  compared by TR39 skeleton, so `PayPaI` and `Pаypal` name PayPal.
- Unicode: an invisible character counts between Latin, Greek or Cyrillic
  letters only (Persian joiners and Thai word breaks are ordinary), a soft
  hyphen only after most letters of a word; embeddings and isolates count
  only in text without right-to-left letters.

### urls (Cpu) and url-lists (Io), Phase 2

`URL_HREF_MISMATCH` 2.0, `URL_IP` 1.5, `URL_ENCODED_HOST` 1.0,
`URL_CREDENTIALS` 2.0, `URL_DEEP_SUBDOMAIN` 0.5, `URL_PUNYCODE` 1.0,
`URL_LOOKALIKE` 3.0, `URL_BRAND_SPOOF` 3.0, `URL_SHORTENER` 0.5,
`URL_REDIRECT_PARAM` 0.5, `URL_LOGIN_PAGE` 1.0, `URL_SENDER_MISMATCH` 0.3,
`URL_BLOCKLISTED` 4.5, `URL_DNSBL` 4.0, `URL_ALLOWLISTED` −0.5.

- Registrable domains come from the Public Suffix List (`psl` crate,
  compiled in).
- Lookalikes: a domain whose skeleton (Unicode TR39 confusables via
  `unicode-security`, then NFKC, lower case, `rn→m`, `vv→w`, `0→o`, `1→l`)
  equals a protected domain's, or whose label is within edit distance 1
  (2 for labels of 9+ characters) of a protected label of 6 or more
  characters (shorter ones are too often other words: `ample`, `apple`)
  with the same suffix or a swap between generic TLDs (`paypal.net`), and
  is not itself protected. At most 50 registrable domains per message are
  compared.
- `URL_BRAND_SPOOF`: a brand name or protected label of 4 or more
  characters, other than common words (`live`, `office`, `apple`...), as
  a label or hyphenated token of a clickable link's host outside the
  brand's domains. `URL_HREF_MISMATCH` in a bulk mailing (click tracking)
  counts only when the shown domain is protected.
- Protected domains: the configured list, the configured brands' domains
  and, when `phishing.includeLocalDomains`, every domain this server hosts.
- URL DNS lists (`urls.dnsbl`, e.g. `dbl.spamhaus.org`, `multi.uribl.com`)
  are a separate analyzer, `url-lists` (`URL_DNSBL`), the only URL check
  that waits on the network. It asks about registrable domains and IPs
  only (never allowlisted, protected, brand or local domains, never
  private or reserved addresses), at most `urls.maxLookups` questions per
  message, each limited to 2 s or three quarters of
  `limits.analyzerTimeoutMs`, whichever is shorter. An answer in
  127.255.255.0/24 or 127.0.0.1 is a refusal, never a listing: the zone
  is left alone for 5 minutes (1 minute after a timeout, or after a
  question the engine's time limit cut short), a later failure only ever
  extends that, and the cooldown is checked again right before each
  question goes out.
- Results are cached in a bounded LRU with TTL (`urls.cacheSize`,
  `urls.cacheTtlSeconds`, shorter when the record's TTL is, at most 15
  minutes for "not listed"; the negative TTL of a list's SOA record is
  not seen). The cache's rules are in `url_lists.rs`; an answer to an
  older question never replaces a newer one, even after the newer one
  was evicted.

### url-feeds (Cpu)

`URL_FEED_JUNK` 4.5 (and junk at least, section 6), `URL_FEED` 4.0; both
in the `url-list` group with `URL_BLOCKLISTED` and `URL_DNSBL`.

Lists of dangerous host names that are published as files, not as DNS
zones, such as CERT Polska's (`https://hole.cert.pl/domains/v2/domains.txt`,
on by default). Each entry of `urls.feeds` has a `name`, an `https://`
`url`, `enabled`, an `action` (`junk`: `URL_FEED_JUNK`; `score`:
`URL_FEED`) and `refreshMinutes` (15–1440, default 60); at most 10.

- Every node downloads each enabled feed itself (a conditional GET with
  the last list's `ETag` and `Last-Modified`), at most 32 MiB and
  1,000,000 entries in 60 s, and keeps it in memory: about 10 MB for
  CERT Polska's 130,000 names. Lists are not kept across restarts: after
  a start, links are not matched until the first download ends, a few
  seconds. Nodes may briefly hold different versions of a list.
  A download follows at most five redirects, all on the feed's own
  scheme, host and port. Logged errors never carry the feed's URL, which
  may hold an access token; the log names the feed.
- A failed download (an error status, a timeout, too large, or a file
  that is not a list: no entry, or fewer than half of the lines are
  entries) keeps the last good list. The next try is one minute later,
  doubling, at most `refreshMinutes`. A list less than half the size of
  the one held is refused, as a failure, until a second download brings
  the same list; it is then taken and logged as a warning. A list held is
  never too old to use.
- A line is a host name, a hosts-file line (`0.0.0.0 host...`, every
  name) or an `http(s)://` URL; `#` and `!` start comment lines, and `#`
  anywhere ends a line. A name must be spelled as its host, in any
  script and case: one a URL parser or IDNA would turn into another name
  (`victim.com?x`, `vict%69m.com`, `victim。com`) is not an entry. Only
  host names under a
  suffix the Public Suffix List knows are entries: never a public suffix,
  an unknown top-level domain, an IP address or a single label.
- A link matches an entry equal to its host or to a parent domain of it.
  Links to IP addresses, allowlisted domains and the server's own domains
  never match. An entry that is itself a protected or brand registrable
  domain (`google.com`) never matches; a host under one
  (`evil-tenant.sharepoint.com`) does. A feed disabled in the settings
  stops matching at once.
- Like every content analyzer, it sees the first `limits.maxUrls` links
  only.
- Sieve's `spamtest` sees a Junk with reason `url-feed` as definite (10),
  like a DMARC failure. When Rspamd decides the content score (`rspamd`
  mode, `shadow` with Rspamd primary, or `hybrid` falling back to it),
  feeds junk nothing.
- The status of a download is only in the log (`URL feed downloaded`,
  `URL feed download failed; keeping the last list`).
- The scheduling rules (one request per feed, deadlines, stale answers)
  are in `url_feeds.rs`, kept by `FeedBook`, which does no I/O and is
  tested by a model test.

### bayes (Io, Phase 3)

`BAYES_SPAM` 4.0 and `BAYES_HAM` −2.0, scaled by confidence.

- Tokens (`tokenize.rs`): words (runs of letters, digits and combining
  marks found by hand, NFKC, lower case, 2–40 chars; a digit run inside a
  word becomes `#`, a number alone its length class `#n<len>`; zero-width
  characters and soft hyphens inside a word are dropped; runs over 160
  characters are skipped; Han and kana, written without spaces, give
  overlapping character pairs), word bigrams, subject tokens prefixed
  `s:`, URL hosts and registrable domains `u:`, and header tokens
  `h:fromdom:`, `h:listid:`, `h:mailer:` (the product, without version)
  and `h:ctype:`. Each token is hashed to 64 bits with SipHash-2-4 under
  a per-installation secret key (`spam_engine_settings.token_key`), so the
  database holds no words. The key is made by the first training; an
  analysis never makes it (no key: nothing learned, neutral).
- At most `bayes.maxTokens` distinct tokens per message (1000).
- Probability per token: Robinson's `f(w) = (s·x + n·p(w)) / (s + n)` with
  `s = 1`, `x = 0.5`; combination by Fisher's χ² (SpamBayes), computed in
  log space. Only tokens with `|f − 0.5| ≥ 0.1`, the 150 strongest.
- Confidence = `|P − 0.5| × 2`; strength above `bayes.spamThreshold`
  (default 0.9) for spam, below `bayes.hamThreshold` (0.1) for ham.
- Scopes: user (account id), domain (domain name), global. The engine uses
  the most specific scope whose samples reach `minSpam` and `minHam`
  (default 200 each). Below every minimum: neutral (rule 8). One message
  reads at most 8 distinct scopes (global, then domains, then users in
  recipient order); a recipient whose own scope did not fit falls back to
  its domain or the global scope. The trace's `facts` give, per
  recipient, the scope used, the probability, the confidence and the
  scope's spam and ham counts.
- Expiry: token rows no training touched for `tokenTtlDays` (180), and
  trainings not changed for as long, are deleted by the daily cleanup
  (one node at a time, `job_lease`), with user scopes of deleted accounts,
  domain scopes of deleted domains and finished queue rows older than 7
  days. Deleting a domain deletes its scope in the same transaction, so a
  later owner of the name starts from nothing (rule 7). Classifying does not touch
  `last_seen`: deliveries never write. A training whose record expired is
  counted again if the message is learned again.

### ml (Cpu, Phase 5)

`ML_SPAM` 3.0, `ML_HAM` −1.5, scaled by confidence.

Logistic regression over hashed features (`ml.dimensionBits`, default
18: 2^18 weights = 1 MiB of f32). The code is `rp_spam::features`,
`rp_spam::ml` and `rp_mail::spam_model`.

- Features: word unigrams and bigrams of the subject and of the first
  64 KiB of the body text (separate namespaces), character 3–5-grams of
  the subject and of the first 2 KiB of the body text, URL hosts,
  registrable domains and TLDs, structural features (HTML only, image
  count and share of the text, link and host count buckets, attachment
  kinds from sniffed types, forms and password fields, hidden, tiny and
  same-colour text, bulk and automation header fields, subject shape, MIME
  problems) and authentication outcomes (SPF, DKIM, DMARC: from the
  verification at delivery, from the topmost `Authentication-Results`
  field for a stored message). Each feature is hashed to 64 bits with
  SipHash-1-3 under a secret key, derived from the installation secret
  (`spam_engine_settings.token_key`) with
  `rp_spam::tokenize::derive_key(secret, "ml-features")`; the top bit
  signs it and the low 32 bits are kept, so a sample does not depend on
  the model's size. Values are `weight × (1 + ln count)`, the vector is
  L2-normalised, at most 4000 features per message. A sample and a model
  belong to a feature space: `EXTRACTOR_VERSION` (2) in the high 32 bits
  and the key's id in the low ones. Samples and models of another space
  (another extractor, or a changed installation secret) are not used.
- Model: `p = sigmoid(bias + w · x)` over the features folded onto
  `2^bits` weights. The stored form is `RPLR`, format version 2, the
  dimension bits, the extractor version, the feature key's id, the bias and
  the weights (f32 little-endian), then a SHA-256 of all that; loading
  refuses any other size, checksum, format, bits outside 10–24, extractor,
  key or a weight that is not finite. The model extracts its own features
  (`Model::features`), so a later ONNX model can replace it.
- Training (a `train-model` job, on the blocking pool): AdaGrad with L2,
  each class weighing as much as the other, a seeded shuffle, at most
  `ml.epochs` epochs with early stopping on the validation log loss
  (patience 2). One sample in five is held out for validation, chosen by
  its digest, so every training validates on the same messages. Metrics:
  accuracy, precision, recall, F1, false positive and false negative rates,
  log loss, ROC AUC and the counts. It loads the newest samples of each
  class, at most `ml.maxCorpus` and 256 MiB of features, and refuses below
  `ml.minSamples` per class (default 500) in the corpus or in what it
  could load.
- Versions: every training stores a version with its metrics. It becomes
  the active version when none is active or when it is not worse than the
  active one on the same validation split (log loss at most 2% higher,
  false positive rate at most 0.5 points higher), and only if the
  activation it compared against is still the current one: an
  administrator's activation in between wins, even one that went away and
  back to the same version. The store refuses a training's writes once its
  job is cancelled or taken over. An administrator can activate any
  version (rollback or roll forward) whose dimension bits are the
  settings' and that loads. The 10 newest versions and the active one are
  kept.
- Nodes load the active version when the antispam revision changes (each
  activation bumps it); a version that does not load leaves the node
  without a model (neutral), never with an older one.
- Scheduling: with `ml.retrainHours` above 0, one node at a time (a
  `job_lease`) queues a training when the last version or the last ended
  training is that old and samples arrived since.
- Corpus (`spam_corpus`), one row per organization and message (imports
  form an organization of their own): each organization's label is its
  own sample, so a newsletter that is spam to one organization and ham to
  another trains as both (rule 7), and within an organization the last
  label wins (a correction flips that organization's row only). What a
  row holds:
  - the message's name in the corpus: the digest (SHA-256 of Message-ID
    and body) hashed again under a key derived from the installation
    secret (purpose `ml-corpus`), so a dump cannot confirm that a known
    message was learned; the label, the source (`user`, `admin`,
    `import`), the feature space and when it was labelled;
  - the features as keyed hashes and their weights. There is no text,
    and without the key a dictionary of words or n-grams cannot be
    matched against the hashes. The key is in the same database
    (`spam_engine_settings.token_key`), so whoever reads both can test
    guesses: a database dump is to be protected like mail;
  - the organization and the account the training was for (none for
    imported files). The row is deleted with the account
    and with the organization (foreign keys).

  Administrator training and imports always add rows; user feedback only
  with `ml.learnFromFeedback`. Rows older than `ml.corpusDays` (default
  365) are deleted by the scheduler's round, and each class is trimmed to
  `ml.maxCorpus`, oldest first. Model weights are sums over many messages
  under the same keyed hashes; they are kept until ten newer versions
  exist, and are not traced back to accounts.

### campaign (Io, Phase 4)

`CAMPAIGN_SPAM` 3.0, `CAMPAIGN_HAM` −1.0, `CAMPAIGN_BURST` 0.5.

64-bit SimHash over word 3-shingles of the normalised text (HTML reduced to
visible text, URLs reduced to their host, numbers collapsed, lower case,
quoted reply lines starting with `>` dropped); the distinct shingles are
hashed with SipHash-1-3 under a fixed key, so fingerprints agree across
nodes. Texts with fewer than 20 distinct shingles are not fingerprinted.
Lookup by LSH: four 16-bit bands indexed separately; of the fingerprints
sharing a band, the 256 nearest are read (nearest first, so a flood of new
fingerprints in a band cannot push a close one out), and those within
Hamming distance `campaign.maxDistance` (3) match. A report goes to the
fingerprint the analyzer would match, chosen the same way. Two fingerprints within
distance 3 always share a band; with a larger `maxDistance` (up to 12) a
match, and a reporter's earlier claim of a campaign, is found only when a
band agrees. A delivered message counts as a sighting of
the nearest match (or of its own fingerprint, which then becomes one).

Each fingerprint counts sightings (each sender's copy once, however
often it is presented; see "copies" under reputation), a bottom-64 sketch
of its senders'
keyed 32-bit hashes (an estimate of distinct senders within about 13%),
the sketch of the unauthenticated senders of the latest day with such
sightings, and spam/ham reports per organization. Score comes only from
reports (rule 10): `CAMPAIGN_SPAM` or `CAMPAIGN_HAM` with `minReports` (3)
reports of one kind (one reporter counts once per campaign, whatever
messages of it they report), more than of the other, strength the share of that
kind. Reports count for the recipient's organization plus the global ones
of administrator training; other organizations' only with
`campaign.shareReports`. `CAMPAIGN_BURST` needs `burstSenders` distinct
unauthenticated senders on the latest day with unauthenticated sightings,
when that is today or yesterday, and fires only for an unauthenticated
message: the copies' senders are claims anybody can make, so they never
count against authenticated mail, bulk or not. Fingerprints expire after `ttlDays`
(30) without a sighting. The trace's facts carry the fingerprint (hex),
match distance, sightings, sender estimates and reports per recipient.

### reputation (Io, Phase 4)

`REP_GOOD` −2.0, `REP_BAD` 3.0, `REP_IP_BAD` 2.0, `KNOWN_CONTACT` −1.5,
`CORRESPONDENT` −2.0, `FIRST_TIME_SENDER` 0.3, `REP_SPIKE` 1.0.

Keys: the authenticated address (only when the From address's domain is
the authenticated domain), the authenticated domain, the client network
(/24 for IPv4, /64 for IPv6). The store holds them as keyed hashes
(SHA-256 under the classifiers' secret key, 16 bytes). Rule 9 applies: an
unauthenticated message reads and adds to its network's counters only, and
never gets `REP_GOOD`, `KNOWN_CONTACT` or `CORRESPONDENT`; its From address
and domain are looked up for `FIRST_TIME_SENDER` alone.

Reputation belongs to an organization (rule 7): counters are kept per
recipient organization, and a recipient's verdict reads its organization's
counters plus the global ones, which only administrator training writes. A
recipient without an organization reads the global counters only and adds
to none.
Each counter (messages, spam, ham) is stored as of its last update and
decays exponentially with `halfLifeDays` (30); a short counter of messages
decays with a one-day half-life. Adding an update made at `t` to a counter
as of `T` gives the counter as of `max(t, T)` whatever the order, so nodes
may write in any order.

Copies: a delivered copy is one sender's presentation of one message,
identified by the message digest (SHA-256 of Message-ID and the whole
body), the envelope sender, the From author and, for an authenticated
copy, the authenticated domain, for an unauthenticated one the client
network (/24, /64). A sending server retrying after a temporary failure (a
451) presents the same copy; an authenticated sender may retry from
another network. Other senders sending the same text, with or
without the same Message-ID, present copies of their own, each counted for
its own sender and as a sighting of its own (so `CAMPAIGN_BURST` counts
exact copies from many senders). A copy's address and domain count once
per organization however often it is presented (a retry, another node, a
batch sent again after a lost answer); its network once per network that
presented it, so a retry from another egress network, or a DKIM-signed
copy replayed by someone else, counts for the network it came from and
never moves another network's count. Sightings are buffered per node by
organization, the organization's copy reference and the presenting
network, keeping the first presentation, and
written in batches
every 5 seconds or 500 messages (bounded at 20 000); the store records each
delivery and adds to the counters in one statement, only for deliveries it
did not already have (`spam_delivery`, 30 days). A crash loses what was
buffered, and a write cancelled by a time limit counts as failed and is
retried. Reports from feedback go to the store directly, through a
claim per reporter (see below); a correction takes back the first label as
it decayed since it was given, and spam and ham never go below zero.
Thresholds compare counts in whole messages (rounded), so a count does not
drop below a threshold seconds after reaching it.

- `REP_BAD`: spam reports per message seen ≥ `badRatio` (0.3), seen at
  least `minMessages` (5) times (reports count as sightings, so senders
  known only from training files qualify); the address first, then the
  domain. `REP_IP_BAD` likewise for the network.
- `REP_GOOD`: `goodMessages` (20) messages with a spam ratio below a quarter
  of `badRatio`; the address, or the domain. A free mail domain
  (`phishing.freeMailDomains`) is never judged, good or bad: it says nothing
  about one of its users.
- `KNOWN_CONTACT`: the authenticated address is in one of the recipient's
  own address books. `CORRESPONDENT`: the recipient sent mail to it
  (recorded at submission as a keyed hash). Per recipient.
- `FIRST_TIME_SENDER`: the recipient's organization has no counters for
  the From address or domain.
- `REP_SPIKE`: for a sender known for a week, the short counter's rate is
  `spikeFactor` (10) times the rate before it, with at least
  max(2 × `minMessages`, 10) recent messages; never for authenticated bulk,
  list or automated mail (rule 10).

Feedback reports reach exactly the keys the analyzer authenticated when
the reported presentation was delivered to the reporter's organization:
the copy's address and domain, and the network that presented that stored
copy. Each delivery records them per organization and the organization's
reference to the copy (kept 30 days after the copy's last presentation,
and purged together, so a report never finds only some of its keys; a
copy released from quarantine later cannot be reported); the address and
domain once per copy, the network once per network that presented it,
since a DKIM-signed copy can be replayed from anywhere. No record is a
hint, not a fact: one may still be on its way from a node's write buffer.
While it could still come (30 minutes after the delivery the token
records), the trainer answers "not yet" and the feedback queue tells the
report again with its back-off; after that, a first report without a
record counts nothing. Which presentation a stored message is comes
from the `X-Spam-Copy` field inbound SMTP writes for each recipient
organization: the organization's reference to the copy, the presenting
network, the copy's identity without an organization (masked with the
reference, so tokens of two organizations cannot be linked), when the
presentation was delivered, and a MAC (HMAC-SHA-256, a key derived from
the installation secret for this alone) over all four, the organization
and the message's digest. It verifies only for that organization and in that very message:
moved into another message, such as a user's own text appended over IMAP,
it names nothing, and exactly one distinct field must verify. It is never
derived again from other header fields, which the client writes (a HELO
can put any address in our `Received` field) or which change once stored.
Inbound SMTP and local delivery remove the `X-Spam-*` fields a sender
wrote. Two known limits follow from binding the token to the organization
and the copy to its authentication. A user can copy a stored message to
other accounts of the same organization, and each account counts as a
reporter of it; that reaches only the organization's own counters, as the
token verifies nowhere else. And a copy whose authentication failed in one
delivery and passed in another (a DKIM key that did not resolve for a
moment) is two copies with two identities, so an administrator who
reports both counts its network twice.

Claims: a report claims, per reporter, a claim key fixed when the copy
was delivered and read from its token, never parsed or looked up later:
the copy's identity without an organization for reputation, so a copy
reported from two organizations' mailboxes, on any node, after any rename
and once its delivery records are gone, is one claim per reporter (one
count in the global counters for administrators), while two senders of
one text are two copies; the fingerprint for a campaign. A first report counts on the delivery record's keys;
without that record it counts nothing and makes no claim. A correction is
honoured while its claim lives, with or without the record. The claim is the only record of what the
reporter's reports counted: the label, where it falls in the order labels
were given, when it was given, and the keys (or fingerprint) it was
counted on, fixed by its first report. One function decides every report
from the stored claim (`rp_store::spam::decide_claim`): a label given
before the stored one changes nothing; a later one of the same label only
advances the stored order, so a label of the other kind told late still
loses to it; a later one of the other label takes the stored label back on
the stored keys and counts the new label there, never on the keys of the
presentation reported now (another network that presented the same copy
keeps what other reporters gave it). The store applies exactly those
counts in the transaction that locks the claim, so every counter is the
sum over the claims of their stored keys. A claim lives exactly as long as
the counts it stands for: a campaign claim goes with its fingerprint (in
the statement that deletes it; a report holds the fingerprint until it
commits) and never by age while the fingerprint exists, as campaign
counts do not decay; a reputation claim goes once one message given when
it was has decayed below the amount the counters' own purge drops and the
label at its latest order (which a repeat of the same label moves) is
older than the window too, so no label told late outlives the claim that
would refuse it; a reset of a key removes the key from every claim
counted on it, in the transaction that deletes its counters, so a later
correction of an older report takes nothing back from the fresh counters;
a claim left with no key counts nothing but keeps its order, so its
reporter's next report, given later, counts as a first one, while the
same report told again (the same order) and a label told late that an
earlier one superseded count nothing.
Purges never wait for a writer: a row a report, a delivery or a reset
holds is skipped until the next run, so a purge takes part in no lock
cycle. A known limit: a reset rewrites every claim counted on its key
under a lock that reputation reports share, so resetting a very popular
key (a big free-mail network) holds reputation reports back until it
commits. One reporter reports one copy once, whatever messages carry it,
and one campaign once, whatever messages of it they report. A report of
one sender's copy therefore reaches that sender (and that presentation's
network) and not another who sent or replayed the same text, and a
message that was not delivered there (appended, imported, written by the
user, or older) changes no sender's reputation. Recipients of one
organization with the same fields share one stored copy. Past the copy
budget of inbound SMTP, when recipients of several organizations share
one, a recipient whose copy names another organization reports nothing.
A message without a verifying token changes no sender's reputation for
anyone, administrators included: no header field a user can write stands
in for it, so an administrator may train global reputation from any
mailbox.

### llm (Cpu, lane F)

`LLM_PHISHING` 2.0 (phishing) and `LLM_SPAM` 1.5 (content), in the
`statistical-spam` group: a local phishing and scam model, off by default
and in observation when first enabled. See [classify.md](classify.md),
which also covers the category keywords of delivered mail.

### rspamd (Io, Phase 1)

`RSPAMD_SCORE` (weight 1.0 × Rspamd's score) plus, in hybrid mode, one
signal per Rspamd symbol not suppressed. See section 7.

## 6. Decisions per recipient

`decide(auth verdict, content signals, recipient policy)`:

1. Allowed sender (rule of `rp_antispam`): accept, score 0.
   (A refusal by the inbound filter itself, a DMARC reject, a blocklist
   or its own score at the global reject threshold, happens before the
   content filter runs, for the whole transaction, as before it existed.)
2. An auth policy action (reject/junk with its reason) stands.
3. `total ≥ policy.rejectThreshold` and `contentReject`: reject;
   without `contentReject`: as step 5 with reason `content-reject-disabled`.
4. `total ≥ policy.quarantineThreshold` (if set): quarantine.
5. `total ≥ policy.junkThreshold`: junk.
6. Otherwise inbox.

A counted `URL_FEED_JUNK` signal (a link on a downloaded list whose action
is `junk`, see "url-feeds" in section 5) makes junk the least the
recipient gets, with reason `url-feed`, as an auth policy's junk does in
step 2: content that asks for more (quarantine, or reject with
`contentReject`) still gets it. A signal only observed does not count.

Policy is the global settings, overridden by the recipient domain's policy
(`spam_domain_policy`), adjusted by the user's preference
(`spam_user_pref`: `sensitivity` low/normal/high shifts the junk threshold
by +2/0/−1.5 within the domain's bounds; `quarantine` opt-out). A user
preference can only make that user's mail go to Junk or quarantine, never
refuse it (rule 2).

The transaction is refused (550) only when every recipient decided
"reject"; otherwise each recipient gets its own disposition.

### Header fields

Added per recipient group (recipients with the same disposition share one
copy of the message): `X-Spam-Status` (existing format, extended with
`tests=` of content rules), `X-Spam-Score`, `X-Spam-Flag: YES` when junk or
quarantine, `X-Spam-Report` (off by default: rule ids and scores only, no
evidence). Each one can be switched off. `X-Spam-Copy` (an opaque token per
recipient organization, see "reputation") is always added when the
reputation analyzer recorded the delivery. Incoming `X-Spam-*` and `X-Rspamd-*` fields are removed first
(rule 12).

## 7. Rspamd

Optional; off by default. The operator's guide is [rspamd.md](rspamd.md).
`rspamd.url` (e.g. `http://127.0.0.1:11333`) is asked `POST /checkv2` with
the raw message and the headers `IP`, `Helo`, `From` (`<>` for a bounce),
`Rcpt` (one per recipient), `Queue-Id`, `MTA-Name` (our host name),
`Pass: all`, and `Password` when set. `Hostname` is not sent: in Rspamd's
protocol it is the client's resolved name, not ours, and without it Rspamd
resolves the client itself. Learning uses the controller
(`rspamd.controllerUrl`, `POST /learnspam`, `/learnham`, with `Password`)
when `rspamd.learn` is on; "already learned" (HTTP 208, or Rspamd 3's 404
saying so) counts as success. The client (`rp_spam::rspamd`) uses one
pooled `reqwest` client per TLS policy (`rspamd.insecureTls`), a time limit
of `rspamd.timeoutMs` per request, no redirects and no proxy; it reads at
most 2 MiB of an answer, parses it strictly, keeps at most 1000 symbols
(the strongest) and names only the host in
its errors. URLs with a user name are refused by validation: the password
goes in `rspamd.password`.

Scoring: in `hybrid` mode each Rspamd symbol with a score, not matching
`rspamd.suppress`, is a hit `RSPAMD:<SYMBOL>` with factor = the symbol's
score, weighed by `rspamd.weight` (symbols are kept only with names of
`[A-Za-z0-9_]`, which patterns and rule overrides can name). When a
pre-result decided (GTUBE, a
settings rule: `passthrough_module` in the answer) the symbols do not add
up to the score, so the total is used as below. In the other modes one hit
`RSPAMD_SCORE` has factor = Rspamd's total × `rspamd.weight` (the rule's own
weight, 1.0, multiplies it again). The trace's facts are `score`,
`requiredScore`, `action`, `symbols` (name → score), `latencyMs`, and
`skipped`/`passthrough` when they apply; Rspamd's symbol options, which may
quote the message, are never traced.

A console test (`Purpose::Test`, the `compare` of `POST /analyze`) asks
Rspamd without the circuit breaker: it is not refused when the breaker is
open and its answer does not count. Tests never produce training events,
so they never reach Rspamd's learning.

Modes (`mode`):

- `native`: the built-in engine only. Rspamd is never contacted.
- `rspamd`: Rspamd's content verdict replaces the native content score;
  rules 1–3 still apply, as do allowed/blocked senders.
- `hybrid`: both; Rspamd symbols in `rspamd.suppress` (default: its SPF,
  DKIM, DMARC, ARC, RBL and Bayes symbols, which duplicate native ones) are
  dropped; the rest become signals in category `rspamd` with weight
  `rspamd.weight × symbol score`.
- `shadow`: both run independently; only `primary` (native or rspamd)
  affects delivery; the other's result is traced, and a disagreement
  (different disposition) is recorded in `spam_disagreement`.

Failure policy (`rspamd.failurePolicy`) when Rspamd fails, times out or the
breaker is open: `native` (use the native score; default), `accept`
(no content score), `tempfail` (451 at DATA).

### Circuit breaker rules

1. Closed: requests go out; `breaker.failures` consecutive failures open
   it.
2. Open: no request goes out for `breaker.openSeconds`; each message gets
   the failure policy.
3. Half-open after that: exactly one probe request goes out; other
   messages get the failure policy until it answers.
4. The probe's success closes the breaker; its failure (or its timeout)
   opens it again for another `openSeconds`.
5. An answer that belongs to an earlier state (a request sent before the
   breaker opened or before the probe) never closes or opens it: every
   request carries the generation it was sent in.
6. A probe that neither succeeds nor fails within its time limit (the
   larger of `rspamd.timeoutMs` and `limits.analyzerTimeoutMs`) fails at
   the end of that limit.
7. Settings of an older revision never replace newer ones (messages
   analyzed with older settings may still be running); a new `url` or TLS
   policy closes the breaker in a new generation; new thresholds apply from
   the next answer. A request still sent to the old target is neither
   refused nor counted.
8. Only an outage is a failure: no connection, no answer in time, a broken
   connection, HTTP 5xx. A 4xx or an answer that is too large or cannot be
   read proves Rspamd is up, so one odd message cannot open the breaker for
   all mail.
9. A request we cancel (the engine's total deadline after the message
   waited for the blocking pool, a closed session) says nothing about
   Rspamd and does not count; a cancelled probe frees the probe's place.
   The request's own time limit is `rspamd.timeoutMs`, but always shorter
   than what the engine still gives the analyzer (`limits.analyzerTimeoutMs`,
   or less when `limits.totalTimeoutMs` ends first; shorter by a tenth, at
   most 200 ms), so a slow Rspamd ends in the client's timeout, which
   counts, unless this node's own load left the request less than half of
   what the settings give it: that timeout is ours and does not count.

The breaker (`rp_spam::breaker`) is a pure controller with an injectable
clock; its model test checks these rules after every step of random
interleavings. Its state is `rustpost_spam_rspamd_breaker_state`;
`RspamdAnalyzer::publish` refreshes it (open turns half-open with time; a
mode without Rspamd shows closed) and is called before the metrics are read
and when the settings change.

Settings rules for Rspamd: `rspamd.learn` needs `rspamd.controllerUrl`
(`value.required`). A saved password is kept for a redacted `"********"`
only while `url` and `controllerUrl` stay the same; a new host needs the
password typed again (`rspamd.password` `value.required`), so a saved
password never goes to a host it was not saved for. In `rspamd.suppress`,
`*` matches any run of characters (`R_SPF_*`, `*_FAIL`, `R_*_ALLOW`).

## 8. Feedback and training

`rp-imap` and `rp-jmap` call `Mail::spam_feedback(account, emails, label,
source)` after a user moves messages:

- into the mailbox with role `junk` (from any mailbox but Trash): `spam`;
- out of the `junk` mailbox into any mailbox but Trash: `ham`.

Keyword changes alone do not train (clients' local filters set `$Junk`
themselves), except through JMAP when the webmail sets `$junk`/`$notjunk`
together with the move (that is the same move). Sieve, delivery, MCP and
server-side rule runs call `rp-mail` functions without this hook.

IMAP: MOVE, UID MOVE, COPY and UID COPY, by the roles of the selected and
the target mailbox. JMAP `Email/set`: an email that gains the junk mailbox
while it was in no Trash (spam), or loses it while gaining a mailbox that
is neither Trash nor Junk (ham); the email's mailboxes are read before and
after the update only when the patch names the junk mailbox or replaces
`mailboxIds` whole. Only requests of the user's own client, through the
JMAP endpoint, teach: rp-http marks them `Origin::Client`; MCP and every
other internal caller of `rp_jmap::api_in` are `Origin::Internal` and never
queue feedback. Queueing has a 5-second limit and only logs a failure: it
never fails or slows the user's command. Nothing is queued until the
process runs the worker (`spam_bayes::spawn` turns
`Mail::enable_spam_learning` on), so no rows pile up without one.

The call inserts rows into `spam_feedback` and returns; a worker (one node
at a time through `job_lease`) processes the queue in batches:

1. read the message (skip if gone), compute its digest
   (SHA-256 of Message-ID and body) and its tokens and features;
2. for each scope the label applies to (rule 7) look up
   `spam_training (scope, digest)`: same label → done; other label →
   subtract the stored token hashes from the old class and add to the new
   (correction); none → add;
3. store the training row with its token hashes (so it can be reversed
   after the message is gone);
4. report to campaign and reputation; add the sample to the ML corpus when
   allowed;
5. count a false positive (ham out of Junk) or false negative (spam out of
   a non-Junk mailbox) for the metrics.

Rules of the queue (`rp-mail/src/spam_bayes/feedback.rs`, checked by a
seeded model test):

1. Every row is processed at least once; processing is idempotent (rule 6),
   so a crash between steps repeats safely.
2. Rows of one (account, email) are processed in insertion order (ids are
   UUIDv7); a row learns only while it is `pending` and no later row of
   the same email exists. The store checks both inside the training's
   transaction, after it locked the scopes, so a node that lost the lease
   or a newer action processed first can never be overwritten by an
   older one; the older row becomes `superseded`.
3. A user has at most `bayes.dailyUserLimit` (500) trainings in any 24
   hours; more are recorded as `limited` and skipped (poisoning bound).
4. Each training adds at most one count per distinct token per class.
5. A training of all of a message's scopes is one transaction; it locks
   the scopes' rows in a fixed order, so trainings of one scope are serial
   and never deadlock.
6. The listeners hear of a row after its training committed (the row is
   then `trained`), all at once, each within its own time limit (30 s).
   The row then becomes `done` whatever they answered: a listener that
   failed, timed out or panicked is told again later from a record of
   its own (`spam_feedback_tell`: row, listener, tries, next try), with
   a back-off from 60 s doubling to 1 hour, at most 12 tries (about 7
   hours), then given up. Both are counted
   (`rustpost_spam_learner_retold_total` and
   `rustpost_spam_learner_given_up_total`, by learner). A later row of the
   same email, once done, removes the earlier rows' records: what it
   tells supersedes them. A listener that failed, first or when told
   again, is not called again until its back-off ends; rows meanwhile get
   a record at once, and due records wait. So a listener's trouble never
   holds up Bayes learning or other rows: every row a round reads is
   learned, or found superseded, limited or gone, in that round unless
   the store or the blobs failed, and a listener that is down costs the
   queue at most one time limit per back-off. A failure to read the
   message to tell again (store, blobs, or a panic there) is no fact about
   the listener: it spends no try and backs nobody off; the record
   stalls, waits a back-off growing from 60 s to an hour, and is given up
   after 30 stalls in a row (about a day), counted as given up. Once the
   message is read again its stalls start over, so `stalled` in the
   console means unreadable at the last try. Retellings and
   give-ups are also counted in the store per learner
   (`spam_learner_count`), so the console of any node shows them
   (`learners` in `GET /antispam/engine/bayes`). A round that stops at a failing row
   still tells listeners again. Delivery is at least once (a crash after
   telling tells again), so listeners must accept an event twice.

   Every event carries when its label was given (`Trained::given`: the
   row's UUIDv7 id as a number, so labels compare exactly as the queue
   orders rows, even within one second; kept when told again; a job's
   labels take a fresh UUIDv7), because retelling reorders
   events: Ana's spam, told again late, can arrive after Cid's ham for
   the same newsletter. Where a listener keeps one label per message, the
   label given last wins whatever the order of arrival: the model corpus
   (per organization and digest) and the reputation and campaign reports
   (per reporter and copy or campaign) replace a label only with one given later in
   that order (both store the 16-byte key, in `spam_corpus.label_order`
   and `spam_report.label_order`). Counts across reporters do not depend
   on order. The ids
   come from the clock of the node that ran the move, so two moves of one
   message on two nodes within their clock skew may be ordered wrongly,
   by the queue and the learners alike.
   Rspamd's own learning does: it keeps what it was told last, so a late
   retelling can undo a newer label there (a known limit). The Bayes
   scopes are not listeners: they learn in the queue's order (rule 2) and
   are never told again. A panic in a listener is that listener's
   failure; any other panic while processing a row counts as a failed try
   of that row and never leaves the worker; a panic in a training job
   fails the job. A training job tells its listeners once (with the job's
   time as `given_at`): one that failed is logged, and running the job
   again tells them again. The worker checks its lease before every row,
   before telling the listeners and before each listener it tells again;
   a node paused past its lease may still tell one stale event (the Bayes
   counts stay right: rule 2).
7. A message gone before the worker read it is `gone`; a row that fails
   20 times is `failed` (a round stops at its first failure, so an outage
   costs one row one try per round); a row whose label is neither spam
   nor ham fails at once.

Known limits of the order of actions: a row's id is made when the move
has committed, on the clock of the node that ran it, so two moves of one
message on two nodes within their clock skew may be ordered wrongly. The
JMAP hook reads the email's mailboxes before the update outside the
account's lock, so an IMAP move between that read and the update may be
judged from the wrong "before".

Row states: `pending`, `trained`, `done`, `superseded`, `gone`, `limited`,
`failed`. Training a mailbox (`train-mailbox` job) teaches the global
scope and the account's domain with source `admin`, and may run on any
node: a node taking over a job whose lease ran out resumes after the last
UID in its progress. An uploaded file (`train-file`) teaches the global
scope with source `import`; the node that received it holds it in memory
(200 MiB in all per node) and works it. If that node dies, nobody has the
bytes: once its lease runs out any node fails the job and the file must
be sent again.

Administrator training: from uploaded EML or MBOX files, or from a mailbox
of an account ("train from Junk as spam, from Inbox as ham"), as background
jobs (`spam_job`) with progress. `rustpost antispam train` does the same from the command line, and
`rustpost-spam-eval` measures a labeled set (section 13).

## 9. Storage (migrations 0030–0035)

- 0030 `spam_engine_settings` (one row: JSON document, revision, token key),
  `spam_domain_policy`, `spam_user_pref`, `spam_quarantine`,
  `spam_disagreement`, `spam_job`.
- 0031 `spam_bayes_scope` (kind, id, spam and ham totals, last training),
  `spam_token` (scope, hash, spam, ham, last_seen), `spam_training`
  (scope, digest, label, source, token hashes as u64 little endian),
  `spam_feedback` (the queue).
- 0032 `spam_reputation`, `spam_correspondent`, `spam_fingerprint`,
  `spam_fingerprint_report`, `spam_report` (reports applied, for
  idempotence), `spam_delivery` (the keys of delivered messages, for
  reports, and to count each sender's copy once), `spam_campaign_sighting`
  (the same for campaigns), and the SQL
  functions `spam_decay`, `spam_sketch` and `spam_band`.
- 0033 `spam_model`, `spam_corpus`.
- 0034 `spam_classify_queue` (lane F, [classify.md](classify.md)).
- 0035 `spam_feedback_tell` (listeners still to be told of a learned
  feedback row, queue rule 6) and `spam_learner_count` (retellings and
  give-ups per learner).
- 0036 `spam_classify_nodes`: each node's role and view of the models
  ([classify.md](classify.md) 1).

Every change to the settings, domain policies or models bumps
`antispam_settings.revision`, so nodes follow the existing 30-second poll
and bus notice and reload without restart.

## 10. Admin API

All under `/api/admin/antispam/engine`, `server_admin` only, except domain
policies, which a domain admin may read and change for their domains.

| Request | Result |
|---|---|
| `GET /settings` | `EngineSettings` |
| `PUT /settings` `{ "settings", "expectedRevision" }` | `EngineSettings`; 409 `engine.settings_changed`; 422 field errors |
| `POST /settings/reset-weights` `{ "expectedRevision" }` | `EngineSettings` |
| `GET /rules` | `{ "items": [Rule] }` (catalog with effective weight) |
| `GET /export` | settings, domain policies, sender lists as one JSON document |
| `POST /import` `{ "document", "replace" }` | summary; 422 field errors |
| `POST /analyze` `{ "raw", "envelope"?, "compare"? }` | `Analysis` (nothing delivered, nothing learned) |
| `GET /stats` | `EngineStats` |
| `GET /metrics` | Prometheus text (also `GET /metrics` on the admin listener with `metrics_token`) |
| `GET /bayes` | per scope: spam, ham, tokens, last training |
| `POST /bayes/reset` `{ "scope", "confirm": "RESET" }` | 204 |
| `POST /train` file body or multipart (`file`, `label`, `format`: eml/mbox) | 202 `Job` |
| `POST /train/mailbox` `{ "account", "mailbox", "label" }` | 202 `Job` |
| `GET /jobs`, `GET /jobs/{id}`, `POST /jobs/{id}/cancel` | `Job` |
| `GET /models`, `POST /models/train`, `POST /models/{id}/activate` | `Model` |
| `GET /campaigns?limit=&order=` | top fingerprints by sightings or reports (counts only) |
| `GET /reputation?kind=&key=`, `DELETE /reputation` `{ "kind", "key" }` | counters per organization; `{ "removed" }` |
| `POST /rspamd/test` `{ "rspamd"? }` | `{ "ok", "latencyMs", "version"?, "controller"?, "error"? }` (admin-api.md, "Content filter: Rspamd") |
| `GET /disagreements` | shadow disagreements, newest first |
| `GET /classify`, `POST /classify/test` `{ "raw" }` | local models ([classify.md](classify.md)) |
| `GET /quarantine`, `POST /quarantine/{id}/release`, `DELETE /quarantine/{id}` | entries |
| `GET/PUT/DELETE /domains/{domain}` | `DomainPolicy` |

User preferences for the webmail: `GET/PUT /api/web/spam-preferences`.

## 11. Metrics

Counters and histograms per node, exposed in Prometheus text format:
`rustpost_spam_messages_total{disposition}`,
`rustpost_spam_analyzer_seconds{analyzer}` (histogram),
`rustpost_spam_analyzer_failures_total{analyzer,kind="error|timeout"}`,
`rustpost_spam_feedback_total{label,kind="fp|fn|other"}`,
`rustpost_spam_training_total{classifier}`,
`rustpost_spam_learner_retold_total{learner}`,
`rustpost_spam_learner_given_up_total{learner}`,
`rustpost_spam_disagreements_total`,
`rustpost_spam_rspamd_breaker_state`,
`rustpost_spam_cache_entries{cache}`, `rustpost_spam_cache_hits_total{cache}`,
`rustpost_spam_model_version`. The console reads the same numbers as JSON
(`/stats`) with p50/p95/p99 computed from the histograms.

## 12. Limitations

- QR codes in images are not decoded (that needs image decoders); an image
  that is nearly the whole message still scores `IMAGE_ONLY`.
- Archives are inspected by entry name only, never decompressed.
- Character sets that `rp-mime` cannot decode are analysed as Latin-1.

## 13. Operating it

- **Switch.** `[antispam] content_filter = true` (the default) runs the
  engine on a node whose inbound filter is on. Everything else is in the
  database, edited from the console's Antispam page, and reloaded without a
  restart. A fresh install runs native-only, with conservative weights, no
  content rejection, no quarantine, and no external lookups or submission:
  URL DNS lists, Rspamd and shared learning are all opt-in.
- **Rollout.** Turn new analyzers on with `observe: true` first, watch the
  trace and the statistics, then let them count. Use shadow mode to compare
  the native engine with Rspamd before switching (docs/rspamd.md).
- **Metrics.** `GET /api/admin/antispam/engine/metrics` (Prometheus text)
  and `/stats` (JSON with p50/p95/p99), per node since it started.
- **Evaluation.** `rustpost-spam-eval --spam DIR --ham DIR` measures
  precision, recall, F1, false positive and negative rates, throughput,
  latency percentiles and memory on labeled sets (EML, mbox, Maildir), with
  the offline analyzers. Nothing it prints is estimated.
- **Memory.** The native engine needs no model. A node idles at about
  37 MB RSS, of which 11–12 MB is allocated memory and the rest is pages of
  the binary. It stayed under 48 MB while 8 SMTP clients delivered 800
  messages through every native analyzer (PostgreSQL not included).
  Logins and large messages cost far more than the filter. See
  [sizing.md](sizing.md) for the measurements, two known issues and pod
  limits. The local models add 1.6–2.3 GB (docs/classify.md 7).
- **Data kept.** Token hashes, counters, fingerprints and keyed address
  hashes; quarantined messages until they expire (`quarantineDays`);
  disagreements for 30 days. No body text is logged or traced.
