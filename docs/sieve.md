# Mail filters: Sieve design and contract (Sieve v1)

This document is the design of RustPost's server-side mail filtering and
the contract between the four work packages that build it (section 9).
Change it first, then the code. Section 5 extends `docs/web-api.md` and
section 6 extends `docs/admin-api.md`; everything there still holds.

Words used with a fixed meaning: **script** is one stored Sieve script of
an account; the **active script** is the one (at most one per account)
that runs at delivery; **rules** are what the webmail's rule editor shows,
stored inside a **generated script** (section 5.7); a **hand-written
script** is any other script, whoever wrote it; **out of office** is the
JMAP `VacationResponse` of an account (section 3.6), which is not a
script; a **plan** is the list of things a delivery will do for one
recipient, computed before anything is written (section 3.3).

Statements marked **(unverified)** were not confirmed against a real
client or a primary source while writing this. Section 10 lists each with
how to verify it. Everything else was checked against the RFCs named
below, the crate and npm registries on 2026-11-28, or this repository and
the web repository at that date.

Sources: RFC 5228 (Sieve), 5229 (variables), 5230 (vacation), 5231
(relational), 5232 (imap4flags), 5233 (subaddress), 5173 (body), 5235
(spamtest), 5260 (date, index), 5429 (reject, ereject), 5490 (mailbox),
6131 (vacation-seconds), 3894 (copy), 8579 (special-use), 9042
(mailboxid), 4790 (comparators), 3834 (automatic responses), 5804
(ManageSieve), 9661 (JMAP for Sieve Scripts), 8620 and 8621 (JMAP core and
mail, including `VacationResponse` in RFC 8621 §8). **No Stalwart source
code or tests were read**; for `sieve-rs` only crates.io metadata, the
GitHub repository metadata and its README were looked at.

---

## 1. Summary and scope

Every message RustPost delivers to a local mailbox passes through the
recipient's active Sieve script after the spam verdict and before it is
stored. Users write scripts in three ways: the webmail's rule editor
(which writes Sieve), any ManageSieve client (Thunderbird's Sieve add-on,
Roundcube, `sieve-connect`), and the webmail's raw script editor. Out of
office is a separate per-account setting that works whatever script is
active.

One language crate (`rp-sieve`) parses, checks and runs scripts and does
no I/O. Everything that reads or changes scripts, and everything delivery
does with a script's result, is in `rp-mail` (new module `sieve/`), which
is already the only mutation API and owns delivery. ManageSieve
(`rp-managesieve`, new) and JMAP (`rp-jmap`) are thin protocol layers over
it. Scripts use the per-account change sequence, so JMAP states come from
it.

### In scope

1. Sieve at final delivery for every local recipient, on all three paths
   that deliver: inbound SMTP, local submission (the outbound queue's
   local delivery) and delivery status notifications to local senders.
2. The extension set of section 2.2, including `vacation`, `redirect`
   with strict limits, `ereject`/`reject` at the protocol level, and
   `spamtest` fed by our own verdict.
3. ManageSieve (RFC 5804) on port 4190 with STARTTLS and SASL PLAIN.
4. JMAP for Sieve Scripts (RFC 9661) and `VacationResponse` (RFC 8621 §8)
   for the webmail, plus one RustPost method set for running a rule on
   existing mail.
5. In the webmail: a settings area that other features extend
   (section 7.1), a visual rule editor that writes Sieve and reads its own
   output back, a raw editor for every other script, "Create rule from
   this message", "Run on a folder", and an out-of-office page.
6. Admin: server defaults and per-domain overrides (filters on or off,
   ManageSieve on or off, script size and count, redirect policy and
   limits, out of office allowed), a read-only view of a user's filters,
   and pausing a user's filters for support.
7. Message trace events for what filters did.

### Out of scope in v1

Global or administrator scripts run before or after the user's
(`include :global`, RFC 6609; listed as later); `include` itself;
`notify`/`enotify` (RFC 5435); `extlists` (RFC 6134); `duplicate` (RFC
7352); `editheader` (RFC 5293); `mime`, `foreverypart`, `extracttext`
(RFC 5703); `regex` (a draft); `virustest` (there is no virus scanner);
`spamtestplus`; `fcc` (RFC 8580); `ihave`, `environment`; Sieve during the
SMTP transaction before DATA (at RCPT); SCRAM-SHA-1 in ManageSieve
(section 4.1); IMAP-triggered Sieve (RFC 6785); delivery of `user+detail@`
addresses (recipients are looked up by the exact address today, so
`subaddress` only matters for addresses in headers); out of office "only
to my contacts" and rule conditions on contact groups (they wait for the
contacts design and come in a later version); localized notices and
vacation defaults (English until `rp-i18n` exists); HTML out-of-office
bodies.

### Client matrix

| Client | Uses | Needs from us |
|---|---|---|
| Webmail | JMAP `SieveScript/*`, blob upload and download, `VacationResponse/*`, `SieveRun/*` (section 5) | Exact diagnostics with line and column; `ifInState` on writes; the generated-script marker kept byte for byte |
| Thunderbird with the "Sieve" add-on | ManageSieve on 4190, STARTTLS, PLAIN, `CHECKSCRIPT` while typing, `PUTSCRIPT` with `{N+}` literals **(unverified)** | The `SIEVE` capability list (it drives its editor), `VERSION "1.0"`, human-readable `NO` texts with the line number |
| Roundcube with its managesieve plugin | ManageSieve, PLAIN, its own rule comments in the script, vacation through its own script **(unverified)** | Scripts kept exactly as uploaded; `vacation`, `fileinto`, `imap4flags`, `copy`, `date`, `relational` |
| `sieve-connect` (command line) | ManageSieve, STARTTLS, PLAIN, `HAVESPACE` before `PUTSCRIPT` **(unverified)** | Correct `QUOTA/MAXSIZE` and `QUOTA/MAXSCRIPTS` codes |
| Outlook, Apple Mail, Thunderbird without the add-on | Their own client-side rules only | Nothing; server rules are set in the webmail. Out-of-office replies they receive carry `Auto-Submitted: auto-replied` |
| Senders of mail to an out-of-office user | SMTP | Replies that follow RFC 3834: null `MAIL FROM`, `In-Reply-To`, DKIM-signed |

---

## 2. Data model

### 2.1 Library decision: write our own interpreter

**Decision: `rp-sieve` is our own parser, checker and interpreter, written
from the RFCs. No third-party Sieve crate is used.** ManageSieve is also
our own (`rp-managesieve`).

Evidence, from crates.io, the GitHub API and READMEs on 2026-11-28:

| Crate | Latest | License | Finding |
|---|---|---|---|
| `sieve-rs` (Stalwart Labs) | 0.7.3, 2026-08-18; 0.8.0 to 1.0.2 published Aug–Sep 2026 and all **yanked** | **`AGPL-3.0-only` on every one of its 19 versions**, 0.1.0 (2022-10-21) included | No version was ever permissive. The repository `stalwartlabs/sieve` is **archived** (last push 2026-10-26); its README says development moved into the main Stalwart repository, which our provenance policy forbids us to read. `xtuc-sieve-rs` is a republish of the same code under the same license |
| `mailrs-sieve-core` | 0.3.0, 2026-08-04 | Apache-2.0 OR MIT | 255 downloads. Its README describes base RFC 5228 only (no vacation, imap4flags, date, reject); it says it is "differential-tested against sieve-rs", an open provenance question we would have to settle first |
| `mailrs-sieve` | 2.0.1, 2026-08-04 | Apache-2.0 OR MIT | A wrapper over the above; its 1.0.0 depended on `sieve-rs` |
| `sieve-form` | 0.2.1, 2026-06-18 | MIT | 69 downloads, one author, base plus `variables`; vacation, relational, imap4flags, body, date listed as "not yet". Pulls `fancy-regex` |
| `kernoid-sieve`, `sieve-parser`, `tamis`, `stalwart-lite` | — | AGPL | Excluded by license; `kernoid-sieve`'s README says it started from Stalwart code |
| `sieve-kit`, `mejl-sieve`, `sieve-generator` | — | MIT/Apache | Rule models or generators, not interpreters |
| `jmap-sieve` 0.6.2 | 2026-11-22 | MIT OR Apache-2.0 | RFC 9661 types and handlers over its own server framework, 46 downloads, no interpreter. We have our own JMAP layer |
| `io-managesieve` 0.6.0 | 2026-11-21 | MIT OR Apache-2.0 | ManageSieve **client** only |
| `managesieve` 0.1.1 | 2022-01-04 | MIT OR Apache-2.0 | Stale `nom` 6 parser, no repository |

Reasons:

- `sieve-rs` cannot be used: AGPL-3.0-only is not on `deny.toml`'s
  allowlist (AGPL needs a deliberate exception), "-only" would also stop
  the combined work from being distributed under a later AGPL, and
  "taking on its fixes" as the plan said would mean reading a repository
  whose development now lives in Stalwart's server tree.
- The permissive crates are months old, single-author, and cover the base
  language; we need about twenty extensions on top, our own input and
  time limits, exact line and column diagnostics for ManageSieve and the
  webmail, and a pure interface (no I/O) that delivery can call twice
  (plan, then execute). Extending one of them would be most of the work
  anyway, on code we do not control.
- The language is small and precisely specified, the same situation as
  iCalendar, where we wrote `rp-ical` (4,148 lines with tests).

**Size (judgment, not measurement).** Lexer and parser with positions,
about 900 lines; checker (commands, tests, tagged arguments, `require`,
extension rules, limits), about 900; interpreter (match types,
comparators, relational, variables, encoded-character, address parts and
subaddress, date and index, body, spamtest, imap4flags, actions and their
compatibility), about 1,800; diagnostics, about 200. Some 3,800 lines plus
3,000 to 4,000 lines of tests: four to five weeks for one engineer
(package A). ManageSieve is about 1,000 lines (our IMAP server is 2,332).

`rp-sieve` depends on `jiff` (already in the lock file through `rp-ical`)
for the `date` extension and nothing else. It does not parse mail: the
message is behind a trait that `rp-mail` implements with `rp-mime`, so
the `deny.toml` rule that keeps `mail-parser` inside `rp-mime` holds.

### 2.2 Extensions in v1

Capability strings exactly as advertised (ManageSieve `SIEVE`, JMAP
`sieveExtensions`), in this order:

`fileinto reject ereject envelope encoded-character imap4flags copy body
variables vacation vacation-seconds relational comparator-i;ascii-numeric
subaddress date index mailbox mailboxid special-use spamtest
vnd.rustpost.attachment`

The comparators `i;octet` and `i;ascii-casemap` are built in (RFC 5228
requires them; they are not listed).

| Extension | RFC | Notes |
|---|---|---|
| `fileinto` | 5228 | Missing mailbox: section 3.8 |
| `reject`, `ereject` | 5429 | Protocol-level refusal whenever possible; section 3.7 |
| `envelope` | 5228 | Parts `from` and `to`. `to` is the address this recipient was named by (RCPT) |
| `encoded-character` | 5228 §2.4.2.4 | |
| `imap4flags` | 5232 | Flags become JMAP keywords (section 3.3) |
| `copy` | 3894 | `fileinto :copy`, `redirect :copy` |
| `body` | 5173 | `:raw`, `:content`, `:text`; at most 1 MiB of each body is searched |
| `variables` | 5229 | |
| `vacation`, `vacation-seconds` | 5230, 6131 | Same responder as out of office (section 3.6) |
| `relational`, `comparator-i;ascii-numeric` | 5231, 4790 | |
| `subaddress` | 5233 | Separator `+` |
| `date`, `index` | 5260 | `currentdate`; zone of the server when no `:zone` |
| `mailbox` | 5490 | `mailboxexists` and `fileinto :create` (not `mboxmetadata`, `servermetadata`) |
| `mailboxid` | 9042 | The id is the JMAP mailbox id (`M12`). The webmail files by id, so renamed folders keep working |
| `special-use` | 8579 | Attributes map to roles: `\Archive`, `\Drafts`, `\Junk`, `\Sent`, `\Trash` |
| `spamtest` | 5235 | Our verdict as 0–10 (section 3.4). Cheap because the verdict already exists |
| `vnd.rustpost.attachment` | ours | One test, `hasattachment`, true when JMAP `hasAttachment` would be true for the message. Vendor extensions take the `vnd.` prefix (RFC 5228 §6, **(unverified)** section number) |

Left out, with the reason:

| Extension | Why not in v1 |
|---|---|
| `include` (6609) | One active script is all the webmail writes; `include` adds a dependency graph between scripts (what happens when an included script is renamed or deleted), recursion limits and `:global` scripts that do not exist yet. It comes with administrator before/after scripts |
| `duplicate` (7352) | Needs a per-account store of seen message ids; nothing we generate needs it |
| `editheader` (5293) | Changing stored messages and breaking DKIM signatures for a rare use |
| `mime`, `foreverypart`, `extracttext` (5703) | Large; `hasattachment` and `body` cover what the rule editor offers |
| `regex` | A draft, and a ReDoS surface at delivery time |
| `enotify` (5435), `extlists` (6134), `virustest`, `spamtestplus` (5235), `fcc` (8580), `ihave`, `environment` | Out of scope (section 1), no use in the rule editor, or nothing to feed them |
| `mboxmetadata`, `servermetadata` (5490) | No IMAP METADATA |

### 2.3 Tables

Migration **`0013_sieve.sql`** (work package B). Times are Unix seconds in
`BIGINT`, ids come from the account's change sequence, booleans are
`BOOLEAN` as in the calendar tables, and every per-account table starts
with `account_id`.

```sql
-- One stored script. Content is UTF-8 with CRLF line ends (bare LF is
-- turned into CRLF when stored, before the script is checked).
CREATE TABLE sieve_script (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    -- 1 to 512 octets, no control characters (RFC 9661 §2, RFC 5804 §1.6).
    -- Compared octet by octet.
    name TEXT NOT NULL,
    content TEXT NOT NULL,
    size BIGINT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT FALSE,
    -- Sequence of the last change: with id, the content's blob id.
    modseq BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    -- Runtime errors at delivery (section 3.8), for the webmail banner
    -- and the admin view. Reset when the content changes.
    error_count BIGINT NOT NULL DEFAULT 0,
    last_error TEXT,
    last_error_at BIGINT,
    -- When the last error notice went to the user's INBOX (one per day).
    last_notice_at BIGINT,
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, name)
);
-- At most one active script per account.
CREATE UNIQUE INDEX sieve_script_active ON sieve_script (account_id) WHERE is_active;

-- Per-account filter state that is not a script. A missing row means
-- "not suspended".
CREATE TABLE sieve_account (
    account_id TEXT PRIMARY KEY REFERENCES account (id),
    -- Paused by an administrator: neither the script nor out of office runs.
    suspended BOOLEAN NOT NULL DEFAULT FALSE,
    suspended_by TEXT,            -- the admin's login, kept as text
    suspended_at BIGINT,
    suspend_reason TEXT           -- up to 200 characters, shown to the user
);

-- The JMAP VacationResponse (RFC 8621 §8). A missing row reads as
-- isEnabled false with everything else null.
CREATE TABLE vacation_response (
    account_id TEXT PRIMARY KEY REFERENCES account (id),
    is_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    from_date BIGINT,
    to_date BIGINT,
    subject TEXT,
    text_body TEXT,
    -- Days between two replies to one sender, 1 to 30.
    interval_days BIGINT NOT NULL DEFAULT 7,
    modseq BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

-- Automatic replies already sent (RFC 5230 §4.2), for every source:
-- out of office and `vacation` actions in scripts.
CREATE TABLE sieve_vacation_sent (
    account_id TEXT NOT NULL REFERENCES account (id),
    -- Hex SHA-256 of the response identity (section 3.6).
    tracking_key TEXT NOT NULL,
    -- The address replied to, lowercase.
    recipient TEXT NOT NULL,
    sent_at BIGINT NOT NULL,
    -- No new reply to this recipient for this response before then.
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (account_id, tracking_key, recipient)
);
CREATE INDEX sieve_vacation_sent_expiry ON sieve_vacation_sent (expires_at);
CREATE INDEX sieve_vacation_sent_age ON sieve_vacation_sent (account_id, sent_at);

-- Daily counters behind the per-day limits (UTC days since the epoch).
CREATE TABLE sieve_counter (
    account_id TEXT NOT NULL REFERENCES account (id),
    day BIGINT NOT NULL,
    redirects BIGINT NOT NULL DEFAULT 0,
    replies BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (account_id, day)
);

-- "Run on a folder" jobs (section 3.10).
CREATE TABLE sieve_run (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    mailbox_id BIGINT NOT NULL,
    -- The rule's name, for display only.
    name TEXT NOT NULL,
    -- The checked one-rule script.
    script TEXT NOT NULL,
    -- 'queued', 'running', 'done', 'failed' or 'cancelled'.
    state TEXT NOT NULL DEFAULT 'queued',
    -- Messages in the folder when the job started; processed so far;
    -- how many matched (had any action other than the implicit keep).
    total BIGINT NOT NULL DEFAULT 0,
    processed BIGINT NOT NULL DEFAULT 0,
    matched BIGINT NOT NULL DEFAULT 0,
    -- Highest UID done: a restarted job continues after it.
    cursor_uid BIGINT NOT NULL DEFAULT 0,
    error TEXT,
    created_at BIGINT NOT NULL,
    finished_at BIGINT,
    lease_owner TEXT,
    lease_expires_at BIGINT,
    modseq BIGINT NOT NULL,
    PRIMARY KEY (account_id, id)
);
CREATE INDEX sieve_run_due ON sieve_run (created_at) WHERE state IN ('queued', 'running');

-- Server defaults (one row) and per-domain overrides (NULL: the server
-- value applies).
CREATE TABLE sieve_settings (
    id BIGINT PRIMARY KEY,
    revision BIGINT NOT NULL DEFAULT 0,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    managesieve BOOLEAN NOT NULL DEFAULT TRUE,
    max_script_bytes BIGINT NOT NULL DEFAULT 65536,
    max_scripts BIGINT NOT NULL DEFAULT 20,
    -- 'any', 'local' (local recipients only) or 'off'.
    redirect TEXT NOT NULL DEFAULT 'any',
    max_redirects_per_message BIGINT NOT NULL DEFAULT 4,
    max_redirects_per_day BIGINT NOT NULL DEFAULT 100,
    vacation BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at BIGINT NOT NULL DEFAULT 0
);
INSERT INTO sieve_settings (id) VALUES (1);

CREATE TABLE sieve_domain_settings (
    domain TEXT PRIMARY KEY REFERENCES domain (name),
    enabled BOOLEAN,
    redirect TEXT,
    max_redirects_per_day BIGINT,
    vacation BOOLEAN,
    updated_at BIGINT NOT NULL
);
```

`email` gets nothing new. The store's delivery input changes (section
3.2): `NewEmail` gains `keywords` and `extra_mailboxes`, so a message is
stored with its keywords and in all its target mailboxes in one
transaction. That also makes today's two-step `deliver_junk` (append, then
set `$junk`) atomic.

**Change log.** Script, out-of-office and run changes reserve from
`account.change_seq` and write `change_log` rows with the ops `c`, `u`,
`d`:

| `kind` | `object_id` | Logged when |
|---|---|---|
| `sieve_script` | script id | A script is created, renamed, changed, activated, deactivated or deleted. Activation logs both the script that became active and the one that stopped |
| `vacation_response` | 0 | Out of office is changed |
| `sieve_run` | run id | A run is created, makes progress (at most once every 5 seconds), finishes or is cancelled |

Error counters on `sieve_script` and `sieve_account` changes by an
administrator also log `sieve_script` (the webmail's banners follow the
state). Delivery itself logs only the mail kinds it logs today.

### 2.4 Content, blob ids and the marker

- **Content** is stored as text, not in the blob store: scripts are small,
  delivery reads the active one on every message, and ManageSieve
  `GETSCRIPT` answers from the row. JMAP sees it as a blob (RFC 9661
  requires `blobId`): `H<script id>-<modseq>` (section 5.1), downloadable at
  `/jmap/download/…` with type `application/sieve`. A changed script gets
  a new blob id; the old one answers 404.
- Content must be valid UTF-8 (RFC 9661 §2), at most `max_script_bytes`
  after line ends are normalised, and not empty (RFC 5804 §2.6 SHOULD).
  Nothing else in it is changed: comments, the generated-script marker
  (section 5.7) and unknown text in comments come back byte for byte.
- `generated` (shown to admins and used by nothing else on the server) is
  true when the first two lines are a valid marker whose hash matches the
  rest (section 5.7). `rp-sieve::marker::is_generated(text)` decides it.

### 2.5 Limits

| Limit | Default | Configurable | Reported as |
|---|---|---|---|
| Script size | 64 KiB | admin, 1 KiB to 1 MiB | ManageSieve `NO (QUOTA/MAXSIZE)`; JMAP `tooLarge`, `maxSizeScript` |
| Scripts per account | 20 | admin, 1 to 100 | `NO (QUOTA/MAXSCRIPTS)`; JMAP `overQuota`, `maxNumberScripts` |
| Script name | 1 to 512 octets | no | `NO`; JMAP `invalidProperties`, `maxSizeScriptName` 512 |
| Nesting of blocks, of test lists | 32 each (RFC 5228 §2.10.7 asks for at least 15) | no | compile error `too_deep` |
| Commands plus tests per script | 10,000 | no | compile error `too_many_nodes` |
| String length | 64 KiB | no | compile error `too_large` |
| Variables per script; value length | 128; 4 KiB (longer values are cut, RFC 5229 allows it) | no | compile error `too_many_variables` |
| Steps per run | 100,000 | no | runtime error `budget` (section 3.8) |
| Body searched per `body` test | first 1 MiB of each transform | no | silently cut (documented) |
| Actions per run | 64 | no | runtime error `too_many_actions` |
| Distinct `fileinto` targets per message | 16 | no | runtime error `too_many_actions` |
| Mailboxes created by `:create` per message | 4; and none once the account has 1,000 mailboxes | no | fallback to INBOX (section 3.8) |
| Redirects per message | 4 | admin, 0 to 10 | extra redirects ignored (section 3.5); ManageSieve `MAXREDIRECTS`, JMAP `maxNumberRedirects` |
| Redirect copies per account per day | 100 | admin and per domain, 0 to 10,000 | ignored, keep (section 3.5) |
| Automatic replies per account per day | 1,000 | no | not sent (section 3.6) |
| `vacation :days` | 1 to 30, default 7 | no | clamped (RFC 5230 §4.1) |
| `vacation :seconds` | 3,600 to 2,592,000; 0 is raised to 3,600 | no | clamped (RFC 6131 §2) |
| Reply records per account | 10,000, oldest dropped (RFC 5230 §4.2 asks for at least 1,000) | no | — |
| `Delivered-To` fields on a message we redirect | 10 | no | loop (section 3.5) |
| Run on a folder | one queued or running job per account; 50,000 messages | no | JMAP `overQuota`; job stops with `error: "too_many_messages"` |
| ManageSieve line outside literals; idle | 8 KiB; 60 s before login, 30 min after (RFC 5804 §1.2) | no | `BYE` |

A step is one test evaluated, one key compared against one value, one
action or one variable expansion. 100,000 steps is far beyond any script
the rule editor writes (a 200-rule script with ten keys per rule needs
about 4,000) and is meant to finish in a few milliseconds
**(unverified; package A measures it)**. Counting steps instead of time
keeps results identical on every node and in tests.

### 2.6 Deleting an account or a domain

`ops::delete_account` gains, in its table list (before `mailbox`):
`sieve_run`, `sieve_vacation_sent`, `sieve_counter`, `vacation_response`,
`sieve_account`, `sieve_script`, deleted `WHERE account_id = $1`. Queue
rows already written for redirects and replies are handled as today's
outbound rows of a deleted account (they are deleted with
`queue_message`). Deleting a domain deletes its `sieve_domain_settings`
row in the same transaction.

### 2.7 Multi-node safety

- All state is in PostgreSQL. In memory there is only a derived cache of
  compiled scripts per node, keyed by `(account id, script id, modseq)`
  (at most 1,000 entries, least recently used out); a change on another
  node gives a new modseq, so a stale entry is never used.
- Script writes reserve from `change_seq`, taking the account row lock:
  activation, the one-active rule, the per-account count and name
  uniqueness are all checked inside that transaction (the partial unique
  index backs it).
- **Each recipient's delivery is one transaction** (section 3.3): the
  email rows, the outbound queue rows for its redirects and its automatic
  reply, the reply-record claim and the daily counters. A crash leaves
  either all of them or none.
- **Reply records are claimed atomically.** Two nodes delivering two
  messages from the same sender at the same moment both run:

  ```sql
  INSERT INTO sieve_vacation_sent (account_id, tracking_key, recipient, sent_at, expires_at)
  VALUES ($1, $2, $3, $4, $5)
  ON CONFLICT (account_id, tracking_key, recipient) DO UPDATE
     SET sent_at = EXCLUDED.sent_at, expires_at = EXCLUDED.expires_at
     WHERE sieve_vacation_sent.expires_at <= $4
  RETURNING 1
  ```

  Only one gets a row back, and only that one queues a reply.
- **Daily counters** use the same pattern with the cap in the `WHERE`
  (`redirects + $n <= $cap`); no row back means the cap is reached.
- Settings: nodes re-read `sieve_settings.revision` every 30 seconds and on
  a bus notice (channel `SIEVE_CHANNEL`, as `ANTISPAM_CHANNEL`), so an
  admin change reaches every node within a minute.
- Runs and purges are leased: runs per row (`lease_owner`,
  `lease_expires_at`, `FOR UPDATE SKIP LOCKED`, as the calendar queues),
  the hourly purge through `job_lease` name `sieve-purge`.

---

## 3. Domain API

| Crate | Role | Depends on |
|---|---|---|
| `rp-sieve` (new) | Sieve language: lexer, parser, checker, interpreter, diagnostics, the marker check. No I/O | `jiff` |
| `rp-mail` (module `sieve/`, new) | Scripts, settings, out of office, delivery plans and their execution, runs, purges. The only API that reads or changes any of it | `rp-sieve`, `rp-store`, `rp-mime`, existing |
| `rp-managesieve` (new) | ManageSieve server. Calls only `rp-mail` | `rp-mail`, `rp-net`, `rp-identity` |
| `rp-jmap` (new modules) | `SieveScript/*`, `VacationResponse/*`, `SieveRun/*` | `rp-mail` |

**`rp-managesieve` is a crate beyond the fixed allocation** (which names
only `rp-sieve` for this feature). It cannot live in `rp-sieve`, which must
stay free of I/O because `rp-mail` depends on it (a protocol crate there
would make a cycle), and every protocol has its own crate. No other design
uses the name.

The store gets a third trait, so filter code does not touch the mail
trait:

```rust
// rp-store/src/sieve.rs — implemented by rp-store-postgres/src/sieve.rs.
#[async_trait]
pub trait SieveStore: Send + Sync + 'static { /* one method per operation below */ }
```

Only `rp-mail` may call it.

### 3.1 `rp-sieve` (the contract between packages A and B)

```rust
/// A set of extensions, as a bit set. `Extensions::ALL` is section 2.2.
#[derive(Clone, Copy)] pub struct Extensions(u32);
impl Extensions {
    pub const ALL: Extensions;
    pub fn names(self) -> Vec<&'static str>;          // capability strings, section 2.2 order
    pub fn without(self, name: &str) -> Extensions;   // policy: e.g. no "vacation"
}

pub struct CompileLimits { pub max_bytes: usize, pub max_depth: u32, pub max_nodes: u32,
                           pub max_string: usize, pub max_variables: u32,
                           /// Only for warnings: redirects beyond this are reported.
                           pub max_redirects: u32 }
impl CompileLimits { pub const DEFAULT: CompileLimits; }  // section 2.5

/// Line and column are 1-based; column counts Unicode scalar values.
pub struct Diagnostic { pub line: u32, pub column: u32, pub code: Code, pub message: String }
pub enum Code {
    Syntax, UnterminatedString, UnterminatedComment, BadEncodedCharacter,
    UnknownCommand, UnknownTest, UnknownTag, UnknownComparator,
    MissingRequire,          // used an extension without `require`
    UnsupportedExtension,    // `require` of something not in Extensions
    BadArgument,             // wrong count, type or combination of arguments
    MisplacedCommand,        // `require` after other commands, `elsif` without `if`
    IncompatibleArguments,   // `:days` with `:seconds`, `:mailboxid` with `:specialuse`
    TooLarge, TooDeep, TooManyNodes, TooManyVariables,
    // Warnings only:
    RedirectLimit, VacationClamped, UnknownMailbox,
}
pub struct Compiled { /* AST plus flags; Send + Sync; cheap to share in an Arc */ }
pub struct Checked { pub script: Compiled, pub warnings: Vec<Diagnostic> }
/// Errors come sorted by position; at most 10 are returned.
pub fn compile(text: &str, extensions: Extensions, limits: &CompileLimits)
    -> Result<Checked, Vec<Diagnostic>>;
impl Compiled {
    pub fn requires(&self, name: &str) -> bool;       // e.g. "spamtest" (section 3.4)
    /// Literal fileinto targets, for the UnknownMailbox warning.
    pub fn literal_mailboxes(&self) -> Vec<String>;
}

/// What the interpreter may ask about the message. rp-mail implements it
/// over rp-mime; tests implement it over a map.
pub trait Message {
    /// Header field values in order, unfolded, RFC 2047-decoded, top level.
    fn header(&self, name: &str) -> Vec<String>;
    /// Addresses in a header field (any field the script names).
    fn addresses(&self, name: &str) -> Vec<Address>;   // Address { local, domain, display }
    fn size(&self) -> u64;
    /// RFC 5173 transforms; `types` is the :content list.
    fn body(&self, transform: BodyTransform, types: &[String], cap: usize) -> Vec<String>;
    fn has_attachment(&self) -> bool;
}
/// What the interpreter may ask about the account's mailboxes.
pub trait Mailboxes {
    fn exists(&self, path: &str) -> bool;
    fn id_exists(&self, id: &str) -> bool;
    fn special_use_exists(&self, mailbox: Option<&str>, attributes: &[String]) -> bool;
}
pub struct Envelope<'a> { pub from: &'a str, pub to: &'a str }
pub struct Spam { pub value: u8, pub text: String }   // "7 score=8.1 required=5.0"
pub struct Context<'a> {
    pub message: &'a dyn Message,
    pub mailboxes: &'a dyn Mailboxes,
    pub envelope: Option<Envelope<'a>>,     // None when running on stored mail
    pub spam: Option<Spam>,                 // None: spamtest answers "0"
    pub now: jiff::Timestamp,
    pub zone: jiff::tz::TimeZone,           // for date/currentdate without :zone
    pub max_steps: u64,
    pub max_actions: u32,
}

pub struct Outcome {
    pub actions: Vec<Action>,               // in script order, duplicates merged (RFC 5228 §2.10.3)
    /// Some(flags) when the implicit keep was not cancelled.
    pub implicit_keep: Option<Vec<String>>,
    pub error: Option<RuntimeError>,        // then actions is empty and implicit_keep is Some
    pub steps: u64,
}
pub enum Action {
    Keep { flags: Vec<String> },
    FileInto { mailbox: String, mailbox_id: Option<String>, special_use: Option<String>,
               create: bool, copy: bool, flags: Vec<String> },
    Redirect { address: String, copy: bool },
    Discard,
    Reject { reason: String, extended: bool },     // extended: ereject
    Vacation(VacationAction),
}
pub struct VacationAction {
    pub interval_seconds: u64,              // already clamped
    pub subject: Option<String>, pub from: Option<String>,
    pub addresses: Vec<String>, pub mime: bool, pub reason: String,
    /// RFC 5230 §4.2: from :handle, or from the unexpanded parameters,
    /// each length-prefixed, then SHA-256.
    pub identity: [u8; 32],
}
pub struct RuntimeError { pub line: u32, pub column: u32, pub code: RuntimeCode, pub message: String }
pub enum RuntimeCode { Budget, TooManyActions, IncompatibleActions, BadAddress,
                       BadMailboxName, DuplicateVacation, Loop /* set by rp-mail */ }

pub fn run(script: &Compiled, ctx: &Context<'_>) -> Outcome;

pub mod marker {
    /// True when the first two lines are a valid v1 marker whose hash
    /// matches the rest (section 5.7).
    pub fn is_generated(text: &str) -> bool;
}
```

Rules `run` applies on its own (the language, not policy): `reject` with
`vacation`, two `vacation`s, or `reject` with `keep`/`fileinto`/`redirect`
(RFC 5429 §2.4 does not recommend allowing it; we refuse it) are runtime
errors `IncompatibleActions`; `discard` is compatible with everything;
flags are validated and normalised (RFC 5232 §2: empty and invalid flags
dropped, case folded); `fileinto` to the same mailbox twice is one action
with the last flags (RFC 5232 §3).

**Runtime errors are atomic.** `run` has no side effects, so an error
discards every action and returns only the implicit keep. Nothing a failed
script asked for happens (RFC 5228 §2.10.6 allows this, and it is easier to
explain than partial results).

**Settled during implementation (package A).** The API above holds as
written; these additions and decisions were made in `crates/rp-sieve`:

- *Additions (nothing above changed shape).* `Extensions::NONE` and
  `Extensions::contains(name)`; `Code::as_str()` (the snake-case codes of
  section 5.6) and `Code::is_warning()`; `RuntimeCode::as_str()`;
  `Display` for `Diagnostic` and `RuntimeError` giving `line L, column C:
  message`; `Code::NotAllowedInRun` (section 5.6 lists it, the enum above
  did not) and `compile_run(text, extensions, limits)`, which is
  `compile` plus `not_allowed_in_run` for `redirect`, `vacation`,
  `reject`, `ereject` and `fileinto :create` (section 3.10);
  `Compiled::required()` and `Compiled::mailbox_warnings(&dyn Mailboxes)
  -> Vec<Diagnostic>`, which gives the `UnknownMailbox` warnings with
  their positions (`literal_mailboxes()` alone has none); `Address {
  local, domain, display: Option<String> }` and `pub fn
  parse_addresses(&str) -> Vec<Address>`, a lenient RFC 5322
  address-list reader that B may use for `Message::addresses`;
  `Message::addresses_by_field(name) -> Vec<Vec<Address>>`, a provided
  method (default: `header` read with `parse_addresses`) used only by
  `address :index`; `BodyTransform { Raw, Content, Text }`; constants
  `DEFAULT_MAX_STEPS` (100,000), `DEFAULT_MAX_ACTIONS` (64), `BODY_CAP`
  (1 MiB). Public types derive `Debug`, `Clone`, `PartialEq`, `Eq` where
  they can.
- `Extensions::without("vacation")` also removes `vacation-seconds`,
  which implies it (RFC 6131 §2).
- `rp-sieve` depends on `sha2` (already in the workspace) besides
  `jiff`, for the vacation identity and the marker hash.
- *Steps.* Besides the steps of section 2.5, comparing a value costs one
  more step per 16 KiB of the value, and `:matches` one per 4,096
  matcher iterations, so a large body or a pathological wildcard is
  bounded by the same budget. A 1 MiB body compared with one key costs
  65 steps.
- *Outcome of an error*: `implicit_keep` is `Some(vec![])` (no flags:
  nothing the script asked for happens, its flags included).
- `:matches` treats `?` as one octet (RFC 5228 §2.7.1 for both built-in
  comparators); captured text that splits a UTF-8 character becomes
  U+FFFD. Wildcards match as little as possible, leftmost first.
- Match variables `${0}` to `${9}`; `${10}` and above, and any
  namespaced reference (`${a.b}`), are `bad_argument` at compile time
  (RFC 5229 §3, §6). Variable values are cut at 4,096 bytes and expanded
  strings at 64 KiB. `max_variables` counts distinct names assigned by
  `set` and by `setflag`/`addflag`/`removeflag` with a variable.
- `address` works on any header field the script names (the `Message`
  trait parses any field), not only a fixed list.
- `Action::Redirect.address` and `VacationAction.from` are the bare
  addr-spec (a display name is dropped); `VacationAction.addresses`
  likewise when an entry parses. A constant invalid address is a compile
  error, one built from variables the runtime error `BadAddress`.
- Mailbox names: empty names, control characters and empty `/`
  components are invalid (`bad_argument` when constant, `BadMailboxName`
  at runtime). Duplicate `fileinto` actions are merged when mailbox,
  `:mailboxid` and `:specialuse` are equal (exact); redirects when the
  addresses are equal ignoring ASCII case.
- Flags: system flags come out in canonical case (`\Seen`, `\Answered`,
  `\Flagged`, `\Deleted`, `\Draft`), keywords lower-cased; `\Recent`,
  other backslash names and invalid atoms are dropped.
- Vacation identity: with `:handle`, the *expanded* handle; otherwise
  the unexpanded `:subject`, `:from`, `:mime` and reason. `:days 0` is
  raised to 1 (with a `vacation_clamped` warning).
- `allof`/`anyof` need their parentheses; `require` accepts
  `comparator-i;octet` and `comparator-i;ascii-casemap` as no-ops; a bare
  LF is accepted as a line end and multi-line strings always contain
  CRLF.
- The ManageSieve example in section 4.1 said column 38; the `filein`
  there is at column 37, and the example now says so.
- `Spam.text` may be the whole normalized result ("7 score=8.1
  required=5.0") or only the text after the number; the number is put in
  front when it is missing. `spamtest :count` is 1 when `spam` is `Some`
  with a value above 0, else 0.
- `date` reads the whole field or the part after its last `;`
  (`Received`), with the obsolete RFC 2822 forms (two-digit years, named
  US zones, military letters as `-0000`); `julian` is the Modified Julian
  Day; a second of 60 is accepted.
- `tests/webmail/*.sieve` were written by package A from the table of
  section 5.7 (one fixture per rule shape plus combinations, marker and
  hash included, `require` names sorted alphabetically, as in the
  example). Package D's generator output should replace them byte for
  byte when its tests exist; the test compiles every file there and
  checks the marker, whatever the names.
- *Measured (risk 9).* The 200-rule script of `tests/corpus.rs` (every
  rule a three-test `allof` with a body test, plus 100 standalone body
  tests) on a 1 MiB message: 7,500 steps and about 6 ms per run in a
  release build on the development machine (Apple silicon), the body
  view being a plain string. 100 recipients would be about 0.6 s plus
  rp-mail's body decoding.

### 3.2 `rp-mail` sieve module

```rust
pub struct ScriptMeta { pub id: ScriptId, pub name: String, pub size: u64, pub is_active: bool,
                        pub modseq: Seq, pub created_at: i64, pub updated_at: i64,
                        pub generated: bool, pub error_count: u64,
                        pub last_error: Option<String>, pub last_error_at: Option<i64> }
pub struct Script { pub meta: ScriptMeta, pub content: String }

/// The effective policy for one account: server values, then the
/// domain's overrides, then the account's suspension.
pub struct FilterPolicy { pub enabled: bool, pub managesieve: bool, pub max_script_bytes: u64,
                          pub max_scripts: u32, pub redirect: RedirectPolicy /* Any | Local | Off */,
                          pub max_redirects_per_message: u32, pub max_redirects_per_day: u32,
                          pub vacation: bool, pub suspended: Option<Suspension>,
                          pub extensions: rp_sieve::Extensions }

pub enum ScriptRefusal { NameTaken { existing: ScriptId }, InvalidName, TooLarge, TooManyScripts,
                         Invalid(Vec<rp_sieve::Diagnostic>), IsActive, NotFound,
                         Disabled /* filters off for this account */ }

impl Mail {
    // --- scripts (JMAP and ManageSieve) ---------------------------------
    pub async fn filter_policy(&self, account: &Account) -> Result<FilterPolicy>;
    pub async fn scripts(&self, account: &Account) -> Result<Vec<ScriptMeta>>;
    pub async fn script(&self, account: &Account, id: ScriptId) -> Result<Script>;
    pub async fn script_by_name(&self, account: &Account, name: &str) -> Result<Option<Script>>;
    /// Creates (id None) or replaces content and/or name. Checks before
    /// writing; returns the warnings. `activate` makes it the active
    /// script in the same transaction.
    pub async fn put_script(&self, account: &Account, put: PutScript)
        -> Result<Result<(ScriptMeta, Vec<rp_sieve::Diagnostic>), ScriptRefusal>>;
    // PutScript { id: Option<ScriptId>, name: Option<String>, content: Option<String>, activate: bool }
    pub async fn rename_script(&self, account: &Account, id: ScriptId, name: &str)
        -> Result<Result<ScriptMeta, ScriptRefusal>>;
    pub async fn delete_script(&self, account: &Account, id: ScriptId) -> Result<Result<(), ScriptRefusal>>;
    /// None deactivates whatever is active (ManageSieve SETACTIVE "").
    pub async fn activate_script(&self, account: &Account, id: Option<ScriptId>)
        -> Result<Result<(), ScriptRefusal>>;
    /// CHECKSCRIPT and SieveScript/validate: no write, no quota check.
    pub async fn check_script(&self, account: &Account, content: &str)
        -> Result<Result<Vec<rp_sieve::Diagnostic>, Vec<rp_sieve::Diagnostic>>>;
    /// HAVESPACE.
    pub async fn script_space(&self, account: &Account, name: &str, size: u64)
        -> Result<Result<(), ScriptRefusal>>;

    // --- out of office ---------------------------------------------------
    pub async fn vacation_response(&self, account: &Account) -> Result<VacationResponse>;
    pub async fn set_vacation_response(&self, account: &Account, change: VacationChange)
        -> Result<Result<VacationResponse, VacationRefusal>>;

    // --- delivery (called by rp-smtp and rp-queue) ----------------------
    /// Reads only. Runs out of office and the active script for one
    /// recipient and returns what delivery will do.
    pub async fn plan_delivery(&self, account: &Account, inbound: &Inbound<'_>) -> Result<DeliveryPlan>;
    /// One transaction: emails, queue rows, reply claim, counters. Then
    /// publishes and traces. Mailboxes for `:create` are created first.
    pub async fn execute_delivery(&self, account: &Account, inbound: &Inbound<'_>,
                                  plan: DeliveryPlan) -> Result<DeliveryOutcome>;
    /// plan + execute, for callers with one recipient at a time (rp-queue).
    pub async fn deliver_inbound(&self, account: &Account, inbound: &Inbound<'_>)
        -> Result<DeliveryOutcome>;

    // --- runs (section 3.10) --------------------------------------------
    pub async fn start_run(&self, account: &Account, mailbox: MailboxId, name: &str,
                           script: &str) -> Result<Result<RunMeta, RunRefusal>>;
    pub async fn runs(&self, account: &Account) -> Result<Vec<RunMeta>>;
    pub async fn cancel_run(&self, account: &Account, id: RunId) -> Result<bool>;
    pub async fn run_sieve_jobs(&self, node: &str) -> Result<usize>;   // scheduler role
    pub async fn purge_sieve(&self, node: &str, now: i64) -> Result<u64>;   // hourly, job_lease

    // --- admin (rp-admin-api) -------------------------------------------
    pub async fn sieve_settings(&self) -> Result<SieveSettings>;
    pub async fn update_sieve_settings(&self, change: SieveSettingsChange) -> Result<SieveSettings>;
    pub async fn domain_sieve_settings(&self, domain: &str) -> Result<DomainSieveSettings>;
    pub async fn update_domain_sieve_settings(&self, domain: &str, change: DomainSieveChange)
        -> Result<DomainSieveSettings>;
    pub async fn suspend_filters(&self, actor: &Account, account: AccountId,
                                 reason: Option<String> /* None resumes */) -> Result<()>;
}

/// One delivery, as the caller knows it.
pub struct Inbound<'a> {
    pub raw: Arc<Vec<u8>>,                  // with our trace header fields already in front
    pub envelope_from: &'a str,             // "" for a bounce
    pub rcpt: &'a str,                      // the address this account was named by, lowercase
    pub source: InboundSource,              // Smtp | Local | Dsn
    pub verdict: Option<&'a SpamVerdict>,   // None: the filter did not run
    pub trace: Option<TraceId>,             // the message trace to add events to
}
pub struct SpamVerdict { pub junk: bool, pub spamtest: u8, pub spamtest_text: String,
                         /// SPF passed for the envelope domain or DMARC passed.
                         pub sender_verified: bool }

pub struct DeliveryPlan {
    pub targets: Vec<Target>,               // empty: nothing is stored
    pub redirects: Vec<String>,
    pub reply: Option<PlannedReply>,
    pub reject: Option<Reject>,             // Reject { reason, extended }
    pub notes: Vec<Note>,                   // for the trace: fallbacks, ignored actions, errors
    pub script: Option<(ScriptId, Seq)>,
    pub error: Option<rp_sieve::RuntimeError>,
}
pub struct Target { pub mailbox: TargetMailbox /* Id(MailboxId) | Create(String) */,
                    pub keywords: KeywordSet }
pub struct DeliveryOutcome { pub stored: Vec<Delivered>, pub discarded: bool,
                             pub rejected: Option<Reject>, pub queue_ids: Vec<QueueId> }
```

`rp-store`'s `NewEmail` becomes:

```rust
pub struct NewEmail {
    pub org_id: OrgId, pub account_id: AccountId,
    pub mailbox_id: MailboxId,
    /// More mailboxes for the same email (an email in several mailboxes
    /// is one email, as in JMAP). Usually empty.
    pub extra_mailboxes: Vec<MailboxId>,
    /// Keywords set in the same transaction (lowercase, JMAP syntax).
    pub keywords: KeywordSet,
    pub blob_hash: BlobHash, pub size: u64, pub internal_date: i64,
    pub sys_flags: i64, pub meta: String, pub imip: bool,
}
```

and `SieveStore::deliver_planned(NewDelivery { emails: Vec<NewEmail>,
outbound: Vec<NewQueuedMessage>, reply_claim: Option<ReplyClaim>,
counters: CounterIncrement })` writes it all in one transaction, reusing
`ops::deliver` and `ops::enqueue` on the same connection. If the reply
claim or a counter cap fails inside the transaction, that part is dropped
(the reply or the extra redirects are not queued) and the rest commits;
the outcome says so for the trace.

**Settled during implementation (package B).** The API above holds; these
are additions and decisions made in `rp-store`, `rp-store-postgres`,
`rp-mail` and the hooks:

- *Reaching the store.* `Store` gains `fn sieve(&self) -> &dyn SieveStore`
  (PostgreSQL returns itself), so `Mail::new(store, blobs)` and every
  existing constructor stay as they are. Only `rp_mail::sieve` calls it.
- *`NewEmail`.* The system flags of `keywords` are added to `sys_flags`;
  the store dedups `extra_mailboxes` and refuses more than 30 user
  keywords (`Refusal::TooManyKeywords`).
- *Script `modseq`* moves only when the content changes: a rename or an
  activation logs a `sieve_script` change but keeps the blob id
  `H<id>-<modseq>`. `SieveStore::sieve_scripts` returns content too (it
  decides `generated`).
- *Settings are not cached.* Each delivery reads the settings, the
  domain's overrides, the suspension, the active script and out of office
  in one `sieve_delivery_context` call, so an admin change applies at once
  on every node; there is no `SIEVE_CHANNEL` and no 30-second poll.
  `sieve_settings.revision` still grows with every change. Compiled
  scripts are cached as written (2.7).
- *Policy at delivery.* A stored script is compiled with every extension;
  policy applies to its actions (vacation off ignores `vacation`; redirect
  policy and limits as 3.5). A stored script that no longer compiles is
  ignored (logged, the trace says `skipped`).
- *Additions to the `Mail` API.* `script_state`, `vacation_state` and
  `run_state` (the JMAP states, from the `sieve_script`,
  `vacation_response` and `sieve_run` change kinds), `run(account, id)`,
  `user_filters(account)` for the admin view. `ScriptRefusal::Disabled`
  also covers a suspended account (every write is refused while
  suspended). `VacationResponse` has `reply_interval_days` and `modseq`;
  `VacationChange` uses `Option<Option<_>>` per property;
  `VacationRefusal` is `InvalidProperty(<JMAP property name>)` or
  `Disabled` (suspended, or out of office not allowed). The admin
  updates return `AdminResult` (their 422s); `suspend_filters` too, and
  `Some("")` pauses without a reason (`None` resumes).
- *Runs.* `RunRefusal` is `Invalid(diagnostics)` (with
  `not_allowed_in_run` from `rp_sieve::compile_run`), `TooLarge`,
  `InvalidName`, `UnknownMailbox`, `Busy`, `Disabled`; `RunMeta` carries
  `modseq`. `total` is the folder's count at the start (at most 50,000);
  `matched` counts messages the rule did anything to, flags included; a
  `fileinto` of the run's own folder only adds flags. A stored run script
  that no longer compiles ends `failed` with `error: "invalid_script"`.
- *Delivery types.* `Inbound.trace` is the queue id (`Option<String>`):
  the queue's local delivery adds its filter events to that outbound trace
  itself; inbound SMTP passes `DeliveryOutcome.trace` (a `FilterTrace`, a
  field added to the outcome) to `InboundTrace.filters`. `DeliveryPlan`
  gains `script_name`, `skipped`, `steps`, `redirect_fallback` (stored
  when the daily cap stops the redirects of a message nothing else keeps),
  `reply_declined`, `imip`, `redirect_from` and `error_count`.
  `NewDelivery` has `redirect_fallback`, `notices` and `script_error`;
  the error notice is stored right after, in its own transaction with its
  once-a-day claim (`store_sieve_notice`), so a crash in between loses
  only the notice. It says how many messages failed since the script last
  changed (the table has no count since the last notice).
- *Errors.* A loop is `RuntimeError { code: Loop, line: 0, column: 0 }`
  and shows as its message alone; a `:mime` reason that is not a MIME
  entity with an ASCII header is code `IncompatibleActions` (there is no
  closer `RuntimeCode`) with a message saying so; a `:create` of a name
  the server will not create is `BadMailboxName`, at line 0 as well, with
  the name escaped. All are atomic like any runtime error. `Delivered-To`
  naming the `rcpt` address counts as this account too.
- *Refusals.* The mixed-recipient DSN and MDN are built in
  `rp_mail::sieve` (`rp-queue` depends on `rp-mail`, so its `dsn` builder
  cannot be used) and queued with a null sender. A `reject` of a DSN
  (source `Dsn`) is a discard: nobody can be told.
- *Out of office* still answers when filters are off for the account but
  out of office is allowed; never while suspended.
- *Redirects* consume the per-account submission rate limiter; when it
  refuses, the message is kept with `redirect_limit`. The copy is checked
  first under the attachment policy of the address that received the
  message (docs/attachments.md rule 6), before the rate is taken; when
  that refuses it, it is kept with `redirect_attachment` (also when the
  rate is used up) and nothing of the rate is spent. Once the delivery's
  transaction is sent, the rate stays taken even if it fails or is
  cancelled; a copy the transaction did not write (the daily limit)
  gives it back. The copy is
  signed by the same code as submission (an extra DKIM signature of ours on top;
  the sender's stays as it was). With several targets the `Received`
  field says `for <multiple recipients>`.
- *`:create`* of an invalid path is a runtime error (section 3.8); one
  that fails otherwise (a race) delivers to the default destination with
  `create_limit`.
- *Traces.* A recipient with no active script gets a `sieve` event with
  `result: "skipped"` and `script: null`. In outbound traces the filter's
  `delivered` events carry `local: true`. Automatic replies are traced with
  `submitted.source: "autoreply"`, redirected copies and refusal notices
  with `"filter"`. When every recipient refuses, the `sieve` events come
  before the `rejected` one.
- *`rp-mime`.* `decoded_header_values` and `header_addresses` (any field
  as an address list through mail-parser's `parse_as`: risk 6 is
  answered yes); the RFC 8621 `Structure`/`Part` walk moved from
  `rp-jmap/src/body.rs` to `rp-mime`, with `has_attachment`.
- *The admin console's `listener`* comes from
  `rp_http::Config::managesieve_listen`; `main.rs` sets it from
  `[managesieve] listen` once package C's configuration is merged (not
  wired in this branch, so it reads `null` until then).
- *E2E.* `test_sieve_delivery` writes scripts, out of office and the run
  straight into the database until package C's ManageSieve and JMAP are
  merged into this branch.

### 3.3 Delivery: the hook point and the algorithm

**Hook point.** `rp_smtp::Session::finish_message`
(`crates/rp-smtp/src/lib.rs:496`), after the verdict is known and the trace
header fields are in front of the message (`with_trace_headers`, :551), at
the per-recipient loop (:557–571) that today calls `Mail::deliver` or
`Mail::deliver_junk`. That loop becomes two:

1. **Plan** every recipient: `plan_delivery(account, inbound)` with
   `rcpt` = `envelope.addresses[i]` (the address that account was first
   named by). Plans only read.
2. If **every** plan is a reject, answer `550 5.7.1 <reason>` (the reason
   of the first; section 3.7) and trace it; nothing is stored.
3. Else **execute** each plan in order with `execute_delivery`. The first
   error answers `451 4.3.0` as today, with the same accepted cost
   (earlier recipients may get a duplicate on retry).
4. Answer `250` as today.

The two other delivery paths call `deliver_inbound` (plan plus execute)
per recipient:

- `rp_queue::Queue::deliver_local` (`crates/rp-queue/src/lib.rs:534`),
  local submission, `source: Local`, `verdict: None`. A reject becomes that
  recipient's outcome `5.7.1` permanent failure, so the existing DSN logic
  tells the (local, authenticated) sender.
- The DSN notifier (`rp-queue` :482–515), `source: Dsn`, envelope sender
  `""`. Filters run (users file bounces), but nothing replies or
  redirects (null sender, section 3.5 and 3.6).

IMAP `APPEND` and JMAP draft creation do not run filters.

**`plan_delivery`, in order:**

1. Load the policy, the suspension, the active script (from the cache or
   the row; compiled), out of office, and a snapshot of the account's
   mailboxes and addresses. One round of reads.
2. The **default destination** is the INBOX, or for a junk verdict the
   mailbox with role `junk` (falling back to the INBOX, as
   `deliver_junk` does today), with `$junk` added.
3. No script runs when filters are off for the account, the account is
   suspended, or there is no active script: the plan is the default
   destination. Otherwise `rp_sieve::run` with: the message (a lazy
   `rp-mime` view; bodies are decoded only if a test asks), the envelope,
   `spam` from the verdict (section 3.4), `now`, the server's zone, and
   the limits of section 2.5.
4. A runtime error: the plan is the default destination plus an error
   note (section 3.8).
5. Map actions to the plan:
   - `keep` and the implicit keep go to the default destination.
   - `fileinto`: `:mailboxid` first if it names a mailbox of the account,
     else `:specialuse` (role), else the name (a full path, `/`
     separated; `INBOX` in any case is the INBOX), else `:create` (a
     `Create` target, within the limits), else the default destination
     with a `missing_mailbox` note.
   - Flags become keywords: `\Seen` → `$seen`, `\Flagged` → `$flagged`,
     `\Answered` → `$answered`, `\Draft` → `$draft`; `\Deleted` and
     `\Recent` are ignored (RFC 5232 §5 lets us); others are kept if they
     are valid JMAP keywords (RFC 8621 §4.1.1), lowercase, at most 30.
     `$junk` from the verdict is always added for a junk verdict.
   - Targets with the same keyword set are **one email in several
     mailboxes**; different keyword sets make separate emails (IMAP
     clients see separate messages either way).
   - The junk rules of section 3.4 apply.
   - `redirect`: section 3.5. `reject`/`ereject`: section 3.7.
     `discard`: no target from it.
6. Automatic reply: section 3.6.
7. `imip` is set on the stored email when it has a calendar part and at
   least one target is not the `junk` or `trash` role mailbox. This
   replaces "INBOX only" in `docs/calendar.md` §6.5: an invitation a rule
   files into "Meetings" still reaches the iMIP worker.

**Execute** creates the `Create` mailboxes (through `create_mailbox_path`,
its own transaction, harmless if what follows fails), puts the blob once,
DKIM-signs the outbound copies (section 3.5, 3.6), then calls
`deliver_planned`, publishes the account, and writes the trace events
(section 3.9). A plan with no target and no reject is a discard: the
message is not stored for that recipient.

### 3.4 Spam verdict and the Junk folder

**`spamtest` value.** A new `rp_antispam::Verdict::spamtest(&self,
junk_threshold, reject_threshold) -> (u8, String)`:

| Verdict | Value |
|---|---|
| Filter did not run (`verdict: None`: filter disabled, local submission, DSN) | 0 |
| `accept` because an allow entry matched | 1 |
| `accept` | `1 + floor(4 × score / junk_threshold)`, kept within 1–5 |
| `junk` by score | `6 + floor(4 × (score − junk) / (reject − junk))`, kept within 6–9 |
| `junk` for another reason (DMARC quarantine, a blocklist or block entry with action junk) | 10 |

So **value ≥ 6 exactly when the verdict was junk**. The text after the
number is `score=<s> required=<junk threshold>`, as in `X-Spam-Status`.
Scripts must not trust `X-Spam-Status` headers: the inbound path does not
remove ones the sender wrote; `spamtest` is the trustworthy test.

**Junk handling.** Filters run on junk mail too, so users can discard it
or file it themselves. What a script may do with it depends on whether the
script asked about spam:

| For a junk verdict | Script without `require "spamtest"` (every rule set without a spam condition) | Script with `require "spamtest"` |
|---|---|---|
| `keep`, implicit keep | Junk folder | Junk folder |
| `fileinto` a folder | **Junk folder instead** (note `junk_kept`) | That folder (still with `$junk`) |
| `fileinto` the trash role mailbox, `discard` | Honoured | Honoured |
| `redirect` | **Never** (note `redirect_junk`); does not cancel the keep | **Never** |
| Automatic reply | **Never** | **Never** |
| `ereject`/`reject` | Protocol-level only (no DSN, no MDN) | The same |
| Flags | Honoured | Honoured |

The reason: a rule like "subject contains invoice → move to Finance"
written for real invoices must not pull phishing out of Junk, and
forwarding or answering spam hurts the server's reputation. A script that
tests `spamtest` has said how it wants spam handled, so it is trusted with
folders. The rule editor tells the user this (section 7.3).

### 3.5 Redirect

- **Policy.** `redirect: off` ignores every redirect; `local` ignores
  redirects to addresses that are not local recipients; `any` allows all.
  Ignored redirects never cancel the implicit keep (RFC 5228 §4.2), so a
  script whose only action was an ignored `redirect` keeps the message.
- **Limits.** Redirects beyond `max_redirects_per_message` (counted after
  merging duplicates) are ignored with a note; ManageSieve answers
  `OK (WARNINGS)` at upload when a script has more literal redirects than
  that. The daily cap is checked in the delivery transaction (section 2.7);
  over it, all of this message's redirects are ignored and the message is
  kept.
- **Never** for a junk verdict, a null envelope sender (`source: Dsn` or
  `envelope_from` empty; RFC 5228 §4.2 would require a null sender on the
  copy, and redirecting bounces is how loops start), or a suspended
  account.
- **Loop control.** The redirected copy carries a new `Delivered-To:
  <rcpt>` field at the top. Before redirecting, the plan looks at the
  message's `Delivered-To` fields: if one names any address of this
  account, or there are already 10, the redirect is a runtime error
  `Loop` (RFC 5228 §4.2: "If an implementation detects a loop, it causes
  an error"), so the message is kept and the error recorded. We use
  `Delivered-To` rather than a header of our own because other MTAs check
  the same field, so a loop through an outside forwarder is caught on
  either side. Stored copies get no `Delivered-To`.
- **The copy.** The stored bytes minus our leading `Return-Path` field,
  plus at the top `Delivered-To: <rcpt>` and `Received: by <hostname>
  (RustPost filter) for <target>; <date>` (RFC 5228 §4.2: the count of
  `Received` fields must grow). Nothing else changes, so the sender's DKIM
  signature still verifies and DMARC can pass at the destination through
  it **(unverified against Gmail and Outlook.com)**. One queue message
  carries all of a message's redirect targets.
- **Envelope sender: the recipient's own address** (the `rcpt` address if
  it belongs to the account, else its primary address). Bounces of a
  forwarded message then come back to the user instead of to a possibly
  forged original sender, and SPF passes for our domain at the
  destination without SRS. DKIM: the existing `dkim_sign` signs for the
  author's domain if it is local, else the envelope sender's domain, which
  is ours. ARC is later.
- It goes through `Mail::submit_from` with a new `SubmitOrigin::Filter`
  (same per-account rate limiter, same queue, same trace), except that
  the queue row is written in the delivery transaction.
- Every redirect is logged (`tracing` info with account and target) and
  traced (RFC 5228 §10 asks for it).

### 3.6 Automatic replies: out of office and `vacation`

**Decision: out of office is the JMAP `VacationResponse` object, stored in
its own table and run by the server after the user's script; it is not a
Sieve script.** Reasons: it keeps working whatever script is active (a
user who uploads a script from Thunderbird does not lose it, and the
webmail never has to edit a hand-written script to switch it on); it
avoids the RFC 9661 §4 rules for a vacation script among the user's
scripts (it would have to be activatable, which with one active script
would switch the user's filters off); and the webmail gets the standard
RFC 8621 object. Both sources use the same responder code, the same reply
records and the same limits.

**When the responder runs** (in `plan_delivery`, after the script):

- Out of office replies when it is enabled, `now` is within `[fromDate,
  toDate)`, vacation is allowed by policy, and **the script did not
  already run `vacation`** for this message (one automatic reply per
  message at most). A script's `vacation` action replies on its own terms
  (`:days`, `:handle`, `:addresses`, `:from`, `:mime`).
- Either source, a reply is queued only when **all** of these hold, else
  the trace says why (code in brackets):
  1. The message is stored somewhere (not discarded, not rejected)
     [`not_stored`] and the verdict is not junk [`spam`].
  2. The envelope sender is not empty [`null_sender`] (RFC 3834 §2) and
     is not an address of this account [`own_address`].
  3. No `Auto-Submitted` field with a value other than `no`
     [`auto_submitted`] (RFC 3834 §2, RFC 5230 §4.6).
  4. None of `List-Id`, `List-Help`, `List-Subscribe`,
     `List-Unsubscribe`, `List-Post`, `List-Owner`, `List-Archive`
     [`list`]; no `Precedence: bulk`, `list` or `junk` [`bulk`].
  5. The sender's local part is not `mailer-daemon`, `listserv`,
     `majordomo`, `noreply`, `no-reply`, `do-not-reply`, `donotreply`,
     and does not start with `owner-` or end with `-request`
     [`automated_sender`] (RFC 5230 §4.6's list plus the common no-reply
     names; `postmaster` is left out on purpose, people read it).
  6. One of the account's addresses (all its addresses, the `rcpt`
     address, and `:addresses`) is in `To`, `Cc`, `Bcc`, `Resent-To`,
     `Resent-Cc` or `Resent-Bcc` [`not_addressed`] (RFC 5230 §4.5).
  7. The reply-record claim succeeds [`recent`] and the daily reply cap
     is not reached [`limit`].
  8. The reply, as queued, carries nothing the attachment policy of its
     `From` address's domain refuses [`attachment`] (docs/attachments.md
     rule 6; a `:mime` reply can carry anything).
- **Response identity** (the tracking key): for out of office,
  `SHA-256("vr" ‖ modseq of the VacationResponse)`, so any change to it
  starts a new period (RFC 5230 §4.2 allows a reset when the response
  changes); for a script, `SHA-256("script" ‖ script id ‖
  VacationAction.identity)`, so editing other parts of the script does not
  re-answer people. Interval: `interval_days` × 86,400, or the action's.
- **The reply** (RFC 5230 §5, RFC 3834 §3): `MAIL FROM:<>`, one recipient,
  the envelope sender (never `Reply-To` or `From`); `From`: the `rcpt`
  address if it is the account's, else its primary address, with the
  account's display name (a script's `:from` is used only if it is one of
  the account's addresses; else it is ignored, RFC 5230 §4.3); `To`: the
  sender; `Subject`: the configured subject, or `Auto: ` plus the
  original subject, or `Automated reply` when there is none, RFC
  2047-encoded when not ASCII; `In-Reply-To` and `References` from the
  original's `Message-ID`; `Auto-Submitted: auto-replied`; `Date`;
  `Message-ID`; a `text/plain; charset=utf-8` body (`:mime` reasons are
  used as given when they parse as a MIME entity with ASCII-only headers,
  else a runtime error). Built with `rp_mime::build`, DKIM-signed for the
  `From` domain (aligned), queued with `SubmitOrigin::AutoReply` (which
  allows the null sender), its queue row written in the delivery
  transaction. A reply that cannot be delivered produces no DSN (null
  sender).
- Out of office text: subject up to 255 characters, body up to 16 KiB of
  plain text. HTML bodies are not in v1 (section 5.3): replies go to
  arbitrary senders, and plain text keeps them small and outside the HTML
  sanitizing path.

### 3.7 Reject and ereject

**Decision: both are allowed, and both refuse at the SMTP level whenever
the protocol lets us; a notice by mail is sent only to a verified sender.**
Sieve runs before we answer DATA, so a refusal costs no backscatter.

- **Every recipient refuses** (or there is one recipient): `550 5.7.1`
  plus the reason of the first recipient's plan, cut to 200 characters,
  CR/LF removed; a reason with non-ASCII characters is replaced by
  `message refused by the recipient's filter` (RFC 5429 §2.1.1: we offer
  no UTF-8 replies). This is RFC 5429's preferred form for both actions.
- **Some recipients refuse, others accept** (SMTP cannot refuse per
  recipient after DATA): the others get the message and `250`; for the
  refusing ones RFC 5429 §2.1.2 asks for a DSN (`ereject`) and §2.2 for an
  MDN (`reject`), not to an empty or forged sender. We send it **only when
  `sender_verified`** (SPF pass for the envelope domain, or DMARC pass)
  and the verdict is not junk: a DSN (`ereject`; the existing
  `rp-queue::dsn` builder, action `failed`, the reason in the diagnostic)
  or an MDN with disposition
  `automatic-action/MDN-sent-automatically; deleted` (`reject`), queued
  with a null sender. Otherwise it is dropped and logged (RFC 5429 §2.1:
  "SHOULD log instances when a non-delivery report is not sent").
- **Local submission** (`source: Local`): the recipient's queue outcome
  is a permanent failure `5.7.1 <reason>`; the existing DSN logic informs
  the local sender.
- `reject` is never upgraded to `ereject` (RFC 5429 §2.3); the only
  difference is the mixed-recipient notice above.

### 3.8 Errors, missing folders and notices

- **Runtime error** (budget, too many actions, incompatible actions, a
  loop, a bad address, an invalid `:mime` reason, a `:create` of a name
  the server will not create): the message goes to the default
  destination (implicit keep), nothing else of the script happens, and
  out of office still runs. The script row's `error_count`,
  `last_error` (`line 12, column 5: …`) and `last_error_at` are updated in
  the delivery transaction. RFC 5228 §2.10.6 says the user MUST be told:
  at most **once per 24 hours per script** (`last_notice_at`), a notice
  email is stored in the user's INBOX: `From: Mail filter
  <postmaster@<domain>>`, `Subject: Your mail filter failed`,
  `Auto-Submitted: auto-generated`, saying which script, the error with
  its line, how many messages were affected since the last notice, and
  that they were kept in the Inbox (or Junk). English until `rp-i18n`.
  The webmail shows a banner from the same fields (section 7.2).
- **`fileinto` a folder that does not exist**, without `:create`: the
  message goes to the default destination (RFC 5228 §4.1 allows "an
  implementation-defined mailbox") with a `missing_mailbox` note in the
  trace. It is not an error and sends no notice: a deleted folder should
  not flood the user. ManageSieve and `SieveScript/validate` warn at upload
  about literal names that do not exist (`UnknownMailbox`). Folders are
  never created implicitly: a typo would create folders.
- **`:create`** creates the full path with parents, within the per-message
  and per-account limits; past them, the default destination with a note.
  A path the server will not create, because a level is too long or not
  Net-Unicode (docs/imap.md), is a runtime error found while planning,
  within the limits or past them, so
  the user is told: RFC 5490 3.2 says "Failure to create the specified
  mailbox is considered to be an error". It is not one for junk that stays
  in Junk, which creates nothing, nor when a folder made before the rule
  already has the name: that folder takes the message.
- **Suspended or disabled**: the default destination; the trace says
  `skipped` with the reason.

### 3.9 Trace events

The trace center (`crates/rp-mail/src/trace.rs`) records what filters did,
per recipient, in inbound traces and in the `local: true` part of outbound
traces. `InboundTrace` and the local-delivery outcome gain a
`filters: Vec<FilterTrace>` per recipient, which `trace_inbound` and the
queue turn into events. New and changed kinds (fields as in
`docs/admin-api.md`, absent when they do not apply):

| `kind` | Direction | Fields | Says |
|---|---|---|---|
| `sieve` (new) | both | `recipient`, `script` (name, null when none ran), `result` (`kept` \| `filed` \| `discarded` \| `rejected` \| `error` \| `skipped`), `mailboxes` (`[{ "path": "Work/Clients", "role": null }]`), `notes` (codes: `missing_mailbox`, `create_limit`, `junk_kept`, `redirect_policy`, `redirect_limit`, `redirect_attachment`, `redirect_daily_limit`, `redirect_junk`, `suspended`, `disabled`), `error` (`line 4, column 9: …` or null), `steps` | what the filter decided for that recipient |
| `redirected` (new) | both | `recipient`, `to` (addresses), `queueId` | copies queued; the copy has its own outbound trace with `submitted.source: "filter"` |
| `autoreply` (new) | both | `recipient`, `source` (`vacation_response` \| `script`), `to`, `sent` (bool), `reason` (the codes of section 3.6, null when sent), `queueId` | an automatic reply was or was not sent |
| `delivered` (changed) | inbound | `mailbox` is now the folder's role (`inbox`, `junk`, `trash`, `archive`, …) or `other`, plus new `path` | stored there; one event per target |
| `rejected` (changed) | inbound | new `reason` `sieve` with `stage: "data"` | every recipient's filter refused it |
| `dsn` (changed) | inbound | new for the mixed case of 3.7: `notice` `reject` or `ereject`, `to` | the notice went to the sender |

A recipient whose filter discarded or rejected the message (mixed case)
gets the delivery status **`discarded`** (new, with
`TRACE_DISCARDED`); the message's summary status is `discarded` only when
every recipient's is, else the rules of today apply (a stored copy counts
as `delivered`). Package B adds these to `docs/admin-api.md`.

### 3.10 Running a rule on existing mail

**Decision: in v1, as a server job for one rule at a time, with a
restricted action set.** It is what users expect after writing a rule
("apply to what is already in the Inbox"), and the interpreter is already
pure, so running it over stored messages costs a worker and a table, not a
second engine.

- The webmail sends the rule as a one-rule script (section 5.4). The
  server compiles it with the extensions minus `vacation`, `reject`,
  `ereject` and `redirect`; using them is `invalidSieve` with code
  `not_allowed_in_run`. `fileinto :create` is refused the same way.
- Context: no envelope (`envelope` tests are false), `spam: None`
  (`spamtest` is "0", so spam conditions never match; the dialog says so),
  `now` at the job's time.
- Meaning on a stored message in the job's folder: implicit keep or
  `keep` leaves it where it is with the flags added; `fileinto` moves it
  (the job's folder is replaced by the target); `fileinto :copy` adds the
  target folder; `discard` moves it to the trash role mailbox (never a
  permanent delete); flags are added (never removed, so a rule cannot
  unread mail by accident). Changes go through the existing mutation API
  (`move_messages`, `copy_messages`, `update_email`), so IMAP and JMAP see
  normal changes.
- The worker (`run_sieve_jobs`, in the scheduler role next to the calendar
  workers) leases one job, processes messages in UID order in batches of
  200, commits each batch with `cursor_uid`, `processed` and `matched`,
  checks for cancellation between batches, and renews its lease. A crash
  resumes after `cursor_uid`. Messages that arrive in the folder after the
  job started (UID above the highest at start) are not processed. A job
  over 50,000 messages stops with `error: "too_many_messages"` after
  50,000.
- Finished jobs are purged after 7 days.

---

## 4. Protocol surfaces

### 4.1 ManageSieve (RFC 5804)

**Listener.** New config section:

```toml
# ManageSieve, for Sieve add-ons and command line tools. STARTTLS on the
# same port; needs the [tls] section. Leave out listen to turn it off.
[managesieve]
listen = "0.0.0.0:4190"
# Allow PLAIN before STARTTLS. For tests on a closed network only.
allow_plaintext_auth = false
```

`ManageSieveConfig { listen: Option<String>, allow_plaintext_auth: bool }`
in `crates/rustpost/src/config.rs`, spawned in `serve()` like IMAP
(`rp_managesieve::serve(listener, mail, config)`). Transport is
`rp_net::Stream` with its `upgrade`; after STARTTLS, bytes the client
pipelined before the TLS handshake are refused as in IMAP. There is no
implicit-TLS port (none is registered). The admin switch `managesieve:
false` (section 6) keeps the listener but answers every new connection
with `BYE "ManageSieve is turned off on this server"`; for one domain
switched off, login answers `NO "Mail filters are turned off for your
account"` after the password is checked.

**Greeting and capabilities** (RFC 5804 §1.7), sent on connect, after
STARTTLS, and by `CAPABILITY`:

```
"IMPLEMENTATION" "RustPost"
"SASL" ""
"SIEVE" "fileinto reject ereject envelope encoded-character imap4flags copy body variables vacation vacation-seconds relational comparator-i;ascii-numeric subaddress date index mailbox mailboxid special-use spamtest vnd.rustpost.attachment"
"STARTTLS"
"MAXREDIRECTS" "4"
"VERSION" "1.0"
OK "RustPost ManageSieve ready"
```

- `SASL` is `""` before TLS (or `"PLAIN"` with `allow_plaintext_auth`)
  and `"PLAIN"` after; `STARTTLS` only before TLS. Before login the
  `SIEVE` list is the server's; after login it is the account's (the same
  list minus `vacation` and `vacation-seconds` when its policy does not
  allow vacation). `MAXREDIRECTS` is the effective
  per-message limit, `0` when redirect is `off`. After login,
  `"OWNER" "<login>"` is added (it MUST NOT be sent before, §1.7).
  `IMPLEMENTATION` carries no version number. `NOTIFY`, `LANGUAGE` and
  `UNAUTHENTICATE` are not offered.
- **SCRAM-SHA-1 is not offered**, though RFC 5804 §2.1 says MUST:
  passwords are stored as Argon2 hashes, from which SCRAM cannot be
  served. PLAIN over TLS is what the clients in the matrix use
  **(unverified)**. App passwords with a `managesieve` scope arrive with
  SSO (plan M6).

**Authentication.** `AUTHENTICATE "PLAIN"` with an initial response, or
without one and then the server's `""` continuation and the client's
base64 string; `"*"` cancels (`NO`). The SASL PLAIN message is decoded by
a new shared `rp_identity::sasl::plain(base64) -> Result<Plain {
authzid, authcid, password }>` (the same decoding SMTP and IMAP do today
in two places; they may move to it later). A non-empty `authzid`
different from `authcid` is refused (no proxy login). The credentials go
to `Mail::authenticate(login, password)`, the single password check
(Argon2 via `rp_identity::verify_password`), so disabled accounts, and
later app passwords, behave as in IMAP. Three failures in a session:
`BYE`. No SASL security layer is negotiated, so capabilities are not
re-sent after login (§2.1). Plain-text login before STARTTLS is refused
with `NO (ENCRYPT-NEEDED) "Use STARTTLS first"`.

**Commands** after login (strings are quoted or literals; client literals
are `{N+}`, and `{N}` is accepted too without a continuation):

| Command | Answer |
|---|---|
| `CAPABILITY` | the list, `OK` |
| `HAVESPACE <name> <size>` | `OK`; `NO (QUOTA/MAXSIZE) "Scripts can be at most 65536 bytes"`; `NO (QUOTA/MAXSCRIPTS) "At most 20 scripts"` (only when the name is new); `NO "Invalid script name"` |
| `PUTSCRIPT <name> <content>` | `OK`, or `OK (WARNINGS) "<warnings>"`; `NO "<errors>"` (below) and nothing stored; the quota codes as for `HAVESPACE`; an empty script is `NO "A script cannot be empty"`. Replacing the active script keeps it active |
| `LISTSCRIPTS` | one line per script, `"name"` or `"name" ACTIVE`, then `OK` |
| `SETACTIVE <name>` | `OK`; `""` deactivates (and is `OK` with nothing active); `NO (NONEXISTENT)` |
| `GETSCRIPT <name>` | the content as a literal `{N}`, then `OK`; `NO (NONEXISTENT)` |
| `DELETESCRIPT <name>` | `OK`; `NO (ACTIVE) "You may not delete an active script"`; `NO (NONEXISTENT)` |
| `RENAMESCRIPT <old> <new>` | `OK` (the active script stays active); `NO (NONEXISTENT)`; `NO (ALREADYEXISTS)` |
| `CHECKSCRIPT <content>` | `OK`, `OK (WARNINGS) "…"`, or `NO "<errors>"`; never a quota check (§2.12) |
| `NOOP [tag]` | `OK (TAG {N}…) "Done"` when a tag is given, else `OK` |
| `LOGOUT` | `OK`, then close |
| `STARTTLS`, `AUTHENTICATE` after login | `NO` |

Before login only `CAPABILITY`, `STARTTLS`, `AUTHENTICATE`, `NOOP` and
`LOGOUT` work; others are `NO "Authenticate first"`. A server error
answers `NO (TRYLATER) "Try again later"`. Every command that changes a
script goes through `rp-mail` and moves the account's JMAP state, so the
webmail sees ManageSieve changes on its next refresh.

**Diagnostics in `NO` and `WARNINGS`** (RFC 5804 asks for a human-readable
text that SHOULD carry the line number; nothing machine-readable is
standard). Each diagnostic is one line:

```
line <L>, column <C>: <message>
```

One diagnostic is sent as a quoted string; several (at most 10, in order)
as a literal with the lines separated by CRLF (literal lengths below are
illustrative):

```
C: PUTSCRIPT "work" {74+}
C: require "fileinto";
C: if header :contains "subject" "x" { filein "Work"; }
S: NO {54}
S: line 2, column 37: unknown command "filein"
```

```
C: CHECKSCRIPT {60+}
C: require ["fileinto"]; fileinto "Archiv/2026"; redirect "a@b.example";
S: OK (WARNINGS) "line 1, column 23: mailbox \"Archiv/2026\" does not exist; mail will go to the Inbox"
```

Messages are English (no `LANGUAGE`); the webmail shows its own
translation from the codes of section 5.6.

**Settled during implementation (package C).**

- `STARTTLS` is advertised only when the node has a `[tls]` section (a
  client that tried it would only get `NO "STARTTLS is not available"`).
  After the handshake the capabilities are sent again, followed by `OK`
  (RFC 5804 §2.2).
- The third failed `AUTHENTICATE` is answered with `BYE "Too many failed
  logins"` instead of a `NO`, and the connection closes. A malformed PLAIN
  message and an `authzid` naming someone else count as failures. Failures
  also count across connections and protocols; past those limits the answer
  is `BYE (TRYLATER)` ([server-settings.md](server-settings.md)).
- Before login, `SIEVE` is the server's list without `vacation` and
  `vacation-seconds` when the server setting turns vacation off (domains
  can only differ after login), and `MAXREDIRECTS` is the server's
  per-message limit, `0` when redirect is off.
- Literals are accepted up to 2 MiB (above the largest script an
  administrator can allow, so a too-large script gets `QUOTA/MAXSIZE`); a
  longer literal, or a line over 8 KiB, ends the session with `BYE "Line
  or literal too long"`.
- Texts that the table leaves open: `NONEXISTENT` says `"There is no
  script with that name"`; a syntax error is `NO "Syntax error: <why>"`;
  an unknown command `NO "Unknown command"`; while an administrator paused
  the account's filters, every write answers `NO "Your mail filters were
  paused by an administrator: <reason>"`. `NOOP` without a tag and
  `LOGOUT` answer a bare `OK`.
- The server is generic over a small `Backend` trait in `rp-managesieve`
  (by script name), implemented over `Mail` (`MailBackend`) and, in the
  protocol tests, in memory.

### 4.2 Other surfaces

- **SMTP**: the reply changes of section 3.7 (a 550 from filters).
- **Outbound queue**: two new submit origins, `Filter` and `AutoReply`
  (the latter allows a null `MAIL FROM`).
- **IMAP**: none. Folders created by `:create` appear as usual.
- **Email/get** gains the RFC 8621 §4.1.3 header form
  `header:List-Id:asText`, for "Create rule from this message"
  (section 5.5).

---

## 5. Webmail API

**Decision: the standard JMAP objects, RFC 9661 `SieveScript` and RFC 8621
`VacationResponse`, plus one RustPost object, `SieveRun`.** The webmail
already has the JMAP client, uploads and downloads; ManageSieve clients and
the webmail then share one model of scripts.

All conventions of `docs/web-api.md` apply: cookie session, CSRF header,
opaque ids, method errors as JMAP errors.

### 5.1 Session

- `capabilities` gains:

  ```json
  "urn:ietf:params:jmap:sieve": { "implementation": "RustPost" },
  "urn:ietf:params:jmap:vacationresponse": {},
  "https://rustpost.org/ns/jmap/sieve": {}
  ```

- The user's own account gains, in `accountCapabilities`, each only when
  the policy allows it (filters on for the account; out of office
  allowed):

  ```json
  "urn:ietf:params:jmap:sieve": {
    "maxSizeScriptName": 512,
    "maxSizeScript": 65536,
    "maxNumberScripts": 20,
    "maxNumberRedirects": 4,
    "sieveExtensions": ["fileinto", "reject", "ereject", "envelope", "encoded-character",
      "imap4flags", "copy", "body", "variables", "vacation", "vacation-seconds",
      "relational", "comparator-i;ascii-numeric", "subaddress", "date", "index",
      "mailbox", "mailboxid", "special-use", "spamtest", "vnd.rustpost.attachment"],
    "notificationMethods": null,
    "externalLists": null
  },
  "urn:ietf:params:jmap:vacationresponse": {},
  "https://rustpost.org/ns/jmap/sieve": {
    "redirect": "any",
    "maxRedirectsPerDay": 100,
    "suspended": false,
    "suspendReason": null,
    "minReplyIntervalDays": 1,
    "maxReplyIntervalDays": 30,
    "maxRunMessages": 50000
  }
  ```

  `redirect` is `any`, `local` or `off`. `suspended` is true while an
  administrator paused the user's filters; `suspendReason` is their text.
  `primaryAccounts` gains the three capabilities.
- `SieveScript/*` requires `urn:ietf:params:jmap:sieve` in `using`;
  `VacationResponse/*` requires `urn:ietf:params:jmap:vacationresponse`;
  `SieveRun/*`, and the extra properties below, require
  `https://rustpost.org/ns/jmap/sieve`. A method on an account without the
  capability is `accountNotSupportedByMethod`.
- **Ids.** Script `F<n>`, script content blob `H<n>-<modseq>`, run `R<n>`,
  the vacation response `singleton`.

  **Settled during implementation (package C):** the script content blob
  id is `H<script id>-<modseq>`, not `G…` as first written here: `G` was
  already allocated to directory cards by the contacts design
  (docs/contacts.md §5). Every `G<n>-<modseq>` in this document means
  `H<n>-<modseq>`. Blob ids are opaque to clients, so the webmail is not
  affected.
- **Refreshing.** `*/changes` answer `cannotCalculateChanges`, as the
  other methods. The Rules page re-reads `SieveScript/get` with `ids: []`
  for the state when it opens and when the window regains focus.

### 5.2 SieveScript (RFC 9661 §2)

**Properties**: `id`, `name` (`String`; 1 to 512 octets; RFC 9661's
forbidden characters U+0000–001F, U+007F–009F, U+2028, U+2029 are
`invalidProperties`), `blobId`, `isActive` (server-set). With
`https://rustpost.org/ns/jmap/sieve` in `using`, also read-only `size`,
`updatedAt` (UTCDate), `isGenerated` (section 2.4), `errorCount`,
`lastError` (String|null, the `line L, column C: …` text), `lastErrorAt`
(UTCDate|null).

**`SieveScript/get`**: `ids: null` returns all. `properties` naming an
extra property without the RustPost capability is `invalidArguments`.

**`SieveScript/query`**: filter `name` (substring, case-insensitive) and
`isActive`; sort `name` and `isActive`; `limit` up to 100.

**Content** is uploaded first: `POST /jmap/upload/{accountId}/` with
`Content-Type: application/sieve` (any type is accepted; the bytes must be
UTF-8). Downloaded with `GET /jmap/download/{accountId}/H12-340/{name}?type=application/sieve`.

**`SieveScript/set`**

- `create`: `name` (optional; default `script-<n>`), `blobId` (required).
- `update`: `name`, `blobId`. `isActive` is not settable
  (`invalidProperties`); activation uses the arguments below.
- `destroy`: the active script is `sieveIsActive`.
- `onSuccessActivateScript` (Id or `#creationId`) and
  `onSuccessDeactivateScript` (Boolean), RFC 9661 §2.4; deactivation runs
  first; the ids whose `isActive` changed are listed in `updated` with
  `isActive`.
- `ifInState` is honoured (`stateMismatch`). The webmail always sends it,
  so a change made through ManageSieve in between is not overwritten.
- SetErrors: `invalidSieve` (content does not compile; below),
  `alreadyExists` with `existingId` (name taken), `tooLarge` (over
  `maxSizeScript`), `overQuota` (over `maxNumberScripts`),
  `invalidProperties` (`name`, or a `blobId` that is not an upload or
  script blob of this account, or not UTF-8), `sieveIsActive`,
  `notFound`, `forbidden` (filters suspended: every write is refused while
  suspended, with `description` the reason).

`invalidSieve` carries the first error in `description` (RFC 9661: "at
least the line number") and every error (at most 10) in
`rustpostDiagnostics`; clients that do not know it ignore it:

```json
[["SieveScript/set", { "accountId": "0193a…", "ifInState": "52",
   "create": { "s1": { "name": "rustpost-rules", "blobId": "U9f2c…" } },
   "onSuccessActivateScript": "#s1" }, "0"]]
→ [["SieveScript/set", { "accountId": "0193a…", "oldState": "52", "newState": "52",
   "notCreated": { "s1": {
     "type": "invalidSieve",
     "description": "line 7, column 5: unknown command \"filein\"",
     "rustpostDiagnostics": [
       { "line": 7, "column": 5, "code": "unknown_command",
         "message": "unknown command \"filein\"" } ] } } }, "0"]]
```

A successful save, with the script that was active before being
deactivated in the same call:

```json
→ [["SieveScript/set", { "accountId": "0193a…", "oldState": "52", "newState": "55",
   "created": { "s1": { "id": "F54", "blobId": "H54-54", "isActive": true } },
   "updated": { "F31": { "isActive": false } } }, "0"]]
```

**`SieveScript/validate`** (RFC 9661 §2.6): `{ accountId, blobId }` →
`{ accountId, error }`, where `error` is `null` or the `invalidSieve`
SetError above. With the RustPost capability the response also has
`rustpostWarnings: [Diagnostic]` (same shape; codes `redirect_limit`,
`vacation_clamped`, `unknown_mailbox`). It never checks quota.

### 5.3 VacationResponse (RFC 8621 §8)

One object, id `singleton`. Properties: `isEnabled`, `fromDate`
(UTCDate|null), `toDate` (UTCDate|null), `subject` (String|null),
`textBody` (String|null), `htmlBody` (always null). With
`https://rustpost.org/ns/jmap/sieve` in `using`, also `replyIntervalDays`
(1 to 30, default 7).

**`VacationResponse/set`**: only `update` of `singleton` (`create` and
`destroy` are `forbidden`). Rules: `fromDate` before `toDate` when both
are set (`invalidProperties` on `toDate`); `subject` at most 255
characters without line breaks; `textBody` at most 16 KiB; `htmlBody`
other than null is `invalidProperties` (HTML replies are not in v1);
`replyIntervalDays` out of range is `invalidProperties`; while the account
is suspended, `forbidden`. `subject: null` means "Auto: " plus the
original subject; `textBody: null` with `isEnabled: true` sends `I am away
and will read your message when I return.` (English, until `rp-i18n`).

```json
[["VacationResponse/set", { "accountId": "0193a…",
   "update": { "singleton": { "isEnabled": true,
      "fromDate": "2026-12-20T00:00:00Z", "toDate": "2027-01-04T00:00:00Z",
      "subject": "Away until 4 January",
      "textBody": "I am on holiday. For urgent matters write to team@example.org.",
      "replyIntervalDays": 7 } } }, "0"]]
→ [["VacationResponse/set", { "accountId": "0193a…", "oldState": "3", "newState": "61",
   "updated": { "singleton": null } }, "0"]]
```

### 5.4 SieveRun (RustPost, `https://rustpost.org/ns/jmap/sieve`)

Running one rule on a folder (section 3.10).

**Properties**: `id`, `mailboxId`, `name`, `state` (`queued` \|
`running` \| `done` \| `failed` \| `cancelled`), `total`, `processed`,
`matched`, `error` (String|null: `too_many_messages`, `mailbox_gone`),
`createdAt`, `finishedAt` (UTCDate|null).

- **`SieveRun/get`**: standard; `ids: null` returns the account's runs of
  the last 7 days, newest first.
- **`SieveRun/set`** `create`: `mailboxId` (required), `name` (required,
  1 to 255), `script` (required: the Sieve text inline, at most
  `maxSizeScript`). Answers `id`, `state`, `total`. Errors:
  `invalidSieve` (with `rustpostDiagnostics`; `not_allowed_in_run` for
  redirect, vacation, reject, ereject or `:create`), `invalidProperties`
  (unknown `mailboxId`), `overQuota` (a run is already queued or
  running), `forbidden` (suspended). `update` is `forbidden`. `destroy`
  cancels a queued or running run (it ends `cancelled` and stays readable)
  or removes a finished one.
- The webmail polls `SieveRun/get` for the run every 2 seconds while it is
  shown.

```json
[["SieveRun/set", { "accountId": "0193a…", "create": { "r1": {
   "mailboxId": "M1", "name": "Newsletters",
   "script": "require [\"fileinto\", \"mailboxid\", \"imap4flags\"];\r\nif header :contains \"List-Id\" \"news.example.org\" {\r\n    addflag \"\\\\Seen\";\r\n    fileinto :mailboxid \"M12\" \"Newsletters\";\r\n}\r\n" } } }, "0"]]
→ [["SieveRun/set", { "accountId": "0193a…", "oldState": "61", "newState": "62",
   "created": { "r1": { "id": "R62", "state": "queued", "total": 0 } } }, "0"]]
```

### 5.5 Email/get: `header:List-Id:asText`

`Email/get` accepts the property `header:List-Id:asText` (RFC 8621
§4.1.3, the `asText` form; `String|null`, the last instance). It is the
only `header:` property in v1; others stay `invalidArguments`.

**Settled during implementation (package C)** for section 5:

- The header name in `header:List-Id:asText` is matched without regard to
  case and answered under the property name as requested; `asText` is
  case-sensitive. Decoding is `rp_mime::header_as_text`.
- `urn:ietf:params:jmap:vacationresponse` is granted on the account
  whenever the policy allows out of office, whether or not filters are on;
  `https://rustpost.org/ns/jmap/sieve` is granted when either of the other
  two is.
- `SieveScript/query` sorts `name` by octets (the session offers no
  collation); without a sort, scripts come in creation order.
- `SieveScript/set`: a failed activation (an unknown or unresolved id in
  `onSuccessActivateScript`) is reported in `notUpdated` under that id; an
  activation argument while the account is suspended is the method error
  `forbidden`. `isActive` in a create or update is `invalidProperties`
  even when it is `false`. A `blobId` may also be a current `H…` id, which
  copies that script's content.
- `SieveScript/validate` with a `blobId` that is not an upload or current
  script blob of the account, or not UTF-8, is the method error
  `invalidArguments`.
- `VacationResponse` dates must be UTCDates (`…Z`); other offsets are
  `invalidProperties`. `replyIntervalDays` in an update without the
  RustPost capability is `invalidProperties`.
- `SieveRun/get` with explicit ids also answers runs older than 7 days that
  still exist; `ids: null` gives the last 7 days, newest first.

### 5.6 Diagnostic codes

`code` in `rustpostDiagnostics` and `rustpostWarnings` is stable and what
the webmail translates; `message` is English for logs and for unknown
codes. Errors: `syntax`, `unterminated_string`, `unterminated_comment`,
`bad_encoded_character`, `unknown_command`, `unknown_test`, `unknown_tag`,
`unknown_comparator`, `missing_require`, `unsupported_extension`,
`bad_argument`, `misplaced_command`, `incompatible_arguments`,
`too_large`, `too_deep`, `too_many_nodes`, `too_many_variables`,
`not_allowed_in_run`. Warnings: `redirect_limit`, `vacation_clamped`,
`unknown_mailbox`. They are `rp_sieve::Code` in snake case.

### 5.7 The generated script: contract between the webmail and itself

The rule editor writes the script, reads it back, and must recognise when
someone else changed it. The server only checks the marker for
`isGenerated`.

**Shape.** Name `rustpost-rules`. CRLF line ends. The first two lines are
the marker:

```
# rustpost-rules v1 sha256=<64 lowercase hex digits>
# <one line of JSON: the rule set>
```

`sha256` is over every byte after the second line's CRLF. The JSON is
`JSON.stringify` output (no line breaks can appear in it; a hash comment
ends only at CRLF, RFC 5228 §2.3, so any text in rule names is safe
there). Then a blank line and the generated code.

**Rule set JSON (v1)**:

```json
{ "rules": [ {
    "id": "r7f3a",                       // client-made, stable across edits
    "name": "Newsletters",               // 1 to 100 characters
    "enabled": true,
    "match": "all",                      // all | any
    "conditions": [ Condition ],         // 1 to 10
    "exceptions": [ Condition ],         // 0 to 10; "except if any of these"
    "actions": [ Action ],               // 1 to 10
    "stop": true } ] }                   // at most 200 rules

// Condition
{ "field": "from",        "op": "contains", "value": "news@" }
{ "field": "toCc",        "op": "is",       "value": "team@example.org" }
{ "field": "subject",     "op": "notContains", "value": "[ext]" }
{ "field": "header",      "name": "X-Mailer", "op": "exists" }
{ "field": "listId",      "op": "contains", "value": "news.example.org" }
{ "field": "body",        "op": "contains", "value": "unsubscribe" }
{ "field": "size",        "op": "over",     "bytes": 5242880 }       // over | under
{ "field": "attachment",  "op": "is",       "value": true }
{ "field": "spam",        "op": "is",       "value": true }          // true: junk verdict
// ops: contains | notContains | is | isNot (text fields), exists | notExists (header)

// Action
{ "type": "move",     "mailboxId": "M12", "path": "Newsletters" }
{ "type": "copy",     "mailboxId": "M14", "path": "Archive/Lists" }
{ "type": "delete" }                     // to the trash role mailbox
{ "type": "markRead" }
{ "type": "flag" }
{ "type": "keyword",  "value": "project-x" }
{ "type": "forward",  "to": ["ana@elsewhere.example"], "keepCopy": true }   // 1 to 4 addresses
{ "type": "discard" }
```

At most one of `move`, `delete`, `discard` per rule.

**Generated code.** One `require` with exactly the capabilities used,
then per enabled rule, in order, a comment line `# Rule <n>: <name>` and
an `if`; a disabled rule is only the comment line with ` (disabled)`.

| Rule part | Sieve |
|---|---|
| `match: all` / `any`; exceptions | `if allof (<c1>, <c2>, not anyof (<e1>, <e2>))` / `if allof (anyof (<c1>, <c2>), not anyof (…))`; a single condition and no exceptions is the bare test |
| from contains / is | `address :all :contains "from" "<v>"` / `address :all :is "from" "<v>"` |
| toCc | the same with `["to", "cc"]` |
| subject | `header :contains "subject" "<v>"` / `:is` |
| notContains, isNot | `not <the test>` |
| header exists / notExists | `exists "<name>"` / `not exists "<name>"` |
| header contains | `header :contains "<name>" "<v>"` |
| listId | `header :contains "list-id" "<v>"` |
| body | `body :text :contains "<v>"` (`body`) |
| size over / under | `size :over <bytes>` / `size :under <bytes>` |
| attachment true / false | `hasattachment` / `not hasattachment` (`vnd.rustpost.attachment`) |
| spam true / false | `spamtest :value "ge" :comparator "i;ascii-numeric" "6"` / `"lt"` (`spamtest`, `relational`, `comparator-i;ascii-numeric`) |
| markRead, flag, keyword | `addflag "\\Seen";`, `addflag "\\Flagged";`, `addflag "<keyword>";` with the keyword lowercase as given, e.g. `addflag "project-x";` (`imap4flags`). `"\\Seen"` is the Sieve string for the IMAP flag `\Seen` |
| move | `fileinto :mailboxid "<id>" "<path>";` (`fileinto`, `mailboxid`) |
| copy | `fileinto :copy :mailboxid "<id>" "<path>";` (`copy`) |
| delete | `fileinto :specialuse "\\Trash" "Trash";` (`special-use`) |
| forward keepCopy true / false | `redirect :copy "<a>";` / `redirect "<a>";` per address |
| discard | `discard;` |
| stop | `stop;` last in the block |

Inside a block the order is: flags, then `fileinto`, then `redirect`,
then `discard`, then `stop`. Strings escape `\` and `"` only; generated
scripts never require `variables` or `encoded-character`, so `${` in user
text stays literal, and only `:contains`/`:is` are used, so `*` and `?`
are literal too. Flags set by an earlier rule also apply to later
`fileinto`s and to the implicit keep (RFC 5232 semantics), which is what
"mark as read" means for the whole message.

Example:

```
# rustpost-rules v1 sha256=5b1f0c…
# {"rules":[{"id":"r7f3a","name":"Newsletters","enabled":true,"match":"all","conditions":[{"field":"listId","op":"contains","value":"news.example.org"}],"exceptions":[],"actions":[{"type":"markRead"},{"type":"move","mailboxId":"M12","path":"Newsletters"}],"stop":true}]}

require ["fileinto", "imap4flags", "mailboxid"];

# Rule 1: Newsletters
if header :contains "list-id" "news.example.org" {
    addflag "\\Seen";
    fileinto :mailboxid "M12" "Newsletters";
    stop;
}
```

**Reading back.** The webmail treats the active script as its own when it
is named `rustpost-rules`, the marker parses, and the hash matches. A
missing or wrong hash, or another active script, means a hand-written
script: the Rules page shows the raw editor (section 7.5) and never
regenerates over it without the user choosing to.

---

## 6. Admin console and admin API

All rules of `docs/admin-api.md` apply (roles, problems, validation
errors as 422 with field codes).

### 6.1 Endpoints

| Request | Who | Result |
|---|---|---|
| `GET /api/admin/sieve/settings` | server_admin | `SieveSettings` |
| `PATCH /api/admin/sieve/settings` `{ "enabled"?, "manageSieve"?, "maxScriptBytes"?, "maxScripts"?, "redirect"?, "maxRedirectsPerMessage"?, "maxRedirectsPerDay"?, "vacation"? }` | server_admin | `SieveSettings`; 422 `value.invalid`, `value.range` |
| `GET /api/admin/domains/{name}/sieve` | server_admin; domain_admin of it | `DomainSieveSettings` |
| `PATCH /api/admin/domains/{name}/sieve` `{ "enabled"?, "redirect"?, "maxRedirectsPerDay"?, "vacation"? }` (each may be `null`: use the server value) | server_admin | `DomainSieveSettings` |
| `GET /api/admin/users/{id}/sieve` | server_admin; domain_admin of the user's domain | `UserFilters` |
| `PUT /api/admin/users/{id}/sieve/suspension` `{ "reason"? }` | the same | `UserFilters`; pauses the user's filters and out of office |
| `DELETE /api/admin/users/{id}/sieve/suspension` | the same | `UserFilters`; resumes |

```json
// SieveSettings
{ "enabled": true,                 // filters run at delivery
  "manageSieve": true,             // the ManageSieve service accepts connections
  "maxScriptBytes": 65536,         // 1024 to 1048576
  "maxScripts": 20,                // 1 to 100
  "redirect": "any",               // any | local | off
  "maxRedirectsPerMessage": 4,     // 0 to 10
  "maxRedirectsPerDay": 100,       // 0 to 10000, per account
  "vacation": true,                // out of office and the vacation action allowed
  "listener": "0.0.0.0:4190" }     // read-only: this node's [managesieve] listen, or null

// DomainSieveSettings
{ "domain": "example.org",
  "enabled": null, "redirect": "local", "maxRedirectsPerDay": null, "vacation": null,
  "effective": { "enabled": true, "redirect": "local", "maxRedirectsPerDay": 100, "vacation": true } }

// UserFilters
{ "userId": "0193…",
  "suspended": false, "suspendedBy": null, "suspendedAt": null, "suspendReason": null,
  "effective": { "enabled": true, "redirect": "local", "vacation": true },
  "scripts": [ { "name": "rustpost-rules", "active": true, "size": 812, "generated": true,
                 "updatedAt": "2026-11-28T09:00:00Z" } ],
  "active": { "name": "rustpost-rules", "content": "# rustpost-rules v1 …",
              "errorCount": 0, "lastError": null, "lastErrorAt": null },   // null when none is active
  "vacation": { "enabled": true, "fromDate": null, "toDate": "2026-12-05T00:00:00Z",
                "subject": "Out of office" } }
```

- **An administrator can read the active script and pause, not edit.**
  Support needs to see why mail goes somewhere and to stop a forwarding
  loop or a runaway reply; editing a user's rules would make them the
  administrator's rules. Pausing keeps everything stored; the user sees
  the reason and cannot change scripts or out of office until resumed.
  The reason is up to 200 characters (`value.invalid`). The vacation body
  is not shown (it is the user's own text and not needed for support).
- There is no audit log in the server yet: pausing and resuming log a
  `warn` line with actor, user and reason, and store the actor and time
  on the row.
- Turning filters off (server or domain) keeps every script; delivery
  ignores them and ManageSieve refuses logins for those accounts.
- Changes apply at once on the node that takes them and within a minute
  elsewhere (section 2.7), as antispam settings do.
- The tracking center shows the new events of section 3.9.

### 6.2 Admin console

- **Settings → Mail filters** (new page, server admins; in the navigation
  next to Antispam): the `SieveSettings` form, with a note that the
  ManageSieve listener itself is set in `rustpost.toml` and showing this
  node's `listener`.
- **Domain page**: a "Mail filters" `Surface` with the four overrides,
  each a select "Server default (…) / On / Off" or a number field with
  "Use server default".
- **User page**: a "Mail filters" `Surface` in the right column: active
  script name, "Created with the webmail rules" or "Written by hand",
  size, last change, an error line when `errorCount > 0`, out-of-office
  status and dates; buttons "View script" (a read-only monospace dialog,
  `dir="ltr"`, with copy) and "Pause filters" (asks for the reason) or
  "Resume filters".
- **Tracking center**: the trace view renders `sieve`, `redirected` and
  `autoreply` events with their fields, and the `discarded` status.

---

## 7. Webmail UI

Original design in the existing language (Material 3 tonal theme,
contextual command bar, density setting), with no Microsoft names, icons
or typefaces.

### 7.1 The settings shell (the extension point other features use)

Today settings are a modal sheet, `shell/SettingsSheet.tsx`, with four
hard-coded tabs (`general`, `mail`, `signatures`, `calendar`) and no way to
open it at a page. This design turns it into a registry-driven area in
`apps/webmail/src/settings/`. **The crypto design adds its "Encryption"
page through this registry and must assume this shell exists**; contacts
and later features do the same.

Files:

- `settings/pages.ts`: the registry.
- `settings/SettingsSheet.tsx`: the sheet (moved from `shell/`), rendering
  from the registry.
- `settings/general/`, `settings/mail/`, `settings/signatures/`: today's
  three pages moved out of `SettingsSheet.tsx`, unchanged in behaviour.
- `settings/rules/`: the Rules page and its editor (this design).
- `settings/out-of-office/`: the out-of-office page (this design).
- `settings/store.ts`: today's `src/settings.ts` (the localStorage
  preferences store), moved so that `settings` is one directory; imports
  change in the same commit. There is no `settings/index.ts`.
- `calendar/CalendarSettings.tsx` stays where it is and is registered.

**The registry, exactly:**

```ts
// apps/webmail/src/settings/pages.ts
export type SettingsGroup = "general" | "mail" | "calendar" | "security";
export interface SettingsPageProps {
  /** Values passed to openSettings, e.g. a draft rule. */
  params?: Readonly<Record<string, unknown>>;
  /** A page with unsaved changes says so; the sheet asks before leaving it. */
  setDirty(dirty: boolean): void;
}
export interface SettingsPage {
  id: string;                                  // stable; used by openSettings
  label: MessageDescriptor;                    // msg`Rules`
  icon: SvgIconComponent;
  group: SettingsGroup;
  order: number;                               // within the group
  component: LazyExoticComponent<ComponentType<SettingsPageProps>>;
  /** Shown only when this returns true (capability checks). */
  available?(session: Session): boolean;
}
export const SETTINGS_PAGES: readonly SettingsPage[] = [
  { id: "general",       group: "general",  order: 10, … },
  { id: "mail",          group: "mail",     order: 10, … },
  { id: "signatures",    group: "mail",     order: 20, … },
  { id: "rules",         group: "mail",     order: 30,
    available: (s) => hasAccountCapability(s, SIEVE_CAPABILITY), … },
  { id: "out-of-office", group: "mail",     order: 40,
    available: (s) => hasAccountCapability(s, VACATION_CAPABILITY), … },
  { id: "calendar",      group: "calendar", order: 10, … },
  // crypto design: { id: "encryption", group: "security", order: 10,
  //   component: lazy(() => import("../crypto/EncryptionSettings.tsx")), … }
];
```

Adding a page is one entry in `SETTINGS_PAGES` and a component in the
feature's own directory; nothing else in the shell changes.

**Opening it.** `ShellContext` gains `openSettings(page?: string, params?:
Record<string, unknown>)`. The TopBar gear calls `openSettings()` (last
page used, else `general`). The **account menu** (`shell/AccountMenu.tsx`)
gains two entries above "Sign out": "Settings" (`openSettings()`) and
"Automatic replies" with its state as secondary text ("On until 4 Jan" /
"Off"), which opens `out-of-office`. There is still no URL routing in the
webmail; settings are not deep-linkable in v1.

**Layout.** The sheet becomes `maxWidth="lg"` with a fixed height of
`min(860px, 90vh)` so long pages scroll inside. Navigation on the
inline-start side lists pages by group with group headings ("General",
"Mail", "Calendar", "Security"). Below `sm` it is full screen and
drill-in: a list of pages, then the page with a back button (replacing
today's horizontal tabs, which do not fit seven pages). Leaving a dirty
page (another page, closing, `Escape`) asks "Discard changes?".

### 7.2 Rules page

- **Header**: "Rules", a one-line explanation ("Rules run on the server
  when mail arrives, also when the webmail is closed"), and the actions
  **New rule** (primary) and a menu: "Edit as script" (section 7.5),
  "Scripts" (list of all scripts).
- **Banners**, above the list, when they apply: paused by the
  administrator (with the reason; everything read-only); "Your rules
  failed on N messages, last on <date>: <error in words>" with "Show
  details"; "Rules are not running because another script is active"
  (when the user's rule script exists but another is active) with
  "Use my rules".
- **List**: one row per rule in order: a drag handle, an on/off switch, the
  name, and a summary in words built from the rule ("From contains
  news@ · Move to Newsletters, Mark as read"), a "stops" mark when
  `stop`, and a menu: Edit, Duplicate, Run on a folder…, Move up, Move
  down, Delete. Disabled rules are dimmed and say "Off".
- **Saving**: each change in the list (toggle, reorder, delete, saving the
  editor) regenerates the script and saves it at once with
  `SieveScript/set` + `ifInState` (upload, then set; one round trip after
  the upload) and activates it if needed. While saving, the row shows
  progress; on error the change is undone in the list and a toast says
  why. `stateMismatch` reloads and says "Your rules were changed
  elsewhere; showing the latest".
- **Empty state**: an illustration-free `EmptyState`: "No rules yet",
  "Rules sort, flag or forward mail as it arrives", button "New rule".

### 7.3 Rule editor

A dialog (full screen below `sm`), title "New rule" or "Edit rule":

1. **Name** (required; default from the first condition, e.g. "From
   news@").
2. **When a message arrives that matches** [all ▾ / any ▾] **of these
   conditions**: rows of field select, operator select and value. Fields:
   From, To or Cc, Subject, Header (asks for the header name), Mailing
   list (List-Id), Message body, Size, Has attachment, Spam verdict.
   Operators per field (contains, doesn't contain, is, isn't; exists,
   doesn't exist; larger than / smaller than with KB/MB; is / isn't).
   "Add condition".
3. **Except if any of these** (collapsed until "Add exception").
4. **Do the following**: rows of action select plus its value: Move to
   folder (a button that opens the existing `MoveDialog` picker; the
   chosen path is shown), Copy to folder, Delete (to Deleted items), Mark
   as read, Flag, Add keyword, Forward to (address chips, 1 to 4, and a
   "Keep a copy here" checkbox, on by default), Discard permanently.
   "Add action".
5. **Stop processing more rules** (checkbox, on by default).

Validation (inline, announced): at least one condition and one action;
values not empty; at most one of Move, Delete, Discard; forward addresses
valid and not the user's own; header names valid field names; a keyword
valid as a JMAP keyword. Hints, shown where they apply:

- Forward when the policy is `local`: "Only addresses on this server";
  `off`: Forward is not offered.
- Any rule without a spam condition: under the conditions, once per
  editor, "Messages the spam filter puts in Junk stay in Junk. Add a spam
  verdict condition to handle them yourself." (section 3.4)
- Discard: "Discarded messages cannot be recovered."

Save generates and saves the whole script (section 7.2).

### 7.4 Create rule from this message

A new command `createRule` in `mail/MessageMenu.tsx`'s
`useMessageCommands` (state group, single message only; label "Create
rule…", icon `RuleOutlined`), so it appears in the context menu, the
command bar and the phone "More" menu; shortcut none. It opens a small
dialog (as in the familiar pattern): checkboxes prefilled from the message,
"From <sender address>", "Sent to <first To address>" (when it is not the
user), "Subject contains <subject>" (editable), "Mailing list <List-Id>"
(when `header:List-Id:asText` is set; fetched with the command), then
"Move to folder [picker]" and "Mark as read". **Save** adds the rule at
the end of the list and offers "Run on this folder now" in the success
toast; **More options** opens the full editor (section 7.3) through
`openSettings("rules", { draft })`.

### 7.5 Raw script editor and scripts

- **When it shows**: the user picks "Edit as script", or the active script
  is not the user's rule script, or the rule script's hash does not match.
  A banner explains: "These filters were written by hand or by another
  program, so they are shown as a script. You can edit them here, or start
  over with rules; the script is then kept as a backup."
- **Editor**: a monospace multiline text field (`dir="ltr"`, spellcheck
  off, tab inserts four spaces, `Escape` leaves the field), with the
  script's name, size against the limit, and buttons **Check** (upload +
  `SieveScript/validate`) and **Save** (validate, then set). Errors and
  warnings show as a list under the editor, "Line 7, column 5: Unknown
  command “filein”" (translated from `code`, with the line and column),
  each a button that moves the caret there. **No code-editor library is
  added**: power users edit Sieve in their own tools over ManageSieve,
  the webmail editor is for small fixes, and the web repository has no
  license check for new npm dependencies (none exists today: no checker,
  allowlist or CI step), so not adding one avoids an unreviewed
  dependency. CodeMirror 6 with `@codemirror/legacy-modes`'s Sieve mode
  (MIT, 6.5.5, 2026-10-07) is the candidate if this is revisited.
- **Start over with rules**: confirmation, then the current script is
  renamed `<name> (backup YYYY-MM-DD)` (if it was `rustpost-rules`), an
  empty rule script is created and activated. Nothing is deleted.
- **Scripts** dialog: every script with name, size, last change, a radio
  "Active" (`onSuccessActivateScript`; "None" deactivates), and per-row
  Download (`.sieve`), Rename, Delete (not the active one). "Upload a
  script" reads a local file (UTF-8 text, within the size limit) and
  creates a script.

### 7.6 Run on a folder

From a rule's menu: a dialog with a folder picker (default: Inbox), a
summary of what will happen ("Move matching messages to Newsletters and
mark them as read"), and a note when the rule has a spam condition or a
forward ("Spam conditions never match existing messages; forwarding is
not done for existing messages", and forward actions are left out of the
generated one-rule script). **Run** creates the `SieveRun`; the dialog
shows progress ("1,240 of 3,000 checked, 87 matched") and can be closed;
the run continues on the server, and a toast says "Rule 'Newsletters'
finished: 87 messages" when the next poll sees it done. Cancel stops it.

### 7.7 Out of office

`settings/out-of-office/OutOfOfficePage.tsx`:

- **Send automatic replies** switch.
- **Only during this period** checkbox; start and end date and time
  pickers in the user's time zone (converted to UTC; the end must be after
  the start).
- **Subject** (optional; placeholder "Auto: original subject").
- **Message**: a plain multiline text field (no rich text in v1).
- **Reply to each sender once every [7] days** (1 to 30).
- A line explaining the safeguards: "Replies are not sent to mailing
  lists, automated mail, messages in Junk, or people who wrote to you
  only in Bcc."
- **Save** / **Discard changes**; the page is dirty until saved.
- In the Mail module, while out of office is on and in its period, a
  slim bar above the message list: "Automatic replies are on until 4
  January" with **Turn off** (`isEnabled: false`) and **Settings**. The
  shell reads `VacationResponse/get` with the session and on focus.

"Only reply to my contacts" comes later, with the contacts design.

### 7.8 Keyboard

| Key | Where | Action |
|---|---|---|
| `↑` / `↓` | rule list | Move focus between rules |
| `Alt+↑` / `Alt+↓` | rule list | Move the focused rule up or down (saved; announced) |
| `Space` | rule list | Turn the focused rule on or off |
| `Enter` | rule list | Edit the focused rule |
| `Delete` | rule list | Delete the focused rule (asks) |
| `Shift+F10` / context-menu key | rule list | The rule's menu |
| `Ctrl+Enter` | rule editor, script editor | Save |
| `Escape` | dialogs | Close (asks if dirty) |

Drag and drop is native HTML5 drag, as `mail/dnd.ts` already uses (no
library); every drag operation has the keyboard equivalent above. The
rows are added to the shell's shortcut dialog under a new group "Rules".

### 7.9 Accessibility

- The rule list is a `role="list"` of rows with a roving `tabindex`; each
  row's accessible name is the summary in words plus "on"/"off" and
  "position 2 of 5". The switch, handle and menu button have their own
  labels ("Turn off rule Newsletters", "Reorder rule Newsletters").
- Reordering, toggling, saving and errors are announced in a polite live
  region ("Newsletters moved to position 1 of 5").
- Condition and action rows are `fieldset`s with a legend ("Condition 2");
  errors are linked with `aria-describedby` and announced; the first
  invalid field gets focus on Save.
- The script editor's diagnostics list is a list of buttons; the caret
  move is announced ("Line 7, column 5").
- Colour never carries meaning alone; disabled rules say "Off".
- Targets at least 24×24 px, 44×44 on touch. Axe runs on the Rules page,
  the rule editor, the script editor and the out-of-office page in LTR and
  RTL (package D adds `@axe-core/playwright` to the Playwright setup,
  which has no axe yet, after checking its license; **(unverified)**:
  MPL-2.0 is expected and is on the project's allowlist).

### 7.10 Internationalisation and RTL

- All text through Lingui. Rule summaries are built from translated
  templates per field, operator and action, never by concatenating
  English. New strings land in `en` and `es`; `ar` may trail; the
  pseudo-locale run must pass.
- Diagnostics are translated by `code`, with line and column as numbers
  formatted by `Intl.NumberFormat`.
- Generated Sieve is data, not UI: rule names and values go into it as the
  user typed them; nothing in it is translated.
- Dates in the out-of-office page and banners through
  `Intl.DateTimeFormat` in the user's zone.
- RTL: the drag handle and navigation sit at the inline start, Move
  up/down icons do not mirror (they are vertical), the script editor and
  all addresses, header names and folder paths are `dir="ltr"` inside
  RTL text (as addresses already are).

### 7.11 Phone layout

Below `md`: the settings sheet is full screen and drill-in (7.1); the rule
list has no drag (the menu has Move up and Move down); the rule editor and
the run dialog are full-screen sheets with full-width actions; the script
editor uses the whole height and puts diagnostics in a collapsible panel.
"Create rule…" is in the reading pane's More menu.

### 7.12 Webmail client code

- `packages/jmap-client`: `sieve.ts` with types (`SieveScript`,
  `VacationResponse`, `SieveRun`, `SieveDiagnostic`), the three capability
  constants, `MethodMap` entries for `SieveScript/get|set|query|validate`,
  `VacationResponse/get|set`, `SieveRun/get|set`, and a line in
  `capabilitiesFor`: `SieveScript/` → `urn:ietf:params:jmap:sieve`,
  `VacationResponse/` → `urn:ietf:params:jmap:vacationresponse`,
  `SieveRun/` → `https://rustpost.org/ns/jmap/sieve`. The RustPost
  capability is also added to `using` when a `SieveScript/get` asks for
  the extra properties.
- `settings/rules/sieve.ts` (pure, lingui-exempt): `generate(ruleSet):
  string`, `readBack(text): RuleSet | null`, `oneRuleScript(rule):
  string` (for runs, without forward actions), `summary` helpers.
- `apps/webmail/src/mock/sieve.ts`: `MockSieve` in the pattern of
  `MockCalendar` (`handles`, `call`, capability check, `ownCapabilities`),
  with a small Sieve syntax check good enough for the UI tests (unknown
  commands, unbalanced braces, missing require) and canned runs.

---

## 8. Security and abuse

- **Forwarding as a spam relay or data leak.** Redirect is off for junk,
  null senders and suspended accounts; capped per message and per day in
  the database (multi-node exact); logged and traced; and an organisation
  can restrict it to local addresses or turn it off, per domain. Forwarded
  copies keep the original signature and use the user's address as
  envelope sender, so bounces never go to forged senders.
- **Backscatter.** Reject and ereject refuse at SMTP whenever possible;
  notices only to verified senders and never for junk; automatic replies
  never to null senders, lists, bulk, automated senders, junk, or people
  who did not address the user; once per sender per period; capped per
  day.
- **Loops.** `Delivered-To` checks on redirect; automatic replies carry
  `Auto-Submitted` and a null sender and are never answered by us; DSNs
  are never redirected or answered.
- **Script resource use.** Parse limits (size, depth, nodes, strings,
  variables), a step budget instead of time, a cap on `body` input, no
  regular expressions, a bounded action list, and mailbox creation caps.
  `rp-sieve` gets a fuzz target (no panic, bounded steps on any input).
  The interpreter has no I/O, so a script cannot reach anything but the
  message, the account's folder list and the clock.
- **Header and reply injection.** Every value we put into a header
  (subject, reject reason, `Delivered-To`, notice texts) has CR, LF and
  other controls removed and is RFC 2047-encoded when not ASCII; the
  reject reason is ASCII-only in SMTP replies. `:from` in `vacation` must
  be one of the account's addresses, so a script cannot send mail as
  someone else; `:mime` reasons with 8-bit headers are refused.
- **Cross-account access.** `:mailboxid`, `mailboxexists` and
  `special-use` see only the account's own mailboxes; all lookups are by
  the delivering account; ManageSieve and JMAP act only on the logged-in
  account (no `authzid` proxying).
- **Trusting spam headers.** Scripts are told (here and in the editor) to
  use `spamtest`; `X-Spam-Status` written by senders is not removed and is
  not trustworthy.
- **ManageSieve authentication.** PLAIN only after STARTTLS (unless a test
  configuration allows it), three failures per session, the same
  password check as IMAP, and the limits on failed logins that all
  protocols share ([server-settings.md](server-settings.md)).
- **Administrator access.** Admins can read a user's active script (it may
  contain addresses and subjects) but not edit it; pausing is logged with
  the actor. Out-of-office bodies are not shown to admins.
- **Generated-script marker.** It is a convenience, not a trust boundary:
  the server never executes the JSON, only the Sieve code, which is
  checked like any other script. A forged marker only changes how the
  webmail displays the script.
- **Privacy in traces.** Folder paths and forwarding targets appear in
  traces, visible to the domain's admins, for the retention period. This
  is the purpose of the trace and is stated in the admin documentation.

---

## 9. Work split

Four packages, built in parallel from this document: three on the server,
one in the web repository.

### 9.1 Package A — the Sieve language (`rp-sieve`)

**Owns**: `crates/rp-sieve` (everything in section 3.1), its fuzz crate
`crates/rp-sieve/fuzz`, the workspace entry.

**Delivers in two steps**: A1 (first week) the public API of section 3.1
compiled with the base language, `fileinto`, `copy`, `imap4flags`,
`envelope` and `vacation` working, merged alone so B and C can build on
it; A2 every other extension, all diagnostics, and the limits.

**Mocks**: nothing; it is pure.

**Tests to deliver**

- Every example in RFC 5228, 5229, 5230, 5231, 5232, 5233, 5173, 5235,
  5260, 5429, 5490, 6131, 3894, 8579 and 9042, written from the RFC text,
  with the expected `Outcome`.
- Grammar edge cases from RFC 5228 §2: multi-line strings and
  dot-stuffing, bracket comments not nesting, quoted-string escapes,
  quantifiers `K`/`M`/`G`, every `encoded-character` example in §2.4.2.4.
- Diagnostics: line and column for each `Code`, sorted, at most 10;
  warnings.
- Limits: each limit of section 2.5 at its value and one over; the step
  budget stops a worst-case script with `Budget` and identical `steps` on
  every run.
- Action rules: implicit keep cancellation, duplicate `fileinto` merge
  with the last flags, `reject` + `vacation`, two `vacation`s, atomic
  errors.
- A corpus of scripts in the styles the client matrix names (Thunderbird
  add-on, Roundcube, `sieve-connect` users; written by hand from their
  documentation) that must compile, and every rule shape of section 5.7's
  table, compiled from fixtures that package D shares
  (`crates/rp-sieve/tests/webmail/*.sieve`, copied from the web repo's
  generator tests).
- The fuzz target (`cargo fuzz`, nightly, not in CI) and a mutation test
  in the regular suite (as `rp-ical`'s `parse_survives_mutations`).
- Optional, not in CI: comparing outcomes on the corpus against Dovecot
  Pigeonhole's `sieve-test` binary run as a black box (LGPL software,
  only its behaviour is used, which the provenance policy allows for any
  project's binaries).

### 9.2 Package B — storage, delivery and admin (server)

**Owns**

- Migration **`0013_sieve.sql`** exactly as in section 2.3.
- `crates/rp-store/src/sieve.rs` (`SieveStore`, types) and
  `crates/rp-store-postgres/src/sieve.rs` (SQL written for PostgreSQL),
  the `NewEmail` change and `deliver_planned`; the account and domain
  deletion changes (2.6).
- `crates/rp-mail/src/sieve/` (section 3.2 to 3.10): scripts, policy and
  settings, the plan and its execution, junk rules, redirect, the
  responder, reject handling with the DSN and MDN, error notices, traces,
  runs worker, purge; `SubmitOrigin::Filter` and `AutoReply`;
  `trace.rs` changes.
- The hook changes in `rp-smtp` (`finish_message`), `rp-queue`
  (`deliver_local`, the DSN notifier), `rp-antispam`
  (`Verdict::spamtest`), `rp-mime` (`header_addresses`, decoded header
  access, `has_attachment` moved from `rp-jmap/src/body.rs`, which then
  calls it), and the calendar iMIP flag rule (3.3 step 7) with a note in
  `docs/calendar.md` §6.5.
- `rp-admin-api`: the endpoints of section 6.1 and their OpenAPI; the
  updates to `docs/admin-api.md` (sieve endpoints, trace kinds, the
  `discarded` status).
- `rustpost`: running `run_sieve_jobs` and `purge_sieve` in the scheduler
  role.
- `interop/e2e.py`: a new `test_sieve_delivery`.

**Mocks**: until A2, scripts use only A1's extensions.

**Tests to deliver**

- Store conformance: script CRUD with the one-active rule under two
  concurrent activations (one wins, the index holds); name uniqueness;
  reply-record claims from two connections at once (exactly one gets the
  row); counter caps under concurrency; `deliver_planned` all-or-nothing
  (inject a failure after the emails); account deletion leaves no rows.
- `rp-mail`: table-driven tests for the plan: every row of the junk table
  (3.4), every responder condition and its trace code (3.6), redirect
  policy, limits and loop detection (3.5), the mapping of every action
  (3.3), missing and created folders (3.8), the spamtest mapping, error
  notices at most once per day.
- `rp-smtp`: one, mixed and all-refusing recipients (3.7), with the SMTP
  replies and the DSN/MDN only for verified senders.
- **End to end** in `interop/e2e.py`, `test_sieve_delivery`: store a
  script (through JMAP or ManageSieve, whichever of C's parts lands first;
  until then directly in the database, as `caldav.py` first did for
  shares), deliver over port 25 and check folders and keywords over
  IMAP; out of office replies once and only once to two messages from
  the same sender, not to a list message, not to `Auto-Submitted`; a
  redirect reaches the script's SMTP sink with `Delivered-To` and an
  intact DKIM signature; a loop between two local users stops; a script
  error keeps the message and stores one notice; `ereject` with one
  recipient gets 550; a run moves the matching messages; a two-process
  run where two nodes deliver to one out-of-office user at once and one
  reply leaves.

### 9.3 Package C — ManageSieve and JMAP (server)

**Owns**

- New crate `crates/rp-managesieve` (section 4.1), the `[managesieve]`
  config section and listener in `rustpost` (`config.rs`, `main.rs`,
  `deploy/rustpost.example.toml`), `rp_identity::sasl::plain`.
- In `rp-jmap`: `sieve.rs` (`SieveScript/*`), `vacation.rs`
  (`VacationResponse/*`), `sieve_run.rs` (`SieveRun/*`), the capabilities
  and session changes, ids `F`/`H`/`R` in `ids.rs`, the `H` blob download,
  `header:List-Id:asText` in `Email/get`.
- `docs/web-api.md`: a short section pointing to section 5 of this
  document.
- `interop/managesieve.py` and its CI step.

**Mocks**: B's `Mail` sieve API. C starts on the protocol parser and the
JMAP shapes at once and wires them to `rp-mail` when B's script CRUD (the
first part of B) is merged.

**Tests to deliver**

- ManageSieve: a parser test per command with quoted strings, `{N+}` and
  `{N}` literals and bad input; every response code of section 4.1; the
  capability lists before TLS, after TLS and after login; diagnostics as a
  quoted string and as a literal.
- JMAP: every method and SetError of section 5, including
  `onSuccessActivateScript` with a creation id, `ifInState`, the
  extra-properties gating, and `invalidSieve` with
  `rustpostDiagnostics`.
- **Interop script** `interop/managesieve.py`: Python standard library
  only (`socket`, `ssl`, `base64`), run as `python3 -I
  interop/managesieve.py target/debug/rustpost --postgres <url>` like
  `caldav.py`. It plays the clients' sequences: greeting and capabilities;
  `AUTHENTICATE` refused before STARTTLS; STARTTLS and the new
  capabilities; PLAIN with and without an initial response; wrong
  password three times (`BYE`); `HAVESPACE` with both quota codes;
  `PUTSCRIPT` of a valid, a warning and an invalid script (the `NO` text
  with line and column checked); `CHECKSCRIPT`; `LISTSCRIPTS`,
  `SETACTIVE`, `SETACTIVE ""`, `GETSCRIPT` byte-identical, `RENAMESCRIPT`
  of the active script, `DELETESCRIPT` of the active one refused;
  pipelined commands; a script uploaded here shows up in
  `SieveScript/get` over JMAP with the same content and vice versa; a
  message delivered over port 25 is filed by the script; the admin switch
  turning the service off.

### 9.4 Package D — webmail and admin console (web repository)

**Owns**

- The settings shell (7.1): `apps/webmail/src/settings/**`, the move of
  `shell/SettingsSheet.tsx` and `src/settings.ts`, `openSettings` in
  `ShellContext`, the account menu entries.
- `settings/rules/**`, `settings/out-of-office/**`, the out-of-office bar
  in the Mail module, the `createRule` command in `mail/MessageMenu.tsx`
  and its dialog, the "Rules" group in `shell/ShortcutsDialog.tsx`.
- `packages/jmap-client/src/sieve.ts` and the client changes (7.12).
- `apps/webmail/src/mock/sieve.ts` and its hook in `mock/server.ts`.
- `apps/admin/src`: the Mail filters settings page, the domain and user
  `Surface`s, the tracking events, the admin mock.
- Locale catalogs; Playwright specs; axe setup.

**Mocks**: the whole server, through the existing mock mode.

**Tests to deliver**

- Vitest for `sieve.ts`: a golden script for every row of the table in
  section 5.7 and for combinations (any/all, exceptions, disabled rules,
  stop, several actions); `readBack(generate(x))` equals `x` for random
  rule sets; any change to the code part makes `readBack` return null;
  names with `"`, `\`, `*/`, `${`, non-ASCII and RTL text; the fixtures
  shared with package A.
- Component tests with the mock: create, edit, reorder by keyboard,
  toggle, delete; save errors and `stateMismatch`; the raw editor with
  diagnostics; "Start over with rules" keeps a backup; create rule from a
  message with and without List-Id; run on a folder with progress;
  out-of-office validation and the Mail bar; the suspended state.
- Playwright against the mock: daily use by keyboard only (create a rule,
  reorder, run it, turn on out of office); axe on each page and dialog;
  LTR and RTL screenshots; phone viewport.
- After integration: a Playwright run against a real server: a rule made
  in the webmail files a message sent over SMTP; a script uploaded with
  ManageSieve shows in the raw editor.

### 9.5 Order of integration

1. **A1** (first week): `rp-sieve` API with the base set, merged alone.
2. **B**, first part: migration 0013, `SieveStore`, script CRUD and
   policy in `rp-mail`. Merged with its conformance tests.
3. **C** (from step 2): JMAP `SieveScript/*` and `VacationResponse/*`,
   then ManageSieve, merged when `interop/managesieve.py` passes.
   **B**, second part, in parallel: delivery (plan, execute, hooks,
   responder, redirect, reject, traces), merged when
   `test_sieve_delivery` passes; then runs and the admin API.
4. **A2** lands whenever ready; each extension is advertised only once it
   is in (`Extensions::ALL` grows), so `main` never advertises something
   that does not work.
5. **C**: `SieveRun/*` after B's runs.
6. **D** develops against its mock throughout, switches to a real server
   after step 3, and is merged in the web repository when the real-server
   Playwright run passes.

Migration number: **0013** is this feature's (contacts has 0012, crypto
0014). If those land in another order, the numbers stay as allocated; a
gap is harmless for sqlx as long as each file is merged once.

### 9.6 Real clients to try by hand

Against a server with a real certificate, two local users and one outside
mailbox (Gmail). Results, and corrections to the client matrix, go into
this document.

| Client | Must be tried |
|---|---|
| Thunderbird (current ESR) with the Sieve add-on | Connect on 4190 with STARTTLS; list, create, edit (live syntax check), activate, rename, delete; an error shows its line; a script with `vacation` and `fileinto :create` works |
| Roundcube (current) with managesieve | Its filter UI creates and activates a script; its vacation page writes a working script; the webmail shows that script in the raw editor without changing it |
| `sieve-connect` | `--list`, `--upload`, `--download`, `--activate`, `--delete`; quota errors |
| Webmail | Every rule shape; create rule from message; run on a folder of 10,000 messages; out of office while a hand-written script is active |
| Gmail and Outlook.com as senders | Out-of-office reply arrives once, not in spam, with `In-Reply-To`; a forward from a rule arrives with DMARC pass for a DKIM-signing sender (check the headers); an `ereject` with one recipient shows the reason in the bounce |

---

## 10. Risks and open questions

Each item was not verified while writing this. Until it is, the design
takes the stated assumption.

| # | Question | Assumption | How to verify |
|---|---|---|---|
| 1 | Do Thunderbird's Sieve add-on, Roundcube and `sieve-connect` all authenticate with PLAIN after STARTTLS, without needing SCRAM-SHA-1? | Yes | Manual pass (9.6) with a packet log; if one insists on SCRAM, store SCRAM keys at the next password change (design that with app passwords, M6) |
| 2 | Does the Thunderbird add-on use `{N+}` literals and `CHECKSCRIPT` while typing, and what does it show from a multi-line `NO` literal? | `{N+}`, `CHECKSCRIPT`, shows the text | Manual pass; adjust 4.1 if it needs a quoted string |
| 3 | Does Roundcube's managesieve plugin keep its own comment format and use `vacation` in its own script? | Yes | Manual pass; nothing breaks either way (its script is shown raw) |
| 4 | Does `sieve-connect` send `HAVESPACE` before `PUTSCRIPT`? | Yes | Manual pass |
| 5 | Is the `vnd.` prefix for vendor extensions in RFC 5228 §6? | Yes, the section number may differ | Read RFC 5228 §6; rename the capability if the convention differs |
| 6 | Can `mail-parser` 1.x parse an arbitrary header field as an address list for `Message::addresses`? | Yes | Read its documentation while writing `rp-mime::header_addresses`; else a small RFC 5322 address-list parser in `rp-mime` |
| 7 | Does a redirected copy with three header fields prepended keep DMARC passing at Gmail and Outlook.com through the original DKIM signature? | Yes, for senders that sign | Manual pass (9.6); if not, ARC sealing moves into v1.x |
| 8 | Does the outbound queue pass `NOTIFY=NEVER` for null-sender replies, and does it never generate a DSN for a null sender? | The second yes; `NOTIFY` not sent today | Read `rp-queue`'s attempt code; add `NOTIFY=NEVER` when the remote offers DSN (RFC 5230 §5.1 SHOULD) |
| 9 | Do scripts the editor writes finish well under the 100,000-step budget in a few milliseconds, within the SMTP DATA reply time for many recipients? | Yes | A benchmark in package A: a 200-rule script, 1 MiB message with `body` tests, 100 recipients |
| 10 | Is `@axe-core/playwright`'s license acceptable (MPL-2.0 expected)? | Yes | Check the npm registry when D adds it; the web repository should get a license checker (none exists today), which is outside this design |
| 11 | Is sending no MDN/DSN to unverified senders in the mixed-recipient reject case acceptable under RFC 5429? | Yes: §2.1 allows skipping for forged or invalid senders, and we treat unverified as possibly forged | Review with the interop pass; the trade-off favours no backscatter |
| 12 | Do clients other than ours mind the extra properties (`rustpostDiagnostics` in a SetError, `replyIntervalDays` gated by our capability)? | No: unknown properties are ignored, and the gated ones need our capability | No other JMAP Sieve client is in the matrix; revisit if one appears |
| 13 | Errata for RFC 9661 and RFC 5804 | None that change this design | Read the RFC Editor errata pages before package C starts |
| 14 | Delivery to `user+detail@` addresses is not supported, so `subaddress` only helps with header addresses | Acceptable in v1 | Decide plus-addressing at RCPT as its own small change (it changes which addresses are accepted) |
| 15 | Login limiter on ManageSieve across connections | Settled: the limits all protocols share ([server-settings.md](server-settings.md)) | Done |
| 16 | A ManageSieve user who activates a hand-written script turns the webmail rules off | Intended (one active script); the Rules page says so and offers "Use my rules" | Usability check in the manual pass |
| 17 | Junk mail stays in Junk unless the script requires `spamtest` | The right default | Feedback from users; an explicit per-rule "also apply to spam" would generate the `spamtest` require |
| 18 | `Delivered-To` loops through forwarders that strip it | Rare; the per-day cap bounds the damage | Watch for traces with many redirects; add a `Received` count check if needed |
| 19 | Does the 1 MiB `body` cap ever hide matches users expect? | No; long bodies are attachments | Support feedback |
| 20 | Is the server's time zone right for `date`/`currentdate` without `:zone`? | Yes for v1 (single-organisation servers) | When users get a time-zone preference (calendar has `displayTimeZone` client-side only), pass it in `Context::zone` |

Known limits accepted for v1, not questions: one active script; no
`include`; no administrator scripts; plain-text automatic replies only;
notices and default texts in English; no SCRAM; spam conditions never match
in runs on existing mail; settings are not deep-linkable in the webmail.

**Seams with the other two designs** (stated here and in their documents):

- **Crypto** adds its "Encryption" page as one entry in `SETTINGS_PAGES`
  (group `security`, component in `apps/webmail/src/crypto/`) and opens it
  with `openSettings("encryption")`; it must assume this shell exists.
  Filters see encrypted messages as they arrive (headers yes, body tests on
  the ciphertext); redirect does not change the body, so signatures stay
  valid; automatic replies are never signed or encrypted.
- **Contacts**: rule conditions on contact groups and out of office "only
  to my contacts" come in a later version, through a lookup the contacts
  design exposes; nothing here depends on contacts now.
- Everyone touching delivery: `NewEmail` gains `extra_mailboxes` and
  `keywords`; `Mail::deliver_inbound` replaces direct `deliver` calls on
  the three delivery paths.
