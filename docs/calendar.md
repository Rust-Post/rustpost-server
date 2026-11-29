# Shared calendars: design and contract (calendar v1)

This document is the design of RustPost's calendar and the contract between
the three work packages that build it (section 9). Change it first, then the
code. Section 5 extends `docs/web-api.md`; everything there still holds.

Words used with a fixed meaning: **owner** is the account a calendar belongs
to, **sharee** is an account a calendar is shared with, **object** is one
stored iCalendar resource (one UID: the master event and its overrides),
**instance** is one occurrence of an object.

Statements marked **(unverified)** were not confirmed against a real client or
a primary source while writing this. Section 10 lists each with how to verify
it. Everything else was checked against the RFCs, the drafts named below, the
crate registry, or this repository.

Sources: RFC 4791 (CalDAV), 4918 (WebDAV), 3744 (ACL), 5397
(current-user-principal), 5545 (iCalendar), 5546 (iTIP), 5689 (extended
MKCOL), 6047 (iMIP), 6578 (sync), 6638 (CalDAV scheduling), 6764 (discovery),
7986, 8601 (Authentication-Results), 8620 (JMAP), 9670 (JMAP sharing),
`draft-ietf-jmap-calendars-35` (in the RFC Editor queue on 2026-11-27) and
`draft-ietf-calext-jscalendarbis-24` (JSCalendar 2.0, which that draft
builds on and which obsoletes RFC 8984). No server source code was read.

---

## 1. Summary and scope

RustPost gets calendars that work the same from four places: Apple Calendar,
Thunderbird, DAVx5 and the webmail. One domain crate (`rp-calendar`) owns
every read and change; CalDAV (`rp-dav`) and JMAP (`rp-jmap`) are thin
protocol layers over it, as IMAP and JMAP are over `rp-mail`. Events are
stored as iCalendar text. Changes use the per-account change sequence, so
CalDAV sync tokens, ctags, ETags and JMAP states all come from it.

**PostgreSQL.** PostgreSQL is the project's only database. The schema below
is one migration set and uses PostgreSQL features (`BOOLEAN`,
`FOR UPDATE SKIP LOCKED`, partial indexes).

### In scope

1. CalDAV (RFC 4791) with WebDAV sync (RFC 6578), discovery, and implicit
   scheduling (RFC 6638 `calendar-auto-schedule`). Basic auth over TLS with
   the account password.
2. A Calendar module in the webmail: day, work week, week and month views,
   create/edit/delete, recurring events with exceptions, all-day events, time
   zones, reminders stored as data.
3. Sharing a calendar with another local user, read or read-write. Shared
   calendars appear for the sharee in the webmail and over CalDAV.
4. Free/busy of local users.
5. Invitations: iTIP over email (iMIP), both directions, plus direct delivery
   into the calendars of local attendees.

### Out of scope in v1

Tasks (VTODO) and journals; public links; rooms and resources; attachments on
events (an `ATTACH` a client stores is kept, never interpreted); push
notifications and firing reminders from the server or the webmail; ActiveSync;
CalDAV managed attachments; delegation (acting as another user: a sharee
cannot send invitations in the owner's name); sharing with groups (**the
directory has no groups today**: there is no group table or type anywhere in
the server, so shares are user-to-user and group shares wait for
`rp-directory`); sharing management over CalDAV (it is done in the webmail);
iTIP `COUNTER`, `DECLINECOUNTER`, `REFRESH`, `ADD` and delegation of
attendance; app passwords (they arrive with SSO); calendar data in the quota;
import/export of `.ics` files in the webmail; localized invitation emails
(English only until `rp-i18n` exists).

### Client matrix

| Client | Uses | Needs from us |
|---|---|---|
| Apple Calendar, macOS and iOS | CalDAV, `/.well-known/caldav`, principals, `sync-collection`, implicit scheduling, outbox free/busy | Discovery chain, `supported-calendar-component-set`, Apple colour and order properties, `getctag`, scheduling properties, `Schedule-Tag` |
| Thunderbird (current ESR) | CalDAV, discovery, `sync-collection` or ctag, multiget | The same discovery chain, strong ETags, `calendar-auto-schedule` so it leaves invitations to the server **(unverified)** |
| DAVx5 on Android | CalDAV, RFC 6764 discovery, `sync-collection`, time-range query | `current-user-privilege-set` for read-only detection, `supported-calendar-component-set`, colour, MKCALENDAR/extended MKCOL |
| Classic Outlook with CalDav Synchronizer | CalDAV with time-range `calendar-query`, ETags, multiget | Windows time zone names resolved, `SCHEDULE-AGENT=CLIENT` honoured, tolerant parsing of `X-MICROSOFT-*` |
| Webmail | JMAP calendars subset (section 5) | — |
| Any mail client | iMIP invitations by email | Messages Gmail and Outlook recognise as invitations |

---

## 2. Data model

### 2.1 Library decisions

**iCalendar parsing and writing: our own small codec, in a new crate
`rp-ical`.** **Recurrence expansion: the `rrule` crate, pinned `=0.14.0`,
used only inside `rp-ical`.** **Time zones: `jiff` 1.x.**

Evidence, from crates.io and the repositories on 2026-11-27:

| Crate | Latest | License | Finding |
|---|---|---|---|
| `icalendar` 0.17.17 | 2026-10-26 | MIT/Apache-2.0 | Maintained (48 dependents). A builder with an optional `nom` parser. Whether it round-trips unknown properties byte for byte is **(unverified)**; we do not need its typed model |
| `ical` 0.11.0 | 2024-03-13 | Apache-2.0 (registry says "non-standard") | Repository archived per its fork's README; no date types, no recurrence |
| `rrule` 0.14.0 | 2025-04-20 | MIT OR Apache-2.0 | The most used expander (1.9 M downloads, 29 dependents). No release or push for 19 months, 36 open issues. Depends on `chrono` and `chrono-tz` |
| `chrono-tz` 0.10.4 | 2025-07-11 | MIT OR Apache-2.0 | Compiles in tzdb **2025b** (checked in the crate's `tz/NEWS`): zone rules are frozen at the crate's release |
| `jiff` 1.0.3, `jiff-tzdb` 1.0.0 | 2026-11-24, 2026-11-18 | Unlicense OR MIT | Reads the system zoneinfo and bundles a copy as fallback; 1.0 API. MIT is on our allowlist |
| `calcard` 0.3.14 | 2026-09-15 | Apache-2.0 OR MIT | Stalwart Labs. Does everything (iCalendar, JSCalendar, conversion, expansion). Depends on `mail-parser ^0.11` and `mail-builder`, 4 MB |
| `ical-rs` 0.7.3 (pimalaya) | 2026-11-20 | MIT OR Apache-2.0 | Byte-faithful editing, jiff, expansion, JSCalendar. First release 2026-08-08, 14 releases since, 9 dependents (all from the same project family) |
| `caldata` 0.19.1 | 2026-11-24 | Apache-2.0 (registry says "non-standard") | Strict parser that rejects non-conformant input; carries a copy of `rrule` |

Reasons:

- We store what clients send and must hand it back unchanged, with every
  `X-` property and alarm intact, while editing a few properties
  (`PARTSTAT`, `SCHEDULE-STATUS`, `SEQUENCE`). That is a lossless
  content-line model, about 500 lines, where we also want our own input
  limits. A typed model that reorders or drops what it does not know is the
  wrong tool.
- Recurrence expansion is the part that is easy to get wrong, so we take the
  established crate, but only for wall-clock arithmetic (below). It sits
  behind `rp-ical::recur`, so replacing it touches one module. `deny.toml`
  gets `{ crate = "rrule", wrappers = ["rp-ical"] }`.
- `chrono-tz` cannot be the source of zone rules for a calendar server: its
  data is 20 months old today and only moves when the crate is released.
  `rp-ical` therefore **expands in wall-clock time and resolves instants
  with jiff**: it hands `rrule` the local date-times as if they were UTC,
  and converts each result to an instant in the event's zone itself.
  `chrono-tz` is still compiled (a dependency of `rrule`) but its data is
  never consulted. `deny.toml` gets `{ crate = "chrono-tz", wrappers =
  ["rrule"] }` to keep it that way.
- Not `calcard`: allowed by the provenance policy behind a wrapper, but it
  would put the whole calendar data model on a competitor's crate (a risk
  the plan already lists), and it drags a second `mail-parser` major version
  past the `deny.toml` wrapper rule.
- Not `ical-rs` yet: it is the closest fit on paper, but three months old and
  changing fast. Revisit after 1.0; the `rp-ical` boundary makes a swap
  possible.

`rp-ical` depends on `jiff` (features: bundled tzdb as fallback, system tzdb
when present), `rrule =0.14.0` and `chrono` (already in the lock file). No
other crate may import `rrule`, `chrono-tz` or parse iCalendar itself.

**Settled during implementation (2.1).** `jiff` is used with the
`tzdb-bundle-always` feature (system zoneinfo first, the bundled copy as
fallback, as jiff's own lookup does), and `rp-ical` also depends on
`jiff-tzdb` only to report the bundled version in `tz::tzdb_version()`
(`system 2026f` or `bundled 2026a`). CalDAV request bodies are read by a
small namespace-aware XML reader in `rp-dav` (`xml.rs`, about 300 lines; no
DTDs, bounded depth) rather than a third-party crate, for the same reason
as the iCalendar codec: the design names no XML crate and we want our own
input limits. `cargo deny check` reports `chrono` as unmaintained
(RUSTSEC-2026-0543); that was already true on `main` through `imap-codec`,
and `rrule` keeps needing it.

### 2.2 Recurrence: expand on read

**Objects are stored once; instances are never materialised.** Each object
row carries a coarse UTC range (`first_start`, `last_end`, with `NULL` for
"never ends"). A time-range query selects candidate rows by range overlap in
SQL and expands the recurring ones in Rust inside the requested window.

Why not materialised instances: a rule without an end has no finite set, so
materialising needs a horizon and a background job to extend it; every edit
and every zone-rule update would rewrite many rows; and at the scale we
target (a few thousand objects per calendar, some tens recurring) expanding
the candidates of one window takes well under a millisecond each. Free/busy
uses the same path.

The stored range is only a pre-filter. To survive zone-rule changes without
reindexing, SQL widens the window by 24 hours on both sides; the exact test
happens after expansion.

### 2.3 Tables

Migration `0010_calendar.sql` (work package A). Times are Unix seconds in
`BIGINT`, ids come from the account's change sequence, and every table starts
with `account_id`, as the mail tables do. `account_id` is always the
**owner**.

```sql
CREATE TABLE calendar (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    -- The CalDAV path segment. Never changes.
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    -- '#RRGGBB', uppercase, or NULL.
    color TEXT,
    sort_order BIGINT NOT NULL DEFAULT 0,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    -- The owner's own view toggle (JMAP isVisible).
    is_visible BOOLEAN NOT NULL DEFAULT TRUE,
    -- 'all' or 'none': whether events here make the owner busy.
    availability TEXT NOT NULL DEFAULT 'all',
    -- IANA name for floating and all-day events, or NULL (server default).
    time_zone TEXT,
    created_at BIGINT NOT NULL,
    -- Sequence of the last change to the calendar or anything in it:
    -- the ctag and the sync token.
    modseq BIGINT NOT NULL,
    -- Sync tokens below this are no longer answerable.
    tombstone_floor BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, slug)
);
-- At most one default per account.
CREATE UNIQUE INDEX calendar_default ON calendar (account_id) WHERE is_default;

CREATE TABLE calendar_object (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    calendar_id BIGINT NOT NULL,
    -- The CalDAV path segment, as the client chose it ('<uid>.ics').
    resource_name TEXT NOT NULL,
    uid TEXT NOT NULL,
    -- The canonical iCalendar text (section 2.5).
    ical TEXT NOT NULL,
    size BIGINT NOT NULL,
    -- Sequence of the last change: with id, the ETag.
    modseq BIGINT NOT NULL,
    -- Sequence of the last change that matters to scheduling: Schedule-Tag.
    schedule_seq BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    -- Coarse UTC range of all instances. last_end NULL: never ends.
    first_start BIGINT NOT NULL,
    last_end BIGINT,
    is_recurring BOOLEAN NOT NULL,
    -- Lowercase address of ORGANIZER without 'mailto:', or NULL.
    organizer TEXT,
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, calendar_id, resource_name),
    -- One object per UID in the whole account (section 2.4).
    UNIQUE (account_id, uid)
);
CREATE INDEX calendar_object_range
    ON calendar_object (account_id, calendar_id, first_start, last_end);
CREATE INDEX calendar_object_modseq
    ON calendar_object (account_id, calendar_id, modseq);

-- Deleted or moved-away resources, for sync-collection.
CREATE TABLE calendar_tombstone (
    account_id TEXT NOT NULL REFERENCES account (id),
    calendar_id BIGINT NOT NULL,
    resource_name TEXT NOT NULL,
    modseq BIGINT NOT NULL,
    deleted_at BIGINT NOT NULL,
    PRIMARY KEY (account_id, calendar_id, resource_name)
);
CREATE INDEX calendar_tombstone_modseq
    ON calendar_tombstone (account_id, calendar_id, modseq);

-- A calendar shared with another account, and that account's own view of it.
CREATE TABLE calendar_share (
    account_id TEXT NOT NULL REFERENCES account (id),
    calendar_id BIGINT NOT NULL,
    grantee_id TEXT NOT NULL REFERENCES account (id),
    -- 'read' or 'write'.
    access TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    -- The sharee's overrides; NULL shows the owner's value.
    name TEXT,
    color TEXT,
    sort_order BIGINT NOT NULL DEFAULT 0,
    is_subscribed BOOLEAN NOT NULL DEFAULT TRUE,
    is_visible BOOLEAN NOT NULL DEFAULT TRUE,
    PRIMARY KEY (account_id, calendar_id, grantee_id)
);
CREATE INDEX calendar_share_grantee ON calendar_share (grantee_id);

-- Scheduling messages waiting to be delivered (section 6). Written in the
-- transaction of the change that caused them.
CREATE TABLE calendar_sched_outbox (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- The account that made the change and sends the message.
    account_id TEXT NOT NULL REFERENCES account (id),
    uid TEXT NOT NULL,
    -- 'REQUEST', 'CANCEL' or 'REPLY'.
    method TEXT NOT NULL,
    -- The sender's address (organizer or replying attendee), lowercase.
    sender TEXT NOT NULL,
    -- The recipient's address, lowercase.
    recipient TEXT NOT NULL,
    -- The complete iTIP VCALENDAR to deliver.
    itip TEXT NOT NULL,
    -- Send the iMIP email too (false for changes to past events).
    send_email BOOLEAN NOT NULL,
    created_at BIGINT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0,
    next_attempt_at BIGINT NOT NULL,
    lease_owner TEXT,
    lease_expires_at BIGINT,
    -- 'pending', 'done' or 'failed'.
    state TEXT NOT NULL DEFAULT 'pending',
    -- Local delivery already happened (a retry only sends the email).
    delivered_locally BOOLEAN NOT NULL DEFAULT FALSE,
    last_error TEXT
);
CREATE INDEX calendar_sched_outbox_due
    ON calendar_sched_outbox (next_attempt_at) WHERE state = 'pending';
CREATE INDEX calendar_sched_outbox_account ON calendar_sched_outbox (account_id);

-- Every existing account gets its default calendar.
UPDATE account SET change_seq = change_seq + 1;
INSERT INTO calendar (account_id, id, slug, name, is_default, created_at, modseq)
SELECT id, change_seq, 'default', 'Calendar', TRUE,
       CAST(EXTRACT(EPOCH FROM now()) AS BIGINT), change_seq
FROM account;
```

Migration `0011_calendar_imip.sql` (work package B):

```sql
-- Delivered messages that carry a calendar part and wait for the iMIP
-- worker (section 6.5). Written in the transaction that delivers the email.
CREATE TABLE calendar_imip_inbox (
    account_id TEXT NOT NULL REFERENCES account (id),
    email_id BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0,
    lease_owner TEXT,
    lease_expires_at BIGINT,
    -- 'pending', 'applied', 'ignored' or 'failed'.
    state TEXT NOT NULL DEFAULT 'pending',
    -- Why, as a stable code (section 6.5), for the banner and for support.
    outcome TEXT,
    PRIMARY KEY (account_id, email_id)
);
CREATE INDEX calendar_imip_inbox_due
    ON calendar_imip_inbox (created_at) WHERE state = 'pending';
```

`create_account` also creates the default calendar (`slug` `default`, name
`Calendar`, in the same transaction as the default mailboxes).

**Change log.** Calendar changes reserve from `account.change_seq` of the
**owner** and write `change_log` rows with the existing ops `c`, `u`, `d`:

| `kind` | `object_id` | Logged when |
|---|---|---|
| `calendar` | calendar id | A calendar is created, changed or destroyed; a share of it is granted, changed (including the sharee's own name, colour or toggles) or revoked |
| `calendar_event` | object id | An object is created, changed, moved or destroyed |
| `calendar_share` | 0 | In the **sharee's** account: a calendar was shared with it or a share ended. This is what moves the sharee's JMAP session state |

Every object change also sets `calendar.modseq` to the same sequence number.
A move between calendars updates both calendars and leaves a tombstone in the
source.

**Settled during implementation (2.3, 2.7, 2.8).** Granting, changing or
ending a share, and destroying a shared calendar, write the sharee's
`calendar_share` change-log row in the same transaction as the owner's
change (the sharee's JMAP session state must move with it). Those
transactions lock both accounts in account-id order, so they cannot
deadlock with each other; single-account writes lock one row. Deleting an
account also logs `calendar_share` in the account of everyone it had
shared with, and moves each owner's calendar `modseq` for shares it had
received. `calendar_imip_inbox` is not in the deletion list yet: the table
arrives with package B's migration 0011, and B adds it there
(`rp-store-postgres/src/calendar.rs`, `delete_account_calendars`). Any
change to a share (including the sharee's own name or colour) also moves
the calendar's `modseq`, so ctags change and clients re-read properties.

### 2.4 UID uniqueness

- One object holds every component of a UID: the master and all overrides.
- A UID exists **at most once per account**, across all its calendars. This
  is what RFC 6638 requires for scheduling objects and what the JMAP draft
  requires per account, and it makes "find my copy of this invitation" one
  indexed lookup.
- CalDAV: a PUT whose UID exists under another resource name in the same
  calendar fails with `CALDAV:no-uid-conflict` (with the `DAV:href` of the
  existing resource); in another calendar of the account, with
  `CALDAV:unique-scheduling-object-resource` (same body shape). A PUT that
  changes the UID of an existing resource fails with `CALDAV:no-uid-conflict`.
- JMAP: `alreadyExists` with `existingId`.
- UIDs are compared byte for byte, and are 1 to 512 octets without control
  characters.

### 2.5 Canonical text, ETag, tokens

- **Canonical text**: what the client sent, with line endings normalised to
  CRLF and a final CRLF, nothing else changed, unless scheduling rewrote
  properties (section 6). Objects created through JMAP are written by
  `rp-ical`.
- **ETag**: `"<object id>-<modseq>"`, a strong validator. It is the same for
  every user who can read the object. Ids are never reused, so a deleted and
  re-created resource never repeats an ETag.
- A PUT response carries `ETag` only when the stored text is byte-identical
  to the request body. If the server rewrote anything, it sends no `ETag` and
  the client fetches the object (RFC 4791 §5.3.4).
- **Schedule-Tag**: `"<object id>-<schedule_seq>"`. `schedule_seq` moves on
  every change except one where an attendee's client changed only its own
  per-attendee data (RFC 6638 §3.2.10).
- **ctag** (`CS:getctag`): `"<calendar modseq>"`.
- **Sync token**: `urn:rustpost:sync:<calendar id>:<calendar modseq>`.
- **JMAP state**: `account_state.state_seq` of the kind, as a decimal string,
  as for mail.

**Settled during implementation (2.5).** A PUT response carries `ETag` only
when nothing was rewritten **and** the request body, with line ends
normalised, is exactly what the codec writes back (blank lines, a BOM or a
missing final line end mean no `ETag`, and the client re-reads).
`Schedule-Tag` is sent on PUT and GET for scheduling objects. With the
`NoScheduling` planner every change moves `schedule_seq`.

### 2.6 Limits

| Limit | Value | Reported as |
|---|---|---|
| Object size | 1 MiB (1,048,576 octets) | `C:max-resource-size`; 403 `C:max-resource-size`; JMAP `tooLarge` |
| Attendees per component | 100 | `C:max-attendees-per-instance`; JMAP `maxParticipantsPerEvent` |
| Override components per object | 500 | 403 `C:valid-calendar-object-resource` |
| Content lines per object | 20,000 | 403 `C:valid-calendar-data` |
| Dates | 1900-01-01 to 2100-01-01 UTC | `C:min-date-time`, `C:max-date-time`; JMAP `minDateTime`, `maxDateTime` |
| Instances expanded per object per request | 1,000 | `C:max-instances`; extra instances are left out and logged |
| Instances returned per request | 10,000 | 403 `DAV:number-of-matches-within-limits`; JMAP `requestTooLarge` |
| Expanded query window | 366 days | JMAP `expandDurationTooLarge` |
| Free/busy window | 62 days | JMAP `tooLarge`; CalDAV 403 `C:max-date-time` |
| Calendars per account | 100 | 403 `DAV:quota-not-exceeded`; JMAP `overQuota` |
| Objects per calendar | 50,000 | same |
| Shares per calendar | 100 | JMAP `invalidProperties` |
| DAV request body | 1 MiB + 64 KiB | 413 |
| `calendar-multiget` hrefs | 1,000 | 403 `DAV:number-of-matches-within-limits` |

Calendar data does not count against the mail quota in v1.

### 2.7 Deleting an account

`delete_account` gains, before the existing table loop:

1. `DELETE FROM calendar_share WHERE grantee_id = $1` (shares it received),
   logging a `calendar` change in each owner's account.
2. `calendar_sched_outbox`, `calendar_imip_inbox`, `calendar_share`,
   `calendar_tombstone`, `calendar_object`, `calendar` join the list of
   tables deleted `WHERE account_id = $1`, in that order.

No scheduling messages are sent for the deleted account's events (as a
deleted account sends no more mail). Copies of its events in other users'
calendars stay.

### 2.8 Multi-node safety

- All state is in PostgreSQL. Nothing about calendars lives in memory except
  two derived caches: parsed zone data (jiff's) and the Basic auth cache
  (section 4.2), which only shortens a password check.
- Every calendar write first reserves from the owner's `change_seq`, which
  takes the account row lock: writes to one account are serialised, and
  `If-Match`, UID uniqueness and limits are checked inside that transaction.
- A change never spans two accounts in one transaction. What must reach
  another account (an invitation, a reply) goes through
  `calendar_sched_outbox`, written in the first transaction and applied by a
  leased worker in a second one. So there is no lock ordering between
  accounts and nothing to deadlock on.
- Both worker queues are claimed with `FOR UPDATE SKIP LOCKED` and a lease
  that expires, like the mail queue.
- After a commit, `rp-calendar` publishes the owner's account id on the bus
  (a wake-up without data, as for mail).

---

## 3. Domain API

Two new crates plus one protocol crate:

| Crate | Role | Depends on |
|---|---|---|
| `rp-ical` | iCalendar model, parser, writer, validation, time zones, recurrence, free/busy arithmetic. No I/O | `jiff`, `rrule`, `chrono` |
| `rp-calendar` | The calendar domain: the only API that reads or changes calendars. Permissions, scheduling, workers | `rp-ical`, `rp-store`, `rp-mail`, `rp-mime`, `rp-core`, `rp-bus` |
| `rp-dav` | CalDAV over HTTP: XML, methods, reports. Calls only `rp-calendar` | `rp-calendar`, `rp-ical`, `axum` |

`rp-jmap` gains calendar methods that call only `rp-calendar`. `rp-http`
mounts `rp-dav`. The store gets a second trait so calendar code does not
touch the mail trait:

```rust
// rp-store/src/calendar.rs — implemented by rp-store-postgres.
#[async_trait]
pub trait CalendarStore: Send + Sync + 'static { /* one method per operation below */ }
```

Only `rp-calendar` may call it.

### 3.1 `rp-ical` (signatures are the contract between packages A and B)

```rust
pub struct Param { pub name: String, pub values: Vec<String> }      // name uppercase
pub struct Line  { pub name: String, pub params: Vec<Param>, pub value: String }
// `value` is the raw value text (still escaped). Lines that were parsed and
// not modified are written back exactly as they were read.
pub struct Component { pub name: String, pub lines: Vec<Line>, pub children: Vec<Component> }
pub struct IcalObject { pub root: Component }                        // the VCALENDAR

pub struct Limits { pub max_size: usize, pub max_lines: usize, pub max_overrides: usize,
                    pub max_attendees: usize }
pub fn parse(text: &str, limits: &Limits) -> Result<IcalObject, IcalError>;
impl IcalObject {
    pub fn to_text(&self) -> String;              // CRLF, folded at 75 octets
    pub fn method(&self) -> Option<&str>;
    pub fn uid(&self) -> Option<&str>;
    pub fn master(&self) -> Option<&Component>;   // the VEVENT without RECURRENCE-ID
    pub fn overrides(&self) -> impl Iterator<Item = &Component>;
    /// Checks the rules of section 4.6 for a stored object.
    pub fn validate_stored(&self) -> Result<(), IcalError>;
    pub fn index(&self, floating: &TimeZone) -> ObjectIndex;
}
pub struct ObjectIndex { pub uid: String, pub first_start: i64, pub last_end: Option<i64>,
                         pub is_recurring: bool, pub organizer: Option<String>, pub sequence: i64 }

// Text helpers: escaping per RFC 5545 §3.3.11, parameter quoting with
// RFC 6868 carets, date and duration values.
pub mod value { /* text(), escape(), DateOrDateTime, Duration, CalAddress … */ }

pub mod tz {
    pub fn tzdb_version() -> String;              // for logs and `doctor`
    /// Section 7.1. Never fails: the worst case is a fixed offset.
    pub fn resolve(tzid: &str, object: &IcalObject) -> Resolved;
    pub struct Resolved { pub zone: jiff::tz::TimeZone, pub iana: Option<String> }
    /// A VTIMEZONE for an IANA zone, valid from `from_year` (section 7.1).
    pub fn vtimezone(iana: &str, from_year: i16) -> Option<Component>;
}

pub mod recur {
    pub struct Instance {
        /// RECURRENCE-ID in the master's local time; None for a non-recurring event.
        pub recurrence_id: Option<Local>,
        pub start: i64, pub end: i64,              // UTC seconds, end exclusive
        pub local_start: Local,                    // wall clock in the event's zone
        pub all_day: bool, pub floating: bool,
        /// Index into [master, overrides…] of the component that describes it.
        pub component: usize,
    }
    /// Instances that end after `from` and start before `to`, ascending.
    /// `floating` is the zone for floating and all-day times.
    pub fn expand(object: &IcalObject, from: i64, to: i64, floating: &TimeZone,
                  cap: usize) -> Expansion;
    pub struct Expansion { pub instances: Vec<Instance>, pub truncated: bool }
    /// Is `id` an instance of the object (from the rule, an RDATE or an override)?
    pub fn is_instance(object: &IcalObject, id: &Local) -> bool;
}

pub mod freebusy {
    pub enum Busy { Confirmed, Tentative, Unavailable }
    pub struct Period { pub start: i64, pub end: i64, pub busy: Busy }
    /// Sorts, merges and splits so periods do not overlap; where they did,
    /// Confirmed wins over Unavailable, which wins over Tentative.
    pub fn merge(periods: Vec<Period>) -> Vec<Period>;
}
```

### 3.2 `rp-calendar`

```rust
#[derive(Clone)]
pub struct Calendars { /* store, mail, bus, config */ }

/// Who is asking. Every operation takes it; there is no unchecked variant.
pub struct Actor<'a> { pub account: &'a Account }

/// A calendar as one user sees it: the owner's row merged with that user's
/// share row.
pub struct CalendarView {
    pub owner: AccountId, pub id: CalendarId, pub slug: String,
    pub name: String, pub description: Option<String>, pub color: Option<String>,
    pub sort_order: u32, pub is_default: bool, pub is_subscribed: bool, pub is_visible: bool,
    pub availability: Availability,           // All | None; always None for a sharee
    pub time_zone: Option<String>,
    pub access: Access,                       // Owner | Write | Read
    pub modseq: Seq, pub tombstone_floor: Seq,
    pub shares: Vec<Share>,                   // filled for the owner only
}
pub struct Share { pub grantee: AccountId, pub login: String, pub display_name: String,
                   pub access: ShareAccess /* Read | Write */ }

pub struct ObjectMeta { pub owner: AccountId, pub calendar: CalendarId, pub id: ObjectId,
                        pub resource_name: String, pub uid: String, pub modseq: Seq,
                        pub schedule_seq: Seq, pub size: u64, pub created_at: i64,
                        pub updated_at: i64 }
pub struct StoredObject { pub meta: ObjectMeta, pub ical: IcalObject }

pub enum Precondition { None, IfMatch(String), IfNoneMatch, IfScheduleTagMatch(String) }
pub struct PutOptions {
    pub precondition: Precondition,
    /// false: no scheduling at all (JMAP sendSchedulingMessages=false).
    pub schedule: bool,
    /// CalDAV `Schedule-Reply: F` on DELETE.
    pub schedule_reply: bool,
}
pub struct PutResult { pub meta: ObjectMeta, pub created: bool,
                       /// The stored text differs from what was given.
                       pub rewritten: bool }

impl Calendars {
    // --- calendars -------------------------------------------------------
    /// Own calendars plus those shared with the actor.
    pub async fn calendars(&self, actor: &Actor<'_>) -> Result<Vec<CalendarView>>;
    /// Calendars of `owner` the actor can see (all of them if actor is owner).
    pub async fn calendars_of(&self, actor: &Actor<'_>, owner: AccountId) -> Result<Vec<CalendarView>>;
    pub async fn calendar(&self, actor: &Actor<'_>, owner: AccountId, id: CalendarId) -> Result<CalendarView>;
    pub async fn create_calendar(&self, actor: &Actor<'_>, new: NewCalendar) -> Result<CalendarView>;
    /// Owner: everything. Sharee: name, color, sort_order, is_subscribed,
    /// is_visible, stored on the share row.
    pub async fn update_calendar(&self, actor: &Actor<'_>, owner: AccountId, id: CalendarId,
                                 change: CalendarChange) -> Result<CalendarView>;
    /// Owner only. Never sends scheduling messages. The default calendar
    /// cannot be destroyed (`Refused::DefaultCalendar`).
    pub async fn destroy_calendar(&self, actor: &Actor<'_>, id: CalendarId, remove_events: bool) -> Result<()>;
    pub async fn set_default_calendar(&self, actor: &Actor<'_>, id: CalendarId) -> Result<()>;

    // --- sharing (owner only) -------------------------------------------
    pub async fn share(&self, actor: &Actor<'_>, id: CalendarId, grantee: AccountId,
                       access: ShareAccess) -> Result<()>;       // grants or changes
    pub async fn unshare(&self, actor: &Actor<'_>, id: CalendarId, grantee: AccountId) -> Result<()>;
    /// Owners whose calendars the actor can see, for the JMAP session.
    pub async fn sharers(&self, actor: &Actor<'_>) -> Result<Vec<Account>>;

    // --- objects ---------------------------------------------------------
    pub async fn object(&self, actor: &Actor<'_>, owner: AccountId, id: ObjectId) -> Result<StoredObject>;
    pub async fn object_by_name(&self, actor: &Actor<'_>, owner: AccountId, calendar: CalendarId,
                                resource_name: &str) -> Result<StoredObject>;
    pub async fn object_by_uid(&self, actor: &Actor<'_>, owner: AccountId, uid: &str) -> Result<Option<StoredObject>>;
    /// Metadata of every object, for PROPFIND and full sync.
    pub async fn list(&self, actor: &Actor<'_>, owner: AccountId, calendar: CalendarId) -> Result<Vec<ObjectMeta>>;
    /// Objects with an instance in [from, to), unexpanded.
    pub async fn in_range(&self, actor: &Actor<'_>, owner: AccountId, calendar: CalendarId,
                          from: i64, to: i64) -> Result<Vec<StoredObject>>;
    /// Instances in [from, to) across calendars of one owner, ascending.
    pub async fn instances(&self, actor: &Actor<'_>, owner: AccountId, calendars: &[CalendarId],
                           from: i64, to: i64, floating: &TimeZone) -> Result<Vec<(ObjectMeta, Instance)>>;
    /// Changes after `since` (None: everything), for sync-collection.
    pub async fn changes(&self, actor: &Actor<'_>, owner: AccountId, calendar: CalendarId,
                         since: Option<Seq>, limit: usize) -> Result<SyncPage>;
    // SyncPage { changed: Vec<ObjectMeta>, removed: Vec<String> /* resource names */,
    //            token: Seq, more: bool }

    /// Creates or replaces an object. Validates, enforces permissions,
    /// uniqueness and limits, plans scheduling, stores, logs, publishes.
    pub async fn put(&self, actor: &Actor<'_>, owner: AccountId, calendar: CalendarId,
                     resource_name: &str, ical: IcalObject, options: PutOptions) -> Result<PutResult>;
    pub async fn delete(&self, actor: &Actor<'_>, owner: AccountId, calendar: CalendarId,
                        resource_name: &str, options: PutOptions) -> Result<()>;
    /// Within one owner only.
    pub async fn move_object(&self, actor: &Actor<'_>, owner: AccountId, from: CalendarId,
                             resource_name: &str, to: CalendarId, new_name: &str,
                             precondition: Precondition) -> Result<PutResult>;

    // --- free/busy -------------------------------------------------------
    /// Busy periods of a local user between two instants, merged. `None`
    /// if the address is not a local account. Any authenticated local user
    /// may ask about any local user.
    pub async fn free_busy(&self, actor: &Actor<'_>, address: &str, from: i64, to: i64,
                           exclude_uid: Option<&str>) -> Result<Option<Vec<Period>>>;
    /// The same for one calendar the actor can read (CalDAV free-busy-query).
    pub async fn calendar_free_busy(&self, actor: &Actor<'_>, owner: AccountId, calendar: CalendarId,
                                    from: i64, to: i64) -> Result<Vec<Period>>;

    // --- invitations by email (work package B) --------------------------
    pub async fn invite(&self, actor: &Actor<'_>, email: EmailId) -> Result<Option<Invite>>;
    pub async fn act_on_invite(&self, actor: &Actor<'_>, email: EmailId, action: InviteAction,
                               calendar: Option<CalendarId>) -> Result<InviteOutcome>;

    // --- workers, run by the node's scheduler role ----------------------
    pub async fn run_sched_outbox(&self, node: &str) -> Result<usize>;
    pub async fn run_imip_inbox(&self, node: &str) -> Result<usize>;
    pub async fn purge(&self, now: i64) -> Result<u64>;   // tombstones, finished queue rows
}
```

`CalendarError` has the same shape as `MailError`: `NotFound`, `Forbidden`,
`PreconditionFailed`, `Refused(Refusal)`, `Invalid(IcalError)`, `Store`,
`Mail`. `Refusal` values: `UidConflict { existing: String }`,
`UidInOtherCalendar { existing: String }`, `UidChanged`, `TooLarge`,
`TooManyAttendees`, `TooManyObjects`, `TooManyCalendars`, `DefaultCalendar`,
`CalendarHasEvents`, `InvalidName`, `InvalidColor`, `InvalidTimeZone`,
`NotLocalUser`, `ShareWithSelf`, `ScheduledEventInSharedCalendar`,
`PrivateEvent`, `NotOrganizerChange`, `DateOutOfRange`. Each protocol maps
them to its own errors (sections 4.7 and 5.9).

**Settled during implementation (3.1, 3.2).** The API is as above with
these differences, which package B builds on:

- `Line` and `Component` carry a private snapshot of the text they were
  parsed from (that is how unchanged lines are written back byte for byte),
  so they are built with `Line::new(name, value)` (`Line::text_value` for
  TEXT, `with_param`, `set_param`) and `Component::new(name)`, not with
  struct literals. `Component` has `prop`, `props`, `value`, `set`, `push`,
  `remove`, `children_named`; `IcalObject` adds `new`, `events()` (master
  first, then overrides: what `Instance::component` indexes; with no master
  the overrides start at 0), `events_mut`, `master_mut`, `timezones`,
  `timezone(tzid)`, `is_scheduling()`. `recur::Local` is
  `jiff::civil::DateTime`; `rp_ical` re-exports `jiff` and `TimeZone`.
  `IcalError` variants name their CalDAV precondition (`TooLarge`,
  `TooManyLines`, `Syntax`, `TooManyOverrides`, `TooManyAttendees`,
  `UnsupportedComponent`, `InvalidObject`, `BeforeMinDate`,
  `AfterMaxDate`). `Limits::STORED` holds section 2.6's values.
  `IcalObject::index` accepts `floating` but bounds floating and all-day
  objects for every zone (local time read as UTC, minus 14 hours, plus 12)
  as 7.2 says. `tz` also has `iana(name)`, `zone_of`, `instant`,
  `to_instant`, `to_local`, `local_in`; `freebusy` has `clip`.
- **`Refusal` has two more values: `TooManyShares` (JMAP
  `invalidProperties`) and `TooManyInstances` (CalDAV 403
  `D:number-of-matches-within-limits`, JMAP `requestTooLarge`).** In
  `UidConflict { existing }` and `UidInOtherCalendar { existing }`,
  `existing` is the existing object's id in decimal (JMAP `existingId` is
  `K` + it; CalDAV looks up the href).
- `Calendars::new(store, mail, Config { default_time_zone })` returns an
  error for an unknown zone; `with_planner(Arc<dyn Planner>)` installs the
  real planner. Extra methods: `calendar_by_slug`, `objects_by_names`,
  `principal`, `principal_by_address`, `search_principals`, `addresses`,
  `floating_zone(view)`, `default_time_zone()`, `mail()`.
  `ObjectMeta::etag()` and `schedule_tag()` give the quoted tags.
  `valid_slug` and `valid_resource_name` are exported.
- `NewCalendar` has `name`, `slug` (None: a UUID), `description`, `color`,
  `sort_order`, `is_visible`, `availability`, `time_zone`;
  `NewCalendar::named(name)` fills defaults. In `CalendarChange`, `name`
  and `color` are `Option<Option<String>>`: `Some(None)` resets a sharee's
  copy to the owner's value (and is `InvalidName` for the owner's name).
- `changes()` answers `PreconditionFailed` for a token below the
  tombstone floor or ahead of the calendar; a full sync (`None`) lists no
  removals.
- An invalid stored-object date maps to `Invalid(IcalError::BeforeMinDate
  | AfterMaxDate)`, not `Refused(DateOutOfRange)`.
- `src/sched/mod.rs` holds placeholders (`Invite`, `InviteAction`,
  `InviteOutcome`, `invite`, `act_on_invite`, `run_sched_outbox`,
  `run_imip_inbox`, `purge_queues`) for package B to replace whole.

### 3.3 Permissions

One function decides, and every operation calls it:

| Operation | Owner | Sharee `write` | Sharee `read` | Others |
|---|---|---|---|---|
| See the calendar, list and read objects | yes | yes | yes | not found |
| Create, change, move, delete objects **without attendees** | yes | yes | forbidden | not found |
| Create, change, delete objects **with attendees** | yes | forbidden (`ScheduledEventInSharedCalendar`) | forbidden | not found |
| Read an object with `CLASS:PRIVATE` or `CONFIDENTIAL` | yes | redacted | redacted | not found |
| Change or delete such an object | yes | forbidden (`PrivateEvent`) | forbidden | not found |
| Change calendar name, colour, order, visibility | own values | own copy | own copy | not found |
| Change description, time zone, availability; delete; share | yes | forbidden | forbidden | not found |
| Free/busy of the owner | yes | yes | yes | yes (any local user) |

"Not found" rather than "forbidden" for strangers, so calendar ids and slugs
do not leak.

- **Redacted** means the reader gets, per component, only `UID`, `DTSTAMP`,
  `DTSTART`, `DTEND`, `DURATION`, `RRULE`, `RDATE`, `EXDATE`,
  `RECURRENCE-ID`, `TRANSP`, `STATUS`, `CLASS`, plus the needed `VTIMEZONE`s.
  The ETag is unchanged.
- **Alarms belong to the owner.** A sharee never receives `VALARM`
  components (CalDAV) or `alerts` (JMAP), and alarms in a sharee's write are
  dropped while the owner's are kept. Per-user alarms on shared calendars are
  not in v1.
- A sharee cannot move objects between accounts. Moving within the owner's
  calendars needs `write` on both.
- Shares may name any enabled local account on the server (v1 is one
  tenant). Sharing with oneself is refused.

**Settled during implementation (3.3).** A `write` sharee creating an event
that is already private is refused like changing one (`PrivateEvent`).

### 3.4 Scheduling hook (the seam between packages A and B)

`put` and `delete` call a planner before they write. Package A ships the
trait and a planner that does nothing; package B ships the real one.

```rust
pub struct ObjectChange<'a> {
    pub owner: &'a Account,
    /// Every address of the owner, lowercase.
    pub owner_addresses: &'a [String],
    pub old: Option<&'a IcalObject>,
    pub new: Option<&'a IcalObject>,          // None: delete
    pub schedule_reply: bool,
    pub now: i64,
}
pub struct Plan {
    /// The object to store instead of `new` (SEQUENCE, SCHEDULE-STATUS …).
    pub rewritten: Option<IcalObject>,
    pub messages: Vec<OutboxMessage>,          // rows for calendar_sched_outbox
    pub schedule_changed: bool,                // moves schedule_seq
}
pub trait Planner: Send + Sync + 'static {
    /// Pure: no I/O. Refuses illegal changes (`NotOrganizerChange`).
    fn plan(&self, change: &ObjectChange<'_>) -> Result<Plan, Refusal>;
}
```

The store writes the object, the tombstones, the change log and the outbox
rows in one transaction:
`CalendarStore::put_object(owner, NewObject, precondition, Vec<OutboxMessage>)`.

---

**Settled during implementation (3.4, package B).**

- `ObjectChange` gains `local_attendees: &[String]`: the attendee
  addresses of `old` and `new` that belong to local accounts. `put` and
  `delete` look them up before planning, so the planner stays pure and
  still writes `SCHEDULE-STATUS=1.2` (local) or `1.1` (email) at once.
- The planner is consulted only when `PutOptions::schedule` is true. With
  `sendSchedulingMessages: false` the object is stored as given: no
  `SEQUENCE` bump, no `SCHEDULE-STATUS`; a later message still goes out
  because an equal `SEQUENCE` with a newer `DTSTAMP` counts as newer.
- `Calendars::with_authserv_id(hostname)` gives the trust checks of 6.6
  the authserv-id to read; the binary passes `hostname`. Local delivery
  (`rp-queue`) writes its `Authentication-Results` with
  `rp_queue::Config::authserv_id`, also the top-level `hostname` (not
  `[outbound] hostname`), so both sides name the same host.
- The queue block of `CalendarStore` is `enqueue_sched_messages` (rows
  outside any object change: declining an invitation that was never
  stored), `claim_sched_outbox`, `mark_sched_delivered_locally`,
  `finish_sched_outbox` (`SchedFinish::{Done, Retry, Failed}`),
  `claim_imip_inbox`, `finish_imip_inbox`, `retry_imip_inbox`,
  `imip_status` and `purge_sched_queues`. Their SQL is in
  `rp-store-postgres/src/sched_queue.rs`; the outbox's due rule also
  requires no older pending row for the same account, UID and recipient.
  An unleased iMIP row's `lease_expires_at` doubles as "not before" after
  a retry.


## 4. CalDAV

### 4.1 URL layout

Everything is under `/dav/`, on the same HTTPS listener as the webmail.
`<acct>` is the account id (a UUID): stable when a login changes and free of
characters that need escaping.

| Path | Resource |
|---|---|
| `/.well-known/caldav` | 301 to `/dav/`, for every method, without authentication |
| `/dav/` | Root. Answers `current-user-principal` |
| `/dav/principals/<acct>/` | The user's principal |
| `/dav/calendars/<acct>/` | Calendar home |
| `/dav/calendars/<acct>/<slug>/` | An own calendar |
| `/dav/calendars/<acct>/shared.<owner acct>.<calendar id>/` | A calendar shared with `<acct>`, in the sharee's home |
| `/dav/calendars/<acct>/<collection>/<resource name>` | An object |
| `/dav/calendars/<acct>/inbox/` | Scheduling inbox (always empty) |
| `/dav/calendars/<acct>/outbox/` | Scheduling outbox (free/busy POST only) |

- A user can only address their own principal and home. Any other `<acct>`
  is 404. Other users' principals appear only in `DAV:owner` and
  `principal-property-search` results, and a `PROPFIND` on them returns
  `displayname` and `calendar-user-address-set` only.
- Slugs of calendars created by MKCALENDAR are the last path segment the
  client chose, if it matches `[A-Za-z0-9._-]{1,64}` and is not `inbox`,
  `outbox` or starts with `shared.`; otherwise 403. Calendars created in the
  webmail get a lowercase UUID.
- Resource names are 1 to 255 octets, no `/`, no control characters. They are
  stored as sent and compared exactly (percent-decoded).
- Shared calendars are shown **inside the sharee's home** because Apple
  Calendar and Thunderbird list one home; a second `calendar-home-set` entry
  is not reliably followed **(unverified)**. The alias has the owner's
  objects, ETags, ctag and sync token. A sharee who set `is_subscribed`
  false does not see the alias.
- `rp-http` adds `dav` to its reserved first segments so these paths never
  fall through to the webmail's `index.html`.

### 4.2 Authentication and transport

- HTTP Basic only, with the account login and password, checked by
  `Mail::authenticate`. Missing or wrong credentials: 401 with
  `WWW-Authenticate: Basic realm="RustPost", charset="UTF-8"`.
- TLS is required. On a listener without TLS (`allow_insecure_http`,
  development only) Basic is accepted with the same loud warning as the
  webmail.
- The session cookie is **ignored** on `/dav/` and `/.well-known/caldav`,
  and these routes are **outside the CSRF middleware** (DAV clients send no
  `X-RustPost-Request` header). In exchange, any DAV request carrying an
  `Origin` header that is not the server's own origin is refused with 403,
  so a web page cannot ride on Basic credentials a browser cached.
- Failed logins go through the same `LoginLimiter` as the web login, keyed
  by client address and login; over the limit is 429 with `Retry-After`.
- **Password check cache.** Clients send Basic on every request and Argon2
  costs tens of milliseconds, so each node keeps an in-memory map from
  `HMAC-SHA256(per-process random key, login NUL password)` to the account
  id, for 60 seconds, at most 10,000 entries. A password change or a
  disabled account therefore takes up to 60 seconds to cut off DAV on other
  nodes. This is a cache, not session state.
- `rp-http`'s common security headers apply. Responses carry
  `DAV: 1, 3, access-control, calendar-access, calendar-auto-schedule`.
  No class 2: there is no locking.

**Settled during implementation (4.2).** The scheduling workers run on
nodes with `[outbound] queue_worker = true` (there is no separate scheduler
role); the tombstone purge runs hourly on every node (it is idempotent).
The node logs the zone database version when calendars are enabled.

### 4.3 Methods

| Method | On | Behaviour |
|---|---|---|
| `OPTIONS` | anything | `Allow` and `DAV` headers. No authentication needed |
| `PROPFIND` | anything | Depth 0 or 1. `Depth: infinity` is 403 `DAV:propfind-finite-depth`. `allprop` returns the WebDAV live properties only (RFC 4791 says CalDAV properties are not in `allprop`); `propname` is supported |
| `PROPPATCH` | calendar | Sets `DAV:displayname`, `A:calendar-color`, `A:calendar-order`, `C:calendar-description`, `C:calendar-timezone`, `C:schedule-calendar-transp`. A sharee can set the first three (stored on the share). Anything else in the request gets 403 in its own `propstat`; the supported ones are still applied |
| `MKCALENDAR` | new path in own home | Creates a calendar with the properties given. A `C:supported-calendar-component-set` in the request must include `VEVENT` or be absent, else 403 (note below the table) |
| `MKCOL` (RFC 5689) | new path in own home | Same as MKCALENDAR when the body's `resourcetype` has `C:calendar`; plain collections are 403 |
| `GET`, `HEAD` | object | `Content-Type: text/calendar; charset=utf-8; component=VEVENT`, `ETag`, `Schedule-Tag` (scheduling objects), `Last-Modified`. On a collection: 405 |
| `PUT` | object | Creates or replaces. Honours `If-Match`, `If-None-Match: *`, `If-Schedule-Tag-Match`. 201 or 204. `ETag` only if stored unchanged (section 2.5); `Schedule-Tag` on scheduling objects |
| `DELETE` | object | Honours `If-Match`, `If-Schedule-Tag-Match`, `Schedule-Reply`. 204 |
| `DELETE` | own calendar | Deletes it with its objects, without scheduling messages. The default calendar: 403. A shared alias: sets the sharee's `is_subscribed` false. Inbox, outbox, home: 403 |
| `MOVE` | object | To another calendar of the same home with `Destination`; `Overwrite: F` semantics only (an existing destination is 412). Across homes or aliases of different owners: 403 |
| `REPORT` | see 4.5 | |
| `POST` | outbox | Free/busy request (section 4.8) |
| `COPY`, `LOCK`, `UNLOCK`, `ACL` | anything | 405. (A copy would duplicate a UID.) |

A MKCALENDAR or MKCOL whose component set leaves out `VEVENT` (iOS asks for a
`VTODO`-only list for Reminders) is refused with a plain 403; when `VEVENT` is
listed the calendar is created VEVENT-only whatever else was listed.

A PUT to a path whose collection does not exist is 409. A PUT with a media
type other than `text/calendar` is 415 `C:supported-calendar-data`.

**Settled during implementation (4.3).** A PROPFIND without a `Depth`
header is answered as `Depth: 0` rather than `infinity`, which no target
client relies on. `GET` with a matching `If-None-Match` is 304. A MOVE
between two owners' calendars is 403; to a missing collection, 409.

### 4.4 Properties

Namespaces: `D` = `DAV:`, `C` = `urn:ietf:params:xml:ns:caldav`, `CS` =
`http://calendarserver.org/ns/`, `A` = `http://apple.com/ns/ical/`. A
property not listed for a resource is reported 404 in its `propstat`.

**Every resource**: `D:resourcetype`, `D:displayname`,
`D:current-user-principal`, `D:owner`, `D:current-user-privilege-set`,
`D:supported-report-set`, `D:acl` (read-only, section 4.9).

**Root `/dav/`**: `D:resourcetype` (collection), `D:current-user-principal`.

**Principal**: `D:resourcetype` (`D:principal`), `D:displayname` (the
account's display name), `D:principal-URL`, `C:calendar-home-set` (one href),
`C:calendar-user-address-set` (one `mailto:` href per address of the account;
the login first, with attribute `preferred="1"`), `C:calendar-user-type`
(`INDIVIDUAL`), `C:schedule-inbox-URL`, `C:schedule-outbox-URL`,
`CS:email-address-set`, `D:principal-collection-set` (`/dav/principals/`),
`D:group-membership` (empty), `D:supported-report-set`.

**Calendar home**: `D:resourcetype` (collection), `D:displayname`,
`D:sync-token` is **not** offered here (sync is per calendar),
`C:supported-calendar-component-set` is not offered here.

**Calendar**:

| Property | Value |
|---|---|
| `D:resourcetype` | `D:collection`, `C:calendar`; plus `CS:shared` on a sharee's alias and `CS:shared-owner` on an owner's calendar that has shares |
| `D:displayname` | The viewer's name for it |
| `C:calendar-description` | Owner's description |
| `A:calendar-color` | `#RRGGBBFF`. Accepted on write as `#RGB`, `#RRGGBB` or `#RRGGBBAA`; alpha is dropped |
| `A:calendar-order` | The viewer's sort order |
| `C:supported-calendar-component-set` | `<C:comp name="VEVENT"/>` only |
| `C:supported-calendar-data` | `text/calendar` version `2.0` |
| `C:calendar-timezone` | A VTIMEZONE for the calendar's zone, when one is set. On write, the TZID is resolved (section 7.1) and only the IANA name is stored |
| `C:schedule-calendar-transp` | `opaque` for availability `all`, `transparent` for `none` |
| `C:max-resource-size`, `C:min-date-time`, `C:max-date-time`, `C:max-instances`, `C:max-attendees-per-instance` | Section 2.6 |
| `CS:getctag` | Section 2.5 |
| `D:sync-token` | Section 2.5 |
| `D:supported-report-set` | `calendar-query`, `calendar-multiget`, `free-busy-query`, `sync-collection`, `expand-property` |
| `D:current-user-privilege-set` | Owner: `read`, `write`, `write-properties`, `write-content`, `bind`, `unbind`, `read-current-user-privilege-set`, `C:read-free-busy`. `write` sharee: the same (property writes land on the share). `read` sharee: `read`, `read-current-user-privilege-set`, `C:read-free-busy` |
| `D:owner` | The owner's principal href |

**Object**: `D:getetag`, `D:getcontenttype`, `D:getcontentlength`,
`D:getlastmodified`, `D:resourcetype` (empty), `C:schedule-tag` (scheduling
objects), `C:calendar-data` (in reports).

**Inbox**: `D:resourcetype` (`D:collection`, `C:schedule-inbox`),
`C:schedule-default-calendar-URL` (the default calendar; PROPPATCH on it
changes the default), `D:sync-token` (constant), `CS:getctag` (constant).
**Outbox**: `D:resourcetype` (`D:collection`, `C:schedule-outbox`).

**Settled during implementation (4.4).** `D:getcontentlength` in listings
is the stored size; a sharee's redacted copy can be shorter (GET's
`Content-Length` is exact). Other users' principals also show
`D:resourcetype` and `D:principal-URL`. The home reports owner privileges
(so clients may MKCALENDAR), the inbox `C:schedule-deliver` and the outbox
`C:schedule-send`. `C:calendar-data` and `C:schedule-tag` may be asked for
in PROPFIND as well as in reports.

### 4.5 Reports

| Report | On | Supported |
|---|---|---|
| `C:calendar-query` | calendar | `comp-filter` VCALENDAR > VEVENT with `time-range`, `prop-filter` (`text-match` with collation `i;ascii-casemap` or `i;unicode-casemap`, `is-not-defined`, `time-range`), `param-filter`, nested VALARM `comp-filter`. A time range is pushed into SQL; the rest is evaluated on the candidates. A filter for VTODO or VJOURNAL returns nothing |
| `C:calendar-multiget` | calendar or home | By href. An href that does not exist gets a 404 `response` |
| `D:sync-collection` | calendar | `sync-level` 1 only (`infinite` is 403). Empty token: every object. `D:limit`/`D:nresults` honoured; when more remain, the page ends with a `response` for the collection with status 507 and the token to continue from (RFC 6578 §3.6). A token for another calendar, malformed, or below `tombstone_floor`: 403 `D:valid-sync-token` |
| `C:free-busy-query` | calendar | Returns a `VFREEBUSY` (`text/calendar`), from the same computation as section 6.7 restricted to that calendar |
| `D:expand-property` | principal | For the properties above; unknown ones come back empty |
| `D:principal-property-search` | `/dav/principals/` | Matches `D:displayname` and `C:calendar-user-address-set` by case-insensitive substring over enabled local accounts; at most 20 results; a query shorter than 2 characters returns nothing |
| `D:principal-search-property-set` | `/dav/principals/` | Lists those two properties |

`C:calendar-data` in a report request: `C:expand` is honoured (the object
comes back as separate instances in UTC, without `RRULE`);
`C:limit-recurrence-set`, `C:limit-freebusy-set` and partial retrieval
(`C:comp`/`C:prop` children) are **ignored**: the whole object is returned.
This is a known deviation from RFC 4791 §9.6; all four target clients ask
for whole objects **(unverified)**.

Tombstones are kept 30 days. `purge` deletes older ones and raises
`tombstone_floor` to the highest `modseq` it removed; a client that was away
longer gets `valid-sync-token` and does a full sync.

**Settled during implementation (4.5).** A `C:time-range` inside a nested
`VALARM` comp-filter is not evaluated: any alarm matches. A sync-collection
without `D:nresults` returns everything (up to the 50,000-object limit) in
one page. `C:expand` keeps all-day instances as `VALUE=DATE`.

### 4.6 What a stored object must be

A PUT body is refused (403, precondition in brackets) unless:

- it parses, within the limits [`C:valid-calendar-data`];
- it is one `VCALENDAR` with no `METHOD`, containing only `VEVENT` and
  `VTIMEZONE` components [`C:valid-calendar-object-resource`; a `VTODO`,
  `VJOURNAL` or `VFREEBUSY`: `C:supported-calendar-component`];
- it has at least one `VEVENT`, all `VEVENT`s share one `UID`, at most one
  has no `RECURRENCE-ID`, and no two have the same `RECURRENCE-ID`
  [`C:valid-calendar-object-resource`];
- each `VEVENT` has `DTSTART`, not both `DTEND` and `DURATION`, an end not
  before its start, at most one `RRULE`, and dates inside the range of
  section 2.6 [`C:valid-calendar-object-resource`, or `C:min-date-time` /
  `C:max-date-time`];
- its size and attendee count are within limits [`C:max-resource-size`,
  `C:max-attendees-per-instance`].

Everything else is accepted and kept: unknown properties and parameters,
`X-` components inside events, alarms of any action, an unknown `TZID`, an
`EXRULE` (kept, not expanded), an `RRULE` we cannot expand (kept; the event
then counts as its first instance only). A server that refuses a client's
event loses that client's data, so validation stops at what we cannot store
coherently.

### 4.7 Errors

Precondition failures are 403 (409 where RFC 4918 says so) with:

```xml
<?xml version="1.0" encoding="utf-8"?>
<D:error xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <C:no-uid-conflict><D:href>/dav/calendars/…/default/abc.ics</D:href></C:no-uid-conflict>
</D:error>
```

`Content-Type: application/xml; charset=utf-8`. Other statuses have no body
or a one-line `text/plain` reason.

| Situation | Status | Element |
|---|---|---|
| `If-Match`, `If-None-Match`, `If-Schedule-Tag-Match` failed | 412 | — |
| Not allowed by sharing | 403 | `D:need-privileges` with the resource and privilege |
| Sharee writes an event with attendees | 403 | `C:allowed-organizer-scheduling-object-change` |
| Attendee changes organizer-owned data | 403 | `C:allowed-attendee-scheduling-object-change` |
| UID conflicts | 403 | `C:no-uid-conflict`, `C:unique-scheduling-object-resource` |
| Invalid data | 403 | Section 4.6 |
| Limits | 403 | Section 2.6 |
| Unknown resource, or another user's | 404 | — |
| Parent missing | 409 | — |
| Malformed XML or missing required element | 400 | — |
| Unsupported report | 403 | `D:supported-report` |

### 4.8 Scheduling over CalDAV (RFC 6638): how much

**Implicit scheduling only.** The server advertises `calendar-auto-schedule`
and does the work described in section 6 whenever a PUT or DELETE changes a
scheduling object (one with `ORGANIZER` and at least one `ATTENDEE`).

- `SCHEDULE-AGENT` on an `ATTENDEE` (or on `ORGANIZER`, for attendees) is
  honoured: `SERVER` (default) is ours; `CLIENT` and `NONE` mean we send
  nothing for that participant and do not touch `SCHEDULE-STATUS`.
- After planning, the server writes `SCHEDULE-STATUS` on each `ATTENDEE` it
  handled: `1.2` (delivered to a local calendar), `1.1` (email queued),
  `3.7` (not a usable address), `5.1` (delivery failed for good; set later
  by the worker). Because of this the stored object differs from the request
  and the PUT response has no `ETag`.
- `Schedule-Reply: F` on a DELETE by an attendee suppresses the decline.
- `If-Schedule-Tag-Match` and `Schedule-Tag` are implemented.
- **Inbox**: exists, is always empty, accepts nothing. Invitations are
  applied straight to the attendee's default calendar with
  `PARTSTAT=NEEDS-ACTION`, which is how clients then show them
  **(unverified for Apple's notification list)**.
- **Outbox**: accepts `POST` of a `text/calendar` `VFREEBUSY` with
  `METHOD:REQUEST` whose `ORGANIZER` is one of the user's addresses. The
  answer is a `C:schedule-response` with one `C:response` per `ATTENDEE`:
  `2.0;Success` and a `C:calendar-data` `VFREEBUSY` reply for local users,
  `3.7;Invalid calendar user` for everyone else. Any other POST (an event
  `REQUEST`, as pre-RFC 6638 clients sent) is 403 `C:valid-scheduling-message`:
  clients must write the event and let the server send.

**Settled during implementation (4.7, 4.8).** `PrivateEvent` is 403
`D:need-privileges` naming `D:write-content`. An outbox POST whose
`ORGANIZER` is not one of the user's addresses is 403
`C:organizer-allowed`.

### 4.9 Shares as ACL

`D:acl` on a calendar is read-only and lists: an ACE for the owner
(`D:all`), and one per share (`D:read` plus `C:read-free-busy`, and
`D:write` for `write`), each with `D:protected`. The `ACL` method is 405 and
`D:acl` cannot be set: shares are managed in the webmail.

### 4.10 Client behaviour the implementation must honour

Sourced from each client's documentation and long-known behaviour. Items
marked **(verify)** must be confirmed with the real client during package A's
manual test pass and corrected here if wrong.

**Apple Calendar (macOS, iOS)**

- Setup asks for a server name and user; it then does `PROPFIND` on
  `/.well-known/caldav`, follows the redirect, reads `current-user-principal`,
  then the principal, then the home with `Depth: 1`. Every link of that chain
  must answer 207 with absolute-path hrefs.
- iOS creates no calendar and hides the account's calendars if a collection
  lacks `supported-calendar-component-set` or lists `VTODO` only **(verify)**.
  We always return VEVENT.
- Colours are `A:calendar-color` as `#RRGGBBAA`; order is
  `A:calendar-order`. macOS sets both right after MKCALENDAR in a PROPPATCH
  and expects 200 for them.
- It PROPPATCHes properties we do not keep (default alarms
  `C:default-alarm-vevent-datetime` and `-date`, `A:refreshrate`, and
  others). Each must get its own 403 `propstat`; the request as a whole must
  be 207, never 4xx **(verify that 403 propstats do not trigger an error
  badge)**.
- New events are PUT to `<UUID>.ics` with `If-None-Match: *`; edits use
  `If-Match`. It reads back the object when no `ETag` is returned.
- It stores `X-APPLE-*` properties, `X-WR-ALARMUID`, `ACKNOWLEDGED` and a
  placeholder alarm marked `X-APPLE-DEFAULT-ALARM`. All are kept verbatim.
- Invitations: it relies on implicit scheduling, shows events with
  `PARTSTAT=NEEDS-ACTION` as invitations, answers by PUTting the object with
  its own `PARTSTAT` changed, and uses the outbox POST for the availability
  panel. It needs `schedule-inbox-URL` and `schedule-outbox-URL` to enable
  any of that **(verify)**.
- Deleting an invitation on iOS sends a DELETE; we turn it into a decline
  (section 6.3).
- It treats a calendar as read-only from `current-user-privilege-set`
  **(verify)**.

**Thunderbird**

- Calendar setup takes a user name and a location, and discovers through
  `/.well-known/caldav`, `current-user-principal` and `calendar-home-set`.
- It uses `sync-collection` when `supported-report-set` lists it, else
  ctag plus ETag listing plus multiget. Both must work.
- It decides whether the server schedules from `calendar-auto-schedule` in
  the `DAV` header together with a `schedule-outbox-URL`; then it sets
  `SCHEDULE-AGENT=SERVER`, uses the outbox for free/busy and sends no email
  itself. Without them it sends its own iMIP mail **(verify; if it still
  sends email, attendees get two invitations)**.
- It reads the colour from `A:calendar-color`.
- It marks a calendar read-only when `current-user-privilege-set` lacks
  write privileges **(verify)**.

**DAVx5 (Android)**

- Discovery follows RFC 6764: DNS `SRV`/`TXT` for the mail domain, then
  `/.well-known/caldav`, then principal and home. `rustpost dns` should
  print `_caldavs._tcp` SRV records (a follow-up for the admin DNS list; not
  required for login by URL).
- It needs `supported-calendar-component-set` to decide which collections
  are event calendars, and `current-user-privilege-set` (`write-content`,
  `bind`, `unbind`) to decide read-only.
- It syncs with `sync-collection` when offered and handles the 507
  truncation response; otherwise it lists ETags. It also sends a time-range
  `calendar-query` when the user limits past events.
- It creates calendars with `MKCALENDAR` or extended `MKCOL` **(verify
  which)**; both work.
- It does no scheduling itself: attendees edited on the phone arrive in a
  PUT, and the server must send. It processes nothing from the inbox.
- Android's calendar storage cannot keep every iCalendar feature; DAVx5
  preserves unknown properties in a side column and sends them back, so we
  must not assume a PUT from it is a deliberate removal **(verify with an
  event that has `X-` properties)**.

**Classic Outlook with CalDav Synchronizer**

- Configured with the DAV URL (`https://host/dav/`), user and password; it
  can also discover from `/.well-known/caldav`.
- It syncs by time-range `calendar-query` for ETags and then multiget; it
  does not need `sync-collection`.
- It writes Windows time zone names (`W. Europe Standard Time`) with a
  `VTIMEZONE`, unless its IANA option is on. Section 7.1 resolves them.
- It writes `X-MICROSOFT-CDO-*`, `X-ALT-DESC` (HTML description) and
  sometimes `ORGANIZER` without attendees. Kept verbatim; an `ORGANIZER`
  alone does not make a scheduling object.
- Outlook sends its own meeting requests by email; the add-in marks
  attendees `SCHEDULE-AGENT=CLIENT` so the server stays silent **(verify
  the default setting)**.

---

## 5. Webmail API

**Decision: a subset of JMAP for Calendars (`draft-ietf-jmap-calendars-35`)
with JSCalendar 2.0 objects, plus three small RustPost methods.** Reasons:
the webmail already has a typed JMAP client with batching and result
references, and calendars reuse its `get`/`set`/`query` machinery unchanged;
the draft is in the RFC Editor queue, so the shapes are about to be stable;
and the three gaps (free/busy for a list of addresses that may not be local,
and acting on an invitation that is still an email) are things the draft
models through principals and blob parsing, which would cost several round
trips and a principal directory we do not need otherwise.

All conventions of `docs/web-api.md` apply: cookie session, CSRF header,
opaque ids, method errors as JMAP errors.

### 5.1 Session

`GET /jmap/session` changes:

- `capabilities` gains `"urn:ietf:params:jmap:calendars": {}`,
  `"urn:ietf:params:jmap:principals": {}` and
  `"https://rustpost.org/ns/jmap/calendars": {}`.
- The user's own account gains, in `accountCapabilities`:

  ```json
  "urn:ietf:params:jmap:calendars": {
    "maxCalendarsPerEvent": 1,
    "minDateTime": "1900-01-01T00:00:00Z",
    "maxDateTime": "2100-01-01T00:00:00Z",
    "maxExpandedQueryDuration": "P366D",
    "maxParticipantsPerEvent": 100,
    "mayCreateCalendar": true
  },
  "urn:ietf:params:jmap:principals": { "currentUserPrincipalId": "P0193…" },
  "https://rustpost.org/ns/jmap/calendars": {
    "maxFreeBusyDuration": "P62D", "maxFreeBusyAddresses": 50,
    "davUrl": "/dav/"
  }
  ```

- `accounts` gains **one entry per user who shares a calendar with this
  user**: `{ "name": "<owner login>", "isPersonal": false, "isReadOnly":
  <true if every share is read>, "accountCapabilities": {
  "urn:ietf:params:jmap:calendars": { …as above, "mayCreateCalendar": false }
  } }`. These accounts answer only `Calendar/*` and `CalendarEvent/*`; any
  other method on them is `accountNotSupportedByMethod`.
- `primaryAccounts` gains the three capabilities, pointing at the own
  account.
- `state` becomes `"1-<n>"` where `n` is the user's `calendar_share` state,
  so it changes when a share starts or ends.

Calendar methods require `urn:ietf:params:jmap:calendars` in `using`;
`Principal/*` requires `urn:ietf:params:jmap:principals`; `FreeBusy/get`
and `CalendarInvite/*` require `https://rustpost.org/ns/jmap/calendars`.

**Ids.** Calendar `C<n>`, event `K<n>`, an instance of a recurring event
`K<n>~<YYYYMMDDTHHMMSS>` (the recurrence id; opaque to the webmail like
every id), principal `P<account id>`, participant identity `Q<hash>`.

**Refreshing.** `Calendar/changes`, `CalendarEvent/changes` and
`CalendarEvent/queryChanges` answer `cannotCalculateChanges`, as the mail
methods do. The webmail polls: every 30 seconds while the Calendar module is
open and when the window regains focus, it repeats `Calendar/get` and
`CalendarEvent/get` with `"ids": []` for each account and compares the
`state` strings; when the event state moved it re-runs the query for the
visible range. It re-reads the session every 5 minutes and on focus.

### 5.2 Calendar

**`Calendar/get`** — `ids: null` returns all the user can see in that
account. Properties:

| Property | Notes |
|---|---|
| `id` | |
| `name` | 1 to 255 octets, no control characters |
| `description` | `String\|null`, owner's |
| `color` | `"#RRGGBB"` or null. Only that form is accepted |
| `sortOrder` | |
| `isSubscribed` | Always true in the own account |
| `isVisible` | Per user |
| `isDefault` | Server-set; true for one calendar of the own account, false in shared accounts |
| `includeInAvailability` | `"all"` or `"none"` in the own account (`"attending"` is `invalidProperties`); always `"none"` for a sharee and not settable |
| `defaultAlertsWithTime`, `defaultAlertsWithoutTime` | Always null; setting them is `invalidProperties` |
| `timeZone` | IANA name or null |
| `shareWith` | Owner: `{ "<principal id>": CalendarRights }` or null. Sharee: null |
| `myRights` | See below |

`CalendarRights` has the draft's eight booleans. Only three combinations
exist:

| | `mayReadFreeBusy` | `mayReadItems` | `mayWriteAll` `mayWriteOwn` `mayUpdatePrivate` `mayRSVP` | `mayShare` | `mayDelete` |
|---|---|---|---|---|---|
| owner | true | true | true | true | true (false on the default calendar) |
| write | true | true | true | false | false |
| read | true | true | false | false | false |

A `write` sharee still cannot change events that have participants or are
private (section 3.3); those updates fail with `forbidden`.

**`Calendar/set`**

- `create` (own account only): `name` (required), `description`, `color`,
  `sortOrder`, `isVisible`, `includeInAvailability`, `timeZone`,
  `shareWith`. Answers `id`, `isDefault`, `isSubscribed`, `myRights`.
- `update`: the owner may change all of those; a sharee may change `name`,
  `color`, `sortOrder`, `isVisible`, `isSubscribed` (their own copy).
  Patches into `shareWith` work: `"shareWith/P0193…": {rights}` grants or
  changes, `"shareWith/P0193…": null` revokes.
- **`shareWith` values**: the server reads `mayReadItems` (must be true) and
  `mayWriteAll` (true is `write`, false or absent is `read`) and stores that
  preset; `mayShare` or `mayDelete` true is `invalidProperties`. The
  response's `updated` carries the normalised `shareWith`.
- `destroy`, with `onDestroyRemoveEvents` (default false):
  `calendarHasEvent` if not empty and false. The default calendar:
  `forbidden`. No scheduling messages are sent. A sharee "removes" a shared
  calendar by setting `isSubscribed` false, not by destroy (`forbidden`).
- `onSuccessSetIsDefault`: supported.
- Errors: `invalidProperties` (bad name, colour, zone, rights, unknown
  principal, sharing with oneself), `forbidden`, `overQuota` (100
  calendars), `notFound`.

```json
[["Calendar/set", { "accountId": "0193a…",
   "create": { "c1": { "name": "Team", "color": "#0B6E4F" } },
   "update": { "C12": { "shareWith/P0193b…": { "mayReadFreeBusy": true,
                          "mayReadItems": true, "mayWriteAll": true } } }
 }, "0"]]
→ [["Calendar/set", { "accountId": "0193a…", "oldState": "41", "newState": "44",
   "created": { "c1": { "id": "C43", "isDefault": false, "isSubscribed": true,
                        "myRights": { "mayReadFreeBusy": true, "mayReadItems": true,
                          "mayWriteAll": true, "mayWriteOwn": true, "mayUpdatePrivate": true,
                          "mayRSVP": true, "mayShare": true, "mayDelete": true } } },
   "updated": { "C12": { "shareWith": { "P0193b…": { "mayReadFreeBusy": true,
       "mayReadItems": true, "mayWriteAll": true, "mayWriteOwn": true,
       "mayUpdatePrivate": true, "mayRSVP": true, "mayShare": false, "mayDelete": false } } } }
 }, "0"]]
```

### 5.3 Principals (who can I share with, who is this)

A minimal slice of RFC 9670, on the own account only.

**`Principal/get`** — `ids` required (null is `invalidArguments`: there is no
"list everyone"). Properties: `id`, `type` (`"individual"`), `name`,
`email`, `description` (null), `timeZone` (null), `capabilities`
(`{"urn:ietf:params:jmap:calendars": {"accountId": null,
"mayGetAvailability": true, "mayShareWith": true, "calendarAddress":
"mailto:<email>"}}`), `accounts` (null).

**`Principal/query`** — `filter` is one of `{ "email": "<exact address>" }`
or `{ "text": "<at least 2 characters>" }` (case-insensitive substring of
name or any address). Results are enabled local accounts, ordered by name,
`limit` default and maximum 20. Other filters: `unsupportedFilter`. No sort
argument is accepted. The webmail uses it for the sharing dialog and for
attendee autocomplete.

### 5.4 CalendarEvent: the object

A JSCalendar 2.0 `Event` with the draft's extra properties. The stored form
is iCalendar; this is a projection. **A JMAP update rewrites only the
iCalendar properties behind the JSON properties it changed**, so whatever a
CalDAV client stored and this table does not show survives webmail edits.

| Property | Type | iCalendar | Notes |
|---|---|---|---|
| `@type` | `"Event"` | VEVENT | Server-set |
| `id` | Id | — | |
| `baseEventId` | Id\|null | — | Set on instances |
| `calendarIds` | `{id: true}` | — | Exactly one |
| `isOrigin` | Boolean | — | True when the event has no organizer or the organizer is one of the account's addresses |
| `isDraft` | Boolean | — | Always false; true is `invalidProperties` |
| `uid` | String | `UID` | Set on create by the client or, if absent, by the server (UUID v4). Immutable |
| `created`, `updated` | UTCDateTime | `CREATED`, `LAST-MODIFIED` | Server-set |
| `sequence` | UnsignedInt | `SEQUENCE` | Server-set |
| `title` | String | `SUMMARY` | Up to 1,024 characters |
| `description` | String | `DESCRIPTION` | Plain text, up to 32,768 characters |
| `descriptionContentType` | `"text/plain"` | — | Read-only |
| `showWithoutTime` | Boolean | `DTSTART;VALUE=DATE` | All-day (section 7.2) |
| `start` | LocalDateTime | `DTSTART` | |
| `timeZone` | TimeZoneId\|null | `TZID` | null is floating. Must resolve (section 7.1) |
| `duration` | Duration | `DTEND` or `DURATION` | Written as `DTEND` |
| `status` | `"confirmed"` `"tentative"` `"cancelled"` | `STATUS` | |
| `freeBusyStatus` | `"busy"` `"free"` | `TRANSP` | |
| `privacy` | `"public"` `"private"` | `CLASS` | `CONFIDENTIAL` reads as `"private"`; `"secret"` is `invalidProperties` |
| `locations` | `{ "1": { "name": String } }` | `LOCATION` | At most one, id `"1"` |
| `recurrenceRule` | RecurrenceRule\|null | `RRULE` | Section 7.3 |
| `recurrenceOverrides` | `{LocalDateTime: PatchObject}` | `EXDATE`, `RDATE`, override VEVENTs | |
| `recurrenceId`, `recurrenceIdTimeZone` | | `RECURRENCE-ID` | Server-set on instances |
| `organizerCalendarAddress` | String | `ORGANIZER` | Server-set (section 5.6) |
| `participants` | `{id: Participant}` | `ORGANIZER`, `ATTENDEE` | Below |
| `alerts` | `{id: Alert}`\|null | `VALARM` | Below. Null for sharees |
| `useDefaultAlerts` | Boolean | — | Always false |
| `utcStart`, `utcEnd` | UTCDateTime | — | Only when asked for |

**Participant**: `@type`, `name` (`CN`), `email`, `calendarAddress`
(`mailto:` only; anything else is `invalidProperties`), `kind`
(`"individual"`), `role` (`"chair"`, `"required"`, `"optional"`,
`"informational"` ↔ `ROLE`), `isOwner` (true for the organizer),
`participationStatus` (`needs-action`, `accepted`, `declined`, `tentative`,
`delegated` ↔ `PARTSTAT`), `expectReply` (`RSVP`). The participant id is the
first 8 hex characters of the SHA-256 of the lowercase calendar address, so
it is the same for an address in every event and patch paths are stable.
The organizer is always in `participants` with `isOwner: true`, whether or
not the iCalendar has an `ATTENDEE` line for them.

**Alert**: `{"@type": "Alert", "trigger": {"@type": "OffsetTrigger",
"offset": "-PT15M", "relativeTo": "start"|"end"}, "action": "display"}` or
with `{"@type": "AbsoluteTrigger", "when": "…Z"}`. Only `display` can be
written; an `email` or `audio` alarm a client stored reads as `display` and
is kept as it was unless that alert is changed. The alert id is the
`VALARM`'s `UID` when it has one (the server adds one to alarms it writes),
else its 1-based position. `acknowledged` round-trips with `ACKNOWLEDGED`.

Properties of JSCalendar not in the table (`keywords`, `categories`,
`color`, `links`, `virtualLocations`, `priority`, `locale`, `relatedTo`
except as written by a split, …) are not returned and are
`invalidProperties` on write.

**Events without a master.** An account can hold only some instances of a
series (invited to those only). Such an object appears as one CalendarEvent
per instance, with id `K<n>~<recurrence id>`, `recurrenceId` set and
`baseEventId` null. Only `participants/<self>/participationStatus`, `alerts`
and `destroy` work on them.

**What a sharee sees of a private event**: `id`, `calendarIds`, `uid`,
`start`, `timeZone`, `duration`, `showWithoutTime`, `recurrenceRule`,
`recurrenceOverrides` (exclusions and start/duration only), `status`,
`freeBusyStatus`, `privacy`, `utcStart`, `utcEnd`, `isOrigin`, `isDraft`.
No `title`.

### 5.5 Reading events

**`CalendarEvent/query`**

- `filter`: a single FilterCondition with any of `inCalendar`, `after`,
  `before` (LocalDateTime in the `timeZone` argument), `uid`, `text`
  (case-insensitive substring of title, description and location name;
  evaluated after loading the candidates, so `text` **requires** `after` and
  `before`, else `unsupportedFilter`). Operators and other properties:
  `unsupportedFilter`.
- `expandRecurrences` (default false). When true, `after` and `before` are
  required (`invalidArguments`) and must be at most 366 days apart
  (`expandDurationTooLarge`).
- `timeZone`: an IANA name, default `"Etc/UTC"`. The webmail always sends
  its display zone.
- `sort`: `[{"property": "start", "isAscending": true}]` (also the default)
  or by `uid`. Anything else: `unsupportedSort`.
- `position`, `limit` (default and maximum 500), `calculateTotal`.
- Response: `ids`, `position`, `total`, `queryState` (the event state),
  `canCalculateChanges: false`.
- Private events of another owner match like any other (their time is
  visible), except against `text`.

**`CalendarEvent/get`** — `ids`, `properties`, and the draft's `timeZone`
(for `utcStart`/`utcEnd` of floating events), `recurrenceOverridesBefore`,
`recurrenceOverridesAfter`. `reduceParticipants` is accepted and ignored.
With `properties` null: everything in section 5.4 except `utcStart` and
`utcEnd`. Asking for `utcStart` or `utcEnd` together with
`recurrenceOverrides` is `invalidArguments`. For an instance id, overrides
are resolved, `start` and `recurrenceId` are that instance's, and
`recurrenceRule` and `recurrenceOverrides` are null. At most 500 ids
(`requestTooLarge`).

The view query, one round trip per account:

```json
[["CalendarEvent/query", { "accountId": "0193a…",
    "filter": { "after": "2026-11-30T00:00:00", "before": "2026-12-07T00:00:00" },
    "expandRecurrences": true, "timeZone": "Europe/Madrid", "limit": 500 }, "q"],
 ["CalendarEvent/get", { "accountId": "0193a…",
    "#ids": { "resultOf": "q", "name": "CalendarEvent/query", "path": "/ids" },
    "timeZone": "Europe/Madrid",
    "properties": ["id", "baseEventId", "calendarIds", "uid", "title", "start", "timeZone",
       "duration", "showWithoutTime", "utcStart", "utcEnd", "status", "freeBusyStatus",
       "privacy", "locations", "recurrenceId", "participants", "isOrigin"] }, "g"]]
→ [["CalendarEvent/query", { "accountId": "0193a…", "queryState": "58",
     "canCalculateChanges": false, "position": 0,
     "ids": ["K51", "K40~20261201T100000", "K40~20261203T100000"] }, "q"],
   ["CalendarEvent/get", { "accountId": "0193a…", "state": "58", "notFound": [],
     "list": [
      { "id": "K51", "baseEventId": null, "calendarIds": { "C7": true },
        "uid": "5d5776f6-ff8e-4bfd-ab3e-fe2fe5d4fa91", "title": "Dentist",
        "start": "2026-11-30T16:30:00", "timeZone": "Europe/Madrid", "duration": "PT45M",
        "showWithoutTime": false, "utcStart": "2026-11-30T15:30:00Z",
        "utcEnd": "2026-11-30T16:15:00Z", "status": "confirmed", "freeBusyStatus": "busy",
        "privacy": "public", "locations": null, "recurrenceId": null,
        "participants": null, "isOrigin": true },
      { "id": "K40~20261201T100000", "baseEventId": "K40", "…": "…",
        "start": "2026-12-01T10:00:00", "recurrenceId": "2026-12-01T10:00:00" } ] }, "g"]]
```

When `ids` has 500 entries the webmail asks again with `position: 500`.

### 5.6 Writing events

**`CalendarEvent/set`** with the draft's `sendSchedulingMessages` (default
false; the webmail sends true except where section 8 says otherwise). When
false, nothing is sent **and** nothing is delivered to local attendees.

**`create`** — required: `calendarIds` (one calendar the user may write),
`start`. Defaults: `duration` `PT0S`, `timeZone` null, `status` confirmed.
The server sets and returns `id`, `uid` (if generated), `created`,
`updated`, `sequence`, `isOrigin`, and `organizerCalendarAddress` when there
are participants.

- With `participants`: exactly one must have `isOwner: true`, and its
  `calendarAddress` must be one of the account's addresses (see
  `ParticipantIdentity/get`); the server makes it the organizer and sets its
  `participationStatus` to `accepted` unless given. Every participant needs
  a syntactically valid `mailto:` address, no address may repeat, at most
  100. Otherwise `invalidProperties`.
- Creating a copy of an invitation (an event whose owner is someone else) is
  not done with `create`; it happens through `CalendarInvite/act` or
  implicit delivery. A `create` whose owner participant is not the user is
  `invalidProperties`.

**`update`** — PatchObject as in RFC 8620 §5.3, including paths into maps:
`"participants/3f2a9c1e/participationStatus": "accepted"`,
`"alerts/1": null`, `"recurrenceOverrides/2026-12-01T10:00:00": {…}`,
`"recurrenceOverrides/2026-12-01T10:00:00/title": "…"`.

- **By the organizer** (or on an unscheduled event): any property of
  section 5.4 that is not server-set. `calendarIds` moves the event (same
  account).
- **By an attendee** (`isOrigin` false): only
  `participants/<own id>/participationStatus`, `participants/<own
  id>/expectReply`, `alerts`, `freeBusyStatus`, `calendarIds`, and the same
  inside `recurrenceOverrides`. Anything else: `forbidden` with
  `description` "Only the organizer can change this event".
- **On an instance id**: the patch is applied as the override of that
  instance. `start`, `duration`, `title`, `description`, `locations`,
  `status`, `freeBusyStatus`, `participants`, `alerts` can be overridden;
  `recurrenceRule`, `recurrenceOverrides`, `timeZone`, `privacy`, `uid`,
  `calendarIds`: `invalidProperties`.
- Updating a base event and one of its instances in the same request is
  `invalidArguments` for the second one processed.

**`destroy`** — a base id removes the whole event; an instance id adds an
exclusion for that instance (or removes the object when it was the last
remaining instance).

**This event, this and following, all events.** The server offers the two
primitives; "this and following" is composed by the webmail, exactly as the
draft's section 5.6.1 describes:

| Choice | Request |
|---|---|
| This event | `update` or `destroy` on the instance id |
| All events | `update` or `destroy` on `baseEventId`. If the user moved the instance in time, the webmail applies the same shift to the base `start` |
| This and following (edit) | One `CalendarEvent/set` with: `update` of the base setting `recurrenceRule/until` to the instance before the chosen one (and `recurrenceRule/count` to null), plus `create` of a new event copied from the base with the edits, a new `uid`, `start` at the chosen instance, the remaining `count` if the rule had one, and `relatedTo: {"<old uid>": {"relation": {"first": true}}}` |
| This and following (delete) | `update` of the base setting `recurrenceRule/until` as above |

For the edit case the server accepts `relatedTo` with exactly that shape
(stored as `RELATED-TO`) and sets the `next` relation on the old event.
Overrides of the old event dated at or after the split are dropped by the
server when `until` moves before them. If the chosen instance is the first
one, the webmail treats the choice as "all events". For a scheduled series
the attendees receive an update for the shortened series and an invitation
for the new one; the draft's alternative (keeping one series and overriding
the past) is not offered in v1.

**Sequence and timestamps.** The server, not the client, maintains
`sequence`, `updated`, `DTSTAMP`. The rules are in section 6.2.

**SetErrors**: `invalidProperties` (with `properties`), `forbidden`,
`notFound`, `alreadyExists` (with `existingId`), `tooLarge`, `overQuota`
(50,000 objects), `invalidPatch`, `stateMismatch` (for `ifInState`),
`noSupportedScheduleMethods` is never returned (every participant has a
`mailto:` address or the write was refused).

```json
[["CalendarEvent/set", { "accountId": "0193a…", "sendSchedulingMessages": true,
   "create": { "e1": {
     "calendarIds": { "C7": true }, "title": "Planning",
     "start": "2026-12-01T10:00:00", "timeZone": "Europe/Madrid", "duration": "PT1H",
     "recurrenceRule": { "frequency": "weekly", "byDay": [{ "day": "tu" }] },
     "participants": {
       "a": { "name": "Ana", "calendarAddress": "mailto:ana@example.org", "isOwner": true },
       "b": { "name": "Bo", "calendarAddress": "mailto:bo@example.org", "expectReply": true } },
     "alerts": { "1": { "trigger": { "@type": "OffsetTrigger", "offset": "-PT15M" } } } } }
 }, "0"]]
→ [["CalendarEvent/set", { "accountId": "0193a…", "oldState": "58", "newState": "61",
   "created": { "e1": { "id": "K61", "uid": "0d3c…", "@type": "Event", "isOrigin": true,
     "isDraft": false, "useDefaultAlerts": false, "sequence": 0,
     "created": "2026-11-27T12:00:00Z", "updated": "2026-11-27T12:00:00Z",
     "organizerCalendarAddress": "mailto:ana@example.org",
     "participants": { "5c1f0a2b": { "@type": "Participant", "name": "Ana",
         "calendarAddress": "mailto:ana@example.org", "email": "ana@example.org",
         "isOwner": true, "participationStatus": "accepted" },
       "9e77d310": { "@type": "Participant", "name": "Bo",
         "calendarAddress": "mailto:bo@example.org", "email": "bo@example.org",
         "participationStatus": "needs-action", "expectReply": true } },
     "alerts": { "c2a9…": { "@type": "Alert", "action": "display",
         "trigger": { "@type": "OffsetTrigger", "offset": "-PT15M", "relativeTo": "start" } } }
   } } }, "0"]]
```

Maps whose keys the server assigns (`participants`, `alerts`) come back
whole in `created`/`updated`, so the client learns the real ids.

Responding from the calendar (an attendee):

```json
["CalendarEvent/set", { "accountId": "0193a…", "sendSchedulingMessages": true,
  "update": { "K77": { "participants/5c1f0a2b/participationStatus": "accepted" } } }, "0"]
```

**`ParticipantIdentity/get`** — `ids: null` returns one identity per address
of the user, the login first with `isDefault: true`: `id`, `name`,
`calendarAddress` (`mailto:…`), `isDefault`. In a shared account it returns
the **viewing user's** identities. `ParticipantIdentity/set` is `forbidden`
for everything.

`CalendarEvent/copy`, `CalendarEvent/parse` and all
`CalendarEventNotification/*` methods are not implemented (`unknownMethod`).

### 5.7 Free/busy

**`FreeBusy/get`** (RustPost method)

| Argument | |
|---|---|
| `accountId` | The own account |
| `addresses` | 1 to 50 email addresses |
| `utcStart`, `utcEnd` | UTCDateTime, start before end, at most 62 days apart |
| `excludeUid` | Optional: ignore the event with this UID in everyone's calendar (the one being edited) |

Response: `accountId`, `utcStart`, `utcEnd`, and `list`: an object keyed by
the addresses as given, each value an array of the draft's BusyPeriod
(`utcStart`, `utcEnd`, `busyStatus`: `"confirmed"`, `"tentative"` or
`"unavailable"`; `event` is never included), merged and ascending, clipped
to the window; or **null when the address is not a local user**, which the
webmail shows as "no information".

Errors: `invalidArguments` (bad address list or dates), `tooLarge` (window),
`rateLimit` (more than 60 calls a minute per user, counted per node).

```json
["FreeBusy/get", { "accountId": "0193a…", "addresses": ["bo@example.org", "x@else.net"],
   "utcStart": "2026-12-01T00:00:00Z", "utcEnd": "2026-12-02T00:00:00Z",
   "excludeUid": "0d3c…" }, "0"]
→ ["FreeBusy/get", { "accountId": "0193a…", "utcStart": "2026-12-01T00:00:00Z",
   "utcEnd": "2026-12-02T00:00:00Z", "list": {
     "bo@example.org": [
       { "utcStart": "2026-12-01T09:00:00Z", "utcEnd": "2026-12-01T10:30:00Z", "busyStatus": "confirmed" },
       { "utcStart": "2026-12-01T14:00:00Z", "utcEnd": "2026-12-01T15:00:00Z", "busyStatus": "tentative" } ],
     "x@else.net": null } }, "0"]
```

What counts as busy is in section 6.7.

### 5.8 Invitations in mail

**How the mail view learns.** `Email/get` is unchanged. A message carries an
invitation when its `attachments` list has a part whose `type` is
`text/calendar` or `application/ics` (the server guarantees that a
`text/calendar` alternative of the body is listed in `attachments`; package
B adds a test for it). When the reading pane opens such a message it calls
`CalendarInvite/get`.

**`CalendarInvite/get`** — `accountId` (own account), `emailIds` (at most
20). Response: `list` (one Invite per email that has a parsable calendar
part with a `METHOD` and a `VEVENT`) and `notFound` (the other ids).

| Invite property | |
|---|---|
| `emailId` | |
| `method` | `"request"`, `"reply"`, `"cancel"`, or `"other"` (`counter`, `refresh`, `add`, `publish`…: shown, not actionable) |
| `event` | The calendar part as a CalendarEvent (section 5.4 properties, plus `method`; `id`, `calendarIds`, `isOrigin`, `isDraft` are null). A message for one instance has `recurrenceId` set; one with a master and overrides has `recurrenceOverrides` |
| `trust` | `"local"` (submitted on this server by the sender), `"verified"` (authentication passed for the sender's domain) or `"unverified"`; section 6.6 |
| `state` | `"new"` (not in my calendar), `"current"` (in my calendar, same version), `"outdated"` (my calendar has a newer version, or the event is gone for a reply), `"cancelled"`, `"applied"` (a reply or cancellation already reflected in my calendar), `"notForMe"` (none of my addresses is an attendee, or for a reply, I am not the organizer) |
| `calendarEventId` | The event in my calendar with this UID, or null |
| `myParticipationStatus` | From my calendar's copy if there is one, else from the message; null when `notForMe` |
| `reply` | For `method: "reply"`: `{ "calendarAddress", "name", "participationStatus", "recurrenceId" }` |
| `allowedActions` | Subset of `"accept"`, `"tentative"`, `"decline"`, `"apply"`, `"remove"` |

`allowedActions`:

- `request`, state `new` or `current`, I am an attendee: `accept`,
  `tentative`, `decline`. In the Junk mailbox: empty (the banner says why).
- `request`, state `new`, `trust` `unverified`: still `accept`, `tentative`,
  `decline` — the user chooses to trust it; the banner warns.
- `reply`, not yet applied, I am the organizer, the sender is an attendee:
  `apply`. (Verified replies are applied by the server on arrival and come
  back as `applied`.)
- `cancel` for an event in my calendar that is not yet cancelled: `apply`
  (marks it cancelled) and `remove` (deletes my copy).
- Everything else: empty.

**`CalendarInvite/act`** — `accountId`, `emailId`, `action`, optional
`calendarId` (for a new event; default: the default calendar). Response:
`{ "accountId", "emailId", "calendarEventId", "invite": <the Invite after
the action> }`.

- `accept` / `tentative` / `decline` on a `request`: if the event is not in
  the calendar it is created from the message in `calendarId` with my
  `PARTSTAT` set (for `decline` of a `new` invitation nothing is stored);
  if it is there, my status changes. A `REPLY` goes to the organizer
  (section 6.3). Acting on an `outdated` message answers the version in the
  calendar, which is what the user sees.
- `apply` on a `reply`: sets that attendee's status on my event.
- `apply` on a `cancel`: sets `STATUS:CANCELLED` on my copy (or adds the
  exclusion, for one instance). `remove`: deletes it, without a reply.

Method errors: `invalidArguments`; `notFound` (no such email or it has no
invitation); `forbidden` with `description` naming the reason: the action is
not in `allowedActions`; plus `overQuota` and the event refusals of
section 3.2 as `invalidArguments`.

### 5.9 Error mapping

| `Refusal` / error | JMAP |
|---|---|
| `NotFound` | `notFound` |
| `Forbidden`, `ScheduledEventInSharedCalendar`, `PrivateEvent`, `NotOrganizerChange`, `DefaultCalendar` | `forbidden` |
| `UidConflict`, `UidInOtherCalendar` | `alreadyExists` + `existingId` |
| `UidChanged`, `Invalid`, `InvalidName`, `InvalidColor`, `InvalidTimeZone`, `DateOutOfRange`, `TooManyAttendees`, `NotLocalUser`, `ShareWithSelf` | `invalidProperties` + `properties` |
| `TooLarge` | `tooLarge` |
| `TooManyObjects`, `TooManyCalendars` | `overQuota` |
| `CalendarHasEvents` | `calendarHasEvent` |
| `PreconditionFailed` | `stateMismatch` |

---

**Settled during implementation (5, package B).** No shape of this
section changed. Details the text left open:

- States come from the store's change log through `Mail::state`: kinds
  `calendar` (Calendar), `calendar_event` (CalendarEvent, also the
  `queryState`) and `calendar_share` (the `n` of the session's `1-<n>`).
- The participant id hashes `mailto:` plus the lowercase address.
  An organizer without an `ATTENDEE` line reads as role `chair`,
  `participationStatus: "accepted"`. Writing participants puts the owner
  in `ORGANIZER` and also as an `ATTENDEE` with `PARTSTAT=ACCEPTED`; lines
  of participants a patch did not touch are kept exactly, and a touched
  line only gets the parameters whose JSON value changed.
- Durations are written with `rp_ical`'s `Duration::to_value`, so a whole
  number of weeks comes back as `P1W` (valid JSCalendar); clients must
  read `W`.
- A change to the master's title, description, location, status,
  free/busy, privacy, participants or alerts reaches every override that
  had the master's old value for it; overrides keep their own times.
- Alerts the server writes get a `VALARM` `UID` (a random UUID, the alert
  id) and `DESCRIPTION:Reminder`.
- New events are stored as `<uid>.ics` with characters outside
  `[A-Za-z0-9._@-]` replaced by `_`. `uid` must be 1 to 512 octets
  without control characters.
- `relatedTo` accepts and returns only the `first` and `next` relations
  (`RELATED-TO;RELTYPE=FIRST|NEXT`).
- `CalendarInvite` states not spelled out above: a `reply` not yet
  applied is `new`; a `cancel` for an event not in the calendar is `new`
  with no actions, one already reflected is `applied`. As the
  `allowedActions` rules say, an `outdated` request offers no actions.
- `CalendarInvite/act` answers with the event after the action (`null`
  after `remove` or a decline of a new invitation).
- `Principal/query` `text` matches the login, display name and aliases.
- The `FreeBusy/get` limit is a token bucket of 60 calls a minute per
  user, per node, in memory.
- Instance ids contain `~`, which is outside RFC 8620's Id alphabet. Kept
  as specified because the webmail treats ids as opaque; a strict JMAP
  client would refuse them (open question for the next revision).


## 6. Scheduling and iMIP

### 6.1 Roles and the two channels

For a scheduling object (it has `ORGANIZER` and at least one `ATTENDEE`
other than the organizer), an account is the **organizer** when `ORGANIZER`
is one of its addresses, else an **attendee**.

Every scheduling message produced by a change is one row in
`calendar_sched_outbox`, written in the same transaction as the change. The
outbox worker then, per row:

1. **If the recipient address belongs to a local account**: applies the iTIP
   message to that account's calendar (section 6.4), in a transaction of
   that account, and sets `delivered_locally`.
2. **If `send_email`**: builds the iMIP email (section 6.8) and hands it to
   `Mail::submit` in the sender's name. Local recipients get it too, in
   their mailbox: that is the notification.
3. Marks the row `done`.

Failures retry with the mail queue's backoff for up to 24 hours, then the
row is `failed` and the sender's object gets `SCHEDULE-STATUS=5.1` for that
attendee. `MailError::RateLimited` is a retry, not a failure. Rows for the
same sender, UID and recipient are processed in `id` order: a row is
claimable only when no older pending row exists for that triple.

Delivery is at least once: a crash between step 2 and step 3 can send an
email twice. Applying a message twice changes nothing (section 6.4).

`send_email` is false when every instance the message is about ended before
now: local calendars are still updated, nobody gets mail about the past.

The sender is never a recipient: no message goes to any address of the
account making the change.

### 6.2 Organizer flows

The planner compares the old and new object. Per attendee (keyed by
lowercase address, per component):

| Change by the organizer | Message |
|---|---|
| Event created with attendees; attendee added | `REQUEST` to the new attendees |
| Start, end, duration, recurrence rule, RDATE, EXDATE or `STATUS` changed | `SEQUENCE` + 1; every attendee's `PARTSTAT` reset to `NEEDS-ACTION` (not the organizer's, not on `STATUS:CANCELLED`); `REQUEST` to all |
| `SUMMARY`, `DESCRIPTION`, `LOCATION` changed, or an attendee's role | `REQUEST` to all, same `SEQUENCE`, new `DTSTAMP` |
| Only alarms, `TRANSP`, `CLASS`, colour, `X-` properties changed | Nothing |
| Attendee removed (whole event or one instance) | `CANCEL` to that attendee for the event or instance |
| An instance excluded (EXDATE added) | `CANCEL` for that `RECURRENCE-ID` to all; `SEQUENCE` + 1 |
| Event deleted, or `STATUS` set to `CANCELLED` | `CANCEL` to all |
| Calendar destroyed with its events | Nothing |

- If the client (CalDAV) raised `SEQUENCE` itself, the stored value is the
  larger of the client's and the server's.
- A `REQUEST` carries the whole object as that attendee should see it: the
  master and every override the attendee is part of. An attendee who is in
  some instances only gets just those override components. An attendee
  removed from one instance gets the master with that instance as `EXDATE`.
- iTIP content: `METHOD`, `PRODID:-//RustPost//Calendar//EN`, the needed
  `VTIMEZONE`s, and per `VEVENT`: `UID`, `DTSTAMP` (now), `SEQUENCE`,
  `ORGANIZER`, all `ATTENDEE`s (with `RSVP=TRUE` on those in
  `NEEDS-ACTION`), dates, recurrence, `SUMMARY`, `DESCRIPTION`, `LOCATION`,
  `STATUS`, `CLASS`, `TRANSP`. Not included: `VALARM`s, `SCHEDULE-*`
  parameters, `X-` properties, `ATTACH`.

### 6.3 Attendee flows

| Change by an attendee to their copy | Message |
|---|---|
| Own `PARTSTAT` changed (whole event or one instance) to anything but `NEEDS-ACTION` | `REPLY` to the organizer, for the event or that `RECURRENCE-ID` |
| Copy deleted, and own `PARTSTAT` was not `DECLINED`, and the event is not cancelled, and not `Schedule-Reply: F` | `REPLY` with `PARTSTAT=DECLINED` |
| Own alarms, `TRANSP`, calendar | Nothing |
| Anything the organizer owns (dates, summary, other attendees…) | Refused: `NotOrganizerChange` |

A `REPLY` contains one `VEVENT` with `UID`, `DTSTAMP`, the `SEQUENCE` of the
attendee's copy, `ORGANIZER`, the single replying `ATTENDEE` with its
`PARTSTAT`, `RECURRENCE-ID` when for one instance, and `DTSTART`, `DTEND`
and `SUMMARY` for clients that display the reply.

### 6.4 Applying a message to a calendar

The same function serves local delivery (6.1), verified inbound email (6.5)
and `CalendarInvite/act`.

**Ordering** (RFC 5546 §2.1.5): a message for a component is newer than the
stored component when its `SEQUENCE` is greater, or equal with a `DTSTAMP`
not older. Older messages are ignored (outcome `outdated`).

**REQUEST, at an attendee**

- UID not in the account: create the object in the default calendar (or the
  one the user chose), resource name `<uid>.ics` with unsafe characters
  replaced, the attendee's `PARTSTAT` as in the message (`NEEDS-ACTION`).
- UID present and the message is newer: replace the organizer's data, keep
  the attendee's own (`VALARM`s, `TRANSP`, the calendar it is in, and their
  `PARTSTAT` unless `SEQUENCE` grew).
- UID present where the account is the **organizer**: ignored (`loop`).

**CANCEL, at an attendee**: for the whole event, set `STATUS:CANCELLED` and
keep the object (the user sees what was cancelled and deletes it when they
like; deleting a cancelled event sends nothing). For one instance: add the
`EXDATE`, drop its override. UID not present: ignored.

**REPLY, at the organizer**

1. Find the object by UID in the account. Missing: `unknownEvent`. The
   account is not its organizer: `notOrganizer`.
2. The replying address is the message's single `ATTENDEE`. It must match an
   `ATTENDEE` of the stored component by lowercase address; if not:
   `notAttendee`. (Replies from people who were never invited are not added;
   "party crashers" are out of scope.)
3. With `RECURRENCE-ID`: it must be an instance (`recur::is_instance`), else
   `unknownInstance`. If no override exists for it, one is created as a copy
   of the master with that `RECURRENCE-ID`, and the status is set there.
   Without `RECURRENCE-ID`: the status is set on the master and on every
   override that has that attendee.
4. Staleness: a reply whose `SEQUENCE` is lower than the stored component's
   is `outdated` and not applied (the event's time changed after the
   attendee answered). A reply older by `DTSTAMP` than the one already
   recorded for that attendee (kept in the `ATTENDEE`'s
   `X-RUSTPOST-REPLY-DTSTAMP` parameter) is `outdated` too.
5. Applying sets `PARTSTAT`, clears `RSVP`, sets `SCHEDULE-STATUS=2.0`.
   It does **not** send anything to other attendees.

### 6.5 Inbound email

`Mail::deliver` (the INBOX path only; not Junk, not IMAP `APPEND`) inspects
the MIME structure it already parsed. **Changed by the Sieve design
(docs/sieve.md 3.3 step 7):** delivery now goes through
`Mail::deliver_inbound`, and the flag is set when the message has a
calendar part and at least one of its filter targets is not the `junk` or
`trash` role mailbox, so an invitation a rule files into "Meetings" still
reaches the worker; IMAP `APPEND` and drafts still never set it. If any part is `text/calendar` or
`application/ics`, the store writes a `calendar_imip_inbox` row in the
delivering transaction (`NewEmail` gains `imip: bool`). The iMIP worker
then, per row, loads the message, takes the first calendar part that has a
`METHOD`, and:

| Message | Condition | Result |
|---|---|---|
| `REPLY` | trust is `local` or `verified` (6.6) and the sender is the replying attendee | Applied per 6.4. Outcome `applied`, or the refusal code |
| `REPLY` | otherwise | `ignored`, outcome `unverified`. The banner offers `apply` |
| `REQUEST` | UID already in the calendar, account is an attendee, trust `local` or `verified`, sender is the organizer | Applied as an update. Outcome `applied` |
| `REQUEST` | UID not in the calendar | `ignored`, outcome `new`. **Not added automatically**: an invitation from outside enters the calendar when the user answers it. (Local invitations are already there through 6.1.) |
| `CANCEL` | UID in the calendar, trust `local` or `verified`, sender is the organizer | Applied. Outcome `applied` |
| anything else | | `ignored`, outcome `unsupported` |

Not adding unanswered outside invitations is deliberate: calendar spam is a
known abuse, and an event that appears on every device because a stranger
sent an email is the failure users remember. The cost is that a CalDAV-only
user must answer outside invitations from a mail client or the webmail.

Outcome codes: `applied`, `new`, `unverified`, `outdated`, `unknownEvent`,
`unknownInstance`, `notAttendee`, `notOrganizer`, `loop`, `unsupported`,
`unparsable`.

### 6.6 Trust, spoofing and loops

A scheduling email changes a calendar without a human only if **both** hold:

1. **The sender is who the iTIP says.** The message has exactly one `From`
   address, and it equals (lowercase) the `ATTENDEE` of a `REPLY`, or the
   `ORGANIZER` of a `REQUEST`/`CANCEL`. `SENT-BY` is not honoured.
2. **The sender is authenticated.** Reading only `Authentication-Results`
   fields whose authserv-id is this server's hostname:
   - `local`: `auth=pass` with `smtp.mailfrom` equal to the `From` address
     or another address of the same local account. See the note below.
   - `verified`: `dmarc=pass` with `header.from` equal to the `From`
     domain; or, when DMARC is `none` (the domain publishes no policy),
     `dkim=pass` with `header.d` equal to the `From` domain or a parent of
     it, or `spf=pass` with the `smtp.mailfrom` domain equal to the `From`
     domain.
   - Anything else, including `dmarc=fail`, `temperror` and a missing
     header: `unverified`.

**Required change for local mail.** Mail between local users does not pass
through inbound SMTP: `rp-queue`'s `deliver_local` prepends only
`Return-Path`, so such messages have no `Authentication-Results`. Package B
changes `deliver_local` to (a) strip any `Authentication-Results` field
naming this host from the submitted message (with
`rp_antispam::strip_forged_results`, as inbound does) and (b) prepend
`Authentication-Results: <hostname>; auth=pass smtp.mailfrom=<envelope
sender>`. `Mail::submit` already guarantees the envelope sender belongs to
the submitting account. Whether SMTP submission also strips forged fields
today is **(unverified)**; (a) makes the answer irrelevant.

Loop and abuse protections:

- The server never answers a scheduling message by itself: `REPLY`s exist
  only because a user changed their status.
- A `REQUEST` or `CANCEL` whose organizer is the receiving account is
  ignored (`loop`).
- Messages with `Auto-Submitted` other than `no`, or delivered to Junk, are
  never processed automatically.
- Applying is idempotent, and ordering by `SEQUENCE`/`DTSTAMP` makes
  replays harmless.
- Outbound iMIP goes through `Mail::submit`, so it is subject to the
  account's sending rate limit, the 100-recipient rule (one message per
  recipient anyway) and DKIM signing.
- Scheduling emails are sent only to addresses that pass
  `rp_mail::valid_address`; others get `SCHEDULE-STATUS=3.7`.

### 6.7 Free/busy

For a user and a window: take every calendar the user **owns** with
availability `all`, expand instances in the window (floating and all-day
times in the calendar's zone, else the server default), and for each
instance:

- skip it when `TRANSP:TRANSPARENT`, `STATUS:CANCELLED`, or the user's own
  `PARTSTAT` is `DECLINED` or `DELEGATED`;
- else it is `tentative` when `STATUS:TENTATIVE` or the user's `PARTSTAT` is
  `TENTATIVE` or `NEEDS-ACTION`, and `confirmed` otherwise.

Private events count (their time is the point). Periods are merged with
`freebusy::merge` and clipped to the window. In a `VFREEBUSY`, `confirmed`
is `FBTYPE=BUSY`, `tentative` is `BUSY-TENTATIVE`.

Any authenticated local user may ask for any local user's free/busy, through
JMAP (`FreeBusy/get`) or the CalDAV outbox. Nothing but times and the status
leaves. Calendars shared **with** a user never count toward that user.

### 6.8 What the emails look like

One message per recipient.

```
From: "Ana García" <ana@example.org>        (the organizer; for a REPLY, the attendee)
To: "Bo" <bo@example.net>
Subject: Invitation: Planning @ Tue 1 Dec 2026 10:00 – 11:00 (CET)
Date, Message-ID: fresh
Content-Type: multipart/mixed
 ├─ multipart/alternative
 │   ├─ text/plain; charset=utf-8
 │   ├─ text/html; charset=utf-8
 │   └─ text/calendar; charset=utf-8; method=REQUEST
 └─ application/ics; name="invite.ics"   (Content-Disposition: attachment)
```

- Both calendar parts hold the same iTIP object. The alternative part is
  what Gmail, Outlook and Apple Mail turn into accept buttons; the
  attachment is for clients that only offer files.
- `method=` in the Content-Type matches `METHOD` in the body (RFC 6047
  §2.4).
- Calendar parts are base64-encoded. Whether every Outlook version accepts a
  base64 `text/calendar` alternative is **(unverified)**; if not, the part
  switches to quoted-printable in `rp-mime`.
- Subject prefixes: `Invitation: `, `Updated invitation: `, `Cancelled: `
  for the organizer's messages; `Accepted: `, `Tentatively accepted: `,
  `Declined: ` for replies. Then the title and, for requests, the time in
  the event's zone.
- The text part: title; when (in the event's zone, with the zone name; the
  recurrence in words for the rules of section 7.3's simple set, else
  "Repeats"); where; organizer; attendees; description; and one line saying
  the attached calendar file can be opened with a calendar application. The
  HTML part says the same in a simple table with inline styles: no images,
  no remote content, no links to the server.
- For a reply, the text is one sentence ("Bo has accepted: Planning,
  Tue 1 Dec 2026 10:00").
- The envelope sender is the `From` address. No `Auto-Submitted` header: a
  person caused the message.
- English only in v1. All wording lives in one module
  (`rp-calendar/src/sched/wording.rs`) so `rp-i18n` can replace it.

`rp-mime::build` gains what this needs: a leaf with an arbitrary
Content-Type parameter (`method`) inside `multipart/alternative`. Package B
adds `Body::Calendar { method: String, text: String }`.

### 6.9 External and local attendees, side by side

| | Local attendee | External attendee |
|---|---|---|
| Invitation reaches the calendar | At once, through the outbox worker | When they act on the email |
| Email | Yes, in their mailbox | Yes |
| Their answer reaches the organizer's event | At once (their `REPLY` row is applied locally), plus an email | When their `REPLY` email arrives and verifies; else the organizer applies it from the banner |
| Free/busy visible when scheduling | Yes | No ("no information") |
| `SCHEDULE-STATUS` on the organizer's copy | `1.2` | `1.1`, later `5.1` on failure |

---

**Settled during implementation (6, package B).**

- 6.2: adding an attendee sends a `REQUEST` to that attendee only. A change
  that only excludes instances (`EXDATE` added, or an attendee left out of
  an override) sends a `CANCEL` for those instances, not a new `REQUEST`.
  Deleting an event that was already cancelled sends nothing. The emails'
  subject says `Updated invitation:` when the iTIP `SEQUENCE` is above 0
  (a text-only change at `SEQUENCE:0` reads `Invitation:`).
- 6.3: an attendee may change, besides their own `ATTENDEE` line, alarms,
  `TRANSP`, `X-` properties and the bookkeeping lines (`DTSTAMP`,
  `LAST-MODIFIED`, `CREATED`, `SEQUENCE`, `ACKNOWLEDGED`), and may add an
  override that copies the master apart from its times (how clients decline
  one instance). An `EXDATE` the attendee adds is a decline of that
  instance (`REPLY` with its `RECURRENCE-ID`); removing one is refused.
  Anything else is `NotOrganizerChange`.
- 6.4: a `REQUEST` at the same `SEQUENCE` also keeps the attendee's own
  per-instance overrides. Applying something that changes nothing writes
  nothing. Local delivery of a new invitation stores it as `<uid>.ics` in
  the default calendar with `schedule: false`; `SCHEDULE-STATUS=5.1` after
  a failed delivery is written the same way.
- 6.1: retries back off from one minute, doubling, at most an hour, for 24
  hours. A submission refused by `Mail::submit` (other than
  `RateLimited`) fails at once.
- 6.5: a message moved to Junk or with `Auto-Submitted` other than `no` is
  `ignored` with `unsupported`; an email that is gone is `unparsable`. A
  transient error retries the row up to five times, then `failed`.
- 6.6: "DMARC is none" means our field has a `dmarc=none` result; with no
  `dmarc` result at all the message is `unverified`.


## 7. Time zones and recurrence

### 7.1 Resolving a TZID

The zone database is jiff's: the system's zoneinfo when present, else the
copy bundled by `jiff-tzdb`. The Docker image and packages ship `tzdata` so
rules update with the OS. `rustpost doctor` prints
`rp_ical::tz::tzdb_version()`.

`tz::resolve(tzid, object)` tries, in order:

1. The TZID is an IANA name (case-insensitive), including links
   (`US/Eastern`, `Asia/Calcutta`).
2. The longest suffix of the TZID, split at `/`, that is an IANA name. This
   covers `/freeassociation.sourceforge.net/Europe/Berlin`,
   `/mozilla.org/20070129_1/Europe/Berlin` and similar prefixes.
3. A Windows zone name, through a table generated from CLDR's
   `windowsZones` mapping (territory `001`), checked in as a Rust source
   file with the CLDR version and Unicode-3.0 notice (on our allowlist).
   Also the display forms `(UTC+01:00) Amsterdam, Berlin, …` by their
   leading offset when the name is not in the table.
4. The matching `VTIMEZONE` in the object has `X-LIC-LOCATION` or
   `TZID-ALIAS-OF` naming an IANA zone.
5. Fallback: a fixed offset, taken from the `VTIMEZONE`'s `STANDARD`
   `TZOFFSETTO` (or UTC if there is no `VTIMEZONE`). The object is stored
   all the same; a warning is logged with the TZID. Such an event is right
   in standard time and one hour off in summer time.

Embedded `VTIMEZONE` definitions are otherwise **not evaluated**: the IANA
rules win over whatever rules a client copied into the file years ago. They
are kept in the stored text.

When the server writes an object (JMAP create, iTIP messages), every TZID is
an IANA name and a `VTIMEZONE` is included, built by `tz::vtimezone(name,
year of DTSTART)`: if the zone's next six transitions from that year follow
one yearly pattern, a `STANDARD` and a `DAYLIGHT` sub-component with
`RRULE:FREQ=YEARLY;BYMONTH=…;BYDAY=…`; otherwise (no DST, or irregular
rules) a single `STANDARD` with the offset in force at `DTSTART`. Clients
that know the IANA name ignore it; it is there for those that insist on one.

`timeZone` values from JMAP must be IANA names that jiff knows
(`InvalidTimeZone` otherwise). `Etc/UTC` is written as a UTC time (`Z`),
without a TZID.

### 7.2 Floating and all-day events

- **All-day** is `DTSTART;VALUE=DATE` ↔ `showWithoutTime: true`, `start` at
  `T00:00:00`, `timeZone: null`, `duration` in whole days (`P1D`, `P3D`).
  JMAP input with `showWithoutTime: true` must have exactly that shape,
  else `invalidProperties`; it is written as `VALUE=DATE` with an exclusive
  `DTEND`.
- **Floating** is a date-time with neither `Z` nor `TZID` ↔ `timeZone:
  null`, `showWithoutTime: false`.
- Both have no instant of their own. Wherever one is needed, the local time
  is read in: the `timeZone` argument of a JMAP query or get (the viewer's
  zone); the calendar's `time_zone` for free/busy, CalDAV time-range
  filters and `expand`; and if that is null, the server setting
  `[calendar] default_time_zone` (default `Etc/UTC`).
- The stored range of such an object is widened to cover every zone:
  `first_start` is the local time as UTC minus 14 hours, `last_end` plus 12.

### 7.3 Recurrence

- **Wall clock first.** Instances are generated in the event's local time
  by `rrule` (fed as if UTC), then each is converted to an instant with
  jiff. A weekly 09:00 meeting stays at 09:00 across DST changes.
- **Gaps and overlaps.** A local time that does not exist (spring forward)
  is taken with the offset before the transition, so it lands after the gap
  (02:30 becomes 03:30); one that occurs twice (fall back) is the first
  occurrence. This is jiff's `Disambiguation::Compatible`, and it is what
  RFC 5545 §3.3.5 and JSCalendar's LocalDateTime rule both say.
- **Length of an instance.** The master's length is the difference between
  its local start and local end, as days plus a time remainder; each
  instance ends at its local start plus those days (calendar days) plus the
  remainder (exact time). When `DTSTART` and `DTEND` have different TZIDs
  the length is the exact elapsed time instead. So "22:00 to 06:00 every
  night" ends at 06:00 on DST nights too.
- **UNTIL.** A UTC `UNTIL` on a rule whose `DTSTART` has a TZID is
  converted to local time in that zone before expansion. A date-only
  `UNTIL` with a date-time start means the end of that day.
- **Overrides.** An override replaces the instance with the same
  `RECURRENCE-ID` (matched as local time in the master's zone; a
  `RECURRENCE-ID` in UTC or another zone is converted first). `RDATE` adds
  instances (`PERIOD` values use their own length), `EXDATE` removes them.
  `RANGE=THISANDFUTURE` is **not** interpreted: the override applies to its
  own instance only (logged; no target client writes it for events
  **(unverified)**).
- **Supported rule parts**: every part of RFC 5545 §3.3.10 that `rrule`
  implements: `FREQ` (all seven), `INTERVAL`, `COUNT`, `UNTIL`, `WKST`,
  `BYDAY` with ordinals, `BYMONTHDAY`, `BYMONTH`, `BYYEARDAY`, `BYWEEKNO`,
  `BYHOUR`, `BYMINUTE`, `BYSECOND`, `BYSETPOS`. Not expanded: `RSCALE`
  other than Gregorian and `SKIP` (RFC 7529), `EXRULE`, a second `RRULE`
  (refused at PUT). An object whose rule cannot be expanded is kept and
  shows its first instance.
- **Caps.** At most 1,000 instances per object per request, and at most
  100,000 iteration steps per object (a rule like "every second" stops
  early); `Expansion::truncated` is logged with the object id. Expansion
  never runs outside 1900–2100. A rule without `COUNT` or `UNTIL` has
  `last_end` NULL and is expanded only inside requested windows.
- **Correctness.** `rp-ical` ships the examples of RFC 5545 §3.8.5.3 as
  tests, plus DST cases for `Europe/Madrid`, `America/New_York`,
  `Australia/Lord_Howe` (30-minute DST) and `America/Santiago`, and a
  property test comparing against a naive day-by-day generator for the
  simple rule shapes.

**What the webmail's editor writes** (the "simple set"): `daily`, `weekly`
with `byDay`, `monthly` with `byMonthDay` (one day) or one `byDay` with
`nthOfPeriod`, `yearly` (same date); `interval`; and an end by `count` or
`until`. JSCalendar `recurrenceRule` maps one to one to `RRULE` (`byDay` ↔
`BYDAY`, `nthOfPeriod` ↔ the ordinal, `firstDayOfWeek` ↔ `WKST`,
`bySetPosition` ↔ `BYSETPOS`, `until` as local time). The server returns
any rule faithfully; `rscale` other than `gregorian` or `skip` on input is
`invalidProperties`.

---

## 8. Webmail UI

The module follows the existing design language (the Material 3 tonal theme
in `theme.m3`, the contextual command bar, resizable panes, density
setting): an original design in the Outlook pattern, with no Microsoft
names, icons or typefaces.

### 8.1 Structure

- **Rail**: a `calendar` entry in `shell/modules.ts` (label "Calendar",
  `CalendarMonth` icons, status `available`, lazy component
  `calendar/CalendarModule.tsx`), between Mail and People.
- **Left pane** (resizable with the shell's `Splitter`, width in settings):
  a mini month for navigation (days with events marked by a dot; clicking a
  day goes there; arrows change month), then the calendar list in groups:
  "My calendars" and one group per sharer ("Ana García"). Each row has a
  checkbox in the calendar's colour (visibility, saved with `Calendar/set`
  `isVisible`), the name, and a menu: rename, colour (12 preset swatches
  that meet 4.5:1 contrast on the surface, plus a hex field), share (own
  calendars), make default, delete; for shared ones, rename, colour and
  remove from list (`isSubscribed: false`). "Add calendar" creates one.
  Below the list, a "Connect a device" link opens a dialog with the CalDAV
  address (`davUrl` from the session made absolute) and the user name, with
  copy buttons.
- **Command bar**: New event (primary), Today, previous and next, the
  visible range as text ("30 Nov – 6 Dec 2026"), and the view switcher:
  Day, Work week, Week, Month. The shell's search box searches events (the
  `text` filter over the visible range plus 180 days on either side) and
  shows results as a list that replaces the grid.
- **Main area**: the view.

### 8.2 Views

- **Day, Work week (Mon–Fri by default; the set of days follows the
  locale's weekend), Week**: a time grid. A header row with one column per
  day (weekday, date; today highlighted), an all-day strip under it (events
  spanning days as bars; the strip grows to four rows, then "+N"), and a
  scrollable 24-hour grid with an hour gutter, half-hour lines, a
  current-time line, and working hours (08:00–18:00, a setting) on a
  lighter surface. The grid opens scrolled to one hour before now or the
  start of working hours. Overlapping events share the column width side by
  side.
- **Month**: six weeks at most, week rows of equal height. Each day cell
  shows its number and as many event chips as fit (timed events as a dot,
  time and title; all-day and multi-day events as bars across cells), then
  "+N more", which opens a popover listing the day. Days of other months
  are dimmed.
- **Event appearance**: filled with the calendar's colour (text colour
  chosen for contrast). Tentative or needs-action: a hatched or outlined
  fill. Declined: hidden by default (a setting shows them struck through).
  Cancelled: struck through. Free: an outlined bar on the inline-start
  edge. Private events of others: "Private". Recurring and reminder marks
  as small icons when the chip has room. Status never relies on colour
  alone.
- All times are shown in the **display time zone**: the browser's, unless
  the user picks another in settings. An event stored in a different zone
  shows that zone in its popover and editor.

### 8.3 Interactions

- **Click an event**: a popover with title, time, recurrence in words,
  location, calendar, organizer and attendees with their status, the
  description (plain text, links made clickable), and actions: Edit,
  Delete, and for invitations Accept / Tentative / Decline. `Escape`
  closes; focus returns to the event.
- **Quick create**: click or drag on empty grid space (drag selects the
  range, snapped to 15 minutes; in the all-day strip and in month view it
  selects days). A small popover asks for the title and the calendar;
  `Enter` saves, "More options" opens the full editor with the same data.
- **Move and resize**: drag an event to move it (snap 15 minutes; between
  days; between the all-day strip and the grid converts it), drag its top
  or bottom edge to resize (month view: move only). `Escape` during a drag
  cancels. Not available on events the user cannot change. A toast offers
  Undo for five seconds; the request is sent when it expires or
  immediately when another action starts.
- **Recurring events**: any edit, move, resize or delete of an instance
  asks "This event / This and following events / All events" (section
  5.6). "This and following" is not offered for the first instance.
- **Scheduled events**: when the organizer saves a change that sends
  messages, a confirmation names what happens ("Send update to 4
  attendees"), with Send and Don't send (`sendSchedulingMessages: false`
  only for the latter) and Cancel. Deleting asks the same about
  cancellations. An attendee's delete is "Decline and remove".
- **Full editor**: a dialog on desktop (a full-screen sheet on phones):
  title; all-day switch; start and end date and time; time zone (collapsed
  to a link showing the zone when it equals the display zone); repeat;
  location; calendar; attendees; reminders; show as (busy/free); private
  switch; description. Attendee editing is hidden in shared calendars
  (section 3.3) with a one-line explanation.
- **Recurrence editor**: a select with "Does not repeat", "Daily", "Weekly
  on Tuesday", "Monthly on day 1", "Monthly on the first Tuesday", "Yearly
  on 1 December", "Every weekday", "Custom…". Custom: every N
  days/weeks/months/years; weekday toggles for weekly; "on day N" or "on
  the Nth weekday" for monthly; ends never / on a date / after N times. A
  rule outside this set (made by another client) shows as "Custom rule"
  with its description in words and can be kept or replaced, not edited.
- **Attendees and free/busy**: an address field with the same chips as the
  composer, completing from `Principal/query` and from addresses the user
  has typed before. Under it, when there is at least one attendee, a
  free/busy grid: one row per attendee (the organizer first), columns of 30
  minutes across the event's day, working hours emphasised; busy in a solid
  tone, tentative hatched, "no information" in a neutral pattern with a
  label, and the proposed time as a band across all rows that can be
  dragged or moved with the arrow keys. A text line under the grid states
  the result ("2 of 5 attendees are busy at this time") and a "Next free
  time" button jumps to the next slot where everyone known is free. It
  calls `FreeBusy/get` with `excludeUid`, debounced 300 ms.
- **Reminders**: a list of rows "15 minutes before" (presets: at start, 5,
  15, 30 minutes, 1 hour, 1 day, 1 week; all-day events: on the day at
  09:00, 1 day before at 09:00), add and remove. New events get the
  default from settings (15 minutes; none for all-day). The webmail does
  **not** fire reminders in v1: they are data for the user's devices, and
  the editor says so in a hint.
- **Sharing dialog**: lists people with access (name, address, a "Can
  view" / "Can edit" select, remove), a field to add someone
  (`Principal/query`; only local users can be added, and the field says so
  when an outside address is typed), and a note on what editors cannot do
  (events with attendees, private events).
- **Invitation banner in the mail reading pane**: above the message body,
  when `CalendarInvite/get` returns an invite. It shows the title, the
  time in the display zone, the location, the organizer, and a line for
  the situation: a conflict note when the user is busy then (from the
  user's own events for that range); "This invitation was updated: showing
  the latest"; "This event was cancelled"; "Bo accepted"; "This sender
  could not be verified" (trust `unverified`); "This message is in Junk;
  move it to respond". Buttons come from `allowedActions`: Accept,
  Tentative, Decline; Update my calendar (`apply`); Remove from calendar
  (`remove`); and always "View in calendar" when `calendarEventId` is set
  (switches module and opens the event). After an action the banner shows
  the result in place ("Accepted") with a Change button. Errors use the
  shell's toasts.
- **Empty and loading states**: skeleton grid while loading; the grid stays
  usable with stale data while a refresh runs; a failed load shows a retry
  bar, never a blank view.

### 8.4 Keyboard

| Key | Action |
|---|---|
| `d`, `x`, `w`, `m` | Day, work week, week, month view |
| `t` | Today |
| `j` / `k` (and `n` / `p`) | Next / previous period |
| `c` | New event (full editor) |
| Arrow keys | Move the focused cell or time slot; in a grid, up and down move 30 minutes |
| `Enter` | On a slot: quick create. On an event: open its popover |
| `Tab` / `Shift+Tab` | Through the events of the focused day, in time order |
| `e` | Edit the focused event |
| `Delete` / `Backspace` | Delete the focused event (with the usual questions) |
| `Alt+Arrow` | Move the focused event by 15 minutes or one day; `Alt+Shift+Up/Down` changes its end |
| `Escape` | Close the popover, cancel a drag |
| `/` and `?` | Search and shortcut help (shell) |

Everything drag does, the keyboard does. The shortcuts are listed in the
shell's shortcut dialog under "Calendar". Single-letter shortcuts are off
while typing, as in Mail.

### 8.5 Accessibility

- Each view is a `role="grid"` with row and column headers (weekday and
  date; hour labels). Cells use roving `tabindex`; exactly one element in
  the grid is in the tab order.
- An event is a button whose accessible name is complete without sight:
  "Planning, Tuesday 1 December, 10:00 to 11:00, Team calendar, tentative,
  repeats weekly".
- Moves, resizes, creations and deletions are announced through a polite
  live region ("Planning moved to Wednesday 2 December, 14:00").
- Dialogs and popovers trap focus and return it. The free/busy grid is a
  table with a text summary; its band is a slider with
  `aria-valuetext`.
- Colour is never the only carrier: status has pattern and text; calendar
  identity has the name in the popover and accessible name.
- Contrast: event text 4.5:1 against its fill in both themes (the fill is
  derived from the calendar colour through the tonal palette, not used
  raw). Targets at least 24×24 px, 44×44 on touch.
- `prefers-reduced-motion` disables view transitions.
- Axe runs on every view and dialog in the Playwright suite, in LTR and
  RTL.

### 8.6 Internationalisation

- All text through Lingui, like the rest of the webmail. New strings land
  in `en` and `es`; `ar` may trail but the pseudo-locale run must pass.
- **Dates and times** only through `Intl.DateTimeFormat` with the active
  locale and the display zone: month and weekday names, the range in the
  command bar (`formatRange`), event times.
- **First day of the week**: `Intl.Locale(locale).getWeekInfo()` (or the
  `weekInfo` property) where the browser has it, else a small built-in
  table by region (Sunday for `US`, `CA`, `MX`, `BR`, `JP`, `IL`…; Saturday
  for `EG`, `SA`, `AE`…; Monday otherwise). A setting overrides it (Auto,
  Saturday, Sunday, Monday). The weekend days come from the same source.
- **12 or 24 hours**: the locale's default
  (`Intl.DateTimeFormat(locale, {hour: "numeric"}).resolvedOptions().hourCycle`),
  with a setting to override (Auto, 12-hour, 24-hour).
- **Time zones**: the list from `Intl.supportedValuesOf("timeZone")`, shown
  with the localized zone name and current offset, searchable.
- **Numerals and calendars**: whatever the locale gives. The grid is always
  Gregorian in v1 (events are Gregorian); a locale whose default calendar
  is not (for example `ar-SA`) is formatted with `calendar: "gregory"`.
- **RTL**: day columns run right to left, the hour gutter sits at the
  inline start, previous/next arrows and the multi-day bars mirror, drag
  math uses logical coordinates. Arabic screenshots of week and month view
  join the CI set.
- **Time arithmetic** lives in one module (`calendar/time.ts`): instants to
  wall-clock parts in a zone and back, built on
  `Intl.DateTimeFormat.formatToParts`; no date library is added. The server
  does recurrence expansion and gives `utcStart`/`utcEnd`, so the client
  never interprets rules or zone transitions for stored events. For new and
  edited events it sends local `start` plus `timeZone` and lets the server
  compute instants.

New settings (in `settings.ts`, stored like the others): `calendarView`,
`calendarPaneWidth`, `weekStart`, `hourCycle`, `displayTimeZone`,
`workingHours`, `showDeclined`, `defaultReminderMinutes`.

### 8.7 Phone layout

Below the `md` breakpoint (where the shell already drops the rail):

- The default view is an **agenda**: a virtualized list of days with their
  events, starting today, with a collapsible month strip on top (swipe it
  to change month). Day view is available (swipe left and right to change
  day); a three-day view replaces week; month view shows dots and opens
  the day's agenda on tap.
- The calendar list and view switcher are in a drawer opened from the top
  bar. A floating action button creates an event.
- No drag to move or resize on touch in v1; long-press on empty space
  starts a quick create. The editor is a full-screen sheet; the free/busy
  grid scrolls horizontally with the attendee names pinned.
- The invitation banner stacks its buttons full width.

---

## 9. Work split

Three packages, built in parallel from this document.

### 9.1 Package A — storage, domain core and CalDAV (server)

**Owns**

- New crates `crates/rp-ical`, `crates/rp-calendar` (everything except
  `src/sched/`), `crates/rp-dav`.
- `crates/rp-store/src/calendar.rs` (types and the `CalendarStore` trait)
  and `crates/rp-store-postgres/src/calendar.rs` (its implementation; SQL
  written directly for PostgreSQL, not through `define_sql_ops!`).
- Migration **`0010_calendar.sql`** exactly as in section 2.3.
- The `delete_account` and `create_account` changes (sections 2.3, 2.7).
- In `rp-http`: mounting `rp-dav` at `/dav` and `/.well-known/caldav`,
  outside the CSRF layer; Basic authentication with the cache and limiter;
  `dav` in the reserved path list. In `rustpost`: the `[calendar]` config
  section (`enabled` default true, `default_time_zone`), constructing
  `Calendars`, and running `run_sched_outbox`, `run_imip_inbox` and `purge`
  on a timer in the scheduler role (the two workers are B's code behind A's
  call sites).
- `Cargo.toml` workspace entries and `deny.toml` wrapper rules for `rrule`
  and `chrono-tz`.
- `interop/caldav.py` and its CI step.

**Mocks**: scheduling. A ships the `Planner` trait and `NoScheduling`, a
planner that returns an empty plan, plus the outbox table and
`put_object`'s outbox argument. The worker entry points exist and do
nothing until B lands.

**Tests to deliver**

- `rp-ical`: parser/writer round trip is byte-identical on a corpus of
  objects in the style of each target client (written by hand from the
  RFCs and client documentation, with `X-` properties, folded lines, quoted
  parameters, escaped text); limits; the RFC 5545 recurrence examples; the
  DST cases of section 7.3; TZID resolution for each rule of section 7.1;
  fuzz target for `parse` (no panic, bounded time).
- `rp-store-postgres`: conformance tests for every `CalendarStore` method,
  including concurrent PUTs with `If-Match` from two connections (exactly
  one wins), UID uniqueness under concurrency, tombstones and
  `tombstone_floor`, account deletion leaving no rows.
- `rp-calendar`: the permission table of section 3.3 as a table-driven
  test; redaction; alarms stripped for sharees; range queries against a
  naive expansion.
- `rp-dav`: request/response tests for every method and report of section
  4, with the exact XML of the preconditions.
- **Interop script** `interop/caldav.py`: Python standard library only
  (`http.client`, `xml.etree`), run as
  `python3 -I interop/caldav.py target/debug/rustpost --postgres <url>`
  like `e2e.py`. It plays each client's documented sequence: discovery
  from `/.well-known/caldav` to the calendar list; MKCALENDAR and
  PROPPATCH of colour; PUT with `If-None-Match: *`, conflicting PUT (412),
  UID conflict (403 body checked); `sync-collection` from empty, after
  changes, after deletes, with `nresults`, with a stale token; ctag and
  ETag listing; multiget; time-range `calendar-query` over a recurring
  event across a DST change; `expand`; free-busy-query; a share created
  through JMAP showing up in the sharee's home, read-only and read-write;
  private-event redaction; Basic auth failures and the limiter; an
  `Origin` header refused; and a two-process run (two server processes on
  one database) where writes through one are seen by sync through the
  other.

**Settled during implementation (9.1).** The fuzz target for `parse` is a
cargo-fuzz crate in `crates/rp-ical/fuzz` (needs nightly; not in CI); the
regular suite runs a mutation test of the same entry points
(`parse_survives_mutations`). Until package B's `Calendar/set` exists,
`interop/caldav.py` creates its shares directly in the database; it
switches to JMAP by itself once the session offers
`urn:ietf:params:jmap:calendars`. The migration numbers are as planned
(0010 and 0011), although the two before them landed as antispam 0008 and
message trace 0009.

### 9.2 Package B — JMAP calendar API, scheduling and iMIP (server)

**Owns**

- In `crates/rp-jmap`: new modules `calendar.rs`, `calendar_event.rs`,
  `jscalendar.rs` (JSCalendar ⇄ `rp_ical::IcalObject`, including applying a
  patch to the iCalendar model), `principal.rs`, `freebusy.rs`,
  `invite.rs`, `participant_identity.rs`; the dispatch, capability and
  session changes; calendar ids in `ids.rs`. `rp-http`'s session route
  passes `Calendars` to `rp_jmap`.
- `crates/rp-calendar/src/sched/`: the real `Planner`, iTIP generation,
  `apply` (section 6.4), the outbox worker, the iMIP inbox worker, trust
  evaluation, the email wording, `invite` and `act_on_invite`.
- Migration **`0011_calendar_imip.sql`** (section 2.3) and the store
  methods for the two queues (claim, finish) in A's `CalendarStore` trait
  file, in a clearly separated block at the end of the trait and of the
  PostgreSQL implementation.
- `rp-mime`: `Body::Calendar`. `rp-mail`: the `imip` flag on delivery
  (`NewEmail`, `deliver`) and the row insert in the store's `deliver`.
  `rp-queue`: the `Authentication-Results` change in `deliver_local`
  (section 6.6).
- `docs/web-api.md`: a short section pointing to section 5 of this
  document.

**Mocks**: until A lands, an in-memory implementation of the `Calendars`
operations it calls (it can be the test double it keeps afterwards), built
on the `rp-ical` signatures of section 3.1. B needs `rp-ical` itself early:
A delivers that crate first (see the order below).

**Tests to deliver**

- JSCalendar conversion: round trips for every property of section 5.4; a
  JMAP update of one property leaves every other iCalendar line
  byte-identical (the "projection" rule), on objects in each client's
  style.
- `CalendarEvent/query` + `get` with expansion, floating and all-day
  events in different `timeZone` arguments; instance ids; the three
  recurrence edit choices; every SetError.
- Planner: the tables of sections 6.2 and 6.3 as table-driven tests (old
  object, new object, expected messages and rewritten object).
- `apply`: ordering, idempotence (applying twice equals once), replies for
  one instance, stale replies, party crashers.
- Trust: a matrix of `Authentication-Results` headers against expected
  trust, including forged local headers stripped.
- End to end in `interop/e2e.py` (new `test_calendar_scheduling`): a local
  organizer invites a local and an external attendee through JMAP; the
  local one has the event and an email; the external address receives a
  message whose structure and iTIP are checked (the script has no outbound
  sink today: B adds a small SMTP sink and an MX answer for its domain in
  the script's fake name server); an external `REPLY` injected over SMTP
  with passing DKIM/DMARC updates the organizer's event, one without does
  not; `CalendarInvite/get` and `act` on an injected external `REQUEST`;
  cancellation; and a crash (`kill -9`) between the change and the worker
  losing no message.
- A model-based test with random operations through CalDAV (A's layer) and
  JMAP on the same account, checking that both read the same events
  afterwards. This is the calendar counterpart of the IMAP/JMAP convergence
  suite and runs once A and B are both merged.

**Settled during implementation (9.2, package B).** Delivered: the tests
listed above except two. The end-to-end test covers an invitation through
JMAP to a local and an outside attendee, the iMIP structure, accepting from
the webmail by email id, an authenticated outside `REPLY` applied, a forged
one ignored, and the cancellation; the `kill -9` between the change and the
worker is **not** in it yet. The model-based CalDAV/JMAP test is **not**
written (it was planned for after both packages merged). The outside
sender passes DMARC through aligned SPF (the script cannot sign DKIM with
the standard library). `[outbound]` gained `nameservers`, `smtp_port` and
`allow_loopback`, for closed networks and this test. `interop/caldav.py`
now shares through `Calendar/set`.


### 9.3 Package C — webmail calendar (web repository)

**Owns**

- `apps/webmail/src/calendar/**` (module, views, editor, dialogs, store,
  `time.ts`), the `calendar` entry in `shell/modules.ts`, the new settings
  and their part of the settings sheet, the shortcut list.
- `apps/webmail/src/mail/InvitationBanner.tsx` and one insertion point in
  `ReadingPane.tsx`.
- `packages/jmap-client`: calendar types (`Calendar`, `CalendarEvent`,
  `Participant`, `RecurrenceRule`, `Alert`, `Principal`, `BusyPeriod`,
  `Invite`), the new methods in `MethodMap`, the capability constants, and
  multi-account support in the session types if missing.
- `apps/webmail/src/mock/`: a calendar mock (`calendar.ts`) answering every
  method of section 5 from memory, including recurrence expansion for the
  simple rule set, shares, free/busy and invitations in sample emails.
- Locale catalogs; Playwright and axe specs.

**Mocks**: the whole server, through the existing mock mode. C does not
need a running server until integration.

**Tests to deliver**

- Vitest: `time.ts` across zones and DST changes; week start and hour cycle
  resolution per locale; layout of overlapping events; the request built
  for each of "this / this and following / all" (asserted against section
  5.6); the reducers behind drag, move and resize.
- Component tests with the mock: create, edit, delete; recurring edits;
  sharing dialog; free/busy grid; the invitation banner in each `state`
  and `trust`.
- Playwright against the mock: daily use by keyboard only (create, move,
  resize, delete, switch views, respond to an invitation); axe on every
  view and dialog; LTR and RTL screenshots; phone viewport.
- After integration: a Playwright run against a real server covering
  create → appears over CalDAV (using a fetch from the test), share →
  sharee sees it, invite → banner → accept → organizer sees the answer.

### 9.4 Order of integration

1. **A, first week**: `rp-ical` with the API of section 3.1, merged alone.
   B starts on it; nothing else depends on timing.
2. **A**: migration 0010, store, `rp-calendar` core, `rp-dav`, with
   `NoScheduling`. Merged when `interop/caldav.py` passes. CalDAV works
   for personal calendars and sharing; no invitations yet.
3. **B**: JMAP methods (usable as soon as step 2 is in), then scheduling,
   then iMIP. Merged in that order; each step keeps `main` working.
4. **C** develops against its mock throughout, switches to the real server
   after step 3's JMAP part, and is merged in the web repository when the
   real-server Playwright run passes.
5. The cross-protocol model test and the manual client pass (below) close
   the feature.

Migration numbers: the tracking center takes 0008 and the antispam
settings 0009, so A uses **0010** and B uses **0011**. C has none. If another
migration lands first, both shift by one, keeping their order.

### 9.5 Real clients to try by hand

Each against a server with a real certificate, with two local users and one
outside mailbox (Gmail). Results, and corrections to section 4.10, go into
this document.

| Client | Must be tried |
|---|---|
| Apple Calendar on macOS (current) | Add account by server name; calendars and colours appear; create, edit, delete, recurring with one exception; create a calendar; shared calendar read-only and read-write; invite a local and an outside attendee; receive an invitation and answer; availability panel; a week of background sync without duplicates |
| iOS Calendar (current) | The same without calendar creation; invitation notification; delete an invitation |
| Thunderbird (current ESR) | Discovery by user name; sync after changes from another client; invitation sent once, not twice; read-only shared calendar is not editable |
| DAVx5 (current) with a stock Android calendar app | Login by URL and by email address; two-way sync; recurring event with exception; read-only shared calendar; attendee added on the phone gets an invitation |
| Outlook classic with CalDav Synchronizer (current) | Sync both ways; an event created in Outlook has the right time in the webmail (Windows zone names); a meeting sent from Outlook does not produce a second invitation from the server |
| Gmail and Outlook.com as outside attendees | Our invitation, update and cancellation show their own accept buttons and land in the inbox; their replies update our organizer's event |

---

## 10. Risks and open questions

Each item was not verified while writing this. Until it is, the design
takes the stated assumption.

| # | Question | Assumption | How to verify |
|---|---|---|---|
| 1 | Do Apple Calendar and Thunderbird show a shared calendar exposed as an alias collection in the sharee's own home, and treat it read-only from `current-user-privilege-set`? | Yes | Manual pass (9.5). If Apple needs the calendarserver sharing properties (`CS:invite`, `CS:shared-url`), add them read-only |
| 2 | Does Apple list invitations from events with `PARTSTAT=NEEDS-ACTION` when the scheduling inbox is always empty? | Yes | Manual pass with macOS and iOS. Fallback: keep a copy of each incoming `REQUEST` in the inbox until answered (the `calendar_sched_outbox` apply step would write it; needs one more table) |
| 3 | Does Thunderbird stop sending its own iMIP mail when it sees `calendar-auto-schedule` and an outbox? | Yes | Invite from Thunderbird and count messages at the attendee. If it still sends, document the Thunderbird setting, or detect its `SCHEDULE-AGENT` and stay silent |
| 4 | Does CalDav Synchronizer mark attendees `SCHEDULE-AGENT=CLIENT` by default? | Yes | Inspect a PUT from Outlook. If not, a meeting from Outlook yields two invitations; then add a per-account switch "this client sends its own invitations" |
| 5 | Do the four clients always ask for whole objects (no partial `calendar-data`)? | Yes | Log `calendar-data` children in reports during the manual pass |
| 6 | Does every current Outlook accept a base64 `text/calendar` alternative part? Does Gmail show buttons for our message? | Yes | Send to Outlook desktop, Outlook.com and Gmail; switch the part to quoted-printable if any fails |
| 7 | Is `rrule` 0.14.0 correct for the full rule grammar, given 19 months without a release and 36 open issues? | Correct for what clients write | The RFC examples and DST tests in `rp-ical`; optionally a CI job comparing random rules against python-dateutil as a black-box oracle (BSD/Apache licensed; needs `pip install`, which `interop/` avoids today). If defects appear, write our own expander behind `rp-ical::recur` |
| 8 | Does jiff expose what `tz::vtimezone` needs (upcoming transitions of a zone), and is `Disambiguation::Compatible` exactly "offset before the transition"? | Yes to both | Read the jiff 1.x documentation while building `rp-ical`; the DST tests of section 7.3 pin the behaviour either way |
| 9 | Does the `icalendar` crate's parser round-trip unknown properties? (Only matters if we ever drop our codec.) | Not relied on | Not needed for v1 |
| 10 | Exact field names of RFC 9670's principals capability (`currentUserPrincipalId`) and of `Principal/query` filters | As written in section 5 | Read RFC 9670 before coding `principal.rs`; fix this document if a name differs |
| 11 | `draft-ietf-jmap-calendars` and JSCalendar 2.0 are not yet RFCs | Shapes are final (the JMAP draft is with the RFC Editor) | Re-read both on publication; our subset is small and sits behind `jscalendar.rs` and the client's types |
| 12 | Does SMTP submission already strip forged `Authentication-Results` naming this host? | Unknown | Read `rp-smtp`'s submission path; section 6.6 strips them in `deliver_local` regardless |
| 13 | Does the existing JMAP body algorithm list a `text/calendar` alternative part in `attachments`? | Yes (RFC 8621 §4.1.4 puts non-text alternatives there) | B's test in `rp-jmap`; if not, fix `body.rs` |
| 14 | Are a UUID path segment and `shared.<uuid>.<n>` collection names acceptable to all four clients? | Yes | Manual pass |
| 15 | Do clients cope with 403 `propstat`s for properties we do not store (Apple's default alarms)? | Yes | Manual pass; fallback is a small dead-property store per calendar and user |
| 16 | `RANGE=THISANDFUTURE` on overrides is not written by the target clients for events | Not written | Search the stored corpus after the manual pass for `RANGE=` |
| 17 | Is browser `Temporal` usable in all supported browsers? (It would replace `time.ts`.) | Not relied on | Check support tables when C starts; `time.ts` works without it |
| 18 | Scale: expand-on-read cost for accounts with thousands of recurring objects | Fine at the plan's S1 target | Load test in the M11 style: 5,000 objects, 500 recurring, month query; if slow, add a per-node cache of parsed objects keyed by `(object id, modseq)` |
| 19 | Free/busy is open to every local user | Acceptable for one organisation per server | Before multi-tenancy (v1.4), restrict to the same organisation and add a per-user opt-out |
| 20 | Unanswered outside invitations are not added to the calendar | Accepted trade-off (section 6.5) | Collect feedback from CalDAV-only users; an opt-in "add automatically from verified senders" setting is the natural next step |
| 21 | The Windows zone table is generated from CLDR | The mapping file is under the Unicode license and small | Check the license header when generating; record the CLDR version in the file |

Known limits accepted for v1, not questions: sharees get no alarms on
shared calendars; a `write` sharee cannot touch events with attendees;
"this and following" on a scheduled series splits it; invitation emails are
in English; the webmail does not fire reminders.
