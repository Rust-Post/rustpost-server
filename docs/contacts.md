# Contacts and the global address list: design and contract (contacts v1)

This document is the design of RustPost's contacts and the contract between
the three work packages that build them (section 9). Change it first, then
the code. Section 5 extends `docs/web-api.md`, and section 6 extends
`docs/admin-api.md`. Everything in those two documents still holds.
`docs/calendar.md` is the model this design follows. Where this document
says "as for calendars", the rule there applies unchanged.

Words used with a fixed meaning:

- **owner**: the account an address book belongs to.
- **sharee**: an account an address book is shared with.
- **card**: one stored vCard resource, either a person (or organization) or a **group**.
- **directory**: the global address list (GAL) of one organization.
- **directory entry**: one row of the directory, today always an account.
- **viewer**: the account reading the directory.

Statements marked **(unverified)** were not confirmed against a real client
or a primary source while writing this. Section 10 lists each one with how
to verify it. Everything else was checked against the RFCs named below, the
crate registry, or the two repositories.

Sources:

- vCard: RFC 2426 (vCard 3.0), 6350 (vCard 4.0), 9554 (vCard extensions for JSContact).
- CardDAV and WebDAV: RFC 6352 (CardDAV), 4918 (WebDAV), 3744 (ACL), 5397 (current-user-principal), 5689 (extended MKCOL), 6578 (sync), 6764 (discovery).
- JSContact and JMAP: RFC 9553 (JSContact, May 2024, Proposed Standard), 9555 (JSContact ↔ vCard, May 2024, Standards Track), 8620 (JMAP), 9610 (JMAP for Contacts, December 2024, Proposed Standard), 9670 (JMAP Sharing, November 2024, Proposed Standard).
- `draft-daboo-carddav-directory-gateway-02`: Apple's directory gateway. It is an individual draft that expired in 2011 and never became an RFC.
- Client documentation: the DAVx5 manual, the CalDav Synchronizer README, sabre.io's client notes, Apple's iCloud limits page, and the Thunderbird ESR 140 address book module (MPL, a client).

No server source code was read. That includes Stalwart's, whose `calcard`
crate repository is now archived and points into the server repository.

---

## 1. Summary and scope

RustPost gets contacts that work the same from five places: Apple Contacts,
Thunderbird, DAVx5, Outlook with CalDav Synchronizer, and the webmail. It
also gets its first directory: a read-only global address list of the
viewer's organization, visible in all five.

One domain crate, `rp-contacts`, owns every read and every change. CardDAV
(`rp-dav`, next to CalDAV) and JMAP (`rp-jmap`) are thin protocol layers over
it, as they are over `rp-calendar`.

Each card is stored as the vCard text the client sent. That text is the
truth; next to it the server keeps extracted columns and a token index for
search. Changes use the owner's per-account change sequence, so CardDAV sync
tokens, ctags, ETags and JMAP states all come from it.

The directory is generated from accounts and has one change sequence **per
organization**. An account change is one write, whether the organization has
ten users or ten thousand.

### In scope

1. **CardDAV.** RFC 6352 with WebDAV sync (RFC 6578) and discovery (`/.well-known/carddav`, principals, RFC 6764), on the same `/dav/` tree and Basic authentication as CalDAV.
2. **Address books.** Each account has a default personal address book and can create more. It can share an address book with another local user, read or read-write.
3. **Groups.** vCard 4.0 `KIND:group` with `MEMBER`, and Apple's vCard 3.0 form (`X-ADDRESSBOOKSERVER-KIND`, `X-ADDRESSBOOKSERVER-MEMBER`). Both are stored, indexed and served (section 2.7).
4. **The directory (GAL).** A server-generated, read-only address book of the enabled accounts of the viewer's organization, with every address of each one. An administrator can hide an account from it and fill in title, department, phones and name parts. It is served over CardDAV (as a syncable book, plus a search-only directory gateway for Apple) and over JMAP (as a shared `dir-<org>` account). `Directory::search(view, query, limit)` is the single search function LDAP will reuse.
5. **Webmail API.** A subset of RFC 9610 with RFC 9553 cards, plus six RustPost methods (suggestions, forgetting a suggestion, group expansion, import, the letter index, key lookup) and `.vcf` export through blob downloads (section 5).
6. **Webmail People module.** Address books with visibility, the contact list with search and an alphabetical jump bar, contact detail and editor, groups, `.vcf` import and export, the share dialog, "new message", and a phone layout.
7. **Recipient autocomplete in compose.** Ranked suggestions from personal contacts, shared books, the directory, and addresses the user recently sent to. Choosing a group expands it into its members.
8. **"Add to contacts"** from the sender and recipient names in the reading pane.
9. **Admin.** The directory fields of a user, in the admin API and the console.
10. **The key lookup seam for the crypto design.** `rp_contacts::Contacts::keys_for` and the JMAP method `ContactKey/get` (section 3.5).

### Out of scope in v1

- LDAP. The search function is shaped for it (section 3.3).
- Sync with external providers (Google, Microsoft).
- A merge-duplicates interface.
- Public sharing links.
- ActiveSync.
- Distribution lists and group addresses in the directory. **The server has none**: `address` maps each address to one account, and there is no list or group table anywhere. The directory's `kind` column is ready for them.
- Contact photos in the GAL.
- Users editing their own GAL entry.
- Showing contact photos as avatars in the mail list.
- Sharing management over CardDAV (it is done in the webmail).
- `addressbook-query` partial retrieval of parameters (`novalue` is honoured, section 4.5).
- vCard 2.1 over CardDAV. It is accepted only by import, where it is converted.
- Contacts data in the quota.
- Sieve rules on groups. Section 3.5 names the later seam.

### Client matrix

| Client | Uses | Needs from us |
|---|---|---|
| Apple Contacts, macOS and iOS | CardDAV, vCard 3.0 only, `CS:getctag` (mandatory), groups as `X-ADDRESSBOOKSERVER-*` cards, `CS:me-card` on the home, `CARDDAV:directory-gateway` for directory search; on macOS **only the first address book of the home is shown** | The discovery chain as for CalDAV; `getctag`; the default book first in the home listing; Apple group cards kept verbatim; `me-card` stored (sabre.io reports Contacts can crash without it); a search-only directory collection |
| Thunderbird (ESR 128/140) | CardDAV with SRV, then `/.well-known/carddav`, then `addressbook-home-set` and a Depth 1 listing. One local book per collection. `sync-collection` when it holds a token, else ctag plus listing. Writes vCard 4.0. Mailing lists and categories are not synced | Every book in the home (own, shared, directory); `current-user-privilege-set` (it is read-only when the set has no `write`, `write-content`, `bind` or `all`); vCard 4.0 stored and served as sent |
| DAVx5 on Android | CardDAV, RFC 6764 discovery, `sync-collection`, extended MKCOL. Groups as "separate vCards" (`KIND`/`MEMBER`, or the Apple form when the server lacks vCard 4) or as `CATEGORIES`, a per-account setting. Probes for vCard 4 support | `supported-address-data` listing 3.0 and 4.0; conversion on request (section 4.7); read-only books from the privilege set; unknown properties kept |
| Outlook classic with CalDav Synchronizer | CardDAV with ETags and multiget, vCard 3.0 (`ENCODING=b`), distribution lists as "vCard with KIND:group" (members by CN and EMAIL), "iCloud groups" (member UIDs) or "SOGo VLIST" | Tolerant 3.0 parsing; groups whose `MEMBER`/`X-ADDRESSBOOKSERVER-MEMBER` values are `mailto:` or `urn:uuid:`; `X-` properties kept |
| Webmail | The JMAP contacts subset (section 5) | — |

The rows come from the DAVx5 manual and FAQ, the CalDav Synchronizer README
(v4.7.1), sabre.io's macOS address book notes, Apple's iCloud limits page
and Thunderbird ESR 140's `CardDAVDirectory.sys.mjs`/`CardDAVUtils.sys.mjs`.
Three points are **(unverified)**: what iOS (as opposed to macOS) does with
several address books, whether Apple ever sends vCard 4.0, and Apple's exact
directory-gateway query. Section 4.10 says what the implementation does about
each.

---

## 2. Data model

### 2.1 Library decisions

**vCard parsing and writing: our own small codec, in a new crate
`rp-vcard`.** Text folding and accent folding use `unicode-normalization`,
which is already in the lock file. No other new crates are added.

Evidence, from the crates.io API and the repositories on 2026-11-28:

| Crate | Latest | License (latest) | Released | Finding |
|---|---|---|---|---|
| `vcard-rs` (pimalaya) | 0.6.1 | MIT OR Apache-2.0 | 2026-11-20 | The closest fit on paper: 2.1/3.0/4.0 in one model, byte-faithful edits, keeps unknown properties, `no_std` core. First release 2026-07-16, 11 releases since, 5,309 downloads in total, one maintainer |
| `calcard` | 0.3.14 | Apache-2.0 OR MIT | 2026-09-15 | Stalwart Labs. The repository is **archived**, and development moved into the Stalwart server repository. Depends on `mail-parser`, `mail-builder`, `chrono-tz` |
| `vcard4` | 0.7.3 | MIT OR Apache-2.0 | 2026-02-07 | vCard 4.0 model. Fails on 3.0-only properties (`LABEL`, `MAILER`, `CLASS`, `SORT-STRING`) and on unknown parameters; always writes `VERSION:4.0`; round trip is structural, not byte-faithful |
| `vcard` (magiclen) | 0.6.0 | MIT | 2026-10-17 | Typed, 4.0 only, not byte-faithful |
| `vobject` | 0.9.0 | MIT | 2026-04-01 | Generic component parser. Its README says it does not follow all relevant RFCs |
| `vcard_parser` | 0.2.3 | MIT | 2026-05-30 | RFC 6350 parser on `nom`; 3.0 support not stated |
| `ical_vcard` | 0.5.0 | MIT OR Apache-2.0 | 2026-08-14 | Content lines only (folding, RFC 6868), no vCard semantics |
| `ical` | 0.11.0 | "non-standard" in the registry | 2024-03-13 | Parses vCard, but the repository is archived and it is not byte-faithful |
| `unicode-normalization` | 0.1.26 | (MIT OR Apache-2.0) AND Unicode-3.0 | 2026-10-16 | Already in `Cargo.lock`. All three licenses are on the `deny.toml` allowlist |

Reasons:

- **What we need is small.** We must hand back exactly what clients stored, including Apple's `itemN.X-ABLabel` groups and every `X-` property, while editing a few properties from the webmail. That is the content-line model `rp-ical` already proved: lines that were not edited are written back as they were read, and we keep our own input limits. Writing it is about 900 lines: parser and writer 350, the 3.0 ↔ 4.0 conversion 250, the index and groups 200, binary handling 100.
- **Not `vcard4` or `vcard`.** They reject or rewrite what Apple and Outlook send.
- **Not `calcard`.** It is archived, it is a competitor's, and it drags in a second `mail-parser` major version (the same reasons as in the calendar design).
- **Not `vcard-rs` yet.** It is four months old, with one maintainer and almost no users. It is the natural replacement once it settles. Revisit after 1.0; the `rp-vcard` boundary makes a swap one crate's work, as for `ical-rs` in the calendar.

`rp-vcard` may reuse the content-line helpers of `rp-ical` by copying them:
folding at 75 octets, RFC 6868 caret escapes, and TEXT escaping. They are our
own code. It does not depend on `rp-ical`, because the two formats differ in
details (vCard 3.0's `ENCODING=b`, groups as `item1.` prefixes, `TYPE` lists).

**Images are not decoded on the server.** The server checks a photo's type by
its first bytes and checks its size. The webmail resizes before upload with a
canvas. No image crate is added.

**The web side adds no npm dependency.** The web repository has no license
checker for npm packages: none was found in the ESLint configuration, the CI
workflow or the `package.json` scripts. The server's `deny.toml` allowlist is
therefore the only written license policy. Package C must not add packages;
everything here is done with MUI, the existing `react-virtuoso` and the
platform. vCard import and export run on the server.

### 2.2 Stored truth and vCard versions

- **The stored truth of a card is its vCard text.** It is what the client sent, with line endings normalised to CRLF and a final CRLF, and nothing else changed. There is one exception: large binary values are moved to the blob store and put back on the way out (section 2.6).
- vCard **3.0 and 4.0** are accepted over CardDAV. Each card is stored in the version it came in, and its `version` column records which.
- Cards written through JMAP (created, edited or imported) are written by `rp-vcard`:
  - **A new card is written as vCard 3.0.** It is the only version every target client reads; Apple reads nothing else, and Thunderbird, DAVx5 and CalDav Synchronizer all read it.
  - An edited card keeps its version.
  - An imported card keeps its version, except 2.1, which is converted to 3.0.
- **On the way out, a card is served in its stored version unless the request names another.** CardDAV names one with `address-data version="…"` or with `Accept: text/vcard; version=…` (RFC 6352 §5.1.1). Section 4.7 gives the exact rules.
- RFC 6352 makes 3.0 the default when `address-data` has no `version`. We deliberately answer the stored version instead, so Thunderbird's 4.0 cards come back as 4.0. This is the deviation that keeps round trips lossless.

### 2.3 Tables

Migration **`0012_contacts.sql`** (work package A). Times are Unix seconds in
`BIGINT`. Ids of address books and cards come from the owner's change
sequence, and every per-account table starts with `account_id`, as the mail
and calendar tables do. `account_id` is always the **owner**. Directory
tables start with `org_id`.

```sql
CREATE TABLE address_book (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    -- The CardDAV path segment. Never changes.
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    sort_order BIGINT NOT NULL DEFAULT 0,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    created_at BIGINT NOT NULL,
    -- Sequence of the last change to the book or anything in it:
    -- the ctag and the sync token.
    modseq BIGINT NOT NULL,
    -- Sync tokens below this are no longer answerable.
    tombstone_floor BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, slug)
);
CREATE UNIQUE INDEX address_book_default ON address_book (account_id) WHERE is_default;

CREATE TABLE contact_card (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    address_book_id BIGINT NOT NULL,
    -- The CardDAV path segment, as the client chose it ('<uid>.vcf').
    resource_name TEXT NOT NULL,
    -- UID as written, compared byte for byte (section 2.4).
    uid TEXT NOT NULL,
    -- '3.0' or '4.0'.
    version TEXT NOT NULL,
    -- The canonical vCard text, with large binary lines replaced by
    -- placeholders (section 2.6).
    vcard TEXT NOT NULL,
    -- Size of the card as served in its stored version, placeholders
    -- expanded: what max-resource-size and getcontentlength mean.
    size BIGINT NOT NULL,
    modseq BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    -- Extracted for lists, sorting and search (section 2.9).
    -- 'individual', 'group', 'org', 'location' or another KIND value.
    kind TEXT NOT NULL,
    -- FN, or a name built from N, ORG or the first email when FN is empty.
    display_name TEXT NOT NULL,
    -- Folded sort keys: given name first, and surname first.
    sort_given TEXT NOT NULL,
    sort_surname TEXT NOT NULL,
    -- The first ORG component, or NULL.
    organization TEXT,
    -- First EMAIL by preference, lowercase, or NULL.
    primary_email TEXT,
    has_photo BOOLEAN NOT NULL DEFAULT FALSE,
    has_key BOOLEAN NOT NULL DEFAULT FALSE,
    -- The owner's "me" card (Apple's CS:me-card); at most one per account.
    is_me BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, address_book_id, resource_name),
    -- One card per UID in the whole account (section 2.4).
    UNIQUE (account_id, uid)
);
CREATE INDEX contact_card_modseq ON contact_card (account_id, address_book_id, modseq);
CREATE INDEX contact_card_sort_given
    ON contact_card (account_id, address_book_id, sort_given COLLATE "C", id);
CREATE INDEX contact_card_sort_surname
    ON contact_card (account_id, address_book_id, sort_surname COLLATE "C", id);
CREATE UNIQUE INDEX contact_card_me ON contact_card (account_id) WHERE is_me;

-- Every address of every card, lowercase: suggestions, "is this a
-- contact", group expansion and keys_for (section 3.5).
CREATE TABLE contact_email (
    account_id TEXT NOT NULL REFERENCES account (id),
    card_id BIGINT NOT NULL,
    address TEXT NOT NULL,
    -- 0 for the preferred address, then 1, 2... in card order.
    position BIGINT NOT NULL,
    PRIMARY KEY (account_id, card_id, address)
);
CREATE INDEX contact_email_address ON contact_email (account_id, address);

-- Search tokens (section 2.9). COLLATE "C" makes LIKE 'abc%' use the index.
CREATE TABLE contact_token (
    account_id TEXT NOT NULL REFERENCES account (id),
    token TEXT COLLATE "C" NOT NULL,
    card_id BIGINT NOT NULL,
    PRIMARY KEY (account_id, token, card_id)
);
CREATE INDEX contact_token_card ON contact_token (account_id, card_id);

-- Members of group cards, as the MEMBER (or X-ADDRESSBOOKSERVER-MEMBER)
-- values say: 'urn:uuid:…', 'mailto:…' or another URI, as written.
CREATE TABLE contact_member (
    account_id TEXT NOT NULL REFERENCES account (id),
    card_id BIGINT NOT NULL,
    member TEXT NOT NULL,
    PRIMARY KEY (account_id, card_id, member)
);
-- hasMember and "groups this card is in".
CREATE INDEX contact_member_member ON contact_member (account_id, member);

-- Binary values kept in the blob store (section 2.6). One row per
-- placeholder; each holds a reference on its blob.
CREATE TABLE contact_blob (
    account_id TEXT NOT NULL REFERENCES account (id),
    card_id BIGINT NOT NULL,
    -- Index of the placeholder in the card, from 0.
    n BIGINT NOT NULL,
    org_id TEXT NOT NULL,
    blob_hash TEXT NOT NULL,
    PRIMARY KEY (account_id, card_id, n)
);

-- Deleted or moved-away resources, for sync-collection.
CREATE TABLE contact_tombstone (
    account_id TEXT NOT NULL REFERENCES account (id),
    address_book_id BIGINT NOT NULL,
    resource_name TEXT NOT NULL,
    modseq BIGINT NOT NULL,
    deleted_at BIGINT NOT NULL,
    PRIMARY KEY (account_id, address_book_id, resource_name)
);
CREATE INDEX contact_tombstone_modseq
    ON contact_tombstone (account_id, address_book_id, modseq);

-- An address book shared with another account, and that account's own
-- view of it (same model as calendar_share).
CREATE TABLE address_book_share (
    account_id TEXT NOT NULL REFERENCES account (id),
    address_book_id BIGINT NOT NULL,
    grantee_id TEXT NOT NULL REFERENCES account (id),
    -- 'read' or 'write'.
    access TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    -- The sharee's overrides; NULL shows the owner's value.
    name TEXT,
    sort_order BIGINT NOT NULL DEFAULT 0,
    is_subscribed BOOLEAN NOT NULL DEFAULT TRUE,
    PRIMARY KEY (account_id, address_book_id, grantee_id)
);
CREATE INDEX address_book_share_grantee ON address_book_share (grantee_id);

-- Addresses the account sent to (section 2.10). Never a contact, never
-- synced, not in the change log.
CREATE TABLE recent_recipient (
    account_id TEXT NOT NULL REFERENCES account (id),
    -- Lowercase.
    address TEXT NOT NULL,
    -- The display name last seen in To or Cc, or NULL.
    name TEXT,
    send_count BIGINT NOT NULL,
    first_sent_at BIGINT NOT NULL,
    last_sent_at BIGINT NOT NULL,
    PRIMARY KEY (account_id, address)
);
CREATE INDEX recent_recipient_age ON recent_recipient (account_id, last_sent_at);

-- The directory of one organization: its own change sequence (section 2.8).
CREATE TABLE directory (
    org_id TEXT PRIMARY KEY REFERENCES org (id),
    change_seq BIGINT NOT NULL,
    tombstone_floor BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE directory_entry (
    org_id TEXT NOT NULL REFERENCES org (id),
    -- From directory.change_seq when the entry is created. Never reused.
    id BIGINT NOT NULL,
    -- 'individual' in v1; 'group' and 'resource' are reserved for later.
    kind TEXT NOT NULL,
    -- The account it shows; NULL is reserved for entries that are not
    -- accounts (later: imported contacts, lists).
    account_id TEXT UNIQUE REFERENCES account (id),
    -- 'urn:uuid:<account id>'. Stable for the life of the account.
    uid TEXT NOT NULL,
    -- Mirrors of the account, kept in step in the account's transactions.
    display_name TEXT NOT NULL,
    -- The login first, then the other addresses sorted, lowercase.
    emails TEXT[] NOT NULL,
    disabled BOOLEAN NOT NULL DEFAULT FALSE,
    -- Set by administrators (section 6).
    hidden BOOLEAN NOT NULL DEFAULT FALSE,
    given_name TEXT,
    surname TEXT,
    title TEXT,
    department TEXT,
    work_phone TEXT,
    mobile_phone TEXT,
    -- Folded sort keys as for contact_card.
    sort_given TEXT NOT NULL,
    sort_surname TEXT NOT NULL,
    -- False until the token index has this version of the entry.
    indexed BOOLEAN NOT NULL DEFAULT FALSE,
    modseq BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (org_id, id)
);
CREATE INDEX directory_entry_modseq ON directory_entry (org_id, modseq);
CREATE INDEX directory_entry_sort_given ON directory_entry (org_id, sort_given COLLATE "C", id);
CREATE INDEX directory_entry_sort_surname ON directory_entry (org_id, sort_surname COLLATE "C", id);
CREATE INDEX directory_entry_unindexed ON directory_entry (org_id) WHERE NOT indexed;

CREATE TABLE directory_token (
    org_id TEXT NOT NULL REFERENCES org (id),
    token TEXT COLLATE "C" NOT NULL,
    entry_id BIGINT NOT NULL,
    PRIMARY KEY (org_id, token, entry_id)
);
CREATE INDEX directory_token_entry ON directory_token (org_id, entry_id);

-- Entries that were deleted (their account was deleted), for sync.
CREATE TABLE directory_tombstone (
    org_id TEXT NOT NULL REFERENCES org (id),
    entry_id BIGINT NOT NULL,
    -- The resource name the entry had: '<account id>.vcf'.
    resource_name TEXT NOT NULL,
    modseq BIGINT NOT NULL,
    deleted_at BIGINT NOT NULL,
    PRIMARY KEY (org_id, entry_id)
);
CREATE INDEX directory_tombstone_modseq ON directory_tombstone (org_id, modseq);

-- Public keys and certificates an account publishes in the directory.
-- Written only through Contacts::publish_directory_keys, which the crypto
-- design calls (section 3.5).
CREATE TABLE directory_key (
    org_id TEXT NOT NULL REFERENCES org (id),
    entry_id BIGINT NOT NULL,
    n BIGINT NOT NULL,
    -- 'application/pgp-keys' or 'application/pkix-cert'.
    media_type TEXT NOT NULL,
    data BYTEA NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (org_id, entry_id, n)
);

-- Every existing account gets its default address book.
UPDATE account SET change_seq = change_seq + 1;
INSERT INTO address_book (account_id, id, slug, name, is_default, created_at, modseq)
SELECT id, change_seq, 'default', 'Contacts', TRUE,
       CAST(EXTRACT(EPOCH FROM now()) AS BIGINT), change_seq
FROM account;
INSERT INTO change_log (account_id, seq, kind, object_id, op)
SELECT id, change_seq, 'address_book', change_seq, 'c' FROM account;
INSERT INTO account_state (account_id, kind, state_seq, floor_seq)
SELECT id, 'address_book', change_seq, 0 FROM account;

-- Every organization gets its directory, and every account its entry.
-- Tokens are filled by the indexing job (section 2.9); sort keys start as
-- the plain lowercase display name and are recomputed by the same job.
INSERT INTO directory (org_id, change_seq) SELECT id, 0 FROM org;
INSERT INTO directory_entry (org_id, id, kind, account_id, uid, display_name, emails,
                             disabled, sort_given, sort_surname, modseq, created_at, updated_at)
SELECT a.org_id,
       ROW_NUMBER() OVER (PARTITION BY a.org_id ORDER BY a.login),
       'individual', a.id, 'urn:uuid:' || a.id, a.display_name,
       ARRAY(SELECT x.address FROM address x WHERE x.account_id = a.id
             ORDER BY x.address <> a.login, x.address),
       a.disabled <> 0, lower(a.display_name), lower(a.display_name),
       ROW_NUMBER() OVER (PARTITION BY a.org_id ORDER BY a.login),
       CAST(EXTRACT(EPOCH FROM now()) AS BIGINT), CAST(EXTRACT(EPOCH FROM now()) AS BIGINT)
FROM account a;
UPDATE directory d SET change_seq =
    (SELECT COUNT(*) FROM directory_entry e WHERE e.org_id = d.org_id);
```

`create_account` also creates the default address book, with slug
`default` and name `Contacts`, in the same transaction as the default
mailboxes and calendar. It also creates the account's directory entry, and
the organization's `directory` row if it does not exist yet.

**Change log (per-account data).** Contact changes reserve from
`account.change_seq` of the **owner** and write `change_log` rows with the
existing ops `c`, `u` and `d`:

| `kind` | `object_id` | Logged when |
|---|---|---|
| `address_book` | address book id | A book is created, changed or destroyed. Also when a share of it is granted, changed (including the sharee's own name or order) or revoked |
| `contact_card` | card id | A card is created, changed, moved or destroyed |
| `address_book_share` | 0 | In the **sharee's** account: a book was shared with it, or a share ended. This is what moves the sharee's JMAP session state |

Every card change also sets `address_book.modseq` to the same sequence
number. A move between books updates both books and leaves a tombstone in
the source. Share changes lock both accounts in account-id order, exactly as
calendar shares do.

**Change tracking (directory).** The directory does not use `change_log`.
Its state is `directory.change_seq` (section 2.8).

### 2.4 UID and href rules

- **A UID exists at most once per account**, across all its address books. RFC 9610 requires this ("there MUST NOT be more than one ContactCard with the same uid in an Account"). It also makes group members (`urn:uuid:` references) and `keys_for` one indexed lookup. The calendar uses the same rule.
- UIDs are compared byte for byte. They are 1 to 512 octets without control characters. The `urn:uuid:` prefix is part of the value: `urn:uuid:ABC` and `ABC` are different UIDs. Clients write one form consistently.
- **A card without a UID**: some 3.0 clients omit it. The card is accepted over CardDAV, and the server derives the UID from the resource name: the name without its `.vcf` suffix, or the whole name if there is none. The derived UID is used for indexing and uniqueness only and is **not written into the card**, so the text stays byte-identical. JMAP shows it. A JMAP edit of such a card adds the `UID` line.
- **Href (resource name)**: as the client chose it. It is 1 to 255 octets, with no `/` and no control characters, stored as sent and compared exactly after percent-decoding, as for calendars. Apple uses `<UUID>.vcf`. There is no rule linking the name to the UID.
- **Cards created through JMAP** are stored as `<uid>.vcf`, with the `urn:uuid:` prefix dropped and every character outside `[A-Za-z0-9._@-]` replaced by `_`. If that name is taken in the book, `-2`, `-3` and so on are added before `.vcf`.
- **Conflicts over CardDAV**:
  - A PUT of a new resource whose UID exists anywhere in the account fails with 403 `CARDDAV:no-uid-conflict`, carrying the `DAV:href` of the existing resource. RFC 6352 has one precondition for both cases.
  - A PUT that replaces a resource with a different UID also fails with `CARDDAV:no-uid-conflict`, carrying its own href.
  - Copying a contact into a second book with the same UID is therefore refused. Section 10 (question 4) has how to check that no target client does this, and the fallback if one does.
- **Conflicts over JMAP**: `alreadyExists` with `existingId`.
- **Duplicates in one import** are handled by the import's `onDuplicate` argument (section 5.7), never by failing the whole file.

### 2.5 Canonical text, ETag, tokens

- **Canonical text**: as defined in section 2.2.
- **ETag**: `"<card id>-<modseq>"`, a strong validator, the same for every user who can read the card.
  - **The ETag is the same whichever vCard version the card is served in.** Strictly, a strong validator belongs to one representation. But clients compare the `getetag` they list (always without a version) with the one they fetched. Different tags per version would make a client that asks for 4.0 refetch everything on every sync.
  - Ids are never reused, so a deleted and re-created resource never repeats an ETag.
- **PUT and ETag**: a PUT response carries `ETag` only when the stored text, placeholders expanded, is byte-identical to the request body after line ends are normalised. Otherwise there is no `ETag`, and the client fetches the card (RFC 6352 §6.3.2.3). This is the calendar's settled rule.
- **ctag** (`CS:getctag`): `"<book modseq>"`.
- **Sync token**: `urn:rustpost:sync:ab:<book id>:<book modseq>`.
- **Directory**:
  - ETag `"g<entry id>-<entry modseq>"`.
  - ctag `"<directory change_seq>"`.
  - Sync token `urn:rustpost:sync:gal:<org id>:<directory change_seq>`.
- **JMAP state**: for address books and cards in a personal or shared account, `account_state.state_seq` of the kind, as a decimal string. For the directory account, the directory's `change_seq`.

### 2.6 Photos and other binary values

`PHOTO`, `LOGO`, `SOUND` and `KEY` can carry inline binary data:

- vCard 3.0: `ENCODING=b`.
- vCard 4.0: a `data:` URI.

The decision is **binary in the blob store**, as follows:

- When a stored card has one of these properties whose content line (folded as received) is longer than **8 KiB**, the store writes that exact line, bytes and folding included, to the blob store under the owner's `org_id`. In the stored text, the line becomes a placeholder line `X-RUSTPOST-BLOB:<n>` (with `n` from 0). A `contact_blob` row records the hash and takes a reference on the blob (`blob.refs + 1`) in the card's transaction. The blob itself is written first, as delivery does with messages.
- Serving a card replaces each placeholder with its blob's bytes. A sync REPORT reads the blobs of the cards it returns. The bytes go back exactly as received, so ETags and byte identity are unaffected.
- Replacing or deleting a card drops its `contact_blob` rows and their references in the same transaction. A blob whose references reach zero is marked for collection, as on expunge.
- Smaller values stay inline. Most `KEY` values do, as do the small thumbnails some clients write.
- A client-sent line named `X-RUSTPOST-BLOB` is refused with `CARDDAV:valid-address-data`.

Why this choice:

- Photos are most of the bytes in an address book, and the scaling contract already sends bulk bytes to the blob store (S3 from S1).
- Lists, searches, sorts and the token index never read them.
- PostgreSQL backups and `VACUUM` stay small.
- Identical photos (the same person in two books, a re-import) are stored once per organization.
- The cost is one blob read per photo when a full card is served, and placeholder expansion (about 100 lines in `rp-vcard`).

Limits:

- A card, placeholders expanded, is at most 1 MiB (section 2.11).
- A **photo the webmail uploads** must be JPEG, PNG, GIF or WebP by its magic bytes, and at most 256 KiB. The webmail resizes to at most 512 × 512 pixels and encodes JPEG at quality 0.85 before uploading (section 7.4).
- CardDAV photos are only held to the card limit, because refusing a client's card loses that client's data.

RFC 9610 requires refusing non-image photos. Over JMAP, a `media` entry of
kind `photo` whose bytes are not one of the four types is `invalidProperties`.
Over CardDAV the server stores what the client sent and serves it only
through the download path of section 5.8, never inline.

### 2.7 Groups

Groups exist in two forms and are stored as they arrive:

| Form | Kind marker | Member lines | Written by |
|---|---|---|---|
| vCard 4.0 | `KIND:group` | `MEMBER:urn:uuid:…` (or `mailto:…`) | Thunderbird (not today: it does not sync lists), DAVx5 with vCard 4 |
| Apple, vCard 3.0 | `X-ADDRESSBOOKSERVER-KIND:group` | `X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:…` | Apple Contacts, DAVx5 against 3.0 servers, CalDav Synchronizer "iCloud groups" |

- **Indexing.** `rp-vcard` reads both forms. Either kind marker gives `kind = 'group'`, and each member line gives one `contact_member` row with the value as written. CalDav Synchronizer's "vCard with KIND:group" form names members by `mailto:` URIs, which are stored the same way.
- **Serving.** A group is served in its stored form, unless the request asks for the other version (section 4.7). Then the conversion turns `KIND`/`MEMBER` into `X-ADDRESSBOOKSERVER-KIND`/`-MEMBER` for 3.0 and back for 4.0. A 3.0 card has no `KIND` property, so the X- form is the only way to say "group" in 3.0.
- **JMAP.** `kind: "group"` and `members` (`{"<member uri>": true}`), whatever the stored form.
  - An edit of `members` writes member lines in the card's own form.
  - New groups created in the webmail are vCard 3.0 in the Apple form, because new cards are 3.0 (section 2.2).
  - A webmail group's members are always `urn:uuid:` UIDs of cards in the **same address book**. The editor offers only those, plus "add by address", which creates a card first.
- **Resolving members** (group expansion, section 5.7; the member list in the UI):
  - A `urn:uuid:X` value matches the card whose UID is `urn:uuid:X` or `X`. Cards in the group's own book are tried first, then any book of the same owner the viewer can read.
  - A `mailto:` value is that address.
  - Anything else, or a UID with no card, counts as unresolved and is shown as "1 member not found".
- **Categories.** DAVx5's "groups are per-contact categories" mode, and Thunderbird's coming "tags", use `CATEGORIES`. These are not groups here: they are shown and edited as `keywords` (labels) on the card, never as group cards.

### 2.8 The directory: generation, change tracking and scale

**What is in it.** For organization *O*, the directory holds one entry per
account whose `org_id` is *O*. Entries that are `disabled` or `hidden` are
**not visible**:

- They are absent from listings, searches, suggestions, `keys_for` and lookups.
- To a syncing client they look deleted.

Disabled accounts are left out because disabling is how an account is
offboarded. Mail to a disabled account is still accepted, but nobody should
pick it from the directory. Today every domain an administrator creates gets
an organization of its own (`Store::create_domain`), so in practice the
directory is per domain. An organization with several domains, which the
store already allows through `create_org` plus `add_domain`, gets one
directory.

**How it is kept current.** The entry is a materialized mirror of the
account. The store updates it **inside the account transactions that change
what it shows**:

| Account change | Directory change |
|---|---|
| `create_account`, `create_account_with` | Entry created (and the `directory` row if missing) |
| `update_account` with `display_name`, `disabled`, or the new `directory` fields (section 6) | Entry updated |
| `add_address`, `delete_alias` | `emails` updated |
| `delete_account` | Entry and its keys deleted, tombstone written |
| `Contacts::publish_directory_keys` | Entry's `modseq` moved |

Each of these:

1. Takes `UPDATE directory SET change_seq = change_seq + 1 WHERE org_id = $1 RETURNING change_seq`.
2. Writes the entry with `modseq` = that value.
3. Sets `indexed = FALSE` so the token job (section 2.9) refreshes its tokens.

The directory row lock serialises directory changes within one
organization. **Lock order: the `directory` row is always the last lock a
transaction takes**, after any account rows and any `blob` rows. No path takes
an account lock after it, so it cannot deadlock with calendar or contact
transactions. Blob rows come just before it, in the order of their
organization and hash: accounts share them, so the account lock does not keep
two transactions apart (`rp-store-postgres/src/blob_changes.rs`).

**Why this scales.**

- One account change costs one row update in `directory` plus one in `directory_entry`, however many users the organization has. There is no per-user fan-out: every viewer reads the same rows.
- Sync, ctag and JMAP state are the organization's one number.
- A client's `sync-collection` from token *t* reads `directory_entry WHERE org_id = $1 AND modseq > t`, using the `(org_id, modseq)` index, and `directory_tombstone WHERE modseq > t`. Entries that changed but are not visible are reported as removed (404 in the sync response). A client that never had them ignores that, as RFC 6578 allows.
- The cost of a sync is proportional to what changed, not to the size of the directory.
- A full sync of a 10,000-entry directory is 10,000 small generated cards, about 4 MB. That is why the directory in the CardDAV home can be switched off (section 4.1) and why Apple gets a search-only gateway.

**Generated cards.** A directory card is generated on read from the entry,
deterministically, so equal `modseq` gives equal bytes:

```
BEGIN:VCARD
VERSION:3.0
PRODID:-//RustPost//Directory//EN
UID:urn:uuid:0193a…
FN:Ana García
N:García;Ana;;;
EMAIL;TYPE=INTERNET,WORK,pref:ana@example.org
EMAIL;TYPE=INTERNET,WORK:sales@example.org
ORG:example.org;Sales
TITLE:Account manager
TEL;TYPE=WORK,VOICE:+34 910 000 000
TEL;TYPE=CELL:+34 600 000 000
KEY;ENCODING=b;TYPE=PGP-KEYS:mQINBF…
REV:20261128T100000Z
END:VCARD
```

The rules:

- **`N`** comes from `surname` and `given_name` when an administrator set them. Otherwise `N:;<display name>;;;`. The server does not split names: "García López" has no safe split.
- **`ORG`** is written only when `department` is set: the organization's name, then the department. The organization's name is today the domain it was created for.
- **`KEY`** lines come from `directory_key` (vCard 3.0 `ENCODING=b`; 4.0 a `data:` URI with the media type).
- **4.0 output** is the same with `KIND:individual`, `EMAIL;TYPE=work;PREF=1`, `TEL;VALUE=uri;TYPE="work,voice":tel:…` and `data:` keys.
- **Version.** CardDAV gets 3.0 unless the request asks for 4.0. There is no stored version, so RFC 6352's default applies.
- **Resource name** `<account id>.vcf`.

### 2.9 Search index and folding

Cards and directory entries are searched through tokens, not through
`LIKE '%…%'` scans, so that a keystroke in the composer costs an index range
read in an address book of 50,000 cards or a directory of 10,000 entries.

- **Folding** (`rp_vcard::fold`):
  1. Unicode NFKD (`unicode-normalization`).
  2. Remove combining marks (General Category M).
  3. Lowercase with `char::to_lowercase`.
  4. Map `ß` to `ss`.

  So `García`, `GARCIA` and `garcia` all fold to `garcia`. The plan's "case- and accent-insensitive" requirement is met this way.
- **Tokens of a card**:
  - Every word of FN, of each N component, and of NICKNAME and ORG. Words are split at whitespace and at `-` `'` `.` `,`.
  - The whole folded FN as one token. It is cut at 64 characters, so names in scripts without spaces (CJK) match from their start.
  - Every email address whole, its local part, and the local part's pieces split at `.` `_` `-` `+`.
  - Every phone number's digits, as one token.

  Each token is at most 64 characters, and a card has at most 200 tokens; extra tokens are dropped.
- **Tokens of a directory entry**: the same, from display name, given name, surname, title, department, emails and phones.
- **Matching a query**:
  1. The query is folded and split the same way.
  2. Every query word must be a prefix of some token of the card: `token >= $w AND token < $w || U+10FFFF`, under `COLLATE "C"`. Words are combined with AND.
  3. A query of one or two characters matches only tokens that start the display name, the given name, the surname or an email address. This rule is a ranking cut that keeps "a" from returning the whole directory.

  RFC 9610's `text` filter is described as substring matching; ours is word-prefix matching, which is what people type.
- **Sort keys**: `sort_given` is folded "given surname", falling back to the display name. `sort_surname` is "surname given", with the same fallback. Groups and organizations use their display name for both. Sorting is by folded string under `COLLATE "C"`. That is Unicode code-point order after folding: right for Latin and Cyrillic, acceptable for other alphabetic scripts, by code point for CJK. Locale-aware collation needs ICU in PostgreSQL, which is not guaranteed, and is left for later (section 10).
- **Directory index job.** `Contacts::index_directory(limit)` runs every 10 seconds on every node (it is idempotent). It takes up to 500 entries with `NOT indexed`, rewrites their tokens and sort keys, and sets `indexed`. Two nodes doing the same entry write the same rows. After the migration it fills the whole directory in a few seconds. Until then, searches miss unindexed entries.
- Personal cards are indexed synchronously, inside the card's transaction.

### 2.10 Recent recipients

**Decision: stored on the server, collected automatically, never contacts.**
Suggestions must follow the user from the webmail to the phone (Thunderbird
and Apple Mail send through SMTP submission), so a browser-local list is not
enough.

- **Collected** by every successful `Mail::submit_from`: web, SMTP submission, and iMIP messages a user caused. It is collected after the message is durable, through the hook of section 3.5.
  - Each envelope recipient that is not one of the sender's own addresses is recorded.
  - It is inserted with `send_count = 1`, or the existing row gets `send_count + 1` and `last_sent_at = now`.
  - `name` is the display name the message's `To` or `Cc` header gives that address. An existing name is kept when the header has none.
  - Bcc recipients are recorded without a name.
  - Recording is best-effort. A failure is logged and never fails the send.
- **Bounded**: at most 500 rows per account. Each insert that crosses the limit deletes the rows with the oldest `last_sent_at`, in the same statement batch. Rows not used for 365 days are deleted by the daily purge.
- **Never visible as contacts**:
  - They are not in any address book, not over CardDAV, not in `ContactCard/*`, and not in `change_log`.
  - They appear only as suggestions with `source: "recent"`.
  - The user can forget one address (`Recipient/forget`) or all of them (the People settings page).
  - "Add to contacts" on a suggestion or a reading-pane name creates a real card. The recent row stays and keeps adding its weight.
- Deleting the account deletes them.

### 2.11 Limits

| Limit | Value | Reported as |
|---|---|---|
| Card size (served, placeholders expanded) | 1 MiB (1,048,576 octets) | `CARDDAV:max-resource-size`; 403 `CARDDAV:max-resource-size`; JMAP `tooLarge` |
| Content lines per card | 5,000 | 403 `CARDDAV:valid-address-data` |
| Members per group | 5,000 | 403 `CARDDAV:valid-address-data`; JMAP `invalidProperties` (`members`) |
| Photo uploaded through JMAP | 256 KiB, JPEG/PNG/GIF/WebP | JMAP `tooLarge` / `invalidProperties` |
| Address books per account | 50 | 403 `DAV:quota-not-exceeded`; JMAP `overQuota` |
| Cards per address book | 50,000 (iCloud's limit too) | same |
| Shares per address book | 100 | JMAP `invalidProperties` |
| `addressbook-multiget` hrefs | 1,000 | 403 `DAV:number-of-matches-within-limits` |
| `addressbook-query` results | 1,000 in a book, 50 in the directory gateway | Truncated, with a 507 response for the collection (RFC 6352 §8.6.1) |
| DAV request body | 1 MiB + 64 KiB, the existing `rp_dav::MAX_BODY` | 413 |
| Import file | 5 MiB and 5,000 cards | JMAP `tooLarge` |
| `Recipient/suggest` | 20 results, 120 calls a minute per user per node | JMAP `rateLimit` |
| Directory keys | 4 per entry, 64 KiB each | `Refusal::TooManyKeys` / `KeyTooLarge` |
| Recent recipients | 500 per account | Oldest dropped |

Contacts data does not count against the mail quota in v1.

### 2.12 Deleting an account

`delete_account` gains, next to `delete_account_calendars`, a
`delete_account_contacts` that runs before the existing table loop:

1. `DELETE FROM address_book_share WHERE grantee_id = $1` (shares it received). Each owner gets an `address_book` change and its book's `modseq` moves. Shares it granted end: each sharee logs `address_book_share`. This is the calendar procedure, with the same lock order.
2. Its `contact_blob` rows drop their blob references, as expunge does. The counts change after step 3, together with those of the account's mail, queue and quarantine.
3. `recent_recipient`, `contact_blob`, `contact_member`, `contact_token`, `contact_email`, `contact_tombstone`, `address_book_share`, `contact_card` and `address_book` join the tables deleted `WHERE account_id = $1`, in that order.
4. Its directory entry: `directory_key` and `directory_token` rows are deleted, the entry is deleted, and a `directory_tombstone` is written with the next directory `change_seq`. This takes the directory lock last.

Cards about the deleted user in other users' address books stay; they are
those users' data.

### 2.13 Multi-node safety

- All state is in PostgreSQL and the blob store. Nothing about contacts lives in memory, except the DAV Basic-auth cache already there (it only shortens a password check) and the per-node rate-limit buckets of `Recipient/suggest`.
- Every write to an address book first reserves from the owner's `change_seq`, which takes the account row lock. `If-Match`, UID uniqueness and limits are checked inside that transaction.
- Share changes lock both accounts in id order, as for calendars.
- Directory writes take the `directory` row last (section 2.8).
- The directory token job and the purge are idempotent and run on every node. Tombstones older than 30 days are purged and raise `tombstone_floor`, for books and for the directory.
- After a commit, `rp-contacts` publishes the owner's account id on the bus, as a wake-up without data. Directory changes publish nothing: nothing listens for them in v1.

### 2.14 Settled during implementation (package A)

- **Marked tokens.** `contact_token` and `directory_token` hold, next to the plain tokens of 2.9, copies behind one-character marks: U+0001 for tokens that start the display name, the given name, the surname or an address (rule 3 of 2.9: a query of one or two characters looks only at those), and, for cards, U+0002 for name words, U+0003 for organization words and U+0004 for phone digits. The `name`, `organization` and `phone` filters of 5.4 use them. No schema change was needed.
- **Sort keys of new and changed directory entries.** Folding lives in `rp-vcard`, not in the store, so the account transactions write `lower(display_name)` as the migration does, and the token job (at most 10 seconds later) writes the folded keys.
- **`create_account_with` with directory fields** makes two directory changes (the entry, then its fields), both in the account's transaction.
- **`delete_account`** now locks its own account row first (`FOR UPDATE`), so the directory row stays the last lock it takes; without that, an `add_address` racing the delete could hold the account row while waiting for the directory.
- **The me card** (`set_me_card`) changes no card and logs nothing: it is a property of the home, not of the card.
- **Imports** are one transaction per card, not batches of 200: the store has no batch write, and a card's transaction holds the account lock only for that card. The report and the partial-failure behaviour are as in 5.7.
- **`email` filter without `@`** matches a prefix of an address (`contact_email`), not a prefix of the address's pieces.
- **Store additions for package B**, so it does not have to touch `ContactStore`: `contact_states` (the three JMAP states), `record_recipients`, `recent_recipients`, `recent_by_addresses`, `forget_recent`, `card_emails`, `cards_with_email` and `cards_by_uids`.
- **`?directory=hidden|visible`** on the admin user list is not in `ListQuery` yet: adding it there touches `rp-admin-api` and `rp-jmap`, so package B adds the field with its admin API change. `AccountInfo.directory` (`DirectoryFields`) and `directory: Option<DirectoryUpdate>` on `NewAccount` and `AccountUpdate` are in place.

---

## 3. Domain API

Two new crates. Two existing crates gain contacts.

| Crate | Role | Depends on |
|---|---|---|
| `rp-vcard` (new) | vCard model, parser, writer, validation, 3.0 ↔ 4.0 conversion, group forms, binary placeholders, folding and tokens, the JSContact-facing accessors. No I/O | `unicode-normalization`, `base64` |
| `rp-contacts` (new) | The contacts domain and the directory. It is the only API that reads or changes address books, cards, shares, recent recipients and directory keys. Permissions, search, suggestions, keys | `rp-vcard`, `rp-store`, `rp-blob`, `rp-core`, `rp-bus`, `rp-mail` (the hook trait and `Account` only) |
| `rp-dav` | Gains CardDAV. It calls only `rp-contacts` for contacts | + `rp-contacts`, `rp-vcard` |
| `rp-jmap` | Gains the contacts methods. It calls only `rp-contacts` for contacts | + `rp-contacts`, `rp-vcard` |

The store gets a third trait, so contact code never touches the mail or
calendar traits:

```rust
// rp-store/src/contacts.rs — implemented by rp-store-postgres.
#[async_trait]
pub trait ContactStore: Send + Sync + 'static { /* one method per operation below */ }
```

Only `rp-contacts` may call it. The directory upkeep inside account
transactions (section 2.8) is part of `rp-store-postgres`'s existing account
operations, not of this trait. The trait only reads the directory, except
for `index_directory_entries` and `set_directory_keys`.

### 3.1 `rp-vcard` (the contract between packages A and B)

```rust
pub enum Version { V3, V4 }
pub struct Param { pub name: String, pub values: Vec<String> }      // name uppercase
pub struct Line  { pub group: Option<String>, pub name: String,      // 'item1', 'EMAIL'
                   pub params: Vec<Param>, pub value: String /* raw, escaped */ }
// Lines keep a private snapshot of their source text: unchanged lines are
// written back byte for byte. Built with Line::new / text_value / with_param.
pub struct Card { /* lines between BEGIN:VCARD and END:VCARD, in order */ }

pub struct Limits { pub max_size: usize, pub max_lines: usize, pub max_members: usize }
impl Limits { pub const STORED: Limits; }

/// One card (CardDAV PUT). 2.1 is refused: VCardError::UnsupportedVersion.
pub fn parse(text: &str, limits: &Limits) -> Result<Card, VCardError>;
/// A .vcf file with any number of cards, 2.1 converted to 3.0 (import).
pub fn parse_many(text: &[u8], limits: &Limits, max_cards: usize)
    -> Result<Vec<Result<Card, VCardError>>, VCardError>;

impl Card {
    pub fn new(version: Version) -> Card;              // VERSION, PRODID:-//RustPost//Contacts//EN
    pub fn version(&self) -> Version;
    pub fn to_text(&self) -> String;                    // CRLF, folded at 75 octets
    pub fn uid(&self) -> Option<&str>;
    /// Section 4.6. Ok for anything we can store coherently.
    pub fn validate_stored(&self) -> Result<(), VCardError>;
    /// Extracted columns, tokens, emails, members (sections 2.7, 2.9).
    pub fn index(&self) -> CardIndex;
    /// The card in the other version (section 4.7). Unchanged lines that
    /// mean the same in both versions are kept verbatim.
    pub fn converted(&self, to: Version) -> Card;
    /// Moves binary lines over `threshold` octets out (section 2.6).
    pub fn extract_binaries(&mut self, threshold: usize) -> Vec<Vec<u8>>;
    pub fn expand_binaries(text: &str, blobs: &[Vec<u8>]) -> String;
    /// Drops every line whose name is not in `props` (address-data prop children).
    pub fn only(&self, props: &[String]) -> Card;

    // Typed accessors and editors for the properties of section 5.3. Each
    // editor replaces only the lines behind it; untouched lines keep their
    // bytes, and an entry whose value did not change keeps its line (and the
    // X-ABLabel line of its group).
    pub fn name(&self) -> Name;                  pub fn set_name(&mut self, n: &Name);
    pub fn emails(&self) -> Vec<Email>;          pub fn set_emails(&mut self, e: &[Email]);
    pub fn phones(&self) -> Vec<Phone>;          pub fn set_phones(&mut self, p: &[Phone]);
    pub fn addresses(&self) -> Vec<Address>;     pub fn set_addresses(&mut self, a: &[Address]);
    pub fn organization(&self) -> Option<Org>;   pub fn set_organization(&mut self, o: Option<&Org>);
    pub fn title(&self) -> Option<String>;       pub fn set_title(&mut self, t: Option<&str>);
    pub fn nickname(&self) -> Option<String>;    pub fn set_nickname(&mut self, n: Option<&str>);
    pub fn birthday(&self) -> Option<PartialDate>; pub fn set_birthday(&mut self, d: Option<PartialDate>);
    pub fn note(&self) -> Option<String>;        pub fn set_note(&mut self, n: Option<&str>);
    pub fn urls(&self) -> Vec<String>;           pub fn set_urls(&mut self, u: &[String]);
    pub fn categories(&self) -> Vec<String>;     pub fn set_categories(&mut self, c: &[String]);
    pub fn photo(&self) -> Option<Binary>;       pub fn set_photo(&mut self, p: Option<Binary>);
    pub fn keys(&self) -> Vec<Binary>;           // read only
    pub fn kind(&self) -> Kind;                  // Individual | Group | Org | Other(String)
    pub fn members(&self) -> Vec<String>;        pub fn set_members(&mut self, m: &[String]);
    pub fn touch(&mut self, now: i64);           // REV
}
pub struct CardIndex { pub uid: Option<String>, pub kind: Kind, pub display_name: String,
                       pub sort_given: String, pub sort_surname: String,
                       pub organization: Option<String>, pub emails: Vec<String>,
                       pub tokens: Vec<String>, pub members: Vec<String>,
                       pub has_photo: bool, pub has_key: bool }
pub struct Binary { pub media_type: Option<String>, pub data: BinaryData }
pub enum BinaryData { Inline(Vec<u8>), Uri(String) }
pub fn fold(text: &str) -> String;
pub fn tokens(words: &[&str]) -> Vec<String>;
/// JPEG, PNG, GIF or WebP by magic bytes.
pub fn image_type(bytes: &[u8]) -> Option<&'static str>;
```

`Name`, `Email` (`address`, `work`/`home` context, `pref`, `label`),
`Phone` (`number`, `features`, contexts, `label`), `Address` (the seven ADR
fields, contexts, `label`), `Org` (`name`, `units`) and `PartialDate`
(`year: Option<u16>`, `month`, `day`) are plain structs. They mirror the
JSContact shapes of section 5.3.

`VCardError` variants name their CardDAV precondition:

| Variant | Precondition |
|---|---|
| `Syntax`, `TooManyLines`, `TooManyMembers`, `Reserved` (the placeholder name), `MissingVersion`, `NotOneCard` | `valid-address-data` |
| `TooLarge` | `max-resource-size` |
| `UnsupportedVersion` | `supported-address-data` |

**Settled during implementation (package A, `rp-vcard`).** The API above
exists as written; these are the details it left open:

- **Extra variants.** `VCardError::Invalid(&'static str)` (an unusable UID, two `VERSION` lines; `valid-address-data`) and `VCardError::TooManyCards` (the outer error of `parse_many`). `VCardError::precondition()` returns the CardDAV element name.
- **Shapes.** `Card::lines` is a public `Vec<Line>`, with `prop`, `props`, `value`, `set`, `push`, `remove`, `set_uid`, `set_kind` and `prop_ids(name)` (the RFC 9554 `PROP-ID` of each line, for JMAP map keys). `Name` is `{ full: Option<String>, components: Vec<NameComponent { kind: NameKind, value }> }`, with `NameKind` `Title | Given | Given2 | Surname | Surname2 | Generation | Credential`. `Email`, `Phone` and `Address` carry `contexts: Contexts { work, private }`, `pref: Option<u32>`, `label` and `prop_id`; `Phone` has `features: Features { mobile, voice, fax, pager, text, video, textphone }`; `Address` has the seven fields (`po_box`, `extended`, `street`, `locality`, `region`, `postcode`, `country`) and `country_code`.
- **Editors.** Entries are paired first by equal value (those lines are kept byte for byte) and then in order, so a changed entry is written over the line it replaces and keeps that line's unknown parameters and group. `prop_id` is ignored when comparing and written only on new 4.0 lines. A changed line is written from its fields: parameter names come out uppercase, the property name keeps its spelling (`X-ABLabel`). `set_name` with `full: None` builds `FN` from the components (3.0 requires one); no components removes `N`. Labels go to `itemN.X-ABLabel` in 3.0 and to the `LABEL` parameter in 4.0, except on `ADR`, where 4.0's `LABEL` is the formatted address, so an `ADR` label always uses a group. Apple's `_$!<Other>!$_` reads as `Other`.
- **Conversion.** `TYPE=pref` ↔ `PREF=1` uses the parameter's position to remember whether `pref` had a `TYPE` of its own (Apple) or shared one (`TYPE=WORK,PREF`), so both come back as written. `PREF` values other than 1 are kept as they are in 3.0. `PROFILE` joins the 3.0-only list. A 3.0 `TEL` becomes a `tel:` URI only when it has no `VALUE` parameter. Round trips are exact for the corpus; parameter case and order may otherwise be normalised.
- **Placeholders.** `parse` accepts an `X-RUSTPOST-BLOB` line and `validate_stored` refuses it (`Reserved`): stored text is expanded before it is parsed, so nothing else ever sees one.
- **Tokens.** `query_terms(text)` gives the prefixes to look up. Tokens that start the display name, the given name, the surname or an address are stored a second time behind the marker `rp_vcard::START` (U+0001), and a query of one or two characters looks only at those: that is how rule 3 of section 2.9 is kept without a column. `Tokens` builds the tokens of a directory entry the same way.
- **Imports.** In 2.1 and in quoted-printable 3.0 values, a soft line break (`=` at the end of a line) takes precedence over folding.

### 3.2 `rp-contacts`

```rust
#[derive(Clone)]
pub struct Contacts { /* store, blobs, bus, config */ }
pub struct Config { pub dav_directory: bool }          // [contacts] dav_directory

/// Who is asking. Every operation takes it; there is no unchecked variant.
pub struct Actor<'a> { pub account: &'a Account }

pub enum BookRef { Own { owner: AccountId, id: AddressBookId }, Directory { org: OrgId } }

/// An address book as one user sees it.
pub struct BookView {
    pub owner: AccountId, pub id: AddressBookId, pub slug: String,
    pub name: String, pub description: Option<String>, pub sort_order: u32,
    pub is_default: bool, pub is_subscribed: bool,
    pub access: Access,                        // Owner | Write | Read
    pub modseq: Seq, pub tombstone_floor: Seq,
    pub shares: Vec<Share>,                    // filled for the owner only
}
pub struct Share { pub grantee: AccountId, pub login: String, pub display_name: String,
                   pub access: ShareAccess /* Read | Write */ }

pub struct CardMeta { pub owner: AccountId, pub book: AddressBookId, pub id: CardId,
                      pub resource_name: String, pub uid: String, pub version: Version,
                      pub modseq: Seq, pub size: u64, pub created_at: i64, pub updated_at: i64,
                      pub kind: Kind, pub display_name: String, pub primary_email: Option<String>,
                      pub organization: Option<String>, pub has_photo: bool }
pub struct StoredCard { pub meta: CardMeta, pub card: Card /* placeholders expanded */ }

pub enum Precondition { None, IfMatch(String), IfNoneMatch }
pub struct PutResult { pub meta: CardMeta, pub created: bool, pub rewritten: bool }

impl Contacts {
    // --- address books ---------------------------------------------------
    /// Own books plus those shared with the actor (subscribed or not).
    pub async fn books(&self, actor: &Actor<'_>) -> Result<Vec<BookView>>;
    pub async fn books_of(&self, actor: &Actor<'_>, owner: AccountId) -> Result<Vec<BookView>>;
    pub async fn book(&self, actor: &Actor<'_>, owner: AccountId, id: AddressBookId) -> Result<BookView>;
    pub async fn book_by_slug(&self, actor: &Actor<'_>, slug: &str) -> Result<BookView>;
    pub async fn create_book(&self, actor: &Actor<'_>, new: NewBook) -> Result<BookView>;
    /// Owner: name, description, sort_order. Sharee: name, sort_order,
    /// is_subscribed, on the share row.
    pub async fn update_book(&self, actor: &Actor<'_>, owner: AccountId, id: AddressBookId,
                             change: BookChange) -> Result<BookView>;
    /// Owner only. The default book cannot be destroyed (`DefaultBook`).
    pub async fn destroy_book(&self, actor: &Actor<'_>, id: AddressBookId, remove_cards: bool) -> Result<()>;
    pub async fn set_default_book(&self, actor: &Actor<'_>, id: AddressBookId) -> Result<()>;

    // --- sharing (owner only) -------------------------------------------
    pub async fn share(&self, actor: &Actor<'_>, id: AddressBookId, grantee: AccountId,
                       access: ShareAccess) -> Result<()>;
    pub async fn unshare(&self, actor: &Actor<'_>, id: AddressBookId, grantee: AccountId) -> Result<()>;
    /// Owners whose books the actor can see, for the JMAP session.
    pub async fn sharers(&self, actor: &Actor<'_>) -> Result<Vec<Account>>;

    // --- cards -----------------------------------------------------------
    pub async fn card(&self, actor: &Actor<'_>, owner: AccountId, id: CardId) -> Result<StoredCard>;
    pub async fn card_by_name(&self, actor: &Actor<'_>, owner: AccountId, book: AddressBookId,
                              resource_name: &str) -> Result<StoredCard>;
    pub async fn cards_by_names(&self, actor: &Actor<'_>, owner: AccountId, book: AddressBookId,
                                names: &[String]) -> Result<Vec<StoredCard>>;
    /// Metadata of every card, for PROPFIND and full sync.
    pub async fn list(&self, actor: &Actor<'_>, owner: AccountId, book: AddressBookId) -> Result<Vec<CardMeta>>;
    /// Changes after `since` (None: everything), for sync-collection.
    pub async fn changes(&self, actor: &Actor<'_>, owner: AccountId, book: AddressBookId,
                         since: Option<Seq>, limit: usize) -> Result<SyncPage>;
    /// Sorted, filtered window (JMAP query; the People list).
    pub async fn query(&self, actor: &Actor<'_>, owner: AccountId, query: &CardQuery) -> Result<QueryPage>;
    /// First letters of the sort key with the position of the first card
    /// for each (ContactIndex/get).
    pub async fn letters(&self, actor: &Actor<'_>, owner: AccountId, books: &[AddressBookId],
                         sort: SortBy) -> Result<Vec<(String, u64)>>;
    /// Creates or replaces. Validates, enforces permissions, UID uniqueness
    /// and limits, moves binaries out, indexes, stores, logs, publishes.
    pub async fn put(&self, actor: &Actor<'_>, owner: AccountId, book: AddressBookId,
                     resource_name: &str, card: Card, precondition: Precondition) -> Result<PutResult>;
    /// JMAP create: picks the resource name (section 2.4).
    pub async fn create(&self, actor: &Actor<'_>, owner: AccountId, book: AddressBookId,
                        card: Card) -> Result<PutResult>;
    pub async fn delete(&self, actor: &Actor<'_>, owner: AccountId, book: AddressBookId,
                        resource_name: &str, precondition: Precondition) -> Result<()>;
    /// Within one owner only; write access on both books.
    pub async fn move_card(&self, actor: &Actor<'_>, owner: AccountId, from: AddressBookId,
                           resource_name: &str, to: AddressBookId, new_name: &str,
                           precondition: Precondition) -> Result<PutResult>;
    pub async fn import(&self, actor: &Actor<'_>, owner: AccountId, book: AddressBookId,
                        file: &[u8], on_duplicate: OnDuplicate) -> Result<ImportReport>;
    pub async fn export(&self, actor: &Actor<'_>, owner: AccountId, book: AddressBookId) -> Result<Vec<u8>>;
    /// The me card (CS:me-card). Own books only; None clears.
    pub async fn set_me_card(&self, actor: &Actor<'_>, card: Option<CardId>) -> Result<()>;
    pub async fn me_card(&self, actor: &Actor<'_>) -> Result<Option<CardMeta>>;

    // --- groups ----------------------------------------------------------
    /// Members resolved to addresses (section 2.7).
    pub async fn expand_group(&self, actor: &Actor<'_>, owner: AccountId, id: CardId) -> Result<Expansion>;
    // Expansion { members: Vec<Member { name, email, card: Option<CardId> }>, unresolved: u32 }

    // --- directory -------------------------------------------------------
    pub fn directory(&self) -> &Directory;

    // --- compose ---------------------------------------------------------
    /// Ranked suggestions across every source (section 3.4).
    pub async fn suggest(&self, actor: &Actor<'_>, text: &str, limit: usize) -> Result<Vec<Suggestion>>;
    pub async fn forget_recent(&self, actor: &Actor<'_>, address: Option<&str>) -> Result<u64>;

    // --- seams (section 3.5) ---------------------------------------------
    pub async fn keys_for(&self, actor: &Actor<'_>, addresses: &[String]) -> Result<Vec<AddressKeys>>;
    pub async fn publish_directory_keys(&self, actor: &Actor<'_>, keys: Vec<NewDirectoryKey>) -> Result<()>;

    // --- jobs ------------------------------------------------------------
    pub async fn index_directory(&self, limit: usize) -> Result<usize>;
    pub async fn purge(&self, now: i64) -> Result<u64>;   // tombstones, old recent rows
}
```

`ContactsError` has the shape of `CalendarError`: `NotFound`, `Forbidden`,
`PreconditionFailed`, `Refused(Refusal)`, `Invalid(VCardError)`, `Store` and
`Blob`.

`Refusal` values:

- `UidConflict { existing: String }`, where `existing` is the card id in decimal, `UidChanged`
- `TooLarge`, `TooManyCards`, `TooManyBooks`, `TooManyShares`, `TooManyMembers`
- `DefaultBook`, `BookHasCards`
- `InvalidName`, `InvalidSlug`
- `NotAnImage`, `PhotoTooLarge`
- `NotLocalUser`, `ShareWithSelf`
- `ReadOnlyDirectory`
- `TooManyKeys`, `KeyTooLarge`
- `NotAGroup`

Each protocol maps them (sections 4.9 and 5.9).

### 3.3 `Directory` and `search(view, query, limit)`

The directory has one search function for every protocol: CardDAV
`addressbook-query`, JMAP `ContactCard/query` on the directory account,
suggestions, and LDAP later. The webmail list and the CardDAV sync use the
listing functions next to it.

```rust
pub struct Directory { /* store */ }

/// Who searches, which decides what may be asked and what is returned
/// (plan section 5).
pub enum View {
    /// A signed-in user of `org`: the full directory of visible entries.
    Authenticated { org: OrgId, viewer: AccountId },
    /// Anonymous lookup (later, for LDAP): only `Filter::Equals(Field::Email, _)`,
    /// one result, rate-limited by the caller. Anything else: `Forbidden`.
    PublicRestricted { org: OrgId },
}

pub enum Field { Name, GivenName, Surname, Email, Title, Department, Phone, Uid, Any }
/// The shape of an LDAP filter (RFC 4515), restricted to what an address
/// book needs. `Prefix` and `Any` go to the token index; `Equals` on Email
/// and Uid to exact lookups; the rest is evaluated on candidates.
pub enum Filter {
    And(Vec<Filter>), Or(Vec<Filter>), Not(Box<Filter>),
    Equals(Field, String), Prefix(Field, String), Contains(Field, String), Present(Field),
    /// Free text: every word a prefix of some token (section 2.9).
    Text(String),
}
pub struct Query { pub filter: Filter, pub sort: SortBy /* Given | Surname */,
                   /// Continue after this key (paged results).
                   pub after: Option<(String, i64)> }
pub struct Entry { pub id: i64, pub uid: String, pub account: Option<AccountId>,
                   pub display_name: String, pub given_name: Option<String>, pub surname: Option<String>,
                   pub emails: Vec<String>, pub title: Option<String>, pub department: Option<String>,
                   pub work_phone: Option<String>, pub mobile_phone: Option<String>,
                   pub has_keys: bool, pub modseq: Seq, pub updated_at: i64 }
pub struct Page { pub entries: Vec<Entry>, pub next: Option<(String, i64)>, pub truncated: bool }

impl Directory {
    /// The one search. `limit` is capped by the view (Authenticated 1,000,
    /// PublicRestricted 1). A filter with no indexable term (only Not,
    /// Present or Contains) is refused with `Refusal::FilterTooBroad`
    /// unless the view is Authenticated and the directory has at most
    /// 2,000 entries, when it is evaluated over all of them.
    pub async fn search(&self, view: &View, query: &Query, limit: usize) -> Result<Page>;
    pub async fn entry(&self, view: &View, id: i64) -> Result<Option<Entry>>;
    pub async fn entry_by_uid(&self, view: &View, uid: &str) -> Result<Option<Entry>>;
    pub async fn entries_by_resource(&self, view: &View, names: &[String]) -> Result<Vec<Entry>>;
    /// Window for the sorted list (JMAP query with position), and its total.
    pub async fn window(&self, view: &View, sort: SortBy, position: u64, limit: usize) -> Result<(Vec<Entry>, u64)>;
    pub async fn letters(&self, view: &View, sort: SortBy) -> Result<Vec<(String, u64)>>;
    pub async fn state(&self, org: OrgId) -> Result<(Seq /* change_seq */, Seq /* floor */)>;
    /// Visible entries changed after `since`, and removed ones (hidden,
    /// disabled or deleted), for sync-collection and JMAP state checks.
    pub async fn changes(&self, view: &View, since: Option<Seq>, limit: usize) -> Result<DirSyncPage>;
    /// The generated vCard (section 2.8).
    pub fn card(&self, entry: &Entry, keys: &[DirectoryKey], version: Version) -> Card;
    pub async fn keys(&self, org: OrgId, entry: i64) -> Result<Vec<DirectoryKey>>;
}
```

`Refusal` gains `FilterTooBroad`, which maps to CardDAV 403
`CARDDAV:supported-filter` and JMAP `unsupportedFilter`.

### 3.4 Permissions and suggestions

One function decides, and every operation calls it:

| Operation | Owner | Sharee `write` | Sharee `read` | Others |
|---|---|---|---|---|
| See the book, list and read cards, expand groups | yes | yes | yes | not found |
| Create, change, move (within the owner), delete cards | yes | yes | forbidden | not found |
| Change the book's name and order | own values | own copy | own copy | not found |
| Change the description; delete; share; make default | yes | forbidden | forbidden | not found |
| Set the me card | own books | no | no | no |
| Read the directory of organization *O* | if the actor's `org_id` is *O* | — | — | not found |
| Change the directory | never (`ReadOnlyDirectory`) | | | |

"Not found" rather than "forbidden" for strangers, so book ids and slugs do
not leak.

- Shares may name any enabled local account. v1 is one tenant, as for calendars. Sharing with oneself is refused.
- Address books have no private cards and no redaction.

**Suggestions** (`suggest`). The text is folded and split as in section 2.9;
an empty text returns nothing. Candidates come from four sources, at most 20
from each:

1. The actor's own books.
2. Books shared with the actor and subscribed.
3. The actor's directory.
4. `recent_recipient`, where the address or name starts with the text.

A candidate is one address. A card with three addresses gives up to three
candidates, and a group card gives one candidate with no address. The score
is:

```
score = 100 × match + source + min(send_count, 20) + (10 if last sent within 30 days)
match:  4  the text equals the whole address
        3  the address, or the first word of the name, starts with the text
        2  another word of the name, or a piece of the address, starts with it
source: 40 own book · 30 recent · 20 shared book · 10 directory
```

- `send_count` and recency come from `recent_recipient` for that address, whatever the candidate's source. An address in a contact that the user also writes to often outranks one they never wrote to.
- Candidates with the same address are merged. The highest-scoring one is kept, and its name is the first non-empty one among own card, shared card, directory and recent, in that order.
- Ties are broken by name, then address.
- Group candidates are matched on the group name, with `match` as for a name, and come after individuals of the same score.
- Disabled or hidden directory entries never appear.

**Settled during implementation (package B, 3.4).** The `match` term
gets a fourth value, **1**, for a candidate the search found through a
token the table does not name (organization, nickname, phone): so every
candidate scores. Every query word must match for 3 and 2; 3 is the
whole text starting the address, or the first query word starting the
name's first word with the others in the name. Groups are matched on
their name only. `Suggestion` names its object with `card: Option<(owner,
card id)>` and `entry: Option<(org, entry id)>`, as package A's stub had
it. Recent candidates come from `ContactStore::recent_recipients` (address
or a word of the name starting with the text, lowercase, not
accent-folded); the usage of every candidate address from
`recent_by_addresses`. The 120-a-minute limit of `Recipient/suggest` is a
token bucket per user in a process-wide `MemoryRateLimiter` in `rp-jmap`.
`Contacts` implements `rp_mail::SubmitObserver` itself
(`rp-contacts/src/recent.rs`), so `rp-contacts` depends on `rp-mail`;
`Mail::submit_from` leaves out recipients that are the sender's own
addresses (checked for local domains, where it looks recipients up
anyway) and awaits the observer after `enqueue`, which logs its own
failures. `rp_mime::header_addresses(raw, names)` returns `Addr`s of the
named top-level fields, groups flattened, blank names as `None`.

### 3.5 Seams with other packages and designs

**Crypto design (`docs/crypto.md`): key lookup.** This is the interface that
design consumes:

```rust
pub struct AddressKeys { pub address: String /* lowercase, as asked */, pub keys: Vec<FoundKey> }
pub struct FoundKey {
    pub source: KeySource,           // Personal { book, card } | Shared { owner, book, card } | Directory { entry }
    /// From MEDIATYPE (4.0), TYPE (3.0: PGP-KEYS, X509…), the data: URI, or
    /// sniffed: 'application/pgp-keys', 'application/pkix-cert', or None.
    pub media_type: Option<String>,
    pub data: BinaryData,            // Inline(bytes) | Uri(String), never fetched
    pub card_uid: String,
    pub updated_at: i64,
}
impl Contacts {
    /// For each address (at most 100), the KEY values of every card the
    /// actor can read whose EMAIL is that address (own and subscribed shared
    /// books), then the keys the address's directory entry published, in
    /// that order. Addresses with nothing found are returned with an empty
    /// list. Contacts does not parse, verify or rank keys: that is crypto's job.
    pub async fn keys_for(&self, actor: &Actor<'_>, addresses: &[String]) -> Result<Vec<AddressKeys>>;
    /// Replaces the keys the actor publishes in its directory entry (at most
    /// 4, 64 KiB each). The crypto design decides when and what to publish.
    pub async fn publish_directory_keys(&self, actor: &Actor<'_>, keys: Vec<NewDirectoryKey>) -> Result<()>;
}
pub struct NewDirectoryKey { pub media_type: String, pub data: Vec<u8> }
```

The same data is available to the webmail as `ContactKey/get` (section
5.7). **How it degrades:**

- With `[contacts] enabled = false` there is no `Contacts` value. Crypto must treat a missing `Contacts` (an `Option`) as "no keys found".
- In that case the session has no `https://rustpost.org/ns/jmap/contacts` capability, and the webmail must treat its absence the same way.
- With contacts enabled but nothing stored, the lists are empty.
- Published keys appear as `KEY` lines in the generated directory cards, so CardDAV clients see them too.

**Recent recipients: the hook in `rp-mail`** (package B):

```rust
// rp-mail/src/submit.rs
pub struct SentRecipient { pub address: String, pub name: Option<String> }
#[async_trait]
pub trait SubmitObserver: Send + Sync + 'static {
    /// Called after the message is durable. Errors are the observer's to log.
    async fn submitted(&self, account: &Account, recipients: Vec<SentRecipient>);
}
impl Mail { pub fn with_submit_observer(self, observer: Arc<dyn SubmitObserver>) -> Self; }
```

- `Mail::submit_from` calls the observer after `enqueue` succeeds. It passes every envelope recipient, with the display name that the message's `To` or `Cc` field gives that address.
- The names are read with `rp_mime::header_addresses(raw, &["To", "Cc"])`. Package B adds that function if `rp-mime` has none.
- `rp-contacts` implements the trait, and the binary installs it. `rp-mail` gains no dependency.

**Sieve design (`docs/sieve.md`).** There is no dependency in v1. When
rules may match on groups later, they will call
`Contacts::expand_group`, or a future `Contacts::is_member(owner, group_uid,
address)` backed by `contact_member` and `contact_email`.

**Webmail settings.** People adds one page, "People", to the existing
settings sheet (`shell/SettingsSheet.tsx`), the way `CalendarSettingsPage`
did (section 7.8). It holds sort and display order, and the button to clear
suggested addresses. If the Sieve design moves settings into its new
`apps/webmail/src/settings/` shell, the People page moves with it unchanged.
The contacts design does not create that shell.

**Crypto's reading-pane hooks.** People adds `mail/AddressChip.tsx`
(section 7.5), which renders each sender and recipient name in the reading
pane. Crypto's per-address badges must be rendered **next to** the chip
through its `adornment` slot, not inside it, so the two packages touch one
line each in `ReadingPane.tsx`.

### 3.6 Settled during implementation (package A)

The signatures of 3.2 and 3.3 exist as written. What they left open:

- **Extra methods.** `Contacts::states(actor, owner)` (the `ContactStates` for JMAP), `account(id)` (an enabled local account), `addresses(id)`, `cards(actor, owner, ids)` (several by id, unreadable ones left out), `can_write`, and `directory_view(actor)` (the `View::Authenticated` of the actor's organization). `Directory::entry_of(view, account)` finds an account's entry.
- **Shapes.** `CardMeta` also has `has_key`. `CardQuery { filter: Option<CardFilter>, sort: SortBy, ascending, position, limit, calculate_total }` with `CardFilter` `And | Or | Not | InBook | Uid | HasMember | Kind | Text | Name | Organization | Email | Phone`; `query` only searches the books the actor can read in that account. `QueryPage { ids, position, total }`. `SortBy` is `Given | Surname | Created | Updated`; the directory sorts the last two as `Given`. `NewBook { name, slug, description, sort_order }`; `BookChange { name: Option<Option<String>>, description, sort_order, is_subscribed }`. `ImportReport { created: [(index, CardId)], skipped: [Skipped { index, uid, existing }], not_created: [(index, ContactsErrorKind)], old_state, new_state }`. `Expansion { members: [Member { name, email, card }], unresolved }`. `Entry` also carries `organization` (for `ORG`) and both sort keys, which `Query::after` uses as the cursor.
- **`letters`** returns `(letter, position)` only; a letter's count is the next letter's position (or the total) minus its own.
- **Stubs for B.** `suggest` returns nothing and `forget_recent` returns 0. `Suggestion` and `SuggestionSource` are defined in `suggest.rs` as a starting shape B may change. `rp-contacts` does not depend on `rp-mail`; B adds that dependency with `SubmitObserver`.
- **Directory search planning.** `Text`, `Prefix` and `Equals` (other than on Email and Uid) go to the token index; `Equals` on Email and Uid are exact lookups; `And` intersects the planned parts, `Or` needs every part planned. On a directory over 2,000 entries, `Contains` of two or more characters is looked up as the start of a word (what people type into Apple's search) rather than refused; the exact filter is still checked on the candidates.
- **Published keys** may have any media type; it is stored lowercase. The crypto design decides which it publishes.
- **Helpers exported** for the protocol layers: `valid_name`, `valid_slug`, `valid_resource_name`, `derived_uid`, `resource_name_for`.

---

## 4. CardDAV

### 4.1 URL layout

Everything is under `/dav/`, as for CalDAV. `<acct>` is the account id.

| Path | Resource |
|---|---|
| `/.well-known/carddav` | 301 to `/dav/`, for every method, without authentication |
| `/dav/` | Root. Answers `current-user-principal` |
| `/dav/principals/<acct>/` | The user's principal (shared with CalDAV) |
| `/dav/addressbooks/<acct>/` | Address book home |
| `/dav/addressbooks/<acct>/<slug>/` | An own address book |
| `/dav/addressbooks/<acct>/shared.<owner acct>.<book id>/` | A book shared with `<acct>`, in the sharee's home |
| `/dav/addressbooks/<acct>/directory/` | The directory as a read-only, syncable book (unless `[contacts] dav_directory = false`) |
| `/dav/addressbooks/<acct>/<collection>/<resource name>` | A card. In `directory/`: `<account id>.vcf` |
| `/dav/directory/` | The directory gateway: search only (section 4.8) |
| `/dav/directory/<account id>.vcf` | A directory card, same bytes as above |

- **Access.** A user can only address their own principal and home. Any other `<acct>` is 404, as for calendars.
- **Slugs.** Slugs of books created with MKCOL are the last path segment the client chose. It must match `[A-Za-z0-9._-]{1,64}`, must not be `directory`, and must not start with `shared.`; otherwise the request gets 403. Books created in the webmail get a lowercase UUID.
- **Listing order.** A Depth 1 PROPFIND on the home lists the default book first, then the other own books by sort order, then shared books, then `directory/`. macOS Contacts shows only the first address book of the home, so it shows the user's own contacts. iOS's behaviour with several books is **(unverified)**.
- **Shared books.** They are shown inside the sharee's home, with the owner's cards, ETags, ctag and sync token, as for calendars. A sharee who set `is_subscribed` false does not see the alias.
- **The directory in the home** (`dav_directory`, default true). It is the easiest way to give Thunderbird and DAVx5 the GAL; both let the user leave a collection unselected. An organization of many thousands may prefer to switch it off: the gateway and the webmail are unaffected.
- **Reserved paths.** `rp-http` already reserves `dav`. It adds `/.well-known/carddav` to the DAV routes.

### 4.2 Authentication and transport

Unchanged from CalDAV (calendar section 4.2), on the same routes and code:

- Basic authentication only.
- TLS required.
- The session cookie is ignored.
- Requests are outside the CSRF layer, and a foreign `Origin` is refused.
- The same login limiter and the 60-second password cache apply.

The `DAV` header becomes `1, 3, access-control, calendar-access,
calendar-auto-schedule, addressbook` when both features are on; each token
appears only when its feature is enabled. `rp_dav::Dav::new` takes
`Option<Calendars>` and `Option<Contacts>`. With one of them off, its home
paths are 404 and the principal omits its home-set.

### 4.3 Methods

| Method | On | Behaviour |
|---|---|---|
| `OPTIONS` | anything | `Allow` and `DAV` headers. No authentication |
| `PROPFIND` | anything | Depth 0 or 1. `Depth: infinity` is 403 `DAV:propfind-finite-depth`, and a missing Depth means 0 (both as for CalDAV). On `/dav/directory/`, Depth 1 lists no members (section 4.8) |
| `PROPPATCH` | book | Sets `DAV:displayname` and `CARDDAV:addressbook-description`; a sharee may set only the first, on its share. Anything else gets 403 in its own `propstat`, and the supported ones are still applied |
| `PROPPATCH` | home | Sets `CS:me-card` (an href to a card in an own book, or empty to clear). An href elsewhere is 403 in its `propstat` |
| `MKCOL` (RFC 5689) | new path in own home | Creates an address book when the body's `resourcetype` has `CARDDAV:addressbook`, applying `displayname` and `addressbook-description`. A plain collection is 403 |
| `GET`, `HEAD` | card | `Content-Type: text/vcard; charset=utf-8`, `ETag`, `Last-Modified`. Version per section 4.7. `If-None-Match` matching: 304. On a collection: 405 |
| `PUT` | card in a book with write access | Creates or replaces. Honours `If-Match` and `If-None-Match: *`. 201 or 204. `ETag` only if stored unchanged (section 2.5) |
| `DELETE` | card | Honours `If-Match`. 204 |
| `DELETE` | own book | Deletes it with its cards. The default book: 403. A shared alias: sets the sharee's `is_subscribed` false. Home, `directory/`, gateway: 403 |
| `MOVE` | card | To another book of the same owner with `Destination`, `Overwrite: F` semantics only (an existing destination is 412). Across owners: 403. Into `directory/`: 403 |
| `REPORT` | see 4.5 | |
| `POST`, `COPY`, `LOCK`, `UNLOCK`, `ACL` | anything | 405. A copy would duplicate a UID |

- PUT, DELETE or MOVE into `directory/` or the gateway is 403 `DAV:need-privileges`.
- A PUT to a missing book is 409.
- A PUT whose media type is not `text/vcard` (or `text/x-vcard`, which older clients send) is 415, carrying `CARDDAV:supported-address-data`.

### 4.4 Properties

Namespaces: `D` = `DAV:`, `R` = `urn:ietf:params:xml:ns:carddav`, `CS` =
`http://calendarserver.org/ns/`. A property not listed for a resource is
reported 404 in its `propstat`.

**Principal.** It keeps everything CalDAV gives it and adds:

- `R:addressbook-home-set`, with one href.
- `R:directory-gateway`, with the href `/dav/directory/`.
- `R:principal-address`, the href of the user's own directory card. It is absent when the entry is not visible. Whether any client reads it is **(unverified)**, and it is harmless.

**Address book home**:

- `D:resourcetype` (collection) and `D:displayname`.
- `CS:me-card`.
- `D:current-user-privilege-set`, with owner privileges so clients may MKCOL.
- `D:supported-report-set`.

**Address book** (own, shared or `directory/`):

| Property | Value |
|---|---|
| `D:resourcetype` | `D:collection`, `R:addressbook`; plus `CS:shared` on a sharee's alias and `CS:shared-owner` on an owner's book that has shares |
| `D:displayname` | The viewer's name for it. `directory/`: "Directory" |
| `R:addressbook-description` | The owner's description |
| `R:supported-address-data` | `<R:address-data-type content-type="text/vcard" version="3.0"/>` and `… version="4.0"/>` |
| `R:max-resource-size` | 1048576 |
| `R:supported-collation-set` | `i;ascii-casemap`, `i;unicode-casemap`, `i;octet` |
| `CS:getctag` | Section 2.5. Apple fetches no cards without it |
| `D:sync-token` | Section 2.5 |
| `D:supported-report-set` | `addressbook-query`, `addressbook-multiget`, `sync-collection`, `expand-property` |
| `D:current-user-privilege-set` | Owner and `write` sharee: `read`, `write`, `write-properties`, `write-content`, `bind`, `unbind`, `read-current-user-privilege-set`. `read` sharee and `directory/`: `read`, `read-current-user-privilege-set` |
| `D:owner` | The owner's principal href; for `directory/`, none (404) |
| `D:acl` | Read-only, as for calendars (an ACE for the owner and one per share) |
| `D:quota-available-bytes`, `D:quota-used-bytes` | Not offered |

**Card**: `D:getetag`, `D:getcontenttype` (`text/vcard; charset=utf-8`),
`D:getcontentlength`, `D:getlastmodified`, `D:resourcetype` (empty), and
`R:address-data`. `R:address-data` is returned in reports, and also in
PROPFIND when asked, as CalDAV allows `calendar-data`.

**Gateway `/dav/directory/`**: `D:resourcetype` (`D:collection`,
`R:addressbook`, `R:directory` from the draft), `D:displayname`, the
`R:supported-*` properties, `D:current-user-privilege-set` (read) and
`D:supported-report-set` (`addressbook-query`, `addressbook-multiget`).
There is no ctag and no sync token.

### 4.5 Reports

| Report | On | Supported |
|---|---|---|
| `R:addressbook-query` | book, `directory/`, gateway | See the rules below the table |
| `R:addressbook-multiget` | book, `directory/`, gateway | By href. An unknown href gets a 404 `response`. At most 1,000 hrefs |
| `D:sync-collection` | book, `directory/` | `sync-level` 1 only (`infinite` is 403). Empty token: every card. `D:limit`/`D:nresults` are honoured. When more changes remain, the page ends with a 507 `response` for the collection and the token to continue from. A token for another collection, a malformed one, or one below `tombstone_floor` gets 403 `D:valid-sync-token`. On the gateway: 403 `D:supported-report` |
| `D:expand-property` | principal | As for CalDAV |
| `D:principal-property-search` | `/dav/principals/` | As for CalDAV |

**`addressbook-query` rules:**

- `R:filter` with `test="anyof"` or `"allof"`.
- `R:prop-filter` on any property name, with `is-not-defined`, `R:text-match` (collations `i;unicode-casemap` (the default), `i;ascii-casemap`, `i;octet`; every `match-type`; `negate-condition`), and `R:param-filter`.
- `text-match` on `FN`, `N`, `NICKNAME`, `EMAIL`, `TEL`, `ORG` or `UID` with `starts-with` or `equals`, or `contains` of 3 or more characters, is pushed into SQL through the token and email indexes.
- Everything else is evaluated in Rust on the candidates, or on the whole book (at most 50,000 cards).
- `R:limit` is honoured. Results are capped at 1,000 (50 on the gateway); past that the answer ends with a 507 for the collection.
- In the directory, an `addressbook-query` with no `text-match` of at least 2 characters is 403 `R:supported-filter` (`FilterTooBroad`).

`R:address-data` in a report request:

- The `content-type` must be `text/vcard`; anything else is 403 `R:supported-address-data`.
- `version` is honoured as section 4.7 says.
- `R:prop` children return only those properties, and the `VERSION`, `UID` and `FN` lines, which are always kept. `R:allprop` returns everything.
- `novalue="yes"` returns the property with an empty value. That is RFC 6352's partial retrieval, which is cheap for vCard (unlike CalDAV, where it is ignored).

Tombstones are kept 30 days; a client that was away longer does a full
sync, as for calendars.

### 4.6 What a stored card must be

A PUT body is refused (403, with the precondition in brackets) unless:

- it parses within the limits [`R:valid-address-data`];
- it is exactly one `BEGIN:VCARD`…`END:VCARD` with a `VERSION` of `3.0` or `4.0` [`R:supported-address-data` for other versions, `R:valid-address-data` otherwise];
- its size is within 1 MiB [`R:max-resource-size`];
- its UID is unique in the account (section 2.4) [`R:no-uid-conflict`];
- it has no `X-RUSTPOST-BLOB` line, and no more than 5,000 members [`R:valid-address-data`].

Everything else is accepted and kept:

- a missing `FN` or `N` (RFC 2426 requires them, and Apple sometimes omits `N` on organizations);
- unknown properties and parameters, and `itemN.` groups;
- `X-ABLabel`, `X-ABADR` and `X-ABShowAs`;
- photos of any size within the card limit;
- `QUOTED-PRINTABLE` values inside a 3.0 card (which some exporters still write);
- `CHARSET=UTF-8`;
- a `KIND` other than the four of RFC 6350.

Validation stops at what we cannot store coherently. A server that refuses a
client's card loses that client's data.

### 4.7 vCard version negotiation

| Request | Served |
|---|---|
| GET without `Accept`, or `Accept: text/vcard` without `version`, or `*/*` | The stored version, byte for byte |
| GET with `Accept: text/vcard; version=4.0` (or `3.0`) | That version. Converted when it differs from the stored one. A list of acceptable types is honoured by `q` |
| GET with an `Accept` that excludes `text/vcard` entirely | 406 |
| REPORT `address-data` without `version` | The stored version (the deliberate deviation of section 2.2) |
| REPORT `address-data version="3.0"` or `"4.0"` | That version, converted when needed |
| Any directory card | 3.0 unless 4.0 is asked for |

Conversion (`Card::converted`) maps the properties whose syntax differs:

- `VERSION`.
- `TYPE=pref` ↔ `PREF=1`.
- `ENCODING=b;TYPE=JPEG` ↔ `data:image/jpeg;base64,`.
- `TEL;TYPE=CELL` ↔ `TEL;VALUE=uri;TYPE=cell:tel:` (only when the number is a valid `tel` URI; otherwise the value stays text).
- `BDAY;X-APPLE-OMIT-YEAR=1604:1604-03-15` ↔ `BDAY:--0315`.
- The group forms of section 2.7.
- 3.0-only properties that 4.0 lacks (`LABEL`, `MAILER`, `CLASS`, `NAME`, `SORT-STRING`, `AGENT` as text) become `X-RUSTPOST-V3-<name>` in 4.0 and back again in 3.0.

Every other line is kept verbatim. A card converted twice comes back equal to
the original, except for line folding. The ETag does not depend on the
version (section 2.5).

### 4.8 The directory gateway

`/dav/directory/` implements `draft-daboo-carddav-directory-gateway-02` for
Apple Contacts and Mail, which search the directory as the user types and
never sync it:

- Depth 1 PROPFIND returns the collection only. That is the draft's "SHOULD disallow enumeration".
- `sync-collection` is 403 `D:supported-report`.
- `addressbook-query` needs a `text-match` of at least 2 characters, and results stop at 50 with a 507 for the collection.
- Cards are the generated directory cards, with hrefs `/dav/directory/<account id>.vcf`. `addressbook-multiget` and GET of those hrefs work.
- The filter Apple sends is **(unverified)**. Axigen documents Mail.app sending an `addressbook-query` on partial input that includes `NICKNAME`. The rules of section 4.5 accept any combination of `prop-filter`s with `contains`, `starts-with` or `equals`. A `prop-filter` on a property the directory does not have (`NICKNAME`) simply matches nothing.

### 4.9 Errors

Precondition failures are 403 (409 where RFC 4918 says so), with a `D:error`
body as in CalDAV:

```xml
<?xml version="1.0" encoding="utf-8"?>
<D:error xmlns:D="DAV:" xmlns:R="urn:ietf:params:xml:ns:carddav">
  <R:no-uid-conflict><D:href>/dav/addressbooks/…/default/abc.vcf</D:href></R:no-uid-conflict>
</D:error>
```

| Situation | Status | Element |
|---|---|---|
| `If-Match` or `If-None-Match` failed | 412 | — |
| Not allowed by sharing, or a write to the directory | 403 | `D:need-privileges` with the resource and privilege |
| UID conflicts | 403 | `R:no-uid-conflict` with the existing href |
| Invalid data | 403 | Section 4.6 |
| Unsupported version or media type in a REPORT | 403 | `R:supported-address-data` |
| GET conversion impossible | 403 | `R:supported-address-data-conversion` (not expected: every 3.0 ↔ 4.0 conversion is defined) |
| Filter too broad, unsupported collation | 403 | `R:supported-filter`, `R:supported-collation` |
| Limits | 403 | Section 2.11 |
| Unknown resource, or another user's | 404 | — |
| Parent missing | 409 | — |
| Malformed XML | 400 | — |

### 4.10 Client behaviour the implementation must honour

Items marked **(verify)** must be confirmed with the real client during
package A's manual pass, and this section corrected if wrong.

**Apple Contacts (macOS, iOS)**

- **Setup and discovery.** Setup asks for a server and a user, then follows `/.well-known/carddav`, `current-user-principal`, `addressbook-home-set` and the home with Depth 1, as for CalDAV. Some versions need the full principal URL; the "Connect a device" dialog shows it (section 7.3).
- **One book.** macOS uses the first address book of the home only (sabre.io, Infomaniak, and reports up to macOS 15). Therefore the default book is listed first. iOS **(verify)**: if it shows every book, nothing changes.
- **`CS:getctag`** is mandatory.
- **New cards** are PUT as `<UUID>.vcf` with `If-None-Match: *`, in vCard 3.0, with `X-ABLabel`, `X-ABADR`, `X-ABShowAs:COMPANY` and photos as `PHOTO;ENCODING=b;TYPE=JPEG`. All of it is kept verbatim. Whether Apple ever sends 4.0 is **(verify)**; it is accepted either way.
- **Groups** are separate 3.0 cards with `X-ADDRESSBOOKSERVER-KIND:group` and `X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:…` lines. Adding a member rewrites the group card. Apple needs nothing from the server beyond storing them, and a 4.0 group converted to 3.0 when it asks **(verify that groups created in the webmail appear in Apple Contacts)**.
- **The me card.** It sets `CS:me-card` on the home by PROPPATCH. A server that does not support it can crash Contacts (sabre.io), so it is stored (`is_me`) and returned.
- **The GAL.** Contacts and Mail search it through `R:directory-gateway` with `addressbook-query` and do not browse it (sabre.io). The exact filter and the result limit Apple honours are **(verify)**.
- **iCloud limits** are a card of 256 KB, a photo of 224 KB and 50,000 cards. They suggest the sizes Apple produces; our 1 MiB card limit leaves room.

**Thunderbird (ESR 128/140)**

- **Discovery and books.** It discovers by `_carddavs._tcp` SRV, then `/.well-known/carddav`, then `addressbook-home-set`. It creates one local address book per collection in the Depth 1 listing, letting the user pick.
- **Read-only.** A book whose `current-user-privilege-set` has none of `write`, `write-content`, `bind` or `all` becomes read-only. `directory/` and `read` shares qualify.
- **Sync.** It uses `sync-collection` when it has a token, else ctag plus listing plus multiget. Both must work.
- **Version.** It writes vCard 4.0 (`propertyMapToVCard(…, "4.0")`) and gets it back unchanged (section 4.7).
- **Groups.** It does not sync mailing lists or categories over CardDAV today (bug 1668791 is unconfirmed, bug 1764184 is in progress). Groups made elsewhere show as cards without members. Nothing is required from us.
- `rustpost dns` should print `_carddavs._tcp` SRV records. That is a follow-up for the admin DNS list, not required for login by URL, and the same item as `_caldavs._tcp`.

**DAVx5**

- **Discovery.** It discovers by RFC 6764 and lists every book. Read-only books are emulated by reverting local changes.
- **Groups.** It must be set to "Groups are separate vCards" to see Apple and webmail groups. With "per-contact categories" it uses `CATEGORIES`, which the webmail shows as labels. The "Connect a device" dialog says which to choose.
- **Version.** It checks whether the server supports vCard 4 (`supported-address-data`) and then uploads 4.0 **(verify)**. With 4.0 it writes groups as `KIND`/`MEMBER`. Its reads of Apple's 3.0 groups depend on whether it asks for 4.0 (converted) or nothing (stored 3.0, which it also understands).
- It keeps unknown properties and sends them back.
- It shrinks photos only on the way into Android, not on the way out.

**Outlook classic with CalDav Synchronizer**

- **Setup.** It is configured with the DAV URL of one book (the dialog shows it) and syncs with ETags plus multiget.
- **Version.** It writes vCard 3.0 with `ENCODING=b` and `X-` properties (`X-AIM` and so on, unless IMPP is chosen).
- **Distribution lists** ("Map Distribution Lists"). "vCard with KIND:group" writes a 3.0 card with `X-ADDRESSBOOKSERVER-KIND` and `X-ADDRESSBOOKSERVER-MEMBER` (as its README says, "since vCard in version 3.0 doesn't support contact groups"). "iCloud groups" writes member UIDs. Both index as groups. With the first, members are `mailto:` values; whether they carry a `CN` that the webmail can show is **(verify)**.

### 4.11 Settled during implementation (package A)

- **Home listing.** Own books (the default first, then by order), then shared books (by the sharee's order, then owner), then `directory/` last.
- **The principal** shows `R:addressbook-home-set`, `R:directory-gateway` and `R:principal-address` (the gateway href of the user's own card) on the user's own principal only. With calendars off it shows no CalDAV properties except `calendar-user-address-set`; with contacts off, no CardDAV ones.
- **With calendars off**, `PROPPATCH` on the root or a principal answers 403 per property, and `expand-property` and `principal-property-search` (still calendar code) are 404. With contacts off, every CardDAV path is 404.
- **MKCOL** of a plain collection is 403 with `D:valid-resourcetype` (RFC 5689).
- **`Accept`** also takes `text/x-vcard` and `text/directory` as vCard; a GET answers `Vary: Accept`.
- **PUT and ETag.** The comparison is with the request body after line ends are normalised; a body the parser changes (blank lines, a BOM) gets no `ETag`.
- **UID conflicts** name the existing card's href only when the caller can address it (a conflict inside a shared book can point into a book the sharee does not see; then the element is empty).
- **`R:prop`** keeps `VERSION`, `UID`, `FN` and the named properties; the other lines of their `itemN` groups are not kept.
- **`addressbook-query` in a book** narrows through the token index only for a required `equals` or `starts-with` on `FN`, `N`, `NICKNAME`, `EMAIL` or `ORG` with at least three characters after folding; everything else scans the book. In the directory, `FN` and `N` look at the names, `EMAIL`, `TEL`, `TITLE` and `UID` at those fields, `ORG` at the department, and any other property matches nothing.
- **Sync of the directory.** From an empty token it lists the visible entries only; removed entries are reported only after a token. A token below the floor, of another organization or above the current sequence is 403 `D:valid-sync-token`; the same holds for book tokens.
- **MOVE** to the same name in the same book is 403; across owners 403.
- **DELETE of an own book** removes its cards with it (RFC 4918); the default book is 403.
- **The interop script** hides a user through the admin API's `directory` object when the server has it, and otherwise makes the same change in the database; shares go through JMAP `AddressBook/set` when it is there, and otherwise through the database (as `caldav.py` did before package B of the calendar design).

---

## 5. Webmail API

**Decision: a subset of JMAP for Contacts (RFC 9610) with JSContact
(RFC 9553) cards, sharing as RFC 9670 describes it, plus six RustPost
methods.** The reasons are the calendar's:

- The webmail's typed JMAP client, with batching and result references, serves contacts unchanged.
- Both RFCs are published Proposed Standards.
- The gaps are things the RFCs leave to servers: ranked suggestions across accounts, group expansion, `.vcf` import, the letter index for the jump bar, and key lookup.

All conventions of `docs/web-api.md` apply: cookie session, CSRF header,
opaque ids, method errors as JMAP errors, and uploads through
`/jmap/upload/`.

### 5.1 Session

`GET /jmap/session` changes:

- **`capabilities`** gains `"urn:ietf:params:jmap:contacts": {}` and `"https://rustpost.org/ns/jmap/contacts": {}`. It also gains `"urn:ietf:params:jmap:principals": {}` if calendars did not already add it: `Principal/get` and `Principal/query` (calendar section 5.3) serve the share dialog. Package B makes them available whenever calendars **or** contacts are enabled.
- **The user's own account** gains, in `accountCapabilities`:

  ```json
  "urn:ietf:params:jmap:contacts": { "maxAddressBooksPerCard": 1, "mayCreateAddressBook": true },
  "https://rustpost.org/ns/jmap/contacts": {
    "directoryAccountId": "dir-0193c…",
    "maxPhotoSize": 262144, "maxImportSize": 5242880, "maxImportCards": 5000,
    "maxSuggestions": 20, "maxKeyAddresses": 100, "davUrl": "/dav/"
  }
  ```

- **Shared accounts.** An entry per user who shares a calendar **or an address book** with this user. It has `isPersonal: false`, and `isReadOnly` is true when every calendar and address book share from that owner is `read`. Its `accountCapabilities` has `urn:ietf:params:jmap:contacts` (`"mayCreateAddressBook": false`) when the owner shares at least one book, and `urn:ietf:params:jmap:principals:owner` (`{"accountIdForPrincipal": "<owner id>", "principalId": "P<owner id>"}`). Contacts methods on an account without the contacts capability answer `accountNotSupportedByMethod`.
- **The directory account.** One entry per viewer, for the viewer's organization:

  ```json
  "dir-0193c…": { "name": "Directory", "isPersonal": false, "isReadOnly": true,
    "accountCapabilities": {
      "urn:ietf:params:jmap:contacts": { "maxAddressBooksPerCard": 1, "mayCreateAddressBook": false } } }
  ```

  The id is `dir-` followed by the organization id. That is the plan's shared `dir-<org>` account, and every user of the organization sees the same one. It answers `AddressBook/get`, `ContactCard/get`, `ContactCard/query` and `ContactIndex/get`; `*/set` is `forbidden`, and any other method is `accountNotSupportedByMethod`. A user can only name their own organization's directory account (any other is `accountNotFound`).
- **`primaryAccounts`** gains both capabilities, pointing at the own account.
- **`state`** becomes `"1-<c>-<a>"`, where `c` is the user's `calendar_share` state and `a` its `address_book_share` state. (The calendar's `"1-<n>"` gains a part; states are opaque.)

`AddressBook/*` and `ContactCard/*` require `urn:ietf:params:jmap:contacts`
in `using`. The RustPost methods require
`https://rustpost.org/ns/jmap/contacts`.

**Ids** (opaque to the webmail, as always):

| Object | Id |
|---|---|
| Address book | `A<n>` |
| Card | `N<n>` |
| The directory's single book | `AD` |
| Directory card | `G<entry id>` |
| Blobs | Section 5.8 |

**Refreshing.** `AddressBook/changes`, `ContactCard/changes` and
`ContactCard/queryChanges` answer `cannotCalculateChanges`, as the mail and
calendar methods do. While the People module is open, every 30 seconds and
when the window regains focus, the webmail repeats `AddressBook/get` and
`ContactCard/get` with `"ids": []` per account and compares the `state`
strings. When one moved, it re-runs the visible query window.

**Settled during implementation (package B, 5.1).** `rp_jmap` takes the
optional domains as one value, `Domains { calendars, contacts }`, through
`session_in`, `api_in`, `download_in`, `may_upload` and `upload_in`
(`session_with` and `api_with` stay for calendars only). With contacts the
state is always `1-<c>-<a>`, `c` being `0` when calendars are off.
`urn:ietf:params:jmap:principals:owner` is given to every shared account,
calendar-only ones included. A principal's `capabilities` carry
`urn:ietf:params:jmap:calendars` only when calendars are on, and
`urn:ietf:params:jmap:contacts` (`{"accountId": null, "mayShareWith":
true}`) when contacts are. A calendar method on an account that only
shares books, or on the directory account, answers
`accountNotSupportedByMethod`. JMAP states of books and cards are the
owner's `account_state` of `address_book` and `contact_card`, read as for
calendars.

### 5.2 AddressBook

**`AddressBook/get`** — `ids: null` returns every book the user can see in
that account. Properties:

| Property | Notes |
|---|---|
| `id` | |
| `name` | 1 to 255 octets, no control characters. A sharee sees its own name if it set one |
| `description` | `String\|null`, owner's |
| `sortOrder` | Per user |
| `isDefault` | Server-set; true for one book of the own account, false elsewhere |
| `isSubscribed` | Always true in the own account and the directory account |
| `shareWith` | Owner: `{ "<principal id>": AddressBookRights }` or null. Sharee and directory: null |
| `myRights` | See below |

`AddressBookRights` has RFC 9610's four booleans:

| | `mayRead` | `mayWrite` | `mayShare` | `mayDelete` |
|---|---|---|---|---|
| owner | true | true | true | true (false on the default book) |
| write | true | true | false | false |
| read, directory | true | false | false | false |

**`AddressBook/set`**

- **`create`** (own account only): `name` (required), `description`, `sortOrder` and `shareWith`. The answer has `id`, `isDefault`, `isSubscribed` and `myRights`.
- **`update`**: the owner may change all of those. A sharee may change `name`, `sortOrder` and `isSubscribed` (its own copy). Patches into `shareWith` work: `"shareWith/P0193…": {rights}` grants or changes a share, and `"shareWith/P0193…": null` revokes it.
- **`shareWith` values**: `mayRead` must be true. `mayWrite` true means `write`; false or absent means `read`. `mayShare` or `mayDelete` true is `invalidProperties`. The response's `updated` carries the normalised value.
- **`destroy`**: uses RFC 9610's `onDestroyRemoveContents` (default false), which gives `addressBookHasContents` when the book is not empty and the flag is false. The default book: `forbidden`. A sharee removes a shared book by setting `isSubscribed` false; destroying it is `forbidden`.
- **`onSuccessSetIsDefault`**: supported.
- **Errors**: `invalidProperties` (bad name, rights, unknown principal, sharing with oneself), `forbidden`, `overQuota` (50 books), `notFound`.

```json
[["AddressBook/set", { "accountId": "0193a…",
   "create": { "b1": { "name": "Suppliers" } },
   "update": { "A12": { "shareWith/P0193b…": { "mayRead": true, "mayWrite": true } } } }, "0"]]
→ [["AddressBook/set", { "accountId": "0193a…", "oldState": "70", "newState": "72",
   "created": { "b1": { "id": "A71", "isDefault": false, "isSubscribed": true,
     "myRights": { "mayRead": true, "mayWrite": true, "mayShare": true, "mayDelete": true } } },
   "updated": { "A12": { "shareWith": { "P0193b…": { "mayRead": true, "mayWrite": true,
     "mayShare": false, "mayDelete": false } } } } }, "0"]]
```

### 5.3 ContactCard: the object

The object is a JSContact `Card` (RFC 9553) with RFC 9610's `id`,
`addressBookIds` and `media[].blobId`. The stored form is vCard, and the
JSON is a projection of it.

**A JMAP update rewrites only the vCard lines behind the properties it
changed.** So whatever a CardDAV client stored that this table does not show
survives webmail edits: `X-` properties, `IMPP`, `RELATED`, labels on
untouched entries, and so on. The vCard mapping follows RFC 9555. Where
vCard 3.0 needs another form, the 3.0 column says so.

| Property | Type | vCard 4.0 | vCard 3.0 | Notes |
|---|---|---|---|---|
| `@type`, `version` | `"Card"`, `"1.0"` | — | — | Server-set |
| `id` | Id | — | — | |
| `addressBookIds` | `{id: true}` | — | — | Exactly one |
| `uid` | String | `UID` | `UID` | Set on create by the client or, if absent, by the server (`urn:uuid:` + a UUID v4). Immutable |
| `kind` | `"individual"` `"group"` `"org"`, or another value as stored | `KIND` | `X-ADDRESSBOOKSERVER-KIND` for groups; `X-ABShowAs:COMPANY` reads as `"org"` | Only `individual` and `group` can be written. Immutable after create |
| `created` | UTCDateTime | — | — | Server-set, from the row |
| `updated` | UTCDateTime | `REV` | `REV` | Server-set; written on every JMAP change |
| `name` | `{ "components": NameComponent[], "full": String, "isOrdered": Boolean }` | `N`, `FN` | same | Components of kind `title`, `given`, `given2`, `surname`, `credential` (the five `N` fields, RFC 9555 order); `full` ↔ `FN`. `surname2` and `generation` are read from 4.0 cards (RFC 9554) but not written |
| `nicknames` | `{ "k1": { "name": String } }` | `NICKNAME` | same | At most one is written |
| `organizations` | `{ "o1": { "name": String, "units": [{ "name": String }] } }` | `ORG` | same | The first `ORG` only |
| `titles` | `{ "t1": { "name": String, "kind": "title" } }` | `TITLE` | same | The first `TITLE` only. `ROLE` is kept, not shown |
| `emails` | `{ "<key>": { "address", "contexts": {"work"\|"private": true}, "pref", "label" } }` | `EMAIL` with `TYPE=work/home`, `PREF` | `EMAIL;TYPE=INTERNET,WORK/HOME,pref` | At most 20. `label` ↔ `X-ABLabel` of the line's group |
| `phones` | `{ "<key>": { "number", "features": {"mobile"\|"voice"\|"fax"\|"pager": true}, "contexts", "pref", "label" } }` | `TEL;VALUE=uri:tel:…` or text | `TEL;TYPE=CELL,WORK…` | At most 20. Numbers are kept as typed |
| `addresses` | `{ "<key>": { "components": AddressComponent[], "countryCode", "contexts", "pref", "label" } }` | `ADR` | `ADR` | Components `postOfficeBox`, `apartment`, `name` (the street), `locality`, `region`, `postcode`, `country`, mapping the seven `ADR` fields (RFC 9555 Table 2). At most 10 |
| `anniversaries` | `{ "birth": { "kind": "birth", "date": PartialDate } }` | `BDAY` (`--MMDD` without a year) | `BDAY` (`X-APPLE-OMIT-YEAR=1604` without a year) | Birthday only. Other dates are kept, not shown |
| `notes` | `{ "n1": { "note": String } }` | `NOTE` | `NOTE` | One; up to 32,768 characters |
| `links` | `{ "<key>": { "uri": String } }` | `URL` | `URL` | `http(s)` only on write. At most 10 |
| `keywords` | `{ "<label>": true }` | `CATEGORIES` | `CATEGORIES` | Labels (section 2.7) |
| `media` | `{ "photo": { "@type": "Media", "kind": "photo", "blobId": Id, "mediaType": String } }` | `PHOTO` | `PHOTO;ENCODING=b;TYPE=…` | Read: always a `blobId` (`Y<card>`), never `uri`, also for `data:` URIs (RFC 9610's SHOULD). A `PHOTO` that is a remote URL is not returned and not fetched. Write: a `blobId` of an upload (`U…`) that is JPEG/PNG/GIF/WebP and at most 256 KiB, or null to remove |
| `members` | `{ "<uid>": true }` | `MEMBER` | `X-ADDRESSBOOKSERVER-MEMBER` | Groups only. Values as stored (`urn:uuid:…`, `mailto:…`). Written members must be UIDs of cards in the same book, or `mailto:` URIs |
| `rustpost:hasKey` | Boolean | `KEY` present | same | Read only; the keys come from `ContactKey/get` |

**Map keys.** The keys of `emails`, `phones`, `addresses` and `links` are
the RFC 9554 `PROP-ID` when a line has one. Otherwise they are `e1`, `e2`…
(`p…`, `a…`, `l…`) by position among that property's lines. Positions can
change when another client reorders a card. The webmail therefore always
writes these four maps whole (section 5.5), and keys are only stable between
a read and the next write.

**Projection details:**

- `name.full` is `FN` as stored. When the card has no `FN`, it is built from the components (given name first, or family name first for `hu`, `ja`, `ko`, `zh` and `vi` cards per their `LANGUAGE`), else from `ORG`, else from the first email.
- An `itemN.EMAIL` line keeps its `itemN.X-ABLabel` line when unchanged. A `label` set from the webmail on a new entry is written as `itemN.X-ABLabel` (3.0) or the `LABEL` parameter (4.0, RFC 9554).
- `contexts` `work` ↔ `TYPE=work`, and `private` ↔ `TYPE=home` (RFC 9555 §2.3.22).
- `pref` 1 ↔ `PREF=1` (4.0) or `TYPE=pref` (3.0). Other `pref` values are written as `PREF=n` in 4.0 and dropped in 3.0.

JSContact properties not in the table (`localizations`, `onlineServices`,
`speakToAs`, `relatedTo`, `calendars`, `schedulingAddresses`, `directories`,
`personalInfo`, `cryptoKeys`, `preferredLanguages`, `language`,
`vCardProps`…) are not returned. Writing them is `invalidProperties`.

**Settled during implementation (package B, 5.3).** Without
`serde_json`'s `preserve_order` (the workspace does not enable it) the
order of a map's keys is lost on the way in, so the entries of `emails`,
`phones`, `addresses` and `links` are written in natural key order (`e2`
before `e10`); `pref` says which is preferred. Map keys from the client are
never written as `PROP-ID`s. `nicknames`, `organizations`, `titles`,
`notes`, `anniversaries`, `keywords` and `media` are `null` when the card
has none; the four maps above are `{}`; `members` is `null` except on
groups. Apple's `_$!<Other>!$_` labels read as `Other` (package A's
accessors). A new card without name components gets `N:;;;;`, and `FN`
falls back to the organization or first email, because 3.0 requires both.
A JMAP create of an individual needs a `name` (full or components), an
organization or an email; a group needs a name. Writing `media` takes an
upload (`U…`) or the card's own `Y<card>` (no change).

### 5.4 Reading cards

**`ContactCard/query`**

- **`filter`**: a FilterCondition, or AND/OR/NOT operators up to depth 3, over these conditions:
  - `inAddressBook`;
  - `uid` (exact);
  - `hasMember` (exact member value);
  - `kind` (exact);
  - `text` (every word a prefix of a token of the card: section 2.9);
  - `name`, `organization` (the same, over those fields only);
  - `email`: with an `@`, the exact address, case-insensitive; without one, a prefix of an address token;
  - `phone` (a prefix of the digits).

  Other conditions are `unsupportedFilter`. `text` and `name` are word-prefix matches, not RFC 9610's substring matches. That is a deliberate deviation for suggestion-style search.
- **`sort`**: `[{"property": "name/given"}]` (the default), `"name/surname"`, `"created"` or `"updated"`, each with `isAscending`. Anything else is `unsupportedSort`. `name/*` sorts use the folded sort keys (section 2.9) and fall back to the display name.
- **Paging**: `position`, `limit` (default and maximum 500), and `calculateTotal`. `anchor` is not supported (`invalidArguments`), because the jump bar uses positions (`ContactIndex/get`).
- **Response**: `ids`, `position`, `total`, `queryState` (the card state), and `canCalculateChanges: false`.
- **In the directory account**, conditions are limited to `inAddressBook` (only `AD`), `uid`, `text`, `name`, `email`, `phone` and `kind`. Hidden and disabled entries never match.

**`ContactCard/get`** — `ids` and `properties`. With `properties` null, the
answer has everything in section 5.3. At most 500 ids (`requestTooLarge`).

The list window and its letter index, in one round trip:

```json
[["ContactCard/query", { "accountId": "0193a…",
    "filter": { "operator": "OR", "conditions": [{ "inAddressBook": "A1" }, { "inAddressBook": "A71" }] },
    "sort": [{ "property": "name/given", "isAscending": true }],
    "position": 0, "limit": 100, "calculateTotal": true }, "q"],
 ["ContactCard/get", { "accountId": "0193a…",
    "#ids": { "resultOf": "q", "name": "ContactCard/query", "path": "/ids" },
    "properties": ["id", "addressBookIds", "kind", "name", "emails", "organizations", "media", "members"] }, "g"],
 ["ContactIndex/get", { "accountId": "0193a…",
    "filter": { "operator": "OR", "conditions": [{ "inAddressBook": "A1" }, { "inAddressBook": "A71" }] },
    "sort": "name/given" }, "i"]]
→ [["ContactCard/query", { "accountId": "0193a…", "queryState": "88", "canCalculateChanges": false,
     "position": 0, "total": 412, "ids": ["N40", "N77", "…"] }, "q"],
   ["ContactCard/get", { "accountId": "0193a…", "state": "88", "notFound": [], "list": [
     { "id": "N40", "addressBookIds": { "A1": true }, "kind": "individual",
       "name": { "components": [{ "kind": "given", "value": "Ana" }, { "kind": "surname", "value": "García" }],
                 "full": "Ana García", "isOrdered": false },
       "emails": { "e1": { "address": "ana@example.org", "contexts": { "work": true }, "pref": 1 } },
       "organizations": { "o1": { "name": "Example", "units": [] } },
       "media": { "photo": { "@type": "Media", "kind": "photo", "blobId": "Y40", "mediaType": "image/jpeg" } },
       "members": null } ] }, "g"],
   ["ContactIndex/get", { "accountId": "0193a…", "total": 412,
     "letters": [{ "letter": "A", "position": 0, "count": 31 }, { "letter": "B", "position": 31, "count": 12 }] }, "i"]]
```

**Settled during implementation (package B, 5.4). Two narrowings of this
section, compatible with the webmail as section 7 uses it:**

- **`email` without an `@` is a prefix of a whole address**, not of an
  address token: that is how package A's index stores addresses
  (`contact_email`), separate from the name tokens. `carlos.men` finds
  `carlos.mendez@example.net`; `mendez` does not.
- In the directory account, `sort` is `name/given` or `name/surname` only
  (`created` and `updated` are `unsupportedSort`), and `hasMember` and
  `organization` are `unsupportedFilter`.

`ContactCard/get` with `ids: null` returns every card when there are at
most 500, else `requestTooLarge` (query instead). `NOT` takes the OR of its
conditions. A query in a personal or shared account is always limited to
the books the actor can read there.

### 5.5 Writing cards

**`ContactCard/set`**

- **`create`**: `addressBookIds` is required (one book with `mayWrite`). Everything else in section 5.3 that is not server-set is optional, but an individual needs at least one of `name`, `organizations` or `emails` (`invalidProperties` otherwise). The server writes a vCard 3.0 card (section 2.2) with `PRODID:-//RustPost//Contacts//EN`. It returns `id`, `uid` (if generated), `created`, `updated`, and the four maps whole, so the client learns their keys.
- **`update`**: a PatchObject (RFC 8620 §5.3).
  - Top-level properties are replaced whole.
  - Deeper paths are accepted only for `addressBookIds/<id>` (moving between books of the same account: the move is a `move_card`), `members/<uid>` and `keywords/<label>`. Anything else deeper is `invalidPatch`.
  - `uid`, `kind`, `created` and `updated` are server-set or immutable: `invalidProperties`.
- **`destroy`**: deletes the card. Groups that list its UID keep the member line; it counts as unresolved.
- **SetErrors**:
  - `invalidProperties` (with `properties`);
  - `forbidden` (no write access, or the directory);
  - `notFound`;
  - `alreadyExists` with `existingId` (UID taken in the account);
  - `tooLarge` (card over 1 MiB, or photo over 256 KiB);
  - `overQuota` (50,000 cards);
  - `invalidPatch`;
  - `stateMismatch` (for `ifInState`).

```json
[["ContactCard/set", { "accountId": "0193a…", "create": { "c1": {
    "addressBookIds": { "A1": true },
    "name": { "components": [{ "kind": "given", "value": "Bo" }, { "kind": "surname", "value": "Lind" }], "full": "Bo Lind" },
    "emails": { "x": { "address": "bo@example.net", "contexts": { "private": true } } },
    "phones": { "y": { "number": "+46 70 123 45 67", "features": { "mobile": true } } },
    "anniversaries": { "birth": { "kind": "birth", "date": { "@type": "PartialDate", "month": 3, "day": 15 } } },
    "media": { "photo": { "kind": "photo", "blobId": "U5f0c…", "mediaType": "image/jpeg" } } } } }, "0"]]
→ [["ContactCard/set", { "accountId": "0193a…", "oldState": "88", "newState": "91", "created": { "c1": {
    "id": "N91", "uid": "urn:uuid:9b1c…", "created": "2026-11-28T10:00:00Z", "updated": "2026-11-28T10:00:00Z",
    "emails": { "e1": { "address": "bo@example.net", "contexts": { "private": true } } },
    "phones": { "p1": { "number": "+46 70 123 45 67", "features": { "mobile": true } } },
    "addresses": {}, "links": {},
    "media": { "photo": { "@type": "Media", "kind": "photo", "blobId": "Y91", "mediaType": "image/jpeg" } } } } }, "0"]]
```

Adding and removing group members:

```json
["ContactCard/set", { "accountId": "0193a…", "update": { "N60": {
    "members/urn:uuid:9b1c…": true, "members/urn:uuid:44aa…": null } } }, "0"]
```

`ContactCard/copy` is not implemented (`unknownMethod`). Copying a card
between accounts means creating it with a new UID.

**Settled during implementation (package B, 5.5).** An update answers
`{"updated": <time>}` when it changed the card, `null` when it only moved
it. A move (`addressBookIds`) keeps the resource name. A card stored
without a `UID` gets its derived UID written by the first JMAP edit. A
member added through JMAP must be a `mailto:` address or the UID (with or
without `urn:uuid:`) of a card in the group's book (`invalidProperties`
on `members` otherwise); members already on the card are not checked
again.

### 5.6 The directory account

- **Shape.** `AddressBook/get` answers one book: `id` `"AD"`, `name` `"Directory"` (the webmail shows its own translated label), `description` null, `sortOrder` 0, `isDefault` false, `isSubscribed` true, `shareWith` null, and `myRights` with only `mayRead`.
- **Cards** (`G<n>`) have `uid` (`urn:uuid:<account id>`), `kind: "individual"`, `name` (components when an administrator set them, `full` always), `emails` (the login first with `pref: 1`, contexts `work`), `phones` (work and mobile), `titles`, `organizations` (department as a unit), `updated` and `rustpost:hasKey`. They have no `media`, `notes`, `addresses` or `members`.
- **State.** The `state` of `AddressBook/get` and `ContactCard/get`, and the `queryState`, is the directory's `change_seq`. It is the same string for every user of the organization.
- **Read only.** Every `*/set` is `forbidden`. "Add to my contacts" from a directory card is a `ContactCard/set` `create` in the own account with the fields copied (section 7.2).

### 5.7 RustPost methods

All take the own account's `accountId`, except where noted. They require
`https://rustpost.org/ns/jmap/contacts` in `using`.

**`Recipient/suggest`** — `text` (1 to 100 characters), `limit` (default 8,
maximum 20). The answer is ranked per section 3.4. It is rate-limited to 120
calls a minute per user per node (`rateLimit`).

```json
["Recipient/suggest", { "accountId": "0193a…", "text": "ana", "limit": 8 }, "s"]
→ ["Recipient/suggest", { "accountId": "0193a…", "list": [
    { "name": "Ana García", "email": "ana@example.org", "source": "personal",
      "accountId": "0193a…", "contactId": "N40", "isGroup": false, "memberCount": null },
    { "name": "Ana Ruiz", "email": "aruiz@example.org", "source": "directory",
      "accountId": "dir-0193c…", "contactId": "G17", "isGroup": false, "memberCount": null },
    { "name": "Analytics team", "email": null, "source": "personal",
      "accountId": "0193a…", "contactId": "N60", "isGroup": true, "memberCount": 6 },
    { "name": null, "email": "anabel@else.net", "source": "recent",
      "accountId": null, "contactId": null, "isGroup": false, "memberCount": null } ] }, "s"]
```

`source` is one of `"personal"`, `"shared"`, `"directory"` or `"recent"`. It
names the winning source after the merge of section 3.4.

**`Recipient/forget`** — `addresses`: an array of 1 to 100 addresses, or
null for all. It deletes those `recent_recipient` rows and answers
`{ "accountId", "forgotten": <count> }`. Contacts and the directory are not
affected.

**`ContactGroup/expand`** — `accountId` (the group's account: own or
shared), `id` (a group card). The answer is `{ "accountId", "id",
"members": [{ "name", "email", "contactId" }], "unresolved": <count> }`,
per section 2.7, in group order, one entry per member with its preferred
address. Errors: `notFound`; `invalidArguments` when the card is not a
group.

**`ContactCard/import`** — `accountId` (own or shared with write access),
`addressBookId`, `blobId` (an upload of a `.vcf`, at most 5 MiB), and
`onDuplicate`:

- `"skip"` (the default): a card whose UID exists in the account is left out.
- `"replace"`: a card whose UID exists replaces the existing card, which must be in the same book; otherwise it is skipped.
- `"copy"`: a card whose UID exists is stored with a new UID.

The answer has:

- `created`: map of the card's 0-based index in the file to its new id;
- `skipped`: `[{ "index", "uid", "existingId" }]`;
- `notCreated`: index to SetError, for cards that did not parse (`invalidProperties` with a `description`) or are over the limits;
- `oldState` and `newState`.

The cards are stored as they were in the file, with line ends normalised and
2.1 converted to 3.0 (section 2.2). They are written in transactions of up
to 200 cards, so a large import does not hold the account lock long. A
failure part-way leaves the cards stored so far, and the answer lists them.
`tooLarge` (method error) applies over 5 MiB or 5,000 cards.

**`ContactIndex/get`** — `accountId` (any of the three kinds), `filter` (as
for `ContactCard/query`) and `sort` (`"name/given"` or `"name/surname"`).
The answer is `{ "accountId", "total", "letters": [{ "letter", "position",
"count" }] }`, in sort order:

- `letter` is the first character of the sort key, uppercased.
- Digits and symbols are grouped as `"#"`, which comes first.
- `position` is the query position of the first card with that letter, so the jump bar calls `ContactCard/query` with that `position`.

**`ContactKey/get`** (the crypto seam, section 3.5) — `addresses` (1 to
100). The answer is `{ "accountId", "list": { "<address>": [Key] } }`, where
a `Key` is `{ "source", "accountId", "contactId", "mediaType", "data",
"uri" }`:

- `source` is one of `"personal"`, `"shared"`, `"directory"`.
- `data` is base64 for inline keys and null otherwise.
- `uri` is set for keys given by URI, which the server never fetches.

Addresses with nothing found map to `[]`.

**Settled during implementation (package B, 5.7). One narrowing of this
section:** in a personal or shared account, **`ContactIndex/get` takes
book selections only** — no filter, `inAddressBook`, or an `OR` of
`inAddressBook` conditions (the People list's own request, section 5.4's
example) — because the letter index is kept per book; anything else is
`unsupportedFilter`. In the directory account any query filter works.
`total` is the query total for the same filter.

`ContactCard/import` answers `skipped` as an array (possibly empty) and
`created`/`notCreated` as maps or `null`; `oldState`/`newState` are the
card state before and after, as the import measured them.
`Recipient/forget` with a list deletes each address and counts the rows
that existed. `ContactKey/get` answers every address asked for,
lowercased, with `[]` when nothing was found; a directory key's
`accountId` is the viewer's `dir-<org>` account.

### 5.8 Blobs: photos and export

`GET /jmap/download/{accountId}/{blobId}/{name}?type={type}` serves:

| Blob id | Content | `Content-Type` |
|---|---|---|
| `Y<card>` | The card's photo bytes (inline or from the blob store) | The photo's type when it is one of the four image types, else `application/octet-stream` |
| `X<card>` | One card as `.vcf`, in its stored version | `text/vcard; charset=utf-8` |
| `XA<book>` | The whole book as one `.vcf`, each card in its stored version | `text/vcard; charset=utf-8` |
| `XG<entry>` | One directory card, vCard 3.0 (directory account only) | `text/vcard; charset=utf-8` |

- The existing download headers apply: `Content-Disposition: attachment`, `nosniff` and `Content-Security-Policy: sandbox`.
- The webmail shows a photo by fetching `Y<card>` and showing an object URL (`img-src blob:` is allowed). Each fetched photo is cached in memory for the session, keyed by `(blobId, card state)`.
- There is **no export of the whole directory**. Section 8 explains why.
- Uploads (photos, `.vcf` files) use the existing `POST /jmap/upload/{accountId}/`. An upload into a shared account's id is accepted when the user may write one of its books.

**Settled during implementation (package B, 5.8).** Uploads are always
recorded for the user who sends them; `may_upload` lets the HTTP layer
accept a shared account's id when the user may write one of its books, and
the answer echoes that `accountId`. A photo's download type is sniffed
from its bytes. `XG<entry>` is answered only under the viewer's own
`dir-<org>` account id; the other contacts blobs under the owner's account
id (own or shared). Other accounts' ids are 404.

### 5.9 Error mapping

| `Refusal` / error | JMAP |
|---|---|
| `NotFound` | `notFound` |
| `Forbidden`, `DefaultBook`, `ReadOnlyDirectory` | `forbidden` |
| `UidConflict` | `alreadyExists` + `existingId` (`N` + the id) |
| `UidChanged`, `Invalid`, `InvalidName`, `NotAnImage`, `TooManyMembers`, `NotLocalUser`, `ShareWithSelf`, `TooManyShares`, `NotAGroup` | `invalidProperties` + `properties` |
| `TooLarge`, `PhotoTooLarge` | `tooLarge` |
| `TooManyCards`, `TooManyBooks` | `overQuota` |
| `BookHasCards` | `addressBookHasContents` |
| `FilterTooBroad` | `unsupportedFilter` |
| `PreconditionFailed` | `stateMismatch` |

---

## 6. Admin API and console

### 6.1 API

`docs/admin-api.md` gains, under Users:

- **`User`** gains a `directory` object:

  ```json
  "directory": { "hidden": false, "givenName": "Ana", "surname": "García",
                 "title": "Account manager", "department": "Sales",
                 "workPhone": "+34 910 000 000", "mobilePhone": null }
  ```

- **`PATCH /api/admin/users/{id}`** accepts `"directory": { … }` with any of those fields. A field that is left out keeps its value, and `null` or `""` clears a text field.
- **Validation**:
  - each text field is at most 100 characters without control characters (`value.invalid` on `directory.title` and so on);
  - phones are at most 40 characters of digits, spaces and `+()-./` (`phone.invalid`);
  - `hidden` must be a boolean.
- **Who**: server admins, and domain admins for users of their domains (the same rule as every other user field).
- **Effect**: the change takes effect at once for every viewer (section 2.8). The answer is the updated `User`.
- **`GET /api/admin/users`** gains `?directory=hidden|visible` to list the users hidden from (or shown in) the directory.
- **Creating a user** (`POST /api/admin/users`) accepts the same `directory` object.

The store side is `AccountUpdate { directory: Option<DirectoryUpdate>, … }`
and the same on `NewAccount`. Package A implements it inside the account
transaction.

No other admin endpoint changes. `[contacts]` in `rustpost.toml` has two
settings:

- `enabled` (default true). Off: CardDAV contacts paths are 404 and the JMAP capabilities are absent.
- `dav_directory` (default true; section 4.1).

**Settled during implementation (package B, 6.1).** `User.directory` is
always present (every account has an entry). The patch object refuses
unknown fields (422). `hidden: null` leaves it alone. Values are trimmed
before they are checked; a blank value clears. `?directory=` is checked
(`value.invalid`) and maps to `ListQuery::hidden`, which the store answers
with an `EXISTS` on `directory_entry`. Validation lives in
`rp_mail::admin` (`check_directory`), next to the other user fields.

### 6.2 Console

The user page (`apps/admin`, users detail) gains a **Directory** section:

- A switch, "Show in the global address list" (the inverse of `hidden`), with the help text "Hidden users can still receive mail and sign in; other users cannot find them in the directory".
- Given name, surname, job title, department, work phone and mobile.
- Save uses the existing form pattern.

The users list shows a "Hidden from directory" chip and gains a filter
option for it. All strings go into `admin.po`, and Spanish stays complete.
This part is package C's, in the web repository.

---

## 7. Webmail UI

The People module follows the existing design language: the Material 3 tonal
theme, the contextual command bar, resizable panes and the density setting.
It is an original design in the Outlook pattern, with no Microsoft names,
icons or typefaces. It reuses the calendar module's patterns for pane
splitting, the share dialog and the "Connect a device" dialog.

### 7.1 Structure

- **Rail.** In `shell/modules.ts`, the existing `people` entry becomes `status: "available"` with the lazy component `people/PeopleModule.tsx`.
- **Left pane** (resizable with `Splitter`; its width is a setting). The address books, in groups:
  - **"My contacts"**, with an "All contacts" entry on top. It shows every visible book of the own account merged: one query with an OR of `inAddressBook`. Under it come the own books, the default first.
  - **One group per sharer** ("Ana García"), with that owner's subscribed books.
  - **"Directory"**: the organization's directory.

  Each own or shared book row has a visibility checkbox, saved in the webmail settings (`peopleHiddenBooks`). It decides what "All contacts" includes and what the merged count shows; suggestions always use every book. Each row also has the name, a count, a share icon when shared, and a menu:
  - own books: rename, share, export (`.vcf`), import, make default, delete;
  - shared books: rename, export, remove from list (`isSubscribed: false`);
  - the directory: no menu.

  Below the books:
  - a **"Groups"** list for the selected book (or for all own books under "All contacts"), each group with its member count; clicking one filters the list to its members (`hasMember`);
  - "New address book";
  - "Connect a device" (section 7.3).
- **Command bar**: New contact (primary), New group, Import, Export, and, when contacts are selected, Email, Add to group, Move to, Delete. The shell's search box searches the selected book or the directory (the `text` filter, debounced 200 ms). Results replace the list, with "Results in Directory" offered when the search was in a personal book.
- **List pane**: the cards of the selection, virtualized (`react-virtuoso`, already a dependency), sorted per the setting.
  - Each row shows the avatar (the photo if any, else initials in the shell's avatar colours), the name, and one secondary line: the organization, else the preferred email. Groups have a group icon and "6 members".
  - Section headers show the current letter.
  - The **alphabetical jump bar** runs down the inline-end edge and lists only letters present (`ContactIndex/get`) plus `#`. Clicking a letter scrolls to its position, loading that window if needed. In the directory it is the same, on its 10,000 entries.
  - Multi-select uses checkboxes, Shift-click and Ctrl-click, as in the mail list.
- **Detail pane** (right; on narrow screens it replaces the list):
  - A header with the large avatar, name, title and organization.
  - Action buttons: **New message** (to the preferred address), Call (a `tel:` link), Edit, and a menu (Add to group, Move to, Export, Delete, Copy to my contacts for shared and directory cards).
  - Sections: Email (each address with its label and a "New message" action), Phone, Address (a "Copy" action and the address formatted with `Intl` conventions for the country, where the browser has them), Birthday (`Intl.DateTimeFormat` with `month: "long", day: "numeric"`, plus the year when known), Website, Labels, Notes (plain text, links made clickable, `http(s)` only), and **Groups** (the groups this card is in, from `hasMember`).
  - A group's detail lists its members (avatar, name, address, a remove button), an "Add members" field that completes from the same book, "Email group" (expands and opens a composer) and the unresolved count ("1 member could not be found").
- **Empty states**:
  - An empty book: "No contacts yet", with New contact and Import.
  - An empty search: "No results", with "Search the directory".
  - A failed load: a retry bar, never a blank pane.

### 7.2 Interactions

- **Editor**: a dialog on desktop and a full-screen sheet on phones. The fields:
  - photo (click to choose an image; it is cropped to a square with a simple drag-to-position preview, and removable);
  - first and last name, with "More name fields" revealing prefix, middle name and suffix;
  - display name, filled from the name parts until the user edits it;
  - organization, department and job title;
  - emails, phones, addresses and websites: each a list of rows with a type select (Work, Home, Other, and for phones Mobile, Fax, Pager), add and remove;
  - birthday (day and month, optional year);
  - labels: chips with suggestions from the book;
  - notes;
  - the address book (on create).

  Save sends one `ContactCard/set`. Validation is inline: an email that does not look valid is marked but still allowed (the server keeps what clients store, and so does the editor), and the card needs a name, organization or email.
- **Editing a card made elsewhere.** Fields the editor does not show are kept on the server (section 5.3). A one-line note says so on cards that have such data ("This contact has more details from another app; they are kept").
- **Groups**:
  - "New group" asks for a name.
  - "Add to group" on a selection offers the book's groups and "New group…". Only cards of the same book can be added; for others the menu explains why.
  - Removing a member never deletes the contact.
  - Deleting a group asks "Delete the group? The contacts stay".
- **Import**: a dialog with a drop zone or file picker (`.vcf`, at most 5 MB), the target book, and duplicates ("Skip", "Replace", "Keep both"). It then shows a progress bar, then the summary: "214 imported, 3 skipped (already there), 1 could not be read", with details on demand.
- **Export**: of one contact, a selection (the selected cards, one request per card concatenated in the browser), or a book, through the download URLs of section 5.8. The file is named after the book or contact.
- **Share dialog**: the calendar's `ShareDialog` pattern. It lists people with access, each with a "Can view" / "Can edit" select and remove, and has a field to add someone (`Principal/query`; local users only, and it says so when an outside address is typed).
- **Delete**: with confirmation, naming the count ("Delete 3 contacts?"). An Undo toast lasts 5 seconds, and the request is sent when it expires, as calendar moves do.
- **"New message to this contact"** switches to Mail and opens a composer addressed to the contact (section 7.5).
- **Directory cards**: the detail pane is read-only. "Add to my contacts" copies the name, emails, phones, title and department into a new card in the default book (a new UID) and opens it in the editor.

### 7.3 "Connect a device"

A dialog, like the calendar's:

- The CardDAV address (`davUrl` from the session made absolute), the user name, and the principal URL (`/dav/principals/<acct>/`, for Apple setups that need it), each with a copy button.
- Notes:
  - "Apple Contacts shows your default address book; the directory is searched as you type."
  - "On Android with DAVx5, choose 'Groups are separate vCards'."
  - "In Outlook, use CalDav Synchronizer with the address of one address book," with a list of each book's full URL.

### 7.4 Photos

Choosing a photo reads the file in the browser. The steps:

1. Refuse anything that is not an image (`image/*`), and anything over 20 MB before decoding.
2. Draw the chosen square into a canvas of at most 512 × 512 pixels.
3. Encode it as JPEG at quality 0.85. If the result is over 256 KiB, retry at 0.7, then at 384 pixels.
4. Upload it (`/jmap/upload`) and put its `blobId` in `media.photo`.

There is no new dependency. EXIF orientation is honoured, because
`createImageBitmap` applies it by default in current browsers
**(unverified for all supported browsers; check in the Playwright browsers
and Safari)**. The upload never contains EXIF metadata, because canvas output
has none.

### 7.5 Recipient autocomplete and "Add to contacts"

- **Source.** `compose/addresses.ts` gains `ContactsSource` (id `contacts`), which calls `Recipient/suggest` with `limit: 8`, debounced 150 ms, and cancels stale requests. `ComposeProvider` puts it first, before the existing `SeenAddressSource`. The seen addresses stay as a fallback for mail loaded in this session, and `AddressBook` already merges and deduplicates.
- **The `EmailAddress` type** gains optional `source`, `isGroup`, `memberCount`, `contactId` and `accountId` fields, carried through to the option rendering.
- **Options** show the avatar, the name, the address, and a small source mark with an accessible label:
  - a person icon for own contacts;
  - a people icon with the owner's name for shared books;
  - a business icon, "Directory";
  - a history icon, "Recently used".

  Groups show "Group · 6 members".
- **Choosing a group** calls `ContactGroup/expand` and inserts one chip per member. If that makes more than 100 recipients (the server's submission limit), it inserts none and says "This group has 140 members; a message can go to at most 100". Unresolved members are reported in a toast ("1 member has no address").
- **Forgetting a recent address**: a recent suggestion shows a remove button on hover or focus, and Shift+Delete on the highlighted option does the same. It calls `Recipient/forget` and drops the option. The control is labelled "Remove from suggestions".
- **The calendar's attendee field** (`EventEditor`) may switch its `PrincipalSource` to `ContactsSource`. That is the calendar package's choice and not required here.
- **Compose from People.** The composer lives inside the Mail module today. `ShellContext` gains `compose(draft: { to?: EmailAddress[]; cc?: EmailAddress[] })`, which:
  1. stores the draft as a pending intent in `AppShell`;
  2. switches to Mail;
  3. lets `MailModule`, which reads the intent on mount and on change (`takeComposeIntent()`), open a composer with it.

  This is package C's change in `shell/` and `mail/MailModule.tsx`.
- **"Add to contacts" in the reading pane.** In `ReadingPane.tsx`, the sender name and the names in `AddressList` are rendered by a new `mail/AddressChip.tsx`. That is a button with the name, which opens a popover with:
  - the avatar, name and address;
  - **Add to contacts**, or **Open contact** when `ContactCard/query` with the `email` filter (exact) finds one in the own account;
  - **New message**;
  - **Copy address**;
  - for directory members, **View in directory**.

  "Add to contacts" opens a small form (name split into first and last at the last space, the address, and the book, defaulting to the default book) with Save and "More details", which opens the full editor. The chip has an `adornment` slot for the crypto design's badges (section 3.5).
- **Keyboard**: the chip is a button. `Enter` opens the popover, and `Escape` closes it and returns focus.

### 7.6 Keyboard

| Key | Action |
|---|---|
| `n` | New contact |
| `g` | New group |
| `j` / `k`, arrow keys | Next / previous contact |
| `Enter` | Open the focused contact |
| `e` | Edit |
| `m` | New message to the focused contact (or the selection) |
| `Delete` / `Backspace` | Delete (with confirmation) |
| `x` | Select or deselect the focused contact |
| A letter, in the list | Moves to the first contact starting with it (listbox type-ahead) |
| `Escape` | Close the editor, popover or selection |
| `/` and `?` | Search and shortcut help (shell) |

The shortcuts appear in the shell's shortcut dialog under "People".
Single-letter shortcuts are off while typing, as in Mail.

### 7.7 Accessibility

- The book list is a tree (`role="tree"`, groups as expandable items), and the contact list a `listbox` with `aria-multiselectable`. Both use roving `tabindex`.
- A row's accessible name is complete without sight: "Ana García, Example, ana@example.org", or "Analytics team, group, 6 members".
- The jump bar is a `navigation` landmark ("Jump to letter"). Each button reads "M, 12 contacts". After a jump, focus moves to the first contact of that letter.
- The editor's repeated rows (emails, phones…) are fieldsets with a legend. Their add and remove buttons name the row ("Remove phone 2").
- Imports, deletions and group changes are announced through a polite live region ("3 contacts added to Analytics team").
- Avatars are decorative (`aria-hidden`); the name carries the meaning.
- Contrast and target sizes follow the calendar's rules (4.5:1 text, 24 × 24 px targets, 44 × 44 on touch). Axe runs on every view and dialog, in LTR and RTL.

### 7.8 Internationalisation

- **Text.** All text goes through Lingui. New strings land in `en` and `es`; `ar` may trail, but the pseudo-locale run must pass.
- **Name display.** The setting "Show names as" offers First Last or Last, First. The default comes from the locale: family name first for `hu`, `ja`, `ko`, `zh` and `vi`. A card's own `FN` wins unless the user picked an order explicitly.
- **Sort.** The setting "Sort by" offers first name or last name. The default is first name, except family-first locales. The server sorts (section 2.9), and the client never re-sorts a window.
- **Jump bar letters** are the server's (they come from the data, not from a fixed A–Z). Cyrillic, Greek or other non-Latin names produce their own letters, after the Latin ones in code-point order. The bar is mirrored in RTL and sits at the inline end.
- **Phone numbers and addresses** are shown as stored, isolated with `<bdi>` and `dir="ltr"` for numbers and emails, so they read correctly inside RTL text.
- **Dates**: birthdays use `Intl.DateTimeFormat` with the Gregorian calendar, as the calendar module does.
- **Directory label.** "Directory" and "My contacts" are translated by the webmail. The server's names for the directory account and book are not shown.
- **Settings.** New settings in `settings.ts`: `peoplePaneWidth`, `peopleListWidth`, `peopleHiddenBooks`, `peopleSort` (`"given" | "surname" | "auto"`) and `peopleNameOrder` (`"auto" | "givenFirst" | "surnameFirst"`). The People page of the settings sheet holds the last two and "Clear suggested addresses" (`Recipient/forget` with null, after a confirmation).

### 7.9 Phone layout

Below the `md` breakpoint:

- One pane at a time: books (a drawer from the top bar), the list, then the detail as a full-screen page with a back arrow.
- The jump bar stays on the inline-end edge, with touch targets of 44 px (letters are grouped when the screen is short: "A–C").
- A floating action button creates a contact.
- The editor is a full-screen sheet with the Save button in its top bar.
- In the detail page, "Call" and "New message" are large buttons under the header.
- Swipe actions are not in v1. Long-press on a row starts selection.

---

## 8. Security and abuse

- **Authentication and CSRF.** CardDAV keeps CalDAV's model: Basic over TLS, the session cookie ignored, a foreign `Origin` refused, and the login limiter. JMAP keeps the web model: cookie, CSRF header, same origin.
- **Isolation.**
  - Every operation takes an `Actor`, and permissions are checked in one function (section 3.4).
  - Strangers get "not found".
  - A directory is visible only to accounts of the same organization: the `dir-<org>` id of another organization is `accountNotFound`, and its DAV paths do not exist.
  - Shares and the directory are checked again on every request, so a revoked share or a hidden entry disappears at once.
- **Parsing hostile input.**
  - `rp-vcard` enforces the size, line, member and token limits before allocating per item.
  - Unfolding is linear.
  - There is no recursion: groups refer by UID and are never expanded recursively. A group whose member is another group expands that member to nothing ("unresolved").
  - Base64 is decoded only on output paths that need bytes (photo download, conversion).
  - `parse` and `parse_many` get a fuzz target and a mutation test, like `rp-ical`.
- **Photos and other binaries.**
  - Bytes are served only through the download path, with `attachment`, `nosniff` and `CSP: sandbox`.
  - Only the four image types are labelled as images.
  - The webmail displays them through object URLs in `<img>`, where scripts cannot run (SVG is not one of the accepted types).
  - Remote `PHOTO` URLs are never fetched: no server-side request forgery, and no tracking pixel when a contact is opened.
  - `KEY` and `SOUND` values are never interpreted.
- **XSS.** Every card field is rendered as text. Links in notes and websites become anchors only for `http(s)`, with `rel="noopener noreferrer"` and `target="_blank"`. `tel:` and `mailto:` links are built by the webmail, never taken from data.
- **Directory harvesting.**
  - An authenticated user can see the whole directory of their organization; that is its purpose.
  - Enumeration is still kept to what clients need: no "export directory" blob, a 50-result search-only gateway for Apple, a 2-character minimum on gateway queries, and the suggest rate limit.
  - `View::PublicRestricted`, for future anonymous LDAP, allows only exact-address lookups with one result.
  - Hidden and disabled accounts are never returned, not even by `keys_for`.
- **Recent recipients are personal data.** They are kept on the server so they follow the user. They are:
  - bounded (500 rows, 365 days);
  - never synced;
  - never visible to anyone else, including administrators through the API;
  - deletable one by one or all at once;
  - deleted with the account.

  The privacy note of the webmail should mention them. The upside is that autocomplete works from any device without the browser keeping a history.
- **Abuse through sharing.** A share can name any local user, as with calendars. The sharee can remove it from their list. Shares do not notify by email in v1, so they cannot be used to send mail.
- **Imports.** Each import is bounded (5 MiB, 5,000 cards, batches of 200) and runs within the account's write lock per batch. Repeated imports are bounded by the cards-per-book limit.
- **Keys published in the directory** are limited to 4 per account and 64 KiB each. They are written only by the account itself, through `publish_directory_keys`, which the crypto design calls after its own checks. Contacts never vouches for a key; it reports where each one came from (`source`).
- **Denial of service on search.** Every search path uses the token index, with limits on results. Filters without an indexable term are refused on large directories (`FilterTooBroad`).

---

## 9. Work split

Three packages, built in parallel from this document.

### 9.1 Package A — storage, domain core, directory and CardDAV (server)

**Owns**

- New crates `crates/rp-vcard` and `crates/rp-contacts` (everything except `src/suggest.rs` and `src/recent.rs`, which are B's).
- `crates/rp-store/src/contacts.rs` (types and the `ContactStore` trait) and `crates/rp-store-postgres/src/contacts.rs` (its implementation; plain SQL as for calendars).
- Migration **`0012_contacts.sql`**, exactly as in section 2.3.
- The account-transaction changes in `rp-store-postgres/src/ops.rs`:
  - `create_account` (default book, directory entry);
  - `update_account` (directory mirror and `AccountUpdate::directory`);
  - `add_address` and `delete_alias` (emails);
  - `delete_account` (section 2.12).

  The `rp-store` types `DirectoryUpdate` and the `directory` fields on `AccountUpdate`, `NewAccount` and `AccountInfo` are A's too.
- CardDAV in `crates/rp-dav`: path variants, properties, methods, reports, the gateway, version negotiation and the `addressbook` DAV token. `Dav::new(Option<Calendars>, Option<Contacts>)`.
- In `rp-http`: `/.well-known/carddav`, and passing `Contacts`.
- In `rustpost`:
  - the `[contacts]` section (`enabled`, `dav_directory`);
  - constructing `Contacts`;
  - `index_directory` every 10 seconds and `purge` hourly on every node.
- `Cargo.toml` workspace entries. No `deny.toml` change is needed: `unicode-normalization` is already allowed, and no wrapped crate is added.
- `interop/carddav.py` and its CI step, with its line in the README's development table.

**Mocks**: nothing from B. A ships `keys_for` and `publish_directory_keys` as working code over its tables. B's two modules start as stubs that A's `Contacts` calls, returning empty results.

**Tests to deliver**

- **`rp-vcard`**:
  - The parser/writer round trip is byte-identical on a corpus of cards in each target client's style, written by hand from the RFCs and client documentation: Apple 3.0 with `itemN.X-ABLabel`, `X-ABADR`, a photo and a group; Thunderbird 4.0; DAVx5 4.0 groups; CalDav Synchronizer 3.0 with `X-AIM` and a distribution list; Google-style 3.0; a 2.1 file with quoted-printable for import.
  - 3.0 ↔ 4.0 conversion and back equals the original.
  - Placeholder extraction and expansion are byte-identical.
  - Limits.
  - Folding and tokens, including accents, `ß`, CJK and right-to-left scripts.
  - Every editor leaves untouched lines byte-identical.
  - A fuzz target for `parse` and `parse_many`, plus a mutation test in the regular suite.
- **`rp-store-postgres` conformance tests** for every `ContactStore` method, including:
  - concurrent PUTs with `If-Match` (exactly one wins);
  - UID uniqueness under concurrency;
  - tombstones and the floor;
  - blob references counted up and down;
  - account deletion leaving no rows, and the directory tombstone;
  - directory change sequence under concurrent account changes in one organization (no lost update, strictly increasing);
  - crossed shares not deadlocking.
- **`rp-contacts`**: the permission table of section 3.4 as a table-driven test; group resolution; search against a naive scan on random data; directory visibility (hidden, disabled, other organization).
- **`rp-dav`**: request/response tests for every method and report of section 4, with the exact XML of the preconditions.
- **Interop script** `interop/carddav.py`. It uses the Python standard library only and runs like `caldav.py`. It plays each client's documented sequence:
  - discovery from `/.well-known/carddav` to the book list (default first);
  - MKCOL of a book;
  - PUT with `If-None-Match: *`, a conflicting PUT (412), and a UID conflict in another book (403 body checked);
  - an Apple 3.0 group and a 4.0 group;
  - GET with `Accept` versions;
  - `address-data version` in multiget;
  - `sync-collection` from empty, after changes, after deletes, with `nresults`, and with a stale token;
  - ctag and ETag listing;
  - `addressbook-query` with `text-match`;
  - `CS:me-card` set and read;
  - the directory: a user added, renamed, hidden and deleted through the admin API, seen by sync as added, changed, removed and removed, with the sync token moving the same for two different users of the organization;
  - the gateway refusing Depth 1 listing and sync, and answering a query;
  - a photo over 8 KiB round-tripping byte for byte;
  - a share created through JMAP (or the database until B lands, as `caldav.py` did) appearing read-only and read-write;
  - Basic auth failures, a foreign `Origin`;
  - two server processes on one database.

### 9.2 Package B — JMAP contacts, suggestions, recent recipients, keys, admin API (server)

**Owns**

- **In `crates/rp-jmap`**:
  - new modules `address_book.rs`, `contact_card.rs`, `jscontact.rs` (JSContact ⇄ `rp_vcard::Card`, including applying a patch to the vCard model), `directory.rs` (the `dir-<org>` account), `recipient.rs` (`Recipient/*`), `contact_group.rs`, `contact_import.rs`, `contact_index.rs` and `contact_key.rs`;
  - the dispatch, capability and session changes (the `1-<c>-<a>` state, shared accounts that carry either capability, `Principal/*` without calendars);
  - ids and blob ids in `ids.rs`;
  - downloads of `X`, `XA`, `XG` and `Y` blobs.
- **In `rp-contacts`**: `src/suggest.rs` (the scoring of section 3.4) and `src/recent.rs` (`SubmitObserver` and `forget_recent`).
- **`rp-mail`**: `SubmitObserver` and the call in `submit_from`. **`rp-mime`**: `header_addresses` if it is missing.
- **`rp-admin-api`**: the `directory` object on `User`, the `PATCH`/`POST` fields and validation, and `?directory=` on the list (section 6), with their OpenAPI annotations.
- **Docs**: `docs/web-api.md` (a short section pointing to section 5 here) and `docs/admin-api.md` (the `directory` object).

**Mocks**: until A lands, an in-memory `Contacts` double for the operations
B calls, built on the `rp-vcard` signatures of section 3.1. A delivers
`rp-vcard` first (see the order below).

**Tests to deliver**

- **JSContact conversion**:
  - round trips for every property of section 5.3, on 3.0 and 4.0 cards;
  - a JMAP update of one property leaves every other vCard line byte-identical (the projection rule), on cards in each client's style;
  - map keys with `PROP-ID` and without;
  - the birthday without a year in both versions;
  - photos by upload.
- **`ContactCard/query` and `get`**: every filter and sort, paging with `position`, `ContactIndex/get` positions matching query positions, the directory account (other organization refused, hidden entries never returned), and every SetError.
- **Suggestions**: the scoring table of section 3.4 as a table-driven test; merge of the same address across sources; groups; the rate limit.
- **Recent recipients**: collected from a web send and an SMTP submission with names from `To`; the 500-row cap; forget one and forget all; never present in `ContactCard/query`.
- **Admin API**: directory fields, validation, the domain-admin scope, and `?directory=hidden`.
- **End to end** in `interop/e2e.py` (new `test_contacts`):
  - a contact created through JMAP appears over CardDAV, and one PUT over CardDAV appears in JMAP;
  - an Apple-style 3.0 group edited through JMAP keeps its X- form;
  - an import of a 3-card `.vcf` with one duplicate;
  - a send to a new address makes it a suggestion, and forgetting removes it;
  - a hidden user disappears from `Recipient/suggest` and from `ContactCard/query` in the directory account;
  - `ContactKey/get` returns a `KEY` from a personal card and a published directory key.
- **A model-based test** with random operations through CardDAV (A's layer) and JMAP on the same account, checking both read the same cards afterwards. It runs once A and B are both merged; it is the contacts counterpart of the calendar one, which that design planned and has not written yet.

### 9.3 Package C — webmail People module, compose and console (web repository)

**Owns**

- `apps/webmail/src/people/**`: the module, book list, list, jump bar, detail, editor, group views, import, share and connect dialogs, photo handling, store and requests. Plus the `people` entry in `shell/modules.ts`, the new settings and their People page in the settings sheet, and the shortcut list.
- `apps/webmail/src/compose/addresses.ts` (`ContactsSource`), the option rendering and group expansion in `compose/RecipientField.tsx`, and the source order in `compose/ComposeProvider.tsx`.
- `apps/webmail/src/mail/AddressChip.tsx` and its two insertion points in `mail/ReadingPane.tsx`. Also `ShellContext.compose` with the intent handling in `shell/AppShell.tsx` and `mail/MailModule.tsx`.
- `packages/jmap-client/src/contacts.ts`: the types (`AddressBook`, `AddressBookRights`, `ContactCard`, `Name`, `EmailAddressEntry`, `Phone`, `Address`, `Media`, `Suggestion`, `Expansion`, `ImportReport`, `LetterIndex`, `ContactKey`), the methods in `MethodMap` and the capability constants.
- `apps/webmail/src/mock/contacts.ts`: a mock answering every method of section 5 from memory. It must include:
  - an own book of about 300 sample contacts with photos (generated initials images), groups in both stored forms, and a shared book;
  - a directory of 2,000 entries, so the jump bar and virtualization are exercised;
  - recent recipients fed by mock sends;
  - import of `.vcf` text (a small parser in the mock only, compiled out of production builds as the mock is).
- `apps/admin`: the Directory section of the user page and the list chip and filter (section 6.2), with its mock data.
- Locale catalogs (`messages.po`, `admin.po`); Playwright and axe specs.

**Mocks**: the whole server, through the existing mock modes. C needs no server until integration.

**Tests to deliver**

- **Vitest**: name display and sort-order resolution per locale; editor ⇄ JSContact conversion of the form (create and update requests asserted against section 5.5); the jump bar's position math; photo resizing (dimensions and the size fallback, with a canvas stub); suggestion option rendering per source; group expansion with the 100-recipient rule.
- **Component tests with the mock**:
  - create, edit and delete;
  - group membership;
  - import summary;
  - the share dialog;
  - "Add to contacts" from the reading pane;
  - forgetting a suggestion;
  - "New message" from People opening a composer in Mail.
- **Playwright against the mock**:
  - daily use by keyboard only: find a contact, edit it, create a group, email the group, add a sender to contacts;
  - axe on every view and dialog;
  - LTR and RTL screenshots of the list with the jump bar and of the editor;
  - the phone viewport.
- **After integration**: a Playwright run against a real server. A contact created in the webmail is read over CardDAV with a fetch from the test, a send makes a suggestion, and a directory search finds another user.

### 9.4 Order of integration

1. **A, first week**: `rp-vcard` with the API of section 3.1, merged alone. B starts on it.
2. **A**: migration 0012, the store, the `rp-contacts` core with the directory, and CardDAV. Merged when `interop/carddav.py` passes. CardDAV then works for personal books, sharing (through the database) and the directory.
3. **B**: JMAP methods (usable as soon as step 2 is in), then suggestions and recent recipients, then the admin API. Merged in that order; each step keeps `main` working.
4. **C** develops against its mock throughout, switches to the real server after step 3's JMAP part, and is merged in the web repository when the real-server Playwright run passes.
5. The cross-protocol model test and the manual client pass (9.5) close the feature.

**Migration numbers** are fixed by allocation: contacts **0012**, Sieve 0013,
crypto 0014. Migrations are applied in order, so 0012 must merge before 0013
and 0014 reach `main`, or the later ones must be renumbered after it. A
merges 0012 at step 2. If Sieve or crypto is ready first, they wait for it
or the three designs agree on a new order. C has no migration.

### 9.5 Real clients to try by hand

Each is tried against a server with a real certificate, two local users in
one organization, and one user in a second organization. Results, and
corrections to section 4.10, go into this document.

| Client | Must be tried |
|---|---|
| Apple Contacts on macOS (current) | Add the account by server name; the default book appears; create, edit and delete with a photo; a group with members; set "This is my card"; the directory search from Contacts and from Mail's To field; a card edited in the webmail updates; a week of background sync without duplicates |
| iOS Contacts (current) | The same, plus whether several books appear, and whether a webmail-created group appears |
| Thunderbird (current ESR) | Discovery by user name lists own, shared and directory books; read-only books are not editable; a 4.0 card round-trips unchanged; the directory syncs and a hidden user disappears |
| DAVx5 (current) with the stock Contacts app | Login by URL and by email address; "separate vCards" groups both ways with Apple-made groups; photos; a read-only shared book |
| Outlook classic with CalDav Synchronizer (current) | Sync both ways; a distribution list in each of the two group formats shows as a group in the webmail and can be expanded in compose |
| The webmail | Autocomplete ranks a frequent correspondent first; the other organization's users never appear |

---

## 10. Risks and open questions

Each item was not verified while writing this. Until it is, the design
takes the stated assumption.

| # | Question | Assumption | How to verify |
|---|---|---|---|
| 1 | Does iOS Contacts show several address books of one CardDAV home, and which is "first" on macOS: the first in the Depth 1 response, or something else? | macOS: the first listed; iOS: unknown | Manual pass (9.5). If macOS picks another, move the default book to wherever it looks (e.g. the lowest href) |
| 2 | What `addressbook-query` does Apple send to the directory gateway, and does it honour the 507 truncation? | Any `prop-filter`s with `contains`/`starts-with`; it accepts truncation | Log the gateway requests during the manual pass; adjust the indexable properties in 4.5 |
| 3 | Does Apple ever send vCard 4.0, and does it read 3.0 groups created by the webmail? | 3.0 only; yes | Manual pass. Webmail-created cards are 3.0 to make this safe |
| 4 | Does any target client copy a contact into a second book keeping its UID (refused here by per-account UID uniqueness)? | No | Copy in Thunderbird, DAVx5 and Apple during the manual pass. If one does, give the copy a new UID on PUT (the stored text then differs and no ETag is returned), rather than refusing |
| 5 | Does DAVx5 ask for `address-data version="4.0"` once it sees 4.0 in `supported-address-data`, and does it upload 4.0? | Yes | Log its requests; the conversion of 4.7 covers both answers |
| 6 | Does CalDav Synchronizer's "vCard with KIND:group" member list carry `CN` parameters we can show? | Names come from matching cards in the book | Inspect a PUT from it |
| 7 | Does Apple need anything else for the me card (it crashed with servers lacking it, per sabre.io)? | `CS:me-card` PROPPATCH and PROPFIND suffice | Manual pass: "Make this my card" and restart Contacts |
| 8 | Is `CS:getctag` plus `sync-collection` enough for macOS, or does it also need Apple's `bulk-requests` or other CalendarServer properties? | Enough | Manual pass; watch for repeated full listings in the log |
| 9 | Is `principal-address` read by any client? | Harmless either way | Log during the manual pass |
| 10 | Folded code-point sort order is acceptable for Spanish and CJK users | Acceptable for v1 | Feedback; if not, compute ICU collation keys in Rust (`icu_collator`; check license and size) into `sort_given`/`sort_surname`, with no schema change |
| 11 | Is the 8 KiB threshold for moving binaries to the blob store right? | Yes | Measure the corpus of the manual pass: the size of photos per client |
| 12 | Does `createImageBitmap` apply EXIF orientation in every supported browser? | Yes in current Chromium, Firefox and Safari | Playwright with a rotated JPEG in Chromium and WebKit |
| 13 | RFC 9610's `text`/`name` filters are substring matches; ours are word-prefix | Acceptable; no third-party JMAP client is targeted | Re-read if a third-party JMAP client is ever supported |
| 14 | Should Apple receive the directory as a book too (the home's `directory/` collection is not the first, so macOS ignores it)? | No, the gateway serves Apple | Manual pass: check Mail's autocomplete finds directory users |
| 15 | Scale of the directory token job and of `sync-collection` on 10,000 entries | Fine at S1 | A load test in the M11 style: 10,000 accounts, rename 100, measure the job and a client's sync; and a full sync's time |
| 16 | `unicode-normalization` stays available and licensed as today | Yes (already in the lock file through other crates) | `cargo deny check` |
| 17 | `vcard-rs` (pimalaya) as a later replacement for our codec | Revisit after 1.0 | Compare its round trip on package A's corpus when it reaches 1.0 |
| 18 | The web repository has no npm license check | No new npm packages are added by this design | Adding a license check (e.g. a script over `package-lock.json` against the server's allowlist) is a separate task for the web repository |
| 19 | Migration order across the three parallel designs (0012 before 0013 and 0014) | Contacts merges its migration first | Coordinate at merge time (section 9.4) |

Known limits accepted for v1, not questions:

- Apple users see one address book.
- Shared books are not merged into "All contacts".
- Group members must be in the same book when added from the webmail.
- No contact photos in the mail list or the directory.
- Recent recipients are kept for 365 days unless forgotten.
- Directory entries carry only what administrators fill in.
