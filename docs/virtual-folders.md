# Notes folder: what an assistant writes for the user

An assistant connected over MCP (docs/mcp.md) can write notes for the user: a
brief before a meeting, the summary of a day, a note, a task list. Notes land
in one folder, **IA**, that the webmail, IMAP clients and JMAP clients show
like any other. This is the "virtual folders" item of docs/mcp.md section 8;
this document closes its open questions.

## 1. Decisions

| Topic | Decision |
|---|---|
| Folder | One per account, created on the first note. Its name is `IA`; if the account already has a folder by that name, `IA 2`, `IA 3`, and so on. The server knows it by its role, `notes`, never by its name. The webmail shows it with its own icon and a translated label |
| Subfolders | None. Nobody creates a folder under it, renames it, or moves it. The assistant never creates folders |
| Storage | A note is a real message, appended through the same store path as any other, in the IA folder. IMAP, JMAP, search, quota and backups need nothing new. A row in `note` next to the message records what the message alone cannot: kind, author, key, sources |
| Who writes | Only the `write_note` tool. IMAP APPEND, COPY and MOVE, JMAP `Email/set` and `Email/import`, Sieve and delivery cannot place a message there |
| What the user can do | Read, mark, flag, delete, move or copy notes out and back in (undo, restore from Trash), delete the folder. The folder comes back with the next note |
| Kinds | A fixed list: `brief`, `summary`, `note`, `tasks`. Shown as a keyword (`$brief`, `$summary`, `$note`, `$tasks`; keywords are stored in lower case), as a subject prefix (`[Brief] ...`), and as tabs and chips in the webmail |
| Format | The assistant writes Markdown. The server sends it as `multipart/alternative`: the Markdown as text, and HTML it renders itself, where raw HTML is shown as text, an image as its description, and a link other than `http`, `https` and `mailto` as its text |
| Sender | Set by the server: `From: "<client name> (assistant)" <assistant@rustpost.invalid>`, `To:` the user. `.invalid` (RFC 2606) is nobody's domain, so a note cannot pass for mail from a person and a reply goes nowhere. The name keeps only letters and digits of any script, spaces and common ASCII punctuation, so it cannot read as an address, be reordered or look empty |
| Replacing | A note may carry a `key` (`daily-2026-12-10`). Writing again with a key the same client used replaces its note, so a regenerated summary or a retried call does not leave two |
| Links | `about`: the messages the note is about; the webmail shows the note as a card on top of each of them. `sources`: the messages it drew on; the webmail lists them ("Based on 5 messages") |
| Lifetime | Notes do not expire. They stay until the user deletes them |
| Revocation | Removing a connected app can also take the notes that app wrote out of IA. So can a separate action for an app that has notes but no grant left (its access expired, or it was removed without them) |
| Scope | `folders:write`, reserved in docs/mcp.md. It does not imply `mail:write` or `mail:read`: an assistant may write notes without touching mail. `folders:read` stays reserved |
| Scheduling | RustPost does not run the assistant. "Every evening" is a scheduled task on the assistant's side |

## 2. Rules

The store keeps these under any interleaving of requests from every
protocol; each is checked by the model test of section 8.

1. The IA folder holds only notes: every message in it has a `note` row.
   A new message gets there only through `write_note`; a note the user
   moved out may come back (undo, restore from Trash). A copy of a note
   made while the note is still in IA would be a new message, so it is
   refused as any other mail is.
2. An account has at most one IA folder, and it has no children. It cannot
   be renamed or moved, and no folder can be created or renamed under it.
3. A note's attribution (client, grant, kind, sources, about) is the one
   `write_note` recorded and never changes.
4. For one account, client and key there is at most one note holding that
   key. Writing with a key replaces the note holding it: the old message is
   destroyed if IA is its only mailbox, and otherwise (the user also put it
   somewhere) it keeps its message and loses the key. Two writes with one
   key end with one note holding it.
5. A `write_note` that commits after the grant it runs under was removed
   writes nothing. So after "remove the app and its notes" returns, no note
   its client wrote before is left in IA, and none of that grant appears
   later. That holds also when the grant went first some other way (it
   expired, the app revoked it, another tab removed it): the request names
   the client.
6. Removing an app's notes takes each note of that client out of IA: a
   note only in IA is destroyed, a note the user also filed elsewhere stays
   there. Nothing else changes. The count connected apps show is exactly
   what this takes.
7. A `fileinto` (or `fileinto :create`) aimed at IA or below it is treated
   as a mailbox that does not exist: the message goes where the rule's
   default goes, and the delivery does not fail.

Rules 1 to 6 are enforced in the store (`rp-store-postgres`), in the
transaction that makes the change, under the account lock, so no protocol
can skip them. Protocol layers check too, to answer with the right error.
Rule 7 is Sieve's: it never sees the folder (section 4).

A node from before migration 0022 that is still running knows none of
this: it can put mail in IA and folders under it, and nothing repairs that
later. In a rolling upgrade, let no app ask for `folders:write` until no
older node runs.

Lock order: the account lock (`lock_account`) before any `oauth_grant` row.
`write_note` takes the account lock, then reads its grant `FOR KEY SHARE`;
the removal of an app with its notes takes the account lock, then deletes
the grant. The other order deadlocks with a write on the same grant (a
direct test races the two). A plain removal (no notes) deletes the grant
without the account lock; a `write_note` holding the share lock makes it
wait, and one that comes after sees no grant (rule 5).

## 3. Storage

Migration `0022_notes.sql`:

```sql
CREATE TABLE note (
    account_id TEXT NOT NULL,
    email_id BIGINT NOT NULL,
    kind TEXT NOT NULL,            -- 'brief' | 'summary' | 'note' | 'tasks'
    client_id TEXT NOT NULL,       -- no foreign key: clients are cleaned up
    client_name TEXT NOT NULL,     -- as shown when the note was written
    grant_id TEXT NOT NULL,        -- no foreign key: grants are revoked
    note_key TEXT,                 -- NULL once replaced or never given
    about BIGINT[] NOT NULL,
    sources BIGINT[] NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (account_id, email_id),
    FOREIGN KEY (account_id, email_id) REFERENCES email (account_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX note_key ON note (account_id, client_id, note_key);
CREATE INDEX note_client ON note (account_id, client_id, created_at);
CREATE INDEX note_about ON note USING GIN (about);
```

The folder is a `mailbox` row with `role = 'notes'`. Ids in `about` and
`sources` are not foreign keys: a message may be deleted after a note named
it, and readers leave out ids that no longer exist.

## 4. Store

The `NoteStore` methods (rp-store trait, PostgreSQL):

- `write_note(NewNote) -> NoteWritten`: lock the account; read the grant
  `FOR KEY SHARE` (gone: `NoteWritten::GrantGone`); find the `notes` mailbox or
  create it (first free of `IA`, `IA 2`, ...); with a key, apply rule 4
  to the note holding it; append the message with its keyword; insert the
  `note` row. One transaction.
- `list_notes(account, NoteQuery) -> (Vec<NoteRecord>, total)`: by ids,
  client, kind, about, or whether in the folder; newest first; with
  position and limit.
- `notes_folder(account)` and `note_authors(account)` (the clients with
  notes in the folder and how many, for connected apps).
- `delete_grant_with_notes(account, grant, client)`: lock the account;
  delete the grant (if it is the account's and still there); take the
  client's notes out of IA (rule 6). One transaction.
- `remove_client_notes(account, client)`: the same removal for a client
  with no grant left.

Existing paths gain a check:

- `deliver` (so APPEND, `Email/set` create, `Email/import`, Sieve) refuses
  a `notes` mailbox with `Refusal::NotesMailbox`, unless the caller is
  `write_note`. `add_placement` (COPY, MOVE, `Email/set` update, the IMAP
  rename of INBOX, a new email's other mailboxes) refuses it unless the
  email is a note.
- `insert_mailbox` and `relocate_mailbox` refuse a parent that is the
  `notes` mailbox (`Refusal::NotesMailbox`), so nothing lies under it;
  `relocate_mailbox` already refuses to move a role mailbox.
- `destroy_mailbox` allows the `notes` role, as it allows a plain folder.

`Refusal::NotesMailbox` reads "Only notes can be put in the notes folder"
and maps to IMAP `NO [CANNOT]` and to JMAP `forbidden` (Mailbox/set) or
`invalidProperties` on `mailboxIds` (Email/set, Email/import).

Sieve planning, and a run on a folder, leave the notes mailbox out of the
mailboxes they can find, so rule 7 falls out of the existing "missing
mailbox" path. `fileinto :create "IA"` finds the name taken when the
delivery creates it and goes to the default; `:create` under it is refused
by the store and goes to the default too.

## 5. The message

```
From: "Claude (assistant)" <assistant@rustpost.invalid>
To: <the account's address>
Subject: [Summary] Wednesday 10 December
Date: ...
Message-ID: <uuid@rustpost.invalid>
X-RustPost-Note: summary
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary=...

text/plain: the Markdown, then
  --
  Written by Claude through MCP.
  Based on: <subject> (<date>), ...       (at most 20, then "and N more")

text/html: the rendered Markdown and the same footer
```

The client name comes from the client's metadata, so it is cleaned: only
the characters of section 1 kept, at most 64 of them, RFC 2047 encoded when not ASCII.
The subjects in the footer are those of the user's own messages.

Markdown rendering uses `pulldown-cmark` (MIT) with tables,
strikethrough and task lists. Raw HTML is written as text, an image as its
alt text, a link with another scheme as its text; task list markers become
☐ and ☑.

## 6. MCP tools

| Tool | Scope | What it does |
|---|---|---|
| `write_note` | `folders:write` | `kind`, `title` (at most 200 characters), `body` (Markdown, at most 100,000 characters), optional `key` (at most 100 characters of `A-Za-z0-9._-`), optional `about` (at most 20 email ids) and `sources` (at most 100 email ids). Unknown email ids are an error. Answers `id`, `mailbox_id`, and `replaced` (the id of the note it replaced, or null) |
| `list_notes` | `folders:write` | The calling client's own notes, newest first, paged (at most 50): id, key, kind, title, created, and whether it is still in IA. Lets the assistant find "today's summary" without `mail:read` |

Errors the model can act on: an unknown kind, an empty or too long title or
body, a key with other characters, more ids than allowed, an id that is no
email id, ids of emails that do not exist ("it may have been deleted"), and
a grant removed while the call ran. In each case nothing is written. MCP's
`list_mailboxes` calls the folder's role `notes`.

`search_emails` without `mailbox_id` leaves IA out, as it leaves out junk
and trash, so a summary is not built from earlier summaries unless the
assistant asks for that folder.

Retries: `write_note` with a key is idempotent in effect (rule 4). Without
a key, a call that ends without an answer may have written its note; the
tool description says so and recommends a key.

## 7. JMAP and the webmail

Capability `https://rustpost.org/ns/jmap/notes`.

- `Mailbox` gains `isNotes` (true for the IA folder). Its `role` stays
  null, as RFC 8621 only allows registered roles, and `myRights` has
  `mayAddItems`, `mayCreateChild` and `mayRename` false. `mayAddItems` is
  about mail: a note that was moved out may be put back all the same, which
  the webmail does for an undo.
- `Note/get`: ids are email ids (an email that is not a note is in
  `notFound`), so `#ids` of an `Email/query` works. Properties: `id`,
  `kind`, `key`, `clientId`, `clientName`, `createdAt`, `about`, `sources`
  (ids that still exist), `inNotesFolder`. `state` is the Email state.
- `Note/query`: filter `kind`, `about` (an email id), `clientId`,
  `inNotesFolder`; newest first; `position` and `limit`.

Connected apps (docs/mcp.md 6.3): each grant gains `notes`, the number of
notes of its client in IA, and `DELETE /api/oauth/grants/{id}` accepts
`removeNotes=true` with `clientId`, the app whose notes go (rules 5 and 6;
400 without it). The list gains `noteAuthors`, the
clients with notes in IA and no grant left, each with `clientId`,
`clientName` and `notes`; `DELETE /api/oauth/notes?accountId=...&clientId=...`
takes such a client's notes out of IA (rule 6).

The webmail:

- shows IA with its icon, as "IA" in Spanish and "AI" in English, sorted
  after the role folders; it offers no "new subfolder", no rename and no
  drop target for it;
- in IA, tabs: All, Briefs, Summaries, Notes, Tasks; each row has its kind
  as a chip and the author;
- in a note, a banner "Written by Claude" and the list of sources, each a
  link to the message;
- on a message that notes are `about`, a card with the newest such note,
  collapsed to its first lines, with a link to the note;
- in Connected apps, when the app has notes, a checkbox "Also delete the N
  notes it wrote" on removal, and a list of apps that left notes but are
  no longer connected, each with a "Delete" button;
- undo of a move to Trash, and restore, bring a note back to IA.

## 8. Tests

- **Model test** (rp-store-postgres, seeded, against PostgreSQL): several
  accounts, clients and grants; random batches of concurrent operations:
  `write_note` with and without keys (some keys shared), IMAP-style
  append/copy/move into and out of IA, `Email/set` mailbox changes,
  create/rename of folders under IA, delete of IA, plain grant removal,
  removal with notes. After every batch, rules 1 to 6 are checked against
  the database, and rule 5 against a record of which writes committed
  after which removal. The seed and the trace are printed on failure.
- **Direct tests** for what the model cannot see: a write that waits for a
  grant deletion under way (the share lock), a note that comes back while
  other mail does not, a replaced note the user had filed, a removal that
  leaves filed notes where the user put them, notes of an app without a
  grant, removals racing writes on the same grants (the deadlock of the
  other lock order), a note filed elsewhere while its app's notes are taken
  out, and every query scoped to its account (email ids are
  per account, so the same number names another account's objects).
- **Mutation check**: each guard of section 4 removed in turn must fail the
  model test or a direct test. The count is in the pull request.
- **Protocol tests**: IMAP APPEND/COPY/MOVE/CREATE/RENAME answers; JMAP
  `Email/set`, `Email/import`, `Mailbox/set`, `Note/get`, `Note/query`;
  Sieve `fileinto` and `fileinto :create` into IA delivering to INBOX;
  `write_note` and `list_notes` (scope, limits, unknown ids, rendering,
  the From and Subject); connected apps with `removeNotes`.
