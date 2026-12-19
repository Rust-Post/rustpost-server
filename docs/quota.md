# Mail quota

Each account has at most one limit: `account.quota_bytes`, the octets its
mail may take. `NULL` is unlimited. An administrator sets it in the admin
API or the console (`quotaBytes`, docs/admin-api.md). Usage is
`account.quota_used`, the sum of `email.size` over the account's emails,
kept in the same transaction as every write that adds or drops an email.

Calendars, contacts, Sieve scripts and crypto data do not count (their own
limits are in docs/calendar.md, docs/contacts.md, docs/sieve.md and
docs/crypto.md).

## 1. Rules

1. **Usage is exact.** After every committed transaction, `quota_used`
   equals the sum of `size` of the account's emails. A message in several
   mailboxes is one email and counts once; a COPY that has to make a new
   email (the target already holds it) counts again.
2. **A write the user asks for never takes usage past the limit.** IMAP
   APPEND and COPY, JMAP `Email/set` create and `Email/import`, an
   assistant's note (MCP `write_note`) and local delivery from the queue
   are refused when `quota_used + size > quota_bytes`. The check and the
   addition are one SQL statement on the locked account row, so two
   writes running at once cannot both pass on the same room.
3. **A refused write leaves nothing behind:** no email, placement, blob
   reference, keyword, change log entry, queued redirect or vacation reply,
   and no moved counter. The whole transaction rolls back. What happens
   before it stays, as for any failed delivery: the message bytes in the
   blob store, which stay until blob garbage collection exists
   (docs/storage.md 1) and a folder a filter made with `fileinto :create`.
   A redirect the refused transaction would have queued gives back what it
   took of the sending rate: the refusal is the store's answer that
   nothing was written (docs/attachments.md 8). APPEND, JMAP and local
   delivery read the quota before they write the bytes, so they leave
   bytes behind only when another write takes the room in between (or a
   filter files several copies, or a redirect's fallback copy is kept by
   the daily redirect limit, which only the transaction knows); a refused
   note always leaves its bytes. A fallback kept because the redirect was
   refused before (its attachment, or the rate) is read like any filing.
4. **Mail accepted from outside is never lost to the quota.** Inbound SMTP
   decides at RCPT: an account with `quota_used + declared > quota_bytes`
   gets `452 4.2.2 mailbox full`, where `declared` is the `SIZE=` of MAIL
   FROM, at least 1. A recipient accepted at RCPT is stored after DATA
   even past the limit (rule 6 bounds by how much). At DATA, when no
   recipient can take the message, because each one's filters refuse it
   or would store it in a mailbox now without room for its real size,
   the whole message gets `452 4.2.2 mailbox full`. When one recipient can
   (it has room, or its filters discard or only redirect the message),
   every recipient gets it: SMTP has no way to refuse one recipient after
   DATA, and refusing all would hold up the others behind one full
   mailbox and make the sender repeat the message to them.
5. **Local mail waits for room.** The queue delivers mail from local
   senders to local accounts under rule 2. A recipient over quota is a
   temporary failure, `4.2.2 mailbox full`, retried on the queue schedule
   with the usual delay notice and, when the message expires, a failure
   DSN to the sender.
6. **What may pass the limit, and by how much.** Only writes the user did
   not ask for and cannot be refused without losing mail: inbound SMTP
   accepted at RCPT (rule 4), DSNs to a local sender, and the server's own
   notices (Sieve error notices). Each adds at most one copy of one
   message, at most `max_message_size`, per recipient and per set of
   flags its filters file it with: a filter that files the message into
   several folders with different `:flags` stores one copy for each.
   Sessions running at once may each pass RCPT on the same room.
7. **Taking things away always works.** EXPUNGE, `Email/set` destroy,
   MOVE, COPY into another mailbox (the same email, no new usage), flag
   and keyword changes and mailbox deletion are never refused for quota,
   however far over the limit the account is. An assistant replacing its
   own note frees the old note first, in the same transaction, and the
   new one is then checked as any note.
8. **A limit below usage is allowed.** Lowering `quota_bytes` deletes
   nothing; rule 2 refuses new writes until the user frees room. A limit of
   0 refuses every write of rule 2 and every inbound RCPT.
9. **Usage is what the protocols report.** IMAP GETQUOTA and JMAP
   `Quota/get` read `quota_used` and `quota_bytes` from one row, at one
   moment.

## 2. Store

- `rp_store::QuotaCheck` on `NewEmail`: `Enforce` (rule 2) or `Exempt`
  (rule 6). No default: every caller chooses.
- `Refusal::OverQuota`: an `Enforce` write that does not fit. Protocols
  map it as in section 4.
- `Store::quota(account) -> Quota { used, limit }`, and `Quota::fits(n)`,
  the same comparison the SQL makes.
- `ops::deliver_to` adds the size first, under the account lock:
  `UPDATE account SET quota_used = quota_used + $1 WHERE id = $2 AND
  ($3 OR quota_bytes IS NULL OR quota_used + $1 <= quota_bytes)`; no row
  means `OverQuota`. `clone_email` (COPY into a mailbox that already holds
  the email) does the same with `Enforce`.

## 3. Delivery paths

| Path | Check |
|---|---|
| IMAP APPEND, JMAP `Email/set` create, `Email/import` | `Enforce` |
| IMAP COPY (only a new email counts, rule 1) | `Enforce` |
| MCP `write_note` | `Enforce`, after the note it replaces is gone |
| Queue, local sender to local account (`InboundSource::Local`) | `Enforce`; refusal is `4.2.2` temporary |
| Inbound SMTP (`InboundSource::Smtp`) | RCPT and DATA checks of rule 4, then `Exempt` |
| DSN to a local sender (`InboundSource::Dsn`) | `Exempt` |
| Sieve error notice | `Exempt` |
| Sieve redirect fallback, `:copy` and `fileinto` copies | as the delivery they belong to |

Submission stores nothing of its own. Over SMTP (587/465) an account over
quota can still send; only the client's APPEND of a Sent copy is refused.
Over JMAP a message must exist as an email before `EmailSubmission/set`
can send it, so an account over quota cannot send from the webmail until
the user frees room: the draft's `Email/set` create gets `overQuota`, and
the submission that references it fails with it.

A client that saves a draft by creating the new version and destroying
the old one must not do both in one `Email/set`: RFC 8620 5.3 lets the
server apply the destroy when the create was refused, and the draft is
gone. The webmail destroys the old version only after the new one exists.

## 4. Protocols

**SMTP.** `452 4.2.2 mailbox full` at RCPT and at DATA (rule 4). RFC 3463
X.2.2 is "a persistent transient failure", hence 4.2.2, not 5.2.2. The
message trace records both as a `rejected` event with reason
`mailbox_full` (docs/admin-api.md). The queue's local deliveries record
`452 4.2.2 mailbox full` as the attempt's reply.

**IMAP** (RFC 9208). CAPABILITY adds `QUOTA QUOTA=RES-STORAGE`; there is
no `QUOTASET`.

- Every mailbox of the account has one quota root, named `""`.
- `GETQUOTAROOT <mailbox>`: `* QUOTAROOT <mailbox> ""` then
  `* QUOTA "" (STORAGE <used> <limit>)` for a limited account;
  `* QUOTAROOT <mailbox>` alone for an unlimited one. The mailbox need not
  exist (RFC 9208 4.1.2).
- `GETQUOTA ""`: the `QUOTA` line; `NO` for any other root, or for `""` of
  an unlimited account (there is no root).
- STORAGE is in units of 1024 octets: usage rounds up, the limit rounds
  down, so a client never reads more room than there is.
- `SETQUOTA`: `NO [NOPERM]` (no QUOTASET).
- STATUS `DELETED-STORAGE` (required by `QUOTA=RES-STORAGE`): the sum of
  RFC822.SIZE of the mailbox's messages with `\Deleted`, in octets (the
  form RFC 9208 5.1 allows when the exact reclaimable amount is costly).
- `OverQuota` on APPEND and COPY: `NO [OVERQUOTA] mailbox full`. MOVE
  never meets it (rule 7).

**JMAP** (RFC 9425). Capability `urn:ietf:params:jmap:quota` (empty object)
in the session and the account.

- One `Quota` object for a limited account, none for an unlimited one
  (`hardLimit` cannot be null): `id` `"mail"`, `resourceType` `"octets"`,
  `scope` `"account"`, `name` the account login, `types` `["Email"]`,
  `used`, `hardLimit`; no `warnLimit`, `softLimit` or `description`.
  Returned only when the request uses `urn:ietf:params:jmap:mail` too.
- State: `"<email state>-<limit or n>"`, `n` whenever the request sees no
  object (unlimited, or no mail in `using`). The email state is read
  before the quota, so a state is never newer than the data given with
  it. `Quota/changes` compares the
  limit part to report the object created, destroyed or updated
  (`updatedProperties` `["used"]` when only the email state moved, `null`
  when the limit changed); an unreadable state, or one ahead of the
  account's email state, is `cannotCalculateChanges`.
- `Quota/query` filters `name`, `scope`, `resourceType`, `type`; sorts by
  `name` and `used`. `Quota/queryChanges` answers
  `cannotCalculateChanges`.
- `OverQuota` on `Email/set` create and `Email/import` is the SetError
  `overQuota` (RFC 8620 5.3) for that object; the other objects of the
  call go on.
- Push: RustPost has no JMAP push for any type yet (docs/web-api.md); when
  it does, `Quota` changes with the email state and with the limit.

**MCP.** `write_note` answers a tool error `"mailbox full"`.

## 5. Tests

- `rp-store-postgres` quota model test: seeded concurrent APPEND, COPY,
  inbound (`Exempt`) delivery, expunge, note replace and limit changes on
  one account; after every step, rule 1 against a `SUM(size)`, rule 2 as
  "no `Enforce` write committed that took usage past the limit it saw",
  rule 3 by comparing every table with the state before a refused write.
  The seed and trace print on failure.
- Protocol tests per row of section 3 and per answer of section 4.
