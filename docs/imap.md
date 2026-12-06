# IMAP and JMAP synchronization

How the server keeps a client's copy of a mailbox in step: the IMAP
session view, the rules for reporting removals, CONDSTORE and QRESYNC
(RFC 7162), `\Recent`, JMAP's `/changes`, and folder lists (LIST). Code: `crates/rp-imap` (`lib.rs`, `condstore.rs`), with the
parser in `crates/rp-imap-wire` and storage in `crates/rp-store-postgres`.
It also says how the parser refuses literals that do not fit the size limit.

## 1. The model underneath

Every change to an account's mail takes the next number of the account's
change sequence (`docs/plan.md` 3). A message row in a mailbox carries the
number of its last change as its mod-sequence, a mailbox carries the
highest one it has seen (`HIGHESTMODSEQ`), and a message leaving a mailbox
(expunge, move, JMAP destroy) leaves a tombstone with the number of that
change. UIDs are never reused and UIDVALIDITY never changes.

Changes to one account are serialized: a write locks the account row
before it reads anything, and reserves its sequence numbers on that row, so
commit order is sequence order and two sessions cannot both act on the same
message (two concurrent EXPUNGEs of one message used to fail one session).

## 2. The session view

A selected session keeps its own list of the mailbox's messages in sequence
order, and changes it only where the protocol lets it tell the client:

- `NOOP`, `CHECK`, `IDLE`, `EXPUNGE`, `SELECT`, `APPEND`, `COPY`, `MOVE` and
  the UID forms of `FETCH`, `STORE` and `SEARCH` report everything: flag
  changes, new messages (`EXISTS`), and removals.
- `FETCH`, `STORE` and `SEARCH` by sequence number report flag changes and
  new messages but never removals (RFC 3501 7.4.1): the client may still be
  using the numbers it sent. A removed message stays in the view, keeping
  every number valid, until a later command reports it.

A `FETCH` of a message that was removed and whose data is gone sends what it
can for the others and ends `NO [EXPUNGEISSUED]` (RFC 5530); a `SEARCH`
treats such a message as not matching. Neither ends the session.

An idling session (`IDLE`, RFC 2177) learns of changes from the account's
notices, and looks again every 30 seconds in case one was lost. After two
minutes without sending a keepalive it sends `* OK Still here`, as Dovecot
does: mobile carriers and NAT routers forget a TCP connection that stays
silent for a few minutes, without telling either end, and the next change
pushed to the client then never arrives. Traffic every two minutes keeps
the connection known along the way. The IDLE timeout still counts from the
client's last input, so a client that never ends its IDLE is still logged
out after 30 minutes.

## 3. CONDSTORE

Announced always; on for a session from its first use (RFC 7162 3.1):
`ENABLE CONDSTORE`, `SELECT ... (CONDSTORE)`, `FETCH` with `MODSEQ` or
`CHANGEDSINCE`, `STORE ... (UNCHANGEDSINCE n)`, `SEARCH MODSEQ`, or
`STATUS ... (HIGHESTMODSEQ)`. When it turns on with a mailbox selected, the
mailbox's `HIGHESTMODSEQ` is sent at once.

- `SELECT` and `EXAMINE` always send `OK [HIGHESTMODSEQ n]`: clients that do
  not know the code ignore it. The mailbox is read before its messages, so
  the value never covers a change the client was not shown.
- Once on, every `FETCH` response with flags carries `MODSEQ`, including
  those for other sessions' changes; `STORE .SILENT` still answers with the
  new `MODSEQ` of each message it changed (RFC 7162 3.1.3).
- `FETCH ... (CHANGEDSINCE n)` returns only messages changed after `n`.
- `STORE ... (UNCHANGEDSINCE n)` changes only messages whose mod-sequence is
  at most `n`, atomically with the check; the others are listed in
  `OK [MODIFIED set]` (UIDs for `UID STORE`, sequence numbers otherwise).
- `SEARCH MODSEQ n` matches messages changed at or after `n` and adds
  `(MODSEQ m)`, the highest among the results. Per-flag entries are
  accepted and ignored: all of a message's flags share its mod-sequence,
  which RFC 7162 3.1.5 allows.
- The tagged OK of `EXPUNGE` and `UID EXPUNGE` carries `[HIGHESTMODSEQ n]`.

## 4. QRESYNC

On only with `ENABLE QRESYNC`, and it implies CONDSTORE.

- `SELECT box (QRESYNC (uidvalidity modseq [known-uids]))`: if UIDVALIDITY
  matches, the normal responses are followed by `VANISHED (EARLIER)` for the
  known UIDs removed after `modseq`, from the tombstones, and a `FETCH (UID
  FLAGS MODSEQ)` for each message changed after it. A different UIDVALIDITY
  gets neither: the client must start over. The sequence match data only
  narrows the answer and is not used; the tombstones are exact.
- `UID FETCH ... (CHANGEDSINCE n VANISHED)` sends `VANISHED (EARLIER)` first.
  `VANISHED` without `UID`, `CHANGEDSINCE` or QRESYNC is `BAD`.
- Removals are reported as one `VANISHED` instead of `EXPUNGE`s, and every
  unsolicited `FETCH` carries the UID.
- `SELECT` with a mailbox already selected sends `OK [CLOSED]` first.

If tombstones older than the client's mod-sequence were ever purged (the
mailbox's `tombstone_floor`; nothing purges them yet), the answer falls back
to every UID below UIDNEXT that is not in the mailbox, which RFC 7162
3.2.5.2 allows.

## 5. `\Recent`

`\Recent` (RFC 3501 2.3.2) marks a message for the first session that is
shown it. A mailbox keeps `recent_uid`, the lowest UID no IMAP session has
been shown yet; the messages from it up are recent.

- A read-write session claims them when it reads the mailbox: at `SELECT`,
  and whenever it learns of new messages (`NOOP`, `IDLE`, the end of any
  command that reports `EXISTS`). The claim is one statement that moves
  `recent_uid` past the largest UID the session has read and returns where
  it was, so of two sessions that see a message at once exactly one is
  given it, and a message that arrives during the claim is left for whoever
  reads it first.
- The claim comes after the command's own work (an `APPEND` has stored its
  message by then), so it never fails the command: if the store cannot
  answer, the new messages count as recent for this session, as RFC 3501
  asks when a session cannot tell whether it is the first.
- The session keeps the UIDs it claimed until it closes the mailbox. They
  show as `\Recent` in every `FLAGS` it is sent, are counted in `RECENT`
  (sent with every `EXISTS`, and when an expunge takes one away), and are
  what `SEARCH RECENT`, `NEW` (recent and unseen) and `OLD` (not recent)
  look at.
- `EXAMINE` shows the recent messages without claiming them, and `STATUS
  (RECENT)` counts them: both leave them recent for the next session.
- Mail is recent wherever it lands: delivered, appended, copied or moved.
- It is not stored on the message, has no mod-sequence, and a client cannot
  set or clear it: `STORE` ignores it. JMAP has no such flag, and reading
  mail over JMAP claims nothing.

`RENAME INBOX x` (RFC 3501 6.3.5) creates `x` and moves INBOX's messages
there; INBOX stays, empty, with the mailboxes under it.

`CREATE`, `RENAME` and `RENAME INBOX` each make the mailbox, the parents of
its path that are missing and, for INBOX, the move of the mail in one
transaction that holds the account's lock. Another session cannot rename a
parent halfway, so nothing is made outside the path asked for, and a
command that is refused leaves nothing behind, parents included: it can be
retried as it was.

Known departures from RFC 3501, both of which RFC 9051 allows:

- `DELETE` of a mailbox that has mailboxes under it is refused
  (`NO [CANNOT]`) instead of leaving a `\Noselect` name: every mailbox here
  can hold mail.
- `SUBSCRIBE` insists that the mailbox exists, and `LSUB` lists only
  mailboxes that do.

`CREATE` subscribes to nothing, and neither do the parents it or `RENAME`
make: the subscription list is the client's, changed by `SUBSCRIBE` and
`UNSUBSCRIBE`. Mailboxes made for the user, in the webmail or by a mail
filter's `fileinto :create`, are subscribed, so that clients which list
only subscribed mailboxes show them.

`LSUB` with `%` follows RFC 3501 6.3.9: a name that is not subscribed but
has a subscribed mailbox under it, which the pattern does not reach, is
listed as `\Noselect`.

`ENVELOPE` writes an address group (RFC 5322 3.4) as RFC 3501 7.4.2 asks: the
group's name as a mailbox without a host, its members, and an address that
is all NIL; an obsolete source route is the address's second field. `SEARCH
FROM`, `TO`, `CC` and `BCC` match group names too. The groups are kept in
the message's cached metadata beside the flat address lists, so a message
stored before this shows its members without their groups.

`FETCH` answers `BINARY[part]`, `BINARY.PEEK[part]` and `BINARY.SIZE[part]`
(RFC 9051 6.4.5 and 7.5.2, which take them from RFC 3516) in every
session. Neither `BINARY` nor `IMAP4rev2` is announced yet, so clients have
no reason to ask for them.

- The part's body is sent with its Content-Transfer-Encoding removed:
  `7bit`, `8bit` and `binary` (or no field) leave it as it is; `base64`
  and `quoted-printable` are decoded, malformed data the way RFC 2045 6.7
  and 6.8 ask of a robust decoder. Any other mechanism, an empty field
  included, fails the command with `NO [UNKNOWN-CTE]`, for `BINARY.SIZE`
  too (7.5.2, MUST). `BODY` still sends such a part as it is stored.
- A `text/*` part is sent with CRLF line breaks: a bare LF or CR becomes
  CRLF (7.5.2: "servers MUST ensure that textual line-oriented sections
  are always transmitted using the IMAP CRLF line termination syntax").
  Nothing else is converted, the charset included. Two kinds of `text/*`
  part are not line-oriented in octets and are sent as stored, as a client
  decoding `BODY` itself would get them: one in UTF-16 or UTF-32 (or
  UCS-2, UCS-4 and their aliases), whose line breaks are not the octets CR
  LF and where 0x0A and 0x0D occur inside other characters (RFC 2781
  Appendix A: UTF-16 is "NOT suitable for use in media types under the
  "text" top-level type"), and one whose decoded data holds NUL, which no
  MIME text has (RFC 2045 2.7 and 2.8) and which is mostly UTF-16 sent
  without its charset.
- The data is a literal, or a literal8 (`~{n}`) when it holds NUL, the one
  octet a literal cannot carry (4.3.1); a bare CR or LF is fine in a
  literal. The choice is made on the octets sent, after `<partial>`.
- `<start.length>` counts decoded octets, and the reply echoes the start,
  as for `BODY`: `BINARY[2]<0>`. RFC 9051's text (7.5.2) has that number
  and its ABNF does not; Dovecot sends it and imaptest expects it.
- `BINARY.SIZE` is the length of the data `BINARY` would send, computed by
  the same decoding, so the two always agree (7.5.2, MUST).
- Only leaf parts can be asked for (6.4.5): a multipart, a
  `message/rfc822` or `message/global` part, and the empty section, which
  is the whole message with its header (6.4.5.1), get `NO`. A part that
  does not exist is `NIL` (4.5: "the non-existence of a particular data
  item that is represented as a string, as distinct from the empty
  string"), and its `BINARY.SIZE` 0; `BODY` sends it empty.
- A part inside an attached message whose body is transfer-encoded gets
  `NO` too: a `message/rfc822` in base64, say, which RFC 2046 5.2.1
  forbids, or a `message/global` in base64, which RFC 6532 3.7 allows. The
  parser decodes a base64 or quoted-printable body and parses the result,
  so the offsets of the parts inside count in decoded bytes the server
  does not keep: read in the stored message they would give some other
  section's octets. A body in another mechanism is parsed still encoded.
  `BODY` of such a part still sends the stored octets at those offsets, as
  it did before `BINARY`; reading the decoded bytes for both is left for
  later.
- A message that cannot be answered gets no FETCH response and is not
  marked `\Seen`; the others are answered, and the command ends with `NO`,
  `[UNKNOWN-CTE]` if any message had that reason, which wins over the
  others: the empty section beside a part whose encoding the server cannot
  remove still gets `[UNKNOWN-CTE]`, so every message is looked at.
  `BINARY` without `.PEEK` sets `\Seen` as `BODY` does, except in a mailbox
  opened with `EXAMINE`.
- `APPEND` with a `~{n}` literal is RFC 3516's extension, which IMAP4rev2
  leaves out (RFC 9051 Appendix B); without the `BINARY` capability it
  gets `BAD`.

Every FETCH item the parser reads is answered. One it could not map would
make the command `BAD` rather than be left out of the reply. An item named
more than once is answered once; repeats are found with a set, as a FETCH
line can be as long as a message and name a million items. A message's
FETCH response is written in pieces of about 64 KiB, cut between items,
so a FETCH that names one large part many times, with different
`<partial>` origins say, does not make the server hold every copy at
once. Nor does it copy the part once per item: a `BINARY` part is decoded
once per message, and a `BODY` section is cut from the stored message
where it lies, so an item costs the octets it sends. Only a
`HEADER.FIELDS` or `HEADER.FIELDS.NOT` section is filtered anew for each
item that names it.

Dovecot reads RFC 3516 without RFC 9051's leaf rule and leaves decoded
text as it is, and imaptest's `fetch-binary-*` scripts expect that:
`BINARY[]` and a `message/rfc822` part are sent as stored, and a text part
keeps its bare CR and LF. Those scripts need the `BINARY` capability, so
they are skipped here; run anyway, they fail on exactly these points (14
commands of `fetch-binary-mime` and `fetch-binary-mime-base64`), and
`fetch-binary-mime-qp` passes.

## 6. JMAP changes

`Email/changes` and `Mailbox/changes` (RFC 8620 5.2) read the same change
log (`crates/rp-jmap/src/changes.rs`). A state is a position in the
account's sequence: the Email state is the last email change, the Mailbox
state the last mailbox or email change, since a mailbox's counts move with
its mail. The current state is read before the log, so `newState` never
covers a change the answer left out. Entries for one object collapse:
created then changed is created, changed then destroyed is destroyed,
created then destroyed is left out. `maxChanges` (at most 5000) pages
through the log with `hasMoreChanges`. A state that is not a number, or is
ahead of the current one, gets `cannotCalculateChanges`; the log is never
purged, so every past state can be answered.

`Mailbox/changes` names every mailbox as updated when mail changed in the
window, because any count may have moved, and leaves `updatedProperties`
null: the log does not tell a count change from a rename.
`Email/queryChanges` answers `cannotCalculateChanges`: clients run the
query again.

## 7. Folder lists

`LIST` and `LSUB` take the basic form of RFC 3501, and `LIST` also the
extended form of RFC 5258 (`LIST-EXTENDED`): selection options before the
reference, several patterns in parentheses, and return options after
them. `imap-codec` reads only the basic form, so a LIST it cannot read goes
to `crates/rp-imap-wire/src/list.rs`.

- Selection: `SUBSCRIBED`, `SPECIAL-USE` (RFC 6154), `REMOTE` (accepted;
  there are no remote mailboxes) and `RECURSIVEMATCH`, which needs
  `SUBSCRIBED`. A mailbox is listed when it matches a pattern and meets
  every selection option.
- Return: `SUBSCRIBED`, `CHILDREN`, `SPECIAL-USE`, and `STATUS (...)`
  (RFC 5819, `LIST-STATUS`), which follows each listed mailbox that meets
  the selection with its `* STATUS` line. The mailboxes, the lost
  subscriptions below and the recent counts are read in one snapshot
  (REPEATABLE READ), in a fixed number of queries whatever the number of
  mailboxes, so a STATUS line always describes the mailbox as listed.
- Every LIST answer carries `\HasChildren` or `\HasNoChildren` and the
  special-use attributes, asked for or not (both RFCs allow it).
  `\Subscribed` comes with `SUBSCRIBED` as a selection or return option.
- With `RECURSIVEMATCH`, a listed name that has a subscribed descendant
  carries `("CHILDINFO" ("SUBSCRIBED"))` (RFC 5258 3.5). A name that is
  not subscribed itself is listed only for that: when a descendant no
  pattern matches is subscribed, and not when every subscribed
  descendant is listed anyway (3.5 asks to leave such CHILDINFO out).
- An unknown option, or `RECURSIVEMATCH` without `SUBSCRIBED`, gets BAD
  (RFC 5258 3). In the extended form an empty pattern matches nothing
  instead of asking for the hierarchy delimiter. More than 64 patterns in
  one LIST get BAD: commands are read before login, and each pattern is
  kept and matched against every name.
- Patterns are matched by `Wildcard` (`crates/rp-imap/src/lib.rs`), which
  advances the set of pattern positions a 64-bit word at a time for each
  byte of the name: the cost is the name's length times the pattern's in
  words, whatever the wildcards. The previous matcher tried every split
  of the name at each wildcard, so `LIST "" "***...x"` could hold a
  worker thread for minutes. What LIST computes over the names
  (`\HasChildren`, CHILDINFO, LSUB's `%` parents) is linear in the names
  times their depth.
- IMAP subscribes to names (RFC 9051 6.3.7): DELETE of a subscribed
  mailbox keeps its name subscribed, in the `lost_subscription` table
  (migration 0017), and so does RENAME for the old names (RFC 9051 6.3.6);
  RENAME also subscribes the new names of what was subscribed, which
  6.3.6 allows, so a client that leaves subscriptions alone keeps the
  folder. A mailbox made or renamed by IMAP to a name that stayed
  subscribed takes the subscription back. LSUB lists such a name, `LIST
  (SUBSCRIBED)` lists it as `\NonExistent`, both from one snapshot with
  the mailboxes, so a name never shows twice. UNSUBSCRIBE answers OK for
  any name, subscribed or not (6.3.8). SUBSCRIBE wants an existing
  mailbox or a name that is still subscribed (6.3.7 lets the server
  check). With RECURSIVEMATCH, a missing parent of such a name can be
  listed as `\NonExistent` with its CHILDINFO; no other name that does
  not exist is ever listed. An account keeps at most 1000 such names
  (`MAX_LOST_SUBSCRIPTIONS`); past that, DELETE and RENAME no longer keep
  the old ones.
- SUBSCRIBE, UNSUBSCRIBE, DELETE and RENAME look their name up in the
  store under the account's lock, in the transaction that makes the
  change, so a command racing another session's RENAME or DELETE acts on
  the name as it is at that moment: it never changes the subscription of
  a mailbox under its new name, nor deletes a mailbox another session
  just renamed. RENAME to the name a mailbox already has answers `NO
  [ALREADYEXISTS]` (6.3.6: renaming to a name that exists is an error).
- JMAP's `isSubscribed` belongs to the mailbox instead: Mailbox/set does
  what it is asked, drops a subscription left at a name it takes, and
  leaves none at the names it renames or destroys, so the webmail never
  leaves folders behind for IMAP clients.

## 8. Literals and the size limit

A command, its literals included, may be as large as the maximum message
size (`max_message_size`, 25 MiB by default). A literal is refused as it is
announced, before any of its octets are read, unless the command has room
left for it: for its octets and for the CRLF that must still end the
command (RFC 9051 7.6). That refuses a literal larger than the limit, and
also one within it that the command cannot take: a literal of exactly the
limit, one that fits alone but not after the lines before it, or the last
of several that fit one by one but not together.

- A synchronizing literal (`{n}`) gets `BAD` and no continuation, which
  stops the command there (RFC 9051 2.2.1). The client sends a literal's
  octets only after a continuation, so none arrive, and its next command
  works. A line without a tag gets `* BAD`, and the line after it is read
  as the client's next command all the same. In a SASL response or while
  idling, where no literal belongs, the exchange ends instead, under the
  command's own tag: `BAD authentication cancelled` or `BAD expected DONE`.
- A non-synchronizing literal (`{n+}`) ends the connection with `* BYE
  [TOOBIG] message too large`: the second choice of RFC 7888 4, with the
  code RFC 7888 5 asks for. Its octets come right behind the announcement,
  so skipping the command would read them as commands, and a message's
  content is often someone else's choice: a client appending it would run
  whatever commands it hides as the user. The other choice, reading the
  octets only to throw them away, can mean 4 GiB. A count too long for 32
  bits is over the limit too; the codec's fragmentizer cannot count it and
  takes the line for a whole command, so the decoder looks for `{n+}` at
  the end of every line itself.

A command can still grow past the limit in a line that announces no
literal: the line that ends it, or the only line of a command without
literals. Its size is known only once that line has arrived, and the
connection then ends with the same BYE.

After that BYE nothing more is decoded: no octet the client sent after the
refused announcement, or after the line that took the command past the
limit, is read as input. A client still sending when the connection closes
may see it reset rather than read the BYE.

The server announces neither `LITERAL+` nor `LITERAL-` yet, so clients that
follow the RFCs send only synchronizing literals; the non-synchronizing form
is accepted anyway, up to the limit.

## 9. Tests

- `crates/rp-imap-wire`: the RFC 7162 syntax examples; the extended LIST
  forms with the ones RFC 5258 refuses; literals over the limit or without
  room in every state of the decoder, a command of exactly the limit, and
  a client that keeps the protocol sending random literals around the
  limit and the room left, pipelined and in random pieces, whose octets
  must never be decoded as input.
- `crates/rp-store` conformance: conditional flag changes, tombstones, and
  recent messages claimed once, also by sessions asking at once.
- `crates/rp-imap` tests: CONDSTORE, conditional STORE, QRESYNC SELECT and
  FETCH, VANISHED, the expunge rules, a destroyed message, concurrent
  EXPUNGEs, `\Recent` across sessions, `RENAME INBOX`, commands hidden in a
  literal over the limit, before and after login, synchronizing literals
  refused before they are sent, on lines with a tag and without, and every
  basic and extended LIST form of an outside interoperability script (24
  commands), `RECURSIVEMATCH` with RFC 5258's example 9, LIST-STATUS,
  the wildcard matcher against the old one on random input and in time
  on patterns that were exponential, and two sessions racing
  SUBSCRIBE/UNSUBSCRIBE/DELETE against RENAME/DELETE, whose end states
  must be ones some order of the two commands gives.
- `interop/e2e.py`: the same flows through Python's `imaplib` against the
  binary.
- `BINARY`: each transfer encoding with NUL, bare line breaks and
  malformed data, unknown mechanisms, leaf parts, parts that do not exist
  (`NIL`), UTF-16 and UTF-32 text, parts of a transfer-encoded attached
  message, and `BINARY.SIZE` against the octets `BINARY` writes on random
  data (`crates/rp-mime`,
  `crates/rp-imap` `fetch.rs`); partial windows, literal8, `\Seen`,
  `EXAMINE`, the refusals, `[UNKNOWN-CTE]` beside the empty section and
  APPEND with a literal8 through a session (`crates/rp-imap` tests). A
  large response in pieces and repeated items dropped in linear time
  (`fetch.rs`).
- `crates/rp-jmap` tests: `Email/changes` and `Mailbox/changes`, paging
  with `maxChanges`, and states that cannot be answered.
- `interop/sync.py`, the M2 exit test: a seeded random mix of SMTP
  deliveries, IMAP APPEND, STORE, COPY, MOVE and EXPUNGE, and JMAP keyword,
  mailbox and destroy changes. Every ten steps five views must agree: IMAP
  read afresh; JMAP read afresh, with Mailbox/get counts against IMAP
  STATUS; a QRESYNC client coming back with its old copy; a JMAP client
  applying `Email/changes` page by page; and an IMAP session that stayed
  on INBOX and only applied what NOOP told it. A failure prints the seed to
  rerun it with.
- `interop/imaptest.py --tests DIR`: imaptest's scripted tests (`src/tests`
  of its source), which compare exact replies; in CI from a pinned commit
  of imaptest. Tests for extensions the server does not announce are
  skipped.
- `interop/imaptest.py`: Dovecot's imaptest, as a black box from a pinned
  Docker image, with concurrent clients plainly (it uses CONDSTORE) and with
  QRESYNC; in CI with 10 clients. Running it found the three concurrency
  bugs described in sections 1 and 2.
