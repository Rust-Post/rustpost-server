# IMAP and JMAP synchronization

How the server keeps a client's copy of a mailbox in step: the IMAP
session view, the rules for reporting removals, CONDSTORE and QRESYNC
(RFC 7162), `\Recent`, JMAP's `/changes`, and folder lists (LIST). Code: `crates/rp-imap` (`lib.rs`, `condstore.rs`), with the
parser in `crates/rp-imap-wire` and storage in `crates/rp-store-postgres`.
It also says how the parser refuses literals that do not fit the size limit,
and what changes for a client that enables IMAP4rev2 (RFC 9051).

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

- `NOOP`, `CHECK`, `IDLE`, `EXPUNGE`, `SELECT`, `APPEND`, `COPY`, `MOVE`,
  `RENAME INBOX` and the UID forms of `FETCH` and `STORE` report everything:
  flag changes, new messages (`EXISTS`), and removals.
- `FETCH` and `STORE` by sequence number report flag changes and new
  messages but never removals (RFC 3501 7.4.1): the client may still be
  using the numbers it sent. A removed message stays in the view, keeping
  every number valid, until a later command reports it.
- `SEARCH` and `UID SEARCH` report nothing: they answer from the view as it
  stands, and changes wait for the next command that reports them.

A flag change is reported as `FETCH (UID n FLAGS (...))`, with `MODSEQ`
under CONDSTORE. RFC 9051 7.5.2 requires the UID in every unsolicited
`FETCH`, and RFC 3501's grammar allows it in any, so IMAP4rev1 clients get
it too. The answers of `FETCH` and `STORE` themselves add the UID for their
UID forms (RFC 9051 6.4.9) and, once CONDSTORE is on, for `STORE` and for a
`FETCH` that sets `\Seen` (section 3); otherwise they are as IMAP4rev1 has
them.

`STORE .SILENT` leaves out the change the client asked for, which it works
out for itself, but not a change another session made to a message in its
set: RFC 9051 6.4.6 asks for a `FETCH` "if a change to a message's flags
from an external source is observed", and the view takes in the message as
the `STORE` leaves it, so no later command would report that change. It is
sent as `FETCH (UID n FLAGS (...))`, like any other session's change.

A `FETCH` of a message that was removed and whose data is gone sends what it
can for the others and ends `NO [EXPUNGEISSUED]` (RFC 5530); a `SEARCH`
treats such a message as not matching. Neither ends the session.

A message whose stored data cannot be read (its metadata or its blob is
damaged) does not end the session either, as it would again at every
reconnection. A `FETCH` that needs that data sends the other messages and
ends `NO [SERVERBUG]` (RFC 5530). A `SEARCH` that needs it ends the same way
without results, since whether the message matches is not known, and with
`SAVE` it empties `$`. The log names the message by its email id and UID.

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
  new `MODSEQ` of each message it changed (RFC 7162 3.1.3), and with the
  flags as well where another session changed them too (section 2). Where
  another session made the very change asked for, so that the flags come
  out as the client works them out, the `MODSEQ` still comes, alone: the
  client keeps it per message and counts it toward its HIGHESTMODSEQ.
- Once on, the `FETCH` responses of `STORE` and of a `FETCH` that sets
  `\Seen` carry the UID too, as the unsolicited ones always do. RFC 7162
  3.2.4 asks this of a server that offers QRESYNC, as this one does, after
  any CONDSTORE enabling command, whether or not the client enabled
  QRESYNC. A `FETCH` that sets nothing is answered as asked, which the same
  section allows.
- `FETCH ... (CHANGEDSINCE n)` returns only messages changed after `n`.
- `STORE ... (UNCHANGEDSINCE n)` changes only messages whose mod-sequence is
  at most `n`, atomically with the check; the others are listed in
  `OK [MODIFIED set]` (UIDs for `UID STORE`, sequence numbers otherwise).
- `SEARCH MODSEQ n` matches messages changed at or after `n` and adds
  `(MODSEQ m)`, the highest among the results. Per-flag entries are
  accepted and ignored: all of a message's flags share its mod-sequence,
  which RFC 7162 3.1.5 allows.
- The tagged OK of `EXPUNGE` and `UID EXPUNGE` carries `[HIGHESTMODSEQ n]`.
  `n` is read before the session reports what left, so it never covers a
  removal another session makes while that report is being made and that
  the client has not been told of (RFC 7162 3.2).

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
- Removals are reported as one `VANISHED` instead of `EXPUNGE`s.
- A removal held back while `FETCH` or `STORE` answers (section 2) may be
  passed by the `MODSEQ` of a `FETCH` response in that answer. At the
  tagged reply a client takes the highest such `MODSEQ` as its
  HIGHESTMODSEQ unless a `HIGHESTMODSEQ` response code came (RFC 7162 6),
  so, once CONDSTORE is on, every such answer ends with `* OK
  [HIGHESTMODSEQ n] removals held back`, where `n` is one below the first
  held-back removal's mod-sequence, from its tombstone (RFC 7162 3.2 and
  the example in 6). Every change below that removal was made before it,
  so the answer has reported it; a client that resynchronizes from `n`
  still hears of the removal. If a held-back removal's tombstone is gone,
  `n` is 1.
- `SELECT` with a mailbox already selected sends `OK [CLOSED]` first.

If tombstones older than the client's mod-sequence were ever purged (the
mailbox's `tombstone_floor`; nothing purges them yet), the answer falls back
to every UID of the client's set below UIDNEXT that the session does not
show, which RFC 7162 3.2.5.2 allows. A selected mailbox that another session deleted is
answered the same way, since its tombstones went with it (the floor and the
tombstones are read in one snapshot, so a delete between the two reads
cannot leave an empty history instead), but without the
UIDNEXT bound: UIDs given out and expunged after the session last looked
went with the mailbox too, so every UID of the client's set that the
session no longer shows is reported, however large (`*` is still the
largest UID the session knows of). The UIDs still in the session's view
are left to the plain `VANISHED` that removes them from it, sent by the
same `UID FETCH`, or after a `SELECT` by the next command, because
`VANISHED (EARLIER)` does not lower the message count (RFC 7162 3.2.10).
The command completes.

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

Mailbox names must be Net-Unicode (RFC 5198): RFC 9051 5.1 has the server
prohibit creating any other name, and RFC 8621 2 asks the same of JMAP
names. A name is refused if it has a control character (C0, DEL or C1), a
line or paragraph separator (U+2028, U+2029; RFC 6855 3 lists them with
the controls), a code point unassigned in the Unicode version of the
server's NFC tables (noncharacters included), a byte order mark at its
start, or text not in Normalization Form C. Private-use characters are
allowed. Unassigned code points are refused because RFC 5198 2 forbids
them and NFC is stable only for assigned characters (RFC 5198 4): a name
taken now is still valid after the tables are updated, and a character
newer than the tables waits for that update. `CREATE`, `RENAME` and
`RENAME INBOX` answer `NO [CANNOT]`, as for any invalid name, JMAP
`Mailbox/set` answers `invalidProperties`, and a filter's
`fileinto :create` of such a name is a script error when the mailbox has
to be created, past the creation limits too: the message is kept and the
user told (docs/sieve.md 3.8). Nothing has to be created, and the
message is filed, when the filter's `:mailboxid` or `:specialuse` names
an existing mailbox (both are resolved before the name), or a mailbox
was stored under that exact name before this rule; spam kept in Junk
creates nothing either. These exceptions apply only to names the Sieve
interpreter takes: one that is empty, longer than 1,024 bytes, has an
empty level or a control character (U+0085 included) is refused before
any of that is looked at, with or without `:create` and whatever
`:mailboxid` or `:specialuse` names, as a compile error when the name is
a constant and `BadMailboxName` at runtime (docs/sieve.md). Every
level of an IMAP path is checked, those of existing parents too. Such a
name is refused rather than normalized: a server that normalizes must also
accept the original name in every command, and answer `SELECT` of it with
`OLDNAME` (RFC 9051 5.1 and 6.3.2). Names stored before this rule are left
as they are and looked up by their exact name, so such a mailbox can still
be selected, and renamed to its NFC form; until then `CREATE` and `RENAME`
refuse a path through it. A JMAP name is one level, and `Mailbox/set`
checks just that level. An update that sends a mailbox's current name back
as it is, along with a move or a subscription change, renames nothing, so
that name is not checked: RFC 8620 5.3 has the server treat the whole
object and just what changed the same.

Known departures from RFC 3501, both of which RFC 9051 allows:

- `DELETE` of a mailbox that has mailboxes under it is refused
  (`NO [HASCHILDREN]`, RFC 9051 6.3.5) instead of leaving a `\Noselect`
  name: every mailbox here can hold mail.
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

STARTTLS is valid only in the not authenticated state (RFC 9051 3 and
6.2, RFC 3501 3 and 6.2): with TLS configured, it is announced, and
taken, only while the client has not logged in and the connection is not
TLS yet. After `LOGIN` or `AUTHENTICATE` it gets
`BAD STARTTLS is only valid before authentication`, on any connection,
and the session goes on as it was, still logged in and with the same
mailbox selected; neither the login's `OK [CAPABILITY ...]` nor
`CAPABILITY` lists it from then on.

Refusals carry the response codes of RFC 5530 and RFC 9051 7.1, chosen by
what the client can do next:

- `DELETE` of a mailbox with mailboxes under it gets `HASCHILDREN`:
  deleting those first lets it succeed. A mailbox with a role (INBOX,
  Sent, Trash...) gets `CANNOT`, children or not, since it can never go.
  A mailbox that does not exist gets `NONEXISTENT`, also when another
  session deletes it while the command runs.
- `AUTHENTICATE PLAIN` asking to act as another user (an authorization
  identity that is neither empty nor the user's own login, which ignores
  case as `LOGIN` does) gets `AUTHORIZATIONFAILED`, but only once the
  password is checked: the code says that authentication succeeded. A
  wrong password gets `AUTHENTICATIONFAILED` as from `LOGIN`, and counts
  toward the three failures that end the session. So only a client that
  sent the right password learns that it was right, which the same
  password without the authorization identity would have told it by
  logging in.
- `APPEND`, `COPY` and `MOVE` get `TRYCREATE` whenever the target does not
  exist, also when another session deletes it while the command runs: the
  store refuses a delivery into a mailbox that is gone as it refuses a
  copy into one. Once an `APPEND`'s delivery has committed the message is
  stored, so a delete after that leaves the command's `OK [APPENDUID ...]`.
- A keyword longer than 255 characters gets `NO [LIMIT]`, as too many
  keywords on one message do: the command is valid IMAP, so it is not
  `BAD`.

A `message/global` part (RFC 6532 3.7: an attached message whose header
may be UTF-8) is written in one of two forms in `BODY` and
`BODYSTRUCTURE`. RFC 9051 writes it like `message/rfc822`, with the
envelope, body structure and line count of the message inside: its
`media-message` names both subtypes, and its `body-type-basic` allows
neither. RFC 3501's `media-message` is `message/rfc822` alone, so there it
is a basic part, and a parser that follows that grammar rejects a response
that writes it as a message. RFC 9755 6 notes that the answer depends on
the revision in use, and RFC 9051 7.2.2 has a server that also speaks
IMAP4rev1 answer with RFC 3501's forms until the client sends `ENABLE
IMAP4rev2`. So a session gets the basic form until it enables IMAP4rev2,
and RFC 9051's after: `encode::body_structure` writes that one with
`rev2`, which the session passes on. In RFC 9051's form a message part whose message the
parser could not read (an empty one, one in a transfer encoding it does
not know, one past its limits) gets an empty envelope and body, as
RFC 9051 has no basic form for it.

Two departures from RFC 3501 are older than this and stay: a
`message/rfc822` part whose message could not be read is written as a
basic part, which its grammar does not allow either; and a part of a
`multipart/digest` without a `Content-Type`, which RFC 2046 5.1.5 makes
`message/rfc822`, is recorded and written as `text/plain`, although its
sections are numbered as a message's.

Either way the parts of the message inside are numbered under the part
(`2.HEADER`, `2.TEXT`, `2.1`), as RFC 9051 6.4.5.1 has them. RFC 6532 3.5
lets a 7-bit hop encode a `message/global` part in base64 or
quoted-printable, and some senders do it to `message/rfc822` too. The
parser then reads the message inside from the decoded body, and the
sections under the part are cut from there, while `BODY[2]` is the part as
written. `SEARCH BODY` and `TEXT`, Sieve's `body :content` and `BINARY`
read the parts inside from there too. Whether the parser decoded is read
from the cached offsets rather than from the field: it decodes `base64
(7-bit hop)`, since a comment means nothing (RFC 2045 3), but not
`=?us-ascii?q?base64?=`, an encoded word RFC 2047 5 does not allow there,
which the field is stored with decoded. Which mechanism the field names is
read one way, here, for `BINARY` and for the other readers of a part's
body (`SEARCH`, Sieve, JMAP): without case (RFC 2045 6.1) and without
comments, the first token left, so `BASE64 (7-bit hop)` is base64. That is
the parser's reading of every field it decodes, as it takes the value up
to its first comment: `base64 (x) y`, no valid field, is base64 to both.
Before, `SEARCH`, Sieve and JMAP took a leaf's field only when it was
exactly `base64` or `quoted-printable`. A transfer encoding can hide a
NUL, which a literal cannot carry (RFC 9051 4.3), so a NUL in decoded
bytes is sent as 0x80, which is what Dovecot sends for any NUL in a
`BODY[]` literal; one stored in the message itself is still sent as it
is.

`FETCH` answers `BINARY[part]`, `BINARY.PEEK[part]` and `BINARY.SIZE[part]`
(RFC 9051 6.4.5 and 7.5.2, which take them from RFC 3516) in every
session. IMAP4rev2, which is announced, has them; `BINARY` is not, since
it would also promise APPEND's literal8 (below).

- The part's body is sent with its Content-Transfer-Encoding removed:
  `7bit`, `8bit` and `binary` (or no field) leave it as it is; `base64`
  and `quoted-printable` are decoded, malformed data the way RFC 2045 6.7
  and 6.8 ask of a robust decoder. The mechanism is read as for the
  sections under a message part (see above). Any other mechanism, an empty
  field included, fails the command with `NO [UNKNOWN-CTE]`, for
  `BINARY.SIZE` too (7.5.2, MUST). `BODY` still sends such a part as it is
  stored.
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
- A part inside an attached message that was base64 or quoted-printable
  (a `message/global` in base64, which RFC 6532 3.5 allows, or a
  `message/rfc822`, which RFC 2046 5.2.1 forbids but senders do) is read
  from the decoded body, as the sections under it are for `BODY` (see
  above): RFC 9051 6.4.5.1 numbers the parts of the message inside, which
  only the decoded body holds. A body in another mechanism is parsed still
  encoded, and its parts are read where they are stored.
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
once per message, and so is a message part whose decoded body the items
read under; a `BODY` section is cut from the stored message, or from that
decoded body, where it lies, so an item costs the octets it sends (a NUL
in decoded bytes is made 0x80 in the window sent). Only a `HEADER.FIELDS`
or `HEADER.FIELDS.NOT` section is filtered anew for each item that names
it.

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
  the selection with its `* STATUS` line, with the same items as STATUS
  (section 9). The mailboxes, the lost subscriptions below and the counts
  asked for (`RECENT`, `DELETED`, `SIZE`) are read in one snapshot
  (REPEATABLE READ), in a fixed number of queries whatever the number of
  mailboxes, so a STATUS line always describes the mailbox as listed. Only
  the mailboxes that get a STATUS line are counted, so a narrow pattern
  costs little in a large account.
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

`max_message_size` (25 MiB by default) is the largest message APPEND takes,
and the server announces it as `APPENDLIMIT=<n>` (RFC 7889). No literal may
be longer, and a command, its literals included, may be 64 KiB longer
(`COMMAND_ROOM` in `crates/rp-imap-wire/src/decode.rs`), so that an APPEND
of a message of exactly the limit fits with its mailbox name, flags and
date. A literal is refused as it is announced, before any of its octets are
read, if it is over the limit or the command has no room left for it: for
its octets and for the CRLF that must still end the command (RFC 9051
7.6). That refuses a literal larger than the limit, and also one within it
that the command cannot take: one that fits alone but not after the lines
before it, or the last of several that fit one by one but not together.

- A synchronizing literal (`{n}`) gets no continuation, which stops the
  command there (RFC 9051 2.2.1): in an APPEND `NO [TOOBIG] message too
  large`, as RFC 7889 4 asks of a message over APPENDLIMIT, and in any
  other command `BAD`. The client sends a literal's octets only after a
  continuation, so none arrive, and its next command works. A line without
  a tag gets `* BAD`, and the line after it is read as the client's next
  command all the same. In a SASL response or while idling, where no
  literal belongs, the exchange ends instead, under the command's own tag:
  `BAD authentication cancelled` or `BAD expected DONE`.
- A non-synchronizing literal (`{n+}`) ends the connection with `* BYE
  [TOOBIG] message too large`: the second choice of RFC 7888 4, with the
  code RFC 7888 5 asks for. Its octets come right behind the announcement,
  so skipping the command would read them as commands, and a message's
  content is often someone else's choice: a client appending it would run
  whatever commands it hides as the user. The other choice, reading the
  octets only to throw them away, can mean 4 GiB. A count too long for 32
  bits is over the limit too, in either form; the codec's fragmentizer
  cannot count it and takes the line for a whole command, so the decoder
  looks for `{n}` and `{n+}` at the end of every line itself.

The server announces `LITERAL-` (RFC 7888 5), which IMAP4rev2 includes, and
not `LITERAL+` (5 forbids announcing both). A non-synchronizing literal may
then be at most 4096 octets. A longer one that is within the limits above is
refused with the first choice of RFC 7888 4 instead: the decoder reads its
octets, framed as the literal they are, to the end of the command, decodes
none of it, and answers `BAD [TOOBIG] non-synchronizing literal over 4096
octets` (5 asks for TOOBIG on an APPEND; every command gets it), or `* BAD
[TOOBIG] ...` for a line without a tag. The session then goes on with the
client's next command. Reading costs no more than an APPEND that is taken,
and a client that breaks the 4096-octet rule is told why without being
disconnected, which RFC 7888 4 warns can make naive clients reconnect and
repeat the upload forever. A synchronizing literal later in such a command
gets no continuation, and the command is refused there with the same
`BAD [TOOBIG]`.

A command can still grow past the limit in a line that announces no
literal: the line that ends it, or the only line of a command without
literals. Its size is known only once that line has arrived, and the
connection then ends with the same BYE.

After that BYE nothing more is decoded: no octet the client sent after the
refused announcement, or after the line that took the command past the
limit, is read as input. A client still sending when the connection closes
may see it reset rather than read the BYE.

## 9. IMAP4rev2

The server announces `IMAP4rev1 IMAP4rev2`, and every extension IMAP4rev2
folds in by its own name too, so IMAP4rev1 clients can use them (RFC 9051
Appendix A): `ENABLE`, `ESEARCH`, `SEARCHRES`, `IDLE`, `NAMESPACE`,
`UNSELECT`, `UIDPLUS`, `MOVE`, `LIST-EXTENDED`, `LIST-STATUS`,
`SPECIAL-USE`, `CHILDREN`, `LITERAL-`, `STATUS=SIZE` and, where a password
may be sent, `SASL-IR`. `BINARY` is not announced: IMAP4rev2 has only its
FETCH items (Appendix B), and the capability would promise APPEND's
literal8, which is refused (section 5).

`Config::imap4rev2` in `crates/rp-imap` is on by default, and so is
`imap4rev2` in the configuration file's `[imap]` section. Setting it to
`false` is an off switch: the server then announces IMAP4rev1 alone,
ignores `ENABLE IMAP4rev2`, and every client gets IMAP4rev1 with the
extensions above, which stay on. The configuration file refuses keys it
does not know, so a release from before this setting will not start with
`imap4rev2` in the file, even as `false`: remove the line before going back
to one.

Nothing changes for a client until it sends `ENABLE IMAP4rev2`, as 7.2.2
asks of a server that announces both; IMAP4rev1 clients (Thunderbird,
Apple Mail, Outlook, Python's `imaplib`) see the server as before, with the
extensions they ask for by name. After `ENABLE IMAP4rev2`, the session
answers as RFC 9051 has it, item by item below:

| | IMAP4rev1 session | after `ENABLE IMAP4rev2` |
|---|---|---|
| SEARCH without `RETURN` | `* SEARCH 1 2 3` | `* ESEARCH (TAG "t") ALL 1:3` |
| SEARCH with `RETURN` | ESEARCH | ESEARCH |
| SELECT, EXAMINE | `RECENT`, `[UNSEEN n]` | `* LIST (...)`, no `RECENT` or `[UNSEEN]` |
| `\Recent` | claimed, shown in FLAGS, `RECENT` with EXISTS | none |
| Mailbox names | modified UTF-7 | UTF-8, as sent |
| Quoted strings sent | 7-bit | may carry UTF-8 |
| `message/global` in BODYSTRUCTURE | a basic part | a message, like `message/rfc822` |

One part of RFC 9051's grammar is not taken yet: a FETCH `<partial>` origin
or length past 32 bits (its `number64`) is `BAD`, as in IMAP4rev1. No message
can be that large here (the size limit of section 8), and a response could
not echo such an origin anyway, since the `<origin>` it carries is a 32-bit
`number`.

Accepted in both: UTF-8 in quoted strings, `LITERAL-`, `$` and result
options, every extension above, and what IMAP4rev2 dropped (`LSUB`,
`CHECK`, `RFC822*`, `STATUS RECENT`, `SEARCH NEW`/`OLD`/`RECENT`). The same
in both: CAPABILITY, and the UID in every unsolicited FETCH.

- The switch: `ENABLE IMAP4rev2` (the decoder upper-cases the name) sets
  the session's `rev2` and answers `* ENABLED IMAP4rev2`. Until a client
  sends it, answers follow IMAP4rev1, as 7.2.2 asks of a server that
  announces both. CAPABILITY is the same before and after any ENABLE
  (6.3.1): it depends on the configuration, the connection's TLS and
  whether the client has logged in (STARTTLS is offered before login only).
- Strings: a quoted string may carry UTF-8 in either mode (4.3.1 asks
  servers to accept it), for every command: imap-codec's `ext_utf8`
  feature, and the same rule in `rp-imap-wire`'s own parsers (the extended
  LIST and SEARCH, through the shared `cursor.rs`). The 8-bit bytes must make valid UTF-8, as
  in a literal; anything else is `BAD`. The server writes UTF-8 in a quoted
  string only to a client that enabled IMAP4rev2 (Appendix A): ENVELOPE
  and BODYSTRUCTURE strings stay 7-bit, and so do names for IMAP4rev1.
- Mailbox names (5.1): an IMAP4rev1 client sends and gets names in
  modified UTF-7 (RFC 3501 5.1.3). A raw UTF-8 name from it, which RFC
  3501 does not allow but some clients send, keeps its non-ASCII
  characters, and any valid `&...-` run in it is still decoded; a name
  that is not valid modified UTF-7 at all is taken as sent. Once a client has
  enabled IMAP4rev2, names are UTF-8 both ways and taken as sent: `&` is
  just a character, so `CREATE "A&APE-o"` makes `Año` for IMAP4rev1 and
  `A&APE-o` for IMAP4rev2, which an IMAP4rev1 client then sees as
  `A&-APE-o`. The decoder reads names as sent and applies the mode once
  (`names_in_mode`), for the commands imap-codec reads and the extended
  LIST alike; `encode::mailbox` takes the mode, for LIST, LSUB,
  LIST-STATUS, STATUS and SELECT's LIST. A name goes out quoted when it
  can (no CR, LF or NUL, under 1024 octets) and as a literal otherwise.
  The session switches the decoder when it handles `ENABLE IMAP4rev2`, and
  decodes one command at a time after handling the one before, so a
  command pipelined behind the ENABLE is read in the new mode. Names are
  held to Net-Unicode (section 5) in both modes, and a name that is not in
  NFC is refused rather than normalized, so there is no denormalized name
  to accept and SELECT never owes an OLDNAME (6.3.2).
- SELECT and EXAMINE (6.3.2, Appendix E 10 to 12): for an IMAP4rev2
  client they send `* LIST (<attributes>) "/" <name>` after EXISTS, with
  the attributes LIST gives (`\HasChildren` or `\HasNoChildren`, the
  special use, and `\Subscribed` when the mailbox is subscribed: the list
  must be accurate) and the name as stored, and leave out `* n RECENT` and
  `[UNSEEN n]`. An IMAP4rev1 client gets the same SELECT as before.
- `\Recent` (section 5) does not exist in IMAP4rev2: a session that
  enabled it claims none, so mail it is the first to see stays recent for
  the next IMAP4rev1 session; it is sent no `RECENT` response, after
  SELECT or with a later EXISTS, and no `\Recent` in FETCH; `SEARCH
  RECENT` and `NEW` match nothing and `OLD` everything. A session that
  enables IMAP4rev2 with a mailbox selected stops showing the messages it
  had as recent; they were claimed, so no other session gets them (6.3.1
  has clients send ENABLE before selecting). `STATUS (RECENT)` and
  `SEARCH RECENT`, `NEW` and `OLD`, which IMAP4rev2's grammar dropped, are
  still answered rather than refused if an IMAP4rev2 client sends them, a
  deliberate leniency: Appendix A only has the server not send removed
  data unasked, and STATUS RECENT counts the unclaimed messages as for
  anyone.
- BODY and BODYSTRUCTURE (7.5.2, Appendix E 16): a `message/global` part
  is written as a message, with the envelope, body structure and line
  count of the message inside, as RFC 9051's `media-message` has it; RFC
  3501's grammar has it as a basic part (section 5).
- SEARCH (6.4.4, 7.3.4, Appendix E 4): IMAP4rev2 answers SEARCH with
  ESEARCH only, so for a client that enabled it a SEARCH without result
  options answers as `RETURN (ALL)` would: `* ESEARCH (TAG "t") [UID] ALL
  <set>`, or just `* ESEARCH (TAG "t") [UID]` when nothing matches. An
  IMAP4rev1 client gets RFC 3501's `* SEARCH 1 2 3` as before, unless it
  gives result options (section 10).
- `LITERAL-` and `APPENDLIMIT=<n>`: section 8. The limit is the same for
  every mailbox, so it is announced in the global form of RFC 7889 2 (a).
  The STATUS item `APPENDLIMIT` belongs to the mailbox-specific form (RFC
  7889 3, announced as a bare `APPENDLIMIT`), which the server does not
  use; STATUS and LIST-STATUS answer it `BAD`, as any unknown item.
- `UNSELECT` with no mailbox selected is `BAD` (6.4.2, and RFC 3691).
- STATUS (6.3.11) answers `DELETED`, the messages with `\Deleted`, and
  `SIZE` (RFC 8438, announced as `STATUS=SIZE`), the sum of the messages'
  `RFC822.SIZE`, which 8438 asks it to be at least; past 32 bits too. It
  also answers `DELETED-STORAGE`, which comes with `QUOTA=RES-STORAGE`
  (section 11). An item the server does not know makes the command `BAD`;
  it used to be left out of the answer. These counts, and `RECENT`, are
  counted from the
  mailbox's messages when asked for (`Store::mailbox_counts`), in the
  statement that reads the mailbox's other counters, so one answer
  describes one state; no counter is stored, so none can drift and no
  migration was needed. LIST-STATUS counts them for every mailbox in its
  snapshot (section 7).

## 10. SEARCH syntax

`imap-codec` reads SEARCH as RFC 3501 has it, with CONDSTORE's `MODSEQ`.
What RFC 9051 adds to it is read by `crates/rp-imap-wire/src/search.rs`,
which runs only on a SEARCH imap-codec refused, as the extended LIST does:

- Result options, `RETURN (MIN MAX ALL COUNT SAVE)` (RFC 9051 6.4.4, from
  ESEARCH, RFC 4731, and SEARCHRES, RFC 5182), in any order and case.
  `RETURN ()` is read as `RETURN (ALL)`, as 6.4.4 says. Any other option
  (`PARTIAL`, `X-...`) gets BAD, which 6.4.4 requires.
- `$`, the result a `SEARCH RETURN (SAVE)` kept, as a key or after `UID`
  (both name the same messages), anywhere a key may stand.
- `LARGER` and `SMALLER` with RFC 9051's `number64`, up to 2^63 - 1.

It gives a command only when one of those is used; a SEARCH without them
stays imap-codec's to accept or refuse, so plain SEARCH behaves exactly as
before. Everything else follows imap-codec's grammar: keys and names in any
case, quoted strings of 7-bit text or UTF-8 (`ext_utf8`, section 9),
literals without NUL, search strings that must be UTF-8, dates that must exist, leading zeros in numbers, and the same
nesting limit. A differential test holds the two parsers to the same
`Command` on every SEARCH case of the decoder's tests and on random
programs, whole and with octets changed.

`$` as the set of FETCH, STORE, COPY, MOVE (with UID or without) and UID
EXPUNGE stands right after the command name, so the decoder swaps it for
`1` in a copy of the command, lets imap-codec read the rest, and marks the
set as `SeqSet::Saved`. The copy is as large as the command, which the size
limit of section 8 bounds.

Result options (ESEARCH, RFC 4731, announced as `ESEARCH`) are answered in
either mode, since a client that sends them has used the extension: one
`* ESEARCH (TAG "t") [UID] [MIN n] [MAX n] [ALL set] [COUNT n] [MODSEQ m]`
in place of `* SEARCH`, the UID indicator for `UID SEARCH`. When nothing
matches, MIN, MAX and ALL are left out and COUNT is still sent if asked
(6.4.4). ALL is a sequence set with runs as ranges, and a range joins only
numbers that all matched, so a UID range never spans a UID that is not in
the mailbox (7.3.4). With a `MODSEQ` key and something found, MODSEQ comes
last (RFC 7162 3.1.10): the mod-sequence of the MIN or the MAX message when
only that was asked for, the higher of the two when both were, and the
highest of every message found with ALL or COUNT (RFC 4731 3.2). IMAP4rev1's
`* SEARCH` keeps RFC 7162's `(MODSEQ n)`.

The result option `SAVE` and the marker `$` (SEARCHRES, RFC 5182, RFC 9051
6.4.4.1, announced as `SEARCHRES`) keep a search's result in the session
and use it as a set:

- What is kept are UIDs, in the selected mailbox's session state, so a
  successful SELECT or EXAMINE starts with `$` empty, and UNSELECT and
  CLOSE drop it with the selection. UIDs are never reused, so `$` needs no
  updating when messages leave: it names the messages of the session's view
  whose UID it holds. A message another session expunged stays in the view,
  and so in `$`, until this session is told of the EXPUNGE, exactly as it
  would for an explicit set.
- A SEARCH with SAVE that succeeds sets `$` to what it found, or, with MIN or
  MAX and neither ALL nor COUNT, to just the message or two those return
  (Table 4). One that ends in NO (`[BADCHARSET]`) empties it. A
  BAD leaves it as it was, and so does any SEARCH without SAVE. A `$` inside
  a SEARCH with SAVE means the result kept before. SAVE alone sends no
  ESEARCH (6.4.4).
- `$` in FETCH, STORE, COPY, MOVE and UID EXPUNGE becomes sequence numbers
  in the view, or UIDs for the UID forms, whichever kind of SEARCH saved it;
  as a SEARCH key (`$` or `UID $`) it matches the messages it holds. An
  empty `$` is a valid set that names nothing, so no message is acted on
  (Example 6 of 6.4.4.4); the command still makes its usual checks first,
  so STORE in a read-only mailbox answers NO, and COPY to a mailbox that
  does not exist NO [TRYCREATE].
- The server never refuses to save, so it never sends `NOTSAVED` (6.4.4.3):
  `$` holds at most the UIDs the view had when it was saved, four octets a
  message, beside the view the session keeps in memory anyway; a SAVE that
  ends in NO frees it.
- Commands run one at a time in the order received, so a command
  pipelined behind a SEARCH with SAVE sees its result (6.4.4.2).

LARGER and SMALLER past 32 bits run as any other key.

SEARCH is read before the session knows who the client is, so the parser's
work and memory are bounded: linear in the command, which the size limit
of section 8 bounds; nesting (parentheses, `NOT`, `OR`) at most 9
levels deep, as in imap-codec; at most 16 result options (repeats
counted), 1024 keys, 65536 ranges in its sequence sets together, and 64
KiB in its strings together (search strings, header names, keywords and
the charset). Past any of them the command gets BAD.

## 11. QUOTA

The server announces `QUOTA` and `QUOTA=RES-STORAGE` (RFC 9208), in both
modes and with the IMAP4rev2 switch on or off. It does not announce
`QUOTASET`: limits are set by an administrator (docs/quota.md). The rules
and the store's side are in docs/quota.md; the commands are in
`crates/rp-imap/src/quota.rs`.

- GETQUOTA, GETQUOTAROOT and SETQUOTA need a login, like SELECT: before
  it they get `NO authenticate first` and tell nothing (RFC 9208 8).
- An account with a limit has one quota root, named `""`, over all its
  mailboxes. `GETQUOTAROOT <mailbox>` answers `* QUOTAROOT <mailbox> ""`
  and `* QUOTA "" (STORAGE <used> <limit>)`. The mailbox need not exist
  (4.1.2). Its name comes back as the session writes names: modified
  UTF-7 for IMAP4rev1, UTF-8 after `ENABLE IMAP4rev2`.
- An account without a limit has no root. GETQUOTAROOT answers
  `* QUOTAROOT <mailbox>` alone, and `GETQUOTA ""` gets
  `NO [NONEXISTENT]`, as GETQUOTA of any other name does.
- STORAGE counts units of 1024 octets. Usage rounds up and the limit
  rounds down, so a client never reads more room than there is: 1 octet
  used is 1, a limit of 1023 octets is 0.
- Usage and limit come from one read of the account row per command
  (`Mail::quota`), so the two numbers are of one moment.
- `SETQUOTA` gets `NO [NOPERM]`.
- STATUS and LIST-STATUS answer `DELETED-STORAGE` (5.1, which
  `QUOTA=RES-STORAGE` requires): the sum of `RFC822.SIZE` of the
  mailbox's messages with `\Deleted`, in octets. 5.1 allows this form
  when the exact space an EXPUNGE frees is costly to find: a message in
  another mailbox too frees nothing. `\Deleted` is per mailbox, so a
  message counts only in the mailbox where it has the flag. It is counted
  from the messages in the statement that reads the other counts, like
  `DELETED` and `SIZE` (section 9).
- APPEND and COPY that do not fit get `NO [OVERQUOTA] mailbox full`
  (4.3.1) and change nothing: no message, no UID, no usage. A COPY of
  several messages is one transaction, so it is refused whole even when
  some of them would fit. A COPY only adds usage when it has to make a new
  email, because the target already holds the message; a COPY into
  another mailbox adds a placement of the same email, which counts once.
- MOVE, EXPUNGE, STORE and DELETE are never refused for the quota,
  however far over it the account is.
- There is no MULTIAPPEND or CATENATE, so APPEND stores one message.

## 12. Limits on connections and logins

The number of connections per client and the failed logins are settings of
the whole server, shared with the other protocols
([server-settings.md](server-settings.md)). On IMAP a connection over the
limit gets `* BYE too many connections`, or is closed on the port that
starts with TLS. A login over the limit gets `NO [LIMIT]` and then `* BYE`.

A connection that has not logged in holds a slot anyone can take, so it
gets little patience: 60 seconds for the TLS handshake, for each whole
command, however slowly its bytes arrive, and for reading each answer. Once logged in, the
idle timeout of 30 minutes applies. ManageSieve does the same. SMTP allows 5
minutes at every step, as RFC 5321 asks.

## 13. Tests

- `crates/rp-imap-wire`: the RFC 7162 syntax examples; the extended LIST
  forms with the ones RFC 5258 refuses; STATUS items, `DELETED`, `SIZE`
  and `DELETED-STORAGE` among them, and the unknown ones refused; the
  QUOTA commands, with a root name never read as a mailbox name; SEARCH's result options and
  `$` in the examples of RFC 9051 6.4.4, RFC 4731 and RFC 5182, literals
  inside SEARCH, `number64`, the refusals and each limit, and the
  differential tests against imap-codec described in section 10; literals
  over the limit or without room in every state of the decoder, a command
  of exactly the limit, a message of exactly APPENDLIMIT with the room
  around it, non-synchronizing literals over 4096 octets read to the end of
  their command and refused, and a client that keeps the protocol sending
  random literals around the literal limit, the command limit, the room
  left and the LITERAL- limit, pipelined and in random pieces, whose octets
  must never be decoded as input; UTF-8 quoted strings in both modes, in
  the extended LIST and in SEARCH as in imap-codec (the SEARCH differential
  tests quote UTF-8 text too), modified UTF-7 read only for IMAP4rev1 in
  every command with a name, `$` with COPY and MOVE included, the switch
  between two pipelined commands, and random Unicode names written as the
  server writes them in each mode and read back by CREATE and by both LIST
  parsers, as pattern and as reference.
- `crates/rp-store` conformance: conditional flag changes, tombstones (and
  the first removal among some UIDs), recent messages claimed once, also
  by sessions asking at once, and the `DELETED`, `SIZE` and
  `DELETED-STORAGE` counts through
  STORE, COPY, MOVE, EXPUNGE and a JMAP destroy, the same alone and in a
  listing.
- `crates/rp-imap` tests: SEARCHRES with every example of RFC 9051
  6.4.4.4 (RFC 5182) pipelined as there, the BADCHARSET one included, `$`
  for each mix of result options (Table 4), reset by SELECT, EXAMINE,
  UNSELECT and CLOSE and kept by a BAD, mapped between sequence numbers and
  UIDs both ways, empty for every command that takes a set, after another
  session's EXPUNGE, and a seeded random mix of SAVEs, FETCH, STORE, SEARCH
  and UID EXPUNGE on `$`, SELECTs and another session's deliveries and
  expunges, checked against a model; `SAVE` and `$` before login and with
  nothing selected, with nothing run; ESEARCH with the examples of RFC 9051
  6.4.4 and RFC 4731 (verbatim, on a mailbox laid out to give their
  answers), the UID indicator, MODSEQ for each mix of result options,
  nothing found, IMAP4rev1's SEARCH unchanged before ENABLE and with the
  switch off, a failed SEARCH sending none, and, on seeded random mailboxes
  and queries, ALL expanding to exactly what IMAP4rev1's SEARCH lists, with
  MIN, MAX and COUNT agreeing for every mix of result options; `LARGER` and
  `SMALLER` past 32 bits; CONDSTORE, conditional STORE, the UID in every
  unsolicited `FETCH` (from `IDLE` and from commands) and, under CONDSTORE,
  in the answers of `STORE` and of a `FETCH` that sets `\Seen`, what
  `STORE .SILENT` tells of another session's change (also in a seeded
  random mix of `STORE`s by two sessions: a client that works out its own
  `.SILENT` changes must end up with the store's flags and, under
  CONDSTORE, its MODSEQs), QRESYNC SELECT and
  FETCH, VANISHED, also in a mailbox another session deleted, the
  expunge rules, the checkpoint RFC 7162 6 gives a
  client while a removal is held back (after `STORE`, `STORE .SILENT` and
  `FETCH`), EXPUNGE's `HIGHESTMODSEQ` while other sessions remove messages
  (it must never cover a removal the client was not told of), a destroyed
  message, concurrent
  EXPUNGEs, `\Recent` across sessions, `RENAME INBOX`, mailbox names
  (names that are not Net-Unicode refused, random names through `CREATE`,
  `LIST` and `SELECT`: Net-Unicode ones round-trip, the others are
  refused; and a name stored before the rule), commands hidden in a
  literal over the limit or over 4096 octets when not synchronizing,
  before and after login, synchronizing literals refused before they are
  sent, on lines with a tag and without, APPENDLIMIT, the capabilities,
  RFC 9051 section 8's sample connection (adapted: LOGIN, the server's own
  SELECT data, a body of the size the sample's BODY gives) on a server with
  the default configuration, the capability list in full with the switch
  on and off and unchanged by login and ENABLE, `message/global` in each
  mode's BODYSTRUCTURE, `ENABLE IMAP4rev2` with the switch off and on, UNSELECT with nothing
  selected, STATUS and LIST-STATUS `DELETED`, `SIZE` and
  `DELETED-STORAGE`, the QUOTA commands (section 11: before login, a
  limited and an unlimited account, a mailbox that does not exist in each
  mode's names, the rounding, SETQUOTA, APPEND and COPY over the quota
  changing nothing, a COPY refused whole, and STORE, MOVE and EXPUNGE far
  over it), IMAP4rev2's names
  (UTF-8 quoted strings from an IMAP4rev1 client, one mailbox as each mode
  names it in every response that carries a name, a command pipelined
  behind `ENABLE IMAP4rev2`, and random Net-Unicode names created in
  IMAP4rev2 mode, listed, STATUSed and selected in both), the SELECT of
  each mode whole, IMAP4rev2 sessions beside IMAP4rev1 ones for `\Recent`,
  also as a seeded random mix checked against a model of the recent mark,
  and every
  basic and extended LIST form of an outside interoperability script (24
  commands), `RECURSIVEMATCH` with RFC 5258's example 9, LIST-STATUS,
  the wildcard matcher against the old one on random input and in time
  on patterns that were exponential, and two sessions racing
  SUBSCRIBE/UNSUBSCRIBE/DELETE against RENAME/DELETE, whose end states
  must be ones some order of the two commands gives. `crates/rp-mail`
  unit-tests the name rule itself, and what a filter's `fileinto :create`
  of a refused name does.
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
  large response in pieces, repeated items dropped in linear time, and the
  sections inside an encoded attached message cut from a body decoded once
  (`fetch.rs`).
- `crates/rp-jmap` tests: `Email/changes` and `Mailbox/changes`, paging
  with `maxChanges`, and states that cannot be answered; `Mailbox/set`
  holds names to the same rule as IMAP, and lets an update send back a
  name stored before it.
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
