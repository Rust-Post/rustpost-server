# Blocked attachment types

RustPost refuses mail that carries files of dangerous types (programs,
scripts, shortcuts, disk images), as Gmail and Microsoft 365 do. Each
hosted domain has a policy. It starts with a built-in list, and the
domain's administrators can change it.

This is not a virus scanner. It looks at file names and at the inside of
archives, and it can refuse archives protected by a password, which no
scanner can open.

It does not see, today: files a client finds inside a text body
(uuencode, yEnc, BinHex), files inside Outlook's `winmail.dat` (TNEF),
the inside of gzip, bzip2 or tar files, and the entry names inside RAR
and 7z archives (only their password protection is judged). It may
refuse, as "could not be checked", a ZIP stored in a container that
keeps it in sectors with other data between them (an Outlook `.msg`, a
legacy `.doc` with an embedded object): the pieces it sees are not a
whole ZIP. It may also refuse a truncated copy of a message, as in a
bounce that returns only the start of the original: one whose base64
body is followed by the bounce's note (Exim's "only the first 2000 or
so are included") is not canonical base64 (rule 4), and one cut in the
middle of a ZIP whose entries use data descriptors (macOS `ditto`
archives, streamed Office documents, an empty stored entry in a
streamed ZIP) leaves an entry claimed as an archive that does not read
as one.

## 1. Rules

1. A message is refused when one of its files has an extension on the
   list of the policy that applies. The extension is what follows the last
   dot of the file name, lower case, after removing trailing dots and white
   space (`Invoice.PDF.exe.` has extension `exe`). A name that carries a
   path (`C:\x\run.exe`, `bin/run.exe`) is read from its last `/` or `\`.
   A name with a NUL is checked both whole and cut at its first NUL, as
   extractors and clients differ; and each of those also without an NTFS
   stream suffix `::$DATA` or `:$DATA` (any case, at the end), which
   Windows writes the file without. A colon elsewhere is part of the name
   (`Amazon.com: Your order has shipped.eml` is an `.eml`).
2. When readers disagree, every reading is checked, and only to add names:
   sweeps and extra readings only add names to check by type. That a file
   cannot be checked, or that it is an archive, is claimed only from the
   structure a real reader follows (a name, a type or first bytes that a
   reader opens the file by, a directory that lists an entry, a stream of
   local headers from the start); a chance signature in a photo or a
   video claims nothing, so ordinary mail is not refused. "Its files" are every
   MIME part with a name, at any depth, including the parts of attached
   messages. A part's names are those the MIME parser reads (decoded its
   way: other charsets, lax encoded words) together with a lexical sweep
   of the part's raw header block. The sweep reads only the part's own
   MIME fields that name a file: every `name` and `filename` parameter of
   `Content-Type` and `Content-Disposition`, in plain, RFC 2231 (`name*`)
   and continued (`name*0`, `name*0*`, in any order, with gaps, a section
   given twice read with its first and with its last value) forms, quoted
   or not, wherever it stands (after `;`, after a comma, without a `;`;
   an unquoted value also cut at white space and at a comma, a quoted one
   never); `Content-Name`; `X-Sun-Data-Name`; and the last segment of the
   path of `Content-Location`, without query or fragment (a URL without
   a path names nothing). A `Subject` or any other field names no file. A
   name from `Content-Location` is checked by type but claims no archive,
   and an inline web resource (a `text/*` or `image/*` part without a
   `Content-Disposition`, as in a saved web page) takes no name from it.
   Encoded words are decoded wherever they are, with the white space
   between two of them dropped and kept, base64 read leniently too;
   RFC 2231 values with a `%` that starts no escape kept and dropped. Each
   value is read with folds kept and with folds removed (`evil.` and
   ` exe` on two lines is `evil.exe`), and fields are split at CRLF and LF
   and, in a second reading, at a bare CR too.
   `Content-Description` is prose and is not read. A `message/rfc822`
   part's own name is checked like any other (a subject that ends like an
   extension is refused; every reading wins), and its content is scanned.
   A message sent as a file (a part named `.eml`, or one whose bytes start
   with a header field and parse as a message with a MIME structure, as
   when Outlook or a webmail attaches a dragged message as
   `application/octet-stream`) is opened as a message by mail readers: its
   bytes are also read as one, to four levels, and its names count. That
   reading only adds names: nothing in it is noted as unchecked, except a
   limit of section 4, which stops the scan wherever it is reached.
   A part is read the way every client reads it only when its structure
   is not in doubt: rule 4 lists what is.

   A part's body is decoded the way every reader decodes it. Base64 must
   be canonical (rule 4): one stray `=` makes one decoder realign and
   another skip it, and they see different files. Quoted-printable in
   which some `=` is neither an escape of two hex digits nor a soft line
   break right before CRLF or LF is read each way readers read it: that
   `=` kept or dropped, and `=` followed by blanks and a line break, or by
   a bare CR, taken as a soft line break or not; every reading (with the
   MIME parser's) is swept as below.

   A part is an archive by what its bytes hold, never by its name alone:
   every part but a text body without a name, decoded in full, is swept
   for ZIP headers at any offset (a ZIP after junk, sent as `.rar`,
   `.tar` or `.bin`, is still a ZIP to unzip and bsdtar), and when a
   policy has `blockEncrypted` for a RAR or 7z signature in its first MiB.
   What a name, a `Content-Type` or the first bytes claim is used only to
   tell a damaged archive (rule 4) from a file that holds none. Each
   counts, whatever the others say and in whatever order they come: a
   file claims every kind of archive (ZIP, RAR, 7z) that one of its names,
   its type or its first bytes gives, and each kind it claims must read
   as one (a RAR or 7z under `blockEncrypted`). One exception: when the
   names of a part and its first bytes agree on one kind, its
   `Content-Type` claims no other, since mail programs send a `.rar` or a
   `.7z` as `application/zip`. A claim that fails only adds "could not be
   checked": what can be read of the bytes is swept all the same (what a
   deflate stream gave before it stopped, a body in an unknown encoding as
   it is), claiming nothing. A RAR or
   7z signature further in that leads to no archive a reader could open
   holds no file, and is clean. Every
   entry of a ZIP is a file too, under every name it has. The scan does
   not follow any one extractor's way through the archive (end record,
   directory, raw offsets, local headers skipped by their sizes, which
   extractors do differently): it sweeps the archive's bytes once for
   every local (`PK\x03\x04`) and central (`PK\x01\x02`) header
   signature, at any offset, and every header whose fixed fields and name
   are within the bytes gives its names (the header's, and the Info-ZIP
   Unicode path of as much of its extra field as is there), whatever its
   sizes and extra field say: a size that cannot be read makes the entry
   cut short or missing, never nameless. A ZIP64 field gives one value per
   saturated size, in order, as libarchive reads it.
   An entry is listed only when a reader follows it: a central header
   inside the directory an end record gives (every end record is read),
   or one a reader reaches walking that directory header by header from
   where the record says it starts, by its size or by its offset (readers
   fall back to the offset when the size is wrong), each local header
   such a central header points at (through the shift of each directory
   around it, and at its raw offset when no shift finds it, or when any
   listed entry's local header is only at its raw offset, as Info-ZIP
   unzip then drops the shift for the whole archive; each local header
   found is a reading of its own), or a local header a streaming
   reader reaches from the start of the bytes (or right after a split
   archive's `PK\x07\x08` or `PK00` marker there). A central header for
   an entry on another disk of a split archive lists nothing in this
   piece, a directory entry has no data to miss, and in a piece of a
   split archive (one that starts with the marker) data that goes on
   past its end is not missing. Structure no reader this scan models
   follows may add names and passwords, never take them away (readers
   skip junk between entries, read a deflate stream past a signature
   inside it, and find what no model of them here reaches: ditto and
   libarchive reading a stream both do): a central header no directory
   lists is an entry of its own, for its names and its encryption, and
   never changes the method, encryption or size of an entry a reader
   follows. Listed central headers that point at
   one local header and read it otherwise (another method or size, as two
   directories may) each give a reading of their own; those that agree
   read it once. Each reading is of the local header as it is, never of
   what another reading left, so their order does not matter; one of its
   own keeps its central header's names and the local header's, charged
   again. A central header reached by walking a directory is listed for
   the disk of the end record that reaches it; one that end records of
   two disks reach is listed whatever its disk (readers differ in which
   record they read), whatever the order of the records. A streaming
   reader follows the local header itself: when a directory reads it
   otherwise, that is a reading of its own too. A directory whose size
   runs past the end of the bytes says the data is there in full, and it
   is not: missing (rule 4). Every entry the sweep finds is refused as
   encrypted (with a method ZIP defines) under `blockEncrypted`, listed or
   not; only a listed entry is claimed to be an archive by its name or
   first bytes, and only one a central header lists counts as missing
   when its data is not there. A deflate stream is whole only when
   it reaches its final block: one that stops before it is damaged. A
   streamed entry whose stated size runs past the end (one cut short) is
   read as streaming readers read it, from the bytes that are there: its
   deflate stream as far as it goes, or its stored bytes. What that gives
   is read like any entry: the size is the sender's to state, so an entry
   its name or first bytes claim is an archive must still read as one
   (rule 4), whole or not. A cut ZIP reads as one as far as its headers
   go; a RAR or 7z cut short does not. An entry that claims nothing (the
   parts of a document cut short, as in the returned copy of a bounce) is
   read for its names. An empty entry or part holds nothing, whatever its
   name says. Any other header (compressed data that happens to parse, a
   chance signature in a photo) only adds names and passwords: it claims
   nothing, and is opened for what it may hold. AppleDouble files (`._name`, anything under
   `__MACOSX/`, or bytes starting `00 05 16 07`) are Finder metadata and
   never claim an archive, whatever their names say (an entry that also
   has another name, or another reading of it, claims what that one
   does); what they hold is
   still swept for names like any other bytes, as far as their deflate
   stream goes (as for any entry that claims nothing). So is a MIME part of type
   `application/applefile` (or with those first bytes), which Apple Mail's
   `multipart/appledouble` (RFC 1740) sends under the file's own name. A ZIP stored
   uncompressed in another is swept with it, and its headers are read as
   the outer archive's as well, and counted once. A listed entry that
   its name or first bytes say is an archive is opened and its content
   read the same way,
   to four levels of ZIP (the attachment and three inside it: an office
   document inside a ZIP, with a spreadsheet embedded in it, is read
   through); a ZIP deeper than that is not opened, and counts as a file
   that cannot be checked (rule 4), and so does a RAR or 7z there under
   `blockEncrypted`.
3. When the policy has `blockEncrypted`, a message is also refused when it
   carries an archive protected by a password: a ZIP with an encrypted
   entry, a RAR (4 or 5) with encrypted headers or files, or a 7z whose
   coders include AES (a method id is read as a big-endian number, as
   7-Zip and libarchive read it, so leading zero bytes change nothing). Every RAR or 7z signature is looked for in the first
   MiB of a file, after a self-extractor's code, as their extractors do.
   A 7z usually keeps its coders in a packed header (`-mhc`, the default):
   that header is unpacked (LZMA, LZMA2 or stored) and read once; when the
   header itself is encrypted (`-mhe`), its own coders say so. A header is
   read as 7-Zip reads it (7zIn.cpp): the pack info, the unpack info and
   the substreams info once each and in that order (a section given again
   or out of order is no header 7-Zip opens, and the archive is
   unreadable); ids are numbers; a property 7-Zip does not know, or one
   before the id it waits for, is skipped by its size, as is a second
   list of pack sizes. A 7z signature anywhere in the first MiB whose
   signature header and next header CRCs match, as 7-Zip checks before it
   opens one, and that the scan cannot read through, could not be checked
   (rule 4) whatever the file's name; one whose CRCs do not match (a 7z
   stored inside a deflate stream, split by its blocks) is opened by no
   reader there.
4. The scan fails closed. When a policy could refuse something (its list
   is not empty, or it has `blockEncrypted`), a message the scan cannot
   finish is refused as "could not be checked": the MIME parser stopped at
   one of its limits; a part's end depends on the reader (a delimiter
   found in the middle of a line, or a missing delimiter or close
   delimiter where the part does not run to the end of its message as an
   RFC 2046 reader would read it); a part gives `Content-Type`,
   `Content-Disposition` or `Content-Transfer-Encoding` more than once
   (readers take the first or the last; also when the fields are split by
   a bare CR); a multipart has more than one `boundary` parameter, one
   longer than 70 characters (RFC 2046 5.1.1), or a body with something
   in it where its boundary never appears; a limit of
   section 4 was reached; a `message/partial` part (what its pieces make
   is not there to check); a part whose header block ends without a blank
   line (at the next boundary or the end of the message) and holds a line
   that is no field or fold, which a reader that ends the header there
   reads as the start of the body (lines split at LF, and also at a bare
   CR; a header of only fields gives no reader a body); a part that may be
   an archive (any part but a text part without a name) has a transfer
   encoding the scan cannot decode, or is in base64 that is not canonical
   (once space, tab, CR and LF are removed: a character outside the
   alphabet, an `=` anywhere but as one or two at the end, or a length
   that is not a multiple of 4); an attached message in such base64, or
   in quoted-printable whose readings (rule 2) differ; a file its name, type or first bytes
   claim is an archive in which no header and no end record parses, or
   where no RAR or 7z signature is; an entry a central header lists whose
   data cannot be found, and a ZIP entry known by its name to be an
   archive but packed with a method the scan does not inflate, or whose
   deflate stream does not reach its end; an entry cut short (rule 2)
   that its name or first bytes claim is an archive, and whose bytes read
   as none (an entry cut short is never missing, and one that claims
   nothing is never unchecked); a ZIP
   nested deeper than rule 2 opens (a RAR or 7z there too under
   `blockEncrypted`); and,
   under `blockEncrypted`, a 7z header packed with a coder the scan cannot
   unpack, or a RAR whose headers cannot be walked (the first piece of a
   multi-volume 7z, whose header is in the last piece, is one: it cannot
   be checked under `blockEncrypted`). An attacker must not
   be able to turn "not seen" into "allowed". Encrypted content is the
   exception the administrator chooses: without `blockEncrypted` an
   encrypted ZIP entry is not opened, even when its name says it is an
   archive, and the message is not refused for it (a 7z with encrypted
   headers hides even its names, and passes too).
5. Inbound mail (the MX listener): the policy is that of the domain of
   each envelope recipient as written in `RCPT TO` (an alias's domain, not
   its account's). One SMTP transaction only holds recipients whose
   effective policies are equal: a recipient whose policy differs from that
   of the first accepted recipient gets `452 4.5.3`, and the client sends
   it in another transaction (RFC 5321 4.5.3.1.10). At the end of DATA the
   message is checked against the policy of every recipient, read again
   then; if any refuses it, the whole message is refused with `550 5.7.1`.
   Nothing is stored and no bounce is sent by us. The check runs after
   the spam filter, on the bytes that would be stored (rule 12): a message
   the filter rejects is answered as spam, not for its attachments.
6. Outbound mail: every message reaches the outbound queue through one
   function, which checks the bytes queued (rule 12) against the policy
   its kind names. Nothing else can write a queue row: a row is made only
   with the scan's proof for its blob's bytes (the hash of exactly the
   bytes scanned), and a test also fails when another file makes one:
   - submissions (SMTP submission, JMAP `EmailSubmission/set`, MCP send,
     calendar invitations and replies, anything through
     `Mail::submit_from`): the domain of the envelope sender (`MAIL FROM`,
     which must be one of the account's addresses);
   - mail the server writes for an account (out-of-office and Sieve
     `vacation` replies, `:mime` ones included): the domain of the address
     it is sent from, its `From`, though its envelope sender is null. A
     refused reply is not sent; the trace says `reason: "attachment"`;
   - Sieve redirects: the domain of the address that received the
     message. A refused copy is not sent and the message is kept, with
     the note `redirect_attachment`;
   - a filter's refusal notice (a report that carries the refused
     message's header only): the built-in list. DSNs of the queue are not
     queued: they go to the sender's own mailbox, and carry the original
     message's header only (`text/rfc822-headers`), so they are not
     checked.

   A refused submission is not queued, and counts against the sending
   rate like an accepted one: an attempt is an attempt, and a costly
   message refused once is not scanned again and again for free.
   `554 5.7.1` in SMTP, `forbiddenToSend` in JMAP, with the reason of
   section 3. A refused redirect or reply costs the account nothing: a
   redirect's copy is checked before the rate is taken, so a refused copy
   is noted `redirect_attachment` even when the rate is used up. A check
   that fails before the message is queued (a policy that cannot be read,
   a blob that cannot be stored) sends nothing either, and gives back what
   it took of the rate: `451 4.3.0` in SMTP, and in JMAP the SetError
   `serverFail` ("nothing was sent"), never a failed method, which a
   client must read as "may have gone out". A submission's rate pays
   for its scan: once the scan has started, a client that goes away does
   not get it back (the scan runs to its end, and cancelling again and
   again must not buy free scans). Once the write that queues the message
   is sent to the store, the rate stays taken, also when that write fails
   or the client goes away meanwhile: a cancelled or failed write may
   still have committed. Only a queue row that a filter's
   delivery answers it did not write (the daily redirect limit) gives it
   back.
7. Local delivery from the queue (mail between users of this server, Sieve
   redirects to a local address) checks rule 5's policy for each local
   recipient as well, once the recipient is known: one gone since the
   message was queued fails with `5.1.1` whatever the message holds. A
   refused recipient fails for good with `5.7.1`, and the usual DSN tells
   the (local, authenticated) sender. Two addresses of one account get
   one copy: when the first is delivered and the second's domain refuses
   the message, the DSN reports the second as failed with `5.7.1` though
   the account has the message through the first.
8. Messages that do not travel are not checked: IMAP `APPEND`, JMAP
   `Email/import` and `Email/set` drafts, notes written over MCP.
9. A domain without a stored policy uses the default: enabled, the
   built-in list (section 2), `blockEncrypted` off. A domain that "uses the
   defaults" follows the built-in list as it changes between releases; a
   custom list is stored and does not change by itself.
10. A server admin, and a domain admin of that domain, can read and change
    the policy. A change is a compare-and-set on `revision`: a save made
    against an older revision is refused with `409 attachments.changed`, so
    two administrators never overwrite each other unknowingly. Revision 0
    means "no policy stored": a save from 0 creates the policy of the
    domain as it exists then, and overwrites none.
11. Deleting a domain deletes its policy.
12. What is checked is what is delivered or sent: outbound, the bytes
    queued (line ends normalised and DKIM-signed, so that a bare CR the
    stored draft has before a delimiter is the line end the recipient
    sees); inbound, the bytes stored, with the trace fields and the
    filter's; local delivery, the copy delivered, with its
    `Return-Path` and `Authentication-Results`.

    Release note: messages already in the queue when the server is
    upgraded to this version were never checked, and the queue does not
    check them again for remote recipients: they are delivered unchecked.
    Local recipients are checked as rule 7 says.

## 2. The built-in list

The default list, `rp_mime::attachments::DEFAULT_BLOCKED` (the same as
Gmail's, plus a few Windows shortcut and script types):

```
ade adp apk application appref-ms appx appxbundle bat cab chm cmd com cpl
diagcab diagcfg diagpack dll dmg ex_ exe gadget hta img inf ins iso isp jar
jnlp js jse lib lnk mde mjs msc msi msix msixbundle msp mst nsh pif ps1
psm1 reg scf scr sct settingcontent-ms shb sys url vb vbe vbs vhd vhdx vxd
wsc wsf wsh xll
```

## 3. Replies

`<name>` is the file name, made header safe (control characters removed)
and cut to 64 characters; a cut name ends with `...`, so a cut never looks
like a whole name with another extension. An empty name (or one made only
of control characters) is `unnamed attachment`, as is an archive
recognised by its bytes in a part without a name. For an entry of an
archive it is `<archive> (contains <entry>)`, each name cut on its own,
and inside a nested archive `<archive> (contains <inner> (contains
<entry>))`. When the message itself could not be read through (a limit of
the MIME parser, the part limit, a doubtful MIME structure of rule 4),
`<name>` is `the message`. SMTP replies and DSNs carry the text in
US-ASCII, with `?` for any other character. This text is for people: it
can be ambiguous (a name may contain ` (contains `), and programs must not
parse it.

JMAP's `forbiddenToSend` SetError carries the text alone as
`description` (without the SMTP code, as it is), and the same refusal as
data in the extra property `attachmentRefusal`:

```jsonc
{ "type": "forbiddenToSend",
  "description": "attachment type not allowed: photos.zip (contains run.js)",
  "attachmentRefusal": {
    "reason": "type",                 // type | encrypted | unchecked
    "path": ["photos.zip", "run.js"]  // outermost first; [] = the message itself
  } }
```

Each element of `path` is the name as found (control characters removed,
not cut, at most 255 characters, `""` for a part or entry without a name).
Clients name files from `path`, never from `description`.

| Where | Reply |
|---|---|
| Inbound, end of DATA | `550 5.7.1 attachment type not allowed: <name>`, `550 5.7.1 password-protected archive not allowed: <name>` or `550 5.7.1 attachment could not be checked: <name>` |
| Inbound, RCPT with another policy | `452 4.5.3 send this recipient in another message` |
| Submission | `554 5.7.1` + the same text; JMAP `forbiddenToSend` with it as `description` |
| Local delivery (DSN) | `5.7.1` + the same text |

The message trace records an inbound refusal as `Rejected` with reason
`attachment`.

## 4. Limits

Limits bound the work the scan does, not only what it outputs; reaching
any of them refuses the message under rule 4. Per message:

- 1000 MIME parts, and the MIME parser's own depth and nesting limits;
- 50 000 archive entries in all archives together (a ZIP of over a
  thousand Office documents, each opened, holds some 25 000), each also
  charged 46 bytes searched (its header's fixed fields): every central
  header the sweep finds counts, and so does every local header no
  listed central header points at, and every RAR header; a local header several central
  headers point at is read once (each of them counts), and the headers of
  a ZIP stored in another, swept with it and read again when it is
  opened, count once (by where they are in the outer bytes);
- 128 MiB of decompressed output in all, 32 MiB for any one nested ZIP or
  7z header; ZIPs four levels deep (rule 2);
- 64 MiB of compressed input fed to decoders in all, so that blocks that
  produce nothing (empty deflate blocks, LZMA2 chunks that reset state)
  still spend the budget (how many LZMA2 chunks a 7z header holds needs
  no limit of its own: each reads input, and each reset sets a table up,
  both charged);
- 16 MiB of names kept in all, each name charged 32 bytes besides its
  length, and 200 000 names: every name a header block gives, in
  every reading, before duplicates are dropped, and every name and
  Unicode path a ZIP header gives (headers may name the same bytes: each
  is charged);
- 256 MiB searched in all: the decoding of every part's body and of
  every attached message's, the parse of every file read as a message
  (rule 2), the sweep of every part and every entry opened, the search for a RAR or 7z signature, every MIME header block
  (each pass of the name sweep over it, each value decoded, and each
  encoded word up to the last `?=` of its value: a word that starts after
  it cannot close, so the rest is not looked at), the name and extra
  field of every ZIP header read, every end record, the literal tables
  an LZMA or LZMA2
  decoder sets up (each LZMA2 chunk that resets the state sets one up
  again),
  a multipart's body up to its first boundary (searched linearly, and
  only for a boundary of at most 70 characters), each place a ZIP64 end
  record is looked for (three for each locator: right before it, at the
  offset it gives, as Info-ZIP unzip seeks there, and any record the
  sweep found whose own size says it ends at the locator, which finds a
  record with extensible data behind a prefix), the size of every ZIP64
  end record the sweep found, and each directory around each central
  header, 64 bytes each (its shift is looked up for a local header, and
  each one found is a reading, kept as a copy of the central header with
  its names charged again: past the names limit, the archive could not
  be checked).

Work is charged as it is done, by the loop that does it, and also when it
fails: a decoder that runs out of input stops there and its input and
output count; a search is charged before it runs and is not made past
the limit. Charging is the one way work is counted: the budget's charge
also counts the work, so the two cannot drift apart.

Another test (`an_ordinary_corpus_scans_clean`) scans a corpus of
ordinary files (Office and LibreOffice documents, ePub, PDF, RTF, web
archives, tar, ZIPs from Info-ZIP, bsdtar, Python, macOS ditto and
Archive Utility, 7z from bsdtar in every coder, nested ZIPs) as
attachments: each is clean under both policies.

A test (`crates/rp-mime/tests/cost.rs`) holds the scan to this. It runs
adversarial messages of 64 KiB to 1 MiB (messages inside messages,
messages sent as files inside each other, RAR
and 7z signatures that lead nowhere, 7z headers asking for the largest
LZMA tables, empty ZIP names sharing their bytes, overlapping ZIP names,
encoded
words without a close, tens of thousands of name parameters, folds and
bare CRs, ambiguous quoted-printable, non-canonical base64, many parts, a
body without its boundary, nested ZIPs, deflate bombs, 7z headers of
many folders, of folders of many coders or of unpack info given again
and again, RAR 5 extra areas, 7z archive properties and unpacked
headers, and ZIP extra fields that many headers found at many signatures
share, ZIP directories, central headers and local headers crossed, many
header fields, many empty parts) and bounds the work the
scan counts (bytes read, compared, searched or written, tables set up)
and the memory it holds (names, decoded readings, extracted entries, the
parse of each message) by a constant times the message's size plus what
these limits allow. Because that is the scan's own count, the same test
checks the count: each message is scanned in a process of its own, and
the peak resident memory the operating system reports for it, past that
of a process that only reads the message, must be at most twice what
the scan counted plus 4 MiB (release builds); and the time the scan
takes must be at most 400 times what a search of as many bytes as the
work it counted takes in the same process. Memory the scan keeps and
does not count, and passes over bytes it does not charge (one for each
of many headers or signatures), fail it. Work that no limit charges, or that grows faster than the
message, fails the test instead of costing time. No clock is read, so
the test sees only the work the scan reports: a pass that reports
nothing is invisible to it. As a backstop for those, a release build
also runs each generator's 1 MiB message under a clock, generously (two
seconds each); debug builds skip that test.

The transfer encoding of a part is decoded in full (within the message
size) before its first bytes are judged, so the bytes judged are those a
client sees. Each quoted-printable reading past the MIME parser's (at most
four, only when rule 2 says readers part ways) is charged as a search of
the encoded body. Arithmetic on sizes and offsets read from archives is
checked: an overflow makes the archive unreadable (rule 4), never a panic.

## 5. Storage

Migration `0026_attachment_policy.sql`:

```sql
CREATE TABLE attachment_policy (
    domain TEXT PRIMARY KEY REFERENCES domain (name),
    enabled BOOLEAN NOT NULL,
    -- JSON array of extensions, or NULL to use the built-in list.
    extensions TEXT,
    block_encrypted BOOLEAN NOT NULL,
    revision BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    -- The client's id of the save that gave this revision, if it sent one.
    save_id TEXT
);

-- Revisions come from one sequence for every domain.
CREATE SEQUENCE attachment_policy_revision;
```

A missing row is revision 0. The first save inserts the row only if none
exists; later saves update it only where `revision` equals the expected
one, in one statement. Either takes its revision from the sequence and
sets `save_id` to the one sent, or to NULL.

## 6. Admin API

| Request | Who | Answer |
|---|---|---|
| `GET /api/admin/domains/{name}/attachments` | server_admin; domain_admin of it | `AttachmentPolicy`; 401 `auth.required`, 403 `admin.forbidden`, 404 `not_found` |
| `PUT /api/admin/domains/{name}/attachments` `UpdateAttachmentPolicy` | server_admin; domain_admin of it | `AttachmentPolicy`; 401 `auth.required`; 403 `admin.forbidden` (also for a domain the caller does not administer that does not exist); 404 `not_found` for an unknown domain, also when it is deleted while the save is made; 409 `attachments.changed`; 422 `request.invalid` with `extension.invalid` on `extensions[i]`, `value.range` on `extensions`, `value.required` on `extensions` (left out or `null` with `useDefaults` false; with `useDefaults` true, left out or `null` is accepted as no list), `value.invalid` on `saveId`, or a body that does not have the shape: `value.required` on a missing field, `value.invalid` on a field of the wrong type (`extensions[i]` that is not a string, `extensions` that is neither a list nor `null`, also with `useDefaults` true; an `expectedRevision` that is not an integer from 0 to 2^64 - 1) |

`{name}` is read as the lookup reads it, lower case and without a
trailing dot, for the permission too. The answers go in this order: 403
for a domain the caller does not administer, then 404 for an unknown
domain whatever the body says (the resource does not exist), then 422 for
the body, then 409.

```jsonc
// AttachmentPolicy
{ "domain": "example.org",
  "enabled": true,
  "useDefaults": true,
  "extensions": ["ade", "adp", ...],    // the list in force, sorted
  "blockEncrypted": false,
  "defaults": ["ade", "adp", ...],      // the built-in list, sorted
  "revision": 0,                        // 0 until the first save; see below
  "updatedAt": null,                    // RFC 3339 time of the last save
  "saveId": null }                      // saveId of the save that gave revision

// UpdateAttachmentPolicy
{ "enabled": true,
  "useDefaults": false,
  "extensions": ["exe", ".JS"],         // ignored when useDefaults is true
  "blockEncrypted": true,
  "expectedRevision": 0,
  "saveId": "k3J9-save_01" }            // optional
```

`saveId` is an id the client chooses for one save: 1 to 64 characters
of `A-Z`, `a-z`, `0-9`, `_` and `-`, otherwise 422 `value.invalid` on
field `saveId`. The policy keeps it with the revision that save gave and
answers it as `saveId` until the next save; a save without one sets it
to null, as is a policy never saved. It tells a client whether the
current revision came from its save: one that lost the answer to its
save (a timeout, a dropped connection) reads the policy, and its own
`saveId` means its save made the current state; another `saveId` (or
null) with a revision past its `expectedRevision` means its save did not
make the current state (it may have landed and been replaced since).
Comparing content cannot tell this: another administrator may have saved
the same.

`revision` 0 means "no policy stored", and every save gives a new
revision from a single sequence for all domains: a revision is never
given twice, not even to a domain deleted and created again, so a save
made from a revision above 0 read before that is refused with 409. A
save from 0 creates the policy on the domain as it exists when it is
saved: after a delete and re-create there is nothing to overwrite, and
it is saved. An `expectedRevision` past any revision given is refused
with 409 too.

Extensions are trimmed, a leading dot removed, duplicates dropped. Each
is lower-cased in ASCII only (the Kelvin sign stays itself rather than
becoming `k`, and is refused) and must be 1 to 32 characters of `a-z`,
`0-9`, `-` and `_`:
the first bad one is reported as field `extensions[i]`, where `i` is its
index in the list as sent, with code `extension.invalid`. At most 500
remain after duplicates are dropped; past that the field is `extensions`
with code `value.range`. An empty custom list with `enabled` is allowed:
then only `blockEncrypted` can refuse. With `useDefaults` false,
`extensions` must be sent. Saving with `useDefaults` true stores no list:
a custom list saved before is discarded, and the `extensions` sent are
ignored: their values are not checked as extensions, but the field must
still be absent, null or a list of strings (422 `value.invalid` on
`extensions` or `extensions[i]` otherwise).

## 7. Webmail

The JMAP session carries, for each domain the account has an address in
and whose policy is enabled, the list in force, under the account
capability `https://rustpost.org/ns/jmap/attachments`:

```json
{ "policies": { "example.org": { "blockedExtensions": ["exe"], "blockEncrypted": false } } }
```

It is a hint for the composer: the server enforces the rules whatever the
client does. The composer shows the server's reason when a send is
refused (section 3). The session's `state` ends with `-<p>`, a
fingerprint of the stored revision of each of the account's domains (and
of the built-in list, for those that use it), so it moves whenever a
policy of one of them is saved or deleted, the account's domains change,
or a release changes the built-in list, and clients fetch the session
again. The
capability and `p` come from one read; when the policies cannot be read
the capability has none and `p` is `x`, so the session is fetched again
once they can be. That read is one query (the account's addresses by
their index, each domain's policy by its key), made for each session and
for each API response's `sessionState`.

## 8. With the quota

Both checks run on every path where both apply (docs/quota.md); neither
returns before the other is asked where the other could refuse, and a
refusal of either writes nothing. When both would refuse, the refusal
the sender cannot cure by waiting wins: a blocked attachment is
permanent, a full mailbox is temporary.

| Path | Order | Codes |
|---|---|---|
| Inbound SMTP, RCPT | The quota first (`452 4.2.2`), then the recipient's policy is recorded for the transaction (`452 4.5.3` when it differs): a recipient refused for room must not set the policy the others share | `452 4.2.2`, `452 4.5.3` |
| Inbound SMTP, end of DATA | The attachment check of every recipient's policy (`550 5.7.1`), then the filters (`550 5.7.1` when all refuse), then room (`452 4.2.2` when no recipient that would store it has room) | the first that applies |
| Queue, local recipient | Who the recipient is (`5.1.1`), its address's policy (`5.7.1`, permanent, the DSN tells the sender), then the delivery, which waits for room (`4.2.2`, rule 5 of docs/quota.md). Two addresses of one account share the delivery's outcome, each after its own policy | `5.1.1`, `5.7.1`, `4.2.2` |
| Submission (SMTP 587/465, JMAP, MCP) | Only the attachment check: a submission stores nothing of its own. Over JMAP the draft must exist first: an `Email/set` create that does not fit is `overQuota`, and a send that names it never reaches the check; a send of a draft that exists is `forbiddenToSend` when refused | `554 5.7.1`, `forbiddenToSend`, `overQuota` |
| Filters (redirects, replies, notices) | The copy's check before its rate (rule 6). Local mail meets the quota before anything is built (no rate taken), a redirect's fallback once the redirect is refused and before the message's bytes are written, then in the delivery's transaction; a transaction refused for room wrote nothing, and the redirect's rate goes back (`RateCharge` rule 3). Inbound SMTP mail is exempt from the quota (docs/quota.md rule 6) | as the delivery |
| Notes (MCP `write_note`) | The quota only: notes are the user's own writing, not mail | the tool error `mailbox full` |

