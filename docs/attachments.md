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
and 7z archives (only their password protection is judged).

## 1. Rules

1. A message is refused when one of its files has an extension on the
   list of the policy that applies. The extension is what follows the last
   dot of the file name, lower case, after removing trailing dots and white
   space (`Invoice.PDF.exe.` has extension `exe`). A name that carries a
   path (`C:\x\run.exe`, `bin/run.exe`) is read from its last `/` or `\`.
   A name with a NUL is checked both whole and cut at its first NUL, as
   extractors and clients differ.
2. When readers disagree, every reading is checked. "Its files" are every
   MIME part with a name, at any depth, including the parts of attached
   messages: every `filename` and `name` parameter of the part, all of
   them when a parameter is repeated or given both plain and in RFC 2231
   form, encoded words decoded. A `message/rfc822` part's own name is
   checked like any other (a subject that ends like an extension is
   refused; every reading wins), and its content is scanned. A part is
   read the way every client reads it only when its structure is not in
   doubt: rule 4 lists what is. Every entry of a ZIP archive among them is
   a file too, under every name it has. The scan does not follow any one
   extractor's way through the archive (end record, directory, raw
   offsets, local headers skipped by their sizes, which extractors do
   differently): it sweeps the archive's bytes once for every local
   (`PK\x03\x04`) and central (`PK\x01\x02`) header signature, at any
   offset, and every header that parses within the bytes gives its names
   (the header's and its Info-ZIP Unicode path), its encryption flag and
   its method. A header that is really compressed data and happens to
   parse only adds names to check; its encryption flag counts only when
   its method is one ZIP defines, so that chance bytes do not refuse a
   message for a password. The structure (end records, and the offsets
   they give, also read as raw offsets) is used only to find an entry's
   data, to open an archive inside it; so are the local headers the sweep
   finds. A ZIP stored uncompressed in another is swept with it, and its
   headers are read as the outer archive's as well. A ZIP inside a ZIP is opened
   too (one level), and so is a RAR or 7z inside a ZIP for rule 3; a ZIP
   inside that is not opened, and counts as a file that cannot be checked
   (rule 4). A ZIP, RAR or 7z is recognised by its name, by its
   `Content-Type` or by its first bytes.
3. When the policy has `blockEncrypted`, a message is also refused when it
   carries an archive protected by a password: a ZIP with an encrypted
   entry, a RAR (4 or 5) with encrypted headers or files, or a 7z whose
   coders include AES. A RAR or 7z known by its name or type is looked for
   in its first MiB, after a self-extractor's code, as their extractors do.
   A 7z usually keeps its coders in a packed header (`-mhc`, the default):
   that header is unpacked (LZMA, LZMA2 or stored) and read once; when the
   header itself is encrypted (`-mhe`), its own coders say so.
4. The scan fails closed. When a policy could refuse something (its list
   is not empty, or it has `blockEncrypted`), a message the scan cannot
   finish is refused as "could not be checked": the MIME parser stopped at
   one of its limits; a part gives `Content-Type`, `Content-Disposition`
   or `Content-Transfer-Encoding` more than once (readers take the first
   or the last); a multipart has more than one `boundary` parameter, or a
   body with something in it where its boundary never appears; a limit of
   section 4 was reached; a part that may be
   an archive (any part but a text part without a name) has a transfer
   encoding the scan cannot decode; an archive (by name, type or bytes) in
   which no header and no end record parses, a ZIP entry known by its
   name to be an
   archive but packed with a method the scan does not inflate among them;
   a ZIP nested deeper than rule 2 opens (a RAR or 7z there too under
   `blockEncrypted`); and,
   under `blockEncrypted`, a 7z header packed with a coder the scan cannot
   unpack, or a RAR whose headers cannot be walked. An attacker must not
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
   Nothing is stored and no bounce is sent by us.
6. Outbound mail (SMTP submission, JMAP `EmailSubmission/set`, MCP send,
   anything through `Mail::submit_from`): the policy is that of the domain
   of the envelope sender (`MAIL FROM`, which must be one of the account's
   addresses). A refused message is not queued: `554 5.7.1` in SMTP,
   `forbiddenToSend` in JMAP, with the reason of section 3.
7. Local delivery from the queue (mail between users of this server, Sieve
   redirects to a local address) checks rule 5's policy for each local
   recipient as well. A refused recipient fails for good with `5.7.1`, and
   the usual DSN tells the (local, authenticated) sender.
8. Messages that do not travel are not checked: IMAP `APPEND`, JMAP
   `Email/import` and `Email/set` drafts, notes written over MCP.
9. A domain without a stored policy uses the default: enabled, the
   built-in list (section 2), `blockEncrypted` off. A domain that "uses the
   defaults" follows the built-in list as it changes between releases; a
   custom list is stored and does not change by itself.
10. A server admin, and a domain admin of that domain, can read and change
    the policy. A change is a compare-and-set on `revision`: a save made
    against an older revision is refused with `409 attachments.changed`, so
    two administrators never overwrite each other unknowingly.
11. Deleting a domain deletes its policy.

## 2. The built-in list

The default list, `rp_mime::attachments::DEFAULT_BLOCKED` (the same as
Gmail's, plus a few Windows shortcut and script types):

```
ade adp apk appref-ms application appx appxbundle bat cab chm cmd com cpl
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
- 10 000 archive entries in all archives together: every central header
  the sweep finds counts, and so does every local header no central
  header points at, and every RAR header; a local header several central
  headers point at is read once (each of them counts);
- 128 MiB of decompressed output in all, 32 MiB for any one nested ZIP or
  7z header;
- 64 MiB of compressed input fed to decoders in all, so that blocks that
  produce nothing (empty deflate blocks, LZMA2 chunks that reset state)
  still spend the budget; a 7z header may hold at most 4096 LZMA2 chunks;
- 256 MiB searched in all: the sweep of every archive, the search for a
  RAR or 7z signature after a stub, every MIME header block, a
  multipart's body up to its first boundary, and each place a ZIP64 end
  record is looked for (only right before its locator: without data in
  front, the offset the locator gives adds nothing the raw offsets do
  not).

Work is charged as it is done, by the loop that does it, and also when it
fails: a decoder that runs out of input stops there and its input and
output count; a search is charged before it runs and is not made past
the limit.

The transfer encoding of a part is decoded in full (within the message
size) before its first bytes are judged, so the bytes judged are those a
client sees. Arithmetic on sizes and offsets read from archives is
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
    updated_at BIGINT NOT NULL
);
```

A missing row is revision 0. The first save inserts the row with
revision 1 only if none exists; later saves update it only where
`revision` equals the expected one, in one statement.

## 6. Admin API

| Request | Who | Answer |
|---|---|---|
| `GET /api/admin/domains/{name}/attachments` | server_admin; domain_admin of it | `AttachmentPolicy`; 401 `auth.required`, 403 `admin.forbidden`, 404 `not_found` |
| `PUT /api/admin/domains/{name}/attachments` `UpdateAttachmentPolicy` | server_admin; domain_admin of it | `AttachmentPolicy`; 401 `auth.required`; 403 `admin.forbidden` (also for a domain the caller does not administer that does not exist); 404 `not_found` for an unknown domain; 409 `attachments.changed`; 422 `request.invalid` with `extension.invalid` on `extensions[i]` or `value.range` on `extensions` |

```jsonc
// AttachmentPolicy
{ "domain": "example.org",
  "enabled": true,
  "useDefaults": true,
  "extensions": ["ade", "adp", ...],    // the list in force, sorted
  "blockEncrypted": false,
  "defaults": ["ade", "adp", ...],      // the built-in list, sorted
  "revision": 0,                        // 0 until the first save
  "updatedAt": null }                   // RFC 3339 time of the last save

// UpdateAttachmentPolicy
{ "enabled": true,
  "useDefaults": false,
  "extensions": ["exe", ".JS"],         // ignored when useDefaults is true
  "blockEncrypted": true,
  "expectedRevision": 0 }
```

Extensions are trimmed, lower-cased, a leading dot removed, duplicates
dropped. Each must be 1 to 32 characters of `a-z`, `0-9`, `-` and `_`:
the first bad one is reported as field `extensions[i]`, where `i` is its
index in the list as sent, with code `extension.invalid`. At most 500
remain after duplicates are dropped; past that the field is `extensions`
with code `value.range`. An empty custom list with `enabled` is allowed:
then only `blockEncrypted` can refuse. Saving with `useDefaults` true
stores no list: a custom list saved before is discarded, and the
`extensions` sent are ignored (not even checked).

## 7. Webmail

The JMAP session carries, for each domain the account has an address in
and whose policy is enabled, the list in force, under the account
capability `https://rustpost.org/ns/jmap/attachments`:

```json
{ "policies": { "example.org": { "blockedExtensions": ["exe"], "blockEncrypted": false } } }
```

It is a hint for the composer: the server enforces the rules whatever the
client does. The composer shows the server's reason when a send is
refused.
