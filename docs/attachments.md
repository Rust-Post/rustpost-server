# Blocked attachment types

RustPost refuses mail that carries files of dangerous types (programs,
scripts, shortcuts, disk images), as Gmail and Microsoft 365 do. Each
hosted domain has a policy. It starts with a built-in list, and the
domain's administrators can change it.

This is not a virus scanner. It looks at file names and at the inside of
archives, and it can refuse archives protected by a password, which no
scanner can open.

## 1. Rules

1. A message is refused when one of its files has an extension on the
   list of the policy that applies. The extension is what follows the last
   dot of the file name, lower case, after removing trailing dots and white
   space (`Invoice.PDF.exe.` has extension `exe`). A name that carries a
   path (`C:\x\run.exe`, `bin/run.exe`) is read from its last `/` or `\`.
2. "Its files" are every MIME part with a name (`filename` or `name`
   parameter, RFC 2231 and encoded words decoded; both when a part gives
   both), at any depth, including the parts of attached messages, and
   every entry of a ZIP archive among them. An entry's names are those of
   the central directory, of its Info-ZIP Unicode path and of its local
   header, as extractors read one or the other. A ZIP inside a ZIP is
   opened too (one level), and so is a RAR or 7z inside a ZIP for rule 3.
   A ZIP is recognised by its name (`.zip`) or by its first bytes.
3. When the policy has `blockEncrypted`, a message is also refused when it
   carries an archive protected by a password: a ZIP with an encrypted
   entry, a RAR (4 or 5) with encrypted headers or files, or a 7z whose
   coders include AES. Archives are recognised by name or first bytes; a
   RAR or 7z known by its name is looked for in its first MiB, after a
   self-extractor's code, as their extractors do. A 7z usually keeps its
   coders in a packed header (`-mhc`, the default): that header is
   unpacked (LZMA, LZMA2 or stored) and read once; when the header itself
   is encrypted (`-mhe`), its own coders say so.
4. An archive that cannot be read (truncated, malformed, over the limits
   of section 4) is not refused for that reason alone. Its outer name is
   still checked under rule 1.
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
and cut to 64 characters. For an entry of an archive it is
`<archive> (contains <entry>)`, each name cut on its own, and inside a
nested archive `<archive> (contains <inner> (contains <entry>))`. An
archive recognised by its bytes in a part without a name is
`unnamed attachment`. SMTP replies and DSNs carry the text in US-ASCII,
with `?` for any other character; JMAP carries it as it is.

| Where | Reply |
|---|---|
| Inbound, end of DATA | `550 5.7.1 attachment type not allowed: <name>` or `550 5.7.1 password-protected archive not allowed: <name>` |
| Inbound, RCPT with another policy | `452 4.5.3 send this recipient in another message` |
| Submission | `554 5.7.1` + the same text; JMAP `forbiddenToSend` with it as `description` |
| Local delivery (DSN) | `5.7.1` + the same text |

The message trace records an inbound refusal as `Rejected` with reason
`attachment`.

## 4. Limits

The scan reads at most 1000 MIME parts, 10 000 archive entries per archive
and decompresses a nested ZIP only up to 32 MiB. It decodes the transfer
encoding only of parts that may be archives (it decodes the first bytes of
every part to tell). Past a limit it stops looking in that part (rule 4).
A 7z header is unpacked under the same 32 MiB limit, and all that one
message makes the scan decompress is at most 128 MiB, so that many small
bombs cannot cost more than one large one.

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
| `GET /api/admin/domains/{name}/attachments` | server_admin; domain_admin of it | `AttachmentPolicy`; 404 for an unknown domain |
| `PUT /api/admin/domains/{name}/attachments` `UpdateAttachmentPolicy` | server_admin; domain_admin of it | `AttachmentPolicy`; 409 `attachments.changed`; 422 `request.invalid` with `extension.invalid` or `value.range` |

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
dropped. Each must be 1 to 32 characters of `a-z`, `0-9`, `-` and `_`
(`extension.invalid` names the first bad one); at most 500
(`value.range`). An empty custom list with `enabled` is allowed: then only
`blockEncrypted` can refuse.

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
