# Admin API contract (admin console v1)

The admin console (`apps/admin` in `rustpost-web`) and the server build
against this document. Change it first, then the code.

## Transport and authentication

- Same origin, cookie session and CSRF rules as `docs/web-api.md`: the admin
  signs in through `POST /api/auth/login` like any user.
- Every endpoint below needs a session whose account holds an admin role,
  otherwise 401 `auth.required` (no session) or 403 `admin.forbidden`.
- JSON in and out. Errors are RFC 9457 problem documents with a stable `code`.
  Validation errors are 422 `request.invalid` with
  `"errors": [{"field": "address", "code": "address.taken"}]`.
- The OpenAPI 3.1 description is served at `GET /api/admin/openapi.json`,
  generated from the code (utoipa), so it is the precise reference.
- Lists take `?q=` (case-insensitive substring), `?limit=` (default 50, max
  500) and `?cursor=` (opaque), and answer
  `{ "items": [...], "nextCursor": string|null, "total": number }`.

## Roles

| Role | Scope | May |
|---|---|---|
| `server_admin` | `*` | everything |
| `domain_admin` | one domain | users and aliases in that domain, view its DNS records, track its mail |

A user can hold several grants. The first admin is created from the command
line: `rustpost user add ana@example.org --admin` or
`rustpost admin grant ana@example.org` (server_admin). Nobody can remove their
own last `server_admin` grant (409 `admin.last_server_admin`).

## Endpoints

### Session

`GET /api/admin/me` → `{ "accountId", "username", "displayName",
"grants": [{ "role": "server_admin", "scope": "*" }] }`

### Overview

`GET /api/admin/overview` → `{ "version", "uptimeSeconds", "domains",
"users", "messages", "storageBytes" }` (server_admin only; domain admins get
the counts of their domains).

### Domains (server_admin)

| Request | Result |
|---|---|
| `GET /api/admin/domains` | list of `Domain` |
| `POST /api/admin/domains` `{ "name" }` | 201 `Domain`; 422 `domain.taken`, `domain.invalid` |
| `GET /api/admin/domains/{name}` | `Domain` |
| `DELETE /api/admin/domains/{name}` | 204; 409 `domain.not_empty` while it has users or aliases |
| `GET /api/admin/domains/{name}/dns` | `DnsRecord` list (domain admins of that domain too) |

```json
// Domain
{ "name": "example.org", "users": 12, "aliases": 3, "createdAt": "2026-11-27T10:00:00Z" }
// DnsRecord
{ "type": "MX", "name": "example.org.", "value": "10 mail.example.org.",
  "purpose": "mx", "required": true }
```

DNS records returned in v1: `MX`, `SPF` (TXT `v=spf1 mx -all`), `DMARC` (TXT
`_dmarc`, `v=DMARC1; p=quarantine; rua=mailto:postmaster@<domain>`),
`autoconfig` and `autodiscover` (CNAME to the server's hostname), and the SRV
records `_submissions._tcp`, `_imaps._tcp`, `_autodiscover._tcp`. `purpose`
is one of `mx`, `spf`, `dmarc`, `dkim`, `autoconfig`, `srv`, `wkd`,
`dnssec`. After the SRV records come one DKIM record per signing key
(`purpose: "dkim"`, TXT at `<selector>._domainkey.<domain>.`); the RSA one is
required, the Ed25519 one is not. Asking for the list creates the keys if
the domain has none yet. The list ends with `{ "type": "DS", "name":
"<domain>.", "value": "", "purpose": "dnssec", "required": false }`: sign the
zone and publish its DS record at the parent, for DANE (docs/dane.md 5);
there is nothing to copy, the zone's signer makes the record. The server's
own TLSA record is not in this list: it is about the hostname, and the
check's `server` list recommends it.

### DNS check and DKIM keys

`GET /api/admin/domains/{name}/dns/check` looks the records up live and says
how each one stands (server admins, and domain admins of that domain). It
never fails because DNS does; a failed lookup is a record with status
`error`. Lookups run in parallel with a 5 s limit each; results are not
cached.

```json
// DnsCheck
{ "checkedAt": "2026-11-28T04:00:00Z",
  "records": [ DnsRecordCheck ],     // same order as GET .../dns
  "server":  [ DnsRecordCheck ] }    // about the server's own name, the same for every domain
// DnsRecordCheck = DnsRecord plus:
{ "type": "TXT", "name": "example.org.", "value": "v=spf1 mx -all",
  "purpose": "spf", "required": true,
  "status": "ok",                    // ok | warning | missing | mismatch | error
  "found": ["v=spf1 mx ~all"],       // what DNS answered, zone-file syntax; [] when nothing
  "detail": "spf.soft_fail" }        // stable code or null; the console translates it
```

`value` is what we recommend; a record does not need to equal it to be `ok`.
The rules, with their `detail` codes:

| Purpose | `ok` when | Other outcomes |
|---|---|---|
| `mx` | an MX target is the server's hostname | `mismatch` `mx.other_host` (MX exists, none is ours); `warning` `mx.not_first` (ours is not the best preference) |
| `spf` | exactly one `v=spf1` TXT that authorizes the server: `mx`, `a:<hostname>`, or an `ip4:`/`ip6:` covering one of the hostname's addresses | `mismatch` `spf.multiple` (more than one `v=spf1`), `spf.not_authorized`; `warning` `spf.soft_fail` (`~all`), `spf.neutral` (`?all` or no `all`), `spf.pass_all` (`+all`). Authorization through `include:` or `redirect=` is not followed: `warning` `spf.unverified_include` |
| `dmarc` | one `v=DMARC1` TXT with `p=quarantine` or `p=reject` | `warning` `dmarc.policy_none` (`p=none`), `dmarc.no_reports` (no `rua`; only when the policy is fine); `mismatch` `dmarc.multiple`, `dmarc.invalid` |
| `dkim` | the TXT at the selector has the same `p=` as our key | `mismatch` `dkim.other_key`, `dkim.revoked` (empty `p=`) |
| `autoconfig`, `srv` | the record equals `value` (trailing dots and case ignored) | `mismatch` with no detail |
| `dnssec` | type `DS`, `value` empty, last in the list: the domain's MX RRset validates as DNSSEC-secure, so DANE senders trust it (docs/dane.md 6); `found` is `["secure"]` | `missing` while there is no MX record to judge; `warning` `dnssec.insecure` (zone not signed, or no DS at the parent; `found` `["insecure"]`); `mismatch` `dnssec.bogus` (signed but failing validation: validating resolvers cannot resolve the MX at all; `found` `["bogus"]`) |

Every purpose can also be `missing` (no such record, detail null) or `error`
(`dns.timeout`, `dns.failed`; for `dnssec` and `dane` also
`dnssec.unavailable`: the server's resolver does not pass DNSSEC records
along, so nothing can be validated).

`server` holds checks that do not depend on the domain, with these purposes
(they exist only here, and `name`/`value` describe what should be true), in
this order:

| Purpose | Checks |
|---|---|
| `host` | the hostname has an A or AAAA record (`type` `A`/`AAAA`, one entry per family that exists; `missing` if neither does) |
| `ptr` | each address of the hostname resolves back to the hostname (`type` `PTR`, one entry per address; `mismatch` `ptr.other_name`, `missing`). A mail server without matching reverse DNS gets its mail rejected, so these are `required` |
| `dnssec` | the hostname's A RRset is DNSSEC-secure (`missing` without one): DANE senders only look its TLSA records up then (`type` `DS`, `value` empty; outcomes as for the domain's `dnssec` above) |
| `dane` | the TLSA RRset at `_25._tcp.<hostname>.` covers the certificate the server serves (`type` `TLSA`, `value` the recommended `3 1 1 <sha256 of its public key>`, not `required`): `ok` when the RRset is secure and a usable record (DANE-EE matching the server certificate, or DANE-TA matching another certificate of its chain) covers it; `missing`; `warning` `dane.insecure` (records there but not DNSSEC-secure: senders ignore them); `mismatch` `dane.other_key` (secure records that do not cover the key served now: DANE senders defer mail to this server), `dane.unusable` (only PKIX or unknown usages), `dnssec.bogus`. Only with a `[tls]` section |
| `dane` (second entry) | only while the certificate file holds a different key than the one the server loaded at startup: `value` is the `3 1 1` record of the new key; `ok` once a secure record covers it, else `warning` `dane.next_key` (publish it before restarting, docs/dane.md 5) |

DKIM keys (server admins only):

| Request | Result |
|---|---|
| `GET /api/admin/domains/{name}/dkim` | list of `DkimKey`, newest first |
| `POST /api/admin/domains/{name}/dkim` `{ "algorithm": "rsa" \| "ed25519" }` | 201 `DkimKey` in state `pending`; 409 `dkim.pending_exists` if that algorithm already has a pending key |
| `POST /api/admin/domains/{name}/dkim/{selector}/activate` `{ "force"?: bool }` | `DkimKey`, now `active`; the previous active key of that algorithm becomes `retired`. 409 `dkim.not_published` unless the selector's TXT in DNS has this key or `force` is true; 409 `dkim.not_pending` |
| `DELETE /api/admin/domains/{name}/dkim/{selector}` | 204 for a `pending` or `retired` key; 409 `dkim.active` for the active one |

```json
// DkimKey
{ "selector": "rsa-20261127", "algorithm": "rsa", "state": "active",   // pending | active | retired
  "createdAt": "2026-11-27T10:00:00Z", "activatedAt": "2026-11-27T10:00:00Z",   // activatedAt null while pending
  "record": { "type": "TXT", "name": "rsa-20261127._domainkey.example.org.",
              "value": "v=DKIM1; k=rsa; p=...", "purpose": "dkim", "required": true } }
```

Mail is signed with the `active` key of each algorithm. A domain's first
keys are created `active`, as today. `GET .../dns` and the check list the
active and pending keys (a pending key's record has `required: false`), so an
administrator publishes the new record, sees it turn `ok`, and activates it.
Retired keys stay so mail already sent keeps verifying; delete them after a
week or so.

### Users

| Request | Result |
|---|---|
| `GET /api/admin/users?domain=&q=&directory=` | list of `User`; `directory=hidden` lists only users hidden from the directory, `directory=visible` only those shown (422 `value.invalid` on `directory` otherwise) |
| `POST /api/admin/users` `{ "address", "displayName", "password", "quotaBytes"?, "grants"?, "directory"? }` | 201 `User`; 422 `address.taken`, `address.invalid`, `domain.unknown`, `password.weak` (under 10 characters) |
| `GET /api/admin/users/{id}` | `User` |
| `PATCH /api/admin/users/{id}` `{ "displayName"?, "password"?, "disabled"?, "quotaBytes"?, "grants"?, "directory"? }` | `User` |
| `DELETE /api/admin/users/{id}` | 204; deletes the account, its aliases and its mail |

```json
// User
{ "id": "0193...", "address": "ana@example.org", "displayName": "Ana",
  "disabled": false, "quotaBytes": null, "usedBytes": 1048576,
  "aliases": ["sales@example.org"],
  "grants": [{ "role": "domain_admin", "scope": "example.org" }],
  "createdAt": "2026-11-27T10:00:00Z", "lastLoginAt": null,
  "directory": { "hidden": false, "givenName": "Ana", "surname": "García",
                 "title": "Account manager", "department": "Sales",
                 "workPhone": "+34 910 000 000", "mobilePhone": null } }
```

- **`directory`** is what the global address list shows about the user
  besides the display name and addresses (docs/contacts.md section 6). In
  `POST` and `PATCH` it takes any of its fields; a field left out keeps its
  value, and `null` or `""` clears a text field. Text fields are at most 100
  characters without control characters (422 `value.invalid` on
  `directory.title` and so on); phones are at most 40 characters of
  digits, spaces and `+()-./` (`phone.invalid`); `hidden` is a boolean. A
  hidden user still signs in and receives mail, but other users cannot find
  them in the directory. Changes take effect at once for every user of the
  organization. Domain admins may change it for users of their domains.

- `quotaBytes: null` means unlimited. The quota is enforced as
  docs/quota.md describes: mail the user stores is refused past it, inbound
  mail waits (`452 4.2.2`). Setting it below `usedBytes` deletes nothing.
- A disabled user cannot sign in (web, IMAP, SMTP submission) and their open
  web sessions end; mail to them is still accepted.
- Changing the password ends the user's other web sessions.
- Only a `server_admin` can change `grants`.

### Aliases

| Request | Result |
|---|---|
| `GET /api/admin/aliases?domain=&q=` | list of `{ "address", "userId", "userAddress" }` |
| `POST /api/admin/aliases` `{ "address", "userId" }` | 201; 422 `address.taken`, `address.invalid`, `domain.unknown` |
| `DELETE /api/admin/aliases/{address}` | 204; a user's primary address cannot be deleted (409 `alias.primary`) |

### Antispam

The inbound filter (sender verification, score, DNS blocklists, allowed and
blocked senders) is configured here. Every endpoint in this section is for
`server_admin` only; a domain admin gets 403 `admin.forbidden`.

**Where settings live.** `[antispam]` in `rustpost.toml` holds the values a
server starts with. They apply until an administrator saves anything in this
section; that first save copies the file's values (thresholds, weights, and
its `dnsbl` zones as blocklists) into the database together with the change,
and from then on the database is the only source and the file's `enabled`,
thresholds, weights, `dnsbl` and `dnsbl_action` are ignored. `source` in
`AntispamSettings` says which one is in effect. `nameservers` always comes
from the file: it is a property of the node, not of the service.

**When changes apply.** The node that takes a change applies it at once, to
the next SMTP command. Other nodes re-read the database every 30 seconds, so
they follow within a minute. No restart is needed.

| Request | Result |
|---|---|
| `GET /api/admin/antispam/settings` | `AntispamSettings` |
| `PATCH /api/admin/antispam/settings` `{ "enabled"?, "junkThreshold"?, "rejectThreshold"?, "weights"?: { "<SIGNAL>": number \| null } }` | `AntispamSettings`; 422 `threshold.range`, `threshold.order`, `signal.unknown`, `weight.range` |
| `GET /api/admin/antispam/blocklist-presets` | `{ "items": [BlocklistPreset] }` |
| `GET /api/admin/antispam/blocklists` | list of `Blocklist`, oldest first |
| `POST /api/admin/antispam/blocklists` `{ "preset"?, "name"?, "kind"?, "zone"?, "dqsKey"?, "enabled"?, "ipv6"?, "action"?, "weight"?, "codes"? }` | 201 `Blocklist`; 422 `preset.unknown`, `zone.invalid`, `zone.taken`, `dqs.unsupported`, `dqs.invalid`, `weight.range`, `code.invalid`, `code.order` |
| `GET /api/admin/antispam/blocklists/{id}` | `Blocklist` |
| `PATCH /api/admin/antispam/blocklists/{id}` `{ "name"?, "zone"?, "dqsKey"?, "enabled"?, "ipv6"?, "action"?, "weight"?, "codes"? }` | `Blocklist`; the same 422 codes |
| `DELETE /api/admin/antispam/blocklists/{id}` | 204 |
| `POST /api/admin/antispam/blocklists/{id}/test` | `BlocklistTest` |
| `POST /api/admin/antispam/lookup` `{ "value" }` | `Lookup`; 422 `lookup.invalid` |
| `GET /api/admin/antispam/senders?list=&q=` | list of `SenderEntry`, newest first |
| `POST /api/admin/antispam/senders` `{ "list", "kind", "value", "action"?, "note"? }` | 201 `SenderEntry`; 422 `address.invalid`, `domain.invalid`, `cidr.invalid`, `sender.duplicate`; 409 `sender.limit` |
| `DELETE /api/admin/antispam/senders/{id}` | 204 |

```json
// AntispamSettings
{ "enabled": true,
  "junkThreshold": 5.0,              // at this score a message goes to Junk
  "rejectThreshold": 12.0,           // at this score it is refused (550)
  "source": "file",                  // file | database
  "defaults": { "junkThreshold": 5.0, "rejectThreshold": 12.0 },
  "signals": [ { "name": "DMARC_FAIL", "weight": 3.0, "default": 3.0 } ] }   // every signal, fixed order

// BlocklistPreset
{ "id": "spamhaus-zen", "name": "Spamhaus ZEN", "kind": "ip",
  "zone": "zen.spamhaus.org",
  "dqsZone": "zen.dq.spamhaus.net",  // null when the list has no Data Query Service
  "ipv6": true, "action": "reject", "weight": 5.0,
  "codes": [ ReturnCode ] }

// Blocklist
{ "id": "0193...", "name": "Spamhaus ZEN",
  "kind": "ip",                      // ip: the client address; domain: the sender's and the HELO domain
  "preset": "spamhaus-zen",          // null for a custom list
  "zone": "zen.spamhaus.org",
  "dqsKey": null,
  "queryZone": "zen.spamhaus.org",   // read-only: what is really asked, "<dqsKey>.<dqsZone>" with a key
  "enabled": false,
  "ipv6": true,                      // also look IPv6 clients up (kind ip only)
  "action": "reject",                // reject | junk | score
  "weight": 5.0,                     // added to the score when action is score
  "codes": [ ReturnCode ],
  "health": { "status": "untested",  // untested | ok | refused | timeout | not_found | lists_everything | no_ipv6
              "answer": null,        // the 127.255.255.x address of a refusal, else null
              "checkedAt": null,
              "source": null },      // test | traffic | null
  "createdAt": "2026-11-27T10:00:00Z" }

// ReturnCode: answers from first to last (inclusive) are listings with this meaning
{ "first": "127.0.0.4", "last": "127.0.0.7", "meaning": "XBL" }

// BlocklistTest
{ "status": "refused", "answer": "127.255.255.254", "checkedAt": "2026-11-27T10:00:00Z",
  "probes": [ { "subject": "127.0.0.2", "query": "2.0.0.127.zen.spamhaus.org.",
                "expect": "listed",          // listed | not_listed
                "outcome": "refused",        // listed | not_listed | refused | timeout
                "answers": ["127.255.255.254"] } ],
  "blocklist": Blocklist }           // with the new health

// Lookup
{ "value": "192.0.2.1", "kind": "ip",        // ip | domain | address
  "results": [ { "id": "0193...", "name": "Spamhaus ZEN", "queryZone": "zen.spamhaus.org",
                 "action": "reject",
                 "outcome": "listed",        // listed | not_listed | ignored | refused | timeout
                 "answers": ["127.0.0.4"], "meanings": ["XBL"] } ],
  "senders": [ SenderEntry ] }       // allowed and blocked sender entries that match the value

// SenderEntry
{ "id": "0193...", "list": "allow",          // allow | block
  "kind": "domain",                          // address | domain | ip
  "value": "example.org",                    // an address, a domain, an IP address or a CIDR network
  "action": null,                            // block entries: reject | junk; allow entries: null
  "note": "", "createdAt": "2026-11-27T10:00:00Z" }
```

**Settings.** `PATCH` changes the fields it carries. In `weights`, a number
sets that signal's weight and `null` puts it back to its `default`; signals
not named keep their weight. Thresholds must be above 0 and at most 1000
(`threshold.range`, on the field), and `junkThreshold` must not be above
`rejectThreshold` (`threshold.order`, on `rejectThreshold`). Weights go from
0 (the signal is off) to 100 (`weight.range`, on `weights.<SIGNAL>`); an
unknown name is `signal.unknown` on `weights.<SIGNAL>`. With `enabled` false
inbound mail is neither verified nor filtered and gets no
`Authentication-Results` header. The signals are those of `X-Spam-Status`:
`DMARC_FAIL`, `SPF_FAIL`, `SPF_SOFTFAIL`, `NO_DKIM`, `DNSBL_LISTED`,
`MISSING_DATE`, `MISSING_MESSAGE_ID`, `MISSING_FROM`, `NO_RDNS`, `HELO_IP`,
`HELO_UNRESOLVED`. `DNSBL_LISTED` is what a listing on a blocklist with
action `junk` adds to the score; a blocklist with action `score` adds its own
`weight` instead.

**Blocklists.** A blocklist of kind `ip` is asked about the client address
when the first recipient arrives; one of kind `domain` is asked about the
domain of the envelope sender and the HELO name once the message is in. A
listing does what `action` says: `reject` refuses (554 at RCPT for `ip`, 550
after DATA for `domain`), `junk` delivers to Junk, `score` adds `weight` to
the score. With `codes` empty, any answer in 127.0.0.0/8 is a listing; with
rules, only answers inside a rule count and the rule's `meaning` is what the
lookup tool shows.

- Answers in 127.255.255.0/24 are never listings. They are how the large
  lists refuse a query (Spamhaus: `.252` the zone is mistyped, `.254` the
  query came through a public resolver, `.255` too many queries). A blocklist
  that answers so lists nobody, is left alone for 5 minutes, and its `health`
  becomes `refused` with the `answer` and `source: "traffic"`.
- A blocklist that does not answer in time lists nobody (mail is never
  refused because DNS failed) and is left alone for a minute.
- Answers are cached for the TTL of the record, at least 30 seconds and at
  most 5 minutes; "not listed" for a minute. The test and the lookup tool
  never use the cache.
- `POST` creates the list disabled unless `enabled` is true. With `preset`,
  every field left out takes the preset's value; without one, `name` and
  `zone` are required and the rest defaults to `kind: "ip"`,
  `action: "reject"`, `weight: 5.0`, `ipv6: false`, `codes: []`. `kind` and
  `preset` cannot be changed later.
- `dqsKey` (Spamhaus Data Query Service) is only accepted for a blocklist
  whose preset has a `dqsZone` (`dqs.unsupported` otherwise); `null` or `""`
  removes it. It is 10 to 63 letters and digits (`dqs.invalid`) and is
  stored in lowercase.
- Two blocklists cannot have the same `zone` (`zone.taken`). A zone is a
  host name with at least two labels (`zone.invalid`).
- `codes`: at most 32 rules; `first` and `last` are IPv4 addresses in
  127.0.0.0/8 outside 127.255.255.0/24 (`code.invalid` on
  `codes[0].first`), `last` defaults to `first` and must not be below it
  (`code.order` on `codes[0].last`), `meaning` is up to 100 characters.
- The presets are `spamhaus-zen` (127.0.0.2 SBL, .3 CSS, .4 to .7 XBL, .9
  DROP, .10 to .11 PBL), `spamhaus-dbl` (kind `domain`; 127.0.1.2 spam, .4
  phishing, .5 malware, .6 botnet C&C), `spamcop` (`bl.spamcop.net`) and
  `barracuda` (`b.barracudacentral.org`). None exists until an administrator
  adds it.

**Test.** `POST .../test` asks the blocklist about the test entries every
list must have (RFC 5782): for kind `ip`, 127.0.0.2 must be listed and
127.0.0.1 must not, and with `ipv6` on `::FFFF:7F00:2` must be listed too;
for kind `domain`, `test` must be listed (`dbltest.com` for `spamhaus-dbl`)
and `invalid` must not. It works on a disabled list. The `status`, which is
also stored as the list's `health` with `source: "test"`:

| `status` | Means |
|---|---|
| `ok` | every probe answered as expected |
| `refused` | a probe got a 127.255.255.x answer (`answer`): the list refuses this server's resolver. Use a DQS key or your own recursive resolver |
| `timeout` | a probe got no answer (the lookup failed or took over 5 s) |
| `not_found` | the entry that must be listed is not: the zone does not exist or is not a blocklist |
| `lists_everything` | the entry that must not be listed is: a wildcard or parked zone that would refuse all mail |
| `no_ipv6` | IPv4 works but the IPv6 test entry is not listed: turn `ipv6` off |

**Lookup.** `value` is an IP address, a domain or an e-mail address
(`lookup.invalid` otherwise). An IP address is checked against the enabled
`ip` blocklists (an IPv6 address only against those with `ipv6`), a domain
or an address's domain against the enabled `domain` ones. `ignored` means
the list answered but no return-code rule covers the answer. Lookups run in
parallel with a 5 s limit each.

**Allowed and blocked senders.** Entries are checked before anything else.

- `ip` entries (an address or a CIDR network, host bits are cleared)
  compare with the client address. An allowed client skips the blocklists
  and the score. A blocked one is refused at RCPT (554) or, with
  `action: "junk"`, its mail goes to Junk.
- `address` and `domain` entries compare with the envelope sender and with
  the addresses in the `From` header, read as a mail client shows them (a
  comment or a quoted display name is not an address); a `domain` entry also
  covers its subdomains. A block entry compares with every address of the
  header; where a `From` field is not a well-formed address list, also with
  the addresses found in it as plain text. An allow entry compares with the
  `From` address only when the message has one `From` field naming one
  address.
- **An allow entry for an address or a domain only applies when the message
  proves it comes from that domain**: SPF passes and the envelope sender is
  in it, or a DKIM signature verifies whose domain is the `From` address's
  domain or a parent of it. Anybody can write any sender address, so without
  this rule a forged sender would bypass the filter. An unproven message is
  filtered as if the entry did not exist.
- An allowed message is delivered to the INBOX with score 0, whatever the
  blocklists, the score or the sender's DMARC policy say. SPF, DKIM and
  DMARC are still verified and recorded in `Authentication-Results`, and
  `X-Spam-Status` says `allow=<kind>`.
- Block entries need no proof. `action` defaults to `reject` (550 after
  DATA for `address` and `domain`). When several block entries cover the
  addresses of a message, one with `reject` decides.
- Order: allowed IP, blocked IP, allowed sender, blocked sender, then the
  filter. The first that matches decides.
- The same `kind` and `value` cannot be in both lists or twice in one
  (`sender.duplicate` on `value`). `value` is validated by kind
  (`address.invalid`, `domain.invalid`, `cidr.invalid`). `action` on an
  allow entry is `value.invalid`. `note` is up to 200 characters. At most
  5000 entries (409 `sender.limit`).
- `GET` takes `?list=allow|block` and `?q=` (substring of `value` or
  `note`).

#### Content filter: settings, test, quarantine

The content filter (docs/spam-engine.md) runs after the checks above. Its
settings are one JSON document, saved with compare-and-set: every save
names the `version` it was based on, and a save based on an older one gets
409 `engine.settings_changed`. Changes apply at once on the node that took
them and within a minute on the others. Without the filter on this node
(`[antispam] content_filter = false`, or the inbound filter missing) these
endpoints answer 409 `engine.unavailable`.

| Request | Result |
|---|---|
| `GET /api/admin/antispam/engine/settings` | `EngineSettings` |
| `PUT /api/admin/antispam/engine/settings` `{ "settings", "expectedVersion" }` | `EngineSettings`; 409 `engine.settings_changed`; 422 with one error per invalid field (`limits.maxUrls`, `rules.<ID>.weight`, `rspamd.url`...) |
| `POST /api/admin/antispam/engine/settings/reset-weights` `{ "expectedVersion" }` | `EngineSettings`: weights, analyzer multipliers and category caps back to their defaults; rules switched off stay off |
| `GET /api/admin/antispam/engine/rules` | `{ "items": [EngineRule] }` |
| `GET /api/admin/antispam/engine/export` | the configuration document (attachment): settings without the Rspamd password, domain policies, allowed and blocked senders |
| `POST /api/admin/antispam/engine/import` `{ "document", "expectedVersion" }` | `{ "version", "domainPolicies", "skippedDomains", "senders", "rspamdPasswordCleared" }` (`rspamdPasswordCleared`: the document's Rspamd is another host's, so no password was kept for it; set it again); 422 `format.unknown` or field errors under `settings.` and `domainPolicies[i]`. Senders are returned for the console to add one by one |
| `POST /api/admin/antispam/engine/analyze` `{ "raw", "envelope"?: { "clientIp"?, "helo"?, "mailFrom"?, "rcpt"?: [] }, "verifySender"?, "compare"? }` | `{ "auth", "engine", "message" }`; 422 `raw.empty`, `raw.too_large` (10 MiB), `ip.invalid`, `rcpt.unknown`. Nothing is delivered, learned or counted in reputation. `verifySender` checks SPF, DKIM and DMARC with live DNS; `compare` asks Rspamd too (shadow mode for this test) |
| `GET /api/admin/antispam/engine/stats` | `EngineStats` of this node since it started |
| `GET /api/admin/antispam/engine/metrics` | the same as Prometheus text (format 0.0.4). For a scraper, `GET /metrics` with `Authorization: Bearer <[antispam] metrics_token>` gives the same text; without that setting the path does not exist |
| `GET /api/admin/antispam/engine/disagreements?after=&limit=` | `{ "items": [Disagreement], "next" }`, newest first (shadow mode) |

`engine` in the analysis is the same object the message trace keeps under
`verdict.engine`: `mode`, `plan` (`primary`, `shadow`, `tempfail`,
`rspamdFailed`), `elapsedMs`, `truncated`, `rspamdScore`, `analyzers`
(`analyzer`, `status`, `durationMs`, `facts`), `signals` (when every
recipient has the same), `recipients` (`rcpt`, `disposition`, `decision`
with `reason`, `authScore`, `contentScore`, `total` and the `policy`
thresholds, `positive`, `negative`, `categories`, `capped`, and `shadow`
in shadow mode) and `disagreements`. With the content filter on, the trace's
`spamScore` is the highest total over the recipients and `verdict.action`
the strictest disposition: `accept`, `junk`, `quarantine` or `reject`.

```json
// EngineRule
{ "id": "URL_LOOKALIKE", "analyzer": "urls", "category": "phishing",
  "description": "a link goes to a domain that imitates a protected one",
  "defaultWeight": 3.0, "weight": 3.0, "enabled": true,
  "group": "lookalike", "customized": false }

// Signal (in signals)
{ "rule": "URL_LOOKALIKE", "analyzer": "urls", "category": "phishing",
  "score": 3.0, "explanation": "...", "evidence": ["https://paypa1.example/…"],
  "durationMs": 0.4, "suppressed": "group" }   // suppressed: group | observe, absent when counted

// EngineStats
{ "node": "mail.example.org", "messages": { "inbox": 10, "junk": 2 },
  "analyzers": [ { "analyzer": "bayes", "runs": 12, "errors": 0, "timeouts": 0,
                   "skipped": 0, "p50Ms": 1.2, "p95Ms": 4.0, "p99Ms": 9.1 } ],
  "analysisP50Ms": 3.1, "analysisP95Ms": 8.0, "analysisP99Ms": 12.5,
  "feedback": { "fp": 1, "fn": 3 }, "training": { "bayes": 40 },
  "disagreements": 0, "rspamdBreaker": 0, "caches": {}, "modelVersion": 0 }
```

**Domain policies** (a server_admin, or the admin of that domain):

| Request | Result |
|---|---|
| `GET /api/admin/antispam/engine/domains` | `{ "items": [ { "domain", "policy" } ] }`, the caller's domains |
| `GET /api/admin/antispam/engine/domains/{domain}` | `{ "domain", "policy" }`; `{}` follows the server |
| `PUT /api/admin/antispam/engine/domains/{domain}` `{ "junkThreshold"?, "rejectThreshold"?, "quarantineThreshold"?: number \| null, "contentReject"?, "allowUserPreferences"? }` | `{ "domain", "policy" }`; 422 `threshold.range`, `threshold.order`, `value.invalid` |
| `DELETE /api/admin/antispam/engine/domains/{domain}` | 204 |

**Quarantine** (a server_admin sees everything, a domain admin the
messages for their domains; others 404):

| Request | Result |
|---|---|
| `GET /api/admin/antispam/engine/quarantine?domain=&after=&limit=` | `{ "items": [QuarantineEntry], "next" }`, newest first |
| `GET /api/admin/antispam/engine/quarantine/{id}/raw` | the message, `message/rfc822`, as an attachment |
| `POST /api/admin/antispam/engine/quarantine/{id}/release` | `QuarantineEntry`: delivered to the recipient's INBOX; a second release gets 404 or 409 `quarantine.busy` |
| `DELETE /api/admin/antispam/engine/quarantine/{id}` | 204 |

```json
// QuarantineEntry
{ "id": "0193…", "rcpt": "ana@example.org", "sender": "x@bad.test",
  "subject": "Win", "score": 9.5, "reason": "score", "traceId": "0193…",
  "size": 4211, "createdAt": "…", "expiresAt": "…", "state": "held" }
```

#### Content filter: reputation and campaigns

What the content filter learned about senders and repeated messages
(docs/spam-engine.md 5, "reputation" and "campaign"). `server_admin` only;
anybody else gets 403 `admin.forbidden`. Nothing here shows message
content: the server stores counters, keyed hashes of senders and 64-bit
fingerprints, never addresses in clear, text or subjects.

| Request | Result |
|---|---|
| `GET /api/admin/antispam/engine/reputation?kind=&key=` | `SenderReputation`; 422 `kind` `value.invalid`, `key` `value.required` or `value.invalid` |
| `DELETE /api/admin/antispam/engine/reputation` `{ "kind", "key" }` | `{ "removed": n }`; the same 422 codes |
| `GET /api/admin/antispam/engine/campaigns?limit=&order=` | `{ "items": [SpamCampaign] }`; 422 `limit` or `order` `value.invalid` |

```json
// SenderReputation
{ "kind": "address",                 // address, domain or ip
  "key": "bo@partner.test",          // as the engine normalises it
  "items": [                         // one per organization with counters
    { "org": "0193…",                // null: global (administrator training)
      "messages": 10.0,              // delivered, decayed (halfLifeDays)
      "spamReports": 4.0, "hamReports": 0.0,
      "recentMessages": 1.2,         // decayed with a one-day half-life
      "spamRatio": 0.4,              // spam reports per message seen
      "bad": true,                   // REP_BAD / REP_IP_BAD
      "good": false,                 // REP_GOOD (a free mail domain is never judged)
      "firstSeen": "2026-12-01T10:00:00Z",
      "updatedAt": "2026-12-15T09:30:00Z" } ] }

// SpamCampaign
{ "fingerprint": "3f1c0a77d2e45b10", // 64-bit SimHash, hex
  "firstSeen": "…", "lastSeen": "…",
  "sightings": 1250,
  "senders": 830,                    // estimated distinct senders
  "burstSenders": 412,               // estimated distinct unauthenticated senders on burstDay
  "burstDay": "2026-12-15",          // null without unauthenticated sightings
  "spamReports": 37, "hamReports": 0 }  // every organization's
```

- `kind` is `address`, `domain` or `ip`. `key` is an address, a domain
  (Unicode names are looked up in ASCII), or an IP address or network: the
  engine judges a client by its `/24` (IPv4) or `/64` (IPv6), so
  `198.51.100.7` and `198.51.100.0/24` name the same key.
- Reputation belongs to an organization: one organization's spam reports
  never change another's verdicts. The global counters (`org: null`) hold
  only administrator training, which counts for every organization.
- Values are decayed to the moment of the request; `spamRatio` divides spam
  reports by the larger of messages and reports, so a sender known only from
  training files has one.
- A reset removes the key's counters in every organization; its next message
  is a first-time sender's. Correspondents and address books are not
  affected.
- `limit` is 1 to 500 (default 50). `order` is `sightings` (default) or
  `reports` (spam plus ham reports). Fingerprints not seen for
  `campaign.ttlDays` are deleted by the daily cleanup.

### Content filter: Rspamd

The content filter engine (docs/spam-engine.md) can ask an
[Rspamd](rspamd.md) next to the server. Its settings are the `rspamd`
section of the engine settings. This endpoint tests the connection, so the
console can check what the administrator typed before saving it.
`server_admin` only (a domain admin gets 403 `admin.forbidden`); 409
`engine.unavailable` when the server runs without the engine.

| Request | Result |
|---|---|
| `POST /api/admin/antispam/engine/rspamd/test` `{ "rspamd"? }` | `RspamdTest`; 422 field errors under `rspamd.*` |

- Without a body (or without `rspamd`) the saved settings are tested. With
  `rspamd`, the whole section as the console is about to save it: fields
  left out take their defaults, and a `password` of `"********"` (what the
  settings endpoint shows for a saved password) keeps the saved one, but
  only while `url` and `controllerUrl` are the saved ones: for another host
  the password must be typed again (`rspamd.password` `value.required`), so
  a saved password never goes to a host it was not saved for.
- 422: `rspamd.password` `value.required` (above), `rspamd.url`
  `value.required` or `url.invalid` (http or https only, no user name or
  password in the URL, no query), `rspamd.controllerUrl` `url.invalid` or
  `value.required` (learning on without one), `rspamd.timeoutMs` and
  `rspamd.breaker.*` `value.range`,
  `rspamd.password` `value.invalid`, `rspamd.<name>` `field.unknown`.
- The test sends no message. It asks the worker `GET {url}/ping` and, when
  learning is on or a password is set, the controller
  `GET {controllerUrl}/stat` with the `Password` header, both at once.
  Each request has `rspamd.timeoutMs`, at most 10 s, so the console waits
  at most that long; redirects are not followed and no proxy is used.
- An Rspamd that does not answer is a 200 with `ok: false` and the reason;
  errors name the host and port, never the password.

```json
// RspamdTest
{ "ok": true,                 // the worker answered "pong"
  "latencyMs": 3,             // how long the worker took
  "version": "3.13.2",        // from Rspamd's Server field or /stat; optional
  "controller": {             // only when learning is on or a password is set
    "ok": false,
    "error": "Rspamd at 127.0.0.1:11334 answered HTTP 401: Unauthorized" } }
// When the worker does not answer: { "ok": false, "latencyMs": 5000,
//   "error": "Rspamd at 127.0.0.1:11333 did not answer in time" }
```
#### Local models (content filter)

The content filter's optional local models (docs/classify.md): the phishing
and scam detector behind the `llm` analyzer, and the zero-shot classifier
that sets category keywords on delivered mail. Their settings are the
`classify` section and `analyzers.llm` of the engine settings. Both
endpoints are for `server_admin`; a server started without the models
runtime answers 409 `classify.unavailable`.

| Request | Result |
|---|---|
| `GET /api/admin/antispam/engine/classify` | `ClassifyStatus` |
| `POST /api/admin/antispam/engine/classify/test` `{ "raw" }` | `ClassifyTest`; 422 `value.required`, `value.too_long` (over 2 MiB) on `raw` |

- `ClassifyStatus`: `available` (built with the `onnx` feature), `enabled`
  (`classify.enabled`), `analyzerEnabled`, `models` (one per model:
  `model` `phishing` or `zeroShot`, `wanted`, `loaded`, `loading`, `name`,
  `file`, `bytes`, the model's classes as `labels`, the last load `error`),
  `labels` (the configured keywords, as configured), `queue` (`pending`,
  `done`, `skipped`, `failed`, `oldestPending`), and `errors` (the last ten
  errors of this node's worker, `{ "at", "error" }`, oldest first). Models
  and errors are this node's; the queue is the cluster's. Where the models
  live (docs/classify.md 1): `holdsModels` (this node is an AI node,
  `[classify] models = true`), `aiNodes` (on a node without models, the AI
  nodes it asks: `url`, `breaker` `closed`, `halfOpen` or `open`), and
  `nodes` (every node seen in the last two minutes: `node`, `hostname`,
  `holdsModels`, `seenAt`, and its `models` or its `aiNodes`).
- `ClassifyTest`: `categories` (`keyword`, `probability`, `chosen` for
  every configured label), `keywords` (what the worker would set, lower
  case, most probable first), `phishing` (`fraud`, `spam`, `legitimate`) and
  `errors` (a model not loaded, an inference error). It uses the models
  this node has loaded; on a node without models the phishing score comes
  from an AI node (without touching its breaker) and there are no
  categories. Nothing is stored, delivered or learned.
### Content filter: Bayes and training

The content filter's Bayesian classifier (docs/spam-engine.md 5 and 8):
its statistics, resets, and training from files and mailboxes as
background jobs. Server admins only; 409 `bayes.unavailable` when the
server runs without it.

| Request | Result |
|---|---|
| `GET /antispam/engine/bayes` | `BayesStats` |
| `POST /antispam/engine/bayes/reset` `{ "scope", "confirm": "RESET" }` | 204 |
| `POST /antispam/engine/train?label=&format=` (file or multipart form) | 202 `Job` |
| `POST /antispam/engine/train/mailbox` `{ "account", "mailbox", "label" }` | 202 `Job` |
| `GET /antispam/engine/jobs` | `{ "items": [Job] }`, newest first |
| `GET /antispam/engine/jobs/{id}` | `Job` |
| `POST /antispam/engine/jobs/{id}/cancel` | `Job`; 409 `job.ended` |

```json
{
  "kinds": [
    { "kind": "domain", "scopes": 1, "spam": 220, "ham": 410,
      "lastTrained": "2026-12-15T10:00:00Z" }
  ],
  "top": [
    { "kind": "user", "id": "0193…", "address": "ana@example.org",
      "spam": 120, "ham": 300, "tokens": 18211,
      "lastTrained": "2026-12-15T10:00:00Z" }
  ],
  "tokens": 52011,
  "pendingFeedback": 3,
  "learners": [
    { "learner": "rspamd", "retrying": 4, "stalled": 0, "retold": 17,
      "givenUp": 1 }
  ],
  "learnersUnavailable": false
}
```

- `kinds` sums every scope of a kind (`global`, `domain`, `user`); `top`
  lists the 20 scopes with the most messages learned, with their token
  rows. A scope is used for a recipient only once it holds `minSpam` and
  `minHam` messages.
- `learners`, cluster-wide (from the store, so every node answers the
  same): per learner told of feedback (`rspamd`, `ml-corpus`,
  `reputation`, `campaign`), `retrying` events still to tell it again
  after it failed, `stalled` those of them whose message could not be
  read at their last try, `retold` events it took after failing them and `givenUp`
  events it was given up for (12 failures, or the message unreadable for
  about a day), both since the installation began. Learners with nothing
  to show are left out, so `[]` means all is well. When the counts
  cannot be read, `learners` is `null` and `learnersUnavailable` is
  `true` (unknown, not all is well); the error is logged and the rest of
  the answer stands.
- Reset `scope`: `all`, `global`, `domain:<name>` or `user:<address>`.
  Without `"confirm": "RESET"`: 422 `confirm.required` on `confirm`; an
  unknown form: `scope.invalid`; an unknown user: `user.unknown`.
- `train` takes the file as the body (`label=spam|ham`, `format=eml|mbox`,
  default `eml`, in the query), or a `multipart/form-data` form with a
  `file` field and `label` and `format` as fields or in the query. At most
  100 MiB (413). Missing label: `value.required` on `label`; an empty
  file: `file.empty`. The global scope learns it. The node that received
  the file holds it in memory and works it (at most 200 MiB of files per
  node; more is 409 `train.busy`). If that node stops before the job is
  done, the job fails once its lease runs out: send the file again
  (learning is idempotent, so nothing counts twice).
- `train/mailbox` learns every message of an account's mailbox (by its
  full name) as `label`; the global scope and the account's domain learn
  it. Unknown account or mailbox: `account.unknown` on `account`,
  `mailbox.unknown` on `mailbox`. Any node may run it; a node that takes
  over a job whose holder died resumes after the last UID it recorded.

`Job`:

```json
{
  "id": "0193…", "kind": "train-mailbox", "state": "running",
  "params": { "account": "ana@example.org", "accountId": "0193…",
              "mailbox": "Junk", "mailboxId": 7, "label": "spam" },
  "progress": { "processed": 150, "trained": 140, "unchanged": 8,
                "corrected": 2, "skipped": 0, "lastUid": 151 },
  "error": null, "createdBy": "root@example.org",
  "createdAt": "2026-12-15T10:00:00Z", "updatedAt": "2026-12-15T10:00:05Z"
}
```

`state` is `queued`, `running`, `done`, `failed` or `cancelled`. A file
job's `params` hold `format`, `label`, `bytes` and `node`, and its
`progress` a `total` once done. A cancelled job stops at its next batch
of 50 messages.
### Content filter: statistical model

The content filter's logistic regression model (docs/spam-engine.md 5,
"ml"): its trained versions, the corpus they learn from, training on
request and activation of any version. `server_admin` only (403
`admin.forbidden` otherwise). A server that runs without the content filter
engine answers 409 `antispam.engine_unavailable`.

| Request | Result |
|---|---|
| `GET /api/admin/antispam/engine/models` | `ModelList` |
| `POST /api/admin/antispam/engine/models/train` | 202 `ModelJob` |
| `POST /api/admin/antispam/engine/models/{id}/activate` | `ModelVersion`; 404 `not_found`; 409 `model.dimension_bits`, `model.unusable` |

```json
// ModelList
{ "items": [ModelVersion],             // newest first
  "corpus": { "spam": 812, "ham": 1430, "newest": "2026-12-15T10:00:00Z" },
  "minSamples": 500,                   // of each class, to train at all
  "dimensionBits": 18,                 // what a version needs to be activated
  "installedVersion": 7 }              // what the answering node uses; null: none

// ModelVersion
{ "id": "0193…", "version": 7, "createdAt": "…", "createdBy": "root@example.org",
  "dimensionBits": 18, "extractorVersion": 1, "samples": 2242,
  "active": true, "activatedAt": "…",
  "metrics": {
    "validation": { "samples": 448, "spam": 160, "ham": 288,
      "truePositives": 151, "falsePositives": 2, "trueNegatives": 286, "falseNegatives": 9,
      "accuracy": 0.975, "precision": 0.987, "recall": 0.944, "f1": 0.965,
      "falsePositiveRate": 0.007, "falseNegativeRate": 0.056,
      "logLoss": 0.081, "rocAuc": 0.995 },
    "activeValidation": { … },         // the version it was compared with, same split; null if none
    "comparedWith": 6,
    "trainingSamples": 1794, "validationSamples": 448,
    "epochs": 5, "bestEpoch": 3,
    "truncated": false,                // the corpus was larger than the memory bound
    "judgement": { "activate": true,
      "reason": "it is not worse than the active version on the same validation split" } } }

// ModelJob
{ "id": "0193…", "kind": "train-model", "state": "queued",
  "createdBy": "root@example.org", "createdAt": "…" }
```

- **Training** runs as a background job on one node. It refuses to start
  below `ml.minSamples` samples of either class (the job fails with "not
  enough samples"). It loads the newest samples of each class (at most
  `ml.maxCorpus`, and at most 256 MiB of features), holds out one sample in
  five for validation (always the same ones, by message digest), and stores
  the result as a new version with its metrics, whether it is activated or
  not.
- **Automatic activation.** A new version is activated when no version is
  active, or when it is not worse than the active one on the same
  validation split: its log loss at most 2% higher and its false positive
  rate at most 0.5 points higher. It is not activated when another version
  was activated while it trained (an administrator's choice wins). The
  job's progress and `metrics.judgement` say what happened.
- **Rollback and roll forward.** `activate` makes any stored version the
  active one, older or newer. The answering node uses it at once; the
  others within the antispam poll (30 seconds). A version whose
  `dimensionBits` differ from the settings' is 409 `model.dimension_bits`;
  one that does not load (corrupt, or trained by another feature extractor)
  is 409 `model.unusable`.
- The 10 newest versions and the active one are kept; other versions are
  deleted after each training.
- With `ml.retrainHours` above 0, a new version is trained that often when
  samples arrived since the last one (`createdBy: "scheduler"`).
- The corpus holds features of messages as hashes keyed with the
  installation secret, never their text: what administrators trained and
  imported, and what users moved into or out of Junk only with
  `ml.learnFromFeedback`. Its rows go with their account and organization
  and expire after `ml.corpusDays` (365). `extractorVersion` of a version
  is the feature extractor it was trained with; a version trained before
  the installation secret changed is `model.unusable`.

### Mail filters

Server defaults and per-domain overrides for Sieve filters, ManageSieve
and out of office, a read-only view of a user's filters, and pausing them.
docs/sieve.md section 6 is the design; the shapes are its section 6.1.

| Request | Who | Result |
|---|---|---|
| `GET /api/admin/sieve/settings` | server_admin | `SieveSettings` |
| `PATCH /api/admin/sieve/settings` `{ "enabled"?, "manageSieve"?, "maxScriptBytes"?, "maxScripts"?, "redirect"?, "maxRedirectsPerMessage"?, "maxRedirectsPerDay"?, "vacation"? }` | server_admin | `SieveSettings`; 422 `value.invalid` (redirect not `any`, `local` or `off`), `value.range` (`maxScriptBytes` 1024 to 1048576, `maxScripts` 1 to 100, `maxRedirectsPerMessage` 0 to 10, `maxRedirectsPerDay` 0 to 10000) |
| `GET /api/admin/domains/{name}/sieve` | server_admin; domain_admin of it | `DomainSieveSettings`; 404 for an unknown domain |
| `PATCH /api/admin/domains/{name}/sieve` `{ "enabled"?, "redirect"?, "maxRedirectsPerDay"?, "vacation"? }`, each `null` for the server value | server_admin | `DomainSieveSettings`; 422 as above |
| `GET /api/admin/users/{id}/sieve` | server_admin; domain_admin of the user's domain | `UserFilters` |
| `PUT /api/admin/users/{id}/sieve/suspension` `{ "reason"? }` (body optional) | the same | `UserFilters`; pauses the user's filters and out of office; 422 `value.invalid` for a reason over 200 characters or with control characters |
| `DELETE /api/admin/users/{id}/sieve/suspension` | the same | `UserFilters`; resumes |

```json
// SieveSettings
{ "enabled": true, "manageSieve": true, "maxScriptBytes": 65536, "maxScripts": 20,
  "redirect": "any", "maxRedirectsPerMessage": 4, "maxRedirectsPerDay": 100,
  "vacation": true,
  "listener": "0.0.0.0:4190" }       // read-only: this node's [managesieve] listen, or null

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

- Administrators read the active script and pause; they never edit it.
  The out-of-office body is not shown. Pausing and resuming log a `warn`
  line with the actor, the user and the reason, and store the actor's
  login and the time.
- Changes are read by every delivery from the database, so they apply at
  once on every node.
- Folder paths and forwarding targets appear in traces (below) for the
  retention period; that is what the trace is for.

### Blocked attachments

Each domain's blocked attachment types: the file extensions refused in
mail to and from it, and whether archives protected by a password are
refused too. docs/attachments.md is the design; the shapes are its
section 6.

| Request | Who | Result |
|---|---|---|
| `GET /api/admin/domains/{name}/attachments` | server_admin; domain_admin of it | `AttachmentPolicy`; 401 `auth.required`; 403 `admin.forbidden`; 404 `not_found` for an unknown domain |
| `PUT /api/admin/domains/{name}/attachments` `UpdateAttachmentPolicy` | server_admin; domain_admin of it | `AttachmentPolicy`; 401 `auth.required`; 403 `admin.forbidden` (also for a domain the caller does not administer that does not exist); 404 `not_found` for an unknown domain, also one deleted while the save is made; 409 `attachments.changed` when it was saved since `expectedRevision` (or `expectedRevision` is past any revision given); 422 `request.invalid`, with field `extensions[i]` (index in the list as sent, the first bad one) and code `extension.invalid`, field `extensions` and code `value.range` (more than 500 after duplicates are dropped), field `extensions` and code `value.required` (left out or `null` with `useDefaults` false; with `useDefaults` true, left out or `null` is accepted as no list), field `saveId` and code `value.invalid`, or for a body without the shape: `value.required` on a missing field, `value.invalid` on a field of the wrong type (`extensions[i]` not a string, `extensions` neither a list nor `null`, also with `useDefaults` true; an `expectedRevision` that is not an integer from 0 to 2^64 - 1) |

```jsonc
// AttachmentPolicy
{ "domain": "example.org",
  "enabled": true,
  "useDefaults": true,
  "extensions": ["ade", "adp", ...],    // the list in force, sorted
  "blockEncrypted": false,
  "defaults": ["ade", "adp", ...],      // the built-in list, sorted
  "revision": 0,                        // 0 until the first save
  "updatedAt": null,                    // RFC 3339 time of the last save
  "saveId": null }                      // saveId of the save that gave revision

// UpdateAttachmentPolicy: every field but extensions and saveId is required
{ "enabled": true,
  "useDefaults": false,
  "extensions": ["exe", ".JS"],         // ignored when useDefaults is true
  "blockEncrypted": true,
  "expectedRevision": 0,
  "saveId": "k3J9-save_01" }            // optional
```

- `PUT` replaces the whole policy, and only if nobody saved it since the
  `revision` the console read: send that back as `expectedRevision`. On
  409 read it again and show the administrator what changed. Revision 0
  means "no policy stored": a save from 0 creates the policy of the domain
  as it exists then (after the domain is deleted and created again there
  is nothing to overwrite).
- `{name}` is read as the lookup reads it: lower case, a trailing dot
  dropped, for the permission check too. 403 comes first, then 404 for
  an unknown domain whatever the body, then 422, then 409.
- Revisions come from one sequence for every domain: a revision is never
  given twice, not even to a domain deleted and created again.
- `saveId` is an id the console chooses for each save, 1 to 64
  characters of `A-Z`, `a-z`, `0-9`, `_` and `-`. The policy answers the
  `saveId` of the save that gave its `revision`, null when that save had
  none. It tells a console that lost the answer to its save whether the
  current revision came from that save: its own `saveId` means yes;
  another (or null) with a revision past its `expectedRevision` means its
  save did not make the current state (it may have landed and been
  replaced). Content cannot tell this.
- Extensions are lower-cased in ASCII only: a character such as the
  Kelvin sign stays itself and is refused.
- Extensions are trimmed, lower-cased, a leading dot removed and
  duplicates dropped; each is 1 to 32 characters of `a-z`, `0-9`, `-`
  and `_`. An empty custom list with `enabled` is allowed: then only
  `blockEncrypted` can refuse.
- `useDefaults` follows the built-in list as it changes between releases;
  a custom list does not change by itself. Saving with `useDefaults` true
  discards a custom list saved before; the `extensions` sent are then
  ignored and not checked. Deleting the domain deletes its policy.
- A message the scan cannot check through (a damaged archive, a limit) is
  refused as `attachment could not be checked` (docs/attachments.md
  rule 4).
- A refused send through JMAP is `forbiddenToSend` with the text as
  `description` and the refusal as data in `attachmentRefusal`
  (`reason`, `path`; docs/attachments.md section 3). A send whose check
  fails before it is queued (a policy that cannot be read) is the SetError
  `serverFail`: nothing was sent. What is checked is what is sent: the
  bytes queued, after line ends are normalised and the message is signed
  (docs/attachments.md rule 12).
- Changes are read by every message from the database, so they apply at
  once on every node. Refused inbound mail is traced as `rejected` with
  reason `attachment`.

### Tracking center and logs

The tracking center answers "what happened to this message". The server
keeps one *trace* per message with its events, in the database, for
`[tracking] retention_days` (default 30; `enabled = false` turns recording
off). Traces are a record for administrators, not part of mail delivery:
they are written in the background, and under overload or a crash a trace
can be missing or incomplete while the mail itself is safe.

What gets a trace:

- every message received on port 25, with its filter verdict and what
  happened for each recipient;
- recipients refused on port 25 before DATA: unknown recipient, relaying
  denied and a blocklisted client. Each refusal is a trace of its own with
  `status: "rejected"` and no message (`subject`, `messageId` and `size`
  are null);
- every message submitted by a user (ports 587/465 or the webmail), with
  each delivery attempt of the outbound queue.

Not traced: sessions that end before a recipient is named, messages refused
for their size or for bare line endings, and failed logins (those are in
the log).

| Request | Result |
|---|---|
| `GET /api/admin/tracking/messages` | `{ "items": [TraceSummary], "nextCursor": string\|null }`, newest first |
| `GET /api/admin/tracking/messages/{id}` | `Trace`; 404 `not_found`, 403 `admin.forbidden` |

Query of the search (all optional, combined with AND):

| Parameter | Matches |
|---|---|
| `from`, `until` | RFC 3339 times; traces with `from <= time < until` |
| `sender` | case-insensitive substring of the envelope sender |
| `recipient` | case-insensitive substring of any envelope recipient |
| `direction` | `inbound` or `outbound` |
| `status` | one status of the table below |
| `messageId` | the whole `Message-ID`, with or without `<>`, case-sensitive |
| `q` | case-insensitive substring of the subject |
| `limit`, `cursor` | as in every list (default 50, max 500) |

The answer has no `total`: the table is large and counting it would cost
more than the page. A bad value is 422 `request.invalid` with `value.invalid`
on the parameter (`from`, `until`, `direction`, `status`, `limit`, `cursor`,
or a text filter over 256 characters).

Server admins see every trace. A domain admin sees the traces whose sender
or one of whose recipients is in their domains; when the sender is not in
their domains, recipients of other domains (and the events about them) are
left out of what they get.

```json
// TraceSummary
{ "id": "0193a1b2c3d4e5f60718293a4b5c6d7e",   // 32 hex digits
  "time": "2026-11-27T10:00:00Z",            // when the message arrived or was submitted
  "direction": "inbound",                    // inbound | outbound
  "status": "junk",
  "sender": "eva@remote.test",               // envelope sender, lowercase; "" for a bounce
  "recipients": ["ana@example.org"],         // envelope recipients, lowercase
  "subject": "Hello",                        // first 200 characters; null without one
  "messageId": "abc@remote.test",            // without <>; null without one
  "size": 2048,                              // bytes; null when no message was received
  "spamScore": 6.5,                          // inbound mail the filter scored, else null
  "queueId": null }                          // outbound: the id the client got in "250 queued as"
```

| `status` | Direction | Meaning |
|---|---|---|
| `delivered` | both | inbound: in every recipient's inbox; outbound: accepted for every recipient |
| `junk` | inbound | delivered to the Junk folder |
| `rejected` | inbound | refused with a 5xx reply, before or after DATA |
| `deferred` | both | inbound: we answered 4xx, the sending server will retry; outbound: at least one recipient waits for another attempt |
| `queued` | outbound | accepted, no attempt has finished for at least one recipient (and none is deferred) |
| `bounced` | outbound | nothing left to try and at least one recipient failed for good |
| `discarded` | inbound | accepted, and every recipient's mail filter discarded it or refused it after the others accepted (docs/sieve.md 3.9); a recipient has this status when its own filter did, and the message is `delivered` when any copy was stored |

```json
// Trace = TraceSummary plus:
{ "source": "smtp",                          // smtp | web (how it reached us)
  "client": { "ip": "192.0.2.7", "helo": "mx.remote.test", "tls": true },   // null for web
  "account": null,                           // outbound: the login that submitted it
  "verdict": Verdict,                        // null unless the inbound filter ran
  "deliveries": [ Delivery ],                // one per recipient, in `recipients` order
  "events": [ TraceEvent ] }                 // oldest first
// Delivery
{ "recipient": "ana@example.org",
  "status": "junk",                          // inbound: delivered | junk | rejected | deferred | discarded
                                             // outbound: queued | delivered | deferred | bounced
  "reply": "250 2.0.0 message accepted",     // the last SMTP reply about this recipient (ours
                                             // inbound, the remote server's outbound); null while queued
  "nextAttemptAt": null }                    // outbound and deferred: when the queue tries again
// Verdict
{ "action": "junk",                          // accept | junk | reject
  "reason": "score",                         // dmarc-reject | dmarc-quarantine | spf-fail | dnsbl | score; null for accept
  "score": 6.5,
  "tests": [{ "name": "SPF_FAIL", "score": 3.0 }],   // the signals that fired, with their weight
  "spf":   { "result": "fail", "domain": "remote.test" },
  "dkim":  [{ "result": "pass", "domain": "remote.test", "selector": "s1" }],   // one per signature
  "dmarc": { "result": "fail", "domain": "remote.test", "policy": "quarantine" },  // none | quarantine | reject
  "dnsbl": null }                            // the blocklist zone that lists the client, or null
```

`result` is one of `pass`, `fail`, `softfail`, `neutral`, `none`,
`temperror`, `permerror`. Test names are the signals of `[antispam.weights]`:
`DMARC_FAIL`, `SPF_FAIL`, `SPF_SOFTFAIL`, `NO_DKIM`, `DNSBL_LISTED`,
`MISSING_DATE`, `MISSING_MESSAGE_ID`, `MISSING_FROM`, `NO_RDNS`, `HELO_IP`,
`HELO_UNRESOLVED`; the console explains each and shows an unknown name as it
is.

Every `TraceEvent` has `time`, `kind` and `recipient` (null when the event
is about the whole message), plus the fields of its kind. Fields that do not
belong to a kind are absent. Clients ignore kinds they do not know.

| `kind` | Direction | Fields | Says |
|---|---|---|---|
| `received` | inbound | `clientIp`, `helo`, `tls` (bool) | the message came in from that host |
| `filtered` | inbound | `action`, `score` | the filter decided; the details are in `verdict` |
| `sieve` | both | `recipient`, `script` (name, null when none ran), `result` (`kept` \| `filed` \| `discarded` \| `rejected` \| `error` \| `skipped`), `mailboxes` (`[{ "path", "role" }]`), `notes` (`missing_mailbox`, `create_limit`, `junk_kept`, `redirect_policy`, `redirect_limit`, `redirect_attachment`, `redirect_daily_limit`, `redirect_junk`, `suspended`, `disabled`), `error` (`line L, column C: …` or null), `steps` | what the recipient's mail filter decided (docs/sieve.md 3.9). Outbound: for local recipients of the queue |
| `delivered` | both | `recipient`, `mailbox` (the folder's role: `inbox`, `junk`, `trash`, `archive`, … or `other`), `path`, and `local: true` in outbound traces | stored in that folder; one event per folder. Traces written before mail filters have `inbox` or `junk` and no `path` |
| `redirected` | both | `recipient`, `to` (addresses), `queueId` | the filter queued a redirected copy; the copy has its own outbound trace with `submitted.source: "filter"` |
| `autoreply` | both | `recipient`, `source` (`vacation_response` \| `script`), `to`, `sent` (bool), `reason` (`not_stored`, `spam`, `null_sender`, `own_address`, `auto_submitted`, `list`, `bulk`, `automated_sender`, `not_addressed`, `recent`, `limit`, `attachment`; null when sent), `queueId` | an automatic reply was or was not sent; a sent one has its own outbound trace with `submitted.source: "autoreply"` and a null sender |
| `rejected` | inbound | `recipient` (null after DATA), `stage` (`rcpt` \| `data`), `reason`, `reply` | refused with `reply`. `reason`: `unknown_recipient`, `relay_denied`, `dnsbl`, `blocked`, `mailbox_full` (stage `rcpt`), `structure`, `attachment`, `spam`, `dmarc`, `dnsbl`, `blocked`, `sieve`, `mailbox_full` (stage `data`); `structure` is a message with more than 32 multiparts and attached messages one inside another, or with a structure past what the parser reads (over 10,000 parts, or over 3 transfer-encoded messages one inside another), whatever the attachment policy, `attachment` is a blocked attachment type, a password-protected archive or a message that could not be checked (docs/attachments.md), `blocked` is the administrator's block list, `sieve` means every recipient's filter refused it, `mailbox_full` that the recipient (stage `rcpt`) or every recipient that would store it (stage `data`) is over quota. At DATA, `structure` is decided after `spam`, `dmarc`, `dnsbl` and `blocked` and before `attachment`, and `attachment` before `sieve` and `mailbox_full` (a message no policy lets in is refused for good, not deferred for room) |
| `deferred` | inbound | `recipient`, `reply`, `cause` (only when known: `attachment_check_failed` or `structure_check_failed`, the check itself failed) | we could not store it and answered 4xx |
| `submitted` | outbound | `account`, `source`, `clientIp` (null for web), `tls` (bool) | a signed-in user handed it in |
| `queued` | outbound | `queueId` | it is in the outbound queue |
| `attempt` | outbound | `recipient`, `result` (`delivered` \| `deferred` \| `bounced`), `local` (bool), `remoteHost`, `remoteIp`, `tls`, `tlsPolicy`, `reply`, `nextAttemptAt` | one delivery attempt. `local: true` is a mailbox on this server. `remoteHost` and `remoteIp` are null when local or when no server could be reached; `tls` is null then, else `{ "version": "TLSv1.3", "verified": true }` or `false` for a plaintext session (`verified` is null when the certificate was not checked; under DANE it is true when the TLSA records authenticated it). `tlsPolicy` is the TLS policy recorded for the attempt: `opportunistic`, `dane`, `dane-encrypt-only`, `required` (an enforced MTA-STS policy), `mta-sts-testing`, `smarthost`, `dane-fail: <why>` or `mta-sts-fail: <why>`. `dane-fail` is recorded when the domain's MX records or a host's addresses fail DNSSEC validation, when a host's TLSA lookup fails or is bogus, and when a host under DANE cannot give the TLS DANE requires (no STARTTLS, STARTTLS refused other than with `421`, data sent after the STARTTLS reply, a TLS handshake that fails in TLS itself, such as a certificate the records do not describe); `mta-sts-fail` when an enforced MTA-STS policy rules a host out: not named, or it cannot give the TLS the policy requires, in the same cases. Any other failure of a host keeps its policy: a timeout (during the TLS handshake too), a dropped connection, a `421` greeting or a `421` to STARTTLS (docs/dane.md 4, docs/mta-sts.md 5). When several hosts are tried, it is the policy of the host the transaction ran with or, when none did, the last one recorded, which can belong to an earlier host than `reply`; null when local or when none was recorded. `nextAttemptAt` is set when `result` is `deferred` |
| `dsn` | both | outbound: `recipient`, `notice` (`failure` \| `delay`), `to`; inbound: `recipient`, `notice` (`ereject` \| `reject`), `to` | outbound: a delivery status notification about that recipient went to the sender's mailbox; inbound: a recipient's filter refused a message the others accepted, and a DSN (`ereject`) or MDN (`reject`) was queued to the verified sender |

Logs (server admins only; 403 `admin.forbidden` for anyone else):

`GET /api/admin/logs?since=&level=&target=&q=&limit=` →

```json
{ "node": "mail.example.org/0193a1b2",       // which process answered
  "capacity": 2000,                          // lines the buffer holds
  "reset": false,
  "nextCursor": "bm9kZTo0NzEx",              // never null; pass it as `since`
  "items": [                                 // oldest first
    { "seq": 4711, "time": "2026-11-27T10:00:00.123Z",
      "level": "info",                       // error | warn | info | debug | trace
      "target": "rp_smtp",                   // the module that logged it
      "message": "message accepted",
      "fields": { "peer": "192.0.2.7:50000", "size": "2048" } } ] }   // values are strings
```

- **The log is per node and not durable.** Each server process keeps its
  most recent lines in memory (`capacity`), and this endpoint shows the
  buffer of the node that happens to answer. Lines are gone when they are
  overwritten or the process restarts; with several nodes behind one name,
  consecutive requests can reach different nodes. For history use the
  process's own log output (journald, the container log).
- It holds what the process logs: the level is set with `RUST_LOG`
  (default `info`), so `debug` lines only exist if that asks for them.
- Without `since`: the newest `limit` matching lines. With `since`: the
  matching lines after that point, at most `limit`; ask again with the new
  `nextCursor` to follow the log. `limit` defaults to 200, at most 1000.
- `reset: true` means `since` was not a position in this node's buffer:
  another node answered, the process restarted, or the lines after it were
  already overwritten. The answer then starts over with the newest lines,
  as without `since`, and the console shows a gap. An unreadable `since`
  counts the same; it is not an error.
- `level` is the least severe level wanted (`warn` gives `warn` and
  `error`). `target` matches a target or its prefix (`rp_smtp` also matches
  `rp_smtp::session`). `q` is a case-insensitive substring of the message
  or a field value. A bad `level` or `limit` is 422 `request.invalid` with
  `value.invalid`.
- The server does not log passwords, session tokens or message bodies. As
  a second line of defence, a field whose name contains `password`,
  `secret`, `token`, `cookie` or `authorization` is recorded as
  `[redacted]`. Lines and field values are cut at 2000 characters.

### Certificates (server_admin)

The server's TLS certificate and built-in ACME (docs/acme.md, whose
section 11 has the full answer of `GET`). Every route answers like
`GET /api/admin/tls` unless said otherwise.

| Method and path | Does |
|---|---|
| `GET /api/admin/tls` | the source (`acme`, `uploaded`, `files`, `selfSigned` or `none`), the certificate this node's listener serves, `pendingGeneration` (a newer generation in the database not served yet, or null), `settingsEpoch` (the stored settings' epoch, or null), the ACME settings and status, the current and the staged key, the optional names offered per hosted domain |
| `PUT /api/admin/tls/acme` | `{directory, contact, challenge, keyType, names, agreeTerms, eab, expectedEpoch?}`: switch to ACME or change it |
| `POST /api/admin/tls/acme/renew` | "Renew now", within the limits of docs/acme.md 7 |
| `POST /api/admin/tls/preflight` | `{names}` → `{results: [{name, status, addresses}], hostnameAddresses}`; changes nothing |
| `PUT /api/admin/tls/upload` | `{cert, key, confirmKeyChange}` (PEM) |
| `POST /api/admin/tls/key/next` | stage the next key; one already staged stays |
| `POST /api/admin/tls/key/switch` | `{"tlsa": "3 1 1 <hex>"}`: make the staged key with that record current; with ACME a renewal starts at once |
| `DELETE /api/admin/tls/key/next` | `{"tlsa": "3 1 1 <hex>"}`: drop the staged key with that record |

Problem codes: `tls.managed_by_file` (409: `[tls]` names files, so every
change is refused and `editable` is false), `tls.not_acme` (409: "Renew
now" without ACME), `tls.dane_key_change` (409), `tls.key_switch_early`
(409), `tls.key_changed` (409: no key is staged, or not the one `tlsa`
names; nothing changed), `tls.changed` (409: other certificates kept
coming in while an upload was checked), `tls.settings_changed` (409:
`expectedEpoch` is not the stored settings' epoch; nothing written), `tls.invalid` (422, `detail`
says why), `tls.dns_failed` (502: staging could not look up the TLSA
records; nothing staged), `acme.rate_limited` (429 with `Retry-After`), `acme.terms`
(422), `acme.unreachable` (502, `detail` says why). The switch and the
drop without `tlsa` (or without a body) are 422 `request.invalid` with
`value.required` on `tlsa`.

### Branding (server_admin)

The name, colours and logos of the webmail and the console
([docs/branding.md](branding.md)).

- `GET /api/admin/branding` → `{ "name", "primaryColor", "accentColor",
  "logo", "logoDark", "icon", "revision", "updatedAt" }`. What is null is
  RustPost's own. An image is `{ "url", "width", "height" }`.
- `PUT /api/admin/branding` with `{ "name"?, "primaryColor"?,
  "accentColor"?, "logo"?, "logoDark"?, "icon"?, "expectedRevision" }` → the
  same document. The texts replace the stored ones, so one left out is
  cleared. An image left out stays, `null` removes it, and a string (a PNG
  in base64) replaces it. The body may have 1.5 MiB.
- 409 `branding.changed`: somebody saved since `expectedRevision`; nothing
  was changed. 422 `request.invalid` with `value.invalid` (`name`,
  `primaryColor`, `accentColor`), `image.invalid` or `image.too_large`.

### Server settings (server_admin)

The limits for the whole server ([docs/server-settings.md](server-settings.md)).

- `GET /api/admin/settings` → `{ "failedLogins": { "perUser", "perClient",
  "windowMinutes" }, "connectionsPerClient": { "imap", "smtp",
  "submission", "managesieve" }, "trustedNetworks": [{ "network", "note" }],
  "trustMicrosoft", "maxRecipientsPerHour", "revision", "updatedAt" }`.
  `revision` is 0 and `updatedAt` null before the first save.
- `PUT /api/admin/settings` with every setting and `expectedRevision` → the
  same document.
- 409 `settings.changed`: somebody saved since `expectedRevision`; nothing
  was changed. 422 `request.invalid` with `value.range` (a number),
  `cidr.invalid`, `network.too_wide` or `network.duplicate`
  (`trustedNetworks[i].network`), `value.invalid`
  (`trustedNetworks[i].note`) or `network.limit` (`trustedNetworks`).
- `GET /api/admin/server` → how the node that answers was started, to read
  only: `{ "hostname", "version", "listeners": [{ "service", "address" }],
  "database": { "host", "name" }, "blobs": { "backend", "location" },
  "tls", "queueWorker", "features": [{ "name", "enabled" }] }`. No
  credential is in it.

## Static files

The console is a separate single-page app served under `/admin/` from the
server's `admin_root` directory, with the same CSP, nonce replacement and
caching rules as the webmail (`/admin/assets/*` immutable, other paths fall
back to `/admin/index.html`). It is built with Vite `base: "/admin/"`.

## Details the server settles

These follow from the rules above; the OpenAPI document states them too.

- `GET /api/admin/openapi.json` needs no session.
- Validation codes beyond the ones listed: `value.required` (missing or
  blank), `value.invalid` (wrong type, too long, a bad `limit`, `cursor` or
  `q`), `grant.invalid` (unknown role, or a scope that does not fit it),
  `domain.unknown` on `grants` (a domain_admin scope that does not exist) and
  `user.unknown` on `userId`. Nested fields are named like `grants[0].role`.
  A body that is not a JSON object is 400 `request.invalid`, without
  `errors`.
- `POST /api/admin/aliases` answers 201 with the alias
  (`{ "address", "userId", "userAddress" }`).
- An unknown id, domain or alias is 404 `not_found`; one outside the caller's
  domains is 403 `admin.forbidden`.
- `limit` above 500 counts as 500; `0` or a non-number is 422.
- A domain admin cannot change or delete a user who holds `server_admin` or
  `domain_admin` of a domain they do not manage, and cannot give aliases to
  users outside their domains. Grants they send back unchanged in a `PATCH`
  are not a change.
- `admin.last_server_admin` (409) also answers disabling or deleting
  yourself while you hold `server_admin`, and any change that would leave
  the server without an enabled `server_admin`.
- Users and domains that existed before this API show the upgrade time as
  `createdAt`.
- Disabling a user ends their web sessions at once; IMAP connections that
  are already logged in stay open until they close.
- Tracking center:
  - A trace id that is not 32 lowercase hex digits is 404 `not_found`.
  - Trace times have a precision of one second. Traces of the same second
    list the one written last first.
  - `size` is the message as the client sent it for inbound mail, and as
    queued (with our DKIM signature) for outbound mail.
  - Two addresses of one account in one inbound message get one copy, and
    the trace names the address given first.
  - When storing an inbound message fails for one recipient, the client
    gets a 4xx for the whole message: that recipient and the ones after it
    are `deferred`, the ones before it stay `delivered` (or `junk`), and
    the trace is `deferred`. The sending server's retry is a new trace.
  - A `dsn` event follows the `attempt` events of the round that caused it.
  - A web submission's `submitted` event says `tls: true`: the web API is
    served over HTTPS (the `allow_insecure_http` development mode is not
    told apart).
  - Deleting a user or a domain does not delete traces that mention them;
    they go when their retention period ends.
  - With `[tracking] enabled = false` both endpoints still answer, with
    what was recorded before.
- Logs: `seq` starts at 1 when the process starts. `time` has millisecond
  precision. The buffer holds 2000 lines.
- DNS check, where the rules above leave room:
  - `found` holds every record of the type at the name, except for `spf`,
    where it holds only the `v=spf1` records (the apex has unrelated TXT
    records).
  - SPF: only mechanisms with the `+` qualifier (or none) authorize;
    `mx:<the domain itself>` counts like `mx`; `ip4:`/`ip6:` are compared
    with the addresses DNS returns for the hostname at that moment.
    `+all` is `spf.pass_all` whatever else the record says, and
    `spf.unverified_include` only applies when nothing in the record itself
    authorizes the server.
  - DMARC: TXT records at `_dmarc` none of which starts with `v=DMARC1`,
    and a record without a valid `p=`, are `dmarc.invalid`.
  - DKIM: keys compare by `p=` with whitespace removed; a record without
    `p=` is `dkim.other_key`.
  - `host` entries have an empty `value` (any address will do; `found`
    lists them). A family whose lookup failed is an `error` entry, required
    only while the other family gives no address. With no address at all
    there is one `A` entry with status `missing`.
  - `ptr` entries have the reverse name (`25.2.0.192.in-addr.arpa.`) as
    `name` and the hostname as `value`. They are looked up once the
    addresses are known, so a check can take two lookup limits (10 s).
  - `dnssec` and `dane` entries use validated lookups (docs/dane.md 2, in
    `auto` mode, without a cache). For `dane`, `found` lists the published
    TLSA records as `3 1 1 <hex>`; the served certificate is the one read
    at startup and the second entry compares the certificate file as it is
    at the time of the check. "Covers" ignores names and dates. `rustpost
    dns <domain>` prints the same records (and `--check` the same
    judgments) on the command line.
- DKIM keys:
  - Selectors are `rsa-YYYYMMDD` and `ed-YYYYMMDD`; a second key of the
    same algorithm on the same day gets `-2`, `-3` and so on.
  - `record.required` is true only for the active RSA key. Keys created in
    the same second list RSA first.
  - `POST .../dkim` answers 422 `request.invalid` with `value.required` or
    `value.invalid` on `algorithm`.
  - The body of `activate` may be left out. `dkim.not_pending` is decided
    before DNS is asked, and a lookup that fails counts as not published.
  - Deleting a domain deletes its keys; a domain added again under the
    same name gets new ones.
  - An active Ed25519 key only signs when `dkim_ed25519` is on in the
    configuration, as before.
- Certificates:
  - `PUT /tls/acme` validates first (422 `request.invalid` with
    `url.invalid` on `directory`, which must be `https`;
    `address.invalid` on `contact`, an address or a `mailto:` URL;
    `value.invalid` on `challenge` and `keyType`, and
    `challenge.unavailable` for `http-01` without `[http] acme_listen`;
    `name.invalid` or `name.unknown` on `names[i]`, and `names.too_many`
    over 99; `value.required` on `eab.keyId` and `eab.hmacKey`, `value.invalid` on
    an `eab.hmacKey` that is not base64url), then
    `agreeTerms` (`acme.terms`), then opens the account at the directory:
    one is made when none is stored for that directory, and its
    credentials are kept. The authority's answers map to `eab`
    `value.required` (EAB needed), `eab` `value.invalid` (refused with
    EAB given), `contact` `address.invalid`, `acme.terms`,
    `acme.rate_limited`, and `tls.invalid` with the authority's detail for
    anything else; no answer is `acme.unreachable`. Nothing is stored
    before the directory answered. `eab: null` keeps the binding stored for the
    same directory when the settings are written (one another
    administrator stored meanwhile included); a new directory starts
    without one. The authority gets 25 s in all (the
    directory, then the account); after that the answer is
    `acme.unreachable`.
  - Names: lowercase, without a trailing dot, each once, sorted; the
    hostname is left out (it is always on the certificate). A name must be
    one of `candidates` or below a hosted domain. `challenge` and
    `keyType` default to `tls-alpn-01` and `ecdsa-p256`.
  - `expectedEpoch` (optional, a number or `null`) is the
    `settingsEpoch` the console read: given, the save is compared with
    the stored settings in the transaction that writes (`null` expects
    none) and answers `tls.settings_changed` with nothing written when
    they changed; it is also checked before the account is opened.
    Without it the save replaces whatever is stored.
  - Sending the settings that are stored already changes nothing: a
    running order is not dropped. The store decides that when it writes,
    against what it holds then. `keyType` is `ecdsa-p256` or `rsa-2048`.
  - `nextAttempt` is the later of the stored backoff and the order limits
    (3 an hour, 10 a day), or null when an order may start now; "Renew
    now" before it is 429 with `Retry-After` in seconds.
  - `acme.phase` is `idle` while the stored status belongs to settings
    that have changed since.
  - The preflight's `status`: `ok` when every address of the name is an
    address of the hostname, `dns.elsewhere` when not, `dns.missing`
    without any address, `dns.failed` when a lookup failed (also the
    hostname's).
  - Uploads: the chain must parse, the key must be the certificate's, the
    certificate must name the hostname and be valid now, and the key must
    be ECDSA P-256 or P-384, or RSA 2048, 3072 or 4096. The uploaded key
    becomes the current key (a staged key is dropped), and `source`
    becomes `uploaded`. `tls.dane_key_change` is answered when the
    hostname has TLSA records that are secure, or that cannot be checked
    (a resolver without DNSSEC, a failed lookup), and none of them
    accepts the new chain as a DANE sender checks it (any usable
    association, `3 1 2` included; a `2 x x` record only when the
    certificate chains to the certificate it names); never when one
    accepts it. A renewal with the same key is no exception: a `3 1 1`
    record for the key accepts it, a `3 0 1` record for the old
    certificate does not. The certificate must still be valid when it is
    written, after any wait for another change (`tls.invalid` otherwise,
    with nothing changed).
  - Key switch: allowed when the hostname publishes no secure TLSA record,
    or once a record matching the staged key has been seen for the
    longest of the TTL the resolver reports now (an hour when it reports
    none), the RRset's TTL when the key was staged, and 24 hours. The
    first sighting is recorded by `GET` and by the switch, dated when the
    lookup answered; of two at once the first stored is the one shown. A
    lookup that finds the record gone forgets every sighting made before
    it, and a sighting dated at or before the latest such lookup is
    refused however late it is written, so a record that comes back waits
    again. A lookup that fails is no sighting. Staging looks up the TLSA
    RRset first and stores its TTL with the key; when the lookup fails,
    nothing is staged (`tls.dns_failed`). The switch
    commits only with the sighting the wait was decided on
    (`tls.key_switch_early` when it was renewed meanwhile), and sets
    "Renew now" in the same transaction. Staging and
    switching answer `tls.not_acme` when the source is not ACME as the
    change is written (an upload meanwhile). The switch and the drop compare
    `tlsa` with the staged key in the same transaction as the change, so
    a key staged by someone else meanwhile is never switched or dropped.
  - Uploads are checked against the newest certificate in the database
    (the DANE check and whether the key is the current one) and stored
    only if it is still the newest; otherwise checked again, at most
    three times (`tls.changed`). Every certificate of the chain is read
    as the listener reads it.
  - `certificate` and `pendingGeneration` are about the listener of the
    node that answers only (one snapshot); after a change it may still be the old one, with the
    new generation in `pendingGeneration` until the node loads it (at
    once when it is told, within a minute otherwise). A generation the
    listener refused stays pending.
  - DNS check: a certificate stored but not served yet is judged by its
    real chain (an issuer's `2 1 1` record covers it); keys without one
    through a certificate made for the check. When the keys cannot be
    read, an `error` entry with `detail` `dane.keys_unreadable` says the
    TLSA list is incomplete (and `rustpost dns` fails).
  - DNS check: the served key's TLSA record has `detail` `dane.in_use`
    while another key waits to be served, and every such key (the current
    one after a switch, and a staged one) is listed with
    `dane.next_key` until it is published. Like `pendingGeneration`,
    `dane.in_use` is about the node that answers; with several nodes,
    remove the old record only once each serves the new key.
  - `keys.current.tlsa` and `keys.next.tlsa` are null when the key cannot
    be read. A certificate in the database that no longer parses is shown
    from its stored names and dates, with empty `issuer` and `tlsa`.
- Antispam:
  - The lists of blocklists and of senders are not paginated: `limit` and
    `cursor` are not read, `nextCursor` is always null and `total` is the
    number of items.
  - Unknown ids are 404 `not_found`. `test` and `lookup` answer 409
    `antispam.unavailable` on a server that runs without the inbound
    filter (never with the `rustpost` binary).
  - `value.required` and `value.invalid` apply as everywhere: an unknown
    `kind`, `action` or `list`, a `name` over 100 characters, more than 32
    `codes`.
  - A `health` of `refused` that came from traffic stays until the next
    test; nodes write it at most once per blocklist every 30 seconds.
  - Zones, domains and addresses are stored in lowercase without a
    trailing dot.
