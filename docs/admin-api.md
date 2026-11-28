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
| `domain_admin` | one domain | users and aliases in that domain, view its DNS records |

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
is one of `mx`, `spf`, `dmarc`, `dkim`, `autoconfig`, `srv`. The list ends
with one DKIM record per signing key (`purpose: "dkim"`, TXT at
`<selector>._domainkey.<domain>.`); the RSA one is required, the Ed25519 one
is not. Asking for the list creates the keys if the domain has none yet.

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

Every purpose can also be `missing` (no such record, detail null) or `error`
(`dns.timeout`, `dns.failed`).

`server` holds checks that do not depend on the domain, with these purposes
(they exist only here, and `name`/`value` describe what should be true):

| Purpose | Checks |
|---|---|
| `host` | the hostname has an A or AAAA record (`type` `A`/`AAAA`, one entry per family that exists; `missing` if neither does) |
| `ptr` | each address of the hostname resolves back to the hostname (`type` `PTR`, one entry per address; `mismatch` `ptr.other_name`, `missing`). A mail server without matching reverse DNS gets its mail rejected, so these are `required` |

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
| `GET /api/admin/users?domain=&q=` | list of `User` |
| `POST /api/admin/users` `{ "address", "displayName", "password", "quotaBytes"?, "grants"? }` | 201 `User`; 422 `address.taken`, `address.invalid`, `domain.unknown`, `password.weak` (under 10 characters) |
| `GET /api/admin/users/{id}` | `User` |
| `PATCH /api/admin/users/{id}` `{ "displayName"?, "password"?, "disabled"?, "quotaBytes"?, "grants"? }` | `User` |
| `DELETE /api/admin/users/{id}` | 204; deletes the account, its aliases and its mail |

```json
// User
{ "id": "0193...", "address": "ana@example.org", "displayName": "Ana",
  "disabled": false, "quotaBytes": null, "usedBytes": 1048576,
  "aliases": ["sales@example.org"],
  "grants": [{ "role": "domain_admin", "scope": "example.org" }],
  "createdAt": "2026-11-27T10:00:00Z", "lastLoginAt": null }
```

- `quotaBytes: null` means unlimited. v1 stores and shows quota; delivery does
  not enforce it yet.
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
