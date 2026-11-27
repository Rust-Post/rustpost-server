# Admin API contract (admin console v1)

The admin console (`apps/admin` in `rustmail-web`) and the server build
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
line: `rustmail user add ana@example.org --admin` or
`rustmail admin grant ana@example.org` (server_admin). Nobody can remove their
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
is one of `mx`, `spf`, `dmarc`, `dkim`, `autoconfig`, `srv`. The DKIM record
(`purpose: "dkim"`) is added once DKIM signing lands; the console shows
whatever the list contains.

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
