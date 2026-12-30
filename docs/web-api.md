# Web API contract (webmail v1)

This is what the webmail (`rustpost-web`) and the server agree on. Both sides
build against this document; change it first, then the code.

Everything is served from **one origin** over HTTPS. The browser never holds a
token: the server keeps the session and the browser holds an HttpOnly cookie
(the BFF pattern of RFC 10017).

## Common rules

- Every request that changes state (`POST`) must send the header
  `X-RustPost-Request: 1`, and a JSON body with `Content-Type: application/json`.
  Without the header the server answers 403 with code `csrf.missing_header`.
  If an `Origin` header is present it must match the server's own origin, else
  403 `csrf.bad_origin`.
- Errors outside JMAP are RFC 9457 problem documents
  (`Content-Type: application/problem+json`):

  ```json
  { "type": "about:blank", "title": "Invalid credentials", "status": 401,
    "code": "auth.invalid_credentials" }
  ```

  `code` is stable and is what the UI translates. `title` is English, for logs.
- Codes used in v1: `auth.invalid_credentials` (401), `auth.required` (401),
  `auth.rate_limited` (429), `csrf.missing_header` (403), `csrf.bad_origin`
  (403), `request.invalid` (400), `not_found` (404), `server.error` (500).

## Session cookie

- Name `__Host-rp_session`, attributes `Path=/; HttpOnly; Secure;
  SameSite=Strict`, no `Domain`. The value is random (32 bytes, base64url).
  The server stores only its SHA-256 hash, in the database.
- Lifetime: 12 hours idle, 7 days absolute.

## Authentication

| Request | Success | Failure |
|---|---|---|
| `POST /api/auth/login` `{"username": "...", "password": "..."}` | 200 `Me`, sets the cookie | 401 `auth.invalid_credentials`, 429 `auth.rate_limited` |
| `POST /api/auth/logout` `{}` | 204, clears the cookie and deletes the session | — |
| `GET /api/auth/me` | 200 `Me` | 401 `auth.required` |

```json
// Me
{ "accountId": "0193...", "username": "ana@example.org", "displayName": "Ana", "admin": false,
  "mcp": false,
  "appleProfileUrl": "https://mail.example.org/mail/apple.mobileconfig?emailaddress=ana%40example%2Eorg&name=Ana",
  "appleProfileSigned": true }
```

`admin` is true when the account holds an admin role (`server_admin` or
`domain_admin`); the webmail then links to the console at `/admin/`. `mcp`
is true when AI access is enabled on the server (see "Connected apps").
`appleProfileUrl` is where an iPhone, iPad or Mac downloads the account's
configuration profile without signing in ([autoconfig.md](autoconfig.md),
section 5); the webmail shows it as a QR code and a button.
`appleProfileSigned` is whether that profile is signed now; when it is not,
the webmail says that the device will call it unsigned. Both are absent when
autoconfiguration is off or the username is not an email address.

## JMAP

All JMAP endpoints need the cookie (401 `auth.required` otherwise).

| Request | Meaning |
|---|---|
| `GET /jmap/session` | Session resource (RFC 8620 §2) |
| `GET /.well-known/jmap` | 307 redirect to `/jmap/session` |
| `POST /jmap/api` | JMAP request (RFC 8620 §3.3) |
| `GET /jmap/download/{accountId}/{blobId}/{name}?type={type}` | Blob download, sent with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox` |

The session's `apiUrl`, `downloadUrl` and `uploadUrl` are the paths above
(`uploadUrl` is `/jmap/upload/{accountId}/`, not implemented in v1).
`eventSourceUrl` is `/jmap/eventsource?types={types}&closeafter={closeafter}&ping={ping}`,
also not implemented in v1: the webmail polls instead (see below).

Capabilities: `urn:ietf:params:jmap:core` and `urn:ietf:params:jmap:mail`.
One personal account per user; its id is the `accountId` from `Me`.

All ids (mailbox, email, thread, blob, identity) are **opaque strings**. The
webmail must not parse them.

### Methods in v1

Result references (`#ids` with `resultOf`/`name`/`path`, RFC 8620 §3.7) work in
every method argument, so `Email/query` → `Email/get` is one round trip.

**`Mailbox/get`** — `ids: null` returns all. Properties: `id`, `name`,
`parentId` (always null in v1), `role` (`inbox`, `archive`, `drafts`, `junk`,
`sent`, `trash`, or null), `sortOrder`, `totalEmails`, `unreadEmails`,
`totalThreads`, `unreadThreads`, `myRights` (all true), `isSubscribed` (true).

**`Email/query`**

- `filter`: `inMailbox` (required in v1), optionally `text`, which matches
  case-insensitively against subject, sender and recipient names and addresses.
  Any other filter property → `unsupportedFilter`.
- `sort`: only `[{"property": "receivedAt", "isAscending": false}]` (also the
  default). Anything else → `unsupportedSort`.
- `position`, `limit` (default and maximum 256), `calculateTotal`.
- Response: `ids`, `position`, `total` (when asked), `queryState`,
  `canCalculateChanges: false`.

**`Email/get`** — properties `id`, `blobId`, `threadId`, `mailboxIds`,
`keywords`, `size`, `receivedAt`, `messageId`, `inReplyTo`, `references`,
`sender`, `from`, `to`, `cc`, `bcc`, `replyTo`, `subject`, `sentAt`,
`hasAttachment`, `preview`, `textBody`, `htmlBody`, `attachments`,
`bodyValues`. Supports `fetchTextBodyValues`, `fetchHTMLBodyValues`,
`fetchAllBodyValues` and `maxBodyValueBytes`. Addresses are
`{"name": string|null, "email": string}`. Body parts are `EmailBodyPart`
(`partId`, `blobId`, `size`, `name`, `type`, `charset`, `disposition`, `cid`).
Keywords: `$seen`, `$answered`, `$flagged`, `$draft`.

**`Email/set`** — only `update` of `keywords`, as a whole object or as patches
(`"keywords/$seen": true`, `"keywords/$flagged": null`). Anything else
(`create`, `destroy`, `mailboxIds`) gives a `SetError` of type `forbidden` in
v1.

**`Thread/get`** — every email is its own thread in v1.

**`Identity/get`** — one identity: the user's own name and address.

**`Mailbox/changes`, `Email/changes`, `Email/queryChanges`** — answer
`cannotCalculateChanges` in v1. The webmail refreshes by repeating
`Mailbox/get` and `Email/query` (every 30 seconds, and when the window regains
focus), and compares the `state` and `queryState` strings to decide whether to
redraw.

## Static files

- `GET /` and any path without a file extension: the webmail's `index.html`.
- `GET /assets/*`: built files, `Cache-Control: public, max-age=31536000, immutable`.
- `index.html` is sent with `Cache-Control: no-store` and this policy, where
  `{n}` is a fresh nonce per response:

  ```
  default-src 'self'; script-src 'self' 'nonce-{n}' 'wasm-unsafe-eval';
  style-src 'self' 'nonce-{n}'; style-src-attr 'unsafe-inline';
  img-src 'self' data: blob:; font-src 'self'; connect-src 'self';
  frame-src 'self' blob:; worker-src 'self'; object-src 'none'; base-uri 'none';
  frame-ancestors 'none'; form-action 'self'
  ```

  `'wasm-unsafe-eval'` and `worker-src 'self'` are for the crypto Worker
  ([docs/crypto.md](crypto.md) section 8.6). Every `/assets/*.js` (and
  `.mjs`) response also carries `Content-Security-Policy: default-src
  'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'`, the
  policy of a Worker started from it (browsers ignore it for classic
  scripts). The admin console's `index.html` gets the same policy as the
  webmail's.

- The build marks every place that needs the nonce with the literal text
  `__CSP_NONCE__` (Vite's `html.cspNonce`), including
  `<meta property="csp-nonce" nonce="__CSP_NONCE__">`. The server replaces
  every occurrence of `__CSP_NONCE__` in `index.html` with the nonce. The
  webmail reads it from that meta tag for its Emotion style cache.
- When the server has its own branding, `index.html` of both apps also gets
  `<meta name="rustpost-branding" content="{…}" />` before `</head>`
  ([docs/branding.md](branding.md)).
- `GET /api/branding/{slot}/{hash}`: a branding image, without a session.
- Other headers on every response: `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `Strict-Transport-Security: max-age=31536000`,
  `X-Robots-Tag: noindex, nofollow`.
- `GET /robots.txt` answers `User-agent: *` / `Disallow: /`: a mail server has
  nothing for a search engine. A `robots.txt` in the webmail build replaces it.
- Remote images in email are blocked by `img-src`. Loading them on request
  needs an image proxy, which is not in v1.

## Webmail v2: organize, compose and send

These extend v1. Everything above still holds unless a row here replaces it.

### Uploads

`POST /jmap/upload/{accountId}/` with the raw bytes as the body and the file's
media type as `Content-Type` (needs the CSRF header like every POST). Answers
201 with RFC 8620 §6.1 `{accountId, blobId, type, size}`. Limit: 50 MB per
upload (413 `request.invalid` beyond it). An upload that no email references
is deleted after 24 hours. Uploaded blob ids work in `Email/set` `create`
(attachments) and in `/jmap/download`.

### Mailboxes

**`Mailbox/set`**

- `create`: `name` (required, no `/`), `parentId` (null or an existing
  mailbox), `isSubscribed`. Sibling names must be unique, else
  `invalidProperties`.
- `update`: `name`, `parentId` (rename and move), `isSubscribed`.
- `destroy`, with `onDestroyRemoveEmails` (default false). Without it, a
  mailbox holding email answers `mailboxHasEmail`; a mailbox with children
  answers `mailboxHasChild`. Emails left in no mailbox are destroyed.
- Mailboxes with a `role` cannot be renamed, moved or destroyed: `forbidden`.
  Their `isSubscribed` can still change.
- IMAP sees the same tree, with `/` as the hierarchy delimiter.
- Details: `isSubscribed` defaults to true (IMAP clients that list only
  subscribed folders would otherwise hide new ones). `parentId` may be
  `#<creation id>` of a mailbox created in the same call, in any order.
  `role` may be sent on create only as null; any other property, or an
  update of anything but `name`, `parentId` and `isSubscribed`, is
  `invalidProperties`. Names are 1 to 255 characters without `/` or control
  characters; a top-level name equal to `INBOX` in any case is taken.
  Errors: duplicate or bad `name` → `invalidProperties` (`name`); missing
  parent, or a move under itself → `invalidProperties` (`parentId`).
- On the server, a mailbox's name is its full path (`Work/2026`), which is
  its IMAP name; JMAP shows the last segment and `parentId`. Renames and
  moves rewrite the paths of all descendants at once.

`Mailbox/get` now fills `parentId` and `isSubscribed`, and `myRights`
reflects the rules above (`mayRename` and `mayDelete` are false for role
mailboxes). The session announces `mayCreateTopLevelMailbox: true` and no
`maxMailboxDepth`.

### Emails

**`Email/set` `update`** now also accepts:

- `mailboxIds`, as a whole object or as patches (`"mailboxIds/M3": true`,
  `"mailboxIds/M1": null`). This is how the webmail moves, archives and
  deletes: "Delete" moves to the `trash` role mailbox. An email must stay in
  at least one mailbox, else `invalidProperties`.
- Any keyword, not just the four system ones (RFC 8621 §4.1.1 syntax, max 30
  per email). `$junk`/`$notjunk` are ordinary keywords.
  Keywords are case-insensitive and come back lowercase. The limit of 30
  counts keywords other than `$seen`, `$answered`, `$flagged` and `$draft`;
  past it the answer is `tooManyKeywords`. An invalid keyword, an unknown
  mailbox or any other property is `invalidProperties`; patching and
  replacing the same property at once is `invalidPatch`.
- IMAP sees the same keywords as message flags. An email in several
  mailboxes is one email with one set of keywords: IMAP COPY adds a mailbox
  to it (a COPY into a mailbox that already holds it makes a new email).

**`Email/set` `destroy`** removes the email permanently from every mailbox.
The webmail uses it only inside the trash role mailbox, after confirmation.

**`Email/set` `create`** stores a new email, used for drafts. The webmail
sends an Email object with `mailboxIds` (the drafts mailbox), `keywords`
(`$draft`, `$seen`), `from`, `to`, `cc`, `bcc`, `replyTo`, `subject`,
`inReplyTo`, `references`, `textBody` and/or `htmlBody` with their content in
`bodyValues`, and `attachments` referencing uploaded `blobId`s (with `name`,
`type`, and `disposition` `attachment` or `inline` plus `cid`). The server
builds the MIME message (multipart/alternative when both bodies are given,
multipart/mixed or related for attachments), sets `Date` and a `Message-ID`,
and answers with `id`, `blobId`, `threadId`, `size`. A draft is updated by
creating the new version and destroying the old one in the same request.
`from` must be one of the user's own addresses, else `forbidden`.

### Identities and sending

**`Identity/get`** returns one identity per address of the user (primary
first): `id`, `name`, `email`, `replyTo`, `bcc`, `textSignature`,
`htmlSignature`, `mayDelete: false`.

**`Identity/set` `update`** changes `name`, `textSignature`,
`htmlSignature`. Create and destroy are `forbidden` (addresses come from the
admin).

**`EmailSubmission/set` `create`** sends a stored email (RFC 8621 §7):
`identityId`, `emailId`, optional `envelope` (default: identity's address and
every `to`/`cc`/`bcc` address). The `Bcc` header is removed from the copy that
leaves. Supports `onSuccessUpdateEmail` and `onSuccessDestroyEmail`, so the
webmail sends with one request:

```json
["EmailSubmission/set", {
  "accountId": "...",
  "create": { "s1": { "identityId": "I1", "emailId": "#d1" } },
  "onSuccessUpdateEmail": { "#s1": {
    "mailboxIds/<drafts id>": null, "mailboxIds/<sent id>": true,
    "keywords/$draft": null } }
}, "c2"]
```

Errors: `forbiddenFrom` (sender is not the user), `noRecipients`,
`tooManyRecipients` (over 100), `forbiddenToSend` (account may not send).
`EmailSubmission/get` returns `id`, `identityId`, `emailId`, `envelope`,
`sendAt`, `undoStatus: "final"` and `deliveryStatus` per recipient. Capability
`urn:ietf:params:jmap:submission` is now advertised (with
`maxDelayedSend: 0`), and `Identity/*` and `EmailSubmission/*` require it in
`using`.

## Calendars

The webmail's calendar API (JMAP for Calendars with JSCalendar 2.0
events, principals, free/busy and invitations in mail) is specified in
[docs/calendar.md](calendar.md), section 5. Everything above still holds
for it: cookie session, CSRF header, opaque ids, method errors as JMAP
errors. Calendar methods need `urn:ietf:params:jmap:calendars` in `using`,
`Principal/*` needs `urn:ietf:params:jmap:principals`, and `FreeBusy/get`
and `CalendarInvite/*` need `https://rustpost.org/ns/jmap/calendars`.


## Contacts

The webmail's contacts API (a subset of JMAP for Contacts, RFC 9610, with
JSContact cards, RFC 9553; the shared `dir-<org>` directory account; and
RustPost's methods for recipient suggestions, group expansion, `.vcf`
import, the letter index and key lookup) is specified in
[docs/contacts.md](contacts.md), section 5. Everything above still holds
for it: cookie session, CSRF header, opaque ids, method errors as JMAP
errors. `AddressBook/*`, `ContactCard/*` need `urn:ietf:params:jmap:contacts`
in `using`; `Recipient/*`, `ContactGroup/expand`, `ContactCard/import`,
`ContactIndex/get` and `ContactKey/get` need
`https://rustpost.org/ns/jmap/contacts`. `Principal/*` is available whenever
calendars or contacts are enabled. Downloads and uploads accept the id of a
shared account (and downloads the directory account's) as section 5.8 says.

## Encryption

OpenPGP and S/MIME in the webmail are specified in
[docs/crypto.md](crypto.md), section 5. The browser does all cryptography;
the server stores keys, looks recipients' keys up and passes protected
messages through untouched. In short:

- **`Email/import`** (RFC 8621 §4.8, needs `urn:ietf:params:jmap:mail`)
  stores an uploaded message byte for byte: `emails: { creationId: {
  blobId, mailboxIds, keywords, receivedAt? } }`, where `blobId` is an
  upload (`U…`) of the account. The webmail sends signed and encrypted mail
  by uploading the finished message, importing it into Drafts and
  submitting it with `EmailSubmission/set` (explicit `envelope` when the
  stored message has a `Bcc` field), never through `Email/set` `create`.
- **`Email/get` `security`** (needs `https://rustpost.org/ns/jmap/crypto`
  in `using` as well): `"pgp-encrypted"`, `"pgp-signed"`,
  `"pgp-inline-encrypted"`, `"pgp-inline-signed"`, `"smime-encrypted"`,
  `"smime-signed"`, `"smime-signed-opaque"` or `null`. For everyone,
  encrypted messages have an empty `preview` and `hasAttachment: false`,
  and signature parts are not attachments.
- **`CryptoKey`, `PeerKey`, `KeyLookup`, `CryptoSettings`, `CryptoPki`,
  `CryptoTrust`**, under the capability
  `https://rustpost.org/ns/jmap/crypto`, which the session announces when
  encryption is enabled on the server.

## Mail filters

Server-side filters (JMAP for Sieve Scripts, RFC 9661), out of office
(`VacationResponse`, RFC 8621 §8) and running a rule on a folder
(`SieveRun`) are specified in [docs/sieve.md](sieve.md), section 5, with
`header:List-Id:asText` in `Email/get` (section 5.5). Everything above
still holds for them. `SieveScript/*` needs `urn:ietf:params:jmap:sieve`
in `using`, `VacationResponse/*` needs
`urn:ietf:params:jmap:vacationresponse`, and `SieveRun/*` and the extra
script and vacation properties need `https://rustpost.org/ns/jmap/sieve`.
Script content is uploaded and downloaded as a blob: ids `F<n>` (script),
`H<n>-<modseq>` (its content), `R<n>` (run), `singleton` (out of office).

## Spam preferences

`GET /api/spam/preferences` and `PUT /api/spam/preferences` read and save
the signed-in user's content filter preferences (docs/spam-engine.md 6):

```json
{ "sensitivity": "normal",   // low | normal | high: moves the Junk threshold by +2, 0, -1.5
  "quarantine": true,        // false: messages that would be quarantined go to Junk instead
  "accountId": "0193…" }     // read-only: whose preferences these are
```

A domain policy may forbid preferences (`allowUserPreferences: false`);
they are then saved but not used. A preference never makes a message be
refused. A PUT may carry the `accountId` the page was loaded for; if it is
not the signed-in account (another sign-in replaced the session), the
answer is 409 `preferences.account_changed` and nothing is saved. 400
`request.invalid` for anything else.

## Blocked attachments

The server refuses mail with attachments of blocked types, by domain
([docs/attachments.md](attachments.md)). The session tells the composer
the lists in force under the account capability
`https://rustpost.org/ns/jmap/attachments`, which has no methods:
`{ "policies": { "<domain>": { "blockedExtensions": [...],
"blockEncrypted": false } } }`, one entry for each domain the account has
an address in whose policy is enabled. It is a hint: a refused send is
`EmailSubmission/set` `notCreated` with `forbiddenToSend` and a
`description` such as `attachment type not allowed: factura.pdf.exe`,
which the composer shows.

## Mail quota

JMAP for Quotas (RFC 9425), as [docs/quota.md](quota.md) section 4
specifies. The session announces `urn:ietf:params:jmap:quota` with an
empty object, in `capabilities` and in the account's
`accountCapabilities`; `Quota/*` needs it in `using`.

- An account with a limit has one `Quota`: `id` `"mail"`, `resourceType`
  `"octets"`, `scope` `"account"`, `name` the account's login, `types`
  `["Email"]`, `used` and `hardLimit` in octets. An unlimited account has
  none. A request that does not also use `urn:ietf:params:jmap:mail` sees
  none either (the only type is `Email`).
- **`Quota/get`**: RFC 8620 §5.1 (`ids: null` is all, unknown ids are
  `notFound`, `properties`). `warnLimit`, `softLimit` and `description` are
  never set.
- **`Quota/changes`**: the object `created` when a limit is set,
  `destroyed` when it is removed, `updated` otherwise, with
  `updatedProperties` `["used"]` when only usage may have moved and `null`
  when the limit did. A state the server did not hand out is
  `cannotCalculateChanges`. After fetching the whole object again, use the
  `state` that `Quota/get` returned with it; after fetching only `used`,
  keep `newState`.
- **`Quota/query`**: filters `name` (contains, case-insensitive), `scope`,
  `resourceType` and `type`, with `AND`/`OR`/`NOT`; sorts by `name` and
  `used`; `position`, `anchor`, `anchorOffset`, `limit`, `calculateTotal`.
  `canCalculateChanges` is false and **`Quota/queryChanges`** answers
  `cannotCalculateChanges`.
- **`Email/set` `create`** and **`Email/import`**: an email that does not
  fit in the quota gets the SetError `overQuota` in `notCreated`; the other
  emails of the call are created or refused on their own.
- There is no JMAP push yet: a client polls `Quota/get` (or its `state`)
  as it does mail. The webmail does not show the quota yet.

## Connected apps (AI access)

Assistants reach a mailbox over the Model Context Protocol, signed in with
OAuth. The whole feature is specified in [docs/mcp.md](mcp.md); section 6
is the webmail's part.

`GET /oauth/authorize` is a page, not part of this API: the assistant opens
it in a browser that may not be signed in, so it needs no session and no
CSRF header and answers 200 with `index.html`; the page asks the user to
sign in when it has to. Everything above holds for the `/api/oauth/*`
endpoints: cookie session, CSRF header on `POST` and `DELETE`, problem
documents.

With `[mcp] enabled = false` none of them exists: the page and every
`/api/oauth/*` endpoint answer 404 `not_found` to any method, signed in or
not, where they would otherwise answer 401 or 405, and `Me.mcp` is false.
The CSRF check of the common rules still runs first on them, as on any
cookie path: a request other than `GET`, `HEAD` or `OPTIONS` gets 403
`csrf.missing_header` without the header and 403 `csrf.bad_origin` with a
foreign `Origin`, before the 404.

Every answer for the page and for any path below `/oauth/` or `/mcp/`
carries `Cache-Control: no-store`, like the API's: the 404 while MCP is off
too, so that no cache goes on answering it once MCP is turned on.

The page is exactly `/oauth/authorize`. Any other path below `/oauth/` or
`/mcp/` that is not one of the server's public endpoints (docs/mcp.md 3),
such as `/oauth/authorize/` with a trailing slash or `/oauth/token/`, is 404
`not_found` whether MCP is on or off, never the webmail's `index.html`.
That 404 answers every method and comes before the CSRF check, the one
exception to the common rules: those paths are where assistants, which hold
no cookie, mistype an endpoint.

| Request | Meaning |
|---|---|
| `GET /oauth/authorize?...` | Not an API, and no session needed: the webmail's own page (`index.html`), which shows the consent screen for the authorization request in its query |
| `POST /api/oauth/authorize/check` `{"request": {...}}` | Validates the authorization request of the page's URL. 200 with the client, scopes and resource to show, or 200 `{"redirect": "..."}` for an error the client must hear about |
| `POST /api/oauth/authorize/decide` `{"request": {...}, "accountId": "...", "approve": true, "scopes": [...]}` | Records the decision for the account the page showed (`Me.accountId`). 200 `{"redirect": "..."}`: where the page navigates next |
| `GET /api/oauth/grants` | The user's connected apps: `{"accountId": "...", "grants": [...]}`, with the account the list belongs to (the session's, as `Me.accountId`) |
| `DELETE /api/oauth/grants/{id}?accountId=...` | Disconnects one of the account whose list the page showed (`Me.accountId`). 204, also when it was already gone. `&removeNotes=true&clientId=...` (the grant's `client.id`) also takes that app's notes out of the notes folder (docs/virtual-folders.md) |
| `DELETE /api/oauth/notes?accountId=...&clientId=...` | Takes the notes of a client listed in `noteAuthors` (no grant left) out of the notes folder. 204 |

Extra codes: `oauth.invalid_client`, `oauth.invalid_redirect_uri` and
`oauth.client_unreachable` (400: the page shows the error and offers no way
on), `auth.rate_limited` (429 with `Retry-After`) when the account made
the server look clients up too often, and `oauth.account_changed` (409) when
the `accountId` of a decision or of a `DELETE` is not the signed-in
account's: another tab signed in as someone else, so nothing was recorded
or removed. A decision without `accountId`, or with one that is not a
string, is 400 `request.invalid`, and so is a `DELETE` without it or with an
empty one.

The other endpoints of that document (`/mcp`, `/oauth/register`,
`/oauth/token`, `/oauth/revoke` and the two `/.well-known/oauth-*`
documents) are for assistants, not for the webmail: they take no cookie and
no CSRF header, and a bearer token in turn means nothing to the endpoints
of this document.
