# Web API contract (webmail v1)

This is what the webmail (`rustmail-web`) and the server agree on. Both sides
build against this document; change it first, then the code.

Everything is served from **one origin** over HTTPS. The browser never holds a
token: the server keeps the session and the browser holds an HttpOnly cookie
(the BFF pattern of RFC 10017).

## Common rules

- Every request that changes state (`POST`) must send the header
  `X-RustMail-Request: 1`, and a JSON body with `Content-Type: application/json`.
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

- Name `__Host-rm_session`, attributes `Path=/; HttpOnly; Secure;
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
{ "accountId": "0193...", "username": "ana@example.org", "displayName": "Ana" }
```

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
  default-src 'self'; script-src 'self' 'nonce-{n}'; style-src 'self' 'nonce-{n}';
  style-src-attr 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self';
  connect-src 'self'; frame-src 'self' blob:; object-src 'none'; base-uri 'none';
  frame-ancestors 'none'; form-action 'self'
  ```

- The build marks every place that needs the nonce with the literal text
  `__CSP_NONCE__` (Vite's `html.cspNonce`), including
  `<meta property="csp-nonce" nonce="__CSP_NONCE__">`. The server replaces
  every occurrence of `__CSP_NONCE__` in `index.html` with the nonce. The
  webmail reads it from that meta tag for its Emotion style cache.
- Other headers on every response: `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `Strict-Transport-Security: max-age=31536000`.
- Remote images in email are blocked by `img-src`. Loading them on request
  needs an image proxy, which is not in v1.
