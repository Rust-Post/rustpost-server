# Built-in certificates (ACME)

The server gets and renews its own TLS certificate from an ACME
certificate authority (RFC 8555), Let's Encrypt by default, and the
administrator manages it from the admin console or the setup wizard. No
certbot, no cron job, no restart after a renewal. Plan milestone M5.

The code will be in `crates/rp-acme` (the controller and its model test,
no real I/O), `crates/rp-net` (the certificate store every listener reads,
and the TLS-ALPN-01 answer), `crates/rp-store-postgres` (migration 0023)
and `crates/rp-admin-api` (the console's routes).

Sources (no other mail server's source code was read): RFC 8555 (ACME),
RFC 8737 (TLS-ALPN-01), RFC 9773 (ACME Renewal Information, ARI),
RFC 7672 and RFC 7671 (DANE), Let's Encrypt's published rate limits and
the documentation of the `instant-acme` crate.

---

## 1. What changes for the administrator

Today the `[tls]` section names a certificate file and a key file, read
once at startup. With this design the server's certificate has one of
four sources:

| Source | Where it lives | Renewal | Managed from |
|---|---|---|---|
| `acme` | the database | automatic | console, wizard |
| `uploaded` | the database | by hand (upload again) | console |
| `files` | `[tls] cert` and `key` in the file, as today | outside RustPost (certbot) | the file |
| `selfSigned` | the database | a new one a year | console, wizard |

`files` keeps working exactly as today, so existing installs (the EC2
test server among them) change nothing until the administrator moves to
`acme`. When `[tls]` names files, the console shows the certificate but
does not let anyone change it, and says that the configuration file
manages it.

When `[tls]` does not name files, the database holds the choice. A new
install that picks ACME in the wizard writes `[tls] managed = true` (and
no paths) to the file: that is the bootstrap value that tells the server
to serve TLS at all, and everything else is in the database (plan,
scaling contract 4).

To move an existing install from files to ACME without serving anything
else in between:

1. `rustpost tls import --cert <file> --key <file>` (the files `[tls]`
   names now) stores the pair in the database as the `uploaded`
   certificate, with the checks of an upload (section 11); its key
   becomes the current key.
2. Replace `cert` and `key` with `managed = true`, and restart. The
   server serves the imported certificate: clients keep trusting it, and
   `3 1 1` TLSA records keep matching its key.
3. Choose the authority in the console. The first ACME order keeps the
   current key whatever its type (rule 10), so the TLSA records still
   match after it. The key type of the ACME settings (P-256 or RSA 2048)
   is the type of the next key staged; an imported P-384 or RSA
   3072/4096 key is kept until then.

The import asks for `--confirm-key-change` when secure TLSA records are
published and none names the imported key, as an upload does.

Without the import, the server serves a self-signed certificate until
the first ACME certificate arrives (section 5.3), which DANE senders and
other clients do not accept. `[tls] acme_roots = "<PEM file>"` trusts other roots for
the authority's HTTPS than the web PKI (a private authority; Pebble in
`interop/acme.py`). The preflight of section 4 asks the `[outbound]`
name servers when they are set.

---

## 2. Rules

These are the rules the component keeps. The model test (section 10)
checks every one after every step.

1. **Something valid is always served.** Once the server serves a
   certificate, it replaces it only with one whose chain parses, whose
   key matches, that names the hostname, and that is valid at that
   moment. A failed order never removes or damages what is served.
2. **Older is never newer.** A node never replaces the certificate it
   serves with one whose generation number is lower. Two nodes that
   read the store at different times converge on the highest generation.
3. **One issuer.** At most one node runs an order at a time, holding the
   `acme` job lease. A node that lost the lease, or whose lease it cannot
   confirm, sends no further request for that order and installs nothing.
4. **Stale work is dropped.** Every change to the ACME settings (names,
   authority, key type, account) starts a new epoch. An order started
   in an older epoch is not finalized and its certificate is not
   installed. The epoch is checked after every `await`.
5. **The challenge certificate only answers the challenge.** It is
   served only on a handshake whose ALPN list is exactly `acme-tls/1`
   (RFC 8737, section 3), for a name that has a pending challenge right
   now. Nothing else is ever done on such a connection.
6. **Challenges do not outlive their order.** A challenge answer is
   withdrawn once its authorization is final (valid or invalid), once its
   order ends, or once its epoch is stale, whichever comes first.
7. **The authority is not hammered.** Failures back off, and the backoff
   is in the database, so a crash loop or a restart does not reset it.
   The limits in section 7 hold across restarts.
8. **An answer is not a hint.** Only the authority's answer about this
   order changes the order's state. A timeout, a dropped connection, or an
   error about something else (the ARI lookup, the directory) is a reason
   to ask again later, never a verdict on the order or the certificate.
9. **Every request ends.** Each request to the authority has a time
   limit, and a whole order has a deadline; an order past its deadline is
   abandoned, and its URL is kept so a later attempt can resume it while
   the authority still has it.
10. **The key changes only when asked.** Renewals keep the certificate's
    key (so a `3 1 1` TLSA record keeps matching, docs/dane.md 5). A new
    key is served only after the administrator staged it, saw its TLSA
    record, and confirmed the switch (section 6).
11. **Renewal starts in time.** A certificate gets its first renewal
    attempt no later than when a third of its lifetime is left, or
    earlier when the authority's renewal window (ARI) says so.

---

## 3. Challenges

### 3.1 TLS-ALPN-01, the default

The authority opens a TLS connection to port 443 of the name, offering
only the ALPN protocol `acme-tls/1`, and expects a self-signed
certificate for that name carrying the `acmeIdentifier` extension with
the SHA-256 of the key authorization (RFC 8737).

It needs nothing beyond what RustPost already listens on: the HTTP
listener is the one published on 443 (Docker maps `443:1443`). It does
not need port 80, and it does not work behind a proxy that terminates
TLS in front of RustPost; section 9 says what to do then.

The HTTP listener reads the ClientHello before it picks a configuration
(`tokio_rustls::LazyConfigAcceptor`). When the ALPN list is exactly
`acme-tls/1`, it looks the SNI name up in the pending challenges (memory
first, then the database, so any node can answer once clusters exist),
completes the handshake with the challenge certificate, and closes. Any
other handshake gets the normal configuration. The mail listeners never
answer challenges.

An `acme-tls/1` handshake without a server name, or for a name with no
pending challenge, is aborted: it gets no certificate at all. When
several answers are pending for one name, the one published last is
served. The challenge certificate is made at the handshake (a new P-256
key each time), names only the SNI name, and is never cached. The
database lookup has a time limit of 5 seconds, and the listener's
handshake timeout (10 seconds) covers the whole handshake.

### 3.2 HTTP-01, when port 80 is published

`[http] acme_listen = "[::]:1080"` adds a plain HTTP listener that only
serves `/.well-known/acme-challenge/<token>` and redirects every other
path to `https://<hostname>/`. A `GET` or `HEAD` of a pending token
answers its key authorization as `text/plain`; an unknown or malformed
token (anything but base64url) is a 404; every other request, a `POST`
to a token's path included, gets the 301. With it, the administrator may choose
HTTP-01 in the console, which also works behind a proxy that passes
port 80 through. Off by default: no new port is opened by an upgrade.
The listener speaks HTTP/1.1 only (no h2c), gives a client 10 seconds
for its request headers and closes every connection after 30 seconds
whatever it does, so idle clients cannot hold its connection slots (an
authority asks once and goes). When every connection slot is taken, one
connection is closed to admit the new one: the oldest of the address
(an IPv4 address, or the /64 of an IPv6 one) that holds the most
connections, the oldest overall on a tie. A client that floods the
listener only pushes out its own connections, so an authority's
validator from another address is not closed while the flooder holds
more; and nothing is refused by address, so validators behind the same
proxy, NAT or Docker port mapping as a busy client (section 9) get in
too.

### 3.3 DNS-01, later

DNS-01 needs a DNS provider's API (Route 53, Cloudflare, RFC 2136). It is
the only way to get a wildcard certificate and to issue before the DNS
points at the server. Not in this milestone; the controller takes the
challenge kind as data, so adding it is a new `Responder`, not a new
flow.

---

## 4. Names

The certificate always names `hostname`. For each hosted domain the
console offers, ticked when the DNS already points at this server:

- `autoconfig.<domain>` and `autodiscover.<domain>` (docs/autoconfig.md:
  clients that follow these names need them on the certificate),
- `mta-sts.<domain>` (for when the domain publishes an MTA-STS policy),
- `openpgpkey.<domain>` (WKD, docs/crypto.md 4.2).

One certificate holds every name, and an order may hold at most 100
(Let's Encrypt's limit): the hostname and up to 99 optional names. The
console cannot tick more: `PUT /api/admin/tls/acme` refuses more than 99
with `names.too_many` (section 11), so a server with more than 24 hosted
domains picks which of their names go on the certificate rather than
getting a second certificate. The listeners serve it whatever the SNI
says, as today.

**Preflight.** Before an order, each optional name is resolved. A name
whose addresses (after CNAMEs) are not the addresses of `hostname` is
left out of the order and reported as `dns.elsewhere`; a name that does
not resolve is reported as `dns.missing`. The hostname is never left out:
if it does not resolve, nothing is ordered (`dns.hostname`). This keeps
one forgotten CNAME from failing the whole certificate.

**A name that fails validation.** The order fails as a whole. The next
attempt leaves out every optional name whose authorization was
`invalid`, marks it `validation.failed` with the authority's detail, and
puts it back only when the administrator asks ("Renew now" or a change
of the settings) or a day later. A failing hostname fails the order, and
the backoff of section 7 applies.

**A name the authority refuses.** A problem about the order whose
subproblems name identifiers (`rejectedIdentifier`, `caa`,
`unsupportedIdentifier`, ...), to `newOrder` or to `finalize`, leaves out
the optional names it names, as `identifier.refused` with the
authority's detail, for a day; the hostname alone is then still issued.
A problem naming the hostname, or naming no identifier, fails the order
as a whole.

A name left out for its DNS (`dns.elsewhere`, `dns.missing`) is looked
up again a day later. A lookup that fails (no answer, a time-out) is not
a verdict (rule 8): the name stays when the served certificate already
has it, and is otherwise left out for an hour as `dns.failed`.

---

## 5. Lifecycle

### 5.1 The controller

`rp_acme::Controller` holds the state and makes every decision. It has no
UI and no real I/O: it gets the authority, the store, the clock, the
resolver and the challenge responder as traits. The node runs it in one
task; the console only writes settings and reads status.

```
Idle ──due──▶ Leasing ──lease──▶ Ordering ──▶ Authorizing ──▶ Finalizing ──▶ Downloading ──▶ Installing ──▶ Idle
  ▲             │ no lease          │ any failure, stale epoch or lost lease
  └─────────────┴───────────────────┴──────────────▶ Backoff ──due──▶ Idle
```

- **Due** means: no ACME certificate yet (none, the placeholder, or an
  upload before the switch back to ACME); or the renewal time of section
  5.2 has come; or the names (after the preflight of section 4) or the
  authority changed; or the key was switched (section 6); or the
  administrator pressed "Renew now" (still subject to section 7). The key
  type in the settings is the type of the keys the server makes (the
  first key, staged keys); changing it does not replace the current key
  (rule 10).
- **"Renew now"** stays pending until an ACME certificate installed after
  the press answers it, also one an attempt already under way installs;
  the controller then clears it. A failed attempt does not drop it: the
  next attempt comes after the backoff. It puts back every name left out
  (failed validation, refused, its DNS: the administrator may just have
  fixed it) once per press, so a name that keeps failing is left out
  again and does not block the renewal.
- **The phase** the console shows follows the controller: when nothing
  is due and nothing waits any more, the stored phase is `idle`, not the
  `backoff` of an earlier failure.
- **A node that lost the lease** (a stopped process that wakes up)
  withdraws its answers from memory only: the next holder may have
  published the same token again for the same order. The controller
  removes a stored answer with `withdraw_challenge`, which checks the
  lease in the delete's transaction with a guard of the moment each
  delete is sent, so a lease lost between the controller's last look and
  the delete removes nothing. It sends and waits on no delete past its
  lease (the store would refuse it then) or the attempt's deadline (the
  rows expire then): a delete can wait on the lease row. Its rows expire with
  its attempt's deadline (so do those of a process that crashed, when
  the next one resumes its order); the store leaves rows of older epochs and
  expired ones out of every answer, and purging them is the store's
  housekeeping (`purge_challenges`), not the controller's.
- **A lost write after an install** (the install committed, the write of
  the state did not) is repaired by the next step: the controller takes
  in an ACME certificate newer than the one its state knows, with the
  directory it wrote before the install.
- **Ordering** resumes the stored order URL when its epoch is current
  and its names are the ones wanted, in whatever state the authority
  reports: `pending` and `ready` go on, `processing` is polled, `valid`
  has its certificate downloaded (a finalize or a download whose answer
  was lost). A new order is created only when the stored one is
  `invalid` (expired included) or unknown to the authority.
- **Authorizing** publishes the answer for each pending authorization
  (store first, then memory), tells the authority it is ready, and polls
  with the authority's `Retry-After`, bounded by the attempt's deadline.
- **Finalizing** sends a CSR made with the stored certificate key
  (`Order::finalize_csr`), never a fresh key (rule 10).
- **Installing** writes the certificate, its chain and a new generation
  number in one transaction, only if the epoch and the lease still hold
  inside that transaction.

Every request to the authority comes right after a guarded write of the
controller state (`save_acme_state`), which checks the epoch and the
lease in one transaction and persists the counters first; nothing is
awaited between the two. A write that took more than 5 seconds proves
nothing (the request is not sent, the step ends), and the counters are
stamped 5 seconds ahead, so they are never earlier than the send. The lease lasts 5 minutes and is renewed when
less than half of it is left; a lease found expired counts as lost even
if a renewal would succeed, since another node may have held it in
between. Each request has 30 seconds and an attempt 30 minutes, and no
request leaves later than 5 seconds (the guarded write) before the
deadline. Polls of one URL (an order or an authorization) are at least
3 seconds apart, or later when the authority's latest answer about it
has a `Retry-After`. A problem document without a type (`about:blank`,
such as a 5xx with a JSON body) is a hint, not an answer (rule 8). Transient errors inside an
attempt (transport, timeout, `badNonce`, `serverInternal`) are retried
after 10, 20, 40, ... seconds, or later when the answer has a
`Retry-After`, until the attempt's deadline.

### 5.2 When to renew

When the directory offers `renewalInfo` (RFC 9773), the controller asks
for the window of the served certificate, picks a random time inside it,
and asks again when the authority's `Retry-After` says. A failed ARI
lookup changes nothing (rule 8); the fallback below still applies.

Without ARI, or as a floor: renewal is due when a third of the lifetime
is left (30 days of a 90-day certificate, 15 of a 45-day one, 2 of a
6-day one), made earlier by a random delay of up to 1 % of the lifetime
so that servers do not renew at the same minute (earlier, so that rule
11 holds). The ARI time never moves the renewal past this floor. The
random delays (here, in the ARI window and in the backoff) come from a
hash of the hostname and the certificate, so a restart picks the same
time again. A renewal order names the
certificate it replaces (`replaces`, RFC 9773 section 5) when the
directory supports it, once per certificate: an authority refuses
`replaces` for a certificate another order already replaces
(`alreadyReplaced`), also an order that was abandoned (a new epoch, a
chain refused, an install that did not happen). The state records the
generation `replaces` was sent for; an `alreadyReplaced` answer anyway
is followed at once by the same order without `replaces`. (RFC 9773
allows `replaces` again once the replacing order went invalid; the
controller does not use that: the order without it is issued the same.)

### 5.3 Serving a new certificate

Every listener (SMTP STARTTLS, submission, IMAP, ManageSieve, HTTP)
reads the certificate through one `rp_net::CertStore`, a
`rustls::server::ResolvesServerCert` that holds the current
`CertifiedKey` behind an atomic pointer. Installing a certificate swaps
the pointer; handshakes that start afterwards get the new certificate,
and connections already open keep theirs.

A node learns about a new generation from a notice on the bus and, as a
backstop, by reading the generation from the database every minute. It
swaps only to a higher generation (rule 2) and only after the checks of
rule 1. The other places that read the certificate today (the autoconfig
names, the admin DNS checks, the WKD check, the DANE check) read the
`CertStore` instead of the file.

`CertStore::install(generation, chain, key)` refuses a generation that is
not higher than the served one, a key that is not the certificate's, a
certificate outside its validity at that moment (both bounds included),
one that does not name the hostname, and a chain with a certificate that
does not parse; it leaves the served certificate as it was. The listeners
resume no TLS session (no session cache, no tickets): a resumed handshake
skips the certificate, so a client could stay on a replaced one for as
long as its session lasts. With
`[tls]` naming files, the store is built once at startup from them, with
generation 0, and taken as `rustls` took it before (an expired file still
starts the server). The DANE check still reads the file again for the
next key (docs/dane.md 5).

Until the first ACME certificate arrives, the store serves a self-signed
certificate for the hostname, made once and kept in the database, so the
server starts and the console works. The overview shows "Waiting for
the first certificate". `rp_acme::ensure_placeholder` makes it (and the
current key, if there is none) when no certificate exists at all; it
installs with `install_placeholder` (source `selfSigned`), which checks
again under the lock that numbers generations and installs nothing when
a certificate exists, so an upload of another node at the same moment
is never numbered below the placeholder. It does not change the
settings' source or epoch.

---

## 6. Keys and DANE

The certificate key is made once (ECDSA P-256 by default; RSA 2048 when
the administrator picks it for old senders) and kept across renewals.
`3 1 1` TLSA records name the key, so they keep matching (docs/dane.md
section 5).

Changing the key is a staged action in the console, the same procedure
as docs/dane.md section 5, done by the server:

1. **Stage.** The server looks up the hostname's TLSA RRset, then makes
   the next key and stores it unused together with that RRset's TTL, in
   one write: the key, and so its record, cannot be seen before the TTL
   is known. When the lookup fails, nothing is staged
   (`tls.dns_failed`). The DNS page shows its TLSA record as
   `dane.next_key`.
2. **Wait.** Once a secure lookup finds the new record, the console
   offers the switch after the longest of these has passed since it was
   first seen: the record's TTL now, the RRset's TTL when the key was
   staged, and 24 hours. A cache may still hold the RRset from before
   the new record was added, under the TTL it had then, which a TTL
   lowered for the change does not show; the 24 hours also cover a key
   staged before its RRset existed. Sightings are ordered by when their
   lookups answered: a lookup that finds the record gone is kept as the
   key's latest absence and forgets every sighting made before it (when
   the record comes back, the wait starts again), never one made after
   it; a sighting dated at or before the latest absence is refused,
   however late it is written; and of two sightings at once the first
   stored counts. The switch commits only with the sighting its
   wait was decided on, so a sighting renewed while it ran makes it too
   early.
3. **Switch.** The next renewal (requested in the same transaction as the
   switch) uses the staged key.
   The old record stays in use until the served certificate carries the
   new key: a renewal can fail or wait in backoff for longer than any
   TTL. What the API can tell is what the node that answers serves: its
   DNS page lists the old record as `dane.in_use` and the status shows a
   newer certificate it does not serve yet as `pendingGeneration`, both
   about that node's listener only. Every node loads a new certificate
   when it is told, and by itself within a minute, unless it refuses it.
   Before removing the old record, check that every node serves the new
   certificate (each node's status, or a TLS client against each), and
   then wait for the old record's TTL. Every
   key a future certificate may carry that is not served yet (the
   switched key, and a key staged after it) is listed as
   `dane.next_key`.

The switch and the drop of a staged key name the key by its TLSA record,
as the console showed it; when another key is staged by then, nothing
changes (`tls.key_changed`).

A key change also happens without DANE (no TLSA published): then the
console skips the wait. A key is staged and switched only while the
source is ACME, as the database says when the change is written: an
upload that comes in meanwhile makes the switch answer `tls.not_acme`.

An uploaded (or imported) certificate brings its own key, which may be
ECDSA P-256 or P-384, or RSA 2048, 3072 or 4096 (counted in the
modulus's significant bits: a 3071-bit key is none of them). The published records
decide whether to ask: when secure TLSA records are published and none
accepts the new chain as a DANE sender checks it (`rp_dane`'s own
check: any usable association, `3 1 2` included, and a `2 x x` record
only when the certificate chains to the one it names), or that cannot
be told, the console asks before the upload replaces the certificate;
when one accepts it, it does not, whatever was stored before. A
certificate with the key of the one it replaces (certbot `--reuse-key`)
is checked the same way: a `3 1 1` record accepts it, but a `3 0 1` or
`2 x x` record names a certificate, not the key. The upload is stored
only if the certificate is still valid at a time read once its write
holds its locks, and it drops a staged key whichever key it brings.

---

## 7. Limits and backoff

Let's Encrypt's limits (as published in 2026) that matter here are 5
failed validations per name per account per hour, 300 new orders per
account per 3 hours, 50 certificates per registered domain per week, and
5 certificates for the same set of names per week. The controller stays
well inside them:

- After a failed order: wait 5 minutes, then 30 minutes, 2 hours, 6
  hours, and 12 hours from then on, each with up to 10 % random jitter.
  When the served certificate expires in less than 3 days, the wait is
  capped at 1 hour: also a wait set earlier, written or held in memory,
  and the controller looks again at the first second of those 3 days
  rather than sleep through it (at once, when they began while it was
  writing the wait). A `rateLimited` wait and the counts
  below are not cut.
- At most 3 orders per hour and 10 per day, whatever the reason,
  "Renew now" included. The console says when the next one is allowed.
- At most 4 certificates for the same set of names in 7 days. An order
  whose `finalize` was already counted (a download that ran out of time)
  is resumed without waiting for this count: it costs no new issuance.
- A `rateLimited` problem from the authority, to any request but the ARI
  lookup (opening the account included), sets the next attempt to its
  `Retry-After` (or 1 hour without one, and a week at most), and does not
  count as a failure of the names. The wait belongs to the directory that
  answered: another directory is not held back by it, and the wait is
  still there when the settings name that directory again (the state
  keeps the waits of a few directories until they end).
- Every attempt that ends without a certificate backs off this way: an
  order the authority answered as invalid (an authorization or the
  order), a `finalize` it refused, a chain that fails the checks of rule
  1, an attempt that ran out of time (rule 9; its order URL is kept), but
  also an authority, an account or a DNS that could not be reached or
  refused, and a store that failed in the middle of the work (the
  authority may have acted: an account made, a certificate issued).
  Backing off is not a verdict on the order (rule 8): the order URL is
  dropped only for the authority's answer. The authority's problem is
  kept in `lastError` (`store.failed` for the store, `acme.limit` when the
  counters hold the next order back).
- An account the authority made but the store could not keep stays in
  memory and is stored again: the controller does not make another
  account.
- While the controller waits, `nextAttempt` holds the time it waits for
  (backoff, `rateLimited`, the counters), so the console shows it and a
  restart keeps it.
- A new epoch (the administrator changed the settings) starts the failure
  backoff over and puts back the names that were left out; the counters
  and a `rateLimited` wait stay. The controller also keeps the latest
  waits in memory (the backoff by epoch and served certificate, the
  `rateLimited` wait by directory) and puts them in every state it
  writes, so a failed write does not shorten them; an install, by any
  node, ends the backoff. A new failure never moves a written wait
  earlier.
- A stored state the controller cannot fully read (a field of a newer
  version, after a rollback) keeps every field it can read, the counters
  among them; only the unreadable ones take their defaults.

The counters and the next allowed time are in the database (rule 7).

---

## 8. Data

Migration 0023 (`crates/rp-store-postgres/migrations/0023_tls.sql`). One
row per server for now; the key leaves room for a certificate per name set
later. Times are Unix seconds, as in `job_lease`; the controller's state is
`rp_acme::AcmeState` as JSON.

```sql
-- The administrator's choice. One row; the guarded writes below lock it
-- to read the epoch (rule 2).
CREATE TABLE tls_settings (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    source TEXT NOT NULL,                  -- acme, uploaded, selfSigned
    epoch BIGINT NOT NULL,                 -- bumped by every change (rule 1)
    directory_url TEXT,
    contact TEXT,                          -- a mailto: URL
    eab_key_id TEXT,                       -- external account binding
    eab_hmac_key TEXT,
    challenge TEXT NOT NULL,               -- tls-alpn-01, http-01
    key_type TEXT NOT NULL,                -- ecdsa-p256, rsa-2048
    names TEXT[] NOT NULL,                 -- the optional names ticked
    renew_requested_at BIGINT,             -- "Renew now"
    updated_at BIGINT NOT NULL,
    CHECK ((eab_key_id IS NULL) = (eab_hmac_key IS NULL))
);

-- One account per directory; the first credentials stored win (rule 5).
CREATE TABLE acme_account (
    directory_url TEXT PRIMARY KEY,
    credentials TEXT NOT NULL,             -- instant-acme AccountCredentials
    created_at BIGINT NOT NULL
);

CREATE TABLE tls_key (
    id BIGSERIAL PRIMARY KEY,
    key_type TEXT NOT NULL,
    private_key BYTEA NOT NULL,            -- PKCS #8, DER
    state TEXT NOT NULL CHECK (state IN ('current', 'next', 'retired')),
    created_at BIGINT NOT NULL,
    first_seen_in_dns BIGINT
);
-- At most one current key and one next key (rule 4).
CREATE UNIQUE INDEX tls_key_state ON tls_key (state) WHERE state <> 'retired';

-- The generation is not a sequence: it is the highest one plus one, taken
-- while the settings row is locked, so generations grow in commit order
-- (rule 3). A sequence hands out numbers in start order, and an install
-- that started first but committed last would hide behind a later one.
CREATE TABLE tls_certificate (
    generation BIGINT PRIMARY KEY,
    source TEXT NOT NULL,
    key_id BIGINT NOT NULL REFERENCES tls_key (id),
    chain_pem TEXT NOT NULL,
    names TEXT[] NOT NULL,
    not_before BIGINT NOT NULL,
    not_after BIGINT NOT NULL,
    installed_at BIGINT NOT NULL
);

-- The controller's state, `rp_acme::AcmeState` as JSON.
CREATE TABLE acme_state (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    epoch BIGINT NOT NULL,                 -- the guard's epoch when written
    state JSONB NOT NULL,
    updated_at BIGINT NOT NULL
);

CREATE TABLE acme_challenge (
    name TEXT NOT NULL,
    kind TEXT NOT NULL,                    -- tls-alpn-01, http-01
    token TEXT NOT NULL,
    key_auth TEXT NOT NULL,
    epoch BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (name, kind, token)
);
CREATE INDEX acme_challenge_token ON acme_challenge (token, kind);
```

Private keys are stored like DKIM keys today: in PostgreSQL, not
encrypted. Scaling contract 4 asks for encryption at rest of
configuration and ACME data; that is one change for every secret the
database holds (DKIM, ACME, TLS keys) and is left to its own piece of
work rather than done here for ACME alone.

---

## 9. Behind a proxy, and other cases

- **A proxy that terminates TLS on 443** (a load balancer, a CDN): the
  authority reaches the proxy, not RustPost, so TLS-ALPN-01 fails. Use
  HTTP-01 with port 80 passed through, or keep `files` with a
  certificate the proxy side provides.
- **A proxy that passes TCP through** (HAProxy in TCP mode, the AWS
  network load balancer): TLS-ALPN-01 works.
- **Several nodes** (scaling stage S2): one node orders (the lease); the
  challenge answer is in the database, so whichever node the authority
  reaches answers it; every node picks up the certificate by generation.
- **A private CA** (step-ca, Pebble): any ACME directory URL works; a
  custom root for the directory's HTTPS is a later option.
- **External account binding** (ZeroSSL, Google Trust Services): the
  console takes the EAB key id and HMAC key when the directory requires
  them.

---

## 10. Tests

**Model test** (`crates/rp-acme/tests/model.rs`). A fake authority,
fake clock, fake resolver, fake store and fake responder, driven by a
seeded random number generator, run one or two controllers (two nodes)
against them. The fake authority:

- answers in any order, late, or not at all; loses a request before or
  after it acted (an order created, a challenge accepted, a certificate
  issued, with the answer lost);
- reports `rateLimited` (to any request), `badNonce`, `serverInternal`
  (with and without `Retry-After`), `alreadyReplaced`, an `invalid`
  authorization for some names, an order that expires, an order that
  stays pending a while after its authorizations, and forgets orders a
  day after they expired;
- issues certificates whose lifetime is drawn (6, 45, 90 days), with and
  without ARI;
- checks the TLS-ALPN answer at the moment it validates, against what
  the responder serves then.

The driver interleaves settings changes, "Renew now", key staging,
restarts (the controller dropped mid-await and rebuilt from the store),
lease expiry and clock jumps. After every step it checks all eleven
rules, and on failure prints the seed and the trace. Nothing settles
the system before the checks. A request carries the epoch of when it was
sent; a side effect (a certificate issued, a challenge accepted) happens
when the fake authority acts, not when the answer arrives.

Store calls are transactions in the model; most complete at once, some
writes answer late (the clock moves on while they wait), and some fail
before or after they commit. Nodes are also paused (a stopped process),
the authority has outages, and orders expire early. A wait the
controller could only keep in memory is expected while that process
lives and holds the lease. Each seed ends with a calm tail: no more
problems, every name in the DNS, and within 8 days the nodes must serve
a valid ACME certificate for the current key and the configured names,
which the controller's state knows; then, where the directory has ARI,
the authority asks for an early renewal, and it must come within 8 days
too (liveness).
`ACME_MODEL_SEEDS` (300 by default), `ACME_MODEL_SEED` (one seed) and
`ACME_MODEL_STEPS` (1500 by default) set the run. Next to the model, one
direct test per case the model found drives a calm world through it.

**Proof that it bites.** Each guard in the controller is removed in turn
(the epoch checks, the lease checks, the generation check, the backoff
persistence, the challenge withdrawal, the key reuse) and the run must
fail. The count goes in the PR ("detects N of N seeded bugs").
`scripts/acme_seeded_bugs.py` seeds them one at a time and counts.

**Against a real authority.** An integration test runs Pebble (Let's
Encrypt's test authority, Docker image pinned by digest) and issues,
renews and swaps a certificate on a running server, checking with a TLS
client that every listener serves the new one without a restart. It
runs in CI next to imaptest.

**On the EC2.** Let's Encrypt's staging directory first, then
production, moving mail.rustpost.org from certbot (`files`) to `acme`.

---

## 11. Admin API and console

| Method and path | Does |
|---|---|
| `GET /api/admin/tls` | the source, the certificate this node's listener serves (names, issuer, validity, key type, TLSA `3 1 1` value, generation) and a newer one in the database not served yet, ACME status (state, next renewal, next allowed attempt, last error, names left out and why) |
| `PUT /api/admin/tls/acme` | `{directory, contact?, challenge, keyType, names, agreeTerms: true, eab?}`: switch to ACME or change it (new epoch) |
| `POST /api/admin/tls/acme/renew` | start an order now, within section 7 |
| `POST /api/admin/tls/preflight` | `{names}`: the DNS check of section 4, without ordering |
| `PUT /api/admin/tls/upload` | `{cert, key}` (PEM): checks rule 1, warns about DANE (section 6) |
| `POST /api/admin/tls/key/next` | stage the next key (section 6) |
| `POST /api/admin/tls/key/switch` | `{tlsa}`: switch to the staged key when allowed |
| `DELETE /api/admin/tls/key/next` | `{tlsa}`: drop the staged key |

`GET /api/admin/tls` answers (times RFC 3339, as elsewhere in the admin
API):

```jsonc
{
  "hostname": "mail.example.org",
  "source": "acme",                 // acme | uploaded | files | selfSigned | none
  "editable": true,                 // false when [tls] names files
  "httpChallengeAvailable": false,  // [http] acme_listen is set
  "certificate": {                  // what this node's listener serves; null when nothing is
    "generation": 7,                // null for files, or a certificate not from the database
    "names": ["mail.example.org", "autoconfig.example.org"],
    "issuer": "CN=E7, O=Let's Encrypt, C=US",
    "notBefore": "2026-12-01T00:00:00Z",
    "notAfter": "2027-03-01T00:00:00Z",
    "keyType": "ecdsa-p256",        // ecdsa-p256 | ecdsa-p384 | rsa-2048 | rsa-3072 | rsa-4096 | null
    "tlsa": "3 1 1 0f3a…",
    "selfSigned": false
  },
  "pendingGeneration": null,        // a newer generation in the database the listener does
                                    // not serve yet (loaded within a minute, or refused); or null
  "settingsEpoch": 3,               // the stored settings' epoch, null without any: what
                                    // PUT .../acme takes back as expectedEpoch
  "acme": {                         // null unless source is acme
    "directory": "https://acme-v02.api.letsencrypt.org/directory",
    "contact": "mailto:postmaster@example.org",   // or null
    "challenge": "tls-alpn-01",     // tls-alpn-01 | http-01
    "keyType": "ecdsa-p256",
    "names": ["autoconfig.example.org"],          // the optional names ticked
    "eab": false,                   // an EAB key is stored (never returned)
    "phase": "idle",                // idle | ordering | authorizing | finalizing | downloading | installing | backoff
    "renewAt": "2027-01-30T04:12:00Z",            // or null
    "nextAttempt": null,            // earliest next order (backoff, limits)
    "renewRequested": false,
    "lastError": {                  // or null
      "at": "2026-12-11T10:00:00Z", "code": "acme.validation",
      "detail": "Timeout during connect", "names": ["autoconfig.example.org"]
    },
    "leftOut": [
      { "name": "autodiscover.example.org", "reason": "dns.elsewhere", "detail": null, "until": null }
    ]
  },
  "keys": {
    "current": { "keyType": "ecdsa-p256", "tlsa": "3 1 1 0f3a…", "createdAt": "…" },   // or null
    "next": {                       // or null
      "keyType": "ecdsa-p256", "tlsa": "3 1 1 9b1c…", "createdAt": "…",
      "firstSeenInDns": null,       // when a secure lookup first found its TLSA record
      "switchAllowedAt": null       // null until it can be switched; past or now when allowed
    }
  },
  "candidates": [                   // optional names the console offers, per hosted domain
    { "domain": "example.org",
      "names": ["autoconfig.example.org", "autodiscover.example.org", "mta-sts.example.org", "openpgpkey.example.org"] }
  ]
}
```

`PUT /api/admin/tls/acme` takes `{ "directory": "<url>", "contact":
"<address or null>", "challenge": "tls-alpn-01", "keyType": "ecdsa-p256",
"names": [...], "agreeTerms": true, "eab": { "keyId": "…", "hmacKey": "…" } | null }`
and answers like `GET`. `POST /api/admin/tls/preflight` takes `{ "names":
[...] }` and answers `{ "results": [ { "name": "…", "status": "ok" |
"dns.elsewhere" | "dns.missing" | "dns.failed", "addresses": ["192.0.2.1"] } ],
"hostnameAddresses": ["192.0.2.1"] }`. `PUT /api/admin/tls/upload` takes
`{ "cert": "<PEM chain>", "key": "<PEM key>", "confirmKeyChange": false }`
and answers like `GET`; it refuses with `tls.dane_key_change` (409) when
secure TLSA records are published (or cannot be checked) and none names
the new key, and `confirmKeyChange` is false. `"eab": null` in `PUT
/api/admin/tls/acme` keeps the binding stored for the same directory at
the moment the settings are written, and settings already stored are no
change (no new epoch); `keyType` there is `ecdsa-p256` or `rsa-2048`.
A new ACME account's credentials are stored with the settings, in the
same transaction after the compare and set: a refused save stores none.
It also takes `"expectedEpoch": <n> | null`, the `settingsEpoch` the
console read (`null`: no settings): given, the settings are written only
if they are still those, compared in the transaction that writes, and
otherwise nothing is written and the answer is 409
`tls.settings_changed` (read them again). Without it, whatever is stored
is replaced (the command line, setup).
Staging a key and switching to it answer `tls.not_acme` when the source
is not ACME as the change is written. An upload is checked against the newest
certificate in the database and stored only if that is still the newest;
when another came in meanwhile, the checks (the DANE one included) run
again against it, at most three times, then `tls.changed` (409). Every
certificate of the chain must read as the listener reads it, or
`tls.invalid`. `POST /api/admin/tls/key/switch` and
`DELETE /api/admin/tls/key/next` take `{ "tlsa": "3 1 1 <hex>" }`, the
staged key's record as `keys.next.tlsa` shows it (spaces and case do not
matter); without it they answer 422 `request.invalid` with
`value.required` on `tlsa`, and when no key is staged or another one is,
409 `tls.key_changed` with nothing changed. The other `POST` and
`DELETE` routes answer like `GET`, and so do these. The answers of
changes show the certificate the listener served when the answer was
made: a certificate just stored is `pendingGeneration` until the node
loads it.

Server administrators only. Problem codes: `tls.managed_by_file` (409), `tls.dane_key_change`
(409), `tls.key_switch_early` (409), `tls.key_changed` (409, the staged
key is not the one named), `tls.changed` (409, other certificates kept
coming in during an upload), `tls.settings_changed` (409, `expectedEpoch`
is not the stored settings' epoch), `tls.not_acme` (409, "Renew now"
or a staged key when the source is not ACME),
`tls.invalid` (422, with the reason), `acme.rate_limited` (429 with
`Retry-After`), `acme.terms` (422), `acme.unreachable` (502, the
directory could not be read).

The console gets a "Certificates" page under server settings: the served
certificate, the source, the ACME form (authority: Let's Encrypt,
Let's Encrypt staging, or a URL; contact; names per domain with the
preflight result; challenge; key type), the status and its last error in
plain words, "Renew now" with the next allowed time, and the key
rotation steps. The overview warns about a certificate that needs a
person: for an ACME certificate, a warning once `renewAt` has passed (the
renewal is late) and an error when less than a tenth of its lifetime is
left, so short-lived certificates (45 days, or a private authority's 24
hours) raise nothing while renewal is on time; for any other source, a
warning from 21 days before expiry and an error from 7 days.

**Setup wizard.** The TLS step gets a third choice, "Get a certificate
from Let's Encrypt", with the contact address and the terms. "Check"
looks the host name up and reads the authority's directory (it does not
tell whether the address is this server's); a host name without an
address is a warning, not an error. Finishing writes the settings; the
server then orders the first certificate as it starts, serving the
self-signed one meanwhile (section 5.3). The wizard itself answers no
challenge, and trusts only the web PKI: a private authority is chosen
in the console after setup.

---

## 12. Work packages

| Lane | Branch | Content |
|---|---|---|
| A | `feature/acme-controller` | `rp-acme`: controller, traits, backoff, the model test and the seeded-bug check |
| B | `feature/acme-serving` | `rp-net::CertStore`, every listener on it, `LazyConfigAcceptor` and TLS-ALPN-01, the HTTP-01 listener, the readers of the certificate moved to the store |
| C | `feature/acme-admin` | migration 0023, the store, the instant-acme adapter, admin API, setup, Pebble test |
| D | web `feature/acme-console` | the Certificates page, the overview warning, the wizard choice |

A and B can start at once; C needs A's traits; D needs C's API shapes
(this section) and can start on mocks.
