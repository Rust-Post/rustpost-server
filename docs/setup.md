# First-run setup

A new server is configured in a browser instead of by editing TOML: when
`rustpost serve` finds no configuration file, it serves a setup wizard
over HTTPS, and when the wizard finishes it writes the file and carries on
as the mail server. The same questions can be answered with flags for
automation (`rustpost setup --non-interactive`). The code is in
`crates/rustpost/src/setup/` (`mod.rs`: answers, validation, checks and the
step that writes; `web.rs`: setup mode; `cli.rs`: the command) and, for the
page, `apps/admin/src/setup/` in the web repository.

Sources: RFC 9457 (problem documents), RFC 6750 (bearer tokens), RFC 6797
section 8.1 (HSTS and certificate errors). No other mail server's code was
read.

---

## 1. When setup runs

| Configuration file (`--config`, `RUSTPOST_CONFIG`) | `rustpost serve` | `rustpost setup` |
|---|---|---|
| missing | setup mode, then the server | the wizard (or the flags), then exit |
| has `[setup] done = false` | setup mode; the file's `hostname`, `[store] url`, `[tls]` and `[http] listen` / `admin_root` are offered as defaults | same |
| anything else | the server | refused: setup has run |

A file with `done = false` lets automation prepare part of the answers (or
the listen address) and leave the rest to a person. Every other command
(`domain add`, `dns`, `blobs migrate`, …) needs a finished file and says
how to get one when there is none.

## 2. Setup mode

Setup mode opens one listener, the HTTP one, and no mail port:

- **Address.** `--setup-listen` / `RUSTPOST_SETUP_LISTEN`, else the
  prepared file's `[http] listen`, else the layout's (section 6): `0.0.0.0:443`
  or, in the container image, `[::]:1443`.
- **Certificate.** A key pair and a self-signed certificate made at startup
  for `localhost` and the machine's name, valid 30 days, never written to
  disk. The browser warns about it; the log prints its SHA-256 fingerprint
  so the operator can compare it with what the browser shows before typing
  anything (the only defence against someone in the middle on a first
  visit, since nothing can vouch for the server yet).
- **Token.** 32 random bytes, base64url, printed in the log as part of the
  link `https://<host>:<port>/admin/setup#token=<token>`. Only its SHA-256
  is kept in memory. It is valid until setup finishes or the process
  stops; a restart prints a new one.
- **What it serves.** The admin console's build (`--admin-root` /
  `RUSTPOST_ADMIN_ROOT`, else the layout's directory when it exists), with
  the same CSP and headers as the running server, and `/api/setup/*`.
  `/` and `/admin/` redirect to `/admin/setup`. Without the console build
  only the API answers, and the log says to use the command line instead.

The log lines look like this:

```text
WARN rustpost::setup::web: RustPost is not set up yet. Open the setup wizard in a browser:
WARN rustpost::setup::web:     https://mail.example.org:443/admin/setup#token=cyQz8fWy…
WARN rustpost::setup::web: The page uses a temporary self-signed certificate. Before typing anything, check that the browser shows this SHA-256 fingerprint for it:
WARN rustpost::setup::web:     76:05:96:CD:2E:2C:…
WARN rustpost::setup::web: With Docker, use the host's address and the port published for 443. …
```

The token travels in the URL fragment, which browsers never send to a
server, so it does not reach access logs, proxies or a `Referer`. The page
moves it to `sessionStorage` (this tab only) and removes it from the
address bar.

## 3. The wizard's steps and API

Every request carries `Authorization: Bearer <token>`; answers are JSON,
errors are RFC 9457 problem documents shaped like the admin API's
(`code`, optional `detail` with the underlying error in English, and
`errors` of `{field, code}` for validation). Every answer has
`Cache-Control: no-store`.

| Step | Request | What the server does |
|---|---|---|
| — | `GET /api/setup/state` | the configuration path and whether it can be written, the layout, defaults, whether `PGPASSWORD` and S3 keys are in the environment, `acme: true` (the TLS step offers ACME), the minimum password length |
| 1. Database | `POST /database {url}` | connects, applies the migrations, counts domains and users already there |
| 2. Server | `POST /server {hostname, domain}` | validates and normalizes both names |
| 3. Storage | `POST /storage {backend: "fs", path}` or `{backend: "s3", bucket, region?, endpoint?, prefix?, forcePathStyle?, accessKeyId?, secretAccessKey?}` | builds the backend and runs the probe of docs/storage.md 3.2: write, read back, compare the hash, delete |
| 4. TLS | `POST /tls {hostname, tls: {mode: "files", cert, key} \| {mode: "selfSigned"} \| {mode: "acme", contact, agreeTerms, directory?}}` | files: loads the pair as the server will; reports the certificate's names, whether they cover the host name, and its expiry. ACME: checks that the host name resolves and that the directory (Let's Encrypt unless `directory` names another) can be read; reports the addresses (`addresses`, empty while the host name has none: setup may still finish, and the server keeps trying) and the authority's `termsOfService` |
| 5. Administrator | `POST /admin {domain, admin: {email, password, name?}}` | an address in the mail domain, a password of 10 to 1024 characters (the console's rule) |
| 6. Finish | `POST /finish {database, server, storage, tls, admin}` | section 4 |

The steps only check; nothing is kept between them, so finish receives
every answer again and checks them all once more (the same functions the
command line uses). The TLS step offers a certificate from an ACME
authority (docs/acme.md: Let's Encrypt by default, its staging directory
or any other `https` directory URL), a certificate the operator already
has, or a self-signed one to replace later. ACME needs `agreeTerms: true`
and takes an optional contact address; an authority that requires external
account binding is set up from the admin console after setup instead.

| Problem code | When |
|---|---|
| `setup.token` (401) | no token, or a wrong one |
| `setup.rate_limited` (429, `Retry-After`) | ten wrong tokens from one address within five minutes, or 200 from all addresses |
| `setup.done` (409) | setup finished, or the configuration file appeared |
| `request.invalid` (422) | field errors: `value.required`, `url.invalid`, `hostname.invalid`, `domain.invalid`, `path.relative`, `address.invalid`, `address.domain`, `address.taken`, `password.weak`, `password.long`, `acme.terms` (on `tls.agreeTerms`) |
| `database.failed`, `storage.failed`, `storage.invalid`, `tls.failed`, `dns.failed`, `acme.eab_required` (422) | a live check failed; `detail` says why |
| `acme.unreachable` (502) | the ACME directory could not be read |
| `config.unwritable` (500) | the configuration directory cannot be written |

## 4. Finishing

In this order, so that the file appears last and any failure before it
leaves setup to be run again:

1. Refuse if the configuration file now exists (`setup.done`).
2. Check the database, the storage and the TLS files again. (With ACME
   the DNS and the directory are not asked again: a server whose DNS is
   not ready yet orders once it is.)
3. With a self-signed certificate: make it for the host name (valid one
   year) and write `selfsigned.pem` and `selfsigned-key.pem` beside the
   configuration. With an S3 secret typed into the wizard: write it to
   `s3-secret` beside the configuration and name it in
   `secret_access_key_file`, so it is not in the main file (docs/storage.md
   3.1).
4. Through `rp-mail`, as the admin console does: create the domain (an
   existing one is reused, for a database being set up again), make its
   DKIM keys, and create the administrator with `server_admin`.
5. With ACME: store the ACME settings in the database (source `acme`, the
   directory and contact, TLS-ALPN-01, an ECDSA P-256 key, no optional
   names yet). Then write the configuration file; its `[tls]` section is
   `managed = true` and names no files.
6. Answer with the file's path, the admin console's URL and the DNS records
   for the domain and the server, from the same code as `rustpost dns`.

Every file is written as a temporary file beside the target with mode
0600, fsynced, renamed over the target and followed by an fsync of the
directory. The configuration can hold the database password, and the
others are keys.

If finishing fails after the administrator was created (say, the file
cannot be written), the same process may finish again once the cause is
fixed: it remembers the address it created and reuses the account,
keeping its password. Any other existing account with that address is
refused with `address.taken` rather than taken over.

The written file has the values asked for, the layout's listeners and
`[http] web_root`/`admin_root` when those directories exist; everything
else keeps its default (deploy/rustpost.example.toml lists them).

## 5. After finishing: continue, or exit

`rustpost serve` continues in the same process: about a second after the
answer, setup mode closes its listener and connections, loads the file it
wrote exactly as a restart would, and starts every listener. This was
chosen over exiting for a supervisor to restart because a binary started
by hand, or a container with `restart: no`, would otherwise simply stop at
the moment the operator expects mail to start working. With Docker's
`restart: unless-stopped` either would work.

The page then shows the DNS records and links to the admin console, which
from now on is served with the configured certificate.

`rustpost setup` without `--non-interactive` runs the same wizard and then
exits, for installations that start the server separately.

## 6. Layouts, and Docker

The file's ports and paths follow one of the two shipped samples:

| | `standard` (default) | `container` |
|---|---|---|
| sample | deploy/rustpost.example.toml | deploy/rustpost.docker.toml |
| listeners | 25, 587, 465, 143, 993, 4190, 443 | 2525, 1587, 1465, 1143, 1993, 14190, 1443 |
| console and webmail | /usr/share/rustpost/… | /srv/admin, /srv/webmail |
| suggested database | `postgres://rustpost@localhost/rustpost` | `postgres://rustpost@postgres:5432/rustpost` |

`--layout` / `RUSTPOST_SETUP_LAYOUT` picks it; the container image sets
`container` and `RUSTPOST_ADMIN_ROOT=/srv/admin`.

With the compose files, `./config` is mounted at `/etc/rustpost`. For the
wizard to write there it must be writable by uid 999, the container's user
(`mkdir config && sudo chown 999:999 config`); the compose files now mount
it read-write. Once set up, `:ro` may be added back. The wizard's first
screen says so when the directory cannot be written, and Finish stays
disabled. The database password comes from `PGPASSWORD`, which compose
already passes, so the suggested URL needs none. The certificate files go
in `./config` (they are then `/etc/rustpost/fullchain.pem` and
`privkey.pem`, the suggested paths), or the wizard makes a self-signed one.

## 7. Without a browser

```sh
export PGPASSWORD=… RUSTPOST_SETUP_ADMIN_PASSWORD=…
rustpost setup --non-interactive \
  --store-url postgres://rustpost@db/rustpost \
  --hostname mail.example.org --domain example.org \
  --blobs fs --blobs-path /var/lib/rustpost/blobs \
  --tls-cert /etc/rustpost/fullchain.pem --tls-key /etc/rustpost/privkey.pem \
  --admin-email admin@example.org
```

Every flag has a `RUSTPOST_SETUP_*` variable (`rustpost setup --help`
lists them). For S3: `--blobs s3 --s3-bucket … [--s3-endpoint …]
[--s3-region …] [--s3-prefix …] [--s3-access-key-id …]`, with the secret
in `RUSTPOST_S3_SECRET_ACCESS_KEY` (read at every start, so it must stay in
the server's environment) or in a file named by `--s3-secret-file`.
`--tls-self-signed` replaces the two TLS flags, and so does `--tls-acme
--acme-agree-terms [--acme-contact postmaster@example.org]
[--acme-staging | --acme-directory <url>]`. The administrator's
password is only read from `RUSTPOST_SETUP_ADMIN_PASSWORD`: a flag would
show in the process list. The command runs the same checks as the wizard,
prints what each found, writes the same file and prints the DNS records in
zone-file syntax.

## 8. Security

- **Who can set the server up.** Whoever has the token, which only the log
  shows. Reading the server's log already means having the machine, so
  the token adds no new holder of power. It is compared as SHA-256 hashes
  in constant time (`aws_lc_rs::constant_time`), so timing says nothing
  about it, not even its length. With 256 random bits, the rate limit is
  only a second line: ten wrong tokens per client address per five minutes
  (and 200 overall, which also limits log noise), counted in memory, since
  setup mode is a single process before any database is known.
- **No cookies, no CSRF.** The token is sent in the `Authorization`
  header, which a cross-site page cannot set without a CORS preflight the
  server never approves.
- **Only before setup.** Setup mode starts only without a finished
  configuration file; finish refuses once the file exists, and after
  finishing every call is refused with `setup.done` until the listener
  closes.
- **Secrets.** The administrator's password, the S3 secret and the
  database password never reach a log line: they are held in types whose
  `Debug` prints `<redacted>` (`rp_blob::Secret`; the database URL is
  redacted in `Debug`), problem details have them replaced, and a request
  body that does not parse is answered with its position, never its
  content. A test runs a whole setup with every log level captured and
  checks that neither password appears. The token itself is in the log by
  design, and so in the admin console's log page until those lines
  scroll away; it is useless once setup is done.
- **The temporary certificate.** It exists in memory only and is replaced
  by the configured one when the server starts. HSTS headers the setup
  page sends are ignored by browsers over a connection with a certificate
  error (RFC 6797 8.1), so accepting the warning does not lock the name.
- **No mail before setup.** SMTP, IMAP, submission and ManageSieve are not
  bound in setup mode.

## 9. Why a page of the admin console

The wizard is a route of `apps/admin`, not an app of its own. It needs
what the console already has: the theme and brand, the Lingui catalog
with its Spanish translation and right-to-left handling, the DNS records
table and zone-file export, the mock and the test setup. As a lazily
loaded chunk it costs the console's users nothing, and the server image
needs no new directory: the build it already ships at `/srv/admin` holds
the wizard. It stays outside the console's sign-in gate and never calls
the session or admin APIs.

## 10. Tests, and what is not verified

- `crates/rustpost/src/setup/tests.rs`: validation of every field at once;
  `Debug` of the answers and the plan without passwords; the written file
  parses as `Config` in both layouts and both storage backends; files are
  0600 and replaced atomically; `[setup] done` detection and defaults from
  a prepared file; self-signed certificates load and a mismatched key is
  refused; the API refuses without the token, locks an address after ten
  wrong ones but not another, and echoes no request body; a whole setup on
  PostgreSQL through the HTTP API, after which the file loads, the key is
  private, the administrator signs in with `server_admin`, a second finish
  is refused, and no secret is in the captured log; a retry reuses only its
  own administrator.
- By hand, against PostgreSQL and SeaweedFS: `rustpost serve` without a
  file printed the link and fingerprint (the fingerprint matched `openssl
  s_client`), no mail port was open, the wizard finished in Chromium with
  S3 storage and a self-signed certificate, the process went on to serve
  mail with the written file, and the administrator could sign in;
  `rustpost setup --non-interactive` did the same with S3.
- Web: Vitest (token handling, every step and its errors, Spanish,
  right to left, an unwritable configuration) and a Playwright spec against
  the mock.

Not verified: the published container image end to end (it needs a web
image built from the new console); browsers other than Chromium; a real
certificate authority's chain in the TLS step.
