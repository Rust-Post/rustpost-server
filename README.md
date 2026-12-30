# RustPost

A free mail server suite with its core in Rust: SMTP, IMAP, a modern webmail, a
web admin panel and a real Global Address List, in one binary that is easy to
install and can grow from a single server to a cluster.

RustPost is free software under the AGPL. There is no paid edition, no user
limit and no license key.

## Status

**The first release, [0.1.0-alpha.1](https://github.com/Rust-Post/rustpost-server/releases/tag/v0.1.0-alpha.1),
is an alpha.** It works, but it still needs testing and may have bugs,
features are missing, and the storage format may still change. The spam
filter's accuracy has not been measured on real mail yet. Try it on a test
domain, and keep backups.

What works today:

- Built-in certificates: ACME (Let's Encrypt by default) from the admin
  console or the setup wizard, renewed and applied without a restart, with
  key rotation that keeps DANE valid ([docs/acme.md](docs/acme.md))
- Inbound SMTP with STARTTLS, recipient checks and smuggling protection
- Inbound protection, on by default: SPF, DKIM and DMARC verification with an
  `Authentication-Results` header, an explainable score that sends
  suspicious mail to Junk, DNS blocklists (Spamhaus ZEN and DBL, SpamCop,
  Barracuda or your own) and allowed and blocked senders, all managed from
  the admin console without a restart
- A content filter, on by default and inside the server process: checks of
  the text, links and attachments, a Bayesian classifier that learns from
  what users move into and out of Junk, a statistical model administrators
  can train, sender reputation and campaigns, and downloaded lists of
  dangerous links (CERT Polska's to start with). Its score alone never
  refuses a message unless an administrator turns that on; blocked
  attachments, below, are a separate rule. Quarantine and thresholds per
  domain are optional ([docs/spam-engine.md](docs/spam-engine.md)), and
  so is Rspamd ([docs/rspamd.md](docs/rspamd.md))
- Two optional local AI models, a phishing detector and a mail classifier,
  in builds with the `onnx` feature; the published image is built without it
  ([docs/classify.md](docs/classify.md))
- Dangerous attachment types refused on the way in and out, also inside ZIP
  files, with a list per domain ([docs/attachments.md](docs/attachments.md))
- IMAP4rev2 (RFC 9051) beside IMAP4rev1, with TLS and STARTTLS: login,
  mailbox listing (with LIST-EXTENDED,
  SPECIAL-USE and LIST-STATUS), STATUS with `DELETED` and `SIZE`, fetch,
  flags, APPEND (with APPENDLIMIT and LITERAL-),
  expunge and SEARCH with every RFC 3501 key (flags, dates, addresses,
  subject, any header field, decoded body text), ESEARCH's result
  options (MIN, MAX, ALL, COUNT) and SEARCHRES's saved result (`$`); IDLE,
  MOVE, UIDPLUS,
  folder management, and CONDSTORE and QRESYNC (RFC 7162) so clients
  resynchronize only what changed ([docs/imap.md](docs/imap.md)); checked
  under concurrent load with imaptest (`interop/imaptest.py`)
- JMAP for the webmail, with `Email/changes` and `Mailbox/changes`; IMAP
  and JMAP are checked to converge under random operations
  (`interop/sync.py`)
- Calendars over CalDAV at `/dav/` (Apple Calendar, Thunderbird, DAVx5),
  shared read-only or read-write with other users, with free/busy
  ([docs/calendar.md](docs/calendar.md)), with invitations by email and a
  calendar in the webmail
- Contacts over CardDAV, with sharing and the organization's directory
  ([docs/contacts.md](docs/contacts.md))
- Mail filters on the server (Sieve): rules and out-of-office replies in the
  webmail, and ManageSieve ([docs/sieve.md](docs/sieve.md))
- OpenPGP and S/MIME in the webmail; the server never sees a private key
  ([docs/crypto.md](docs/crypto.md))
- An MCP server with OAuth sign-in for AI assistants, off by default: they
  read, organize, draft and, if the user allows it, send mail
  ([docs/mcp.md](docs/mcp.md))
- Mail clients configure themselves through Autodiscover and Mozilla
  autoconfig ([docs/autoconfig.md](docs/autoconfig.md))
- Metadata in PostgreSQL and message bodies on the filesystem or in an S3
  bucket (AWS or S3-compatible: Garage, SeaweedFS, Cloudflare R2, Backblaze
  B2), with one change-tracking model behind IMAP and JMAP;
  `rustpost blobs migrate` moves the bodies from one to the other
  ([docs/storage.md](docs/storage.md))
- A message is acknowledged only after it is durable
- Mail quotas per user: mail a user stores past the limit is refused, mail
  arriving from outside waits (`452 4.2.2`) and is never lost, and clients
  see the usage over IMAP QUOTA (RFC 9208) and JMAP Quotas (RFC 9425)
  ([docs/quota.md](docs/quota.md))
- A message trace for administrators: what happened to every message that
  came in or went out, searchable from the admin console, and the server's
  recent log lines
- Outgoing mail: authenticated submission on ports 465 and 587, a durable
  queue that retries for five days, DKIM signatures (RSA and Ed25519),
  delay and failure notices (DSNs) in the sender's inbox, and a smarthost
  per sender domain for hosts whose port 25 is blocked
- MTA-STS for outgoing mail (RFC 8461): once the server has learned a
  domain's policy in `enforce` mode, that domain only gets mail on the MX
  hosts the policy names, over TLS with a valid certificate; hosts with
  DANE records follow DANE instead, and mail sent through a smarthost is
  left to the relay ([docs/mta-sts.md](docs/mta-sts.md))
- DANE for outgoing mail (RFC 7672), with DNSSEC validated in the server:
  MX hosts with signed TLSA records only get mail over TLS they
  authenticate; `rustpost dns` and the admin console's DNS check say what
  to publish for mail coming in ([docs/dane.md](docs/dane.md))

`rustpost doctor` looks an installation over and says what is wrong and what
to do about it ([docs/doctor.md](docs/doctor.md)).
The full design and roadmap are in [docs/plan.md](docs/plan.md).
Memory per node under load, its known issues and pod limits are in
[docs/sizing.md](docs/sizing.md).
PostgreSQL is the only database.

## Try it

The published image, `public.ecr.aws/u7v0p2s3/rustpost-server`, has the
server, the webmail and the admin console, for amd64 and arm64. Each
[release](https://github.com/Rust-Post/rustpost-server/releases) carries the
Compose files and the Helm chart that install its version. The guides are at
rustpost.org: [Docker Compose](https://www.rustpost.org/en/docs/installation/)
and [Kubernetes](https://www.rustpost.org/en/docs/kubernetes/).

To run a checkout instead, `deploy/compose.yaml` builds the server and runs
it with its PostgreSQL; the comments at its top list the files to put in
place.

To build it yourself you need Rust (`rust-toolchain.toml` selects the right
version) and a PostgreSQL database the server may create tables in.

### Set up in a browser

Started without a configuration file, the server opens a setup wizard
instead of the mail ports ([docs/setup.md](docs/setup.md)):

```sh
cargo build --release
export PGPASSWORD='the-database-password'
./target/release/rustpost --config /etc/rustpost/rustpost.toml serve
```

The log shows a one-time link, `https://<this server>/admin/setup#token=…`,
and the fingerprint of the temporary certificate the page uses; check it
against the browser's before going on. The wizard asks for the database,
the host name and first mail domain, where to keep message bodies (a
directory or an S3 bucket, each with a test), the TLS certificate (from
Let's Encrypt or another ACME authority, files you have, or a self-signed
one to replace later) and the first administrator. Finishing writes the configuration (mode
0600), creates the domain and the administrator, shows the DNS records to
publish and starts the mail server. It needs the admin console build
(`--admin-root`, or `RUSTPOST_ADMIN_ROOT`); the Docker image has it.

With Docker, leave `./config` without `rustpost.toml`, owned by uid 999,
and read the link with `docker compose logs rustpost`.

### Set up from the command line

```sh
RUSTPOST_SETUP_ADMIN_PASSWORD='choose-one' ./target/release/rustpost setup --non-interactive \
  --store-url postgres://rustpost@localhost/rustpost \
  --hostname mail.example.org --domain example.org \
  --tls-cert /etc/rustpost/fullchain.pem --tls-key /etc/rustpost/privkey.pem \
  --admin-email admin@example.org
```

Or by hand, from the sample:

```sh
cp deploy/rustpost.example.toml rustpost.toml   # then edit [store] url, paths and hostname
./target/release/rustpost domain add example.org
RUSTPOST_PASSWORD='choose-one' ./target/release/rustpost user add ana@example.org
./target/release/rustpost serve
```

IMAP refuses passwords without TLS, so you need a certificate in the `[tls]`
section.

### Logging and client troubleshooting

The log level is set with `RUST_LOG` and defaults to `info`. When a mail
client misbehaves (an empty inbox, an account it will not set up), turn on
the protocol lines for IMAP, SMTP and HTTP and try again:

```sh
RUST_LOG=info,rp_imap=debug,rp_smtp=debug,rp_http=debug ./target/release/rustpost serve
```

With Docker, put the same value in the service's `environment:` as
`RUST_LOG`. The lines also show in the admin console's log view.

`rp_imap` writes one line per command received and one per tagged status
sent, `rp_smtp` one per command verb and one per reply code, and `rp_http`
one per request with its status and time taken:

```text
DEBUG rp_imap: imap command peer=203.0.113.7:51344 tag=A0 command="LOGIN" args=<redacted>
DEBUG rp_imap: imap command peer=203.0.113.7:51344 tag=A3 command="UID SEARCH" args=[Since(20785)]
DEBUG rp_imap: imap response peer=203.0.113.7:51344 tag=A3 status=OK code= text=SEARCH completed
DEBUG rp_imap: imap command peer=203.0.113.7:51344 tag=A4 command="SEARCH" args=CHARSET "ISO-8859-1" [All]
DEBUG rp_imap: imap response peer=203.0.113.7:51344 tag=A4 status=NO code=BADCHARSET (US-ASCII UTF-8) text=charset not supported
DEBUG rp_smtp: smtp command peer=198.51.100.2:40112 verb="MAIL" args=FROM:"eva@example.net" SIZE=162
DEBUG rp_smtp: smtp reply peer=198.51.100.2:40112 code=250 2.1.0
DEBUG rp_http: http request peer=192.0.2.9:3321 method=GET path="/autodiscover/autodiscover.json/v1.0/ana@example.org?Protocol=AutodiscoverV1" status=200 elapsed_ms=0 user_agent="..."
```

What these lines never contain: IMAP LOGIN and AUTHENTICATE arguments
(shown as `<redacted>`), SASL responses, SMTP AUTH payloads, message
content (APPEND literals show only their size, DATA and FETCH data are not
logged), and query strings other than those of the autodiscover,
autoconfig and `/.well-known/` routes, which carry no more than an email
address and protocol names. They do contain peer addresses, mailbox names, search terms and
email addresses, so turn them off again once done.

## Development

| Check | Command |
|---|---|
| Rust tests | `RUSTPOST_TEST_POSTGRES_URL=postgres://user:password@localhost/rustpost_test cargo test --workspace` |
| S3 blob backend tests too | `eval "$(scripts/s3-test.sh)"` first (SeaweedFS in Docker; `scripts/s3-test.sh stop` removes it) |
| End-to-end, including `kill -9` | `cargo build -p rustpost && python3 -I interop/e2e.py target/debug/rustpost --postgres postgres://user:password@localhost/rustpost_test` |
| CalDAV, as the clients use it | `python3 -I interop/caldav.py target/debug/rustpost --postgres postgres://user:password@localhost/rustpost_test` |
| CardDAV, as the clients use it | `python3 -I interop/carddav.py target/debug/rustpost --postgres postgres://user:password@localhost/rustpost_test` |
| Autodiscover and autoconfig, as the clients use them | `python3 -I interop/autoconfig.py target/debug/rustpost --postgres postgres://user:password@localhost/rustpost_test` |
| DANE against a DNSSEC-signed test tree | `python3 -I interop/dane.py target/debug/rustpost --postgres postgres://user:password@localhost/rustpost_test` |
| MCP and its OAuth sign-in, as an assistant and the user's browser | `python3 -I interop/mcp.py target/debug/rustpost --postgres postgres://user:password@localhost/rustpost_test` |
| All of them, on Linux, with only Docker | `scripts/docker-test.sh` |
| Dependency policy | `cargo deny check` |

The tests need a PostgreSQL database they may use. Each test, and each
end-to-end run, creates a schema of its own there and drops it when done, so
they run in parallel and leave nothing behind. Without
`RUSTPOST_TEST_POSTGRES_URL` the tests that need the database fail with a
message saying so; they never skip. The S3 tests are the exception: S3 is
optional, so without `RUSTPOST_TEST_S3_URL` they say they are skipped.

The webmail and admin panel live in a separate repository, `rustpost-web`.

See [CONTRIBUTING.md](CONTRIBUTING.md) before sending changes.
How a release is made is in [docs/releasing.md](docs/releasing.md).

## License

GNU Affero General Public License v3.0 or later. See [LICENSE](LICENSE).
