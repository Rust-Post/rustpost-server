# RustPost

A free mail server suite with its core in Rust: SMTP, IMAP, a modern webmail, a
web admin panel and a real Global Address List, in one binary that is easy to
install and can grow from a single server to a cluster.

RustPost is free software under the AGPL. There is no paid edition, no user
limit and no license key.

"RustPost" is a working name and may change.

## Status

**Early development. Do not use it for real mail yet.** Its spam filter is a
first version without content analysis, and its storage format may still
change.

What works today:

- Inbound SMTP with STARTTLS, recipient checks and smuggling protection
- Inbound protection, on by default: SPF, DKIM and DMARC verification with an
  `Authentication-Results` header, an explainable score that sends
  suspicious mail to Junk, DNS blocklists (Spamhaus ZEN and DBL, SpamCop,
  Barracuda or your own) and allowed and blocked senders, all managed from
  the admin console without a restart
- IMAP with TLS and STARTTLS: login, mailbox listing, fetch, flags, search on
  flags, APPEND and expunge
- Storage on SQLite or PostgreSQL, with one change-tracking model shared by
  both
- A message is acknowledged only after it is durable
- A message trace for administrators: what happened to every message that
  came in or went out, searchable from the admin console, and the server's
  recent log lines

The next steps are IDLE, CONDSTORE/QRESYNC, COPY/MOVE and folder management.
The full design and roadmap are in [docs/plan.md](docs/plan.md).

## Try it

You need Rust; `rust-toolchain.toml` selects the right version.

```sh
cp deploy/rustpost.example.toml rustpost.toml   # then edit paths and hostname
cargo build --release
./target/release/rustpost domain add example.org
RUSTPOST_PASSWORD='choose-one' ./target/release/rustpost user add ana@example.org
./target/release/rustpost serve
```

IMAP refuses passwords without TLS, so you need a certificate in the `[tls]`
section.

## Development

| Check | Command |
|---|---|
| Rust tests | `cargo test --workspace` |
| End-to-end, including `kill -9` | `cargo build -p rustpost && python3 -I interop/e2e.py target/debug/rustpost` |
| PostgreSQL tests | Set `RUSTPOST_TEST_POSTGRES_URL` to a disposable database |
| Dependency policy | `cargo deny check` |

The webmail and admin panel live in a separate repository, `rustpost-web`.

See [CONTRIBUTING.md](CONTRIBUTING.md) before sending changes.

## License

GNU Affero General Public License v3.0 or later. See [LICENSE](LICENSE).
