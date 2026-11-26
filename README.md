# RustMail

A free mail server suite with its core in Rust: SMTP, IMAP, a modern webmail, a
web admin panel and a real Global Address List, in one binary that is easy to
install and can grow from a single server to a cluster.

RustMail is free software under the AGPL. There is no paid edition, no user
limit and no license key.

"RustMail" is a working name and may change.

## Status

**Early development. Do not use it for real mail yet.** It cannot send mail to
other servers, has no spam filter, and its storage format may still change.

What works today:

- Inbound SMTP with STARTTLS, recipient checks and smuggling protection
- IMAP with TLS and STARTTLS: login, mailbox listing, fetch, flags, search on
  flags, APPEND and expunge
- Storage on SQLite or PostgreSQL, with one change-tracking model shared by
  both
- A message is acknowledged only after it is durable

The next steps are IDLE, CONDSTORE/QRESYNC, COPY/MOVE and folder management.
The full design and roadmap are in [docs/plan.md](docs/plan.md) (in Spanish).

## Try it

You need Rust; `rust-toolchain.toml` selects the right version.

```sh
cp deploy/rustmail.example.toml rustmail.toml   # then edit paths and hostname
cargo build --release
./target/release/rustmail domain add example.org
RUSTMAIL_PASSWORD='choose-one' ./target/release/rustmail user add ana@example.org
./target/release/rustmail serve
```

IMAP refuses passwords without TLS, so you need a certificate in the `[tls]`
section.

## Development

| Check | Command |
|---|---|
| Rust tests | `cargo test --workspace` |
| End-to-end, including `kill -9` | `cargo build -p rustmail && python3 -I interop/e2e.py target/debug/rustmail` |
| PostgreSQL tests | Set `RUSTMAIL_TEST_POSTGRES_URL` to a disposable database |
| Dependency policy | `cargo deny check` |

The webmail and admin panel live in a separate repository, `rustmail-web`.

See [CONTRIBUTING.md](CONTRIBUTING.md) before sending changes.

## License

GNU Affero General Public License v3.0 or later. See [LICENSE](LICENSE).
