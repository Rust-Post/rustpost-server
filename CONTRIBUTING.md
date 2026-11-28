# Contributing

## Sign off your commits

RustPost uses the [Developer Certificate of Origin](https://developercertificate.org/)
rather than a CLA. No company holds rights to relicense your work, which is
what makes the "no paid edition" promise credible.

Add a `Signed-off-by` line to every commit with `git commit -s`.

## Before you send a change

- Read [docs/PROVENANCE.md](docs/PROVENANCE.md). It says what code may enter
  this repository, including AI-assisted work.
- Every mutation of mail goes through `rp-mail`. Protocol crates must not call
  the store's mutating methods directly.
- Third-party protocol libraries stay behind their `rm-*-wire`, `rp-mime` and
  similar wrappers. `cargo deny check` enforces this.
- User-visible text goes through a translation catalog. In the frontend
  repository, ESLint enforces this.
- Storage changes need a new PostgreSQL migration in `rp-store-postgres`
  and a check in the conformance suite. Never edit a migration that has
  been merged: sqlx checksums them. Migrations are expand-then-contract, so
  old and new nodes can run side by side.
- Tests that need a database take one from `rp_store_postgres::testing`;
  set `RUSTPOST_TEST_POSTGRES_URL` to run them (see the README).
