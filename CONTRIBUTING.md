# Contributing

## Sign off your commits

RustMail uses the [Developer Certificate of Origin](https://developercertificate.org/)
rather than a CLA. No company holds rights to relicense your work, which is
what makes the "no paid edition" promise credible.

Add a `Signed-off-by` line to every commit with `git commit -s`.

## Before you send a change

- Read [docs/PROVENANCE.md](docs/PROVENANCE.md). It says what code may enter
  this repository, including AI-assisted work.
- Every mutation of mail goes through `rm-mail`. Protocol crates must not call
  the store's mutating methods directly.
- Third-party protocol libraries stay behind their `rm-*-wire`, `rm-mime` and
  similar wrappers. `cargo deny check` enforces this.
- User-visible text goes through a translation catalog. In the frontend
  repository, ESLint enforces this.
- Storage changes need a migration for both backends and a check in the
  conformance suite. Migrations are expand-then-contract, so old and new nodes
  can run side by side.
