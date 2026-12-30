# RustPost: project plan

## Context
A new, free and open project: a mail suite in the style of Zimbra or mailcow with a core in Rust. It must be easy to install, able to scale, ship with a web admin panel and a modern webmail, offer a GAL, and work with Outlook and other clients.

The project started in an empty directory. "RustMail" was the working name; the official name since 2026-11-27 is RustPost (rustpost.org).

**Positioning.** Stalwart (Rust, AGPL plus a paid enterprise license) released its v1.0 on 26 Oct 2026 and is very solid on protocols. It is not worth competing there in the first year. The gap is in what nobody offers for free and complete:
- a real GAL
- the best possible experience with Outlook
- a complete webmail included
- one-command installation, on par with mox
- stable schema migrations
- no paid version: no open core, no user limits and no license keys

## Closed decisions
| Topic | Decision |
|---|---|
| Base | Own core in Rust on top of published crates. No Stalwart code is copied, even though AGPL would allow it |
| License | AGPL with DCO. Proposal: `AGPL-3.0-or-later` |
| v1 audience | Small and medium businesses and organizations: one server, several domains, from tens to thousands of users |
| v1 scope | Full mail + GAL. Calendar, ActiveSync and the importer come later |
| Frontend | React + MUI v9 + Vite, as SPAs embedded in the binary. Node.js only for development and build |
| Scaling | Mandatory: v1 already meets the scaling contract in section 3 |
| Languages | N languages in webmail and admin panel, including RTL |
| Interface | Outlook-style, modern and complete, with its own design |
| Login | Local or SSO, with a single identity layer |

**Note on Material.** MUI v9 implements Material Design 2. The Material 3 look is achieved with a custom theme.

## 1. Architecture
A single Tokio binary runs all roles: `smtp-in`, `submission`, `imap`, `pop3`, `http`, `ldap`, `queue`, `indexer` and `scheduler`. Each role is a configuration option, so multi-node deployments use the same binary.

Subcommands: `quickstart`, `serve`, `doctor`, `dns`, `backup`, `restore`, `store migrate` and `admin recover`.

**Monorepo**
- `crates/`: Cargo workspace
  - Base: `rp-core`, `rp-i18n`, `rp-bus`
  - Storage: `rp-store` (traits and conformance suite), `rp-store-postgres`, `rp-blob`, `rp-search`
  - Domain: `rp-mail` (the only mutation API), `rp-directory`, `rp-identity`
  - Third-party wrappers: `rp-smtp-wire`, `rp-imap-wire`, `rp-mime`, `rp-mailauth`, `rp-sieve`. No other crate imports those libraries, which isolates the dependency on crates maintained by Stalwart
  - Protocols: `rp-smtp`, `rp-queue`, `rp-filter`, `rp-imap`, `rp-pop3`, `rp-jmap`, `rp-ldap`, `rp-dav`, `rp-autoconfig`, `rp-mcp`
  - Edge and operations: `rp-http`, `rp-admin-api`, `rp-acme`, `rp-ops`, `rustpost` binary
- `apps/webmail`, `apps/admin`
- `packages/{ui,jmap-client,api-types,i18n}`
- `locales/`, `e2e/`, `interop/`, `deploy/`, `docs/`

**Key technology**
- Rust 1.98 or later, pinned in `rust-toolchain.toml` (the installed 1.87 does not compile this stack)
- `sqlx` on PostgreSQL, in `rp-store-postgres` only; no `sqlx::Any`
- `tantivy` for search, behind a trait
- `aws-lc-rs` as the cryptographic stack
- `imap-codec` and `imap-types` pinned to an exact version in our own fork, without `imap-next` and with our own session loop
- `smtp-proto =0.2.5` behind a wrapper
- `sieve-rs 0.7.3`; we take on its fixes because the repository is archived
- `cargo-deny` from the first commit

**Internal protocol.** The webmail speaks a subset of JMAP with push over EventSource. The admin panel uses REST + OpenAPI (`utoipa`). Rust acts as the BFF: `__Host-` session cookie, CSP nonces and attachments.

## 2. Client compatibility
v1 priorities:
- **IMAP:** IMAP4rev1 with IDLE, UIDPLUS, MOVE, SPECIAL-USE, CONDSTORE/QRESYNC, QUOTA, etc. IMAP4rev2 (RFC 9051) is advertised beside it, with every extension it folds in, ESEARCH and SEARCHRES among them; `[imap] imap4rev2 = false` turns it off ([imap.md](imap.md) 9). UIDONLY is not advertised in v1, because the Microsoft service misuses it
- **SMTP:** ports 465 and 587 with TLS 1.2 or later, AUTH PLAIN and LOGIN
- **POP3:** on 995, low priority
- **Autoconfiguration:** Autodiscover POX v1 (v2 does not carry IMAP/SMTP), Mozilla autoconfig, SRV records and Apple `.mobileconfig` profile

| Client | Mail | GAL | Calendar and contacts |
|---|---|---|---|
| Classic Outlook | Direct IMAP | LDAP | Later phase, with the CalDav Synchronizer add-in |
| New Outlook (Windows) | IMAP through the Microsoft cloud | LDAP when Microsoft publishes it | Not available over IMAP |
| Outlook Mac | IMAP | Directory Services (LDAP) | No solution in v1 |
| Outlook iOS/Android | IMAP through the Microsoft cloud | No solution in v1 | Would require ActiveSync |
| Apple Mail/iOS | IMAP, no reliable push | LDAP or CardDAV | Later phase |
| Thunderbird | IMAP | LDAP or CardDAV | Later phase |
| Android | IMAP | DAVx5 with CardDAV | Later phase |

**Requirements due to the Microsoft cloud**
- Server reachable from the Internet
- Allowlist so that anti-abuse does not block Microsoft ranges
- Limits per account, in addition to per IP
- "Quirks" layer keyed on the IMAP ID command, updatable without waiting for a major release
- Clear warning to the administrator: those clients copy data and credentials to the Microsoft cloud
- Per-domain option to block that relay

**Outside the core.** MAPI and EWS are out of scope because the cost is enormous and new Outlook would not use them with self-hosted servers either. ActiveSync would only arrive as a separate package, disabled by default, and after a written legal opinion on Microsoft's patents.

## 3. Storage and scaling
**Backends.** Metadata lives in PostgreSQL, the only database, from a single node to a cluster; deployments run it as a compose service next to the server. Blobs go through a trait: own filesystem with fsync, or S3 through `object_store` (docs/storage.md). The S3 reference will be Garage (to be validated, because the MinIO community edition is archived), and SeaweedFS will also pass the conformance suite.

**Change tracking (the central point of the design).** Each account has its own sequence. Each `rp-mail` transaction reserves a range in the account row, so that commit order matches sequence order. That sequence feeds IMAP MODSEQ and JMAP `state` values.

Tables: `account`, `account_state`, `mailbox`, `email`, `email_keyword`, `mailbox_message`, `mailbox_tombstone`, `change_log` and `blob`.

Rules:
- All mail tables start with `account_id`, and blobs with `org_id`
- UIDVALIDITY never changes and UIDs are not reused
- The bus only carries notices to wake up sessions; it never carries data

**Scaling contract that v1.0 must meet**
1. Durable state lives only in the metadata database and the blob store
2. No local paths in the database; blobs are addressed by `org_id` and hash
3. Sessions, CSRF, locks and uploads are in the database or blob store, never in memory
4. Configuration, certificates and ACME data are in the database, encrypted. Only bootstrap values go in the file
5. The queue uses leases from the start, and scheduled tasks use `job_lease`
6. Rate limits are behind a trait
7. tantivy indexes are derived and rebuildable, with `search_shard` assigned from v1
8. Migrations are expand-then-contract, and a node rejects a schema newer than its own
9. PROXY protocol support

`rustpost blobs migrate` copies blobs from the filesystem to S3 (or back) under the same addresses, so clients do not have to resync (docs/storage.md section 5).

| Stage | Backends | Design target (unmeasured) | When |
|---|---|---|---|
| S0 | PostgreSQL + filesystem blobs, one node | 2,000 mailboxes | v1.0, default |
| S1 | PostgreSQL + S3, one active node | 10,000 mailboxes | v1.0 |
| S2 | 3 to 6 stateless nodes | 10,000 to 50,000 mailboxes | v1.2 |
| S3 | PostgreSQL per organization | 100,000 or more, no promise | The keys allow it |

A test with two processes on shared PostgreSQL and S3 runs in CI from M11. Targets are measured before 1.0, or lowered.

## 4. Inbound and outbound mail
**Inbound**
1. Limits, DNSBL and SPF
2. Rejection of unknown recipients at RCPT, and rejection of bare LFs against smuggling
3. DKIM, DMARC and ARC
4. Spam verdict and optional ClamAV, rejecting at DATA to avoid backscatter
5. Per-recipient Sieve
6. The blob is written with fsync, the metadata is committed and only then is 250 returned

**Anti-spam.** Built-in filter by default: reputation, per-user Bayes, DNSBL/URIBL, greylisting and attachment rules. rspamd is an optional adapter, recommended above roughly 50 mailboxes. If it goes down, it falls back to the built-in filter with an alert.

**Outbound.** Durable queue with retries for 5 days and localized DSNs. Limits per MX and per sender, IP warm-up, and our own DKIM, MTA-STS, TLS-RPT and DANE. `doctor` (docs/doctor.md) checks port 25 and there is a smarthost per domain.

**Operations**
- Automatic ACME
- `quickstart` prints all the DNS records and `dns check` verifies them
- Backups
- Prometheus and OpenTelemetry for free
- Admin panel and message trace
- musl builds for x86_64 and aarch64, Docker image, deb and rpm, signed releases and SBOM

## 5. GAL
A single model, `directory_entry`, and a single `search(view, query, limit)` function for all protocols:
- **LDAP:** LDAPS on 636 with `ldap3_proto`, paged results and strict limits. No StartTLS on 389: the crate does not support it and no client in the matrix requires it
- **CardDAV:** hand-written read-only collection, with `vcard4`
- **JMAP:** a shared read-only directory account `dir-<org>`. The GAL is not duplicated in each user
- **Webmail:** autocomplete and recipient picker on top of that search

**Views.** `Authenticated` gives the full GAL. `PublicRestricted` is optional per organization: anonymous lookup by exact address, one result and rate limits. It exists because new Outlook might need anonymous LDAP, and address harvesting must be prevented.

**Population.** Admin panel, CSV, REST, LDAP/AD sync, provisioning at first login via OIDC and, from v1.1, SCIM. Provisioning only at first login is not enough: a user who has never logged in would bounce mail and be missing from the GAL. That is why bulk loading creates `pending` principals.

## 6. Identity: local login or SSO
A single `authenticate(method)` function for all protocols.

| Capability | Version | Crate |
|---|---|---|
| Local password, TOTP, passkeys | v1.0 | `argon2`, `totp-rs`, `webauthn-rs` |
| OIDC | v1.0 | `openidconnect` |
| LDAP/Active Directory (bind and sync) | v1.0 | `ldap3` |
| SCIM, SAML 2.0, OAUTHBEARER/XOAUTH2 | v1.1 | SAML after an external security review |

SAML waits because the pure-Rust crates are very new and XML signatures are a classic source of authentication bugs. Until then, Keycloak or Authentik can act as a SAML-to-OIDC bridge.

**SSO and mail clients.** Outlook, Apple Mail and Thunderbird cannot use SSO against a self-hosted server. SSO users create app passwords per device on the web: they are shown once, limited per protocol and can be revoked.

**User offboarding.** The `sso_freshness_days` policy (30 by default) cuts off app passwords if there is no recent activity at the IdP. Disabling a user revokes sessions and passwords immediately.

**Roles.** `server_admin`, `org_admin`, `domain_admin`, `helpdesk`, `auditor` and `user`, mapped from IdP groups. If the groups claim is missing, no access is granted. `server_admin` is never mapped without explicitly enabling it.

**AI assistants.** An assistant connects over MCP with OAuth (docs/mcp.md). RustPost is the authorization server, and its authorization endpoint identifies the user by the web session only, so every login method in the table above works for assistants without further work. The same authorization server is the base for OAUTHBEARER in v1.1.

**Emergency administrator.** `quickstart` creates a local admin with mandatory passkey or TOTP, which works even if the IdP goes down. Every use generates an alert and an audit entry. "Force SSO" is not enabled until a test login completes.

## 7. Outlook-style webmail and languages
Original design inspired by that pattern, without Microsoft logos, icons or typefaces. It uses a contextual command bar, not a tabbed ribbon.

**Included in v1**
- Left rail, resizable folder tree, list and reading pane (right, bottom or hidden), adapted to mobile
- Context menus accessible by keyboard
- Conversation view, multi-select and drag and drop
- Search with filters (sender, date, folder, attachments, unread)
- Visual rule editor, which generates Sieve, and out-of-office
- Compose with TipTap, GAL picker, multiple signatures, autosave, undo send and scheduled send
- Resumable large attachments and image and PDF preview
- Density, light/dark/system theme, accent color and shortcuts with help on `?`
- Security: DOMPurify, sandboxed iframe and CSP, remote images blocked by default

**Later.** The rail is fed from a module registry, so Calendar, personal Contacts and Tasks will be added without redesigning the interface. v1 shows Mail and People.

**Languages**
- Lingui with per-language catalogs loaded on demand. CI blocks non-externalized strings
- User preference → organization → `Accept-Language` → `en`, with the chain `es-MX` → `es` → `en`
- `Intl` for dates, numbers and plurals, and MUI language packs
- RTL-ready layout with `@mui/stylis-plugin-rtl` and CSS logical properties (no right-to-left language ships today)
- Server: Fluent and ICU for DSNs, vacation notices and digests. RFC 9457 errors with a stable code, localized in the interface
- Case- and accent-insensitive search, with CJK support
- Open translation on Hosted Weblate, to be confirmed in M0
- 1.0 commits to English and Spanish reviewed by a person

## 8. Roadmap
| Milestone | Scope | Exit criterion |
|---|---|---|
| **M0** Foundations | Repo, DCO, `cargo-deny`, PostgreSQL store, i18n lint, provenance policy | CI blocks hardcoded strings, disallowed licenses and `stalwart*` crates |
| **M1** Vertical slice | Inbound SMTP → store → IMAP | Thunderbird reads mail on a VPS; `kill -9` loses nothing that was acknowledged |
| **M2** Sync | IDLE, CONDSTORE, QRESYNC, JMAP read and `/changes` | Basic imaptest passes; IMAP and JMAP converge under random operations |
| **M3** Outbound | Submission, queue, DKIM, DSN, DANE, MTA-STS, smarthost | Lands in the Gmail and Outlook.com inbox; a forced failure yields a correct DSN |
| **M4** Inbound trust | Filter, Sieve, rspamd, vacation | Agreed accuracy on a corpus; an rspamd outage degrades safely |
| **M5** Installable alpha | ACME, DNS, doctor, POP3, autoconfiguration, Microsoft allowlist | From a clean VPS to working mail in under 15 minutes; new Outlook syncs |
| **M6** Identity | Local, TOTP, passkeys, app passwords, OIDC, roles, AD, emergency | Entra, Keycloak and AD work; an SSO user sends from Outlook; with the IdP down the emergency admin gets in |
| **M7** GAL | Pending, LDAP, CardDAV, JMAP directory, public view | Same result in Outlook, Thunderbird, iPhone and webmail |
| **M8** Admin panel (parallel) | REST, domains, users, roles, queue, trace, dashboard | New organization without using the CLI, in English and Spanish |
| **M9** Base webmail (parallel from M2) | Interface, modules, list, reader, compose, i18n, RTL | Daily mail using only the keyboard, in LTR and RTL |
| **M10** Full webmail | Conversations, rules, search, signatures, GAL picker | Scope of section 7 passes Playwright and axe |
| **M11** Scale readiness | `store migrate`, S3, two-process test, load | S0→S1 migration without resync; targets measured or lowered |
| **M12** 1.0 close-out | Security audit, upgrades, restore, translations | Upgrade from each beta, restore drill and audit findings resolved |
| **AI-1** AI access (parallel, added 2026-12) | MCP server at `/mcp`, OAuth 2.1 authorization server, consent and connected apps in the webmail, mail tools (docs/mcp.md) | An assistant connects with the OAuth flow, reads and drafts mail within its scopes, and stops working the moment the user revokes it |
| **AI-2** Virtual folders | Folders that an assistant fills, such as a daily activity summary; attribution and lifetime of what it writes (docs/mcp.md section 8) | A scheduled assistant writes the day's summary and every mail client shows it |

**After 1.0**
- v1.1: importer, SCIM, SAML, OAUTHBEARER
- v1.2: cluster (S2)
- v1.3: CalDAV, full CardDAV, calendar, contacts and tasks
- v1.4: multi-tenant
- Optional ActiveSync, only with a legal opinion

**Estimated size (judgment, not measurement).** About 120,000 lines of Rust and 60,000 of TypeScript, between 55 and 75 person-months. With four engineers: alpha around month 9, beta around month 15 and 1.0 between months 18 and 21. With two, more than 30 months. A single person should go first to M1–M5 without promising dates.

## 9. Main risks
| Risk | Mitigation |
|---|---|
| IMAP and JMAP diverge | A single mutation API and model-based tests from M2 |
| Scaling turns out to be false | Two-process test and targets measured before 1.0 |
| `imap-codec` is still in alpha | Exact version, own fork, wrapper and trace corpus |
| Stalwart crates change | Wrappers and a fork of the last permissively licensed version |
| Microsoft changes its relay without notice | Quirks layer and continuous tests against a real account |
| XSS in the webmail | Isolated rendering, attack corpus and external pentest |
| An assistant is steered by the mail it reads (prompt injection) | Scopes the user picks, sending kept apart, no deletion, message content marked as data, revocation in one click |
| Accusation of cloning Stalwart | Provenance policy: no use of its code or its tests |
| Poor deliverability | `doctor`, warm-up and smarthost |

## 10. Verification
- **IMAP:** imaptest and traces for each quirk
- **Sync:** model-based tests crossing IMAP and JMAP (the most important suite)
- **JMAP:** black-box suite against our server and a local Stalwart binary, only as an external oracle
- **Durability:** crash loops and fsync fault injection
- **Upgrades:** data from each version and filesystem→S3 blob migration with real clients
- **Autoconfiguration:** Microsoft Remote Connectivity Analyzer, Thunderbird and real Apple profiles
- **Clients:** Classic, new, Mac and mobile Outlook, Apple Mail, Thunderbird, K-9, DAVx5
- **Identity:** Entra, Okta, Google, Keycloak, Authentik, AD and offboarding and lockout scenarios
- **Deliverability:** mail-tester, Gmail and Microsoft tools, internet.nl
- **Web:** Playwright, axe, XSS corpus and screenshots in Spanish and pseudolocale

## 11. Suggestions
1. Verify the name early: "RustPost" may have collisions and trademark problems
2. Apply for funding from NLnet, which supported `imap-codec` and mox
3. Publish a charter of principles: no open core, no limits and no keys
4. Give away for free what Stalwart reserves for Enterprise: message trace, deleted-item recovery and full dashboards
5. Publish a policy for AI-assisted contributions
6. Create a security advisories channel and a release notifier before the alpha
7. Visible link to the source code in both apps, per section 13 of the AGPL

## 12. Unverified
- Scale targets and hardware sizes: estimates, not benchmarks
- Whether new Outlook queries LDAP from the PC or from the Microsoft cloud, and whether it works with IMAP accounts
- Current state of Garage
- Security of the SAML crates (only their metadata was reviewed)
- Real extent of the ActiveSync patent coverage: needs legal review
- Office interface license: there is only information from 2006-2007, and legal review is advisable

## First step after approval
Execute M0 and start M1:
1. `git init` a new repository
2. Install Rust 1.98 or later with rustup (requires permission) and pin it in `rust-toolchain.toml`
3. Create the monorepo: Cargo workspace, npm workspaces, `LICENSE`, DCO and `README`
4. Set up `cargo-deny`, CI and the i18n lint
5. Implement `rp-store` on PostgreSQL, the tables from section 3 and the first conformance tests
6. Build the SMTP → store → IMAP vertical slice

Docker, pnpm and PostgreSQL are not installed locally. Every test that needs the database runs against PostgreSQL (`RUSTPOST_TEST_POSTGRES_URL`): in CI, or locally with `scripts/docker-test.sh`.
