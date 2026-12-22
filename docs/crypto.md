# OpenPGP and S/MIME: design and contract (crypto v1)

This document is the design of end-to-end encrypted and signed mail in
RustPost and the contract between the three work packages that build it
(section 9). Change it first, then the code. Section 5 extends
`docs/web-api.md` and section 6 extends `docs/admin-api.md`; everything in
both still holds.

Words used with a fixed meaning:

- **Key** is an OpenPGP certificate (a transferable public key, possibly
  with its secret part) or an S/MIME certificate with its private key.
- **Own key** is a key whose secret part belongs to the account.
- **Peer key** is a public key of somebody else that the account keeps.
- **Escrow** is the opt-in, passphrase-protected copy of an own key's
  secret part that the server stores so it follows the user to other
  browsers. Only the user's passphrase opens it; the server cannot.
- **Unlocked** means the decrypted secret key is in the browser's memory.
- **Protected message** is one that is signed, encrypted, or both.

Statements marked **(unverified)** were not confirmed against a real client
or a primary source while writing this. Section 10 lists each with how to
verify it. Everything else was checked against the RFCs and drafts named
below, the npm registry, crates.io, the library sources at their release
tags, or this repository and the web repository, on 2026-11-28.

Sources: RFC 3156 (PGP/MIME), RFC 9580 (OpenPGP), RFC 8551 (S/MIME 4.0),
RFC 8550 (S/MIME certificates), RFC 5652 (CMS), RFC 5280 (PKIX), RFC 7292
(PKCS #12), RFC 9788 (Header Protection for Cryptographically Protected
Email, August 2025, Standards Track, updates RFC 8551), RFC 9787 (Guidance
on End-to-End Email Security), RFC 8621 (JMAP Mail),
`draft-koch-openpgp-webkey-service-22` (Web Key Directory, 22 July 2026),
Autocrypt Level 1 (version 1.1.0), the keys.openpgp.org VKS API page, and
`draft-autocrypt-openpgp-v2-cert-03` (read, not implemented). No server
source code of another mail server was read.

---

## 1. Summary and scope

The webmail gets OpenPGP and S/MIME: it signs, encrypts, verifies and
decrypts in the browser, and the server never sees a private key, a
passphrase or the plaintext of an encrypted message. The server's part is
small and deliberate:

- it **stores keys**: public keys and certificates, peer keys, and (opt-in)
  passphrase-protected secret keys;
- it **publishes** local users' OpenPGP keys through WKD and their keys and
  certificates in the GAL;
- it **looks up** recipients' keys for the browser, because the browser
  cannot fetch them across origins (section 4.3);
- it **passes protected messages through untouched**, whoever built them
  (the webmail, Thunderbird, Outlook, Apple Mail), and says which messages
  are protected so lists and previews behave;
- it **relays** certificate status requests (OCSP, CRL) for S/MIME.

One domain crate, `rp-crypto`, owns every read and change of crypto state;
`rp-jmap` (webmail API), `rp-http` (WKD) and `rp-admin-api` are thin layers
over it, as for mail and calendars. The browser side lives in
`apps/webmail/src/crypto/` of the web repository and does all cryptography
with OpenPGP.js and PKI.js inside a dedicated Web Worker.

**The limit of webmail end-to-end encryption, stated plainly.** The server
that stores the mail also serves the JavaScript that does the
cryptography. A malicious or compromised operator can serve modified code
that reads passphrases, keys and plaintext, and no browser mechanism
prevents it. What this design protects against is everything else: stolen
databases and backups, curious administrators reading mailboxes, transit
through other servers, and malicious message content (section 8). Users
whose threat includes their own mail server must use a desktop client
(Thunderbird, or GnuPG-based clients) for protected mail; RustPost passes
their messages through unchanged.

### In scope

1. **OpenPGP in the webmail**: write PGP/MIME (RFC 3156) signed,
   encrypted, and signed+encrypted; read PGP/MIME and inline PGP (signed
   and encrypted text bodies, `.pgp`/`.gpg`/`.asc` attachments on request);
   verify and show the result; decrypt in the browser.
2. **OpenPGP keys**: generate (v4 Ed25519 + Cv25519, section 2.1), import
   (armored or binary), export public and secret, extend expiry, revoke,
   set default, publish or not.
3. **S/MIME in the webmail** (RFC 8551): import a CA-issued certificate
   with its key (PKCS #12), sign, encrypt, verify, decrypt; show the signer
   certificate, its chain and status; Mozilla email roots shipped with the
   webmail plus roots an administrator adds.
4. **Header protection** (RFC 9788) on everything the webmail writes, and
   reading it on everything it receives (section 4.5).
5. **Key storage**: public keys always on the server; secret keys in the
   browser (IndexedDB, passphrase-protected) and, if the user opts in, as
   escrow on the server.
6. **Publication and discovery**: WKD (advanced and direct paths) for local
   users; recipient lookup in this order: local users, the user's own
   collected and verified keys, contacts and GAL (through the contacts
   design's `keys_for`), WKD of the recipient's domain, and optionally
   keys.openpgp.org (off by default). S/MIME certificates collected from
   verified signed mail and published in the GAL.
7. **Autocrypt Level 1**: the webmail sends `Autocrypt:` headers and the
   server collects incoming ones from authenticated senders (section 4.6);
   gossip and setup messages are not implemented.
8. **Server-side handling**: encrypted bodies are not indexed or scanned,
   previews are empty and the list shows a placeholder, drafts of
   encrypted messages are stored encrypted to the sender, Sent copies are
   encrypted to the sender too.
9. **Administration**: WKD per domain, policy switches (escrow, external
   lookups, key server), S/MIME roots, key counts.

### Out of scope in v1

Server-side signing or encryption on behalf of users (gateway mode); smart
cards, hardware tokens and WebAuthn-bound keys; post-quantum keys (rPGP
and Proton have them behind opt-in switches, but they need v6 keys, which
our correspondents cannot read, section 2.1); OpenPGP v6 key generation; key servers other than WKD and
keys.openpgp.org (no HKP, no SKS); the Web Key Service submission protocol
(keys are published from the webmail only); Autocrypt gossip and Autocrypt
Setup Messages (escrow replaces the latter); search inside encrypted mail;
S/MIME with 3DES or RC2 content, and PKCS #12 files protected with the
legacy PKCS #12 PBE schemes (section 2.1, they get a conversion hint);
organisational key recovery (an administrator can never open a user's
escrow); the Mailvelope client API (section 8.5); Sieve tests on encrypted
content; encrypted calendar invitations.

### Client matrix

| Client | Does its own crypto | Needs from us |
|---|---|---|
| Webmail | Yes, in the browser (this design) | Section 5: raw message download, `Email/import` of a finished message, key storage, lookups, `security` on `Email`, PKI relay |
| Thunderbird (current: 161, ESR 153) | OpenPGP (RNP) and S/MIME (NSS) | Byte-exact pass-through (section 4.1); WKD for our users (it looks keys up by WKD); `Autocrypt:` headers are harmless to it |
| GnuPG-based clients (Mutt, Neomutt, Evolution, KMail, Claws) | OpenPGP via GnuPG 2.4/2.5 | Pass-through; WKD (`gpg --locate-keys`, `auto-key-locate wkd`). GnuPG reads v4 keys only (no v6, section 2.1) |
| Proton Mail (as an outside correspondent) | OpenPGP (OpenPGP.js) | WKD for our users; PGP/MIME it can read. Proton looks up WKD for external recipients **(unverified)** |
| Outlook (classic, Mac) | S/MIME | Pass-through, including `application/pkcs7-mime` opaque messages and `smime.p7m`; certificates in the GAL once LDAP exists (contacts design) |
| Apple Mail (macOS, iOS) | S/MIME | Pass-through |
| Delta Chat, FairEmail, K-9 / Thunderbird for Android | OpenPGP with Autocrypt | Pass-through; their `Autocrypt:` headers are collected for the webmail (section 4.6) |
| keys.openpgp.org | — | We query it only for users who opt in |

---

## 2. Data model

### 2.1 Library and format decisions

**Browser OpenPGP: OpenPGP.js `openpgp` 6.3.3, pinned exactly, its
`openpgp/lightweight` entry.** **Browser S/MIME: PKI.js `pkijs` 4.0.1 with
`asn1js` 4.1.0, pinned exactly, plus our own RSAES-PKCS1-v1_5 code.**
**Browser MIME parsing of decrypted content: `postal-mime` 4.2.1; MIME
writing: our own builder.** **Server: `pgp` (rPGP) 0.21 and `x509-cert`
0.3, behind `rp-crypto`; `sha1` 0.11 for WKD; z-base-32 written by us.**

Evidence, from the npm registry, crates.io and the repositories on
2026-11-28:

| Package | Latest | License (current version) | Finding |
|---|---|---|---|
| `openpgp` (OpenPGP.js) | 6.3.3, 2026-11-20 | `LGPL-3.0+` | Maintained by Proton staff; releases 6.3.0 (2025-12) to 6.3.3. RFC 9580 complete; v6 keys behind `config.v6Keys` (default false, with a warning that compatibility may break). Default generation: `type: 'ecc', curve: 'curve25519Legacy'`, a v4 key. Message level only, no MIME. Web Crypto native for Ed25519, NIST curves, AES-GCM. One runtime dependency, `eckey-utils ^0.7.14` (ISC), which the browser build only reaches through `nodeRequire` (checked in `dist/openpgp.min.mjs`): it is installed, never bundled. Optional peer `@openpgp/web-stream-tools` 0.3.1 (MIT). No install scripts. Argon2 S2K is a WebAssembly module in a lazy chunk (`argon2id.min.mjs`). Audits: Cure53 2014 and Cure53 2018 (v3.0); none of v6 found. Advisories: CVE-2025-47934 (signature spoofing, fixed in 6.1.1), CVE-2023-41037 |
| `@protontech/openpgp` | 6.3.1, 2026-07-31 | `LGPL-3.0+` | Proton's fork, behind upstream. Not used |
| rPGP to WASM, Sequoia to WASM, gopenpgp WASM | — | — | No npm package exists for any of them; Sequoia's pure-Rust backend is marked experimental and variable-time. Not viable without writing and owning a binding |
| `pkijs` | 4.0.1, 2026-10-27 | BSD-3-Clause | Very active (3.4.1 to 4.0.1 in Sept–Oct 2026), ESM only since 4.0. CMS SignedData create/verify (incl. RSA-PSS), EnvelopedData encrypt/decrypt with key transport (RSA-OAEP, RSAES-PKCS1-v1_5 via `useOAEP: false`) and ECDH key agreement; content AES-CBC and AES-GCM only. `CertificateChainValidationEngine` with a PKITS test spec. PKCS #12: PFX/PBES2 only (legacy PBE schemes throw). No audit found |
| `asn1js` | 4.1.0, 2026-11-19 | BSD-3-Clause | Same maintainers; one dependency (`@peculiar/utils`, MIT) |
| `pkijs` dependencies | `bytestreamjs` 3.0.0, `@noble/hashes` 2.4.0, `@peculiar/utils` 4.1.1 | BSD-3-Clause, MIT, MIT | No install scripts |
| `@peculiar/x509` | 3.1.0 | MIT | Certificates and path building, no CMS; nine dependencies including `tsyringe`. Not needed: PKI.js covers both |
| `node-forge` | 1.4.4, 2026-11-23 | `(BSD-3-Clause OR GPL-2.0)` | About twenty advisories between 2026-10-27 and 11-23, among them RSA PKCS #1 v1.5 signature forgery, PKCS #12 MAC forgery and chain-validation bypasses. Rejected |
| `postal-mime` | 4.2.1, 2026-11-10 | MIT-0 | No dependencies, browser-first MIME parser (charsets, encodings, attachments) |
| `pgp` (rPGP) | 0.21.1, 2026-11-11 | MIT OR Apache-2.0 | Pure Rust, RustCrypto/dalek only (its `bzip2` default uses the pure-Rust backend). Parses v4 and v6, verifies signatures. Leaves OpenPGP semantics (expiry, revocation, key flags) to the caller. Audits: Include Security 2019 (with RustCrypto RSA), Radically Open Security for NLnet 2024-12 (CVE-2024-53856/53857, fixed). **Depends on `rsa ^0.9.10`, which carries RUSTSEC-2023-0071 (Marvin timing attack, fixed only in `rsa` 0.10.0 of 2026-11-08)** |
| `rpgpie` | 0.12.1, 2026-10-26 | MIT OR Apache-2.0 | Certificate semantics on top of rPGP; single maintainer, API moves each minor. Not used: we need four facts (section 3.2) |
| `sequoia-openpgp` | 2.5.0, 2026-11-25 | **LGPL-2.0-or-later** | Not on `deny.toml`'s allowlist, and its default backend is Nettle (C). Rejected |
| `x509-cert` | 0.3.1, 2026-11-20 | Apache-2.0 OR MIT | RustCrypto formats; with `der` 0.8.3 |
| `cms` | 0.2.3 (0.3.0-rc.2) | Apache-2.0 OR MIT | Not needed on the server: CMS happens in the browser |
| `pkcs12` | 0.1.0 (0.2.0-rc.0) | Apache-2.0 OR MIT | Parse-only; enough to check that uploaded key bags are encrypted (section 3.2) |
| `sha1` | 0.11.0, 2026-03-27 | MIT OR Apache-2.0 | WKD hash |
| `zbase32` | 0.1.2, 2018 | LGPL-3.0+ | Rejected; z-base-32 is twenty lines of our own (`rp_crypto::wkd::zbase32`) |

Reasons:

- **OpenPGP.js** is the only maintained, complete OpenPGP implementation
  for browsers, and the one Proton ships to millions of users. Its license
  is LGPL-3.0-or-later, which can be combined with our AGPL-3.0-or-later
  webmail. The web repository has **no license policy today**: no checker
  in `.github/workflows/ci.yml`, `package.json` or the lint setup, and no
  LGPL package in `package-lock.json` (432 MIT, 24 Apache-2.0, 19 ISC, 12
  MPL-2.0, 10 BSD-3-Clause, and a few others). Package C adds
  `scripts/check-licenses.mjs` to CI (section 8.6): an allowlist of the
  licenses already present plus **LGPL-3.0-or-later for the package
  `openpgp` only**, by name. LGPL obligations are met because the whole
  webmail source is published under the AGPL (which includes the
  "Corresponding Application Code" LGPL section 4 asks for), OpenPGP.js is
  used unmodified and in its own lazily loaded chunk, and its notice goes
  into the bundled third-party notices file.
- **Key profile: v4, Ed25519 (EdDSALegacy) primary for certification and
  signing, Cv25519 (ECDH) subkey for encryption, expiry three years.** This
  is OpenPGP.js's default. Thunderbird cannot use v6 yet (bug 1871727 is
  still NEW; RNP's RFC 9580 default is unreleased; the March 2026 OpenPGP
  email summit minutes record that Thunderbird "choked on v6 signatures").
  GnuPG 2.5.24 implements v4 and LibrePGP v5 and has "no current plans to
  support v6" (gnupg-users, May 2026). Proton added v6 behind its opt-in
  post-quantum feature (May 2026) and does not expose v6 keys to outside
  users by default. A v6 key would make our users unreadable to most of
  the OpenPGP world; v4 Curve25519 is read by all three. v6 keys are still
  **parsed** (import shows a warning, section 7.4); generating them waits
  for Thunderbird and GnuPG.
- **Secret key protection at rest (escrow and IndexedDB): S2K usage 253
  (AEAD, AES-256-GCM) with Argon2id, t=3, p=4, m=64 MiB** (RFC 9580
  §3.7.1.4 and §5.5.3; OpenPGP.js `aeadProtect: true`, `s2kType: argon2`,
  `s2kArgon2Params: {passes: 3, parallelism: 4, memoryExponent: 16}`).
  Two reasons. A database thief attacks the passphrase offline, and Argon2
  makes each guess cost 64 MiB of memory, where iterated-salted SHA-256
  costs microseconds. And RFC 9580 §13.7 warns that CFB-protected keys
  (usage 254) let an attacker with **write** access corrupt the key so that
  using it leaks secret data; AEAD detects any change. **Export** for other
  programs re-protects with the iterated-salted S2K (usage 254, count
  65011712, AES-256), which GnuPG and Thunderbird import; AEAD-protected v4
  keys are not portable (OpenPGP.js even has a
  `parseAEADEncryptedV4KeysAsLegacy` switch for the conflicting LibrePGP
  format). Argon2 runs as WebAssembly, which needs `'wasm-unsafe-eval'`
  in the page's CSP (section 8.6).
- **S/MIME private key at rest: PKCS #12 with PBES2 (PBKDF2-HMAC-SHA-256,
  600,000 iterations, AES-256-CBC) for both bags, and a MacData of
  HMAC-SHA-256 with 600,000 PKCS #12 KDF iterations.** The MAC detects
  tampering; its iteration count matters because a cheap MAC is a fast
  passphrase oracle. Web Crypto has no Argon2, and the brief keeps the
  S/MIME bundle a standard PKCS #12, so S/MIME escrow is weaker against
  offline guessing than OpenPGP escrow (section 8.1 says so to the user).
- **S/MIME algorithms sent**: signatures RSA PKCS #1 v1.5 with SHA-256 for
  RSA certificates, ECDSA P-256 with SHA-256 for EC certificates (RFC 8551
  MUST- and MUST respectively; PKCS #1 v1.5 is what every target client
  verifies). Content encryption **AES-256-CBC EnvelopedData**: RFC 8551
  makes AES-GCM AuthEnvelopedData a MUST, but Thunderbird only learned to
  decrypt it in bug 1835697 (fixed for 154, July 2026) and cannot send it,
  and Outlook and Apple Mail support is **(unverified)**. Key transport
  **RSAES-PKCS1-v1_5** for RSA recipients and ECDH P-256 (RFC 5753) for EC
  recipients. We accept on receipt: AES-CBC and AES-GCM (EnvelopedData and
  AuthEnvelopedData), RSA PKCS #1 v1.5 and RSA-OAEP, ECDH P-256, signatures
  RSA PKCS #1 v1.5, RSA-PSS, ECDSA P-256/P-384.
- **Own RSAES-PKCS1-v1_5.** Browsers' Web Crypto does not implement
  RSAES-PKCS1-v1_5, and PKI.js calls `subtle.decrypt` with it, so neither
  reading nor writing the most common S/MIME key transport works out of the
  box. We write `crypto/smime/rsa-pkcs1.ts` (about 250 lines with tests):
  RSA with `BigInt` and the CRT, PKCS #1 v1.5 padding, and the RFC 3218
  countermeasure on decryption (a bad padding yields a random content key,
  so failure only shows when the content does not decrypt). It is plugged
  into PKI.js through its crypto engine hook. Its timing is not constant;
  section 8.2 explains why that is acceptable in a browser.
- **No legacy PKCS #12 PBE.** Files from Windows "TripleDES-SHA1" exports
  and OpenSSL 1.x defaults (3DES key bag, RC2-40 certificate bag) fail in
  PKI.js. The import dialog detects the OIDs and shows the conversion
  command (`openssl pkcs12 -in old.p12 -legacy -nodes | openssl pkcs12
  -export -out new.p12`, section 7.4). Writing 3DES and RC2 ourselves for
  an import format is not worth the code.
- **MIME in the browser.** Verifying `multipart/signed` needs the exact
  bytes of the signed part, so the webmail splits raw messages itself
  (`crypto/mime/split.ts`, a boundary scanner over bytes, about 200 lines).
  Decoding decrypted content (charsets, transfer encodings, attachments)
  uses `postal-mime`. Writing uses our own builder (`crypto/mime/build.ts`,
  about 400 lines): we need byte-level control (CRLF, 7-bit only, line
  length) because the bytes we sign are the bytes that travel.
- **rPGP on the server**, only to check what users publish and what lookups
  return (fingerprint, user IDs whose self-signatures verify, expiry,
  revocation, encryption capability) and to cut WKD exports down to one
  address. The rest of OpenPGP stays in the browser. `deny.toml` gains
  `{ crate = "pgp", wrappers = ["rp-crypto"] }` and an advisory entry for
  RUSTSEC-2023-0071 with the reason "rp-crypto never decrypts with RSA:
  it parses certificates and verifies self-signatures; remove when rPGP
  moves to rsa 0.10". Expiry and revocation are computed by our own code
  over rPGP's packets (section 3.2), about 300 lines; that is narrower and
  steadier than adopting `rpgpie`.
- **`x509-cert` on the server**, to check what users publish (the
  certificate's addresses, validity, key usage) and to read the names of
  the server's own TLS certificate for the DNS check (section 6.2). No
  chain validation happens on the server.

`rp-crypto` depends on `pgp`, `x509-cert`, `der`, `pkcs12`, `sha1`, and on
the workspace's `hickory-resolver`, `rustls`, `tokio-rustls`,
`webpki-roots` and `hyper` (with its `client` feature added) for lookups.
No other crate may import `pgp`, `x509-cert` or `pkcs12`.

### 2.2 What lives where

| Data | Where | Readable by the server |
|---|---|---|
| Own public keys and certificates | `crypto_key.public_data` | Yes (public) |
| Own secret keys, escrowed (opt-in) | `crypto_key.secret_data` | Only as ciphertext; the passphrase never leaves the browser |
| Own secret keys, this browser | IndexedDB `rustpost-crypto` of the origin, same protection as escrow | No (never sent) |
| Unlocked secret keys | Memory of the crypto Worker, for the unlock period | No |
| Passphrases | Nowhere. Typed, used, dropped | No |
| Peer keys and Autocrypt state | `crypto_peer_key`, `crypto_autocrypt_peer` | Yes (public keys; the social graph is metadata) |
| Remote lookup results | `crypto_lookup_cache`, at most 24 hours | Yes |
| Settings and policy | `crypto_settings`, `crypto_policy`, `domain.wkd` | Yes |
| Decrypted message content | Memory of the tab only (section 7.3); never IndexedDB, never the server | No |

### 2.3 Tables

Migration `0014_crypto.sql` (work package A). Times are Unix seconds in
`BIGINT`; ids of per-account rows come from the account's change sequence;
per-account tables start with `account_id`.

```sql
-- Keys whose secret part belongs to the account: OpenPGP certificates and
-- S/MIME certificates. The secret part is only ever stored as the
-- passphrase-protected bundle the browser produced (docs/crypto.md 2.1).
CREATE TABLE crypto_key (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    -- 'openpgp' or 'smime'.
    kind TEXT NOT NULL,
    -- OpenPGP: v4 40 / v6 64 uppercase hex. S/MIME: SHA-256 of the
    -- certificate DER, 64 uppercase hex.
    fingerprint TEXT NOT NULL,
    -- OpenPGP: binary transferable public key, normalised by rp-crypto
    -- (secret packets refused, section 3.2). S/MIME: certificate DER.
    public_data BYTEA NOT NULL,
    -- S/MIME: the intermediate certificates the user supplied, each DER,
    -- concatenated (DER is self-delimiting). NULL for OpenPGP.
    chain_data BYTEA,
    -- The escrow, or NULL. 'openpgp-tsk' (binary transferable secret key,
    -- every secret packet protected) or 'pkcs12'.
    secret_data BYTEA,
    secret_format TEXT,
    -- Facts rp-crypto read from public_data (never from the client).
    algorithm TEXT NOT NULL,            -- 'ed25519+cv25519', 'rsa3072', 'ecdsa-p256' …
    user_ids TEXT NOT NULL,             -- JSON array of strings
    key_created_at BIGINT NOT NULL,
    expires_at BIGINT,                  -- NULL: does not expire
    revoked_at BIGINT,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    -- Published: WKD and GAL for OpenPGP, GAL for S/MIME.
    publish BOOLEAN NOT NULL DEFAULT TRUE,
    label TEXT NOT NULL DEFAULT '',
    -- False until the account's published keys reached the GAL after the
    -- last change (section 3.4).
    directory_synced BOOLEAN NOT NULL DEFAULT FALSE,
    added_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    modseq BIGINT NOT NULL,
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, kind, fingerprint)
);
-- At most one default per kind.
CREATE UNIQUE INDEX crypto_key_default ON crypto_key (account_id, kind) WHERE is_default;

-- The account's addresses a key binds (a verified user ID or a SAN), with
-- what WKD serves for that address. Rebuilt whenever the key changes.
CREATE TABLE crypto_key_address (
    account_id TEXT NOT NULL REFERENCES account (id),
    key_id BIGINT NOT NULL,
    -- Lowercase.
    address TEXT NOT NULL,
    domain TEXT NOT NULL,
    -- z-base-32 of SHA-1 of the local part with ASCII lowercased (WKD).
    wkd_hash TEXT NOT NULL,
    -- OpenPGP only: the certificate cut to this address (section 4.2).
    wkd_data BYTEA,
    PRIMARY KEY (account_id, key_id, address)
);
CREATE INDEX crypto_key_address_wkd ON crypto_key_address (domain, wkd_hash);
CREATE INDEX crypto_key_address_address ON crypto_key_address (address);

-- Public keys of other people that the account keeps: imported by hand,
-- collected from Autocrypt or from verified S/MIME signatures, or pinned
-- when the user first encrypted to a looked-up key.
CREATE TABLE crypto_peer_key (
    account_id TEXT NOT NULL REFERENCES account (id),
    id BIGINT NOT NULL,
    kind TEXT NOT NULL,
    -- Lowercase.
    address TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    public_data BYTEA NOT NULL,
    chain_data BYTEA,
    -- 'import', 'autocrypt', 'smime' or 'lookup'.
    source TEXT NOT NULL,
    -- The user compared the fingerprint, or trusted this certificate.
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at BIGINT,
    revoked_at BIGINT,
    first_seen_at BIGINT NOT NULL,
    last_seen_at BIGINT NOT NULL,
    modseq BIGINT NOT NULL,
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, kind, address, fingerprint)
);
CREATE INDEX crypto_peer_key_address ON crypto_peer_key (account_id, address);

-- Autocrypt Level 1 peer state, one row per peer address (section 4.6).
CREATE TABLE crypto_autocrypt_peer (
    account_id TEXT NOT NULL REFERENCES account (id),
    address TEXT NOT NULL,
    last_seen BIGINT NOT NULL,
    autocrypt_timestamp BIGINT NOT NULL,
    -- The crypto_peer_key row holding the key.
    peer_key_id BIGINT NOT NULL,
    -- 'mutual' or 'nopreference'.
    prefer_encrypt TEXT NOT NULL,
    PRIMARY KEY (account_id, address)
);

-- Delivered messages the Autocrypt worker must look at (section 4.6).
-- Written in the transaction that delivers the email.
CREATE TABLE crypto_inbox (
    account_id TEXT NOT NULL REFERENCES account (id),
    email_id BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0,
    lease_owner TEXT,
    lease_expires_at BIGINT,
    -- 'pending', 'done' or 'failed'.
    state TEXT NOT NULL DEFAULT 'pending',
    PRIMARY KEY (account_id, email_id)
);
CREATE INDEX crypto_inbox_due ON crypto_inbox (created_at) WHERE state = 'pending';

-- Per-user settings. No row: every default.
CREATE TABLE crypto_settings (
    account_id TEXT PRIMARY KEY REFERENCES account (id),
    -- 'openpgp' or 'smime': what a new message uses when both exist.
    default_kind TEXT NOT NULL DEFAULT 'openpgp',
    sign_by_default BOOLEAN NOT NULL DEFAULT FALSE,
    encrypt_by_default BOOLEAN NOT NULL DEFAULT FALSE,
    autocrypt_send BOOLEAN NOT NULL DEFAULT TRUE,
    autocrypt_collect BOOLEAN NOT NULL DEFAULT TRUE,
    lookup_wkd BOOLEAN NOT NULL DEFAULT TRUE,
    lookup_keyserver BOOLEAN NOT NULL DEFAULT FALSE,
    -- 5, 15, 60 or 0 (until the session ends).
    unlock_minutes BIGINT NOT NULL DEFAULT 15,
    smime_hide_subject BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at BIGINT NOT NULL,
    modseq BIGINT NOT NULL
);

-- Server-wide policy, one row, always id 1 (like antispam_settings).
CREATE TABLE crypto_policy (
    id BIGINT PRIMARY KEY,
    allow_escrow BOOLEAN NOT NULL DEFAULT TRUE,
    allow_external_lookup BOOLEAN NOT NULL DEFAULT TRUE,
    allow_keyserver BOOLEAN NOT NULL DEFAULT TRUE,
    -- Grows with every change here or to crypto_trust_root, so nodes
    -- poll one number.
    revision BIGINT NOT NULL DEFAULT 0,
    updated_at BIGINT NOT NULL DEFAULT 0
);
INSERT INTO crypto_policy (id) VALUES (1);

-- WKD publication per domain. On by default: nothing is published until a
-- user publishes a key.
ALTER TABLE domain ADD COLUMN wkd BOOLEAN NOT NULL DEFAULT TRUE;

-- S/MIME trust anchors an administrator added (an internal CA), besides
-- the Mozilla email roots the webmail ships.
CREATE TABLE crypto_trust_root (
    id TEXT PRIMARY KEY,                -- UUID v7, 32 hex digits
    fingerprint TEXT NOT NULL UNIQUE,   -- SHA-256 of the DER, uppercase hex
    subject TEXT NOT NULL,
    der BYTEA NOT NULL,
    not_after BIGINT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at BIGINT NOT NULL
);

-- Results of remote key lookups (WKD, keys.openpgp.org), shared by the
-- organisation's users so a recipient is fetched once.
CREATE TABLE crypto_lookup_cache (
    org_id TEXT NOT NULL REFERENCES org (id),
    -- 'wkd' or 'vks'.
    source TEXT NOT NULL,
    address TEXT NOT NULL,
    -- 'found', 'not_found' or 'error'.
    status TEXT NOT NULL,
    data BYTEA,
    -- WKD: 'advanced' or 'direct'.
    method TEXT,
    fetched_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (org_id, source, address)
);
CREATE INDEX crypto_lookup_cache_expires ON crypto_lookup_cache (expires_at);

-- OCSP answers, CRLs and issuer certificates fetched for the webmail.
CREATE TABLE crypto_pki_cache (
    -- SHA-256 hex of kind, URL and (OCSP) request body.
    key TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    data BYTEA,
    fetched_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
);
CREATE INDEX crypto_pki_cache_expires ON crypto_pki_cache (expires_at);
```

**Change log.** Crypto changes reserve from `account.change_seq` and write
`change_log` rows with the ops `c`, `u`, `d`:

| `kind` | `object_id` | Logged when |
|---|---|---|
| `crypto_key` | key id | An own key is added, changed (publish, default, label, escrow, a new public key with the same fingerprint) or removed |
| `crypto_peer_key` | peer key id | A peer key is added, changed (`verified`, a newer copy, Autocrypt) or removed |
| `crypto_settings` | 0 | Settings change |

The JMAP states of `CryptoKey`, `PeerKey` and `CryptoSettings` are
`account_state.state_seq` of these kinds, as for mail.

**Delivery flag.** `NewEmail` gains `crypto_inbox: bool`. `Mail::deliver`
sets it when the message has a top-level `Autocrypt` field; the store's
`deliver` inserts the `crypto_inbox` row in the same transaction when the
flag is set **or** when a `crypto_autocrypt_peer` row exists for the
account and the lowercase `From` address (one indexed lookup; Autocrypt
needs `last_seen` from messages without the header too, section 4.6).
Junk deliveries, IMAP APPEND and drafts never get a row.

**`MessageMeta` gains `protection`.** `rp_mime::parse` classifies every
message as it caches its metadata (section 4.1); the field is
`#[serde(default)]`, so metadata cached before this change reads as
`None` (shown as plain). No backfill: old protected mail shows its
attachments as before until it is opened in the webmail, which detects
protection itself anyway.

### 2.4 Limits

| Limit | Value | Reported as |
|---|---|---|
| Own keys per account (both kinds) | 20 | JMAP `overQuota` |
| Public key or certificate with chain | 256 KiB | `tooLarge` |
| Escrow bundle | 256 KiB | `tooLarge` |
| User IDs per OpenPGP key | 50 | `invalidProperties` |
| Peer keys per account | 5,000; the least recently seen `autocrypt` and `lookup` rows go first, `import` and `verified` rows never | `overQuota` only when all are protected |
| Peer key size | 64 KiB | `tooLarge` |
| `Autocrypt` header value | 32 KiB; larger headers are ignored | — |
| Addresses per `KeyLookup/get` | 50 | `requestTooLarge` |
| Remote lookups per user | 30 per minute and 300 per hour, per node | per-address status `rateLimited` |
| Remote fetches per destination host | 20 per minute per node | status `rateLimited` |
| Remote response size | WKD and VKS 256 KiB; OCSP 64 KiB; issuer certificate 64 KiB; CRL 4 MiB | status `tooLarge` |
| Remote timeouts | DNS 3 s, connect 3 s, whole request 8 s | status `error` |
| Lookup cache | found 24 h, not found 4 h, error 15 min | — |
| PKI cache | OCSP until `nextUpdate`, at most 24 h; CRL until `nextUpdate`, at most 24 h; issuer certificates 7 days | — |
| `CryptoPki/fetch` | 10 requests per call, 120 per user per hour | `requestTooLarge`, per-request `rateLimited` |
| WKD requests | 120 per minute per client IP, per node | HTTP 429 |
| Message size for browser crypto | 64 MiB raw; decompressed OpenPGP data 64 MiB (`maxDecompressedMessageSize`) | the banner says "too large" |
| Encrypted draft autosave | every 30 s while dirty (plain drafts keep 3 s) | — |

Crypto data does not count against the mail quota in v1.

### 2.5 Deleting an account

`delete_account` gains, before the existing table loop (the list of
tables deleted `WHERE account_id = $1`): `crypto_inbox`,
`crypto_autocrypt_peer`, `crypto_peer_key`, `crypto_key_address`,
`crypto_key`, `crypto_settings`, in that order. WKD stops answering for the
account's addresses in the same transaction. Directory keys go with the
directory entry, which the contacts design deletes (its section 2.12).
`crypto_lookup_cache` is per organisation and simply expires.

Removing an alias needs no crypto step: WKD and lookups join
`crypto_key_address` with `address` on both `address` and `account_id`
(section 4.2), so a removed or reassigned alias stops serving the old
owner's key at once; the stale row is dropped the next time the key
changes or by the daily purge.

### 2.6 Multi-node safety

- All state is in PostgreSQL. Memory holds only caches that a restart can
  lose: the policy (re-read every 30 seconds by `revision`, as antispam
  does), rate-limit buckets (per node, behind `rp_mail::RateLimiter`, as
  `FreeBusy/get` does), and resolved roots for lookups.
- Every per-account write reserves from `change_seq`, which serialises
  writes to one account; the default-key uniqueness and the limits are
  checked inside that transaction.
- `crypto_inbox` is claimed with `FOR UPDATE SKIP LOCKED` and a lease, like
  `calendar_imip_inbox`.
- The daily purge (expired cache rows, finished `crypto_inbox` rows older
  than a day, stale `crypto_key_address` rows) runs under the `job_lease`
  name `crypto-purge`.
- Lookup cache writes are upserts; two nodes fetching the same address at
  once both write, and the later answer wins. That costs one extra fetch,
  never a wrong answer.

---

## 3. Domain API

| Crate | Role | Depends on |
|---|---|---|
| `rp-crypto` (new) | The crypto domain: the only API that reads or changes crypto state. Key inspection (rPGP, x509-cert), WKD, lookups and the fetcher, Autocrypt, the PKI relay, workers | `rp-store`, `rp-mail`, `rp-mime`, `rp-mailauth`, `rp-core`, `pgp`, `x509-cert`, `der`, `pkcs12`, `sha1`, `hickory-resolver`, `rustls`, `tokio-rustls`, `webpki-roots`, `hyper` |

`rp-jmap` gains the methods of section 5, calling only `rp-crypto` (and
`rp-mail` for `Email/import`). `rp-http` mounts the WKD routes. The store
gets a third trait so crypto code does not touch the mail trait:

```rust
// rp-store/src/crypto.rs — implemented by rp-store-postgres.
#[async_trait]
pub trait CryptoStore: Send + Sync + 'static { /* one method per operation below */ }
```

Only `rp-crypto` may call it.

### 3.1 `rp-crypto`

```rust
#[derive(Clone)]
pub struct Crypto { /* store, mail, fetcher, directory, policy cache, config */ }

pub struct Config {
    /// The authserv-id our Authentication-Results fields carry (Autocrypt trust).
    pub authserv_id: String,
    /// Lookups may reach loopback and private addresses. Tests only.
    pub allow_private_fetch: bool,
    /// Extra roots for lookups (tests, closed networks); webpki-roots otherwise.
    pub fetch_roots: Vec<rustls_pki_types::CertificateDer<'static>>,
    /// Resolver for lookups; None: the system's.
    pub nameservers: Option<Vec<std::net::SocketAddr>>,
}

pub enum KeyKind { OpenPgp, Smime }

/// The passphrase-protected secret part, exactly as the browser made it.
pub struct SecretBundle { pub format: SecretFormat /* OpenPgpTsk | Pkcs12 */, pub data: Vec<u8> }

pub struct OwnKey {
    pub id: KeyId, pub kind: KeyKind, pub fingerprint: String,
    pub public: Vec<u8>, pub chain: Vec<Vec<u8>>,
    pub has_secret: bool,
    pub info: KeyInfo, pub addresses: Vec<String>,
    pub is_default: bool, pub publish: bool, pub label: String,
    pub added_at: i64, pub updated_at: i64, pub modseq: Seq,
}

/// What rp-crypto read from a key. Never taken from the client.
pub struct KeyInfo {
    pub algorithm: String,
    pub user_ids: Vec<String>,          // OpenPGP: verified user IDs; S/MIME: subject + SAN emails
    pub emails: Vec<String>,            // lowercase addresses those bind
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub can_encrypt: bool,
    pub can_sign: bool,
    pub version: u8,                    // OpenPGP 4 or 6; S/MIME 3 (X.509 v3)
}
impl KeyInfo { pub fn status(&self, now: i64) -> KeyStatus /* Active | Expired | Revoked */; }

pub struct NewKey {
    pub kind: KeyKind, pub public: Vec<u8>, pub chain: Vec<Vec<u8>>,
    pub secret: Option<SecretBundle>,
    pub publish: bool, pub is_default: bool, pub label: String,
}
pub struct KeyChange {
    /// A newer copy of the same key (new expiry, revocation, user IDs).
    pub public: Option<Vec<u8>>,
    /// Some(None) removes the escrow.
    pub secret: Option<Option<SecretBundle>>,
    pub publish: Option<bool>, pub is_default: Option<bool>, pub label: Option<String>,
}

pub struct PeerKey {
    pub id: PeerKeyId, pub kind: KeyKind, pub address: String, pub fingerprint: String,
    pub public: Vec<u8>, pub chain: Vec<Vec<u8>>, pub source: PeerSource /* Import | Autocrypt | Smime | Lookup */,
    pub verified: bool, pub info: KeyInfo,
    pub autocrypt: Option<AutocryptState>,
    pub first_seen_at: i64, pub last_seen_at: i64, pub modseq: Seq,
}
pub struct AutocryptState { pub last_seen: i64, pub autocrypt_timestamp: i64, pub prefer_encrypt: PreferEncrypt }

pub enum LookupSource { Local, Peer, Contact, Directory, Wkd, Vks }
pub struct Candidate {
    pub kind: KeyKind, pub source: LookupSource, pub fingerprint: String,
    pub public: Vec<u8>, pub chain: Vec<Vec<u8>>, pub info: KeyInfo,
    pub peer_key: Option<PeerKeyId>, pub verified: bool, pub fetched_at: Option<i64>,
}
pub enum RemoteStatus { Found, NotFound, Error, RateLimited, TooLarge, Skipped, Disabled, Cached }
pub struct Lookup {
    pub address: String,
    pub candidates: Vec<Candidate>,     // in the order of section 4.3
    pub wkd: RemoteStatus, pub vks: RemoteStatus, pub contacts: ContactsStatus /* Used | Unavailable */,
    pub autocrypt: Option<AutocryptState>,
}

pub struct PkiRequest { pub kind: PkiKind /* Ocsp | Crl | CaIssuers */, pub url: String, pub body: Option<Vec<u8>> }
pub struct PkiResponse { pub status: RemoteStatus, pub content_type: Option<String>, pub data: Option<Vec<u8>> }

impl Crypto {
    pub fn new(store: Arc<dyn CryptoStore>, mail: Mail, config: Config) -> anyhow::Result<Self>;
    /// The seam to the contacts design (section 3.4). Without it, lookups
    /// skip contacts and GAL publication is a no-op.
    pub fn with_directory(self, directory: Arc<dyn Directory>) -> Self;

    // --- own keys --------------------------------------------------------
    pub async fn keys(&self, actor: &Account) -> Result<Vec<OwnKey>>;
    pub async fn key(&self, actor: &Account, id: KeyId) -> Result<OwnKey>;
    /// Inspects, checks the binding to the account's addresses, the escrow
    /// rules and the limits; stores; rebuilds crypto_key_address; publishes.
    pub async fn add_key(&self, actor: &Account, new: NewKey) -> Result<OwnKey>;
    pub async fn update_key(&self, actor: &Account, id: KeyId, change: KeyChange) -> Result<OwnKey>;
    pub async fn remove_key(&self, actor: &Account, id: KeyId) -> Result<()>;
    /// Only the owner, only on explicit request (JMAP `secretKey`).
    pub async fn secret(&self, actor: &Account, id: KeyId) -> Result<Option<SecretBundle>>;

    // --- peer keys -------------------------------------------------------
    pub async fn peer_keys(&self, actor: &Account, address: Option<&str>) -> Result<Vec<PeerKey>>;
    pub async fn add_peer_key(&self, actor: &Account, kind: KeyKind, address: &str,
                              public: Vec<u8>, chain: Vec<Vec<u8>>, source: PeerSource,
                              verified: bool) -> Result<PeerKey>;     // upsert by fingerprint
    pub async fn set_peer_verified(&self, actor: &Account, id: PeerKeyId, verified: bool) -> Result<PeerKey>;
    pub async fn remove_peer_key(&self, actor: &Account, id: PeerKeyId) -> Result<()>;

    // --- lookup (section 4.3) ---------------------------------------------
    pub async fn lookup(&self, actor: &Account, addresses: &[String], kinds: &[KeyKind],
                        remote: bool) -> Result<Vec<Lookup>>;
    /// Own keys, peer keys, then (if the user enabled it) VKS by fingerprint.
    pub async fn lookup_fingerprints(&self, actor: &Account, fingerprints: &[String])
        -> Result<Vec<Lookup>>;

    // --- publication -------------------------------------------------------
    /// WKD answer for one address hash of one local domain (section 4.2).
    pub async fn wkd(&self, domain: &str, hash: &str) -> Result<Option<Vec<u8>>>;
    pub async fn wkd_enabled(&self, domain: &str) -> Result<bool>;

    // --- settings and policy ------------------------------------------------
    pub async fn settings(&self, actor: &Account) -> Result<Settings>;
    pub async fn set_settings(&self, actor: &Account, change: SettingsChange) -> Result<Settings>;
    pub async fn policy(&self) -> Result<Policy>;
    pub async fn set_policy(&self, change: PolicyChange) -> Result<Policy>;          // admin API
    pub async fn set_domain_wkd(&self, domain: &str, on: bool) -> Result<()>;      // admin API

    // --- S/MIME trust anchors (admin) and the PKI relay ---------------------
    pub async fn trust_roots(&self) -> Result<Vec<TrustRoot>>;
    pub async fn add_trust_root(&self, der: Vec<u8>, note: String) -> Result<TrustRoot>;
    pub async fn remove_trust_root(&self, id: &str) -> Result<()>;
    pub async fn pki_fetch(&self, actor: &Account, requests: Vec<PkiRequest>) -> Result<Vec<PkiResponse>>;

    // --- administration ----------------------------------------------------
    pub async fn stats(&self, domains: Option<&[String]>) -> Result<Vec<DomainStats>>;
    pub async fn key_counts(&self, accounts: &[AccountId]) -> Result<Vec<(AccountId, KeyCounts)>>;
    /// Deletes every escrow; answers how many (admin, after confirmation).
    pub async fn purge_escrow(&self) -> Result<u64>;

    // --- workers, run by the node's scheduler role -------------------------
    pub async fn run_inbox(&self, node: &str) -> Result<usize>;
    pub async fn purge(&self, now: i64) -> Result<u64>;
}
```

`CryptoError` has the shape of `MailError`: `NotFound`, `Forbidden`,
`Refused(Refusal)`, `Invalid(KeyError)`, `Store`, `Mail`. `Refusal`
values: `TooManyKeys`, `TooLarge`, `NoOwnAddress` (the key binds none of
the account's addresses), `SecretPacketInPublic`, `UnprotectedSecret`,
`FingerprintMismatch` (an update with a different key), `AlreadyExists {
existing: KeyId }`, `EscrowDisabled`, `CannotEncrypt` (no usable
encryption subkey or no `keyEncipherment`/`keyAgreement`), `NotEmailCert`
(S/MIME certificate without `emailProtection` EKU when an EKU is
present), `TooManyPeerKeys`, `KeyserverDisabled`, `LookupDisabled`. Each
protocol maps them to its own errors (section 5.9).

### 3.2 Key inspection (`rp_crypto::openpgp`, `rp_crypto::x509`, `rp_crypto::wkd`)

Pure functions, no I/O. They are the contract between packages A and B.

```rust
pub mod openpgp {
    /// Armored or binary transferable public key. Refuses secret packets
    /// (`SecretPacketInPublic`), more than one primary key, keys without a
    /// verified self-signed user ID, RSA under 2048 bits, and keys whose
    /// primary-key self-signature does not verify.
    pub fn inspect(data: &[u8], now: i64) -> Result<(KeyInfo, Vec<u8> /* normalised binary */), KeyError>;
    /// The certificate cut to what WKD serves for `address`: primary key,
    /// direct-key and revocation signatures, the user IDs whose address is
    /// `address` with their self-signatures, valid subkeys with binding
    /// signatures. Third-party certifications and other user IDs are dropped.
    pub fn for_address(data: &[u8], address: &str) -> Result<Vec<u8>, KeyError>;
    /// Every secret key packet uses S2K usage 253, 254 or 255 (encrypted).
    pub fn check_protected_secret(data: &[u8]) -> Result<KeyInfo, KeyError>;
    /// The public part of a transferable secret key, for comparing fingerprints.
    pub fn public_of_secret(data: &[u8]) -> Result<Vec<u8>, KeyError>;
}
pub mod x509 {
    /// Certificate DER (or PEM). Addresses from SAN rfc822Name and, as RFC
    /// 8550 requires receivers to accept, the PKCS #9 emailAddress in the
    /// subject. Checks validity dates, key usage (digitalSignature for
    /// signing, keyEncipherment or keyAgreement for encryption) and, when an
    /// EKU is present, emailProtection. No chain validation.
    pub fn inspect(der: &[u8], now: i64) -> Result<KeyInfo, KeyError>;
    /// The PFX parses and every key bag in it is a pkcs8ShroudedKeyBag
    /// (encrypted). Nothing else can be checked without the passphrase.
    pub fn check_protected_pkcs12(pfx: &[u8]) -> Result<(), KeyError>;
    /// DNS names in a certificate's SAN (for the admin DNS check).
    pub fn dns_names(der: &[u8]) -> Vec<String>;
}
pub mod wkd {
    /// Lowercases ASCII only (as the draft says), SHA-1, z-base-32: 32 characters.
    pub fn hash(local_part: &str) -> String;
    pub fn zbase32(bytes: &[u8]) -> String;   // alphabet ybndrfg8ejkmcpqxot1uwisza345h769
}
```

OpenPGP semantics we compute ourselves over rPGP packets, following RFC
9580 §5.2.3 and §10: the newest valid self-signature on the primary key
(direct-key or primary user ID binding) gives the key expiration time and
key flags; a valid key revocation signature (type 0x20) revokes; a subkey
is usable for encryption when its newest valid binding signature (0x18)
has the encrypt flags, it is not expired and not revoked (0x28); user IDs
count only with a valid self-signature and without a later valid
certification revocation (0x30). `KeyInfo.emails` are the addr-specs of
those user IDs, lowercased. The test vector `Joe.Doe` →
`iy9q119eutrkn8s1mk4r39qejnbu3n5q` from the WKD draft pins `wkd::hash`.

What the server cannot check: that a PKCS #12 escrow really contains the
private key of the published certificate, when the certificate bag is
encrypted (PKI.js writes it encrypted). The browser is the only party
that could lie about that, and it would only hurt its own user. An
OpenPGP escrow is checked: `public_of_secret` must have the published
fingerprint.

### 3.3 The Autocrypt and trust helpers

`rp-calendar`'s `sched/trust.rs` (the evaluation of our own
`Authentication-Results` fields) moves to `rp_mailauth::trust`, unchanged;
`rp-calendar` re-exports it. Both features need the same answer to "did
this message really come from the domain of its `From`", and crypto must
not depend on the calendar. Package A does the move.

```rust
pub mod autocrypt {
    pub struct Header { pub addr: String, pub prefer_encrypt: PreferEncrypt, pub keydata: Vec<u8> }
    /// The message's Autocrypt header per Level 1 §2.1: exactly one field
    /// whose `addr` equals the From address; unknown critical attributes
    /// (not starting with `_`) make it invalid. None otherwise.
    pub fn header(raw: &[u8], meta: &MessageMeta) -> Option<Header>;
    /// The peer-state update of Level 1 §2.3, pure.
    pub fn update(state: Option<&AutocryptState>, header: Option<&Header>,
                  effective_date: i64) -> Update;
}
```

### 3.4 The contacts seam

Lookups consult contacts and the GAL, and publication writes the GAL, only
through the interface the contacts design names: `rp_contacts::Contacts::
keys_for` and `Contacts::publish_directory_keys` (`docs/contacts.md`
section 3.5). `rp-crypto` does not depend on `rp-contacts`; it declares
the trait it needs and the `rustpost` binary implements it with a
ten-line adapter over `rp_contacts::Contacts`:

```rust
#[async_trait]
pub trait Directory: Send + Sync + 'static {
    /// Keys stored in the user's contacts (vCard KEY) and the GAL for these
    /// addresses: whatever `Contacts::keys_for(account, addresses)` returns.
    async fn keys_for(&self, account: &Account, addresses: &[String])
        -> anyhow::Result<Vec<ContactKey>>;
    /// Replaces the account's published keys in its directory entry:
    /// `Contacts::publish_directory_keys`. Media types
    /// 'application/pgp-keys' (binary OpenPGP) and 'application/pkix-cert'.
    async fn publish(&self, account: &Account, keys: Vec<DirectoryKey>) -> anyhow::Result<()>;
}
pub struct ContactKey { pub address: String, pub media_type: String, pub data: Vec<u8>,
                        pub origin: ContactOrigin /* Personal | Shared | Directory */ }
pub struct DirectoryKey { pub media_type: String, pub data: Vec<u8> }
```

**Degrading.** Without `with_directory` (contacts not built yet), or when
the adapter fails, `lookup` skips step 3 and says `contacts:
"unavailable"`. Local users' keys are still found, because step 1 reads
`crypto_key` directly. Contact keys are only candidates either way: the
browser validates every key it uses (section 4.3).

**What is published, and when.** For every own key with `publish` and
status active: OpenPGP `for_address(<primary address>)`, or the S/MIME
certificate. After each committed key change, `rp-crypto` calls
`Directory::publish` with the account's whole set (a replacement, so
repeating it is harmless) and then sets `crypto_key.directory_synced` on
the account's keys. A change sets it false in its own transaction, so a
failed or skipped publish (no directory yet, a crash in between) is
retried by the daily purge for every account that still has a false row.
The contacts design owns how its GAL tokens move (its section 2.8:
`directory_key` rows move the entry's `modseq`).

---

## 4. Protocol surfaces

### 4.1 Pass-through: what must stay byte for byte

Every path a message can take through the server was read for what it
does to the bytes:

| Path | What it does | Effect on signatures |
|---|---|---|
| Inbound SMTP (`rp-smtp`) | Prepends `Return-Path`, `Received`, `Authentication-Results`, `X-Spam-Status`; strips forged `Authentication-Results` naming our host (top-level header block only, `rp_antispam::strip_forged_results`); the body is stored as received | None: PGP/MIME and S/MIME signatures cover body parts, never the top-level header block; RFC 9788 inner headers live in the body |
| Submission (587/465) | Prepends `Received`, adds `Date` and `Message-ID` when missing, removes `Bcc` (top-level header filter, `filter_headers`); body unchanged | None |
| JMAP `EmailSubmission/set` | `rp_mime::remove_header(raw, "Bcc")`: top-level header block only | None |
| `Mail::submit` | Line endings to CRLF (`crlf`, whole message), then DKIM-signs by prepending `DKIM-Signature` | CRLF normalisation is what RFC 3156 and RFC 8551 canonicalisation require anyway; a correctly built message (7-bit, CRLF) is unchanged |
| Local delivery (`rp-queue::deliver_local`) | Strips forged results, prepends `Return-Path` and `Authentication-Results` | None |
| Outbound queue | Sends the stored bytes; `BODY=8BITMIME` when the message is not ASCII and the peer offers it; **no 8-bit to 7-bit downgrade exists** | None |
| IMAP FETCH, JMAP download, APPEND | Raw stored bytes | None |
| `rp_mime::build` (JMAP `Email/set create`) | Builds new MIME from JSON | Not used for protected messages: the webmail sends them with `Email/import` (section 5.6) |

**The rule, for every present and future component.** From the blank line
that ends the top-level header block to the end of the message, the bytes
of a message whose `protection` is not `None` are never changed. Above it,
only these changes are allowed: prepending header fields, removing `Bcc`,
removing forged `Authentication-Results`, and adding `Date`/`Message-ID`
when absent. Forbidden anywhere in such a message: re-folding header
lines, changing a `boundary`, re-encoding a transfer encoding (including
an 8-bit to 7-bit downgrade, which a future relay must refuse with a DSN
rather than perform), charset conversion, adding footers or disclaimers,
and Sieve actions that rewrite content. The Sieve design must keep
`editheader` to the top-level block and must not apply body-rewriting
actions (`replace`, `enclose`, any `foreverypart` with them) to protected
messages; it can test `rp_mime` `protection` to skip them.

`interop/crypto.py` (section 9.1) proves the rule: canned signed and
encrypted messages from GnuPG, OpenSSL and the webmail's builder go in
through port 25, 587 and JMAP, out to a local mailbox and to an SMTP sink,
and the bytes after the top-level header block are compared with the
originals.

**Detection: `rp_mime::Protection`** (package B), computed in
`rp_mime::parse` and stored in `MessageMeta`:

```rust
pub enum Protection {
    None,
    PgpEncrypted,          // multipart/encrypted; protocol="application/pgp-encrypted"
    PgpSigned,             // multipart/signed; protocol="application/pgp-signature"
    PgpInlineEncrypted,    // first text body starts with -----BEGIN PGP MESSAGE-----
    PgpInlineSigned,       // first text body starts with -----BEGIN PGP SIGNED MESSAGE-----
    SmimeEncrypted,        // application/(x-)pkcs7-mime; smime-type=enveloped-data or authEnveloped-data,
                           // or without smime-type and name/filename smime.p7m
    SmimeSigned,           // multipart/signed; protocol="application/(x-)pkcs7-signature"
    SmimeSignedOpaque,     // application/(x-)pkcs7-mime; smime-type=signed-data
}
impl Protection { pub fn is_encrypted(self) -> bool; pub fn as_str(self) -> Option<&'static str>; }
```

The root is examined, then, if the root is `multipart/mixed`, its first
child (mailing lists that add a footer wrap the original that way). Inline
detection looks at the first 64 bytes after leading whitespace of the
first `text/plain` leaf, decoded. Parameters compare case-insensitively.

**Consequences on the server**, all keyed on `protection`:

- **Search.** `Email/query` `text` matches only envelope fields today
  (subject, names, addresses; `rp-jmap/src/email.rs` `matches_text`), so
  encrypted mail is searchable by its outer headers, and an obscured
  subject (`[...]`) matches nothing useful. The future body indexer
  (`rp-search`, plan section 3) must index only the outer header fields of
  messages whose `protection.is_encrypted()`, and must not try the parts;
  signed-only mail is indexed normally. That is the whole rule; there is
  nothing to skip today.
- **Antispam.** The sender checks (SPF, DKIM, DMARC, blocklists, header
  checks) apply to encrypted mail unchanged. Policy: encryption neither
  adds score nor exempts. The content filter (docs/spam-engine.md) has no
  special case for encrypted mail yet: it analyzes the outer message, and
  cannot see the encrypted content. Still to do: skip encrypted bodies and
  record the zero-weight test `ENCRYPTED` in `X-Spam-Status`, so the trace
  shows why nothing was scanned. Attachments inside encrypted mail reach
  the user unscanned; the reading pane says nothing extra about it (every
  E2E mail system has this property), but section 8 lists it.
- **Previews and attachments.** `Email/get` `preview` is `""` for
  encrypted protections; the webmail shows a localized placeholder
  (section 7.3). `hasAttachment` is false for encrypted messages (the
  control and payload parts are not attachments; whether there are real
  ones is unknown until decryption) and ignores signature parts
  (`application/pgp-signature`, `application/(x-)pkcs7-signature`) for
  signed ones. `attachments` still lists the parts, so other JMAP clients
  see the message as it is.

**Settled during implementation (package B).**

- `Protection` is computed for the top-level message only; an attached
  `message/rfc822` carries `None` in its nested metadata. Plain metadata
  is stored without the field, so the cache of plain mail does not grow.
- Inline detection skips `text/plain` leaves with `Content-Disposition:
  attachment` (an attached `.asc` file is not inline PGP; the webmail
  reads such files on request), and decodes at most the first 8 KiB of the
  body to find the start; leading white space longer than that is plain.
- `smime-type` values other than the three named (`certs-only`,
  `compressed-data`) are `None`, as is `pkcs7-mime` without `smime-type`
  under any name but `smime.p7m`.
- `SmimeSignedOpaque` is treated like the encrypted kinds for
  `hasAttachment` (false): its only part is the CMS blob, and the real
  content shows only after unwrapping. Its `preview` is empty anyway (no
  text part), but it is not `is_encrypted()`, so a future indexer may
  index its outer headers and nothing else it cannot read.
- `PgpInlineSigned` keeps the ordinary preview, armor header included:
  the text is readable, and the webmail shows the verified text when the
  message is opened.
- With the crypto capability in `using`, `security` is part of the
  default `Email/get` properties; without it, asking for it is
  `invalidArguments` (unknown property).

### 4.2 Web Key Directory

**Decision: the server answers both WKD methods on its HTTPS listener; the
advanced method is the one administrators set up.** The advanced method
needs only a DNS name and a certificate name under the mail domain
(`openpgpkey.<domain>`), both of which point at our server. The direct
method lives on `https://<domain>/`, which is usually the organisation's
website, not the mail server; we answer it when that name reaches us
(the apex points at the mail server, or the website proxies
`/.well-known/openpgpkey/` to it), and say so in the console. Clients try
the advanced method first and fall back to the direct one only when
`openpgpkey.<domain>` does not exist in DNS (draft §3.1: "A non-responding
server does not mean that the fall back should be carried out").

Routes (in `rp-http`, outside the CSRF layer, no session; `.well-known`
is already reserved in `files.rs`):

| Request | Domain from | Answer |
|---|---|---|
| `GET`/`HEAD /.well-known/openpgpkey/<domain>/hu/<hash>?l=<local>` | path (lowercase) | 200 key, or 404 |
| `GET`/`HEAD /.well-known/openpgpkey/<domain>/policy` | path | 200, empty body, when `<domain>` is local and WKD is on; else 404 |
| `GET`/`HEAD /.well-known/openpgpkey/hu/<hash>?l=<local>` | `Host` (port and trailing dot removed, lowercase) | as above |
| `GET`/`HEAD /.well-known/openpgpkey/policy` | `Host` | as above |
| anything else under `/.well-known/openpgpkey/` (e.g. `submission-address`) | — | 404 |

- `<hash>` must be 32 z-base-32 characters, else 404. `l` is optional; when
  present and its hash differs from `<hash>`, `<hash>` wins (the draft
  makes `l` informational). Lookup:

  ```sql
  SELECT ka.wkd_data, k.revoked_at, k.is_default, k.key_created_at
  FROM crypto_key_address ka
  JOIN crypto_key k ON k.account_id = ka.account_id AND k.id = ka.key_id
  JOIN address a ON a.address = ka.address AND a.account_id = ka.account_id
  JOIN domain d ON d.name = ka.domain AND d.wkd
  WHERE ka.domain = $1 AND ka.wkd_hash = $2 AND k.kind = 'openpgp' AND k.publish
    AND (k.revoked_at IS NULL OR k.revoked_at > $now - 31536000)
  ```

- The body is the binary concatenation (draft §3.1: "The HTTP GET method
  MUST return the binary representation of the OpenPGP key", and "a server
  may return revoked keys in addition to a new key"): the
  default active key first, then other active published keys newest
  first, then keys revoked in the last year (so clients learn the
  revocation). Empty result: 404.
- Headers: `Content-Type: application/octet-stream`,
  `Access-Control-Allow-Origin: *` (the draft says nothing about CORS;
  among large hosts Proton reflects the origin while posteo.de and
  gnupg.org send none; the data is public and the header lets browser
  tools such as Mailvelope read it), `Cache-Control: public, max-age=3600`,
  no cookie handling. `HEAD` answers the same headers with
  `Content-Length`.
- The policy file is empty: we offer no Web Key Service submission
  protocol, and `mailbox-only` would be false (our user IDs carry names).
- Rate limit: 120 requests per minute per client IP per node; beyond, 429.
  WKD lets anyone test whether a guessed address has a published key; the
  limit makes guessing slow, and only addresses with published keys can
  be confirmed at all.
- `[crypto] enabled = false` or `wkd = false` on the domain: 404 for
  everything, including `policy`.

**DNS and certificate.** The admin DNS list gains one record per domain
with WKD on: `CNAME openpgpkey.<domain>. → <hostname>.`, purpose `wkd`,
not required (section 6.2). The server's TLS certificate must name
`openpgpkey.<domain>`; RustPost serves one certificate (no SNI selection),
so the name goes into that certificate (with ACME it is one of the offered
names),
and the DNS check warns when it is missing. Domains with wildcard DNS
must keep `openpgpkey` out of the wildcard (for example with an explicit
record), or clients never fall back to the direct method; the console help
says so.

### 4.3 Recipient key lookup

**The browser cannot do WKD itself:** of the large WKD hosts checked on
2026-11-28, posteo.de and openpgpkey.gnupg.org send no
`Access-Control-Allow-Origin`, and the draft does not ask for it; our CSP
also keeps `connect-src 'self'`. So the server looks keys up for the
webmail, with these steps, in this order, for each address:

1. **Local user.** The address belongs to an account of this server:
   every active published own key of that account bound to the address
   (source `local`). For local recipients this is authoritative; steps 3
   to 5 are skipped.
2. **Own peer keys.** `crypto_peer_key` rows of the asking user for the
   address: verified ones, then imported, `smime`, `autocrypt`, `lookup`
   (source `peer`), each with its Autocrypt state when there is one.
3. **Contacts and GAL**, through `Directory::keys_for` (source `contact`
   for the user's own and shared books, `directory` for the GAL).
4. **WKD** of the address's domain, when the policy allows external
   lookups and the user's `lookup_wkd` is on, and `remote` is true.
5. **keys.openpgp.org**, only when the policy allows a key server, the
   user turned `lookup_keyserver` on, `remote` is true and steps 1 to 4
   found no OpenPGP key: `GET https://keys.openpgp.org/vks/v1/by-email/
   <urlencoded address>` (exact match only, armored `application/pgp-keys`;
   its own limit is one request per minute per address and source).

Every candidate goes through `openpgp::inspect` or `x509::inspect`; one
that fails, or binds no user ID with the address, is dropped (and a WKD
answer with no matching user ID counts as `not_found`). **The server's
statuses are advice; the browser decides.** It re-parses every key with
OpenPGP.js or PKI.js and computes its own status before encrypting
(section 7.2 gives the selection rule).

**The fetcher (`rp_crypto::fetch`)** is the only code that makes outbound
HTTP requests on behalf of users, so it carries the SSRF defences:

- Schemes: `https` only for WKD and VKS; `http` or `https` for the PKI
  relay (OCSP, CRL and AIA URLs are usually `http`; their content is
  signed). Ports 443 (and 80 for PKI `http`) only. No user info in URLs.
- The host is resolved with hickory (the `[crypto] nameservers` or the
  system's), and **every** address returned is checked; the request goes
  to the first address that passes, by IP, with SNI and certificate
  verification against the host name (webpki-roots plus
  `[crypto] fetch_roots`). The name is never resolved again for that
  request, so DNS rebinding cannot switch it to an internal address.
- Refused addresses (unless `allow_private_fetch`): loopback, unspecified,
  RFC 1918 private, link-local (169.254/16, fe80::/10), CGNAT
  (100.64/10), unique local (fc00::/7), multicast, broadcast, the
  documentation and benchmarking ranges, 0/8, 240/4, IPv4-mapped and
  IPv4-compatible IPv6 forms of all of these, NAT64 (64:ff9b::/96) and
  6to4 (2002::/16) addresses that embed them, and the server's own
  addresses.
- Redirects: at most 3, each re-checked from scratch. For WKD the draft
  says clients "MUST follow redirects requested by the server as long as
  the intermediate and final target are also using the https scheme", so
  only `https` targets are followed; PKI fetches may redirect between
  `http` and `https`.
- Limits of section 2.4 (sizes, timeouts, rates); bodies are read up to
  the limit and then the connection is dropped. No cookies, no
  authentication, `User-Agent: RustPost-KeyLookup/1`, `Accept:
  application/octet-stream` (WKD) or `application/pgp-keys` (VKS).
- Advanced then direct WKD: `https://openpgpkey.<domain>/.well-known/
  openpgpkey/<domain>/hu/<hash>?l=<local>`; only if `openpgpkey.<domain>`
  answers NXDOMAIN or NODATA for both A and AAAA, the direct
  `https://<domain>/.well-known/openpgpkey/hu/<hash>?l=<local>`.
- Results go into `crypto_lookup_cache` for the organisation (found 24 h,
  not found 4 h, errors 15 min); a cached `found` whose keys have all
  expired is fetched again.

Privacy, said in the settings page: WKD lookups tell the recipient's
domain that someone at our server is writing to that address (the request
comes from the server, so the user's IP address is not revealed);
key-server lookups tell keys.openpgp.org the same, which is why they are
off by default.

### 4.4 MIME structures the webmail writes

All structures are 7-bit with CRLF line ends: text parts are
quoted-printable (UTF-8), everything else base64 with 76-character lines,
no trailing whitespace on any line (RFC 3156 §3). Boundaries are
`rp-<role>-<16 random hex>`; parts end with a CRLF before the next
delimiter. The `Message-ID` is generated by the webmail as
`<{uuid v7 hex}@{domain of From}>` and the `Date` from the browser clock
(Email/import stores what it gets). The examples shorten base64 and keys.

**Common payload.** The message body is the same tree the server builds
for plain mail (`multipart/alternative` text+HTML, inside
`multipart/related` for inline images, inside `multipart/mixed` for
attachments); its root is the **Cryptographic Payload** of RFC 9788 and
carries the header fields.

**(a) PGP/MIME, signed only** (RFC 3156 §5 with RFC 9788 `hp="clear"`):

```
From: Ana García <ana@example.org>
To: Bo Ek <bo@remote.test>
Subject: Contract draft
Date: Sat, 28 Nov 2026 10:00:00 +0000
Message-ID: <0193c1f0a1b27c3d9e8f@example.org>
MIME-Version: 1.0
Autocrypt: addr=ana@example.org; keydata=mDMEZ0...
 ...
Content-Type: multipart/signed; boundary="rp-s-5f2c0a1b2c3d4e5f";
 micalg="pgp-sha512"; protocol="application/pgp-signature"

This is an OpenPGP/MIME signed message (RFC 3156 and RFC 9788).
--rp-s-5f2c0a1b2c3d4e5f
Content-Type: multipart/mixed; boundary="rp-m-91ab0c1d2e3f4a5b"; hp="clear"
From: Ana García <ana@example.org>
To: Bo Ek <bo@remote.test>
Subject: Contract draft
Date: Sat, 28 Nov 2026 10:00:00 +0000
Message-ID: <0193c1f0a1b27c3d9e8f@example.org>

--rp-m-91ab0c1d2e3f4a5b
Content-Type: multipart/alternative; boundary="rp-a-77d00a1b2c3d4e5f"

--rp-a-77d00a1b2c3d4e5f
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: quoted-printable

Hola Bo, aqu=C3=AD va el borrador.
--rp-a-77d00a1b2c3d4e5f
Content-Type: text/html; charset=utf-8
Content-Transfer-Encoding: quoted-printable

<!DOCTYPE html><html><body><p>Hola Bo, aqu=C3=AD va el borrador.</p></body></html>
--rp-a-77d00a1b2c3d4e5f--

--rp-m-91ab0c1d2e3f4a5b
Content-Type: application/pdf; name="contract.pdf"
Content-Disposition: attachment; filename="contract.pdf"
Content-Transfer-Encoding: base64

JVBERi0xLjcKJeLjz9MK...
--rp-m-91ab0c1d2e3f4a5b--

--rp-s-5f2c0a1b2c3d4e5f
Content-Type: application/pgp-signature; name="OpenPGP_signature.asc"
Content-Disposition: attachment; filename="OpenPGP_signature.asc"
Content-Description: OpenPGP digital signature

-----BEGIN PGP SIGNATURE-----

wnUEARYKAB0WIQ...
-----END PGP SIGNATURE-----

--rp-s-5f2c0a1b2c3d4e5f--
```

The signature is a detached binary-mode (type 0x00) signature over the
first part's bytes from its first header line through the CRLF before the
delimiter, exclusive (RFC 3156 §5). `micalg` is `pgp-` plus the lowercase
RFC 9580 text name of the hash the signature actually used, read back
from the signature packet (OpenPGP.js picks SHA-512 for Ed25519 by its
preferences; RSA keys may give `pgp-sha256`).

**(b) PGP/MIME, signed and encrypted** (RFC 3156 §6.2, the combined
method: one OpenPGP message that is signed inside the encryption):

```
From: Ana García <ana@example.org>
To: Bo Ek <bo@remote.test>
Subject: [...]
Date: Sat, 28 Nov 2026 10:00:00 +0000
Message-ID: <0193c1f0a1b27c3d9e8f@example.org>
MIME-Version: 1.0
Autocrypt: addr=ana@example.org; prefer-encrypt=mutual; keydata=mDMEZ0...
Content-Type: multipart/encrypted; boundary="rp-e-0c4d1a2b3c4d5e6f";
 protocol="application/pgp-encrypted"

This is an OpenPGP/MIME encrypted message (RFC 3156 and RFC 9788).
--rp-e-0c4d1a2b3c4d5e6f
Content-Type: application/pgp-encrypted
Content-Description: PGP/MIME version identification

Version: 1

--rp-e-0c4d1a2b3c4d5e6f
Content-Type: application/octet-stream; name="encrypted.asc"
Content-Disposition: inline; filename="encrypted.asc"
Content-Description: OpenPGP encrypted message

-----BEGIN PGP MESSAGE-----

wV4D...
-----END PGP MESSAGE-----

--rp-e-0c4d1a2b3c4d5e6f--
```

The OpenPGP plaintext (a literal data packet, binary) is the payload with
its header fields and the RFC 9788 `HP-Outer` record of what the outside
shows:

```
Content-Type: multipart/mixed; boundary="rp-m-91ab0c1d2e3f4a5b"; hp="cipher";
 protected-headers="v1"
From: Ana García <ana@example.org>
To: Bo Ek <bo@remote.test>
Subject: Contract draft
Date: Sat, 28 Nov 2026 10:00:00 +0000
Message-ID: <0193c1f0a1b27c3d9e8f@example.org>
HP-Outer: From: Ana García <ana@example.org>
HP-Outer: To: Bo Ek <bo@remote.test>
HP-Outer: Subject: [...]
HP-Outer: Date: Sat, 28 Nov 2026 10:00:00 +0000
HP-Outer: Message-ID: <0193c1f0a1b27c3d9e8f@example.org>

--rp-m-91ab0c1d2e3f4a5b
...the same parts as in (a)...
--rp-m-91ab0c1d2e3f4a5b--
```

`protected-headers="v1"` is the older parameter Thunderbird still writes
next to `hp=`; we write both so Thunderbird versions before RFC 9788
support show the inner subject **(unverified)**. Encryption is to every
recipient's key **and the sender's own default key** (so the Sent copy is
readable). OpenPGP.js chooses SEIPD v1 unless every recipient key
advertises SEIPD v2; we leave that negotiation to it (GnuPG keys never
advertise v2). Compression is off (`preferredCompressionAlgorithm:
uncompressed`): it buys little on base64 attachments and has a history of
side channels.

**Encrypted only** (no sign toggle): the same structure; the literal data
is not signed. The reading pane of the recipient says "not signed".

**(c) S/MIME, signed only** (RFC 8551 §3.5.3, `hp="clear"`):

```
From: Ana García <ana@example.org>
To: Bo Ek <bo@remote.test>
Subject: Contract draft
Date: Sat, 28 Nov 2026 10:00:00 +0000
Message-ID: <0193c1f0a1b27c3d9e8f@example.org>
MIME-Version: 1.0
Content-Type: multipart/signed; boundary="rp-s-5f2c0a1b2c3d4e5f";
 micalg=sha-256; protocol="application/pkcs7-signature"

This is an S/MIME signed message (RFC 8551 and RFC 9788).
--rp-s-5f2c0a1b2c3d4e5f
Content-Type: multipart/mixed; boundary="rp-m-91ab0c1d2e3f4a5b"; hp="clear"
From: Ana García <ana@example.org>
...header fields as in (a)...

...payload as in (a)...
--rp-s-5f2c0a1b2c3d4e5f
Content-Type: application/pkcs7-signature; name="smime.p7s"
Content-Disposition: attachment; filename="smime.p7s"
Content-Transfer-Encoding: base64

MIIKPwYJKoZIhvcNAQcCoIIKMDCCCiwCAQExDzANBglghkgBZQMEAgEFADALBgkq...
--rp-s-5f2c0a1b2c3d4e5f--
```

The SignedData is detached, over the first part's canonical bytes, with
signed attributes `contentType`, `messageDigest`, `signingTime`,
`smimeCapabilities` (aes256-CBC, aes128-CBC, aes256-GCM, aes128-GCM) and
`smimeEncryptionKeyPreference` naming our certificate, and with the
signer's certificate and intermediates in `certificates`, so recipients
can collect it.

**(d) S/MIME, signed and encrypted**: the outer entity is

```
Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name="smime.p7m"
Content-Disposition: attachment; filename="smime.p7m"
Content-Transfer-Encoding: base64
```

and the EnvelopedData (AES-256-CBC, one RecipientInfo per recipient plus
the sender) encrypts a `multipart/signed` entity as in (c) whose first
part carries `hp="cipher"`, the inner header fields and the `HP-Outer`
record. **Header confidentiality for S/MIME defaults to RFC 9788's
`hcp_no_confidentiality`**: the outer `Subject` stays readable, because
Outlook and Apple Mail do not read inner header fields (and Thunderbird's
S/MIME code does not either, bug 1991625 is NEW), so `[...]` would be all
their users see. The setting "Hide the subject of encrypted S/MIME
messages" switches to `hcp_baseline`. OpenPGP always uses `hcp_baseline`.

**Legacy display elements** (RFC 9788 §5.2.2, a MAY) are not added: they
duplicate header fields into the body that RFC 9788 readers must then
hide, and our OpenPGP correspondents read protected headers.

**Bcc.** RFC 9788 §11.4 and RFC 9787: a Bcc recipient's key in a message
everyone receives tells every recipient that someone was Bcc'd (OpenPGP
key IDs and S/MIME issuer-and-serial identify keys). So an **encrypted**
message with Bcc recipients is sent as separate messages:

- one message to To and Cc, encrypted to their keys and the sender's,
  without `Bcc` in the inner header fields; this is the copy kept in Sent,
  and its stored outer header block has the `Bcc` field (the server
  removes it before sending, section 4.1), so the Sent copy remembers who
  was Bcc'd;
- one message per Bcc recipient, encrypted to that recipient only, with
  the same inner header fields (also without `Bcc`, the most private
  option RFC 9788 §11.4 names) and its own `Message-ID`;
- each submitted with an explicit envelope (section 5.6).

A signed-only message with Bcc is one message, as today.

**Inline PGP** is read, never written.

### 4.5 Reading protected messages

The webmail downloads the raw message (section 5.5) and handles, in this
order, the root entity and, when it is `multipart/mixed`, its first child
(a mailing-list wrapper; parts after it are shown below a separator as
"not part of the protected message"):

1. `multipart/encrypted` (PGP) or enveloped/authEnveloped `pkcs7-mime`:
   decrypt (needs an unlocked key; section 7.3), then process the
   plaintext as a new entity from step 1 (it may be signed inside).
2. `multipart/signed`: verify the signature over the first part's raw
   bytes with the second part, then process the first part from step 1.
3. `pkcs7-mime; smime-type=signed-data`: verify and unwrap.
4. Otherwise the entity is the Cryptographic Payload: if it has `hp=`,
   its header fields replace the outer ones for display (RFC 9788 §4),
   `HP-Outer` tells which outer fields were obscured (shown in the
   details dialog); a message whose payload says `hp="cipher"` but which
   was not decrypted is shown as tampered ("the encryption was removed").
5. Inline PGP in a `text/plain` leaf: the armored block is decrypted or
   verified (`readCleartextMessage`), text before and after the block is
   shown separately and marked unprotected; signed text in a charset
   other than UTF-8 or US-ASCII may fail to verify (OpenPGP.js signs and
   checks UTF-8 text) and then says "could not be checked".

Old protected-header formats: a payload with `protected-headers="v1"` and
no `hp=` is read the same way; an outer `Subject` of `...` (Thunderbird)
or `[...]` (RFC 9788) is treated as obscured. RFC 8551 `message/rfc822`
wrapping is read (RFC 9788 §4.10) but never written.

Signatures: OpenPGP.js `verify` with `expectSigned`, the sender's
candidate keys from `KeyLookup/get` for the `From` address and, if the
signature names an issuer fingerprint not among them, `KeyLookup/get`
with `fingerprints` (own and peer keys, and keys.openpgp.org
`by-fingerprint` only when the user enabled the key server; section 5.7). S/MIME: PKI.js `SignedData.verify` with the
embedded certificates, then path validation (section 7.3).

### 4.6 Autocrypt Level 1

**Decision: implement the sending and receiving parts of Level 1, without
gossip and without the Setup Message.** Thunderbird (partially), Delta
Chat, K-9, FairEmail and others send `Autocrypt:` headers, so collecting
them gives users keys of real correspondents without any lookup, and
sending ours lets those clients encrypt to us. The Setup Message is
replaced by escrow; gossip lives inside encrypted payloads, where the
server cannot see it, and the webmail does not harvest it in v1. The
v2 draft (`draft-autocrypt-openpgp-v2-cert-03`, v6 certificates with PQ
keys) is not implemented; its v1 compatibility is what we rely on.

**Sending** (webmail): every message from an address bound by the user's
default OpenPGP key, while `autocrypt_send` is on, carries one outer
field `Autocrypt: addr=<from address>; [prefer-encrypt=mutual;]
keydata=<base64>`, folded at 76 columns. `keydata` is the minimal key of
Level 1 §2.1.1: primary key, the user ID for that address with its
self-signature, the encryption subkey with its binding signature (about
600 bytes for Curve25519). `prefer-encrypt=mutual` is written when the
user's `encrypt_by_default` is on.

**Receiving** (server, worker `run_inbox`): for each `crypto_inbox` row,
the worker reads the message and

1. skips it unless `autocrypt_collect` is on for the account, and unless
   our own `Authentication-Results` (stripped of forgeries at delivery)
   say the `From` domain is verified (`rp_mailauth::trust::evaluate` gives
   `Verified` or `Local`). Without this precondition anyone could plant a
   key for any sender; Level 1 itself trusts the header blindly, we do not;
2. skips `multipart/report` messages (Level 1 §2.3);
3. computes `effective_date` = min(`Date`, delivery time);
4. applies `autocrypt::update` to `crypto_autocrypt_peer` and, when the
   header brings a key (after `openpgp::inspect` and a user ID for the
   address), upserts it as a `crypto_peer_key` with source `autocrypt`;
   a message without a header only moves `last_seen` (that is why the
   delivery flag also fires for known peers, section 2.3).

The recommendation of Level 1 §2.4 (`disable`, `discourage`, `available`,
`encrypt`) is computed by the webmail from `PeerKey.autocrypt` and the
user's own preference (section 7.2).

### 4.7 The PKI relay

S/MIME validation needs issuer certificates (AIA `caIssuers`), OCSP and
CRLs, which live at CA URLs the browser cannot fetch (cross-origin, often
`http`, blocked by `connect-src 'self'`). `CryptoPki/fetch` (section 5.8)
fetches them through `rp_crypto::fetch` with the SSRF rules above, caches
them per section 2.4, and returns the bytes. The browser parses and checks
every signature; the server only moves bytes. OCSP requests are `POST`
`application/ocsp-request` with the browser's DER body; the answer must be
`application/ocsp-response`. CRLs and issuer certificates are `GET`.

---

## 5. Webmail API

**Decision: a RustPost JMAP capability with five object types and methods,
plus the standard `Email/import`.** No JMAP standard covers keys (there is
no IETF JMAP crypto draft); the webmail already has a typed client with
batching and result references, so new methods cost little.

All conventions of `docs/web-api.md` apply: cookie session, CSRF header,
opaque ids, method errors as JMAP errors.

### 5.1 Session

With `[crypto] enabled` (the default), `GET /jmap/session` changes:

- `capabilities` gains `"https://rustpost.org/ns/jmap/crypto": {}`.
- The user's own account gains, in `accountCapabilities`:

  ```json
  "https://rustpost.org/ns/jmap/crypto": {
    "openpgp": true,
    "smime": true,
    "mayEscrow": true,
    "mayLookupExternal": true,
    "mayUseKeyserver": true,
    "wkdDomains": ["example.org"],
    "maxKeys": 20,
    "maxKeySize": 262144,
    "maxPeerKeys": 5000,
    "maxLookupAddresses": 50
  }
  ```

  `may*` reflect `crypto_policy`; `wkdDomains` are the account's domains
  with WKD on.
- `primaryAccounts` gains the capability, pointing at the own account.

Every method below needs `https://rustpost.org/ns/jmap/crypto` in `using`
(except `Email/import`, which needs `urn:ietf:params:jmap:mail`, and the
`security` property, which needs both).

**Ids.** Own key `W<n>`, peer key `Z<n>`, settings `singleton`. Opaque to
the webmail. (`Y` is taken by contact photo blobs and `G` by directory cards, see `docs/contacts.md` §5.)

**Refreshing.** `CryptoKey/changes`, `PeerKey/changes` and
`CryptoSettings/changes` answer `cannotCalculateChanges`; the webmail
re-reads with `ids: null` when the `state` it holds is old (on opening the
settings page and the composer, and every 5 minutes while either is open).

### 5.2 Email additions

**`Email/get` property `security`** (only with the crypto capability in
`using`; otherwise unknown, as RFC 8620 says): `String|null`, one of
`"pgp-encrypted"`, `"pgp-signed"`, `"pgp-inline-encrypted"`,
`"pgp-inline-signed"`, `"smime-encrypted"`, `"smime-signed"`,
`"smime-signed-opaque"`, or `null`. It comes from the cached metadata, so
asking for it in the list costs nothing. `preview` and `hasAttachment`
follow section 4.1 for everyone.

```json
["Email/get", { "accountId": "0193a…", "ids": ["E812"],
  "properties": ["id", "blobId", "subject", "preview", "hasAttachment", "security"] }, "0"]
→ ["Email/get", { "accountId": "0193a…", "state": "4410", "notFound": [],
  "list": [{ "id": "E812", "blobId": "B812", "subject": "[...]", "preview": "",
             "hasAttachment": false, "security": "pgp-encrypted" }] }, "0"]
```

**`Email/import`** (RFC 8621 §4.8), new in `rp-jmap`: stores a message the
webmail built, byte for byte.

- Arguments: `accountId`, `ifInState`, `emails`: `{ creationId: {
  "blobId", "mailboxIds", "keywords", "receivedAt"? } }`. `blobId` must be
  an upload of this account (`U…`) of at most 50 MB; `mailboxIds` as in
  `Email/set` (at least one). The bytes go to `Mail::append` unchanged:
  no CRLF rewrite, no header added, no MIME parsing beyond the metadata
  cache.
- Response: `created: { creationId: { "id", "blobId", "threadId", "size" } }`,
  `notCreated` with `invalidProperties` (bad `mailboxIds` or `keywords`),
  `blobNotFound`, `tooLarge`, `overQuota`; `oldState`, `newState`.
  Creation ids work in later calls (`#d1`), as for `Email/set`.
- The upload is attached to the new email (its row's `email_id`), so it
  does not expire.
- `EmailSubmission/set` applies its usual checks to an imported email
  (the `From` and `Sender` must be the user's addresses; envelope rules).

**Settled during implementation (package B).**

- `blobId` of anything but an upload of this account (another account's
  upload, a stored message's `B…` id, an unknown id) is `blobNotFound`
  with `properties: ["blobId"]` and `notFound: [blobId]`, as `Email/set`
  does for attachments. Upload ids are content hashes, so the same bytes
  uploaded by two users are two uploads with one id, each found only by
  its owner.
- RFC 8621 §4.8 requires `invalidEmail` for a blob that is not a message.
  The only check is that the first line is a header field (a name and a
  colon); everything below it is the client's, and may be signed.
- `overQuota` cannot happen yet: there is no mail quota. `receivedAt`
  defaults to the time of the import. Unknown properties are
  `invalidProperties` naming them; more than 30 user keywords is
  `tooManyKeywords`, as in `Email/set`. `emails` is required
  (`invalidArguments`), at most 500 per call (`requestTooLarge`).
- The stored copy keeps every byte, including LF-only line ends and 8-bit
  bytes; `Mail::submit` still normalises line ends to CRLF when sending,
  which leaves a correctly built message unchanged (section 4.1).

### 5.3 CryptoKey (own keys)

| Property | Type | Notes |
|---|---|---|
| `id` | Id | server-set |
| `type` | `"openpgp"`\|`"smime"` | immutable |
| `fingerprint` | String | server-set, uppercase hex |
| `publicKey` | String | OpenPGP: armored transferable public key (on create: armored or base64 binary). S/MIME: base64 DER certificate |
| `chain` | String[] | S/MIME intermediates, base64 DER; `[]` for OpenPGP |
| `secretKey` | String\|null | The escrow, base64. **Never returned unless named in `properties`**; settable on create and update (null removes) |
| `hasSecretKeyOnServer` | Boolean | server-set |
| `addresses` | String[] | server-set: the account's addresses the key binds, lowercase |
| `userIds` | String[] | server-set |
| `algorithm` | String | server-set |
| `version` | Number | server-set: OpenPGP 4 or 6, S/MIME 3 |
| `createdAt`, `expiresAt`, `revokedAt` | UTCDate\|null | server-set |
| `status` | `"active"`\|`"expired"`\|`"revoked"` | server-set, at request time |
| `canEncrypt`, `canSign` | Boolean | server-set |
| `isDefault` | Boolean | one per `type`; setting true clears the other |
| `publish` | Boolean | default true |
| `label` | String | up to 100 characters |

**`CryptoKey/get`** — `ids: null` returns all. Default properties are all
but `secretKey`.

**`CryptoKey/set`**

- `create`: `type`, `publicKey` (required), `chain`, `secretKey`,
  `isDefault`, `publish`, `label`. The first key of a type becomes default
  whatever `isDefault` says.
- `update`: `publicKey` (same fingerprint only: a new expiry, a
  revocation, user IDs), `secretKey`, `isDefault`, `publish`, `label`.
- `destroy`. Destroying the default makes the newest other active key of
  the type default.
- Errors: `invalidProperties` with `properties` and a `description` code
  (`crypto.noOwnAddress`, `crypto.secretInPublic`,
  `crypto.unprotectedSecret`, `crypto.fingerprintMismatch`,
  `crypto.cannotEncrypt`, `crypto.notEmailCert`, `crypto.invalidKey`),
  `alreadyExists` + `existingId`, `forbidden` (`crypto.escrowDisabled`),
  `tooLarge`, `overQuota`.

```json
[["CryptoKey/set", { "accountId": "0193a…",
   "create": { "k1": { "type": "openpgp",
     "publicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEZ0…\n-----END PGP PUBLIC KEY BLOCK-----\n",
     "secretKey": "lFgEZ0…", "isDefault": true, "publish": true } } }, "0"]]
→ [["CryptoKey/set", { "accountId": "0193a…", "oldState": "4410", "newState": "4411",
   "created": { "k1": { "id": "W4411", "fingerprint": "8F3A1C0E5B7D9F21A4C6E8B0D2F4A6C8E0B2D4F6",
     "hasSecretKeyOnServer": true, "addresses": ["ana@example.org", "sales@example.org"],
     "userIds": ["Ana García <ana@example.org>", "Ana García <sales@example.org>"],
     "algorithm": "ed25519+cv25519", "version": 4,
     "createdAt": "2026-11-28T10:00:00Z", "expiresAt": "2029-11-28T10:00:00Z",
     "revokedAt": null, "status": "active", "canEncrypt": true, "canSign": true,
     "isDefault": true } } }, "0"]]
```

### 5.4 PeerKey (correspondents' keys)

| Property | Type | Notes |
|---|---|---|
| `id` | Id | |
| `type` | `"openpgp"`\|`"smime"` | |
| `email` | String | lowercase |
| `fingerprint` | String | server-set |
| `publicKey`, `chain` | as in CryptoKey | |
| `source` | `"import"`\|`"autocrypt"`\|`"smime"`\|`"lookup"` | set on create (`autocrypt` only by the server) |
| `verified` | Boolean | the user compared the fingerprint or trusted the certificate |
| `userIds`, `algorithm`, `version`, `createdAt`, `expiresAt`, `revokedAt`, `status`, `canEncrypt`, `canSign` | | server-set |
| `autocrypt` | `{ "lastSeen", "autocryptTimestamp", "preferEncrypt" }`\|null | server-set |
| `firstSeenAt`, `lastSeenAt` | UTCDate | server-set |

**`PeerKey/get`**; **`PeerKey/query`** with `filter: { "email" }` (exact,
case-insensitive) or `{ "text" }` (substring of email or user IDs), sort
by `email` or `lastSeenAt`; **`PeerKey/set`** `create` (`type`, `email`,
`publicKey`, `chain`, `source` of `import`, `smime` or `lookup`,
`verified`; an existing fingerprint for that email updates it), `update`
(`verified` only), `destroy`. Errors as for CryptoKey, plus
`crypto.noUserIdForEmail` when the key does not bind `email`.

### 5.5 Reading: what the webmail downloads

`Email/get` gives `blobId` (`B<n>`), the whole raw message. The webmail
fetches it from `downloadUrl`
(`/jmap/download/{accountId}/{blobId}/message.eml?type=message/rfc822`,
same origin, cookie sent): the stored bytes exactly, with the headers our
server prepended on delivery (which no signature covers). Part blobs
(`B<n>-<a>-<b>`) are **not** usable for verification: they are the part's
body with the transfer encoding removed and without its MIME headers, and
multipart parts have none; that stays as it is. No server change is
needed to read; the webmail parses the bytes itself (section 2.1).

### 5.6 Sending a message the webmail built

**Decision: upload the finished message and send it with `Email/import` +
`EmailSubmission/set`, never through `Email/set create`.** The compose
path builds MIME on the server, which would re-encode what was signed and
would see the plaintext. The submission path already sends the stored
bytes with only `Bcc` removed (section 4.1).

One upload per message (`POST /jmap/upload/{accountId}/`,
`Content-Type: message/rfc822`), then one JMAP request:

```json
{ "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail",
            "urn:ietf:params:jmap:submission"],
  "methodCalls": [
    ["Email/import", { "accountId": "0193a…", "emails": {
       "d1": { "blobId": "U5e1f…", "mailboxIds": { "M4": true },
               "keywords": { "$draft": true, "$seen": true } },
       "b1": { "blobId": "U90ac…", "mailboxIds": { "M4": true },
               "keywords": { "$draft": true, "$seen": true } } } }, "0"],
    ["EmailSubmission/set", { "accountId": "0193a…",
       "create": {
         "s1": { "identityId": "I3f2a", "emailId": "#d1",
                 "envelope": { "mailFrom": { "email": "ana@example.org", "parameters": null },
                   "rcptTo": [ { "email": "bo@remote.test", "parameters": null } ] } },
         "s2": { "identityId": "I3f2a", "emailId": "#b1",
                 "envelope": { "mailFrom": { "email": "ana@example.org", "parameters": null },
                   "rcptTo": [ { "email": "cy@remote.test", "parameters": null } ] } } },
       "onSuccessUpdateEmail": { "#s1": { "mailboxIds/M4": null, "mailboxIds/M6": true,
                                          "keywords/$draft": null } },
       "onSuccessDestroyEmail": ["#s2"] }, "1"],
    ["Email/set", { "accountId": "0193a…", "destroy": ["E790"] }, "2"]
  ] }
```

- `d1` is the main message (here encrypted to Bo and Ana, with `Bcc: Cy`
  in its stored outer header block); `b1` the separate copy for the Bcc
  recipient Cy (section 4.4). Without Bcc recipients there is only `d1`
  and `envelope` may be left out.
- The explicit envelope is required whenever the main message has a `Bcc`
  field: the default envelope would include the Bcc addresses in the
  delivery of the To/Cc copy.
- `E790` is the previous autosaved draft. If the submission of `s1`
  fails, the webmail destroys `d1` and `b1` itself and keeps the composer
  open; if only a Bcc copy fails, it reports which recipient did not get
  the message.
- The Bcc copies sit in Drafts for the duration of one request; an IMAP
  client polling at that moment can see them. Accepted.
- Each submission counts its recipients against the sending rate limit,
  as today; separate Bcc copies do not change the total.

**Drafts.** With Encrypt on, autosave builds the message encrypted **to
the sender's own default key only**, with the same structure as (b) or
(d), adds the inner header field `X-RustPost-Draft: v=1; sign=1;
encrypt=1; type=openpgp` (inside the encryption, so the toggles do not
leak), uploads it and stores it with `Email/import` into Drafts with
`$draft`, destroying the previous version in the same request; every 30
seconds while dirty (section 2.4). Attachments stay in the browser and
travel inside the encrypted draft; they are not uploaded separately.
Opening a draft whose `security` is encrypted decrypts it and restores
the composer from the inner header fields and parts. With only Sign on,
drafts are plain as today and signing happens at send time; the webmail
then downloads the uploaded attachments it signs.

### 5.7 KeyLookup

**`KeyLookup/get`** — `accountId`, `addresses` (0 to 50; at least one
address or fingerprint), `types`
(default both), `remote` (default true; false answers from local sources
and the cache only, for typing-speed updates). Response: `list` of
`Lookup` objects in the order of `addresses`.

```json
[["KeyLookup/get", { "accountId": "0193a…",
   "addresses": ["bo@remote.test", "eva@example.org"], "types": ["openpgp"] }, "0"]]
→ [["KeyLookup/get", { "accountId": "0193a…", "list": [
   { "address": "bo@remote.test",
     "wkd": "found", "vks": "skipped", "contacts": "used",
     "autocrypt": { "lastSeen": "2026-11-27T09:00:00Z",
                    "autocryptTimestamp": "2026-11-27T09:00:00Z", "preferEncrypt": "mutual" },
     "candidates": [
       { "type": "openpgp", "source": "peer", "peerKeyId": "Z77", "verified": false,
         "fingerprint": "2B4D…", "publicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----…",
         "chain": [], "status": "active", "expiresAt": null, "canEncrypt": true, "fetchedAt": null },
       { "type": "openpgp", "source": "wkd", "peerKeyId": null, "verified": false,
         "fingerprint": "2B4D…", "publicKey": "…", "chain": [], "status": "active",
         "expiresAt": null, "canEncrypt": true, "fetchedAt": "2026-11-28T09:58:00Z" } ] },
   { "address": "eva@example.org", "wkd": "skipped", "vks": "skipped", "contacts": "used",
     "autocrypt": null,
     "candidates": [ { "type": "openpgp", "source": "local", "peerKeyId": null, "verified": false,
       "fingerprint": "C0FF…", "publicKey": "…", "chain": [], "status": "active",
       "expiresAt": "2029-01-01T00:00:00Z", "canEncrypt": true, "fetchedAt": null } ] }
 ] }, "0"]]
```

**By fingerprint.** `fingerprints` (0 to 10 uppercase hex fingerprints)
may be given instead of, or with, `addresses`: for a signature by an
unknown key. Each is answered from own and peer keys and, when the user
enabled the key server, keys.openpgp.org
`/vks/v1/by-fingerprint/<FPR>`; the `Lookup` object then has
`"fingerprint"` instead of `"address"`.

Remote statuses: `found`, `notFound`, `error`, `rateLimited`, `tooLarge`,
`cached` (answered from the cache), `skipped` (not needed or `remote:
false`), `disabled` (policy or user setting). `contacts`: `used` or
`unavailable`. Method errors: `requestTooLarge` (over 50 addresses),
`invalidArguments`.

### 5.8 CryptoSettings, CryptoPki and CryptoTrust

**`CryptoSettings/get`** / **`CryptoSettings/set`** (`update` of
`singleton` only; create and destroy are `forbidden`):

```json
{ "id": "singleton", "defaultType": "openpgp", "signByDefault": false,
  "encryptByDefault": false, "autocryptSend": true, "autocryptCollect": true,
  "lookupWkd": true, "lookupKeyserver": false, "unlockMinutes": 15,
  "smimeHideSubject": false }
```

`unlockMinutes` is 5, 15, 60 or 0 (until the session ends), else
`invalidProperties`. `lookupKeyserver: true` while the policy forbids it is
`forbidden` (`crypto.keyserverDisabled`); the stored value is kept if the
policy changes later, and ignored while it forbids.

**`CryptoPki/fetch`** — `accountId`, `requests` (1 to 10): `{ "id",
"kind": "ocsp"|"crl"|"caIssuers", "url", "body"? (base64, OCSP only) }`.
Response `list`: `{ "id", "status": "ok"|"error"|"tooLarge"|"forbidden"|
"rateLimited", "contentType", "data" (base64) }`. `forbidden` covers a URL
the SSRF rules refuse. Method errors: `requestTooLarge`, `invalidArguments`.

**`CryptoTrust/get`** — `accountId`. Response: `{ "accountId", "state",
"list": [{ "fingerprint", "der" (base64) }] }`, the administrator's S/MIME
roots (section 6.1). `state` is `crypto_policy.revision`.

### 5.9 Error mapping

| `Refusal` / error | JMAP |
|---|---|
| `NotFound` | `notFound` |
| `Forbidden`, `EscrowDisabled`, `KeyserverDisabled`, `LookupDisabled` | `forbidden` + `description` code |
| `AlreadyExists` | `alreadyExists` + `existingId` |
| `NoOwnAddress`, `SecretPacketInPublic`, `UnprotectedSecret`, `FingerprintMismatch`, `CannotEncrypt`, `NotEmailCert`, `Invalid` | `invalidProperties` + `properties` + `description` code |
| `TooLarge` | `tooLarge` |
| `TooManyKeys`, `TooManyPeerKeys` | `overQuota` |

The `description` codes are stable (`crypto.*`) and are what the webmail
translates, like the problem codes of `docs/web-api.md`.

**Settled during implementation (package B).**

- `rp-jmap` calls the crypto domain through a trait, `rp_jmap::CryptoApi`,
  with the section 3 signatures it needs (`state`, `wkd_domains`, `keys`,
  `add_key`, `update_key`, `remove_key`, `secret`, `peer_keys`,
  `add_peer_key`, `set_peer_verified`, `remove_peer_key`, `lookup`,
  `lookup_fingerprints`, `wkd_enabled`, `settings`, `set_settings`,
  `policy`, `trust_roots`, `pki_fetch`), implemented for
  `rp_crypto::Crypto` by plain forwarding and by the in-memory test
  double. JMAP states come from `Crypto::state` (the `KIND_CRYPTO_*`
  kinds), `wkdDomains` from `Crypto::wkd_domains`. `rp_http::Config`
  gains `crypto: Option<rp_crypto::Crypto>`; the HTTP layer passes it in
  `rp_jmap::Services { calendars, crypto }` to `session_for` and
  `api_for` (`session_with` and `api_with` stay, without crypto).
- The `description` is `Refusal::code()` or `KeyError::code()` of
  rp-crypto, so it also covers codes the table does not name
  (`crypto.tooLarge`, `crypto.overQuota`, `crypto.alreadyExists`,
  `crypto.invalidValue`); `Forbidden` is `crypto.forbidden`.
  `Refusal::InvalidValue(p)` is `invalidProperties` naming `p`;
  `Refusal::RequestTooLarge` the method error `requestTooLarge`.
  `properties` names `publicKey`, except `secretKey` for
  `UnprotectedSecret` and for a `FingerprintMismatch` of an escrow (on
  create whenever `secretKey` is given; on update when `publicKey` is
  not), and `email` for `crypto.noUserIdForEmail`.
- `created` and `updated` of `CryptoKey/set` answer every property but
  `type`, `publicKey`, `chain` and `secretKey`; `PeerKey/set` `updated`
  is `null`. Unchanged `id`, `type` (and for peer keys `email`) may be
  sent back in a patch; any other property is `invalidProperties` naming
  it. `label` is checked here (100 characters, no control characters;
  `null` is `""`). An OpenPGP key with a `chain` is `invalidProperties`.
- `publicKey` comes back armored without the optional CRC24 line, lines of
  64 characters, LF ends, as in the examples; S/MIME as one base64 line.
- `mayUseKeyserver` is `allowExternalLookup && allowKeyserver`: the key
  server is an external lookup. If the policy cannot be read, the `may*`
  are false and the session still answers.
- `KeyLookup/get` candidates also carry `userIds`. Addresses are
  lowercased and deduplicated, and must be addresses
  (`invalidArguments`); fingerprints are uppercased and must be 40 or 64
  hex digits; an empty `types` is `invalidArguments`.
- `PeerKey/query` without a filter lists every key; without a sort, in id
  order; `anchor` is not supported (`unsupportedFilter`); `limit` at most
  256.
- `CryptoSettings/set` answers `forbidden` with `properties:
  ["lookupKeyserver"]` for the key-server refusal.
- `CryptoPki/fetch` statuses: `Found`/`Cached` → `ok`, `NotFound`/`Error`
  → `error`, `TooLarge`, `RateLimited`, and `Forbidden` (a URL the SSRF
  rules refuse; rp-crypto added this `RemoteStatus`) as well as
  `Disabled`/`Skipped` → `forbidden`. `KeyLookup/get` matches answers to
  the request by `Lookup.address` and `Lookup.by_fingerprint`. An OCSP request needs a `body`; other
  kinds must not have one (`invalidArguments`).

---

## 6. Admin console and admin API

All rules of `docs/admin-api.md` hold: cookie session, CSRF, problem
documents, list shapes, roles. No endpoint returns key material; the
console shows counts and switches.

### 6.1 Endpoints

| Request | Who | Result |
|---|---|---|
| `GET /api/admin/crypto/policy` | server_admin | `CryptoPolicy` |
| `PATCH /api/admin/crypto/policy` `{ "allowEscrow"?, "allowExternalLookup"?, "allowKeyserver"? }` | server_admin | `CryptoPolicy` |
| `POST /api/admin/crypto/escrow/purge` `{ "confirm": "delete escrowed keys" }` | server_admin | `{ "deleted": 12 }`; 422 `value.invalid` on `confirm` unless the exact phrase |
| `GET /api/admin/crypto/stats` | server_admin: all domains; domain_admin: theirs | `{ "items": [DomainCryptoStats] }` |
| `GET /api/admin/crypto/roots` | server_admin | list of `TrustRoot` (not paginated, like blocklists) |
| `POST /api/admin/crypto/roots` `{ "pem", "note"? }` | server_admin | 201 `TrustRoot`; 422 `root.invalid` (not a CA certificate: basicConstraints cA false or absent), `root.expired`, `root.taken` |
| `DELETE /api/admin/crypto/roots/{id}` | server_admin | 204 |
| `PATCH /api/admin/domains/{name}` `{ "wkd"? }` | server_admin, domain_admin of it | `Domain` |

```json
// CryptoPolicy
{ "allowEscrow": true, "allowExternalLookup": true, "allowKeyserver": true,
  "escrowedKeys": 12, "updatedAt": "2026-11-28T10:00:00Z" }
// DomainCryptoStats
{ "domain": "example.org", "wkd": true, "usersWithKeys": 7, "openpgpKeys": 9,
  "smimeCertificates": 2, "publishedOpenpgp": 7, "escrowedKeys": 5 }
// TrustRoot
{ "id": "0193…", "fingerprint": "5C8B…", "subject": "CN=Example Internal CA,O=Example",
  "notAfter": "2036-01-01T00:00:00Z", "note": "", "createdAt": "2026-11-28T10:00:00Z" }
```

- `Domain` gains `"wkd": true`. `User` gains read-only `"keys": {
  "openpgp": 1, "smime": 0, "escrowed": true }`.
- Turning `allowEscrow` off stops new escrow uploads (`forbidden`) and
  hides the option in the webmail; existing escrows stay until their
  users remove them or an administrator purges them. The console says so
  and offers the purge with the confirmation phrase. Purging cannot be
  undone: users who kept no other copy lose their secret keys, so the
  dialog states the number of affected users and asks for the phrase
  (and the console repeats the warning in the result).
- `allowExternalLookup` off: no WKD or key-server lookups for anyone
  (`wkd`/`vks` statuses `disabled`); local, peer and contact steps still
  work. `allowKeyserver` off hides the user setting.
- Policy changes apply on the next request on the node that took them and
  within 30 seconds elsewhere (re-read by `revision`), as antispam.
- Trust roots reach the webmail through `CryptoTrust/get` (section 5.8)
  and are used in addition to the shipped Mozilla roots. They apply to
  everyone on the server.

### 6.2 DNS check

`GET /api/admin/domains/{name}/dns` and `.../dns/check` gain, for a domain
with WKD on, after the SRV records and before the DKIM records:

```json
{ "type": "CNAME", "name": "openpgpkey.example.org.", "value": "mail.example.net.",
  "purpose": "wkd", "required": false }
```

`purpose` gains `wkd`. Check rule:

| Purpose | `ok` when | Other outcomes |
|---|---|---|
| `wkd` | the name is a CNAME to the hostname, or its A/AAAA records equal the hostname's addresses, **and** the server's TLS certificate names `openpgpkey.<domain>` (or a matching wildcard) | `warning` `wkd.no_certificate` (DNS fine, certificate lacks the name); `mismatch` `wkd.other_host`; `missing`; `error` |

The certificate names come from the loaded certificate through
`rp_crypto::x509::dns_names`, handed to `rp_admin_api::Admin` by the
binary (`with_tls_names`); no network request is made. A domain with WKD
off lists no `wkd` record.

### 6.3 Console

- **Domain page**: a "Web Key Directory" switch with one line of help
  ("Publish users' OpenPGP keys so other mail programs find them") and a
  link to the DNS record; when on, a note on the certificate name and on
  the optional direct method (proxying `/.well-known/openpgpkey/` from the
  website).
- **Settings → Encryption** (server admins): the three policy switches,
  each with its privacy or safety consequence in one sentence; the escrow
  count and the purge button; "S/MIME trust": the list of added roots,
  add (paste PEM or upload `.pem`/`.crt`/`.cer`), delete.
- **Users list**: a key icon with tooltip ("1 OpenPGP key, server copy")
  for users with keys; the user page shows the counts. No key details.
- **Overview**: "Users with encryption keys" count.

---

## 7. Webmail UI

The feature follows the existing design language (the Material 3 tonal
theme, contextual command bar, resizable panes, density setting): an
original design in the Outlook pattern, with no Microsoft names, icons or
typefaces. Icons are MUI's `Lock`, `LockOpen`, `VerifiedUser`, `GppMaybe`,
`GppBad`, `Key`, `Draw` (signature).

### 7.1 Structure and loading

- All crypto UI and code lives in `apps/webmail/src/crypto/`. It is
  loaded lazily: the main bundle holds only the banner shell, the compose
  toggles' state and the types. OpenPGP.js, PKI.js, the roots and the MIME
  code are in chunks that load on first need (opening a protected message,
  turning a toggle on, opening the Encryption settings).
- **The crypto Worker** (`crypto/worker/index.ts`, a module Worker from
  `/assets/`) holds the libraries, the unlocked keys and the unlock timer.
  The main thread talks to it through a typed RPC (`crypto/client.ts`) with
  operations, never key material: `unlock(fingerprints, passphrase)`,
  `lock()`, `decrypt(raw)`, `verify(raw, candidates)`, `sign(entity,
  keyId)`, `encrypt(entity, recipients, signKeyId)`, `generate(...)`,
  `importKey(...)`, `exportSecret(keyId, newPassphrase)` (needs the
  passphrase again). An XSS in the page can ask the Worker to decrypt
  while keys are unlocked, but cannot read the keys out.
- **Settings shell.** The Sieve design defines the webmail settings area
  (`apps/webmail/src/settings/`: route, navigation, the account-menu
  entry, and a page registry). This design assumes it and adds one page,
  **"Encryption"**, as one registry entry pointing at
  `crypto/settings/EncryptionPage.tsx` (lazy). Until the shell exists,
  package C mounts the same page in a full-screen dialog from the
  existing settings sheet (`shell/SettingsSheet.tsx`, one "Encryption…"
  row); the page component is the same in both.
- **Hooks into mail**: one insertion point in `mail/ReadingPane.tsx` above
  `MessageBody` (`<SecurityBanner/>`, like `InvitationBanner`), a
  `security`-aware row in `MessageRow.tsx`, and in compose: the toolbar
  toggles in `Composer.tsx`, a chip adornment slot in
  `compose/RecipientField.tsx` (`chipStatus?: (address) => ReactNode`; the
  contacts design owns recipient autocomplete in that component and
  agrees to the slot), and a send path in `compose/draft.ts` that hands
  protected sends to `crypto/send.ts`.

### 7.2 Compose

- **Toolbar**: two toggle buttons, "Sign" (`Draw` icon) and "Encrypt"
  (`Lock` icon), with `aria-pressed`, and a small menu next to them:
  OpenPGP or S/MIME (only when the user has both), "Attach my public key"
  (OpenPGP), and "Security details…". Initial state: the user's
  `signByDefault`/`encryptByDefault`; **Encrypt is on when replying to or
  forwarding an encrypted message** (before the first autosave, so no
  plain draft of the quoted text ever exists); Encrypt turns on by itself
  when every recipient's Autocrypt recommendation is `encrypt` (Level 1
  §2.4) and the user's own preference is mutual, with a dismissible note
  saying why. Turning Encrypt off on a reply to an encrypted message asks:
  "Send the quoted text without encryption?".
- **Per-recipient status** (the chip adornment, only while Encrypt is on,
  or Sign is on with S/MIME and the recipient's certificate matters): a
  small icon and a text alternative in the chip's accessible name:

  | State | Icon | Meaning |
  |---|---|---|
  | `ready` | `Lock` (filled, success tone) | A usable key; tooltip: source and fingerprint (last 16 hex) |
  | `verified` | `VerifiedUser` | A key the user verified |
  | `missing` | `LockOpen` (warning tone) | No key found |
  | `expired` | `GppMaybe` | Only expired or revoked keys |
  | `changed` | `GppMaybe` | A different key than the one pinned for this address (section 7.5) |
  | `checking` | spinner | Lookup running |

  Lookups run with `remote: false` as chips are added (cheap), then with
  `remote: true` 600 ms after the last change, batched for all recipients.
  The browser picks, per recipient: a verified peer key; else the local
  user's default key; else the newest active key among peer, contact,
  directory and WKD candidates, in that order of preference; else the
  key-server candidate. An S/MIME certificate must validate (section 7.3)
  to count as `ready`.
- **Blocking**: with Encrypt on and any recipient not `ready`/`verified`,
  Send stays enabled but opens a dialog instead of sending: "2 recipients
  have no encryption key: bo@remote.test, cy@remote.test" with "Remove
  them", "Send without encryption" (which turns Encrypt off and keeps
  Sign), "Import a key…" and Cancel. Nothing is ever sent unencrypted
  without this explicit choice.
- **Own key needed**: Sign or Encrypt without an own key of the chosen
  type opens a short dialog that links to the Encryption page ("Create or
  import a key to sign and encrypt"). Encrypting needs the own key too
  (the Sent copy is encrypted to it).
- **Unlock**: sending signed, or saving an encrypted draft (no secret key
  needed to encrypt to oneself, so drafts never prompt), or reading needs
  the key unlocked; the unlock dialog (section 7.4) appears once and the
  send continues after it.
- **Size**: an encrypted message is built in memory; over 25 MB of
  attachments the composer says encrypted sending may be slow, over 50 MB
  (the upload limit) it refuses.

### 7.3 Reading

- **Message list**: a lock icon in the row for encrypted `security`, a
  signature icon for signed; for encrypted messages the subject `[...]`
  or `...` and the empty preview show as "Encrypted message" (italic,
  localized). After the message is decrypted in this tab, the row shows
  the real subject from the in-memory cache (never stored anywhere).
- **Opening** an encrypted message: if a matching key is unlocked, it
  decrypts at once; otherwise the reading pane shows an inline panel
  "This message is encrypted" with the passphrase field for the key(s)
  that can open it (names and fingerprints from the PKESK/RecipientInfo
  matched against own keys) and "Unlock". No own key matches: "This
  message was encrypted for keys you don't have here", listing them, with
  "Import a key".
- **Decrypted content** is rendered through the existing path: the
  webmail builds an `Email`-shaped object from the decrypted tree
  (`bodyValues`, `textBody`, `htmlBody`, `attachments` with local data)
  and passes it to `MessageBody`, which sanitizes HTML with DOMPurify into
  the sandboxed iframe as for any mail. Inline images are handed over as
  `data:` URLs (CSP allows `data:` images; `fetch` of `blob:` URLs is not
  allowed by `connect-src 'self'`); attachments download through object
  URLs. Decrypted messages are kept in an in-memory cache of the last 20,
  cleared on lock and sign-out.
- **Security banner** (`crypto/reading/SecurityBanner.tsx`), above the body,
  outside the message iframe, never inside content (so a message cannot
  draw a fake one). One line, an icon, a short text, and "Details":

  | Situation | Tone | Text (en) |
  |---|---|---|
  | Decrypted and signature valid, key verified or local | success | "Encrypted · Signed by Ana García <ana@example.org>" |
  | Signature valid, key not verified | neutral | "Signed by ana@example.org · key not verified" |
  | Decrypted, not signed | neutral | "Encrypted · not signed: the sender is not proven" |
  | Signature valid but signer ≠ From | warning | "Signed by a different address: eva@other.test" |
  | Signer key unknown | neutral | "Signed with an unknown key" + "Look up key" |
  | Signature invalid | error | "The signature is not valid: this message may have been changed" |
  | S/MIME chain not trusted | warning | "Signed with a certificate that is not trusted" + "Trust it for ana@example.org" |
  | S/MIME revocation unknown | neutral detail | shown only in the details |
  | Key revoked or expired at signing time | warning | "Signed with a key that was revoked" / "…had expired" |
  | Encrypted, `hp="cipher"` claimed but arrived unencrypted, or other structure tampering | error | "This message's protection was removed or changed in transit" |
  | Only part protected (inline PGP with extra text, list footer) | warning | "Only part of this message is protected" |
  | Cannot decrypt | error | "This message cannot be decrypted" + reason |
  | Too large | neutral | "Too large to decrypt in the browser (over 64 MB)" |

- **Details dialog**: for each layer (encryption, signature), what was
  used: algorithm, key or certificate (fingerprint in groups of four, user
  IDs or subject, issuer, validity, source of the key), signing time; for
  S/MIME the chain as a list from the signer to the root with each
  certificate's status and the revocation result; protected header fields
  and the obscured outer ones (`HP-Outer`); actions: "Mark as verified"
  (stores or updates the PeerKey with `verified: true`), "Trust this
  certificate for <address>" (S/MIME, the same), "Save key" (unknown key
  found), "Download public key". Fingerprints are shown in a monospace,
  `dir="ltr"` isolate.
- **S/MIME validation**: PKI.js `CertificateChainValidationEngine` with the
  trust anchors = shipped Mozilla email roots + administrator roots
  (`CryptoTrust/get`) + certificates the user verified; intermediates from
  the message, the user's peer keys and AIA `caIssuers` (relay); validity
  at the signing time when the signing time is within the certificate's
  validity, else now; revocation by OCSP (relay), then CRL (relay) when no
  OCSP URL; a revoked certificate fails, an unknown status is a detail
  line, not a failure. The signer's address must be in the certificate
  (SAN rfc822Name or emailAddress, RFC 8550 matching: domain
  case-insensitive, local part too).
- **Collecting S/MIME certificates**: after a signature verifies and the
  chain validates, the signer's certificate is saved as a PeerKey
  (`source: "smime"`) for the `From` address if it is not there, so the
  user can encrypt a reply. Autocrypt keys are collected by the server
  (section 4.6).
- **Replying and forwarding** a decrypted message quote the decrypted
  text, with Encrypt on (section 7.2). Header protection: replies use the
  inner `Subject` and inner `References` (RFC 9788 §6).

### 7.4 Encryption settings page

Sections, top to bottom:

1. **My OpenPGP keys** — a list: user ID (first), fingerprint (last 16 hex,
   full in details), addresses, created and expires dates, status chip
   (Active, Expires soon (30 days), Expired, Revoked), badges "Default",
   "Published", "Copy on server". Row menu: Set as default, Publish /
   Unpublish, Keep a copy on the server / Remove server copy, Extend
   expiry (1, 2 or 3 years, re-signs self-signatures with
   `reformatKey`-style rebinding that keeps the key material and
   fingerprint), Export public key (`<fpr>.asc`), Export secret key
   (asks for the current passphrase and a passphrase for the file,
   iterated S2K for other programs, with a warning), Revoke (asks why: key
   compromised, superseded, no longer used; uploads the revoked key,
   offers to create a new one), Delete (from server and this browser;
   double confirmation when no other copy exists). Buttons: **Create
   key**, **Import key**.
   - *Create key*: a dialog with the addresses to include (primary
     checked; aliases listed), name (display name), expiry (3 years,
     choices 1/2/3/never), passphrase twice (at least 12 characters, a
     strength hint, and "You'll need this to read your encrypted mail. We
     can't recover it."), and the storage choice: "Keep a copy on the
     server so you can use this key on other devices" (unchecked; hidden
     when the policy forbids escrow). Without the server copy, the dialog
     ends on a mandatory "Download a backup" step (secret key file and
     revocation certificate). With it, it still offers the revocation
     certificate download.
   - *Import key*: paste or choose a file (`.asc`, `.gpg`, `.pgp`, `.key`);
     public-only keys are refused here with a pointer to "Correspondents'
     keys"; an unprotected secret key must get a passphrase; a v6 key
     imports with the warning "GnuPG and Thunderbird can't read messages
     signed or encrypted with version 6 keys yet"; the key must bind at
     least one of the user's addresses (a key with other addresses is
     allowed and shows them as "not your address").
2. **My S/MIME certificates** — list: subject, email, issuer, valid until,
   status, Default. Menu: Set as default, Publish in the directory, server
   copy, Export (PKCS #12 with a new passphrase), Delete. Button **Import
   certificate (.p12, .pfx)**: file, its passphrase, then the passphrase to
   store it under (default: the same; at least 12 characters), server copy
   choice. Legacy PKCS #12 encryption shows: "This file uses old
   encryption that this webmail can't open. Convert it with: `openssl
   pkcs12 -in old.p12 -legacy -nodes | openssl pkcs12 -export -out
   new.p12`" with a copy button. A certificate without `emailProtection`
   or without the user's address is refused with the reason.
3. **Preferences** — Default for new messages (OpenPGP / S/MIME), Sign
   messages by default, Encrypt when possible (sets Autocrypt
   `prefer-encrypt=mutual`), Send my public key with messages (Autocrypt),
   Collect keys from incoming messages (Autocrypt), Look up recipients'
   keys on their domain (WKD) with one line on what it reveals, Look up
   keys on keys.openpgp.org with a two-line privacy warning (off, hidden
   when the policy forbids), Keep keys unlocked for (5 minutes, 15 minutes,
   1 hour, until I sign out), Hide the subject of encrypted S/MIME
   messages.
4. **Correspondents' keys** — search box, list (address, type, source,
   fingerprint tail, status, verified mark), row menu: Mark as verified
   (shows the full fingerprint to compare, "Compare this with the
   fingerprint your correspondent gives you"), Download, Delete. Button
   **Import public key**.
5. **This browser** — "Keys stored in this browser: 2", "Lock now", and
   "Remove keys from this browser" (they stay on the server if copied
   there).

**Passphrases and unlocking.** The unlock dialog lists the keys it opens,
has one passphrase field (it tries the passphrase on every locked own key,
so one passphrase used for several keys unlocks them together) and a
"Keep unlocked for" select prefilled from settings. Unlocked keys live in
the Worker and are dropped when the idle time passes (any use resets it),
on "Lock now", on sign-out, on session expiry (the shell's 401 handling
calls `lock()`), and when the tab closes. Passphrases are never stored:
not in `localStorage`, not in `sessionStorage`, not in IndexedDB, not in
the server. Wrong passphrase: "Wrong passphrase", no lockout (it is
local), but five failures in a row add a 5-second delay.

**Keys on a new browser.** On sign-in, the page compares server keys with
IndexedDB: keys with a server copy are usable after unlocking (the
escrow is downloaded into IndexedDB on first unlock); keys without one
show "Not on this browser — import your backup".

### 7.5 Key changes and pinning

When the user sends encrypted to a looked-up (`wkd`, `vks`, `contact`,
`directory`) key, the webmail stores it as a PeerKey with `source:
"lookup"`, pinning it. Later, if the chosen candidate for that address
has a different fingerprint than the pinned key and the pinned key is
still active and not revoked, the chip shows `changed` and the send
dialog asks: "Bo's key has changed since you last wrote to them" with
"Use the new key" (updates the pin), "Keep the old key", "Compare
fingerprints". Local users' keys are not pinned (the server is
authoritative for them; section 8.1 explains the trust). Revoked or
expired pinned keys are replaced silently by an active candidate.

### 7.6 Keyboard

| Key | Where | Action |
|---|---|---|
| `Alt+Shift+E` | composer | Toggle Encrypt |
| `Alt+Shift+S` | composer | Toggle Sign |
| `Alt+Shift+L` | anywhere | Lock keys now |
| `Enter` | unlock field | Unlock |
| `Escape` | dialogs | Close |

The shortcuts are listed in the shell's shortcut dialog under
"Encryption". The banner's "Details" is a normal button in the tab order
right after the message header.

### 7.7 Accessibility

- The banner is a `role="status"` region announced once when its result
  is known ("Signed by Ana García, verified"); errors use
  `role="alert"`. Status never relies on colour: every state has its own
  icon and text.
- Toggle buttons have `aria-pressed`; chip status is part of the chip's
  accessible name ("Bo Ek, bo@remote.test, encryption key found").
- Fingerprints are read in groups (`aria-label` with spaces between
  groups of four).
- Dialogs trap focus and return it; the passphrase field has
  `autocomplete="off"` and a show/hide button with `aria-pressed`.
- Axe runs on the settings page, the unlock dialog, the details dialog,
  the compose toolbar and every banner state, in LTR and RTL.

### 7.8 Internationalisation

- All text through Lingui; new strings land in `en` and `es`, `ar` may
  trail but the pseudo-locale run must pass. The `crypto.*` codes from the
  server map to messages in one table (`crypto/errors.ts`).
- Dates through `Intl.DateTimeFormat` (key creation, expiry, signing
  time); "expires in 12 days" through `Intl.RelativeTimeFormat`.
- Fingerprints, key IDs, addresses, PEM/armor and the OpenSSL command are
  always left-to-right isolates (`<bdi dir="ltr">`) inside RTL text, in a
  monospace font with Western digits.
- RTL: the banner's icon sits at the inline start, the Details button at
  the inline end; chips mirror as today; the toolbar toggles keep their
  order in logical terms.

### 7.9 Phone layout

Below the `md` breakpoint:

- Compose: Sign and Encrypt move into the composer's overflow menu as two
  switches under "Security", and a lock icon in the composer's top bar
  shows the state; recipient chips keep their status icon.
- Reading: the banner is one line with the icon and a shortened text; tap
  opens the details as a full-screen sheet.
- The unlock prompt is a bottom sheet; the settings page is the settings
  shell's phone layout, with each section collapsed into a list item.
- Key generation, import and export are full-screen dialogs.

---

## 8. Security and abuse considerations

### 8.1 Threat model

| Adversary or event | Protected? | How, or why not |
|---|---|---|
| Network observer between browser and server, or between mail servers | Yes | TLS; and content of E2E messages is encrypted end to end |
| Other mail servers and providers a message crosses | Content yes, metadata no | Outer headers (From, To, Cc, Date, Message-ID, In-Reply-To, References, S/MIME subject by default), size, timing travel in clear |
| Theft of the database or a backup (read) | Content of E2E mail and encrypted drafts: yes. Escrowed keys: as strong as the passphrase. Metadata: no | OpenPGP escrow costs an attacker one Argon2id (64 MiB, t=3) per guess, S/MIME escrow one PBKDF2-SHA-256 with 600,000 iterations per guess (weaker; the import dialog says so). The thief learns: public keys and which addresses have them, key metadata, the escrow ciphertexts, peer keys and Autocrypt state (who writes to whom with OpenPGP), recent lookup addresses (24 h), settings, and all mail metadata as today |
| Write access to the database or blob store | Partly | Escrow tampering is detected (AEAD for OpenPGP, the PKCS #12 MAC for S/MIME), closing RFC 9580 §13.7's key-corruption attacks. **Public key substitution is not prevented**: someone who can write `crypto_key` can make local senders and WKD clients encrypt to their key. Pinned and verified peer keys (section 7.5) detect it for repeat correspondents |
| Malicious or compromised server operator serving modified JavaScript | **No** | The server delivers the code that handles passphrases and plaintext. It can capture them on next login. This is the classic limit of webmail E2E and no CSP, SRI or Worker changes it. Users who must defend against their own server use a desktop client |
| An administrator reading users' mail through the console or the database | For E2E mail: yes (short of modifying the code, above). For plain mail: no, as today | The console never shows key material |
| XSS in the webmail | Partly | CSP, DOMPurify and the sandboxed iframe make it hard; if it happens, keys stay in the Worker and are never exported without the passphrase, but the attacker can ask for decryptions and signatures while keys are unlocked (hence the short default unlock time) and can capture a passphrase typed afterwards |
| Malicious message content (EFAIL, decryption oracles) | Yes | Remote content is blocked by CSP (`img-src 'self' data: blob:`, no remote fonts or styles), so the exfiltration channel of EFAIL does not exist; OpenPGP requires MDC/AEAD (`allowUnauthenticatedMessages: false`); the decrypted tree is rendered alone, never merged with unencrypted siblings; S/MIME CBC (unauthenticated) relies on the same absence of a back channel |
| Signature and status spoofing in the UI | Yes | Status is drawn by the app outside the message iframe; the signer's address is compared with `From`; protected header fields replace outer ones only when signed or decrypted |
| Forged senders planting keys (Autocrypt, S/MIME collection) | Mitigated | Autocrypt collection requires our authentication results to verify the `From` domain; S/MIME collection requires a valid signature, a validated chain and the address in the certificate; key changes surface (section 7.5). Autocrypt remains trust-on-first-use, and a domain that does not authenticate its mail gives no keys |
| The recipient's domain operator (WKD) | No | WKD trusts the domain by design; a domain can publish a key it controls. Verified peer keys are the defence |
| keys.openpgp.org learning whom users write to | User choice | Off by default; the request comes from our server, not the user's browser |
| Stolen laptop or browser profile | Yes, to the passphrase's strength | IndexedDB holds only the AEAD/Argon2-protected key; nothing decrypted is persisted |
| Server-side scanning (spam, viruses) | — | Cannot see encrypted content; attachments inside arrive unscanned |
| Future quantum computers | No | No post-quantum keys in v1 |
| Lost passphrase | — | Nobody can recover the key or the mail encrypted to it, including administrators; the UI says this when a key is created |

### 8.2 Notes on specific choices

- **Our RSA code is not constant-time.** In a browser, a timing attack on
  RSA decryption needs the attacker to submit chosen ciphertexts and
  measure the victim's decryption time; a message the user opens gives no
  such measurement to a remote party (no read receipts, no remote loads,
  results are not reported to the sender). The RFC 3218 countermeasure
  removes the padding oracle. Accepted; revisited if Web Crypto gains
  RSAES-PKCS1-v1_5 (it will not, by the spec authors' choice) or a
  maintained constant-time JS implementation appears.
- **The `rsa` advisory on the server** concerns RSA decryption timing; the
  server never decrypts with RSA (it parses and verifies). The advisory
  exception names that reason.
- **Autocrypt keys are opportunistic.** They make encryption possible, not
  authenticated; the banner says "key not verified" for them until the
  user verifies.
- **No decryption on the server, ever.** There is no code path that
  receives a passphrase. A future "gateway mode" would be a separate
  design with its own consent.

### 8.3 Abuse

- **Lookup amplification and scanning**: per-user and per-destination
  rate limits (section 2.4), the SSRF rules (section 4.3), the
  organisation cache, response caps. A user cannot make the server fetch
  arbitrary URLs: WKD and VKS URLs are built from an address; PKI URLs
  are free-form, so they get the strictest checks and the smallest
  budget.
- **WKD enumeration**: per-IP limit; only addresses with published keys
  answer.
- **Storage**: limits per account (section 2.4); peer keys evict
  automatically collected rows first.
- **Escrow as file storage**: escrow must parse as a protected key whose
  public part is a key of the account; 256 KiB cap.

### 8.4 Logging

The server logs no key material, no escrow, no lookup bodies. Lookups log
at `debug` the domain and status, never the full address. The log
redaction rule of `docs/admin-api.md` gains field names containing
`passphrase` and `secret_key` (the latter is already covered by
`secret`).

### 8.5 Mailvelope

**Not integrated in v1.** Mailvelope's client API (`window.mailvelope`,
`createEditorContainer`, `createDisplayContainer`, still maintained,
extension 6.3.0 of 2026-06) lets a webmail delegate crypto to the browser
extension, which defends against a malicious server for its users. It is
the right answer to the limit in section 1, but supporting it means a
second compose and display path, and its users are few. The settings page
mentions it as an option for users who do not trust the server; how it
behaves with our sandboxed message iframe is **(unverified)**. Revisit
after v1.

### 8.6 CSP and supply chain

- **CSP** for `index.html` (package B, `rp-http`, and `docs/web-api.md`):
  `script-src 'self' 'nonce-{n}' 'wasm-unsafe-eval'` and a new
  `worker-src 'self'`. `'wasm-unsafe-eval'` lets scripts the policy
  already allows compile WebAssembly (OpenPGP.js's Argon2); it does not
  allow `eval`, `new Function` or injected scripts. `connect-src` stays
  `'self'`: the browser talks only to our server. Responses for
  `/assets/*.js` also carry `Content-Security-Policy: default-src 'none';
  script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'`, which a
  browser applies to a Worker script and ignores for a classic script.
  Whether dedicated Workers take their policy from their own response or
  from the page is **(unverified)**; either way the result is the same
  policy.
- **Pinned versions**: `openpgp`, `pkijs`, `asn1js`, `postal-mime`,
  `bytestreamjs`, `@noble/hashes`, `@peculiar/utils` are exact versions
  (no `^`) in `apps/webmail/package.json` and, through `package-lock.json`
  integrity hashes, byte-pinned. `npm ci` only. None of them has install
  scripts (checked in their registry metadata); the license check also
  fails the build if a new dependency gains one (`hasInstallScript` in the
  lock file).
- **Updates** are deliberate: a pull request that bumps one of these
  packages includes the upstream changelog link and `npm diff` of the
  published files, and runs the crypto test vectors (section 9.3).
- **`eckey-utils`** is installed with OpenPGP.js but never bundled for the
  browser; it jumped from 0.7.14 to 2.0.0 within a day in November 2026
  after three idle years, so the lock file stays on 0.7.14 and the build
  check asserts it is absent from `dist`.
- **Build checks** (`apps/webmail/tools/check-dist.mjs` gains): no
  `eval(`/`new Function(` in any asset (already there), the crypto chunks
  exist and are not imported by the entry chunk, `eckey-utils` absent,
  and a generated `assets/third-party-notices-<hash>.txt` listing every
  bundled package with its license (LGPL requires the notice).
- **License check** `scripts/check-licenses.mjs`, in CI after `npm ci`:
  reads `package-lock.json`; production dependencies must be one of MIT,
  MIT-0, ISC, BSD-2-Clause, BSD-3-Clause, 0BSD, Apache-2.0, BlueOak-1.0.0,
  CC0-1.0, MPL-2.0, `(MPL-2.0 OR Apache-2.0)`, or
  `LGPL-3.0+`/`LGPL-3.0-or-later` **for `openpgp` only**; development
  dependencies may also be Python-2.0 and CC-BY-4.0 (present today).
- **Releases** are signed with an SBOM (plan section 4); the SBOM lists
  the crypto packages. Administrators can compare the served `/assets/`
  hashes with the release; an end-user check is not offered (it would
  need code the server does not serve: an extension).

---

## 9. Work split

Three packages, built in parallel from this document.

### 9.1 Package A — crypto domain, storage, WKD, lookups, admin (server)

**Owns**

- New crate `crates/rp-crypto`: `lib.rs` (`Crypto`), `openpgp.rs`,
  `x509.rs`, `wkd.rs`, `autocrypt.rs`, `fetch.rs` (with the SSRF guard),
  `lookup.rs`, `pki.rs`, `worker.rs`, `directory.rs` (the trait).
- `crates/rp-store/src/crypto.rs` (types and `CryptoStore`) and
  `crates/rp-store-postgres/src/crypto.rs` (its SQL).
- Migration **`0014_crypto.sql`** exactly as in section 2.3; the
  `delete_account` additions (section 2.5); `NewEmail.crypto_inbox` and
  the row insert in the store's `deliver` (section 2.3), and its setting in
  `Mail::deliver`.
- The move of `trust.rs` to `rp_mailauth::trust` with the calendar's
  re-export.
- In `rp-http`: the WKD routes (section 4.2) with their rate limiter. In
  `rp-admin-api`: section 6 (endpoints, the `wkd` DNS record and check,
  `with_tls_names`, `Domain.wkd`, `User.keys`). In `rustpost`: the
  `[crypto]` section (`enabled` default true, `allow_private_fetch`,
  `fetch_roots`, `nameservers`), constructing `Crypto` with the contacts
  adapter when `rp-contacts` exists, running `run_inbox` and `purge` in the
  scheduler role.
- `Cargo.toml` workspace entries (`pgp`, `x509-cert`, `der`, `pkcs12`,
  `sha1`; `hyper` gains `client`), `deny.toml` (`pgp` wrapper rule; the
  RUSTSEC-2023-0071 exception with its reason).
- `interop/crypto.py` (Python standard library only, like the others;
  fixtures in `interop/fixtures/crypto/` with a README saying how each was
  made with GnuPG 2.4 and OpenSSL 3, committed once).

**Mocks**: `Directory` (an in-memory implementation in tests); the WKD
side of lookups against a local HTTPS server started by the tests with a
fixture CA (`allow_private_fetch`, `fetch_roots`).

**Tests to deliver**

- `openpgp`: inspection of fixture keys from GnuPG, OpenPGP.js, Sequoia
  and Thunderbird exports (v4 Ed25519, RSA 3072, v6, expired, revoked,
  a subkey-revoked key, a user ID with a broken self-signature, a key
  with secret packets); `for_address` output parsed back has exactly the
  address's user ID; `check_protected_secret` refuses an unprotected key;
  WKD hash test vector.
- `x509`: SAN and emailAddress extraction, EKU and key usage rules,
  `check_protected_pkcs12` on an OpenSSL 3 PFX and a hand-made one with a
  plain key bag.
- `fetch`: every refused range (table-driven), DNS answers mixing a public
  and a private address, a redirect to a private address, size and time
  limits, NXDOMAIN fallback from advanced to direct, no fallback on
  timeout.
- `autocrypt`: the Level 1 §2.3 update rules as a table (newer, older,
  equal dates, no header, `multipart/report`, two headers, `addr`
  mismatch); trust precondition with forged and genuine
  `Authentication-Results`.
- Store conformance for every `CryptoStore` method, including the
  default-key uniqueness under two concurrent writers, the WKD query with
  a removed and a reassigned alias, and account deletion leaving no rows.
- Admin API: request/response tests of section 6; the DNS check with and
  without the certificate name.
- **Interop script** `interop/crypto.py`, run as `python3 -I
  interop/crypto.py target/debug/rustpost --postgres <url>`:
  WKD advanced and direct paths (with `Host`), `policy`, `HEAD`, CORS
  header, 404 for a disabled domain and an unpublished key, hash computed
  in Python; upload of a fixture key through `CryptoKey/set` then WKD
  serving the cut key (packet tags checked with a 40-line Python packet
  reader); `KeyLookup/get` against a fake WKD served by the script over
  TLS; Autocrypt collection from an inbound message whose SPF aligns
  (DMARC pass) and none from one that fails; **the pass-through check of
  section 4.1** with fixtures (PGP/MIME signed, PGP/MIME encrypted, S/MIME
  multipart/signed, S/MIME opaque signed-data, S/MIME enveloped, inline
  PGP) through port 25, port 587 and `Email/import` +
  `EmailSubmission/set` to a local mailbox and to the SMTP sink, comparing
  the bytes after the top-level header block; `security` values and empty
  previews.

**Settled during implementation (package A).**

- *Store (2.3).* `NewEmail` gains `autocrypt_from: Option<String>` next to
  `crypto_inbox`: the store needs the lowercase single `From` address for
  the known-peer check, and only `Mail::deliver` sets either. `Mail` gains
  `with_crypto_inbox(bool)` (on by default; the binary turns it off with
  `[crypto] enabled = false`). `CryptoStore` methods that would clash with
  `Store` are prefixed `crypto_`; the account behind an inbox row is found
  through its addresses. `remove_peer_key` also deletes the Autocrypt state
  that held the key. A peer-key refresh keeps `verified` once true and only
  changes the source to `import`.
  With Sieve (docs/sieve.md) delivery is planned: the fields go on the
  first copy filed outside Junk and Trash, as for iMIP; Sieve notices and
  redirect fallbacks never get a row.
- *Defaults (3.1, 5.3).* `is_default: false` on the default is ignored: a
  kind with keys always has one default. Removing the default promotes the
  newest (by key creation) other key that is neither expired nor revoked,
  or none. `CannotEncrypt` is refused only for keys that are active; an
  expired or revoked key may be imported.
- *Normalising OpenPGP keys (3.2).* What is stored and served keeps the
  primary key, user IDs and subkeys with the self-signatures that verify;
  third-party certifications and unverifiable signatures are dropped. The
  primary self-signature that gives expiry and flags is the direct-key
  signature for v6 keys, and for v4 the newest of the direct-key
  signatures and the primary user ID's binding (a direct-key signature
  wins a tie). A key whose every user ID certification fails is
  `BadSelfSignature`; one without user IDs `NoVerifiedUserId`.
  `openpgp::split` cuts a key ring (a WKD answer may hold several keys).
- *Crates (2.1).* `pkcs12` 0.1 is built on `der` 0.7, `x509-cert` 0.2 and
  `cms` 0.2; rather than a second copy of that stack, `check_protected_pkcs12`
  walks the PFX with a 100-line BER reader of ours (`asn1.rs`), which also
  handles the indefinite lengths some exporters write. `der` is used through
  `x509_cert::der`. rPGP is built without its default `bzip2` feature (keys
  hold no compressed data, and `libbz2-rs-sys`'s licence is not on the
  allowlist). `deny.toml` also keeps `x509-cert` behind `rp-crypto`, and `rp-acme`,
  which reads the server's own certificate chains (docs/acme.md).
- *API additions (3.1).* `Crypto::state(actor, kind)`, `wkd_domains`,
  `domain_wkd`, `peer_key`, `escrow_count`, `inbox_state`, `with_resolver`
  and `with_fetcher` (tests). `Lookup` gains `by_fingerprint`;
  `RemoteStatus` gains `Forbidden` (the PKI relay's `forbidden`);
  `Refusal` gains `NoUserIdForEmail`, `InvalidValue(field)`,
  `RequestTooLarge`, `RootTaken` and `RootExpired`; `KeyCounts.escrowed`
  is a boolean, as `User.keys` shows it.
- *Config (3.1).* `rp_crypto::Config` gains `fetch_port` (tests only: every
  lookup connects to that port, while URLs must still use 443 or 80),
  `keyserver` (the key server's URL, for tests) and `own_addresses` (the
  binary resolves its hostname at start). `[crypto]` has `enabled`,
  `allow_private_fetch`, `fetch_roots` (PEM files), `nameservers`, and the
  test-only `fetch_port` and `keyserver`.
- *Lookups (4.3).* A WKD answer with no key for the address is cached as
  `not_found`; a rate-limited attempt is not cached. A cached answer is
  `cached` also with `remote: false`. A DNS failure (not NXDOMAIN or
  NODATA) of `openpgpkey.<domain>` is an `error`, with no fall back.
- *Autocrypt (4.6).* A header counts only with an active key that binds the
  `From` address. The effective date is the earlier of `Date` and the
  delivery time. When every peer key is protected (`TooManyPeerKeys`) the
  message is done without collecting.
- *PKI relay (4.7).* Failures are not cached; an answer without a
  `nextUpdate` is kept an hour. An OCSP request without a body is an
  `error`.
- *WKD (4.2).* Methods other than GET and HEAD answer 405. The per-IP limit
  is `rp_http::Config.wkd_per_minute` (120), counted per IPv6 /64 as the
  login limiter does.
- *Directory (3.4).* The adapter is `crates/rustpost/src/directory.rs`
  over `Contacts::keys_for` and `publish_directory_keys`: KEY values given
  by URI are skipped (never fetched), a missing media type is sniffed (DER
  certificate or OpenPGP), and publication keeps contacts' limits (4 keys
  of at most 64 KiB, the default keys first, as rp-crypto orders them).
  With `[contacts] enabled = false` the binary uses
  `rp_crypto::directory::Unavailable`: lookups say `contacts: unavailable`
  and keys stay unsynced for the daily purge (up to 500 accounts a run).
  Known gap: an account whose last key is removed while publication fails
  keeps its old directory keys, since no unsynced row remains to retry.
- *JMAP plumbing.* Package B's `Services` and the contacts design's
  `Domains` are one struct, `rp_jmap::Domains { calendars, contacts,
  crypto }`; `Services`, `session_for` and `api_for` remain as aliases.
- *Admin (6).* `Domain.wkd` and `User.keys` are absent when encryption is
  off. In the `wkd` check, address records count only if every one is among
  the hostname's addresses; a failed A or AAAA lookup makes the record
  `error`.
- *Trust (3.3).* The test joining delivery's forgery stripping with the
  rules stays in `rp-calendar` (`rp-antispam` depends on `rp-mailauth`).
- *Fixtures (9.1).* No Sequoia or Thunderbird exports: neither was
  available. The v6 key comes from OpenPGP.js; the broken self-signature
  is built in the test. Messages come from `make-messages.py` (GnuPG and
  OpenSSL), with the 4.4 (a) and (b) structures built by hand, not by the
  webmail's builder.

### 9.2 Package B — JMAP surface, MIME detection, CSP (server)

**Owns**

- `rp-mime`: `Protection`, its detection in `parse`, the `MessageMeta`
  field (section 4.1).
- `rp-jmap`: `Email/import` (in `email.rs` or a new `import.rs`), the
  `security` property and the `preview`/`hasAttachment` rules (`email.rs`,
  `body.rs`), new modules `crypto_key.rs`, `peer_key.rs`,
  `key_lookup.rs`, `crypto_settings.rs`, `pki.rs`, `crypto_trust.rs`; the
  capability, session and dispatch changes; ids `W`/`Z` in `ids.rs`.
  `rp-http` passes `Crypto` to `rp_jmap` like `Calendars`.
- `rp-http`: the CSP changes of section 8.6 (`files.rs`) and the
  `/assets/*.js` Worker policy header.
- `docs/web-api.md`: the CSP line and a short section pointing at
  section 5 of this document.

**Mocks**: until A lands, an in-memory `Crypto` double with the section 3
signatures (it can stay as the test double). `Email/import`, `security`
and the CSP need nothing from A and merge first.

**Tests to deliver**

- `Protection` detection on every structure of sections 4.4 and 4.5,
  including the mailing-list wrapper, `x-pkcs7-*` spellings, `smime.p7m`
  without `smime-type`, inline armor after whitespace, and plain messages
  that merely mention "BEGIN PGP" later in the text.
- `Email/import`: bytes stored are bytes uploaded (hash compare), keywords
  and mailboxes, creation-id references into `EmailSubmission/set`,
  explicit envelopes with Bcc, `onSuccessDestroyEmail` of a Bcc copy,
  every SetError.
- Every crypto method and SetError of section 5 against the double, then
  against A's implementation.
- The CSP header on `index.html` and the Worker header on `/assets/*.js`.

### 9.3 Package C — webmail crypto (web repository)

**Owns**

- `apps/webmail/src/crypto/**`: `worker/`, `client.ts`, `mime/`
  (`split.ts`, `build.ts`, `parse.ts` over postal-mime), `openpgp/`,
  `smime/` (`rsa-pkcs1.ts`, `pkcs12.ts`, `cms.ts`, `chain.ts`,
  `roots.generated.json`), `keystore.ts` (IndexedDB), `lookup.ts`,
  `send.ts`, `compose/` (toolbar, chip status, dialogs), `reading/`
  (banner, details, unlock panel), `settings/EncryptionPage.tsx`,
  `errors.ts`.
- The insertion points named in section 7.1 (`ReadingPane.tsx`,
  `MessageRow.tsx`, `Composer.tsx`, `draft.ts`, the chip slot in
  `RecipientField.tsx`), and the Encryption page registration in the
  settings shell (or the interim dialog).
- `packages/jmap-client`: types (`CryptoKey`, `PeerKey`, `KeyLookup`,
  `CryptoSettings`, `PkiResult`, `Email.security`), the methods in
  `MethodMap`, the capability constant, `Email/import`.
- `apps/webmail/src/mock/crypto.ts`: every method of section 5 from
  memory, a fake WKD with two remote keys, and sample protected messages
  generated at mock start with OpenPGP.js (so the mock exercises real
  verification).
- `apps/webmail/tools/update-smime-roots.mjs` (generates
  `roots.generated.json` from NSS `certdata.txt`, MPL-2.0, keeping roots
  with `CKA_TRUST_EMAIL_PROTECTION` = `CKT_NSS_TRUSTED_DELEGATOR`; run by
  hand per release, output committed), `scripts/check-licenses.mjs` and
  its CI step, the `check-dist.mjs` additions, the pinned dependencies.
- Locale catalogs; Playwright and axe specs.

**Mocks**: the whole server, through the existing mock mode.

**Tests to deliver**

- Vitest: MIME builder output byte-for-byte against fixtures for each
  structure of section 4.4; the splitter against messages from
  Thunderbird, GnuPG/Mutt, Outlook, Apple Mail and OpenSSL fixtures
  (shared with package A's `interop/fixtures/crypto/`); round trips
  build → sign/encrypt → parse → verify/decrypt for OpenPGP and S/MIME;
  RFC 9788 test vectors (Appendix C) parsed with the expected inner and
  outer headers; `rsa-pkcs1.ts` against RFC 8017 examples and an OpenSSL
  interop corpus; PKCS #12 import of OpenSSL 3 and Windows AES exports,
  and the legacy detection; the key selection rule of section 7.2 as a
  table; Autocrypt recommendation (Level 1 §2.4) as a table; the
  unlock timer.
- Component tests with the mock: create, import, export, revoke a key;
  unlock; compose with every chip state and the blocking dialog; Bcc
  producing separate copies (asserted on the mock's received requests);
  encrypted draft save and reopen; every banner state.
- Playwright against the mock: by keyboard only, create a key, send an
  encrypted reply, read it back from Sent; axe on every view and dialog;
  LTR and RTL screenshots; phone viewport.
- After integration: a Playwright run against a real server: two users
  exchange signed and encrypted mail, WKD lookup of a local user from a
  second organisation's perspective (through `KeyLookup`), and the Sent
  copy decrypts.

### 9.4 Order of integration

1. **B, first**: `Protection`, `Email/import`, `security`, CSP. Merged
   alone; C can send real protected mail from here on.
2. **A**: migration 0014, store, `rp-crypto` with own keys, peer keys,
   settings, WKD and the admin API; then lookups and the fetcher; then
   Autocrypt and the PKI relay. Each merged when its part of
   `interop/crypto.py` passes.
3. **B**: the crypto JMAP methods on A's implementation.
4. **C** develops against its mock throughout, switches to the real server
   after step 3, and is merged when the real-server Playwright run passes.
5. The manual client pass (9.5) closes the feature.

Migration number: **0014** (contacts 0012, Sieve 0013). If they land in
another order nothing changes; if another migration takes 0014, A takes
the next free number.

### 9.5 Real clients to try by hand

Against a server with a real certificate that names
`openpgpkey.<domain>`, two local users and outside mailboxes. Results,
and corrections to this document, go here.

| Client | Must be tried |
|---|---|
| Thunderbird (current release and ESR) | Discovers our user's key by WKD; reads our signed, encrypted and signed+encrypted mail with the inner subject; its replies verify and decrypt in the webmail; its S/MIME signed and encrypted mail reads in the webmail and ours in it |
| GnuPG 2.4/2.5 | `gpg --auto-key-locate clear,wkd --locate-keys ana@<domain>`; `gpg-wks-client --check`; Mutt or Neomutt reading our PGP/MIME and sending PGP/MIME and inline PGP back |
| Proton Mail | Sends to our user encrypted after WKD discovery; reads our encrypted mail; protected subject shown |
| Outlook classic and Outlook for Mac | S/MIME both ways with a commercial certificate (RSA): our CBC/PKCS #1 v1.5 messages open, its signatures verify in the webmail, its encrypted mail decrypts |
| Apple Mail (macOS, iOS) | S/MIME both ways |
| Delta Chat or FairEmail | Its `Autocrypt:` header is collected; our header lets it encrypt to us |
| keys.openpgp.org | Opt-in lookup finds a verified key; a by-fingerprint lookup for an unknown signer |
| Sequoia `sq` | `sq network wkd search` finds our key (a second implementation of WKD) |

---

## 10. Risks and open questions

Each item was not verified while writing this. Until it is, the design
takes the stated assumption.

| # | Question | Assumption | How to verify |
|---|---|---|---|
| 1 | Does OpenPGP.js 6.3.3 protect a v4 key with `aeadProtect` + Argon2 and read it back, and does `parseAEADEncryptedV4KeysAsLegacy` (default) interfere? | Yes, no | A unit test in package C on day one; if it fails, protect at rest with iterated S2K and wrap the key in a Web Crypto AES-GCM envelope keyed by Argon2 output (same strength, our own format) |
| 2 | Argon2id with 64 MiB in a phone browser's WebAssembly | Under 2 s on a mid-range phone | Measure in package C on Safari iOS and Chrome Android; fall back to `memoryExponent: 15` (32 MiB) for keys created on phones if not |
| 3 | Do dedicated Workers apply the CSP of their own script response or the page's? | Either; both carry `'wasm-unsafe-eval'` | Test in Chrome, Firefox, Safari with Argon2 in the Worker |
| 4 | Can PKI.js take our RSAES-PKCS1-v1_5 through its crypto engine hook for both EnvelopedData encryption and decryption? | Yes (it has a pluggable `CryptoEngine`) | A spike in package C's first week; else wrap `KeyTransRecipientInfo` handling ourselves (about 150 more lines) |
| 5 | Which share of real PKCS #12 files use legacy PBE (3DES/RC2)? | Many older ones; current OpenSSL 3, Firefox and Windows AES exports work | Try exports from Actalis, HARICA, Sectigo, Windows certmgr (both choices), Firefox, macOS Keychain; if legacy dominates, add 3DES/RC2 decryption for import only |
| 6 | Do Outlook and Apple Mail decrypt AES-GCM AuthEnvelopedData and RSA-OAEP? | Unknown; we send CBC and PKCS #1 v1.5 | Manual pass (9.5); switch defaults per recipient capability (`smimeCapabilities` from their signatures) once known |
| 7 | Does Thunderbird need `protected-headers="v1"` besides `hp=`? | We send both | Remove ours, read in Thunderbird ESR and release |
| 8 | Does Proton look up WKD for external recipients and read RFC 9788 headers? | Yes | Manual pass |
| 9 | Does GnuPG follow WKD redirects as the draft requires, so a website can redirect `/.well-known/openpgpkey/` to the mail server instead of proxying it? | Yes (the draft makes it a MUST) | `gpg --debug ipc --locate-keys` against a redirecting apex; then recommend the redirect in the console help |
| 10 | rPGP's API exposes what section 3.2 needs (signature verification per binding, subpackets) | Yes (its README and docs list them) | Read docs.rs for `pgp` 0.21 when starting `openpgp.rs`; write the semantics tests first |
| 11 | Accepting RUSTSEC-2023-0071 in `deny.toml` | Acceptable with the reason given | Ask maintainers on the pull request; drop the exception when rPGP depends on `rsa` 0.10 |
| 12 | Autocrypt Level 1 without gossip: is that still "Level 1"? | It is the sender/receiver core; we do not claim full conformance | Read Level 1 §2.6 and §5 against our behaviour; say "Autocrypt (Level 1, without gossip)" in the UI |
| 13 | Mailvelope with our sandboxed iframes | Not supported in v1 | Try Mailvelope on the live server; record what happens |
| 14 | Is RFC 9788's "no Bcc in protected headers" right for deliverability through filtering relays? | Yes for our users (we send direct) | Watch bounce rates on Bcc copies; RFC 9788 §11.4 names the trade-off |
| 15 | The contacts design's exact `keys_for` and `publish_directory_keys` signatures | As in section 3.4 | Read `docs/contacts.md` section 3.5 when it is written; the adapter in `rustpost` absorbs differences |
| 16 | NSS `certdata.txt` email trust bits as the shipped root set | Right source, MPL-2.0 | Check the licence header and compare the count with Thunderbird's S/MIME roots |
| 17 | Lookup cache shared by an organisation leaks, by timing, that someone looked up an address | Accepted | Revisit with multi-tenancy (v1.4); per-account cache keys would fix it at the cost of more fetches |
| 18 | Transient visibility of Bcc copies in Drafts to IMAP clients | Accepted | Check with Thunderbird open on Drafts during a send; if visible, import them into a hidden system mailbox |
| 19 | `hp="clear"` signed-only payload root confuses legacy clients | No (unknown parameters and part header fields are ignored) | Manual pass with Outlook and Apple Mail on our signed S/MIME |
| 20 | WKD `policy` file empty vs. keywords | Empty is valid (zero-length allowed) | `gpg-wks-client --check` and `sq network wkd` against the server |
| 21 | Thunderbird and GnuPG import the secret key file we export (iterated S2K, CFB) | Yes | Manual pass |
| 22 | Message list placeholder for `[...]` subjects of messages never opened | Accepted: the real subject is unknown until decryption | — |

Known limits accepted for v1, not questions: the server operator can
subvert webmail crypto by changing the code (section 8.1); encrypted mail
is not searchable by content; attachments inside encrypted mail are not
scanned; S/MIME escrow resists offline guessing less than OpenPGP escrow;
no post-quantum keys; no v6 key generation; no Autocrypt gossip; inline
PGP is read only; legacy PKCS #12 files need conversion.
