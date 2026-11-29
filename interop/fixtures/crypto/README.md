# Crypto fixtures

Keys, certificates and protected messages for the tests of `rp-crypto`
(docs/crypto.md 9.1) and for `interop/crypto.py`. They were made once and
committed; nothing here is secret (every passphrase is
`fixture-passphrase`, and the keys protect nothing).

## Keys and certificates

`make-keys.sh` made these with GnuPG 2.5.24 and OpenSSL 3.6.3 (run from
the repository root). GnuPG ran with `--faked-system-time` so the
creation dates are fixed (2026-11-01, and 2020-01-01 for the expired key).

| File | What |
|---|---|
| `gpg-ed25519.asc`, `.pgp` | v4 Ed25519 + Cv25519, user IDs `ana@example.test` and `ana@other.test`, 3 years; armored and binary |
| `gpg-ed25519-secret.asc` | its secret key, passphrase-protected (S2K 254) |
| `gpg-rsa3072.asc` | v4 RSA 3072 with an RSA 3072 encryption subkey, no expiry |
| `gpg-rsa1024.asc` | RSA 1024 (`--expert`): below the minimum |
| `gpg-expired.asc` | made 2020-01-01, valid one day |
| `gpg-revoked.asc` | its revocation certificate imported |
| `gpg-subkey-revoked.asc` | its encryption subkey revoked (`--edit-key`, `revkey`) |
| `gpg-unprotected-secret.asc` | a secret key without passphrase (S2K usage 0) |
| `smime-ca.pem` | a CA (basicConstraints cA) that issued the following |
| `smime-ana.pem`, `.key` | RSA 2048, SAN `ana@example.test`, digitalSignature + keyEncipherment, EKU emailProtection |
| `smime-ana-ec.pem` | P-256, SAN `Ana@Example.test`, digitalSignature + keyAgreement |
| `smime-subject-email.pem` | address only in the subject's emailAddress |
| `smime-server-eku.pem` | EKU serverAuth only: not for mail |
| `smime-sign-only.pem` | keyUsage digitalSignature only |
| `smime-ana.p12` | `openssl pkcs12 -export` defaults (PBES2, AES-256-CBC) |
| `smime-plain-keybag.p12` | `-keypbe NONE -certpbe NONE -nomac`: a plain key bag |
| `tls-server.pem` | a server certificate naming `mail.example.test`, `openpgpkey.example.test`, `*.wild.test` |

`make-openpgpjs.mjs` made these with OpenPGP.js 6.3.3 (`npm install
openpgp@6.3.3`, then `NODE_PATH=…/node_modules node make-openpgpjs.mjs`):

| File | What |
|---|---|
| `openpgpjs-v4.asc`, `-secret.asc` | the webmail's profile: v4 Ed25519 + Cv25519, two user IDs; secret protected with AEAD and Argon2 (S2K 253) |
| `openpgpjs-v6.asc` | a v6 Ed25519 + X25519 key |

No Sequoia or Thunderbird exports are here: neither program was available
when the fixtures were made. The broken-self-signature case is built in the
test from `gpg-ed25519.asc` and `gpg-rsa3072.asc`.

## Messages

`make-messages.py` built these from the keys above, with GnuPG and OpenSSL
doing the signing and encryption (see the script): PGP/MIME signed (the
structure of docs/crypto.md 4.4 (a)), PGP/MIME encrypted (4.4 (b)), inline
PGP (`gpg --clearsign`), S/MIME multipart/signed, S/MIME opaque
signed-data and S/MIME enveloped (`openssl smime`). All are 7-bit with
CRLF line ends, from `ana@example.test` to `bob@example.test`.
